use crate::transport::{Peer, PeerObservation, connection_observation};
use iroh::endpoint::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// One pacer per direction, shared by every job. A cancelled waiter releases
/// its place without leaving a future reservation against another download.
pub(super) struct Limits {
    pub rate: u64,
    gate: tokio::sync::Mutex<Option<tokio::time::Instant>>,
}
impl Limits {
    pub fn new(rate: u64) -> Self {
        Self {
            rate,
            gate: tokio::sync::Mutex::new(None),
        }
    }
    pub async fn pace(&self, n: u64) {
        if self.rate > 0 {
            let mut last = self.gate.lock().await;
            let cost = Duration::from_secs_f64(n as f64 / self.rate as f64);
            // The previous piece's transmission and disk time count towards
            // the interval. Credit at most one piece after a long idle period.
            let due = last.unwrap_or_else(tokio::time::Instant::now) + cost;
            if due > tokio::time::Instant::now() {
                tokio::time::sleep_until(due).await;
            }
            *last = Some(tokio::time::Instant::now());
        }
    }
}

#[derive(Default)]
struct History {
    active: BTreeMap<u64, (Value, Arc<TransferPhases>, VerifiedRouteWindow)>,
    last: Option<Value>,
}
#[derive(Default)]
pub(super) struct Stats {
    pub uploaded: AtomicU64,
    pub downloaded: AtomicU64,
    next: AtomicU64,
    history: Arc<Mutex<History>>,
    model_failure: Mutex<Option<crate::diagnostics::ModelTransferFailure>>,
    upload_next: AtomicU64,
    upload_history: Arc<Mutex<UploadHistory>>,
}
impl Stats {
    pub(crate) fn record_model_failure(
        &self,
        id: &str,
        phase: crate::diagnostics::ModelReceiveStage,
        error: &anyhow::Error,
        interrupted: bool,
    ) {
        if let Some(failure) =
            crate::diagnostics::ModelTransferFailure::observed(id, phase, error, interrupted)
        {
            *self.model_failure.lock().unwrap() = Some(failure);
        }
    }
    pub(crate) fn clear_model_failure(&self, id: &str) {
        let mut f = self.model_failure.lock().unwrap();
        if f.as_ref().is_some_and(|old| old.same_task(id)) {
            *f = None;
        }
    }
    pub(crate) fn model_failure(&self) -> Option<crate::diagnostics::ModelTransferFailure> {
        self.model_failure.lock().unwrap().clone()
    }
    pub fn snapshots(&self) -> (Vec<Value>, Option<Value>) {
        let s = self.history.lock().unwrap();
        let active = s
            .active
            .values()
            .map(|(v, phases, verified)| {
                let mut snapshot = v.clone();
                let mut live = phases.snapshot();
                // The verified piece event belongs to the exact stored byte frame.
                // Live discovery/payload can advance between frames, but cannot
                // mark a new verified piece before the byte frame is published.
                live["first_verified_peer_piece_ms"] =
                    v["phases"]["first_verified_peer_piece_ms"].clone();
                // Scheduler budget decisions belong to the stored retry-count
                // frame, rather than a live observation between two frames.
                live["peer_recovery_observation"] =
                    v["phases"]["peer_recovery_observation"].clone();
                // Table retries are transport observations, not piece
                // scheduler budget decisions. Count the live delta with
                // the same phase snapshot instead of freezing a stale total.
                let published_tables = v["phases"]["transport_observation"]["table_retries"]
                    .as_u64()
                    .unwrap_or_default();
                let live_tables = live["transport_observation"]["table_retries"]
                    .as_u64()
                    .unwrap_or_default();
                snapshot["retries"] = json!(
                    v["retries"]
                        .as_u64()
                        .unwrap_or_default()
                        .saturating_sub(published_tables)
                        .saturating_add(live_tables)
                );
                snapshot["phases"] = live;
                // Only the already-published verified frame may contribute.
                // The elapsed tail advances while a transfer has no progress.
                snapshot["verified_route_health"] =
                    verified.snapshot(phases.start.elapsed().as_millis() as u64);
                snapshot
            })
            .collect();
        (active, s.last.clone())
    }
    pub fn upload_session(&self, connection: Connection) -> Arc<UploadSession> {
        Arc::new(UploadSession {
            ordinal: self.upload_next.fetch_add(1, Ordering::Relaxed),
            start: Instant::now(),
            connection,
            history: self.upload_history.clone(),
            counts: Mutex::new(UploadCounts::default()),
        })
    }
    pub fn upload_observation(&self) -> Value {
        // Never upgrade or drop a strong session reference under the history
        // lock; its Drop also takes that lock to save the final snapshot.
        let (entries, last) = {
            let history = self.upload_history.lock().unwrap();
            (
                history.active.values().cloned().collect::<Vec<_>>(),
                history.last.clone(),
            )
        };
        let active: Vec<_> = entries
            .into_iter()
            .filter_map(|weak| weak.upgrade())
            .map(|session| session.snapshot("active"))
            .collect();
        json!({"active":active,"recent_closed":last})
    }

    pub fn begin(
        &self,
        name: &str,
        digest: &str,
        size: u64,
        resource_task_id: Option<&str>,
    ) -> Progress {
        let start = Instant::now();
        let progress = Progress {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            resource_task_id: resource_task_id.map(str::to_owned),
            history: self.history.clone(),
            start,
            phases: Arc::new(TransferPhases::new(start)),
            model: name.into(),
            digest: digest.into(),
            size,
            origin: 0,
            reused: 0,
            sources: BTreeMap::new(),
            verified: VerifiedRouteWindow::default(),
            retries: 0,
            hedges: 0,
            preferred_source_choices: 0,
            serial_source_handoffs: 0,
            last_serial_handoff_ms: None,
            finished: false,
        };
        progress.update("finding peers");
        progress
    }
}
// Keep only a bounded anonymous history; no grant, node identity, model name,
// address, path ID, or remote error belongs here.
const MAX_RECENT_UPLOAD_SESSIONS: usize = 32;
#[derive(Default)]
struct UploadHistory {
    active: BTreeMap<u64, Weak<UploadSession>>,
    last: VecDeque<Value>,
}
#[derive(Default)]
struct UploadCounts {
    registered: bool,
    tables: u64,
    prepared_pieces: u64,
    prepared_bytes: u64,
    active_pieces: u64,
    peak_active_pieces: u64,
    submitted_bytes: u64,
    acked_bytes: u64,
    acked_pieces: u64,
    interrupted_pieces: u64,
    ack_wait_timeouts: u64,
    peer_stopped_pieces: u64,
    ack_wait_errors: u64,
}
pub(crate) struct UploadSession {
    ordinal: u64,
    start: Instant,
    connection: Connection,
    history: Arc<Mutex<UploadHistory>>,
    counts: Mutex<UploadCounts>,
}
impl UploadSession {
    fn register(self: &Arc<Self>, counts: &mut UploadCounts) {
        if !counts.registered {
            self.history
                .lock()
                .unwrap()
                .active
                .insert(self.ordinal, Arc::downgrade(self));
            counts.registered = true;
        }
    }
    pub(crate) fn authorized_table(self: &Arc<Self>) {
        let mut counts = self.counts.lock().unwrap();
        self.register(&mut counts);
        counts.tables = counts.tables.saturating_add(1);
    }
    pub(crate) fn begin_piece(self: &Arc<Self>, bytes: u64) -> UploadPiece {
        let mut counts = self.counts.lock().unwrap();
        self.register(&mut counts);
        counts.prepared_pieces = counts.prepared_pieces.saturating_add(1);
        counts.prepared_bytes = counts.prepared_bytes.saturating_add(bytes);
        counts.active_pieces += 1;
        counts.peak_active_pieces = counts.peak_active_pieces.max(counts.active_pieces);
        UploadPiece {
            session: self.clone(),
            bytes,
            submitted: false,
            accepted_bytes: 0,
            acked: false,
        }
    }
    #[cfg(all(test, any(feature = "inference", unix)))]
    pub(crate) fn poison_fixture(&self) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = self.counts.lock().unwrap();
            panic!("synthetic upload observation poison");
        }));
        assert!(result.is_err());
        assert!(self.counts.is_poisoned());
    }
    fn snapshot(&self, state: &str) -> Value {
        let Ok(counts) = self.counts.lock() else {
            return json!({"attempt":self.ordinal,"state":"unavailable"});
        };
        json!({"attempt":self.ordinal,"state":state,
            "elapsed_ms":self.start.elapsed().as_millis() as u64,
            "authorized_tables":counts.tables,"prepared_pieces":counts.prepared_pieces,
            "prepared_bytes":counts.prepared_bytes,"active_pieces":counts.active_pieces,
            "peak_active_pieces":counts.peak_active_pieces,
            "quic_submitted_body_bytes":counts.submitted_bytes,
            "transport_acked_body_bytes":counts.acked_bytes,"transport_acked_pieces":counts.acked_pieces,
            "interrupted_pieces":counts.interrupted_pieces,
            "ack_wait_timeouts":counts.ack_wait_timeouts,
            "peer_stopped_pieces":counts.peer_stopped_pieces,
            "ack_wait_errors":counts.ack_wait_errors,
            "transport":connection_observation(&self.connection)})
    }
}
impl Drop for UploadSession {
    fn drop(&mut self) {
        if !self.counts.lock().map_or(true, |counts| counts.registered) {
            return;
        }
        let last = self.snapshot("closed");
        let mut history = self.history.lock().unwrap();
        history.active.remove(&self.ordinal);
        if history.last.len() >= MAX_RECENT_UPLOAD_SESSIONS {
            history.last.pop_front();
        }
        history.last.push_back(last);
    }
}
pub(crate) struct UploadPiece {
    session: Arc<UploadSession>,
    bytes: u64,
    submitted: bool,
    accepted_bytes: u64,
    acked: bool,
}
impl UploadPiece {
    pub(crate) fn accepted(&mut self, bytes: u64) -> anyhow::Result<()> {
        let mut counts = self
            .session
            .counts
            .lock()
            .map_err(|_| anyhow::anyhow!("upload observations unavailable"))?;
        self.accepted_bytes = self.accepted_bytes.saturating_add(bytes);
        counts.submitted_bytes = counts.submitted_bytes.saturating_add(bytes);
        Ok(())
    }
    pub(crate) fn submitted(&mut self) -> anyhow::Result<()> {
        if !self.submitted {
            self.accepted(self.bytes.saturating_sub(self.accepted_bytes))?;
            self.submitted = true;
        }
        Ok(())
    }
    pub(crate) fn complete_guarded(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.accepted_bytes == self.bytes,
            "incomplete guarded piece submission"
        );
        self.submitted = true;
        Ok(())
    }
    pub(crate) fn ack_wait_timeout(&mut self) {
        let mut counts = self.session.counts.lock().unwrap();
        counts.ack_wait_timeouts = counts.ack_wait_timeouts.saturating_add(1);
    }
    pub(crate) fn peer_stopped(&mut self) {
        let mut counts = self.session.counts.lock().unwrap();
        counts.peer_stopped_pieces = counts.peer_stopped_pieces.saturating_add(1);
    }
    pub(crate) fn ack_wait_error(&mut self) {
        let mut counts = self.session.counts.lock().unwrap();
        counts.ack_wait_errors = counts.ack_wait_errors.saturating_add(1);
    }
    pub(crate) fn transport_acked(&mut self) {
        if self.submitted && !self.acked {
            self.acked = true;
            let mut counts = self.session.counts.lock().unwrap();
            counts.acked_pieces = counts.acked_pieces.saturating_add(1);
            counts.acked_bytes = counts.acked_bytes.saturating_add(self.bytes);
        }
    }
}
impl Drop for UploadPiece {
    fn drop(&mut self) {
        let Ok(mut counts) = self.session.counts.lock() else {
            return;
        };
        counts.active_pieces -= 1;
        if !self.acked {
            counts.interrupted_pieces = counts.interrupted_pieces.saturating_add(1);
        }
    }
}

pub(super) struct Progress {
    id: u64,
    resource_task_id: Option<String>,
    history: Arc<Mutex<History>>,
    start: Instant,
    pub phases: Arc<TransferPhases>,
    model: String,
    digest: String,
    size: u64,
    pub origin: u64,
    pub reused: u64,
    sources: BTreeMap<String, (usize, RouteSamples)>,
    verified: VerifiedRouteWindow,
    pub retries: u32,
    pub hedges: u32,
    pub preferred_source_choices: u32,
    pub serial_source_handoffs: u32,
    last_serial_handoff_ms: Option<u64>,
    pub finished: bool,
}
/// Relative monotonic observations, independent of verified-byte accounting.
/// A successful identity handshake, pinned table and first unverified payload
/// read are distinct from a complete hashed and persisted piece. These fields
/// contain no peer identities, ticket, addresses, or raw transport errors.
/// Fixed anonymous scheduler outcomes, never a raw transport error or ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PeerRetryDisposition {
    SerialRecoveryStarted,
    SerialRetry,
    OldEpochIgnored,
    AlreadyRetired,
    RetiredNonrecoverable,
    RetiredConsecutiveBudget,
    RetiredLifetimeBudget,
}
impl PeerRetryDisposition {
    fn retired_reason(self) -> bool {
        matches!(
            self,
            Self::RetiredNonrecoverable
                | Self::RetiredConsecutiveBudget
                | Self::RetiredLifetimeBudget
        )
    }
}
#[derive(Default, Serialize)]
struct PeerRecoveryCounts {
    failures: u64,
    recoverable_failures: u64,
    body_deadlines: u64,
    nonrecoverable_failures: u64,
    consecutive_interruptions: u8,
    lifetime_interruptions: u8,
    last_disposition: Option<PeerRetryDisposition>,
    retired_reason: Option<PeerRetryDisposition>,
}

#[derive(Default)]
struct PhaseTimes {
    dial_attempts: u64,
    dial_failures: u64,
    table_failures: u64,
    table_retries: u64,
    first_handshake_ms: Option<u64>,
    first_verified_table_ms: Option<u64>,
    verified_table_sources: u64,
    cache_scan_complete_ms: Option<u64>,
    first_peer_payload_ms: Option<u64>,
    first_verified_peer_piece_ms: Option<u64>,
    last_peer_payload_ms: Option<u64>,
    raw_peer_body_bytes: u64,
    active_peer_piece_requests: u64,
    peak_peer_piece_requests: u64,
    peak_peer_piece_requests_per_source: u64,
    active_by_source: BTreeMap<usize, u64>,
    peer_piece_body_deadlines: u64,
    peer_recovery: BTreeMap<usize, PeerRecoveryCounts>,
}
struct PeerDiagnostic {
    observer: PeerObservation,
    last: Option<Value>,
    last_sample_ms: Option<u64>,
}
pub(super) struct TransferPhases {
    start: Instant,
    times: Mutex<PhaseTimes>,
    // Anonymous attempt ordinals, not node identities or ticket material.
    // Weak observers do not keep rejected or disconnected sessions alive.
    transport_peers: Mutex<BTreeMap<usize, PeerDiagnostic>>,
}

/// Count outstanding requests, including sender admission and body reads,
/// but not local receiver pacing. Drop also covers cancellation.
pub(super) struct PeerPieceRequest<'a> {
    phases: &'a TransferPhases,
    source: usize,
}
impl Drop for PeerPieceRequest<'_> {
    fn drop(&mut self) {
        let mut times = self.phases.times.lock().unwrap();
        let remaining = times
            .active_by_source
            .get_mut(&self.source)
            .expect("peer request guard missing");
        *remaining -= 1;
        if *remaining == 0 {
            times.active_by_source.remove(&self.source);
        }
        times.active_peer_piece_requests -= 1;
    }
}
impl TransferPhases {
    fn new(start: Instant) -> Self {
        Self {
            start,
            times: Mutex::new(PhaseTimes::default()),
            transport_peers: Mutex::new(BTreeMap::new()),
        }
    }
    fn mark(&self, field: impl FnOnce(&mut PhaseTimes) -> &mut Option<u64>) {
        let elapsed = self.start.elapsed().as_millis() as u64;
        let mut times = self.times.lock().unwrap();
        let slot = field(&mut times);
        *slot = Some(slot.map_or(elapsed, |old| old.min(elapsed)));
    }
    pub fn dial_attempt(&self) {
        self.times.lock().unwrap().dial_attempts += 1;
    }
    pub fn dial_failed(&self) {
        self.times.lock().unwrap().dial_failures += 1;
    }
    pub fn table_failed(&self) {
        self.times.lock().unwrap().table_failures += 1;
    }
    pub fn table_retry(&self) {
        self.times.lock().unwrap().table_retries += 1;
    }
    pub fn register_transport(&self, ordinal: usize, peer: &Peer) {
        let observer = peer.observation();
        let last = observer.sample();
        let last_sample_ms = last
            .as_ref()
            .map(|_| self.start.elapsed().as_millis() as u64);
        self.transport_peers.lock().unwrap().insert(
            ordinal,
            PeerDiagnostic {
                observer,
                last,
                last_sample_ms,
            },
        );
    }
    fn transport_snapshot(&self, elapsed: u64) -> Vec<Value> {
        self.transport_peers
            .lock()
            .unwrap()
            .iter_mut()
            .map(|(&ordinal, entry)| {
                let sample = entry.observer.sample();
                let fresh = sample.is_some();
                if let Some(value) = sample {
                    entry.last = Some(value);
                    entry.last_sample_ms = Some(elapsed);
                }
                json!({"attempt":ordinal,"fresh":fresh,"sample_elapsed_ms":entry.last_sample_ms,
                "observation":entry.last})
            })
            .collect()
    }
    pub fn handshake(&self) {
        self.mark(|t| &mut t.first_handshake_ms);
    }
    pub fn verified_table(&self) {
        let elapsed = self.start.elapsed().as_millis() as u64;
        let mut times = self.times.lock().unwrap();
        times.verified_table_sources += 1;
        times.first_verified_table_ms = Some(
            times
                .first_verified_table_ms
                .map_or(elapsed, |old| old.min(elapsed)),
        );
    }
    pub fn cache_scan_complete(&self) {
        self.mark(|t| &mut t.cache_scan_complete_ms);
    }
    pub fn peer_payload(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let elapsed = self.start.elapsed().as_millis() as u64;
        let mut times = self.times.lock().unwrap();
        times.first_peer_payload_ms = Some(
            times
                .first_peer_payload_ms
                .map_or(elapsed, |old| old.min(elapsed)),
        );
        times.last_peer_payload_ms = Some(
            times
                .last_peer_payload_ms
                .map_or(elapsed, |old| old.max(elapsed)),
        );
        times.raw_peer_body_bytes = times.raw_peer_body_bytes.saturating_add(bytes as u64);
    }
    pub fn begin_peer_piece(&self, source: usize) -> PeerPieceRequest<'_> {
        let mut times = self.times.lock().unwrap();
        let active = times.active_by_source.entry(source).or_default();
        *active += 1;
        let source_active = *active;
        times.peak_peer_piece_requests_per_source =
            times.peak_peer_piece_requests_per_source.max(source_active);
        times.active_peer_piece_requests += 1;
        times.peak_peer_piece_requests = times
            .peak_peer_piece_requests
            .max(times.active_peer_piece_requests);
        PeerPieceRequest {
            phases: self,
            source,
        }
    }
    pub fn peer_piece_body_deadline(&self) {
        let mut times = self.times.lock().unwrap();
        times.peer_piece_body_deadlines = times.peer_piece_body_deadlines.saturating_add(1);
    }
    /// Only scheduler-processed failures count here; late duplicate hedge
    /// responses and discovery failures are not charged to this budget.
    pub(super) fn peer_recovery_failure(
        &self,
        attempt: usize,
        recoverable: bool,
        body_deadline: bool,
        disposition: PeerRetryDisposition,
        consecutive: u8,
        lifetime: u8,
    ) {
        let mut times = self.times.lock().unwrap();
        let row = times.peer_recovery.entry(attempt).or_default();
        row.failures = row.failures.saturating_add(1);
        if recoverable {
            row.recoverable_failures = row.recoverable_failures.saturating_add(1);
            if body_deadline {
                row.body_deadlines = row.body_deadlines.saturating_add(1);
            }
        } else {
            row.nonrecoverable_failures = row.nonrecoverable_failures.saturating_add(1);
        }
        row.last_disposition = Some(disposition);
        if row.retired_reason.is_none() {
            row.consecutive_interruptions = consecutive;
            row.lifetime_interruptions = lifetime;
            if disposition.retired_reason() {
                row.retired_reason = Some(disposition);
            }
        }
    }

    pub(super) fn peer_recovery_success(&self, attempt: usize, consecutive: u8, lifetime: u8) {
        if let Some(row) = self.times.lock().unwrap().peer_recovery.get_mut(&attempt)
            && row.retired_reason.is_none()
        {
            row.consecutive_interruptions = consecutive;
            row.lifetime_interruptions = lifetime;
        }
    }

    fn verified_peer_piece(&self) {
        self.mark(|t| &mut t.first_verified_peer_piece_ms);
    }
    fn snapshot(&self) -> Value {
        let t = self.times.lock().unwrap();
        let elapsed = self.start.elapsed().as_millis() as u64;
        let samples = self.transport_snapshot(elapsed);
        json!({
            "observed_elapsed_ms": self.start.elapsed().as_millis() as u64,
            "transport_observation": {
                "dial_attempts": t.dial_attempts,
                "dial_failures": t.dial_failures,
                "table_failures": t.table_failures,
                "table_retries": t.table_retries,
                "peers": samples,
            },
            "first_handshake_ms": t.first_handshake_ms,
            "first_verified_table_ms": t.first_verified_table_ms,
            "verified_table_sources": t.verified_table_sources,
            "cache_scan_complete_ms": t.cache_scan_complete_ms,
            "first_peer_payload_ms": t.first_peer_payload_ms,
            "first_verified_peer_piece_ms": t.first_verified_peer_piece_ms,
            "peer_recovery_observation": {
                "schema": 1,
                "sources": t.peer_recovery.iter().map(|(&attempt, row)| {
                    let mut value = json!(row);
                    value["attempt"] = json!(attempt);
                    value
                }).collect::<Vec<_>>(),
            },
            "peer_payload_observation": {
                "raw_body_bytes": t.raw_peer_body_bytes,
                "last_payload_ms": t.last_peer_payload_ms,
                "active_piece_requests": t.active_peer_piece_requests,
                "peak_piece_requests": t.peak_peer_piece_requests,
                "peak_piece_requests_per_source": t.peak_peer_piece_requests_per_source,
                "body_deadlines": t.peer_piece_body_deadlines,
            },
        })
    }
}
/// Verified payload bytes classified by the route sampled when each piece
/// completes. A sample is not packet-level accounting: the selected path can
/// change while a piece is in flight, and the route reader can return unknown.
#[derive(Clone, Default)]
struct RouteSamples {
    last: &'static str,
    direct: u64,
    relay: u64,
    unknown: u64,
}
impl RouteSamples {
    fn record(&mut self, route: &str, bytes: u64) {
        self.last = match route {
            "direct" => {
                self.direct += bytes;
                "direct"
            }
            "relay" => {
                self.relay += bytes;
                "relay"
            }
            _ => {
                self.unknown += bytes;
                "unknown"
            }
        };
    }
    fn total(&self) -> u64 {
        self.direct + self.relay + self.unknown
    }
    fn observed(&self) -> &'static str {
        if self.direct > 0 && self.relay > 0 {
            "mixed"
        } else if self.unknown > 0 || self.total() == 0 {
            "unknown"
        } else if self.direct > 0 {
            "direct"
        } else {
            "relay"
        }
    }
}
// Conservative 1s buckets: discard a partially overlapping oldest bucket
// rather than overstate current goodput. At most 121 buckets; no peer IDs,
// tickets, local paths or authority records. This is an observation for
// owner-controlled route evaluation, not an automatic route change or release
// acceptance. Cache reuse, raw reads, transport ACKs and origin bytes are
// intentionally excluded.
const VERIFIED_WINDOW_MS: u64 = 120_000;
const ROUTE_MIN_BPS: u64 = 512 * 1024;
const ROUTE_GAP_MS: u64 = 60_000;
#[derive(Clone, Default)]
struct VerifiedRouteWindow {
    buckets: VecDeque<(u64, RouteSamples)>,
    total: RouteSamples,
    first_ms: Option<u64>,
    last_ms: Option<u64>,
    max_observed_gap_ms: u64,
}
impl VerifiedRouteWindow {
    fn record(&mut self, elapsed: u64, route: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.max_observed_gap_ms = self
            .max_observed_gap_ms
            .max(elapsed.saturating_sub(self.last_ms.unwrap_or(0)));
        self.first_ms.get_or_insert(elapsed);
        self.last_ms = Some(elapsed);
        self.total.record(route, bytes);
        let second = elapsed / 1000;
        if self.buckets.back().is_none_or(|(old, _)| *old != second) {
            self.buckets.push_back((second, RouteSamples::default()));
        }
        if let Some((_, bucket)) = self.buckets.back_mut() {
            bucket.record(route, bytes);
        }
        let oldest = second.saturating_sub(VERIFIED_WINDOW_MS / 1000);
        while self.buckets.front().is_some_and(|(t, _)| *t < oldest) {
            self.buckets.pop_front();
        }
    }

    fn rate(bytes: u64, elapsed: u64) -> u64 {
        if elapsed == 0 {
            return 0;
        }
        ((u128::from(bytes) * 1000) / u128::from(elapsed)).min(u128::from(u64::MAX)) as u64
    }

    fn snapshot(&self, elapsed: u64) -> Value {
        let lower = elapsed.saturating_sub(VERIFIED_WINDOW_MS);
        let recent_ms = elapsed.min(VERIFIED_WINDOW_MS);
        let mut recent = RouteSamples::default();
        for (second, sample) in &self.buckets {
            if lower == 0 || second.saturating_mul(1000) > lower {
                recent.direct = recent.direct.saturating_add(sample.direct);
                recent.relay = recent.relay.saturating_add(sample.relay);
                recent.unknown = recent.unknown.saturating_add(sample.unknown);
            }
        }
        let total_bytes = self.total.total();
        let overall = Self::rate(total_bytes, elapsed);
        let recent_bps = Self::rate(recent.total(), recent_ms);
        let current_gap = elapsed.saturating_sub(self.last_ms.unwrap_or(0));
        let max_gap = self.max_observed_gap_ms.max(current_gap);
        let assessment = if max_gap > ROUTE_GAP_MS {
            "stalled"
        } else if recent_ms == VERIFIED_WINDOW_MS
            && (recent_bps < ROUTE_MIN_BPS || (elapsed >= 300_000 && overall < ROUTE_MIN_BPS))
        {
            "low-goodput"
        } else if elapsed >= 300_000 && overall >= ROUTE_MIN_BPS && recent_bps >= ROUTE_MIN_BPS {
            "healthy-observed"
        } else {
            "observing"
        };
        // Historical max gap remains a strict run gate; a recovered path
        // can nevertheless have useful current goodput. Never use lifetime
        // assessment as a realtime migration or retry trigger.
        let current_assessment = if current_gap > ROUTE_GAP_MS {
            "stalled"
        } else if recent_ms == VERIFIED_WINDOW_MS && recent_bps < ROUTE_MIN_BPS {
            "low-goodput"
        } else if recent_ms == VERIFIED_WINDOW_MS && recent_bps >= ROUTE_MIN_BPS {
            "recent-healthy"
        } else {
            "observing"
        };
        json!({
            "scope":"conservative published verified peer bytes only; not release acceptance",
            "observed_elapsed_ms":elapsed,"recent_window_ms":recent_ms,
            "peer_bytes":total_bytes,"recent_peer_bytes":recent.total(),
            "overall_bps":overall,"recent_bps":recent_bps,
            "first_verified_ms":self.first_ms,"last_verified_ms":self.last_ms,
            "current_gap_ms":current_gap,"max_gap_ms":max_gap,
            "recent_sampled_route_bytes":{"direct":recent.direct,"relay":recent.relay,"unknown":recent.unknown},
            "assessment":assessment,"current_assessment":current_assessment
        })
    }
}

impl Progress {
    /// A deliberate single-stream change to a separately table-verified
    /// peer. This is not a claim that the previous peer was offline, nor
    /// a completed piece or transport-error retry.
    pub fn record_serial_handoff(&mut self) {
        self.serial_source_handoffs = self.serial_source_handoffs.saturating_add(1);
        self.last_serial_handoff_ms = Some(self.start.elapsed().as_millis() as u64);
    }
    /// Record only a successfully verified, newly written piece.
    pub fn record_peer(&mut self, node: String, attempt: usize, route: &str, bytes: u64) {
        let (ordinal, samples) = self
            .sources
            .entry(node)
            .or_insert_with(|| (attempt, RouteSamples::default()));
        debug_assert_eq!(
            *ordinal, attempt,
            "one authorized peer has one dial ordinal"
        );
        samples.record(route, bytes);
        self.verified
            .record(self.start.elapsed().as_millis() as u64, route, bytes);
        self.phases.verified_peer_piece();
    }
    pub fn update(&self, status: &str) -> Value {
        let mut peer_bytes = 0;
        let sources = self
            .sources
            .iter()
            .map(|(node, (attempt, samples))| {
                let bytes = samples.total();
                peer_bytes += bytes;
                json!({"node_id":node,"attempt":attempt,"route":samples.observed(),"last_route":samples.last,"bytes":bytes,
                    "sampled_route_bytes":{"direct":samples.direct,"relay":samples.relay,"unknown":samples.unknown}})
            })
            .collect::<Vec<_>>();
        let transfer = peer_bytes + self.origin;
        let elapsed = self.start.elapsed().as_secs_f64().max(0.001);
        let elapsed_ms = self.start.elapsed().as_millis() as u64;
        let phases = self.phases.snapshot();
        // A table retry is counted when launched, even if the outer
        // discovery deadline cancels it. Raw table failure counts remain separate.
        let table_retries = phases["transport_observation"]["table_retries"]
            .as_u64()
            .unwrap_or_default();
        let retries = u64::from(self.retries).saturating_add(table_retries);
        let v = json!({"model":self.model,"digest":self.digest,"total":self.size,"completed":transfer+self.reused,
            "local_resource_task_id":self.resource_task_id,
            "peer_bytes":peer_bytes,"origin_bytes":self.origin,"reused_bytes":self.reused,
            "retries":retries,"hedges":self.hedges,"preferred_source_choices":self.preferred_source_choices,
            "serial_source_handoffs":self.serial_source_handoffs,"last_serial_handoff_ms":self.last_serial_handoff_ms,"sources":sources,"peers":sources.len(),"speed_bps":(transfer as f64/elapsed) as u64,
            "elapsed_ms":elapsed_ms,"status":status,"phases":phases,
            "verified_route_health":self.verified.snapshot(elapsed_ms)});
        self.history.lock().unwrap().active.insert(
            self.id,
            (v.clone(), self.phases.clone(), self.verified.clone()),
        );
        v
    }
}
impl Drop for Progress {
    fn drop(&mut self) {
        self.update(if self.finished {
            "success"
        } else {
            "interrupted"
        });
        let mut s = self.history.lock().unwrap();
        s.last = s.active.remove(&self.id).map(|(mut v, phases, _verified)| {
            v["phases"] = phases.snapshot();
            v
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_decisions_are_bound_to_published_retry_frame() {
        let stats = Stats::default();
        let mut progress = stats.begin("synthetic", "sha256:fixture", 128, None);
        progress.phases.peer_recovery_failure(
            0,
            true,
            true,
            PeerRetryDisposition::SerialRecoveryStarted,
            0,
            1,
        );
        // An observer racing the scheduler may see raw progress, but cannot
        // pair a newly charged scheduler failure with the previous retry count.
        let (active, _) = stats.snapshots();
        assert_eq!(active[0]["retries"], 0);
        assert_eq!(
            active[0]["phases"]["peer_recovery_observation"]["sources"],
            json!([])
        );
        progress.retries = 1;
        progress.update("retrying interrupted peer stream serially");
        let (active, _) = stats.snapshots();
        assert_eq!(active[0]["retries"], 1);
        assert_eq!(
            active[0]["phases"]["peer_recovery_observation"]["sources"][0]["lifetime_interruptions"],
            1
        );
    }

    #[test]
    fn table_retry_is_charged_to_the_live_and_final_frame_even_if_discovery_ends() {
        let stats = Stats::default();
        let progress = stats.begin("synthetic", "sha256:fixture", 128, None);
        progress.phases.table_failed();
        progress.phases.table_retry();
        let (active, _) = stats.snapshots();
        assert_eq!(active[0]["retries"], 1);
        assert_eq!(
            active[0]["phases"]["transport_observation"]["table_retries"],
            1
        );
        assert_eq!(active[0]["completed"], 0);
        drop(progress);
        let (_, last) = stats.snapshots();
        let last = last.unwrap();
        assert_eq!(last["retries"], 1);
        assert_eq!(last["phases"]["transport_observation"]["table_retries"], 1);
        assert_eq!(last["phases"]["transport_observation"]["table_failures"], 1);
        assert_eq!(last["completed"], 0);
    }

    #[test]
    fn anonymous_recovery_counts_preserve_first_budget_retirement() {
        let phases = TransferPhases::new(Instant::now());
        let d = PeerRetryDisposition::SerialRecoveryStarted;
        phases.peer_recovery_failure(3, true, false, d, 0, 1);
        phases.peer_recovery_failure(3, true, false, PeerRetryDisposition::OldEpochIgnored, 0, 1);
        phases.peer_recovery_failure(3, true, true, PeerRetryDisposition::SerialRetry, 1, 2);
        phases.peer_recovery_success(3, 0, 2);
        phases.peer_recovery_failure(3, true, false, PeerRetryDisposition::SerialRetry, 1, 3);
        phases.peer_recovery_failure(3, true, false, PeerRetryDisposition::SerialRetry, 2, 4);
        phases.peer_recovery_failure(
            3,
            true,
            true,
            PeerRetryDisposition::RetiredConsecutiveBudget,
            3,
            5,
        );
        // Late successful/failed results cannot hide why this peer retired.
        phases.peer_recovery_success(3, 0, 5);
        phases.peer_recovery_failure(3, false, false, PeerRetryDisposition::AlreadyRetired, 0, 5);
        phases.peer_recovery_failure(
            7,
            false,
            false,
            PeerRetryDisposition::RetiredNonrecoverable,
            0,
            0,
        );
        let snapshot = phases.snapshot();
        let recovery = &snapshot["peer_recovery_observation"];
        assert_eq!(recovery["schema"], 1);
        assert_eq!(recovery["sources"].as_array().unwrap().len(), 2);
        let first = &recovery["sources"][0];
        assert_eq!(
            first,
            &json!({"attempt":3,"failures":7,"recoverable_failures":6,
            "body_deadlines":2,"nonrecoverable_failures":1,"consecutive_interruptions":3,
            "lifetime_interruptions":5,"last_disposition":"already_retired",
            "retired_reason":"retired_consecutive_budget"})
        );
        assert_eq!(
            recovery["sources"][1]["retired_reason"],
            "retired_nonrecoverable"
        );
        assert_eq!(recovery["sources"][1]["lifetime_interruptions"], 0);
    }

    #[test]
    fn rolling_verified_goodput_is_bounded_and_detects_recent_collapse() {
        let mut w = VerifiedRouteWindow::default();
        for i in 1..=300 {
            w.record(
                i * 1000,
                if i % 2 == 0 { "relay" } else { "direct" },
                1024 * 1024,
            );
        }
        let healthy = w.snapshot(300_000);
        assert_eq!(healthy["assessment"], "healthy-observed");
        assert!(healthy["recent_bps"].as_u64().unwrap() >= ROUTE_MIN_BPS);
        assert!(w.buckets.len() <= 121);
        let stale = w.snapshot(430_000);
        assert_eq!(stale["assessment"], "stalled");
        assert_eq!(stale["recent_bps"], 0);
        assert_eq!(stale["current_gap_ms"], 130_000);
        assert_eq!(stale["peer_bytes"], 300u64 * 1024 * 1024);
    }

    #[test]
    fn current_health_recovers_but_lifetime_gap_remains_failed() {
        let mut w = VerifiedRouteWindow::default();
        let piece = 4 * 1024 * 1024;
        w.record(7_000, "relay", piece);
        w.record(82_000, "relay", piece);
        for t in (86_000..=298_000).step_by(4_000) {
            w.record(t, "relay", piece);
        }
        let recovered = w.snapshot(300_000);
        assert_eq!(recovered["assessment"], "stalled");
        assert_eq!(recovered["max_gap_ms"], 75_000);
        assert_eq!(recovered["current_gap_ms"], 2000);
        assert_eq!(recovered["current_assessment"], "recent-healthy");
        // A fast burst cannot mask a current outage.
        let stalled = w.snapshot(365_000);
        assert_eq!(stalled["assessment"], "stalled");
        assert_eq!(stalled["current_assessment"], "stalled");
    }

    #[test]
    fn rolling_window_is_conservative_and_route_bytes_never_relabel() {
        let mut w = VerifiedRouteWindow::default();
        w.record(500, "direct", 8);
        w.record(1000, "relay", 9);
        w.record(1001, "unknown", 6);
        let r = w.snapshot(120_001);
        // Drop the partly overlapping second zero, do not overstate bytes.
        assert_eq!(r["recent_peer_bytes"], 15);
        assert_eq!(
            r["recent_sampled_route_bytes"],
            json!({"direct":0,"relay":9,"unknown":6})
        );
        assert_eq!(r["peer_bytes"], 23);
        assert_eq!(r["first_verified_ms"], 500);
    }

    #[test]
    fn verified_window_does_not_publish_uncommitted_progress() {
        let stats = Stats::default();
        let mut p = stats.begin("model", "digest", 100, None);
        p.record_peer("synthetic".into(), 0, "direct", 10);
        let (active, _) = stats.snapshots();
        assert_eq!(active[0]["peer_bytes"], 0);
        assert_eq!(active[0]["verified_route_health"]["peer_bytes"], 0);
        p.update("downloading verified pieces");
        let (active, _) = stats.snapshots();
        assert_eq!(active[0]["peer_bytes"], 10);
        assert_eq!(active[0]["verified_route_health"]["peer_bytes"], 10);
    }

    #[test]
    fn live_phases_do_not_masquerade_as_verified_contributors() {
        let stats = Stats::default();
        let mut p = stats.begin("model", "digest", 100, None);
        let phases = p.phases.clone();
        phases.handshake();
        phases.verified_table();
        phases.cache_scan_complete();
        let a = phases.begin_peer_piece(0);
        let b = phases.begin_peer_piece(0);
        let c = phases.begin_peer_piece(1);
        phases.peer_payload(5);
        phases.peer_payload(17);
        phases.peer_piece_body_deadline();
        drop(b);
        // No progress frame or complete piece since the handshake; polling the
        // active snapshot still observes phases without counting payload bytes.
        let (active, _) = stats.snapshots();
        let v = &active[0];
        assert_eq!(v["peers"], 0);
        assert_eq!(v["peer_bytes"], 0);
        let t = &v["phases"];
        assert_eq!(t["verified_table_sources"], 1);
        assert!(t["first_handshake_ms"].is_u64());
        assert!(t["first_peer_payload_ms"].is_u64());
        assert!(t["first_verified_peer_piece_ms"].is_null());
        let raw = &t["peer_payload_observation"];
        assert_eq!(raw["raw_body_bytes"], 22);
        assert_eq!(raw["active_piece_requests"], 2);
        assert_eq!(raw["peak_piece_requests"], 3);
        assert_eq!(raw["peak_piece_requests_per_source"], 2);
        assert_eq!(raw["body_deadlines"], 1);
        assert!(raw["last_payload_ms"].as_u64() >= t["first_peer_payload_ms"].as_u64());
        drop(a);
        drop(c);
        assert!(t["first_handshake_ms"].as_u64() <= t["first_verified_table_ms"].as_u64());
        phases.verified_table();
        p.record_peer("a".into(), 0, "relay", 10);
        let (active, _) = stats.snapshots();
        assert_eq!(active[0]["peer_bytes"], 0);
        assert!(active[0]["phases"]["first_verified_peer_piece_ms"].is_null());
        let v = p.update("downloading");
        assert_eq!(v["peers"], 1);
        assert_eq!(v["phases"]["verified_table_sources"], 2);
        assert_eq!(
            v["phases"]["peer_payload_observation"]["active_piece_requests"],
            0
        );
        assert_eq!(
            v["phases"]["peer_payload_observation"]["raw_body_bytes"],
            22
        );
        assert!(
            v["phases"]["first_peer_payload_ms"].as_u64()
                <= v["phases"]["first_verified_peer_piece_ms"].as_u64()
        );
        drop(p);
        let (_, last) = stats.snapshots();
        assert_eq!(last.unwrap()["phases"]["verified_table_sources"], 2);
    }

    #[test]
    fn route_switch_does_not_relabel_prior_verified_bytes() {
        let stats = Stats::default();
        let mut p = stats.begin("model", "digest", 100, None);
        p.reused = 11;
        p.origin = 13;
        p.record_peer("a".into(), 1, "relay", 20);
        let first = p.update("downloading");
        assert_eq!(first["sources"][0]["route"], "relay");
        p.record_peer("a".into(), 1, "direct", 25);
        p.record_peer("b".into(), 0, "direct", 31);
        let second = p.update("downloading");
        let a = &second["sources"][0];
        assert_eq!(a["route"], "mixed");
        assert_eq!(a["last_route"], "direct");
        assert_eq!(a["bytes"], 45);
        assert_eq!(a["attempt"], 1);
        assert_eq!(second["sources"][1]["attempt"], 0);
        assert_eq!(
            a["sampled_route_bytes"],
            json!({"direct":25,"relay":20,"unknown":0})
        );
        assert_eq!(second["sources"][1]["route"], "direct");
        assert_eq!(second["peer_bytes"], 76);
        assert_eq!(second["completed"], 100);
        p.finished = true;
        drop(p);
        let (active, last) = stats.snapshots();
        assert!(active.is_empty());
        assert_eq!(last.unwrap()["sources"], second["sources"]);
    }

    #[test]
    fn unknown_route_sample_is_not_attributed_to_direct_or_relay() {
        let stats = Stats::default();
        let mut p = stats.begin("model", "digest", 100, None);
        p.record_peer("a".into(), 0, "direct", 4);
        p.record_peer("a".into(), 0, "unknown", 6);
        p.record_peer("a".into(), 0, "direct", 10);
        let sample = p.update("downloading");
        let a = &sample["sources"][0];
        assert_eq!(a["route"], "unknown");
        assert_eq!(a["last_route"], "direct");
        assert_eq!(
            a["sampled_route_bytes"],
            json!({"direct":14,"relay":0,"unknown":6})
        );
        assert_eq!(a["bytes"], 20);
        assert_eq!(sample["peer_bytes"], 20);
        p.record_peer("a".into(), 0, "relay", 7);
        let a = &p.update("downloading")["sources"][0];
        assert_eq!(a["route"], "mixed");
        assert_eq!(a["last_route"], "relay");
        assert_eq!(a["bytes"], 27);
    }
}
