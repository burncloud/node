//! The final authority is the registry's digest for pull, or a trusted ticket
//! for an offline fetch (optionally independently pinned by its recipient).
//! A bad piece is never marked present on disk.
use super::{
    Content, Model, Network, PIECE, PieceLayout, Shared, Store, Ticket,
    stats::{PeerRetryDisposition, Progress, TransferPhases},
    tickets,
};
use crate::{
    diagnostics::ModelReceiveStage,
    store::{Origin, cache_file, hash_file},
    transport::{Peer, PeerPieceBodyDeadline, RecoverablePeerStream},
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{
    Stream, StreamExt,
    stream::{self, FuturesUnordered},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    fs::{self, File},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom},
    sync::mpsc::Sender,
    time::{Instant, sleep_until, timeout, timeout_at},
};

enum Source {
    Seed {
        peer: Peer,
        cap: String,
        id: String,
        attempt: usize,
    },
    Registry(Origin),
}

impl Source {
    async fn read(
        &self,
        i: u32,
        offset: u64,
        n: usize,
        phases: &TransferPhases,
    ) -> Result<Vec<u8>> {
        let data = match self {
            Self::Seed { peer, cap, .. } => {
                let observe = |bytes| phases.peer_payload(bytes);
                peer.get_observed(cap, Some(i), Some(&observe)).await?
            }
            Self::Registry(origin) => {
                timeout(Duration::from_secs(40), origin.range(offset, n)).await??
            }
        };
        if data.len() < n && matches!(self, Self::Seed { .. }) {
            // Compatibility with old peers that emitted a clean FIN after
            // a partial write. Never accept or persist the short piece.
            return Err(anyhow::anyhow!(
                "short piece {i}: expected {n} bytes, received {}",
                data.len()
            )
            .context(RecoverablePeerStream));
        }
        if data.len() != n {
            return Err(crate::diagnostics::DeploymentCode::Integrity.error(format!(
                "wrong piece {i} length: expected {n} bytes, received {}",
                data.len()
            )));
        }
        Ok(data)
    }
}

struct Partial {
    data: File,
    part: PathBuf,
    map: File,
    map_path: PathBuf,
    final_path: PathBuf,
    layout: PieceLayout,
    legacy_bits: Vec<u8>,
}
impl Partial {
    async fn open(path: PathBuf, c: &Content) -> Result<Self> {
        let part = path.with_extension("swarm.part");
        let map_path = path.with_extension(c.sidecar_extension("map"));
        cache_file::verify_existing(&part)?;
        cache_file::verify_existing(&map_path)?;
        let data = File::from_std(cache_file::open_write(&part)?);
        let map = File::from_std(cache_file::open_write(&map_path)?);
        let old_len = data.metadata().await?.len();
        if old_len != c.size {
            ensure!(
                c.layout.is_legacy() || old_len == 0,
                "experimental layout refuses mismatched existing partial length"
            );
            map.set_len(0).await?;
            data.set_len(c.size).await?;
        }
        // Reuse the existing on-disk byte ranges under the digest transfer
        // lock. Old bitmap ordinals only nominate candidates: each new
        // block is independently rehashed against the new pinned table.
        let legacy_count = PieceLayout::Legacy4MiB
            .count(c.size)
            .context("invalid legacy geometry")? as usize;
        let legacy_bits = if !c.layout.is_legacy() && old_len == c.size {
            match cache_file::open_read(&path.with_extension("swarm.map"))? {
                Some(file) => {
                    let mut bits = Vec::new();
                    File::from_std(file)
                        .take(legacy_count as u64 + 1)
                        .read_to_end(&mut bits)
                        .await?;
                    if bits.len() == legacy_count {
                        bits
                    } else {
                        Vec::new()
                    }
                }
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        map.set_len(c.pieces() as u64).await?;
        Ok(Self {
            data,
            part,
            map,
            map_path,
            final_path: path,
            layout: c.layout,
            legacy_bits,
        })
    }
    async fn resume(
        &mut self,
        c: &Content,
        index: &[u8],
        p: &mut Progress,
        tx: &Sender<Value>,
    ) -> Result<VecDeque<u32>> {
        let mut bits = vec![0; c.pieces()];
        self.map.read_exact(&mut bits).await?;
        let mut needed = VecDeque::new();
        let mut buf = vec![0; c.layout.piece_bytes() as usize];
        // A previous registry-only pull may have left a contiguous prefix.
        // Borrow complete pieces only, and authenticate each against the
        // pinned index. Leave the original intact until final verification.
        let mut prefix =
            cache_file::open_read(&self.final_path.with_extension("partial"))?.map(File::from_std);
        let prefix_len = match &prefix {
            Some(f) => f.metadata().await?.len().min(c.size),
            None => 0,
        };
        for (i, &bit) in bits.iter().enumerate() {
            let (offset, n) = c.span(i as u32)?;
            let legacy_marked = self.legacy_bits.get((offset / PIECE) as usize) == Some(&1);
            if bit == 1 || legacy_marked {
                self.data.seek(SeekFrom::Start(offset)).await?;
                self.data.read_exact(&mut buf[..n]).await?;
                if valid(index, i as u32, &buf[..n]) {
                    if bit != 1 {
                        // A migrated marker is also a new persistent checkpoint.
                        self.data.sync_data().await?;
                        self.mark_persisted(i as u32).await?;
                    }
                    p.reused += n as u64;
                    if i % 16 == 0 {
                        tx.send(p.update("checking saved pieces")).await?;
                    }
                    continue;
                }
                self.map.seek(SeekFrom::Start(i as u64)).await?;
                self.map.write_all(&[0]).await?;
            }
            if offset + n as u64 <= prefix_len
                && let Some(f) = &mut prefix
            {
                f.seek(SeekFrom::Start(offset)).await?;
                f.read_exact(&mut buf[..n]).await?;
                if valid(index, i as u32, &buf[..n]) {
                    self.write(i as u32, &buf[..n]).await?;
                    p.reused += n as u64;
                    if i % 16 == 0 {
                        tx.send(p.update("checking saved pieces")).await?;
                    }
                    continue;
                }
            }
            needed.push_back(i as u32);
        }
        Ok(needed)
    }
    async fn write(&mut self, i: u32, data: &[u8]) -> Result<()> {
        self.data
            .seek(SeekFrom::Start(u64::from(i) * self.layout.piece_bytes()))
            .await?;
        self.data.write_all(data).await?;
        self.data.flush().await?;
        // A Tokio flush only finishes pending writes; allocation or I/O
        // errors may still be reported at sync. Never credit a newly verified
        // piece before the filesystem acknowledges its data and checkpoint.
        self.data.sync_data().await?;
        self.mark_persisted(i).await
    }

    async fn mark_persisted(&mut self, i: u32) -> Result<()> {
        self.map.seek(SeekFrom::Start(i.into())).await?;
        self.map.write_all(&[1]).await?;
        self.map.flush().await?;
        self.map.sync_data().await?;
        // A restart still rehashes every marked piece. A file sync is not
        // a guarantee about a device's power-loss behavior or directory entry.
        Ok(())
    }
    async fn commit(
        mut self,
        store: &Store,
        c: &Content,
        keep_part: bool,
        model_payload: bool,
    ) -> Result<()> {
        self.data.sync_all().await?;
        self.data.seek(SeekFrom::Start(0)).await?;
        let digest = format!("sha256:{:x}", hash_file(&mut self.data).await?.finalize());
        if digest != c.digest {
            return Err(
                crate::diagnostics::DeploymentCode::Integrity.error("final model SHA-256 mismatch")
            );
        }
        // A valid checksum can pin invalid GGUF bytes. Never publish a
        // malformed, split or HTML model into the finished blob namespace.
        // Engine archives and reviewed data-only files use a separate
        // isolated cache and their own exact structural verification.
        if model_payload {
            verify_gguf_payload(&self.part).await?;
        }
        let _guard = store.writes.lock().await;
        store.require_worker_weight_mutable(&c.digest)?;
        // Windows rename/delete must not race with a retained Tokio file handle.
        // into_std waits for pending blocking I/O before the handle is closed.
        drop(self.data.into_std().await);
        drop(self.map.into_std().await);
        if keep_part {
            // A Windows owner-private engine directory is pinned without
            // write/delete sharing. Keep the already verified content under
            // its stable partial name; the engine adapter rehashes it before
            // use or export. Never relax the directory guard for a rename.
            return Ok(());
        }
        fs::rename(&self.part, &self.final_path)
            .await
            .context("publish verified P2P content")?;
        let _ = fs::remove_file(&self.map_path).await;
        if self.layout.is_legacy() {
            let _ = fs::remove_file(self.final_path.with_extension("partial")).await;
        }
        Ok(())
    }
}

async fn verify_gguf_payload(path: &std::path::Path) -> Result<()> {
    let path = path.to_owned();
    match tokio::task::spawn_blocking(move || crate::store::inspect(&path)).await? {
        Ok(_) => Ok(()),
        Err(error)
            if error.downcast_ref::<std::io::Error>().is_some_and(|io| {
                !matches!(
                    io.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::InvalidData
                )
            }) =>
        {
            Err(error)
        }
        Err(_) => Err(crate::diagnostics::DeploymentCode::Integrity
            .error("verified bytes are not a supported complete GGUF")),
    }
}

async fn cached(path: &std::path::Path, c: &Content) -> Result<bool> {
    let Some(file) = cache_file::open_read(path)? else {
        return Ok(false);
    };
    let mut file = File::from_std(file);
    if file.metadata().await?.len() != c.size
        || format!("sha256:{:x}", hash_file(&mut file).await?.finalize()) != c.digest
    {
        return Ok(false);
    }
    // run() holds the per-digest transfer lock. A local import can finish
    // while a previous network transfer is interrupted, leaving both formats.
    if c.layout.is_legacy() {
        for ext in ["partial", "swarm.part", "swarm.map", "swarm.hashes"] {
            let _ = fs::remove_file(path.with_extension(ext)).await;
        }
    }
    Ok(true)
}

fn valid(index: &[u8], i: u32, bytes: &[u8]) -> bool {
    let pos = i as usize * 32;
    index.get(pos..pos + 32) == Some(&Sha256::digest(bytes)[..])
}

// Recompute eligibility from the real in-flight stream count whenever
// discovery changes the swarm. A queued spare slot must never outlive its
// allocation and accidentally turn a slow peer into the dominant sender.
struct SenderSlot {
    seed: bool,
    layout: PieceLayout,
    active: usize,
    attempted: bool,
    bad: bool,
    serial: bool,
    serial_direct_streak: u8,
    direct_now: bool,
    verified_direct: bool,
    capacity_limit: usize,
    capacity_generation: u64,
    epoch: u32,
    consecutive_interruptions: u8,
    total_interruptions: u8,
    sampled_route: SampledRoute,
    score_generation: u64,
    verified_cost: Option<VerifiedCost>,
    preference_bypasses: u8,
}

const MAX_CONSECUTIVE_INTERRUPTION_RETRIES: u8 = 3;
const MAX_TOTAL_INTERRUPTION_RETRIES: u8 = 24;
// An interrupted peer starts serial. Only consecutive, complete and fast
// verified direct pieces on the current capacity generation earn the right
// to leave recovery. 4 MiB / 8s = 0.5 MiB/s, not a WAN throughput claim.

// A 4 MiB piece within 20s demonstrates >= 204.8 KiB/s application
// goodput for that request. A 60s piece signals a conservative backoff
// well before the existing 180s body deadline. These are local scheduling
// observations, not a wire-rate or route guarantee.
const PIECE_RAMP_TIME: Duration = Duration::from_secs(20);
const PIECE_BACKOFF_TIME: Duration = Duration::from_secs(60);

// Full-piece application cost after pacing, never RTT, raw bytes or ACKs.
// Keep the completed score fresh for 120s; do not count the time spent
// receiving the next verified piece as idle history. Bound even continuous
// observations to 300s so an arbitrarily old cost cannot be revived.
const SOURCE_SCORE_MAX_AGE: Duration = Duration::from_secs(120);
const SOURCE_SCORE_HISTORY_MAX_AGE: Duration = Duration::from_secs(300);
const SOURCE_PREFERENCE_BYPASSES: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SampledRoute {
    Direct,
    Relay,
    Unknown,
}

impl SampledRoute {
    fn from_sample(route: &str) -> Self {
        match route {
            "direct" => Self::Direct,
            "relay" => Self::Relay,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy)]
struct VerifiedCost {
    mean_ms: u64,
    observations: u8,
    last: Instant,
}

#[derive(Clone, Copy)]
struct CapacityProbe {
    generation: u64,
    limit: usize,
    allocated: Instant,
    score_generation: u64,
    wire_started: Option<Instant>,
}

impl SenderSlot {
    fn new(seed: bool) -> Self {
        Self {
            seed,
            layout: PieceLayout::Legacy4MiB,
            active: 0,
            attempted: false,
            bad: false,
            serial: false,
            serial_direct_streak: 0,
            direct_now: false,
            verified_direct: false,
            capacity_limit: 1,
            capacity_generation: 0,
            epoch: 0,
            consecutive_interruptions: 0,
            total_interruptions: 0,
            sampled_route: SampledRoute::Unknown,
            score_generation: 0,
            verified_cost: None,
            preference_bypasses: 0,
        }
    }

    fn for_source(source: &Source, layout: PieceLayout) -> Self {
        let mut slot = Self::new(matches!(source, Source::Seed { .. }));
        slot.layout = layout;
        slot
    }

    // A route change invalidates the capacity observation; stale in-flight
    // pieces may still verify but must not re-expand a newly migrated path.
    fn reset_capacity(&mut self) {
        self.capacity_limit = 1;
        self.serial_direct_streak = 0;
        self.capacity_generation = self.capacity_generation.wrapping_add(1);
        self.verified_direct = false;
    }

    fn observe_route(&mut self, route: &str) {
        let sample = SampledRoute::from_sample(route);
        if sample != self.sampled_route {
            self.sampled_route = sample;
            self.serial_direct_streak = 0;
            self.reset_score();
        }
        let direct = sample == SampledRoute::Direct;
        if !direct && self.direct_now {
            self.reset_capacity();
        }
        self.direct_now = direct;
        if !direct {
            self.verified_direct = false;
        }
    }

    fn capacity_probe(&self) -> CapacityProbe {
        CapacityProbe {
            generation: self.capacity_generation,
            limit: self.capacity_limit,
            allocated: Instant::now(),
            score_generation: self.score_generation,
            wire_started: None,
        }
    }

    // A verified full piece sampled direct is necessary but insufficient for
    // aggressive parallelism. Ramp one slot at a time as distinct allocations
    // at the current limit prove useful goodput. Slow verified responses make
    // the next request serial; older completions cannot undo that decision.
    fn observe_verified_piece(
        &mut self,
        route: &str,
        probe: CapacityProbe,
        elapsed: Duration,
        bytes: u64,
        parallel: usize,
    ) {
        self.observe_route(route);
        if !self.seed
            || self.bad
            || !self.direct_now
            || probe.generation != self.capacity_generation
        {
            return;
        }
        if self.serial {
            // Do not let a tail, slow piece, stale generation or stale
            // parallel completion count towards recovery. A verified serial
            // request must have drained before considering the next ramp.
            if self.active == 0
                && bytes == self.layout.piece_bytes()
                && elapsed <= Duration::from_millis(self.layout.recovery_piece_ms())
            {
                self.serial_direct_streak = self.serial_direct_streak.saturating_add(1);
                if u32::from(self.serial_direct_streak) >= self.layout.recovery_pieces() {
                    self.serial = false;
                    self.reset_capacity();
                    // The next distinct verified direct allocation must
                    // still demonstrate useful goodput before expansion.
                }
            } else {
                self.serial_direct_streak = 0;
            }
            return;
        }
        let scale = (PIECE / self.layout.piece_bytes()) as u32;
        if elapsed >= PIECE_BACKOFF_TIME / scale {
            self.reset_capacity();
            return;
        }
        if bytes == self.layout.piece_bytes()
            && elapsed <= PIECE_RAMP_TIME / scale
            && probe.limit == self.capacity_limit
        {
            self.verified_direct = true;
            self.capacity_limit = (self.capacity_limit + 1).min(parallel.max(1));
        }
    }

    fn reset_score(&mut self) {
        self.verified_cost = None;
        self.score_generation = self.score_generation.wrapping_add(1);
        self.preference_bypasses = 0;
    }

    fn observe_verified_cost(
        &mut self,
        probe: CapacityProbe,
        elapsed: Duration,
        bytes: u64,
        now: Instant,
    ) {
        if !self.seed
            || self.bad
            || self.sampled_route == SampledRoute::Unknown
            || probe.score_generation != self.score_generation
            || bytes != self.layout.piece_bytes()
        {
            return;
        }
        let ms = elapsed.as_millis().clamp(1, u64::MAX as u128) as u64;
        self.verified_cost = Some(match self.verified_cost {
            Some(old)
                if now.saturating_duration_since(old.last) <= SOURCE_SCORE_HISTORY_MAX_AGE
                    && now
                        .saturating_duration_since(old.last)
                        .saturating_sub(elapsed)
                        <= SOURCE_SCORE_MAX_AGE =>
            {
                VerifiedCost {
                    mean_ms: ((u128::from(old.mean_ms) * 3 + u128::from(ms)) / 4) as u64,
                    observations: old.observations.saturating_add(1),
                    last: now,
                }
            }
            _ => VerifiedCost {
                mean_ms: ms,
                observations: 1,
                last: now,
            },
        });
    }

    fn fresh_cost(&self, now: Instant) -> Option<u64> {
        if !self.seed || self.bad || self.sampled_route == SampledRoute::Unknown {
            return None;
        }
        self.verified_cost
            .filter(|cost| {
                cost.observations >= 2
                    && now.saturating_duration_since(cost.last) <= SOURCE_SCORE_MAX_AGE
            })
            .map(|cost| cost.mean_ms)
    }

    fn can_expand(&self) -> bool {
        self.seed
            && !self.bad
            && !self.serial
            && self.direct_now
            && self.verified_direct
            && self.active < self.capacity_limit
    }

    fn start(&mut self) -> u32 {
        self.active += 1;
        self.attempted = true;
        self.preference_bypasses = 0;
        self.epoch
    }

    fn success(&mut self, epoch: u32) {
        if epoch == self.epoch {
            self.consecutive_interruptions = 0;
        }
    }

    fn failure(&mut self, epoch: u32, recoverable: bool) -> PeerRetryDisposition {
        // A failed observation or old epoch cannot preserve an attractive
        // stale score; successful new pieces must earn it again.
        self.reset_score();
        if self.bad {
            return PeerRetryDisposition::AlreadyRetired;
        }
        if !self.seed || !recoverable {
            self.bad = true;
            return PeerRetryDisposition::RetiredNonrecoverable;
        }
        // Failed streams launched before serial recovery must not immediately
        // exhaust its retry budget. They still count in transfer diagnostics.
        if epoch != self.epoch {
            return PeerRetryDisposition::OldEpochIgnored;
        }
        // Charge the first interruption of each recovery episode against the
        // same lifetime budget. Fast recovery must never replenish it.
        self.total_interruptions = self.total_interruptions.saturating_add(1);
        self.serial_direct_streak = 0;
        if self.total_interruptions >= MAX_TOTAL_INTERRUPTION_RETRIES {
            self.bad = true;
            return PeerRetryDisposition::RetiredLifetimeBudget;
        }
        if !self.serial {
            self.serial = true;
            self.reset_capacity();
            self.epoch = self.epoch.wrapping_add(1);
            return PeerRetryDisposition::SerialRecoveryStarted;
        }
        self.consecutive_interruptions += 1;
        if self.consecutive_interruptions >= MAX_CONSECUTIVE_INTERRUPTION_RETRIES {
            self.bad = true;
            PeerRetryDisposition::RetiredConsecutiveBudget
        } else {
            PeerRetryDisposition::SerialRetry
        }
    }
}

fn next_source(slots: &[SenderSlot], cursor: usize, allow_extra: bool) -> Option<usize> {
    let ordered = (0..slots.len()).map(|offset| (cursor + offset) % slots.len());
    let idle = |&i: &usize| !slots[i].bad && slots[i].active == 0;
    // A newly verified sender gets an opportunity before redundant streams.
    ordered
        .clone()
        .find(|&i| idle(&i) && !slots[i].attempted)
        .or_else(|| ordered.clone().find(idle))
        .or_else(|| {
            if allow_extra {
                ordered
                    .filter(|&i| slots[i].can_expand())
                    .min_by_key(|&i| slots[i].active)
            } else {
                None
            }
        })
}

// Preserve the existing cold-source opportunity, registry behavior, global
// stream cap, and direct-only expansion. Only prefer another idle, already
// authorized peer when both have fresh full-piece observations and the
// candidate is at least 1.5x faster. Bounded bypasses guarantee exploration.
fn ranked_next_source(
    slots: &mut [SenderSlot],
    cursor: usize,
    allow_extra: bool,
    now: Instant,
) -> Option<(usize, bool)> {
    let fallback = next_source(slots, cursor, allow_extra)?;
    let base = &slots[fallback];
    if base.active != 0 || !base.attempted || base.preference_bypasses >= SOURCE_PREFERENCE_BYPASSES
    {
        return Some((fallback, false));
    }
    let Some(base_cost) = base.fresh_cost(now) else {
        return Some((fallback, false));
    };
    let best = (0..slots.len())
        .map(|offset| (cursor + offset) % slots.len())
        .filter(|&i| i != fallback && slots[i].active == 0 && slots[i].attempted)
        .filter_map(|i| slots[i].fresh_cost(now).map(|cost| (i, cost)))
        .min_by_key(|&(_, cost)| cost);
    if let Some((other, cost)) = best
        && u128::from(cost) * 3 <= u128::from(base_cost) * 2
    {
        slots[fallback].preference_bypasses += 1;
        return Some((other, true));
    }
    Some((fallback, false))
}

struct PieceJob<'a> {
    shared: &'a Shared,
    content: &'a Content,
    index: &'a [u8],
    tx: &'a Sender<Value>,
    phases: &'a TransferPhases,
    // Only independently pinned model receives need the first-edition
    // interactive no-progress heartbeat. Other engineering probes keep
    // their existing transfer framing and long body deadline.
    report_stall: bool,
}

impl PieceJob<'_> {
    async fn read(
        &self,
        src: usize,
        epoch: u32,
        source: Arc<Source>,
        i: u32,
        mut probe: CapacityProbe,
    ) -> (usize, u32, u32, CapacityProbe, Result<Vec<u8>>) {
        let task = async {
            let (offset, n) = self.content.span(i)?;
            self.shared.down.pace(n as u64).await;
            probe.wire_started = Some(Instant::now());
            let _request = match source.as_ref() {
                Source::Seed { attempt, .. } => Some(self.phases.begin_peer_piece(*attempt)),
                Source::Registry(_) => None,
            };
            let data = source.read(i, offset, n, self.phases).await?;
            if !valid(self.index, i, &data) {
                return Err(
                    crate::diagnostics::DeploymentCode::Integrity.error("piece checksum mismatch")
                );
            }
            Ok(data)
        };
        let result = task.await;
        if let Err(error) = &result
            && error.downcast_ref::<PeerPieceBodyDeadline>().is_some()
        {
            self.phases.peer_piece_body_deadline();
        }
        (src, epoch, i, probe, result)
    }

    async fn run(
        &self,
        partial: &mut Partial,
        p: &mut Progress,
        sources: Vec<Source>,
        mut discovery: impl Stream<Item = Result<Source>> + Unpin,
        discovery_deadline: Instant,
    ) -> Result<()> {
        let mut tasks = partial.resume(self.content, self.index, p, self.tx).await?;
        self.phases.cache_scan_complete();
        let mut sources: Vec<_> = sources.into_iter().map(Arc::new).collect();
        let mut slots: Vec<_> = sources
            .iter()
            .map(|s| SenderSlot::for_source(s.as_ref(), self.content.layout))
            .collect();
        let mut cursor = 0;
        let mut discovering = true;
        // Start one real piece immediately. Leave spare streams free for only
        // a short grace while other handshakes progress, never delay first
        // useful transfer or wait the entire discovery deadline for extras.
        let spare_grace = Instant::now() + Duration::from_millis(750);
        let mut inflight = FuturesUnordered::new();
        // Piece -> (original sender, deadline to try one independent sender,
        // outstanding attempts). A late copy never counts twice.
        let mut pending = BTreeMap::new();
        let mut proven = HashSet::new();
        let parallel = self.shared.parallelism;
        self.tx
            .send(p.update("downloading verified pieces"))
            .await?;
        let mut last_error = None;
        let mut next_observation = Instant::now() + Duration::from_secs(4);
        // With parallelism=1 the ordinary tail hedge cannot run. A peer
        // emitting PENDING or slow raw payload can otherwise occupy the one
        // stream for minutes even though another authorized peer has already
        // proved the same piece table. Keep the cap strictly at one, cancel
        // the old read before requesting the same piece on a verified alternate.
        let serial_handoff_enabled =
            self.report_stall && parallel == 1 && self.shared.down.rate == 0;
        let mut handed_off = HashSet::new();
        let mut serial_preferred: Option<usize> = None;
        const MAX_SERIAL_HANDOFFS: u32 = 8;
        loop {
            while inflight.len() < parallel && !tasks.is_empty() {
                let allow_extra = !discovering || Instant::now() >= spare_grace;
                for (slot, source) in slots.iter_mut().zip(&sources) {
                    if let Source::Seed { peer, .. } = source.as_ref() {
                        slot.observe_route(&peer.route());
                    }
                }
                let selected = serial_preferred
                    .filter(|&i| {
                        slots
                            .get(i)
                            .is_some_and(|s| s.seed && !s.bad && s.active == 0)
                    })
                    .map(|i| (i, false))
                    .or_else(|| {
                        ranked_next_source(&mut slots, cursor, allow_extra, Instant::now())
                    });
                let Some((src, preferred)) = selected else {
                    break;
                };
                if let Some(i) = tasks.pop_front() {
                    if preferred {
                        p.preferred_source_choices = p.preferred_source_choices.saturating_add(1);
                    }
                    let epoch = slots[src].start();
                    cursor = (src + 1) % slots.len();
                    pending.insert(i, (src, Some(Instant::now() + Duration::from_secs(3)), 1u8));
                    let probe = slots[src].capacity_probe();
                    inflight.push(self.read(src, epoch, Arc::clone(&sources[src]), i, probe));
                }
            }
            if (pending.is_empty() && tasks.is_empty()) || (inflight.is_empty() && !discovering) {
                break;
            }
            // Race a slow tail using an otherwise idle sender. Independently
            // pinned receives can use a peer that already proved the exact
            // piece table, even if no piece from it has completed yet.
            // Do not bypass an intentional receiver cap.
            let hedge =
                if tasks.is_empty() && self.shared.down.rate == 0 && inflight.len() < parallel {
                    pending
                        .iter()
                        .filter_map(|(&i, &(source, deadline, _))| {
                            let when = deadline?;
                            let slot = slots
                                .iter()
                                .enumerate()
                                .find(|(id, state)| {
                                    *id != source
                                        && !state.bad
                                        && state.active == 0
                                        && (proven.contains(id)
                                            || (self.report_stall && state.seed))
                                })
                                .map(|(id, _)| id)?;
                            Some((when, i, slot))
                        })
                        .min()
                } else {
                    None
                };
            // Each missing piece may be strategically switched once, at
            // most eight times per acquisition. This avoids livelock if both
            // sources are slow; the normal failure/timeout budgets remain.
            // No switch without an already authenticated and table-verified
            // idle alternate; no new peer discovery/relay/origin permission.
            let serial_handoff = if serial_handoff_enabled
                && inflight.len() == 1
                && pending.len() == 1
                && p.serial_source_handoffs < MAX_SERIAL_HANDOFFS
            {
                pending
                    .iter()
                    .next()
                    .and_then(|(&piece, &(source, deadline, attempts))| {
                        let when = deadline? + Duration::from_secs(27);
                        if attempts != 1
                            || handed_off.contains(&piece)
                            || !slots[source].seed
                            || slots[source].active != 1
                        {
                            return None;
                        }
                        slots
                            .iter()
                            .enumerate()
                            .filter(|(i, slot)| {
                                *i != source && slot.seed && !slot.bad && slot.active == 0
                            })
                            .min_by_key(|(_, slot)| {
                                slot.fresh_cost(Instant::now()).unwrap_or(u64::MAX)
                            })
                            .map(|(other, _)| (when, piece, source, other))
                    })
            } else {
                None
            };
            let waiting_for_spare = !tasks.is_empty()
                && inflight.len() < parallel
                && discovering
                && Instant::now() < spare_grace
                && slots.iter().any(|s| s.seed && !s.bad);
            // Discovery and useful transfer progress share the original bounded
            // deadline. A late valid peer can join without delaying the first
            // sender or restarting a receiver, and fresh peers get the next
            // freed slot before spare streams from existing sources.
            let next = tokio::select! {
                result = timeout_at(discovery_deadline, discovery.next()), if discovering => {
                    match result {
                        Ok(Some(Ok(source))) => {
                            slots.push(SenderSlot::for_source(&source, self.content.layout));
                            sources.push(Arc::new(source));
                        }
                        Ok(Some(Err(_))) => {
                            p.retries += 1;
                        }
                        Ok(None) | Err(_) => discovering = false,
                    }
                    continue;
                }
                next = inflight.next(), if !inflight.is_empty() => next,
                () = sleep_until(next_observation), if self.report_stall => {
                    // This advances time, not bytes or source health. Even
                    // when a pending peer body makes no progress, a browser
                    // stream sees a fresh, truthful elapsed-gap observation.
                    next_observation = Instant::now() + Duration::from_secs(4);
                    self.tx.send(p.update("downloading verified pieces")).await?;
                    continue;
                }
                () = sleep_until(spare_grace), if waiting_for_spare => continue,
                () = async {
                    if let Some((when, _, _, _)) = serial_handoff {
                        sleep_until(when).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let (_, piece, source, other) = serial_handoff.context("lost serial alternate decision")?;
                    // Dropping the single in-flight future terminates its
                    // pending receive. Do not count unfinished raw bytes,
                    // mutate the partial map, or represent a deliberate
                    // switch as an observed remote transport failure.
                    ensure!(inflight.len()==1 && slots[source].active==1, "invalid single-stream handoff");
                    inflight = FuturesUnordered::new();
                    slots[source].active = 0;
                    slots[source].reset_capacity();
                    slots[source].reset_score();
                    pending.remove(&piece).context("lost serial handoff piece")?;
                    handed_off.insert(piece);
                    tasks.push_front(piece);
                    serial_preferred = Some(other);
                    cursor = other;
                    p.retries += 1;
                    p.record_serial_handoff();
                    self.tx.send(p.update("switching stalled serial peer to verified alternate")).await?;
                    continue;
                }
                () = async {
                    if let Some((when, _, _)) = hedge {
                        sleep_until(when).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let (_, i, other) = hedge.context("lost backup deadline")?;
                    let epoch = slots[other].start();
                    let task = pending.get_mut(&i).context("lost backup piece")?;
                    task.1 = None;
                    task.2 += 1;
                    p.hedges += 1;
                    let probe = slots[other].capacity_probe();
                    inflight.push(self.read(other, epoch, Arc::clone(&sources[other]), i, probe));
                    continue;
                }
            };
            let (src, epoch, i, probe, result) = next.context("missing piece response")?;
            slots[src].active = slots[src]
                .active
                .checked_sub(1)
                .context("sender accounting underflow")?;
            let Some(task) = pending.get_mut(&i) else {
                continue;
            };
            task.2 -= 1;
            match result {
                Ok(data) => {
                    slots[src].success(epoch);
                    pending.remove(&i);
                    proven.insert(src);
                    partial.write(i, &data).await?;
                    let n = data.len() as u64;
                    match sources[src].as_ref() {
                        Source::Seed {
                            peer, id, attempt, ..
                        } => {
                            self.shared.stats.downloaded.fetch_add(n, Ordering::Relaxed);
                            let route = peer.route();
                            slots[src].observe_verified_piece(
                                &route,
                                probe,
                                probe.allocated.elapsed(),
                                n,
                                parallel,
                            );
                            if let Some(wire_started) = probe.wire_started {
                                let now = Instant::now();
                                slots[src].observe_verified_cost(
                                    probe,
                                    now.saturating_duration_since(wire_started),
                                    n,
                                    now,
                                );
                            }
                            self.phases.peer_recovery_success(
                                *attempt,
                                slots[src].consecutive_interruptions,
                                slots[src].total_interruptions,
                            );
                            p.record_peer(id.clone(), *attempt, &route, n);
                        }
                        Source::Registry(_) => p.origin += n,
                    }
                    self.tx
                        .send(p.update("downloading verified pieces"))
                        .await?;
                }
                Err(e) => {
                    if serial_preferred == Some(src) {
                        serial_preferred = None;
                    }
                    let retryable = e.downcast_ref::<RecoverablePeerStream>().is_some();
                    let disposition = slots[src].failure(epoch, retryable);
                    if let Source::Seed { attempt, .. } = sources[src].as_ref() {
                        self.phases.peer_recovery_failure(
                            *attempt,
                            retryable,
                            e.downcast_ref::<PeerPieceBodyDeadline>().is_some(),
                            disposition,
                            slots[src].consecutive_interruptions,
                            slots[src].total_interruptions,
                        );
                    }
                    last_error = Some(e);
                    if task.2 == 0 {
                        pending.remove(&i);
                        tasks.push_front(i);
                    }
                    p.retries += 1;
                    let status = if retryable && !slots[src].bad {
                        "retrying interrupted peer stream serially"
                    } else {
                        "retrying piece on another source"
                    };
                    self.tx.send(p.update(status)).await?;
                }
            }
        }
        if !tasks.is_empty() {
            let error = last_error.unwrap_or_else(|| anyhow::anyhow!("no available sources"));
            // For a peer-only receive, exhausted connections are an observed
            // availability failure, not evidence of authorization expiry.
            // Keep a source's typed refusal or integrity cause if supplied.
            if sources
                .iter()
                .all(|s| matches!(s.as_ref(), Source::Seed { .. }))
                && error.downcast_ref::<RecoverablePeerStream>().is_some()
                && crate::diagnostics::DeploymentCode::typed(&error).is_none()
            {
                return Err(crate::diagnostics::DeploymentCode::SourcesExhausted
                    .error("no healthy source for remaining pieces"));
            }
            return Err(error).context("no healthy source for remaining pieces");
        }
        Ok(())
    }
}

/// The local resource transfer identity survives a process restart, a new
/// authorization or a different piece table for the same independently
/// pinned bytes. It is not an account, a device identity or a bearer grant,
/// and never permits any transfer without a current valid source.
async fn local_resource_task(store: &Store, c: &Content) -> Result<String> {
    let path = store.path(&c.digest)?.with_extension("swarm.task");
    let seed = match fs::symlink_metadata(&path).await {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_file() && meta.len() == 32,
                "invalid local resource task record; retain cache and check local state"
            );
            // Reopen without following a substituted link or blocking on
            // a FIFO. Read only the exact checked, bounded ordinary handle.
            let path = path.clone();
            tokio::task::spawn_blocking(move || -> Result<String> {
                use std::io::Read;
                let file = cache_file::open_read(&path)?
                    .context("local resource task record disappeared")?;
                let m = file.metadata()?;
                ensure!(
                    m.is_file() && m.len() == 32,
                    "invalid local resource task record"
                );
                let mut data = Vec::new();
                file.take(33).read_to_end(&mut data)?;
                ensure!(
                    data.len() == 32
                        && data
                            .iter()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "invalid local resource task record; retain cache and check local state"
                );
                Ok(String::from_utf8(data)?)
            })
            .await??
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut bytes = [0; 16];
            getrandom::fill(&mut bytes)
                .map_err(|_| anyhow::anyhow!("local task identity unavailable"))?;
            let seed = hex::encode(bytes);
            // Caller holds the digest lock; atomic write also keeps a crash
            // from publishing a partially initialized identity.
            super::atomic_write(&path, seed.as_bytes()).await?;
            seed
        }
        Err(e) => return Err(e.into()),
    };
    // Export only a domain-separated local identifier, not the raw contents
    // of any on-disk record or an identity usable for authorizing a source.
    let mut h = Sha256::new();
    h.update(b"burncloud-local-resource-task-v1\0");
    h.update(c.digest.as_bytes());
    h.update(c.size.to_be_bytes());
    h.update(seed.as_bytes());
    Ok(hex::encode(h.finalize()))
}

struct LockedTransfer<'a> {
    _guard: &'a std::fs::File,
    resource_task_id: Option<&'a str>,
    independently_pinned_receive: bool,
    stage: Option<&'a mut ModelReceiveStage>,
}
impl LockedTransfer<'_> {
    fn enter(&mut self, stage: ModelReceiveStage) {
        if let Some(value) = self.stage.as_deref_mut() {
            *value = stage;
        }
    }
}

/// The terminal API receipt carries exactly the verified accounting for its
/// own request. Only numeric observations, the already-known catalog pin,
/// alias and opaque local task ID leave the progress object. Never copy source
/// identifiers, raw errors or peer addresses into this projection.
fn pinned_model_accounting(
    observed: &Value,
    model: &str,
    digest: &str,
    bytes: u64,
    task: &str,
) -> Result<Value> {
    ensure!(
        observed["status"] == "success"
            && observed["model"] == model
            && observed["digest"] == digest
            && observed["total"] == bytes
            && observed["completed"] == bytes
            && observed["local_resource_task_id"] == task
            && task.len() == 64
            && task
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "invalid owned model transfer identity"
    );
    let number = |key: &str| {
        observed[key]
            .as_u64()
            .context("invalid owned model transfer accounting")
    };
    let peer = number("peer_bytes")?;
    let reused = number("reused_bytes")?;
    let origin = number("origin_bytes")?;
    ensure!(
        origin == 0 && peer.checked_add(reused) == Some(bytes),
        "invalid pinned model transfer byte accounting"
    );
    Ok(
        json!({"schema":1,"model":model,"digest":digest,"total":bytes,"completed":bytes,
        "local_resource_task_id":task,"peer_bytes":peer,"origin_bytes":origin,"reused_bytes":reused,
        "elapsed_ms":number("elapsed_ms")?,"speed_bps":number("speed_bps")?}),
    )
}

pub(super) struct ReceivedModel {
    pub(super) model: Model,
    pub(super) lock: std::fs::File,
    content: Content,
    resource_task_id: Option<String>,
    pub(super) accounting: Option<Value>,
}

// Keep newly introduced ordinary preflight state outside the main transfer
// future. The authenticated resource receiver continues to call receive_model.
async fn require_ordinary_fetch_pin(
    store: &Store,
    links: &Value,
    pin: Option<(&str, u64)>,
) -> Result<()> {
    if let Some((digest, _)) = pin {
        return store.require_ordinary_blob_association(digest).await;
    }
    let digest = tickets(links)?
        .into_iter()
        .next()
        .context("fetch needs a trusted ticket")?
        .content
        .digest;
    store.require_ordinary_blob_association(&digest).await
}

impl Network {
    pub async fn fetch(
        &self,
        store: &Store,
        name: &str,
        links: &Value,
        replace: bool,
        pin: Option<(&str, u64)>,
        tx: Sender<Value>,
    ) -> Result<()> {
        require_ordinary_fetch_pin(store, links, pin).await?;
        Box::pin(self.fetch_after_ordinary_preflight(store, name, links, replace, pin, tx)).await
    }

    async fn fetch_after_ordinary_preflight(
        &self,
        store: &Store,
        name: &str,
        links: &Value,
        replace: bool,
        pin: Option<(&str, u64)>,
        tx: Sender<Value>,
    ) -> Result<()> {
        let ReceivedModel {
            model,
            lock: _lock,
            content: c,
            resource_task_id,
            accounting,
        } = self
            .receive_model(store, name, links, replace, pin, &tx)
            .await?;
        let mut stage = ModelReceiveStage::Registration;
        let result: Result<()> = async {
            tx.send(json!({"status":"writing manifest"})).await?;
            let name = model.name.clone();
            store.put_checked(model, replace).await?;
            let auto_seed = if pin.is_some() {
                self.auto_seed_verified(store, &name, &c.digest).await
            } else {
                "not-independently-pinned"
            };
            stage = ModelReceiveStage::Receipt;
            let mut receipt = json!({"status":"success","digest":c.digest,"bytes":c.size,
                "independent_pin_verified":pin.is_some(),"auto_seed":auto_seed,
                "local_resource_task_id":resource_task_id});
            if let Some(accounting) = accounting {
                receipt["transfer_accounting"] = accounting;
            }
            tx.send(receipt).await?;
            Ok(())
        }
        .await;
        if let Some(id) = resource_task_id.as_deref() {
            match &result {
                Ok(()) => self.service.0.stats.clear_model_failure(id),
                Err(error) => {
                    self.service
                        .0
                        .stats
                        .record_model_failure(id, stage, error, tx.is_closed())
                }
            }
        }
        result
    }

    /// The verified bytes and digest lock are returned without publishing
    /// a model manifest or enabling sharing. A resource-authority adapter
    /// can stage a new manifest and make its final status check separately.
    pub(super) async fn receive_model(
        &self,
        store: &Store,
        name: &str,
        links: &Value,
        replace: bool,
        pin: Option<(&str, u64)>,
        tx: &Sender<Value>,
    ) -> Result<ReceivedModel> {
        let list = tickets(links)?;
        if let Some((digest, size)) = pin {
            super::raw(digest)?;
            ensure!((24..=1 << 40).contains(&size), "invalid expected GGUF size");
            ensure!(
                !list.is_empty()
                    && list
                        .iter()
                        .all(|t| t.content.digest == digest && t.content.size == size),
                "peer ticket does not match independent GGUF pin"
            );
        }
        let c = list
            .first()
            .context("fetch needs a trusted ticket")?
            .content
            .clone();
        ensure!(
            c.layout.is_legacy()
                || (pin.is_some()
                    && self.service.0.receive_only
                    && !self.service.0.relay
                    && !self.service.0.isolated_engine),
            "experimental geometry requires an independently pinned receive-direct model fetch"
        );
        let mut m = Model {
            name: crate::store::normalize(name)?,
            size: c.size,
            digest: c.digest.clone(),
            ..Model::default()
        };
        // The digest lock must cover destination preflight, all peer I/O,
        // verified manifest commit and the terminal response. Otherwise a
        // duplicate can enter the gap between publication and registration,
        // reopen a live source and compete for the same installation.
        ensure!(
            list.iter().all(|t| t.content == c),
            "all tickets must pin the same model and piece table"
        );
        self.service.0.require()?;
        store.require_unsupported_pin(&c.digest)?;
        let lock = store.transfer_lock(&c.digest)?;
        store.check_destination(&m.name, replace).await?;
        let resource_task_id = if pin.is_some() {
            Some(local_resource_task(store, &c).await?)
        } else {
            None
        };
        let mut stage = ModelReceiveStage::Preflight;
        let result: Result<Option<Value>> = async {
            let observed = self
                .run_with_lock(
                    store,
                    &m,
                    list,
                    None,
                    tx,
                    LockedTransfer {
                        _guard: &lock,
                        resource_task_id: resource_task_id.as_deref(),
                        independently_pinned_receive: pin.is_some(),
                        stage: Some(&mut stage),
                    },
                )
                .await?;
            // Bind the final receipt to this exact owned transfer, not the
            // network-wide last-progress slot, which a distinct weight can
            // overwrite while this manifest is being committed.
            let accounting = resource_task_id
                .as_deref()
                .map(|id| pinned_model_accounting(&observed, &m.name, &c.digest, c.size, id))
                .transpose()?;
            Ok(accounting)
        }
        .await;
        let accounting = match result {
            Ok(accounting) => accounting,
            Err(error) => {
                if let Some(id) = resource_task_id.as_deref() {
                    self.service
                        .0
                        .stats
                        .record_model_failure(id, stage, &error, tx.is_closed());
                }
                return Err(error);
            }
        };
        crate::starter_notice::fill_if_empty(&mut m.license, &m.digest, m.size);
        Ok(ReceivedModel {
            model: m,
            lock,
            content: c,
            resource_task_id,
            accounting,
        })
    }

    /// Pinned executable archive transfer, without registering a model.
    /// Only the official catalog supplies digest and size; tickets never
    /// become the final authority on executable bytes.
    #[cfg(feature = "inference")]
    pub(crate) async fn fetch_engine_archive(
        &self,
        store: &Store,
        expected_digest: &str,
        expected_size: u64,
        name: &str,
        links: &Value,
        tx: &Sender<Value>,
    ) -> Result<()> {
        let list = tickets(links)?;
        ensure!(
            self.service.0.isolated_engine && self.service.0.receive_only,
            "official archive reception requires its separate receive-only cache"
        );
        ensure!(
            !list.is_empty()
                && list.iter().all(|t| t.content.layout.is_legacy()
                    && t.content.digest == expected_digest
                    && t.content.size == expected_size),
            "peer ticket does not match selected official archive"
        );
        // Model struct is only the existing progress label. No model catalog
        // or GGUF validation/manifest is touched on this path.
        let label = Model {
            name: name.to_owned(),
            size: expected_size,
            digest: expected_digest.to_owned(),
            ..Model::default()
        };
        // Separate receipt stays archive-only; the pinned scheduler may
        // report a verified-byte stall and switch to an already authorized
        // alternate without inventing a model task ID or relaxing its hash.
        let lock = store.transfer_lock(expected_digest)?;
        self.run_with_lock(
            store,
            &label,
            list,
            None,
            tx,
            LockedTransfer {
                _guard: &lock,
                resource_task_id: None,
                independently_pinned_receive: true,
                stage: None,
            },
        )
        .await
        .map(|_| ())
    }

    /// Explicit tickets must refer to the registry content. Stored contacts
    /// never override a requested model name or an origin's declared digest.
    pub async fn hybrid(
        &self,
        store: &Store,
        m: &Model,
        origin: Origin,
        links: &Value,
        tx: &Sender<Value>,
    ) -> Result<bool> {
        let mut list = tickets(links)?;
        ensure!(
            list.iter().all(|t| t.content.layout.is_legacy()),
            "experimental geometry does not allow registry fallback"
        );
        if !self.service.0.enabled {
            ensure!(list.is_empty(), "P2P is disabled");
            return Ok(false);
        }
        ensure!(
            list.iter()
                .all(|t| t.content.digest == m.digest && t.content.size == m.size),
            "ticket does not match the registry model"
        );
        ensure!(
            list.iter().all(|t| t.content == list[0].content),
            "inconsistent explicit peer tables"
        );
        let catalog = match timeout(Duration::from_secs(2), self.service.0.catalog()).await {
            Ok(Ok(contacts)) => contacts,
            _ => {
                tx.send(json!({"status":"ignoring unavailable or invalid peer source file"}))
                    .await?;
                Vec::new()
            }
        };
        let cfg = self.service.0.config();
        for t in catalog.into_iter().chain(cfg.peers.into_values()) {
            if t.content.layout.is_legacy()
                && t.content.digest == m.digest
                && t.content.size == m.size
                && list.first().is_none_or(|first| first.content == t.content)
            {
                list.push(t);
            }
        }
        if list.is_empty() {
            return Ok(false);
        }
        match self.run(store, m, list, Some(origin), tx).await {
            Ok(()) => Ok(true),
            Err(e)
                if e.downcast_ref::<crate::store::WeightTransferInProgress>()
                    .is_some()
                    || matches!(
                        crate::diagnostics::DeploymentCode::observed(
                            &e,
                            crate::diagnostics::DeploymentCode::NoSource,
                        ),
                        crate::diagnostics::DeploymentCode::Storage
                            | crate::diagnostics::DeploymentCode::CacheUnsafe
                    ) =>
            {
                Err(e)
            }
            Err(e) if !tx.is_closed() => {
                tx.send(json!({"status":"falling back to registry","reason":e.to_string()}))
                    .await?;
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    async fn run(
        &self,
        store: &Store,
        m: &Model,
        list: Vec<Ticket>,
        origin: Option<Origin>,
        tx: &Sender<Value>,
    ) -> Result<()> {
        let lock = store.transfer_lock(&list.first().context("missing ticket")?.content.digest)?;
        self.run_with_lock(
            store,
            m,
            list,
            origin,
            tx,
            LockedTransfer {
                _guard: &lock,
                resource_task_id: None,
                independently_pinned_receive: false,
                stage: None,
            },
        )
        .await
        .map(|_| ())
    }

    /// Every entry point obtains the digest-wide file lock. The caller can
    /// extend its lifetime across the higher-level manifest transaction.
    async fn run_with_lock(
        &self,
        store: &Store,
        m: &Model,
        list: Vec<Ticket>,
        origin: Option<Origin>,
        tx: &Sender<Value>,
        mut transfer: LockedTransfer<'_>,
    ) -> Result<Value> {
        let s = &self.service.0;
        s.require()?;
        let c = list.first().context("missing ticket")?.content.clone();
        ensure!(
            list.iter().all(|t| t.content == c),
            "all tickets must pin the same model and piece table"
        );
        let _permit = s.slots.try_acquire().context("too many active transfers")?;
        let path = store.path(&c.digest)?;
        let mut p = s
            .stats
            .begin(&m.name, &c.digest, c.size, transfer.resource_task_id);
        let job = async {
            cache_file::verify_existing(&path)?;
            for ext in [
                "partial",
                "swarm.part",
                "swarm.map",
                "swarm.hashes",
                &c.sidecar_extension("map"),
                &c.sidecar_extension("hashes"),
            ] {
                cache_file::verify_existing(&path.with_extension(ext))?;
            }
            // The registry has already authenticated the model digest. A
            // verified cache hit does not need a UDP socket or a live peer.
            // Direct fetch still requires a live, non-revoked capability.
            if origin.is_some() && cached(&path, &c).await? {
                if !s.isolated_engine {
                    transfer.enter(ModelReceiveStage::Verification);
                    verify_gguf_payload(&path).await?;
                }
                p.reused = c.size;
                tx.send(p.update("using verified local weight")).await?;
                return Ok(());
            }
            // A peer-only cache hit still requires a live capability, so
            // don't reject one just because the volume is full. For a cold
            // model, refuse insufficient capacity before dialing peers.
            // Official executable archive receivers have separate planning.
            if !s.isolated_engine && (origin.is_some() || !fs::try_exists(&path).await?) {
                let capacity = crate::store::capacity::preflight(
                    &path,
                    "swarm.part",
                    c.size,
                    33 * c.pieces() as u64,
                )?;
                tx.send(json!({"status":"model cache space checked","cache_capacity":capacity}))
                    .await?;
            }
            transfer.enter(ModelReceiveStage::Discovery);
            tx.send(p.update("finding peers")).await?;
            let node = self.node().await?;
            let mut unique = HashSet::new();
            let contacts = list
                .into_iter()
                .filter(|t| unique.insert(t.addr.id))
                .take(super::MAX_PEERS);
            // Dial all candidates before the short hybrid deadline. Offline
            // peers must not consume the eight large index-buffer slots.
            let table_slots = tokio::sync::Semaphore::new(8);
            let phases = p.phases.clone();
            let retry_pinned_table = transfer.independently_pinned_receive;
            // An unreachable contact must not block a healthy source. Keep
            // both discovery and any table retry bounded by the original
            // deadline, while starting useful transfer after the first table.
            let seconds = match (origin.is_some(), s.relay) {
                (false, _) => 24,
                (true, true) => 8,
                (true, false) => 3,
            };
            let deadline = Instant::now() + Duration::from_secs(seconds);
            let mut connected = stream::iter(contacts.enumerate())
                .map(|(ordinal, ticket)| {
                    let content = &c;
                    let slots = &table_slots;
                    let phases = &phases;
                    async move {
                        phases.dial_attempt();
                        let peer = match node.connect(ticket.addr.clone()).await {
                            Ok(peer) => peer,
                            Err(error) => {
                                phases.dial_failed();
                                return Err(error);
                            }
                        };
                        phases.handshake();
                        phases.register_transport(ordinal, &peer);
                        let mut retrying = false;
                        loop {
                            let permit = slots.acquire().await?;
                            if retrying {
                                ensure!(
                                    Instant::now() < deadline,
                                    "peer table retry discovery deadline elapsed"
                                );
                                phases.table_retry();
                            }
                            let table: Result<Vec<u8>> = async {
                                let buf =
                                    timeout(Duration::from_secs(15), peer.get(&ticket.cap, None))
                                        .await??;
                                content.check_index(&buf)?;
                                Ok(buf)
                            }
                            .await;
                            drop(permit);
                            match table {
                                Ok(buf) => {
                                    phases.verified_table();
                                    return Ok((ordinal, peer, ticket, buf));
                                }
                                Err(error) => {
                                    phases.table_failed();
                                    phases.register_transport(ordinal, &peer);
                                    if retry_pinned_table
                                        && !retrying
                                        && Instant::now() < deadline
                                        && crate::diagnostics::DeploymentCode::typed(&error)
                                            .is_none()
                                        && (error.downcast_ref::<RecoverablePeerStream>().is_some()
                                            || error
                                                .downcast_ref::<tokio::time::error::Elapsed>()
                                                .is_some())
                                    {
                                        // Same identity and authorization. Rejoin the table
                                        // semaphore queue without extending the discovery
                                        // deadline; never retry refusal or integrity errors.
                                        retrying = true;
                                        continue;
                                    }
                                    return Err(error);
                                }
                            }
                        }
                    }
                })
                .buffer_unordered(super::MAX_PEERS);
            let mut seeds = Vec::new();
            let mut index = None;
            use crate::diagnostics::DeploymentCode;
            let mut discovery_failure = DeploymentCode::NoSource;
            while let Ok(Some(result)) = timeout_at(deadline, connected.next()).await {
                let (attempt, peer, t, data) = match result {
                    Ok(found) => found,
                    Err(error) => {
                        // Prefer actually observed corrupt data over a refusal,
                        // and either over an unanswered request. Do not infer
                        // expiry, revocation or the state of other sources.
                        match DeploymentCode::observed(&error, DeploymentCode::NoSource) {
                            DeploymentCode::Integrity => {
                                discovery_failure = DeploymentCode::Integrity
                            }
                            DeploymentCode::SourceRefused
                                if discovery_failure == DeploymentCode::NoSource =>
                            {
                                discovery_failure = DeploymentCode::SourceRefused
                            }
                            _ => {}
                        }
                        p.retries += 1;
                        continue;
                    }
                };
                index = Some(data);
                seeds.push(Source::Seed {
                    peer,
                    id: t.addr.id.to_string(),
                    cap: t.cap,
                    attempt,
                });
                break;
            }
            // Preserve the anonymous dial ordinal even when a faster, later
            // ticket finishes its handshake/table first. Scheduler positions
            // are not transport attempt identifiers.
            // Every late table has already been verified against the same
            // pinned content. Drop its bytes instead of retaining another index.
            let discovery = connected.map(|result| {
                result.map(|(attempt, peer, t, _)| Source::Seed {
                    peer,
                    id: t.addr.id.to_string(),
                    cap: t.cap,
                    attempt,
                })
            });
            // The registry can complete a previous partial download even when
            // every seed is now offline. Never use local metadata to authorize
            // a peer-only fetch after access has been revoked.
            let saved = path.with_extension(c.sidecar_extension("hashes"));
            let index = match index {
                Some(index) => index,
                None if origin.is_some() && fs::try_exists(&saved).await? => {
                    let mut index = Vec::new();
                    let file =
                        cache_file::open_read(&saved)?.context("saved piece table disappeared")?;
                    File::from_std(file)
                        .take(32 * c.pieces() as u64 + 1)
                        .read_to_end(&mut index)
                        .await?;
                    c.check_index(&index)?;
                    index
                }
                None => {
                    return Err(discovery_failure
                        .error("no reachable peer provided the pinned piece table"));
                }
            };
            if let Some(origin) = origin {
                seeds.push(Source::Registry(origin));
            } else if cached(&path, &c).await? {
                if !s.isolated_engine {
                    transfer.enter(ModelReceiveStage::Verification);
                    verify_gguf_payload(&path).await?;
                }
                p.reused = c.size;
                tx.send(p.update("using verified local weight")).await?;
                return Ok(());
            }
            // A verified table is available. Distinguish local persistence
            // failure from discovery failure without exposing bearer grants.
            transfer.enter(ModelReceiveStage::Cache);
            tx.send(p.update("verified piece table")).await?;
            // Only model transfers can fall back to a registry using a saved
            // table. Engine archives always require a live authenticated
            // pinned peer table on every attempt, so saving it is unnecessary.
            // Resume still rehashes every marked piece against the new table.
            if !s.isolated_engine {
                // Recheck before any newly created map/table/payload. A
                // warm checkpoint is preserved and actual writes enforce
                // allocation; never infer allocated space from its length.
                let capacity = crate::store::capacity::preflight(
                    &path,
                    "swarm.part",
                    c.size,
                    33 * c.pieces() as u64,
                )?;
                tx.send(json!({"status":"model cache space checked","cache_capacity":capacity}))
                    .await?;
                super::atomic_write(&saved, &index)
                    .await
                    .context("persist verified P2P piece table locally")?;
            }
            let mut partial = Partial::open(path, &c).await?;
            let job = PieceJob {
                shared: s,
                content: &c,
                index: &index,
                tx,
                phases: &phases,
                report_stall: transfer.independently_pinned_receive,
            };
            transfer.enter(ModelReceiveStage::Transfer);
            job.run(&mut partial, &mut p, seeds, discovery, deadline)
                .await?;
            transfer.enter(ModelReceiveStage::Verification);
            tx.send(p.update("verifying sha256 digest")).await?;
            partial
                .commit(
                    store,
                    &c,
                    cfg!(windows) && s.isolated_engine,
                    !s.isolated_engine,
                )
                .await?;
            let _ = fs::remove_file(saved).await;
            Ok::<(), anyhow::Error>(())
        };
        tokio::select! {
            result=job=>{result?;p.finished=true;Ok(p.update("success"))}
            _=tx.closed()=>bail!("download cancelled")
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::piece_len;
    #[test]
    fn pinned_terminal_accounting_is_exact_and_redacted() -> Result<()> {
        let task = "a".repeat(64);
        let mut v = json!({"status":"success","model":"fixture:latest","digest":"sha256:fixture","total":100,
            "completed":100,"local_resource_task_id":task,"peer_bytes":70,"origin_bytes":0,"reused_bytes":30,
            "elapsed_ms":42,"speed_bps":125,"sources":[{"node_id":"not-for-receipt","grant":"not-for-receipt"}]});
        let proof = pinned_model_accounting(&v, "fixture:latest", "sha256:fixture", 100, &task)?;
        assert_eq!(proof.as_object().unwrap().len(), 11);
        assert!(!proof.to_string().contains("not-for-receipt"));
        for (key, bad) in [
            ("origin_bytes", json!(1)),
            ("peer_bytes", json!(71)),
            ("reused_bytes", json!(u64::MAX)),
            ("completed", json!(99)),
            ("local_resource_task_id", json!("b".repeat(64))),
            ("model", json!("another:latest")),
            ("digest", json!("sha256:other")),
            ("elapsed_ms", json!(null)),
            ("speed_bps", json!("unknown")),
            ("status", json!("interrupted")),
        ] {
            let prev = v[key].clone();
            v[key] = bad;
            assert!(
                pinned_model_accounting(&v, "fixture:latest", "sha256:fixture", 100, &task)
                    .is_err(),
                "accepted {key}"
            );
            v[key] = prev;
        }
        Ok(())
    }
    #[test]
    fn hash_cannot_be_moved_between_pieces() {
        let table = [
            Sha256::digest(b"one").to_vec(),
            Sha256::digest(b"two").to_vec(),
        ]
        .concat();
        assert!(valid(&table, 0, b"one"));
        assert!(!valid(&table, 1, b"one"));
        assert!(!valid(&table, 1, b"bad"));
        assert!(!valid(&table, u32::MAX, b"one"));
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn kernel_enospc_preserves_marked_piece_and_old_model() -> Result<()> {
        // /dev/full is a kernel error-injection device. Never allocate/fill
        // the host filesystem. Only the temporary fixture is mutated.
        let root = tempfile::tempdir()?;
        let old = root.path().join("previous-model");
        fs::write(&old, b"previous model must survive").await?;
        let data = [vec![42u8; PIECE as usize], vec![17u8; 128]].concat();
        let table = data
            .chunks(PIECE as usize)
            .flat_map(|piece| Sha256::digest(piece).to_vec())
            .collect::<Vec<_>>();
        let c = Content {
            digest: format!("sha256:{:x}", Sha256::digest(&data)),
            size: data.len() as u64,
            index: format!("sha256:{:x}", Sha256::digest(&table)),
            layout: PieceLayout::Legacy4MiB,
        };
        let destination = root.path().join("new-weight");
        let mut partial = Partial::open(destination.clone(), &c).await?;
        partial.write(0, &data[..PIECE as usize]).await?;
        assert_eq!(fs::read(&partial.map_path).await?, [1, 0]);
        let full = File::from_std(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/full")?,
        );
        let original = std::mem::replace(&mut partial.data, full);
        let error = partial.write(1, &data[PIECE as usize..]).await.unwrap_err();
        assert_eq!(
            crate::diagnostics::DeploymentCode::observed(
                &error,
                crate::diagnostics::DeploymentCode::NoSource
            ),
            crate::diagnostics::DeploymentCode::Storage
        );
        let full = std::mem::replace(&mut partial.data, original);
        drop(full.into_std().await);
        assert_eq!(fs::read(&partial.map_path).await?, [1, 0]);
        assert_eq!(fs::read(&old).await?, b"previous model must survive");
        assert!(!destination.exists());
        partial.write(1, &data[PIECE as usize..]).await?;
        assert_eq!(fs::read(&partial.map_path).await?, [1, 1]);
        partial.data.sync_all().await?;
        assert_eq!(fs::read(&partial.part).await?, data);
        assert_eq!(fs::read(&old).await?, b"previous model must survive");
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "inference"))]
    #[tokio::test]
    async fn kernel_enospc_in_checkpoint_does_not_credit_unmarked_payload() -> Result<()> {
        let root = tempfile::tempdir()?;
        let receiver = root.path().join("receiver");
        fs::create_dir_all(receiver.join("blobs")).await?;
        let store = Store::new_engine_cache(receiver, false, true)?;
        let old = root.path().join("old-model");
        fs::write(&old, b"unchanged").await?;
        let data = [vec![23u8; PIECE as usize], vec![47u8; 128]].concat();
        let table = data
            .chunks(PIECE as usize)
            .flat_map(|piece| Sha256::digest(piece).to_vec())
            .collect::<Vec<_>>();
        let c = Content {
            digest: format!("sha256:{:x}", Sha256::digest(&data)),
            size: data.len() as u64,
            index: format!("sha256:{:x}", Sha256::digest(&table)),
            layout: PieceLayout::Legacy4MiB,
        };
        let destination = store.path(&c.digest)?;
        let _lock = store.transfer_lock(&c.digest)?;
        let mut partial = Partial::open(destination.clone(), &c).await?;
        partial.write(0, &data[..PIECE as usize]).await?;
        assert_eq!(fs::read(&partial.map_path).await?, [1, 0]);
        // Inject actual kernel ENOSPC on the bitmap write, after the new
        // payload itself syncs, without filling any disk or touching user data.
        let full = File::from_std(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/full")?,
        );
        let original = std::mem::replace(&mut partial.map, full);
        let error = partial.write(1, &data[PIECE as usize..]).await.unwrap_err();
        assert_eq!(
            crate::diagnostics::DeploymentCode::observed(
                &error,
                crate::diagnostics::DeploymentCode::NoSource
            ),
            crate::diagnostics::DeploymentCode::Storage
        );
        let full = std::mem::replace(&mut partial.map, original);
        drop(full.into_std().await);
        assert_eq!(fs::read(&partial.map_path).await?, [1, 0]);
        assert_eq!(fs::read(&partial.part).await?, data);
        assert!(!destination.exists());
        drop(partial);
        let mut partial = Partial::open(destination.clone(), &c).await?;
        let stats = crate::p2p::stats::Stats::default();
        let mut p = stats.begin("storage-error-fixture", &c.digest, c.size, None);
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let remaining = partial.resume(&c, &table, &mut p, &tx).await?;
        assert_eq!(remaining, VecDeque::from([1]));
        assert_eq!(p.reused, PIECE);
        partial.write(1, &data[PIECE as usize..]).await?;
        partial.commit(&store, &c, false, false).await?;
        assert_eq!(fs::read(&destination).await?, data);
        assert_eq!(fs::read(&old).await?, b"unchanged");
        Ok(())
    }

    #[test]
    fn exact_tail_and_overflow() {
        assert_eq!(piece_len(PIECE + 3, 1).unwrap(), 3);
        assert_eq!(piece_len(PIECE * 2, 1).unwrap(), PIECE as usize);
        assert!(piece_len(PIECE, 1).is_err());
    }
}

#[cfg(test)]
mod sender_slots_tests {
    use super::{PIECE, SOURCE_PREFERENCE_BYPASSES, SenderSlot, next_source, ranked_next_source};
    use std::time::Duration;
    use tokio::time::Instant;

    fn verify(slot: &mut SenderSlot, route: &str, secs: u64) {
        let probe = slot.capacity_probe();
        slot.observe_verified_piece(route, probe, Duration::from_secs(secs), PIECE, 6);
    }

    #[test]
    fn newly_verified_peer_gets_next_free_slot_without_stale_spare() {
        let mut slots = vec![SenderSlot::new(true)];
        verify(&mut slots[0], "direct", 1);
        slots[0].start();
        assert_eq!(next_source(&slots, 0, false), None);
        assert_eq!(next_source(&slots, 0, true), Some(0));
        slots[0].start(); // two in flight before the second peer appeared
        slots.push(SenderSlot::new(true));
        slots[0].active -= 1;
        assert_eq!(next_source(&slots, 0, true), Some(1));
        slots[1].start();
        // Fast peer returns first: do not assign another slow stream.
        slots[1].active -= 1;
        assert_eq!(next_source(&slots, 0, true), Some(1));
        slots[1].start();
        slots[1].active -= 1;
        assert_eq!(next_source(&slots, 0, true), Some(1));
    }

    #[test]
    fn interruption_drains_parallel_epoch_then_retries_serial_and_caps_budget() {
        let mut slots = vec![SenderSlot::new(true)];
        let original = slots[0].start();
        let second = slots[0].start();
        assert_eq!(original, second);
        slots[0].active -= 1;
        assert_eq!(
            slots[0].failure(original, true),
            super::PeerRetryDisposition::SerialRecoveryStarted
        );
        assert!(slots[0].serial && !slots[0].bad);
        assert_eq!(next_source(&slots, 0, true), None);
        slots[0].active -= 1;
        assert_eq!(
            slots[0].failure(second, true),
            super::PeerRetryDisposition::OldEpochIgnored
        );
        assert_eq!(slots[0].consecutive_interruptions, 0);
        assert_eq!(next_source(&slots, 0, true), Some(0));
        let serial = slots[0].start();
        assert_eq!(next_source(&slots, 0, true), None);
        slots[0].active -= 1;
        assert_eq!(
            slots[0].failure(serial, true),
            super::PeerRetryDisposition::SerialRetry
        );
        assert!(!slots[0].bad);
        slots[0].success(serial);
        assert_eq!(slots[0].consecutive_interruptions, 0);
        for i in 0..super::MAX_CONSECUTIVE_INTERRUPTION_RETRIES {
            let expected = if i + 1 == super::MAX_CONSECUTIVE_INTERRUPTION_RETRIES {
                super::PeerRetryDisposition::RetiredConsecutiveBudget
            } else {
                super::PeerRetryDisposition::SerialRetry
            };
            assert_eq!(slots[0].failure(serial, true), expected);
        }
        assert!(slots[0].bad);
        assert_eq!(
            slots[0].failure(serial, true),
            super::PeerRetryDisposition::AlreadyRetired
        );
        let mut checksum = SenderSlot::new(true);
        assert_eq!(
            checksum.failure(0, false),
            super::PeerRetryDisposition::RetiredNonrecoverable
        );
        assert!(checksum.bad && !checksum.serial);
        let mut origin = SenderSlot::new(false);
        origin.failure(0, true);
        assert!(origin.bad);
    }

    #[test]
    fn recovered_direct_sender_must_earn_parallel_capacity_again() {
        let mut slot = SenderSlot::new(true);
        verify(&mut slot, "direct", 1);
        let stale = slot.capacity_probe();
        let epoch = slot.start();
        slot.active -= 1;
        slot.failure(epoch, true);
        assert!(slot.serial);
        assert_eq!(slot.total_interruptions, 1);
        slot.observe_verified_piece("direct", stale, Duration::from_secs(1), PIECE, 6);
        assert_eq!(slot.serial_direct_streak, 0);
        verify(&mut slot, "direct", 1);
        verify(&mut slot, "direct", 9); // verified but too slow
        assert_eq!(slot.serial_direct_streak, 0);
        verify(&mut slot, "direct", 1);
        let tail = slot.capacity_probe();
        slot.observe_verified_piece("direct", tail, Duration::from_secs(1), 128, 6);
        assert_eq!(slot.serial_direct_streak, 0);
        verify(&mut slot, "direct", 1);
        slot.observe_route("relay");
        slot.observe_route("direct");
        assert_eq!(slot.serial_direct_streak, 0);
        for _ in 0..super::PieceLayout::Legacy4MiB.recovery_pieces() - 1 {
            verify(&mut slot, "direct", 1);
            assert!(slot.serial && !slot.can_expand());
        }
        verify(&mut slot, "direct", 1);
        assert!(!slot.serial && !slot.can_expand());
        assert_eq!(slot.capacity_limit, 1);
        verify(&mut slot, "direct", 1);
        assert_eq!(slot.capacity_limit, 2);
        slot.start();
        assert!(slot.can_expand());
    }

    #[test]
    fn weak_link_layout_requires_the_same_serial_byte_volume_and_rate() {
        let mut slot = SenderSlot::new(true);
        slot.layout = super::PieceLayout::WeakLink1MiB;
        let piece = slot.layout.piece_bytes();
        let initial = slot.capacity_probe();
        slot.observe_verified_piece("direct", initial, Duration::from_secs(1), piece, 6);
        let epoch = slot.start();
        slot.active -= 1;
        slot.failure(epoch, true);
        assert!(slot.serial);
        let put = |slot: &mut SenderSlot, secs| {
            let probe = slot.capacity_probe();
            slot.observe_verified_piece("direct", probe, Duration::from_secs(secs), piece, 6);
        };
        for _ in 0..11 {
            put(&mut slot, 2);
            assert!(slot.serial && !slot.can_expand());
        }
        put(&mut slot, 3);
        assert!(slot.serial);
        assert_eq!(slot.serial_direct_streak, 0);
        for _ in 0..12 {
            put(&mut slot, 2);
        }
        assert!(!slot.serial);
        assert_eq!(slot.capacity_limit, 1);
        put(&mut slot, 5);
        assert_eq!(slot.capacity_limit, 2);
    }

    #[test]
    fn recovery_never_refills_lifetime_interruption_budget() {
        let mut slot = SenderSlot::new(true);
        verify(&mut slot, "direct", 1);
        for count in 1..=super::MAX_TOTAL_INTERRUPTION_RETRIES {
            let epoch = slot.start();
            slot.active -= 1;
            slot.failure(epoch, true);
            assert_eq!(slot.total_interruptions, count);
            if count == super::MAX_TOTAL_INTERRUPTION_RETRIES {
                assert!(slot.bad);
                break;
            }
            assert!(slot.serial && !slot.bad);
            let serial_epoch = slot.epoch;
            for _ in 0..super::PieceLayout::Legacy4MiB.recovery_pieces() {
                slot.success(serial_epoch);
                verify(&mut slot, "direct", 1);
            }
            assert!(!slot.serial && !slot.bad);
        }
    }

    #[test]
    fn cold_and_migrated_peers_are_serial_until_verified_direct_piece() {
        let mut slots = vec![SenderSlot::new(true)];
        slots[0].observe_route("unknown");
        slots[0].start();
        assert_eq!(next_source(&slots, 0, true), None);
        // A provisional direct path cannot open five spare streams.
        slots[0].observe_route("direct");
        assert_eq!(next_source(&slots, 0, true), None);
        // A completed RELAY piece is useful but not proof of direct capacity.
        verify(&mut slots[0], "relay", 1);
        slots[0].observe_route("direct");
        assert_eq!(next_source(&slots, 0, true), None);
        verify(&mut slots[0], "direct", 1);
        assert_eq!(next_source(&slots, 0, true), Some(0));
        slots[0].start();
        // If the route migrates, drain old streams; do not open another one.
        slots[0].observe_route("relay");
        assert_eq!(next_source(&slots, 0, true), None);
        slots[0].observe_route("direct");
        assert_eq!(next_source(&slots, 0, true), None);
        slots[0].active = 0;
        assert_eq!(next_source(&slots, 0, true), Some(0));
    }

    #[test]
    fn verified_slow_direct_capacity_stays_serial_and_ramp_is_gradual() {
        let mut slot = SenderSlot::new(true);
        // A full piece at ~77 kB/s takes ~54s: verified, but not evidence
        // for even two competing streams. Keep serial.
        verify(&mut slot, "direct", 54);
        slot.start();
        assert!(!slot.can_expand());
        assert_eq!(slot.capacity_limit, 1);
        slot.active -= 1;
        // A fast, verified full piece opens only one extra slot.
        verify(&mut slot, "direct", 19);
        assert_eq!(slot.capacity_limit, 2);
        let old_width = slot.capacity_probe();
        slot.observe_verified_piece("direct", old_width, Duration::from_secs(10), PIECE, 6);
        assert_eq!(slot.capacity_limit, 3);
        // Completions from the same old allocation width cannot ramp again.
        slot.observe_verified_piece("direct", old_width, Duration::from_secs(10), PIECE, 6);
        assert_eq!(slot.capacity_limit, 3);
        let stale = slot.capacity_probe();
        slot.observe_verified_piece("direct", stale, Duration::from_secs(60), PIECE, 6);
        assert_eq!(slot.capacity_limit, 1);
        assert!(!slot.can_expand());
        slot.observe_verified_piece("direct", stale, Duration::from_secs(1), PIECE, 6);
        assert_eq!(slot.capacity_limit, 1);
        // A fast tail is not a full-piece capacity proof.
        let tail = slot.capacity_probe();
        slot.observe_verified_piece("direct", tail, Duration::from_secs(1), 128, 6);
        assert_eq!(slot.capacity_limit, 1);
        verify(&mut slot, "direct", 1);
        assert_eq!(slot.capacity_limit, 2);
        let old_path = slot.capacity_probe();
        slot.observe_route("relay");
        slot.observe_route("direct");
        slot.observe_verified_piece("direct", old_path, Duration::from_secs(1), PIECE, 6);
        assert_eq!(slot.capacity_limit, 1);
        for _ in 0..10 {
            verify(&mut slot, "direct", 1);
        }
        assert_eq!(slot.capacity_limit, 6);
        slot.active = 6;
        assert!(!slot.can_expand());
    }

    fn score(slot: &mut SenderSlot, route: &str, ms: u64, now: Instant) {
        slot.observe_route(route);
        slot.attempted = true;
        let probe = slot.capacity_probe();
        for _ in 0..2 {
            slot.observe_verified_cost(probe, Duration::from_millis(ms), PIECE, now);
        }
    }

    #[test]
    fn ranked_source_requires_meaningful_fresh_verified_cost_and_bounded_exploration() {
        let now = Instant::now();
        let mut slots = vec![SenderSlot::new(true), SenderSlot::new(true)];
        score(&mut slots[0], "relay", 80_000, now);
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, now),
            Some((1, false))
        );
        score(&mut slots[1], "direct", 5_000, now);
        for _ in 0..SOURCE_PREFERENCE_BYPASSES {
            assert_eq!(
                ranked_next_source(&mut slots, 0, true, now),
                Some((1, true))
            );
            slots[1].start();
            slots[1].active -= 1;
        }
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, now),
            Some((0, false))
        );
        slots[0].start();
        slots[0].active -= 1;
        let stale = now + Duration::from_secs(121);
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, stale),
            Some((0, false))
        );
        slots[1].observe_route("relay");
        assert!(slots[1].fresh_cost(now).is_none());
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, now),
            Some((0, false))
        );
    }

    #[test]
    fn small_score_difference_active_or_unknown_alternative_keeps_existing_order() {
        let now = Instant::now();
        let mut slots = vec![SenderSlot::new(true), SenderSlot::new(true)];
        score(&mut slots[0], "relay", 10_000, now);
        score(&mut slots[1], "direct", 8_000, now);
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, now),
            Some((0, false))
        );
        slots[1].observe_route("relay");
        score(&mut slots[1], "relay", 4_000, now);
        slots[1].active = 1;
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, now),
            Some((0, false))
        );
        slots[1].active = 0;
        slots[1].observe_route("unknown");
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, now),
            Some((0, false))
        );
    }

    #[test]
    fn stale_route_failure_and_partial_piece_cannot_reestablish_preference() {
        let now = Instant::now();
        let mut slot = SenderSlot::new(true);
        score(&mut slot, "relay", 5_000, now);
        let stale = slot.capacity_probe();
        slot.observe_route("direct");
        slot.observe_verified_cost(stale, Duration::from_millis(10), PIECE, now);
        assert!(slot.fresh_cost(now).is_none());
        let current = slot.capacity_probe();
        for _ in 0..2 {
            slot.observe_verified_cost(current, Duration::from_millis(10), 128, now);
        }
        assert!(slot.fresh_cost(now).is_none());
        score(&mut slot, "direct", 6_000, now);
        slot.failure(0, true);
        assert!(slot.fresh_cost(now).is_none());
        let mut slots = vec![SenderSlot::new(false), slot];
        slots[0].attempted = true;
        score(&mut slots[1], "direct", 5_000, now);
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, now),
            Some((0, false))
        );
        slots[1].bad = true;
        assert_eq!(
            ranked_next_source(&mut slots, 0, true, now),
            Some((0, false))
        );
    }

    #[test]
    fn recent_recovery_can_be_remeasured_without_lifetime_stall_switch() {
        let now = Instant::now();
        let mut slot = SenderSlot::new(true);
        score(&mut slot, "relay", 75_000, now);
        let recent = now + Duration::from_secs(125);
        // Old observation is no longer a live cost. The next download starts
        // after 121s of inactivity: it must not revive the old history.
        assert!(slot.fresh_cost(recent).is_none());
        let probe = slot.capacity_probe();
        slot.observe_verified_cost(probe, Duration::from_secs(4), PIECE, recent);
        assert!(slot.fresh_cost(recent).is_none());
        let later = recent + Duration::from_secs(4);
        slot.observe_verified_cost(probe, Duration::from_secs(4), PIECE, later);
        assert_eq!(slot.fresh_cost(later), Some(4_000));
    }

    #[test]
    fn continuous_135_second_pieces_score_and_prefer_a_faster_authorized_peer() {
        let start = Instant::now();
        let first = start + Duration::from_secs(135);
        let second = start + Duration::from_secs(270);
        let mut slots = vec![SenderSlot::new(true), SenderSlot::new(true)];
        for slot in &mut slots {
            slot.observe_route("relay");
            slot.attempted = true;
        }
        let slow = slots[0].capacity_probe();
        slots[0].observe_verified_cost(slow, Duration::from_secs(135), PIECE, first);
        assert!(slots[0].fresh_cost(first).is_none());
        slots[0].observe_verified_cost(slow, Duration::from_secs(135), PIECE, second);
        assert_eq!(slots[0].fresh_cost(second), Some(135_000));

        let fast = slots[1].capacity_probe();
        let decision = second + Duration::from_secs(10);
        slots[1].observe_verified_cost(
            fast,
            Duration::from_secs(5),
            PIECE,
            second + Duration::from_secs(5),
        );
        slots[1].observe_verified_cost(fast, Duration::from_secs(5), PIECE, decision);
        assert_eq!(
            ranked_next_source(&mut slots, 0, false, decision),
            Some((1, true))
        );
        // Even a verified slow source still gets the existing exploration turn.
        slots[0].preference_bypasses = SOURCE_PREFERENCE_BYPASSES;
        assert_eq!(
            ranked_next_source(&mut slots, 0, false, decision),
            Some((0, false))
        );
        assert!(
            slots[0]
                .fresh_cost(second + Duration::from_secs(121))
                .is_none()
        );
    }

    #[test]
    fn very_old_history_does_not_revive_even_after_long_verified_transfer() {
        let first = Instant::now();
        let mut slot = SenderSlot::new(true);
        slot.observe_route("relay");
        let probe = slot.capacity_probe();
        slot.observe_verified_cost(probe, Duration::from_secs(135), PIECE, first);
        let later = first + Duration::from_secs(301);
        slot.observe_verified_cost(probe, Duration::from_secs(181), PIECE, later);
        assert!(slot.fresh_cost(later).is_none());
    }

    #[test]
    fn spare_streams_balance_seeds_and_never_expand_origin_or_bad_peer() {
        let mut slots = vec![
            SenderSlot::new(true),
            SenderSlot::new(true),
            SenderSlot::new(false),
        ];
        verify(&mut slots[0], "direct", 1);
        verify(&mut slots[0], "direct", 1);
        verify(&mut slots[1], "direct", 1);
        assert_eq!(next_source(&slots, 0, false), Some(0));
        slots[0].start();
        assert_eq!(next_source(&slots, 1, false), Some(1));
        slots[1].start();
        assert_eq!(next_source(&slots, 2, false), Some(2));
        slots[2].start();
        assert_eq!(next_source(&slots, 0, false), None);
        slots[0].start();
        assert_eq!(next_source(&slots, 0, true), Some(1));
        slots[1].bad = true;
        assert_eq!(next_source(&slots, 1, true), Some(0));
        slots[0].bad = true;
        assert_eq!(next_source(&slots, 0, true), None);
    }
}

#[cfg(all(test, feature = "inference"))]
mod lease_cache_tests;
