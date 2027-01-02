//! Linux-only owner-operated direct source. The process and pinned file
//! outlive individual grants; capabilities are never restored on restart.
use super::{Config, Content, Network, PIECE, Service, Shared, Ticket, hash, piece_len, raw};
use crate::transport::{SeedTransport, SenderCc};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    net::Ipv4Addr,
    os::unix::fs::{
        DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, RwLock, atomic::Ordering},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    process::Command,
    sync::{Mutex as AsyncMutex, Semaphore},
    time::timeout,
};

const MAX_LEASES: usize = 64;
const MIN_SECONDS: u64 = 60;
const MAX_SECONDS: u64 = 7200;
const CONTROL_LIMIT: u64 = 32 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

struct Grant {
    cap: String,
    deadline: Instant,
}

#[derive(Default)]
struct LeaseBook {
    grants: BTreeMap<String, Grant>,
}

fn random_hex<const N: usize>() -> Result<String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("cannot create resident grant"))?;
    Ok(hex::encode(bytes))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl LeaseBook {
    fn purge(&mut self, now: Instant) {
        self.grants.retain(|_, grant| now < grant.deadline);
    }

    fn issue(&mut self, seconds: u64, now: Instant) -> Result<(String, String)> {
        ensure!(
            (MIN_SECONDS..=MAX_SECONDS).contains(&seconds),
            "resident grant lifetime must be 60..=7200 seconds"
        );
        self.purge(now);
        ensure!(self.grants.len() < MAX_LEASES, "too many resident grants");
        let id = random_hex::<16>()?;
        let cap = random_hex::<32>()?;
        ensure!(
            !self.grants.contains_key(&id) && !self.grants.values().any(|g| g.cap == cap),
            "resident grant collision"
        );
        self.grants.insert(
            id.clone(),
            Grant {
                cap: cap.clone(),
                deadline: now + Duration::from_secs(seconds),
            },
        );
        Ok((id, cap))
    }

    // Each grant is independently authorized against the monotonic clock.
    // No filename, model ID, address or previous connection grants access.
    fn authorize(&self, cap: &str, now: Instant) -> Result<()> {
        ensure!(
            self.grants.values().any(|grant| {
                now < grant.deadline && bool::from(grant.cap.as_bytes().ct_eq(cap.as_bytes()))
            }),
            "resident grant unavailable"
        );
        Ok(())
    }

    fn revoke(&mut self, id: &str) -> Result<bool> {
        ensure!(valid_id(id), "invalid resident grant ID");
        Ok(self.grants.remove(id).is_some())
    }

    fn status(&mut self, now: Instant) -> Value {
        self.purge(now);
        json!(
            self.grants
                .iter()
                .map(|(id, grant)| json!({
                    "grant_id":id,
                    "remaining_ms":grant.deadline.saturating_duration_since(now).as_millis()
                }))
                .collect::<Vec<_>>()
        )
    }
}

/// Keep the exact independently validated payload descriptor open; read only
/// from that descriptor. Recheck the held owner origin before new grants.
pub(super) struct ResidentState {
    file: Arc<fs::File>,
    origin: super::once::OwnerSource,
    content: Content,
    table: Vec<u8>,
    book: Mutex<LeaseBook>,
}

impl ResidentState {
    fn open(file: &Path, digest: &str, bytes: u64) -> Result<Self> {
        Self::open_kind(file, digest, bytes, true)
    }

    fn open_kind(file: &Path, digest: &str, bytes: u64, gguf: bool) -> Result<Self> {
        raw(digest)?;
        ensure!((24..=1 << 40).contains(&bytes), "invalid resident pin size");
        let origin = super::once::OwnerSource::admit(file, bytes, digest)?;
        let mut file = origin.read_handle()?;
        let mut table = Vec::new();
        let mut sha = Sha256::new();
        let mut buf = vec![0; PIECE as usize];
        for i in 0..bytes.div_ceil(PIECE) {
            let n = (bytes - i * PIECE).min(PIECE) as usize;
            file.read_exact(&mut buf[..n])?;
            if i == 0 && gguf {
                ensure!(&buf[..4] == b"GGUF", "resident model must be GGUF");
            }
            sha.update(&buf[..n]);
            table.extend_from_slice(&Sha256::digest(&buf[..n]));
        }
        ensure!(
            file.metadata()?.len() == bytes && format!("sha256:{:x}", sha.finalize()) == digest,
            "resident source SHA-256 or length differs from independent pin"
        );
        origin.verify()?;
        let content = Content {
            digest: digest.to_owned(),
            size: bytes,
            index: hash(&table),
            layout: super::PieceLayout::Legacy4MiB,
        };
        content.check()?;
        Ok(Self {
            file: Arc::new(file),
            origin,
            content,
            table,
            book: Mutex::new(LeaseBook::default()),
        })
    }

    fn authorize(&self, cap: &str) -> Result<()> {
        self.book.lock().unwrap().authorize(cap, Instant::now())
    }

    async fn prepare(&self, piece: Option<u32>) -> Result<Vec<u8>> {
        let Some(i) = piece else {
            self.content.check_index(&self.table)?;
            return Ok(self.table.clone());
        };
        let n = piece_len(self.content.size, i)?;
        let file = self.file.clone();
        let expected: [u8; 32] = self.table[i as usize * 32..(i as usize + 1) * 32].try_into()?;
        tokio::task::spawn_blocking(move || {
            let mut data = vec![0u8; n];
            file.read_exact_at(&mut data, u64::from(i) * PIECE)?;
            ensure!(
                Sha256::digest(&data)[..] == expected,
                "resident source piece changed"
            );
            Ok(data)
        })
        .await?
    }

    // Authorize again after the file read/table copy and shared upload queue.
    // Bytes already handed to a transport cannot be retroactively recalled.
    async fn publish(
        &self,
        cap: &str,
        piece: Option<u32>,
        data: Vec<u8>,
        limit: &super::Limits,
        stats: &super::Stats,
    ) -> Result<Vec<u8>> {
        if piece.is_some() {
            limit.pace(data.len() as u64).await;
        }
        self.authorize(cap)?;
        if piece.is_some() {
            stats
                .uploaded
                .fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        Ok(data)
    }

    pub(super) async fn serve(
        &self,
        cap: &str,
        piece: Option<u32>,
        limit: &super::Limits,
        stats: &super::Stats,
    ) -> Result<Vec<u8>> {
        self.authorize(cap)?;
        let data = self.prepare(piece).await?;
        self.publish(cap, piece, data, limit, stats).await
    }

    fn issue(&self, seconds: u64, address: iroh::EndpointAddr) -> Result<(String, String)> {
        self.origin.verify()?;
        let mut book = self.book.lock().unwrap();
        let (id, cap) = book.issue(seconds, Instant::now())?;
        let ticket = Ticket {
            addr: address,
            cap,
            content: self.content.clone(),
        };
        match ticket.encode() {
            Ok(ticket) => Ok((id, ticket)),
            Err(error) => {
                book.revoke(&id)?;
                Err(error)
            }
        }
    }
}

/// A stable endpoint may publish a catalog-pinned archive pair. Each
/// capability still authorizes exactly one immutable payload, even if the
/// owner issues a bundle of tickets through one control request.
pub(super) struct ResidentPool {
    resources: Vec<(String, Arc<ResidentState>)>,
    archives: bool,
    started: Instant,
}

impl ResidentPool {
    fn single(state: Arc<ResidentState>) -> Self {
        Self {
            resources: vec![("model".into(), state)],
            archives: false,
            started: Instant::now(),
        }
    }

    fn archive_bundle(resources: Vec<(String, Arc<ResidentState>)>) -> Result<Self> {
        ensure!(
            !resources.is_empty() && resources.len() <= 2,
            "invalid resident archive bundle"
        );
        let mut names = BTreeSet::new();
        let mut digests = BTreeSet::new();
        ensure!(
            resources.iter().all(|(name, state)| {
                names.insert(name.clone()) && digests.insert(state.content.digest.clone())
            }),
            "duplicate resident archive pin"
        );
        Ok(Self {
            resources,
            archives: true,
            started: Instant::now(),
        })
    }

    fn purge(&self, now: Instant) {
        for (_, state) in &self.resources {
            state.book.lock().unwrap().purge(now);
        }
    }

    fn clear(&self) {
        for (_, state) in &self.resources {
            state.book.lock().unwrap().grants.clear();
        }
    }

    fn revoke(&self, id: &str) -> Result<bool> {
        ensure!(valid_id(id), "invalid resident grant ID");
        let mut revoked = false;
        for (_, state) in &self.resources {
            revoked |= state.book.lock().unwrap().revoke(id)?;
        }
        Ok(revoked)
    }

    fn describe(&self) -> Value {
        if !self.archives {
            let model = &self.resources[0].1.content;
            return json!({"digest":model.digest,"bytes":model.size});
        }
        json!({
            "archives":self.resources.iter().map(|(name, state)|json!({
                "name":name,"digest":state.content.digest,"bytes":state.content.size
            })).collect::<Vec<_>>(),
            "bytes":self.resources.iter().map(|(_, state)|state.content.size).sum::<u64>()
        })
    }

    fn grants(&self) -> Vec<Value> {
        let now = Instant::now();
        let mut result = Vec::new();
        for (name, state) in &self.resources {
            let rows = state.book.lock().unwrap().status(now);
            for row in rows.as_array().into_iter().flatten() {
                let mut row = row.clone();
                if self.archives {
                    row["resource"] = json!(name);
                }
                result.push(row);
            }
        }
        result
    }

    fn state_for(&self, cap: &str) -> Result<&ResidentState> {
        let mut authorized = self
            .resources
            .iter()
            .filter(|(_, state)| state.authorize(cap).is_ok());
        let state = authorized.next().context("resident grant unavailable")?;
        ensure!(authorized.next().is_none(), "ambiguous resident grant");
        Ok(&state.1)
    }

    pub(super) async fn serve(
        &self,
        cap: &str,
        piece: Option<u32>,
        limit: &super::Limits,
        stats: &super::Stats,
    ) -> Result<Vec<u8>> {
        self.state_for(cap)?.serve(cap, piece, limit, stats).await
    }

    fn verify_origins(&self) -> Result<()> {
        self.resources
            .iter()
            .try_for_each(|(_, state)| state.origin.verify())
    }

    fn issue(&self, seconds: u64, address: iroh::EndpointAddr) -> Result<Value> {
        self.verify_origins()?;
        self.purge(Instant::now());
        let count: usize = self
            .resources
            .iter()
            .map(|(_, state)| state.book.lock().unwrap().grants.len())
            .sum();
        ensure!(
            count + self.resources.len() <= MAX_LEASES,
            "too many resident grants"
        );
        let mut issued: Vec<(&ResidentState, String, String)> = Vec::new();
        let result = (|| -> Result<()> {
            for (_, state) in &self.resources {
                let (id, ticket) = state.issue(seconds, address.clone())?;
                issued.push((state, id, ticket));
                let (_, id, ticket) = issued.last().context("missing resident grant")?;
                let decoded = Ticket::decode(ticket)?;
                self.state_for(&decoded.cap)?;
                ensure!(
                    self.resources
                        .iter()
                        .filter(|(_, candidate)| {
                            candidate.book.lock().unwrap().grants.contains_key(id)
                        })
                        .count()
                        == 1,
                    "resident grant ID collision"
                );
            }
            self.verify_origins()?;
            Ok(())
        })();
        if let Err(error) = result {
            // No ticket leaves the owner socket until the whole bundle
            // has been authorized. Roll back only grants just created.
            for (state, id, _) in issued {
                state.book.lock().unwrap().revoke(&id)?;
            }
            return Err(error);
        }
        let ids: Vec<_> = issued.iter().map(|(_, id, _)| id).collect();
        let tickets = issued
            .iter()
            .map(|(_, _, ticket)| ticket.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let mut reply = json!({
            "result":"ok","grant_ids":ids,"ticket":tickets,"lease_seconds":seconds,
            "expires_at_utc":time::OffsetDateTime::now_utc().unix_timestamp() + seconds as i64
        });
        if !self.archives {
            reply["grant_id"] = json!(ids[0]);
        } else {
            reply["archives"] = self.describe()["archives"].clone();
        }
        Ok(reply)
    }
}

fn network(
    root: PathBuf,
    state: Arc<ResidentPool>,
    ip: Ipv4Addr,
    port: u16,
    rate: u64,
    sender_cc: SenderCc,
) -> Result<Network> {
    ensure!(
        (16384..=(1 << 40)).contains(&rate),
        "resident source requires an explicit capped upload rate"
    );
    let shared = Shared {
        root,
        #[cfg(test)]
        group_journal: None,
        config: RwLock::new(Config::default()),
        edit: AsyncMutex::new(()),
        enabled: true,
        relay: false,
        relay_mode: iroh::RelayMode::Disabled,
        relay_auth_configured: false,
        auto_seed: BTreeSet::new(),
        relay_only: false,
        receive_only: false,
        isolated_engine: true,
        ephemeral_seed: Some(SeedTransport::ResidentIpv4(ip, port, sender_cc)),
        resident: Some(state),
        sources: None,
        parallelism: 1,
        source_layout: super::PieceLayout::Legacy4MiB,
        stats: super::Stats::default(),
        up: super::Limits::new(rate),
        down: super::Limits::new(0),
        slots: Semaphore::new(1),
        indexing: Semaphore::new(1),
    };
    Ok(Network {
        service: Service(Arc::new(shared)),
        node: Arc::default(),
    })
}

// A dedicated local state/control root; refuse nonempty unrelated directories
// rather than adopting a host's existing service or model-store state.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Marker {
    schema: u32,
    digest: String,
    bytes: u64,
    ip: Ipv4Addr,
    port: u16,
    upload_bps: u64,
    // Missing means the historical default; do not rewrite old CUBIC roots.
    #[serde(default, skip_serializing_if = "SenderCc::is_cubic")]
    sender_cc: SenderCc,
}

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn private_dir(path: &Path) -> Result<()> {
    super::once::local_absolute(path)?;
    super::once::ancestors(path)?;
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.uid() == uid() && meta.mode() & 0o077 == 0,
        "resident directory must be owner-private and ordinary"
    );
    Ok(())
}

fn private_file(meta: &fs::Metadata) -> Result<()> {
    ensure!(
        meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.uid() == uid()
            && meta.mode() & 0o077 == 0
            && meta.nlink() == 1,
        "resident file must be owner-private and ordinary"
    );
    Ok(())
}

fn ensure_subdir(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    private_dir(path)
}

fn prepare_root(root: &Path, marker: &Marker) -> Result<fs::File> {
    prepare_root_marker(root, marker, "resident-v1.json")
}

fn prepare_root_marker<T>(root: &Path, marker: &T, marker_name: &str) -> Result<fs::File>
where
    T: Serialize + serde::de::DeserializeOwned + PartialEq,
{
    super::once::local_absolute(root)?;
    super::once::ancestors(root.parent().context("resident root parent missing")?)?;
    if !root.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    private_dir(root)?;
    let path = root.join(marker_name);
    if !path.try_exists()? {
        ensure!(
            fs::read_dir(root)?.next().is_none(),
            "resident source requires a new dedicated root"
        );
        let mut temp = tempfile::NamedTempFile::new_in(root)?;
        temp.write_all(&serde_json::to_vec(marker)?)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(&path)?;
        fs::File::open(root)?.sync_all()?;
    }
    private_file(&fs::symlink_metadata(&path)?)?;
    ensure!(
        fs::metadata(&path)?.len() <= 4096,
        "invalid resident marker"
    );
    let existing: T = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(existing == *marker, "resident source configuration differs");
    let lock = fs::OpenOptions::new()
        .write(true)
        .read(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(root.join("resident.lock"))?;
    private_file(&lock.metadata()?)?;
    lock.try_lock()
        .map_err(|_| anyhow::anyhow!("resident source already owns this root"))?;
    let p2p = root.join("p2p");
    ensure_subdir(&p2p)?;
    let identity = p2p.join("identity.key");
    if identity.try_exists()? {
        private_file(&fs::symlink_metadata(identity)?)?;
    }
    Ok(lock)
}

fn owner() -> Result<()> {
    ensure!(
        uid() != 0 && uid() == rustix::process::geteuid().as_raw(),
        "resident source requires a dedicated non-root owner"
    );
    Ok(())
}

struct SocketOwner {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketOwner {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| {
            m.file_type().is_socket()
                && m.uid() == uid()
                && m.dev() == self.dev
                && m.ino() == self.ino
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

async fn control_socket(root: &Path) -> Result<(UnixListener, SocketOwner)> {
    let path = root.join("control.sock");
    match fs::symlink_metadata(&path) {
        Ok(m) => {
            ensure!(
                m.file_type().is_socket() && m.uid() == uid(),
                "unexpected control path"
            );
            let error = timeout(CONTROL_TIMEOUT, UnixStream::connect(&path))
                .await?
                .err()
                .context("resident control socket is live")?;
            ensure!(
                error.kind() == std::io::ErrorKind::ConnectionRefused,
                "resident control socket state is uncertain"
            );
            // The process holds its exclusive root lock; only remove this
            // exact owned, disconnected socket left by its earlier crash.
            let now = fs::symlink_metadata(&path)?;
            ensure!(
                now.file_type().is_socket()
                    && now.uid() == uid()
                    && now.dev() == m.dev()
                    && now.ino() == m.ino(),
                "resident control socket changed"
            );
            fs::remove_file(&path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let listener = UnixListener::bind(&path)?;
    let meta = fs::symlink_metadata(&path)?;
    let socket = SocketOwner {
        path,
        dev: meta.dev(),
        ino: meta.ino(),
    };
    fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600))?;
    Ok((listener, socket))
}

#[derive(Args)]
pub(crate) struct SeedResident {
    /// New or previously initialized private state root, not a model store.
    #[arg(long)]
    root: PathBuf,
    /// Independently trusted local GGUF; opened read-only, never copied.
    #[arg(long)]
    file: PathBuf,
    #[arg(long)]
    sha256: String,
    #[arg(long, value_parser = clap::value_parser!(u64).range(24..=1099511627776))]
    bytes: u64,
    /// Explicit local unicast IPv4 address, not a wildcard.
    #[arg(long)]
    bind_ip: Ipv4Addr,
    #[arg(long)]
    port: u16,
    #[arg(long, value_parser = clap::value_parser!(u64).range(16384..=1099511627776))]
    upload_bps: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Issue { seconds: u64 },
    Revoke { grant_id: String },
    Status,
    Observe,
}

#[derive(Subcommand)]
enum Control {
    /// Issue a new short-lived grant, without overwriting an existing ticket.
    Issue {
        #[arg(long, value_parser = clap::value_parser!(u64).range(60..=7200))]
        seconds: u64,
        #[arg(long)]
        ticket_file: PathBuf,
    },
    /// Seal a bounded recipient grant using the trusted public certificate.
    /// The plaintext ticket never leaves memory and the OpenSSL input pipe.
    IssueCms {
        #[arg(long, value_parser = clap::value_parser!(u64).range(60..=7200))]
        seconds: u64,
        #[arg(long)]
        recipient_public: PathBuf,
        #[arg(long)]
        recipient_sha256: String,
        #[arg(long, required = true)]
        expected_digest: Vec<String>,
        #[arg(long)]
        cms_file: PathBuf,
    },
    Revoke {
        grant_id: String,
    },
    Status,
    /// Read bounded, anonymous sender transport counters; no grants or identities.
    Observe,
}

#[derive(Args)]
pub(crate) struct SeedControl {
    #[arg(long)]
    root: PathBuf,
    #[command(subcommand)]
    action: Control,
}

async fn read_control(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    stream
        .take(CONTROL_LIMIT + 1)
        .read_to_end(&mut body)
        .await?;
    ensure!(
        !body.is_empty() && body.len() as u64 <= CONTROL_LIMIT,
        "invalid resident control frame"
    );
    Ok(body)
}

fn check_peer(stream: &UnixStream) -> Result<()> {
    ensure!(
        stream.peer_cred()?.uid() == uid(),
        "resident control owner mismatch"
    );
    Ok(())
}

/// Expose only a fixed numeric projection of the existing redacted transport
/// observation. A long-lived source can have many historical sessions; never
/// let that history overflow the private 32 KiB control protocol or imply
/// omitted history is zero. No remote identities, capabilities or paths.
const OBSERVE_LIMIT: usize = 8;

fn numeric_fields(value: &Value, fields: &[&str]) -> Value {
    let mut projected = serde_json::Map::new();
    for field in fields {
        projected.insert(
            (*field).to_owned(),
            value[*field].as_u64().map_or(Value::Null, Value::from),
        );
    }
    Value::Object(projected)
}

fn project_upload_session(row: &Value, state: &str) -> Value {
    let mut out = numeric_fields(
        row,
        &[
            "attempt",
            "elapsed_ms",
            "authorized_tables",
            "prepared_pieces",
            "prepared_bytes",
            "active_pieces",
            "peak_active_pieces",
            "quic_submitted_body_bytes",
            "transport_acked_body_bytes",
            "transport_acked_pieces",
            "interrupted_pieces",
            "ack_wait_timeouts",
            "peer_stopped_pieces",
            "ack_wait_errors",
        ],
    );
    out["state"] = json!(state);
    let transport = &row["transport"];
    let mut projected = numeric_fields(
        transport,
        &[
            "direct_ipv4_paths",
            "direct_ipv6_paths",
            "relay_paths",
            "connection_quic_rx_bytes",
            "connection_quic_tx_bytes",
            "connection_sent_packets",
            "connection_lost_packets",
        ],
    );
    let selected = &transport["selected"];
    projected["selected"] = if selected.is_object() {
        let mut path = numeric_fields(
            selected,
            &[
                "rtt_ms",
                "cwnd_bytes",
                "bandwidth_estimate_bps",
                "mtu_bytes",
                "congestion_events",
                "sent_packets",
                "lost_packets",
                "quic_rx_bytes",
                "quic_tx_bytes",
            ],
        );
        path["kind"] = json!(
            selected["kind"]
                .as_str()
                .filter(|kind| matches!(*kind, "direct_ipv4" | "direct_ipv6" | "relay"))
                .unwrap_or("unknown")
        );
        path
    } else {
        Value::Null
    };
    out["transport"] = projected;
    out
}

fn observe_snapshot(
    observation: &Value,
    sender_cc: Option<&str>,
    prepared_lifetime_bytes: u64,
    upload_limit_bps: u64,
    source_uptime_ms: u64,
) -> Value {
    let project = |field: &str, state: &str| {
        let rows = observation[field]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let start = rows.len().saturating_sub(OBSERVE_LIMIT);
        let selected = rows[start..]
            .iter()
            .map(|row| project_upload_session(row, state))
            .collect::<Vec<_>>();
        (rows.len(), start, selected)
    };
    let (active_count, active_omitted, active) = project("active", "active");
    let (recent_closed_count, recent_closed_omitted, recent_closed) =
        project("recent_closed", "closed");
    json!({
        "result":"ok",
        "schema":1,
        "source_pid":std::process::id(),
        "source_uptime_ms":source_uptime_ms,
        "snapshot_utc_unix_ms":(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64,
        "sender_congestion_control": match sender_cc {
            Some(cc @ ("cubic" | "bbr3")) => Some(cc),
            _ => None,
        },
        "upload_limit_bps":upload_limit_bps,
        "prepared_lifetime_bytes":prepared_lifetime_bytes,
        "active_count":active_count,
        "active_omitted":active_omitted,
        "recent_closed_count":recent_closed_count,
        "recent_closed_omitted":recent_closed_omitted,
        "per_group_snapshot_limit":OBSERVE_LIMIT,
        "active":active,
        "recent_closed":recent_closed,
        "scope":"sender observation only; recent closed history bounded; counters reset on restart; not receiver verified bytes or wire accounting"
    })
}

async fn handle(mut stream: UnixStream, network: &Network, state: &ResidentPool) -> Result<()> {
    check_peer(&stream)?;
    let body = read_control(&mut stream).await?;
    let result = async {
        let request: Request = serde_json::from_slice(&body)?;
        let node = network.node().await?;
        let address = node.address();
        match request {
            Request::Issue { seconds } => state.issue(seconds, address),
            Request::Revoke { grant_id } => {
                let revoked = state.revoke(&grant_id)?;
                Ok(json!({"result":"ok","revoked":revoked,"grant_id":grant_id}))
            }
            Request::Observe => Ok(observe_snapshot(
                &network.service.0.stats.upload_observation(),
                node.sender_congestion_control(),
                network.service.0.stats.uploaded.load(Ordering::Relaxed),
                network.service.0.up.rate,
                state.started.elapsed().as_millis() as u64,
            )),
            Request::Status => {
                let mut reply = state.describe();
                reply["result"] = json!("ok");
                reply["node_id"] = json!(address.id.to_string());
                reply["grants"] = json!(state.grants());
                reply["uploaded"] = json!(network.service.0.stats.uploaded.load(Ordering::Relaxed));
                reply["upload_limit_bps"] = json!(network.service.0.up.rate);
                reply["scope"] = json!("owner resident direct source; expiring bearer grants");
                Ok(reply)
            }
        }
    }
    .await;
    // Remote malformed input and private values must never enter logs.
    let response = result.unwrap_or_else(|_| json!({"result":"rejected"}));
    let bytes = serde_json::to_vec(&response)?;
    ensure!(
        bytes.len() as u64 <= CONTROL_LIMIT,
        "resident control response too large"
    );
    stream.write_all(&bytes).await?;
    stream.shutdown().await?;
    Ok(())
}

impl SeedResident {
    pub(crate) async fn run(self) -> Result<()> {
        owner()?;
        ensure!(
            self.port >= 1024
                && !self.bind_ip.is_unspecified()
                && !self.bind_ip.is_multicast()
                && !self.bind_ip.is_broadcast()
                && !self.bind_ip.is_link_local(),
            "resident source requires an explicit unicast IPv4 and nonprivileged port"
        );
        let digest = format!(
            "sha256:{}",
            self.sha256.strip_prefix("sha256:").unwrap_or(&self.sha256)
        );
        let sender_cc = SenderCc::selected(false)?;
        let marker = Marker {
            schema: 1,
            digest: digest.clone(),
            bytes: self.bytes,
            ip: self.bind_ip,
            port: self.port,
            upload_bps: self.upload_bps,
            sender_cc,
        };
        let file = self.file;
        let bytes = self.bytes;
        let payload = Arc::new(
            tokio::task::spawn_blocking(move || ResidentState::open(&file, &digest, bytes))
                .await??,
        );
        let _lock = prepare_root(&self.root, &marker)?;
        run_pool(
            self.root,
            Arc::new(ResidentPool::single(payload)),
            self.bind_ip,
            self.port,
            self.upload_bps,
            sender_cc,
        )
        .await
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ArchivePin {
    name: String,
    digest: String,
    bytes: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ArchiveMarker {
    schema: u32,
    archives: Vec<ArchivePin>,
    ip: Ipv4Addr,
    port: u16,
    upload_bps: u64,
    #[serde(default, skip_serializing_if = "SenderCc::is_cubic")]
    sender_cc: SenderCc,
}

/// Caller is the official catalog selector, not an arbitrary archive hash
/// interface. Open and verify every selected original before binding.
pub(crate) async fn run_archive_bundle(
    pins: Vec<super::once::SourcePin>,
    root: PathBuf,
    ip: Ipv4Addr,
    port: u16,
    upload_bps: u64,
) -> Result<()> {
    owner()?;
    ensure!(
        port >= 1024
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && !ip.is_link_local(),
        "resident source requires an explicit unicast IPv4 and nonprivileged port"
    );
    ensure!(
        !pins.is_empty() && pins.len() <= 2,
        "invalid official archive bundle"
    );
    let sender_cc = SenderCc::selected(false)?;
    let (resources, marker) = tokio::task::spawn_blocking(move || {
        let mut resources = Vec::new();
        let mut archives = Vec::new();
        for pin in pins {
            let name = pin
                .file
                .file_name()
                .and_then(|n| n.to_str())
                .context("missing official archive name")?
                .to_owned();
            let state = Arc::new(ResidentState::open_kind(
                &pin.file,
                &pin.digest,
                pin.bytes,
                false,
            )?);
            archives.push(ArchivePin {
                name: name.clone(),
                digest: pin.digest,
                bytes: pin.bytes,
            });
            resources.push((name, state));
        }
        Ok::<_, anyhow::Error>((
            ResidentPool::archive_bundle(resources)?,
            ArchiveMarker {
                schema: 1,
                archives,
                ip,
                port,
                upload_bps,
                sender_cc,
            },
        ))
    })
    .await??;
    let _lock = prepare_root_marker(&root, &marker, "resident-archives-v1.json")?;
    run_pool(root, Arc::new(resources), ip, port, upload_bps, sender_cc).await
}

async fn run_pool(
    root: PathBuf,
    payload: Arc<ResidentPool>,
    ip: Ipv4Addr,
    port: u16,
    rate: u64,
    sender_cc: SenderCc,
) -> Result<()> {
    payload.verify_origins()?;
    let network = network(root.clone(), payload.clone(), ip, port, rate, sender_cc)?;
    let node = network.node().await?;
    ensure!(
        node.sender_congestion_control() == Some(sender_cc.label()),
        "resident sender congestion control differs"
    );
    let address = node.address();
    payload.verify_origins()?;
    let (listener, _socket) = control_socket(&root).await?;
    let mut receipt = payload.describe();
    receipt["seed_ready"] = json!(true);
    receipt["node_id"] = json!(address.id.to_string());
    receipt["live_grants"] = json!(0);
    receipt["upload_limit_bps"] = json!(rate);
    receipt["sender_congestion_control"] = json!(sender_cc.label());
    receipt["scope"] = json!("resident direct source; no grants restored");
    println!("{receipt}");
    std::io::stdout().flush()?;
    let stop = crate::shutdown_signal();
    tokio::pin!(stop);
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = &mut stop => break,
            _ = tick.tick() => payload.purge(Instant::now()),
            result = listener.accept() => {
                let (stream, _) = result?;
                let _ = timeout(CONTROL_TIMEOUT, handle(stream, &network, &payload)).await;
            }
        }
    }
    payload.clear();
    println!("{}", json!({"seed_stopped":true,"grants_revoked":true}));
    Ok(())
}

async fn transact(root: &Path, request: &Request) -> Result<Value> {
    let path = root.join("control.sock");
    let mut stream = UnixStream::connect(path).await?;
    check_peer(&stream)?;
    stream.write_all(&serde_json::to_vec(request)?).await?;
    stream.shutdown().await?;
    let response: Value = serde_json::from_slice(&read_control(&mut stream).await?)?;
    ensure!(
        response["result"] == "ok",
        "resident control operation rejected"
    );
    Ok(response)
}

fn issued_ids(response: &Value) -> Result<Vec<String>> {
    // Older single-model seed processes return grant_id only.
    let ids: Vec<String> = if let Some(rows) = response["grant_ids"].as_array() {
        rows.iter()
            .map(|id| {
                id.as_str()
                    .filter(|id| valid_id(id))
                    .map(str::to_owned)
                    .context("invalid grant ID")
            })
            .collect::<Result<_>>()?
    } else {
        vec![
            response["grant_id"]
                .as_str()
                .filter(|id| valid_id(id))
                .context("missing grant ID")?
                .to_owned(),
        ]
    };
    ensure!(
        !ids.is_empty() && ids.len() <= 2 && ids.iter().collect::<BTreeSet<_>>().len() == ids.len(),
        "invalid grant bundle"
    );
    Ok(ids)
}

fn canonical_digest(value: &str) -> Result<String> {
    let digest = format!("sha256:{}", value.strip_prefix("sha256:").unwrap_or(value));
    raw(&digest)?;
    Ok(digest)
}

fn status_digests(status: &Value) -> Result<BTreeSet<String>> {
    let values = if let Some(rows) = status["archives"].as_array() {
        rows.iter()
            .map(|row| row["digest"].as_str().context("missing archive digest"))
            .collect::<Result<Vec<_>>>()?
    } else {
        vec![
            status["digest"]
                .as_str()
                .context("missing resident model digest")?,
        ]
    };
    let count = values.len();
    let digests = values
        .into_iter()
        .map(canonical_digest)
        .collect::<Result<BTreeSet<_>>>()?;
    ensure!(
        !digests.is_empty() && digests.len() <= 2 && digests.len() == count,
        "invalid resident resource selection"
    );
    Ok(digests)
}

fn public_certificate(path: &Path, digest: &str) -> Result<Vec<u8>> {
    let bytes = fs::symlink_metadata(path)?.len();
    ensure!(
        (1..=8192).contains(&bytes),
        "recipient public certificate size"
    );
    let mut file = super::once::open_source(path, bytes)?;
    let mut pem = Vec::new();
    Read::by_ref(&mut file).take(8193).read_to_end(&mut pem)?;
    ensure!(
        pem.len() as u64 == bytes && hash(&pem) == digest,
        "recipient public certificate pin mismatch"
    );
    let text = std::str::from_utf8(&pem)?;
    ensure!(
        !text.contains('\r'),
        "recipient public certificate must use pinned LF PEM"
    );
    let body = text
        .strip_prefix("-----BEGIN CERTIFICATE-----\n")
        .and_then(|text| text.strip_suffix("-----END CERTIFICATE-----\n"))
        .context("invalid recipient public certificate PEM")?;
    ensure!(
        !body.is_empty()
            && body.ends_with('\n')
            && body.lines().all(|line| {
                !line.is_empty()
                    && line
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
            }),
        "invalid recipient public certificate PEM"
    );
    Ok(pem)
}

async fn check_recipient(cert: &Path, seconds: u64) -> Result<()> {
    // Fixed system executable; never run a PATH-supplied alternate program.
    let status = timeout(
        Duration::from_secs(20),
        Command::new("/usr/bin/openssl")
            .env_clear()
            .arg("x509")
            .arg("-in")
            .arg(cert)
            .arg("-checkend")
            .arg((seconds + 60).to_string())
            .arg("-noout")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await??;
    ensure!(
        status.success(),
        "recipient public certificate rejected by OpenSSL"
    );
    Ok(())
}

async fn seal_cms(cert: &Path, plaintext: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !plaintext.is_empty() && plaintext.len() <= CONTROL_LIMIT as usize,
        "invalid resident grant length"
    );
    timeout(Duration::from_secs(30), async {
        let mut child = Command::new("/usr/bin/openssl")
            .env_clear()
            .args([
                "cms",
                "-encrypt",
                "-binary",
                "-aes-256-gcm",
                "-outform",
                "DER",
                "-recip",
            ])
            .arg(cert)
            .args([
                "-keyopt",
                "rsa_padding_mode:oaep",
                "-keyopt",
                "rsa_oaep_md:sha256",
                "-keyopt",
                "rsa_mgf1_md:sha256",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut input = child.stdin.take().context("OpenSSL input unavailable")?;
        let write = async move {
            input.write_all(plaintext).await?;
            input.write_all(b"\n").await?;
            input.shutdown().await?;
            drop(input);
            Ok::<(), std::io::Error>(())
        };
        let ((), output) = tokio::try_join!(write, child.wait_with_output())?;
        ensure!(
            output.status.success()
                && !output.stdout.is_empty()
                && output.stdout.len() <= 64 * 1024,
            "resident CMS encryption failed"
        );
        Ok(output.stdout)
    })
    .await?
}

async fn revoke_bundle(root: &Path, ids: &[String]) -> bool {
    let mut confirmed = true;
    for id in ids {
        let result = timeout(
            CONTROL_TIMEOUT,
            transact(
                root,
                &Request::Revoke {
                    grant_id: id.to_owned(),
                },
            ),
        )
        .await;
        if !matches!(result, Ok(Ok(_))) {
            confirmed = false;
        }
    }
    confirmed
}

async fn issue_cms(
    root: &Path,
    seconds: u64,
    recipient: &Path,
    recipient_sha256: &str,
    expected: &[String],
    cms: &Path,
) -> Result<()> {
    super::once::local_absolute(cms)?;
    let parent = cms.parent().context("CMS parent missing")?;
    private_dir(parent)?;
    ensure!(!cms.try_exists()?, "resident CMS output already exists");
    let recipient_digest = canonical_digest(recipient_sha256)?;
    let pem = public_certificate(recipient, &recipient_digest)?;
    let digests = expected
        .iter()
        .map(|value| canonical_digest(value))
        .collect::<Result<BTreeSet<_>>>()?;
    ensure!(
        !digests.is_empty() && digests.len() <= 2 && digests.len() == expected.len(),
        "explicit unique expected resource pins required"
    );
    let status = timeout(CONTROL_TIMEOUT, transact(root, &Request::Status)).await??;
    ensure!(
        status_digests(&status)? == digests,
        "resident resource pins differ"
    );
    // Only the independently pinned *public certificate* is temporarily
    // written. The generated grant itself never gets a plaintext path.
    let mut cert = tempfile::NamedTempFile::new_in(parent)?;
    cert.write_all(&pem)?;
    cert.as_file().sync_all()?;
    check_recipient(cert.path(), seconds).await?;
    let response = timeout(CONTROL_TIMEOUT, transact(root, &Request::Issue { seconds })).await??;
    let ids = issued_ids(&response)?;
    let result = async {
        ensure!(
            ids.len() == digests.len(),
            "resident bundle changed before issuance"
        );
        let ticket = response["ticket"]
            .as_str()
            .context("missing resident grant")?;
        let cipher = seal_cms(cert.path(), ticket.as_bytes()).await?;
        let after = timeout(CONTROL_TIMEOUT, transact(root, &Request::Status)).await??;
        ensure!(
            status_digests(&after)? == digests
                && after["grants"]
                    .as_array()
                    .is_some_and(|rows| ids.iter().all(|id| rows
                        .iter()
                        .any(|row| row["grant_id"].as_str() == Some(id.as_str())))),
            "resident grant expired or changed before CMS publication"
        );
        let expires = response["expires_at_utc"]
            .as_i64()
            .context("invalid resident grant expiry")?;
        ensure!(
            expires > time::OffsetDateTime::now_utc().unix_timestamp(),
            "resident grant expired"
        );
        let mut output = tempfile::NamedTempFile::new_in(parent)?;
        output.write_all(&cipher)?;
        output.as_file().sync_all()?;
        output.persist_noclobber(cms)?;
        fs::File::open(parent)?.sync_all()?;
        let cipher_digest = hash(&cipher);
        Ok::<_, anyhow::Error>(json!({
            "result":"ok","grant_ids":&ids,"lease_seconds":seconds,"expires_at_utc":expires,
            "recipient_sha256":raw(&recipient_digest)?,
            "cipher_sha256":raw(&cipher_digest)?,"cipher_bytes":cipher.len(),
            "resource_digests":digests,
            "scope":"private owner receipt; share only the sealed CMS and redacted metadata"
        }))
    }
    .await;
    match result {
        Ok(receipt) => {
            println!("{receipt}");
            Ok(())
        }
        Err(error) => {
            ensure!(
                revoke_bundle(root, &ids).await,
                "CMS issue failed and grant revocation not confirmed; bounded expiry remains"
            );
            Err(error.context("CMS issue failed; newly issued grants revoked"))
        }
    }
}

impl SeedControl {
    pub(crate) async fn run(self) -> Result<()> {
        owner()?;
        private_dir(&self.root)?;
        if let Control::IssueCms {
            seconds,
            recipient_public,
            recipient_sha256,
            expected_digest,
            cms_file,
        } = &self.action
        {
            return issue_cms(
                &self.root,
                *seconds,
                recipient_public,
                recipient_sha256,
                expected_digest,
                cms_file,
            )
            .await;
        }
        if let Control::Issue {
            seconds,
            ticket_file,
        } = self.action
        {
            super::once::local_absolute(&ticket_file)?;
            private_dir(ticket_file.parent().context("ticket parent missing")?)?;
            ensure!(
                !ticket_file.try_exists()?,
                "resident ticket output already exists"
            );
            let response = timeout(
                CONTROL_TIMEOUT,
                transact(&self.root, &Request::Issue { seconds }),
            )
            .await??;
            let ids = issued_ids(&response)?;
            let ticket = response["ticket"]
                .as_str()
                .context("missing resident ticket")?;
            let result = (|| -> Result<()> {
                let parent = ticket_file.parent().context("ticket parent missing")?;
                let mut temp = tempfile::NamedTempFile::new_in(parent)?;
                temp.write_all(ticket.as_bytes())?;
                temp.write_all(b"\n")?;
                temp.as_file().sync_all()?;
                temp.persist_noclobber(&ticket_file)?;
                Ok(())
            })();
            if let Err(error) = result {
                for id in &ids {
                    let _ = timeout(
                        CONTROL_TIMEOUT,
                        transact(
                            &self.root,
                            &Request::Revoke {
                                grant_id: id.to_owned(),
                            },
                        ),
                    )
                    .await;
                }
                return Err(error);
            }
            let mut public = json!({"result":"ok","grant_ids":ids,"lease_seconds":seconds,
                "ticket_file":ticket_file,"expires_at_utc":response["expires_at_utc"]});
            if let Some(id) = response["grant_id"].as_str() {
                public["grant_id"] = json!(id);
            }
            if let Some(archives) = response["archives"].as_array() {
                public["archives"] = json!(archives);
            }
            println!("{public}");
            return Ok(());
        }
        let request = match self.action {
            Control::Status => Request::Status,
            Control::Observe => Request::Observe,
            Control::Revoke { grant_id } => Request::Revoke { grant_id },
            Control::Issue { .. } | Control::IssueCms { .. } => unreachable!(),
        };
        let mut response = timeout(CONTROL_TIMEOUT, transact(&self.root, &request)).await??;
        if let Some(object) = response.as_object_mut() {
            object.remove("ticket");
        }
        println!("{response}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_sender_observation_omits_unknown_fields_and_history() -> Result<()> {
        let make =
            |count: u64| {
                (0..count)
                .map(|attempt| json!({
                    "attempt":attempt, "elapsed_ms":u64::MAX,
                    "prepared_bytes":u64::MAX, "quic_submitted_body_bytes":u64::MAX,
                    "transport_acked_body_bytes":1, "grant_id":"do-not-disclose",
                    "transport":{"connection_lost_packets":u64::MAX,"peer":"do-not-disclose",
                        "selected":{"kind":"direct_ipv4","rtt_ms":175,"cwnd_bytes":u64::MAX,
                            "lost_packets":"do-not-disclose","address":"do-not-disclose"}}
                }))
                .collect::<Vec<_>>()
            };
        let result = observe_snapshot(
            &json!({"active":make(19),"recent_closed":make(32)}),
            Some("bbr3"),
            u64::MAX,
            2 * 1024 * 1024,
            100,
        );
        assert_eq!(result["sender_congestion_control"], "bbr3");
        assert_eq!(result["active_count"], 19);
        assert_eq!(result["active_omitted"], 11);
        assert_eq!(result["recent_closed_count"], 32);
        assert_eq!(result["recent_closed_omitted"], 24);
        assert_eq!(result["active"].as_array().unwrap().len(), OBSERVE_LIMIT);
        assert_eq!(
            result["recent_closed"].as_array().unwrap().len(),
            OBSERVE_LIMIT
        );
        assert_eq!(result["active"][0]["attempt"], 11);
        assert_eq!(result["recent_closed"][0]["attempt"], 24);
        assert_eq!(result["active"][0]["transport"]["selected"]["rtt_ms"], 175);
        assert!(result["active"][0]["transport"]["selected"]["lost_packets"].is_null());
        let encoded = serde_json::to_string(&result)?;
        assert!(!encoded.contains("do-not-disclose"));
        assert!(encoded.len() < CONTROL_LIMIT as usize);
        // Bound even the pessimistic case with every projected numeric field
        // carrying a full-width u64 instead of a short number or null.
        fn maximize_numbers(value: &mut Value) {
            match value {
                Value::Object(map) => map.values_mut().for_each(maximize_numbers),
                Value::Array(rows) => rows.iter_mut().for_each(maximize_numbers),
                Value::Number(_) | Value::Null => *value = json!(u64::MAX),
                _ => {}
            }
        }
        let mut worst = result;
        maximize_numbers(&mut worst);
        assert!(serde_json::to_vec(&worst)?.len() < CONTROL_LIMIT as usize);
        let empty = observe_snapshot(&json!({"active":[],"recent_closed":[]}), None, 0, 16384, 0);
        assert_eq!(empty["active"], json!([]));
        assert_eq!(empty["recent_closed_count"], 0);
        assert!(empty["sender_congestion_control"].is_null());
        let absent_path = project_upload_session(
            &json!({"attempt":1,"transport":{"selected":null}}),
            "closed",
        );
        assert!(absent_path["transport"]["selected"].is_null());
        let unknown_path = project_upload_session(
            &json!({"transport":{"selected":{"kind":"do-not-disclose"}}}),
            "active",
        );
        assert_eq!(unknown_path["transport"]["selected"]["kind"], "unknown");
        Ok(())
    }

    #[test]
    fn independent_expiry_and_revocation_on_same_content() -> Result<()> {
        let mut book = LeaseBook::default();
        let now = Instant::now();
        let (a, cap_a) = book.issue(60, now)?;
        let (b, cap_b) = book.issue(120, now)?;
        assert_ne!(a, b);
        assert!(cap_a != cap_b);
        assert!(
            book.authorize(&cap_a, now + Duration::from_secs(60))
                .is_err()
        );
        assert!(
            book.authorize(&cap_b, now + Duration::from_secs(60))
                .is_ok()
        );
        assert!(!book.status(now).to_string().contains(&cap_b));
        assert!(book.revoke(&b)?);
        assert!(book.authorize(&cap_b, now).is_err());
        assert!(LeaseBook::default().authorize(&cap_a, now).is_err());
        assert!(book.issue(59, now).is_err());
        assert!(book.issue(7201, now).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn pinned_table_and_piece_recheck_grants_and_preserve_other_grant() -> Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("model.gguf");
        let mut data = vec![37u8; 4096];
        data[..4].copy_from_slice(b"GGUF");
        fs::write(&file, &data)?;
        let state = ResidentState::open(&file, &hash(&data), data.len() as u64)?;
        let now = Instant::now();
        let (a, cap_a) = state.book.lock().unwrap().issue(60, now)?;
        let (_, cap_b) = state.book.lock().unwrap().issue(120, now)?;
        let stats = super::super::Stats::default();
        let limit = super::super::Limits::new(0);
        // The same authorization check is reached after preparing a table
        // and a data piece; revocation during that interval blocks both.
        state.authorize(&cap_a)?;
        let table = state.prepare(None).await?;
        let piece = state.prepare(Some(0)).await?;
        state.book.lock().unwrap().revoke(&a)?;
        assert!(
            state
                .publish(&cap_a, None, table, &limit, &stats)
                .await
                .is_err()
        );
        assert!(
            state
                .publish(&cap_a, Some(0), piece, &limit, &stats)
                .await
                .is_err()
        );
        state
            .content
            .check_index(&state.serve(&cap_b, None, &limit, &stats).await?)?;
        assert_eq!(
            hash(&state.serve(&cap_b, Some(0), &limit, &stats).await?),
            hash(&data)
        );
        assert_eq!(stats.uploaded.load(Ordering::Relaxed), data.len() as u64);
        // A changed on-disk piece must never be delivered under a live grant.
        let mut writer = fs::OpenOptions::new().write(true).open(&file)?;
        writer.write_all(b"bad!")?;
        assert!(state.serve(&cap_b, Some(0), &limit, &stats).await.is_err());
        Ok(())
    }

    #[test]
    fn dedicated_root_refuses_legacy_and_serializes_owners() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("resident");
        let marker = Marker {
            schema: 1,
            digest: hash(b"fixture"),
            bytes: 4096,
            ip: Ipv4Addr::LOCALHOST,
            port: 45831,
            upload_bps: 2 * 1024 * 1024,
            sender_cc: SenderCc::Cubic,
        };
        let lock = prepare_root(&root, &marker)?;
        assert!(prepare_root(&root, &marker).is_err());
        drop(lock);
        let reopened = prepare_root(&root, &marker)?;
        drop(reopened);
        let original = fs::read(root.join("resident-v1.json"))?;
        let mut changed: Marker = serde_json::from_slice(&original)?;
        assert_eq!(changed.sender_cc, SenderCc::Cubic);
        assert!(!String::from_utf8_lossy(&original).contains("sender_cc"));
        changed.sender_cc = SenderCc::Bbr3;
        assert!(prepare_root(&root, &changed).is_err());
        assert_eq!(fs::read(root.join("resident-v1.json"))?, original);
        let bbr_root = parent.path().join("bbr");
        let bbr_lock = prepare_root(&bbr_root, &changed)?;
        drop(bbr_lock);
        assert!(prepare_root(&bbr_root, &marker).is_err());
        let _bbr_lock = prepare_root(&bbr_root, &changed)?;
        let other = parent.path().join("legacy");
        fs::DirBuilder::new().mode(0o700).create(&other)?;
        fs::write(other.join("preserve"), b"legacy")?;
        assert!(prepare_root(&other, &marker).is_err());
        assert_eq!(fs::read(other.join("preserve"))?, b"legacy");
        Ok(())
    }

    #[test]
    fn archive_marker_binds_sender_policy_and_keeps_cubic_v1_compatible() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("archive");
        let marker = ArchiveMarker {
            schema: 1,
            archives: vec![ArchivePin {
                name: "fixture.zip".into(),
                digest: hash(b"fixture"),
                bytes: 4096,
            }],
            ip: Ipv4Addr::LOCALHOST,
            port: 45832,
            upload_bps: 2 * 1024 * 1024,
            sender_cc: SenderCc::Cubic,
        };
        let lock = prepare_root_marker(&root, &marker, "resident-archives-v1.json")?;
        drop(lock);
        let file = root.join("resident-archives-v1.json");
        let original = fs::read(&file)?;
        assert!(!String::from_utf8_lossy(&original).contains("sender_cc"));
        let mut decoded: ArchiveMarker = serde_json::from_slice(&original)?;
        assert_eq!(decoded.sender_cc, SenderCc::Cubic);
        decoded.sender_cc = SenderCc::Bbr3;
        assert!(prepare_root_marker(&root, &decoded, "resident-archives-v1.json").is_err());
        assert_eq!(fs::read(file)?, original);
        let next = parent.path().join("bbr-archive");
        let lock = prepare_root_marker(&next, &decoded, "resident-archives-v1.json")?;
        drop(lock);
        assert!(prepare_root_marker(&next, &marker, "resident-archives-v1.json").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn socket_is_private_and_owned_cleanup_is_exact() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (listener, socket) = control_socket(root.path()).await?;
        assert_eq!(fs::symlink_metadata(&socket.path)?.mode() & 0o777, 0o600);
        let client = UnixStream::connect(&socket.path).await?;
        let (server, _) = listener.accept().await?;
        check_peer(&client)?;
        check_peer(&server)?;
        drop(client);
        drop(server);
        drop(listener);
        let path = socket.path.clone();
        drop(socket);
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[tokio::test]
    async fn real_direct_resident_two_grants_and_restart() -> Result<()> {
        let root = tempfile::tempdir()?;
        let p2p = root.path().join("p2p");
        ensure_subdir(&p2p)?;
        let file = root.path().join("fixture.gguf");
        let mut data = vec![67u8; 4096];
        data[..4].copy_from_slice(b"GGUF");
        fs::write(&file, &data)?;
        let digest = hash(&data);
        let state = Arc::new(ResidentState::open(&file, &digest, data.len() as u64)?);
        let temporary = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = temporary.local_addr()?.port();
        drop(temporary);
        let source = network(
            root.path().to_path_buf(),
            Arc::new(ResidentPool::single(state.clone())),
            Ipv4Addr::LOCALHOST,
            port,
            2 * 1024 * 1024,
            SenderCc::Bbr3,
        )?;
        let address = source.node().await?.address();
        assert_eq!(
            source.node().await?.sender_congestion_control(),
            Some("bbr3")
        );
        let stable_id = address.id;
        let (id_a, a) = state.issue(60, address.clone())?;
        let (_, b) = state.issue(120, address)?;
        let a = Ticket::decode(&a)?;
        let b = Ticket::decode(&b)?;
        let receiver = crate::transport::Node::bind_receive_only(iroh::RelayMode::Disabled).await?;
        let peer = receiver.connect(a.addr.clone()).await?;
        a.content.check_index(&peer.get(&a.cap, None).await?)?;
        state.book.lock().unwrap().revoke(&id_a)?;
        assert!(peer.get(&a.cap, None).await.is_err());
        assert!(peer.get(&a.cap, Some(0)).await.is_err());
        b.content.check_index(&peer.get(&b.cap, None).await?)?;
        assert_eq!(hash(&peer.get(&b.cap, Some(0)).await?), digest);
        drop(peer);
        drop(receiver);
        drop(source);
        drop(state);

        let fresh = Arc::new(ResidentState::open(&file, &digest, data.len() as u64)?);
        let source = network(
            root.path().to_path_buf(),
            Arc::new(ResidentPool::single(fresh.clone())),
            Ipv4Addr::LOCALHOST,
            port,
            2 * 1024 * 1024,
            SenderCc::Bbr3,
        )?;
        // The aborted accept task releases the old socket asynchronously.
        for _ in 0..20 {
            if source.node().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let address = source.node().await?.address();
        assert_eq!(
            source.node().await?.sender_congestion_control(),
            Some("bbr3")
        );
        assert_eq!(address.id, stable_id);
        let receiver = crate::transport::Node::bind_receive_only(iroh::RelayMode::Disabled).await?;
        let peer = receiver.connect(address.clone()).await?;
        assert!(peer.get(&b.cap, None).await.is_err());
        assert!(peer.get(&b.cap, Some(0)).await.is_err());
        let (_, c) = fresh.issue(60, address)?;
        let c = Ticket::decode(&c)?;
        c.content.check_index(&peer.get(&c.cap, None).await?)?;
        assert_eq!(hash(&peer.get(&c.cap, Some(0)).await?), digest);
        Ok(())
    }

    #[tokio::test]
    async fn resident_replaced_origin_refuses_new_lease_without_revoking_prior() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("resident");
        let original = temp.path().join("source");
        let previous = temp.path().join("previous");
        fs::create_dir(&root)?;
        ensure_subdir(&root.join("p2p"))?;
        fs::create_dir(&original)?;
        let file = original.join("model.gguf");
        let mut data = vec![31u8; 4096];
        data[..4].copy_from_slice(b"GGUF");
        fs::write(&file, &data)?;
        let state = Arc::new(ResidentState::open(&file, &hash(&data), data.len() as u64)?);
        let pool = Arc::new(ResidentPool::single(state));
        let temporary = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = temporary.local_addr()?.port();
        drop(temporary);
        let net = network(
            root,
            pool.clone(),
            Ipv4Addr::LOCALHOST,
            port,
            2 * 1024 * 1024,
            SenderCc::Cubic,
        )?;
        let address = net.node().await?.address();
        // The synthetic ticket body is not inspected. Only grant count matters.
        assert!(pool.issue(60, address.clone()).is_ok());
        let previous_grants = pool.grants();
        assert_eq!(previous_grants.len(), 1);
        fs::rename(&original, &previous)?;
        fs::create_dir(&original)?;
        fs::write(&file, vec![99u8; data.len()])?;
        let added = pool.issue(60, address).is_ok();
        let current_grants = pool.grants();
        assert_eq!(fs::read(previous.join("model.gguf"))?, data);
        assert_eq!(fs::read(&file)?, vec![99u8; data.len()]);
        eprintln!(
            "resident new-lease after actual source replacement: accepted={added} live_grants={}",
            current_grants.len()
        );
        assert_eq!((added, current_grants.len()), (false, 1));
        assert_eq!(
            current_grants[0]["grant_id"],
            previous_grants[0]["grant_id"]
        );

        // Actual startup boundary: an invalid held origin must be refused
        // before a new endpoint or owner control socket can be established.
        let blocked_root = temp.path().join("blocked-resident-startup");
        fs::create_dir(&blocked_root)?;
        ensure_subdir(&blocked_root.join("p2p"))?;
        let reserved = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let blocked_port = reserved.local_addr()?.port();
        drop(reserved);
        let denied = timeout(
            Duration::from_secs(3),
            run_pool(
                blocked_root.clone(),
                pool.clone(),
                Ipv4Addr::LOCALHOST,
                blocked_port,
                2 * 1024 * 1024,
                SenderCc::Cubic,
            ),
        )
        .await?
        .expect_err("invalid held origin reached resident startup");
        assert!(denied.to_string().contains("ancestor identity changed"));
        assert!(!blocked_root.join("control.sock").exists());
        assert!(fs::read_dir(blocked_root.join("p2p"))?.next().is_none());
        let rebound = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, blocked_port))?;
        assert_eq!(rebound.local_addr()?.port(), blocked_port);
        assert_eq!(pool.grants().len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn resident_archive_pair_scoped_grants_and_atomic_issue() -> Result<()> {
        let root = tempfile::tempdir()?;
        ensure_subdir(&root.path().join("p2p"))?;
        let file_a = root.path().join("first.zip");
        let file_b = root.path().join("second.zip");
        let bytes_a = vec![42u8; 4096];
        let bytes_b = vec![73u8; 8192];
        fs::write(&file_a, &bytes_a)?;
        fs::write(&file_b, &bytes_b)?;
        assert!(ResidentState::open(&file_a, &hash(&bytes_a), bytes_a.len() as u64).is_err());
        assert!(
            ResidentState::open_kind(&file_a, &hash(&bytes_b), bytes_a.len() as u64, false)
                .is_err()
        );
        let a = Arc::new(ResidentState::open_kind(
            &file_a,
            &hash(&bytes_a),
            bytes_a.len() as u64,
            false,
        )?);
        let b = Arc::new(ResidentState::open_kind(
            &file_b,
            &hash(&bytes_b),
            bytes_b.len() as u64,
            false,
        )?);
        assert!(
            ResidentPool::archive_bundle(vec![
                ("a.zip".into(), a.clone()),
                ("b.zip".into(), a.clone()),
            ])
            .is_err()
        );
        let pool = Arc::new(ResidentPool::archive_bundle(vec![
            ("first.zip".into(), a.clone()),
            ("second.zip".into(), b.clone()),
        ])?);
        // An encoding/validation failure must leave no authorized ticket
        // from a partially issued bundle.
        let empty = iroh::EndpointAddr::new(iroh::SecretKey::generate().public());
        assert!(pool.issue(60, empty).is_err());
        assert!(pool.grants().is_empty());

        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();
        drop(socket);
        let source = network(
            root.path().to_path_buf(),
            pool.clone(),
            Ipv4Addr::LOCALHOST,
            port,
            2 * 1024 * 1024,
            SenderCc::Cubic,
        )?;
        let address = source.node().await?.address();
        let reply = pool.issue(120, address.clone())?;
        let ids = reply["grant_ids"].as_array().context("bundle IDs")?;
        assert_eq!(ids.len(), 2);
        let tickets = reply["ticket"]
            .as_str()
            .context("bundle tickets")?
            .lines()
            .map(Ticket::decode)
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(tickets.len(), 2);
        let receiver = crate::transport::Node::bind_receive_only(iroh::RelayMode::Disabled).await?;
        let peer = receiver.connect(address).await?;
        for (ticket, expected) in tickets.iter().zip([&bytes_a, &bytes_b]) {
            ticket
                .content
                .check_index(&peer.get(&ticket.cap, None).await?)?;
            assert_eq!(hash(&peer.get(&ticket.cap, Some(0)).await?), hash(expected));
        }
        assert!(pool.revoke(ids[0].as_str().context("first grant ID")?)?);
        assert!(peer.get(&tickets[0].cap, None).await.is_err());
        assert!(peer.get(&tickets[0].cap, Some(0)).await.is_err());
        assert_eq!(
            hash(&peer.get(&tickets[1].cap, Some(0)).await?),
            hash(&bytes_b)
        );
        assert_eq!(pool.grants().len(), 1);
        pool.clear();
        assert!(peer.get(&tickets[1].cap, None).await.is_err());
        Ok(())
    }
}
