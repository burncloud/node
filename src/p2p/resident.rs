//! Linux-only owner-operated direct source. The process and pinned file
//! outlive individual grants; capabilities are never restored on restart.
use super::{Config, Content, Network, PIECE, Service, Shared, Ticket, hash, piece_len, raw};
use crate::transport::SeedTransport;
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
    sync::{Arc, Mutex, RwLock, atomic::Ordering},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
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

/// Keep the exact independently validated file descriptor open; never follow
/// a later path replacement, copy a large payload or reopen an arbitrary path.
pub(super) struct ResidentState {
    file: Arc<fs::File>,
    content: Content,
    table: Vec<u8>,
    book: Mutex<LeaseBook>,
}

impl ResidentState {
    fn open(file: &Path, digest: &str, bytes: u64) -> Result<Self> {
        raw(digest)?;
        ensure!((24..=1 << 40).contains(&bytes), "invalid resident pin size");
        let mut file = super::once::open_source(file, bytes)?;
        let mut table = Vec::new();
        let mut sha = Sha256::new();
        let mut buf = vec![0; PIECE as usize];
        for i in 0..bytes.div_ceil(PIECE) {
            let n = (bytes - i * PIECE).min(PIECE) as usize;
            file.read_exact(&mut buf[..n])?;
            if i == 0 {
                ensure!(&buf[..4] == b"GGUF", "resident model must be GGUF");
            }
            sha.update(&buf[..n]);
            table.extend_from_slice(&Sha256::digest(&buf[..n]));
        }
        ensure!(
            file.metadata()?.len() == bytes && format!("sha256:{:x}", sha.finalize()) == digest,
            "resident source SHA-256 or length differs from independent pin"
        );
        let content = Content {
            digest: digest.to_owned(),
            size: bytes,
            index: hash(&table),
        };
        content.check()?;
        Ok(Self {
            file: Arc::new(file),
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
                "resident model piece changed"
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

fn network(
    root: PathBuf,
    state: Arc<ResidentState>,
    ip: Ipv4Addr,
    port: u16,
    rate: u64,
) -> Result<Network> {
    ensure!(
        (16384..=(1 << 40)).contains(&rate),
        "resident source requires an explicit capped upload rate"
    );
    let shared = Shared {
        root,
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
        ephemeral_seed: Some(SeedTransport::ResidentIpv4(ip, port)),
        resident: Some(state),
        sources: None,
        parallelism: 1,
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
    super::once::local_absolute(root)?;
    super::once::ancestors(root.parent().context("resident root parent missing")?)?;
    if !root.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    private_dir(root)?;
    let path = root.join("resident-v1.json");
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
    let existing: Marker = serde_json::from_slice(&fs::read(path)?)?;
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
    Revoke {
        grant_id: String,
    },
    Status,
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

async fn handle(mut stream: UnixStream, network: &Network, state: &ResidentState) -> Result<()> {
    check_peer(&stream)?;
    let body = read_control(&mut stream).await?;
    let result = async {
        let request: Request = serde_json::from_slice(&body)?;
        let address = network.node().await?.address();
        match request {
            Request::Issue { seconds } => {
                let (id, ticket) = state.issue(seconds, address)?;
                Ok::<_, anyhow::Error>(json!({"result":"ok","grant_id":id,"ticket":ticket,
                    "lease_seconds":seconds,"expires_at_utc":time::OffsetDateTime::now_utc().unix_timestamp() + seconds as i64}))
            }
            Request::Revoke { grant_id } => {
                let revoked = state.book.lock().unwrap().revoke(&grant_id)?;
                Ok(json!({"result":"ok","revoked":revoked,"grant_id":grant_id}))
            }
            Request::Status => {
                let active = state.book.lock().unwrap().status(Instant::now());
                Ok(json!({"result":"ok","node_id":address.id.to_string(),
                    "digest":state.content.digest,"bytes":state.content.size,"grants":active,
                    "uploaded":network.service.0.stats.uploaded.load(Ordering::Relaxed),
                    "upload_limit_bps":network.service.0.up.rate,
                    "scope":"owner resident direct GGUF source; expiring bearer grants"}))
            }
        }
    }
    .await;
    // Remote malformed input and private values must never enter logs.
    let response = result.unwrap_or_else(|_| json!({"result":"rejected"}));
    stream.write_all(&serde_json::to_vec(&response)?).await?;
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
        let marker = Marker {
            schema: 1,
            digest: digest.clone(),
            bytes: self.bytes,
            ip: self.bind_ip,
            port: self.port,
            upload_bps: self.upload_bps,
        };
        let file = self.file;
        let bytes = self.bytes;
        let payload = Arc::new(
            tokio::task::spawn_blocking(move || ResidentState::open(&file, &digest, bytes))
                .await??,
        );
        let _lock = prepare_root(&self.root, &marker)?;
        let network = network(
            self.root.clone(),
            payload.clone(),
            self.bind_ip,
            self.port,
            self.upload_bps,
        )?;
        let address = network.node().await?.address();
        let (listener, _socket) = control_socket(&self.root).await?;
        println!(
            "{}",
            json!({"seed_ready":true,"node_id":address.id.to_string(),
            "digest":payload.content.digest,"bytes":payload.content.size,"live_grants":0,
            "upload_limit_bps":self.upload_bps,"scope":"resident direct source; no grants restored"})
        );
        std::io::stdout().flush()?;
        let stop = crate::shutdown_signal();
        tokio::pin!(stop);
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = tick.tick() => payload.book.lock().unwrap().purge(Instant::now()),
                result = listener.accept() => {
                    let (stream, _) = result?;
                    let _ = timeout(CONTROL_TIMEOUT, handle(stream, &network, &payload)).await;
                }
            }
        }
        payload.book.lock().unwrap().grants.clear();
        println!("{}", json!({"seed_stopped":true,"grants_revoked":true}));
        Ok(())
    }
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

impl SeedControl {
    pub(crate) async fn run(self) -> Result<()> {
        owner()?;
        private_dir(&self.root)?;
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
            let id = response["grant_id"]
                .as_str()
                .filter(|id| valid_id(id))
                .context("missing grant ID")?;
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
                return Err(error);
            }
            println!(
                "{}",
                json!({"result":"ok","grant_id":id,"lease_seconds":seconds,
                "ticket_file":ticket_file,"expires_at_utc":response["expires_at_utc"]})
            );
            return Ok(());
        }
        let request = match self.action {
            Control::Status => Request::Status,
            Control::Revoke { grant_id } => Request::Revoke { grant_id },
            Control::Issue { .. } => unreachable!(),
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
        };
        let lock = prepare_root(&root, &marker)?;
        assert!(prepare_root(&root, &marker).is_err());
        drop(lock);
        let _lock = prepare_root(&root, &marker)?;
        let other = parent.path().join("legacy");
        fs::DirBuilder::new().mode(0o700).create(&other)?;
        fs::write(other.join("preserve"), b"legacy")?;
        assert!(prepare_root(&other, &marker).is_err());
        assert_eq!(fs::read(other.join("preserve"))?, b"legacy");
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
            state.clone(),
            Ipv4Addr::LOCALHOST,
            port,
            2 * 1024 * 1024,
        )?;
        let address = source.node().await?.address();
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
            fresh.clone(),
            Ipv4Addr::LOCALHOST,
            port,
            2 * 1024 * 1024,
        )?;
        // The aborted accept task releases the old socket asynchronously.
        for _ in 0..20 {
            if source.node().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let address = source.node().await?.address();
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
}
