//! Capability-based, opt-in sharing of verified GGUF weights.
//! A ticket pins both the final SHA-256 and the fixed-size piece hash table.
//! Model settings and conversations are never part of the peer protocol.
mod download;
#[cfg(any(test, feature = "inference"))]
mod lease;
#[cfg(feature = "inference")]
pub(crate) async fn receive_authorized() -> Result<()> {
    Box::pin(lease::wire::https::runtime::run()).await
}
mod piece_layout;
use piece_layout::PieceLayout;
#[cfg(feature = "inference")]
pub(crate) mod once;
#[cfg(all(target_os = "linux", feature = "inference"))]
pub(crate) mod resident;
mod stats;
#[cfg(all(feature = "inference", any(windows, test)))]
use crate::external_engine::install::{GroupJournal, OrdinaryForwardEpoch};
use crate::{
    store::{Model, Store, normalize},
    transport::Node,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use stats::{Limits, Stats};
pub(crate) use stats::{UploadPiece, UploadSession};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, SeekFrom},
    sync::{Mutex, OnceCell, Semaphore},
};

pub const PIECE: u64 = 4 * 1024 * 1024;
const MAX_PEERS: usize = 32;
const MAX_REGISTERED: usize = 512;
const PREFIX: &str = "burncloud1_";
const PREFIX_V2: &str = "burncloud2_";
fn hash(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
fn valid_hex(x: &str) -> bool {
    x.len() == 64
        && x.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn raw(s: &str) -> Result<&str> {
    s.strip_prefix("sha256:")
        .filter(|x| valid_hex(x))
        .context("invalid SHA-256")
}
#[cfg(any(test, feature = "inference"))]
fn piece_len(size: u64, i: u32) -> Result<usize> {
    let start = u64::from(i) * PIECE;
    ensure!(start < size, "piece outside blob");
    Ok((size - start).min(PIECE) as usize)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Content {
    digest: String,
    size: u64,
    index: String,
    #[serde(default, skip_serializing_if = "PieceLayout::is_legacy")]
    layout: PieceLayout,
}
impl Content {
    fn check(&self) -> Result<()> {
        raw(&self.digest)?;
        raw(&self.index)?;
        ensure!(
            self.layout.count(self.size).is_some(),
            "invalid weight size or piece geometry"
        );
        Ok(())
    }
    fn pieces(&self) -> usize {
        self.layout.count(self.size).expect("validated content") as usize
    }
    fn span(&self, i: u32) -> Result<(u64, usize)> {
        self.layout.span(self.size, i).context("piece outside blob")
    }
    fn sidecar_extension(&self, suffix: &str) -> String {
        if self.layout.is_legacy() {
            format!("swarm.{suffix}")
        } else {
            format!(
                "swarm-{}-{}.{suffix}",
                self.layout.version_tag(),
                self.index.strip_prefix("sha256:").expect("validated index")
            )
        }
    }
    fn check_index(&self, data: &[u8]) -> Result<()> {
        if Some(data.len()) != self.layout.table_bytes(self.size) || hash(data) != self.index {
            return Err(crate::diagnostics::DeploymentCode::Integrity.error("piece table mismatch"));
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    addr: iroh::EndpointAddr,
    cap: String,
    content: Content,
}
impl Ticket {
    fn id(&self) -> String {
        // A replacement link for the same seeder and digest updates its addresses and secret.
        hex::encode(&Sha256::digest(format!("{}:{}", self.addr.id, self.content.digest))[..12])
    }
    fn encode(&self) -> Result<String> {
        let prefix = if self.content.layout.is_legacy() {
            PREFIX
        } else {
            PREFIX_V2
        };
        Ok(format!(
            "{prefix}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?)
        ))
    }
    fn validate(&self) -> Result<()> {
        self.content.check()?;
        ensure!(
            valid_hex(&self.cap) && !self.addr.addrs.is_empty() && self.addr.addrs.len() <= 32,
            "invalid peer ticket"
        );
        Ok(())
    }
    fn decode(link: &str) -> Result<Self> {
        ensure!(link.len() <= 8192, "peer ticket too long");
        let (layout, encoded) = if let Some(v) = link.trim().strip_prefix(PREFIX_V2) {
            (PieceLayout::WeakLink1MiB, v)
        } else {
            (
                PieceLayout::Legacy4MiB,
                link.trim()
                    .strip_prefix(PREFIX)
                    .or_else(|| link.trim().strip_prefix("olama1_"))
                    .context("invalid peer ticket prefix")?,
            )
        };
        let data = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| anyhow::anyhow!("invalid peer ticket encoding"))?;
        let t: Self = serde_json::from_slice(&data)
            .map_err(|_| anyhow::anyhow!("invalid peer ticket data"))?;
        t.validate()?;
        ensure!(
            t.content.layout == layout,
            "peer ticket prefix and piece geometry differ"
        );
        Ok(t)
    }
}
fn tickets(v: &Value) -> Result<Vec<Ticket>> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    let list = v.as_array().context("tickets must be an array")?;
    ensure!(list.len() <= MAX_PEERS, "at most 32 tickets per request");
    list.iter()
        .map(|x| Ticket::decode(x.as_str().context("expected ticket string")?))
        .collect()
}

/// All independently selected resource pins must have a complete, consistent
/// ticket group before any connection is attempted. The last field selects
/// legacy-only piece geometry for executable archives. Does not authenticate
/// an account, authorize renewal, persist capabilities or activate content.
#[cfg(any(test, feature = "inference"))]
fn group_pinned_links(
    links: &[String],
    pins: &[(String, u64, bool)],
) -> Result<Vec<Vec<(String, Ticket)>>> {
    ensure!(
        !pins.is_empty() && links.len() <= pins.len() * MAX_PEERS,
        "too many or no resource pins"
    );
    let mut groups = vec![Vec::new(); pins.len()];
    let mut tables = vec![None::<Content>; pins.len()];
    for link in links {
        let ticket = Ticket::decode(link)?;
        let idx = pins
            .iter()
            .position(|(digest, size, _)| {
                ticket.content.digest == *digest && ticket.content.size == *size
            })
            .context("peer ticket does not match any selected resource")?;
        ensure!(
            !pins[idx].2 || ticket.content.layout.is_legacy(),
            "experimental geometry is model-only"
        );
        ensure!(
            tables[idx].as_ref().is_none_or(|c| c == &ticket.content),
            "inconsistent resource piece tables"
        );
        tables[idx] = Some(ticket.content.clone());
        ensure!(
            groups[idx].len() < MAX_PEERS,
            "too many peer tickets for resource"
        );
        groups[idx].push((link.clone(), ticket));
    }
    ensure!(
        groups.iter().all(|group| !group.is_empty()),
        "each selected resource needs a trusted peer ticket"
    );
    Ok(groups)
}

#[derive(Clone, Serialize, Deserialize)]
struct Grant {
    cap: String,
    content: Content,
    #[serde(skip)]
    sent: Arc<AtomicU64>,
    // Automatic owner-opted grants live only for this process.
    #[serde(skip)]
    automatic: bool,
}
#[derive(Default, Clone, Serialize, Deserialize)]
struct Config {
    shares: BTreeMap<String, Grant>,
    peers: BTreeMap<String, Ticket>,
    #[serde(skip)]
    auto_suppressed: BTreeSet<String>,
}

struct Shared {
    root: PathBuf,
    #[cfg(all(feature = "inference", any(windows, test)))]
    group_journal: Option<GroupJournal>,
    config: RwLock<Config>,
    edit: Mutex<()>,
    enabled: bool,
    relay: bool,
    relay_mode: iroh::RelayMode,
    relay_auth_configured: bool,
    auto_seed: BTreeSet<String>,
    relay_only: bool,
    receive_only: bool,
    isolated_engine: bool,
    #[cfg(feature = "inference")]
    ephemeral_seed: Option<crate::transport::SeedTransport>,
    #[cfg(all(target_os = "linux", feature = "inference"))]
    resident: Option<Arc<resident::ResidentPool>>,
    sources: Option<PathBuf>,
    parallelism: usize,
    source_layout: PieceLayout,
    stats: Stats,
    up: Limits,
    down: Limits,
    slots: Semaphore,
    indexing: Semaphore,
}
#[derive(Clone)]
pub struct Service(Arc<Shared>);

#[derive(Clone)]
pub struct Network {
    service: Service,
    node: Arc<OnceCell<Node>>,
}

fn number(key: &str, default: u64, min: u64, max: u64) -> Result<u64> {
    let Ok(v) = crate::config::var(key) else {
        return Ok(default);
    };
    let n = v.parse().with_context(|| format!("invalid {key}"))?;
    ensure!((min..=max).contains(&n), "{key} must be in {min}..={max}");
    Ok(n)
}

// An exact independent digest allowlist is an owner instruction; no model
// name, arbitrary URL, ticket-supplied setting, or global wildcard can opt in.
fn auto_seed_policy(
    value: Option<&str>,
    sender_enabled: bool,
    upload_limit: u64,
) -> Result<BTreeSet<String>> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    ensure!(
        sender_enabled && upload_limit >= 16384,
        "automatic seeding requires explicit sender mode and nonzero upload limit"
    );
    ensure!(
        !value.is_empty() && value.len() <= 8192,
        "invalid auto-seed digest allowlist"
    );
    let mut pins = BTreeSet::new();
    for pin in value.split(',') {
        raw(pin)?;
        ensure!(pins.insert(pin.to_owned()), "duplicate auto-seed digest");
        ensure!(pins.len() <= MAX_PEERS, "too many auto-seed digests");
    }
    Ok(pins)
}

fn persistent_config(cfg: &Config) -> Config {
    let mut saved = cfg.clone();
    saved
        .shares
        .retain(|_, grant| !grant.automatic && grant.content.layout.is_legacy());
    saved
}

async fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let path = path.to_owned();
    let data = data.to_vec();
    // Never reopen the named temporary file via tokio::fs::File. On Windows
    // its blocking I/O can retain another OS handle across drop/persist.
    // Keep write, sync, close/rename and directory sync in one blocking task.
    tokio::task::spawn_blocking(move || {
        let parent = path.parent().context("invalid state path")?;
        std::fs::create_dir_all(parent)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(&data)?;
        tmp.as_file().sync_all()?;
        // A scanner may briefly hold the file without FILE_SHARE_DELETE.
        // Retry only a transient Windows sharing/lock violation. Never delete
        // the destination, loosen its ACL or publish unverified bytes.
        let mut retries = 0;
        loop {
            match tmp.persist(&path) {
                Ok(file) => {
                    drop(file);
                    break;
                }
                Err(error)
                    if cfg!(windows)
                        && matches!(error.error.raw_os_error(), Some(32 | 33))
                        && retries < 5 =>
                {
                    tmp = error.file;
                    retries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50 * retries));
                }
                Err(error) => return Err(error).context("atomic P2P state publication failed"),
            }
        }
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })
    .await?
}

impl Shared {
    fn blob(&self, c: &Content) -> Result<PathBuf> {
        Ok(self
            .root
            .join("blobs")
            .join(format!("sha256-{}", raw(&c.digest)?)))
    }
    fn index(&self, c: &Content) -> Result<PathBuf> {
        Ok(self
            .root
            .join("p2p")
            .join(format!("{}.hashes", raw(&c.index)?)))
    }
    fn config(&self) -> Config {
        self.config.read().unwrap().clone()
    }
    // An administrator can mount a read-only, atomically updated fleet list.
    // It is consulted only on pulls. It never exports a local grant.
    async fn catalog(&self) -> Result<Vec<Ticket>> {
        let Some(path) = &self.sources else {
            return Ok(Vec::new());
        };
        const LIMIT: u64 = 8193 * MAX_REGISTERED as u64;
        let meta = tokio::fs::metadata(path).await?;
        ensure!(meta.is_file() && meta.len() <= LIMIT, "invalid source file");
        let mut input = String::new();
        File::open(path)
            .await?
            .take(LIMIT + 1)
            .read_to_string(&mut input)
            .await?;
        ensure!(input.len() as u64 <= LIMIT, "source file too large");
        let mut contacts = Vec::new();
        for line in input
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            ensure!(contacts.len() < MAX_REGISTERED, "too many sources");
            contacts.push(Ticket::decode(line)?);
        }
        Ok(contacts)
    }
    fn require(&self) -> Result<()> {
        ensure!(self.enabled, "P2P is disabled by BURNCLOUD_P2P");
        Ok(())
    }
    async fn edit<F>(&self, change: F) -> Result<()>
    where
        F: FnOnce(&mut Config) -> Result<()>,
    {
        self.edit_with_persistence(change, true).await
    }
    async fn edit_with_persistence<F>(&self, change: F, persist: bool) -> Result<()>
    where
        F: FnOnce(&mut Config) -> Result<()>,
    {
        ensure!(
            !self.receive_only,
            "receiver-only P2P never saves capabilities"
        );
        let _guard = self.edit.lock().await;
        let mut cfg = self.config();
        change(&mut cfg)?;
        ensure!(
            cfg.peers.len() <= MAX_REGISTERED,
            "too many registered peers"
        );
        ensure!(cfg.shares.len() <= MAX_REGISTERED, "too many active shares");
        if persist {
            atomic_write(
                &self.root.join("p2p/state.json"),
                &serde_json::to_vec(&persistent_config(&cfg))?,
            )
            .await?;
        }
        *self.config.write().unwrap() = cfg;
        Ok(())
    }
    fn require_ordinary_grant(&self, name: &str, grant: &Grant) -> Result<()> {
        if self.isolated_engine {
            return Ok(());
        }
        #[cfg(feature = "inference")]
        if self.ephemeral_seed.is_some() {
            return Ok(());
        }
        crate::store::require_unsupported_share(&self.root, name, &grant.content.digest)?;
        #[cfg(all(feature = "inference", any(windows, test)))]
        crate::store::require_group_forwarding(
            self.group_journal.as_ref(),
            name,
            &grant.content.digest,
        )?;
        Ok(())
    }

    fn grant_binding(&self, cap: &str) -> Result<(String, Grant)> {
        let config = self
            .config
            .read()
            .map_err(|_| anyhow::anyhow!("peer share state unavailable"))?;
        let (name, grant) = config
            .shares
            .iter()
            .find(|(_, grant)| grant.cap == cap)
            .context("share unavailable")?;
        self.require_ordinary_grant(name, grant)?;
        Ok((name.clone(), grant.clone()))
    }
    #[cfg(all(test, unix))]
    fn grant(&self, cap: &str) -> Result<Grant> {
        Ok(self.grant_binding(cap)?.1)
    }
    fn guarded_ordinary(&self, name: &str, grant: &Grant) -> bool {
        if self.isolated_engine {
            return false;
        }
        #[cfg(feature = "inference")]
        if self.ephemeral_seed.is_some() {
            return false;
        }
        name == crate::store::FIXED_ALIAS || crate::store::fixed_group_pin(&grant.content.digest)
    }
}

pub(crate) struct PreparedResponse {
    pub(crate) data: Vec<u8>,
    pub(crate) authorization: Option<ForwardAuthorization>,
}
pub(crate) struct ForwardAuthorization {
    service: Service,
    name: String,
    grant: Grant,
    piece: bool,
    #[cfg(all(feature = "inference", any(windows, test)))]
    epoch: Option<OrdinaryForwardEpoch>,
}
impl ForwardAuthorization {
    fn prepare(service: &Service, name: String, grant: Grant, piece: bool) -> Result<Option<Self>> {
        let shared = &service.0;
        if !shared.guarded_ordinary(&name, &grant) {
            return Ok(None);
        }
        let config = shared
            .config
            .read()
            .map_err(|_| anyhow::anyhow!("peer share state unavailable"))?;
        Self::require_binding(&config, &name, &grant)?;
        shared.require_ordinary_grant(&name, &grant)?;
        #[cfg(all(feature = "inference", any(windows, test)))]
        let epoch = shared
            .group_journal
            .as_ref()
            .map(|journal| {
                journal.ordinary_forward_epoch(crate::store::fixed_group_pin(&grant.content.digest))
            })
            .transpose()?;
        Ok(Some(Self {
            service: service.clone(),
            name,
            grant,
            piece,
            #[cfg(all(feature = "inference", any(windows, test)))]
            epoch,
        }))
    }
    fn require_binding(config: &Config, name: &str, grant: &Grant) -> Result<()> {
        ensure!(
            config
                .shares
                .get(name)
                .is_some_and(|current| current.cap == grant.cap
                    && current.content == grant.content
                    && Arc::ptr_eq(&current.sent, &grant.sent)),
            "queued ordinary share authorization changed"
        );
        Ok(())
    }
    /// Config read then same owner generation lock, only for one local poll.
    pub(crate) fn authorize<T>(&self, submit: impl FnOnce() -> T) -> Result<T> {
        let shared = &self.service.0;
        let config = shared
            .config
            .read()
            .map_err(|_| anyhow::anyhow!("peer share state unavailable"))?;
        Self::require_binding(&config, &self.name, &self.grant)?;
        #[cfg(all(feature = "inference", any(windows, test)))]
        if let Some(epoch) = &self.epoch {
            return epoch.authorize(submit);
        }
        shared.require_ordinary_grant(&self.name, &self.grant)?;
        Ok(submit())
    }
    pub(crate) fn accepted(&self, bytes: u64) {
        if self.piece {
            self.grant.sent.fetch_add(bytes, Ordering::Relaxed);
            self.service
                .0
                .stats
                .uploaded
                .fetch_add(bytes, Ordering::Relaxed);
        }
    }
}

impl Service {
    pub(crate) fn upload_session(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> Arc<UploadSession> {
        self.0.stats.upload_session(connection)
    }
    pub(crate) async fn prepare_response(
        &self,
        cap: &str,
        piece: Option<u32>,
    ) -> Result<PreparedResponse> {
        let s = &self.0;
        #[cfg(all(target_os = "linux", feature = "inference"))]
        if let Some(resident) = &s.resident {
            return Ok(PreparedResponse {
                data: resident.serve(cap, piece, &s.up, &s.stats).await?,
                authorization: None,
            });
        }
        let (name, grant) = s.grant_binding(cap)?;
        let authorization =
            ForwardAuthorization::prepare(self, name, grant.clone(), piece.is_some())?;
        let c = &grant.content;
        let path = s.blob(c)?;
        let mut file = File::open(path).await?;
        ensure!(
            file.metadata().await?.len() == c.size,
            "shared weight changed"
        );
        let Some(i) = piece else {
            let mut buf = Vec::new();
            File::open(s.index(c)?)
                .await?
                .take(32 * c.pieces() as u64 + 1)
                .read_to_end(&mut buf)
                .await?;
            c.check_index(&buf)?;
            if let Some(guard) = &authorization {
                guard.authorize(|| ())?;
            } else {
                s.grant_binding(cap)?;
            }
            return Ok(PreparedResponse {
                data: buf,
                authorization,
            });
        };
        let (offset, n) = c.span(i)?;
        let mut data = vec![0u8; n];
        file.seek(SeekFrom::Start(offset)).await?;
        file.read_exact(&mut data).await?;
        let mut index = File::open(s.index(c)?).await?;
        index.seek(SeekFrom::Start(u64::from(i) * 32)).await?;
        let mut expected = [0u8; 32];
        index.read_exact(&mut expected).await?;
        ensure!(
            Sha256::digest(&data)[..] == expected,
            "changed weight piece"
        );
        s.up.pace(n as u64).await;
        if let Some(guard) = &authorization {
            guard.authorize(|| ())?;
        } else {
            s.grant_binding(cap)?;
            grant.sent.fetch_add(n as u64, Ordering::Relaxed);
            s.stats.uploaded.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(PreparedResponse {
            data,
            authorization,
        })
    }
    #[cfg(all(test, any(unix, all(feature = "inference", not(windows)))))]
    pub async fn serve(&self, cap: &str, piece: Option<u32>) -> Result<Vec<u8>> {
        let PreparedResponse {
            data,
            authorization,
        } = self.prepare_response(cap, piece).await?;
        if let Some(guard) = authorization {
            guard.authorize(|| guard.accepted(data.len() as u64))?;
        }
        Ok(data)
    }
}

#[cfg(all(test, any(feature = "inference", unix)))]
pub(crate) async fn queue_fixture(
    root: &Path,
    choices: &Path,
) -> Result<(Store, Service, Vec<u8>, Vec<u8>)> {
    #[cfg(feature = "inference")]
    crate::external_engine::install::recovered_legacy_fixture(choices)?;
    #[cfg(not(feature = "inference"))]
    let _ = choices;
    let store = Store::new(root.to_owned())?;
    #[cfg(feature = "inference")]
    let store = {
        let mut store = store;
        store.set_group_fixture(choices)?;
        store
    };
    let service = store.network.service.clone();
    let guarded = vec![0x42; usize::try_from(PIECE)?];
    let ordinary = b"independent ordinary weight".to_vec();
    let mut cfg = Config::default();
    tokio::fs::create_dir_all(root.join("p2p")).await?;
    for (name, cap, data) in [
        (crate::store::FIXED_ALIAS, "a", &guarded),
        ("ordinary:latest", "b", &ordinary),
    ] {
        let table = Sha256::digest(data).to_vec();
        let content = Content {
            digest: hash(data),
            size: data.len() as u64,
            index: hash(&table),
            layout: PieceLayout::Legacy4MiB,
        };
        tokio::fs::write(store.path(&content.digest)?, data).await?;
        tokio::fs::write(service.0.index(&content)?, &table).await?;
        cfg.shares.insert(
            name.into(),
            Grant {
                cap: cap.repeat(64),
                content,
                sent: Arc::default(),
                automatic: false,
            },
        );
    }
    tokio::fs::write(root.join("p2p/state.json"), serde_json::to_vec(&cfg)?).await?;
    *service
        .0
        .config
        .write()
        .map_err(|_| anyhow::anyhow!("fixture config poisoned"))? = cfg;
    Ok((store, service, guarded, ordinary))
}

#[cfg(all(test, any(feature = "inference", unix)))]
pub(crate) fn queue_regrant_fixture(service: &Service) -> Result<()> {
    let mut config = service
        .0
        .config
        .write()
        .map_err(|_| anyhow::anyhow!("fixture config poisoned"))?;
    let name = crate::store::FIXED_ALIAS;
    let mut grant = config
        .shares
        .remove(name)
        .context("fixture grant missing")?;
    grant.sent = Arc::default();
    config.shares.insert(name.into(), grant);
    Ok(())
}

fn initial_config(root: &Path, windows_local_only: bool) -> Result<Config> {
    if windows_local_only {
        return Ok(Config::default());
    }
    let cfg = match std::fs::read(root.join("p2p/state.json")) {
        Ok(data) => serde_json::from_slice::<Config>(&data).context("invalid peer state")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(e.into()),
    };
    for (name, g) in &cfg.shares {
        ensure!(
            name == &normalize(name)? && valid_hex(&g.cap),
            "invalid share state"
        );
        g.content.check()?;
        ensure!(
            g.content.layout.is_legacy(),
            "experimental grant cannot be restored"
        );
    }
    for t in cfg.peers.values() {
        t.validate()?;
        ensure!(
            t.content.layout.is_legacy(),
            "experimental ticket cannot be restored"
        );
    }
    Ok(cfg)
}

// Explicit owner-only force-relay policy. A ticket cannot set this option.
// No public relay discovery is enabled by it: the owner must supply a custom
// relay allowlist and choose an already receiver-only mode.
fn receiver_relay_only(
    value: Option<&str>,
    receive_only: bool,
    relay_mode: &iroh::RelayMode,
) -> Result<bool> {
    let enabled = match value {
        None | Some("0") => false,
        Some("1") => true,
        _ => anyhow::bail!("BURNCLOUD_P2P_RELAY_ONLY must be 0 or 1"),
    };
    ensure!(
        !enabled || (receive_only && matches!(relay_mode, iroh::RelayMode::Custom(_))),
        "BURNCLOUD_P2P_RELAY_ONLY=1 requires receive-relay and explicit owner relay URLs"
    );
    Ok(enabled)
}

fn validate_model_network_mode(mode: &str) -> Result<()> {
    ensure!(
        matches!(
            mode,
            "off" | "direct" | "relay" | "receive-direct" | "receive-relay"
        ),
        "BURNCLOUD_P2P must be off, direct, relay, receive-direct or receive-relay"
    );
    ensure!(
        !cfg!(windows) || matches!(mode, "off" | "receive-direct" | "receive-relay"),
        "Windows private P2P identity ACL and lifecycle are not yet verified; native Windows pilot is local-only"
    );
    Ok(())
}

impl Network {
    #[cfg(all(feature = "inference", any(windows, test)))]
    pub(crate) fn group_journal(&self) -> Option<&GroupJournal> {
        self.service.0.group_journal.as_ref()
    }

    #[cfg(all(feature = "inference", test))]
    pub(crate) fn set_group_fixture(&mut self, journal: Option<GroupJournal>) -> Result<()> {
        Arc::get_mut(&mut self.service.0)
            .context("cannot replace journal on a shared fixture")?
            .group_journal = journal;
        Ok(())
    }

    #[cfg(feature = "inference")]
    pub(crate) fn new_authorized_receiver(root: PathBuf) -> Result<Self> {
        Self::with_mode(root, "receive-direct".into(), false)
    }

    pub fn new(root: PathBuf) -> Result<Self> {
        let mode = match crate::config::var("BURNCLOUD_P2P") {
            Ok(mode) => mode,
            Err(std::env::VarError::NotPresent) => {
                #[cfg(feature = "inference")]
                let receive = crate::external_engine::install::preferred_model_receive(&root);
                #[cfg(not(feature = "inference"))]
                let receive = false;
                if receive {
                    "receive-direct"
                } else if cfg!(windows) {
                    "off"
                } else {
                    "direct"
                }
                .into()
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("BURNCLOUD_P2P must be UTF-8");
            }
        };
        Self::with_mode(root, mode, false)
    }

    #[cfg(feature = "inference")]
    pub(crate) fn new_engine(root: PathBuf, relay: bool, receiving: bool) -> Result<Self> {
        let mode = match (relay, receiving) {
            (false, true) => "receive-direct",
            (true, true) => "receive-relay",
            (false, false) => "direct",
            (true, false) => "relay",
        };
        Self::with_mode(root, mode.into(), true)
    }

    fn with_mode(root: PathBuf, mode: String, isolated_engine: bool) -> Result<Self> {
        validate_model_network_mode(&mode)?;
        let receive_only = matches!(mode.as_str(), "receive-direct" | "receive-relay");
        let relay = matches!(mode.as_str(), "relay" | "receive-relay");
        let configured = match crate::config::var("BURNCLOUD_P2P_RELAY_URLS") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("BURNCLOUD_P2P_RELAY_URLS must be UTF-8")
            }
        };
        // Auth file is explicit BurnCloud owner configuration only. Its
        // path is not a ticket field or legacy alias, and secret bytes never
        // enter the process environment. Unsupported builds fail closed.
        let auth_path = std::env::var_os("BURNCLOUD_P2P_RELAY_AUTH_FILE");
        ensure!(
            auth_path.is_none() || (relay && configured.is_some()),
            "private relay authorization requires explicit owner relay URLs"
        );
        let mut auth = auth_path
            .as_ref()
            .map(|p| crate::transport::read_owner_relay_auth(&PathBuf::from(p.as_os_str())))
            .transpose()?;
        let relay_mode = crate::transport::configured_relay_mode_with_auth(
            relay,
            configured.as_deref(),
            auth.as_deref(),
        );
        if let Some(raw) = &mut auth {
            raw.fill(0);
        }
        let relay_mode = relay_mode?;
        let relay_auth_configured = auth_path.is_some();
        let explicit_relay_only = match crate::config::var("BURNCLOUD_P2P_RELAY_ONLY") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("BURNCLOUD_P2P_RELAY_ONLY must be UTF-8")
            }
        };
        let relay_only =
            receiver_relay_only(explicit_relay_only.as_deref(), receive_only, &relay_mode)?;
        let sources = if isolated_engine {
            None
        } else {
            crate::config::var_os("BURNCLOUD_P2P_SOURCES").map(Into::into)
        };
        ensure!(
            !receive_only
                || isolated_engine
                || (sources.is_none() && crate::config::var_os("BURNCLOUD_P2P_PORT").is_none()),
            "receiver-only P2P requires explicit per-request tickets and ephemeral ports"
        );
        // Never read legacy private state in receive-only mode (any OS), nor
        // in default Windows local-only mode. Only explicit request tickets.
        let cfg = if isolated_engine {
            Config::default()
        } else {
            initial_config(&root, cfg!(windows) || receive_only)?
        };
        let rate = |name| -> Result<Limits> {
            let n = number(name, 0, 0, 1 << 40)?;
            ensure!(
                n == 0 || n >= 16384,
                "{name} must be zero or at least 16384 bytes/s"
            );
            Ok(Limits::new(n))
        };
        let up = rate("BURNCLOUD_P2P_UPLOAD_BPS")?;
        let auto_seed = if isolated_engine {
            BTreeSet::new()
        } else {
            let value = match std::env::var("BURNCLOUD_P2P_AUTO_SEED_DIGESTS") {
                Ok(value) => Some(value),
                Err(std::env::VarError::NotPresent) => None,
                Err(std::env::VarError::NotUnicode(_)) => {
                    anyhow::bail!("BURNCLOUD_P2P_AUTO_SEED_DIGESTS must be UTF-8")
                }
            };
            auto_seed_policy(
                value.as_deref(),
                !cfg!(windows)
                    && (mode == "direct"
                        || (mode == "relay"
                            && matches!(&relay_mode, iroh::RelayMode::Custom(_))
                            && relay_auth_configured))
                    && std::env::var("BURNCLOUD_P2P").is_ok_and(|v| v == mode),
                up.rate,
            )?
        };
        // Experimental small-piece sharing is explicitly selected by the owner,
        // manual and process-local. The old persistent grant catalog stays v1.
        let source_layout = match std::env::var("BURNCLOUD_P2P_EXPERIMENTAL_LAYOUT") {
            Err(std::env::VarError::NotPresent) => PieceLayout::Legacy4MiB,
            Ok(v) if v == "1m" => {
                ensure!(
                    mode == "direct"
                        && std::env::var("BURNCLOUD_P2P").is_ok_and(|v| v == "direct")
                        && !receive_only
                        && !isolated_engine
                        && up.rate >= 16384
                        && auto_seed.is_empty(),
                    "experimental 1m layout requires explicit capped manual direct source"
                );
                PieceLayout::WeakLink1MiB
            }
            _ => anyhow::bail!("invalid BURNCLOUD_P2P_EXPERIMENTAL_LAYOUT"),
        };
        #[cfg(all(windows, feature = "inference"))]
        let group_journal = (!isolated_engine).then(|| GroupJournal::for_store(&root));
        let shared = Shared {
            root,
            #[cfg(all(windows, feature = "inference"))]
            group_journal,
            #[cfg(all(not(windows), test, feature = "inference"))]
            group_journal: None,
            config: RwLock::new(cfg),
            edit: Mutex::new(()),
            enabled: mode != "off",
            relay,
            relay_mode,
            relay_auth_configured,
            auto_seed,
            relay_only,
            receive_only,
            isolated_engine,
            #[cfg(feature = "inference")]
            ephemeral_seed: None,
            #[cfg(all(target_os = "linux", feature = "inference"))]
            resident: None,
            sources,
            parallelism: number("BURNCLOUD_P2P_PARALLELISM", 6, 1, 16)? as usize,
            source_layout,
            stats: Stats::default(),
            up,
            down: rate("BURNCLOUD_P2P_DOWNLOAD_BPS")?,
            slots: Semaphore::new(4),
            indexing: Semaphore::new(1),
        };
        Ok(Self {
            service: Service(Arc::new(shared)),
            node: Arc::default(),
        })
    }
    /// Dedicated standalone seed constructor; never reachable through the
    /// ordinary server mode or legacy Windows sender configuration.
    #[cfg(feature = "inference")]
    pub(crate) fn new_ephemeral_seed(
        root: PathBuf,
        transport: crate::transport::SeedTransport,
    ) -> Result<Self> {
        use crate::transport::SeedTransport;
        #[cfg(target_os = "linux")]
        ensure!(
            !matches!(transport, SeedTransport::ResidentIpv4(..)),
            "resident source requires dedicated owner-state construction"
        );
        let rate = std::env::var("BURNCLOUD_P2P_UPLOAD_BPS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| (16384..=(1 << 40)).contains(n))
            .context("one-shot seed requires explicit capped upload rate")?;
        let relay = matches!(transport, SeedTransport::AuthenticatedRelay);
        let mode = if relay {
            let configured = std::env::var("BURNCLOUD_P2P_RELAY_URLS")
                .context("one-shot relay requires explicit owner HTTPS relay URLs")?;
            let auth_path = std::env::var_os("BURNCLOUD_P2P_RELAY_AUTH_FILE")
                .context("one-shot relay requires protected owner authorization file")?;
            let mut auth = crate::transport::read_owner_relay_auth(&PathBuf::from(auth_path))?;
            let mode = crate::transport::configured_relay_mode_with_auth(
                true,
                Some(&configured),
                Some(&auth),
            );
            auth.fill(0);
            mode?
        } else {
            iroh::RelayMode::Disabled
        };
        let shared = Shared {
            root,
            #[cfg(any(windows, test))]
            group_journal: None,
            config: RwLock::new(Config::default()),
            edit: Mutex::new(()),
            enabled: true,
            relay,
            relay_mode: mode,
            relay_auth_configured: relay,
            auto_seed: BTreeSet::new(),
            relay_only: relay,
            receive_only: false,
            isolated_engine: true,
            ephemeral_seed: Some(transport),
            #[cfg(all(target_os = "linux", feature = "inference"))]
            resident: None,
            sources: None,
            parallelism: 1,
            source_layout: PieceLayout::Legacy4MiB,
            stats: Stats::default(),
            up: Limits::new(rate),
            down: Limits::new(0),
            slots: Semaphore::new(1),
            indexing: Semaphore::new(1),
        };
        Ok(Self {
            service: Service(Arc::new(shared)),
            node: Arc::default(),
        })
    }

    async fn node(&self) -> Result<&Node> {
        let s = &self.service.0;
        s.require()?;
        self.node
            .get_or_try_init(|| async {
                #[cfg(feature = "inference")]
                if let Some(transport) = s.ephemeral_seed {
                    return Node::bind_ephemeral_seed(
                        s.relay_mode.clone(),
                        self.service.clone(),
                        transport,
                        &s.root.join("p2p"),
                    )
                    .await;
                }
                if s.receive_only {
                    return if s.relay_only {
                        Node::bind_receive_only_with_policy(s.relay_mode.clone(), true).await
                    } else {
                        Node::bind_receive_only(s.relay_mode.clone()).await
                    };
                }
                let root = s.root.join("p2p");
                tokio::fs::create_dir_all(&root).await?;
                Node::bind(
                    &root,
                    s.relay_mode.clone(),
                    self.service.clone(),
                    s.isolated_engine,
                )
                .await
            })
            .await
    }
    pub async fn restore(&self) -> Result<()> {
        let s = &self.service.0;
        let allowed = s.enabled
            && s.config
                .read()
                .map_err(|_| anyhow::anyhow!("peer share state unavailable"))?
                .shares
                .iter()
                .any(|(name, grant)| s.require_ordinary_grant(name, grant).is_ok());
        if allowed {
            self.node().await?;
        }
        Ok(())
    }
    pub(crate) fn model_transfer_failure(
        &self,
    ) -> Option<crate::diagnostics::ModelTransferFailure> {
        self.service.0.stats.model_failure()
    }
    pub fn status(&self) -> Value {
        let s = &self.service.0;
        let cfg = s.config();
        let peers:Vec<_>=cfg.peers.iter().map(|(id,t)|json!({"id":id,"node_id":t.addr.id.to_string(),"digest":t.content.digest,"size":t.content.size})).collect();
        let shares:Vec<_>=cfg.shares.iter().map(|(m,g)|json!({"model":m,"digest":g.content.digest,"size":g.content.size,"uploaded":g.sent.load(Ordering::Relaxed),"automatic":g.automatic})).collect();
        let (active, last) = s.stats.snapshots();
        let relay_policy = match &s.relay_mode {
            iroh::RelayMode::Disabled => "disabled",
            iroh::RelayMode::Custom(_) => "custom",
            _ => "public",
        };
        json!({"enabled":s.enabled,"relay":s.relay,"relay_policy":relay_policy,"relay_auth_configured":s.relay_auth_configured,"relay_only":s.relay_only,"receive_only":s.receive_only,"source_file":s.sources.is_some(),"node_id":self.node.get().map(|n|n.address().id.to_string()).unwrap_or_default(),
            "network_observation":self.node.get().map(Node::network_observation),
            "upload_observation":s.stats.upload_observation(),
            "sender_congestion_control":self.node.get().and_then(Node::sender_congestion_control),
            "source_piece_bytes":s.source_layout.piece_bytes(),
            "auto_seed_enabled":!s.auto_seed.is_empty(),"parallelism":s.parallelism,"upload_limit_bps":s.up.rate,"download_limit_bps":s.down.rate,
            "uploaded":s.stats.uploaded.load(Ordering::Relaxed),"downloaded":s.stats.downloaded.load(Ordering::Relaxed),
            "peers":peers,"shares":shares,"active":active,"last":last})
    }
    pub async fn add(&self, links: &Value) -> Result<()> {
        let list = tickets(links)?;
        ensure!(!list.is_empty(), "no peer tickets supplied");
        ensure!(
            list.iter().all(|t| t.content.layout.is_legacy()),
            "experimental tickets must be per-request and cannot be persisted"
        );
        let s = &self.service.0;
        s.require()?;
        s.edit(|cfg| {
            for t in list {
                cfg.peers.insert(t.id(), t);
            }
            Ok(())
        })
        .await
    }
    pub async fn remove(&self, id: &str) -> Result<()> {
        self.service
            .0
            .edit(|cfg| {
                cfg.peers.remove(id).context("unknown peer")?;
                Ok(())
            })
            .await
    }
    pub async fn unshare(&self, name: &str) -> Result<()> {
        let name = normalize(name)?;
        if !self
            .service
            .0
            .config
            .read()
            .unwrap()
            .shares
            .contains_key(&name)
        {
            return Ok(());
        }
        self.service
            .0
            .edit(|cfg| {
                if let Some(grant) = cfg.shares.remove(&name)
                    && self.service.0.auto_seed.contains(&grant.content.digest)
                {
                    cfg.auto_suppressed.insert(grant.content.digest);
                }
                Ok(())
            })
            .await
    }

    /// A process-owned engine seed is intentionally ephemeral. Only the
    /// caller's already verified official archive is in the isolated blob
    /// store. Never publish a GGUF manifest or persist an engine capability.
    #[cfg(feature = "inference")]
    pub(crate) async fn share_engine_archive(
        &self,
        store: &Store,
        digest: &str,
        size: u64,
    ) -> Result<String> {
        let s = &self.service.0;
        s.require()?;
        ensure!(!s.receive_only, "engine receiver cannot seed");
        self.share_verified_blob(store.path(digest)?, digest, size)
            .await
    }

    #[cfg(feature = "inference")]
    pub(crate) async fn share_ephemeral_blob(&self, digest: &str, size: u64) -> Result<String> {
        let s = &self.service.0;
        ensure!(
            s.ephemeral_seed.is_some(),
            "not a standalone ephemeral seed"
        );
        let path = s
            .root
            .join("blobs")
            .join(format!("sha256-{}", raw(digest)?));
        self.share_verified_blob(path, digest, size).await
    }

    #[cfg(feature = "inference")]
    async fn share_verified_blob(&self, path: PathBuf, digest: &str, size: u64) -> Result<String> {
        let s = &self.service.0;
        let _permit = s
            .indexing
            .try_acquire()
            .context("another archive is being indexed")?;
        let mut file = File::open(path).await?;
        ensure!(
            file.metadata().await?.len() == size,
            "archive size mismatch"
        );
        let mut table = Vec::new();
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; PIECE as usize];
        for i in 0..size.div_ceil(PIECE) {
            let n = piece_len(size, i as u32)?;
            file.read_exact(&mut buffer[..n]).await?;
            hasher.update(&buffer[..n]);
            table.extend_from_slice(&Sha256::digest(&buffer[..n]));
        }
        ensure!(
            format!("sha256:{:x}", hasher.finalize()) == digest,
            "cannot seed corrupt official archive"
        );
        let content = Content {
            digest: digest.to_owned(),
            size,
            index: hash(&table),
            layout: PieceLayout::Legacy4MiB,
        };
        content.check()?;
        atomic_write(&s.index(&content)?, &table).await?;
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)
            .map_err(|_| anyhow::anyhow!("could not create a private engine ticket"))?;
        let node = self.node().await?;
        let grant = Grant {
            content: content.clone(),
            cap: hex::encode(key),
            sent: Arc::default(),
            automatic: false,
        };
        {
            let mut cfg = s.config.write().unwrap();
            ensure!(cfg.shares.len() < MAX_REGISTERED, "too many archive grants");
            cfg.shares.insert(digest.to_owned(), grant.clone());
        }
        Ticket {
            addr: node.address(),
            cap: grant.cap,
            content,
        }
        .encode()
    }

    /// Validate every explicit supplied ticket against the selected official
    /// archive identities before ANY network connection. Mixed release or
    /// arbitrary executable pins never become a download request.
    #[cfg(feature = "inference")]
    pub(crate) fn engine_ticket_groups(
        links: &[String],
        pins: &[(String, u64)],
    ) -> Result<Vec<Value>> {
        let resources: Vec<_> = pins
            .iter()
            .map(|(digest, size)| (digest.clone(), *size, true))
            .collect();
        Ok(group_pinned_links(links, &resources)?
            .into_iter()
            .map(|group| json!(group.into_iter().map(|(link, _)| link).collect::<Vec<_>>()))
            .collect())
    }

    /// Only a completed independently pinned model fetch can call this.
    /// The owner can inspect the status and explicitly obtain/share a ticket;
    /// no capability is emitted into the download response or public discovery.
    pub(crate) async fn auto_seed_verified(
        &self,
        store: &Store,
        name: &str,
        digest: &str,
    ) -> &'static str {
        let s = &self.service.0;
        if !s.auto_seed.contains(digest) {
            return "not-authorized";
        }
        if s.config.read().unwrap().auto_suppressed.contains(digest) {
            return "revoked";
        }
        match self.share_with_kind(store, name, Some(digest)).await {
            Ok(_) => "ready",
            Err(_) => "failed",
        }
    }

    pub async fn share(&self, store: &Store, name: &str) -> Result<Value> {
        self.share_with_kind(store, name, None).await
    }

    async fn share_with_kind(
        &self,
        store: &Store,
        name: &str,
        automatic_pin: Option<&str>,
    ) -> Result<Value> {
        let s = &self.service.0;
        s.require()?;
        ensure!(!s.receive_only, "receiver-only P2P does not share weights");
        let _permit = s
            .indexing
            .try_acquire()
            .context("another model is being indexed")?;
        let m = store.get_ordinary(name).await?;
        store.require_ordinary_blob_association(&m.digest).await?;
        if let Some(pin) = automatic_pin {
            ensure!(
                m.digest == pin && s.auto_seed.contains(pin),
                "automatic seed not independently authorized"
            );
        }
        let node = self.node().await?;
        let mut file = File::open(store.path(&m.digest)?).await?;
        ensure!(
            file.metadata().await?.len() == m.size,
            "weight size mismatch"
        );
        let mut table = Vec::new();
        let mut hasher = Sha256::new();
        let layout = s.source_layout;
        let count = layout
            .count(m.size)
            .context("invalid source piece geometry")?;
        let mut buffer = vec![0; layout.piece_bytes() as usize];
        for i in 0..count {
            let (_, n) = layout.span(m.size, i).context("piece outside blob")?;
            file.read_exact(&mut buffer[..n]).await?;
            hasher.update(&buffer[..n]);
            table.extend_from_slice(&Sha256::digest(&buffer[..n]));
        }
        ensure!(
            format!("sha256:{:x}", hasher.finalize()) == m.digest,
            "cannot share corrupt weight"
        );
        let content = Content {
            digest: m.digest.clone(),
            size: m.size,
            index: hash(&table),
            layout,
        };
        content.check()?;
        atomic_write(&s.index(&content)?, &table).await?;
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)
            .map_err(|_| anyhow::anyhow!("could not create a private ticket"))?;
        let _guard = store.writes.lock().await;
        store.require_ordinary_blob_association(&m.digest).await?;
        ensure!(
            store.get_ordinary(&m.name).await?.digest == m.digest,
            "model changed during indexing"
        );
        let mut grant = Grant {
            content: content.clone(),
            cap: hex::encode(key),
            sent: Arc::default(),
            automatic: automatic_pin.is_some(),
        };
        s.edit_with_persistence(
            |cfg| {
                if !layout.is_legacy() {
                    ensure!(
                        cfg.shares
                            .get(&m.name)
                            .is_none_or(|old| !old.content.layout.is_legacy()),
                        "experimental sharing cannot replace an existing legacy grant"
                    );
                }
                if automatic_pin.is_some() {
                    ensure!(
                        !cfg.auto_suppressed.contains(&m.digest),
                        "automatic seed revoked"
                    );
                    ensure!(
                        cfg.shares
                            .get(&m.name)
                            .is_none_or(|old| old.content == content || old.automatic),
                        "automatic seed cannot replace a manual grant"
                    );
                }
                if let Some(old) = cfg.shares.get(&m.name).filter(|g| g.content == content) {
                    grant = old.clone();
                    // Explicit retrieval of an existing automatic grant
                    // remains process-local; it must never silently persist.
                }
                cfg.shares.insert(m.name.clone(), grant.clone());
                Ok(())
            },
            automatic_pin.is_none() && layout.is_legacy(),
        )
        .await?;
        let t = Ticket {
            addr: node.address(),
            cap: grant.cap,
            content,
        };
        Ok(json!({"ticket":t.encode()?,"model":m.name,"digest":m.digest,"size":m.size}))
    }
}

#[cfg(all(test, feature = "inference"))]
mod engine_ticket_tests {
    use super::*;
    fn ticket(digest: &str, size: u64, index: &str) -> Result<String> {
        let addr = iroh::EndpointAddr::new(iroh::SecretKey::generate().public())
            .with_ip_addr("127.0.0.1:12345".parse()?);
        Ticket {
            addr,
            cap: "d".repeat(64),
            content: Content {
                digest: digest.into(),
                size,
                index: index.into(),
                layout: PieceLayout::Legacy4MiB,
            },
        }
        .encode()
    }
    #[test]
    fn engine_catalog_requires_all_pinned_archives_and_one_table_each() -> Result<()> {
        let one = format!("sha256:{}", "a".repeat(64));
        let two = format!("sha256:{}", "b".repeat(64));
        let index = format!("sha256:{}", "c".repeat(64));
        let other = format!("sha256:{}", "e".repeat(64));
        let pins = vec![(one.clone(), 32), (two.clone(), 64)];
        let first = ticket(&one, 32, &index)?;
        let second = ticket(&two, 64, &index)?;
        let groups = Network::engine_ticket_groups(&[first.clone(), second.clone()], &pins)?;
        assert_eq!(groups.len(), 2);
        assert!(Network::engine_ticket_groups(std::slice::from_ref(&first), &pins).is_err());
        assert!(
            Network::engine_ticket_groups(&[first.clone(), ticket(&two, 65, &index)?], &pins)
                .is_err()
        );
        assert!(
            Network::engine_ticket_groups(
                &[first.clone(), second.clone(), ticket(&one, 32, &other)?],
                &pins
            )
            .is_err()
        );
        assert!(
            Network::engine_ticket_groups(&[first, second, ticket(&other, 32, &index)?], &pins)
                .is_err()
        );
        Ok(())
    }
}

#[cfg(test)]
mod local_only_state_tests {
    use super::*;

    #[test]
    fn experimental_ticket_version_is_explicit_and_legacy_shape_unchanged() -> Result<()> {
        let addr = iroh::EndpointAddr::new(iroh::SecretKey::generate().public())
            .with_ip_addr("127.0.0.1:12345".parse()?);
        let mut t = Ticket {
            addr,
            cap: "d".repeat(64),
            content: Content {
                digest: format!("sha256:{}", "a".repeat(64)),
                size: 5 << 20,
                index: format!("sha256:{}", "b".repeat(64)),
                layout: PieceLayout::Legacy4MiB,
            },
        };
        let old = t.encode()?;
        assert!(old.starts_with(PREFIX));
        assert!(serde_json::to_value(&t.content)?.get("layout").is_none());
        assert_eq!(Ticket::decode(&old)?.content.pieces(), 2);
        assert!(Ticket::decode(&old.replacen(PREFIX, PREFIX_V2, 1)).is_err());
        t.content.layout = PieceLayout::WeakLink1MiB;
        let v2 = t.encode()?;
        assert!(v2.starts_with(PREFIX_V2));
        assert_eq!(Ticket::decode(&v2)?.content.pieces(), 5);
        assert!(Ticket::decode(&v2.replacen(PREFIX_V2, PREFIX, 1)).is_err());
        assert_ne!(t.content.sidecar_extension("map"), "swarm.map");
        let mut cfg = Config::default();
        cfg.shares.insert(
            "experiment:latest".into(),
            Grant {
                cap: t.cap,
                content: t.content,
                sent: Arc::default(),
                automatic: false,
            },
        );
        assert!(persistent_config(&cfg).shares.is_empty());
        Ok(())
    }

    #[test]
    fn automatic_seed_allowlist_is_explicit_bounded_and_requires_sender_limit() -> Result<()> {
        let pin = format!("sha256:{}", "a".repeat(64));
        assert!(auto_seed_policy(None, false, 0)?.is_empty());
        assert!(auto_seed_policy(Some(&pin), false, 16384).is_err());
        assert!(auto_seed_policy(Some(&pin), true, 0).is_err());
        assert!(auto_seed_policy(Some("*"), true, 16384).is_err());
        assert!(auto_seed_policy(Some(&format!("{pin},{pin}")), true, 16384).is_err());
        assert!(auto_seed_policy(Some(&pin), true, 16384)?.contains(&pin));
        Ok(())
    }

    #[test]
    fn automatic_seed_capabilities_never_persist_during_manual_edits() -> Result<()> {
        let grant = Grant {
            cap: "a".repeat(64),
            content: Content {
                digest: format!("sha256:{}", "b".repeat(64)),
                size: 24,
                index: format!("sha256:{}", "c".repeat(64)),
                layout: PieceLayout::Legacy4MiB,
            },
            sent: Arc::default(),
            automatic: true,
        };
        let mut cfg = Config::default();
        cfg.shares.insert("auto:latest".into(), grant.clone());
        let mut manual = grant;
        manual.cap = "d".repeat(64);
        manual.automatic = false;
        cfg.shares.insert("manual:latest".into(), manual);
        let saved = serde_json::to_string(&persistent_config(&cfg))?;
        assert!(!saved.contains(&"a".repeat(64)));
        assert!(saved.contains(&"d".repeat(64)));
        assert_eq!(cfg.shares.len(), 2);
        Ok(())
    }

    #[test]
    fn forced_relay_requires_explicit_receiver_policy() -> Result<()> {
        let custom = crate::transport::configured_relay_mode(true, Some("https://relay.example/"))?;
        assert!(!receiver_relay_only(
            None,
            false,
            &iroh::RelayMode::Disabled
        )?);
        assert!(!receiver_relay_only(Some("0"), true, &custom)?);
        assert!(receiver_relay_only(Some("1"), true, &custom)?);
        assert!(receiver_relay_only(Some("1"), false, &custom).is_err());
        assert!(receiver_relay_only(Some("1"), true, &iroh::RelayMode::Default).is_err());
        assert!(receiver_relay_only(Some("1"), true, &iroh::RelayMode::Disabled).is_err());
        assert!(receiver_relay_only(Some("true"), true, &custom).is_err());
        Ok(())
    }

    #[test]
    fn windows_local_only_does_not_parse_or_modify_existing_peer_state() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("p2p"))?;
        let state = root.path().join("p2p/state.json");
        let fake = b"not a peer state; synthetic only";
        std::fs::write(&state, fake)?;
        let cfg = initial_config(root.path(), true)?;
        assert!(cfg.peers.is_empty() && cfg.shares.is_empty());
        assert_eq!(std::fs::read(&state)?, fake);
        assert!(initial_config(root.path(), false).is_err());
        Ok(())
    }

    #[test]
    fn disabled_windows_state_reader_never_creates_missing_state() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cfg = initial_config(root.path(), true)?;
        assert!(cfg.peers.is_empty() && cfg.shares.is_empty());
        assert!(!root.path().join("p2p").exists());
        Ok(())
    }
}

// Native Windows regression: repeatedly publish both fresh and existing
// piece-table files without a second handle, and immediately remove/reopen.
#[cfg(test)]
mod atomic_state_tests {
    use super::*;

    #[tokio::test]
    async fn piece_table_publish_and_replace_closes_all_handles() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("cache").join("archive.swarm.hashes");
        for i in 0..64u8 {
            let expected = vec![i; 32 * 109];
            atomic_write(&path, &expected).await?;
            assert_eq!(std::fs::read(&path)?, expected);
            if i % 2 == 1 {
                std::fs::remove_file(&path)?;
            }
            assert_eq!(
                std::fs::read_dir(path.parent().unwrap())?.count(),
                usize::from(i % 2 == 0)
            );
        }
        Ok(())
    }
}

#[cfg(all(test, not(feature = "inference"), unix))]
mod unsupported_group_tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn restored_group_residue_blocks_saved_grants_before_serving_pieces() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        tokio::fs::create_dir(root.join("p2p")).await?;
        tokio::fs::create_dir(root.join("blobs")).await?;
        let bytes = b"synthetic independently owned fixture";
        let table = Sha256::digest(bytes).to_vec();
        let ordinary = hash(bytes);
        let pinned = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b")
                .context("fixed profile")?
                .sha256
        );
        let grant = |digest: String, cap: &str| Grant {
            cap: cap.repeat(64),
            content: Content {
                digest,
                size: bytes.len() as u64,
                index: hash(&table),
                layout: PieceLayout::Legacy4MiB,
            },
            sent: Arc::default(),
            automatic: false,
        };
        let mut saved = Config::default();
        saved.shares.insert(
            crate::store::FIXED_ALIAS.into(),
            grant(ordinary.clone(), "a"),
        );
        saved
            .shares
            .insert("prior-pin:latest".into(), grant(pinned.clone(), "b"));
        let state = serde_json::to_vec(&saved)?;
        let state_path = root.join("p2p/state.json");
        tokio::fs::write(&state_path, &state).await?;
        let network = Network::with_mode(root.to_path_buf(), "direct".into(), false)?;
        let service = &network.service;
        let shared = &service.0;
        for name in [&ordinary, &pinned] {
            tokio::fs::write(
                root.join("blobs").join(format!("sha256-{}", raw(name)?)),
                bytes,
            )
            .await?;
        }
        tokio::fs::write(shared.index(&grant(ordinary.clone(), "c").content)?, &table).await?;
        assert!(shared.grant(&"a".repeat(64)).is_ok() && shared.grant(&"b".repeat(64)).is_ok());
        tokio::fs::create_dir(root.join(".deployment-group-refusal")).await?;
        network.restore().await?;
        assert!(network.node.get().is_none());
        for cap in ["a".repeat(64), "b".repeat(64)] {
            for piece in [None, Some(0)] {
                assert!(
                    service
                        .serve(&cap, piece)
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("authorized deployment model alias")
                );
            }
        }
        assert_eq!(network.status()["uploaded"], 0);
        shared
            .config
            .write()
            .unwrap()
            .shares
            .insert("ordinary:latest".into(), grant(ordinary, "c"));
        network.restore().await?;
        assert!(network.node.get().is_some());
        assert_eq!(service.serve(&"c".repeat(64), Some(0)).await?, bytes);
        assert_eq!(network.status()["uploaded"], bytes.len() as u64);
        assert_eq!(tokio::fs::read(&state_path).await?, state);
        assert_eq!(
            tokio::fs::read(root.join("blobs").join(format!("sha256-{}", raw(&pinned)?))).await?,
            bytes
        );
        Ok(())
    }

    #[tokio::test]
    async fn group_residue_refuses_pinned_peer_fetch_before_peer_dial() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = Store::new(temp.path().to_owned())?;
        tokio::fs::create_dir(temp.path().join(".deployment-group-refusal")).await?;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let profile = crate::hardware::profile("qwen3-4b").context("fixed profile")?;
        let digest = format!("sha256:{}", profile.sha256);
        let link = Ticket {
            addr: iroh::EndpointAddr::new(iroh::SecretKey::generate().public())
                .with_ip_addr(socket.local_addr()?),
            cap: "d".repeat(64),
            content: Content {
                digest: digest.clone(),
                size: profile.bytes,
                index: format!("sha256:{}", "c".repeat(64)),
                layout: PieceLayout::Legacy4MiB,
            },
        }
        .encode()?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let error = store
            .network
            .fetch(
                &store,
                "ordinary",
                &json!([link]),
                false,
                Some((&digest, profile.bytes)),
                tx,
            )
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("authorized deployment model alias is unavailable")
        );
        assert!(rx.try_recv().is_err());
        assert!(!store.path(&digest)?.exists());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), socket.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        Ok(())
    }
}

#[cfg(all(test, feature = "inference", unix))]
mod group_forwarding_tests {
    use super::*;
    use crate::external_engine::install::group_fixture;
    use std::time::Duration;

    fn fixture_grant(digest: &str, index: &str, size: u64, cap: &str) -> Grant {
        Grant {
            cap: cap.repeat(64),
            content: Content {
                digest: digest.into(),
                size,
                index: index.into(),
                layout: PieceLayout::Legacy4MiB,
            },
            sent: Arc::default(),
            automatic: false,
        }
    }

    #[tokio::test]
    async fn supported_group_fixture_refuses_restored_ordinary_grants_and_retains_saved_state()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let root = home.join("models");
        let choices = home.join("engine-startup");
        tokio::fs::create_dir_all(root.join("p2p")).await?;
        tokio::fs::create_dir_all(root.join("blobs")).await?;
        let bytes = b"synthetic independently owned fixture";
        let table = Sha256::digest(bytes).to_vec();
        let ordinary = hash(bytes);
        let pin = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b")
                .context("fixed profile")?
                .sha256
        );
        let index = hash(&table);
        let size = bytes.len() as u64;
        let mut saved = Config::default();
        saved.shares.insert(
            crate::store::FIXED_ALIAS.into(),
            fixture_grant(&ordinary, &index, size, "a"),
        );
        saved.shares.insert(
            "prior-pin:latest".into(),
            fixture_grant(&pin, &index, size, "b"),
        );
        let state = serde_json::to_vec(&saved)?;
        let state_path = root.join("p2p/state.json");
        tokio::fs::write(&state_path, &state).await?;
        let mut store = Store::new(root.clone())?;
        store.set_group_fixture(&choices)?;
        let network = &store.network;
        let service = &network.service;
        let shared = &service.0;
        for digest in [&ordinary, &pin] {
            tokio::fs::write(store.path(digest)?, bytes).await?;
        }
        tokio::fs::write(
            shared.index(&fixture_grant(&ordinary, &index, size, "c").content)?,
            &table,
        )
        .await?;
        assert!(shared.grant(&"a".repeat(64)).is_ok() && shared.grant(&"b".repeat(64)).is_ok());
        group_fixture(&choices, &root, true)?;
        assert!(store.get(crate::store::FIXED_ALIAS).await.is_err());
        network.restore().await?;
        assert!(network.node.get().is_none());
        for cap in ["a".repeat(64), "b".repeat(64)] {
            for piece in [None, Some(0)] {
                let error = service.serve(&cap, piece).await.unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("authorized deployment model alias"),
                    "{error:#}"
                );
            }
        }
        assert_eq!(network.status()["uploaded"], 0);
        shared
            .config
            .write()
            .map_err(|_| anyhow::anyhow!("fixture share state unavailable"))?
            .shares
            .insert(
                "ordinary:latest".into(),
                fixture_grant(&ordinary, &index, size, "c"),
            );
        network.restore().await?;
        assert!(network.node.get().is_some());
        assert_eq!(service.serve(&"c".repeat(64), Some(0)).await?, bytes);
        assert_eq!(network.status()["uploaded"], size);
        assert_eq!(tokio::fs::read(&state_path).await?, state);
        assert_eq!(tokio::fs::read(store.path(&pin)?).await?, bytes);
        Ok(())
    }

    #[tokio::test]
    async fn supported_group_fixture_refuses_both_ordinary_fetch_modes_before_peer_dial()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let root = home.join("models");
        let choices = home.join("engine-startup");
        let mut store = Store::new(root.clone())?;
        store.set_group_fixture(&choices)?;
        group_fixture(&choices, &root, false)?;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let profile = crate::hardware::profile("qwen3-4b").context("fixed profile")?;
        let digest = format!("sha256:{}", profile.sha256);
        let link = Ticket {
            addr: iroh::EndpointAddr::new(iroh::SecretKey::generate().public())
                .with_ip_addr(socket.local_addr()?),
            cap: "d".repeat(64),
            content: Content {
                digest: digest.clone(),
                size: profile.bytes,
                index: format!("sha256:{}", "c".repeat(64)),
                layout: PieceLayout::Legacy4MiB,
            },
        }
        .encode()?;
        for pin in [Some((digest.as_str(), profile.bytes)), None] {
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            let error = store
                .network
                .fetch(&store, "ordinary", &json!([&link]), false, pin, tx)
                .await
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("authorized deployment model alias")
            );
            assert!(rx.try_recv().is_err());
        }
        assert!(store.network.node.get().is_none());
        assert!(!store.path(&digest)?.exists());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn supported_group_fixture_blocks_new_fixed_pin_share_but_allows_independent_model()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let root = home.join("models");
        let choices = home.join("engine-startup");
        let mut store = Store::new(root.clone())?;
        store.set_group_fixture(&choices)?;
        let pin = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b")
                .context("fixed profile")?
                .sha256
        );
        let bytes = b"synthetic pin placeholder";
        let model = Model {
            name: "prior-pin:latest".into(),
            digest: pin.clone(),
            size: bytes.len() as u64,
            ..Model::default()
        };
        tokio::fs::write(store.path(&pin)?, bytes).await?;
        let name = hex::encode(Sha256::digest(model.name.as_bytes()));
        let manifest = root.join("manifests").join(format!("{name}.json"));
        let manifest_bytes = serde_json::to_vec(&model)?;
        tokio::fs::write(&manifest, &manifest_bytes).await?;
        group_fixture(&choices, &root, true)?;
        assert_eq!(store.get("prior-pin").await?.digest, pin);
        let error = store.network.share(&store, "prior-pin").await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("authorized deployment model alias")
        );
        assert!(store.network.node.get().is_none());
        assert!(!root.join("p2p/state.json").exists());
        assert_eq!(store.network.status()["uploaded"], 0);
        let ordinary = crate::store::test_gguf();
        store
            .import(
                "independent",
                None,
                axum::body::Body::from(ordinary.clone()),
            )
            .await?;
        let result = store.network.share(&store, "independent").await?;
        assert_eq!(result["model"], "independent:latest");
        assert!(store.network.node.get().is_some());
        assert_eq!(
            store.network.status()["shares"]
                .as_array()
                .context("share list")?
                .len(),
            1
        );
        assert_eq!(tokio::fs::read(store.path(&pin)?).await?, bytes);
        assert_eq!(tokio::fs::read(manifest).await?, manifest_bytes);
        Ok(())
    }
}

#[cfg(all(test, feature = "inference"))]
mod private_receive_guard_tests {
    use super::*;
    use crate::external_engine::install::group_fixture;
    use crate::transport::SeedTransport;

    #[tokio::test]
    async fn private_receive_core_keeps_verified_synthetic_cache_without_ordinary_publication()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let source = home.join("seed");
        let root = home.join("models");
        let choices = home.join("engine-startup");
        tokio::fs::create_dir_all(source.join("blobs")).await?;
        let mut seed = Network::new_engine(source.clone(), false, true)?;
        let state = Arc::get_mut(&mut seed.service.0).context("fixture seed shared")?;
        state.receive_only = false;
        state.ephemeral_seed = Some(SeedTransport::PrivateIpv4(std::net::Ipv4Addr::LOCALHOST));
        state.up = Limits::new(16 * 1024 * 1024);
        let bytes = crate::store::test_gguf();
        let digest = hash(&bytes);
        let size = bytes.len() as u64;
        tokio::fs::write(
            source
                .join("blobs")
                .join(format!("sha256-{}", raw(&digest)?)),
            &bytes,
        )
        .await?;
        let links = json!([seed.share_ephemeral_blob(&digest, size).await?]);
        let mut store = Store::new_authorized_receiver(root.clone())?;
        store.set_group_fixture(&choices)?;
        group_fixture(&choices, &root, false)?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let receive = store.network.receive_model(
            &store,
            crate::store::FIXED_ALIAS,
            &links,
            false,
            Some((&digest, size)),
            &tx,
        );
        tokio::pin!(receive);
        let received = loop {
            tokio::select! {
                result = &mut receive => break result?,
                progress = rx.recv() => { assert!(progress.is_some()); }
            }
        };
        let accounting = received
            .accounting
            .as_ref()
            .context("private fixture receipt missing")?;
        assert_eq!(accounting["peer_bytes"], size);
        assert_eq!(accounting["reused_bytes"], 0);
        assert_eq!(accounting["origin_bytes"], 0);
        assert_eq!(tokio::fs::read(store.path(&digest)?).await?, bytes);
        assert!(store.get(crate::store::FIXED_ALIAS).await.is_err());
        assert!(store.list().await?.is_empty());
        let held = received.lock;
        let staged = store.prepare_new_manifest(received.model).await?;
        assert!(store.get(crate::store::FIXED_ALIAS).await.is_err());
        drop(staged);
        drop(held);
        assert!(store.list().await?.is_empty());
        assert!(
            store.network.status()["shares"]
                .as_array()
                .context("share list")?
                .is_empty()
        );
        assert!(!root.join("p2p/state.json").exists());
        assert_eq!(tokio::fs::read(store.path(&digest)?).await?, bytes);
        Ok(())
    }
}
