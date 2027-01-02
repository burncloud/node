//! Explicit bounded native source for an independently pinned GGUF.
//! Does not activate the ordinary store or use private identity or peer state.
//! Explicit source admission checks protected group provenance read-only.
mod owner_source;
use super::Network;
use crate::transport::SeedTransport;
use anyhow::{Context, Result, ensure};
use clap::Args;
pub(super) use owner_source::OwnerSource;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Args)]
pub(crate) struct SeedOnce {
    /// Explicit local regular GGUF; never a URL or model-store lookup.
    #[arg(long)]
    file: PathBuf,
    /// Independently trusted full file SHA-256.
    #[arg(long)]
    sha256: String,
    /// Independently trusted exact file size.
    #[arg(long, value_parser = clap::value_parser!(u64).range(24..=1099511627776))]
    bytes: u64,
    /// Fresh absolute owner-controlled directory; ticket remains private here.
    #[arg(long)]
    work_dir: PathBuf,
    /// Bind only this explicit private IPv4/loopback address.
    #[arg(long, conflicts_with = "relay", required_unless_present = "relay")]
    bind_ip: Option<Ipv4Addr>,
    /// Authenticated owner relay only, no direct IP listener.
    #[arg(long, conflicts_with = "bind_ip", required_unless_present = "bind_ip")]
    relay: bool,
    /// Hard maximum total process lifetime, including verification.
    #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(60..=3600))]
    seconds: u64,
    /// Refuse to publish unless this much total lease remains at readiness.
    #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..=3599))]
    min_ready_seconds: u64,
}

/// Explicit follow-on source lease for a pinned local model acquisition.
/// A receiving daemon stays receive-only; this separate foreground CLI
/// owns the one-shot source, not the daemon or any persistent share state.
#[derive(Args)]
pub(crate) struct ModelSeedOptions {
    /// Opt in to serving the exact verified local model with a fresh private work directory.
    #[arg(long)]
    seed_once_work_dir: Option<PathBuf>,
    /// Explicit local daemon's configured model store; no remote paths accepted.
    #[arg(long)]
    seed_model_root: Option<PathBuf>,
    /// Dedicated private IPv4 or loopback for the foreground lease.
    #[arg(long)]
    seed_bind_ip: Option<Ipv4Addr>,
    /// Use only an explicitly authorized private relay for the foreground lease.
    #[arg(long)]
    seed_via_relay: bool,
    /// Total source lease including verification (seconds).
    #[arg(long, value_parser = clap::value_parser!(u64).range(60..=3600))]
    seed_seconds: Option<u64>,
    /// Minimum remaining time that must be available before a grant is published.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3599))]
    seed_min_ready_seconds: Option<u64>,
}

pub(crate) struct ModelSeedLease {
    source: SourcePin,
    work_dir: PathBuf,
    bind_ip: Option<Ipv4Addr>,
    relay: bool,
    seconds: u64,
    min_ready_seconds: u64,
}

fn validate_model_seed_endpoint(endpoint: &str) -> Result<()> {
    let url = reqwest::Url::parse(endpoint).context("invalid local Node endpoint")?;
    let loopback = url
        .host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    ensure!(
        url.scheme() == "http"
            && loopback
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "model follow-on seed requires a literal local loopback Node HTTP endpoint"
    );
    Ok(())
}

impl ModelSeedOptions {
    pub(crate) fn checked(
        self,
        digest: Option<&str>,
        bytes: Option<u64>,
    ) -> Result<Option<ModelSeedLease>> {
        let Some(work_dir) = self.seed_once_work_dir else {
            ensure!(
                self.seed_model_root.is_none()
                    && self.seed_bind_ip.is_none()
                    && !self.seed_via_relay
                    && self.seed_seconds.is_none()
                    && self.seed_min_ready_seconds.is_none(),
                "model seed options require an explicit seed-once work directory"
            );
            return Ok(None);
        };
        let digest = digest.context("follow-on model seed requires independent SHA-256")?;
        let raw = super::raw(digest)?;
        let bytes = bytes
            .filter(|n| (24..=1 << 40).contains(n))
            .context("follow-on model seed requires independent exact bytes")?;
        validate_model_seed_endpoint(&crate::base_url())?;
        let requested = self
            .seed_model_root
            .context("follow-on model seed requires an explicit local model root")?;
        local_absolute(&requested)?;
        ancestors(&requested)?;
        let root = fs::canonicalize(&requested)?;
        ensure!(
            root == fs::canonicalize(crate::config::models()?)?,
            "seed model root must match this local Node model store"
        );
        local_absolute(&work_dir)?;
        let parent = work_dir.parent().context("seed work parent missing")?;
        ancestors(parent)?;
        ensure!(
            !work_dir.try_exists()?
                && !fs::canonicalize(parent)?.starts_with(&root)
                && !root.starts_with(&work_dir),
            "new seed work directory must be outside the local model store"
        );
        ensure!(
            self.seed_via_relay != self.seed_bind_ip.is_some(),
            "choose exactly one private bind or authenticated owner relay"
        );
        if let Some(ip) = self.seed_bind_ip {
            ensure!(
                ip.is_private() || ip.is_loopback(),
                "one-shot sender requires private IPv4"
            );
        }
        let seconds = self.seed_seconds.unwrap_or(900);
        let min = self.seed_min_ready_seconds.unwrap_or(15);
        ensure!(
            min < seconds,
            "minimum ready window must be less than total lease"
        );
        ensure!(
            std::env::var("BURNCLOUD_P2P_UPLOAD_BPS")
                .ok()
                .and_then(|x| x.parse::<u64>().ok())
                .is_some_and(|x| (16384..=(1 << 40)).contains(&x)),
            "leased model seed requires explicit capped upload rate"
        );
        if self.seed_via_relay {
            ensure!(
                crate::config::var_os("BURNCLOUD_P2P_RELAY_URLS").is_some()
                    && std::env::var_os("BURNCLOUD_P2P_RELAY_AUTH_FILE").is_some(),
                "leased relay requires explicit private owner authorization"
            );
        }
        Ok(Some(ModelSeedLease {
            source: SourcePin {
                file: root.join("blobs").join(format!("sha256-{raw}")),
                digest: digest.to_owned(),
                bytes,
            },
            work_dir,
            bind_ip: self.seed_bind_ip,
            relay: self.seed_via_relay,
            seconds,
            min_ready_seconds: min,
        }))
    }
}
impl ModelSeedLease {
    pub(crate) async fn start(self) -> Result<()> {
        let file = self.source.file.clone();
        let digest = self.source.digest.clone();
        let bytes = self.source.bytes;
        // The download transaction already completed; the source still
        // performs independent full pin and GGUF validation before listening.
        let result = run_leased_seed(
            vec![self.source],
            true,
            self.work_dir,
            self.bind_ip,
            self.relay,
            self.seconds,
            self.min_ready_seconds,
        )
        .await;
        if result.is_err() {
            println!(
                "{}",
                json!({"acquisition_status":"success","seed_session":"failed","local_file":file,"sha256":digest,"bytes":bytes,"recovery":"seed-once using the independently pinned local blob and a fresh work directory; reverify before sharing"})
            );
        }
        result
            .context("leased source session failed after model acquisition; retain the local model")
    }
}

pub(crate) fn local_absolute(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && path.file_name().is_some()
            && !path.components().any(|c| matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )),
        "one-shot seed needs an absolute local path"
    );
    #[cfg(windows)]
    ensure!(
        matches!(
            path.components().next(),
            Some(std::path::Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_))
        ),
        "one-shot seed requires ordinary local Windows drive paths"
    );
    Ok(())
}

fn ordinary(meta: &fs::Metadata, directory: bool) -> Result<()> {
    ensure!(
        (if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        }) && !meta.file_type().is_symlink(),
        "one-shot seed refuses nonordinary path"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "one-shot seed refuses reparse point"
        );
    }
    Ok(())
}

pub(super) fn ancestors(path: &Path) -> Result<()> {
    for dir in path.ancestors() {
        ordinary(&fs::symlink_metadata(dir)?, true)?;
    }
    Ok(())
}

pub(crate) fn open_source(path: &Path, expected: u64) -> Result<fs::File> {
    local_absolute(path)?;
    ancestors(path.parent().context("source parent missing")?)?;
    ordinary(&fs::symlink_metadata(path)?, false)?;
    #[cfg(unix)]
    let file = fs::File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )?);
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: validate the opened file itself.
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x00200000)
            .open(path)?
    };
    let meta = file.metadata()?;
    ordinary(&meta, false)?;
    ensure!(
        meta.len() == expected,
        "source length differs from independent pin"
    );
    Ok(file)
}

// One additional full archive copy plus exact SHA table sizes and a bounded
// metadata allowance. This is a lower-bound planning check, not a guarantee
// of later allocation (quota/space may change after the check).
const WORK_METADATA_ALLOWANCE: u64 = 16 * 1024 * 1024;

fn required_workspace_bytes(pins: &[SourcePin]) -> Result<u64> {
    pins.iter().try_fold(WORK_METADATA_ALLOWANCE, |total, pin| {
        let table = pin
            .bytes
            .div_ceil(super::PIECE)
            .checked_mul(32)
            .context("source table size overflow")?;
        total
            .checked_add(pin.bytes)
            .and_then(|n| n.checked_add(table))
            .context("source work size overflow")
    })
}

pub(crate) fn available_workspace_bytes(parent: &Path) -> Result<u64> {
    // Use caller-available bytes, not volume-wide bytes. On Windows fs4
    // 1.1.1 calls GetDiskFreeSpaceExW through a safe API and distinguishes
    // the caller-scoped quota from the volume-wide unallocated space.
    #[cfg(windows)]
    {
        Ok(fs4::available_space(parent)?)
    }
    #[cfg(unix)]
    {
        let stat = rustix::fs::statvfs(parent)?;
        stat.f_bavail
            .checked_mul(stat.f_frsize)
            .context("source work available space overflow")
    }
}

fn check_workspace_capacity(required: u64, available: u64) -> Result<()> {
    ensure!(
        available >= required,
        "insufficient leased source workspace: requires at least {required} additional bytes, {available} available to caller; use another private work directory"
    );
    Ok(())
}

struct WorkRoot {
    path: PathBuf,
    #[cfg(windows)]
    _guard: cigar_windows_ipc::PrivateStorageDirectory,
}

impl WorkRoot {
    fn create(path: &Path) -> Result<Self> {
        local_absolute(path)?;
        ancestors(path.parent().context("work directory parent missing")?)?;
        ensure!(
            !path.try_exists()?,
            "one-shot seed requires a new work directory"
        );
        #[cfg(windows)]
        {
            let guard = cigar_windows_ipc::PrivateStorageDirectory::open(path, true)?;
            guard.verify()?;
            let path = guard.path().to_path_buf();
            ensure!(
                fs::read_dir(&path)?.next().is_none(),
                "unexpected work directory contents"
            );
            Ok(Self {
                path,
                _guard: guard,
            })
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt};
            fs::DirBuilder::new().mode(0o700).create(path)?;
            let meta = fs::symlink_metadata(path)?;
            ordinary(&meta, true)?;
            ensure!(
                meta.uid() == rustix::process::getuid().as_raw() && meta.mode() & 0o077 == 0,
                "one-shot seed requires owner-private work directory"
            );
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    fn publish(&self, ticket: &str) -> Result<PathBuf> {
        let path = self.path.join("ticket.private");
        #[cfg(windows)]
        let mut file = {
            self._guard.verify()?;
            cigar_windows_ipc::create_owner_only_credential_file(&path)?
        };
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?
        };
        file.write_all(ticket.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(path)
    }
}

// Internal caller supplies an immutable independently pinned file. The engine
// caller builds this list only from the embedded official archive catalog.
pub(crate) struct SourcePin {
    pub(crate) file: PathBuf,
    pub(crate) digest: String,
    pub(crate) bytes: u64,
}

impl SeedOnce {
    pub(crate) async fn run(self) -> Result<()> {
        let digest = format!(
            "sha256:{}",
            self.sha256.strip_prefix("sha256:").unwrap_or(&self.sha256)
        );
        run_leased_seed(
            vec![SourcePin {
                file: self.file,
                digest,
                bytes: self.bytes,
            }],
            true,
            self.work_dir,
            self.bind_ip,
            self.relay,
            self.seconds,
            self.min_ready_seconds,
        )
        .await
    }
}

async fn copy_owner_pin(
    root: &Path,
    pin: &SourcePin,
    input: &OwnerSource,
    gguf: bool,
) -> Result<()> {
    input.verify()?;
    let blob = root
        .join("blobs")
        .join(format!("sha256-{}", super::raw(&pin.digest)?));
    let mut source = tokio::fs::File::from_std(input.read_handle()?);
    let mut output = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&blob)
        .await?;
    let mut hash = Sha256::new();
    let mut count = 0_u64;
    let mut buf = vec![0; 1024 * 1024];
    loop {
        let n = source.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .context("source length overflow")?;
        ensure!(count <= pin.bytes, "source exceeded independent size");
        hash.update(&buf[..n]);
        output.write_all(&buf[..n]).await?;
    }
    ensure!(
        count == pin.bytes && format!("sha256:{:x}", hash.finalize()) == pin.digest,
        "source SHA-256 differs from independent pin"
    );
    output.sync_all().await?;
    drop(output);
    drop(source);
    if gguf {
        tokio::task::spawn_blocking(move || crate::store::inspect(&blob)).await??;
    }
    input.verify()
}

fn verify_owner_sources(sources: &[OwnerSource]) -> Result<()> {
    sources.iter().try_for_each(OwnerSource::verify)
}

pub(crate) async fn run_leased_seed(
    pins: Vec<SourcePin>,
    gguf: bool,
    work_dir: PathBuf,
    bind_ip: Option<Ipv4Addr>,
    relay: bool,
    seconds: u64,
    min_ready_seconds: u64,
) -> Result<()> {
    ensure!(
        !pins.is_empty() && pins.len() <= 8 && (!gguf || pins.len() == 1),
        "invalid one-shot pin selection"
    );
    let transport = if relay {
        ensure!(
            bind_ip.is_none(),
            "relay-only source cannot bind a direct IP"
        );
        SeedTransport::AuthenticatedRelay
    } else {
        let ip = bind_ip.context("explicit bind IP required")?;
        ensure!(
            ip.is_private() || ip.is_loopback(),
            "one-shot sender requires private IPv4"
        );
        SeedTransport::PrivateIpv4(ip)
    };
    ensure!(
        min_ready_seconds > 0 && min_ready_seconds < seconds && (60..=3600).contains(&seconds),
        "minimum ready window must be less than bounded total lease"
    );
    let started = std::time::Instant::now();
    let deadline = started + Duration::from_secs(seconds);
    let min_ready = Duration::from_secs(min_ready_seconds);
    let mut seen = std::collections::BTreeSet::new();
    let mut opened = Vec::new();
    for pin in &pins {
        super::raw(&pin.digest)?;
        ensure!(
            pin.bytes >= 24 && pin.bytes <= 1099511627776 && seen.insert(pin.digest.clone()),
            "invalid or duplicate independent source pin"
        );
        opened.push(OwnerSource::admit(&pin.file, pin.bytes, &pin.digest)?);
    }
    // Check the destination filesystem independently, after acquisition if
    // invoked from peer-fetch/mirror-fetch, and before creating any scratch.
    local_absolute(&work_dir)?;
    let parent = work_dir.parent().context("work directory parent missing")?;
    ancestors(parent)?;
    let required = required_workspace_bytes(&pins)?;
    let available = available_workspace_bytes(parent)
        .context("cannot determine caller-available source workspace space")?;
    check_workspace_capacity(required, available)?;
    let work = WorkRoot::create(&work_dir)?;
    let ready = AtomicBool::new(false);
    let task = async {
        let temp = tempfile::Builder::new()
            .prefix("seed-scratch-")
            .tempdir_in(&work.path)?;
        let root = temp.path().to_path_buf();
        tokio::fs::create_dir(root.join("blobs")).await?;
        // All selected originals must be independently validated before any
        // grant or network listener is initialized. Never serve a partial bundle.
        for (pin, input) in pins.iter().zip(&opened) {
            copy_owner_pin(&root, pin, input, gguf).await?;
        }
        verify_owner_sources(&opened)?;
        let network = Network::new_ephemeral_seed(root, transport)?;
        let mut tickets = Vec::new();
        for pin in &pins {
            tickets.push(network.share_ephemeral_blob(&pin.digest, pin.bytes).await?);
        }
        let status = network.status();
        let obs = status
            .get("network_observation")
            .context("missing source observation")?;
        if relay {
            ensure!(
                status["relay_only"] == true
                    && status["relay_auth_configured"] == true
                    && obs["bound_ipv4"] == false
                    && obs["bound_ipv6"] == false,
                "one-shot relay source policy mismatch"
            );
        } else {
            ensure!(
                status["relay"] == false && obs["bound_ipv4"] == true && obs["bound_ipv6"] == false,
                "one-shot direct source policy mismatch"
            );
        }
        verify_owner_sources(&opened)?;
        ensure!(
            deadline.saturating_duration_since(std::time::Instant::now()) >= min_ready,
            "insufficient lease remaining before publication"
        );
        let path = work.publish(&tickets.join("\n"))?;
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining < min_ready {
            fs::remove_file(&path).context("remove unpublished expired ticket")?;
            anyhow::bail!("insufficient lease remaining at readiness");
        }
        ready.store(true, Ordering::Relaxed);
        let mut receipt = json!({"seed_ready":true,"ticket_file":path,"ticket_count":tickets.len(),
            "relay_only":relay,"process_limit_seconds":seconds,"elapsed_ms":started.elapsed().as_millis(),
            "remaining_lease_ms":remaining.as_millis(),"minimum_ready_seconds":min_ready_seconds,
            "workspace_required_bytes":required,"workspace_available_bytes_at_preflight":available,
            "workspace_space_is_snapshot":true,
            "scope":if gguf {"owner one-shot process-local GGUF seed; stop invalidates only this grant"} else {"owner one-shot process-local catalog-pinned original file seed; stop invalidates all grants"}});
        if gguf {
            receipt["sha256"] = json!(pins[0].digest);
            receipt["bytes"] = json!(pins[0].bytes);
        } else {
            receipt["archives"] = json!(
                pins.iter()
                    .map(|p| json!({"digest":p.digest,"bytes":p.bytes}))
                    .collect::<Vec<_>>()
            );
        }
        println!("{receipt}");
        std::io::stdout().flush()?;
        std::future::pending::<()>().await;
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        result=tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),task)=>{
            match result {Ok(result)=>result?,Err(_)=>ensure!(ready.load(Ordering::Relaxed),"one-shot seed expired before readiness")}
        }
        _=crate::shutdown_signal()=>{}
    }
    if ready.load(Ordering::Relaxed) {
        println!(
            "{}",
            json!({"seed_stopped":true,"scope":"temporary source process ended; ticket invalid"})
        );
    }
    Ok(())
}

#[cfg(test)]
mod workspace_tests {
    use super::*;

    #[test]
    fn follow_on_seed_endpoint_requires_literal_plain_loopback() -> Result<()> {
        for allowed in ["http://127.0.0.1:1234", "http://[::1]:1234/"] {
            validate_model_seed_endpoint(allowed)?;
        }
        for denied in [
            "https://127.0.0.1:1234",
            "http://localhost:1234",
            "http://192.168.1.2:1234",
            "http://127.0.0.1:1234/path",
            "http://127.0.0.1:1234/?q=1",
            "http://127.0.0.1:1234/#x",
            "http://owner@127.0.0.1:1234/",
        ] {
            assert!(validate_model_seed_endpoint(denied).is_err());
        }
        Ok(())
    }

    #[test]
    fn work_capacity_counts_pinned_bytes_and_tables_without_allocating() -> Result<()> {
        let pin = |bytes| SourcePin {
            file: PathBuf::new(),
            digest: String::new(),
            bytes,
        };
        let required = required_workspace_bytes(&[pin(230_873_930), pin(426_314_199)])?;
        assert_eq!(
            required,
            657_188_129 + (56 + 102) * 32 + WORK_METADATA_ALLOWANCE
        );
        assert!(check_workspace_capacity(required, required - 1).is_err());
        check_workspace_capacity(required, required)?;
        assert!(required_workspace_bytes(&[pin(u64::MAX)]).is_err());
        // A real small filesystem query must work on the native CI machine.
        let dir = tempfile::tempdir()?;
        assert!(available_workspace_bytes(dir.path())? >= WORK_METADATA_ALLOWANCE);
        Ok(())
    }
}
