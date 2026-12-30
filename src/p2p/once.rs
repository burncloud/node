//! Explicit bounded native source for an independently pinned GGUF.
//! Never opens the owner's model store, private identity or peer state.
use super::Network;
use crate::transport::SeedTransport;
use anyhow::{Context, Result, ensure};
use clap::Args;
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

fn local_absolute(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path.file_name().is_some(),
        "one-shot seed needs an absolute local path"
    );
    #[cfg(windows)]
    ensure!(
        matches!(
            path.components().next(),
            Some(std::path::Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_))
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

fn ancestors(path: &Path) -> Result<()> {
    for dir in path.ancestors() {
        ordinary(&fs::symlink_metadata(dir)?, true)?;
    }
    Ok(())
}

fn open_source(path: &Path, expected: u64) -> Result<fs::File> {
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

impl SeedOnce {
    pub(crate) async fn run(self) -> Result<()> {
        let digest = format!(
            "sha256:{}",
            self.sha256.strip_prefix("sha256:").unwrap_or(&self.sha256)
        );
        super::raw(&digest)?;
        let transport = if self.relay {
            SeedTransport::AuthenticatedRelay
        } else {
            let ip = self.bind_ip.context("explicit bind IP required")?;
            ensure!(
                ip.is_private() || ip.is_loopback(),
                "one-shot sender requires private IPv4"
            );
            SeedTransport::PrivateIpv4(ip)
        };
        ensure!(
            self.min_ready_seconds < self.seconds,
            "minimum ready window must be less than total lease"
        );
        let input = open_source(&self.file, self.bytes)?;
        let work = WorkRoot::create(&self.work_dir)?;
        let ready = AtomicBool::new(false);
        let started = std::time::Instant::now();
        let deadline = started + Duration::from_secs(self.seconds);
        let min_ready = Duration::from_secs(self.min_ready_seconds);
        let task = async {
            // Scratch is exclusively inside a fresh private owner root. Only
            // this process owns and removes the scratch; no existing user data.
            let temp = tempfile::Builder::new()
                .prefix("seed-scratch-")
                .tempdir_in(&work.path)?;
            let root = temp.path().to_path_buf();
            tokio::fs::create_dir(root.join("blobs")).await?;
            let blob = root
                .join("blobs")
                .join(format!("sha256-{}", super::raw(&digest)?));
            let mut source = tokio::fs::File::from_std(input);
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
                ensure!(count <= self.bytes, "source exceeded independent size");
                hash.update(&buf[..n]);
                output.write_all(&buf[..n]).await?;
            }
            ensure!(
                count == self.bytes && format!("sha256:{:x}", hash.finalize()) == digest,
                "source SHA-256 differs from independent pin"
            );
            output.sync_all().await?;
            drop(output);
            drop(source);
            let checked = blob.clone();
            tokio::task::spawn_blocking(move || crate::store::inspect(&checked)).await??;
            let network = Network::new_ephemeral_seed(root, transport)?;
            let ticket = network.share_ephemeral_blob(&digest, self.bytes).await?;
            let status = network.status();
            let obs = status
                .get("network_observation")
                .context("missing source observation")?;
            if self.relay {
                ensure!(
                    status["relay_only"] == true
                        && status["relay_auth_configured"] == true
                        && obs["bound_ipv4"] == false
                        && obs["bound_ipv6"] == false,
                    "one-shot relay source policy mismatch"
                );
            } else {
                ensure!(
                    status["relay"] == false
                        && obs["bound_ipv4"] == true
                        && obs["bound_ipv6"] == false,
                    "one-shot direct source policy mismatch"
                );
            }
            ensure!(
                deadline.saturating_duration_since(std::time::Instant::now()) >= min_ready,
                "insufficient lease remaining before publication"
            );
            let path = work.publish(&ticket)?;
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining < min_ready {
                fs::remove_file(&path).context("remove unpublished expired ticket")?;
                anyhow::bail!("insufficient lease remaining at readiness");
            }
            ready.store(true, Ordering::Relaxed);
            println!(
                "{}",
                json!({"seed_ready":true,"ticket_file":path,"sha256":digest,"bytes":self.bytes,
                "relay_only":self.relay,"process_limit_seconds":self.seconds,
                "elapsed_ms":started.elapsed().as_millis(),
                "remaining_lease_ms":remaining.as_millis(),
                "minimum_ready_seconds":self.min_ready_seconds,
                "scope":"owner one-shot process-local GGUF seed; stop invalidates only this grant"})
            );
            std::io::stdout().flush()?;
            std::future::pending::<()>().await;
            Ok::<(), anyhow::Error>(())
        };
        tokio::select! {
            result=tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),task)=>{
                match result {
                    Ok(result)=>result?,
                    Err(_) => ensure!(ready.load(Ordering::Relaxed), "one-shot seed expired before readiness"),
                }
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
}
