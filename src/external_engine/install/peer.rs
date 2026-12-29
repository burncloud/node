//! Original upstream ZIP/TAR transport only. Official digest (not peer
//! metadata) is the authority. Separate private cache; no model manifests,
//! registry credentials, auto-seeding, external listener on Windows, code
//! compilation, or silent direct-HTTP fallback.
use super::{Selection, check_directory, prepare_parent, verified_archive};
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum TargetOs {
    Linux,
    Windows,
}
impl TargetOs {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

fn pin(a: &super::Asset) -> (String, u64) {
    (format!("sha256:{}", a.sha256), a.bytes)
}

fn absolute(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path.file_name().is_some(),
        "specify an absolute non-root archive/cache path"
    );
    Ok(())
}

struct PrivateDir {
    #[cfg(windows)]
    _checked: cigar_windows_ipc::PrivateStorageDirectory,
}
fn private_dir(path: &Path) -> Result<PrivateDir> {
    absolute(path)?;
    let parent = path.parent().context("cache parent missing")?;
    prepare_parent(parent)?;
    #[cfg(windows)]
    {
        let exists = path.try_exists()?;
        let checked = cigar_windows_ipc::PrivateStorageDirectory::open(path, !exists)?;
        checked.verify()?;
        Ok(PrivateDir { _checked: checked })
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        match fs::symlink_metadata(path) {
            Ok(m) => check_directory(&m)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(path)?;
            }
            Err(e) => return Err(e.into()),
        }
        let m = fs::symlink_metadata(path)?;
        check_directory(&m)?;
        ensure!(
            m.uid() == rustix::process::getuid().as_raw() && m.mode() & 0o077 == 0,
            "engine archive cache must be owner-private"
        );
        Ok(PrivateDir {})
    }
}

fn regular(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file() && !m.file_type().is_symlink(),
        "invalid engine cache file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            m.nlink() == 1 && m.uid() == rustix::process::getuid().as_raw(),
            "cache file must be an unlinked regular owner file"
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            m.file_attributes() & 0x400 == 0,
            "engine cache file is a reparse point"
        );
    }
    Ok(())
}
// Create/check all in-place mutable paths before the existing P2P downloader
// can open them. The Windows owner-only safe API checks hardlinks and DACL;
// never overwrite an existing arbitrary file. The cache lock serializes Node
// writers. A hostile process already running as the owner is out of scope.
fn mutable_file(path: &Path) -> Result<File> {
    #[cfg(windows)]
    {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                regular(path)?;
                drop(cigar_windows_ipc::open_owner_only_credential_file(path)?);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                drop(cigar_windows_ipc::create_owner_only_credential_file(path)?);
            }
            Err(e) => return Err(e.into()),
        }
        Ok(OpenOptions::new().read(true).write(true).open(path)?)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match fs::symlink_metadata(path) {
            Ok(_) => regular(path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                drop(
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)?,
                );
            }
            Err(e) => return Err(e.into()),
        }
        Ok(OpenOptions::new().read(true).write(true).open(path)?)
    }
}

fn copy_exact(a: &super::Asset, from: &Path, to: &Path) -> Result<()> {
    if fs::symlink_metadata(to).is_ok() {
        verified_archive(to, a)?;
        return Ok(());
    }
    let mut input = verified_archive(from, a)?;
    let parent = to.parent().context("archive parent missing")?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    std::io::copy(&mut input, &mut temp)?;
    temp.as_file().sync_all()?;
    verified_archive(temp.path(), a)?;
    temp.persist_noclobber(to)?;
    Ok(())
}

struct Cache {
    store: crate::store::Store,
    archives: PathBuf,
    _lock: File,
    _root: PrivateDir,
    _blobs: PrivateDir,
    _archives: PrivateDir,
}
impl Cache {
    fn open(root: &Path, selection: &Selection, relay: bool) -> Result<Self> {
        let guard = private_dir(root)?;
        let lock = mutable_file(&root.join("engine-p2p.lock"))?;
        lock.try_lock().context("engine archive cache is in use")?;
        let marker_path = root.join("engine-p2p.json");
        let marker = serde_json::to_vec(&json!({"schema":1,"tag":selection.tag,
            "pins":selection.assets.iter().map(|a|json!({"name":a.name,"size":a.bytes,"sha256":a.sha256})).collect::<Vec<_>>()}))?;
        if marker_path.try_exists()? {
            regular(&marker_path)?;
            ensure!(
                fs::metadata(&marker_path)?.len() <= 8192,
                "invalid engine cache marker"
            );
            ensure!(
                fs::read(&marker_path)? == marker,
                "cache belongs to different engine archive selection"
            );
        } else {
            ensure!(
                fs::read_dir(root)?.all(|e| e.is_ok_and(|x| x.file_name() == "engine-p2p.lock")),
                "refusing unmarked nonempty engine cache"
            );
            let mut f = mutable_file(&marker_path)?;
            f.write_all(&marker)?;
            f.sync_all()?;
        }
        let blobs = root.join("blobs");
        let archives = root.join("archives");
        let blobs_guard = private_dir(&blobs)?;
        let archives_guard = private_dir(&archives)?;
        for entry in fs::read_dir(root)? {
            let n = entry?.file_name();
            ensure!(
                ["engine-p2p.json", "engine-p2p.lock", "blobs", "archives"]
                    .iter()
                    .any(|x| n.as_os_str() == *x),
                "unexpected file in engine cache root"
            );
        }
        let names: Vec<_> = selection
            .assets
            .iter()
            .map(|a| format!("sha256-{}", a.sha256))
            .collect();
        for entry in fs::read_dir(&blobs)? {
            let p = entry?.path();
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .context("invalid archive cache name")?;
            ensure!(
                names.iter().any(|base| name == base
                    || [
                        ".swarm.part",
                        ".swarm.map",
                        ".swarm.hashes",
                        ".transfer.lock",
                        ".partial"
                    ]
                    .iter()
                    .any(|suffix| name == format!("{base}{suffix}"))),
                "unexpected engine cache blob"
            );
            regular(&p)?;
        }
        for entry in fs::read_dir(&archives)? {
            let p = entry?.path();
            ensure!(
                selection
                    .assets
                    .iter()
                    .any(|a| p.file_name().is_some_and(|name| name == a.name.as_str())),
                "unexpected exported archive"
            );
            regular(&p)?;
        }
        let store = crate::store::Store::new_engine_cache(root.to_path_buf(), relay, true)?;
        Ok(Self {
            store,
            archives,
            _lock: lock,
            _root: guard,
            _blobs: blobs_guard,
            _archives: archives_guard,
        })
    }
}

fn read_tickets(path: &Path) -> Result<Vec<String>> {
    absolute(path)?;
    // Capabilities are bearer grants. Read the exact protected open handle;
    // do not accept an inherited public ACL or a broadly readable Unix file.
    #[cfg(windows)]
    let file = cigar_windows_ipc::open_owner_only_credential_file(path)
        .context("engine ticket needs a protected current-owner local file")?;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::MetadataExt;
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )?;
        let f = File::from(fd);
        let m = f.metadata()?;
        ensure!(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == rustix::process::getuid().as_raw()
                && m.mode() & 0o077 == 0,
            "engine ticket needs an owner-private regular file"
        );
        f
    };
    let mut bytes = String::new();
    file.take(1024 * 1024 + 1).read_to_string(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "engine ticket file too large");
    Ok(bytes
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

pub(super) async fn seed(
    selection: Selection,
    archive_dir: &Path,
    work_dir: Option<&Path>,
    relay: bool,
) -> Result<()> {
    ensure!(
        !cfg!(windows),
        "official engine seeder requires the currently supported native Linux/Unix opt-in sharing mode"
    );
    absolute(archive_dir)?;
    check_directory(&fs::symlink_metadata(archive_dir)?)?;
    // Install Unix signal handlers before making large temporary seed copies.
    // SIGTERM (CI/owner shutdown) and Ctrl-C both drop the owned temp cache.
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    // Temp directory and identity lifetime = explicit seeder process. Never
    // persist grants in user model storage or announce a public catalog.
    let mut builder = tempfile::Builder::new();
    builder.prefix("burncloud-engine-seed-");
    let temp = if let Some(dir) = work_dir {
        absolute(dir)?;
        prepare_parent(dir)?;
        builder.tempdir_in(dir)?
    } else {
        builder.tempdir()?
    };
    fs::create_dir(temp.path().join("blobs"))?;
    let store = crate::store::Store::new_engine_cache(temp.path().to_path_buf(), relay, false)?;
    for a in &selection.assets {
        let (digest, size) = pin(a);
        copy_exact(a, &archive_dir.join(&a.name), &store.path(&digest)?)?;
        let ticket = store
            .network
            .share_engine_archive(&store, &digest, size)
            .await?;
        eprintln!("Pinned official {} ready; keep capability private", a.name);
        println!("{ticket}");
    }
    std::io::stdout().flush()?;
    eprintln!("Ephemeral official archive seed active; Ctrl-C stops all grants.");
    #[cfg(unix)]
    tokio::select! { _=terminate.recv()=>{}, _=interrupt.recv()=>{} }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

pub(super) struct ReceiveResult {
    pub(super) archives: PathBuf,
    pub(super) transfers: Vec<serde_json::Value>,
}
pub(super) async fn receive(
    selection: &Selection,
    ticket_file: &Path,
    cache_dir: &Path,
    relay: bool,
) -> Result<ReceiveResult> {
    let pins: Vec<_> = selection.assets.iter().map(pin).collect();
    let groups = crate::p2p::Network::engine_ticket_groups(&read_tickets(ticket_file)?, &pins)?;
    let cache = Cache::open(cache_dir, selection, relay)?;
    let mut transfers = Vec::new();
    for (a, ((digest, size), tickets)) in selection.assets.iter().zip(pins.into_iter().zip(groups))
    {
        let exported = cache.archives.join(&a.name);
        if exported.try_exists()? {
            verified_archive(&exported, a)?;
            eprintln!("Reusing verified original {}", a.name);
            transfers.push(json!({"archive":a.name,"origin_bytes":0,"peer_bytes":0,"reused_bytes":size,"source":"verified-export"}));
            continue;
        }
        let path = cache.store.path(&digest)?;
        if path.try_exists()? && verified_archive(&path, a).is_ok() {
            copy_exact(a, &path, &exported)?;
            transfers.push(json!({"archive":a.name,"origin_bytes":0,"peer_bytes":0,"reused_bytes":size,"source":"verified-cache"}));
            continue;
        }
        // These are the only in-place mutable files used by the generic piece
        // scheduler. Each is validated inside the locked owner-private cache.
        for ext in ["swarm.part", "swarm.map", "transfer.lock"] {
            drop(mutable_file(&path.with_extension(ext))?);
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let work = cache.store.network.fetch_engine_archive(
            &cache.store,
            &digest,
            size,
            &a.name,
            &tickets,
            &tx,
        );
        let drain = async {
            while let Some(progress) = rx.recv().await {
                // Never print private ticket or peer address. Existing progress
                // includes amounts and status; errors are returned separately.
                if let Some(status) = progress["status"].as_str()
                    && matches!(
                        status,
                        "finding peers" | "verifying sha256 digest" | "checking saved pieces"
                    )
                {
                    eprintln!("{}: {}", a.name, status);
                }
            }
        };
        let result = tokio::select! { result=work=>result, _=drain=>anyhow::bail!("engine archive progress channel closed") };
        result?;
        let progress = cache.store.network.status()["last"].clone();
        ensure!(
            progress["status"] == "success"
                && progress["origin_bytes"] == 0
                && progress["completed"] == size,
            "archive transfer receipt mismatch"
        );
        transfers.push(progress);
        verified_archive(&path, a)?;
        copy_exact(a, &path, &exported)?;
        eprintln!("Exact official P2P archive verified: {}", a.name);
    }
    Ok(ReceiveResult {
        archives: cache.archives.clone(),
        transfers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn engine_cache_is_separate_and_identity_bound() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("engine-cache");
        let vulkan = Selection::for_platform("windows", "x86_64", super::super::Backend::Vulkan)?;
        let cpu = Selection::for_platform("windows", "x86_64", super::super::Backend::Cpu)?;
        let cache = Cache::open(&root, &vulkan, false)?;
        assert!(!root.join("manifests").exists() && !root.join("p2p/state.json").exists());
        assert!(
            Cache::open(&root, &vulkan, false).is_err(),
            "second writer acquired locked cache"
        );
        drop(cache);
        assert!(
            Cache::open(&root, &cpu, false).is_err(),
            "another package selection reused this cache"
        );
        drop(Cache::open(&root, &vulkan, false)?);
        let foreign = parent.path().join("unrelated");
        let _guard = private_dir(&foreign)?;
        fs::write(foreign.join("unrelated"), b"must not alter")?;
        assert!(
            Cache::open(&foreign, &vulkan, false).is_err(),
            "accepted unmarked nonempty cache"
        );
        assert_eq!(fs::read(foreign.join("unrelated"))?, b"must not alter");
        Ok(())
    }

    #[test]
    fn engine_ticket_file_requires_protected_owner_access() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("private-tickets");
        let _guard = private_dir(&root)?;
        let path = root.join("ticket");
        #[cfg(windows)]
        let mut f = cigar_windows_ipc::create_owner_only_credential_file(&path)?;
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)?
        };
        f.write_all(b"synthetic-ticket\n")?;
        drop(f);
        assert_eq!(read_tickets(&path)?, vec!["synthetic-ticket"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            assert!(read_tickets(&path).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            fs::hard_link(&path, root.join("other"))?;
            assert!(read_tickets(&path).is_err());
        }
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn engine_cache_refuses_linked_mutable_files() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("unrelated");
        fs::write(&target, b"unchanged")?;
        let hard = root.path().join("hard");
        fs::hard_link(&target, &hard)?;
        assert!(mutable_file(&hard).is_err());
        let soft = root.path().join("soft");
        std::os::unix::fs::symlink(&target, &soft)?;
        assert!(mutable_file(&soft).is_err());
        assert_eq!(fs::read(&target)?, b"unchanged");
        Ok(())
    }
}
