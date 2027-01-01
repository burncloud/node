//! Original upstream ZIP/TAR transport only. Official digest (not peer
//! metadata) is the authority. Separate private cache; no model manifests,
//! registry credentials, implicit seeding, external listener on Windows, code
//! compilation, or silent direct-HTTP fallback.
use super::{
    Selection, check_directory, checked_mirror_url, fetch, fetch_mirror, prepare_parent,
    probe_mirror, verified_archive,
};
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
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
    path: PathBuf,
    #[cfg(windows)]
    _checked: cigar_windows_ipc::PrivateStorageDirectory,
}
fn private_dir(path: &Path) -> Result<PrivateDir> {
    open_private_dir(path, true)
}

fn open_private_dir(path: &Path, create: bool) -> Result<PrivateDir> {
    absolute(path)?;
    let parent = path.parent().context("cache parent missing")?;
    #[cfg(windows)]
    {
        // The credential API requires the exact canonical protected parent,
        // not the original drive-letter spelling. Its verified handle also
        // rejects reparse-point ancestry; do not loosen ACLs to make it pass.
        if create && !parent.try_exists()? {
            prepare_parent(parent)?;
        }
        let exists = path.try_exists()?;
        let checked = cigar_windows_ipc::PrivateStorageDirectory::open(path, create && !exists)?;
        checked.verify()?;
        let path = checked.path().to_path_buf();
        Ok(PrivateDir {
            path,
            _checked: checked,
        })
    }
    #[cfg(unix)]
    {
        if create {
            prepare_parent(parent)?;
        } else {
            // Read-only source discovery may not create missing ancestors.
            for ancestor in parent.ancestors() {
                check_directory(&fs::symlink_metadata(ancestor)?)?;
            }
        }
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        match fs::symlink_metadata(path) {
            Ok(m) => check_directory(&m)?,
            Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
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
        Ok(PrivateDir {
            path: path.to_path_buf(),
        })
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

// Archive receive space is a caller-available snapshot, not disk reservation.
// Do not infer allocation from partial file length (sparse files can have a
// full logical size). Cold paths are planned before acquiring network bytes;
// existing owned partial paths are rechecked at the actual publication copy.
const ARCHIVE_SPACE_ALLOWANCE: u64 = 16 * 1024 * 1024;

pub(super) fn archive_capacity(bytes: u64, copies: u64, piece_table: bool) -> Result<u64> {
    let index = if piece_table {
        bytes
            .div_ceil(crate::p2p::PIECE)
            .checked_mul(32)
            .context("archive table size overflow")?
    } else {
        0
    };
    bytes
        .checked_mul(copies)
        .and_then(|n| n.checked_add(index))
        .and_then(|n| n.checked_add(ARCHIVE_SPACE_ALLOWANCE))
        .context("archive receive size overflow")
}

fn check_archive_capacity(required: u64, available: u64, stage: &str) -> Result<()> {
    if available < required {
        return Err(crate::diagnostics::DeploymentCode::Storage.error(format!(
            "insufficient archive {stage} capacity: requires at least {required} additional bytes, {available} available to caller; retain verified cache and choose adequate storage"
        )));
    }
    Ok(())
}

fn archive_space_snapshot(
    dir: &Path,
    bytes: u64,
    copies: u64,
    piece_table: bool,
    stage: &str,
) -> Result<serde_json::Value> {
    let required = archive_capacity(bytes, copies, piece_table)?;
    let available = crate::p2p::once::available_workspace_bytes(dir)
        .context("cannot determine caller-available archive storage space")?;
    check_archive_capacity(required, available, stage)?;
    Ok(
        json!({"stage":stage,"required_additional_bytes":required,"available_bytes_at_preflight":available,"space_is_snapshot":true}),
    )
}

pub(super) fn same_archive_capacity_group(first: &Path, second: &Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let first = fs::metadata(first)?;
        let second = fs::metadata(second)?;
        ensure!(
            first.is_dir() && second.is_dir(),
            "archive capacity requires directories"
        );
        Ok(first.dev() == second.dev())
    }
    #[cfg(windows)]
    {
        use std::{
            os::windows::fs::OpenOptionsExt,
            path::{Component, Prefix},
        };
        let volume = |path: &Path| -> Result<u64> {
            let canonical = fs::canonicalize(path)?;
            ensure!(
                matches!(canonical.components().next(), Some(Component::Prefix(p))
                if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))),
                "archive capacity requires an ordinary local Windows drive"
            );
            // A DOS drive letter is an alias, not a volume identity. Open
            // the actual local directory for metadata only, without requiring
            // directory-listing, write or delete access. Canonical paths for
            // alternate drive aliases on the same volume must still group.
            let directory = fs::OpenOptions::new()
                .access_mode(0x80) // FILE_READ_ATTRIBUTES only
                .share_mode(1 | 2 | 4)
                .custom_flags(0x0200_0000 | 0x0020_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
                .open(&canonical)?;
            let info = winapi_util::file::information(&directory)?;
            ensure!(
                info.file_attributes() & 0x10 != 0 && info.file_attributes() & 0x400 == 0,
                "archive capacity requires an ordinary local directory"
            );
            let serial = info.volume_serial_number();
            ensure!(
                serial != 0,
                "archive capacity volume observation unavailable"
            );
            Ok(serial)
        };
        // Equal serials conservatively group even in case of collision. A
        // different logical volume alone does not prove independent physical
        // resources (quotas, thin provisioning, or shared physical disk).
        Ok(volume(first)? == volume(second)?)
    }
}

/// Two simultaneous copies may live on separate logical volumes (for example
/// TEMP and the receiver cache). Same-device / same-volume plans include
/// their sum. Actual publication still checks capacity: separate logical
/// volumes alone do not prove independent physical storage or quotas.
/// Query both locations since caller quotas may differ. The piece table
/// belongs to the first location.
fn archive_two_copy_plan(
    first: &Path,
    second: &Path,
    bytes: u64,
    piece_table: bool,
    stage: &str,
) -> Result<serde_json::Value> {
    let shared = same_archive_capacity_group(first, second)?;
    let first_check =
        archive_space_snapshot(first, bytes, if shared { 2 } else { 1 }, piece_table, stage)?;
    let second_check = archive_space_snapshot(
        second,
        bytes,
        if shared { 2 } else { 1 },
        shared && piece_table,
        stage,
    )?;
    Ok(
        json!({"shared_capacity_group":shared,"grouping_basis":if cfg!(windows) {"canonical-local-drive-prefix"} else {"filesystem-device-id"},"first":first_check,"second":second_check}),
    )
}

fn copy_exact(a: &super::Asset, from: &Path, to: &Path) -> Result<()> {
    if fs::symlink_metadata(to).is_ok() {
        verified_archive(to, a)?;
        return Ok(());
    }
    let mut input = verified_archive(from, a)?;
    let parent = to.parent().context("archive parent missing")?;
    archive_space_snapshot(parent, a.bytes, 1, false, "verified copy")?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    std::io::copy(&mut input, &mut temp)?;
    temp.as_file().sync_all()?;
    drop(verified_archive(temp.path(), a)?);
    // Close all file handles before the no-clobber publication; Windows may
    // reject a rename while even a temporary-file writer is still open.
    temp.into_temp_path()
        .persist_noclobber(to)
        .context("publish verified original engine archive")?;
    Ok(())
}

// Windows pinned storage allows ordinary in-place file writes but rejects
// directory-entry renames. Never drop the ancestor guard or use a loose ACL.
// A completed source is independently hashed before an exclusive destination
// is created. The exact private receipt authorizes recovery of only our own
// interrupted export; an unrelated existing file is never overwritten.
#[cfg(windows)]
fn export_marker(a: &super::Asset) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&json!({
        "schema":1,"name":a.name,"bytes":a.bytes,"sha256":a.sha256
    }))?)
}

#[cfg(windows)]
fn verify_export_marker(a: &super::Asset, state: &Path) -> Result<()> {
    regular(state)?;
    let file = cigar_windows_ipc::open_owner_only_credential_file(state)?;
    let mut bytes = Vec::new();
    file.take(8193).read_to_end(&mut bytes)?;
    ensure!(
        bytes == export_marker(a)?,
        "invalid engine export recovery marker"
    );
    Ok(())
}

#[cfg(windows)]
fn copy_exact_windows(a: &super::Asset, from: &Path, to: &Path, state: &Path) -> Result<()> {
    let mut input = verified_archive(from, a)?;
    let parent = to.parent().context("archive parent missing")?;
    let mut output = if to.try_exists()? {
        if verified_archive(to, a).is_ok() {
            return Ok(());
        }
        verify_export_marker(a, state)?;
        let output = mutable_file(to)?;
        // The pinned cache and its exact marker belong to this archive. A
        // previous process could have stopped mid-copy. No new network read.
        output.set_len(0)?;
        output.sync_all()?;
        // Only the exact-marker owned partial was reset, with a complete
        // independent original still held. Check after actual reclamation,
        // never guess free bytes from a logical partial file length.
        archive_space_snapshot(parent, a.bytes, 1, false, "verified recovery copy")?;
        output
    } else {
        let marked = state.try_exists()?;
        if marked {
            verify_export_marker(a, state)?;
        }
        archive_space_snapshot(parent, a.bytes, 1, false, "verified copy")?;
        let output = cigar_windows_ipc::create_owner_only_credential_file(to)?;
        if !marked {
            let mut marker = cigar_windows_ipc::create_owner_only_credential_file(state)?;
            marker.write_all(&export_marker(a)?)?;
            marker.sync_all()?;
        }
        output
    };
    ensure!(
        std::io::copy(&mut input, &mut output)? == a.bytes,
        "short verified engine export"
    );
    output.sync_all()?;
    drop(output);
    // An interrupted export remains unusable: installer and every reuse
    // verify the *entire* pinned size and SHA before execution.
    drop(verified_archive(to, a)?);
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
        Self::open_pinned(root, &selection.tag, &selection.assets, relay)
    }

    // The tag and pins come exclusively from embedded, approved identities.
    // A distinct tag prevents the file-only cache from adopting an engine
    // archive cache, even though the checked byte transport is shared.
    fn open_pinned(root: &Path, tag: &str, assets: &[super::Asset], relay: bool) -> Result<Self> {
        let guard = private_dir(root)?;
        let root = guard.path.as_path();
        let lock = mutable_file(&root.join("engine-p2p.lock"))?;
        lock.try_lock().context("engine archive cache is in use")?;
        let marker_path = root.join("engine-p2p.json");
        let marker = serde_json::to_vec(&json!({"schema":1,"tag":tag,
            "pins":assets.iter().map(|a|json!({"name":a.name,"size":a.bytes,"sha256":a.sha256})).collect::<Vec<_>>()}))?;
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
        let blobs = blobs_guard.path.clone();
        let archives = archives_guard.path.clone();
        for entry in fs::read_dir(root)? {
            let n = entry?.file_name();
            ensure!(
                ["engine-p2p.json", "engine-p2p.lock", "blobs", "archives"]
                    .iter()
                    .any(|x| n.as_os_str() == *x),
                "unexpected file in engine cache root"
            );
        }
        let names: Vec<_> = assets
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
                        ".partial",
                        ".export.state",
                        ".mirror.state"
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
                assets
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

    #[cfg(windows)]
    fn export_state(&self, a: &super::Asset) -> Result<PathBuf> {
        Ok(self.store.path(&pin(a).0)?.with_extension("export.state"))
    }

    #[cfg(windows)]
    fn mirror_state(&self, a: &super::Asset) -> Result<PathBuf> {
        Ok(self.store.path(&pin(a).0)?.with_extension("mirror.state"))
    }
    fn import_mirror(&self, a: &super::Asset, from: &Path, to: &Path) -> Result<()> {
        #[cfg(windows)]
        {
            copy_exact_windows(a, from, to, &self.mirror_state(a)?)
        }
        #[cfg(not(windows))]
        {
            copy_exact(a, from, to)
        }
    }
    fn complete_mirror_blob(&self, a: &super::Asset, path: &Path) -> Result<bool> {
        if !path.try_exists()? {
            return Ok(false);
        }
        match verified_archive(path, a) {
            Ok(_) => Ok(true),
            Err(_error) => {
                #[cfg(windows)]
                {
                    verify_export_marker(a, &self.mirror_state(a)?)?;
                    Ok(false)
                }
                #[cfg(not(windows))]
                {
                    Err(_error)
                }
            }
        }
    }

    // A completed export can be reused on either acquisition route. On
    // Windows only a protected exact export receipt permits an interrupted
    // owned output to be rebuilt; an unmarked output is never overwritten.
    fn complete_export(&self, a: &super::Asset, path: &Path) -> Result<bool> {
        if !path.try_exists()? {
            return Ok(false);
        }
        match verified_archive(path, a) {
            Ok(_) => Ok(true),
            Err(_error) => {
                #[cfg(windows)]
                {
                    verify_export_marker(a, &self.export_state(a)?)
                        .context("refusing to overwrite an unmarked engine archive")?;
                    Ok(false)
                }
                #[cfg(not(windows))]
                {
                    Err(_error)
                }
            }
        }
    }

    fn export(&self, a: &super::Asset, from: &Path, to: &Path) -> Result<()> {
        #[cfg(windows)]
        {
            copy_exact_windows(a, from, to, &self.export_state(a)?)
        }
        #[cfg(not(windows))]
        {
            copy_exact(a, from, to)
        }
    }
}

fn open_private_file(path: &Path) -> Result<File> {
    absolute(path)?;
    // Capabilities are bearer grants. Read the exact protected open handle;
    // do not accept an inherited public ACL or a broadly readable Unix file.
    #[cfg(windows)]
    let file = {
        let parent = path.parent().context("ticket parent missing")?;
        let leaf = path.file_name().context("ticket name missing")?;
        let checked = cigar_windows_ipc::PrivateStorageDirectory::open(parent, false)?;
        checked.verify()?;
        cigar_windows_ipc::open_owner_only_credential_file(&checked.path().join(leaf))
            .context("engine ticket needs a protected current-owner local file")?
    };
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
    Ok(file)
}

fn read_tickets(path: &Path) -> Result<Vec<String>> {
    parse_tickets(open_private_file(path)?)
}

fn parse_tickets(input: impl Read) -> Result<Vec<String>> {
    let mut bytes = String::new();
    input.take(1024 * 1024 + 1).read_to_string(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "engine ticket file too large");
    Ok(bytes
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Import through stdin, never a command-line bearer secret. Validate all
/// selected official pins before creating any file or opening a connection.
pub(super) fn import_ticket_file(
    selection: &Selection,
    dest: &Path,
    input: impl Read,
) -> Result<usize> {
    absolute(dest)?;
    let tickets = parse_tickets(input)?;
    validate_links(selection, &tickets)?;
    let parent = dest.parent().context("ticket destination parent missing")?;
    let guard = private_dir(parent)?;
    let dest = guard
        .path
        .join(dest.file_name().context("ticket name missing")?);
    write_private_new(&dest, &ticket_bytes(&tickets))?;
    Ok(tickets.len())
}

fn validate_links(selection: &Selection, links: &[String]) -> Result<()> {
    let pins: Vec<_> = selection.assets.iter().map(pin).collect();
    crate::p2p::Network::engine_ticket_groups(links, &pins)?;
    Ok(())
}

fn ticket_bytes(tickets: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for ticket in tickets {
        bytes.extend_from_slice(ticket.as_bytes());
        bytes.push(b'\n');
    }
    bytes
}

fn write_private_new(dest: &Path, bytes: &[u8]) -> Result<()> {
    // New-file-only semantics: never replace an existing owner grant.
    #[cfg(windows)]
    let mut file = cigar_windows_ipc::create_owner_only_credential_file(dest)?;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dest)?
    };
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if result.is_err() {
        // Only remove the new file this invocation created.
        let _ = fs::remove_file(dest);
    }
    result
}

/// Generation files are immutable. A commit marker is written only after
/// the complete, protected ticket file has been synced and read back.
/// No bearer secret is emitted; older records remain for explicit audit.
pub(super) struct RegisteredSource {
    pub(super) path: PathBuf,
    pub(super) generation: u64,
    pub(super) links: Vec<String>,
}

fn generation_path(root: &Path, generation: u64, suffix: &str) -> PathBuf {
    root.join(format!("source-{generation:020}.{suffix}"))
}

fn registry_generations(root: &Path) -> Result<(u64, Option<u64>)> {
    committed_generations(root, "source-", "tickets")
}

fn committed_generations(
    root: &Path,
    prefix: &str,
    record_suffix: &str,
) -> Result<(u64, Option<u64>)> {
    let mut highest = 0;
    let mut committed = None::<u64>;
    for (index, entry) in fs::read_dir(root)?.enumerate() {
        ensure!(index < 2048, "too many registered source entries");
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("invalid registered source name")?;
        let (number, suffix) = name
            .strip_prefix(prefix)
            .and_then(|s| s.split_once('.'))
            .context("unknown registered source entry")?;
        ensure!(
            number.len() == 20
                && number.bytes().all(|b| b.is_ascii_digit())
                && (suffix == record_suffix || suffix == "commit"),
            "invalid registered source entry"
        );
        let generation: u64 = number.parse()?;
        ensure!(generation > 0, "invalid source generation");
        regular(&entry.path())?;
        highest = highest.max(generation);
        if suffix == "commit" {
            committed = Some(committed.map_or(generation, |n| n.max(generation)));
        }
    }
    Ok((highest, committed))
}

fn registered_from_guard(
    selection: &Selection,
    guard: &PrivateDir,
) -> Result<Option<RegisteredSource>> {
    let (_, Some(generation)) = registry_generations(&guard.path)? else {
        return Ok(None);
    };
    let path = generation_path(&guard.path, generation, "tickets");
    let links = read_tickets(&path)?;
    validate_links(selection, &links)?;
    let mut marker = String::new();
    open_private_file(&generation_path(&guard.path, generation, "commit"))?
        .take(66)
        .read_to_string(&mut marker)?;
    ensure!(
        marker == format!("{:x}\n", Sha256::digest(ticket_bytes(&links))),
        "registered source commitment mismatch"
    );
    Ok(Some(RegisteredSource {
        path,
        generation,
        links,
    }))
}

/// Read-only discovery of the most recent explicitly approved generation.
/// A corrupt committed generation fails closed rather than using older grants.
pub(super) fn registered_source(
    selection: &Selection,
    root: &Path,
) -> Result<Option<RegisteredSource>> {
    match fs::symlink_metadata(root) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let guard = open_private_dir(root, false)?;
    registered_from_guard(selection, &guard)
}

/// Last local authorization snapshot before new archive payload. Do not use
/// the captured links if another committed generation is now current or the
/// registry is missing/invalid. This is not remote source revocation and
/// cannot serialize against a hostile same-user concurrent filesystem edit.
pub(super) fn require_current_registration(
    selection: &Selection,
    captured: &RegisteredSource,
) -> Result<()> {
    use crate::diagnostics::DeploymentCode;
    let current = captured
        .path
        .parent()
        .and_then(|root| registered_source(selection, root).ok().flatten());
    if !current.is_some_and(|c| {
        c.generation == captured.generation && c.path == captured.path && c.links == captured.links
    }) {
        return Err(DeploymentCode::SourceChanged
            .error("official engine source registration changed before acquisition"));
    }
    Ok(())
}

pub(super) fn register_source(
    selection: &Selection,
    root: &Path,
    input: impl Read,
) -> Result<(u64, usize)> {
    // Validate all pins before creating a directory or any bearer file.
    let links = parse_tickets(input)?;
    validate_links(selection, &links)?;
    let bytes = ticket_bytes(&links);
    let guard = private_dir(root)?;
    let (highest, _) = registry_generations(&guard.path)?;
    ensure!(highest < 1024, "registered source generation limit reached");
    let generation = highest + 1;
    let path = generation_path(&guard.path, generation, "tickets");
    write_private_new(&path, &bytes)?;
    let reloaded = read_tickets(&path)?;
    ensure!(reloaded == links, "registered source readback mismatch");
    let marker = format!("{:x}\n", Sha256::digest(&bytes));
    write_private_new(
        &generation_path(&guard.path, generation, "commit"),
        marker.as_bytes(),
    )?;
    let recorded =
        registered_from_guard(selection, &guard)?.context("missing registered source")?;
    ensure!(
        recorded.generation == generation && recorded.links == links,
        "concurrent registration changed active source; inspect status before retrying"
    );
    Ok((generation, links.len()))
}

// Next-start selection is deliberately separate from the bearer-ticket
// registry. A record contains only canonical fixed catalog metadata.
fn selection_path(root: &Path, generation: u64, suffix: &str) -> PathBuf {
    root.join(format!("choice-{generation:020}.{suffix}"))
}

fn selection_bytes(label: &str) -> Vec<u8> {
    format!(
        "burncloud-engine-selection-v1\nb13799\n{}\n{}\n{label}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
    .into_bytes()
}

fn selection_from_guard(guard: &PrivateDir) -> Result<Option<(u64, String)>> {
    let (_, Some(generation)) = committed_generations(&guard.path, "choice-", "record")? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    open_private_file(&selection_path(&guard.path, generation, "record"))?
        .take(257)
        .read_to_end(&mut bytes)?;
    let label = ["default", "cpu", "cuda13", "vulkan"]
        .into_iter()
        .find(|label| selection_bytes(label) == bytes)
        .context("invalid engine startup selection")?;
    let mut marker = String::new();
    open_private_file(&selection_path(&guard.path, generation, "commit"))?
        .take(66)
        .read_to_string(&mut marker)?;
    ensure!(
        marker == format!("{:x}\n", Sha256::digest(&bytes)),
        "engine startup selection integrity mismatch"
    );
    Ok(Some((generation, label.to_owned())))
}

pub(super) fn startup_selection(root: &Path) -> Result<Option<(u64, String)>> {
    match fs::symlink_metadata(root) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let guard = open_private_dir(root, false)?;
    selection_from_guard(&guard)
}

pub(super) struct PreparedStartupSelection {
    guard: PrivateDir,
    generation: u64,
    label: String,
    marker: Option<Vec<u8>>,
}

impl PreparedStartupSelection {
    pub(super) fn preflight(&self) -> Result<()> {
        if self.marker.is_some() {
            let record = selection_path(&self.guard.path, self.generation, "record");
            let mut bytes = Vec::new();
            open_private_file(&record)?
                .take(257)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes == selection_bytes(&self.label),
                "staged startup selection changed"
            );
            let (highest, _) = committed_generations(&self.guard.path, "choice-", "record")?;
            ensure!(
                highest == self.generation,
                "concurrent startup selection changed before publication"
            );
        } else {
            ensure!(
                selection_from_guard(&self.guard)? == Some((self.generation, self.label.clone())),
                "concurrent startup selection changed"
            );
        }
        Ok(())
    }

    pub(super) fn publish(self) -> Result<u64> {
        if let Some(marker) = self.marker {
            let record = selection_path(&self.guard.path, self.generation, "record");
            let mut staged = open_private_file(&record)?;
            let mut bytes = Vec::new();
            (&mut staged).take(257).read_to_end(&mut bytes)?;
            ensure!(
                bytes == selection_bytes(&self.label),
                "staged startup selection changed"
            );
            let (highest, _) = committed_generations(&self.guard.path, "choice-", "record")?;
            ensure!(
                highest == self.generation,
                "concurrent startup selection changed before publication"
            );
            write_private_new(
                &selection_path(&self.guard.path, self.generation, "commit"),
                &marker,
            )?;
            drop(staged);
        }
        ensure!(
            selection_from_guard(&self.guard)? == Some((self.generation, self.label)),
            "concurrent startup selection changed; inspect status"
        );
        Ok(self.generation)
    }
}

pub(super) fn prepare_startup_selection(
    root: &Path,
    label: &str,
) -> Result<PreparedStartupSelection> {
    ensure!(
        matches!(label, "default" | "cpu" | "cuda13" | "vulkan"),
        "unknown startup backend"
    );
    let guard = private_dir(root)?;
    let (highest, _) = committed_generations(&guard.path, "choice-", "record")?;
    match selection_from_guard(&guard) {
        Ok(Some((generation, current))) if current == label => {
            return Ok(PreparedStartupSelection {
                guard,
                generation,
                label: label.to_owned(),
                marker: None,
            });
        }
        Ok(_) => {}
        // Explicit reset can recover a damaged committed record without
        // deleting it. Unknown entries/reparse points/ACL errors are still
        // rejected by the separate inventory and private-directory checks.
        Err(_) if label == "default" => {}
        Err(error) => return Err(error),
    }
    ensure!(
        highest < 1024,
        "engine startup selection generation limit reached"
    );
    let generation = highest + 1;
    let bytes = selection_bytes(label);
    let record = selection_path(&guard.path, generation, "record");
    write_private_new(&record, &bytes)?;
    let mut reloaded = Vec::new();
    open_private_file(&record)?
        .take(257)
        .read_to_end(&mut reloaded)?;
    ensure!(reloaded == bytes, "startup selection readback mismatch");
    let marker = format!("{:x}\n", Sha256::digest(&bytes)).into_bytes();
    Ok(PreparedStartupSelection {
        guard,
        generation,
        label: label.to_owned(),
        marker: Some(marker),
    })
}

#[cfg(test)]
pub(super) fn save_startup_selection(root: &Path, label: &str) -> Result<u64> {
    prepare_startup_selection(root, label)?.publish()
}

// Model receive-only startup preference: separate immutable owner-local
// record, never a bearer grant or an engine/backend selection.
#[cfg(any(windows, test))]
fn receive_selection_bytes(label: &str) -> Vec<u8> {
    format!(
        "burncloud-model-receive-startup-v1\n{}\n{}\n{label}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
    .into_bytes()
}

#[cfg(any(windows, test))]
fn receive_selection_from_guard(guard: &PrivateDir) -> Result<Option<(u64, String)>> {
    let (_, Some(generation)) = committed_generations(&guard.path, "choice-", "record")? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    open_private_file(&selection_path(&guard.path, generation, "record"))?
        .take(257)
        .read_to_end(&mut bytes)?;
    let label = ["default", "receive-direct"]
        .into_iter()
        .find(|label| receive_selection_bytes(label) == bytes)
        .context("invalid model receive startup selection")?;
    let mut marker = String::new();
    open_private_file(&selection_path(&guard.path, generation, "commit"))?
        .take(66)
        .read_to_string(&mut marker)?;
    ensure!(
        marker == format!("{:x}\n", Sha256::digest(&bytes)),
        "model receive startup selection integrity mismatch"
    );
    Ok(Some((generation, label.to_owned())))
}

#[cfg(any(windows, test))]
pub(super) fn receive_startup_selection(root: &Path) -> Result<Option<(u64, String)>> {
    match fs::symlink_metadata(root) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    receive_selection_from_guard(&open_private_dir(root, false)?)
}

#[cfg(any(windows, test))]
pub(super) fn save_receive_startup_selection(root: &Path, label: &str) -> Result<u64> {
    ensure!(
        matches!(label, "default" | "receive-direct"),
        "unknown model receive startup selection"
    );
    let guard = private_dir(root)?;
    let (highest, _) = committed_generations(&guard.path, "choice-", "record")?;
    match receive_selection_from_guard(&guard) {
        Ok(Some((generation, current))) if current == label => return Ok(generation),
        Ok(_) => {}
        Err(_) if label == "default" => {}
        Err(error) => return Err(error),
    }
    ensure!(
        highest < 1024,
        "model receive selection generation limit reached"
    );
    let generation = highest + 1;
    let bytes = receive_selection_bytes(label);
    let record = selection_path(&guard.path, generation, "record");
    write_private_new(&record, &bytes)?;
    let mut reloaded = Vec::new();
    open_private_file(&record)?
        .take(257)
        .read_to_end(&mut reloaded)?;
    ensure!(
        reloaded == bytes,
        "model receive selection readback mismatch"
    );
    write_private_new(
        &selection_path(&guard.path, generation, "commit"),
        format!("{:x}\n", Sha256::digest(&bytes)).as_bytes(),
    )?;
    ensure!(
        receive_selection_from_guard(&guard)? == Some((generation, label.to_owned())),
        "concurrent model receive selection changed; inspect status"
    );
    Ok(generation)
}

/// A standalone native source for the exact embedded catalog only. The
/// existing persistent/auto Linux sender guard remains unchanged. No download,
/// installation or management server is started by this command.
pub(super) async fn seed_once_archives(
    selection: Selection,
    archive_dir: PathBuf,
    work_dir: PathBuf,
    bind_ip: Option<std::net::Ipv4Addr>,
    relay: bool,
    seconds: u64,
    min_ready_seconds: u64,
) -> Result<()> {
    absolute(&archive_dir)?;
    check_directory(&fs::symlink_metadata(&archive_dir)?)?;
    let work_parent = fs::canonicalize(work_dir.parent().context("seed work parent missing")?)?;
    ensure!(
        !work_parent.starts_with(fs::canonicalize(&archive_dir)?),
        "leased source must not be inside original archive directory"
    );
    let pins = selection
        .assets
        .iter()
        .map(|a| crate::p2p::once::SourcePin {
            file: archive_dir.join(&a.name),
            digest: format!("sha256:{}", a.sha256),
            bytes: a.bytes,
        })
        .collect();
    crate::p2p::once::run_leased_seed(
        pins,
        false,
        work_dir,
        bind_ip,
        relay,
        seconds,
        min_ready_seconds,
    )
    .await
}

/// Long-running direct source accepts only this internal catalog selection.
/// The original archive directory is read-only and independent of owner state.
#[cfg(target_os = "linux")]
pub(super) async fn seed_resident_archives(
    selection: Selection,
    archive_dir: PathBuf,
    root: PathBuf,
    bind_ip: std::net::Ipv4Addr,
    port: u16,
    upload_bps: u64,
) -> Result<()> {
    absolute(&archive_dir)?;
    check_directory(&fs::symlink_metadata(&archive_dir)?)?;
    absolute(&root)?;
    let root_parent = fs::canonicalize(root.parent().context("resident root parent missing")?)?;
    ensure!(
        !root_parent.starts_with(fs::canonicalize(&archive_dir)?),
        "resident source root must not be inside original archive directory"
    );
    let pins = selection
        .assets
        .iter()
        .map(|a| crate::p2p::once::SourcePin {
            file: archive_dir.join(&a.name),
            digest: format!("sha256:{}", a.sha256),
            bytes: a.bytes,
        })
        .collect();
    crate::p2p::resident::run_archive_bundle(pins, root, bind_ip, port, upload_bps).await
}

/// Auto-seeding is explicit and capped; no default public relay or Windows sender.
pub(super) fn check_auto_seed_output(output: &Path, relay: bool) -> Result<()> {
    ensure!(
        !cfg!(windows),
        "automatic archive seeding requires native Linux owner sender mode"
    );
    let rate = std::env::var("BURNCLOUD_P2P_UPLOAD_BPS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| (16384..=(1 << 40)).contains(n));
    ensure!(
        rate.is_some(),
        "automatic archive seeding requires explicit capped upload rate"
    );
    if relay {
        ensure!(
            crate::config::var_os("BURNCLOUD_P2P_RELAY_URLS").is_some()
                && std::env::var_os("BURNCLOUD_P2P_RELAY_AUTH_FILE").is_some(),
            "automatic archive seeding requires a custom authenticated owner relay"
        );
    }
    absolute(output)?;
    let guard = private_dir(
        output
            .parent()
            .context("ticket destination parent missing")?,
    )?;
    let name = output.file_name().context("ticket name missing")?;
    ensure!(
        !guard.path.join(name).try_exists()?,
        "refusing to replace an existing ticket file"
    );
    Ok(())
}

pub(super) async fn seed(
    selection: Selection,
    archive_dir: Option<&Path>,
    work_dir: Option<&Path>,
    relay: bool,
    seed_ticket_output: Option<&Path>,
) -> Result<()> {
    ensure!(
        !cfg!(windows),
        "official engine seeder requires the currently supported native Linux/Unix opt-in sharing mode"
    );
    if let Some(output) = seed_ticket_output {
        check_auto_seed_output(output, relay)?;
    }
    if let Some(dir) = archive_dir {
        absolute(dir)?;
        check_directory(&fs::symlink_metadata(dir)?)?;
    }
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
    if seed_ticket_output.is_some() && relay {
        let state = store.network.status();
        ensure!(
            state["relay_policy"] == "custom" && state["relay_auth_configured"] == true,
            "actual owner relay authorization not configured"
        );
    }
    let mut tickets = Vec::new();
    for a in &selection.assets {
        let (digest, size) = pin(a);
        let path = store.path(&digest)?;
        if let Some(dir) = archive_dir {
            copy_exact(a, &dir.join(&a.name), &path)?;
        } else {
            fetch(a, &path).await?;
            drop(verified_archive(&path, a)?);
        }
        let ticket = store
            .network
            .share_engine_archive(&store, &digest, size)
            .await?;
        eprintln!("Pinned official {} ready; keep capability private", a.name);
        if seed_ticket_output.is_some() {
            tickets.push(ticket);
        } else {
            println!("{ticket}");
        }
    }
    if let Some(output) = seed_ticket_output {
        validate_links(&selection, &tickets)?;
        let guard = private_dir(
            output
                .parent()
                .context("ticket destination parent missing")?,
        )?;
        let dest = guard
            .path
            .join(output.file_name().context("ticket name missing")?);
        write_private_new(&dest, &ticket_bytes(&tickets))?;
        println!(
            "{}",
            json!({"seed_ready":true,"ticket_count":tickets.len(),"ticket_file":dest,
            "scope":"explicit process-local owner archive seed; stop invalidates tickets"})
        );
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
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MirrorEntry {
    name: String,
    url: String,
}

fn mirror_map(selection: &Selection, path: &Path) -> Result<BTreeMap<String, String>> {
    let mut data = Vec::new();
    open_private_file(path)?
        .take(16385)
        .read_to_end(&mut data)?;
    parse_mirror_map(selection, &data)
}

fn parse_mirror_map(selection: &Selection, data: &[u8]) -> Result<BTreeMap<String, String>> {
    ensure!(
        !data.is_empty() && data.len() <= 16384,
        "invalid engine mirror map size"
    );
    let entries: Vec<MirrorEntry> =
        serde_json::from_slice(data).map_err(|_| anyhow::anyhow!("invalid engine mirror map"))?;
    ensure!(
        entries.len() == selection.assets.len(),
        "mirror map must cover exact official selection"
    );
    let mut urls = BTreeMap::new();
    for entry in entries {
        ensure!(
            selection.assets.iter().any(|a| a.name == entry.name),
            "unknown engine mirror asset"
        );
        checked_mirror_url(&entry.url)?;
        ensure!(
            urls.insert(entry.name, entry.url).is_none(),
            "duplicate engine mirror asset"
        );
    }
    Ok(urls)
}

/// Import only the explicit, exact, credential-free catalog map through stdin.
/// Use the same native owner-protected file API as private source registration.
/// Validation is completed before creating the destination, no network access.
pub(super) fn import_mirror_map(
    selection: &Selection,
    dest: &Path,
    input: impl Read,
) -> Result<usize> {
    absolute(dest)?;
    let mut bytes = Vec::new();
    input.take(16385).read_to_end(&mut bytes)?;
    let urls = parse_mirror_map(selection, &bytes)?;
    let parent = dest.parent().context("mirror map parent missing")?;
    let guard = private_dir(parent)?;
    let dest = guard
        .path
        .join(dest.file_name().context("mirror map filename missing")?);
    write_private_new(&dest, &bytes)?;
    Ok(urls.len())
}

/// Metadata preflight validates the exact independently pinned map before any
/// traffic; no cache or source publication, no untrusted body consumed.
pub(super) async fn mirror_probe(
    selection: &Selection,
    map_path: &Path,
) -> Result<Vec<serde_json::Value>> {
    let urls = mirror_map(selection, map_path)?;
    let mut results = Vec::new();
    for asset in &selection.assets {
        results.push(probe_mirror(asset, &urls[&asset.name]).await);
    }
    Ok(results)
}

/// New HTTP acquisition is explicit, never a fallback in the P2P receiver.
/// Mirror bytes are catalog-bound before any cache publication.
pub(super) async fn mirror_receive(
    selection: &Selection,
    map_path: &Path,
    cache_dir: &Path,
    relay: bool,
) -> Result<ReceiveResult> {
    let urls = mirror_map(selection, map_path)?;
    let cache = Cache::open(cache_dir, selection, relay)?;
    let mut transfers = Vec::new();
    for a in &selection.assets {
        let (digest, size) = pin(a);
        let exported = cache.archives.join(&a.name);
        let path = cache.store.path(&digest)?;
        let mut origin = 0;
        let receiver_space;
        if cache.complete_export(a, &exported)? {
            // Exact exported original already verified above.
            receiver_space = json!({"mode":"verified-export"});
        } else if cache.complete_mirror_blob(a, &path)? {
            cache.export(a, &path, &exported)?;
            receiver_space = json!({"mode":"verified-blob-local-copy"});
        } else {
            // New private scratch only. Corrupt/incomplete mirror data is
            // discarded by TempDir; existing cache files are never overwritten.
            let temp = tempfile::tempdir()?;
            let candidate = temp.path().join("official-archive");
            let blob_parent = path.parent().context("archive blob parent missing")?;
            let export_parent = exported.parent().context("archive export parent missing")?;
            let cold = !path.try_exists()? && !exported.try_exists()?;
            let mut planning = if cold {
                json!({"mode":"cold","scratch_to_blob":archive_two_copy_plan(temp.path(),blob_parent,size,false,"mirror scratch and blob")?,"blob_to_export":archive_two_copy_plan(blob_parent,export_parent,size,false,"mirror blob and export")?})
            } else {
                // An owned partial may reclaim physical space on a later
                // copy. Do not overstate its true allocation from file length.
                json!({"mode":"owned-partial-deferred","scratch":archive_space_snapshot(temp.path(),size,1,false,"mirror scratch")?})
            };
            fetch_mirror(a, &candidate, &urls[&a.name]).await?;
            drop(verified_archive(&candidate, a)?);
            cache.import_mirror(a, &candidate, &path)?;
            // Import independently verified the final cache blob. Release
            // the owned mirror staging copy *before* exporting; a cold cache
            // needs at most two simultaneous archive copies, not three.
            temp.close().context("cannot release verified mirror scratch; retained original cache blob can be exported offline")?;
            planning["scratch_released_before_export"] = json!(true);
            cache.export(a, &path, &exported)?;
            origin = size;
            receiver_space = planning;
        }
        drop(verified_archive(&exported, a)?);
        transfers.push(
            json!({"archive":a.name,"digest":digest,"total":size,"completed":size,
            "origin_bytes":origin,"peer_bytes":0,"reused_bytes":size-origin,"status":"success",
            "source":if origin == 0 {"verified-cache"} else {"explicit-mirror"},"receiver_space":receiver_space}),
        );
    }
    Ok(ReceiveResult {
        archives: cache.archives.clone(),
        transfers,
    })
}

pub(super) async fn receive(
    selection: &Selection,
    ticket_file: &Path,
    cache_dir: &Path,
    relay: bool,
) -> Result<ReceiveResult> {
    receive_links(selection, read_tickets(ticket_file)?, cache_dir, relay).await
}

pub(super) async fn receive_links(
    selection: &Selection,
    links: Vec<String>,
    cache_dir: &Path,
    relay: bool,
) -> Result<ReceiveResult> {
    receive_links_observed(selection, links, cache_dir, relay, &|_| {}).await
}

pub(super) async fn receive_links_observed(
    selection: &Selection,
    links: Vec<String>,
    cache_dir: &Path,
    relay: bool,
    observe: &(dyn Fn(&serde_json::Value) + Send + Sync),
) -> Result<ReceiveResult> {
    receive_pinned_files(
        &selection.tag,
        &selection.assets,
        links,
        cache_dir,
        relay,
        observe,
    )
    .await
}

// Approved non-executable repository file: fixed pin is supplied by the
// internal catalog, never by the ticket, URL, user name or runtime manifest.
pub(super) async fn receive_approved_file(
    tag: &str,
    asset: &super::Asset,
    ticket_file: &Path,
    cache_dir: &Path,
) -> Result<ReceiveResult> {
    receive_pinned_files(
        tag,
        std::slice::from_ref(asset),
        read_tickets(ticket_file)?,
        cache_dir,
        false,
        &|_| {},
    )
    .await
}

async fn receive_pinned_files(
    tag: &str,
    assets: &[super::Asset],
    links: Vec<String>,
    cache_dir: &Path,
    relay: bool,
    observe: &(dyn Fn(&serde_json::Value) + Send + Sync),
) -> Result<ReceiveResult> {
    let pins: Vec<_> = assets.iter().map(pin).collect();
    let groups = crate::p2p::Network::engine_ticket_groups(&links, &pins)?;
    let cache = Cache::open_pinned(cache_dir, tag, assets, relay)?;
    let mut transfers = Vec::new();
    for (a, ((digest, size), tickets)) in assets.iter().zip(pins.into_iter().zip(groups)) {
        let exported = cache.archives.join(&a.name);
        if cache.complete_export(a, &exported)? {
            eprintln!("Reusing verified original {}", a.name);
            transfers.push(json!({"archive":a.name,"digest":digest,"total":size,"completed":size,"origin_bytes":0,"peer_bytes":0,"reused_bytes":size,"speed_bps":0,"elapsed_ms":0,"status":"success","source":"verified-export","receiver_space":{"mode":"verified-export"}}));
            continue;
        }
        let path = cache.store.path(&digest)?;
        let completed = if cfg!(windows) {
            path.with_extension("swarm.part")
        } else {
            path.clone()
        };
        // An old candidate may already have used the final digest filename.
        // A Windows stable part is reusable only after its entire pinned
        // digest is independently checked, not from its bitmap alone.
        let existing = if path.try_exists()? && verified_archive(&path, a).is_ok() {
            Some(&path)
        } else if completed != path
            && completed.try_exists()?
            && verified_archive(&completed, a).is_ok()
        {
            Some(&completed)
        } else {
            None
        };
        if let Some(existing) = existing {
            cache.export(a, existing, &exported)?;
            transfers.push(json!({"archive":a.name,"digest":digest,"total":size,"completed":size,"origin_bytes":0,"peer_bytes":0,"reused_bytes":size,"speed_bps":0,"elapsed_ms":0,"status":"success","source":"verified-cache","receiver_space":{"mode":"verified-blob-local-copy"}}));
            continue;
        }
        let receiver_space = if !path.try_exists()?
            && !path.with_extension("swarm.part").try_exists()?
            && !exported.try_exists()?
        {
            json!({"mode":"cold","blob_to_export":archive_two_copy_plan(path.parent().context("archive blob parent missing")?,exported.parent().context("archive export parent missing")?,size,true,"P2P blob and export")?})
        } else {
            // Sparse checkpoint lengths are not reliably allocated bytes.
            // Preserve genuine resumable state; the final copy is separately
            // capacity-checked once its full source has been verified.
            json!({"mode":"resume-allocation-deferred"})
        };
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
            let mut last_report = None::<std::time::Instant>;
            let mut last_status = String::new();
            while let Some(progress) = rx.recv().await {
                observe(&progress);
                // Stderr is only progress, stdout is the terminal JSON receipt.
                // Do not print secret capabilities, endpoint addresses or IDs.
                if let Some(status) = progress["status"].as_str() {
                    let now = std::time::Instant::now();
                    if last_status != status
                        || last_report.is_none_or(|time| {
                            now.duration_since(time) >= std::time::Duration::from_secs(1)
                        })
                    {
                        let count = progress["completed"].as_u64().unwrap_or(0);
                        let reused = progress["reused_bytes"].as_u64().unwrap_or(0);
                        let peers = progress["peers"].as_u64().unwrap_or(0);
                        let speed = progress["speed_bps"].as_u64().unwrap_or(0);
                        eprintln!(
                            "{}: {} | {}/{} bytes | reused={} | contributing_peers={} | {:.2} MiB/s",
                            a.name,
                            status,
                            count,
                            size,
                            reused,
                            peers,
                            speed as f64 / 1048576.0
                        );
                        last_status = status.to_owned();
                        last_report = Some(now);
                    }
                }
            }
        };
        let result = tokio::select! { result=work=>result, _=drain=>anyhow::bail!("engine archive progress channel closed") };
        result?;
        let mut progress = cache.store.network.status()["last"].clone();
        ensure!(
            progress["status"] == "success"
                && progress["origin_bytes"] == 0
                && progress["completed"] == size,
            "archive transfer receipt mismatch"
        );
        observe(&progress);
        drop(verified_archive(&completed, a)?);
        cache.export(a, &completed, &exported)?;
        progress["receiver_space"] = receiver_space;
        transfers.push(progress);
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
    fn approved_file_cache_cannot_adopt_engine_marker() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("owned-cache");
        let selection = Selection::for_platform("linux", "x86_64", super::super::Backend::Cpu)?;
        drop(Cache::open(&root, &selection, false)?);
        assert!(
            Cache::open_pinned(&root, "approved-file-test-v1", &selection.assets, false).is_err()
        );
        // The wrong domain cannot overwrite an existing cache marker.
        drop(Cache::open(&root, &selection, false)?);
        Ok(())
    }

    #[test]
    fn model_receive_selection_is_separate_and_fail_closed() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("receive-startup");
        assert_eq!(receive_startup_selection(&root)?, None);
        assert!(save_receive_startup_selection(&root, "relay").is_err());
        assert!(save_receive_startup_selection(&root, "direct").is_err());
        assert_eq!(save_receive_startup_selection(&root, "receive-direct")?, 1);
        assert_eq!(
            receive_startup_selection(&root)?,
            Some((1, "receive-direct".into()))
        );
        assert_eq!(save_receive_startup_selection(&root, "receive-direct")?, 1);
        assert!(
            startup_selection(&root).is_err(),
            "engine choice cannot interpret receive record"
        );
        assert_eq!(save_receive_startup_selection(&root, "default")?, 2);
        assert_eq!(
            receive_startup_selection(&root)?,
            Some((2, "default".into()))
        );
        let guard = open_private_dir(&root, false)?;
        let record = selection_path(&guard.path, 3, "record");
        write_private_new(&record, &selection_bytes("cpu"))?;
        write_private_new(
            &selection_path(&guard.path, 3, "commit"),
            format!("{:x}\n", Sha256::digest(selection_bytes("cpu"))).as_bytes(),
        )?;
        drop(guard);
        assert!(receive_startup_selection(&root).is_err());
        assert!(save_receive_startup_selection(&root, "receive-direct").is_err());
        assert_eq!(save_receive_startup_selection(&root, "default")?, 4);
        assert_eq!(
            receive_startup_selection(&root)?,
            Some((4, "default".into()))
        );
        Ok(())
    }

    #[test]
    fn cold_archive_capacity_is_checked_by_actual_filesystem_without_allocation() -> Result<()> {
        let bytes = 230_873_930_u64;
        let two = archive_capacity(bytes, 2, true)?;
        assert_eq!(two, 2 * bytes + 56 * 32 + ARCHIVE_SPACE_ALLOWANCE);
        assert_eq!(
            archive_capacity(bytes, 1, false)?,
            bytes + ARCHIVE_SPACE_ALLOWANCE
        );
        assert!(archive_capacity(u64::MAX, 2, true).is_err());
        let rejected =
            check_archive_capacity(two, two - 1, "fixture").expect_err("insufficient space");
        assert_eq!(
            crate::diagnostics::DeploymentCode::observed(
                &rejected,
                crate::diagnostics::DeploymentCode::AcquireFailed
            ),
            crate::diagnostics::DeploymentCode::Storage
        );
        check_archive_capacity(two, two, "fixture")?;
        let root = tempfile::tempdir()?;
        let a = root.path().join("a");
        let b = root.path().join("b");
        fs::create_dir(&a)?;
        fs::create_dir(&b)?;
        let tiny = archive_two_copy_plan(&a, &b, 24, true, "fixture")?;
        assert_eq!(tiny["shared_capacity_group"], true);
        assert_eq!(
            tiny["first"]["required_additional_bytes"],
            48 + 32 + ARCHIVE_SPACE_ALLOWANCE
        );
        assert_eq!(tiny["second"]["space_is_snapshot"], true);
        assert!(fs::read_dir(&a)?.next().is_none() && fs::read_dir(&b)?.next().is_none());
        let sentinel = root.path().join("not-a-directory");
        fs::write(&sentinel, b"preserve")?;
        assert!(same_archive_capacity_group(&a, &sentinel).is_err());
        assert!(same_archive_capacity_group(&a, &root.path().join("absent")).is_err());
        assert_eq!(fs::read(&sentinel)?, b"preserve");
        // Nested differently named directories are on the same volume. No
        // alias/mount creation or changes to the test machine are required.
        let nested = b.join("中文 and spaces");
        fs::create_dir(&nested)?;
        assert!(same_archive_capacity_group(&a, &nested)?);
        assert!(fs::read_dir(nested)?.next().is_none());
        Ok(())
    }

    // Native fault controls for interruption boundaries. No model, real owner
    // cache, network, or test credentials. An unmarked output is ambiguous,
    // even if empty; never infer that it belongs to the interrupted copy.
    #[cfg(windows)]
    #[test]
    fn mirror_native_copy_recovers_only_exact_marked_partial() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let guarded = private_dir(&parent.path().join("private"))?;
        let source = parent.path().join("source.zip");
        let input = b"synthetic archive integrity only";
        fs::write(&source, input)?;
        let asset = super::super::Asset {
            name: "test.zip".into(),
            bytes: input.len() as u64,
            sha256: hex::encode(Sha256::digest(input)),
            url: "https://example.invalid/test.zip".into(),
        };
        let path = |name: &str| guarded.path.join(name);
        let unmarked = path("unmarked.zip");
        let unmarked_state = path("unmarked.state");
        write_private_new(&unmarked, b"unrelated owner data")?;
        assert!(copy_exact_windows(&asset, &source, &unmarked, &unmarked_state).is_err());
        assert_eq!(fs::read(&unmarked)?, b"unrelated owner data");
        assert!(!unmarked_state.exists());
        let empty = path("empty.zip");
        let empty_state = path("empty.state");
        write_private_new(&empty, b"")?;
        assert!(copy_exact_windows(&asset, &source, &empty, &empty_state).is_err());
        assert!(empty.exists() && fs::metadata(&empty)?.len() == 0 && !empty_state.exists());
        let wrong = path("wrong.zip");
        let wrong_state = path("wrong.state");
        write_private_new(&wrong, b"partial")?;
        write_private_new(&wrong_state, b"not this asset")?;
        assert!(copy_exact_windows(&asset, &source, &wrong, &wrong_state).is_err());
        assert_eq!(fs::read(&wrong)?, b"partial");
        assert_eq!(fs::read(&wrong_state)?, b"not this asset");
        let partial = path("partial.zip");
        let partial_state = path("partial.state");
        write_private_new(&partial, &input[..5])?;
        write_private_new(&partial_state, &export_marker(&asset)?)?;
        assert!(verified_archive(&partial, &asset).is_err());
        copy_exact_windows(&asset, &source, &partial, &partial_state)?;
        drop(verified_archive(&partial, &asset)?);
        drop(open_private_file(&partial)?);
        assert_eq!(fs::read(&partial)?, input);
        let original_state = fs::read(&partial_state)?;
        copy_exact_windows(&asset, &source, &partial, &partial_state)?;
        assert_eq!(fs::read(&partial_state)?, original_state);
        let absent = path("absent.zip");
        let absent_state = path("absent.state");
        write_private_new(&absent_state, &export_marker(&asset)?)?;
        copy_exact_windows(&asset, &source, &absent, &absent_state)?;
        drop(verified_archive(&absent, &asset)?);
        let bad_source = parent.path().join("corrupt-source.zip");
        fs::write(&bad_source, b"wrong original")?;
        assert!(copy_exact_windows(&asset, &bad_source, &partial, &partial_state).is_err());
        assert_eq!(fs::read(&partial)?, input);
        assert_eq!(fs::read(&source)?, input);
        Ok(())
    }

    #[test]
    fn mirror_map_is_exact_catalog_only_and_credential_free() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let guard = private_dir(&parent.path().join("private"))?;
        let selection =
            Selection::for_platform("windows", "x86_64", super::super::Backend::Cuda13)?;
        let good: Vec<_> = selection
            .assets
            .iter()
            .map(|a| {
                json!({
                    "name":a.name, "url":format!("https://mirror.example/{}", a.name)
                })
            })
            .collect();
        let path = guard.path.join("good.json");
        write_private_new(&path, &serde_json::to_vec(&good)?)?;
        assert_eq!(mirror_map(&selection, &path)?.len(), 2);
        let imported = guard.path.join("imported.json");
        let data = serde_json::to_vec(&good)?;
        assert_eq!(
            import_mirror_map(&selection, &imported, data.as_slice())?,
            2
        );
        assert_eq!(mirror_map(&selection, &imported)?.len(), 2);
        assert!(import_mirror_map(&selection, &imported, data.as_slice()).is_err());
        let invalid_dest = guard.path.join("never-created.json");
        assert!(import_mirror_map(&selection, &invalid_dest, b"[]".as_slice()).is_err());
        assert!(!invalid_dest.exists());
        for (i, invalid) in [
            json!([good[0].clone(), good[0].clone()]),
            json!([good[0].clone()]),
            json!([good[0].clone(), {"name":"unknown.zip","url":"https://mirror.example/unknown.zip"}]),
            json!([good[0].clone(), {"name":selection.assets[1].name,"url":"https://user:pass@mirror.example/file"}]),
            json!([good[0].clone(), {"name":selection.assets[1].name,"url":"http://remote.example/file"}]),
            json!([good[0].clone(), {"name":selection.assets[1].name,"url":"https://mirror.example/file?secret=x"}]),
        ].into_iter().enumerate() {
            let path = guard.path.join(format!("invalid-{i}.json"));
            write_private_new(&path, &serde_json::to_vec(&invalid)?)?;
            assert!(mirror_map(&selection, &path).is_err());
        }
        Ok(())
    }

    #[test]
    fn prepared_startup_selection_never_overrides_newer_committed_choice() -> Result<()> {
        let holder = tempfile::tempdir()?;
        let root = holder.path().join("preferences");
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        let delayed = prepare_startup_selection(&root, "cuda13")?;
        assert_eq!(startup_selection(&root)?, Some((1, "cpu".into())));
        assert_eq!(save_startup_selection(&root, "vulkan")?, 3);
        assert!(delayed.publish().is_err());
        assert_eq!(startup_selection(&root)?, Some((3, "vulkan".into())));
        assert!(!selection_path(&root, 2, "commit").exists());
        Ok(())
    }

    #[test]
    fn changed_prepared_choice_cannot_commit_over_prior_choice() -> Result<()> {
        let holder = tempfile::tempdir()?;
        let root = holder.path().join("preferences");
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        let pending = prepare_startup_selection(&root, "cuda13")?;
        let record = selection_path(&root, 2, "record");
        // Retain the protected file identity; corrupt only the test-owned record.
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&record)?;
        file.write_all(&selection_bytes("vulkan"))?;
        file.sync_all()?;
        drop(file);
        assert!(pending.publish().is_err());
        assert_eq!(startup_selection(&root)?, Some((1, "cpu".into())));
        assert!(!selection_path(&root, 2, "commit").exists());
        Ok(())
    }

    #[test]
    fn startup_preference_is_private_committed_and_never_falls_back_on_corruption() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("preferences");
        assert_eq!(startup_selection(&root)?, None);
        assert!(!root.exists());
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        assert_eq!(save_startup_selection(&root, "default")?, 2);
        assert_eq!(startup_selection(&root)?, Some((2, "default".into())));
        // Incomplete generation is not committed.
        let guard = open_private_dir(&root, false)?;
        write_private_new(
            &selection_path(&guard.path, 3, "record"),
            &selection_bytes("cuda13"),
        )?;
        drop(guard);
        assert_eq!(startup_selection(&root)?, Some((2, "default".into())));
        let guard = open_private_dir(&root, false)?;
        write_private_new(&selection_path(&guard.path, 3, "commit"), b"invalid\n")?;
        drop(guard);
        assert!(startup_selection(&root).is_err());
        assert!(save_startup_selection(&root, "cpu").is_err());
        assert_eq!(save_startup_selection(&root, "default")?, 4);
        assert_eq!(startup_selection(&root)?, Some((4, "default".into())));
        Ok(())
    }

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
    fn import_tickets_requires_exact_pins_and_never_overwrites() -> Result<()> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let root = tempfile::tempdir()?;
        let output = root.path().join("private").join("ticket");
        let sel = Selection::for_platform("windows", "x86_64", super::super::Backend::Vulkan)?;
        let a = &sel.assets[0];
        let addr = iroh::EndpointAddr::new(iroh::SecretKey::generate().public())
            .with_ip_addr("127.0.0.1:12345".parse()?);
        let raw = json!({"addr":addr,"cap":"d".repeat(64),"content":{
            "digest":format!("sha256:{}",a.sha256),"size":a.bytes,
            "index":format!("sha256:{}","e".repeat(64))
        }});
        let ticket = format!(
            "burncloud1_{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&raw)?)
        );
        assert!(import_ticket_file(&sel, &output, b"nope".as_slice()).is_err());
        assert!(!output.parent().unwrap().exists());
        let cuda = Selection::for_platform("windows", "x86_64", super::super::Backend::Cuda13)?;
        assert!(import_ticket_file(&cuda, &output, ticket.as_bytes()).is_err());
        assert!(!output.parent().unwrap().exists());
        assert_eq!(import_ticket_file(&sel, &output, ticket.as_bytes())?, 1);
        assert_eq!(read_tickets(&output)?, vec![ticket.clone()]);
        assert!(import_ticket_file(&sel, &output, ticket.as_bytes()).is_err());
        assert_eq!(read_tickets(&output)?, vec![ticket]);
        Ok(())
    }

    #[test]
    fn registry_discovers_only_committed_owner_approved_generation() -> Result<()> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("sources");
        let selection =
            Selection::for_platform("windows", "x86_64", super::super::Backend::Vulkan)?;
        let asset = &selection.assets[0];
        let make_ticket = |cap: char| -> Result<String> {
            let addr = iroh::EndpointAddr::new(iroh::SecretKey::generate().public())
                .with_ip_addr("127.0.0.1:12345".parse()?);
            let raw = json!({"addr":addr,"cap":cap.to_string().repeat(64),"content":{
                "digest":format!("sha256:{}",asset.sha256),"size":asset.bytes,
                "index":format!("sha256:{}","e".repeat(64))
            }});
            Ok(format!(
                "burncloud1_{}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&raw)?)
            ))
        };
        assert!(registered_source(&selection, &root)?.is_none());
        assert!(!root.exists());
        assert!(register_source(&selection, &root, b"bad".as_slice()).is_err());
        assert!(!root.exists());
        let first = make_ticket('d')?;
        let second = make_ticket('a')?;
        let links = vec![first.clone(), second.clone()];
        assert_eq!(
            register_source(&selection, &root, ticket_bytes(&links).as_slice())?,
            (1, 2)
        );
        let recorded = registered_source(&selection, &root)?.unwrap();
        assert_eq!(recorded.generation, 1);
        assert_eq!(recorded.links, links);
        require_current_registration(&selection, &recorded)?;
        let old = recorded.path.clone();
        let next = make_ticket('b')?;
        assert_eq!(register_source(&selection, &root, next.as_bytes())?, (2, 1));
        let current = registered_source(&selection, &root)?.unwrap();
        assert_eq!(current.links, vec![next.clone()]);
        assert_eq!(
            crate::diagnostics::DeploymentCode::observed(
                &require_current_registration(&selection, &recorded)
                    .expect_err("stale registration accepted"),
                crate::diagnostics::DeploymentCode::LocalSetup
            ),
            crate::diagnostics::DeploymentCode::SourceChanged
        );
        require_current_registration(&selection, &current)?;
        assert_eq!(read_tickets(&old)?, links);
        let guard = open_private_dir(&root, false)?;
        // An interrupted registration leaves an uncommitted immutable file.
        write_private_new(
            &generation_path(&guard.path, 3, "tickets"),
            first.as_bytes(),
        )?;
        assert_eq!(
            registered_from_guard(&selection, &guard)?
                .unwrap()
                .generation,
            2
        );
        require_current_registration(&selection, &current)?;
        assert_eq!(
            register_source(&selection, &root, first.as_bytes())?,
            (4, 1)
        );
        assert_eq!(
            registered_from_guard(&selection, &guard)?
                .unwrap()
                .generation,
            4
        );
        // A bad latest commit cannot silently fall back to revoked older grants.
        write_private_new(&generation_path(&guard.path, 5, "tickets"), next.as_bytes())?;
        write_private_new(&generation_path(&guard.path, 5, "commit"), b"bad")?;
        assert!(registered_source(&selection, &root).is_err());
        assert!(require_current_registration(&selection, &current).is_err());
        assert_eq!(read_tickets(&old)?, links);
        Ok(())
    }

    #[test]
    fn engine_ticket_file_requires_protected_owner_access() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("private-tickets");
        let guard = private_dir(&root)?;
        let path = guard.path.join("ticket");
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
