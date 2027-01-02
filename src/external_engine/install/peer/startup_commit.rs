//! Startup preference commit primitives. Both legacy and future grouped
//! records use the same private generation sequence and one final marker.
use super::{
    committed_generations, open_private_file, selection_bytes, selection_path, write_private_new,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use tempfile::TempPath;

#[cfg(unix)]
pub(super) type StartupDirectory = super::PrivateDir;

#[cfg(windows)]
pub(super) struct StartupDirectory {
    pub(super) path: PathBuf,
    checked: crate::store::worker_hold::PublicationDirectory,
}

pub(super) fn open_startup_directory(path: &Path, create: bool) -> Result<StartupDirectory> {
    #[cfg(unix)]
    {
        super::open_private_dir(path, create)
    }
    #[cfg(windows)]
    {
        super::absolute(path)?;
        let parent = path.parent().context("startup directory parent missing")?;
        if create && !parent.try_exists()? {
            super::prepare_parent(parent)?;
        }
        let directory = crate::store::worker_hold::PublicationDirectory::open(
            path,
            create && !path.try_exists()?,
        )?;
        directory.verify()?;
        Ok(StartupDirectory {
            path: directory.path().to_path_buf(),
            checked: directory,
        })
    }
}

fn private_dir(path: &Path) -> Result<StartupDirectory> {
    open_startup_directory(path, true)
}
#[cfg(any(windows, test))]
mod existing_lock;
#[cfg(any(windows, test))]
mod group_journal;
#[cfg(any(windows, test))]
pub(crate) use group_journal::{AliasState, GroupJournal, OrdinaryForwardEpoch, RootStartupChoice};
#[cfg(test)]
pub(crate) use group_journal::{damage_marker_fixture, group_fixture, recovered_legacy_fixture};

const MAX_RECORD_BYTES: u64 = 8192;
const GROUP_MARKER: &[u8] = b"burncloud-deployment-commit-v2\n";
const MAX_MARKER_BYTES: u64 = 256;
const GROUP_HEADER: &[u8] =
    b"burncloud-deployment-group-v2\nb13799\nwindows\nx86_64\ncuda13\nburncloud-qwen3:4b-q4km\n";

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GroupRecord {
    store_identity: String,
    manifest_sha256: String,
    weight_digest: String,
    weight_bytes: u64,
    archive_sha256: [String; 2],
    piece_tables: [String; 3],
    authority_generation: u64,
    activation_id: String,
    verified_receipt_digest: String,
}

fn hex_digest(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && raw.bytes().any(|b| b != b'0')
}

fn prefixed_digest(raw: &str) -> bool {
    raw.strip_prefix("sha256:").is_some_and(hex_digest)
}

impl GroupRecord {
    fn validate(&self) -> Result<()> {
        let selection = super::super::Selection::for_platform(
            "windows",
            "x86_64",
            super::super::Backend::Cuda13,
        )?;
        let profile =
            crate::hardware::profile("qwen3-4b").context("fixed model profile missing")?;
        let receipt = URL_SAFE_NO_PAD
            .decode(&self.verified_receipt_digest)
            .map_err(|_| anyhow::anyhow!("invalid group activation receipt"))?;
        ensure!(
            hex_digest(&self.store_identity)
                && prefixed_digest(&self.manifest_sha256)
                && self.weight_digest == format!("sha256:{}", profile.sha256)
                && self.weight_bytes == profile.bytes
                && selection.assets.len() == 2
                && self
                    .archive_sha256
                    .iter()
                    .zip(&selection.assets)
                    .all(|(pin, asset)| pin == &asset.sha256)
                && self.piece_tables.iter().all(|pin| prefixed_digest(pin))
                && (1..=32).contains(&self.authority_generation)
                && hex_digest(&self.activation_id)
                && receipt.len() == 32
                && receipt.iter().any(|&b| b != 0)
                && URL_SAFE_NO_PAD.encode(receipt) == self.verified_receipt_digest,
            "invalid fixed deployment group record"
        );
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = GROUP_HEADER.to_vec();
        bytes.extend(serde_json::to_vec(self)?);
        Ok(bytes)
    }
}

pub(super) enum Record {
    Legacy(String),
    Group(Box<GroupRecord>),
}

impl Record {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() as u64 <= MAX_RECORD_BYTES,
            "startup record too large"
        );
        if let Some(label) = ["default", "cpu", "cuda13", "vulkan"]
            .into_iter()
            .find(|label| selection_bytes(label) == bytes)
        {
            return Ok(Self::Legacy(label.to_owned()));
        }
        let body = bytes
            .strip_prefix(GROUP_HEADER)
            .context("invalid engine startup selection")?;
        let group: GroupRecord = serde_json::from_slice(body)
            .map_err(|_| anyhow::anyhow!("invalid deployment group record"))?;
        ensure!(
            group.encode()? == bytes,
            "noncanonical deployment group record"
        );
        Ok(Self::Group(Box::new(group)))
    }

    pub(super) fn legacy(self) -> Result<String> {
        match self {
            Self::Legacy(label) => Ok(label),
            Self::Group(group) => {
                group.validate()?;
                Err(GroupReadersUnavailable.into())
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct GroupReadersUnavailable;

impl std::fmt::Display for GroupReadersUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("committed deployment group requires group-aware readers; startup disabled")
    }
}
impl std::error::Error for GroupReadersUnavailable {}

fn read_record(root: &Path, generation: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_private_file(&selection_path(root, generation, "record"))?
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_RECORD_BYTES,
        "startup record too large"
    );
    Ok(bytes)
}

fn marker_bytes(record: &[u8]) -> Result<Vec<u8>> {
    let mut marker = Vec::new();
    if record.starts_with(GROUP_HEADER) {
        let Record::Group(group) = Record::decode(record)? else {
            anyhow::bail!("invalid group marker record");
        };
        marker.extend_from_slice(GROUP_MARKER);
        marker.extend_from_slice(group.store_identity.as_bytes());
        marker.push(b'\n');
    }
    marker.extend(format!("{:x}\n", Sha256::digest(record)).into_bytes());
    Ok(marker)
}

pub(super) fn committed(guard: &StartupDirectory) -> Result<Option<(u64, Record)>> {
    let (_, Some(generation)) = committed_generations(&guard.path, "choice-", "record")? else {
        return Ok(None);
    };
    let mut marker = Vec::new();
    open_private_file(&selection_path(&guard.path, generation, "commit"))?
        .take(MAX_MARKER_BYTES + 1)
        .read_to_end(&mut marker)?;
    let group_marked = marker.starts_with(GROUP_MARKER);
    let bytes = match read_record(&guard.path, generation) {
        Ok(bytes) => bytes,
        Err(_) if group_marked => return Err(GroupReadersUnavailable.into()),
        Err(error) => return Err(error),
    };
    let is_group = group_marked || bytes.starts_with(GROUP_HEADER);
    if !marker_bytes(&bytes).is_ok_and(|expected| marker == expected) {
        if is_group {
            return Err(GroupReadersUnavailable.into());
        }
        anyhow::bail!("engine startup selection integrity mismatch");
    }
    let record = match Record::decode(&bytes) {
        Ok(record) => record,
        Err(_) if is_group => return Err(GroupReadersUnavailable.into()),
        Err(error) => return Err(error),
    };
    Ok(Some((generation, record)))
}

fn state_path(root: &Path) -> Result<PathBuf> {
    let leaf = root
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid startup directory name")?;
    Ok(root.with_file_name(format!("{leaf}.commit-state")))
}

pub(super) struct GenerationLock {
    state: StartupDirectory,
    root: PathBuf,
    lock: File,
    #[cfg(windows)]
    lock_identity: cigar_windows_ipc::StorageFileIdentity,
    #[cfg(unix)]
    root_identity: (u64, u64),
    #[cfg(unix)]
    state_identity: (u64, u64),
    #[cfg(unix)]
    lock_identity: (u64, u64),
}

impl GenerationLock {
    pub(super) fn open(guard: &StartupDirectory) -> Result<Self> {
        let state = private_dir(&state_path(&guard.path)?)?;
        #[cfg(windows)]
        let (file, lock_identity, _) = {
            let strict = cigar_windows_ipc::PrivateStorageDirectory::open(&state.path, false)?;
            let opened = strict.open_or_create_file("generation.lock")?;
            strict.verify()?;
            opened
        };
        #[cfg(unix)]
        let file = {
            use rustix::fs::{Mode, OFlags};
            use std::os::unix::fs::MetadataExt;
            let file = File::from(rustix::fs::open(
                state.path.join("generation.lock"),
                OFlags::RDWR
                    | OFlags::CREATE
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )?);
            let m = file.metadata()?;
            ensure!(
                m.is_file()
                    && m.nlink() == 1
                    && m.uid() == rustix::process::getuid().as_raw()
                    && m.mode().trailing_zeros() >= 6,
                "startup generation lock is not owner-private"
            );
            file
        };
        file.try_lock()
            .context("startup generation is in use; retry explicit selection")?;
        #[cfg(unix)]
        let (root_identity, state_identity, lock_identity) = (
            directory_identity(&guard.path)?,
            directory_identity(&state.path)?,
            unix_identity(&file.metadata()?),
        );
        let lock = Self {
            state,
            root: guard.path.clone(),
            lock: file,
            lock_identity,
            #[cfg(unix)]
            root_identity,
            #[cfg(unix)]
            state_identity,
        };
        lock.verify(guard)?;
        Ok(lock)
    }

    fn verify(&self, guard: &StartupDirectory) -> Result<()> {
        ensure!(
            self.root == guard.path,
            "startup generation lock differs from directory"
        );
        #[cfg(windows)]
        {
            guard.checked.verify()?;
            self.state.checked.verify()?;
            let strict = cigar_windows_ipc::PrivateStorageDirectory::open(&self.state.path, false)?;
            ensure!(
                strict.inspect_file("generation.lock")?.0 == self.lock_identity
                    && self.lock.metadata()?.is_file(),
                "startup generation lock identity changed"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current = std::fs::symlink_metadata(self.state.path.join("generation.lock"))?;
            ensure!(
                directory_identity(&guard.path)? == self.root_identity
                    && directory_identity(&self.state.path)? == self.state_identity
                    && unix_identity(&self.lock.metadata()?) == self.lock_identity
                    && current.is_file()
                    && current.nlink() == 1
                    && current.mode().trailing_zeros() >= 6
                    && current.uid() == rustix::process::getuid().as_raw()
                    && unix_identity(&current) == self.lock_identity,
                "startup generation directory or lock identity changed"
            );
        }
        Ok(())
    }

    pub(super) fn reserve(&self, guard: &StartupDirectory, expected: &[u8]) -> Result<u64> {
        self.verify(guard)?;
        Record::decode(expected)?;
        let (highest, _) = committed_generations(&guard.path, "choice-", "record")?;
        ensure!(
            highest < 1024,
            "engine startup selection generation limit reached"
        );
        let generation = highest + 1;
        write_private_new(&selection_path(&guard.path, generation, "record"), expected)?;
        ensure!(
            read_record(&guard.path, generation)? == expected,
            "startup selection readback mismatch"
        );
        #[cfg(unix)]
        File::open(&guard.path)?.sync_all()?;
        Ok(generation)
    }

    fn prepare_marker(
        &self,
        guard: &StartupDirectory,
        generation: u64,
        expected: &[u8],
    ) -> Result<PendingMarker> {
        self.verify(guard)?;
        preflight(guard, generation, expected)?;
        let marker = marker_bytes(expected)?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("startup marker name unavailable"))?;
        let path = self
            .state
            .path
            .join(format!("pending-{}.marker", hex::encode(nonce)));
        write_private_new(&path, &marker)?;
        let path = TempPath::try_from_path(path)?;
        let mut actual = Vec::new();
        open_private_file(path.as_ref())?
            .take(MAX_MARKER_BYTES + 1)
            .read_to_end(&mut actual)?;
        ensure!(actual == marker, "startup marker readback mismatch");
        Ok(PendingMarker {
            path,
            generation,
            expected: expected.to_vec(),
        })
    }

    pub(super) fn publish(
        &self,
        guard: &StartupDirectory,
        generation: u64,
        expected: &[u8],
    ) -> Result<()> {
        self.prepare_marker(guard, generation, expected)?
            .commit(self, guard)
    }
}

pub(super) fn preflight(guard: &StartupDirectory, generation: u64, expected: &[u8]) -> Result<()> {
    ensure!(
        read_record(&guard.path, generation)? == expected,
        "staged startup selection changed"
    );
    let (highest, committed) = committed_generations(&guard.path, "choice-", "record")?;
    ensure!(
        highest == generation && committed.is_none_or(|n| n < generation),
        "concurrent startup selection changed before publication"
    );
    Ok(())
}

struct PendingMarker {
    path: TempPath,
    generation: u64,
    expected: Vec<u8>,
}

impl PendingMarker {
    fn commit(self, lock: &GenerationLock, guard: &StartupDirectory) -> Result<()> {
        lock.verify(guard)?;
        preflight(guard, self.generation, &self.expected)?;
        let mut actual = Vec::new();
        open_private_file(self.path.as_ref())?
            .take(MAX_MARKER_BYTES + 1)
            .read_to_end(&mut actual)?;
        ensure!(
            actual == marker_bytes(&self.expected)?,
            "staged startup marker changed"
        );
        let destination = selection_path(&guard.path, self.generation, "commit");
        persist_marker(self.path, &destination)
            .context("publish complete startup marker without replacement")?;
        #[cfg(unix)]
        {
            File::open(&guard.path)?
                .sync_all()
                .context("startup marker is visible; directory sync unconfirmed; inspect status")?;
            File::open(&lock.state.path)?.sync_all().context(
                "startup marker is visible; staging directory sync unconfirmed; inspect status",
            )?;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn unix_identity(m: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino())
}

#[cfg(unix)]
fn directory_identity(path: &Path) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir()
            && m.uid() == rustix::process::getuid().as_raw()
            && m.mode().trailing_zeros() >= 6,
        "startup directory is not owner-private"
    );
    Ok(unix_identity(&m))
}

fn persist_marker(path: TempPath, destination: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let mut path = path;
        let source: &Path = path.as_ref();
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            source,
            rustix::fs::CWD,
            destination,
            rustix::fs::RenameFlags::NOREPLACE,
        )?;
        path.disable_cleanup(true);
    }
    #[cfg(not(target_os = "linux"))]
    path.persist_noclobber(destination)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_engine::install::peer::{save_startup_selection, startup_selection};
    use std::fs;

    fn fresh_group() -> Result<GroupRecord> {
        let selection = super::super::super::Selection::for_platform(
            "windows",
            "x86_64",
            super::super::super::Backend::Cuda13,
        )?;
        let profile = crate::hardware::profile("qwen3-4b").context("fixed model")?;
        let archive_sha256 = selection
            .assets
            .iter()
            .map(|a| a.sha256.clone())
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| anyhow::anyhow!("fixed archive count"))?;
        Ok(GroupRecord {
            store_identity: "1".repeat(64),
            manifest_sha256: format!("sha256:{}", "2".repeat(64)),
            weight_digest: format!("sha256:{}", profile.sha256),
            weight_bytes: profile.bytes,
            archive_sha256,
            piece_tables: std::array::from_fn(|i| {
                format!("sha256:{}", (i + 3).to_string().repeat(64))
            }),
            authority_generation: 3,
            activation_id: "a".repeat(64),
            verified_receipt_digest: URL_SAFE_NO_PAD.encode([0x42; 32]),
        })
    }

    #[test]
    fn group_codec_is_canonical_fixed_and_refuses_unknown_or_bad_pins() -> Result<()> {
        let group = fresh_group()?;
        let bytes = group.encode()?;
        match Record::decode(&bytes)? {
            Record::Group(decoded) => assert!(group == *decoded),
            Record::Legacy(_) => anyhow::bail!("group decoded as legacy"),
        }
        let mut altered = group.clone();
        altered.weight_bytes += 1;
        assert!(altered.encode().is_err());
        altered = group.clone();
        altered.archive_sha256.swap(0, 1);
        assert!(altered.encode().is_err());
        altered = group.clone();
        altered.piece_tables[1] = "sha256:bad".into();
        assert!(altered.encode().is_err());
        altered = group.clone();
        altered.authority_generation = 0;
        assert!(altered.encode().is_err());
        altered = group.clone();
        altered.verified_receipt_digest.push('=');
        assert!(altered.encode().is_err());
        altered = group.clone();
        altered.activation_id = "0".repeat(64);
        assert!(altered.encode().is_err());
        let body = bytes.strip_prefix(GROUP_HEADER).context("group header")?;
        let mut unknown: serde_json::Value = serde_json::from_slice(body)?;
        unknown["unexpected"] = serde_json::json!(true);
        let mut noncanonical = GROUP_HEADER.to_vec();
        noncanonical.extend(serde_json::to_vec(&unknown)?);
        assert!(Record::decode(&noncanonical).is_err());
        let mut whitespace = bytes.clone();
        whitespace.push(b'\n');
        assert!(Record::decode(&whitespace).is_err());
        let mut duplicate = GROUP_HEADER.to_vec();
        duplicate.extend_from_slice(b"{\"store_identity\":\"wrong\",");
        duplicate.extend_from_slice(&body[1..]);
        assert!(Record::decode(&duplicate).is_err());
        assert!(Record::decode(&vec![b'x'; usize::try_from(MAX_RECORD_BYTES)? + 1]).is_err());
        Ok(())
    }

    #[test]
    fn staged_group_never_changes_legacy_readers_until_complete_marker() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("startup");
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        let guard = private_dir(&root)?;
        let lock = GenerationLock::open(&guard)?;
        let bytes = fresh_group()?.encode()?;
        let generation = lock.reserve(&guard, &bytes)?;
        assert_eq!(generation, 2);
        assert_eq!(startup_selection(&root)?, Some((1, "cpu".into())));
        let marker = lock.prepare_marker(&guard, generation, &bytes)?;
        assert_eq!(startup_selection(&root)?, Some((1, "cpu".into())));
        assert!(!selection_path(&guard.path, generation, "commit").exists());
        marker.commit(&lock, &guard)?;
        let Some((n, Record::Group(group))) = committed(&guard)? else {
            anyhow::bail!("committed group missing");
        };
        assert_eq!(n, generation);
        assert_eq!(group.encode()?, bytes);
        assert!(
            startup_selection(&root)
                .unwrap_err()
                .downcast_ref::<GroupReadersUnavailable>()
                .is_some()
        );
        drop(lock);
        assert!(save_startup_selection(&root, "default").is_err());
        assert!(save_startup_selection(&root, "cuda13").is_err());
        Ok(())
    }

    #[test]
    fn group_marker_conflict_does_not_clobber_or_fallback() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("startup");
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        let guard = private_dir(&root)?;
        let lock = GenerationLock::open(&guard)?;
        let bytes = fresh_group()?.encode()?;
        let generation = lock.reserve(&guard, &bytes)?;
        let marker = lock.prepare_marker(&guard, generation, &bytes)?;
        let destination = selection_path(&guard.path, generation, "commit");
        write_private_new(&destination, b"foreign marker")?;
        assert!(marker.commit(&lock, &guard).is_err());
        assert_eq!(fs::read(destination)?, b"foreign marker");
        assert!(startup_selection(&root).is_err());
        Ok(())
    }

    #[test]
    fn group_marker_drop_and_lock_conflict_leave_prior_generation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("startup");
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        let guard = private_dir(&root)?;
        let lock = GenerationLock::open(&guard)?;
        let bytes = fresh_group()?.encode()?;
        let generation = lock.reserve(&guard, &bytes)?;
        assert!(GenerationLock::open(&guard).is_err());
        assert!(save_startup_selection(&root, "vulkan").is_err());
        let marker = lock.prepare_marker(&guard, generation, &bytes)?;
        drop(marker);
        drop(lock);
        assert_eq!(startup_selection(&root)?, Some((1, "cpu".into())));
        assert_eq!(save_startup_selection(&root, "vulkan")?, 3);
        assert_eq!(startup_selection(&root)?, Some((3, "vulkan".into())));
        Ok(())
    }

    #[test]
    fn native_marker_rename_never_replaces_existing_file() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("startup");
        let guard = private_dir(&root)?;
        let lock = GenerationLock::open(&guard)?;
        let source = lock.state.path.join("rename-fixture.marker");
        let destination = selection_path(&guard.path, 1, "commit");
        write_private_new(&source, b"new complete marker")?;
        write_private_new(&destination, b"prior marker")?;
        let source = TempPath::try_from_path(source)?;
        assert!(persist_marker(source, &destination).is_err());
        assert_eq!(fs::read(&destination)?, b"prior marker");
        Ok(())
    }

    #[test]
    fn corrupt_committed_group_cannot_be_reset_as_legacy() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("startup");
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        let guard = private_dir(&root)?;
        let lock = GenerationLock::open(&guard)?;
        let bytes = fresh_group()?.encode()?;
        let generation = lock.reserve(&guard, &bytes)?;
        lock.publish(&guard, generation, &bytes)?;
        drop(lock);
        let record = selection_path(&guard.path, generation, "record");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&record)?;
        std::io::Write::write_all(&mut file, b"corrupt record")?;
        file.sync_all()?;
        drop(file);
        assert!(
            startup_selection(&root)
                .unwrap_err()
                .downcast_ref::<GroupReadersUnavailable>()
                .is_some()
        );
        assert!(save_startup_selection(&root, "default").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn replaced_generation_lock_fails_before_reserving() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("startup");
        let guard = private_dir(&root)?;
        let lock = GenerationLock::open(&guard)?;
        let path = lock.state.path.join("generation.lock");
        fs::rename(&path, lock.state.path.join("prior-lock"))?;
        write_private_new(&path, b"")?;
        assert!(lock.reserve(&guard, &selection_bytes("cpu")).is_err());
        assert!(startup_selection(&root)?.is_none());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn pinned_generation_lock_and_directory_cannot_be_renamed() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("startup");
        let guard = private_dir(&root)?;
        let lock = GenerationLock::open(&guard)?;
        let path = lock.state.path.join("generation.lock");
        assert!(fs::rename(&path, lock.state.path.join("prior-lock")).is_err());
        assert!(fs::rename(&lock.state.path, lock.state.path.with_extension("other")).is_err());
        lock.verify(&guard)?;
        Ok(())
    }

    #[test]
    fn commit_crash_child() -> Result<()> {
        let Some(root) = std::env::var_os("BURNCLOUD_D18_FIXTURE_ROOT") else {
            return Ok(());
        };
        let root = PathBuf::from(root);
        let phase = std::env::var("BURNCLOUD_D18_FIXTURE_PHASE")?;
        let guard = private_dir(&root)?;
        let lock = GenerationLock::open(&guard)?;
        let bytes = fresh_group()?.encode()?;
        let generation = lock.reserve(&guard, &bytes)?;
        let marker = match phase.as_str() {
            "record" => None,
            "marker" => Some(lock.prepare_marker(&guard, generation, &bytes)?),
            "committed" => {
                lock.publish(&guard, generation, &bytes)?;
                None
            }
            _ => anyhow::bail!("unknown crash fixture phase"),
        };
        fs::write(root.with_file_name("ready"), b"ready")?;
        loop {
            std::hint::black_box((&lock, &marker));
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    #[test]
    fn killed_process_leaves_prior_or_complete_group_and_unlocks() -> Result<()> {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        for phase in ["record", "marker", "committed"] {
            let temp = tempfile::tempdir()?;
            let root = temp.path().canonicalize()?.join("startup");
            assert_eq!(save_startup_selection(&root, "cpu")?, 1);
            let mut child = Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "external_engine::install::peer::startup_commit::tests::commit_crash_child",
                    "--nocapture",
                ])
                .env("BURNCLOUD_D18_FIXTURE_ROOT", &root)
                .env("BURNCLOUD_D18_FIXTURE_PHASE", phase)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let ready = (|| -> Result<()> {
                let deadline = Instant::now() + Duration::from_secs(15);
                while !root.with_file_name("ready").exists() {
                    ensure!(
                        child.try_wait()?.is_none(),
                        "crash fixture exited prematurely"
                    );
                    ensure!(Instant::now() < deadline, "crash fixture timed out");
                    std::thread::sleep(Duration::from_millis(20));
                }
                if phase != "committed" {
                    ensure!(
                        startup_selection(&root)? == Some((1, "cpu".into())),
                        "pending group changed prior selection"
                    );
                }
                ensure!(
                    save_startup_selection(&root, "vulkan").is_err(),
                    "concurrent process acquired generation lock"
                );
                Ok(())
            })();
            let killed = child.kill();
            let waited = child.wait();
            ready?;
            killed?;
            ensure!(!waited?.success(), "fixture was not terminated");
            let guard = private_dir(&root)?;
            let lock = GenerationLock::open(&guard)?;
            if phase == "committed" {
                let Some((2, Record::Group(group))) = committed(&guard)? else {
                    anyhow::bail!("complete group missing after process kill");
                };
                assert!(*group == fresh_group()?);
                assert!(startup_selection(&root).is_err());
            } else {
                assert_eq!(startup_selection(&root)?, Some((1, "cpu".into())));
                assert!(!selection_path(&guard.path, 2, "commit").exists());
                drop(lock);
                assert_eq!(save_startup_selection(&root, "vulkan")?, 3);
            }
        }
        Ok(())
    }
}
