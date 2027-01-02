//! Native Windows owner-controlled model integrity. Holds prevent ordinary
//! write/delete sharing while the verified model is loaded. This is not a
//! privileged-local-adversary or hardware attestation boundary.
use super::WorkerWeightInUse;
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf, Prefix},
    sync::{Arc, Mutex, Weak},
};

const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const FILE_LIST_DIRECTORY: u32 = 1;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
type Registered = HashMap<String, Vec<Weak<File>>>;

/// Weak entries never keep a cached model or a file handle alive. The Store
/// writes lock serializes registration with manifest commit and pruning.
#[derive(Clone, Default)]
pub(super) struct Holds(Arc<Mutex<Registered>>);

impl Holds {
    pub(super) fn register(&self, digest: &str, file: &Arc<File>) -> Result<()> {
        let mut map = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Worker weight guard state unavailable"))?;
        map.retain(|_, files| {
            files.retain(|w| w.strong_count() != 0);
            !files.is_empty()
        });
        map.entry(digest.to_owned())
            .or_default()
            .push(Arc::downgrade(file));
        Ok(())
    }

    pub(super) fn require_mutable(&self, digest: &str) -> Result<()> {
        let mut map = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Worker weight guard state unavailable"))?;
        if let Some(files) = map.get_mut(digest) {
            files.retain(|w| w.strong_count() != 0);
            ensure!(files.is_empty(), WorkerWeightInUse);
        }
        map.remove(digest);
        Ok(())
    }
}

fn local_absolute(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))),
        "Windows Worker model requires an absolute local drive path"
    );
    ensure!(
        !path.components().any(|part| match part {
            Component::ParentDir | Component::CurDir => true,
            Component::Normal(name) => name.to_str().is_none_or(|name| name.ends_with(['.', ' '])
                || name
                    .chars()
                    .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))),
            _ => false,
        }),
        "Windows Worker model path has an unsafe component"
    );
    Ok(())
}

fn verify_ancestors(path: &Path) -> Result<()> {
    for dir in path.ancestors().skip(1) {
        let m = std::fs::symlink_metadata(dir)?;
        ensure!(
            m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Windows Worker model directory must not be a reparse point"
        );
    }
    Ok(())
}

fn verify_leaf(path: &Path) -> Result<()> {
    let m = std::fs::symlink_metadata(path)?;
    ensure!(
        m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "Windows Worker model must be a non-reparse regular file"
    );
    Ok(())
}

pub(super) fn open(path: &Path) -> Result<(PathBuf, Arc<File>)> {
    local_absolute(path)?;
    verify_ancestors(path)?;
    verify_leaf(path)?;
    let canonical = path.canonicalize()?;
    // Reject canonical UNC/device paths, including mapped locations when
    // canonicalization exposes UNC. Never change the owner directory ACL.
    local_absolute(&canonical)?;
    verify_ancestors(&canonical)?;
    verify_leaf(&canonical)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&canonical)
        .context("Windows Worker cannot acquire read-only model hold; close writers or verify owner storage")?;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "Windows Worker model must be a non-reparse regular file"
    );
    verify_ancestors(path)?;
    verify_leaf(path)?;
    verify_ancestors(&canonical)?;
    verify_leaf(&canonical)?;
    Ok((canonical, Arc::new(file)))
}

pub(crate) fn model_root_identity(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::os::windows::ffi::OsStrExt;
    local_absolute(path)?;
    verify_ancestors(&path.join("root-identity"))?;
    let canonical = path.canonicalize()?;
    local_absolute(&canonical)?;
    verify_ancestors(&canonical.join("root-identity"))?;
    let pin = PublicationDirectory::pin(&canonical)?;
    let identity = PublicationDirectory::identity(&pin)?;
    verify_ancestors(&path.join("root-identity"))?;
    ensure!(path.canonicalize()? == canonical, "model root path changed");
    let current = PublicationDirectory::pin(&canonical)?;
    ensure!(
        PublicationDirectory::identity(&current)? == identity,
        "model root identity changed"
    );
    let mut hash = Sha256::new();
    hash.update(b"burncloud/model-store/v2\0");
    hash.update(identity.0.to_le_bytes());
    hash.update(identity.1.to_le_bytes());
    for unit in canonical.as_os_str().encode_wide() {
        hash.update(unit.to_le_bytes());
    }
    Ok(hex::encode(hash.finalize()))
}

pub(crate) struct PublicationDirectory {
    path: PathBuf,
    pin: File,
    identity: (u64, u64),
}

impl PublicationDirectory {
    pub(crate) fn open(path: &Path, create: bool) -> Result<Self> {
        let private = cigar_windows_ipc::PrivateStorageDirectory::open(path, create)?;
        let path = private.path().to_path_buf();
        let pin = Self::pin(&path)?;
        let identity = Self::identity(&pin)?;
        private.verify()?;
        Ok(Self {
            path,
            pin,
            identity,
        })
    }

    fn pin(path: &Path) -> Result<File> {
        local_absolute(path)?;
        let pin = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        Self::identity(&pin)?;
        Ok(pin)
    }

    fn identity(pin: &File) -> Result<(u64, u64)> {
        let info = winapi_util::file::information(pin)?;
        ensure!(
            pin.metadata()?.is_dir()
                && info.file_attributes() & u64::from(FILE_ATTRIBUTE_REPARSE_POINT) == 0,
            "publication directory is not an ordinary directory"
        );
        Ok((info.volume_serial_number(), info.file_index()))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn held_identity(&self) -> (u64, u64) {
        self.identity
    }

    pub(crate) fn verify(&self) -> Result<()> {
        let private = cigar_windows_ipc::PrivateStorageDirectory::open(&self.path, false)?;
        let current = Self::pin(private.path())?;
        ensure!(
            Self::identity(&self.pin)? == self.identity
                && Self::identity(&current)? == self.identity
                && private.path() == self.path.as_path(),
            "publication directory identity changed"
        );
        private.verify()?;
        Ok(())
    }
}

pub(crate) struct PrivateReadHold {
    parent: cigar_windows_ipc::PrivateStorageDirectory,
    path: PathBuf,
    file: Arc<File>,
    identity: (u64, u64),
}

impl PrivateReadHold {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let parent = cigar_windows_ipc::PrivateStorageDirectory::open(
            path.parent()
                .context("verified resource parent unavailable")?,
            false,
        )?;
        let leaf = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid resource leaf")?;
        parent.inspect_file(leaf)?;
        let (path, file) = open(&parent.path().join(leaf))?;
        let identity = Self::file_identity(&file)?;
        let hold = Self {
            parent,
            path,
            file,
            identity,
        };
        hold.verify()?;
        Ok(hold)
    }

    fn file_identity(file: &File) -> Result<(u64, u64)> {
        let info = winapi_util::file::information(file)?;
        ensure!(
            info.number_of_links() == 1,
            "verified resource must have one link"
        );
        Ok((info.volume_serial_number(), info.file_index()))
    }

    pub(crate) fn verify(&self) -> Result<()> {
        self.parent.verify()?;
        let leaf = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid resource leaf")?;
        self.parent.inspect_file(leaf)?;
        let (_, current) = open(&self.path)?;
        ensure!(
            Self::file_identity(&self.file)? == self.identity
                && Self::file_identity(&current)? == self.identity,
            "verified resource identity changed"
        );
        Ok(())
    }

    pub(crate) fn identity(&self) -> (u64, u64) {
        self.identity
    }

    pub(crate) fn reader(&self) -> Result<File> {
        Ok(self.file.try_clone()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Model, Store, digest};

    #[tokio::test]
    async fn guarded_digest_blocks_catalog_commit_before_mutating_and_releases_last_hold()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = Store::new(temp.path().canonicalize()?)?;
        let first = digest(b"synthetic original bytes");
        let other = digest(b"synthetic replacement bytes");
        std::fs::write(store.path(&first)?, b"synthetic original bytes")?;
        std::fs::write(store.path(&other)?, b"synthetic replacement bytes")?;
        let model = Model {
            name: "guard-case:latest".into(),
            digest: first.clone(),
            ..Model::default()
        };
        {
            let _write = store.writes.lock().await;
            store.commit(model.clone()).await?;
        }
        let (canonical, handle) = store.hold_worker_weight(&first).await?;
        let (_, second) = store.hold_worker_weight(&first).await?;
        ensure!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&canonical)
                .is_err(),
            "Windows write guard not held"
        );
        let updated = Model {
            digest: other.clone(),
            ..model.clone()
        };
        let err = {
            let _write = store.writes.lock().await;
            store
                .commit(updated.clone())
                .await
                .expect_err("guarded model commit accepted")
        };
        assert!(err.downcast_ref::<WorkerWeightInUse>().is_some());
        assert_eq!(store.get(&model.name).await?.digest, first);
        assert!(
            store
                .remove(&model.name)
                .await
                .expect_err("guarded model removed")
                .downcast_ref::<WorkerWeightInUse>()
                .is_some()
        );
        assert_eq!(
            std::fs::read(store.path(&first)?)?,
            b"synthetic original bytes"
        );
        drop(handle);
        assert!(store.require_worker_weight_mutable(&first).is_err());
        drop(second);
        store.require_worker_weight_mutable(&first)?;
        drop(std::fs::OpenOptions::new().write(true).open(&canonical)?);
        {
            let _write = store.writes.lock().await;
            store.commit(updated).await?;
        }
        assert_eq!(store.get(&model.name).await?.digest, other);
        assert!(!store.path(&first)?.exists());
        Ok(())
    }
}
