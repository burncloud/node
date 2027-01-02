//! Local, content-addressed GGUF storage and registry V2 transport.
//! A manifest is the commit point: no partially received file is reachable by name.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use axum::body::Body;
use futures_util::{StreamExt, TryStreamExt, stream};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use tokio::{
    fs::{self, File},
    io::{AsyncReadExt, AsyncWriteExt, BufWriter},
    sync::{Mutex, mpsc::Sender},
};
use tokio_util::io::ReaderStream;

pub(crate) mod cache_file;
pub(crate) mod capacity;
mod direct;
mod download;
mod registry_forward;
use registry_forward::RegistryForwardEpoch;
#[cfg(all(test, any(feature = "inference", unix)))]
use registry_forward::{BodyFixture, BodyPhase};
#[cfg(all(test, any(feature = "inference", unix)))]
mod registry_forward_tests;
#[cfg(all(windows, feature = "inference"))]
pub(crate) mod worker_hold;
#[cfg(all(feature = "inference", any(windows, test)))]
use crate::external_engine::install::{AliasState, GroupJournal, RootStartupChoice};

pub(crate) const FIXED_ALIAS: &str = "burncloud-qwen3:4b-q4km";

pub(crate) fn fixed_group_pin(digest: &str) -> bool {
    crate::hardware::profile("qwen3-4b").is_some_and(|p| digest == format!("sha256:{}", p.sha256))
}

#[cfg(not(all(feature = "inference", any(windows, test))))]
fn residue_refuses_group(root: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return true;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    [".deployment-group-refusal", ".deployment-group-manifests"]
        .iter()
        .any(|name| !matches!(std::fs::symlink_metadata(root.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound))
}

/// Recheck restored/queued ordinary grants without editing their saved state.
pub(crate) fn require_unsupported_share(root: &Path, name: &str, digest: &str) -> Result<()> {
    digest_hex(digest)?;
    #[cfg(all(feature = "inference", any(windows, test)))]
    let _ = (root, name);
    #[cfg(not(all(feature = "inference", any(windows, test))))]
    if (name == FIXED_ALIAS || fixed_group_pin(digest)) && residue_refuses_group(root) {
        return Err(GroupAliasProtected.into());
    }
    Ok(())
}

#[cfg(all(feature = "inference", any(windows, test)))]
#[derive(Clone)]
struct GroupAliasGuard {
    journal: GroupJournal,
    raw_association: bool,
}

#[derive(Debug)]
struct GroupAliasProtected;

impl std::fmt::Display for GroupAliasProtected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authorized deployment model alias is unavailable until group-aware activation or retirement")
    }
}
impl std::error::Error for GroupAliasProtected {}

#[cfg(all(feature = "inference", any(windows, test)))]
impl GroupAliasGuard {
    fn check(&self) -> Result<()> {
        let disposition = self.journal.inspect();
        match disposition.alias {
            AliasState::Ordinary if !self.raw_association || !disposition.retain_fixed_weight => {
                Ok(())
            }
            AliasState::Ordinary | AliasState::Protected | AliasState::Uncertain => {
                Err(GroupAliasProtected.into())
            }
        }
    }
}

#[cfg(all(feature = "inference", any(windows, test)))]
pub(crate) fn require_group_forwarding(
    journal: Option<&GroupJournal>,
    name: &str,
    digest: &str,
) -> Result<()> {
    let pinned = fixed_group_pin(digest);
    if (name == FIXED_ALIAS || pinned)
        && let Some(journal) = journal
    {
        GroupAliasGuard {
            journal: journal.clone(),
            raw_association: pinned,
        }
        .check()?;
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct WorkerWeightInUse;
impl std::fmt::Display for WorkerWeightInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("shared model weights are protected; unload the resident model before replacing or removing it")
    }
}
impl std::error::Error for WorkerWeightInUse {}

/// A competing writer already owns the digest-wide transfer lock. This is
/// different from a missing/corrupt cache or an inability to open the lock.
#[derive(Debug)]
pub(crate) struct WeightTransferInProgress;
impl std::fmt::Display for WeightTransferInProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "another transfer is active for this weight; observe its progress before retrying",
        )
    }
}
impl std::error::Error for WeightTransferInProgress {}

const DEFAULT_REGISTRY: &str = "https://registry.ollama.ai";
const MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const CONFIG: &str = "application/vnd.docker.container.image.v1+json";
const MODEL: &str = "application/vnd.ollama.image.model";
const MAX_BLOB: u64 = 1 << 40;
const MAX_METADATA: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Model {
    pub name: String,
    pub digest: String,
    pub size: u64,
    pub modified_at: String,
    pub system: String,
    pub template: String,
    pub license: String,
    pub parameters: Value,
    pub messages: Vec<Value>,
    pub details: Value,
    pub model_info: Value,
}

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    pub(crate) writes: Arc<Mutex<()>>,
    pub network: crate::p2p::Network,
    registry: Option<StoredRegistry>,
    parallelism: usize,
    range_jobs: Arc<tokio::sync::Semaphore>,
    #[cfg(all(windows, feature = "inference"))]
    worker_holds: worker_hold::Holds,
}

pub(crate) struct PreparedNewManifest {
    file: NamedTempFile,
    destination: PathBuf,
    _writes: tokio::sync::OwnedMutexGuard<()>,
    #[cfg(all(feature = "inference", any(windows, test)))]
    group_guard: Option<GroupAliasGuard>,
    #[cfg(not(all(feature = "inference", any(windows, test))))]
    residue_root: Option<PathBuf>,
}

impl PreparedNewManifest {
    pub(crate) fn preflight(&self) -> Result<()> {
        #[cfg(all(feature = "inference", any(windows, test)))]
        if let Some(guard) = &self.group_guard {
            guard.check()?;
        }
        #[cfg(not(all(feature = "inference", any(windows, test))))]
        if self
            .residue_root
            .as_deref()
            .is_some_and(residue_refuses_group)
        {
            return Err(GroupAliasProtected.into());
        }
        match std::fs::symlink_metadata(&self.destination) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(_) => anyhow::bail!("model destination already exists"),
            Err(e) => Err(e.into()),
        }
    }

    #[cfg(all(windows, feature = "inference"))]
    pub(crate) fn publication_parent(&self) -> Result<&Path> {
        self.destination.parent().context("missing manifest parent")
    }

    pub(crate) fn publish(self) -> Result<()> {
        self.preflight()?;
        self.file.persist_noclobber(&self.destination)?;
        Ok(())
    }
}

pub fn normalize(name: &str) -> Result<String> {
    let name = name.to_ascii_lowercase();
    let name = name.strip_prefix("registry.ollama.ai/").unwrap_or(&name);
    ensure!(
        name.split('/').count() <= 2 && !name.starts_with("registry.ollama.ai/"),
        "invalid model namespace"
    );
    let name = name.strip_prefix("library/").unwrap_or(name);
    let (repo, tag) = name.split_once(':').unwrap_or((name, "latest"));
    let valid = |s: &str| {
        (1..=128).contains(&s.len())
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    };
    ensure!(
        repo.split('/').all(valid) && valid(tag),
        "invalid model name: expected [namespace/]model[:tag]"
    );
    Ok(format!("{repo}:{tag}"))
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn digest_hex(value: &str) -> Result<&str> {
    let hex = value
        .strip_prefix("sha256:")
        .context("expected sha256: digest")?;
    ensure!(
        hex.len() == 64
            && hex
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "invalid sha256 digest"
    );
    Ok(hex)
}

impl Store {
    #[cfg(all(feature = "inference", any(windows, test)))]
    pub(crate) fn root_startup_choice(&self) -> Result<Option<RootStartupChoice>> {
        self.network
            .group_journal()
            .map(GroupJournal::startup_choice)
            .transpose()
    }

    #[cfg(feature = "inference")]
    pub(crate) fn model_store_root(&self) -> &Path {
        &self.root
    }

    pub fn registry_enabled(&self) -> bool {
        self.registry.is_some()
    }

    pub fn new(root: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(root.join("blobs"))?;
        std::fs::create_dir_all(root.join("manifests"))?;
        let (registry, token) = crate::config::registry()?;
        let registry = Registry::configured(registry.as_deref(), token)?;
        Ok(Self {
            network: crate::p2p::Network::new(root.clone())?,
            root,
            writes: Arc::default(),
            registry,
            parallelism: download::parallelism()?,
            range_jobs: Arc::new(tokio::sync::Semaphore::new(4)),
            #[cfg(all(windows, feature = "inference"))]
            worker_holds: worker_hold::Holds::default(),
        })
    }

    #[cfg(feature = "inference")]
    pub(crate) fn new_authorized_receiver(root: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(root.join("blobs"))?;
        std::fs::create_dir_all(root.join("manifests"))?;
        Ok(Self {
            network: crate::p2p::Network::new_authorized_receiver(root.clone())?,
            root,
            writes: Arc::default(),
            registry: None,
            parallelism: 1,
            range_jobs: Arc::new(tokio::sync::Semaphore::new(1)),
            #[cfg(windows)]
            worker_holds: worker_hold::Holds::default(),
        })
    }

    /// Separate official engine archive cache. Never inspect owner model
    /// manifests, registry credentials, saved peer state, or share authority.
    #[cfg(feature = "inference")]
    pub(crate) fn new_engine_cache(root: PathBuf, relay: bool, receiving: bool) -> Result<Self> {
        Ok(Self {
            network: crate::p2p::Network::new_engine(root.clone(), relay, receiving)?,
            root,
            writes: Arc::default(),
            registry: None,
            parallelism: 1,
            range_jobs: Arc::new(tokio::sync::Semaphore::new(1)),
            #[cfg(windows)]
            worker_holds: worker_hold::Holds::default(),
        })
    }

    pub fn path(&self, digest: &str) -> Result<PathBuf> {
        Ok(self
            .root
            .join("blobs")
            .join(format!("sha256-{}", digest_hex(digest)?)))
    }

    #[cfg(all(windows, feature = "inference"))]
    pub(crate) async fn hold_worker_weight(
        &self,
        digest: &str,
    ) -> Result<(PathBuf, Arc<std::fs::File>)> {
        let _write = self.writes.lock().await;
        let path = self.path(digest)?;
        let (canonical, file) =
            tokio::task::spawn_blocking(move || worker_hold::open(&path)).await??;
        self.worker_holds.register(digest, &file)?;
        Ok((canonical, file))
    }

    // Caller owns writes when mutating committed paths. On Windows a shared
    // resident holds read sharing; fail before changing the manifest, not
    // after an OS sharing violation leaves a partially committed update.
    pub(crate) fn require_worker_weight_mutable(&self, digest: &str) -> Result<()> {
        #[cfg(all(windows, feature = "inference"))]
        self.worker_holds.require_mutable(digest)?;
        #[cfg(not(all(windows, feature = "inference")))]
        let _ = digest;
        Ok(())
    }

    pub(crate) fn transfer_lock(&self, digest: &str) -> Result<std::fs::File> {
        let path = self.path(digest)?.with_extension("transfer.lock");
        let fd = cache_file::open_write(&path)?;
        match fd.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(WeightTransferInProgress.into());
            }
            Err(e) => return Err(e).context("cannot lock model transfer cache"),
        }
        Ok(fd)
    }

    // File names are fixed-length hashes, including on Windows where ':' is reserved.
    fn manifest(&self, name: &str) -> PathBuf {
        let key = hex::encode(Sha256::digest(name.as_bytes()));
        self.root.join("manifests").join(format!("{key}.json"))
    }

    #[cfg(all(feature = "inference", any(windows, test)))]
    fn group_guard(&self, name: &str) -> Option<GroupAliasGuard> {
        if !normalize(name).is_ok_and(|canonical| canonical == FIXED_ALIAS) {
            return None;
        }
        self.network.group_journal().map(|journal| GroupAliasGuard {
            journal: journal.clone(),
            raw_association: false,
        })
    }

    async fn require_group_alias_available(&self, name: &str) -> Result<()> {
        #[cfg(all(feature = "inference", any(windows, test)))]
        if let Some(guard) = self.group_guard(name) {
            tokio::task::spawn_blocking(move || guard.check()).await??;
        }
        #[cfg(not(all(feature = "inference", any(windows, test))))]
        if normalize(name).is_ok_and(|canonical| canonical == FIXED_ALIAS) {
            let root = self.root.clone();
            if tokio::task::spawn_blocking(move || residue_refuses_group(&root)).await? {
                return Err(GroupAliasProtected.into());
            }
        }
        Ok(())
    }

    pub(crate) fn require_unsupported_pin(&self, digest: &str) -> Result<()> {
        digest_hex(digest)?;
        #[cfg(all(feature = "inference", any(windows, test)))]
        let _ = (self, digest);
        #[cfg(not(all(feature = "inference", any(windows, test))))]
        if fixed_group_pin(digest) && residue_refuses_group(&self.root) {
            return Err(GroupAliasProtected.into());
        }
        Ok(())
    }

    pub async fn list(&self) -> Result<Vec<Model>> {
        let _guard = self.writes.lock().await;
        self.read_all().await
    }

    async fn read_all(&self) -> Result<Vec<Model>> {
        let mut entries = fs::read_dir(self.root.join("manifests")).await?;
        let mut models: Vec<Model> = vec![];
        while let Some(entry) = entries.next_entry().await? {
            if entry.path().extension().is_some_and(|ext| ext == "json") {
                if entry.path() == self.manifest(FIXED_ALIAS)
                    && self
                        .require_group_alias_available(FIXED_ALIAS)
                        .await
                        .is_err()
                {
                    continue;
                }
                let model: Model = serde_json::from_slice(&fs::read(entry.path()).await?)?;
                if self
                    .require_group_alias_available(&model.name)
                    .await
                    .is_err()
                {
                    continue;
                }
                models.push(model);
            }
        }
        models.sort_by(|a, b| b.modified_at.cmp(&a.modified_at).then(a.name.cmp(&b.name)));
        Ok(models)
    }

    pub async fn get(&self, name: &str) -> Result<Model> {
        self.get_ordinary(name).await
    }

    pub(crate) async fn get_ordinary(&self, name: &str) -> Result<Model> {
        let name = normalize(name)?;
        self.require_group_alias_available(&name).await?;
        let bytes = fs::read(self.manifest(&name)).await.map_err(|error| {
            let message = if error.kind() == std::io::ErrorKind::NotFound {
                format!("model '{name}' not found")
            } else {
                format!("cannot read model '{name}'")
            };
            anyhow::Error::new(error).context(message)
        })?;
        let model: Model = serde_json::from_slice(&bytes)?;
        ensure!(model.name == name, "model name does not match manifest");
        digest_hex(&model.digest)?;
        Ok(model)
    }

    #[cfg(all(feature = "inference", any(windows, test)))]
    fn group_guard_for_blob(&self, digest: &str) -> Option<GroupAliasGuard> {
        if fixed_group_pin(digest) {
            self.group_guard(FIXED_ALIAS).map(|mut guard| {
                guard.raw_association = true;
                guard
            })
        } else {
            None
        }
    }

    pub(crate) async fn require_ordinary_blob_association(&self, digest: &str) -> Result<()> {
        self.require_unsupported_pin(digest)?;
        #[cfg(all(feature = "inference", any(windows, test)))]
        if let Some(guard) = self.group_guard_for_blob(digest) {
            tokio::task::spawn_blocking(move || guard.check()).await??;
        }
        #[cfg(not(all(feature = "inference", any(windows, test))))]
        if fixed_group_pin(digest) {
            self.require_group_alias_available(FIXED_ALIAS).await?;
        }
        Ok(())
    }

    #[cfg(all(test, feature = "inference"))]
    pub(crate) fn set_group_fixture(&mut self, choices: &Path) -> Result<()> {
        self.network
            .set_group_fixture(Some(GroupJournal::fixture(choices, &self.root)))
    }

    pub async fn put(&self, model: Model) -> Result<()> {
        self.put_checked(model, true).await
    }

    pub(crate) async fn check_destination(&self, name: &str, replace: bool) -> Result<()> {
        self.require_group_alias_available(name).await?;
        ensure!(
            replace || !fs::try_exists(self.manifest(name)).await?,
            "model already exists; choose a new name or pass --replace to overwrite it"
        );
        Ok(())
    }

    async fn checked_model(&self, mut model: Model) -> Result<Model> {
        model.name = normalize(&model.name)?;
        let path = self.path(&model.digest)?;
        let (details, info) = tokio::task::spawn_blocking(move || inspect(&path))
            .await?
            .context("invalid GGUF model")?;
        model.model_info = info;
        if !model.details.is_object() {
            model.details = json!({});
        }
        for (key, value) in details.as_object().unwrap() {
            if model.details[key].is_null() || model.details[key] == "" {
                model.details[key] = value.clone();
            }
        }
        if model.parameters.is_null() {
            model.parameters = json!({});
        }
        ensure!(model.parameters.is_object(), "parameters must be an object");
        Ok(model)
    }

    #[cfg(feature = "inference")]
    pub(crate) async fn prepare_new_manifest(&self, model: Model) -> Result<PreparedNewManifest> {
        self.prepare_new_manifest_with_source(model, false).await
    }

    async fn prepare_new_manifest_with_source(
        &self,
        model: Model,
        raw_blob: bool,
    ) -> Result<PreparedNewManifest> {
        #[cfg(not(all(feature = "inference", any(windows, test))))]
        let _ = raw_blob;
        self.require_unsupported_pin(&model.digest)?;
        if raw_blob {
            self.require_ordinary_blob_association(&model.digest)
                .await?;
        }
        let mut model = self.checked_model(model).await?;
        let writes = self.writes.clone().lock_owned().await;
        self.check_destination(&model.name, false).await?;
        model.size = fs::metadata(self.path(&model.digest)?).await?.len();
        model.modified_at = crate::time_compat::rfc3339_nanos(OffsetDateTime::now_utc());
        let destination = self.manifest(&model.name);
        self.require_unsupported_pin(&model.digest)?;
        #[cfg(not(all(feature = "inference", any(windows, test))))]
        let residue_root = (model.name == FIXED_ALIAS || fixed_group_pin(&model.digest))
            .then(|| self.root.clone());
        #[cfg(all(feature = "inference", any(windows, test)))]
        let group_guard = if raw_blob {
            self.group_guard_for_blob(&model.digest)
                .or_else(|| self.group_guard(&model.name))
        } else {
            self.group_guard(&model.name)
        };
        #[cfg(all(feature = "inference", any(windows, test)))]
        if let Some(guard) = group_guard.clone() {
            tokio::task::spawn_blocking(move || guard.check()).await??;
        }
        let parent = self.root.join("manifests");
        let file = tokio::task::spawn_blocking(move || -> Result<NamedTempFile> {
            use std::io::Write;
            let mut file = NamedTempFile::new_in(parent)?;
            file.write_all(&serde_json::to_vec(&model)?)?;
            file.as_file().sync_all()?;
            Ok(file)
        })
        .await??;
        Ok(PreparedNewManifest {
            file,
            destination,
            _writes: writes,
            #[cfg(all(feature = "inference", any(windows, test)))]
            group_guard,
            #[cfg(not(all(feature = "inference", any(windows, test))))]
            residue_root,
        })
    }

    pub(crate) async fn put_checked(&self, model: Model, replace: bool) -> Result<()> {
        self.require_ordinary_blob_association(&model.digest)
            .await?;
        if !replace {
            return self
                .prepare_new_manifest_with_source(model, true)
                .await?
                .publish();
        }
        let model = self.checked_model(model).await?;
        let _guard = self.writes.lock().await;
        self.check_destination(&model.name, replace).await?;
        self.commit(model).await
    }

    pub(crate) async fn put_from_blob(&self, model: Model, replace: bool) -> Result<()> {
        self.put_checked(model, replace).await
    }

    async fn commit(&self, mut model: Model) -> Result<()> {
        self.require_group_alias_available(&model.name).await?;
        self.require_ordinary_blob_association(&model.digest)
            .await?;
        model.size = fs::metadata(self.path(&model.digest)?).await?.len();
        model.modified_at = crate::time_compat::rfc3339_nanos(OffsetDateTime::now_utc());
        let old = match self.get_ordinary(&model.name).await {
            Ok(existing) => Some(existing.digest),
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        if let Some(previous) = &old
            && previous != &model.digest
        {
            self.require_worker_weight_mutable(previous)?;
        }
        let tmp = NamedTempFile::new_in(self.root.join("manifests"))?;
        let mut file = File::from_std(tmp.reopen()?);
        file.write_all(&serde_json::to_vec(&model)?).await?;
        file.sync_all().await?;
        drop(file);
        self.require_ordinary_blob_association(&model.digest)
            .await?;
        self.require_group_alias_available(&model.name).await?;
        if old.as_ref().is_some_and(|d| d != &model.digest) {
            self.network.unshare(&model.name).await?;
        }
        tmp.persist(self.manifest(&model.name))?;
        if let Some(old) = old
            && old != model.digest
        {
            self.prune(&old).await?;
        }
        Ok(())
    }

    pub async fn copy(&self, src: &str, dst: &str) -> Result<()> {
        let _guard = self.writes.lock().await;
        let mut model = self.get_ordinary(src).await?;
        model.name = normalize(dst)?;
        self.commit(model).await
    }

    pub async fn remove(&self, name: &str) -> Result<()> {
        let _guard = self.writes.lock().await;
        let model = self.get_ordinary(name).await?;
        self.require_worker_weight_mutable(&model.digest)?;
        self.network.unshare(&model.name).await?;
        fs::remove_file(self.manifest(&model.name)).await?;
        self.prune(&model.digest).await
    }

    async fn hidden_ordinary_reference(&self, digest: &str) -> Result<bool> {
        #[cfg(all(feature = "inference", any(windows, test)))]
        let guard = self.group_guard(FIXED_ALIAS);
        #[cfg(not(all(feature = "inference", any(windows, test))))]
        let root = self.root.clone();
        let ordinary = self.manifest(FIXED_ALIAS);
        let digest = digest.to_owned();
        tokio::task::spawn_blocking(move || {
            use std::io::Read as _;
            #[cfg(all(feature = "inference", any(windows, test)))]
            if guard.is_none_or(|guard| guard.check().is_ok()) {
                return false;
            }
            #[cfg(not(all(feature = "inference", any(windows, test))))]
            if !residue_refuses_group(&root) {
                return false;
            }
            let file = match cache_file::open_read(&ordinary) {
                Ok(None) => return false,
                Ok(Some(file)) => file,
                Err(_) => return true,
            };
            let mut bytes = Vec::new();
            if file
                .take(MAX_METADATA as u64 + 1)
                .read_to_end(&mut bytes)
                .is_err()
                || bytes.len() > MAX_METADATA
            {
                return true;
            }
            let Ok(model) = serde_json::from_slice::<Model>(&bytes) else {
                return true;
            };
            model.name != FIXED_ALIAS
                || digest_hex(&model.digest).is_err()
                || model.digest == digest
        })
        .await
        .map_err(Into::into)
    }

    async fn prune(&self, digest: &str) -> Result<()> {
        #[cfg(all(feature = "inference", any(windows, test)))]
        if fixed_group_pin(digest)
            && let Some(journal) = self.network.group_journal().cloned()
            && tokio::task::spawn_blocking(move || journal.inspect())
                .await?
                .retain_fixed_weight
        {
            return Ok(());
        }
        if self.require_unsupported_pin(digest).is_err() {
            return Ok(());
        }
        if !self.read_all().await?.iter().any(|m| m.digest == digest) {
            if self.hidden_ordinary_reference(digest).await? {
                return Ok(());
            }
            let result = fs::remove_file(self.path(digest)?).await;
            if let Err(e) = result
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(e.into());
            }
        }
        Ok(())
    }

    // Stream uploads to a private same-filesystem file. No user supplied
    // path is ever opened by the daemon.
    async fn stage(&self, body: Body) -> Result<(NamedTempFile, String)> {
        let tmp = NamedTempFile::new_in(self.root.join("blobs"))?;
        let mut file = BufWriter::with_capacity(256 * 1024, File::from_std(tmp.reopen()?));
        let mut hasher = Sha256::new();
        let mut chunks = body.into_data_stream();
        let mut remaining = MAX_BLOB;
        while let Some(chunk) = chunks.try_next().await? {
            remaining = remaining
                .checked_sub(chunk.len() as u64)
                .context("blob exceeds 1 TiB")?;
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        file.get_ref().sync_all().await?;
        drop(file);
        Ok((tmp, format!("sha256:{:x}", hasher.finalize())))
    }

    /// POST /api/blobs/:digest. Data stays invisible until the digest matches.
    pub async fn upload(&self, expected: &str, body: Body) -> Result<()> {
        self.require_ordinary_blob_association(expected).await?;
        let path = self.path(expected)?;
        let (tmp, digest) = self.stage(body).await?;
        ensure!(digest == expected, "digest mismatch");
        let _guard = self.writes.lock().await;
        self.require_ordinary_blob_association(&digest).await?;
        self.require_worker_weight_mutable(&digest)?;
        tmp.persist(path)?;
        Ok(())
    }

    pub async fn import(&self, name: &str, pin: Option<&str>, body: Body) -> Result<Value> {
        let name = normalize(name)?;
        self.check_destination(&name, false).await?;
        let expected = pin
            .map(|value| {
                let digest = format!(
                    "sha256:{}",
                    value
                        .strip_prefix("sha256:")
                        .unwrap_or(value)
                        .to_ascii_lowercase()
                );
                digest_hex(&digest)?;
                Ok::<String, anyhow::Error>(digest)
            })
            .transpose()?;
        if let Some(pin) = &expected {
            self.require_ordinary_blob_association(pin).await?;
        }
        let (tmp, digest) = self.stage(body).await?;
        ensure!(
            expected.is_none_or(|pin| pin == digest),
            "GGUF SHA-256 mismatch"
        );
        let size = tmp.as_file().metadata()?.len();
        let (tmp, (details, model_info)) = tokio::task::spawn_blocking(move || {
            let info = inspect(tmp.path())?;
            Ok::<_, anyhow::Error>((tmp, info))
        })
        .await?
        .context("invalid GGUF model")?;
        let _guard = self.writes.lock().await;
        self.check_destination(&name, false).await?;
        self.require_ordinary_blob_association(&digest).await?;
        self.require_worker_weight_mutable(&digest)?;
        tmp.persist(self.path(&digest)?)?;
        self.commit(Model {
            name: name.clone(),
            digest: digest.clone(),
            size,
            details,
            model_info,
            parameters: json!({}),
            license: crate::starter_notice::license(&digest, size)
                .unwrap_or_default()
                .into(),
            ..Model::default()
        })
        .await?;
        Ok(json!({"status":"success","model":name,"digest":digest,"size":size}))
    }
}

// Inspect untrusted files without invoking the inference engine. Bound every
// allocation and skip tokenizer arrays rather than copying them into manifests.
struct Gguf<R>(R);

impl<R: std::io::Read> Gguf<R> {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        self.0.read_exact(&mut out)?;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bytes()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.bytes()?))
    }

    fn text(&mut self, max: u64) -> Result<String> {
        let n = self.u64()?;
        ensure!(n <= max, "oversized GGUF string");
        let mut buf = vec![0; n as usize];
        self.0.read_exact(&mut buf)?;
        Ok(String::from_utf8(buf)?)
    }

    fn skip(&mut self, len: u64) -> Result<()> {
        let mut bytes = std::io::Read::take(&mut self.0, len);
        ensure!(
            std::io::copy(&mut bytes, &mut std::io::sink())? == len,
            "truncated GGUF array"
        );
        Ok(())
    }

    fn value(&mut self, ty: u32) -> Result<Value> {
        Ok(match ty {
            0 => json!(self.bytes::<1>()?[0]),
            1 => json!(i8::from_le_bytes(self.bytes()?)),
            2 => json!(u16::from_le_bytes(self.bytes()?)),
            3 => json!(i16::from_le_bytes(self.bytes()?)),
            4 => json!(self.u32()?),
            5 => json!(i32::from_le_bytes(self.bytes()?)),
            6 => json!(f32::from_le_bytes(self.bytes()?)),
            7 => json!(self.bytes::<1>()?[0] != 0),
            8 => json!(self.text(1024 * 1024)?),
            9 => {
                let subtype = self.u32()?;
                let n = self.u64()?;
                ensure!(n <= 16_777_216, "oversized GGUF array");
                if subtype == 8 {
                    let mut small = [0; 1024];
                    for _ in 0..n {
                        let len = self.u64()?;
                        if len <= 1024 {
                            self.0.read_exact(&mut small[..len as usize])?;
                        } else {
                            self.skip(len)?;
                        }
                    }
                } else {
                    let size = match subtype {
                        0 | 1 | 7 => 1,
                        2 | 3 => 2,
                        4..=6 => 4,
                        10..=12 => 8,
                        _ => bail!("unsupported GGUF array type"),
                    };
                    self.skip(size * n)?;
                }
                Value::Null
            }
            10 => json!(self.u64()?),
            11 => json!(i64::from_le_bytes(self.bytes()?)),
            12 => json!(f64::from_le_bytes(self.bytes()?)),
            _ => bail!("unsupported GGUF value type"),
        })
    }
}

pub(crate) fn inspect(path: &Path) -> Result<(Value, Value)> {
    inspect_file(std::fs::File::open(path)?, None, None)
}

/// An independently pinned index can permit inspecting a shard, but never
/// turns it into a single-file model or an inference/seed authorization.
pub(crate) struct ShardExpectation {
    pub ordinal: u64,
    pub count: u64,
    pub tensors: u64,
    pub total_tensors: u64,
}

#[cfg(feature = "inference")]
pub(crate) mod bundle;

fn inspect_file(
    file: std::fs::File,
    shard: Option<&ShardExpectation>,
    mut tensor_names: Option<&mut std::collections::HashSet<[u8; 32]>>,
) -> Result<(Value, Value)> {
    use std::io::{BufReader, Read};
    let size = file.metadata()?.len();
    const LIMIT: u64 = 256 * 1024 * 1024;
    let mut input = Gguf(BufReader::new(file).take(LIMIT));
    ensure!(
        &input.bytes::<4>()? == b"GGUF" && matches!(input.u32()?, 2 | 3),
        "expected GGUF version 2 or 3"
    );
    let tensors = input.u64()?;
    let keys = input.u64()?;
    ensure!(
        (1..=1_000_000).contains(&tensors) && keys <= 65536,
        "invalid GGUF header counts"
    );
    if let Some(shard) = shard {
        ensure!(
            tensors == shard.tensors,
            "GGUF shard tensor count differs from approved index"
        );
    }
    let mut info = json!({});
    let mut budget = MAX_METADATA;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..keys {
        let key = input.text(65535)?;
        ensure!(!key.is_empty() && !key.contains('\0'), "invalid GGUF key");
        ensure!(seen.insert(key.clone()), "duplicate GGUF key");
        let ty = input.u32()?;
        ensure!(
            key != "general.alignment" || ty == 4,
            "invalid GGUF alignment type"
        );
        let value = input.value(ty)?;
        // A checksum for a single file cannot authenticate adjacent shards
        // that the native loader would discover automatically.
        if let Some(shard) = shard {
            // Official b13799 gguf-split writes u16 no/count and i32
            // total_tensors. Do not merely coerce an arbitrary JSON number.
            ensure!(
                (key != "split.count" || (ty == 2 && value.as_u64() == Some(shard.count)))
                    && (key != "split.no" || (ty == 2 && value.as_u64() == Some(shard.ordinal)))
                    && (key != "split.tensors.count"
                        || (ty == 5 && value.as_u64() == Some(shard.total_tensors))),
                "GGUF split metadata differs from approved index"
            );
        } else {
            ensure!(
                (key != "split.count" || value.as_u64() == Some(1))
                    && (key != "split.no" || value.as_u64() == Some(0))
                    && (key != "split.tensors.count" || value.as_u64() == Some(tensors)),
                "split GGUF models are unsupported or have inconsistent tensor counts"
            );
        }
        let len = key.len() + value.as_str().map_or(16, str::len);
        budget = budget.checked_sub(len).context("excessive GGUF metadata")?;
        if !value.is_null() {
            info[key] = value;
        }
    }
    if shard.is_some() {
        ensure!(
            ["split.count", "split.no", "split.tensors.count"]
                .iter()
                .all(|k| !info[*k].is_null()),
            "GGUF split metadata incomplete"
        );
    }
    let alignment = info["general.alignment"].as_u64().unwrap_or(32);
    ensure!(
        alignment.is_power_of_two() && alignment <= 65536,
        "invalid GGUF alignment"
    );
    let mut params = 0_u64;
    let mut end = 0;
    for _ in 0..tensors {
        let name = input.text(65535)?;
        ensure!(
            !name.is_empty() && !name.contains('\0'),
            "invalid GGUF tensor name"
        );
        if let Some(names) = tensor_names.as_deref_mut() {
            ensure!(
                names.insert(Sha256::digest(name.as_bytes()).into()),
                "GGUF bundle contains a repeated tensor name"
            );
        }
        let dims = input.u32()?;
        ensure!((1..=4).contains(&dims), "invalid GGUF dimensions");
        let mut count = 1_u64;
        for _ in 0..dims {
            let dim = input.u64()?;
            ensure!(
                dim > 0 && dim <= size.saturating_mul(8),
                "invalid GGUF dimension"
            );
            count = count
                .checked_mul(dim)
                .context("GGUF tensor size overflow")?;
        }
        params = params
            .checked_add(count)
            .context("GGUF parameter count overflow")?;
        let dtype = input.u32()?;
        let offset = input.u64()?;
        ensure!(
            offset.is_multiple_of(alignment) && offset >= end,
            "invalid GGUF tensor offset"
        );
        // Lower bound for quantized formats; the engine validates exact block sizes.
        let min_bytes = match dtype {
            0 => count.saturating_mul(4),
            1 | 30 => count.saturating_mul(2),
            _ => count.div_ceil(8),
        };
        end = offset
            .checked_add(min_bytes)
            .context("GGUF tensor offset overflow")?;
    }
    let header_size = (LIMIT - input.0.limit()).next_multiple_of(alignment);
    ensure!(
        size >= header_size && size - header_size >= end,
        "truncated GGUF tensor data"
    );
    info["general.parameter_count"] = json!(params);
    let family = info["general.architecture"].as_str().unwrap_or_default();
    let quantization = if let Some(ty) = info["general.file_type"].as_u64() {
        // llama_ftype values, including the gaps for removed formats.
        const TYPES: &[&str] = &[
            "F32",
            "F16",
            "Q4_0",
            "Q4_1",
            "",
            "",
            "",
            "Q8_0",
            "Q5_0",
            "Q5_1",
            "Q2_K",
            "Q3_K_S",
            "Q3_K_M",
            "Q3_K_L",
            "Q4_K_S",
            "Q4_K_M",
            "Q5_K_S",
            "Q5_K_M",
            "Q6_K",
            "IQ2_XXS",
            "IQ2_XS",
            "Q2_K_S",
            "IQ3_XS",
            "IQ3_XXS",
            "IQ1_S",
            "IQ4_NL",
            "IQ3_S",
            "IQ3_M",
            "IQ2_S",
            "IQ2_M",
            "IQ4_XS",
            "IQ1_M",
            "BF16",
            "",
            "",
            "",
            "TQ1_0",
            "TQ2_0",
            "MXFP4_MOE",
            "NVFP4",
            "Q1_0",
            "Q2_0",
        ];
        TYPES.get(ty as usize).copied().unwrap_or_default()
    } else {
        ""
    };
    let param_size = info["general.size_label"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| match params {
            n if n >= 1_000_000_000 => format!("{:.2}B", n as f64 / 1e9),
            n if n >= 1_000_000 => format!("{:.2}M", n as f64 / 1e6),
            n => n.to_string(),
        });
    let details = json!({
        "format":"gguf","family":family, "families":if family.is_empty() { vec![] } else { vec![family] },
        "parameter_size":param_size,"quantization_level":quantization
    });
    Ok((details, info))
}

#[cfg(all(test, any(feature = "inference", unix)))]
type StoredRegistry = Box<Registry>;
#[cfg(not(all(test, any(feature = "inference", unix))))]
type StoredRegistry = Registry;

#[derive(Clone)]
struct Registry {
    client: Client,
    base: Url,
    token: Option<String>,
    allow_push: bool,
    #[cfg(all(test, any(feature = "inference", unix)))]
    forwarding_fixture: Option<Arc<BodyFixture>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Layer {
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Image {
    schema_version: u32,
    #[serde(default)]
    media_type: String,
    config: Layer,
    layers: Vec<Layer>,
}

impl Registry {
    fn configured(base: Option<&str>, token: Option<String>) -> Result<Option<StoredRegistry>> {
        if base == Some("off") {
            return Ok(None);
        }
        Self::new(base, token).map(Some)
    }

    fn new(base: Option<&str>, token: Option<String>) -> Result<StoredRegistry> {
        let url = Url::parse(base.unwrap_or(DEFAULT_REGISTRY))?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "BURNCLOUD_REGISTRY must be an HTTP(S) base URL without credentials, query or fragment"
        );
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let private = base.is_some() && url.host_str() != Some("registry.ollama.ai");
        let registry = Self {
            client,
            base: url,
            token: token.filter(|_| private),
            allow_push: private,
            #[cfg(all(test, any(feature = "inference", unix)))]
            forwarding_fixture: None,
        };
        #[cfg(all(test, any(feature = "inference", unix)))]
        let registry = Box::new(registry);
        Ok(registry)
    }

    fn push_repository(&self, name: &str) -> Result<(String, String)> {
        ensure!(
            self.allow_push,
            "push disabled: configure BURNCLOUD_REGISTRY on the server"
        );
        self.repository(name)
    }

    fn repository(&self, name: &str) -> Result<(String, String)> {
        let name = normalize(name)?;
        let (repo, tag) = name.split_once(':').context("missing model tag")?;
        let namespace = if repo.contains('/') { "" } else { "library/" };
        Ok((
            format!(
                "{}/v2/{namespace}{repo}",
                self.base.as_str().trim_end_matches('/')
            ),
            tag.into(),
        ))
    }

    fn request(&self, method: Method, url: &Url) -> RequestBuilder {
        let req = self.client.request(method, url.clone());
        match &self.token {
            Some(token) if url.origin() == self.base.origin() => req.bearer_auth(token),
            _ => req,
        }
    }

    // Only reads can follow redirects, e.g. to the registry's object store.
    async fn get(&self, endpoint: &str, offset: u64) -> Result<Response> {
        self.get_range(endpoint, offset, None).await
    }

    async fn get_range(&self, endpoint: &str, offset: u64, end: Option<u64>) -> Result<Response> {
        let mut url = Url::parse(endpoint)?;
        for _ in 0..=5 {
            let mut req = self
                .request(Method::GET, &url)
                .header(header::ACCEPT_ENCODING, "identity");
            if let Some(last) = end {
                req = req.header(header::RANGE, format!("bytes={offset}-{last}"));
            } else if offset > 0 {
                req = req.header(header::RANGE, format!("bytes={offset}-"));
            }
            if endpoint.contains("/manifests/") {
                req = req.header(header::ACCEPT, MANIFEST);
            }
            let response = req.send().await.map_err(reqwest::Error::without_url)?;
            if !response.status().is_redirection() {
                return response
                    .error_for_status()
                    .map_err(|e| e.without_url().into());
            }
            let target = response
                .headers()
                .get(header::LOCATION)
                .context("redirect without Location")?;
            url = url.join(target.to_str()?)?;
            ensure!(
                url.username().is_empty()
                    && url.password().is_none()
                    && (url.scheme() == "https" || url.origin() == self.base.origin()),
                "insecure registry redirect"
            );
        }
        bail!("too many registry redirects")
    }

    async fn metadata(&self, url: &str, limit: usize) -> Result<Vec<u8>> {
        let mut response = self.get(url, 0).await?;
        let mut data = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            ensure!(
                chunk.len() <= limit - data.len(),
                "registry metadata too large"
            );
            data.extend_from_slice(&chunk);
        }
        Ok(data)
    }

    async fn layer(&self, repo: &str, layer: Layer) -> Result<(String, Vec<u8>)> {
        let data = self
            .metadata(
                &format!("{repo}/blobs/{}", layer.digest),
                layer.size as usize,
            )
            .await?;
        ensure!(
            data.len() as u64 == layer.size && digest(&data) == layer.digest,
            "metadata checksum mismatch"
        );
        Ok((layer.media_type, data))
    }
}

#[derive(Clone)]
pub(crate) struct Origin {
    source: Source,
    url: String,
    size: u64,
}

#[derive(Clone)]
enum Source {
    Registry(StoredRegistry),
    Direct(Client),
}

impl Origin {
    async fn get(&self, offset: u64, end: Option<u64>) -> Result<Response> {
        match &self.source {
            Source::Registry(r) => r.get_range(&self.url, offset, end).await,
            Source::Direct(client) => {
                direct::request(client, &self.url, Method::GET, offset, end).await
            }
        }
    }
}

pub(crate) async fn hash_file(file: &mut File) -> Result<Sha256> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let n = file.read(&mut buffer).await?;
        if n == 0 {
            return Ok(hash);
        }
        hash.update(&buffer[..n]);
    }
}

impl Store {
    #[cfg(test)]
    pub async fn pull(&self, name: &str, progress: Sender<Value>) -> Result<()> {
        self.pull_with(name, progress, true, &Value::Null, false)
            .await
    }
    async fn checked_registry_layers(&self, image: Image) -> Result<(Layer, Vec<Layer>)> {
        ensure!(
            image.schema_version == 2 && image.layers.len() <= 64,
            "unsupported registry manifest"
        );
        let mut weights = None;
        let mut extra = vec![];
        let mut remaining = MAX_METADATA as u64;
        for layer in image.layers.into_iter().chain([image.config]) {
            self.require_ordinary_blob_association(&layer.digest)
                .await?;
            if layer.media_type == MODEL {
                ensure!(
                    (24..=MAX_BLOB).contains(&layer.size),
                    "invalid registry model size"
                );
                ensure!(
                    weights.is_none(),
                    "multiple weight layers are not supported"
                );
                weights = Some(layer);
            } else {
                ensure!(
                    layer.size <= remaining,
                    "oversize metadata or unsupported adapter/projector"
                );
                remaining -= layer.size;
                extra.push(layer);
            }
        }
        Ok((weights.context("manifest contains no GGUF model")?, extra))
    }

    pub async fn pull_with(
        &self,
        name: &str,
        progress: Sender<Value>,
        p2p: bool,
        tickets: &Value,
        if_missing: bool,
    ) -> Result<()> {
        let registry = self.registry.as_ref().context(
            "registry disabled by BURNCLOUD_REGISTRY=off; use a GGUF URL with SHA-256, a local GGUF or a peer ticket"
        )?;
        let canonical = normalize(name)?;
        self.check_destination(&canonical, !if_missing).await?;
        let (repo, tag) = registry.repository(&canonical)?;
        progress.send(json!({"status":"pulling manifest"})).await?;
        let bytes = registry
            .metadata(&format!("{repo}/manifests/{tag}"), 1024 * 1024)
            .await?;
        let image: Image = serde_json::from_slice(&bytes)?;
        let (weights, extra) = self.checked_registry_layers(image).await?;
        let mut model = Model {
            name: canonical,
            digest: weights.digest.clone(),
            ..Model::default()
        };
        let mut metadata = stream::iter(extra)
            .map(|layer| registry.layer(&repo, layer))
            .buffered(4);
        while let Some((ty, data)) = metadata.try_next().await? {
            match ty.as_str() {
                CONFIG | "application/vnd.oci.image.config.v1+json" => {
                    let config: Value = serde_json::from_slice(&data)?;
                    model.details = json!({
                        "format": config["model_format"], "family":config["model_family"],
                        "families": config["model_families"],"parameter_size":config["model_type"],
                        "quantization_level":config["file_type"]
                    });
                }
                "application/vnd.ollama.image.system" => model.system = String::from_utf8(data)?,
                "application/vnd.ollama.image.template" | "application/vnd.ollama.image.prompt" => {
                    model.template = String::from_utf8(data)?
                }
                "application/vnd.ollama.image.license" => {
                    if !model.license.is_empty() {
                        model.license.push('\n');
                    }
                    model.license.push_str(std::str::from_utf8(&data)?);
                }
                "application/vnd.ollama.image.params" => {
                    model.parameters = serde_json::from_slice(&data)?
                }
                "application/vnd.ollama.image.messages" => {
                    model.messages = serde_json::from_slice(&data)?
                }
                _ => bail!("unsupported registry layer: {ty}"),
            }
        }
        model.size = weights.size;
        let origin = Origin {
            source: Source::Registry(registry.clone()),
            url: format!("{repo}/blobs/{}", weights.digest),
            size: weights.size,
        };
        if !p2p
            || !self
                .network
                .hybrid(self, &model, origin.clone(), tickets, &progress)
                .await?
        {
            let _lock = self.transfer_lock(&weights.digest)?;
            self.download(&origin, &weights, &progress).await?;
            let path = self.path(&weights.digest)?;
            for ext in ["swarm.part", "swarm.map", "swarm.hashes"] {
                let _ = fs::remove_file(path.with_extension(ext)).await;
            }
        }
        crate::starter_notice::fill_if_empty(&mut model.license, &model.digest, model.size);
        progress.send(json!({"status":"writing manifest"})).await?;
        self.put_checked(model, !if_missing).await?;
        progress.send(json!({"status":"success"})).await?;
        Ok(())
    }
}

impl Registry {
    async fn send_layer(
        &self,
        repo: &str,
        layer: &Layer,
        body: reqwest::Body,
        guard: Option<&Arc<RegistryForwardEpoch>>,
    ) -> Result<()> {
        RegistryForwardEpoch::check(guard)?;
        let url = Url::parse(&format!("{repo}/blobs/{}", layer.digest))?;
        let head = self.request(Method::HEAD, &url).send().await?;
        match head.status() {
            StatusCode::OK => return Ok(()),
            StatusCode::NOT_FOUND => {}
            code => bail!("registry blob check failed: {code}"),
        }
        RegistryForwardEpoch::check(guard)?;
        let start = Url::parse(&format!("{repo}/blobs/uploads/"))?;
        let response = self
            .request(Method::POST, &start)
            .header(header::CONTENT_LENGTH, 0)
            .send()
            .await?;
        ensure!(
            response.status() == StatusCode::ACCEPTED,
            "registry rejected upload: {}",
            response.status()
        );
        let location = response
            .headers()
            .get(header::LOCATION)
            .context("missing upload Location")?;
        let mut target = start.join(location.to_str()?)?;
        ensure!(
            target.origin() == self.base.origin(),
            "cross-origin upload Location denied"
        );
        target
            .query_pairs_mut()
            .append_pair("digest", &layer.digest);
        RegistryForwardEpoch::check(guard)?;
        let response = self
            .request(Method::PUT, &target)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, layer.size)
            .body(body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status() == StatusCode::CREATED,
            "registry upload failed: {}",
            response.status()
        );
        Ok(())
    }

    async fn send_bytes(
        &self,
        repo: &str,
        media_type: &str,
        bytes: Vec<u8>,
        guard: Option<&Arc<RegistryForwardEpoch>>,
    ) -> Result<Layer> {
        let layer = Layer {
            media_type: media_type.into(),
            digest: digest(&bytes),
            size: bytes.len() as u64,
        };
        self.send_layer(
            repo,
            &layer,
            RegistryForwardEpoch::bytes(
                guard,
                bytes,
                #[cfg(all(test, any(feature = "inference", unix)))]
                BodyPhase::Auxiliary,
            ),
            guard,
        )
        .await?;
        Ok(layer)
    }

    async fn send_manifest(
        &self,
        target: &Url,
        image: &Image,
        guard: Option<&Arc<RegistryForwardEpoch>>,
    ) -> Result<()> {
        let manifest = serde_json::to_vec(image)?;
        let request = self
            .request(Method::PUT, target)
            .header(header::CONTENT_TYPE, MANIFEST);
        let request = if guard.is_some() {
            request.header(header::CONTENT_LENGTH, manifest.len())
        } else {
            request
        };
        RegistryForwardEpoch::check(guard)?;
        let response = request
            .body(RegistryForwardEpoch::bytes(
                guard,
                manifest,
                #[cfg(all(test, any(feature = "inference", unix)))]
                BodyPhase::Manifest,
            ))
            .send()
            .await
            .map_err(|error| {
                if guard.is_some() {
                    error.without_url()
                } else {
                    error
                }
            })?;
        ensure!(
            response.status().is_success(),
            "registry manifest rejected: {}",
            response.status()
        );
        Ok(())
    }
}

impl Store {
    /// Push only to a registry explicitly configured by the server operator.
    pub async fn push(&self, name: &str, progress: Sender<Value>) -> Result<()> {
        let registry = self
            .registry
            .as_ref()
            .context("push disabled by BURNCLOUD_REGISTRY=off")?;
        let (repo, tag) = registry.push_repository(name)?;
        let mut model = self.get_ordinary(name).await?;
        self.require_ordinary_blob_association(&model.digest)
            .await?;
        let forwarding = RegistryForwardEpoch::prepare(self, &model)?;
        let guard = forwarding.as_ref();
        let layer = Layer {
            media_type: MODEL.into(),
            digest: model.digest.clone(),
            size: model.size,
        };
        let mut file = File::open(self.path(&layer.digest)?).await?;
        crate::starter_notice::recover_for_push(
            &mut file,
            &mut model.license,
            &model.digest,
            model.size,
        )
        .await?;
        self.require_ordinary_blob_association(&model.digest)
            .await?;
        RegistryForwardEpoch::check(guard)?;
        progress
            .send(json!({"status":"pushing model","digest":layer.digest,"total":layer.size}))
            .await?;
        registry
            .send_layer(
                &repo,
                &layer,
                RegistryForwardEpoch::streamed(
                    guard,
                    ReaderStream::new(file),
                    #[cfg(all(test, any(feature = "inference", unix)))]
                    BodyPhase::Weight,
                ),
                guard,
            )
            .await?;
        let model_digest = layer.digest.clone();
        let mut layers = vec![layer];
        for (ty, bytes) in [
            ("system", model.system.into_bytes()),
            ("template", model.template.into_bytes()),
            ("license", model.license.into_bytes()),
            ("params", serde_json::to_vec(&model.parameters)?),
            (
                "messages",
                if model.messages.is_empty() {
                    vec![]
                } else {
                    serde_json::to_vec(&model.messages)?
                },
            ),
        ] {
            if !bytes.is_empty() {
                layers.push(
                    registry
                        .send_bytes(
                            &repo,
                            &format!("application/vnd.ollama.image.{ty}"),
                            bytes,
                            guard,
                        )
                        .await?,
                );
            }
        }
        let details = model.details;
        let config = json!({
            "model_format":"gguf","model_family":details["family"],"model_families":details["families"],
            "model_type":details["parameter_size"],"file_type":details["quantization_level"],
            "architecture":"amd64","os":"linux",
            "rootfs":{"type":"layers","diff_ids":layers.iter().map(|l| &l.digest).collect::<Vec<_>>()}
        });
        let config = registry
            .send_bytes(&repo, CONFIG, serde_json::to_vec(&config)?, guard)
            .await?;
        let image = Image {
            schema_version: 2,
            media_type: MANIFEST.into(),
            config,
            layers,
        };
        let target = Url::parse(&format!("{repo}/manifests/{tag}"))?;
        self.require_ordinary_blob_association(&model_digest)
            .await?;
        self.require_group_alias_available(name).await?;
        RegistryForwardEpoch::check(guard)?;
        progress.send(json!({"status":"pushing manifest"})).await?;
        registry.send_manifest(&target, &image, guard).await?;
        progress.send(json!({"status":"success"})).await?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn test_gguf() -> Vec<u8> {
    fn add_text(bytes: &mut Vec<u8>, text: &str) {
        bytes.extend((text.len() as u64).to_le_bytes());
        bytes.extend(text.as_bytes());
    }
    let mut data = b"GGUF".to_vec();
    data.extend(3u32.to_le_bytes());
    data.extend(1u64.to_le_bytes());
    data.extend(3u64.to_le_bytes());
    add_text(&mut data, "general.architecture");
    data.extend(8u32.to_le_bytes());
    add_text(&mut data, "llama");
    add_text(&mut data, "general.file_type");
    data.extend(4u32.to_le_bytes());
    data.extend(0u32.to_le_bytes());
    add_text(&mut data, "llama.context_length");
    data.extend(4u32.to_le_bytes());
    data.extend(2048u32.to_le_bytes());
    add_text(&mut data, "test.weight");
    data.extend(1u32.to_le_bytes());
    data.extend(8u64.to_le_bytes());
    data.extend(0u32.to_le_bytes());
    data.extend(0u64.to_le_bytes());
    data.resize(data.len().next_multiple_of(32) + 32, 0);
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tokio::sync::mpsc;

    #[cfg(all(unix, feature = "inference"))]
    #[tokio::test]
    async fn live_group_root_replacement_refuses_old_manifest_without_restricting_other_aliases()
    -> Result<()> {
        let temp = tempdir()?;
        let root = temp.path().canonicalize()?;
        let choices = root.join("engine-startup");
        let a = root.join("a");
        let old = root.join("previous-a");
        let b = root.join("b");
        let mut first = Store::new_authorized_receiver(a.clone())?;
        let mut other = Store::new_authorized_receiver(b)?;
        first.set_group_fixture(&choices)?;
        other.set_group_fixture(&choices)?;
        let payload = test_gguf();
        let key = digest(&payload);
        first
            .import(FIXED_ALIAS, None, Body::from(payload.clone()))
            .await?;
        other
            .import(FIXED_ALIAS, None, Body::from(payload.clone()))
            .await?;
        assert_eq!(first.get(FIXED_ALIAS).await?.digest, key);
        let fixed = first.manifest(FIXED_ALIAS);
        let manifest = fs::read(&fixed).await?;
        fs::rename(&a, &old).await?;
        fs::create_dir_all(a.join("manifests")).await?;
        fs::create_dir_all(a.join("blobs")).await?;
        fs::write(&fixed, &manifest).await?;
        assert!(
            first
                .get(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        first.import("ordinary", None, Body::from(payload)).await?;
        assert_eq!(first.get("ordinary").await?.digest, key);
        assert_eq!(other.get(FIXED_ALIAS).await?.digest, key);
        other.copy(FIXED_ALIAS, "other-copy").await?;
        assert_eq!(
            fs::read(old.join("manifests").join(fixed.file_name().unwrap())).await?,
            manifest
        );
        assert_eq!(fs::read(&fixed).await?, manifest);
        Ok(())
    }

    #[cfg(not(feature = "inference"))]
    #[tokio::test]
    async fn unsupported_build_refuses_group_association_and_preserves_ordinary_data() -> Result<()>
    {
        let temp = tempdir()?;
        let root = temp.path().join("models");
        let mut store = Store::new(root.clone())?;
        let payload = test_gguf();
        let ordinary = digest(&payload);
        let pin = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b").unwrap().sha256
        );
        store
            .import(FIXED_ALIAS, None, Body::from(payload.clone()))
            .await?;
        store.copy(FIXED_ALIAS, "ordinary").await?;
        fs::write(store.path(&pin)?, &payload).await?;
        store
            .commit(Model {
                name: "prior-pin:latest".into(),
                digest: pin.clone(),
                ..Model::default()
            })
            .await?;
        let old = fs::read(store.manifest(FIXED_ALIAS)).await?;
        let staged = store
            .prepare_new_manifest_with_source(
                Model {
                    name: "staged-pin:latest".into(),
                    digest: pin.clone(),
                    ..Model::default()
                },
                true,
            )
            .await?;
        fs::create_dir(root.join(".deployment-group-refusal")).await?;
        let denied = |e: anyhow::Error| assert!(e.is::<GroupAliasProtected>(), "{e}");
        denied(staged.publish().unwrap_err());
        assert!(!store.manifest("staged-pin:latest").exists());
        denied(store.get(FIXED_ALIAS).await.unwrap_err());
        denied(store.remove(FIXED_ALIAS).await.unwrap_err());
        denied(
            store
                .require_ordinary_blob_association(&pin)
                .await
                .unwrap_err(),
        );
        denied(store.copy("prior-pin", "new-pin").await.unwrap_err());
        denied(
            store
                .put_from_blob(
                    Model {
                        name: "raw-pin:latest".into(),
                        digest: pin.clone(),
                        ..Model::default()
                    },
                    false,
                )
                .await
                .unwrap_err(),
        );
        denied(store.upload(&pin, Body::from("invalid")).await.unwrap_err());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        store.registry = Some(Registry::new(Some(&url), None)?);
        let (progress, mut reports) = mpsc::channel(8);
        denied(
            store
                .pull_url("direct-pin", &url, &pin, progress.clone())
                .await
                .unwrap_err(),
        );
        denied(store.push("prior-pin", progress).await.unwrap_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        assert!(reports.try_recv().is_err());
        #[cfg(unix)]
        denied(store.network.share(&store, "prior-pin").await.unwrap_err());
        assert_eq!(store.list().await?.len(), 2);
        assert_eq!(store.get("prior-pin").await?.digest, pin);
        assert_eq!(store.get("ordinary").await?.digest, ordinary);
        store.copy("ordinary", "ordinary-copy").await?;
        store.remove("ordinary-copy").await?;
        store.remove("ordinary").await?;
        store.remove("prior-pin").await?;
        assert_eq!(fs::read(store.path(&pin)?).await?, payload);
        assert!(store.path(&ordinary)?.exists());
        assert_eq!(fs::read(store.manifest(FIXED_ALIAS)).await?, old);
        assert!(!store.manifest("new-pin:latest").exists());
        assert!(!store.manifest("raw-pin:latest").exists());
        assert!(residue_refuses_group(&root.join("missing-root")));
        fs::rename(
            root.join(".deployment-group-refusal"),
            root.join("preserved-refusal"),
        )
        .await?;
        fs::write(root.join(".deployment-group-manifests"), b"residual seal").await?;
        denied(store.get(FIXED_ALIAS).await.unwrap_err());
        denied(
            store
                .require_ordinary_blob_association(&pin)
                .await
                .unwrap_err(),
        );
        assert!(store.path(&pin)?.exists());
        assert_eq!(fs::read(store.manifest(FIXED_ALIAS)).await?, old);
        Ok(())
    }

    #[cfg(feature = "inference")]
    #[tokio::test]
    async fn deployment_group_witness_refuses_new_home_without_old_alias_fallback() -> Result<()> {
        use crate::external_engine::install::group_fixture;
        let temp = tempdir()?;
        let root = temp.path().canonicalize()?;
        let owner = root.join("owner");
        let models = root.join("models");
        fs::create_dir(&owner).await?;
        let choices = owner.join("engine-startup");
        let mut before = Store::new_authorized_receiver(models.clone())?;
        before.set_group_fixture(&choices)?;
        let payload = test_gguf();
        let ordinary = digest(&payload);
        before
            .import(FIXED_ALIAS, None, Body::from(payload))
            .await?;
        before.copy(FIXED_ALIAS, "independent").await?;
        let old_manifest = fs::read(before.manifest(FIXED_ALIAS)).await?;
        group_fixture(&choices, &models, true)?;
        assert!(
            before
                .get(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        drop(before);
        fs::rename(&owner, root.join("previous-owner")).await?;
        fs::create_dir(&owner).await?;
        let mut restarted = Store::new_authorized_receiver(models.clone())?;
        restarted.set_group_fixture(&choices)?;
        let pin = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b").unwrap().sha256
        );
        assert!(
            restarted
                .get(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(
            restarted
                .require_ordinary_blob_association(&pin)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(
            restarted
                .copy(FIXED_ALIAS, "refused-copy")
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(
            restarted
                .remove(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert_eq!(restarted.list().await?.len(), 1);
        assert_eq!(restarted.get("independent").await?.digest, ordinary);
        restarted.copy("independent", "copy").await?;
        restarted.remove("copy").await?;
        assert_eq!(
            fs::read(restarted.manifest(FIXED_ALIAS)).await?,
            old_manifest
        );
        assert!(restarted.path(&ordinary)?.exists());
        Ok(())
    }

    #[cfg(feature = "inference")]
    #[tokio::test]
    async fn deployment_group_rechecks_raw_blob_association_before_publish() -> Result<()> {
        use crate::external_engine::install::group_fixture;
        let temp = tempdir()?;
        let root = temp.path().canonicalize()?;
        let models = root.join("models");
        let choices = root.join("engine-startup");
        let mut store = Store::new_authorized_receiver(models.clone())?;
        store.set_group_fixture(&choices)?;
        let pin = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b").unwrap().sha256
        );
        fs::write(store.path(&pin)?, test_gguf()).await?;
        let prepared = store
            .prepare_new_manifest_with_source(
                Model {
                    name: "raw-association:latest".into(),
                    digest: pin.clone(),
                    ..Model::default()
                },
                true,
            )
            .await?;
        group_fixture(&choices, &models, true)?;
        assert!(prepared.publish().unwrap_err().is::<GroupAliasProtected>());
        assert!(!store.manifest("raw-association:latest").exists());
        assert!(store.path(&pin)?.exists());
        Ok(())
    }

    #[cfg(feature = "inference")]
    #[tokio::test]
    async fn deployment_group_unknown_owner_blocks_only_fixed_alias_and_pin() -> Result<()> {
        let temp = tempdir()?;
        let mut store = Store::new(temp.path().join("models"))?;
        let payload = test_gguf();
        let ordinary_digest = digest(&payload);
        store.network.set_group_fixture(None)?;
        store
            .import(FIXED_ALIAS, None, Body::from(payload.clone()))
            .await?;
        store.copy(FIXED_ALIAS, "ordinary").await?;
        store
            .network
            .set_group_fixture(Some(GroupJournal::missing_owner_fixture(&store.root)))?;
        let pinned_digest = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b").unwrap().sha256
        );
        assert!(
            store
                .get_ordinary(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(
            store
                .require_ordinary_blob_association(&pinned_digest)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        store
            .require_ordinary_blob_association(&ordinary_digest)
            .await?;
        assert_eq!(store.get("ordinary").await?.digest, ordinary_digest);
        store.copy("ordinary", "copy").await?;
        store.remove("copy").await?;
        assert!(store.manifest(FIXED_ALIAS).exists());
        assert!(store.path(&ordinary_digest)?.exists());
        Ok(())
    }

    #[cfg(feature = "inference")]
    #[tokio::test]
    async fn deployment_group_guards_are_root_scoped() -> Result<()> {
        use crate::external_engine::install::{damage_marker_fixture, group_fixture};
        let temp = tempdir()?;
        let choices = temp.path().join("engine-startup");
        let a_root = temp.path().join("models-a");
        let b_root = temp.path().join("models-b");
        let mut a = Store::new(a_root.clone())?;
        let mut b = Store::new(b_root.clone())?;
        a.set_group_fixture(&choices)?;
        b.set_group_fixture(&choices)?;
        let payload = test_gguf();
        a.import("ordinary-a", None, Body::from(payload.clone()))
            .await?;
        a.copy("ordinary-a", FIXED_ALIAS).await?;
        b.import(FIXED_ALIAS, None, Body::from(payload.clone()))
            .await?;
        let pin = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b").unwrap().sha256
        );

        group_fixture(&choices, &a_root, false)?;
        assert_eq!(a.get(FIXED_ALIAS).await?.digest, digest(&payload));
        assert_eq!(b.get(FIXED_ALIAS).await?.digest, digest(&payload));
        assert!(
            a.require_ordinary_blob_association(&pin)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        b.require_ordinary_blob_association(&pin).await?;
        a.copy(FIXED_ALIAS, "pending-ordinary-copy").await?;
        a.remove("pending-ordinary-copy").await?;

        fs::write(a.path(&pin)?, b"synthetic cache fixture").await?;
        fs::write(b.path(&pin)?, b"unreferenced cache fixture").await?;
        a.prune(&pin).await?;
        b.prune(&pin).await?;
        assert!(a.path(&pin)?.exists());
        assert!(!b.path(&pin)?.exists());

        let generation = group_fixture(&choices, &a_root, true)?;
        let protected =
            |error: anyhow::Error| assert!(error.is::<GroupAliasProtected>(), "{error}");
        protected(a.get(FIXED_ALIAS).await.unwrap_err());
        protected(a.check_destination(FIXED_ALIAS, true).await.unwrap_err());
        protected(a.check_destination(FIXED_ALIAS, false).await.unwrap_err());
        protected(
            a.import(FIXED_ALIAS, None, Body::from("invalid"))
                .await
                .unwrap_err(),
        );
        protected(a.copy("ordinary-a", FIXED_ALIAS).await.unwrap_err());
        protected(a.copy(FIXED_ALIAS, "copy").await.unwrap_err());
        protected(a.remove(FIXED_ALIAS).await.unwrap_err());
        let ordinary = a.get("ordinary-a").await?;
        let mut replacement = ordinary.clone();
        replacement.name = FIXED_ALIAS.into();
        protected(a.put(replacement).await.unwrap_err());
        assert_eq!(
            a.list()
                .await?
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            ["ordinary-a:latest"]
        );
        assert!(a.manifest(FIXED_ALIAS).exists());

        assert_eq!(b.list().await?.len(), 1);
        assert_eq!(b.get(FIXED_ALIAS).await?.digest, digest(&payload));
        b.copy(FIXED_ALIAS, "independent").await?;

        damage_marker_fixture(&choices, generation)?;
        protected(a.get(FIXED_ALIAS).await.unwrap_err());
        protected(b.get(FIXED_ALIAS).await.unwrap_err());
        protected(b.copy(FIXED_ALIAS, "new-copy").await.unwrap_err());
        protected(b.remove(FIXED_ALIAS).await.unwrap_err());
        assert_eq!(b.get("independent").await?.digest, digest(&payload));
        b.remove("independent").await?;
        assert!(b.path(&digest(&payload))?.exists() && b.manifest(FIXED_ALIAS).exists());
        assert!(a.path(&pin)?.exists());
        assert_eq!(a.get("ordinary-a").await?.digest, ordinary.digest);
        a.remove("ordinary-a").await?;
        assert!(
            a.path(&ordinary.digest)?.exists(),
            "hidden pre-existing manifest remains a reference"
        );
        assert!(a.manifest(FIXED_ALIAS).exists());
        Ok(())
    }

    #[cfg(feature = "inference")]
    #[tokio::test]
    async fn deployment_group_missing_alias_refuses_registry_and_unsafe_ordinary_manifest()
    -> Result<()> {
        use crate::external_engine::install::{damage_marker_fixture, group_fixture};
        let temp = tempdir()?;
        let root = temp.path().canonicalize()?;
        let choices = root.join("engine-startup");
        let a_root = root.join("models-a");
        let b_root = root.join("models-b");
        let mut a = Store::new(a_root.clone())?;
        let mut b = Store::new(b_root.clone())?;
        a.set_group_fixture(&choices)?;
        b.set_group_fixture(&choices)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let registry = format!("http://{}", listener.local_addr()?);
        a.registry = Some(Registry::new(Some(&registry), None)?);
        b.registry = a.registry.clone();
        let generation = group_fixture(&choices, &a_root, true)?;
        let (progress, mut reports) = mpsc::channel(4);

        {
            let store = &a;
            let pull = tokio::time::timeout(
                Duration::from_secs(2),
                store.pull(FIXED_ALIAS, progress.clone()),
            )
            .await?;
            assert!(pull.unwrap_err().is::<GroupAliasProtected>());
            let push = tokio::time::timeout(
                Duration::from_secs(2),
                store.push(FIXED_ALIAS, progress.clone()),
            )
            .await?;
            assert!(push.unwrap_err().is::<GroupAliasProtected>());
        }
        assert!(reports.try_recv().is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        assert!(a.list().await?.is_empty());

        let payload = test_gguf();
        b.import("ordinary", None, Body::from(payload)).await?;
        damage_marker_fixture(&choices, generation)?;
        assert!(
            b.get(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(
            b.check_destination(FIXED_ALIAS, true)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(
            b.copy("ordinary", FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        let pull =
            tokio::time::timeout(Duration::from_secs(2), b.pull(FIXED_ALIAS, progress)).await?;
        assert!(pull.unwrap_err().is::<GroupAliasProtected>());
        assert!(reports.try_recv().is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );

        let mut forged = b.get("ordinary").await?;
        forged.name = FIXED_ALIAS.into();
        let unrelated = root.join("foreign-manifest.json");
        fs::write(&unrelated, serde_json::to_vec(&forged)?).await?;
        let target = b.manifest(FIXED_ALIAS);
        std::fs::hard_link(&unrelated, &target)?;
        assert!(
            b.get(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(
            b.remove(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert_eq!(fs::read(&target).await?, fs::read(&unrelated).await?);
        assert_eq!(b.list().await?.len(), 1);
        b.copy("ordinary", "safe-copy").await?;
        b.remove("safe-copy").await?;
        assert!(b.get("ordinary").await.is_ok());
        Ok(())
    }

    #[cfg(feature = "inference")]
    #[tokio::test]
    async fn deployment_group_damaged_identity_never_exposes_prior_fixed_alias() -> Result<()> {
        use crate::external_engine::install::{damage_marker_fixture, group_fixture};
        let temp = tempdir()?;
        let choices = temp.path().join("engine-startup");
        let a_root = temp.path().join("models-a");
        let b_root = temp.path().join("models-b");
        let mut a = Store::new(a_root.clone())?;
        let mut b = Store::new(b_root.clone())?;
        a.set_group_fixture(&choices)?;
        b.set_group_fixture(&choices)?;
        let payload = test_gguf();
        a.import(FIXED_ALIAS, None, Body::from(payload.clone()))
            .await?;
        a.copy(FIXED_ALIAS, "ordinary-a").await?;
        b.import("ordinary-b", None, Body::from(payload.clone()))
            .await?;
        b.copy("ordinary-b", FIXED_ALIAS).await?;
        let old = fs::read(a.manifest(FIXED_ALIAS)).await?;
        let other = fs::read(b.manifest(FIXED_ALIAS)).await?;
        let generation = group_fixture(&choices, &a_root, true)?;
        assert!(
            a.get(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(b.get(FIXED_ALIAS).await.is_ok());
        damage_marker_fixture(&choices, generation)?;
        fs::write(
            choices.join(format!("choice-{generation:020}.record")),
            b"damaged record",
        )
        .await?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        a.registry = Some(Registry::new(
            Some(&format!("http://{}", listener.local_addr()?)),
            None,
        )?);
        let (progress, mut reports) = mpsc::channel(4);
        let get = a.get(FIXED_ALIAS).await;
        let copy = a.copy(FIXED_ALIAS, "prior-copy").await;
        let (push, dial) = tokio::join!(
            tokio::time::timeout(Duration::from_millis(500), a.push(FIXED_ALIAS, progress)),
            tokio::time::timeout(Duration::from_millis(500), listener.accept())
        );
        let old_get = get.is_ok();
        let old_copy = copy.is_ok();
        let attempted_network = dial.is_ok_and(|r| r.is_ok());
        assert!(
            get.is_err_and(|e| e.is::<GroupAliasProtected>())
                && copy.is_err_and(|e| e.is::<GroupAliasProtected>())
                && push.is_ok_and(|r| r.is_err_and(|e| e.is::<GroupAliasProtected>()))
                && !attempted_network
                && reports.try_recv().is_err(),
            "damaged group: get allowed={old_get}, copy allowed={old_copy}, registry dial={attempted_network}"
        );
        assert!(
            a.remove(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(
            b.get(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(a.get("ordinary-a").await.is_ok());
        a.copy("ordinary-a", "ordinary-copy").await?;
        a.remove("ordinary-copy").await?;
        assert!(b.get("ordinary-b").await.is_ok());
        b.copy("ordinary-b", "ordinary-copy").await?;
        b.remove("ordinary-copy").await?;
        assert_eq!(fs::read(a.manifest(FIXED_ALIAS)).await?, old);
        assert_eq!(fs::read(b.manifest(FIXED_ALIAS)).await?, other);
        assert!(a.path(&digest(&payload))?.exists());
        assert!(b.path(&digest(&payload))?.exists());
        Ok(())
    }

    #[cfg(feature = "inference")]
    #[tokio::test]
    async fn deployment_group_recovered_legacy_does_not_reserve_fixed_alias() -> Result<()> {
        use crate::external_engine::install::recovered_legacy_fixture;
        let temp = tempdir()?;
        let root = temp.path().canonicalize()?;
        let choices = root.join("engine-startup");
        let models = root.join("models");
        let mut store = Store::new(models.clone())?;
        store.set_group_fixture(&choices)?;
        recovered_legacy_fixture(&choices)?;
        let payload = test_gguf();
        let key = digest(&payload);
        store.import(FIXED_ALIAS, None, Body::from(payload)).await?;
        assert_eq!(store.get(FIXED_ALIAS).await?.digest, key);
        assert_eq!(store.list().await?.len(), 1);
        store.remove(FIXED_ALIAS).await?;
        assert!(!store.path(&key)?.exists());
        Ok(())
    }

    #[cfg(feature = "inference")]
    #[tokio::test]
    async fn deployment_group_rechecks_a_staged_ordinary_manifest_before_publish() -> Result<()> {
        use crate::external_engine::install::group_fixture;
        let temp = tempdir()?;
        let choices = temp.path().join("engine-startup");
        let root = temp.path().join("models");
        let mut store = Store::new(root.clone())?;
        store.set_group_fixture(&choices)?;
        let payload = test_gguf();
        let key = digest(&payload);
        store.upload(&key, Body::from(payload)).await?;
        let prepared = store
            .prepare_new_manifest(Model {
                name: FIXED_ALIAS.into(),
                digest: key,
                ..Model::default()
            })
            .await?;
        group_fixture(&choices, &root, true)?;
        assert!(prepared.publish().unwrap_err().is::<GroupAliasProtected>());
        assert!(!store.manifest(FIXED_ALIAS).exists());
        assert!(
            store
                .get(FIXED_ALIAS)
                .await
                .unwrap_err()
                .is::<GroupAliasProtected>()
        );
        assert!(store.list().await?.is_empty());
        Ok(())
    }

    #[test]
    fn names_and_digests_cannot_escape_the_store() {
        assert_eq!(
            normalize("registry.ollama.ai/library/LLAMA3.2").unwrap(),
            "llama3.2:latest"
        );
        assert_eq!(
            normalize("my-user/M:v1_Q4_K_M").unwrap(),
            "my-user/m:v1_q4_k_m"
        );
        for bad in [
            "../x",
            "x/..",
            "x/:latest",
            "",
            "x:",
            "x:tag:tag",
            "a/b/c",
            "library/user/name",
            "registry.ollama.ai/registry.ollama.ai/foo",
            "a%2fb",
            "https://other/model",
            "x?b",
            "\\x",
        ] {
            assert!(normalize(bad).is_err(), "{bad}");
        }
        for bad in [
            "sha256:",
            "sha256:../../tmp",
            "bad",
            &format!("sha256:{}", "z".repeat(64)),
        ] {
            assert!(digest_hex(bad).is_err());
        }
    }

    #[test]
    fn registry_auth_is_bound_to_the_exact_origin() -> Result<()> {
        let registry = Registry::new(
            Some("https://registry.example"),
            Some("test-token".to_owned()),
        )?;
        for (url, authorized) in [
            ("https://registry.example/v2", true),
            ("https://registry.example:2443/redirect", false),
            ("https://cdn.example/upload", false),
            ("http://registry.example/downgrade", false),
        ] {
            let request = registry.request(Method::GET, &Url::parse(url)?).build()?;
            assert_eq!(
                request.headers().contains_key(header::AUTHORIZATION),
                authorized
            );
        }
        assert!(!Registry::new(None, None)?.allow_push);
        Ok(())
    }

    #[tokio::test]
    async fn failed_replace_keeps_original_and_success_prunes_stale_weights() -> Result<()> {
        let dir = tempdir()?;
        let store = Store::new(dir.path().into())?;
        let mut bytes = test_gguf();
        let original = digest(&bytes);
        store.upload(&original, Body::from(bytes.clone())).await?;
        let entry = |key: String| Model {
            name: "demo".into(),
            digest: key,
            ..Model::default()
        };
        store.put(entry(original.clone())).await?;
        let invalid = digest(b"invalid");
        store.upload(&invalid, Body::from("invalid")).await?;
        assert!(store.put(entry(invalid)).await.is_err());
        assert_eq!(store.get("demo").await?.digest, original);
        *bytes.last_mut().unwrap() = 1;
        let replacement = digest(&bytes);
        store.upload(&replacement, Body::from(bytes)).await?;
        store.put(entry(replacement.clone())).await?;
        assert_eq!(store.get("demo").await?.digest, replacement);
        assert!(!store.path(&original)?.exists());
        Ok(())
    }

    #[tokio::test]
    async fn upload_aliases_and_last_reference_cleanup() -> Result<()> {
        let temp = tempdir()?;
        let store = Store::new(temp.path().into())?;
        let bytes = test_gguf();
        let key = digest(&bytes);
        let path = store.path(&key)?;
        assert!(store.upload(&key, Body::from("wrong bytes")).await.is_err());
        assert!(!path.exists());
        store.upload(&key, Body::from(bytes.clone())).await?;
        store
            .put(Model {
                name: "Demo".into(),
                digest: key.clone(),
                ..Model::default()
            })
            .await?;
        store.copy("DEMO", "user/copy:v1").await?;
        let copy = store.get("user/copy:v1").await?;
        assert_eq!(copy.size, bytes.len() as u64);
        assert_eq!(copy.details["family"], "llama");
        assert_eq!(copy.details["quantization_level"], "F32");
        assert_eq!(copy.model_info["general.parameter_count"], 8);
        assert_eq!(copy.model_info["llama.context_length"], 2048);
        assert_eq!(store.list().await?.len(), 2);
        store.remove("demo:latest").await?;
        assert!(path.exists());
        store.remove(&copy.name).await?;
        assert!(!path.exists());
        assert!(store.list().await?.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_shards_before_native_loader_discovers_other_files() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("model.gguf");
        for (name, value) in [("split.count", 2u16), ("split.no", 1)] {
            let mut gguf = test_gguf();
            gguf[16..24].copy_from_slice(&4u64.to_le_bytes());
            let mut extra = (name.len() as u64).to_le_bytes().to_vec();
            extra.extend(name.as_bytes());
            extra.extend(2u32.to_le_bytes());
            extra.extend(value.to_le_bytes());
            gguf.splice(24..24, extra);
            gguf.extend([0u8; 32]);
            std::fs::write(&path, gguf)?;
            assert!(
                inspect(&path)
                    .unwrap_err()
                    .to_string()
                    .contains("split GGUF")
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_or_truncated_gguf_is_rejected() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("model.gguf");
        let data = test_gguf();
        for n in [0, 4, 23, 24, 60, data.len() - 1] {
            std::fs::write(&path, &data[..n])?;
            assert!(inspect(&path).is_err());
        }
        let mut corrupt = data;
        corrupt[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&path, &corrupt)?;
        assert!(inspect(&path).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn private_registry_roundtrip_supports_resuming() -> Result<()> {
        use axum::{
            Router,
            body::Bytes,
            extract::{Path, Query},
            http::HeaderMap,
            response::IntoResponse,
            routing::{get, post, put},
        };
        use std::collections::HashMap;
        let blobs = Arc::new(Mutex::new(HashMap::<String, Bytes>::new()));
        let saved = blobs.clone();
        let image = Arc::new(Mutex::new(Bytes::new()));
        let loaded = image.clone();
        let malformed_image = image.clone();
        let payload_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = payload_requests.clone();
        let router = Router::new()
            .route(
                "/v2/library/demo/blobs/uploads/",
                post(|| async {
                    (
                        StatusCode::ACCEPTED,
                        [(header::LOCATION, "/upload?state=x")],
                    )
                }),
            )
            .route(
                "/upload",
                put(
                    move |Query(q): Query<HashMap<String, String>>, body: Bytes| async move {
                        assert_eq!(q["state"], "x");
                        assert_eq!(q["digest"], digest(&body));
                        saved.lock().await.insert(q["digest"].clone(), body);
                        StatusCode::CREATED
                    },
                ),
            )
            .route(
                "/v2/library/demo/manifests/latest",
                put(move |bytes: Bytes| async move {
                    *image.lock().await = bytes;
                    StatusCode::CREATED
                })
                .get(move || async move { loaded.lock().await.clone() }),
            )
            .route(
                "/v2/library/demo/blobs/{digest}",
                get(move |Path(key): Path<String>, headers: HeaderMap| {
                    let files = blobs.clone();
                    counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    async move {
                        let Some(body) = files.lock().await.get(&key).cloned() else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        if body.starts_with(b"GGUF") {
                            assert_eq!(headers.get(header::RANGE).unwrap(), "bytes=13-");
                            let range = format!("bytes 13-{}/{}", body.len() - 1, body.len());
                            return (
                                StatusCode::PARTIAL_CONTENT,
                                [(header::CONTENT_RANGE, range)],
                                body.slice(13..),
                            )
                                .into_response();
                        }
                        body.into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let temp = tempdir()?;
        let mut store = Store::new(temp.path().into())?;
        store.registry = Some(Registry::new(Some(&url), None)?);
        exercise_registry_roundtrip(&store, &malformed_image, &payload_requests).await?;
        server.abort();
        Ok(())
    }

    async fn exercise_registry_roundtrip(
        store: &Store,
        malformed_image: &Mutex<axum::body::Bytes>,
        payload_requests: &std::sync::atomic::AtomicUsize,
    ) -> Result<()> {
        let bytes = test_gguf();
        let key = digest(&bytes);
        store.upload(&key, Body::from(bytes.clone())).await?;
        store
            .put(Model {
                name: "demo".into(),
                digest: key.clone(),
                system: "你好".into(),
                parameters: json!({"temperature":0.3}),
                ..Model::default()
            })
            .await?;
        let (tx, mut rx) = mpsc::channel(32);
        store.push("demo", tx.clone()).await?;
        store.remove("demo").await?;
        fs::write(store.path(&key)?.with_extension("partial"), &bytes[..13]).await?;
        store.pull("demo", tx).await?;
        let model = store.get("demo").await?;
        assert_eq!(model.system, "你好");
        assert_eq!(model.parameters["temperature"], 0.3);
        assert_eq!(fs::read(store.path(&key)?).await?, bytes);
        let mut successes = 0;
        while let Some(msg) = rx.recv().await {
            if msg["status"] == "success" {
                successes += 1;
            }
        }
        assert_eq!(successes, 2);
        let manifest: Value = serde_json::from_slice(&malformed_image.lock().await)?;
        let before = payload_requests.load(std::sync::atomic::Ordering::Relaxed);
        for invalid in [
            format!("md5:{}", "a".repeat(64)),
            "sha256:short".into(),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "g".repeat(64)),
        ] {
            let mut broken = manifest.clone();
            broken["layers"][0]["digest"] = json!(invalid);
            *malformed_image.lock().await = axum::body::Bytes::from(serde_json::to_vec(&broken)?);
            let (tx, _rx) = mpsc::channel(32);
            let error = store.pull("demo", tx).await.unwrap_err();
            assert!(error.to_string().contains("sha256"), "{error:#}");
            assert_eq!(
                payload_requests.load(std::sync::atomic::Ordering::Relaxed),
                before
            );
            assert_eq!(store.get("demo").await?.digest, key);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "inference"))]
mod group_forwarding_regression {
    use super::*;
    use crate::external_engine::install::group_fixture;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn protected_fixed_pin_cannot_be_recopied_or_dial_registry() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let choices = home.join("engine-startup");
        let root = home.join("models");
        let mut store = Store::new(root.clone())?;
        store.set_group_fixture(&choices)?;
        let profile = crate::hardware::profile("qwen3-4b").context("fixed profile")?;
        let pin = format!("sha256:{}", profile.sha256);
        let payload = b"synthetic placeholder for source authority only";
        let existing = Model {
            name: "prior-pin:latest".into(),
            digest: pin.clone(),
            size: payload.len() as u64,
            license: "explicit prior fixture notice".into(),
            ..Model::default()
        };
        let initial = serde_json::to_vec(&existing)?;
        fs::write(store.path(&pin)?, payload).await?;
        fs::write(store.manifest(&existing.name), &initial).await?;
        group_fixture(&choices, &root, true)?;
        assert_eq!(store.get("prior-pin").await?.digest, pin);
        let copied = store.copy("prior-pin", "new-pinned").await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        store.registry = Some(Registry::new(
            Some(&format!("http://{}", listener.local_addr()?)),
            None,
        )?);
        let (tx, mut rx) = mpsc::channel(8);
        let pushed =
            tokio::time::timeout(Duration::from_millis(400), store.push("prior-pin", tx)).await;
        let dial = tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_ok();
        let progress = rx.try_recv().is_ok();
        eprintln!(
            "ordinary fixed pin copy={} registry_dial={} registry_progress={}",
            copied.is_ok(),
            dial,
            progress
        );
        let copy_denied = copied.is_err_and(|error| error.is::<GroupAliasProtected>());
        let push_denied =
            pushed.is_ok_and(|result| result.is_err_and(|error| error.is::<GroupAliasProtected>()));
        assert!(copy_denied && push_denied && !dial && !progress);
        assert!(!store.manifest("new-pinned:latest").exists());
        assert_eq!(fs::read(store.manifest(&existing.name)).await?, initial);
        assert_eq!(fs::read(store.path(&pin)?).await?, payload);
        Ok(())
    }

    fn protected(error: &anyhow::Error) {
        assert!(error.is::<GroupAliasProtected>(), "{error:#}");
    }

    async fn ordinary_pin_fixture(store: &Store, pin: &str, bytes: &[u8]) -> Result<Model> {
        let model = Model {
            name: "prior-pin:latest".into(),
            digest: pin.into(),
            size: bytes.len() as u64,
            ..Model::default()
        };
        fs::write(store.path(pin)?, bytes).await?;
        fs::write(store.manifest(&model.name), serde_json::to_vec(&model)?).await?;
        Ok(model)
    }

    #[tokio::test]
    async fn fixed_pin_ordinary_source_guards_preserve_independent_root_and_old_read_delete()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let choices = home.join("engine-startup");
        let a_root = home.join("models-a");
        let mut a = Store::new(a_root.clone())?;
        let mut b = Store::new(home.join("models-b"))?;
        a.set_group_fixture(&choices)?;
        b.set_group_fixture(&choices)?;
        let profile = crate::hardware::profile("qwen3-4b").context("fixed profile")?;
        let pin = format!("sha256:{}", profile.sha256);
        let bytes = b"synthetic pin marker; not actual model bytes";
        let original = ordinary_pin_fixture(&a, &pin, bytes).await?;
        ordinary_pin_fixture(&b, &pin, bytes).await?;
        let mut fresh = original.clone();
        fresh.name = "fresh-pin:latest".into();
        group_fixture(&choices, &a_root, false)?;
        protected(&a.put_checked(fresh.clone(), false).await.unwrap_err());
        protected(&a.copy("prior-pin", "copy-pin").await.unwrap_err());
        protected(
            &a.upload(&pin, Body::from("unauthorized"))
                .await
                .unwrap_err(),
        );
        protected(
            &a.import("new-pin", Some(&pin), Body::from("unauthorized"))
                .await
                .unwrap_err(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let (tx, mut rx) = mpsc::channel(8);
        protected(
            &a.pull_url(
                "new-pin",
                &format!("http://{}/model.gguf", listener.local_addr()?),
                &pin,
                tx,
            )
            .await
            .unwrap_err(),
        );
        assert!(rx.try_recv().is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        group_fixture(&choices, &a_root, true)?;
        protected(&a.put_checked(fresh, true).await.unwrap_err());
        assert_eq!(a.get("prior-pin").await?.digest, pin);
        assert!(
            !a.manifest("fresh-pin:latest").exists() && !a.manifest("copy-pin:latest").exists()
        );
        b.copy("prior-pin", "independent-pin").await?;
        assert_eq!(b.get("independent-pin").await?.digest, pin);
        b.remove("independent-pin").await?;
        a.import("ordinary", None, Body::from(test_gguf())).await?;
        a.copy("ordinary", "copy-ordinary").await?;
        a.remove("copy-ordinary").await?;
        a.remove("prior-pin").await?;
        assert!(a.get("prior-pin").await.is_err());
        assert_eq!(fs::read(a.path(&pin)?).await?, bytes);
        assert_eq!(fs::read(b.path(&pin)?).await?, bytes);
        Ok(())
    }

    #[tokio::test]
    async fn registry_metadata_discovery_refuses_group_pin_before_any_blob_request() -> Result<()> {
        use axum::{Router, extract::State, response::IntoResponse, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let root = home.join("models");
        let choices = home.join("engine-startup");
        let mut store = Store::new(root.clone())?;
        store.set_group_fixture(&choices)?;
        let profile = crate::hardware::profile("qwen3-4b").context("fixed profile")?;
        let pin = format!("sha256:{}", profile.sha256);
        group_fixture(&choices, &root, true)?;
        let metadata = serde_json::to_vec(
            &json!({"schemaVersion":2,"mediaType":MANIFEST,"config":{"mediaType":CONFIG,"digest":format!("sha256:{}","c".repeat(64)),"size":32},"layers":[{"mediaType":MODEL,"digest":&pin,"size":profile.bytes}]}),
        )?;
        let hits = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route(
                "/v2/library/fresh/manifests/latest",
                get(move || {
                    let metadata = metadata.clone();
                    async move { metadata }
                }),
            )
            .fallback(|State(hits): State<Arc<AtomicUsize>>| async move {
                hits.fetch_add(1, Ordering::Relaxed);
                StatusCode::NOT_FOUND.into_response()
            })
            .with_state(hits.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        store.registry = Some(Registry::new(
            Some(&format!("http://{}", listener.local_addr()?)),
            None,
        )?);
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let (tx, mut rx) = mpsc::channel(8);
        let result = tokio::time::timeout(Duration::from_secs(2), store.pull("fresh", tx)).await;
        server.abort();
        protected(&result?.unwrap_err());
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        assert_eq!(rx.try_recv()?["status"], "pulling manifest");
        assert!(rx.try_recv().is_err());
        assert!(!store.path(&pin)?.exists() && !store.manifest("fresh:latest").exists());
        Ok(())
    }
}
