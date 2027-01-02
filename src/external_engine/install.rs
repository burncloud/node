//! Install only immutable official packages. No compilation, remote commands,
//! shell extraction, implicit update, unverified executable or silent fallback.
pub(crate) mod artifact;
mod peer;
use super::{Asset, BundleRecord, CATALOG, Catalog, Entry, VerifiedBundle, leaf};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand, ValueEnum};
use futures_util::StreamExt;
#[cfg(any(windows, test))]
pub(crate) use peer::startup_commit::{
    AliasState, GroupJournal, OrdinaryForwardEpoch, RootStartupChoice,
};
#[cfg(test)]
pub(crate) use peer::startup_commit::{
    damage_marker_fixture, group_fixture, recovered_legacy_fixture,
};
use reqwest::{Client, Url};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::io::AsyncWriteExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Backend {
    Cpu,
    #[value(name = "cuda13")]
    Cuda13,
    Vulkan,
}
impl Backend {
    pub(super) fn is_cuda(self) -> bool {
        self == Self::Cuda13
    }
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Cuda13 => "cuda13",
            Self::Vulkan => "vulkan",
        }
    }
    pub(super) fn device(self) -> Option<&'static str> {
        match self {
            Self::Cpu => None,
            Self::Cuda13 => Some("CUDA0"),
            Self::Vulkan => Some("Vulkan0"),
        }
    }
}
pub(super) fn configured_backend() -> Result<Backend> {
    match crate::config::var_os("BURNCLOUD_LLAMA_BACKEND")
        .as_deref()
        .and_then(|v| v.to_str())
    {
        None if crate::config::var_os("BURNCLOUD_LLAMA_BACKEND").is_none() => Ok(Backend::Cpu),
        Some("cpu") => Ok(Backend::Cpu),
        Some("cuda13") => Ok(Backend::Cuda13),
        Some("vulkan") => Ok(Backend::Vulkan),
        _ => anyhow::bail!("unsupported BURNCLOUD_LLAMA_BACKEND; choose cpu, cuda13 or vulkan"),
    }
}

pub(super) fn default_directory(home: &Path, backend: Backend) -> PathBuf {
    home.join(".burncloud")
        .join("engines")
        .join("b13799")
        .join(format!(
            "{}-{}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            backend.label()
        ))
}

pub(super) struct Selection {
    pub(super) record: BundleRecord,
    tag: String,
    assets: Vec<Asset>,
}
impl Selection {
    pub(super) fn current(backend: Backend) -> Result<Self> {
        Self::for_platform(std::env::consts::OS, std::env::consts::ARCH, backend)
    }
    fn for_platform(os: &str, arch: &str, backend: Backend) -> Result<Self> {
        let catalog: Catalog = serde_json::from_str(CATALOG)?;
        let (record, names): (_, &[&str]) = match (os, arch, backend) {
            ("linux", "x86_64", Backend::Cpu) => (
                catalog.linux_x64_cpu_verified_bundle,
                &["llama-b13799-bin-ubuntu-x64.tar.gz"],
            ),
            ("linux", "x86_64", Backend::Cuda13) => (
                catalog.linux_x64_cuda13_verified_bundle,
                &[
                    "llama-b13799-bin-ubuntu-cuda-13.5-x64.tar.gz",
                    "cudart-llama-b13799-bin-ubuntu-cuda-13.5-x64.tar.gz",
                ],
            ),
            ("windows", "x86_64", Backend::Cpu) => (
                catalog.windows_x64_cpu_verified_bundle,
                &["llama-b13799-bin-win-cpu-x64.zip"],
            ),
            ("windows", "x86_64", Backend::Cuda13) => (
                catalog.windows_x64_cuda13_verified_bundle,
                &[
                    "llama-b13799-bin-win-cuda-13.5-x64.zip",
                    "cudart-llama-bin-win-cuda-13.5-x64.zip",
                ],
            ),
            ("windows", "x86_64", Backend::Vulkan) => (
                catalog.windows_x64_vulkan_verified_bundle,
                &["llama-b13799-bin-win-vulkan-x64.zip"],
            ),
            _ => anyhow::bail!("no pinned official bundle for this OS, architecture and backend"),
        };
        let assets = names
            .iter()
            .map(|name| {
                catalog
                    .assets
                    .iter()
                    .find(|a| a.name == *name)
                    .cloned()
                    .context("missing official archive pin")
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            catalog.tag == "b13799"
                && assets
                    .iter()
                    .all(|a| leaf(&a.name) && a.bytes > 0 && a.sha256.len() == 64),
            "invalid catalog pin"
        );
        Ok(Self {
            record,
            tag: catalog.tag,
            assets,
        })
    }
}

/// An explicitly configured owner path implies the existing default CPU backend,
/// unless the owner selected another one. Never print that path or alter it.
#[derive(Clone, Copy)]
enum PlanOwner {
    Auto,
    Disabled,
    Explicit(Backend),
}

fn plan_owner() -> Result<PlanOwner> {
    let directory = crate::config::var_os("BURNCLOUD_LLAMA_ENGINE_DIR");
    if let Some(root) = &directory {
        ensure!(!root.is_empty(), "empty BURNCLOUD_LLAMA_ENGINE_DIR");
        if root == "off" {
            return Ok(PlanOwner::Disabled);
        }
        let path = Path::new(root);
        ensure!(
            path.is_absolute() && path.file_name().is_some(),
            "configured engine destination must be an absolute non-root directory"
        );
    }
    if directory.is_some() || crate::config::var_os("BURNCLOUD_LLAMA_BACKEND").is_some() {
        return Ok(PlanOwner::Explicit(configured_backend()?));
    }
    Ok(PlanOwner::Auto)
}

fn startup_selection_root(home: &Path) -> PathBuf {
    home.join(".burncloud").join("engine-startup")
}

/// Persisted preferences only govern ordinary local startup. Explicit owner
/// engine settings and Worker configurations always retain precedence.
pub(crate) fn startup_preference_allowed() -> bool {
    crate::config::var_os("BURNCLOUD_LLAMA_ENGINE_DIR").is_none()
        && crate::config::var_os("BURNCLOUD_LLAMA_BACKEND").is_none()
        && [
            "PORT",
            "MODEL",
            "SHA256",
            "KEY_FILE",
            "MAX_TOKENS",
            "MODE",
            "EMBED_DIMENSIONS",
            "EMBED_PROFILE_SHA256",
            "EMBED_RECOVERY",
        ]
        .iter()
        .all(|suffix| crate::config::var_os(&format!("BURNCLOUD_WORKER_{suffix}")).is_none())
}

fn startup_choice(label: &str) -> Result<Option<Backend>> {
    match label {
        "default" => Ok(None),
        "cpu" => Ok(Some(Backend::Cpu)),
        "cuda13" => Ok(Some(Backend::Cuda13)),
        "vulkan" => Ok(Some(Backend::Vulkan)),
        _ => anyhow::bail!("unknown engine startup backend"),
    }
}

pub(super) fn preferred_backend(
    home: &Path,
    store: Option<&crate::store::Store>,
) -> Result<Option<Backend>> {
    preferred_backend_when(home, store, startup_preference_allowed())
}

fn preferred_backend_when(
    home: &Path,
    store: Option<&crate::store::Store>,
    automatic: bool,
) -> Result<Option<Backend>> {
    if !automatic {
        return Ok(None);
    }
    #[cfg(any(windows, test))]
    if let Some(store) = store
        && let Some(choice) = store.root_startup_choice()?
    {
        return match choice.ordinary_label()? {
            Some(label) => startup_choice(&label),
            None => Ok(None),
        };
    }
    #[cfg(not(any(windows, test)))]
    let _ = store;
    match peer::startup_selection(&startup_selection_root(home))? {
        Some((_, label)) => startup_choice(&label),
        None => Ok(None),
    }
}

pub(crate) struct AuthorizedCudaStage {
    pub(crate) archive_dir: PathBuf,
    pub(crate) receipts: Vec<serde_json::Value>,
    bundle: Option<PreparedEngineBundle>,
    selection: peer::PreparedStartupSelection,
}
pub(crate) struct AuthorizedEngineHold {
    verified: VerifiedBundle,
    #[cfg(windows)]
    members: Vec<crate::store::worker_hold::PrivateReadHold>,
}

impl AuthorizedEngineHold {
    fn open(root: &Path, record: BundleRecord, backend: Backend) -> Result<Self> {
        #[cfg(windows)]
        let members = record
            .entries
            .iter()
            .map(|entry| crate::store::worker_hold::PrivateReadHold::open(&root.join(&entry.path)))
            .collect::<Result<Vec<_>>>()?;
        let verified = VerifiedBundle::verify(root, record, backend)?;
        Ok(Self {
            verified,
            #[cfg(windows)]
            members,
        })
    }

    pub(crate) fn verify(&self) -> Result<()> {
        let metadata = fs::symlink_metadata(&self.verified.root)?;
        ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "verified bundle root changed"
        );
        #[cfg(windows)]
        for member in &self.members {
            member.verify()?;
        }
        Ok(())
    }
    #[cfg(any(windows, test))]
    fn verify_cuda13(&self) -> Result<()> {
        ensure!(
            self.verified.backend_label() == "cuda13",
            "group engine backend changed"
        );
        self.verify()?;
        self.verified.recheck_inventory()
    }
    #[cfg(windows)]
    fn rename_bundle(
        self,
        bundle: PreparedEngineBundle,
        record: BundleRecord,
        backend: Backend,
        directory: &crate::store::worker_hold::PublicationDirectory,
    ) -> Result<Self> {
        self.verify()?;
        directory.verify()?;
        ensure!(
            bundle
                .destination
                .parent()
                .context("missing engine destination parent")?
                .canonicalize()?
                == directory.path()
                && bundle
                    .stage
                    .parent()
                    .and_then(Path::parent)
                    .context("missing engine staging ancestor")?
                    .canonicalize()?
                    == directory.path(),
            "engine publication directory differs from protected storage"
        );
        let identities = self
            .members
            .iter()
            .map(crate::store::worker_hold::PrivateReadHold::identity)
            .collect::<Vec<_>>();
        let destination = bundle.destination.clone();
        drop(self);
        directory.verify()?;
        bundle.publish()?;
        directory.verify()?;
        let installed = Self::open(&destination, record, backend)?;
        ensure!(
            installed
                .members
                .iter()
                .map(crate::store::worker_hold::PrivateReadHold::identity)
                .eq(identities),
            "installed bundle identity changed during publication"
        );
        Ok(installed)
    }
}

impl AuthorizedCudaStage {
    pub(crate) fn reverify(&self) -> Result<AuthorizedEngineHold> {
        let backend = Backend::Cuda13;
        let record = Selection::current(backend)?.record;
        if let Some(bundle) = &self.bundle {
            AuthorizedEngineHold::open(&bundle.stage, record, backend)
        } else {
            let home = std::env::home_dir().context("owner home unavailable")?;
            AuthorizedEngineHold::open(&default_directory(&home, backend), record, backend)
        }
    }

    pub(crate) fn preflight(&self) -> Result<()> {
        ensure!(
            startup_preference_allowed(),
            "explicit engine configuration changed"
        );
        if let Some(bundle) = &self.bundle {
            must_not_exist(&bundle.destination)?;
        }
        self.selection.preflight()
    }

    pub(crate) fn publish(
        self,
        hold: AuthorizedEngineHold,
        deadline: Instant,
        storage: &AuthorizedEngineStorage,
    ) -> Result<AuthorizedEngineHold> {
        #[cfg(not(windows))]
        let _ = storage;
        self.preflight()?;
        hold.verify()?;
        #[cfg(windows)]
        storage.version.verify()?;
        ensure!(
            Instant::now() < deadline,
            "activation expired before engine publication"
        );
        let hold = if let Some(bundle) = self.bundle {
            #[cfg(windows)]
            {
                let backend = Backend::Cuda13;
                let record = Selection::current(backend)?.record;
                hold.rename_bundle(bundle, record, backend, &storage.version)?
            }
            #[cfg(not(windows))]
            {
                bundle.publish()?;
                hold
            }
        } else {
            hold
        };
        hold.verify()?;
        #[cfg(windows)]
        {
            storage.version.verify()?;
            ensure!(
                hold.verified
                    .root
                    .parent()
                    .context("missing installed engine parent")?
                    .canonicalize()?
                    == storage.version.path(),
                "installed engine differs from protected storage"
            );
        }
        ensure!(
            Instant::now() < deadline,
            "activation expired before engine selection"
        );
        self.selection.publish()?;
        Ok(hold)
    }
}

pub(crate) struct AuthorizedEngineStorage {
    #[cfg(windows)]
    _root: cigar_windows_ipc::PrivateStorageDirectory,
    #[cfg(windows)]
    version: crate::store::worker_hold::PublicationDirectory,
}

pub(crate) async fn authorized_cuda_preflight(
    model_parent: &Path,
) -> Result<AuthorizedEngineStorage> {
    ensure!(
        cfg!(all(windows, target_arch = "x86_64")) && startup_preference_allowed(),
        "authorized fixed CUDA deployment unavailable"
    );
    #[cfg(windows)]
    let (root, version) = {
        use cigar_windows_ipc::PrivateStorageDirectory;
        let home = std::env::home_dir().context("owner home unavailable")?;
        let engine = home.join(".burncloud").join("engines");
        let root = PrivateStorageDirectory::open(&engine, !engine.try_exists()?)?;
        let parent = root.path().join("b13799");
        let version =
            crate::store::worker_hold::PublicationDirectory::open(&parent, !parent.try_exists()?)?;
        ensure!(
            !model_parent.starts_with(version.path()) && !version.path().starts_with(model_parent),
            "authorized model and engine roots must not overlap"
        );
        (root, version)
    };
    ensure!(
        fixed_cuda_cold_space(model_parent)?["status"] == "cold-combined-capacity-observed",
        "insufficient conservative cold deployment capacity"
    );
    require_fresh_cuda_device(Backend::Cuda13).await?;
    Ok(AuthorizedEngineStorage {
        #[cfg(windows)]
        _root: root,
        #[cfg(windows)]
        version,
    })
}

pub(crate) async fn stage_authorized_cuda(links: Vec<String>) -> Result<AuthorizedCudaStage> {
    ensure!(
        startup_preference_allowed(),
        "explicit engine configuration prevents authorized deployment"
    );
    let backend = Backend::Cuda13;
    let selection = Selection::current(backend)?;
    let home = std::env::home_dir().context("owner home unavailable")?;
    let dest = default_directory(&home, backend);
    let cache = engine_peer_cache_path(backend, None)?;
    let receipt = peer::receive_links(&selection, links, &cache, false).await?;
    let bundle = match fs::symlink_metadata(&dest) {
        Ok(_) => {
            VerifiedBundle::verify(&dest, selection.record, backend)?;
            None
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(prepare_install(
            selection,
            backend,
            &dest,
            &receipt.archives,
        )?),
        Err(e) => return Err(e.into()),
    };
    let selection = peer::prepare_startup_selection(&startup_selection_root(&home), "cuda13")?;
    Ok(AuthorizedCudaStage {
        archive_dir: receipt.archives,
        receipts: receipt.transfers,
        bundle,
        selection,
    })
}

pub(crate) struct PreparedPreferredBackend {
    label: String,
    selection: peer::PreparedStartupSelection,
}

impl PreparedPreferredBackend {
    pub(crate) fn publish(self) -> Result<serde_json::Value> {
        let generation = self.selection.publish()?;
        Ok(
            json!({"saved":true,"backend":self.label,"generation":generation,
            "scope":"next ordinary local start only; no launch, network or GPU proof"}),
        )
    }
}

pub(crate) fn prepare_preferred_backend(label: &str) -> Result<PreparedPreferredBackend> {
    ensure!(
        startup_preference_allowed(),
        "explicit owner or Worker configuration prevents local startup selection"
    );
    let home = std::env::home_dir().context("owner home directory unavailable")?;
    if let Some(backend) = startup_choice(label)? {
        let record = Selection::current(backend)?.record;
        VerifiedBundle::verify(&default_directory(&home, backend), record, backend)?;
    }
    let selection = peer::prepare_startup_selection(&startup_selection_root(&home), label)?;
    Ok(PreparedPreferredBackend {
        label: label.to_owned(),
        selection,
    })
}

pub(crate) fn save_preferred_backend(label: &str) -> Result<serde_json::Value> {
    prepare_preferred_backend(label)?.publish()
}

#[cfg(test)]
pub(crate) fn prepare_fixture_startup_selection(
    root: &Path,
    label: &str,
) -> Result<impl FnOnce() -> Result<u64> + use<>> {
    let staged = peer::prepare_startup_selection(root, label)?;
    Ok(move || staged.publish())
}

#[cfg(test)]
pub(crate) fn prepare_fixture_engine_bundle(
    root: &Path,
) -> Result<impl FnOnce() -> Result<()> + use<>> {
    fs::create_dir(root)?;
    let archive = root.join("fixture.zip");
    let member = b"synthetic engine fixture; never run";
    let mut zip = zip::ZipWriter::new(File::create(&archive)?);
    zip.start_file(
        "fixture-server",
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
    )?;
    zip.write_all(member)?;
    drop(zip.finish()?);
    let bytes = fs::read(&archive)?;
    let selection = Selection {
        record: BundleRecord {
            executable: "fixture-server".into(),
            entries: vec![Entry {
                path: "fixture-server".into(),
                bytes: Some(member.len() as u64),
                sha256: Some(hex::encode(Sha256::digest(member))),
                symlink: None,
            }],
        },
        tag: "synthetic-inventory-only".into(),
        assets: vec![Asset {
            name: "fixture.zip".into(),
            bytes: bytes.len() as u64,
            sha256: hex::encode(Sha256::digest(&bytes)),
            url: "https://invalid.example/never-access".into(),
        }],
    };
    let prepared = prepare_install(selection, Backend::Cpu, &root.join("engine"), root)?;
    Ok(move || prepared.publish())
}

#[cfg(all(test, windows))]
pub(crate) fn prove_protected_bundle_rename(root: &Path) -> Result<()> {
    use cigar_windows_ipc::PrivateStorageDirectory;
    let parent = PrivateStorageDirectory::open(root, true)?;
    let version = crate::store::worker_hold::PublicationDirectory::open(
        &parent.path().join("version"),
        true,
    )?;
    assert!(fs::rename(version.path(), version.path().with_extension("renamed")).is_err());
    let temporary = tempfile::tempdir_in(version.path())?;
    let stage = temporary.path().join("bundle");
    let private = PrivateStorageDirectory::open(&stage, true)?;
    let bytes = b"synthetic non-executable engine payload";
    let name = "fixture-server.exe";
    fs::write(private.path().join(name), bytes)?;
    drop(private);
    let record = BundleRecord {
        executable: name.into(),
        entries: vec![Entry {
            path: name.into(),
            bytes: Some(u64::try_from(bytes.len())?),
            sha256: Some(hex::encode(Sha256::digest(bytes))),
            symlink: None,
        }],
    };
    let bundle = PreparedEngineBundle {
        _temporary: temporary,
        stage,
        destination: version.path().join("installed"),
    };
    let hold = AuthorizedEngineHold::open(&bundle.stage, record.clone(), Backend::Cuda13)?;
    assert!(
        OpenOptions::new()
            .write(true)
            .open(bundle.stage.join(name))
            .is_err()
    );
    let destination = bundle.destination.clone();
    assert!(!destination.exists());
    let installed = hold.rename_bundle(bundle, record, Backend::Cuda13, &version)?;
    installed.verify()?;
    assert_eq!(fs::read(destination.join(name))?, bytes);
    assert!(
        OpenOptions::new()
            .write(true)
            .open(destination.join(name))
            .is_err()
    );
    drop(installed);
    drop(
        OpenOptions::new()
            .write(true)
            .open(destination.join(name))?,
    );
    Ok(())
}

#[cfg(test)]
pub(crate) fn fixture_startup_selection(root: &Path) -> Result<Option<(u64, String)>> {
    peer::startup_selection(root)
}

// The ordinary Windows application starts with model P2P off. An owner
// can persist just a direct receive-only preference for this exact model
// store. It is not a general network configuration, source identity, grant,
// relay choice, or permission to alter owner-supplied settings.
fn model_receive_preference_allowed_with(windows: bool, present: impl Fn(&str) -> bool) -> bool {
    windows
        && [
            "BURNCLOUD_P2P",
            "BURNCLOUD_P2P_PORT",
            "BURNCLOUD_P2P_SOURCES",
            "BURNCLOUD_P2P_RELAY_URLS",
            "BURNCLOUD_P2P_RELAY_AUTH_FILE",
            "BURNCLOUD_P2P_RELAY_ONLY",
            "BURNCLOUD_P2P_AUTO_SEED_DIGESTS",
            "BURNCLOUD_P2P_EXPERIMENTAL_LAYOUT",
        ]
        .iter()
        .all(|key| !present(key))
        && [
            "PORT",
            "MODEL",
            "SHA256",
            "KEY_FILE",
            "MAX_TOKENS",
            "MODE",
            "EMBED_DIMENSIONS",
            "EMBED_PROFILE_SHA256",
            "EMBED_RECOVERY",
        ]
        .iter()
        .all(|suffix| !present(&format!("BURNCLOUD_WORKER_{suffix}")))
}

fn model_receive_preference_allowed(root: &Path) -> bool {
    root.is_absolute()
        && model_receive_preference_allowed_with(cfg!(windows), |key| {
            crate::config::var_os(key).is_some()
        })
}

#[cfg(windows)]
fn model_receive_preference_root(root: &Path) -> PathBuf {
    root.join(".model-receive-startup")
}

#[cfg(windows)]
pub(crate) fn preferred_model_receive(root: &Path) -> bool {
    if !model_receive_preference_allowed(root) {
        return false;
    }
    match peer::receive_startup_selection(&model_receive_preference_root(root)) {
        Ok(Some((_, label))) => label == "receive-direct",
        Ok(None) => false,
        Err(_) => {
            // Invalid committed selection never revives an older choice.
            // Start safely with P2P off so the owner may explicitly reset.
            eprintln!("Model receive startup selection invalid; P2P remains off.");
            false
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn preferred_model_receive(_root: &Path) -> bool {
    false
}

pub(crate) fn model_receive_startup_status(
    root: &Path,
    engine_ready: bool,
    worker: bool,
) -> serde_json::Value {
    let allowed = !worker && model_receive_preference_allowed(root);
    #[cfg(windows)]
    let observed = if allowed {
        peer::receive_startup_selection(&model_receive_preference_root(root))
    } else {
        Ok(None)
    };
    #[cfg(not(windows))]
    let observed: Result<Option<(u64, String)>> = Ok(None);
    let invalid = observed.is_err();
    let selection = observed.ok().flatten();
    json!({
        "supported": cfg!(windows),
        "allowed": allowed,
        "can_enable": allowed && engine_ready && !invalid,
        "invalid": invalid,
        "selection": selection.as_ref().map(|(_, label)| label.as_str()).unwrap_or("default"),
        "generation": selection.as_ref().map(|(generation, _)| *generation),
        "scope": "next ordinary local Windows start only; no connection, grant, relay or sharing"
    })
}

pub(crate) fn save_model_receive_startup(
    root: &Path,
    label: &str,
    engine_ready: bool,
    worker: bool,
) -> Result<serde_json::Value> {
    ensure!(
        !worker && model_receive_preference_allowed(root),
        "explicit owner or Worker configuration prevents model receive startup selection"
    );
    ensure!(
        label == "default" || (label == "receive-direct" && engine_ready),
        "a verified installed engine is required before selecting receive-only model startup"
    );
    #[cfg(windows)]
    {
        let generation =
            peer::save_receive_startup_selection(&model_receive_preference_root(root), label)?;
        Ok(
            json!({"saved":true,"selection":label,"generation":generation,
            "scope":"next ordinary local start only; no connection, grant, relay or sharing"}),
        )
    }
    #[cfg(not(windows))]
    anyhow::bail!("model receive startup preference is supported only on native Windows")
}

#[cfg(test)]
#[test]
fn model_receive_startup_owner_policy() {
    assert!(model_receive_preference_allowed_with(true, |_| false));
    assert!(!model_receive_preference_allowed_with(false, |_| false));
    for key in [
        "BURNCLOUD_P2P",
        "BURNCLOUD_P2P_PORT",
        "BURNCLOUD_P2P_SOURCES",
        "BURNCLOUD_P2P_RELAY_URLS",
        "BURNCLOUD_P2P_RELAY_AUTH_FILE",
        "BURNCLOUD_P2P_RELAY_ONLY",
        "BURNCLOUD_P2P_AUTO_SEED_DIGESTS",
        "BURNCLOUD_P2P_EXPERIMENTAL_LAYOUT",
        "BURNCLOUD_WORKER_PORT",
        "BURNCLOUD_WORKER_KEY_FILE",
    ] {
        assert!(!model_receive_preference_allowed_with(true, |k| k == key));
    }
    assert!(model_receive_preference_allowed_with(true, |k| k == "BURNCLOUD_P2P_DOWNLOAD_BPS"));
}

fn archive_rows(selection: &Selection) -> Vec<serde_json::Value> {
    selection
        .assets
        .iter()
        .map(|a| json!({"name":a.name,"bytes":a.bytes,"sha256":a.sha256,"url":a.url}))
        .collect()
}

fn hardware_plan(
    hardware: &crate::hardware::Hardware,
    owner: PlanOwner,
) -> Result<serde_json::Value> {
    let supported = hardware.architecture == "x86_64" && matches!(hardware.os, "linux" | "windows");
    let gpu_candidate = supported && crate::hardware::single_cuda_candidate(hardware);
    let vulkan_supported = supported && hardware.os == "windows";
    let (backend, reason) = match (supported, owner, gpu_candidate) {
        (_, PlanOwner::Disabled, _) => (None, "owner_disabled"),
        (false, _, _) => (None, "no_pinned_official_bundle_for_platform"),
        (true, PlanOwner::Explicit(Backend::Vulkan), _) if !vulkan_supported => {
            (None, "no_pinned_official_bundle_for_platform")
        }
        (true, PlanOwner::Explicit(backend), _) => (Some(backend), "owner_selected"),
        (true, PlanOwner::Auto, true) => (
            Some(Backend::Cuda13),
            "observed_single_supported_gpu_candidate",
        ),
        (true, PlanOwner::Auto, false) => (Some(Backend::Cpu), "gpu_candidate_not_established"),
    };
    let selection = backend
        .map(|b| Selection::for_platform(hardware.os, hardware.architecture, b))
        .transpose()?;
    let archives = selection.as_ref().map_or_else(Vec::new, archive_rows);
    let archive_bytes = selection
        .as_ref()
        .map_or(0, |s| s.assets.iter().map(|a| a.bytes).sum::<u64>());
    Ok(json!({
        "engine":"official-llama.cpp","tag":"b13799","os":hardware.os,"architecture":hardware.architecture,
        "candidate_backend":backend.map(Backend::label),"reason":reason,
        "pinned_backends":if vulkan_supported { vec!["cpu","cuda13","vulkan"] } else if supported { vec!["cpu","cuda13"] } else { Vec::new() },
        "gpu_observation":hardware.gpu_observation,"gpu_count":hardware.gpus.len(),
        "gpu_visibility_filtered":hardware.gpu_visibility_filtered,"single_cuda_candidate_observed":gpu_candidate,
        "cuda13_conservative_driver_branch":crate::hardware::CUDA13_5_PLANNING_DRIVER_BRANCH,
        "requires_actual_cuda_probe":backend.is_some_and(Backend::is_cuda),
        "requires_actual_vulkan_probe":backend == Some(Backend::Vulkan),
        "archives":archives,"archive_bytes":archive_bytes,
        "scope":"read-only package planning, not installation, driver compatibility, GPU execution or model capacity proof; no automatic download or fallback"
    }))
}

fn registered_root(home: &Path, backend: Backend) -> PathBuf {
    home.join(".burncloud")
        .join("engine-sources")
        .join("b13799")
        .join(format!(
            "{}-{}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            backend.label()
        ))
}

fn registered_for(backend: Backend) -> Result<Option<peer::RegisteredSource>> {
    let Some(home) = std::env::home_dir() else {
        return Ok(None);
    };
    peer::registered_source(
        &Selection::current(backend)?,
        &registered_root(&home, backend),
    )
}

fn browser_registration_allowed(owner: PlanOwner, backend: Backend, explicit_source: bool) -> bool {
    !explicit_source
        && match owner {
            PlanOwner::Disabled => false,
            PlanOwner::Explicit(selected) => selected == backend,
            PlanOwner::Auto => true,
        }
}

/// Browser registration is an explicit owner operation, not discovery, a
/// network probe, installation, or permission to override an owner setting.
pub(crate) fn register_browser_source(backend: &str, tickets: &str) -> Result<serde_json::Value> {
    let backend = match backend {
        "cpu" => Backend::Cpu,
        "cuda13" => Backend::Cuda13,
        "vulkan" => Backend::Vulkan,
        _ => anyhow::bail!("unsupported engine backend"),
    };
    ensure!(
        browser_registration_allowed(
            plan_owner()?,
            backend,
            crate::config::var_os("BURNCLOUD_ENGINE_PEER_SOURCE_FILE").is_some(),
        ),
        "owner engine source settings do not allow registration"
    );
    let home = std::env::home_dir().context("owner home directory unavailable")?;
    let (generation, count) = peer::register_source(
        &Selection::current(backend)?,
        &registered_root(&home, backend),
        tickets.as_bytes(),
    )?;
    Ok(json!({
        "registered":true,"generation":generation,"ticket_count":count,
        "backend":backend.label(),"scope":"approved private source, no network"
    }))
}

/// A GUI install is explicitly bound to the displayed private registry
/// generation. It never discovers or uses an origin, overrides owner policy,
/// or starts an engine. Preparation has no network or filesystem writes.
pub(crate) struct BrowserInstall {
    backend: Backend,
    selection: Selection,
    destination: PathBuf,
    source: PeerSource,
    registered: peer::RegisteredSource,
}

pub(crate) struct BrowserArchives(Option<peer::ReceiveResult>);

// Read-only nearest existing directory, rejecting existing symlink/reparse
// ancestors. Do not create anything merely to display a plan.
fn storage_ancestor(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "storage location must be absolute");
    let mut ancestors: Vec<_> = path.ancestors().collect();
    ancestors.reverse();
    let mut found = None;
    for ancestor in ancestors {
        if !ancestor.is_absolute() {
            continue;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                check_directory(&meta)?;
                found = Some(ancestor.to_path_buf());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    found.context("no existing ordinary storage ancestor")
}

const EXPANSION_ALLOWANCE: u64 = 16 * 1024 * 1024;
fn engine_expansion_bytes(selection: &Selection) -> Result<u64> {
    selection
        .record
        .entries
        .iter()
        .try_fold(EXPANSION_ALLOWANCE, |total, entry| {
            total
                .checked_add(entry.bytes.unwrap_or(0))
                .context("engine expansion size overflow")
        })
}
fn cold_engine_cache_bytes(selection: &Selection) -> Result<u64> {
    selection.assets.iter().try_fold(0u64, |total, archive| {
        total
            .checked_add(peer::archive_capacity(archive.bytes, 2, true)?)
            .context("engine cold cache size overflow")
    })
}

#[derive(Clone, Copy)]
struct StorageEstimate {
    cache_required: u64,
    install_required: u64,
    same_group: bool,
    cache_available: u64,
    install_available: u64,
    warm_cache: bool,
}
impl StorageEstimate {
    // Warm checkpoint files may be sparse. Never count logical lengths as
    // allocated capacity or demand another entire cold cache for a resume.
    fn enough(self) -> Result<bool> {
        let cache = if self.warm_cache {
            0
        } else {
            self.cache_required
        };
        if self.same_group {
            let combined = cache
                .checked_add(self.install_required)
                .context("combined storage overflow")?;
            Ok(self.cache_available >= combined && self.install_available >= combined)
        } else {
            Ok(self.cache_available >= cache && self.install_available >= self.install_required)
        }
    }
    fn public(self) -> Result<serde_json::Value> {
        Ok(
            json!({"status":if !self.enough()? {"insufficient"} else if self.warm_cache {"warm-cache-deferred"} else {"cold-capacity-observed"},
            "cache_required_if_cold":self.cache_required,"install_required":self.install_required,
            "cache_available":self.cache_available,"install_available":self.install_available,
            "same_capacity_group":self.same_group,"space_is_snapshot":true}),
        )
    }
}

fn observe_engine_storage(
    selection: &Selection,
    cache: &Path,
    dest: &Path,
) -> Result<Option<StorageEstimate>> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            check_directory(&meta)?;
            // Still requires independent bundle verification before reuse;
            // this is only an observation that no new extraction is planned.
            return Ok(None);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let cache_parent = storage_ancestor(cache)?;
    let destination_parent =
        storage_ancestor(dest.parent().context("missing engine destination parent")?)?;
    let warm_cache = cache.try_exists()?;
    let cache_available = crate::p2p::once::available_workspace_bytes(&cache_parent)?;
    let install_available = crate::p2p::once::available_workspace_bytes(&destination_parent)?;
    Ok(Some(StorageEstimate {
        cache_required: cold_engine_cache_bytes(selection)?,
        install_required: engine_expansion_bytes(selection)?,
        same_group: peer::same_archive_capacity_group(&cache_parent, &destination_parent)?,
        cache_available,
        install_available,
        warm_cache,
    }))
}

fn device_preflight(backend: Backend, hardware: &crate::hardware::Hardware) -> &'static str {
    if backend.is_cuda() {
        if crate::hardware::single_cuda_candidate(hardware) {
            "cuda-candidate-observed"
        } else {
            "cuda-device-unverified"
        }
    } else if backend == Backend::Vulkan {
        // Vulkan is an explicit alternate backend; no pre-install enumeration
        // result is claimed. Actual verified engine probe remains mandatory.
        "vulkan-probe-required"
    } else {
        "cpu-package"
    }
}
async fn require_fresh_cuda_device(backend: Backend) -> Result<()> {
    if backend.is_cuda() {
        let report = crate::hardware::snapshot_for_engine(None, Some(false)).await;
        if device_preflight(backend, &report.hardware) != "cuda-candidate-observed" {
            return Err(crate::diagnostics::DeploymentCode::DriverUnverified
                .error("compatible CUDA device and conservative driver branch not observed"));
        }
    }
    Ok(())
}

fn observe_combined_cold_space(
    selection: &Selection,
    cache: &Path,
    dest: &Path,
    model_parent: &Path,
    model_bytes: u64,
) -> Result<serde_json::Value> {
    let locations = [
        storage_ancestor(cache)?,
        storage_ancestor(dest.parent().context("missing engine destination parent")?)?,
        storage_ancestor(model_parent)?,
    ];
    let mut groups = [0, 1, 2];
    let mut available = [0_u64; 3];
    for (i, location) in locations.iter().enumerate() {
        available[i] = crate::p2p::once::available_workspace_bytes(location)?;
        for (j, other) in locations.iter().take(i).enumerate() {
            if peer::same_archive_capacity_group(location, other)? {
                groups[i] = groups[j];
                break;
            }
        }
        for (j, other) in locations.iter().take(i).enumerate() {
            ensure!(
                (groups[i] == groups[j]) == peer::same_archive_capacity_group(location, other)?,
                "inconsistent capacity group observation"
            );
        }
    }
    let metadata = 33_u64
        .checked_mul(model_bytes.div_ceil(1024 * 1024))
        .context("model metadata estimate overflow")?;
    let required = [
        cold_engine_cache_bytes(selection)?,
        engine_expansion_bytes(selection)?,
        crate::store::capacity::required_bytes(model_bytes, metadata)?,
    ];
    let mut plan = crate::store::capacity::combined_cold_budget(required, available, groups)?;
    let payload = selection
        .assets
        .iter()
        .try_fold(model_bytes, |total, asset| {
            total
                .checked_add(asset.bytes)
                .context("fixed deployment payload overflow")
        })?;
    plan["schema"] = json!(1);
    plan["profile"] = json!("qwen3-4b");
    plan["backend"] = json!("cuda13");
    plan["payload_bytes"] = json!(payload);
    plan["grouping_basis"] = json!(if cfg!(windows) {
        "local-volume-serial"
    } else {
        "filesystem-device-id"
    });
    Ok(plan)
}

/// Read-only worst-case cold estimate for the exact local CUDA catalog and
/// fixed Qwen profile. It does not authorize acquisition, reserve space or
/// replace the phase-specific preflights. Warm data is never assumed free.
pub(crate) fn fixed_cuda_cold_space(model_parent: &Path) -> Result<serde_json::Value> {
    let selection = Selection::current(Backend::Cuda13)?;
    let dest = serve_destination(None, Backend::Cuda13)?;
    let cache = engine_peer_cache_path(
        Backend::Cuda13,
        crate::config::var_os("BURNCLOUD_ENGINE_PEER_CACHE_DIR").map(PathBuf::from),
    )?;
    let profile =
        crate::hardware::profile("qwen3-4b").context("fixed model profile unavailable")?;
    observe_combined_cold_space(&selection, &cache, &dest, model_parent, profile.bytes)
}

fn preflight_engine_view(
    backend: Backend,
    hardware: &crate::hardware::Hardware,
) -> Result<serde_json::Value> {
    let selection = Selection::current(backend)?;
    let dest = serve_destination(None, backend)?;
    let cache = engine_peer_cache_path(
        backend,
        crate::config::var_os("BURNCLOUD_ENGINE_PEER_CACHE_DIR").map(PathBuf::from),
    )?;
    let storage = observe_engine_storage(&selection, &cache, &dest)?;
    Ok(json!({
        "device":device_preflight(backend,hardware),
        "device_reason":backend.is_cuda().then(||crate::hardware::cuda_candidate_reason(hardware)),
        "storage":match storage {
            Some(estimate)=>estimate.public()?,
            None=>json!({"status":"existing-install-unverified","space_is_snapshot":true}),
        },
        "scope":"read-only conservative local deployment preflight; not a reservation, device compatibility or GPU execution proof"
    }))
}

pub(crate) fn prepare_browser_install(backend: &str, generation: u64) -> Result<BrowserInstall> {
    let backend = match backend {
        "cpu" => Backend::Cpu,
        "cuda13" => Backend::Cuda13,
        "vulkan" => Backend::Vulkan,
        _ => anyhow::bail!("unsupported engine backend"),
    };
    ensure!(
        browser_registration_allowed(
            plan_owner()?,
            backend,
            crate::config::var_os("BURNCLOUD_ENGINE_PEER_SOURCE_FILE").is_some(),
        ),
        "owner engine source settings do not allow graphical installation"
    );
    let selection = Selection::current(backend)?;
    let destination = serve_destination(None, backend)?;
    let Some(registered) = registered_for(backend)? else {
        return Err(crate::diagnostics::DeploymentCode::NoSource
            .error("no registered official engine source"));
    };
    if registered.generation != generation {
        return Err(
            crate::diagnostics::DeploymentCode::SourceChanged.error("registered source changed")
        );
    }
    let source = resolve_peer_source(
        PeerOptions::default(),
        None,
        backend,
        Some(registered.path.clone().into_os_string()),
        crate::config::var_os("BURNCLOUD_ENGINE_PEER_CACHE_DIR"),
        crate::config::var_os("BURNCLOUD_ENGINE_PEER_POLICY"),
        true,
    )?
    .context("registered source required")?;
    Ok(BrowserInstall {
        backend,
        selection,
        destination,
        source,
        registered,
    })
}

impl BrowserInstall {
    pub(crate) async fn preflight(&self) -> Result<()> {
        use crate::diagnostics::DeploymentCode;
        if let Some(estimate) =
            observe_engine_storage(&self.selection, &self.source.cache_dir, &self.destination)?
        {
            if !estimate.enough()? {
                return Err(DeploymentCode::Storage.error("insufficient caller storage for pinned official engine archives and installation"));
            }
            require_fresh_cuda_device(self.backend).await?;
        }
        Ok(())
    }

    /// The caller owns the future, so cancellation drops all transfer work
    /// before the separate, non-cancellable atomic installation stage.
    pub(crate) async fn acquire(
        &self,
        progress: &(dyn Fn(&serde_json::Value) + Send + Sync),
    ) -> Result<BrowserArchives> {
        match fs::symlink_metadata(&self.destination) {
            Ok(_) => return Ok(BrowserArchives(None)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        peer::require_current_registration(&self.selection, &self.registered)?;
        let receipt = peer::receive_links_observed(
            &self.selection,
            self.registered.links.clone(),
            &self.source.cache_dir,
            self.source.relay,
            progress,
        )
        .await?;
        Ok(BrowserArchives(Some(receipt)))
    }

    pub(crate) fn finish(self, acquired: BrowserArchives) -> Result<serde_json::Value> {
        let archive_dir = acquired
            .0
            .as_ref()
            .map(|receipt| receipt.archives.as_path());
        let (_, reused) = ensure_installed(self.backend, &self.destination, archive_dir)?;
        let transfers: Vec<_> = acquired.0.as_ref().map_or_else(Vec::new, |receipt| {
            receipt.transfers.iter().map(public_transfer).collect()
        });
        Ok(json!({
            "verified":true,"backend":self.backend.label(),"tag":"b13799",
            "already_verified":reused,"acquisition":{
                "source":if acquired.0.is_some() {"p2p"} else {"verified-install"},
                "registered_generation":self.registered.generation,"transfers":transfers},
            "scope":"package identity only; no launch, model execution or GPU proof"
        }))
    }
}

/// Only the typed numeric projection of the local verified-piece window.
/// Never copy raw health objects: they may later acquire source identifiers.
/// Inconsistent or missing observations are unknown, rather than zero.
fn public_archive_health(value: &serde_json::Value) -> Option<serde_json::Value> {
    let h = value.get("verified_route_health")?;
    let elapsed = h.get("observed_elapsed_ms")?.as_u64()?;
    let window = h.get("recent_window_ms")?.as_u64()?;
    let bytes = h.get("peer_bytes")?.as_u64()?;
    let recent = h.get("recent_peer_bytes")?.as_u64()?;
    let overall = h.get("overall_bps")?.as_u64()?;
    let rate = h.get("recent_bps")?.as_u64()?;
    let gap = h.get("current_gap_ms")?.as_u64()?;
    let max = h.get("max_gap_ms")?.as_u64()?;
    let time = |name: &str| -> Option<Option<u64>> {
        let v = h.get(name)?;
        if v.is_null() {
            Some(None)
        } else {
            v.as_u64().map(Some)
        }
    };
    let first = time("first_verified_ms")?;
    let last = time("last_verified_ms")?;
    let routes = h.get("recent_sampled_route_bytes")?;
    let direct = routes.get("direct")?.as_u64()?;
    let relay = routes.get("relay")?.as_u64()?;
    let unknown = routes.get("unknown")?.as_u64()?;
    let completed = value.get("completed")?.as_u64()?;
    let total = value.get("total")?.as_u64()?;
    let origin = value.get("origin_bytes")?.as_u64()?;
    let reused = value.get("reused_bytes")?.as_u64()?;
    let bps = |n: u64, ms: u64| -> Option<u64> {
        if ms == 0 {
            return (n == 0).then_some(0);
        }
        ((n as u128) * 1000 / (ms as u128)).try_into().ok()
    };
    if origin != 0
        || completed > total
        || bytes.checked_add(reused)? != completed
        || bytes != value.get("peer_bytes")?.as_u64()?
        || elapsed < value.get("elapsed_ms")?.as_u64()?
        || window != elapsed.min(120_000)
        || recent > bytes
        || direct.checked_add(relay)?.checked_add(unknown)? != recent
        || overall != bps(bytes, elapsed)?
        || rate != bps(recent, window)?
        || gap > max
        || max > elapsed
    {
        return None;
    }
    let valid_time = match (first, last) {
        (None, None) => bytes == 0 && gap == elapsed && max == elapsed,
        (Some(first), Some(last)) => {
            bytes > 0 && first <= last && last <= elapsed && gap == elapsed - last && max >= first
        }
        _ => false,
    };
    if !valid_time {
        return None;
    }
    Some(
        json!({"observed_elapsed_ms":elapsed,"recent_window_ms":window,"peer_bytes":bytes,
        "recent_peer_bytes":recent,"overall_bps":overall,"recent_bps":rate,
        "first_verified_ms":first,"last_verified_ms":last,"current_gap_ms":gap,"max_gap_ms":max,
        "recent_sampled_route_bytes":{"direct":direct,"relay":relay,"unknown":unknown}}),
    )
}

/// Status is limited to public counters and fixed stages, never raw source
/// identities, tokens, paths, arbitrary messages or error strings.
pub(crate) fn public_transfer(value: &serde_json::Value) -> serde_json::Value {
    let mut routes = [0u64; 3];
    if let Some(sources) = value["sources"].as_array() {
        for source in sources {
            for (count, key) in routes.iter_mut().zip(["direct", "relay", "unknown"]) {
                *count =
                    count.saturating_add(source["sampled_route_bytes"][key].as_u64().unwrap_or(0));
            }
        }
    }
    let status = value["status"].as_str().filter(|s| {
        matches!(
            *s,
            "finding peers"
                | "verified piece table"
                | "downloading verified pieces"
                | "retrying interrupted peer stream serially"
                | "retrying piece on another source"
                | "switching stalled serial peer to verified alternate"
                | "verifying sha256 digest"
                | "using verified local weight"
                | "success"
                | "interrupted"
        )
    });
    let elapsed = value["elapsed_ms"].as_u64();
    let handoffs = value["serial_source_handoffs"].as_u64().filter(|n| *n <= 8);
    let last_handoff = value["last_serial_handoff_ms"].as_u64();
    let handoff_observation = match (handoffs, last_handoff, elapsed) {
        (Some(0), None, Some(_)) => Some(0),
        (Some(n), Some(t), Some(elapsed)) if n > 0 && t <= elapsed => Some(n),
        _ => None,
    };
    json!({
        "status":status,"elapsed_ms":elapsed,"verified_route_health":public_archive_health(value),
        "serial_source_handoffs":handoff_observation,
        "total":value["total"].as_u64().unwrap_or(0),
        "completed":value["completed"].as_u64().unwrap_or(0),
        "peer_bytes":value["peer_bytes"].as_u64().unwrap_or(0),
        "origin_bytes":value["origin_bytes"].as_u64().unwrap_or(0),
        "reused_bytes":value["reused_bytes"].as_u64().unwrap_or(0),
        "speed_bps":value["speed_bps"].as_u64().unwrap_or(0),
        "peers":value["peers"].as_u64().unwrap_or(0),
        "sampled_route_bytes":{"direct":routes[0],"relay":routes[1],"unknown":routes[2]}
    })
}

/// The browser uses the same immutable catalog and hardware estimate as the
/// CLI. Only read-only plan metadata is returned; no owner path, execution,
/// download, model compatibility or actual GPU proof.
pub(crate) fn ui_plan(
    hardware: &crate::hardware::Hardware,
    running: Option<&str>,
    allow_persistent_sources: bool,
) -> Result<serde_json::Value> {
    let owner = plan_owner()?;
    let mut plan = ui_plan_for(hardware, owner, running)?;
    let explicit = crate::config::var_os("BURNCLOUD_ENGINE_PEER_SOURCE_FILE").is_some();
    let backend = match plan["candidate_backend"].as_str() {
        Some("cpu") => Some(Backend::Cpu),
        Some("cuda13") => Some(Backend::Cuda13),
        Some("vulkan") => Some(Backend::Vulkan),
        _ => None,
    };
    let registered = if explicit
        || hardware.os != std::env::consts::OS
        || hardware.architecture != std::env::consts::ARCH
    {
        Ok(None)
    } else if let Some(backend) = backend {
        registered_for(backend)
    } else {
        Ok(None)
    };
    plan["peer_source_configured"] =
        json!(explicit || registered.as_ref().is_ok_and(Option::is_some));
    plan["peer_source_registry_invalid"] = json!(registered.is_err());
    let local_platform =
        hardware.os == std::env::consts::OS && hardware.architecture == std::env::consts::ARCH;
    let selection_allowed = local_platform && startup_preference_allowed();
    let preference = if selection_allowed {
        std::env::home_dir()
            .context("owner home directory unavailable")
            .and_then(|home| peer::startup_selection(&startup_selection_root(&home)))
    } else {
        Ok(None)
    };
    plan["startup_selection_allowed"] = json!(selection_allowed && preference.is_ok());
    plan["startup_selection_invalid"] = json!(preference.is_err());
    plan["startup_backend"] = json!(preference.ok().flatten().map(|(_, label)| label));
    if let Some(choices) = plan["choices"].as_array_mut() {
        for choice in choices {
            let backend = match choice["backend"].as_str() {
                Some("cpu") => Backend::Cpu,
                Some("cuda13") => Backend::Cuda13,
                Some("vulkan") => Backend::Vulkan,
                _ => continue,
            };
            let local_platform = hardware.os == std::env::consts::OS
                && hardware.architecture == std::env::consts::ARCH;
            let source = if !explicit && local_platform {
                registered_for(backend)
            } else {
                Ok(None)
            };
            choice["local_preflight"] = if local_platform {
                preflight_engine_view(backend, hardware).unwrap_or_else(|_| {
                    json!({
                        "device":device_preflight(backend,hardware),
                        "device_reason":backend.is_cuda().then(||crate::hardware::cuda_candidate_reason(hardware)),
                        "storage":{"status":"unavailable","space_is_snapshot":true},
                        "scope":"read-only conservative local deployment preflight unavailable"
                    })
                })
            } else {
                serde_json::Value::Null
            };
            choice["source_registered"] = json!(source.as_ref().is_ok_and(Option::is_some));
            choice["source_generation"] = json!(
                source
                    .as_ref()
                    .ok()
                    .and_then(|s| s.as_ref())
                    .map(|s| s.generation)
            );
            choice["source_registry_invalid"] = json!(source.is_err());
            choice["install_peer_policy"] =
                json!(
                    match crate::config::var_os("BURNCLOUD_ENGINE_PEER_POLICY").as_deref() {
                        None => Some("direct"),
                        Some(v) if v == "direct" => Some("direct"),
                        Some(v) if v == "relay" => Some("relay"),
                        _ => None,
                    }
                );
            choice["startup_installed_candidate"] = json!(
                selection_allowed
                    && std::env::home_dir().is_some_and(|home| fs::symlink_metadata(
                        default_directory(&home, backend)
                    )
                    .is_ok())
            );
            choice["source_registration_allowed"] = json!(
                allow_persistent_sources
                    && local_platform
                    && browser_registration_allowed(owner, backend, explicit)
            );
        }
    }
    Ok(plan)
}

fn ui_plan_for(
    hardware: &crate::hardware::Hardware,
    owner: PlanOwner,
    running: Option<&str>,
) -> Result<serde_json::Value> {
    let current = match running {
        Some("cpu") => Some(Backend::Cpu),
        Some("cuda13") => Some(Backend::Cuda13),
        Some("vulkan") => Some(Backend::Vulkan),
        None => None,
        _ => anyhow::bail!("unrecognized running backend"),
    };
    // Explicit off is never replaced with advice to start an engine; a running
    // process can still be described if its owner configuration has changed.
    let effective = match (owner, current) {
        (PlanOwner::Disabled, _) => PlanOwner::Disabled,
        (_, Some(backend)) => PlanOwner::Explicit(backend),
        (owner, _) => owner,
    };
    let plan = hardware_plan(hardware, effective)?;
    let candidate = plan["candidate_backend"].as_str();
    let locked = !matches!(owner, PlanOwner::Auto);
    let mut choices = Vec::new();
    if candidate.is_some() {
        for backend in [Backend::Cpu, Backend::Cuda13, Backend::Vulkan] {
            if locked && candidate != Some(backend.label()) {
                continue;
            }
            if let Ok(selection) =
                Selection::for_platform(hardware.os, hardware.architecture, backend)
            {
                choices.push(json!({
                    "backend":backend.label(),
                    "archive_bytes":selection.assets.iter().map(|a|a.bytes).sum::<u64>(),
                    "archives":archive_rows(&selection),
                    "requires_device_probe":backend.device().is_some()
                }));
            }
        }
    }
    Ok(json!({
        "schema":1,
        "status": if matches!(owner, PlanOwner::Disabled) { "owner_disabled" } else if candidate.is_none() { "unsupported" } else { "available" },
        "tag":"b13799","os":hardware.os,"architecture":hardware.architecture,
        "running_backend":current.map(Backend::label),"candidate_backend":candidate,
        "owner_locked":locked,"reason":plan["reason"],"choices":choices
    }))
}

/// Explicit local owner-approved capability catalog. If the owner configures
/// a source file, normal Install/Serve uses peer transport on a first install;
/// unavailable or mismatched peers fail closed, never fall back to HTTP.
#[derive(Args, Default)]
pub(crate) struct PeerOptions {
    #[arg(long, conflicts_with = "archive_dir")]
    peer_ticket_file: Option<PathBuf>,
    #[arg(long)]
    peer_cache_dir: Option<PathBuf>,
    #[arg(long)]
    peer_relay: bool,
}

struct PeerSource {
    ticket_file: PathBuf,
    cache_dir: PathBuf,
    relay: bool,
}

fn resolve_peer_source(
    args: PeerOptions,
    archive_dir: Option<&Path>,
    backend: Backend,
    configured_file: Option<std::ffi::OsString>,
    configured_cache: Option<std::ffi::OsString>,
    configured_relay: Option<std::ffi::OsString>,
    fresh: bool,
) -> Result<Option<PeerSource>> {
    // Explicit offline archive selection must remain offline regardless of
    // an existing fleet source file. Conflicting explicit peer arguments
    // cannot silently change the selected acquisition method.
    if archive_dir.is_some() {
        ensure!(
            args.peer_ticket_file.is_none() && args.peer_cache_dir.is_none() && !args.peer_relay,
            "offline archive directory conflicts with explicit peer settings"
        );
        return Ok(None);
    }
    let owner_file = configured_file.map(PathBuf::from);
    let owner_cache = configured_cache.map(PathBuf::from);
    if let (Some(cli), Some(owner)) = (&args.peer_ticket_file, &owner_file) {
        ensure!(
            cli == owner,
            "peer ticket file conflicts with owner configuration"
        );
    }
    if let (Some(cli), Some(owner)) = (&args.peer_cache_dir, &owner_cache) {
        ensure!(
            cli == owner,
            "peer cache directory conflicts with owner configuration"
        );
    }
    let ticket_file = args.peer_ticket_file.or(owner_file);
    if ticket_file.is_none() && fresh {
        ensure!(
            args.peer_cache_dir.is_none()
                && !args.peer_relay
                && owner_cache.is_none()
                && configured_relay.is_none(),
            "peer options require an explicit or owner-configured peer ticket file"
        );
        return Ok(None);
    }
    // A verified installed engine must not depend on an expired or
    // unavailable registered source, even when the owner keeps their cache
    // and route configuration for future fresh installs. Validate the
    // acquisition settings but never discover a source for local reuse.
    let relay = match configured_relay.as_deref().and_then(|v| v.to_str()) {
        Some("direct") => {
            ensure!(
                !args.peer_relay,
                "relay conflicts with owner direct-only engine peer policy"
            );
            false
        }
        Some("relay") => true,
        None if configured_relay.is_none() => args.peer_relay,
        _ => anyhow::bail!("BURNCLOUD_ENGINE_PEER_POLICY must be direct or relay"),
    };
    let configured_cache_dir = args.peer_cache_dir.or(owner_cache);
    if let Some(path) = &configured_cache_dir {
        ensure!(
            path.is_absolute() && path.file_name().is_some(),
            "engine peer cache must be an absolute non-root directory"
        );
    }
    let Some(ticket_file) = ticket_file else {
        // Only reached for an installed destination; the caller still
        // independently verifies the entire bundle before reuse or launch.
        return Ok(None);
    };
    ensure!(
        ticket_file.is_absolute() && ticket_file.file_name().is_some(),
        "engine peer ticket file must be an absolute file path"
    );
    let cache_dir = engine_peer_cache_path(backend, configured_cache_dir)?;
    Ok(Some(PeerSource {
        ticket_file,
        cache_dir,
        relay,
    }))
}

fn engine_peer_cache_path(
    backend: Backend,
    configured_cache_dir: Option<PathBuf>,
) -> Result<PathBuf> {
    let cache_dir = match configured_cache_dir {
        Some(path) => path,
        None => std::env::home_dir()
            .context("specify an absolute --peer-cache-dir")?
            .join(".burncloud")
            .join("engine-p2p")
            .join("b13799")
            .join(format!(
                "{}-{}-{}",
                std::env::consts::OS,
                std::env::consts::ARCH,
                backend.label()
            )),
    };
    ensure!(
        cache_dir.is_absolute() && cache_dir.file_name().is_some(),
        "engine peer cache must be an absolute non-root directory"
    );
    Ok(cache_dir)
}

async fn ensure_installed_from_selected_source(
    backend: Backend,
    dest: &Path,
    archive_dir: Option<&Path>,
    args: PeerOptions,
) -> Result<(VerifiedBundle, bool, serde_json::Value)> {
    let configured = crate::config::var_os("BURNCLOUD_ENGINE_PEER_SOURCE_FILE");
    // Existing verified installs and explicit offline imports require no
    // source discovery. Explicit owner and CLI paths preserve precedence.
    let fresh = match fs::symlink_metadata(dest) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(e.into()),
    };
    let registered = if fresh
        && archive_dir.is_none()
        && configured.is_none()
        && args.peer_ticket_file.is_none()
    {
        registered_for(backend)?
    } else {
        None
    };
    let source = resolve_peer_source(
        args,
        archive_dir,
        backend,
        configured.or_else(|| registered.as_ref().map(|r| r.path.clone().into_os_string())),
        crate::config::var_os("BURNCLOUD_ENGINE_PEER_CACHE_DIR"),
        crate::config::var_os("BURNCLOUD_ENGINE_PEER_POLICY"),
        fresh,
    )?;
    if let Some(peer_source) = source {
        let selection = Selection::current(backend)?;
        match fs::symlink_metadata(dest) {
            Ok(_) => {
                return Ok((
                    VerifiedBundle::verify(dest, selection.record, backend)?,
                    true,
                    json!({"source":"verified-install","transfers":[]}),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        if let Some(estimate) = observe_engine_storage(&selection, &peer_source.cache_dir, dest)?
            && !estimate.enough()?
        {
            return Err(crate::diagnostics::DeploymentCode::Storage.error(
                "insufficient caller storage for pinned official engine archives and installation",
            ));
        }
        let (receipt, generation) = if let Some(registered) = registered {
            peer::require_current_registration(&selection, &registered)?;
            let receipt = peer::receive_links(
                &selection,
                registered.links,
                &peer_source.cache_dir,
                peer_source.relay,
            )
            .await?;
            (receipt, Some(registered.generation))
        } else {
            let receipt = peer::receive(
                &selection,
                &peer_source.ticket_file,
                &peer_source.cache_dir,
                peer_source.relay,
            )
            .await?;
            (receipt, None)
        };
        eprintln!("Original official P2P archive(s) verified; installing offline.");
        let (bundle, reused) = ensure_installed(backend, dest, Some(&receipt.archives))?;
        return Ok((
            bundle,
            reused,
            json!({"source":"p2p","registered_generation":generation,"transfers":receipt.transfers}),
        ));
    }
    let (bundle, reused) = ensure_installed(backend, dest, archive_dir)?;
    Ok((
        bundle,
        reused,
        json!({"source":if reused {"verified-install"} else {"offline-archive"},"transfers":[]}),
    ))
}

/// An explicitly requested ephemeral follow-on source after a complete verified
/// acquisition. No setting is persisted and no background source is started.
#[derive(Args, Default)]
pub(crate) struct NativeArchiveSeedOptions {
    #[arg(long)]
    seed_once_work_dir: Option<PathBuf>,
    #[arg(long)]
    seed_bind_ip: Option<std::net::Ipv4Addr>,
    #[arg(long)]
    seed_via_relay: bool,
    #[arg(long, value_parser=clap::value_parser!(u64).range(60..=3600))]
    seed_seconds: Option<u64>,
    #[arg(long, value_parser=clap::value_parser!(u64).range(1..=3599))]
    seed_min_ready_seconds: Option<u64>,
}
struct ArchiveLease {
    work_dir: PathBuf,
    bind_ip: Option<std::net::Ipv4Addr>,
    relay: bool,
    seconds: u64,
    min_ready_seconds: u64,
}
impl ArchiveLease {
    async fn start(self, selection: Selection, archives: PathBuf, cache_dir: &Path) -> Result<()> {
        // Acquisition already emitted its independently verified receipt.
        // A later source failure must not be confused with failed download.
        let result = async {
            // The canonical receiver path can use a verbatim drive prefix.
            let parent =
                fs::canonicalize(self.work_dir.parent().context("seed work parent missing")?)?;
            ensure!(
                !parent.starts_with(fs::canonicalize(cache_dir)?),
                "leased source must not be inside receiver cache"
            );
            peer::seed_once_archives(
                selection,
                archives.clone(),
                self.work_dir,
                self.bind_ip,
                self.relay,
                self.seconds,
                self.min_ready_seconds,
            )
            .await
        }
        .await;
        if result.is_err() {
            // Do not claim whether readiness was ever reached: the seed
            // could also fail after reporting ready. Preserve the acquisition
            // receipt, redact grant details, and describe offline recovery.
            println!(
                "{}",
                json!({"archive_verified":true,"seed_session":"failed",
                "archive_dir":archives,"recovery":"engine seed-once with a fresh private work directory; reverify retained original archives; no redownload required"})
            );
        }
        result.context("leased seed session failed after verified archive acquisition")
    }
}
impl NativeArchiveSeedOptions {
    fn checked(self, legacy: bool, cache_dir: &Path) -> Result<Option<ArchiveLease>> {
        let Some(path) = self.seed_once_work_dir else {
            ensure!(
                self.seed_bind_ip.is_none()
                    && !self.seed_via_relay
                    && self.seed_seconds.is_none()
                    && self.seed_min_ready_seconds.is_none(),
                "seed options require explicit seed-once work directory"
            );
            return Ok(None);
        };
        ensure!(
            !legacy,
            "choose either legacy Linux or leased native source, not both"
        );
        ensure!(
            path.is_absolute() && path.file_name().is_some() && !path.try_exists()?,
            "new absolute leased source work directory required"
        );
        ensure!(
            !path.starts_with(cache_dir) && !cache_dir.starts_with(&path),
            "leased source and receiver cache must be separate"
        );
        let parent = path.parent().context("seed work parent missing")?;
        ensure!(
            parent.is_dir(),
            "leased source work parent must already exist"
        );
        if cache_dir.try_exists()? {
            ensure!(
                !fs::canonicalize(parent)?.starts_with(fs::canonicalize(cache_dir)?),
                "leased source must not be inside receiver cache"
            );
        }
        let seconds = self.seed_seconds.unwrap_or(900);
        let min = self.seed_min_ready_seconds.unwrap_or(15);
        ensure!(
            min < seconds,
            "minimum ready window must be less than total lease"
        );
        ensure!(
            self.seed_via_relay != self.seed_bind_ip.is_some(),
            "choose exactly one explicit private bind or authenticated owner relay"
        );
        if let Some(ip) = self.seed_bind_ip {
            ensure!(
                ip.is_private() || ip.is_loopback(),
                "one-shot sender requires private IPv4"
            );
        }
        ensure!(
            std::env::var("BURNCLOUD_P2P_UPLOAD_BPS")
                .ok()
                .and_then(|x| x.parse::<u64>().ok())
                .is_some_and(|x| (16384..=(1 << 40)).contains(&x)),
            "leased seed requires explicit capped upload rate"
        );
        if self.seed_via_relay {
            ensure!(
                crate::config::var_os("BURNCLOUD_P2P_RELAY_URLS").is_some()
                    && std::env::var_os("BURNCLOUD_P2P_RELAY_AUTH_FILE").is_some(),
                "leased relay requires explicit private owner authorization"
            );
        }
        Ok(Some(ArchiveLease {
            work_dir: path,
            bind_ip: self.seed_bind_ip,
            relay: self.seed_via_relay,
            seconds,
            min_ready_seconds: min,
        }))
    }
}

#[derive(Subcommand)]
pub(crate) enum EngineCommand {
    /// Inspect local hardware and show a pinned official package plan (no download or launch)
    Plan,
    /// Show the exact official package selection without network access
    Catalog {
        #[arg(long, value_enum, default_value = "cpu")]
        backend: Backend,
    },
    /// Install pinned packages from P2P or an explicitly supplied verified offline archive
    Install {
        #[arg(long, value_enum, default_value = "cpu")]
        backend: Backend,
        /// Optional absolute new directory. Default is the versioned local engine directory.
        #[arg(long)]
        directory: Option<PathBuf>,
        /// Verify local original official archives instead of accessing the network.
        #[arg(long)]
        archive_dir: Option<PathBuf>,
        #[command(flatten)]
        peer: PeerOptions,
    },
    /// Install or reuse an exact engine, then serve locally in this process
    Serve {
        /// Explicitly choose an official CPU, CUDA 13.5 or Windows Vulkan backend; never fall back
        #[arg(long, value_enum)]
        backend: Backend,
        /// Optional absolute directory. Honors an existing explicit engine configuration.
        #[arg(long)]
        directory: Option<PathBuf>,
        /// Verify local original archives; never download when this is supplied.
        #[arg(long)]
        archive_dir: Option<PathBuf>,
        #[command(flatten)]
        peer: PeerOptions,
    },
    /// Explicit owner-operated ephemeral seeder for original pinned official archives.
    PeerSeed {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long, value_enum)]
        target_os: peer::TargetOs,
        #[arg(long, required_unless_present = "official_origin")]
        archive_dir: Option<PathBuf>,
        /// Seed operator only: acquire exact official upstream packages into temporary seed storage.
        #[arg(
            long,
            conflicts_with = "archive_dir",
            required_unless_present = "archive_dir"
        )]
        official_origin: bool,
        /// Optional real local directory holding an ephemeral seed copy.
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Permit the explicitly configured relay policy; default direct only.
        #[arg(long)]
        relay: bool,
    },
    /// Import approved peer tickets from stdin into a new owner-only file, without networking.
    PeerSourceImport {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long, value_enum)]
        target_os: Option<peer::TargetOs>,
        /// New absolute file in an owner-private directory.
        #[arg(long)]
        output: PathBuf,
    },
    /// Register a new immutable owner-private source generation for this host/backend.
    PeerSourceRegister {
        #[arg(long, value_enum)]
        backend: Backend,
    },
    /// Choose verified installed backend for the next ordinary local start; use default to reset.
    Select {
        #[arg(long, value_parser=["default","cpu","cuda13","vulkan"])]
        backend: String,
    },
    /// Inspect the current local registered source generation without network access.
    PeerSourceStatus {
        #[arg(long, value_enum)]
        backend: Backend,
    },
    /// Explicit leased native source for an already available original catalog archive set.
    SeedOnce {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long, value_enum)]
        target_os: Option<peer::TargetOs>,
        #[arg(long)]
        archive_dir: PathBuf,
        #[arg(long)]
        work_dir: PathBuf,
        #[arg(long, conflicts_with = "relay", required_unless_present = "relay")]
        bind_ip: Option<std::net::Ipv4Addr>,
        #[arg(long, conflicts_with = "bind_ip", required_unless_present = "bind_ip")]
        relay: bool,
        #[arg(long, default_value_t=900, value_parser=clap::value_parser!(u64).range(60..=3600))]
        seconds: u64,
        #[arg(long, default_value_t=15, value_parser=clap::value_parser!(u64).range(1..=3599))]
        min_ready_seconds: u64,
    },
    /// Keep the exact embedded official archive bundle available from a Linux owner source.
    #[cfg(target_os = "linux")]
    SeedResident {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long, value_enum)]
        target_os: Option<peer::TargetOs>,
        #[arg(long)]
        archive_dir: PathBuf,
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        bind_ip: std::net::Ipv4Addr,
        #[arg(long)]
        port: u16,
        #[arg(long, value_parser=clap::value_parser!(u64).range(16384..=1099511627776))]
        upload_bps: u64,
    },
    /// Receive exact pinned original official archives by P2P; never execute them.
    PeerFetch {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long, value_enum)]
        target_os: Option<peer::TargetOs>,
        #[arg(long)]
        ticket_file: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        relay: bool,
        /// Explicit Linux owner opt-in: on full verified acquisition, seed
        /// these exact archives and write new protected local ticket file.
        #[arg(long)]
        seed_ticket_output: Option<PathBuf>,
        #[command(flatten)]
        native_seed: NativeArchiveSeedOptions,
    },
    /// Import an exact approved mirror URL map from stdin into a new native owner-private file.
    MirrorMapImport {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long, value_enum)]
        target_os: Option<peer::TargetOs>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Read only HTTP HEAD metadata for explicitly approved exact catalog mirror URLs.
    /// No archives, cache, installation, or verified identity claim.
    MirrorProbe {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long, value_enum)]
        target_os: Option<peer::TargetOs>,
        #[arg(long)]
        mirror_map: PathBuf,
    },
    /// Explicit owner mirror acquisition into catalog-pinned private cache.
    /// Never installs/executes or falls back from a peer-only request.
    MirrorFetch {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long, value_enum)]
        target_os: Option<peer::TargetOs>,
        /// Local owner-private JSON name/URL map for exactly the selected assets.
        #[arg(long)]
        mirror_map: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        /// Permit the explicitly configured owner relay for optional seeding.
        #[arg(long)]
        relay: bool,
        /// Explicit opt-in; new private local file, no plaintext stdout.
        #[arg(long)]
        seed_ticket_output: Option<PathBuf>,
        #[command(flatten)]
        native_seed: NativeArchiveSeedOptions,
    },
    /// Receive and verify exact archives over P2P, then install them offline.
    PeerInstall {
        #[arg(long, value_enum)]
        backend: Backend,
        #[arg(long)]
        ticket_file: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        directory: Option<PathBuf>,
        #[arg(long)]
        relay: bool,
    },
    /// Verify a selected already installed directory without launching a model
    Verify {
        #[arg(long, value_enum, default_value = "cpu")]
        backend: Backend,
        #[arg(long)]
        directory: Option<PathBuf>,
    },
}
impl EngineCommand {
    pub(crate) async fn run(self) -> Result<()> {
        match self {
            Self::Plan => {
                let owner = plan_owner()?;
                // Do not open/verify a configured bundle or launch an engine. The
                // existing bounded hardware observation only probes local NVIDIA tools.
                let report = crate::hardware::snapshot_for_engine(None, Some(false)).await;
                println!("{}", hardware_plan(&report.hardware, owner)?);
            }
            Self::Catalog { backend } => {
                let s = Selection::current(backend)?;
                println!(
                    "{}",
                    json!({"engine":"official-llama.cpp","tag":s.tag,"backend":backend.label(),
                    "archives":archive_rows(&s)})
                );
            }
            Self::Install {
                backend,
                directory,
                archive_dir,
                peer,
            } => {
                let dest = destination(directory, backend)?;
                let (_, already_verified, receipt) = ensure_installed_from_selected_source(
                    backend,
                    &dest,
                    archive_dir.as_deref(),
                    peer,
                )
                .await?;
                println!(
                    "{}",
                    json!({"engine":"official-llama.cpp","tag":"b13799","backend":backend.label(),
                    "directory":dest,"verified":true,"already_verified":already_verified,"acquisition":receipt,"scope":"package identity only; no inference or GPU acceptance"})
                );
            }
            Self::Serve {
                backend,
                directory,
                archive_dir,
                peer,
            } => {
                let dest = serve_destination(directory, backend)?;
                // A fresh network-backed CUDA start is a local deployment,
                // not an archive seeding operation. Refuse before payload if
                // the conservative device observation is missing. An existing
                // verified install or explicit offline archive still requires
                // actual engine device enumeration at launch.
                if archive_dir.is_none() && !dest.try_exists()? {
                    require_fresh_cuda_device(backend).await?;
                }
                let (bundle, already_verified, receipt) = ensure_installed_from_selected_source(
                    backend,
                    &dest,
                    archive_dir.as_deref(),
                    peer,
                )
                .await?;
                eprintln!(
                    "Official {} engine b13799 verified ({})",
                    backend.label(),
                    if already_verified {
                        "reused"
                    } else {
                        "installed"
                    }
                );
                eprintln!("Official engine acquisition: {}", receipt["source"]);
                // The configured GPU bundle must independently enumerate its selected
                // device before Engine starts; failure is not a CPU fallback.
                return crate::serve_with_engine(Some(bundle)).await;
            }
            Self::PeerSeed {
                backend,
                target_os,
                archive_dir,
                official_origin,
                work_dir,
                relay,
            } => {
                ensure!(
                    official_origin != archive_dir.is_some(),
                    "choose exactly one seed source"
                );
                peer::seed(
                    Selection::for_platform(target_os.label(), "x86_64", backend)?,
                    archive_dir.as_deref(),
                    work_dir.as_deref(),
                    relay,
                    None,
                )
                .await?;
            }
            Self::PeerSourceImport {
                backend,
                target_os,
                output,
            } => {
                let os = target_os.map_or(std::env::consts::OS, peer::TargetOs::label);
                let selection = Selection::for_platform(os, "x86_64", backend)?;
                let count = peer::import_ticket_file(&selection, &output, std::io::stdin().lock())?;
                println!(
                    "{}",
                    json!({"imported":true,"ticket_count":count,
                    "scope":"owner-private approved source grants only; no network or inference"})
                );
            }
            Self::PeerSourceRegister { backend } => {
                let home = std::env::home_dir().context("owner home directory unavailable")?;
                let (generation, count) = peer::register_source(
                    &Selection::current(backend)?,
                    &registered_root(&home, backend),
                    std::io::stdin().lock(),
                )?;
                println!(
                    "{}",
                    json!({"registered":true,"generation":generation,"ticket_count":count,
                        "backend":backend.label(),"scope":"approved private source, no network"})
                );
            }
            Self::Select { backend } => {
                println!("{}", save_preferred_backend(&backend)?);
            }
            Self::PeerSourceStatus { backend } => {
                let source = registered_for(backend)?;
                println!(
                    "{}",
                    json!({"registered":source.is_some(),"generation":source.as_ref().map(|r|r.generation),
                        "ticket_count":source.as_ref().map_or(0,|r|r.links.len()),"backend":backend.label(),
                        "explicit_file_configured":crate::config::var_os("BURNCLOUD_ENGINE_PEER_SOURCE_FILE").is_some(),
                        "scope":"local registration only; seed reachability not tested"})
                );
            }
            Self::SeedOnce {
                backend,
                target_os,
                archive_dir,
                work_dir,
                bind_ip,
                relay,
                seconds,
                min_ready_seconds,
            } => {
                let os = target_os.map_or(std::env::consts::OS, peer::TargetOs::label);
                let selection = Selection::for_platform(os, "x86_64", backend)?;
                peer::seed_once_archives(
                    selection,
                    archive_dir,
                    work_dir,
                    bind_ip,
                    relay,
                    seconds,
                    min_ready_seconds,
                )
                .await?;
            }
            #[cfg(target_os = "linux")]
            Self::SeedResident {
                backend,
                target_os,
                archive_dir,
                root,
                bind_ip,
                port,
                upload_bps,
            } => {
                let os = target_os.map_or(std::env::consts::OS, peer::TargetOs::label);
                let selection = Selection::for_platform(os, "x86_64", backend)?;
                peer::seed_resident_archives(
                    selection,
                    archive_dir,
                    root,
                    bind_ip,
                    port,
                    upload_bps,
                )
                .await?;
            }
            Self::PeerFetch {
                backend,
                target_os,
                ticket_file,
                cache_dir,
                relay,
                seed_ticket_output,
                native_seed,
            } => {
                let os = target_os.map_or(std::env::consts::OS, peer::TargetOs::label);
                let selection = Selection::for_platform(os, "x86_64", backend)?;
                let native_seed = native_seed.checked(seed_ticket_output.is_some(), &cache_dir)?;
                if let Some(output) = &seed_ticket_output {
                    peer::check_auto_seed_output(output, relay)?;
                }
                let receipt = peer::receive(&selection, &ticket_file, &cache_dir, relay).await?;
                println!(
                    "{}",
                    json!({"verified":true,"archive_dir":receipt.archives,"transfers":receipt.transfers,"source":"p2p","scope":"archive identity only; no installation or GPU execution"})
                );
                if let Some(output) = seed_ticket_output {
                    peer::seed(
                        selection,
                        Some(&receipt.archives),
                        None,
                        relay,
                        Some(&output),
                    )
                    .await?;
                } else if let Some(lease) = native_seed {
                    lease.start(selection, receipt.archives, &cache_dir).await?;
                }
            }
            Self::MirrorMapImport {
                backend,
                target_os,
                output,
            } => {
                let os = target_os.map_or(std::env::consts::OS, peer::TargetOs::label);
                let selection = Selection::for_platform(os, "x86_64", backend)?;
                let count = peer::import_mirror_map(&selection, &output, std::io::stdin().lock())?;
                println!(
                    "{}",
                    json!({"imported":true,"archive_count":count,"scope":"local protected explicit mirror map only; no network or archive verification"})
                );
            }
            Self::MirrorProbe {
                backend,
                target_os,
                mirror_map,
            } => {
                let os = target_os.map_or(std::env::consts::OS, peer::TargetOs::label);
                let selection = Selection::for_platform(os, "x86_64", backend)?;
                let results = peer::mirror_probe(&selection, &mirror_map).await?;
                let passed = results.iter().all(|r| r["metadata_eligible"] == true);
                println!(
                    "{}",
                    json!({"result":if passed {"metadata-eligible"} else {"metadata-refused"},
                    "metadata_eligible":passed,"verified":false,"payload_bytes":0,"archives":results,
                    "scope":"HEAD metadata only; archive SHA-256 and actual throughput are unverified"})
                );
                ensure!(passed, "one or more engine mirror metadata probes refused");
            }
            Self::MirrorFetch {
                backend,
                target_os,
                mirror_map,
                cache_dir,
                relay,
                seed_ticket_output,
                native_seed,
            } => {
                let os = target_os.map_or(std::env::consts::OS, peer::TargetOs::label);
                let selection = Selection::for_platform(os, "x86_64", backend)?;
                let native_seed = native_seed.checked(seed_ticket_output.is_some(), &cache_dir)?;
                if let Some(output) = &seed_ticket_output {
                    peer::check_auto_seed_output(output, relay)?;
                }
                let receipt =
                    peer::mirror_receive(&selection, &mirror_map, &cache_dir, relay).await?;
                println!(
                    "{}",
                    json!({"verified":true,"archive_dir":receipt.archives,"transfers":receipt.transfers,
                        "source":"explicit-mirror","scope":"original catalog-pinned archive identity only; no installation or GPU execution"})
                );
                if let Some(output) = seed_ticket_output {
                    peer::seed(
                        selection,
                        Some(&receipt.archives),
                        None,
                        relay,
                        Some(&output),
                    )
                    .await?;
                } else if let Some(lease) = native_seed {
                    lease.start(selection, receipt.archives, &cache_dir).await?;
                }
            }
            Self::PeerInstall {
                backend,
                ticket_file,
                cache_dir,
                directory,
                relay,
            } => {
                let dest = destination(directory, backend)?;
                let selection = Selection::current(backend)?;
                let receipt = match fs::symlink_metadata(&dest) {
                    Ok(_) => {
                        VerifiedBundle::verify(&dest, selection.record.clone(), backend)?;
                        json!({"source":"verified-install","transfers":[]})
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let archives =
                            peer::receive(&selection, &ticket_file, &cache_dir, relay).await?;
                        ensure_installed(backend, &dest, Some(&archives.archives))?;
                        json!({"source":"p2p","transfers":archives.transfers})
                    }
                    Err(e) => return Err(e.into()),
                };
                println!(
                    "{}",
                    json!({"verified":true,"directory":dest,"backend":backend.label(),"source":"verified cache or explicit p2p","acquisition":receipt,"scope":"package identity only; no GPU execution"})
                );
            }
            Self::Verify { backend, directory } => {
                let dest = destination(directory, backend)?;
                VerifiedBundle::verify(&dest, Selection::current(backend)?.record, backend)?;
                println!(
                    "{}",
                    json!({"engine":"official-llama.cpp","tag":"b13799","backend":backend.label(),
                    "directory":dest,"verified":true,"scope":"package identity only; no inference or GPU acceptance"})
                );
            }
        }
        Ok(())
    }
}

fn destination(directory: Option<PathBuf>, backend: Backend) -> Result<PathBuf> {
    let path = match directory {
        Some(d) => d,
        None => default_directory(
            &std::env::home_dir().context("specify an absolute --directory")?,
            backend,
        ),
    };
    ensure!(
        path.is_absolute() && path.file_name().is_some(),
        "engine destination must be an absolute non-root directory"
    );
    Ok(path)
}

// Normalize the choice before any downloads. An explicit owner configuration
// (including "off") must not be silently overridden by the convenience command.
fn serve_destination(directory: Option<PathBuf>, backend: Backend) -> Result<PathBuf> {
    let configured = crate::config::var_os("BURNCLOUD_LLAMA_ENGINE_DIR");
    let configured_backend = crate::config::var_os("BURNCLOUD_LLAMA_BACKEND")
        .map(|_| configured_backend())
        .transpose()?;
    resolve_serve_destination(directory, backend, configured, configured_backend)
}

fn resolve_serve_destination(
    directory: Option<PathBuf>,
    backend: Backend,
    configured: Option<std::ffi::OsString>,
    configured_backend: Option<Backend>,
) -> Result<PathBuf> {
    ensure!(
        configured_backend.is_none_or(|b| b == backend),
        "explicit configured backend differs; choose it or deliberately unset the configuration"
    );
    if let Some(root) = configured {
        ensure!(
            root != "off",
            "external engine explicitly disabled by owner configuration"
        );
        let root = PathBuf::from(root);
        ensure!(
            directory.as_ref().is_none_or(|path| path == &root),
            "explicit configured engine directory differs; choose it or deliberately unset the configuration"
        );
        return destination(Some(root), backend);
    }
    destination(directory, backend)
}

/// Verify an existing install once. For a fresh atomic installation, verify
/// the final directory too, binding the returned handle to the actual path.
fn ensure_installed(
    backend: Backend,
    dest: &Path,
    archive_dir: Option<&Path>,
) -> Result<(VerifiedBundle, bool)> {
    let selection = Selection::current(backend)?;
    let record = selection.record.clone();
    match fs::symlink_metadata(dest) {
        Ok(_) => Ok((VerifiedBundle::verify(dest, record, backend)?, true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let archive_dir = archive_dir.context(
                "P2P source required for a fresh official engine; use engine peer-source-register, configure --peer-ticket-file or BURNCLOUD_ENGINE_PEER_SOURCE_FILE (or explicitly supply already verified --archive-dir)",
            )?;
            install(selection, backend, dest, archive_dir)?;
            Ok((VerifiedBundle::verify(dest, record, backend)?, false))
        }
        Err(e) => Err(e.into()),
    }
}

// Make only missing directories along the chosen path, never follow an
// existing symlink/reparse point. No overwrite or repair of old installs.
fn prepare_parent(path: &Path) -> Result<()> {
    let mut ancestors: Vec<_> = path.ancestors().collect();
    ancestors.reverse();
    for p in ancestors {
        if p.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(p) {
            Ok(m) => check_directory(&m)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(p)?;
                check_directory(&fs::symlink_metadata(p)?)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn check_directory(m: &fs::Metadata) -> Result<()> {
    ensure!(
        m.is_dir() && !m.file_type().is_symlink(),
        "engine destination parent is not a real directory"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            m.file_attributes() & 0x400 == 0,
            "engine destination parent is a reparse point"
        );
    }
    Ok(())
}
fn must_not_exist(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => {
            anyhow::bail!("engine destination already exists; verify it or choose a new directory")
        }
        Err(e) => Err(e.into()),
    }
}

// Do not let a redirect take an official binary request to arbitrary hosts,
// non-HTTPS origins, filesystem URLs or a credential-bearing URL.
fn official_host(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none_or(|p| p == 443)
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
            )
        )
}

async fn fetch(asset: &Asset, path: &Path) -> Result<()> {
    let url = Url::parse(&asset.url)?;
    ensure!(
        official_host(&url)
            && url.host_str() == Some("github.com")
            && url
                .path()
                .starts_with("/ggml-org/llama.cpp/releases/download/b13799/"),
        "not an official pinned release URL"
    );
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(600))
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() < 5 && official_host(a.url()) {
                a.follow()
            } else {
                a.error("unexpected official asset redirect")
            }
        }))
        .build()?;
    let r = client
        .get(url)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("official archive download failed"))?;
    receive_exact_archive(asset, path, r, false).await
}

// Owner explicitly chooses a public mirror URL. The embedded official catalog
// still supplies all asset identities, not the mirror map. HTTP is permitted
// only for numeric local loopback fixtures; redirects never leave the approved
// origin, and no credential/query/fragment is accepted.
fn checked_mirror_url(input: &str) -> Result<Url> {
    let url = Url::parse(input).map_err(|_| anyhow::anyhow!("invalid engine mirror URL"))?;
    let loopback =
        url.scheme() == "http" && url.host_str() == Some("127.0.0.1") && url.port().is_some();
    ensure!(
        (url.scheme() == "https" || loopback)
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "engine mirror must be an explicit public HTTPS URL or numeric loopback HTTP"
    );
    Ok(url)
}

fn mirror_client(input: &str, timeout: Duration) -> Result<(Client, Url)> {
    let url = checked_mirror_url(input)?;
    let origin = url.origin();
    let mut builder = Client::builder()
        .referer(false)
        .connect_timeout(Duration::from_secs(20))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::custom(move |a| {
            if a.previous().len() < 5
                && a.url().origin() == origin
                && checked_mirror_url(a.url().as_str()).is_ok()
            {
                a.follow()
            } else {
                a.error("engine mirror redirect outside approved origin")
            }
        }));
    if url.scheme() == "http" {
        builder = builder.no_proxy();
    }
    Ok((builder.build()?, url))
}

// HEAD is only a route/length qualification. Never read a response body or
// claim bytes, hash identity or throughput based on untrusted metadata.
async fn probe_mirror(asset: &Asset, input: &str) -> serde_json::Value {
    let started = Instant::now();
    let mut status = None;
    let mut bytes = None;
    let result = async {
        let (client, url) = mirror_client(input, Duration::from_secs(25))?;
        let response = client
            .head(url)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("mirror HEAD route/redirect refused"))?;
        status = Some(response.status().as_u16());
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "mirror HEAD status refused"
        );
        ensure!(
            response
                .headers()
                .get_all(reqwest::header::CONTENT_ENCODING)
                .iter()
                .all(|v| v.as_bytes().eq_ignore_ascii_case(b"identity")),
            "encoded mirror HEAD refused"
        );
        let lengths_header = response.headers().get_all(reqwest::header::CONTENT_LENGTH);
        let mut lengths = lengths_header.iter();
        bytes = lengths
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        ensure!(
            lengths.next().is_none() && bytes == Some(asset.bytes),
            "mirror HEAD length missing or differs from catalog"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    json!({"archive":asset.name,"expected_bytes":asset.bytes,"expected_sha256":asset.sha256,
        "http_status":status,"advertised_bytes":bytes,"elapsed_ms":started.elapsed().as_millis(),
        "metadata_eligible":result.is_ok(),"verified":false,
        "reason":if result.is_ok() {"exact length metadata only"} else {"route, redirect, status, encoding or length refused"}})
}

async fn fetch_mirror(asset: &Asset, path: &Path, input: &str) -> Result<()> {
    let (client, url) = mirror_client(input, Duration::from_secs(600))?;
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("engine mirror archive download failed"))?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "engine mirror did not return a full archive"
    );
    ensure!(
        response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .all(|v| v.as_bytes().eq_ignore_ascii_case(b"identity")),
        "encoded engine mirror response refused"
    );
    receive_exact_archive(asset, path, response, true).await
}

async fn receive_exact_archive(
    asset: &Asset,
    path: &Path,
    r: reqwest::Response,
    mirror: bool,
) -> Result<()> {
    ensure!(
        r.status().is_success(),
        "official archive download failed: HTTP {}",
        r.status()
    );
    if let Some(n) = r.content_length() {
        ensure!(n == asset.bytes, "official archive length mismatch");
    }
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await?;
    let mut stream = r.bytes_stream();
    let mut count = 0u64;
    let mut digest = Sha256::new();
    let started = Instant::now();
    let mut last = started;
    eprintln!(
        "Fetching {} {} ({} MiB)",
        if mirror {
            "catalog-pinned mirror"
        } else {
            "official"
        },
        asset.name,
        asset.bytes / (1024 * 1024)
    );
    while let Some(bytes) = stream.next().await {
        let bytes = bytes.map_err(|_| anyhow::anyhow!("official archive transfer interrupted"))?;
        count = count
            .checked_add(bytes.len() as u64)
            .context("archive length overflow")?;
        ensure!(
            count <= asset.bytes,
            "official archive exceeded pinned length"
        );
        digest.update(&bytes);
        file.write_all(&bytes).await?;
        if last.elapsed() >= Duration::from_secs(4) {
            let speed =
                (count as f64 / started.elapsed().as_secs_f64().max(0.001)) / (1024.0 * 1024.0);
            eprintln!(
                "{}: {:.1}% · {:.1} MiB/s",
                asset.name,
                100.0 * count as f64 / asset.bytes as f64,
                speed
            );
            last = Instant::now();
        }
    }
    ensure!(
        count == asset.bytes && hex::encode(digest.finalize()) == asset.sha256,
        "official archive digest mismatch"
    );
    file.sync_all().await?;
    Ok(())
}

fn verified_archive(path: &Path, asset: &Asset) -> Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() != asset.bytes {
        return Err(crate::diagnostics::DeploymentCode::Integrity
            .error("official archive length/type mismatch"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "archive is a reparse point"
        );
    }
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 128 * 1024];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        ensure!(count <= asset.bytes, "official archive exceeded pin");
        hash.update(&buffer[..n]);
    }
    if count != asset.bytes || hex::encode(hash.finalize()) != asset.sha256 {
        return Err(crate::diagnostics::DeploymentCode::Integrity
            .error("official archive SHA-256 mismatch"));
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

fn member<'a>(
    name: &str,
    record: &'a BundleRecord,
    seen: &mut BTreeSet<String>,
) -> Result<&'a Entry> {
    ensure!(
        leaf(name) && !name.ends_with([' ', '.']) && seen.insert(name.to_ascii_lowercase()),
        "unexpected or duplicate archive entry"
    );
    record
        .entries
        .iter()
        .find(|e| e.path == name)
        .context("archive member not in official inventory")
}
fn copy_member(reader: &mut impl Read, dest: &Path, entry: &Entry, mode: u32) -> Result<()> {
    ensure!(entry.symlink.is_none(), "unexpected regular archive member");
    let cap = entry.bytes.context("missing official member size")?;
    let mut f = OpenOptions::new().create_new(true).write(true).open(dest)?;
    let mut hash = Sha256::new();
    let mut count = 0u64;
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .context("member size overflow")?;
        ensure!(count <= cap, "decompressed member exceeds official size");
        hash.update(&buf[..n]);
        f.write_all(&buf[..n])?;
    }
    ensure!(
        count == cap && entry.sha256.as_deref() == Some(hex::encode(hash.finalize()).as_str()),
        "official member digest mismatch"
    );
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            dest,
            fs::Permissions::from_mode(if mode & 0o111 != 0 { 0o755 } else { 0o644 }),
        )?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn unarchive(
    file: File,
    asset: &Asset,
    record: &BundleRecord,
    stage: &Path,
    seen: &mut BTreeSet<String>,
    tag: &str,
) -> Result<()> {
    if asset.name.ends_with(".zip") {
        let mut z = zip::ZipArchive::new(file)?;
        for i in 0..z.len() {
            let mut item = z.by_index(i)?;
            let name = item.name()?.into_owned();
            let expected = member(&name, record, seen)?;
            let mode = item.unix_mode().unwrap_or(0);
            ensure!(
                !item.is_dir()
                    && !item.is_symlink()
                    && !item.encrypted()
                    && matches!(mode & 0o170000, 0 | 0o100000)
                    && expected.bytes == Some(item.size()),
                "invalid official ZIP member"
            );
            copy_member(&mut item, &stage.join(name), expected, mode)?;
        }
        return Ok(());
    }
    ensure!(
        asset.name.ends_with(".tar.gz"),
        "unexpected upstream archive format"
    );
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let prefix = if asset.name.starts_with("cudart-") {
        asset
            .name
            .strip_suffix(".tar.gz")
            .context("invalid official runtime archive name")?
            .to_owned()
    } else {
        format!("llama-{tag}")
    };
    let mut root_seen = false;
    for item in tar.entries()? {
        let mut item = item?;
        let path = item.path()?.into_owned();
        let name = path.to_str().context("non-UTF8 archive path")?;
        let kind = item.header().entry_type();
        if name.trim_end_matches('/') == prefix {
            ensure!(kind.is_dir() && !root_seen, "invalid archive root");
            root_seen = true;
            continue;
        }
        let name = name
            .strip_prefix(&format!("{prefix}/"))
            .context("archive escapes expected root")?;
        let expected = member(name, record, seen)?;
        if let Some(target) = &expected.symlink {
            ensure!(
                kind.is_symlink()
                    && leaf(target)
                    && record.entries.iter().any(|e| e.path == *target)
                    && item.link_name()?.as_deref() == Some(Path::new(target)),
                "invalid official symlink"
            );
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, stage.join(name))?;
            #[cfg(not(unix))]
            anyhow::bail!("symlink archives are not supported on this platform");
        } else {
            ensure!(
                kind.is_file() && expected.bytes == Some(item.size()),
                "invalid official TAR member"
            );
            let mode = item.header().mode()?;
            copy_member(&mut item, &stage.join(name), expected, mode)?;
        }
    }
    Ok(())
}

struct PreparedEngineBundle {
    _temporary: tempfile::TempDir,
    stage: PathBuf,
    destination: PathBuf,
}

impl PreparedEngineBundle {
    fn publish(self) -> Result<()> {
        must_not_exist(&self.destination)?;
        #[cfg(target_os = "linux")]
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &self.stage,
            rustix::fs::CWD,
            &self.destination,
            rustix::fs::RenameFlags::NOREPLACE,
        )?;
        #[cfg(not(target_os = "linux"))]
        fs::rename(&self.stage, &self.destination)?;
        Ok(())
    }
}

fn install(selection: Selection, backend: Backend, dest: &Path, archive_dir: &Path) -> Result<()> {
    prepare_install(selection, backend, dest, archive_dir)?.publish()
}

fn prepare_install(
    selection: Selection,
    backend: Backend,
    dest: &Path,
    archive_dir: &Path,
) -> Result<PreparedEngineBundle> {
    must_not_exist(dest)?;
    let parent = dest.parent().context("engine destination has no parent")?;
    prepare_parent(parent)?;
    if crate::p2p::once::available_workspace_bytes(parent)? < engine_expansion_bytes(&selection)? {
        return Err(crate::diagnostics::DeploymentCode::Storage
            .error("insufficient caller storage for official engine expansion"));
    }
    let temp = tempfile::Builder::new()
        .prefix(".official-engine-")
        .tempdir_in(parent)?;
    let stage = temp.path().join("bundle");
    #[cfg(not(windows))]
    fs::create_dir(&stage)?;
    #[cfg(windows)]
    {
        // A protected directory is created without modifying existing ACLs.
        let private = cigar_windows_ipc::PrivateStorageDirectory::open(&stage, true)?;
        private.verify()?;
    }
    let mut seen = BTreeSet::new();
    for asset in &selection.assets {
        let archive = archive_dir.join(&asset.name);
        eprintln!("Verifying and extracting official {}", asset.name);
        let file = verified_archive(&archive, asset)?;
        unarchive(
            file,
            asset,
            &selection.record,
            &stage,
            &mut seen,
            &selection.tag,
        )?;
    }
    ensure!(
        seen.len() == selection.record.entries.len(),
        "official archive layout incomplete"
    );
    VerifiedBundle::verify(&stage, selection.record, backend)?;
    must_not_exist(dest)?;
    Ok(PreparedEngineBundle {
        _temporary: temp,
        stage,
        destination: dest.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn group_bundle_preflight_rejects_unexpected_inventory_without_launching() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("bundle");
        #[cfg(windows)]
        {
            drop(cigar_windows_ipc::PrivateStorageDirectory::open(
                &root, true,
            )?);
        }
        #[cfg(not(windows))]
        fs::create_dir(&root)?;
        let members = [
            (
                "fixture-server.exe",
                b"synthetic executable, never run".as_slice(),
            ),
            (
                "fixture-library.dll",
                b"synthetic library, never load".as_slice(),
            ),
        ];
        let record = BundleRecord {
            executable: members[0].0.into(),
            entries: members
                .iter()
                .map(|(name, bytes)| Entry {
                    path: (*name).into(),
                    bytes: Some(bytes.len() as u64),
                    sha256: Some(hex::encode(Sha256::digest(bytes))),
                    symlink: None,
                })
                .collect(),
        };
        for (name, bytes) in members {
            fs::write(root.join(name), bytes)?;
        }
        let hold = AuthorizedEngineHold::open(&root, record.clone(), Backend::Cuda13)?;
        hold.verify_cuda13()?;
        let additional = root.join("unexpected.dll");
        // The underlying native directory hold may itself prevent creation.
        // If an added member can appear, the final exact inventory must reject it.
        let added = fs::write(&additional, b"never load");
        #[cfg(unix)]
        ensure!(added.is_ok(), "could not create synthetic inventory change");
        if added.is_ok() {
            assert!(
                hold.verify_cuda13()
                    .unwrap_err()
                    .to_string()
                    .contains("bundle layout changed")
            );
            assert_eq!(fs::read(&additional)?, b"never load");
        } else {
            hold.verify_cuda13()?;
            assert!(!additional.exists());
        }
        for (name, bytes) in members {
            assert_eq!(fs::read(root.join(name))?, bytes);
        }
        drop(hold);
        if additional.exists() {
            // Leave the untrusted extra member in place; a new hold must also refuse.
            assert!(AuthorizedEngineHold::open(&root, record, Backend::Cuda13).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn daemon_root_startup_does_not_reuse_another_roots_group() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let choices = startup_selection_root(&home);
        std::fs::create_dir_all(choices.parent().context("owner directory")?)?;
        let a_root = home.join("a");
        let mut a = crate::store::Store::new_authorized_receiver(a_root.clone())?;
        let mut b = crate::store::Store::new_authorized_receiver(home.join("b"))?;
        a.set_group_fixture(&choices)?;
        b.set_group_fixture(&choices)?;
        let select = |store| preferred_backend_when(&home, store, true);
        assert_eq!(select(Some(&a))?, None);
        peer::save_startup_selection(&choices, "cpu")?;
        assert_eq!(select(Some(&a))?, Some(Backend::Cpu));
        assert_eq!(select(Some(&b))?, Some(Backend::Cpu));
        let generation = group_fixture(&choices, &a_root, true)?;
        assert!(select(None).is_err());
        assert!(select(Some(&a)).is_err());
        assert_eq!(select(Some(&b))?, Some(Backend::Cpu));
        // Explicit owner engine settings bypass automatic preference only.
        assert_eq!(preferred_backend_when(&home, Some(&a), false)?, None);
        assert!(
            a.get(crate::store::FIXED_ALIAS)
                .await
                .unwrap_err()
                .to_string()
                .contains("authorized deployment model alias")
        );
        damage_marker_fixture(&choices, generation)?;
        assert!(select(Some(&a)).is_err());
        assert!(select(Some(&b)).is_err());
        Ok(())
    }

    use super::*;
    #[test]
    fn observed_archive_corruption_is_typed_and_never_overwritten() -> Result<()> {
        use crate::diagnostics::DeploymentCode;
        let root = tempfile::tempdir()?;
        let path = root.path().join("fixture.zip");
        let asset = Asset {
            name: "fixture.zip".into(),
            bytes: 3,
            sha256: hex::encode(Sha256::digest(b"abc")),
            url: "https://invalid.example/never-requested".into(),
        };
        fs::write(&path, b"abc")?;
        drop(verified_archive(&path, &asset)?);
        for wrong in [b"abd".as_slice(), b"a".as_slice()] {
            fs::write(&path, wrong)?;
            let error = verified_archive(&path, &asset).expect_err("corrupt original refused");
            assert_eq!(
                DeploymentCode::observed(&error, DeploymentCode::InstallFailed),
                DeploymentCode::Integrity
            );
            assert_eq!(fs::read(&path)?, wrong);
        }
        Ok(())
    }
    #[test]
    fn pinned_selections_and_redirects() -> Result<()> {
        let a = Selection::for_platform("linux", "x86_64", Backend::Cpu)?;
        assert_eq!(a.assets[0].bytes, 24_876_045);
        let w = Selection::for_platform("windows", "x86_64", Backend::Cuda13)?;
        assert_eq!(w.assets.len(), 2);
        let l = Selection::for_platform("linux", "x86_64", Backend::Cuda13)?;
        assert_eq!(l.assets.len(), 2);
        assert_eq!(l.record.entries.len(), 65);
        assert!(Selection::for_platform("linux", "aarch64", Backend::Cpu).is_err());
        for url in [
            "https://github.com/ggml-org/llama.cpp/releases/download/b13799/asset",
            "https://release-assets.githubusercontent.com/abc",
        ] {
            assert!(official_host(&Url::parse(url)?));
        }
        for url in [
            "http://github.com",
            "https://github.com.evil.invalid",
            "https://user@github.com",
            "https://github.com:444",
            "file:///etc/passwd",
        ] {
            assert!(!official_host(&Url::parse(url)?));
        }
        Ok(())
    }
    fn observed_hardware(
        os: &'static str,
        architecture: &'static str,
    ) -> crate::hardware::Hardware {
        crate::hardware::Hardware {
            os,
            architecture,
            logical_cpus: Some(8),
            inference_build: true,
            cpu_preflight: None,
            gpu_offload_supported: None,
            cuda_build_targets: None,
            memory_total_bytes: None,
            memory_available_bytes: None,
            cgroup_headroom_bytes: None,
            cgroup_memory_observation: "test only",
            gpu_observation: "nvidia-smi-observed",
            gpu_visibility_filtered: false,
            gpus: vec![crate::hardware::Gpu {
                index: 0,
                name: "synthetic RTX 3060".into(),
                total_bytes: 12 << 30,
                free_bytes: 8 << 30,
                compute_capability: "8.6".into(),
                driver: "621.24".into(),
                mig_mode: "[N/A]".into(),
            }],
        }
    }

    #[test]
    fn full_cold_storage_preflight_accounts_for_both_archives_and_expansion() -> Result<()> {
        let s = Selection::for_platform("windows", "x86_64", Backend::Cuda13)?;
        let cache = cold_engine_cache_bytes(&s)?;
        let expand = engine_expansion_bytes(&s)?;
        assert!(cache > 2 * (230_873_930 + 426_314_199));
        assert!(expand > 0);
        let mut e = StorageEstimate {
            cache_required: cache,
            install_required: expand,
            same_group: true,
            cache_available: cache + expand - 1,
            install_available: cache + expand - 1,
            warm_cache: false,
        };
        assert!(!e.enough()?);
        e.install_available = cache + expand;
        assert!(!e.enough()?);
        e.cache_available = cache + expand;
        assert!(e.enough()?);
        // Separate caller locations require the independent amount; an
        // unverified warm checkpoint must not be treated as fully allocated.
        e.same_group = false;
        e.cache_available = cache;
        e.install_available = expand;
        assert!(e.enough()?);
        e.cache_available -= 1;
        assert!(!e.enough()?);
        e.warm_cache = true;
        assert!(e.enough()?);
        assert_eq!(e.public()?["status"], "warm-cache-deferred");
        e.install_available -= 1;
        assert_eq!(e.public()?["status"], "insufficient");
        Ok(())
    }

    #[test]
    fn combined_fixed_cuda_cold_probe_is_read_only_for_three_destinations() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path().canonicalize()?;
        let cache = root.join("private-engine-cache");
        let dest = root.join("private-engine-install");
        let model = root.join("private-model-cache");
        let s = Selection::for_platform("windows", "x86_64", Backend::Cuda13)?;
        let plan = observe_combined_cold_space(&s, &cache, &dest, &model, 2_497_280_256)?;
        assert_eq!(plan["payload_bytes"], 3_154_468_385_u64);
        let legs = plan["legs"].as_array().context("three capacity legs")?;
        assert_eq!(legs.len(), 3);
        assert!(legs.iter().all(|leg| leg["group"] == 0
            && leg["group_required_bytes"] == plan["cold_total_required_bytes"]));
        assert_eq!(legs[0]["required_bytes"], cold_engine_cache_bytes(&s)?);
        assert_eq!(legs[1]["required_bytes"], engine_expansion_bytes(&s)?);
        assert_eq!(
            legs[2]["required_bytes"],
            crate::store::capacity::required_bytes(
                2_497_280_256,
                33 * 2_497_280_256_u64.div_ceil(1024 * 1024)
            )?
        );
        assert!(plan["cold_total_required_bytes"].as_u64().unwrap() > 3_154_468_385);
        assert!(!plan.to_string().contains("private-"));
        assert_eq!(fs::read_dir(&root)?.count(), 0);
        Ok(())
    }

    #[test]
    fn storage_probe_does_not_create_or_export_local_paths() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path().canonicalize()?;
        let cache = root.join("private-cache");
        let dest = root.join("private-engine");
        let s = Selection::for_platform("windows", "x86_64", Backend::Cuda13)?;
        let cold = observe_engine_storage(&s, &cache, &dest)?.context("cold plan")?;
        assert!(!cold.warm_cache && cold.same_group);
        let safe = cold.public()?.to_string();
        assert!(!safe.contains("private-cache") && !safe.contains("private-engine"));
        assert!(!cache.exists() && !dest.exists());
        fs::create_dir(&cache)?;
        assert!(
            observe_engine_storage(&s, &cache, &dest)?
                .unwrap()
                .warm_cache
        );
        fs::write(&dest, b"unrelated")?;
        assert!(observe_engine_storage(&s, &cache, &dest).is_err());
        assert_eq!(fs::read(&dest)?, b"unrelated");
        #[cfg(unix)]
        {
            let alias = root.join("alias");
            std::os::unix::fs::symlink(&cache, &alias)?;
            assert!(storage_ancestor(&alias.join("new")).is_err());
        }
        Ok(())
    }

    #[test]
    fn cuda_preflight_fails_closed_without_claiming_compatibility() {
        let mut h = observed_hardware("windows", "x86_64");
        assert_eq!(
            device_preflight(Backend::Cuda13, &h),
            "cuda-candidate-observed"
        );
        h.gpus[0].driver = "619.99".into();
        assert_eq!(
            device_preflight(Backend::Cuda13, &h),
            "cuda-device-unverified"
        );
        h.gpus[0].driver = "621.24".into();
        h.gpu_visibility_filtered = true;
        assert_eq!(
            device_preflight(Backend::Cuda13, &h),
            "cuda-device-unverified"
        );
        h.gpus.clear();
        assert_eq!(
            device_preflight(Backend::Cuda13, &h),
            "cuda-device-unverified"
        );
        assert_eq!(device_preflight(Backend::Cpu, &h), "cpu-package");
        assert_eq!(
            device_preflight(Backend::Vulkan, &h),
            "vulkan-probe-required"
        );
    }

    #[test]
    fn engine_plan_uses_exact_platform_assets_and_never_claims_gpu() -> Result<()> {
        let mut h = observed_hardware("windows", "x86_64");
        let p = hardware_plan(&h, PlanOwner::Auto)?;
        assert_eq!(p["candidate_backend"], "cuda13");
        assert_eq!(p["requires_actual_cuda_probe"], true);
        assert_eq!(p["archives"].as_array().unwrap().len(), 2);
        assert_eq!(
            p["archives"][0]["name"],
            "llama-b13799-bin-win-cuda-13.5-x64.zip"
        );
        assert_eq!(p["archive_bytes"], 657_188_129_u64);
        assert_eq!(
            p["archives"][1]["sha256"],
            "c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba"
        );
        assert!(p["scope"].as_str().unwrap().contains("not installation"));
        h.os = "linux";
        let p = hardware_plan(&h, PlanOwner::Auto)?;
        assert_eq!(
            p["archives"][0]["name"],
            "llama-b13799-bin-ubuntu-cuda-13.5-x64.tar.gz"
        );
        assert_eq!(p["archive_bytes"], 672_849_121_u64);
        h.gpus.clear();
        let p = hardware_plan(&h, PlanOwner::Auto)?;
        assert_eq!(p["candidate_backend"], "cpu");
        assert_eq!(p["reason"], "gpu_candidate_not_established");
        assert_eq!(
            p["archives"][0]["name"],
            "llama-b13799-bin-ubuntu-x64.tar.gz"
        );
        assert_eq!(p["requires_actual_cuda_probe"], false);
        h.os = "windows";
        let p = hardware_plan(&h, PlanOwner::Auto)?;
        assert_eq!(p["archive_bytes"], 27_821_529_u64);
        Ok(())
    }

    #[test]
    fn engine_plan_respects_owner_and_ambiguous_or_unavailable_devices() -> Result<()> {
        let mut h = observed_hardware("windows", "x86_64");
        let p = hardware_plan(&h, PlanOwner::Explicit(Backend::Cpu))?;
        assert_eq!(p["candidate_backend"], "cpu");
        assert_eq!(p["reason"], "owner_selected");
        let p = hardware_plan(&h, PlanOwner::Disabled)?;
        assert!(p["candidate_backend"].is_null());
        assert!(p["archives"].as_array().unwrap().is_empty());
        assert_eq!(p["reason"], "owner_disabled");
        h.gpu_visibility_filtered = true;
        assert_eq!(
            hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
            "cpu"
        );
        let p = hardware_plan(&h, PlanOwner::Explicit(Backend::Cuda13))?;
        assert_eq!(p["candidate_backend"], "cuda13");
        assert_eq!(p["requires_actual_cuda_probe"], true);
        h.gpu_visibility_filtered = false;
        h.gpus.push(h.gpus[0].clone());
        assert_eq!(
            hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
            "cpu"
        );
        h.gpus.pop();
        h.gpus[0].mig_mode = "Enabled".into();
        assert_eq!(
            hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
            "cpu"
        );
        h.gpus[0].mig_mode = "[N/A]".into();
        h.gpus[0].compute_capability = "7.0".into();
        assert_eq!(
            hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
            "cpu"
        );
        h.gpus[0].compute_capability = "8.6".into();
        for version in ["619.99", "580.95.05", "621.bad", "", "621"] {
            h.gpus[0].driver = version.into();
            assert_eq!(
                hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
                "cpu"
            );
        }
        h.gpus[0].driver = "620.01".into();
        assert_eq!(
            hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
            "cuda13"
        );
        h.gpus[0].driver = "621.24".into();
        h.gpu_observation = "nvidia-smi-unavailable";
        assert_eq!(
            hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
            "cpu"
        );
        for (os, architecture) in [
            ("linux", "aarch64"),
            ("macos", "aarch64"),
            ("windows", "aarch64"),
        ] {
            h.os = os;
            h.architecture = architecture;
            let p = hardware_plan(&h, PlanOwner::Explicit(Backend::Cuda13))?;
            assert!(p["candidate_backend"].is_null());
            assert_eq!(p["reason"], "no_pinned_official_bundle_for_platform");
            assert!(p["pinned_backends"].as_array().unwrap().is_empty());
        }
        Ok(())
    }

    #[test]
    fn vulkan_is_explicit_windows_only_and_requires_probe() -> Result<()> {
        let mut h = observed_hardware("windows", "x86_64");
        let plan = hardware_plan(&h, PlanOwner::Explicit(Backend::Vulkan))?;
        assert_eq!(plan["candidate_backend"], "vulkan");
        assert_eq!(plan["requires_actual_vulkan_probe"], true);
        assert_eq!(plan["requires_actual_cuda_probe"], false);
        assert_eq!(plan["archive_bytes"], 31_226_193_u64);
        assert_eq!(
            plan["archives"][0]["sha256"],
            "beb10e8a3fc3319606796edf76b3d0798a97619b5e78a48014bd33037d1eec5b"
        );
        assert_eq!(
            Selection::for_platform("windows", "x86_64", Backend::Vulkan)?
                .record
                .entries
                .len(),
            53
        );
        assert_eq!(
            hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
            "cuda13"
        );
        h.gpus.clear();
        assert_eq!(
            hardware_plan(&h, PlanOwner::Auto)?["candidate_backend"],
            "cpu"
        );
        h.os = "linux";
        let no = hardware_plan(&h, PlanOwner::Explicit(Backend::Vulkan))?;
        assert!(no["candidate_backend"].is_null());
        assert!(no["archives"].as_array().unwrap().is_empty());
        assert!(Selection::for_platform("linux", "x86_64", Backend::Vulkan).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires pinned original Windows Vulkan archive; verifies ZIP bytes only"]
    fn windows_vulkan_official_zip_installs_and_detects_tampering() -> Result<()> {
        let archive = PathBuf::from(
            std::env::var_os("BURNCLOUD_TEST_VULKAN_ARCHIVE_DIR")
                .context("supply original archive dir")?,
        );
        let root = tempfile::tempdir_in(&archive)?;
        let dest = root.path().join("vulkan");
        let selection = || Selection::for_platform("windows", "x86_64", Backend::Vulkan);
        install(selection()?, Backend::Vulkan, &dest, &archive)?;
        VerifiedBundle::verify(&dest, selection()?.record, Backend::Vulkan)?;
        assert!(
            VerifiedBundle::verify(
                &dest,
                Selection::for_platform("windows", "x86_64", Backend::Cpu)?.record,
                Backend::Cpu
            )
            .is_err()
        );
        fs::write(dest.join("ggml-vulkan.dll"), b"altered")?;
        assert!(VerifiedBundle::verify(&dest, selection()?.record, Backend::Vulkan).is_err());
        Ok(())
    }

    #[test]
    fn browser_source_registration_respects_owner_backend_and_explicit_file() {
        for backend in [Backend::Cpu, Backend::Cuda13, Backend::Vulkan] {
            assert!(browser_registration_allowed(
                PlanOwner::Auto,
                backend,
                false
            ));
            assert!(!browser_registration_allowed(
                PlanOwner::Auto,
                backend,
                true
            ));
            assert!(!browser_registration_allowed(
                PlanOwner::Disabled,
                backend,
                false
            ));
            assert!(browser_registration_allowed(
                PlanOwner::Explicit(backend),
                backend,
                false
            ));
            assert!(!browser_registration_allowed(
                PlanOwner::Explicit(backend),
                backend,
                true
            ));
            for other in [Backend::Cpu, Backend::Cuda13, Backend::Vulkan] {
                if backend != other {
                    assert!(!browser_registration_allowed(
                        PlanOwner::Explicit(other),
                        backend,
                        false
                    ));
                }
            }
        }
    }

    #[test]
    fn graphical_plan_respects_effective_backend_and_off_without_paths() -> Result<()> {
        let mut h = observed_hardware("windows", "x86_64");
        let auto = ui_plan_for(&h, PlanOwner::Auto, None)?;
        assert_eq!(auto["candidate_backend"], "cuda13");
        assert_eq!(auto["choices"].as_array().unwrap().len(), 3);
        assert_eq!(auto["choices"][2]["backend"], "vulkan");
        assert_eq!(auto["choices"][2]["archive_bytes"], 31_226_193);
        let running = ui_plan_for(&h, PlanOwner::Auto, Some("cpu"))?;
        assert_eq!(running["candidate_backend"], "cpu");
        assert_eq!(running["running_backend"], "cpu");
        let locked = ui_plan_for(&h, PlanOwner::Explicit(Backend::Vulkan), None)?;
        assert_eq!(locked["owner_locked"], true);
        assert_eq!(locked["choices"].as_array().unwrap().len(), 1);
        let off = ui_plan_for(&h, PlanOwner::Disabled, None)?;
        assert_eq!(off["status"], "owner_disabled");
        assert!(off["candidate_backend"].is_null());
        assert!(off["choices"].as_array().unwrap().is_empty());
        h.os = "linux";
        let linux = ui_plan_for(&h, PlanOwner::Auto, None)?;
        assert_eq!(linux["choices"].as_array().unwrap().len(), 2);
        h.architecture = "aarch64";
        assert_eq!(
            ui_plan_for(&h, PlanOwner::Auto, None)?["status"],
            "unsupported"
        );
        assert!(ui_plan_for(&h, PlanOwner::Auto, Some("unknown")).is_err());
        Ok(())
    }

    #[test]
    fn fresh_engine_requires_peer_or_explicit_offline_archive() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for backend in [Backend::Cpu, Backend::Cuda13] {
            let path = temp.path().join(backend.label());
            let error = ensure_installed(backend, &path, None)
                .err()
                .context("missing refusal")?;
            assert!(error.to_string().contains("P2P source required"));
            assert!(!path.exists());
        }
        Ok(())
    }

    #[test]
    fn peer_source_config_is_explicit_and_never_overrides_owner_policy() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("tickets.txt");
        let cache = temp.path().join("cache");
        let selected = resolve_peer_source(
            PeerOptions::default(),
            None,
            Backend::Cpu,
            Some(file.clone().into_os_string()),
            Some(cache.clone().into_os_string()),
            Some("direct".into()),
            true,
        )?
        .unwrap();
        assert_eq!(selected.ticket_file, file);
        assert_eq!(selected.cache_dir, cache);
        assert!(!selected.relay);
        assert!(
            resolve_peer_source(
                PeerOptions {
                    peer_relay: true,
                    ..Default::default()
                },
                None,
                Backend::Cpu,
                Some(file.clone().into_os_string()),
                Some(cache.clone().into_os_string()),
                Some("direct".into()),
                true,
            )
            .is_err()
        );
        assert!(
            resolve_peer_source(
                PeerOptions {
                    peer_ticket_file: Some(temp.path().join("other")),
                    ..Default::default()
                },
                None,
                Backend::Cpu,
                Some(file.clone().into_os_string()),
                None,
                None,
                true,
            )
            .is_err()
        );
        assert!(
            resolve_peer_source(
                PeerOptions::default(),
                Some(temp.path()),
                Backend::Cpu,
                Some(file.clone().into_os_string()),
                Some(cache.clone().into_os_string()),
                Some("relay".into()),
                true,
            )?
            .is_none()
        );
        assert!(
            resolve_peer_source(
                PeerOptions::default(),
                None,
                Backend::Cpu,
                None,
                None,
                None,
                true
            )?
            .is_none()
        );
        assert!(
            resolve_peer_source(
                PeerOptions {
                    peer_cache_dir: Some(cache),
                    ..Default::default()
                },
                None,
                Backend::Cpu,
                None,
                None,
                None,
                true,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn installed_engine_accepts_valid_unused_acquisition_settings_without_ticket() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cache = temp.path().join("cache");
        for policy in [None, Some("direct"), Some("relay")] {
            assert!(
                resolve_peer_source(
                    PeerOptions::default(),
                    None,
                    Backend::Cpu,
                    None,
                    Some(cache.clone().into_os_string()),
                    policy.map(Into::into),
                    false
                )?
                .is_none()
            );
            assert!(
                resolve_peer_source(
                    PeerOptions::default(),
                    None,
                    Backend::Cpu,
                    None,
                    Some(cache.clone().into_os_string()),
                    policy.map(Into::into),
                    true
                )
                .is_err()
            );
        }
        assert!(
            resolve_peer_source(
                PeerOptions {
                    peer_cache_dir: Some(cache.clone()),
                    peer_relay: true,
                    ..Default::default()
                },
                None,
                Backend::Cpu,
                None,
                None,
                None,
                false
            )?
            .is_none()
        );
        assert!(
            resolve_peer_source(
                PeerOptions {
                    peer_relay: true,
                    ..Default::default()
                },
                None,
                Backend::Cpu,
                None,
                None,
                Some("direct".into()),
                false
            )
            .is_err()
        );
        assert!(
            resolve_peer_source(
                PeerOptions::default(),
                None,
                Backend::Cpu,
                None,
                Some(cache.clone().into_os_string()),
                Some("invalid".into()),
                false
            )
            .is_err()
        );
        assert!(
            resolve_peer_source(
                PeerOptions::default(),
                None,
                Backend::Cpu,
                None,
                Some("relative-cache".into()),
                None,
                false
            )
            .is_err()
        );
        assert!(
            resolve_peer_source(
                PeerOptions {
                    peer_cache_dir: Some(temp.path().join("other")),
                    ..Default::default()
                },
                None,
                Backend::Cpu,
                None,
                Some(cache.into_os_string()),
                None,
                false
            )
            .is_err()
        );
        assert!(!temp.path().join("cache").exists());
        Ok(())
    }

    #[test]
    fn combined_service_respects_explicit_owner_configuration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("selected");
        let other = temp.path().join("other");
        let config = Some(root.clone().into_os_string());
        assert_eq!(
            resolve_serve_destination(None, Backend::Cpu, config.clone(), Some(Backend::Cpu))?,
            root
        );
        assert_eq!(
            resolve_serve_destination(Some(root.clone()), Backend::Cpu, config.clone(), None)?,
            root
        );
        assert!(
            resolve_serve_destination(Some(other), Backend::Cpu, config.clone(), None).is_err()
        );
        assert!(
            resolve_serve_destination(None, Backend::Cuda13, config.clone(), Some(Backend::Cpu))
                .is_err()
        );
        assert!(resolve_serve_destination(None, Backend::Cpu, Some("off".into()), None).is_err());
        assert!(!root.exists(), "read-only selection mutated local paths");
        Ok(())
    }
    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires official pinned local Linux CPU archive; never downloads"]
    fn installation_from_exact_official_archive_is_atomic() -> Result<()> {
        let root = tempfile::tempdir()?;
        let archive = PathBuf::from(
            std::env::var_os("BURNCLOUD_TEST_OFFICIAL_ARCHIVE_DIR")
                .context("supply official archive dir")?,
        );
        let dest = root.path().join("engine");
        let selection = Selection::current(Backend::Cpu)?;
        let staged = prepare_install(selection, Backend::Cpu, &dest, &archive)?;
        assert!(!dest.exists());
        staged.publish()?;
        VerifiedBundle::verify(
            &dest,
            Selection::current(Backend::Cpu)?.record,
            Backend::Cpu,
        )?;
        let selection = Selection::current(Backend::Cpu)?;
        assert!(install(selection, Backend::Cpu, &dest, &archive).is_err());
        let missing = root.path().join("bad");
        let selection = Selection::current(Backend::Cpu)?;
        assert!(install(selection, Backend::Cpu, &missing, root.path()).is_err());
        assert!(!missing.exists());
        Ok(())
    }
    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires pinned original Linux CUDA 13.5 archives; validates bytes, not GPU"]
    fn linux_cuda_archive_and_runtime_are_installed_as_exact_bundle() -> Result<()> {
        let archive = PathBuf::from(
            std::env::var_os("BURNCLOUD_TEST_CUDA_ARCHIVE_DIR")
                .context("supply official CUDA archive dir")?,
        );
        let root = tempfile::tempdir_in(&archive)?;
        let dest = root.path().join("engine");
        let selection = Selection::current(Backend::Cuda13)?;
        install(selection, Backend::Cuda13, &dest, &archive)?;
        VerifiedBundle::verify(
            &dest,
            Selection::current(Backend::Cuda13)?.record,
            Backend::Cuda13,
        )?;
        Ok(())
    }
    #[test]
    #[ignore = "requires pinned original Windows CPU and CUDA13 archives; verifies ZIP bytes only"]
    fn windows_official_zip_layouts_are_installed_without_execution() -> Result<()> {
        let archive = PathBuf::from(
            std::env::var_os("BURNCLOUD_TEST_WINDOWS_ARCHIVE_DIR")
                .context("supply official Windows archive dir")?,
        );
        let root = tempfile::tempdir_in(&archive)?;
        for backend in [Backend::Cpu, Backend::Cuda13] {
            let dest = root.path().join(backend.label());
            let selection = Selection::for_platform("windows", "x86_64", backend)?;
            install(selection, backend, &dest, &archive)?;
            VerifiedBundle::verify(
                &dest,
                Selection::for_platform("windows", "x86_64", backend)?.record,
                backend,
            )?;
        }
        Ok(())
    }
}
