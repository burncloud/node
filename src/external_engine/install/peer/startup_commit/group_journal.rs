//! Read-only, root-scoped group index. This layer protects the fixed alias
//! and retained bytes but never activates a group-backed model.
use super::existing_lock::{ExistingGenerationLock, ExistingLockIdentity};
use super::{
    GROUP_HEADER, GROUP_MARKER, GroupRecord, MAX_MARKER_BYTES, Record, committed_generations,
    hex_digest, marker_bytes, open_private_file, open_startup_directory, read_record,
    selection_path,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

mod group_snapshot;
mod refusal_witness;
mod sealed_manifest;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AliasState {
    Ordinary,
    Protected,
    Uncertain,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Disposition {
    pub(crate) alias: AliasState,
    pub(crate) retain_fixed_weight: bool,
    unresolved: bool,
}
impl Disposition {
    fn empty() -> Self {
        Self {
            alias: AliasState::Ordinary,
            retain_fixed_weight: false,
            unresolved: false,
        }
    }
    fn uncertain(&mut self) {
        self.unresolved = true;
        if self.alias != AliasState::Protected {
            self.alias = AliasState::Uncertain;
        }
        self.retain_fixed_weight = true;
    }
    fn protect(&mut self) {
        self.alias = AliasState::Protected;
        self.retain_fixed_weight = true;
    }
}

type FileObservation = Option<std::result::Result<[u8; 32], ()>>;
type ChoiceObservation = (FileObservation, FileObservation);

type GroupEvidence = (u64, [u8; 32], String);

#[derive(Eq, PartialEq)]
struct GenerationObservation {
    disposition: Disposition,
    choices: Vec<ChoiceObservation>,
    legacy: Option<(u64, String)>,
    group: Option<GroupEvidence>,
}

impl Default for GenerationObservation {
    fn default() -> Self {
        Self {
            disposition: Disposition::empty(),
            choices: Vec::new(),
            legacy: None,
            group: None,
        }
    }
}

#[derive(Eq, PartialEq)]
struct JournalObservation {
    generations: GenerationObservation,
    root_identity: String,
    journal: Option<(String, (u64, Option<u64>))>,
    witnesses: refusal_witness::WitnessIndex,
}

/// A prepared ordinary response binds its exact owner evidence to each poll.
pub(crate) struct OrdinaryForwardEpoch {
    journal: GroupJournal,
    observation: JournalObservation,
    lock_identity: ExistingLockIdentity,
    raw_association: bool,
}
impl OrdinaryForwardEpoch {
    pub(crate) fn authorize<T>(&self, submit: impl FnOnce() -> T) -> Result<T> {
        let journal = &self.journal;
        let guard = journal.open_forward_directory()?;
        let lock = ExistingGenerationLock::open(&guard)?;
        ensure!(
            lock.identity() == self.lock_identity && journal.scan_once()? == self.observation,
            "ordinary forwarding owner generation changed"
        );
        self.observation
            .require_ordinary_forward(self.raw_association)?;
        lock.verify(&guard)?;
        Ok(submit())
    }
}
impl JournalObservation {
    fn require_ordinary_forward(&self, raw_association: bool) -> Result<()> {
        let disposition = self.generations.disposition;
        ensure!(
            disposition.alias == AliasState::Ordinary
                && (!raw_association || !disposition.retain_fixed_weight),
            "ordinary forwarding owner generation protected"
        );
        Ok(())
    }
}

/// A typed, root-bound read observation, never permission to run a group.
pub(crate) struct RootStartupChoice {
    observation: JournalObservation,
    #[cfg(windows)]
    journal: GroupJournal,
}

impl RootStartupChoice {
    pub(crate) fn ordinary_label(self) -> Result<Option<String>> {
        #[cfg(windows)]
        if self.observation.generations.group.is_some() {
            let _snapshot =
                group_snapshot::VerifiedGroupSnapshot::open(&self.journal, self.observation)?;
            return Err(super::GroupReadersUnavailable.into());
        }
        ensure!(
            self.observation.generations.disposition.alias == AliasState::Ordinary
                && self.observation.generations.group.is_none(),
            super::GroupReadersUnavailable
        );
        Ok(self.observation.generations.legacy.map(|(_, label)| label))
    }
}

fn file_observation(raw: Option<&Result<Vec<u8>>>) -> FileObservation {
    raw.map(|file| {
        file.as_ref()
            .map(|bytes| Sha256::digest(bytes).into())
            .map_err(|_| ())
    })
}

#[derive(Clone)]
pub(crate) struct GroupJournal(Arc<GroupBinding>);

struct GroupBinding {
    choices: Option<PathBuf>,
    owner_home: Option<(PathBuf, String)>,
    model_root: PathBuf,
    model_root_identity: Option<String>,
}

impl GroupJournal {
    #[cfg(windows)]
    pub(crate) fn for_store(root: &Path) -> Self {
        let home = std::env::home_dir()
            .and_then(|path| root_identity(&path).ok().map(|identity| (path, identity)));
        Self(Arc::new(GroupBinding {
            choices: home
                .as_ref()
                .map(|(home, _)| home.join(".burncloud").join("engine-startup")),
            owner_home: home,
            model_root: root.to_path_buf(),
            model_root_identity: root_identity(root).ok(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn fixture(choices: &Path, root: &Path) -> Self {
        let home = choices.parent().and_then(|path| {
            root_identity(path)
                .ok()
                .map(|identity| (path.to_path_buf(), identity))
        });
        Self(Arc::new(GroupBinding {
            choices: Some(choices.to_path_buf()),
            owner_home: home,
            model_root: root.to_path_buf(),
            model_root_identity: root_identity(root).ok(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn missing_owner_fixture(root: &Path) -> Self {
        Self(Arc::new(GroupBinding {
            choices: None,
            owner_home: None,
            model_root: root.to_path_buf(),
            model_root_identity: root_identity(root).ok(),
        }))
    }

    fn verify_home(&self) -> Result<()> {
        let (path, expected) = self
            .0
            .owner_home
            .as_ref()
            .context("owner home identity unavailable")?;
        ensure!(
            root_identity(path)? == *expected,
            "owner home identity changed"
        );
        Ok(())
    }

    fn open_forward_directory(&self) -> Result<super::StartupDirectory> {
        self.verify_home()?;
        let choices = self
            .0
            .choices
            .as_ref()
            .context("owner startup journal unavailable")?;
        open_startup_directory(choices, false)
    }
    pub(crate) fn ordinary_forward_epoch(
        &self,
        raw_association: bool,
    ) -> Result<OrdinaryForwardEpoch> {
        let guard = self.open_forward_directory()?;
        let lock = ExistingGenerationLock::open(&guard)?;
        let observation = self.scan_once()?;
        observation.require_ordinary_forward(raw_association)?;
        ensure!(
            self.scan_once()? == observation,
            "ordinary forwarding observation changed"
        );
        lock.verify(&guard)?;
        Ok(OrdinaryForwardEpoch {
            journal: self.clone(),
            observation,
            lock_identity: lock.identity(),
            raw_association,
        })
    }

    pub(crate) fn inspect(&self) -> Disposition {
        self.scan().unwrap_or_else(|_| {
            let mut result = Disposition::empty();
            result.uncertain();
            result
        })
    }

    fn scan(&self) -> Result<Disposition> {
        Ok(self.scan_observing(|| Ok(()))?.generations.disposition)
    }

    fn scan_observing(
        &self,
        before_recheck: impl FnOnce() -> Result<()>,
    ) -> Result<JournalObservation> {
        let observation = self.scan_once()?;
        before_recheck()?;
        ensure!(
            self.scan_once()? == observation,
            "owner journal or model root changed during group inspection"
        );
        Ok(observation)
    }

    pub(crate) fn startup_choice(&self) -> Result<RootStartupChoice> {
        let observation = self.scan_observing(|| Ok(()))?;
        Ok(RootStartupChoice {
            observation,
            #[cfg(windows)]
            journal: self.clone(),
        })
    }

    fn scan_once(&self) -> Result<JournalObservation> {
        self.verify_home()?;
        let root_id = self
            .0
            .model_root_identity
            .as_ref()
            .context("model root identity unavailable")?;
        self.verify_observation_root(root_id)?;
        let choices = self
            .0
            .choices
            .as_ref()
            .context("owner startup journal unavailable")?;
        let mut observation = JournalObservation {
            generations: GenerationObservation::default(),
            root_identity: root_id.clone(),
            journal: None,
            witnesses: refusal_witness::WitnessIndex::default(),
        };
        if !present(choices)? {
            ensure!(
                !refusal_witness::present(&self.0.model_root)?
                    && !sealed_manifest::present(&self.0.model_root)?,
                "group state remains without owner journal"
            );
            self.verify_observation_root(&observation.root_identity)?;
            ensure!(
                !present(choices)?,
                "owner journal appeared during group inspection"
            );
            return Ok(observation);
        }
        let guard = open_startup_directory(choices, false)?;
        let journal_id = root_identity(&guard.path)?;
        let (_, owner_id) = self
            .0
            .owner_home
            .as_ref()
            .context("owner home identity unavailable")?;
        observation.witnesses =
            refusal_witness::WitnessIndex::read(&self.0.model_root, owner_id, &guard.path)?;
        let bounds = committed_generations(&guard.path, "choice-", "record")?;
        ensure!(bounds.0 <= 1024, "group journal generation bound exceeded");
        observation.generations = self.scan_generations(
            &guard.path,
            bounds.0,
            &observation.root_identity,
            observation.witnesses.clone(),
        )?;
        ensure!(
            root_identity(&guard.path)? == journal_id
                && committed_generations(&guard.path, "choice-", "record")? == bounds,
            "owner journal changed during group inspection"
        );
        observation.journal = Some((journal_id, bounds));
        self.verify_observation_root(&observation.root_identity)?;
        Ok(observation)
    }

    fn verify_observation_root(&self, expected: &str) -> Result<()> {
        self.verify_home()?;
        ensure!(
            root_identity(&self.0.model_root)? == expected,
            "model root changed during group inspection"
        );
        Ok(())
    }

    fn scan_generations(
        &self,
        choices: &Path,
        highest: u64,
        root_id: &str,
        mut witnesses: refusal_witness::WitnessIndex,
    ) -> Result<GenerationObservation> {
        let mut observation = GenerationObservation::default();
        let mut unresolved_legacy = false;
        for generation in 1..=highest {
            let record_path = selection_path(choices, generation, "record");
            let marker_path = selection_path(choices, generation, "commit");
            let record = present(&record_path)?.then(|| read_record(choices, generation));
            let marker = present(&marker_path)?.then(|| read_marker(&marker_path));
            observation.choices.push((
                file_observation(record.as_ref()),
                file_observation(marker.as_ref()),
            ));
            let bound_marker = witnesses.observe(
                generation,
                record
                    .as_ref()
                    .and_then(|record| record.as_ref().ok())
                    .map(Vec::as_slice),
                marker
                    .as_ref()
                    .and_then(|marker| marker.as_ref().ok())
                    .map(Vec::as_slice),
                Some(root_id),
            );
            match (record, marker) {
                (None, None) => {}
                (Some(Ok(bytes)), None) => match Record::decode(&bytes) {
                    Ok(Record::Legacy(_)) => {}
                    Ok(Record::Group(group)) => {
                        if root_id == group.store_identity {
                            observation.disposition.retain_fixed_weight = true;
                        }
                    }
                    Err(_) => observation.disposition.retain_fixed_weight = true,
                },
                (Some(Err(_)), None) => observation.disposition.retain_fixed_weight = true,
                (record, Some(marker)) => {
                    let record = record.and_then(Result::ok);
                    let marker = marker.ok();
                    if let (Some(bytes), Some(marker)) = (record.as_deref(), marker.as_deref())
                        && !marker.starts_with(GROUP_MARKER)
                        && let Ok(Record::Legacy(label)) = Record::decode(bytes)
                    {
                        unresolved_legacy =
                            !marker_bytes(bytes).is_ok_and(|expected| expected == marker);
                        if !unresolved_legacy {
                            observation.legacy = Some((generation, label));
                        }
                    } else if classify_commit(
                        record.as_deref(),
                        marker.as_deref(),
                        Some(root_id),
                        &self.0.model_root,
                        bound_marker,
                        &mut observation.disposition,
                    ) {
                        let bytes = record.as_deref().context("verified group record missing")?;
                        observation.group =
                            Some((generation, Sha256::digest(bytes).into(), root_id.to_owned()));
                    }
                }
            }
        }
        if unresolved_legacy {
            observation.disposition.uncertain();
        }
        if !witnesses.all_matched() {
            observation.disposition.alias = AliasState::Uncertain;
            observation.disposition.unresolved = true;
            observation.disposition.retain_fixed_weight = true;
        }
        if observation.disposition.unresolved {
            observation.group = None;
        }
        Ok(observation)
    }
}

fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn read_marker(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_private_file(path)?
        .take(MAX_MARKER_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_MARKER_BYTES,
        "group marker exceeds bound"
    );
    Ok(bytes)
}

fn decoded_group(bytes: &[u8]) -> Option<Box<GroupRecord>> {
    match Record::decode(bytes).ok()? {
        Record::Group(group) => Some(group),
        Record::Legacy(_) => None,
    }
}

fn marker_root(marker: &[u8]) -> Option<&str> {
    let body = std::str::from_utf8(marker.strip_prefix(GROUP_MARKER)?).ok()?;
    let (root, tail) = body.split_once('\n')?;
    let hash = tail.strip_suffix('\n')?;
    (hex_digest(root) && hex_digest(hash)).then_some(root)
}

fn classify_commit(
    record: Option<&[u8]>,
    marker: Option<&[u8]>,
    root: Option<&str>,
    model_root: &Path,
    witnessed: bool,
    result: &mut Disposition,
) -> bool {
    let group_record = record.is_some_and(|b| b.starts_with(GROUP_HEADER));
    let group_marker = marker.is_some_and(|b| b.starts_with(GROUP_MARKER));
    let group = record.and_then(decoded_group);
    let marker_id = marker.and_then(marker_root);
    if !group_record && !group_marker {
        result.uncertain();
        return false;
    }
    if let (Some(group), Some(bytes), Some(marker)) = (&group, record, marker)
        && marker_bytes(bytes).is_ok_and(|expected| expected == marker)
        && marker_id == Some(group.store_identity.as_str())
    {
        match root {
            Some(id) if id == group.store_identity => {
                if witnessed && sealed_manifest::read(model_root, group).is_ok() {
                    result.protect();
                    return true;
                }
                result.uncertain();
            }
            Some(_) => {}
            None => result.uncertain(),
        }
        return false;
    }
    let record_id = group.as_ref().map(|g| g.store_identity.as_str());
    if root.is_some() && root == record_id {
        result.uncertain();
        result.protect();
    } else {
        result.uncertain();
    }
    false
}

fn root_identity(path: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        crate::store::worker_hold::model_root_identity(path)
    }
    #[cfg(all(unix, test))]
    {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        let path = path.canonicalize()?;
        let meta = fs::symlink_metadata(&path)?;
        ensure!(meta.is_dir(), "fixture model root missing");
        let mut hash = Sha256::new();
        hash.update(b"burncloud/model-store/v2\0");
        hash.update(meta.dev().to_le_bytes());
        hash.update(meta.ino().to_le_bytes());
        hash.update(path.as_os_str().as_bytes());
        Ok(hex::encode(hash.finalize()))
    }
}

#[cfg(test)]
fn group_fixture_record(root: &Path) -> Result<(GroupRecord, crate::store::Model)> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let selection = super::super::super::Selection::for_platform(
        "windows",
        "x86_64",
        super::super::super::Backend::Cuda13,
    )?;
    let profile = crate::hardware::profile("qwen3-4b").context("fixed model fixture")?;
    let manifest = crate::store::Model {
        name: crate::store::FIXED_ALIAS.into(),
        digest: format!("sha256:{}", profile.sha256),
        size: profile.bytes,
        parameters: serde_json::json!({}),
        ..crate::store::Model::default()
    };
    let group = GroupRecord {
        store_identity: root_identity(root)?,
        manifest_sha256: sealed_manifest::canonical_digest(&manifest)?,
        weight_digest: format!("sha256:{}", profile.sha256),
        weight_bytes: profile.bytes,
        archive_sha256: selection
            .assets
            .iter()
            .map(|a| a.sha256.clone())
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| anyhow::anyhow!("fixed archive count"))?,
        piece_tables: std::array::from_fn(|i| format!("sha256:{}", (i + 3).to_string().repeat(64))),
        authority_generation: 1,
        activation_id: "a".repeat(64),
        verified_receipt_digest: URL_SAFE_NO_PAD.encode([0x42; 32]),
    };
    Ok((group, manifest))
}

#[cfg(test)]
fn fixture_next_generation(choices: &Path) -> Result<u64> {
    let (highest, _) = committed_generations(choices, "choice-", "record")?;
    ensure!(highest < 1024, "fixture group generation bound exceeded");
    Ok(highest + 1)
}

#[cfg(test)]
fn witness_only_fixture(choices: &Path, root: &Path) -> Result<()> {
    let (group, _) = group_fixture_record(root)?;
    let guard = super::private_dir(choices)?;
    let _lock = super::GenerationLock::open(&guard)?;
    let generation = fixture_next_generation(&guard.path)?;
    refusal_witness::stage(
        root,
        choices.parent().context("fixture owner home")?,
        &guard.path,
        generation,
        &group.encode()?,
    )
}

#[cfg(test)]
fn witnessed_group_fixture(choices: &Path, root: &Path, publish: bool) -> Result<u64> {
    let (group, manifest) = group_fixture_record(root)?;
    let guard = super::private_dir(choices)?;
    let lock = super::GenerationLock::open(&guard)?;
    let bytes = group.encode()?;
    let generation = fixture_next_generation(&guard.path)?;
    refusal_witness::stage(
        root,
        choices.parent().context("fixture owner home")?,
        &guard.path,
        generation,
        &bytes,
    )?;
    ensure!(
        sealed_manifest::stage(root, &manifest)? == group.manifest_sha256,
        "fixture seal identity changed"
    );
    ensure!(
        lock.reserve(&guard, &bytes)? == generation,
        "fixture generation changed"
    );
    if publish {
        lock.publish(&guard, generation, &bytes)?;
    }
    Ok(generation)
}

#[cfg(test)]
fn publish_fixture_generation(choices: &Path, generation: u64) -> Result<()> {
    let guard = super::private_dir(choices)?;
    let lock = super::GenerationLock::open(&guard)?;
    let bytes = read_record(&guard.path, generation)?;
    lock.publish(&guard, generation, &bytes)
}

#[cfg(test)]
pub(crate) fn group_fixture(choices: &Path, root: &Path, publish: bool) -> Result<u64> {
    if publish {
        return witnessed_group_fixture(choices, root, true);
    }
    let (group, _) = group_fixture_record(root)?;
    let guard = super::private_dir(choices)?;
    let lock = super::GenerationLock::open(&guard)?;
    lock.reserve(&guard, &group.encode()?)
}

#[cfg(test)]
pub(crate) fn damage_marker_fixture(choices: &Path, generation: u64) -> Result<()> {
    use std::io::Write;
    let path = selection_path(choices, generation, "commit");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    file.write_all(b"damaged marker")?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn recovered_legacy_fixture(choices: &Path) -> Result<()> {
    use super::super::{save_startup_selection, startup_selection};
    assert_eq!(save_startup_selection(choices, "cpu")?, 1);
    damage_marker_fixture(choices, 1)?;
    assert!(startup_selection(choices).is_err());
    assert_eq!(save_startup_selection(choices, "default")?, 2);
    assert_eq!(startup_selection(choices)?, Some((2, "default".into())));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::{save_startup_selection, selection_bytes, write_private_new};
    use super::super::{GenerationLock, private_dir};
    use super::*;
    use std::io::Write;

    fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }

    fn assert_disposition(journal: &GroupJournal, alias: AliasState, retain: bool) {
        let result = journal.inspect();
        assert_eq!(result.alias, alias);
        assert_eq!(result.retain_fixed_weight, retain);
    }

    fn journal_fixture() -> Result<(tempfile::TempDir, PathBuf, PathBuf, PathBuf)> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let choices = root.join("engine-startup");
        let a = root.join("a");
        let b = root.join("b");
        fs::create_dir(&a)?;
        fs::create_dir(&b)?;
        Ok((temp, choices, a, b))
    }

    #[test]
    fn typed_root_snapshot_keeps_only_complete_same_root_generation_evidence() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        assert_eq!(ja.startup_choice()?.ordinary_label()?, None);
        assert_eq!(save_startup_selection(&choices, "cpu")?, 1);
        let generation = group_fixture(&choices, &a, true)?;
        let evidence = ja.startup_choice()?.observation.generations.group;
        let expected = Sha256::digest(read_record(&choices, generation)?).into();
        assert_eq!(evidence, Some((generation, expected, root_identity(&a)?)));
        assert!(ja.startup_choice()?.ordinary_label().is_err());
        assert_eq!(
            jb.startup_choice()?.ordinary_label()?.as_deref(),
            Some("cpu")
        );
        assert!(jb.startup_choice()?.observation.generations.group.is_none());
        damage_marker_fixture(&choices, generation)?;
        assert!(ja.startup_choice()?.observation.generations.group.is_none());
        assert!(ja.startup_choice()?.ordinary_label().is_err());
        assert!(jb.startup_choice()?.ordinary_label().is_err());
        Ok(())
    }

    #[test]
    fn ordinary_forward_epoch_near_generation_limit_and_owner_lock_release() -> Result<()> {
        use std::{cell::Cell, time::Instant};
        let (_temp, choices, a, _b) = journal_fixture()?;
        let journal = GroupJournal::fixture(&choices, &a);
        assert!(journal.ordinary_forward_epoch(false).is_err());
        assert!(!choices.exists());
        let guard = super::super::private_dir(&choices)?;
        let start = Instant::now();
        let lock = super::super::GenerationLock::open(&guard)?;
        let cpu = selection_bytes("cpu");
        let vulkan = selection_bytes("vulkan");
        for expected in 1..=1022 {
            let bytes = if expected % 2 == 0 { &cpu } else { &vulkan };
            let generation = lock.reserve(&guard, bytes)?;
            assert_eq!(generation, expected);
            lock.publish(&guard, generation, bytes)?;
        }
        drop(lock);
        let prepared_ms = start.elapsed().as_millis();
        let called = Cell::new(false);
        for highest in 1022..=1024 {
            let before = Instant::now();
            let epoch = journal.ordinary_forward_epoch(false)?;
            let snapshot_ms = before.elapsed().as_millis();
            let before = Instant::now();
            let poll_result = epoch.authorize(|| {
                called.set(true);
                // Test the real existing lock while a synchronous observer
                // is admitted, then release it even for a Pending result.
                assert!(super::super::GenerationLock::open(&guard).is_err());
                std::task::Poll::<()>::Pending
            })?;
            assert!(poll_result.is_pending() && called.get());
            let poll_ms = before.elapsed().as_millis();
            let lock = super::super::GenerationLock::open(&guard)?;
            if highest < 1024 {
                let bytes = if highest % 2 == 0 { &vulkan } else { &cpu };
                let generation = lock.reserve(&guard, bytes)?;
                assert_eq!(generation, highest + 1);
                lock.publish(&guard, generation, bytes)?;
            } else {
                assert!(lock.reserve(&guard, &cpu).is_err());
            }
            drop(lock);
            called.set(false);
            if highest < 1024 {
                assert!(epoch.authorize(|| called.set(true)).is_err());
                assert!(!called.get());
            } else {
                epoch.authorize(|| called.set(true))?;
                assert!(called.get());
            }
            eprintln!(
                "ordinary owner at generation {highest}: fixture_ms={prepared_ms} snapshot_ms={snapshot_ms} synchronous_poll_ms={poll_ms}"
            );
        }
        assert_eq!(fs::read(selection_path(&choices, 1, "record"))?, vulkan);
        assert_eq!(fs::read(selection_path(&choices, 1024, "record"))?, cpu);
        Ok(())
    }

    #[test]
    fn observation_rejects_real_journal_generation_and_same_generation_byte_changes() -> Result<()>
    {
        let (_temp, choices, a, b) = journal_fixture()?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        assert_disposition(&ja, AliasState::Ordinary, false);
        assert!(
            ja.scan_observing(|| {
                save_startup_selection(&choices, "cpu")?;
                Ok(())
            })
            .is_err()
        );
        assert_disposition(&ja, AliasState::Ordinary, false);
        let original = fs::read(selection_path(&choices, 1, "record"))?;
        assert!(
            ja.scan_observing(|| {
                let alternate = selection_bytes("vulkan");
                replace(&selection_path(&choices, 1, "record"), &alternate)?;
                replace(
                    &selection_path(&choices, 1, "commit"),
                    &marker_bytes(&alternate)?,
                )?;
                Ok(())
            })
            .is_err()
        );
        assert_ne!(fs::read(selection_path(&choices, 1, "record"))?, original);
        assert_disposition(&ja, AliasState::Ordinary, false);
        assert_disposition(&jb, AliasState::Ordinary, false);
        Ok(())
    }

    #[test]
    fn live_model_root_replacement_is_refused_without_affecting_other_root() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        let previous = a.with_file_name("previous-a");
        fs::write(a.join("retained"), b"original data")?;
        assert_disposition(&ja, AliasState::Ordinary, false);
        assert!(
            ja.scan_observing(|| {
                fs::rename(&a, &previous)?;
                assert_disposition(&ja, AliasState::Uncertain, true);
                fs::create_dir(&a)?;
                Ok(())
            })
            .is_err()
        );
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Ordinary, false);
        assert_eq!(fs::read(previous.join("retained"))?, b"original data");
        Ok(())
    }

    #[test]
    fn absent_owner_identity_does_not_prove_ordinary_state() -> Result<()> {
        let (_temp, _choices, a, _b) = journal_fixture()?;
        let journal = GroupJournal::missing_owner_fixture(&a);
        assert_disposition(&journal, AliasState::Uncertain, true);
        Ok(())
    }

    #[test]
    fn replaced_owner_home_is_not_an_empty_verified_journal() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let home = root.join("owner");
        let models = root.join("models");
        fs::create_dir(&home)?;
        fs::create_dir(&models)?;
        let choices = home.join("engine-startup");
        let journal = GroupJournal::fixture(&choices, &models);
        assert_disposition(&journal, AliasState::Ordinary, false);
        save_startup_selection(&choices, "cpu")?;
        assert_disposition(&journal, AliasState::Ordinary, false);
        fs::rename(&home, root.join("previous-owner"))?;
        fs::create_dir(&home)?;
        assert!(!choices.exists());
        assert_disposition(&journal, AliasState::Uncertain, true);
        assert!(root.join("previous-owner").join("engine-startup").exists());
        Ok(())
    }

    #[test]
    fn sealed_manifest_loss_never_releases_group_or_exposes_other_root() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let generation = group_fixture(&choices, &a, true)?;
        let guard = private_dir(&choices)?;
        let record = read_record(&guard.path, generation)?;
        let Record::Group(group) = Record::decode(&record)? else {
            anyhow::bail!("group fixture missing")
        };
        let manifest = a
            .join(".deployment-group-manifests")
            .join(format!("{}.json", &group.manifest_sha256[7..]));
        let original = fs::read(&manifest)?;
        assert_disposition(
            &GroupJournal::fixture(&choices, &a),
            AliasState::Protected,
            true,
        );
        assert_disposition(
            &GroupJournal::fixture(&choices, &b),
            AliasState::Ordinary,
            false,
        );
        replace(&manifest, b"truncated manifest")?;
        assert_disposition(
            &GroupJournal::fixture(&choices, &a),
            AliasState::Uncertain,
            true,
        );
        assert_disposition(
            &GroupJournal::fixture(&choices, &b),
            AliasState::Ordinary,
            false,
        );
        replace(&manifest, &original)?;
        assert_disposition(
            &GroupJournal::fixture(&choices, &a),
            AliasState::Protected,
            true,
        );
        assert!(manifest.exists());
        Ok(())
    }

    #[test]
    fn legacy_choices_are_ordinary_even_with_pending_legacy_records() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        assert_disposition(&ja, AliasState::Ordinary, false);
        assert_eq!(save_startup_selection(&choices, "cpu")?, 1);
        let guard = private_dir(&choices)?;
        let lock = GenerationLock::open(&guard)?;
        lock.reserve(&guard, &selection_bytes("vulkan"))?;
        assert_disposition(&ja, AliasState::Ordinary, false);
        assert_disposition(&jb, AliasState::Ordinary, false);
        drop(lock);
        drop(guard);
        assert_eq!(save_startup_selection(&choices, "default")?, 3);
        assert_disposition(&ja, AliasState::Ordinary, false);
        assert_disposition(&jb, AliasState::Ordinary, false);
        Ok(())
    }

    #[test]
    fn marker_root_spoof_does_not_establish_a_group_in_another_store() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let generation = group_fixture(&choices, &a, true)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        assert_disposition(&ja, AliasState::Protected, true);
        assert_disposition(&jb, AliasState::Ordinary, false);
        let marker_path = selection_path(&choices, generation, "commit");
        let correct = fs::read(&marker_path)?;
        let mut wrong_digest = correct.clone();
        let last = wrong_digest.len() - 2;
        wrong_digest[last] = if wrong_digest[last] == b'0' {
            b'1'
        } else {
            b'0'
        };
        replace(&marker_path, &wrong_digest)?;
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Uncertain, true);
        replace(&marker_path, &correct)?;
        let a_id = root_identity(&a)?;
        let b_id = root_identity(&b)?;
        let spoof = std::str::from_utf8(&correct)?.replace(&a_id, &b_id);
        assert_ne!(spoof.as_bytes(), correct);
        replace(&marker_path, spoof.as_bytes())?;
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Uncertain, true);
        replace(&marker_path, &correct)?;
        assert_disposition(&jb, AliasState::Ordinary, false);

        let record_path = selection_path(&choices, generation, "record");
        replace(&record_path, b"damaged record")?;
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Uncertain, true);
        Ok(())
    }

    #[test]
    fn pending_unknown_record_protects_only_pinned_weight() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let generation = group_fixture(&choices, &a, false)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        assert_disposition(&ja, AliasState::Ordinary, true);
        assert_disposition(&jb, AliasState::Ordinary, false);
        replace(
            &selection_path(&choices, generation, "record"),
            b"interrupted",
        )?;
        assert_disposition(&ja, AliasState::Ordinary, true);
        assert_disposition(&jb, AliasState::Ordinary, true);
        Ok(())
    }

    #[test]
    fn malformed_legacy_marker_and_bounded_journal_refuse_new_alias() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        save_startup_selection(&choices, "cpu")?;
        let path = selection_path(&choices, 1, "commit");
        replace(&path, b"invalid marker")?;
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Uncertain, true);
        let guard = private_dir(&choices)?;
        write_private_new(
            &selection_path(&guard.path, 1025, "record"),
            &selection_bytes("cpu"),
        )?;
        assert!(ja.scan().is_err());
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Uncertain, true);
        Ok(())
    }

    #[test]
    fn ordinary_default_cannot_clear_an_unidentifiable_group_generation() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let generation = group_fixture(&choices, &a, true)?;
        replace(
            &selection_path(&choices, generation, "record"),
            b"damaged record",
        )?;
        damage_marker_fixture(&choices, generation)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Uncertain, true);
        assert_eq!(save_startup_selection(&choices, "default")?, generation + 1);
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Uncertain, true);
        Ok(())
    }

    fn assert_root(choices: &Path, root: &Path, alias: AliasState, retain: bool) {
        assert_disposition(&GroupJournal::fixture(choices, root), alias, retain);
    }

    #[test]
    fn witness_before_record_cannot_authorize_or_release_an_alias() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        witness_only_fixture(&choices, &a)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Ordinary, false);
        assert!(refusal_witness::present(&a)?);
        assert!(!sealed_manifest::present(&a)?);

        let generation = witnessed_group_fixture(&choices, &a, false)?;
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Ordinary, false);
        publish_fixture_generation(&choices, generation)?;
        assert_disposition(&ja, AliasState::Protected, true);
        assert_disposition(&jb, AliasState::Ordinary, false);
        Ok(())
    }

    #[test]
    fn new_process_with_replaced_owner_home_cannot_inherit_empty_ordinary_state() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let home = root.join("owner");
        let models = root.join("models");
        fs::create_dir(&home)?;
        fs::create_dir(&models)?;
        let choices = home.join("engine-startup");
        group_fixture(&choices, &models, true)?;
        assert_root(&choices, &models, AliasState::Protected, true);
        fs::rename(&home, root.join("previous-owner"))?;
        fs::create_dir(&home)?;
        assert!(!choices.exists());
        let restarted = GroupJournal::fixture(&choices, &models);
        assert_disposition(&restarted, AliasState::Uncertain, true);
        save_startup_selection(&choices, "default")?;
        assert_disposition(&restarted, AliasState::Uncertain, true);
        assert!(root.join("previous-owner").join("engine-startup").exists());
        assert!(refusal_witness::present(&models)?);
        assert!(sealed_manifest::present(&models)?);
        Ok(())
    }

    #[test]
    fn replaced_journal_in_same_home_is_refused_even_with_new_valid_legacy_marker() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        group_fixture(&choices, &a, true)?;
        let old = choices.with_file_name("previous-journal");
        fs::rename(&choices, &old)?;
        assert_root(&choices, &a, AliasState::Uncertain, true);
        save_startup_selection(&choices, "cpu")?;
        assert_root(&choices, &a, AliasState::Uncertain, true);
        assert_root(&choices, &b, AliasState::Ordinary, false);
        assert!(old.exists());
        assert!(refusal_witness::present(&a)?);
        Ok(())
    }

    #[test]
    fn missing_witness_and_journal_with_residual_seal_fail_closed_without_deletion() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        group_fixture(&choices, &a, true)?;
        let witness = a.join(".deployment-group-refusal");
        let saved_witness = a.join("preserved-refusal");
        fs::rename(&witness, &saved_witness)?;
        assert_root(&choices, &a, AliasState::Uncertain, true);
        assert_root(&choices, &b, AliasState::Ordinary, false);
        fs::rename(&choices, choices.with_file_name("preserved-journal"))?;
        assert_root(&choices, &a, AliasState::Uncertain, true);
        assert_root(&choices, &b, AliasState::Ordinary, false);
        assert!(sealed_manifest::present(&a)?);
        assert!(saved_witness.exists());
        Ok(())
    }

    #[test]
    fn missing_record_with_remaining_valid_refusal_witness_is_never_ordinary() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let generation = witnessed_group_fixture(&choices, &a, false)?;
        let record = selection_path(&choices, generation, "record");
        let saved = choices.with_file_name("preserved-pending-record");
        fs::rename(&record, &saved)?;
        assert_root(&choices, &a, AliasState::Uncertain, true);
        assert_root(&choices, &b, AliasState::Ordinary, false);
        assert!(saved.exists());
        assert!(refusal_witness::present(&a)?);
        Ok(())
    }

    #[test]
    fn lost_new_marker_cannot_be_satisfied_by_older_identical_record_and_marker() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        let first = group_fixture(&choices, &a, true)?;
        let second = witnessed_group_fixture(&choices, &a, false)?;
        assert_eq!(second, first + 1);
        assert_eq!(
            read_record(&choices, first)?,
            read_record(&choices, second)?
        );
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Ordinary, false);
        publish_fixture_generation(&choices, second)?;
        assert_disposition(&ja, AliasState::Protected, true);
        let marker = selection_path(&choices, second, "commit");
        let old_marker = choices.with_file_name("preserved-second-marker");
        fs::rename(&marker, &old_marker)?;
        assert!(selection_path(&choices, first, "commit").exists());
        assert!(selection_path(&choices, second, "record").exists());
        assert_eq!(
            fs::read(selection_path(&choices, first, "commit"))?,
            fs::read(&old_marker)?
        );
        assert_root(&choices, &a, AliasState::Uncertain, true);
        assert_disposition(&jb, AliasState::Ordinary, false);
        Ok(())
    }

    #[test]
    fn root_replacement_does_not_inherit_prior_group() -> Result<()> {
        let (_temp, choices, a, b) = journal_fixture()?;
        group_fixture(&choices, &a, true)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let old_id = root_identity(&a)?;
        assert_disposition(&ja, AliasState::Protected, true);
        fs::rename(&a, a.with_file_name("old-a"))?;
        fs::rename(&b, &a)?;
        assert_ne!(old_id, root_identity(&a)?);
        assert_disposition(&ja, AliasState::Uncertain, true);
        assert_disposition(
            &GroupJournal::fixture(&choices, &a),
            AliasState::Ordinary,
            false,
        );
        assert!(a.with_file_name("old-a").exists());
        Ok(())
    }
}
