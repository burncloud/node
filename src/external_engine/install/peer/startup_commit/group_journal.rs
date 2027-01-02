//! Read-only, root-scoped group index. This layer protects the fixed alias
//! and retained bytes but never activates a group-backed model.
use super::{
    GROUP_HEADER, GROUP_MARKER, GroupRecord, MAX_MARKER_BYTES, Record, committed_generations,
    hex_digest, marker_bytes, open_private_file, open_startup_directory, read_record,
    selection_path,
};
use anyhow::{Context, Result, ensure};
#[cfg(all(unix, test))]
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

mod sealed_manifest;

pub(crate) const FIXED_ALIAS: &str = "burncloud-qwen3:4b-q4km";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AliasState {
    Ordinary,
    Protected,
    Uncertain,
}

#[derive(Clone, Copy)]
pub(crate) struct Disposition {
    pub(crate) alias: AliasState,
    pub(crate) retain_fixed_weight: bool,
}
impl Disposition {
    fn empty() -> Self {
        Self {
            alias: AliasState::Ordinary,
            retain_fixed_weight: false,
        }
    }
    fn uncertain(&mut self) {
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

#[derive(Clone)]
pub(crate) struct GroupJournal(Arc<GroupBinding>);

struct GroupBinding {
    choices: Option<PathBuf>,
    owner_home: Option<(PathBuf, String)>,
    model_root: PathBuf,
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
        }))
    }

    #[cfg(test)]
    pub(crate) fn missing_owner_fixture(root: &Path) -> Self {
        Self(Arc::new(GroupBinding {
            choices: None,
            owner_home: None,
            model_root: root.to_path_buf(),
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

    pub(crate) fn inspect(&self) -> Disposition {
        self.scan().unwrap_or_else(|_| {
            let mut result = Disposition::empty();
            result.uncertain();
            result
        })
    }

    fn scan(&self) -> Result<Disposition> {
        let mut result = Disposition::empty();
        self.verify_home()?;
        let choices = self
            .0
            .choices
            .as_ref()
            .context("owner startup journal unavailable")?;
        match fs::symlink_metadata(choices) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.verify_home()?;
                return Ok(result);
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let guard = open_startup_directory(choices, false)?;
        let (highest, _) = committed_generations(&guard.path, "choice-", "record")?;
        ensure!(highest <= 1024, "group journal generation bound exceeded");
        let root_id = root_identity(&self.0.model_root).ok();
        let mut unresolved_legacy = false;
        for generation in 1..=highest {
            let record_path = selection_path(&guard.path, generation, "record");
            let marker_path = selection_path(&guard.path, generation, "commit");
            let record = present(&record_path)?.then(|| read_record(&guard.path, generation));
            let marker = present(&marker_path)?.then(|| read_marker(&marker_path));
            match (record, marker) {
                (None, None) => {}
                (Some(Ok(bytes)), None) => match Record::decode(&bytes) {
                    Ok(Record::Legacy(_)) => {}
                    Ok(Record::Group(group)) => {
                        if root_id
                            .as_ref()
                            .is_none_or(|id| id == &group.store_identity)
                        {
                            result.retain_fixed_weight = true;
                        }
                    }
                    Err(_) => result.retain_fixed_weight = true,
                },
                (Some(Err(_)), None) => result.retain_fixed_weight = true,
                (record, Some(marker)) => {
                    let record = record.and_then(Result::ok);
                    let marker = marker.ok();
                    if let (Some(bytes), Some(marker)) = (record.as_deref(), marker.as_deref())
                        && !marker.starts_with(GROUP_MARKER)
                        && matches!(Record::decode(bytes), Ok(Record::Legacy(_)))
                    {
                        unresolved_legacy =
                            !marker_bytes(bytes).is_ok_and(|expected| expected == marker);
                    } else {
                        classify_commit(
                            record.as_deref(),
                            marker.as_deref(),
                            root_id.as_deref(),
                            &self.0.model_root,
                            &mut result,
                        );
                    }
                }
            }
        }
        if unresolved_legacy {
            result.uncertain();
        }
        self.verify_home()?;
        Ok(result)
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
    result: &mut Disposition,
) {
    let group_record = record.is_some_and(|b| b.starts_with(GROUP_HEADER));
    let group_marker = marker.is_some_and(|b| b.starts_with(GROUP_MARKER));
    let group = record.and_then(decoded_group);
    let marker_id = marker.and_then(marker_root);
    if !group_record && !group_marker {
        result.uncertain();
        return;
    }
    if let (Some(group), Some(bytes), Some(marker)) = (&group, record, marker)
        && marker_bytes(bytes).is_ok_and(|expected| expected == marker)
        && marker_id == Some(group.store_identity.as_str())
    {
        match root {
            Some(id) if id == group.store_identity => {
                if sealed_manifest::read(model_root, group).is_ok() {
                    result.protect();
                } else {
                    result.uncertain();
                }
            }
            Some(_) => {}
            None => result.uncertain(),
        }
        return;
    }
    let record_id = group.as_ref().map(|g| g.store_identity.as_str());
    if root.is_some() && root == record_id {
        result.protect();
    } else {
        result.uncertain();
    }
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
pub(crate) fn group_fixture(choices: &Path, root: &Path, publish: bool) -> Result<u64> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let selection = super::super::super::Selection::for_platform(
        "windows",
        "x86_64",
        super::super::super::Backend::Cuda13,
    )?;
    let profile = crate::hardware::profile("qwen3-4b").context("fixed model fixture")?;
    let manifest = crate::store::Model {
        name: FIXED_ALIAS.into(),
        digest: format!("sha256:{}", profile.sha256),
        size: profile.bytes,
        parameters: serde_json::json!({}),
        ..crate::store::Model::default()
    };
    let group = GroupRecord {
        store_identity: root_identity(root)?,
        manifest_sha256: sealed_manifest::stage(root, &manifest)?,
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
    let guard = super::private_dir(choices)?;
    let lock = super::GenerationLock::open(&guard)?;
    let bytes = group.encode()?;
    let generation = lock.reserve(&guard, &bytes)?;
    if publish {
        lock.publish(&guard, generation, &bytes)?;
    }
    Ok(generation)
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
        assert_disposition(&ja, AliasState::Protected, true);
        assert_disposition(&jb, AliasState::Uncertain, true);
        replace(&marker_path, &correct)?;
        let a_id = root_identity(&a)?;
        let b_id = root_identity(&b)?;
        let spoof = std::str::from_utf8(&correct)?.replace(&a_id, &b_id);
        assert_ne!(spoof.as_bytes(), correct);
        replace(&marker_path, spoof.as_bytes())?;
        assert_disposition(&ja, AliasState::Protected, true);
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
        assert_disposition(&ja, AliasState::Ordinary, false);
        assert!(a.with_file_name("old-a").exists());
        Ok(())
    }
}
