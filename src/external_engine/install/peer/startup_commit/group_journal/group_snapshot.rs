//! Group metadata and resource holds. This phase cannot start an engine or
//! expose a model. The existing owner lock is never created by a reader.
use super::super::existing_lock::{ExistingGenerationLock, ExistingLockIdentity};
use super::{
    AliasState, GroupJournal, GroupRecord, JournalObservation, decoded_group, read_record,
    sealed_manifest,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

struct GroupMetadata {
    generation: u64,
    record_hash: [u8; 32],
    lock_identity: ExistingLockIdentity,
    record: Box<GroupRecord>,
    model: crate::store::Model,
}

impl GroupJournal {
    fn with_group_metadata<T>(
        &self,
        expected: &JournalObservation,
        check: impl FnOnce(GroupMetadata) -> Result<T>,
    ) -> Result<T> {
        let (generation, expected_hash, root_id) = expected
            .generations
            .group
            .as_ref()
            .context("complete same-root group observation unavailable")?;
        ensure!(
            expected.generations.disposition.alias == AliasState::Protected
                && !expected.generations.disposition.unresolved
                && expected.root_identity == *root_id,
            "group observation is not complete"
        );
        let choices = self
            .0
            .choices
            .as_ref()
            .context("owner startup journal unavailable")?;
        let guard = super::open_startup_directory(choices, false)?;
        let lock = ExistingGenerationLock::open(&guard)?;
        ensure!(
            self.scan_once()? == *expected,
            "group changed before acquiring existing owner lock"
        );
        let bytes = read_record(&guard.path, *generation)?;
        let record_hash = Sha256::digest(&bytes).into();
        ensure!(
            &record_hash == expected_hash,
            "group record changed under owner lock"
        );
        let record = decoded_group(&bytes).context("group record unavailable")?;
        ensure!(
            &record.store_identity == root_id,
            "group record root changed"
        );
        let model = sealed_manifest::read(&self.0.model_root, &record)?;
        let result = check(GroupMetadata {
            generation: *generation,
            record_hash,
            lock_identity: lock.identity(),
            record,
            model,
        })?;
        lock.verify(&guard)?;
        ensure!(
            self.scan_once()? == *expected,
            "group changed before releasing existing owner lock"
        );
        Ok(result)
    }
}

fn require_same_metadata(expected: &GroupMetadata, current: &GroupMetadata) -> Result<()> {
    ensure!(
        expected.lock_identity == current.lock_identity,
        "existing owner lock changed between group resource verification phases"
    );
    ensure!(
        current.generation == expected.generation
            && current.record_hash == expected.record_hash
            && current.record == expected.record
            && current.model.digest == expected.model.digest,
        "group resource snapshot changed"
    );
    Ok(())
}

#[cfg(windows)]
use crate::external_engine::install::{
    AuthorizedEngineHold, Backend, Selection, default_directory,
};
#[cfg(windows)]
use crate::store::worker_hold::PrivateReadHold;

/// An immutable resource snapshot. Deliberately no model getter or executable
/// startup method in this layer, even after successful local verification.
#[cfg(windows)]
pub(super) struct VerifiedGroupSnapshot {
    observation: JournalObservation,
    metadata: GroupMetadata,
    weight: PrivateReadHold,
    engine: AuthorizedEngineHold,
}

#[cfg(windows)]
impl VerifiedGroupSnapshot {
    pub(super) fn open(journal: &GroupJournal, observation: JournalObservation) -> Result<Self> {
        let metadata = journal.with_group_metadata(&observation, Ok)?;
        let pin = metadata
            .record
            .weight_digest
            .strip_prefix("sha256:")
            .context("invalid group weight digest")?;
        let path = journal
            .0
            .model_root
            .join("blobs")
            .join(format!("sha256-{pin}"));
        let weight = PrivateReadHold::open(&path)?;
        verify_weight(&weight, &metadata.record)?;
        let (home, _) = journal
            .0
            .owner_home
            .as_ref()
            .context("owner home unavailable")?;
        let engine = AuthorizedEngineHold::open(
            &default_directory(home, Backend::Cuda13),
            Selection::current(Backend::Cuda13)?.record,
            Backend::Cuda13,
        )?;
        let snapshot = Self {
            observation,
            metadata,
            weight,
            engine,
        };
        snapshot.verify(journal)?;
        Ok(snapshot)
    }

    fn verify(&self, journal: &GroupJournal) -> Result<()> {
        journal.with_group_metadata(&self.observation, |current| {
            require_same_metadata(&self.metadata, &current)?;
            self.weight.verify()?;
            self.engine.verify_cuda13()
        })
    }
}

trait WeightReadHold {
    fn reader(&self) -> Result<File>;
    fn verify_identity(&self) -> Result<()>;
}

#[cfg(windows)]
impl WeightReadHold for PrivateReadHold {
    fn reader(&self) -> Result<File> {
        PrivateReadHold::reader(self)
    }
    fn verify_identity(&self) -> Result<()> {
        self.verify()
    }
}

#[cfg(windows)]
fn verify_weight(hold: &PrivateReadHold, record: &GroupRecord) -> Result<()> {
    verify_held_weight(hold, record.weight_bytes, &record.weight_digest, || Ok(()))
}

fn verify_held_weight(
    hold: &impl WeightReadHold,
    expected_size: u64,
    expected_digest: &str,
    before_identity_recheck: impl FnOnce() -> Result<()>,
) -> Result<()> {
    hold.verify_identity()?;
    verify_weight_bytes(hold.reader()?, expected_size, expected_digest)?;
    before_identity_recheck()?;
    hold.verify_identity()
}

fn verify_weight_bytes(mut file: File, expected_size: u64, expected_digest: &str) -> Result<()> {
    file.seek(SeekFrom::Start(0))?;
    ensure!(
        file.metadata()?.len() == expected_size,
        "group weight size mismatch"
    );
    let mut hash = Sha256::new();
    let mut seen = 0u64;
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        seen = seen
            .checked_add(n as u64)
            .context("group weight size overflow")?;
        ensure!(seen <= expected_size, "group weight size mismatch");
        hash.update(&buffer[..n]);
    }
    ensure!(
        seen == expected_size && format!("sha256:{:x}", hash.finalize()) == expected_digest,
        "group weight hash mismatch"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::{
        GenerationLock, open_private_file, open_startup_directory, selection_path, state_path,
        write_private_new,
    };
    use super::super::{
        damage_marker_fixture, group_fixture, root_identity, witnessed_group_fixture,
    };
    use super::*;
    use std::{fs, path::PathBuf};

    fn fixture() -> Result<(tempfile::TempDir, PathBuf, PathBuf, PathBuf)> {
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
    fn locked_metadata_is_same_root_and_rejects_changes_between_phases() -> Result<()> {
        let (_temp, choices, a, b) = fixture()?;
        let generation = group_fixture(&choices, &a, true)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        let expected = ja.scan_observing(|| Ok(()))?;
        let guard = open_startup_directory(&choices, false)?;
        let marker = selection_path(&choices, generation, "commit");
        let old_marker = fs::read(&marker)?;
        let metadata = ja.with_group_metadata(&expected, |metadata| {
            assert!(GenerationLock::open(&guard).is_err());
            assert_eq!(metadata.generation, generation);
            assert_eq!(
                metadata.record_hash,
                <[u8; 32]>::from(Sha256::digest(read_record(&choices, generation)?))
            );
            assert_eq!(metadata.record.store_identity, root_identity(&a)?);
            assert_eq!(metadata.model.digest, metadata.record.weight_digest);
            assert_eq!(metadata.model.size, metadata.record.weight_bytes);
            Ok(metadata)
        })?;
        // This gap represents the resource verification phase, not transfer or
        // execution. Another legitimate writer can acquire the owner lock.
        drop(GenerationLock::open(&guard)?);
        let other = jb.scan_observing(|| Ok(()))?;
        assert!(jb.with_group_metadata(&other, |_| Ok(())).is_err());
        assert!(
            ja.with_group_metadata(&expected, |current| {
                assert_eq!(current.record_hash, metadata.record_hash);
                Ok(())
            })
            .is_ok()
        );
        damage_marker_fixture(&choices, generation)?;
        assert_ne!(fs::read(&marker)?, old_marker);
        assert!(ja.with_group_metadata(&expected, |_| Ok(())).is_err());
        assert!(a.join(".deployment-group-manifests").exists());
        assert!(
            fs::read(selection_path(&choices, generation, "record"))?
                .starts_with(super::super::super::GROUP_HEADER)
        );
        Ok(())
    }

    #[test]
    fn metadata_change_inside_read_lock_is_not_returned_as_a_snapshot() -> Result<()> {
        let (_temp, choices, a, b) = fixture()?;
        let generation = group_fixture(&choices, &a, true)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        let expected = ja.scan_observing(|| Ok(()))?;
        let guard = open_startup_directory(&choices, false)?;
        let record = selection_path(&choices, generation, "record");
        let original = fs::read(&record)?;
        // A fixture changes a marker directly instead of using the writer
        // protocol: even out-of-band same-owner changes cannot yield a snapshot.
        assert!(
            ja.with_group_metadata(&expected, |metadata| {
                assert_eq!(metadata.generation, generation);
                damage_marker_fixture(&choices, generation)?;
                Ok(metadata)
            })
            .is_err()
        );
        assert_eq!(fs::read(&record)?, original);
        assert!(a.join(".deployment-group-manifests").exists());
        assert!(ja.startup_choice()?.ordinary_label().is_err());
        assert!(jb.startup_choice()?.ordinary_label().is_err());
        drop(GenerationLock::open(&guard)?);
        Ok(())
    }

    #[test]
    fn pending_or_replaced_root_cannot_finish_group_metadata_observation() -> Result<()> {
        let (_temp, choices, a, b) = fixture()?;
        witnessed_group_fixture(&choices, &a, false)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let jb = GroupJournal::fixture(&choices, &b);
        let pending = ja.scan_observing(|| Ok(()))?;
        assert!(pending.generations.group.is_none());
        assert!(ja.with_group_metadata(&pending, |_| Ok(())).is_err());
        assert!(a.join(".deployment-group-refusal").exists());
        assert_eq!(jb.startup_choice()?.ordinary_label()?, None);
        let old = a.with_file_name("preserved-a");
        fs::rename(&a, &old)?;
        fs::create_dir(&a)?;
        assert!(ja.with_group_metadata(&pending, |_| Ok(())).is_err());
        assert!(ja.startup_choice().is_err());
        assert!(old.join(".deployment-group-refusal").exists());
        assert_eq!(jb.startup_choice()?.ordinary_label()?, None);
        Ok(())
    }

    #[test]
    fn metadata_pair_refuses_same_bytes_new_lock_and_same_lock_new_directory() -> Result<()> {
        let (_temp, choices, a, _b) = fixture()?;
        group_fixture(&choices, &a, true)?;
        let journal = GroupJournal::fixture(&choices, &a);
        let observation = journal.scan_observing(|| Ok(()))?;
        let first = journal.with_group_metadata(&observation, Ok)?;
        let state = state_path(&choices)?;
        let path = state.join("generation.lock");
        let old = state.join("retained-lock");
        let bytes = fs::read(&path)?;
        fs::rename(&path, &old)?;
        write_private_new(&path, &bytes)?;
        let second = journal.with_group_metadata(&observation, Ok)?;
        let (first_state, first_file) = first.lock_identity.parts();
        let (second_state, second_file) = second.lock_identity.parts();
        assert_eq!(first_state, second_state);
        assert_ne!(first_file, second_file);
        assert!(
            require_same_metadata(&first, &second)
                .unwrap_err()
                .to_string()
                .contains("owner lock changed")
        );
        assert_eq!(fs::read(&old)?, bytes);
        let previous_state = state.with_file_name("retained-state");
        fs::rename(&state, &previous_state)?;
        let new_state = open_startup_directory(&state, true)?;
        fs::rename(
            previous_state.join("generation.lock"),
            new_state.path.join("generation.lock"),
        )?;
        let third = journal.with_group_metadata(&observation, Ok)?;
        let (third_state, third_file) = third.lock_identity.parts();
        assert_ne!(second_state, third_state);
        assert_eq!(second_file, third_file);
        assert!(
            require_same_metadata(&second, &third)
                .unwrap_err()
                .to_string()
                .contains("owner lock changed")
        );
        assert_eq!(fs::read(previous_state.join("retained-lock"))?, bytes);
        assert_eq!(fs::read(&path)?, bytes);
        assert!(a.join(".deployment-group-refusal").exists());
        Ok(())
    }

    #[test]
    fn missing_owner_lock_never_recreates_group_authority_storage() -> Result<()> {
        let (_temp, choices, a, _b) = fixture()?;
        group_fixture(&choices, &a, true)?;
        let journal = GroupJournal::fixture(&choices, &a);
        let expected = journal.scan_observing(|| Ok(()))?;
        let path = state_path(&choices)?.join("generation.lock");
        let old = path.with_file_name("retained-lock");
        fs::rename(&path, &old)?;
        assert!(journal.with_group_metadata(&expected, |_| Ok(())).is_err());
        assert!(!path.exists());
        assert!(old.exists());
        assert!(a.join(".deployment-group-refusal").exists());
        Ok(())
    }

    #[test]
    fn committed_metadata_cannot_finish_after_owner_or_model_root_replacement() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let owner = root.join("owner");
        let choices = owner.join("engine-startup");
        let a = root.join("a");
        let b = root.join("b");
        for path in [&owner, &a, &b] {
            fs::create_dir(path)?;
        }
        group_fixture(&choices, &a, true)?;
        let ja = GroupJournal::fixture(&choices, &a);
        let expected = ja.scan_observing(|| Ok(()))?;
        ja.with_group_metadata(&expected, |_| Ok(()))?;
        let previous_owner = root.join("retained-owner");
        fs::rename(&owner, &previous_owner)?;
        fs::create_dir(&owner)?;
        assert!(ja.with_group_metadata(&expected, |_| Ok(())).is_err());
        assert!(
            GroupJournal::fixture(&choices, &a)
                .startup_choice()
                .is_err()
        );
        assert!(previous_owner.join("engine-startup").exists());
        assert!(a.join(".deployment-group-manifests").exists());
        assert_eq!(
            GroupJournal::fixture(&choices, &b)
                .startup_choice()?
                .ordinary_label()?,
            None
        );
        let previous_a = root.join("retained-a");
        fs::rename(&a, &previous_a)?;
        fs::create_dir(&a)?;
        assert!(ja.with_group_metadata(&expected, |_| Ok(())).is_err());
        assert!(previous_a.join(".deployment-group-refusal").exists());
        assert_eq!(
            GroupJournal::fixture(&choices, &a)
                .startup_choice()?
                .ordinary_label()?,
            None
        );
        Ok(())
    }

    #[cfg(unix)]
    struct FixtureWeightHold {
        file: File,
        path: PathBuf,
        identity: (u64, u64),
    }

    #[cfg(unix)]
    impl WeightReadHold for FixtureWeightHold {
        fn reader(&self) -> Result<File> {
            Ok(self.file.try_clone()?)
        }
        fn verify_identity(&self) -> Result<()> {
            use super::super::super::unix_identity;
            ensure!(
                unix_identity(&self.file.metadata()?) == self.identity
                    && unix_identity(&open_private_file(&self.path)?.metadata()?) == self.identity,
                "fixture held weight identity changed"
            );
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn held_weight_rejects_same_bytes_replacement_between_hash_and_identity_recheck() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let path = root.join("synthetic");
        let old = root.join("retained-synthetic");
        let data = b"synthetic, not the fixed group weight";
        write_private_new(&path, data)?;
        let file = open_private_file(&path)?;
        let hold = FixtureWeightHold {
            identity: super::super::super::unix_identity(&file.metadata()?),
            file,
            path: path.clone(),
        };
        let digest = format!("sha256:{:x}", Sha256::digest(data));
        let error = verify_held_weight(&hold, data.len() as u64, &digest, || {
            fs::rename(&path, &old)?;
            write_private_new(&path, data)?;
            Ok(())
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("fixture held weight identity changed")
        );
        assert_eq!(fs::read(&old)?, data);
        assert_eq!(fs::read(&path)?, data);
        Ok(())
    }

    #[test]
    fn synthetic_weight_bytes_require_exact_size_and_hash() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let private = open_startup_directory(&root.join("weights"), true)?;
        let path = private.path.join("synthetic");
        let data = b"synthetic hold fixture, not the fixed real model";
        write_private_new(&path, data)?;
        let digest = format!("sha256:{:x}", Sha256::digest(data));
        verify_weight_bytes(open_private_file(&path)?, data.len() as u64, &digest)?;
        assert!(
            verify_weight_bytes(open_private_file(&path)?, data.len() as u64 + 1, &digest).is_err()
        );
        assert!(
            verify_weight_bytes(
                open_private_file(&path)?,
                data.len() as u64,
                &format!("sha256:{}", "0".repeat(64))
            )
            .is_err()
        );
        assert_eq!(fs::read(&path)?, data);
        #[cfg(windows)]
        {
            let hold = PrivateReadHold::open(&path)?;
            verify_held_weight(&hold, data.len() as u64, &digest, || {
                assert!(fs::rename(&path, path.with_file_name("replacement")).is_err());
                Ok(())
            })?;
        }
        Ok(())
    }
}
