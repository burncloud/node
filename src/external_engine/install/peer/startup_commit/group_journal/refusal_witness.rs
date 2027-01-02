//! Root-local refusal witness. It is never a second commit marker and cannot
//! authorize an activation.
use super::super::{hex_digest, open_private_file, open_startup_directory};
use super::{decoded_group, root_identity};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Read, path::Path};

const DIRECTORY: &str = ".deployment-group-refusal";
const HEADER: &[u8] = b"burncloud-group-refusal-v1\n";
const MAX_BYTES: u64 = 4096;
const MAX_RECORDS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    store_identity: String,
    owner_home_identity: String,
    journal_identity: String,
    generation: u64,
    record_sha256: String,
}

impl Witness {
    fn encode(&self) -> Result<Vec<u8>> {
        ensure!(
            (1..=MAX_RECORDS as u64).contains(&self.generation)
                && hex_digest(&self.store_identity)
                && hex_digest(&self.owner_home_identity)
                && hex_digest(&self.journal_identity)
                && hex_digest(&self.record_sha256),
            "invalid group refusal witness"
        );
        let mut bytes = HEADER.to_vec();
        bytes.extend(serde_json::to_vec(self)?);
        ensure!(
            bytes.len() as u64 <= MAX_BYTES,
            "group refusal witness too large"
        );
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() as u64 <= MAX_BYTES,
            "group refusal witness too large"
        );
        let body = bytes
            .strip_prefix(HEADER)
            .context("invalid group refusal witness header")?;
        let witness: Self = serde_json::from_slice(body)?;
        ensure!(
            witness.encode()? == bytes,
            "noncanonical group refusal witness"
        );
        Ok(witness)
    }
}

fn hash(record: &[u8]) -> String {
    format!("{:x}", Sha256::digest(record))
}

fn leaf(generation: u64, hash: &str) -> Result<String> {
    ensure!(
        (1..=MAX_RECORDS as u64).contains(&generation) && hex_digest(hash),
        "invalid refusal witness name"
    );
    Ok(format!("witness-{generation:020}-{hash}.refusal"))
}

fn read_one(path: &Path) -> Result<Witness> {
    let mut bytes = Vec::new();
    open_private_file(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    Witness::decode(&bytes)
}

pub(super) fn present(root: &Path) -> Result<bool> {
    match fs::symlink_metadata(root.join(DIRECTORY)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub(super) struct WitnessIndex {
    unmatched: BTreeMap<u64, String>,
}

impl WitnessIndex {
    pub(super) fn read(root: &Path, home_id: &str, choices: &Path) -> Result<Self> {
        if !present(root)? {
            ensure!(
                !super::sealed_manifest::present(root)?,
                "group seal remains without refusal witness"
            );
            return Ok(Self::default());
        }
        let root_id = root_identity(root)?;
        let journal_id = root_identity(choices)?;
        let directory = open_startup_directory(&root.join(DIRECTORY), false)?;
        #[cfg(unix)]
        let directory_id = super::super::directory_identity(&directory.path)?;
        let mut unmatched = BTreeMap::new();
        for (index, entry) in fs::read_dir(&directory.path)?.enumerate() {
            ensure!(index < MAX_RECORDS, "group refusal witness bound exceeded");
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().context("invalid refusal witness name")?;
            let witness = read_one(&entry.path())?;
            ensure!(
                leaf(witness.generation, &witness.record_sha256)? == name
                    && witness.store_identity == root_id
                    && witness.owner_home_identity == home_id
                    && witness.journal_identity == journal_id
                    && unmatched
                        .insert(witness.generation, witness.record_sha256)
                        .is_none(),
                "group refusal witness identity mismatch"
            );
        }
        ensure!(
            !unmatched.is_empty(),
            "empty group refusal witness directory"
        );
        #[cfg(windows)]
        directory.checked.verify()?;
        #[cfg(unix)]
        ensure!(
            super::super::directory_identity(&directory.path)? == directory_id,
            "group refusal directory identity changed"
        );
        ensure!(
            root_identity(root)? == root_id && root_identity(choices)? == journal_id,
            "group refusal witness root or owner journal changed"
        );
        Ok(Self { unmatched })
    }

    pub(super) fn observe(
        &mut self,
        generation: u64,
        record: Option<&[u8]>,
        marker: Option<&[u8]>,
        root: Option<&str>,
    ) -> bool {
        let (Some(bytes), Some(marker)) = (record, marker) else {
            return false;
        };
        let Some(group) = decoded_group(bytes) else {
            return false;
        };
        if root != Some(group.store_identity.as_str())
            || !super::super::marker_bytes(bytes).is_ok_and(|expected| expected == marker)
        {
            return false;
        }
        if self
            .unmatched
            .get(&generation)
            .is_none_or(|expected| *expected != hash(bytes))
        {
            return false;
        }
        self.unmatched.remove(&generation);
        true
    }

    pub(super) fn all_matched(&self) -> bool {
        self.unmatched.is_empty()
    }
}

#[cfg(test)]
pub(super) fn stage(
    root: &Path,
    home: &Path,
    choices: &Path,
    generation: u64,
    record: &[u8],
) -> Result<()> {
    use super::super::write_private_new;
    let group = decoded_group(record).context("refusal witness requires canonical group")?;
    let witness = Witness {
        store_identity: root_identity(root)?,
        owner_home_identity: root_identity(home)?,
        journal_identity: root_identity(choices)?,
        generation,
        record_sha256: hash(record),
    };
    ensure!(
        witness.store_identity == group.store_identity,
        "group witness root mismatch"
    );
    if present(root)? {
        let index = WitnessIndex::read(root, &witness.owner_home_identity, choices)?;
        ensure!(
            index
                .unmatched
                .get(&witness.generation)
                .is_none_or(|hash| hash == &witness.record_sha256),
            "group refusal generation has another record"
        );
    }
    let directory = open_startup_directory(&root.join(DIRECTORY), true)?;
    let path = directory
        .path
        .join(leaf(witness.generation, &witness.record_sha256)?);
    match fs::symlink_metadata(&path) {
        Ok(_) => ensure!(
            read_one(&path)? == witness,
            "group refusal witness conflict"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_private_new(&path, &witness.encode()?)?;
            #[cfg(unix)]
            fs::File::open(&directory.path)?.sync_all()?;
        }
        Err(error) => return Err(error.into()),
    }
    ensure!(
        read_one(&path)? == witness,
        "group refusal witness readback mismatch"
    );
    #[cfg(windows)]
    directory.checked.verify()?;
    ensure!(
        root_identity(root)? == witness.store_identity
            && root_identity(home)? == witness.owner_home_identity
            && root_identity(choices)? == witness.journal_identity,
        "group refusal witness authority changed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::{private_dir, write_private_new};
    use super::super::{group_fixture_record, witness_only_fixture};
    use super::*;

    fn fixture() -> Result<(tempfile::TempDir, std::path::PathBuf, std::path::PathBuf)> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let models = base.join("models");
        let choices = base.join("engine-startup");
        fs::create_dir(&models)?;
        Ok((temp, models, choices))
    }

    fn witness_path(models: &Path, choices: &Path) -> Result<std::path::PathBuf> {
        witness_only_fixture(choices, models)?;
        let path = fs::read_dir(models.join(DIRECTORY))?
            .next()
            .context("witness file absent")??
            .path();
        Ok(path)
    }

    #[test]
    fn canonical_witness_binds_owner_journal_root_and_record_not_an_activation() -> Result<()> {
        let (_temp, models, choices) = fixture()?;
        let path = witness_path(&models, &choices)?;
        let witness = read_one(&path)?;
        let owner = choices.parent().context("owner fixture missing")?;
        let (group, _) = group_fixture_record(&models)?;
        let record = group.encode()?;
        assert_eq!(witness.record_sha256, hash(&record));
        assert_eq!(witness.store_identity, root_identity(&models)?);
        assert_eq!(witness.owner_home_identity, root_identity(owner)?);
        assert_eq!(witness.journal_identity, root_identity(&choices)?);
        let mut index = WitnessIndex::read(&models, &root_identity(owner)?, &choices)?;
        assert!(!index.all_matched());
        assert!(!index.observe(
            1,
            Some(b"fake activation"),
            None,
            Some(&witness.store_identity)
        ));
        assert!(!index.all_matched());
        let marker = super::super::super::marker_bytes(&record)?;
        assert!(!index.observe(1, Some(&record), Some(&marker), Some(&"f".repeat(64))));
        assert!(!index.observe(
            2,
            Some(&record),
            Some(&marker),
            Some(&witness.store_identity)
        ));
        assert!(!index.all_matched());
        assert!(index.observe(
            1,
            Some(&record),
            Some(&marker),
            Some(&witness.store_identity)
        ));
        assert!(index.all_matched());
        assert!(WitnessIndex::read(&models, &"f".repeat(64), &choices).is_err());
        Ok(())
    }

    #[test]
    fn same_generation_different_record_cannot_replace_or_append_another_witness() -> Result<()> {
        let (_temp, models, choices) = fixture()?;
        let path = witness_path(&models, &choices)?;
        let original = fs::read(&path)?;
        let owner = choices.parent().context("owner fixture missing")?;
        let (mut group, _) = group_fixture_record(&models)?;
        group.activation_id = "b".repeat(64);
        assert!(stage(&models, owner, &choices, 1, &group.encode()?).is_err());
        assert_eq!(fs::read(&path)?, original);
        assert_eq!(fs::read_dir(models.join(DIRECTORY))?.count(), 1);
        Ok(())
    }

    #[test]
    fn witness_cannot_be_replaced_by_noncanonical_or_wrong_owner_content() -> Result<()> {
        use std::io::Write;
        let (_temp, models, choices) = fixture()?;
        let path = witness_path(&models, &choices)?;
        let original = fs::read(&path)?;
        let witness = Witness::decode(&original)?;
        let mut malformed = original.clone();
        malformed.push(b'\n');
        let owner = choices.parent().context("owner fixture missing")?;
        let mut writer = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)?;
        writer.write_all(&malformed)?;
        writer.sync_all()?;
        drop(writer);
        assert!(WitnessIndex::read(&models, &root_identity(owner)?, &choices).is_err());
        let (group, _) = group_fixture_record(&models)?;
        assert!(stage(&models, owner, &choices, 1, &group.encode()?).is_err());
        assert_eq!(fs::read(&path)?, malformed);

        let mut wrong = witness;
        wrong.owner_home_identity = "f".repeat(64);
        let wrong = wrong.encode()?;
        let mut writer = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)?;
        writer.write_all(&wrong)?;
        writer.sync_all()?;
        drop(writer);
        assert!(WitnessIndex::read(&models, &root_identity(owner)?, &choices).is_err());
        assert!(stage(&models, owner, &choices, 1, &group.encode()?).is_err());
        assert_eq!(fs::read(path)?, wrong);
        Ok(())
    }

    #[test]
    fn hardlinked_witness_is_not_trusted_or_clobbered() -> Result<()> {
        let (_temp, models, choices) = fixture()?;
        let path = witness_path(&models, &choices)?;
        let prior = fs::read(&path)?;
        let other = models.join("unrelated-owner-file");
        fs::hard_link(&path, &other)?;
        let owner = choices.parent().context("owner fixture missing")?;
        assert!(WitnessIndex::read(&models, &root_identity(owner)?, &choices).is_err());
        let (group, _) = group_fixture_record(&models)?;
        assert!(stage(&models, owner, &choices, 1, &group.encode()?).is_err());
        assert_eq!(fs::read(path)?, prior);
        assert_eq!(fs::read(other)?, prior);
        Ok(())
    }

    #[test]
    fn unknown_or_empty_witness_inventory_never_proves_absence() -> Result<()> {
        let (_temp, models, choices) = fixture()?;
        let owner = choices.parent().context("owner fixture missing")?;
        let _guard = private_dir(&choices)?;
        let dir = open_startup_directory(&models.join(DIRECTORY), true)?;
        assert!(WitnessIndex::read(&models, &root_identity(owner)?, &choices).is_err());
        let unknown = dir.path.join("other-owner-data");
        write_private_new(&unknown, b"preserve unrelated file")?;
        assert!(WitnessIndex::read(&models, &root_identity(owner)?, &choices).is_err());
        assert_eq!(fs::read(unknown)?, b"preserve unrelated file");
        Ok(())
    }
}
