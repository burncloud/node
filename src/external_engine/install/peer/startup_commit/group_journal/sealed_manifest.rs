//! Owner-private, content-addressed model manifests are inert until the
//! corresponding complete group record and marker are verified.
use super::{GroupRecord, root_identity};
use crate::store::{FIXED_ALIAS, Model};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

use super::super::{open_private_file, open_startup_directory, prefixed_digest};

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const DIRECTORY: &str = ".deployment-group-manifests";

fn canonical(model: &Model) -> Result<Vec<u8>> {
    let pin = crate::hardware::profile("qwen3-4b").context("fixed group profile unavailable")?;
    ensure!(
        model.name == FIXED_ALIAS
            && model.digest == format!("sha256:{}", pin.sha256)
            && model.size == pin.bytes
            && model.parameters.is_object(),
        "group manifest does not describe the fixed model"
    );
    let bytes = serde_json::to_vec(model)?;
    ensure!(bytes.len() as u64 <= MAX_BYTES, "group manifest too large");
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub(super) fn present(root: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(root.join(DIRECTORY)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
pub(super) fn canonical_digest(model: &Model) -> Result<String> {
    Ok(digest(&canonical(model)?))
}

fn leaf(hash: &str) -> Result<String> {
    ensure!(prefixed_digest(hash), "invalid group manifest digest");
    Ok(format!("{}.json", &hash[7..]))
}

fn read_exact(root: &Path, root_id: &str, hash: &str) -> Result<Model> {
    ensure!(
        root_identity(root)? == root_id,
        "group manifest store identity changed"
    );
    let directory = open_startup_directory(&root.join(DIRECTORY), false)?;
    #[cfg(unix)]
    let identity = super::super::directory_identity(&directory.path)?;
    let mut bytes = Vec::new();
    open_private_file(&directory.path.join(leaf(hash)?))?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES && digest(&bytes) == hash,
        "group manifest SHA-256 mismatch"
    );
    let model: Model = serde_json::from_slice(&bytes).context("invalid group manifest")?;
    ensure!(canonical(&model)? == bytes, "noncanonical group manifest");
    #[cfg(windows)]
    directory.checked.verify()?;
    #[cfg(unix)]
    ensure!(
        super::super::directory_identity(&directory.path)? == identity,
        "group manifest directory identity changed"
    );
    ensure!(
        root_identity(root)? == root_id,
        "group manifest store identity changed"
    );
    Ok(model)
}

pub(super) fn read(root: &Path, record: &GroupRecord) -> Result<Model> {
    read_exact(root, &record.store_identity, &record.manifest_sha256)
}

#[cfg(test)]
fn seal_collision(error: &anyhow::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::EXIST)
    }
    #[cfg(not(target_os = "linux"))]
    {
        error
            .downcast_ref::<tempfile::PathPersistError>()
            .is_some_and(|error| error.error.kind() == std::io::ErrorKind::AlreadyExists)
    }
}

#[cfg(test)]
pub(super) fn stage(root: &Path, model: &Model) -> Result<String> {
    use super::super::{persist_marker, write_private_new};
    use std::fs;
    let root_id = root_identity(root)?;
    let bytes = canonical(model)?;
    let hash = digest(&bytes);
    let directory = open_startup_directory(&root.join(DIRECTORY), true)?;
    #[cfg(unix)]
    let directory_id = super::super::directory_identity(&directory.path)?;
    let destination = directory.path.join(leaf(&hash)?);
    match fs::symlink_metadata(&destination) {
        Ok(_) => {
            read_exact(root, &root_id, &hash)?;
            return Ok(hash);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("manifest stage name unavailable"))?;
    let staged = directory
        .path
        .join(format!("pending-{}.manifest", hex::encode(nonce)));
    write_private_new(&staged, &bytes)?;
    let staged = tempfile::TempPath::try_from_path(staged)?;
    let mut actual = Vec::new();
    open_private_file(staged.as_ref())?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut actual)?;
    ensure!(actual == bytes, "group manifest staged readback mismatch");
    ensure!(
        root_identity(root)? == root_id,
        "group manifest store identity changed"
    );
    #[cfg(windows)]
    directory.checked.verify()?;
    #[cfg(unix)]
    ensure!(
        super::super::directory_identity(&directory.path)? == directory_id,
        "group manifest directory identity changed"
    );
    if let Err(error) = persist_marker(staged, &destination) {
        if !seal_collision(&error) {
            return Err(error);
        }
        read_exact(root, &root_id, &hash)?;
        return Ok(hash);
    }
    #[cfg(unix)]
    std::fs::File::open(&directory.path)?.sync_all()?;
    read_exact(root, &root_id, &hash)?;
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn model() -> Result<Model> {
        let pin = crate::hardware::profile("qwen3-4b").context("fixture profile missing")?;
        Ok(Model {
            name: FIXED_ALIAS.into(),
            digest: format!("sha256:{}", pin.sha256),
            size: pin.bytes,
            parameters: serde_json::json!({}),
            ..Model::default()
        })
    }

    fn roots() -> Result<(tempfile::TempDir, std::path::PathBuf, std::path::PathBuf)> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let a = root.join("a");
        let b = root.join("b");
        fs::create_dir(&a)?;
        fs::create_dir(&b)?;
        Ok((tmp, a, b))
    }

    #[test]
    fn sealed_manifest_is_canonical_root_bound_and_inert() -> Result<()> {
        let (_tmp, a, b) = roots()?;
        let model = model()?;
        let hash = stage(&a, &model)?;
        assert_eq!(stage(&a, &model)?, hash);
        let a_id = root_identity(&a)?;
        let b_id = root_identity(&b)?;
        assert_ne!(a_id, b_id);
        assert_eq!(
            canonical(&read_exact(&a, &a_id, &hash)?)?,
            canonical(&model)?
        );
        assert!(read_exact(&a, &b_id, &hash).is_err());
        assert!(read_exact(&b, &b_id, &hash).is_err());
        assert!(!a.join("manifests").exists());

        let same = stage(&b, &model)?;
        assert_eq!(same, hash);
        assert!(read_exact(&b, &a_id, &same).is_err());
        let path = a.join(DIRECTORY).join(leaf(&hash)?);
        assert_eq!(fs::read(path)?, canonical(&model)?);
        Ok(())
    }

    #[test]
    fn simultaneous_identical_seals_never_replace_or_observe_partial_manifest() -> Result<()> {
        use std::sync::{Arc, Barrier};
        let (_tmp, a, _b) = roots()?;
        let model = model()?;
        let expected = digest(&canonical(&model)?);
        drop(open_startup_directory(&a.join(DIRECTORY), true)?);
        let barrier = Arc::new(Barrier::new(2));
        let results = std::thread::scope(|scope| {
            let workers = (0..2)
                .map(|_| {
                    let barrier = barrier.clone();
                    let root = &a;
                    let source = &model;
                    scope.spawn(move || {
                        barrier.wait();
                        stage(root, source)
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("seal worker panicked"))
                .collect::<Vec<_>>()
        });
        for result in results {
            assert_eq!(result?, expected);
        }
        let result = read_exact(&a, &root_identity(&a)?, &expected)?;
        assert_eq!(canonical(&result)?, canonical(&model)?);
        assert_eq!(stage(&a, &model)?, expected);
        Ok(())
    }

    #[test]
    fn stage_refuses_wrong_pin_alias_size_and_parameter_shape() -> Result<()> {
        let (_tmp, a, _b) = roots()?;
        let mut wrong = model()?;
        wrong.name = "ordinary:latest".into();
        assert!(stage(&a, &wrong).is_err());
        wrong = model()?;
        wrong.digest = format!("sha256:{}", "d".repeat(64));
        assert!(stage(&a, &wrong).is_err());
        wrong = model()?;
        wrong.size -= 1;
        assert!(stage(&a, &wrong).is_err());
        wrong = model()?;
        wrong.parameters = serde_json::Value::Null;
        assert!(stage(&a, &wrong).is_err());
        assert!(!a.join(DIRECTORY).exists());
        Ok(())
    }

    #[test]
    fn missing_partial_or_same_name_conflict_never_replaces_existing_data() -> Result<()> {
        use super::super::super::write_private_new;
        let (_tmp, a, _b) = roots()?;
        let model = model()?;
        let bytes = canonical(&model)?;
        let hash = digest(&bytes);
        let directory = open_startup_directory(&a.join(DIRECTORY), true)?;
        let path = directory.path.join(leaf(&hash)?);
        let identity = root_identity(&a)?;
        assert!(read_exact(&a, &identity, &hash).is_err());
        let partial = directory.path.join("pending-crash.manifest");
        write_private_new(&partial, &bytes[..bytes.len() / 2])?;
        assert!(read_exact(&a, &identity, &hash).is_err());
        write_private_new(&path, b"owner-conflict")?;
        assert!(stage(&a, &model).is_err());
        assert!(read_exact(&a, &identity, &hash).is_err());
        assert_eq!(fs::read(path)?, b"owner-conflict");
        assert_eq!(fs::read(partial)?, bytes[..bytes.len() / 2]);
        Ok(())
    }

    #[test]
    fn canonical_hash_alone_never_authorizes_noncanonical_or_wrong_manifest() -> Result<()> {
        use super::super::super::write_private_new;
        let (_tmp, a, _b) = roots()?;
        let mut wrong = model()?;
        wrong.name = "foreign:latest".into();
        let malformed = serde_json::to_vec(&wrong)?;
        let mut noncanonical = canonical(&model()?)?;
        noncanonical.push(b'\n');
        let directory = open_startup_directory(&a.join(DIRECTORY), true)?;
        let identity = root_identity(&a)?;
        for bytes in [malformed, noncanonical] {
            let hash = digest(&bytes);
            write_private_new(&directory.path.join(leaf(&hash)?), &bytes)?;
            assert!(read_exact(&a, &identity, &hash).is_err());
        }
        assert!(leaf("../escape").is_err());
        assert!(leaf(&format!("sha256:{}", "0".repeat(64))).is_err());
        Ok(())
    }

    #[test]
    fn seal_crash_child() -> Result<()> {
        let Some(root) = std::env::var_os("BURNCLOUD_D18_SEAL_FIXTURE_ROOT") else {
            return Ok(());
        };
        let root = std::path::PathBuf::from(root);
        let phase = std::env::var("BURNCLOUD_D18_SEAL_FIXTURE_PHASE")?;
        let choices = root.join("owner-journal");
        let models = root.join("models");
        match phase.as_str() {
            "witness" => {
                super::super::witness_only_fixture(&choices, &models)?;
            }
            "sealed" => {
                stage(&models, &model()?)?;
            }
            "reserved" => {
                super::super::witnessed_group_fixture(&choices, &models, false)?;
            }
            "committed" => {
                super::super::group_fixture(&choices, &models, true)?;
            }
            _ => anyhow::bail!("invalid sealed fixture phase"),
        }
        fs::write(root.join("ready"), b"ready")?;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    #[test]
    fn killed_after_seal_or_record_never_exposes_group_and_complete_stays_protected() -> Result<()>
    {
        use super::super::{AliasState, GroupJournal};
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        for (phase, expected, retain) in [
            ("witness", AliasState::Uncertain, true),
            ("sealed", AliasState::Uncertain, true),
            ("reserved", AliasState::Uncertain, true),
            ("committed", AliasState::Protected, true),
        ] {
            let tmp = tempfile::tempdir()?;
            let root = tmp.path().canonicalize()?;
            let models = root.join("models");
            let choices = root.join("owner-journal");
            fs::create_dir(&models)?;
            let mut child = Command::new(std::env::current_exe()?)
                .args(["--exact", "external_engine::install::peer::startup_commit::group_journal::sealed_manifest::tests::seal_crash_child", "--test-threads=1"])
                .env("BURNCLOUD_D18_SEAL_FIXTURE_ROOT", &root)
                .env("BURNCLOUD_D18_SEAL_FIXTURE_PHASE", phase)
                .stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
            let deadline = Instant::now() + Duration::from_secs(10);
            let ready = loop {
                if root.join("ready").exists() {
                    break true;
                }
                if child.try_wait()?.is_some() || Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let killed = child.kill();
            let waited = child.wait();
            ensure!(ready, "sealed child fixture did not reach phase");
            killed?;
            assert!(!waited?.success());
            let hash = digest(&canonical(&model()?)?);
            if phase == "witness" {
                assert!(read_exact(&models, &root_identity(&models)?, &hash).is_err());
                assert!(super::super::refusal_witness::present(&models)?);
            } else {
                let candidate = read_exact(&models, &root_identity(&models)?, &hash)?;
                assert_eq!(candidate.name, FIXED_ALIAS);
            }
            let disposition = GroupJournal::fixture(&choices, &models).inspect();
            assert_eq!(disposition.alias, expected);
            assert_eq!(disposition.retain_fixed_weight, retain);
            assert!(!models.join("manifests").exists());
            assert_eq!(stage(&models, &model()?)?, hash);
        }
        Ok(())
    }

    #[test]
    fn hardlinked_manifest_cannot_be_accepted_or_overwritten() -> Result<()> {
        use super::super::super::write_private_new;
        let (_tmp, a, b) = roots()?;
        let bytes = canonical(&model()?)?;
        let hash = digest(&bytes);
        let directory = open_startup_directory(&a.join(DIRECTORY), true)?;
        let other = open_startup_directory(&b.join(DIRECTORY), true)?;
        let owner = other.path.join("owner.manifest");
        write_private_new(&owner, &bytes)?;
        let path = directory.path.join(leaf(&hash)?);
        fs::hard_link(&owner, &path)?;
        assert!(read_exact(&a, &root_identity(&a)?, &hash).is_err());
        assert!(stage(&a, &model()?).is_err());
        assert_eq!(fs::read(&owner)?, bytes);
        assert_eq!(fs::read(&path)?, bytes);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlink_directory_and_leaf_are_refused_without_touching_target() -> Result<()> {
        use super::super::super::write_private_new;
        use std::os::unix::fs::symlink;
        let (_tmp, a, b) = roots()?;
        let model = model()?;
        let hash = digest(&canonical(&model)?);
        let other = open_startup_directory(&b.join(DIRECTORY), true)?;
        let owner = other.path.join(leaf(&hash)?);
        write_private_new(&owner, &canonical(&model)?)?;
        symlink(&other.path, a.join(DIRECTORY))?;
        assert!(stage(&a, &model).is_err());
        assert!(read_exact(&a, &root_identity(&a)?, &hash).is_err());
        assert_eq!(fs::read(&owner)?, canonical(&model)?);
        fs::remove_file(a.join(DIRECTORY))?;
        let directory = open_startup_directory(&a.join(DIRECTORY), true)?;
        symlink(&owner, directory.path.join(leaf(&hash)?))?;
        assert!(stage(&a, &model).is_err());
        assert!(read_exact(&a, &root_identity(&a)?, &hash).is_err());
        assert_eq!(fs::read(owner)?, canonical(&model)?);
        Ok(())
    }
}
