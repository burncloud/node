//! A read-side lock of the existing owner generation file. Never creates or
//! repairs a lock or directory; group metadata is not startup authority alone.
#[cfg(unix)]
use super::open_private_file;
use super::{StartupDirectory, open_startup_directory, state_path};
use anyhow::{Context, Result, ensure};
use std::{fs::File, path::PathBuf};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct ExistingLockIdentity {
    state: (u64, u64),
    file: (u64, u64),
}

#[cfg(test)]
impl ExistingLockIdentity {
    pub(super) fn parts(self) -> ((u64, u64), (u64, u64)) {
        (self.state, self.file)
    }
}

pub(super) struct ExistingGenerationLock {
    state: StartupDirectory,
    root: PathBuf,
    file: File,
    #[cfg(windows)]
    hold: crate::store::worker_hold::PrivateReadHold,
    #[cfg(unix)]
    root_identity: (u64, u64),
    #[cfg(unix)]
    state_identity: (u64, u64),
    #[cfg(unix)]
    lock_identity: (u64, u64),
}

impl ExistingGenerationLock {
    pub(super) fn open(guard: &StartupDirectory) -> Result<Self> {
        let state = open_startup_directory(&state_path(&guard.path)?, false)?;
        let path = state.path.join("generation.lock");
        #[cfg(windows)]
        let hold = crate::store::worker_hold::PrivateReadHold::open(&path)?;
        #[cfg(windows)]
        let file = hold.reader()?;
        #[cfg(unix)]
        let file = open_private_file(&path)?;
        file.try_lock()
            .context("existing owner generation is in use")?;
        let lock = Self {
            #[cfg(unix)]
            root_identity: super::directory_identity(&guard.path)?,
            #[cfg(unix)]
            state_identity: super::directory_identity(&state.path)?,
            #[cfg(unix)]
            lock_identity: super::unix_identity(&file.metadata()?),
            state,
            root: guard.path.clone(),
            file,
            #[cfg(windows)]
            hold,
        };
        lock.verify(guard)?;
        Ok(lock)
    }

    pub(super) fn identity(&self) -> ExistingLockIdentity {
        #[cfg(windows)]
        {
            ExistingLockIdentity {
                state: self.state.checked.held_identity(),
                file: self.hold.identity(),
            }
        }
        #[cfg(unix)]
        {
            ExistingLockIdentity {
                state: self.state_identity,
                file: self.lock_identity,
            }
        }
    }

    pub(super) fn verify(&self, guard: &StartupDirectory) -> Result<()> {
        ensure!(
            self.root == guard.path && self.file.metadata()?.is_file(),
            "existing generation lock binding changed"
        );
        #[cfg(windows)]
        {
            guard.checked.verify()?;
            self.state.checked.verify()?;
            self.hold.verify()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current = std::fs::symlink_metadata(self.state.path.join("generation.lock"))?;
            ensure!(
                super::directory_identity(&guard.path)? == self.root_identity
                    && super::directory_identity(&self.state.path)? == self.state_identity
                    && super::unix_identity(&self.file.metadata()?) == self.lock_identity
                    && current.is_file()
                    && current.nlink() == 1
                    && current.mode().trailing_zeros() >= 6
                    && current.uid() == rustix::process::getuid().as_raw()
                    && super::unix_identity(&current) == self.lock_identity,
                "existing generation lock identity changed"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{GenerationLock, private_dir};
    use super::*;
    use std::fs;

    #[test]
    fn existing_read_lock_never_creates_and_excludes_same_owner_writer() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("choices");
        let guard = private_dir(&root)?;
        let state = state_path(&root)?;
        assert!(ExistingGenerationLock::open(&guard).is_err());
        assert!(!state.exists());
        let writer = GenerationLock::open(&guard)?;
        assert!(ExistingGenerationLock::open(&guard).is_err());
        drop(writer);
        let reader = ExistingGenerationLock::open(&guard)?;
        reader.verify(&guard)?;
        assert!(GenerationLock::open(&guard).is_err());
        drop(reader);
        drop(GenerationLock::open(&guard)?);
        let path = state.join("generation.lock");
        fs::rename(&path, state.join("preserved-lock"))?;
        assert!(ExistingGenerationLock::open(&guard).is_err());
        assert!(!path.exists());
        assert!(state.join("preserved-lock").exists());
        Ok(())
    }

    #[test]
    fn existing_read_lock_crash_child() -> Result<()> {
        let Some(root) = std::env::var_os("BURNCLOUD_D18_EXISTING_READ_LOCK_FIXTURE") else {
            return Ok(());
        };
        let root = PathBuf::from(root);
        let guard = open_startup_directory(&root, false)?;
        let reader = ExistingGenerationLock::open(&guard)?;
        fs::write(root.with_file_name("reader-ready"), b"ready")?;
        loop {
            std::hint::black_box(&reader);
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    #[test]
    fn killed_existing_lock_reader_releases_writer_without_recreating_lock() -> Result<()> {
        use super::super::super::{save_startup_selection, startup_selection};
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("choices");
        assert_eq!(save_startup_selection(&root, "cpu")?, 1);
        let lock_path = state_path(&root)?.join("generation.lock");
        let before = fs::read(&lock_path)?;
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--exact", "external_engine::install::peer::startup_commit::existing_lock::tests::existing_read_lock_crash_child", "--nocapture"])
            .env("BURNCLOUD_D18_EXISTING_READ_LOCK_FIXTURE", &root)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
        let checked = (|| -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(15);
            while !root.with_file_name("reader-ready").exists() {
                ensure!(
                    child.try_wait()?.is_none(),
                    "existing lock child exited prematurely"
                );
                ensure!(Instant::now() < deadline, "existing lock child timed out");
                std::thread::sleep(Duration::from_millis(20));
            }
            ensure!(
                save_startup_selection(&root, "vulkan").is_err(),
                "writer acquired existing read lock"
            );
            ensure!(
                startup_selection(&root)? == Some((1, "cpu".into())),
                "read lock changed ordinary selection"
            );
            Ok(())
        })();
        let killed = child.kill();
        let waited = child.wait();
        checked?;
        killed?;
        ensure!(
            !waited?.success(),
            "existing lock reader was not terminated"
        );
        assert_eq!(save_startup_selection(&root, "vulkan")?, 2);
        assert_eq!(startup_selection(&root)?, Some((2, "vulkan".into())));
        assert_eq!(fs::read(&lock_path)?, before);
        Ok(())
    }

    #[test]
    fn existing_read_lock_rejects_changed_owner_lock_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("choices");
        let guard = private_dir(&root)?;
        drop(GenerationLock::open(&guard)?);
        let reader = ExistingGenerationLock::open(&guard)?;
        let state = state_path(&root)?;
        let old = state.with_file_name("preserved-state");
        #[cfg(unix)]
        {
            fs::rename(&state, &old)?;
            let replacement = private_dir(&state)?;
            super::super::write_private_new(&replacement.path.join("generation.lock"), b"")?;
            assert!(reader.verify(&guard).is_err());
            assert!(old.join("generation.lock").exists());
        }
        #[cfg(windows)]
        {
            assert!(fs::rename(&state, &old).is_err());
            reader.verify(&guard)?;
            assert!(state.join("generation.lock").exists());
        }
        Ok(())
    }

    #[test]
    fn existing_read_lock_never_accepts_replaced_identity() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("choices");
        let guard = private_dir(&root)?;
        drop(GenerationLock::open(&guard)?);
        let reader = ExistingGenerationLock::open(&guard)?;
        let path = state_path(&root)?.join("generation.lock");
        let old = path.with_file_name("preserved-lock");
        #[cfg(unix)]
        {
            fs::rename(&path, &old)?;
            super::super::write_private_new(&path, b"")?;
            assert!(reader.verify(&guard).is_err());
            assert!(old.exists());
        }
        #[cfg(windows)]
        {
            assert!(fs::rename(&path, &old).is_err());
            reader.verify(&guard)?;
            assert!(path.exists() && !old.exists());
        }
        Ok(())
    }
}
