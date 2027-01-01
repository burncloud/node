//! Mutable digest-cache sidecars must be ordinary, singly linked local files.
//! Refuse suspicious entries without truncating, reading their payload, or
//! trying to repair permissions. This is a filesystem mistake/integrity
//! guard, not a sandbox against the current owner or privileged processes.
use anyhow::{Result, ensure};
use std::{
    fs::{self, File},
    io::ErrorKind,
    path::Path,
};

fn refused() -> anyhow::Error {
    crate::diagnostics::DeploymentCode::CacheUnsafe
        .error("unsafe model cache entry; retain files and check local storage")
}

fn ordinary(meta: &fs::Metadata, directory: bool) -> bool {
    let kind = if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        kind && meta.file_attributes() & 0x400 == 0
    }
    #[cfg(not(windows))]
    {
        !meta.file_type().is_symlink() && kind
    }
}

fn precheck(path: &Path) -> Result<bool> {
    let parent = path.parent().ok_or_else(refused)?;
    ensure!(ordinary(&fs::symlink_metadata(parent)?, true), refused());
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(ordinary(&meta, false), refused());
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn open(path: &Path, write: bool) -> Result<Option<File>> {
    let exists = precheck(path)?;
    if !write && !exists {
        return Ok(None);
    }
    // Creation never truncates. Validate the same opened file before reading
    // or mutating it; the preliminary metadata is not the authority.
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let flags = if write {
            OFlags::RDWR | OFlags::CREATE
        } else {
            OFlags::RDONLY
        };
        File::from(
            rustix::fs::open(
                path,
                flags | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|e| {
                if e == rustix::io::Errno::LOOP {
                    refused()
                } else {
                    std::io::Error::from(e).into()
                }
            })?,
        )
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(write)
            .create(write)
            .truncate(false)
            .custom_flags(0x0020_0000) // FILE_FLAG_OPEN_REPARSE_POINT
            .share_mode(1 | 2) // read/write sharing, not deletion while held
            .open(path)?
    };
    let meta = file.metadata()?;
    ensure!(ordinary(&meta, false), refused());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.nlink() == 1 && meta.uid() == rustix::process::geteuid().as_raw(),
            refused()
        );
    }
    #[cfg(windows)]
    {
        // Safe wrapper around GetFileInformationByHandle, not path-based
        // link metadata or an external command. Already lock-pinned crate.
        let info = winapi_util::file::information(&file)?;
        ensure!(
            info.number_of_links() == 1 && info.file_attributes() & 0x400 == 0,
            refused()
        );
    }
    // Reject a static directory substitution. Cooperating Node writers are
    // serialized by the digest lock; this is not a hostile-owner race proof.
    ensure!(precheck(path)?, refused());
    Ok(Some(file))
}

pub(crate) fn open_read(path: &Path) -> Result<Option<File>> {
    open(path, false)
}

pub(crate) fn open_write(path: &Path) -> Result<File> {
    open(path, true)?.ok_or_else(refused)
}

/// Read-only preflight: open the exact existing leaf to check its identity,
/// but never read any payload. Suspicious files are preserved for the owner.
pub(crate) fn verify_existing(path: &Path) -> Result<()> {
    drop(open_read(path)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_cache_files_and_hardlinks_refuse_before_write() -> Result<()> {
        use std::io::{Read, Write};
        let root = tempfile::tempdir()?;
        let original = root.path().join("owner-original");
        fs::write(&original, b"unrelated owner fixture must survive")?;
        let alias = root.path().join("partial");
        fs::hard_link(&original, &alias)?;
        for problem in [open_write(&alias).err(), open_read(&alias).err()] {
            assert!(problem.is_some());
            assert_eq!(
                crate::diagnostics::DeploymentCode::observed(
                    &problem.unwrap(),
                    crate::diagnostics::DeploymentCode::NoSource
                ),
                crate::diagnostics::DeploymentCode::CacheUnsafe
            );
        }
        assert_eq!(
            fs::read(&original)?,
            b"unrelated owner fixture must survive"
        );
        assert_eq!(fs::read(&alias)?, b"unrelated owner fixture must survive");
        let good = root.path().join("ordinary");
        assert!(open_read(&good)?.is_none());
        let mut out = open_write(&good)?;
        out.write_all(b"retained")?;
        drop(out);
        let mut restored = open_write(&good)?;
        let mut bytes = Vec::new();
        restored.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"retained");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn links_special_files_and_linked_cache_directory_are_refused() -> Result<()> {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir()?;
        let original = root.path().join("sentinel");
        fs::write(&original, b"untouched")?;
        let alias = root.path().join("link");
        symlink(&original, &alias)?;
        assert!(open_write(&alias).is_err());
        assert!(open_read(&alias).is_err());
        assert_eq!(fs::read(&original)?, b"untouched");
        let fifo = root.path().join("pipe");
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )?;
        assert!(open_read(&fifo).is_err());
        assert!(open_write(&fifo).is_err());
        let real_dir = root.path().join("owner-dir");
        fs::create_dir(&real_dir)?;
        let outside = root.path().join("linked-cache");
        symlink(&real_dir, &outside)?;
        assert!(open_write(&outside.join("partial")).is_err());
        assert!(!real_dir.join("partial").exists());
        Ok(())
    }
}
