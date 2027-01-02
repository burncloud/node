//! Owner-source admission and prepublication provenance are distinct from
//! read-only verification. This is not an authorization for queued transport.
use super::{ancestors, local_absolute, open_source};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
};

const RESERVED: [&str; 2] = [".deployment-group-manifests", ".deployment-group-refusal"];

fn reserved_path(path: &Path) -> bool {
    path.components().any(|component| {
        let Some(name) = component.as_os_str().to_str() else {
            return false;
        };
        #[cfg(windows)]
        let matches = |reserved: &str| {
            name.trim_end_matches(['.', ' '])
                .eq_ignore_ascii_case(reserved)
        };
        #[cfg(not(windows))]
        let matches = |reserved: &str| name == reserved;
        RESERVED.iter().any(|reserved| matches(reserved))
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ObjectIdentity {
    volume: u64,
    file: u64,
}

fn identity(file: &File) -> Result<(ObjectIdentity, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file.metadata()?;
        Ok((
            ObjectIdentity {
                volume: meta.dev(),
                file: meta.ino(),
            },
            meta.nlink(),
        ))
    }
    #[cfg(windows)]
    {
        let info = winapi_util::file::information(file)?;
        ensure!(
            info.file_attributes() & 0x400 == 0,
            "owner source refuses reparse identity"
        );
        Ok((
            ObjectIdentity {
                volume: info.volume_serial_number(),
                file: info.file_index(),
            },
            u64::from(info.number_of_links()),
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        anyhow::bail!("owner source file identity unsupported")
    }
}

fn pin_directory(path: &Path) -> Result<File> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::OFlags;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let access = OFlags::PATH;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let access = OFlags::RDONLY;
        File::from(rustix::fs::open(
            path,
            access | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )?)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;
        // Keep the original object alive but allow legitimate owner retirement.
        fs::OpenOptions::new()
            .access_mode(0x80)
            .share_mode(1 | 2 | 4)
            .custom_flags(0x0020_0000 | 0x0200_0000)
            .open(path)?
    };
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        anyhow::bail!("owner source directory identity unsupported");
    }
    #[cfg(any(unix, windows))]
    {
        ensure!(
            file.metadata()?.is_dir(),
            "owner source ancestor is not a directory"
        );
        identity(&file)?;
        Ok(file)
    }
}

struct AncestorHold {
    path: PathBuf,
    file: File,
    id: ObjectIdentity,
}
impl AncestorHold {
    fn capture(path: &Path) -> Result<Self> {
        let file = pin_directory(path)?;
        let (id, _) = identity(&file)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            id,
        })
    }

    fn verify(&self) -> Result<()> {
        let current = pin_directory(&self.path)?;
        ensure!(
            identity(&self.file)?.0 == self.id && identity(&current)?.0 == self.id,
            "owner source ancestor identity changed"
        );
        Ok(())
    }

    fn require_ordinary(&self) -> Result<()> {
        for name in RESERVED {
            ensure!(
                matches!(
                    fs::symlink_metadata(self.path.join(name)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                ),
                "owner source protected group residue or unavailable ancestor"
            );
        }
        Ok(())
    }
}

// Only inspect the actually configured Store when the selected file lives in
// that root. Foreign standalone owner sources do not consult unrelated journal
// state. Root-local residue on any actual ancestor independently refuses.
#[cfg(windows)]
fn require_configured_root_ordinary(path: &Path) -> Result<()> {
    use crate::external_engine::install::{AliasState, GroupJournal};
    let configured = crate::config::models()?;
    let root = match fs::canonicalize(&configured) {
        Ok(root) => root,
        Err(error) if path.starts_with(&configured) => return Err(error.into()),
        Err(_) => return Ok(()),
    };
    if path.starts_with(&root) {
        let disposition = GroupJournal::for_store(&root).inspect();
        ensure!(
            disposition.alias == AliasState::Ordinary && !disposition.retain_fixed_weight,
            "owner source configured group requires independent authorization"
        );
    }
    Ok(())
}

fn verify_opened_source(
    path: &Path,
    canonical: &Path,
    file: &File,
    expected: u64,
    single_link: bool,
) -> Result<()> {
    let before = identity(file)?;
    let current = open_source(path, expected)?;
    let current = identity(&current)?;
    let after = identity(file)?;
    ensure!(
        before.0 == current.0 && before.0 == after.0,
        "owner source opened file identity changed"
    );
    if single_link {
        ensure!(
            before.1 == 1 && current.1 == 1 && after.1 == 1,
            "fixed owner source hardlink identity changed"
        );
    }
    ensure!(
        fs::canonicalize(path)? == canonical && !reserved_path(canonical),
        "owner source resolved path changed"
    );
    Ok(())
}

pub(in crate::p2p) struct OwnerSource {
    path: PathBuf,
    canonical: PathBuf,
    expected: u64,
    fixed: bool,
    file: File,
    ancestors: Vec<AncestorHold>,
}
impl OwnerSource {
    pub(in crate::p2p) fn admit(path: &Path, expected: u64, digest: &str) -> Result<Self> {
        local_absolute(path)?;
        ensure!(
            !reserved_path(path),
            "explicit owner source is inside a private deployment group directory"
        );
        let file = open_source(path, expected)?;
        let canonical = fs::canonicalize(path)?;
        ensure!(
            !reserved_path(&canonical),
            "explicit owner source resolves into a private deployment group directory"
        );
        let parent = canonical.parent().context("owner source parent missing")?;
        ancestors(parent)?;
        let fixed = super::super::lease::wire::is_fixed_resource(digest)?;
        if fixed {
            ensure!(
                identity(&file)?.1 == 1,
                "fixed owner source has ambiguous hardlinks"
            );
        }
        let ancestors = parent
            .ancestors()
            .map(AncestorHold::capture)
            .collect::<Result<Vec<_>>>()?;
        let source = Self {
            path: path.to_path_buf(),
            canonical,
            expected,
            fixed,
            file,
            ancestors,
        };
        source.verify()?;
        Ok(source)
    }

    fn verify_ancestors(&self) -> Result<()> {
        for hold in &self.ancestors {
            hold.verify()?;
            if self.fixed {
                hold.require_ordinary()?;
            }
        }
        #[cfg(windows)]
        if self.fixed {
            require_configured_root_ordinary(&self.canonical)?;
        }
        Ok(())
    }

    /// Retain the original file and ancestor identities across copy/indexing;
    /// recheck the actual selected origin before creating or publishing a grant.
    pub(in crate::p2p) fn verify(&self) -> Result<()> {
        self.verify_ancestors()?;
        verify_opened_source(
            &self.path,
            &self.canonical,
            &self.file,
            self.expected,
            self.fixed,
        )?;
        self.verify_ancestors()
    }

    pub(in crate::p2p) fn read_handle(&self) -> Result<File> {
        Ok(self.file.try_clone()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};
    use tempfile::tempdir;

    fn model_digest() -> Result<String> {
        let pin = crate::hardware::profile("qwen3-4b").context("fixed model fixture")?;
        Ok(format!("sha256:{}", pin.sha256))
    }

    fn independent_digest(bytes: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn fixed_resource_admission_refuses_real_outside_hardlink_without_erasing_data() -> Result<()> {
        let dir = tempdir()?;
        let managed = dir.path().join("models");
        fs::create_dir(&managed)?;
        fs::create_dir(managed.join(RESERVED[0]))?;
        let original = managed.join("synthetic.gguf");
        let outside = dir.path().join("outside.gguf");
        let bytes = b"metadata fixture, not actual fixed resource";
        fs::write(&original, bytes)?;
        fs::hard_link(&original, &outside)?;
        let len = bytes.len() as u64;
        let fixed_archive =
            "sha256:571974aa30b8930af61d55cbd591d9906daea97d881cbbf9e3c77eb0d9ddab08";
        // This tests the actual opened-file metadata gate for fixed pin identities,
        // not a successful hash verification of synthetic content as official.
        for pin in [&model_digest()?, fixed_archive] {
            let error = OwnerSource::admit(&outside, len, pin)
                .err()
                .context("fixed hardlink admitted")?;
            assert!(error.to_string().contains("ambiguous hardlinks"));
        }
        let ordinary = OwnerSource::admit(&outside, len, &independent_digest(bytes))?;
        assert_eq!(identity(&ordinary.read_handle()?)?.1, 2);
        assert_eq!(fs::read(&outside)?, bytes);
        assert_eq!(fs::read(&original)?, bytes);
        Ok(())
    }

    #[test]
    fn fixed_resource_admission_refuses_actual_group_residue_only_for_fixed_pin() -> Result<()> {
        let dir = tempdir()?;
        let model_root = dir.path().join("models");
        fs::create_dir(&model_root)?;
        fs::create_dir(model_root.join(RESERVED[1]))?;
        let parent = model_root.join("blobs");
        fs::create_dir(&parent)?;
        let file = parent.join("metadata-fixture.gguf");
        let bytes = b"not the independently pinned resource";
        fs::write(&file, bytes)?;
        let len = bytes.len() as u64;
        let error = OwnerSource::admit(&file, len, &model_digest()?)
            .err()
            .context("fixed pin in residue admitted")?;
        assert!(error.to_string().contains("protected group residue"));
        OwnerSource::admit(&file, len, &independent_digest(bytes))?;
        assert_eq!(fs::read(&file)?, bytes);
        assert!(model_root.join(RESERVED[1]).is_dir());
        Ok(())
    }

    #[test]
    fn held_fixed_owner_source_refuses_new_hardlink_and_new_group_residue() -> Result<()> {
        let dir = tempdir()?;
        let first = dir.path().join("first-root");
        let second = dir.path().join("second-root");
        fs::create_dir(&first)?;
        fs::create_dir(&second)?;
        let first_file = first.join("owner.gguf");
        let second_file = second.join("owner.gguf");
        let outside = dir.path().join("outside-hardlink.gguf");
        let data = b"synthetic metadata-only fixture";
        fs::write(&first_file, data)?;
        fs::write(&second_file, data)?;
        let bytes = data.len() as u64;
        let model = model_digest()?;
        // Admission verifies the actual identity/metadata of a known pin,
        // not the official bytes; the subsequent source copy verifies SHA.
        let first_hold = OwnerSource::admit(&first_file, bytes, &model)?;
        let second_hold = OwnerSource::admit(&second_file, bytes, &model)?;
        first_hold.verify()?;
        second_hold.verify()?;
        fs::hard_link(&first_file, &outside)?;
        assert!(first_hold.verify().is_err());
        fs::create_dir(second.join(RESERVED[1]))?;
        assert!(second_hold.verify().is_err());
        let independent = OwnerSource::admit(&outside, bytes, &independent_digest(data))?;
        independent.verify()?;
        let independent_second =
            OwnerSource::admit(&second_file, bytes, &independent_digest(data))?;
        independent_second.verify()?;
        for file in [&first_file, &second_file, &outside] {
            assert_eq!(fs::read(file)?, data);
        }
        assert!(second.join(RESERVED[1]).is_dir());
        Ok(())
    }

    #[test]
    fn held_owner_source_ancestor_replacement_is_detected_and_original_preserved() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path().join("source");
        let old = dir.path().join("old");
        fs::create_dir(&root)?;
        fs::write(root.join("payload"), b"original")?;
        let held = AncestorHold::capture(&root)?;
        held.verify()?;
        fs::rename(&root, &old)?;
        fs::create_dir(&root)?;
        fs::write(root.join("payload"), b"replacement")?;
        assert!(held.verify().is_err());
        assert_eq!(fs::read(old.join("payload"))?, b"original");
        assert_eq!(fs::read(root.join("payload"))?, b"replacement");
        Ok(())
    }

    #[test]
    fn ordinary_opened_owner_source_replaced_file_is_not_readmitted() -> Result<()> {
        let dir = tempdir()?;
        let source = dir.path().join("owner-source");
        let old = dir.path().join("old-source");
        fs::write(&source, b"owner-data")?;
        let canonical = fs::canonicalize(&source)?;
        let opened = open_source(&source, 10)?;
        verify_opened_source(&source, &canonical, &opened, 10, false)?;
        fs::rename(&source, &old)?;
        fs::write(&source, b"other-data")?;
        assert!(verify_opened_source(&source, &canonical, &opened, 10, false).is_err());
        assert_eq!(fs::read(&old)?, b"owner-data");
        assert_eq!(fs::read(&source)?, b"other-data");
        let replacement = OwnerSource::admit(&source, 10, &independent_digest(b"other-data"))?;
        assert_ne!(
            identity(&replacement.read_handle()?)?.0.file,
            identity(&opened)?.0.file
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_source_rejects_actual_symlink_parent() -> Result<()> {
        let dir = tempdir()?;
        let original = dir.path().join("owner-source");
        let link = dir.path().join("owner-link");
        fs::create_dir(&original)?;
        let bytes = b"ordinary data";
        fs::write(original.join("payload"), bytes)?;
        std::os::unix::fs::symlink(&original, &link)?;
        assert!(
            OwnerSource::admit(
                &link.join("payload"),
                bytes.len() as u64,
                &independent_digest(bytes)
            )
            .is_err()
        );
        assert_eq!(fs::read(original.join("payload"))?, bytes);
        Ok(())
    }
}
