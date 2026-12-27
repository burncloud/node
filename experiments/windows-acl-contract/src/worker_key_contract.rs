//! Isolated synthetic Worker credential-file contract. No production key generation,
//! secret output, network listener, or shared-mode change.
use sha2::{Digest, Sha256};
use std::io;

const KEY_FILE: &str = "worker.key";
const MARKER_FILE: &str = "worker.key.commit";
const KEY_BYTES: usize = 65; // 64 lowercase hexadecimal bytes + LF
const MARKER_BYTES: usize = 40;

fn key_hash(bytes: &[u8]) -> io::Result<[u8; 32]> {
    if bytes.len() != KEY_BYTES
        || bytes[64] != b'\n'
        || !bytes[..64]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(io::Error::other("invalid generated Worker key format"));
    }
    Ok(Sha256::digest(&bytes[..64]).into())
}

fn marker(hash: [u8; 32]) -> [u8; MARKER_BYTES] {
    let mut bytes = [0; MARKER_BYTES];
    bytes[..8].copy_from_slice(b"BCKEY001");
    bytes[8..].copy_from_slice(&hash);
    bytes
}

#[cfg(windows)]
mod windows {
    use super::*;
    use cigar_windows_ipc::{
        PrivateStorageDirectory, create_owner_only_credential_file, open_owner_only_credential_file,
    };
    use std::fs;
    use std::io::{Read, Write};
    use std::path::Path;

    fn ensure(ok: bool, message: &'static str) -> io::Result<()> {
        if ok {
            Ok(())
        } else {
            Err(io::Error::other(message))
        }
    }

    // The fixed leaf names cannot introduce an alternate data stream, traversal,
    // or a path supplied by a synthetic child. The directory is pinned first.
    fn new_file(
        root: &PrivateStorageDirectory,
        leaf: &'static str,
        bytes: &[u8],
    ) -> io::Result<()> {
        root.verify()?;
        let mut file = create_owner_only_credential_file(&root.path().join(leaf))?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn read_file(
        root: &PrivateStorageDirectory,
        leaf: &'static str,
        cap: usize,
    ) -> io::Result<Vec<u8>> {
        root.verify()?;
        let file = open_owner_only_credential_file(&root.path().join(leaf))?;
        ensure(
            file.metadata()?.len() <= cap as u64,
            "oversized Worker credential record",
        )?;
        let mut bytes = Vec::new();
        file.take((cap + 1) as u64).read_to_end(&mut bytes)?;
        ensure(bytes.len() <= cap, "oversized Worker credential record")?;
        Ok(bytes)
    }

    fn provision(root: &PrivateStorageDirectory, synthetic: &[u8]) -> io::Result<()> {
        let hash = key_hash(synthetic)?;
        root.verify()?;
        // Existing name (including invalid or reparse-shaped entry) is never
        // repaired in place. Exclusive creation remains the authoritative
        // protection if another process races these preliminary checks.
        for leaf in [KEY_FILE, MARKER_FILE] {
            match fs::symlink_metadata(root.path().join(leaf)) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "Worker credential record already exists",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        // A partial first-use credential is never overwritten, replaced, or
        // silently accepted. Publish the immutable marker after data sync.
        new_file(root, KEY_FILE, synthetic)?;
        new_file(root, MARKER_FILE, &marker(hash))?;
        ensure(read(root)? == hash, "committed Worker key hash mismatch")
    }

    fn read(root: &PrivateStorageDirectory) -> io::Result<[u8; 32]> {
        // Only a verified exact marker+key pair is accepted. No fallback to
        // another record or unverified key file and no key disclosure.
        let key = read_file(root, KEY_FILE, KEY_BYTES)?;
        let hash = key_hash(&key)?;
        let commit = read_file(root, MARKER_FILE, MARKER_BYTES)?;
        ensure(commit == marker(hash), "invalid Worker key commit marker")?;
        Ok(hash)
    }

    fn fixture_key(b: u8) -> [u8; KEY_BYTES] {
        let mut key = [b; KEY_BYTES];
        key[64] = b'\n';
        key
    }

    fn root(path: &Path, create: bool) -> io::Result<PrivateStorageDirectory> {
        PrivateStorageDirectory::open(path, create)
    }

    pub fn child_read(parent: &Path) -> io::Result<()> {
        let parent = parent.canonicalize()?;
        let temp = std::env::temp_dir().canonicalize()?;
        ensure(
            parent.parent() == Some(temp.as_path())
                && parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("burncloud-worker-key-")),
            "invalid synthetic Worker fixture path",
        )?;
        let folder = root(&parent.join("complete"), false)?;
        ensure(
            read(&folder)? == key_hash(&fixture_key(b'a'))?,
            "fresh Worker reader observed incorrect fixture",
        )
    }

    pub fn native_probe() -> io::Result<()> {
        let temp = tempfile::Builder::new()
            .prefix("burncloud-worker-key-")
            .tempdir()?;
        let parent = temp.path().canonicalize()?;
        let expected = key_hash(&fixture_key(b'a'))?;
        let complete = root(&parent.join("complete"), true)?;
        provision(&complete, &fixture_key(b'a'))?;
        ensure(
            read(&complete)? == expected,
            "Worker credential readback mismatch",
        )?;
        ensure(
            provision(&complete, &fixture_key(b'b')).is_err() && read(&complete)? == expected,
            "duplicate provisioning overwrote generated Worker key",
        )?;
        super::super::native::run_worker_key_read_child(&parent)?;
        println!(
            "pass: private Worker key first-use, fresh-process hash readback and no overwrite"
        );

        let incomplete = root(&parent.join("incomplete"), true)?;
        new_file(&incomplete, KEY_FILE, &fixture_key(b'a'))?;
        ensure(
            read(&incomplete).is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
            "valid-shaped uncommitted Worker key was accepted",
        )?;
        ensure(
            provision(&incomplete, &fixture_key(b'b')).is_err(),
            "incomplete Worker key could be overwritten",
        )?;
        new_file(
            &incomplete,
            MARKER_FILE,
            &marker(key_hash(&fixture_key(b'b'))?),
        )?;
        ensure(
            read(&incomplete).is_err_and(|e| e.to_string() == "invalid Worker key commit marker"),
            "Worker key marker for another key accepted",
        )?;
        drop(incomplete);
        let orphan_marker = root(&parent.join("orphan-marker"), true)?;
        new_file(&orphan_marker, MARKER_FILE, &marker(expected))?;
        ensure(
            provision(&orphan_marker, &fixture_key(b'a'))
                .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
                && fs::symlink_metadata(orphan_marker.path().join(KEY_FILE))
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
            "orphan marker caused new key material to be published",
        )?;
        drop(orphan_marker);
        let oversized = root(&parent.join("oversized"), true)?;
        new_file(&oversized, KEY_FILE, &[b'a'; KEY_BYTES + 1])?;
        ensure(
            read(&oversized).is_err_and(|e| e.to_string() == "oversized Worker credential record"),
            "oversized Worker key not rejected before parsing",
        )?;
        drop(oversized);
        println!(
            "pass: uncommitted, mismatched and oversized Worker credential records fail closed"
        );

        let key_path = complete.path().join(KEY_FILE);
        let marker_path = complete.path().join(MARKER_FILE);
        for path in [&key_path, &marker_path] {
            super::super::native::change_fake_acl(path, true)?;
            let rejected =
                read(&complete).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
            super::super::native::change_fake_acl(path, false)?;
            ensure(
                rejected && read(&complete)? == expected,
                "broad Worker credential ACL was accepted",
            )?;
        }
        drop(complete);
        let root_path = parent.join("complete");
        let hardlink_path = root_path.join("synthetic-hardlink.dat");
        fs::hard_link(&key_path, &hardlink_path)?;
        let complete = root(&root_path, false)?;
        ensure(
            read(&complete).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied),
            "hardlinked Worker credential accepted",
        )?;
        drop(complete);
        fs::remove_file(&hardlink_path)?;
        let complete = root(&root_path, false)?;
        ensure(
            read(&complete)? == expected,
            "Worker credential changed after hardlink fixture cleanup",
        )?;
        drop(complete);
        super::super::native::change_fake_acl(&root_path, true)?;
        let rejected =
            root(&root_path, false).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
        super::super::native::change_fake_acl(&root_path, false)?;
        ensure(rejected, "broad Worker key directory ACL accepted")?;
        let complete = root(&root_path, false)?;
        ensure(
            read(&complete)? == expected,
            "Worker credential changed after directory ACL restore",
        )?;
        drop(complete);
        temp.close()?;
        println!("pass: Worker key and commit broad ACL, hardlink and broad root rejected");
        Ok(())
    }
}

#[cfg(windows)]
pub use windows::{child_read, native_probe};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_generated_key_format_and_hash() {
        let mut bytes = [b'a'; KEY_BYTES];
        bytes[64] = b'\n';
        assert_eq!(
            key_hash(&bytes).unwrap(),
            <[u8; 32]>::from(Sha256::digest([b'a'; 64]))
        );
        assert!(key_hash(&bytes[..64]).is_err());
        assert!(key_hash(&[b'a'; KEY_BYTES + 1]).is_err());
        bytes[0] = b'A';
        assert!(key_hash(&bytes).is_err());
        bytes[0] = b' ';
        assert!(key_hash(&bytes).is_err());
        bytes[0] = 0;
        assert!(key_hash(&bytes).is_err());
    }

    #[test]
    fn marker_binds_exact_key_digest_and_version() {
        let a = marker([1; 32]);
        assert_eq!(&a[..8], b"BCKEY001");
        assert_ne!(a, marker([2; 32]));
        assert_ne!(&a[..], &a[..39]);
        assert_eq!(KEY_FILE, "worker.key");
        assert_eq!(MARKER_FILE, "worker.key.commit");
    }
}
