//! Native Windows Worker credentials. Only an explicit owner provisioning
//! command can create a key and its immutable commit marker. No legacy key
//! migration, directory ACL rewrite, credential output or WSL dependency.
use anyhow::{Context, Result, ensure};
use cigar_windows_ipc::{
    PrivateStorageDirectory, create_owner_only_credential_file, open_owner_only_credential_file,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

const KEY_FILE: &str = "worker.key";
const MARKER_FILE: &str = "worker.key.commit";
const KEY_BYTES: usize = 65;
const MARKER_BYTES: usize = 40;

fn key_hash(bytes: &[u8]) -> Result<[u8; 32]> {
    ensure!(
        bytes.len() == KEY_BYTES
            && bytes[64] == b'\n'
            && bytes[..64]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
        "invalid generated Worker key format"
    );
    Ok(Sha256::digest(&bytes[..64]).into())
}

fn marker(hash: [u8; 32]) -> [u8; MARKER_BYTES] {
    let mut bytes = [0; MARKER_BYTES];
    bytes[..8].copy_from_slice(b"BCKEY001");
    bytes[8..].copy_from_slice(&hash);
    bytes
}

fn open_root(directory: &Path, create: bool) -> Result<PrivateStorageDirectory> {
    ensure!(
        directory.is_absolute(),
        "Worker key directory must be absolute"
    );
    // This safe API opens and retains checked handles for every local NTFS
    // ancestor; it never rewrites an existing ACL or follows a reparse point.
    PrivateStorageDirectory::open(directory, create)
        .context("Worker requires a protected current-owner local NTFS directory")
}

fn new_file(root: &PrivateStorageDirectory, leaf: &'static str, bytes: &[u8]) -> Result<()> {
    root.verify()?;
    let mut file = create_owner_only_credential_file(&root.path().join(leaf))
        .context("Worker credential creation refused")?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_file(root: &PrivateStorageDirectory, leaf: &'static str, cap: usize) -> Result<Vec<u8>> {
    root.verify()?;
    // Validate the exact opened file (owner, protected DACL, regular,
    // no reparse or hardlink): never reopen a path to read the key.
    let file = open_owner_only_credential_file(&root.path().join(leaf))
        .context("invalid owner-only Worker credential file")?;
    ensure!(
        file.metadata()?.len() <= cap as u64,
        "oversized Worker credential record"
    );
    let mut bytes = Vec::new();
    file.take((cap + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= cap, "oversized Worker credential record");
    Ok(bytes)
}

fn read(root: &PrivateStorageDirectory) -> Result<[u8; 32]> {
    let key = read_file(root, KEY_FILE, KEY_BYTES)?;
    let hash = key_hash(&key)?;
    ensure!(
        read_file(root, MARKER_FILE, MARKER_BYTES)? == marker(hash),
        "invalid Worker key commit marker"
    );
    Ok(hash)
}

pub fn hash_from_path(path: &Path) -> Result<[u8; 32]> {
    ensure!(
        path.is_absolute() && path.file_name().is_some_and(|name| name == KEY_FILE),
        "Windows Worker requires the exact generated worker.key file"
    );
    let root = open_root(path.parent().context("invalid Worker key path")?, false)?;
    read(&root)
}

pub fn provision(directory: &Path) -> Result<()> {
    let root = open_root(directory, true)?;
    root.verify()?;
    for leaf in [KEY_FILE, MARKER_FILE] {
        match fs::symlink_metadata(root.path().join(leaf)) {
            Ok(_) => {
                anyhow::bail!("Worker credential record already exists; no overwrite or repair")
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    let mut random = [0u8; 32];
    getrandom::fill(&mut random)
        .map_err(|_| anyhow::anyhow!("Worker key randomness unavailable"))?;
    let mut key = [0u8; KEY_BYTES];
    hex::encode_to_slice(random, &mut key[..64])?;
    key[64] = b'\n';
    let hash = key_hash(&key)?;
    // If interrupted before the marker sync, the reader rejects the key.
    // Existing or incomplete records are never auto-repaired or overwritten.
    new_file(&root, KEY_FILE, &key)?;
    new_file(&root, MARKER_FILE, &marker(hash))?;
    ensure!(read(&root)? == hash, "committed Worker key hash mismatch");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_hash_and_commit_format_are_exact() {
        let mut key = [b'a'; KEY_BYTES];
        key[64] = b'\n';
        let digest: [u8; 32] = Sha256::digest(&key[..64]).into();
        assert_eq!(key_hash(&key).unwrap(), digest);
        assert_ne!(marker(digest), marker([0; 32]));
        assert!(key_hash(&key[..64]).is_err());
        key[0] = b'A';
        assert!(key_hash(&key).is_err());
    }
}
