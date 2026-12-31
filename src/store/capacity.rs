//! Conservative, caller-scoped storage snapshots before new model writes.
//! A resumable partial may be sparse; its logical length is not proof of
//! allocated capacity. Existing checkpoints are never changed by preflight.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{io::ErrorKind, path::Path};

const METADATA_ALLOWANCE: u64 = 16 * 1024 * 1024;

pub(crate) fn required_bytes(bytes: u64, metadata_bytes: u64) -> Result<u64> {
    bytes
        .checked_add(metadata_bytes)
        .and_then(|n| n.checked_add(METADATA_ALLOWANCE))
        .context("model cache size overflow")
}

pub(crate) fn caller_available_bytes(parent: &Path) -> Result<u64> {
    // On Windows fs4 uses GetDiskFreeSpaceExW's caller-available value,
    // not the volume-wide total. On Unix use f_bavail, not f_bfree.
    #[cfg(windows)]
    {
        Ok(fs4::available_space(parent)?)
    }
    #[cfg(unix)]
    {
        let stat = rustix::fs::statvfs(parent)?;
        stat.f_bavail
            .checked_mul(stat.f_frsize)
            .context("model cache available space overflow")
    }
}

fn check_capacity(required: u64, available: u64) -> Result<()> {
    if available < required {
        return Err(crate::diagnostics::DeploymentCode::Storage.error(format!(
            "insufficient model cache capacity: requires at least {required} additional bytes, {available} available to caller; use another model cache volume"
        )));
    }
    Ok(())
}

/// The digest-wide transfer lock must remain held from this check through
/// writing. This does not reserve space: concurrent transfers, quotas and
/// allocation may change. No paths, URLs, grants or headers enter a receipt.
pub(crate) fn preflight(
    path: &Path,
    checkpoint_extension: &str,
    bytes: u64,
    metadata_bytes: u64,
) -> Result<Value> {
    ensure!(
        matches!(checkpoint_extension, "partial" | "swarm.part"),
        "invalid model cache checkpoint kind"
    );
    let checkpoint = path.with_extension(checkpoint_extension);
    match std::fs::symlink_metadata(&checkpoint) {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_file(),
                "model cache checkpoint must be a regular file"
            );
            // Do not subtract a sparse file's logical length from the
            // required bytes, or erase a previously verified checkpoint.
            if meta.len() != 0 {
                return Ok(json!({
                    "mode": "resume-allocation-deferred",
                    "model_bytes": bytes,
                    "logical_length_not_allocation": true
                }));
            }
            // A zero-length checkpoint has no retained model bytes. Treat
            // it as a cold plan, without resetting or deleting the file.
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("inspect model cache checkpoint"),
    }
    let required = required_bytes(bytes, metadata_bytes)?;
    let parent = path.parent().context("model cache parent unavailable")?;
    let available = caller_available_bytes(parent).context("query model cache caller capacity")?;
    check_capacity(required, available)?;
    Ok(json!({
        "mode": "cold-caller-space",
        "model_bytes": bytes,
        "required_additional_bytes": required,
        "available_bytes_at_preflight": available,
        "space_is_snapshot": true
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cold_model_capacity_uses_actual_filesystem_without_allocating() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("sha256-fixture");
        let bytes = 8_388_736;
        // Two pieces plus one tail: 32 bytes of SHA + one marker per piece.
        let receipt = preflight(&path, "swarm.part", bytes, 3 * 33)?;
        assert_eq!(receipt["mode"], "cold-caller-space");
        assert_eq!(
            receipt["required_additional_bytes"],
            bytes + 99 + METADATA_ALLOWANCE
        );
        assert!(receipt["space_is_snapshot"].as_bool().unwrap());
        let available = receipt["available_bytes_at_preflight"].as_u64().unwrap();
        assert!(available >= bytes + 99 + METADATA_ALLOWANCE);
        assert!(check_capacity(available + 1, available).is_err());
        assert!(required_bytes(u64::MAX, 1).is_err());
        // Use actual caller-available bytes without allocating a huge file.
        assert!(preflight(&path, "partial", u64::MAX - METADATA_ALLOWANCE, 0).is_err());
        assert!(!path.exists());
        assert!(!path.with_extension("swarm.part").exists());
        assert!(!path.with_extension("partial").exists());
        assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
        let empty = path.with_extension("partial");
        std::fs::write(&empty, [])?;
        assert_eq!(
            preflight(&path, "partial", bytes, 0)?["mode"],
            "cold-caller-space"
        );
        assert!(preflight(&path, "partial", u64::MAX - METADATA_ALLOWANCE, 0).is_err());
        assert_eq!(std::fs::metadata(&empty)?.len(), 0);
        Ok(())
    }

    #[test]
    fn existing_checkpoint_capacity_does_not_claim_allocation_or_mutate_bytes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("sha256-fixture");
        for extension in ["partial", "swarm.part"] {
            let p = path.with_extension(extension);
            std::fs::write(&p, b"preserve previously received bytes")?;
            let receipt = preflight(&path, extension, u64::MAX, 1)?;
            assert_eq!(receipt["mode"], "resume-allocation-deferred");
            assert_eq!(receipt["logical_length_not_allocation"], true);
            assert!(receipt.get("required_additional_bytes").is_none());
            assert_eq!(std::fs::read(&p)?, b"preserve previously received bytes");
        }
        let other = root.path().join("other");
        let directory = other.with_extension("partial");
        std::fs::create_dir(&directory)?;
        assert!(preflight(&other, "partial", 24, 0).is_err());
        assert!(directory.is_dir());
        assert!(!path.exists());
        Ok(())
    }
}
