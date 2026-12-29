//! Exact third-party registry license layers for the two pinned starter weights.
//! Source observations and limits: docs/model-notices/README.md.
//! Only call after the weight digest and size have actually been verified.
const CHAT_DIGEST: &str = "sha256:f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57";
const EMBED_DIGEST: &str =
    "sha256:797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662";
const CHAT_LICENSE: &str =
    include_str!("../docs/model-notices/smollm2-135m-instruct-fp16.LICENSE.txt");
const EMBED_LICENSE: &str = include_str!("../docs/model-notices/all-minilm-22m.LICENSE.txt");

pub fn license(digest: &str, size: u64) -> Option<&'static str> {
    match (digest, size) {
        (CHAT_DIGEST, 270_885_952) => Some(CHAT_LICENSE),
        (EMBED_DIGEST, 45_949_216) => Some(EMBED_LICENSE),
        _ => None,
    }
}

/// Preserve originally supplied license metadata; the registry observation
/// is not a substitute for additional upstream or operator-provided notices.
pub fn fill_if_empty(existing: &mut String, digest: &str, size: u64) {
    if existing.is_empty()
        && let Some(text) = license(digest, size)
    {
        existing.push_str(text);
    }
}

/// An old local manifest may predate these records. Before an operator's
/// explicitly enabled registry push, verify the actual open weight file and
/// rewind that same handle before deriving a missing license. This is not
/// permission to redistribute, nor a mutation of the stored manifest.
pub async fn recover_for_push(
    file: &mut tokio::fs::File,
    existing: &mut String,
    digest: &str,
    size: u64,
) -> anyhow::Result<()> {
    use sha2::Digest;
    use tokio::io::AsyncSeekExt;
    if existing.is_empty()
        && let Some(text) = license(digest, size)
    {
        anyhow::ensure!(
            file.metadata().await?.len() == size
                && format!(
                    "sha256:{:x}",
                    crate::store::hash_file(file).await?.finalize()
                ) == digest,
            "starter weight SHA-256 mismatch; refusing to attach known license"
        );
        file.rewind().await?;
        existing.push_str(text);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn exact_catalog_pins_and_original_license_bytes() {
        for (profile, digest, size, expected) in [
            (
                "chat-small",
                CHAT_DIGEST,
                270_885_952,
                "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",
            ),
            (
                "embedding-small",
                EMBED_DIGEST,
                45_949_216,
                "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
            ),
        ] {
            let pin = crate::hardware::profile(profile).unwrap();
            assert_eq!(pin.digest(), digest);
            assert_eq!(pin.bytes, size);
            let text = license(digest, size).unwrap();
            assert_eq!(text.len(), 11357);
            assert_eq!(format!("{:x}", Sha256::digest(text)), expected);
            assert!(text.contains("Apache License"));
            assert!(license(digest, size - 1).is_none());
        }
    }

    #[tokio::test]
    async fn legacy_push_cannot_attach_to_wrong_bytes() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(tmp.path())
            .await
            .unwrap();
        let mut missing = String::new();
        assert!(
            recover_for_push(&mut file, &mut missing, EMBED_DIGEST, 45_949_216)
                .await
                .is_err()
        );
        assert!(missing.is_empty());
        // Same length is not enough: sparse zero bytes are not the actual GGUF.
        file.set_len(45_949_216).await.unwrap();
        assert!(
            recover_for_push(&mut file, &mut missing, EMBED_DIGEST, 45_949_216)
                .await
                .is_err()
        );
        assert!(missing.is_empty());
        let mut existing = "explicit existing notice".to_owned();
        recover_for_push(&mut file, &mut existing, EMBED_DIGEST, 45_949_216)
            .await
            .unwrap();
        assert_eq!(existing, "explicit existing notice");
    }

    #[test]
    fn never_guess_or_replace_license() {
        let mut existing = "existing upstream notice".to_owned();
        fill_if_empty(&mut existing, CHAT_DIGEST, 270_885_952);
        assert_eq!(existing, "existing upstream notice");

        let mut missing = String::new();
        fill_if_empty(&mut missing, EMBED_DIGEST, 45_949_216);
        assert_eq!(missing, EMBED_LICENSE);
        fill_if_empty(&mut missing, CHAT_DIGEST, 270_885_952);
        assert_eq!(missing, EMBED_LICENSE);

        let mut other = String::new();
        fill_if_empty(&mut other, "sha256:unknown", 45_949_216);
        fill_if_empty(&mut other, CHAT_DIGEST, 45_949_216);
        assert!(other.is_empty());
    }
}
