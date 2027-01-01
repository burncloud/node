//! Verification only for an independently approved local GGUF shard index.
//! Deliberately does not invoke Store, llama.cpp, a peer, registry or service.
use super::{ShardExpectation, inspect_file};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{File, Metadata},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
const MAX_INDEX: u64 = 128 * 1024;
const MAX_SHARDS: usize = 32;
const MAX_TOTAL_TENSORS: u64 = 1_000_000;
const MAX_BYTES: u64 = 1 << 40;

#[derive(Debug, Args)]
pub(crate) struct BundleVerify {
    /// Absolute local directory containing index.json and its exact members.
    #[arg(long)]
    directory: PathBuf,
    /// Independently approved SHA-256 of the original index.json bytes.
    #[arg(long)]
    index_sha256: String,
    /// Independently approved exact size of index.json.
    #[arg(long)]
    index_bytes: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: u32,
    format: String,
    total_tensors: u64,
    shards: Vec<Shard>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Shard {
    filename: String,
    bytes: u64,
    sha256: String,
    tensors: u64,
}

fn canonical_sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_index(index: &Index) -> Result<u64> {
    ensure!(
        index.schema == 1
            && index.format == "gguf-split"
            && (2..=MAX_SHARDS).contains(&index.shards.len())
            && (1..=MAX_TOTAL_TENSORS).contains(&index.total_tensors),
        "unsupported or oversized GGUF shard index"
    );
    let first = &index.shards[0].filename;
    let suffix = format!("-00001-of-{:05}.gguf", index.shards.len());
    let stem = first
        .strip_suffix(&suffix)
        .context("invalid GGUF shard naming or order")?;
    ensure!(
        (1..=120).contains(&stem.len())
            && stem.as_bytes()[0].is_ascii_alphanumeric()
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "invalid GGUF shard basename"
    );
    let mut bytes = 0u64;
    let mut tensors = 0u64;
    let mut hashes = HashSet::new();
    for (ordinal, shard) in index.shards.iter().enumerate() {
        let expected = format!(
            "{stem}-{:05}-of-{:05}.gguf",
            ordinal + 1,
            index.shards.len()
        );
        ensure!(
            shard.filename == expected,
            "invalid GGUF shard naming or order"
        );
        ensure!(
            (24..=MAX_BYTES).contains(&shard.bytes)
                && canonical_sha(&shard.sha256)
                && hashes.insert(shard.sha256.as_str())
                && (1..=MAX_TOTAL_TENSORS).contains(&shard.tensors),
            "invalid or repeated GGUF shard pin"
        );
        bytes = bytes
            .checked_add(shard.bytes)
            .context("GGUF bundle size overflow")?;
        tensors = tensors
            .checked_add(shard.tensors)
            .context("GGUF bundle tensor count overflow")?;
    }
    ensure!(
        bytes <= MAX_BYTES && tensors == index.total_tensors,
        "GGUF shard index totals mismatch"
    );
    Ok(bytes)
}

fn stable(before: &Metadata, after: &Metadata) -> bool {
    let basic = before.is_file()
        && after.is_file()
        && before.len() == after.len()
        && before.modified().is_ok()
        && before.modified().ok() == after.modified().ok();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        basic
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
    }
    #[cfg(windows)]
    {
        basic
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn open_member(dir: &Path, name: &str, bytes: u64) -> Result<File> {
    // Existing native source boundary requires an absolute local ordinary
    // path, validates the same opened nofollow/reparse-rejecting handle.
    crate::p2p::once::open_source(&dir.join(name), bytes)
}

fn verify_index(dir: &Path, expected_index: &str, index_bytes: u64) -> Result<Value> {
    ensure!(
        canonical_sha(expected_index) && (2..=MAX_INDEX).contains(&index_bytes),
        "invalid independently approved index identity"
    );
    let mut file = open_member(dir, "index.json", index_bytes)?;
    let before = file.metadata()?;
    let mut raw = Vec::with_capacity(index_bytes as usize);
    (&mut file).take(index_bytes + 1).read_to_end(&mut raw)?;
    ensure!(
        raw.len() as u64 == index_bytes
            && hex::encode(Sha256::digest(&raw)) == expected_index
            && stable(&before, &file.metadata()?),
        "GGUF shard index identity mismatch"
    );
    let index: Index = serde_json::from_slice(&raw).context("invalid approved GGUF shard index")?;
    let total = validate_index(&index)?;
    // Treat this as an isolated approved bundle, not the ambient filesystem.
    // The engine might discover adjacent shards in a later feature; refuse
    // unlisted directory members now, before opening any additional file.
    let mut members_expected: HashSet<_> =
        index.shards.iter().map(|s| s.filename.as_str()).collect();
    members_expected.insert("index.json");
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        ensure!(
            name.to_str().is_some_and(|n| members_expected.remove(n))
                && entry.file_type()?.is_file(),
            "GGUF bundle directory contains an unlisted or nonordinary member"
        );
    }
    ensure!(
        members_expected.is_empty(),
        "GGUF bundle directory has missing approved members"
    );
    let mut names = HashSet::new();
    let mut architecture = None::<String>;
    let mut members = Vec::new();
    for (ordinal, pin) in index.shards.iter().enumerate() {
        let mut file = open_member(dir, &pin.filename, pin.bytes)?;
        let before = file.metadata()?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 128 * 1024];
        let mut bytes = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            bytes = bytes
                .checked_add(n as u64)
                .context("GGUF shard byte overflow")?;
            ensure!(bytes <= pin.bytes, "GGUF shard grew during verification");
            hasher.update(&buf[..n]);
        }
        ensure!(
            bytes == pin.bytes
                && hex::encode(hasher.finalize()) == pin.sha256
                && stable(&before, &file.metadata()?),
            "GGUF shard size or SHA-256 mismatch"
        );
        file.seek(SeekFrom::Start(0))?;
        let (_, info) = inspect_file(
            file.try_clone()?,
            Some(&ShardExpectation {
                ordinal: ordinal as u64,
                count: index.shards.len() as u64,
                tensors: pin.tensors,
                total_tensors: index.total_tensors,
            }),
            Some(&mut names),
        )?;
        ensure!(
            stable(&before, &file.metadata()?),
            "GGUF shard changed during inspection"
        );
        // Official splitter stores ordinary model metadata in shard zero
        // only. Later shards may omit it; if present, it must agree.
        if ordinal == 0 {
            let arch = info["general.architecture"]
                .as_str()
                .filter(|s| !s.is_empty())
                .context("first GGUF shard lacks architecture")?;
            architecture = Some(arch.to_owned());
        } else if let Some(arch) = info["general.architecture"].as_str() {
            ensure!(
                architecture.as_deref() == Some(arch),
                "GGUF shard architecture mismatch"
            );
        }
        members.push(json!({"ordinal":ordinal+1,"bytes":pin.bytes,"sha256":pin.sha256,"tensors":pin.tensors}));
    }
    ensure!(
        names.len() as u64 == index.total_tensors,
        "GGUF bundle tensor identity count mismatch"
    );
    Ok(
        json!({"schema":1,"scope":"local-read-only-bundle-verification","verified":true,
        "index_sha256":expected_index,"index_bytes":index_bytes,"total_bytes":total,
        "total_tensors":index.total_tensors,"shards":members,
        "installed":false,"activation_supported":false,"shared":false}),
    )
}

impl BundleVerify {
    pub(crate) fn run(self) -> Result<()> {
        let report = verify_index(&self.directory, &self.index_sha256, self.index_bytes)?;
        println!("{}", serde_json::to_string(&report)?);
        Ok(())
    }
}
