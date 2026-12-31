//! D08: approved, immutable, non-executable repository file distribution.
//! The first edition admits only the exact reviewed file. This is not an
//! arbitrary Git/HTTP downloader, archive extractor, registry or executor.
use super::{Asset, peer, verified_archive};
use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

const REPOSITORY: &str = "burncloud/node";
const COMMIT: &str = "8564e4f1dc2d5f50eb291c415ab91634634cc8b0";
const FILE_PATH: &str = "engines/llama-b13799.json";
const FILE_NAME: &str = "llama-b13799.json";
const BYTES: u64 = 52_367;
const SHA256: &str = "fa8e652b3b2f0adb95a7a0165b4762cc1cc69f9216515c8ac3d51834468c6a53";
const CACHE_TAG: &str = "approved-node-file:v1:8564e4f1dc2d5f50eb291c415ab91634634cc8b0";

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum ApprovedFile {
    /// Exact D08 reviewed public manifest, fixed commit/path/hash.
    #[value(name = "node-engine-manifest-b13799")]
    NodeEngineManifestB13799,
}

impl ApprovedFile {
    fn asset(self) -> Asset {
        Asset {
            name: FILE_NAME.to_owned(),
            bytes: BYTES,
            sha256: SHA256.to_owned(),
            // No origin is available on this path. Unlike engine install,
            // the only operation on these bytes is full identity checking.
            url: String::new(),
        }
    }

    fn identity(self) -> Value {
        json!({"repository":REPOSITORY,"commit":COMMIT,"path":FILE_PATH,
            "file_name":FILE_NAME,"bytes":BYTES,"sha256":SHA256,
            "execution_allowed":false,"scope":"approved single repository file only; source snapshots and code execution not supported"})
    }
}

#[derive(Subcommand)]
pub(crate) enum ArtifactCommand {
    /// Inspect the embedded approved file identity without any network access.
    Show {
        #[arg(long, value_enum)]
        id: ApprovedFile,
    },
    /// Independently verify a local copy. No activation or execution.
    Verify {
        #[arg(long, value_enum)]
        id: ApprovedFile,
        #[arg(long)]
        file: PathBuf,
    },
    /// Start an explicit isolated bounded private source for this exact file.
    SeedOnce {
        #[arg(long, value_enum)]
        id: ApprovedFile,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        work_dir: PathBuf,
        #[arg(long)]
        bind_ip: Ipv4Addr,
        #[arg(long, default_value_t=900, value_parser=clap::value_parser!(u64).range(60..=3600))]
        seconds: u64,
        #[arg(long, default_value_t=15, value_parser=clap::value_parser!(u64).range(1..=3599))]
        min_ready_seconds: u64,
    },
    /// Receive the approved file from an explicitly authorized private ticket.
    /// Direct only; never contact GitHub, activate an engine or share the result.
    PeerFetch {
        #[arg(long, value_enum)]
        id: ApprovedFile,
        #[arg(long)]
        ticket_file: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
    },
}

fn verify_source_file(path: &Path) -> Result<()> {
    // Same local/non-reparse/no-follow source guard as bounded seeding.
    // The opened handle, rather than a second path read, is the digest input.
    let file = crate::p2p::once::open_source(path, BYTES)?;
    let mut bytes = Vec::with_capacity(BYTES as usize);
    file.take(BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == BYTES && format!("{:x}", Sha256::digest(&bytes)) == SHA256,
        "approved repository file SHA-256 mismatch"
    );
    Ok(())
}

fn public_receipt(id: ApprovedFile, transfers: &[Value]) -> Result<Value> {
    ensure!(
        transfers.len() == 1,
        "approved file needs one complete transfer receipt"
    );
    let item = &transfers[0];
    let get = |key: &str| -> Result<u64> {
        let n = item[key]
            .as_u64()
            .context("missing approved-file byte observation")?;
        ensure!(n <= BYTES, "approved-file byte observation exceeds pin");
        Ok(n)
    };
    let received = get("peer_bytes")?;
    let reused = get("reused_bytes")?;
    ensure!(
        item["status"] == "success"
            && item["digest"] == format!("sha256:{SHA256}")
            && get("completed")? == BYTES
            && get("total")? == BYTES
            && get("origin_bytes")? == 0
            && received + reused == BYTES,
        "approved file did not verify against the independent pin"
    );
    let mut direct = 0_u64;
    let mut relay = 0_u64;
    let mut unknown = 0_u64;
    if let Some(sources) = item.get("sources").and_then(Value::as_array) {
        ensure!(sources.len() <= 32, "too many approved-file source rows");
        for source in sources {
            let routes = &source["sampled_route_bytes"];
            let d = routes["direct"].as_u64().context("missing route bytes")?;
            let r = routes["relay"].as_u64().context("missing route bytes")?;
            let u = routes["unknown"].as_u64().context("missing route bytes")?;
            ensure!(
                d <= BYTES && r <= BYTES && u <= BYTES,
                "route bytes exceed pin"
            );
            direct += d;
            relay += r;
            unknown += u;
        }
    }
    ensure!(
        direct + relay + unknown == received && relay == 0,
        "approved-file route accounting mismatch"
    );
    // Never serialize raw tickets, paths, node IDs, peer table or transport
    // endpoints. A received file is data only, not an engine/model manifest.
    Ok(
        json!({"result":"pass","verified":true,"identity":id.identity(),
        "origin_bytes":0,"peer_bytes":received,"reused_bytes":reused,
        "direct_bytes":direct,"relay_bytes":relay,"unknown_bytes":unknown,
        "scope":"exact approved non-executable file identity; not an install, model, or WAN claim"}),
    )
}

impl ArtifactCommand {
    pub(crate) async fn run(self) -> Result<()> {
        match self {
            Self::Show { id } => println!("{}", id.identity()),
            Self::Verify { id, file } => {
                verify_source_file(&file)?;
                println!("{}", json!({"verified":true,"identity":id.identity()}));
            }
            Self::SeedOnce {
                id,
                file,
                work_dir,
                bind_ip,
                seconds,
                min_ready_seconds,
            } => {
                let a = id.asset();
                crate::p2p::once::run_leased_seed(
                    vec![crate::p2p::once::SourcePin {
                        file,
                        digest: format!("sha256:{}", a.sha256),
                        bytes: a.bytes,
                    }],
                    false,
                    work_dir,
                    Some(bind_ip),
                    false,
                    seconds,
                    min_ready_seconds,
                )
                .await?;
            }
            Self::PeerFetch {
                id,
                ticket_file,
                cache_dir,
            } => {
                crate::p2p::once::local_absolute(&ticket_file)?;
                crate::p2p::once::local_absolute(&cache_dir)?;
                let a = id.asset();
                let receipt =
                    peer::receive_approved_file(CACHE_TAG, &a, &ticket_file, &cache_dir).await?;
                // Re-read the final named, non-executable file; never pass it
                // to bundle extraction, engine startup, or a model catalog.
                drop(verified_archive(&receipt.archives.join(FILE_NAME), &a)?);
                println!("{}", public_receipt(id, &receipt.transfers)?);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_file_is_exact_reviewed_catalog_and_non_executable() {
        let a = ApprovedFile::NodeEngineManifestB13799;
        let bytes = include_bytes!("../../../engines/llama-b13799.json");
        assert_eq!(bytes.len() as u64, BYTES);
        assert_eq!(format!("{:x}", Sha256::digest(bytes)), SHA256);
        assert_eq!(a.identity()["commit"], COMMIT);
        assert_eq!(a.identity()["execution_allowed"], false);
        assert!(a.asset().url.is_empty());
        assert!(verify_source_file(Path::new("llama-b13799.json")).is_err());
        verify_source_file(&Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE_PATH)).unwrap();
    }

    #[test]
    fn approved_file_receipts_are_redacted_and_accounted() -> Result<()> {
        let id = ApprovedFile::NodeEngineManifestB13799;
        let mut item = json!({"status":"success","digest":format!("sha256:{SHA256}"),"completed":BYTES,"total":BYTES,
            "peer_bytes":BYTES,"reused_bytes":0,"origin_bytes":0,
            "sources":[{"node_id":"synthetic-private-id","sampled_route_bytes":{"direct":BYTES,"relay":0,"unknown":0}}]});
        let receipt = public_receipt(id, &[item.clone()])?;
        assert_eq!(receipt["direct_bytes"], BYTES);
        assert!(!receipt.to_string().contains("synthetic-private-id"));
        item["digest"] = json!("sha256:wrong");
        assert!(public_receipt(id, &[item.clone()]).is_err());
        item["digest"] = json!(format!("sha256:{SHA256}"));
        item["origin_bytes"] = json!(1);
        assert!(public_receipt(id, &[item]).is_err());
        let reused = json!({"status":"success","digest":format!("sha256:{SHA256}"),"completed":BYTES,"total":BYTES,
            "peer_bytes":0,"reused_bytes":BYTES,"origin_bytes":0});
        assert_eq!(public_receipt(id, &[reused])?["reused_bytes"], BYTES);
        Ok(())
    }
}
