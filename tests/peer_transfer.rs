//! Real daemon and QUIC transfers. No internet access or model weights required.
//! All filesystem state, peers, registry credentials, and model data are fixtures.
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::Path as RoutePath,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tempfile::tempdir;
use tokio::{
    io::{AsyncBufReadExt, AsyncSeekExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    time::{sleep, timeout},
};

const EXE: &str = env!("CARGO_BIN_EXE_burncloud");
const MIB: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);
const SECRET: &str = "private chat canary: must not leave the seed";
const AUTH: &str = "test-registry-only";

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

async fn damage(path: &Path, offset: usize) -> Result<()> {
    let mut blob = tokio::fs::OpenOptions::new().write(true).open(path).await?;
    blob.seek(std::io::SeekFrom::Start(offset as u64)).await?;
    blob.write_all(&[0xff]).await?;
    blob.flush().await?;
    blob.sync_all().await?;
    Ok(())
}

// A valid GGUF header and a single F32 tensor. The fixture spans
// 4 MiB pieces with a short tail. Swapping or duplicating pieces changes the hash.
fn weights(mib: u8) -> Bytes {
    fixture(mib, MIB)
}

fn fixture(mib: u8, block: usize) -> Bytes {
    fn text(dst: &mut Vec<u8>, s: &str) {
        dst.extend((s.len() as u64).to_le_bytes());
        dst.extend(s.as_bytes());
    }
    let mut v = Vec::with_capacity(mib as usize * block + 256);
    v.extend(b"GGUF");
    v.extend(3u32.to_le_bytes());
    v.extend(1u64.to_le_bytes());
    v.extend(1u64.to_le_bytes());
    text(&mut v, "general.architecture");
    v.extend(8u32.to_le_bytes());
    text(&mut v, "llama");
    text(&mut v, "test.weight");
    v.extend(1u32.to_le_bytes());
    v.extend((u64::from(mib) * block as u64 / 4).to_le_bytes());
    v.extend(0u32.to_le_bytes());
    v.extend(0u64.to_le_bytes());
    v.resize(v.len().next_multiple_of(32), 0);
    for i in 1..=mib {
        v.resize(v.len() + block, i);
    }
    v.into()
}

struct Daemon {
    process: Child,
    url: String,
    client: Client,
    root: PathBuf,
}

impl Daemon {
    fn command() -> Command {
        let mut cmd = Command::new(EXE);
        // A developer's personal registry, relay settings and proxies must not
        // influence the tests. Never point the CLI at a pre-existing daemon.
        for key in std::env::vars_os().map(|(name, _)| name) {
            let s = key.to_string_lossy().to_ascii_lowercase();
            if s.starts_with("burncloud_")
                || s.starts_with("olama_")
                || s.starts_with("ollama_")
                || s.ends_with("_proxy")
            {
                cmd.env_remove(key);
            }
        }
        #[cfg(feature = "inference")]
        if let Some(bundle) = std::env::var_os("BURNCLOUD_TEST_OFFICIAL_BUNDLE") {
            cmd.env("BURNCLOUD_LLAMA_ENGINE_DIR", bundle)
                .env("BURNCLOUD_LLAMA_BACKEND", "cpu");
        } else {
            cmd.env("BURNCLOUD_LLAMA_ENGINE_DIR", "off");
        }
        cmd.env("TOKIO_WORKER_THREADS", "2").kill_on_drop(true);
        cmd
    }

    async fn start(root: &Path, registry: Option<&str>, limit: Option<usize>) -> Result<Self> {
        Self::with_caps(root, registry, limit, None).await
    }

    async fn with_caps(
        root: &Path,
        registry: Option<&str>,
        download: Option<usize>,
        upload: Option<usize>,
    ) -> Result<Self> {
        Self::with_mode(root, registry, download, upload, None).await
    }

    async fn with_mode(
        root: &Path,
        registry: Option<&str>,
        download: Option<usize>,
        upload: Option<usize>,
        mode: Option<&str>,
    ) -> Result<Self> {
        Self::with_mode_and_relays(root, registry, download, upload, mode, None).await
    }

    async fn with_mode_and_relays(
        root: &Path,
        registry: Option<&str>,
        download: Option<usize>,
        upload: Option<usize>,
        mode: Option<&str>,
        relays: Option<&str>,
    ) -> Result<Self> {
        Self::with_layout(root, registry, download, upload, mode, relays, None).await
    }

    async fn with_layout(
        root: &Path,
        registry: Option<&str>,
        download: Option<usize>,
        upload: Option<usize>,
        mode: Option<&str>,
        relays: Option<&str>,
        layout: Option<&str>,
    ) -> Result<Self> {
        Self::with_layout_and_parallelism(
            root,
            registry,
            download,
            upload,
            mode,
            relays,
            (layout, 2),
        )
        .await
    }

    async fn with_layout_and_parallelism(
        root: &Path,
        registry: Option<&str>,
        download: Option<usize>,
        upload: Option<usize>,
        mode: Option<&str>,
        relays: Option<&str>,
        (layout, parallelism): (Option<&str>, usize),
    ) -> Result<Self> {
        let mut cmd = Self::command();
        if let Some(layout) = layout {
            cmd.env("BURNCLOUD_P2P_EXPERIMENTAL_LAYOUT", layout);
        }
        cmd.arg("serve")
            .env("BURNCLOUD_HOST", "127.0.0.1:0")
            .env("BURNCLOUD_MODELS", root)
            .env("BURNCLOUD_P2P_PARALLELISM", parallelism.to_string())
            .env(
                "BURNCLOUD_REGISTRY",
                registry.unwrap_or("http://127.0.0.1:0"),
            )
            .env("BURNCLOUD_REGISTRY_TOKEN", AUTH);
        if let Some(mode) = mode {
            cmd.env("BURNCLOUD_P2P", mode);
        }
        if let Some(relays) = relays {
            cmd.env("BURNCLOUD_P2P_RELAY_URLS", relays);
        }
        if root.join("sources.txt").is_file() {
            cmd.env("BURNCLOUD_P2P_SOURCES", root.join("sources.txt"));
        }
        if let Some(rate) = upload {
            cmd.env("BURNCLOUD_P2P_UPLOAD_BPS", rate.to_string());
        }
        if let Some(rate) = download {
            cmd.env("BURNCLOUD_P2P_DOWNLOAD_BPS", rate.to_string());
        }
        let mut process = cmd.stdin(Stdio::null()).stderr(Stdio::piped()).spawn()?;
        let mut stderr =
            BufReader::new(process.stderr.take().context("missing daemon log")?).lines();
        let url = timeout(Duration::from_secs(20), async {
            while let Some(line) = stderr.next_line().await? {
                if let Some((_, address)) = line.split_once(" · ") {
                    return Ok::<_, anyhow::Error>(address.trim_end_matches("/ui").to_string());
                }
            }
            anyhow::bail!("daemon exited before announcing its port")
        })
        .await??;
        tokio::spawn(async move { while let Ok(Some(_)) = stderr.next_line().await {} });
        Ok(Self {
            process,
            url,
            client: Client::builder().no_proxy().timeout(TIMEOUT).build()?,
            root: root.into(),
        })
    }

    async fn kill(mut self) -> Result<()> {
        self.process.kill().await?;
        Ok(())
    }

    async fn cli(&self, args: &[&str], input: &str) -> Result<String> {
        let mut cmd = Self::command()
            .args(args)
            .env("BURNCLOUD_HOST", &self.url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        cmd.stdin
            .take()
            .context("missing CLI stdin")?
            .write_all(input.as_bytes())
            .await?;
        let output = timeout(TIMEOUT, cmd.wait_with_output()).await??;
        ensure!(
            output.status.success(),
            "CLI {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?.trim().into())
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let response = self
            .client
            .post(format!("{}/api/{path}", self.url))
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        let record: Value = response.json().await?;
        ensure!(
            status.is_success() && record["error"].is_null(),
            "{path} returned {status} {}",
            record["error"]
        );
        Ok(record)
    }

    async fn status(&self) -> Result<Value> {
        Ok(self
            .client
            .get(format!("{}/api/p2p", self.url))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    fn blob(&self, hash: &str) -> PathBuf {
        self.root.join("blobs").join(hash.replace(':', "-"))
    }

    async fn install(&self, bytes: &Bytes, hash: &str) -> Result<()> {
        self.client
            .post(format!("{}/api/blobs/{hash}", self.url))
            .body(bytes.clone())
            .send()
            .await?
            .error_for_status()?;
        self.post(
            "create",
            json!({
                "model":"demo","files":{"demo.gguf":hash},"system":SECRET,
                "messages":[{"role":"user","content":SECRET}],
                "parameters":{"num_ctx":1536}, "stream":false
            }),
        )
        .await?;
        Ok(())
    }

    async fn share(&self) -> Result<String> {
        let response = self.post("p2p/share", json!({"model":"demo"})).await?;
        Ok(response["ticket"]
            .as_str()
            .context("missing peer ticket")?
            .to_owned())
    }

    async fn reject(&self, ticket: &str) -> Result<()> {
        let r = self
            .client
            .post(format!("{}/api/p2p/fetch", self.url))
            .json(&json!({"model":"rejected","tickets":[ticket],"stream":false}))
            .send()
            .await?;
        ensure!(
            !r.status().is_success(),
            "an invalid source must not produce a successful response"
        );
        ensure!(
            r.json::<Value>().await?["error"].is_string(),
            "missing rejection reason"
        );
        let missing = self
            .client
            .post(format!("{}/api/show", self.url))
            .json(&json!({"model":"rejected"}))
            .send()
            .await?;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    async fn verify(&self, name: &str, hash: &str) -> Result<Value> {
        let data = tokio::fs::read(self.blob(hash)).await?;
        assert_eq!(digest(&data), hash);
        let info = self.post("show", json!({"model":name})).await?;
        assert!(!info.to_string().contains(SECRET));
        Ok(info)
    }
}

#[tokio::test]
async fn receive_only_rejects_fixed_port_and_saved_source_configuration() -> Result<()> {
    let tmp = tempdir()?;
    for mode in ["receive-direct", "receive-relay"] {
        for (key, value) in [
            ("BURNCLOUD_P2P_PORT", "0"),
            ("BURNCLOUD_P2P_SOURCES", "untrusted-source-file"),
        ] {
            let root = tmp.path().join(mode).join(key);
            let output = timeout(
                Duration::from_secs(20),
                Daemon::command()
                    .arg("serve")
                    .env("BURNCLOUD_HOST", "127.0.0.1:0")
                    .env("BURNCLOUD_MODELS", &root)
                    .env("BURNCLOUD_REGISTRY", "off")
                    .env("BURNCLOUD_P2P", mode)
                    .env(key, value)
                    .stdin(Stdio::null())
                    .output(),
            )
            .await??;
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains(
                "receiver-only P2P requires explicit per-request tickets and ephemeral ports"
            ));
            assert!(!root.join("p2p").exists());
        }
    }
    Ok(())
}

fn assert_no_test_capability(root: &Path, ticket: &str, cap: &str) -> Result<()> {
    audit_test_capability(root, ticket, cap, None)
}

// One cancellation/resume regression must keep the same daemon alive to
// prove that its in-memory diagnostic is cleared. Windows holds a mandatory
// byte-range lock on the daemon's empty coordination file. Prove that exact
// file contains zero bytes while live, read every other leaf, and after the
// owned daemon exits audit every file (including the lock) for BOTH grants.
fn assert_no_test_capability_live(root: &Path, ticket: &str, cap: &str) -> Result<()> {
    let lock = root.join(".daemon.lock");
    let meta = std::fs::symlink_metadata(&lock)?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink() && meta.len() == 0,
        "live daemon coordination file must be an empty ordinary file"
    );
    audit_test_capability(root, ticket, cap, Some(&lock))
}

fn audit_test_capability(
    root: &Path,
    ticket: &str,
    cap: &str,
    empty_live_lock: Option<&Path>,
) -> Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let p = entry.path();
        let meta = std::fs::symlink_metadata(&p)?;
        ensure!(
            !meta.file_type().is_symlink(),
            "unexpected generated test path link"
        );
        if meta.is_dir() {
            audit_test_capability(&p, ticket, cap, empty_live_lock)?;
        } else if meta.is_file() {
            if empty_live_lock == Some(p.as_path()) {
                ensure!(
                    meta.len() == 0,
                    "live daemon lock unexpectedly contains bytes"
                );
                continue;
            }
            ensure!(
                meta.len() <= 128 * MIB as u64,
                "unexpected oversized test output"
            );
            let kind = if p.file_name().is_some_and(|name| name == ".daemon.lock") {
                "daemon lock"
            } else if p.extension().is_some_and(|ext| ext == "lock") {
                "transfer lock"
            } else {
                "ordinary test cache file"
            };
            let bytes = std::fs::read(&p)
                .with_context(|| format!("read {kind} during persistence audit"))?;
            assert!(!bytes.windows(ticket.len()).any(|x| x == ticket.as_bytes()));
            assert!(!bytes.windows(cap.len()).any(|x| x == cap.as_bytes()));
        }
    }
    Ok(())
}

#[test]
fn live_persistence_audit_requires_exact_empty_coordination_file() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    let lock = root.join(".daemon.lock");
    std::fs::write(&lock, [])?;
    std::fs::create_dir(root.join("nested"))?;
    std::fs::write(
        root.join("nested").join(".daemon.lock"),
        b"ordinary fixture",
    )?;
    assert_no_test_capability_live(root, "synthetic-ticket", "synthetic-cap")?;
    std::fs::write(&lock, b"not empty")?;
    assert!(assert_no_test_capability_live(root, "synthetic-ticket", "synthetic-cap").is_err());
    Ok(())
}

/// Test-only loopback seeder, not a Windows production P2P share mode. It
/// implements the existing bounded v1 wire protocol with explicit test weights and
/// never reads a model store, real secret, or registry credential.
async fn native_loopback_seed(
    data: Bytes,
) -> Result<(iroh::Endpoint, String, String, tokio::task::JoinSet<()>)> {
    native_seed(data, None).await
}

#[derive(Clone, Copy)]
enum SeedFault {
    None,
    ShortThenReset,
    AlwaysShort,
    WrongHash,
    TableResetOnce,
    TableAlwaysReset,
    TableWrongHash,
    TablePending,
    ColdProbe,
    SlowCapacityProbe,
    PendingAfterFirst,
    PendingAllPieces,
    DelayedTable,
    DelayedTablePaced,
    DeniedTable,
}
async fn native_seed(
    data: Bytes,
    relay: Option<iroh::RelayUrl>,
) -> Result<(iroh::Endpoint, String, String, tokio::task::JoinSet<()>)> {
    native_seed_fault(data, relay, SeedFault::None, Arc::new(AtomicU64::new(0))).await
}
async fn native_seed_fault(
    data: Bytes,
    relay: Option<iroh::RelayUrl>,
    fault: SeedFault,
    first_piece_attempts: Arc<AtomicU64>,
) -> Result<(iroh::Endpoint, String, String, tokio::task::JoinSet<()>)> {
    native_seed_fault_counted(data, relay, fault, first_piece_attempts, None).await
}

async fn native_seed_fault_counted(
    data: Bytes,
    relay: Option<iroh::RelayUrl>,
    fault: SeedFault,
    first_piece_attempts: Arc<AtomicU64>,
    sent_bytes: Option<Arc<AtomicU64>>,
) -> Result<(iroh::Endpoint, String, String, tokio::task::JoinSet<()>)> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use iroh::{
        Endpoint, EndpointAddr, NetReportConfig, RelayMode,
        endpoint::{PortmapperConfig, presets},
    };
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::task::JoinSet;
    const PIECE: usize = 4 * MIB;
    let hash = digest(&data);
    let table: Bytes = data
        .chunks(PIECE)
        .flat_map(|p| Sha256::digest(p).to_vec())
        .collect::<Vec<_>>()
        .into();
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret)
        .map_err(|_| anyhow::anyhow!("test seed randomness unavailable"))?;
    let cap = hex::encode(secret);
    let builder = Endpoint::builder(presets::Minimal)
        .portmapper_config(PortmapperConfig::Disabled)
        .alpns(vec![b"burncloud/gguf/1".to_vec()])
        .clear_ip_transports();
    let (seed, addr) = if let Some(relay) = relay {
        // No direct listener or transport is allowed on these relay-only test
        // seeders. This must not turn into a direct-loopback success.
        let seed = builder
            .relay_mode(RelayMode::custom([relay.clone()]))
            .bind()
            .await?;
        timeout(TIMEOUT, seed.online()).await?;
        ensure!(
            seed.bound_sockets().is_empty(),
            "test seeder has a direct socket"
        );
        ensure!(
            seed.addr().relay_urls().any(|u| u == &relay),
            "test seeder did not register expected relay"
        );
        let addr = EndpointAddr::new(seed.id()).with_relay_url(relay);
        (seed, addr)
    } else {
        let seed = builder
            .relay_mode(RelayMode::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind_addr((Ipv4Addr::LOCALHOST, 0))?
            .bind()
            .await?;
        let addr = EndpointAddr::new(seed.id()).with_ip_addr(
            seed.bound_sockets()
                .into_iter()
                .find(SocketAddr::is_ipv4)
                .context("test seeder socket")?,
        );
        (seed, addr)
    };
    let ticket =
        format!("burncloud1_{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
        "addr":addr,"cap":cap,"content":{"digest":hash,"size":data.len(),"index":digest(&table)}
    }))?));
    let mut sessions = JoinSet::new();
    let endpoint = seed.clone();
    let seed_data = data.clone();
    let saved_test_cap = cap.clone();
    sessions.spawn(async move {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                _=clients.join_next(), if !clients.is_empty()=>{},
                incoming=endpoint.accept()=>{
                    let Some(incoming)=incoming else {break};
                    let data=seed_data.clone(); let table=table.clone(); let cap=cap.clone();
                    let first_piece_attempts=first_piece_attempts.clone();
                    let sent_bytes=sent_bytes.clone();
                    clients.spawn(async move {
                        let Ok(Ok(conn))=timeout(TIMEOUT,incoming).await else {return};
                        let mut streams=JoinSet::new();
                        loop {
                            tokio::select! {
                                _=streams.join_next(), if !streams.is_empty()=>{},
                                incoming=conn.accept_bi(), if streams.len()<8=>{
                                    let Ok((mut send,mut recv))=incoming else {break};
                                    let cap=cap.clone(); let data=data.clone(); let table=table.clone();
                                    let first_piece_attempts=first_piece_attempts.clone();
                                    let sent_bytes=sent_bytes.clone();
                                    streams.spawn(async move {
                                        let request=timeout(TIMEOUT,recv.read_to_end(68)).await??;
                                        let body=if request==cap.as_bytes(){Some(table)} else if request.len()==68 && request.starts_with(cap.as_bytes()) {
                                            let i=u32::from_be_bytes(request[64..].try_into()?) as usize;
                                            i.checked_mul(PIECE).filter(|&start|start<data.len()).map(|start|data.slice(start..(start+PIECE).min(data.len())))
                                        } else {None};
                                        if let Some(b)=body {
                                            if request.len()==64 && matches!(fault, SeedFault::DeniedTable | SeedFault::TableResetOnce | SeedFault::TableAlwaysReset | SeedFault::TableWrongHash | SeedFault::TablePending) {
                                                let attempt = first_piece_attempts.fetch_add(1, Ordering::Relaxed);
                                                match fault {
                                                    SeedFault::DeniedTable => {
                                                        send.write_all(&[1]).await?;
                                                        send.finish()?;
                                                        return Ok(());
                                                    }
                                                    SeedFault::TableResetOnce if attempt==0 => {
                                                        send.reset(7u32.into())?;
                                                        return Ok(());
                                                    }
                                                    SeedFault::TableAlwaysReset => {
                                                        send.reset(7u32.into())?;
                                                        return Ok(());
                                                    }
                                                    SeedFault::TablePending => {
                                                        loop {
                                                            send.write_all(&[2]).await?;
                                                            sleep(Duration::from_secs(8)).await;
                                                        }
                                                    }
                                                    SeedFault::TableWrongHash => {
                                                        let mut bad=b.to_vec();
                                                        bad[0]^=1;
                                                        send.write_all(&[0]).await?;
                                                        send.write_all(&bad).await?;
                                                        send.finish()?;
                                                        return Ok(());
                                                    }
                                                    _ => {}
                                                }
                                            }
                                            if request.len()==64 && matches!(fault, SeedFault::DelayedTable | SeedFault::DelayedTablePaced) {
                                                // Give the initial source time to deliver its
                                                // first piece and enter PENDING on the next.
                                                sleep(Duration::from_secs(3)).await;
                                            }
                                            if request.len()==68 && (matches!(fault, SeedFault::PendingAllPieces) ||
                                                (matches!(fault, SeedFault::PendingAfterFirst) && request[64..]!=[0,0,0,0])) {
                                                if matches!(fault, SeedFault::PendingAllPieces) {
                                                    first_piece_attempts.fetch_add(1, Ordering::Relaxed);
                                                }
                                                // A legitimate protocol heartbeat says that the
                                                // sender is waiting; it is not verified progress.
                                                // Keep the stream pending until the receiver cancels.
                                                loop {
                                                    send.write_all(&[2]).await?;
                                                    sleep(Duration::from_secs(8)).await;
                                                }
                                            }
                                            send.write_all(&[0]).await?;
                                            if request.len()==68 && matches!(fault, SeedFault::DelayedTablePaced) {
                                                // Owner-controlled slow source preparation, not
                                                // emulated real ISP bandwidth or packet loss.
                                                sleep(Duration::from_millis(5_500)).await;
                                            }
                                            // The cold-probe fixture holds the first body past the
                                            // former 750ms spare grace. Counter states 1 (first
                                            // request) and 2 (body prepared); 100+ records an
                                            // early competing stream before the first can verify.
                                            if request.len()==68 && matches!(fault, SeedFault::ColdProbe) {
                                                if request[64..]==[0,0,0,0] {
                                                    first_piece_attempts.fetch_add(1, Ordering::Relaxed);
                                                    sleep(Duration::from_secs(2)).await;
                                                    send.write_all(&b).await?;
                                                    first_piece_attempts.fetch_add(1, Ordering::Relaxed);
                                                    send.finish()?;
                                                    return Ok(());
                                                } else if first_piece_attempts.load(Ordering::Relaxed)<2 {
                                                    first_piece_attempts.fetch_add(100, Ordering::Relaxed);
                                                }
                                            }
                                            // A valid first direct piece just beyond the 20s ramp
                                            // budget must remain serial. Hold piece one briefly to
                                            // catch an early extra piece two if a receiver jumps
                                            // to multi-stream simply because piece zero verified.
                                            if request.len()==68 && matches!(fault, SeedFault::SlowCapacityProbe) {
                                                let index=u32::from_be_bytes(request[64..].try_into()?);
                                                if index<2 {
                                                    let expected=u64::from(index)*2;
                                                    if first_piece_attempts.fetch_add(1,Ordering::Relaxed)!=expected {
                                                        first_piece_attempts.fetch_add(100,Ordering::Relaxed);
                                                    }
                                                    sleep(Duration::from_secs(if index==0 {21} else {2})).await;
                                                    send.write_all(&b).await?;
                                                    first_piece_attempts.fetch_add(1,Ordering::Relaxed);
                                                    send.finish()?;
                                                    return Ok(());
                                                } else if first_piece_attempts.load(Ordering::Relaxed)<4 {
                                                    first_piece_attempts.fetch_add(100,Ordering::Relaxed);
                                                }
                                            }
                                            if request.len()==68 && request[64..]==[0,0,0,0] && !matches!(fault, SeedFault::TableResetOnce) {
                                                let attempt=first_piece_attempts.fetch_add(1,Ordering::Relaxed);
                                                match fault {
                                                    SeedFault::ShortThenReset if attempt==0 => {
                                                        send.write_all(&b[..b.len()/2]).await?;
                                                        // Old v1 seeder that cleanly FINs an incomplete response.
                                                        send.finish()?;
                                                        return Ok(());
                                                    }
                                                    SeedFault::ShortThenReset if attempt==1 => {
                                                        send.reset(1u32.into())?;
                                                        return Ok(());
                                                    }
                                                    SeedFault::AlwaysShort => {
                                                        send.write_all(&b[..b.len()/2]).await?;
                                                        send.finish()?;
                                                        return Ok(());
                                                    }
                                                    SeedFault::WrongHash => {
                                                        let mut bad=b.to_vec();
                                                        bad[0]^=1;
                                                        send.write_all(&bad).await?;
                                                        send.finish()?;
                                                        return Ok(());
                                                    }
                                                    _ => {}
                                                }
                                            }
                                            send.write_all(&b).await?;
                                            if request.len()==68 && let Some(counter)=sent_bytes {
                                                counter.fetch_add(b.len() as u64, Ordering::Relaxed);
                                            }
                                        } else { send.write_all(&[1]).await?; }
                                        send.finish()?;
                                        Ok::<_,anyhow::Error>(())
                                    });
                                }
                            }
                        }
                    });
                }
            }
        }
    });
    Ok((seed, ticket, saved_test_cap, sessions))
}

#[tokio::test]
async fn cold_single_seed_verifies_one_piece_before_opening_extra_streams() -> Result<()> {
    let data = weights(9);
    let hash = digest(&data);
    let probe = Arc::new(AtomicU64::new(0));
    let (_seed, ticket, cap, mut sessions) =
        native_seed_fault(data.clone(), None, SeedFault::ColdProbe, probe.clone()).await?;
    let tmp = tempdir()?;
    let receiver = Daemon::with_mode(tmp.path(), None, None, None, Some("receive-direct")).await?;
    let result = receiver
        .post(
            "p2p/fetch",
            json!({
                "model":"cold-probe","tickets":[ticket],"expected_digest":hash,
                "expected_bytes":data.len(),"stream":false
            }),
        )
        .await?;
    assert_eq!(result["independent_pin_verified"], true);
    assert_eq!(
        probe.load(Ordering::Relaxed),
        2,
        "premature competing stream"
    );
    receiver.verify("cold-probe", &hash).await?;
    assert_eq!(
        tokio::fs::read(receiver.blob(&hash)).await?.as_slice(),
        data.as_ref()
    );
    let status = receiver.status().await?;
    assert_eq!(status["last"]["peer_bytes"], data.len());
    assert_eq!(status["last"]["origin_bytes"], 0);
    assert_eq!(status["last"]["retries"], 0);
    let raw = &status["last"]["phases"]["peer_payload_observation"];
    assert_eq!(raw["raw_body_bytes"], data.len());
    assert_eq!(raw["active_piece_requests"], 0);
    assert_eq!(raw["body_deadlines"], 0);
    assert_eq!(status["network_observation"]["report_status"], "disabled");
    assert!(
        status["network_observation"]
            .get("udp_ipv4_roundtrip")
            .is_none()
    );
    let transport = &status["last"]["phases"]["transport_observation"];
    assert_eq!(transport["dial_attempts"], 1);
    assert_eq!(transport["dial_failures"], 0);
    assert_eq!(transport["table_failures"], 0);
    assert_eq!(transport["peers"].as_array().unwrap().len(), 1);
    let sampled = &transport["peers"][0]["observation"];
    assert_eq!(sampled["selected"]["kind"], "direct_ipv4");
    assert!(sampled["connection_quic_rx_bytes"].as_u64().unwrap() >= data.len() as u64);
    assert!(sampled.get("remote_addr").is_none());
    assert!(matches!(
        raw["peak_piece_requests_per_source"].as_u64(),
        Some(1..=2)
    ));
    receiver.kill().await?;
    assert_no_test_capability(tmp.path(), &ticket, &cap)?;
    sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn pinned_receive_stream_reports_stall_and_cancel_resume_retains_local_task() -> Result<()> {
    let data = weights(9);
    let hash = digest(&data);
    let (_seed, ticket, cap, mut pending_sessions) = native_seed_fault(
        data.clone(),
        None,
        SeedFault::PendingAfterFirst,
        Arc::new(AtomicU64::new(0)),
    )
    .await?;
    let tmp = tempdir()?;
    let receiver = Daemon::with_mode(tmp.path(), None, None, None, Some("receive-direct")).await?;
    let mut response = receiver
        .client
        .post(format!("{}/api/p2p/fetch", receiver.url))
        .timeout(Duration::from_secs(100))
        .json(
            &json!({"model":"stalled-resource","tickets":[ticket],"expected_digest":hash,
            "expected_bytes":data.len(),"stream":true}),
        )
        .send()
        .await?
        .error_for_status()?;
    let mut line_buffer = Vec::new();
    let mut task_id = None;
    let mut last_published_gap = 0u64;
    let mut observed_stall = false;
    let start = Instant::now();
    timeout(Duration::from_secs(75), async {
        'read: while let Some(chunk) = response.chunk().await? {
            line_buffer.extend_from_slice(&chunk);
            ensure!(
                line_buffer.len() <= 1024 * 1024,
                "unexpected unbounded progress frame"
            );
            while let Some(end) = line_buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = line_buffer.drain(..=end).collect();
                let frame: Value = serde_json::from_slice(&line)?;
                ensure!(frame["error"].is_null(), "stalled test unexpectedly failed");
                if let Some(id) = frame["local_resource_task_id"].as_str() {
                    if let Some(ref old) = task_id {
                        assert_eq!(old, id);
                    } else {
                        task_id = Some(id.to_owned());
                    }
                }
                if frame["peer_bytes"] == 4 * MIB as u64 {
                    assert_eq!(frame["completed"], 4 * MIB as u64);
                    assert_eq!(frame["origin_bytes"], 0);
                    let gap = frame["verified_route_health"]["current_gap_ms"]
                        .as_u64()
                        .context("missing live gap")?;
                    assert!(gap >= last_published_gap);
                    last_published_gap = gap;
                    if gap >= 55_000 {
                        ensure!(
                            gap <= 60_000,
                            "interactive observation missed 60 second bound"
                        );
                        observed_stall = true;
                        break 'read;
                    }
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    ensure!(observed_stall, "no live verified-byte stall observation");
    let task_id = task_id.context("missing local resource task identity")?;
    // Dropping the actual stream cancels this receiver job, not its cache.
    drop(response);
    timeout(Duration::from_secs(10), async {
        loop {
            if receiver.status().await?["active"] == json!([]) {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    // Model failure is recorded by the enclosing installation transaction
    // immediately after the download progress entry is retired.
    timeout(Duration::from_secs(5), async {
        loop {
            let report: Value = receiver
                .client
                .get(format!("{}/api/diagnostics", receiver.url))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let failure = &report["model_transfer_failure"];
            if !failure.is_null() {
                assert_eq!(failure["local_resource_task_id"], task_id);
                assert_eq!(failure["stage"], "acquisition");
                assert_eq!(failure["code"], "request-interrupted");
                assert_eq!(failure["next_step"], "refresh-status-before-resuming");
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert!(!receiver.blob(&hash).exists());
    assert!(receiver.blob(&hash).with_extension("swarm.part").is_file());
    assert_no_test_capability_live(tmp.path(), &ticket, &cap)?;
    pending_sessions.abort_all();
    let (_new_seed, new_ticket, new_cap, mut new_sessions) =
        native_loopback_seed(data.clone()).await?;
    let resumed = receiver
        .post(
            "p2p/fetch",
            json!({"model":"stalled-resource","tickets":[new_ticket],
        "expected_digest":hash,"expected_bytes":data.len(),"stream":false}),
        )
        .await?;
    assert_eq!(resumed["local_resource_task_id"], task_id);
    let owned = &resumed["transfer_accounting"];
    assert_eq!(owned["local_resource_task_id"], task_id);
    assert_eq!(owned["reused_bytes"], 4 * MIB as u64);
    assert_eq!(owned["peer_bytes"], data.len() as u64 - 4 * MIB as u64);
    assert_eq!(owned["origin_bytes"], 0);
    assert_eq!(owned["completed"], data.len() as u64);
    let status = receiver.status().await?;
    assert_eq!(status["last"]["local_resource_task_id"], task_id);
    assert_eq!(status["last"]["reused_bytes"], 4 * MIB as u64);
    assert_eq!(
        status["last"]["peer_bytes"],
        data.len() as u64 - 4 * MIB as u64
    );
    assert_eq!(status["last"]["origin_bytes"], 0);
    let diagnostic: Value = receiver
        .client
        .get(format!("{}/api/diagnostics", receiver.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(diagnostic["model_transfer_failure"].is_null());
    receiver.verify("stalled-resource", &hash).await?;
    assert_eq!(
        tokio::fs::read(receiver.blob(&hash)).await?.as_slice(),
        data.as_ref()
    );
    eprintln!(
        "controlled live stall: {} ms gap, cancel and fresh authorized source retained task and reused {} bytes, final SHA verified, elapsed {:.2}s",
        last_published_gap,
        4 * MIB,
        start.elapsed().as_secs_f64()
    );
    receiver.kill().await?;
    assert_no_test_capability(tmp.path(), &ticket, &cap)?;
    assert_no_test_capability(tmp.path(), &new_ticket, &new_cap)?;
    new_sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn serial_pinned_fetch_switches_stalled_peer_without_expanding_streams() -> Result<()> {
    let data = weights(13);
    let hash = digest(&data);
    let primary_bytes = Arc::new(AtomicU64::new(0));
    let alternate_bytes = Arc::new(AtomicU64::new(0));
    let (_primary, first, cap1, mut first_sessions) = native_seed_fault_counted(
        data.clone(),
        None,
        SeedFault::PendingAfterFirst,
        Arc::new(AtomicU64::new(0)),
        Some(primary_bytes.clone()),
    )
    .await?;
    let (_alternate, second, cap2, mut second_sessions) = native_seed_fault_counted(
        data.clone(),
        None,
        SeedFault::DelayedTable,
        Arc::new(AtomicU64::new(0)),
        Some(alternate_bytes.clone()),
    )
    .await?;
    let root = tempdir()?;
    let receiver = Daemon::with_layout_and_parallelism(
        root.path(),
        None,
        None,
        None,
        Some("receive-direct"),
        None,
        (None, 1),
    )
    .await?;
    let start = Instant::now();
    let result = receiver
        .post(
            "p2p/fetch",
            json!({"model":"serial-alternate","tickets":[first,second],
        "expected_digest":hash,"expected_bytes":data.len(),"stream":false}),
        )
        .await?;
    assert_eq!(result["status"], "success");
    assert_eq!(result["independent_pin_verified"], true);
    let status = receiver.status().await?;
    let last = &status["last"];
    assert_eq!(status["parallelism"], 1);
    assert_eq!(last["serial_source_handoffs"], 1);
    let handoff = last["last_serial_handoff_ms"]
        .as_u64()
        .context("missing serial handoff time")?;
    ensure!(
        (30_000..=45_000).contains(&handoff),
        "handed over outside bounded observation: {handoff}"
    );
    assert_eq!(last["peer_bytes"], data.len() as u64);
    assert_eq!(last["origin_bytes"], 0);
    assert_eq!(last["reused_bytes"], 0);
    assert_eq!(last["hedges"], 0);
    assert_eq!(last["retries"], 1);
    assert_eq!(last["peers"], 2);
    assert_eq!(last["phases"]["verified_table_sources"], 2);
    assert_eq!(
        last["phases"]["peer_payload_observation"]["peak_piece_requests"],
        1
    );
    assert_eq!(
        last["phases"]["peer_payload_observation"]["active_piece_requests"],
        0
    );
    assert_eq!(primary_bytes.load(Ordering::Relaxed), 4 * MIB as u64);
    assert_eq!(
        alternate_bytes.load(Ordering::Relaxed),
        data.len() as u64 - 4 * MIB as u64
    );
    let max_gap = last["verified_route_health"]["max_gap_ms"]
        .as_u64()
        .context("missing verified progress gap")?;
    ensure!(
        max_gap <= 60_000,
        "automatic alternate exceeded verified progress gap: {max_gap}"
    );
    receiver.verify("serial-alternate", &hash).await?;
    assert_eq!(
        tokio::fs::read(receiver.blob(&hash)).await?.as_slice(),
        data.as_ref()
    );
    eprintln!(
        "controlled serial handoff at {handoff}ms, maximum verified gap {max_gap}ms, peak streams 1, exact {} bytes, zero origin, total {:.2}s",
        data.len(),
        start.elapsed().as_secs_f64()
    );
    receiver.kill().await?;
    assert_no_test_capability(root.path(), &first, &cap1)?;
    assert_no_test_capability(root.path(), &second, &cap2)?;
    first_sessions.abort_all();
    second_sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn pinned_tail_uses_table_verified_alternate_before_any_payload_from_it() -> Result<()> {
    for (mib, reused, pinned) in [(1u8, 0, true), (65, 64 * MIB, true), (1, 0, false)] {
        let data = weights(mib);
        let hash = digest(&data);
        let primary_requests = Arc::new(AtomicU64::new(0));
        let primary_bytes = Arc::new(AtomicU64::new(0));
        let alternate_bytes = Arc::new(AtomicU64::new(0));
        let (_primary, first, cap1, mut first_sessions) = native_seed_fault_counted(
            data.clone(),
            None,
            SeedFault::PendingAllPieces,
            primary_requests.clone(),
            Some(primary_bytes.clone()),
        )
        .await?;
        let (_alternate, second, cap2, mut second_sessions) = native_seed_fault_counted(
            data.clone(),
            None,
            SeedFault::DelayedTable,
            Arc::new(AtomicU64::new(0)),
            Some(alternate_bytes.clone()),
        )
        .await?;
        let root = tempdir()?;
        let receiver = Daemon::with_layout_and_parallelism(
            root.path(),
            None,
            None,
            None,
            Some("receive-direct"),
            None,
            (None, 2),
        )
        .await?;
        if reused > 0 {
            let file = receiver.blob(&hash);
            std::fs::create_dir_all(file.parent().context("blob dir")?)?;
            let mut saved = vec![0; data.len()];
            saved[..reused].copy_from_slice(&data[..reused]);
            std::fs::write(file.with_extension("swarm.part"), &saved)?;
            let mut map = vec![1; reused / (4 * MIB)];
            map.push(0);
            std::fs::write(file.with_extension("swarm.map"), map)?;
        }
        let start = Instant::now();
        let mut request =
            json!({"model":"table-verified-tail","tickets":[first,second],"stream":false});
        if pinned {
            request["expected_digest"] = json!(hash);
            request["expected_bytes"] = json!(data.len());
        }
        let attempt = timeout(
            Duration::from_secs(if pinned { 45 } else { 15 }),
            receiver.post("p2p/fetch", request),
        )
        .await;
        if !pinned {
            assert!(attempt.is_err(), "unpinned transfer unexpectedly hedged");
            assert_eq!(primary_requests.load(Ordering::Relaxed), 1);
            assert_eq!(alternate_bytes.load(Ordering::Relaxed), 0);
            assert!(!receiver.blob(&hash).exists());
            receiver.kill().await?;
            assert_no_test_capability(root.path(), &first, &cap1)?;
            assert_no_test_capability(root.path(), &second, &cap2)?;
            first_sessions.abort_all();
            second_sessions.abort_all();
            continue;
        }
        let result = attempt??;
        assert_eq!(result["status"], "success");
        assert_eq!(result["independent_pin_verified"], true);
        let status = receiver.status().await?;
        let last = &status["last"];
        assert_eq!(status["parallelism"], 2);
        assert_eq!(last["phases"]["verified_table_sources"], 2);
        assert_eq!(last["hedges"], 1);
        assert_eq!(last["retries"], 0);
        assert_eq!(last["serial_source_handoffs"], 0);
        assert_eq!(last["peers"], 1);
        assert_eq!(last["peer_bytes"], data.len() - reused);
        assert_eq!(last["origin_bytes"], 0);
        assert_eq!(last["reused_bytes"], reused);
        assert_eq!(last["completed"], data.len());
        assert_eq!(
            last["phases"]["peer_payload_observation"]["peak_piece_requests"],
            2
        );
        assert_eq!(
            last["phases"]["peer_payload_observation"]["active_piece_requests"],
            0
        );
        assert_eq!(primary_requests.load(Ordering::Relaxed), 1);
        assert_eq!(primary_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(
            alternate_bytes.load(Ordering::Relaxed),
            (data.len() - reused) as u64
        );
        receiver.verify("table-verified-tail", &hash).await?;
        assert_eq!(
            tokio::fs::read(receiver.blob(&hash)).await?.as_slice(),
            data.as_ref()
        );
        eprintln!(
            "controlled pinned tail: reused {reused} bytes, {} alternate bytes, zero origin, peak streams 2, elapsed {:.2}s",
            data.len() - reused,
            start.elapsed().as_secs_f64()
        );
        receiver.kill().await?;
        assert_no_test_capability(root.path(), &first, &cap1)?;
        assert_no_test_capability(root.path(), &second, &cap2)?;
        first_sessions.abort_all();
        second_sessions.abort_all();
    }
    Ok(())
}

#[tokio::test]
#[ignore = "explicit 300+ second controlled serial-handoff profile; run by exact name, not every ordinary build"]
async fn serial_pinned_handoff_long_paced_alternate_profile() -> Result<()> {
    // A bounded same-host long run, not real carrier/WAN or GPU acceptance.
    // 216 MiB + tail: the first source serves 4 MiB then PENDING;
    // the alternate supplies the remaining pieces, paced at 5.5s each.
    let data = weights(216);
    let hash = digest(&data);
    let primary_bytes = Arc::new(AtomicU64::new(0));
    let alternate_bytes = Arc::new(AtomicU64::new(0));
    let (_primary, first, cap1, mut first_sessions) = native_seed_fault_counted(
        data.clone(),
        None,
        SeedFault::PendingAfterFirst,
        Arc::new(AtomicU64::new(0)),
        Some(primary_bytes.clone()),
    )
    .await?;
    let (_alternate, second, cap2, mut second_sessions) = native_seed_fault_counted(
        data.clone(),
        None,
        SeedFault::DelayedTablePaced,
        Arc::new(AtomicU64::new(0)),
        Some(alternate_bytes.clone()),
    )
    .await?;
    let root = tempdir()?;
    let receiver = Daemon::with_layout_and_parallelism(
        root.path(),
        None,
        None,
        None,
        Some("receive-direct"),
        None,
        (None, 1),
    )
    .await?;
    let start = Instant::now();
    let request = receiver
        .client
        .post(format!("{}/api/p2p/fetch", receiver.url))
        .timeout(Duration::from_secs(420))
        .json(
            &json!({"model":"serial-long-alternate","tickets":[first,second],"expected_digest":hash,
            "expected_bytes":data.len(),"stream":false}),
        );
    let run = tokio::spawn(async move { request.send().await });
    let mut samples = Vec::<(u64, u64)>::new();
    while !run.is_finished() {
        let p = receiver.status().await?;
        let f = &p["active"][0];
        if let (Some(ms), Some(peer)) = (
            f["verified_route_health"]["observed_elapsed_ms"].as_u64(),
            f["peer_bytes"].as_u64(),
        ) && samples.last().is_none_or(|(previous, _)| ms > *previous)
        {
            samples.push((ms, peer));
            assert_eq!(f["origin_bytes"], 0);
            assert!(
                f["phases"]["peer_payload_observation"]["peak_piece_requests"]
                    .as_u64()
                    .unwrap_or(0)
                    <= 1
            );
            if ms >= 300_000 {
                assert!(f["verified_route_health"]["recent_bps"].as_u64().unwrap() >= 524_288);
            }
        }
        ensure!(
            start.elapsed() < Duration::from_secs(415),
            "controlled long transfer exceeded bound"
        );
        sleep(Duration::from_secs(10)).await;
    }
    let response = run.await??.error_for_status()?;
    let result: Value = response.json().await?;
    assert_eq!(result["status"], "success");
    let status = receiver.status().await?;
    let last = &status["last"];
    let elapsed = last["elapsed_ms"]
        .as_u64()
        .context("missing actual duration")?;
    ensure!(
        (300_000..=420_000).contains(&elapsed),
        "long profile duration mismatch: {elapsed}"
    );
    assert_eq!(last["serial_source_handoffs"], 1);
    assert_eq!(last["retries"], 1);
    assert_eq!(last["hedges"], 0);
    assert_eq!(last["peer_bytes"], data.len() as u64);
    assert_eq!(last["origin_bytes"], 0);
    assert_eq!(last["reused_bytes"], 0);
    assert_eq!(
        last["phases"]["peer_payload_observation"]["peak_piece_requests"],
        1
    );
    assert_eq!(
        last["phases"]["peer_payload_observation"]["active_piece_requests"],
        0
    );
    let h = &last["verified_route_health"];
    let max_gap = h["max_gap_ms"]
        .as_u64()
        .context("missing max verified gap")?;
    let rate = (data.len() as u64) * 1000 / elapsed;
    ensure!(
        rate >= 524_288 && max_gap <= 60_000 && h["recent_bps"].as_u64().unwrap() >= 524_288,
        "strict controlled rate/gap not met"
    );
    samples.push((elapsed, data.len() as u64));
    let mut min_rolling = u64::MAX;
    let mut windows = 0;
    for i in 0..samples.len() {
        let (end, bytes) = samples[i];
        if end < 300_000 {
            continue;
        }
        if let Some(&(begin, previous)) = samples[..i]
            .iter()
            .rev()
            .find(|(t, _)| end.saturating_sub(*t) >= 120_000)
        {
            let duration = end - begin;
            ensure!(
                duration <= 145_000 && bytes >= previous,
                "invalid independent rolling sample"
            );
            let speed = (bytes - previous) * 1000 / duration;
            min_rolling = min_rolling.min(speed);
            windows += 1;
            ensure!(
                speed >= 524_288,
                "independent 120s controlled rate below threshold: {speed}"
            );
        }
    }
    ensure!(
        windows >= 2,
        "too few independently recomputed long-window observations"
    );
    assert_eq!(primary_bytes.load(Ordering::Relaxed), 4 * MIB as u64);
    assert_eq!(
        alternate_bytes.load(Ordering::Relaxed),
        data.len() as u64 - 4 * MIB as u64
    );
    receiver.verify("serial-long-alternate", &hash).await?;
    eprintln!(
        "controlled paced serial handoff: elapsed_ms={elapsed} overall_bps={rate} min_independent_rolling_bps={min_rolling} windows={windows} max_gap_ms={max_gap} peer_bytes={} origin=0 peak_streams=1",
        data.len()
    );
    receiver.kill().await?;
    for file in std::fs::read_dir(root.path().join("blobs"))? {
        let entry = file?;
        if entry.metadata()?.len() <= 128 * MIB as u64 {
            let bytes = std::fs::read(entry.path())?;
            assert!(!bytes.windows(first.len()).any(|x| x == first.as_bytes()));
            assert!(!bytes.windows(second.len()).any(|x| x == second.as_bytes()));
            assert!(!bytes.windows(cap1.len()).any(|x| x == cap1.as_bytes()));
            assert!(!bytes.windows(cap2.len()).any(|x| x == cap2.as_bytes()));
        }
    }
    first_sessions.abort_all();
    second_sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn slow_single_seed_valid_first_piece_keeps_next_request_serial() -> Result<()> {
    let data = weights(9);
    let hash = digest(&data);
    let probe = Arc::new(AtomicU64::new(0));
    let (_seed, ticket, cap, mut sessions) = native_seed_fault(
        data.clone(),
        None,
        SeedFault::SlowCapacityProbe,
        probe.clone(),
    )
    .await?;
    let tmp = tempdir()?;
    let receiver = Daemon::with_mode(tmp.path(), None, None, None, Some("receive-direct")).await?;
    let result = receiver
        .post(
            "p2p/fetch",
            json!({
                "model":"slow-capacity-probe","tickets":[ticket],"expected_digest":hash,
                "expected_bytes":data.len(),"stream":false
            }),
        )
        .await?;
    assert_eq!(result["independent_pin_verified"], true);
    assert_eq!(
        probe.load(Ordering::Relaxed),
        4,
        "slow verified piece opened competing streams"
    );
    receiver.verify("slow-capacity-probe", &hash).await?;
    assert_eq!(
        tokio::fs::read(receiver.blob(&hash)).await?.as_slice(),
        data.as_ref()
    );
    let status = receiver.status().await?;
    assert_eq!(status["last"]["peer_bytes"], data.len());
    assert_eq!(status["last"]["origin_bytes"], 0);
    assert_eq!(status["last"]["retries"], 0);
    let phases = &status["last"]["phases"];
    assert!(phases["first_verified_peer_piece_ms"].as_u64().unwrap() >= 21000);
    let raw = &phases["peer_payload_observation"];
    assert_eq!(raw["raw_body_bytes"], data.len());
    assert_eq!(raw["peak_piece_requests_per_source"], 1);
    assert_eq!(raw["active_piece_requests"], 0);
    assert_eq!(raw["body_deadlines"], 0);
    receiver.kill().await?;
    assert_no_test_capability(tmp.path(), &ticket, &cap)?;
    sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn single_seed_recovers_short_fin_and_reset_without_accepting_bad_bytes() -> Result<()> {
    let data = weights(9);
    let hash = digest(&data);
    let attempts = Arc::new(AtomicU64::new(0));
    let (_seed, ticket, cap, mut sessions) = native_seed_fault(
        data.clone(),
        None,
        SeedFault::ShortThenReset,
        attempts.clone(),
    )
    .await?;
    let tmp = tempdir()?;
    let receiver = Daemon::with_mode(tmp.path(), None, None, None, Some("receive-direct")).await?;
    let res=receiver.post("p2p/fetch",json!({"model":"recover","tickets":[ticket],"expected_digest":hash,"expected_bytes":data.len(),"stream":false})).await?;
    assert_eq!(res["independent_pin_verified"], true);
    receiver.verify("recover", &hash).await?;
    assert_eq!(
        tokio::fs::read(receiver.blob(&hash)).await?.as_slice(),
        data.as_ref()
    );
    let status = receiver.status().await?;
    assert_eq!(status["last"]["peer_bytes"], data.len());
    assert_eq!(status["last"]["origin_bytes"], 0);
    assert_eq!(status["last"]["retries"], 2);
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    let phases = &status["last"]["phases"];
    assert_eq!(phases["verified_table_sources"], 1);
    let ordered = [
        "first_handshake_ms",
        "first_verified_table_ms",
        "cache_scan_complete_ms",
        "first_peer_payload_ms",
        "first_verified_peer_piece_ms",
        "observed_elapsed_ms",
    ]
    .map(|key| phases[key].as_u64().expect("observed phase"));
    assert!(ordered.windows(2).all(|times| times[0] <= times[1]));
    receiver.kill().await?;
    assert_no_test_capability(tmp.path(), &ticket, &cap)?;
    sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn single_seed_repeated_short_fin_is_bounded_and_wrong_hash_never_retried() -> Result<()> {
    // Keep the original multi-piece fault cases and add single-piece
    // variants, where no independent valid tail can complete.
    for (fault, maximum, mib) in [
        (SeedFault::AlwaysShort, 4, 5),
        (SeedFault::WrongHash, 1, 5),
        (SeedFault::AlwaysShort, 4, 3),
        (SeedFault::WrongHash, 1, 3),
    ] {
        let data = weights(mib);
        let hash = digest(&data);
        let attempts = Arc::new(AtomicU64::new(0));
        let (_seed, ticket, cap, mut sessions) =
            native_seed_fault(data.clone(), None, fault, attempts.clone()).await?;
        let tmp = tempdir()?;
        let receiver =
            Daemon::with_mode(tmp.path(), None, None, None, Some("receive-direct")).await?;
        let response = receiver
            .client
            .post(format!("{}/api/p2p/fetch", receiver.url))
            .json(
                &json!({"model":"refused","tickets":[ticket],"expected_digest":hash,
                "expected_bytes":data.len(),"stream":true}),
            )
            .send()
            .await?
            .error_for_status()?;
        let text = response.text().await?;
        let frames = text
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let terminal = frames.last().context("missing terminal model refusal")?;
        let code = if matches!(fault, SeedFault::WrongHash) {
            "integrity-rejected"
        } else {
            "source-exhausted"
        };
        assert_eq!(terminal["code"], code);
        assert!(terminal["error"].is_string() && frames.iter().all(|f| f["status"] != "success"));
        assert!(!text.contains(&ticket) && !text.contains(&cap));
        assert!(!receiver.blob(&hash).exists());
        let map = tokio::fs::read(receiver.blob(&hash).with_extension("swarm.map")).await?;
        assert_eq!(
            map[0], 0,
            "rejected bytes must never mark the piece complete"
        );
        assert_eq!(attempts.load(Ordering::Relaxed), maximum);
        let status = receiver.status().await?;
        let last = &status["last"];
        let diagnostic: Value = receiver
            .client
            .get(format!("{}/api/diagnostics", receiver.url))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let failure = &diagnostic["model_transfer_failure"];
        assert_eq!(
            failure["local_resource_task_id"],
            last["local_resource_task_id"]
        );
        assert_eq!(failure["stage"], "acquisition");
        if matches!(fault, SeedFault::WrongHash) {
            assert_eq!(failure["code"], "integrity-rejected");
            assert_eq!(
                failure["next_step"],
                "verify-pinned-resource-and-retain-cache"
            );
        } else {
            assert_eq!(failure["code"], "source-exhausted");
            assert_eq!(
                failure["next_step"],
                "check-approved-source-and-retain-cache"
            );
        }
        let public = diagnostic.to_string();
        assert!(
            !public.contains(&ticket) && !public.contains(&cap) && !public.contains(&receiver.url)
        );
        assert_eq!(failure.as_object().unwrap().len(), 4);
        // Only piece zero is intentionally corrupted. A different in-flight
        // piece may legitimately complete before the sender is refused.
        // Reconcile every marked piece against the exact original fixture.
        let part = tokio::fs::read(receiver.blob(&hash).with_extension("swarm.part")).await?;
        assert_eq!(map.len(), data.len().div_ceil(4 * MIB));
        let mut verified_bytes = 0;
        for (i, bit) in map.iter().copied().enumerate() {
            assert!(bit <= 1);
            if bit == 1 {
                let start = i * 4 * MIB;
                let end = (start + 4 * MIB).min(data.len());
                assert_eq!(&part[start..end], &data[start..end]);
                verified_bytes += end - start;
            }
        }
        if mib == 3 {
            assert_eq!(verified_bytes, 0);
        }
        assert_eq!(last["peer_bytes"], verified_bytes);
        assert_eq!(last["peers"], u64::from(verified_bytes > 0));
        let phases = &last["phases"];
        assert_eq!(phases["verified_table_sources"], 1);
        assert!(phases["first_peer_payload_ms"].is_u64());
        assert_eq!(
            phases["first_verified_peer_piece_ms"].is_u64(),
            verified_bytes > 0
        );
        let raw = &phases["peer_payload_observation"];
        assert!(raw["raw_body_bytes"].as_u64().unwrap() > verified_bytes as u64);
        assert!(raw["last_payload_ms"].is_u64());
        assert_eq!(raw["active_piece_requests"], 0);
        assert_eq!(raw["body_deadlines"], 0);
        receiver.kill().await?;
        assert_no_test_capability(tmp.path(), &ticket, &cap)?;
        sessions.abort_all();
    }
    Ok(())
}

#[tokio::test]
async fn single_seed_cache_alias_refused_before_dial_and_never_changes_owner_file() -> Result<()> {
    let data = weights(1);
    let hash = digest(&data);
    let sent = Arc::new(AtomicU64::new(0));
    let (_seed, ticket, cap, mut sessions) = native_seed_fault_counted(
        data.clone(),
        None,
        SeedFault::None,
        Arc::new(AtomicU64::new(0)),
        Some(sent.clone()),
    )
    .await?;
    // Each case owns its isolated directory and its synthetic unrelated
    // sentinel. On Windows hardlinks are ordinary NTFS operations, not an
    // admin-only symlink creation privilege.
    for ext in [
        "swarm.part",
        "swarm.map",
        "swarm.hashes",
        "partial",
        "transfer.lock",
    ] {
        let root = tempdir()?;
        let receiver =
            Daemon::with_mode(root.path(), None, None, None, Some("receive-direct")).await?;
        let sentinel = root.path().join("private-synthetic-owner-file");
        let bytes = b"unrelated file must remain byte identical";
        std::fs::write(&sentinel, bytes)?;
        let blob = receiver.blob(&hash);
        let alias = blob.with_extension(ext);
        std::fs::hard_link(&sentinel, &alias)?;
        assert!(
            receiver
                .post(
                    "p2p/fetch",
                    json!({
                        "model":"cache-safety-fixture","tickets":[ticket],
                        "expected_digest":hash,"expected_bytes":data.len(),"stream":false
                    })
                )
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&sentinel)?, bytes);
        assert_eq!(std::fs::read(&alias)?, bytes);
        assert!(!blob.exists());
        let state = receiver.status().await?;
        assert_eq!(state["node_id"], "");
        assert_eq!(state["downloaded"], 0);
        assert_eq!(state["uploaded"], 0);
        assert_eq!(state["shares"], json!([]));
        assert_eq!(sent.load(Ordering::SeqCst), 0);
        if ext != "transfer.lock" {
            let report: Value = receiver
                .client
                .get(format!("{}/api/diagnostics", receiver.url))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            assert_eq!(report["model_transfer_failure"]["stage"], "preflight");
            assert_eq!(
                report["model_transfer_failure"]["code"],
                "cache-entry-refused"
            );
            assert_eq!(
                report["model_transfer_failure"]["next_step"],
                "check-local-cache-path-and-retain-files"
            );
            assert!(!report.to_string().contains("private-synthetic-owner-file"));
            assert!(!report.to_string().contains(&ticket));
            assert!(!report.to_string().contains(&cap));
        }
        let tags: Value = receiver
            .client
            .get(format!("{}/api/tags", receiver.url))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(tags["models"], json!([]));
        receiver.kill().await?;
        assert_no_test_capability(root.path(), &ticket, &cap)?;
    }
    sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn single_seed_pinned_html_is_quarantined_before_model_publication() -> Result<()> {
    let data = Bytes::from_static(b"<html>synthetic invalid model masquerading as GGUF</html>");
    let hash = digest(&data);
    let (_seed, ticket, cap, mut sessions) = native_loopback_seed(data.clone()).await?;
    let root = tempdir()?;
    let receiver = Daemon::with_mode(root.path(), None, None, None, Some("receive-direct")).await?;
    assert!(
        receiver
            .post(
                "p2p/fetch",
                json!({"model":"not-a-model","tickets":[ticket],
        "expected_digest":hash,"expected_bytes":data.len(),"stream":false})
            )
            .await
            .is_err()
    );
    assert!(
        !receiver.blob(&hash).exists(),
        "non-GGUF bytes became an available final model blob"
    );
    let part = receiver.blob(&hash).with_extension("swarm.part");
    assert_eq!(tokio::fs::read(part).await?.as_slice(), data.as_ref());
    let status = receiver.status().await?;
    assert_eq!(status["last"]["status"], "interrupted");
    assert_eq!(status["last"]["origin_bytes"], 0);
    assert_eq!(status["shares"], json!([]));
    let tags: Value = receiver
        .client
        .get(format!("{}/api/tags", receiver.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(tags["models"], json!([]));
    let report: Value = receiver
        .client
        .get(format!("{}/api/diagnostics", receiver.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(report["model_transfer_failure"]["stage"], "verification");
    assert_eq!(
        report["model_transfer_failure"]["code"],
        "integrity-rejected"
    );
    assert_eq!(
        report["model_transfer_failure"]["local_resource_task_id"],
        status["last"]["local_resource_task_id"]
    );
    receiver.kill().await?;
    assert_no_test_capability(root.path(), &ticket, &cap)?;
    sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn pinned_table_discovery_recovers_one_transient_reset_and_rejects_invalid_sources()
-> Result<()> {
    for (fault, pinned, result_code, table_requests) in [
        (SeedFault::TableResetOnce, true, "success", 2),
        (SeedFault::TableAlwaysReset, true, "source-unreachable", 2),
        (SeedFault::DeniedTable, true, "source-refused", 1),
        (SeedFault::TableWrongHash, true, "integrity-rejected", 1),
        (SeedFault::TableResetOnce, false, "source-unreachable", 1),
        (SeedFault::TablePending, true, "source-unreachable", 2),
    ] {
        let data = weights(1);
        let hash = digest(&data);
        let tables = Arc::new(AtomicU64::new(0));
        let payload = Arc::new(AtomicU64::new(0));
        let (_seed, ticket, cap, mut sessions) = native_seed_fault_counted(
            data.clone(),
            None,
            fault,
            tables.clone(),
            Some(payload.clone()),
        )
        .await?;
        let root = tempdir()?;
        let receiver =
            Daemon::with_mode(root.path(), None, None, None, Some("receive-direct")).await?;
        let mut request = json!({"model":"table-reset-fixture","tickets":[ticket],"stream":false});
        if pinned {
            request["expected_digest"] = json!(hash);
            request["expected_bytes"] = json!(data.len());
        }
        let start = Instant::now();
        let response = receiver
            .client
            .post(format!("{}/api/p2p/fetch", receiver.url))
            .json(&request)
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await?;
        let record = receiver.status().await?;
        let last = &record["last"];
        let phases = &last["phases"];
        let transport = &phases["transport_observation"];
        assert_eq!(transport["dial_attempts"], 1);
        assert_eq!(transport["dial_failures"], 0);
        eprintln!(
            "observed HTTP {status}, code={}, actual table requests={}, origin={}",
            body["code"],
            tables.load(Ordering::Relaxed),
            last["origin_bytes"]
        );
        assert_eq!(tables.load(Ordering::Relaxed), table_requests);
        assert_eq!(transport["table_retries"], table_requests - 1);
        assert_eq!(last["origin_bytes"], 0);
        if result_code == "success" {
            assert!(
                status.is_success(),
                "first table RESET was not recovered: {body}"
            );
            assert_eq!(body["status"], "success");
            assert_eq!(body["independent_pin_verified"], true);
            assert_eq!(transport["table_failures"], 1);
            assert_eq!(phases["verified_table_sources"], 1);
            assert_eq!(last["retries"], 1);
            assert_eq!(last["peer_bytes"], data.len());
            assert_eq!(payload.load(Ordering::Relaxed), data.len() as u64);
            receiver.verify("table-reset-fixture", &hash).await?;
            assert_eq!(
                tokio::fs::read(receiver.blob(&hash)).await?.as_slice(),
                data.as_ref()
            );
        } else {
            assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
            assert_eq!(body["code"], result_code);
            let failed = if matches!(fault, SeedFault::TablePending) {
                // First deadline fired; outer deadline canceled the second.
                1
            } else {
                table_requests
            };
            assert_eq!(transport["table_failures"], failed);
            assert_eq!(phases["verified_table_sources"], 0);
            assert_eq!(last["retries"], failed);
            assert_eq!(last["peer_bytes"], 0);
            assert_eq!(payload.load(Ordering::Relaxed), 0);
            assert!(!receiver.blob(&hash).exists());
        }
        if matches!(fault, SeedFault::TablePending) {
            ensure!(
                (Duration::from_secs(23)..Duration::from_secs(30)).contains(&start.elapsed()),
                "retry did not terminate at the original discovery deadline"
            );
        } else {
            ensure!(
                start.elapsed() < Duration::from_secs(24),
                "controlled discovery exceeded original outer deadline"
            );
        }
        eprintln!(
            "controlled table response: {result_code}, pinned={pinned}, requests={table_requests}, peer_bytes={}, origin=0, elapsed {:.3}s",
            last["peer_bytes"],
            start.elapsed().as_secs_f64()
        );
        receiver.kill().await?;
        assert_no_test_capability(root.path(), &ticket, &cap)?;
        sessions.abort_all();
    }
    Ok(())
}

#[tokio::test]
async fn single_seed_model_diagnostic_distinguishes_declined_and_unreachable_tables() -> Result<()>
{
    for refused in [true, false] {
        let data = weights(3);
        let hash = digest(&data);
        let (seed, ticket, cap, mut sessions) = native_seed_fault(
            data.clone(),
            None,
            if refused {
                SeedFault::DeniedTable
            } else {
                SeedFault::None
            },
            Arc::new(AtomicU64::new(0)),
        )
        .await?;
        if !refused {
            sessions.abort_all();
            seed.close().await;
        }
        let root = tempdir()?;
        let receiver =
            Daemon::with_mode(root.path(), None, None, None, Some("receive-direct")).await?;
        let code = if refused {
            "source-refused"
        } else {
            "source-unreachable"
        };
        // A declined or unreachable live source must be classified in the
        // actual HTTP/NDJSON response, not only a later global diagnostic.
        // Keep both paths in this existing small isolated fixture.
        for stream in [false, true] {
            let response = receiver
                .client
                .post(format!("{}/api/p2p/fetch", receiver.url))
                .json(&json!({"model":"diagnostic-fixture","tickets":[ticket],
                    "expected_digest":hash,"expected_bytes":data.len(),"stream":stream}))
                .send()
                .await?;
            let status = response.status();
            let text = response.text().await?;
            let failure: Value = if stream && status.is_success() {
                let frames = text
                    .lines()
                    .map(serde_json::from_str::<Value>)
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                assert!(frames.iter().all(|frame| frame["status"] != "success"));
                frames
                    .last()
                    .cloned()
                    .context("missing terminal peer refusal")?
            } else {
                assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
                serde_json::from_str(&text)?
            };
            assert_eq!(failure["code"], code);
            assert!(failure["error"].is_string());
            assert!(!text.contains(&ticket) && !text.contains(&cap));
        }
        let state = receiver.status().await?;
        assert_eq!(state["downloaded"], 0);
        assert_eq!(state["last"]["origin_bytes"], 0);
        assert!(!receiver.blob(&hash).exists());
        let report: Value = receiver
            .client
            .get(format!("{}/api/diagnostics", receiver.url))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let fail = &report["model_transfer_failure"];
        assert_eq!(
            fail["local_resource_task_id"],
            state["last"]["local_resource_task_id"]
        );
        assert_eq!(fail["stage"], "discovery");
        assert_eq!(
            fail["code"],
            if refused {
                "source-refused"
            } else {
                "source-unreachable"
            }
        );
        assert_eq!(
            fail["next_step"],
            if refused {
                "check-current-owner-authorization"
            } else {
                "check-approved-source-online"
            }
        );
        assert_eq!(fail.as_object().unwrap().len(), 4);
        assert!(
            !report.to_string().contains(&ticket)
                && !report.to_string().contains(&cap)
                && !report.to_string().contains(&receiver.url)
        );
        receiver.kill().await?;
        assert_no_test_capability(root.path(), &ticket, &cap)?;
        sessions.abort_all();
    }
    Ok(())
}

#[tokio::test]
async fn receive_relay_is_explicit_and_idle_without_authorized_fetch() -> Result<()> {
    let data = weights(9);
    let (_seed, ticket, saved_test_cap, mut sessions) = native_loopback_seed(data).await?;
    let tmp = tempdir()?;
    let dest = tmp.path().join("receive-relay");
    std::fs::create_dir_all(dest.join("p2p"))?;
    for leaf in ["state.json", "identity.key", "identity.port"] {
        std::fs::write(dest.join("p2p").join(leaf), b"untrusted legacy fixture")?;
    }
    let receiver = Daemon::with_mode(&dest, None, None, None, Some("receive-relay")).await?;
    let state = receiver.status().await?;
    assert_eq!(state["receive_only"], true);
    assert_eq!(state["relay"], true);
    assert_eq!(state["node_id"], "");
    assert_eq!(state["peers"], json!([]));
    assert_eq!(state["shares"], json!([]));
    assert!(
        receiver
            .post("p2p/add", json!({"tickets":[ticket]}))
            .await
            .is_err()
    );
    assert!(
        receiver
            .post("p2p/share", json!({"model":"missing"}))
            .await
            .is_err()
    );
    assert_eq!(receiver.status().await?["node_id"], "");
    receiver.kill().await?;
    for leaf in ["state.json", "identity.key", "identity.port"] {
        assert_eq!(
            std::fs::read(dest.join("p2p").join(leaf))?,
            b"untrusted legacy fixture"
        );
    }
    assert_eq!(std::fs::read_dir(dest.join("p2p"))?.count(), 3);
    assert_no_test_capability(&dest, &ticket, &saved_test_cap)?;
    sessions.abort_all();
    Ok(())
}

#[tokio::test]
async fn receive_only_accepts_native_test_seed_without_saving_capabilities() -> Result<()> {
    let data = weights(9);
    let hash = digest(&data);
    let (_seed, ticket, saved_test_cap, mut sessions) = native_loopback_seed(data.clone()).await?;
    let tmp = tempdir()?;
    let dest = tmp.path().join("receiver");
    std::fs::create_dir_all(dest.join("p2p"))?;
    for leaf in ["state.json", "identity.key", "identity.port"] {
        std::fs::write(dest.join("p2p").join(leaf), b"untrusted legacy fixture")?;
    }
    let receiver = Daemon::with_mode(&dest, None, None, None, Some("receive-direct")).await?;
    assert_eq!(receiver.status().await?["receive_only"], true);
    assert!(
        receiver
            .post("p2p/add", json!({"tickets":[ticket]}))
            .await
            .is_err()
    );
    // A ticket is a capability, not the independent authority on model identity.
    // Reject well-formed but wrong SHA/length before creating a Node endpoint or blob.
    let wrong_digest = format!("sha256:{}", "0".repeat(64));
    let size = data.len().to_string();
    let wrong_size = (data.len() + 1).to_string();
    for (pin, bytes) in [(&wrong_digest, &size), (&hash, &wrong_size)] {
        let rejected = receiver
            .cli(
                &[
                    "p2p", "fetch", "received", "--sha256", pin, "--bytes", bytes, "-",
                ],
                &format!("{ticket}\n"),
            )
            .await;
        assert!(rejected.is_err());
        assert_eq!(receiver.status().await?["node_id"], "");
        assert!(!receiver.blob(&hash).exists());
    }
    receiver
        .cli(
            &[
                "p2p", "fetch", "received", "--sha256", &hash, "--bytes", &size, "-",
            ],
            &format!("{ticket}\n"),
        )
        .await?;
    receiver.verify("received", &hash).await?;
    let status = receiver.status().await?;
    assert_eq!(status["last"]["peer_bytes"], data.len());
    assert_eq!(status["last"]["origin_bytes"], 0);
    assert_eq!(status["uploaded"], 0);
    assert_eq!(status["shares"], json!([]));
    assert_eq!(status["peers"], json!([]));
    assert!(
        receiver
            .post("p2p/share", json!({"model":"received"}))
            .await
            .is_err()
    );
    let id = status["node_id"]
        .as_str()
        .context("test receiver ID")?
        .to_owned();
    assert!(!id.is_empty());
    receiver.kill().await?;
    let receiver = Daemon::with_mode(&dest, None, None, None, Some("receive-direct")).await?;
    assert_eq!(receiver.status().await?["node_id"], "");
    receiver
        .cli(
            &["p2p", "fetch", "received", "-", "--replace"],
            &format!("{ticket}\n"),
        )
        .await?;
    assert_ne!(receiver.status().await?["node_id"], id);
    receiver.verify("received", &hash).await?;
    receiver.kill().await?;
    for leaf in ["state.json", "identity.key", "identity.port"] {
        assert_eq!(
            std::fs::read(dest.join("p2p").join(leaf))?,
            b"untrusted legacy fixture"
        );
    }
    assert_eq!(std::fs::read_dir(dest.join("p2p"))?.count(), 3);
    assert_no_test_capability(&dest, &ticket, &saved_test_cap)?;
    sessions.abort_all();
    Ok(())
}

#[cfg(feature = "inference")]
#[tokio::test]
#[ignore = "requires the independently pinned original official Windows Vulkan archive"]
async fn engine_archive_native_receiver_publishes_verified_piece_table() -> Result<()> {
    receive_native_engine_archive(None).await
}

#[cfg(feature = "inference")]
#[tokio::test]
#[ignore = "requires the original Windows Vulkan archive and an owned loopback relay"]
async fn engine_archive_native_receiver_relay_only() -> Result<()> {
    receive_native_engine_archive(Some(owned_test_relay_url()?)).await
}

#[cfg(feature = "inference")]
#[tokio::test]
#[ignore = "requires the independently pinned original official Windows Vulkan archive"]
async fn engine_archive_native_single_stream_switches_verified_alternate() -> Result<()> {
    // Real archive receiver CLI and two separately authenticated, exact
    // loopback source endpoints. The primary supplies one verified piece
    // then PENDING; the alternate supplies the same pinned table. This is
    // not a carrier/WAN, physical GPU or engine activation test.
    const NAME: &str = "llama-b13799-bin-win-vulkan-x64.zip";
    const PIN: &str = "sha256:beb10e8a3fc3319606796edf76b3d0798a97619b5e78a48014bd33037d1eec5b";
    const SIZE: usize = 31_226_193;
    let archive = PathBuf::from(
        std::env::var_os("BURNCLOUD_TEST_ENGINE_ARCHIVE").context("pinned archive path")?,
    );
    let data = Bytes::from(tokio::fs::read(archive).await?);
    ensure!(
        data.len() == SIZE && digest(&data) == PIN,
        "wrong official archive"
    );
    let primary_bytes = Arc::new(AtomicU64::new(0));
    let alternate_bytes = Arc::new(AtomicU64::new(0));
    let (_primary, first, cap1, mut first_sessions) = native_seed_fault_counted(
        data.clone(),
        None,
        SeedFault::PendingAfterFirst,
        Arc::new(AtomicU64::new(0)),
        Some(primary_bytes.clone()),
    )
    .await?;
    let (_alternate, second, cap2, mut second_sessions) = native_seed_fault_counted(
        data.clone(),
        None,
        SeedFault::DelayedTable,
        Arc::new(AtomicU64::new(0)),
        Some(alternate_bytes.clone()),
    )
    .await?;
    let root = tempdir()?;
    let private = root.path().join("private").join("archive.tickets");
    let cache = root.path().join("archive cache");
    let mut import = Daemon::command()
        .args([
            "engine",
            "peer-source-import",
            "--backend",
            "vulkan",
            "--target-os",
            "windows",
            "--output",
        ])
        .arg(&private)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    import
        .stdin
        .take()
        .context("ticket import stdin")?
        .write_all(format!("{first}\n{second}\n").as_bytes())
        .await?;
    let imported = timeout(TIMEOUT, import.wait_with_output()).await??;
    ensure!(imported.status.success(), "two pinned sources not accepted");
    let start = Instant::now();
    let received = timeout(
        Duration::from_secs(90),
        Daemon::command()
            .args([
                "engine",
                "peer-fetch",
                "--backend",
                "vulkan",
                "--target-os",
                "windows",
                "--ticket-file",
            ])
            .arg(&private)
            .arg("--cache-dir")
            .arg(&cache)
            .env("BURNCLOUD_P2P_PARALLELISM", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await??;
    ensure!(
        received.status.success(),
        "single-stream official archive alternate failed"
    );
    let result: Value = serde_json::from_slice(&received.stdout)?;
    let progress = &result["transfers"][0];
    assert_eq!(result["verified"], true);
    assert_eq!(progress["status"], "success");
    assert_eq!(progress["digest"], PIN);
    assert_eq!(progress["completed"], SIZE as u64);
    assert_eq!(progress["peer_bytes"], SIZE as u64);
    assert_eq!(progress["origin_bytes"], 0);
    assert_eq!(progress["reused_bytes"], 0);
    assert_eq!(progress["peers"], 2);
    assert_eq!(progress["serial_source_handoffs"], 1);
    assert_eq!(progress["hedges"], 0);
    assert_eq!(progress["retries"], 1);
    assert_eq!(progress["phases"]["verified_table_sources"], 2);
    assert_eq!(
        progress["phases"]["peer_payload_observation"]["peak_piece_requests"],
        1
    );
    assert_eq!(
        progress["phases"]["peer_payload_observation"]["active_piece_requests"],
        0
    );
    assert!(
        progress["local_resource_task_id"].is_null(),
        "archive minted a model task identity"
    );
    let handoff = progress["last_serial_handoff_ms"]
        .as_u64()
        .context("missing archive handoff")?;
    ensure!(
        (30_000..=45_000).contains(&handoff),
        "unexpected archive handoff time: {handoff}"
    );
    let max_gap = progress["verified_route_health"]["max_gap_ms"]
        .as_u64()
        .context("missing verified archive gap")?;
    ensure!(
        max_gap <= 60_000,
        "archive verified progress gap exceeded gate: {max_gap}"
    );
    assert_eq!(primary_bytes.load(Ordering::Relaxed), 4 * MIB as u64);
    assert_eq!(
        alternate_bytes.load(Ordering::Relaxed),
        (SIZE - 4 * MIB) as u64
    );
    let exported = cache.join("archives").join(NAME);
    let raw = tokio::fs::read(exported).await?;
    assert_eq!(digest(&raw), PIN);
    assert_eq!(raw.as_slice(), data.as_ref());
    assert!(!cache.join("manifests").exists());
    assert_no_test_capability(&cache, &first, &cap1)?;
    assert_no_test_capability(&cache, &second, &cap2)?;
    first_sessions.abort_all();
    second_sessions.abort_all();
    eprintln!(
        "Controlled official archive handoff {handoff}ms, max gap {max_gap}ms, peak streams 1, exact {SIZE} direct bytes, origin 0, elapsed {:.2}s",
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

#[cfg(all(windows, feature = "inference"))]
async fn native_startup_selection_response(response: reqwest::Response) -> Result<Value> {
    let status = response.status();
    let selection: Value = response.json().await?;
    ensure!(
        status.is_success(),
        "native startup selection refused: HTTP {status}; expected redacted refusal={}",
        selection["error"] == "official engine startup selection refused"
    );
    Ok(selection)
}

#[cfg(feature = "inference")]
async fn receive_native_engine_archive(relay: Option<iroh::RelayUrl>) -> Result<()> {
    const NAME: &str = "llama-b13799-bin-win-vulkan-x64.zip";
    const PIN: &str = "sha256:beb10e8a3fc3319606796edf76b3d0798a97619b5e78a48014bd33037d1eec5b";
    const SIZE: usize = 31_226_193;
    let archive = PathBuf::from(
        std::env::var_os("BURNCLOUD_TEST_ENGINE_ARCHIVE").context("pinned archive path")?,
    );
    let data = Bytes::from(tokio::fs::read(archive).await?);
    ensure!(
        data.len() == SIZE && digest(&data) == PIN,
        "wrong official archive"
    );
    let (_seed, ticket, cap, mut sessions) = native_seed(data.clone(), relay.clone()).await?;
    let temp = tempdir()?;
    let private = temp.path().join("private").join("archive.tickets");
    let cache = temp.path().join("archive cache");
    let mut import = Daemon::command()
        .args([
            "engine",
            "peer-source-import",
            "--backend",
            "vulkan",
            "--target-os",
            "windows",
            "--output",
        ])
        .arg(&private)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    import
        .stdin
        .take()
        .context("ticket import stdin")?
        .write_all(ticket.as_bytes())
        .await?;
    let result = timeout(TIMEOUT, import.wait_with_output()).await??;
    ensure!(result.status.success(), "native ticket import failed");

    // In direct mode no relay is contacted. For explicit relay acceptance the
    // test seed has no direct socket and the owner controls the loopback relay.
    let fetch = || {
        let mut cmd = Daemon::command();
        cmd.args([
            "engine",
            "peer-fetch",
            "--backend",
            "vulkan",
            "--target-os",
            "windows",
            "--ticket-file",
        ])
        .arg(&private)
        .arg("--cache-dir")
        .arg(&cache)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        if let Some(url) = &relay {
            cmd.arg("--relay")
                .env("BURNCLOUD_P2P_RELAY_URLS", url.to_string());
        }
        cmd
    };
    // Stop the actual native CLI after at least one verified piece. The same
    // cache must resume; there must be no exported ZIP before final hash.
    let mut first = fetch()
        .env("BURNCLOUD_P2P_DOWNLOAD_BPS", (2 * MIB).to_string())
        .spawn()?;
    let map = cache
        .join("blobs")
        .join(format!("sha256-{}.swarm.map", &PIN[7..]));
    let exported = cache.join("archives").join(NAME);
    let saved = map.with_extension("hashes");
    let bits = timeout(TIMEOUT, async {
        loop {
            if let Some(status) = first.try_wait()? {
                use tokio::io::AsyncReadExt;
                let mut stderr = String::new();
                if let Some(mut pipe) = first.stderr.take() {
                    pipe.read_to_string(&mut stderr).await?;
                }
                let safe = stderr
                    .replace(&ticket, "[ticket]")
                    .replace(&cap, "[capability]");
                anyhow::bail!("archive transfer exited with {status} before resume: {safe}");
            }
            if let Ok(map) = std::fs::read(&map) {
                let count = map.iter().filter(|&&b| b == 1).count();
                if (1..8).contains(&count) {
                    return Ok::<_, anyhow::Error>(count);
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    first.kill().await?;
    ensure!(!exported.exists(), "interrupted archive was exported");
    ensure!(
        !saved.exists(),
        "isolated archive left an unnecessary saved table"
    );
    #[cfg(windows)]
    let profile = temp.path().join("profile");
    #[cfg(windows)]
    let installed = profile
        .join(".burncloud")
        .join("engines")
        .join("b13799")
        .join("windows-x86_64-vulkan");
    #[cfg(windows)]
    let report = {
        // Register the already authorized small ticket in an isolated profile.
        // Resume through normal install without any source path or environment
        // file override; this proves local backend-specific discovery.
        std::fs::create_dir(&profile)?;
        let mut gui_report = None;
        let home_command = || {
            let mut cmd = Daemon::command();
            cmd.env("USERPROFILE", &profile).env("HOME", &profile);
            cmd
        };
        // A fresh ordinary native service has no installed engine yet.
        // The browser-equivalent same-origin request registers only local
        // private metadata, and the actual subsequent install uses it.
        for mode in [Some("off"), Some("receive-direct"), None] {
            let mut command = home_command();
            command
                .env_remove("BURNCLOUD_LLAMA_ENGINE_DIR")
                .env_remove("BURNCLOUD_LLAMA_BACKEND")
                .env_remove("BURNCLOUD_P2P")
                .env(
                    "BURNCLOUD_MODELS",
                    profile.join(mode.unwrap_or("default-models")),
                )
                .env("BURNCLOUD_HOST", "127.0.0.1:0")
                .env("BURNCLOUD_REGISTRY", "off")
                .env("BURNCLOUD_ENGINE_PEER_CACHE_DIR", &cache)
                .env(
                    "BURNCLOUD_ENGINE_PEER_POLICY",
                    if relay.is_some() { "relay" } else { "direct" },
                )
                .env("BURNCLOUD_P2P_DOWNLOAD_BPS", (2 * MIB).to_string())
                .arg("serve")
                .stdin(Stdio::null())
                .stderr(Stdio::piped());
            if let Some(mode) = mode {
                command.env("BURNCLOUD_P2P", mode);
            }
            if let Some(url) = &relay {
                command.env("BURNCLOUD_P2P_RELAY_URLS", url.to_string());
            }
            let mut process = command.spawn()?;
            let mut logs =
                BufReader::new(process.stderr.take().context("missing daemon log")?).lines();
            let url = timeout(TIMEOUT, async {
                let mut last = String::new();
                while let Some(line) = logs.next_line().await? {
                    if let Some((_, address)) = line.split_once(" · ") {
                        return Ok::<_, anyhow::Error>(address.trim_end_matches("/ui").to_string());
                    }
                    last = line;
                }
                let safe = last
                    .replace(&ticket, "[ticket]")
                    .replace(&cap, "[capability]")
                    .replace(&profile.display().to_string(), "[isolated profile]");
                anyhow::bail!(
                    "registration daemon exited: {}",
                    safe.chars().take(500).collect::<String>()
                )
            })
            .await??;
            tokio::spawn(async move { while let Ok(Some(_)) = logs.next_line().await {} });
            let client = Client::builder().no_proxy().timeout(TIMEOUT).build()?;
            let endpoint = format!("{url}/api/engine/source-register");
            let request = |backend: &str, confirmed: bool| json!({"backend":backend,"tickets":ticket,"owner_confirmed":confirmed});
            let install_endpoint = format!("{url}/api/engine/install");
            let cancel_endpoint = format!("{url}/api/engine/install-cancel");
            let install_body = |generation: u64, confirmed: bool, guard: &Value| json!({"backend":"vulkan","generation":generation,"owner_confirmed":confirmed,"owner_intent_guard":guard});
            let read_guard = || async {
                let state: Value = client
                    .get(&install_endpoint)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                Ok::<_, anyhow::Error>(state["owner_intent_guard"].clone())
            };
            let initial_guard = read_guard().await?;
            assert_eq!(initial_guard["previous_job_id"], 0);
            let denied = client
                .post(&install_endpoint)
                .header("Origin", url.as_str())
                .json(&install_body(1, true, &initial_guard))
                .send()
                .await?;
            assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
            assert!(!installed.exists());
            if mode.is_none() {
                let refusal: Value = denied.json().await?;
                assert_eq!(refusal["phase"], "failed");
                assert_eq!(
                    refusal["failure"],
                    json!({"job_id":1,"stage":"preflight",
                    "code":"source-unreachable","next_step":"check-approved-source-online"})
                );
            }
            if mode.is_some() {
                let denied = client
                    .post(&endpoint)
                    .header("Origin", url.as_str())
                    .json(&request("vulkan", true))
                    .send()
                    .await?;
                assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
                assert!(!profile.join(".burncloud").join("engine-sources").exists());
                process.kill().await?;
                continue;
            }
            for (origin, body) in [
                (None, request("vulkan", true)),
                (Some("https://untrusted.invalid"), request("vulkan", true)),
                (Some(url.as_str()), request("cpu", true)),
                (Some(url.as_str()), request("vulkan", false)),
            ] {
                let mut req = client.post(&endpoint).json(&body);
                if let Some(origin) = origin {
                    req = req.header("Origin", origin);
                }
                let denied = req.send().await?;
                assert!(!denied.status().is_success());
                let denied = denied.text().await?;
                assert!(!denied.contains(&ticket) && !denied.contains(&cap));
            }
            assert!(!profile.join(".burncloud").join("engine-sources").exists());
            let registered = client
                .post(&endpoint)
                .header("Origin", url.as_str())
                .json(&request("vulkan", true))
                .send()
                .await?;
            assert!(registered.status().is_success());
            let registered = registered.text().await?;
            assert!(!registered.contains(&ticket) && !registered.contains(&cap));
            let receipt: Value = serde_json::from_str(&registered)?;
            assert_eq!(receipt["registered"], true);
            assert_eq!(receipt["backend"], "vulkan");
            assert_eq!(receipt["generation"], 1);
            assert_eq!(receipt["ticket_count"], 1);
            let state: Value = client
                .get(format!("{url}/api/p2p"))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(state["enabled"], false);
            assert_eq!(state["receive_only"], false);
            assert_eq!(state["node_id"], "");
            assert_eq!(state["downloaded"], 0);
            assert_eq!(state["uploaded"], 0);
            // Install is a separate owner action, bound to the displayed generation.
            let registered_guard = read_guard().await?;
            assert_eq!(registered_guard["previous_job_id"], 1);
            let mut foreign_guard = registered_guard.clone();
            foreign_guard["instance_id"] = json!("0".repeat(32));
            let stale_instance = client
                .post(&install_endpoint)
                .header("Origin", url.as_str())
                .json(&install_body(1, true, &foreign_guard))
                .send()
                .await?;
            assert_eq!(stale_instance.status(), StatusCode::CONFLICT);
            assert_eq!(read_guard().await?, registered_guard);
            for (origin, body) in [
                (None, install_body(1, true, &registered_guard)),
                (
                    Some("https://untrusted.invalid"),
                    install_body(1, true, &registered_guard),
                ),
                (Some(url.as_str()), install_body(2, true, &registered_guard)),
                (
                    Some(url.as_str()),
                    install_body(1, false, &registered_guard),
                ),
            ] {
                let mut req = client.post(&install_endpoint).json(&body);
                if let Some(origin) = origin {
                    req = req.header("Origin", origin);
                }
                let denied = req.send().await?;
                assert!(!denied.status().is_success());
            }
            assert!(!installed.exists());
            // Only the owner-confirmed stale-generation request created a
            // second terminal job. Invalid origin/confirmation cannot
            // create or overwrite this redacted receipt.
            let previous: Value = client.get(&install_endpoint).send().await?.json().await?;
            let stale_failure = json!({"job_id":2,"stage":"preflight",
                "code":"source-changed","next_step":"check-current-owner-authorization"});
            assert_eq!(previous["phase"], "failed");
            assert_eq!(previous["failure"], stale_failure);
            let accepted_guard = read_guard().await?;
            assert_eq!(accepted_guard["previous_job_id"], 2);
            let accepted_body = install_body(1, true, &accepted_guard);
            let install = {
                let client = client.clone();
                let endpoint = install_endpoint.clone();
                let origin = url.clone();
                let body = accepted_body.clone();
                tokio::spawn(async move {
                    client
                        .post(endpoint)
                        .header("Origin", origin)
                        .json(&body)
                        .send()
                        .await?
                        .json::<Value>()
                        .await
                })
            };
            let id = timeout(TIMEOUT, async {
                loop {
                    let status: Value = client.get(&install_endpoint).send().await?.json().await?;
                    if status["phase"] == "acquiring" {
                        ensure!(
                            status["job_id"] == 3 && status.get("failure").is_none(),
                            "new authorized job did not clear old failure"
                        );
                        return status["job_id"].as_u64().context("job id");
                    }
                    ensure!(
                        status["phase"] == "failed" && status["failure"] == stale_failure,
                        "unexpected initial installation phase or prior job receipt"
                    );
                    sleep(Duration::from_millis(25)).await;
                }
            })
            .await??;
            // Two tabs with the same observed confirmation get the same
            // actual job. A different scope or fresh competing intent is
            // still refused. No second transfer is created.
            let duplicate = client
                .post(&install_endpoint)
                .header("Origin", url.as_str())
                .json(&accepted_body)
                .send()
                .await?;
            assert_eq!(duplicate.status(), StatusCode::ACCEPTED);
            let joined: Value = duplicate.json().await?;
            assert_eq!(joined["existing_job"], true);
            assert_eq!(joined["job_id"], id);
            let active_guard = read_guard().await?;
            assert_eq!(active_guard["previous_job_id"], id);
            // Real same-origin source registration must not change the
            // captured authorization while an install owns its local slot.
            let competing_source = client
                .post(&endpoint)
                .header("Origin", url.as_str())
                .json(&request("vulkan", true))
                .send()
                .await?;
            assert_eq!(competing_source.status(), StatusCode::BAD_REQUEST);
            let refused: Value = competing_source.json().await?;
            assert_eq!(
                refused,
                json!({"error":"official engine source registration refused"})
            );
            let current_plan: Value = client
                .get(format!("{url}/api/recommendations"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            assert!(
                current_plan["official_engine_plan"]["choices"]
                    .as_array()
                    .context("engine choices")?
                    .iter()
                    .any(|c| c["backend"] == "vulkan" && c["source_generation"] == 1)
            );
            assert_eq!(read_guard().await?, active_guard);
            for body in [
                install_body(2, true, &accepted_guard),
                install_body(1, true, &active_guard),
            ] {
                let refused = client
                    .post(&install_endpoint)
                    .header("Origin", url.as_str())
                    .json(&body)
                    .send()
                    .await?;
                assert_eq!(refused.status(), StatusCode::CONFLICT);
            }
            let stale = client
                .post(&cancel_endpoint)
                .header("Origin", url.as_str())
                .json(&json!({"job_id":id+1,"owner_confirmed":true,"owner_intent_guard":active_guard}))
                .send()
                .await?;
            assert_eq!(stale.status(), StatusCode::CONFLICT);
            let progress_after = timeout(TIMEOUT, async {
                loop {
                    let status: Value = client.get(&install_endpoint).send().await?.json().await?;
                    ensure!(
                        status["phase"] == "acquiring",
                        "transfer completed before cancellation control"
                    );
                    let completed = status["transfer"]["completed"].as_u64().unwrap_or(0);
                    if completed > (bits * 4 * MIB) as u64 && completed < SIZE as u64 {
                        return Ok::<_, anyhow::Error>(completed);
                    }
                    sleep(Duration::from_millis(25)).await;
                }
            })
            .await??;
            let cancel = client
                .post(&cancel_endpoint)
                .header("Origin", url.as_str())
                .json(
                    &json!({"job_id":id,"owner_confirmed":true,"owner_intent_guard":active_guard}),
                )
                .send()
                .await?;
            assert!(cancel.status().is_success());
            let cancelled = timeout(TIMEOUT, install).await???;
            assert_eq!(cancelled["phase"], "cancelled");
            assert_eq!(
                cancelled["failure"],
                json!({"job_id":id,"stage":"acquisition",
                "code":"owner-cancelled","next_step":"refresh-status-before-resuming"})
            );
            assert!(
                !installed.exists() && !exported.exists(),
                "cancelled transfer published install"
            );
            let cancelled_replay = client
                .post(&install_endpoint)
                .header("Origin", url.as_str())
                .json(&accepted_body)
                .send()
                .await?;
            assert_eq!(cancelled_replay.status(), StatusCode::OK);
            let cancelled_replay: Value = cancelled_replay.json().await?;
            assert_eq!(cancelled_replay["existing_job"], true);
            assert_eq!(cancelled_replay["job_id"], id);
            assert_eq!(cancelled_replay["phase"], "cancelled");
            assert!(!installed.exists());
            let resume_guard = read_guard().await?;
            let resume_body = install_body(1, true, &resume_guard);
            let response = client
                .post(&install_endpoint)
                .header("Origin", url.as_str())
                .json(&resume_body)
                .send()
                .await?;
            assert!(response.status().is_success());
            let response = response.text().await?;
            assert!(!response.contains(&ticket) && !response.contains(&cap));
            let completed: Value = serde_json::from_str(&response)?;
            assert_eq!(completed["phase"], "complete");
            let receipt = completed["receipt"].clone();
            assert_eq!(receipt["verified"], true);
            assert!(
                receipt["acquisition"]["transfers"][0]["reused_bytes"]
                    .as_u64()
                    .context("GUI resume bytes")?
                    >= progress_after
            );
            let state: Value = client
                .get(format!("{url}/api/p2p"))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(state["enabled"], false);
            assert_eq!(state["node_id"], "");
            assert_eq!(state["downloaded"], 0);
            let runtime: Value = client
                .get(format!("{url}/api/runtime"))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(runtime["inference"], false);
            // Repeat the exact same owner intent: return its terminal
            // receipt, not a new install. A newly confirmed operation
            // performs fresh local verification only.
            let original_receipt: Value = client
                .post(&install_endpoint)
                .header("Origin", url.as_str())
                .json(&resume_body)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            assert_eq!(original_receipt["existing_job"], true);
            assert_eq!(original_receipt["job_id"], completed["job_id"]);
            assert_eq!(original_receipt["phase"], "complete");
            let fresh_guard = read_guard().await?;
            let repeat: Value = client
                .post(&install_endpoint)
                .header("Origin", url.as_str())
                .json(&install_body(1, true, &fresh_guard))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(repeat["phase"], "complete");
            assert_eq!(repeat["receipt"]["already_verified"], true);
            assert_eq!(
                repeat["receipt"]["acquisition"]["source"],
                "verified-install"
            );
            assert_eq!(repeat["receipt"]["acquisition"]["transfers"], json!([]));
            let select_endpoint = format!("{url}/api/engine/startup-select");
            for (origin, backend, confirmed) in [
                (None, "vulkan", true),
                (Some("https://untrusted.invalid"), "vulkan", true),
                (Some(url.as_str()), "vulkan", false),
                (Some(url.as_str()), "cpu", true),
            ] {
                let mut request = client
                    .post(&select_endpoint)
                    .json(&json!({"backend":backend,"owner_confirmed":confirmed}));
                if let Some(origin) = origin {
                    request = request.header("Origin", origin);
                }
                assert!(!request.send().await?.status().is_success());
            }
            let response = client
                .post(&select_endpoint)
                .header("Origin", url.as_str())
                .json(&json!({"backend":"vulkan","owner_confirmed":true}))
                .send()
                .await?;
            let selection = native_startup_selection_response(response).await?;
            assert_eq!(selection["saved"], true);
            assert_eq!(selection["backend"], "vulkan");
            let plan: Value = client
                .get(format!("{url}/api/recommendations"))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(plan["official_engine_plan"]["startup_backend"], "vulkan");
            let runtime: Value = client
                .get(format!("{url}/api/runtime"))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(runtime["inference"], false);
            gui_report = Some(receipt);
            eprintln!(
                "Native GUI official engine installation: cancelled after verified progress, resumed exact generation, zero origin, offline verification/reuse and no engine launch."
            );
            process.kill().await?;
        }
        eprintln!(
            "Native default Windows official source registration: exact pin, explicit off/receive-only/wrong backend/origin/consent refused, no model network endpoint"
        );
        let status = timeout(
            TIMEOUT,
            home_command()
                .args(["engine", "peer-source-status", "--backend", "vulkan"])
                .output(),
        )
        .await??;
        assert!(status.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&status.stdout)?["registered"],
            true
        );
        let cpu_status = timeout(
            TIMEOUT,
            home_command()
                .args(["engine", "peer-source-status", "--backend", "cpu"])
                .output(),
        )
        .await??;
        assert!(cpu_status.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&cpu_status.stdout)?["registered"],
            false
        );
        // The ordinary launcher receives the saved Vulkan selection without
        // a command-line backend. This hosted CPU-only machine must refuse
        // actual GPU activation rather than silently start CPU or fetch.
        let selected = timeout(
            TIMEOUT,
            home_command()
                .env_remove("BURNCLOUD_LLAMA_ENGINE_DIR")
                .env_remove("BURNCLOUD_LLAMA_BACKEND")
                .env("BURNCLOUD_MODELS", profile.join("selected-start-models"))
                .env("BURNCLOUD_HOST", "127.0.0.1:0")
                .env("BURNCLOUD_REGISTRY", "off")
                .arg("serve")
                .output(),
        )
        .await??;
        assert!(
            !selected.status.success(),
            "unexpected GPU startup on CPU fixture"
        );
        let stderr = String::from_utf8_lossy(&selected.stderr);
        ensure!(
            stderr.contains("official GPU") || stderr.contains("enumerate official GPU"),
            "startup did not fail at actual GPU enumeration"
        );
        assert!(!stderr.contains("P2P source required"));
        let reset = timeout(
            TIMEOUT,
            home_command()
                .env_remove("BURNCLOUD_LLAMA_ENGINE_DIR")
                .env_remove("BURNCLOUD_LLAMA_BACKEND")
                .args(["engine", "select", "--backend", "default"])
                .output(),
        )
        .await??;
        assert!(reset.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&reset.stdout)?["backend"],
            "default"
        );
        eprintln!(
            "Native ordinary startup used saved exact Vulkan selection, refused GPU activation without fallback, explicit reset passed."
        );
        // Keep the existing CLI entry point's installed cache reuse coverage.
        let mut cmd = home_command();
        cmd.args(["engine", "install", "--backend", "vulkan"])
            .arg("--peer-cache-dir")
            .arg(&cache)
            .arg("--directory")
            .arg(&installed);
        if let Some(url) = &relay {
            cmd.arg("--peer-relay")
                .env("BURNCLOUD_P2P_RELAY_URLS", url.to_string());
        }
        let reused = timeout(TIMEOUT, cmd.output()).await??;
        let safe = String::from_utf8_lossy(&reused.stderr)
            .replace(&ticket, "[ticket]")
            .replace(&cap, "[capability]")
            .replace(&profile.display().to_string(), "[isolated profile]");
        ensure!(
            reused.status.success(),
            "CLI reuse with explicit cache/route settings failed: {}",
            safe.chars().take(500).collect::<String>()
        );
        let reused: Value = serde_json::from_slice(&reused.stdout)?;
        assert_eq!(reused["already_verified"], true);
        assert_eq!(reused["acquisition"]["source"], "verified-install");
        assert_eq!(reused["acquisition"]["transfers"], json!([]));
        // The copied GUI launch command retains owner environment settings,
        // without requiring a live source or explicit ticket file again.
        let owned = timeout(
            TIMEOUT,
            home_command()
                .env("BURNCLOUD_ENGINE_PEER_CACHE_DIR", &cache)
                .env(
                    "BURNCLOUD_ENGINE_PEER_POLICY",
                    if relay.is_some() { "relay" } else { "direct" },
                )
                .args(["engine", "install", "--backend", "vulkan"])
                .output(),
        )
        .await??;
        ensure!(
            owned.status.success(),
            "CLI reuse with owner cache/route configuration failed"
        );
        let owned: Value = serde_json::from_slice(&owned.stdout)?;
        assert_eq!(owned["already_verified"], true);
        assert_eq!(owned["acquisition"]["transfers"], json!([]));
        // Preserve fresh CLI installation from the registered source and
        // exact verified cache, without requesting any additional peer bytes.
        let mut fresh_cli = home_command();
        fresh_cli
            .args([
                "engine",
                "install",
                "--backend",
                "vulkan",
                "--peer-cache-dir",
            ])
            .arg(&cache)
            .arg("--directory")
            .arg(temp.path().join("cli-installed-engine"));
        if let Some(url) = &relay {
            fresh_cli
                .arg("--peer-relay")
                .env("BURNCLOUD_P2P_RELAY_URLS", url.to_string());
        }
        let fresh_cli = timeout(TIMEOUT, fresh_cli.output()).await??;
        let safe = String::from_utf8_lossy(&fresh_cli.stderr)
            .replace(&ticket, "[ticket]")
            .replace(&cap, "[capability]")
            .replace(&profile.display().to_string(), "[isolated profile]");
        ensure!(
            fresh_cli.status.success(),
            "fresh CLI reuse of verified archive failed: {}",
            safe.chars().take(500).collect::<String>()
        );
        let fresh_cli: Value = serde_json::from_slice(&fresh_cli.stdout)?;
        assert_eq!(fresh_cli["already_verified"], false);
        assert_eq!(fresh_cli["acquisition"]["source"], "p2p");
        assert_eq!(fresh_cli["acquisition"]["registered_generation"], 1);
        assert_eq!(
            fresh_cli["acquisition"]["transfers"][0]["reused_bytes"],
            SIZE
        );
        assert_eq!(fresh_cli["acquisition"]["transfers"][0]["peer_bytes"], 0);
        assert_eq!(fresh_cli["acquisition"]["transfers"][0]["origin_bytes"], 0);
        eprintln!(
            "Native installed engine reverify succeeds with CLI and owner cache/route settings; fresh CLI uses exact previously verified archive with zero new peer/origin bytes."
        );
        gui_report.context("missing native GUI installation receipt")?
    };
    #[cfg(not(windows))]
    let report: Value = {
        let result = timeout(TIMEOUT, fetch().output()).await??;
        ensure!(
            result.status.success(),
            "native official archive resume failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice(&result.stdout)?
    };
    #[cfg(windows)]
    let progress = {
        assert_eq!(report["acquisition"]["source"], "p2p");
        assert_eq!(report["acquisition"]["registered_generation"], 1);
        assert_eq!(report["already_verified"], false);
        let verified = timeout(
            TIMEOUT,
            Daemon::command()
                .args(["engine", "verify", "--backend", "vulkan", "--directory"])
                .arg(&installed)
                .output(),
        )
        .await??;
        assert!(verified.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&verified.stdout)?["verified"],
            true
        );
        &report["acquisition"]["transfers"][0]
    };
    #[cfg(not(windows))]
    let progress = &report["transfers"][0];
    assert_eq!(report["verified"], true);
    assert_eq!(progress["completed"], SIZE);
    assert_eq!(progress["origin_bytes"], 0);
    let reused = progress["reused_bytes"].as_u64().context("resume count")?;
    assert!(reused >= (bits * 4 * MIB) as u64);
    assert_eq!(
        progress["peer_bytes"].as_u64().unwrap() + reused,
        SIZE as u64
    );
    #[cfg(windows)]
    let routes = &progress["sampled_route_bytes"];
    #[cfg(not(windows))]
    let routes = &progress["sources"][0]["sampled_route_bytes"];
    if relay.is_some() {
        assert_eq!(routes["relay"], progress["peer_bytes"]);
    } else {
        assert_eq!(routes["relay"], 0);
    }
    assert_eq!(digest(&std::fs::read(&exported)?), PIN);
    assert_no_test_capability(&cache, &ticket, &cap)?;
    sessions.abort_all();
    #[cfg(windows)]
    {
        // Simulate a stopped copy after a real verified download. The same
        // pinned private cache must repair it with no peer or origin reads.
        let marker = cache
            .join("blobs")
            .join(format!("sha256-{}.export.state", &PIN[7..]));
        let outside = temp.path().join("test-marker-backup");
        ensure!(marker.is_file(), "missing export ownership marker");
        std::fs::rename(&marker, &outside)?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&exported)?
            .set_len(123)?;
        let refused = timeout(TIMEOUT, fetch().output()).await??;
        ensure!(
            !refused.status.success() && std::fs::metadata(&exported)?.len() == 123,
            "unmarked export was overwritten"
        );
        std::fs::rename(&outside, &marker)?;
        let repaired = timeout(TIMEOUT, fetch().output()).await??;
        ensure!(
            repaired.status.success(),
            "marked archive export recovery failed: {}",
            String::from_utf8_lossy(&repaired.stderr)
        );
        let receipt: Value = serde_json::from_slice(&repaired.stdout)?;
        assert_eq!(receipt["transfers"][0]["peer_bytes"], 0);
        assert_eq!(receipt["transfers"][0]["origin_bytes"], 0);
        assert_eq!(receipt["transfers"][0]["reused_bytes"], SIZE);
        assert_eq!(digest(&std::fs::read(&exported)?), PIN);
    }
    let result = timeout(TIMEOUT, fetch().output()).await??;
    ensure!(
        result.status.success(),
        "offline exported archive reuse failed"
    );
    let report: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(report["transfers"][0]["reused_bytes"], SIZE);
    println!("Native official archive verified, {SIZE} bytes, resumed {reused}, zero origin.");
    Ok(())
}

#[cfg(feature = "inference")]
#[tokio::test]
#[ignore = "requires the existing digest-pinned real embedding GGUF"]
async fn receive_only_two_native_seeders_real_embedding() -> Result<()> {
    receive_two_native_seeders_real_embedding(None).await
}

#[cfg(feature = "inference")]
#[tokio::test]
#[ignore = "requires explicit owned loopback iroh relay and digest-pinned real embedding GGUF"]
async fn receive_only_two_custom_relay_seeders_real_embedding() -> Result<()> {
    receive_two_native_seeders_real_embedding(Some(owned_test_relay_url()?)).await
}

fn owned_test_relay_url() -> Result<iroh::RelayUrl> {
    let configured =
        std::env::var("BURNCLOUD_TEST_RELAY_URL").context("owned loopback test relay URL")?;
    let relay: iroh::RelayUrl = configured.parse()?;
    ensure!(
        relay.scheme() == "http"
            && relay.host_str() == Some("127.0.0.1")
            && relay.port().is_some()
            && relay.path() == "/"
            && relay.username().is_empty()
            && relay.password().is_none()
            && relay.query().is_none()
            && relay.fragment().is_none(),
        "test requires a dedicated numeric loopback relay, never public infrastructure"
    );
    Ok(relay)
}

#[tokio::test]
#[ignore = "requires an explicit owned loopback iroh relay"]
async fn custom_relay_share_advertises_only_configured_relay() -> Result<()> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let relay = owned_test_relay_url()?;
    let configured = relay.to_string();
    let tmp = tempdir()?;
    let data = weights(9);
    let hash = digest(&data);
    let seed = Daemon::with_mode_and_relays(
        &tmp.path().join("seed"),
        None,
        None,
        None,
        Some("relay"),
        Some(&configured),
    )
    .await?;
    seed.install(&data, &hash).await?;
    let ticket = seed.share().await?;
    let json: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD.decode(
            ticket
                .strip_prefix("burncloud1_")
                .context("test ticket prefix")?,
        )?,
    )?;
    let addr: iroh::EndpointAddr = serde_json::from_value(json["addr"].clone())?;
    assert_eq!(addr.relay_urls().cloned().collect::<Vec<_>>(), vec![relay]);
    assert_eq!(seed.status().await?["relay_policy"], "custom");
    let dest = tmp.path().join("receiver");
    let receiver = Daemon::with_mode_and_relays(
        &dest,
        None,
        None,
        None,
        Some("receive-relay"),
        Some(&configured),
    )
    .await?;
    receiver
        .cli(&["p2p", "fetch", "received", "-"], &format!("{ticket}\n"))
        .await?;
    receiver.verify("received", &hash).await?;
    let status = receiver.status().await?;
    assert_eq!(status["relay_policy"], "custom");
    assert_eq!(status["last"]["peer_bytes"], data.len());
    assert_eq!(status["last"]["origin_bytes"], 0);
    assert_eq!(status["last"]["reused_bytes"], 0);
    assert_eq!(status["shares"], json!([]));
    assert_eq!(status["peers"], json!([]));
    seed.post("p2p/unshare", json!({"model":"demo"})).await?;
    assert_eq!(seed.status().await?["shares"], json!([]));
    receiver.kill().await?;
    seed.kill().await?;
    assert_no_test_capability(
        &dest,
        &ticket,
        json["cap"].as_str().context("test capability")?,
    )?;
    println!(
        "PASS actual custom-relay Node source ticket and receiver: {} verified bytes, exact owner relay only; direct route allowed",
        data.len()
    );
    Ok(())
}

#[cfg(feature = "inference")]
async fn receive_two_native_seeders_real_embedding(relay: Option<iroh::RelayUrl>) -> Result<()> {
    let path =
        PathBuf::from(std::env::var_os("BURNCLOUD_TEST_EMBED").context("pinned embedding path")?);
    const PIN: &str = "sha256:797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662";
    ensure!(
        std::fs::metadata(&path)?.len() == 45_949_216,
        "unexpected embedding weights size"
    );
    let data = Bytes::from(tokio::fs::read(path).await?);
    ensure!(
        digest(&data) == PIN,
        "unexpected real embedding weight digest"
    );

    let (a, ticket_a, cap_a, mut sessions_a) = native_seed(data.clone(), relay.clone()).await?;
    let (b, ticket_b, cap_b, mut sessions_b) = native_seed(data.clone(), relay.clone()).await?;
    ensure!(
        a.id() != b.id() && cap_a != cap_b,
        "independent seeder identities required"
    );
    let tmp = tempdir()?;
    let dest = tmp.path().join("receiver");
    std::fs::create_dir_all(dest.join("p2p"))?;
    for leaf in ["state.json", "identity.key", "identity.port"] {
        std::fs::write(dest.join("p2p").join(leaf), b"untrusted legacy fixture")?;
    }
    let mode = if relay.is_some() {
        "receive-relay"
    } else {
        "receive-direct"
    };
    let configured = relay.as_ref().map(ToString::to_string);
    let receiver =
        Daemon::with_mode_and_relays(&dest, None, None, None, Some(mode), configured.as_deref())
            .await?;
    let before = receiver.status().await?;
    assert_eq!(
        before["relay_policy"],
        if relay.is_some() {
            "custom"
        } else {
            "disabled"
        }
    );
    assert_eq!(before["receive_only"], true);
    assert_eq!(before["node_id"], "");
    receiver
        .cli(
            &["p2p", "fetch", "received", "-"],
            &format!("{ticket_a}\n{ticket_b}\n"),
        )
        .await?;
    receiver.verify("received", PIN).await?;
    let status = receiver.status().await?;
    assert_eq!(status["last"]["peer_bytes"], data.len());
    assert_eq!(status["last"]["origin_bytes"], 0);
    assert_eq!(status["last"]["reused_bytes"], 0);
    assert_eq!(status["uploaded"], 0);
    assert_eq!(status["shares"], json!([]));
    assert_eq!(status["peers"], json!([]));
    let sources = status["last"]["sources"]
        .as_array()
        .context("source counters")?;
    assert_eq!(sources.len(), 2);
    let mut total = 0_u64;
    let mut contribution = Vec::new();
    for source in sources {
        let bytes = source["bytes"].as_u64().context("source bytes")?;
        let routes = &source["sampled_route_bytes"];
        assert!(bytes > 0);
        if relay.is_some() {
            assert_eq!(source["route"], "relay");
            assert_eq!(routes["relay"], bytes);
            assert_eq!(routes["direct"], 0);
            assert_eq!(routes["unknown"], 0);
        } else {
            assert_eq!(routes["relay"], 0);
            assert_eq!(
                routes["direct"].as_u64().context("direct route bytes")?
                    + routes["unknown"].as_u64().context("unknown route bytes")?,
                bytes
            );
        }
        contribution.push(bytes);
        total += bytes;
    }
    assert_eq!(total, data.len() as u64);
    assert!(!status.to_string().contains(&ticket_a) && !status.to_string().contains(&ticket_b));
    let response = receiver
        .post(
            "embed",
            json!({"model":"received","input":"native receiver-only verification"}),
        )
        .await?;
    let vector = response["embeddings"][0]
        .as_array()
        .context("real embedding vector")?;
    assert_eq!(vector.len(), 384);
    assert!(
        vector
            .iter()
            .all(|x| x.as_f64().is_some_and(f64::is_finite))
    );
    assert!(vector.iter().any(|x| x.as_f64().is_some_and(|v| v != 0.0)));
    assert!(
        receiver
            .post("p2p/share", json!({"model":"received"}))
            .await
            .is_err()
    );
    receiver.kill().await?;
    for leaf in ["state.json", "identity.key", "identity.port"] {
        assert_eq!(
            std::fs::read(dest.join("p2p").join(leaf))?,
            b"untrusted legacy fixture"
        );
    }
    assert_eq!(std::fs::read_dir(dest.join("p2p"))?.count(), 3);
    assert_no_test_capability(&dest, &ticket_a, &cap_a)?;
    assert_no_test_capability(&dest, &ticket_b, &cap_b)?;
    sessions_a.abort_all();
    sessions_b.abort_all();
    a.close().await;
    b.close().await;
    // Deliberately excludes all tickets, capabilities and node identities.
    println!(
        "PASS native receiver-only actual GGUF: mode {}; two source contributions {:?}; {} verified bytes; 384 embedding dimensions; no new persisted capabilities",
        mode,
        contribution,
        data.len()
    );
    Ok(())
}

#[cfg(not(windows))]
#[tokio::test]
async fn receive_only_fetches_verified_pieces_without_persistent_capabilities() -> Result<()> {
    let tmp = tempdir()?;
    let src = Daemon::start(&tmp.path().join("seed"), None, None).await?;
    let data = weights(9);
    let hash = digest(&data);
    src.install(&data, &hash).await?;
    let ticket = src.share().await?;
    let dest = tmp.path().join("receiver");
    std::fs::create_dir_all(dest.join("p2p"))?;
    for leaf in ["state.json", "identity.key", "identity.port"] {
        std::fs::write(dest.join("p2p").join(leaf), b"legacy untrusted fixture")?;
    }
    let receiver = Daemon::with_mode(&dest, None, None, None, Some("receive-direct")).await?;
    let status = receiver.status().await?;
    assert_eq!(status["receive_only"], true);
    assert_eq!(status["node_id"], "");
    assert!(
        receiver
            .post("p2p/add", json!({"tickets":[ticket]}))
            .await
            .is_err()
    );
    assert!(
        receiver
            .post("p2p/share", json!({"model":"missing"}))
            .await
            .is_err()
    );
    assert!(
        receiver
            .post("p2p/remove", json!({"id":"unknown"}))
            .await
            .is_err()
    );
    receiver
        .post("p2p/unshare", json!({"model":"missing"}))
        .await?;
    receiver
        .cli(&["p2p", "fetch", "received", "-"], &format!("{ticket}\n"))
        .await?;
    receiver.verify("received", &hash).await?;
    let status = receiver.status().await?;
    assert_eq!(status["last"]["peer_bytes"], data.len());
    assert_eq!(status["last"]["origin_bytes"], 0);
    assert_eq!(status["uploaded"], 0);
    assert_eq!(status["peers"], json!([]));
    assert_eq!(status["shares"], json!([]));
    assert!(!status.to_string().contains(&ticket));
    assert_eq!(status["upload_observation"]["active"], json!([]));
    assert_eq!(status["upload_observation"]["recent_closed"], json!([]));
    // The sender's two distinct accounting stages are not peer verification.
    // Wait for the transport's stream ACK after the receiver has independently
    // validated the model; these counters contain no capability or address.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let seed_status = src.status().await?;
        let upload = &seed_status["upload_observation"];
        let sessions = upload["active"]
            .as_array()
            .unwrap()
            .iter()
            .chain(upload["recent_closed"].as_array().unwrap());
        if let Some(session) = sessions.into_iter().find(|v| {
            v["transport_acked_body_bytes"] == json!(data.len()) && v["active_pieces"] == 0
        }) {
            assert_eq!(session["prepared_bytes"], data.len());
            assert_eq!(session["quic_submitted_body_bytes"], data.len());
            assert_eq!(session["transport_acked_body_bytes"], data.len());
            assert_eq!(session["interrupted_pieces"], 0);
            assert_eq!(session["active_pieces"], 0);
            assert_eq!(session["authorized_tables"], 1);
            assert!(
                session["transport"]["connection_quic_tx_bytes"]
                    .as_u64()
                    .unwrap()
                    >= data.len() as u64
            );
            assert!(!upload.to_string().contains(&ticket));
            assert!(session.get("node_id").is_none());
            assert!(session["transport"].get("remote_addr").is_none());
            break;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "missing sender transport-ACK observation"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let first_id = status["node_id"]
        .as_str()
        .context("receiver identity")?
        .to_owned();
    assert!(!first_id.is_empty());
    assert!(
        receiver
            .post("p2p/share", json!({"model":"received"}))
            .await
            .is_err()
    );
    receiver.kill().await?;
    let receiver = Daemon::with_mode(&dest, None, None, None, Some("receive-direct")).await?;
    assert_eq!(receiver.status().await?["node_id"], "");
    receiver
        .cli(
            &["p2p", "fetch", "received", "-", "--replace"],
            &format!("{ticket}\n"),
        )
        .await?;
    assert_ne!(receiver.status().await?["node_id"], first_id);
    receiver.verify("received", &hash).await?;
    receiver.kill().await?;
    for leaf in ["state.json", "identity.key", "identity.port"] {
        assert_eq!(
            std::fs::read(dest.join("p2p").join(leaf))?,
            b"legacy untrusted fixture"
        );
    }
    // Only the old fake capability files exist; no new private state directory
    // material was published by the receiver.
    assert_eq!(std::fs::read_dir(dest.join("p2p"))?.count(), 3);
    Ok(())
}

#[tokio::test]
async fn two_senders_cli_and_revocation_survive_restart() -> Result<()> {
    let tmp = tempdir()?;
    let seed_dir = tmp.path().join("seed-a");
    let dest = tmp.path().join("client");
    let first = Daemon::start(&seed_dir, None, None).await?;
    let second = Daemon::start(&tmp.path().join("seed-b"), None, None).await?;
    let client = Daemon::start(&dest, None, None).await?;
    let data = weights(17);
    let hash = digest(&data);
    first.install(&data, &hash).await?;
    second.install(&data, &hash).await?;
    let a = first.cli(&["p2p", "share", "demo"], "").await?;
    let b = second.share().await?;
    assert!(a.starts_with("burncloud1_") && b.starts_with("burncloud1_"));
    // Ticket data is unchanged. Check import of an existing 0.3.0
    // capability and mixed-version downloads after a restart.
    let b = b.replacen("burncloud1_", "olama1_", 1);
    ensure!(
        !a.is_empty() && a.lines().count() == 1 && a != b,
        "expected two distinct tickets"
    );
    let status = first.status().await?;
    let id = status["node_id"].as_str().context("missing seed ID")?;
    assert!(!status.to_string().contains(&a));
    first.kill().await?;
    let first = Daemon::start(&seed_dir, None, None).await?;
    let restart = first.status().await?;
    assert_eq!(restart["node_id"], id);
    assert_eq!(restart["shares"].as_array().unwrap().len(), 1);

    client.post("p2p/add", json!({"tickets":[a]})).await?;
    client.kill().await?;
    let client = Daemon::start(&dest, None, None).await?;
    let saved = client.status().await?;
    assert_eq!(saved["peers"].as_array().unwrap().len(), 1);
    assert_eq!(saved["peers"][0]["digest"], hash);
    assert!(!saved.to_string().contains(&a));
    client
        .post("p2p/remove", json!({"id":saved["peers"][0]["id"]}))
        .await?;
    assert_eq!(client.status().await?["peers"], json!([]));

    client
        .cli(&["p2p", "fetch", "received", "-"], &format!("{a}\n{b}\n"))
        .await?;
    let info = client.verify("received", &hash).await?;
    assert!(
        !info["parameters"]
            .as_str()
            .unwrap_or_default()
            .contains("1536")
    );
    let stats = client.status().await?;
    assert_eq!(stats["relay"], false);
    assert_eq!(stats["downloaded"], data.len());
    assert_eq!(stats["last"]["completed"], data.len());
    assert_eq!(stats["last"]["peer_bytes"], data.len());
    assert_eq!(stats["last"]["origin_bytes"], 0);
    assert_eq!(stats["last"]["peers"], 2);
    let sources = stats["last"]["sources"].as_array().unwrap();
    let mut total = 0;
    for source in sources {
        let bytes = source["bytes"].as_u64().unwrap();
        let samples = &source["sampled_route_bytes"];
        let sampled_total = ["direct", "relay", "unknown"]
            .iter()
            .map(|key| samples[*key].as_u64().unwrap())
            .sum::<u64>();
        assert_eq!(sampled_total, bytes);
        assert_eq!(samples["relay"], 0, "direct-only run observed relay");
        assert!(matches!(
            source["route"].as_str(),
            Some("direct" | "unknown")
        ));
        assert!(matches!(
            source["last_route"].as_str(),
            Some("direct" | "unknown")
        ));
        total += bytes;
    }
    assert_eq!(total, data.len() as u64);
    assert_eq!(stats["shares"], json!([]));
    let mut sent = 0;
    for server in [&first, &second] {
        let status = server.status().await?;
        let n = status["uploaded"]
            .as_u64()
            .context("missing uploaded bytes")?;
        assert!(n > 0);
        assert_eq!(status["shares"][0]["uploaded"], n);
        sent += n;
    }
    assert_eq!(sent, data.len() as u64);
    first.post("p2p/unshare", json!({"model":"demo"})).await?;
    first.kill().await?;
    let first = Daemon::start(&seed_dir, None, None).await?;
    assert_eq!(first.status().await?["shares"], json!([]));
    // Re-sharing the exact same bytes must not revive a revoked capability.
    let renewed = first.share().await?;
    assert!(renewed != a);
    let fresh = Daemon::start(&tmp.path().join("fresh"), None, None).await?;
    fresh.reject("not-a-ticket").await?;
    fresh.reject(&a).await?;
    assert!(!fresh.blob(&hash).exists());
    fresh
        .post(
            "p2p/fetch",
            json!({"model":"renewed", "tickets":[renewed], "stream":false}),
        )
        .await?;
    fresh.verify("renewed", &hash).await?;
    Ok(())
}

#[tokio::test]
async fn concurrent_same_weight_install_is_single_transaction_and_warm_verify_is_offline()
-> Result<()> {
    // D17 controlled native process/network proof, not the real fixed 4B
    // cold-start time. Slow the receiver so the second request races an
    // established, partially completed download.
    let tmp = tempdir()?;
    let target = tmp.path().join("receiver");
    let data = weights(17);
    let hash = digest(&data);
    let sent = Arc::new(AtomicU64::new(0));
    let (seed, ticket, cap, mut sessions) = native_seed_fault_counted(
        data.clone(),
        None,
        SeedFault::None,
        Arc::new(AtomicU64::new(0)),
        Some(sent.clone()),
    )
    .await?;
    let receiver =
        Daemon::with_mode(&target, None, Some(2 * MIB), None, Some("receive-direct")).await?;
    let fetch = json!({"model":"single-install","tickets":[ticket],"stream":false,
        "replace":false,"expected_digest":hash,"expected_bytes":data.len()});
    let request = receiver
        .client
        .post(format!("{}/api/p2p/fetch", receiver.url))
        .json(&fetch);
    let first = tokio::spawn(async move { request.send().await });
    timeout(TIMEOUT, async {
        loop {
            ensure!(
                !first.is_finished(),
                "first acquisition ended before overlapping request"
            );
            let active = receiver.status().await?["active"].clone();
            if active[0]["completed"]
                .as_u64()
                .is_some_and(|n| n >= (4 * MIB) as u64 && n < data.len() as u64)
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    for alias in ["single-install", "another-alias-of-the-same-weight"] {
        let mut duplicate = fetch.clone();
        duplicate["model"] = json!(alias);
        let response = receiver
            .client
            .post(format!("{}/api/p2p/fetch", receiver.url))
            .json(&duplicate)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let v: Value = response.json().await?;
        assert_eq!(v["code"], "weight_transfer_in_progress");
        assert!(v.get("tickets").is_none());
    }
    let first = first.await??;
    assert_eq!(first.status(), StatusCode::OK);
    let receipt: Value = first.json().await?;
    assert_eq!(receipt["status"], "success");
    assert_eq!(receipt["independent_pin_verified"], true);
    let task = receipt["local_resource_task_id"]
        .as_str()
        .context("missing local task")?;
    assert_eq!(task.len(), 64);
    let done = receiver.status().await?;
    assert_eq!(done["active"], json!([]));
    assert_eq!(done["downloaded"], data.len() as u64);
    assert_eq!(done["last"]["peer_bytes"], data.len() as u64);
    assert_eq!(done["last"]["local_resource_task_id"], task);
    assert_eq!(done["last"]["origin_bytes"], 0);
    assert_eq!(done["last"]["reused_bytes"], 0);
    assert_eq!(sent.load(Ordering::Relaxed), data.len() as u64);
    assert_eq!(
        tokio::fs::read(receiver.blob(&hash))
            .await
            .context("read the completed verified test blob")?
            .as_slice(),
        data.as_ref()
    );
    receiver.verify("single-install", &hash).await?;
    let missing_alias = receiver
        .client
        .post(format!("{}/api/show", receiver.url))
        .json(&json!({"model":"another-alias-of-the-same-weight"}))
        .send()
        .await?;
    assert_eq!(missing_alias.status(), StatusCode::NOT_FOUND);

    // A completed install isn't overwritten by a repeated acquisition.
    // Verify using the local read-only verification operation, never replay
    // the old capability to authorize a new request. Both processes restart/
    // stop independently; the pinned local bytes remain available.
    let again = receiver
        .client
        .post(format!("{}/api/p2p/fetch", receiver.url))
        .json(&fetch)
        .send()
        .await?;
    assert_eq!(again.status(), StatusCode::BAD_REQUEST);
    assert_eq!(sent.load(Ordering::Relaxed), data.len() as u64);
    sessions.abort_all();
    seed.close().await;
    receiver
        .kill()
        .await
        .context("stop the first test receiver before persistence audit")?;
    // Windows enforces byte-range locks on the daemon/transfer lock files.
    // Inspect every persisted file after the owned process has exited,
    // rather than reading an actively locked file or skipping it.
    assert_no_test_capability(tmp.path(), &ticket, &cap)
        .context("first stopped receiver persistence audit")?;
    let receiver = Daemon::with_mode(&target, None, None, None, Some("receive-direct")).await?;
    let warm = receiver
        .post("verify", json!({"model":"single-install"}))
        .await?;
    assert_eq!(warm["verified"], true);
    assert_eq!(warm["digest"], hash);
    assert_eq!(warm["size"], data.len() as u64);
    let warm_status = receiver.status().await?;
    assert_eq!(warm_status["downloaded"], 0);
    assert_eq!(warm_status["uploaded"], 0);
    assert_eq!(warm_status["active"], json!([]));
    assert!(warm_status["last"].is_null());
    // Reject a tampered warm copy without seeking a source or activating it.
    damage(&receiver.blob(&hash), 4 * MIB + 64)
        .await
        .context("tamper only the test-owned warm blob")?;
    let invalid = receiver
        .client
        .post(format!("{}/api/verify", receiver.url))
        .json(&json!({"model":"single-install"}))
        .send()
        .await?;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(receiver.status().await?["downloaded"], 0);
    receiver
        .kill()
        .await
        .context("stop the warm test receiver before persistence audit")?;
    assert_no_test_capability(tmp.path(), &ticket, &cap)
        .context("restarted stopped receiver persistence audit")?;
    eprintln!(
        "concurrent same-weight install: one transaction, {} new direct bytes, zero origin; restarted warm verification: zero new payload; corrupted warm bytes refused",
        data.len()
    );
    Ok(())
}

#[tokio::test]
async fn distinct_pinned_receipts_keep_exact_accounting_when_global_last_changes() -> Result<()> {
    // Two actual native, authorized test sources, separate synthetic weights;
    // no WAN/real model/owner credential or GPU claim. A global last-progress
    // slot can represent only one request, whereas both receipts must bind.
    let tmp = tempdir()?;
    let receiver = Daemon::with_mode(
        &tmp.path().join("receiver"),
        None,
        None,
        None,
        Some("receive-direct"),
    )
    .await?;
    let a = weights(5);
    let b = weights(9);
    let ha = digest(&a);
    let hb = digest(&b);
    assert_ne!(ha, hb);
    let sa = Arc::new(AtomicU64::new(0));
    let sb = Arc::new(AtomicU64::new(0));
    let (seed_a, ticket_a, cap_a, mut sessions_a) = native_seed_fault_counted(
        a.clone(),
        None,
        SeedFault::None,
        Arc::new(AtomicU64::new(0)),
        Some(sa.clone()),
    )
    .await?;
    let (seed_b, ticket_b, cap_b, mut sessions_b) = native_seed_fault_counted(
        b.clone(),
        None,
        SeedFault::None,
        Arc::new(AtomicU64::new(0)),
        Some(sb.clone()),
    )
    .await?;
    let ra = json!({"model":"owned-a","tickets":[ticket_a],"replace":false,"stream":false,"expected_digest":ha,"expected_bytes":a.len()});
    let rb = json!({"model":"owned-b","tickets":[ticket_b],"replace":false,"stream":false,"expected_digest":hb,"expected_bytes":b.len()});
    let (got_a, got_b) = tokio::join!(
        receiver.post("p2p/fetch", ra),
        receiver.post("p2p/fetch", rb)
    );
    let got_a = got_a?;
    let got_b = got_b?;
    for (receipt, name, pin, expected, sent) in [
        (&got_a, "owned-a:latest", &ha, a.len() as u64, sa),
        (&got_b, "owned-b:latest", &hb, b.len() as u64, sb),
    ] {
        assert_eq!(receipt["status"], "success");
        assert_eq!(receipt["independent_pin_verified"], true);
        let v = &receipt["transfer_accounting"];
        assert_eq!(v["schema"], 1);
        assert_eq!(v["model"], name);
        assert_eq!(v["digest"], *pin);
        assert_eq!(v["total"], expected);
        assert_eq!(v["completed"], expected);
        assert_eq!(v["peer_bytes"], expected);
        assert_eq!(v["origin_bytes"], 0);
        assert_eq!(v["reused_bytes"], 0);
        assert_eq!(
            v["local_resource_task_id"],
            receipt["local_resource_task_id"]
        );
        assert_eq!(v.as_object().context("typed receipt")?.len(), 11);
        assert_eq!(sent.load(Ordering::Relaxed), expected);
        receiver.verify(name, pin).await?;
    }
    let state = receiver.status().await?;
    let ida = &got_a["local_resource_task_id"];
    let idb = &got_b["local_resource_task_id"];
    assert_ne!(ida, idb);
    assert!(
        state["last"]["local_resource_task_id"] == *ida
            || state["last"]["local_resource_task_id"] == *idb
    );
    assert_eq!(state["active"], json!([]));
    assert_eq!(state["downloaded"], (a.len() + b.len()) as u64);
    assert_eq!(state["uploaded"], 0);
    sessions_a.abort_all();
    sessions_b.abort_all();
    seed_a.close().await;
    seed_b.close().await;
    receiver.kill().await?;
    assert_no_test_capability(tmp.path(), &ticket_a, &cap_a)?;
    assert_no_test_capability(tmp.path(), &ticket_b, &cap_b)?;
    eprintln!(
        "independent terminal receipts: {} + {} direct peer bytes; unrelated global last slot did not bind both",
        a.len(),
        b.len()
    );
    Ok(())
}

#[tokio::test]
async fn abrupt_exit_resumes_only_verified_pieces() -> Result<()> {
    // D14 engineering fixture: use the same controlled synthetic GGUF and
    // actual process restart, but preserve >=64 MiB even after corrupting
    // one complete 4 MiB piece. This is not the physical pinned 4B run.
    let tmp = tempdir()?;
    let target = tmp.path().join("target");
    let seed = Daemon::start(&tmp.path().join("seed"), None, None).await?;
    let data = weights(85);
    let hash = digest(&data);
    seed.install(&data, &hash).await?;
    let ticket = seed.share().await?;
    let receiver = Daemon::start(&target, None, Some(8 * MIB)).await?;
    let fetch = json!({"model":"resumed","tickets":[ticket],"stream":false,
        "expected_digest":hash,"expected_bytes":data.len()});
    let request = receiver
        .client
        .post(format!("{}/api/p2p/fetch", receiver.url))
        .json(&fetch);
    let download = tokio::spawn(async move { request.send().await });
    let original_task = timeout(TIMEOUT, async {
        loop {
            ensure!(
                !download.is_finished(),
                "download ended before interruption"
            );
            let s = receiver.status().await?;
            let bytes = s["active"][0]["completed"].as_u64().unwrap_or(0);
            if bytes >= 68 * MIB as u64 && bytes < data.len() as u64 {
                let id = s["active"][0]["local_resource_task_id"]
                    .as_str()
                    .context("missing durable local resource task ID")?;
                ensure!(id.len() == 64, "invalid local resource task ID");
                break Ok::<_, anyhow::Error>(id.to_owned());
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await??;
    assert!(!receiver.blob(&hash).exists());
    let part = receiver.blob(&hash).with_extension("swarm.part");
    let map = receiver.blob(&hash).with_extension("swarm.map");
    receiver.kill().await?;
    let _ = download.await?;
    // Leave the completion marker intact for a damaged piece. Only the other
    // pieces should be credited, regardless of their order of arrival.
    let bitmap = tokio::fs::read(&map).await?;
    let mut marked = bitmap
        .iter()
        .zip(data.chunks(4 * MIB).enumerate())
        .filter_map(|(&b, piece)| (b == 1).then_some(piece));
    let (i, _) = marked.next().context("missing completed piece")?;
    damage(&part, i * 4 * MIB + 128).await?;
    let verified: usize = marked.map(|(_, piece)| piece.len()).sum();
    ensure!(
        verified >= 64 * MIB,
        "less than 64 MiB independently verified after one damaged piece"
    );
    // Preserve a second copy of the interrupted state to test recovery
    // when no working seed is left but the registry can still serve ranges.
    let backup = tmp.path().join("registry-resume");
    let blobs = backup.join("blobs");
    tokio::fs::create_dir_all(&blobs).await?;
    let table = target
        .join("blobs")
        .join(hash.replace(':', "-"))
        .with_extension("swarm.hashes");
    for path in [&part, &map, &table] {
        tokio::fs::copy(path, blobs.join(path.file_name().unwrap())).await?;
    }
    let receiver = Daemon::start(&target, None, None).await?;
    let result = receiver.post("p2p/fetch", fetch).await?;
    assert_eq!(result["status"], "success");
    assert_eq!(result["local_resource_task_id"], original_task);
    receiver.verify("resumed", &hash).await?;
    let status = receiver.status().await?;
    assert_eq!(status["active"], json!([]));
    let last = &status["last"];
    assert_eq!(last["local_resource_task_id"], original_task);
    let reused = last["reused_bytes"].as_u64().context("no resume counter")?;
    assert_eq!(reused, verified as u64);
    let owned = &result["transfer_accounting"];
    assert_eq!(owned["local_resource_task_id"], original_task);
    assert_eq!(owned["reused_bytes"], reused);
    assert_eq!(owned["peer_bytes"], data.len() as u64 - reused);
    assert_eq!(owned["origin_bytes"], 0);
    assert_eq!(owned["completed"], data.len() as u64);
    assert!(!part.exists() && !map.exists());
    assert_eq!(
        last["peer_bytes"].as_u64().unwrap() + reused,
        data.len() as u64
    );
    assert_eq!(last["origin_bytes"], 0);
    assert_eq!(
        tokio::fs::read(receiver.blob(&hash)).await?.as_slice(),
        data.as_ref()
    );
    assert!(!table.exists());
    eprintln!(
        "actual local restart: verified cache={} bytes; refetched={} bytes; origin=0; exact final bytes",
        reused,
        last["peer_bytes"].as_u64().unwrap()
    );

    // Separate explicitly legacy hybrid recovery test; not the D14 P2P
    // zero-origin receipt above.
    seed.post("p2p/unshare", json!({"model":"demo"})).await?;
    let ranges = Arc::new(Ranges::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let app = registry(data.clone(), ranges.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let recovered = Daemon::start(&backup, Some(&url), None).await?;
    let body = json!({"model":"demo","tickets":[ticket],"stream":false});
    assert_eq!(recovered.post("pull", body).await?["status"], "success");
    recovered.verify("demo", &hash).await?;
    let status = recovered.status().await?;
    assert_eq!(status["last"]["peer_bytes"], 0);
    assert_eq!(status["last"]["reused_bytes"], verified);
    assert_eq!(status["last"]["origin_bytes"], data.len() - verified);
    assert!(ranges.hits.load(Ordering::Relaxed) > 0);
    server.abort();
    Ok(())
}

// A small authenticated Registry V2 origin. Its metadata must remain
// authoritative even when some of the weights arrive over QUIC.
const ORIGIN_SYSTEM: &str = "published registry instruction";

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s == format!("Bearer {AUTH}"))
}

#[derive(Default)]
struct Ranges {
    hits: AtomicU64,
    corrupt: AtomicBool,
}

fn range_response(data: Bytes, headers: &HeaderMap, ranges: &Ranges) -> Response {
    let Some(header) = headers.get(header::RANGE) else {
        return data.into_response();
    };
    let Some((lo, hi)) = header
        .to_str()
        .ok()
        .and_then(|h| h.strip_prefix("bytes="))
        .and_then(|h| h.split_once('-'))
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let start = lo.parse::<usize>().unwrap_or(usize::MAX);
    let end = if hi.is_empty() {
        data.len() - 1
    } else {
        hi.parse::<usize>().unwrap_or(usize::MAX)
    };
    if start > end || end >= data.len() {
        return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
    }
    ranges.hits.fetch_add(1, Ordering::Relaxed);
    let range = format!("bytes {start}-{end}/{}", data.len());
    let body = if ranges.corrupt.load(Ordering::Relaxed) {
        Bytes::from(vec![0xff; end - start + 1])
    } else {
        data.slice(start..=end)
    };
    (
        StatusCode::PARTIAL_CONTENT,
        [(header::CONTENT_RANGE, range)],
        body,
    )
        .into_response()
}

fn registry(data: Bytes, ranges: Arc<Ranges>) -> Router {
    let config = Bytes::from_static(br#"{"model_format":"gguf","model_family":"llama"}"#);
    let cfg = digest(&config);
    let system = digest(ORIGIN_SYSTEM.as_bytes());
    let weights = digest(&data);
    let image = json!({
        "schemaVersion":2,
        "mediaType":"application/vnd.docker.distribution.manifest.v2+json",
        "config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":config.len(),"digest":cfg},
        "layers":[
            {"mediaType":"application/vnd.ollama.image.model","size":data.len(),"digest":weights},
            {"mediaType":"application/vnd.ollama.image.system","size":ORIGIN_SYSTEM.len(),"digest":system}
        ]
    });
    Router::new()
        .route(
            "/v2/library/demo/manifests/latest",
            get(move |headers: HeaderMap| async move {
                if !authorized(&headers) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                Json(image).into_response()
            }),
        )
        .route(
            "/v2/library/demo/blobs/{key}",
            get(
                move |RoutePath(key): RoutePath<String>, headers: HeaderMap| {
                    let response = if !authorized(&headers) {
                        StatusCode::UNAUTHORIZED.into_response()
                    } else if key == weights {
                        range_response(data.clone(), &headers, &ranges)
                    } else if key == cfg {
                        config.clone().into_response()
                    } else if key == system {
                        ORIGIN_SYSTEM.into_response()
                    } else {
                        StatusCode::NOT_FOUND.into_response()
                    };
                    async move { response }
                },
            ),
        )
}

#[tokio::test]
async fn hybrid_uses_both_sources_and_rejects_corrupt_pieces() -> Result<()> {
    let tmp = tempdir()?;
    let data = weights(17);
    let hash = digest(&data);
    let seed = Daemon::start(&tmp.path().join("seed"), None, None).await?;
    seed.install(&data, &hash).await?;
    let ticket = seed.share().await?;
    let ranges = Arc::new(Ranges::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let app = registry(data.clone(), ranges.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let client = Daemon::start(&tmp.path().join("hybrid"), Some(&url), None).await?;
    client.post("p2p/add", json!({"tickets":[ticket]})).await?;
    let pull = json!({"model":"demo","stream":false});
    assert_eq!(client.post("pull", pull).await?["status"], "success");
    assert_eq!(client.verify("demo", &hash).await?["system"], ORIGIN_SYSTEM);
    let state = client.status().await?;
    let from_peer = state["last"]["peer_bytes"]
        .as_u64()
        .context("missing peer bytes")?;
    let from_origin = state["last"]["origin_bytes"]
        .as_u64()
        .context("missing origin bytes")?;
    assert!(from_peer > 0 && from_origin > 0);
    assert_eq!(from_peer + from_origin, data.len() as u64);
    assert!(ranges.hits.load(Ordering::Relaxed) > 0);

    // A read-only fleet file can be updated without restarting a receiver.
    let dir = tmp.path().join("catalog");
    tokio::fs::create_dir_all(&dir).await?;
    let sources = dir.join("sources.txt");
    tokio::fs::write(&sources, "# Empty fleet").await?;
    let fleet = Daemon::start(&dir, Some(&url), None).await?;
    tokio::fs::write(&sources, format!("# seeds\n{ticket}\n")).await?;
    assert_eq!(
        fleet
            .post("pull", json!({"model":"demo","stream":false}))
            .await?["status"],
        "success"
    );
    let status = fleet.status().await?;
    assert_eq!(status["last"]["peers"], 1);
    assert_eq!(status["peers"], json!([]));
    assert!(!status.to_string().contains(&ticket));
    fleet.verify("demo", &hash).await?;

    // The HTTP origin returns the right status, range and length but wrong
    // bytes. The receiver must retry on the peer instead of committing them.
    let repair = Daemon::start(&tmp.path().join("repair"), Some(&url), None).await?;
    let request = json!({"model":"demo","stream":false,"tickets":[ticket]});
    ranges.corrupt.store(true, Ordering::Relaxed);
    assert_eq!(
        repair.post("pull", request.clone()).await?["status"],
        "success"
    );
    ranges.corrupt.store(false, Ordering::Relaxed);
    let stats = repair.status().await?;
    assert!(stats["last"]["retries"].as_u64().unwrap() > 0);
    assert_eq!(stats["last"]["origin_bytes"], 0);
    assert_eq!(stats["last"]["peer_bytes"], data.len());
    repair.verify("demo", &hash).await?;

    // Modify a byte *after* creating the ticket. The old piece manifest can
    // no longer authenticate what is on the seed's disk.
    damage(&seed.blob(&hash), MIB).await?;
    let fresh = Daemon::start(&tmp.path().join("broken"), Some(&url), None).await?;
    fresh.reject(&ticket).await?;
    assert!(!fresh.blob(&hash).exists());
    assert_eq!(fresh.post("pull", request).await?["status"], "success");
    assert_eq!(fresh.verify("demo", &hash).await?["system"], ORIGIN_SYSTEM);
    seed.post("p2p/unshare", json!({"model":"demo"})).await?;
    let final_client = Daemon::start(&tmp.path().join("fallback"), Some(&url), None).await?;
    let pull = json!({"model":"demo","tickets":[ticket],"stream":false});
    assert_eq!(final_client.post("pull", pull).await?["status"], "success");
    final_client.verify("demo", &hash).await?;
    assert_eq!(final_client.status().await?["downloaded"], 0);
    server.abort();
    Ok(())
}

/// A controlled local comparison, not a WAN performance target. Time covers the
/// HTTP request, peer negotiation, transfer, final verification and publication.
/// Every run has a clean receiver and the same two-way concurrency limit.
#[tokio::test]
#[ignore = "local benchmark, run with --ignored --nocapture in release mode"]
async fn compare_one_and_two_senders() -> Result<()> {
    let tmp = tempdir()?;
    let data = weights(32);
    let hash = digest(&data);
    let mut seeds = Vec::new();
    let mut links = Vec::new();
    for i in 0..2 {
        let seed = Daemon::with_caps(
            &tmp.path().join(format!("seed-{i}")),
            None,
            None,
            Some(8 * MIB),
        )
        .await?;
        seed.install(&data, &hash).await?;
        links.push(seed.share().await?);
        assert_eq!(seed.status().await?["upload_limit_bps"], 8 * MIB);
        seeds.push(seed);
    }
    println!(
        "Local QUIC test: {} bytes, 8 MiB/s upload cap per sender, concurrency 2",
        data.len()
    );
    let mut measurements = [[0_f64; 3]; 2];
    let mib = data.len() as f64 / MIB as f64;
    for (round, order) in [[1, 2], [2, 1], [1, 2]].into_iter().enumerate() {
        // Alternate the running order to mitigate warm-up effects.
        for count in order {
            let dir = tmp.path().join(format!("client-{round}-{count}"));
            let client = Daemon::start(&dir, None, None).await?;
            let request = json!({"model":"received","tickets":&links[..count],"stream":false});
            let start = Instant::now();
            let res = client.post("p2p/fetch", request).await?;
            let secs = start.elapsed().as_secs_f64();
            measurements[count - 1][round] = secs;
            assert_eq!(res["status"], "success");
            client.verify("received", &hash).await?;
            let snapshot = client.status().await?;
            let stats = &snapshot["last"];
            assert_eq!(stats["peers"], count);
            assert_eq!(stats["peer_bytes"], data.len());
            assert_eq!(stats["origin_bytes"], 0);
            assert_eq!(stats["reused_bytes"], 0);
            println!(
                "round {} | {count} sender(s) | {secs:.3} s | {:.2} MiB/s | {}",
                round + 1,
                mib / secs,
                stats["sources"]
            );
            client.kill().await?;
            tokio::fs::remove_dir_all(dir).await?;
        }
    }
    let [one, two] = measurements.map(|mut samples| {
        samples.sort_by(f64::total_cmp);
        samples[1]
    });
    println!(
        "median | 1: {one:.3} s ({:.2} MiB/s) | 2: {two:.3} s ({:.2} MiB/s) | ratio {:.3}x",
        mib / one,
        mib / two,
        one / two
    );
    Ok(())
}

#[tokio::test]
async fn slow_final_piece_is_raced_without_double_counting() -> Result<()> {
    let tmp = tempdir()?;
    let data = weights(9);
    let hash = digest(&data);
    // Any full piece on this sender would need 256 seconds without a backup.
    let slow = Daemon::with_caps(&tmp.path().join("slow"), None, None, Some(16384)).await?;
    let fast = Daemon::start(&tmp.path().join("fast"), None, None).await?;
    let client = Daemon::start(&tmp.path().join("receiver"), None, None).await?;
    for node in [&slow, &fast] {
        node.install(&data, &hash).await?;
    }
    let links = [slow.share().await?, fast.share().await?];
    let fetch = json!({"model":"received","tickets":links,"stream":false});
    let res = client.post("p2p/fetch", fetch.clone()).await?;
    assert_eq!(res["status"], "success");
    let status = client.status().await?;
    assert_eq!(status["last"]["hedges"], 1);
    assert_eq!(status["last"]["peer_bytes"], data.len());
    assert_eq!(status["last"]["completed"], data.len());
    assert_eq!(status["last"]["peers"], 1);
    client.verify("received", &hash).await?;
    // Fetching again does not erase a name or its settings by default.
    assert!(client.post("p2p/fetch", fetch.clone()).await.is_err());
    let mut replacement = fetch;
    replacement["replace"] = json!(true);
    client.post("p2p/fetch", replacement).await?;
    assert_eq!(client.status().await?["last"]["reused_bytes"], data.len());
    Ok(())
}

#[tokio::test]
async fn mismatched_pins_do_not_publish_even_with_one_healthy_sender() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let tmp = tempdir()?;
    let data = weights(5);
    let hash = digest(&data);
    let seed = Daemon::start(&tmp.path().join("seed"), None, None).await?;
    seed.install(&data, &hash).await?;
    let link = seed.share().await?;
    let raw = URL_SAFE_NO_PAD.decode(link.strip_prefix("burncloud1_").context("ticket")?)?;
    let ticket: Value = serde_json::from_slice(&raw)?;
    for key in ["index", "digest"] {
        let mut tampered = ticket.clone();
        tampered["content"][key] = json!(format!("sha256:{}", "f".repeat(64)));
        let forged = format!(
            "burncloud1_{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&tampered)?)
        );
        let client = Daemon::start(&tmp.path().join(key), None, None).await?;
        client.reject(&forged).await?;
        assert!(!client.blob(&hash).exists());
        assert!(
            !client
                .blob(tampered["content"]["digest"].as_str().unwrap())
                .exists()
        );
    }
    Ok(())
}

#[cfg(not(windows))]
#[tokio::test]
async fn experimental_piece_layout_rehashes_legacy_ranges_and_rejects_mixed_grants() -> Result<()> {
    let tmp = tempdir()?;
    let data = weights(5);
    let hash = digest(&data);
    let seed = Daemon::with_layout(
        &tmp.path().join("weak-source"),
        None,
        None,
        Some(2 * MIB),
        Some("direct"),
        None,
        Some("1m"),
    )
    .await?;
    let legacy = Daemon::start(&tmp.path().join("legacy-source"), None, None).await?;
    seed.install(&data, &hash).await?;
    legacy.install(&data, &hash).await?;
    let v2 = seed.share().await?;
    let v1 = legacy.share().await?;
    assert!(v2.starts_with("burncloud2_"));
    assert!(v1.starts_with("burncloud1_"));
    assert_eq!(seed.status().await?["source_piece_bytes"], MIB);
    let client = Daemon::with_mode(
        &tmp.path().join("receiver"),
        None,
        None,
        None,
        Some("receive-direct"),
    )
    .await?;
    let file = client.blob(&hash);
    std::fs::create_dir_all(file.parent().context("blob dir")?)?;
    let partial = file.with_extension("swarm.part");
    let bitmap = file.with_extension("swarm.map");
    let mut old = vec![0; data.len()];
    old[..4 * MIB].copy_from_slice(&data[..4 * MIB]);
    old[MIB + 10] ^= 1;
    std::fs::write(&partial, &old)?;
    std::fs::write(&bitmap, [1, 0])?;
    let request = json!({"model":"received","tickets":[v2.clone()],"stream":false,
                         "expected_digest":hash,"expected_bytes":data.len()});
    assert!(
        client
            .post(
                "p2p/fetch",
                json!({"model":"unpinned","tickets":[v2.clone()],"stream":false})
            )
            .await
            .is_err()
    );
    let mut mixed = request.clone();
    mixed["tickets"] = json!([v2.clone(), v1]);
    assert!(client.post("p2p/fetch", mixed).await.is_err());
    assert_eq!(client.status().await?["node_id"], "");
    assert_eq!(std::fs::read(&bitmap)?, [1, 0]);
    let result = client.post("p2p/fetch", request).await?;
    assert_eq!(result["status"], "success");
    let last = client.status().await?["last"].clone();
    assert_eq!(last["reused_bytes"], 3 * MIB);
    assert_eq!(last["peer_bytes"], data.len() - 3 * MIB);
    assert_eq!(last["origin_bytes"], 0);
    assert_eq!(std::fs::read(&file)?.as_slice(), data.as_ref());
    assert_eq!(std::fs::read(&bitmap)?, [1, 0]);
    client.verify("received", &hash).await?;
    let state = seed.root.join("p2p/state.json");
    if state.exists() {
        assert!(!std::fs::read_to_string(&state)?.contains("v2-1m"));
    }
    seed.kill().await?;
    let restarted = Daemon::start(&tmp.path().join("weak-source"), None, None).await?;
    assert_eq!(restarted.status().await?["shares"], json!([]));
    Ok(())
}

#[tokio::test]
async fn switching_to_peers_authenticates_only_complete_http_pieces() -> Result<()> {
    let tmp = tempdir()?;
    let data = weights(13);
    let hash = digest(&data);
    let seed = Daemon::start(&tmp.path().join("seed"), None, None).await?;
    seed.install(&data, &hash).await?;
    let ticket = seed.share().await?;
    let client = Daemon::start(&tmp.path().join("dest"), None, None).await?;
    let prefix = client.blob(&hash).with_extension("partial");
    // Two full 4 MiB pieces (one damaged), then half of a third.
    tokio::fs::write(&prefix, &data[..10 * MIB]).await?;
    damage(&prefix, MIB).await?;
    let fetch = json!({"model":"demo","stream":false,"tickets":[ticket]});
    client.post("p2p/fetch", fetch).await?;
    client.verify("demo", &hash).await?;
    assert!(!prefix.exists());
    let status = client.status().await?;
    let stats = &status["last"];
    assert_eq!(stats["reused_bytes"], 4 * MIB);
    assert_eq!(stats["peer_bytes"], data.len() - 4 * MIB);
    assert_eq!(stats["origin_bytes"], 0);
    assert_eq!(stats["completed"], data.len());
    Ok(())
}

#[tokio::test]
async fn trusted_registry_cache_hit_does_not_start_a_peer_listener() -> Result<()> {
    let tmp = tempdir()?;
    let data = weights(5);
    let hash = digest(&data);
    let seed = Daemon::start(&tmp.path().join("seed"), None, None).await?;
    seed.install(&data, &hash).await?;
    let ticket = seed.share().await?;
    seed.kill().await?;
    let ranges = Arc::new(Ranges::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let app = registry(data.clone(), ranges.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let client = Daemon::start(&tmp.path().join("cached"), Some(&url), None).await?;
    let stale = ["partial", "swarm.part", "swarm.map", "swarm.hashes"]
        .map(|ext| client.blob(&hash).with_extension(ext));
    for path in &stale {
        tokio::fs::write(path, b"interrupted").await?;
    }
    client.install(&data, &hash).await?;
    client
        .post(
            "pull",
            json!({"model":"demo","stream":false,"tickets":[ticket]}),
        )
        .await?;
    assert_eq!(client.verify("demo", &hash).await?["system"], ORIGIN_SYSTEM);
    let status = client.status().await?;
    assert_eq!(status["node_id"], "");
    assert!(stale.iter().all(|path| !path.exists()));
    assert_eq!(status["last"]["reused_bytes"], data.len());
    assert_eq!(status["last"]["peer_bytes"], 0);
    assert_eq!(ranges.hits.load(Ordering::Relaxed), 0);
    server.abort();
    Ok(())
}

#[tokio::test]
async fn raw_gguf_import_is_pinned_and_never_replaces_a_model() -> Result<()> {
    let root = tempdir()?;
    let server = Daemon::start(root.path(), Some("off"), None).await?;
    let payload = weights(9); // exceeds the JSON limit, stays streaming
    let expected = digest(&payload);
    let send = |data: Bytes, pin: &str| {
        server
            .client
            .post(format!("{}/api/import", server.url))
            .query(&[("model", "imported"), ("sha256", pin)])
            .body(data)
            .send()
    };
    let bad = Bytes::from_static(b"not a gguf");
    assert!(
        send(bad.clone(), &digest(&bad))
            .await?
            .status()
            .is_client_error()
    );
    assert!(
        send(payload.clone(), &"0".repeat(64))
            .await?
            .status()
            .is_client_error()
    );
    let tags = || server.client.get(format!("{}/api/tags", server.url)).send();
    let before = tags().await?.json::<Value>().await?;
    assert_eq!(before["registry"], false);
    assert_eq!(before["models"], json!([]));
    let uploaded = send(payload, &expected[7..])
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(uploaded["digest"], expected);
    // The server rejects a duplicate before reading its body. Keep this
    // valid second GGUF within one write so an intentional early close
    // cannot race the client's socket writer and hide the rejection reason.
    let second = fixture(1, 256);
    let rejected = send(second.clone(), &digest(&second)).await?;
    assert!(rejected.status().is_client_error());
    assert!(
        rejected.json::<Value>().await?["error"]
            .as_str()
            .unwrap()
            .contains("already exists")
    );
    let verified = server.post("verify", json!({"model":"imported"})).await?;
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["digest"], expected);
    let save = server
        .client
        .post(format!("{}/api/create", server.url))
        .json(&json!({"from":"imported","model":"copy","expected_digest":digest(&second)}))
        .send()
        .await?;
    assert_eq!(save.status(), StatusCode::CONFLICT);
    server.kill().await
}

#[cfg(feature = "inference")]
fn explicit_source_process(
    home: &Path,
    model_root: &Path,
    source: &Path,
    bytes: &[u8],
    work: &Path,
) -> Result<Child> {
    Ok(Daemon::command()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("BURNCLOUD_MODELS", model_root)
        .env("BURNCLOUD_REGISTRY", "off")
        .env("BURNCLOUD_P2P_UPLOAD_BPS", "1048576")
        .arg("seed-once")
        .arg("--file")
        .arg(source)
        .arg("--sha256")
        .arg(digest(bytes))
        .arg("--bytes")
        .arg(bytes.len().to_string())
        .args(["--bind-ip", "127.0.0.1", "--seconds", "60"])
        .args(["--min-ready-seconds", "15", "--work-dir"])
        .arg(work)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?)
}

#[cfg(feature = "inference")]
async fn observe_explicit_source(mut process: Child, work: &Path) -> Result<(bool, bool, bool)> {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        // Observe only synthetic ticket file existence, never read its content.
        if work.join("ticket.private").is_file() {
            process.start_kill()?;
            process.wait().await?;
            return Ok((true, true, false));
        }
        if let Some(status) = process.try_wait()? {
            return Ok((false, work.try_exists()?, !status.success()));
        }
        ensure!(
            Instant::now() < deadline,
            "explicit source admission timeout"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(feature = "inference")]
async fn explicit_source_admission(
    home: &Path,
    model_root: &Path,
    source: &Path,
    bytes: &[u8],
    work: &Path,
) -> Result<(bool, bool, bool)> {
    observe_explicit_source(
        explicit_source_process(home, model_root, source, bytes, work)?,
        work,
    )
    .await
}

#[cfg(feature = "inference")]
#[tokio::test]
async fn explicit_source_refuses_reserved_group_paths_but_keeps_ordinary_owner_sources()
-> Result<()> {
    let temp = tempdir()?;
    let home = temp.path().join("owner-home");
    let models = temp.path().join("models");
    let reserved = models.join(".deployment-group-manifests");
    let blobs = models.join("blobs");
    std::fs::create_dir(&home)?;
    std::fs::create_dir(&models)?;
    std::fs::create_dir(&reserved)?;
    std::fs::create_dir(&blobs)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&reserved, std::fs::Permissions::from_mode(0o700))?;
    }
    // The synthetic GGUF deliberately occupies the private reserved group
    // directory. It is NOT a real canonical sealed manifest or fixed weight.
    let payload = fixture(1, 4096);
    let ordinary = blobs.join("independent.gguf");
    let standalone = temp.path().join("standalone.gguf");
    let protected = reserved.join("private-fixture.gguf");
    for path in [&ordinary, &standalone, &protected] {
        std::fs::write(path, &payload)?;
    }
    for (path, label) in [
        (&ordinary, "ordinary-work"),
        (&standalone, "standalone-work"),
    ] {
        let actual =
            explicit_source_admission(&home, &models, path, &payload, &temp.path().join(label))
                .await?;
        assert!(actual.0, "independent explicit source must remain usable");
        assert_eq!(std::fs::read(path)?, payload);
    }
    let actual = explicit_source_admission(
        &home,
        &models,
        &protected,
        &payload,
        &temp.path().join("reserved-work"),
    )
    .await?;
    assert_eq!(std::fs::read(&protected)?, payload);
    assert_eq!(std::fs::read(&ordinary)?, payload);
    assert_eq!(std::fs::read(&standalone)?, payload);
    eprintln!(
        "actual private source admission: ticket_created={} workspace_created={} rejected={}",
        actual.0, actual.1, actual.2
    );
    assert_eq!(
        actual,
        (false, false, true),
        "private group source must fail before scratch/network"
    );
    Ok(())
}

#[cfg(all(feature = "inference", unix))]
#[tokio::test]
async fn explicit_source_replaced_after_admission_never_publishes_ticket() -> Result<()> {
    let temp = tempdir()?;
    let home = temp.path().join("owner-home");
    let models = temp.path().join("models");
    let parent = models.join("blobs");
    let previous = temp.path().join("previous-source");
    let work = temp.path().join("leased-work");
    std::fs::create_dir(&home)?;
    std::fs::create_dir(&models)?;
    std::fs::create_dir(&parent)?;
    let source = parent.join("owner.gguf");
    // Large enough to observe actual WorkRoot creation before local copy and
    // hash completion, still entirely synthetic and local (no model download).
    let payload = weights(64);
    std::fs::write(&source, &payload)?;
    let mut process = explicit_source_process(&home, &models, &source, &payload, &work)?;
    let deadline = Instant::now() + Duration::from_secs(25);
    while !work.is_dir() {
        ensure!(
            process.try_wait()?.is_none(),
            "source exited before admission barrier"
        );
        ensure!(
            Instant::now() < deadline,
            "source admission barrier timeout"
        );
        sleep(Duration::from_millis(1)).await;
    }
    ensure!(
        !work.join("ticket.private").exists(),
        "fixture missed prepublication barrier"
    );
    std::fs::rename(&parent, &previous)?;
    std::fs::create_dir(&parent)?;
    // The replacement has the exact same length, forcing identity/provenance
    // rather than a mere size mismatch. Do not mutate the held original.
    let replacement = std::fs::File::create(&source)?;
    replacement.set_len(payload.len() as u64)?;
    drop(replacement);
    ensure!(
        !work.join("ticket.private").exists(),
        "fixture missed prepublication barrier"
    );
    let actual = observe_explicit_source(process, &work).await?;
    assert_eq!(std::fs::read(previous.join("owner.gguf"))?, payload);
    assert_eq!(std::fs::metadata(&source)?.len(), payload.len() as u64);
    eprintln!(
        "actual post-admission source replacement: ticket_created={} workspace_created={} rejected={}",
        actual.0, actual.1, actual.2
    );
    assert_eq!(
        actual,
        (false, true, true),
        "replaced source must not publish a ticket"
    );
    Ok(())
}
