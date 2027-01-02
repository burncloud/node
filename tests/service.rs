//! End-to-end tests launch the built executable, bind an OS-assigned port, and
//! use an isolated store. No user daemon or model directory is touched.
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde_json::{Value, json};
#[cfg(feature = "inference")]
use std::path::PathBuf;
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
};

const EXE: &str = env!("CARGO_BIN_EXE_burncloud");

struct Server {
    _child: Child,
    root: tempfile::TempDir,
    url: String,
    client: Client,
}
impl Server {
    async fn start() -> Result<Self> {
        Self::start_with_peer_state(None).await
    }
    async fn start_with_peer_state(state: Option<&[u8]>) -> Result<Self> {
        Self::start_configured(state, std::env::var_os("BURNCLOUD_TEST_OFFICIAL_BUNDLE")).await
    }
    async fn start_configured(
        state: Option<&[u8]>,
        bundle: Option<std::ffi::OsString>,
    ) -> Result<Self> {
        Self::start_with_command(state, bundle, false).await
    }
    async fn start_with_command(
        state: Option<&[u8]>,
        bundle: Option<std::ffi::OsString>,
        combined: bool,
    ) -> Result<Self> {
        Self::start_with_command_mode(state, bundle, combined, None).await
    }
    async fn start_with_command_mode(
        state: Option<&[u8]>,
        bundle: Option<std::ffi::OsString>,
        combined: bool,
        peer_mode: Option<&str>,
    ) -> Result<Self> {
        let root = tempfile::tempdir()?;
        let models = root.path().join("models");
        Self::start_with_store(root, &models, state, bundle, combined, peer_mode).await
    }
    async fn start_with_store(
        root: tempfile::TempDir,
        models: &std::path::Path,
        state: Option<&[u8]>,
        bundle: Option<std::ffi::OsString>,
        combined: bool,
        peer_mode: Option<&str>,
    ) -> Result<Self> {
        #[cfg(not(feature = "inference"))]
        let _ = &bundle;
        if let Some(bytes) = state {
            let peer_dir = models.join("p2p");
            std::fs::create_dir_all(&peer_dir)?;
            std::fs::write(peer_dir.join("state.json"), bytes)?;
        }
        let mut cmd = Command::new(EXE);
        for key in std::env::vars_os().map(|(name, _)| name) {
            let var = key.to_string_lossy().to_ascii_lowercase();
            if var.starts_with("burncloud_") || var.starts_with("olama_") {
                cmd.env_remove(key);
            }
        }
        #[cfg(feature = "inference")]
        if combined {
            let bundle = bundle.context("combined serve needs an exact local official bundle")?;
            // Explicitly nonexistent source proves verified install reuse, and
            // prevents any network fetch.
            cmd.args(["engine", "serve", "--backend", "cpu", "--directory"])
                .arg(bundle)
                .arg("--archive-dir")
                .arg(root.path().join("no-archives"));
        } else if let Some(bundle) = bundle {
            cmd.env("BURNCLOUD_LLAMA_ENGINE_DIR", bundle)
                .env("BURNCLOUD_LLAMA_BACKEND", "cpu");
        } else {
            cmd.env("BURNCLOUD_LLAMA_ENGINE_DIR", "off");
        }
        if !combined {
            cmd.arg("serve");
        }
        // Test-owned HOME protects the browser engine source registry:
        // never read the developer's existing private tickets or config.
        cmd.env("HOME", root.path());
        #[cfg(windows)]
        cmd.env("USERPROFILE", root.path());
        // Receive-only requires an absent port environment variable, not
        // even an explicit zero. Keep the existing test port for other modes.
        if peer_mode.is_some_and(|mode| mode.starts_with("receive-")) {
            cmd.env_remove("BURNCLOUD_P2P_PORT");
        } else {
            cmd.env("BURNCLOUD_P2P_PORT", "0");
        }
        let mut child = cmd
            .env("BURNCLOUD_HOST", "127.0.0.1:0")
            .env("BURNCLOUD_MODELS", models)
            .env_remove("BURNCLOUD_REGISTRY")
            .env_remove("BURNCLOUD_REGISTRY_TOKEN")
            .env(
                "BURNCLOUD_P2P",
                peer_mode.unwrap_or(if cfg!(windows) || combined {
                    "off"
                } else {
                    "direct"
                }),
            )
            .env("BURNCLOUD_P2P_PARALLELISM", "4")
            .env("TOKIO_WORKER_THREADS", "2")
            .env_remove("BURNCLOUD_P2P_SOURCES")
            .env_remove("BURNCLOUD_P2P_UPLOAD_BPS")
            .env_remove("BURNCLOUD_P2P_DOWNLOAD_BPS")
            .env("BURNCLOUD_MAX_LOADED_MODELS", "2")
            .env("BURNCLOUD_MAX_QUEUE", "8")
            .env("BURNCLOUD_NUM_THREAD", "1")
            .env_remove("BURNCLOUD_DEBUG")
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stderr = BufReader::new(child.stderr.take().context("child stderr")?).lines();
        let url = tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(line) = stderr.next_line().await? {
                if let Some((_, url)) = line.split_once(" · ") {
                    return Ok::<String, anyhow::Error>(url.trim_end_matches("/ui").into());
                }
            }
            anyhow::bail!("server exited before listening")
        })
        .await??;
        tokio::spawn(async move { while let Ok(Some(_)) = stderr.next_line().await {} });
        Ok(Self {
            _child: child,
            root,
            url,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(120))
                .build()?,
        })
    }
    async fn cli(&self, args: &[&str]) -> Result<String> {
        let result = Command::new(EXE)
            .env("BURNCLOUD_HOST", &self.url)
            .args(args)
            .stdin(Stdio::null())
            .current_dir(self.root.path())
            .kill_on_drop(true)
            .output()
            .await?;
        ensure!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(String::from_utf8(result.stdout)?)
    }
    #[cfg(feature = "inference")]
    async fn post(&self, path: &str, v: Value) -> Result<Value> {
        let r = self
            .client
            .post(format!("{}{path}", self.url))
            .json(&v)
            .send()
            .await?;
        let status = r.status();
        let v: Value = r.json().await?;
        ensure!(status.is_success(), "POST {path} returned {status} {v}");
        Ok(v)
    }
    #[cfg(feature = "inference")]
    async fn models(&self) -> Result<Value> {
        Ok(serde_json::from_str(&self.cli(&["ps", "--json"]).await?)?)
    }
}

#[cfg(feature = "inference")]
#[tokio::test]
#[ignore = "requires exact verified official CPU bundle; no download"]
async fn combined_engine_serve_reuses_bundle_without_archives() -> Result<()> {
    let bundle = std::env::var_os("BURNCLOUD_TEST_OFFICIAL_BUNDLE")
        .context("provide the exact official test bundle")?;
    let s = Server::start_with_command(None, Some(bundle), true).await?;
    let runtime: Value = s
        .client
        .get(format!("{}/api/runtime", s.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(runtime["inference"], true);
    assert_eq!(runtime["gpu_offload_supported"], false);
    assert_eq!(runtime["engine"]["kind"], "official-llama.cpp");
    assert_eq!(runtime["engine"]["tag"], "b13799");
    assert_eq!(runtime["engine"]["backend"], "cpu");
    assert_eq!(runtime["engine"]["bundle_verified"], true);
    assert!(!s.root.path().join("no-archives").exists());
    Ok(())
}

#[cfg(feature = "inference")]
#[tokio::test]
async fn combined_engine_serve_fails_before_publication_on_missing_archive_or_off() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dest = root.path().join("new-engine");
    for disabled in [false, true] {
        let mut cmd = Command::new(EXE);
        for key in std::env::vars_os().map(|(name, _)| name) {
            let var = key.to_string_lossy().to_ascii_lowercase();
            if var.starts_with("burncloud_") || var.starts_with("olama_") {
                cmd.env_remove(key);
            }
        }
        if disabled {
            cmd.env("BURNCLOUD_LLAMA_ENGINE_DIR", "off");
        }
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            cmd.args(["engine", "serve", "--backend", "cpu", "--directory"])
                .arg(&dest)
                .arg("--archive-dir")
                .arg(root.path().join("absent"))
                .env("BURNCLOUD_MODELS", root.path().join("models"))
                .env("BURNCLOUD_HOST", "127.0.0.1:0")
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        assert!(!output.status.success());
        assert!(!dest.exists());
        assert!(!root.path().join("models").exists());
        if disabled {
            assert!(String::from_utf8_lossy(&output.stderr).contains("explicitly disabled"));
        }
    }
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn local_only_windows_never_loads_unverified_legacy_peer_state() -> Result<()> {
    let fake = b"malformed synthetic peer state";
    let s = Server::start_with_peer_state(Some(fake)).await?;
    let status: Value = s
        .client
        .get(format!("{}/api/p2p", s.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(status["enabled"], false);
    assert_eq!(status["peers"], json!([]));
    assert_eq!(status["shares"], json!([]));
    let response = s
        .client
        .post(format!("{}/api/p2p/unshare", s.url))
        .json(&json!({"model":"demo"}))
        .send()
        .await?;
    assert!(response.status().is_success());
    assert_eq!(
        std::fs::read(s.root.path().join("models/p2p/state.json"))?,
        fake
    );
    Ok(())
}

#[tokio::test]
async fn missing_external_engine_is_an_honest_storage_only_service() -> Result<()> {
    let s = Server::start_configured(None, None).await?;
    for route in ["/api/runtime", "/api/tags"] {
        let value: Value = s
            .client
            .get(format!("{}{route}", s.url))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(value["inference"], false);
        assert_eq!(value["engine"], Value::Null);
    }
    // A small client without its external engine must not advertise inference
    // admission in either local diagnostics interface.
    let cli: Value = serde_json::from_str(&s.cli(&["diagnose", "--local-service"]).await?)?;
    let browser: Value = s
        .client
        .get(format!("{}/api/diagnostics", s.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(cli["local_service"], browser["local_service"]);
    assert_eq!(browser["local_service"]["inference"], false);
    assert!(browser["local_service"]["admission"].is_null());
    Ok(())
}

#[tokio::test]
async fn http_boundaries_and_cli() -> Result<()> {
    let s = Server::start().await?;
    assert!(
        s.cli(&["version"])
            .await?
            .contains(env!("CARGO_PKG_VERSION"))
    );
    let runtime = s
        .client
        .get(format!("{}/api/runtime", s.url))
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(runtime["runtime"], "burncloud-node");
    assert_eq!(runtime["product"], "BurnCloud Node");
    assert_eq!(runtime["version"], env!("CARGO_PKG_VERSION"));
    assert!(runtime["gpu_offload_supported"].is_boolean());
    #[cfg(not(feature = "inference"))]
    assert_eq!(runtime["gpu_offload_supported"], false);
    let ui = s.client.get(format!("{}/ui", s.url)).send().await?;
    assert!(ui.text().await?.contains("<title>BurnCloud Node</title>"));
    let url = format!("{}/api/show", s.url);
    for (data, status) in [
        ("bad", 400),
        (r#"{"name":"../escape"}"#, 400),
        (r#"{"model":"missing"}"#, 404),
    ] {
        let response = s.client.post(&url).body(data).send().await?;
        assert_eq!(response.status().as_u16(), status);
        assert!(response.json::<Value>().await?["error"].is_string());
    }
    for (header, value) in [
        ("Host", "foreign.invalid"),
        ("Origin", "http://foreign.invalid"),
    ] {
        let res = s
            .client
            .post(&url)
            .header(header, value)
            .body("{}")
            .send()
            .await?;
        assert_eq!(res.status(), 403);
    }
    let target = format!("{}/api/blobs/sha256:{}", s.url, "0".repeat(64));
    assert_eq!(
        s.client
            .post(&target)
            .body("mismatch")
            .send()
            .await?
            .status(),
        400
    );
    assert_eq!(s.client.head(&target).send().await?.status(), 404);
    assert_eq!(
        s.client
            .post(format!("{}/api/push", s.url))
            .json(&json!({"model":"x","stream":false}))
            .send()
            .await?
            .status(),
        400
    );
    Ok(())
}

// Real local HTTP endpoints, no registered archives, no engine launch or
// network acquisition. This checks process-local idempotency, not remote
// account authentication. Native Windows guarded archive path is separate.
#[cfg(all(feature = "inference", target_os = "linux"))]
#[tokio::test]
async fn local_engine_install_intent_replay_returns_original_terminal_job() -> Result<()> {
    let s = Server::start_configured(None, None).await?;
    let other = Server::start_configured(None, None).await?;
    let ep = format!("{}/api/engine/install", s.url);
    let other_ep = format!("{}/api/engine/install", other.url);
    let status = || async {
        Ok::<Value, anyhow::Error>(
            s.client
                .get(&ep)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?,
        )
    };
    let send = |body: Value| {
        s.client
            .post(&ep)
            .header("Origin", &s.url)
            .json(&body)
            .send()
    };
    let body = |backend: &str, generation: u64, guard: &Value| json!({"backend":backend,"generation":generation,"owner_confirmed":true,"owner_intent_guard":guard});
    let initial = status().await?;
    assert_eq!(initial["phase"], "idle");
    let guard = initial["owner_intent_guard"].clone();
    assert_eq!(guard["previous_job_id"], 0);
    let foreign: Value = other
        .client
        .get(&other_ep)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_ne!(
        foreign["owner_intent_guard"]["instance_id"],
        guard["instance_id"]
    );
    for (request, expected) in [
        (
            json!({"backend":"cpu","generation":1,"owner_confirmed":true}),
            400,
        ),
        (body("cpu", 1, &foreign["owner_intent_guard"]), 409),
        (
            json!({"backend":"cpu","generation":1,"owner_confirmed":false,"owner_intent_guard":guard}),
            400,
        ),
    ] {
        assert_eq!(send(request).await?.status(), expected);
        assert_eq!(status().await?, initial);
    }
    let first = body("cpu", 1, &guard);
    let resp = send(first.clone()).await?;
    assert_eq!(resp.status(), 400);
    let failed: Value = resp.json().await?;
    assert_eq!(failed["job_id"], 1);
    assert_eq!(failed["phase"], "failed");
    // This test explicitly disables the external engine, so it must fail
    // at local setup before touching the absent source registry.
    assert_eq!(failed["failure"]["stage"], "preflight");
    assert_eq!(failed["failure"]["code"], "local-setup-refused");
    let replay = send(first.clone()).await?;
    assert_eq!(replay.status(), 200);
    let replay: Value = replay.json().await?;
    assert_eq!(replay["existing_job"], true);
    assert_eq!(replay["job_id"], 1);
    assert_eq!(replay["failure"], failed["failure"]);
    assert_eq!(status().await?, failed);
    assert_eq!(send(body("vulkan", 1, &guard)).await?.status(), 409);
    assert_eq!(send(body("cpu", 2, &guard)).await?.status(), 409);
    assert_eq!(status().await?, failed);
    // A new explicit owner decision, using the newly displayed guard, may
    // retry. An original intent is never a new job or a new authority.
    let fresh = body("cpu", 1, &failed["owner_intent_guard"]);
    let resp = send(fresh).await?;
    assert_eq!(resp.status(), 400);
    let retry: Value = resp.json().await?;
    assert_eq!(retry["job_id"], 2);
    assert_eq!(send(first.clone()).await?.status(), 409);
    assert_eq!(status().await?, retry);
    let replay_other = other
        .client
        .post(&other_ep)
        .header("Origin", &other.url)
        .json(&first)
        .send()
        .await?;
    assert_eq!(replay_other.status(), 409);
    assert_eq!(
        other
            .client
            .get(&other_ep)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?,
        foreign
    );
    for server in [&s, &other] {
        let state: Value = server
            .client
            .get(format!("{}/api/p2p", server.url))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(state["node_id"], "");
        assert_eq!(state["downloaded"], 0);
        assert_eq!(state["uploaded"], 0);
        assert_eq!(state["shares"], json!([]));
    }
    Ok(())
}

#[tokio::test]
async fn local_starter_preview_is_read_only_and_receive_only_fetch_refuses_before_dial()
-> Result<()> {
    use sha2::{Digest, Sha256};
    let s = Server::start_configured(None, None).await?;
    let get = || {
        s.client
            .get(format!("{}/api/recommendations", s.url))
            .send()
    };
    let report: Value = get().await?.error_for_status()?.json().await?;
    let profiles = report["profiles"].as_array().context("catalog profiles")?;
    assert_eq!(profiles.len(), 3);
    let expected = [
        (
            "chat-small",
            "burncloud-smollm2:135m",
            270_885_952_u64,
            "f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57",
            "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",
        ),
        (
            "embedding-small",
            "burncloud-minilm:latest",
            45_949_216,
            "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662",
            "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
        ),
        (
            "qwen3-4b",
            "burncloud-qwen3:4b-q4km",
            2_497_280_256,
            "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5",
            "5de36594c10839788a8c589443a8ef9d8b8d17c65a1b5807206ae037fc36c6bd",
        ),
    ];
    for (id, name, bytes, pin, notice) in expected {
        let row = profiles
            .iter()
            .find(|p| p["id"] == id)
            .context("pinned profile")?;
        let v = &row["local_deployment_preview"];
        assert_eq!(v["model"], name);
        assert_eq!(v["model_bytes"], bytes);
        assert_eq!(v["sha256"], pin);
        assert_eq!(v["license_notice_sha256"], notice);
        assert_eq!(v["cache_state"], "cold");
        assert_eq!(v["verified_cache_bytes"], 0);
        assert!(v["available_bytes"].is_u64());
        assert_eq!(
            v["cold_required_bytes"],
            bytes + 16 * 1024 * 1024 + 33 * bytes.div_ceil(1024 * 1024)
        );
        assert_eq!(v["target"], "this-local-node");
        assert_eq!(v["new_sharing_authorization"], false);
        assert_eq!(v["shared_intake_open"], false);
        assert_eq!(v["receive_only_allowed"], false);
        assert_eq!(v["receive_policy_reason"], "receive-only-required");
        assert_eq!(v["commercial_price"], Value::Null);
        assert_eq!(v["price_scope"], "local-only-no-billing-request");
        let response = s
            .client
            .get(format!("{}/api/starter-license/{id}", s.url))
            .send()
            .await?
            .error_for_status()?;
        assert!(
            response.headers()["content-type"]
                .to_str()?
                .starts_with("text/plain")
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(response.bytes().await?)),
            notice
        );
    }
    let root = s.root.path().join("models");
    assert_eq!(std::fs::read_dir(root.join("blobs"))?.count(), 0);
    assert_eq!(std::fs::read_dir(root.join("manifests"))?.count(), 0);
    // No real model is downloaded: these isolated sparse test files merely
    // prove a logical length is not a weight or a verified-cache assertion.
    let (_, _, size, digest, _) = expected[1];
    let blob = root.join("blobs").join(format!("sha256-{digest}"));
    std::fs::File::create(&blob)?.set_len(size)?;
    let (_, _, _, digest, _) = expected[0];
    let part = root
        .join("blobs")
        .join(format!("sha256-{digest}"))
        .with_extension("swarm.part");
    std::fs::write(&part, b"partial fixture")?;
    let report: Value = get().await?.error_for_status()?.json().await?;
    let profiles = report["profiles"].as_array().context("catalog profiles")?;
    for (id, cache) in [
        ("chat-small", "partial-unverified"),
        ("embedding-small", "unbound-blob-unverified"),
    ] {
        let v = &profiles.iter().find(|p| p["id"] == id).context("profile")?["local_deployment_preview"];
        assert_eq!(v["cache_state"], cache);
        assert_eq!(v["verified_cache_bytes"], 0);
    }
    assert_eq!(std::fs::metadata(&blob)?.len(), size);
    assert_eq!(std::fs::read(&part)?, b"partial fixture");
    assert_eq!(std::fs::read_dir(root.join("manifests"))?.count(), 0);
    // Direct seeding mode (or Windows off) is not the receive-only starter
    // path. The dummy ticket must not even be parsed, much less dialed.
    let (id, name, bytes, pin, _) = expected[1];
    let req = json!({"starter_profile":id,"model":name,"expected_bytes":bytes,
        "expected_digest":format!("sha256:{pin}"),"tickets":["not-a-ticket-fixture"],"replace":false,"stream":false});
    let reply = s
        .client
        .post(format!("{}/api/p2p/fetch", s.url))
        .json(&req)
        .send()
        .await?;
    assert_eq!(reply.status(), 400);
    let error: Value = reply.json().await?;
    assert!(
        error["error"]
            .as_str()
            .context("error")?
            .contains("receive-only transport")
    );
    let mut wrong = req;
    wrong["expected_bytes"] = json!(bytes - 1);
    let reply = s
        .client
        .post(format!("{}/api/p2p/fetch", s.url))
        .json(&wrong)
        .send()
        .await?;
    assert_eq!(reply.status(), 400);
    let error: Value = reply.json().await?;
    assert!(
        error["error"]
            .as_str()
            .context("error")?
            .contains("exact catalog pin")
    );
    let status: Value = s
        .client
        .get(format!("{}/api/p2p", s.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(status["node_id"], "");
    assert_eq!(status["shares"], json!([]));
    assert_eq!(status["uploaded"], 0);
    assert_eq!(status["downloaded"], 0);
    assert_eq!(
        s.client
            .get(format!("{}/api/starter-license/missing", s.url))
            .send()
            .await?
            .status(),
        404
    );
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn native_windows_local_model_publication_accepts_legacy_boundary_and_long_paths()
-> Result<()> {
    use sha2::{Digest, Sha256};
    use std::{
        os::windows::ffi::OsStrExt,
        path::{Component, Path, PathBuf, Prefix},
    };

    fn storage_fixture() -> Vec<u8> {
        fn text(out: &mut Vec<u8>, value: &str) {
            out.extend((value.len() as u64).to_le_bytes());
            out.extend(value.as_bytes());
        }
        let mut out = b"GGUF".to_vec();
        out.extend(3u32.to_le_bytes());
        out.extend(1u64.to_le_bytes());
        out.extend(1u64.to_le_bytes());
        text(&mut out, "general.architecture");
        out.extend(8u32.to_le_bytes());
        text(&mut out, "llama");
        text(&mut out, "test.weight");
        out.extend(1u32.to_le_bytes());
        out.extend(8u64.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(0u64.to_le_bytes());
        out.resize(out.len().next_multiple_of(32) + 32, 0);
        out
    }
    fn storage_digest(data: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(data))
    }

    fn units(path: &Path) -> usize {
        path.as_os_str().encode_wide().count()
    }
    fn manifest_path(models: &Path, alias: &str) -> PathBuf {
        models
            .join("manifests")
            .join(format!("{:x}.json", Sha256::digest(alias.as_bytes())))
    }
    fn models_at(base: &Path, target: usize) -> Result<PathBuf> {
        let canonical = base.canonicalize()?;
        let raw = canonical
            .to_str()
            .context("test base path is not Unicode")?
            .strip_prefix(r"\\?\")
            .context("test base is not a verbatim disk")?;
        let mut models = PathBuf::from(raw);
        ensure!(
            models.is_absolute()
                && matches!(models.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))),
            "test root is not a conventional disk path"
        );
        let suffix = units(&manifest_path(&models, "long-path:latest")) - units(&models);
        let desired = target
            .checked_sub(suffix)
            .context("manifest target too short")?;
        ensure!(desired >= units(&models), "test root too long");
        while units(&models) < desired {
            let remaining = desired - units(&models);
            ensure!(remaining >= 2, "cannot build exact-length model root");
            let mut component = (remaining - 1).min(100);
            if remaining == component + 2 {
                component -= 1;
            }
            models.push("r".repeat(component));
        }
        assert_eq!(units(&manifest_path(&models, "long-path:latest")), target);
        Ok(models)
    }
    async fn verify(s: &Server, alias: &str, pin: &str) -> Result<()> {
        let value: Value = s
            .client
            .post(format!("{}/api/verify", s.url))
            .json(&json!({"model":alias}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(value["verified"], true);
        assert_eq!(value["digest"], pin);
        Ok(())
    }

    for target in [260, 300, 360] {
        let root = tempfile::tempdir()?;
        let models = models_at(root.path(), target)?;
        let original = storage_fixture();
        let pin = storage_digest(&original);
        let model_file = root.path().join("local-fixture.gguf");
        let file = root.path().join("Modelfile");
        std::fs::write(&model_file, &original)?;
        std::fs::write(
            &file,
            format!(
                "FROM {}\nPARAMETER num_thread 1\n",
                serde_json::to_string(&model_file)?
            ),
        )?;
        let s = Server::start_with_store(root, &models, None, None, false, Some("off")).await?;
        let parent = models.join("manifests");
        let manifest = manifest_path(&models, "long-path:latest");
        let blob = models.join("blobs").join(pin.replace(':', "-"));
        assert_eq!(units(&manifest), target);
        assert_eq!(units(&blob), target - 2);

        let probe = parent.join(format!("{}.json", "f".repeat(64)));
        let mut raw = tempfile::NamedTempFile::new_in(&parent)?;
        assert!(
            matches!(raw.path().components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_)))
        );
        if target == 360 {
            assert!(units(raw.path()) > 260);
        }
        std::io::Write::write_all(&mut raw, b"legacy-path-probe")?;
        match raw.persist(&probe) {
            Ok(file) => {
                drop(file);
                assert_eq!(std::fs::read(&probe)?, b"legacy-path-probe");
                std::fs::remove_file(&probe)?;
                eprintln!(
                    "legacy raw persist permitted at {target} UTF-16 path units on this Windows runner"
                );
            }
            Err(error) => {
                assert!(
                    matches!(error.error.raw_os_error(), Some(3 | 206)),
                    "{error}"
                );
                assert!(!probe.exists());
                eprintln!(
                    "legacy raw persist rejected at {target} UTF-16 path units: OS {:?}",
                    error.error.raw_os_error()
                );
            }
        }

        s.cli(&["create", "long-path", "-f", "Modelfile"]).await?;
        verify(&s, "long-path", &pin).await?;
        assert_eq!(std::fs::read(&blob)?, original);
        let prior = std::fs::read(&manifest)?;

        let reserved = s.client.post(format!("{}/api/create", s.url))
            .json(&json!({"model":"reserved","files":{"model.gguf":pin},"if_missing":true,"stream":false}))
            .send().await?.error_for_status()?;
        let completion: Value = reserved.json().await?;
        assert_eq!(completion["status"], "success");
        verify(&s, "reserved", &pin).await?;
        let reserved_path = manifest_path(&models, "reserved:latest");
        let reserved_before = std::fs::read(&reserved_path)?;

        let mut other = original.clone();
        *other.last_mut().context("synthetic GGUF empty")? = 1;
        let other_pin = storage_digest(&other);
        let receipt: Value = s
            .client
            .post(format!("{}/api/import", s.url))
            .query(&[("model", "long-import"), ("sha256", other_pin.as_str())])
            .body(other.clone())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(receipt["digest"], other_pin);
        assert_eq!(
            std::fs::read(models.join("blobs").join(other_pin.replace(':', "-")))?,
            other
        );
        verify(&s, "long-import", &other_pin).await?;

        let conflict = s.client.post(format!("{}/api/create", s.url))
            .json(&json!({"model":"reserved","files":{"model.gguf":other_pin},"if_missing":true,"stream":false}))
            .send().await?;
        assert_eq!(conflict.status(), 400);
        assert_eq!(std::fs::read(&reserved_path)?, reserved_before);
        verify(&s, "reserved", &pin).await?;

        let invalid = storage_digest(b"invalid GGUF");
        s.client
            .post(format!("{}/api/blobs/{invalid}", s.url))
            .body("invalid GGUF")
            .send()
            .await?
            .error_for_status()?;
        let failed = s
            .client
            .post(format!("{}/api/create", s.url))
            .json(&json!({"model":"long-path","files":{"model.gguf":invalid},"stream":false}))
            .send()
            .await?;
        assert_eq!(failed.status(), 400);
        assert_eq!(std::fs::read(&manifest)?, prior);
        assert_eq!(std::fs::read(&blob)?, original);
        verify(&s, "long-path", &pin).await?;
        let state: Value = s
            .client
            .get(format!("{}/api/p2p", s.url))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(state["enabled"], false);
        assert_eq!(state["uploaded"], 0);
        assert_eq!(state["downloaded"], 0);
    }
    Ok(())
}

// Native HTTP negative cases for the single-file D09 deployment boundary.
// All files here are synthetic, never an actual model or a public source.
#[tokio::test]
async fn single_gguf_boundary_refuses_shards_indexes_and_html_without_publication() -> Result<()> {
    use sha2::{Digest, Sha256};

    fn fixture(split: &[(&str, u32)]) -> Vec<u8> {
        fn text(out: &mut Vec<u8>, value: &str) {
            out.extend((value.len() as u64).to_le_bytes());
            out.extend(value.as_bytes());
        }
        let mut out = b"GGUF".to_vec();
        out.extend(3u32.to_le_bytes());
        out.extend(1u64.to_le_bytes());
        out.extend((1 + split.len() as u64).to_le_bytes());
        text(&mut out, "general.architecture");
        out.extend(8u32.to_le_bytes());
        text(&mut out, "llama");
        for &(key, value) in split {
            text(&mut out, key);
            out.extend(4u32.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        text(&mut out, "test.weight");
        out.extend(1u32.to_le_bytes());
        out.extend(8u64.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(0u64.to_le_bytes());
        out.resize(out.len().next_multiple_of(32) + 32, 0);
        out
    }

    fn digest(data: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(data))
    }

    let s = Server::start_configured(None, None).await?;
    let original = fixture(&[]);
    let original_digest = digest(&original);
    let import = |name: &str, pin: &str, data: Vec<u8>| {
        s.client
            .post(format!("{}/api/import", s.url))
            .query(&[("model", name), ("sha256", pin)])
            .body(data)
            .send()
    };
    let accepted: Value = import("original", &original_digest, original.clone())
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(accepted["digest"], original_digest);
    let first = fixture(&[("split.count", 2), ("split.no", 0)]);
    let second = fixture(&[("split.count", 2), ("split.no", 1)]);
    let index = serde_json::to_vec(&json!({
        "weight_map": {"test.weight": "model-00001-of-00002.gguf"},
        "files": [digest(&first), digest(&second)]
    }))?;
    let wrong_index = serde_json::to_vec(&json!({
        "weight_map": {"test.weight": "../model-00003-of-00002.gguf"},
        "files": [digest(&first), "sha256:wrong"]
    }))?;
    let inconsistent = fixture(&[
        ("split.count", 1),
        ("split.no", 0),
        ("split.tensors.count", 2),
    ]);
    let html = b"<!doctype html><title>download unavailable</title>".to_vec();
    for (name, data, pin) in [
        ("shard-first", first.clone(), digest(&first)),
        ("shard-second", second.clone(), digest(&second)),
        (
            "inconsistent-shard",
            inconsistent.clone(),
            digest(&inconsistent),
        ),
        ("index", index.clone(), digest(&index)),
        ("wrong-index", wrong_index.clone(), digest(&wrong_index)),
        ("html", html.clone(), digest(&html)),
        (
            "wrong-pin",
            original.clone(),
            format!("sha256:{}", "0".repeat(64)),
        ),
    ] {
        let response = import(name, &pin, data.clone()).await?;
        assert_eq!(response.status(), 400, "{name}");
        let bad = s
            .root
            .path()
            .join("models/blobs")
            .join(pin.replace(':', "-"));
        assert!(!bad.exists(), "{name} committed an invalid import");
        let share = s
            .client
            .post(format!("{}/api/p2p/share", s.url))
            .json(&json!({"model":name}))
            .send()
            .await?;
        assert!(share.status().is_client_error(), "{name} became a share");
    }
    // Low-level blob upload exists for compatibility and does not create a
    // model. Even correctly hashed shards/index/HTML cannot activate one.
    for bytes in [&first, &second, &index, &wrong_index, &html] {
        s.client
            .post(format!("{}/api/blobs/{}", s.url, digest(bytes)))
            .body(bytes.clone())
            .send()
            .await?
            .error_for_status()?;
    }
    for files in [
        json!({"model-00001-of-00002.gguf":digest(&first)}),
        json!({"model-00001-of-00002.gguf":digest(&first),"model-00002-of-00002.gguf":digest(&second)}),
        json!({"model-00001-of-00002.gguf":digest(&first),"model-00002-of-00002.gguf":format!("sha256:{}", "0".repeat(64))}),
        json!({"model.gguf.index.json":digest(&index)}),
        json!({"model.gguf.index.json":digest(&wrong_index)}),
        json!({"model.gguf.index.json":original_digest}), // even valid GGUF bytes cannot impersonate an index
        json!({"model.gguf":digest(&html)}),
    ] {
        // Failed replacement must also preserve the already checked model.
        let rejected = s
            .client
            .post(format!("{}/api/create", s.url))
            .json(&json!({"model":"original","files":files,"stream":false}))
            .send()
            .await?;
        assert_eq!(rejected.status(), 400);
    }
    let tags: Value = s
        .client
        .get(format!("{}/api/tags", s.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let models = tags["models"].as_array().context("models list")?;
    assert_eq!(models.len(), 1);
    assert_eq!(models[0]["digest"], &original_digest[7..]);
    let state: Value = s
        .client
        .get(format!("{}/api/p2p", s.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(state["shares"], json!([]));
    assert_eq!(state["uploaded"], 0);
    assert_eq!(state["downloaded"], 0);
    let original_path = s
        .root
        .path()
        .join("models/blobs")
        .join(original_digest.replace(':', "-"));
    assert_eq!(std::fs::read(original_path)?, original);
    Ok(())
}

#[tokio::test]
#[cfg(feature = "inference")]
#[ignore = "set BURNCLOUD_TEST_CHAT and BURNCLOUD_TEST_EMBED to SmolLM2 135M and all-minilm GGUF paths"]
async fn real_models() -> Result<()> {
    let s = Server::start().await?;
    for (key, name) in [
        ("BURNCLOUD_TEST_CHAT", "demo"),
        ("BURNCLOUD_TEST_EMBED", "vector"),
    ] {
        let path = PathBuf::from(std::env::var(key)?).canonicalize()?;
        let file = format!(
            "FROM {}\nPARAMETER num_thread 1\n",
            serde_json::to_string(&path)?
        );
        std::fs::write(s.root.path().join("Modelfile"), file)?;
        s.cli(&["create", name]).await?;
    }
    let runtime = s
        .client
        .get(format!("{}/api/runtime", s.url))
        .send()
        .await?
        .json::<Value>()
        .await?;
    if runtime["gpu_offload_supported"] == false {
        for (path, body) in [
            (
                "/api/generate",
                json!({"model":"demo","prompt":"Hello","stream":false,"options":{"num_gpu":1}}),
            ),
            (
                "/api/generate",
                json!({"model":"demo","prompt":"Hello","stream":true,"options":{"num_gpu":1}}),
            ),
            (
                "/api/generate",
                json!({"model":"demo","stream":false,"options":{"num_gpu":1}}),
            ),
            (
                "/api/embed",
                json!({"model":"vector","input":"hello","options":{"num_gpu":1}}),
            ),
        ] {
            let rejected = s
                .client
                .post(format!("{}{path}", s.url))
                .json(&body)
                .send()
                .await?;
            assert_eq!(rejected.status(), 400);
            assert!(
                rejected.json::<Value>().await?["error"]
                    .as_str()
                    .unwrap()
                    .contains("GPU offload is unavailable")
            );
        }
        assert_eq!(s.models().await?["models"], json!([]));
        let cpu = s.post("/api/generate",json!({"model":"demo","prompt":"Hello","stream":false,"options":{"num_gpu":0,"num_predict":4}})).await?;
        assert_eq!(cpu["done"], true);
        assert!(cpu["eval_count"].as_u64().unwrap() > 0);
        assert_eq!(s.models().await?["models"][0]["size_vram"], 0);
        let before_rejection = s.models().await?;
        let rejected = s
            .client
            .post(format!("{}/api/generate", s.url))
            .json(&json!({"model":"demo","prompt":"Hello","stream":false,"options":{"num_gpu":1}}))
            .send()
            .await?;
        assert_eq!(rejected.status(), 400);
        assert_eq!(s.models().await?, before_rejection);

        let unloaded = s
            .post(
                "/api/generate",
                json!({"model":"demo","keep_alive":0,"stream":false,"options":{"num_gpu":1}}),
            )
            .await?;
        assert_eq!(unloaded["done_reason"], "unload");
        assert_eq!(s.models().await?["models"], json!([]));
    }
    // The manifest must still identify the exact weight verified by deploy.
    let verified = s.post("/api/verify", json!({"model":"demo"})).await?;
    assert_eq!(verified["verified"], true);
    let bad = s.client.post(format!("{}/api/generate",s.url))
        .json(&json!({"model":"demo","stream":false,"expected_digest":format!("sha256:{}", "0".repeat(64))}))
        .send().await?;
    assert_eq!(bad.status(), 409);
    assert_eq!(bad.json::<Value>().await?["code"], "model_changed");
    assert_eq!(s.models().await?["models"], json!([]));
    s.cli(&["cp", "demo", "alias"]).await?;
    s.cli(&["rm", "demo"]).await?;
    let exported = s.cli(&["show", "alias", "--modelfile"]).await?;
    std::fs::write(s.root.path().join("copyfile"), exported)?;
    s.cli(&["create", "restored", "-f", "copyfile"]).await?;
    assert!(s.cli(&["show", "restored"]).await?.contains("completion"));
    let prompt = "What is the capital of France?";
    let result = s
        .cli(&["run", "restored", "--num-predict", "12", prompt])
        .await?;
    ensure!(!result.trim().is_empty(), "no CLI output");
    let messages = json!([{"role":"user","content":prompt}]);
    let opts = json!({"temperature":0,"num_predict":16});
    let b = json!({"model":"restored","messages":messages,"stream":false,"options":opts});
    let response = s.post("/api/chat", b.clone()).await?;
    assert_eq!(response["done"], true);
    assert!(response["eval_count"].as_u64().unwrap() > 0);
    let mut stream = b;
    stream["stream"] = json!(true);
    let resp = s
        .client
        .post(format!("{}/api/chat", s.url))
        .json(&stream)
        .send()
        .await?;
    assert_eq!(resp.headers()["content-type"], "application/x-ndjson");
    let records = resp
        .text()
        .await?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(records.last().unwrap()["done"], true);
    let output: String = records
        .iter()
        .map(|v| v["message"]["content"].as_str().unwrap())
        .collect();
    assert_eq!(response["message"]["content"], output);
    let schema = json!({"type":"object","properties":{"answer":{"enum":["Paris","Tokyo"]}},"required":["answer"],"additionalProperties":false});
    let result=s.post("/api/generate",json!({"model":"alias","prompt":prompt,"format":schema,"stream":false,"options":{"temperature":0,"num_predict":32}})).await?;
    let obj: Value = serde_json::from_str(result["response"].as_str().context("response")?)?;
    assert!(matches!(obj["answer"].as_str(), Some("Paris" | "Tokyo")));
    let stop_request = json!({"model":"alias","messages":messages,"stream":false,
        "options":{"temperature":0,"num_predict":16,"stop":[output.chars().take(3).collect::<String>()]}});
    let early = s.post("/api/chat", stop_request).await?;
    assert_eq!(early["message"]["content"], "");
    assert_eq!(early["done_reason"], "stop");
    let f = json!({"type":"function","function":{"name":"ping","parameters":{"type":"object","properties":{},"additionalProperties":false}}});
    let call=s.post("/v1/chat/completions",json!({"model":"alias","messages":[{"role":"user","content":"call ping"}],"temperature":0,"max_tokens":50,"tools":[f],"tool_choice":"required"})).await?;
    assert_eq!(
        call["choices"][0]["message"]["tool_calls"][0]["function"]["name"],
        "ping"
    );
    s.post(
        "/api/generate",
        json!({"model":"vector","keep_alive":-1,"stream":false}),
    )
    .await?;
    let status = s.models().await?;
    assert_eq!(status["models"].as_array().unwrap().len(), 2);
    assert!(status.to_string().contains("vector:latest"));
    assert!(status.to_string().contains("alias:latest"));
    s.cli(&["stop", "alias"]).await?;
    assert!(!s.models().await?.to_string().contains("alias:latest"));
    assert!(s.models().await?.to_string().contains("vector:latest"));
    let vectors = s
        .post(
            "/api/embed",
            json!({"model":"vector","input":["cat","dog"],"keep_alive":"100ms"}),
        )
        .await?;
    let emb = vectors["embeddings"].as_array().context("embeddings")?;
    assert_eq!(emb.len(), 2);
    assert_ne!(emb[0], emb[1]);
    for v in emb {
        let numbers = v.as_array().unwrap();
        assert_eq!(numbers.len(), 384);
        let norm: f64 = numbers.iter().map(|n| n.as_f64().unwrap().powi(2)).sum();
        assert!((norm - 1.).abs() < 1e-4);
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!s.models().await?.to_string().contains("vector:latest"));
    let invalid = s
        .client
        .post(format!("{}/api/embed", s.url))
        .json(&json!({"model":"vector","input":"hello ".repeat(600),"truncate":false}))
        .send()
        .await?;
    assert_eq!(invalid.status(), 400);
    // OpenAI-compatible embeddings reject overlong input by default, and the
    // explicit weight pin must be enforced before scheduling any work.
    let verified = s.post("/api/verify", json!({"model":"vector"})).await?;
    let vector_digest = verified["digest"].as_str().context("verified digest")?;
    let model_list_before = s.models().await?;
    let wrong = s
        .client
        .post(format!("{}/v1/embeddings", s.url))
        .json(&json!({"model":"vector","input":"hello","expected_digest":format!("sha256:{}", "0".repeat(64))}))
        .send().await?;
    assert_eq!(wrong.status(), 409);
    assert_eq!(wrong.json::<Value>().await?["code"], "model_changed");
    assert_eq!(s.models().await?, model_list_before);
    let long = "world ".repeat(520);
    for truncate in [Value::Null, json!(false), json!("true")] {
        let mut body = json!({"model":"vector","input":["world",long],"expected_digest":vector_digest,"options":{"num_ctx":512}});
        if !truncate.is_null() {
            body["truncate"] = truncate;
        }
        let rejected = s
            .client
            .post(format!("{}/v1/embeddings", s.url))
            .json(&body)
            .send()
            .await?;
        assert_eq!(rejected.status(), 400);
        let error = rejected.json::<Value>().await?;
        assert!(error.get("data").is_none() && error.get("usage").is_none());
    }
    let accepted = s.post("/v1/embeddings",json!({"model":"vector","input":"world world","expected_digest":vector_digest,"options":{"num_ctx":512}})).await?;
    assert_eq!(accepted["usage"]["total_tokens"], 4);
    assert_eq!(accepted["data"][0]["index"], 0);
    assert_eq!(
        accepted["data"][0]["embedding"].as_array().unwrap().len(),
        384
    );
    let explicit = s
        .post(
            "/v1/embeddings",
            json!({"model":"vector","input":long,"truncate":true,"options":{"num_ctx":512}}),
        )
        .await?;
    assert_eq!(explicit["usage"]["total_tokens"], 512);
    let native = s
        .post(
            "/api/embed",
            json!({"model":"vector","input":long,"options":{"num_ctx":512}}),
        )
        .await?;
    assert_eq!(native["prompt_eval_count"], 512);
    for (verb, opt_in) in [("embed", "--truncate"), ("run", "--truncate-embedding")] {
        let rejected = Command::new(EXE)
            .env("BURNCLOUD_HOST", &s.url)
            .args([verb, "vector", &long])
            .stdin(Stdio::null())
            .current_dir(s.root.path())
            .kill_on_drop(true)
            .output()
            .await?;
        assert!(!rejected.status.success() && rejected.stdout.is_empty());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("input exceeds context length"));
        let short: Value = serde_json::from_str(&s.cli(&[verb, "vector", "world world"]).await?)?;
        assert_eq!(short.as_array().unwrap().len(), 384);
        let truncated: Value =
            serde_json::from_str(&s.cli(&[verb, "vector", opt_in, &long]).await?)?;
        assert_eq!(truncated.as_array().unwrap().len(), 384);
    }
    // Windows is a local-only pilot until owner-only ACLs are verified.
    // It must refuse sharing real weights and retain the verified local models.
    if cfg!(windows) {
        for model in ["vector", "restored"] {
            let before = s.post("/api/verify", json!({"model":model})).await?;
            let rejected = s
                .client
                .post(format!("{}/api/p2p/share", s.url))
                .json(&json!({"model":model}))
                .send()
                .await?;
            assert_eq!(rejected.status(), 400);
            assert_eq!(
                rejected.json::<Value>().await?["error"],
                "P2P is disabled by BURNCLOUD_P2P"
            );
            assert_eq!(s.post("/api/verify", json!({"model":model})).await?, before);
        }
        let state: Value = serde_json::from_str(&s.cli(&["p2p", "status", "--json"]).await?)?;
        assert_eq!(state["enabled"], false);
        assert_eq!(state["shares"], json!([]));
    } else {
        // First acquire each real weight on a second node. Then fetch from both
        // nodes without the registry, and actually load the result.
        let second = Server::start().await?;
        let receiver = Server::start().await?;
        for model in ["vector", "restored"] {
            let sharing = json!({"model":model});
            let a = s.post("/api/p2p/share", sharing.clone()).await?;
            let mut fetch = json!({"model":model,"tickets":[a["ticket"]],"stream":false});
            second.post("/api/p2p/fetch", fetch.clone()).await?;
            let b = second.post("/api/p2p/share", sharing).await?;
            fetch["tickets"] = json!([a["ticket"], b["ticket"]]);
            receiver.post("/api/p2p/fetch", fetch).await?;
            let state: Value =
                serde_json::from_str(&receiver.cli(&["p2p", "status", "--json"]).await?)?;
            assert_eq!(state["last"]["origin_bytes"], 0);
            assert_eq!(state["last"]["peers"], 2);
            assert_eq!(state["last"]["peer_bytes"], a["size"]);
            assert_eq!(state["last"]["digest"], a["digest"]);
            if model == "vector" {
                let result = receiver
                    .post("/api/embed", json!({"model":model,"input":"hello"}))
                    .await?;
                assert_eq!(result["embeddings"][0].as_array().unwrap().len(), 384);
            } else {
                let result = receiver
                    .post(
                        "/api/chat",
                        json!({"model":model,"messages":messages,"stream":false,"options":opts}),
                    )
                    .await?;
                assert!(
                    !result["message"]["content"]
                        .as_str()
                        .unwrap_or_default()
                        .is_empty()
                );
            }
            receiver.cli(&["rm", model]).await?;
            second.cli(&["rm", model]).await?;
            let state: Value =
                serde_json::from_str(&second.cli(&["p2p", "status", "--json"]).await?)?;
            assert_eq!(state["shares"], json!([]));
        }
    }
    s.cli(&["rm", "restored", "vector", "alias"]).await?;
    let left = s
        .client
        .get(format!("{}/api/tags", s.url))
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(left["models"], json!([]));
    Ok(())
}

#[tokio::test]
async fn diagnostic_report_reads_only_safe_local_service_status() -> Result<()> {
    let server = Server::start().await?;
    let result = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(EXE)
            .env("BURNCLOUD_HOST", &server.url)
            .env(
                "BURNCLOUD_MODELS",
                server.root.path().join("diagnostic-must-not-create"),
            )
            .args(["diagnose", "--local-service"])
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    ensure!(result.status.success() && result.stderr.is_empty());
    let report: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(report["schema"], 4);
    assert_eq!(report.get("engine_install_failure"), Some(&Value::Null));
    assert_eq!(report.get("model_transfer_failure"), Some(&Value::Null));
    assert_eq!(report.get("engine_start_failure"), Some(&Value::Null));
    let service = &report["local_service"];
    assert_eq!(service["status"], "connected");
    assert_eq!(service["same_client_version"], true);
    assert_eq!(
        service["inference"],
        cfg!(feature = "inference") && std::env::var_os("BURNCLOUD_TEST_OFFICIAL_BUNDLE").is_some()
    );
    if service["inference"] == true {
        assert_eq!(service["admission"]["accepting_new_work"], true);
        assert_eq!(service["admission"]["active"], 0);
        assert_eq!(service["admission"]["queued"], 0);
    } else {
        assert!(service["admission"].is_null());
    }
    assert!(
        !server
            .root
            .path()
            .join("diagnostic-must-not-create")
            .exists()
    );
    assert!(!String::from_utf8_lossy(&result.stdout).contains(&server.url));

    // The browser endpoint returns the same limited schema, and permits
    // only a read-only same-origin loopback request.
    let response = server
        .client
        .get(format!("{}/api/diagnostics", server.url))
        .send()
        .await?
        .error_for_status()?;
    let browser: Value = response.json().await?;
    assert_eq!(browser["schema"], 4);
    assert_eq!(browser.get("engine_install_failure"), Some(&Value::Null));
    assert_eq!(browser.get("model_transfer_failure"), Some(&Value::Null));
    assert_eq!(browser.get("engine_start_failure"), Some(&Value::Null));
    assert_eq!(browser["local_service"], *service);
    assert!(browser["hardware"].get("gpus").is_some());
    assert!(!browser.to_string().contains(&server.url));
    let refused = server
        .client
        .get(format!("{}/api/diagnostics", server.url))
        .header("Origin", "https://invalid.example")
        .send()
        .await?;
    assert_eq!(refused.status(), reqwest::StatusCode::FORBIDDEN);
    let unsupported = server
        .client
        .post(format!("{}/api/diagnostics", server.url))
        .json(&json!({"collect":"private"}))
        .send()
        .await?;
    assert!(!unsupported.status().is_success());
    Ok(())
}

#[tokio::test]
async fn starter_preview_distinguishes_public_relay_refusal_without_dial() -> Result<()> {
    let server = Server::start_with_command_mode(None, None, false, Some("receive-relay")).await?;
    let report: Value = server
        .client
        .get(format!("{}/api/recommendations", server.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let profiles = report["profiles"].as_array().context("catalog profiles")?;
    for row in profiles {
        assert_eq!(
            row["local_deployment_preview"]["receive_only_allowed"],
            false
        );
        assert_eq!(
            row["local_deployment_preview"]["receive_policy_reason"],
            "public-relay-forbidden"
        );
    }
    let p2p: Value = server
        .client
        .get(format!("{}/api/p2p", server.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(p2p["relay_policy"], "public");
    assert_eq!(p2p["receive_only"], true);
    let response=server.client.post(format!("{}/api/p2p/fetch",server.url))
        .json(&json!({"starter_profile":"embedding-small","model":"burncloud-minilm:latest",
            "expected_digest":"sha256:797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662",
            "expected_bytes":45949216,"tickets":["synthetic-not-a-real-ticket"],"replace":false,"stream":false})).send().await?;
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let now: Value = server
        .client
        .get(format!("{}/api/p2p", server.url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(now["node_id"], "");
    assert_eq!(now["active"], json!([]));
    assert_eq!(now["uploaded"], 0);
    assert_eq!(now["downloaded"], 0);
    assert_eq!(now["shares"], json!([]));
    assert_eq!(
        std::fs::read_dir(server.root.path().join("models/blobs"))?.count(),
        0
    );
    Ok(())
}

#[tokio::test]
async fn explicit_desktop_open_never_runs_for_invalid_or_occupied_listener() -> Result<()> {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
    let occupied_url = format!("http://{}", occupied.local_addr()?);
    let root = tempfile::tempdir()?;
    for host in [
        "http://192.0.2.1:11434",
        "http://127.0.0.1:11434/?x=1",
        "http://127.0.0.1:11434/#other",
        occupied_url.as_str(),
    ] {
        let models = root.path().join("uncreated-models");
        let mut cmd = Command::new(EXE);
        for key in std::env::vars_os().map(|(name, _)| name) {
            let var = key.to_string_lossy().to_ascii_lowercase();
            if var.starts_with("burncloud_") || var.starts_with("olama_") {
                cmd.env_remove(key);
            }
        }
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            cmd.args(["serve", "--open-ui"])
                .env("BURNCLOUD_HOST", host)
                .env("BURNCLOUD_MODELS", &models)
                .env("BURNCLOUD_P2P", "off")
                .env("BURNCLOUD_REGISTRY", "off")
                .env("BURNCLOUD_LLAMA_ENGINE_DIR", "off")
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        ensure!(
            !output.status.success(),
            "invalid or occupied listener accepted"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        ensure!(
            !stderr.contains("Keep this Node window open")
                && !stderr.contains("Browser not opened")
                && !models.exists(),
            "desktop launch progressed before successful local startup"
        );
    }
    let output = Command::new(EXE)
        .args(["serve", "--help"])
        .stdin(Stdio::null())
        .output()
        .await?;
    ensure!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("--open-ui"),
        "explicit desktop flag unavailable"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn explicit_desktop_invokes_only_bound_ui_or_keeps_service_on_missing_helper() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir()?;
    let marker = root.path().join("opened-url");
    let browser = root.path().join("synthetic-browser");
    // This is the user's selected browser fixture for the actual OS helper.
    // It does not open a real desktop application, visit a remote URL or
    // accept more than a single argument.
    std::fs::write(
        &browser,
        "#!/bin/sh\n[ \"$#\" -eq 1 ] || exit 2\nprintf '%s\\n' \"$1\" > \"$BC_TEST_BROWSER_MARKER\"\n",
    )?;
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700))?;
    let mut cmd = Command::new(EXE);
    for key in std::env::vars_os().map(|(name, _)| name) {
        let var = key.to_string_lossy().to_ascii_lowercase();
        if var.starts_with("burncloud_") || var.starts_with("olama_") {
            cmd.env_remove(key);
        }
    }
    for variable in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_CURRENT_DESKTOP",
        "DESKTOP_SESSION",
        "KDE_FULL_SESSION",
        "GNOME_DESKTOP_SESSION_ID",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
    ] {
        cmd.env_remove(variable);
    }
    let mut child = cmd
        .args(["serve", "--open-ui"])
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .env("XDG_DATA_HOME", root.path().join("data"))
        .env("BROWSER", &browser)
        .env("BC_TEST_BROWSER_MARKER", &marker)
        .env("BURNCLOUD_HOST", "127.0.0.1:0")
        .env("BURNCLOUD_MODELS", root.path().join("models"))
        .env("BURNCLOUD_REGISTRY", "off")
        .env("BURNCLOUD_P2P", "off")
        .env("BURNCLOUD_LLAMA_ENGINE_DIR", "off")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("desktop stderr")?).lines();
    let url = tokio::time::timeout(Duration::from_secs(12), async {
        while let Some(line) = lines.next_line().await? {
            if let Some((_, url)) = line.split_once(" · ") {
                return Ok::<String, anyhow::Error>(url.to_owned());
            }
        }
        anyhow::bail!("desktop server exited before listening")
    })
    .await??;
    ensure!(
        url.starts_with("http://127.0.0.1:") && url.ends_with("/ui"),
        "non-loopback or unexpected desktop URL"
    );
    if std::path::Path::new("/usr/bin/xdg-open").is_file() {
        let opened = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(value) = tokio::fs::read_to_string(&marker).await
                    && !value.is_empty()
                {
                    return value;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await?;
        ensure!(
            opened.trim_end() == url,
            "OS browser helper received a different URL"
        );
    } else {
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(line) = lines.next_line().await? {
                if line.contains("Browser not opened.") {
                    return Ok::<(), anyhow::Error>(());
                }
            }
            anyhow::bail!("missing browser helper did not report manual fallback")
        })
        .await??;
    }
    let response = Client::builder()
        .no_proxy()
        .build()?
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "desktop service stopped before local UI loaded"
    );
    ensure!(
        response.text().await?.contains("BurnCloud Node"),
        "unexpected UI response"
    );
    child.kill().await?;
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn native_windows_plain_serve_keeps_unicode_spaced_local_ui_alive() -> Result<()> {
    // Preserve the runner's real SystemRoot/WINDIR: those are required by
    // Windows itself, not just our desktop helper. The actual resolver
    // failure/launch failure are exercised independently in desktop::tests.
    // This is a real native CLI process, not a browser or signed Setup test.
    let root = tempfile::Builder::new().prefix("奔云 Desktop ").tempdir()?;
    let mut cmd = Command::new(EXE);
    for key in std::env::vars_os().map(|(name, _)| name) {
        let var = key.to_string_lossy().to_ascii_lowercase();
        if var.starts_with("burncloud_") || var.starts_with("olama_") {
            cmd.env_remove(key);
        }
    }
    let local = root.path().join("local");
    let roaming = root.path().join("roaming");
    std::fs::create_dir_all(&local)?;
    std::fs::create_dir_all(&roaming)?;
    let mut child = cmd
        .arg("serve")
        .env("HOME", root.path())
        .env("USERPROFILE", root.path())
        .env("LOCALAPPDATA", local)
        .env("APPDATA", roaming)
        .env("BURNCLOUD_HOST", "127.0.0.1:0")
        .env("BURNCLOUD_MODELS", root.path().join("models"))
        .env("BURNCLOUD_REGISTRY", "off")
        .env("BURNCLOUD_P2P", "off")
        .env("BURNCLOUD_LLAMA_ENGINE_DIR", "off")
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("desktop stderr")?).lines();
    let url = tokio::time::timeout(Duration::from_secs(15), async {
        let mut stderr_lines = 0;
        let mut kind = "other";
        while let Some(line) = lines.next_line().await? {
            stderr_lines += 1;
            if line.contains("cannot bind") {
                kind = "bind";
            } else if line.contains("Access is denied") || line.contains("os error 5") {
                kind = "access";
            } else if line.contains("cannot find the path") || line.contains("os error 3") {
                kind = "path";
            } else if line.contains("already in use by another daemon") {
                kind = "store-lock";
            }
            if let Some((_, url)) = line.split_once(" · ") {
                return Ok::<String, anyhow::Error>(url.to_owned());
            }
            ensure!(!line.contains("Browser not opened."), "fallback before bound UI");
        }
        // Do not emit stderr content or real local paths into a CI log.
        anyhow::bail!("native desktop server exited before listening; {stderr_lines} diagnostic lines, class {kind}")
    })
    .await??;
    ensure!(
        url.starts_with("http://127.0.0.1:") && url.ends_with("/ui"),
        "native desktop reported an unexpected URL"
    );
    let unexpected = tokio::time::timeout(Duration::from_millis(500), async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("Browser not opened.") || line.contains("Keep this Node window open") {
                return Ok::<bool, anyhow::Error>(true);
            }
        }
        anyhow::bail!("native desktop service unexpectedly exited")
    })
    .await;
    ensure!(
        unexpected.is_err(),
        "plain serve must not invoke the helper"
    );
    let response = Client::builder()
        .no_proxy()
        .build()?
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await?;
    ensure!(
        response.status().is_success() && response.text().await?.contains("BurnCloud Node"),
        "native plain serve did not keep the local UI alive"
    );
    child.kill().await?;
    Ok(())
}
