//! A different service may already own 11434. Never forward work to it.
use anyhow::{Result, ensure};
use axum::{Json, Router, extract::Request};
use serde_json::json;
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{process::Command, time::timeout};

fn isolated(root: &Path, addr: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_burncloud"));
    cmd.current_dir(root)
        .env_clear()
        .env("PATH", root)
        .env("HOME", root)
        .env("BURNCLOUD_MODELS", root.join("unused"))
        .env("BURNCLOUD_REGISTRY", "off")
        .env("BURNCLOUD_HOST", addr)
        .env("OLLAMA_HOST", addr)
        .env("BURNCLOUD_NUM_THREAD", "1")
        .env("TOKIO_WORKER_THREADS", "2")
        .kill_on_drop(true);
    // Windows Winsock providers use the OS directory to load their DLLs.
    // The isolated child still must not inherit credentials, proxy settings
    // or the user's PATH. Retain only the essential system root and set the
    // profile to the same fresh directory as HOME.
    #[cfg(windows)]
    {
        let system_root = std::env::var_os("SystemRoot").expect("Windows requires SystemRoot");
        cmd.env("SystemRoot", &system_root)
            .env("WINDIR", &system_root)
            .env("USERPROFILE", root);
    }
    #[cfg(feature = "inference")]
    if let Some(bundle) = std::env::var_os("BURNCLOUD_TEST_OFFICIAL_BUNDLE") {
        cmd.env("BURNCLOUD_LLAMA_ENGINE_DIR", bundle)
            .env("BURNCLOUD_LLAMA_BACKEND", "cpu");
    } else {
        cmd.env("BURNCLOUD_LLAMA_ENGINE_DIR", "off");
    }
    cmd
}

type Requests = Arc<Mutex<Vec<String>>>;
async fn decoy() -> Result<(String, Requests)> {
    let log = Requests::default();
    let hits = log.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = format!("http://{}", listener.local_addr()?);
    let router = Router::new().fallback(move |req: Request| async move {
        hits.lock()
            .unwrap()
            .push(format!("{} {}", req.method(), req.uri()));
        Json(json!({"version":env!("CARGO_PKG_VERSION"),"runtime":"another-product"}))
    });
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Ok((address, log))
}

#[tokio::test]
async fn wrong_runtime_receives_only_identity_probes() -> Result<()> {
    let (addr, log) = decoy().await?;
    let home = tempfile::tempdir()?;
    for args in [
        &["run", "demo", "sensitive prompt"][..],
        &["deploy", "demo", "--file", "private.gguf"],
        &["rm", "demo"],
    ] {
        let result = timeout(
            Duration::from_secs(15),
            isolated(home.path(), &addr).args(args).output(),
        )
        .await??;
        ensure!(
            !result.status.success()
                && String::from_utf8_lossy(&result.stderr).contains("BurnCloud Node"),
            "wrong failure: {:?}",
            result
        );
    }
    assert_eq!(*log.lock().unwrap(), ["GET /api/runtime"; 3]);
    Ok(())
}

#[cfg(feature = "inference")]
#[tokio::test]
#[ignore = "set BURNCLOUD_TEST_CHAT and BURNCLOUD_TEST_EMBED to trusted GGUF paths"]
async fn real_inference_needs_no_service_path_or_model_store() -> Result<()> {
    let (addr, log) = decoy().await?;
    let home = tempfile::tempdir()?;
    for (variable, extra) in [
        ("BURNCLOUD_TEST_CHAT", &["--num-predict", "12"][..]),
        ("BURNCLOUD_TEST_EMBED", &["--embed"][..]),
    ] {
        let file = std::fs::canonicalize(std::env::var(variable)?)?;
        let mut cmd = isolated(home.path(), &addr);
        let result = timeout(
            Duration::from_secs(90),
            cmd.arg("infer")
                .arg(file)
                .args(["What is the capital of France?", "--json"])
                .args(extra)
                .output(),
        )
        .await??;
        ensure!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let metrics: serde_json::Value = serde_json::from_slice(&result.stdout)?;
        if variable == "BURNCLOUD_TEST_CHAT" {
            ensure!(
                metrics["response"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()),
                "empty output: {metrics}"
            );
            eprintln!("direct generation: {metrics}");
        } else {
            let values = metrics["embeddings"][0].as_array().unwrap();
            assert_eq!(values.len(), 384);
            let norm: f64 = values.iter().map(|v| v.as_f64().unwrap().powi(2)).sum();
            ensure!((norm - 1.).abs() < 0.001);
            eprintln!("direct embedding: {} dimensions", values.len());
        }
    }
    let result = isolated(home.path(), &addr)
        .arg("infer")
        .arg(std::env::var("BURNCLOUD_TEST_CHAT")?)
        .args(["hello", "--sha256", &"0".repeat(64)])
        .output()
        .await?;
    ensure!(
        !result.status.success()
            && String::from_utf8_lossy(&result.stderr).contains("SHA-256 mismatch")
    );
    assert!(log.lock().unwrap().is_empty());
    assert!(!home.path().join("unused").exists());
    Ok(())
}

#[cfg(feature = "inference")]
#[tokio::test]
#[ignore = "set BURNCLOUD_TEST_EMBED to the trusted MiniLM GGUF"]
async fn real_embedding_rejects_unrequested_truncation() -> Result<()> {
    let (addr, log) = decoy().await?;
    let home = tempfile::tempdir()?;
    let file = std::fs::canonicalize(std::env::var("BURNCLOUD_TEST_EMBED")?)?;
    let long = "world ".repeat(520);
    let rejected = isolated(home.path(), &addr)
        .arg("infer")
        .arg(&file)
        .args([&long, "--embed", "--json"])
        .output()
        .await?;
    assert!(!rejected.status.success() && rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("input exceeds context length"));
    for (input, extra, expected) in [
        ("world world", None, 4),
        (long.as_str(), Some("--truncate"), 512),
    ] {
        let result = isolated(home.path(), &addr)
            .arg("infer")
            .arg(&file)
            .args([input, "--embed", "--json"])
            .args(extra)
            .output()
            .await?;
        ensure!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let metrics: serde_json::Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(metrics["prompt_eval_count"], expected);
        assert_eq!(metrics["embeddings"][0].as_array().unwrap().len(), 384);
    }
    assert!(log.lock().unwrap().is_empty());
    assert!(!home.path().join("unused").exists());
    Ok(())
}

#[tokio::test]
async fn diagnostic_report_is_offline_by_default_and_never_exports_config() -> Result<()> {
    let (addr, log) = decoy().await?;
    let home = tempfile::tempdir()?;
    let result = timeout(
        Duration::from_secs(15),
        isolated(home.path(), &addr)
            .env("BURNCLOUD_REGISTRY_TOKEN", "synthetic-secret-never-print")
            .arg("diagnose")
            .output(),
    )
    .await??;
    ensure!(result.status.success() && result.stderr.is_empty());
    let body: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(body["schema"], 4);
    assert_eq!(
        body.get("engine_install_failure"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(body["model_transfer_failure"], serde_json::Value::Null);
    assert_eq!(body["engine_start_failure"], serde_json::Value::Null);
    assert_eq!(body["local_service"]["status"], "not-requested");
    assert_eq!(
        body["hardware"]["inference_build"],
        cfg!(feature = "inference")
    );
    assert!(log.lock().unwrap().is_empty());
    assert!(!String::from_utf8_lossy(&result.stdout).contains("synthetic-secret-never-print"));
    assert!(!String::from_utf8_lossy(&result.stdout).contains(&addr));

    let result = timeout(
        Duration::from_secs(15),
        isolated(home.path(), &addr)
            .args(["diagnose", "--local-service"])
            .output(),
    )
    .await??;
    ensure!(result.status.success() && result.stderr.is_empty());
    let body: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(
        body["local_service"],
        json!({"status":"unexpected-service"})
    );
    assert_eq!(*log.lock().unwrap(), ["GET /api/runtime"]);

    let result = isolated(home.path(), "http://example.invalid/?secret=private")
        .args(["diagnose", "--local-service"])
        .output()
        .await?;
    ensure!(result.status.success() && result.stderr.is_empty());
    let body: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(
        body["local_service"],
        json!({"status":"invalid-loopback-config"})
    );
    assert!(!String::from_utf8_lossy(&result.stdout).contains("private"));
    assert!(!home.path().join("unused").exists());
    Ok(())
}

#[cfg(feature = "inference")]
#[tokio::test]
async fn fresh_cuda_serve_checks_device_before_source_or_storage_mutation() -> Result<()> {
    let (addr, log) = decoy().await?;
    let home = tempfile::tempdir()?;
    let root = home.path();
    let destination = root.join("fresh-cuda-engine");
    let plan = timeout(
        Duration::from_secs(15),
        isolated(root, &addr)
            .env_remove("BURNCLOUD_LLAMA_ENGINE_DIR")
            .env_remove("BURNCLOUD_LLAMA_BACKEND")
            .args(["engine", "plan"])
            .output(),
    )
    .await??;
    ensure!(plan.status.success());
    let observation: serde_json::Value = serde_json::from_slice(&plan.stdout)?;
    // This real refusal is applicable on CPU runners, not hosts with an
    // observed supported CUDA candidate. Never start a network acquisition in
    // the latter case; synthetic unit controls cover both observations.
    if observation["single_cuda_candidate_observed"] == false {
        let result = timeout(
            Duration::from_secs(15),
            isolated(root, &addr)
                .env_remove("BURNCLOUD_LLAMA_ENGINE_DIR")
                .env_remove("BURNCLOUD_LLAMA_BACKEND")
                .args(["engine", "serve", "--backend", "cuda13", "--directory"])
                .arg(&destination)
                .output(),
        )
        .await??;
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains("compatible CUDA device and conservative driver branch not observed")
        );
        assert!(!destination.exists());
        assert!(!root.join(".burncloud").join("engine-p2p").exists());
        assert!(log.lock().unwrap().is_empty());
        eprintln!("actual no-CUDA fresh serve blocked before payload or directory");
    }
    Ok(())
}

#[cfg(feature = "inference")]
#[tokio::test]
async fn independently_pinned_gguf_shard_index_verifies_only_and_refuses_bad_members() -> Result<()>
{
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    fn text(out: &mut Vec<u8>, value: &str) {
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    fn shard(ordinal: u16, count: u16, tensor_name: &str) -> Vec<u8> {
        let mut b = b"GGUF".to_vec();
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&(if ordinal == 0 { 4u64 } else { 3u64 }).to_le_bytes());
        if ordinal == 0 {
            text(&mut b, "general.architecture");
            b.extend_from_slice(&8u32.to_le_bytes());
            text(&mut b, "llama");
        }
        for (name, value) in [("split.no", ordinal), ("split.count", count)] {
            text(&mut b, name);
            b.extend_from_slice(&2u32.to_le_bytes());
            b.extend_from_slice(&value.to_le_bytes());
        }
        text(&mut b, "split.tensors.count");
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&2i32.to_le_bytes());
        text(&mut b, tensor_name);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&8u64.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.resize(b.len().next_multiple_of(32), 0);
        b.extend_from_slice(&[ordinal as u8 + 3; 32]);
        b
    }
    fn sha(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }
    fn entry(name: &str, bytes: &[u8]) -> Value {
        json!({"filename":name,"bytes":bytes.len(),"sha256":sha(bytes),"tensors":1})
    }
    let (addr, log) = decoy().await?;
    let home = tempfile::tempdir()?;
    let dir = std::fs::canonicalize(home.path())?.join("bundle");
    std::fs::create_dir(&dir)?;
    let first = "fixture-00001-of-00002.gguf";
    let second = "fixture-00002-of-00002.gguf";
    let a = shard(0, 2, "layer.0");
    let b = shard(1, 2, "layer.1");
    std::fs::write(dir.join(first), &a)?;
    std::fs::write(dir.join(second), &b)?;
    let good = json!({"schema":1,"format":"gguf-split","total_tensors":2,
        "shards":[entry(first,&a),entry(second,&b)]});
    let raw = serde_json::to_vec(&good)?;
    let index = dir.join("index.json");
    std::fs::write(&index, &raw)?;
    let invoke = |pin: String, n: usize| {
        let mut cmd = isolated(home.path(), &addr);
        cmd.arg("model-bundle-verify")
            .arg("--directory")
            .arg(&dir)
            .arg("--index-sha256")
            .arg(pin)
            .arg("--index-bytes")
            .arg(n.to_string());
        async move { timeout(Duration::from_secs(20), cmd.output()).await? }
    };
    let positive = invoke(sha(&raw), raw.len()).await?;
    ensure!(
        positive.status.success(),
        "valid bundle verification failed: {}",
        String::from_utf8_lossy(&positive.stderr)
    );
    let report: Value = serde_json::from_slice(&positive.stdout)?;
    assert_eq!(report["verified"], true);
    assert_eq!(report["index_sha256"], sha(&raw));
    assert_eq!(report["total_bytes"], a.len() + b.len());
    assert_eq!(report["total_tensors"], 2);
    assert_eq!(report["shards"][0]["sha256"], sha(&a));
    assert_eq!(report["shards"][1]["sha256"], sha(&b));
    assert_eq!(report["installed"], false);
    assert_eq!(report["activation_supported"], false);
    assert_eq!(report["shared"], false);

    // Changed index and size fail before interpretation.
    for (pin, n) in [("0".repeat(64), raw.len()), (sha(&raw), raw.len() + 1)] {
        let r = invoke(pin, n).await?;
        assert!(!r.status.success() && r.stdout.is_empty());
    }
    // A missing or wrong member fails even with the untouched approved index.
    std::fs::remove_file(dir.join(second))?;
    let r = invoke(sha(&raw), raw.len()).await?;
    assert!(!r.status.success() && r.stdout.is_empty());
    let mut wrong = b.clone();
    *wrong.last_mut().unwrap() ^= 1;
    std::fs::write(dir.join(second), &wrong)?;
    let r = invoke(sha(&raw), raw.len()).await?;
    assert!(!r.status.success() && r.stdout.is_empty());

    // A correctly hashed but inconsistent index or split header is not a
    // valid model. Recompute each test fixture pin independently to isolate
    // structural validation from the earlier checksum failure.
    let cases = [
        (shard(0, 2, "layer.1"), "wrong ordinal"),
        (shard(1, 3, "layer.1"), "wrong split count"),
        (shard(1, 2, "layer.0"), "duplicated tensor name"),
        (b"<html>not a model</html>       ".to_vec(), "HTML member"),
    ];
    for (bytes, reason) in cases {
        std::fs::write(dir.join(second), &bytes)?;
        let mut manifest = good.clone();
        manifest["shards"][1] = entry(second, &bytes);
        let data = serde_json::to_vec(&manifest)?;
        std::fs::write(&index, &data)?;
        let r = invoke(sha(&data), data.len()).await?;
        assert!(
            !r.status.success() && r.stdout.is_empty(),
            "accepted {reason}"
        );
    }
    std::fs::write(dir.join(second), &b)?;
    for reason in [
        "path escape",
        "wrong order",
        "wrong total",
        "unexpected field",
    ] {
        let mut manifest = good.clone();
        match reason {
            "path escape" => manifest["shards"][1]["filename"] = json!("../secret.gguf"),
            "wrong order" => manifest["shards"].as_array_mut().unwrap().swap(0, 1),
            "wrong total" => manifest["total_tensors"] = json!(3),
            _ => manifest["arbitrary_url"] = json!("https://invalid.example"),
        }
        let data = serde_json::to_vec(&manifest)?;
        std::fs::write(&index, &data)?;
        let r = invoke(sha(&data), data.len()).await?;
        assert!(
            !r.status.success() && r.stdout.is_empty(),
            "accepted {reason}"
        );
    }
    // Strict struct JSON also rejects duplicate members before any file
    // lookup, not merely a wrong independently checked digest.
    let duplicate = format!(
        "{{\"schema\":1,{}",
        std::str::from_utf8(&raw)?.trim_start_matches('{')
    )
    .into_bytes();
    std::fs::write(&index, &duplicate)?;
    let r = invoke(sha(&duplicate), duplicate.len()).await?;
    assert!(!r.status.success() && r.stdout.is_empty());
    // Even a correct index cannot approve an unlisted adjacent file.
    std::fs::write(dir.join("unlisted.gguf"), &b)?;
    std::fs::write(&index, &raw)?;
    let r = invoke(sha(&raw), raw.len()).await?;
    assert!(!r.status.success() && r.stdout.is_empty());
    std::fs::remove_file(dir.join("unlisted.gguf"))?;
    #[cfg(unix)]
    {
        // Symlink only an isolated fixture; never let the verifier follow
        // the named member to a different file even if its bytes match.
        let alternate = home.path().join("ordinary-extra.gguf");
        std::fs::write(&alternate, &b)?;
        std::fs::remove_file(dir.join(second))?;
        std::os::unix::fs::symlink(&alternate, dir.join(second))?;
        std::fs::write(&index, &raw)?;
        let r = invoke(sha(&raw), raw.len()).await?;
        assert!(!r.status.success() && r.stdout.is_empty());
        std::fs::remove_file(dir.join(second))?;
        std::fs::write(dir.join(second), &b)?;
    }
    std::fs::write(&index, &raw)?;
    let r = invoke(sha(&raw), raw.len()).await?;
    assert!(r.status.success());
    assert_eq!(std::fs::read(dir.join(first))?, a);
    assert_eq!(std::fs::read(dir.join(second))?, b);
    assert_eq!(std::fs::read(&index)?, raw);
    assert!(!home.path().join("unused").exists());
    assert!(log.lock().unwrap().is_empty());
    eprintln!(
        "D09 local CLI: positive two-shard exact verification, fourteen negative index/member/header cases plus Unix symlink refusal, no server, no model store or activation"
    );
    Ok(())
}
