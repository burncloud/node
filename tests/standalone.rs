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
    assert_eq!(body["schema"], 2);
    assert_eq!(
        body.get("engine_install_failure"),
        Some(&serde_json::Value::Null)
    );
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
