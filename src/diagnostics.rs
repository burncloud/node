//! Opt-in, read-only support report. No automatic upload, account, model store,
//! prompt, path, address, credential, peer identity, or raw error collection.
use reqwest::{Client, StatusCode, Url};
use serde_json::{Value, json};
use std::{net::IpAddr, time::Duration};

const BODY_LIMIT: usize = 64 * 1024;

/// Typed, locally observed failure categories. A source refusal is NOT proof
/// of expiry or revocation; no response is NOT proof that a grant is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeploymentCode {
    NoSource,
    SourcesExhausted,
    SourceRefused,
    Integrity,
    Storage,
    CacheUnsafe,
    #[cfg(feature = "inference")]
    SourceChanged,
    #[cfg(feature = "inference")]
    LocalSetup,
    #[cfg(feature = "inference")]
    SharedActive,
    #[cfg(feature = "inference")]
    DriverUnverified,
    #[cfg(feature = "inference")]
    AcquireFailed,
    #[cfg(feature = "inference")]
    InstallFailed,
    #[cfg(feature = "inference")]
    Deadline,
    #[cfg(feature = "inference")]
    Cancelled,
    #[cfg(feature = "inference")]
    Interrupted,
}
impl DeploymentCode {
    #[cfg(feature = "inference")]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::NoSource => "source-unreachable",
            Self::SourcesExhausted => "source-exhausted",
            Self::SourceRefused => "source-refused",
            Self::Integrity => "integrity-rejected",
            Self::Storage => "insufficient-storage",
            Self::CacheUnsafe => "cache-entry-refused",
            Self::SourceChanged => "source-changed",
            Self::LocalSetup => "local-setup-refused",
            Self::SharedActive => "shared-intake-active",
            Self::DriverUnverified => "cuda-device-unverified",
            Self::AcquireFailed => "acquisition-failed",
            Self::InstallFailed => "installation-failed",
            Self::Deadline => "deadline-reached",
            Self::Cancelled => "owner-cancelled",
            Self::Interrupted => "request-interrupted",
        }
    }
    #[cfg(feature = "inference")]
    pub(crate) fn next(self) -> &'static str {
        match self {
            Self::NoSource => "check-approved-source-online",
            Self::SourcesExhausted => "check-approved-source-and-retain-cache",
            Self::SourceRefused | Self::SourceChanged => "check-current-owner-authorization",
            Self::Integrity => "verify-pinned-resource-and-retain-cache",
            Self::Storage => "check-caller-storage-and-retain-cache",
            Self::CacheUnsafe => "check-local-cache-path-and-retain-files",
            Self::LocalSetup | Self::InstallFailed => "check-local-engine-setup",
            Self::SharedActive => "pause-shared-intake-before-deployment",
            Self::DriverUnverified => "check-compatible-cuda-driver-and-device",
            Self::AcquireFailed | Self::Deadline => "check-approved-source-and-retain-cache",
            Self::Cancelled | Self::Interrupted => "refresh-status-before-resuming",
        }
    }
    pub(crate) fn error(self, detail: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(DeploymentProblem {
            code: self,
            detail: detail.into(),
        })
    }
    pub(crate) fn typed(error: &anyhow::Error) -> Option<Self> {
        if let Some(problem) = error.downcast_ref::<DeploymentProblem>() {
            return Some(problem.code);
        }
        if storage_exhausted(error) {
            return Some(Self::Storage);
        }
        None
    }
    pub(crate) fn observed(error: &anyhow::Error, fallback: Self) -> Self {
        Self::typed(error).unwrap_or(fallback)
    }
}

// Caller quotas can be exhausted after a successful free-space snapshot.
// Keep the typed OS error, never classify storage from a raw error string or
// mislabel an unrelated permission denial as a capacity problem.
fn storage_exhausted(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
            )
        })
    })
}

#[derive(Debug)]
struct DeploymentProblem {
    code: DeploymentCode,
    detail: String,
}
impl std::fmt::Display for DeploymentProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}
impl std::error::Error for DeploymentProblem {}

/// Local model-resource attempt phases. These describe the observed
/// operation, not a remote grant or a production deployment state.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ModelReceiveStage {
    Preflight,
    Discovery,
    Cache,
    Transfer,
    Verification,
    Registration,
    Receipt,
}
impl ModelReceiveStage {
    fn label(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Discovery => "discovery",
            Self::Cache => "cache",
            Self::Transfer => "acquisition",
            Self::Verification => "verification",
            Self::Registration => "registration",
            Self::Receipt => "receipt",
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct ModelTransferFailure {
    local_resource_task_id: String,
    stage: &'static str,
    code: &'static str,
    next_step: &'static str,
}
impl ModelTransferFailure {
    pub(crate) fn observed(
        task_id: &str,
        stage: ModelReceiveStage,
        error: &anyhow::Error,
        interrupted: bool,
    ) -> Option<Self> {
        if task_id.len() != 64
            || !task_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        // Classify only typed observed causes. A declined request could be
        // expired, revoked or otherwise refused; do not invent a reason.
        let code = error.downcast_ref::<DeploymentProblem>().map(|p| p.code);
        let (code, next_step) = if storage_exhausted(error) || code == Some(DeploymentCode::Storage)
        {
            (
                "insufficient-storage",
                "check-caller-storage-and-retain-cache",
            )
        } else {
            match code {
                Some(DeploymentCode::NoSource) => {
                    ("source-unreachable", "check-approved-source-online")
                }
                Some(DeploymentCode::SourcesExhausted) => {
                    ("source-exhausted", "check-approved-source-and-retain-cache")
                }
                Some(DeploymentCode::SourceRefused) => {
                    ("source-refused", "check-current-owner-authorization")
                }
                Some(DeploymentCode::Integrity) => (
                    "integrity-rejected",
                    "verify-pinned-resource-and-retain-cache",
                ),
                Some(DeploymentCode::CacheUnsafe) => (
                    "cache-entry-refused",
                    "check-local-cache-path-and-retain-files",
                ),
                _ if interrupted => ("request-interrupted", "refresh-status-before-resuming"),
                _ if matches!(
                    stage,
                    ModelReceiveStage::Registration | ModelReceiveStage::Receipt
                ) =>
                {
                    (
                        "publication-failed",
                        "check-local-model-state-and-retain-cache",
                    )
                }
                _ => (
                    "acquisition-failed",
                    "check-approved-source-and-retain-cache",
                ),
            }
        };
        Some(Self {
            local_resource_task_id: task_id.to_owned(),
            stage: stage.label(),
            code,
            next_step,
        })
    }
    pub(crate) fn same_task(&self, task: &str) -> bool {
        self.local_resource_task_id == task
    }
}

/// Local actual engine-start attempt only. No model name, path, process
/// identifier, endpoint, client input or raw loader output is exported.
#[cfg(feature = "inference")]
#[derive(Clone, Copy, Debug)]
pub(crate) enum EngineStartStage {
    Spawn,
    Readiness,
    Offload,
    Verification,
}
#[cfg(feature = "inference")]
impl std::fmt::Display for EngineStartStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Spawn => "official engine process start",
            Self::Readiness => "official engine readiness",
            Self::Offload => "official engine offload verification",
            Self::Verification => "official engine startup verification",
        })
    }
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub(crate) struct EngineStartFailure {
    local_attempt: u32,
    stage: &'static str,
    code: &'static str,
    next_step: &'static str,
}
#[cfg(feature = "inference")]
impl EngineStartFailure {
    pub(crate) fn observed(attempt: u32, error: &anyhow::Error) -> Self {
        let stage = error
            .downcast_ref::<EngineStartStage>()
            .copied()
            .unwrap_or(EngineStartStage::Verification);
        let (stage, code, next_step) = match stage {
            EngineStartStage::Spawn => (
                "process-start",
                "engine-process-start-failed",
                "check-verified-engine-and-local-execution-permission",
            ),
            EngineStartStage::Readiness => (
                "readiness",
                "engine-readiness-failed",
                "check-verified-engine-model-and-local-resources",
            ),
            EngineStartStage::Offload => (
                "gpu-offload",
                "engine-offload-unverified",
                "check-compatible-device-driver-and-gpu-memory",
            ),
            EngineStartStage::Verification => (
                "verification",
                "engine-startup-unverified",
                "check-verified-engine-model-and-local-configuration",
            ),
        };
        Self {
            local_attempt: attempt,
            stage,
            code,
            next_step,
        }
    }
}

fn loopback_url(raw: &str) -> Option<Url> {
    let mut url = Url::parse(raw).ok()?;
    if url.scheme() != "http"
        || url.path() != "/"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default() == Some(0)
    {
        return None;
    }
    match url.host_str()? {
        "localhost" => url.set_host(Some("127.0.0.1")).ok()?,
        host => {
            let address: IpAddr = host.trim_matches(['[', ']']).parse().ok()?;
            if !address.is_loopback() {
                return None;
            }
        }
    }
    Some(url)
}

fn capability(value: &str) -> Option<[u8; 2]> {
    let (major, minor) = value.split_once('.')?;
    if !(1..=2).contains(&major.len())
        || minor.len() != 1
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let major: u8 = major.parse().ok()?;
    let minor: u8 = minor.parse().ok()?;
    (major > 0).then_some([major, minor])
}

fn hardware_summary(h: &crate::hardware::Hardware) -> Value {
    // Do not serialize Hardware wholesale: model names/driver strings are
    // external observations. Export only fixed labels and numeric measurements.
    let gpus: Vec<_> = h
        .gpus
        .iter()
        .map(|gpu| {
            json!({
                "total_memory_bytes":gpu.total_bytes,
                "free_memory_bytes":gpu.free_bytes,
                "compute_capability":capability(&gpu.compute_capability)
            })
        })
        .collect();
    json!({
        "os":h.os,
        "architecture":h.architecture,
        "logical_cpus":h.logical_cpus,
        "inference_build":h.inference_build,
        "cpu_preflight":h.cpu_preflight,
        "declared_cuda_targets":h.cuda_build_targets,
        "memory_total_bytes":h.memory_total_bytes,
        "memory_available_bytes":h.memory_available_bytes,
        "cgroup_headroom_bytes":h.cgroup_headroom_bytes,
        "gpu_observation":h.gpu_observation,
        "gpu_visibility_filtered":h.gpu_visibility_filtered,
        "gpus":gpus
    })
}

async fn bounded_json(client: &Client, base: &Url, endpoint: &str) -> Option<Value> {
    let mut url = base.clone();
    // The only callers use fixed, hard-coded paths.
    url.set_path(endpoint);
    let mut resp = client.get(url).send().await.ok()?;
    if resp.status() != StatusCode::OK
        || resp
            .content_length()
            .is_some_and(|size| size > BODY_LIMIT as u64)
    {
        return None;
    }
    let mut raw = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if raw.len().checked_add(chunk.len())? > BODY_LIMIT {
            return None;
        }
        raw.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<Value>(&raw)
        .ok()
        .filter(Value::is_object)
}

fn admission_summary(body: &Value) -> Option<Value> {
    // The actual local API wraps counters in its state object.
    let body = body.get("state")?.as_object()?;
    Some(json!({
        "accepting_new_work":body.get("accepting_new_work")?.as_bool()?,
        "active":body.get("active")?.as_u64()?,
        "queued":body.get("queued")?.as_u64()?,
        "queue_capacity":body.get("queue_capacity")?.as_u64()?,
        "completed":body.get("completed")?.as_u64()?,
        "failed":body.get("failed")?.as_u64()?
    }))
}

async fn local_service(raw: &str) -> Value {
    let Some(base) = loopback_url(raw) else {
        return json!({"status":"invalid-loopback-config"});
    };
    let Ok(client) = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return json!({"status":"probe-unavailable"});
    };
    let Some(runtime) = bounded_json(&client, &base, "/api/runtime").await else {
        return json!({"status":"probe-unavailable"});
    };
    // Do not request any other route on an unidentified local service.
    if runtime.get("runtime").and_then(Value::as_str) != Some("burncloud-node") {
        return json!({"status":"unexpected-service"});
    }
    let (Some(inference), Some(gpu)) = (
        runtime.get("inference").and_then(Value::as_bool),
        runtime
            .get("gpu_offload_supported")
            .and_then(Value::as_bool),
    ) else {
        return json!({"status":"invalid-runtime-status"});
    };
    let admission = if inference {
        bounded_json(&client, &base, "/api/admission")
            .await
            .and_then(|value| admission_summary(&value))
    } else {
        None
    };
    json!({
        "status":"connected",
        "same_client_version":runtime.get("version").and_then(Value::as_str)==Some(env!("CARGO_PKG_VERSION")),
        "inference":inference,
        "gpu_offload_supported":gpu,
        "admission":admission
    })
}

fn report_value(
    hardware: &crate::hardware::Hardware,
    service: Value,
    engine_install: Option<Value>,
    model_transfer: Option<ModelTransferFailure>,
    engine_start: Option<EngineStartFailure>,
) -> Value {
    json!({
        "schema":4,
        "product":"BurnCloud Node",
        "client_version":env!("CARGO_PKG_VERSION"),
        "scope":"read-only local support data; no upload; observed hardware is not proof of GPU inference",
        "hardware":hardware_summary(hardware),
        "local_service":service,
        "engine_install_failure":engine_install,
        "model_transfer_failure":model_transfer,
        "engine_start_failure":engine_start
    })
}

pub async fn report(include_service: bool) -> Value {
    let hardware = crate::hardware::snapshot(None).await.hardware;
    let service = if include_service {
        local_service(&crate::base_url()).await
    } else {
        json!({"status":"not-requested"})
    };
    // CLI probe does not copy server-owned job JSON from a local HTTP body.
    report_value(&hardware, service, None, None, None)
}

/// Explicit local UI request: use the server's own typed status without
/// making a second HTTP request or exposing additional store information.
pub async fn server_report(
    gpu_offload_supported: bool,
    inference: bool,
    admission: Option<Value>,
    engine_install: Option<Value>,
    model_transfer: Option<ModelTransferFailure>,
    engine_start: Option<EngineStartFailure>,
) -> Value {
    let hardware =
        crate::hardware::snapshot_for_engine(Some(gpu_offload_supported), Some(inference))
            .await
            .hardware;
    let service = json!({
        "status":"connected",
        "same_client_version":true,
        "inference":inference,
        "gpu_offload_supported":gpu_offload_supported,
        "admission":admission.as_ref().and_then(admission_summary)
    });
    report_value(
        &hardware,
        service,
        engine_install,
        model_transfer,
        engine_start,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::get};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[cfg(feature = "inference")]
    #[test]
    fn engine_start_diagnostic_only_exports_observed_fixed_categories() {
        for (stage, stage_label, code) in [
            (
                EngineStartStage::Spawn,
                "process-start",
                "engine-process-start-failed",
            ),
            (
                EngineStartStage::Readiness,
                "readiness",
                "engine-readiness-failed",
            ),
            (
                EngineStartStage::Offload,
                "gpu-offload",
                "engine-offload-unverified",
            ),
            (
                EngineStartStage::Verification,
                "verification",
                "engine-startup-unverified",
            ),
        ] {
            let e = anyhow::anyhow!("private model path and raw loader token").context(stage);
            let value = serde_json::to_value(EngineStartFailure::observed(7, &e)).unwrap();
            assert_eq!(value["local_attempt"], 7);
            assert_eq!(value["stage"], stage_label);
            assert_eq!(value["code"], code);
            assert_eq!(value.as_object().unwrap().len(), 4);
            assert!(!value.to_string().contains("private"));
        }
        let raw = anyhow::anyhow!("private alleged GPU offload failed");
        let report = EngineStartFailure::observed(8, &raw);
        assert_eq!(report.code, "engine-startup-unverified");
    }

    #[test]
    fn model_failure_is_typed_and_never_serializes_raw_error() {
        let id = "a".repeat(64);
        let errors = [
            (
                DeploymentCode::NoSource.error("fixture-private-address"),
                "source-unreachable",
                "check-approved-source-online",
            ),
            (
                DeploymentCode::SourcesExhausted.error("fixture-private-stream"),
                "source-exhausted",
                "check-approved-source-and-retain-cache",
            ),
            (
                DeploymentCode::SourceRefused.error("fixture-secret-ticket"),
                "source-refused",
                "check-current-owner-authorization",
            ),
            (
                DeploymentCode::Integrity.error("fixture-private-path"),
                "integrity-rejected",
                "verify-pinned-resource-and-retain-cache",
            ),
            (
                std::io::Error::new(std::io::ErrorKind::StorageFull, "fixture-private-volume")
                    .into(),
                "insufficient-storage",
                "check-caller-storage-and-retain-cache",
            ),
        ];
        for (error, code, next) in errors {
            let v = serde_json::to_value(
                ModelTransferFailure::observed(&id, ModelReceiveStage::Transfer, &error, false)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(v["code"], code);
            assert_eq!(v["next_step"], next);
            assert_eq!(v["local_resource_task_id"], id);
            assert!(!v.to_string().contains("fixture"));
            assert_eq!(v.as_object().unwrap().len(), 4);
        }
        assert!(
            ModelTransferFailure::observed(
                "not-a-task",
                ModelReceiveStage::Discovery,
                &anyhow::anyhow!("private"),
                false
            )
            .is_none()
        );
    }

    #[test]
    fn storage_quota_failure_is_typed_not_guessed_from_text() {
        let id = "f".repeat(64);
        let error = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::QuotaExceeded,
            "private-volume-name",
        ))
        .context("private path");
        assert_eq!(
            DeploymentCode::observed(&error, DeploymentCode::NoSource),
            DeploymentCode::Storage
        );
        let value = serde_json::to_value(
            ModelTransferFailure::observed(&id, ModelReceiveStage::Transfer, &error, false)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(value["code"], "insufficient-storage");
        assert_eq!(value["next_step"], "check-caller-storage-and-retain-cache");
        assert!(!value.to_string().contains("private"));
        let unrelated = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "quota exceeded",
        ));
        assert_eq!(
            DeploymentCode::observed(&unrelated, DeploymentCode::NoSource),
            DeploymentCode::NoSource
        );
        let value = serde_json::to_value(
            ModelTransferFailure::observed(&id, ModelReceiveStage::Transfer, &unrelated, false)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(value["code"], "acquisition-failed");
    }

    #[test]
    fn loopback_only_and_no_credentials_or_raw_addresses() {
        assert_eq!(
            loopback_url("http://localhost:11434/").unwrap().host_str(),
            Some("127.0.0.1")
        );
        assert!(loopback_url("http://[::1]:1234/").is_some());
        for raw in [
            "https://127.0.0.1:11434/",
            "http://example.com:11434/",
            "http://192.168.0.1:11434/",
            "http://user:secret@127.0.0.1:11434/",
            "http://127.0.0.1:11434/?api_key=secret",
            "http://127.0.0.1:11434/#secret",
            "http://127.0.0.1:11434/private",
            "http://127.0.0.1:0/",
        ] {
            assert!(loopback_url(raw).is_none(), "{raw}");
        }
        assert_eq!(capability("8.6"), Some([8, 6]));
        assert_eq!(capability("12.0"), Some([12, 0]));
        for raw in ["secret", "8.6-secret", "8.06", "0.0", "100.0"] {
            assert!(capability(raw).is_none());
        }
    }

    #[test]
    fn hardware_summary_never_serializes_raw_device_strings() {
        let h = crate::hardware::Hardware {
            os: "linux",
            architecture: "x86_64",
            logical_cpus: Some(4),
            inference_build: true,
            cpu_preflight: Some(true),
            gpu_offload_supported: None,
            cuda_build_targets: Some(vec!["8.6"]),
            memory_total_bytes: Some(1024),
            memory_available_bytes: Some(512),
            cgroup_headroom_bytes: None,
            cgroup_memory_observation: "private-cgroup-label",
            gpu_observation: "observed",
            gpu_visibility_filtered: false,
            gpus: vec![crate::hardware::Gpu {
                index: 900,
                name: "private-device-name".into(),
                total_bytes: 4096,
                free_bytes: 2048,
                compute_capability: "8.6-private".into(),
                driver: "private-driver".into(),
                mig_mode: "private-mode".into(),
            }],
        };
        let v = hardware_summary(&h);
        assert_eq!(
            v["gpus"],
            json!([{
                "total_memory_bytes":4096,
                "free_memory_bytes":2048,
                "compute_capability":null
            }])
        );
        assert!(!v.to_string().contains("private"));
        assert!(v["gpus"][0].get("index").is_none());
    }

    #[tokio::test]
    async fn default_no_service_probe_and_invalid_config_does_not_leak() {
        assert_eq!(
            report(false).await["local_service"],
            json!({"status":"not-requested"})
        );
        let v = local_service("http://example.com/?secret=private").await;
        assert_eq!(v, json!({"status":"invalid-loopback-config"}));
        assert!(!v.to_string().contains("secret"));
    }

    async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
        (format!("http://{addr}/"), task)
    }

    #[tokio::test]
    async fn unexpected_service_never_gets_admission_request() {
        let calls = Arc::new(AtomicUsize::new(0));
        let copy = calls.clone();
        let (url, task) = serve(
            Router::new()
                .route(
                    "/api/runtime",
                    get(|| async { Json(json!({"runtime":"other","secret":"private"})) }),
                )
                .route(
                    "/api/admission",
                    get(move || async move {
                        copy.fetch_add(1, Ordering::SeqCst);
                        Json(json!({}))
                    }),
                ),
        )
        .await;
        let report = local_service(&url).await;
        assert_eq!(report, json!({"status":"unexpected-service"}));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        task.abort();
    }

    #[tokio::test]
    async fn bounded_body_no_raw_fields_and_no_redirect_follow() {
        let (url,task)=serve(Router::new()
            .route("/api/runtime",get(||async {Json(json!({"runtime":"burncloud-node","version":"private-version","inference":true,"gpu_offload_supported":false,"credential":"private"}))}))
            .route("/api/admission",get(||async {Json(json!({"state":{"accepting_new_work":true,"active":1,"queued":2,"queue_capacity":3,"completed":4,"failed":0,"model":"private-model","key":"private-key"},"scope":"private"}))}))
        ).await;
        let report = local_service(&url).await;
        assert_eq!(
            report,
            json!({"status":"connected","same_client_version":false,"inference":true,"gpu_offload_supported":false,"admission":{"accepting_new_work":true,"active":1,"queued":2,"queue_capacity":3,"completed":4,"failed":0}})
        );
        assert!(!report.to_string().contains("private"));
        task.abort();
        let (url, task) = serve(
            Router::new().route("/api/runtime", get(|| async { "X".repeat(BODY_LIMIT + 1) })),
        )
        .await;
        assert_eq!(
            local_service(&url).await,
            json!({"status":"probe-unavailable"})
        );
        task.abort();
        let calls = Arc::new(AtomicUsize::new(0));
        let copy = calls.clone();
        let (url, task) = serve(
            Router::new()
                .route(
                    "/api/runtime",
                    get(|| async { axum::response::Redirect::temporary("/secret") }),
                )
                .route(
                    "/secret",
                    get(move || async move {
                        copy.fetch_add(1, Ordering::SeqCst);
                        "private"
                    }),
                ),
        )
        .await;
        assert_eq!(
            local_service(&url).await,
            json!({"status":"probe-unavailable"})
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        task.abort();
    }
}
