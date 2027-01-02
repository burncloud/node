//! Management endpoints and local HTTP boundary.
mod deployment_preview;
#[cfg(feature = "inference")]
mod engine_install;
#[cfg(feature = "inference")]
use crate::{engine::Engine, prompt, protocol};
use crate::{
    modelfile, options,
    store::{Model, Store, normalize},
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, head, post},
};
use serde_json::{Value, json};
use tokio::sync::mpsc;

#[derive(Clone)]
pub struct App {
    pub store: Store,
    #[cfg(feature = "inference")]
    pub engine: Engine,
    #[cfg(feature = "inference")]
    pub worker: Option<crate::worker::Worker>,
}

// Windows ordinary model P2P defaults to off: no persistent model
// identity or sharing. A separately confirmed official engine source uses
// the already ACL-protected engine registry, not model P2P state. Respect
// explicit off/receive-only/invalid settings on every platform.
#[cfg(feature = "inference")]
fn engine_source_mode_allows_registration(
    windows: bool,
    enabled: bool,
    receive_only: bool,
    configured: Option<&str>,
) -> bool {
    if receive_only {
        return false;
    }
    match configured {
        None => {
            if windows {
                !enabled
            } else {
                enabled
            }
        }
        Some("direct" | "relay") => !windows && enabled,
        Some(_) => false,
    }
}

#[cfg(feature = "inference")]
fn allow_engine_source_registration(store: &Store) -> bool {
    let state = store.network.status();
    let (Some(enabled), Some(receive_only)) =
        (state["enabled"].as_bool(), state["receive_only"].as_bool())
    else {
        return false;
    };
    let configured = crate::config::var_os("BURNCLOUD_P2P");
    // A non-Unicode explicit setting is not the absent default.
    engine_source_mode_allows_registration(
        cfg!(windows),
        enabled,
        receive_only,
        configured
            .as_deref()
            .map(|value| value.to_str().unwrap_or("")),
    )
}

#[cfg(all(test, feature = "inference"))]
#[test]
fn engine_source_registration_distinguishes_windows_default_from_explicit_off() {
    assert!(engine_source_mode_allows_registration(
        true, false, false, None
    ));
    assert!(engine_source_mode_allows_registration(
        false, true, false, None
    ));
    assert!(engine_source_mode_allows_registration(
        false,
        true,
        false,
        Some("direct")
    ));
    assert!(engine_source_mode_allows_registration(
        false,
        true,
        false,
        Some("relay")
    ));
    for windows in [true, false] {
        for mode in [
            Some("off"),
            Some("receive-direct"),
            Some("receive-relay"),
            Some(""),
        ] {
            assert!(!engine_source_mode_allows_registration(
                windows, false, false, mode
            ));
            assert!(!engine_source_mode_allows_registration(
                windows, true, true, mode
            ));
        }
    }
    assert!(!engine_source_mode_allows_registration(
        true,
        true,
        false,
        Some("direct")
    ));
    assert!(!engine_source_mode_allows_registration(
        false, false, false, None
    ));
}

#[cfg(feature = "inference")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EngineSourceRegistration {
    backend: String,
    tickets: String,
    owner_confirmed: bool,
}

#[cfg(all(test, feature = "inference"))]
#[test]
fn engine_source_registration_requires_unambiguous_consent_json() {
    let valid = r#"{"backend":"cpu","tickets":"synthetic","owner_confirmed":true}"#;
    let request: EngineSourceRegistration = serde_json::from_str(valid).unwrap();
    assert!(request.owner_confirmed);
    for invalid in [
        r#"{"backend":"cpu","tickets":"synthetic"}"#,
        r#"{"backend":"cpu","tickets":"synthetic","owner_confirmed":"true"}"#,
        r#"{"backend":"cpu","tickets":"synthetic","owner_confirmed":true,"owner_confirmed":false}"#,
        r#"{"backend":"cpu","tickets":"synthetic","owner_confirmed":true,"path":"unknown"}"#,
    ] {
        assert!(serde_json::from_str::<EngineSourceRegistration>(invalid).is_err());
    }
}

#[cfg(feature = "inference")]
async fn engine_source_register(
    State(app): State<App>,
    axum::Extension(jobs): axum::Extension<engine_install::Jobs>,
    headers: axum::http::HeaderMap,
    raw: Bytes,
) -> Response {
    // The existing local_only middleware checks Host, same-origin and
    // cross-site headers; this private persistence endpoint additionally
    // requires an explicit single Origin and JSON content type.
    let refused = || {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"official engine source registration refused"})),
        )
            .into_response()
    };
    if headers.get_all(header::ORIGIN).iter().count() != 1
        || headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
        || raw.len() > 1024 * 1024 + 8192
        || !allow_engine_source_registration(&app.store)
    {
        return refused();
    }
    let Ok(request) = serde_json::from_slice::<EngineSourceRegistration>(&raw) else {
        return refused();
    };
    if !request.owner_confirmed || request.tickets.len() > 1024 * 1024 {
        return refused();
    }
    // Never expose parser errors, home paths, capability strings, or
    // raw request bodies. Registering source metadata opens no connection.
    match tokio::task::spawn_blocking(move || {
        jobs.register_when_idle(|| {
            crate::external_engine::install::register_browser_source(
                &request.backend,
                &request.tickets,
            )
        })
    })
    .await
    {
        Ok(Ok(receipt)) => json(receipt),
        _ => refused(),
    }
}

#[cfg(feature = "inference")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EngineStartupSelection {
    backend: String,
    owner_confirmed: bool,
}

#[cfg(feature = "inference")]
async fn engine_startup_select(State(app): State<App>, headers: HeaderMap, raw: Bytes) -> Response {
    let refused = || {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"official engine startup selection refused"})),
        )
            .into_response()
    };
    if app.worker.is_some()
        || headers.get_all(header::ORIGIN).iter().count() != 1
        || headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
        || raw.len() > 1024
    {
        return refused();
    }
    let Ok(request) = serde_json::from_slice::<EngineStartupSelection>(&raw) else {
        return refused();
    };
    if !request.owner_confirmed {
        return refused();
    }
    match tokio::task::spawn_blocking(move || {
        crate::external_engine::install::save_preferred_backend(&request.backend)
    })
    .await
    {
        Ok(Ok(receipt)) => Json(receipt).into_response(),
        _ => refused(),
    }
}

#[cfg(feature = "inference")]
fn receive_startup_engine_ready(app: &App) -> bool {
    app.engine.available() && app.engine.descriptor()["bundle_verified"] == true
}

#[cfg(feature = "inference")]
async fn model_receive_startup_status(State(app): State<App>) -> Response {
    let root = app.store.model_store_root().to_path_buf();
    let ready = receive_startup_engine_ready(&app);
    let worker = app.worker.is_some();
    match tokio::task::spawn_blocking(move || {
        crate::external_engine::install::model_receive_startup_status(&root, ready, worker)
    })
    .await
    {
        Ok(receipt) => json(receipt),
        Err(_) => json(json!({"supported":false,"allowed":false,"can_enable":false,
            "invalid":true,"selection":"default","generation":null})),
    }
}

#[cfg(feature = "inference")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelReceiveStartupRequest {
    selection: String,
    owner_confirmed: bool,
}

#[cfg(feature = "inference")]
async fn model_receive_startup_set(
    State(app): State<App>,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    let refused = || {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"model receive startup selection refused"})),
        )
            .into_response()
    };
    if app.worker.is_some()
        || headers.get_all(header::ORIGIN).iter().count() != 1
        || headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
        || raw.len() > 1024
    {
        return refused();
    }
    let Ok(request) = serde_json::from_slice::<ModelReceiveStartupRequest>(&raw) else {
        return refused();
    };
    if !request.owner_confirmed {
        return refused();
    }
    let root = app.store.model_store_root().to_path_buf();
    let ready = receive_startup_engine_ready(&app);
    match tokio::task::spawn_blocking(move || {
        crate::external_engine::install::save_model_receive_startup(
            &root,
            &request.selection,
            ready,
            false,
        )
    })
    .await
    {
        Ok(Ok(receipt)) => json(receipt),
        _ => refused(),
    }
}

pub fn router(
    store: Store,
    #[cfg(feature = "inference")] engine: Engine,
    #[cfg(feature = "inference")] worker: Option<crate::worker::Worker>,
) -> Router {
    #[cfg(feature = "inference")]
    let gpu_offload_supported = engine.supports_gpu_offload();
    #[cfg(not(feature = "inference"))]
    let gpu_offload_supported = false;
    #[cfg(feature = "inference")]
    let inference_available = engine.available();
    #[cfg(not(feature = "inference"))]
    let inference_available = false;
    #[cfg(feature = "inference")]
    let engine_descriptor = engine.descriptor();
    #[cfg(not(feature = "inference"))]
    let engine_descriptor = Value::Null;
    #[cfg(feature = "inference")]
    let running_backend = engine_descriptor["backend"].as_str().map(str::to_owned);
    #[cfg(feature = "inference")]
    let allow_persistent_sources = allow_engine_source_registration(&store);
    let mut app = Router::new()
        .route("/", get(|| async { "BurnCloud Node is running" }))
        .route("/ui", get(ui))
        .route("/ui/", get(ui))
        .route(
            "/api/version",
            get(|| async { Json(json!({"version":env!("CARGO_PKG_VERSION")})) }),
        )
        .route(
            "/api/runtime",
            get(move || {
                let engine = engine_descriptor.clone();
                async move { Json(json!({"runtime":"burncloud-node","product":"BurnCloud Node","version":env!("CARGO_PKG_VERSION"),
                "inference":inference_available,"gpu_offload_supported":gpu_offload_supported,"engine":engine})) }
            }),
        )
        .route(
            "/api/recommendations",
            get(move |State(app): State<App>| {
                #[cfg(feature = "inference")]
                let running_backend = running_backend.clone();
                async move {
                    let mut report = crate::hardware::snapshot_for_engine(
                        Some(gpu_offload_supported), Some(inference_available)
                    ).await;
                    #[cfg(feature = "inference")]
                    let mut plan = crate::external_engine::install::ui_plan(
                        &report.hardware, running_backend.as_deref(), allow_persistent_sources
                    ).unwrap_or_else(|_| json!({"schema":1,"status":"unavailable"}));
                    #[cfg(feature = "inference")]
                    if plan["choices"].as_array().is_some_and(|choices|
                        choices.iter().any(|choice| choice["backend"] == "cuda13"))
                    {
                        plan["fixed_cuda_cold_hardware"] = crate::hardware::fixed_cuda_cold_hardware(&report.hardware);
                        plan["fixed_cuda_cold_space"] = crate::hardware::profile("qwen3-4b")
                            .and_then(|p| app.store.path(&p.digest()).ok())
                            .and_then(|path| crate::external_engine::install::fixed_cuda_cold_space(path.parent()?).ok())
                            .unwrap_or_else(|| json!({"schema":1,"status":"unavailable"}));
                    }
                    #[cfg(not(feature = "inference"))]
                    let plan = json!({"schema":1,"status":"peer_only"});
                    report.official_engine_plan = Some(plan);
                    for item in &mut report.profiles {
                        item.local_deployment_preview =
                            Some(deployment_preview::preview(&app, item.profile).await);
                    }
                    Json(report)
                }
            }),
        )
        .route(
            "/api/starter-license/{profile}",
            get(|Path(profile): Path<String>| async move {
                match crate::starter_notice::catalog_notice(&profile) {
                    Some((notice, _)) => (
                        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                        notice,
                    ).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route("/api/diagnostics", get(diagnostic_status))
        .route("/api/tags", get(list))
        .route("/api/ps", get(ps))
        .route(
            "/api/p2p",
            get(|State(app): State<App>| async move { json(app.store.network.status()) }),
        )
        .route("/v1/models", get(list))
        .route("/v1/models/{*name}", get(model_info))
        .route("/api/import", post(import))
        .route("/api/blobs/{digest}", head(exists).post(upload))
        .route("/api/delete", delete(request));
    for path in [
        "/api/p2p/add",
        "/api/p2p/remove",
        "/api/p2p/share",
        "/api/p2p/unshare",
        "/api/p2p/fetch",
        "/api/show",
        "/api/verify",
        "/api/copy",
        "/api/create",
        "/api/pull",
        "/api/push",
        "/api/generate",
        "/api/chat",
        "/api/embed",
        "/api/embeddings",
        "/v1/chat/completions",
        "/v1/completions",
        "/v1/embeddings",
        "/v1/responses",
        "/v1/messages",
    ] {
        app = app.route(path, post(request));
    }
    #[cfg(feature = "inference")]
    {
        app = app
            .route("/api/admission", get(admission_status).post(admission_set))
            .route("/api/engine/source-register", post(engine_source_register))
            .route("/api/engine/startup-select", post(engine_startup_select))
            .route(
                "/api/p2p/startup",
                get(model_receive_startup_status).post(model_receive_startup_set),
            )
            .route(
                "/api/engine/install",
                get(engine_install::status).post(engine_install::install),
            )
            .route("/api/engine/install-cancel", post(engine_install::cancel))
            .layer(axum::Extension(engine_install::Jobs::default()));
        if worker.is_some() {
            app = app.route("/api/worker/consent", get(worker_status).post(worker_set));
        }
    }
    app.fallback(|| async {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error":"unknown endpoint"})),
        )
    })
    .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
    .layer(middleware::from_fn(local_only))
    .with_state(App {
        store,
        #[cfg(feature = "inference")]
        engine,
        #[cfg(feature = "inference")]
        worker,
    })
}

pub(crate) async fn local_only(req: Request, next: Next) -> Response {
    let authority = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or_default();
    let local = authority
        .parse::<axum::http::uri::Authority>()
        .ok()
        .is_some_and(|a| {
            let host = a.host().trim_matches(['[', ']']);
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
    let same_origin = req
        .headers()
        .get(header::ORIGIN)
        .is_none_or(|o| o.to_str().is_ok_and(|s| s == format!("http://{authority}")));
    if !local
        || !same_origin
        || req
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|s| s == "cross-site")
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"only same-origin loopback requests are accepted"})),
        )
            .into_response();
    }
    next.run(req).await
}

async fn ui() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; base-uri 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(include_str!("index.html")),
    )
}

async fn diagnostic_status(
    State(app): State<App>,
    #[cfg(feature = "inference")] axum::Extension(jobs): axum::Extension<engine_install::Jobs>,
) -> Json<Value> {
    #[cfg(feature = "inference")]
    let (gpu, inference, admission) = (
        app.engine.supports_gpu_offload(),
        app.engine.available(),
        app.engine
            .available()
            .then(|| admission_json(app.engine.admission().snapshot())),
    );
    #[cfg(not(feature = "inference"))]
    let (gpu, inference, admission) = {
        let _ = app;
        (false, false, None)
    };
    #[cfg(feature = "inference")]
    let failure = jobs.diagnostic();
    #[cfg(not(feature = "inference"))]
    let failure = None;
    Json(
        crate::diagnostics::server_report(
            gpu,
            inference,
            admission,
            failure,
            app.store.network.model_transfer_failure(),
            {
                #[cfg(feature = "inference")]
                {
                    app.engine.startup_failure()
                }
                #[cfg(not(feature = "inference"))]
                {
                    None
                }
            },
        )
        .await,
    )
}

#[cfg(feature = "inference")]
fn admission_json(state: crate::admission::State) -> Value {
    // Local-owner diagnostic, not externally advertised Worker readiness.
    // It observes consent directly without triggering a Worker health probe.
    let shared_intake_open = state.accepting_shared_work;
    let shared_revision = state.shared_revision().to_string();
    json!({
        "state": state,
        "shared_intake_open": shared_intake_open,
        "shared_intake_revision": shared_revision,
        "drained": !state.accepting_new_work && state.queued == 0 && state.active == 0,
        "scope": "worker inference and preload only; not GPU memory release or physical utilization"
    })
}

#[cfg(feature = "inference")]
async fn admission_status(State(app): State<App>) -> Json<Value> {
    Json(admission_json(app.engine.admission().snapshot()))
}

#[cfg(feature = "inference")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionRequest {
    accepting_new_work: bool,
}

#[cfg(feature = "inference")]
async fn admission_set(State(app): State<App>, Json(body): Json<AdmissionRequest>) -> Json<Value> {
    Json(admission_json(
        app.engine
            .admission()
            .set_accepting(body.accepting_new_work),
    ))
}

#[cfg(feature = "inference")]
async fn worker_status(State(app): State<App>) -> Response {
    match app.worker {
        Some(w) => json(w.owner_status().await),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
#[cfg(feature = "inference")]
async fn worker_set(
    State(app): State<App>,
    body: Result<Json<crate::worker::Consent>, axum::extract::rejection::JsonRejection>,
) -> Response {
    // Reject malformed/unknown/ambiguous owner input before it can change
    // an epoch. Do not reflect a raw serde error (potential arbitrary
    // user text or other sensitive data) in the owner response.
    let Ok(Json(body)) = body else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid owner consent request"})),
        )
            .into_response();
    };
    match app.worker {
        Some(w) => w.owner_set(body).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

const MODEL_STORAGE_MESSAGE: &str =
    "insufficient model cache storage; retain verified pieces and free space before retrying";

fn model_transfer_storage_failure(path: &str, error: &anyhow::Error) -> bool {
    matches!(path, "/api/p2p/fetch" | "/api/pull")
        && crate::diagnostics::DeploymentCode::observed(
            error,
            crate::diagnostics::DeploymentCode::NoSource,
        ) == crate::diagnostics::DeploymentCode::Storage
}

// Both initial HTTP errors and terminal NDJSON errors carry the same
// observed classification and fixed detail. Never infer grant expiry from
// a declined or unanswered connection. Preserve the legacy discovery text
// for existing CLI callers while avoiding raw connection/path details.
fn peer_receive_failure(path: &str, error: &anyhow::Error) -> Option<Value> {
    use crate::diagnostics::DeploymentCode;
    if path != "/api/p2p/fetch" {
        return None;
    }
    let (code, message) = match DeploymentCode::typed(error)? {
        DeploymentCode::NoSource => (
            "source-unreachable",
            "no reachable peer provided the pinned piece table",
        ),
        DeploymentCode::SourcesExhausted => {
            ("source-exhausted", "no healthy source for remaining pieces")
        }
        DeploymentCode::SourceRefused => ("source-refused", "authorized source refused transfer"),
        DeploymentCode::Integrity => ("integrity-rejected", "pinned resource integrity rejected"),
        DeploymentCode::CacheUnsafe => ("cache-entry-refused", "unsafe local cache entry"),
        DeploymentCode::Storage => ("insufficient-storage", MODEL_STORAGE_MESSAGE),
        #[allow(unreachable_patterns)]
        _ => return None,
    };
    Some(json!({"error":message,"code":code}))
}

#[cfg(test)]
#[tokio::test]
async fn peer_receive_errors_are_redacted_and_typed() -> Result<()> {
    use crate::diagnostics::DeploymentCode::*;
    for (cause, code) in [
        (NoSource, "source-unreachable"),
        (SourcesExhausted, "source-exhausted"),
        (SourceRefused, "source-refused"),
        (Integrity, "integrity-rejected"),
        (CacheUnsafe, "cache-entry-refused"),
        (Storage, "insufficient-storage"),
    ] {
        let err = cause.error("private-synthetic-source /private/path");
        let frame = peer_receive_failure("/api/p2p/fetch", &err).context("typed frame")?;
        assert_eq!(frame["code"], code);
        assert!(!frame.to_string().contains("private"));
        assert!(peer_receive_failure("/api/generate", &err).is_none());
        let response = failure("/api/p2p/fetch", err);
        let body: Value =
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await?)?;
        assert_eq!(body, frame);
    }
    assert!(peer_receive_failure("/api/p2p/fetch", &anyhow::anyhow!("unknown")).is_none());
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn model_storage_refusal_is_typed_and_does_not_expose_local_error() -> Result<()> {
    let err = std::io::Error::new(std::io::ErrorKind::StorageFull, "fixture-only-path");
    let response = failure("/api/p2p/fetch", err.into());
    assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    let body: Value =
        serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await?)?;
    assert_eq!(body["code"], "insufficient-storage");
    assert_eq!(body["error"], MODEL_STORAGE_MESSAGE);
    assert!(!body.to_string().contains("fixture-only-path"));
    let error = crate::diagnostics::DeploymentCode::Storage.error("private fixture volume");
    assert!(model_transfer_storage_failure("/api/pull", &error));
    assert!(!model_transfer_storage_failure("/api/generate", &error));
    assert!(!model_transfer_storage_failure(
        "/api/p2p/fetch",
        &anyhow::anyhow!("generic error")
    ));
    Ok(())
}

pub(crate) fn failure(path: &str, e: anyhow::Error) -> Response {
    if model_transfer_storage_failure(path, &e) {
        return (
            StatusCode::INSUFFICIENT_STORAGE,
            Json(json!({"error":MODEL_STORAGE_MESSAGE,"code":"insufficient-storage"})),
        )
            .into_response();
    }
    if e.downcast_ref::<crate::store::WeightTransferInProgress>()
        .is_some()
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error":"another transfer is active for this weight; observe its progress before retrying",
                "code":"weight_transfer_in_progress"})),
        ).into_response();
    }
    #[cfg(feature = "inference")]
    if e.downcast_ref::<crate::admission::LocalDeploymentBusy>()
        .is_some()
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error":"pause shared inference and wait for owner activation before local deployment",
                "code":"shared_activation_or_intake_active"})),
        ).into_response();
    }
    #[cfg(feature = "inference")]
    if e.downcast_ref::<crate::admission::SharedQueueFull>()
        .is_some()
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error":{"message":"shared Worker inference queue is full; request not admitted",
                "type":"rate_limit_error","param":null,"code":"worker_queue_full"}})),
        ).into_response();
    }
    #[cfg(feature = "inference")]
    if let Some(error) = e.downcast_ref::<crate::engine::SharedExecutionUnavailable>() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                json!({"error":{"message":error.to_string(),"type":"server_error","param":null,
                "code":crate::engine::SHARED_EXECUTION_UNAVAILABLE_CODE}}),
            ),
        )
            .into_response();
    }
    if let Some(body) = peer_receive_failure(path, &e) {
        return (StatusCode::BAD_REQUEST, Json(body)).into_response();
    }
    #[cfg(feature = "inference")]
    let draining = e.downcast_ref::<crate::admission::Draining>().is_some()
        || e.downcast_ref::<crate::admission::SharedClosed>().is_some();
    #[cfg(not(feature = "inference"))]
    let draining = false;
    let status = if e
        .downcast_ref::<std::io::Error>()
        .is_some_and(|v| v.kind() == std::io::ErrorKind::NotFound)
    {
        StatusCode::NOT_FOUND
    } else if e
        .downcast_ref::<crate::store::WorkerWeightInUse>()
        .is_some()
    {
        StatusCode::CONFLICT
    } else if draining || e.to_string().contains("queue unavailable") {
        StatusCode::SERVICE_UNAVAILABLE
    } else if e.downcast_ref::<reqwest::Error>().is_some() {
        StatusCode::BAD_GATEWAY
    } else {
        StatusCode::BAD_REQUEST
    };
    let msg = format!("{e:#}");
    let error = match path {
        "/v1/messages" => {
            json!({"type":"error","error":{"type":"invalid_request_error","message":msg}})
        }
        p if p.starts_with("/v1/") => {
            json!({"error":{"message":msg,"type":"invalid_request_error","param":null,"code":null}})
        }
        _ if draining => json!({"error":msg,"code":"node_draining"}),
        _ => json!({"error":msg}),
    };
    (status, Json(error)).into_response()
}
pub fn json(v: Value) -> Response {
    Json(v).into_response()
}
pub fn frames(sse: bool, body: Body) -> Response {
    let ty = if sse {
        "text/event-stream"
    } else {
        "application/x-ndjson"
    };
    (
        [
            (header::CONTENT_TYPE, ty),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

fn summary(m: &Model, openai: bool) -> Value {
    if openai {
        let created = crate::time_compat::parse_created(&m.modified_at);
        json!({"id":m.name,"object":"model","created":created,"owned_by":m.name.split_once('/').map_or("library",|(owner,_)|owner)})
    } else {
        json!({"model":m.name,"name":m.name,"modified_at":m.modified_at,"size":m.size,
            "digest":m.digest.trim_start_matches("sha256:"),"details":m.details})
    }
}
async fn list(State(app): State<App>, uri: Uri) -> Response {
    let openai = uri.path().starts_with("/v1/");
    match app.store.list().await {
        Err(e) => failure(uri.path(), e),
        Ok(models) => {
            let records: Vec<_> = models.iter().map(|m| summary(m, openai)).collect();
            json(if openai {
                json!({"object":"list","data":records})
            } else {
                #[cfg(feature = "inference")]
                let (inference, engine) = (app.engine.available(), app.engine.descriptor());
                #[cfg(not(feature = "inference"))]
                let (inference, engine) = (false, Value::Null);
                json!({"models":records,"inference":inference,"registry":app.store.registry_enabled(),"engine":engine})
            })
        }
    }
}
async fn model_info(State(app): State<App>, Path(name): Path<String>) -> Response {
    match app.store.get(&name).await {
        Ok(m) => json(summary(&m, true)),
        Err(e) => failure("/v1/models", e),
    }
}
async fn ps(State(app): State<App>) -> Response {
    #[cfg(feature = "inference")]
    {
        json(json!({"models":app.engine.ps()}))
    }
    #[cfg(not(feature = "inference"))]
    {
        let _ = app;
        json(json!({"models":[]}))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    model: String,
    sha256: Option<String>,
}

async fn import(
    State(app): State<App>,
    Query(q): Query<Import>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|s| s.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|size| size > 1 << 40)
    {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(_slot) = SLOTS.try_acquire() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error":"two imports already active"})),
        )
            .into_response();
    };
    match app.store.import(&q.model, q.sha256.as_deref(), body).await {
        Ok(v) => json(v),
        Err(e) => failure("/api/import", e),
    }
}

async fn exists(State(app): State<App>, Path(digest): Path<String>) -> StatusCode {
    match app.store.path(&digest) {
        Ok(p) if p.is_file() => StatusCode::OK,
        Ok(_) => StatusCode::NOT_FOUND,
        Err(_) => StatusCode::BAD_REQUEST,
    }
}
async fn upload(
    State(app): State<App>,
    Path(digest): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|n| n > 1 << 40)
    {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    match app.store.upload(&digest, body).await {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) => failure("/api/blobs", e),
    }
}

fn show(m: Model) -> Value {
    let file = modelfile::render(&m);
    let params = file
        .lines()
        .filter_map(|l| l.strip_prefix("PARAMETER "))
        .collect::<Vec<_>>()
        .join("\n");
    #[cfg(not(feature = "inference"))]
    let capabilities = json!([]);
    #[cfg(feature = "inference")]
    let capabilities = if prompt::embedding_only(&m) {
        json!(["embedding"])
    } else {
        json!(["completion", "tools"])
    };
    json!({"modelfile":file,"parameters":params,"template":m.template,"system":m.system,
        "license":m.license,"messages":m.messages,"details":m.details,"model_info":m.model_info,
        "modified_at":m.modified_at,"capabilities":capabilities})
}

fn field<'a>(body: &'a Value, name: &str) -> Result<&'a str> {
    body[name]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .with_context(|| format!("missing {name}"))
}
async fn request(State(app): State<App>, uri: Uri, raw: Bytes) -> Response {
    // Ollama clients commonly send curl -d without an application/json Content-Type.
    let result = async {
        let b: Value = serde_json::from_slice(&raw).context("invalid JSON request")?;
        ensure!(b.is_object(), "expected a JSON object");
        ensure!(
            b["stream"].is_null() || b["stream"].is_boolean(),
            "stream must be a boolean"
        );
        dispatch(app, uri.path(), b).await
    }
    .await;
    result.unwrap_or_else(|e| failure(uri.path(), e))
}

async fn dispatch(app: App, path: &str, b: Value) -> Result<Response> {
    let s = &app.store;
    if path.starts_with("/api/p2p/") {
        match path {
            "/api/p2p/share" => return Ok(json(s.network.share(s, field(&b, "model")?).await?)),
            "/api/p2p/unshare" => s.network.unshare(field(&b, "model")?).await?,
            "/api/p2p/add" => s.network.add(&b["tickets"]).await?,
            "/api/p2p/remove" => s.network.remove(field(&b, "id")?).await?,
            "/api/p2p/fetch" => {
                if !b["starter_profile"].is_null() {
                    #[cfg(feature = "inference")]
                    {
                        deployment_preview::authorize_fetch(&app, &b).await?;
                        let guard = app.engine.admission().begin_local_deployment()?;
                        return transfer(
                            s.clone(),
                            normalize(field(&b, "model")?)?,
                            path,
                            b,
                            Some(guard),
                        )
                        .await;
                    }
                    #[cfg(not(feature = "inference"))]
                    {
                        deployment_preview::authorize_fetch(&app, &b).await?;
                    }
                }
                return transfer(
                    s.clone(),
                    normalize(field(&b, "model")?)?,
                    path,
                    b,
                    Default::default(),
                )
                .await;
            }
            _ => bail!("unknown peer operation"),
        }
        return Ok(json(json!({"status":"success"})));
    }
    if path == "/api/copy" {
        s.copy(field(&b, "source")?, field(&b, "destination")?)
            .await?;
        return Ok(json(json!({})));
    }
    let name = field(&b, "model")
        .or_else(|_| field(&b, "name"))
        .context("model is required")?
        .to_owned();
    normalize(&name)?;
    match path {
        "/api/show" => Ok(json(show(s.get(&name).await?))),
        "/api/verify" => crate::verification::verify(s, &name).await,
        "/api/delete" => {
            #[cfg(feature = "inference")]
            let model = s.get_ordinary(&name).await?;
            #[cfg(feature = "inference")]
            if app.engine.ps().iter().any(|m| m["name"] == model.name) {
                let p = s.path(&model.digest)?;
                let mut out = app
                    .engine
                    .submit(model, p, json!({"keep_alive":0}), false)?;
                if let Some(crate::engine::Event::Error(e)) = out.recv().await {
                    bail!("{e}");
                }
            }
            s.remove(&name).await?;
            Ok(json(json!({})))
        }
        "/api/create" => create(s, &name, &b).await,
        "/api/pull" | "/api/push" => {
            ensure!(
                b["if_missing"].is_null() || b["if_missing"].is_boolean(),
                "if_missing must be a boolean"
            );
            ensure!(
                b["insecure"] != true,
                "configure an explicit server-side registry"
            );
            ensure!(
                b["p2p"].is_null() || b["p2p"].is_boolean(),
                "p2p must be a boolean"
            );
            ensure!(
                b["p2p"] != false || b["tickets"].is_null() || b["tickets"] == json!([]),
                "cannot supply tickets with p2p disabled"
            );
            if !b["url"].is_null() || !b["digest"].is_null() {
                ensure!(
                    path == "/api/pull" && b["tickets"].is_null() && b["p2p"] != true,
                    "direct download cannot be combined with registry push or peers"
                );
                field(&b, "url")?;
                field(&b, "digest")?;
            }
            transfer(s.clone(), name, path, b, Default::default()).await
        }
        _ => {
            #[cfg(feature = "inference")]
            {
                let m = s.get(&name).await?;
                if matches!(
                    path,
                    "/api/generate"
                        | "/api/chat"
                        | "/api/embed"
                        | "/api/embeddings"
                        | "/v1/embeddings"
                ) && !b["expected_digest"].is_null()
                    && b["expected_digest"].as_str() != Some(m.digest.as_str())
                {
                    return Ok(crate::verification::changed());
                }
                deployment_preview::authorize_starter_inference(
                    &m,
                    path,
                    &b,
                    &app.engine.descriptor(),
                )?;
                protocol::infer(app, m, path, b, &name).await
            }
            #[cfg(not(feature = "inference"))]
            {
                bail!("this peer-only build has no inference engine")
            }
        }
    }
}

async fn model_from_uploaded_blob(
    s: &Store,
    files: &serde_json::Map<String, Value>,
) -> Result<Model> {
    use sha2::Digest;
    // A per-file digest does not authenticate a shard index or all
    // files that a loader may discover next to a shard. The current
    // first-edition model store activates one independently checked
    // GGUF; do not interpret an index (even a single-entry index)
    // as a model or silently select one file from a multi-file set.
    ensure!(
        files.len() == 1,
        "multi-file or indexed model bundles are not supported; select one complete GGUF"
    );
    let (filename, digest) = files.iter().next().context("missing file")?;
    ensure!(
        !filename.to_ascii_lowercase().ends_with(".json"),
        "model indexes are not supported; select one complete GGUF"
    );
    let digest = digest.as_str().context("missing file digest")?;
    #[cfg(all(feature = "inference", any(windows, test)))]
    s.require_ordinary_blob_association(digest).await?;
    let mut blob = tokio::fs::File::open(s.path(digest)?)
        .await
        .context("upload the blob before creating a model")?;
    ensure!(
        format!(
            "sha256:{:x}",
            crate::store::hash_file(&mut blob).await?.finalize()
        ) == digest,
        "cached blob SHA-256 mismatch. Re-upload the file before creating a model"
    );
    Ok(Model {
        digest: digest.into(),
        license: crate::starter_notice::license(digest, blob.metadata().await?.len())
            .unwrap_or_default()
            .into(),
        ..Model::default()
    })
}

async fn create(s: &Store, name: &str, b: &Value) -> Result<Response> {
    for k in [
        "quantize",
        "quantization",
        "adapters",
        "remote_host",
        "remote_model",
    ] {
        ensure!(b[k].is_null(), "unsupported create field: {k}");
    }
    let mut m = match (b["from"].as_str(), b["files"].as_object()) {
        (Some(src), None) => s.get_ordinary(src).await?,
        (None, Some(files)) => model_from_uploaded_blob(s, files).await?,
        _ => bail!("use from with an existing model, or files with one uploaded GGUF digest"),
    };
    if !b["expected_digest"].is_null() && b["expected_digest"].as_str() != Some(&m.digest) {
        return Ok(crate::verification::changed());
    }
    m.name = name.into();
    for (key, target) in [("system", &mut m.system), ("template", &mut m.template)] {
        if let Some(x) = b.get(key).filter(|v| !v.is_null()) {
            *target = x
                .as_str()
                .with_context(|| format!("{key} must be a string"))?
                .into();
        }
    }
    if let Some(x) = b.get("license").filter(|v| !v.is_null()) {
        m.license = if let Some(xs) = x.as_array() {
            xs.iter()
                .map(|v| v.as_str().context("expected string licenses"))
                .collect::<Result<Vec<_>>>()?
                .join("\n")
        } else {
            x.as_str().context("expected license text")?.into()
        };
    }
    m.parameters = options::merge(m.parameters, &b["parameters"])?;
    options::Options::parse(&m.parameters, &Value::Null)?;
    if let Some(msgs) = b.get("messages").filter(|v| !v.is_null()) {
        let messages = msgs.as_array().context("messages must be an array")?;
        for msg in messages {
            ensure!(
                matches!(msg["role"].as_str(), Some("system" | "user" | "assistant"))
                    && msg["content"].is_string(),
                "invalid message"
            );
        }
        m.messages.clone_from(messages);
    }
    if !m.template.is_empty() {
        gotmpl::Template::new("check").parse(&m.template)?;
    }
    ensure!(
        b["if_missing"].is_null() || b["if_missing"].is_boolean(),
        "if_missing must be a boolean"
    );
    if b["from"].is_null() {
        s.put_from_blob(m, b["if_missing"] != true).await?;
    } else if b["if_missing"] == true {
        s.put_checked(m, false).await?;
    } else {
        s.put(m).await?;
    }
    let v = json!({"status":"success"});
    if b["stream"] == false {
        Ok(json(v))
    } else {
        Ok(frames(false, Body::from(format!("{v}\n"))))
    }
}

#[cfg(feature = "inference")]
type TransferGuard = Option<crate::admission::LocalDeploymentJob>;
#[cfg(not(feature = "inference"))]
type TransferGuard = Option<()>;

async fn transfer(
    store: Store,
    name: String,
    path: &str,
    b: Value,
    guard: TransferGuard,
) -> Result<Response> {
    let push = path == "/api/push";
    let fetch = path == "/api/p2p/fetch";
    let stream = b["stream"] != false;
    let (tx, mut rx) = mpsc::channel::<Value>(32);
    let task = tokio::spawn(async move {
        let _guard = guard;
        if push {
            store.push(&name, tx).await
        } else if !fetch && !b["url"].is_null() {
            let url = field(&b, "url")?;
            let digest = field(&b, "digest")?;
            match b.get("expected_bytes") {
                Some(value) => {
                    store
                        .pull_url_pinned_size(
                            &name,
                            url,
                            digest,
                            value
                                .as_u64()
                                .context("expected bytes must be an unsigned integer")?,
                            tx,
                        )
                        .await
                }
                None => store.pull_url(&name, url, digest, tx).await,
            }
        } else if fetch {
            let pin = match (b.get("expected_digest"), b.get("expected_bytes")) {
                (None, None) => None,
                (Some(digest), Some(bytes)) => Some((
                    digest
                        .as_str()
                        .context("expected digest must be a string")?,
                    bytes
                        .as_u64()
                        .context("expected bytes must be an unsigned integer")?,
                )),
                _ => bail!("expected digest and bytes must be supplied together"),
            };
            store
                .network
                .fetch(&store, &name, &b["tickets"], b["replace"] == true, pin, tx)
                .await
        } else {
            store
                .pull_with(
                    &name,
                    tx,
                    b["p2p"] != false,
                    &b["tickets"],
                    b["if_missing"] == true,
                )
                .await
        }
    });
    let first = rx.recv().await;
    if !stream || first.is_none() {
        let mut last = first;
        while let Some(next) = rx.recv().await {
            last = Some(next);
        }
        task.await??;
        return Ok(json(last.context("empty registry response")?));
    }
    let transfer_path = path.to_owned();
    let stream = async_stream::stream! {
        if let Some(v)=first{yield Ok::<_,std::convert::Infallible>(format!("{v}\n"));}
        while let Some(v)=rx.recv().await{yield Ok(format!("{v}\n"));}
        if let Err(e)=task.await.context("transfer interrupted").and_then(|r|r){
            let v=if model_transfer_storage_failure(&transfer_path,&e) {
                json!({"error":MODEL_STORAGE_MESSAGE,"code":"insufficient-storage"})
            } else if let Some(frame) = peer_receive_failure(&transfer_path, &e) {
                frame
            } else {
                json!({"error":format!("{e:#}")})
            };
            yield Ok(format!("{v}\n"));
        }
    };
    Ok(frames(false, Body::from_stream(stream)))
}

#[cfg(all(test, feature = "inference"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn group_only_digest_cannot_be_associated_via_create_files() -> Result<()> {
        use crate::external_engine::install::{FIXED_ALIAS, group_fixture};
        use sha2::Digest;
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let models = root.join("models");
        let choices = root.join("engine-startup");
        let mut store = Store::new_authorized_receiver(models.clone())?;
        store.set_group_fixture(&choices);
        let data = crate::store::test_gguf();
        let ordinary = format!("sha256:{:x}", sha2::Sha256::digest(&data));
        store
            .import(FIXED_ALIAS, None, Body::from(data.clone()))
            .await?;
        store.copy(FIXED_ALIAS, "ordinary").await?;
        let pin = format!(
            "sha256:{}",
            crate::hardware::profile("qwen3-4b").unwrap().sha256
        );
        tokio::fs::write(
            store.path(&pin)?,
            b"synthetic pin placeholder; never authorized",
        )
        .await?;
        let files = json!({"files":{"fixed.gguf":pin},"stream":false});
        group_fixture(&choices, &models, false)?;
        let pending = create(&store, "pending-raw", &files).await.unwrap_err();
        assert!(
            pending
                .to_string()
                .contains("authorized deployment model alias is unavailable"),
            "{pending:#}"
        );
        assert!(store.get("pending-raw").await.is_err());
        assert_eq!(store.get(FIXED_ALIAS).await?.digest, ordinary);
        group_fixture(&choices, &models, true)?;
        let original = store.get("ordinary").await?;
        let manifests = store.list().await?;
        let error = create(&store, "attempt", &files).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("authorized deployment model alias is unavailable")
        );
        let from = create(
            &store,
            "copied-group",
            &json!({"from":FIXED_ALIAS,"stream":false}),
        )
        .await;
        assert!(from.is_err());
        let replacement = create(&store, "ordinary", &files).await;
        assert!(replacement.is_err());
        assert!(store.get("attempt").await.is_err());
        assert!(store.get("copied-group").await.is_err());
        assert!(store.path(&pin)?.exists());
        assert_eq!(
            tokio::fs::read(store.path(&pin)?).await?,
            b"synthetic pin placeholder; never authorized"
        );
        assert_eq!(
            serde_json::to_vec(&store.get("ordinary").await?)?,
            serde_json::to_vec(&original)?
        );
        assert_eq!(
            serde_json::to_vec(&store.list().await?)?,
            serde_json::to_vec(&manifests)?
        );
        assert!(store.network.share(&store, "attempt").await.is_err());
        let response = create(
            &store,
            "independent",
            &json!({"files":{"independent.gguf":ordinary},"stream":false}),
        )
        .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(store.get("independent").await?.digest, ordinary);
        let response = create(
            &store,
            "independent-copy",
            &json!({"from":"ordinary","stream":false}),
        )
        .await?;
        assert_eq!(response.status(), StatusCode::OK);
        store.remove("independent-copy").await?;
        assert_eq!(store.get("ordinary").await?.digest, ordinary);
        Ok(())
    }

    #[tokio::test]
    async fn local_starter_guard_releases_on_actual_transfer_refusal() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        // Isolated cache, no registry credentials or saved source configuration.
        let store = Store::new_engine_cache(tmp.path().to_owned(), false, true)?;
        let gate = crate::admission::Admission::new(1);
        let guard = gate.begin_local_deployment()?;
        assert_eq!(gate.snapshot().local_deployment_jobs(), 1);
        let refused = transfer(
            store,
            "test:latest".to_owned(),
            "/api/p2p/fetch",
            json!({"tickets":[],"stream":false}),
            Some(guard),
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(gate.snapshot().local_deployment_jobs(), 0);
        assert!(!gate.snapshot().accepting_shared_work);
        let epoch = gate.begin_shared_activation()?;
        let err = gate
            .begin_local_deployment()
            .err()
            .context("starter must refuse")?;
        assert_eq!(
            failure("/api/p2p/fetch", err).status(),
            StatusCode::CONFLICT
        );
        gate.revoke_shared_epoch(epoch);
        Ok(())
    }

    #[tokio::test]
    async fn only_explicit_shared_queue_full_is_pre_admission_429() -> Result<()> {
        for path in ["/v1/chat/completions", "/v1/embeddings"] {
            let response = failure(path, crate::admission::SharedQueueFull.into());
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            let body: Value =
                serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await?)?;
            assert_eq!(body["error"]["code"], "worker_queue_full");
            assert!(body.get("usage").is_none());
            assert_eq!(
                failure(path, crate::admission::SharedClosed.into()).status(),
                StatusCode::SERVICE_UNAVAILABLE,
            );
            assert_eq!(
                failure(path, anyhow::anyhow!("inference queue unavailable")).status(),
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
        assert_eq!(
            failure(
                "/api/generate",
                anyhow::anyhow!("inference queue unavailable")
            )
            .status(),
            StatusCode::SERVICE_UNAVAILABLE,
        );
        Ok(())
    }
}
