//! One owner-confirmed request owns an installation. No background download,
//! process launch or service switch is created by closing the browser.
use super::{App, allow_engine_source_registration};
use crate::{
    diagnostics::DeploymentCode,
    external_engine::install::{prepare_browser_install, public_transfer},
};
use axum::{
    Extension, Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::watch;

const ACQUISITION_LIMIT: Duration = Duration::from_secs(7200);
#[derive(Clone, Default)]
pub(super) struct Jobs(Arc<Mutex<JobState>>);

#[derive(Default)]
struct JobState {
    serial: u32,
    active: bool,
    cancel: Option<watch::Sender<bool>>,
    status: Value,
    failure: Option<FailureReceipt>,
}

/// A process-local job number and fixed enum labels only. Never export the
/// backend registry generation, ticket, archive path, or raw error chain.
#[derive(Clone, Copy)]
struct FailureReceipt {
    job: u32,
    stage: &'static str,
    code: DeploymentCode,
}
impl FailureReceipt {
    fn public(self) -> Value {
        json!({"job_id": self.job, "stage": self.stage,
            "code":self.code.label(),"next_step":self.code.next()})
    }
}

impl Jobs {
    fn lock(&self) -> MutexGuard<'_, JobState> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn begin(&self, backend: &str, generation: u64) -> Option<(Job, watch::Receiver<bool>)> {
        let mut state = self.lock();
        if state.active {
            return None;
        }
        let id = state.serial.checked_add(1)?;
        let (send, recv) = watch::channel(false);
        state.serial = id;
        state.active = true;
        state.cancel = Some(send);
        state.failure = None;
        state.status = json!({"phase":"acquiring","stage":"preflight","job_id":id,"backend":backend,"generation":generation});
        Some((
            Job {
                jobs: self.clone(),
                id,
                complete: false,
            },
            recv,
        ))
    }

    fn snapshot(&self) -> Value {
        let state = self.lock();
        if state.status.is_null() {
            json!({"phase":"idle"})
        } else {
            state.status.clone()
        }
    }

    pub(super) fn diagnostic(&self) -> Option<Value> {
        self.lock().failure.map(FailureReceipt::public)
    }

    fn cancel(&self, id: u32) -> bool {
        let mut state = self.lock();
        if !state.active || state.serial != id || state.status["phase"] != "acquiring" {
            return false;
        }
        let Some(sender) = &state.cancel else {
            return false;
        };
        if sender.send(true).is_err() {
            return false;
        }
        state.status["phase"] = json!("cancelling");
        true
    }
}

/// If the HTTP request is dropped, the acquiring future and this guard are
/// dropped together. Once finalization starts the guard moves into the local
/// blocking task; the slot remains held until atomic installation completes.
struct Job {
    jobs: Jobs,
    id: u32,
    complete: bool,
}

impl Job {
    fn begin_acquisition(&self) -> bool {
        let mut state = self.jobs.lock();
        if state.serial != self.id || state.status["phase"] != "acquiring" {
            return false;
        }
        state.status["stage"] = json!("acquisition");
        true
    }

    fn progress(&self, progress: &Value) {
        let mut state = self.jobs.lock();
        if state.serial == self.id && state.status["phase"] == "acquiring" {
            state.status["transfer"] = public_transfer(progress);
        }
    }

    fn finalize(&self) -> bool {
        let mut state = self.jobs.lock();
        if state.serial != self.id || state.status["phase"] != "acquiring" {
            return false;
        }
        state.cancel = None;
        state.status["phase"] = json!("finalizing");
        state.status["stage"] = json!("installation");
        true
    }

    fn finish(self, phase: &str, receipt: Option<Value>) -> Value {
        self.finish_with(phase, receipt, None)
    }

    fn fail(self, phase: &str, stage: &'static str, code: DeploymentCode) -> Value {
        let failure = FailureReceipt {
            job: self.id,
            stage,
            code,
        };
        self.finish_with(phase, None, Some(failure))
    }

    fn finish_with(
        mut self,
        phase: &str,
        receipt: Option<Value>,
        failure: Option<FailureReceipt>,
    ) -> Value {
        let mut state = self.jobs.lock();
        state.failure = failure;
        if let Some(failure) = failure {
            state.status["stage"] = json!(failure.stage);
        }
        state.status["failure"] = failure.map(FailureReceipt::public).unwrap_or(Value::Null);
        state.status["phase"] = json!(phase);
        state.status["receipt"] = receipt.unwrap_or(Value::Null);
        state.active = false;
        state.cancel = None;
        self.complete = true;
        state.status.clone()
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if !self.complete {
            let mut state = self.jobs.lock();
            if state.serial == self.id {
                let stage = match state.status["stage"].as_str() {
                    Some("installation") => "installation",
                    Some("preflight") => "preflight",
                    _ => "acquisition",
                };
                let failure = FailureReceipt {
                    job: self.id,
                    stage,
                    code: DeploymentCode::Interrupted,
                };
                state.failure = Some(failure);
                state.status["failure"] = failure.public();
                state.status["phase"] = json!("interrupted");
                state.active = false;
                state.cancel = None;
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallRequest {
    backend: String,
    generation: u64,
    owner_confirmed: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelRequest {
    job_id: u32,
    owner_confirmed: bool,
}

fn request_allowed(app: &App, headers: &HeaderMap, raw: &Bytes) -> bool {
    // The router's existing loopback and same-origin middleware also applies.
    headers.get_all(header::ORIGIN).iter().count() == 1
        && headers.get_all(header::CONTENT_TYPE).iter().count() == 1
        && headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            == Some("application/json")
        && raw.len() <= 1024
        && allow_engine_source_registration(&app.store)
}

fn refusal(code: StatusCode) -> Response {
    (
        code,
        Json(json!({"error":"official engine installation refused"})),
    )
        .into_response()
}

pub(super) async fn status(Extension(jobs): Extension<Jobs>) -> Json<Value> {
    Json(jobs.snapshot())
}

pub(super) async fn cancel(
    State(app): State<App>,
    Extension(jobs): Extension<Jobs>,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    if !request_allowed(&app, &headers, &raw) {
        return refusal(StatusCode::BAD_REQUEST);
    }
    let Ok(request) = serde_json::from_slice::<CancelRequest>(&raw) else {
        return refusal(StatusCode::BAD_REQUEST);
    };
    if !request.owner_confirmed || !jobs.cancel(request.job_id) {
        return refusal(StatusCode::CONFLICT);
    }
    Json(jobs.snapshot()).into_response()
}

pub(super) async fn install(
    State(app): State<App>,
    Extension(jobs): Extension<Jobs>,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    if !request_allowed(&app, &headers, &raw) {
        return refusal(StatusCode::BAD_REQUEST);
    }
    let Ok(request) = serde_json::from_slice::<InstallRequest>(&raw) else {
        return refusal(StatusCode::BAD_REQUEST);
    };
    if !request.owner_confirmed || request.generation == 0 || request.generation > 1024 {
        return refusal(StatusCode::BAD_REQUEST);
    }
    if !matches!(request.backend.as_str(), "cpu" | "cuda13" | "vulkan") {
        return refusal(StatusCode::BAD_REQUEST);
    }
    let Some((job, mut cancelled)) = jobs.begin(&request.backend, request.generation) else {
        return refusal(StatusCode::CONFLICT);
    };
    let plan = match prepare_browser_install(&request.backend, request.generation) {
        Ok(plan) => plan,
        Err(error) => {
            let code = DeploymentCode::observed(&error, DeploymentCode::LocalSetup);
            return (
                StatusCode::BAD_REQUEST,
                Json(job.fail("failed", "preflight", code)),
            )
                .into_response();
        }
    };

    // Run fresh storage/driver observations before acquiring any payload.
    // Cancellation is still owner-authorized while preflight is running.
    let preflight = tokio::select! {
        biased;
        _ = cancelled.changed() => None,
        result = plan.preflight() => Some(result),
    };
    match preflight {
        Some(Ok(())) => {}
        Some(Err(error)) => {
            return Json(job.fail(
                "failed",
                "preflight",
                DeploymentCode::observed(&error, DeploymentCode::LocalSetup),
            ))
            .into_response();
        }
        None => {
            return Json(job.fail("cancelled", "preflight", DeploymentCode::Cancelled))
                .into_response();
        }
    }
    if !job.begin_acquisition() {
        return Json(job.fail("cancelled", "preflight", DeploymentCode::Cancelled)).into_response();
    }
    let acquisition = {
        let observer = |progress: &Value| job.progress(progress);
        tokio::select! {
            biased;
            _ = cancelled.changed() => None,
            result = tokio::time::timeout(ACQUISITION_LIMIT, plan.acquire(&observer)) => Some(result),
        }
    };
    let archives = match acquisition {
        Some(Ok(Ok(archives))) => archives,
        Some(Ok(Err(error))) => {
            return Json(job.fail(
                "failed",
                "acquisition",
                DeploymentCode::observed(&error, DeploymentCode::AcquireFailed),
            ))
            .into_response();
        }
        Some(Err(_)) => {
            return Json(job.fail("timed_out", "acquisition", DeploymentCode::Deadline))
                .into_response();
        }
        None => {
            return Json(job.fail("cancelled", "acquisition", DeploymentCode::Cancelled))
                .into_response();
        }
    };
    if !job.finalize() {
        return Json(job.fail("cancelled", "acquisition", DeploymentCode::Cancelled))
            .into_response();
    }
    // Fixed catalog archives only, atomic local staging and verification.
    // The request cannot cancel finalization or admit a competing install.
    // Even an abandoned request retains the guard inside this blocking task.
    match tokio::task::spawn_blocking(move || match plan.finish(archives) {
        Ok(receipt) => job.finish("complete", Some(receipt)),
        Err(error) => job.fail(
            "failed",
            "installation",
            DeploymentCode::observed(&error, DeploymentCode::InstallFailed),
        ),
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(_) => refusal(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_slot_cancellation_and_finalization_are_ordered() {
        let jobs = Jobs::default();
        let (job, recv) = jobs.begin("cuda13", 1).unwrap();
        assert_eq!(jobs.snapshot()["stage"], "preflight");
        assert!(jobs.begin("cpu", 2).is_none());
        assert!(!jobs.cancel(2));
        assert!(jobs.cancel(1));
        assert!(*recv.borrow());
        assert!(!job.begin_acquisition());
        assert!(!job.finalize());
        assert!(!jobs.cancel(1));
        assert_eq!(job.finish("cancelled", None)["phase"], "cancelled");
        let (job, _) = jobs.begin("cpu", 2).unwrap();
        assert!(job.begin_acquisition());
        assert_eq!(jobs.snapshot()["stage"], "acquisition");
        assert!(job.finalize());
        assert_eq!(jobs.snapshot()["stage"], "installation");
        assert!(!jobs.cancel(2));
        assert!(jobs.begin("cpu", 2).is_none());
        assert_eq!(
            job.finish("complete", Some(json!({"verified":true})))["receipt"]["verified"],
            true
        );
        let (job, _) = jobs.begin("cpu", 3).unwrap();
        drop(job);
        assert_eq!(jobs.snapshot()["phase"], "interrupted");
        assert_eq!(jobs.diagnostic().unwrap()["stage"], "preflight");
        assert!(jobs.begin("cpu", 3).is_some());
    }

    #[test]
    fn terminal_diagnostic_keeps_only_typed_failure_and_job_number() {
        let jobs = Jobs::default();
        assert!(jobs.diagnostic().is_none());
        let cases = [
            (
                DeploymentCode::NoSource,
                "source-unreachable",
                "check-approved-source-online",
            ),
            (
                DeploymentCode::SourceRefused,
                "source-refused",
                "check-current-owner-authorization",
            ),
            (
                DeploymentCode::Integrity,
                "integrity-rejected",
                "verify-pinned-resource-and-retain-cache",
            ),
            (
                DeploymentCode::Storage,
                "insufficient-storage",
                "check-caller-storage-and-retain-cache",
            ),
            (
                DeploymentCode::SourceChanged,
                "source-changed",
                "check-current-owner-authorization",
            ),
            (
                DeploymentCode::LocalSetup,
                "local-setup-refused",
                "check-local-engine-setup",
            ),
            (
                DeploymentCode::DriverUnverified,
                "cuda-device-unverified",
                "check-compatible-cuda-driver-and-device",
            ),
            (
                DeploymentCode::AcquireFailed,
                "acquisition-failed",
                "check-approved-source-and-retain-cache",
            ),
            (
                DeploymentCode::InstallFailed,
                "installation-failed",
                "check-local-engine-setup",
            ),
            (
                DeploymentCode::Deadline,
                "deadline-reached",
                "check-approved-source-and-retain-cache",
            ),
            (
                DeploymentCode::Cancelled,
                "owner-cancelled",
                "refresh-status-before-resuming",
            ),
        ];
        for (i, (code, label, next)) in cases.into_iter().enumerate() {
            let (job, _) = jobs.begin("cuda13", 897).unwrap();
            assert!(jobs.diagnostic().is_none());
            let error = code
                .error("synthetic-private-grant-and-address")
                .context("synthetic-private-path");
            let observed = DeploymentCode::observed(&error, DeploymentCode::AcquireFailed);
            let expected =
                json!({"job_id":i+1,"stage":"acquisition","code":label,"next_step":next});
            assert_eq!(
                job.fail("failed", "acquisition", observed)["failure"],
                expected
            );
            assert_eq!(jobs.diagnostic(), Some(expected.clone()));
            assert!(!expected.to_string().contains("private"));
        }
        let (job, _) = jobs.begin("cuda13", 1).unwrap();
        assert!(job.finalize());
        drop(job);
        assert_eq!(jobs.diagnostic().unwrap()["stage"], "installation");
        assert_eq!(jobs.diagnostic().unwrap()["code"], "request-interrupted");
        let (job, _) = jobs.begin("cpu", 1).unwrap();
        assert!(jobs.diagnostic().is_none());
        job.finish("complete", Some(json!({"verified":true})));
        assert!(jobs.diagnostic().is_none());
        let raw = anyhow::anyhow!("peer declined this request at synthetic-private-address");
        assert_eq!(
            DeploymentCode::observed(&raw, DeploymentCode::AcquireFailed),
            DeploymentCode::AcquireFailed
        );
        let full = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert_eq!(
            DeploymentCode::observed(&full, DeploymentCode::AcquireFailed),
            DeploymentCode::Storage
        );
    }

    #[test]
    fn strict_gui_install_requests_and_sanitized_progress() {
        assert!(
            serde_json::from_str::<InstallRequest>(
                r#"{"backend":"cpu","generation":1,"owner_confirmed":true}"#
            )
            .is_ok()
        );
        for raw in [
            r#"{"backend":"cpu","generation":1}"#,
            r#"{"backend":"cpu","generation":1,"owner_confirmed":true,"relay":true}"#,
            r#"{"backend":"cpu","generation":1,"owner_confirmed":true,"directory":"external"}"#,
            r#"{"backend":"cpu","generation":1,"generation":2,"owner_confirmed":true}"#,
        ] {
            assert!(serde_json::from_str::<InstallRequest>(raw).is_err());
        }
        let safe = public_transfer(
            &json!({"peer_bytes":10,"sources":[{"node_id":"private-node","sampled_route_bytes":{"direct":10}}],"path":"private-path","status":"private-ticket"}),
        );
        assert_eq!(safe["peer_bytes"], 10);
        assert_eq!(safe["sampled_route_bytes"]["direct"], 10);
        assert!(!safe.to_string().contains("private"));
    }
}
