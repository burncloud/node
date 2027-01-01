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
#[derive(Clone)]
pub(super) struct Jobs(Arc<Mutex<JobState>>);

impl Default for Jobs {
    fn default() -> Self {
        let mut random = [0_u8; 16];
        let instance = getrandom::fill(&mut random)
            .ok()
            .map(|_| hex::encode(random));
        Self(Arc::new(Mutex::new(JobState {
            instance,
            ..JobState::default()
        })))
    }
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentGuard {
    schema: u8,
    instance_id: String,
    previous_job_id: u32,
}

#[derive(Default)]
struct JobState {
    instance: Option<String>,
    accepted_from: Option<u32>,
    serial: u32,
    active: bool,
    source_registration_active: bool,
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

enum Start {
    New(Job, watch::Receiver<bool>),
    Existing(Value, bool),
    Conflict,
}

impl JobState {
    fn guard_matches(&self, guard: &IntentGuard) -> bool {
        guard.schema == 1 && self.instance.as_deref() == Some(&guard.instance_id)
    }

    fn public(&self) -> Value {
        let mut value = if self.status.is_null() {
            json!({"phase":"idle"})
        } else {
            self.status.clone()
        };
        value["source_registration_active"] = json!(self.source_registration_active);
        value["owner_intent_guard"] = self.instance.as_ref().map_or(
            Value::Null,
            |id| json!({"schema":1,"instance_id":id,"previous_job_id":self.serial}),
        );
        value
    }
}

impl Jobs {
    fn lock(&self) -> MutexGuard<'_, JobState> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// This is a local process/confirmation freshness guard, not a remote
    /// account credential. A repeated exact intent returns the original job
    /// without creating a second transfer, even after a terminal result.
    fn start_or_join(&self, backend: &str, generation: u64, guard: &IntentGuard) -> Start {
        let mut state = self.lock();
        if !state.guard_matches(guard) {
            return Start::Conflict;
        }
        if state.accepted_from == Some(guard.previous_job_id)
            && guard.previous_job_id.checked_add(1) == Some(state.serial)
        {
            if state.status["backend"] != backend || state.status["generation"] != generation {
                return Start::Conflict;
            }
            let mut receipt = state.public();
            receipt["existing_job"] = json!(true);
            return Start::Existing(receipt, state.active);
        }
        if state.active || state.source_registration_active || guard.previous_job_id != state.serial
        {
            return Start::Conflict;
        }
        let Some(id) = state.serial.checked_add(1) else {
            return Start::Conflict;
        };
        let (send, recv) = watch::channel(false);
        state.accepted_from = Some(guard.previous_job_id);
        state.serial = id;
        state.active = true;
        state.cancel = Some(send);
        state.failure = None;
        state.status = json!({"phase":"acquiring","stage":"preflight","job_id":id,"backend":backend,"generation":generation});
        Start::New(
            Job {
                jobs: self.clone(),
                id,
                complete: false,
            },
            recv,
        )
    }

    fn snapshot(&self) -> Value {
        self.lock().public()
    }

    #[cfg(test)]
    fn fresh_guard(&self) -> IntentGuard {
        serde_json::from_value(self.snapshot()["owner_intent_guard"].clone()).unwrap()
    }

    #[cfg(test)]
    fn begin(&self, backend: &str, generation: u64) -> Option<(Job, watch::Receiver<bool>)> {
        match self.start_or_join(backend, generation, &self.fresh_guard()) {
            Start::New(job, recv) => Some((job, recv)),
            _ => None,
        }
    }

    /// Source registration is an explicit local action separate from an
    /// active installation. Serialize the bounded registry commit against
    /// starting a browser install, and require the owner to cancel/wait first.
    pub(super) fn register_when_idle<T>(
        &self,
        register: impl FnOnce() -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        {
            let mut state = self.lock();
            anyhow::ensure!(
                !state.active && !state.source_registration_active,
                "wait for or cancel the active engine installation or registration"
            );
            state.source_registration_active = true;
        }
        // Do not hold the synchronous shared lock through filesystem I/O.
        // The owned flag is released on success, error or unwind; a second
        // registration/new install cannot enter during this local commit.
        let _registration = SourceRegistration(self);
        register()
    }

    pub(super) fn diagnostic(&self) -> Option<Value> {
        self.lock().failure.map(FailureReceipt::public)
    }

    fn cancel_confirmed(&self, id: u32, guard: &IntentGuard) -> bool {
        let mut state = self.lock();
        if !state.guard_matches(guard)
            || guard.previous_job_id != id
            || !state.active
            || state.serial != id
            || state.status["phase"] != "acquiring"
        {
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

    #[cfg(test)]
    fn cancel(&self, id: u32) -> bool {
        self.cancel_confirmed(id, &self.fresh_guard())
    }
}

struct SourceRegistration<'a>(&'a Jobs);
impl Drop for SourceRegistration<'_> {
    fn drop(&mut self) {
        self.0.lock().source_registration_active = false;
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
        state.public()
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
    owner_intent_guard: IntentGuard,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelRequest {
    job_id: u32,
    owner_confirmed: bool,
    owner_intent_guard: IntentGuard,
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
    if !request.owner_confirmed
        || !jobs.cancel_confirmed(request.job_id, &request.owner_intent_guard)
    {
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
    let (job, mut cancelled) = match jobs.start_or_join(
        &request.backend,
        request.generation,
        &request.owner_intent_guard,
    ) {
        Start::New(job, cancelled) => (job, cancelled),
        Start::Existing(receipt, active) => {
            return (
                if active {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                },
                Json(receipt),
            )
                .into_response();
        }
        Start::Conflict => return refusal(StatusCode::CONFLICT),
    };
    // New installs (not idempotent receipt replays) share the same local
    // deployment boundary as starter weights. Hold it before preflight and
    // through acquisition and even detached blocking finalization.
    let deployment = match app.engine.admission().begin_local_deployment() {
        Ok(guard) => guard,
        Err(error) => {
            let code = if error
                .downcast_ref::<crate::admission::LocalDeploymentBusy>()
                .is_some()
            {
                DeploymentCode::SharedActive
            } else {
                DeploymentCode::LocalSetup
            };
            return (
                StatusCode::CONFLICT,
                Json(job.fail("failed", "preflight", code)),
            )
                .into_response();
        }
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
    match tokio::task::spawn_blocking(move || {
        let _deployment = deployment;
        match plan.finish(archives) {
            Ok(receipt) => job.finish("complete", Some(receipt)),
            Err(error) => job.fail(
                "failed",
                "installation",
                DeploymentCode::observed(&error, DeploymentCode::InstallFailed),
            ),
        }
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

    #[tokio::test]
    async fn deployment_gate_survives_blocking_install_finalization() {
        let jobs = Jobs::default();
        let gate = crate::admission::Admission::new(1);
        let (job, _) = jobs.begin("cpu", 1).unwrap();
        let deployment = gate.begin_local_deployment().unwrap();
        assert!(job.begin_acquisition());
        assert!(job.finalize());
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let task = tokio::task::spawn_blocking(move || {
            let _deployment = deployment;
            ready_tx.send(()).unwrap();
            finish_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            job.finish("complete", None)
        });
        ready_rx.await.unwrap();
        assert!(gate.begin_shared_activation().is_err());
        assert_eq!(gate.snapshot().local_deployment_jobs(), 1);
        finish_tx.send(()).unwrap();
        assert_eq!(task.await.unwrap()["phase"], "complete");
        assert_eq!(gate.snapshot().local_deployment_jobs(), 0);
        assert!(!gate.snapshot().accepting_shared_work);
    }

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
    fn source_registration_and_new_install_are_mutually_exclusive() -> anyhow::Result<()> {
        let jobs = Jobs::default();
        let (job, _) = jobs.begin("cuda13", 1).unwrap();
        assert!(
            jobs.register_when_idle::<()>(|| panic!("registration ran during install"))
                .is_err()
        );
        assert!(job.begin_acquisition());
        assert!(
            jobs.register_when_idle::<()>(|| panic!("registration ran during acquisition"))
                .is_err()
        );
        assert!(job.finalize());
        assert!(
            jobs.register_when_idle::<()>(|| panic!("registration ran during finalization"))
                .is_err()
        );
        job.finish("complete", None);
        let credential_free = jobs.register_when_idle(|| {
            assert_eq!(jobs.snapshot()["source_registration_active"], true);
            assert!(jobs.begin("cpu", 2).is_none());
            assert!(
                jobs.register_when_idle::<()>(|| panic!("competing registration ran"))
                    .is_err()
            );
            Ok(3_u64)
        })?;
        assert_eq!(credential_free, 3);
        assert_eq!(jobs.snapshot()["source_registration_active"], false);
        assert!(
            jobs.register_when_idle::<()>(|| anyhow::bail!("synthetic write failure"))
                .is_err()
        );
        let (job, _) = jobs.begin("cpu", 2).unwrap();
        drop(job);
        assert!(jobs.register_when_idle(|| Ok(())).is_ok());
        Ok(())
    }

    #[test]
    fn same_local_intent_replays_original_job_and_never_restarts_after_restart() {
        let jobs = Jobs::default();
        let first = jobs.fresh_guard();
        let Start::New(job, _receiver) = jobs.start_or_join("cuda13", 1, &first) else {
            panic!("new job")
        };
        let Start::Existing(duplicate, true) = jobs.start_or_join("cuda13", 1, &first) else {
            panic!("active duplicate")
        };
        assert_eq!(duplicate["job_id"], 1);
        assert_eq!(duplicate["existing_job"], true);
        assert!(matches!(
            jobs.start_or_join("cpu", 1, &first),
            Start::Conflict
        ));
        assert!(matches!(
            jobs.start_or_join("cuda13", 2, &first),
            Start::Conflict
        ));
        assert!(matches!(
            jobs.start_or_join("cuda13", 1, &jobs.fresh_guard()),
            Start::Conflict
        ));
        assert!(!jobs.cancel_confirmed(1, &first));
        let current = jobs.fresh_guard();
        assert!(!Jobs::default().cancel_confirmed(1, &current));
        assert!(jobs.cancel_confirmed(1, &current));
        job.fail("cancelled", "acquisition", DeploymentCode::Cancelled);
        let Start::Existing(done, false) = jobs.start_or_join("cuda13", 1, &first) else {
            panic!("terminal replay")
        };
        assert_eq!(done["phase"], "cancelled");
        assert_eq!(done["job_id"], 1);
        assert!(matches!(
            Jobs::default().start_or_join("cuda13", 1, &first),
            Start::Conflict
        ));
        let fresh = jobs.fresh_guard();
        let Start::New(next, _) = jobs.start_or_join("cuda13", 1, &fresh) else {
            panic!("explicit retry")
        };
        assert_eq!(next.id, 2);
        assert!(matches!(
            jobs.start_or_join("cuda13", 1, &first),
            Start::Conflict
        ));
        drop(next);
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
                DeploymentCode::SourcesExhausted,
                "source-exhausted",
                "check-approved-source-and-retain-cache",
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
                DeploymentCode::CacheUnsafe,
                "cache-entry-refused",
                "check-local-cache-path-and-retain-files",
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
                r#"{"backend":"cpu","generation":1,"owner_confirmed":true,"owner_intent_guard":{"schema":1,"instance_id":"fixture","previous_job_id":0}}"#
            )
            .is_ok()
        );
        for raw in [
            r#"{"backend":"cpu","generation":1}"#,
            r#"{"backend":"cpu","generation":1,"owner_confirmed":true,"owner_intent_guard":{"schema":1,"instance_id":"fixture","previous_job_id":0},"relay":true}"#,
            r#"{"backend":"cpu","generation":1,"owner_confirmed":true,"owner_intent_guard":{"schema":1,"instance_id":"fixture","previous_job_id":0},"directory":"external"}"#,
            r#"{"backend":"cpu","generation":1,"generation":2,"owner_confirmed":true,"owner_intent_guard":{"schema":1,"instance_id":"fixture","previous_job_id":0}}"#,
            r#"{"backend":"cpu","generation":1,"owner_confirmed":true}"#,
            r#"{"backend":"cpu","generation":1,"owner_confirmed":true,"owner_intent_guard":{"schema":1,"instance_id":"fixture","previous_job_id":0,"account":"never-accepted"}}"#,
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
    #[test]
    fn archive_progress_exposes_only_consistent_verified_stall_and_handoff_counters() {
        let mut raw = json!({"total":40,"completed":14,"peer_bytes":10,"origin_bytes":0,"reused_bytes":4,
            "elapsed_ms":60000,"speed_bps":0,"peers":1,"status":"downloading verified pieces",
            "serial_source_handoffs":1,"last_serial_handoff_ms":30000,
            "sources":[{"node_id":"private-node","sampled_route_bytes":{"direct":10}}],
            "verified_route_health":{"observed_elapsed_ms":60000,"recent_window_ms":60000,
                "peer_bytes":10,"recent_peer_bytes":10,"overall_bps":0,"recent_bps":0,
                "first_verified_ms":1000,"last_verified_ms":1000,"current_gap_ms":59000,"max_gap_ms":59000,
                "recent_sampled_route_bytes":{"direct":10,"relay":0,"unknown":0,"address":"private-route"},
                "private":"private-ticket"}});
        let valid = public_transfer(&raw);
        assert_eq!(valid["status"], "downloading verified pieces");
        assert_eq!(valid["serial_source_handoffs"], 1);
        assert_eq!(valid["verified_route_health"]["current_gap_ms"], 59000);
        assert!(!valid.to_string().contains("private"));
        raw["verified_route_health"]["recent_bps"] = json!(1);
        assert!(public_transfer(&raw)["verified_route_health"].is_null());
        raw["verified_route_health"]["recent_bps"] = json!(0);
        raw["verified_route_health"]["recent_sampled_route_bytes"]["direct"] = json!(11);
        assert!(public_transfer(&raw)["verified_route_health"].is_null());
        raw["verified_route_health"]["recent_sampled_route_bytes"]["direct"] = json!(10);
        raw["origin_bytes"] = json!(1);
        assert!(public_transfer(&raw)["verified_route_health"].is_null());
        raw["origin_bytes"] = json!(0);
        raw["last_serial_handoff_ms"] = json!(60001);
        assert!(public_transfer(&raw)["serial_source_handoffs"].is_null());
        raw["status"] = json!("private-src");
        assert!(public_transfer(&raw)["status"].is_null());
    }
}
