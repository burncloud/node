//! One owner-confirmed request owns an installation. No background download,
//! process launch or service switch is created by closing the browser.
use super::{App, allow_engine_source_registration};
use crate::external_engine::install::{prepare_browser_install, public_transfer};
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
        state.status =
            json!({"phase":"acquiring","job_id":id,"backend":backend,"generation":generation});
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
        true
    }

    fn finish(mut self, phase: &str, receipt: Option<Value>) -> Value {
        let mut state = self.jobs.lock();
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
    let Ok(plan) = prepare_browser_install(&request.backend, request.generation) else {
        return refusal(StatusCode::BAD_REQUEST);
    };
    let Some((job, mut cancelled)) = jobs.begin(&request.backend, request.generation) else {
        return refusal(StatusCode::CONFLICT);
    };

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
        Some(Ok(Err(_))) => return Json(job.finish("failed", None)).into_response(),
        Some(Err(_)) => return Json(job.finish("timed_out", None)).into_response(),
        None => return Json(job.finish("cancelled", None)).into_response(),
    };
    if !job.finalize() {
        return Json(job.finish("cancelled", None)).into_response();
    }
    // Fixed catalog archives only, atomic local staging and verification.
    // The request cannot cancel finalization or admit a competing install.
    // Even an abandoned request retains the guard inside this blocking task.
    match tokio::task::spawn_blocking(move || match plan.finish(archives) {
        Ok(receipt) => job.finish("complete", Some(receipt)),
        Err(_) => job.finish("failed", None),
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
        assert!(jobs.begin("cpu", 2).is_none());
        assert!(!jobs.cancel(2));
        assert!(jobs.cancel(1));
        assert!(*recv.borrow());
        assert!(!job.finalize());
        assert!(!jobs.cancel(1));
        assert_eq!(job.finish("cancelled", None)["phase"], "cancelled");
        let (job, _) = jobs.begin("cpu", 2).unwrap();
        assert!(job.finalize());
        assert!(!jobs.cancel(2));
        assert!(jobs.begin("cpu", 2).is_none());
        assert_eq!(
            job.finish("complete", Some(json!({"verified":true})))["receipt"]["verified"],
            true
        );
        let (job, _) = jobs.begin("cpu", 3).unwrap();
        drop(job);
        assert_eq!(jobs.snapshot()["phase"], "interrupted");
        assert!(jobs.begin("cpu", 3).is_some());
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
