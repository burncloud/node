//! One bounded Rust worker owns explicitly authenticated external llama-server processes.
use crate::{
    admission::{Admission, LocalDeploymentJob, SharedClosed, Ticket},
    diagnostics::EngineStartFailure,
    external_engine::{ExternalProcess, VerifiedBundle},
    options::{Options, keep_alive},
    prompt,
    store::Model,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::Digest;
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::sync::mpsc::{Receiver, Sender, channel};

pub enum Event {
    Text(String),
    Done(Value),
    Error(anyhow::Error),
}
pub type Output = Receiver<Event>;

#[derive(Debug)]
pub(crate) struct SharedExecutionUnavailable;
impl std::fmt::Display for SharedExecutionUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("shared Worker execution unavailable; prior result is unknown")
    }
}
impl std::error::Error for SharedExecutionUnavailable {}

pub(crate) const SHARED_EXECUTION_UNAVAILABLE_CODE: &str = "worker_execution_unavailable";

fn terminal_error(error: anyhow::Error, shared: Option<SharedJob>) -> anyhow::Error {
    if shared.is_some_and(|job| job.ready) {
        if error.is::<InputRejected>() || error.is::<SharedClosed>() {
            error
        } else {
            SharedExecutionUnavailable.into()
        }
    } else {
        anyhow::anyhow!("{error:#}")
    }
}
/// Local validation rejected input before decode. The verified child and
/// shared consent are unaffected; the request itself still fails.
#[derive(Debug)]
struct InputRejected(&'static str);
impl std::fmt::Display for InputRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for InputRejected {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedResidency {
    name: String,
    digest: String,
    epoch: u64,
    gpu_layers: Option<(u32, u32)>,
    context: u32,
    threads: i32,
    batch: u32,
    requested_gpu: i32,
}
#[derive(Default)]
struct CacheState {
    models: Vec<Value>,
    verified: Vec<VerifiedResidency>,
}
type Snapshot = Arc<Mutex<CacheState>>;

#[derive(Clone, Copy)]
struct SharedJob {
    epoch: u64,
    ready: bool,
    embedding_input_cap: Option<u64>,
}

// Local owner observation only: successful engine terminals, not customer
// delivery, independent attestation, billing or payment. This is process
// local, excludes all warmups/local work, and resets on engine restart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SharedUsageTotals {
    chat_completed_jobs: u64,
    chat_input_tokens: u64,
    chat_output_tokens: u64,
    embedding_completed_jobs: u64,
    embedding_input_tokens: u64,
}
const SHARED_USAGE_SCOPE: &str =
    "process-local completed owner-shared engine jobs; not proof of delivery, billing, or payment";
impl SharedUsageTotals {
    fn observe(&mut self, shared: SharedJob, embed: bool, metrics: &Value) -> Result<()> {
        if !shared.ready {
            return Ok(());
        }
        let input = metrics["prompt_eval_count"]
            .as_u64()
            .filter(|n| *n > 0)
            .context("invalid shared terminal input token count")?;
        let add = |a: u64, b: u64| a.checked_add(b).context("shared usage counter overflow");
        let mut next = self.clone();
        if embed {
            ensure!(
                shared.embedding_input_cap.is_some_and(|cap| input <= cap),
                "invalid shared embedding terminal token count"
            );
            ensure!(
                metrics["eval_count"].is_null(),
                "unexpected shared embedding output tokens"
            );
            next.embedding_completed_jobs = add(self.embedding_completed_jobs, 1)?;
            next.embedding_input_tokens = add(self.embedding_input_tokens, input)?;
        } else {
            ensure!(
                shared.embedding_input_cap.is_none(),
                "invalid shared chat job modality"
            );
            let output = metrics["eval_count"]
                .as_u64()
                .context("invalid shared terminal output token count")?;
            let _ = add(input, output)?;
            next.chat_completed_jobs = add(self.chat_completed_jobs, 1)?;
            next.chat_input_tokens = add(self.chat_input_tokens, input)?;
            next.chat_output_tokens = add(self.chat_output_tokens, output)?;
        }
        *self = next;
        Ok(())
    }
    fn snapshot(&self) -> Value {
        json!({"schema":1,"available":true,"scope":SHARED_USAGE_SCOPE,"reset_on_restart":true,
            "chat":{"completed_jobs":self.chat_completed_jobs,"input_tokens":self.chat_input_tokens,
                "output_tokens":self.chat_output_tokens},
            "embedding":{"completed_jobs":self.embedding_completed_jobs,"input_tokens":self.embedding_input_tokens}})
    }
}

struct Job {
    model: Model,
    path: PathBuf,
    body: Value,
    options: Options,
    gpu_offload_supported: bool,
    embed: bool,
    idle: Option<Duration>,
    tx: Sender<Event>,
    start: Instant,
    ticket: Option<Ticket>,
    // The actual inference job owns this guard through queue, preload,
    // smoke and terminal cleanup, even if its HTTP client disconnects.
    _local_deployment: Option<LocalDeploymentJob>,
    shared: Option<SharedJob>,
    verified_hold: Option<Arc<std::fs::File>>,
}
struct Resident {
    process: ExternalProcess,
    name: String,
    digest: String,
    gpu: i32,
    context: u32,
    threads: i32,
    batch: u32,
    embedding: bool,
    expires: Option<Instant>,
    verified_epoch: Option<u64>,
    info: Value,
    // Keep Windows verified weight hold until the owned child has stopped.
    _verified_hold: Option<Arc<std::fs::File>>,
}
impl Resident {
    fn matches(&self, j: &Job) -> bool {
        self.digest == j.model.digest
            && self.gpu == j.options.num_gpu
            && self.context == j.options.num_ctx
            && self.threads == j.options.num_thread
            && self.batch == j.options.num_batch
            && self.embedding == (j.embed || prompt::embedding_only(&j.model))
    }
    fn stop(self, runtime: &tokio::runtime::Runtime) {
        let Resident {
            process,
            _verified_hold,
            ..
        } = self;
        let _ = runtime.block_on(process.stop());
        drop(_verified_hold);
    }
}
/// Slots are ordered least-recently used first. Every resident owns its child.
struct Cache {
    entries: Vec<Resident>,
    limit: usize,
    snapshot: Snapshot,
    gate: Admission,
    startup_attempts: u32,
    startup_failure: Arc<Mutex<Option<EngineStartFailure>>>,
}
impl Cache {
    fn publish(&self) {
        *self.snapshot.lock().unwrap() = CacheState {
            models: self.entries.iter().rev().map(|r| r.info.clone()).collect(),
            verified: self
                .entries
                .iter()
                .filter_map(|r| {
                    r.verified_epoch.map(|epoch| VerifiedResidency {
                        name: r.name.clone(),
                        digest: r.digest.clone(),
                        epoch,
                        gpu_layers: r.process.gpu_layers(),
                        context: r.context,
                        threads: r.threads,
                        batch: r.batch,
                        requested_gpu: r.gpu,
                    })
                })
                .collect(),
        };
    }
    fn stop_at(&mut self, runtime: &tokio::runtime::Runtime, index: usize) {
        let resident = self.entries.remove(index);
        // Lose intake eligibility before blocking on child shutdown. An old
        // mapping must not revoke a newer activation epoch.
        if let Some(epoch) = resident.verified_epoch {
            self.gate.revoke_shared_epoch(epoch);
        }
        resident.stop(runtime);
    }
    fn remove_where(
        &mut self,
        runtime: &tokio::runtime::Runtime,
        mut remove: impl FnMut(&mut Resident) -> bool,
    ) {
        let mut i = 0;
        while i < self.entries.len() {
            if remove(&mut self.entries[i]) {
                self.stop_at(runtime, i);
            } else {
                i += 1;
            }
        }
    }
    fn expire(&mut self, runtime: &tokio::runtime::Runtime) -> Duration {
        let now = Instant::now();
        self.remove_where(runtime, |r| {
            r.expires.is_some_and(|t| t <= now) || !r.process.alive()
        });
        self.publish();
        // Poll child liveness while idle; never retain stale readiness for hours.
        self.entries
            .iter()
            .filter_map(|r| r.expires)
            .min()
            .map_or(Duration::from_secs(1), |t| {
                t.saturating_duration_since(now).min(Duration::from_secs(1))
            })
    }
    fn finish(&mut self, runtime: &tokio::runtime::Runtime, j: &Job, ok: bool) {
        if !ok || j.idle == Some(Duration::ZERO) {
            self.remove_where(runtime, |r| r.name == j.model.name);
        } else if let Some(r) = self.entries.last_mut().filter(|r| r.name == j.model.name) {
            r.expires = j.idle.map(|d| Instant::now() + d);
            r.info = report(j, r.process.gpu_layers());
        }
        self.publish();
    }
    fn has_verified_mapping(&mut self, j: &Job, epoch: u64) -> bool {
        self.entries.iter_mut().any(|r| {
            r.name == j.model.name
                && r.matches(j)
                && r.verified_epoch == Some(epoch)
                && r.process.alive()
        })
    }
    fn activate(
        &mut self,
        runtime: &tokio::runtime::Runtime,
        bundle: &VerifiedBundle,
        j: &Job,
    ) -> Result<&mut ExternalProcess> {
        if matches!(j.shared, Some(SharedJob { ready: false, .. })) {
            self.remove_where(runtime, |r| r.digest == j.model.digest);
            self.publish();
        }
        if let Some(SharedJob {
            epoch, ready: true, ..
        }) = j.shared
        {
            ensure!(self.has_verified_mapping(j, epoch), SharedClosed);
        }
        self.remove_where(runtime, |r| {
            !r.process.alive() || (r.name == j.model.name && !r.matches(j))
        });
        let entry = if let Some(pos) = self.entries.iter().position(|r| r.matches(j)) {
            let mut hit = self.entries.remove(pos);
            if hit.name != j.model.name {
                // A local alias can reuse the same underlying weights, but
                // never inherit the previous alias's verified owner mapping.
                if let Some(epoch) = hit.verified_epoch.take() {
                    self.gate.revoke_shared_epoch(epoch);
                }
            }
            hit.name.clone_from(&j.model.name);
            hit.info = report(j, hit.process.gpu_layers());
            hit
        } else {
            ensure!(j.path.is_file(), "model file is missing");
            if self.entries.len() >= self.limit {
                self.stop_at(runtime, 0);
            }
            self.publish();
            let embedding = j.embed || prompt::embedding_only(&j.model);
            let key = format!(
                "{}.pooling_type",
                j.model.details["family"].as_str().unwrap_or_default()
            );
            let pooling = match j.model.model_info[&key].as_i64() {
                Some(2) => "cls",
                Some(3) => "last",
                _ => "mean",
            };
            self.startup_attempts = self
                .startup_attempts
                .checked_add(1)
                .context("local engine start counter exhausted")?;
            let result = runtime.block_on(ExternalProcess::start_options(
                bundle,
                &j.path,
                embedding,
                j.options.num_thread as u32,
                j.options.num_ctx,
                j.options.num_batch,
                pooling,
                j.options.num_gpu,
            ));
            let process = match result {
                Ok(process) => {
                    *self.startup_failure.lock().unwrap() = None;
                    process
                }
                Err(err) => {
                    *self.startup_failure.lock().unwrap() =
                        Some(EngineStartFailure::observed(self.startup_attempts, &err));
                    return Err(err);
                }
            };
            let info = report(j, process.gpu_layers());
            Resident {
                process,
                name: j.model.name.clone(),
                digest: j.model.digest.clone(),
                gpu: j.options.num_gpu,
                context: j.options.num_ctx,
                threads: j.options.num_thread,
                batch: j.options.num_batch,
                embedding,
                expires: None,
                verified_epoch: j.shared.and_then(|s| (!s.ready).then_some(s.epoch)),
                info,
                _verified_hold: j.verified_hold.clone(),
            }
        };
        self.entries.push(entry);
        self.publish();
        Ok(&mut self
            .entries
            .last_mut()
            .context("model unavailable")?
            .process)
    }
    fn shutdown(&mut self, runtime: &tokio::runtime::Runtime) {
        self.remove_where(runtime, |_| true);
        self.publish();
    }
}

fn limit(key: &str, default: usize, max: usize) -> Result<usize> {
    let Ok(s) = crate::config::var(key) else {
        return Ok(default);
    };
    let n = s.parse().with_context(|| format!("invalid {key}"))?;
    ensure!((1..=max).contains(&n), "{key} must be between 1 and {max}");
    Ok(n)
}

struct WorkerControl {
    shutdown: Arc<AtomicBool>,
    join: Mutex<Option<std::thread::JoinHandle<()>>>,
}
impl Drop for WorkerControl {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(join) = self.join.get_mut().unwrap().take() {
            let _ = join.join();
        }
    }
}
#[derive(Clone)]
pub struct Engine {
    queue: SyncSender<Job>,
    snapshot: Snapshot,
    gpu_offload_supported: bool,
    available: bool,
    backend: Option<&'static str>,
    engine_executable_sha256: Option<String>,
    admission: Admission,
    shared_usage: Arc<Mutex<SharedUsageTotals>>,
    startup_failure: Arc<Mutex<Option<EngineStartFailure>>>,
    control: Arc<WorkerControl>,
}
impl Engine {
    pub fn new() -> Result<Self> {
        Self::with_bundle(VerifiedBundle::configured()?)
    }

    pub(crate) fn with_bundle(bundle: Option<VerifiedBundle>) -> Result<Self> {
        let available = bundle.is_some();
        let backend = bundle.as_ref().map(VerifiedBundle::backend_label);
        let engine_executable_sha256 = bundle
            .as_ref()
            .map(VerifiedBundle::executable_sha256)
            .transpose()?;
        if let Some(engine) = &bundle {
            engine.prepare_process()?;
        }
        let gpu_offload_supported = bundle
            .as_ref()
            .map(VerifiedBundle::probe_gpu)
            .transpose()?
            .unwrap_or(false);
        let slots = limit("BURNCLOUD_MAX_LOADED_MODELS", 1, 32)?;
        let capacity = limit("BURNCLOUD_MAX_QUEUE", 16, 256)?;
        let admission = Admission::new(capacity);
        let (queue, requests) = mpsc::sync_channel::<Job>(capacity);
        let snapshot = Snapshot::default();
        let info = snapshot.clone();
        let worker_gate = admission.clone();
        let shared_usage = Arc::new(Mutex::new(SharedUsageTotals::default()));
        let worker_usage = shared_usage.clone();
        let startup_failure = Arc::new(Mutex::new(None));
        let worker_startup_failure = startup_failure.clone();
        let shutdown = Arc::new(AtomicBool::new(false));
        let signal = shutdown.clone();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let join = std::thread::Builder::new()
            .name("burncloud-external-inference".into())
            .spawn(move || {
                let mut cache = Cache {
                    entries: Vec::new(),
                    limit: slots,
                    snapshot: info,
                    gate: worker_gate.clone(),
                    startup_attempts: 0,
                    startup_failure: worker_startup_failure,
                };
                while !signal.load(Ordering::Acquire) {
                    let wait = cache.expire(&runtime);
                    let mut req = match requests.recv_timeout(wait) {
                        Ok(job) => job,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    if req.tx.is_closed() || signal.load(Ordering::Acquire) {
                        continue;
                    }
                    if let Some(ticket) = &mut req.ticket {
                        ticket.start();
                    }
                    let result = if let Some(SharedJob {
                        epoch, ready: true, ..
                    }) = req.shared
                        && !cache.has_verified_mapping(&req, epoch)
                    {
                        worker_gate.revoke_shared_epoch(epoch);
                        Err(SharedClosed.into())
                    } else {
                        let result = process(&runtime, bundle.as_ref(), &mut cache, &req).and_then(
                            |metrics| {
                                if let Some(shared) = req.shared
                                    && shared.ready
                                {
                                    worker_usage
                                        .lock()
                                        .map_err(|_| {
                                            anyhow::anyhow!("shared usage observation unavailable")
                                        })?
                                        .observe(shared, req.embed, &metrics)?;
                                }
                                Ok(metrics)
                            },
                        );
                        let input_rejected = result
                            .as_ref()
                            .err()
                            .is_some_and(|err| err.is::<InputRejected>());
                        cache.finish(&runtime, &req, result.is_ok() || input_rejected);
                        if result.is_err()
                            && !input_rejected
                            && let Some(shared) = req.shared
                        {
                            worker_gate.revoke_shared_epoch(shared.epoch);
                        }
                        result
                    };
                    if let Some(ticket) = &mut req.ticket {
                        ticket.finish(result.is_ok());
                    }
                    let last = match result {
                        Ok(mut metrics) => {
                            metrics["total_duration"] = json!(nanos(req.start));
                            Event::Done(metrics)
                        }
                        Err(e) => Event::Error(terminal_error(e, req.shared)),
                    };
                    let _ = post(&req.tx, last);
                }
                cache.shutdown(&runtime);
            })?;
        Ok(Self {
            queue,
            snapshot,
            gpu_offload_supported,
            available,
            backend,
            engine_executable_sha256,
            admission,
            shared_usage,
            startup_failure,
            control: Arc::new(WorkerControl {
                shutdown,
                join: Mutex::new(Some(join)),
            }),
        })
    }

    pub(crate) fn startup_failure(&self) -> Option<EngineStartFailure> {
        *self.startup_failure.lock().unwrap()
    }

    pub fn descriptor(&self) -> Value {
        self.backend.map_or(Value::Null, |backend| {
            json!({
                "kind":"official-llama.cpp", "tag":"b13799", "backend":backend,
                "bundle_verified":true, "gpu_device_enumerated":self.gpu_offload_supported,
                "executable_sha256":self.engine_executable_sha256
            })
        })
    }
    pub fn available(&self) -> bool {
        self.available
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.control.shutdown.store(true, Ordering::Release);
        let join = self.control.join.lock().unwrap().take();
        if let Some(join) = join {
            tokio::task::spawn_blocking(move || {
                join.join()
                    .map_err(|_| anyhow::anyhow!("external engine worker shutdown failed"))
            })
            .await??;
        }
        Ok(())
    }
    /// Backend-reported startup capability, not a measurement of GPU layers or VRAM.
    pub fn supports_gpu_offload(&self) -> bool {
        self.gpu_offload_supported
    }

    pub fn admission(&self) -> &Admission {
        &self.admission
    }

    pub fn shared_usage_observation(&self) -> Value {
        match self.shared_usage.lock() {
            Ok(totals) => totals.snapshot(),
            Err(_) => {
                json!({"schema":1,"available":false,"scope":SHARED_USAGE_SCOPE,"reset_on_restart":true})
            }
        }
    }

    pub fn ps(&self) -> Vec<Value> {
        self.snapshot.lock().unwrap().models.clone()
    }

    pub fn verified_resident(&self, model: &Model, epoch: u64) -> bool {
        self.snapshot
            .lock()
            .unwrap()
            .verified
            .iter()
            .any(|r| r.name == model.name && r.digest == model.digest && r.epoch == epoch)
    }

    /// Readiness evidence from the exact warmed resident epoch. This is the
    /// official loader's confirmed full-layer offload, not a physical VRAM
    /// measurement. A device probe alone is insufficient.
    pub(crate) fn verified_full_gpu_resident(&self, model: &Model, epoch: u64) -> bool {
        self.snapshot.lock().unwrap().verified.iter().any(|r| {
            r.name == model.name
                && r.digest == model.digest
                && r.epoch == epoch
                && full_gpu_layers(r.gpu_layers)
        })
    }

    /// Technical serving identity bound to the actual verified resident.
    /// No raw owner prompt, template override, local path, ticket or key is
    /// exposed. GGUF byte identity pins the embedded tokenizer/default template.
    /// This observation is not an independent physical GPU or price attestation.
    pub(crate) fn verified_serving_profile(&self, model: &Model, epoch: u64) -> Option<Value> {
        let r = self
            .snapshot
            .lock()
            .unwrap()
            .verified
            .iter()
            .find(|r| r.name == model.name && r.digest == model.digest && r.epoch == epoch)?
            .clone();
        let owner_config = json!({"system":model.system,"preset_messages":model.messages,"template":model.template,"parameters":model.parameters});
        let config_hash = format!(
            "sha256:{:x}",
            sha2::Sha256::digest(serde_json::to_vec(&owner_config).ok()?)
        );
        let mut profile = json!({"schema":1,"model":model.name,"weight_sha256":model.digest,"weight_bytes":model.size,
            "quantization":model.details["quantization_level"],"tokenizer_source":"embedded-gguf","tokenizer_binding_sha256":model.digest,
            "template_source":if model.template.is_empty() {"embedded-gguf"} else {"owner-override"},
            "template_binding_sha256":if model.template.is_empty() {model.digest.clone()} else {format!("sha256:{:x}",sha2::Sha256::digest(model.template.as_bytes()))},
            "owner_configuration_sha256":config_hash,"context_length":r.context,"threads":r.threads,"batch":r.batch,
            "gpu_layers_requested":r.requested_gpu,"gpu_layers_observed":r.gpu_layers.map(|(n,_)|n),"total_layers_observed":r.gpu_layers.map(|(_,n)|n),
            "full_gpu_offload_observed":full_gpu_layers(r.gpu_layers),"engine":self.descriptor()});
        if crate::qwen_profile::fixed(&model.digest) {
            // The external reference tokenizer JSON is NOT loaded by the
            // Node. Actual raw tokenizer material is bound by complete
            // verified GGUF SHA; template bytes are separately verified.
            profile["schema"] = json!(2);
            profile["embedded_template_sha256"] =
                json!(crate::qwen_profile::template_digest(&model.model_info)?);
            profile["tokenizer_reference_sha256"] =
                json!(crate::qwen_profile::TOKENIZER_REFERENCE_DIGEST);
            profile["shared_output_token_accounting"] = json!("fixed-qwen-visible-text-v1");
            profile["tokenizer_reference_scope"] =
                json!("independent reference identity, not a Node-loaded file");
        }
        let profile_sha256 = format!(
            "sha256:{:x}",
            sha2::Sha256::digest(serde_json::to_vec(&profile).ok()?)
        );
        Some(
            json!({"profile":profile,"profile_sha256":profile_sha256,"scope":"verified local resident technical identity only; not independent GPU, routing or price attestation"}),
        )
    }

    pub fn submit(&self, model: Model, path: PathBuf, body: Value, embed: bool) -> Result<Output> {
        self.submit_with_consent(model, path, body, embed, None, None)
    }

    pub fn submit_shared(
        &self,
        model: Model,
        path: PathBuf,
        body: Value,
        epoch: u64,
    ) -> Result<Output> {
        self.submit_with_consent(
            model,
            path,
            body,
            false,
            Some(SharedJob {
                epoch,
                ready: true,
                embedding_input_cap: None,
            }),
            None,
        )
    }

    pub fn submit_activation(
        &self,
        model: Model,
        path: PathBuf,
        body: Value,
        epoch: u64,
        verified_hold: Option<Arc<std::fs::File>>,
    ) -> Result<Output> {
        self.submit_with_consent(
            model,
            path,
            body,
            false,
            Some(SharedJob {
                epoch,
                ready: false,
                embedding_input_cap: None,
            }),
            verified_hold,
        )
    }

    /// Explicit shared embedding submission; never fall back to local intake.
    pub fn submit_shared_embedding(
        &self,
        model: Model,
        path: PathBuf,
        body: Value,
        epoch: u64,
        input_cap: u64,
    ) -> Result<Output> {
        self.submit_with_consent(
            model,
            path,
            body,
            true,
            Some(SharedJob {
                epoch,
                ready: true,
                embedding_input_cap: Some(input_cap),
            }),
            None,
        )
    }

    pub fn submit_embedding_activation(
        &self,
        model: Model,
        path: PathBuf,
        body: Value,
        epoch: u64,
        input_cap: u64,
        verified_hold: Option<Arc<std::fs::File>>,
    ) -> Result<Output> {
        self.submit_with_consent(
            model,
            path,
            body,
            true,
            Some(SharedJob {
                epoch,
                ready: false,
                embedding_input_cap: Some(input_cap),
            }),
            verified_hold,
        )
    }

    fn submit_with_consent(
        &self,
        model: Model,
        path: PathBuf,
        body: Value,
        embed: bool,
        shared: Option<SharedJob>,
        verified_hold: Option<Arc<std::fs::File>>,
    ) -> Result<Output> {
        #[cfg(windows)]
        ensure!(
            verified_hold.is_some() == matches!(shared, Some(SharedJob { ready: false, .. })),
            "Windows Worker activation requires a held verified weight"
        );
        #[cfg(not(windows))]
        ensure!(verified_hold.is_none(), "unexpected Windows weight hold");
        ensure!(
            shared.is_none_or(|s| s.embedding_input_cap.is_some() == embed),
            "shared embedding requires an explicit trusted input token cap"
        );
        let mut options = Options::parse(&model.parameters, &body["options"])?;
        if model.parameters["num_thread"].is_null() && body["options"]["num_thread"].is_null() {
            if let Ok(val) = crate::config::var("BURNCLOUD_NUM_THREAD") {
                options.num_thread = val.parse().context("invalid BURNCLOUD_NUM_THREAD")?;
                ensure!(
                    (1..=256).contains(&options.num_thread),
                    "invalid BURNCLOUD_NUM_THREAD"
                );
            } else if model.size < 512 * 1024 * 1024 {
                options.num_thread = 1;
            }
        }
        let idle = keep_alive(&body["keep_alive"])?;
        // Reject an explicit positive layer request before queueing, so the
        // request cannot silently run on CPU or mutate resident model state.
        // An empty unload request does not need GPU capability.
        let unload = empty_generation(&body, embed) && idle == Some(Duration::ZERO);
        ensure!(
            !self.control.shutdown.load(Ordering::Acquire),
            "external engine is shutting down"
        );
        ensure!(
            unload || self.available,
            "official external engine is not installed/configured"
        );
        ensure!(
            shared.is_none() || !unload,
            "shared worker cannot unload models"
        );
        ensure!(
            unload || options.num_gpu <= 0 || self.gpu_offload_supported,
            "GPU offload is unavailable; use num_gpu=0 or automatic num_gpu=-1"
        );
        // Only explicitly marked, validated local starter jobs participate
        // in the deployment interlock. Ordinary local inference is unchanged.
        // The marker may never be used to turn shared work into local work.
        let local_deployment = if !body["starter_profile"].is_null() {
            ensure!(
                shared.is_none() && !unload,
                "starter deployment must be local inference"
            );
            Some(self.admission.begin_local_deployment()?)
        } else {
            None
        };
        let (tx, rx) = channel(32);
        let mut state = self.admission.lock();
        // An explicit local unload is owner maintenance. Revoke shared
        // eligibility under the very same admission/queue lock: no stale
        // shared request can reopen or reload behind the owner.
        if unload {
            Admission::revoke_locked(&mut state);
        }
        if let Some(SharedJob { epoch, ready, .. }) = shared {
            if ready {
                self.admission.require_shared(&mut state, epoch)?;
                Admission::require_shared_capacity(&mut state)?;
            } else {
                self.admission.require_activation(&mut state, epoch)?;
            }
        }
        let ticket = if unload {
            None
        } else {
            Some(self.admission.reserve(&mut state)?)
        };
        let job = Job {
            model,
            path,
            body,
            options,
            gpu_offload_supported: self.gpu_offload_supported,
            embed,
            idle,
            tx,
            start: Instant::now(),
            ticket,
            _local_deployment: local_deployment,
            shared,
            verified_hold,
        };
        // Serialize changing intake with sending the job; the worker cannot
        // transition its ticket until this lock is released.
        match self.queue.try_send(job) {
            Ok(()) => {
                if !unload {
                    state.accepted = state.accepted.saturating_add(1);
                }
            }
            Err(err) => {
                let (mut job, full) = match err {
                    mpsc::TrySendError::Full(job) => (job, true),
                    mpsc::TrySendError::Disconnected(job) => (job, false),
                };
                if let Some(ticket) = &mut job.ticket {
                    ticket.reject_queue(&mut state);
                }
                // A rejected job also owns the deployment guard. Release
                // the queue lock before dropping it (Drop re-enters Admission).
                drop(state);
                drop(job);
                if full && shared.is_some_and(|s| s.ready) {
                    return Err(crate::admission::SharedQueueFull.into());
                }
                anyhow::bail!("inference queue unavailable");
            }
        }
        drop(state);
        Ok(rx)
    }
}

fn post(tx: &Sender<Event>, mut value: Event) -> Result<()> {
    let start = Instant::now();
    loop {
        match tx.try_send(value) {
            Ok(()) => return Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => bail!("client disconnected"),
            Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => {
                ensure!(
                    start.elapsed() < Duration::from_secs(30),
                    "client stopped reading"
                );
                value = v;
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

fn report(j: &Job, layers: Option<(u32, u32)>) -> Value {
    let m = &j.model;
    let end = j.idle.map_or_else(
        || "9999-12-31T23:59:59Z".to_owned(),
        |d| crate::time_compat::rfc3339_expiry(OffsetDateTime::now_utc() + d),
    );
    json!({"name":m.name,"model":m.name,"size":m.size,
        "digest":m.digest.trim_start_matches("sha256:"),"details":m.details,
        "expires_at":end,"context_length":j.options.num_ctx,
        "size_vram":if j.options.num_gpu==0 || !j.gpu_offload_supported{Some(0)}else{None},
        "engine_gpu_layers":layers.map(|(n,_)|n),
        "engine_total_layers":layers.map(|(_,total)|total)
    })
}

fn nanos(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}

fn empty_generation(body: &Value, embed: bool) -> bool {
    !embed
        && body["prompt"].as_str().is_none_or(str::is_empty)
        && body["messages"].as_array().is_none_or(Vec::is_empty)
}

fn process(
    runtime: &tokio::runtime::Runtime,
    bundle: Option<&VerifiedBundle>,
    cache: &mut Cache,
    j: &Job,
) -> Result<Value> {
    let empty = empty_generation(&j.body, j.embed);
    if empty && j.idle == Some(Duration::ZERO) {
        return Ok(json!({"done_reason":"unload","load_duration":0}));
    }
    ensure!(
        empty || j.embed || !prompt::embedding_only(&j.model),
        "embedding model cannot generate text"
    );
    let start = Instant::now();
    let engine = cache.activate(
        runtime,
        bundle.context("official external engine unavailable")?,
        j,
    )?;
    let load = nanos(start);
    ensure!(!j.tx.is_closed(), "client disconnected");
    let mut output = if empty {
        json!({"done_reason":"load"})
    } else if j.embed {
        runtime.block_on(embed(engine, j))?
    } else {
        runtime.block_on(generate(engine, j))?
    };
    output["load_duration"] = json!(load);
    Ok(output)
}

async fn embed(engine: &mut ExternalProcess, j: &Job) -> Result<Value> {
    let b = &j.body;
    let inputs = match &b["input"] {
        Value::Array(a) => a
            .iter()
            .map(|s| s.as_str().context("input entries must be strings"))
            .collect::<Result<Vec<_>>>()?,
        Value::String(s) => vec![s.as_str()],
        _ => bail!("input must be text or an array of text"),
    };
    ensure!(
        !inputs.is_empty() && inputs.len() <= 256,
        "expected 1 to 256 inputs"
    );
    let cap = u64::from(j.options.num_ctx)
        .min(engine.train_context())
        .min(8192) as usize;
    let shared_cap = j.shared.and_then(|s| s.embedding_input_cap);
    ensure!(
        shared_cap.is_none() || b["truncate"] == false,
        "shared embedding must not truncate"
    );
    let mut count = 0u64;
    let mut sequences = Vec::with_capacity(inputs.len());
    for input in inputs {
        ensure!(!j.tx.is_closed(), "client disconnected");
        let mut tokens = engine.tokenize(input, true, false).await?;
        ensure!(!tokens.is_empty(), "empty token sequence");
        if tokens.len() > cap {
            ensure!(
                b["truncate"] != false,
                InputRejected("input exceeds context length")
            );
            tokens.truncate(cap);
        }
        count = count
            .checked_add(tokens.len() as u64)
            .context("embedding token overflow")?;
        ensure!(
            shared_cap.is_none_or(|limit| count <= limit),
            InputRejected("shared embedding aggregate token cap exceeded")
        );
        sequences.push(tokens);
    }
    let result = engine.embedding_tokens(&sequences).await?;
    ensure!(
        result["usage"]["prompt_tokens"].as_u64() == Some(count),
        "official embedding token accounting mismatch"
    );
    let data = result["data"]
        .as_array()
        .context("missing official embedding data")?;
    ensure!(
        data.len() == sequences.len(),
        "official embedding response count mismatch"
    );
    let mut vectors = Vec::with_capacity(data.len());
    for (i, row) in data.iter().enumerate() {
        ensure!(
            row["index"].as_u64() == Some(i as u64),
            "official embedding index mismatch"
        );
        let mut v = row["embedding"]
            .as_array()
            .context("missing official embedding vector")?
            .iter()
            .map(|n| {
                n.as_f64()
                    .map(|x| x as f32)
                    .filter(|x| x.is_finite())
                    .context("invalid official embedding value")
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some(size) = b.get("dimensions").filter(|v| !v.is_null()) {
            let n = size.as_u64().context("invalid dimensions")? as usize;
            ensure!((1..=v.len()).contains(&n), "invalid embedding dimensions");
            v.truncate(n);
        }
        let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        ensure!(norm.is_finite() && norm > 0., "invalid embedding norm");
        v.iter_mut().for_each(|x| *x /= norm);
        vectors.push(v);
    }
    Ok(json!({"embeddings":vectors,"prompt_eval_count":count}))
}

fn duration_from_ms(v: &Value) -> Result<u64> {
    let n = v
        .as_f64()
        .filter(|x| x.is_finite() && *x >= 0.)
        .context("invalid official engine timing")?;
    ensure!(
        n <= u64::MAX as f64 / 1_000_000.,
        "official engine timing overflow"
    );
    Ok((n * 1_000_000.) as u64)
}

fn full_gpu_layers(layers: Option<(u32, u32)>) -> bool {
    layers.is_some_and(|(n, total)| n > 0 && n == total)
}

fn require_shared_context(tokens: usize, max: usize, shared: bool) -> Result<()> {
    if shared && tokens >= max {
        return Err(InputRejected("input exceeds context length").into());
    }
    Ok(())
}

async fn local_completion(
    engine: &mut ExternalProcess,
    tx: &Sender<Event>,
    request: Value,
    limit: usize,
) -> Result<(Value, Vec<u64>)> {
    let terminal = tokio::select! {
        biased;
        () = tx.closed() => bail!("client disconnected"),
        result = engine.call("completion", Some(request)) => result?,
    };
    ensure!(!tx.is_closed(), "client disconnected");
    ensure!(
        terminal["stop"] == true,
        "invalid official nonstream completion terminal"
    );
    ensure!(
        terminal["content"].is_string(),
        "official nonstream completion content missing"
    );
    let ids = terminal["tokens"]
        .as_array()
        .context("official nonstream completion sampled IDs missing")?;
    ensure!(
        ids.len() <= limit,
        "official engine exceeded requested token limit"
    );
    let generated = ids
        .iter()
        .map(|id| {
            id.as_u64()
                .filter(|n| engine.valid_token(*n))
                .context("invalid official sampled ID")
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((terminal, generated))
}

async fn generate(engine: &mut ExternalProcess, j: &Job) -> Result<Value> {
    let b = &j.body;
    let o = &j.options;
    let prompt = match prompt::build_external(&j.model, b)? {
        prompt::ExternalPrompt::Text(s) => s,
        prompt::ExternalPrompt::Messages(messages) => {
            let think = if j.shared.is_some() {
                Some(false)
            } else {
                b["think"].as_bool()
            };
            engine.template(messages, think).await?
        }
    };
    let mut tokens = Vec::new();
    if let Some(context) = b.get("context").filter(|x| !x.is_null()) {
        ensure!(b["raw"] != true, "context is incompatible with raw");
        for v in context.as_array().context("expected context token IDs")? {
            let token = v
                .as_u64()
                .filter(|t| engine.valid_token(*t))
                .context("invalid token ID")?;
            tokens.push(token);
        }
    }
    let special = tokens.is_empty() && !engine.prompt_has_bos(&prompt);
    tokens.extend(engine.tokenize(&prompt, special, true).await?);
    ensure!(!tokens.is_empty(), "empty prompt after tokenization");
    let max = o.num_ctx as usize;
    require_shared_context(tokens.len(), max, j.shared.is_some())?;
    if j.shared.is_some()
        && crate::qwen_profile::fixed(&j.model.digest)
        && !crate::qwen_profile::context_allows(tokens.len(), o.num_predict, max)
    {
        return Err(
            InputRejected("input and requested output exceed fixed Qwen context budget").into(),
        );
    }
    if tokens.len() >= max {
        ensure!(b["truncate"] != false, "input exceeds context length");
        let keep = if o.num_keep < 0 {
            max - 2
        } else {
            (o.num_keep as usize).min(max - 2)
        };
        let remove = tokens.len() - max + 1;
        tokens.drain(keep..keep + remove);
    }
    let n_prompt = tokens.len();
    let limit = (max - n_prompt).min(if o.num_predict < 0 {
        max
    } else {
        o.num_predict as usize
    });
    let mut request = o.completion_options(&b["format"])?;
    request["prompt"] = json!(tokens);
    request["n_predict"] = json!(limit);
    let local_nonstream = j.shared.is_none() && b["stream"] == false;
    request["stream"] = json!(!local_nonstream);
    request["cache_prompt"] = json!(false);
    request["return_tokens"] = json!(true);
    let mut generated = Vec::new();
    let fixed_shared = j.shared.is_some() && crate::qwen_profile::fixed(&j.model.digest);
    let mut visible_guard = fixed_shared.then(crate::qwen_profile::VisibleGuard::default);
    let mut visible_text = String::new();
    let terminal = if local_nonstream {
        let (terminal, ids) = local_completion(engine, &j.tx, request, limit).await?;
        generated = ids;
        terminal
    } else {
        engine
            .completion_stream(request, |v| {
                ensure!(!j.tx.is_closed(), "client disconnected");
                if let Some(ids) = v["tokens"].as_array() {
                    for id in ids {
                        let n = id
                            .as_u64()
                            .filter(|x| *x <= i32::MAX as u64)
                            .context("invalid generated token ID")?;
                        ensure!(
                            generated.len() < limit,
                            "official engine exceeded requested token limit"
                        );
                        generated.push(n);
                    }
                }
                if let Some(delta) = v["content"].as_str().filter(|s| !s.is_empty()) {
                    let text = match &mut visible_guard {
                        Some(guard) => guard.push(delta)?,
                        None => delta.to_owned(),
                    };
                    if !text.is_empty() {
                        if fixed_shared {
                            crate::qwen_profile::append_visible_text(&mut visible_text, &text)?;
                        }
                        post(&j.tx, Event::Text(text))?;
                    }
                }
                Ok(())
            })
            .await?
    };
    ensure!(
        terminal["truncated"] == false,
        "official engine truncated the context unexpectedly"
    );
    let evaluated = terminal["tokens_evaluated"].as_u64();
    let predicted = terminal["tokens_predicted"].as_u64();
    if local_nonstream {
        let observation =
            |count: Option<u64>| count.map_or_else(|| "null".to_owned(), |n| n.to_string());
        ensure!(
            evaluated == Some(n_prompt as u64),
            "official completion prompt count mismatch: expected {n_prompt}, observed {}",
            observation(evaluated)
        );
        ensure!(
            predicted == Some(generated.len() as u64),
            "official completion sampled count mismatch: expected {}, observed {}",
            generated.len(),
            observation(predicted)
        );
    } else {
        ensure!(
            evaluated == Some(n_prompt as u64) && predicted == Some(generated.len() as u64),
            "official completion token accounting mismatch"
        );
    }
    let stop = terminal["stop_type"]
        .as_str()
        .context("invalid official completion stop reason")?;
    let reason = match stop {
        "eos" | "word" => "stop",
        "limit" => "length",
        _ => bail!("invalid official completion stop reason"),
    };
    if let Some(guard) = visible_guard {
        let tail = guard.finish();
        if !tail.is_empty() {
            crate::qwen_profile::append_visible_text(&mut visible_text, &tail)?;
            post(&j.tx, Event::Text(tail))?;
        }
    }
    let mut metrics = json!({"done_reason":reason,"prompt_eval_count":n_prompt,
        "prompt_eval_duration":duration_from_ms(&terminal["timings"]["prompt_ms"])?,
        "eval_count":generated.len(),"eval_duration":duration_from_ms(&terminal["timings"]["predicted_ms"])?});
    if local_nonstream {
        ensure!(!j.tx.is_closed(), "client disconnected");
        let text = terminal["content"]
            .as_str()
            .context("official nonstream completion content missing")?;
        if !text.is_empty() {
            post(&j.tx, Event::Text(text.to_owned()))?;
        }
    }
    if fixed_shared {
        // The engine has already returned and its sampled-ID counter was
        // verified above. Re-encode only the exact complete visible text with
        // its own pinned tokenizer, no BOS or special-marker interpretation.
        // Never guess from finish_reason or subtract a terminal token.
        ensure!(!j.tx.is_closed(), "client disconnected");
        let ids = engine.tokenize(&visible_text, false, false).await?;
        metrics["shared_token_observation"] =
            crate::qwen_profile::token_observation(generated.len(), &ids, limit, stop)?;
    }
    if b["raw"] != true && b["messages"].is_null() {
        tokens.extend(generated);
        metrics["context"] = json!(tokens);
    }
    Ok(metrics)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn completion_job(stream: bool, shared: Option<SharedJob>) -> (Job, Receiver<Event>) {
        let (tx, rx) = channel(32);
        let body = json!({"prompt":"Summarize practical ways to keep computers cool. Test sequence 1588.",
            "stream":stream,"think":false,"keep_alive":"5m",
            "options":{"num_gpu":-1,"num_predict":64,"temperature":0,"seed":0,"num_ctx":1024}});
        let model = Model {
            name: "fixture:latest".to_owned(),
            digest: "synthetic-model-pin".to_owned(),
            ..Default::default()
        };
        let options = Options::parse(&model.parameters, &body["options"]).unwrap();
        (
            Job {
                model,
                path: PathBuf::new(),
                body,
                options,
                gpu_offload_supported: true,
                embed: false,
                idle: Some(Duration::from_secs(300)),
                tx,
                start: Instant::now(),
                ticket: None,
                _local_deployment: None,
                shared,
                verified_hold: None,
            },
            rx,
        )
    }

    #[cfg(unix)]
    fn complete_fixture() -> Value {
        json!({"content":"🌡","tokens":[201,202,203],"stop":true,
            "tokens_predicted":3,"tokens_evaluated":3,"truncated":false,"stop_type":"eos",
            "timings":{"prompt_ms":1.0,"predicted_ms":2.0}})
    }

    #[cfg(unix)]
    async fn completion_fixture(
        full: Value,
        pause: bool,
    ) -> (
        ExternalProcess,
        tokio::task::JoinHandle<()>,
        Arc<Mutex<Vec<bool>>>,
        Arc<tokio::sync::Notify>,
    ) {
        use axum::{Json, Router, response::IntoResponse, routing::post};
        use std::fmt::Write as _;
        let modes = Arc::new(Mutex::new(Vec::new()));
        let started = Arc::new(tokio::sync::Notify::new());
        let observed = modes.clone();
        let signal = started.clone();
        let app = Router::new()
            .route(
                "/apply-template",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["chat_template_kwargs"]["enable_thinking"], false);
                    assert_eq!(
                        b["messages"][0]["content"],
                        "Summarize practical ways to keep computers cool. Test sequence 1588."
                    );
                    Json(json!({"prompt":"fixture prompt"}))
                }),
            )
            .route(
                "/tokenize",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["content"], "fixture prompt");
                    Json(json!({"tokens":[10,11,12]}))
                }),
            )
            .route(
                "/completion",
                post(move |Json(b): Json<Value>| {
                    let full = full.clone();
                    let observed = observed.clone();
                    let signal = signal.clone();
                    async move {
                        let stream = b["stream"].as_bool().unwrap();
                        observed.lock().unwrap().push(stream);
                        signal.notify_one();
                        assert_eq!(b["prompt"], json!([10, 11, 12]));
                        assert_eq!(b["return_tokens"], true);
                        assert_eq!(b["cache_prompt"], false);
                        assert_eq!(b["temperature"], 0.0);
                        assert_eq!(b["seed"], 0);
                        assert_eq!(b["n_predict"], 64);
                        if pause {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        if stream {
                            let terminal = json!({"content":"","tokens":[],"stop":true,
                            "tokens_predicted":3,"tokens_evaluated":3,"truncated":false,
                            "stop_type":"eos","timings":{"prompt_ms":1.0,"predicted_ms":2.0}});
                            let events = [
                                json!({"content":"🌡","tokens":[202],"stop":false,
                                "tokens_predicted":2,"tokens_evaluated":3}),
                                json!({"content":"","tokens":[203],"stop":false,
                                "tokens_predicted":3,"tokens_evaluated":3}),
                                terminal,
                            ];
                            let mut s = String::new();
                            for v in events {
                                write!(&mut s, "data: {v}\n\n").unwrap();
                            }
                            ([("content-type", "text/event-stream")], s).into_response()
                        } else {
                            Json(full).into_response()
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let engine = ExternalProcess::synthetic_loopback_fixture(base).unwrap();
        (engine, server, modes, started)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nonstream_completion_preserves_full_sampled_ids() {
        let (mut engine, server, modes, _) = completion_fixture(complete_fixture(), false).await;
        let (job, mut rx) = completion_job(false, None);
        let result = generate(&mut engine, &job).await;
        engine.stop().await.unwrap();
        server.abort();
        let observed = modes.lock().unwrap().clone();
        let metrics = result.unwrap();
        assert_eq!(observed, vec![false]);
        assert_eq!(metrics["eval_count"], 3);
        assert_eq!(metrics["prompt_eval_count"], 3);
        assert_eq!(metrics["context"], json!([10, 11, 12, 201, 202, 203]));
        assert!(matches!(rx.try_recv(), Ok(Event::Text(t)) if t=="🌡"));
        assert!(rx.try_recv().is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nonstream_rejects_unproven_completion_before_emitting_content() {
        let cases = [
            ("tokens", json!(null), "sampled IDs missing"),
            (
                "tokens",
                json!([201, 202]),
                "sampled count mismatch: expected 2, observed 3",
            ),
            (
                "tokens",
                json!([201, 202, 1000]),
                "invalid official sampled ID",
            ),
            (
                "tokens",
                json!([201, 202, 203.5]),
                "invalid official sampled ID",
            ),
            (
                "tokens",
                json!(vec![201; 65]),
                "exceeded requested token limit",
            ),
            (
                "tokens_predicted",
                json!("secret-like-invalid-value"),
                "sampled count mismatch: expected 3, observed null",
            ),
            (
                "tokens_predicted",
                json!(4),
                "sampled count mismatch: expected 3, observed 4",
            ),
            (
                "tokens_evaluated",
                json!(null),
                "prompt count mismatch: expected 3, observed null",
            ),
            (
                "tokens_evaluated",
                json!(4),
                "prompt count mismatch: expected 3, observed 4",
            ),
            (
                "stop",
                json!(false),
                "invalid official nonstream completion terminal",
            ),
            (
                "stop_type",
                json!("other"),
                "invalid official completion stop reason",
            ),
            (
                "truncated",
                json!(true),
                "truncated the context unexpectedly",
            ),
            (
                "truncated",
                json!(null),
                "truncated the context unexpectedly",
            ),
            (
                "content",
                json!(null),
                "nonstream completion content missing",
            ),
            (
                "timings",
                json!({"prompt_ms":-1,"predicted_ms":2}),
                "timing",
            ),
        ];
        for (field, value, expected) in cases {
            let mut full = complete_fixture();
            full[field] = value;
            let (mut engine, server, modes, _) = completion_fixture(full, false).await;
            let (job, mut rx) = completion_job(false, None);
            let result = generate(&mut engine, &job).await;
            engine.stop().await.unwrap();
            server.abort();
            let err = result.unwrap_err().to_string();
            assert!(err.contains(expected), "{field}: {err}");
            assert!(!err.contains("secret-like-invalid-value"));
            assert_eq!(*modes.lock().unwrap(), vec![false]);
            assert!(rx.try_recv().is_err(), "{field}: emitted unproven content");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn streaming_and_shared_completion_keep_strict_sampled_id_contract() {
        let shared = SharedJob {
            epoch: 1,
            ready: true,
            embedding_input_cap: None,
        };
        for (stream, worker) in [(true, None), (false, Some(shared)), (true, Some(shared))] {
            let (mut engine, server, modes, _) =
                completion_fixture(complete_fixture(), false).await;
            let (job, _rx) = completion_job(stream, worker);
            let result = generate(&mut engine, &job).await;
            engine.stop().await.unwrap();
            server.abort();
            assert_eq!(
                result.unwrap_err().to_string(),
                "official completion token accounting mismatch"
            );
            assert_eq!(*modes.lock().unwrap(), vec![true]);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn disconnected_nonstream_completion_stops_waiting_without_replay() {
        let (mut engine, server, modes, started) =
            completion_fixture(complete_fixture(), true).await;
        let (job, rx) = completion_job(false, None);
        let dropper = tokio::spawn(async move {
            started.notified().await;
            drop(rx);
        });
        let result =
            tokio::time::timeout(Duration::from_secs(3), generate(&mut engine, &job)).await;
        engine.stop().await.unwrap();
        server.abort();
        dropper.abort();
        assert_eq!(
            result.unwrap().unwrap_err().to_string(),
            "client disconnected"
        );
        assert_eq!(*modes.lock().unwrap(), vec![false]);
    }

    #[test]
    fn shared_usage_counts_only_successful_ready_engine_terminals() {
        let chat = SharedJob {
            epoch: 1,
            ready: true,
            embedding_input_cap: None,
        };
        let embed = SharedJob {
            epoch: 1,
            ready: true,
            embedding_input_cap: Some(32),
        };
        let mut totals = SharedUsageTotals::default();
        // Even a valid activation/warmup result is excluded.
        totals
            .observe(
                SharedJob {
                    ready: false,
                    ..chat
                },
                false,
                &json!({"prompt_eval_count":100,"eval_count":1}),
            )
            .unwrap();
        totals
            .observe(
                SharedJob {
                    ready: false,
                    ..embed
                },
                true,
                &json!({"prompt_eval_count":11}),
            )
            .unwrap();
        assert_eq!(totals, SharedUsageTotals::default());
        totals
            .observe(chat, false, &json!({"prompt_eval_count":10,"eval_count":3}))
            .unwrap();
        totals
            .observe(chat, false, &json!({"prompt_eval_count":8,"eval_count":0}))
            .unwrap();
        totals
            .observe(embed, true, &json!({"prompt_eval_count":20}))
            .unwrap();
        assert_eq!(
            totals.snapshot()["chat"],
            json!({"completed_jobs":2,"input_tokens":18,"output_tokens":3})
        );
        assert_eq!(
            totals.snapshot()["embedding"],
            json!({"completed_jobs":1,"input_tokens":20})
        );
        let saved = totals.clone();
        for metrics in [
            json!({"prompt_eval_count":10}),
            json!({"prompt_eval_count":0,"eval_count":3}),
            json!({"prompt_eval_count":10,"eval_count":-1}),
            json!({"prompt_eval_count":u64::MAX,"eval_count":1}),
        ] {
            assert!(totals.observe(chat, false, &metrics).is_err());
            assert_eq!(totals, saved);
        }
        for metrics in [
            json!({"prompt_eval_count":33}),
            json!({"prompt_eval_count":20,"eval_count":0}),
        ] {
            assert!(totals.observe(embed, true, &metrics).is_err());
            assert_eq!(totals, saved);
        }
        assert!(
            totals
                .observe(chat, true, &json!({"prompt_eval_count":20}))
                .is_err()
        );
        assert_eq!(totals, saved);
        totals.chat_input_tokens = u64::MAX;
        let saved = totals.clone();
        assert!(
            totals
                .observe(chat, false, &json!({"prompt_eval_count":1,"eval_count":0}))
                .is_err()
        );
        assert_eq!(totals, saved);
    }
    #[test]
    fn rejects_invalid_official_timing() {
        assert_eq!(duration_from_ms(&json!(1.25)).unwrap(), 1250000);
        assert!(duration_from_ms(&json!(-1)).is_err());
        assert!(duration_from_ms(&json!(null)).is_err());
    }
    #[test]
    fn shared_terminal_failures_retain_explicit_input_refusal_and_hide_backend_details() {
        let job = SharedJob {
            epoch: 1,
            ready: true,
            embedding_input_cap: None,
        };
        let error = terminal_error(anyhow::anyhow!("internal fixture detail"), Some(job));
        assert!(error.is::<SharedExecutionUnavailable>());
        assert!(!error.to_string().contains("internal fixture detail"));
        assert!(
            terminal_error(InputRejected("context exceeded").into(), Some(job))
                .is::<InputRejected>()
        );
        assert!(terminal_error(SharedClosed.into(), Some(job)).is::<SharedClosed>());
        let activation = SharedJob {
            ready: false,
            ..job
        };
        assert_eq!(
            terminal_error(anyhow::anyhow!("local diagnostic"), Some(activation)).to_string(),
            "local diagnostic"
        );
        assert_eq!(
            terminal_error(anyhow::anyhow!("local diagnostic"), None).to_string(),
            "local diagnostic"
        );
    }

    #[test]
    fn shared_context_refusal_is_typed_without_truncation_or_engine_loss() {
        assert!(require_shared_context(1023, 1024, true).is_ok());
        assert!(
            require_shared_context(1024, 1024, true)
                .unwrap_err()
                .is::<InputRejected>()
        );
        assert!(
            require_shared_context(1025, 1024, true)
                .unwrap_err()
                .is::<InputRejected>()
        );
        assert!(require_shared_context(1025, 1024, false).is_ok());
    }
    #[test]
    fn verified_gpu_profile_requires_full_nonzero_offload_evidence() {
        assert!(!full_gpu_layers(None));
        assert!(!full_gpu_layers(Some((0, 0))));
        assert!(!full_gpu_layers(Some((0, 37))));
        assert!(!full_gpu_layers(Some((36, 37))));
        assert!(full_gpu_layers(Some((37, 37))));
    }
}
