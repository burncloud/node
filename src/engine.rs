//! One bounded worker owns native model state. Each inference gets a fresh KV cache.
use crate::{
    admission::{Admission, Ticket},
    options::{Options, keep_alive},
    prompt,
    store::Model,
};
use anyhow::{Context, Result, bail, ensure};
use llama_cpp_2::{
    context::params::{LlamaContextParams, LlamaPoolingType},
    llama_backend::LlamaBackend,
    llama_batch::LlamaBatch,
    model::{
        LlamaModel,
        params::{LlamaModelParams, LlamaSplitMode},
    },
    token::LlamaToken,
};
use serde_json::{Value, json};
use std::{
    num::NonZeroU32,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::sync::mpsc::{Receiver, Sender, channel};

pub enum Event {
    Text(String),
    Done(Value),
    Error(String),
}
pub type Output = Receiver<Event>;
/// Internal terminal marker translated into a retryable shared-unavailable response.
pub(crate) const VERIFIED_RESIDENT_LOST: &str = "verified shared model mapping no longer resident";
#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedResidency {
    name: String,
    digest: String,
    epoch: u64,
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
    shared: Option<SharedJob>,
    verified_hold: Option<Arc<std::fs::File>>,
}
struct Resident {
    llama: LlamaModel,
    name: String,
    digest: String,
    gpu: i32,
    expires: Option<Instant>,
    verified_epoch: Option<u64>,
    info: Value,
    // Field order matters: drop the native LlamaModel before the Windows
    // no-write/no-delete hold. The Arc is kept only for verified activation.
    _verified_hold: Option<Arc<std::fs::File>>,
}
/// Slots are ordered least-recently used first. Aliases share one weight mapping.
struct Cache {
    entries: Vec<Resident>,
    limit: usize,
    snapshot: Snapshot,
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
                    })
                })
                .collect(),
        };
    }
    fn expire(&mut self) -> Duration {
        let now = Instant::now();
        self.entries.retain(|r| r.expires.is_none_or(|t| t > now));
        self.publish();
        self.entries
            .iter()
            .filter_map(|r| r.expires)
            .min()
            .map_or(Duration::from_secs(3600), |t| {
                t.saturating_duration_since(now)
            })
    }
    fn finish(&mut self, j: &Job) {
        if j.idle == Some(Duration::ZERO) {
            self.entries.retain(|r| r.name != j.model.name);
        } else if let Some(r) = self.entries.last_mut().filter(|r| r.name == j.model.name) {
            r.expires = j.idle.map(|d| Instant::now() + d);
            r.info = report(j);
        }
        self.publish();
    }
    fn has_verified_mapping(&self, j: &Job, epoch: u64) -> bool {
        self.entries.iter().any(|r| {
            r.name == j.model.name
                && r.digest == j.model.digest
                && r.gpu == j.options.num_gpu
                && r.verified_epoch == Some(epoch)
        })
    }
    fn activate(&mut self, backend: &LlamaBackend, j: &Job) -> Result<&LlamaModel> {
        let gpu = j.options.num_gpu;
        // Owner activation verified the current path hash: it must construct
        // a new mapping from that path, never bless a previously mapped local
        // resident merely because the manifest names the same digest.
        if matches!(j.shared, Some(SharedJob { ready: false, .. })) {
            self.entries
                .retain(|r| r.digest != j.model.digest || r.gpu != gpu);
            self.publish();
        }
        // An admitted shared request may execute after another queued local
        // job evicted or relabeled the verified model. Never load an unchecked
        // replacement on behalf of that shared request.
        if let Some(SharedJob {
            epoch, ready: true, ..
        }) = j.shared
        {
            ensure!(
                self.has_verified_mapping(j, epoch),
                "{VERIFIED_RESIDENT_LOST}"
            );
        }
        self.entries
            .retain(|r| r.name != j.model.name || (r.digest == j.model.digest && r.gpu == gpu));
        let entry = if let Some(pos) = self
            .entries
            .iter()
            .position(|r| r.digest == j.model.digest && r.gpu == gpu)
        {
            let mut hit = self.entries.remove(pos);
            hit.name.clone_from(&j.model.name);
            hit.info = report(j);
            hit
        } else {
            ensure!(j.path.is_file(), "model file is missing");
            if self.entries.len() >= self.limit {
                self.entries.remove(0);
            }
            self.publish();
            let params = model_params(gpu, j.gpu_offload_supported)?;
            let llama = LlamaModel::load_from_file(backend, &j.path, &params)
                .context("cannot load GGUF weights")?;
            Resident {
                llama,
                digest: j.model.digest.clone(),
                name: j.model.name.clone(),
                gpu,
                expires: None,
                verified_epoch: j
                    .shared
                    .and_then(|shared| (!shared.ready).then_some(shared.epoch)),
                info: report(j),
                _verified_hold: j.verified_hold.clone(),
            }
        };
        self.entries.push(entry);
        self.publish();
        Ok(&self.entries.last().context("model unavailable")?.llama)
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

#[derive(Clone)]
pub struct Engine {
    queue: SyncSender<Job>,
    snapshot: Snapshot,
    gpu_offload_supported: bool,
    admission: Admission,
}
impl Engine {
    pub fn new() -> Result<Self> {
        crate::cpu::require_inference_cpu()?;
        let mut backend = LlamaBackend::init()?;
        if crate::config::var_os("BURNCLOUD_DEBUG").is_none() {
            backend.void_logs();
        }
        let gpu_offload_supported = backend.supports_gpu_offload();
        let slots = limit("BURNCLOUD_MAX_LOADED_MODELS", 1, 32)?;
        let capacity = limit("BURNCLOUD_MAX_QUEUE", 16, 256)?;
        let admission = Admission::new(capacity);
        let (queue, requests) = mpsc::sync_channel::<Job>(capacity);
        let snapshot = Snapshot::default();
        let info = snapshot.clone();
        let worker_gate = admission.clone();
        std::thread::Builder::new()
            .name("burncloud-node-inference".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut cache = Cache {
                    entries: Vec::new(),
                    limit: slots,
                    snapshot: info,
                };
                loop {
                    let wait = cache.expire();
                    let mut req = match requests.recv_timeout(wait) {
                        Ok(job) => job,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    if req.tx.is_closed() {
                        continue;
                    }
                    if let Some(ticket) = &mut req.ticket {
                        ticket.start();
                    }
                    // Admitted requests may drain after a pause, but a local
                    // eviction ahead of them must not make them reload an
                    // unverified model. Do not revoke for ordinary client
                    // errors or disconnections while the mapping is intact.
                    let result = if let Some(SharedJob {
                        epoch, ready: true, ..
                    }) = req.shared
                        && !cache.has_verified_mapping(&req, epoch)
                    {
                        worker_gate.revoke_shared_epoch(epoch);
                        Err(anyhow::anyhow!(VERIFIED_RESIDENT_LOST))
                    } else {
                        let result = process(&backend, &mut cache, &req);
                        cache.finish(&req);
                        result
                    };
                    // The worker, not the HTTP connection, determines completion.
                    if let Some(ticket) = &mut req.ticket {
                        ticket.finish(result.is_ok());
                    }
                    let last = match result {
                        Ok(mut metrics) => {
                            metrics["total_duration"] = json!(nanos(req.start));
                            Event::Done(metrics)
                        }
                        Err(e) => Event::Error(format!("{e:#}")),
                    };
                    let _ = post(&req.tx, last);
                }
            })?;
        Ok(Self {
            queue,
            snapshot,
            gpu_offload_supported,
            admission,
        })
    }

    /// Backend-reported startup capability, not a measurement of GPU layers or VRAM.
    pub fn supports_gpu_offload(&self) -> bool {
        self.gpu_offload_supported
    }

    pub fn admission(&self) -> &Admission {
        &self.admission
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
            shared.is_none() || !unload,
            "shared worker cannot unload models"
        );
        ensure!(
            unload || options.num_gpu <= 0 || self.gpu_offload_supported,
            "GPU offload is unavailable; use num_gpu=0 or automatic num_gpu=-1"
        );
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
                let mut job = match err {
                    mpsc::TrySendError::Full(job) | mpsc::TrySendError::Disconnected(job) => job,
                };
                if let Some(ticket) = &mut job.ticket {
                    ticket.reject_queue(&mut state);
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

fn report(j: &Job) -> Value {
    let m = &j.model;
    let end = j.idle.map_or_else(
        || "9999-12-31T23:59:59Z".to_owned(),
        |d| crate::time_compat::rfc3339_expiry(OffsetDateTime::now_utc() + d),
    );
    json!({"name":m.name,"model":m.name,"size":m.size,
        "digest":m.digest.trim_start_matches("sha256:"),"details":m.details,
        "expires_at":end,"context_length":j.options.num_ctx,
        "size_vram":if j.options.num_gpu==0 || !j.gpu_offload_supported{Some(0)}else{None}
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

fn process(backend: &LlamaBackend, cache: &mut Cache, j: &Job) -> Result<Value> {
    let empty = empty_generation(&j.body, j.embed);
    if empty && j.idle == Some(Duration::ZERO) {
        return Ok(json!({"done_reason":"unload","load_duration":0}));
    }
    ensure!(
        empty || j.embed || !prompt::embedding_only(&j.model),
        "embedding model cannot generate text"
    );
    let start = Instant::now();
    let model = cache.activate(backend, j)?;
    let load = nanos(start);
    ensure!(!j.tx.is_closed(), "client disconnected");
    let mut output = if empty {
        json!({"done_reason":"load"})
    } else if j.embed {
        embed(backend, model, j)?
    } else {
        generate(backend, model, j)?
    };
    output["load_duration"] = json!(load);
    Ok(output)
}

/// Zero GPU layers alone is not a CPU-only request on a GPU-capable build:
/// the pinned llama.cpp still selects GPU devices and may offload host-weight ops.
/// Preserve the ordinary CPU build defaults and positive/automatic GPU requests.
fn explicitly_cpu_on_gpu_backend(num_gpu: i32, gpu_offload_supported: bool) -> bool {
    num_gpu == 0 && gpu_offload_supported
}

fn model_params(num_gpu: i32, gpu_offload_supported: bool) -> Result<LlamaModelParams> {
    let layers = if num_gpu < 0 {
        if gpu_offload_supported { 10000 } else { 0 }
    } else {
        num_gpu as u32
    };
    let params = LlamaModelParams::default().with_n_gpu_layers(layers);
    if explicitly_cpu_on_gpu_backend(num_gpu, gpu_offload_supported) {
        // Empty explicit device list in the pinned binding; also set the
        // native no-main-GPU sentinel as a second guard against device selection.
        Ok(params
            .with_devices(&[])?
            .with_split_mode(LlamaSplitMode::None)
            .with_main_gpu(-1))
    } else {
        Ok(params)
    }
}

fn params(o: &Options, gpu_offload_supported: bool) -> LlamaContextParams {
    let params = LlamaContextParams::default()
        .with_n_ctx(NonZeroU32::new(o.num_ctx))
        .with_n_threads(o.num_thread)
        .with_n_threads_batch(o.num_thread)
        .with_n_batch(o.num_batch.min(o.num_ctx))
        .with_n_ubatch(o.num_batch.min(o.num_ctx));
    if explicitly_cpu_on_gpu_backend(o.num_gpu, gpu_offload_supported) {
        params.with_offload_kqv(false).with_op_offload(false)
    } else {
        params
    }
}

fn embed(backend: &LlamaBackend, model: &LlamaModel, j: &Job) -> Result<Value> {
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
    let mut count = 0;
    let mut vectors = Vec::new();
    let cap = j.options.num_ctx.min(model.n_ctx_train()).min(8192);
    let key = format!(
        "{}.pooling_type",
        j.model.details["family"].as_str().unwrap_or_default()
    );
    let pool = match j.model.model_info[&key].as_i64() {
        Some(2) => LlamaPoolingType::Cls,
        Some(3) => LlamaPoolingType::Last,
        _ => LlamaPoolingType::Mean,
    };
    // Shared embedding has a trusted aggregate cap. Tokenize the entire
    // bounded request before decoding any item, so a later invalid item
    // cannot cause partial inference or an inaccurately successful response.
    let mut checked = if let Some(input_cap) = j.shared.and_then(|s| s.embedding_input_cap) {
        ensure!(b["truncate"] == false, "shared embedding must not truncate");
        let mut total = 0u64;
        let mut all = Vec::with_capacity(inputs.len());
        for input in &inputs {
            ensure!(!j.tx.is_closed(), "client disconnected");
            let tokens = model.vocab().tokenize(input.as_bytes(), true, false);
            ensure!(
                !tokens.is_empty() && tokens.len() <= cap as usize,
                "shared embedding input exceeds context length"
            );
            total = total
                .checked_add(tokens.len() as u64)
                .context("embedding token overflow")?;
            ensure!(
                total <= input_cap,
                "shared embedding aggregate token cap exceeded"
            );
            all.push(tokens);
        }
        Some(all.into_iter())
    } else {
        None
    };
    for input in inputs {
        ensure!(!j.tx.is_closed(), "client disconnected");
        let mut tokens = if let Some(checked) = &mut checked {
            checked.next().context("missing checked embedding tokens")?
        } else {
            model.vocab().tokenize(input.as_bytes(), true, false)
        };
        ensure!(!tokens.is_empty(), "empty token sequence");
        if tokens.len() > cap as usize {
            ensure!(b["truncate"] != false, "input exceeds context length");
            tokens.truncate(cap as usize);
        }
        count += tokens.len();
        let n = tokens.len() as u32;
        let cp = params(&j.options, j.gpu_offload_supported)
            .with_n_ctx(NonZeroU32::new(n.max(32)))
            .with_n_batch(n.max(32))
            .with_n_ubatch(n.max(32))
            .with_embeddings(true)
            .with_pooling_type(pool);
        let mut context = model.new_context(backend, cp)?;
        let mut batch = LlamaBatch::new(tokens.len(), 1);
        batch.add_sequence(&tokens, 0, true)?;
        context.decode(&mut batch)?;
        let mut v = context.embeddings_seq_ith(0)?.to_vec();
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

/// Hold back a possible stop suffix. A marker may straddle any number of tokens.
fn split_stop(pending: &mut String, stops: &[String]) -> (String, bool) {
    if let Some(i) = stops.iter().filter_map(|stop| pending.find(stop)).min() {
        pending.truncate(i);
        return (std::mem::take(pending), true);
    }
    let longest = stops.iter().map(String::len).max().unwrap_or_default();
    let at = pending
        .char_indices()
        .rev()
        .take_while(|(i, _)| pending.len() - i < longest)
        .filter_map(|(i, _)| {
            stops
                .iter()
                .any(|s| s.starts_with(&pending[i..]))
                .then_some(i)
        })
        .last()
        .unwrap_or(pending.len());
    (pending.drain(..at).collect(), false)
}

fn generate(backend: &LlamaBackend, model: &LlamaModel, j: &Job) -> Result<Value> {
    let b = &j.body;
    let o = &j.options;
    let prompt = prompt::build(model, &j.model, b)?;
    let vocab = model.vocab();
    let mut tokens = Vec::new();
    if let Some(context) = b.get("context").filter(|x| !x.is_null()) {
        ensure!(b["raw"] != true, "context is incompatible with raw");
        for v in context.as_array().context("expected context token IDs")? {
            let t = v.as_i64().context("invalid token ID")?;
            ensure!(
                (0..i64::from(vocab.n_tokens())).contains(&t),
                "token ID out of range"
            );
            tokens.push(LlamaToken(t as i32));
        }
    }
    let special = tokens.is_empty()
        && !(vocab.bos().0 >= 0
            && vocab.text(vocab.bos()).is_some_and(|s| {
                !s.to_bytes().is_empty() && prompt.as_bytes().starts_with(s.to_bytes())
            }));
    tokens.extend(vocab.tokenize(prompt.as_bytes(), special, true));
    ensure!(!tokens.is_empty(), "empty prompt after tokenization");
    let max = o.num_ctx as usize;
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
    let mut sampler = o.sampler(model, &b["format"])?;
    let mut ctx = model.new_context(backend, params(o, j.gpu_offload_supported))?;
    let step = ctx.n_batch().min(o.num_batch) as usize;
    let mut batch = LlamaBatch::new(step, 1);
    let prompt_begin = Instant::now();
    for (part, chunk) in tokens.chunks(step).enumerate() {
        ensure!(!j.tx.is_closed(), "client disconnected");
        batch.clear();
        for (offset, &t) in chunk.iter().enumerate() {
            let pos = part * step + offset;
            batch.add(t, pos as i32, &[0], pos + 1 == tokens.len())?;
        }
        ctx.decode(&mut batch)?;
    }
    ctx.synchronize();
    let prompt_duration = nanos(prompt_begin);
    let n_prompt = tokens.len();
    let limit = (max - n_prompt).min(if o.num_predict < 0 {
        max
    } else {
        o.num_predict as usize
    });
    let mut reason = "length";
    let mut decoder = encoding_rs::UTF_8.new_decoder_without_bom_handling();
    let mut pending = String::new();
    let begin = Instant::now();
    let mut count = 0;
    for i in 0..limit {
        ensure!(!j.tx.is_closed(), "client disconnected");
        let token = sampler.sample(&ctx, -1);
        if vocab.is_eog(token) {
            reason = "stop";
            break;
        }
        count += 1;
        tokens.push(token);
        let bytes = vocab.token_to_piece(token, false, None);
        pending.reserve(bytes.len() * 3 + 16);
        let (_, consumed, _) = decoder.decode_to_string(&bytes, &mut pending, false);
        ensure!(consumed == bytes.len(), "token decoder overflow");
        let (delta, stopped) = split_stop(&mut pending, &o.stop);
        if !delta.is_empty() {
            post(&j.tx, Event::Text(delta))?;
        }
        if stopped {
            reason = "stop";
            break;
        }
        if i + 1 < limit {
            batch.clear();
            batch.add(token, (n_prompt + i) as i32, &[0], true)?;
            ctx.decode(&mut batch)?;
        }
    }
    if !pending.is_empty() {
        post(&j.tx, Event::Text(pending))?;
    }
    let mut metrics = json!({"done_reason":reason,"prompt_eval_count":n_prompt,
        "prompt_eval_duration":prompt_duration,"eval_count":count,"eval_duration":nanos(begin)});
    if b["raw"] != true && b["messages"].is_null() {
        metrics["context"] = json!(tokens.iter().map(|t| t.0).collect::<Vec<_>>());
    }
    Ok(metrics)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn previous_zero_layers_alone_kept_gpu_offload_options() {
        let previous = LlamaModelParams::default().with_n_gpu_layers(0);
        let context = LlamaContextParams::default();
        assert_eq!(previous.n_gpu_layers(), 0);
        assert_eq!(previous.split_mode(), Ok(LlamaSplitMode::Layer));
        assert_eq!(previous.main_gpu(), 0);
        assert!(context.offload_kqv());
        assert!(context.op_offload());
    }

    #[test]
    fn explicit_cpu_mode_disables_gpu_device_and_context_offload() -> Result<()> {
        let o = Options::parse(&Value::Null, &json!({"num_gpu": 0}))?;
        let model = model_params(o.num_gpu, true)?;
        assert_eq!(model.n_gpu_layers(), 0);
        assert_eq!(model.main_gpu(), -1);
        assert_eq!(model.split_mode(), Ok(LlamaSplitMode::None));
        let context = params(&o, true);
        assert!(!context.offload_kqv());
        assert!(!context.op_offload());
        Ok(())
    }

    #[test]
    fn positive_auto_and_cpu_only_backend_keep_previous_native_defaults() -> Result<()> {
        let default_model = LlamaModelParams::default();
        let default_context = LlamaContextParams::default();
        for (gpu, capable, expected_layers) in [
            (0, false, 0),
            (-1, false, 0),
            (-1, true, 10000),
            (5, true, 5),
        ] {
            let o = Options::parse(&Value::Null, &json!({"num_gpu": gpu}))?;
            let model = model_params(gpu, capable)?;
            assert_eq!(model.n_gpu_layers(), expected_layers);
            assert_eq!(model.main_gpu(), default_model.main_gpu());
            assert_eq!(model.split_mode(), default_model.split_mode());
            let context = params(&o, capable);
            assert_eq!(context.offload_kqv(), default_context.offload_kqv());
            assert_eq!(context.op_offload(), default_context.op_offload());
        }
        Ok(())
    }

    /// Exercise the exact override branch with real native decoding without
    /// requiring a GPU in a developer environment. This does not establish
    /// actual GPU isolation; that separately needs device-side measurements.
    #[test]
    #[ignore = "set BURNCLOUD_TEST_CHAT and BURNCLOUD_TEST_EMBED to pinned GGUFs"]
    fn explicit_cpu_control_override_decodes_real_long_prompts() -> Result<()> {
        crate::cpu::require_inference_cpu()?;
        let mut backend = LlamaBackend::init()?;
        backend.void_logs();
        let options = Options::parse(
            &Value::Null,
            &json!({"num_gpu":0,"num_ctx":256,"num_batch":128,"num_thread":2}),
        )?;
        let prompt = "The compute node verifies each model and token. ".repeat(24);
        for (variable, embedding) in [
            ("BURNCLOUD_TEST_CHAT", false),
            ("BURNCLOUD_TEST_EMBED", true),
        ] {
            let path = PathBuf::from(std::env::var_os(variable).context(variable)?);
            // Force the GPU-capable configuration branch even on a CPU build.
            let model = LlamaModel::load_from_file(&backend, path, &model_params(0, true)?)?;
            let mut tokens = model.vocab().tokenize(prompt.as_bytes(), true, false);
            ensure!(
                tokens.len() >= 64,
                "control prompt must have at least 64 tokens"
            );
            tokens.truncate(96);
            let mut config = params(&options, true);
            if embedding {
                config = config
                    .with_embeddings(true)
                    .with_pooling_type(LlamaPoolingType::Mean);
            }
            let mut context = model.new_context(&backend, config)?;
            let mut batch = LlamaBatch::new(tokens.len(), 1);
            batch.add_sequence(&tokens, 0, embedding)?;
            context.decode(&mut batch)?;
            context.synchronize();
            if embedding {
                let vector = context.embeddings_seq_ith(0)?;
                assert_eq!(vector.len(), 384);
                assert!(vector.iter().all(|v| v.is_finite()));
                assert!(vector.iter().any(|v| *v != 0.));
            } else {
                let logits = context.get_logits();
                assert_eq!(logits.len(), model.vocab().n_tokens() as usize);
                assert!(logits.iter().any(|v| v.is_finite()));
            }
        }
        Ok(())
    }

    #[test]
    fn stop_prefix_crosses_chunks() {
        let stops = vec!["\nEND".to_owned(), "结束".to_owned()];
        let mut s = "猫\nE".to_owned();
        assert_eq!(split_stop(&mut s, &stops), ("猫".into(), false));
        s.push_str("X结");
        assert_eq!(split_stop(&mut s, &stops), ("\nEX".into(), false));
        s.push_str("束后面\nEND");
        assert_eq!(split_stop(&mut s, &stops), ("".into(), true));
        assert!(s.is_empty());
    }
    #[test]
    fn stop_unicode_every_boundary() {
        let stop = vec!["<停止>".to_owned()];
        let mut s = String::new();
        let mut text = String::new();
        for ch in "a你🙂<停止>hidden".chars() {
            s.push(ch);
            let (piece, done) = split_stop(&mut s, &stop);
            text += &piece;
            if done {
                break;
            }
        }
        assert_eq!(text, "a你🙂");
    }
}
