//! Opt-in authenticated same-host Router worker. No remote administration.
//! A new process never restores shared consent from local intake defaults.
use crate::admission::{Admission, MAX_OWNER_LEASE_SECONDS, SharedAvailability};
use crate::worker_recovery::{Cache, Lookup, Refusal};
use crate::{
    api::{self, App},
    engine::{Engine, Event},
    store::{Model, Store, hash_file, normalize},
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::io::Read;
use std::{
    collections::HashSet,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Mutex, RwLock},
};

/// Only fixed codes are logged for an owner activation failure. Do not emit
/// engine logs, model paths, request text, or credentials.
#[derive(Debug)]
struct ActivationStage(&'static str);
impl std::fmt::Display for ActivationStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ActivationStage {}

const CHAT: &str = "/v1/chat/completions";
const EMBEDDINGS: &str = "/v1/embeddings";
const PROFILE_PIN_HEADER: &str = "x-burncloud-serving-profile-sha256";
const INSTANCE_HEADER: &str = "x-burncloud-worker-instance";
const EPOCH_HEADER: &str = "x-burncloud-worker-consent-epoch";

enum Mode {
    Chat,
    Embedding { dimensions: u64, profile: String },
}

struct Config {
    port: u16,
    model: String,
    digest: String,
    key_hash: [u8; 32],
    key_path: std::path::PathBuf,
    max_tokens: u64,
    mode: Mode,
    recovery: bool,
    require_model_pin: bool,
    require_full_gpu: bool,
    serving_profile_sha256: Option<String>,
    attempt_limit: usize,
    thermal_limit: Option<u8>,
}

fn config_value(name: &str) -> Result<Option<String>> {
    std::env::var_os(name)
        .map(|s| {
            s.into_string()
                .map_err(|_| anyhow::anyhow!("invalid {name}"))
        })
        .transpose()
}

#[cfg(windows)]
fn read_key(path: &Path) -> Result<[u8; 32]> {
    crate::worker_key_windows::hash_from_path(path)
}

#[cfg(unix)]
fn read_key(path: &Path) -> Result<[u8; 32]> {
    use rustix::{
        fs::{Mode, OFlags, open},
        process::geteuid,
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // Do not follow a substituted symlink or block opening a FIFO. Validate
    // ownership and link count on the same handle from which bytes are read.
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("cannot open private Worker key file")?;
    let mut file = std::fs::File::from(fd);
    let before = file.metadata()?;
    let private = |m: &std::fs::Metadata| {
        m.is_file()
            && m.uid() == geteuid().as_raw()
            && m.nlink() == 1
            && m.len() <= 4096
            && m.permissions().mode() & 0o077 == 0
    };
    ensure!(
        private(&before),
        "Worker key file must be owner-only with exactly one link"
    );
    let same = |m: &std::fs::Metadata| {
        private(m)
            && m.dev() == before.dev()
            && m.ino() == before.ino()
            && m.len() == before.len()
            && m.mtime() == before.mtime()
            && m.mtime_nsec() == before.mtime_nsec()
            && m.ctime() == before.ctime()
            && m.ctime_nsec() == before.ctime_nsec()
    };
    let mut key = Vec::new();
    (&mut file).take(4097).read_to_end(&mut key)?;
    ensure!(
        same(&file.metadata()?) && same(&std::fs::symlink_metadata(path)?),
        "Worker key changed while reading"
    );
    if key.ends_with(b"\n") {
        key.pop();
        if key.ends_with(b"\r") {
            key.pop();
        }
    }
    ensure!(
        (32..=256).contains(&key.len()) && key.iter().all(u8::is_ascii_graphic),
        "invalid Worker key"
    );
    Ok(Sha256::digest(&key).into())
}

#[cfg(not(any(unix, windows)))]
fn read_key(_path: &Path) -> Result<[u8; 32]> {
    bail!("private Worker credentials are unsupported on this platform")
}

fn model_pin_policy(mode: &Mode, value: Option<&str>) -> Result<bool> {
    match (mode, value) {
        (Mode::Chat, None | Some("false")) => Ok(false),
        (_, Some("true")) | (Mode::Embedding { .. }, None) => Ok(true),
        (Mode::Embedding { .. }, Some("false")) => {
            bail!("embedding Worker model pin cannot be disabled")
        }
        _ => bail!("invalid Worker model pin policy"),
    }
}

fn gpu_policy(value: Option<&str>, require_model_pin: bool) -> Result<bool> {
    match value {
        None | Some("false") => Ok(false),
        Some("true") if require_model_pin => Ok(true),
        Some("true") => bail!("GPU-required Worker must require an exact model pin"),
        _ => bail!("invalid Worker GPU requirement"),
    }
}
fn require_gpu_model_options(parameters: &Value) -> Result<()> {
    let options = crate::options::Options::parse(parameters, &Value::Null)?;
    ensure!(
        options.num_gpu == -1,
        "GPU-required Worker needs full automatic layer offload, not CPU or partial"
    );
    Ok(())
}

fn serving_profile_policy(
    value: Option<String>,
    require_model_pin: bool,
) -> Result<Option<String>> {
    if let Some(pin) = &value {
        ensure!(
            require_model_pin && canonical_pin(pin),
            "serving profile requires a canonical SHA-256 and exact model pin"
        );
    }
    Ok(value)
}

impl Config {
    fn read() -> Result<Option<Self>> {
        let port = config_value("BURNCLOUD_WORKER_PORT")?;
        let model = config_value("BURNCLOUD_WORKER_MODEL")?;
        let digest = config_value("BURNCLOUD_WORKER_SHA256")?;
        let key = config_value("BURNCLOUD_WORKER_KEY_FILE")?;
        let max = config_value("BURNCLOUD_WORKER_MAX_TOKENS")?;
        let mode = config_value("BURNCLOUD_WORKER_MODE")?;
        let dimensions = config_value("BURNCLOUD_WORKER_EMBED_DIMENSIONS")?;
        let profile = config_value("BURNCLOUD_WORKER_EMBED_PROFILE_SHA256")?;
        let recovery = config_value("BURNCLOUD_WORKER_EMBED_RECOVERY")?;
        let require_model_pin = config_value("BURNCLOUD_WORKER_REQUIRE_MODEL_PIN")?;
        let require_full_gpu = config_value("BURNCLOUD_WORKER_REQUIRE_FULL_GPU")?;
        let serving_profile = config_value("BURNCLOUD_WORKER_SERVING_PROFILE_SHA256")?;
        let attempt_limit = config_value("BURNCLOUD_WORKER_ATTEMPT_LIMIT")?;
        let thermal = config_value("BURNCLOUD_WORKER_CUDA_THERMAL_LIMIT_C")?;
        if port.is_none()
            && model.is_none()
            && digest.is_none()
            && key.is_none()
            && max.is_none()
            && mode.is_none()
            && dimensions.is_none()
            && profile.is_none()
            && recovery.is_none()
            && require_model_pin.is_none()
            && require_full_gpu.is_none()
            && serving_profile.is_none()
            && attempt_limit.is_none()
            && thermal.is_none()
        {
            return Ok(None);
        }
        let recovery = match recovery.as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            _ => bail!("invalid Worker recovery opt-in"),
        };
        let mode = match mode.as_deref().unwrap_or("chat") {
            "chat" => {
                ensure!(
                    dimensions.is_none() && profile.is_none() && !recovery,
                    "embedding settings require explicit Worker embedding mode"
                );
                Mode::Chat
            }
            "embedding" => {
                ensure!(
                    max.is_some(),
                    "embedding Worker requires explicit aggregate input token cap"
                );
                let dimensions: u64 = dimensions
                    .context("embedding Worker requires a fixed dimension")?
                    .parse()
                    .context("invalid embedding dimension")?;
                ensure!(
                    (1..=4096).contains(&dimensions),
                    "embedding dimension outside 1..4096"
                );
                let profile = profile.context(
                    "embedding Worker requires an explicitly authorized serving profile SHA-256",
                )?;
                ensure!(
                    canonical_pin(&profile),
                    "invalid embedding serving profile SHA-256"
                );
                Mode::Embedding {
                    dimensions,
                    profile,
                }
            }
            _ => bail!("unsupported Worker mode"),
        };
        let attempt_limit = attempt_limit_policy(attempt_limit.as_deref())?;
        let require_model_pin = model_pin_policy(&mode, require_model_pin.as_deref())?;
        let require_full_gpu = gpu_policy(require_full_gpu.as_deref(), require_model_pin)?;
        let thermal_limit = thermal
            .as_deref()
            .map(|s| crate::worker_thermal::limit(Some(s)))
            .transpose()?;
        ensure!(
            thermal_limit.is_none() || require_full_gpu,
            "CUDA thermal limit requires full GPU Worker policy"
        );
        let serving_profile_sha256 = serving_profile_policy(serving_profile, require_model_pin)?;
        ensure!(
            !require_full_gpu || serving_profile_sha256.is_some(),
            "GPU-required Worker needs an independently authorized serving profile pin"
        );
        #[cfg(not(any(target_os = "linux", windows)))]
        ensure!(
            matches!(&mode, Mode::Chat),
            "shared embedding Worker requires a validated native Linux or Windows platform"
        );
        #[cfg(windows)]
        ensure!(
            port.is_some() && model.is_some() && digest.is_some() && key.is_some(),
            "Windows shared Worker requires complete verified private configuration; native Windows pilot is local-only"
        );
        let port = port
            .context("Worker requires BURNCLOUD_WORKER_PORT")?
            .parse()
            .context("invalid Worker port")?;
        let model = model.context("Worker requires BURNCLOUD_WORKER_MODEL")?;
        ensure!(
            normalize(&model)? == model,
            "Worker needs an exact canonical model name"
        );
        let digest = digest.context("Worker requires BURNCLOUD_WORKER_SHA256")?;
        let hex = digest
            .strip_prefix("sha256:")
            .context("Worker digest must use sha256: prefix")?;
        ensure!(
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "invalid Worker digest"
        );
        let key = key.context("Worker requires BURNCLOUD_WORKER_KEY_FILE")?;
        let key_hash = read_key(Path::new(&key))?;
        let max_tokens = max
            .map_or(Ok(512), |s| s.parse())
            .context("invalid Worker token cap")?;
        ensure!(
            (1..=4096).contains(&max_tokens),
            "Worker token cap outside 1..4096"
        );
        ensure!(
            matches!(&mode, Mode::Chat) || max_tokens >= 16,
            "embedding input cap must be at least 16"
        );
        Ok(Some(Self {
            port,
            model,
            digest,
            key_hash,
            key_path: key.into(),
            max_tokens,
            mode,
            recovery,
            require_model_pin,
            require_full_gpu,
            serving_profile_sha256,
            attempt_limit,
            thermal_limit,
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64, u64),
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(windows)]
    attributes: u32,
}
fn metadata_stamp(m: &std::fs::Metadata) -> Result<Stamp> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(windows)]
    use std::os::windows::fs::MetadataExt;
    ensure!(
        m.is_file() && !m.file_type().is_symlink(),
        "Worker weight must be a regular file"
    );
    // A same-size replacement with a restored mtime is not the same inode;
    // in-place updates also change ctime even if the write time is restored.
    #[cfg(unix)]
    ensure!(
        m.nlink() == 1,
        "Worker weight must not have another hard link"
    );
    // Stable Windows metadata does not expose file index or change time.
    // Refuse reparse points and retain additional available metadata without
    // treating it as a cryptographic file identity or write lock.
    #[cfg(windows)]
    ensure!(
        m.file_attributes() & 0x400 == 0,
        "Worker weight is a reparse point"
    );
    Ok(Stamp {
        len: m.len(),
        modified: m.modified()?,
        #[cfg(unix)]
        identity: (m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.nlink()),
        #[cfg(windows)]
        creation_time: m.creation_time(),
        #[cfg(windows)]
        attributes: m.file_attributes(),
    })
}
async fn stamp(path: &Path) -> Result<Stamp> {
    metadata_stamp(&tokio::fs::symlink_metadata(path).await?)
}

#[derive(Clone)]
struct Active {
    model: Model,
    stamp: Stamp,
    epoch: u64,
}
// A canceled request or failed warm-up must not leave a pending lease.
// Epoch comparison prevents an old activation from revoking a newer one.
struct PendingActivation {
    gate: Admission,
    epoch: u64,
    committed: bool,
}
impl Drop for PendingActivation {
    fn drop(&mut self) {
        if !self.committed {
            self.gate.revoke_shared_epoch(self.epoch);
        }
    }
}
// Router's public relay-http dispatch sends this UUID in the authenticated
// request. It is only an attempt correlation value, never an authorization
// credential, stable node identity or payment receipt.
const CLIENT_TRACE_HEADER: &str = "x-client-request-id";
const MAX_PROCESS_TRACES: usize = 131_072;

fn attempt_limit_policy(value: Option<&str>) -> Result<usize> {
    let Some(raw) = value else {
        return Ok(MAX_PROCESS_TRACES);
    };
    // The owner can only lower the bound for an intentionally shorter
    // process lifetime or a controlled test, never expand memory exposure.
    let limit: usize = raw.parse().context("invalid Worker attempt limit")?;
    ensure!(
        (1..=MAX_PROCESS_TRACES).contains(&limit) && raw == limit.to_string(),
        "invalid Worker attempt limit"
    );
    Ok(limit)
}

#[derive(Clone, Copy, Debug, serde::Serialize, PartialEq, Eq)]
struct TraceCapacity {
    schema: u8,
    limit: usize,
    consumed: usize,
    remaining: usize,
    retire_at_remaining: usize,
    state: &'static str,
}
impl TraceCapacity {
    fn available(self) -> bool {
        self.remaining > 0
    }
}

struct ClientTrace {
    bytes: [u8; 16],
    header: header::HeaderValue,
}

struct ResponseBinding {
    trace: header::HeaderValue,
    model: header::HeaderValue,
    profile: header::HeaderValue,
    instance: header::HeaderValue,
    epoch: header::HeaderValue,
}
impl ResponseBinding {
    fn new(
        trace: &ClientTrace,
        model: &str,
        profile: &str,
        instance: &str,
        epoch: u64,
    ) -> Option<Self> {
        Some(Self {
            trace: trace.header.clone(),
            model: header::HeaderValue::from_str(model).ok()?,
            profile: header::HeaderValue::from_str(profile).ok()?,
            instance: header::HeaderValue::from_str(instance).ok()?,
            epoch: header::HeaderValue::from_str(&epoch.to_string()).ok()?,
        })
    }
}

// A correlated response head is not a completion or billing receipt.
fn bind_successful_response(mut response: Response, binding: Option<ResponseBinding>) -> Response {
    if response.status().is_success()
        && let Some(binding) = binding
    {
        response
            .headers_mut()
            .insert(CLIENT_TRACE_HEADER, binding.trace);
        response
            .headers_mut()
            .insert(MODEL_PIN_HEADER, binding.model);
        response
            .headers_mut()
            .insert(PROFILE_PIN_HEADER, binding.profile);
        response
            .headers_mut()
            .insert(INSTANCE_HEADER, binding.instance);
        response.headers_mut().insert(EPOCH_HEADER, binding.epoch);
    }
    response
}

fn client_trace(headers: &HeaderMap) -> Result<Option<ClientTrace>> {
    let mut values = headers.get_all(CLIENT_TRACE_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    ensure!(values.next().is_none(), "duplicate client attempt");
    let raw = value.to_str().context("invalid client attempt")?;
    // Router's gen_random_uuid() traces are canonical lower-case UUID v4.
    // Refuse ambiguous forms, user-supplied text and repeated header values.
    ensure!(
        raw.len() == 36
            && raw.as_bytes().iter().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    *b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(b)
                }
            })
            && raw.as_bytes()[14] == b'4'
            && matches!(raw.as_bytes()[19], b'8' | b'9' | b'a' | b'b'),
        "invalid client attempt"
    );
    let compact = raw.replace('-', "");
    let mut bytes = [0; 16];
    hex::decode_to_slice(compact, &mut bytes)?;
    Ok(Some(ClientTrace {
        bytes,
        header: value.clone(),
    }))
}

#[derive(Default)]
struct ProcessTraces {
    seen: HashSet<[u8; 16]>,
}

#[derive(Debug, PartialEq, Eq)]
enum TraceRefusal {
    Duplicate,
    Capacity,
}
impl TraceRefusal {
    fn response(self) -> Response {
        match self {
            Self::Duplicate => trace_refused(
                StatusCode::CONFLICT,
                "worker_attempt_replayed",
                "client attempt already observed in this Worker process; do not repeat",
            ),
            Self::Capacity => attempt_capacity_refused(),
        }
    }
}

impl ProcessTraces {
    fn capacity(&self, limit: usize) -> TraceCapacity {
        let consumed = self.seen.len();
        let remaining = limit.saturating_sub(consumed);
        let retire_at_remaining = (limit / 10).clamp(1, 8192);
        TraceCapacity {
            schema: 1,
            limit,
            consumed,
            remaining,
            retire_at_remaining,
            state: if remaining == 0 {
                "exhausted"
            } else if remaining <= retire_at_remaining {
                "retire-recommended"
            } else {
                "available"
            },
        }
    }
    fn reserve(&mut self, id: [u8; 16], limit: usize) -> std::result::Result<(), TraceRefusal> {
        // No eviction/reuse during the same process, even when the owner
        // closes and reopens consent. A fresh process is NOT proof of
        // durable exactly-once execution; the Router must preserve its own
        // attempt history. Fail closed at the explicit memory bound.
        if self.seen.contains(&id) {
            return Err(TraceRefusal::Duplicate);
        }
        if self.seen.len() >= limit {
            return Err(TraceRefusal::Capacity);
        }
        self.seen.insert(id);
        Ok(())
    }
}

fn attempt_capacity_refused() -> Response {
    trace_refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "worker_attempt_capacity",
        "process-local attempt tracking capacity exhausted; drain and reconcile before an authorized fresh Worker",
    )
}

fn trace_refused(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (
        status,
        Json(json!({"error":{"message":message,"type":"invalid_request_error","code":code}})),
    )
        .into_response()
}

struct Inner {
    config: Config,
    owner_instance_id: String,
    store: Store,
    engine: Engine,
    active: RwLock<Option<Active>>,
    activation: Mutex<()>,
    recovery: Mutex<Cache>,
    client_traces: Mutex<ProcessTraces>,
    thermal: Option<crate::worker_thermal::Guard>,
}
#[derive(Clone)]
pub struct Worker(Arc<Inner>);

fn error(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(json!({"error":{"message":message,"type":"invalid_request_error"}})),
    )
        .into_response()
}
fn unavailable() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "shared Worker is not ready; explicit owner consent and verified resident model required",
    )
}

impl Worker {
    pub async fn bind(store: Store, engine: Engine) -> Result<Option<(TcpListener, Self)>> {
        let Some(config) = Config::read()? else {
            return Ok(None);
        };
        ensure!(
            engine.available(),
            "Worker requires a verified official external engine"
        );
        ensure!(
            !config.require_full_gpu || engine.supports_gpu_offload(),
            "GPU-required Worker has no verified external GPU capability"
        );
        let cuda_thermal = config.require_full_gpu && engine.descriptor()["backend"] == "cuda13";
        ensure!(
            config.thermal_limit.is_none() || cuda_thermal,
            "CUDA thermal limit only applies to a full GPU CUDA13 Worker"
        );
        let thermal = cuda_thermal.then(|| {
            crate::worker_thermal::Guard::new(
                config
                    .thermal_limit
                    .unwrap_or(crate::worker_thermal::DEFAULT_LIMIT_C),
            )
        });
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, config.port))
            .await
            .context("cannot bind Worker loopback port")?;
        let recovery_enabled = config.recovery;
        // Random public process identity for local stale-snapshot defense,
        // not an authentication secret, token, or stable device identifier.
        let mut owner_instance = [0u8; 16];
        getrandom::fill(&mut owner_instance)
            .map_err(|_| anyhow::anyhow!("cannot initialize owner consent instance"))?;
        let worker = Self(Arc::new(Inner {
            config,
            owner_instance_id: hex::encode(owner_instance),
            store,
            engine,
            active: RwLock::new(None),
            activation: Mutex::new(()),
            recovery: Mutex::new(Cache::default()),
            client_traces: Mutex::new(ProcessTraces::default()),
            thermal,
        }));
        if worker.0.thermal.is_some() {
            let weak = Arc::downgrade(&worker.0);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(crate::worker_thermal::POLL).await;
                    let Some(inner) = weak.upgrade() else { break };
                    let worker = Worker(inner);
                    let candidate = worker.0.active.read().await.as_ref().map(|a| a.epoch);
                    if let Some(epoch) = candidate
                        && worker.0.engine.admission().shared_open(epoch)
                        && worker.check_thermal(epoch).is_ok()
                    {
                        // Revoke even if there are no incoming Router requests.
                        // A late result is scoped to this epoch and cannot
                        // open intake or invalidate a newer explicit consent.
                        let _ = worker.probe_thermal(epoch).await;
                    }
                }
            });
        }
        if recovery_enabled {
            let weak = Arc::downgrade(&worker.0);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let Some(inner) = weak.upgrade() else {
                        break;
                    };
                    let live = {
                        let mut cache = inner.recovery.lock().await;
                        cache.trim(Instant::now());
                        cache.has_live()
                    };
                    // Even without an HTTP request, revoke cached response access promptly if
                    // the private owner credential disappears or changes.
                    if live {
                        let _ = Worker(inner).verify_key().await;
                    }
                }
            });
        }
        Ok(Some((listener, worker)))
    }
    pub fn router(&self) -> Router {
        let router = Router::new().route("/v1/models", get(models));
        let router = match &self.0.config.mode {
            Mode::Chat => router.route(CHAT, post(chat)),
            Mode::Embedding { .. } => {
                let router = router.route(EMBEDDINGS, post(embedding));
                if self.0.config.recovery {
                    router
                        .route("/v1/embeddings/recovery", get(recover_embedding))
                        .route(
                            "/v1/embeddings/recovery/capabilities",
                            get(recovery_capabilities),
                        )
                } else {
                    router
                }
            }
        };
        router
            .fallback(|| async { error(StatusCode::NOT_FOUND, "unknown Worker endpoint") })
            .layer(DefaultBodyLimit::max(1024 * 1024))
            .layer(middleware::from_fn_with_state(self.clone(), authenticate))
            .layer(middleware::from_fn(api::local_only))
            .with_state(self.clone())
    }
    fn authorized(&self, headers: &HeaderMap) -> bool {
        authorized_hash(headers, &self.0.config.key_hash)
    }
    async fn verify_key(&self) -> Result<()> {
        let path = self.0.config.key_path.clone();
        let expected = self.0.config.key_hash;
        // Only a correctly authenticated request (or local owner control)
        // reaches disk. Never log an invalid credential or restore consent.
        let valid = tokio::task::spawn_blocking(move || {
            read_key(&path).is_ok_and(|actual| bool::from(actual.ct_eq(&expected)))
        })
        .await
        .unwrap_or(false);
        if !valid {
            self.0.engine.admission().revoke_shared();
            self.0.recovery.lock().await.clear();
        }
        ensure!(
            valid,
            "private Worker credential changed or became unavailable"
        );
        Ok(())
    }
    fn profile_matches(&self, model: &Model, epoch: u64) -> bool {
        self.0
            .config
            .serving_profile_sha256
            .as_ref()
            .is_none_or(|expected| {
                self.0
                    .engine
                    .verified_serving_profile(model, epoch)
                    .is_some_and(|value| value["profile_sha256"].as_str() == Some(expected))
            })
    }
    async fn probe_thermal(&self, epoch: u64) -> bool {
        let Some(guard) = &self.0.thermal else {
            return true;
        };
        let started = Instant::now();
        let temperature = crate::hardware::cuda_thermal_celsius().await;
        guard.record(epoch, temperature, started);
        guard.enforce(self.0.engine.admission(), epoch, Instant::now())
    }
    fn check_thermal(&self, epoch: u64) -> Result<()> {
        if self
            .0
            .thermal
            .as_ref()
            .is_some_and(|guard| !guard.enforce(self.0.engine.admission(), epoch, Instant::now()))
        {
            bail!(
                "CUDA shared intake thermal observation is unavailable, stale or above the owner limit"
            );
        }
        Ok(())
    }
    async fn current(&self) -> Result<Active> {
        let a = self
            .0
            .active
            .read()
            .await
            .clone()
            .context("Worker not activated")?;
        let gate = self.0.engine.admission();
        ensure!(gate.shared_open(a.epoch), "Worker consent closed");
        self.check_thermal(a.epoch)?;
        let integrity: Result<()> = async {
            let m = self.0.store.get(&self.0.config.model).await?;
            ensure!(
                serde_json::to_vec(&m)? == serde_json::to_vec(&a.model)?,
                "Worker manifest changed"
            );
            ensure!(
                stamp(&self.0.store.path(&m.digest)?).await? == a.stamp,
                "Worker weight changed"
            );
            ensure!(
                self.0.engine.verified_resident(&m, a.epoch),
                "Worker verified resident model lost"
            );
            ensure!(
                !self.0.config.require_full_gpu
                    || self.0.engine.verified_full_gpu_resident(&m, a.epoch),
                "Worker full GPU residency evidence lost"
            );
            ensure!(
                self.profile_matches(&m, a.epoch),
                "Worker verified serving profile differs"
            );
            Ok(())
        }
        .await;
        if let Err(error) = integrity {
            // Restoring a file or locally loading a model does not restore
            // consent after observed drift. A new owner activation must hash
            // and warm the model again. Never revoke a newer activation.
            gate.revoke_shared_epoch(a.epoch);
            return Err(error);
        }
        self.check_thermal(a.epoch)?;
        ensure!(gate.shared_open(a.epoch), "Worker no longer ready");
        Ok(a)
    }
    async fn trace_capacity(&self) -> TraceCapacity {
        self.0
            .client_traces
            .lock()
            .await
            .capacity(self.0.config.attempt_limit)
    }

    async fn reserve_client_trace(
        &self,
        trace: Option<&ClientTrace>,
    ) -> std::result::Result<(), TraceRefusal> {
        let mut traces = self.0.client_traces.lock().await;
        if let Some(trace) = trace {
            traces.reserve(trace.bytes, self.0.config.attempt_limit)
        } else if traces.capacity(self.0.config.attempt_limit).available() {
            Ok(())
        } else {
            Err(TraceRefusal::Capacity)
        }
    }

    async fn activate(
        &self,
        expected_revision: Option<u64>,
        lease_seconds: Option<u64>,
        thermal_limit: Option<u8>,
    ) -> Result<()> {
        let _serial = self
            .0
            .activation
            .try_lock()
            .context(ActivationStage("activation_busy"))?;
        self.verify_key()
            .await
            .context(ActivationStage("credential"))?;
        ensure!(
            self.trace_capacity().await.available(),
            ActivationStage("attempt_capacity")
        );
        let gate = self.0.engine.admission();
        ensure!(
            gate.snapshot().local_deployment_jobs() == 0,
            ActivationStage("local_deployment_active")
        );
        let epoch = match expected_revision {
            Some(revision) => gate
                .begin_guarded_shared_activation(revision, lease_seconds)
                .context(ActivationStage("admission"))?
                .context(ActivationStage("owner_guard_stale"))?,
            None => gate
                .begin_shared_activation()
                .context(ActivationStage("admission"))?,
        };
        let mut pending = PendingActivation {
            gate: gate.clone(),
            epoch,
            committed: false,
        };
        let result = self.activate_verified(epoch, thermal_limit).await;
        pending.committed = result.is_ok();
        result
    }
    async fn activate_verified(&self, epoch: u64, thermal_limit: Option<u8>) -> Result<()> {
        *self.0.active.write().await = None;
        let m = self
            .0
            .store
            .get(&self.0.config.model)
            .await
            .context(ActivationStage("model_manifest"))?;
        ensure!(
            m.digest == self.0.config.digest,
            ActivationStage("model_pin")
        );
        if crate::qwen_profile::fixed(&m.digest) {
            ensure!(
                crate::qwen_profile::valid_model(&m),
                ActivationStage("fixed_qwen_profile")
            );
        }
        if self.0.config.require_full_gpu {
            require_gpu_model_options(&m.parameters).context(ActivationStage("gpu_policy"))?;
            ensure!(
                m.template.is_empty()
                    && m.messages.is_empty()
                    && m.system.is_empty()
                    && m.details["quantization_level"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty()),
                ActivationStage("gpu_profile_template")
            );
        }
        let path = self
            .0
            .store
            .path(&m.digest)
            .context(ActivationStage("model_path"))?;
        let before = stamp(&path)
            .await
            .context(ActivationStage("weight_stamp"))?;
        ensure!(before.len == m.size, ActivationStage("weight_size"));
        #[cfg(windows)]
        let (load_path, hold) = {
            // Acquire the no-write/no-delete handle before hashing. The
            // native loader reads the canonical path while the same handle
            // remains alive; the engine retains the hold through residency.
            let (canonical, file) = self
                .0
                .store
                .hold_worker_weight(&m.digest)
                .await
                .context(ActivationStage("weight_hold"))?;
            (canonical, Some(file))
        };
        #[cfg(not(windows))]
        let (load_path, hold): (std::path::PathBuf, Option<Arc<std::fs::File>>) =
            (path.clone(), None);
        let mut file = if let Some(guard) = &hold {
            tokio::fs::File::from_std(guard.try_clone().context(ActivationStage("weight_clone"))?)
        } else {
            tokio::fs::File::open(&load_path)
                .await
                .context(ActivationStage("weight_open"))?
        };
        ensure!(
            metadata_stamp(
                &file
                    .metadata()
                    .await
                    .context(ActivationStage("weight_metadata"))?
            )? == before,
            ActivationStage("weight_open_drift")
        );
        let digest = format!(
            "sha256:{:x}",
            hash_file(&mut file)
                .await
                .context(ActivationStage("weight_hash"))?
                .finalize()
        );
        ensure!(
            digest == m.digest
                && metadata_stamp(
                    &file
                        .metadata()
                        .await
                        .context(ActivationStage("weight_metadata"))?
                )? == before
                && stamp(&path)
                    .await
                    .context(ActivationStage("weight_stamp"))?
                    == before,
            ActivationStage("weight_hash_drift")
        );
        // The fixed profile pins actual embedded template bytes, not only
        // a mutable local manifest description. Read the bounded GGUF header
        // after the independently verified complete weight SHA. Windows
        // retains its already-held weight guard; recheck the path stamp.
        if crate::qwen_profile::fixed(&m.digest) {
            let inspected_path = load_path.clone();
            let (details, info) =
                tokio::task::spawn_blocking(move || crate::store::inspect(&inspected_path))
                    .await
                    .context(ActivationStage("fixed_qwen_metadata"))?
                    .context(ActivationStage("fixed_qwen_metadata"))?;
            ensure!(
                details["quantization_level"] == "Q4_K_M"
                    && crate::qwen_profile::template_digest(&info).as_deref()
                        == Some(crate::qwen_profile::TEMPLATE_DIGEST)
                    && info["tokenizer.chat_template"] == m.model_info["tokenizer.chat_template"]
                    && stamp(&path)
                        .await
                        .context(ActivationStage("weight_stamp"))?
                        == before,
                ActivationStage("fixed_qwen_template_drift")
            );
        }
        // Sample immediately before the GPU warm-up. The post-warm-up
        // sample is required again before publishing readiness.
        if let Some(guard) = &self.0.thermal {
            guard
                .begin(
                    epoch,
                    thermal_limit.context(ActivationStage("cuda_thermal"))?,
                )
                .context(ActivationStage("cuda_thermal"))?;
            ensure!(
                self.probe_thermal(epoch).await,
                ActivationStage("cuda_thermal")
            );
        }
        // Real bounded local warm-up, not a fabricated readiness flag.
        let mut out = match &self.0.config.mode {
            Mode::Chat => self
                .0
                .engine
                .submit_activation(
                    m.clone(),
                    load_path,
                    json!({"messages":[{"role":"user","content":"Say hello."}],
                        "options":{"num_predict":4,"temperature":0,"seed":0},"keep_alive":"30m"}),
                    epoch,
                    hold,
                )
                .context(ActivationStage("activation_submit"))?,
            Mode::Embedding { dimensions, .. } => {
                ensure!(
                    crate::prompt::embedding_only(&m),
                    ActivationStage("modality")
                );
                self.0.engine.submit_embedding_activation(
                    m.clone(), load_path,
                    json!({"input":"search_query: hello world","dimensions":dimensions,"truncate":false,"keep_alive":"30m"}),
                    epoch, self.0.config.max_tokens, hold,
                ).context(ActivationStage("activation_submit"))?
            }
        };
        let done = tokio::time::timeout(Duration::from_secs(120), async {
            while let Some(event) = out.recv().await {
                match event {
                    Event::Done(v) => return Ok(v),
                    Event::Error(message) => {
                        let message = format!("{message:#}");
                        // Only fixed categories based on locally generated errors.
                        let category =
                            if message.contains("official completion token accounting mismatch") {
                                "warmup_token_accounting"
                            } else if message.contains("official engine exited") {
                                "warmup_engine_exit"
                            } else if message.contains("official engine request failed") {
                                "warmup_engine_http"
                            } else if message.contains("official engine readiness timeout") {
                                "warmup_engine_timeout"
                            } else if message.contains("official engine authentication") {
                                "warmup_engine_auth"
                            } else {
                                "warmup_engine_other"
                            };
                        bail!(ActivationStage(category))
                    }
                    Event::Text(_) => {}
                }
            }
            bail!(ActivationStage("warmup_interrupted"))
        })
        .await
        .context(ActivationStage("warmup_timeout"))??;
        ensure!(
            done["prompt_eval_count"].as_u64().unwrap_or(0) > 0,
            ActivationStage("warmup_prompt_usage")
        );
        match &self.0.config.mode {
            Mode::Chat => ensure!(
                done["eval_count"].as_u64().unwrap_or(0) > 0,
                ActivationStage("warmup_no_generated_tokens")
            ),
            Mode::Embedding { dimensions, .. } => {
                let vectors = done["embeddings"]
                    .as_array()
                    .context(ActivationStage("warmup_embedding_missing"))?;
                ensure!(
                    vectors.len() == 1 && verified_vector(&vectors[0], *dimensions),
                    ActivationStage("warmup_embedding_invalid")
                );
            }
        }
        let current = self
            .0
            .store
            .get(&m.name)
            .await
            .context(ActivationStage("model_recheck"))?;
        ensure!(
            serde_json::to_vec(&current)? == serde_json::to_vec(&m)?
                && stamp(&path)
                    .await
                    .context(ActivationStage("weight_stamp"))?
                    == before
                && self.0.engine.verified_resident(&m, epoch),
            ActivationStage("model_recheck_drift")
        );
        ensure!(
            !self.0.config.require_full_gpu || self.0.engine.verified_full_gpu_resident(&m, epoch),
            ActivationStage("gpu_residency")
        );
        ensure!(
            self.profile_matches(&m, epoch),
            ActivationStage("serving_profile_pin")
        );
        ensure!(
            self.probe_thermal(epoch).await,
            ActivationStage("cuda_thermal")
        );
        // Recheck after a potentially long warm-up, before publishing readiness.
        self.verify_key()
            .await
            .context(ActivationStage("credential"))?;
        *self.0.active.write().await = Some(Active {
            model: m,
            stamp: before,
            epoch,
        });
        ensure!(
            self.0.engine.admission().finish_shared_activation(epoch),
            ActivationStage("consent_revoked")
        );
        Ok(())
    }
    pub async fn owner_status(&self) -> Value {
        let _ = self.verify_key().await;
        let active = self.current().await.ok();
        let admission = self.0.engine.admission().snapshot();
        let serving_profile = active
            .as_ref()
            .and_then(|a| self.0.engine.verified_serving_profile(&a.model, a.epoch));
        let capacity = self.trace_capacity().await;
        let ready = active.is_some_and(|a| a.epoch == admission.shared_revision())
            && capacity.available()
            && admission.accepting_new_work
            && admission.accepting_shared_work
            && admission.queued < admission.queue_capacity;
        let owner_activation_busy = self.0.activation.try_lock().is_err();
        let owner_guard = if owner_activation_busy {
            Value::Null
        } else {
            json!({"schema":1,"instance_id":self.0.owner_instance_id,
                "revision":admission.shared_revision().to_string(),
                "model_sha256":self.0.config.digest})
        };
        let mut status = json!({"accepting_shared_work":admission.accepting_shared_work,
               "ready":ready,"model":self.0.config.model,
               "owner_activation_in_progress":owner_activation_busy,
               "local_deployment_jobs":admission.local_deployment_jobs(),
               "owner_activation_guard":owner_guard,
               "owner_shared_lease":admission.shared_lease_observation(),
               "model_pin_required":self.0.config.require_model_pin,
               "gpu_required":self.0.config.require_full_gpu,
               "verified_serving_profile":serving_profile,
               "expected_serving_profile_sha256":self.0.config.serving_profile_sha256,
               "shared_usage_observation":self.0.engine.shared_usage_observation(),
               "chat_attempt_capacity":matches!(&self.0.config.mode, Mode::Chat).then_some(capacity),
               "cuda_thermal_admission":self.0.thermal.as_ref().map(|g|g.observation(Instant::now())),
               "scope":"authenticated loopback Worker only; closed on restart or local owner pause"});
        match &self.0.config.mode {
            Mode::Chat => status["modality"] = json!("chat"),
            Mode::Embedding {
                dimensions,
                profile,
            } => {
                status["modality"] = json!("embedding");
                status["embedding_dimensions"] = json!(dimensions);
                status["embedding_input_token_cap"] = json!(self.0.config.max_tokens);
                status["serving_profile_sha256"] = json!(profile);
                status["embedding_recovery_enabled"] = json!(self.0.config.recovery);
                status["embedding_attempt_capacity"] = json!(capacity);
            }
        }
        status
    }
    pub async fn owner_set(&self, request: Consent) -> Response {
        if request.accepting_shared_work {
            if request.lease_seconds.is_some() && request.expected_owner_guard.is_none() {
                return error(
                    StatusCode::BAD_REQUEST,
                    "bounded sharing requires an owner activation guard",
                );
            }
            let expected_revision = match request.expected_owner_guard {
                Some(guard) => {
                    match guard.validate(&self.0.owner_instance_id, &self.0.config.digest) {
                        Ok(revision) => Some(revision),
                        Err(StatusCode::CONFLICT) => return owner_guard_conflict(),
                        Err(_) => {
                            return error(
                                StatusCode::BAD_REQUEST,
                                "invalid owner activation guard",
                            );
                        }
                    }
                }
                None => None, // Existing explicitly invoked owner API remains compatible.
            };
            if expected_revision.is_some_and(|revision| {
                self.0.engine.admission().snapshot().shared_revision() != revision
            }) {
                return owner_guard_conflict();
            }
            let thermal_limit = match crate::worker_thermal::consent_limit(
                self.0.thermal.as_ref().map(|g| g.ceiling()),
                request.cuda_thermal_limit_c,
                expected_revision.is_some(),
            ) {
                Ok(value) => value,
                Err(_) => {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "CUDA thermal selection requires explicit current owner guard and an approved limit; other backends must omit it",
                    );
                }
            };
            if let Err(error) = self
                .activate(expected_revision, request.lease_seconds, thermal_limit)
                .await
            {
                let stage = error
                    .downcast_ref::<ActivationStage>()
                    .map_or("unknown", |stage| stage.0);
                if stage == "owner_guard_stale" {
                    return owner_guard_conflict();
                }
                if stage == "local_deployment_active" {
                    return trace_refused(
                        StatusCode::CONFLICT,
                        "local_deployment_active",
                        "local deployment is still running; wait or cancel before authorizing shared work",
                    );
                }
                if stage == "attempt_capacity" {
                    return attempt_capacity_refused();
                }
                if stage == "cuda_thermal" {
                    return trace_refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "worker_cuda_thermal_guard",
                        "CUDA shared intake thermal guard refused activation; check cooling and supported single-device telemetry, then explicitly authorize again",
                    );
                }
                eprintln!("worker_activation_failed stage={stage}");
                return unavailable();
            }
        } else {
            // Closing consent is deliberately unconditional; a stale snapshot
            // must never stop the owner from revoking further shared work.
            if request.expected_owner_guard.is_some()
                || request.lease_seconds.is_some()
                || request.cuda_thermal_limit_c.is_some()
            {
                return error(
                    StatusCode::BAD_REQUEST,
                    "pause does not take an activation guard, lease or thermal selection",
                );
            }
            self.0.engine.admission().revoke_shared();
        }
        api::json(self.owner_status().await)
    }
}

fn authorized_hash(headers: &HeaderMap, key_hash: &[u8; 32]) -> bool {
    let mut h = headers.get_all(header::AUTHORIZATION).iter();
    let Some(raw) = h.next().and_then(|v| v.as_bytes().strip_prefix(b"Bearer ")) else {
        return false;
    };
    if h.next().is_some() || !(32..=256).contains(&raw.len()) {
        return false;
    }
    let hash: [u8; 32] = Sha256::digest(raw).into();
    bool::from(hash.ct_eq(key_hash))
}
async fn authenticate(State(worker): State<Worker>, req: Request, next: Next) -> Response {
    if !worker.authorized(req.headers()) {
        return error(StatusCode::UNAUTHORIZED, "Worker authentication required");
    }
    if worker.verify_key().await.is_err() {
        return error(StatusCode::UNAUTHORIZED, "Worker authentication required");
    }
    next.run(req).await
}
const MODEL_PIN_HEADER: &str = "x-burncloud-model-sha256";

/// An optional request pin lets a Router bind admission to the exact weight
/// it saw at readiness time, even if a local alias is reused after restart.
/// Preserve legacy clients that omit the header; never accept an ambiguous
/// or noncanonical pin. This is a trusted loopback contract, not attestation.
fn check_model_pin(headers: &HeaderMap, expected: &str) -> Result<(), StatusCode> {
    let mut pins = headers.get_all(MODEL_PIN_HEADER).iter();
    let Some(value) = pins.next() else {
        return Ok(());
    };
    if pins.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if !canonical_pin(value) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if value != expected {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum BindingRefusal {
    ProfileInvalid,
    ProfileMismatch,
    EpochInvalid,
    EpochMismatch,
}
impl BindingRefusal {
    fn response(self) -> Response {
        let (status, code, message) = match self {
            Self::ProfileInvalid => (
                StatusCode::BAD_REQUEST,
                "worker_serving_profile_pin_invalid",
                "invalid or duplicate Worker serving profile pin",
            ),
            Self::ProfileMismatch => (
                StatusCode::CONFLICT,
                "worker_serving_profile_pin_mismatch",
                "Worker serving profile differs from requested pin",
            ),
            Self::EpochInvalid => (
                StatusCode::BAD_REQUEST,
                "worker_readiness_binding_invalid",
                "canonical Worker instance and consent epoch must be supplied together",
            ),
            Self::EpochMismatch => (
                StatusCode::CONFLICT,
                "worker_readiness_binding_mismatch",
                "Worker instance or consent epoch differs from requested binding",
            ),
        };
        trace_refused(status, code, message)
    }
}

fn has_chat_binding(headers: &HeaderMap) -> bool {
    [PROFILE_PIN_HEADER, INSTANCE_HEADER, EPOCH_HEADER]
        .iter()
        .any(|name| headers.contains_key(*name))
}

fn check_chat_binding(
    headers: &HeaderMap,
    profile_pin: &str,
    instance: &str,
    epoch: u64,
) -> std::result::Result<(), BindingRefusal> {
    if headers.contains_key(PROFILE_PIN_HEADER) {
        let pin = one_header(headers, PROFILE_PIN_HEADER)
            .filter(|pin| canonical_pin(pin))
            .ok_or(BindingRefusal::ProfileInvalid)?;
        if pin != profile_pin {
            return Err(BindingRefusal::ProfileMismatch);
        }
    }
    check_epoch_binding(headers, instance, epoch)
}

fn check_epoch_binding(
    headers: &HeaderMap,
    instance: &str,
    epoch: u64,
) -> std::result::Result<(), BindingRefusal> {
    if headers.contains_key(INSTANCE_HEADER) || headers.contains_key(EPOCH_HEADER) {
        let requested_instance = one_header(headers, INSTANCE_HEADER)
            .filter(|value| {
                value.len() == 32
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            .ok_or(BindingRefusal::EpochInvalid)?;
        let requested_epoch = one_header(headers, EPOCH_HEADER)
            .and_then(|raw| {
                raw.parse::<u64>()
                    .ok()
                    .filter(|value| *value > 0 && raw == value.to_string())
            })
            .ok_or(BindingRefusal::EpochInvalid)?;
        if requested_instance != instance || requested_epoch != epoch {
            return Err(BindingRefusal::EpochMismatch);
        }
    }
    Ok(())
}

fn canonical_pin(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    })
}

fn verified_vector(v: &Value, dimensions: u64) -> bool {
    let Some(values) = v.as_array() else {
        return false;
    };
    if values.len() as u64 != dimensions {
        return false;
    }
    let norm: Option<f64> = values
        .iter()
        .map(|x| x.as_f64().filter(|a| a.is_finite()).map(|a| a * a))
        .sum();
    norm.is_some_and(|n| n.is_finite() && (n - 1.).abs() < 1e-4)
}

// The authenticated listing is an observation, not a lease or real GPU
// attestation. Its binding must be the same local instance and owner epoch
// echoed by correlated responses; never advertise an incomplete profile.
fn readiness_binding(
    instance: &str,
    epoch: u64,
    model_digest: &str,
    profile: &Value,
    gpu_required: bool,
) -> Option<Value> {
    let profile_pin = profile["profile_sha256"]
        .as_str()
        .filter(|p| canonical_pin(p))?;
    let record = &profile["profile"];
    let full_gpu = record["full_gpu_offload_observed"].as_bool()?;
    if epoch == 0
        || instance.len() != 32
        || !instance
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || !canonical_pin(model_digest)
        || record["weight_sha256"].as_str() != Some(model_digest)
        || (gpu_required && !full_gpu)
    {
        return None;
    }
    Some(
        json!({"schema":1,"instance_id":instance,"consent_epoch":epoch.to_string(),
        "model_sha256":model_digest,"serving_profile_sha256":profile_pin,
        "gpu_required":gpu_required,"full_gpu_offload_observed":full_gpu}),
    )
}

async fn models(State(worker): State<Worker>) -> Json<Value> {
    // Obtain the active binding, then sample attempt capacity. Recheck the
    // profile, thermal guard and same owner epoch after the last await so a
    // concurrent revoke/rewarm cannot publish an unbound identity.
    let active = worker.current().await.ok();
    let capacity = worker.trace_capacity().await;
    let live_active = active.and_then(|a| {
        if !capacity.available() {
            return None;
        }
        let profile = worker
            .0
            .engine
            .verified_serving_profile(&a.model, a.epoch)?;
        let binding = readiness_binding(
            &worker.0.owner_instance_id,
            a.epoch,
            &a.model.digest,
            &profile,
            worker.0.config.require_full_gpu,
        )?;
        if worker
            .0
            .config
            .serving_profile_sha256
            .as_ref()
            .is_some_and(|expected| {
                binding["serving_profile_sha256"].as_str() != Some(expected.as_str())
            })
            || worker.check_thermal(a.epoch).is_err()
        {
            return None;
        }
        let availability = worker.0.engine.admission().shared_availability(a.epoch);
        if availability == SharedAvailability::Closed {
            return None;
        }
        Some((a, binding, availability))
    });
    // Queue saturation is not a loss of the verified local identity. This
    // separate authenticated observation never admits a job or authorizes
    // a Router heartbeat; a trusted verifier must independently bind an
    // existing actual GPU receipt and decide its own heartbeat policy.
    let liveness = live_active.as_ref().map(|(_, binding, availability)| {
        json!({"schema":1,"state":if *availability == SharedAvailability::Dispatchable {
            "dispatchable"
        } else {
            "queue_saturated"
        },"binding":binding})
    });
    // Preserve the existing ready=false / null readiness / empty data
    // contract whenever the Worker cannot presently accept another job.
    let ready_active = live_active
        .filter(|(_, _, availability)| *availability == SharedAvailability::Dispatchable);
    let ready = ready_active.is_some();
    let binding = ready_active.as_ref().map(|(_, binding, _)| binding.clone());
    let (schema, data) = match &worker.0.config.mode {
        Mode::Chat => (1, ready_active.map_or_else(|| json!([]), |(a, _, _)| json!([{
            "id":a.model.name,"object":"model","burncloud_model_sha256":a.model.digest
        }]))),
        Mode::Embedding { dimensions, profile } => (2, ready_active.map_or_else(|| json!([]), |(a, _, _)| json!([{
            "id":a.model.name,"object":"model","burncloud_model_sha256":a.model.digest,
            "burncloud_modality":"embedding","burncloud_embedding_dimensions":dimensions,
            "burncloud_serving_profile_sha256":profile
        }]))),
    };
    let mut result = json!({"object":"list","ready":ready,"burncloud_readiness_schema":schema,
        "burncloud_model_pin_required":worker.0.config.require_model_pin,"burncloud_gpu_required":worker.0.config.require_full_gpu,
        "burncloud_verified_serving_profile_sha256":binding.as_ref().and_then(|v|v["serving_profile_sha256"].as_str()),
        "burncloud_readiness_observation":binding,"burncloud_liveness_observation":liveness,"data":data});
    let capacity_key = match &worker.0.config.mode {
        Mode::Chat => "burncloud_chat_attempt_capacity",
        Mode::Embedding { .. } => "burncloud_embedding_attempt_capacity",
    };
    result[capacity_key] = json!(capacity);
    Json(result)
}
// serde_json::Value alone overwrites duplicate object members. Reject
// ambiguous chat or embedding wire input before consuming an attempt/admission.
struct UniqueRequestValue(Value);
impl<'de> Deserialize<'de> for UniqueRequestValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueRequestValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unambiguous JSON value")
            }
            fn visit_bool<E: serde::de::Error>(
                self,
                v: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRequestValue(Value::Bool(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRequestValue(Value::Number(v.into())))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRequestValue(Value::Number(v.into())))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                let number = serde_json::Number::from_f64(v)
                    .ok_or_else(|| E::custom("nonfinite JSON number"))?;
                Ok(UniqueRequestValue(Value::Number(number)))
            }
            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRequestValue(Value::String(v.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRequestValue(Value::String(v)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRequestValue(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element::<UniqueRequestValue>()? {
                    out.push(v.0);
                }
                Ok(UniqueRequestValue(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    if out.contains_key(&k) {
                        return Err(A::Error::custom("duplicate JSON member"));
                    }
                    out.insert(k, map.next_value::<UniqueRequestValue>()?.0);
                }
                Ok(UniqueRequestValue(Value::Object(out)))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

fn parse_shared_request(raw: &[u8]) -> Option<Value> {
    serde_json::from_slice::<UniqueRequestValue>(raw)
        .ok()
        .map(|value| value.0)
}

fn checked_request(mut b: Value, model: &str, cap: u64) -> Result<Value> {
    let obj = b.as_object().context("expected JSON object")?;
    for k in obj.keys() {
        ensure!(
            matches!(
                k.as_str(),
                "model"
                    | "messages"
                    | "max_tokens"
                    | "max_completion_tokens"
                    | "stream"
                    | "stream_options"
                    | "service_tier"
                    | "temperature"
                    | "top_p"
                    | "seed"
                    | "stop"
                    | "presence_penalty"
                    | "frequency_penalty"
                    | "n"
                    | "think"
                    | "response_format"
                    | "chat_template_kwargs"
                    | "modalities"
            ),
            "unsupported Worker chat field"
        );
    }
    // Shared first-edition chat is always hard non-thinking and must not
    // silently truncate input. Accept only the explicit, bounded response
    // formats that can be enforced by the same local engine.
    ensure!(
        obj.get("think").is_none_or(|v| v.as_bool() == Some(false)),
        "shared Worker requires non-thinking mode"
    );
    // Router's fixed Qwen metering adapter explicitly sends this exact
    // non-thinking assertion. It is not a template customization surface:
    // consume the closed shape and keep our independent hard-thinking
    // policy. The public text adapter can likewise assert text modality
    // without changing the bytes presented to the pinned tokenizer.
    ensure!(
        obj.get("chat_template_kwargs")
            .is_none_or(|v| v == &json!({"enable_thinking":false})),
        "shared Worker only accepts the exact hard non-thinking template assertion"
    );
    ensure!(
        obj.get("modalities").is_none_or(|v| v == &json!(["text"])),
        "shared Worker supports only exact text modality"
    );
    ensure!(
        obj.get("response_format")
            .is_none_or(|v| v.as_object().is_some_and(|o| o.len() == 1
                && matches!(
                    o.get("type").and_then(Value::as_str),
                    Some("text" | "json_object")
                ))),
        "unsupported or malformed shared response format"
    );
    // Router's OpenAI adapter unconditionally forwards the default tier.
    // It has no effect on shared Worker scheduling; never accept privileged tiers.
    ensure!(
        obj.get("service_tier")
            .is_none_or(|tier| tier.as_str() == Some("default")),
        "Worker supports only default service tier"
    );
    ensure!(
        b["model"].as_str() == Some(model),
        "unexpected Worker alias"
    );
    let messages = b["messages"]
        .as_array()
        .context("messages must be an array")?;
    ensure!(
        (1..=64).contains(&messages.len()),
        "message count outside Worker bound"
    );
    for m in messages {
        ensure!(
            m.as_object().is_some_and(|o| o.len() == 2)
                && matches!(m["role"].as_str(), Some("system" | "user" | "assistant"))
                && m["content"].as_str().is_some_and(|s| !s.trim().is_empty()),
            "Worker supports plain text messages only"
        );
    }
    ensure!(
        b["stream"].is_null() || b["stream"].is_boolean(),
        "invalid stream"
    );
    if !b["stream_options"].is_null() {
        ensure!(
            b["stream"] == true
                && b["stream_options"]
                    .as_object()
                    .is_some_and(|o| o.len() == 1)
                && b["stream_options"]["include_usage"].is_boolean(),
            "invalid stream_options"
        );
    }
    ensure!(
        b["max_tokens"].is_null() || b["max_completion_tokens"].is_null(),
        "ambiguous token limits"
    );
    let n = if !b["max_completion_tokens"].is_null() {
        &b["max_completion_tokens"]
    } else {
        &b["max_tokens"]
    };
    let n = if n.is_null() {
        cap
    } else {
        n.as_u64().context("invalid token limit")?
    };
    ensure!(n > 0 && n <= cap, "Worker token limit exceeded");
    b.as_object_mut().unwrap().remove("service_tier");
    b.as_object_mut().unwrap().remove("chat_template_kwargs");
    b.as_object_mut().unwrap().remove("modalities");
    b.as_object_mut().unwrap().remove("max_completion_tokens");
    b["max_tokens"] = json!(n);
    b["think"] = json!(false);
    b["truncate"] = json!(false);
    Ok(b)
}
async fn chat(State(worker): State<Worker>, headers: HeaderMap, raw: Bytes) -> Response {
    if worker.0.config.require_model_pin && !headers.contains_key(MODEL_PIN_HEADER) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":{"message":"Worker chat model pin required","type":"invalid_request_error","code":"worker_artifact_pin_required"}})),
        ).into_response();
    }
    if let Err(status) = check_model_pin(&headers, &worker.0.config.digest) {
        let (message, code) = if status == StatusCode::CONFLICT {
            (
                "Worker model digest differs from requested artifact pin",
                "worker_artifact_pin_mismatch",
            )
        } else {
            (
                "invalid or duplicate Worker model SHA-256 pin",
                "worker_artifact_pin_invalid",
            )
        };
        // This specific authenticated response precedes any reservation.
        // A pin-aware Router must not classify unrelated HTTP 409s this way.
        return (
            status,
            Json(json!({"error":{"message":message,"type":"invalid_request_error","code":code}})),
        )
            .into_response();
    }
    let b = match parse_shared_request(&raw)
        .and_then(|b| checked_request(b, &worker.0.config.model, worker.0.config.max_tokens).ok())
        .filter(|b| {
            !crate::qwen_profile::fixed(&worker.0.config.digest)
                || crate::qwen_profile::valid_messages(&b["messages"])
        }) {
        Some(b) => b,
        None => {
            return error(
                StatusCode::BAD_REQUEST,
                "invalid or unsupported Worker chat request",
            );
        }
    };
    let trace = match client_trace(&headers) {
        Ok(trace) => trace,
        Err(_) => {
            return trace_refused(
                StatusCode::BAD_REQUEST,
                "worker_attempt_invalid",
                "invalid or duplicate client attempt header",
            );
        }
    };
    let Ok(a) = worker.current().await else {
        return unavailable();
    };
    let profile = if trace.is_some() || has_chat_binding(&headers) {
        let Some(profile) = worker.0.engine.verified_serving_profile(&a.model, a.epoch) else {
            return unavailable();
        };
        let Some(pin) = profile["profile_sha256"]
            .as_str()
            .filter(|p| canonical_pin(p))
        else {
            return unavailable();
        };
        if let Err(refusal) =
            check_chat_binding(&headers, pin, &worker.0.owner_instance_id, a.epoch)
        {
            return refusal.response();
        }
        Some(pin.to_owned())
    } else {
        None
    };
    let correlation = if let Some(trace) = trace.as_ref() {
        let Some(profile_pin) = profile.as_deref() else {
            return unavailable();
        };
        let Some(binding) = ResponseBinding::new(
            trace,
            &a.model.digest,
            profile_pin,
            &worker.0.owner_instance_id,
            a.epoch,
        ) else {
            return unavailable();
        };
        Some(binding)
    } else {
        None
    };
    if let Err(refusal) = worker.reserve_client_trace(trace.as_ref()).await {
        return refusal.response();
    }
    let app = App {
        store: worker.0.store.clone(),
        engine: worker.0.engine.clone(),
        worker: None,
    };
    let response = crate::protocol::infer_shared(app, a.model, b, &worker.0.config.model, a.epoch)
        .await
        .unwrap_or_else(|e| api::failure(CHAT, e));
    bind_successful_response(response, correlation)
}
fn checked_embedding_request(mut b: Value, model: &str, dimensions: u64) -> Result<Value> {
    let obj = b.as_object().context("expected JSON object")?;
    ensure!(
        obj.keys().all(|k| matches!(
            k.as_str(),
            "model" | "input" | "dimensions" | "encoding_format" | "truncate"
        )),
        "unsupported Worker embedding field"
    );
    ensure!(
        b["model"].as_str() == Some(model),
        "unexpected Worker alias"
    );
    ensure!(
        b["dimensions"].is_null() || b["dimensions"].as_u64() == Some(dimensions),
        "Worker embedding dimension differs from profile"
    );
    ensure!(
        b["encoding_format"].is_null() || b["encoding_format"] == "float",
        "Worker embedding supports float vectors only"
    );
    ensure!(
        b["truncate"].is_null() || b["truncate"] == false,
        "Worker embedding must not truncate"
    );
    let valid = |v: &Value| v.as_str().is_some_and(|s| !s.trim().is_empty());
    ensure!(
        valid(&b["input"])
            || b["input"]
                .as_array()
                .is_some_and(|a| (1..=96).contains(&a.len()) && a.iter().all(valid)),
        "Worker embedding requires 1 to 96 nonempty strings"
    );
    b["dimensions"] = json!(dimensions);
    b["truncate"] = json!(false);
    b["keep_alive"] = json!("30m");
    Ok(b)
}

fn embedding_pin_error(status: StatusCode, code: &str, message: &str) -> Response {
    // Only these authenticated pin errors are guaranteed pre-admission.
    (
        status,
        Json(json!({"error":{"message":message,"type":"invalid_request_error","code":code}})),
    )
        .into_response()
}

const ATTEMPT_HEADER: &str = "x-burncloud-worker-attempt";
const RECOVERY_HEADER: &str = "x-burncloud-worker-recovery";
fn one_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut a = headers.get_all(name).iter();
    let v = a.next()?.to_str().ok()?;
    a.next().is_none().then_some(v)
}
fn recovery_id(headers: &HeaderMap) -> Result<Option<String>> {
    if !headers.contains_key(ATTEMPT_HEADER) && !headers.contains_key(RECOVERY_HEADER) {
        return Ok(None);
    }
    let id =
        one_header(headers, ATTEMPT_HEADER).context("unique opaque Worker attempt required")?;
    ensure!(
        id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid Worker attempt"
    );
    ensure!(
        one_header(headers, RECOVERY_HEADER) == Some("true"),
        "explicit Worker recovery consent required"
    );
    Ok(Some(id.to_owned()))
}
async fn recovery_capabilities(State(worker): State<Worker>, headers: HeaderMap) -> Response {
    let Mode::Embedding { profile, .. } = &worker.0.config.mode else {
        return error(StatusCode::NOT_FOUND, "unknown Worker endpoint");
    };
    if !worker.0.config.recovery
        || !headers.contains_key(MODEL_PIN_HEADER)
        || check_model_pin(&headers, &worker.0.config.digest).is_err()
        || one_header(&headers, PROFILE_PIN_HEADER) != Some(profile.as_str())
    {
        return error(
            StatusCode::BAD_REQUEST,
            "exact Worker recovery profile required",
        );
    }
    api::json(
        json!({"schema":1,"scope":"volatile_same_host_opt_in","artifact_sha256":worker.0.config.digest,"serving_profile_sha256":profile,"ttl_seconds":60,"fetch_only":true}),
    )
}
async fn recover_embedding(State(worker): State<Worker>, headers: HeaderMap) -> Response {
    let Mode::Embedding { profile, .. } = &worker.0.config.mode else {
        return error(StatusCode::NOT_FOUND, "unknown Worker endpoint");
    };
    if !worker.0.config.recovery
        || !headers.contains_key(MODEL_PIN_HEADER)
        || check_model_pin(&headers, &worker.0.config.digest).is_err()
        || one_header(&headers, PROFILE_PIN_HEADER) != Some(profile.as_str())
    {
        return error(
            StatusCode::BAD_REQUEST,
            "exact Worker recovery profile required",
        );
    }
    let Ok(Some(id)) = recovery_id(&headers) else {
        return error(
            StatusCode::BAD_REQUEST,
            "valid opaque attempt and recovery consent required",
        );
    };
    match worker.0.recovery.lock().await.lookup(&id, Instant::now()) {
        Lookup::Ready(body) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-burncloud-worker-replayed", "true")
            .body(Body::from(body))
            .unwrap(),
        Lookup::Pending => error(
            StatusCode::CONFLICT,
            "Worker result pending; do not retry inference",
        ),
        Lookup::Unknown => error(
            StatusCode::NOT_FOUND,
            "Worker result unavailable; nonadmission is not established",
        ),
    }
}
async fn embedding(State(worker): State<Worker>, headers: HeaderMap, raw: Bytes) -> Response {
    let Mode::Embedding {
        dimensions,
        profile,
    } = &worker.0.config.mode
    else {
        return error(StatusCode::NOT_FOUND, "unknown Worker endpoint");
    };
    // Both exact pins are mandatory for the new modality; no legacy alias
    // fallback. The profile is owner-configured, not remote attestation.
    if !headers.contains_key(MODEL_PIN_HEADER) {
        return embedding_pin_error(
            StatusCode::BAD_REQUEST,
            "worker_artifact_pin_required",
            "Worker embedding model pin required",
        );
    }
    if let Err(status) = check_model_pin(&headers, &worker.0.config.digest) {
        let code = if status == StatusCode::CONFLICT {
            "worker_artifact_pin_mismatch"
        } else {
            "worker_artifact_pin_invalid"
        };
        return embedding_pin_error(
            status,
            code,
            "Worker embedding model pin invalid or mismatched",
        );
    }
    let mut pins = headers.get_all(PROFILE_PIN_HEADER).iter();
    let Some(raw_pin) = pins.next() else {
        return embedding_pin_error(
            StatusCode::BAD_REQUEST,
            "worker_serving_profile_pin_required",
            "Worker embedding profile pin required",
        );
    };
    let value = raw_pin.to_str().ok();
    if pins.next().is_some() || !value.is_some_and(canonical_pin) {
        return embedding_pin_error(
            StatusCode::BAD_REQUEST,
            "worker_serving_profile_pin_invalid",
            "invalid or duplicate Worker embedding profile pin",
        );
    }
    if value != Some(profile.as_str()) {
        return embedding_pin_error(
            StatusCode::CONFLICT,
            "worker_serving_profile_pin_mismatch",
            "Worker embedding profile pin mismatch",
        );
    }
    let b = match parse_shared_request(&raw)
        .and_then(|b| checked_embedding_request(b, &worker.0.config.model, *dimensions).ok())
    {
        Some(b) => b,
        None => {
            return error(
                StatusCode::BAD_REQUEST,
                "invalid or unsupported Worker embedding request",
            );
        }
    };
    let attempt = match recovery_id(&headers) {
        Ok(Some(id)) if worker.0.config.recovery => Some(id),
        Ok(None) => None,
        _ => {
            return error(
                StatusCode::BAD_REQUEST,
                "explicit owner and request recovery consent required",
            );
        }
    };
    let trace = match client_trace(&headers) {
        Ok(trace) => trace,
        Err(_) => {
            return trace_refused(
                StatusCode::BAD_REQUEST,
                "worker_attempt_invalid",
                "invalid or duplicate client attempt header",
            );
        }
    };
    let Ok(a) = worker.current().await else {
        return unavailable();
    };
    if let Err(refusal) = check_epoch_binding(&headers, &worker.0.owner_instance_id, a.epoch) {
        return refusal.response();
    }
    let correlation = if let Some(trace) = trace.as_ref() {
        let Some(binding) = ResponseBinding::new(
            trace,
            &a.model.digest,
            profile,
            &worker.0.owner_instance_id,
            a.epoch,
        ) else {
            return unavailable();
        };
        Some(binding)
    } else {
        None
    };
    if let Err(refusal) = worker.reserve_client_trace(trace.as_ref()).await {
        return refusal.response();
    }
    let app = App {
        store: worker.0.store.clone(),
        engine: worker.0.engine.clone(),
        worker: None,
    };
    let Some(attempt) = attempt else {
        let response = crate::protocol::infer_shared_embedding(
            app,
            a.model,
            b,
            &worker.0.config.model,
            a.epoch,
            worker.0.config.max_tokens,
        )
        .await
        .unwrap_or_else(|e| api::failure(EMBEDDINGS, e));
        return bind_successful_response(response, correlation);
    };
    let lease = match worker
        .0
        .recovery
        .lock()
        .await
        .reserve(attempt, Instant::now())
    {
        Ok(v) => v,
        Err(Refusal::Duplicate) => {
            return error(
                StatusCode::CONFLICT,
                "Worker attempt already known; do not repeat",
            );
        }
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Worker recovery capacity unavailable",
            );
        }
    };
    // An admitted task must cache its bounded result even if the HTTP caller disconnected.
    let task = worker.clone();
    let response = match tokio::spawn(async move {
        let response = crate::protocol::infer_shared_embedding(
            app,
            a.model,
            b,
            &task.0.config.model,
            a.epoch,
            task.0.config.max_tokens,
        )
        .await
        .unwrap_or_else(|e| api::failure(EMBEDDINGS, e));
        if response.status() != StatusCode::OK {
            task.0
                .recovery
                .lock()
                .await
                .finish(&lease, None, Instant::now());
            return response;
        }
        let (parts, body) = response.into_parts();
        let Ok(raw) = to_bytes(body, 16 * 1024 * 1024).await else {
            task.0
                .recovery
                .lock()
                .await
                .finish(&lease, None, Instant::now());
            return error(StatusCode::BAD_GATEWAY, "Worker response not recoverable");
        };
        let retained =
            task.0
                .recovery
                .lock()
                .await
                .finish(&lease, Some(raw.clone()), Instant::now());
        let mut response = Response::from_parts(parts, Body::from(raw));
        response.headers_mut().insert(
            "x-burncloud-worker-recovery-available",
            if retained {
                header::HeaderValue::from_static("true")
            } else {
                header::HeaderValue::from_static("false")
            },
        );
        response
    })
    .await
    {
        Ok(response) => response,
        Err(_) => error(
            StatusCode::BAD_GATEWAY,
            "Worker response unknown; do not retry inference",
        ),
    };
    bind_successful_response(response, correlation)
}

fn owner_guard_conflict() -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({"error":{"code":"owner_activation_snapshot_stale",
            "message":"owner activation snapshot changed or shared intake already open; read current owner state and confirm again",
            "type":"invalid_request_error"}})),
    )
        .into_response()
}

/// This is an owner-local freshness guard, not an authorization token or
/// attestation. It is only returned on the same-host management endpoint.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerActivationGuard {
    schema: u8,
    instance_id: String,
    revision: String,
    model_sha256: String,
}

impl OwnerActivationGuard {
    fn validate(&self, instance_id: &str, model_sha256: &str) -> Result<u64, StatusCode> {
        if self.schema != 1
            || self.instance_id.len() != 32
            || !self
                .instance_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !canonical_pin(&self.model_sha256)
            || self.revision.is_empty()
            || self.revision.len() > 20
            || !self.revision.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let revision = self
            .revision
            .parse::<u64>()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if revision.to_string() != self.revision {
            return Err(StatusCode::BAD_REQUEST);
        }
        if self.instance_id != instance_id || self.model_sha256 != model_sha256 {
            return Err(StatusCode::CONFLICT);
        }
        Ok(revision)
    }
}

fn deserialize_owner_guard<'de, D>(
    deserializer: D,
) -> Result<Option<OwnerActivationGuard>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Omission preserves existing explicit owner clients; an explicitly null
    // guard is malformed, not a silent opt-out of the freshness check.
    OwnerActivationGuard::deserialize(deserializer).map(Some)
}

fn deserialize_owner_lease<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let seconds = u64::deserialize(deserializer)?;
    if !(1..=MAX_OWNER_LEASE_SECONDS).contains(&seconds) {
        return Err(serde::de::Error::custom(
            "owner lease seconds outside supported range",
        ));
    }
    Ok(Some(seconds))
}

fn deserialize_owner_thermal<'de, D>(deserializer: D) -> Result<Option<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let limit = u8::deserialize(deserializer)?;
    if !(50..=crate::worker_thermal::DEFAULT_LIMIT_C).contains(&limit) {
        return Err(serde::de::Error::custom(
            "CUDA thermal limit outside supported range",
        ));
    }
    Ok(Some(limit))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    pub accepting_shared_work: bool,
    #[serde(default, deserialize_with = "deserialize_owner_guard")]
    expected_owner_guard: Option<OwnerActivationGuard>,
    #[serde(default, deserialize_with = "deserialize_owner_lease")]
    lease_seconds: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_owner_thermal")]
    cuda_thermal_limit_c: Option<u8>,
}

#[cfg(test)]
mod trace_tests {
    use super::*;

    #[test]
    fn readiness_binding_refuses_incomplete_mismatched_and_cpu_gpu_required() {
        let instance = "a".repeat(32);
        let weight = format!("sha256:{}", "b".repeat(64));
        let profile_pin = format!("sha256:{}", "c".repeat(64));
        let profile = json!({"profile_sha256":profile_pin,"profile":{
            "weight_sha256":weight,"full_gpu_offload_observed":false,
            "private_fixture":"never exposed"}});
        let ready = readiness_binding(&instance, 2, &weight, &profile, false).unwrap();
        assert_eq!(
            ready,
            json!({"schema":1,"instance_id":instance,"consent_epoch":"2",
            "model_sha256":weight,"serving_profile_sha256":profile_pin,
            "gpu_required":false,"full_gpu_offload_observed":false})
        );
        assert!(readiness_binding(&instance, 2, &weight, &profile, true).is_none());
        assert!(readiness_binding(&instance, 0, &weight, &profile, false).is_none());
        assert!(readiness_binding("invalid", 2, &weight, &profile, false).is_none());
        assert!(readiness_binding(&instance, 2, &profile_pin, &profile, false).is_none());
        assert!(readiness_binding(&instance, 2, &weight, &Value::Null, false).is_none());
        let mut malformed = profile.clone();
        malformed["profile_sha256"] = json!("invalid");
        assert!(readiness_binding(&instance, 2, &weight, &malformed, false).is_none());
        let mut malformed = profile.clone();
        malformed["profile"]["full_gpu_offload_observed"] = Value::Null;
        assert!(readiness_binding(&instance, 2, &weight, &malformed, false).is_none());
        let mut gpu = profile;
        gpu["profile"]["full_gpu_offload_observed"] = json!(true);
        assert_eq!(
            readiness_binding(&instance, 3, &weight, &gpu, true).unwrap()["consent_epoch"],
            "3"
        );
    }

    #[test]
    fn optional_chat_binding_requires_exact_profile_instance_and_epoch() {
        let profile = format!("sha256:{}", "a".repeat(64));
        let instance = "b".repeat(32);
        let mut headers = HeaderMap::new();
        assert!(!has_chat_binding(&headers));
        assert_eq!(check_chat_binding(&headers, &profile, &instance, 2), Ok(()));
        headers.insert(PROFILE_PIN_HEADER, profile.parse().unwrap());
        assert!(has_chat_binding(&headers));
        assert_eq!(check_chat_binding(&headers, &profile, &instance, 2), Ok(()));
        headers.append(PROFILE_PIN_HEADER, profile.parse().unwrap());
        assert_eq!(
            check_chat_binding(&headers, &profile, &instance, 2),
            Err(BindingRefusal::ProfileInvalid)
        );
        headers.insert(PROFILE_PIN_HEADER, profile.to_uppercase().parse().unwrap());
        assert_eq!(
            check_chat_binding(&headers, &profile, &instance, 2),
            Err(BindingRefusal::ProfileInvalid)
        );
        let wrong_pin = format!("sha256:{}", "c".repeat(64));
        headers.insert(PROFILE_PIN_HEADER, wrong_pin.parse().unwrap());
        assert_eq!(
            check_chat_binding(&headers, &profile, &instance, 2),
            Err(BindingRefusal::ProfileMismatch)
        );
        headers.insert(PROFILE_PIN_HEADER, profile.parse().unwrap());
        headers.insert(INSTANCE_HEADER, instance.parse().unwrap());
        assert_eq!(
            check_chat_binding(&headers, &profile, &instance, 2),
            Err(BindingRefusal::EpochInvalid)
        );
        for raw in ["0", "02", "+2", "bad", "18446744073709551616"] {
            headers.insert(EPOCH_HEADER, raw.parse().unwrap());
            assert_eq!(
                check_chat_binding(&headers, &profile, &instance, 2),
                Err(BindingRefusal::EpochInvalid)
            );
        }
        headers.insert(EPOCH_HEADER, "2".parse().unwrap());
        assert_eq!(check_chat_binding(&headers, &profile, &instance, 2), Ok(()));
        assert_eq!(
            check_chat_binding(&headers, &profile, &instance, 3),
            Err(BindingRefusal::EpochMismatch)
        );
        assert_eq!(
            check_chat_binding(&headers, &profile, &"d".repeat(32), 2),
            Err(BindingRefusal::EpochMismatch)
        );
        headers.append(EPOCH_HEADER, "2".parse().unwrap());
        assert_eq!(
            check_chat_binding(&headers, &profile, &instance, 2),
            Err(BindingRefusal::EpochInvalid)
        );
        headers.insert(EPOCH_HEADER, "2".parse().unwrap());
        headers.append(INSTANCE_HEADER, instance.parse().unwrap());
        assert_eq!(
            check_chat_binding(&headers, &profile, &instance, 2),
            Err(BindingRefusal::EpochInvalid)
        );
        headers.remove(INSTANCE_HEADER);
        assert_eq!(
            check_chat_binding(&headers, &profile, &instance, 2),
            Err(BindingRefusal::EpochInvalid)
        );
    }

    #[test]
    fn accepts_only_canonical_router_uuid_and_refuses_ambiguous_headers() {
        let mut h = HeaderMap::new();
        assert!(client_trace(&h).unwrap().is_none());
        let valid = "12345678-1234-4abc-8abc-123456789abc";
        h.insert(CLIENT_TRACE_HEADER, valid.parse().unwrap());
        assert_eq!(
            client_trace(&h).unwrap().unwrap().header.to_str().unwrap(),
            valid
        );
        for invalid in [
            "12345678-1234-4ABC-8abc-123456789abc",
            "12345678-1234-1abc-8abc-123456789abc",
            "12345678-1234-4abc-7abc-123456789abc",
            "not-a-uuid",
            "1234567812344abc8abc123456789abc",
        ] {
            h.insert(CLIENT_TRACE_HEADER, invalid.parse().unwrap());
            assert!(client_trace(&h).is_err());
        }
        h.insert(CLIENT_TRACE_HEADER, valid.parse().unwrap());
        h.append(CLIENT_TRACE_HEADER, valid.parse().unwrap());
        assert!(client_trace(&h).is_err());
    }

    #[test]
    fn capacity_reports_retirement_without_evicting_attempt_history() {
        let mut book = ProcessTraces::default();
        assert_eq!(book.capacity(2).state, "available");
        assert_eq!(book.capacity(2).remaining, 2);
        assert_eq!(book.reserve([1; 16], 2), Ok(()));
        assert_eq!(book.capacity(2).state, "retire-recommended");
        assert_eq!(book.capacity(2).retire_at_remaining, 1);
        assert_eq!(book.reserve([1; 16], 2), Err(TraceRefusal::Duplicate));
        assert_eq!(book.reserve([2; 16], 2), Ok(()));
        assert_eq!(book.capacity(2).state, "exhausted");
        assert!(!book.capacity(2).available());
        assert_eq!(book.reserve([3; 16], 2), Err(TraceRefusal::Capacity));
        assert_eq!(book.capacity(2).consumed, 2);
        assert_eq!(book.reserve([1; 16], 2), Err(TraceRefusal::Duplicate));
        assert_eq!(attempt_limit_policy(None).unwrap(), MAX_PROCESS_TRACES);
        assert_eq!(attempt_limit_policy(Some("2")).unwrap(), 2);
        for raw in ["0", "02", "+2", "131073", "bad"] {
            assert!(attempt_limit_policy(Some(raw)).is_err());
        }
    }

    #[test]
    fn process_trace_refuses_replay_and_has_no_evicting_capacity_bypass() {
        let mut book = ProcessTraces::default();
        assert_eq!(book.reserve([1; 16], 2), Ok(()));
        assert_eq!(book.reserve([1; 16], 2), Err(TraceRefusal::Duplicate));
        assert_eq!(book.reserve([2; 16], 2), Ok(()));
        assert_eq!(book.reserve([3; 16], 2), Err(TraceRefusal::Capacity));
        assert_eq!(book.reserve([1; 16], 2), Err(TraceRefusal::Duplicate));
        assert_eq!(book.seen.len(), 2);
        // Restart deliberately loses process-local observations; this is
        // not durable exactly-once authority.
        assert_eq!(ProcessTraces::default().reserve([1; 16], 2), Ok(()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_activation_guard_is_canonical_instance_and_model_bound() {
        let id = "ab".repeat(16);
        let pin = format!("sha256:{}", "a".repeat(64));
        let mut guard = OwnerActivationGuard {
            schema: 1,
            instance_id: id.clone(),
            revision: "42".into(),
            model_sha256: pin.clone(),
        };
        assert_eq!(guard.validate(&id, &pin), Ok(42));
        assert_eq!(
            guard.validate(&"cd".repeat(16), &pin),
            Err(StatusCode::CONFLICT)
        );
        assert_eq!(
            guard.validate(&id, &format!("sha256:{}", "b".repeat(64))),
            Err(StatusCode::CONFLICT)
        );
        for bad in ["", "01", "+1", "-1", "1 ", "18446744073709551616"] {
            guard.revision = bad.into();
            assert_eq!(guard.validate(&id, &pin), Err(StatusCode::BAD_REQUEST));
        }
        guard.revision = u64::MAX.to_string();
        assert_eq!(guard.validate(&id, &pin), Ok(u64::MAX));
        guard.schema = 2;
        assert_eq!(guard.validate(&id, &pin), Err(StatusCode::BAD_REQUEST));
        guard.schema = 1;
        guard.instance_id = id.to_uppercase();
        assert_eq!(guard.validate(&id, &pin), Err(StatusCode::BAD_REQUEST));
        guard.instance_id = id.clone();
        guard.model_sha256 = pin.to_uppercase();
        assert_eq!(guard.validate(&id, &pin), Err(StatusCode::BAD_REQUEST));
        assert!(serde_json::from_value::<Consent>(json!({"accepting_shared_work":true})).is_ok());
        assert!(
            serde_json::from_value::<Consent>(
                json!({"accepting_shared_work":true,"expected_owner_guard":null})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<Consent>(json!({"accepting_shared_work":true,
            "expected_owner_guard":{"schema":1,"instance_id":id,"revision":"0"}}))
            .is_err()
        );
    }

    #[test]
    fn strict_model_pin_policy_is_explicit_and_embedding_never_weakens() {
        let chat = Mode::Chat;
        let embed = Mode::Embedding {
            dimensions: 384,
            profile: format!("sha256:{}", "a".repeat(64)),
        };
        assert!(!model_pin_policy(&chat, None).unwrap());
        assert!(!model_pin_policy(&chat, Some("false")).unwrap());
        assert!(model_pin_policy(&chat, Some("true")).unwrap());
        assert!(model_pin_policy(&embed, None).unwrap());
        assert!(model_pin_policy(&embed, Some("true")).unwrap());
        assert!(model_pin_policy(&embed, Some("false")).is_err());
        for bad in ["", "1", "True", "true ", "optional"] {
            assert!(model_pin_policy(&chat, Some(bad)).is_err());
            assert!(model_pin_policy(&embed, Some(bad)).is_err());
        }
    }

    #[test]
    fn owner_lease_duration_is_explicit_integer_and_bounded() {
        // Absent preserves the explicitly invoked legacy owner API. A
        // provided null, fractional or out-of-range value never opts out.
        assert!(
            serde_json::from_value::<Consent>(json!({"accepting_shared_work": true}))
                .unwrap()
                .lease_seconds
                .is_none()
        );
        for n in [
            json!(null),
            json!(0),
            json!(-1),
            json!(1.5),
            json!("60"),
            json!(true),
            json!(86401),
        ] {
            assert!(
                serde_json::from_value::<Consent>(
                    json!({"accepting_shared_work":true,"lease_seconds":n})
                )
                .is_err()
            );
        }
        for n in [1, 60, MAX_OWNER_LEASE_SECONDS] {
            assert_eq!(
                serde_json::from_value::<Consent>(
                    json!({"accepting_shared_work":true,"lease_seconds":n})
                )
                .unwrap()
                .lease_seconds,
                Some(n)
            );
        }
        assert_eq!(
            serde_json::from_value::<Consent>(json!({"accepting_shared_work":false}))
                .unwrap()
                .lease_seconds,
            None
        );
    }

    #[test]
    fn thermal_owner_selection_wire_is_optional_but_never_null_or_unbounded() {
        for n in [
            json!(null),
            json!("60"),
            json!(60.5),
            json!(true),
            json!(49),
            json!(81),
            json!(-1),
        ] {
            assert!(
                serde_json::from_value::<Consent>(
                    json!({"accepting_shared_work":true,"cuda_thermal_limit_c":n})
                )
                .is_err()
            );
        }
        assert!(
            serde_json::from_value::<Consent>(json!({"accepting_shared_work":true}))
                .unwrap()
                .cuda_thermal_limit_c
                .is_none()
        );
        for n in [50, 60, 80] {
            assert_eq!(
                serde_json::from_value::<Consent>(
                    json!({"accepting_shared_work":true,"cuda_thermal_limit_c":n})
                )
                .unwrap()
                .cuda_thermal_limit_c,
                Some(n)
            );
        }
    }

    #[test]
    fn canceled_activation_only_revokes_its_own_epoch() {
        let gate = Admission::new(2);
        let old = gate
            .begin_guarded_shared_activation(0, Some(60))
            .unwrap()
            .unwrap();
        let pending = PendingActivation {
            gate: gate.clone(),
            epoch: old,
            committed: false,
        };
        drop(pending);
        assert!(!gate.finish_shared_activation(old));
        let next = gate
            .begin_guarded_shared_activation(gate.snapshot().shared_revision(), Some(60))
            .unwrap()
            .unwrap();
        let stale = PendingActivation {
            gate: gate.clone(),
            epoch: old,
            committed: false,
        };
        assert!(gate.finish_shared_activation(next));
        drop(stale);
        assert!(gate.shared_available(next));
        let committed = PendingActivation {
            gate: gate.clone(),
            epoch: next,
            committed: true,
        };
        drop(committed);
        assert!(gate.shared_available(next));
    }

    #[test]
    fn explicit_embedding_profile_is_bounded_and_strict() {
        let model = "worker:latest";
        let good = json!({"model":model,"input":["text","other"],"dimensions":384});
        let checked = checked_embedding_request(good.clone(), model, 384).unwrap();
        assert_eq!(checked["truncate"], false);
        assert_eq!(checked["dimensions"], 384);
        for bad in [
            json!({"model":model,"input":["text",7]}),
            json!({"model":model,"input":["text"," "]}),
            json!({"model":model,"input":vec!["x";97]}),
            json!({"model":model,"input":"text","dimensions":256}),
            json!({"model":model,"input":"text","truncate":true}),
            json!({"model":model,"input":"text","options":{"num_gpu":10000}}),
            json!({"model":model,"input":"text","stream":true}),
            json!({"model":"wrong","input":"text"}),
        ] {
            assert!(checked_embedding_request(bad, model, 384).is_err());
        }
        assert!(verified_vector(&json!([1., 0.]), 2));
        assert!(!verified_vector(&json!([0., 0.]), 2));
        assert!(!verified_vector(&json!([1.]), 2));
        assert!(canonical_pin(&format!("sha256:{}", "a".repeat(64))));
        assert!(!canonical_pin(&format!("sha256:{}", "A".repeat(64))));
    }

    #[test]
    fn model_pin_is_optional_but_canonical_unique_and_exact_when_present() {
        let pin = format!("sha256:{}", "a".repeat(64));
        let mut headers = HeaderMap::new();
        assert_eq!(check_model_pin(&headers, &pin), Ok(()));
        headers.insert(MODEL_PIN_HEADER, pin.parse().unwrap());
        assert_eq!(check_model_pin(&headers, &pin), Ok(()));
        headers.append(MODEL_PIN_HEADER, pin.parse().unwrap());
        assert_eq!(
            check_model_pin(&headers, &pin),
            Err(StatusCode::BAD_REQUEST)
        );
        headers.remove(MODEL_PIN_HEADER);
        let wrong = format!("sha256:{}", "b".repeat(64));
        headers.insert(MODEL_PIN_HEADER, wrong.parse().unwrap());
        assert_eq!(check_model_pin(&headers, &pin), Err(StatusCode::CONFLICT));
        for malformed in [
            "sha256:".into(),
            format!("sha256:{}", "A".repeat(64)),
            format!("{pin},{pin}"),
            "a".repeat(64),
        ] {
            headers.insert(MODEL_PIN_HEADER, malformed.parse().unwrap());
            assert_eq!(
                check_model_pin(&headers, &pin),
                Err(StatusCode::BAD_REQUEST)
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_stamp_rejects_same_size_and_restored_mtime_replacement() -> Result<()> {
        use std::fs::{File, FileTimes};
        use std::time::UNIX_EPOCH;
        let dir = tempfile::tempdir()?;
        let original = dir.path().join("weight");
        let replacement = dir.path().join("replacement");
        let time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for (path, bytes) in [(&original, b"abcd"), (&replacement, b"wxyz")] {
            std::fs::write(path, bytes)?;
            File::options()
                .write(true)
                .open(path)?
                .set_times(FileTimes::new().set_modified(time))?;
        }
        let before = stamp(&original).await?;
        std::fs::rename(&replacement, &original)?;
        let after = stamp(&original).await?;
        // The old length/mtime guard accepted this exact mutation.
        assert_eq!((before.len, before.modified), (after.len, after.modified));
        assert_ne!(before, after);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_stamp_rejects_in_place_rewrite_and_hardlink() -> Result<()> {
        use std::fs::{File, FileTimes};
        use std::time::UNIX_EPOCH;
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("weight");
        let time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        std::fs::write(&p, b"abcd")?;
        File::options()
            .write(true)
            .open(&p)?
            .set_times(FileTimes::new().set_modified(time))?;
        let before = stamp(&p).await?;
        // Even on a filesystem with coarse timestamps the change-time epoch
        // advances, despite restoring the original content length and mtime.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        std::fs::write(&p, b"wxyz")?;
        File::options()
            .write(true)
            .open(&p)?
            .set_times(FileTimes::new().set_modified(time))?;
        let after = stamp(&p).await?;
        assert_eq!((before.len, before.modified), (after.len, after.modified));
        assert_ne!(before, after);
        std::fs::hard_link(&p, dir.path().join("alias"))?;
        assert!(stamp(&p).await.is_err());
        Ok(())
    }

    #[test]
    fn worker_auth_requires_one_exact_bearer() {
        let token = "a".repeat(64);
        let expected: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut headers = HeaderMap::new();
        assert!(!authorized_hash(&headers, &expected));
        headers.insert(header::AUTHORIZATION, "Bearer short".parse().unwrap());
        assert!(!authorized_hash(&headers, &expected));
        let valid = format!("Bearer {token}");
        headers.insert(header::AUTHORIZATION, valid.parse().unwrap());
        assert!(authorized_hash(&headers, &expected));
        headers.append(header::AUTHORIZATION, valid.parse().unwrap());
        assert!(!authorized_hash(&headers, &expected));
    }

    #[test]
    fn shared_input_cap_and_no_native_or_management_parameters() {
        let model = "worker-chat:latest";
        let b = json!({"model":model,"messages":[{"role":"user","content":"hello"}]});
        assert_eq!(
            checked_request(b.clone(), model, 32).unwrap()["max_tokens"],
            32
        );
        let mut bad = b.clone();
        bad["max_tokens"] = json!(33);
        assert!(checked_request(bad, model, 32).is_err());
        let mut bad = b.clone();
        bad["options"] = json!({"num_gpu":10000});
        assert!(checked_request(bad, model, 32).is_err());
        let mut bad = b.clone();
        bad["model"] = json!("other:latest");
        assert!(checked_request(bad, model, 32).is_err());
        let mut bad = b;
        bad["max_tokens"] = json!(1);
        bad["max_completion_tokens"] = json!(1);
        assert!(checked_request(bad, model, 32).is_err());
    }

    #[test]
    fn shared_chat_wire_rejects_duplicate_nested_members_and_nonfinite_values() {
        let good = br#"{"model":"m","temperature":0.25,"chat_template_kwargs":{"enable_thinking":false},"messages":[{"role":"user","content":"abc"}],"modalities":["text"]}"#;
        assert_eq!(
            parse_shared_request(good),
            serde_json::from_slice::<Value>(good).ok()
        );
        for invalid in [
            &br#"{"model":"m","model":"m"}"#[..],
            &br#"{"chat_template_kwargs":{"enable_thinking":true,"enable_thinking":false}}"#[..],
            &br#"{"messages":[{"role":"system","role":"user","content":"a"}]}"#[..],
            &br#"{"messages":[{"role":"user","content":"a","content":"b"}]}"#[..],
            &br#"{"temperature":NaN}"#[..],
            &br#"{"temperature":1e309}"#[..],
            &br#"{"a":1} {"b":2}"#[..],
        ] {
            assert!(parse_shared_request(invalid).is_none());
        }
    }

    #[test]
    fn router_exact_qwen_template_and_text_assertions_are_not_customization() {
        let model = "router-contract:latest";
        let base = json!({"model":model,"messages":[{"role":"user","content":"7 times 8"}],
            "max_tokens":64,"stream":true,"stream_options":{"include_usage":true},
            "service_tier":"default"});
        let plain = checked_request(base.clone(), model, 64).unwrap();
        let mut compatible = base.clone();
        compatible["chat_template_kwargs"] = json!({"enable_thinking":false});
        compatible["modalities"] = json!(["text"]);
        let normalized = checked_request(compatible, model, 64).unwrap();
        assert_eq!(normalized, plain);
        assert_eq!(normalized["think"], false);
        assert_eq!(normalized["truncate"], false);
        for invalid in [
            json!(null),
            json!(false),
            json!({}),
            json!({"enable_thinking":true}),
            json!({"enable_thinking":"false"}),
            json!({"enable_thinking":false,"extra":1}),
            json!({"other":false}),
        ] {
            let mut request = base.clone();
            request["chat_template_kwargs"] = invalid;
            assert!(checked_request(request, model, 64).is_err());
        }
        for invalid in [
            json!(null),
            json!("text"),
            json!([]),
            json!(["audio"]),
            json!(["text", "audio"]),
            json!(["text", "text"]),
        ] {
            let mut request = base.clone();
            request["modalities"] = invalid;
            assert!(checked_request(request, model, 64).is_err());
        }
        let mut contradiction = base;
        contradiction["chat_template_kwargs"] = json!({"enable_thinking":false});
        contradiction["think"] = json!(true);
        assert!(checked_request(contradiction, model, 64).is_err());
    }

    #[test]
    fn router_default_service_tier_is_allowed_without_privilege() {
        let model = "router-contract:latest";
        let b = json!({"model":model,"messages":[{"role":"user","content":"hello"}],
                       "max_tokens":16,"stream":false,"service_tier":"default"});
        let accepted = checked_request(b.clone(), model, 64).unwrap();
        assert!(accepted.get("service_tier").is_none());
        assert_eq!(accepted["max_tokens"], 16);
        for tier in [
            json!("priority"),
            json!("flex"),
            json!("auto"),
            json!(null),
            json!(false),
        ] {
            let mut wrong = b.clone();
            wrong["service_tier"] = tier;
            assert!(checked_request(wrong, model, 64).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_file_permissions_and_symlink_are_rejected() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir()?;
        let key = tmp.path().join("key");
        std::fs::write(&key, "z".repeat(64))?;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))?;
        assert!(read_key(&key).is_err());
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        assert!(read_key(&key).is_ok());
        let link = tmp.path().join("link");
        symlink(&key, &link)?;
        assert!(read_key(&link).is_err());
        let hardlink = tmp.path().join("hardlink");
        std::fs::hard_link(&key, &hardlink)?;
        assert!(read_key(&key).is_err());
        assert!(read_key(&hardlink).is_err());
        std::fs::remove_file(&hardlink)?;
        let initial = read_key(&key)?;
        std::fs::write(&key, "y".repeat(64))?;
        assert_ne!(read_key(&key)?, initial);
        std::fs::remove_file(&key)?;
        assert!(read_key(&key).is_err());
        Ok(())
    }
    #[test]
    fn shared_chat_forces_no_thinking_no_truncation_and_strict_format() {
        let m = "worker-chat:latest";
        let base =
            json!({"model":m,"messages":[{"role":"user","content":"7 times 8"}],"max_tokens":16});
        let got = checked_request(base.clone(), m, 32).unwrap();
        assert_eq!(got["think"], false);
        assert_eq!(got["truncate"], false);
        let mut good = base.clone();
        good["think"] = json!(false);
        good["response_format"] = json!({"type":"json_object"});
        let got = checked_request(good, m, 32).unwrap();
        assert_eq!(got["response_format"], json!({"type":"json_object"}));
        for value in [json!(true), json!(null), json!("false")] {
            let mut bad = base.clone();
            bad["think"] = value;
            assert!(checked_request(bad, m, 32).is_err());
        }
        for value in [
            json!(null),
            json!({"type":"bogus"}),
            json!({"type":"json_object","extra":1}),
            json!({"type":"json_schema","json_schema":{}}),
        ] {
            let mut bad = base.clone();
            bad["response_format"] = value;
            assert!(checked_request(bad, m, 32).is_err());
        }
        let mut truncated = base.clone();
        truncated["truncate"] = json!(true);
        assert!(checked_request(truncated, m, 32).is_err());
        let mut empty = base;
        empty["messages"][0]["content"] = json!("   ");
        assert!(checked_request(empty, m, 32).is_err());
    }
    #[test]
    fn gpu_only_worker_policy_requires_exact_pin_and_full_layer_model_options() {
        assert!(!gpu_policy(None, false).unwrap());
        assert!(gpu_policy(Some("true"), true).unwrap());
        assert!(gpu_policy(Some("true"), false).is_err());
        assert!(gpu_policy(Some("yes"), true).is_err());
        assert!(require_gpu_model_options(&json!({"num_gpu":-1})).is_ok());
        assert!(require_gpu_model_options(&json!({"num_gpu":0})).is_err());
        assert!(require_gpu_model_options(&json!({"num_gpu":4})).is_err());
        let pin = format!("sha256:{}", "a".repeat(64));
        assert!(serving_profile_policy(None, false).unwrap().is_none());
        assert!(serving_profile_policy(Some(pin.clone()), false).is_err());
        assert_eq!(
            serving_profile_policy(Some(pin.clone()), true).unwrap(),
            Some(pin)
        );
        assert!(serving_profile_policy(Some("not-a-pin".into()), true).is_err());
    }
}
