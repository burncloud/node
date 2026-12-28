//! Opt-in authenticated same-host Router worker. No remote administration.
//! A new process never restores shared consent from local intake defaults.
use crate::{
    api::{self, App},
    engine::{Engine, Event},
    store::{Model, Store, hash_file, normalize},
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    body::Bytes,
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
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Mutex, RwLock},
};

const CHAT: &str = "/v1/chat/completions";

struct Config {
    port: u16,
    model: String,
    digest: String,
    key_hash: [u8; 32],
    key_path: std::path::PathBuf,
    max_tokens: u64,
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

impl Config {
    fn read() -> Result<Option<Self>> {
        let port = config_value("BURNCLOUD_WORKER_PORT")?;
        let model = config_value("BURNCLOUD_WORKER_MODEL")?;
        let digest = config_value("BURNCLOUD_WORKER_SHA256")?;
        let key = config_value("BURNCLOUD_WORKER_KEY_FILE")?;
        let max = config_value("BURNCLOUD_WORKER_MAX_TOKENS")?;
        if port.is_none() && model.is_none() && digest.is_none() && key.is_none() && max.is_none() {
            return Ok(None);
        }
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
        Ok(Some(Self {
            port,
            model,
            digest,
            key_hash,
            key_path: key.into(),
            max_tokens,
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
struct Inner {
    config: Config,
    store: Store,
    engine: Engine,
    active: RwLock<Option<Active>>,
    activation: Mutex<()>,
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
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, config.port))
            .await
            .context("cannot bind Worker loopback port")?;
        Ok(Some((
            listener,
            Self(Arc::new(Inner {
                config,
                store,
                engine,
                active: RwLock::new(None),
                activation: Mutex::new(()),
            })),
        )))
    }
    pub fn router(&self) -> Router {
        Router::new()
            .route("/v1/models", get(models))
            .route(CHAT, post(chat))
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
        }
        ensure!(
            valid,
            "private Worker credential changed or became unavailable"
        );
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
        ensure!(
            gate.shared_available(a.epoch),
            "Worker consent closed or queue full"
        );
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
        ensure!(
            gate.shared_available(a.epoch),
            "Worker no longer ready or queue full"
        );
        Ok(a)
    }
    async fn activate(&self) -> Result<()> {
        let _serial = self
            .0
            .activation
            .try_lock()
            .context("Worker activation already running")?;
        self.verify_key().await?;
        let epoch = self.0.engine.admission().begin_shared_activation()?;
        *self.0.active.write().await = None;
        let m = self.0.store.get(&self.0.config.model).await?;
        ensure!(
            m.digest == self.0.config.digest,
            "Worker model digest differs from authorized pin"
        );
        let path = self.0.store.path(&m.digest)?;
        let before = stamp(&path).await?;
        ensure!(before.len == m.size, "Worker model size mismatch");
        #[cfg(windows)]
        let (load_path, hold) = {
            // Acquire the no-write/no-delete handle before hashing. The
            // native loader reads the canonical path while the same handle
            // remains alive; the engine retains the hold through residency.
            let (canonical, file) = self.0.store.hold_worker_weight(&m.digest).await?;
            (canonical, Some(file))
        };
        #[cfg(not(windows))]
        let (load_path, hold): (std::path::PathBuf, Option<Arc<std::fs::File>>) =
            (path.clone(), None);
        let mut file = if let Some(guard) = &hold {
            tokio::fs::File::from_std(guard.try_clone()?)
        } else {
            tokio::fs::File::open(&load_path).await?
        };
        ensure!(
            metadata_stamp(&file.metadata().await?)? == before,
            "Worker weight changed while opening"
        );
        let digest = format!("sha256:{:x}", hash_file(&mut file).await?.finalize());
        ensure!(
            digest == m.digest
                && metadata_stamp(&file.metadata().await?)? == before
                && stamp(&path).await? == before,
            "Worker model hash changed or invalid"
        );
        // Real bounded local warm-up, not a fabricated readiness flag.
        let mut out = self.0.engine.submit_activation(
            m.clone(),
            load_path,
            json!({"messages":[{"role":"user","content":"Say hello."}],
                    "options":{"num_predict":4},"keep_alive":"30m"}),
            epoch,
            hold,
        )?;
        let done = tokio::time::timeout(Duration::from_secs(120), async {
            while let Some(event) = out.recv().await {
                match event {
                    Event::Done(v) => return Ok(v),
                    Event::Error(_) => bail!("Worker warm-up failed"),
                    Event::Text(_) => {}
                }
            }
            bail!("Worker warm-up interrupted")
        })
        .await
        .context("Worker warm-up timed out")??;
        ensure!(
            done["prompt_eval_count"].as_u64().unwrap_or(0) > 0
                && done["eval_count"].as_u64().unwrap_or(0) > 0,
            "Worker warm-up did not generate"
        );
        let current = self.0.store.get(&m.name).await?;
        ensure!(
            serde_json::to_vec(&current)? == serde_json::to_vec(&m)?
                && stamp(&path).await? == before
                && self.0.engine.verified_resident(&m, epoch),
            "Worker model changed during warm-up"
        );
        // Recheck after a potentially long warm-up, before publishing readiness.
        self.verify_key().await?;
        *self.0.active.write().await = Some(Active {
            model: m,
            stamp: before,
            epoch,
        });
        ensure!(
            self.0.engine.admission().finish_shared_activation(epoch),
            "Worker consent revoked during activation"
        );
        Ok(())
    }
    pub async fn owner_status(&self) -> Value {
        let _ = self.verify_key().await;
        let ready = self.current().await.is_ok();
        json!({"accepting_shared_work":self.0.engine.admission().snapshot().accepting_shared_work,
               "ready":ready,"model":self.0.config.model,
               "scope":"authenticated loopback Worker only; closed on restart or local owner pause"})
    }
    pub async fn owner_set(&self, accept: bool) -> Response {
        if accept {
            if self.activate().await.is_err() {
                return unavailable();
            }
        } else {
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
    if !value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    }) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if value != expected {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}

async fn models(State(worker): State<Worker>) -> Json<Value> {
    let active = worker.current().await.ok();
    let ready = active.is_some();
    let data = active.map_or_else(
        || json!([]),
        |a| {
            json!([{
                "id": a.model.name,
                "object": "model",
                "burncloud_model_sha256": a.model.digest
            }])
        },
    );
    Json(json!({"object":"list","ready":ready,"burncloud_readiness_schema":1,"data":data}))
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
            ),
            "unsupported Worker chat field"
        );
    }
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
                && m["content"].as_str().is_some_and(|s| !s.is_empty()),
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
    b.as_object_mut().unwrap().remove("max_completion_tokens");
    b["max_tokens"] = json!(n);
    Ok(b)
}
async fn chat(State(worker): State<Worker>, headers: HeaderMap, raw: Bytes) -> Response {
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
    let b = match serde_json::from_slice(&raw)
        .ok()
        .and_then(|b| checked_request(b, &worker.0.config.model, worker.0.config.max_tokens).ok())
    {
        Some(b) => b,
        None => {
            return error(
                StatusCode::BAD_REQUEST,
                "invalid or unsupported Worker chat request",
            );
        }
    };
    let Ok(a) = worker.current().await else {
        return unavailable();
    };
    let app = App {
        store: worker.0.store.clone(),
        engine: worker.0.engine.clone(),
        worker: None,
    };
    crate::protocol::infer_shared(app, a.model, b, &worker.0.config.model, a.epoch)
        .await
        .unwrap_or_else(|e| api::failure(CHAT, e))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    pub accepting_shared_work: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
