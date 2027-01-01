//! Read-only local model deployment preview. The approved catalog, not a
//! browser-supplied URL, names the weight. This is not an authenticated
//! account/device deployment grant or a commercial price quote.
use crate::{api::App, hardware::Profile};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{io::ErrorKind, path::Path};

fn regular_size(path: &Path) -> Result<Option<u64>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(meta.file_type().is_file(), "non-regular model cache entry");
            Ok(Some(meta.len()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

async fn cache_state(app: &App, profile: Profile) -> Result<&'static str> {
    let digest = profile.digest();
    let path = app.store.path(&digest)?;
    let blob = regular_size(&path)?;
    match app.store.get(profile.model).await {
        Ok(m) => {
            // A manifest/length match is only a candidate: verify all bytes
            // before loading. Never call an unverified cache a download saving.
            if m.digest == digest && m.size == profile.bytes && blob == Some(profile.bytes) {
                return Ok("matching-manifest-unverified");
            }
            return Ok("existing-model-conflict");
        }
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound) => {}
        Err(e) => return Err(e),
    }
    if let Some(size) = blob {
        return Ok(if size == profile.bytes {
            "unbound-blob-unverified"
        } else {
            "existing-model-conflict"
        });
    }
    for ext in ["swarm.part", "partial"] {
        if let Some(bytes) = regular_size(&path.with_extension(ext))? {
            ensure!(bytes <= profile.bytes, "invalid partial model size");
            if bytes > 0 {
                return Ok("partial-unverified");
            }
        }
    }
    Ok("cold")
}

fn shared_open(app: &App) -> bool {
    #[cfg(feature = "inference")]
    {
        app.engine.admission().snapshot().accepting_shared_work
    }
    #[cfg(not(feature = "inference"))]
    {
        let _ = app;
        false
    }
}

/// Distinguish an actual receive-only configuration using a forbidden
/// public relay from absent owner receive consent. No address, grant or
/// authentication material is exposed, and neither condition permits a dial.
fn receive_policy_reason(status: &Value) -> &'static str {
    if status["enabled"] != true
        || status["receive_only"] != true
        || status["auto_seed_enabled"] != false
    {
        return "receive-only-required";
    }
    match (status["relay"].as_bool(), status["relay_policy"].as_str()) {
        (Some(false), Some("disabled")) => "allowed",
        (Some(true), Some("custom")) if status["relay_auth_configured"] == true => "allowed",
        (Some(true), Some("public")) => "public-relay-forbidden",
        (Some(true), Some("custom")) => "relay-auth-required",
        _ => "receive-only-required",
    }
}

fn receive_only_allowed(status: &Value) -> bool {
    receive_policy_reason(status) == "allowed"
}

pub(super) async fn preview(app: &App, profile: Profile) -> Value {
    let cache = cache_state(app, profile).await.unwrap_or("unavailable");
    let available = app
        .store
        .path(&profile.digest())
        .ok()
        .and_then(|path| crate::store::capacity::caller_available_bytes(path.parent()?).ok());
    // Budget for the smallest supported experimental piece geometry (1 MiB),
    // not a promise about allocated sparse checkpoints or future free space.
    let required = crate::store::capacity::required_bytes(
        profile.bytes,
        33 * profile.bytes.div_ceil(1024 * 1024),
    )
    .ok();
    let license_source = if profile.id == "qwen3-4b" {
        "pinned-qwen-upstream-model-card"
    } else {
        "recorded-pinned-registry-license"
    };
    let policy = receive_policy_reason(&app.store.network.status());
    json!({
        "schema":1,
        "target":"this-local-node",
        "profile":profile.id,
        "model":profile.model,
        "sha256":profile.sha256,
        "model_bytes":profile.bytes,
        "cache_state":cache,
        "verified_cache_bytes":0,
        "available_bytes":available,
        "cold_required_bytes":required,
        "space_is_snapshot":true,
        "license_id":"Apache-2.0",
        "license_source":license_source,
        "license_notice_sha256":crate::starter_notice::catalog_notice(profile.id).map(|(_,digest)|digest),
        "price_scope":"local-only-no-billing-request",
        "commercial_price":null,
        "receive_only_allowed":policy=="allowed",
        "receive_policy_reason":policy,
        "shared_intake_open":shared_open(app),
        "new_sharing_authorization":false
    })
}

/// The local UI marks pinned starter requests explicitly. Normal, separately
/// owner-authorized sharing remains a different operation. Refuse before
/// parsing, dialing or writing a ticket if the local starter boundary fails.
pub(super) async fn authorize_fetch(app: &App, body: &Value) -> Result<()> {
    let profile = body["starter_profile"]
        .as_str()
        .and_then(crate::hardware::profile)
        .context("unknown pinned starter profile")?;
    ensure!(
        body["model"] == profile.model
            && body["expected_digest"] == profile.digest()
            && body["expected_bytes"] == profile.bytes
            && body["replace"] == false,
        "starter acquisition differs from the exact catalog pin"
    );
    #[cfg(feature = "inference")]
    ensure!(!shared_open(app), crate::admission::LocalDeploymentBusy);
    ensure!(
        receive_only_allowed(&app.store.network.status()),
        "starter acquisition requires an owner-configured receive-only transport without auto-seeding or public relay"
    );
    #[cfg(feature = "inference")]
    {
        let report = crate::hardware::snapshot_for_engine(
            Some(app.engine.supports_gpu_offload()),
            Some(app.engine.available()),
        )
        .await;
        ensure!(
            report.profiles.iter().any(|p| {
                p.profile.id == profile.id
                    && p.cpu_eligible
                    && (!profile.gpu_required
                        || (p.gpu_eligible && app.engine.descriptor()["backend"] == "cuda13"))
            }),
            "starter engine or observed local hardware does not qualify"
        );
        // Consent may change during the bounded observation above.
        ensure!(!shared_open(app), crate::admission::LocalDeploymentBusy);
        Ok(())
    }
    #[cfg(not(feature = "inference"))]
    {
        anyhow::bail!("local starter deployment requires an inference build")
    }
}

/// Explicit local starter preload/smoke requests may take the same
/// deployment interlock as the actual P2P acquisition. A generic inference
/// request does not acquire this guard. Never accept a marker for a different
/// model, OpenAI-compatible/shared route, or an unpinned requested backend.
#[cfg(feature = "inference")]
pub(super) fn authorize_starter_inference(
    model: &crate::store::Model,
    path: &str,
    body: &Value,
    backend: &Value,
) -> Result<()> {
    if body["starter_profile"].is_null() {
        return Ok(());
    }
    let profile = body["starter_profile"]
        .as_str()
        .and_then(crate::hardware::profile)
        .context("unknown pinned starter profile")?;
    ensure!(
        model.name == profile.model
            && model.digest == profile.digest()
            && model.size == profile.bytes
            && body["expected_digest"] == profile.digest()
            && body["stream"] == false,
        "starter inference differs from the exact catalog pin"
    );
    ensure!(
        match path {
            "/api/generate" => profile.purpose == "chat" || body["prompt"] == "",
            "/api/embed" => profile.purpose == "embedding",
            _ => false,
        },
        "starter inference requires its pinned local purpose"
    );
    if profile.gpu_required {
        ensure!(
            backend["backend"] == "cuda13"
                && body["options"]["num_gpu"] == 10000
                && body["think"] == false,
            "fixed starter requires the pinned CUDA full-layer request without thinking"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "inference")]
    #[test]
    fn starter_inference_marker_cannot_change_pin_purpose_or_cuda_policy() -> Result<()> {
        let profile = crate::hardware::profile("qwen3-4b").unwrap();
        let mut m = crate::store::Model {
            name: profile.model.to_owned(),
            digest: profile.digest(),
            size: profile.bytes,
            ..Default::default()
        };
        let b = json!({"starter_profile":profile.id,"expected_digest":profile.digest(),
             "stream":false,"prompt":"7 times 8","options":{"num_gpu":10000},"think":false});
        let cuda = json!({"backend":"cuda13"});
        assert!(authorize_starter_inference(&m, "/api/generate", &b, &cuda).is_ok());
        assert!(authorize_starter_inference(&m, "/api/embed", &b, &cuda).is_err());
        assert!(authorize_starter_inference(&m, "/v1/chat/completions", &b, &cuda).is_err());
        for (key, value) in [
            ("expected_digest", json!("sha256:wrong")),
            ("stream", json!(true)),
            ("think", json!(true)),
            ("options", json!({"num_gpu":0})),
            ("starter_profile", json!("other")),
        ] {
            let mut invalid = b.clone();
            invalid[key] = value;
            assert!(authorize_starter_inference(&m, "/api/generate", &invalid, &cuda).is_err());
        }
        assert!(
            authorize_starter_inference(&m, "/api/generate", &b, &json!({"backend":"cpu"}))
                .is_err()
        );
        m.size -= 1;
        assert!(authorize_starter_inference(&m, "/api/generate", &b, &cuda).is_err());
        assert!(authorize_starter_inference(&m, "/api/generate", &json!({}), &cuda).is_ok());
        Ok(())
    }

    #[test]
    fn receiver_policy_does_not_treat_seeding_or_public_relay_as_receive_only() {
        let direct = json!({"enabled":true,"receive_only":true,"auto_seed_enabled":false,
            "relay":false,"relay_policy":"disabled"});
        assert!(receive_only_allowed(&direct));
        assert_eq!(receive_policy_reason(&direct), "allowed");
        for (key, value) in [
            ("enabled", json!(false)),
            ("receive_only", json!(false)),
            ("auto_seed_enabled", json!(true)),
            ("relay", json!(true)),
            ("relay_policy", json!("public")),
        ] {
            let mut invalid = direct.clone();
            invalid[key] = value;
            assert!(!receive_only_allowed(&invalid));
        }
        let mut relay = direct;
        relay["relay"] = json!(true);
        relay["relay_policy"] = json!("public");
        assert_eq!(receive_policy_reason(&relay), "public-relay-forbidden");
        assert!(!receive_only_allowed(&relay));
        relay["relay_policy"] = json!("custom");
        assert_eq!(receive_policy_reason(&relay), "relay-auth-required");
        assert!(!receive_only_allowed(&relay));
        relay["relay_auth_configured"] = json!(true);
        assert!(receive_only_allowed(&relay));
    }
}
