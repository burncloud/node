//! Strict codec for Console D12. A checked reply is not a `VerifiedGrant`:
//! the adapter must authenticate TLS against independently approved enrollment.
use crate::p2p::lease::{Binding, MAX_GENERATIONS, MAX_LEASE};
use crate::p2p::{Content, Ticket, raw};
use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

#[cfg(any(feature = "inference", all(test, target_os = "linux")))]
#[path = "wire/https.rs"]
pub(in crate::p2p) mod https;
#[cfg(test)]
#[path = "wire/tests.rs"]
mod tests;

const NAMES: [&str; 2] = [
    "llama-b13799-bin-win-cuda-13.5-x64.zip",
    "cudart-llama-bin-win-cuda-13.5-x64.zip",
];
const MODEL: &str = "qwen3-4b-pilot:q4_k_m";
const MAX_REPLY: usize = 64 * 1024;

fn digest(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.to_string().as_bytes()))
}
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    account: String,
    workload: String,
    device: String,
    assignment_epoch: u64,
    deployment_generation: u64,
    intent: String,
    artifact_manifest: String,
}
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBinding {
    scope: Scope,
    challenge: String,
}
impl From<&Binding> for WireBinding {
    fn from(binding: &Binding) -> Self {
        let s = &binding.scope;
        Self {
            scope: Scope {
                account: URL_SAFE_NO_PAD.encode(s.account),
                workload: URL_SAFE_NO_PAD.encode(s.workload),
                device: URL_SAFE_NO_PAD.encode(s.device),
                assignment_epoch: s.assignment_epoch,
                deployment_generation: s.deployment_generation,
                intent: URL_SAFE_NO_PAD.encode(s.intent),
                artifact_manifest: URL_SAFE_NO_PAD.encode(s.artifact_manifest),
            },
            challenge: hex::encode(binding.challenge),
        }
    }
}
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireResource {
    digest: String,
    bytes: u64,
    legacy_only: bool,
    source_version: String,
}
type Files = [(String, u64, String); 3];

fn fixed_resources() -> Result<(Files, [WireResource; 3])> {
    #[derive(Deserialize)]
    struct Asset {
        name: String,
        id: u64,
        bytes: u64,
        sha256: String,
    }
    #[derive(Deserialize)]
    struct Catalog {
        tag: String,
        assets: Vec<Asset>,
    }
    let catalog: Catalog =
        serde_json::from_str(include_str!("../../../engines/llama-b13799.json"))?;
    ensure!(catalog.tag == "b13799", "wrong fixed engine catalog");
    let mut files = Vec::new();
    let mut versions = Vec::new();
    for name in NAMES {
        let a = catalog
            .assets
            .iter()
            .find(|a| a.name == name)
            .ok_or_else(|| anyhow::anyhow!("fixed engine asset unavailable"))?;
        files.push((a.name.clone(), a.bytes, a.sha256.clone()));
        versions.push(a.id.to_string());
    }
    let model = crate::hardware::profile("qwen3-4b")
        .ok_or_else(|| anyhow::anyhow!("fixed model profile unavailable"))?;
    files.push((
        model
            .source_file
            .ok_or_else(|| anyhow::anyhow!("fixed model file unavailable"))?
            .into(),
        model.bytes,
        model.sha256.into(),
    ));
    versions.push(
        model
            .source_revision
            .ok_or_else(|| anyhow::anyhow!("fixed model revision unavailable"))?
            .into(),
    );
    let files: Files = files
        .try_into()
        .map_err(|_| anyhow::anyhow!("wrong resource count"))?;
    let resources = std::array::from_fn(|i| WireResource {
        digest: format!("sha256:{}", files[i].2),
        bytes: files[i].1,
        legacy_only: i < 2,
        source_version: versions[i].clone(),
    });
    for r in &resources {
        raw(&r.digest)?;
    }
    Ok((files, resources))
}
#[cfg(feature = "inference")]
pub(in crate::p2p) fn is_fixed_resource(digest: &str) -> Result<bool> {
    let (_, resources) = fixed_resources()?;
    Ok(resources.iter().any(|resource| resource.digest == digest))
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Action {
    Authorize,
    Status,
    Renew,
    Revoke,
    Activate,
}
impl Action {
    fn path(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::Status => "status",
            Self::Renew => "renew",
            Self::Revoke => "revoke",
            Self::Activate => "activate",
        }
    }
    fn consent(self) -> Option<&'static str> {
        match self {
            Self::Authorize | Self::Renew => Some("receive_only"),
            Self::Activate => Some("publish_verified"),
            Self::Status | Self::Revoke => None,
        }
    }
}
struct Contract {
    origin: String,
    task: u64,
    binding: WireBinding,
    files: Files,
    resources: [WireResource; 3],
}
#[derive(Clone, Copy)]
struct Stamp {
    wall_ms: i64,
    sent: Instant,
    nonce: [u8; 32],
}
struct Request {
    action: Action,
    generation: u64,
    nonce: String,
    sent_ms: i64,
    sent: Instant,
    body: Vec<u8>,
    activation: Option<Activation>,
}
#[derive(Clone, Eq, PartialEq)]
struct Activation {
    id: String,
    receipt: String,
    generation: u64,
}

// This is a declaration from the independent local verification phase, not
// a grant field and not a way to claim that downloaded bytes have been verified.
struct VerifiedPart {
    resource: WireResource,
    table: String,
    complete: bool,
    origin_bytes: u64,
}
impl Contract {
    fn new(origin: &str, task: u64, binding: &Binding) -> Result<Self> {
        let url =
            reqwest::Url::parse(origin).map_err(|_| anyhow::anyhow!("invalid authority origin"))?;
        ensure!(
            url.scheme() == "https"
                && url.origin().ascii_serialization() == origin
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "authority origin must be exact preapproved HTTPS origin"
        );
        ensure!(
            task > 0
                && i64::try_from(task).is_ok()
                && binding.challenge != [0; 32]
                && (1..=i64::MAX as u64).contains(&binding.scope.assignment_epoch)
                && (1..=i64::MAX as u64).contains(&binding.scope.deployment_generation),
            "invalid receive assignment"
        );
        let (files, resources) = fixed_resources()?;
        let binding = WireBinding::from(binding);
        ensure!(
            binding.scope.artifact_manifest
                == digest(&json!(["burncloud/d12/v1", MODEL, files, resources])),
            "assignment does not bind fixed resources"
        );
        Ok(Self {
            origin: origin.into(),
            task,
            binding,
            files,
            resources,
        })
    }

    fn activation(
        &self,
        current: &Continuity,
        id: [u8; 32],
        proof: &[VerifiedPart; 3],
    ) -> Result<Activation> {
        let generation = current.generation;
        let known = current.contents.each_ref().map(|c| c.index.as_str());
        ensure!(
            (1..=MAX_GENERATIONS as u64).contains(&generation) && id != [0; 32],
            "invalid activation identity"
        );
        for i in 0..3 {
            ensure!(
                proof[i].complete
                    && proof[i].origin_bytes == 0
                    && proof[i].resource == self.resources[i]
                    && proof[i].table == known[i],
                "incomplete independently verified resource"
            );
            raw(known[i])?;
        }
        let id = hex::encode(id);
        let receipt = digest(&json!([
            "burncloud/d12/verified/v1",
            self.task,
            self.binding,
            generation,
            id,
            self.files,
            self.resources,
            known,
            [true, true, true]
        ]));
        Ok(Activation {
            id,
            receipt,
            generation,
        })
    }

    fn request(
        &self,
        action: Action,
        generation: u64,
        stamp: Stamp,
        local_consent: Option<&str>,
        activation: Option<Activation>,
    ) -> Result<Request> {
        let Stamp {
            wall_ms: sent_ms,
            sent,
            nonce,
        } = stamp;
        ensure!(
            sent_ms > 0 && nonce != [0; 32] && local_consent == action.consent(),
            "invalid request time, nonce or local consent"
        );
        ensure!(
            generation <= MAX_GENERATIONS as u64
                && match action {
                    Action::Authorize => generation == 0,
                    Action::Revoke => true,
                    Action::Status | Action::Renew | Action::Activate => generation > 0,
                },
            "invalid request generation"
        );
        ensure!(
            (action == Action::Activate) == activation.is_some()
                && activation
                    .as_ref()
                    .is_none_or(|a| a.generation == generation),
            "activation fields do not match action"
        );
        let nonce = hex::encode(nonce);
        let mut body = json!({"task":self.task,"binding":self.binding,"resources":self.resources,"receive_only":true,
            "generation":generation,"sent_ms":sent_ms,"nonce":nonce});
        if let Some(consent) = local_consent {
            body["local_consent"] = json!(consent);
        }
        if let Some(a) = &activation {
            body["activation_id"] = json!(a.id);
            body["verified_receipt_digest"] = json!(a.receipt);
        }
        let body = serde_json::to_vec(&body)?;
        ensure!(body.len() <= 16 * 1024, "request too large");
        Ok(Request {
            action,
            generation,
            nonce,
            sent_ms,
            sent,
            body,
            activation,
        })
    }

    fn signing_message(&self, request: &Request) -> Vec<u8> {
        let prefix = format!(
            "burncloud/node/v1/resources/{}\n{}\n",
            request.action.path(),
            self.origin
        );
        [prefix.as_bytes(), &request.body].concat()
    }
}
#[derive(Clone, Copy, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Active,
    NaturallyExpired,
    Revoked,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    binding: WireBinding,
    generation: u64,
    #[serde(rename = "status")]
    state: State,
}

// Option values which must be present (explicit null on initial issuance).
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::deserialize(d)
}
fn non_null<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    binding: WireBinding,
    resources: [WireResource; 3],
    receive_only: bool,
    generation: u64,
    #[serde(deserialize_with = "present")]
    previous: Option<u64>,
    expires_at_ms: i64,
    links: [String; 3],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantReply {
    nonce: String,
    server_time_ms: i64,
    status: Status,
    #[serde(deserialize_with = "present")]
    previous_status: Option<Status>,
    grant: Grant,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusReply {
    nonce: String,
    server_time_ms: i64,
    status: Status,
    #[serde(default, deserialize_with = "non_null")]
    expires_at_ms: Option<i64>,
    #[serde(default, deserialize_with = "non_null")]
    publish: Option<bool>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationReply {
    nonce: String,
    server_time_ms: i64,
    status: Status,
    expires_at_ms: i64,
    publish: bool,
    activation_id: String,
    verified_receipt_digest: String,
    activated_at_ms: i64,
}
fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ensure!(bytes.len() <= MAX_REPLY, "authority response too large");
    serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid authority response"))
}
fn correlation(request: &Request, nonce: &str, server_ms: i64, now: Instant) -> Result<()> {
    let elapsed = now
        .checked_duration_since(request.sent)
        .ok_or_else(|| anyhow::anyhow!("invalid response time"))?;
    // The authenticated service checks request clock skew at receipt. Its reply
    // may be later by at most the local request budget. Do not use wall clock
    // changes to prolong a lease.
    let elapsed_ms = i64::try_from(elapsed.as_millis())?;
    ensure!(
        nonce == request.nonce
            && server_ms > 0
            && elapsed <= Duration::from_secs(15)
            && server_ms >= request.sent_ms.saturating_sub(15_000)
            && server_ms <= request.sent_ms.saturating_add(15_000 + elapsed_ms),
        "authority response correlation failed"
    );
    Ok(())
}
fn deadline(request: &Request, server_ms: i64, expires: i64, now: Instant) -> Result<Instant> {
    let remaining = expires
        .checked_sub(server_ms)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|n| *n > 0 && u128::from(*n) <= MAX_LEASE.as_millis())
        .ok_or_else(|| anyhow::anyhow!("invalid authority expiry"))?;
    let end = request
        .sent
        .checked_add(Duration::from_millis(remaining))
        .ok_or_else(|| anyhow::anyhow!("invalid authority deadline"))?;
    ensure!(now < end, "authority expired before response");
    Ok(end)
}
fn status_ok(status: &Status, c: &Contract, generation: u64, state: State) -> bool {
    status.binding == c.binding && status.generation == generation && status.state == state
}
struct Continuity {
    contents: [Content; 3],
    seen: BTreeSet<[u8; 32]>,
    generation: u64,
    expires_at_ms: i64,
    deadline: Instant,
}
struct CheckedGrant {
    // Still confidential, no formatting or persisted representation.
    links: [String; 3],
    continuity: Continuity,
}
fn check_grant(
    c: &Contract,
    request: &Request,
    bytes: &[u8],
    now: Instant,
    old: Option<&Continuity>,
) -> Result<CheckedGrant> {
    let reply: GrantReply = parse(bytes)?;
    correlation(request, &reply.nonce, reply.server_time_ms, now)?;
    let g = reply.grant;
    ensure!(
        g.binding == c.binding
            && g.resources == c.resources
            && g.receive_only
            && g.generation == request.generation + 1
            && g.generation <= MAX_GENERATIONS as u64
            && status_ok(&reply.status, c, g.generation, State::Active),
        "invalid authorization grant"
    );
    match (request.action, old, reply.previous_status) {
        (Action::Authorize, None, None) if request.generation == 0 && g.previous.is_none() => {}
        (Action::Renew, Some(old), Some(prior))
            if request.generation == old.generation
                && request.sent >= old.deadline
                && now >= old.deadline
                && g.previous == Some(old.generation)
                && status_ok(&prior, c, old.generation, State::NaturallyExpired) => {}
        _ => anyhow::bail!("invalid authorization handover"),
    }
    let end = deadline(request, reply.server_time_ms, g.expires_at_ms, now)?;
    let mut contents = Vec::new();
    let mut seen = old.map_or_else(BTreeSet::new, |old| old.seen.clone());
    for (link, resource) in g.links.iter().zip(&c.resources) {
        // #86's source decoder allows only original Legacy4MiB burncloud1 links,
        // IPv4 unicast addresses and nonprivileged ports, even for the model.
        ensure!(
            link.starts_with("burncloud1_") && link.trim() == link,
            "unexpected authority capability format"
        );
        let t = Ticket::decode(link)?;
        ensure!(
            t.content.digest == resource.digest
                && t.content.size == resource.bytes
                && t.content.layout.is_legacy(),
            "unexpected authority capability pin"
        );
        ensure!(
            t.addr.addrs.iter().all(|addr| matches!(addr,
                iroh::TransportAddr::Ip(std::net::SocketAddr::V4(a))
                    if a.port() >= 1024
                        && !a.ip().is_unspecified()
                        && !a.ip().is_link_local()
                        && !a.ip().is_broadcast()
                        && !a.ip().is_multicast()
            )),
            "unexpected authority capability route"
        );
        let cap: [u8; 32] = Sha256::digest(format!("{}:{}", t.addr.id, t.cap)).into();
        ensure!(seen.insert(cap), "stale authority capability");
        contents.push(t.content);
    }
    let contents: [Content; 3] = contents
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid authority resource count"))?;
    ensure!(
        old.is_none_or(|prior| prior.contents == contents),
        "authority changed first-generation piece tables"
    );
    Ok(CheckedGrant {
        links: g.links,
        continuity: Continuity {
            contents,
            seen,
            generation: g.generation,
            expires_at_ms: g.expires_at_ms,
            deadline: end,
        },
    })
}
fn check_status(
    c: &Contract,
    request: &Request,
    bytes: &[u8],
    now: Instant,
    current: &Continuity,
) -> Result<State> {
    let r: StatusReply = parse(bytes)?;
    correlation(request, &r.nonce, r.server_time_ms, now)?;
    ensure!(
        matches!(request.action, Action::Status | Action::Revoke)
            && request.generation <= current.generation
            && status_ok(&r.status, c, request.generation, r.status.state),
        "invalid authorization status"
    );
    match r.status.state {
        State::Active => ensure!(
            request.action == Action::Status
                && request.generation == current.generation
                && r.expires_at_ms == Some(current.expires_at_ms)
                && r.publish == Some(false)
                && r.server_time_ms < current.expires_at_ms,
            "inconsistent active status"
        ),
        State::NaturallyExpired | State::Revoked => ensure!(
            r.expires_at_ms.is_none()
                && r.publish.is_none()
                && (request.action == Action::Status || r.status.state == State::Revoked),
            "invalid terminal status"
        ),
    }
    Ok(r.status.state)
}
struct Decision {
    nonce: String,
    activation: Activation,
    activated_at_ms: i64,
    end: Instant,
}
fn check_activation(
    c: &Contract,
    request: Request,
    bytes: &[u8],
    now: Instant,
    current: &Continuity,
    previous: Option<&Decision>,
) -> Result<Decision> {
    let r: ActivationReply = parse(bytes)?;
    correlation(&request, &r.nonce, r.server_time_ms, now)?;
    let a = request
        .activation
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing requested activation"))?;
    ensure!(
        request.action == Action::Activate
            && request.generation == current.generation
            && status_ok(&r.status, c, current.generation, State::Active)
            && r.publish
            && r.activation_id == a.id
            && r.verified_receipt_digest == a.receipt
            && r.activated_at_ms > 0
            && r.activated_at_ms <= r.server_time_ms
            && r.expires_at_ms == current.expires_at_ms
            && r.activated_at_ms < r.expires_at_ms
            && previous.is_none_or(|prior| prior.activation == *a
                && prior.activated_at_ms == r.activated_at_ms
                && prior.nonce != request.nonce),
        "invalid activation decision"
    );
    let end = deadline(&request, r.server_time_ms, r.expires_at_ms, now)?.min(current.deadline);
    let end = previous.map_or(end, |p| end.min(p.end));
    ensure!(now < end, "activation lease no longer live");
    Ok(Decision {
        nonce: request.nonce,
        activation: a.clone(),
        activated_at_ms: r.activated_at_ms,
        end,
    })
}
