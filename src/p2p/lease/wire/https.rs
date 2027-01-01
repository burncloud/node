//! Authenticated D12 HTTPS transport; only approved, owner-local enrollment provides trust.
use super::*;
use crate::p2p::lease::{
    AssignmentScope, Issued, Provider, ProviderStatus, Resource, StatusPublisher, VerifiedGrant,
    VerifiedStatus, status_channel,
};
use anyhow::Context;
use reqwest::{Certificate, Client, StatusCode, header, redirect};
use std::sync::Arc;
use tokio::{sync::Mutex, task::JoinHandle};

#[cfg(feature = "inference")]
#[path = "https/runtime.rs"]
pub(in crate::p2p) mod runtime;
#[cfg(all(test, target_os = "linux"))]
#[path = "https/tests.rs"]
mod tests;

#[derive(Debug)]
struct TransportLost;
impl std::fmt::Display for TransportLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authority transport interrupted")
    }
}
impl std::error::Error for TransportLost {}

const REQUEST_LIMIT: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(250);

struct ReceiveApproval;
struct PublishApproval;
struct Trust {
    origin: String,
    authority_ca: Certificate,
    device_key: iroh::SecretKey,
    task: u64,
    scope: AssignmentScope,
}
struct Https {
    client: Client,
    origin: String,
    device_key: iroh::SecretKey,
    serial: Mutex<()>,
}
impl Https {
    fn new(origin: String, authority_ca: Certificate, device_key: iroh::SecretKey) -> Result<Self> {
        let url = reqwest::Url::parse(&origin)
            .map_err(|_| anyhow::anyhow!("invalid authority origin"))?;
        ensure!(
            url.scheme() == "https"
                && url.origin().ascii_serialization() == origin
                && url.username().is_empty()
                && url.password().is_none(),
            "authority origin must be exact approved HTTPS origin"
        );
        let client = Client::builder()
            .use_rustls_tls()
            .https_only(true)
            .retry(reqwest::retry::never())
            .tls_built_in_root_certs(false)
            .add_root_certificate(authority_ca)
            .redirect(redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(REQUEST_LIMIT)
            .build()
            .map_err(|_| anyhow::anyhow!("authority TLS configuration refused"))?;
        Ok(Self {
            client,
            origin,
            device_key,
            serial: Mutex::new(()),
        })
    }
    async fn call(
        &self,
        c: &Contract,
        action: Action,
        generation: u64,
        consent: Option<&str>,
        activation: Option<(Activation, Instant)>,
    ) -> Result<(Request, Vec<u8>)> {
        ensure!(c.origin == self.origin, "authority origin changed");
        let limit = Instant::now() + REQUEST_LIMIT;
        let (activation, deadline) =
            activation.map_or((None, limit), |(plan, end)| (Some(plan), limit.min(end)));
        tokio::time::timeout_at(deadline.into(), async {
            let _serial = self.serial.lock().await;
            ensure!(Instant::now() < deadline, "authority deadline elapsed");
            let mut nonce = [0u8; 32];
            getrandom::fill(&mut nonce)
                .map_err(|_| anyhow::anyhow!("request nonce unavailable"))?;
            let wall_ms =
                i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)?;
            let stamp = Stamp {
                wall_ms,
                sent: Instant::now(),
                nonce,
            };
            let request = c.request(action, generation, stamp, consent, activation)?;
            let sig = self.device_key.sign(&c.signing_message(&request));
            let signature = URL_SAFE_NO_PAD.encode(sig.to_bytes());
            let mut signature = header::HeaderValue::from_str(&signature)
                .map_err(|_| anyhow::anyhow!("authority signature invalid"))?;
            signature.set_sensitive(true);
            let post = self
                .client
                .post(format!(
                    "{}/node/v1/resources/{}",
                    self.origin,
                    action.path()
                ))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .header("x-burncloud-device-signature", signature)
                .body(request.body.clone());
            ensure!(Instant::now() < deadline, "authority deadline elapsed");
            let mut response = post.send().await.map_err(|_| TransportLost)?;
            ensure!(
                response.status() == StatusCode::OK,
                "authority HTTP status {}",
                response.status().as_u16()
            );
            ensure!(
                exact_header(
                    &response,
                    header::CONTENT_TYPE,
                    "application/json; charset=utf-8"
                ) && exact_header(&response, header::CACHE_CONTROL, "no-store")
                    && response
                        .content_length()
                        .is_none_or(|n| n <= MAX_REPLY as u64),
                "authority response refused"
            );
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| TransportLost)? {
                ensure!(
                    chunk.len() <= MAX_REPLY - bytes.len(),
                    "authority response too large"
                );
                bytes.extend_from_slice(&chunk);
            }
            Ok((request, bytes))
        })
        .await
        .map_err(|_| TransportLost)?
    }
}
fn exact_header(r: &reqwest::Response, name: header::HeaderName, value: &str) -> bool {
    let mut headers = r.headers().get_all(name).iter();
    headers.next().and_then(|h| h.to_str().ok()) == Some(value) && headers.next().is_none()
}
async fn query_status(
    https: &Https,
    c: &Contract,
    generation: u64,
    current: &Continuity,
    action: Action,
) -> Result<State> {
    let (request, bytes) = https.call(c, action, generation, None, None).await?;
    check_status(c, request, &bytes, Instant::now(), current)
}
fn notice(binding: &Binding, generation: u64, state: ProviderStatus) -> VerifiedStatus {
    VerifiedStatus {
        binding: binding.clone(),
        generation,
        status: state,
    }
}
async fn observe_status(
    https: &Https,
    c: &Contract,
    watch: &Watch,
    current: &Continuity,
) -> Result<State> {
    let status = query_status(https, c, watch.generation, current, Action::Status).await;
    match &status {
        Ok(State::Active) => {}
        Ok(State::NaturallyExpired) => watch.notify(ProviderStatus::NaturallyExpired),
        Ok(State::Revoked) => watch.notify(ProviderStatus::Revoked),
        Err(_) => watch.notify(ProviderStatus::Unknown),
    }
    status
}
struct Watch {
    publisher: Arc<StatusPublisher>,
    binding: Binding,
    generation: u64,
}
impl Watch {
    fn notify(&self, state: ProviderStatus) {
        self.publisher
            .publish(notice(&self.binding, self.generation, state));
    }
}
struct WatchExit(Arc<Watch>);
impl Drop for WatchExit {
    fn drop(&mut self) {
        if !self.0.publisher.0.is_closed() {
            self.0.notify(ProviderStatus::Unknown);
        }
    }
}
struct Live {
    contract: Arc<Contract>,
    continuity: Arc<Continuity>,
    watch: Arc<Watch>,
    poll: JoinHandle<()>,
}
impl Live {
    fn require_active(&self) -> Result<()> {
        self.require_observable()?;
        ensure!(
            matches!(self.status(), ProviderStatus::Active)
                && Instant::now() < self.continuity.deadline,
            "authority ended before publication"
        );
        Ok(())
    }
    fn status(&self) -> ProviderStatus {
        self.watch.publisher.0.borrow().status
    }
    fn require_observable(&self) -> Result<()> {
        ensure!(
            !self.poll.is_finished()
                && matches!(
                    self.status(),
                    ProviderStatus::Active | ProviderStatus::NaturallyExpired
                ),
            "authority status unavailable or terminal"
        );
        Ok(())
    }
}
impl Drop for Live {
    fn drop(&mut self) {
        self.poll.abort();
    }
}
struct HttpsProvider {
    https: Arc<Https>,
    task: u64,
    scope: AssignmentScope,
    attempted: bool,
    live: Option<Live>,
    retiring: Option<Live>,
}
impl HttpsProvider {
    fn new(trust: Trust, approval: Option<ReceiveApproval>) -> Result<Self> {
        ensure!(
            approval.is_some() && trust.task > 0,
            "local receive consent and trusted task required"
        );
        let https = Arc::new(Https::new(
            trust.origin,
            trust.authority_ca,
            trust.device_key,
        )?);
        Ok(Self {
            https,
            task: trust.task,
            scope: trust.scope,
            attempted: false,
            live: None,
            retiring: None,
        })
    }
    fn start_watch(
        &mut self,
        c: Arc<Contract>,
        binding: &Binding,
        checked: CheckedGrant,
        previous: Option<u64>,
    ) -> Issued {
        let continuity = Arc::new(checked.continuity);
        let generation = continuity.generation;
        let (publisher, notices) =
            status_channel(notice(binding, generation, ProviderStatus::Active));
        let publisher = Arc::new(publisher);
        let watch = Arc::new(Watch {
            publisher,
            binding: binding.clone(),
            generation,
        });
        let guard = WatchExit(watch.clone());
        let https = self.https.clone();
        let observed = continuity.clone();
        let contract = c.clone();
        let poll = tokio::spawn(async move {
            loop {
                tokio::time::sleep(POLL_INTERVAL).await;
                if guard.0.publisher.0.is_closed() {
                    return;
                }
                if !matches!(
                    observe_status(&https, &contract, &guard.0, &observed).await,
                    Ok(State::Active | State::NaturallyExpired)
                ) {
                    return;
                }
            }
        });
        self.retiring = self.live.replace(Live {
            contract: c.clone(),
            continuity: continuity.clone(),
            watch,
            poll,
        });
        let resources = resources(&c);
        Issued {
            grant: VerifiedGrant {
                binding: binding.clone(),
                generation,
                previous,
                expires: continuity.deadline,
                receive_only: true,
                resources,
                links: checked.links.into(),
            },
            notices,
        }
    }
    fn current(&self) -> Result<&Live> {
        self.live.as_ref().context("active authority required")
    }
    fn activation_plan(
        &self,
        approval: Option<PublishApproval>,
        proof: &[VerifiedPart; 3],
    ) -> Result<Activation> {
        ensure!(
            approval.is_some(),
            "independent local publication consent required"
        );
        let live = self.current()?;
        live.require_active()?;
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(|_| anyhow::anyhow!("activation ID unavailable"))?;
        live.contract.activation(&live.continuity, id, proof)
    }
    async fn activate(&self, plan: &Activation, previous: Option<&Decision>) -> Result<Decision> {
        let live = self.current()?;
        live.require_active()?;
        let generation = live.continuity.generation;
        ensure!(
            plan.generation == generation,
            "activation generation mismatch"
        );
        ensure!(
            observe_status(&self.https, &live.contract, &live.watch, &live.continuity).await?
                == State::Active,
            "authority ended before publication"
        );
        live.require_active()?;
        let (request, bytes) = self
            .https
            .call(
                &live.contract,
                Action::Activate,
                generation,
                Some("publish_verified"),
                Some((plan.clone(), live.continuity.deadline)),
            )
            .await?;
        let decision = check_activation(
            &live.contract,
            request,
            &bytes,
            Instant::now(),
            &live.continuity,
            previous,
        )?;
        live.require_active()?;
        Ok(decision)
    }
    async fn revoke(&self) -> Result<()> {
        let live = self.current()?;
        live.watch.notify(ProviderStatus::Revoked);
        ensure!(
            query_status(
                &self.https,
                &live.contract,
                live.continuity.generation,
                &live.continuity,
                Action::Revoke
            )
            .await?
                == State::Revoked,
            "authority revocation unconfirmed"
        );
        Ok(())
    }
}
fn resources(c: &Contract) -> Vec<Resource> {
    c.resources
        .iter()
        .map(|r| Resource {
            digest: r.digest.clone(),
            bytes: r.bytes,
            legacy_only: r.legacy_only,
            source_version: r.source_version.clone(),
        })
        .collect()
}
fn same_resources(c: &Contract, resources: &[Resource]) -> bool {
    resources.len() == 3
        && resources.iter().zip(&c.resources).all(|(r, w)| {
            r.digest == w.digest
                && r.bytes == w.bytes
                && r.legacy_only == w.legacy_only
                && r.source_version == w.source_version
        })
}
impl Provider for HttpsProvider {
    async fn initial(&mut self, binding: &Binding, resources: &[Resource]) -> Result<Issued> {
        ensure!(
            !self.attempted && binding.scope == self.scope,
            "untrusted or repeated receive assignment"
        );
        let c = Arc::new(Contract::new(&self.https.origin, self.task, binding)?);
        ensure!(
            same_resources(&c, resources),
            "receive assignment resources changed"
        );
        self.attempted = true;
        let (request, bytes) = self
            .https
            .call(&c, Action::Authorize, 0, Some("receive_only"), None)
            .await?;
        let checked = check_grant(&c, request, &bytes, Instant::now(), None)?;
        Ok(self.start_watch(c, binding, checked, None))
    }

    async fn refresh(
        &mut self,
        binding: &Binding,
        resources: &[Resource],
        previous: u64,
    ) -> Result<(VerifiedStatus, Issued)> {
        let old = self.current()?;
        let c = old.contract.clone();
        ensure!(
            old.watch.binding == *binding && same_resources(&c, resources),
            "receive assignment changed"
        );
        ensure!(
            old.continuity.generation == previous && Instant::now() >= old.continuity.deadline,
            "premature authority renewal"
        );
        loop {
            old.require_observable()?;
            match observe_status(&self.https, &c, &old.watch, &old.continuity).await? {
                State::NaturallyExpired => break,
                State::Revoked => anyhow::bail!("authority revoked"),
                State::Active => tokio::time::sleep(POLL_INTERVAL).await,
            }
        }
        old.require_observable()?;
        let (request, bytes) = self
            .https
            .call(&c, Action::Renew, previous, Some("receive_only"), None)
            .await?;
        let checked = check_grant(&c, request, &bytes, Instant::now(), Some(&old.continuity))?;
        let status = observe_status(&self.https, &c, &old.watch, &checked.continuity).await?;
        ensure!(
            status == State::NaturallyExpired,
            "prior authorization not continuously observable"
        );
        old.require_observable()?;
        let prior = notice(binding, previous, ProviderStatus::NaturallyExpired);
        Ok((prior, self.start_watch(c, binding, checked, Some(previous))))
    }
}
