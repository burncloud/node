//! Node-local receive authorization lifecycle. No wire format: only an
//! authenticated resource-service adapter may supply a VerifiedGrant. A
//! ticket is a transport capability, not evidence of account authorization.
//! Keep this confidential state process-local; never serialize or format it.
use super::{Content, MAX_PEERS, Ticket, group_pinned_links, raw};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const MAX_LEASE: Duration = Duration::from_secs(7200);
const MAX_GENERATIONS: usize = 32;

/// Semantic identity from the trusted receive assignment and pinned artifact,
/// kept apart from the independently increasing transport lease generation.
/// The receiving account here does not imply commercial owner/device binding.
/// The real resource service must define the first receive subject separately.
/// This is not the wire format of burncloud/next, nor an authorization by
/// construction: the real provider adapter must authenticate all fields.
#[derive(Clone, Eq, PartialEq)]
pub(super) struct AssignmentScope {
    pub(super) account: [u8; 32],
    pub(super) workload: [u8; 32],
    pub(super) device: [u8; 32],
    pub(super) assignment_epoch: u64,
    pub(super) deployment_generation: u64,
    pub(super) intent: [u8; 32],
    pub(super) artifact_manifest: [u8; 32],
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct Binding {
    // A fresh process-local challenge prevents replay after restart. The
    // provider must verify the signed scope and challenge against the
    // authenticated local receive request. A resource digest or bearer ticket alone
    // is not evidence of assignment, manifest or account authority.
    pub(super) scope: AssignmentScope,
    pub(super) challenge: [u8; 32],
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct Resource {
    pub(super) digest: String,
    pub(super) bytes: u64,
    pub(super) legacy_only: bool,
    // Opaque upstream object version from the independently approved
    // artifact. A ticket or transport-generation number cannot supply it.
    pub(super) source_version: String,
}

/// Constructed only after verifying an authenticated provider response,
/// never directly deserialized from localhost JSON or an untrusted ticket.
pub(super) struct VerifiedGrant {
    pub(super) binding: Binding,
    pub(super) generation: u64,
    pub(super) previous: Option<u64>,
    pub(super) expires: Instant,
    pub(super) receive_only: bool,
    // Exact ordered resource/version identity from the verified authority.
    pub(super) resources: Vec<Resource>,
    pub(super) links: Vec<String>,
}

struct Active {
    generation: u64,
    expires: Instant,
    groups: Vec<Vec<String>>,
}

#[derive(Clone, Copy)]
pub(super) enum ProviderStatus {
    Active,
    NaturallyExpired,
    Revoked,
    Unknown,
}

/// Authenticated status for the same request and previous generation.
#[derive(Clone)]
pub(super) struct VerifiedStatus {
    pub(super) binding: Binding,
    pub(super) generation: u64,
    pub(super) status: ProviderStatus,
}

/// Monotonic status publication: expiry cannot become active again. A
/// revocation or unknown status is stronger than natural expiry and cannot
/// be overwritten before the receiver observes it, including during renewal.
pub(super) struct StatusPublisher(tokio::sync::watch::Sender<VerifiedStatus>);
pub(super) struct LeaseNotices(tokio::sync::watch::Receiver<VerifiedStatus>);

pub(super) fn status_channel(initial: VerifiedStatus) -> (StatusPublisher, LeaseNotices) {
    let (tx, rx) = tokio::sync::watch::channel(initial);
    (StatusPublisher(tx), LeaseNotices(rx))
}
impl StatusPublisher {
    pub(super) fn publish(&self, notice: VerifiedStatus) -> bool {
        self.0.send_if_modified(|current| {
            if matches!(
                current.status,
                ProviderStatus::Revoked | ProviderStatus::Unknown
            ) {
                return false;
            }
            let next =
                if notice.binding != current.binding || notice.generation != current.generation {
                    ProviderStatus::Unknown
                } else {
                    notice.status
                };
            if matches!(current.status, ProviderStatus::NaturallyExpired)
                && matches!(
                    next,
                    ProviderStatus::Active | ProviderStatus::NaturallyExpired
                )
            {
                return false;
            }
            current.status = next;
            true
        })
    }
}

pub(super) struct Issued {
    pub(super) grant: VerifiedGrant,
    pub(super) notices: LeaseNotices,
}

/// Internal transport-independent provider interface. No unverified JSON,
/// URL, local file or user ticket qualifies as this authenticated adapter.
/// The old status publisher must stay alive through an authenticated refresh;
/// the real authority must atomically refuse issuance if the intent is revoked.
/// A new status channel alone does not override an old revocation or status loss.
pub(super) trait Provider {
    async fn initial(&mut self, binding: &Binding, resources: &[Resource]) -> Result<Issued>;
    async fn refresh(
        &mut self,
        binding: &Binding,
        resources: &[Resource],
        previous: u64,
    ) -> Result<(VerifiedStatus, Issued)>;
}

pub(super) enum Window<T> {
    Completed(T),
    Expired,
}

/// Deliberately no Debug, Clone, Serialize or Deserialize implementation.
pub(super) struct Session {
    binding: Binding,
    resources: Vec<Resource>,
    active: Option<Active>,
    seen: BTreeSet<[u8; 32]>,
    generations: usize,
    terminal: bool,
}

impl Session {
    pub(super) fn new(scope: AssignmentScope, resources: Vec<Resource>) -> Result<Self> {
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge)
            .map_err(|_| anyhow::anyhow!("lease challenge unavailable"))?;
        let binding = Binding { scope, challenge };
        ensure!(
            !resources.is_empty() && resources.len() <= 3,
            "invalid resource set"
        );
        let mut pins = BTreeSet::new();
        for r in &resources {
            raw(&r.digest)?;
            ensure!(
                r.bytes > 0
                    && r.bytes <= 1 << 40
                    && pins.insert(r.digest.clone())
                    && !r.source_version.is_empty()
                    && r.source_version.len() <= 256
                    && !r.source_version.chars().any(char::is_control),
                "invalid or duplicate resource pin"
            );
        }
        Ok(Self {
            binding,
            resources,
            active: None,
            seen: BTreeSet::new(),
            generations: 0,
            terminal: false,
        })
    }

    pub(super) fn binding(&self) -> &Binding {
        &self.binding
    }

    // Validate exact resource coverage before returning any links. We retain
    // hashes of prior capabilities in memory only, not a bearer token log.
    fn validate(&self, now: Instant, grant: VerifiedGrant) -> Result<(Active, BTreeSet<[u8; 32]>)> {
        ensure!(
            !self.terminal && self.generations < MAX_GENERATIONS,
            "lease not available"
        );
        ensure!(
            grant.binding == self.binding
                && grant.receive_only
                && grant.resources == self.resources,
            "grant binding, scope or resource version mismatch"
        );
        let ttl = grant.expires.checked_duration_since(now);
        ensure!(
            ttl.is_some_and(|t| !t.is_zero() && t <= MAX_LEASE),
            "invalid grant expiry"
        );
        ensure!(
            grant.generation > 0 && grant.links.len() <= self.resources.len() * MAX_PEERS,
            "invalid grant generation or resource count"
        );
        let pins = self
            .resources
            .iter()
            .map(|r| (r.digest.clone(), r.bytes, r.legacy_only))
            .collect::<Vec<_>>();
        let mut fresh = BTreeSet::new();
        let groups = group_pinned_links(&grant.links, &pins)?
            .into_iter()
            .map(|group| {
                group
                    .into_iter()
                    .map(|(link, ticket)| {
                        let hash: [u8; 32] =
                            Sha256::digest(format!("{}:{}", ticket.addr.id, ticket.cap)).into();
                        ensure!(
                            !self.seen.contains(&hash) && fresh.insert(hash),
                            "stale or duplicate grant capability"
                        );
                        Ok(link)
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((
            Active {
                generation: grant.generation,
                expires: grant.expires,
                groups,
            },
            fresh,
        ))
    }

    fn accept(&mut self, now: Instant, grant: VerifiedGrant) -> Result<()> {
        // A rejected replacement is terminal for this owner intent; never
        // silently fall back to the old grant.
        match self.validate(now, grant) {
            Ok((next, fresh)) => {
                self.active = Some(next);
                self.seen.extend(fresh);
                self.generations += 1;
                Ok(())
            }
            Err(e) => {
                self.stop();
                Err(e)
            }
        }
    }

    pub(super) fn start(&mut self, now: Instant, grant: VerifiedGrant) -> Result<()> {
        if self.active.is_some() || self.generations != 0 || grant.previous.is_some() {
            self.stop();
            anyhow::bail!("invalid initial grant");
        }
        self.accept(now, grant)
    }

    pub(super) fn observe(&mut self, notice: &VerifiedStatus) {
        let matches = notice.binding == self.binding
            && self
                .active
                .as_ref()
                .is_some_and(|a| notice.generation == a.generation);
        if !matches
            || matches!(
                notice.status,
                ProviderStatus::Revoked | ProviderStatus::Unknown
            )
        {
            self.stop();
        }
    }

    pub(super) fn renew(
        &mut self,
        now: Instant,
        notice: VerifiedStatus,
        grant: VerifiedGrant,
    ) -> Result<()> {
        let valid = matches!(notice.status, ProviderStatus::NaturallyExpired)
            && notice.binding == self.binding
            && !self.terminal
            && self.active.as_ref().is_some_and(|old| {
                now >= old.expires
                    && notice.generation == old.generation
                    && grant.previous == Some(old.generation)
                    && grant.generation > old.generation
            });
        if !valid {
            self.stop();
            anyhow::bail!("lease renewal refused");
        }
        self.accept(now, grant)
    }

    pub(super) fn current(&self, now: Instant) -> Result<(u64, Instant, &[Vec<String>])> {
        ensure!(!self.terminal, "lease stopped");
        let active = self
            .active
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("lease required"))?;
        ensure!(now < active.expires, "lease expired");
        Ok((active.generation, active.expires, &active.groups))
    }

    /// Automatic first authorization and same-intent renewal. Each transfer
    /// future owns its current capability list and receives the same pinned
    /// cache destination from its caller. No transport error causes refresh;
    /// only reaching the authenticated expiry may request a natural-expiry
    /// status and a newer grant. The caller owns this whole future so local
    /// cancellation drops both provider and transfer work.
    pub(super) async fn acquire<T, F>(
        mut self,
        provider: &mut impl Provider,
        mut transfer: impl FnMut(Vec<Vec<String>>) -> F,
    ) -> Result<T>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        const PROVIDER_WAIT: Duration = Duration::from_secs(15);
        let issued = tokio::time::timeout(
            PROVIDER_WAIT,
            provider.initial(&self.binding, &self.resources),
        )
        .await
        .map_err(|_| anyhow::anyhow!("authorization provider timeout"))?
        .map_err(|_| anyhow::anyhow!("authorization provider failed"))?;
        self.start(Instant::now(), issued.grant)?;
        let mut notices = issued.notices;
        loop {
            let (generation, _, groups) = self.current(Instant::now())?;
            let groups = groups.to_vec();
            // Even constructing the caller's future must be lazy: do not
            // invoke its acquisition entry point if the new status is closed,
            // already revoked or mismatched.
            let future = async { transfer(groups).await };
            match self.transfer_window(&mut notices, future).await? {
                Window::Completed(value) => return Ok(value),
                Window::Expired => {
                    let (prior, next) = self
                        .refresh_window(provider, generation, &mut notices, PROVIDER_WAIT)
                        .await?;
                    self.renew(Instant::now(), prior, next.grant)?;
                    notices = next.notices;
                }
            }
        }
    }

    // Retain the previous channel when the data future is dropped at expiry.
    // It is still authoritative for revocation/status loss while the provider
    // obtains the replacement. Natural expiry alone is insufficient: the
    // refresh reply must separately authenticate a matching expired status.
    fn check_refresh_notice(&self, notices: &mut LeaseNotices, generation: u64) -> Result<()> {
        ensure!(
            notices.0.has_changed().is_ok(),
            "authorization status unavailable"
        );
        let notice = notices.0.borrow_and_update();
        ensure!(
            notice.binding == self.binding
                && notice.generation == generation
                && matches!(
                    notice.status,
                    ProviderStatus::Active | ProviderStatus::NaturallyExpired
                ),
            "authorization ended during renewal"
        );
        Ok(())
    }

    async fn refresh_window(
        &self,
        provider: &mut impl Provider,
        generation: u64,
        notices: &mut LeaseNotices,
        wait: Duration,
    ) -> Result<(VerifiedStatus, Issued)> {
        self.check_refresh_notice(notices, generation)?;
        let refresh = tokio::time::timeout(
            wait,
            provider.refresh(&self.binding, &self.resources, generation),
        );
        tokio::pin!(refresh);
        loop {
            tokio::select! {
                biased;
                changed = notices.0.changed() => {
                    ensure!(changed.is_ok(), "authorization status unavailable");
                    self.check_refresh_notice(notices, generation)?;
                }
                result = &mut refresh => {
                    // A provider may publish revocation while its refresh
                    // future is polled to ready. Recheck before using any new
                    // capability, not only when the watch branch wakes first.
                    self.check_refresh_notice(notices, generation)?;
                    return result
                        .map_err(|_| anyhow::anyhow!("authorization provider timeout"))?
                        .map_err(|_| anyhow::anyhow!("authorization provider failed"));
                }
            }
        }
    }

    /// Run one caller-owned transfer future. The authenticated adapter keeps
    /// the watch alive and sends a terminal status if its channel is lost.
    /// Dropping the future at expiry or revocation preserves verified pieces
    /// in the existing digest cache; never detach the transfer task.
    pub(super) async fn transfer_window<T>(
        &mut self,
        notices: &mut LeaseNotices,
        transfer: impl std::future::Future<Output = Result<T>>,
    ) -> Result<Window<T>> {
        let notices = &mut notices.0;
        let (generation, expires, _) = self.current(Instant::now())?;
        let binding = self.binding.clone();
        let classify = |notice: &VerifiedStatus| {
            if notice.binding != binding || notice.generation != generation {
                return ProviderStatus::Unknown;
            }
            notice.status
        };
        if notices.has_changed().is_err() {
            self.stop();
            anyhow::bail!("authorization status unavailable");
        }
        let initial = classify(&notices.borrow_and_update());
        if !matches!(initial, ProviderStatus::Active) {
            self.stop();
            anyhow::bail!("authorization status unavailable");
        }
        let deadline = tokio::time::sleep_until(tokio::time::Instant::from_std(expires));
        tokio::pin!(deadline, transfer);
        loop {
            tokio::select! {
                biased;
                changed = notices.changed() => {
                    if changed.is_err() {
                        self.stop();
                        anyhow::bail!("authorization status unavailable");
                    }
                    match classify(&notices.borrow_and_update()) {
                        ProviderStatus::Active => {}
                        ProviderStatus::NaturallyExpired if Instant::now() >= expires => {
                            return Ok(Window::Expired);
                        }
                        _ => {
                            self.stop();
                            anyhow::bail!("authorization ended");
                        }
                    }
                }
                () = &mut deadline => return Ok(Window::Expired),
                result = &mut transfer => {
                    // Prefer a terminal notice and the expiry over even a
                    // simultaneous successful transfer. Publication is a
                    // separate, locally verified step under the owner job.
                    if notices.has_changed().is_err() {
                        self.stop();
                        anyhow::bail!("authorization status unavailable");
                    }
                    match classify(&notices.borrow_and_update()) {
                        ProviderStatus::Active if Instant::now() < expires => {}
                        ProviderStatus::Active | ProviderStatus::NaturallyExpired
                            if Instant::now() >= expires => return Ok(Window::Expired),
                        _ => {
                            self.stop();
                            anyhow::bail!("authorization ended");
                        }
                    }
                    match result {
                        Ok(value) => return Ok(Window::Completed(value)),
                        Err(_) => {
                            self.stop();
                            anyhow::bail!("authorized transfer failed");
                        }
                    }
                }
            }
        }
    }

    pub(super) fn stop(&mut self) {
        self.active = None;
        self.terminal = true;
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "inference")]
    mod loopback;

    use super::*;
    use crate::p2p::piece_layout::PieceLayout;

    fn required() -> Vec<Resource> {
        [
            (
                "571974aa30b8930af61d55cbd591d9906daea97d881cbbf9e3c77eb0d9ddab08",
                230873930,
                true,
            ),
            (
                "c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba",
                426314199,
                true,
            ),
            (
                "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5",
                2497280256,
                false,
            ),
        ]
        .into_iter()
        .map(|(digest, bytes, legacy_only)| Resource {
            digest: format!("sha256:{digest}"),
            bytes,
            legacy_only,
            source_version: format!("synthetic-object-version-{digest}"),
        })
        .collect()
    }

    fn session() -> Result<Session> {
        Session::new(
            AssignmentScope {
                account: [1; 32],
                device: [2; 32],
                intent: [3; 32],
                workload: [4; 32],
                assignment_epoch: 5,
                deployment_generation: 6,
                artifact_manifest: [7; 32],
            },
            required(),
        )
    }

    // Pure synthetic capabilities; no external access or real credentials.
    fn grant(
        s: &Session,
        now: Instant,
        generation: u64,
        previous: Option<u64>,
    ) -> Result<VerifiedGrant> {
        synthetic_grant(s.binding(), &s.resources, now, generation, previous)
    }

    fn synthetic_grant(
        binding: &Binding,
        resources: &[Resource],
        now: Instant,
        generation: u64,
        previous: Option<u64>,
    ) -> Result<VerifiedGrant> {
        let links = resources
            .iter()
            .map(|r| {
                Ticket {
                    addr: iroh::EndpointAddr::new(iroh::SecretKey::generate().public())
                        .with_ip_addr("127.0.0.1:12345".parse()?),
                    cap: format!("{generation:064x}"),
                    content: Content {
                        digest: r.digest.clone(),
                        size: r.bytes,
                        index: format!("sha256:{}", "c".repeat(64)),
                        layout: PieceLayout::Legacy4MiB,
                    },
                }
                .encode()
            })
            .collect::<Result<_>>()?;
        Ok(VerifiedGrant {
            binding: binding.clone(),
            generation,
            previous,
            expires: now + Duration::from_secs(60),
            receive_only: true,
            resources: resources.to_vec(),
            links,
        })
    }

    fn status(s: &Session, generation: u64, status: ProviderStatus) -> VerifiedStatus {
        VerifiedStatus {
            binding: s.binding().clone(),
            generation,
            status,
        }
    }

    #[test]
    fn natural_expiry_only_renews_complete_same_intent() -> Result<()> {
        let now = Instant::now();
        let expiry = now + Duration::from_secs(60);
        let mut s = session()?;
        let g = grant(&s, now, 1, None)?;
        s.start(now, g)?;
        assert_eq!(s.current(now)?.0, 1);
        assert_eq!(s.current(now)?.2.len(), 3);
        assert!(s.current(expiry).is_err());
        let next = grant(&s, expiry, 2, Some(1))?;
        let expired = status(&s, 1, ProviderStatus::NaturallyExpired);
        s.renew(expiry, expired, next)?;
        assert_eq!(s.current(expiry)?.0, 2);
        Ok(())
    }

    #[test]
    fn revoked_or_unknown_cannot_be_renewed() -> Result<()> {
        for reason in [ProviderStatus::Revoked, ProviderStatus::Unknown] {
            let now = Instant::now();
            let expiry = now + Duration::from_secs(60);
            let mut s = session()?;
            let g = grant(&s, now, 1, None)?;
            s.start(now, g)?;
            s.observe(&status(&s, 1, reason));
            assert!(s.current(now).is_err());
            let next = grant(&s, expiry, 2, Some(1))?;
            let expired = status(&s, 1, ProviderStatus::NaturallyExpired);
            assert!(s.renew(expiry, expired, next).is_err());
            assert!(s.current(expiry).is_err());
        }
        Ok(())
    }

    #[test]
    fn missing_runtime_or_changed_binding_or_scope_refuses_every_resource() -> Result<()> {
        for mutation in 0..14 {
            let now = Instant::now();
            let mut s = session()?;
            let mut g = grant(&s, now, 1, None)?;
            match mutation {
                0 => {
                    g.links.remove(1);
                }
                1 => g.binding.scope.account = [9; 32],
                2 => g.binding.scope.device = [9; 32],
                3 => g.binding.scope.intent = [9; 32],
                4 => g.receive_only = false,
                5 => g.expires = now,
                6 => g.binding.scope.workload = [9; 32],
                7 => g.binding.scope.assignment_epoch += 1,
                8 => g.binding.scope.deployment_generation += 1,
                9 => g.binding.scope.artifact_manifest = [9; 32],
                10 => g.binding.challenge = [9; 32],
                11 => g.resources[0].source_version = "different-version-same-bytes".into(),
                12 => {
                    g.resources.remove(1);
                }
                13 => g.resources.swap(0, 1),
                _ => unreachable!(),
            }
            assert!(s.start(now, g).is_err());
            let valid = grant(&s, now, 1, None)?;
            assert!(s.start(now, valid).is_err());
            assert!(s.current(now).is_err());
        }
        Ok(())
    }

    #[test]
    fn no_renewal_early_wrong_generation_or_replayed_capability() -> Result<()> {
        for mutation in 0..18 {
            let now = Instant::now();
            let expiry = now + Duration::from_secs(60);
            let mut s = session()?;
            let g = grant(&s, now, 1, None)?;
            let old = g.links.clone();
            s.start(now, g)?;
            let mut next = grant(&s, expiry, 2, Some(1))?;
            let mut expired = status(&s, 1, ProviderStatus::NaturallyExpired);
            let when = if mutation == 0 { now } else { expiry };
            match mutation {
                1 => next.previous = Some(0),
                2 => next.links = old,
                3 => expired.generation = 9,
                4 => expired.binding.scope.assignment_epoch += 1,
                5 => next.binding.scope.deployment_generation += 1,
                6 => next.binding.scope.artifact_manifest = [9; 32],
                7 => next.binding.scope.workload = [9; 32],
                8 => next.resources[2].source_version = "different-version-same-pin".into(),
                9 => {
                    next.resources.remove(1);
                }
                10 => next.resources.swap(0, 2),
                11 => next.binding.scope.account = [9; 32],
                12 => next.binding.scope.device = [9; 32],
                13 => next.binding.scope.intent = [9; 32],
                14 => next.receive_only = false,
                15 => expired.binding.scope.account = [9; 32],
                16 => expired.binding.scope.device = [9; 32],
                17 => next.binding.challenge = [9; 32],
                _ => {}
            }
            assert!(s.renew(when, expired, next).is_err());
            assert!(s.current(when).is_err());
        }
        Ok(())
    }

    #[test]
    fn fresh_process_challenge_refuses_old_response_and_revocation_is_terminal() -> Result<()> {
        let now = Instant::now();
        let mut first = session()?;
        let captured = grant(&first, now, 1, None)?;
        let mut fresh = session()?;
        assert!(first.binding().challenge != fresh.binding().challenge);
        assert!(fresh.start(now, captured).is_err());
        let g = grant(&first, now, 1, None)?;
        first.start(now, g)?;
        first.observe(&status(&first, 1, ProviderStatus::Active));
        assert!(first.current(now).is_ok());
        first.observe(&status(&first, 1, ProviderStatus::Revoked));
        assert!(first.current(now).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn expiry_drops_owned_future_and_allows_only_authenticated_renewal() -> Result<()> {
        struct Dropped(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let now = Instant::now();
        let mut s = session()?;
        let mut g = grant(&s, now, 1, None)?;
        let expiry = now + Duration::from_millis(200);
        g.expires = expiry;
        s.start(now, g)?;
        let (_sender, mut receiver) = status_channel(status(&s, 1, ProviderStatus::Active));
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let guard = Dropped(done.clone());
        let transfer = async move {
            let _guard = guard;
            std::future::pending::<Result<()>>().await
        };
        assert!(matches!(
            s.transfer_window(&mut receiver, transfer).await?,
            Window::Expired
        ));
        assert!(done.load(std::sync::atomic::Ordering::SeqCst));
        let when = Instant::now();
        assert!(s.current(when).is_err());
        let renewed = grant(&s, when, 2, Some(1))?;
        let verified_status = status(&s, 1, ProviderStatus::NaturallyExpired);
        s.renew(when, verified_status, renewed)?;
        let (_sender, mut receiver) = status_channel(status(&s, 2, ProviderStatus::Active));
        assert!(matches!(
            s.transfer_window(&mut receiver, async { Ok(42) }).await?,
            Window::Completed(42)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn revocation_and_disconnected_provider_stop_the_owned_transfer() -> Result<()> {
        for revoke in [true, false] {
            let now = Instant::now();
            let mut s = session()?;
            let g = grant(&s, now, 1, None)?;
            s.start(now, g)?;
            let (sender, mut receiver) = status_channel(status(&s, 1, ProviderStatus::Active));
            let revocation = status(&s, 1, ProviderStatus::Revoked);
            let (result, _) = tokio::join!(
                s.transfer_window(&mut receiver, std::future::pending::<Result<()>>()),
                async move {
                    tokio::task::yield_now().await;
                    if revoke {
                        let _ = sender.publish(revocation);
                    }
                    // Channel close also fails closed.
                }
            );
            assert!(result.is_err());
            assert!(s.current(Instant::now()).is_err());
        }
        Ok(())
    }

    #[derive(Default)]
    struct SyntheticProvider {
        refresh_calls: usize,
        revoke_at_refresh: bool,
        revoke_during_refresh: bool,
        close_during_refresh: bool,
        revoked_initial: bool,
        pending_refresh: bool,
        revoked_replacement: bool,
        senders: Vec<StatusPublisher>,
    }
    impl Provider for SyntheticProvider {
        async fn initial(&mut self, binding: &Binding, resources: &[Resource]) -> Result<Issued> {
            let mut grant = synthetic_grant(binding, resources, Instant::now(), 1, None)?;
            grant.expires = Instant::now() + Duration::from_millis(200);
            let (sender, notices) = status_channel(VerifiedStatus {
                binding: binding.clone(),
                generation: 1,
                status: if self.revoked_initial {
                    ProviderStatus::Revoked
                } else {
                    ProviderStatus::Active
                },
            });
            self.senders.push(sender);
            Ok(Issued { grant, notices })
        }
        async fn refresh(
            &mut self,
            binding: &Binding,
            resources: &[Resource],
            previous: u64,
        ) -> Result<(VerifiedStatus, Issued)> {
            self.refresh_calls += 1;
            if self.close_during_refresh {
                self.senders.clear();
            } else if self.revoke_during_refresh {
                let previous_sender = self.senders.last().unwrap();
                assert!(previous_sender.publish(VerifiedStatus {
                    binding: binding.clone(),
                    generation: previous,
                    status: ProviderStatus::NaturallyExpired,
                }));
                assert!(previous_sender.publish(VerifiedStatus {
                    binding: binding.clone(),
                    generation: previous,
                    status: ProviderStatus::Revoked,
                }));
                assert!(!previous_sender.publish(VerifiedStatus {
                    binding: binding.clone(),
                    generation: previous,
                    status: ProviderStatus::Active,
                }));
            }
            if self.pending_refresh {
                std::future::pending::<()>().await;
            }
            let grant = synthetic_grant(
                binding,
                resources,
                Instant::now(),
                previous + 1,
                Some(previous),
            )?;
            let (sender, notices) = status_channel(VerifiedStatus {
                binding: binding.clone(),
                generation: grant.generation,
                status: if self.revoked_replacement {
                    ProviderStatus::Revoked
                } else {
                    ProviderStatus::Active
                },
            });
            self.senders.push(sender);
            let prior = VerifiedStatus {
                binding: binding.clone(),
                generation: previous,
                status: if self.revoke_at_refresh {
                    ProviderStatus::Revoked
                } else {
                    ProviderStatus::NaturallyExpired
                },
            };
            Ok((prior, Issued { grant, notices }))
        }
    }

    #[tokio::test]
    async fn automatic_provider_refresh_requires_natural_expiry_and_no_retry_on_transfer_failure()
    -> Result<()> {
        for (revoke_at_refresh, fail_transfer) in [(false, false), (true, false), (false, true)] {
            let mut provider = SyntheticProvider {
                revoke_at_refresh,
                ..Default::default()
            };
            let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = attempts.clone();
            let result = session()?
                .acquire(&mut provider, move |groups| {
                    let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async move {
                        assert_eq!(groups.len(), 3);
                        if fail_transfer {
                            anyhow::bail!("synthetic transport failure");
                        }
                        if n == 0 {
                            std::future::pending::<Result<()>>().await
                        } else {
                            Ok(())
                        }
                    }
                })
                .await;
            assert_eq!(provider.refresh_calls, usize::from(!fail_transfer));
            assert_eq!(result.is_ok(), !revoke_at_refresh && !fail_transfer);
            assert_eq!(
                attempts.load(std::sync::atomic::Ordering::SeqCst),
                if !revoke_at_refresh && !fail_transfer {
                    2
                } else {
                    1
                }
            );
        }
        Ok(())
    }
    #[tokio::test]
    async fn expired_generation_revocation_or_status_loss_refuses_ready_replacement() -> Result<()>
    {
        for (revoke, close, initial_revoked, pending, replacement_revoked) in [
            (true, false, false, false, false), // simultaneous ready reply
            (false, true, false, false, false), // closed old status
            (false, false, true, false, false), // refused first status
            (true, false, false, true, false),  // revoked pending refresh
            (false, true, false, true, false),  // disconnected pending refresh
            (false, false, false, false, true), // refused new status
        ] {
            let mut provider = SyntheticProvider {
                revoke_during_refresh: revoke,
                close_during_refresh: close,
                revoked_initial: initial_revoked,
                pending_refresh: pending,
                revoked_replacement: replacement_revoked,
                ..Default::default()
            };
            let mut entries = 0usize;
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                session()?.acquire(&mut provider, |_| {
                    entries += 1;
                    let n = entries;
                    async move {
                        if n == 1 {
                            std::future::pending::<Result<()>>().await
                        } else {
                            Ok(())
                        }
                    }
                }),
            )
            .await?;
            assert!(result.is_err());
            assert_eq!(provider.refresh_calls, usize::from(!initial_revoked));
            assert_eq!(entries, usize::from(!initial_revoked));
        }
        Ok(())
    }

    #[tokio::test]
    async fn terminal_notice_cannot_be_overwritten_before_receiver_observation() -> Result<()> {
        let now = Instant::now();
        let mut s = session()?;
        let g = grant(&s, now, 1, None)?;
        s.start(now, g)?;
        let (sender, mut receiver) = status_channel(status(&s, 1, ProviderStatus::Active));
        assert!(sender.publish(status(&s, 1, ProviderStatus::Revoked)));
        assert!(!sender.publish(status(&s, 1, ProviderStatus::Active)));
        assert!(
            s.transfer_window(&mut receiver, async { Ok(()) })
                .await
                .is_err()
        );
        assert!(s.current(now).is_err());
        Ok(())
    }
}
