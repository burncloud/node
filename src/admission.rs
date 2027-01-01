//! Local owner-controlled intake. Closing intake never cancels admitted work.
//! Counts describe this worker, not physical GPU residency or utilization.
use anyhow::Context;
use serde::Serialize;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

pub(crate) const MAX_OWNER_LEASE_SECONDS: u64 = 24 * 60 * 60;

#[derive(Clone, Debug)]
struct SharedLease {
    deadline: Instant,
    wall_started: SystemTime,
    wall_deadline: SystemTime,
    duration_seconds: u64,
}

#[derive(Serialize)]
pub(crate) struct SharedLeaseObservation {
    schema: u8,
    state: &'static str,
    duration_seconds: Option<u64>,
    remaining_ms: Option<u64>,
}

/// One lock classifies owner authorization and transient queue pressure.
/// The observation is advisory; real reservations still enforce both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SharedAvailability {
    Closed,
    QueueSaturated,
    Dispatchable,
}

#[derive(Clone)]
pub struct Admission(Arc<Mutex<State>>);

#[derive(Clone, Debug, Serialize)]
pub struct State {
    pub accepting_new_work: bool,
    #[serde(skip)]
    pub accepting_shared_work: bool,
    #[serde(skip)]
    shared_epoch: u64,
    #[serde(skip)]
    shared_lease: Option<SharedLease>,
    #[serde(skip)]
    shared_lease_expired: bool,
    #[serde(skip)]
    shared_activation_pending: bool,
    #[serde(skip)]
    local_deployment_jobs: usize,
    pub queued: usize,
    pub active: usize,
    pub queue_capacity: usize,
    pub accepted: u64,
    pub completed: u64,
    pub failed: u64,
    pub canceled_before_start: u64,
    pub rejected_draining: u64,
    pub rejected_queue: u64,
}

#[derive(Debug)]
pub struct Draining;

impl std::fmt::Display for Draining {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("node intake is draining; no new inference or preload admitted")
    }
}
impl std::error::Error for Draining {}

#[derive(Debug)]
pub struct SharedClosed;
impl std::fmt::Display for SharedClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("shared worker consent is closed; explicit owner resume required")
    }
}
impl std::error::Error for SharedClosed {}

#[derive(Debug)]
pub(crate) struct LocalDeploymentBusy;
impl std::fmt::Display for LocalDeploymentBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pause shared inference and wait for owner activation before local deployment")
    }
}
impl std::error::Error for LocalDeploymentBusy {}

/// A healthy, consented shared Worker has no queue slot at admission.
#[derive(Debug)]
pub(crate) struct SharedQueueFull;
impl std::fmt::Display for SharedQueueFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("shared Worker inference queue is full; request not admitted")
    }
}
impl std::error::Error for SharedQueueFull {}

#[derive(Clone, Copy)]
enum Stage {
    Queued,
    Active,
    Finished,
}

/// Held by the actual deployment operation, not a browser response.
/// A disconnected caller cannot prematurely unlock shared activation.
pub(crate) struct LocalDeploymentJob(Admission);

impl Drop for LocalDeploymentJob {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.local_deployment_jobs -= 1;
    }
}

pub struct Ticket {
    owner: Admission,
    stage: Stage,
}

impl State {
    /// Owner-local count of guarded model acquisition and engine install jobs.
    pub(crate) fn local_deployment_jobs(&self) -> usize {
        self.local_deployment_jobs
    }

    /// Process-local owner consent revision; never part of the ordinary
    /// admission JSON or a remote Worker credential.
    pub(crate) fn shared_revision(&self) -> u64 {
        self.shared_epoch
    }

    /// Owner-local advisory snapshot. The same lock enforces expiration at
    /// every real admission check; a wall-clock bound may shorten (never extend)
    /// the monotonic bound after suspension or a forward clock correction.
    pub(crate) fn shared_lease_observation(&self) -> SharedLeaseObservation {
        let (state, duration_seconds, remaining_ms) = match &self.shared_lease {
            Some(lease) => (
                "bounded",
                Some(lease.duration_seconds),
                Some(
                    lease
                        .deadline
                        .saturating_duration_since(Instant::now())
                        .min(
                            lease
                                .wall_deadline
                                .duration_since(SystemTime::now())
                                .unwrap_or_default(),
                        )
                        .as_millis() as u64,
                ),
            ),
            None if self.shared_lease_expired => ("expired", None, None),
            None if self.accepting_shared_work => ("manual", None, None),
            None => ("closed", None, None),
        };
        SharedLeaseObservation {
            schema: 1,
            state,
            duration_seconds,
            remaining_ms,
        }
    }
}

impl Admission {
    pub fn new(queue_capacity: usize) -> Self {
        Self(Arc::new(Mutex::new(State {
            accepting_new_work: true,
            accepting_shared_work: false,
            shared_epoch: 0,
            shared_lease: None,
            shared_lease_expired: false,
            shared_activation_pending: false,
            local_deployment_jobs: 0,
            queued: 0,
            active: 0,
            queue_capacity,
            accepted: 0,
            completed: 0,
            failed: 0,
            canceled_before_start: 0,
            rejected_draining: 0,
            rejected_queue: 0,
        })))
    }

    pub fn lock(&self) -> MutexGuard<'_, State> {
        // No external/user code is executed while holding this lock.
        let mut state = self.0.lock().unwrap();
        Self::expire_shared_locked(&mut state, Instant::now(), SystemTime::now());
        state
    }

    pub fn snapshot(&self) -> State {
        self.lock().clone()
    }

    pub fn set_accepting(&self, accepting: bool) -> State {
        let mut state = self.lock();
        state.accepting_new_work = accepting;
        if !accepting {
            Self::revoke_locked(&mut state);
        }
        state.clone()
    }

    pub(crate) fn revoke_locked(state: &mut State) {
        state.accepting_shared_work = false;
        state.shared_lease = None;
        state.shared_lease_expired = false;
        state.shared_activation_pending = false;
        state.shared_epoch = state.shared_epoch.wrapping_add(1);
    }

    fn expire_shared_locked(state: &mut State, now: Instant, wall_now: SystemTime) {
        if state.shared_lease.as_ref().is_some_and(|lease| {
            now >= lease.deadline
                || wall_now >= lease.wall_deadline
                || wall_now < lease.wall_started
        }) {
            Self::revoke_locked(state);
            state.shared_lease_expired = true;
        }
    }

    pub fn revoke_shared(&self) -> State {
        let mut state = self.lock();
        Self::revoke_locked(&mut state);
        state.clone()
    }

    /// A stale integrity probe must not revoke a newer owner activation.
    /// An observed failure of the current activation closes shared intake
    /// without canceling work that was already admitted.
    pub fn revoke_shared_epoch(&self, epoch: u64) -> bool {
        let mut state = self.lock();
        if state.shared_epoch != epoch {
            return false;
        }
        Self::revoke_locked(&mut state);
        true
    }

    /// Atomically reserve the local deployment boundary. Do not revoke
    /// already open shared consent or interrupt a pending owner warm-up.
    /// The first real reservation invalidates any previously displayed shared
    /// activation guard, so it cannot be replayed after the transfer ends.
    pub(crate) fn begin_local_deployment(&self) -> anyhow::Result<LocalDeploymentJob> {
        let mut state = self.lock();
        anyhow::ensure!(
            !state.accepting_shared_work && !state.shared_activation_pending,
            LocalDeploymentBusy
        );
        let next = state
            .local_deployment_jobs
            .checked_add(1)
            .context("too many local deployment jobs")?;
        if state.local_deployment_jobs == 0 {
            Self::revoke_locked(&mut state);
        }
        state.local_deployment_jobs = next;
        Ok(LocalDeploymentJob(self.clone()))
    }

    /// Explicit owner activation begins closed. A pause/revocation occurring
    /// while verification or warm-up is running invalidates this epoch.
    pub fn begin_shared_activation(&self) -> Result<u64, Draining> {
        Self::begin_activation_locked(&mut self.lock(), None)
    }

    /// Optional owner UI compare-and-begin: a pause or another activation
    /// invalidates an earlier displayed consent snapshot. Compare and advance
    /// in the same lock, before warm-up or reservation. No counters change on
    /// a stale request.
    pub(crate) fn begin_guarded_shared_activation(
        &self,
        expected_revision: u64,
        lease_seconds: Option<u64>,
    ) -> Result<Option<u64>, Draining> {
        let mut state = self.lock();
        if state.shared_epoch != expected_revision || state.accepting_shared_work {
            return Ok(None);
        }
        Self::begin_activation_locked(&mut state, lease_seconds).map(Some)
    }

    fn begin_activation_locked(
        state: &mut State,
        lease_seconds: Option<u64>,
    ) -> Result<u64, Draining> {
        if !state.accepting_new_work || state.local_deployment_jobs != 0 {
            return Err(Draining);
        }
        let lease = match lease_seconds {
            Some(seconds) if (1..=MAX_OWNER_LEASE_SECONDS).contains(&seconds) => {
                let duration = Duration::from_secs(seconds);
                let wall_started = SystemTime::now();
                Some(SharedLease {
                    deadline: Instant::now().checked_add(duration).ok_or(Draining)?,
                    wall_started,
                    wall_deadline: wall_started.checked_add(duration).ok_or(Draining)?,
                    duration_seconds: seconds,
                })
            }
            Some(_) => return Err(Draining),
            None => None,
        };
        Self::revoke_locked(state);
        state.shared_lease = lease;
        state.shared_activation_pending = true;
        Ok(state.shared_epoch)
    }

    pub fn finish_shared_activation(&self, epoch: u64) -> bool {
        let mut state = self.lock();
        if !state.accepting_new_work
            || !state.shared_activation_pending
            || state.local_deployment_jobs != 0
            || state.shared_epoch != epoch
        {
            return false;
        }
        state.shared_activation_pending = false;
        state.accepting_shared_work = true;
        true
    }

    /// Use under the same admission lock as queue reservation and try_send.
    /// Stale readiness or a concurrent revoke cannot admit new shared work.
    pub fn require_activation(&self, state: &mut State, epoch: u64) -> Result<(), SharedClosed> {
        Self::expire_shared_locked(state, Instant::now(), SystemTime::now());
        if !state.accepting_new_work
            || !state.shared_activation_pending
            || state.local_deployment_jobs != 0
            || state.accepting_shared_work
            || state.shared_epoch != epoch
        {
            state.rejected_draining = state.rejected_draining.saturating_add(1);
            return Err(SharedClosed);
        }
        Ok(())
    }

    /// Advisory readiness is a single snapshot of consent and queue capacity;
    /// a subsequent actual admission still checks under the reservation lock.
    fn open(state: &State, epoch: u64) -> bool {
        state.accepting_new_work && state.accepting_shared_work && state.shared_epoch == epoch
    }

    pub(crate) fn shared_availability(&self, epoch: u64) -> SharedAvailability {
        let state = self.lock();
        if !Self::open(&state, epoch) {
            SharedAvailability::Closed
        } else if state.queued >= state.queue_capacity {
            SharedAvailability::QueueSaturated
        } else {
            SharedAvailability::Dispatchable
        }
    }

    #[cfg(test)]
    pub fn shared_available(&self, epoch: u64) -> bool {
        self.shared_availability(epoch) == SharedAvailability::Dispatchable
    }

    /// Check owner consent and freshness, separately from capacity. Requests
    /// must distinguish an unavailable/revoked Worker from transient overload.
    pub(crate) fn shared_open(&self, epoch: u64) -> bool {
        Self::open(&self.lock(), epoch)
    }

    /// Under the reservation lock only, reject a shared request before any
    /// admission or metering when the bounded queue has no slot.
    pub(crate) fn require_shared_capacity(state: &mut State) -> Result<(), SharedQueueFull> {
        if state.queued >= state.queue_capacity {
            state.rejected_queue = state.rejected_queue.saturating_add(1);
            return Err(SharedQueueFull);
        }
        Ok(())
    }

    pub fn require_shared(&self, state: &mut State, epoch: u64) -> Result<(), SharedClosed> {
        Self::expire_shared_locked(state, Instant::now(), SystemTime::now());
        if !state.accepting_new_work || !state.accepting_shared_work || state.shared_epoch != epoch
        {
            state.rejected_draining = state.rejected_draining.saturating_add(1);
            return Err(SharedClosed);
        }
        Ok(())
    }

    /// Reserve while holding the same lock as the intake switch; caller must
    /// retain the lock through try_send. If sending fails, mark the ticket
    /// rejected under this guard before dropping it. A worker can only transition after.
    pub fn reserve(&self, state: &mut State) -> Result<Ticket, Draining> {
        if !state.accepting_new_work {
            state.rejected_draining = state.rejected_draining.saturating_add(1);
            return Err(Draining);
        }
        state.queued += 1;
        Ok(Ticket {
            owner: self.clone(),
            stage: Stage::Queued,
        })
    }
}

impl Ticket {
    pub fn start(&mut self) {
        let mut state = self.owner.lock();
        state.queued -= 1;
        state.active += 1;
        self.stage = Stage::Active;
    }

    pub fn finish(&mut self, succeeded: bool) {
        let mut state = self.owner.lock();
        state.active -= 1;
        if succeeded {
            state.completed = state.completed.saturating_add(1);
        } else {
            state.failed = state.failed.saturating_add(1);
        }
        self.stage = Stage::Finished;
    }

    /// Call only after try_send failed with the original held intake lock.
    pub fn reject_queue(&mut self, state: &mut State) {
        state.queued -= 1;
        state.rejected_queue = state.rejected_queue.saturating_add(1);
        self.stage = Stage::Finished;
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        match self.stage {
            Stage::Queued => {
                let mut state = self.owner.lock();
                state.queued -= 1;
                state.canceled_before_start = state.canceled_before_start.saturating_add(1);
            }
            Stage::Active => {
                let mut state = self.owner.lock();
                state.active -= 1;
                state.failed = state.failed.saturating_add(1);
            }
            Stage::Finished => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intake_close_preserves_admitted_work_and_resume() {
        let gate = Admission::new(2);
        let mut a = {
            let mut state = gate.lock();
            let ticket = gate.reserve(&mut state).unwrap();
            state.accepted += 1;
            ticket
        };
        let mut b = {
            let mut state = gate.lock();
            let ticket = gate.reserve(&mut state).unwrap();
            state.accepted += 1;
            ticket
        };
        a.start();
        let closed = gate.set_accepting(false);
        assert_eq!((closed.active, closed.queued), (1, 1));
        assert!(!closed.accepting_new_work);
        {
            let mut state = gate.lock();
            assert!(gate.reserve(&mut state).is_err());
        }
        a.finish(true);
        b.start();
        b.finish(true);
        let state = gate.snapshot();
        assert_eq!((state.active, state.queued, state.completed), (0, 0, 2));
        assert_eq!(state.rejected_draining, 1);
        assert!(gate.set_accepting(true).accepting_new_work);
    }

    #[test]
    fn queue_rejection_and_drop_do_not_leak_counts() {
        let gate = Admission::new(1);
        let mut rejected = {
            let mut state = gate.lock();
            gate.reserve(&mut state).unwrap()
        };
        rejected.reject_queue(&mut gate.lock());
        drop(rejected);
        let canceled = {
            let mut state = gate.lock();
            let ticket = gate.reserve(&mut state).unwrap();
            state.accepted += 1;
            ticket
        };
        drop(canceled);
        let state = gate.snapshot();
        assert_eq!((state.active, state.queued), (0, 0));
        assert_eq!(state.accepted, 1);
        assert_eq!(state.canceled_before_start, 1);
        assert_eq!(state.rejected_queue, 1);
    }
    #[test]
    fn starter_transfer_and_shared_warmup_are_exclusive_until_actual_completion() {
        let gate = Admission::new(2);
        let old = gate.snapshot().shared_revision();
        let first = gate.begin_local_deployment().unwrap();
        let second = gate.begin_local_deployment().unwrap();
        assert_eq!(gate.snapshot().local_deployment_jobs(), 2);
        assert_ne!(gate.snapshot().shared_revision(), old);
        assert!(gate.begin_shared_activation().is_err());
        let current = gate.snapshot().shared_revision();
        assert!(
            gate.begin_guarded_shared_activation(current, Some(60))
                .is_err()
        );
        gate.revoke_shared();
        drop(first);
        assert!(gate.begin_shared_activation().is_err());
        assert_eq!(gate.snapshot().local_deployment_jobs(), 1);
        drop(second);
        assert_eq!(gate.snapshot().local_deployment_jobs(), 0);
        assert_eq!(
            gate.begin_guarded_shared_activation(old, Some(60)).unwrap(),
            None
        );
        let epoch = gate.begin_shared_activation().unwrap();
        assert!(gate.begin_local_deployment().is_err());
        assert!(gate.finish_shared_activation(epoch));
        assert!(gate.begin_local_deployment().is_err());
        assert!(gate.snapshot().accepting_shared_work);
        gate.revoke_shared();
        let after = gate.begin_local_deployment().unwrap();
        assert!(!gate.finish_shared_activation(epoch));
        drop(after);
        assert!(!gate.snapshot().accepting_shared_work);
        assert_eq!(gate.snapshot().accepted, 0);
    }

    #[tokio::test]
    async fn task_owns_local_deployment_active_until_termination() {
        let gate = Admission::new(1);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (response_tx, response_rx) = tokio::sync::oneshot::channel::<()>();
        let reservation = gate.begin_local_deployment().unwrap();
        let task = tokio::spawn(async move {
            let _reservation = reservation;
            ready_tx.send(()).unwrap();
            let _ = response_rx.await;
        });
        ready_rx.await.unwrap();
        assert!(gate.begin_shared_activation().is_err());
        assert_eq!(gate.snapshot().local_deployment_jobs(), 1);
        drop(response_tx);
        task.await.unwrap();
        assert_eq!(gate.snapshot().local_deployment_jobs(), 0);
        assert!(!gate.snapshot().accepting_shared_work);
        assert_eq!(gate.snapshot().accepted, 0);
    }

    #[test]
    fn shared_consent_starts_closed_and_local_resume_does_not_open_it() {
        let gate = Admission::new(2);
        assert!(gate.snapshot().accepting_new_work);
        assert!(!gate.snapshot().accepting_shared_work);
        assert!(gate.require_shared(&mut gate.lock(), 0).is_err());
        let epoch = gate.begin_shared_activation().unwrap();
        assert!(!gate.snapshot().accepting_shared_work);
        assert!(gate.finish_shared_activation(epoch));
        let mut ticket = {
            let mut state = gate.lock();
            gate.require_shared(&mut state, epoch).unwrap();
            let ticket = gate.reserve(&mut state).unwrap();
            state.accepted += 1;
            ticket
        };
        gate.set_accepting(false);
        gate.set_accepting(true);
        assert!(gate.snapshot().accepting_new_work);
        assert!(!gate.snapshot().accepting_shared_work);
        assert!(gate.require_shared(&mut gate.lock(), epoch).is_err());
        ticket.start();
        ticket.finish(true);
        assert_eq!(gate.snapshot().completed, 1);
        assert!(!Admission::new(2).snapshot().accepting_shared_work);
    }

    #[test]
    fn bounded_shared_lease_expires_before_warmup_can_reopen() {
        let gate = Admission::new(2);
        let initial = gate.snapshot().shared_revision();
        assert!(
            gate.begin_guarded_shared_activation(initial, Some(0))
                .is_err()
        );
        assert_eq!(gate.snapshot().shared_revision(), initial);
        assert!(
            gate.begin_guarded_shared_activation(initial, Some(MAX_OWNER_LEASE_SECONDS + 1))
                .is_err()
        );
        assert_eq!(gate.snapshot().shared_revision(), initial);
        let epoch = gate
            .begin_guarded_shared_activation(initial, Some(60))
            .unwrap()
            .unwrap();
        {
            let mut state = gate.lock();
            assert_eq!(state.shared_lease_observation().state, "bounded");
            state.shared_lease.as_mut().unwrap().deadline = Instant::now();
            assert!(gate.require_activation(&mut state, epoch).is_err());
        }
        assert!(!gate.finish_shared_activation(epoch));
        let state = gate.snapshot();
        assert_eq!(state.shared_lease_observation().state, "expired");
        assert!(state.accepting_new_work && !state.accepting_shared_work);
        assert_eq!(state.accepted, 0);
        assert_eq!(
            gate.begin_guarded_shared_activation(epoch, Some(60))
                .unwrap(),
            None
        );
        let next = gate
            .begin_guarded_shared_activation(state.shared_revision(), Some(60))
            .unwrap()
            .unwrap();
        assert!(gate.finish_shared_activation(next));
        assert!(gate.shared_available(next));
        assert!(!gate.revoke_shared_epoch(epoch));
        assert!(gate.shared_available(next));
    }

    #[test]
    fn actual_short_lease_expires_at_next_admission_without_background_timer() {
        let gate = Admission::new(2);
        let epoch = gate
            .begin_guarded_shared_activation(0, Some(1))
            .unwrap()
            .unwrap();
        assert!(gate.finish_shared_activation(epoch));
        assert!(gate.shared_available(epoch));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(!gate.shared_available(epoch));
        let snapshot = gate.snapshot();
        assert_eq!(snapshot.shared_lease_observation().state, "expired");
        assert!(snapshot.accepting_new_work && !snapshot.accepting_shared_work);
        assert_eq!(snapshot.accepted, 0);
    }

    #[test]
    fn bounded_lease_wall_clock_can_shorten_but_not_extend_monotonic_expiry() {
        let gate = Admission::new(2);
        let epoch = gate
            .begin_guarded_shared_activation(0, Some(60))
            .unwrap()
            .unwrap();
        assert!(gate.finish_shared_activation(epoch));
        {
            let mut state = gate.lock();
            let lease = state.shared_lease.as_mut().unwrap();
            lease.wall_deadline = SystemTime::now();
        }
        assert!(!gate.shared_available(epoch));
        assert_eq!(gate.snapshot().shared_lease_observation().state, "expired");
        let next = gate
            .begin_guarded_shared_activation(gate.snapshot().shared_revision(), Some(60))
            .unwrap()
            .unwrap();
        assert!(gate.finish_shared_activation(next));
        {
            let mut state = gate.lock();
            let lease = state.shared_lease.as_mut().unwrap();
            lease.wall_started = SystemTime::now()
                .checked_add(Duration::from_secs(3600))
                .unwrap();
        }
        assert!(!gate.shared_available(next));
        assert_eq!(gate.snapshot().shared_lease_observation().state, "expired");
    }

    #[test]
    fn bounded_shared_lease_expiry_keeps_admitted_work_and_local_intake() {
        let gate = Admission::new(2);
        let epoch = gate
            .begin_guarded_shared_activation(0, Some(60))
            .unwrap()
            .unwrap();
        assert!(gate.finish_shared_activation(epoch));
        let mut ticket = {
            let mut state = gate.lock();
            gate.require_shared(&mut state, epoch).unwrap();
            let ticket = gate.reserve(&mut state).unwrap();
            state.accepted += 1;
            ticket
        };
        ticket.start();
        {
            let mut state = gate.lock();
            state.shared_lease.as_mut().unwrap().deadline = Instant::now();
            assert!(gate.require_shared(&mut state, epoch).is_err());
            assert_eq!((state.accepted, state.active, state.queued), (1, 1, 0));
        }
        assert!(!gate.shared_available(epoch));
        assert_eq!(gate.snapshot().shared_lease_observation().state, "expired");
        ticket.finish(true);
        let state = gate.snapshot();
        assert_eq!((state.accepted, state.completed, state.active), (1, 1, 0));
        assert!(state.accepting_new_work && !state.accepting_shared_work);
        gate.set_accepting(false);
        assert!(gate.set_accepting(true).accepting_new_work);
        assert!(!gate.snapshot().accepting_shared_work);
        assert_eq!(gate.snapshot().shared_lease_observation().state, "closed");
        assert_eq!(
            Admission::new(2)
                .snapshot()
                .shared_lease_observation()
                .state,
            "closed"
        );
    }

    #[test]
    fn guarded_activation_rejects_stale_snapshot_before_any_reservation() {
        let gate = Admission::new(2);
        let stale = gate.snapshot().shared_revision();
        gate.set_accepting(false);
        assert!(
            gate.begin_guarded_shared_activation(gate.snapshot().shared_revision(), None)
                .is_err()
        );
        gate.set_accepting(true);
        let before = gate.snapshot();
        assert_eq!(
            gate.begin_guarded_shared_activation(stale, None).unwrap(),
            None
        );
        let after = gate.snapshot();
        assert_eq!(after.shared_revision(), before.shared_revision());
        assert_eq!(after.accepted, before.accepted);
        assert_eq!(after.rejected_draining, before.rejected_draining);
        assert!(!after.accepting_shared_work);

        let epoch = gate
            .begin_guarded_shared_activation(after.shared_revision(), None)
            .unwrap()
            .unwrap();
        // A repeated request carrying the exact previous snapshot has no
        // effect, even when verification/activation is in flight.
        assert_eq!(
            gate.begin_guarded_shared_activation(after.shared_revision(), None)
                .unwrap(),
            None
        );
        assert!(gate.finish_shared_activation(epoch));
        assert!(gate.shared_available(epoch));
        assert_eq!(
            gate.begin_guarded_shared_activation(after.shared_revision(), None)
                .unwrap(),
            None
        );
        assert!(gate.shared_available(epoch));
        assert_eq!(
            gate.begin_guarded_shared_activation(epoch, None).unwrap(),
            None
        );
        assert!(gate.shared_available(epoch));
        gate.revoke_shared();
        assert_eq!(
            gate.begin_guarded_shared_activation(epoch, None).unwrap(),
            None
        );
        assert!(!gate.shared_available(epoch));
    }

    #[test]
    fn revoke_during_warmup_invalidates_activation_epoch() {
        let gate = Admission::new(2);
        let old = gate.begin_shared_activation().unwrap();
        gate.revoke_shared();
        assert!(gate.require_activation(&mut gate.lock(), old).is_err());
        assert!(!gate.finish_shared_activation(old));
        let old = gate.begin_shared_activation().unwrap();
        gate.set_accepting(false);
        gate.set_accepting(true);
        assert!(!gate.finish_shared_activation(old));
        let current = gate.begin_shared_activation().unwrap();
        assert!(gate.finish_shared_activation(current));
        gate.revoke_shared();
        assert!(!gate.finish_shared_activation(current));
        let renewed = gate.begin_shared_activation().unwrap();
        assert!(gate.finish_shared_activation(renewed));
        assert!(gate.require_shared(&mut gate.lock(), current).is_err());
        assert!(gate.shared_available(renewed));
    }

    #[test]
    fn integrity_revocation_is_bound_to_the_exact_activation() {
        let gate = Admission::new(2);
        let stale = gate.begin_shared_activation().unwrap();
        assert!(gate.finish_shared_activation(stale));
        assert!(gate.revoke_shared_epoch(stale));
        assert!(!gate.shared_available(stale));
        let renewed = gate.begin_shared_activation().unwrap();
        assert!(gate.finish_shared_activation(renewed));
        assert!(!gate.revoke_shared_epoch(stale));
        assert!(gate.shared_available(renewed));
        assert!(gate.revoke_shared_epoch(renewed));
        assert!(!gate.snapshot().accepting_shared_work);
        assert!(!gate.finish_shared_activation(renewed));
    }

    #[test]
    fn saturated_identity_is_withheld_after_expiry_without_canceling_admitted_work() {
        let gate = Admission::new(1);
        let epoch = gate
            .begin_guarded_shared_activation(0, Some(60))
            .unwrap()
            .unwrap();
        assert!(gate.finish_shared_activation(epoch));
        let mut held = {
            let mut state = gate.lock();
            gate.require_shared(&mut state, epoch).unwrap();
            let t = gate.reserve(&mut state).unwrap();
            state.accepted += 1;
            t
        };
        assert_eq!(
            gate.shared_availability(epoch),
            SharedAvailability::QueueSaturated
        );
        {
            let mut state = gate.lock();
            state.shared_lease.as_mut().unwrap().deadline = Instant::now();
        }
        assert_eq!(gate.shared_availability(epoch), SharedAvailability::Closed);
        assert_eq!(gate.snapshot().shared_lease_observation().state, "expired");
        assert_eq!(gate.snapshot().queued, 1);
        assert!(!gate.shared_open(epoch));
        held.start();
        held.finish(true);
        assert_eq!(gate.snapshot().completed, 1);
        assert_eq!(gate.shared_availability(epoch), SharedAvailability::Closed);
    }

    #[test]
    fn shared_readiness_requires_queue_capacity_and_consent_together() {
        let gate = Admission::new(1);
        let epoch = gate.begin_shared_activation().unwrap();
        assert!(gate.finish_shared_activation(epoch));
        assert!(gate.shared_available(epoch));
        assert_eq!(
            gate.shared_availability(epoch),
            SharedAvailability::Dispatchable
        );
        let mut ticket = {
            let mut state = gate.lock();
            gate.require_shared(&mut state, epoch).unwrap();
            let t = gate.reserve(&mut state).unwrap();
            state.accepted += 1;
            t
        };
        assert!(!gate.shared_available(epoch));
        assert!(gate.shared_open(epoch));
        assert_eq!(
            gate.shared_availability(epoch),
            SharedAvailability::QueueSaturated
        );
        assert_eq!(
            gate.shared_availability(epoch.wrapping_add(1)),
            SharedAvailability::Closed
        );
        {
            let mut state = gate.lock();
            assert!(Admission::require_shared_capacity(&mut state).is_err());
            assert_eq!(state.queued, 1);
            assert_eq!(state.accepted, 1);
            assert_eq!(state.rejected_queue, 1);
        }
        ticket.start();
        assert!(gate.shared_available(epoch));
        assert_eq!(
            gate.shared_availability(epoch),
            SharedAvailability::Dispatchable
        );
        assert!(Admission::require_shared_capacity(&mut gate.lock()).is_ok());
        gate.revoke_shared();
        assert!(!gate.shared_available(epoch));
        assert!(!gate.shared_open(epoch));
        assert_eq!(gate.shared_availability(epoch), SharedAvailability::Closed);
        ticket.finish(true);
    }
}
