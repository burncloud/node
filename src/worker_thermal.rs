//! CUDA shared-intake thermal guard. This is software admission protection,
//! not a replacement for the driver's hardware protection. Locally admitted
//! or previously admitted jobs may still run. Never auto-reopen on cooling.
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

pub(crate) const POLL: Duration = Duration::from_secs(5);
const MAX_AGE: Duration = Duration::from_secs(15);
pub(crate) const DEFAULT_LIMIT_C: u8 = 80;

pub(crate) fn limit(raw: Option<&str>) -> anyhow::Result<u8> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_LIMIT_C);
    };
    let v: u8 = raw.parse()?;
    anyhow::ensure!(
        raw == v.to_string() && (50..=DEFAULT_LIMIT_C).contains(&v),
        "CUDA shared intake thermal limit must be a canonical 50..80 C integer"
    );
    Ok(v)
}
/// Only a fresh explicitly guarded CUDA activation may choose its limit.
/// Other backends cannot send this field. Omission is not approval.
pub(crate) fn consent_limit(
    ceiling: Option<u8>,
    requested: Option<u8>,
    guarded: bool,
) -> anyhow::Result<Option<u8>> {
    match (ceiling, requested) {
        (None, None) => Ok(None),
        (Some(cap), Some(selected)) if guarded && (50..=cap).contains(&selected) => {
            Ok(Some(selected))
        }
        _ => anyhow::bail!(
            "CUDA thermal selection requires a fresh guarded activation and a value within the approved ceiling"
        ),
    }
}

#[derive(Clone, Copy)]
struct Checkpoint {
    epoch: u64,
    at: Instant,
    temperature: Option<u8>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Unobserved,
    Safe,
    Hot,
    Unavailable,
    Stale,
}
impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Unobserved => "unobserved",
            Self::Safe => "safe",
            Self::Hot => "hot",
            Self::Unavailable => "unavailable",
            Self::Stale => "stale",
        }
    }
}
struct State {
    epoch: Option<u64>,
    selected_limit: u8,
    reading: Option<Checkpoint>,
    latched: Option<Status>,
}
pub(crate) struct Guard {
    ceiling: u8,
    state: Mutex<State>,
}
impl Guard {
    pub(crate) fn new(limit: u8) -> Self {
        Self {
            ceiling: limit,
            state: Mutex::new(State {
                epoch: None,
                selected_limit: limit,
                reading: None,
                latched: None,
            }),
        }
    }
    // Called only by the serialized explicit owner activation, before warmup.
    pub(crate) fn ceiling(&self) -> u8 {
        self.ceiling
    }
    pub(crate) fn begin(&self, epoch: u64, selected: u8) -> anyhow::Result<()> {
        anyhow::ensure!(
            (50..=self.ceiling).contains(&selected),
            "owner thermal choice outside approved ceiling"
        );
        let mut s = self.state.lock().unwrap();
        anyhow::ensure!(
            s.epoch.is_none_or(|previous| epoch > previous),
            "thermal consent epoch did not advance"
        );
        s.epoch = Some(epoch);
        s.selected_limit = selected;
        s.reading = None;
        s.latched = None;
        Ok(())
    }
    // A late sample from a retired epoch must not overwrite a new activation.
    pub(crate) fn record(&self, epoch: u64, temperature: Option<u8>, now: Instant) -> bool {
        let mut s = self.state.lock().unwrap();
        if s.epoch != Some(epoch) || s.latched.is_some() {
            return false;
        }
        s.reading = Some(Checkpoint {
            epoch,
            at: now,
            temperature,
        });
        let status = Self::status(s.selected_limit, s.reading, now);
        if status != Status::Safe {
            s.latched = Some(status);
        }
        status == Status::Safe
    }
    fn status(limit: u8, reading: Option<Checkpoint>, now: Instant) -> Status {
        let Some(reading) = reading else {
            return Status::Unobserved;
        };
        match reading.temperature {
            None => Status::Unavailable,
            Some(t) if t >= limit => Status::Hot,
            Some(_)
                if now
                    .checked_duration_since(reading.at)
                    .is_none_or(|d| d > MAX_AGE) =>
            {
                Status::Stale
            }
            Some(_) => Status::Safe,
        }
    }
    pub(crate) fn permits(&self, epoch: u64, now: Instant) -> bool {
        let mut s = self.state.lock().unwrap();
        if s.epoch != Some(epoch)
            || s.latched.is_some()
            || s.reading.is_none_or(|r| r.epoch != epoch)
        {
            return false;
        }
        let status = Self::status(s.selected_limit, s.reading, now);
        if status != Status::Safe {
            s.latched = Some(status);
        }
        status == Status::Safe
    }
    /// The same admission epoch is checked again at queue reservation.
    /// Revocation of an older epoch cannot revoke a newer owner consent.
    pub(crate) fn enforce(
        &self,
        gate: &crate::admission::Admission,
        epoch: u64,
        now: Instant,
    ) -> bool {
        let okay = self.permits(epoch, now);
        if !okay {
            gate.revoke_shared_epoch(epoch);
        }
        okay
    }
    pub(crate) fn observation(&self, now: Instant) -> serde_json::Value {
        let s = self.state.lock().unwrap();
        serde_json::json!({"schema":2,"ceiling_c":self.ceiling,"limit_c":s.selected_limit,
            "state":s.latched.unwrap_or_else(||Self::status(s.selected_limit,s.reading,now)).label(),
            "temperature_c":s.reading.and_then(|v| v.temperature)})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thermal_limit_is_default_or_owner_lower_only() {
        assert_eq!(limit(None).unwrap(), 80);
        assert_eq!(limit(Some("75")).unwrap(), 75);
        for value in ["49", "81", "080", "+75", "75.0", "bad", ""] {
            assert!(limit(Some(value)).is_err());
        }
    }
    #[test]
    fn thermal_checkpoint_fails_closed_on_hot_unknown_and_stale() {
        let g = Guard::new(80);
        let t = Instant::now();
        g.begin(1, 80).unwrap();
        assert!(!g.permits(1, t));
        assert!(g.record(1, Some(79), t));
        assert!(g.permits(1, t + MAX_AGE));
        assert!(!g.permits(1, t + MAX_AGE + Duration::from_millis(1)));
        assert!(!g.record(1, Some(50), t + MAX_AGE));
        assert_eq!(g.observation(t)["state"], "stale");
        g.begin(2, 80).unwrap();
        assert!(!g.record(2, Some(80), t));
        assert_eq!(g.observation(t)["state"], "hot");
        assert!(!g.record(2, Some(60), t));
        assert!(!g.permits(2, t));
        assert_eq!(g.observation(t)["state"], "hot");
        g.begin(3, 80).unwrap();
        assert!(!g.record(3, None, t));
        assert!(!g.permits(3, t));
        assert_eq!(g.observation(t)["state"], "unavailable");
        g.begin(4, 80).unwrap();
        assert!(!g.record(3, Some(50), t));
        assert!(!g.permits(4, t));
        assert!(g.record(4, Some(60), t));
        assert!(!g.permits(3, t));
        assert!(g.permits(4, t));
    }
    #[test]
    fn observed_thermal_failure_closes_new_shared_admission_without_auto_reopen() {
        use crate::admission::{Admission, SharedAvailability};
        let gate = Admission::new(1);
        let g = Guard::new(80);
        let t = Instant::now();
        let old = gate.begin_shared_activation().unwrap();
        g.begin(old, 80).unwrap();
        assert!(g.record(old, Some(79), t));
        assert!(g.enforce(&gate, old, t));
        assert!(gate.finish_shared_activation(old));
        let mut held = {
            let mut s = gate.lock();
            gate.require_shared(&mut s, old).unwrap();
            gate.reserve(&mut s).unwrap()
        };
        assert_eq!(
            gate.shared_availability(old),
            SharedAvailability::QueueSaturated
        );
        assert!(!g.record(old, Some(80), t));
        assert!(!g.enforce(&gate, old, t));
        assert!(!gate.shared_open(old));
        assert_eq!(gate.shared_availability(old), SharedAvailability::Closed);
        held.start();
        {
            let mut s = gate.lock();
            assert!(gate.require_shared(&mut s, old).is_err());
        }
        assert!(!g.record(old, Some(60), t));
        assert!(!gate.finish_shared_activation(old));
        // Already admitted work is not killed by this admission guard.
        held.finish(true);
        assert_eq!(gate.snapshot().completed, 1);
        let new = gate.begin_shared_activation().unwrap();
        g.begin(new, 80).unwrap();
        assert!(g.record(new, Some(60), t));
        assert!(g.enforce(&gate, new, t));
        assert!(gate.finish_shared_activation(new));
        assert!(!g.record(old, None, t));
        assert!(!g.enforce(&gate, old, t));
        assert!(gate.shared_open(new));
        assert!(!g.enforce(&gate, new, t + MAX_AGE + Duration::from_millis(1)));
        assert!(!gate.shared_open(new));
    }
    #[test]
    fn consent_choice_is_epoch_bound_and_never_exceeds_operator_ceiling() {
        assert_eq!(consent_limit(None, None, false).unwrap(), None);
        assert_eq!(consent_limit(Some(75), Some(60), true).unwrap(), Some(60));
        for (cap, value, guarded) in [
            (None, Some(60), true),
            (Some(75), None, true),
            (Some(75), Some(60), false),
            (Some(75), Some(76), true),
            (Some(75), Some(49), true),
        ] {
            assert!(consent_limit(cap, value, guarded).is_err());
        }
        let g = Guard::new(75);
        let t = Instant::now();
        assert!(g.begin(1, 76).is_err());
        g.begin(1, 60).unwrap();
        assert_eq!(g.observation(t)["ceiling_c"], 75);
        assert_eq!(g.observation(t)["limit_c"], 60);
        assert!(g.record(1, Some(59), t));
        assert!(!g.record(1, Some(60), t));
        assert!(!g.permits(1, t));
        assert!(!g.record(1, Some(50), t));
        assert!(g.begin(1, 65).is_err());
        assert!(g.begin(0, 65).is_err());
        assert_eq!(g.observation(t)["limit_c"], 60);
        assert!(!g.permits(1, t));
        // Explicit new epoch can select a different lower-only value; old
        // delayed samples and fault cannot clear or alter the new decision.
        g.begin(2, 65).unwrap();
        assert!(!g.record(1, Some(50), t));
        assert!(!g.permits(2, t));
        assert!(g.record(2, Some(64), t));
        assert_eq!(g.observation(t)["limit_c"], 65);
        assert!(g.permits(2, t));
    }
}
