//! Explicit owner/customer opt-in, bounded process-memory response recovery for a trusted
//! same-host Router. No prompts, disk persistence, hardware attestation or retry guarantee.
//! Missing/expired/unknown records never prove nonadmission.
use axum::body::Bytes;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
const MAX_RESPONSE: usize = 16 * 1024 * 1024;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECORDS: usize = 256;
const PENDING_TTL: Duration = Duration::from_secs(150);
const READY_TTL: Duration = Duration::from_secs(60);
const TOMBSTONE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Duplicate,
    Capacity,
    Unavailable,
}
pub struct Lease {
    id: String,
    token: [u8; 16],
}
enum Record {
    Pending { token: [u8; 16], until: Instant },
    Ready { body: Bytes, until: Instant },
    Unknown { until: Instant },
}
#[derive(Default)]
pub struct Cache {
    records: HashMap<String, Record>,
}
pub enum Lookup {
    Pending,
    Ready(Bytes),
    Unknown,
}
impl Cache {
    pub fn trim(&mut self, now: Instant) {
        self.records.retain(|_, r| match r {
            Record::Pending { until, .. } | Record::Ready { until, .. } if *until <= now => {
                *r = Record::Unknown {
                    until: now + TOMBSTONE_TTL,
                };
                true
            }
            Record::Unknown { until } => *until > now,
            _ => true,
        });
    }
    pub fn clear(&mut self) {
        self.records.clear();
    }
    pub fn has_live(&self) -> bool {
        self.records
            .values()
            .any(|r| matches!(r, Record::Pending { .. } | Record::Ready { .. }))
    }
    fn bytes(&self) -> usize {
        self.records
            .values()
            .map(|r| match r {
                Record::Pending { .. } => MAX_RESPONSE,
                Record::Ready { body, .. } => body.len(),
                _ => 0,
            })
            .sum()
    }
    pub fn reserve(&mut self, id: String, now: Instant) -> Result<Lease, Refusal> {
        self.trim(now);
        if self.records.contains_key(&id) {
            return Err(Refusal::Duplicate);
        }
        if self.records.len() >= MAX_RECORDS
            || self.bytes().saturating_add(MAX_RESPONSE) > MAX_BYTES
        {
            return Err(Refusal::Capacity);
        }
        let mut token = [0_u8; 16];
        getrandom::fill(&mut token).map_err(|_| Refusal::Unavailable)?;
        self.records.insert(
            id.clone(),
            Record::Pending {
                token,
                until: now + PENDING_TTL,
            },
        );
        Ok(Lease { id, token })
    }
    pub fn finish(&mut self, lease: &Lease, body: Option<Bytes>, now: Instant) -> bool {
        self.trim(now);
        let Some(r) = self.records.get_mut(&lease.id) else {
            return false;
        };
        if !matches!(r,Record::Pending{token,..} if *token==lease.token) {
            return false;
        }
        let valid = body.is_some_and(|body| {
            if body.is_empty() || body.len() > MAX_RESPONSE {
                return false;
            }
            *r = Record::Ready {
                body,
                until: now + READY_TTL,
            };
            true
        });
        if !valid {
            *r = Record::Unknown {
                until: now + TOMBSTONE_TTL,
            };
        }
        valid
    }
    pub fn lookup(&mut self, id: &str, now: Instant) -> Lookup {
        self.trim(now);
        match self.records.get(id) {
            Some(Record::Pending { .. }) => Lookup::Pending,
            Some(Record::Ready { body, .. }) => Lookup::Ready(body.clone()),
            _ => Lookup::Unknown,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_and_wrong_or_stale_lease_cannot_overwrite() {
        let t = Instant::now();
        let mut c = Cache::default();
        let a = c.reserve("a".into(), t).unwrap();
        assert!(matches!(c.reserve("a".into(), t), Err(Refusal::Duplicate)));
        let b = c.reserve("b".into(), t).unwrap();
        assert!(matches!(c.reserve("c".into(), t), Err(Refusal::Capacity)));
        assert!(matches!(c.lookup("a", t), Lookup::Pending));
        assert!(c.finish(&a, Some(Bytes::from_static(b"first")), t));
        assert!(!c.finish(&b, None, t));
        assert!(matches!(c.lookup("b", t), Lookup::Unknown));
        assert!(!c.finish(&a, Some(Bytes::from_static(b"overwrite")), t));
        assert!(matches!(c.lookup("a",t),Lookup::Ready(v) if v==Bytes::from_static(b"first")));
        let next = t + READY_TTL;
        assert!(matches!(c.lookup("a", next), Lookup::Unknown));
        assert!(matches!(
            c.reserve("a".into(), next),
            Err(Refusal::Duplicate)
        ));
        let later = next + TOMBSTONE_TTL + Duration::from_secs(1);
        let newer = c.reserve("a".into(), later).unwrap();
        assert!(!c.finish(&a, Some(Bytes::from_static(b"stale")), later));
        assert!(c.finish(&newer, Some(Bytes::from_static(b"new")), later));
        c.clear();
        assert!(matches!(c.lookup("a", later), Lookup::Unknown));
    }
}
