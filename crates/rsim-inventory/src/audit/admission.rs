use super::{Error, Result};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Pool {
    Activity,
    Authentication,
    Denial,
    Completion,
    Delivery,
    Emergency,
}

#[derive(Clone, Copy)]
pub struct Capacity {
    pub connections: u32,
    pub max_bytes: u32,
    pub max_weight: u32,
    pub per_source: u32,
    pub per_subject: u32,
}

#[derive(Clone, Copy)]
pub struct Charge {
    pub source: [u8; 16],
    pub subject: [u8; 16],
    pub bytes: u32,
    pub items: u16,
    /// Includes every nested tool invocation.
    pub weight: u32,
}

#[derive(Default)]
struct Usage {
    active: u32,
    weight: u32,
    sources: BTreeMap<[u8; 16], u32>,
    subjects: BTreeMap<[u8; 16], u32>,
}

struct Slots {
    limit: Capacity,
    used: Mutex<Usage>,
    rejected: AtomicU64,
}

pub struct Admission([Slots; 6]);

#[must_use]
pub struct Permit<'a> {
    pool: &'a Slots,
    charge: Charge,
}

impl Admission {
    pub fn new(limits: impl Fn(Pool) -> Capacity) -> Result<Self> {
        use Pool::*;
        let all = [
            Activity,
            Authentication,
            Denial,
            Completion,
            Delivery,
            Emergency,
        ]
        .map(limits);
        if all.iter().any(|c| {
            [
                c.connections,
                c.max_bytes,
                c.max_weight,
                c.per_source,
                c.per_subject,
            ]
            .contains(&0)
        }) {
            return Err(Error::Invalid);
        }
        Ok(Self(all.map(|limit| Slots {
            limit,
            used: Mutex::default(),
            rejected: AtomicU64::default(),
        })))
    }

    pub fn rejected(&self, pool: Pool) -> u64 {
        self.0[pool as usize].rejected.load(Ordering::Relaxed)
    }

    pub fn admit(&self, pool: Pool, charge: Charge) -> Result<Permit<'_>> {
        let pool = &self.0[pool as usize];
        let cap = pool.limit;
        let mut used = pool.used.lock().map_err(|_| Error::Unavailable)?;
        let exceeds =
            |cost: u32, limit: u32| cost.checked_add(charge.weight).is_none_or(|n| n > limit);
        if charge.bytes > cap.max_bytes
            || !(1..=64).contains(&charge.items)
            || charge.weight < u32::from(charge.items)
            || used.active >= cap.connections
            || exceeds(used.weight, cap.max_weight)
            || exceeds(
                used.sources.get(&charge.source).copied().unwrap_or(0),
                cap.per_source,
            )
            || exceeds(
                used.subjects.get(&charge.subject).copied().unwrap_or(0),
                cap.per_subject,
            )
        {
            pool.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(Error::Limited);
        }
        used.active += 1;
        used.weight += charge.weight;
        *used.sources.entry(charge.source).or_default() += charge.weight;
        *used.subjects.entry(charge.subject).or_default() += charge.weight;
        Ok(Permit { pool, charge })
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let Ok(mut used) = self.pool.used.lock() else {
            return;
        };
        let charge = self.charge;
        let refund = |map: &mut BTreeMap<[u8; 16], u32>, id: [u8; 16]| {
            if let Some(weight) = map.get_mut(&id) {
                *weight -= charge.weight;
                if *weight == 0 {
                    map.remove(&id);
                }
            }
        };
        refund(&mut used.sources, charge.source);
        refund(&mut used.subjects, charge.subject);
        used.weight -= charge.weight;
        used.active -= 1;
    }
}
