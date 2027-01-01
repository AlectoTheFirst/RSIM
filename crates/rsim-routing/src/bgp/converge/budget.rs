//! Count work and candidate storage before admitting a calculation.
use super::*;

pub(super) const DOMAIN_VISITS: usize = 1_000_000;
pub(super) const DOMAIN_BYTES: usize = 256 * 1024 * 1024;

/// Process-wide counters for a single isolated benchmark. Read after all
/// solver workers have joined. They do not participate in decisions.
#[cfg(feature = "bgp-metrics")]
pub mod domain_metrics {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    static COUNT: AtomicUsize = AtomicUsize::new(0);
    static PEAK_VISITS: AtomicUsize = AtomicUsize::new(0);
    static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
    static EXHAUSTED: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn exhausted() {
        EXHAUSTED.fetch_add(1, Relaxed);
    }

    impl<const DOMAIN: bool> Drop for super::WorkBudget<DOMAIN> {
        fn drop(&mut self) {
            if !DOMAIN {
                return;
            }
            COUNT.fetch_add(1, Relaxed);
            PEAK_VISITS.fetch_max(super::DOMAIN_VISITS.saturating_sub(self.visits), Relaxed);
            PEAK_BYTES.fetch_max(super::DOMAIN_BYTES.saturating_sub(self.bytes), Relaxed);
        }
    }

    /// Return the number of forward, collected, domain and aggregate budgets, peak charged
    /// visits and logical bytes per budget, and rejected charges. Reset all.
    pub fn take() -> (usize, usize, usize, usize) {
        (
            COUNT.swap(0, Relaxed),
            PEAK_VISITS.swap(0, Relaxed),
            PEAK_BYTES.swap(0, Relaxed),
            EXHAUSTED.swap(0, Relaxed),
        )
    }
}

// Each closure pays for the source values visited, including repeated
// transfers, and for candidate storage. Shared attributes count in full.
// These are logical bytes. Tree and allocator overhead are excluded.
#[derive(Clone)]
pub(super) struct WorkBudget<const DOMAIN: bool> {
    pub(super) visits: usize,
    pub(super) bytes: usize,
}

// Classification is optional. Its allowance uses the same units without
// recording a solver rejection or consuming a group's domain budget.
pub(super) type DomainBudget = WorkBudget<true>;
pub(super) type ClassBudget = WorkBudget<false>;

impl<const DOMAIN: bool> Default for WorkBudget<DOMAIN> {
    fn default() -> Self {
        Self {
            visits: DOMAIN_VISITS,
            bytes: DOMAIN_BYTES,
        }
    }
}

impl<const DOMAIN: bool> WorkBudget<DOMAIN> {
    // Reserve all other components' shares while running one component.
    // The shares sum to at most the initial group allowance.
    pub(super) fn with_share<T>(
        &mut self,
        visits: usize,
        bytes: usize,
        run: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let held_visits = self.visits - visits;
        let held_bytes = self.bytes - bytes;
        self.visits = visits;
        self.bytes = bytes;
        let result = run(self);
        self.visits += held_visits;
        self.bytes += held_bytes;
        result
    }

    fn rejected() {
        #[cfg(feature = "bgp-metrics")]
        if DOMAIN {
            domain_metrics::exhausted();
        }
    }

    pub(super) fn visit(&mut self, count: usize) -> Result<(), &'static str> {
        self.visits = self
            .visits
            .checked_sub(count)
            .ok_or("candidate domain visits")
            .inspect_err(|_| Self::rejected())?;
        Ok(())
    }

    pub(super) fn charge(&mut self, count: usize, unit: usize) -> Result<(), &'static str> {
        self.bytes = count
            .checked_mul(unit)
            .and_then(|n| self.bytes.checked_sub(n))
            .ok_or("candidate domain bytes")
            .inspect_err(|_| Self::rejected())?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn candidate(&mut self, c: &Cand) -> Result<(), &'static str> {
        self.charge_candidate(c.source, c.offer.as_ref())
    }

    pub(super) fn admit(
        &mut self,
        storage: &mut Candidates,
        source: Source,
        offer: &Offer,
    ) -> Result<(), &'static str> {
        let value = match offer {
            Offer::None => return Ok(()),
            Offer::Path(p) => Ok(p),
            Offer::Unknown(u) => Err(u),
        };
        self.charge_candidate(source, value)?;
        storage.try_reserve(1).map_err(|_| "candidate reservation")
    }

    fn charge_candidate(
        &mut self,
        source: Source,
        value: Result<&BgpPath, &Unknown>,
    ) -> Result<(), &'static str> {
        self.charge(
            1,
            size_of::<BestPath>() + size_of::<(Option<usize>, Cand)>(),
        )?;
        match value {
            Ok(p) => self.path(p)?,
            Err(u) if u.reason == Reason::ResourceLimit => {
                return Err(match source {
                    Source::Aggregate => "aggregate domain expansion",
                    _ => "policy execution",
                });
            }
            Err(u) => {
                for detail in &u.details {
                    self.charge(detail.len(), 1)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn value(&mut self, value: &BestPath) -> Result<(), &'static str> {
        self.charge(1, size_of::<BestPath>())?;
        self.value_payload(value)
    }

    pub(super) fn value_payload(&mut self, value: &BestPath) -> Result<(), &'static str> {
        match value {
            BestPath::None => Ok(()),
            BestPath::Path(p) => self.path(p),
            BestPath::Unknown(u) => u.details.iter().try_for_each(|d| self.charge(d.len(), 1)),
        }
    }

    fn segments(&mut self, path: &crate::bgp::AsPath) -> Result<(), &'static str> {
        self.charge(path.segments.len(), size_of::<crate::bgp::AsSegment>())?;
        for segment in &path.segments {
            self.charge(segment.asns.len(), size_of::<crate::bgp::Asn>())?;
        }
        Ok(())
    }

    pub(super) fn path(&mut self, p: &BgpPath) -> Result<(), &'static str> {
        self.charge(1, size_of::<BgpAttr>())?;
        if let Some(tags) = &p.tag_choices {
            self.charge(tags.len(), size_of::<u32>())?;
        }
        self.segments(&p.as_path)?;
        if let Some(receipt) = &p.receipt {
            self.charge(1, size_of::<crate::bgp::IbgpReceipt>())?;
            self.charge(receipt.end.device.len(), 1)?;
            self.charge(receipt.end.vrf.len(), 1)?;
        }
        if let Some(proof) = &p.export_witness {
            self.charge(1, size_of::<crate::bgp::ExportWitness>())?;
            for end in [&proof.sender, &proof.receiver] {
                self.charge(end.device.len(), 1)?;
                self.charge(end.vrf.len(), 1)?;
            }
            self.segments(&proof.wire_path)?;
        }
        self.charge(p.communities.len(), size_of::<crate::bgp::Community>())?;
        self.charge(
            p.ext_communities.len(),
            size_of::<crate::bgp::ExtCommunity>(),
        )?;
        self.charge(
            p.large_communities.len(),
            size_of::<crate::bgp::LargeCommunity>(),
        )?;
        self.charge(p.cluster_list.len(), size_of::<std::net::Ipv4Addr>())?;
        self.charge(p.spans.len(), size_of::<SourceSpan>())?;
        for span in &p.spans {
            self.charge(span.file.len(), 1)?;
        }
        if let Some(leak) = &p.leaked {
            self.charge(1, size_of::<crate::bgp::Leaked>())?;
            self.charge(leak.vrf.len(), 1)?;
        }
        Ok(())
    }
}
