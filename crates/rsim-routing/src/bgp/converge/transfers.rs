//! Policy results from one search of one immutable group. Link and sender
//! fix the policy and route key. Compare the entire path including spans.
//! Suppression, local ownership, resolution and winner selection stay with
//! the original caller, as do the search and witness charges.

use super::*;
use std::cell::Cell;

struct Entry {
    path: BestPath,
    offer: Offer,
    observed: bool,
}

pub(in crate::bgp) struct Transfers {
    by_link: BTreeMap<(usize, usize), Vec<Entry>>,
    allowance: ClassBudget,
}

impl Transfers {
    pub(super) fn new(bytes: usize) -> Self {
        Self {
            by_link: BTreeMap::new(),
            allowance: ClassBudget {
                bytes: bytes.min(1024 * 1024),
                visits: 0,
            },
        }
    }

    pub(in crate::bgp) fn evaluate(
        &mut self,
        link: usize,
        sender: usize,
        path: &BestPath,
        observed: &Cell<bool>,
        policy: impl FnOnce() -> Offer,
    ) -> Offer {
        // Empty offers are cheap and carry no evidence.
        if matches!(path, BestPath::None) {
            return policy();
        }
        let key = (link, sender);
        if let Some(entries) = self.by_link.get(&key) {
            if let Some(entry) = entries.iter().find(|e| e.path == *path) {
                #[cfg(feature = "bgp-metrics")]
                search_metrics::record(|m| {
                    m.transfer_hits += 1;
                    m.observation_replays += usize::from(entry.observed);
                });
                if entry.observed {
                    observed.set(true);
                }
                return entry.offer.clone();
            }
            // Limit linear scans for senders with many distinct paths.
            if entries.len() >= 8 {
                return policy();
            }
        }
        if self.allowance.bytes < size_of::<Entry>() {
            return policy();
        }
        let prior = observed.replace(false);
        let offer = policy();
        let used = observed.replace(prior || observed.get());
        // Optional scratch has an independent byte allowance. Exhausting it
        // changes neither search admission nor the logical witness budget.
        let mut charge = self.allowance.clone();
        let fits = (|| {
            charge.charge(1, size_of::<Entry>() + size_of::<(usize, usize)>())?;
            charge.value_payload(path)?;
            match &offer {
                Offer::None => Ok(()),
                Offer::Path(p) => charge.path(p),
                Offer::Unknown(u) => u.details.iter().try_for_each(|d| charge.charge(d.len(), 1)),
            }
        })();
        if fits.is_ok() {
            #[cfg(feature = "bgp-metrics")]
            search_metrics::record(|m| {
                m.transfer_entries += 1;
                m.transfer_logical_bytes += self.allowance.bytes - charge.bytes;
            });
            self.allowance = charge;
            let entries = self
                .by_link
                .entry(key)
                .or_insert_with(|| Vec::with_capacity(1));
            entries.push(Entry {
                path: path.clone(),
                offer: offer.clone(),
                observed: used,
            });
        }
        offer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_records_the_effect_of_this_transfer_only() {
        let mut memo = Transfers::new(1024 * 1024);
        let seen = Cell::new(true);
        let path = BestPath::Unknown(Unknown::new(Reason::SelectionNotKnown, "path one"));
        let other = BestPath::Unknown(Unknown::new(Reason::SelectionNotKnown, "path two"));
        let mut calls = 0;
        for (link, sender, best, uses) in [
            (0, 1, &path, false),
            (0, 1, &other, true),
            (0, 2, &path, true),
            (1, 1, &path, true),
        ] {
            seen.set(true);
            let result = memo.evaluate(link, sender, best, &seen, || {
                calls += 1;
                if uses {
                    seen.set(true);
                }
                Offer::None
            });
            assert!(seen.replace(false));
            assert_eq!(
                memo.evaluate(link, sender, best, &seen, || panic!(
                    "duplicate policy work"
                )),
                result
            );
            assert_eq!(seen.get(), uses);
        }
        assert_eq!(calls, 4);
        let mut full = Transfers::new(0);
        for _ in 0..2 {
            full.evaluate(0, 1, &path, &seen, || {
                calls += 1;
                Offer::None
            });
        }
        assert_eq!(calls, 6);
    }
}
