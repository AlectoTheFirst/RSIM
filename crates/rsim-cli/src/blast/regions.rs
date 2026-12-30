//! Candidate rows in their original order. Only contradictory, known
//! addresses can rule out an intersection. A witness alone cannot.

use std::{borrow::Cow, collections::BTreeMap, net::IpAddr};

use rsim_core::{AddrField, PacketSet};

pub(super) struct Regions {
    all: Vec<usize>,
    field: Option<AddrField>,
    by_address: BTreeMap<IpAddr, Vec<usize>>,
    other: Vec<usize>,
}

fn diverse<'a>(sets: impl Iterator<Item = &'a PacketSet>, field: AddrField) -> bool {
    let mut sample = sets
        .take(8)
        .filter_map(|set| set.single_original_address(field));
    sample
        .next()
        .is_some_and(|first| sample.any(|a| a != first))
}

impl Regions {
    pub(super) fn new<'a>(
        unmatched: usize,
        before: impl Iterator<Item = &'a PacketSet> + Clone,
        after: impl ExactSizeIterator<Item = &'a PacketSet> + Clone,
    ) -> Self {
        let mut index = Self {
            all: (0..after.len()).collect(),
            field: None,
            by_address: BTreeMap::new(),
            other: Vec::new(),
        };
        if unmatched < 8 || after.len() < 8 {
            return index;
        }
        // Avoid inspecting every region when the first few rows show
        // no address split. This affects cost only.
        for field in [AddrField::Src, AddrField::Dst] {
            if !diverse(after.clone(), field) || !diverse(before.clone(), field) {
                continue;
            }
            index.field = Some(field);
            for (i, set) in after.enumerate() {
                if let Some(address) = set.single_original_address(field) {
                    index.by_address.entry(address).or_default().push(i);
                } else {
                    index.other.push(i);
                }
            }
            break;
        }
        index
    }

    pub(super) fn candidates(&self, before: &PacketSet) -> Cow<'_, [usize]> {
        let Some(address) = self
            .field
            .and_then(|field| before.single_original_address(field))
        else {
            return Cow::Borrowed(&self.all);
        };
        let Some(exact) = self.by_address.get(&address) else {
            return Cow::Borrowed(&self.other);
        };
        if self.other.is_empty() {
            return Cow::Borrowed(exact);
        }
        let mut both = Vec::with_capacity(exact.len() + self.other.len());
        both.extend_from_slice(exact);
        both.extend_from_slice(&self.other);
        both.sort_unstable();
        Cow::Owned(both)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn exact_addresses_only_exclude_provably_disjoint_packets() {
        use super::*;
        use rsim_core::{FieldValue, SetArena};

        let arena = SetArena::standalone();
        let packet = |i, port| {
            let mut h = rsim_topologies::udp(&format!("192.0.2.{i}"), port, "198.51.100.1", 53);
            if i == 0 {
                h.src_ip = FieldValue::Unknown;
            }
            PacketSet::single(&arena, &h)
        };
        let mut after: Vec<_> = (1..=16).map(|i| packet(i, 1000)).collect();
        after.insert(3, packet(1, 1001).union(&packet(12, 1001)));
        after.insert(7, packet(0, 1000));
        let index = Regions::new(16, after.iter(), after.iter());
        for i in 0..=17 {
            let row = packet(i, 1000).union(&packet(i, 1001));
            let candidates = index.candidates(&row);
            assert!(candidates.windows(2).all(|p| p[0] < p[1]));
            if i != 0 {
                assert!(candidates.len() <= 3);
            }
            let overlaps = |j: &usize| !row.intersect(&after[*j]).is_empty();
            let exhaustive: Vec<_> = (0..after.len()).filter(overlaps).collect();
            let indexed: Vec<_> = candidates.iter().copied().filter(overlaps).collect();
            assert_eq!(indexed, exhaustive);
        }
        let mixed = packet(1, 1000).union(&packet(2, 1000));
        assert_eq!(index.candidates(&mixed).len(), after.len());
        assert_eq!(arena.fault(), None);
    }
}
