//! Positions of all paths for the external routes named by an edit batch.
//! Rows keep their original order. Compact withdrawn rows after the last edit.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_routing::bgp::{RouteKey, Seed};

pub(super) type Key<'a> = (RouteKey, IpAddr, &'a str, &'a str);

fn key(seed: &Seed) -> Key<'_> {
    (seed.key, seed.neighbor, &seed.device, &seed.vrf)
}

pub(super) struct Positions<'a> {
    rows: BTreeMap<Key<'a>, usize>,
    matches: Vec<Vec<usize>>,
    scan: Vec<usize>,
}

impl<'a> Positions<'a> {
    pub(super) fn new(seeds: &[Seed], edits: impl ExactSizeIterator<Item = Key<'a>>) -> Self {
        let mut rows = BTreeMap::new();
        let mut matches: Vec<Vec<usize>> = Vec::new();
        if edits.len() >= 8 {
            for target in edits {
                rows.entry(target).or_insert_with(|| {
                    matches.push(Vec::new());
                    matches.len() - 1
                });
            }
            for (i, seed) in seeds.iter().enumerate() {
                if let Some(&j) = rows.get(&key(seed)) {
                    matches[j].push(i);
                }
            }
        }
        Self {
            rows,
            matches,
            scan: Vec::new(),
        }
    }

    pub(super) fn indexed(&self) -> bool {
        !self.rows.is_empty()
    }

    pub(super) fn paths(&mut self, seeds: &[Seed], target: Key<'_>) -> &mut Vec<usize> {
        if !self.indexed() {
            self.scan.clear();
            self.scan.extend(
                seeds
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| (key(s) == target).then_some(i)),
            );
            &mut self.scan
        } else {
            &mut self.matches[self.rows[&target]]
        }
    }

    pub(super) fn withdraw(
        &mut self,
        seeds: &mut Vec<Seed>,
        target: Key<'_>,
        removed: &mut Vec<bool>,
    ) {
        if self.rows.is_empty() {
            seeds.retain(|s| key(s) != target);
        } else {
            removed.resize(seeds.len(), false);
            for i in self.paths(seeds, target).drain(..) {
                removed[i] = true;
            }
        }
    }
}

pub(super) fn compact(seeds: &mut Vec<Seed>, removed: Vec<bool>) {
    if !removed.is_empty() {
        let mut flags = removed.into_iter();
        seeds.retain(|_| !flags.next().unwrap_or_default());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn indexed_batches_keep_tied_paths_and_replay_withdrawals_and_restores_in_order() {
        use super::*;
        use rsim_core::SourceSpan;
        use rsim_routing::bgp::{AsPath, Asn, BgpPath, Peer, SessionKind};

        fn seed(vrf: &str, peer: &str, prefix: &str, line: u32) -> Seed {
            let neighbor = peer.parse().unwrap();
            let peer = Peer {
                address: Some(neighbor),
                router_id: None,
                kind: SessionKind::Ebgp,
                asn: Asn(64500),
            };
            let mut path = BgpPath::new(peer, Some(neighbor), AsPath::sequence(&[64500]));
            path.spans.push(SourceSpan::line("observed", line));
            Seed {
                device: "edge".into(),
                vrf: vrf.into(),
                neighbor,
                key: RouteKey::unicast(prefix.parse().unwrap()),
                path,
                received: true,
            }
        }

        let target = seed("blue", "192.0.2.1", "198.51.100.0/24", 1);
        let mut other = target.clone();
        other.device = "other".into();
        let input = vec![
            target.clone(),
            seed("green", "192.0.2.1", "198.51.100.0/24", 2),
            seed("blue", "192.0.2.2", "198.51.100.0/24", 3),
            seed("blue", "192.0.2.1", "198.51.100.0/24", 4),
            seed("blue", "192.0.2.1", "203.0.113.0/24", 5),
            other,
        ];
        for count in [1, 7, 8, 32, 256] {
            let mut rows = input.clone();
            let mut oracle = input.clone();
            let mut index = Positions::new(&rows, std::iter::repeat_n(key(&target), count));
            let mut removed = Vec::new();
            for step in 0..count {
                let paths = index.paths(&rows, key(&target));
                let matches: Vec<_> = paths.iter().map(|&i| &rows[i]).collect();
                assert_eq!(
                    matches,
                    oracle
                        .iter()
                        .filter(|s| key(s) == key(&target))
                        .collect::<Vec<_>>()
                );
                let span = SourceSpan::line("edit", step as u32 + 1);
                match step % 5 {
                    0 => {
                        for i in paths {
                            rows[*i].path.spans.push(span.clone());
                        }
                        for s in oracle.iter_mut().filter(|s| key(s) == key(&target)) {
                            s.path.spans.push(span.clone());
                        }
                    }
                    1 | 2 => {
                        index.withdraw(&mut rows, key(&target), &mut removed);
                        oracle.retain(|s| key(s) != key(&target));
                    }
                    _ if paths.is_empty() => {
                        let mut added = target.clone();
                        added.path.spans = vec![span];
                        paths.push(rows.len());
                        rows.push(added.clone());
                        oracle.push(added);
                    }
                    _ => {}
                }
            }
            compact(&mut rows, removed);
            assert_eq!(rows, oracle);
        }
    }
}
