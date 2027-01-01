//! Stable election for one connected, homogeneous point-to-point instance.
//! The caller resolves the instance membership, eligibility and effective costs.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use rsim_core::SourceSpan;

/// The priority includes the system ID extension where applicable.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct BridgeId {
    pub priority: u16,
    pub mac: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Endpoint {
    pub device: String,
    pub port: String,
    pub id: u16,
    pub cost: u32,
    pub spans: Vec<SourceSpan>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Role {
    Root,
    Designated,
    Alternate,
}

/// All vectors in an instance have the same root. A root path includes
/// the receiving port cost. An advertisement excludes that cost.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Vector {
    pub cost: u64,
    pub sender: BridgeId,
    pub sender_port: u16,
    pub receiver_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Field {
    Cost,
    Sender,
    SenderPort,
    ReceiverPort,
}

impl Vector {
    fn compare(self, other: Self) -> Option<(Field, Ordering)> {
        [
            (Field::Cost, self.cost.cmp(&other.cost)),
            (Field::Sender, self.sender.cmp(&other.sender)),
            (Field::SenderPort, self.sender_port.cmp(&other.sender_port)),
            (
                Field::ReceiverPort,
                self.receiver_port.cmp(&other.receiver_port),
            ),
        ]
        .into_iter()
        .find(|(_, order)| !order.is_eq())
    }

    fn decisive(self, other: Self) -> Option<Field> {
        self.compare(other).map(|(field, _)| field)
    }

    fn via(self, receiver: &Endpoint) -> Self {
        Self {
            cost: self.cost + u64::from(receiver.cost),
            receiver_port: receiver.id,
            ..self
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Decision {
    pub role: Role,
    pub forwarding: bool,
    pub spans: Vec<SourceSpan>,
    pub advertised: Vector,
    pub received: Vector,
    pub designated_by: Field,
    pub candidate: Vector,
    pub root_path: Vector,
    pub lost_by: Option<Field>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tree {
    pub root: BridgeId,
    /// Only exact root costs. Port roles may be known without this value.
    pub costs: BTreeMap<String, u32>,
    /// Each root port points to its sender by bridge and port ID. The
    /// spans of those decisions give the path without duplicating prefixes.
    pub ports: BTreeMap<(String, String), Decision>,
    /// Member evidence behind automatic channel costs in this election.
    pub channel_spans: Vec<SourceSpan>,
    /// Designated ports leading to routed interfaces outside the election.
    pub routed: BTreeMap<(String, String), Vec<SourceSpan>>,
}

impl Tree {
    pub(super) fn same_roles(&self, other: &Self) -> bool {
        self.root == other.root
            && self.ports.len() == other.ports.len()
            && self
                .ports
                .iter()
                .zip(&other.ports)
                .all(|((port, a), (peer, b))| {
                    port == peer && a.role == b.role && a.forwarding == b.forwarding
                })
    }

    /// Removing k links from a connected graph yields k+1 components
    /// exactly when every removed link is a bridge. Each root path on
    /// its downstream side shares the same additive cost. No positive
    /// value can change a role, including on the bridge itself.
    pub(super) fn retain_independent_costs(
        &mut self,
        links: &[(Endpoint, Endpoint)],
        unknown: &BTreeSet<(String, String)>,
    ) -> bool {
        let mut adjacent = BTreeMap::<&str, Vec<&str>>::new();
        let mut removed = 0;
        let mut downstream = Vec::new();
        for (a, b) in links {
            let mut cut = false;
            for local in [a, b] {
                let key = (local.device.clone(), local.port.clone());
                if unknown.contains(&key) {
                    cut = true;
                    if self.ports[&key].role == Role::Root {
                        downstream.push(local.device.as_str());
                    }
                }
            }
            if cut {
                removed += 1;
            } else {
                adjacent.entry(&a.device).or_default().push(&b.device);
                adjacent.entry(&b.device).or_default().push(&a.device);
            }
        }
        let mut seen = BTreeSet::new();
        let mut components = 0;
        for device in self.costs.keys() {
            if seen.insert(device.as_str()) {
                components += 1;
                let mut stack = vec![device.as_str()];
                while let Some(node) = stack.pop() {
                    for &peer in adjacent.get(node).into_iter().flatten() {
                        if seen.insert(peer) {
                            stack.push(peer);
                        }
                    }
                }
            }
        }
        if components != removed + 1 {
            return false;
        }
        let mut children = BTreeMap::<&str, Vec<&str>>::new();
        for (a, b) in links {
            for (local, far) in [(a, b), (b, a)] {
                if self.ports[&(local.device.clone(), local.port.clone())].role == Role::Root {
                    children.entry(&far.device).or_default().push(&local.device);
                }
            }
        }
        while let Some(device) = downstream.pop() {
            if self.costs.remove(device).is_some() {
                downstream.extend(children.get(device).into_iter().flatten().copied());
            }
        }
        true
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Failure {
    Missing,
    Contradiction,
    Limit,
}

/// Shared by all assignments tested for one instance.
pub(crate) struct Budget {
    assignments: usize,
    examinations: usize,
    comparisons: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            assignments: 256,
            examinations: 1_000_000,
            comparisons: 1_000_000,
        }
    }
}

impl Budget {
    fn charge(&mut self, links: usize) -> Result<(), Failure> {
        // Each directed edge offers one root path and supplies one decision.
        // Each segment also needs one designated-port comparison.
        let directed = links.checked_mul(2).ok_or(Failure::Limit)?;
        let visits = directed.checked_mul(2).ok_or(Failure::Limit)?;
        let comparisons = visits.checked_add(links).ok_or(Failure::Limit)?;
        self.assignments = self.assignments.checked_sub(1).ok_or(Failure::Limit)?;
        self.examinations = self
            .examinations
            .checked_sub(visits)
            .ok_or(Failure::Limit)?;
        self.comparisons = self
            .comparisons
            .checked_sub(comparisons)
            .ok_or(Failure::Limit)?;
        Ok(())
    }
}

pub(crate) fn solve(
    bridges: &BTreeMap<String, BridgeId>,
    links: &[(Endpoint, Endpoint)],
) -> Result<Tree, Failure> {
    solve_with_budget(bridges, links, &mut Budget::default())
}

pub(crate) fn solve_with_budget(
    bridges: &BTreeMap<String, BridgeId>,
    links: &[(Endpoint, Endpoint)],
    budget: &mut Budget,
) -> Result<Tree, Failure> {
    budget.charge(links.len())?;
    if bridges.is_empty() || bridges.len() > links.len() + 1 {
        return Err(Failure::Missing);
    }
    let mut ids = BTreeSet::new();
    for id in bridges.values() {
        if id.mac >= 1 << 48 || !ids.insert(*id) {
            return Err(Failure::Contradiction);
        }
    }
    let (name, &root) = bridges
        .iter()
        .min_by_key(|(_, id)| *id)
        .ok_or(Failure::Missing)?;
    let mut neighbors = BTreeMap::<&str, Vec<(&Endpoint, &Endpoint)>>::new();
    let mut port_ids = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for (a, b) in links {
        if a.device == b.device {
            return Err(Failure::Contradiction);
        }
        for (port, far) in [(a, b), (b, a)] {
            if !bridges.contains_key(&port.device) {
                return Err(Failure::Missing);
            }
            if port.cost == 0
                // The adapter validates the platform's 12 or 13 bit port
                // number. Port 4096 is a valid NX-OS port channel.
                || port.id & 0x1fff == 0
                || !ports.insert((&port.device, &port.port))
                || !port_ids.insert((&port.device, port.id))
            {
                return Err(Failure::Contradiction);
            }
            neighbors.entry(&port.device).or_default().push((port, far));
        }
    }

    let origin = Vector {
        cost: 0,
        sender: root,
        sender_port: 0,
        receiver_port: 0,
    };
    let mut best = BTreeMap::from([(name.as_str(), origin)]);
    let mut pending = BTreeSet::from([(origin, name.as_str())]);
    // Positive receiving costs put every possible parent before the
    // receiving bridge, including all equal-cost alternatives.
    while let Some((path, device)) = pending.pop_first() {
        for &(local, far) in neighbors.get(device).into_iter().flatten() {
            let offered = Vector {
                cost: path.cost,
                sender: bridges[device],
                sender_port: local.id,
                receiver_port: 0,
            }
            .via(far);
            let peer = far.device.as_str();
            if let Some(&known) = best.get(peer) {
                if offered >= known {
                    continue;
                }
                pending.remove(&(known, peer));
            }
            best.insert(peer, offered);
            pending.insert((offered, peer));
        }
    }
    if best.len() != bridges.len() {
        return Err(Failure::Missing);
    }
    let costs = best
        .iter()
        .map(|(&device, path)| {
            let cost = u32::try_from(path.cost).map_err(|_| Failure::Limit)?;
            Ok((device.to_owned(), cost))
        })
        .collect::<Result<_, Failure>>()?;
    let advertise = |end: &Endpoint| Vector {
        cost: best[end.device.as_str()].cost,
        sender: bridges[&end.device],
        sender_port: end.id,
        receiver_port: 0,
    };
    let mut ports = BTreeMap::new();
    for (a, b) in links {
        let x = advertise(a);
        let y = advertise(b);
        let (designated_by, order) = x.compare(y).ok_or(Failure::Contradiction)?;
        let mut spans: Vec<_> = a.spans.iter().chain(&b.spans).cloned().collect();
        spans.sort();
        spans.dedup();
        for (local, advertised, received, designated) in
            [(a, x, y, order.is_lt()), (b, y, x, order.is_gt())]
        {
            let root_path = best[local.device.as_str()];
            let candidate = received.via(local);
            let lost_by = root_path.decisive(candidate);
            let role = if designated {
                Role::Designated
            } else if lost_by.is_none() {
                Role::Root
            } else {
                Role::Alternate
            };
            ports.insert(
                (local.device.clone(), local.port.clone()),
                Decision {
                    role,
                    forwarding: role != Role::Alternate,
                    spans: spans.clone(),
                    advertised,
                    received,
                    designated_by,
                    candidate,
                    root_path,
                    lost_by,
                },
            );
        }
    }
    Ok(Tree {
        root,
        costs,
        ports,
        channel_spans: Vec::new(),
        routed: BTreeMap::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Role::{Alternate, Designated, Root};

    fn bridge(mac: u64) -> BridgeId {
        BridgeId {
            priority: 32778,
            mac,
        }
    }

    fn end(device: &str, id: u16) -> Endpoint {
        Endpoint {
            device: device.into(),
            port: format!("p{id}"),
            id: 0x8000 | id,
            cost: 4,
            spans: vec![SourceSpan::line(device, u32::from(id))],
        }
    }

    fn triangle() -> (BTreeMap<String, BridgeId>, Vec<(Endpoint, Endpoint)>) {
        let ids = ["R", "B", "C", "A"]
            .into_iter()
            .zip(1..)
            .map(|(n, i)| (n.to_owned(), bridge(i)))
            .collect();
        let links = vec![
            (end("R", 1), end("A", 1)),
            (end("A", 2), end("B", 1)),
            (end("A", 3), end("C", 1)),
            (end("B", 2), end("C", 2)),
        ];
        (ids, links)
    }

    fn roles(tree: &Tree, links: &[(Endpoint, Endpoint)], expected: &[(Role, Role)]) {
        assert_eq!(tree.ports.len(), expected.len() * 2);
        for ((a, b), &(left, right)) in links.iter().zip(expected) {
            for (p, r) in [(a, left), (b, right)] {
                let d = &tree.ports[&(p.device.clone(), p.port.clone())];
                assert_eq!(d.role, r, "{p:?}");
                assert_eq!(d.forwarding, r != Alternate);
                assert_eq!(d.spans.len(), 2);
                assert!(d.spans.contains(&p.spans[0]));
                assert_eq!(d.lost_by.is_none(), r == Root);
            }
        }
    }

    #[test]
    fn only_costs_using_the_unmeasured_direction_are_withheld() {
        let (bridges, mut links) = triangle();
        let roles = |t: &Tree| {
            t.ports
                .iter()
                .map(|(port, d)| (port.clone(), d.role))
                .collect::<BTreeMap<_, _>>()
        };
        let mut tree = solve(&bridges, &links).unwrap();
        let expected = roles(&tree);
        let port = |name: &str, id| (name.to_owned(), format!("p{id}"));
        let unknown = BTreeSet::from([port("A", 1)]);
        assert!(tree.retain_independent_costs(&links, &unknown));
        assert_eq!(tree.costs, BTreeMap::from([("R".to_owned(), 0)]));
        for cost in [1, 2, 4, 19, 20_000, 200_000_000] {
            links[0].1.cost = cost;
            let mut observed = solve(&bridges, &links).unwrap();
            assert_eq!(roles(&observed), expected);
            let costs = observed.costs.clone();
            assert!(observed.retain_independent_costs(&links, &BTreeSet::from([port("R", 1)])));
            assert_eq!(observed.costs, costs);
        }
        // On the triangle C can instead choose B's advertisement.
        let mut alternate = solve(&bridges, &links).unwrap();
        assert!(!alternate.retain_independent_costs(&links, &BTreeSet::from([port("C", 1)])));
        links[2].1.cost = 9;
        assert_ne!(roles(&solve(&bridges, &links).unwrap()), expected);
        // Parallel links are distinct even with the same incident bridges.
        links.push((end("R", 4), end("A", 4)));
        assert!(
            !solve(&bridges, &links)
                .unwrap()
                .retain_independent_costs(&links, &unknown)
        );
    }

    #[test]
    fn root_loss_blocks_the_surviving_port_at_a() {
        let (bridges, links) = triangle();
        let base = solve(&bridges, &links).unwrap();
        assert_eq!(base.root, bridge(1));
        assert_eq!(
            (base.costs["A"], base.costs["B"], base.costs["C"]),
            (4, 8, 8)
        );
        roles(
            &base,
            &links,
            &[
                (Designated, Root),
                (Designated, Root),
                (Designated, Root),
                (Designated, Alternate),
            ],
        );
        let mut survivors = bridges.clone();
        let root = survivors.remove("R").unwrap();
        let isolated = solve(&BTreeMap::from([("R".into(), root)]), &[]).unwrap();
        assert_eq!(isolated.root, root);
        assert!(isolated.ports.is_empty());
        let lost = solve(&survivors, &links[1..]).unwrap();
        assert_eq!(lost.root, bridge(2));
        assert_eq!(
            (lost.costs["A"], lost.costs["B"], lost.costs["C"]),
            (4, 0, 4)
        );
        roles(
            &lost,
            &links[1..],
            &[
                (Root, Designated),
                (Alternate, Designated),
                (Designated, Root),
            ],
        );
        let a = &lost.ports[&("A".into(), "p3".into())];
        assert_eq!(a.designated_by, Field::Sender);
        assert_eq!(a.lost_by, Some(Field::Cost));
        assert_eq!(
            a.root_path,
            Vector {
                cost: 4,
                sender: bridge(2),
                sender_port: 0x8001,
                receiver_port: 0x8002
            }
        );
        let reversed: Vec<_> = links
            .iter()
            .rev()
            .map(|(a, b)| (b.clone(), a.clone()))
            .collect();
        assert_eq!(solve(&bridges, &reversed).unwrap(), base);
    }

    #[test]
    fn identical_base_roles_leave_a_decisive_alternate_cost_after_loss() {
        let (mut bridges, mut links) = triangle();
        let mut results = Vec::new();
        for cost in [1, 9] {
            links[3].1.cost = cost;
            let base = solve(&bridges, &links).unwrap();
            roles(
                &base,
                &links,
                &[
                    (Designated, Root),
                    (Designated, Root),
                    (Designated, Root),
                    (Designated, Alternate),
                ],
            );
            let control = solve(&bridges, &links[..3]).unwrap();
            let root = bridges.remove("R").unwrap();
            let lost = solve(&bridges, &links[1..]).unwrap();
            bridges.insert("R".into(), root);
            results.push((control, lost));
        }
        assert_eq!(results[0].0, results[1].0);
        roles(
            &results[0].1,
            &links[1..],
            &[
                (Root, Designated),
                (Alternate, Designated),
                (Designated, Root),
            ],
        );
        roles(
            &results[1].1,
            &links[1..],
            &[
                (Root, Designated),
                (Designated, Root),
                (Designated, Alternate),
            ],
        );
        assert_eq!(results[0].1.costs["C"], 1);
        assert_eq!(results[1].1.costs["C"], 8);
    }

    #[test]
    fn equal_cost_paths_compare_sender_then_port_ids() {
        let (mut bridges, mut links) = triangle();
        links[0] = (end("R", 1), end("B", 3));
        links[3] = (end("R", 2), end("C", 2));
        let equal = solve(&bridges, &links).unwrap();
        let k = ("A".into(), "p3".into());
        assert_eq!(equal.ports[&k].lost_by, Some(Field::Sender));
        bridges.get_mut("C").unwrap().priority = 24586;
        assert_eq!(solve(&bridges, &links).unwrap().root, bridges["C"]);
        let pair = BTreeMap::from([("R".into(), bridge(1)), ("A".into(), bridge(2))]);
        let mut channels = [(end("R", 2), end("A", 1)), (end("R", 1), end("A", 2))];
        let base = solve(&pair, &channels).unwrap();
        roles(
            &base,
            &channels,
            &[(Designated, Alternate), (Designated, Root)],
        );
        assert_eq!(
            base.ports[&("A".into(), "p1".into())].lost_by,
            Some(Field::SenderPort)
        );
        // A logical channel keeps its port ID when its effective cost changes.
        channels[1].1.cost = 8;
        roles(
            &solve(&pair, &channels).unwrap(),
            &channels,
            &[(Designated, Root), (Designated, Alternate)],
        );
        roles(
            &solve(&pair, &channels[..1]).unwrap(),
            &channels[..1],
            &[(Designated, Root)],
        );
        // The same sender port cannot terminate two point-to-point links.
        let v = base.ports[&("A".into(), "p2".into())].root_path;
        let other = Vector {
            receiver_port: 0x8003,
            ..v
        };
        assert_eq!(v.decisive(other), Some(Field::ReceiverPort));
        assert!(v < other);
    }

    #[test]
    fn incomplete_or_conflicting_components_produce_no_tree() {
        let (mut bridges, mut links) = triangle();
        assert_eq!(solve(&bridges, &links[1..]), Err(Failure::Missing));
        links[1].0.id = links[0].1.id;
        assert_eq!(solve(&bridges, &links), Err(Failure::Contradiction));
        links[1].0.id = 0x8002;
        links[2].1.cost = 0;
        assert_eq!(solve(&bridges, &links), Err(Failure::Contradiction));
        links[2].1.cost = 4;
        bridges.insert("C".into(), bridge(2));
        assert_eq!(solve(&bridges, &links), Err(Failure::Contradiction));
    }

    #[test]
    fn an_exhausted_budget_or_path_cost_overflow_cannot_return_partial_roles() {
        let (bridges, mut links) = triangle();
        let mut budget = Budget {
            assignments: 2,
            examinations: 16,
            comparisons: 20,
        };
        assert_eq!(
            solve_with_budget(&bridges, &links, &mut budget),
            solve(&bridges, &links)
        );
        assert_eq!(
            solve_with_budget(&bridges, &links, &mut budget),
            Err(Failure::Limit)
        );
        let mut short = Budget {
            examinations: 15,
            ..Budget::default()
        };
        assert_eq!(
            solve_with_budget(&bridges, &links, &mut short),
            Err(Failure::Limit)
        );
        let mut choices = Budget {
            assignments: 1,
            ..Budget::default()
        };
        assert!(solve_with_budget(&bridges, &links, &mut choices).is_ok());
        assert_eq!(
            solve_with_budget(&bridges, &links, &mut choices),
            Err(Failure::Limit)
        );
        links[0].1.cost = u32::MAX;
        assert_eq!(solve(&bridges, &links), Err(Failure::Limit));
    }
}
