use super::*;

const PREFIX: &str = "203.0.113.0/24";

fn export_tie() -> BgpInput {
    let a = ip4(192, 0, 2, 1);
    let b = ip4(192, 0, 2, 2);
    let mut input = tie(&[(PREFIX, a)]);
    input.observed.clear();
    input.processes[0].neighbors.get_mut(&a).unwrap().subnet = crate::bgp::PeerSubnet::Unconnected;
    input.seeds[1].path.next_hop = Some(a);
    let mut receiver = BgpProcess::new(
        "r2",
        DEFAULT_VRF,
        Some(Platform::Iosxe),
        Asn(64500),
        v4(10, 255, 1, 1),
    );
    receiver.neighbors.insert(b, Neighbor::new(b, Asn(65000)));
    input.processes.push(receiver);
    let end = |device: &str, neighbor| SessionEnd {
        device: device.into(),
        vrf: DEFAULT_VRF.into(),
        neighbor,
    };
    input.sessions.push(Session {
        a: end("r1", a),
        b: end("r2", b),
    });
    input
}

#[test]
fn rejected_updates_still_distinguish_tied_exports() {
    let input = export_tie();
    let net = Net::new(&input, &FlatIgp).unwrap();
    let key = input.seeds[0].key;
    let g = Group::new(&net, &BTreeSet::from([key]));
    let sender = g.index[&(0, key)];
    let link = g.outlinks[sender][0];
    let choices = g.candidates(sender, &|_| Some(BestPath::None)).unwrap();
    let Choice::Tie(tied) = g.choose_unobserved(sender, &choices) else {
        panic!("both paths have the same next hop and rank");
    };
    let mut sent = BTreeSet::new();
    for (_, selection) in tied {
        let path = BestPath::Path((*selection.best).clone());
        assert_eq!(g.transfer(link, sender, &path), Offer::None);
        sent.insert(match g.sent(link, sender, &path) {
            Offer::None => None,
            Offer::Path(p) => Some(p.as_path.clone()),
            other => panic!("{other:?}"),
        });
    }
    assert_eq!(sent, [None, Some(AsPath::sequence(&[65000, 64500]))].into());
    let result = compute(&input, &FlatIgp).unwrap();
    assert_eq!(result.groups[0].outcome_count(), Some(2));
}

#[test]
fn export_denial_leaves_one_effect_even_with_distinct_provenance() {
    let mut input = export_tie();
    for (i, seed) in input.seeds.iter_mut().enumerate() {
        seed.path.spans = vec![SourceSpan::new("paths", i as u32, i as u32 + 1)];
    }
    let sender = &mut input.processes[0];
    sender.policy.policies.insert(
        "deny".into(),
        RoutePolicy {
            name: "deny".into(),
            body: PolicyBody::RouteMap(vec![Clause::new(10, false)]),
            spans: Vec::new(),
        },
    );
    sender
        .neighbors
        .get_mut(&ip4(192, 0, 2, 1))
        .unwrap()
        .export_policy = Some("deny".into());
    let result = ungrouped(&input, |g, picks, _| {
        let v = g.index[&(0, input.seeds[0].key)];
        assert_eq!(g.sent(g.outlinks[v][0], v, &picks[v]), Offer::None);
    });
    assert_eq!(result.groups[0].outcome_count(), Some(1));
}

// In this network the only two origins are external peers of the sender.
// The receiver rejects its own AS. The importing VRF can copy the chosen
// path exactly once. Enumerate the sender, receiver and importer together.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Effect {
    installed: IpAddr,
    advertised: Option<AsPath>,
    imported: Option<IpAddr>,
}

fn reference(mark: Option<u8>, preferences: [u32; 2], import: bool) -> BTreeSet<Effect> {
    let peers = [1, 5];
    let mut effects = BTreeSet::new();
    for (i, peer) in peers.into_iter().enumerate() {
        if preferences[i] < preferences[1 - i]
            || (preferences[0] == preferences[1] && mark == Some(peers[1 - i]))
        {
            continue;
        }
        let installed = ip4(192, 0, 2, peer);
        effects.insert(Effect {
            installed,
            advertised: (peer != 1).then(|| AsPath::sequence(&[65000, 64500])),
            imported: import.then_some(installed),
        });
    }
    effects
}

fn effects(g: &Group<'_, '_>, picks: &[BestPath], sender: &str) -> Effect {
    let var = |vrf| {
        g.vars.iter().position(|&(i, _)| {
            let p = g.net.procs[i];
            p.device == sender && p.vrf == vrf
        })
    };
    let v = var(DEFAULT_VRF).unwrap();
    let BestPath::Path(path) = &picks[v] else {
        panic!("{picks:?}")
    };
    assert_eq!(path.as_path, AsPath::sequence(&[64500]));
    let link = g.outlinks[v][0];
    let advertised = match g.sent(link, v, &picks[v]) {
        Offer::None => None,
        Offer::Path(p) => Some(p.as_path.clone()),
        other => panic!("{other:?}"),
    };
    let imported = var("blue").and_then(|u| match &picks[u] {
        BestPath::None => None,
        BestPath::Path(p) => {
            assert_eq!(p.leaked.as_ref().unwrap().vrf, DEFAULT_VRF);
            assert_eq!(p.as_path, path.as_path);
            assert_eq!(p.weight, 0);
            assert_eq!(
                p.route_targets().collect::<Vec<_>>(),
                vec!["65000:1".parse().unwrap()]
            );
            p.next_hop
        }
        other => panic!("{other:?}"),
    });
    for (i, pick) in picks.iter().enumerate() {
        if i != v && Some(i) != var("blue") {
            assert_eq!(pick, &BestPath::None);
        }
    }
    Effect {
        installed: path.next_hop.unwrap(),
        advertised,
        imported,
    }
}

#[test]
fn ranked_exports_and_leaks_agree_across_orders_and_workers() {
    for sender in ["r1", "z"] {
        for import in [true, false] {
            let mut input = export_tie();
            input.processes[0].device = sender.into();
            input.sessions[0].a.device = sender.into();
            let target = "65000:1".parse().unwrap();
            input.processes[0].targets.export = [target].into();
            let mut blue = BgpProcess::new(
                sender,
                "blue",
                Some(Platform::Iosxe),
                Asn(65000),
                v4(10, 255, 1, 1),
            );
            let other = "65000:2".parse().unwrap();
            blue.targets.import = [if import { target } else { other }].into();
            blue.targets.export = [other].into();
            let mut red = BgpProcess::new(
                sender,
                "red",
                Some(Platform::Iosxe),
                Asn(65000),
                v4(10, 255, 1, 1),
            );
            red.targets.import = [other].into();
            input.processes.extend([blue, red]);
            let seeds = std::mem::take(&mut input.seeds);
            let mut cases = BTreeMap::new();
            for (i, prefs) in [[100, 100], [200, 100], [100, 200]].into_iter().enumerate() {
                for (j, mark) in [None, Some(1), Some(5), Some(9)].into_iter().enumerate() {
                    let prefix = format!("198.51.100.{}/32", i * 4 + j + 1).parse().unwrap();
                    let key = RouteKey::unicast(prefix);
                    for (mut seed, pref) in seeds.iter().cloned().zip(prefs) {
                        seed.device = sender.into();
                        seed.key = key;
                        seed.path.next_hop = Some(seed.neighbor);
                        seed.path.local_pref = Some(pref);
                        input.seeds.push(seed);
                    }
                    if let Some(peer) = mark {
                        input.observed.push(Observed {
                            device: sender.into(),
                            vrf: DEFAULT_VRF.into(),
                            key,
                            peers: [ip4(192, 0, 2, peer)].into(),
                            next_hops: BTreeSet::new(),
                        });
                    }
                    cases.insert(key, reference(mark, prefs, import));
                }
            }
            if sender == "z" {
                input.processes.reverse();
                input.seeds.reverse();
            }
            let run = |n| {
                compute_with_workers(
                    &input,
                    &FlatIgp,
                    &ComputeOptions::default(),
                    None,
                    false,
                    || n,
                )
                .unwrap()
            };
            let result = run(1);
            assert_eq!(result, run(4));
            assert_eq!(result, compute(&input, &FlatIgp).unwrap());
            let net = Net::new(&input, &FlatIgp).unwrap();
            assert_eq!(result.groups.len(), cases.len());
            for group in &result.groups {
                let key = *group.keys.first().unwrap();
                let expected = &cases[&key];
                let g = Group::new(&net, &group.keys);
                let readers = readers_graph(&g);
                let dom = domains(&g, &readers);
                let all: Vec<_> = (0..g.vars.len()).collect();
                let raw = search(&g, &all, &vec![None; all.len()], &dom, SEARCH_STEP_LIMIT);
                assert!(!raw.limited && raw.resource.is_none());
                let raw_effects: BTreeSet<_> = raw
                    .distinct
                    .iter()
                    .map(|picks| {
                        for (v, pick) in picks.iter().enumerate() {
                            assert!(dom[v].contains(pick));
                            for &(_, to) in &g.outleaks[v] {
                                assert!(readers[v].contains(&to));
                            }
                        }
                        effects(&g, picks, sender)
                    })
                    .collect();
                assert_eq!(&raw_effects, expected, "{key:?}");
                assert_eq!(group.outcome_count(), Some(expected.len()));
                let read = |outcome: Option<&Outcome>| {
                    let picks: Vec<_> = all
                        .iter()
                        .map(|&v| {
                            let at = route_at(&g, v);
                            let row = match outcome {
                                Some(o) => o.routes.get(&at).cloned(),
                                None => result.routes.get(at).map(|s| s.into_owned()),
                            };
                            match row {
                                None => BestPath::None,
                                Some(RouteState::Selected(s)) => {
                                    assert_eq!(s.multipath().count(), 1);
                                    BestPath::Path((*s.best).clone())
                                }
                                other => panic!("{other:?}"),
                            }
                        })
                        .collect();
                    effects(&g, &picks, sender)
                };
                let actual = match &group.convergence {
                    Convergence::Converged { .. } => BTreeSet::from([read(None)]),
                    Convergence::MultipleStableOutcomes { outcomes } => {
                        outcomes.iter().map(|o| read(Some(o))).collect()
                    }
                    other => panic!("{other:?}"),
                };
                assert_eq!(&actual, expected, "{key:?}");
            }
        }
    }
}

#[test]
fn no_observation_confirms_an_unknown_selection() {
    let a = ip4(192, 0, 2, 1);
    let other = "198.51.100.0/24";
    let complete = tie(&[(PREFIX, a), (other, a)]);
    let base = compute(&complete, &FlatIgp).unwrap();
    let key = complete.seeds[0].key;
    let control = complete.seeds[2].key;
    for mark in [None, Some(a), Some(ip4(192, 0, 2, 9))] {
        for missing in 0..3 {
            let mut input = complete.clone();
            if let Some(peer) = mark {
                input.observed[0].peers = [peer].into();
            } else {
                input.observed.remove(0);
            }
            match missing {
                0 => input.seeds[1].path.attributes_collected = false,
                1 => input.seeds[1].path.as_path_known = false,
                _ => input.seeds[1].path.communities_known = false,
            }
            let result = compute(&input, &FlatIgp).unwrap();
            let held = BaseBgp {
                input: &complete,
                igp: &FlatIgp,
                result: &base,
            };
            assert_eq!(compute_on(&input, &FlatIgp, &held).unwrap(), result);
            assert_eq!(
                result.routes.route("r1", DEFAULT_VRF, &control),
                base.routes.route("r1", DEFAULT_VRF, &control)
            );
            let group = result
                .groups
                .iter()
                .find(|g| g.keys.contains(&key))
                .unwrap();
            assert!(
                matches!(&group.convergence,Convergence::Unknown{reason} if
                reason.to_string().contains("path attributes not collected")),
                "{group:?}"
            );
            assert!(matches!(
                result.routes.route("r1", DEFAULT_VRF, &key).as_deref(),
                Some(RouteState::Unknown(_))
            ));
            assert_ne!(
                group.parts[0].method,
                Method::CollectedState,
                "{mark:?} {missing}"
            );
            let changed = BaseBgp {
                input: &input,
                igp: &FlatIgp,
                result: &result,
            };
            assert_eq!(compute_on(&complete, &FlatIgp, &changed).unwrap(), base);
        }
    }
}
