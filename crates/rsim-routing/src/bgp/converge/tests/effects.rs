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
    crate::cases::check!(
        rejected_updates_still_distinguish_tied_exports_case,
        export_denial_leaves_one_effect_even_with_distinct_provenance,
    );
}

fn rejected_updates_still_distinguish_tied_exports_case() {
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
fn fixed_unicast_seed_cannot_bypass_replay_or_resource_limits() {
    crate::cases::check!(
        fixed_unicast_seed_cannot_bypass_replay_or_resource_limits_case,
        fixed_mac_seed_cannot_bypass_replay_or_resource_limits,
    );
}

fn fixed_unicast_seed_cannot_bypass_replay_or_resource_limits_case() {
    let mut input = export_tie();
    input.seeds.retain(|s| s.neighbor == ip4(192, 0, 2, 5));
    input.seeds[0].path.communities_known = false;
    let key = input.seeds[0].key;
    let keys = BTreeSet::from([key]);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &keys);
    let v = g.index[&(0, key)];
    let sender = route_at(&g, v);
    let receiver = route_at(&g, g.index[&(1, key)]);
    let run = |budget, limit, corrupt| {
        solve_group(
            &net,
            0,
            &keys,
            &ComputeOptions {
                limit,
                round_events: false,
            },
            &mut Vec::new(),
            (usize::MAX, budget),
            |fixed| {
                if corrupt {
                    fixed[v] = Some(BestPath::None);
                }
            },
        )
    };
    let (_, expected) = run(DomainBudget::default(), SEARCH_STEP_LIMIT, false);
    assert!(matches!(expected[&sender], RouteState::Selected(_)));
    assert!(
        matches!(&expected[&receiver], RouteState::Unknown(u) if u.reason==Reason::ConvergenceNotDetermined && u.details.contains("path attributes not collected: communities of the path at r1 to 192.0.2.1")),
        "{expected:?}"
    );
    let (_, replayed) = run(DomainBudget::default(), SEARCH_STEP_LIMIT, true);
    assert_eq!(replayed, expected);
    let (limited, rows) = run(DomainBudget::default(), 0, true);
    assert!(limited.parts.iter().any(|p| p.method == Method::StepLimit));
    assert!(
        matches!(&rows[&sender], RouteState::Unknown(u) if u.reason==Reason::ConvergenceNotDetermined)
    );
    let (exhausted, rows) = run(
        DomainBudget {
            visits: 0,
            bytes: 0,
        },
        SEARCH_STEP_LIMIT,
        false,
    );
    assert!(
        exhausted
            .parts
            .iter()
            .any(|p| p.method == Method::ResourceLimit)
    );
    assert!(matches!(&rows[&sender], RouteState::Unknown(u) if u.reason==Reason::ResourceLimit));
}

fn fixed_mac_seed_cannot_bypass_replay_or_resource_limits() {
    let a = ip4(192, 0, 2, 1);
    let mut input = tie(&[("198.51.100.11/32", a)]);
    input.seeds.retain(|s| s.neighbor == a);
    input.observed.clear();
    let p = &mut input.processes[0];
    p.platform = Some(Platform::Nxos);
    p.neighbors
        .get_mut(&a)
        .unwrap()
        .activated
        .insert(Family::EvpnIpPrefix);
    let seed = &mut input.seeds[0];
    let rd = RouteDistinguisher("192.0.2.1:42".parse().unwrap());
    seed.key = RouteKey::evpn_mac_ip(rd, seed.key.prefix);
    seed.key.binding = Some((0, [2, 0, 0, 0, 0, 1]));
    seed.path.mac_vni = Some(10010);
    let key = seed.key;
    let keys = BTreeSet::from([key]);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &keys);
    let v = g.index[&(0, key)];
    let at = route_at(&g, v);
    let run = |budget, limit, corrupt| {
        solve_group(
            &net,
            0,
            &keys,
            &ComputeOptions {
                limit,
                round_events: false,
            },
            &mut Vec::new(),
            (usize::MAX, budget),
            |fixed| {
                assert!(matches!(fixed[v], Some(BestPath::Path(_))));
                if corrupt {
                    fixed[v] = Some(BestPath::None);
                }
            },
        )
    };
    let (_, expected) = run(DomainBudget::default(), SEARCH_STEP_LIMIT, false);
    assert!(matches!(&expected[&at],RouteState::Selected(sel) if sel.best.mac_vni==Some(10010)));
    let (recovered, rows) = run(DomainBudget::default(), SEARCH_STEP_LIMIT, true);
    assert_eq!(rows, expected);
    assert_eq!(recovered.outcome_count(), Some(1));
    let (limited, rows) = run(DomainBudget::default(), 0, true);
    assert!(limited.parts.iter().any(|p| p.method == Method::StepLimit));
    assert!(matches!(rows[&at], RouteState::Unknown(_)));
    let (exhausted, rows) = run(
        DomainBudget {
            visits: 0,
            bytes: 0,
        },
        SEARCH_STEP_LIMIT,
        false,
    );
    assert!(
        exhausted
            .parts
            .iter()
            .any(|p| p.method == Method::ResourceLimit)
    );
    assert!(matches!(&rows[&at],RouteState::Unknown(u) if u.reason==Reason::ResourceLimit));
}

#[test]
fn an_ipv4_exporter_cannot_supply_a_remote_ipv6_route_for_the_same_rd() {
    let v6 = RouteKey::unicast("2001:db8:20::/64".parse().unwrap());
    let v4key = RouteKey::unicast(PREFIX.parse().unwrap());
    let rd = RouteDistinguisher("65000:7".parse().unwrap());
    let rt: AdminValue = "65000:1".parse().unwrap();
    let mut input = BgpInput::default();
    for (device, i, key) in [("r1", 1, v6), ("r2", 2, v4key)] {
        let process = |vrf| {
            BgpProcess::new(
                device,
                vrf,
                Some(Platform::Nxos),
                Asn(65000),
                v4(10, 255, 1, i),
            )
        };
        let mut tenant = process("A");
        tenant.networks.push(crate::bgp::Network {
            key,
            policy: None,
            spans: vec![],
        });
        tenant.targets.rd = Some(rd);
        tenant.targets.evpn_import = [rt].into();
        tenant.targets.evpn_export = [rt].into();
        tenant.targets.advertised_families = [key.family].into();
        tenant.targets.advertise_evpn = i == 1;
        if i == 2 {
            tenant.targets.evpn_next_hop = Some(ip4(192, 0, 2, 2));
        }
        input.processes.extend([tenant, process(DEFAULT_VRF)]);
    }
    let base = compute(&input, &FlatIgp).unwrap();
    let selected = |result: &BgpResult| {
        matches!(
            result.routes.route("r1", "A", &v6).as_deref(),
            Some(RouteState::Selected(_))
        )
    };
    assert!(selected(&base), "{base:?}");
    let mut edited = input.clone();
    edited.processes[2].targets.advertise_evpn = true;
    let full = compute(&edited, &FlatIgp).unwrap();
    let evpn = RouteKey::evpn_ip_prefix(rd, v6.prefix);
    assert!(full.routes.route("r2", DEFAULT_VRF, &evpn).is_none());
    assert!(selected(&full), "{:?}", full.routes.route("r1", "A", &v6));
    let held = compute_on(
        &edited,
        &FlatIgp,
        &BaseBgp {
            input: &input,
            result: &base,
            igp: &FlatIgp,
        },
    )
    .unwrap();
    assert_eq!(held, full);
    let net = Net::new(&edited, &FlatIgp).unwrap();
    for (key, device) in [(v6, "r1"), (v4key, "r2")] {
        let holders = net.holders(&RouteKey::evpn_ip_prefix(rd, key.prefix));
        assert_eq!(
            holders
                .iter()
                .map(|&i| net.procs[i].device.as_str())
                .collect::<Vec<_>>(),
            [device]
        );
    }
}

#[test]
fn a_fixed_receiver_must_survive_the_product_of_two_residual_ties() {
    // At each sender the two exits tie. Only the second permits export.
    // Even when both senders advertise, lowering a path of preference
    // 200 cannot beat or demote the receiver's best path of 300.
    let address = |n| ip4(192, 0, 2, n);
    let mut input = tie(&[(PREFIX, address(1))]);
    input.observed.clear();
    input.seeds.truncate(1);
    input.seeds[0].path.local_pref = Some(300);
    let key = input.seeds[0].key;
    let receiver = &mut input.processes[0];
    receiver.platform = Some(Platform::Nxos);
    receiver.options.default_ipv4_unicast = Some(true);
    receiver.policy.policies.insert(
        "deny".into(),
        RoutePolicy {
            name: "deny".into(),
            body: PolicyBody::RouteMap(vec![Clause::new(10, false)]),
            spans: vec![],
        },
    );
    for i in [2, 3] {
        let mut pair = tie(&[(PREFIX, address(1))]);
        let mut sender = pair.processes.remove(0);
        sender.device = format!("r{i}");
        sender.asn = Asn(65000 + u32::from(i));
        sender.router_id = Some(v4(10, 255, 0, i));
        pair.seeds[0]
            .path
            .communities
            .insert(Community::NO_ADVERTISE);
        for mut seed in pair.seeds {
            seed.device = sender.device.clone();
            input.seeds.push(seed);
        }
        let mut to = Neighbor::new(address(9), Asn(65000));
        to.local_address = Some(address(i));
        to.subnet = crate::bgp::PeerSubnet::Unconnected;
        sender.neighbors.insert(address(9), to);
        let mut from = Neighbor::new(address(i), sender.asn);
        from.local_address = Some(address(9));
        from.subnet = crate::bgp::PeerSubnet::Unconnected;
        let name = sender.device.clone();
        let mut permit = Clause::new(10, true);
        permit
            .sets
            .push(SetAction::LocalPref(if i == 2 { 200 } else { 100 }));
        if i == 2 {
            permit
                .sets
                .push(SetAction::CommunityAdd(vec![Community::GRACEFUL_SHUTDOWN]));
        }
        let receiver = &mut input.processes[0];
        receiver.policy.policies.insert(
            name.clone(),
            RoutePolicy {
                name: name.clone(),
                body: PolicyBody::RouteMap(vec![permit]),
                spans: vec![],
            },
        );
        from.export_policy = Some("deny".into());
        from.import_policy = Some(name.clone());
        receiver.neighbors.insert(address(i), from);
        input.processes.push(sender);
        input.sessions.push(Session {
            a: SessionEnd {
                device: "r1".into(),
                vrf: DEFAULT_VRF.into(),
                neighbor: address(i),
            },
            b: SessionEnd {
                device: name,
                vrf: DEFAULT_VRF.into(),
                neighbor: address(9),
            },
        });
    }
    let net = Net::new(&input, &FlatIgp).unwrap();
    let keys = BTreeSet::from([key]);
    let g = Group::new(&net, &keys);
    assert_eq!(g.vars.len(), 3);
    let dom = domains(&g, &readers_graph(&g));
    let winner = dom[0]
        .iter()
        .find(|p| matches!(p,BestPath::Path(path) if path.next_hop==Some(address(1))))
        .unwrap();
    let fixes = [Some(winner.clone()), None, None];
    assert_eq!(components(&g, &fixes), [vec![1], vec![2]]);
    let run = |mode| {
        let mut outcomes = Vec::new();
        let result = solve_group_recording(
            &net,
            0,
            &keys,
            &ComputeOptions::default(),
            &mut vec![],
            (
                usize::MAX,
                DomainBudget::default(),
                DOMAIN_BYTES,
                &mut BTreeSet::new(),
            ),
            (
                |fixed: &mut [Option<BestPath>]| match mode {
                    0 => fixed.fill(None),
                    1 => fixed.clone_from_slice(&fixes),
                    _ => {}
                },
                |rows: &[Outcome]| outcomes.extend_from_slice(rows),
            ),
        )
        .0;
        (result, outcomes)
    };
    let expected = BTreeSet::from([
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, false),
    ]);
    for mode in 0..3 {
        let (result, outcomes) = run(mode);
        assert_eq!(result.outcome_count(), Some(4), "{mode} {result:?}");
        assert!(matches!(
            result.convergence,
            Convergence::MultipleStableOutcomes { .. }
        ));
        assert_eq!(outcomes.len(), 4);
        let effects: BTreeSet<_> = outcomes
            .iter()
            .map(|o| {
                let row = |v| &o.routes[&route_at(&g, v)];
                let advertises = |v| {
                    let RouteState::Selected(s) = row(v) else {
                        panic!("{o:?}")
                    };
                    let pick = BestPath::Path((*s.best).clone());
                    assert!(dom[v].contains(&pick));
                    let advertised = s.best.next_hop == Some(address(5));
                    let sent = g.sent(g.outlinks[v][0], v, &pick);
                    if advertised {
                        let path = AsPath::sequence(&[65001 + v as u32, 64500]);
                        assert!(matches!(sent, Offer::Path(p) if p.as_path == path));
                    } else {
                        assert_eq!(s.best.next_hop, Some(address(1)));
                        assert_eq!(sent, Offer::None);
                    }
                    advertised
                };
                let unknown = match row(0) {
                    RouteState::Unknown(u) => {
                        assert!(u.to_string().contains("graceful shutdown"));
                        assert!(dom[0].contains(&BestPath::Unknown(u.clone())));
                        true
                    }
                    RouteState::Selected(s) => {
                        assert_eq!(s.best.next_hop, Some(address(1)));
                        false
                    }
                };
                (advertises(1), advertises(2), unknown)
            })
            .collect();
        assert_eq!(effects, expected, "mode {mode}");
    }
}

#[test]
fn an_unread_target_only_affects_tenants_that_could_import_it() {
    use crate::bgp::{CommunityEvidence, ExtCommunity};
    let source = ip4(192, 0, 2, 1);
    let mut input = tie(&[(PREFIX, source)]);
    input.seeds.truncate(1);
    input.observed.clear();
    let route = input.seeds[0].key;
    let rd = RouteDistinguisher("192.0.2.1:42".parse().unwrap());
    let evpn = RouteKey::evpn_ip_prefix(rd, route.prefix);
    input.seeds[0].key = evpn;
    let p = &mut input.processes[0];
    p.platform = Some(Platform::Nxos);
    p.neighbors.get_mut(&source).unwrap().activated = [Family::EvpnIpPrefix].into();
    let target = "65000:7".parse().unwrap();
    for name in ["blue", "no-imports"] {
        let mut tenant = BgpProcess::new(
            "r1",
            name,
            Some(Platform::Nxos),
            Asn(65000),
            v4(10, 255, 0, 1),
        );
        if name == "blue" {
            tenant.targets.evpn_import.insert(target);
        }
        tenant.targets.evpn_next_hop = Some(ip4(192, 0, 2, 20));
        input.processes.push(tenant);
    }
    let base = compute(&input, &FlatIgp).unwrap();
    let held = BaseBgp {
        input: &input,
        result: &base,
        igp: &FlatIgp,
    };
    for known in [true, false] {
        for present in [false, true] {
            let mut next = input.clone();
            let seed = &mut next.seeds[0].path;
            if !known {
                seed.set_community_evidence(CommunityEvidence::UNREAD);
            }
            if present {
                seed.ext_communities
                    .insert(ExtCommunity::RouteTarget(target));
            }
            let full = compute(&next, &FlatIgp).unwrap();
            assert_eq!(compute_on(&next, &FlatIgp, &held).unwrap(), full);
            let result = full.routes.route("r1", "blue", &route);
            // Complete the missing tail independently with and without
            // the target. Import is certain only when both answers agree.
            match (present, present || !known) {
                (true, true) => assert!(
                    matches!(result.as_deref(), Some(RouteState::Selected(_))),
                    "{result:?}"
                ),
                (false, false) => assert!(result.is_none(), "{result:?}"),
                _ => assert!(
                    matches!(result.as_deref(), Some(RouteState::Unknown(u)) if u.details.iter().any(|d| d.contains("extended communities") && d.contains("blue"))),
                    "{result:?}"
                ),
            }
            assert!(full.routes.route("r1", "no-imports", &route).is_none());
        }
    }
}

#[test]
fn an_ipv4_seed_cannot_change_an_ipv6_route_target_exclusion() {
    let source = ip4(192, 0, 2, 1);
    let mut input = tie(&[(PREFIX, source)]);
    input.seeds.truncate(1);
    input.observed.clear();
    let mut a = input.processes.remove(0);
    a.vrf = "A".into();
    a.neighbors.get_mut(&source).unwrap().activated =
        [Family::Ipv4Unicast, Family::Ipv6Unicast].into();
    input.seeds[0].vrf = "A".into();
    let key = RouteKey::unicast("2001:db8:20::/64".parse().unwrap());
    a.networks.push(crate::bgp::Network {
        key,
        policy: None,
        spans: vec![],
    });
    let rd = RouteDistinguisher("192.0.2.1:42".parse().unwrap());
    a.targets.rd = Some(rd);
    a.targets.advertise_evpn = true;
    a.targets.advertised_families = [Family::Ipv6Unicast].into();
    a.targets.evpn_export = ["65000:1".parse().unwrap()].into();
    let rt_b = "65000:2".parse().unwrap();
    let process = |vrf| {
        BgpProcess::new(
            "r1",
            vrf,
            Some(Platform::Nxos),
            Asn(65000),
            v4(10, 255, 1, 1),
        )
    };
    let mut b = process("B");
    b.targets.evpn_import = [rt_b].into();
    input.processes = vec![a, b, process(DEFAULT_VRF)];
    let base = compute(&input, &FlatIgp).unwrap();
    let evpn = RouteKey::evpn_ip_prefix(rd, key.prefix);
    assert!(matches!(
        base.routes.route("r1", DEFAULT_VRF, &evpn).as_deref(),
        Some(RouteState::Unknown(_))
    ));
    assert!(base.routes.route("r1", "B", &key).is_none());
    let held = BaseBgp {
        input: &input,
        result: &base,
        igp: &FlatIgp,
    };
    for unread in [false, true] {
        let mut next = input.clone();
        let seed = &mut next.seeds[0];
        seed.path.attributes_collected = !unread;
        seed.path
            .ext_communities
            .insert(crate::bgp::ExtCommunity::RouteTarget(rt_b));
        let result = compute(&next, &FlatIgp).unwrap();
        let route = result.routes.route("r1", "B", &key);
        assert!(route.is_none(), "unread={unread} {route:?}");
        assert_eq!(compute_on(&next, &FlatIgp, &held).unwrap(), result);

        // A seed for the exported NLRI can supply a matching target.
        next.processes[0].networks.clear();
        next.seeds[0].key = key;
        let same_family = compute(&next, &FlatIgp).unwrap();
        assert!(matches!(
            same_family.routes.route("r1", "B", &key).as_deref(),
            Some(RouteState::Unknown(_))
        ));
        let state = same_family.routes.route("r1", "B", &key).unwrap();
        let RouteState::Unknown(u) = state.as_ref() else {
            unreachable!()
        };
        assert!(
            u.details
                .iter()
                .any(|d| d.contains("vrf A at r1") || d.contains("extended communities")),
            "{u:?}"
        );
        assert_eq!(compute_on(&next, &FlatIgp, &held).unwrap(), same_family);
        next.seeds[0].path.attributes_collected = true;
        next.processes[0].targets.evpn_next_hop = Some(ip4(10, 255, 1, 1));
        next.processes[1].targets.evpn_next_hop = Some(ip4(10, 255, 1, 2));
        let known = compute(&next, &FlatIgp).unwrap();
        assert!(
            matches!(known.routes.route("r1","B",&key).as_deref(),Some(RouteState::Selected(s)) if s.best.next_hop==Some(ip4(10,255,1,1))),
            "{known:?}"
        );
    }
}

#[test]
fn active_route_keys_reject_cross_family_fields_and_incomplete_type_two_identity() {
    let source = ip4(192, 0, 2, 1);
    let mut input = tie(&[("203.0.113.1/32", source)]);
    input.seeds.truncate(1);
    input.observed.clear();
    input.processes[0]
        .neighbors
        .get_mut(&source)
        .unwrap()
        .activated
        .insert(Family::EvpnIpPrefix);
    let host = input.seeds[0].key;
    let rd = RouteDistinguisher("192.0.2.1:42".parse().unwrap());
    let binding = Some((10, [2, 0, 0, 0, 0, 1]));
    let type5 = RouteKey::evpn_ip_prefix(rd, host.prefix);
    let type2 = RouteKey {
        binding,
        ..RouteKey::evpn_mac_ip(rd, host.prefix)
    };
    for key in [
        RouteKey {
            family: Family::Ipv6Unicast,
            ..host
        },
        RouteKey {
            rd: Some(rd),
            ..host
        },
        RouteKey { binding, ..host },
        RouteKey { rd: None, ..type5 },
        RouteKey { binding, ..type5 },
        RouteKey { rd: None, ..type2 },
        RouteKey {
            binding: None,
            ..type2
        },
        RouteKey {
            prefix: PREFIX.parse().unwrap(),
            ..type2
        },
    ] {
        let expected = if key.family == Family::EvpnMacIp {
            InputError::InvalidMacIp
        } else {
            InputError::InvalidRouteKey(key)
        };
        let mut malformed = input.clone();
        malformed.seeds[0].key = key;
        assert_eq!(
            compute(&malformed, &FlatIgp).unwrap_err(),
            expected,
            "seed {key:?}"
        );
        malformed.seeds.clear();
        malformed.processes[0].networks.push(crate::bgp::Network {
            key,
            policy: None,
            spans: vec![],
        });
        assert_eq!(
            compute(&malformed, &FlatIgp).unwrap_err(),
            expected,
            "network {key:?}"
        );
        malformed.processes[0].networks.clear();
        malformed.processes[0]
            .aggregates
            .push(crate::bgp::Aggregate {
                key,
                summary_only: false,
                as_set: false,
                spans: vec![],
            });
        assert_eq!(
            compute(&malformed, &FlatIgp).unwrap_err(),
            expected,
            "aggregate {key:?}"
        );
    }
    for key in [host, type2, type5] {
        input.seeds[0].key = key;
        assert!(compute(&input, &FlatIgp).is_ok(), "{key:?}");
    }
    input.seeds.clear();
    input.processes[0].networks.push(crate::bgp::Network {
        key: host,
        policy: None,
        spans: vec![],
    });
    input.processes[0].aggregates.push(crate::bgp::Aggregate {
        key: RouteKey::unicast(PREFIX.parse().unwrap()),
        summary_only: false,
        as_set: false,
        spans: vec![],
    });
    let valid = compute(&input, &FlatIgp).unwrap();
    assert_eq!(valid.routes.keys().len(), 2);
}

#[test]
fn network_lookup_preserves_process_identity_and_first_record_provenance() {
    let repeated = [
        (PREFIX, vec![SourceSpan::new("first", 1, 1)]),
        ("198.51.100.0/24", vec![SourceSpan::new("other", 1, 1)]),
        (PREFIX, vec![SourceSpan::new("duplicate", 1, 1)]),
    ];
    let mut input = chain(&repeated);
    input.sessions.clear();
    let mut copy = input.processes[0].networks.clone();
    copy.reverse();
    input.processes[2].networks = copy;
    let base = compute(&input, &FlatIgp).unwrap();
    let held = BaseBgp {
        input: &input,
        result: &base,
        igp: &FlatIgp,
    };
    for (changed, remap) in [(false, false), (false, true), (true, true), (true, false)] {
        let mut next = input.clone();
        if changed {
            next.processes[0].networks.swap(0, 2);
            next.processes.reverse();
        }
        if remap {
            next.processes.push(BgpProcess::new(
                "a1",
                "other",
                Some(Platform::Iosxe),
                Asn(65100),
                v4(10, 255, 1, 1),
            ));
        }
        let result = compute_on(&next, &FlatIgp, &held).unwrap();
        assert_eq!(result, compute(&next, &FlatIgp).unwrap());
        assert_eq!(
            result,
            compute_classes(&next, &FlatIgp, &ComputeOptions::default(), None, false).unwrap()
        );
        let key = RouteKey::unicast(PREFIX.parse().unwrap());
        assert!(result.routes.route("r2", DEFAULT_VRF, &key).is_none());
        for (device, index) in [("r1", if changed { 2 } else { 0 }), ("r3", 2)] {
            let route = result.routes.route(device, DEFAULT_VRF, &key).unwrap();
            let RouteState::Selected(selection) = route.as_ref() else {
                panic!("missing local route")
            };
            assert_eq!(selection.best.spans, repeated[index].1);
        }
    }
}

#[test]
fn checked_updates_reject_invalid_positions_without_touching_shared_rows() {
    let source = compute(&chain(&[(PREFIX, vec![])]), &FlatIgp).unwrap();
    let mut result = compute(
        &chain(&[
            ("192.0.2.0/24", vec![SourceSpan::new("other", 1, 1)]),
            (PREFIX, vec![SourceSpan::new("target", 2, 2)]),
        ]),
        &FlatIgp,
    )
    .unwrap();
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let old = source.routes.at("r1", DEFAULT_VRF, &key).unwrap();
    let here = result.routes.translate(&source.routes, old).unwrap();
    assert_ne!(here, old);
    assert!(Arc::ptr_eq(
        &result.routes.tables[0].rows,
        &result.routes.tables[1].rows
    ));
    let state = RouteState::Unknown(Unknown::new(Reason::SelectionNotKnown, "unresolved"));
    let mut disconnected = chain(&[(PREFIX, vec![])]);
    disconnected.sessions.clear();
    let mut sparse = compute(&disconnected, &FlatIgp).unwrap();
    let absent = sparse.routes.at("r2", DEFAULT_VRF, &key).unwrap();
    assert_eq!(sparse.routes.try_set(absent, state.clone()), Ok(false));
    let before = result.routes.clone();
    for (at, error) in [
        (
            RouteAt {
                process: u32::MAX,
                ..here
            },
            RouteIndexError::Process,
        ),
        (
            RouteAt {
                key: u32::MAX,
                ..here
            },
            RouteIndexError::Key,
        ),
    ] {
        assert_eq!(result.routes.try_set(at, state.clone()), Err(error));
        assert_eq!(result.routes, before);
    }
    assert_eq!(result.routes.try_set(here, state.clone()), Ok(true));
    assert_eq!(result.routes.get(here).as_deref(), Some(&state));
    assert_eq!(result.routes.get(old), before.get(old));
    let unchanged = result.routes.at("r2", DEFAULT_VRF, &key).unwrap();
    assert_eq!(result.routes.get(unchanged), before.get(unchanged));
    result.routes.table_of[here.key as usize] = u32::MAX;
    assert_eq!(
        result.routes.try_set(here, state),
        Err(RouteIndexError::Table)
    );
}

#[test]
fn an_installed_hop_cannot_confirm_one_of_two_internal_links_using_it() {
    let source = ip4(192, 0, 2, 1);
    let alternative = ip4(192, 0, 2, 4);
    let outside = ip4(192, 0, 2, 5);
    let mut input = chain(&[]);
    let seed = tie(&[(PREFIX, outside)]).seeds.remove(1);
    let key = seed.key;
    for i in [0, 2] {
        let p = &mut input.processes[i];
        p.neighbors
            .insert(outside, Neighbor::new(outside, Asn(64500)));
        let mut candidate = seed.clone();
        candidate.device = p.device.clone();
        if i == 0 {
            candidate.path.as_path_known = false;
            candidate.path.as_path = AsPath::default();
        } else {
            candidate.path.next_hop = Some(source);
        }
        input.seeds.push(candidate);
    }
    input.observed.push(Observed {
        device: "r2".into(),
        vrf: DEFAULT_VRF.into(),
        key,
        peers: BTreeSet::new(),
        next_hops: [source].into(),
    });
    for (explicit, disabled, keep) in [
        (false, false, true),
        (true, false, true),
        (false, true, true),
        (false, false, false),
    ] {
        input.processes[2]
            .neighbors
            .get_mut(&ip4(192, 0, 2, 3))
            .unwrap()
            .next_hop_unchanged = keep;
        input.observed[0].peers = if explicit {
            [source].into()
        } else {
            BTreeSet::new()
        };
        input.processes[1]
            .neighbors
            .get_mut(&alternative)
            .unwrap()
            .shutdown = disabled;
        let net = Net::new(&input, &FlatIgp).unwrap();
        let g = Group::new(&net, &BTreeSet::from([key]));
        let offer = |i: usize| {
            let v = g.index[&(i, key)];
            g.transfer(
                g.outlinks[v][0],
                v,
                &BestPath::Path(input.seeds[i / 2].path.clone()),
            )
        };
        let other = offer(2);
        if disabled {
            assert_eq!(other, Offer::None);
        } else {
            assert!(
                matches!(&other,Offer::Path(p) if p.next_hop==Some(if keep{source}else{alternative})),
                "{other:?}"
            );
        }
        let current = offer(0);
        if explicit || disabled || !keep {
            assert!(matches!(current, Offer::Path(_)), "{current:?}");
        } else {
            assert!(
                matches!(&current,Offer::Unknown(u) if u.reason==Reason::PathAttributesNotCollected),
                "{current:?}"
            );
        }
        assert_eq!(g.observed_used.get(), explicit || disabled || !keep);
    }
}

#[test]
fn a_fixed_absent_child_stays_absent_when_the_aggregate_import_is_unknown() {
    let specific = "203.0.113.0/25";
    let sibling = "203.0.113.128/25";
    let summary = RouteKey::unicast(PREFIX.parse().unwrap());
    let peer = ip4(192, 0, 2, 5);
    for known in [true, false] {
        let mut input = chain(&[(specific, vec![])]);
        input.processes.truncate(2);
        input.sessions.truncate(1);
        input.processes[0]
            .neighbors
            .insert(peer, Neighbor::new(peer, Asn(64500)));
        input.processes[0].aggregates.push(crate::bgp::Aggregate {
            key: summary,
            summary_only: true,
            as_set: true,
            spans: vec![],
        });
        let mut seed = tie(&[(sibling, peer)]).seeds.remove(1);
        seed.path.as_path_known = known;
        input.seeds.push(seed);
        let result = compute(&input, &FlatIgp).unwrap();
        let routes = &result.routes;
        let parent = routes.route("r2", DEFAULT_VRF, &summary).unwrap();
        if known {
            assert!(matches!(parent.as_ref(), RouteState::Selected(_)));
        } else {
            assert!(
                matches!(parent.as_ref(),RouteState::Unknown(u) if u.to_string().contains("as path")),
                "{parent:?}"
            );
        }
        for prefix in [specific, sibling] {
            let child = RouteKey::unicast(prefix.parse().unwrap());
            let route = routes.route("r2", DEFAULT_VRF, &child);
            assert!(route.is_none(), "{prefix}, {route:?}");
        }
    }
}

#[test]
fn nested_route_target_changes_keep_evpn_imports_in_scope() {
    use crate::bgp::policy::{Guard, Statement};
    for otherwise in [false, true] {
        for adds_rt in [false, true] {
            let mut input = chain(&[(PREFIX, vec![])]);
            let mut body = vec![if adds_rt {
                Statement::Set(SetAction::RouteTargetAdd(vec!["65100:10".parse().unwrap()]))
            } else {
                Statement::Pass
            }];
            for _ in 0..128 {
                let (yes, no) = if otherwise {
                    (vec![], body)
                } else {
                    (body, vec![])
                };
                body = vec![Statement::If {
                    branches: vec![(Guard::And(vec![]), yes)],
                    otherwise: no,
                }];
            }
            input.processes[0].policy.policies.insert(
                "nested".into(),
                RoutePolicy {
                    name: "nested".into(),
                    body: PolicyBody::Rpl(body),
                    spans: vec![],
                },
            );
            assert_eq!(
                Net::new(&input, &FlatIgp).unwrap().evpn_policy_adds_rt,
                adds_rt
            );
        }
    }
}

#[test]
fn conflicting_installed_routes_only_obscure_differing_redistribution_effects() {
    use crate::bgp::{IgpRoute, IgpSource, RedistSource, Redistribution};
    let mut input = chain(&[]);
    input.processes.truncate(1);
    input.sessions.clear();
    input.processes[0].redistributions.push(Redistribution {
        family: Family::Ipv4Unicast,
        source: RedistSource::Static,
        ospf_match: None,
        policy: None,
        metric: None,
        spans: vec![],
    });
    let installed = |prefix: &str| IgpRoute {
        device: "r1".into(),
        distance: None,
        vrf: DEFAULT_VRF.into(),
        prefix: prefix.parse().unwrap(),
        source: IgpSource::Static,
        metric: 20,
        tag: None,
        next_hop: None,
        unknown: None,
        spans: vec![],
    };
    let conflict = installed(PREFIX);
    let unchanged = installed("198.51.100.0/24");
    input.igp_routes = vec![unchanged.clone(), unchanged.clone(), conflict.clone()];
    let stable = compute(&input, &FlatIgp).unwrap();
    let baseline = BaseBgp {
        input: &input,
        result: &stable,
        igp: &FlatIgp,
    };
    for changed_source in [false, true] {
        let mut next = input.clone();
        let mut alternative = conflict.clone();
        if changed_source {
            alternative.source = IgpSource::Connected;
        } else {
            alternative.metric = 50;
        }
        next.igp_routes.push(alternative);
        next.igp_routes.push(conflict.clone());
        let result = compute(&next, &FlatIgp).unwrap();
        let lookup = |prefix| {
            result
                .routes
                .route("r1", DEFAULT_VRF, &RouteKey::unicast(prefix))
                .unwrap()
                .into_owned()
        };
        assert!(
            matches!(lookup(conflict.prefix), RouteState::Unknown(ref u) if u.to_string().contains("conflicting installed routes"))
        );
        assert!(
            matches!(lookup(unchanged.prefix),RouteState::Selected(ref path) if path.best.med==Some(20))
        );
        for _ in 0..next.igp_routes.len() {
            next.igp_routes.rotate_left(1);
            assert_eq!(compute(&next, &FlatIgp).unwrap(), result);
            assert_eq!(compute_on(&next, &FlatIgp, &baseline).unwrap(), result);
            assert_eq!(
                compute_classes(&next, &FlatIgp, &ComputeOptions::default(), None, false).unwrap(),
                result
            );
        }
        if !changed_source {
            next.processes[0].redistributions[0].metric = Some(20);
            assert_eq!(compute(&next, &FlatIgp).unwrap(), stable);
        }
    }
}

#[test]
fn unknown_from_a_seed_respects_split_horizon_and_the_source_peer() {
    let peer = ip4(192, 0, 2, 1);
    let alternative = ip4(192, 0, 2, 5);
    for received in [true, false] {
        for internal in [false, true] {
            for (client, leaked) in [(false, false), (true, false), (false, true)] {
                let mut input = chain(&[(PREFIX, vec![])]);
                input.sessions.truncate(1);
                let mut seed = tie(&[(PREFIX, peer)]).seeds.remove(0);
                seed.device = "r2".into();
                seed.received = received;
                let sender = &mut input.processes[1];
                if internal {
                    sender.neighbors.get_mut(&peer).unwrap().remote_as = sender.asn;
                    let mut n = Neighbor::new(alternative, sender.asn);
                    n.route_reflector_client = client;
                    sender.neighbors.insert(alternative, n);
                    seed.neighbor = alternative;
                    seed.path.peer.address = Some(alternative);
                    seed.path.peer.asn = sender.asn;
                    seed.path.peer.kind = SessionKind::Ibgp;
                    seed.path.next_hop = Some(alternative);
                } else if client || leaked {
                    continue;
                }
                if leaked {
                    seed.path.leaked = Some(Box::new(crate::bgp::Leaked {
                        vrf: "blue".into(),
                        evpn: false,
                    }));
                }
                let key = seed.key;
                let concrete = BestPath::Path(seed.path.clone());
                input.seeds.push(seed);
                let net = Net::new(&input, &FlatIgp).unwrap();
                let g = Group::new(&net, &BTreeSet::from([key]));
                let w = g.index[&(1, key)];
                let l = g.outlinks[w][0];
                if internal && !leaked {
                    let actual = g.sent(l, w, &concrete);
                    assert_eq!(matches!(actual, Offer::Path(_)), client, "{actual:?}");
                    assert_eq!(matches!(actual, Offer::None), !client, "{actual:?}");
                }
                let unknown = Unknown::new(Reason::PathAttributesNotCollected, "unread");
                let sent = g.sent(l, w, &BestPath::Unknown(unknown.clone()));
                assert_eq!(
                    sent,
                    if client || leaked {
                        Offer::Unknown(unknown)
                    } else {
                        Offer::None
                    }
                );
            }
        }
    }
}

#[test]
fn unknown_export_is_suppressed_only_when_every_source_is_excluded() {
    use crate::bgp::{Aggregate, IgpRoute, IgpSource, RedistSource, Redistribution};
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let peer = ip4(192, 0, 2, 1);
    let unknown = Unknown::new(Reason::PathAttributesNotCollected, "unread");
    for ibgp in [false, true] {
        for source in [
            "none",
            "network",
            "redist",
            "aggregate",
            "leak",
            "seed",
            "client",
        ] {
            let mut input = chain(&[(PREFIX, vec![]), ("203.0.113.1/32", vec![])]);
            if ibgp {
                for process in &mut input.processes {
                    process.asn = Asn(65002);
                    for n in process.neighbors.values_mut() {
                        n.remote_as = Asn(65002);
                    }
                }
            } else {
                // With a single peer the only possible remote path would
                // have to return to its own sender.
                input.sessions.truncate(1);
            }
            let network = input.processes[0].networks[0].clone();
            let sender = &mut input.processes[1];
            match source {
                "network" => sender.networks.push(network),
                "aggregate" => sender.aggregates.push(Aggregate {
                    key,
                    as_set: false,
                    summary_only: false,
                    spans: vec![],
                }),
                "redist" => {
                    sender.redistributions.push(Redistribution {
                        family: key.family,
                        source: RedistSource::Static,
                        ospf_match: None,
                        policy: None,
                        metric: None,
                        spans: vec![],
                    });
                    input.igp_routes.push(IgpRoute {
                        device: "r2".into(),
                        distance: None,
                        vrf: DEFAULT_VRF.into(),
                        prefix: key.prefix,
                        source: IgpSource::Static,
                        metric: 1,
                        tag: None,
                        next_hop: None,
                        unknown: None,
                        spans: vec![],
                    });
                }
                "leak" => {
                    let target = "65002:1".parse().unwrap();
                    sender.targets.import = [target].into();
                    let mut blue = BgpProcess::new(
                        "r2",
                        "blue",
                        Some(Platform::Iosxe),
                        Asn(65002),
                        v4(10, 255, 1, 2),
                    );
                    blue.targets.export = [target].into();
                    blue.networks.push(network);
                    input.processes.push(blue);
                }
                "seed" => {
                    let mut seed = tie(&[(PREFIX, peer)]).seeds.remove(0);
                    seed.device = "r2".into();
                    sender.neighbors.insert(
                        ip4(192, 0, 2, 5),
                        Neighbor::new(ip4(192, 0, 2, 5), Asn(64500)),
                    );
                    seed.neighbor = ip4(192, 0, 2, 5);
                    seed.path.peer.address = Some(seed.neighbor);
                    input.seeds.push(seed);
                }
                "client" if ibgp => {
                    sender
                        .neighbors
                        .get_mut(&ip4(192, 0, 2, 4))
                        .unwrap()
                        .route_reflector_client = true
                }
                "client" => continue,
                _ => (),
            }
            let net = Net::new(&input, &FlatIgp).unwrap();
            let g = Group::new(&net, &net.key_list.iter().copied().collect());
            let i = net
                .procs
                .iter()
                .position(|p| p.device == "r2" && p.vrf == DEFAULT_VRF)
                .unwrap();
            let w = g.index[&(i, key)];
            let l = *g.outlinks[w]
                .iter()
                .find(|&&l| net.links[l].from_neighbor == peer)
                .unwrap();
            let offer = g.sent(l, w, &BestPath::Unknown(unknown.clone()));
            assert_eq!(
                offer,
                if source == "none" {
                    Offer::None
                } else {
                    Offer::Unknown(unknown.clone())
                },
                "{source} ibgp={ibgp}"
            );
        }
    }
}

mod export_sources {
    use super::*;
    use crate::bgp::{Aggregate, IgpRoute, IgpSource, RedistSource, Redistribution};

    #[derive(Clone, Copy, Debug)]
    enum SessionGate {
        Active,
        Shutdown,
        Disabled,
    }

    #[derive(Clone, Copy, Debug)]
    enum OtherLink {
        None,
        External,
        Internal,
        Client,
    }

    #[derive(Clone, Copy, Debug)]
    enum SourceKind {
        Network,
        Aggregate,
        Static,
        Leak,
        Seed,
        Uncovered,
    }

    const SOURCES: [SourceKind; 6] = [
        SourceKind::Network,
        SourceKind::Aggregate,
        SourceKind::Static,
        SourceKind::Leak,
        SourceKind::Seed,
        SourceKind::Uncovered,
    ];

    fn add_source(input: &mut BgpInput, source: SourceKind) {
        let network = input.processes[0].networks[0].clone();
        let key = network.key;
        let sender = &mut input.processes[1];
        match source {
            SourceKind::Network => sender.networks.push(network),
            SourceKind::Aggregate => sender.aggregates.push(Aggregate {
                key,
                as_set: false,
                summary_only: false,
                spans: vec![],
            }),
            SourceKind::Static => {
                sender.redistributions.push(Redistribution {
                    family: key.family,
                    source: RedistSource::Static,
                    ospf_match: None,
                    policy: None,
                    metric: None,
                    spans: vec![],
                });
                input.igp_routes.push(IgpRoute {
                    device: sender.device.clone(),
                    distance: None,
                    vrf: sender.vrf.clone(),
                    prefix: key.prefix,
                    source: IgpSource::Static,
                    metric: 1,
                    tag: None,
                    next_hop: None,
                    unknown: None,
                    spans: vec![],
                });
            }
            SourceKind::Leak => {
                let target = "65002:1".parse().unwrap();
                sender.targets.import = [target].into();
                let mut blue = BgpProcess::new(
                    "r2",
                    "blue",
                    Some(Platform::Iosxe),
                    Asn(65002),
                    v4(10, 255, 1, 2),
                );
                blue.targets.export = [target].into();
                blue.networks.push(network);
                input.processes.push(blue);
            }
            SourceKind::Seed => {
                let address = ip4(192, 0, 2, 5);
                let mut seed = tie(&[(PREFIX, address)]).seeds.remove(1);
                seed.device = sender.device.clone();
                sender
                    .neighbors
                    .insert(address, Neighbor::new(address, Asn(64500)));
                input.seeds.push(seed);
            }
            SourceKind::Uncovered => {
                let address = ip4(192, 0, 2, 7);
                sender
                    .neighbors
                    .insert(address, Neighbor::new(address, Asn(64501)));
                sender.uncovered.insert(key.prefix, [address].into());
            }
        }
    }

    #[test]
    fn unknown_export_matches_the_union_of_possible_source_classes() {
        let to = ip4(192, 0, 2, 1);
        let via = ip4(192, 0, 2, 4);
        let cause = Unknown::new(Reason::PathAttributesNotCollected, "unread");
        for internal in [false, true] {
            for other in [
                OtherLink::None,
                OtherLink::External,
                OtherLink::Internal,
                OtherLink::Client,
            ] {
                let mut fixture = chain(&[(PREFIX, vec![]), ("203.0.113.1/32", vec![])]);
                let key = fixture.processes[0].networks[0].key;
                if internal {
                    fixture.processes[0].asn = Asn(65002);
                    fixture.processes[1]
                        .neighbors
                        .get_mut(&to)
                        .unwrap()
                        .remote_as = Asn(65002);
                }
                match other {
                    OtherLink::None => fixture.sessions.truncate(1),
                    OtherLink::External => {}
                    OtherLink::Internal | OtherLink::Client => {
                        fixture.processes[2].asn = Asn(65002);
                        let neighbor = fixture.processes[1].neighbors.get_mut(&via).unwrap();
                        neighbor.remote_as = Asn(65002);
                        neighbor.route_reflector_client = matches!(other, OtherLink::Client);
                    }
                }
                // Independent source table. The original sender cannot
                // receive its own route. An internal non-client may reach
                // the external peer only. Every additional class can
                // supply a path for either peer.
                let can_relay = match other {
                    OtherLink::None => false,
                    OtherLink::Internal => !internal,
                    OtherLink::Client | OtherLink::External => true,
                };
                for subset in 0..(1 << SOURCES.len()) {
                    let mut input = fixture.clone();
                    for (bit, source) in SOURCES.into_iter().enumerate() {
                        if subset & (1 << bit) != 0 {
                            add_source(&mut input, source);
                        }
                    }
                    for gate in [
                        SessionGate::Active,
                        SessionGate::Shutdown,
                        SessionGate::Disabled,
                    ] {
                        let mut input = input.clone();
                        let neighbor = input.processes[1].neighbors.get_mut(&to).unwrap();
                        match gate {
                            SessionGate::Active => {}
                            SessionGate::Shutdown => neighbor.shutdown = true,
                            SessionGate::Disabled => {
                                neighbor.activated.clear();
                                neighbor.deactivated.insert(key.family);
                            }
                        }
                        let net = Net::new(&input, &FlatIgp).unwrap();
                        let g = Group::new(&net, &net.key_list.iter().copied().collect());
                        let i = net
                            .procs
                            .iter()
                            .position(|p| p.device == "r2" && p.vrf == DEFAULT_VRF)
                            .unwrap();
                        let w = g.index[&(i, key)];
                        let link = *g.outlinks[w]
                            .iter()
                            .find(|&&l| net.links[l].from_neighbor == to)
                            .unwrap();
                        let possible =
                            matches!(gate, SessionGate::Active) && (can_relay || subset != 0);
                        let got = g.sent(link, w, &BestPath::Unknown(cause.clone()));
                        assert_eq!(
                            got,
                            if possible {
                                Offer::Unknown(cause.clone())
                            } else {
                                Offer::None
                            },
                            "{gate:?} internal={internal} other={other:?} sources={subset:06b}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn unconditional_neighbor_denials_are_independent_of_an_unknown_sender() {
    use crate::bgp::policy::Statement;
    for rpl in [false, true] {
        let a = ip4(192, 0, 2, 1);
        let b = ip4(192, 0, 2, 2);
        for incoming in [false, true] {
            for deny in [false, true] {
                let mut input = export_tie();
                let key = input.seeds[0].key;
                input.seeds[0].path.attributes_collected = false;
                let (i, peer) = if incoming { (1, b) } else { (0, a) };
                let p = &mut input.processes[i];
                p.policy.policies.insert(
                    "edge".into(),
                    RoutePolicy {
                        name: "edge".into(),
                        body: if rpl {
                            PolicyBody::Rpl(vec![if deny {
                                Statement::Drop
                            } else {
                                Statement::Done
                            }])
                        } else {
                            PolicyBody::RouteMap(vec![
                                Clause::new(20, deny),
                                Clause::new(10, !deny),
                            ])
                        },
                        spans: vec![],
                    },
                );
                let n = p.neighbors.get_mut(&peer).unwrap();
                if incoming {
                    n.import_policy = Some("edge".into());
                } else {
                    n.export_policy = Some("edge".into());
                }
                let net = Net::new(&input, &FlatIgp).unwrap();
                let g = Group::new(&net, &BTreeSet::from([key]));
                let sender = g.index[&(0, key)];
                let link = g.outlinks[sender][0];
                let pick = BestPath::Unknown(Unknown::new(
                    Reason::PathAttributesNotCollected,
                    "communities",
                ));
                let sent = g.sent(link, sender, &pick);
                let accepted = g.transfer(link, sender, &pick);
                assert_eq!(matches!(sent, Offer::None), deny && !incoming, "{sent:?}");
                assert_eq!(matches!(accepted, Offer::None), deny, "{accepted:?}");
                if incoming || !deny {
                    assert!(
                        matches!(&sent,Offer::Unknown(u) if u.reason==Reason::PathAttributesNotCollected && u.details.contains("communities")),
                        "{sent:?}"
                    );
                }
                if !deny {
                    assert!(
                        matches!(accepted,Offer::Unknown(ref u) if u.reason==Reason::PathAttributesNotCollected)
                    );
                }
            }
        }
    }
}

#[test]
fn ordered_iteration_skips_empty_tables_between_remapped_rows() {
    let inputs: Vec<_> = (0..129u8)
        .map(|i| {
            (
                format!("198.51.100.{i}/32"),
                vec![SourceSpan::new("source", i.into(), u32::from(i) + 1)],
            )
        })
        .collect();
    let input = chain(
        &inputs
            .iter()
            .map(|(p, s)| (p.as_str(), s.clone()))
            .collect::<Vec<_>>(),
    );
    let mut result = compute(&input, &FlatIgp).unwrap();
    // Drop the rows of alternate tables. Keep multi-row, single-row and
    // empty tables together, including empty tables at both ends.
    for (i, t) in result.routes.tables.iter_mut().enumerate() {
        match i % 4 {
            0 | 2 => t.rows = Arc::new(vec![]),
            1 => t.rows = Arc::new(vec![t.rows[1].clone()]),
            _ => (),
        }
    }
    let mut expected = result
        .routes
        .iter_by_table()
        .map(|(at, row)| (at, row.into_owned()))
        .collect::<Vec<_>>();
    expected.sort_by_key(|(at, _)| *at);
    assert_eq!(expected.len(), 128);
    assert_eq!(rows(&result), expected);
}

#[test]
fn independent_held_tables_skip_redundant_signature_reads() {
    use crate::bgp::propagate::NetworkRoute;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Reads(AtomicUsize);
    impl IgpView for Reads {
        fn resolve(&self, d: &str, vrf: &str, a: IpAddr) -> Resolution {
            FlatIgp.resolve(d, vrf, a)
        }
        fn network_route(&self, d: &str, vrf: &str, p: Prefix) -> NetworkRoute {
            self.0.fetch_add(1, Ordering::Relaxed);
            FlatIgp.network_route(d, vrf, p)
        }
    }
    let input = chain(&[
        (PREFIX, vec![]),
        ("198.51.100.0/24", vec![SourceSpan::new("source", 1, 1)]),
    ]);
    let base = compute(&input, &FlatIgp).unwrap();
    assert!(base.routes.tables.iter().all(|t| t.keys.is_empty()));
    let old = BaseBgp {
        input: &input,
        igp: &FlatIgp,
        result: &base,
    };
    let current = Reads(AtomicUsize::new(0));
    let reused = compute_with(&input, &current, &ComputeOptions::default(), Some(&old)).unwrap();
    assert_eq!(reused, base);
    for (held, fresh) in reused.routes.tables.iter().zip(&base.routes.tables) {
        assert!(Arc::ptr_eq(&held.rows, &fresh.rows));
    }
    assert_eq!(current.0.load(Ordering::Relaxed), 2);

    let mut next = input.clone();
    next.processes[0].networks[0].spans = vec![SourceSpan::new("changed", 2, 2)];
    let changed = compute_with(&next, &FlatIgp, &ComputeOptions::default(), Some(&old)).unwrap();
    assert!(changed.routes.tables.iter().any(|t| !t.keys.is_empty()));
    assert_eq!(changed, compute(&next, &FlatIgp).unwrap());
    assert_eq!(
        changed,
        compute_classes(&next, &FlatIgp, &ComputeOptions::default(), None, false).unwrap()
    );
}

#[test]
fn repeated_prefixes_compare_the_held_domains_only_for_unshared_groups() {
    use crate::bgp::propagate::NetworkRoute;
    use std::sync::Mutex;
    struct Reads(Mutex<Vec<Prefix>>);
    impl IgpView for Reads {
        fn resolve(&self, d: &str, vrf: &str, a: IpAddr) -> Resolution {
            FlatIgp.resolve(d, vrf, a)
        }
        fn network_route(&self, d: &str, vrf: &str, p: Prefix) -> NetworkRoute {
            self.0.lock().unwrap().push(p);
            FlatIgp.network_route(d, vrf, p)
        }
    }
    let inputs = [
        ("0.0.0.0/0", vec![]),
        ("192.0.2.0/24", vec![SourceSpan::new("base", 10, 10)]),
        ("198.51.100.0/24", vec![SourceSpan::new("base", 20, 20)]),
        ("203.0.113.0/24", vec![SourceSpan::new("base", 30, 30)]),
    ];
    let input = chain(&inputs);
    let options = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let base = compute_with(&input, &FlatIgp, &options, None).unwrap();
    for edit in 0..4 {
        let mut next = input.clone();
        let networks = &mut next.processes[0].networks;
        match edit {
            0 => (),
            1 => networks[2].spans = vec![SourceSpan::new("changed", 2, 3)],
            2 => {
                networks.remove(1);
            }
            _ => next.processes.reverse(),
        }
        let old = Reads(Mutex::new(Vec::new()));
        let held = BaseBgp {
            input: &input,
            igp: &old,
            result: &base,
        };
        let reused = compute_with(&next, &FlatIgp, &options, Some(&held)).unwrap();
        let fresh = compute_with(&next, &FlatIgp, &options, None).unwrap();
        let separate = compute_classes(&next, &FlatIgp, &options, None, false).unwrap();
        assert_eq!(reused, fresh);
        assert_eq!(reused, separate);
        assert_eq!(
            install_candidates(&reused, &next.processes),
            install_candidates(&separate, &next.processes)
        );
        assert_eq!(
            old.0.into_inner().unwrap(),
            vec!["0.0.0.0/0".parse::<Prefix>().unwrap()]
        );
    }
}

#[test]
fn disabling_prefix_classes_avoids_signature_reads() {
    use crate::bgp::propagate::NetworkRoute;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Count(AtomicUsize);
    impl IgpView for Count {
        fn resolve(&self, d: &str, vrf: &str, a: IpAddr) -> Resolution {
            FlatIgp.resolve(d, vrf, a)
        }
        fn network_route(&self, d: &str, vrf: &str, p: Prefix) -> NetworkRoute {
            self.0.fetch_add(1, Ordering::Relaxed);
            FlatIgp.network_route(d, vrf, p)
        }
    }
    let input = chain(&[(PREFIX, vec![]), ("198.51.100.0/24", vec![])]);
    let igp = Count(AtomicUsize::new(0));
    let separate = compute_classes(&input, &igp, &ComputeOptions::default(), None, false).unwrap();
    // Exactly one origination lookup per prefix, with no attempt to
    // classify the prefixes before solving them independently.
    assert_eq!(igp.0.load(Ordering::Relaxed), 2);
    assert_eq!(separate, compute(&input, &FlatIgp).unwrap());
    igp.0.store(0, Ordering::Relaxed);
    let single = chain(&[(PREFIX, vec![])]);
    assert_eq!(
        compute(&single, &igp).unwrap(),
        compute(&single, &FlatIgp).unwrap()
    );
    assert_eq!(igp.0.load(Ordering::Relaxed), 1);
}

#[test]
fn prefix_classes_read_both_guard_branches_at_depth() {
    use crate::bgp::lists::PrefixList;
    use crate::bgp::policy::{Guard, Statement};
    let mut input = chain(&[(PREFIX, vec![]), ("198.51.100.0/24", vec![])]);
    let list = |p: &str| {
        Guard::Term(MatchTerm::PrefixSet(PrefixList::set(&[(
            p.parse().unwrap(),
            24,
            24,
        )])))
    };
    let mut guard = list(PREFIX);
    for _ in 0..256 {
        guard = Guard::Not(Box::new(guard));
    }
    let mut body = vec![Statement::If {
        branches: vec![(
            Guard::And(vec![guard, Guard::Or(vec![list("198.51.100.0/24")])]),
            vec![Statement::Done],
        )],
        otherwise: vec![Statement::Drop],
    }];
    for _ in 0..128 {
        body = vec![Statement::If {
            branches: vec![(
                Guard::Term(MatchTerm::LocalPref(crate::bgp::Cmp::Eq, 100)),
                vec![Statement::Pass],
            )],
            otherwise: body,
        }];
    }
    input.processes[0].policy.policies.insert(
        "nested".into(),
        RoutePolicy {
            name: "nested".into(),
            body: PolicyBody::Rpl(body),
            spans: vec![],
        },
    );
    let net = Net::new(&input, &FlatIgp).unwrap();
    let matchers = prefix_matchers(&net);
    assert_eq!(matchers.len(), 2);
    for prefix in [PREFIX, "198.51.100.0/24"] {
        assert_eq!(
            matchers
                .iter()
                .filter(|l| l.permits(prefix.parse().unwrap()))
                .count(),
            1
        );
    }
}

#[test]
fn aggregate_grouping_never_rejoins_a_descendant_under_nested_or_repeated_summaries() {
    // All keys of a family and RD below its outer summary belong to
    // one component. The pairwise reference does no range pruning.
    let mut keys = BTreeSet::new();
    let mut aggregates = Vec::new();
    for prefix in [
        "0.0.0.0/0",
        "192.0.2.0/24",
        "192.0.2.0/25",
        "192.0.2.1/32",
        "192.0.2.128/25",
        "192.0.2.255/32",
        "198.51.100.0/24",
        "::/0",
        "2001:db8::/32",
        "2001:db8::/64",
        "2001:db8::1/128",
        "2001:db8:1::/48",
    ] {
        let p: Prefix = prefix.parse().unwrap();
        let k = RouteKey::unicast(p);
        let red = RouteKey::evpn_ip_prefix(RouteDistinguisher("65000:1".parse().unwrap()), p);
        let blue = RouteKey::evpn_ip_prefix(RouteDistinguisher("65000:2".parse().unwrap()), p);
        keys.extend([k, red, blue]);
        if matches!(p.len(), 24 | 25 | 32 | 64) {
            aggregates.extend([red, k, k]);
        }
    }
    let keys: Vec<_> = keys.into_iter().collect();
    let expected: Vec<_> = keys
        .iter()
        .enumerate()
        .filter_map(|(j, k)| {
            keys.iter()
                .position(|a| {
                    aggregates.contains(a)
                        && k.rd == a.rd
                        && k.family == a.family
                        && k.prefix.len() > a.prefix.len()
                        && a.prefix.contains(k.prefix.addr())
                })
                .map(|i| (i, j))
        })
        .collect();
    let mut links = Vec::new();
    join_aggregates(&keys, aggregates.iter().copied(), |i, j| links.push((i, j)));
    links.sort_unstable_by_key(|&(_, j)| j);
    assert_eq!(links, expected);
    let mut by_parent = BTreeSet::new();
    for (a, b) in links {
        assert_eq!(keys[a].rd, keys[b].rd);
        assert!(by_parent.insert((
            keys[a].rd,
            keys[a].prefix.to_string(),
            keys[b].prefix.to_string()
        )));
    }
    let names = by_parent
        .into_iter()
        .filter_map(|(rd, p, c)| rd.is_none().then_some((p, c)))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        names,
        [
            ("192.0.2.0/24", "192.0.2.0/25"),
            ("192.0.2.0/24", "192.0.2.128/25"),
            ("192.0.2.0/24", "192.0.2.1/32"),
            ("192.0.2.0/24", "192.0.2.255/32"),
            ("2001:db8::/32", "2001:db8::/64"),
            ("2001:db8::/32", "2001:db8::1/128"),
            ("2001:db8::/32", "2001:db8:1::/48")
        ]
        .map(|(p, c)| (p.into(), c.into()))
        .into()
    );
}

#[test]
fn an_empty_residual_does_not_prove_a_component_has_no_stable_assignment() {
    use crate::bgp::{AsPathLine, AsPathList, Network};
    // Each of the first three speakers prefers its successor's direct
    // path to its own and rejects longer paths. This odd cycle has no
    // solution unless the fourth speaker advertises the preferred exit.
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let mut input = BgpInput::default();
    let address = |i| ip4(192, 0, 2, i);
    let asn = |i: u8| Asn(65000 + u32::from(i));
    for i in 1..=4 {
        let mut p = BgpProcess::new(
            format!("r{i}"),
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            asn(i),
            v4(10, 0, 0, i),
        );
        if i == 4 {
            p.networks.push(Network {
                key,
                policy: None,
                spans: vec![],
            });
        } else {
            let mut direct = tie(&[(PREFIX, address(1))]).seeds.remove(0);
            direct.device = p.device.clone();
            direct.neighbor = address(10 + i);
            direct.path.peer.address = Some(direct.neighbor);
            direct.path.next_hop = Some(direct.neighbor);
            p.neighbors
                .insert(direct.neighbor, Neighbor::new(direct.neighbor, Asn(64500)));
            input.seeds.push(direct);
        }
        input.processes.push(p);
    }
    for (a, b) in [(1, 2), (2, 3), (3, 1), (1, 4)] {
        let end = |i, j| SessionEnd {
            device: format!("r{i}"),
            vrf: DEFAULT_VRF.into(),
            neighbor: address(j),
        };
        input.sessions.push(Session {
            a: end(a, b),
            b: end(b, a),
        });
        for (i, j) in [(a, b), (b, a)] {
            let p = &mut input.processes[usize::from(i - 1)];
            let mut n = Neighbor::new(address(j), asn(j));
            n.local_address = Some(address(i));
            n.subnet = crate::bgp::PeerSubnet::Unconnected;
            let name = format!("from-{j}");
            let mut clauses = Vec::new();
            if i == a {
                let pattern = if b == 4 {
                    "^65004$".to_owned()
                } else {
                    format!("^6500{j} 64500$")
                };
                p.policy.as_path_lists.insert(
                    name.clone(),
                    AsPathList::new(vec![AsPathLine::regex(1, true, &pattern)]),
                );
                let mut c = Clause::new(10, true);
                c.matches.push(MatchTerm::AsPathList(vec![name.clone()]));
                c.sets
                    .push(SetAction::LocalPref(if b == 4 { 300 } else { 200 }));
                clauses.push(c);
            }
            p.policy.policies.insert(
                name.clone(),
                RoutePolicy {
                    name: name.clone(),
                    body: PolicyBody::RouteMap(clauses),
                    spans: vec![],
                },
            );
            n.import_policy = Some(name);
            p.neighbors.insert(address(j), n);
        }
    }
    let net = Net::new(&input, &FlatIgp).unwrap();
    let keys = BTreeSet::from([key]);
    let g = Group::new(&net, &keys);
    let run = |omit_exit, limit| {
        solve_group(
            &net,
            0,
            &keys,
            &ComputeOptions {
                limit,
                round_events: false,
            },
            &mut Vec::new(),
            (usize::MAX, DomainBudget::default()),
            |fixed| {
                fixed.fill(None);
                if omit_exit {
                    fixed[g.index[&(3, key)]] = Some(BestPath::None);
                }
            },
        )
    };
    let (reference, expected) = run(false, SEARCH_STEP_LIMIT);
    assert_eq!(reference.outcome_count(), Some(1));
    for (i, hop) in [4, 3, 13].into_iter().enumerate() {
        let at = route_at(&g, g.index[&(i, key)]);
        assert!(
            matches!(&expected[&at],RouteState::Selected(s) if s.best.next_hop==Some(address(hop))),
            "{at:?} {:?}",
            expected[&at]
        );
    }
    let (recovered, actual) = run(true, SEARCH_STEP_LIMIT);
    assert_eq!(recovered.outcome_count(), Some(1), "{recovered:?}");
    assert_eq!(actual, expected);
    let steps = recovered.parts[0].steps;
    assert!(steps > reference.parts[0].steps);
    let (limited, _) = run(true, steps - 1);
    assert_eq!(limited.parts[0].method, Method::StepLimit);
    assert_eq!(limited.parts[0].steps, steps - 1);
    assert_eq!(limited.outcome_count(), None);
    assert_eq!(run(true, steps).1, expected);

    input.processes[3].networks.clear();
    let withdrawn = compute(&input, &FlatIgp).unwrap();
    assert_eq!(withdrawn.groups[0].outcome_count(), Some(0));
    assert!(matches!(
        withdrawn.groups[0].convergence,
        Convergence::NoConvergence { .. }
    ));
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
            let state = result.routes.route("r1", DEFAULT_VRF, &key);
            if missing == 2 && mark == Some(a) {
                // IOS XE can settle age without reading the losing communities.
                assert!(matches!(&group.convergence, Convergence::Converged { .. }));
                assert_eq!(group.parts[0].method, Method::ObservedTie);
                assert!(matches!(state.as_deref(), Some(RouteState::Selected(s))
                    if s.best.peer.address == Some(a) && s.multipath().count() == 1));
            } else if missing == 2 {
                // Both age orders remain viable on an isolated speaker.
                // Neither the missing mark nor an unrelated mark can
                // certify one of them as the installed route.
                let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence else {
                    panic!("mark {mark:?}: {group:?}");
                };
                let at = result.routes.at("r1", DEFAULT_VRF, &key).unwrap();
                let peers = outcomes
                    .iter()
                    .map(|outcome| {
                        let RouteState::Selected(s) = &outcome.routes[&at] else {
                            panic!("{outcome:?}")
                        };
                        assert_eq!(s.multipath().count(), 1);
                        s.best.peer.address.unwrap()
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(outcomes.len(), 2);
                assert_eq!(peers, BTreeSet::from([a, ip4(192, 0, 2, 5)]));
                assert!(!group.used_observed);
                assert_eq!(group.parts[0].method, Method::CompleteSearch);
                assert!(
                    matches!(state.as_deref(),Some(RouteState::Unknown(u)) if u.reason==Reason::MultipleStableOutcomes)
                );
            } else {
                assert!(
                    matches!(&group.convergence, Convergence::Unknown { reason } if
                        reason.to_string().contains("path attributes not collected")),
                    "{group:?}"
                );
                assert!(matches!(state.as_deref(), Some(RouteState::Unknown(_))));
            }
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
    // Export can depend on the missing community. Keep the missing
    // attributes refusal in that context, for both absent and stale marks.
    for mark in [None, Some(ip4(192, 0, 2, 9))] {
        let mut input = export_tie();
        input.seeds[1].path.communities_known = false;
        if let Some(peer) = mark {
            input.observed.push(Observed {
                peers: [peer].into(),
                ..complete.observed[0].clone()
            });
        }
        let result = compute(&input, &FlatIgp).unwrap();
        let group = &result.groups[0];
        assert!(
            matches!(&group.convergence,Convergence::Unknown {reason} if reason.to_string().contains("path attributes not collected")),
            "{mark:?}: {group:?}"
        );
        assert!(matches!(
            result.routes.route("r1", DEFAULT_VRF, &key).as_deref(),
            Some(RouteState::Unknown(_))
        ));
    }
}

#[test]
fn residual_ties_share_the_original_component_step_limit() {
    let control = "198.51.100.0/24";
    let mut input = chain(&[(PREFIX, vec![]), (control, vec![])]);
    let network = input.processes[0].networks.remove(0);
    input.processes[1].networks.push(network);
    for i in [0, 2] {
        let p = &mut input.processes[i];
        for mut seed in tie(&[(PREFIX, ip4(192, 0, 2, 1))]).seeds {
            let peer = match seed.neighbor {
                IpAddr::V4(a) => ip4(203, 0, 113, a.octets()[3]),
                _ => unreachable!(),
            };
            p.neighbors.insert(peer, Neighbor::new(peer, Asn(64500)));
            seed.device = p.device.clone();
            seed.neighbor = peer;
            seed.path.next_hop = Some(peer);
            seed.path.peer.address = Some(peer);
            seed.path.local_pref = Some(200);
            input.seeds.push(seed);
        }
    }
    let key = input.seeds[0].key;
    let group = |r: &BgpResult| {
        r.groups
            .iter()
            .find(|g| g.keys.contains(&key))
            .unwrap()
            .clone()
    };
    let full = compute(&input, &FlatIgp).unwrap();
    let solved = group(&full);
    assert_eq!(solved.parts.len(), 1);
    assert_eq!(solved.outcome_count(), Some(4));
    let needed = solved.parts[0].steps;
    assert!(needed > 1);
    for limit in [needed - 1, needed, needed + 1, 0] {
        let result = compute_with_limit(&input, &FlatIgp, limit).unwrap();
        let g = group(&result);
        assert_eq!(g.parts[0].steps, limit.min(needed));
        if limit < needed {
            assert_eq!(g.parts[0].method, Method::StepLimit);
            assert_eq!(g.parts[0].outcomes, 0);
            assert_eq!(g.outcome_count(), None);
            assert!(
                matches!(result.routes.route("r1",DEFAULT_VRF,&key).as_deref(),
                Some(RouteState::Unknown(u)) if u.reason == Reason::ConvergenceNotDetermined)
            );
            let installed = installation(&result, &input, false);
            let route = installed.unicast[&("r1".into(), DEFAULT_VRF.into())]
                .iter()
                .find(|c| c.prefix == key.prefix)
                .unwrap();
            let (code, detail) = route.route.unknown_code().unwrap();
            assert_eq!(code, rsim_core::ReasonCode::RoutingBudget);
            assert!(detail.contains(&format!("limit of {limit} steps")));
        } else {
            assert_eq!(g, solved);
        }
        let unaffected = RouteKey::unicast(control.parse().unwrap());
        for device in ["r1", "r2", "r3"] {
            let known = full.routes.route(device, DEFAULT_VRF, &unaffected).unwrap();
            assert!(matches!(known.as_ref(), RouteState::Selected(_)));
            assert_eq!(
                result.routes.route(device, DEFAULT_VRF, &unaffected),
                Some(known)
            );
        }
    }
}

#[test]
fn assigned_dependencies_distinguish_missing_sources_and_loops() {
    // Follow the entire selected chain before reaching an unassigned
    // source or a two-node cycle. No path attributes need to be grown.
    let count = 2048usize;
    let mut input = BgpInput::default();
    let address = |i: usize| ip4(10, 0, (i >> 8) as u8, i as u8);
    let name = |i| format!("r{i:05}");
    let end = |i, j| SessionEnd {
        device: name(i),
        vrf: DEFAULT_VRF.into(),
        neighbor: address(j),
    };
    for i in 0..count {
        let mut p = BgpProcess::new(
            name(i),
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(4200000000 + i as u32),
            v4(10, 1, (i >> 8) as u8, i as u8),
        );
        for j in [i.checked_sub(1), (i + 1 < count).then_some(i + 1)]
            .into_iter()
            .flatten()
        {
            p.neighbors.insert(
                address(j),
                Neighbor::new(address(j), Asn(4200000000 + j as u32)),
            );
        }
        input.processes.push(p);
        if i > 0 {
            input.sessions.push(Session {
                a: end(i - 1, i),
                b: end(i, i - 1),
            });
        }
    }
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    input.processes[0].networks.push(crate::bgp::Network {
        key,
        policy: None,
        spans: vec![],
    });
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &BTreeSet::from([key]));
    assert_eq!(g.vars.len(), count);
    let local_of = (0..count).map(|i| (i, i)).collect();
    let fixed = vec![None; count];
    let silent = BTreeSet::new();
    let from = |v: usize, w| {
        let &(link, _) = g.inlinks[v].iter().find(|(_, src)| *src == w).unwrap();
        Some(Assign::From(Source::Link(link)))
    };
    let mut assign: Vec<_> = (0..count).map(|i| from(i, i.abs_diff(1))).collect();
    for failure in [Fail::Missing, Fail::Invalid] {
        assign[0] = if failure == Fail::Invalid {
            from(0, 1)
        } else {
            None
        };
        let d = Derive {
            g: &g,
            fixed: &fixed,
            local_of: &local_of,
            assign: &assign,
            silent: &silent,
            memo: &RefCell::new(vec![Memo::Todo; count]),
        };
        assert_eq!(d.best(count - 1), Err(failure));
        assert!(d.memo.borrow().iter().all(|m| matches!(m, Memo::Done(_))));
        for i in 0..count {
            assert_eq!(d.best(i), Err(failure));
        }
    }
}

#[test]
fn grounding_unknowns_consumes_the_component_scan_allowance() {
    let mut input = tie(&[(PREFIX, ip4(192, 0, 2, 9))]);
    input.seeds[1].path.as_path_known = false;
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &BTreeSet::from([input.seeds[0].key]));
    let dom = domains(&g, &readers_graph(&g));
    // Two unit passes and a simultaneous check of the unknown cause.
    for allowance in [2, 3, 4] {
        let mut scans = allowance;
        let result = search_residual(&g, &[0], &[None], &dom, SEARCH_STEP_LIMIT, &mut scans);
        assert!(!result.limited);
        if allowance < 3 {
            assert_eq!(result.resource, Some("unknown source verification"));
            assert!(result.distinct.is_empty());
        } else {
            assert_eq!(result.resource, None);
            assert_eq!(scans, allowance - 3);
            assert_eq!(result.distinct.len(), 1);
            assert!(
                matches!(&result.distinct[0][0],BestPath::Unknown(u) if u.reason == Reason::PathAttributesNotCollected)
            );
        }
    }
}

#[test]
fn residual_witness_exhaustion_preserves_an_independent_speaker_on_the_same_prefix() {
    for count in [63, 64, 65, 2] {
        let mut input = tie(&[(PREFIX, ip4(192, 0, 2, 9))]);
        input.observed.clear();
        let seed = input.seeds[0].clone();
        input.seeds.clear();
        let key = seed.key;
        for i in 1..=count {
            let addr = ip4(192, 0, 2, i);
            input.processes[0]
                .neighbors
                .insert(addr, Neighbor::new(addr, Asn(64500)));
            let mut s = seed.clone();
            s.neighbor = addr;
            s.path.peer.address = Some(addr);
            s.path.peer.router_id = Some(v4(10, 255, 1, i));
            s.path.next_hop = Some(addr);
            input.seeds.push(s);
        }
        let mut isolated = input.processes[0].clone();
        isolated.device = "isolated".into();
        let mut direct = seed.clone();
        direct.device = isolated.device.clone();
        input.processes.push(isolated);
        input.seeds.push(direct);
        let result = compute(&input, &FlatIgp).unwrap();
        let group = &result.groups[0];
        let known = result.routes.route("isolated", DEFAULT_VRF, &key).unwrap();
        assert!(
            matches!(known.as_ref(), RouteState::Selected(s) if s.best.next_hop == seed.path.next_hop),
            "{count} {known:?}"
        );
        if count <= 64 {
            assert_eq!(group.outcome_count(), Some(count as usize));
        } else {
            assert!(
                matches!(&group.convergence,Convergence::Unknown{reason} if reason.reason == Reason::ResourceLimit)
            );
            assert_eq!(
                group
                    .parts
                    .iter()
                    .filter(|p| p.method == Method::ResourceLimit)
                    .count(),
                1
            );
            let unknown = result.routes.route("r1", DEFAULT_VRF, &key).unwrap();
            assert!(
                matches!(unknown.as_ref(),RouteState::Unknown(u) if u.reason == Reason::ResourceLimit)
            );
            assert_eq!(group.outcome_count(), None);
            check_forwarding_after_limit(&input, &result);
            let mut restored = input.clone();
            restored.seeds.retain(|s| s.neighbor == seed.neighbor);
            let base = BaseBgp {
                input: &input,
                igp: &FlatIgp,
                result: &result,
            };
            let fresh = compute(&restored, &FlatIgp).unwrap();
            assert_eq!(fresh.worst, ConvergenceKind::Converged);
            assert_eq!(compute_on(&restored, &FlatIgp, &base).unwrap(), fresh);
        }
    }
}

fn check_forwarding_after_limit(input: &BgpInput, result: &BgpResult) {
    use rsim_core::{
        Attr, Context, FlowState, NetFunction, Outcome as Verdict, PacketSet, SetArena, SetSpec,
    };
    use rsim_functions::{Meta, RouteLookup, RouteNextHop};
    let packets = PacketSet::from_spec(
        &SetArena::standalone(),
        &SetSpec {
            dst_ip: Some(vec!["203.0.113.42/32".parse().unwrap()]),
            ..Default::default()
        },
    );
    let ctx = Context {
        vrf: Attr::Known(DEFAULT_VRF.into()),
        ..Default::default()
    };
    let installed = install_candidates(result, &input.processes);
    for (device, verdict) in [
        ("isolated", Verdict::Forward("edge".into())),
        ("r1", Verdict::Unknown),
    ] {
        let mut routes = installed[&(device.into(), DEFAULT_VRF.into())].clone();
        routes.push(Candidate::new(
            "0.0.0.0/0".parse().unwrap(),
            1,
            Route::new(RouteKind::Null, vec![], vec![]),
        ));
        let hop = RouteNextHop {
            interface: "eth0".into(),
            gateway: None,
            next: "edge".into(),
        };
        routes.push(Candidate::new(
            "192.0.2.0/24".parse().unwrap(),
            0,
            Route::new(RouteKind::Connected, vec![hop], vec![]),
        ));
        let fib = crate::install(routes, crate::ThroughDefault::DoesNotResolve);
        let (prefix, group) = fib.lookup(ip4(203, 0, 113, 42)).unwrap();
        assert_eq!(prefix, PREFIX.parse().unwrap());
        if device == "isolated" {
            assert_eq!(group.next_hops[0].gateway, Some(ip4(192, 0, 2, 1)));
        } else {
            assert!(
                group
                    .unknown
                    .as_ref()
                    .unwrap()
                    .1
                    .contains("residual outcome witnesses")
            );
        }
        let lookup = RouteLookup {
            meta: Meta {
                id: "lookup".into(),
                device: device.into(),
                profile: "test".into(),
                processing_delay_ns: None,
                provenance: vec![],
            },
            tables: [(DEFAULT_VRF.into(), fib)].into(),
            fallback: None,
            local: None,
        };
        let branches = lookup.apply(&packets, &ctx, &FlowState::default());
        assert_eq!(branches.len(), 1);
        assert_eq!(branches[0].packets, packets);
        assert_eq!(branches[0].outcome, verdict);
    }
}

#[test]
fn reuse_rejects_mismatched_tables_and_foreign_diagnostic_positions() {
    let input = chain(&[(PREFIX, vec![]), ("198.51.100.0/24", vec![])]);
    let options = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let full = compute_with(&input, &FlatIgp, &options, None).unwrap();
    let recompute = |result: &BgpResult| {
        let base = BaseBgp {
            input: &input,
            igp: &FlatIgp,
            result,
        };
        compute_with(&input, &FlatIgp, &options, Some(&base)).unwrap()
    };
    let mut swapped = full.clone();
    swapped.groups.swap(0, 1);
    let repaired = recompute(&swapped);
    for key in full.routes.keys() {
        assert_eq!(
            repaired.routes.route("r2", DEFAULT_VRF, key),
            full.routes.route("r2", DEFAULT_VRF, key)
        );
    }
    assert_eq!(repaired, full);
    let other = full
        .routes
        .at("r1", DEFAULT_VRF, &full.routes.keys()[1])
        .unwrap();
    for invalid in [
        other,
        RouteAt {
            process: u32::MAX,
            key: 0,
        },
        RouteAt {
            process: 0,
            key: u32::MAX,
        },
    ] {
        let mut bad = full.clone();
        let event = bad
            .events
            .iter_mut()
            .find(|e| matches!(e, Event::Round { group: 0, .. }))
            .unwrap();
        let Event::Round { changed, .. } = event else {
            unreachable!()
        };
        changed.insert(invalid);
        assert_eq!(recompute(&bad), full);
        let mut bad = full.clone();
        bad.groups[0].parts[0].observed.insert(invalid);
        assert_eq!(recompute(&bad), full);
    }
}

#[test]
fn legacy_as_set_unions_each_community_family_without_filling_missing_members() {
    use crate::bgp::{
        Aggregate,
        AttributeEvidence::{Known, Unread},
        CommunityEvidence, ExtCommunity, LargeCommunity, aggregate_offer,
    };
    let mut input = tie(&[(PREFIX, ip4(192, 0, 2, 1))]);
    let aggregate = Aggregate {
        key: RouteKey::unicast(PREFIX.parse().unwrap()),
        as_set: true,
        summary_only: false,
        spans: vec![],
    };
    let ext = |n| ExtCommunity::RouteTarget(format!("64500:{n}").parse().unwrap());
    let large = |n| LargeCommunity(64500, 7, n);
    let common = |n| Community::new(64500, n);
    let mut a = input.seeds.remove(0).path;
    let mut b = input.seeds.remove(0).path;
    a.ext_communities = [ext(1), ext(2)].into();
    b.ext_communities = [ext(2), ext(3)].into();
    a.large_communities = [large(1), large(4)].into();
    b.large_communities = [large(3), large(4)].into();
    a.communities = [common(2), common(3)].into();
    b.communities = [common(3), common(4)].into();
    // Independent set oracle. Duplicates are retained once, and a missing
    // tail in one family cannot erase known members or affect another.
    for mask in 0..8 {
        a.set_community_evidence(CommunityEvidence {
            extended: if mask & 1 == 0 { Known } else { Unread },
            large: Known,
        });
        b.set_community_evidence(CommunityEvidence {
            extended: Known,
            large: if mask & 2 == 0 { Known } else { Unread },
        });
        a.communities_known = mask & 4 == 0;
        for (x, y) in [(&a, &b), (&b, &a)] {
            let paths = [BestPath::Path(x.clone()), BestPath::Path(y.clone())];
            let Offer::Path(p) = aggregate_offer(&input.processes[0], &aggregate, &paths) else {
                panic!("both contributors exist")
            };
            assert_eq!(p.ext_communities, [ext(1), ext(2), ext(3)].into());
            assert_eq!(p.large_communities, [large(1), large(3), large(4)].into());
            assert_eq!(p.communities, [common(2), common(3), common(4)].into());
            assert_eq!(p.community_evidence().extended.resolved(), mask & 1 == 0);
            assert_eq!(p.community_evidence().large.resolved(), mask & 2 == 0);
            assert_eq!(p.communities_known, mask & 4 == 0);
        }
    }
}

#[test]
fn aggregate_domain_equals_every_complete_small_contributor_product() {
    use crate::bgp::{Aggregate, AsSegment, BgpOrigin, SegmentKind};
    let mut input = chain(&[
        ("203.0.113.1/32", vec![]),
        ("203.0.113.2/32", vec![]),
        ("203.0.113.3/32", vec![]),
    ]);
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    input.processes[0].aggregates.push(Aggregate {
        key,
        as_set: true,
        summary_only: true,
        spans: vec![SourceSpan::new("summary", 1, 2)],
    });
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &net.key_list.iter().copied().collect());
    let v = g.index[&(0, key)];
    let contributors = &g.contributors[v];
    assert_eq!(contributors.len(), 3);
    let path = |number: u16, sequence: &[u32], origin| {
        let mut p = tie(&[(PREFIX, ip4(192, 0, 2, 1))]).seeds.remove(0).path;
        p.as_path = AsPath::sequence(sequence);
        p.as_path.segments.insert(
            0,
            AsSegment {
                kind: SegmentKind::ConfedSequence,
                asns: vec![Asn(65000 + u32::from(number))],
            },
        );
        p.communities.insert(Community::new(64500, number));
        p.origin = origin;
        p.communities_known = number != 3;
        p.as_path_known = number != 2;
        BestPath::Path(p)
    };
    let a = path(1, &[64500, 64501, 64502], BgpOrigin::Igp);
    let b = path(2, &[64500, 64501, 64503], BgpOrigin::Incomplete);
    let c = path(3, &[64500, 64504], BgpOrigin::Egp);
    let missing = BestPath::Unknown(Unknown::new(Reason::PathAttributesNotCollected, "unread"));
    let choices = [
        [BestPath::None, a.clone(), b.clone(), missing.clone()],
        [BestPath::None, b.clone(), c.clone(), missing],
        [BestPath::None, a, b, c],
    ];
    let mut dom = vec![BTreeSet::new(); g.vars.len()];
    for (&w, values) in contributors.iter().zip(&choices) {
        dom[w].extend(values.iter().cloned());
    }
    // A fixed source has one value. A free source has all four.
    for mut code in 0..125 {
        let mut fixed = vec![None; g.vars.len()];
        for (&w, values) in contributors.iter().zip(&choices) {
            fixed[w] = values.get(code % 5).cloned();
            code /= 5;
        }
        let mut expected = BTreeSet::new();
        for x in &choices[0] {
            for y in &choices[1] {
                for z in &choices[2] {
                    let tuple = [x, y, z];
                    if contributors
                        .iter()
                        .zip(tuple)
                        .any(|(&w, p)| fixed[w].as_ref().is_some_and(|f| f != p))
                    {
                        continue;
                    }
                    match g.aggregate(v, &[x.clone(), y.clone(), z.clone()]) {
                        Offer::None => (),
                        Offer::Path(p) => {
                            expected.insert(Ok(p));
                        }
                        Offer::Unknown(u) => {
                            expected.insert(Err(u));
                        }
                    }
                }
            }
        }
        let actual: BTreeSet<_> = possible(&g, v, &dom, &fixed)
            .into_iter()
            .filter(|(_, c)| c.source == Source::Aggregate)
            .map(|(_, c)| c.offer)
            .collect();
        assert_eq!(actual, expected);
    }
}

#[test]
fn domain_limits_include_initial_storage_and_pending_queue_entries() {
    let input = tie(&[(PREFIX, ip4(192, 0, 2, 1))]);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &BTreeSet::from([input.seeds[0].key]));
    let readers = readers_graph(&g);
    let mut budget = DomainBudget::default();
    for (_, c) in possible(&g, 0, &[BTreeSet::from([BestPath::None])], &[None]) {
        budget.candidate(&c).unwrap();
    }
    let offer = size_of::<BestPath>()
        + size_of::<(Option<usize>, Cand)>()
        + size_of::<BgpAttr>()
        + size_of::<crate::bgp::AsSegment>()
        + size_of::<Asn>();
    assert_eq!(DOMAIN_BYTES - budget.bytes, 2 * offer);
    let bytes = 2 * offer
        + size_of::<BestPath>()
        + size_of::<Option<BestPath>>()
        + size_of::<BTreeSet<BestPath>>()
        + size_of::<usize>()
        + size_of::<bool>();
    let run = |visits, bytes| bounded_domains(&g, &readers, DomainBudget { visits, bytes });
    assert_eq!(run(3, bytes - 1).unwrap_err(), "candidate domain bytes");
    assert_eq!(run(2, bytes).unwrap_err(), "candidate domain visits");
    for extra in [0, 1] {
        let d = run(3 + extra, bytes + extra).unwrap();
        assert_eq!(d[0].len(), 3);
    }
}

#[test]
fn candidate_expansion_stops_before_allocating_the_next_offer() {
    let input = tie(&[(PREFIX, ip4(192, 0, 2, 1))]);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &BTreeSet::from([input.seeds[0].key]));
    let dom = [BTreeSet::from([BestPath::None])];
    let mut budget = DomainBudget {
        visits: 10,
        bytes: 0,
    };
    let mut candidates = Vec::new();
    let failed = collect_possible(
        &g,
        0,
        &dom,
        &[None],
        &mut candidates,
        |storage, source, offer| budget.admit(storage, source, offer),
    );
    assert_eq!(failed, Err("candidate domain bytes"));
    assert_eq!(candidates.capacity(), 0);
    let mut budget = DomainBudget::default();
    collect_possible(
        &g,
        0,
        &dom,
        &[None],
        &mut candidates,
        |storage, source, offer| budget.admit(storage, source, offer),
    )
    .unwrap();
    assert_eq!(candidates.len(), 2);
}

#[test]
fn aggregate_pairs_consume_the_enclosing_domain_allowance() {
    let mut input = tie(&[("203.0.113.1/32", ip4(192, 0, 2, 1))]);
    input.seeds.truncate(1);
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    input.processes[0].aggregates.push(crate::bgp::Aggregate {
        key,
        as_set: true,
        summary_only: true,
        spans: Vec::new(),
    });
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &net.key_list.iter().copied().collect());
    let readers = readers_graph(&g);
    assert_eq!(g.vars.len(), 2);
    // Two queue entries, one seed, two source values and two fold pairs.
    let expand = |visits| {
        bounded_domains(
            &g,
            &readers,
            DomainBudget {
                visits,
                bytes: DOMAIN_BYTES,
            },
        )
    };
    assert!(matches!(expand(6), Err("aggregate combinations")));
    for visits in [7, 8] {
        assert_eq!(expand(visits).unwrap()[g.index[&(0, key)]].len(), 2);
    }
}

#[test]
fn uniqueness_pairs_and_greedy_candidates_share_a_component_limit() {
    let mut input = tie(&[(PREFIX, ip4(192, 0, 2, 1))]);
    input.observed.clear();
    input.seeds[0].path.local_pref = Some(300);
    let mut isolated = input.processes[0].clone();
    isolated.device = "isolated".into();
    let mut direct = input.seeds[0].clone();
    direct.device = isolated.device.clone();
    let key = direct.key;
    input.processes.push(isolated);
    input.seeds.push(direct);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let keys = BTreeSet::from([key]);
    let g = Group::new(&net, &keys);
    let at = |name: &str| {
        let i = net.procs.iter().position(|p| p.device == name).unwrap();
        route_at(&g, g.index[&(i, key)])
    };
    // One comparison and two definite candidates on r1. One candidate
    // and no pair on the disjoint speaker.
    for scans in [1, 2, 3, 4] {
        let mut events = Vec::new();
        let (group, rows) = run_group(
            &net,
            0,
            &keys,
            &ComputeOptions::default(),
            &mut events,
            scans,
        );
        assert!(
            matches!(&rows[&at("isolated")], RouteState::Selected(s) if s.best.next_hop == Some(ip4(192,0,2,1)))
        );
        if scans < 3 {
            assert!(
                matches!(&rows[&at("r1")], RouteState::Unknown(u) if u.reason == Reason::ResourceLimit)
            );
            assert_eq!(group.outcome_count(), None);
            assert_eq!(
                group
                    .parts
                    .iter()
                    .filter(|p| p.method == Method::ResourceLimit && p.outcomes == 0)
                    .count(),
                1
            );
            assert!(matches!(
                events.last(),
                Some(Event::Search {
                    result: ConvergenceKind::Unknown,
                    outcomes: 0,
                    ..
                })
            ));
        } else {
            assert_eq!(group.outcome_count(), Some(1));
            assert!(
                matches!(&rows[&at("r1")], RouteState::Selected(s) if s.best.next_hop == Some(ip4(192,0,2,1)))
            );
        }
    }
}

#[test]
fn first_wheel_follows_each_blocked_variable_at_most_once() {
    // All four-vertex blocker graphs, including self-loops and tails
    // ending at an unblocked variable. Preserve the earliest traversal.
    for mut code in 0..625 {
        let edges: [Option<usize>; 4] = std::array::from_fn(|_| {
            let next = code % 5;
            code /= 5;
            (next < 4).then_some(next)
        });
        let expected = (0..4).find_map(|start| {
            let mut path = Vec::new();
            let mut v = start;
            loop {
                if let Some(i) = path.iter().position(|&w| w == v) {
                    return Some(path[i..].to_vec());
                }
                path.push(v);
                v = edges[v]?;
            }
        });
        let mut reads = [0; 4];
        let wheel = first_wheel(4, |i| {
            reads[i] += 1;
            edges[i]
        });
        assert_eq!(wheel, expected);
        assert!(reads.into_iter().all(|count| count <= 1));
    }
    let mut reads = 0;
    assert_eq!(
        first_wheel(10_000, |i| {
            reads += 1;
            (i + 1 < 10_000).then_some(i + 1)
        }),
        None
    );
    assert_eq!(reads, 10_000);
}

#[test]
fn forward_accounts_for_sources_before_publishing_a_round() {
    let input = tie(&[(PREFIX, ip4(192, 0, 2, 1))]);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &BTreeSet::from([input.seeds[0].key]));
    let readers = readers_graph(&g);
    let parts = [vec![0]];
    let run = |visits, bytes| {
        let mut budget = DomainBudget { visits, bytes };
        let mut events = Vec::new();
        let outcome = forward(&g, 0, &parts, &readers, &mut events, true, &mut budget);
        (outcome, events, bytes - budget.bytes)
    };
    // Two seeds are read during a single dirty-variable visit.
    let (low, events, _) = run(1, DOMAIN_BYTES);
    assert!(matches!(low, Err("forward and replay source visits")));
    assert!(events.is_empty());
    let (exact, rounds, used) = run(2, DOMAIN_BYTES);
    assert!(exact.is_ok());
    assert!(!rounds.is_empty());
    // Current and next state, position and dirty entry, two input offers
    // and a selected path. Each AS sequence has exactly one member.
    let payload = size_of::<BgpAttr>() + size_of::<crate::bgp::AsSegment>() + size_of::<Asn>();
    let expected =
        3 * size_of::<BestPath>() + 2 * size_of::<usize>() + 2 * size_of::<Cand>() + 3 * payload;
    assert_eq!(used, expected);
    assert_eq!(run(3, DOMAIN_BYTES).0.unwrap(), exact.unwrap());
    let (short, events, _) = run(2, used - 1);
    assert!(matches!(short, Err("forward and replay bytes")));
    assert!(events.is_empty());
    for bytes in [used, used + 1] {
        let (result, events, _) = run(2, bytes);
        assert!(result.is_ok());
        assert_eq!(events, rounds);
    }
}

#[test]
fn worker_admission_and_direct_publication_preserve_group_order() {
    assert_eq!(worker_count(0, || panic!("no parallel work")), 1);
    assert_eq!(worker_count(4, || 0), 1);
    for workers in [7, 8, 9, usize::MAX] {
        assert_eq!(worker_count(100, || workers), workers.min(8));
    }
    let names: Vec<_> = (0..96).map(|i| format!("198.51.100.{i}/32")).collect();
    let marks: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            (
                name.as_str(),
                ip4(192, 0, 2, if i % 2 == 0 { 1 } else { 5 }),
            )
        })
        .collect();
    let input = tie(&marks);
    let options = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let calculate = |input: &BgpInput, base: Option<&BaseBgp<'_>>, classes, workers| {
        compute_with_workers(input, &FlatIgp, &options, base, classes, || workers).unwrap()
    };
    let expected = calculate(&input, None, false, 1);
    assert_eq!(expected.groups.len(), names.len());
    assert_eq!(expected.routes.len(), names.len());
    assert!(!expected.events.is_empty());
    let mut changed = input.clone();
    changed
        .seeds
        .retain(|s| s.neighbor == ip4(192, 0, 2, 1) || s.key != input.seeds[2].key);
    let fresh = calculate(&changed, None, false, 1);
    assert_ne!(expected.routes, fresh.routes);
    for workers in [1, 2, 8, usize::MAX] {
        for classes in [true, false] {
            let full = calculate(&input, None, classes, workers);
            assert_eq!(full, expected);
            let held = BaseBgp {
                input: &input,
                igp: &FlatIgp,
                result: &full,
            };
            assert_eq!(calculate(&changed, Some(&held), classes, workers), fresh);
        }
    }
}

#[test]
fn collected_recovery_and_confirmation_share_source_allowance() {
    let a = ip4(192, 0, 2, 1);
    let input = tie(&[(PREFIX, a)]);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &BTreeSet::from([input.seeds[0].key]));
    let readers = readers_graph(&g);
    let run = |visits| {
        let mut budget = DomainBudget {
            visits,
            bytes: DOMAIN_BYTES,
        };
        let state = collected_pass(&g, &[0], &readers, &mut budget)?;
        confirmed(&g, &[0], &state, &mut budget)?;
        Ok(state)
    };
    // Two seeds in the marked round, then the same two again when
    // validating the complete decision. No other variable is dirty.
    for visits in [1, 2, 3] {
        assert!(matches!(
            run(visits),
            Err(ConfirmationFailure::Resource(
                "collected selection source visits"
            ))
        ));
    }
    for visits in [4, 5] {
        assert!(matches!(&run(visits).unwrap()[0], BestPath::Path(p) if p.next_hop == Some(a)));
    }
}

#[test]
fn reuse_checks_both_domains_with_one_allowance() {
    let mut input = tie(&[(PREFIX, ip4(192, 0, 2, 1))]);
    input.observed.clear();
    input.seeds.truncate(1);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let result = compute(&input, &FlatIgp).unwrap();
    let group = &result.groups[0];
    assert!(!group.used_observed);
    // Each closure enqueues one speaker and reads one seed.
    for visits in [2, 3, 4, 5] {
        let budget = DomainBudget {
            visits,
            bytes: DOMAIN_BYTES,
        };
        assert_eq!(
            reusable_with_budget(&net, &group.keys, &net, group, budget),
            visits >= 4
        );
    }
    let held = BaseBgp {
        input: &input,
        igp: &FlatIgp,
        result: &result,
    };
    assert_eq!(compute_on(&input, &FlatIgp, &held).unwrap(), result);
}

#[test]
fn global_count_overflow_preserves_complete_component_results() {
    let a = ip4(192, 0, 2, 1);
    let mut input = tie(&[(PREFIX, a)]);
    input.observed.clear();
    let key = input.seeds[0].key;
    let seeds = input.seeds.clone();
    input.seeds.truncate(1);
    for i in 0..usize::BITS {
        let mut p = input.processes[0].clone();
        p.device = format!("tie-{i}");
        for mut seed in seeds.clone() {
            seed.device.clone_from(&p.device);
            input.seeds.push(seed);
        }
        input.processes.push(p);
    }
    let result = compute(&input, &FlatIgp).unwrap();
    let group = &result.groups[0];
    assert!(
        matches!(&group.convergence, Convergence::Unknown { reason } if reason.reason == Reason::ResourceLimit && reason.to_string().contains("overflow"))
    );
    assert_eq!(group.outcome_count(), None);
    assert!(
        matches!(result.routes.route("r1", DEFAULT_VRF, &key).as_deref(), Some(RouteState::Selected(s)) if s.best.next_hop == Some(a))
    );
    assert_eq!(
        group
            .parts
            .iter()
            .filter(|p| p.outcomes == 2 && p.convergence == ConvergenceKind::MultipleStableOutcomes)
            .count(),
        usize::BITS as usize
    );
    assert!(
        matches!(result.routes.route("tie-0", DEFAULT_VRF, &key).as_deref(), Some(RouteState::Unknown(u)) if u.reason == Reason::MultipleStableOutcomes)
    );
    assert!(matches!(
        result.events.last(),
        Some(Event::Search {
            result: ConvergenceKind::Unknown,
            outcomes: 0,
            ..
        })
    ));
}

#[test]
fn domain_exhaustion_does_not_replace_an_independent_route() {
    for name in ["a-independent", "z-independent"] {
        let a = ip4(192, 0, 2, 1);
        let mut input = tie(&[(PREFIX, a)]);
        let mut isolated = input.processes[0].clone();
        isolated.device = name.into();
        let mut direct = input.seeds[0].clone();
        direct.device = name.into();
        let key = direct.key;
        input.seeds.push(direct);
        input.processes.push(isolated);
        let net = Net::new(&input, &FlatIgp).unwrap();
        let keys = BTreeSet::from([key]);
        let g = Group::new(&net, &keys);
        let at = |device: &str| {
            let i = net.procs.iter().position(|p| p.device == device).unwrap();
            route_at(&g, g.index[&(i, key)])
        };
        // One queue visit per speaker plus three source visits. When
        // four are available, only the one-source component fits its share.
        for visits in [4, 5, 6] {
            let mut events = Vec::new();
            let (group, rows) = run_with_domains(
                &net,
                0,
                &keys,
                &ComputeOptions::default(),
                &mut events,
                PROBE_LIMIT,
                DomainBudget {
                    visits,
                    bytes: DOMAIN_BYTES,
                },
            );
            assert!(
                matches!(&rows[&at(name)], RouteState::Selected(s) if s.best.next_hop == Some(a))
            );
            if visits == 4 {
                assert!(
                    matches!(&rows[&at("r1")], RouteState::Unknown(u) if u.reason == Reason::ResourceLimit)
                );
                assert_eq!(
                    group
                        .parts
                        .iter()
                        .filter(|p| p.method == Method::ResourceLimit)
                        .count(),
                    1
                );
                assert!(matches!(
                    events.last(),
                    Some(Event::Search {
                        result: ConvergenceKind::Unknown,
                        outcomes: 0,
                        ..
                    })
                ));
            } else {
                assert_eq!(group.outcome_count(), Some(1));
            }
        }
    }
}

#[test]
fn forward_failure_keeps_completed_rounds_only_for_independent_speakers() {
    let a = ip4(192, 0, 2, 1);
    let mut input = tie(&[(PREFIX, a)]);
    let mut other = input.processes[0].clone();
    other.device = "z-independent".into();
    let mut direct = input.seeds[0].clone();
    direct.device = other.device.clone();
    let key = direct.key;
    input.processes.push(other);
    input.seeds.push(direct);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &BTreeSet::from([key]));
    let readers = readers_graph(&g);
    let parts = components(&g, &[None, None]);
    let mut budget = DomainBudget {
        visits: 2,
        bytes: DOMAIN_BYTES,
    };
    let mut events = Vec::new();
    let result = forward(&g, 0, &parts, &readers, &mut events, true, &mut budget);
    assert!(result.is_ok());
    let (cycles, rounds, states, stopped) = result.unwrap();
    assert_eq!(stopped, [Some("forward and replay source visits"), None]);
    assert!(cycles.iter().all(Option::is_none));
    assert!(states[0].is_none());
    assert!(matches!(&states[1].as_ref().unwrap()[0], BestPath::Path(p) if p.next_hop == Some(a)));
    assert_eq!(rounds, 2);
    assert_eq!(events.len(), 2);
    assert!(
        matches!(&events[0], Event::Round {round: 1, changed, ..} if *changed == BTreeSet::from([route_at(&g,1)]))
    );
    assert!(matches!(&events[1], Event::Round {round: 2, changed, ..} if changed.is_empty()));
}

fn translation_rejects_a_missing_source_or_destination_table() {
    let source = compute(&chain(&[(PREFIX, vec![])]), &FlatIgp).unwrap();
    let mut target = compute(
        &chain(&[("192.0.2.0/24", vec![]), (PREFIX, vec![])]),
        &FlatIgp,
    )
    .unwrap();
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let at = source.routes.at("r1", DEFAULT_VRF, &key).unwrap();
    let moved = target.routes.translate(&source.routes, at).unwrap();
    assert_ne!(at, moved);
    target.routes.table_of[moved.key as usize] = u32::MAX;
    assert!(source.routes.translate(&target.routes, moved).is_none());
    assert!(target.routes.translate(&source.routes, at).is_none());
}

#[test]
fn checked_positions_bind_snapshot_identity_and_report_invalid_indices() {
    crate::cases::check!(
        checked_positions_bind_snapshot_identity_and_report_invalid_indices_case,
        translation_rejects_a_missing_source_or_destination_table,
    );
}

fn checked_positions_bind_snapshot_identity_and_report_invalid_indices_case() {
    let source = compute(&chain(&[(PREFIX, vec![])]), &FlatIgp).unwrap();
    let target = compute(
        &chain(&[("192.0.2.0/24", vec![]), (PREFIX, vec![])]),
        &FlatIgp,
    )
    .unwrap();
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let at = source.routes.at("r1", DEFAULT_VRF, &key).unwrap();
    let position = source.routes.resolve(at).unwrap();
    assert_eq!(position.device(), "r1");
    assert_eq!(position.vrf(), DEFAULT_VRF);
    assert_eq!(position.key(), key);
    assert_eq!(position.state(), source.routes.get(at));
    assert_ne!(target.routes.key(at).unwrap(), key);
    let translated = position.in_routes(&target.routes).unwrap();
    assert_eq!(translated.key(), key);
    assert_eq!(
        translated.state(),
        target.routes.route("r1", DEFAULT_VRF, &key)
    );
    assert!(matches!(
        source.routes.resolve(RouteAt {
            process: u32::MAX,
            ..at
        }),
        Err(RouteIndexError::Process)
    ));
    assert!(matches!(
        source.routes.resolve(RouteAt {
            key: u32::MAX,
            ..at
        }),
        Err(RouteIndexError::Key)
    ));
    let mut missing = source.routes.clone();
    missing.table_of[at.key as usize] = u32::MAX;
    assert!(matches!(missing.resolve(at), Err(RouteIndexError::Table)));
    assert!(position.in_routes(&missing).is_none());
}

#[test]
fn route_indices_reserve_the_sentinel_without_large_allocations() {
    let sentinel = u32::MAX as usize;
    let last = sentinel - 1;
    let at = RouteAt::try_from_indices(last, last).unwrap();
    assert_eq!((at.process, at.key), (u32::MAX - 1, u32::MAX - 1));
    for excess in [sentinel, usize::MAX] {
        assert_eq!(
            RouteAt::try_from_indices(excess, 0),
            Err(RouteIndexError::Process)
        );
        assert_eq!(
            RouteAt::try_from_indices(0, excess),
            Err(RouteIndexError::Key)
        );
    }
    assert!(check_table_size::<u8>(100).is_ok());
    assert_eq!(
        check_table_size::<RouteState>(usize::MAX),
        Err(InputError::IndexLimit)
    );
    assert_eq!(
        check_table_size::<[u8; 1024]>(usize::MAX / 1024),
        Err(InputError::IndexLimit)
    );
}

#[test]
fn report_positions_must_belong_to_their_group() {
    let result = compute(
        &chain(&[(PREFIX, vec![]), ("192.0.2.0/24", vec![])]),
        &FlatIgp,
    )
    .unwrap();
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let at = result.routes.at("r1", DEFAULT_VRF, &key).unwrap();
    let group = result
        .groups
        .iter()
        .position(|g| g.keys.contains(&key))
        .unwrap();
    assert_eq!(result.position(group, at).unwrap().key(), key);
    assert!(matches!(
        result.position(1 - group, at),
        Err(RouteIndexError::Group)
    ));
    assert!(matches!(
        result.position(usize::MAX, at),
        Err(RouteIndexError::Group)
    ));
}

#[test]
fn uncertain_pair_probes_consume_domain_visits() {
    let mut input = tie(&[(PREFIX, ip4(192, 0, 2, 1))]);
    input.seeds[0].path.weight = 1;
    input.seeds[1].path.as_path_known = false;
    let net = Net::new(&input, &FlatIgp).unwrap();
    let g = Group::new(&net, &BTreeSet::from([input.seeds[0].key]));
    let readers = readers_graph(&g);
    let run = |visits| {
        bounded_domains(
            &g,
            &readers,
            DomainBudget {
                visits,
                bytes: DOMAIN_BYTES,
            },
        )
    };
    // One queued variable and two seeds exhaust the first three visits.
    assert_eq!(run(3).unwrap_err(), "candidate domain visits");
    assert_eq!(run(5).unwrap()[0].len(), 3);
    assert_eq!(run(4).unwrap_err(), "candidate domain visits");
    let d = run(5).unwrap();
    assert!(d[0].contains(&BestPath::None));
    let peers = d[0]
        .iter()
        .filter_map(|b| match b {
            BestPath::Path(p) => p.peer.address,
            BestPath::None => None,
            BestPath::Unknown(u) => panic!("{u}"),
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(peers, [ip4(192, 0, 2, 1), ip4(192, 0, 2, 5)].into());
}

#[test]
fn one_installed_hop_does_not_identify_a_peer_when_a_seed_uses_it_too() {
    let mut input = export_tie();
    input.seeds.remove(0);
    let from = ip4(192, 0, 2, 2);
    let key = input.seeds[0].key;
    let mut path = input.seeds[0].path.clone();
    path.as_path_known = false;
    path.as_path = AsPath::default();
    input.seeds[0].path = path.clone();
    input.observed.push(Observed {
        device: "r2".into(),
        vrf: DEFAULT_VRF.into(),
        key,
        peers: BTreeSet::new(),
        next_hops: [from].into(),
    });
    let mut alternative = input.seeds[0].clone();
    alternative.device = "r2".into();
    alternative.path.next_hop = Some(from);
    alternative.path.as_path_known = true;
    input.processes[1].neighbors.insert(
        alternative.neighbor,
        Neighbor::new(alternative.neighbor, Asn(64501)),
    );
    input.seeds.push(alternative);
    for explicit in [false, true] {
        if explicit {
            input.observed[0].peers.insert(from);
        }
        let net = Net::new(&input, &FlatIgp).unwrap();
        let g = Group::new(&net, &BTreeSet::from([key]));
        let sender = g.index[&(0, key)];
        let link = g.outlinks[sender][0];
        let got = g.transfer(link, sender, &BestPath::Path(path.clone()));
        if explicit {
            let Offer::Path(selected) = got else {
                panic!("{got:?}")
            };
            assert_eq!(selected.peer.address, Some(from));
            assert_eq!(selected.next_hop, Some(from));
            assert!(g.observed_used.get());
        } else {
            assert!(
                matches!(&got,Offer::Unknown(u) if u.reason==Reason::PathAttributesNotCollected),
                "{got:?}"
            );
            assert!(!g.observed_used.get());
        }
    }
}

#[test]
fn reuse_checks_seed_stage_and_peer_state_even_when_the_domain_is_empty() {
    let a = ip4(192, 0, 2, 1);
    let mut input = tie(&[(PREFIX, a)]);
    input.observed.clear();
    input.seeds.truncate(1);
    input.processes[0].neighbors.get_mut(&a).unwrap().shutdown = true;
    let base = compute(&input, &FlatIgp).unwrap();
    let base_net = Net::new(&input, &FlatIgp).unwrap();
    let group = &base.groups[0];
    assert!(same_group_inputs(&base_net, &group.keys, &base_net, group));
    for edit in 0..3 {
        let mut next = input.clone();
        let peer = next.processes[0].neighbors.get_mut(&a).unwrap();
        match edit {
            0 => next.seeds[0].received = true,
            1 => next.seeds[0].path.as_path_known = false,
            _ => peer.route_reflector_client = true,
        }
        let net = Net::new(&next, &FlatIgp).unwrap();
        let g = Group::new(&net, &group.keys);
        assert!(
            domains(&g, &readers_graph(&g))
                .iter()
                .all(|d| d == &BTreeSet::from([BestPath::None]))
        );
        assert!(
            !same_group_inputs(&net, &group.keys, &base_net, group),
            "edit {edit}"
        );
        let fresh = compute(&next, &FlatIgp).unwrap();
        let held = compute_on(
            &next,
            &FlatIgp,
            &BaseBgp {
                input: &input,
                igp: &FlatIgp,
                result: &base,
            },
        )
        .unwrap();
        assert_eq!(held.routes, fresh.routes);
        assert_eq!(held.groups, fresh.groups);
        assert_eq!(held.events, fresh.events);
    }
}

#[test]
fn invalid_shortcut_reopens_only_its_component_with_the_remaining_budget() {
    let a = ip4(192, 0, 2, 1);
    let mut input = tie(&[(PREFIX, a)]);
    input.observed.clear();
    input.seeds[0].path.local_pref = Some(300);
    let key = input.seeds[0].key;
    let mut isolated = input.processes[0].clone();
    isolated.device = "isolated".into();
    let mut seed = input.seeds[0].clone();
    seed.device = isolated.device.clone();
    input.processes.push(isolated);
    input.seeds.push(seed);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let keys = BTreeSet::from([key]);
    let g = Group::new(&net, &keys);
    let v = g
        .vars
        .iter()
        .position(|&(i, _)| net.procs[i].device == "r1")
        .unwrap();
    let target = route_at(&g, v);
    let control = route_at(&g, 1 - v);
    let run = |limit, corrupt| {
        solve_group(
            &net,
            0,
            &keys,
            &ComputeOptions {
                limit,
                round_events: false,
            },
            &mut Vec::new(),
            (usize::MAX, DomainBudget::default()),
            |fixed| {
                assert!(matches!(fixed[v], Some(BestPath::Path(_))));
                if corrupt {
                    fixed[v] = Some(BestPath::None);
                }
            },
        )
    };
    let (_, expected) = run(SEARCH_STEP_LIMIT, false);
    assert!(matches!(&expected[&target], RouteState::Selected(s) if s.best.next_hop == Some(a)));
    let (recovered, rows) = run(SEARCH_STEP_LIMIT, true);
    assert_eq!(rows, expected);
    assert_eq!(recovered.outcome_count(), Some(1));
    let retries: Vec<_> = recovered
        .parts
        .iter()
        .filter(|p| p.method == Method::CompleteSearch)
        .collect();
    assert_eq!(retries.len(), 1);
    let steps = retries[0].steps;
    assert!(steps > 0);
    for limit in [0, steps - 1, steps] {
        let (group, rows) = run(limit, true);
        assert_eq!(rows[&control], expected[&control]);
        assert_eq!(group.parts.iter().map(|p| p.steps).sum::<usize>(), limit);
        if limit < steps {
            assert_eq!(group.outcome_count(), None);
            assert!(group.parts.iter().any(|p| p.method == Method::StepLimit));
            assert!(matches!(rows[&target], RouteState::Unknown(_)));
        } else {
            assert_eq!(rows, expected);
        }
    }
}

#[test]
fn invalid_shortcut_charges_prior_residual_search_and_recovers_both_exports() {
    let input = export_tie();
    let net = Net::new(&input, &FlatIgp).unwrap();
    let keys = BTreeSet::from([input.seeds[0].key]);
    let g = Group::new(&net, &keys);
    let sender = g
        .vars
        .iter()
        .position(|&(i, _)| net.procs[i].device == "r1")
        .unwrap();
    let run = |limit, corrupt| {
        solve_group(
            &net,
            0,
            &keys,
            &ComputeOptions {
                limit,
                round_events: false,
            },
            &mut Vec::new(),
            (usize::MAX, DomainBudget::default()),
            |fixed| {
                fixed.fill(None);
                if corrupt {
                    fixed[sender] = Some(BestPath::None);
                }
            },
        )
        .0
    };
    let exhaustive = run(SEARCH_STEP_LIMIT, false);
    let recovered = run(SEARCH_STEP_LIMIT, true);
    assert_eq!(recovered.parts.len(), 1);
    let steps = recovered.parts[0].steps;
    assert!(steps > exhaustive.parts[0].steps);
    assert_eq!(recovered.outcome_count(), Some(2));
    assert_eq!(recovered.convergence, exhaustive.convergence);
    let Convergence::MultipleStableOutcomes { outcomes } = &recovered.convergence else {
        panic!("{recovered:?}")
    };
    let exports: BTreeSet<_> = outcomes
        .iter()
        .map(|o| {
            let RouteState::Selected(s) = &o.routes[&route_at(&g, sender)] else {
                panic!("{o:?}")
            };
            match g.sent(
                g.outlinks[sender][0],
                sender,
                &BestPath::Path((*s.best).clone()),
            ) {
                Offer::None => None,
                Offer::Path(p) => Some(p.as_path.clone()),
                other => panic!("{other:?}"),
            }
        })
        .collect();
    assert_eq!(
        exports,
        [None, Some(AsPath::sequence(&[65000, 64500]))].into()
    );
    let limited = run(steps - 1, true);
    assert_eq!(limited.parts[0].steps, steps - 1);
    assert_eq!(limited.parts[0].method, Method::StepLimit);
    assert_eq!(limited.outcome_count(), None);
    assert_eq!(run(steps, true).convergence, recovered.convergence);
}

#[test]
fn invalid_shortcut_cannot_replace_missing_attributes_with_an_observed_winner() {
    let a = ip4(192, 0, 2, 1);
    for marker in [None, Some(a), Some(ip4(192, 0, 2, 9))] {
        let mut input = tie(&[(PREFIX, a)]);
        if let Some(peer) = marker {
            input.observed[0].peers = [peer].into();
        } else {
            input.observed.clear();
        }
        input.seeds[1].path.attributes_collected = false;
        let net = Net::new(&input, &FlatIgp).unwrap();
        let keys = BTreeSet::from([input.seeds[0].key]);
        let g = Group::new(&net, &keys);
        let run = |pick| {
            solve_group(
                &net,
                0,
                &keys,
                &ComputeOptions::default(),
                &mut Vec::new(),
                (usize::MAX, DomainBudget::default()),
                |fixed| {
                    fixed[0] = pick;
                },
            )
        };
        let (reference, expected) = run(None);
        assert!(
            matches!(&reference.convergence, Convergence::Unknown { reason } if reason.to_string().contains("path attributes not collected"))
        );
        for pick in [BestPath::None, BestPath::Path(input.seeds[0].path.clone())] {
            let (recovered, rows) = run(Some(pick));
            assert_eq!(recovered.parts[0].method, Method::CompleteSearch);
            assert_eq!(recovered.convergence, reference.convergence);
            assert!(!recovered.used_observed);
            assert_eq!(rows, expected);
            assert!(
                matches!(&rows[&route_at(&g,0)], RouteState::Unknown(u) if u.to_string().contains("path attributes not collected"))
            );
        }
    }
}

#[test]
fn summary_and_import_follow_the_same_export_with_and_without_fixed_choices() {
    let summary = RouteKey::unicast(PREFIX.parse().unwrap());
    let specific = RouteKey::unicast("203.0.113.0/25".parse().unwrap());
    let other = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
    for present in [true, false] {
        for suppress in [false, true] {
            for import in [false, true] {
                let mut input = chain(&[("203.0.113.0/25", vec![]), ("198.51.100.0/24", vec![])]);
                if !present {
                    input.processes[0].networks.remove(0);
                }
                input.processes[0].aggregates.push(crate::bgp::Aggregate {
                    key: summary,
                    summary_only: suppress,
                    as_set: false,
                    spans: vec![],
                });
                let target = "65002:1".parse().unwrap();
                input.processes[1].targets.export = [target].into();
                let mut blue = BgpProcess::new(
                    "r2",
                    "blue",
                    Some(Platform::Iosxe),
                    Asn(65002),
                    v4(10, 255, 1, 2),
                );
                blue.targets.import = [if import {
                    target
                } else {
                    "65002:2".parse().unwrap()
                }]
                .into();
                input.processes.push(blue);
                let result = ungrouped(&input, |g, picks, _| {
                    for (v, &(_, key)) in g.vars.iter().enumerate() {
                        let (p, _) = g.at(v);
                        let local = p.device == "r1";
                        let exported = key == other || (present && (key == summary || !suppress));
                        let wanted = if local {
                            key == other || present
                        } else {
                            exported && (p.vrf == DEFAULT_VRF || import)
                        };
                        assert_eq!(
                            matches!(picks[v], BestPath::Path(_)),
                            wanted,
                            "{} {} {key:?} present={present} suppress={suppress} import={import}",
                            p.device,
                            p.vrf
                        );
                        if let BestPath::Path(selection) = &picks[v] {
                            assert_eq!(selection.leaked.is_some(), p.vrf == "blue");
                            if !local {
                                let path = if p.device == "r3" {
                                    AsPath::sequence(&[65002, 65001])
                                } else {
                                    AsPath::sequence(&[65001])
                                };
                                assert_eq!(selection.as_path, path);
                            }
                        }
                    }
                });
                let mut expected = BTreeSet::new();
                for (d, vrf) in [
                    ("r1", DEFAULT_VRF),
                    ("r2", DEFAULT_VRF),
                    ("r3", DEFAULT_VRF),
                    ("r2", "blue"),
                ] {
                    if vrf == "blue" && !import {
                        continue;
                    }
                    expected.insert((d, vrf, other));
                    if present {
                        expected.insert((d, vrf, summary));
                        if d == "r1" || !suppress {
                            expected.insert((d, vrf, specific));
                        }
                    }
                }
                let actual = result
                    .routes
                    .iter()
                    .map(|(at, row)| {
                        assert!(matches!(row.as_ref(), RouteState::Selected(_)), "{row:?}");
                        (
                            result.routes.device(at).unwrap(),
                            result.routes.vrf(at).unwrap(),
                            result.routes.key(at).unwrap(),
                        )
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(
                    actual, expected,
                    "present={present} suppress={suppress} import={import}"
                );
                if !present {
                    for p in &input.processes {
                        assert!(result.routes.route(&p.device, &p.vrf, &specific).is_none());
                        assert!(result.routes.route(&p.device, &p.vrf, &summary).is_none());
                    }
                }
            }
        }
    }
}
