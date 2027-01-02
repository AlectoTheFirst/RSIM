//! Compare local Type-2 sharing with an independent solve of every group.
use super::*;
use crate::bgp::{MacIp, PrefixList, PrefixListEntry};

pub(super) fn fabric() -> BgpInput {
    let mut input = chain(&[]);
    for p in &mut input.processes {
        p.platform = Some(Platform::Nxos);
        for n in p.neighbors.values_mut() {
            n.activated = [Family::EvpnIpPrefix].into();
            n.send_community_extended = true;
        }
    }
    let rd = RouteDistinguisher("192.0.2.1:42".parse().unwrap());
    for i in 1..=4 {
        let mac = [2, 0, 0, 0, 0, i];
        let mut key = RouteKey::evpn_mac_ip(rd, Prefix::host(ip4(198, 51, 100, i)));
        key.binding = Some((42, mac));
        input.processes[0].mac_ips.push(MacIp {
            key,
            mac,
            vni: 10042,
            next_hop: Some(ip4(203, 0, 113, 1)),
            route_targets: ["65100:42".parse().unwrap()].into(),
            router_mac: Some([2, 0, 0, 0, 1, 1]),
            spans: vec![SourceSpan::line("arp", u32::from(i))],
        });
    }
    let mut vrf = BgpProcess::new(
        "r2",
        "tenant",
        Some(Platform::Nxos),
        Asn(65002),
        v4(10, 255, 0, 2),
    );
    vrf.targets.rd = Some(RouteDistinguisher("192.0.2.2:43".parse().unwrap()));
    vrf.targets.evpn_import = ["65100:42".parse().unwrap()].into();
    vrf.targets.evpn_next_hop = Some(ip4(203, 0, 113, 2));
    input.processes.push(vrf);
    input
}

fn equivalent(input: &BgpInput, base: Option<&BaseBgp<'_>>) -> BgpResult {
    let opts = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let expected = compute_with_workers(input, &FlatIgp, &opts, None, false, || 1).unwrap();
    let got = compute_with_workers(input, &FlatIgp, &opts, base, true, || 4).unwrap();
    assert_eq!(got, expected);
    assert_eq!(rows(&got), rows(&expected));
    let procs = &input.processes;
    assert_eq!(remote_macs(&got, procs), remote_macs(&expected, procs));
    assert_eq!(
        overlay_candidates(&got, procs),
        overlay_candidates(&expected, procs)
    );
    assert_eq!(
        install_candidates(&got, procs),
        install_candidates(&expected, procs)
    );
    got
}

fn shared(result: &BgpResult) -> usize {
    result
        .routes
        .tables
        .iter()
        .filter(|t| !t.keys.is_empty())
        .count()
}

#[test]
fn shared_hosts_keep_their_own_keys_imports_and_provenance() {
    crate::cases::check!(
        shared_hosts_keep_their_own_keys_imports_and_provenance_case,
        vlan_based_hosts_keep_distinct_bindings_with_zero_tag,
    );
}

fn selected_host(r: &BgpResult, device: &str, m: &MacIp) -> Arc<BgpPath> {
    let state = r.routes.route(device, DEFAULT_VRF, &m.nlri()).unwrap();
    let RouteState::Selected(s) = state.as_ref() else {
        panic!("{device} {m:?} {state:?}")
    };
    assert_eq!(s.best.mac_vni, Some(m.vni));
    assert_eq!(s.best.next_hop, m.next_hop);
    s.best.clone()
}

fn shared_hosts_keep_their_own_keys_imports_and_provenance_case() {
    let input = fabric();
    let result = equivalent(&input, None);
    assert_eq!(shared(&result), 3);
    let remote = remote_macs(&result, &input.processes);
    let hosts = &input.processes[0].mac_ips;
    let overlay = overlay_candidates(&result, &input.processes);
    let imported = &overlay[&("r2".into(), "tenant".into())];
    assert_eq!(remote["r2"].len(), 4);
    assert_eq!(imported.len(), 4);
    for m in hosts {
        let key = m.nlri();
        let s = selected_host(&result, "r2", m);
        assert_eq!(s.spans, m.spans);
        let mac = remote["r2"].iter().find(|r| r.mac == m.mac).unwrap();
        assert_eq!(mac.vni, m.vni);
        assert_eq!(mac.tunnel_end, Ok(m.next_hop.unwrap()));
        assert_eq!(mac.route_targets, m.route_targets);
        let overlay_row = imported.iter().find(|r| r.prefix == key.prefix).unwrap();
        assert_eq!(overlay_row.tunnel_ends, [m.next_hop.unwrap()]);
        assert_eq!(overlay_row.spans, m.spans);
        assert!(
            remote["r2"]
                .iter()
                .any(|r| r.mac == m.mac && r.spans == m.spans)
        );
        assert!(
            overlay[&("r2".into(), "tenant".into())]
                .iter()
                .any(|r| r.prefix == key.prefix)
        );
        assert!(result.routes.route("r2", DEFAULT_VRF, &key).is_some());
        let mut wrong = key;
        wrong.binding = Some((42, [0; 6]));
        assert!(result.routes.route("r2", DEFAULT_VRF, &wrong).is_none());
    }
}

#[test]
fn differing_inputs_split_the_class() {
    for case in 0..10 {
        let mut input = fabric();
        let p = &mut input.processes[0];
        let m = &mut p.mac_ips[1];
        match case {
            0 => m.vni += 1,
            1 => m.next_hop = Some(ip4(203, 0, 113, 9)),
            2 => m.router_mac = None,
            3 => m.route_targets.clear(),
            4 => m.key.binding = Some((43, m.mac)),
            5 => m.next_hop = None,
            6 => {
                p.uncertain_attachments
                    .insert(m.nlri(), "port unknown".into());
            }
            7 => {
                let mut other = m.clone();
                other.mac[4] = 9;
                other.key.binding = None;
                p.mac_ips.push(other);
            }
            8 => {
                let mut other = m.clone();
                other.next_hop = Some(ip4(203, 0, 113, 3));
                p.mac_ips.push(other);
            }
            _ => {
                let list = PrefixList::new(vec![PrefixListEntry::new(
                    1,
                    true,
                    m.key.prefix,
                    None,
                    None,
                    None,
                )]);
                p.policy.prefix_lists.insert("one-host".into(), list);
            }
        }
        let result = equivalent(&input, None);
        assert_eq!(shared(&result), 2, "case {case}");
        let hosts = &input.processes[0].mac_ips;
        for (idx, m) in hosts[..4].iter().enumerate() {
            let at = result.routes.at("r1", DEFAULT_VRF, &m.nlri()).unwrap();
            let table = &result.routes.tables[result.routes.table_of[at.key as usize] as usize];
            if idx == 1 {
                assert!(table.keys.is_empty(), "edited host reused in case {case}");
                if !matches!(case, 5 | 6 | 8) {
                    selected_host(&result, "r2", m);
                } else {
                    assert!(
                        !matches!(
                            result.routes.route("r2", DEFAULT_VRF, &m.nlri()).as_deref(),
                            Some(RouteState::Selected(_))
                        ),
                        "case {case}"
                    );
                }
            } else {
                selected_host(&result, "r2", m);
            }
        }
    }
}

#[test]
fn withdrawing_or_moving_one_host_matches_a_fresh_solve() {
    let original = fabric();
    let initial = equivalent(&original, None);
    let base = BaseBgp {
        input: &original,
        igp: &FlatIgp,
        result: &initial,
    };
    let mut edited = original.clone();
    let mut m = edited.processes[0].mac_ips.remove(0);
    let withdrawn = equivalent(&edited, Some(&base));
    assert!(
        withdrawn
            .routes
            .route("r2", DEFAULT_VRF, &m.nlri())
            .is_none()
    );
    m.next_hop = Some(ip4(203, 0, 113, 3));
    edited.processes[2].mac_ips.push(m.clone());
    let moved = equivalent(&edited, Some(&base));
    selected_host(&moved, "r3", &m);
    selected_host(&moved, "r2", &m);
    edited.processes.reverse();
    edited.sessions.reverse();
    equivalent(&edited, Some(&base));
    edited.sessions.clear();
    let disconnected = equivalent(&edited, Some(&base));
    selected_host(&disconnected, "r3", &m);
    assert!(!disconnected.routes.contains("r2", DEFAULT_VRF, &m.nlri()));
}

#[test]
fn stripping_extended_communities_prevents_tenant_import() {
    let mut input = fabric();
    for n in input.processes[0].neighbors.values_mut() {
        n.send_community_extended = false;
    }
    let result = equivalent(&input, None);
    assert_eq!(shared(&result), 3);
    assert!(overlay_candidates(&result, &input.processes).is_empty());
    let macs = remote_macs(&result, &input.processes);
    assert_eq!(macs["r2"].len(), 4);
    for m in &input.processes[0].mac_ips {
        selected_host(&result, "r2", m);
        let row = macs["r2"].iter().find(|row| row.mac == m.mac).unwrap();
        assert!(row.route_targets.is_empty());
        assert_eq!(row.tunnel_end, Ok(m.next_hop.unwrap()));
    }
}

#[test]
fn host_evidence_must_not_alias_a_fixed_or_another_input_span() {
    let mut input = fabric();
    let p = &mut input.processes[0];
    for m in &mut p.mac_ips {
        m.spans.push(SourceSpan::line("cfg", 1));
    }
    p.mac_ips[1].spans[0] = SourceSpan::line("cfg", 1);
    p.targets.spans.push(p.mac_ips[2].spans[0].clone());
    let result = equivalent(&input, None);
    assert_eq!(shared(&result), 1);
    for m in &input.processes[0].mac_ips {
        let s = selected_host(&result, "r2", m);
        assert_eq!(
            s.spans.iter().collect::<BTreeSet<_>>(),
            m.spans.iter().collect::<BTreeSet<_>>()
        );
    }
}

#[test]
fn export_policy_can_withdraw_one_host_on_a_shared_segment() {
    let mut input = fabric();
    let origin = &mut input.processes[0];
    let blocked = origin.mac_ips[2].nlri();
    let mut deny = Clause::new(10, false);
    deny.matches.push(MatchTerm::PrefixSet(PrefixList::new(vec![
        PrefixListEntry::new(1, true, blocked.prefix, None, None, None),
    ])));
    let mut permit = Clause::new(20, true);
    permit.spans.push(SourceSpan::line("policy", 20));
    origin.policy.policies.insert(
        "OUT".into(),
        RoutePolicy {
            name: "OUT".into(),
            body: PolicyBody::RouteMap(vec![deny, permit]),
            spans: Vec::new(),
        },
    );
    for n in origin.neighbors.values_mut() {
        n.export_policy = Some("OUT".into());
    }
    let result = equivalent(&input, None);
    assert_eq!(shared(&result), 2);
    for m in &input.processes[0].mac_ips {
        let local = result.routes.route("r1", DEFAULT_VRF, &m.nlri());
        let remote = result.routes.route("r2", DEFAULT_VRF, &m.nlri());
        assert!(local.is_some());
        assert_eq!(remote.is_some(), m.nlri() != blocked);
        if m.nlri() != blocked {
            let s = selected_host(&result, "r2", m);
            assert!(s.spans.contains(&SourceSpan::line("policy", 20)));
        }
    }
}

fn vlan_based_hosts_keep_distinct_bindings_with_zero_tag() {
    let mut input = fabric();
    for m in &mut input.processes[0].mac_ips {
        m.key.binding = None;
    }
    let result = equivalent(&input, None);
    assert_eq!(shared(&result), 3);
    for m in &input.processes[0].mac_ips {
        assert_eq!(m.nlri().binding, Some((0, m.mac)));
        selected_host(&result, "r2", m);
        assert!(result.routes.route("r2", DEFAULT_VRF, &m.nlri()).is_some());
    }
}

#[test]
fn repeated_lists_share_one_check_but_different_decisions_stay_separate() {
    let mut input = fabric();
    let prefix = input.processes[0].mac_ips[1].key.prefix;
    let list = |permit| {
        PrefixList::new(vec![PrefixListEntry::new(
            1, permit, prefix, None, None, None,
        )])
    };
    for p in &mut input.processes {
        p.policy.prefix_lists.insert("common".into(), list(true));
    }
    input.processes[1]
        .policy
        .prefix_lists
        .insert("other".into(), list(false));
    let net = Net::new(&input, &FlatIgp).unwrap();
    let (matchers, checks) = class_matchers(&net, &mut ClassBudget::default()).unwrap();
    assert_eq!((matchers.len(), checks), (2, 2));
    assert_eq!(shared(&equivalent(&input, None)), 2);
}

#[test]
fn pending_tunnel_classes_keep_every_host_and_resolve_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Pending(AtomicUsize, &'static str, bool);
    impl IgpView for Pending {
        fn resolve(&self, device: &str, _: &str, _: IpAddr) -> Resolution {
            self.0.fetch_add(1, Ordering::Relaxed);
            if self.2 && device == "r1" {
                return Resolution::Resolved { cost: 0 };
            }
            Resolution::Unknown(self.1.into())
        }

        fn network_route(&self, _: &str, _: &str, _: Prefix) -> crate::bgp::NetworkRoute {
            crate::bgp::NetworkRoute::Absent
        }
    }

    let input = fabric();
    let options = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let compare = |input: &BgpInput, view: &Pending, opts: &ComputeOptions| {
        view.0.store(0, Ordering::Relaxed);
        let separate = compute_classes(input, view, opts, None, false).unwrap();
        let full = view.0.swap(0, Ordering::Relaxed);
        let result = compute_classes(input, view, opts, None, true).unwrap();
        let grouped = view.0.load(Ordering::Relaxed);
        let p = &input.processes;
        assert_eq!(result, separate);
        assert_eq!(rows(&result), rows(&separate));
        assert_eq!(remote_macs(&result, p), remote_macs(&separate, p));
        assert_eq!(
            overlay_candidates(&result, p),
            overlay_candidates(&separate, p)
        );
        assert_eq!(
            install_candidates(&result, p),
            install_candidates(&separate, p)
        );
        (result, full, grouped)
    };
    let pending = Pending(AtomicUsize::new(0), "tunnel route pending", false);
    let (result, full, grouped) = compare(&input, &pending, &options);
    assert_eq!(result.worst, ConvergenceKind::Unknown);
    assert_eq!(result.groups.len(), 4);
    assert_eq!(shared(&result), 3, "{:?}", result.groups[0]);
    assert!(full > 0);
    assert!(
        grouped > 0 && grouped <= full / 4,
        "{grouped} reads for {} separate reads",
        full
    );
    // Compare with a known local VTEP and a pending remote tunnel.
    let receiver = Pending(AtomicUsize::new(0), "tunnel route pending", true);
    let (remote_only, raw, shared_work) = compare(&input, &receiver, &options);
    for host in &input.processes[0].mac_ips {
        assert!(matches!(
            remote_only
                .routes
                .route("r1", DEFAULT_VRF, &host.nlri())
                .as_deref(),
            Some(RouteState::Selected(_))
        ));
    }
    assert!(
        shared_work > 0 && shared_work <= raw / 4,
        "{shared_work} reads for {} separate reads",
        raw
    );
    assert_eq!(remote_macs(&remote_only, &input.processes)["r2"].len(), 4);
    assert!(
        remote_macs(&remote_only, &input.processes)["r2"]
            .iter()
            .all(|m| m.tunnel_end.is_err())
    );
    // Compare each MAC and its own row, not just equality of two
    // projections that may have made the same mistake at reception.
    for enabled in [true, false, true] {
        let mut changed = input.clone();
        for n in changed.processes[0].neighbors.values_mut() {
            n.send_community_extended = enabled;
        }
        let (r, individual, combined) = compare(&changed, &pending, &options);
        assert!(
            combined > 0 && combined <= individual / 4,
            "{combined} reads for {} separate reads",
            individual
        );
        let remote = remote_macs(&r, &changed.processes);
        assert_eq!(remote["r2"].len(), 4);
        for host in &changed.processes[0].mac_ips {
            let item = remote["r2"].iter().find(|row| row.mac == host.mac).unwrap();
            assert!(
                item.tunnel_end
                    .as_ref()
                    .unwrap_err()
                    .contains("tunnel route pending"),
                "{item:?}"
            );
            assert_eq!(item.spans, host.spans);
            assert_eq!(item.vni, host.vni);
            assert_eq!(
                item.route_targets,
                if enabled {
                    host.route_targets.clone()
                } else {
                    BTreeSet::new()
                }
            );
            let key = RouteKey::unicast(host.key.prefix);
            let imported = r
                .routes
                .at("r2", "tenant", &key)
                .and_then(|at| r.routes.get(at));
            assert_eq!(imported.is_some(), enabled, "{key:?}");
        }
    }
    let mut no_router = input.clone();
    for host in &mut no_router.processes[0].mac_ips {
        host.router_mac = None;
    }
    let (l2, _, _) = compare(&no_router, &pending, &options);
    assert_eq!(remote_macs(&l2, &no_router.processes)["r2"].len(), 4);
    for host in &no_router.processes[0].mac_ips {
        let key = RouteKey::unicast(host.key.prefix);
        assert!(
            l2.routes
                .at("r2", "tenant", &key)
                .and_then(|at| l2.routes.get(at))
                .is_none()
        );
    }
    // Key-specific prose cannot be remapped as structured provenance.
    let specific = Pending(
        AtomicUsize::new(0),
        "unresolved route for 198.51.100.1/32",
        false,
    );
    let (independent, _, _) = compare(&input, &specific, &options);
    assert_eq!(shared(&independent), 0);
    let mut different = input.clone();
    different.processes[0].mac_ips[1].next_hop = Some(ip4(203, 0, 113, 9));
    let (split, _, _) = compare(&different, &pending, &options);
    assert_eq!(shared(&split), 2);
    let _ = compare(
        &input,
        &pending,
        &ComputeOptions {
            limit: 0,
            ..options
        },
    );
    for stop in [Method::StepLimit, Method::ResourceLimit] {
        let mut unfinished = result.groups[0].clone();
        unfinished.parts[0].method = stop;
        assert!(!pending_hosts(&unfinished, &result.routes.tables[0]));
    }
    let held = BaseBgp {
        input: &input,
        igp: &pending,
        result: &result,
    };
    let settled = equivalent(&input, Some(&held));
    assert_eq!(settled.worst, ConvergenceKind::Converged);
}
