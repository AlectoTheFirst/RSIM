use super::*;
use rsim_routing::bgp::{RoundBudget, RouteDistinguisher, overlay_candidates, remote_macs};

type Tables = BTreeMap<(String, String), IgpTable>;

fn fabric() -> (BgpInput, Tables, Components) {
    let tunnel = "203.0.113.1/32";
    let mut input = one_external_winner(pfx(tunnel));
    let edge = &mut input.processes[0];
    edge.platform = Some(Platform::Nxos);
    let mut leaf = BgpProcess::new(
        "leaf",
        ROUTING_DEFAULT,
        Some(Platform::Nxos),
        Asn(65101),
        Ipv4Addr::new(203, 0, 113, 1),
    );
    let peer = |p: &mut BgpProcess, local: &str, remote: &str, asn| {
        let mut n = Neighbor::new(ip(remote), Asn(asn));
        n.local_address = Some(ip(local));
        n.subnet = PeerSubnet::Unconnected;
        n.activated.insert(Family::EvpnIpPrefix);
        n.send_community_extended = true;
        p.neighbors.insert(ip(remote), n);
        SessionEnd {
            device: p.device.clone(),
            vrf: p.vrf.clone(),
            neighbor: ip(remote),
        }
    };
    input.sessions.push(Session {
        a: peer(edge, "192.0.2.5", "192.0.2.6", 65101),
        b: peer(&mut leaf, "192.0.2.6", "192.0.2.5", 65100),
    });
    let rd = RouteDistinguisher("203.0.113.1:42".parse().unwrap());
    for i in 1..=4 {
        let mac = [2, 0, 0, 0, 0, i];
        let mut key =
            RouteKey::evpn_mac_ip(rd, Prefix::host(Ipv4Addr::new(198, 51, 100, i).into()));
        key.binding = Some((42, mac));
        leaf.mac_ips.push(MacIp {
            key,
            mac,
            vni: 10042,
            next_hop: Some(ip("203.0.113.1")),
            route_targets: ["65100:42".parse().unwrap()].into(),
            router_mac: Some([2, 0, 0, 0, 1, 1]),
            spans: vec![SourceSpan::line("arp", u32::from(i))],
        });
    }
    let mut tenant = BgpProcess::new(
        "edge",
        "tenant",
        Some(Platform::Nxos),
        Asn(65100),
        Ipv4Addr::new(192, 0, 2, 2),
    );
    tenant.targets.rd = Some(RouteDistinguisher("192.0.2.2:43".parse().unwrap()));
    tenant.targets.evpn_import = ["65100:42".parse().unwrap()].into();
    tenant.targets.evpn_next_hop = Some(ip("203.0.113.2"));
    input.processes.extend([leaf, tenant]);
    let tables = Tables::from([
        (
            ("edge".into(), ROUTING_DEFAULT.into()),
            view(vec![connected("192.0.2.0/24", "eth0")], &[], &[tunnel]),
        ),
        (
            ("leaf".into(), ROUTING_DEFAULT.into()),
            view(vec![connected(tunnel, "lo")], &[], &[]),
        ),
        (("edge".into(), "tenant".into()), view(vec![], &[], &[])),
    ]);
    let comps = Components::new(tables.keys().cloned(), &[], &[], BTreeSet::new());
    (input, tables, comps)
}

#[test]
fn a_bgp_learned_tunnel_resolves_before_installing_individual_hosts() {
    let (input, mut tables, comps) = fabric();
    let mut full = RoundBudget::default();
    let first = full
        .compute(&input, &Igp { tables: &tables }, &ROUND_EVENTS, None)
        .unwrap();
    let reference = installed(
        &first,
        &input.processes,
        &tables,
        &BTreeMap::new(),
        &|_, _, _| None,
    );
    assert!(reference.values().any(|r| !r.unknown.is_empty()));
    let mut budget = RoundBudget::default();
    let next = underlay(&input, &tables, &comps, &mut budget).unwrap();
    assert_eq!(next, resolving(&reference));
    let edge = ("edge".into(), ROUTING_DEFAULT.into());
    let tunnel = pfx("203.0.113.1/32");
    assert_eq!(next[&edge].next_hops[&tunnel], [ip("192.0.2.1")].into());
    tables
        .get_mut(&edge)
        .unwrap()
        .install(&[tunnel].into(), next.get(&edge));
    let view = Igp { tables: &tables };
    let final_result = budget.compute(&input, &view, &ROUND_EVENTS, None).unwrap();
    assert_eq!(
        final_result,
        full.compute(&input, &view, &ROUND_EVENTS, None).unwrap()
    );
    assert_eq!(
        remote_macs(&final_result, &input.processes)["edge"].len(),
        4
    );
    assert_eq!(
        overlay_candidates(&final_result, &input.processes)[&("edge".into(), "tenant".into())]
            .len(),
        4
    );
}

#[test]
fn a_missing_underlay_or_a_gateway_through_a_host_requires_the_full_solve() {
    let (mut input, mut tables, comps) = fabric();
    let edge = ("edge".into(), ROUTING_DEFAULT.into());
    let t = tables.get_mut(&edge).unwrap();
    t.cands.push(static_via("198.18.0.0/16", 1, "198.51.100.4"));
    assert!(underlay(&input, &tables, &comps, &mut RoundBudget::default()).is_none());
    tables.get_mut(&edge).unwrap().cands.pop();
    input.seeds.clear();
    assert!(underlay(&input, &tables, &comps, &mut RoundBudget::default()).is_none());
}
