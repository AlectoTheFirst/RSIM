//! An unrelated redistribution cannot change the outside winner on n1.
use super::*;

fn router(id: u8, feedback: bool, added: bool) -> Input {
    let asn = |i: u8| 64500u32 + u32::from(if i == 3 { 1 } else { i });
    let mut config = format!("hostname r{id}\n");
    let mut rib = String::from("VRF: default\n\nGateway of last resort is not set\n\n");
    let mut peers = String::new();
    use rsim_routing::ospf::{Database, Neighbor, Version};
    let mut collected = Collected::default();
    let mut ospf = String::new();
    for (link, a, b, igp) in [
        (0, 0, 1, false),
        (1, 1, 2, true),
        (2, 2, 4, false),
        (3, 4, 3, true),
        (4, 3, 1, false),
    ] {
        if id != a && id != b || (!feedback && link >= 3) {
            continue;
        }
        let (near, far, peer) = if id == a { (0, 1, b) } else { (1, 0, a) };
        let local = link * 4 + near;
        let remote = link * 4 + far;
        config.push_str(&format!("interface TenGigE0/0/0/{link}\n description r{peer}\n ipv4 address 198.51.100.{local} 255.255.255.254\n!\n"));
        rib.push_str(&format!("C    198.51.100.{}/31 is directly connected, 1d00h, TenGigE0/0/0/{link}\nL    198.51.100.{local}/32 is directly connected, 1d00h, TenGigE0/0/0/{link}\n", link * 4));
        if igp {
            let router_id = |n: u8| std::net::Ipv4Addr::new(192, 0, 2, 10 + n);
            let mut db = Database::new(Version::V2, "default", "CORE");
            db.router_id = Some(router_id(id));
            db.neighbors.push(Neighbor {
                router_id: router_id(peer),
                interface: Some(format!("TenGigE0/0/0/{link}")),
                address: Some(ip(&format!("198.51.100.{remote}"))),
                state: Some("FULL".into()),
                span: rsim_core::SourceSpan::line(format!("r{id}/ospf_neighbors"), 1),
            });
            collected.ospf = Some(rsim_ingest::ospf::DeviceOspf::built(vec![db]));
            ospf.push_str(&format!(
                "  interface TenGigE0/0/0/{link}\n   cost 10\n   network point-to-point\n  !\n"
            ));
        } else {
            let policy = if id == 1 && peer == 3 {
                "FROM-R3"
            } else if id == 3 && peer == 1 {
                "BLOCK"
            } else {
                "PASS"
            };
            peers.push_str(&format!(" neighbor 198.51.100.{remote}\n  remote-as {}\n  address-family ipv4 unicast\n   route-policy {policy} in\n   route-policy PASS out\n  !\n !\n",asn(peer)));
        }
    }
    if id == 0 {
        for (i, prefix, local) in [(1, 64, 65), (2, 128, 129)] {
            rib.push_str(&format!("C    203.0.113.{prefix}/26 is directly connected, 1d00h, Loopback{i}\nL    203.0.113.{local}/32 is directly connected, 1d00h, Loopback{i}\n"));
        }
        config.push_str("interface Loopback1\n ipv4 address 203.0.113.65 255.255.255.192\n!\ninterface Loopback2\n ipv4 address 203.0.113.129 255.255.255.192\n!\n");
    }
    config.push_str("route-policy PASS\n  pass\nend-policy\n!\n");
    if id == 3 {
        config.push_str("route-policy BLOCK\n  drop\nend-policy\n!\n");
    }
    if id == 1 && feedback {
        config.push_str("prefix-set FIRST\n  203.0.113.64/26\nend-set\n!\nroute-policy FROM-R3\n  if destination in FIRST then\n    set local-preference 200\n    pass\n  else\n    drop\n  endif\nend-policy\n!\n");
    }
    let rid = format!("192.0.2.{}", 10 + id);
    if !ospf.is_empty() {
        config.push_str(&format!("router ospf CORE\n router-id {rid}\n"));
        if [1, 4].contains(&id) {
            config.push_str(&format!(" redistribute bgp {}\n", asn(id)));
        }
        config.push_str(&format!(" area 0\n{ospf} !\n!\n"));
    }
    config.push_str(&format!(
        "router bgp {}\n bgp router-id {rid}\n address-family ipv4 unicast\n",
        asn(id)
    ));
    if id == 0 {
        if feedback || added {
            config.push_str("  network 203.0.113.64/26\n");
        }
        if feedback && added {
            config.push_str("  network 203.0.113.128/26\n");
        }
    }
    if [2, 3].contains(&id) {
        config.push_str("  redistribute ospf CORE match external\n");
    }
    config.push_str(&format!(" !\n{peers}!\nend\n"));
    Input::Iosxr {
        name: format!("r{id}"),
        config: config.into_bytes(),
        file: format!("r{id}/config"),
        collected,
        sections: BTreeMap::from([("rib".into(), (rib.into_bytes(), format!("r{id}/rib")))]),
    }
}

fn edge() -> Input {
    let config = "hostname n1
feature bgp
interface Ethernet1/2
  no switchport
  ip address 203.0.113.1/29
  no shutdown
  ip access-group OUTBOUND out
ip access-list OUTBOUND
  10 deny ip any host 198.51.100.130
  20 permit ip any any
interface Ethernet1/3
  no switchport
  ip address 192.0.2.65/26
  no shutdown
router bgp 64501
  router-id 192.0.2.11
  address-family ipv4 unicast
  neighbor 203.0.113.2
    remote-as 64499
    address-family ipv4 unicast
  neighbor 203.0.113.5
    remote-as 64499
    address-family ipv4 unicast
";
    let mut device = inputs_with(config, "").remove(0);
    let Input::Nxos { collected, .. } = &mut device else {
        unreachable!()
    };
    for i in [2, 5] {
        collected
            .neighbours
            .push(rsim_ingest::collected::NeighbourRow {
                interface: "Ethernet1/2".into(),
                ip: format!("203.0.113.{i}").into(),
                mac: Some(format!("02:00:00:00:00:0{i}").into()),
                state: None,
                span: row_span("n1", "neighbours", "b2", i),
            });
    }
    collected.routes.retain_mut(|r| {
        let prefix = match r.prefix.text().as_str() {
            "203.0.113.0/30" => "203.0.113.0/29",
            "203.0.113.64/26" => "192.0.2.64/26",
            "203.0.113.65/32" => "192.0.2.65/32",
            "203.0.113.1/32" | "198.51.100.128/25" => return true,
            _ => return false,
        };
        r.prefix = prefix.into();
        true
    });
    device
}

// A hand-computed four-round feedback loop. r1 prefers the return
// through r3, withdrawing the external that r2 was redistributing.
// It returns to the direct peer when r3 loses the route.
fn check_cycle(reads: &[rsim_ingest::bgp_build::Read]) {
    use rsim_routing::bgp::{RouteKey, RouteState};
    let route = RouteKey::unicast("203.0.113.64/26".parse().unwrap());
    let direct = Some(ip("198.51.100.0"));
    let via_r3 = Some(ip("198.51.100.16"));
    let via_r2 = Some(ip("198.51.100.8"));
    let expected = [
        (direct, None),
        (direct, via_r2),
        (via_r3, via_r2),
        (via_r3, None),
        (direct, None),
        (direct, via_r2),
    ];
    // One final calculation propagates the scoped oscillation.
    assert_eq!(reads.len(), expected.len() + 1);
    for (read, (r1, r4)) in reads.iter().zip(expected) {
        let routes = &read
            .result
            .as_ref()
            .unwrap()
            .result
            .as_deref()
            .unwrap()
            .as_ref()
            .unwrap()
            .routes;
        for (router, next) in [("r1", r1), ("r4", r4)] {
            match routes.route(router, "default", &route).as_deref() {
                Some(RouteState::Selected(s)) => assert_eq!(s.best.next_hop, next),
                None => assert_eq!(next, None),
                Some(RouteState::Unknown(u)) => panic!("{router} has no definite route: {u}"),
            }
        }
    }
}

#[test]
fn extra_round_and_delayed_cycle_preserve_the_independent_observed_denial() {
    let tables = n1_section(|v| {
        let mut copy = v.clone();
        let routes = received_rows(&mut copy);
        routes.retain(|r| r["ipprefix"] == "198.51.100.128/25");
        routes[0]["TABLE_path"]["ROW_path"][0]["ipnexthop"] = "203.0.113.5".into();
        v["default"]["203.0.113.5"] = serde_json::json!({
            "received-routes": copy["default"]["203.0.113.2"]["received-routes"]
        });
    });
    let check = |e: Estate| {
        let b = e.bgp_routing.as_ref().unwrap();
        let key = rsim_routing::bgp::RouteKey::unicast("198.51.100.128/25".parse().unwrap());
        assert!(
            b.input
                .observed
                .iter()
                .any(|o| o.device == "n1" && o.key == key)
        );
        let result = b.result.as_deref().unwrap().as_ref().unwrap();
        assert!(
            matches!(result.routes.route("n1", "default", &key).as_deref(),
            Some(rsim_routing::bgp::RouteState::Selected(s)) if s.best.next_hop == Some(ip("203.0.113.2")))
        );
        let t = e.builder.build().unwrap();
        let h = Header::request(ip("192.0.2.66"), ip("198.51.100.130"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(22);
        let q = Query::path(&t, &h)
            .with_ingress("n1", "Ethernet1/3")
            .without_reply();
        let answer = Executor::new(&t).run(&q).unwrap();
        assert_eq!(answer.branch_count(), 1);
        let branch = answer.branches().next().unwrap();
        assert!(
            matches!(branch.verdict,rsim_core::Verdict::Drop(r) if r.code == rsim_core::ReasonCode::Denied),
            "{:?}",
            branch.verdict
        );
        let last = branch.steps.last().unwrap();
        assert!(
            last.provenance
                .contains(&rsim_core::SourceSpan::line("n1/config", 9)),
            "{last:?}"
        );
        t
    };
    for feedback in [false, true] {
        let inputs = |added| {
            let mut list = vec![edge()];
            list.extend(
                [0, 1, 2, 4, 3]
                    .into_iter()
                    .filter(|&i| i != 3 || feedback)
                    .map(|i| router(i, feedback, added)),
            );
            list
        };
        let snapshot = check(assemble_with(inputs(false), &tables));
        let base = estate::assemble_base(inputs(false), &tables, &snapshot).unwrap();
        let target = assemble_with(inputs(true), &tables);
        let notes = &target.notes["estate"];
        if feedback {
            assert!(
                notes
                    .iter()
                    .any(|s| s.contains("a cycle of 4 rounds from round 2")),
                "{notes:?}"
            );
        } else {
            assert!(
                converged_rounds(&target).unwrap() > base.bgp_reads().len(),
                "{notes:?}"
            );
        }
        let edited = check(target);
        if feedback {
            let history = estate::assemble_base(inputs(true), &tables, &edited).unwrap();
            check_cycle(history.bgp_reads());
        }
        let hashes =
            BTreeMap::from([(("r0".to_string(), "config".to_string()), "base".to_string())]);
        for added in [true, false] {
            let Input::Iosxr { config, .. } = router(0, feedback, added) else {
                unreachable!()
            };
            let edits = [Layer::Source(SourcePatch::ReplaceSection {
                device: "r0".into(),
                section: "config".into(),
                base_blob_hash: "base".into(),
                text: String::from_utf8(config).unwrap(),
            })];
            let fresh = estate::assemble_scenario(inputs(false), &tables, &hashes, &edits).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &snapshot,
                inputs(false),
                &tables,
                &hashes,
                &edits,
            )
            .unwrap();
            delta::same(&fresh, &held, &snapshot).expect("both scenarios must build");
            check(fresh);
            check(held);
            if added {
                let mut lost = edits.to_vec();
                lost.push(Layer::parse("session-down bgp n1 default 203.0.113.2").unwrap());
                let fresh =
                    estate::assemble_scenario(inputs(false), &tables, &hashes, &lost).unwrap();
                let held = estate::assemble_scenario_on(
                    &base,
                    &snapshot,
                    inputs(false),
                    &tables,
                    &hashes,
                    &lost,
                )
                .unwrap();
                delta::same(&fresh, &held, &snapshot).expect("both withdrawals must build");
                for e in [fresh, held] {
                    let b = e.bgp_routing.as_ref().unwrap();
                    let key =
                        rsim_routing::bgp::RouteKey::unicast("198.51.100.128/25".parse().unwrap());
                    assert!(
                        !b.input
                            .observed
                            .iter()
                            .any(|o| o.device == "n1" && o.key == key)
                    );
                    let result = b.result.as_deref().unwrap().as_ref().unwrap();
                    let selected = result.routes.route("n1", "default", &key);
                    assert!(
                        matches!(selected.as_deref(),Some(rsim_routing::bgp::RouteState::Selected(s))
                        if s.best.next_hop == Some(ip("203.0.113.5"))),
                        "{selected:?}"
                    );
                }
            }
        }
    }
}

#[cfg(feature = "routing-metrics")]
#[test]
fn redistribution_oracle_agrees_on_each_bgp_worker_schedule() {
    for workers in [1, 2, 4] {
        let (_, scheduled) = rsim_routing::bgp::converge::search_metrics::with_workers(
            workers,
            extra_round_and_delayed_cycle_preserve_the_independent_observed_denial,
        );
        assert_eq!(scheduled, workers);
    }
}
