use super::*;
use rsim_core::RibGuardFlag;
use rsim_ingest::estate;

fn mapped_inputs(observed: u32, map: &str) -> Vec<Input> {
    let mut inputs = ospf_inputs(true, Lsdb::DefaultTag(Some(observed)), &[1, 2, 3]);
    for input in &mut inputs {
        let Input::Nxos { name, config, .. } = input else {
            unreachable!()
        };
        if name == "r3" {
            let mut text = std::str::from_utf8(config).unwrap().replace(
                "default-information originate always",
                "default-information originate always route-map ANNOUNCE",
            );
            text.push_str(map);
            *config = text.into_bytes();
        } else if name == "r2" {
            config.extend_from_slice(
                b"feature bgp
route-map TAGGED permit 10
  match tag 42
router bgp 64502
  router-id 192.0.2.2
  address-family ipv4 unicast
    default-information originate
    redistribute ospf 1 route-map TAGGED
",
            );
        }
    }

    inputs
}

#[test]
fn configured_default_attributes_are_independent_of_flooded_observations() {
    use rsim_guard::ospf::Category;

    // NX-OS 10.1 Unicast Routing Guide, OSPFv2 default-information
    // originate: match statements are ignored for this command. Exercise
    // a matching and a nonmatching observed tag and a map with no match.
    for (tag, clause) in [
        (42, "match tag 42"),
        (42, "match tag 999"),
        (7, "match tag 7"),
        (7, "match tag 999"),
        (0, ""),
    ] {
        let map = format!(
            "route-map ANNOUNCE deny 20\nroute-map ANNOUNCE permit 10\n  {clause}\n  set tag 42\n"
        );
        let inputs = mapped_inputs(tag, &map);
        let held = assemble(inputs.clone());
        for device in ["r1", "r2", "r3"] {
            let rows = held.ospf_guard[device]
                .iter()
                .filter(|r| r.lsa_type == LsaType::External)
                .collect::<Vec<_>>();
            let [row] = rows.as_slice() else {
                panic!("{device}: {rows:?}")
            };
            assert_eq!(
                row.collected_spans,
                [SourceSpan::line(format!("{device}/ospf"), 104)]
            );
            assert_eq!(row.built_spans.len(), 2, "{row:?}");
            assert!(row.built_spans.iter().any(|s| s.last_line > s.first_line));
            assert_eq!(
                row.built.as_deref(),
                Some("metric 1; metric_type 2; forwarding none; tag 42")
            );
            assert_eq!(
                row.collected,
                Some(format!(
                    "metric 1; metric_type 2; forwarding none; tag {tag}"
                ))
            );
            if tag == 42 {
                assert_eq!(row.category, Category::Match);
            } else {
                assert_eq!(row.category, Category::Differ);
                assert_eq!(row.fields, ["tag"]);
            }
            assert!(!row.affects_spf());
        }
        let scenario = assemble_scenario(
            inputs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[Layer::parse("ospf-cost r1:Ethernet1/2 25").unwrap()],
        )
        .unwrap();
        for (e, expected) in [(held, vec!["r1", "r3"]), (scenario, vec!["r1", "r2", "r3"])] {
            let route = e
                .bgp_routing
                .as_ref()
                .unwrap()
                .input
                .igp_routes
                .iter()
                .find(|r| r.device == "r2" && r.prefix.len() == 0)
                .unwrap();
            assert_eq!(
                (route.metric, route.tag, route.next_hop),
                (1, Some(42), Some(ip("198.51.100.10")))
            );
            let a = run(&twin(e), "198.18.0.1");
            assert!(
                matches!(a.verdict(),Some(rsim_core::Verdict::Drop(r)) if r.code==rsim_core::ReasonCode::NoRoute),
                "{:?}",
                text(&a)
            );
            let (devices, verdict) = path(&a);
            assert_eq!(devices, expected);
            assert_eq!(verdict, VerdictKind::Drop);
        }
    }
}

#[test]
fn a_mapped_default_distinguishes_denial_metric_changes_and_borrowed_attributes() {
    use rsim_guard::ospf::Category;
    for (map, category, expected) in [
        (
            "route-map ANNOUNCE deny 10\nroute-map ANNOUNCE permit 20\n",
            Category::OnlyCollected,
            None,
        ),
        (
            "route-map ANNOUNCE permit 10\n  set metric 35\n  set metric-type type-1\n  set tag 7\n",
            Category::Differ,
            Some("metric 35; metric_type 1; forwarding none; tag 7"),
        ),
        (
            "",
            Category::NotComputed,
            Some("metric 1; metric_type 2; forwarding none; tag 7"),
        ),
    ] {
        let e = assemble(mapped_inputs(7, map));
        for device in ["r1", "r2", "r3"] {
            let row = e.ospf_guard[device]
                .iter()
                .find(|r| r.lsa_type == LsaType::External)
                .unwrap();
            assert_eq!(row.category, category, "{row:?}");
            assert_eq!(row.built.as_deref(), expected, "{row:?}");
            if category == Category::NotComputed {
                assert!(row.reason.as_deref().unwrap().contains("observed LSA"));
                assert!(row.built_spans.contains(&SourceSpan::line("r3/ospf", 104)));
            }
        }
    }
}

#[test]
fn disputed_default_tags_reach_redistribution_without_inventing_a_third_tag() {
    use rsim_routing::bgp::{IgpSource, RouteKey, RouteState};
    let prefix = "0.0.0.0/0".parse::<Prefix>().unwrap();
    for (first, second) in [(7, 42), (42, 7)] {
        for values in ["7 42", "8 43", "42", "7 42"] {
            let mut inputs = mapped_inputs(first, "");
            for input in &mut inputs {
                let Input::Nxos {
                    name,
                    config,
                    collected,
                    ..
                } = input
                else {
                    unreachable!()
                };
                if name == "r2" {
                    *config = std::str::from_utf8(config)
                        .unwrap()
                        .replace("match tag 42", &format!("match tag {values}"))
                        .into_bytes();
                } else if name == "r3" {
                    let db = &mut collected.ospf.as_mut().unwrap().databases[0];
                    let mut other = db
                        .iter_lsas()
                        .find(|l| l.lsa_type == LsaType::External)
                        .unwrap()
                        .clone();
                    other.span = SourceSpan::line("r3/ospf", 105);
                    let Body::External { tag, .. } = &mut other.body else {
                        unreachable!()
                    };
                    *tag = Some(second);
                    db.insert(other);
                }
            }
            let e = assemble(inputs);
            let bgp = e.bgp_routing.as_ref().unwrap();
            let route = bgp
                .input
                .igp_routes
                .iter()
                .find(|r| r.device == "r2" && r.prefix == prefix)
                .unwrap();
            assert!(
                matches!(&route.source, IgpSource::OspfTags { tags, .. } if tags.as_ref() == [7, 42]),
                "{route:?}"
            );
            assert_eq!(
                (route.metric, route.tag, route.next_hop),
                (1, None, Some(ip("198.51.100.10")))
            );
            for line in [104, 105] {
                assert!(
                    route.spans.contains(&SourceSpan::line("r3/ospf", line)),
                    "{route:?}"
                );
            }
            assert_eq!(route.unknown, None);
            assert!(
                bgp.installed
                    .get(&("r2".into(), "default".into()))
                    .is_none_or(|installed| !installed.routes.contains_key(&prefix)
                        && !installed.unknown.contains(&prefix)),
                "{:?}",
                bgp.installed
            );
            let result = bgp.result.as_deref().unwrap().as_ref().unwrap();
            let state = result
                .routes
                .route("r2", "default", &RouteKey::unicast(prefix));
            match values {
                "7 42" => assert!(
                    matches!(state.as_deref(), Some(RouteState::Selected(s)) if s.best.tag_choices() == Some([7,42].as_slice())),
                    "{state:?}"
                ),
                "8 43" => assert!(state.is_none(), "{state:?}"),
                "42" => assert!(
                    matches!(state.as_deref(), Some(RouteState::Unknown(u)) if u.details.iter().any(|d| d.contains("tags 7 and 42"))),
                    "{state:?}"
                ),
                _ => unreachable!(),
            }
            // Neither refusing nor exporting the default creates another
            // exit at r2. Its OSPF gateway remains r3 in both assignments.
            let t = twin(e);
            let answer = run_from(&t, "r2", "203.0.113.74", "198.18.0.1");
            let (devices, verdict) = path(&answer);
            assert_eq!(devices, ["r2", "r3"], "{:#?}", text(&answer));
            assert_eq!(verdict, VerdictKind::Drop);
            assert!(step(&answer, "r2/route").contains("198.51.100.10 on Ethernet1/2"));
            assert_eq!(
                answer
                    .branches()
                    .next()
                    .unwrap()
                    .steps
                    .last()
                    .unwrap()
                    .reason
                    .code,
                rsim_core::ReasonCode::NoRoute
            );
            let control = run_from(&t, "r2", "203.0.113.74", "203.0.113.1");
            let (devices, verdict) = path(&control);
            assert_eq!(devices, ["r2", "r1"]);
            assert_eq!(verdict, VerdictKind::Deliver);
        }
    }
}

#[test]
fn an_observed_tag_on_a_mapped_default_controls_import_across_a_cost_change() {
    use rsim_routing::bgp::{RouteKey, RouteState};

    let prefix = "0.0.0.0/0".parse::<Prefix>().unwrap();
    let raise = Layer::parse("ospf-cost r1:Ethernet1/2 25").unwrap();
    let restore = Layer::parse("ospf-cost r1:Ethernet1/2 10").unwrap();
    for tag in [42, 7, 0, 42] {
        let inputs = mapped_inputs(
            tag,
            &format!("route-map ANNOUNCE permit 10\n  set tag {tag}\n"),
        );

        let base = assemble(inputs.clone());
        assert_eq!(guard_rows(&base).len(), 15);
        assert!(all_match(&base), "{:?}", guard_rows(&base));
        for device in ["r1", "r2", "r3"] {
            let row = base.ospf_guard[device]
                .iter()
                .find(|r| r.lsa_type == LsaType::External)
                .unwrap();
            assert_eq!(
                row.built,
                Some(format!(
                    "metric 1; metric_type 2; forwarding none; tag {tag}"
                ))
            );
            assert_eq!(row.built, row.collected);
            assert_eq!(
                row.collected_spans,
                [SourceSpan::line(format!("{device}/ospf"), 104)]
            );
        }

        // The ASBR has no exit. The two paths to it cost 10 and 20.
        // Raising only r1's direct cost leaves r2's gateway unchanged.
        let check = |e: Estate, expected: &[&str]| {
            let bgp = e.bgp_routing.as_ref().unwrap();
            let route = bgp
                .input
                .igp_routes
                .iter()
                .find(|r| r.device == "r2" && r.vrf == "default" && r.prefix == prefix)
                .unwrap();
            assert_eq!(
                (route.metric, route.tag, route.next_hop),
                (1, Some(tag), Some(ip("198.51.100.10")))
            );
            let result = bgp.result.as_deref().unwrap().as_ref().unwrap();
            let state = result
                .routes
                .route("r2", "default", &RouteKey::unicast(prefix));
            if tag == 42 {
                assert!(
                    matches!(state.as_deref(), Some(RouteState::Selected(s)) if s.best.tag == Some(tag)),
                    "{state:?}"
                );
            } else {
                assert!(state.is_none(), "{state:?}");
            }
            let answer = run(&twin(e), "198.18.0.1");
            let (devices, verdict) = path(&answer);
            assert_eq!(devices, expected, "{:#?}", text(&answer));
            assert_eq!(verdict, VerdictKind::Drop);
            assert_eq!(
                answer
                    .branches()
                    .next()
                    .unwrap()
                    .steps
                    .last()
                    .unwrap()
                    .reason
                    .code,
                rsim_core::ReasonCode::NoRoute
            );
        };
        check(base, &["r1", "r3"]);
        for (layers, expected) in [
            (vec![raise.clone()], vec!["r1", "r2", "r3"]),
            (vec![raise.clone(), restore.clone()], vec!["r1", "r3"]),
        ] {
            let e = assemble_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &layers)
                .unwrap();
            check(e, &expected);
        }
    }
}

/// Complete the source LAN, so a return to the client needs a handoff
/// from r1 and a local delivery at the far end of that link.
fn connected(mismatch: bool) -> Vec<Input> {
    with_sender(triangle::devices(mismatch))
}

fn with_sender(mut devices: Vec<triangle::Device>) -> Vec<Input> {
    let r1 = devices.iter_mut().find(|d| d.name == "r1").unwrap();
    let mac = r1
        .arp
        .iter()
        .find(|row| row.1 == "203.0.113.10")
        .unwrap()
        .2
        .clone();
    let mut lldp: serde_json::Value = serde_json::from_str(&r1.lldp).unwrap();
    lldp["TABLE_nbor_detail"]["ROW_nbor_detail"].as_array_mut().unwrap().push(
        serde_json::json!({"l_port_id":"Eth1/3", "sys_name":"sender", "chassis_id":"0000.5e00.53a0",
                           "port_id":"Ethernet1/1", "ttl":120}),
    );
    r1.lldp = lldp.to_string();
    let port = "Ethernet1/1";
    devices.push(triangle::Device {
        name: "sender".into(),
        config: format!("hostname sender\ninterface {port}\n  no switchport\n  ip address 203.0.113.10/26\n  no shutdown\nip route 0.0.0.0/0 203.0.113.1\n"),
        lldp: serde_json::json!({"TABLE_nbor_detail":{"ROW_nbor_detail":[
            {"l_port_id":"Eth1/1", "sys_name":"r1", "chassis_id":"0000.5e00.5310",
             "port_id":"Ethernet1/3", "ttl":120}
        ]}}).to_string(),
        links: vec![(port.into(), mac)],
        arp: vec![(port.into(),"203.0.113.1".into(),triangle::mac(1,3))],
        routes: vec![
            ("203.0.113.0/26".into(),"direct".into(),None,Some(port.into())),
            ("203.0.113.10/32".into(),"local".into(),None,Some(port.into())),
            ("0.0.0.0/0".into(),"static".into(),Some("203.0.113.1".into()),Some(port.into())),
        ],
    });
    inputs_of(devices)
}

fn query(t: &Twin, dst: &str) -> Answer {
    let h = Header::request(ip("203.0.113.10"), ip(dst), PROTO_TCP)
        .with_src_port(45678)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h).with_ingress("r1", "Ethernet1/3"))
        .unwrap()
}

fn delivered(a: &Answer, devices: &[&str], back: &[&str]) {
    let (forward, verdict) = path(a);
    assert_eq!(verdict, VerdictKind::Deliver, "{:#?}", text(a));
    assert_eq!(forward, devices);
    delta::assert_reply_coverage(a);
    let reply = a.reply_of(0).expect("a reply to the one delivery");
    let (reverse, verdict) = path(reply);
    assert_eq!(verdict, VerdictKind::Deliver, "{:#?}", text(reply));
    assert_eq!(reverse, back);
    let rb = reply.branches().next().unwrap();
    assert_eq!(
        rb.packets.single_address(rsim_core::AddrField::Dst),
        Some(ip("203.0.113.10"))
    );
    assert_eq!(last_reason(reply), "to sender");
}

const DEST: &str = "203.0.113.65";
const RAISE: &str = "ospf-cost r1:Ethernet1/1 21";

#[test]
fn raising_an_unused_exit_preserves_both_the_observed_path_and_the_base_disagreement() {
    // At r1 the original costs are 10+10 via r2 and 10+10+10 via r3.
    // The RIB instead takes r3. With the new cost the first is 31 and
    // the second is still 30. The cost at the r2 end stays at 10.
    let inputs = connected(true);
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let original = assemble(inputs.clone());
    let row = original.guard["r1"]
        .iter()
        .find(|r| r.prefix.contains(ip(DEST)))
        .unwrap();
    assert_eq!(row.category, rsim_guard::Category::Differ, "{row:?}");
    assert_eq!(row.fields, ["next_hops"]);
    let pin = twin(original);
    let old = query(&pin, DEST);
    let check = |a: &Answer| delivered(a, &["r1", "r3", "r2"], &["r2", "r1", "sender"]);
    check(&old);
    let base = estate::assemble_base(inputs.clone(), &sessions, &pin).unwrap();
    let change = Layer::parse(RAISE).unwrap();
    for layers in [
        vec![change.clone()],
        vec![change, Layer::parse("ospf-cost r1:Ethernet1/1 10").unwrap()],
    ] {
        let fresh = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &pin, inputs.clone(), &sessions, &hashes, &layers)
                .unwrap();
        let reused = delta::same(&fresh, &held, &pin).unwrap();
        let built = twin(fresh);
        let a = query(&built, DEST);
        delta::same_path(&a, &query(&reused, DEST));
        check(&a);
        let b = a.branches().next().unwrap();
        let route = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/route")
            .unwrap();
        assert_eq!(route.rib_guard, RibGuardFlag::DiffersFromCollected);
        assert!(route.reason.detail.contains("198.51.100.6 on Ethernet1/2"));
        assert!(
            route
                .provenance
                .contains(&row_span("r1", "routes", "b1", 6))
        );
        assert!(route.provenance.iter().any(|p| &*p.file == "r1/config"));
        assert!(names_layer(&a, "layer 1: ospf-cost r1:Ethernet1/1 21"));
        if layers.len() == 1 {
            assert!(route.provenance.iter().any(|p| &*p.file == "r2/config"));
        } else {
            assert!(names_layer(&a, "layer 2: ospf-cost r1:Ethernet1/1 10"));
        }
        let other = query(&built, "203.0.113.129");
        delta::same_path(&other, &query(&reused, "203.0.113.129"));
        delivered(&other, &["r1", "r3"], &["r3", "r1", "sender"]);
    }
    delta::same_path(&old, &query(&pin, DEST));
    // A separate snapshot with the new cost and a complete matching RIB.
    let mut after = connected(true);
    let Input::Nxos {
        name,
        config,
        collected,
        ..
    } = &mut after[0]
    else {
        panic!()
    };
    assert_eq!(name, "r1");
    *config = std::str::from_utf8(config)
        .unwrap()
        .replacen("ip ospf cost 10", "ip ospf cost 21", 1)
        .into_bytes();
    collected.routes.retain(|route| {
        let prefix: Prefix = route.prefix.value().unwrap();
        !prefix.contains(ip("198.51.100.10")) || route.interface.as_deref() != Some("Ethernet1/1")
    });
    let independent = assemble(after);
    assert_eq!(
        independent.guard["r1"]
            .iter()
            .find(|r| r.prefix.contains(ip(DEST)))
            .unwrap()
            .category,
        rsim_guard::Category::Match
    );
    check(&query(&twin(independent), DEST));
}

#[test]
fn a_conflicting_first_hop_can_still_determine_the_verdict() {
    // At 19 the computed next hop is r2. At 20 SPF includes both
    // gateways. The observed RIB used r3 alone. Only r3 denies TCP.
    let filtered = |mismatch| {
        let mut inputs = connected(mismatch);
        let Input::Nxos { name, config, .. } = &mut inputs[2] else {
            panic!()
        };
        assert_eq!(name, "r3");
        let mut text = std::str::from_utf8(config).unwrap().replace(
            "interface Ethernet1/1\n",
            "interface Ethernet1/1\n  ip access-group BLOCK in\n",
        );
        text.push_str("ip access-list BLOCK\n  10 deny tcp any any\n  20 permit ip any any\n");
        *config = text.into_bytes();
        inputs
    };
    let direct = query(&twin(assemble(filtered(false))), DEST);
    delivered(&direct, &["r1", "r2"], &["r2", "r1", "sender"]);
    let denied = |a: &Answer| {
        let (forward, kind) = path(a);
        assert_eq!(kind, VerdictKind::Drop, "{:#?}", text(a));
        assert_eq!(forward, ["r1", "r3"]);
        assert!(last_reason(a).contains("BLOCK"));
        assert!(a.reply_of(0).is_none());
    };
    denied(&query(&twin(assemble(filtered(true))), DEST));
    let after = |cost| {
        let layer = Layer::parse(&format!("ospf-cost r1:Ethernet1/1 {cost}")).unwrap();
        let t = twin(
            assemble_scenario(filtered(true), &BTreeMap::new(), &BTreeMap::new(), &[layer])
                .unwrap(),
        );
        query(&t, DEST)
    };
    for cost in [19, 20] {
        let a = after(cost);
        assert_eq!(path(&a).1, VerdictKind::Unknown, "{:#?}", text(&a));
        assert!(last_reason(&a).contains(GUARD_MISMATCH));
        assert!(a.reply_of(0).is_none());
    }
    denied(&after(21));
}

#[test]
fn an_increase_at_the_opposite_root_can_preserve_a_different_gateway() {
    let mut devices = triangle::devices(false);
    let r2 = devices.iter_mut().find(|d| d.name == "r2").unwrap();
    let row = r2
        .routes
        .iter_mut()
        .find(|r| r.0 == "203.0.113.0/26")
        .unwrap();
    assert_eq!(row.2.as_deref(), Some("198.51.100.1"));
    row.2 = Some("198.51.100.10".into());
    row.3 = Some("Ethernet1/2".into());
    let layer = Layer::parse("ospf-cost r2:Ethernet1/1 25").unwrap();
    let t = twin(
        assemble_scenario(
            inputs_of(devices),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[layer],
        )
        .unwrap(),
    );
    let answer = run_from(&t, "r2", "203.0.113.74", "203.0.113.1");
    let (forward, result) = path(&answer);
    assert_eq!(result, VerdictKind::Deliver, "{:#?}", text(&answer));
    assert_eq!(forward, ["r2", "r3", "r1"]);
    assert!(step(&answer, "r2/route").contains("198.51.100.10 on Ethernet1/2"));
}

#[test]
fn the_unused_cable_can_be_cut_at_either_end_with_a_disputed_base_route() {
    // Cutting the link also removes the directed edge back to r1.
    // The request retains its gateway. The reply now needs r3.
    for endpoint in ["r1:Ethernet1/1", "r2:Ethernet1/1"] {
        let t = twin(
            assemble_scenario(
                connected(true),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers(&[endpoint]),
            )
            .unwrap(),
        );
        let a = query(&t, DEST);
        delivered(&a, &["r1", "r3", "r2"], &["r2", "r3", "r1", "sender"]);
        let branch = a.branches().next().unwrap();
        let route = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/route")
            .unwrap();
        assert_eq!(route.rib_guard, RibGuardFlag::DiffersFromCollected);
        assert!(
            route
                .provenance
                .contains(&row_span("r1", "routes", "b1", 6))
        );
        assert!(
            route
                .provenance
                .iter()
                .any(|span| &*span.file == "r2/config" && span.first_line == 3)
        );
        assert!(names_layer(&a, &format!("layer 1: link-down {endpoint}")));
        let other = query(&t, "203.0.113.129");
        delivered(&other, &["r1", "r3"], &["r3", "r1", "sender"]);
    }
    let cut = |mismatch| {
        twin(
            assemble_scenario(
                connected(mismatch),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers(&["r1:Ethernet1/2"]),
            )
            .unwrap(),
        )
    };
    // If the original r1-r2 adjacency is absent in reality, losing
    // r1-r3 strands r1. The modelled adjacency permits direct delivery.
    let a = query(&cut(true), DEST);
    assert_eq!(path(&a).1, VerdictKind::Unknown);
    assert!(last_reason(&a).contains(GUARD_MISMATCH));
    assert!(a.reply_of(0).is_none());
    delivered(
        &query(&cut(false), DEST),
        &["r1", "r2"],
        &["r2", "r1", "sender"],
    );
    delivered(
        &query(&twin(assemble(connected(true))), DEST),
        &["r1", "r3", "r2"],
        &["r2", "r1", "sender"],
    );
}

/// A second routed cable on Ethernet1/4 at both ends. Its cost 25
/// exceeds both the direct cost 10 and the two-hop cost 20 via r3.
fn parallel() -> Vec<Input> {
    let mut devices = triangle::devices(true);
    for (n, peer) in [(1, 2), (2, 1)] {
        let d = &mut devices[n - 1];
        let port = "Ethernet1/4";
        let ip = |id: usize| format!("198.51.100.{}", 12 + id);
        d.config.push_str(&format!(
            "interface {port}\n  no switchport\n  ip address {}/30\n  ip ospf network point-to-point\n  ip ospf cost 25\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\n",
            ip(n)
        ));
        d.links.push((port.into(), triangle::mac(n, 4)));
        d.arp.push((port.into(), ip(peer), triangle::mac(peer, 4)));
        let mut lldp: serde_json::Value = serde_json::from_str(&d.lldp).unwrap();
        lldp["TABLE_nbor_detail"]["ROW_nbor_detail"]
            .as_array_mut()
            .unwrap()
            .push(
                serde_json::json!({"l_port_id":"Eth1/4", "sys_name":format!("r{peer}"),
                "chassis_id":format!("0000.5e00.53{peer}0"), "port_id":port, "ttl":120}),
            );
        d.lldp = lldp.to_string();
        d.routes.push((
            "198.51.100.12/30".into(),
            "direct".into(),
            None,
            Some(port.into()),
        ));
        d.routes.push((
            format!("{}/32", ip(n)),
            "local".into(),
            None,
            Some(port.into()),
        ));
    }
    for (via, port) in [
        ("198.51.100.5", "Ethernet1/1"),
        ("198.51.100.9", "Ethernet1/2"),
    ] {
        devices[2].routes.push((
            "198.51.100.12/30".into(),
            "ospf-1".into(),
            Some(via.into()),
            Some(port.into()),
        ));
    }
    with_sender(devices)
}

/// Independent observation with only the r1-r3 and r3-r2 links.
fn observed_after_cut() -> Twin {
    let mut devices = triangle::devices(true);
    for d in &mut devices {
        d.routes.retain(|route| route.0 != "198.51.100.0/30");
        if d.name == "r3" {
            continue;
        }
        let start = d.config.find("interface Ethernet1/1\n").unwrap();
        let end = d.config.find("interface Ethernet1/2\n").unwrap();
        d.config.replace_range(start..end, "");
        d.links.retain(|(port, _)| port != "Ethernet1/1");
        d.arp.retain(|(port, _, _)| port != "Ethernet1/1");
        let mut lldp: serde_json::Value = serde_json::from_str(&d.lldp).unwrap();
        lldp["TABLE_nbor_detail"]["ROW_nbor_detail"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["l_port_id"] != "Eth1/1");
        d.lldp = lldp.to_string();
        d.routes
            .retain(|route| route.3.as_deref() != Some("Ethernet1/1"));
        if d.name == "r2" {
            d.routes.push((
                "203.0.113.0/26".into(),
                "ospf-1".into(),
                Some("198.51.100.10".into()),
                Some("Ethernet1/2".into()),
            ));
        }
    }
    let estate = assemble(with_sender(devices));
    for (device, destination) in [("r1", DEST), ("r2", "203.0.113.10")] {
        let row = estate.guard[device]
            .iter()
            .find(|r| r.prefix.contains(ip(destination)))
            .unwrap();
        assert_eq!(row.category, rsim_guard::Category::Match, "{row:?}");
    }
    twin(estate)
}

fn check_cut(t: &Twin, expected_layers: &[&str]) {
    let answer = query(t, DEST);
    delivered(&answer, &["r1", "r3", "r2"], &["r2", "r3", "r1", "sender"]);
    for (a, function) in [
        (&answer, "r1/route"),
        (answer.reply_of(0).unwrap(), "r2/route"),
    ] {
        let branch = a.branches().next().unwrap();
        let route = branch
            .steps
            .iter()
            .find(|step| step.function.as_str() == function)
            .unwrap();
        let labels: std::collections::BTreeSet<_> = route
            .provenance
            .iter()
            .map(|s| s.file.as_ref())
            .filter(|file| file.starts_with("layer "))
            .collect();
        assert_eq!(
            labels,
            expected_layers
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            "{:#?}",
            text(a)
        );
        if function == "r1/route" {
            assert_eq!(route.rib_guard, RibGuardFlag::DiffersFromCollected);
            assert!(route.reason.detail.contains("198.51.100.6 on Ethernet1/2"));
            assert!(
                route
                    .provenance
                    .contains(&row_span("r1", "routes", "b1", 6))
            );
        }
    }
    let other = query(t, "203.0.113.129");
    delivered(&other, &["r1", "r3"], &["r3", "r1", "sender"]);
}

#[test]
fn the_selector_keeps_the_disputed_exit_and_its_original_label_in_both_directions() {
    let build = |text| {
        let layer = Layer::parse(text).unwrap();
        twin(
            assemble_scenario(
                connected(true),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &[layer],
            )
            .unwrap(),
        )
    };
    for selector in ["fail-selector links r1,r2", "fail-selector links r2,r1"] {
        // The layer parser orders the device pair. Neither route should
        // cite a generated link-down instead of the operator's selector.
        check_cut(&build(selector), &["layer 1: fail-selector links r1,r2"]);
    }
    let named = estate::assemble_scenario_as(
        connected(true),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[Layer::parse("fail-selector links r2,r1").unwrap()],
        &["wan-cut".into()],
    )
    .unwrap();
    check_cut(&twin(named), &["layer wan-cut: fail-selector links r1,r2"]);
    // Cutting the observed exit cannot prove the previously unused
    // adjacency is up. With a matching observation the direct path works.
    let other = "fail-selector links r1,r3";
    let a = query(&build(other), DEST);
    assert_eq!(path(&a).1, VerdictKind::Unknown);
    assert!(last_reason(&a).contains(GUARD_MISMATCH));
    assert!(a.reply_of(0).is_none());
    assert!(names_layer(&a, "layer 1: fail-selector links r1,r3"));
    let matched = twin(
        assemble_scenario(
            connected(false),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[Layer::parse(other).unwrap()],
        )
        .unwrap(),
    );
    delivered(
        &query(&matched, DEST),
        &["r1", "r2"],
        &["r2", "r1", "sender"],
    );
}

#[test]
fn a_selector_removes_every_parallel_cable_and_preserves_the_surviving_gateway() {
    let base = parallel();
    let pin = twin(assemble(base.clone()));
    let old = query(&pin, DEST);
    delivered(&old, &["r1", "r3", "r2"], &["r2", "r1", "sender"]);
    let after = |layers: &[Layer]| {
        twin(assemble_scenario(base.clone(), &BTreeMap::new(), &BTreeMap::new(), layers).unwrap())
    };
    let first = Layer::parse("link-down r1:Ethernet1/1").unwrap();
    let second = Layer::parse("link-down r2:Ethernet1/4").unwrap();
    let single = after(std::slice::from_ref(&first));
    check_cut(&single, &["layer 1: link-down r1:Ethernet1/1"]);
    // The second cable still carries its connected subnet after one loss.
    let far = query(&single, "198.51.100.14");
    delivered(&far, &["r1", "r2"], &["r2", "r3", "r1", "sender"]);
    assert!(step(&far, "r1/route").contains("Ethernet1/4"));
    let observed = observed_after_cut();
    delivered(
        &query(&observed, DEST),
        &["r1", "r3", "r2"],
        &["r2", "r3", "r1", "sender"],
    );
    let pair = after(&[first, second]);
    check_cut(
        &pair,
        &[
            "layer 1: link-down r1:Ethernet1/1",
            "layer 2: link-down r2:Ethernet1/4",
        ],
    );
    for selector in ["fail-selector links r1,r2", "fail-selector links r2,r1"] {
        let t = after(&[Layer::parse(selector).unwrap()]);
        check_cut(&t, &["layer 1: fail-selector links r1,r2"]);
        let route = step(&query(&t, DEST), "r1/route");
        for device in ["r1", "r2"] {
            for line in [3, 25] {
                assert!(
                    route.contains(&format!("{device}/config:{line}-")),
                    "{route}"
                );
            }
        }
        for destination in ["198.51.100.2", "198.51.100.14"] {
            let removed = query(&t, destination);
            assert_eq!(
                path(&removed),
                (vec!["r1".to_string()], VerdictKind::Drop),
                "{:#?}",
                text(&removed)
            );
            assert!(removed.reply_of(0).is_none());
            assert_eq!(
                last_reason(&removed),
                last_reason(&query(&observed, destination))
            );
            assert_eq!(
                last_reason(&removed),
                last_reason(&query(&pair, destination))
            );
        }
    }
    delta::same_path(&old, &query(&pin, DEST));
    delta::same_path(&old, &query(&after(&[]), DEST));
}
