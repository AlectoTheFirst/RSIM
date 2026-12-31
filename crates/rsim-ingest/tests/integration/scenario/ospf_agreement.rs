use super::*;
use rsim_core::RibGuardFlag;
use rsim_ingest::estate;

/// Complete the source LAN, so a return to the client needs a handoff
/// from r1 and a local delivery at the far end of that link.
fn connected(mismatch: bool) -> Vec<Input> {
    let mut devices = triangle::devices(mismatch);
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
