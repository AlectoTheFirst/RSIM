//! The lowering of a Proxmox VE node on the synthetic sections in
//! `fixtures/pve/`: the node `pve1` with the bridge `vmbr0`, which is not
//! VLAN-aware, the VLAN-aware bridge `vmbr1` and the Open vSwitch bridge
//! `vmbr2`, and the guests of each case.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{BridgeDomainId, Destination, FunctionId, Header, PROTO_TCP, Verdict, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_functions::{HostPort, PortIngress, PortState};
use rsim_ingest::estate::{Input, assemble};
use rsim_ingest::pve;

const DEV: &str = "pve-lab";
const N: &str = "pve-lab/node/pve1";

fn sections() -> BTreeMap<String, (Vec<u8>, String)> {
    pve::SECTIONS
        .iter()
        .map(|s| {
            let path = format!("{}/tests/fixtures/pve/{s}.json", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(&path).expect("the fixture is readable");
            (s.to_string(), (bytes, format!("{DEV}/{s}")))
        })
        .collect()
}

fn lowered() -> pve::Lowered {
    let p = rsim_ingest::velocloud::Parsed::new(&sections());
    pve::lower(&pve::read(DEV, &p), &pve::profile())
}

fn function<'a, T: 'static>(low: &'a pve::Lowered, id: &str) -> &'a T {
    let f = low
        .functions
        .iter()
        .find(|f| f.id().as_str() == id)
        .unwrap_or_else(|| panic!("no function {id}"));
    (f.as_ref() as &dyn std::any::Any)
        .downcast_ref::<T>()
        .unwrap_or_else(|| panic!("{id} has another type"))
}

fn twin() -> Twin {
    assemble(vec![Input::Pve {
        name: DEV.into(),
        sections: sections(),
    }])
    .builder
    .build()
    .expect("the twin builds")
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, src: &str, dst: &str) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h).without_reply())
        .expect("the query runs")
}

fn last_step(a: &Answer) -> (String, String) {
    let b = &a.branches().next().unwrap();
    let s = b.steps.last().expect("a step");
    (s.function.to_string(), s.reason.detail.clone())
}

fn bd(name: &str) -> BridgeDomainId {
    BridgeDomainId::new(format!("{DEV}/pve1/{name}"))
}

#[test]
fn an_unread_guest_firewall_option_stops_the_frame_at_the_guest_port() {
    for (value, unknown) in [
        (serde_json::json!("bad"), true),
        (serde_json::json!(0), false),
    ] {
        let mut sections = sections();
        let (bytes, _) = sections.get_mut("firewall").unwrap();
        let mut fw: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        fw["guests"]["110"]["options"]["enable"] = value;
        *bytes = serde_json::to_vec(&fw).unwrap();
        let parsed = rsim_ingest::velocloud::Parsed::new(&sections);
        let span = parsed
            .root("firewall")
            .unwrap()
            .get("guests")
            .unwrap()
            .get("110")
            .unwrap()
            .get("options")
            .unwrap()
            .get("enable")
            .unwrap()
            .span();
        let t = assemble(vec![Input::Pve {
            name: DEV.into(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        let a = run(&t, "198.51.100.141", "198.51.100.151");
        if unknown {
            assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Unknown));
            let (id, reason) = last_step(&a);
            assert_eq!(id, format!("{N}/tap110i0/check"));
            assert!(
                reason.contains("enable") && reason.contains("110"),
                "{reason}"
            );
            assert!(
                a.branches()
                    .next()
                    .unwrap()
                    .steps
                    .last()
                    .unwrap()
                    .provenance
                    .contains(&span)
            );
        } else {
            assert!(matches!(a.verdict(), Some(Verdict::Deliver(_))));
        }
        assert!(matches!(
            run(&t, "198.51.100.141", "198.51.100.142").verdict(),
            Some(Verdict::Deliver(_))
        ));
    }
}

#[test]
fn firewall_defaults_require_an_options_object() {
    use serde_json::{Value, json};

    for (options, active, protected, expected) in [
        (Some(Value::Null), true, true, VerdictKind::Unknown),
        (None, true, true, VerdictKind::Unknown),
        (Some(json!([])), true, true, VerdictKind::Unknown),
        (
            Some(json!({"gap":"unavailable"})),
            true,
            true,
            VerdictKind::Unknown,
        ),
        (
            Some(json!({"enable":null})),
            true,
            true,
            VerdictKind::Unknown,
        ),
        (Some(json!({})), true, true, VerdictKind::Deliver),
        (Some(json!({"enable":0})), true, true, VerdictKind::Deliver),
        (Some(Value::Null), false, true, VerdictKind::Deliver),
        (Some(Value::Null), true, false, VerdictKind::Deliver),
    ] {
        let mut sections = sections();
        let (bytes, _) = sections.get_mut("firewall").unwrap();
        let mut fw: Value = serde_json::from_slice(bytes).unwrap();
        fw["cluster"]["options"]["enable"] = json!(active);
        fw["guests"]["110"] = options.map_or(json!({}), |v| json!({"options":v}));
        *bytes = serde_json::to_vec_pretty(&fw).unwrap();
        if !protected {
            let (bytes, _) = sections.get_mut("guest_config").unwrap();
            let mut cfg: Value = serde_json::from_slice(bytes).unwrap();
            cfg["110"]["config"]["net0"] = json!("virtio=00:00:5E:00:53:EB,bridge=vmbr0");
            *bytes = serde_json::to_vec(&cfg).unwrap();
        }
        let t = assemble(vec![Input::Pve {
            name: DEV.into(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        for (src, dst) in [
            ("198.51.100.141", "198.51.100.151"),
            ("198.51.100.151", "198.51.100.141"),
        ] {
            let a = run(&t, src, dst);
            assert_eq!(a.verdict().map(Verdict::kind), Some(expected));
            if expected == VerdictKind::Unknown {
                assert_eq!(last_step(&a).0, format!("{N}/tap110i0/check"));
                let branch = a.branches().next().unwrap();
                assert!(
                    branch
                        .steps
                        .last()
                        .unwrap()
                        .provenance
                        .iter()
                        .any(|s| s.file.ends_with("/firewall"))
                );
            }
        }
        assert_eq!(
            run(&t, "198.51.100.141", "198.51.100.142")
                .verdict()
                .map(Verdict::kind),
            Some(VerdictKind::Deliver)
        );
    }
}

#[test]
fn invalid_bridge_vids_leave_tagged_membership_unknown_in_both_directions() {
    use rsim_core::Outcome;
    use serde_json::{Value, json};

    for (list, expected) in [
        (Some("10,bad"), Outcome::Unknown),
        (Some("10"), Outcome::Drop),
        (
            Some("110"),
            Outcome::Deliver(Destination::Endpoint("access-107-net0".into())),
        ),
        (
            None,
            Outcome::Deliver(Destination::Endpoint("access-107-net0".into())),
        ),
    ] {
        let mut sections = sections();
        let (bytes, _) = sections.get_mut("network").unwrap();
        let mut network: Value = serde_json::from_slice(bytes).unwrap();
        let bridge = &mut network["pve1"][3];
        if let Some(value) = list {
            bridge["bridge_vids"] = json!(value);
        } else {
            bridge.as_object_mut().unwrap().remove("bridge_vids");
        }
        *bytes = serde_json::to_vec_pretty(&network).unwrap();
        let (bytes, _) = sections.get_mut("guest_config").unwrap();
        let mut cfg: Value = serde_json::from_slice(bytes).unwrap();
        cfg["106"]["config"]["net0"] = json!("virtio=00:00:5E:00:53:E7,bridge=vmbr1");
        cfg["107"]["config"]["net0"] = json!("virtio=00:00:5E:00:53:E8,bridge=vmbr1,tag=110");
        *bytes = serde_json::to_vec(&cfg).unwrap();
        let t = assemble(vec![Input::Pve {
            name: DEV.into(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        let walk = |start: &str, dst: &str, mac: &str, tagged: bool| {
            let mut out = bridge_frame(&t, start, dst, mac, tagged.then_some(110));
            if start == "tap107i0" && list == Some("10,bad") {
                assert_eq!(out.len(), 2, "{out:?}");
                let idx = out
                    .iter()
                    .position(|(o, r, id)| {
                        *o == Outcome::Unknown
                            && id == &format!("{N}/nic1/vids")
                            && r.contains("bridge_vids")
                    })
                    .unwrap_or_else(|| panic!("{list:?} {start} {out:?}"));
                out.remove(idx);
                assert_eq!(out[0].2, format!("{N}/tap106i0/vids"));
            }
            assert_eq!(out.len(), 1, "{list:?} {start} {out:?}");
            let (outcome, reason, _) = out.pop().unwrap();
            if outcome == Outcome::Unknown {
                assert!(reason.contains("bridge_vids"), "{reason}");
            }
            outcome
        };
        for port in ["nic1", "tap106i0"] {
            assert_eq!(
                walk(port, "198.51.100.148", "00:00:5e:00:53:e8", true),
                expected
            );
        }
        let reverse = walk("tap107i0", "198.51.100.147", "00:00:5e:00:53:e7", false);
        if matches!(expected, Outcome::Deliver(_)) {
            assert_eq!(
                reverse,
                Outcome::Deliver(Destination::Endpoint("trunk-106-net0".into()))
            );
        } else {
            assert_eq!(reverse, expected);
        }
        assert_eq!(
            walk("nic1", "198.51.100.147", "00:00:5e:00:53:e7", false),
            Outcome::Deliver(Destination::Endpoint("trunk-106-net0".into()))
        );
    }
}

#[test]
fn a_port_that_a_firewall_an_ovs_bridge_or_a_vnet_can_change_is_not_lowered() {
    let low = lowered();
    for (port, reason) in [
        ("tap108i0", "bridge vmbr2 of type OVSBridge not lowered"),
        ("tap109i0", "SDN VNet vnet1 not lowered"),
        ("tap110i0", "firewall of guest 110 not lowered"),
        (
            "tap111i0",
            "firewall of guest 111 not collected: HTTP 403: Permission check failed",
        ),
    ] {
        let f: &HostPort = function(&low, &format!("{N}/{port}/check"));
        assert_eq!(f.state, PortState::NotLowered(reason.into()), "{port}");
        assert_eq!(f.next, None);
    }
    let t = twin();
    let a = run(&t, "198.51.100.141", "198.51.100.151");
    assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Unknown));
    assert_eq!(
        last_step(&a),
        (
            format!("{N}/tap110i0/check"),
            "firewall of guest 110 not lowered".to_string()
        )
    );
}

#[test]
fn an_access_guest_a_trunk_guest_and_a_tagged_guest_have_their_bridge_domains() {
    let low = lowered();
    let access: &PortIngress = function(&low, &format!("{N}/tap107i0/in"));
    assert_eq!(access.native, Some(bd("vmbr1/10")));
    assert!(access.tagged.is_empty());
    let trunk: &PortIngress = function(&low, &format!("{N}/tap106i0/in"));
    assert_eq!(trunk.native, Some(bd("vmbr1/1")));
    assert_eq!(
        trunk.tagged,
        BTreeMap::from([(10, bd("vmbr1/10")), (20, bd("vmbr1/20"))])
    );
    let tagged: &PortIngress = function(&low, &format!("{N}/tap103i0/in"));
    assert_eq!(tagged.native, Some(bd("vmbr0v105")));
    let uplink: &PortIngress = function(&low, &format!("{N}/nic0/in"));
    assert_eq!(uplink.native, Some(bd("vmbr0")));
    assert_eq!(uplink.tagged, BTreeMap::from([(105, bd("vmbr0v105"))]));
    let uplink: &PortIngress = function(&low, &format!("{N}/nic1/in"));
    assert_eq!(uplink.native, Some(bd("vmbr1/1")));
    assert_eq!(
        uplink.tagged,
        BTreeMap::from([(10, bd("vmbr1/10")), (20, bd("vmbr1/20"))])
    );
}

#[test]
fn a_guest_reaches_a_guest_of_its_bridge_domain_on_the_node() {
    let t = twin();
    let a = run(&t, "198.51.100.141", "198.51.100.142");
    let Some(Verdict::Deliver(Destination::Endpoint(d))) = a.verdict() else {
        panic!("{:?}", a.verdict());
    };
    assert_eq!(d.as_str(), "db-102-net0");
    let path: Vec<String> = a
        .branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .map(|s| s.function.to_string())
        .collect();
    assert_eq!(
        path,
        [
            "host/tap101i0",
            "tap101i0/in",
            "mac",
            "tap102i0/check",
            "tap102i0/out"
        ]
        .map(|f| format!("{N}/{f}"))
    );
}

#[test]
fn a_stopped_guest_and_a_nic_with_link_down_drop_at_the_port() {
    let t = twin();
    for (dst, port, reason) in [
        ("198.51.100.144", "veth104i0", "guest 104 stopped"),
        ("198.51.100.146", "tap105i1", "link_down=1 on net1"),
    ] {
        let a = run(&t, "198.51.100.141", dst);
        assert_eq!(
            a.verdict().map(Verdict::kind),
            Some(VerdictKind::Drop),
            "{dst}"
        );
        assert_eq!(
            last_step(&a),
            (format!("{N}/{port}/check"), reason.to_string())
        );
    }
}

#[test]
fn an_address_of_another_interface_of_the_guest_is_not_an_address_of_the_nic() {
    let low = lowered();
    let f: &HostPort = function(&low, &format!("{N}/tap101i0/check"));
    assert_eq!(f.addresses, ["198.51.100.141/32".parse().unwrap()]);
    let e = low
        .endpoints
        .iter()
        .find(|e| e.id.as_str() == "web-101-net0")
        .unwrap();
    assert_eq!(e.addresses, [ip("198.51.100.141")]);
}

#[test]
fn a_template_has_no_endpoint_and_the_node_address_is_not_lowered() {
    let low = lowered();
    assert!(
        !low.endpoints
            .iter()
            .any(|e| e.id.as_str().starts_with("tmpl-"))
    );
    assert!(
        !low.functions
            .iter()
            .any(|f| f.id().as_str().contains("tap9000"))
    );
    let t = twin();
    let a = run(&t, "198.51.100.130", "198.51.100.141");
    assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Unknown));
    assert_eq!(
        last_step(&a),
        (
            format!("{N}/host/vmbr0"),
            "layer 3 of node pve1 not lowered".to_string()
        )
    );
}

#[test]
fn the_node_has_its_facts_its_vendor_and_its_mtu() {
    let e = assemble(vec![Input::Pve {
        name: DEV.into(),
        sections: sections(),
    }]);
    assert_eq!(e.vendors.get(N).map(String::as_str), Some("pve"));
    assert_eq!(
        e.mtu
            .get(&(N.to_string(), "nic1".to_string()))
            .map(|m| m.bytes),
        Some(9000)
    );
    let facts = rsim_ingest::facts::device(DEV, "pve", 0, None, &sections());
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].0, N);
    assert_eq!(facts[0].1.os_version.value(), Some("9.2.21"));
    assert_eq!(
        facts[0].1.platform.reason().map(|r| r.name()),
        Some("not_read")
    );
}

#[test]
fn each_section_has_a_mask() {
    use serde_json::{Value, json};
    let mut fixtures = sections();
    for (name, key) in [
        ("version", "meta"),
        ("cluster_status", "description"),
        ("resources", "vmgenid"),
        ("network", "hookscript"),
        ("guest_config", "cipassword"),
        ("guest_interfaces", "sshkeys"),
        ("firewall", "args"),
        ("sdn", "cicustom"),
    ] {
        let (bytes, _) = fixtures.remove(name).unwrap();
        let mut fixture: Value = serde_json::from_slice(&bytes).unwrap();
        let row = if fixture.is_array() {
            &mut fixture[0]
        } else {
            &mut fixture
        };
        row[key] = json!(format!("FAKE-{name}"));
        row["visible"] = json!(name);
        let got = rsim_ingest::mask::section_lines(
            "pve",
            name,
            rsim_store::Format::Json,
            &serde_json::to_vec(&fixture).unwrap(),
        )
        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let row = if fixture.is_array() {
            &mut fixture[0]
        } else {
            &mut fixture
        };
        row[key] = json!("<secret>");
        assert_eq!(
            got,
            serde_json::to_string_pretty(&fixture)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            "{name}"
        );
    }
    assert!(fixtures.is_empty());
}

#[test]
fn the_function_ids_are_the_same_from_2_runs() {
    let ids = |l: pve::Lowered| -> Vec<FunctionId> {
        l.functions.iter().map(|f| f.id().clone()).collect()
    };
    let first = ids(lowered());
    for id in [
        "host/tap101i0",
        "nic0/in",
        "mac",
        "flood",
        "tap102i0/check",
        "tap102i0/out",
    ] {
        assert!(
            first.contains(&FunctionId::new(format!("{N}/{id}"))),
            "{id} {first:?}"
        );
    }
    assert_eq!(first, ids(lowered()));
}

#[test]
fn guest_link_booleans_have_the_same_port_state_in_each_spelling() {
    for (flag, expected) in [
        ("0", VerdictKind::Deliver),
        ("off", VerdictKind::Deliver),
        ("no", VerdictKind::Deliver),
        ("False", VerdictKind::Deliver),
        ("1", VerdictKind::Drop),
        ("on", VerdictKind::Drop),
        ("YES", VerdictKind::Drop),
        ("true", VerdictKind::Drop),
        ("bad", VerdictKind::Unknown),
    ] {
        let mut sections = sections();
        let data = &mut sections.get_mut("guest_config").unwrap().0;
        let mut config: serde_json::Value = serde_json::from_slice(data).unwrap();
        config["102"]["config"]["net0"] =
            format!("virtio=00:00:5E:00:53:E2,bridge=vmbr0,link_down={flag}").into();
        *data = serde_json::to_vec_pretty(&config).unwrap();
        let t = assemble(vec![Input::Pve {
            name: DEV.into(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        let a = run(&t, "198.51.100.141", "198.51.100.142");
        assert_eq!(
            a.verdict().map(Verdict::kind),
            Some(expected),
            "{flag} {:?}",
            last_step(&a)
        );
        let end = if expected == VerdictKind::Deliver {
            "out"
        } else {
            "check"
        };
        assert_eq!(last_step(&a).0, format!("{N}/tap102i0/{end}"));
        let off = run(&t, "198.51.100.141", "198.51.100.144");
        assert!(matches!(off.verdict(), Some(Verdict::Drop(_))));
    }
}

#[test]
fn unavailable_guest_status_is_not_a_stopped_guest() {
    for status in [
        Some("stopped"),
        Some("running"),
        Some("unknown"),
        Some(""),
        None,
    ] {
        let mut sections = sections();
        let data = &mut sections.get_mut("resources").unwrap().0;
        let mut rows: serde_json::Value = serde_json::from_slice(data).unwrap();
        let guest = rows
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|x| x["vmid"] == 104)
            .unwrap();
        match status {
            None => {
                guest.as_object_mut().unwrap().remove("status");
            }
            Some("") => guest["status"] = serde_json::Value::Null,
            Some(word) => guest["status"] = word.into(),
        }
        *data = serde_json::to_vec_pretty(&rows).unwrap();
        let e = assemble(vec![Input::Pve {
            name: DEV.into(),
            sections,
        }]);
        let t = e.builder.build().unwrap();
        let send = |dst| run(&t, "198.51.100.141", dst);
        assert!(matches!(
            send("198.51.100.142").verdict(),
            Some(Verdict::Deliver(_))
        ));
        assert!(matches!(
            send("198.51.100.146").verdict(),
            Some(Verdict::Drop(_))
        ));
        let a = send("198.51.100.144");
        match status {
            Some("running") => assert!(matches!(a.verdict(), Some(Verdict::Deliver(_)))),
            Some("stopped") => assert!(matches!(a.verdict(), Some(Verdict::Drop(_)))),
            _ => {
                assert!(
                    matches!(a.verdict(), Some(Verdict::Unknown(_))),
                    "{status:?} {:?}",
                    a.verdict()
                );
                assert!(
                    a.branches()
                        .next()
                        .unwrap()
                        .steps
                        .last()
                        .unwrap()
                        .provenance
                        .iter()
                        .any(|s| s.file.contains("resources"))
                );
                assert!(
                    e.guests
                        .iter()
                        .any(|g| g.name == "off" && g.state == "unknown")
                );
            }
        }
    }
}

#[test]
fn a_disconnected_guest_cannot_receive_through_an_unread_firewall() {
    for (down, fw) in [(0, 1), (1, 0), (1, 1)] {
        let mut sections = sections();
        let data = &mut sections.get_mut("guest_config").unwrap().0;
        let mut config: serde_json::Value = serde_json::from_slice(data).unwrap();
        config["110"]["config"]["net0"] =
            format!("virtio=00:00:5E:00:53:EB,bridge=vmbr0,firewall={fw},link_down={down}").into();
        *data = serde_json::to_vec_pretty(&config).unwrap();
        let t = assemble(vec![Input::Pve {
            name: DEV.into(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        let a = run(&t, "198.51.100.141", "198.51.100.151");
        if down == 1 {
            assert!(
                matches!(a.verdict(), Some(Verdict::Drop(_))),
                "{:?}",
                a.verdict()
            );
            assert!(last_step(&a).1.contains("link_down"));
        } else {
            assert!(matches!(a.verdict(), Some(Verdict::Unknown(_))));
        }
    }
}

fn bridge_frame(
    t: &Twin,
    start: &str,
    dst: &str,
    mac: &str,
    tag: Option<u16>,
) -> Vec<(rsim_core::Outcome, String, String)> {
    use rsim_core::{Context, FieldValue, FlowState, Outcome, PacketSet};
    let mut h = Header::request(ip("198.51.100.149"), ip(dst), PROTO_TCP);
    h.dst_mac = FieldValue::Known(mac.parse().unwrap());
    h.inner_vlan = FieldValue::Absent;
    h.inner_vlan_tpid = FieldValue::Absent;
    h.inner_l2_priority = FieldValue::Absent;
    h.vlan = tag.map_or(FieldValue::Absent, FieldValue::Known);
    h.vlan_tpid = tag.map_or(FieldValue::Absent, |_| FieldValue::Known(0x8100));
    h.l2_priority = tag.map_or(FieldValue::Absent, |_| FieldValue::Known(0));
    let mut pending = vec![(
        FunctionId::new(format!("{N}/{start}/in")),
        PacketSet::single(&t.arena(None), &h),
        Context::default(),
        FlowState::new(),
    )];
    let mut result = Vec::new();
    while let Some((id, packets, ctx, state)) = pending.pop() {
        let branches = t.function(&id).unwrap().apply(&packets, &ctx, &state);
        rsim_engine::check_partition(&packets, &branches).unwrap();
        for b in branches {
            if tag == Some(30) && start != "nic1" {
                assert_eq!(
                    b.packets.witness().unwrap().current.vlan,
                    FieldValue::Known(30),
                    "{id}"
                );
            }
            match b.outcome {
                Outcome::Forward(next) => pending.push((next, b.packets, b.ctx, b.state)),
                outcome => result.push((outcome, b.reason.detail.clone(), id.to_string())),
            }
        }
    }
    result
}

#[test]
fn a_guest_with_an_unread_config_keeps_its_row_and_makes_an_unmatched_mac_unknown() {
    let mut sections = sections();
    let data = &mut sections.get_mut("guest_config").unwrap().0;
    let mut rows: serde_json::Value = serde_json::from_slice(data).unwrap();
    rows["103"] = serde_json::json!({"gap":"read timeout"});
    *data = serde_json::to_vec(&rows).unwrap();
    let e = assemble(vec![Input::Pve {
        name: DEV.into(),
        sections,
    }]);
    let row = e
        .guests
        .iter()
        .find(|g| g.guest == "103")
        .expect("failed guest");
    assert_eq!(row.device, N);
    assert!(row.port.is_none());
    assert!(row.unknown.as_ref().is_some_and(|s| s.contains("config")));
    let t = e.builder.build().unwrap();
    let missing = bridge_frame(&t, "nic0", "198.51.100.143", "00:00:5e:00:53:e3", None);
    let mut targets = missing
        .iter()
        .map(|(_, _, id)| id.strip_prefix(&format!("{N}/")).unwrap())
        .collect::<Vec<_>>();
    targets.sort_unstable();
    assert_eq!(
        targets,
        [
            "tap101i0/check",
            "tap102i0/check",
            "tap105i0/check",
            "tap110i0/check",
            "tap111i0/check",
            "unread-guests"
        ],
        "{missing:?}"
    );
    assert!(
        missing
            .iter()
            .all(|(o, _, _)| *o == rsim_core::Outcome::Unknown)
    );
    assert_eq!(
        missing
            .iter()
            .filter(|(o, r, id)| *o == rsim_core::Outcome::Unknown
                && r.contains("guest 103: config not read")
                && id == &format!("{N}/unread-guests"))
            .count(),
        1,
        "{missing:?}"
    );
    assert!(matches!(
        run(&t, "198.51.100.141", "198.51.100.142").verdict(),
        Some(Verdict::Deliver(_))
    ));
}

#[test]
fn a_vlan_in_the_guest_does_not_give_its_ip_to_the_untagged_endpoint() {
    let mut sections = sections();
    let data = &mut sections.get_mut("guest_interfaces").unwrap().0;
    let mut rows: serde_json::Value = serde_json::from_slice(data).unwrap();
    rows["101"].as_array_mut().unwrap().push(serde_json::json!({
        "name":"eth0.30", "hardware-address":"00:00:5e:00:53:e1",
        "ip-addresses":[{"ip-address":"192.0.2.77", "prefix":24}]
    }));
    *data = serde_json::to_vec(&rows).unwrap();
    let e = assemble(vec![Input::Pve {
        name: DEV.into(),
        sections,
    }]);
    let row = e.guests.iter().find(|g| g.guest == "101").unwrap();
    assert!(row.addresses.iter().any(|a| a == "198.51.100.141"));
    assert!(!row.addresses.iter().any(|a| a == "192.0.2.77"));
    let t = e.builder.build().unwrap();
    assert!(matches!(
        run(&t, "192.0.2.77", "192.0.2.1").verdict(),
        Some(Verdict::Unknown(_))
    ));
    assert!(matches!(
        run(&t, "198.51.100.141", "198.51.100.142").verdict(),
        Some(Verdict::Deliver(_))
    ));
}

#[test]
fn a_bridge_without_vlan_filtering_transports_unconfigured_tags() {
    use rsim_core::Outcome;
    let t = twin();
    for (start, dst, mac, name) in [
        (
            "nic0",
            "198.51.100.141",
            "00:00:5e:00:53:e1",
            "web-101-net0",
        ),
        (
            "tap101i0",
            "198.51.100.142",
            "00:00:5e:00:53:e2",
            "db-102-net0",
        ),
        (
            "tap102i0",
            "198.51.100.141",
            "00:00:5e:00:53:e1",
            "web-101-net0",
        ),
    ] {
        let out = bridge_frame(&t, start, dst, mac, Some(30));
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].0,
            Outcome::Deliver(Destination::Endpoint(name.into())),
            "{out:?}"
        );
    }
    let out = bridge_frame(&t, "nic1", "198.51.100.141", "00:00:5e:00:53:e1", Some(30));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, Outcome::Drop);
}

#[test]
fn the_node_address_of_a_vlan_has_its_own_subinterface() {
    let mut sections = sections();
    let data = &mut sections.get_mut("network").unwrap().0;
    let mut rows: serde_json::Value = serde_json::from_slice(data).unwrap();
    rows["pve1"][3]["bridge_vids"] = serde_json::json!("5 10 20");
    rows["pve1"].as_array_mut().unwrap().push(serde_json::json!({
        "iface":"vmbr1.5","type":"vlan","vlan-id":5,"vlan-raw-device":"vmbr1","cidr":"192.0.2.2/24"
    }));
    *data = serde_json::to_vec(&rows).unwrap();
    let e = assemble(vec![Input::Pve {
        name: DEV.into(),
        sections,
    }]);
    let t = e.builder.build().unwrap();
    assert!(
        t.attachments()
            .iter()
            .any(|a| a.address == ip("192.0.2.2") && a.interface.as_str() == "vmbr1.5")
    );
    let out = bridge_frame(&t, "nic1", "192.0.2.2", "00:00:5e:00:53:f2", Some(5));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].2, format!("{N}/mac"));
    assert!(
        out.iter().any(
            |(o, r, _)| *o == rsim_core::Outcome::Unknown && r.contains("layer 3 of node pve1")
        ),
        "{out:?}"
    );
    let other = bridge_frame(&t, "nic1", "192.0.2.3", "00:00:5e:00:53:f3", Some(5));
    assert_eq!(other.len(), 1, "{other:?}");
    assert_eq!(other[0].0, rsim_core::Outcome::Drop);
    let from_node = run(&t, "192.0.2.2", "192.0.2.1");
    assert_eq!(from_node.branch_count(), 1);
    assert_eq!(last_step(&from_node).0, format!("{N}/host/vmbr1.5"));
    assert!(matches!(
        run(&t, "192.0.2.2", "192.0.2.1").verdict(),
        Some(Verdict::Unknown(_))
    ));
}

#[test]
fn an_unread_guest_identity_preserves_known_unicasts_and_an_unresolved_flood_copy() {
    for unread in [
        serde_json::Value::Null,
        serde_json::json!({}),
        serde_json::json!({"type":"qemu","node":"pve1"}),
    ] {
        let mut sections = sections();
        let data = &mut sections.get_mut("resources").unwrap().0;
        let mut rows: serde_json::Value = serde_json::from_slice(data).unwrap();
        let guest = rows
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["vmid"] == 103)
            .unwrap();
        *guest = unread;
        *data = serde_json::to_vec_pretty(&rows).unwrap();
        let e = assemble(vec![Input::Pve {
            name: DEV.into(),
            sections,
        }]);
        let t = e.builder.build().unwrap();
        let missing = bridge_frame(&t, "nic0", "198.51.100.143", "00:00:5e:00:53:e3", None);
        let mut targets = missing
            .iter()
            .map(|(_, _, id)| id.strip_prefix(&format!("{N}/")).unwrap())
            .collect::<Vec<_>>();
        targets.sort_unstable();
        assert_eq!(
            targets,
            [
                "tap101i0/check",
                "tap102i0/check",
                "tap105i0/check",
                "tap110i0/check",
                "tap111i0/check",
                "unread-guests"
            ],
            "{missing:?}"
        );
        assert!(
            missing
                .iter()
                .all(|(o, _, _)| *o == rsim_core::Outcome::Unknown)
        );
        assert_eq!(
            missing
                .iter()
                .filter(|(o, r, id)| *o == rsim_core::Outcome::Unknown
                    && r.contains("resources: unread guest identity")
                    && id == &format!("{N}/unread-guests"))
                .count(),
            1,
            "{missing:?}"
        );
        assert!(matches!(
            run(&t, "198.51.100.141", "198.51.100.142").verdict(),
            Some(Verdict::Deliver(_))
        ));
    }
}
