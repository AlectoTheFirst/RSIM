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
    for (name, (bytes, _)) in sections() {
        let lines =
            rsim_ingest::mask::section_lines("pve", &name, rsim_store::Format::Json, &bytes)
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(!lines.is_empty(), "{name}");
    }
}

#[test]
fn the_function_ids_are_the_same_from_2_runs() {
    let ids = |l: pve::Lowered| -> Vec<FunctionId> {
        l.functions.iter().map(|f| f.id().clone()).collect()
    };
    assert_eq!(ids(lowered()), ids(lowered()));
}
