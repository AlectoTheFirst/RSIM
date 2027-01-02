//! A Proxmox VE node behind port 4 of the UniFi switch `sw1` of `site1`,
//! with the VyOS router `r1`, on synthetic sections. The node `pve1` has the
//! bridge `vmbr0` on `nic0` with the node address 192.0.2.20, the guest
//! `vm-a` (201) with no agent, the guest `vm-b` (202) with its agent, the
//! stopped container `vm-c` (203), and the guest `vm-d` (204) with the tag
//! 110 and its agent. Port 4 of the switch carries each network, and the
//! switch has `vm-a`, `vm-b` and the node as clients of port 4. The client
//! of the node has no IP. The router has a BGP host route of 192.0.2.140
//! through both running guests, a BGP route of 192.0.2.160/27 through
//! `vm-b`, a neighbour row of `vm-d` and a neighbour row of the node.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use delta::assemble_scenario;
use rsim_core::{Destination, Header, PROTO_TCP, Verdict, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::{
    AddressRow, Collected, LinkRow, NeighbourRow, RouteRow, SpeedRow, row_span,
};
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::scenario::Layer;
use rsim_test_support::delta;
use serde_json::{Value, json};

const VYOS: &[u8] = include_bytes!("../fixtures/vyos/r1-config.json");
const N: &str = "pve-lab/node/pve1";
const G1: &str = "00:00:5e:00:53:31";
const G2: &str = "00:00:5e:00:53:32";
const G3: &str = "00:00:5e:00:53:33";
const G4: &str = "00:00:5e:00:53:34";
const NODE: &str = "00:00:5e:00:53:20";

/// A UniFi section of `site1`. With `moved`, the switch has the MAC of
/// `vm-c` with the address 192.0.2.37 as a client of port 2, and the host
/// `h2` with the address 192.0.2.52 on port 5.
fn unifi(name: &str, moved: bool) -> (String, (Vec<u8>, String)) {
    let path = format!(
        "{}/tests/fixtures/unifi/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(path).unwrap();
    let mut v: Value = serde_json::from_slice(&bytes).unwrap();
    let rows = match v.get_mut("data") {
        Some(d) => d,
        None => &mut v,
    };
    let rows = rows.as_array_mut().unwrap();
    match name {
        "devices" => {
            let sw = rows.iter_mut().find(|d| d["name"] == "sw1").unwrap();
            for p in sw["port_table"].as_array_mut().unwrap() {
                if p["port_idx"] == 4 {
                    p["up"] = json!(true);
                    p["stp_state"] = json!("forwarding");
                    p["forward"] = json!("all");
                }
            }
            if moved {
                sw["port_table"].as_array_mut().unwrap().push(json!({
                    "port_idx": 5, "up": true, "enable": true, "forward": "native",
                    "native_networkconf_id": "n-lan", "stp_state": "forwarding",
                    "speed": 1000, "full_duplex": true, "media": "GE"}));
            }
        }
        "clients" => {
            for (mac, cname, ip) in [
                (G1, "vm-a", Some("192.0.2.30")),
                (G2, "vm-b", Some("192.0.2.31")),
                (NODE, "pve1", None),
            ] {
                let mut row = json!({"mac": mac, "name": cname, "network_id": "n-lan",
                    "is_wired": true, "sw_mac": "00:00:5e:00:53:a1", "sw_port": 4});
                if let Some(ip) = ip {
                    row["ip"] = json!(ip);
                }
                rows.push(row);
            }
            if moved {
                rows.push(json!({"mac": G3, "name": "vm-c", "ip": "192.0.2.37",
                    "network_id": "n-lan", "is_wired": true,
                    "sw_mac": "00:00:5e:00:53:a1", "sw_port": 2}));
                rows.push(
                    json!({"mac": "00:00:5e:00:53:55", "name": "h2", "ip": "192.0.2.52",
                    "network_id": "n-lan", "is_wired": true,
                    "sw_mac": "00:00:5e:00:53:a1", "sw_port": 5}),
                );
            }
        }
        _ => {}
    }
    (
        name.to_string(),
        (serde_json::to_vec(&v).unwrap(), format!("site1/{name}")),
    )
}

fn route(prefix: &str, protocol: &str, iface: Option<&str>, hop: Option<&str>, i: u64) -> RouteRow {
    RouteRow {
        vrf: "default".into(),
        prefix: prefix.into(),
        protocol: protocol.into(),
        selected: true,
        next_hop: hop.map(Into::into),
        interface: iface.map(Into::into),
        kind: None,
        active: None,
        span: row_span("r1", "routes", "b1", i),
        distance: None,
        metric: None,
    }
}

fn link(iface: &str, parent: Option<&str>) -> LinkRow {
    LinkRow {
        interface: iface.into(),
        mac: Some("00:00:5e:00:53:01".into()),
        admin_up: None,
        oper_state: None,
        parent: parent.map(Into::into),
        vlan: None,
        span: row_span("r1", "links", "b4", 0),
    }
}

fn neighbour(iface: &str, ip: &str, mac: &str, i: u64) -> NeighbourRow {
    NeighbourRow {
        interface: iface.into(),
        ip: ip.into(),
        mac: Some(mac.into()),
        state: Some("REACHABLE".into()),
        span: row_span("r1", "neighbours", "b3", i),
    }
}

fn collected() -> Collected {
    Collected {
        link_mtu: Default::default(),
        addresses: vec![AddressRow {
            interface: "pppoe0".into(),
            prefix: "203.0.113.10/32".into(),
            span: row_span("r1", "addresses", "b2", 0),
        }],
        routes: vec![
            route("0.0.0.0/0", "kernel", Some("pppoe0"), None, 0),
            route("192.0.2.0/26", "connected", Some("eth0.10"), None, 1),
            route("192.0.2.64/26", "connected", Some("eth0.110"), None, 2),
            route("192.0.2.192/27", "connected", Some("eth0"), None, 3),
            route("192.0.2.140/32", "bgp", None, Some("192.0.2.30"), 4),
            route("192.0.2.140/32", "bgp", None, Some("192.0.2.31"), 5),
            route("192.0.2.160/27", "bgp", None, Some("192.0.2.31"), 6),
        ],
        neighbours: vec![
            neighbour("eth0.10", "192.0.2.30", G1, 0),
            neighbour("eth0.10", "192.0.2.31", G2, 1),
            neighbour("eth0.110", "192.0.2.80", G4, 2),
            neighbour("eth0.10", "192.0.2.20", NODE, 3),
        ],
        links: vec![
            link("eth0", None),
            link("eth0.10", Some("eth0")),
            link("eth0.110", Some("eth0")),
        ],
        speeds: vec![SpeedRow {
            interface: "eth0".into(),
            mbps: Some(1000),
            duplex: Some("full".into()),
            span: row_span("r1", "link_speeds", "b5", 0),
        }],
        macs: Vec::new(),
        lldp: None,
        ospf: None,
        routes_v1: false,
        route_vrfs: Default::default(),
        route_vrfs_ipv6: Default::default(),
        unread_routes: Vec::new(),
        unread_rows: Vec::new(),
        ..Default::default()
    }
}

fn pve() -> BTreeMap<String, (Vec<u8>, String)> {
    let gc = |kind: &str, conf: Value| json!({"type": kind, "node": "pve1", "config": conf});
    let sections = [
        ("version", json!({"version": "9.2.21", "release": "9.2"})),
        (
            "cluster_status",
            json!([{"type": "node", "id": "node/pve1", "name": "pve1", "ip": "192.0.2.20"}]),
        ),
        (
            "resources",
            json!([
                {"type": "qemu", "id": "qemu/201", "vmid": 201, "node": "pve1", "name": "vm-a", "status": "running"},
                {"type": "qemu", "id": "qemu/202", "vmid": 202, "node": "pve1", "name": "vm-b", "status": "running"},
                {"type": "lxc", "id": "lxc/203", "vmid": 203, "node": "pve1", "name": "vm-c", "status": "stopped"},
                {"type": "qemu", "id": "qemu/204", "vmid": 204, "node": "pve1", "name": "vm-d", "status": "running"},
            ]),
        ),
        (
            "network",
            json!({"pve1": [
                {"iface": "nic0", "type": "eth"},
                {"iface": "vmbr0", "type": "bridge", "bridge_ports": "nic0", "cidr": "192.0.2.20/26"},
            ]}),
        ),
        (
            "guest_config",
            json!({
                "201": gc("qemu", json!({"name": "vm-a", "agent": "1", "net0": format!("virtio={G1},bridge=vmbr0")})),
                "202": gc("qemu", json!({"name": "vm-b", "agent": "1", "net0": format!("virtio={G2},bridge=vmbr0")})),
                "203": gc("lxc", json!({"hostname": "vm-c",
                    "net0": format!("name=eth0,bridge=vmbr0,hwaddr={G3},ip=192.0.2.33/26,type=veth")})),
                "204": gc("qemu", json!({"name": "vm-d", "agent": "1", "net0": format!("virtio={G4},bridge=vmbr0,tag=110")})),
            }),
        ),
        (
            "guest_interfaces",
            json!({
                "201": {"gap": "HTTP 500: QEMU guest agent is not running"},
                "202": [{"name": "ens18", "hardware-address": G2,
                         "ip-addresses": [{"ip-address": "192.0.2.31", "ip-address-type": "ipv4", "prefix": 26}]}],
                "204": [{"name": "ens18", "hardware-address": G4,
                         "ip-addresses": [{"ip-address": "192.0.2.80", "ip-address-type": "ipv4", "prefix": 26}]}],
            }),
        ),
        (
            "firewall",
            json!({"cluster": {"options": {"digest": "0"}}, "nodes": {"pve1": {"options": {"digest": "0"}}}, "guests": {}}),
        ),
        (
            "sdn",
            json!({"zones": [], "controllers": [], "vnets": [], "subnets": {}}),
        ),
    ];
    sections
        .into_iter()
        .map(|(n, v)| {
            (
                n.to_string(),
                (serde_json::to_vec(&v).unwrap(), format!("pve-lab/{n}")),
            )
        })
        .collect()
}

fn estate() -> Estate {
    estate_with(false)
}

fn inputs_with(moved: bool) -> Vec<Input> {
    let sections: BTreeMap<String, (Vec<u8>, String)> =
        ["networks", "wlans", "devices", "clients", "port_profiles"]
            .into_iter()
            .map(|n| unifi(n, moved))
            .collect();
    vec![
        Input::Vyos {
            name: "r1".into(),
            config: VYOS.to_vec(),
            file: "r1/config".into(),
            collected: collected(),
        },
        Input::Unifi {
            name: "site1".into(),
            sections,
        },
        Input::Pve {
            name: "pve-lab".into(),
            sections: pve(),
        },
    ]
}

fn estate_with(moved: bool) -> Estate {
    assemble(inputs_with(moved))
}

fn twin() -> Twin {
    estate().builder.build().expect("the twin builds")
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, src: &str, dst: &str, reply: bool) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let q = Query::path(t, &h);
    let q = if reply { q } else { q.without_reply() };
    Executor::new(t).run(&q).expect("the query runs")
}

fn path(a: &Answer, i: usize) -> Vec<String> {
    a.branches()
        .nth(i)
        .unwrap()
        .steps
        .iter()
        .map(|s| s.function.to_string())
        .collect()
}

fn delivered(a: &Answer) -> BTreeSet<String> {
    a.branches()
        .filter_map(|b| match b.verdict {
            Verdict::Deliver(Destination::Endpoint(e)) => Some(e.to_string()),
            _ => None,
        })
        .collect()
}

fn last(a: &Answer) -> (String, VerdictKind, String) {
    let b = &a.branches().next().unwrap();
    let s = b.steps.last().unwrap();
    (
        s.function.to_string(),
        b.verdict.kind(),
        s.reason.detail.clone(),
    )
}

fn the_uplink_of_the_node_links_to_the_switch_port_of_its_guests() {
    let e = estate();
    assert_eq!(
        e.links.get(&(N.to_string(), "nic0".to_string())),
        Some(&vec![("sw1".to_string(), "port/4".to_string())]),
        "{:?}",
        e.notes.get(N)
    );
}

#[test]
fn a_guest_reaches_a_guest_of_its_bridge_domain_on_the_node() {
    let t = twin();
    let a = run(&t, "192.0.2.31", "192.0.2.30", true);
    assert_eq!(delivered(&a), BTreeSet::from(["vm-a-201-net0".to_string()]));
    assert!(
        path(&a, 0).iter().all(|f| f.starts_with(N)),
        "{:?}",
        path(&a, 0)
    );
    assert_eq!(a.branch_count(), 1);
    let reply = a.reply_of(0).expect("a reply");
    assert_eq!(reply.branch_count(), 1);
    assert_eq!(
        reply.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(
            "vm-b-202-net0".into()
        )))
    );
    assert!(path(reply, 0).iter().all(|f| f.starts_with(N)));
}

#[test]
fn a_host_behind_the_switch_reaches_a_guest_and_the_reply_comes_back() {
    let t = twin();
    spans::assert_spans(&t);
    spans::assert_shared_files(&t, "site1/devices#row");
    crate::binding_spans(
        &t,
        &[
            (
                "pve-lab/node/pve1/tap202i0/in",
                "pve-lab/guest_config",
                15,
                15,
            ),
            (
                "pve-lab/node/pve1/host/tap202i0",
                "pve-lab/guest_interfaces",
                6,
                16,
            ),
            ("sw1/flood", "site1/devices#row", 1, 1),
        ],
    );
    let a = run(&t, "192.0.2.50", "192.0.2.31", true);
    assert_eq!(
        delivered(&a),
        BTreeSet::from(["vm-b-202-net0".to_string()]),
        "{:?}",
        path(&a, 0)
    );
    let p = path(&a, 0);
    for want in [
        "sw1/port/4/out",
        &format!("{N}/nic0/in"),
        &format!("{N}/tap202i0/check"),
    ] {
        assert!(p.iter().any(|f| f == want), "{want} not in {p:?}");
    }
    let reply = a.reply_of(0).expect("a reply");
    let r: Vec<_> = reply.branches().collect();
    assert_eq!(
        r[0].steps.first().map(|s| s.function.to_string()),
        Some(format!("{N}/host/tap202i0"))
    );
    assert_eq!(r[0].verdict.kind(), VerdictKind::Deliver);
    assert_eq!(a.branch_count(), 1);
    assert_eq!(r.len(), 1);
    assert_eq!(
        r[0].verdict,
        &Verdict::Deliver(Destination::Endpoint("h1-005351".into()))
    );
}

#[test]
fn a_guest_with_no_agent_has_the_address_of_its_sighting_and_reaches_the_switch() {
    crate::cases::check!(
        a_guest_with_no_agent_has_the_address_of_its_sighting_and_reaches_the_switch_case,
        the_uplink_of_the_node_links_to_the_switch_port_of_its_guests,
    );
}

fn a_guest_with_no_agent_has_the_address_of_its_sighting_and_reaches_the_switch_case() {
    let t = twin();
    let a = run(&t, "192.0.2.30", "192.0.2.50", false);
    let p = path(&a, 0);
    assert_eq!(p.first(), Some(&format!("{N}/host/tap201i0")), "{p:?}");
    assert_eq!(
        a.verdict().map(Verdict::kind),
        Some(VerdictKind::Deliver),
        "{p:?}"
    );
    assert!(p.iter().any(|f| f == &format!("{N}/nic0/out")), "{p:?}");
}

#[test]
fn the_node_address_is_not_lowered() {
    crate::cases::check!(
        the_node_address_is_not_lowered_case,
        an_address_behind_a_guest_that_is_not_its_address_is_unknown_at_its_port,
    );
}

fn the_node_address_is_not_lowered_case() {
    let t = twin();
    let a = run(&t, "192.0.2.20", "192.0.2.31", false);
    assert_eq!(
        last(&a),
        (
            format!("{N}/host/vmbr0"),
            VerdictKind::Unknown,
            "layer 3 of node pve1 not lowered".to_string()
        )
    );
}

fn a_stopped_guest_drops_at_its_port() {
    let t = twin();
    let a = run(&t, "192.0.2.31", "192.0.2.33", false);
    assert_eq!(
        last(&a),
        (
            format!("{N}/veth203i0/check"),
            VerdictKind::Drop,
            "guest 203 stopped".to_string()
        )
    );
}

#[test]
fn a_bgp_host_route_only_delivers_at_guests_with_an_observed_vip() {
    let vip = "192.0.2.140";
    for ecmp in [false, true] {
        for owners in [0, 1, 2, 0] {
            let mut inputs = inputs_with(false);
            if !ecmp {
                let Input::Vyos { collected, .. } = &mut inputs[0] else {
                    unreachable!()
                };
                collected.routes.remove(4);
            }
            let Input::Pve { sections, .. } = &mut inputs[2] else {
                unreachable!()
            };
            let (bytes, _) = sections.get_mut("guest_interfaces").unwrap();
            let mut agents: Value = serde_json::from_slice(bytes).unwrap();
            let address = json!({"ip-address":vip,"ip-address-type":"ipv4","prefix":32});
            if owners >= 1 {
                agents["202"][0]["ip-addresses"]
                    .as_array_mut()
                    .unwrap()
                    .push(address.clone());
            }
            if owners == 2 {
                agents["201"] = json!([{"name":"ens18","hardware-address":G1,"ip-addresses":[
                    {"ip-address":"192.0.2.30","ip-address-type":"ipv4","prefix":26},address]}]);
            }
            *bytes = serde_json::to_vec(&agents).unwrap();
            let estate = assemble(inputs);
            let t = estate.builder.build().unwrap();
            assert_eq!(
                t.attachments()
                    .iter()
                    .filter(|a| a.address == ip(vip))
                    .count(),
                owners
            );
            let h = Header::request(ip("192.0.2.50"), ip(vip), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443)
                .with_tcp_flags(2);
            let a = Executor::new(&t).run(&Query::path(&t, &h)).unwrap();
            let mut checked = BTreeSet::new();
            for b in a.branches() {
                let next = b
                    .steps
                    .iter()
                    .find(|s| {
                        s.function.as_str().ends_with("/check")
                            && s.function.as_str().starts_with(N)
                    })
                    .unwrap();
                let (name, proven) = if next.function.as_str() == format!("{N}/tap202i0/check") {
                    ("vm-b-202-net0", owners >= 1)
                } else {
                    assert_eq!(next.function.as_str(), format!("{N}/tap201i0/check"));
                    assert!(ecmp);
                    ("vm-a-201-net0", owners == 2)
                };
                assert!(checked.insert(name), "ecmp {ecmp} owners {owners} {name}");
                let hop = if name == "vm-b-202-net0" {
                    "192.0.2.31"
                } else {
                    "192.0.2.30"
                };
                assert!(b.steps.iter().any(|s| s.function.as_str() == "r1/route"
                    && s.reason.detail
                        == format!("{vip}/32 (bgp) in VRF default via {hop} on eth0.10")));
                if proven {
                    assert_eq!(
                        b.verdict,
                        &Verdict::Deliver(Destination::Endpoint(name.into()))
                    );
                    let reply = a.reply_of(b.index).expect("reply from the VIP owner");
                    assert!(reply.branch_count() > 0);
                    for r in reply.branches() {
                        assert_eq!(r.verdict.kind(), VerdictKind::Deliver, "{:?}", r.verdict);
                        assert_eq!(
                            reply.runs[r.run].return_target(r.end),
                            rsim_engine::ReturnTarget::Sender
                        );
                    }
                } else {
                    assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
                    assert_eq!(b.steps.last().unwrap().function, next.function);
                    assert!(
                        next.reason.detail.contains("192.0.2.140"),
                        "{:?}",
                        next.reason
                    );
                    assert!(
                        next.reason.detail.contains("as a next hop"),
                        "{:?}",
                        next.reason
                    );
                    assert!(!next.provenance.is_empty());
                    assert!(a.reply_of(b.index).is_none());
                }
            }
            assert_eq!(checked.len(), if ecmp { 2 } else { 1 });
            assert_eq!(
                delivered(&run(&t, "192.0.2.50", "192.0.2.31", true)),
                BTreeSet::from(["vm-b-202-net0".into()])
            );
        }
    }
}

fn an_address_behind_a_guest_that_is_not_its_address_is_unknown_at_its_port() {
    let t = twin();
    let a = run(&t, "192.0.2.50", "192.0.2.170", false);
    assert_eq!(
        last(&a),
        (
            format!("{N}/tap202i0/check"),
            VerdictKind::Unknown,
            "destination 192.0.2.170 not an address of the host on port tap202i0".to_string()
        )
    );
}

#[test]
fn a_guest_reaches_a_guest_with_another_tag_through_the_router() {
    let t = twin();
    let a = run(&t, "192.0.2.31", "192.0.2.80", false);
    let p = path(&a, 0);
    assert_eq!(
        delivered(&a),
        BTreeSet::from(["vm-d-204-net0".to_string()]),
        "{p:?}"
    );
    assert_eq!(p.first(), Some(&format!("{N}/host/tap202i0")), "{p:?}");
    assert!(p.iter().any(|f| f.starts_with("r1/")), "{p:?}");
    let back = p
        .iter()
        .rposition(|f| f == "sw1/port/4/out")
        .expect("a step at sw1/port/4/out");
    for want in [
        format!("{N}/nic0/in"),
        format!("{N}/tap204i0/check"),
        format!("{N}/tap204i0/out"),
    ] {
        assert!(
            p[back..].contains(&want),
            "{want} not after {back} in {p:?}"
        );
    }
}

#[test]
fn a_declared_mac_on_another_switch_port_keeps_the_link_and_its_guest_port_is_not_lowered() {
    crate::cases::check!(
        a_declared_mac_on_another_switch_port_keeps_the_link_and_its_guest_port_is_not_lowered_case,
        a_stopped_guest_drops_at_its_port,
    );
}

fn a_declared_mac_on_another_switch_port_keeps_the_link_and_its_guest_port_is_not_lowered_case() {
    let e = estate_with(true);
    assert_eq!(
        e.links.get(&(N.to_string(), "nic0".to_string())),
        Some(&vec![("sw1".to_string(), "port/4".to_string())]),
        "{:?}",
        e.notes.get(N)
    );
    let notes = e.notes.get(N).cloned().unwrap_or_default();
    assert!(
        notes
            .iter()
            .any(|n| n == &format!("nic0: the declared MAC {G3} is seen on sw1 port/2")),
        "{notes:?}"
    );
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "192.0.2.31", "192.0.2.33", false);
    assert_eq!(
        last(&a),
        (
            format!("{N}/veth203i0/check"),
            VerdictKind::Unknown,
            format!("MAC {G3} seen on sw1 port/2")
        )
    );
}

#[test]
fn a_client_with_a_declared_mac_on_another_switch_port_keeps_its_endpoint() {
    let t = estate_with(true).builder.build().expect("the twin builds");
    let a = run(&t, "192.0.2.52", "192.0.2.37", false);
    assert_eq!(
        delivered(&a),
        BTreeSet::from(["vm-c-005333".to_string()]),
        "{:?}",
        path(&a, 0)
    );
    let p = path(&a, 0);
    assert!(p.iter().any(|f| f == "sw1/port/2/out"), "{p:?}");
    let a = run(&t, "192.0.2.52", "192.0.2.31", false);
    assert_eq!(
        delivered(&a),
        BTreeSet::from(["vm-b-202-net0".to_string()]),
        "{:?}",
        path(&a, 0)
    );
    let p = path(&a, 0);
    assert!(p.iter().any(|f| f == "sw1/port/4/out"), "{p:?}");
    let a = run(&t, "192.0.2.37", "192.0.2.52", false);
    let p = path(&a, 0);
    assert_eq!(p[..2], ["sw1/host/port/2", "sw1/port/2/in"], "{p:?}");
    assert!(p.iter().any(|f| f == "sw1/port/5/out"), "{p:?}");
}

#[test]
fn a_link_down_and_device_down_on_a_pve_node_affect_guest_reachability() {
    let build = |text: &str| {
        let layers = [Layer::parse(text).expect("a valid layer")];
        assemble_scenario(
            inputs_with(false),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers,
        )
        .expect("the scenario builds")
        .builder
        .build()
        .expect("the twin builds")
    };

    // Taking down the node uplink isolates guests from the switch while
    // local guests on the same bridge still reach each other.
    let stop = |t: &Twin, src: &str, dst: &str, action: &str, terminal: &str| {
        let a = run(t, src, dst, false);
        assert_eq!(a.branch_count(), 1, "{action} {src} {:?}", last(&a));
        let b = a.branches().next().unwrap();
        assert_eq!(
            b.verdict.kind(),
            VerdictKind::Drop,
            "{action} {src} {:?}",
            last(&a)
        );
        let step = b.steps.last().unwrap();
        assert_eq!(
            step.function.as_str(),
            terminal,
            "{action} {src} {:?}",
            last(&a)
        );
        if src == "192.0.2.50" {
            assert!(
                step.reason
                    .detail
                    .contains("destination MAC not a MAC of the router")
            );
            crate::assert_down_gate(t, &format!("{N}/nic0/in"), action);
        } else {
            assert!(
                step.provenance
                    .iter()
                    .any(|s| s.file.as_ref() == format!("layer 1: {action}")),
                "{src} {:?}",
                step.provenance
            );
        }
    };
    let link = format!("link-down {N}:nic0");
    let t = build(&link);
    stop(&t, "192.0.2.50", "192.0.2.31", &link, "r1/handoff/eth0");
    stop(
        &t,
        "192.0.2.31",
        "192.0.2.50",
        &link,
        &format!("{N}/nic0/out"),
    );
    assert_eq!(
        delivered(&run(&t, "192.0.2.31", "192.0.2.30", false)),
        BTreeSet::from(["vm-a-201-net0".to_string()])
    );
    assert!(delivered(&run(&t, "192.0.2.50", "192.0.2.31", false)).is_empty());
    assert!(delivered(&run(&t, "192.0.2.31", "192.0.2.50", false)).is_empty());

    // Taking down a guest NIC drops its traffic with the scenario span.
    let t = build(&format!("link-down {N}:tap202i0"));
    let a = run(&t, "192.0.2.31", "192.0.2.30", false);
    assert_eq!(last(&a).0, format!("{N}/tap202i0/check"));
    assert_eq!(last(&a).1, VerdictKind::Drop);
    let branches: Vec<_> = a.branches().collect();
    let step = branches[0].steps.last().expect("a step");
    let want = format!("layer 1: link-down {N}:tap202i0");
    assert!(
        step.provenance.iter().any(|p| &*p.file == want.as_str()),
        "{:?}",
        step.provenance
    );

    // Taking down the Proxmox VE node drops guest traffic and breaks reachability.
    let off = format!("device-down {N}");
    let t = build(&off);
    stop(
        &t,
        "192.0.2.31",
        "192.0.2.30",
        &off,
        &format!("{N}/tap202i0/check"),
    );
    stop(&t, "192.0.2.50", "192.0.2.31", &off, "r1/handoff/eth0");
    stop(
        &t,
        "192.0.2.31",
        "192.0.2.50",
        &off,
        &format!("{N}/tap202i0/check"),
    );
    let a = run(&t, "192.0.2.31", "192.0.2.30", false);
    assert_eq!(last(&a).1, VerdictKind::Drop);
    assert!(delivered(&run(&t, "192.0.2.50", "192.0.2.31", false)).is_empty());
}

use rsim_test_support::spans;

/// A node with isolated bridges and LXC guests. Each tuple gives the VMID,
/// name, MAC and the remaining net0 options.
fn isolated(cluster: &str, guests: &[(u32, &str, &str, &str)]) -> Input {
    let node = format!("node-{cluster}");
    let mut resources = Vec::new();
    let mut configs = json!({});
    for &(id, name, mac, options) in guests {
        resources.push(json!({"type":"lxc","id":format!("lxc/{id}"),"vmid":id,
            "node":node,"name":name,"status":"running"}));
        configs[id.to_string()] = json!({"type":"lxc","node":node,
            "config":{"hostname":name,"net0":format!("name=eth0,hwaddr={mac},type=veth,{options}")}});
    }
    let sections = [
        (
            "cluster_status",
            json!([{"type":"node","name":node,"id":format!("node/{node}")}]),
        ),
        (
            "network",
            json!({(node.clone()):[
            {"iface":"vmbr0","type":"bridge"},{"iface":"vmbr1","type":"bridge"}]}),
        ),
        ("resources", json!(resources)),
        ("guest_config", configs),
        ("guest_interfaces", json!({})),
        (
            "firewall",
            json!({"cluster":{"options":{}},"nodes":{(node):{"options":{}}},"guests":{}}),
        ),
        (
            "sdn",
            json!({"zones":[],"controllers":[],"vnets":[],"subnets":{}}),
        ),
        ("version", json!({"version":"9.2.21","release":"9.2"})),
    ]
    .into_iter()
    .map(|(key, value)| {
        (
            key.to_string(),
            (
                serde_json::to_vec_pretty(&value).unwrap(),
                format!("{cluster}/{key}"),
            ),
        )
    })
    .collect();
    Input::Pve {
        name: cluster.into(),
        sections,
    }
}

#[test]
fn matching_guest_ids_in_distinct_clusters_keep_their_own_ports() {
    let east = isolated(
        "east",
        &[
            (101, "web", G1, "bridge=vmbr0,ip=192.0.2.10/24"),
            (102, "app", G2, "bridge=vmbr0,ip=192.0.2.11/24"),
        ],
    );
    let west = isolated(
        "west",
        &[
            (101, "web", G3, "bridge=vmbr0,ip=198.51.100.10/24"),
            (103, "client", G4, "bridge=vmbr0,ip=198.51.100.11/24"),
        ],
    );
    let first = assemble(vec![east.clone()]).builder.build().unwrap();
    assert!(first.endpoint(&"web-101-net0".into()).is_some());
    let mut together = assemble(vec![east.clone(), west.clone()]);
    let rows = together
        .guests
        .iter()
        .filter(|g| g.guest == "101")
        .map(|g| (g.device.clone(), g.endpoint.clone().unwrap()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(rows.values().collect::<BTreeSet<_>>().len(), 2);
    together.builder.share(first.shared_functions());
    let incremental = together.builder.build().unwrap();
    let fresh = assemble(vec![west, east]).builder.build().unwrap();
    for t in [&incremental, &fresh] {
        assert!(t.endpoint(&"app-102-net0".into()).is_some());
        for (cluster, src, dst) in [
            ("east", "192.0.2.11", "192.0.2.10"),
            ("west", "198.51.100.11", "198.51.100.10"),
        ] {
            let device = format!("{cluster}/node/node-{cluster}");
            let id = &rows[&device];
            let a = t
                .attachments()
                .iter()
                .find(|a| a.address == ip(dst))
                .unwrap();
            assert_eq!(a.device.to_string(), device);
            assert_eq!(a.interface.to_string(), "veth101i0");
            assert_eq!(&a.host, id);
            assert_eq!(
                delivered(&run(t, src, dst, false)),
                BTreeSet::from([id.clone()])
            );
            assert_eq!(
                path(&run(t, dst, src, false), 0)[0],
                format!("{device}/host/veth101i0")
            );
        }
    }
}

#[test]
fn conflicting_guest_macs_are_ambiguous_only_on_their_bridge() {
    for (b, c) in [(102, 103), (103, 102)] {
        for same_bridge in [true, false] {
            let other = if same_bridge {
                "bridge=vmbr0,ip=192.0.2.20/24"
            } else {
                "bridge=vmbr1,ip=192.0.2.20/24"
            };
            let e = assemble(vec![isolated(
                "east",
                &[
                    (101, "a", G1, "bridge=vmbr0,ip=192.0.2.10/24,gw=192.0.2.20"),
                    (b, "b", G2, "bridge=vmbr0,ip=192.0.2.20/24"),
                    (c, "c", G3, other),
                    (104, "d", G4, "bridge=vmbr0,ip=192.0.2.40/24"),
                ],
            )]);
            let t = e.builder.build().unwrap();
            let a = run(&t, "192.0.2.10", "192.0.2.20", false);
            if !same_bridge {
                assert_eq!(delivered(&a), BTreeSet::from([format!("b-{b}-net0")]));
                continue;
            }
            assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Unknown));
            let step = *a.branches().next().unwrap().steps.last().unwrap();
            assert_eq!(step.reason.code, rsim_core::ReasonCode::AmbiguousOwner);
            for g in e
                .guests
                .iter()
                .filter(|g| matches!(g.name.as_str(), "b" | "c"))
            {
                assert!(step.provenance.contains(&g.provenance[1]));
            }
            let remote = run(&t, "192.0.2.10", "203.0.113.1", false);
            assert_eq!(last(&remote).2, "no gateway");
            let arena = t.arena(None);
            let one = |dst| {
                rsim_core::PacketSet::single(
                    &arena,
                    &Header::request(ip("192.0.2.10"), ip(dst), PROTO_TCP),
                )
            };
            let packets = one("192.0.2.20").union(&one("192.0.2.40"));
            let set = Executor::new(&t)
                .run(&Query::set(packets).without_reply())
                .unwrap();
            assert_eq!(set.branches().count(), 2);
            for b in set.branches() {
                let dst = match b.verdict {
                    Verdict::Deliver(Destination::Endpoint(id)) if id.as_str() == "d-104-net0" => {
                        "192.0.2.40"
                    }
                    Verdict::Unknown(r) if r.code == rsim_core::ReasonCode::AmbiguousOwner => {
                        "192.0.2.20"
                    }
                    other => panic!("{other:?}"),
                };
                assert_eq!(
                    b.packets.project_original().copy_to(&arena),
                    one(dst).project_original()
                );
            }
            assert!(
                set.branches()
                    .any(|b| b.verdict.kind() == VerdictKind::Unknown)
            );
            assert_eq!(delivered(&set), BTreeSet::from(["d-104-net0".to_string()]));
        }
    }
}

#[test]
fn duplicate_guest_macs_are_uncertain_only_in_their_bridge_domain() {
    for (b, c) in [(102, 103), (103, 102)] {
        let e = assemble(vec![isolated(
            "east",
            &[
                (101, "a", G1, "bridge=vmbr0,ip=192.0.2.10/24"),
                (b, "b", G2, "bridge=vmbr0,ip=192.0.2.20/24"),
                (c, "c", G2, "bridge=vmbr0,ip=192.0.2.30/24"),
                (104, "d", G4, "bridge=vmbr1,ip=192.0.2.40/24"),
                (105, "e", G2, "bridge=vmbr1,ip=192.0.2.50/24"),
            ],
        )]);
        let t = e.builder.build().unwrap();
        for (src, dst) in [
            ("192.0.2.10", "192.0.2.20"),
            ("192.0.2.10", "192.0.2.30"),
            ("192.0.2.20", "192.0.2.30"),
            ("192.0.2.30", "192.0.2.20"),
        ] {
            let a = run(&t, src, dst, false);
            assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Unknown));
            let step = *a.branches().next().unwrap().steps.last().unwrap();
            assert_eq!(step.function.as_str(), "east/node/node-east/mac");
            assert_eq!(step.reason.code, rsim_core::ReasonCode::AmbiguousOwner);
            for g in e
                .guests
                .iter()
                .filter(|g| matches!(g.name.as_str(), "b" | "c"))
            {
                assert!(step.provenance.contains(&g.provenance[1]));
            }
        }
        let arena = t.arena(None);
        let one = |mac: &str| {
            let mut h = Header::request(ip("192.0.2.10"), ip("192.0.2.20"), PROTO_TCP);
            h.dst_mac = rsim_core::FieldValue::Known(mac.parse().unwrap());
            h.inner_vlan = rsim_core::FieldValue::Absent;
            rsim_core::PacketSet::single(&arena, &h)
        };
        let ctx = rsim_core::Context {
            bridge_domain: rsim_core::Attr::Known(rsim_core::BridgeDomainId::new(
                "east/node-east/vmbr0",
            )),
            ingress_port: rsim_core::Attr::Known(rsim_core::PortId::new("veth101i0")),
            ..Default::default()
        };
        let mac = t
            .function(&rsim_core::FunctionId::new("east/node/node-east/mac"))
            .unwrap();
        let broadcast = one("ff:ff:ff:ff:ff:ff");
        let state = rsim_core::FlowState::new();
        let branches = mac.apply(&one(G2).union(&broadcast), &ctx, &state);
        assert_eq!(branches.len(), 2);
        let disputed = branches
            .iter()
            .find(|b| b.outcome == rsim_core::Outcome::Unknown)
            .unwrap();
        assert_eq!(disputed.packets, one(G2));
        let flood = t
            .function(&rsim_core::FunctionId::new("east/node/node-east/flood"))
            .unwrap();
        let rest = branches
            .iter()
            .find(|b| b.outcome == rsim_core::Outcome::Forward(flood.id().clone()))
            .unwrap();
        assert_eq!(rest.packets, broadcast);
        let copies = flood.apply(&rest.packets, &rest.ctx, &rest.state);
        assert_eq!(copies.len(), 2);
        assert!(copies.iter().all(|b| b.packets == broadcast));
        assert_eq!(
            copies
                .iter()
                .map(|b| b.flood_copy.as_ref().unwrap().port.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["veth102i0", "veth103i0"])
        );
        assert_eq!(
            delivered(&run(&t, "192.0.2.40", "192.0.2.50", false)),
            BTreeSet::from(["e-105-net0".to_string()])
        );
    }
}

#[test]
fn a_client_network_must_match_the_guest_on_the_joined_port() {
    let mut inputs = inputs_with(false);
    let Input::Unifi { sections, .. } = &mut inputs[1] else {
        unreachable!()
    };
    let (bytes, _) = sections.get_mut("clients").unwrap();
    let mut clients: Value = serde_json::from_slice(bytes).unwrap();
    let rows = match clients.get_mut("data") {
        Some(data) => data,
        None => &mut clients,
    };
    let row = rows
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["mac"] == G2)
        .unwrap();
    row["network_id"] = json!("n-guest");
    row["ip"] = json!("192.0.2.81");
    *bytes = serde_json::to_vec(&clients).unwrap();
    let e = assemble(inputs);
    let guest = e.guests.iter().find(|g| g.guest == "202").unwrap();
    assert!(!guest.addresses.iter().any(|a| a == "192.0.2.81"));
    let t = e.builder.build().unwrap();
    assert!(
        !t.attachments()
            .iter()
            .any(|a| a.address == ip("192.0.2.81") && a.host == "vm-b-202-net0")
    );
    assert_eq!(
        delivered(&run(&t, "192.0.2.31", "192.0.2.30", false)),
        BTreeSet::from(["vm-a-201-net0".to_string()])
    );
}

#[test]
fn a_guest_inherits_only_addresses_observed_on_its_segment() {
    let mut inputs = inputs_with(false);
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        unreachable!()
    };
    collected.neighbours.extend([
        neighbour("eth0.110", "192.0.2.81", G2, 4),
        neighbour("eth0.10", "192.0.2.32", G2, 5),
        neighbour("eth0.10", "192.0.2.34", "00:00:5e:00:53:44", 6),
    ]);
    let e = assemble(inputs);
    let guest = e.guests.iter().find(|g| g.guest == "202").unwrap();
    assert!(guest.addresses.contains(&"192.0.2.32".to_string()));
    assert!(
        guest
            .provenance
            .contains(&row_span("r1", "neighbours", "b3", 5))
    );
    assert!(
        !guest
            .provenance
            .contains(&row_span("r1", "neighbours", "b3", 4))
    );
    let t = e.builder.build().unwrap();
    let host = format!("{N}/host/tap202i0");
    for a in ["192.0.2.81", "192.0.2.34"] {
        assert!(
            !t.attachments()
                .iter()
                .any(|x| x.address == ip(a) && x.host == "vm-b-202-net0")
        );
        let answer = run(&t, a, "192.0.2.30", false);
        assert!(answer.branches().all(|b| {
            b.steps
                .first()
                .is_none_or(|s| s.function.as_str() != host.as_str())
        }));
        assert!(delivered(&run(&t, "192.0.2.30", a, false)).is_empty());
    }
    for a in ["192.0.2.31", "192.0.2.32"] {
        assert_eq!(
            delivered(&run(&t, a, "192.0.2.30", false)),
            BTreeSet::from(["vm-a-201-net0".to_string()])
        );
        assert_eq!(
            delivered(&run(&t, "192.0.2.30", a, false)),
            BTreeSet::from(["vm-b-202-net0".to_string()])
        );
    }
    let a = run(&t, "192.0.2.50", "192.0.2.31", true);
    assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Deliver));
    assert_eq!(
        a.reply_of(0)
            .unwrap()
            .branches()
            .next()
            .unwrap()
            .verdict
            .kind(),
        VerdictKind::Deliver
    );
}

#[test]
fn a_reused_bgp_next_hop_requires_a_neighbour_on_the_guest_segment() {
    let inputs = |neighbour_vrf: &str, withdraw: bool, second_hop: bool| {
        let mut items = inputs_with(false);
        let Input::Vyos {
            config, collected, ..
        } = &mut items[0]
        else {
            unreachable!()
        };
        let mut cfg: Value = serde_json::from_slice(config).unwrap();
        cfg["vrf"] = json!({"name":{"RED":{"table":"101"},"BLUE":{"table":"102"}}});
        cfg["interfaces"]["ethernet"]["eth0"]["vif"]["10"]["vrf"] = json!(neighbour_vrf);
        *config = serde_json::to_vec(&cfg).unwrap();
        collected.routes.retain(|r| r.protocol.as_str() != "bgp");
        if !withdraw {
            for (prefix, hop, i) in [
                ("203.0.113.9/32", "192.0.2.31", 8),
                ("2001:db8::9/128", "192.0.2.31", 9),
                ("203.0.113.9/32", "192.0.2.30", 10),
            ] {
                if i == 10 && !second_hop {
                    continue;
                }
                let mut row = route(prefix, "bgp", None, Some(hop), i);
                row.vrf = "RED".into();
                collected.routes.push(row);
            }
        }
        items.push(isolated(
            "west",
            &[(
                101,
                "web",
                "00:00:5e:00:53:41",
                "bridge=vmbr0,ip=192.0.2.31/26",
            )],
        ));
        items
    };
    let next_hops = |e: &Estate, addr: &str| {
        e.guests
            .iter()
            .filter(|g| g.routed_destinations.iter().any(|a| a == addr))
            .map(|g| g.name.clone())
            .collect::<BTreeSet<_>>()
    };
    let addr = "203.0.113.9";
    let one = assemble(inputs("RED", false, false));
    assert_eq!(next_hops(&one, addr), BTreeSet::from(["vm-b".to_string()]));
    assert_eq!(
        next_hops(&one, "2001:db8::9"),
        BTreeSet::from(["vm-b".to_string()])
    );
    let t = one.builder.build().unwrap();
    let hop = one.guests.iter().find(|g| g.name == "vm-b").unwrap();
    assert!(hop.provenance.contains(&row_span("r1", "routes", "b1", 8)));
    assert!(!t.attachments().iter().any(|a| a.address == ip(addr)));
    assert_eq!(
        run(&t, addr, "192.0.2.30", false)
            .verdict()
            .map(Verdict::kind),
        Some(VerdictKind::Unknown)
    );

    let neighbour_span = row_span("r1", "neighbours", "b3", 1);
    assert!(
        one.guests
            .iter()
            .find(|g| g.name == "vm-b")
            .unwrap()
            .provenance
            .contains(&neighbour_span)
    );
    assert!(
        !one.guests
            .iter()
            .find(|g| g.name == "web")
            .unwrap()
            .provenance
            .contains(&neighbour_span)
    );

    let both = assemble(inputs("RED", false, true));
    assert_eq!(
        next_hops(&both, addr),
        BTreeSet::from(["vm-a".to_string(), "vm-b".to_string()])
    );
    let wrong = assemble(inputs("BLUE", false, true));
    assert!(next_hops(&wrong, addr).is_empty());
    assert!(
        wrong.notes["r1"]
            .iter()
            .any(|n| n.contains("192.0.2.31") && n.contains("RED"))
    );
    let mut missing = inputs("RED", false, false);
    let Input::Vyos { collected, .. } = &mut missing[0] else {
        unreachable!()
    };
    collected
        .neighbours
        .retain(|n| n.ip.value() != Some(ip("192.0.2.31")));
    assert!(next_hops(&assemble(missing), addr).is_empty());

    let mut isolated_mac = inputs("RED", false, false);
    let Input::Vyos { collected, .. } = &mut isolated_mac[0] else {
        unreachable!()
    };
    collected.neighbours[1] = neighbour("eth0.10", "192.0.2.31", "00:00:5e:00:53:41", 1);
    assert!(next_hops(&assemble(isolated_mac), addr).is_empty());

    let mut gone = assemble(inputs("RED", true, false));
    let fresh = assemble(inputs("RED", true, false));
    for e in [&gone, &fresh] {
        assert!(next_hops(e, addr).is_empty());
        assert!(next_hops(e, "2001:db8::9").is_empty());
    }
    gone.builder.share(t.shared_functions());
    let incremental = gone.builder.build().unwrap();
    let fresh = fresh.builder.build().unwrap();
    let outbound = |t: &Twin| {
        let h = Header::request(ip("192.0.2.50"), ip(addr), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        Executor::new(t)
            .run(&Query::path(t, &h).without_reply())
            .unwrap()
    };
    let after = outbound(&fresh);
    rsim_test_support::delta::same_path_without_replies(&after, &outbound(&incremental));
    for b in after.branches() {
        assert!(
            !b.steps
                .iter()
                .any(|s| s.function.as_str() == format!("{N}/tap202i0/check"))
        );
        assert_ne!(b.verdict.kind(), VerdictKind::Deliver);
    }
    assert!(after.branch_count() > 0);
    for twin in [&incremental, &fresh] {
        assert!(!twin.attachments().iter().any(|a| a.address == ip(addr)));
        assert_eq!(
            run(twin, addr, "192.0.2.30", false)
                .verdict()
                .map(Verdict::kind),
            Some(VerdictKind::Unknown)
        );
    }
}

#[test]
fn repeated_reports_from_the_same_mac_keep_both_spans_and_one_owner() {
    let mut node = isolated(
        "east",
        &[
            (101, "a", G1, "bridge=vmbr0,ip=192.0.2.10/24"),
            (102, "b", G2, "bridge=vmbr0,ip=192.0.2.20/24"),
        ],
    );
    let Input::Pve { sections, .. } = &mut node else {
        unreachable!()
    };
    let iface = json!({"hwaddr":G2,"ip-addresses":[{"ip-address":"192.0.2.20","prefix":24}]});
    sections.get_mut("guest_interfaces").unwrap().0 =
        serde_json::to_vec_pretty(&json!({"102":[iface,iface]})).unwrap();
    let t = assemble(vec![node]).builder.build().unwrap();
    let answer = run(&t, "192.0.2.10", "192.0.2.20", false);
    assert_eq!(
        delivered(&answer),
        BTreeSet::from(["b-102-net0".to_string()])
    );
    let b = answer.branches().next().unwrap();
    let proof = b.steps[0]
        .provenance
        .iter()
        .filter(|s| s.file.as_ref() == "east/guest_interfaces")
        .collect::<BTreeSet<_>>();
    assert_eq!(proof.len(), 2);
}

#[test]
fn cloud_init_alone_cannot_select_a_guest_or_a_bgp_next_hop() {
    let inputs = |agent: bool| {
        let mut inputs = inputs_with(false);
        let Input::Vyos { collected, .. } = &mut inputs[0] else {
            unreachable!()
        };
        collected
            .routes
            .push(route("203.0.113.9/32", "bgp", None, Some("192.0.2.45"), 7));
        let Input::Pve { sections, .. } = &mut inputs[2] else {
            unreachable!()
        };
        let (config, _) = sections.get_mut("guest_config").unwrap();
        let mut cfg: Value = serde_json::from_slice(config).unwrap();
        cfg["201"]["config"]["ipconfig0"] = json!("ip=192.0.2.45/26,ip6=2001:db8::45/64");
        *config = serde_json::to_vec(&cfg).unwrap();
        if agent {
            let (interfaces, _) = sections.get_mut("guest_interfaces").unwrap();
            let mut rows: Value = serde_json::from_slice(interfaces).unwrap();
            rows["201"] = json!([{"name":"ens18","hardware-address":G1,"ip-addresses":[
                {"ip-address":"192.0.2.45","ip-address-type":"ipv4","prefix":26},
                {"ip-address":"2001:db8::45","ip-address-type":"ipv6","prefix":64}
            ]}]);
            *interfaces = serde_json::to_vec(&rows).unwrap();
        }
        inputs
    };
    let with_agent = assemble(inputs(true));
    assert!(
        with_agent
            .guests
            .iter()
            .any(|g| g.guest == "201" && g.routed_destinations.iter().any(|a| a == "203.0.113.9"))
    );
    let observed = with_agent.builder.build().unwrap();
    let addresses = ["192.0.2.45", "2001:db8::45", "203.0.113.9"];
    assert!(
        !observed
            .attachments()
            .iter()
            .any(|a| a.address == ip(addresses[2]))
    );
    for &addr in &addresses[..2] {
        assert!(
            observed
                .attachments()
                .iter()
                .any(|a| a.address == ip(addr) && a.host == "vm-a-201-net0"),
            "{addr}"
        );
    }
    assert_eq!(
        path(&run(&observed, addresses[0], "192.0.2.31", false), 0)[0],
        format!("{N}/host/tap201i0")
    );

    let mut withdrawn = assemble(inputs(false));
    let vm = withdrawn.guests.iter().find(|g| g.guest == "201").unwrap();
    assert!(
        vm.addresses
            .iter()
            .all(|a| !addresses.contains(&a.as_str())),
        "{:?}",
        vm.addresses
    );
    let fresh = assemble(inputs(false));
    for e in [&withdrawn, &fresh] {
        assert!(
            e.guests
                .iter()
                .all(|g| !g.routed_destinations.iter().any(|a| a == addresses[2])),
            "{:?}",
            e.guests
        );
    }
    withdrawn.builder.share(observed.shared_functions());
    for t in [
        withdrawn.builder.build().unwrap(),
        fresh.builder.build().unwrap(),
    ] {
        for addr in addresses {
            assert!(
                !t.attachments().iter().any(|a| a.address == ip(addr)),
                "{addr}"
            );
        }
        assert_eq!(
            run(&t, addresses[0], "192.0.2.31", false)
                .verdict()
                .map(Verdict::kind),
            Some(VerdictKind::Unknown)
        );
        assert_eq!(
            delivered(&run(&t, "192.0.2.31", "192.0.2.30", true)),
            BTreeSet::from(["vm-a-201-net0".to_string()])
        );
        assert!(
            t.attachments()
                .iter()
                .any(|a| a.address == ip("192.0.2.33") && a.host == "vm-c-203-net0")
        );
    }
}

#[test]
fn cloud_init_does_not_supply_a_gateway_or_an_unobserved_endpoint_address() {
    let mut sections = pve();
    let (config, _) = sections.get_mut("guest_config").unwrap();
    let mut cfg: Value = serde_json::from_slice(config).unwrap();
    cfg["201"]["config"]["ipconfig0"] = json!("ip=192.0.2.45/26");
    cfg["202"]["config"]["ipconfig0"] = json!("ip=192.0.2.31/26,gw=192.0.2.33");
    *config = serde_json::to_vec(&cfg).unwrap();
    let t = assemble(vec![Input::Pve {
        name: "pve-lab".into(),
        sections,
    }])
    .builder
    .build()
    .unwrap();
    let remote = run(&t, "192.0.2.31", "203.0.113.1", false);
    assert_eq!(last(&remote).2, "no gateway");
    assert!(
        t.endpoint(&"vm-a-201-net0".into())
            .unwrap()
            .addresses
            .is_empty()
    );
    assert_eq!(
        t.endpoint(&"vm-b-202-net0".into()).unwrap().addresses,
        [ip("192.0.2.31")]
    );
    assert!(
        t.attachments()
            .iter()
            .any(|a| a.address == ip("192.0.2.33") && a.host == "vm-c-203-net0")
    );
}

#[test]
fn a_disputed_guest_mac_with_only_disconnected_owners_drops() {
    for (b, c) in [(102, 103), (103, 102)] {
        for other in [None, Some(false), Some(true)] {
            let mut rows = vec![
                (101, "a", G1, "bridge=vmbr0,ip=192.0.2.10/24"),
                (b, "b", G2, "bridge=vmbr0,ip=192.0.2.20/24,link_down=1"),
            ];
            if let Some(down) = other {
                rows.push((
                    c,
                    "c",
                    G2,
                    if down {
                        "bridge=vmbr0,ip=192.0.2.30/24,link_down=1"
                    } else {
                        "bridge=vmbr0,ip=192.0.2.30/24"
                    },
                ));
            }
            let e = assemble(vec![isolated("east", &rows)]);
            let t = e.builder.build().unwrap();
            for dst in ["192.0.2.20", "192.0.2.30"] {
                if other.is_none() && dst.ends_with("30") {
                    continue;
                }
                let a = run(&t, "192.0.2.10", dst, false);
                if other == Some(false) {
                    assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Unknown));
                } else {
                    assert_eq!(
                        a.verdict().map(Verdict::kind),
                        Some(VerdictKind::Drop),
                        "{:?}",
                        a.verdict()
                    );
                    let s = *a.branches().next().unwrap().steps.last().unwrap();
                    assert!(s.reason.detail.contains("link_down"));
                    for g in e
                        .guests
                        .iter()
                        .filter(|g| matches!(g.name.as_str(), "b" | "c"))
                    {
                        assert!(s.provenance.contains(&g.provenance[1]));
                    }
                }
            }
        }
    }
}

#[test]
fn a_unique_bgp_next_hop_requires_a_neighbour_on_the_guest_segment() {
    for (vrf, expected) in [("BLUE", false), ("RED", true)] {
        let mut items = inputs_with(false);
        let Input::Vyos {
            config, collected, ..
        } = &mut items[0]
        else {
            unreachable!()
        };
        let mut cfg: Value = serde_json::from_slice(config).unwrap();
        cfg["vrf"] = json!({"name":{"RED":{"table":"101"},"BLUE":{"table":"102"}}});
        cfg["interfaces"]["ethernet"]["eth0"]["vif"]["10"]["vrf"] = json!(vrf);
        *config = serde_json::to_vec(&cfg).unwrap();
        collected.routes.retain(|r| r.protocol.as_str() != "bgp");
        let mut route = route("203.0.113.9/32", "bgp", None, Some("192.0.2.31"), 8);
        route.vrf = "RED".into();
        collected.routes.push(route);
        let e = assemble(items);
        let guest = e.guests.iter().find(|g| g.guest == "202").unwrap();
        assert_eq!(
            guest.routed_destinations.iter().any(|a| a == "203.0.113.9"),
            expected
        );
        assert!(!guest.addresses.iter().any(|a| a == "203.0.113.9"));
        if !expected {
            assert!(
                e.notes["r1"]
                    .iter()
                    .any(|n| n.contains("RED") && n.contains("192.0.2.31"))
            );
        }
        let t = e.builder.build().unwrap();
        assert!(
            !t.attachments()
                .iter()
                .any(|a| a.address == ip("203.0.113.9"))
        );
        assert!(
            t.attachments()
                .iter()
                .any(|a| a.address == ip("192.0.2.31"))
        );
    }
}
