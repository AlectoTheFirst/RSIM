//! The join of the links on hand-built summaries, with no vendor config.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_core::{FunctionId, Mac, Prefix, PrefixTable, SourceSpan};
use rsim_functions::HostMac;
use rsim_ingest::links::{
    AddressPeer, Behind, Binding, Declared, FabricPortName, FhrpFacts, Neighbour, PortAddress,
    PortVlans, Sighting, Summary, Transit, TunnelSummary, UnknownMac, VlanInfo, cable_ids, join,
    join_with, names_fabric_port,
};

fn mac(s: &str) -> Mac {
    s.parse().unwrap()
}

/// A device with the ports `ports` and the neighbour records `seen`: the
/// local port, the name and the port of the neighbour.
fn device(
    name: &str,
    ports: &[(&str, &str)],
    seen: &[(&str, Option<&str>, &str, Option<&str>)],
    section: bool,
) -> Summary {
    let mut s = Summary {
        host_name: Some(name.to_string()),
        neighbour_section: section,
        ..Summary::default()
    };
    for (p, m) in ports {
        s.entries
            .insert((*p).to_string(), FunctionId::new(format!("{name}/in/{p}")));
        s.port_macs.insert((*p).to_string(), mac(m));
        s.ports.insert((*p).to_string(), Some(PortVlans::default()));
    }
    for (i, (port, n, rp, chassis)) in seen.iter().enumerate() {
        s.neighbours.push(Neighbour {
            port: (*port).to_string(),
            name: n.map(str::to_string),
            remote_port: Some((*rp).to_string()),
            chassis: chassis.map(mac),
            port_mac: rp.parse().ok(),
            span: SourceSpan::line(format!("{name}/neighbours"), u32::try_from(i + 1).unwrap()),
        });
    }
    s
}

fn peers(devices: &BTreeMap<String, Summary>) -> (BTreeMap<String, Vec<String>>, Vec<String>) {
    let j = join(devices, &BTreeSet::new(), &BTreeSet::new());
    let mut out = BTreeMap::new();
    for (d, ext) in &j.devices {
        for (p, list) in &ext.peers {
            out.insert(
                format!("{d}:{p}"),
                list.iter().map(|x| x.target.to_string()).collect(),
            );
        }
    }
    let notes = j.notes.values().flatten().cloned().collect();
    (out, notes)
}

#[test]
fn both_ends_by_name_give_one_link() {
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            device(
                "a",
                &[("p1", "00:00:5e:00:53:01")],
                &[("p1", Some("b"), "q1", None)],
                true,
            ),
        ),
        (
            "b".to_string(),
            device(
                "b",
                &[("q1", "00:00:5e:00:53:02")],
                &[("q1", Some("a"), "p1", None)],
                true,
            ),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["a:p1"], ["b/in/q1"]);
    assert_eq!(p["b:q1"], ["a/in/p1"]);
    assert!(notes.is_empty(), "{notes:?}");
}

/// The devices a and b with one link p1 to q1, where the record of a names
/// b by `name`, and b has the other names `other`.
fn named_pair(name: &str, other: &[&str]) -> BTreeMap<String, Summary> {
    let mut b = device(
        "b",
        &[("q1", "00:00:5e:00:53:02")],
        &[("q1", Some("a"), "p1", None)],
        true,
    );
    b.other_names = other.iter().map(|n| n.to_string()).collect();
    BTreeMap::from([
        (
            "a".to_string(),
            device(
                "a",
                &[("p1", "00:00:5e:00:53:01")],
                &[("p1", Some(name), "q1", None)],
                true,
            ),
        ),
        ("b".to_string(), b),
    ])
}

#[test]
fn a_neighbour_named_by_an_other_name_links_to_the_device() {
    for (name, other) in [
        ("core-b", "core-b"),
        ("core-b", "core-b.example.net"),
        ("core-b.example.net", "core-b"),
    ] {
        let (p, notes) = peers(&named_pair(name, &[other]));
        assert_eq!(p["a:p1"], ["b/in/q1"], "{name} {other}");
        assert_eq!(p["b:q1"], ["a/in/p1"], "{name} {other}");
        assert!(notes.is_empty(), "{notes:?}");
    }
    let j = join(
        &named_pair("core-b", &["core-b"]),
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    assert!(j.seen.is_empty(), "{:?}", j.seen);
    // With no other name, the record names no device.
    let (p, _) = peers(&named_pair("core-b", &[]));
    assert!(!p.contains_key("a:p1"), "{p:?}");
}

#[test]
fn an_other_name_of_2_devices_names_no_device() {
    let mut devices = named_pair("core-b", &["core-b"]);
    let mut c = device("c", &[("r1", "00:00:5e:00:53:03")], &[], true);
    c.other_names = BTreeSet::from(["core-b".to_string()]);
    devices.insert("c".to_string(), c);
    let (p, _) = peers(&devices);
    assert!(!p.contains_key("a:p1"), "{p:?}");
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let note = "other name core-b on more than one device, no neighbour";
    for d in ["b", "c"] {
        assert!(j.notes[d].iter().any(|n| n == note), "{d} {:?}", j.notes);
    }
}

#[test]
fn one_end_is_enough_when_the_far_device_has_no_section() {
    // The far device is known by the MAC of its port.
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            device(
                "a",
                &[("p1", "00:00:5e:00:53:01")],
                &[("p1", None, "00:00:5e:00:53:09", None)],
                true,
            ),
        ),
        (
            "r".to_string(),
            device("r", &[("eth0", "00:00:5e:00:53:09")], &[], false),
        ),
    ]);
    let (p, _) = peers(&devices);
    assert_eq!(p["a:p1"], ["r/in/eth0"]);
    assert_eq!(p["r:eth0"], ["a/in/p1"]);
}

#[test]
fn a_named_device_with_a_port_mac_as_the_port_id_gives_the_port_of_the_mac() {
    // The far device is named, and its port id is the MAC of its port.
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            device(
                "a",
                &[("p1", "00:00:5e:00:53:01")],
                &[("p1", Some("r"), "00:00:5e:00:53:0a", None)],
                true,
            ),
        ),
        (
            "r".to_string(),
            device(
                "r",
                &[("eth0", "00:00:5e:00:53:09"), ("eth1", "00:00:5e:00:53:0a")],
                &[],
                false,
            ),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["a:p1"], ["r/in/eth1"], "{notes:?}");
    assert_eq!(p["r:eth1"], ["a/in/p1"]);
}

#[test]
fn a_named_peer_cannot_override_a_contradictory_unique_chassis() {
    let ports = [
        ("a", "00:00:5e:00:53:01"),
        ("b", "00:00:5e:00:53:02"),
        ("c", "00:00:5e:00:53:03"),
    ];
    for (chassis, expected) in [
        (Some(ports[1].1), true),
        (Some(ports[2].1), false),
        (None, true),
        (Some(ports[1].1), true),
    ] {
        let mut devices: BTreeMap<_, _> = ports
            .into_iter()
            .map(|(d, address)| {
                let report = [("p1", Some("b"), "p1", chassis)];
                (
                    d.to_owned(),
                    device(
                        d,
                        &[("p1", address)],
                        if d == "a" { &report } else { &[] },
                        d == "a",
                    ),
                )
            })
            .collect();
        for dev in devices.values_mut() {
            dev.channel.insert("p1".into(), "Po1".into());
            dev.entries
                .insert("Po1".into(), FunctionId::new("aggregate"));
            dev.ports.insert("Po1".into(), Some(PortVlans::default()));
        }
        let joined = join(&devices, &BTreeSet::new(), &BTreeSet::new());
        let endpoint = |d: &str| (d.to_owned(), "p1".to_owned());
        assert_eq!(
            joined.member_links.get(&endpoint("a")).cloned(),
            expected.then(|| endpoint("b"))
        );
        assert_eq!(
            joined.member_links.get(&endpoint("b")).cloned(),
            expected.then(|| endpoint("a"))
        );
        assert!(!joined.member_links.contains_key(&endpoint("c")));
        let (paths, notes) = peers(&devices);
        assert_eq!(paths.contains_key("a:Po1"), expected, "{paths:?} {notes:?}");
        if !expected {
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("conflicting neighbour identities"))
            );
        }
    }
}

#[test]
fn a_chassis_mac_names_the_device_and_the_port_name_the_port() {
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            device(
                "a",
                &[("p1", "00:00:5e:00:53:01"), ("p2", "00:00:5e:00:53:03")],
                &[
                    ("p1", None, "eth1", Some("00:00:5e:00:53:09")),
                    ("p2", None, "eth7", Some("00:00:5e:00:53:09")),
                ],
                true,
            ),
        ),
        (
            "r".to_string(),
            device(
                "r",
                &[("eth0", "00:00:5e:00:53:09"), ("eth1", "00:00:5e:00:53:0a")],
                &[],
                false,
            ),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["a:p1"], ["r/in/eth1"]);
    assert!(!p.contains_key("a:p2"));
    assert!(
        notes
            .iter()
            .any(|n| n.starts_with("p2: neighbour r names no port of its own")),
        "{notes:?}"
    );
}

#[test]
fn a_port_that_two_links_claim_has_no_link() {
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            device("a", &[("p1", "00:00:5e:00:53:01")], &[], false),
        ),
        (
            "b".to_string(),
            device(
                "b",
                &[("q1", "00:00:5e:00:53:02")],
                &[("q1", Some("a"), "p1", None)],
                true,
            ),
        ),
        (
            "c".to_string(),
            device(
                "c",
                &[("q1", "00:00:5e:00:53:03")],
                &[("q1", Some("a"), "p1", None)],
                true,
            ),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert!(
        notes.contains(&"p1: 2 links claim the port, no link".to_string()),
        "{notes:?}"
    );
}

#[test]
fn a_neighbour_that_does_not_report_back_gives_no_link() {
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            device(
                "a",
                &[("p1", "00:00:5e:00:53:01")],
                &[("p1", Some("b"), "q1", None)],
                true,
            ),
        ),
        (
            "b".to_string(),
            device("b", &[("q1", "00:00:5e:00:53:02")], &[], true),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert!(notes.contains(&"p1: link not reported back by the neighbour, no link".to_string()));
}

/// A device `s` whose port `port/1` has an uplink record with the MAC of
/// the port `eth0` of `r`.
fn uplink_site() -> Summary {
    let mut s = device(
        "s",
        &[("port/1", "00:00:5e:00:53:01")],
        &[("port/1", None, "00:00:5e:00:53:aa", None)],
        false,
    );
    s.uplink_records.insert("port/1".to_string());
    s
}

#[test]
fn an_uplink_record_links_a_far_port_with_no_row_in_its_neighbour_section() {
    let devices = BTreeMap::from([
        ("s".to_string(), uplink_site()),
        (
            "r".to_string(),
            device("r", &[("eth0", "00:00:5e:00:53:aa")], &[], true),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["s:port/1"], ["r/in/eth0"], "{notes:?}");
    assert_eq!(p["r:eth0"], ["s/in/port/1"], "{notes:?}");
}

/// The device `r` whose port `eth0` has a neighbour row with no name and
/// the chassis MAC `chassis`.
fn router_that_sees(chassis: &str) -> Summary {
    device(
        "r",
        &[("eth0", "00:00:5e:00:53:aa")],
        &[("eth0", None, "Port 1", Some(chassis))],
        true,
    )
}

#[test]
fn an_uplink_record_links_a_far_port_whose_row_has_the_chassis_mac_of_the_device() {
    let mut s = uplink_site();
    s.chassis = Some(mac("00:00:5e:00:53:c1"));
    let devices = BTreeMap::from([
        ("s".to_string(), s),
        ("r".to_string(), router_that_sees("00:00:5e:00:53:c1")),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["s:port/1"], ["r/in/eth0"], "{notes:?}");
    assert_eq!(p["r:eth0"], ["s/in/port/1"], "{notes:?}");
}

#[test]
fn an_uplink_record_gives_no_link_to_a_far_port_whose_row_has_another_chassis_mac() {
    let mut s = uplink_site();
    s.chassis = Some(mac("00:00:5e:00:53:c1"));
    let devices = BTreeMap::from([
        ("s".to_string(), s),
        ("r".to_string(), router_that_sees("00:00:5e:00:53:c2")),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert!(
        notes.contains(&"port/1: link not reported back by the neighbour, no link".to_string()),
        "{notes:?}"
    );
}

#[test]
fn an_uplink_record_gives_no_link_to_a_far_port_with_a_row_of_another_neighbour() {
    let devices = BTreeMap::from([
        ("s".to_string(), uplink_site()),
        (
            "r".to_string(),
            device(
                "r",
                &[("eth0", "00:00:5e:00:53:aa")],
                &[("eth0", Some("x"), "e9", None)],
                true,
            ),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert!(
        notes.contains(&"port/1: link not reported back by the neighbour, no link".to_string()),
        "{notes:?}"
    );
}

#[test]
fn a_host_name_of_more_than_one_device_names_no_neighbour() {
    let rtr = |name: &str, m: &str| Summary {
        host_name: Some("rtr1".to_string()),
        ..device(name, &[("Gi0/0/1", m)], &[], false)
    };
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            device(
                "a",
                &[("p1", "00:00:5e:00:53:01")],
                &[("p1", Some("rtr1"), "Gi0/0/1", None)],
                true,
            ),
        ),
        (
            "site-a-rtr1".to_string(),
            rtr("site-a-rtr1", "00:00:5e:00:53:0a"),
        ),
        (
            "site-b-rtr1".to_string(),
            rtr("site-b-rtr1", "00:00:5e:00:53:0b"),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("host name rtr1 on more than one device")),
        "{notes:?}"
    );
}

#[test]
fn a_mac_on_more_than_one_port_proves_no_link() {
    // An anycast gateway MAC on 2 leaf switches.
    let devices = BTreeMap::from([
        (
            "s".to_string(),
            device(
                "s",
                &[("port/1", "00:00:5e:00:53:01")],
                &[("port/1", None, "00:00:5e:00:53:aa", None)],
                false,
            ),
        ),
        (
            "l1".to_string(),
            device("l1", &[("e1", "00:00:5e:00:53:aa")], &[], false),
        ),
        (
            "l2".to_string(),
            device("l2", &[("e1", "00:00:5e:00:53:aa")], &[], false),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("on more than one port, no link")),
        "{notes:?}"
    );
}

/// A router whose port `eth0` is routed: it has layer 3 addresses and is
/// not a switch port.
fn router(
    name: &str,
    port_mac: &str,
    seen: &[(&str, Option<&str>, &str, Option<&str>)],
) -> Summary {
    let mut r = device(name, &[("eth0", port_mac)], seen, true);
    r.ports.clear();
    r.l3.insert("eth0".to_string(), BTreeMap::new());
    r
}

#[test]
fn the_mac_of_a_routed_far_end_is_known_to_the_switch_port() {
    let mut devices = BTreeMap::from([
        (
            "s".to_string(),
            device(
                "s",
                &[("p1", "00:00:5e:00:53:01")],
                &[("p1", Some("r"), "eth0", None)],
                true,
            ),
        ),
        (
            "r".to_string(),
            router("r", "00:00:5e:00:53:09", &[("eth0", Some("s"), "p1", None)]),
        ),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(j.devices["s"].far_macs["p1"], mac("00:00:5e:00:53:09"));
    // The far end of the router is a switch port, so it has no MAC there.
    assert!(j.devices["r"].far_macs.is_empty());
    // A MAC that another port of the estate has too is no evidence.
    devices.insert(
        "x".to_string(),
        device("x", &[("q1", "00:00:5e:00:53:09")], &[], false),
    );
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(j.devices["s"].peers["p1"].len(), 1);
    assert!(j.devices["s"].far_macs.is_empty());
}

#[test]
fn a_named_neighbour_with_no_device_is_seen_by_its_section() {
    let mut a = device(
        "a",
        &[("p1", "00:00:5e:00:53:01"), ("p2", "00:00:5e:00:53:02")],
        &[],
        true,
    );
    let record = |port: &str, name: Option<&str>, rp: &str, file: &str| Neighbour {
        port: port.to_string(),
        name: name.map(str::to_string),
        remote_port: Some(rp.to_string()),
        chassis: None,
        port_mac: None,
        span: SourceSpan::line(file, 1),
    };
    // A neighbour outside the twin by LLDP and by CDP, the device b of the
    // twin, a record with no name, and a record of another section.
    a.neighbours
        .push(record("p1", Some("x"), "e1", "a/lldp@00"));
    a.neighbours.push(record("p2", Some("y"), "e2", "a/cdp@00"));
    a.neighbours.push(record("p2", Some("b"), "q1", "a/cdp@00"));
    a.neighbours.push(record("p1", None, "e3", "a/lldp@00"));
    a.neighbours
        .push(record("p1", Some("z"), "e4", "a/uplinks@00"));
    // A long name of the device b by its chassis MAC, with a port that b
    // does not have.
    let mut by_chassis = record("p1", Some("b.example.net"), "e9", "a/lldp@00");
    by_chassis.chassis = Some(mac("00:00:5e:00:53:03"));
    a.neighbours.push(by_chassis);
    let devices = BTreeMap::from([
        ("a".to_string(), a),
        (
            "b".to_string(),
            device("b", &[("q1", "00:00:5e:00:53:03")], &[], false),
        ),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let seen: Vec<(&str, &str, &str, &str)> = j
        .seen
        .iter()
        .map(|s| {
            (
                s.device.as_str(),
                s.port.as_str(),
                s.name.as_str(),
                s.protocol,
            )
        })
        .collect();
    assert_eq!(seen, [("a", "p1", "x", "lldp"), ("a", "p2", "y", "cdp")]);
    assert_eq!(j.seen[0].remote_port.as_deref(), Some("e1"));
}

/// A switch `sw` with the edge access port `p1` in VLAN 10, an ARP row of
/// `addr` with the MAC `00:00:5e:00:53:40`, and the MAC table row of that
/// MAC on `p1`.
fn arp_switch(addr: &str) -> Summary {
    let mut s = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], false);
    s.ports.insert(
        "p1".to_string(),
        Some(PortVlans {
            native: Some(10),
            edge: true,
            ..PortVlans::default()
        }),
    );
    let m = mac("00:00:5e:00:53:40");
    s.arp.push((
        Some(10),
        addr.parse().unwrap(),
        m,
        SourceSpan::line("sw/arp", 1),
    ));
    s.macs
        .insert((10, m), ("p1".to_string(), SourceSpan::line("sw/macs", 1)));
    s
}

/// A device with no MAC whose ports the join links by address: the port
/// `port` with the address `addr` in the VRF `vrf`.
fn by_address(name: &str, port: &str, addr: &str, vrf: Option<&str>) -> Summary {
    let mut s = Summary {
        by_address: true,
        ..Summary::default()
    };
    s.entries.insert(
        port.to_string(),
        FunctionId::new(format!("{name}/in/{port}")),
    );
    s.port_addresses.push(PortAddress {
        port: port.to_string(),
        address: addr.parse().unwrap(),
        vlan: None,
        vrf: vrf.map(str::to_string),
        interface: Some(port.to_string()),
        spans: vec![SourceSpan::line(format!("{name}/config"), 1)],
    });
    s
}

/// A router `name` with the routed port `eth1` and its address `addr` in
/// the VRF `vrf`.
fn addressed_router(name: &str, addr: &str, vrf: Option<&str>) -> Summary {
    let mut s = device(name, &[("eth1", "00:00:5e:00:53:21")], &[], false);
    s.ports.clear();
    s.port_addresses.push(PortAddress {
        port: "eth1".to_string(),
        address: addr.parse().unwrap(),
        vlan: None,
        vrf: vrf.map(str::to_string),
        interface: Some("eth1".to_string()),
        spans: vec![SourceSpan::line(format!("{name}/config"), 2)],
    });
    s
}

/// The untagged address `addr` with the prefix length `len` on the port
/// `port` of `s`.
fn on_link(s: &mut Summary, port: &str, addr: &str, len: u8) {
    s.l3.insert(
        port.to_string(),
        BTreeMap::from([(None, vec![(addr.parse().unwrap(), len)])]),
    );
}

/// The address `addr` as the gateway of the port `wan` of `edge`, in the
/// VRF `vrf`.
fn gateway(edge: &mut Summary, addr: &str, vrf: Option<&str>) {
    edge.address_peers.push(AddressPeer {
        port: "wan".to_string(),
        address: addr.parse().unwrap(),
        vrf: vrf.map(str::to_string),
        spans: vec![SourceSpan::line("edge/config", 3)],
    });
}

#[test]
fn an_address_of_one_port_gives_a_link() {
    let mut edge = by_address("edge", "lan", "192.0.2.40", Some("corp"));
    edge.entries
        .insert("wan".to_string(), FunctionId::new("edge/in/wan"));
    on_link(&mut edge, "wan", "198.51.100.10", 24);
    gateway(&mut edge, "198.51.100.1", None);
    let devices = BTreeMap::from([
        ("edge".to_string(), edge),
        ("r".to_string(), addressed_router("r", "198.51.100.1", None)),
        ("sw".to_string(), arp_switch("192.0.2.40")),
    ]);
    let (links, notes) = peers(&devices);
    assert_eq!(links["sw:p1"], ["edge/in/lan"], "{notes:?}");
    assert_eq!(links["edge:lan"], ["sw/in/p1"]);
    assert_eq!(links["edge:wan"], ["r/in/eth1"]);
    assert_eq!(links["r:eth1"], ["edge/in/wan"]);
}

#[test]
fn an_address_of_2_ports_gives_no_link_and_a_note() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", None);
    gateway(&mut edge, "198.51.100.1", None);
    let devices = BTreeMap::from([
        ("edge".to_string(), edge),
        (
            "r1".to_string(),
            addressed_router("r1", "198.51.100.1", None),
        ),
        (
            "r2".to_string(),
            addressed_router("r2", "198.51.100.1", None),
        ),
    ]);
    let (links, notes) = peers(&devices);
    assert!(links.is_empty(), "{links:?}");
    assert!(
        notes.contains(&"wan: 198.51.100.1 is on more than one port, no link".to_string()),
        "{notes:?}"
    );
}

#[test]
fn a_shared_public_address_gives_no_link() {
    let mut e1 = by_address("e1", "lan", "192.0.2.41", None);
    e1.shared_addresses.insert("203.0.113.5".parse().unwrap());
    let mut e2 = by_address("e2", "lan", "192.0.2.42", None);
    e2.shared_addresses.insert("203.0.113.5".parse().unwrap());
    let devices = BTreeMap::from([
        ("e1".to_string(), e1),
        ("e2".to_string(), e2),
        ("sw".to_string(), arp_switch("203.0.113.5")),
    ]);
    let (links, notes) = peers(&devices);
    assert!(links.is_empty(), "{links:?}");
    assert!(
        notes.contains(&"ARP row 203.0.113.5 is a shared address, no link".to_string()),
        "{notes:?}"
    );
}

#[test]
fn an_address_of_a_device_linked_by_address_is_no_endpoint() {
    let devices = BTreeMap::from([
        (
            "edge".to_string(),
            by_address("edge", "lan", "192.0.2.40", None),
        ),
        ("sw".to_string(), arp_switch("192.0.2.40")),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert!(
        j.devices.get("sw").is_none_or(|x| x.endpoints.is_empty()),
        "an endpoint is placed"
    );
    let notes: Vec<&String> = j.notes.values().flatten().collect();
    assert!(
        notes
            .iter()
            .any(|n| n.ends_with("an address of a device of the twin, not an endpoint")),
        "{notes:?}"
    );
}

#[test]
fn an_address_in_another_vrf_gives_no_link() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", Some("blue"));
    gateway(&mut edge, "198.51.100.1", Some("blue"));
    let devices = BTreeMap::from([
        ("edge".to_string(), edge),
        (
            "r".to_string(),
            addressed_router("r", "198.51.100.1", Some("red")),
        ),
    ]);
    let (links, notes) = peers(&devices);
    assert!(links.is_empty(), "{links:?}");
    assert!(
        notes.contains(&"wan: 198.51.100.1 is in another VRF, no link".to_string()),
        "{notes:?}"
    );
}

/// A switch `name` with the SVI of VLAN 10 and its address `addr`.
fn svi(name: &str, addr: &str) -> Summary {
    let mut s = device(name, &[], &[], false);
    s.port_addresses.push(PortAddress {
        port: "Vlan10".to_string(),
        address: addr.parse().unwrap(),
        vlan: Some(10),
        vrf: None,
        interface: Some("Vlan10".to_string()),
        spans: vec![SourceSpan::line(format!("{name}/config"), 4)],
    });
    s
}

#[test]
fn a_gateway_on_an_svi_gives_no_link_and_a_note() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", None);
    gateway(&mut edge, "198.51.100.1", None);
    let devices = BTreeMap::from([
        ("edge".to_string(), edge),
        ("sw".to_string(), svi("sw", "198.51.100.1")),
    ]);
    let (links, notes) = peers(&devices);
    assert!(links.is_empty(), "{links:?}");
    assert!(
        notes.contains(&"wan: 198.51.100.1 on VLAN 10 of sw, no link".to_string()),
        "{notes:?}"
    );
}

#[test]
fn a_gateway_on_an_svi_and_on_a_routed_port_gives_no_link() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", None);
    gateway(&mut edge, "198.51.100.1", None);
    let devices = BTreeMap::from([
        ("edge".to_string(), edge),
        ("r".to_string(), addressed_router("r", "198.51.100.1", None)),
        ("sw".to_string(), svi("sw", "198.51.100.1")),
    ]);
    let (links, notes) = peers(&devices);
    assert!(links.is_empty(), "{links:?}");
    assert!(
        notes.contains(&"wan: 198.51.100.1 is on more than one port, no link".to_string()),
        "{notes:?}"
    );
}

/// An account with the Fabric ports `fp-a` and `fp-b`, each bound to a
/// port of a switch.
fn account(bindings: &[(&str, &str, &str)]) -> Summary {
    let mut s = Summary::default();
    for p in ["fp-a", "fp-b"] {
        s.entries.insert(
            format!("port/{p}"),
            FunctionId::new(format!("acct/port/{p}/in")),
        );
    }
    for (i, (port, device, far)) in bindings.iter().enumerate() {
        s.bindings.push(Binding {
            port: format!("port/{port}"),
            device: (*device).to_string(),
            far_port: (*far).to_string(),
            span: SourceSpan::line("acct/bindings", u32::try_from(i + 1).unwrap()),
        });
    }
    s
}

#[test]
fn a_binding_links_a_fabric_port_with_no_record_at_the_far_end() {
    let devices = BTreeMap::from([
        (
            "acct".to_string(),
            account(&[("fp-a", "sw-a", "e1"), ("fp-b", "sw-b", "e1")]),
        ),
        (
            "sw-a".to_string(),
            device("sw-a", &[("e1", "00:00:5e:00:53:01")], &[], true),
        ),
        (
            "sw-b".to_string(),
            device("sw-b", &[("e1", "00:00:5e:00:53:02")], &[], true),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["acct:port/fp-a"], ["sw-a/in/e1"]);
    assert_eq!(p["sw-a:e1"], ["acct/port/fp-a/in"]);
    assert_eq!(p["sw-b:e1"], ["acct/port/fp-b/in"]);
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(p.len(), 4);
    assert_eq!(p["acct:port/fp-b"], ["sw-b/in/e1"]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    for (device, port, n) in [
        ("acct", "port/fp-a", 1),
        ("acct", "port/fp-b", 2),
        ("sw-a", "e1", 1),
        ("sw-b", "e1", 2),
    ] {
        assert!(
            j.devices[device].peers[port][0]
                .provenance
                .contains(&SourceSpan::line("acct/bindings", n)),
            "{device} {port}"
        );
    }
}

#[test]
fn a_binding_replaces_a_direct_neighbour_link_across_the_circuit() {
    let devices = BTreeMap::from([
        (
            "acct".to_string(),
            account(&[("fp-a", "sw-a", "e1"), ("fp-b", "sw-b", "e1")]),
        ),
        (
            "sw-a".to_string(),
            device(
                "sw-a",
                &[("e1", "00:00:5e:00:53:01")],
                &[("e1", Some("sw-b"), "e1", None)],
                true,
            ),
        ),
        (
            "sw-b".to_string(),
            device(
                "sw-b",
                &[("e1", "00:00:5e:00:53:02")],
                &[("e1", Some("sw-a"), "e1", None)],
                true,
            ),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["sw-a:e1"], ["acct/port/fp-a/in"]);
    assert_eq!(p["sw-b:e1"], ["acct/port/fp-b/in"]);
    assert!(
        notes
            .iter()
            .any(|n| n == "e1: a binding replaces the link of the neighbour records"),
        "{notes:?}"
    );
}

#[test]
fn a_binding_to_a_port_that_the_twin_does_not_have_gives_a_note_and_no_link() {
    let devices = BTreeMap::from([
        (
            "acct".to_string(),
            account(&[("fp-a", "sw-a", "e9"), ("fp-b", "sw-x", "e1")]),
        ),
        (
            "sw-a".to_string(),
            device("sw-a", &[("e1", "00:00:5e:00:53:01")], &[], true),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert_eq!(
        notes,
        [
            "port/fp-a: the binding names the port e9 of sw-a, which is not a lowered port",
            "port/fp-b: the binding names the device sw-x, which is not in the twin",
        ]
    );
}

/// A switch with the trunk `e1` of the VLANs `tagged`.
fn trunk(name: &str, tagged: &[u16]) -> Summary {
    let mut s = device(name, &[("e1", "00:00:5e:00:53:0e")], &[], true);
    s.port_macs.clear();
    s.ports.insert(
        "e1".into(),
        Some(PortVlans {
            native: None,
            tagged: tagged.iter().copied().collect(),
            edge: false,
        }),
    );
    s
}

/// An ARP row on the near switch can only identify the far host
/// when the circuit carries the tag on both trunks.
fn fabric_walk(devices: &BTreeMap<String, Summary>, a: u16, b: u16, carries: bool) {
    let m = mac("00:00:5e:00:53:41");
    for (near, far, from, to) in [("sw-a", "sw-b", a, b), ("sw-b", "sw-a", b, a)] {
        let mut d = devices.clone();
        let source = d.get_mut(near).unwrap();
        source.arp.push((
            Some(from),
            "192.0.2.41".parse().unwrap(),
            m,
            SourceSpan::line("near/arp", 1),
        ));
        source
            .macs
            .insert((from, m), ("e1".into(), SourceSpan::line("near/mac", 1)));
        let dest = d.get_mut(far).unwrap();
        dest.ports.insert(
            "e5".into(),
            Some(PortVlans {
                native: Some(to),
                edge: true,
                ..PortVlans::default()
            }),
        );
        dest.macs
            .insert((to, m), ("e5".into(), SourceSpan::line("far/mac", 1)));
        let j = join(&d, &BTreeSet::new(), &BTreeSet::new());
        assert_eq!(
            placed(&j).len(),
            usize::from(carries),
            "{near}:{from} {far}:{to} {:?}",
            j.notes
        );
        if carries {
            let at = &j.devices[far].endpoints[0];
            assert_eq!(at.port, "e5");
            assert_eq!(at.mac, m);
            assert_eq!(
                at.addrs,
                [(
                    "192.0.2.41".parse().unwrap(),
                    SourceSpan::line("near/arp", 1)
                )]
            );
        }
    }
}

#[test]
fn a_circuit_vlan_that_a_bound_port_does_not_carry_gives_a_note() {
    let mut acct = account(&[("fp-a", "sw-a", "e1"), ("fp-b", "sw-b", "e1")]);
    for (c, va, vb) in [("c1", 100, 200), ("c2", 300, 300)] {
        acct.transits.push(Transit {
            circuit: c.into(),
            a: ("port/fp-a".into(), Some(va)),
            b: ("port/fp-b".into(), Some(vb)),
            span: SourceSpan::line("acct/connections", 1),
        });
    }
    let devices = BTreeMap::from([
        ("acct".to_string(), acct),
        ("sw-a".to_string(), trunk("sw-a", &[100])),
        ("sw-b".to_string(), trunk("sw-b", &[100])),
    ]);
    let (_, notes) = peers(&devices);
    assert_eq!(
        notes,
        [
            "circuit c1: the bound port does not carry VLAN 200 on sw-b e1",
            "circuit c2: no bound port carries its VLAN: VLAN 300 on sw-a e1, VLAN 300 on sw-b e1",
        ]
    );
    fabric_walk(&devices, 100, 200, false);
    fabric_walk(&devices, 300, 300, false);
    let mut admitted = devices;
    admitted.insert("sw-b".into(), trunk("sw-b", &[100, 200]));
    fabric_walk(&admitted, 100, 200, true);
    fabric_walk(&admitted, 300, 300, false);
}

/// An account with a Fabric port and an operator binding for each of
/// `bindings`, and the circuits `circuits` of 1 tag at each end.
fn fabric_account(
    bindings: &[(&str, &str, &str)],
    circuits: &[(&str, &str, u16, &str, u16)],
) -> Summary {
    let mut s = account(bindings);
    for (p, _, _) in bindings {
        let port = format!("port/{p}");
        s.entries
            .insert(port.clone(), FunctionId::new(format!("acct/{port}/in")));
        s.fabric_ports.push(FabricPortName {
            port,
            name: (*p).to_string(),
            cross_connects: Vec::new(),
        });
    }
    for (c, a, va, b, vb) in circuits {
        s.transits.push(Transit {
            circuit: (*c).into(),
            a: (format!("port/{a}"), Some(*va)),
            b: (format!("port/{b}"), Some(*vb)),
            span: SourceSpan::line("acct/connections", 1),
        });
    }
    s
}

#[test]
fn a_vlan_at_3_sites_with_1_circuit_gives_a_note_of_the_site_alone() {
    let devices = BTreeMap::from([
        (
            "acct".to_string(),
            fabric_account(
                &[
                    ("fp-a", "sw-a", "e1"),
                    ("fp-b", "sw-b", "e1"),
                    ("fp-c", "sw-c", "e1"),
                ],
                &[("c1", "fp-a", 100, "fp-b", 100)],
            ),
        ),
        ("sw-a".to_string(), trunk("sw-a", &[100])),
        ("sw-b".to_string(), trunk("sw-b", &[100])),
        ("sw-c".to_string(), trunk("sw-c", &[100])),
    ]);
    let (_, notes) = peers(&devices);
    assert_eq!(
        notes,
        ["VLAN 100: no circuit or link joins the sites [sw-a e1, sw-b e1] and [sw-c e1]"]
    );
}

#[test]
fn a_vlan_that_a_circuit_joins_gives_no_note() {
    let devices = BTreeMap::from([
        (
            "acct".to_string(),
            fabric_account(
                &[("fp-a", "sw-a", "e1"), ("fp-b", "sw-b", "e1")],
                &[("c1", "fp-a", 100, "fp-b", 100)],
            ),
        ),
        ("sw-a".to_string(), trunk("sw-a", &[100])),
        ("sw-b".to_string(), trunk("sw-b", &[100])),
    ]);
    let (_, notes) = peers(&devices);
    assert!(notes.is_empty(), "{notes:?}");
    fabric_walk(&devices, 100, 100, true);
}

#[test]
fn a_link_whose_2_ends_have_the_vlan_joins_2_sites() {
    let mut sw_b = trunk("sw-b", &[100]);
    let mut sw_c = trunk("sw-c", &[100]);
    for (s, name, far, m) in [
        (&mut sw_b, "sw-b", "sw-c", "00:00:5e:00:53:21"),
        (&mut sw_c, "sw-c", "sw-b", "00:00:5e:00:53:22"),
    ] {
        s.entries
            .insert("e2".into(), FunctionId::new(format!("{name}/in/e2")));
        s.port_macs.insert("e2".into(), mac(m));
        s.ports.insert(
            "e2".into(),
            Some(PortVlans {
                native: None,
                tagged: BTreeSet::from([100]),
                edge: false,
            }),
        );
        s.neighbours.push(Neighbour {
            port: "e2".into(),
            name: Some(far.into()),
            remote_port: Some("e2".into()),
            chassis: None,
            port_mac: None,
            span: SourceSpan::line(format!("{name}/neighbours"), 1),
        });
    }
    let devices = BTreeMap::from([
        (
            "acct".to_string(),
            fabric_account(
                &[
                    ("fp-a", "sw-a", "e1"),
                    ("fp-b", "sw-b", "e1"),
                    ("fp-c", "sw-c", "e1"),
                ],
                &[("c1", "fp-a", 100, "fp-b", 100)],
            ),
        ),
        ("sw-a".to_string(), trunk("sw-a", &[100])),
        ("sw-b".to_string(), sw_b),
        ("sw-c".to_string(), sw_c),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["sw-b:e2"], ["sw-c/in/e2"]);
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn a_fabric_port_name_matches_as_a_whole_word_and_a_cable_id_after_its_label() {
    assert!(names_fabric_port("to EQX-DC1-01 trunk", "eqx-dc1-01"));
    assert!(!names_fabric_port("to EQX-DC1-011 trunk", "EQX-DC1-01"));
    assert!(!names_fabric_port("to XEQX-DC1-01", "EQX-DC1-01"));
    assert!(names_fabric_port("uplink [port dc1.a] spare", "port dc1.a"));
    assert!(!names_fabric_port("uplink port dc1.ab", "port dc1.a"));
    assert!(!names_fabric_port("anything", ""));
    assert_eq!(cable_ids("EQX-DC1-01 CCID: 12345"), ["12345"]);
    assert_eq!(cable_ids("cable id 777, xccid9"), ["777"]);
    assert_eq!(cable_ids("CABLE  ID:42 xccid 5"), ["42"]);
    assert!(cable_ids("no id here").is_empty());
}

/// An account with the Fabric ports `fp-a` (`EQX-A`, cross connect 111)
/// and `fp-b` (`EQX-B`, cross connect 222), and the operator bindings.
fn named_account(bindings: &[(&str, &str, &str)]) -> Summary {
    let mut s = account(bindings);
    for (p, name, cc) in [("fp-a", "EQX-A", "111"), ("fp-b", "EQX-B", "222")] {
        s.fabric_ports.push(FabricPortName {
            port: format!("port/{p}"),
            name: name.into(),
            cross_connects: vec![cc.into()],
        });
    }
    s
}

/// A switch with the ports `e1` and `e2` and their descriptions.
fn described(name: &str, descriptions: &[(&str, &str)]) -> Summary {
    let mut s = device(
        name,
        &[("e1", "00:00:5e:00:53:31"), ("e2", "00:00:5e:00:53:32")],
        &[],
        true,
    );
    s.port_macs.clear();
    for (p, d) in descriptions {
        s.descriptions.insert(
            (*p).to_string(),
            (
                (*d).to_string(),
                SourceSpan::line(format!("{name}/config"), 1),
            ),
        );
    }
    s
}

fn estate_of(acct: Summary, a: Summary, b: Summary) -> BTreeMap<String, Summary> {
    BTreeMap::from([
        ("acct".to_string(), acct),
        ("sw-a".to_string(), a),
        ("sw-b".to_string(), b),
    ])
}

#[test]
fn a_description_with_the_name_and_a_matching_cable_id_links_the_port() {
    let devices = estate_of(
        named_account(&[]),
        described("sw-a", &[("e1", "EQX-A CCID 111")]),
        described("sw-b", &[("e1", "to eqx-b")]),
    );
    let (p, notes) = peers(&devices);
    assert_eq!(p["sw-a:e1"], ["acct/port/fp-a/in"]);
    assert_eq!(p["sw-b:e1"], ["acct/port/fp-b/in"]);
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn a_cable_id_of_another_cross_connect_is_a_conflict_and_links_nothing() {
    let devices = estate_of(
        named_account(&[]),
        described("sw-a", &[("e1", "EQX-A CCID 999")]),
        described("sw-b", &[]),
    );
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert_eq!(
        notes,
        [
            "e1: the description names the Fabric port EQX-A with the cable id 999, which is no cross connect of the port, no link"
        ]
    );
}

#[test]
fn a_description_of_2_fabric_ports_and_a_fabric_port_of_2_descriptions_link_nothing() {
    let devices = estate_of(
        named_account(&[]),
        described("sw-a", &[("e1", "EQX-A and EQX-B")]),
        described("sw-b", &[("e1", "EQX-B"), ("e2", "EQX-B spare")]),
    );
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert_eq!(
        notes,
        [
            "port/fp-b: the descriptions of sw-b e1, sw-b e2 name the Fabric port EQX-B, no link",
            "e1: the description names the Fabric ports EQX-A, EQX-B, no link",
        ]
    );
}

#[test]
fn an_operator_binding_wins_over_a_description() {
    let devices = estate_of(
        named_account(&[("fp-a", "sw-b", "e2")]),
        described("sw-a", &[("e1", "EQX-A")]),
        described("sw-b", &[]),
    );
    let (p, _) = peers(&devices);
    assert_eq!(p["sw-b:e2"], ["acct/port/fp-a/in"]);
    assert!(!p.contains_key("sw-a:e1"), "{p:?}");
}

/// Adds the edge access port `port` in the VLAN `vlan` to `s`, with an ARP
/// row of `addr` and the MAC table row of the MAC `m` on that port.
fn host_on(s: &mut Summary, port: &str, vlan: u16, addr: &str, m: &str) {
    s.ports.insert(
        port.to_string(),
        Some(PortVlans {
            native: Some(vlan),
            edge: true,
            ..PortVlans::default()
        }),
    );
    let m = mac(m);
    let row = u32::try_from(s.arp.len() + 1).unwrap();
    let ip = addr.parse().unwrap();
    s.arp
        .push((Some(vlan), ip, m, SourceSpan::line("arp", row)));
    let at = (port.to_string(), SourceSpan::line("macs", row));
    s.macs.insert((vlan, m), at);
}

/// The MAC of the host table entry of `addr`.
fn host_mac(hosts: &impl PrefixTable<HostMac>, addr: &str) -> Option<Mac> {
    let p = Prefix::host(addr.parse().unwrap());
    hosts.get(&p).map(|h| h.mac)
}

#[test]
fn the_endpoints_of_one_vlan_share_one_host_table() {
    let ports = [("p1", "00:00:5e:00:53:01"), ("p2", "00:00:5e:00:53:02")];
    let mut sw = device("sw", &ports, &[], false);
    host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    host_on(&mut sw, "p2", 10, "192.0.2.42", "00:00:5e:00:53:42");
    let devices = BTreeMap::from([("sw".to_string(), sw)]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let e = &j.devices["sw"].endpoints;
    assert_eq!(e.len(), 2);
    assert!(Arc::ptr_eq(&e[0].hosts, &e[1].hosts));
    let t = &*e[0].hosts;
    assert_eq!(host_mac(t, "192.0.2.41"), Some(mac("00:00:5e:00:53:41")));
    assert_eq!(host_mac(t, "192.0.2.42"), Some(mac("00:00:5e:00:53:42")));
}

/// An interface of the device `device` on the port `port` whose MAC is not
/// known.
fn unknown_mac(device: &str, port: Option<&str>) -> UnknownMac {
    UnknownMac {
        device: device.to_string(),
        port: port.map(str::to_string),
        tag: None,
        svi: None,
        reason: format!("{device}: links row not read"),
    }
}

/// The ids of the endpoints of each device of a join.
fn placed(j: &rsim_ingest::links::Joined) -> Vec<String> {
    j.devices
        .values()
        .flat_map(|x| x.endpoints.iter().map(|e| e.id.clone()))
        .collect()
}

#[test]
fn a_mac_that_is_not_known_skips_only_the_hosts_of_its_layer_2_component() {
    let ports = [
        ("p1", "00:00:5e:00:53:01"),
        ("p2", "00:00:5e:00:53:02"),
        ("p3", "00:00:5e:00:53:03"),
    ];
    let mut sw = device("sw", &ports, &[], false);
    host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    host_on(&mut sw, "p2", 20, "192.0.2.42", "00:00:5e:00:53:42");
    sw.ports.insert(
        "p3".to_string(),
        Some(PortVlans {
            native: Some(10),
            ..PortVlans::default()
        }),
    );
    let devices = BTreeMap::from([("sw".to_string(), sw)]);
    let places = |unknown: &[UnknownMac]| {
        let j = join_with(&devices, &BTreeSet::new(), &BTreeSet::new(), unknown);
        (placed(&j), j.notes.get("sw").cloned().unwrap_or_default())
    };
    let (h10, h20) = ("sw/vlan10/00:00:5e:00:53:41", "sw/vlan20/00:00:5e:00:53:42");
    assert_eq!(places(&[]).0, [h10, h20]);
    // The interface on p3 is in VLAN 10.
    let (ids, notes) = places(&[unknown_mac("sw", Some("p3"))]);
    assert_eq!(ids, [h20]);
    assert!(
        notes.contains(
            &"sw/vlan10/00:00:5e:00:53:41: MAC of a collected device not known (sw: links row not read), not an endpoint"
                .to_string()
        ),
        "{notes:?}"
    );
    // An interface that is not known gates each VLAN of its device.
    assert_eq!(places(&[unknown_mac("sw", None)]).0, Vec::<String>::new());
    // A device that is not in the join gates no VLAN.
    assert_eq!(places(&[unknown_mac("r9", None)]).0, [h10, h20]);
}

#[test]
fn a_mac_that_is_not_known_skips_the_hosts_across_a_tunnel_segment() {
    crate::cases::check!(
        a_mac_that_is_not_known_skips_the_hosts_across_a_tunnel_segment_case,
        one_segment_on_2_tunnel_ends_joins_their_host_tables,
    );
}

fn a_mac_that_is_not_known_skips_the_hosts_across_a_tunnel_segment_case() {
    let a = (10, "192.0.2.41", "00:00:5e:00:53:41");
    let b = (20, "192.0.2.42", "00:00:5e:00:53:42");
    let c = (10, "192.0.2.43", "00:00:5e:00:53:43");
    let devices = BTreeMap::from([
        (
            "leaf1".to_string(),
            vtep("leaf1", "198.51.100.1", "198.51.100.2", 10010, a),
        ),
        (
            "leaf2".to_string(),
            vtep("leaf2", "198.51.100.2", "198.51.100.1", 10010, b),
        ),
        (
            "leaf3".to_string(),
            vtep("leaf3", "198.51.100.3", "198.51.100.1", 10020, c),
        ),
    ]);
    let base = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(placed(&base).len(), 3, "{:?}", placed(&base));
    // The interface on p1 of leaf1 is in VLAN 10, which segment 10010 joins
    // to VLAN 20 of leaf2.
    let j = join_with(
        &devices,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &[unknown_mac("leaf1", Some("p1"))],
    );
    assert_eq!(placed(&j), ["leaf3/vlan10/00:00:5e:00:53:43"]);
}

/// A switch `name` with the tunnel end `addr` that knows `peer`, and the
/// segment identifier `segment` on the VLAN of the host `host`.
fn vtep(name: &str, addr: &str, peer: &str, segment: u32, host: (u16, &str, &str)) -> Summary {
    let mut s = device(name, &[("p1", "00:00:5e:00:53:01")], &[], false);
    let (vlan, ip, m) = host;
    host_on(&mut s, "p1", vlan, ip, m);
    s.tunnel = Some(TunnelSummary {
        address: Some(addr.parse().unwrap()),
        peers: BTreeSet::from([peer.parse().unwrap()]),
        segments: BTreeMap::from([(vlan, segment)]),
        ..TunnelSummary::default()
    });
    s
}

fn one_segment_on_2_tunnel_ends_joins_their_host_tables() {
    let a = (10, "192.0.2.41", "00:00:5e:00:53:41");
    let b = (20, "192.0.2.42", "00:00:5e:00:53:42");
    let c = (10, "192.0.2.43", "00:00:5e:00:53:43");
    let devices = BTreeMap::from([
        (
            "leaf1".to_string(),
            vtep("leaf1", "198.51.100.1", "198.51.100.2", 10010, a),
        ),
        (
            "leaf2".to_string(),
            vtep("leaf2", "198.51.100.2", "198.51.100.1", 10010, b),
        ),
        (
            "leaf3".to_string(),
            vtep("leaf3", "198.51.100.3", "198.51.100.1", 10020, c),
        ),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let hosts = |d: &str| Arc::clone(&j.devices[d].endpoints[0].hosts);
    let (h1, h2, h3) = (hosts("leaf1"), hosts("leaf2"), hosts("leaf3"));
    assert_eq!(host_mac(&*h1, b.1), Some(mac(b.2)));
    assert_eq!(host_mac(&*h2, a.1), Some(mac(a.2)));
    assert_eq!(host_mac(&*h1, c.1), None);
    assert_eq!(host_mac(&*h3, a.1), None);
}

#[test]
fn a_changed_tunnel_end_gives_each_tunnel_end_the_tunnel_ends_of_the_twin() {
    let routed = |mut s: Summary, addr: &str| {
        if let Some(t) = s.tunnel.as_mut() {
            t.routed = Some(addr.parse().unwrap());
        }
        s
    };
    let a = (10, "192.0.2.41", "00:00:5e:00:53:41");
    let b = (10, "192.0.2.42", "00:00:5e:00:53:42");
    let mut devices = BTreeMap::from([
        (
            "leaf1".to_string(),
            routed(
                vtep("leaf1", "198.51.100.1", "198.51.100.2", 10010, a),
                "198.51.100.1",
            ),
        ),
        (
            "leaf2".to_string(),
            routed(
                vtep("leaf2", "198.51.100.2", "198.51.100.1", 10010, b),
                "198.51.100.2",
            ),
        ),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    for d in ["leaf1", "leaf2"] {
        assert!(j.devices[d].tunnel_ends.is_empty(), "{d}");
        assert!(!j.devices[d].tunnel_changed, "{d}");
    }
    devices.get_mut("leaf2").unwrap().tunnel_changed = true;
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let ends: BTreeSet<std::net::IpAddr> = BTreeSet::from([
        "198.51.100.1".parse().unwrap(),
        "198.51.100.2".parse().unwrap(),
    ]);
    for d in ["leaf1", "leaf2"] {
        let x = &j.devices[d];
        assert!(x.tunnel_changed, "{d}");
        assert_eq!(
            x.tunnel_ends.keys().copied().collect::<BTreeSet<_>>(),
            ends,
            "{d}"
        );
    }
}

#[test]
fn peer_edits_reach_old_and_new_sources_but_leave_the_other_fabric_intact() {
    let mut devices = BTreeMap::new();
    for (n, peer) in [(1, 2), (2, 1), (3, 4), (4, 3), (5, 6), (6, 5)] {
        let name = format!("leaf{n}");
        let mac = format!("00:00:5e:00:53:0{n}");
        let s = vtep(
            &name,
            &format!("198.51.100.{n}"),
            &format!("198.51.100.{peer}"),
            if n > 4 { 10030 } else { 10010 },
            (10, &format!("192.0.2.{n}"), &mac),
        );
        devices.insert(name, s);
    }
    // leaf1 knows the old .2, leaf3 has a reference to the new .7 and
    // a separate working .4. leaf5 and leaf6 are disjoint.
    let old: std::net::IpAddr = "198.51.100.2".parse().unwrap();
    let new: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    devices
        .get_mut("leaf3")
        .unwrap()
        .tunnel
        .as_mut()
        .unwrap()
        .references
        .insert(new);
    let base = devices.clone();
    let moved = devices.get_mut("leaf2").unwrap();
    moved.tunnel_changed = true;
    moved.changed_tunnel_addresses.insert(old);
    moved.tunnel.as_mut().unwrap().address = Some(new);
    for switches in [&devices, &base, &devices] {
        let j = join(switches, &BTreeSet::new(), &BTreeSet::new());
        let edited = switches["leaf2"].tunnel_changed;
        for (leaf, address) in [("leaf1", old), ("leaf3", new)] {
            let x = &j.devices[leaf];
            assert_eq!(x.tunnel_changed, edited);
            assert_eq!(
                x.changed_tunnel_peers,
                if edited {
                    BTreeSet::from([address])
                } else {
                    BTreeSet::new()
                }
            );
        }
        assert_eq!(j.devices["leaf2"].tunnel_changed, edited);
        assert!(j.devices["leaf2"].changed_tunnel_peers.is_empty());
        for leaf in ["leaf4", "leaf5", "leaf6"] {
            assert!(!j.devices[leaf].tunnel_changed, "{leaf}");
            assert!(j.devices[leaf].changed_tunnel_peers.is_empty(), "{leaf}");
        }
    }
}

/// A node with the uplink `nic0` and the MAC `declared` and the address
/// `address` behind it.
fn node(declared: &str, address: Option<&str>) -> Summary {
    let mut s = Summary::default();
    s.entries
        .insert("nic0".to_string(), FunctionId::new("node/nic0/in"));
    s.behind.insert(
        "nic0".to_string(),
        Behind {
            addresses: address
                .map(|a| (a.parse().unwrap(), SourceSpan::line("node/network", 1)))
                .into_iter()
                .collect(),
            macs: vec![Declared {
                mac: mac(declared),
                tag: None,
                span: SourceSpan::line("node/guest_config", 1),
            }],
        },
    );
    s
}

/// A switch with the edge port `p1` and a sighting of `seen` on it.
fn seeing(name: &str, seen: &str, address: Option<&str>) -> Summary {
    let mut s = device(name, &[("p1", "00:00:5e:00:53:01")], &[], false);
    s.port_macs.clear();
    s.sightings.push(Sighting {
        port: "p1".to_string(),
        mac: mac(seen),
        address: address.map(|a| a.parse().unwrap()),
        edge: true,
        span: SourceSpan::line(format!("{name}/clients"), 1),
    });
    s
}

#[test]
fn a_declared_mac_on_1_edge_port_links_the_port_to_the_uplink_and_is_no_endpoint() {
    let devices = BTreeMap::from([
        ("node".to_string(), node("00:00:5e:00:53:40", None)),
        ("sw".to_string(), arp_switch("192.0.2.40")),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let sw = &j.devices["sw"];
    assert_eq!(sw.peers["p1"][0].target.as_str(), "node/nic0/in");
    assert_eq!(
        j.devices["node"].peers["nic0"][0].target.as_str(),
        "sw/in/p1"
    );
    assert_eq!(sw.declared["p1"][0].mac, mac("00:00:5e:00:53:40"));
    assert!(sw.endpoints.is_empty(), "an endpoint is placed");
    let notes: Vec<&String> = j.notes.values().flatten().collect();
    assert!(
        notes
            .iter()
            .any(|n| n.ends_with("a MAC that a device declares, not an endpoint")),
        "{notes:?}"
    );
}

#[test]
fn an_address_behind_an_uplink_seen_on_1_edge_port_links_and_gives_the_sightings() {
    let devices = BTreeMap::from([
        (
            "node".to_string(),
            node("00:00:5e:00:53:41", Some("192.0.2.20")),
        ),
        (
            "sw".to_string(),
            seeing("sw", "00:00:5e:00:53:42", Some("192.0.2.20")),
        ),
        (
            "r1".to_string(),
            seeing("r1", "00:00:5e:00:53:41", Some("192.0.2.41")),
        ),
    ]);
    let mut devices = devices;
    devices.get_mut("r1").unwrap().sightings[0].edge = false;
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(
        j.devices["sw"].peers["p1"][0].target.as_str(),
        "node/nic0/in"
    );
    let seen = &j.devices["node"].seen_addresses[&mac("00:00:5e:00:53:41")];
    assert_eq!(seen[0].0, "192.0.2.41".parse::<std::net::IpAddr>().unwrap());
}

#[test]
fn a_declared_mac_on_no_edge_port_or_on_2_edge_ports_gives_no_link_and_a_note() {
    let devices = BTreeMap::from([("node".to_string(), node("00:00:5e:00:53:43", None))]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty());
    assert!(
        notes.iter().any(|n| n.starts_with("nic0: no edge port")),
        "{notes:?}"
    );
    let devices = BTreeMap::from([
        ("node".to_string(), node("00:00:5e:00:53:43", None)),
        ("sw1".to_string(), seeing("sw1", "00:00:5e:00:53:43", None)),
        ("sw2".to_string(), seeing("sw2", "00:00:5e:00:53:43", None)),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert!(
        notes.iter().any(|n| n.contains("are seen on 2 edge ports")),
        "{notes:?}"
    );
}

#[test]
fn the_address_decides_the_port_and_a_declared_mac_on_another_edge_port_gives_a_note() {
    let devices = BTreeMap::from([
        (
            "node".to_string(),
            node("00:00:5e:00:53:44", Some("192.0.2.21")),
        ),
        (
            "sw1".to_string(),
            seeing("sw1", "00:00:5e:00:53:45", Some("192.0.2.21")),
        ),
        ("sw2".to_string(), seeing("sw2", "00:00:5e:00:53:44", None)),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(
        j.devices["node"].peers["nic0"][0].target.as_str(),
        "sw1/in/p1"
    );
    assert!(
        j.devices
            .get("sw2")
            .is_none_or(|e| !e.peers.contains_key("p1"))
    );
    let seen = &j.devices["node"].seen_elsewhere[&mac("00:00:5e:00:53:44")];
    assert_eq!(
        seen.iter()
            .map(|(d, p, _)| (d.as_str(), p.as_str()))
            .collect::<Vec<_>>(),
        vec![("sw2", "p1")]
    );
    let notes: Vec<&String> = j.notes.values().flatten().collect();
    assert!(
        notes
            .iter()
            .any(|n| *n == "nic0: the declared MAC 00:00:5e:00:53:44 is seen on sw2 p1"),
        "{notes:?}"
    );
}

#[test]
fn a_declared_mac_does_not_decide_the_port_of_an_uplink_with_an_address() {
    let devices = BTreeMap::from([
        (
            "node".to_string(),
            node("00:00:5e:00:53:46", Some("192.0.2.22")),
        ),
        ("sw".to_string(), seeing("sw", "00:00:5e:00:53:46", None)),
    ]);
    let (p, notes) = peers(&devices);
    assert!(p.is_empty(), "{p:?}");
    assert!(
        notes
            .iter()
            .any(|n| n.starts_with("nic0: no edge port of another device sees the addresses")),
        "{notes:?}"
    );
}

#[test]
fn an_untagged_arp_row_gives_the_mac_of_the_uplink_address_and_the_address_of_a_declared_mac() {
    let a = "192.0.2.20".parse().unwrap();
    let b: std::net::IpAddr = "192.0.2.36".parse().unwrap();
    let d = mac("00:00:5e:00:53:47");
    let m = "00:00:5e:00:53:48";
    let mut r1 = Summary::default();
    r1.arp
        .push((None, a, mac(m), SourceSpan::line("r1/neighbours", 1)));
    r1.arp
        .push((None, b, d, SourceSpan::line("r1/neighbours", 2)));
    let devices = BTreeMap::from([
        (
            "node".to_string(),
            node("00:00:5e:00:53:47", Some("192.0.2.20")),
        ),
        ("r1".to_string(), r1),
        ("sw".to_string(), seeing("sw", m, None)),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(
        j.devices["sw"].peers["p1"][0].target.as_str(),
        "node/nic0/in",
        "{:?}",
        j.notes
    );
    assert_eq!(
        j.devices["node"].peers["nic0"][0].target.as_str(),
        "sw/in/p1"
    );
    let seen = &j.devices["node"].seen_addresses[&d];
    assert!(seen.iter().any(|(x, _)| *x == b), "{seen:?}");
}

#[test]
fn an_arp_row_with_a_vlan_and_no_mac_table_gives_no_link_and_a_note() {
    let mut r1 = Summary::default();
    r1.arp.push((
        Some(10),
        "192.0.2.40".parse().unwrap(),
        mac("00:00:5e:00:53:49"),
        SourceSpan::line("r1/neighbours", 1),
    ));
    let devices = BTreeMap::from([
        (
            "edge".to_string(),
            by_address("edge", "lan", "192.0.2.40", None),
        ),
        ("r1".to_string(), r1),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert!(
        j.devices.values().all(|e| e.peers.is_empty()),
        "{:?}",
        j.devices
    );
    assert!(
        j.notes["r1"].iter().any(|n| n
            == "ARP row 192.0.2.40: no switch port of VLAN 10 in the MAC table, no link"),
        "{:?}",
        j.notes
    );
}

#[test]
fn a_declared_mac_on_another_edge_port_stays_out_of_the_declared_macs_of_the_far_port() {
    let mut n = node("00:00:5e:00:53:4a", Some("192.0.2.23"));
    n.behind.get_mut("nic0").unwrap().macs.push(Declared {
        mac: mac("00:00:5e:00:53:4b"),
        tag: None,
        span: SourceSpan::line("node/guest_config", 2),
    });
    let devices = BTreeMap::from([
        ("node".to_string(), n),
        (
            "sw1".to_string(),
            seeing("sw1", "00:00:5e:00:53:4c", Some("192.0.2.23")),
        ),
        ("sw2".to_string(), seeing("sw2", "00:00:5e:00:53:4b", None)),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(
        j.devices["node"].peers["nic0"][0].target.as_str(),
        "sw1/in/p1"
    );
    let declared: Vec<Mac> = j.devices["sw1"].declared["p1"]
        .iter()
        .map(|x| x.mac)
        .collect();
    assert_eq!(declared, [mac("00:00:5e:00:53:4a")]);
    assert!(
        j.devices["node"]
            .seen_elsewhere
            .contains_key(&mac("00:00:5e:00:53:4b"))
    );
}

/// A router with the routed port `eth0`, its MAC and the address `addr`
/// with the length `len`.
fn subnet_router(name: &str, port_mac: &str, addr: &str, len: u8) -> Summary {
    let mut r = router(name, port_mac, &[]);
    r.neighbour_section = false;
    r.l3.insert(
        "eth0".to_string(),
        BTreeMap::from([(None, vec![(addr.parse().unwrap(), len)])]),
    );
    r
}

fn arp_row(r: &mut Summary, addr: &str, m: &str) {
    r.arp.push((
        None,
        addr.parse().unwrap(),
        mac(m),
        SourceSpan::line("arp", 1),
    ));
}

#[test]
fn two_ports_of_one_subnet_with_an_arp_row_give_a_link() {
    let mut a = subnet_router("a", "00:00:5e:00:53:01", "192.0.2.1", 30);
    let b = subnet_router("b", "00:00:5e:00:53:02", "192.0.2.2", 30);
    arp_row(&mut a, "192.0.2.2", "00:00:5e:00:53:02");
    let devices = BTreeMap::from([("a".to_string(), a), ("b".to_string(), b)]);
    let (peers, notes) = peers(&devices);
    assert_eq!(peers["a:eth0"], ["b/in/eth0"]);
    assert_eq!(peers["b:eth0"], ["a/in/eth0"]);
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn a_shared_subnet_with_no_arp_row_or_a_third_port_gives_a_note() {
    let a = subnet_router("a", "00:00:5e:00:53:01", "192.0.2.1", 24);
    let b = subnet_router("b", "00:00:5e:00:53:02", "192.0.2.2", 24);
    let mut devices = BTreeMap::from([("a".to_string(), a), ("b".to_string(), b)]);
    let (peers, notes) = peers(&devices);
    assert!(peers.is_empty());
    assert!(
        notes.contains(
            &"eth0: subnet 192.0.2.0/24 shared with b eth0, no ARP row of the other port, no link"
                .to_string()
        )
    );
    let mut c = subnet_router("c", "00:00:5e:00:53:03", "192.0.2.3", 24);
    arp_row(&mut c, "192.0.2.1", "00:00:5e:00:53:01");
    devices.insert("c".to_string(), c);
    let (peers, notes) = self::peers(&devices);
    assert!(peers.is_empty());
    assert_eq!(
        notes
            .iter()
            .filter(|n| *n == "eth0: subnet 192.0.2.0/24 shared with 2 other ports, no link")
            .count(),
        3
    );
}

#[test]
fn an_arp_row_of_a_third_address_in_the_subnet_gives_no_link() {
    let mut a = subnet_router("a", "00:00:5e:00:53:01", "192.0.2.1", 24);
    let b = subnet_router("b", "00:00:5e:00:53:02", "192.0.2.2", 24);
    arp_row(&mut a, "192.0.2.2", "00:00:5e:00:53:02");
    arp_row(&mut a, "192.0.2.50", "00:00:5e:00:53:50");
    let devices = BTreeMap::from([("a".to_string(), a), ("b".to_string(), b)]);
    let (peers, notes) = peers(&devices);
    assert!(peers.is_empty());
    assert!(
        notes.contains(
            &"eth0: subnet 192.0.2.0/24 has the address 192.0.2.50 in an ARP row of a, no link"
                .to_string()
        )
    );
}

/// A switch of the vPC domain 1 with the peer link `pl` to `peer` and the
/// vPC 10 on `po10` to the port `cpo` of the switch `c`.
fn vpc_switch(name: &str, peer: &str, m: &str, pl_mac: &str) -> Summary {
    let mut s = device(
        name,
        &[("pl", pl_mac), ("po10", m)],
        &[
            ("pl", Some(peer), "pl", None),
            ("po10", Some("c"), "cpo", None),
        ],
        true,
    );
    s.vpc = Some(rsim_ingest::links::VpcSummary {
        domain: 1,
        ok: true,
        members: BTreeMap::from([("po10".to_string(), 10)]),
        peer_link: Some("pl".to_string()),
        ..Default::default()
    });
    s
}

#[test]
fn each_vpc_peer_has_only_the_rows_that_prove_its_link() {
    crate::cases::check!(
        each_vpc_peer_has_only_the_rows_that_prove_its_link_case,
        the_2_links_of_a_vpc_pair_to_a_port_with_no_neighbour_section_are_1_vpc_link,
    );
}

fn each_vpc_peer_has_only_the_rows_that_prove_its_link_case() {
    for reciprocal in [true, false] {
        let rows = [
            ("cpo", Some("b"), "po10", None),
            ("cpo", Some("a"), "po10", None),
        ];
        let c = device(
            "c",
            &[("cpo", "00:00:5e:00:53:30")],
            if reciprocal { &rows } else { &[] },
            reciprocal,
        );
        let devices = BTreeMap::from([
            (
                "a".into(),
                vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11"),
            ),
            (
                "b".into(),
                vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21"),
            ),
            ("c".into(), c),
        ]);
        let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
        let peers = &j.devices["c"].peers["cpo"];
        assert_eq!(peers.len(), 2);
        for (member, row) in [("a", 2), ("b", 1)] {
            let mut proof = Vec::new();
            if reciprocal {
                proof.push(SourceSpan::line("c/neighbours", row));
            }
            proof.push(SourceSpan::line(format!("{member}/neighbours"), 2));
            let peer = peers.iter().find(|p| p.far.0 == member).unwrap();
            assert_eq!(peer.provenance, proof);
            assert_eq!(j.devices[member].peers["po10"][0].provenance, proof);
        }
    }
}

#[test]
fn an_arp_row_that_leads_to_a_vpc_link_gives_no_link_and_keeps_the_vpc_link() {
    let mut c = device(
        "c",
        &[("cpo", "00:00:5e:00:53:30")],
        &[
            ("cpo", Some("a"), "po10", None),
            ("cpo", Some("b"), "po10", None),
        ],
        true,
    );
    c.ports.insert(
        "cpo".to_string(),
        Some(PortVlans {
            tagged: BTreeSet::from([10]),
            ..PortVlans::default()
        }),
    );
    let m = mac("00:00:5e:00:53:40");
    c.arp.push((
        Some(10),
        "192.0.2.40".parse().unwrap(),
        m,
        SourceSpan::line("c/arp", 1),
    ));
    c.macs
        .insert((10, m), ("cpo".to_string(), SourceSpan::line("c/macs", 1)));
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11"),
        ),
        (
            "b".to_string(),
            vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21"),
        ),
        ("c".to_string(), c),
        (
            "edge".to_string(),
            by_address("edge", "lan", "192.0.2.40", None),
        ),
    ]);
    let (peers, notes) = peers(&devices);
    assert_eq!(peers["a:po10"], ["c/in/cpo"], "{notes:?}");
    assert_eq!(peers["b:po10"], ["c/in/cpo"]);
    assert!(!peers.contains_key("edge:lan"));
    assert!(
        notes.contains(
            &"ARP row 192.0.2.40: the MAC table leads to c cpo, which ends a vPC link, no link"
                .to_string()
        )
    );
}

#[test]
fn the_native_vlan_of_a_bound_port_does_not_carry_a_tagged_circuit() {
    let mut acct = account(&[("fp-a", "sw-a", "e1"), ("fp-b", "sw-b", "e1")]);
    acct.transits.push(Transit {
        circuit: "c1".into(),
        a: ("port/fp-a".into(), Some(100)),
        b: ("port/fp-b".into(), Some(200)),
        span: SourceSpan::line("acct/connections", 1),
    });
    let mut sw_b = trunk("sw-b", &[100]);
    sw_b.ports.get_mut("e1").unwrap().as_mut().unwrap().native = Some(200);
    let devices = BTreeMap::from([
        ("acct".to_string(), acct),
        ("sw-a".to_string(), trunk("sw-a", &[100])),
        ("sw-b".to_string(), sw_b),
    ]);
    let (_, notes) = peers(&devices);
    assert_eq!(
        notes,
        ["circuit c1: the bound port does not carry VLAN 200 on sw-b e1"]
    );
}

/// 2 switches bound to a port-based circuit on `e1`: an ARP row of `sw-a`
/// in VLAN 10 whose MAC is on `e1`, and the MAC on the edge port `e5` of
/// `sw-b`, whose port `e1` has the tags `far_tags`.
fn across_a_port_based_circuit(far_tags: &[u16]) -> BTreeMap<String, Summary> {
    let mut acct = account(&[("fp-a", "sw-a", "e1"), ("fp-b", "sw-b", "e1")]);
    acct.transits.push(Transit {
        circuit: "c1".into(),
        a: ("port/fp-a".into(), None),
        b: ("port/fp-b".into(), None),
        span: SourceSpan::line("acct/connections", 1),
    });
    let m = mac("00:00:5e:00:53:41");
    let mut sw_a = trunk("sw-a", &[10]);
    sw_a.arp.push((
        Some(10),
        "192.0.2.41".parse().unwrap(),
        m,
        SourceSpan::line("arp", 1),
    ));
    sw_a.macs
        .insert((10, m), ("e1".into(), SourceSpan::line("macs", 1)));
    let mut sw_b = trunk("sw-b", far_tags);
    sw_b.ports.insert(
        "e5".into(),
        Some(PortVlans {
            native: Some(10),
            edge: true,
            ..PortVlans::default()
        }),
    );
    sw_b.macs
        .insert((10, m), ("e5".into(), SourceSpan::line("macs", 1)));
    BTreeMap::from([
        ("acct".to_string(), acct),
        ("sw-a".to_string(), sw_a),
        ("sw-b".to_string(), sw_b),
    ])
}

#[test]
fn a_port_based_circuit_leads_to_the_endpoint_when_the_far_port_has_the_tag() {
    let j = join(
        &across_a_port_based_circuit(&[10]),
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    let e = &j.devices["sw-b"].endpoints;
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].port, "e5");
    let j = join(
        &across_a_port_based_circuit(&[20]),
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    assert!(j.devices.get("sw-b").is_none_or(|x| x.endpoints.is_empty()));
}

#[test]
fn an_arp_row_of_a_downstream_switch_leads_to_an_endpoint_behind_the_vpc_pair() {
    let trunk10 = || {
        Some(PortVlans {
            tagged: BTreeSet::from([10]),
            ..PortVlans::default()
        })
    };
    let m = mac("00:00:5e:00:53:40");
    let mut c = device(
        "c",
        &[("cpo", "00:00:5e:00:53:30")],
        &[
            ("cpo", Some("a"), "po10", None),
            ("cpo", Some("b"), "po10", None),
        ],
        true,
    );
    c.ports.insert("cpo".to_string(), trunk10());
    c.arp.push((
        Some(10),
        "192.0.2.40".parse().unwrap(),
        m,
        SourceSpan::line("c/arp", 1),
    ));
    c.macs
        .insert((10, m), ("cpo".to_string(), SourceSpan::line("c/macs", 1)));
    let mut a = vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11");
    let mut b = vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21");
    for s in [&mut a, &mut b] {
        s.ports.insert("po10".to_string(), trunk10());
        s.ports.insert("pl".to_string(), trunk10());
    }
    a.ports.insert(
        "e7".to_string(),
        Some(PortVlans {
            native: Some(10),
            edge: true,
            ..PortVlans::default()
        }),
    );
    a.macs
        .insert((10, m), ("e7".to_string(), SourceSpan::line("a/macs", 1)));
    b.macs
        .insert((10, m), ("pl".to_string(), SourceSpan::line("b/macs", 1)));
    let devices = BTreeMap::from([
        ("a".to_string(), a),
        ("b".to_string(), b),
        ("c".to_string(), c),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let e = &j.devices["a"].endpoints;
    assert_eq!(e.len(), 1, "{:?}", j.notes);
    assert_eq!(e[0].port, "e7");
    assert_eq!(placed(&j).len(), 1);
    assert_eq!(
        e[0].addrs,
        [("192.0.2.40".parse().unwrap(), SourceSpan::line("c/arp", 1))]
    );
    assert_eq!(e[0].mac, m);
    for file in ["c/macs", "a/macs"] {
        assert!(
            e[0].spans.contains(&SourceSpan::line(file, 1)),
            "{file} {:?}",
            e[0].spans
        );
    }
}

#[test]
fn a_port_that_shares_a_fabric_port_name_loses_its_neighbour_link() {
    let mut a = described("sw-a", &[("e1", "to EQX-A"), ("e2", "to EQX-A")]);
    a.neighbours.push(Neighbour {
        port: "e1".into(),
        name: Some("sw-c".into()),
        remote_port: Some("q1".into()),
        chassis: None,
        port_mac: None,
        span: SourceSpan::line("sw-a/neighbours", 1),
    });
    let c = device(
        "sw-c",
        &[("q1", "00:00:5e:00:53:51")],
        &[("q1", Some("sw-a"), "e1", None)],
        true,
    );
    let devices = BTreeMap::from([
        ("acct".to_string(), named_account(&[])),
        ("sw-a".to_string(), a),
        ("sw-c".to_string(), c),
    ]);
    let (peers, notes) = peers(&devices);
    assert!(!peers.contains_key("sw-a:e1"), "{peers:?}");
    assert!(notes.contains(
        &"e1: the description names a Fabric port, no link of the neighbour records".to_string()
    ));
}

#[test]
fn the_descriptions_of_the_members_of_a_port_channel_bind_the_port_channel() {
    let mut a = described("sw-a", &[("e1", "to EQX-A"), ("e2", "to EQX-A")]);
    for m in ["e1", "e2"] {
        a.entries.remove(m);
        a.channel.insert(m.into(), "po1".into());
    }
    a.entries
        .insert("po1".into(), FunctionId::new("sw-a/in/po1"));
    let devices = BTreeMap::from([
        ("acct".to_string(), named_account(&[])),
        ("sw-a".to_string(), a),
    ]);
    let (peers, notes) = peers(&devices);
    assert_eq!(peers["sw-a:po1"], ["acct/port/fp-a/in"], "{notes:?}");
}

#[test]
fn an_endpoint_whose_svis_differ_in_their_gateway_has_each_gateway() {
    let m = mac("00:00:5e:00:53:41");
    let tagged = || {
        Some(PortVlans {
            tagged: BTreeSet::from([10]),
            ..PortVlans::default()
        })
    };
    let mut sw = device(
        "sw",
        &[("p1", "00:00:5e:00:53:01"), ("up", "00:00:5e:00:53:02")],
        &[("up", Some("r"), "down", None)],
        true,
    );
    host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    sw.ports.insert("up".into(), tagged());
    let mut r = device(
        "r",
        &[("down", "00:00:5e:00:53:03")],
        &[("down", Some("sw"), "up", None)],
        true,
    );
    r.ports.insert("down".into(), tagged());
    r.arp.push((
        Some(10),
        "192.0.2.41".parse().unwrap(),
        m,
        SourceSpan::line("r/arp", 1),
    ));
    r.macs
        .insert((10, m), ("down".into(), SourceSpan::line("r/macs", 1)));
    for (s, g) in [
        (&mut sw, "00:00:5e:00:53:a1"),
        (&mut r, "00:00:5e:00:53:a2"),
    ] {
        s.vlans.insert(
            10,
            VlanInfo {
                gateway: Some(HostMac {
                    mac: mac(g),
                    spans: Vec::new(),
                }),
                local: vec![Prefix::new("192.0.2.0".parse().unwrap(), 24)],
                ..VlanInfo::default()
            },
        );
    }
    let devices = BTreeMap::from([("sw".to_string(), sw), ("r".to_string(), r)]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let e = &j.devices["sw"].endpoints;
    assert_eq!(e.len(), 1, "{:?}", j.notes);
    let gateways: Vec<Mac> = e[0].gateway.iter().map(|g| g.mac).collect();
    assert_eq!(
        gateways,
        [mac("00:00:5e:00:53:a1"), mac("00:00:5e:00:53:a2")]
    );
    assert_eq!(e[0].local, [Prefix::new("192.0.2.0".parse().unwrap(), 24)]);
    // An SVI with no gateway MAC beside an SVI with one gives no gateway.
    let mut devices = devices;
    devices
        .get_mut("r")
        .unwrap()
        .vlans
        .get_mut(&10)
        .unwrap()
        .gateway = None;
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let e = &j.devices["sw"].endpoints;
    assert!(e[0].gateway.is_empty(), "{:?}", e[0].gateway);
    assert!(
        j.notes["sw"]
            .iter()
            .any(|n| n.ends_with("the SVI r VLAN 10 has no gateway MAC, no gateway")),
        "{:?}",
        j.notes["sw"]
    );
}

#[test]
fn a_circuit_on_a_port_that_2_links_claim_leads_to_no_endpoint() {
    let mut devices = across_a_port_based_circuit(&[10]);
    let acct = devices.get_mut("acct").unwrap();
    acct.entries
        .insert("port/fp-c".into(), FunctionId::new("acct/port/fp-c/in"));
    acct.bindings.push(Binding {
        port: "port/fp-c".into(),
        device: "sw-a".into(),
        far_port: "e1".into(),
        span: SourceSpan::line("acct/bindings", 3),
    });
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert!(
        j.devices.get("sw-b").is_none_or(|x| x.endpoints.is_empty()),
        "{:?}",
        j.notes
    );
    assert!(
        j.notes
            .values()
            .flatten()
            .any(|n| n.contains("2 links claim the port") && n.contains("e1")),
        "{:?}",
        j.notes
    );
    let mut unrelated = devices;
    unrelated.insert("other".into(), arp_switch("192.0.2.55"));
    let conflict = join(&unrelated, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(placed(&conflict).len(), 1);
    unrelated.get_mut("acct").unwrap().bindings.pop();
    let recovered = join(&unrelated, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(placed(&recovered).len(), 2, "{:?}", recovered.notes);
    assert_eq!(
        recovered.devices["other"].endpoints,
        conflict.devices["other"].endpoints
    );
    assert_eq!(recovered.devices["sw-b"].endpoints[0].port, "e5");
}

#[test]
fn a_host_on_a_port_with_a_link_is_not_an_endpoint() {
    let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
    host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    let devices = BTreeMap::from([
        ("acct".to_string(), account(&[("fp-a", "sw", "p1")])),
        ("sw".to_string(), sw),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert!(j.devices["sw"].endpoints.is_empty());
    assert!(
        j.notes["sw"]
            .iter()
            .any(|n| n.ends_with("a port with a link, not an endpoint"))
    );
}

#[test]
fn a_neighbour_name_resolves_the_full_host_name_before_the_short_name() {
    let mut a = device(
        "a",
        &[("e1", "00:00:5e:00:53:01"), ("e2", "00:00:5e:00:53:02")],
        &[
            ("e1", Some("sw1.b.test"), "q1", None),
            ("e2", Some("leaf2.example.test"), "q1", None),
        ],
        true,
    );
    a.host_name = Some("a.example.test".into());
    let back = [("q1", Some("a"), "e1", None)];
    let mut b1 = device("b1", &[("q1", "00:00:5e:00:53:11")], &[], true);
    b1.host_name = Some("sw1.a.test".into());
    let mut b2 = device("b2", &[("q1", "00:00:5e:00:53:21")], &back, true);
    b2.host_name = Some("sw1.b.test".into());
    let leaf = device(
        "leaf2",
        &[("q1", "00:00:5e:00:53:31")],
        &[("q1", Some("a"), "e2", None)],
        true,
    );
    let devices = BTreeMap::from([
        ("a".to_string(), a),
        ("b1".to_string(), b1),
        ("b2".to_string(), b2),
        ("leaf2".to_string(), leaf),
    ]);
    let (peers, notes) = peers(&devices);
    assert_eq!(peers["a:e1"], ["b2/in/q1"], "{notes:?}");
    assert_eq!(peers["a:e2"], ["leaf2/in/q1"], "{notes:?}");
}

#[test]
fn a_gateway_outside_the_subnets_of_the_port_gives_no_link() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", None);
    on_link(&mut edge, "wan", "198.51.100.10", 24);
    gateway(&mut edge, "203.0.113.1", None);
    let devices = BTreeMap::from([
        ("edge".to_string(), edge),
        ("r".to_string(), addressed_router("r", "203.0.113.1", None)),
    ]);
    let (links, notes) = peers(&devices);
    assert!(links.is_empty(), "{links:?}");
    assert!(
        notes.contains(&"wan: 203.0.113.1 is in no subnet of the port, no link".to_string()),
        "{notes:?}"
    );
}

#[test]
fn a_gateway_on_a_port_with_a_neighbour_link_keeps_that_link() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", None);
    on_link(&mut edge, "wan", "198.51.100.10", 24);
    gateway(&mut edge, "198.51.100.1", None);
    let mut r = addressed_router("r", "198.51.100.1", None);
    r.neighbour_section = true;
    r.neighbours.push(Neighbour {
        port: "eth1".to_string(),
        name: Some("sw".to_string()),
        remote_port: Some("e1".to_string()),
        chassis: None,
        port_mac: None,
        span: SourceSpan::line("r/neighbours", 1),
    });
    let sw = device(
        "sw",
        &[("e1", "00:00:5e:00:53:01")],
        &[("e1", Some("r"), "eth1", None)],
        true,
    );
    let devices = BTreeMap::from([
        ("edge".to_string(), edge),
        ("r".to_string(), r),
        ("sw".to_string(), sw),
    ]);
    let (links, notes) = peers(&devices);
    assert_eq!(links["r:eth1"], ["sw/in/e1"], "{notes:?}");
    assert_eq!(links["sw:e1"], ["r/in/eth1"]);
    assert!(!links.contains_key("edge:wan"), "{links:?}");
    assert!(
        notes.contains(
            &"wan: 198.51.100.1 is on r eth1, which has a link of the neighbour records, no link"
                .to_string()
        ),
        "{notes:?}"
    );
}

#[test]
fn a_bound_port_and_tag_at_the_end_of_2_circuits_lead_to_no_endpoint() {
    let mut acct = account(&[
        ("fp-a", "sw-a", "e1"),
        ("fp-b", "sw-b", "e1"),
        ("fp-c", "sw-c", "e1"),
    ]);
    acct.entries
        .insert("port/fp-c".into(), FunctionId::new("acct/port/fp-c/in"));
    for (c, far) in [("c1", "port/fp-b"), ("c2", "port/fp-c")] {
        acct.transits.push(Transit {
            circuit: c.into(),
            a: ("port/fp-a".into(), Some(10)),
            b: (far.into(), Some(10)),
            span: SourceSpan::line("acct/connections", 1),
        });
    }
    let m = mac("00:00:5e:00:53:41");
    let mut sw_a = trunk("sw-a", &[10]);
    sw_a.arp.push((
        Some(10),
        "192.0.2.41".parse().unwrap(),
        m,
        SourceSpan::line("arp", 1),
    ));
    sw_a.macs
        .insert((10, m), ("e1".into(), SourceSpan::line("macs", 1)));
    let host_switch = |name: &str| {
        let mut s = trunk(name, &[10]);
        s.ports.insert(
            "e5".into(),
            Some(PortVlans {
                native: Some(10),
                edge: true,
                ..PortVlans::default()
            }),
        );
        s.macs
            .insert((10, m), ("e5".into(), SourceSpan::line("macs", 1)));
        s
    };
    let devices = BTreeMap::from([
        ("acct".to_string(), acct),
        ("sw-a".to_string(), sw_a),
        ("sw-b".to_string(), host_switch("sw-b")),
        ("sw-c".to_string(), host_switch("sw-c")),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    for d in ["sw-b", "sw-c"] {
        assert!(
            j.devices.get(d).is_none_or(|x| x.endpoints.is_empty()),
            "{d}: {:?}",
            j.notes
        );
    }
    let notes: Vec<&String> = j.notes.values().flatten().collect();
    assert!(
        notes.iter().any(|n| n.as_str()
            == "circuit c2: sw-a e1 VLAN 10 is the end of another circuit, no transit"),
        "{notes:?}"
    );
}

/// A router `r` with the routed port `eth1`, linked to the trunk `up` of
/// VLAN 10 of the switch `sw`, with the address `192.0.2.2/24` on the
/// sub-interface of VLAN 10 of `eth1`, whose MAC is `sub_mac`.
fn router_on_a_trunk(sw: &mut Summary, sub_mac: Option<&str>) -> Summary {
    let mut r = device(
        "r",
        &[("eth1", "00:00:5e:00:53:21")],
        &[("eth1", Some("sw"), "up", None)],
        true,
    );
    r.ports.clear();
    r.l3.insert(
        "eth1".into(),
        BTreeMap::from([(Some(10), vec![("192.0.2.2".parse().unwrap(), 24)])]),
    );
    if let Some(m) = sub_mac {
        r.sub_macs.insert(
            ("eth1".into(), 10),
            Ok(HostMac {
                mac: mac(m),
                spans: vec![SourceSpan::line("r/links", 2)],
            }),
        );
    }
    sw.entries.insert("up".into(), FunctionId::new("sw/in/up"));
    sw.ports.insert(
        "up".into(),
        Some(PortVlans {
            tagged: BTreeSet::from([10]),
            ..PortVlans::default()
        }),
    );
    sw.neighbours.push(Neighbour {
        port: "up".to_string(),
        name: Some("r".to_string()),
        remote_port: Some("eth1".to_string()),
        chassis: None,
        port_mac: None,
        span: SourceSpan::line("sw/neighbours", 1),
    });
    r
}

#[test]
fn a_router_sub_interface_on_a_linked_trunk_is_in_the_host_table_of_the_vlan() {
    let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
    host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    sw.vlans.insert(
        10,
        VlanInfo {
            gateway: Some(HostMac {
                mac: mac("00:00:5e:00:53:a1"),
                spans: Vec::new(),
            }),
            local: vec![Prefix::new("192.0.2.0".parse().unwrap(), 24)],
            ..VlanInfo::default()
        },
    );
    let r = router_on_a_trunk(&mut sw, Some("00:00:5e:00:53:21"));
    let devices = BTreeMap::from([("r".to_string(), r), ("sw".to_string(), sw)]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let e = &j.devices["sw"].endpoints;
    assert_eq!(e.len(), 1, "{:?}", j.notes);
    assert_eq!(
        host_mac(&*e[0].hosts, "192.0.2.2"),
        Some(mac("00:00:5e:00:53:21"))
    );
}

#[test]
fn an_arp_row_of_a_router_sub_interface_leads_across_its_link_to_an_endpoint() {
    let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
    sw.ports.insert(
        "p1".to_string(),
        Some(PortVlans {
            native: Some(10),
            edge: true,
            ..PortVlans::default()
        }),
    );
    let h = mac("00:00:5e:00:53:41");
    sw.macs
        .insert((10, h), ("p1".into(), SourceSpan::line("sw/macs", 1)));
    let mut r = router_on_a_trunk(&mut sw, Some("00:00:5e:00:53:21"));
    r.arp.push((
        Some(10),
        "192.0.2.41".parse().unwrap(),
        h,
        SourceSpan::line("r/arp", 1),
    ));
    let devices = BTreeMap::from([("r".to_string(), r), ("sw".to_string(), sw)]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let e = j.devices.get("sw").map_or(&[][..], |x| &x.endpoints[..]);
    assert_eq!(e.len(), 1, "{:?}", j.notes);
    assert_eq!(e[0].port, "p1");
    assert_eq!(host_mac(&*e[0].hosts, "192.0.2.41"), Some(h));
    assert_eq!(
        host_mac(&*e[0].hosts, "192.0.2.2"),
        Some(mac("00:00:5e:00:53:21"))
    );
    assert_eq!(e[0].local, [Prefix::new("192.0.2.0".parse().unwrap(), 24)]);
    let gateways: Vec<Mac> = e[0].gateway.iter().map(|g| g.mac).collect();
    assert_eq!(gateways, [mac("00:00:5e:00:53:21")]);
}

/// A router `name` with the routed port `eth1` of the MAC `m`, linked to the
/// port `sw_port` of `sw`, which carries the VLANs `native` and `tagged`.
fn linked_router(
    sw: &mut Summary,
    sw_port: &str,
    name: &str,
    m: &str,
    native: Option<u16>,
    tagged: &[u16],
) -> Summary {
    let sw_name = sw.host_name.clone().unwrap();
    let mut r = device(
        name,
        &[("eth1", m)],
        &[("eth1", Some(sw_name.as_str()), sw_port, None)],
        true,
    );
    r.ports.clear();
    sw.entries.insert(
        sw_port.to_string(),
        FunctionId::new(format!("{sw_name}/in/{sw_port}")),
    );
    sw.ports.insert(
        sw_port.to_string(),
        Some(PortVlans {
            native,
            tagged: tagged.iter().copied().collect(),
            ..PortVlans::default()
        }),
    );
    sw.neighbours.push(Neighbour {
        port: sw_port.to_string(),
        name: Some(name.to_string()),
        remote_port: Some("eth1".to_string()),
        chassis: None,
        port_mac: None,
        span: SourceSpan::line(format!("{sw_name}/neighbours"), 1),
    });
    r
}

/// The MAC of the host entry of `addr` on the only endpoint of `dev` in the
/// join of `devices`, and the notes of the join.
fn endpoint_host(
    devices: &BTreeMap<String, Summary>,
    dev: &str,
    addr: &str,
) -> (Option<Mac>, Vec<String>) {
    let j = join(devices, &BTreeSet::new(), &BTreeSet::new());
    let notes: Vec<String> = j.notes.values().flatten().cloned().collect();
    let e = j.devices.get(dev).map_or(&[][..], |x| &x.endpoints[..]);
    assert_eq!(e.len(), 1, "{notes:?}");
    (host_mac(&*e[0].hosts, addr), notes)
}

/// The notes of the join of `devices` and the endpoints of `dev`.
fn endpoints_of(devices: &BTreeMap<String, Summary>, dev: &str) -> (usize, Vec<String>) {
    let j = join(devices, &BTreeSet::new(), &BTreeSet::new());
    let notes: Vec<String> = j.notes.values().flatten().cloned().collect();
    (j.devices.get(dev).map_or(0, |x| x.endpoints.len()), notes)
}

#[test]
fn an_address_on_the_routed_ports_of_2_routers_has_no_host_entry() {
    let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
    host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    let mut r1 = linked_router(&mut sw, "u1", "r1", "00:00:5e:00:53:21", Some(10), &[]);
    let mut r2 = linked_router(&mut sw, "u2", "r2", "00:00:5e:00:53:22", Some(10), &[]);
    on_link(&mut r1, "eth1", "192.0.2.2", 24);
    on_link(&mut r2, "eth1", "192.0.2.2", 24);
    let devices = BTreeMap::from([
        ("r1".to_string(), r1),
        ("r2".to_string(), r2),
        ("sw".to_string(), sw),
    ]);
    let (h, notes) = endpoint_host(&devices, "sw", "192.0.2.2");
    assert_eq!(h, None, "{notes:?}");
    let want = "VLAN 10: the routed ports of the address 192.0.2.2 have 2 MACs, no host entry";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

#[test]
fn a_router_sub_interface_with_no_mac_has_no_host_entry() {
    let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
    host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    let r = router_on_a_trunk(&mut sw, None);
    let devices = BTreeMap::from([("r".to_string(), r), ("sw".to_string(), sw)]);
    let (h, notes) = endpoint_host(&devices, "sw", "192.0.2.2");
    assert_eq!(h, None, "{notes:?}");
    let want = "eth1 VLAN 10: no MAC of the sub-interface, no host entry on sw VLAN 10";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

/// The switch `sw` with the host 192.0.2.41 on its edge port `p1` in VLAN
/// 10, and the router of [`router_on_a_trunk`] with the sub-interface MAC
/// `sub_mac` and an ARP row of the host on its sub-interface of VLAN 10.
fn arp_on_a_trunk(sub_mac: Option<&str>) -> (Summary, Summary) {
    let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
    sw.ports.insert(
        "p1".to_string(),
        Some(PortVlans {
            native: Some(10),
            edge: true,
            ..PortVlans::default()
        }),
    );
    let h = mac("00:00:5e:00:53:41");
    sw.macs
        .insert((10, h), ("p1".into(), SourceSpan::line("sw/macs", 1)));
    let mut r = router_on_a_trunk(&mut sw, sub_mac);
    r.arp.push((
        Some(10),
        "192.0.2.41".parse().unwrap(),
        h,
        SourceSpan::line("r/arp", 1),
    ));
    (r, sw)
}

fn assert_unambiguous_tag() {
    let (r, sw) = arp_on_a_trunk(Some("00:00:5e:00:53:21"));
    let (n, notes) = endpoints_of(
        &BTreeMap::from([("r".to_owned(), r), ("sw".to_owned(), sw)]),
        "sw",
    );
    assert_eq!(n, 1, "{notes:?}");
    assert!(!notes.iter().any(|n| n.contains("no endpoint")));
}

#[test]
fn an_arp_row_of_a_router_sub_interface_with_no_mac_leads_to_no_endpoint() {
    let (r, sw) = arp_on_a_trunk(None);
    let devices = BTreeMap::from([("r".to_string(), r), ("sw".to_string(), sw)]);
    let (n, notes) = endpoints_of(&devices, "sw");
    assert_eq!(n, 0, "{notes:?}");
    let want = "ARP row 192.0.2.41: eth1 VLAN 10: no MAC of the sub-interface, no endpoint";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

#[test]
fn an_arp_row_of_a_sub_interface_whose_tag_the_far_port_does_not_carry_gives_a_note() {
    let (r, mut sw) = arp_on_a_trunk(None);
    sw.ports.insert(
        "up".into(),
        Some(PortVlans {
            tagged: BTreeSet::from([20]),
            ..PortVlans::default()
        }),
    );
    let devices = BTreeMap::from([("r".to_string(), r), ("sw".to_string(), sw)]);
    let (n, notes) = endpoints_of(&devices, "sw");
    assert_eq!(n, 0, "{notes:?}");
    let want =
        "ARP row 192.0.2.41: a far end of eth1 is no switch port that carries VLAN 10, no endpoint";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

#[test]
fn an_arp_row_of_a_sub_interface_of_a_port_with_no_link_gives_a_note() {
    let mut r = device("r", &[("eth1", "00:00:5e:00:53:21")], &[], false);
    r.ports.clear();
    r.l3.insert(
        "eth1".into(),
        BTreeMap::from([(Some(10), vec![("192.0.2.2".parse().unwrap(), 24)])]),
    );
    r.arp.push((
        Some(10),
        "192.0.2.41".parse().unwrap(),
        mac("00:00:5e:00:53:41"),
        SourceSpan::line("r/arp", 1),
    ));
    let devices = BTreeMap::from([("r".to_string(), r)]);
    let (_, notes) = endpoints_of(&devices, "r");
    let want = "ARP row 192.0.2.41: eth1 has no link, no endpoint";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
    assert!(placed(&join(&devices, &BTreeSet::new(), &BTreeSet::new())).is_empty());
    let mut connected = devices;
    let (active, sw) = arp_on_a_trunk(Some("00:00:5e:00:53:21"));
    let r = connected.get_mut("r").unwrap();
    r.neighbours = active.neighbours;
    r.neighbour_section = true;
    r.sub_macs = active.sub_macs;
    connected.insert("sw".into(), sw);
    let linked = join(&connected, &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(placed(&linked).len(), 1, "{:?}", linked.notes);
    assert_eq!(linked.devices["sw"].endpoints[0].port, "p1");
}

/// A router `r` with the ARP row of 192.0.2.41 on VLAN 10 and the routed
/// ports `ports`, each with the address and the prefix length of its
/// sub-interface of VLAN 10.
fn tagged_router(ports: &[(&str, &str, &str, u8)]) -> Summary {
    let mut r = Summary {
        host_name: Some("r".into()),
        ..Summary::default()
    };
    for (p, m, addr, len) in ports {
        r.entries
            .insert((*p).to_string(), FunctionId::new(format!("r/in/{p}")));
        r.port_macs.insert((*p).to_string(), mac(m));
        r.l3.insert(
            (*p).to_string(),
            BTreeMap::from([(Some(10), vec![(addr.parse().unwrap(), *len)])]),
        );
    }
    r.arp.push((
        Some(10),
        "192.0.2.41".parse().unwrap(),
        mac("00:00:5e:00:53:41"),
        SourceSpan::line("r/arp", 1),
    ));
    r
}

#[test]
fn an_arp_row_in_the_subnet_of_2_routed_ports_leads_to_no_endpoint() {
    crate::cases::check!(
        an_arp_row_in_the_subnet_of_2_routed_ports_leads_to_no_endpoint_case,
        an_arp_row_of_a_tag_on_2_routed_ports_leads_to_no_endpoint,
    );
}

fn an_arp_row_in_the_subnet_of_2_routed_ports_leads_to_no_endpoint_case() {
    let r = tagged_router(&[
        ("eth1", "00:00:5e:00:53:21", "192.0.2.2", 24),
        ("eth2", "00:00:5e:00:53:22", "192.0.2.3", 24),
    ]);
    let devices = BTreeMap::from([("r".to_string(), r)]);
    let (count, notes) = endpoints_of(&devices, "r");
    assert_eq!(count, 0);
    let want = "ARP row 192.0.2.41: 2 routed ports of VLAN 10 have its subnet, no endpoint";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
    assert_unambiguous_tag();
}

fn an_arp_row_of_a_tag_on_2_routed_ports_leads_to_no_endpoint() {
    let r = tagged_router(&[
        ("eth1", "00:00:5e:00:53:21", "192.0.2.2", 24),
        ("eth2", "00:00:5e:00:53:22", "198.51.100.2", 24),
    ]);
    let devices = BTreeMap::from([("r".to_string(), r)]);
    let (count, notes) = endpoints_of(&devices, "r");
    assert_eq!(count, 0);
    let want = "ARP row 192.0.2.41: VLAN 10 is the tag of 2 routed ports, no endpoint";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
    assert_unambiguous_tag();
}

#[test]
fn an_arp_row_of_a_tag_that_is_also_a_vlan_of_the_switch_leads_to_no_endpoint() {
    let mut r = tagged_router(&[("eth1", "00:00:5e:00:53:21", "192.0.2.2", 24)]);
    r.vlans.insert(10, VlanInfo::default());
    let devices = BTreeMap::from([("r".to_string(), r)]);
    let (count, notes) = endpoints_of(&devices, "r");
    assert_eq!(count, 0);
    let want = "ARP row 192.0.2.41: VLAN 10 is the tag of a routed sub-interface and a VLAN of the switch, no endpoint";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
    assert_unambiguous_tag();
}

#[test]
fn the_mac_of_a_vyos_vif_decides_its_host_entry_on_the_linked_switch() {
    use rsim_ingest::collected::{Collected, LinkRow, row_span};
    let router = |sub_mac: Option<&str>| {
        let cfg = rsim_ingest::vyos::read(
            &rsim_ingest::read_json(
                br#"{"interfaces":{"ethernet":{"eth1":{"vif":{"10":{"address":["192.0.2.2/24"]}}}}},"system":{"host-name":"r"}}"#,
            )
            .unwrap(),
        );
        let row = |name: &str, m: &str, parent: Option<&str>, vlan: Option<u64>, n: u64| LinkRow {
            interface: name.into(),
            mac: Some(m.into()),
            admin_up: Some(true),
            oper_state: Some("UP".into()),
            parent: parent.map(Into::into),
            vlan,
            span: row_span("r", "links", "b1", n),
        };
        let mut links = vec![row("eth1", "00:00:5e:00:53:21", None, None, 0)];
        if let Some(m) = sub_mac {
            links.push(row("eth1.10", m, Some("eth1"), Some(10), 1));
        }
        let col = Collected {
            links,
            ..Collected::default()
        };
        rsim_ingest::vyos::link_summary("r", "r/config".into(), &cfg, &col)
    };
    let host = |sub_mac: Option<&str>| {
        let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
        host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
        let _ = linked_router(&mut sw, "up", "r", "00:00:5e:00:53:21", None, &[10]);
        let devices = BTreeMap::from([("r".to_string(), router(sub_mac)), ("sw".to_string(), sw)]);
        endpoint_host(&devices, "sw", "192.0.2.2")
    };
    let (h, notes) = host(Some("00:00:5e:00:53:21"));
    assert_eq!(h, Some(mac("00:00:5e:00:53:21")), "{notes:?}");
    let (h, notes) = host(Some("00:00:5e:00:53:29"));
    assert_eq!(h, None, "{notes:?}");
    let (h, notes) = host(None);
    assert_eq!(h, None, "{notes:?}");
}

#[test]
fn a_mac_address_line_of_an_nxos_sub_interface_decides_its_host_entry_on_the_linked_switch() {
    use rsim_ingest::collected::{Collected, LinkRow, row_span};
    use rsim_ingest::nxos;
    use rsim_ingest::route_tables::RouteTables;
    let router = |line: &str| {
        let text = format!(
            "hostname r
interface Ethernet1/1
  no switchport
  no shutdown
interface Ethernet1/1.10
  encapsulation dot1q 10
  ip address 192.0.2.2/24
{line}  no shutdown
"
        );
        let row = |name: &str, n: u64| LinkRow {
            interface: name.into(),
            mac: Some("00:00:5e:00:53:21".into()),
            admin_up: Some(true),
            oper_state: Some("up".into()),
            parent: None,
            vlan: None,
            span: row_span("r", "links", "b1", n),
        };
        let col = Collected {
            links: vec![row("Ethernet1/1", 0), row("Ethernet1/1.10", 1)],
            ..Collected::default()
        };
        let doc = nxos::read_text(text.as_bytes());
        let cfg = nxos::read(
            &doc,
            &nxos::table(&RouteTables::uniform(false, nxos::dynamic_vrfs(&doc))),
        );
        nxos::lower(
            "r",
            "r/config".into(),
            &nxos::profile(),
            &cfg,
            &col,
            &BTreeMap::new(),
            &Default::default(),
        )
        .1
    };
    let host = |line: &str| {
        let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
        host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
        let mut r = router(line);
        let _ = linked_router(&mut sw, "up", "r", "00:00:5e:00:53:21", None, &[10]);
        sw.neighbours.last_mut().unwrap().remote_port = Some("Ethernet1/1".into());
        r.neighbour_section = false;
        let devices = BTreeMap::from([("r".to_string(), r), ("sw".to_string(), sw)]);
        endpoint_host(&devices, "sw", "192.0.2.2")
    };
    let (h, notes) = host("");
    assert_eq!(h, Some(mac("00:00:5e:00:53:21")), "{notes:?}");
    let (h, notes) = host("  mac-address 0000.5e00.5329\n");
    assert_eq!(h, None, "{notes:?}");
}

#[test]
fn an_arp_row_at_the_far_end_of_a_circuit_whose_bound_port_ends_2_circuits_leads_to_no_endpoint() {
    let mut acct = account(&[
        ("fp-a", "sw-a", "e1"),
        ("fp-b", "sw-b", "e1"),
        ("fp-c", "sw-c", "e1"),
    ]);
    acct.entries
        .insert("port/fp-c".into(), FunctionId::new("acct/port/fp-c/in"));
    for (c, far) in [("c1", "port/fp-b"), ("c2", "port/fp-c")] {
        acct.transits.push(Transit {
            circuit: c.into(),
            a: ("port/fp-a".into(), Some(10)),
            b: (far.into(), Some(10)),
            span: SourceSpan::line("acct/connections", 1),
        });
    }
    let m = mac("00:00:5e:00:53:41");
    let mut sw_a = trunk("sw-a", &[10]);
    sw_a.ports.insert(
        "e5".into(),
        Some(PortVlans {
            native: Some(10),
            edge: true,
            ..PortVlans::default()
        }),
    );
    sw_a.macs
        .insert((10, m), ("e5".into(), SourceSpan::line("macs", 1)));
    let arp_side = |name: &str| {
        let mut s = trunk(name, &[10]);
        s.arp.push((
            Some(10),
            "192.0.2.41".parse().unwrap(),
            m,
            SourceSpan::line("arp", 1),
        ));
        s.macs
            .insert((10, m), ("e1".into(), SourceSpan::line("macs", 1)));
        s
    };
    let devices = BTreeMap::from([
        ("acct".to_string(), acct),
        ("sw-a".to_string(), sw_a),
        ("sw-b".to_string(), arp_side("sw-b")),
        ("sw-c".to_string(), arp_side("sw-c")),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert!(
        j.devices.get("sw-a").is_none_or(|x| x.endpoints.is_empty()),
        "{:?}",
        j.notes
    );
    assert!(
        j.notes["acct"]
            .iter()
            .any(|n| n.contains("sw-a e1 VLAN 10 is the end of another circuit, no transit"))
    );
    for keep in ["c1", "c2"] {
        let mut allowed = devices.clone();
        allowed
            .get_mut("acct")
            .unwrap()
            .transits
            .retain(|t| t.circuit == keep);
        let one = join(&allowed, &BTreeSet::new(), &BTreeSet::new());
        let reached = &one.devices["sw-a"].endpoints;
        assert_eq!(reached.len(), 1, "{keep} {:?}", one.notes);
        assert_eq!(reached[0].port, "e5");
        assert_eq!(reached[0].mac, m);
    }
}

#[test]
fn a_gateway_whose_port_has_no_address_in_the_subnet_of_the_far_port_gives_no_link() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", None);
    on_link(&mut edge, "wan", "198.51.100.10", 24);
    gateway(&mut edge, "198.51.100.1", None);
    let mut r = addressed_router("r", "198.51.100.1", None);
    on_link(&mut r, "eth1", "198.51.100.1", 30);
    let devices = BTreeMap::from([("edge".to_string(), edge), ("r".to_string(), r)]);
    let (links, notes) = peers(&devices);
    assert!(links.is_empty(), "{links:?}");
    let want = "wan: no address of the port is in a subnet of r eth1, no link";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

#[test]
fn a_gateway_on_a_port_of_a_vpc_link_gives_no_link() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", None);
    on_link(&mut edge, "wan", "198.51.100.10", 24);
    gateway(&mut edge, "198.51.100.1", None);
    let mut c = device(
        "c",
        &[("cpo", "00:00:5e:00:53:30")],
        &[
            ("cpo", Some("a"), "po10", None),
            ("cpo", Some("b"), "po10", None),
        ],
        true,
    );
    c.port_addresses.push(PortAddress {
        port: "cpo".to_string(),
        address: "198.51.100.1".parse().unwrap(),
        vlan: None,
        vrf: None,
        interface: Some("cpo".to_string()),
        spans: vec![SourceSpan::line("c/config", 2)],
    });
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11"),
        ),
        (
            "b".to_string(),
            vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21"),
        ),
        ("c".to_string(), c),
        ("edge".to_string(), edge),
    ]);
    let (links, notes) = peers(&devices);
    assert!(!links.contains_key("edge:wan"), "{links:?}");
    let want = "wan: 198.51.100.1 is on c cpo, which has a vPC link, no link";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

#[test]
fn a_gateway_of_a_port_with_a_neighbour_link_gives_no_link() {
    let mut edge = by_address("edge", "wan", "198.51.100.10", None);
    edge.host_name = Some("edge".into());
    on_link(&mut edge, "wan", "198.51.100.10", 24);
    gateway(&mut edge, "198.51.100.1", None);
    let sw = device(
        "sw",
        &[("e1", "00:00:5e:00:53:01")],
        &[("e1", Some("edge"), "wan", None)],
        true,
    );
    let devices = BTreeMap::from([
        ("edge".to_string(), edge),
        ("r".to_string(), addressed_router("r", "198.51.100.1", None)),
        ("sw".to_string(), sw),
    ]);
    let (links, notes) = peers(&devices);
    assert_eq!(links["edge:wan"], ["sw/in/e1"], "{notes:?}");
    let want = "wan: the port has a link of the neighbour records, no link to 198.51.100.1";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

#[test]
fn an_arp_row_of_a_routed_sub_interface_gives_no_link_by_address() {
    let mut sw = arp_switch("192.0.2.40");
    sw.entries
        .insert("r1".to_string(), FunctionId::new("sw/in/r1"));
    sw.l3.insert(
        "r1".to_string(),
        BTreeMap::from([(Some(10), vec![("192.0.2.1".parse().unwrap(), 24)])]),
    );
    let devices = BTreeMap::from([
        (
            "edge".to_string(),
            by_address("edge", "lan", "192.0.2.40", None),
        ),
        ("sw".to_string(), sw),
    ]);
    let (links, notes) = peers(&devices);
    assert!(!links.contains_key("edge:lan"), "{links:?} {notes:?}");
    assert!(!links.contains_key("sw:p1"), "{links:?}");
    assert!(
        notes.iter().any(|n| n.contains("192.0.2.40")
            && n.contains("VLAN 10 is the tag of a routed sub-interface")),
        "{notes:?}"
    );
    let mut fixed = devices;
    let sw = fixed.get_mut("sw").unwrap();
    sw.l3.remove("r1");
    sw.entries.remove("r1");
    let (links, notes) = peers(&fixed);
    assert_eq!(links["sw:p1"], ["edge/in/lan"], "{notes:?}");
    assert_eq!(links["edge:lan"], ["sw/in/p1"]);
}

#[test]
fn a_routed_port_address_reaches_the_host_table_of_a_switch_2_links_away() {
    let mut sw1 = device(
        "sw1",
        &[("t1", "00:00:5e:00:53:0a")],
        &[("t1", Some("sw2"), "t2", None)],
        true,
    );
    let trunk10 = || {
        Some(PortVlans {
            tagged: BTreeSet::from([10]),
            ..PortVlans::default()
        })
    };
    sw1.ports.insert("t1".into(), trunk10());
    let mut r = linked_router(&mut sw1, "u1", "r", "00:00:5e:00:53:21", Some(10), &[]);
    on_link(&mut r, "eth1", "192.0.2.2", 24);
    let mut sw2 = device(
        "sw2",
        &[("t2", "00:00:5e:00:53:0b")],
        &[("t2", Some("sw1"), "t1", None)],
        true,
    );
    sw2.ports.insert("t2".into(), trunk10());
    host_on(&mut sw2, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    sw2.entries
        .insert("p1".into(), FunctionId::new("sw2/in/p1"));
    let devices = BTreeMap::from([
        ("r".to_string(), r),
        ("sw1".to_string(), sw1),
        ("sw2".to_string(), sw2),
    ]);
    let (h, notes) = endpoint_host(&devices, "sw2", "192.0.2.2");
    assert_eq!(h, Some(mac("00:00:5e:00:53:21")), "{notes:?}");
}

#[test]
fn a_vpc_port_toward_a_routed_port_knows_the_mac_and_the_addresses_of_the_far_end() {
    let mut c = device(
        "c",
        &[("cpo", "00:00:5e:00:53:30")],
        &[
            ("cpo", Some("a"), "po10", None),
            ("cpo", Some("b"), "po10", None),
        ],
        true,
    );
    c.ports.clear();
    on_link(&mut c, "cpo", "192.0.2.2", 24);
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11"),
        ),
        (
            "b".to_string(),
            vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21"),
        ),
        ("c".to_string(), c),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    for s in ["a", "b"] {
        let ext = &j.devices[s];
        assert_eq!(
            ext.far_macs.get("po10"),
            Some(&mac("00:00:5e:00:53:30")),
            "{s}: {:?} {:?}",
            ext.peers,
            j.notes
        );
        assert_eq!(
            ext.far_addresses["po10"],
            BTreeMap::from([(None, vec![("192.0.2.2".parse().unwrap(), 24)])])
        );
        assert!(
            ext.far_addresses
                .get("po10")
                .is_some_and(|v| v.contains_key(&None)),
            "{s}"
        );
    }
}

#[test]
fn a_router_sub_interface_whose_mac_is_not_the_port_mac_has_no_host_entry() {
    let mut sw = device("sw", &[("p1", "00:00:5e:00:53:01")], &[], true);
    host_on(&mut sw, "p1", 10, "192.0.2.41", "00:00:5e:00:53:41");
    let r = router_on_a_trunk(&mut sw, Some("00:00:5e:00:53:29"));
    let devices = BTreeMap::from([("r".to_string(), r), ("sw".to_string(), sw)]);
    let (h, notes) = endpoint_host(&devices, "sw", "192.0.2.2");
    assert_eq!(h, None, "{notes:?}");
    let want = "eth1 VLAN 10: the MAC 00:00:5e:00:53:29 of the sub-interface is not the MAC 00:00:5e:00:53:21 of the port, no host entry on sw VLAN 10";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

#[test]
fn an_arp_row_whose_far_switches_lead_to_different_places_leads_to_no_endpoint() {
    let h = mac("00:00:5e:00:53:41");
    let mut c = device(
        "c",
        &[("cpo", "00:00:5e:00:53:30")],
        &[
            ("cpo", Some("a"), "po10", None),
            ("cpo", Some("b"), "po10", None),
        ],
        true,
    );
    c.ports.clear();
    c.l3.insert(
        "cpo".into(),
        BTreeMap::from([(Some(10), vec![("192.0.2.2".parse().unwrap(), 24)])]),
    );
    c.sub_macs.insert(
        ("cpo".into(), 10),
        Ok(HostMac {
            mac: mac("00:00:5e:00:53:30"),
            spans: Vec::new(),
        }),
    );
    c.arp.push((
        Some(10),
        "192.0.2.41".parse().unwrap(),
        h,
        SourceSpan::line("c/arp", 1),
    ));
    let mut a = vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11");
    let mut b = vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21");
    for (s, edge) in [(&mut a, "e7"), (&mut b, "e8")] {
        s.ports.insert(
            "po10".to_string(),
            Some(PortVlans {
                tagged: BTreeSet::from([10]),
                ..PortVlans::default()
            }),
        );
        s.ports.insert(
            edge.to_string(),
            Some(PortVlans {
                native: Some(10),
                edge: true,
                ..PortVlans::default()
            }),
        );
        s.macs
            .insert((10, h), (edge.to_string(), SourceSpan::line("macs", 1)));
    }
    let devices = BTreeMap::from([
        ("a".to_string(), a),
        ("b".to_string(), b),
        ("c".to_string(), c),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let notes: Vec<String> = j.notes.values().flatten().cloned().collect();
    for s in ["a", "b"] {
        assert!(
            j.devices.get(s).is_none_or(|x| x.endpoints.is_empty()),
            "{s}: {notes:?}"
        );
    }
    let want =
        "ARP row 192.0.2.41: the far switches of VLAN 10 lead to different places, no endpoint";
    assert!(notes.contains(&want.to_string()), "{notes:?}");
}

#[test]
fn a_router_sub_interface_with_an_fhrp_group_gives_the_virtual_mac_as_the_gateway() {
    let vmac = mac("00:00:5e:00:01:0a");
    let gateways = |fhrp: Option<Result<FhrpFacts, String>>| {
        let (mut r, sw) = arp_on_a_trunk(Some("00:00:5e:00:53:21"));
        if let Some(f) = fhrp {
            r.fhrp.insert(("eth1".into(), Some(10)), f);
        }
        let devices = BTreeMap::from([("r".to_string(), r), ("sw".to_string(), sw)]);
        let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
        let e = &j.devices["sw"].endpoints;
        assert_eq!(e.len(), 1, "{:?}", j.notes);
        (
            e[0].gateway.iter().map(|g| g.mac).collect::<Vec<Mac>>(),
            host_mac(&*e[0].hosts, "192.0.2.1"),
        )
    };
    assert_eq!(gateways(None), (vec![mac("00:00:5e:00:53:21")], None));
    assert_eq!(
        gateways(Some(
            Err("eth1.10: HSRP group 10: state \"standby\"".into())
        )),
        (Vec::new(), None)
    );
    let h = HostMac {
        mac: vmac,
        spans: Vec::new(),
    };
    let active = FhrpFacts {
        gateway: h.clone(),
        addresses: vec![("192.0.2.1".parse().unwrap(), h)],
    };
    assert_eq!(gateways(Some(Ok(active))), (vec![vmac], Some(vmac)));
}

#[test]
fn a_router_address_on_the_vlan_of_another_router_sub_interface_is_in_its_host_table() {
    let (r1, mut sw) = arp_on_a_trunk(Some("00:00:5e:00:53:21"));
    let mut r2 = linked_router(&mut sw, "u2", "r2", "00:00:5e:00:53:22", Some(10), &[]);
    on_link(&mut r2, "eth1", "192.0.2.3", 24);
    let devices = BTreeMap::from([
        ("r".to_string(), r1),
        ("r2".to_string(), r2),
        ("sw".to_string(), sw),
    ]);
    let (h, notes) = endpoint_host(&devices, "sw", "192.0.2.3");
    assert_eq!(h, Some(mac("00:00:5e:00:53:22")), "{notes:?}");
}

fn binding(file: &str, port: &str, device: &str, far_port: &str) -> Binding {
    Binding {
        port: port.to_string(),
        device: device.to_string(),
        far_port: far_port.to_string(),
        span: SourceSpan::line(file, 1),
    }
}

#[test]
fn a_bound_peer_link_makes_a_vpc_pair() {
    let c = device(
        "c",
        &[("cpo", "00:00:5e:00:53:30")],
        &[
            ("cpo", Some("a"), "po10", None),
            ("cpo", Some("b"), "po10", None),
        ],
        true,
    );
    let mut a = vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11");
    let mut b = vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21");
    for s in [&mut a, &mut b] {
        s.neighbours.retain(|n| n.port != "pl");
    }
    a.bindings.push(binding("a/bindings", "pl", "b", "pl"));
    let devices = BTreeMap::from([
        ("a".to_string(), a),
        ("b".to_string(), b),
        ("c".to_string(), c),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert!(j.devices["a"].vpc_peer.is_some(), "{:?}", j.notes);
    assert!(j.devices["b"].vpc_peer.is_some());
    let (p, notes) = peers(&devices);
    assert_eq!(p["a:pl"], ["b/in/pl"], "{notes:?}");
    assert_eq!(p["c:cpo"], ["a/in/po10", "b/in/po10"], "{notes:?}");
    assert_eq!(p["a:po10"], ["c/in/cpo"]);
    assert_eq!(p["b:po10"], ["c/in/cpo"]);
}

fn the_2_links_of_a_vpc_pair_to_a_port_with_no_neighbour_section_are_1_vpc_link() {
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11"),
        ),
        (
            "b".to_string(),
            vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21"),
        ),
        (
            "c".to_string(),
            device("c", &[("cpo", "00:00:5e:00:53:30")], &[], false),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["c:cpo"], ["a/in/po10", "b/in/po10"], "{notes:?}");
    assert_eq!(p["a:po10"], ["c/in/cpo"]);
    assert_eq!(p["b:po10"], ["c/in/cpo"]);
    assert_eq!(p["a:pl"], ["b/in/pl"]);
}

#[test]
fn a_binding_on_a_port_that_is_not_lowered_keeps_the_neighbour_link_of_the_far_port() {
    let mut x = device("x", &[], &[], true);
    x.bindings
        .push(binding("x/bindings", "ghost", "sw-a", "e1"));
    let devices = BTreeMap::from([
        (
            "sw-a".to_string(),
            device(
                "sw-a",
                &[("e1", "00:00:5e:00:53:01")],
                &[("e1", Some("sw-b"), "e1", None)],
                true,
            ),
        ),
        (
            "sw-b".to_string(),
            device(
                "sw-b",
                &[("e1", "00:00:5e:00:53:02")],
                &[("e1", Some("sw-a"), "e1", None)],
                true,
            ),
        ),
        ("x".to_string(), x),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["sw-a:e1"], ["sw-b/in/e1"], "{notes:?}");
    assert_eq!(p["sw-b:e1"], ["sw-a/in/e1"]);
    assert_eq!(
        notes,
        ["ghost: the port of the binding is not a lowered port"]
    );
}

#[test]
fn the_bindings_of_both_ends_are_1_link_and_a_binding_of_the_switch_gives_the_transit() {
    let mut devices = across_a_port_based_circuit(&[10]);
    // The account and `sw-a` both bind `fp-a` and `e1`. Only `sw-b` binds
    // `e1` and `fp-b`.
    devices.get_mut("sw-a").unwrap().bindings.push(binding(
        "sw-a/bindings",
        "e1",
        "acct",
        "port/fp-a",
    ));
    devices
        .get_mut("acct")
        .unwrap()
        .bindings
        .retain(|b| b.port != "port/fp-b");
    devices.get_mut("sw-b").unwrap().bindings.push(binding(
        "sw-b/bindings",
        "e1",
        "acct",
        "port/fp-b",
    ));
    let (p, notes) = peers(&devices);
    assert_eq!(p["sw-a:e1"], ["acct/port/fp-a/in"], "{notes:?}");
    assert_eq!(p["acct:port/fp-a"], ["sw-a/in/e1"]);
    assert_eq!(p["sw-b:e1"], ["acct/port/fp-b/in"]);
    assert_eq!(p["acct:port/fp-b"], ["sw-b/in/e1"]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    let e = &j.devices["sw-b"].endpoints;
    assert_eq!(e.len(), 1, "{:?}", j.notes);
    assert_eq!(e[0].port, "e5");
}

#[test]
fn a_link_with_an_end_that_is_not_lowered_claims_no_port() {
    let devices = BTreeMap::from([
        (
            "a".to_string(),
            device("a", &[("p1", "00:00:5e:00:53:01")], &[], false),
        ),
        (
            "b".to_string(),
            device(
                "b",
                &[("q1", "00:00:5e:00:53:02")],
                &[("q1", Some("a"), "p1", None)],
                true,
            ),
        ),
        (
            "c".to_string(),
            device("c", &[], &[("mgmt0", Some("a"), "p1", None)], true),
        ),
    ]);
    let (p, notes) = peers(&devices);
    assert_eq!(p["a:p1"], ["b/in/q1"], "{notes:?}");
    assert_eq!(p["b:q1"], ["a/in/p1"]);
    assert_eq!(notes, ["mgmt0: link end not a lowered port, no link"]);
}

#[test]
fn a_description_naming_two_fabric_ports_rules_out_a_neighbour_or_subnet_link() {
    for neighbour in [false, true] {
        let mut a = subnet_router("a", "00:00:5e:00:53:01", "192.0.2.1", 30);
        let b = subnet_router("b", "00:00:5e:00:53:02", "192.0.2.2", 30);
        arp_row(&mut a, "192.0.2.2", "00:00:5e:00:53:02");
        if neighbour {
            a.neighbours.push(Neighbour {
                port: "eth0".into(),
                name: Some("b".into()),
                remote_port: Some("eth0".into()),
                chassis: None,
                port_mac: None,
                span: SourceSpan::line("a/neighbours", 1),
            });
        }
        a.descriptions.insert(
            "eth0".into(),
            ("EQX-A and EQX-B".into(), SourceSpan::line("a", 1)),
        );
        let devices = BTreeMap::from([
            ("acct".to_string(), named_account(&[])),
            ("a".to_string(), a),
            ("b".to_string(), b),
        ]);
        let (peers, notes) = peers(&devices);
        assert!(peers.is_empty(), "{peers:?}");
        assert!(
            notes.iter().any(|n| n.contains("names the Fabric ports")),
            "{notes:?}"
        );
        if neighbour {
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("no link of the neighbour records")),
                "{notes:?}"
            );
        }
    }
}

#[test]
fn punctuated_fabric_names_keep_overlaps_and_word_boundaries() {
    let mut acct = named_account(&[]);
    acct.fabric_ports[0].name = "eqx.a".into();
    acct.fabric_ports[1].name = "eqx.a/b".into();
    let devices = estate_of(
        acct,
        described("sw-a", &[("e1", "to EQX.A/b"), ("e2", "to EQX.A-x")]),
        described("sw-b", &[("e1", "to eqx.a")]),
    );
    let (p, notes) = peers(&devices);
    assert!(!p.contains_key("sw-a:e1"));
    assert!(!p.contains_key("sw-a:e2"));
    assert_eq!(p["sw-b:e1"], ["acct/port/fp-a/in"]);
    assert!(
        notes.iter().any(|n| n.contains("eqx.a, eqx.a/b")),
        "{notes:?}"
    );
}

#[test]
fn two_neighbours_require_two_members_of_the_same_vpc() {
    for member in [None, Some(11), Some(10)] {
        let a = vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11");
        let mut b = vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21");
        b.vpc.as_mut().unwrap().members =
            member.into_iter().map(|id| ("po10".into(), id)).collect();
        let c = device(
            "c",
            &[("cpo", "00:00:5e:00:53:30")],
            &[
                ("cpo", Some("a"), "po10", None),
                ("cpo", Some("b"), "po10", None),
            ],
            true,
        );
        let (p, notes) = peers(&BTreeMap::from([
            ("a".into(), a),
            ("b".into(), b),
            ("c".into(), c),
        ]));
        assert_eq!(p["a:pl"], ["b/in/pl"]);
        if member == Some(10) {
            assert_eq!(p["c:cpo"], ["a/in/po10", "b/in/po10"]);
            assert_eq!(p["a:po10"], ["c/in/cpo"]);
            assert_eq!(p["b:po10"], ["c/in/cpo"]);
        } else {
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("cpo: more than one neighbour")),
                "{notes:?}"
            );
            assert_eq!(p.len(), 2, "{p:?}");
            assert_eq!(p["b:pl"], ["a/in/pl"]);
        }
    }
}

#[test]
fn subnet_inference_respects_conflicting_neighbour_rows() {
    for (conflict, arp) in [(true, true), (true, false), (false, true)] {
        let mut a = subnet_router("a", "00:00:5e:00:53:01", "192.0.2.1", 30);
        let b = subnet_router("b", "00:00:5e:00:53:02", "192.0.2.2", 30);
        if conflict {
            a.neighbour_section = true;
            a.neighbours = router(
                "a",
                "00:00:5e:00:53:01",
                &[
                    ("eth0", Some("c"), "eth0", None),
                    ("eth0", Some("d"), "eth0", None),
                ],
            )
            .neighbours;
        }
        if arp {
            arp_row(&mut a, "192.0.2.2", "00:00:5e:00:53:02");
        }
        let mut x = router(
            "x",
            "00:00:5e:00:53:05",
            &[("eth0", Some("y"), "eth0", None)],
        );
        let y = router(
            "y",
            "00:00:5e:00:53:06",
            &[("eth0", Some("x"), "eth0", None)],
        );
        x.cables.push(rsim_ingest::links::CableLink {
            port: "eth0".into(),
            far: vec![("y".into(), "eth0".into())],
            cables: vec!["xy".into()],
            spans: vec![SourceSpan::line("cables", 5)],
        });
        let (p, notes) = peers(&BTreeMap::from([
            ("a".into(), a),
            ("b".into(), b),
            ("c".into(), router("c", "00:00:5e:00:53:03", &[])),
            ("d".into(), router("d", "00:00:5e:00:53:04", &[])),
            ("x".into(), x),
            ("y".into(), y),
        ]));
        assert_eq!(p["x:eth0"], ["y/in/eth0"]);
        if conflict {
            assert!(
                notes.iter().any(|n| n.contains("more than one neighbour")),
                "{notes:?}"
            );
            assert!(
                !p.contains_key("a:eth0") && !p.contains_key("b:eth0"),
                "{p:?}"
            );
        } else {
            assert_eq!(p["a:eth0"], ["b/in/eth0"]);
            assert_eq!(p["b:eth0"], ["a/in/eth0"]);
        }
    }
}

#[test]
fn a_cdp_section_does_not_contradict_an_lldp_row() {
    let mut a = device(
        "a",
        &[("p1", "00:00:5e:00:53:01")],
        &[("p1", Some("b"), "q1", None)],
        true,
    );
    a.neighbours[0].span = SourceSpan::line("a/lldp@b1", 1);
    a.neighbour_protocols.insert("lldp");
    let mut b = device("b", &[("q1", "00:00:5e:00:53:02")], &[], true);
    b.neighbour_protocols.insert("cdp");
    let mut devices = BTreeMap::from([("a".to_string(), a), ("b".to_string(), b)]);
    assert_eq!(
        peers(&devices).0,
        BTreeMap::from([
            ("a:p1".to_string(), vec!["b/in/q1".to_string()]),
            ("b:q1".to_string(), vec!["a/in/p1".to_string()])
        ])
    );
    devices
        .get_mut("b")
        .unwrap()
        .neighbour_protocols
        .insert("lldp");
    assert!(peers(&devices).0.is_empty());
}

#[test]
fn a_port_with_lldp_and_cdp_rows_needs_the_reply_of_a_protocol_that_the_far_device_reads() {
    for name in ["a", "site/a"] {
        let mut a = device(
            name,
            &[("p1", "00:00:5e:00:53:01")],
            &[("p1", Some("b"), "q1", None)],
            true,
        );
        a.neighbours[0].span = SourceSpan::line(format!("{name}/cdp@b1"), 1);
        a.neighbour_protocols.extend(["cdp", "lldp"]);
        let mut b = device("b", &[("q1", "00:00:5e:00:53:02")], &[], true);
        b.neighbour_protocols.insert("lldp");
        let mut devices = BTreeMap::from([(name.to_string(), a), ("b".to_string(), b)]);
        assert_eq!(peers(&devices).0.len(), 2, "{name}");
        let a = devices.get_mut(name).unwrap();
        let mut lldp = a.neighbours[0].clone();
        lldp.span = SourceSpan::line(format!("{name}/lldp@b2"), 1);
        a.neighbours.push(lldp);
        let (links, notes) = peers(&devices);
        assert!(links.is_empty(), "{name}: {links:?}");
        assert!(
            notes
                .iter()
                .any(|n| n.contains("p1: link not reported back")),
            "{notes:?}"
        );
        devices.get_mut("b").unwrap().neighbour_section = false;
        assert_eq!(peers(&devices).0.len(), 2);
    }
}

#[test]
fn a_short_name_of_2_devices_gives_a_note_and_no_seen_record() {
    let mut sw = device(
        "sw1",
        &[("p1", "00:00:5e:00:53:01")],
        &[("p1", Some("core1"), "q1", None)],
        true,
    );
    sw.neighbours[0].span = SourceSpan::line("sw1/lldp", 1);
    let devices = BTreeMap::from([
        ("sw1".into(), sw),
        ("a".into(), device("core1.a.example", &[], &[], false)),
        ("b".into(), device("core1.b.example", &[], &[], false)),
    ]);
    let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
    assert!(j.seen.is_empty());
    assert!(
        j.notes["sw1"]
            .iter()
            .any(|n| n.contains("core1 on more than one device"))
    );
}

#[test]
fn a_vpc_link_with_an_end_that_is_not_lowered_gives_a_note() {
    let mut c = device(
        "c",
        &[("cpo", "00:00:5e:00:53:30")],
        &[
            ("cpo", Some("a"), "po10", None),
            ("cpo", Some("b"), "po10", None),
        ],
        true,
    );
    c.entries.remove("cpo");
    let devices = BTreeMap::from([
        (
            "a".into(),
            vpc_switch("a", "b", "00:00:5e:00:53:10", "00:00:5e:00:53:11"),
        ),
        (
            "b".into(),
            vpc_switch("b", "a", "00:00:5e:00:53:20", "00:00:5e:00:53:21"),
        ),
        ("c".into(), c),
    ]);
    let (links, notes) = peers(&devices);
    assert!(!links.contains_key("c:cpo"));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("cpo: link end not a lowered port")),
        "{notes:?}"
    );
    assert_eq!(
        links,
        BTreeMap::from([
            ("a:pl".to_string(), vec!["b/in/pl".to_string()]),
            ("b:pl".to_string(), vec!["a/in/pl".to_string()])
        ])
    );
}

#[test]
fn the_vyos_via_field_selects_the_comparable_far_table() {
    for via in ["CDPv2", "CDPv1", "CDP", "LLDP"] {
        let mut r = device("edge", &[("eth1", "00:00:5e:00:53:11")], &[], true);
        let mut sw = device("core", &[("q1", "00:00:5e:00:53:12")], &[], true);
        sw.neighbour_protocols.insert("cdp");
        let text = serde_json::json!({"lldp":[{"interface":[{
            "name":"eth1", "via":via,
            "chassis":[{"id":[{"type":"local","value":"core"}],"name":[{"value":"core"}]}],
            "port":[{"id":[{"type":"ifname","value":"q1"}]}]
        }]}]});
        r.neighbours = rsim_ingest::vyos::lldp::read_with_protocols(
            text.to_string().as_bytes(),
            "site/edge/lldp@b1",
            &mut r.discovery_via,
        )
        .unwrap();
        assert_eq!(
            r.neighbours[0].span,
            SourceSpan::row("site/edge/lldp@b1", 1)
        );
        let devices = BTreeMap::from([("edge".to_string(), r), ("core".to_string(), sw)]);
        assert_eq!(peers(&devices).0.is_empty(), via != "LLDP", "{via}");
    }
}
