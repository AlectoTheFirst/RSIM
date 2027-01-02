//! The reader, the cable trace, the device match and the fold of an
//! Infrahub branch, on hand-built sections and summaries.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::SourceSpan;
use rsim_ingest::facts::{DeviceFacts, Fact, Reason};
use rsim_ingest::infrahub::{self, Branch, Cables, Rule, TwinDevice};
use rsim_ingest::links::{Binding, FabricPortName, Summary, VpcSummary};
use rsim_ingest::names::Names;
use rsim_ingest::nxos::names::TYPES;
use serde_json::{Value, json};

const DEV: &str = "infrahub-lab";

/// The site `ktw-1` below a country, with a room and the rack `rk-k1`, and
/// the site `fra-1` with the rack `rk-f1`.
fn locations() -> Value {
    json!([
        {"id": "l-pl", "source_kind": "LocationCountry", "role": "country", "name": "Poland",
            "shortname": "pl", "parent_id": null},
        {"id": "l-ktw", "source_kind": "LocationFacility", "role": "site", "name": "KTW-1",
            "shortname": "ktw-1", "parent_id": "l-pl"},
        {"id": "l-ktw-s1", "source_kind": "LocationSuite", "role": "room", "name": "Suite 1",
            "shortname": "ktw-1-s-1", "parent_id": "l-ktw"},
        {"id": "rk-k1", "source_kind": "LocationRack", "role": "rack", "name": "R1",
            "shortname": "ktw-1-s-1-r-1", "parent_id": "l-ktw-s1"},
        {"id": "l-fra", "source_kind": "LocationFacility", "role": "site", "name": "FRA-1",
            "shortname": "fra-1", "parent_id": null},
        {"id": "rk-f1", "source_kind": "LocationRack", "role": "rack", "name": "R1",
            "shortname": "fra-1-r-1", "parent_id": "l-fra"},
    ])
}

fn read(meta: Value, devices: Value, panels: Value, cables: Value) -> Branch {
    let sections: BTreeMap<String, (Vec<u8>, String)> = [
        ("meta", meta),
        ("locations", locations()),
        ("devices", devices),
        ("patch_panels", panels),
        ("cables", cables),
    ]
    .into_iter()
    .map(|(n, v)| {
        (
            n.to_string(),
            (v.to_string().into_bytes(), format!("{DEV}/{n}")),
        )
    })
    .collect();
    infrahub::read(DEV, &rsim_ingest::velocloud::Parsed::new(&sections))
}

fn branch(devices: Value, panels: Value, cables: Value) -> Branch {
    read(json!({"schema_warnings": []}), devices, panels, cables)
}

/// The device `d-<name>` with the status `active`.
fn device(name: &str) -> Value {
    json!({"id": format!("d-{name}"), "source_kind": "DcimPhysicalDevice",
        "is_provider_port": false, "name": name, "status": "active"})
}

fn with(mut v: Value, fields: &[(&str, Value)]) -> Value {
    for (k, x) in fields {
        v[*k] = x.clone();
    }
    v
}

/// The interface `name` of the device `d-<device>`.
fn iface(device: &str, name: &str) -> Value {
    json!({"role": "interface", "source_kind": "DcimPhysicalInterface",
        "id": format!("d-{device}:{name}"), "device_id": format!("d-{device}"),
        "interface_name": name})
}

fn front(id: &str) -> Value {
    json!({"role": "panel_front", "source_kind": "DcimFrontPatchPanelPort", "id": id})
}

fn rear(id: &str) -> Value {
    json!({"role": "panel_rear", "source_kind": "DcimRearPatchPanelPort", "id": id})
}

fn cable(id: &str, a: Value, b: Value) -> Value {
    json!({"id": id, "source_kind": "DcimCable", "name": id, "cable_type": "smf",
        "length_cm": 300, "endpoints": [a, b]})
}

/// A patch panel with the front ports `<id>-f<n>` and the rear ports
/// `<id>-r<n>`, with `per_rear` front ports for each rear port.
fn panel(id: &str, fronts: usize, per_rear: usize) -> Value {
    let front_ports: Vec<Value> = (1..=fronts)
        .map(|n| {
            json!({"id": format!("{id}-f{n}"), "name": format!("F{n}"),
                "port_id": format!("{id}:F{n}"),
                "rear_port_id": format!("{id}-r{}", (n - 1) / per_rear + 1)})
        })
        .collect();
    let rear_ports: Vec<Value> = (1..=fronts.div_ceil(per_rear))
        .map(|n| {
            json!({"id": format!("{id}-r{n}"), "name": format!("R{n}"),
                "port_id": format!("{id}:R{n}")})
        })
        .collect();
    json!({"id": id, "source_kind": "DcimPatchPanel", "panel_id": id, "name": id,
        "panel_type": "lc-24", "rack_id": "rk-k1", "front_ports": front_ports,
        "rear_ports": rear_ports})
}

/// A switch with the ports `ports` and the member ports `channels`, each
/// with its port channel.
fn switch(host: &str, ports: &[&str], channels: &[(&str, &str)]) -> Summary {
    let names = ports
        .iter()
        .copied()
        .chain(channels.iter().flat_map(|(m, c)| [*m, *c]));
    Summary {
        host_name: Some(host.to_string()),
        names: Names::with_types(TYPES, names),
        channel: channels
            .iter()
            .map(|(m, c)| (m.to_string(), c.to_string()))
            .collect(),
        ..Summary::default()
    }
}

/// A switch of the vPC domain 1 with the member port channel
/// `port-channel10` of the vPC 10.
fn vpc_switch(host: &str) -> Summary {
    let mut s = switch(host, &[], &[("Ethernet1/5", "port-channel10")]);
    s.vpc = Some(VpcSummary {
        domain: 1,
        ok: true,
        members: BTreeMap::from([("port-channel10".to_string(), 10)]),
        ..VpcSummary::default()
    });
    s
}

fn summaries(list: Vec<(&str, Summary)>) -> BTreeMap<String, Summary> {
    list.into_iter().map(|(d, s)| (d.to_string(), s)).collect()
}

/// The links of a branch on the summaries, with no device facts and no
/// sites.
fn cables(branch: &Branch, summaries: &BTreeMap<String, Summary>) -> Cables {
    let twins: Vec<TwinDevice> = summaries
        .iter()
        .map(|(d, s)| TwinDevice::of(d, s, None, None))
        .collect();
    infrahub::cables(branch, &twins, summaries)
}

fn twin(device: &str, host: &str) -> TwinDevice {
    TwinDevice {
        device: device.to_string(),
        host_name: Some(host.to_string()),
        ..TwinDevice::default()
    }
}

fn port(p: &(String, String)) -> (&str, &str) {
    (p.0.as_str(), p.1.as_str())
}

#[test]
fn a_direct_cable_gives_1_path_with_the_span_of_its_row() {
    let b = branch(
        json!([device("leaf1"), device("spine1")]),
        json!([]),
        json!([
            cable(
                "c1",
                iface("leaf1", "Ethernet1/1"),
                iface("spine1", "Ethernet1/1")
            ),
            with(
                cable(
                    "c2",
                    iface("leaf1", "Ethernet1/2"),
                    iface("spine1", "Ethernet1/2")
                ),
                &[("cable_type", json!("dac")), ("cable_id", json!("C0002"))],
            ),
        ]),
    );
    assert!(b.notes.is_empty(), "{:?}", b.notes);
    assert_eq!(b.cables[1].cable_type.as_deref(), Some("dac"));
    assert_eq!(b.cables[1].cable_id.as_deref(), Some("C0002"));
    assert_eq!(b.cables[0].length_cm, Some(300));
    assert_eq!(
        b.cables[0].span,
        SourceSpan::new("infrahub-lab/cables", 2, 24)
    );

    let t = infrahub::trace(&b);
    assert!(t.notes.is_empty(), "{:?}", t.notes);
    assert_eq!(t.cables.len(), 2);
    let first = &t.cables[0];
    assert_eq!(
        (first.a.device.as_str(), first.a.interface.as_str()),
        ("d-leaf1", "Ethernet1/1")
    );
    assert_eq!(
        (first.b.device.as_str(), first.b.interface.as_str()),
        ("d-spine1", "Ethernet1/1")
    );
    assert_eq!(first.cables, ["c1"]);
    assert_eq!(first.spans, [b.cables[0].span.clone()]);
    assert_eq!(first.hops(), 0);
    assert_eq!(t.cables[1].cables, ["c2"]);
}

#[test]
fn a_cable_requires_two_complete_endpoints() {
    let a = iface("leaf1", "Ethernet1/1");
    let b = iface("spine1", "Ethernet1/1");
    let mut invalid = Vec::new();
    for (id, third) in [
        ("missing", json!({"role": "interface"})),
        ("null", Value::Null),
        ("extra", iface("leaf1", "Ethernet1/2")),
    ] {
        invalid.push(json!({"id": id, "endpoints": [a, b, third]}));
    }
    invalid.push(cable("short", a.clone(), json!({"role": "interface"})));
    invalid.push(cable("blank", a.clone(), json!({"id": " "})));
    invalid.push(cable("valid", b, a));
    let branch = branch(
        json!([device("leaf1"), device("spine1")]),
        json!([]),
        Value::Array(invalid),
    );
    assert_eq!(branch.notes.len(), 5, "{:?}", branch.notes);
    for id in ["missing", "null", "extra"] {
        assert!(
            branch.notes.iter().any(|note| {
                note.contains(&format!("the endpoint count of the cable {id} is 3"))
            })
        );
    }
    for id in ["short", "blank"] {
        assert!(
            branch
                .notes
                .contains(&format!("cables: an endpoint of cable {id} has no id"))
        );
    }
    let traced = infrahub::trace(&branch);
    assert_eq!(traced.cables.len(), 1);
    assert_eq!(traced.cables[0].cables, ["valid"]);
}

#[test]
fn a_panel_pair_requires_opposite_sides_on_the_same_panel() {
    let mut a = panel("a", 2, 1);
    let mut b = panel("b", 1, 1);
    b["front_ports"] = json!([]);
    for other in [rear("b-r1"), front("a-f2")] {
        a["front_ports"][0]["rear_port_id"] = other["id"].clone();
        let branch = branch(
            json!([device("leaf1"), device("spine1")]),
            json!([a, b]),
            json!([
                cable("c1", iface("leaf1", "Ethernet1/1"), front("a-f1")),
                cable("c2", other, iface("spine1", "Ethernet1/1")),
            ]),
        );
        let traced = infrahub::trace(&branch);
        assert!(traced.cables.is_empty());
        assert!(
            traced
                .notes
                .iter()
                .any(|note| { note.contains("cable c1") && note.contains("opposite side") })
        );
    }
}

#[test]
fn a_cable_must_agree_with_the_panel_at_both_ends_of_a_pair() {
    let wrong_owner = with(rear("a-r1"), &[("panel_id", json!("b"))]);
    for other in [wrong_owner, front("a-r1")] {
        let branch = branch(
            json!([device("leaf1"), device("spine1")]),
            json!([panel("a", 1, 1)]),
            json!([
                cable("c1", iface("leaf1", "Ethernet1/1"), front("a-f1")),
                cable("c2", other, iface("spine1", "Ethernet1/1")),
            ]),
        );
        assert!(infrahub::trace(&branch).cables.is_empty());
        assert!(
            branch
                .notes
                .iter()
                .any(|n| n.contains("a-r1") && n.contains("c2"))
        );
    }
}

#[test]
fn a_path_crosses_2_and_4_jack_patch_panels() {
    let b = branch(
        json!([device("leaf1"), device("spine1")]),
        json!([
            panel("pp1", 2, 1),
            panel("pp2", 2, 1),
            panel("pp3", 1, 1),
            panel("pp4", 1, 1)
        ]),
        json!([
            cable("c1", iface("leaf1", "Ethernet1/1"), front("pp1-f1")),
            cable("c2", rear("pp1-r1"), rear("pp2-r1")),
            cable("c3", front("pp2-f1"), iface("spine1", "Ethernet1/1")),
            cable("c4", iface("leaf1", "Ethernet1/2"), front("pp1-f2")),
            cable("c5", rear("pp1-r2"), rear("pp2-r2")),
            cable("c6", front("pp2-f2"), front("pp3-f1")),
            cable("c7", rear("pp3-r1"), rear("pp4-r1")),
            cable("c8", front("pp4-f1"), iface("spine1", "Ethernet1/2")),
        ]),
    );
    let t = infrahub::trace(&b);
    assert!(t.notes.is_empty(), "{:?}", t.notes);
    assert_eq!(t.cables.len(), 2);

    let two = &t.cables[0];
    assert_eq!(two.a.interface, "Ethernet1/1");
    assert_eq!(
        (two.b.device.as_str(), two.b.interface.as_str()),
        ("d-spine1", "Ethernet1/1")
    );
    assert_eq!(two.cables, ["c1", "c2", "c3"]);
    assert_eq!(two.panel_ports, ["pp1:F1", "pp1:R1", "pp2:R1", "pp2:F1"]);
    assert_eq!(two.hops(), 2);
    let spans: Vec<SourceSpan> = b.cables[..3].iter().map(|c| c.span.clone()).collect();
    assert_eq!(two.spans, spans);

    let four = &t.cables[1];
    assert_eq!(
        (four.b.device.as_str(), four.b.interface.as_str()),
        ("d-spine1", "Ethernet1/2")
    );
    assert_eq!(four.cables, ["c4", "c5", "c6", "c7", "c8"]);
    assert_eq!(four.hops(), 4);
}

#[test]
fn a_path_that_comes_back_to_a_patch_panel_port_gives_a_note() {
    let b = branch(
        json!([device("leaf1")]),
        json!([panel("pp1", 1, 1), panel("pp2", 1, 1)]),
        json!([
            cable("c1", iface("leaf1", "Ethernet1/1"), front("pp1-f1")),
            cable("c2", rear("pp1-r1"), rear("pp2-r1")),
            cable("c3", front("pp2-f1"), front("pp1-f1")),
        ]),
    );
    let t = infrahub::trace(&b);
    assert!(t.cables.is_empty(), "{:?}", t.cables);
    let mut notes = t.notes;
    notes.sort();
    assert_eq!(
        notes,
        [
            "cable c3: the path from leaf1 Ethernet1/1 comes back to the endpoint pp1-f1, not traced",
            "the endpoint pp1-f1 is on 2 cables, not traced",
        ]
    );
}

#[test]
fn a_rear_port_with_12_front_ports_gives_a_note_and_no_path() {
    let b = branch(
        json!([device("leaf1"), device("spine1")]),
        json!([panel("cas1", 12, 12), panel("cas2", 12, 12)]),
        json!([
            cable("c1", iface("leaf1", "Ethernet1/1"), front("cas1-f1")),
            cable("c2", rear("cas1-r1"), rear("cas2-r1")),
            cable("c3", front("cas2-f1"), iface("spine1", "Ethernet1/1")),
        ]),
    );
    let t = infrahub::trace(&b);
    assert!(t.cables.is_empty(), "{:?}", t.cables);
    assert_eq!(t.notes.len(), 2);
    for (cable, rear) in [("c1", "cas1:R1"), ("c3", "cas2:R1")] {
        assert!(
            t.notes
                .iter()
                .any(|n| n.contains(cable) && n.contains(rear) && n.contains("12 front ports")),
            "{:?}",
            t.notes
        );
    }
}

#[test]
fn a_console_cable_and_a_decommissioned_device_give_no_path_and_no_note() {
    let console = json!({"role": "console", "source_kind": "DcimConsoleInterface",
        "id": "d-ts1:con1", "device_id": "d-ts1", "interface_name": "con1"});
    let b = branch(
        json!([
            device("leaf1"),
            device("ts1"),
            with(device("old1"), &[("status", json!("decommissioned"))]),
        ]),
        json!([]),
        json!([
            cable("c1", iface("leaf1", "mgmt0"), console),
            cable(
                "c2",
                iface("leaf1", "Ethernet1/1"),
                iface("old1", "Ethernet1/1")
            ),
        ]),
    );
    let t = infrahub::trace(&b);
    assert!(t.cables.is_empty(), "{:?}", t.cables);
    assert!(t.notes.is_empty(), "{:?}", t.notes);
}

#[test]
fn an_endpoint_with_no_role_gives_a_note() {
    let other = json!({"role": "unknown", "source_kind": "DcimOpticalSplitter", "id": "x-1"});
    let b = branch(
        json!([device("leaf1")]),
        json!([]),
        json!([cable("c1", iface("leaf1", "Ethernet1/1"), other)]),
    );
    let t = infrahub::trace(&b);
    assert!(t.cables.is_empty(), "{:?}", t.cables);
    assert_eq!(t.notes.len(), 1);
    for token in ["c1", "x-1", "DcimOpticalSplitter", "no role"] {
        assert!(t.notes[0].contains(token), "{:?}", t.notes);
    }
}

#[test]
fn the_reader_gives_a_note_for_a_schema_warning_a_cable_with_1_endpoint_and_an_id_of_2_records() {
    let b = read(
        json!({"schema_warnings": ["the kind DcimOther inherits DcimEndpoint and has no role"]}),
        json!([device("leaf1"), device("twice"), device("twice")]),
        json!([panel("pp1", 1, 1)]),
        json!([
            cable("c1", iface("leaf1", "Ethernet1/1"), front("pp1-f1")),
            {"id": "c-half", "source_kind": "DcimCable", "name": "c-half",
                "endpoints": [iface("leaf1", "Ethernet1/2")]},
        ]),
    );
    assert_eq!(
        b.notes,
        [
            "schema warning: the kind DcimOther inherits DcimEndpoint and has no role",
            "devices: the id d-twice is on 2 records, not read",
            "cables: the endpoint count of the cable c-half is 1, not read",
        ]
    );
    let devices: Vec<&str> = b.devices.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(devices, ["d-leaf1"]);
    let cables: Vec<&str> = b.cables.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(cables, ["c1"]);

    assert_eq!(b.locations.len(), 6);
    assert_eq!(
        b.locations[0].span,
        SourceSpan::new("infrahub-lab/locations", 2, 9)
    );
    assert_eq!(
        b.devices[0].span,
        SourceSpan::new("infrahub-lab/devices", 2, 8)
    );
    assert_eq!(b.panels[0].span.file.as_ref(), "infrahub-lab/patch_panels");
    assert_eq!(b.panels[0].span.first_line, 2);
    assert_eq!(
        b.panels[0].front_ports[0].rear_port_id.as_deref(),
        Some("pp1-r1")
    );
}

#[test]
fn the_site_of_a_device_comes_from_its_rack_its_host_or_its_deployment() {
    let b = branch(
        json!([
            with(device("leaf1"), &[("rack_id", json!("rk-k1"))]),
            with(device("vm1"), &[("hosting_device_id", json!("d-leaf1"))]),
            with(
                device("edge1"),
                &[("deployment_location_id", json!("l-fra"))]
            ),
            device("loose1"),
        ]),
        json!([]),
        json!([]),
    );
    let sites: BTreeMap<&str, Option<&str>> = b
        .sites()
        .into_iter()
        .map(|(d, l)| (d, l.shortname.as_deref()))
        .collect();
    assert_eq!(
        sites,
        BTreeMap::from([
            ("d-edge1", Some("fra-1")),
            ("d-leaf1", Some("ktw-1")),
            ("d-vm1", Some("ktw-1")),
        ])
    );
}

#[test]
fn the_serial_and_the_address_match_before_the_name() {
    let b = branch(
        json!([
            with(device("core-a"), &[("serial", json!("fdo0001"))]),
            with(
                device("core-b"),
                &[("primary_address", json!("192.0.2.12/32"))]
            ),
            device("x1"),
            device("x2"),
        ]),
        json!([]),
        json!([]),
    );
    let address: IpAddr = "192.0.2.12".parse().unwrap();
    let twins = [
        TwinDevice {
            serial: Some("FDO0001".to_string()),
            ..twin("sw1", "x1")
        },
        TwinDevice {
            addresses: BTreeSet::from([address]),
            ..twin("sw2", "x2")
        },
    ];
    let m = infrahub::match_devices(&b, &twins);
    assert!(m.notes.is_empty(), "{:?}", m.notes);
    let got: Vec<(&str, &str, Rule)> = m
        .devices
        .iter()
        .map(|(id, x)| (id.as_str(), x.device.as_str(), x.rule))
        .collect();
    assert_eq!(
        got,
        [
            ("d-core-a", "sw1", Rule::Serial),
            ("d-core-b", "sw2", Rule::Address),
        ]
    );
}

#[test]
fn the_site_separates_2_devices_with_the_same_host_name() {
    let b = branch(
        json!([
            with(
                with(device("leaf-01"), &[("id", json!("d-fra"))]),
                &[("rack_id", json!("rk-f1"))],
            ),
            with(
                with(device("leaf-01"), &[("id", json!("d-ktw"))]),
                &[("rack_id", json!("rk-k1"))],
            ),
        ]),
        json!([]),
        json!([]),
    );
    let at = |device: &str, site: &str| TwinDevice {
        site: Some(site.to_string()),
        ..twin(device, "leaf-01")
    };
    let m = infrahub::match_devices(
        &b,
        &[at("fra-leaf-01", "fra-1"), at("ktw-leaf-01", "ktw-1")],
    );
    assert!(m.notes.is_empty(), "{:?}", m.notes);
    let got: Vec<(&str, &str, Rule)> = m
        .devices
        .iter()
        .map(|(id, x)| (id.as_str(), x.device.as_str(), x.rule))
        .collect();
    assert_eq!(
        got,
        [
            ("d-fra", "fra-leaf-01", Rule::SiteName),
            ("d-ktw", "ktw-leaf-01", Rule::SiteName),
        ]
    );

    let m = infrahub::match_devices(
        &b,
        &[
            twin("fra-leaf-01", "leaf-01"),
            twin("ktw-leaf-01", "leaf-01"),
        ],
    );
    assert!(m.devices.is_empty(), "{:?}", m.devices);
    assert_eq!(
        m.notes,
        [
            "infrahub device leaf-01: the host name gives 2 devices of the twin (fra-leaf-01, ktw-leaf-01), no match",
            "infrahub device leaf-01: the host name gives 2 devices of the twin (fra-leaf-01, ktw-leaf-01), no match",
        ]
    );
}

#[test]
fn two_devices_of_the_branch_with_1_device_of_the_twin_have_no_match() {
    let b = branch(
        json!([
            with(device("sw1"), &[("serial", json!("FDO0001"))]),
            with(device("sw9"), &[("serial", json!("FDO0001"))]),
        ]),
        json!([]),
        json!([]),
    );
    let twins = [TwinDevice {
        serial: Some("FDO0001".to_string()),
        ..twin("sw1", "sw1")
    }];
    let m = infrahub::match_devices(&b, &twins);
    assert!(m.devices.is_empty(), "{:?}", m.devices);
    assert_eq!(
        m.notes,
        ["infrahub devices sw1, sw9: the serial of each gives sw1, no match"]
    );
}

#[test]
fn a_name_matches_a_host_name_with_a_domain_and_no_device_at_another_site() {
    let b = branch(
        json!([
            device("Leaf1"),
            device("leaf2.other.example"),
            with(device("leaf3"), &[("rack_id", json!("rk-f1"))]),
        ]),
        json!([]),
        json!([]),
    );
    let twins = [
        twin("192.0.2.1", "leaf1.example.net"),
        twin("192.0.2.2", "leaf2.example.net"),
        TwinDevice {
            site: Some("ktw-1".to_string()),
            ..twin("192.0.2.3", "leaf3")
        },
    ];
    let m = infrahub::match_devices(&b, &twins);
    assert!(m.notes.is_empty(), "{:?}", m.notes);
    let got: Vec<(&str, &str, Rule)> = m
        .devices
        .iter()
        .map(|(id, x)| (id.as_str(), x.device.as_str(), x.rule))
        .collect();
    assert_eq!(got, [("d-Leaf1", "192.0.2.1", Rule::Name)]);
}

#[test]
fn the_facts_of_a_twin_device_hold_its_serial_and_its_addresses() {
    let local: IpAddr = "192.0.2.21".parse().unwrap();
    let mut s = switch("leaf1.example.net", &[], &[]);
    s.local_addresses
        .insert("default".to_string(), BTreeSet::from([local]));
    let known = |value: &str| Fact::Known {
        value: value.to_string(),
        span: None,
    };
    let facts = DeviceFacts {
        vendor: "nxos".to_string(),
        platform: Fact::Unknown(Reason::NotRead),
        os_version: Fact::Unknown(Reason::NotRead),
        serial: known("FDO0001"),
        management_address: known("192.0.2.11"),
        collected_at: 0,
        store_device: "leaf1".to_string(),
    };
    let t = TwinDevice::of("leaf1", &s, Some(&facts), Some("ktw-1"));
    let management: IpAddr = "192.0.2.11".parse().unwrap();
    assert_eq!(
        t,
        TwinDevice {
            device: "leaf1".to_string(),
            host_name: Some("leaf1.example.net".to_string()),
            serial: Some("FDO0001".to_string()),
            addresses: BTreeSet::from([management, local]),
            site: Some("ktw-1".to_string()),
        }
    );
}

#[test]
fn the_cables_of_the_member_ports_of_2_port_channels_fold_into_1_link() {
    let b = branch(
        json!([device("leaf1"), device("spine1"), device("server1")]),
        json!([]),
        json!([
            cable(
                "c1",
                iface("leaf1", "Eth1/1"),
                iface("spine1", "Ethernet1/1")
            ),
            cable(
                "c2",
                iface("spine1", "Ethernet1/2"),
                iface("leaf1", "Eth1/2")
            ),
            cable(
                "c3",
                iface("leaf1", "Eth1/3"),
                iface("spine1", "Ethernet1/3")
            ),
            cable("c4", iface("leaf1", "Eth1/4"), iface("server1", "eth0")),
        ]),
    );
    let members = [
        ("Ethernet1/1", "port-channel10"),
        ("Ethernet1/2", "port-channel10"),
    ];
    let ports = ["Ethernet1/3", "Ethernet1/4"];
    let s = summaries(vec![
        ("leaf1", switch("leaf1", &ports, &members)),
        ("spine1", switch("spine1", &ports, &members)),
    ]);
    let c = cables(&b, &s);
    assert!(c.notes.is_empty(), "{:?}", c.notes);
    assert_eq!(c.devices.len(), 2);
    assert_eq!(c.outside.len(), 1);
    assert_eq!(c.outside[0].cables, ["c4"]);
    assert_eq!(c.links.len(), 2);

    let one = &c.links[0];
    assert_eq!(port(&one.a), ("leaf1", "Ethernet1/3"));
    assert_eq!(port(&one.b[0]), ("spine1", "Ethernet1/3"));
    assert_eq!(one.spans, [b.cables[2].span.clone()]);

    let folded = &c.links[1];
    assert_eq!(port(&folded.a), ("leaf1", "port-channel10"));
    assert_eq!(folded.b.len(), 1);
    assert_eq!(port(&folded.b[0]), ("spine1", "port-channel10"));
    assert_eq!(folded.cables.len(), 2);
    assert_eq!(
        folded.spans,
        [b.cables[0].span.clone(), b.cables[1].span.clone()]
    );
}

#[test]
fn the_cables_from_1_port_channel_to_a_vpc_pair_fold_into_1_link() {
    let b = branch(
        json!([device("access1"), device("leaf1"), device("leaf2")]),
        json!([]),
        json!([
            cable(
                "c1",
                iface("access1", "Ethernet1/1"),
                iface("leaf1", "Ethernet1/5")
            ),
            cable(
                "c2",
                iface("access1", "Ethernet1/2"),
                iface("leaf2", "Ethernet1/5")
            ),
        ]),
    );
    let uplinks = [
        ("Ethernet1/1", "port-channel1"),
        ("Ethernet1/2", "port-channel1"),
    ];
    let s = summaries(vec![
        ("access1", switch("access1", &[], &uplinks)),
        ("leaf1", vpc_switch("leaf1")),
        ("leaf2", vpc_switch("leaf2")),
    ]);
    let c = cables(&b, &s);
    assert!(c.notes.is_empty(), "{:?}", c.notes);
    assert_eq!(c.links.len(), 1);
    let link = &c.links[0];
    assert_eq!(port(&link.a), ("access1", "port-channel1"));
    let far: Vec<(&str, &str)> = link.b.iter().map(port).collect();
    assert_eq!(
        far,
        [("leaf1", "port-channel10"), ("leaf2", "port-channel10")]
    );
    assert_eq!(link.cables.len(), 2);
    assert_eq!(link.spans.len(), 2);
    assert_eq!(
        link.spans,
        [b.cables[0].span.clone(), b.cables[1].span.clone()]
    );
    for (domain, member) in [(2, 10), (1, 11)] {
        let mut bad = s.clone();
        let other = bad.get_mut("leaf2").unwrap().vpc.as_mut().unwrap();
        other.domain = domain;
        other.members.insert("port-channel10".into(), member);
        let refused = cables(&b, &bad);
        assert!(refused.links.is_empty());
        assert!(
            refused
                .notes
                .iter()
                .any(|n| n.contains("miswired port channel") && n.contains("access1")),
            "{:?}",
            refused.notes
        );
    }
}

#[test]
fn a_port_channel_with_cables_to_2_switches_of_no_vpc_gives_a_note_and_no_link() {
    let b = branch(
        json!([
            device("leaf1"),
            device("spine1"),
            device("spine2"),
            device("leaf3")
        ]),
        json!([]),
        json!([
            cable(
                "c1",
                iface("leaf1", "Ethernet1/1"),
                iface("spine1", "Ethernet1/1")
            ),
            cable(
                "c2",
                iface("leaf1", "Ethernet1/2"),
                iface("spine2", "Ethernet1/1")
            ),
            cable(
                "c3",
                iface("leaf3", "Ethernet1/1"),
                iface("spine1", "Ethernet1/9")
            ),
        ]),
    );
    let two = [
        ("Ethernet1/1", "port-channel10"),
        ("Ethernet1/2", "port-channel10"),
    ];
    let one = [("Ethernet1/1", "port-channel20")];
    let s = summaries(vec![
        ("leaf1", switch("leaf1", &[], &two)),
        ("spine1", switch("spine1", &["Ethernet1/9"], &one)),
        ("spine2", switch("spine2", &[], &one)),
        (
            "leaf3",
            switch("leaf3", &[], &[("Ethernet1/1", "port-channel30")]),
        ),
    ]);
    let c = cables(&b, &s);
    assert!(c.links.is_empty(), "{:?}", c.links);
    assert_eq!(
        c.notes,
        [
            "leaf1 port-channel10: miswired port channel, the cables of its member ports end at spine1 port-channel20, spine2 port-channel20, no link",
            "leaf3 port-channel30: miswired port channel, the cables of its member ports end at spine1 Ethernet1/9, no link",
        ]
    );
}

#[test]
fn a_provider_port_takes_the_fabric_port_of_its_external_id() {
    let provider = |name: &str, external_id: &str| {
        with(
            device(name),
            &[
                ("is_provider_port", json!(true)),
                ("external_id", json!(external_id)),
            ],
        )
    };
    let b = branch(
        json!([
            device("rtr1"),
            provider("pc-1", "EQX-PORT-1"),
            provider("pc-2", "AAAA-1111"),
            provider("pc-3", "EQX-PORT-9"),
        ]),
        json!([]),
        json!([
            cable("c1", iface("rtr1", "Ethernet1/1"), iface("pc-1", "port")),
            cable("c2", iface("rtr1", "Ethernet1/2"), iface("pc-2", "port")),
        ]),
    );
    let fabric_port = |uuid: &str, name: &str| FabricPortName {
        port: format!("port/{uuid}"),
        name: name.to_string(),
        cross_connects: Vec::new(),
    };
    let binding = |far_port: &str| Binding {
        port: "port/uuid-1".to_string(),
        device: "rtr1".to_string(),
        far_port: far_port.to_string(),
        span: SourceSpan::line("eqx/bindings", 2),
    };
    let account = |far_port: &str| Summary {
        fabric_ports: vec![
            fabric_port("uuid-1", "EQX-PORT-1"),
            fabric_port("aaaa-1111", "EQX-PORT-2"),
        ],
        bindings: vec![binding(far_port)],
        ..Summary::default()
    };
    let router = || switch("rtr1", &["Ethernet1/1", "Ethernet1/2"], &[]);

    let s = summaries(vec![("eqx", account("Ethernet1/1")), ("rtr1", router())]);
    let c = cables(&b, &s);
    assert_eq!(
        c.notes,
        ["provider port pc-3: the external_id EQX-PORT-9 names no Fabric port of the twin"]
    );
    assert_eq!(c.links.len(), 2);
    let by_uuid = &c.links[0];
    assert_eq!(port(&by_uuid.a), ("eqx", "port/aaaa-1111"));
    assert_eq!(port(&by_uuid.b[0]), ("rtr1", "Ethernet1/2"));
    assert_eq!(by_uuid.spans, [b.cables[1].span.clone()]);
    let by_name = &c.links[1];
    assert_eq!(port(&by_name.a), ("eqx", "port/uuid-1"));
    assert_eq!(port(&by_name.b[0]), ("rtr1", "Ethernet1/1"));
    assert_eq!(
        by_name.spans,
        [
            b.cables[0].span.clone(),
            SourceSpan::line("eqx/bindings", 2)
        ]
    );

    let s = summaries(vec![("eqx", account("Ethernet1/9")), ("rtr1", router())]);
    let c = cables(&b, &s);
    assert_eq!(c.links.len(), 1);
    assert_eq!(port(&c.links[0].a), ("eqx", "port/aaaa-1111"));
    assert_eq!(
        c.notes,
        [
            "provider port pc-3: the external_id EQX-PORT-9 names no Fabric port of the twin",
            "eqx port/uuid-1: the operator binding names rtr1 Ethernet1/9 and the cables name rtr1 Ethernet1/1, no link of the cables",
        ]
    );
}

#[test]
fn the_cables_of_a_port_channel_to_a_fabric_port_fold_into_1_link() {
    let provider = with(
        device("pc-1"),
        &[
            ("is_provider_port", json!(true)),
            ("external_id", json!("EQX-PORT-1")),
        ],
    );
    let b = branch(
        json!([device("rtr1"), provider]),
        json!([]),
        json!([
            cable("c1", iface("rtr1", "Ethernet1/1"), iface("pc-1", "port1")),
            cable("c2", iface("rtr1", "Ethernet1/2"), iface("pc-1", "port2")),
        ]),
    );
    let account = Summary {
        fabric_ports: vec![FabricPortName {
            port: "port/uuid-1".into(),
            name: "EQX-PORT-1".into(),
            cross_connects: Vec::new(),
        }],
        ..Summary::default()
    };
    let router = switch(
        "rtr1",
        &[],
        &[
            ("Ethernet1/1", "port-channel10"),
            ("Ethernet1/2", "port-channel10"),
        ],
    );
    let s = summaries(vec![("eqx", account), ("rtr1", router)]);
    let c = cables(&b, &s);
    assert!(c.notes.is_empty(), "{:?}", c.notes);
    assert_eq!(c.links.len(), 1);
    assert_eq!(port(&c.links[0].a), ("eqx", "port/uuid-1"));
    assert_eq!(port(&c.links[0].b[0]), ("rtr1", "port-channel10"));
    assert_eq!(c.links[0].cables.len(), 2);
    assert_eq!(
        c.links[0].spans,
        [b.cables[0].span.clone(), b.cables[1].span.clone()]
    );
    let mut disabled = s;
    disabled
        .get_mut("eqx")
        .unwrap()
        .unbundled_fabric
        .insert("port/uuid-1".into());
    let refused = cables(&b, &disabled);
    assert!(refused.links.is_empty());
    assert!(
        refused
            .notes
            .iter()
            .any(|n| n.contains("2 cables") && n.contains("port/uuid-1")),
        "{:?}",
        refused.notes
    );
}

#[test]
fn a_unique_router_name_at_the_wrong_site_cannot_supply_a_cable() {
    let b = branch(
        json!([
            with(device("leaf1"), &[("rack_id", json!("rk-f1"))]),
            device("spine1")
        ]),
        json!([]),
        json!([cable(
            "c1",
            iface("leaf1", "Ethernet1/1"),
            iface("spine1", "Ethernet1/1")
        )]),
    );
    let mut leaf = twin("leaf1", "leaf1");
    leaf.site = Some("ktw-1".into());
    let spine = twin("spine1", "spine1");
    let wrong = infrahub::match_devices(&b, &[leaf.clone(), spine.clone()]);
    assert!(!wrong.devices.contains_key("d-leaf1"));
    assert!(wrong.devices.contains_key("d-spine1"));
    leaf.site = Some("fra-1".into());
    let right = infrahub::match_devices(&b, &[leaf, spine]);
    assert_eq!(right.devices["d-leaf1"].rule, Rule::SiteName);
}
