//! The Network Edge part of an Equinix account on synthetic sections: the
//! circuit ends on a Network Edge interface, the device link groups, the
//! bindings of the Network Edge devices and the coverage.

use std::collections::BTreeMap;

use rsim_core::{
    Branch, Context, FieldValue, FlowState, FunctionId, Header, Mac, Outcome, PROTO_TCP, PacketSet,
};
use rsim_engine::{Twin, check_partition};
use rsim_ingest::equinix::{self, Lowered, Verdict};
use rsim_ingest::estate::{Input, assemble};
use rsim_ingest::links::Summary;
use rsim_ingest::velocloud::Parsed;
use serde_json::{Value, json};

const ACCT: &str = "equinix-lab";
const FW: &str = "bbbbbbbb-0000-4000-8000-0000000000f1";
const RTR: &str = "bbbbbbbb-0000-4000-8000-0000000000a1";
const HUB: &str = "bbbbbbbb-0000-4000-8000-0000000000b1";
const FW_ETH0: &str = "cccccccc-0000-4000-8000-0000000000f0";
const FW_MAC: &str = "00:00:5e:00:53:31";

fn interface(id: i64, name: &str, mac: Option<&str>) -> Value {
    let mut i = json!({"id": id, "name": name, "type": "DATA", "status": "ASSIGNED",
                       "operationStatus": "UP", "uuid": format!("{name}-uuid")});
    if let Some(m) = mac {
        i["macAddress"] = json!(m);
    }
    i
}

fn edge_devices() -> Value {
    json!([
        {
            "uuid": FW, "name": "lab-fw", "hostName": "lab-fw-host",
            "deviceTypeCode": "FW-CODE", "deviceTypeVendor": "Vendor A",
            "deviceTypeCategory": "FIREWALL", "status": "PROVISIONED", "version": "1.0",
            "ibx": "DC1", "metroCode": "DC", "redundancyType": "PRIMARY",
            "sshIpAddress": "192.0.2.50",
            "vendorConfig": {"adminPassword": "[redacted]"},
            "interfaces": [
                {"id": 1, "name": "eth0", "type": "DATA", "status": "ASSIGNED",
                 "operationStatus": "UP", "operationalStatus": "UP", "uuid": FW_ETH0,
                 "macAddress": FW_MAC},
                interface(2, "eth1", None),
                interface(3, "eth2", Some("00:00:5e:00:53:35")),
                {"id": 8, "name": "eth7", "type": "SSH"},
            ],
        },
        {
            "uuid": RTR, "name": "lab-rtr", "deviceTypeCode": "C8000V",
            "deviceTypeVendor": "Cisco", "deviceTypeCategory": "ROUTER",
            "status": "PROVISIONED",
            "interfaces": [
                interface(6, "GigabitEthernet6", Some("00:00:5e:00:53:32")),
                interface(7, "GigabitEthernet7", Some("00:00:5e:00:53:33")),
                interface(8, "GigabitEthernet8", None),
            ],
        },
        {
            "uuid": HUB, "name": "lab-hub", "deviceTypeCode": "C8000V",
            "status": "PROVISIONED",
            "interfaces": [
                interface(2, "GigabitEthernet0/2", Some("00:00:5e:00:53:34")),
                interface(3, "GigabitEthernet0/3", None),
                interface(4, "GigabitEthernet0/4", None),
            ],
        },
    ])
}

fn member(device: &str, id: i64) -> Value {
    json!({"deviceUuid": device, "interfaceId": id, "status": "PROVISIONED"})
}

fn edge_links() -> Value {
    json!([
        {"uuid": "g-pair", "groupName": "lab-pair", "status": "PROVISIONED",
         "metroLinks": [], "linkDevices": [member(HUB, 2), member(RTR, 6)]},
        {"uuid": "g-four", "groupName": "lab-four", "status": "PROVISIONED",
         "metroLinks": [
             {"metroCode": "DC", "throughput": "500", "throughputUnit": "MBPS"},
             {"metroCode": "SV", "throughput": "200", "throughputUnit": "Mbps"},
             {"metroCode": "NY", "throughput": "1", "throughputUnit": "Gbps"},
         ],
         "linkDevices": [member(RTR, 7), member(FW, 2), member(HUB, 3),
                         member("not-in-the-account", 1)]},
        {"uuid": "g-pending", "groupName": "lab-pending", "status": "PROVISIONING",
         "linkDevices": [member(FW, 3), member(RTR, 99)]},
        {"uuid": "g-shared", "groupName": "lab-shared", "status": "PROVISIONED",
         "linkDevices": [member(RTR, 8), member(HUB, 4)]},
    ])
}

fn port() -> Value {
    json!([{"uuid": "p1", "name": "lab-p1", "state": "ACTIVE",
            "operation": {"operationalStatus": "UP"},
            "encapsulation": {"type": "DOT1Q"}}])
}

fn vd(device: &str, interface: Value) -> Value {
    json!({"accessPoint": {"type": "VD", "interface": interface,
           "virtualDevice": {"uuid": device, "name": "x", "type": "EDGE"}}})
}

fn colo(tag: i64) -> Value {
    json!({"accessPoint": {"type": "COLO", "port": {"uuid": "p1"},
           "linkProtocol": {"type": "DOT1Q", "vlanTag": tag}}})
}

fn circuit(uuid: &str, a: Value, z: Value) -> Value {
    json!({"uuid": uuid, "type": "EVPL_VC", "state": "ACTIVE", "aSide": a, "zSide": z,
           "operation": {"operationalStatus": "UP", "equinixStatus": "PROVISIONED", "providerStatus": "PROVISIONED"}})
}

fn edge_connections() -> Value {
    let mut proto = vd(FW, json!({"id": 8}));
    proto["accessPoint"]["linkProtocol"] = json!({"type": "DOT1Q", "vlanTag": 5});
    json!([
        circuit(
            "c-ne",
            vd(FW, json!({"uuid": FW_ETH0, "id": 1, "type": "CLOUD"})),
            colo(830)
        ),
        circuit(
            "c-foreign",
            vd("eeeeeeee-0000-4000-8000-000000000009", json!({"id": 1})),
            colo(840)
        ),
        circuit("c-proto", proto, colo(850)),
        circuit("c-group", colo(860), vd(RTR, json!({"id": 8}))),
        circuit("c-noif", vd(HUB, json!({"id": 42})), colo(870)),
    ])
}

fn sections(m: &[(&str, Value)]) -> BTreeMap<String, (Vec<u8>, String)> {
    m.iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                (
                    serde_json::to_vec_pretty(v).unwrap(),
                    format!("{ACCT}/{k}@b1"),
                ),
            )
        })
        .collect()
}

fn account_sections(bindings: Value) -> BTreeMap<String, (Vec<u8>, String)> {
    sections(&[
        ("ports", port()),
        ("connections", json!([])),
        ("edge_devices", edge_devices()),
        ("edge_links", edge_links()),
        ("edge_connections", edge_connections()),
        ("bindings", bindings),
    ])
}

fn account(bindings: Value) -> equinix::Account {
    equinix::read(ACCT, &Parsed::new(&account_sections(bindings)))
}

fn lowered(peers: &BTreeMap<String, FunctionId>) -> Lowered {
    equinix::lower(&account(json!([])), &equinix::profile(), peers)
}

fn ids(l: &Lowered) -> Vec<String> {
    l.functions.iter().map(|f| f.id().to_string()).collect()
}

fn verdict(l: &Lowered, circuit: &str) -> Verdict {
    l.circuits
        .iter()
        .find(|c| c.uuid == circuit)
        .unwrap_or_else(|| panic!("{circuit} is not in the rows"))
        .verdict
        .clone()
}

fn fid(s: &str) -> FunctionId {
    FunctionId::new(s)
}

#[test]
fn the_reader_gives_the_devices_the_interfaces_and_the_link_groups() {
    let a = account(json!([]));
    assert_eq!(a.edge_devices.len(), 3);
    let fw = &a.edge_devices[0];
    assert_eq!(fw.name, "lab-fw");
    assert_eq!(fw.model.as_deref(), Some("FW-CODE"));
    let names: Vec<&str> = fw.interfaces.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["eth0", "eth1", "eth2", "eth7"]);
    assert_eq!(fw.interfaces[0].mac, Some(FW_MAC.parse::<Mac>().unwrap()));
    assert_eq!(fw.interfaces[0].id.as_deref(), Some("1"));
    let four = a.link_groups.iter().find(|g| g.uuid == "g-four").unwrap();
    assert_eq!(four.members.len(), 4);
    assert_eq!(four.bandwidth_mbps, Some(200));
    let pair = a.link_groups.iter().find(|g| g.uuid == "g-pair").unwrap();
    assert_eq!(pair.bandwidth_mbps, None);
}

#[test]
fn conflicting_interface_identifiers_leave_the_circuit_without_a_network_edge_port() {
    let lower = |claim: Value| {
        let a = account_of(
            edge_devices(),
            json!([]),
            json!([
                circuit("conflict", vd(FW, claim), colo(830)),
                circuit("control", vd(RTR, json!({"id":6})), colo(840))
            ]),
        );
        equinix::lower(&a, &equinix::profile(), &BTreeMap::new())
    };
    let l = lower(json!({"uuid": FW_ETH0, "id": 2}));
    assert!(
        matches!(verdict(&l,"conflict"), Verdict::Unknown(r) if r.contains("interface UUID and ID disagree"))
    );
    assert!(
        !l.edge_ports
            .keys()
            .any(|k| k.starts_with(&format!("ne-{FW}/")))
    );
    assert!(l.edge_ports.contains_key(&format!("ne-{RTR}/6")));
    let row = l.circuits.iter().find(|r| r.uuid == "conflict").unwrap();
    assert!(row.spans.iter().any(|s| s.file.contains("edge_devices")));
    let t = twin();
    let fs = [
        format!("{ACCT}/port/p1/in"),
        format!("{ACCT}/port/p1/circuit"),
    ];
    let branch = walk_lowered(&l, &fs, frame(&t, FW_MAC, Some(830)));
    assert_eq!(branch.len(), 1);
    assert_eq!(outcome(&branch[0]), format!("{ACCT}/circuit/conflict/sink"));
    for (claim, id) in [
        (json!({"uuid":FW_ETH0,"id":1}), 1),
        (json!({"uuid":FW_ETH0}), 1),
        (json!({"id":2}), 2),
    ] {
        let l = lower(claim);
        assert!(l.edge_ports.contains_key(&format!("ne-{FW}/{id}")));
        assert_eq!(l.edge_ports.len(), 2);
    }
}

#[test]
fn a_vd_end_with_no_link_protocol_is_unknown() {
    let peers = BTreeMap::from([
        ("port/p1".to_string(), fid("sw-a/port/Ethernet1/49/in")),
        (format!("ne-{FW}/1"), fid("fw-x/eth0/in")),
    ]);
    let l = lowered(&peers);
    assert_eq!(
        verdict(&l, "c-ne"),
        Verdict::Unknown(
            "the end on the Network Edge device lab-fw has no link protocol".to_string()
        )
    );
}

#[test]
fn a_vd_end_that_the_twin_does_not_follow_is_unknown_with_its_reason() {
    let l = lowered(&BTreeMap::new());
    for (c, r) in [
        ("c-foreign", "the far end is outside the account"),
        (
            "c-proto",
            "the link protocol DOT1Q on the Network Edge device lab-fw is not handled",
        ),
        (
            "c-noif",
            "the end names no interface of the Network Edge device lab-hub",
        ),
        (
            "c-group",
            "the Network Edge interface lab-rtr GigabitEthernet8 is in more than one circuit or device link group",
        ),
    ] {
        assert_eq!(verdict(&l, c), Verdict::Unknown(r.to_string()), "{c}");
    }
}

#[test]
fn without_the_network_edge_sections_a_vd_end_is_unknown() {
    let p = Parsed::new(&sections(&[
        ("ports", port()),
        ("connections", edge_connections()),
    ]));
    let a = equinix::read(ACCT, &p);
    let l = equinix::lower(&a, &equinix::profile(), &BTreeMap::new());
    assert_eq!(
        verdict(&l, "c-ne"),
        Verdict::Unknown("the Network Edge devices of the account are not collected".to_string())
    );
}

#[test]
fn a_device_link_group_is_a_bridge_domain_with_a_mac_lookup_and_a_flood() {
    let l = lowered(&BTreeMap::new());
    let ids = ids(&l);
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), ids.len(), "{ids:#?}");
    for g in ["g-pair", "g-four"] {
        for f in ["mac", "unknown", "flood"] {
            assert!(
                ids.contains(&format!("{ACCT}/link-group/{g}/{f}")),
                "{g} {f}: {ids:#?}"
            );
        }
    }
    for port in [format!("ne-{HUB}/2"), format!("ne-{RTR}/6")] {
        for f in ["in", "ingress", "out"] {
            assert!(ids.contains(&format!("{ACCT}/{port}/{f}")), "{port} {f}");
        }
    }
    assert!(
        ids.contains(&format!(
            "{ACCT}/link-group/g-four/outside/ne-not-in-the-account/1"
        )),
        "{ids:#?}"
    );

    let port = format!("ne-{FW}/3");
    assert!(ids.contains(&format!("{ACCT}/{port}/in")));
    assert!(!ids.contains(&format!("{ACCT}/{port}/ingress")));
    assert!(!ids.iter().any(|f| f.contains("link-group/g-pending/")));

    assert!(!ids.iter().any(|f| f.contains("link-group/g-shared/")));
    assert!(ids.contains(&format!("{ACCT}/ne-{RTR}/8/in")));
    assert!(ids.contains(&format!("{ACCT}/ne-{HUB}/4/in")));
    let packet = frame_of("00:00:5e:00:53:34");
    for (device, port, cause) in [
        (
            FW,
            3,
            "the state PROVISIONING of the device link group lab-pending is not handled",
        ),
        (RTR, 8, "more than one circuit or device link group"),
        (HUB, 4, "more than one circuit or device link group"),
    ] {
        let id = format!("{ACCT}/ne-{device}/{port}/in");
        let out = apply_lowered(&l, &id, &packet, &Context::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert!(
            out[0].reason.detail.contains(cause),
            "{id} {:?}",
            out[0].reason
        );
    }
}

#[test]
fn a_network_edge_device_with_no_binding_is_a_twin_device_whose_ports_are_unknown() {
    let l = lowered(&BTreeMap::new());
    let ids = ids(&l);
    let twin = format!("{ACCT}-ne-{FW}");
    assert!(ids.contains(&format!("{twin}/eth0/in")), "{ids:#?}");
    let s = equinix::summary(&account(json!([])));
    let b = s
        .account
        .bindings
        .iter()
        .find(|b| b.port == format!("ne-{FW}/1"))
        .expect("the binding to the twin device");
    assert_eq!(
        (b.device.as_str(), b.far_port.as_str()),
        (twin.as_str(), "eth0")
    );
    assert!(s.devices[&twin].entries.contains_key("eth0"));
    assert!(s.macs.is_empty());
    let out = apply_lowered(
        &l,
        &format!("{twin}/eth0/in"),
        &frame_of(FW_MAC),
        &Context::default(),
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].outcome, Outcome::Unknown);
    assert!(
        out[0].reason.detail.contains("lab-fw is not collected"),
        "{:?}",
        out[0].reason
    );
}

#[test]
fn a_binding_names_a_device_by_its_uuid_or_its_name_in_any_case() {
    let a = account(json!([
        {"edge_device": FW.to_uppercase(), "device": "fw-a"},
        {"edge_device": "LAB-RTR", "device": "rtr-a"},
        {"edge_device": "lab-hub-missing", "device": "hub-a"},
    ]));
    let (bound, notes) = equinix::edge::bound(&a);
    assert_eq!(
        bound,
        BTreeMap::from([
            (FW.to_string(), "fw-a".to_string()),
            (RTR.to_string(), "rtr-a".to_string()),
        ])
    );
    assert_eq!(
        notes,
        ["the binding of lab-hub-missing names no Network Edge device of the account"]
    );
    let s = equinix::summary(&a);
    assert!(!s.devices.contains_key(&format!("{ACCT}-ne-{FW}")));
    let m = s
        .macs
        .iter()
        .find(|m| m.port == format!("ne-{FW}/1"))
        .unwrap();
    assert_eq!(m.device, "fw-a");
    assert_eq!(m.mac, Some(FW_MAC.parse().unwrap()));
}

#[test]
fn two_network_edge_devices_bound_to_one_device_are_not_bound() {
    let a = account(json!([
        {"edge_device": FW, "device": "box"},
        {"edge_device": "lab-rtr", "device": "box"},
        {"edge_device": "lab-hub", "device": "hub-a"},
    ]));
    let (bound, notes) = equinix::edge::bound(&a);
    assert_eq!(
        bound,
        BTreeMap::from([(HUB.to_string(), "hub-a".to_string())])
    );
    assert_eq!(
        notes,
        ["the Network Edge devices lab-rtr, lab-fw are bound to one device box"]
    );
}

#[test]
fn a_network_edge_device_with_bindings_to_2_devices_is_not_bound() {
    let a = account(json!([
        {"edge_device": FW, "device": "fw-a"},
        {"edge_device": "lab-fw", "device": "fw-b"},
    ]));
    let (bound, notes) = equinix::edge::bound(&a);
    assert!(bound.is_empty(), "{bound:?}");
    assert_eq!(
        notes,
        ["the Network Edge device lab-fw has 2 bindings, to fw-a and to fw-b"]
    );
    let s = equinix::summary(&a);
    assert!(s.devices.contains_key(&format!("{ACCT}-ne-{FW}")));
}

#[test]
fn a_network_edge_device_with_2_bindings_refuses_no_other_device_of_its_bound_device() {
    let a = account(json!([
        {"edge_device": FW, "device": "fw-a"},
        {"edge_device": "lab-fw", "device": "fw-b"},
        {"edge_device": RTR, "device": "fw-a"},
    ]));
    let (bound, notes) = equinix::edge::bound(&a);
    assert_eq!(
        bound,
        BTreeMap::from([(RTR.to_string(), "fw-a".to_string())]),
        "{notes:?}"
    );
}

#[test]
fn a_binding_that_names_2_network_edge_devices_refuses_both() {
    let mut devices = edge_devices();
    devices[2]["hostName"] = json!("lab-rtr");
    let a = account_of_with_bindings(
        devices,
        json!([
            {"edge_device": "lab-rtr", "device": "rtr-a"},
            {"edge_device": RTR, "device": "rtr-a"},
        ]),
    );
    let (bound, refused, notes) = equinix::edge::bindings(&a);
    assert!(bound.is_empty(), "{bound:?} {notes:?}");
    let r = "the binding of lab-rtr names 2 Network Edge devices";
    assert_eq!(refused.get(RTR).map(String::as_str), Some(r));
    assert_eq!(refused.get(HUB).map(String::as_str), Some(r));
}

#[test]
fn a_repeated_device_link_group_keeps_the_conflict_of_each_item() {
    let repeated = json!({"deviceUuid": RTR, "interfaceId": 6, "status": "DEPROVISIONED"});
    let links = json!([
        {"uuid": "g-x", "groupName": "lab-x", "status": "PROVISIONED",
         "linkDevices": [member(HUB, 2), repeated.clone()]},
        {"uuid": "g-x", "groupName": "lab-x", "status": "PROVISIONED",
         "linkDevices": [member(HUB, 2), repeated, member(RTR, 6)]},
    ]);
    let a = account_of(edge_devices(), links, json!([]));
    let g = a.link_groups.iter().find(|g| g.uuid == "g-x").unwrap();
    assert_eq!(
        g.conflict.as_deref(),
        Some(&*format!(
            "the items of the member {RTR} interface 6 of the device link group g-x differ"
        ))
    );
}

#[test]
fn a_bound_interface_binds_to_the_one_port_with_its_mac() {
    let a = account(json!([{"edge_device": FW, "device": "fw-a"}]));
    let s = equinix::summary(&a);
    let eth0: Vec<equinix::MacBinding> = s
        .macs
        .iter()
        .filter(|m| m.port == format!("ne-{FW}/1"))
        .cloned()
        .collect();
    let mac: Mac = FW_MAC.parse().unwrap();
    let with = |ports: &[&str]| {
        let mut sum = Summary::default();
        for p in ports {
            sum.port_macs.insert((*p).to_string(), mac);
        }
        BTreeMap::from([("fw-a".to_string(), sum)])
    };
    let (b, notes) = equinix::mac_bindings(&eth0, &with(&["ge-0/0/0"]));
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(b.len(), 1);
    assert_eq!(
        (b[0].port.as_str(), b[0].far_port.as_str()),
        (format!("ne-{FW}/1").as_str(), "ge-0/0/0")
    );
    let (b, notes) = equinix::mac_bindings(&eth0, &with(&[]));
    assert!(b.is_empty());
    assert_eq!(
        notes,
        [format!(
            "no port of fw-a has the MAC {FW_MAC} of the Network Edge interface lab-fw eth0"
        )]
    );
    let (b, notes) = equinix::mac_bindings(&eth0, &with(&["ge-0/0/0", "ge-0/0/1"]));
    assert!(b.is_empty());
    assert_eq!(
        notes,
        [format!(
            "2 ports of fw-a have the MAC {FW_MAC} of the Network Edge interface lab-fw eth0"
        )]
    );
}

#[test]
fn each_path_of_the_network_edge_sections_is_classified() {
    let p = Parsed::new(&sections(&[
        ("edge_devices", edge_devices()),
        ("edge_links", edge_links()),
        ("edge_connections", edge_connections()),
        ("bindings", json!([{"edge_device": FW, "device": "fw-a"}])),
    ]));
    let cov = equinix::coverage::classify(&p);
    assert!(cov.unhandled.is_empty(), "{:#?}", cov.unhandled);
    for (section, path) in [
        ("edge_devices", &["*", "interfaces", "*", "macAddress"][..]),
        ("edge_links", &["*", "linkDevices", "*", "interfaceId"][..]),
        (
            "edge_connections",
            &["*", "operation", "operationalStatus"][..],
        ),
        ("bindings", &["*", "edge_device"][..]),
    ] {
        assert_eq!(
            equinix::coverage::table(section).state(path),
            rsim_ingest::coverage::State::Handled,
            "{section}"
        );
        let p = Parsed::new(&sections(&[(section, json!([{"unexpected":1}]))]));
        let cov = equinix::coverage::classify(&p);
        assert_eq!(
            cov.unhandled.keys().cloned().collect::<Vec<_>>(),
            [format!("{section}/*/unexpected")]
        );
    }
}

/// The twin of the account alone.
fn twin() -> Twin {
    let e = assemble(vec![Input::Equinix {
        name: ACCT.into(),
        sections: account_sections(json!([])),
    }]);
    e.builder.build().expect("the twin builds")
}

/// One frame to the MAC `dst`, untagged or with the VLAN `tag`.
fn frame(t: &Twin, dst: &str, tag: Option<u16>) -> PacketSet {
    let mut h = Header::request(
        "192.0.2.10".parse().unwrap(),
        "192.0.2.20".parse().unwrap(),
        PROTO_TCP,
    )
    .untagged();
    h.dst_mac = FieldValue::Known(dst.parse().unwrap());
    let s = PacketSet::single(&t.arena(None), &h);
    match tag {
        Some(v) => s.push_vlan(v, 0x8100).done,
        None => s,
    }
}

fn apply(t: &Twin, f: &str, input: &PacketSet, ctx: &Context) -> Vec<Branch> {
    let func = t
        .function(&fid(f))
        .unwrap_or_else(|| panic!("{f} is not in the twin"));
    let out = func.apply(input, ctx, &FlowState::default());
    check_partition(input, &out).unwrap();
    out
}

fn outcome(b: &Branch) -> String {
    match &b.outcome {
        Outcome::Forward(next) => next.to_string(),
        o => format!("{o:?}"),
    }
}

/// The branches after the functions `fs` in order, each on the forwarded
/// packets and the context of the step before it.
fn walk(t: &Twin, fs: &[String], input: PacketSet) -> Vec<Branch> {
    let mut out = apply(t, &fs[0], &input, &Context::default());
    for pair in fs.windows(2) {
        assert_eq!(out.len(), 1, "{:?} must have a single next hop", pair[0]);
        let b = &out[0];
        assert_eq!(outcome(b), pair[1], "{}: {:?}", pair[0], b.reason);
        out = apply(t, &pair[1], &b.packets, &b.ctx);
    }
    out
}

#[test]
fn a_member_gate_passes_an_untagged_frame_and_makes_a_tagged_frame_unknown() {
    let t = twin();
    let gate = format!("{ACCT}/ne-{HUB}/2/in");
    let untagged = apply(
        &t,
        &gate,
        &frame(&t, "00:00:5e:00:53:32", None),
        &Context::default(),
    );
    assert_eq!(
        untagged.iter().map(outcome).collect::<Vec<_>>(),
        [format!("{ACCT}/ne-{HUB}/2/ingress")]
    );
    let tagged = apply(
        &t,
        &gate,
        &frame(&t, "00:00:5e:00:53:32", Some(100)),
        &Context::default(),
    );
    assert_eq!(tagged.iter().map(outcome).collect::<Vec<_>>(), ["Unknown"]);
    assert!(
        tagged[0].reason.detail.contains("tagged frames"),
        "{:?}",
        tagged[0].reason
    );
}

#[test]
fn a_frame_crosses_a_group_of_2_members_to_the_member_with_its_mac_or_by_the_flood() {
    let t = twin();
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            (
                "equinix-lab/link-group/g-pair/mac",
                "equinix-lab/edge_links@b1",
                2,
                19,
            ),
            (
                "equinix-lab-ne-bbbbbbbb-0000-4000-8000-0000000000a1/GigabitEthernet6/in",
                "equinix-lab/edge_devices@b1",
                53,
                88,
            ),
            (
                "equinix-lab-ne-bbbbbbbb-0000-4000-8000-0000000000b1/GigabitEthernet0/2/in",
                "equinix-lab/edge_devices@b1",
                89,
                121,
            ),
            (
                "equinix-lab-ne-bbbbbbbb-0000-4000-8000-0000000000f1/eth0/in",
                "equinix-lab/edge_devices@b1",
                2,
                52,
            ),
        ],
    );
    let fs: Vec<String> = [
        format!("ne-{HUB}/2/in"),
        format!("ne-{HUB}/2/ingress"),
        "link-group/g-pair/mac".to_string(),
    ]
    .iter()
    .map(|f| format!("{ACCT}/{f}"))
    .collect();
    let out = walk(&t, &fs, frame(&t, "00:00:5e:00:53:32", None));
    assert_eq!(
        out.iter().map(outcome).collect::<Vec<_>>(),
        [format!("{ACCT}/ne-{RTR}/6/out")]
    );
    let mut flood = fs.clone();
    flood.push(format!("{ACCT}/link-group/g-pair/unknown"));
    let out = walk(&t, &flood, frame(&t, "00:00:5e:00:53:99", None));
    assert_eq!(
        out.iter().map(outcome).collect::<Vec<_>>(),
        [format!("{ACCT}/link-group/g-pair/flood")]
    );
    flood.push(outcome(&out[0]));
    let copies = walk(&t, &flood, frame(&t, "00:00:5e:00:53:99", None));
    assert_eq!(
        copies.iter().map(outcome).collect::<Vec<_>>(),
        [format!("{ACCT}/ne-{RTR}/6/out")]
    );
}

#[test]
fn a_larger_group_drops_unicast_to_ingress_and_leaves_a_miss_unknown() {
    let t = twin();
    let fs: Vec<String> = [
        format!("ne-{RTR}/7/in"),
        format!("ne-{RTR}/7/ingress"),
        "link-group/g-four/mac".to_string(),
        "link-group/g-four/unknown".to_string(),
    ]
    .iter()
    .map(|f| format!("{ACCT}/{f}"))
    .collect();
    let miss = walk(&t, &fs, frame(&t, "00:00:5e:00:53:99", None));
    assert_eq!(miss.iter().map(outcome).collect::<Vec<_>>(), ["Unknown"]);
    let own = walk(&t, &fs[..3], frame(&t, "00:00:5e:00:53:33", None));
    assert_eq!(own.iter().map(outcome).collect::<Vec<_>>(), ["Drop"]);
    assert_eq!(own[0].reason.code, rsim_core::ReasonCode::Denied);
    assert!(
        miss[0].reason.detail.contains("4 members"),
        "{:?}",
        miss[0].reason
    );
    assert!(
        own[0].reason.detail.contains("ingress port")
            && own[0].reason.detail.contains("00:00:5e:00:53:33"),
        "{:?}",
        own[0].reason
    );
}

#[test]
fn a_broadcast_reaches_each_other_eligible_member() {
    let t = twin();
    let fs = [
        format!("{ACCT}/ne-{RTR}/7/in"),
        format!("{ACCT}/ne-{RTR}/7/ingress"),
        format!("{ACCT}/link-group/g-four/mac"),
        format!("{ACCT}/link-group/g-four/unknown"),
        format!("{ACCT}/link-group/g-four/flood"),
    ];
    let mac = "ff:ff:ff:ff:ff:ff";
    let tagged = walk(&t, &fs[..1], frame(&t, mac, Some(100)));
    assert_eq!(tagged.iter().map(outcome).collect::<Vec<_>>(), ["Unknown"]);
    let decision = walk(&t, &fs[..4], frame(&t, mac, None));
    assert_eq!(decision.len(), 1);
    assert_eq!(outcome(&decision[0]), fs[4]);
    let copies = apply(&t, &fs[4], &decision[0].packets, &decision[0].ctx);
    let mut targets = Vec::new();
    for b in copies {
        let copy = b.flood_copy.as_ref().unwrap();
        assert_eq!(copy.count, 3);
        let target = outcome(&b);
        let next = apply(&t, &target, &b.packets, &b.ctx);
        assert_eq!(next.len(), 1);
        if target.contains("/outside/") {
            assert_eq!(outcome(&next[0]), "Unknown");
        } else {
            assert!(matches!(next[0].outcome, Outcome::Forward(_)));
        }
        targets.push(target);
    }
    targets.sort();
    assert_eq!(
        targets,
        [
            format!("{ACCT}/link-group/g-four/outside/ne-not-in-the-account/1"),
            format!("{ACCT}/ne-{HUB}/3/out"),
            format!("{ACCT}/ne-{FW}/2/out"),
        ]
    );
}

/// The account with the Network Edge devices `devices`, the device link
/// groups `links` and the circuits `circuits`.
fn account_of(devices: Value, links: Value, circuits: Value) -> equinix::Account {
    let p = Parsed::new(&sections(&[
        ("ports", port()),
        ("connections", json!([])),
        ("edge_devices", devices),
        ("edge_links", links),
        ("edge_connections", circuits),
        ("bindings", json!([])),
    ]));
    equinix::read(ACCT, &p)
}

fn account_of_with_bindings(devices: Value, bindings: Value) -> equinix::Account {
    let p = Parsed::new(&sections(&[
        ("ports", port()),
        ("connections", json!([])),
        ("edge_devices", devices),
        ("edge_links", edge_links()),
        ("edge_connections", edge_connections()),
        ("bindings", bindings),
    ]));
    equinix::read(ACCT, &p)
}

/// The branches of the function `f` of a lowering on `input`.
fn apply_lowered(l: &Lowered, f: &str, input: &PacketSet, ctx: &Context) -> Vec<Branch> {
    let func = l
        .functions
        .iter()
        .find(|x| x.id().to_string() == f)
        .unwrap_or_else(|| panic!("{f} is not in the lowering"));
    let out = func.apply(input, ctx, &FlowState::default());
    check_partition(input, &out).unwrap();
    out
}

/// The branches after the functions `fs` of a lowering in order.
fn walk_lowered(l: &Lowered, fs: &[String], input: PacketSet) -> Vec<Branch> {
    let mut out = apply_lowered(l, &fs[0], &input, &Context::default());
    for pair in fs.windows(2) {
        assert_eq!(out.len(), 1, "{:?} must have a single next hop", pair[0]);
        let b = &out[0];
        assert_eq!(outcome(b), pair[1], "{}: {:?}", pair[0], b.reason);
        out = apply_lowered(l, &pair[1], &b.packets, &b.ctx);
    }
    out
}

#[test]
fn a_non_object_member_stops_only_its_group() {
    let gate = format!("{ACCT}/ne-{HUB}/2/in");
    let other = [
        format!("{ACCT}/ne-{HUB}/3/in"),
        format!("{ACCT}/ne-{HUB}/3/ingress"),
        format!("{ACCT}/link-group/other/mac"),
        format!("{ACCT}/link-group/other/unknown"),
        format!("{ACCT}/link-group/other/flood"),
    ];
    for third in [Value::Null, json!("unread")] {
        let links = json!([
            {"uuid": "g", "status": "PROVISIONED",
             "linkDevices": [member(HUB, 2), member(RTR, 6), third]},
            {"uuid": "other", "status": "PROVISIONED",
             "linkDevices": [member(HUB, 3), member(RTR, 7)]},
        ]);
        let account = account_of(edge_devices(), links, json!([]));
        let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
        for mac in ["00:00:5e:00:53:99", "ff:ff:ff:ff:ff:ff"] {
            let out = apply_lowered(&l, &gate, &frame_of(mac), &Context::default());
            assert_eq!(out.len(), 1);
            assert_eq!(outcome(&out[0]), "Unknown");
            let reason = "member 3 of the device link group g has no device or interface id";
            assert!(out[0].reason.detail.contains(reason));
            let copies = walk_lowered(&l, &other, frame_of(mac));
            assert_eq!(copies.len(), 1);
            assert_eq!(outcome(&copies[0]), format!("{ACCT}/ne-{RTR}/7/out"));
        }
    }
}

#[test]
fn an_incomplete_group_cannot_forward_as_a_pair() {
    let fs = [
        format!("{ACCT}/ne-{HUB}/2/in"),
        format!("{ACCT}/ne-{HUB}/2/ingress"),
        format!("{ACCT}/link-group/g/mac"),
        format!("{ACCT}/link-group/g/unknown"),
        format!("{ACCT}/link-group/g/flood"),
    ];
    let rtr = format!("{ACCT}/ne-{RTR}/6/out");
    let fw = format!("{ACCT}/ne-{FW}/2/out");
    for (third, unicast, broadcast) in [
        (None, vec![rtr.clone()], vec![rtr.clone()]),
        (Some(member(RTR, 6)), vec![rtr.clone()], vec![rtr.clone()]),
        (
            Some(json!({"deviceUuid": FW, "status": "PROVISIONED"})),
            vec!["Unknown".into()],
            vec!["Unknown".into()],
        ),
        (
            Some(member(FW, 2)),
            vec!["Unknown".into()],
            vec![rtr.clone(), fw],
        ),
    ] {
        let mut members = vec![member(HUB, 2), member(RTR, 6)];
        let incomplete = third
            .as_ref()
            .is_some_and(|v| v.get("interfaceId").is_none());
        members.extend(third);
        let links = json!([{"uuid":"g", "status":"PROVISIONED", "linkDevices":members}]);
        let account = account_of(edge_devices(), links, json!([]));
        let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
        for (mac, expected) in [
            ("00:00:5e:00:53:99", unicast),
            ("ff:ff:ff:ff:ff:ff", broadcast),
        ] {
            let end = if incomplete {
                1
            } else if expected == ["Unknown"] {
                4
            } else {
                5
            };
            let out = walk_lowered(&l, &fs[..end], frame_of(mac));
            if expected == ["Unknown"] {
                let reason = if incomplete {
                    "member 3 of the device link group g has no device or interface id"
                } else {
                    "3 members"
                };
                assert!(out[0].reason.detail.contains(reason), "{:?}", out[0].reason);
            }
            assert_eq!(out.iter().map(outcome).collect::<Vec<_>>(), expected);
        }
    }
}

#[test]
fn two_link_groups_with_one_member_and_repeated_groups_give_one_function_for_each_id() {
    let links = json!([
        {"uuid": "g-a", "groupName": "lab-a", "status": "PROVISIONED",
         "linkDevices": [member(HUB, 2), member(RTR, 6)]},
        {"uuid": "g-b", "groupName": "lab-b", "status": "PROVISIONED",
         "linkDevices": [member(HUB, 2), member(RTR, 7)]},
        {"uuid": "g-b", "groupName": "lab-b", "status": "PROVISIONED",
         "linkDevices": [member(HUB, 2), member(RTR, 7)]},
        {"uuid": "g-far", "groupName": "lab-far", "status": "PROVISIONED",
         "linkDevices": [member("far-1", 1), member("far-2", 1)]},
        {"uuid": "g-far", "groupName": "lab-far", "status": "PROVISIONED",
         "linkDevices": [member("far-1", 1), member("far-2", 1)]},
        {"uuid": "g-diff", "groupName": "lab-diff", "status": "PROVISIONED",
         "linkDevices": [member(HUB, 3), member(HUB, 4)]},
        {"uuid": "g-diff", "groupName": "lab-diff", "status": "PROVISIONING",
         "linkDevices": [member(HUB, 3), member(HUB, 4)]},
    ]);
    let a = account_of(edge_devices(), links, json!([]));
    assert_eq!(
        a.link_groups
            .iter()
            .map(|g| g.uuid.as_str())
            .collect::<Vec<_>>(),
        ["g-a", "g-b", "g-far", "g-diff"]
    );
    let l = equinix::lower(&a, &equinix::profile(), &BTreeMap::new());
    let ids = ids(&l);
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), ids.len(), "{ids:#?}");
    let frame = frame_of("00:00:5e:00:53:32");
    let out = apply_lowered(
        &l,
        &format!("{ACCT}/ne-{HUB}/2/in"),
        &frame,
        &Context::default(),
    );
    assert_eq!(out.iter().map(outcome).collect::<Vec<_>>(), ["Unknown"]);
    let out = apply_lowered(
        &l,
        &format!("{ACCT}/ne-{HUB}/3/in"),
        &frame,
        &Context::default(),
    );
    assert_eq!(out.iter().map(outcome).collect::<Vec<_>>(), ["Unknown"]);
    let r = "the 2 items of the device link group g-diff differ";
    assert!(out[0].reason.detail.contains(r), "{}", out[0].reason.detail);
}

/// One untagged frame to the MAC `dst` on a standalone arena.
fn frame_of(dst: &str) -> PacketSet {
    let mut h = Header::request(
        "192.0.2.10".parse().unwrap(),
        "192.0.2.20".parse().unwrap(),
        PROTO_TCP,
    )
    .untagged();
    h.dst_mac = FieldValue::Known(dst.parse().unwrap());
    PacketSet::single(&rsim_core::SetArena::standalone(), &h)
}

#[test]
fn a_network_edge_device_interface_or_member_that_is_not_up_is_unknown() {
    let mut devices = edge_devices();
    devices[0]["interfaces"][1]["status"] = json!("AVAILABLE");
    devices[1]["status"] = json!("DEPROVISIONED");
    let mut stale = member(HUB, 3);
    stale["status"] = json!("DEPROVISIONING");
    let links = json!([
        {"uuid": "g-three", "groupName": "lab-three", "status": "PROVISIONED",
         "linkDevices": [member(HUB, 2), stale, member(HUB, 4)]},
    ]);
    let circuits = json!([
        circuit("c-ne", vd(FW, json!({"id": 1})), colo(830)),
        circuit("c-avail", vd(FW, json!({"id": 2})), colo(831)),
        circuit("c-dep", vd(RTR, json!({"id": 6})), colo(832)),
    ]);
    let l = equinix::lower(
        &account_of(devices, links, circuits),
        &equinix::profile(),
        &BTreeMap::new(),
    );
    // An end on an interface that is up has no link protocol.
    assert_eq!(
        verdict(&l, "c-ne"),
        Verdict::Unknown("the end on the Network Edge device lab-fw has no link protocol".into())
    );
    for (c, r) in [
        (
            "c-avail",
            "the status AVAILABLE of the Network Edge interface lab-fw eth1 is not handled",
        ),
        (
            "c-dep",
            "the status DEPROVISIONED of the Network Edge device lab-rtr is not handled",
        ),
    ] {
        assert_eq!(verdict(&l, c), Verdict::Unknown(r.to_string()), "{c}");
    }
    let r = "the status DEPROVISIONING of the member lab-hub GigabitEthernet0/3 of the device link group lab-three is not handled";
    let frame = frame_of("00:00:5e:00:53:34");
    let out = apply_lowered(
        &l,
        &format!("{ACCT}/ne-{HUB}/3/in"),
        &frame,
        &Context::default(),
    );
    assert_eq!(out.iter().map(outcome).collect::<Vec<_>>(), ["Unknown"]);
    assert!(out[0].reason.detail.contains(r), "{}", out[0].reason.detail);
    let out = apply_lowered(
        &l,
        &format!("{ACCT}/link-group/g-three/member/ne-{HUB}/3"),
        &frame,
        &Context::default(),
    );
    assert_eq!(out.iter().map(outcome).collect::<Vec<_>>(), ["Unknown"]);
}

#[test]
fn an_operationally_down_circuit_drops_from_both_ends() {
    let up = circuit("c", colo(100), vd(FW, json!({"id": 1})));
    let mut down = up.clone();
    down["operation"]["operationalStatus"] = json!("DOWN");
    let mut lifecycle = up.clone();
    lifecycle["state"] = json!("DOWN");
    let peers = BTreeMap::from([
        ("port/p1".into(), fid("sw-a/Ethernet1/49/in")),
        (format!("ne-{FW}/1"), fid("r1/eth1/in")),
    ]);
    for (rows, drop) in [
        (json!([down]), true),
        (json!([up]), false),
        (json!([lifecycle]), false),
        (json!([down, up]), false),
        (json!([up, down]), false),
    ] {
        let account = account_of(edge_devices(), json!([]), rows);
        let l = equinix::lower(&account, &equinix::profile(), &peers);
        let frame = frame_of(FW_MAC);
        let tagged = frame.push_vlan(100, 0x8100).done;
        let gate = format!("{ACCT}/port/p1/in");
        let circuit = format!("{ACCT}/port/p1/circuit");
        let leg = walk_lowered(&l, &[gate, circuit], tagged);
        assert_eq!(leg.len(), 1);
        let sink = outcome(&leg[0]);
        let expected = if drop { "down" } else { "sink" };
        assert_eq!(sink, format!("{ACCT}/circuit/c/{expected}"));
        let colo = apply_lowered(&l, &sink, &leg[0].packets, &leg[0].ctx);
        let vd = apply_lowered(
            &l,
            &format!("{ACCT}/ne-{FW}/1/in"),
            &frame,
            &Context::default(),
        );
        let why = "operational status DOWN of the circuit";
        assert_eq!(l.circuits[0].down_reason.as_deref(), drop.then_some(why));
        for out in [colo, vd] {
            assert_eq!(out.len(), 1);
            if drop {
                assert_eq!(outcome(&out[0]), "Drop");
                assert!(out[0].reason.detail.contains(why));
            } else {
                assert_eq!(outcome(&out[0]), "Unknown");
            }
        }
    }
}

#[test]
fn a_network_edge_interface_forwards_only_with_the_operational_status_up() {
    let mut devices = edge_devices();
    devices[0]["interfaces"][1]["operationStatus"] = json!("DOWN");
    devices[1]["interfaces"][0]
        .as_object_mut()
        .unwrap()
        .remove("operationStatus");
    devices[2]["interfaces"][1]["operationStatus"] = json!("DOWN");
    let eth2 = devices[0]["interfaces"][2].as_object_mut().unwrap();
    eth2.remove("operationStatus");
    eth2.insert("operationalStatus".into(), json!("up"));
    devices[1]["interfaces"][1]["operationalStatus"] = json!("DOWN");
    devices[1]["interfaces"][2]["operationalStatus"] = json!("up");
    let links = json!([
        {"uuid": "g-two", "groupName": "lab-two", "status": "PROVISIONED",
         "linkDevices": [member(HUB, 2), member(HUB, 3)]},
    ]);
    let circuits = json!([
        circuit("c-up", vd(FW, json!({"id": 1})), colo(830)),
        circuit("c-down", vd(FW, json!({"id": 2})), colo(831)),
        circuit("c-none", vd(RTR, json!({"id": 6})), colo(832)),
        circuit("c-lower", vd(FW, json!({"id": 3})), colo(833)),
        circuit("c-conflict", vd(RTR, json!({"id": 7})), colo(834)),
        circuit("c-same", vd(RTR, json!({"id": 8})), colo(835)),
    ]);
    let l = equinix::lower(
        &account_of(devices, links, circuits),
        &equinix::profile(),
        &BTreeMap::new(),
    );
    // An end on an interface that is up has no link protocol.
    for (c, d) in [
        ("c-up", "lab-fw"),
        ("c-lower", "lab-fw"),
        ("c-same", "lab-rtr"),
    ] {
        assert_eq!(
            verdict(&l, c),
            Verdict::Unknown(format!(
                "the end on the Network Edge device {d} has no link protocol"
            )),
            "{c}"
        );
    }
    let out = apply_lowered(
        &l,
        &format!("{ACCT}/ne-{HUB}/3/in"),
        &frame_of("00:00:5e:00:53:34"),
        &Context::default(),
    );
    assert_eq!(out.iter().map(outcome).collect::<Vec<_>>(), ["Drop"]);
    let r = "operational status DOWN of the Network Edge interface lab-hub GigabitEthernet0/3";
    assert!(out[0].reason.detail.contains(r), "{}", out[0].reason.detail);
    assert_eq!(verdict(&l, "c-down"), Verdict::Lowered);
    let down_edge = apply_lowered(
        &l,
        &format!("{ACCT}/ne-{FW}/2/in"),
        &frame_of("00:00:5e:00:53:34"),
        &Context::default(),
    );
    assert_eq!(down_edge.iter().map(outcome).collect::<Vec<_>>(), ["Drop"]);
    assert!(
        down_edge[0]
            .reason
            .detail
            .contains("operational status DOWN of the Network Edge interface lab-fw eth1"),
        "{}",
        down_edge[0].reason.detail
    );
    for (c, r) in [
        (
            "c-none",
            "the Network Edge interface lab-rtr GigabitEthernet6 has no operational status",
        ),
        (
            "c-conflict",
            "the operationalStatus DOWN and the operationStatus UP of the Network Edge interface lab-rtr GigabitEthernet7 differ",
        ),
    ] {
        assert_eq!(verdict(&l, c), Verdict::Unknown(r.to_string()), "{c}");
    }
}

#[test]
fn a_frame_to_a_down_member_of_a_larger_group_drops() {
    let a = account(json!([]));
    let down = BTreeMap::from([(
        ACCT.to_string(),
        std::collections::BTreeSet::from([format!("ne-{RTR}/7")]),
    )]);
    let off = std::collections::BTreeSet::new();
    let l = equinix::lower_with(
        &a,
        &equinix::profile(),
        &BTreeMap::new(),
        Some(equinix::Scenario {
            down: &down,
            off: &off,
            spans: &[],
        }),
    );
    let fs: Vec<String> = [
        format!("ne-{FW}/2/in"),
        format!("ne-{FW}/2/ingress"),
        "link-group/g-four/mac".to_string(),
    ]
    .iter()
    .map(|f| format!("{ACCT}/{f}"))
    .collect();
    let to_down = frame_of("00:00:5e:00:53:33");
    let out = walk_lowered(&l, &fs, to_down.clone());
    assert_eq!(
        out.iter().map(outcome).collect::<Vec<_>>(),
        [format!("{ACCT}/link-group/g-four/member/ne-{RTR}/7")]
    );
    let mut all = fs.clone();
    all.push(outcome(&out[0]));
    let out = walk_lowered(&l, &all, to_down);
    assert_eq!(out.iter().map(outcome).collect::<Vec<_>>(), ["Drop"]);
    assert_eq!(out[0].reason.code, rsim_core::ReasonCode::Denied);
    let mut flood = fs.clone();
    flood.push(format!("{ACCT}/link-group/g-four/unknown"));
    flood.push(format!("{ACCT}/link-group/g-four/flood"));
    let out = walk_lowered(&l, &flood, frame_of("ff:ff:ff:ff:ff:ff"));
    assert_eq!(
        out.iter().map(outcome).collect::<Vec<_>>(),
        [
            format!("{ACCT}/ne-{HUB}/3/out"),
            format!("{ACCT}/link-group/g-four/outside/ne-not-in-the-account/1"),
        ]
    );
    assert!(
        out.iter()
            .all(|b| !outcome(b).contains(&format!("ne-{RTR}/7"))),
        "{:#?}",
        out.iter().map(outcome).collect::<Vec<_>>()
    );
}

#[test]
fn a_network_edge_device_whose_items_differ_is_unknown() {
    let mut devices = edge_devices();
    let mut other = devices[0].clone();
    other["version"] = json!("2.0");
    devices.as_array_mut().unwrap().push(other);
    let circuits = json!([circuit("c-ne", vd(FW, json!({"id": 1})), colo(830))]);
    let a = account_of(devices, json!([]), circuits);
    assert_eq!(a.edge_devices.len(), 3);
    let l = equinix::lower(&a, &equinix::profile(), &BTreeMap::new());
    assert_eq!(
        verdict(&l, "c-ne"),
        Verdict::Unknown(format!(
            "the 2 items of the Network Edge device {FW} differ"
        ))
    );
}

#[test]
fn a_network_edge_interface_of_a_later_item_of_a_circuit_is_claimed() {
    let circuits = json!([
        circuit("c-x", vd(FW, json!({"id": 1})), colo(830)),
        circuit("c-x", vd(FW, json!({"id": 3})), colo(830)),
        circuit("c-y", vd(FW, json!({"id": 3})), colo(831)),
    ]);
    let a = account_of(edge_devices(), json!([]), circuits);
    let l = equinix::lower(&a, &equinix::profile(), &BTreeMap::new());
    assert_eq!(
        verdict(&l, "c-x"),
        Verdict::Unknown("the 2 items of the circuit c-x differ".to_string())
    );
    assert_eq!(
        verdict(&l, "c-y"),
        Verdict::Unknown(
            "the Network Edge interface lab-fw eth2 is in more than one circuit or device link group"
                .to_string()
        )
    );
    assert!(l.edge_ports.contains_key(&format!("ne-{FW}/3")));
    assert!(ids(&l).contains(&format!("{ACCT}/ne-{FW}/3/in")));
}

#[test]
fn a_network_edge_device_whose_bindings_are_refused_has_the_reason_at_its_ports() {
    let a = account(json!([
        {"edge_device": FW, "device": "fw-a"},
        {"edge_device": "lab-fw", "device": "fw-b"},
    ]));
    let l = equinix::lower(&a, &equinix::profile(), &BTreeMap::new());
    let out = apply_lowered(
        &l,
        &format!("{ACCT}-ne-{FW}/eth0/in"),
        &frame_of(FW_MAC),
        &Context::default(),
    );
    assert_eq!(out.iter().map(outcome).collect::<Vec<_>>(), ["Unknown"]);
    let r = "the Network Edge device lab-fw has 2 bindings, to fw-a and to fw-b";
    assert!(out[0].reason.detail.contains(r), "{}", out[0].reason.detail);
}

use rsim_test_support::spans;

#[test]
fn a_unique_unicast_in_a_larger_group_uses_only_the_matching_member() {
    let dst = "00:00:5e:00:53:32";
    let fs = [
        format!("{ACCT}/ne-{HUB}/2/in"),
        format!("{ACCT}/ne-{HUB}/2/ingress"),
        format!("{ACCT}/link-group/g/mac"),
    ];
    let miss = format!("{ACCT}/link-group/g/unknown");
    let rtr = format!("{ACCT}/ne-{RTR}/6/out");
    for reverse in [false, true] {
        let mut members = vec![member(HUB, 2), member(RTR, 6), member(FW, 2)];
        if reverse {
            members.reverse();
        }
        let links = json!([{"uuid":"g", "status":"PROVISIONED", "linkDevices":members}]);
        for duplicate in [true, false] {
            let mut devices = edge_devices();
            devices[0]["interfaces"][1]["macAddress"] =
                json!(if duplicate { dst } else { "00:00:5e:00:53:36" });
            let a = account_of(devices, links.clone(), json!([]));
            let l = equinix::lower(&a, &equinix::profile(), &BTreeMap::new());
            for (mac, expected) in [
                ("00:00:5e:00:53:99", &miss),
                (dst, if duplicate { &miss } else { &rtr }),
            ] {
                let out = walk_lowered(&l, &fs, frame_of(mac));
                assert_eq!(out.len(), 1);
                assert_eq!(&outcome(&out[0]), expected, "{mac} {duplicate} {reverse}");
                assert!(out[0].flood_copy.is_none());
                if expected == &miss {
                    let end = apply_lowered(&l, &miss, &out[0].packets, &out[0].ctx);
                    assert_eq!(end.len(), 1);
                    assert_eq!(end[0].outcome, Outcome::Unknown);
                } else {
                    assert!(out[0].spans.iter().any(|s| s.file.contains("edge_devices")));
                }
            }
        }
    }
}

#[test]
fn a_down_interface_of_a_network_edge_device_whose_items_differ_is_unknown() {
    for reverse in [false, true] {
        let mut devices = edge_devices();
        let mut other = devices[0].clone();
        other["interfaces"][1]["operationStatus"] = json!("DOWN");
        devices.as_array_mut().unwrap().push(other);
        if reverse {
            devices.as_array_mut().unwrap().reverse();
        }
        for group in [false, true] {
            let (links, circuits) = if group {
                (
                    json!([{"uuid":"g-two","groupName":"lab-two","status":"PROVISIONED",
                    "linkDevices":[member(FW,2),member(HUB,3)]}]),
                    json!([]),
                )
            } else {
                (
                    json!([]),
                    json!([circuit("c-ne", vd(FW, json!({"id":2})), colo(830))]),
                )
            };
            let l = equinix::lower(
                &account_of(devices.clone(), links, circuits),
                &equinix::profile(),
                &BTreeMap::new(),
            );
            let out = apply_lowered(
                &l,
                &format!("{ACCT}/ne-{FW}/2/in"),
                &frame_of("00:00:5e:00:53:34"),
                &Context::default(),
            );
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].outcome, rsim_core::Outcome::Unknown);
            assert!(
                out[0].reason.detail.contains(&format!(
                    "the 2 items of the Network Edge device {FW} differ"
                )),
                "{}",
                out[0].reason.detail
            );
        }
    }
}
