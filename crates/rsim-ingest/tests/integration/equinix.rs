//! The ingestion of an Equinix Fabric account on synthetic sections: the
//! lowered and the unknown Fabric ports, the legs of the circuits with the
//! tags of each end, the far ends that the twin does not follow, the
//! duplicate items, the tag conflicts, the coverage and the mask.

use std::collections::BTreeMap;

use rsim_core::FunctionId;
use rsim_functions::{CircuitLeg, FarEnd, Tags, VlanTag};
use rsim_ingest::equinix::{self, Lowered, Verdict};
use rsim_ingest::estate::{Input, assemble};
use rsim_ingest::velocloud::Parsed;
use serde_json::{Value, json};

const ACCT: &str = "equinix-lab";

fn port(uuid: &str, state: &str, encapsulation: &str, tpid: Option<&str>) -> Value {
    let mut enc = json!({"type": encapsulation});
    if let Some(t) = tpid {
        enc["tagProtocolId"] = json!(t);
    }
    json!({
        "uuid": uuid,
        "name": format!("lab-{uuid}"),
        "state": state,
        "encapsulation": enc,
        "location": {"ibx": "DC1", "metroCode": "DC"},
        "physicalPorts": [{"tether": {"crossConnectId": "12345-A"}}],
        "changeLog": {"createdDateTime": "2026-01-01T00:00:00Z"},
        "operation": {"operationalStatus": "UP"},
    })
}

fn colo(port: &str, protocol: Value) -> Value {
    json!({"accessPoint": {"type": "COLO", "port": {"uuid": port}, "linkProtocol": protocol}})
}

fn dot1q(tag: i64) -> Value {
    json!({"type": "DOT1Q", "vlanTag": tag})
}

fn circuit(uuid: &str, state: Option<&str>, a: Value, z: Value) -> Value {
    let mut c = json!({"uuid": uuid, "type": "EVPL_VC", "aSide": a, "zSide": z,
                       "operation": {"operationalStatus": "UP", "equinixStatus": "PROVISIONED",
                                     "providerStatus": "PROVISIONED"}});
    if let Some(s) = state {
        c["state"] = json!(s);
    }
    c
}

fn active(uuid: &str, a: Value, z: Value) -> Value {
    circuit(uuid, Some("ACTIVE"), a, z)
}

fn ports() -> Value {
    json!([
        port("p1", "ACTIVE", "DOT1Q", None),
        port("p2", "ACTIVE", "DOT1Q", Some("0x8100")),
        port("p3", "ACTIVE", "QINQ", Some("0x88A8")),
        port("p4", "INACTIVE", "DOT1Q", None),
        port("p5", "ACTIVE", "DOT1Q", Some("0x9100")),
        port("p6", "ACTIVE", "UNTAGGED", None),
        port("p7", "ACTIVE", "UNTAGGED", None),
        port("p8", "ACTIVE", "QINQ", None),
        {"uuid": "p9", "name": "lab-p9", "state": "ACTIVE",
         "encapsulation": {"type": "DOT1Q"}, "operation": {"operationalStatus": "PARTIAL"}},
        {"name": "no-uuid", "state": "ACTIVE"},
    ])
}

fn connections() -> Value {
    let sp = json!({"accessPoint": {
        "type": "SP",
        "profile": {"uuid": "sp-1", "name": "cloud-onramp-1"},
        "authenticationKey": "fake-service-key",
    }});
    let mut ip = active("c-type", colo("p1", dot1q(1300)), colo("p2", dot1q(1300)));
    ip["type"] = json!("IP_VC");
    let mut token = active("c-token", colo("p1", dot1q(1400)), json!({}));
    token["zSide"] = json!({"serviceToken": {"uuid": "tok-1"}});
    json!([
        active("c-same", colo("p1", dot1q(100)), colo("p2", dot1q(100))),
        active("c-xlate", colo("p1", dot1q(200)), colo("p2", dot1q(300))),
        active("c-sp", colo("p1", dot1q(400)), sp),
        active(
            "c-qinq",
            colo("p1", dot1q(500)),
            colo("p3", json!({"type": "QINQ", "vlanSTag": 600, "vlanCTag": 500}))
        ),
        active("c-far", colo("p2", dot1q(700)), colo("p-elsewhere", dot1q(700))),
        active("c-dup", colo("p1", dot1q(800)), colo("p2", dot1q(800))),
        active("c-dup", colo("p2", dot1q(800)), colo("p1", dot1q(800))),
        active("c-dis", colo("p1", dot1q(810)), colo("p2", dot1q(810))),
        active("c-dis", colo("p1", dot1q(810)), colo("p2", dot1q(811))),
        active("c-811", colo("p2", dot1q(811)), colo("p1", dot1q(1811))),
        active("c-two-a", colo("p2", dot1q(900)), colo("p1", dot1q(901))),
        active("c-two-b", colo("p2", dot1q(900)), colo("p1", dot1q(902))),
        active("c-hair", colo("p1", dot1q(1000)), colo("p1", dot1q(1001))),
        circuit("c-ended", Some("DEPROVISIONED"), colo("p1", dot1q(1100)), colo("p2", dot1q(1100))),
        circuit("c-prov", Some("PROVISIONED"), colo("p1", dot1q(1110)), colo("p2", dot1q(1110))),
        circuit("c-nostate", None, colo("p1", dot1q(1120)), colo("p2", dot1q(1120))),
        active("c-p4", colo("p4", dot1q(100)), colo("p2", dot1q(1150))),
        active("c-tpid", colo("p5", dot1q(1200)), colo("p2", dot1q(1200))),
        ip,
        token,
        active("c-pb", colo("p6", json!({"type": "UNTAGGED"})), colo("p7", json!({"type": "NULL"}))),
        active("c-notag", colo("p1", json!({"type": "DOT1Q"})), colo("p2", dot1q(1500))),
        active("c-pair", colo("p2", dot1q(1600)), colo("p6", dot1q(1600))),
        active("c-partial", colo("p2", dot1q(1800)), colo("p9", dot1q(1800))),
        {"uuid": "c-down", "type": "EVPL_VC", "state": "ACTIVE",
         "aSide": colo("p1", dot1q(1900)), "zSide": colo("p2", dot1q(1900)),
         "operation": {"operationalStatus": "DOWN"}},
        {"uuid": "c-noop", "type": "EVPL_VC", "state": "ACTIVE",
         "aSide": colo("p1", dot1q(1910)), "zSide": colo("p2", dot1q(1910))},
        active(
            "c-notpid",
            colo("p1", dot1q(1700)),
            colo("p8", json!({"type": "QINQ", "vlanSTag": 700, "vlanCTag": 1700}))
        ),
        {"type": "EVPL_VC", "state": "ACTIVE"},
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

fn parsed() -> Parsed {
    Parsed::new(&sections(&[
        ("ports", ports()),
        ("connections", connections()),
    ]))
}

fn lowered(peers: &BTreeMap<String, FunctionId>) -> Lowered {
    let account = equinix::read(ACCT, &parsed());
    equinix::lower(&account, &equinix::profile(), peers)
}

fn verdict(l: &Lowered, uuid: &str) -> Verdict {
    l.circuits
        .iter()
        .find(|c| c.uuid == uuid)
        .expect("the circuit is in the rows")
        .verdict
        .clone()
}

fn unknown(l: &Lowered, uuid: &str) -> String {
    match verdict(l, uuid) {
        Verdict::Unknown(r) => r,
        _ => panic!("the circuit is not unknown"),
    }
}

fn leg<'a>(l: &'a Lowered, port: &str, circuit: &str) -> &'a CircuitLeg {
    l.ports[port]
        .legs
        .iter()
        .find(|x| x.circuit == circuit)
        .unwrap_or_else(|| panic!("no leg of {circuit} on {port}"))
}

fn one(v: u16) -> Tags {
    Tags::one(VlanTag::dot1q(v))
}

fn far_port(l: &CircuitLeg) -> (String, Tags, String) {
    match &l.far {
        FarEnd::Port { port, tags, peer } => (port.to_string(), *tags, peer.to_string()),
        f => panic!("{f:?}"),
    }
}

fn far_sink(l: &CircuitLeg) -> String {
    match &l.far {
        FarEnd::Sink(s) => s.to_string(),
        f => panic!("{f:?}"),
    }
}

#[test]
fn a_circuit_with_one_tag_at_each_end_goes_to_the_link_peer_of_the_far_port() {
    let peers = BTreeMap::from([("port/p2".to_string(), FunctionId::new("sw-b/port/1/in"))]);
    let l = lowered(&peers);
    assert_eq!(verdict(&l, "c-same"), Verdict::Lowered);
    let a = leg(&l, "p1", "c-same");
    assert_eq!(a.near, one(100));
    assert_eq!(
        far_port(a),
        ("port/p2".into(), one(100), "sw-b/port/1/in".into())
    );
    let x = leg(&l, "p1", "c-xlate");
    assert_eq!(far_port(x).1, one(300));
    let back = leg(&l, "p2", "c-xlate");
    assert_eq!(back.near, one(300));
    assert_eq!(
        far_port(back),
        (
            "port/p1".into(),
            one(200),
            format!("{ACCT}/port/p1/unbound")
        )
    );
}

#[test]
fn a_qinq_end_has_the_service_tag_with_the_tpid_of_its_port() {
    crate::cases::check!(
        a_qinq_end_has_the_service_tag_with_the_tpid_of_its_port_case,
        a_qinq_port_with_no_tpid_is_unknown,
    );
}

fn a_qinq_end_has_the_service_tag_with_the_tpid_of_its_port_case() {
    let l = lowered(&BTreeMap::new());
    assert_eq!(verdict(&l, "c-qinq"), Verdict::Lowered);
    let qinq = Tags::two(
        VlanTag {
            vlan: 600,
            tpid: 0x88a8,
        },
        VlanTag::dot1q(500),
    );
    assert_eq!(leg(&l, "p3", "c-qinq").near, qinq);
    assert_eq!(far_port(leg(&l, "p1", "c-qinq")).1, qinq);
    let tpid = leg(&l, "p5", "c-tpid");
    assert_eq!(
        tpid.near,
        Tags::one(VlanTag {
            vlan: 1200,
            tpid: 0x9100
        })
    );
    assert_eq!(far_port(leg(&l, "p2", "c-tpid")).1, tpid.near);
}

fn a_qinq_port_with_no_tpid_is_unknown() {
    let l = lowered(&BTreeMap::new());
    let r = unknown(&l, "c-notpid");
    assert!(
        r.contains("the QINQ Fabric port lab-p8 has no tagProtocolId"),
        "{r}"
    );
}

#[test]
fn a_port_based_circuit_carries_each_frame_with_its_tags() {
    let l = lowered(&BTreeMap::new());
    assert_eq!(verdict(&l, "c-pb"), Verdict::Lowered);
    assert!(leg(&l, "p6", "c-pb").port_based);
    assert!(leg(&l, "p7", "c-pb").port_based);
    assert_eq!(far_port(leg(&l, "p6", "c-pb")).0, "port/p7");
}

#[test]
fn an_end_that_the_twin_does_not_follow_sends_its_frames_to_a_sink() {
    let l = lowered(&BTreeMap::new());
    let sink = |c: &str| format!("{ACCT}/circuit/{c}/sink");
    for (c, port, reason) in [
        (
            "c-sp",
            "p1",
            "the far end is the service profile cloud-onramp-1",
        ),
        ("c-far", "p2", "the far end is outside the account"),
        (
            "c-prov",
            "p1",
            "the circuit state PROVISIONED is not handled",
        ),
        ("c-nostate", "p1", "the circuit has no state"),
        ("c-type", "p1", "the circuit type IP_VC is not handled"),
        ("c-token", "p1", "an end has no type or no port"),
        (
            "c-p4",
            "p2",
            "the state INACTIVE of the Fabric port lab-p4 is not handled",
        ),
        (
            "c-notag",
            "p2",
            "the DOT1Q end on the Fabric port lab-p1 has no tag",
        ),
        (
            "c-pair",
            "p2",
            "the link protocol DOT1Q on the UNTAGGED Fabric port lab-p6 is not handled",
        ),
        (
            "c-partial",
            "p2",
            "the operational status PARTIAL of the Fabric port lab-p9 is not handled",
        ),
        ("c-noop", "p1", "the circuit has no operational status"),
    ] {
        assert_eq!(unknown(&l, c), reason, "{c}");
        assert_eq!(far_sink(leg(&l, port, c)), sink(c), "{c}");
    }
    // A circuit with operational status DOWN is lowered to a drop sink.
    assert_eq!(verdict(&l, "c-down"), Verdict::Lowered);
    assert_eq!(
        far_sink(leg(&l, "p1", "c-down")),
        format!("{ACCT}/circuit/c-down/down")
    );
    assert!(
        l.notes
            .iter()
            .any(|n| n == "c-far: the far end is outside the account")
    );
}

#[test]
fn duplicate_items_merge_when_they_agree_in_either_order() {
    crate::cases::check!(
        duplicate_items_merge_when_they_agree_in_either_order_case,
        each_item_of_a_circuit_whose_items_differ_claims_its_tags,
    );
}

fn duplicate_items_merge_when_they_agree_in_either_order_case() {
    let l = lowered(&BTreeMap::new());
    assert_eq!(verdict(&l, "c-dup"), Verdict::Lowered);
    let dup = l.circuits.iter().find(|c| c.uuid == "c-dup").unwrap();
    assert_eq!(dup.spans.len(), 2);
    assert_eq!(leg(&l, "p1", "c-dup").spans.len(), 2);
    assert_eq!(
        unknown(&l, "c-dis"),
        "the 2 items of the circuit c-dis differ"
    );
    let parsed = parsed();
    let rows = parsed.root("connections").unwrap().rows();
    let evidence = [rows[5].span(), rows[6].span()];
    assert_ne!(evidence[0], evidence[1]);
    assert_eq!(dup.spans, evidence);
    for port in ["p1", "p2"] {
        assert_eq!(leg(&l, port, "c-dup").spans, evidence);
    }
}

fn each_item_of_a_circuit_whose_items_differ_claims_its_tags() {
    let l = lowered(&BTreeMap::new());
    let tags: Vec<u16> = l.ports["p2"]
        .legs
        .iter()
        .filter(|g| g.circuit == "c-dis")
        .map(|g| g.near.outer.vlan)
        .collect();
    assert_eq!(tags, [810, 811]);
    assert_eq!(
        unknown(&l, "c-811"),
        "2 circuits use VLAN 811 on the Fabric port lab-p2"
    );
}

#[test]
fn two_circuits_on_one_tag_and_a_hairpin_circuit_are_unknown() {
    let l = lowered(&BTreeMap::new());
    let r = "2 circuits use VLAN 900 on the Fabric port lab-p2";
    assert_eq!(unknown(&l, "c-two-a"), r);
    assert_eq!(unknown(&l, "c-two-b"), r);
    assert_eq!(
        unknown(&l, "c-hair"),
        "the circuit has both ends on the Fabric port lab-p1"
    );
    assert!(l.notes.iter().any(|n| n == &format!("c-two-a: {r}")));
}

#[test]
fn an_ended_circuit_has_no_leg_and_a_port_that_is_not_lowered_has_no_circuit() {
    let l = lowered(&BTreeMap::new());
    assert_eq!(verdict(&l, "c-ended"), Verdict::Ended);
    assert!(l.ports["p1"].legs.iter().all(|x| x.circuit != "c-ended"));
    assert_eq!(
        l.ports["p4"].reason.as_deref(),
        Some("the state INACTIVE of the Fabric port lab-p4 is not handled")
    );
    assert!(l.ports["p4"].legs.is_empty());
    let ids: Vec<String> = l.functions.iter().map(|f| f.id().to_string()).collect();
    assert!(ids.contains(&format!("{ACCT}/port/p4/in")));
    assert!(!ids.contains(&format!("{ACCT}/port/p4/circuit")));
    assert!(ids.contains(&format!("{ACCT}/port/p1/circuit")));
    assert!(l.notes.iter().any(|n| n == "ports: item 10 has no uuid"));
    assert!(
        l.notes
            .iter()
            .any(|n| n == "connections: item 28 has no uuid")
    );
    let mut docs = connections();
    docs.as_array_mut().unwrap().push(active(
        "reuse",
        colo("p1", dot1q(1100)),
        colo("p2", dot1q(1100)),
    ));
    let account = equinix::read(
        ACCT,
        &Parsed::new(&sections(&[("ports", ports()), ("connections", docs)])),
    );
    let reused = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    assert_eq!(verdict(&reused, "reuse"), Verdict::Lowered);
    for port in ["p1", "p2"] {
        assert!(l.ports[port].legs.iter().all(|l| l.circuit != "c-ended"));
        assert_eq!(
            reused.ports[port]
                .legs
                .iter()
                .filter(|l| l.circuit == "reuse")
                .count(),
            1
        );
        assert!(
            reused.ports[port]
                .legs
                .iter()
                .all(|l| l.circuit != "c-ended")
        );
    }
}

#[test]
fn a_repeated_fabric_port_has_one_gate_and_is_not_lowered_when_its_items_differ() {
    let mut list = ports();
    let items = list.as_array_mut().unwrap();
    items.push(port("p1", "ACTIVE", "DOT1Q", None));
    items.push(port("p2", "ACTIVE", "QINQ", None));
    let s = sections(&[("ports", list), ("connections", connections())]);
    let account = equinix::read(ACCT, &Parsed::new(&s));
    assert_eq!(account.ports.iter().filter(|p| p.uuid == "p1").count(), 1);
    let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    assert_eq!(l.ports["p1"].reason, None);
    let r = "the 2 items of the Fabric port p2 differ";
    assert_eq!(l.ports["p2"].reason.as_deref(), Some(r));
    assert!(l.notes.iter().any(|n| n == r));
    let ids: Vec<String> = l.functions.iter().map(|f| f.id().to_string()).collect();
    let mut once = ids.clone();
    once.sort();
    once.dedup();
    assert_eq!(ids.len(), once.len());
    let e = assemble(vec![Input::Equinix {
        name: ACCT.into(),
        sections: s,
    }]);
    e.builder.build().expect("the twin builds");
}

#[test]
fn the_twin_of_an_account_builds_the_same_way_twice() {
    let input = || Input::Equinix {
        name: ACCT.into(),
        sections: sections(&[("ports", ports()), ("connections", connections())]),
    };
    let one = assemble(vec![input()]);
    let two = assemble(vec![input()]);
    assert_eq!(one.notes[ACCT], two.notes[ACCT]);
    let ids = |e: rsim_ingest::estate::Estate| -> Vec<String> {
        let t = e.builder.build().expect("the twin builds");
        let mut v: Vec<String> = t.functions().map(|f| f.id().to_string()).collect();
        v.sort();
        v
    };
    for note in [
        "ports: item 10 has no uuid",
        "connections: item 28 has no uuid",
    ] {
        assert!(one.notes[ACCT].iter().any(|n| n == note), "{:?}", one.notes);
    }
    let actual = ids(one);
    for path in ["port/p1/in", "port/p2/circuit", "port/p4/in"] {
        assert!(actual.contains(&format!("{ACCT}/{path}")));
    }
    assert_eq!(actual, ids(two));
}

#[test]
fn the_coverage_lists_the_paths_that_no_reader_reads() {
    let cov = equinix::coverage::classify(&parsed());
    let paths: Vec<&str> = cov.unhandled.keys().map(String::as_str).collect();
    assert!(!paths.iter().any(|p| p.contains("operation")), "{paths:?}");
    assert!(
        paths.contains(&"connections/*/zSide/serviceToken"),
        "{paths:?}"
    );
    assert!(
        paths.contains(&"connections/*/zSide/accessPoint/authenticationKey"),
        "{paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.contains("linkProtocol")),
        "{paths:?}"
    );
    let table = equinix::coverage::table("connections");
    use rsim_ingest::coverage::State;
    for key in ["operationalStatus", "providerStatus", "equinixStatus"] {
        assert_eq!(
            table.state(&["*", "operation", key]),
            State::Handled,
            "{key}"
        );
    }
    assert_eq!(
        table.state(&["*", "aSide", "accessPoint", "linkProtocol", "vlanTag"]),
        State::Handled
    );
    assert_eq!(
        paths,
        [
            "connections/*/zSide/accessPoint/authenticationKey",
            "connections/*/zSide/serviceToken"
        ]
    );
}

#[test]
fn a_masked_connection_shows_no_service_key() {
    let bytes = serde_json::to_vec_pretty(&connections()).unwrap();
    let lines = rsim_ingest::mask::section_lines(
        "equinix",
        "connections",
        rsim_store::Format::Json,
        &bytes,
    )
    .unwrap();
    let text = lines.join("\n");
    assert!(!text.contains("fake-service-key"), "{text}");
    assert!(text.contains("authenticationKey"));
    let masked: Value = serde_json::from_str(&text).unwrap();
    let mut expected = connections();
    expected[2]["zSide"]["accessPoint"]["authenticationKey"] = json!("<secret>");
    expected[19]["zSide"]["serviceToken"] = json!({"<secret>":"<secret>"});
    assert_eq!(masked, expected);
}

#[test]
fn an_ended_circuit_whose_items_differ_is_unknown() {
    let ended = |tag| {
        circuit(
            "c-e",
            Some("DEPROVISIONED"),
            colo("p1", dot1q(100)),
            colo("p2", dot1q(tag)),
        )
    };
    let p = Parsed::new(&sections(&[
        ("ports", ports()),
        ("connections", json!([ended(100), ended(101)])),
    ]));
    let account = equinix::read(ACCT, &p);
    let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    assert_eq!(unknown(&l, "c-e"), "the 2 items of the circuit c-e differ");
}

#[test]
fn a_binding_by_a_name_of_2_fabric_ports_binds_no_port() {
    let named = |uuid: &str| {
        let mut p = port(uuid, "ACTIVE", "DOT1Q", None);
        p["name"] = json!("lab-shared");
        p
    };
    let p = Parsed::new(&sections(&[
        ("ports", json!([named("p1"), named("p2")])),
        ("connections", json!([])),
        (
            "bindings",
            json!([{"fabric_port": "lab-shared", "device": "sw-a", "port": "e1"}]),
        ),
    ]));
    let s = equinix::summary(&equinix::read(ACCT, &p));
    assert!(s.account.bindings.is_empty());
    assert!(s.notes.contains(
        &"the binding of lab-shared names 2 Fabric ports of the account, no binding".to_string()
    ));
}

#[test]
fn a_qinq_end_with_no_inner_tag_keeps_the_inner_tag_of_the_frame() {
    let qinq = |s: i64, c: Option<i64>| {
        let mut v = json!({"type": "QINQ", "vlanSTag": s});
        if let Some(c) = c {
            v["vlanCTag"] = json!(c);
        }
        v
    };
    let sections = sections(&[
        (
            "ports",
            json!([
                port("q1", "ACTIVE", "QINQ", Some("0x88A8")),
                port("q2", "ACTIVE", "QINQ", Some("0x88A8")),
                port("p1", "ACTIVE", "DOT1Q", None),
            ]),
        ),
        (
            "connections",
            json!([
                active(
                    "c-stag",
                    colo("q1", qinq(310, None)),
                    colo("q2", qinq(320, None))
                ),
                active(
                    "c-over",
                    colo("q1", qinq(340, None)),
                    colo("q2", qinq(350, None))
                ),
                active(
                    "c-over-c",
                    colo("q1", qinq(340, Some(5))),
                    colo("q2", qinq(351, Some(5)))
                ),
                active(
                    "c-two",
                    colo("q1", qinq(360, Some(6))),
                    colo("q2", qinq(361, Some(6)))
                ),
                active("c-mix", colo("q1", qinq(330, None)), colo("p1", dot1q(330))),
            ]),
        ),
    ]);
    let account = equinix::read(ACCT, &Parsed::new(&sections));
    let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    let s = |vlan| Tags::outer_only(VlanTag { vlan, tpid: 0x88a8 });
    assert_eq!(verdict(&l, "c-stag"), Verdict::Lowered);
    assert_eq!(leg(&l, "q1", "c-stag").near, s(310));
    assert_eq!(far_port(leg(&l, "q1", "c-stag")).1, s(320));
    assert_eq!(verdict(&l, "c-two"), Verdict::Lowered);
    let r = "2 circuits use VLAN 340 TPID 0x88a8, each inner tag on the Fabric port lab-q1";
    assert_eq!(unknown(&l, "c-over"), r);
    assert_eq!(unknown(&l, "c-over-c"), r);
    assert_eq!(leg(&l, "q1", "c-two").near, s(360));
    assert_eq!(far_port(leg(&l, "q1", "c-two")).1, s(361));
    assert_eq!(
        unknown(&l, "c-mix"),
        "the circuit has a QINQ end with no inner tag and an end with fixed tags"
    );
}

#[test]
fn a_qinq_end_with_an_inner_tag_outside_the_vlan_range_is_unknown() {
    let qinq = |s: i64, c: i64| json!({"type": "QINQ", "vlanSTag": s, "vlanCTag": c});
    let sections = sections(&[
        (
            "ports",
            json!([
                port("q1", "ACTIVE", "QINQ", Some("0x88A8")),
                port("q2", "ACTIVE", "QINQ", Some("0x88A8")),
            ]),
        ),
        (
            "connections",
            json!([
                active("c-zero", colo("q1", qinq(370, 0)), colo("q2", qinq(371, 7))),
                active(
                    "c-high",
                    colo("q1", qinq(372, 4095)),
                    colo("q2", qinq(373, 7))
                ),
            ]),
        ),
    ]);
    let account = equinix::read(ACCT, &Parsed::new(&sections));
    let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    for (c, tag) in [("c-zero", 0), ("c-high", 4095)] {
        let r = unknown(&l, c);
        assert!(r.contains(&format!("the inner tag {tag}")), "{c}: {r}");
    }
}

#[test]
fn a_tpid_as_a_decimal_string_or_a_number_reads() {
    for tpid in [json!("34984"), json!(34984), json!("0x88a8")] {
        let mut p3 = port("p3", "ACTIVE", "QINQ", None);
        p3["encapsulation"]["tagProtocolId"] = tpid.clone();
        let parsed = Parsed::new(&sections(&[
            ("ports", json!([port("p1", "ACTIVE", "DOT1Q", None), p3])),
            (
                "connections",
                json!([active(
                    "c-qinq",
                    colo("p1", dot1q(500)),
                    colo(
                        "p3",
                        json!({"type": "QINQ", "vlanSTag": 600, "vlanCTag": 500})
                    )
                )]),
            ),
        ]));
        let account = equinix::read(ACCT, &parsed);
        let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
        assert_eq!(verdict(&l, "c-qinq"), Verdict::Lowered, "{tpid}");
        assert_eq!(
            leg(&l, "p3", "c-qinq").near,
            Tags::two(
                VlanTag {
                    vlan: 600,
                    tpid: 0x88a8
                },
                VlanTag::dot1q(500)
            ),
            "{tpid}"
        );
    }
}

#[test]
fn a_circuit_is_lowered_only_with_a_provider_status_of_a_documented_connection() {
    let with = |uuid: &str, tag: i64, operation: Value| {
        let mut c = active(uuid, colo("p1", dot1q(tag)), colo("p2", dot1q(tag)));
        c["operation"] = operation;
        c
    };
    let vd = |d: &str| json!({"accessPoint": {"type": "VD", "virtualDevice": {"uuid": d}, "interface": {"id": 1}}});
    let mut av_vd = active("c-av-vd", vd("ne-1"), vd("ne-2"));
    av_vd["operation"] = json!({"operationalStatus": "UP", "equinixStatus": "PROVISIONED",
                                "providerStatus": "AVAILABLE"});
    let parsed = Parsed::new(&sections(&[
        (
            "ports",
            json!([
                port("p1", "ACTIVE", "DOT1Q", None),
                port("p2", "ACTIVE", "DOT1Q", None)
            ]),
        ),
        (
            "connections",
            json!([
                with(
                    "c-eq",
                    100,
                    json!({"operationalStatus": "UP", "equinixStatus": "DEPROVISIONING"})
                ),
                with(
                    "c-pr",
                    200,
                    json!({"operationalStatus": "UP", "equinixStatus": "PROVISIONED",
                           "providerStatus": "PENDING_APPROVAL"})
                ),
                with(
                    "c-ok",
                    300,
                    json!({"operationalStatus": "UP", "equinixStatus": "PROVISIONED",
                           "providerStatus": "PROVISIONED"})
                ),
                with("c-none", 400, json!({"operationalStatus": "UP"})),
                with(
                    "c-no-eq",
                    500,
                    json!({"operationalStatus": "UP", "providerStatus": "PROVISIONED"})
                ),
                with(
                    "c-no-pr",
                    600,
                    json!({"operationalStatus": "UP", "equinixStatus": "PROVISIONED"})
                ),
                with(
                    "c-av",
                    800,
                    json!({"operationalStatus": "UP", "equinixStatus": "PROVISIONED",
                           "providerStatus": "AVAILABLE"})
                ),
                av_vd,
                with(
                    "c-na",
                    700,
                    json!({"operationalStatus": "UP", "equinixStatus": "PROVISIONED",
                           "providerStatus": "NOT_AVAILABLE"})
                ),
            ]),
        ),
    ]));
    let account = equinix::read(ACCT, &parsed);
    let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    assert_eq!(
        unknown(&l, "c-eq"),
        "the equinixStatus DEPROVISIONING of the circuit is not handled"
    );
    assert_eq!(
        unknown(&l, "c-pr"),
        "the providerStatus PENDING_APPROVAL of the circuit is not handled"
    );
    assert_eq!(verdict(&l, "c-ok"), Verdict::Lowered);
    assert_eq!(unknown(&l, "c-none"), "the circuit has no equinixStatus");
    assert_eq!(unknown(&l, "c-no-eq"), "the circuit has no equinixStatus");
    assert_eq!(unknown(&l, "c-no-pr"), "the circuit has no providerStatus");
    assert_eq!(verdict(&l, "c-av"), Verdict::Lowered);
    assert_eq!(
        unknown(&l, "c-av-vd"),
        "the providerStatus AVAILABLE of the circuit is not handled"
    );
    assert_eq!(
        unknown(&l, "c-na"),
        "the providerStatus NOT_AVAILABLE of the circuit is not handled"
    );
    let cov = equinix::coverage::classify(&parsed);
    assert!(
        !cov.unhandled.keys().any(|p| p.contains("operation")),
        "{:?}",
        cov.unhandled
    );
}

#[test]
fn an_end_with_no_device_or_service_profile_id_is_an_end_with_no_port() {
    let vd = json!({"accessPoint": {"type": "VD", "interface": {"id": "3"}}});
    let sp = json!({"accessPoint": {"type": "SP", "profile": {"type": "L2_PROFILE"}}});
    let parsed = Parsed::new(&sections(&[
        ("ports", json!([port("p1", "ACTIVE", "DOT1Q", None)])),
        (
            "connections",
            json!([
                active("c-vd", colo("p1", dot1q(100)), vd),
                active("c-sp", colo("p1", dot1q(200)), sp),
            ]),
        ),
    ]));
    let account = equinix::read(ACCT, &parsed);
    let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    for c in ["c-vd", "c-sp"] {
        assert_eq!(unknown(&l, c), "an end has no type or no port", "{c}");
    }
}

#[test]
fn an_edge_interface_with_no_name_gives_a_note() {
    let parsed = Parsed::new(&sections(&[(
        "edge_devices",
        json!([{"uuid": "d1", "name": "ne-1", "status": "PROVISIONED", "interfaces": [
            {"id": 3, "status": "ASSIGNED", "operationStatus": "UP"},
            {"id": 4, "name": "GigabitEthernet4", "status": "AVAILABLE"},
        ]}]),
    )]));
    let read = equinix::read(ACCT, &parsed);
    assert_eq!(read.edge_devices[0].interfaces.len(), 1);
    let notes = &read.notes;
    assert!(
        notes
            .iter()
            .any(|n| n == "edge_devices: interface 1 of the Network Edge device d1 has no name"),
        "{notes:?}"
    );
    assert_eq!(read.edge_devices[0].interfaces[0].id.as_deref(), Some("4"));
    assert_eq!(read.edge_devices[0].interfaces[0].name, "GigabitEthernet4");
}

#[test]
fn a_present_malformed_customer_tag_never_matches_every_inner_tag() {
    for value in [json!("bad"), json!(null), json!(false), json!(1.5)] {
        let sections = sections(&[
            (
                "ports",
                json!([
                    port("q1", "ACTIVE", "QINQ", Some("0x88A8")),
                    port("q2", "ACTIVE", "QINQ", Some("0x88A8")),
                ]),
            ),
            (
                "connections",
                json!([active(
                    "c",
                    colo("q1", json!({"type":"QINQ","vlanSTag":310,"vlanCTag":value})),
                    colo("q2", json!({"type":"QINQ","vlanSTag":320})),
                )]),
            ),
        ]);
        let account = equinix::read(ACCT, &Parsed::new(&sections));
        let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
        assert!(unknown(&l, "c").contains("invalid inner tag"));
        assert!(l.ports["q1"].legs.is_empty());
    }
}

#[test]
fn qinq_circuits_cannot_share_a_service_tag_by_selecting_customer_tags() {
    let qinq = |c| json!({"type":"QINQ","vlanSTag":310,"vlanCTag":c});
    let circuit = |id, a, b| active(id, colo("q1", qinq(a)), colo("q2", qinq(b)));
    let sections = sections(&[
        (
            "ports",
            json!([
                port("q1", "ACTIVE", "QINQ", Some("0x88A8")),
                port("q2", "ACTIVE", "QINQ", Some("0x88A8")),
            ]),
        ),
        (
            "connections",
            json!([circuit("a", 1, 1), circuit("b", 2, 2), circuit("c", 1, 3),]),
        ),
    ]);
    let account = equinix::read(ACCT, &Parsed::new(&sections));
    let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    let reason = "2 circuits use VLAN 310 TPID 0x88a8, each inner tag on the Fabric port lab-q1";
    for id in ["a", "b"] {
        assert_eq!(unknown(&l, id), reason);
    }
    assert!(unknown(&l, "c").contains("cannot translate customer tags"));
    for id in ["a", "b", "c"] {
        assert!(
            l.notes.contains(&format!("{id}: {reason}")),
            "missing VLAN 310 conflict for circuit {id} on q1"
        );
    }
}

#[test]
fn qinq_evpl_service_translates_only_the_outer_tag_in_both_directions() {
    use rsim_core::{
        Context, FieldValue::*, FlowState, Header, Outcome, PROTO_TCP, PacketPair, PacketSet,
        SetArena,
    };
    let account = equinix::read(
        ACCT,
        &Parsed::new(&sections(&[
            (
                "ports",
                json!([
                    port("q1", "ACTIVE", "QINQ", Some("0x88A8")),
                    port("q2", "ACTIVE", "QINQ", Some("0x88A8")),
                ]),
            ),
            (
                "connections",
                json!([active(
                    "service",
                    colo("q1", json!({"type":"QINQ","vlanSTag":310,"vlanCTag":500})),
                    colo("q2", json!({"type":"QINQ","vlanSTag":320,"vlanCTag":500})),
                )]),
            ),
        ])),
    );
    let peers = BTreeMap::from([
        ("port/q1".into(), FunctionId::new("left/in")),
        ("port/q2".into(), FunctionId::new("right/in")),
    ]);
    let l = equinix::lower(&account, &equinix::profile(), &peers);
    assert_eq!(verdict(&l, "service"), Verdict::Lowered);
    let arena = SetArena::standalone();
    for (port, outer, translated, peer) in
        [("q1", 310, 320, "right/in"), ("q2", 320, 310, "left/in")]
    {
        let gate = l
            .functions
            .iter()
            .find(|f| f.id().as_str() == format!("{ACCT}/port/{port}/in"))
            .unwrap();
        for (tag, inner) in [(outer, 500), (outer, 501), (outer + 1, 500)] {
            let mut h = Header::request(
                "192.0.2.1".parse().unwrap(),
                "192.0.2.2".parse().unwrap(),
                PROTO_TCP,
            );
            h.src_mac = Known("00:00:5e:00:53:11".parse().unwrap());
            h.dst_mac = Known("00:00:5e:00:53:12".parse().unwrap());
            h.src_port = Known(40000);
            h.dst_port = Known(443);
            h.tcp_flags = Known(2);
            h.dscp = Known(10);
            h.ecn = Known(1);
            h.vlan = Known(tag);
            h.vlan_tpid = Known(0x88a8);
            h.l2_priority = Known(0);
            h.inner_vlan = Known(inner);
            h.inner_vlan_tpid = Known(0x8100);
            h.inner_l2_priority = Known(3);
            let input = PacketSet::single(&arena, &h);
            assert!(!input.is_empty());
            let branches = gate.apply(&input, &Context::default(), &FlowState::new());
            let [b] = branches.as_slice() else {
                panic!("{port} {tag} {inner}: {branches:?}")
            };
            if tag != outer {
                assert_eq!(b.outcome, Outcome::Unknown);
                assert!(b.reason.detail.contains("no circuit"));
                assert_eq!(b.packets, input);
                continue;
            }
            let circuit = FunctionId::new(format!("{ACCT}/port/{port}/circuit"));
            assert_eq!(b.outcome, Outcome::Forward(circuit.clone()));
            assert_eq!(b.packets, input);
            let f = l.functions.iter().find(|f| f.id() == &circuit).unwrap();
            let sent = f.apply(&b.packets, &b.ctx, &b.state);
            let [b] = sent.as_slice() else {
                panic!("{port} {tag} {inner}: {sent:?}")
            };
            assert_eq!(b.outcome, Outcome::Forward(FunctionId::new(peer)));
            let mut current = h.clone();
            current.vlan = Known(translated);
            current.l2_priority = Unknown;
            assert_eq!(
                b.packets,
                PacketSet::pair(
                    &arena,
                    &PacketPair {
                        original: h,
                        current
                    }
                ),
                "{port} {tag} {inner}: {:?}",
                b.packets.witness()
            );
        }
    }
}

#[test]
fn a_frame_on_a_port_of_an_account_with_no_connections_section_is_not_collected() {
    use rsim_core::{
        Context, FieldValue, FlowState, Header, Outcome, PROTO_TCP, PacketSet, ReasonCode, SetArena,
    };
    for present in [false, true] {
        let mut rows = vec![("ports", ports())];
        if present {
            rows.push(("connections", json!([])));
        }
        let account = equinix::read(ACCT, &Parsed::new(&sections(&rows)));
        let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
        let gate = l
            .functions
            .iter()
            .find(|f| f.id().as_str() == format!("{ACCT}/port/p1/in"))
            .unwrap();
        let mut h = Header::request(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            PROTO_TCP,
        )
        .untagged();
        h.vlan = FieldValue::Known(100);
        h.vlan_tpid = FieldValue::Known(0x8100);
        h.l2_priority = FieldValue::Known(0);
        let input = PacketSet::single(&SetArena::standalone(), &h);
        let b = gate.apply(&input, &Context::default(), &FlowState::new());
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].packets, input);
        assert_eq!(b[0].outcome, Outcome::Unknown);
        if present {
            assert_eq!(b[0].reason.code, ReasonCode::UnhandledStanza);
            assert!(b[0].reason.detail.contains("no circuit"));
        } else {
            assert_eq!(b[0].reason.code, ReasonCode::NotCollected);
            assert!(b[0].reason.detail.contains("connections"));
        }
    }
}

#[test]
fn an_ended_equinix_status_is_distinct_from_an_ended_connection_state() {
    let mut stale = active("stale", colo("p1", dot1q(30)), colo("p2", dot1q(30)));
    stale["operation"]["equinixStatus"] = json!("DELETED");
    let new = active("new", colo("p1", dot1q(30)), colo("p2", dot1q(30)));
    let account = equinix::read(
        ACCT,
        &Parsed::new(&sections(&[
            ("ports", ports()),
            ("connections", json!([stale, new])),
        ])),
    );
    let l = equinix::lower(&account, &equinix::profile(), &BTreeMap::new());
    assert!(matches!(verdict(&l, "stale"), Verdict::Unknown(_)));
    assert!(matches!(verdict(&l, "new"), Verdict::Unknown(_)));
    for port in ["p1", "p2"] {
        for id in ["new", "stale"] {
            assert!(
                l.notes
                    .iter()
                    .any(|n| n
                        == &format!("{id}: 2 circuits use VLAN 30 on the Fabric port lab-{port}")),
                "missing VLAN 30 conflict for circuit {id} on {port}"
            );
        }
    }
    stale["state"] = json!("DEPROVISIONED");
    let ended = equinix::read(
        ACCT,
        &Parsed::new(&sections(&[
            ("ports", ports()),
            ("connections", json!([stale, new])),
        ])),
    );
    let restored = equinix::lower(&ended, &equinix::profile(), &BTreeMap::new());
    assert_eq!(verdict(&restored, "stale"), Verdict::Ended);
    assert_eq!(verdict(&restored, "new"), Verdict::Lowered);
}
