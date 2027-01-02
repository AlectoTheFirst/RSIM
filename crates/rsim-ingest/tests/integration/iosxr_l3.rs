//! The IOS-XR layer 3 lowering on the synthetic running config and the
//! synthetic text sections: the interface state, the VRF members, the route
//! table and ARP.

mod management;

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{Header, PROTO_TCP, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::Collected;
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::route_tables::RouteTables;
use rsim_ingest::{classify, iosxr};

const CONFIG: &[u8] = include_bytes!("../fixtures/iosxr/running-config.txt");
const RIB: &str = include_str!("../fixtures/iosxr/rib.txt");

fn sections() -> BTreeMap<String, (Vec<u8>, String)> {
    iosxr::SECTIONS
        .iter()
        .filter(|n| !n.contains("ipv6"))
        .map(|n| {
            let path = format!(
                "{}/tests/fixtures/iosxr/{n}.txt",
                env!("CARGO_MANIFEST_DIR")
            );
            (
                n.to_string(),
                (std::fs::read(path).unwrap(), format!("pe1/{n}")),
            )
        })
        .collect()
}

fn estate_with(sections: BTreeMap<String, (Vec<u8>, String)>) -> Estate {
    assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: CONFIG.to_vec(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections,
    }])
}

fn estate() -> Estate {
    estate_with(sections())
}

fn twin() -> Twin {
    estate().builder.build().expect("the twin builds")
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, ingress: &str, src: &str, dst: &str, port: u16) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(port);
    Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("pe1", ingress)
                .without_reply(),
        )
        .expect("the query runs")
}

/// The verdict of each branch, and the functions and reasons of its steps.
fn show(a: &Answer) -> Vec<(VerdictKind, Vec<String>)> {
    a.branches()
        .map(|b| {
            (
                b.verdict.kind(),
                b.steps
                    .iter()
                    .map(|s| format!("{} {}", s.function, s.reason.detail))
                    .collect(),
            )
        })
        .collect()
}

fn two_ecmp_outcomes(a: &Answer) {
    use rsim_core::{AlternativeKind, Verdict};
    assert_eq!(a.branch_count(), 2);
    let mut seen = std::collections::BTreeSet::new();
    for b in a.branches() {
        assert_eq!(
            b.packets.project_original().copy_to(a.input.arena()),
            a.input.project_original()
        );
        let alternatives = b
            .steps
            .iter()
            .filter_map(|s| s.alternative.as_ref())
            .collect::<Vec<_>>();
        let [alt] = alternatives.as_slice() else {
            panic!("{alternatives:?}")
        };
        assert_eq!(alt.count, 2);
        assert_eq!(alt.choice.as_str(), "pe1/route");
        assert_eq!(alt.kind, AlternativeKind::Choice);
        assert!(seen.insert(alt.index));
        let (hop, port) = match alt.index {
            0 => ("198.51.100.2", "Bundle-Ether10"),
            1 => ("203.0.113.254", "GigabitEthernet0/0/0/3"),
            _ => panic!("{alt:?}"),
        };
        let next = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "pe1/nexthop")
            .unwrap();
        assert!(next.reason.detail.contains(hop), "{:?}", next.reason);
        assert_eq!(
            b.steps.last().unwrap().function.as_str(),
            format!("pe1/out/{port}")
        );
        if alt.index == 0 {
            assert!(
                matches!(b.verdict,Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::NoLink&&r.detail.contains(port)),
                "{:?}",
                b.verdict
            );
        } else {
            assert!(
                matches!(b.verdict,Verdict::Exit(e) if e.device.as_str()=="pe1"&&e.interface.as_str()==port),
                "{:?} {:?}",
                b.verdict,
                show(a)
            );
        }
    }
}

fn default_exit(a: &Answer, external: bool, owner: Option<&str>) {
    assert_eq!(a.branch_count(), 1);
    let b = a.branches().next().unwrap();
    let next = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "pe1/nexthop")
        .unwrap();
    assert!(
        next.reason.detail.contains("203.0.113.254"),
        "{:?}",
        next.reason
    );
    assert!(
        next.provenance
            .iter()
            .any(|s| s.file.as_ref() == "pe1/arp" && s.first_line == 25),
        "{:?}",
        next.provenance
    );
    let last = b.steps.last().unwrap();
    assert_eq!(
        last.function.as_str(),
        "pe1/out/GigabitEthernet0/0/0/3",
        "{:?}",
        show(a)
    );
    if external {
        assert_eq!(b.verdict.kind(), VerdictKind::Exit);
    } else if let Some(owner) = owner {
        assert!(
            matches!(b.verdict,rsim_core::Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::NotCollected&&r.detail==format!("gateway 203.0.113.254 on GigabitEthernet0/0/0/3: {owner}")),
            "{:?}",
            b.verdict
        );
    } else {
        assert!(
            matches!(b.verdict,rsim_core::Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::NoLink&&r.detail.contains("GigabitEthernet0/0/0/3")),
            "{:?}",
            b.verdict
        );
    }
}

fn only(a: &Answer) -> (VerdictKind, Vec<String>) {
    let mut v = show(a);
    assert_eq!(v.len(), 1, "{v:#?}");
    v.remove(0)
}

fn has(steps: &[String], text: &str) -> bool {
    steps.iter().any(|s| s.contains(text))
}

/// The line of the route table section that starts with `text`, from 1.
fn rib_line(text: &str) -> u32 {
    let i = RIB
        .lines()
        .position(|l| l.trim_start().starts_with(text))
        .unwrap();
    u32::try_from(i + 1).unwrap()
}

/// The provenance of the step of a function, as `file:first-last`.
fn spans_of(a: &Answer, function: &str) -> Vec<String> {
    a.branches()
        .flat_map(|b| b.steps.into_iter())
        .filter(|s| s.function.to_string() == function)
        .flat_map(|s| s.provenance.iter())
        .map(|s| format!("{}:{}-{}", s.file, s.first_line, s.last_line))
        .collect()
}

#[test]
fn the_route_table_section_gives_paths_and_unread_lines() {
    let doc = iosxr::read_text(CONFIG);
    let cfg = iosxr::read(
        &doc,
        &iosxr::table(&RouteTables::uniform(true, iosxr::dynamic_vrfs(&doc))),
    );
    let st = iosxr::state::read(&sections(), &iosxr::names(&cfg));
    let rib = st.rib.unwrap().unwrap();
    let ecmp: Vec<_> = rib
        .paths
        .iter()
        .filter(|p| p.prefix.to_string() == "198.51.100.64/26")
        .collect();
    assert_eq!(ecmp.len(), 2);
    assert_eq!(ecmp[1].interface.as_deref(), Some("GigabitEthernet0/0/0/3"));
    let line = rib_line("O    198.51.100.64/26");
    assert_eq!(
        (ecmp[0].span.first_line, ecmp[0].span.last_line),
        (line, line)
    );
    assert_eq!(ecmp[0].span.file.as_ref(), "pe1/rib");
    let backup = rib.paths.iter().find(|p| p.backup).unwrap();
    assert_eq!(backup.prefix.to_string(), "198.51.100.128/26");
    let vpn = rib
        .paths
        .iter()
        .find(|p| p.prefix.to_string() == "198.51.100.96/27")
        .unwrap();
    assert_eq!(vpn.vrf, "RED");
    assert_eq!(vpn.other_vrf.as_deref(), Some("default"));
    let unread: Vec<(Option<&str>, Option<String>, u32)> = rib
        .unread
        .iter()
        .map(|u| {
            (
                u.vrf.as_deref(),
                u.prefix.map(|p| p.to_string()),
                u.span.first_line,
            )
        })
        .collect();
    assert_eq!(
        unread,
        [
            (
                Some("default"),
                Some("198.51.100.160/27".to_string()),
                rib_line("O    198.51.100.160/27") + 1
            ),
            (
                Some("default"),
                Some("198.51.100.192/27".to_string()),
                rib_line("B    198.51.100.192/27")
            ),
            (Some("MGMT"), None, rib_line("Route table of this VRF")),
        ]
    );
    // The short names of ARP resolve to the names of the config.
    let arp = st.arp.unwrap().unwrap();
    assert!(arp.iter().any(|a| a.interface == "Bundle-Ether20.100"));
    assert!(arp.iter().any(|a| a.interface == "GigabitEthernet0/0/0/3"));
    assert!(arp.iter().all(|a| a.ip != ip("192.0.2.1")), "own address");
    let ifs = st.interfaces.unwrap().unwrap();
    assert_eq!(ifs["GigabitEthernet0/0/0/4"].oper_up, Some(false));
    assert_eq!(ifs["Bundle-Ether20.100"].oper_up, Some(true));
}

#[test]
fn with_a_route_table_the_routing_is_irrelevant_and_each_handled_line_is_read() {
    let e = estate();
    let doc = iosxr::read_text(CONFIG);
    assert_eq!(
        e.coverage["pe1"],
        classify(
            &doc,
            &iosxr::table(&RouteTables::uniform(true, iosxr::dynamic_vrfs(&doc)))
        )
    );
    assert_eq!(e.unread["pe1"], Vec::<String>::new());
    let t = iosxr::table(&RouteTables::uniform(true, iosxr::dynamic_vrfs(&doc)));
    let cfg = iosxr::read(&doc, &t);
    for line in [98, 100, 101, 114, 117, 125, 126, 127, 130, 165, 168] {
        assert!(cfg.read.contains(&line), "{line} {:?}", cfg.read);
    }
    assert_eq!(t.state(&["router static"]), rsim_ingest::State::Irrelevant);
    assert_eq!(
        e.coverage["pe1"]
            .unhandled
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "ftp client password <secret>",
            "interface */ipv4 verify unicast source reachable-via rx",
            "mpls ldp"
        ]
    );
}

#[test]
fn a_packet_follows_the_static_default_through_its_connected_next_hop() {
    let t = twin();
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("pe1/in/Bundle-Ether10", "pe1/config", 114, 120),
            ("pe1/in/Bundle-Ether10", "pe1/interfaces", 2, 13),
        ],
    );
    let a = run(&t, "Bundle-Ether10", "198.51.100.2", "192.0.2.77", 443);
    let (verdict, steps) = only(&a);
    assert!(
        has(
            &steps,
            "route 0.0.0.0/0 in VRF default via 203.0.113.254 on GigabitEthernet0/0/0/3"
        ),
        "{steps:#?}"
    );
    assert!(has(&steps, "nexthop 203.0.113.254,"));
    assert!(has(&steps, "out/GigabitEthernet0/0/0/3 exit at"));
    assert_eq!(verdict, VerdictKind::Exit);
    // Provenance: the ingress names the config stanza and the interface
    // state record, the route names its line of the route table.
    let ingress = spans_of(&a, "pe1/in/Bundle-Ether10");
    assert!(
        ingress.contains(&"pe1/config:114-120".to_string()),
        "{ingress:?}"
    );
    assert!(ingress.iter().any(|s| s.starts_with("pe1/interfaces:2-")));
    let l = rib_line("S*   0.0.0.0/0");
    assert!(spans_of(&a, "pe1/route").contains(&format!("pe1/rib:{l}-{l}")));
    assert!(
        spans_of(&a, "pe1/nexthop")
            .iter()
            .any(|s| s.starts_with("pe1/arp:"))
    );
}

#[test]
fn equal_cost_paths_are_a_forwarding_choice() {
    let t = twin();
    let a = run(&t, "Bundle-Ether10", "198.51.100.2", "198.51.100.70", 443);
    let v = show(&a);
    assert_eq!(v.len(), 2, "{v:#?}");
    assert!(has(&v[0].1, "via 198.51.100.2 on Bundle-Ether10"));
    assert!(has(&v[1].1, "via 203.0.113.254 on GigabitEthernet0/0/0/3"));
    let counts: Vec<u32> = a
        .branches()
        .flat_map(|b| b.steps.into_iter())
        .filter_map(|s| s.alternative.as_ref().map(|x| x.count))
        .collect();
    assert_eq!(counts, [2, 2]);
    two_ecmp_outcomes(&a);
}

fn a_backup_path_does_not_forward() {
    let t = twin();
    let (_, steps) = only(&run(
        &t,
        "Bundle-Ether10",
        "198.51.100.2",
        "198.51.100.130",
        443,
    ));
    assert!(has(
        &steps,
        "route 198.51.100.128/26 (ospf) in VRF default via 198.51.100.2 on Bundle-Ether10"
    ));
    assert!(!has(&steps, "GigabitEthernet0/0/0/3"));
}

#[test]
fn a_backup_path_with_no_interface_does_not_forward() {
    let mut s = sections();
    let rib = String::from_utf8(s["rib"].0.clone()).unwrap().replace(
        "C    203.0.113.0/24 is directly connected",
        "B    198.51.100.224/27 [20/0] via 198.51.100.2, 1d00h\n                      \
         [20/0] via 203.0.113.254, 1d00h (!)\n\
         C    203.0.113.0/24 is directly connected",
    );
    s.get_mut("rib").unwrap().0 = rib.into_bytes();
    let t = estate_with(s).builder.build().expect("the twin builds");
    let (_, steps) = only(&run(
        &t,
        "Bundle-Ether10",
        "198.51.100.2",
        "198.51.100.230",
        443,
    ));
    assert!(has(
        &steps,
        "route 198.51.100.224/27 (bgp) in VRF default via 198.51.100.2 on Bundle-Ether10"
    ));
    assert!(!has(&steps, "203.0.113.254"), "{steps:#?}");
}

#[test]
fn an_unread_route_line_makes_its_prefix_unknown() {
    crate::cases::check!(
        an_unread_route_line_makes_its_prefix_unknown_case,
        a_backup_path_does_not_forward,
    );
}

fn an_unread_route_line_makes_its_prefix_unknown_case() {
    let t = twin();
    // A route line that the template cannot read.
    let a = run(&t, "Bundle-Ether10", "198.51.100.2", "198.51.100.200", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(
        &steps,
        "route 198.51.100.192/27 in VRF default, no next hop"
    ));
    let l = rib_line("B    198.51.100.192/27");
    assert_eq!(
        spans_of(&a, "pe1/route"),
        ["pe1/config:1-1".to_string(), format!("pe1/rib:{l}-{l}")]
    );
    // A path line that the template cannot read, below a route line that it
    // reads: the route is unknown, not a route with fewer paths.
    let a = run(&t, "Bundle-Ether10", "198.51.100.2", "198.51.100.170", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(
        &steps,
        "route 198.51.100.160/27 in VRF default, no next hop"
    ));
    let l = rib_line("O    198.51.100.160/27") + 1;
    assert_eq!(
        spans_of(&a, "pe1/route"),
        ["pe1/config:1-1".to_string(), format!("pe1/rib:{l}-{l}")]
    );
    // A longer prefix inside a shorter one that is read is not affected.
    let (_, steps) = only(&run(
        &t,
        "Bundle-Ether10",
        "198.51.100.2",
        "198.51.100.130",
        443,
    ));
    assert!(has(&steps, "via 198.51.100.2 on Bundle-Ether10"));
    let notes = &estate().notes["pe1"];
    assert!(notes.contains(&format!(
        "route 198.51.100.192/27 in VRF default, pe1/rib line {} not read: B    198.51.100.192/27 [200/0] via 2001:db8::9, 1d00h",
        rib_line("B    198.51.100.192/27")
    )));
}

#[test]
fn an_unread_line_with_no_prefix_makes_the_vrf_unknown() {
    let t = twin();
    let a = run(&t, "MgmtEth0/RP0/CPU0/0", "192.0.2.63", "192.0.2.64", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(
        &steps,
        "route 0.0.0.0/0 in VRF MGMT, collected route or address rows not read"
    ));
    let l = rib_line("Route table of this VRF");
    assert_eq!(
        spans_of(&a, "pe1/route"),
        ["pe1/config:1-1".to_string(), format!("pe1/rib:{l}-{l}")]
    );
    // An address of the router is still local.
    let (verdict, steps) = only(&run(
        &t,
        "MgmtEth0/RP0/CPU0/0",
        "192.0.2.63",
        "192.0.2.250",
        22,
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
    assert!(has(&steps, "MPP SSH allow"), "{steps:#?}");
}

#[test]
fn the_output_acl_denies_one_flow_and_the_qos_policies_forward() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "Bundle-Ether20.100",
        "192.0.2.20",
        "192.0.2.70",
        23,
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "qos-in/Bundle-Ether20.100"));
    assert!(has(
        &steps,
        "route 192.0.2.64/26 in VRF RED connected on Bundle-Ether20.100"
    ));
    assert!(has(&steps, "denied, ACL pe1:acl:RED-OUT rule RED-OUT/10"));
    let (verdict, steps) = only(&run(
        &t,
        "Bundle-Ether20.100",
        "192.0.2.20",
        "192.0.2.70",
        80,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(
        &steps,
        "permitted, ACL pe1:acl:RED-OUT rule RED-OUT/20"
    ));
    assert!(has(&steps, "qos-out/Bundle-Ether20.100"));
    assert!(has(&steps, "out/Bundle-Ether20.100 no link"));
}

#[test]
fn a_mixed_route_preserves_the_vrf_and_recursive_hop() {
    let forward = "S    192.0.2.192/27 [1/0] via 192.0.2.10, 3d04h";
    let discard = "S    192.0.2.192/27 is directly connected, 3d04h, Null0";
    let mut s = sections();
    let rib = RIB.replace(forward, &format!("{discard}\n{forward}"));
    assert_ne!(rib, RIB);
    s.get_mut("rib").unwrap().0 = rib.into_bytes();
    let t = estate_with(s).builder.build().unwrap();
    let a = run(&t, "Bundle-Ether20.100", "192.0.2.20", "192.0.2.200", 80);
    let paths = show(&a);
    assert_eq!(paths.len(), 2, "{paths:#?}");
    let mut outcomes = std::collections::BTreeSet::new();
    for (verdict, steps) in paths {
        assert!(outcomes.insert(verdict));
        match verdict {
            VerdictKind::Drop => assert!(has(&steps, "discard route 192.0.2.192/27 in VRF RED")),
            VerdictKind::Unknown => {
                assert!(has(&steps, "VRF RED via 192.0.2.10 on Bundle-Ether20.100"));
                assert!(has(&steps, "pe1/nexthop 192.0.2.10,"));
                assert!(has(
                    &steps,
                    "pe1/out/Bundle-Ether20.100 no link on interface Bundle-Ether20.100"
                ));
            }
            _ => panic!("{verdict:?} {steps:?}"),
        }
    }
    assert_eq!(
        a.single_summary(),
        Some(&rsim_engine::Summary::DependsOnPath(
            std::collections::BTreeSet::from([VerdictKind::Drop, VerdictKind::Unknown])
        ))
    );
}

#[test]
fn a_vrf_static_route_resolves_through_the_connected_network() {
    let t = twin();
    let (_, steps) = only(&run(
        &t,
        "Bundle-Ether20.100",
        "192.0.2.20",
        "192.0.2.200",
        80,
    ));
    assert!(
        has(
            &steps,
            "route 192.0.2.192/27 in VRF RED via 192.0.2.10 on Bundle-Ether20.100"
        ),
        "{steps:#?}"
    );
    assert!(has(&steps, "nexthop 192.0.2.10,"));
}

#[test]
fn signed_tcp_flags_match_with_or_without_spaces_and_keep_the_dscp_condition() {
    let permit = " 30 permit tcp any host 203.0.113.10 eq 443\n";
    let line = std::str::from_utf8(CONFIG)
        .unwrap()
        .lines()
        .position(|s| s == permit.trim_end())
        .unwrap()
        + 1;
    let query = |t: &Twin, bits, dscp| {
        let header = Header::request(ip("198.51.100.77"), ip("203.0.113.10"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(bits)
            .with_dscp(dscp);
        Executor::new(t)
            .run(
                &Query::path(t, &header)
                    .with_ingress("pe1", "GigabitEthernet0/0/0/3")
                    .without_reply(),
            )
            .unwrap()
    };

    for mode in ["match-all", "match-any"] {
        for signs in ["+ syn - ack", "+syn -ack", "- ack +syn"] {
            let rule =
                format!(" 25 deny tcp any host 203.0.113.10 eq 443 {mode} {signs} dscp ef\n");
            let t = twin_of_config(permit, &format!("{rule}{permit}"));
            for bits in [0, 2, 6, 16, 18, 255] {
                for dscp in [0, 46] {
                    let syn = bits & 2 != 0;
                    let ack = bits & 16 != 0;
                    let matched = if mode == "match-all" {
                        syn && !ack
                    } else {
                        syn || !ack
                    };
                    let answer = query(&t, bits, dscp);
                    let (verdict, steps) = only(&answer);
                    let source = if dscp == 46 && matched {
                        assert_eq!(verdict, VerdictKind::Drop, "{rule} {bits} {steps:#?}");
                        assert!(has(&steps, "denied, ACL pe1:acl:EDGE-IN rule EDGE-IN/25"));
                        line
                    } else {
                        assert!(has(
                            &steps,
                            "permitted, ACL pe1:acl:EDGE-IN rule EDGE-IN/30"
                        ));
                        assert!(has(&steps, "nexthop 203.0.113.10,"));
                        line + 1
                    };
                    assert!(
                        spans_of(&answer, "pe1/acl-in/GigabitEthernet0/0/0/3")
                            .contains(&format!("pe1/config:{source}-{source}"))
                    );
                }
            }
        }
    }

    let broken = " 25 deny tcp any host 203.0.113.10 eq 443 match-all + syn - dscp ef\n";
    let t = twin_of_config(permit, &format!("{broken}{permit}"));
    assert_eq!(only(&query(&t, 2, 46)).0, VerdictKind::Unknown);
    assert!(has(&only(&query(&t, 2, 0)).1, "EDGE-IN/30"));
    assert!(has(&only(&query(&twin(), 2, 46)).1, "EDGE-IN/30"));
}

#[test]
fn a_later_fragment_matches_the_first_permit_with_matching_ip_conditions() {
    let t = twin();
    for (protocol, dst, entry) in [
        (PROTO_TCP, "203.0.113.10", "EDGE-IN/20"),
        (rsim_core::PROTO_ICMP, "203.0.113.10", "EDGE-IN/50"),
    ] {
        let h = Header::request(ip("198.51.100.77"), ip(dst), protocol).as_later_fragment();
        let q = Query::path(&t, &h)
            .with_ingress("pe1", "GigabitEthernet0/0/0/3")
            .without_reply();
        let a = Executor::new(&t).run(&q).unwrap();
        let (_, steps) = only(&a);
        let sent = |a: &Answer, entry: &str| {
            let b = a.branches().next().unwrap();
            let at = b
                .steps
                .iter()
                .position(|s| s.reason.detail.contains(entry))
                .unwrap();
            let permit = b.steps[at];
            let next = b.steps[at + 1];
            assert_eq!(
                permit.outcome,
                rsim_core::Outcome::Forward(next.function.clone())
            );
            assert_eq!(permit.output, next.input);
            assert!(
                b.steps[at + 1..]
                    .iter()
                    .any(|s| s.function.as_str() == "pe1/route")
            );
        };
        sent(&a, entry);
        for allowed in [true, false] {
            let mut first = Header::request(ip("198.51.100.77"), ip(dst), protocol);
            first.fragment = rsim_core::FieldValue::Known(rsim_core::Fragment::First);
            if protocol == PROTO_TCP {
                first = first
                    .with_src_port(40000)
                    .with_dst_port(if allowed { 80 } else { 22 });
            } else {
                first.icmp_type = rsim_core::FieldValue::Known(if allowed { 8 } else { 0 });
            }
            let q = Query::path(&t, &first)
                .with_ingress("pe1", "GigabitEthernet0/0/0/3")
                .without_reply();
            let first = Executor::new(&t).run(&q).unwrap();
            let (_, path) = only(&first);
            if allowed {
                sent(&first, entry)
            } else {
                assert!(!has(&path, entry) && !has(&path, "pe1/route"), "{path:?}");
                assert!(
                    has(&path, "EDGE-IN/60") || has(&path, "EDGE-IN/70"),
                    "{path:?}"
                );
            }
        }
        assert!(
            has(
                &steps,
                &format!("permitted, ACL pe1:acl:EDGE-IN rule {entry}")
            ),
            "{steps:#?}"
        );
    }
}

#[test]
fn an_unreadable_acl_entry_makes_only_the_packets_that_reach_it_unknown() {
    let t = twin();
    let (_, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/0/3",
        "198.51.100.77",
        "203.0.113.10",
        80,
    ));
    assert!(
        has(&steps, "permitted, ACL pe1:acl:EDGE-IN rule EDGE-IN/20"),
        "{steps:#?}"
    );
    assert!(has(&steps, "nexthop 203.0.113.10,"));
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/0/3",
        "198.51.100.77",
        "203.0.113.10",
        22,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "acl-in/GigabitEthernet0/0/0/3"), "{steps:#?}");
    assert!(has(&steps, "EDGE-IN/60"), "{steps:?}");
    assert!(!has(&steps, "pe1/route"));
}

#[test]
fn what_is_not_lowered_gives_unknown() {
    let t = twin();
    // A VPN route whose next hop is in the default VRF.
    let (verdict, steps) = only(&run(
        &t,
        "Bundle-Ether20.100",
        "192.0.2.20",
        "198.51.100.100",
        80,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(
        &steps,
        "route 198.51.100.96/27 (bgp) in VRF RED, no next hop"
    ));
    // The uRPF line of the interface.
    let (verdict, steps) = only(&run(
        &t,
        "Bundle-Ether20.200",
        "192.0.2.130",
        "192.0.2.129",
        22,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "acl-in/Bundle-Ether20.200"));
    let notes = &estate().notes["pe1"];
    for n in [
        "route 198.51.100.96/27 in VRF RED, next hop in VRF default through a label switched path, not lowered",
        "GigabitEthernet0/0/0/4: VRF BLUE in show vrf all detail, the default VRF in the config, config used",
        "IPv6 route table not collected",
    ] {
        assert!(notes.iter().any(|x| x == n), "{n} is not in {notes:#?}");
    }
}

#[test]
fn a_shut_interface_and_an_interface_with_no_address_are_not_lowered() {
    let doc = iosxr::read_text(CONFIG);
    let cfg = iosxr::read(
        &doc,
        &iosxr::table(&RouteTables::uniform(true, iosxr::dynamic_vrfs(&doc))),
    );
    let (low, _) = iosxr::lower(
        "pe1",
        "pe1/config".into(),
        &iosxr::profile(),
        &cfg,
        &sections(),
        &Default::default(),
    );
    let ids: Vec<String> = low.functions.iter().map(|f| f.id().to_string()).collect();
    for i in [
        "Bundle-Ether10",
        "Bundle-Ether20.100",
        "Bundle-Ether20.200",
        "Loopback0",
        "MgmtEth0/RP0/CPU0/0",
        "GigabitEthernet0/0/0/3",
    ] {
        assert!(ids.contains(&format!("pe1/in/{i}")), "{i}");
    }
    for i in [
        "GigabitEthernet0/0/0/4",
        "Bundle-Ether20",
        "GigabitEthernet0/0/0/0",
    ] {
        assert!(!ids.contains(&format!("pe1/in/{i}")), "{i}");
    }
    let mut ingress = ids
        .iter()
        .filter_map(|f| f.strip_prefix("pe1/in/"))
        .collect::<Vec<_>>();
    ingress.sort_unstable();
    assert_eq!(
        ingress,
        [
            "Bundle-Ether10",
            "Bundle-Ether20.100",
            "Bundle-Ether20.200",
            "GigabitEthernet0/0/0/3",
            "Loopback0",
            "MgmtEth0/RP0/CPU0/0"
        ]
    );
}

#[test]
fn without_sections_each_route_lookup_is_unknown() {
    let t = estate_with(BTreeMap::new())
        .builder
        .build()
        .expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Bundle-Ether10",
        "198.51.100.2",
        "203.0.113.10",
        80,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        steps
            .iter()
            .any(|s| s.contains("bundle_members") && s.contains("Bundle-Ether10")),
        "{steps:?}"
    );
    // Start independently of the unobserved aggregate to check the
    // missing route table, which the first lookup could not reach.
    let (verdict, steps) = only(&run(&t, "Loopback0", "203.0.113.1", "203.0.113.10", 80));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:?}");
    assert!(
        has(
            &steps,
            "route 0.0.0.0/0 in VRF default, vrf route table not collected"
        ),
        "{steps:?}"
    );
}

#[test]
fn two_builds_give_the_same_answers() {
    let (a, b) = (twin(), twin());
    for dst in ["198.51.100.70", "198.51.100.200", "192.0.2.77"] {
        let q = |t: &Twin| run(t, "Bundle-Ether10", "198.51.100.2", dst, 443);
        rsim_test_support::delta::same_path_without_replies(&q(&a), &q(&b));
    }
    assert_eq!(estate().notes, estate().notes);
}

#[test]
fn a_learned_route_keeps_its_protocol() {
    let t = twin();
    let mut kinds = BTreeMap::new();
    for f in t.functions() {
        let any: &dyn std::any::Any = f.as_ref();
        if let Some(rl) = any.downcast_ref::<rsim_functions::RouteLookup>()
            && let Some(fib) = rl.tables.get(&rsim_core::VrfId::new("default"))
        {
            for (p, r) in fib.entries() {
                kinds.insert(p.to_string(), r.kind.name());
            }
        }
    }
    assert_eq!(kinds["198.51.100.64/26"], "ospf");
    assert_eq!(kinds["198.51.100.32/27"], "bgp");
    assert_eq!(kinds["0.0.0.0/0"], "static");
    assert_eq!(kinds["198.51.100.0/30"], "connected");
    assert_eq!(kinds["198.51.100.1/32"], "local");
}

/// The twin with the route lines `lines` above the connected route of
/// 203.0.113.0/24.
fn twin_with_routes(lines: &str) -> Twin {
    let mut s = sections();
    let rib = String::from_utf8(s["rib"].0.clone()).unwrap().replace(
        "C    203.0.113.0/24 is directly connected",
        &format!("{lines}C    203.0.113.0/24 is directly connected"),
    );
    s.get_mut("rib").unwrap().0 = rib.into_bytes();
    estate_with(s).builder.build().expect("the twin builds")
}

#[test]
fn an_ibgp_route_through_a_loopback_forwards_on_the_igp_interface() {
    let a = run(
        &twin(),
        "Bundle-Ether10",
        "198.51.100.2",
        "198.51.100.40",
        80,
    );
    let (_, steps) = only(&a);
    assert!(
        has(
            &steps,
            "route 198.51.100.32/27 (bgp) in VRF default via 198.51.100.2 on Bundle-Ether10"
        ),
        "{steps:#?}"
    );
    let bgp = rib_line("B    198.51.100.32/27");
    let igp = rib_line("O    203.0.113.9/32");
    assert_eq!(
        spans_of(&a, "pe1/route"),
        [
            "pe1/config:1-1".to_string(),
            format!("pe1/rib:{bgp}-{bgp}"),
            format!("pe1/rib:{igp}-{igp}")
        ]
    );
}

#[test]
fn a_next_hop_through_an_igp_with_two_equal_paths_gives_two_alternatives() {
    let t = twin_with_routes("B    198.51.100.248/29 [200/0] via 198.51.100.65, 1d00h\n");
    let a = run(&t, "Bundle-Ether10", "198.51.100.2", "198.51.100.250", 80);
    let routes: Vec<String> = show(&a)
        .into_iter()
        .flat_map(|(_, steps)| steps)
        .filter(|s| s.starts_with("pe1/route "))
        .collect();
    assert_eq!(
        routes,
        [
            "pe1/route 198.51.100.248/29 (bgp) in VRF default via 198.51.100.2 on Bundle-Ether10",
            "pe1/route 198.51.100.248/29 (bgp) in VRF default via 203.0.113.254 on GigabitEthernet0/0/0/3",
        ],
        "{:#?}",
        show(&a)
    );
    two_ecmp_outcomes(&a);
}

#[test]
fn a_collected_route_through_the_default_route_resolves() {
    let t = twin_with_routes("B    198.51.100.240/29 [200/0] via 198.18.0.1, 1d00h\n");
    let (_, steps) = only(&run(
        &t,
        "Bundle-Ether10",
        "198.51.100.2",
        "198.51.100.241",
        80,
    ));
    assert!(
        has(
            &steps,
            "route 198.51.100.240/29 (bgp) in VRF default via 203.0.113.254 on GigabitEthernet0/0/0/3"
        ),
        "{steps:#?}"
    );
    let mut missing = sections();
    missing.get_mut("rib").unwrap().0 = RIB
        .replace(
            "S*   0.0.0.0/0 [1/0] via 203.0.113.254, 3d04h",
            "B    198.51.100.240/29 [200/0] via 198.18.0.1, 1d00h",
        )
        .replace(
            "Gateway of last resort is 203.0.113.254 to network 0.0.0.0",
            "Gateway of last resort is not set",
        )
        .into_bytes();
    let absent = estate_with(missing).builder.build().unwrap();
    let (k, path) = only(&run(
        &absent,
        "Bundle-Ether10",
        "198.51.100.2",
        "198.51.100.241",
        80,
    ));
    assert_eq!(k, VerdictKind::Unknown, "{path:?}");
    assert!(
        has(
            &path,
            "route 198.51.100.240/29 (bgp) in VRF default, next hop not resolved: 198.18.0.1"
        ),
        "{path:?}"
    );
}

#[test]
fn a_resolution_loop_and_a_route_that_is_not_read_give_unknown() {
    let t = twin_with_routes(
        "B    198.51.100.224/28 [200/0] via 198.51.100.250, 1d00h\n\
         B    198.51.100.248/29 [200/0] via 198.51.100.230, 1d00h\n\
         B    198.51.100.208/28 [200/0] via 198.51.100.200, 1d00h\n",
    );
    let (verdict, steps) = only(&run(
        &t,
        "Bundle-Ether10",
        "198.51.100.2",
        "198.51.100.226",
        80,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(
            &steps,
            "route 198.51.100.224/28 (bgp) in VRF default, next hop not resolved: 198.51.100.250"
        ),
        "{steps:#?}"
    );
    let a = run(&t, "Bundle-Ether10", "198.51.100.2", "198.51.100.210", 80);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(
            &steps,
            "route 198.51.100.208/28 (bgp) in VRF default, next hop not resolved: 198.51.100.200"
        ),
        "{steps:#?}"
    );
    let unread = rib_line("B    198.51.100.192/27");
    assert!(
        spans_of(&a, "pe1/route").contains(&format!("pe1/rib:{unread}-{unread}")),
        "{:?}",
        spans_of(&a, "pe1/route")
    );
}

#[test]
fn a_set_query_agrees_with_the_path_query_of_a_member_of_each_part() {
    let t = twin_with_routes(
        "B    198.51.100.248/29 [200/0] via 198.51.100.65, 1d00h\n\
         B    198.51.100.240/29 [200/0] via 198.18.0.1, 1d00h\n\
         B    198.51.100.224/28 [200/0] via 198.51.100.230, 1d00h\n",
    );
    let arena = t.arena(None);
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["198.51.100.2/32".parse().unwrap()]),
        dst_ip: Some(vec!["198.51.100.0/24".parse().unwrap()]),
        protocol: Some(vec![(rsim_core::PROTO_TCP, rsim_core::PROTO_TCP)]),
        src_port: Some(vec![(40000, 40000)]),
        dst_port: Some(vec![(80, 80)]),
        ..rsim_core::SetSpec::default()
    };
    let ex = Executor::new(&t);
    let set = ex
        .run(
            &Query::set(rsim_core::PacketSet::from_spec(&arena, &spec))
                .with_ingress("pe1", "Bundle-Ether10")
                .without_reply(),
        )
        .expect("the query runs");
    let input = rsim_core::PacketSet::from_spec(&arena, &spec);
    crate::assert_partition(&set, &input);
    // These are disjoint longest-match regions of the fixture RIB. ECMP
    // alternatives share an input region and are checked independently.
    for (network, expected) in [
        ("0/32", &["198.51.100.0/30"][..]),
        ("1/32", &["198.51.100.1/32"]),
        ("2/31", &["198.51.100.0/30"]),
        ("4/30", &["0.0.0.0/0"]),
        ("8/29", &["0.0.0.0/0"]),
        ("16/28", &["0.0.0.0/0"]),
        ("32/27", &["via 198.51.100.2 on Bundle-Ether10"]),
        (
            "64/26",
            &[
                "via 198.51.100.2 on Bundle-Ether10",
                "via 203.0.113.254 on GigabitEthernet0/0/0/3",
            ],
        ),
        ("128/27", &["via 198.51.100.2 on Bundle-Ether10"]),
        ("160/27", &["198.51.100.160/27"]),
        ("192/27", &["198.51.100.192/27"]),
        ("224/28", &["next hop not resolved: 198.51.100.230"]),
        ("240/29", &["via 203.0.113.254 on GigabitEthernet0/0/0/3"]),
        (
            "248/29",
            &[
                "via 198.51.100.2 on Bundle-Ether10",
                "via 203.0.113.254 on GigabitEthernet0/0/0/3",
            ],
        ),
    ] {
        let mut region = spec.clone();
        region.dst_ip = Some(vec![format!("198.51.100.{network}").parse().unwrap()]);
        let region = rsim_core::PacketSet::from_spec(&arena, &region);
        let mut covered = vec![input.empty(); expected.len()];
        for branch in set.branches() {
            let flow = branch
                .packets
                .project_original()
                .copy_to(&arena)
                .intersect(&region);
            if flow.is_empty() {
                continue;
            }
            let step = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "pe1/route")
                .unwrap();
            let index = expected
                .iter()
                .position(|key| step.reason.detail.contains(key))
                .unwrap_or_else(|| panic!("{network} {:?}", step.reason));
            assert!(
                covered[index].intersect(&flow).is_empty(),
                "{network} duplicate {:?}",
                step.reason
            );
            covered[index] = covered[index].union(&flow);
        }
        for (i, packets) in covered.iter().enumerate() {
            assert_eq!(packets, &region, "{network} missing {}", expected[i]);
        }
    }
    for part in &set.summary {
        let w = part.packets.witness().expect("a member");
        let one = ex
            .run(
                &Query::path(&t, &w.original)
                    .with_ingress("pe1", "Bundle-Ether10")
                    .without_reply(),
            )
            .expect("the query runs");
        assert_eq!(
            one.single_summary().map(outcome),
            Some(outcome(&part.summary)),
            "{:?}",
            w.original
        );
    }
}

/// The verdict of a summary with its reason code, without the text.
fn outcome(s: &rsim_engine::Summary) -> String {
    match s {
        rsim_engine::Summary::Same(
            v @ (rsim_core::Verdict::Unknown(r) | rsim_core::Verdict::Drop(r)),
        ) => format!("{:?} {:?}", v.kind(), r.code),
        other => format!("{other:?}"),
    }
}

#[test]
fn a_collected_static_route_of_a_vrf_with_no_static_route_of_the_config_is_seeded() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "   192.0.2.192/27 192.0.2.10\n",
        "",
        1,
    );
    let e = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: config.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }]);
    let category = |vrf: &str, p: &str| {
        e.guard["pe1"]
            .iter()
            .find(|r| r.vrf == vrf && r.prefix.to_string() == p)
            .unwrap_or_else(|| panic!("{vrf} {p} not in the guard"))
            .category
    };
    assert_eq!(
        category("RED", "192.0.2.192/27"),
        rsim_guard::Category::Seeded
    );
    assert_eq!(
        category("default", "0.0.0.0/0"),
        rsim_guard::Category::Match
    );
}

fn twin_of_config(from: &str, to: &str) -> Twin {
    let text = String::from_utf8(CONFIG.to_vec()).unwrap();
    assert!(text.contains(from), "{from}");
    assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: text.replacen(from, to, 1).into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }])
    .builder
    .build()
    .expect("the twin builds")
}

#[test]
fn the_output_acl_does_not_filter_the_reply_of_the_router() {
    let mut text = String::from_utf8(CONFIG.to_vec()).unwrap();
    for (from, to) in [
        (
            " 10 deny tcp any any eq telnet\n",
            " 10 deny ipv4 any any\n",
        ),
        (
            "control-plane\n management-plane\n  out-of-band\n   vrf MGMT\n   interface MgmtEth0/RP0/CPU0/0\n    allow SSH\n   !\n  !\n !\n!\n",
            "control-plane\n!\n",
        ),
    ] {
        assert_eq!(text.matches(from).count(), 1, "{from}");
        text = text.replacen(from, to, 1);
    }
    let t = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: text.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }])
    .builder
    .build()
    .expect("the twin builds");
    let h = Header::request(ip("192.0.2.10"), ip("192.0.2.1"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(&t)
        .run(&Query::path(&t, &h).with_ingress("pe1", "Bundle-Ether20.100"))
        .expect("the query runs");
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert_eq!(a.replies.len(), 1);
    let rsim_engine::ReplyResult::Ran(r) = &a.replies[0].result else {
        panic!("{:?}", a.replies[0].result)
    };
    let (verdict, steps) = only(r);
    for text in [
        "pe1/acl-out/Bundle-Ether20.100 reply of the device, ACL pe1:acl:RED-OUT not applied",
        "qos-out/Bundle-Ether20.100",
        "out/Bundle-Ether20.100 no link",
    ] {
        assert!(has(&steps, text), "{text}: {steps:#?}");
    }
    assert_eq!(verdict, VerdictKind::Unknown);
}

#[test]
fn an_acl_entry_with_a_next_hop_is_unknown_before_a_wider_permit() {
    let t = twin_of_config(
        " 30 permit tcp any host 203.0.113.10 eq 443\n",
        " 25 permit ipv4 any host 203.0.113.10 nexthop1 ipv4 192.0.2.1\n 30 permit tcp any host 203.0.113.10 eq 443\n",
    );
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/0/3",
        "198.51.100.77",
        "203.0.113.10",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "acl-in/GigabitEthernet0/0/0/3"));
    assert!(!has(&steps, "pe1/route"));
    // A packet of an entry before it is permitted.
    let (_, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/0/3",
        "198.51.100.77",
        "203.0.113.10",
        80,
    ));
    assert!(
        has(&steps, "permitted, ACL pe1:acl:EDGE-IN rule EDGE-IN/20"),
        "{steps:#?}"
    );
}

#[test]
fn an_unresolved_destination_group_before_a_wider_permit_keeps_routing() {
    let t = twin_of_config(" 70 deny ipv4 any any log\n", " 70 permit ipv4 any any\n");
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/0/3",
        "198.51.100.77",
        "203.0.113.10",
        22,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:?}");
    assert!(has(&steps, "pe1/route 203.0.113.0/24"), "{steps:?}");
    assert!(has(&steps, "nexthop 203.0.113.10,"), "{steps:?}");
    let acl = "ipv4 access-list EDGE-IN";
    for (member, permit) in [("203.0.113.10", true), ("203.0.113.11", false)] {
        let config = format!("object-group network ipv4 INTERNAL\n host {member}\n!\n{acl}");
        let t = twin_of_config(acl, &config);
        let (kind, steps) = only(&run(
            &t,
            "GigabitEthernet0/0/0/3",
            "198.51.100.77",
            "203.0.113.10",
            22,
        ));
        assert!(
            has(&steps, if permit { "EDGE-IN/60" } else { "EDGE-IN/70" }),
            "{steps:?}"
        );
        assert_eq!(has(&steps, "pe1/route"), permit, "{steps:?}");
        if !permit {
            assert_eq!(kind, VerdictKind::Drop);
        }
    }
}

#[test]
fn an_unhandled_line_of_a_vrf_makes_only_the_packets_of_its_vrf_unknown() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "vrf RED\n description tenant red\n",
        "vrf RED\n description tenant red\n fallback-vrf default\n",
        1,
    );
    let line = u32::try_from(
        config
            .lines()
            .position(|l| l == " fallback-vrf default")
            .unwrap()
            + 1,
    )
    .unwrap();
    let t = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: config.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }])
    .builder
    .build()
    .expect("the twin builds");
    let red = run(&t, "Bundle-Ether20.100", "192.0.2.20", "192.0.2.200", 80);
    let (verdict, steps) = only(&red);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, "vrf RED/fallback-vrf default not lowered"),
        "{steps:#?}"
    );
    assert!(
        spans_of(&red, "pe1/acl-in/Bundle-Ether20.100")
            .contains(&format!("pe1/config:{line}-{line}"))
    );
    let blue = |t: &Twin| {
        show(&run(
            t,
            "Bundle-Ether20.200",
            "192.0.2.140",
            "192.0.2.20",
            80,
        ))
    };
    assert!(
        blue(&t)
            .iter()
            .all(|(_, s)| !has(s, "vrf RED/fallback-vrf default")),
        "{:#?}",
        blue(&t)
    );
    // The default VRF keeps its answers.
    // The span line of the step `pe1/local/gate` follows the inserted line.
    let default = |t: &Twin| {
        show(&run(t, "Bundle-Ether10", "198.51.100.2", "203.0.113.1", 80))
            .into_iter()
            .map(|(v, steps)| {
                let steps: Vec<String> = steps
                    .into_iter()
                    .map(|s| match s.rsplit_once(", line ") {
                        Some((head, _)) if s.starts_with("pe1/local/gate") => head.to_string(),
                        _ => s,
                    })
                    .collect();
                (v, steps)
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(default(&t), default(&twin()));
}

use rsim_test_support::spans;

const RIB_IPV6: &str = "\
Tue Nov 17 10:00:02.000 UTC

Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
       U - per-user static route, o - ODR, L - local, G  - DAGR, l - LISP

Gateway of last resort is not set

L    2001:db8::1/128 is directly connected,
      3d04h, Loopback0
C    2001:db8:10::/64 is directly connected,
      3d04h, Bundle-Ether10
L    2001:db8:10::1/128 is directly connected,
      3d04h, Bundle-Ether10
S    2001:db8:100::/48
      [1/0] via 2001:db8:10::2, 1d00h
B    2001:db8:200::/48
      [20/0] via fe80::200:5eff:fe00:5311, 1d00h, Bundle-Ether10
";

const IPV6_NEIGHBORS: &str = "\
Tue Nov 17 10:00:02.000 UTC
IPv6 Address                             Age Link-layer Addr State Interface            Location
2001:db8:10::2                            12 0000.5e00.5311  REACH Bundle-Ether10       0/RP0/CPU0
fe80::200:5eff:fe00:5311                  45 0000.5e00.5311  REACH Bundle-Ether10       0/RP0/CPU0
[Mcast adjacency]                          - 0000.0000.0000  REACH Bundle-Ether10       0/RP0/CPU0
";

fn ipv6_sections() -> BTreeMap<String, (Vec<u8>, String)> {
    let mut s = sections();
    for (name, text) in [("rib_ipv6", RIB_IPV6), ("ipv6_neighbors", IPV6_NEIGHBORS)] {
        s.insert(
            name.to_string(),
            (text.as_bytes().to_vec(), format!("pe1/{name}")),
        );
    }
    s
}

/// The raw fixture has IPv4 only on the customer ports. Enable IPv6
/// where a test exercises the route table behind that ingress.
fn enabled_config() -> String {
    let mut config = std::str::from_utf8(CONFIG).unwrap().to_string();
    for port in [
        "GigabitEthernet0/0/0/3",
        "Bundle-Ether20.100",
        "Bundle-Ether20.200",
    ] {
        let header = format!("\ninterface {port}\n");
        assert!(config.contains(&header));
        config = config.replacen(&header, &format!("{header} ipv6 enable\n"), 1);
    }
    config
}

fn enabled_estate(sections: BTreeMap<String, (Vec<u8>, String)>) -> Estate {
    assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: enabled_config().into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections,
    }])
}

#[test]
fn an_xr_port_needs_its_own_family_enabled_even_with_a_complete_remote_route() {
    let ingress = "GigabitEthernet0/0/0/3";
    for enabled in [false, true, false] {
        let e = if enabled {
            enabled_estate(ipv6_sections())
        } else {
            estate_with(ipv6_sections())
        };
        let t = e.builder.build().unwrap();
        let packet = Header::request(ip("2001:db8:99::9"), ip("2001:db8::1"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
        let answer = Executor::new(&t)
            .run(&Query::path(&t, &packet).with_ingress("pe1", ingress))
            .unwrap();
        let (kind, steps) = only(&answer);
        assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
        assert!(answer.replies.is_empty());
        if enabled {
            assert!(has(&steps, "2001:db8::1/128, address of pe1"));
            assert!(has(&steps, "MPP HTTPS default deny"), "{steps:?}");
        } else {
            assert!(
                has(&steps, "IPv6 processing disabled on GigabitEthernet0/0/0/3"),
                "{steps:?}"
            );
            assert!(!has(&steps, "pe1/route"));
        }
        let data = run(&t, ingress, "2001:db8:99::9", "2001:db8::1", 9443);
        assert_eq!(
            only(&data).0,
            if enabled {
                VerdictKind::Deliver
            } else {
                VerdictKind::Drop
            }
        );
        let v4 = run(&t, "Bundle-Ether10", "198.51.100.2", "198.51.100.1", 443);
        assert_eq!(only(&v4).0, VerdictKind::Drop, "{:?}", only(&v4).1);
        assert!(has(&only(&v4).1, "MPP HTTPS default deny"));
        let data4 = run(&t, "Bundle-Ether10", "198.51.100.2", "198.51.100.1", 9443);
        assert_eq!(only(&data4).0, VerdictKind::Deliver, "{:?}", only(&data4).1);
    }
}

#[test]
fn an_xr_family_can_be_proved_by_either_operational_source() {
    // The configuration lacks the address of the receiving interface.
    // The independent destination is a loopback of this router.
    let config = std::str::from_utf8(CONFIG)
        .unwrap()
        .replace(" ipv4 address 198.51.100.1 255.255.255.252\n", "");
    for (iface, rib, expected) in [
        (false, false, VerdictKind::Drop),
        (true, false, VerdictKind::Deliver),
        (false, true, VerdictKind::Deliver),
        (true, true, VerdictKind::Deliver),
        (false, false, VerdictKind::Drop),
    ] {
        let mut sections = ipv6_sections();
        if !iface {
            let text = include_str!("../fixtures/iosxr/interfaces.txt")
                .replace("  Internet address is 198.51.100.1/30\n", "");
            sections.get_mut("interfaces").unwrap().0 = text.into_bytes();
        }
        if !rib {
            let text = RIB
                .lines()
                .filter(|row| !row.contains("directly connected, 3d04h, Bundle-Ether10"))
                .collect::<Vec<_>>()
                .join("\n");
            sections.get_mut("rib").unwrap().0 = text.into_bytes();
        }
        let t = assemble(vec![Input::Iosxr {
            name: "pe1".into(),
            config: config.as_bytes().to_vec(),
            file: "pe1/config".into(),
            collected: Collected::default(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        let https = run(&t, "Bundle-Ether10", "198.51.100.2", "203.0.113.1", 443);
        assert_eq!(only(&https).0, VerdictKind::Drop);
        assert_eq!(has(&only(&https).1, "MPP HTTPS default deny"), iface || rib);
        let a = run(&t, "Bundle-Ether10", "198.51.100.2", "203.0.113.1", 9443);
        let (kind, steps) = only(&a);
        assert_eq!(kind, expected, "{iface} {rib} {steps:?}");
        if rib {
            assert!(
                spans_of(&a, "pe1/in/Bundle-Ether10")
                    .iter()
                    .any(|span| span.starts_with("pe1/rib:"))
            );
        } else if iface {
            assert!(
                spans_of(&a, "pe1/in/Bundle-Ether10")
                    .iter()
                    .any(|span| span.starts_with("pe1/interfaces:"))
            );
        } else {
            assert!(has(&steps, "IPv4 processing disabled"));
        }
        let v6 = run(
            &t,
            "Bundle-Ether10",
            "2001:db8:10::9",
            "2001:db8:10::1",
            443,
        );
        assert_eq!(only(&v6).0, VerdictKind::Drop);
        assert!(has(&only(&v6).1, "MPP HTTPS default deny"));
        let data6 = run(
            &t,
            "Bundle-Ether10",
            "2001:db8:10::9",
            "2001:db8:10::1",
            9443,
        );
        assert_eq!(only(&data6).0, VerdictKind::Deliver);
    }
}

#[test]
fn with_the_ipv6_route_table_an_ipv6_packet_follows_the_collected_routes() {
    let e = enabled_estate(ipv6_sections());
    assert!(
        !e.notes["pe1"]
            .iter()
            .any(|n| n == "IPv6 route table not collected")
    );
    let t = e.builder.build().expect("the twin builds");
    let local = Header::request(ip("2001:db8:10::9"), ip("2001:db8:10::1"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let inferred = Executor::new(&t)
        .run(&Query::path(&t, &local).without_reply())
        .unwrap();
    let (kind, steps) = only(&inferred);
    assert_eq!(kind, VerdictKind::Drop);
    assert!(has(&steps, "MPP HTTPS default deny"));
    assert!(has(&steps, "pe1/in/Bundle-Ether10"), "{steps:#?}");
    assert!(
        has(&steps, "pe1/route 2001:db8:10::1/128, address of pe1"),
        "{steps:#?}"
    );
    let routed = Header::request(ip("2001:db8:10::9"), ip("2001:db8:ffff::1"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let inferred_routed = Executor::new(&t)
        .run(&Query::path(&t, &routed).without_reply())
        .unwrap();
    let (kind, steps) = only(&inferred_routed);
    assert_eq!(kind, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "pe1/in/Bundle-Ether10"), "{steps:#?}");
    assert!(has(&steps, "no route in VRF default"), "{steps:#?}");
    let from = "GigabitEthernet0/0/0/3";
    let (verdict, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8:100::1", 443));
    assert!(has(&steps, "route 2001:db8:100::/48"), "{steps:#?}");
    assert!(
        has(&steps, "pe1/out/Bundle-Ether10"),
        "{verdict:?} {steps:#?}"
    );
    let (_, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8:200::1", 443));
    assert!(has(&steps, "pe1/out/Bundle-Ether10"), "{steps:#?}");
    let (_, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8::1", 443));
    assert!(
        has(&steps, "pe1/route 2001:db8::1/128, address of pe1"),
        "{steps:#?}"
    );
    let (verdict, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8:ffff::1", 443));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "no route in VRF default"), "{steps:#?}");

    let category = |e: &Estate, p: &str| {
        e.guard["pe1"]
            .iter()
            .find(|r| r.vrf == "default" && r.prefix.to_string() == p)
            .unwrap_or_else(|| panic!("{p} not in the guard"))
            .category
    };
    let e = estate_with(ipv6_sections());
    use rsim_guard::Category::{Match, Seeded};
    assert_eq!(category(&e, "2001:db8:10::/64"), Match);
    assert_eq!(category(&e, "2001:db8:10::1/128"), Match);
    assert_eq!(category(&e, "2001:db8::1/128"), Match);
    assert_eq!(category(&e, "2001:db8:100::/48"), Seeded);
    let bgp = e.guard["pe1"]
        .iter()
        .find(|r| r.prefix.to_string() == "2001:db8:200::/48")
        .expect("the BGP route is in the guard");
    assert_eq!(
        (bgp.category.name(), bgp.reason.as_str()),
        ("only_collected", "")
    );
    assert_eq!(category(&e, "0.0.0.0/0"), Match);

    // The IPv6 static route of the config is a candidate of the guard.
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "router static\n",
        "router static\n address-family ipv6 unicast\n  2001:db8:100::/48 2001:db8:10::2\n !\n",
        1,
    );
    let e = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: config.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: ipv6_sections(),
    }]);
    assert_eq!(category(&e, "2001:db8:100::/48"), Match);
}

#[test]
fn missing_ipv6_routes_preserve_local_addresses_and_leave_transit_unknown() {
    let e = enabled_estate(sections());
    assert!(
        e.notes["pe1"]
            .iter()
            .any(|n| n == "IPv6 route table not collected")
    );
    let t = e.builder.build().expect("the twin builds");
    let local = run(
        &t,
        "GigabitEthernet0/0/0/3",
        "2001:db8:99::9",
        "2001:db8::1",
        443,
    );
    assert_eq!(only(&local).0, VerdictKind::Drop, "{:?}", only(&local).1);
    assert!(has(&only(&local).1, "2001:db8::1/128, address of pe1"));
    assert!(has(&only(&local).1, "MPP HTTPS default deny"));
    let data = run(
        &t,
        "GigabitEthernet0/0/0/3",
        "2001:db8:99::9",
        "2001:db8::1",
        9443,
    );
    assert_eq!(only(&data).0, VerdictKind::Deliver, "{:?}", only(&data).1);
    let a = run(
        &t,
        "GigabitEthernet0/0/0/3",
        "2001:db8:99::9",
        "2001:db8:100::1",
        443,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(
            &steps,
            "route ::/0 in VRF default, vrf route table not collected"
        ),
        "{steps:#?}"
    );
}

/// The twin of the config with `from` replaced by `to`, with the IPv6
/// sections.
fn ipv6_twin_with(from: &str, to: &str) -> Twin {
    let text = enabled_config();
    assert!(text.contains(from), "{from}");
    assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: text.replacen(from, to, 1).into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: ipv6_sections(),
    }])
    .builder
    .build()
    .expect("the twin builds")
}

#[test]
fn an_ipv6_access_list_filters_the_ipv6_packets_of_its_interface() {
    let t2 = ipv6_twin_with(
        " ipv4 access-group EDGE-IN ingress\n",
        " ipv4 access-group EDGE-IN ingress\n ipv6 access-group EDGE6-IN ingress\n",
    );
    let from = "GigabitEthernet0/0/0/3";
    // The list of the fixture permits each IPv6 packet.
    let (_, steps) = only(&run(&t2, from, "2001:db8:99::9", "2001:db8:100::1", 80));
    assert!(has(&steps, "rule ipv6 EDGE6-IN/10"), "{steps:#?}");
    assert!(has(&steps, "pe1/out/Bundle-Ether10"), "{steps:#?}");

    let text = enabled_config()
        .replacen(
            "ipv6 access-list EDGE6-IN\n 10 permit ipv6 any any\n",
            "ipv6 access-list EDGE6-IN\n 10 permit tcp 2001:db8:99::/48 any eq 443\n 20 deny tcp any host 2001:db8:100::5\n 30 permit icmpv6 any any echo-request\n",
            1,
        )
        .replacen(
            " ipv4 access-group EDGE-IN ingress\n",
            " ipv6 access-group EDGE6-IN ingress\n",
            1,
        );
    let t = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: text.as_bytes().to_vec(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: ipv6_sections(),
    }])
    .builder
    .build()
    .expect("the twin builds");
    let (_, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8:100::1", 443));
    assert!(has(&steps, "rule ipv6 EDGE6-IN/10"), "{steps:#?}");
    assert!(has(&steps, "pe1/out/Bundle-Ether10"), "{steps:#?}");
    let (verdict, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8:100::1", 80));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    let (verdict, steps) = only(&run(&t, from, "2001:db8:1::9", "2001:db8:100::5", 443));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "rule ipv6 EDGE6-IN/20"), "{steps:#?}");
    // With no IPv4 list on the interface, the IPv4 packets pass.
    let (_, steps) = only(&run(&t, from, "198.51.100.9", "192.0.2.1", 23));
    assert!(has(&steps, "IPv4 not filtered"), "{steps:#?}");
    // IOS-XR permits the neighbour solicitation after the last entry.
    let icmp = |t: &Twin, ty: u8| {
        let mut h = Header::request(ip("2001:db8:1::9"), ip("2001:db8:100::1"), 58);
        h.icmp_type = rsim_core::FieldValue::Known(ty);
        let a = Executor::new(t)
            .run(&Query::path(t, &h).with_ingress("pe1", from).without_reply())
            .expect("the query runs");
        only(&a)
    };
    let denied = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        file: "pe1/config".into(),
        config: text
            .replacen(
                " 30 permit icmpv6 any any echo-request",
                " 25 deny icmpv6 any any\n 30 permit icmpv6 any any echo-request",
                1,
            )
            .into_bytes(),
        collected: Collected::default(),
        sections: ipv6_sections(),
    }])
    .builder
    .build()
    .unwrap();
    for ty in [135, 136] {
        let (k, path) = icmp(&t, ty);
        assert_eq!(k, VerdictKind::Unknown, "{path:?}");
        assert!(
            has(&path, &format!("implicit permit of ICMPv6 type {ty}"))
                && has(
                    &path,
                    "pe1/out/Bundle-Ether10 no link on interface Bundle-Ether10"
                ),
            "{path:?}"
        );
        let (k, path) = icmp(&denied, ty);
        assert_eq!(k, VerdictKind::Drop, "{path:?}");
        assert!(
            has(&path, "rule ipv6 EDGE6-IN/25") && !has(&path, "pe1/route"),
            "{path:?}"
        );
    }
    let (_, steps) = icmp(&t, 135);
    assert!(
        has(&steps, "implicit permit of ICMPv6 type 135"),
        "{steps:#?}"
    );
    let (_, steps) = icmp(&t, 128);
    assert!(has(&steps, "rule ipv6 EDGE6-IN/30"), "{steps:#?}");
    let (verdict, steps) = icmp(&t, 129);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
}

#[test]
fn a_vrf_that_the_rib_guard_does_not_compare_has_its_reason() {
    use rsim_ingest::collected::ROUTES_NOT_READ;
    use rsim_ingest::route_tables::TABLE_NOT_COLLECTED;
    let e = estate();
    let unguarded = &e.unguarded["pe1"];
    assert_eq!(
        unguarded.get("MGMT").map(String::as_str),
        Some(ROUTES_NOT_READ)
    );
    for r in &e.guard["pe1"] {
        assert!(!unguarded.contains_key(&r.vrf), "{}", r.vrf);
    }
    let e = estate_with(BTreeMap::new());
    assert!(!e.guard.contains_key("pe1"));
    assert_eq!(
        e.unguarded["pe1"].get("default").map(String::as_str),
        Some(TABLE_NOT_COLLECTED)
    );
}

#[test]
fn a_vrf_that_only_the_ipv6_section_prints_has_an_ipv6_table_and_no_ipv4_table() {
    use rsim_ingest::route_tables::TABLE_NOT_COLLECTED;
    let (head, _) = RIB.split_once("VRF: RED").unwrap();
    let mut s = ipv6_sections();
    s.insert("rib".into(), (head.as_bytes().to_vec(), "pe1/rib".into()));
    let v6 = format!("{RIB_IPV6}\nVRF: RED\n\nGateway of last resort is not set\n\n");
    s.insert("rib_ipv6".into(), (v6.into_bytes(), "pe1/rib_ipv6".into()));
    // Isolate route-table coverage from the unsupported BLUE uRPF gate.
    let config = enabled_config().replace(" ipv4 verify unicast source reachable-via rx\n", "");
    let e = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        file: "pe1/config".into(),
        config: config.into_bytes(),
        collected: Collected::default(),
        sections: s,
    }]);
    assert_eq!(
        e.unguarded["pe1"].get("RED").map(String::as_str),
        Some(TABLE_NOT_COLLECTED)
    );
    let t = e.builder.build().expect("the twin builds");
    let red = "Bundle-Ether20.100";
    let (verdict, steps) = only(&run(&t, red, "192.0.2.20", "203.0.113.70", 443));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    let (verdict, steps) = only(&run(&t, red, "2001:db8:99::9", "2001:db8:300::1", 443));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "no route in VRF RED"), "{steps:#?}");
    let blue = "Bundle-Ether20.200";
    let (verdict, steps) = only(&run(&t, blue, "2001:db8:99::9", "2001:db8:300::1", 443));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    for (port, src, dst, vrf) in [
        (red, "192.0.2.20", "203.0.113.70", "RED"),
        (blue, "2001:db8:99::9", "2001:db8:300::1", "BLUE"),
    ] {
        let a = run(&t, port, src, dst, 443);
        let b = a.branches().next().unwrap();
        let step = b.steps.last().unwrap();
        assert_eq!(step.function.as_str(), "pe1/route", "{vrf} {:?}", show(&a));
        assert_eq!(
            step.reason.code,
            rsim_core::ReasonCode::NotCollected,
            "{:?}",
            step.reason
        );
        assert!(
            step.reason
                .detail
                .contains(&format!("in VRF {vrf}, vrf route table not collected")),
            "{:?}",
            step.reason
        );
    }
}

#[test]
fn a_vrf_header_with_no_route_is_an_empty_collected_table() {
    let (head, _) = RIB.split_once("VRF: RED").unwrap();
    let text = format!("{head}VRF: RED\n\nGateway of last resort is not set\n\n");
    let mut s = sections();
    s.insert("rib".into(), (text.into_bytes(), "pe1/rib".into()));
    assert!(iosxr::rib_vrfs(&s).contains("RED"));
    let e = estate_with(s);
    assert!(!e.unguarded["pe1"].contains_key("RED"), "{:?}", e.unguarded);
    let t = e.builder.build().unwrap();
    let (k, path) = only(&run(
        &t,
        "Bundle-Ether20.100",
        "192.0.2.20",
        "203.0.113.70",
        443,
    ));
    assert_eq!(k, VerdictKind::Drop, "{path:?}");
    assert!(has(&path, "no route in VRF RED"), "{path:?}");
}

#[test]
fn the_last_static_in_red_withdraws_in_each_collected_family() {
    use rsim_ingest::scenario::{Layer, SourcePatch, StanzaOp, Step};
    for ipv6 in [false, true] {
        let (family, subnet, host, src) = if ipv6 {
            (
                "ipv6",
                "2001:db8:20::/64",
                "2001:db8:20::9",
                "2001:db8:20::2",
            )
        } else {
            ("ipv4", "192.0.2.0/26", "192.0.2.10", "192.0.2.20")
        };
        let prefix = format!("{host}/{}", if ipv6 { 128 } else { 32 });
        let line = format!("{prefix} Null0");
        let config = std::str::from_utf8(CONFIG)
            .unwrap()
            .replace(
                " vrf RED\n  address-family ipv4 unicast\n   192.0.2.192/27 192.0.2.10",
                &format!(" vrf RED\n  address-family {family} unicast\n   {line}"),
            )
            .replace(
                "interface Bundle-Ether20.100\n vrf RED\n",
                "interface Bundle-Ether20.100\n vrf RED\n ipv6 address 2001:db8:20::1/64\n",
            );
        let mut sections = ipv6_sections();
        let discard = format!("S    {prefix} is directly connected, 3d04h, Null0");
        let rib = if ipv6 {
            let v6 = format!(
                "{RIB_IPV6}\nVRF: RED\n\nGateway of last resort is not set\n\nC    {subnet} is directly connected, 3d04h, Bundle-Ether20.100\n{discard}\n"
            );
            sections.insert("rib_ipv6".into(), (v6.into_bytes(), "pe1/rib_ipv6".into()));
            RIB.split_once("VRF: RED").unwrap().0.to_string()
        } else {
            RIB.replace("S    192.0.2.192/27 [1/0] via 192.0.2.10, 3d04h", &discard)
        };
        sections.insert("rib".into(), (rib.into_bytes(), "pe1/rib".into()));
        let inputs = vec![Input::Iosxr {
            name: "pe1".into(),
            config: config.into_bytes(),
            file: "pe1/config".into(),
            collected: Collected::default(),
            sections,
        }];
        let base = assemble(inputs.clone());
        assert!(
            base.guard["pe1"].iter().any(|r| r.vrf == "RED"
                && r.prefix.to_string() == prefix
                && r.category == rsim_guard::Category::Match),
            "{:?}",
            base.guard["pe1"]
                .iter()
                .filter(|r| r.vrf == "RED")
                .collect::<Vec<_>>()
        );
        let layer = Layer::Source(SourcePatch::PatchStanza {
            device: "pe1".into(),
            section: "config".into(),
            path: vec![
                Step::new("router static"),
                Step::new("vrf RED"),
                Step::new(format!("address-family {family} unicast")),
                Step::new(line),
            ],
            op: StanzaOp::Delete,
        });
        let e = rsim_test_support::delta::assemble_scenario(
            inputs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[layer],
        )
        .unwrap();
        let prior = base.builder.build().unwrap();
        let (k, path) = only(&run(&prior, "Bundle-Ether20.100", src, host, 443));
        assert_eq!(k, VerdictKind::Drop, "{path:?}");
        assert!(
            has(&path, &format!("discard route {prefix} in VRF RED")),
            "{path:?}"
        );
        let t = e.builder.build().unwrap();
        let (_, steps) = only(&run(&t, "Bundle-Ether20.100", src, host, 443));
        assert!(has(&steps, subnet), "{steps:?}");
        assert!(
            !has(&steps, &prefix) && !has(&steps, "discard route"),
            "{steps:?}"
        );
        assert!(
            steps.iter().any(|s| s.starts_with("pe1/route ")
                && s.contains("in VRF RED")
                && s.contains("Bundle-Ether20.100")),
            "{steps:?}"
        );
        assert!(has(&steps, &format!("pe1/nexthop {host}")), "{steps:?}");
    }
}

#[test]
fn a_conditional_discard_is_unknown_in_the_ios_guard() {
    let config = std::str::from_utf8(CONFIG)
        .unwrap()
        .replace("192.0.2.192/27 192.0.2.10", "192.0.2.192/27 Null0 track 5");
    let e = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: config.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }]);
    let row = e.guard["pe1"]
        .iter()
        .find(|r| r.vrf == "RED" && r.prefix.to_string() == "192.0.2.192/27")
        .unwrap();
    assert!(row.computed.as_ref().unwrap().unknown.is_some(), "{row:?}");
    let cause = row.computed.as_ref().unwrap().unknown.as_deref().unwrap();
    assert!(cause.contains("track") && cause.contains('5'), "{row:?}");
    let recovered = estate();
    let row = recovered.guard["pe1"]
        .iter()
        .find(|r| r.vrf == "RED" && r.prefix.to_string() == "192.0.2.192/27")
        .unwrap();
    assert_eq!(row.category, rsim_guard::Category::Match, "{row:?}");
    assert_eq!(
        row.computed.as_ref().unwrap().next_hops,
        ["192.0.2.10@Bundle-Ether20.100"]
    );
}

#[test]
fn an_unread_ipv6_line_preserves_the_ipv4_output_acl() {
    for (before, after, scoped) in [
        ("", "VRF: RED\nunread status\n", true),
        ("unread status\n", "VRF: RED\n", false),
    ] {
        let mut sections = ipv6_sections();
        sections.get_mut("rib_ipv6").unwrap().0 =
            format!("{before}{RIB_IPV6}\n{after}").into_bytes();
        let t = enabled_estate(sections).builder.build().unwrap();
        let red = "Bundle-Ether20.100";
        let (verdict, steps) = only(&run(&t, red, "192.0.2.20", "192.0.2.70", 23));
        assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
        assert!(
            has(&steps, "denied, ACL pe1:acl:RED-OUT rule RED-OUT/10"),
            "{steps:#?}"
        );
        let a = run(&t, red, "2001:db8:99::9", "2001:db8:300::1", 443);
        let (verdict, steps) = only(&a);
        assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
        assert!(
            has(
                &steps,
                "route ::/0 in VRF RED, collected route or address rows not read"
            ),
            "{steps:#?}"
        );
        assert!(
            spans_of(&a, "pe1/route")
                .iter()
                .any(|s| s.starts_with("pe1/rib_ipv6:"))
        );
        let from = "GigabitEthernet0/0/0/3";
        let (_, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8:100::1", 443));
        assert_eq!(has(&steps, "pe1/out/Bundle-Ether10"), scoped, "{steps:#?}");
        let (_, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8::1", 443));
        assert!(
            has(&steps, "pe1/route 2001:db8::1/128, address of pe1"),
            "{steps:#?}"
        );
    }
}

#[test]
fn an_unread_ipv6_path_affects_only_its_prefix() {
    let mut sections = ipv6_sections();
    sections.get_mut("rib_ipv6").unwrap().0 =
        format!("{RIB_IPV6}S    2001:db8:300::/48\n      unread path\n").into_bytes();
    let t = enabled_estate(sections).builder.build().unwrap();
    let send = |dst| {
        only(&run(
            &t,
            "GigabitEthernet0/0/0/3",
            "2001:db8:99::9",
            dst,
            443,
        ))
    };
    let (verdict, steps) = send("2001:db8:300::1");
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "2001:db8:300::/48"), "{steps:#?}");
    assert!(has(&send("2001:db8:100::1").1, "pe1/out/Bundle-Ether10"));
    assert!(has(&send("2001:db8:400::1").1, "no route in VRF default"));
}

#[test]
fn the_default_gateway_of_a_skipped_router_remains_inside_the_twin() {
    for (addresses, expected) in [
        (vec![], VerdictKind::Exit),
        (vec![ip("203.0.113.254")], VerdictKind::Unknown),
    ] {
        let t = assemble(vec![
            Input::Iosxr {
                name: "pe1".into(),
                config: CONFIG.to_vec(),
                file: "pe1/config".into(),
                collected: Collected::default(),
                sections: sections(),
            },
            Input::Skipped {
                name: "sw9".into(),
                addresses,
            },
        ])
        .builder
        .build()
        .unwrap();
        let a = run(&t, "Bundle-Ether10", "198.51.100.2", "192.0.2.77", 443);
        default_exit(
            &a,
            expected == VerdictKind::Exit,
            Some("sw9: configuration unavailable"),
        );
        assert_eq!(only(&a).0, expected);
    }
}

#[test]
fn vpnv4_policy_affects_imports_and_leaves_global_ipv6_alone() {
    let estate = estate_with(ipv6_sections());
    let row = |vrf: &str, prefix: &str| {
        estate.guard["pe1"]
            .iter()
            .find(|r| r.vrf == vrf && r.prefix.to_string() == prefix)
            .unwrap()
    };
    let default = row("default", "2001:db8:200::/48");
    assert_eq!(
        (default.category.name(), default.reason.as_str()),
        ("only_collected", "")
    );
    let import = row("RED", "198.51.100.96/27");
    assert_eq!(
        (import.category.name(), import.reason.as_str()),
        (
            "not_computed",
            "bgp gap: address-family vpnv4 unicast in vrf RED on pe1"
        )
    );
}

#[test]
fn an_xr_local_address_without_interface_or_rib_evidence_is_unknown() {
    let build = |status: Option<&str>, connected: bool| {
        let config = b"hostname pe1\ninterface GigabitEthernet0/0/0/0\n ipv4 address 192.0.2.1 255.255.255.252\n!\ninterface GigabitEthernet0/0/0/1\n ipv4 address 198.51.100.1 255.255.255.252\n!\n";
        let mut rib = String::from(
            "VRF: default\nC    192.0.2.0/30 is directly connected, 3d04h, GigabitEthernet0/0/0/0\nL    192.0.2.1/32 is directly connected, 3d04h, GigabitEthernet0/0/0/0\n",
        );
        if connected {
            rib.push_str("C    198.51.100.0/30 is directly connected, 3d04h, GigabitEthernet0/0/0/1\nL    198.51.100.1/32 is directly connected, 3d04h, GigabitEthernet0/0/0/1\n");
        }
        let mut sections =
            BTreeMap::from([("rib".to_string(), (rib.into_bytes(), "pe1/rib".to_string()))]);
        if let Some(state) = status {
            let text = format!(
                "GigabitEthernet0/0/0/0 is up, line protocol is up\n  Hardware is Gigabit Ethernet, address is 0000.5e00.5301\n\nGigabitEthernet0/0/0/1 is {state}, line protocol is {state}\n  Hardware is Gigabit Ethernet, address is 0000.5e00.5302\n"
            );
            sections.insert(
                "interfaces".into(),
                (text.into_bytes(), "pe1/interfaces".into()),
            );
        }
        assemble(vec![Input::Iosxr {
            name: "pe1".into(),
            config: config.to_vec(),
            file: "pe1/config".into(),
            collected: Collected::default(),
            sections,
        }])
        .builder
        .build()
        .unwrap()
    };
    for (state, connected, expected) in [
        (Some("up"), true, VerdictKind::Deliver),
        (None, true, VerdictKind::Deliver),
        (Some("down"), false, VerdictKind::Drop),
        (None, false, VerdictKind::Unknown),
    ] {
        let t = build(state, connected);
        let ask = |ip| only(&run(&t, "GigabitEthernet0/0/0/0", "192.0.2.2", ip, 22));
        assert_eq!(ask("192.0.2.1").0, VerdictKind::Deliver);
        assert_eq!(ask("203.0.113.1").0, VerdictKind::Drop);
        let (kind, steps) = ask("198.51.100.1");
        assert_eq!(kind, expected, "{state:?} {steps:#?}");
        if expected == VerdictKind::Unknown {
            assert!(has(&steps, "GigabitEthernet0/0/0/1"), "{steps:#?}");
        }
    }
}

#[test]
fn a_configured_gateway_with_no_active_router_is_still_internal() {
    for (vip, expected) in [
        ("203.0.113.254", VerdictKind::Unknown),
        ("203.0.113.253", VerdictKind::Exit),
    ] {
        let t=assemble(vec![
            Input::Iosxr{name:"pe1".into(),config:CONFIG.to_vec(),file:"pe1/config".into(),collected:Collected::default(),sections:sections()},
            Input::Iosxe{name:"sw9".into(),config:format!("hostname sw9\ninterface GigabitEthernet1\n ip address 203.0.113.252 255.255.255.0\n standby 7 ip {vip}\n").into_bytes(),file:"sw9/config".into(),collected:Collected::default(),sections:BTreeMap::new()},
        ]).builder.build().unwrap();
        let a = run(&t, "Bundle-Ether10", "198.51.100.2", "192.0.2.77", 443);
        default_exit(&a, expected == VerdictKind::Exit, None);
        assert_eq!(only(&a).0, expected, "{vip}");
    }
}

#[test]
fn malformed_vyos_config_preserves_the_fresh_address_that_rules_out_an_exit() {
    use rsim_ingest::collected::{AddressRow, row_span};
    let mut col = Collected::default();
    col.addresses.push(AddressRow {
        interface: "eth0".into(),
        prefix: "203.0.113.254/24".into(),
        span: row_span("r2", "addresses", "b1", 0),
    });
    let build = |col| {
        assemble(vec![
            Input::Iosxr {
                name: "pe1".into(),
                config: CONFIG.to_vec(),
                file: "pe1/config".into(),
                collected: Collected::default(),
                sections: sections(),
            },
            Input::Vyos {
                name: "r2".into(),
                config: b"{".to_vec(),
                file: "r2/config".into(),
                collected: col,
            },
        ])
        .builder
        .build()
        .unwrap()
    };
    let t = build(col.clone());
    col.addresses.clear();
    default_exit(
        &run(
            &build(col),
            "Bundle-Ether10",
            "198.51.100.2",
            "192.0.2.77",
            443,
        ),
        true,
        None,
    );
    let a = run(&t, "Bundle-Ether10", "198.51.100.2", "192.0.2.77", 443);
    assert_eq!(only(&a).0, VerdictKind::Unknown);
    default_exit(&a, false, Some("r2: configuration is not valid JSON"));
}

#[test]
fn xr_lldp_keeps_good_rows_and_separates_disabled_from_empty() {
    let parse = |text: &str| {
        let sections =
            BTreeMap::from([("lldp".into(), (text.as_bytes().to_vec(), "pe1/lldp".into()))]);
        iosxr::state::read(&sections, &Default::default())
            .lldp
            .unwrap()
    };
    assert!(
        parse("% LLDP is not enabled\n")
            .unwrap_err()
            .contains("LLDP not enabled on the device")
    );
    assert!(parse("Total entries displayed: 0\n").unwrap().is_empty());
    assert!(parse("unrecognised output\n").is_err());
    let fixture = include_str!("../fixtures/iosxr/lldp.txt");
    let base = parse(fixture).unwrap();
    assert_eq!(base.len(), 2);
    let colon = parse(&fixture.replace("0000.5e00.5371", "00:00:5e:00:53:71")).unwrap();
    assert_eq!(colon, base);
    let partial = parse(&fixture.replace("0000.5e00.5371", "malformed")).unwrap();
    assert_eq!(partial.len(), 1);
    assert_eq!(partial[0].name, base[0].name);
    assert_eq!(partial[0].port, base[0].port);
    assert_eq!(partial[0].span.first_line, base[0].span.first_line);
}

#[test]
fn a_policy_map_stanza_does_not_gate_the_packets_of_the_router() {
    let cfg = std::str::from_utf8(CONFIG).unwrap().replace(
        "\nend\n",
        "\nclass-map match-any VOICE\n match dscp ef\n end-class-map\n!\npolicy-map QOS-IN\n class VOICE\n  set qos-group 1\n end-policy-map\n!\nend\n",
    );
    assert!(cfg.contains("class-map match-any VOICE"));
    let e = assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: cfg.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }]);
    let t = e.builder.build().unwrap();
    for port in [23, 80] {
        let (kind, steps) = only(&run(
            &t,
            "Bundle-Ether20.100",
            "192.0.2.20",
            "192.0.2.70",
            port,
        ));
        assert!(has(&steps, "qos-in/Bundle-Ether20.100"), "{steps:#?}");
        assert!(!has(&steps, "not lowered"), "{steps:#?}");
        if port == 23 {
            assert_eq!(kind, VerdictKind::Drop, "{steps:#?}");
            assert!(has(&steps, "RED-OUT/10"), "{steps:#?}");
        } else {
            assert!(has(&steps, "qos-out/Bundle-Ether20.100"), "{steps:#?}");
            assert!(has(&steps, "out/Bundle-Ether20.100 no link"), "{steps:#?}");
        }
    }
}

#[test]
fn unread_sections_report_the_name_and_keep_the_parser_error_private() {
    let mut broken = sections();
    broken.insert(
        "lldp".into(),
        (b"% INVALID-COLLECTOR-MARKER\n".to_vec(), "pe1/lldp".into()),
    );
    assert!(matches!(
        iosxr::state::read(&broken, &Default::default()).lldp,
        Some(Err(_))
    ));
    let e = estate_with(broken);
    assert!(e.unread_sections["pe1"].contains("lldp"));
    assert!(!format!("{:?}", e.unread_sections).contains("INVALID-COLLECTOR-MARKER"));
    let clean = estate();
    assert!(
        !clean
            .unread_sections
            .get("pe1")
            .is_some_and(|s| s.contains("lldp"))
    );
}

#[test]
fn a_vrf_with_no_table_and_no_dynamic_protocol_has_the_reason_not_collected() {
    let build = |sections| {
        assemble(vec![Input::Iosxr {
        name: "pe1".into(),
        config: b"hostname pe1\ninterface GigabitEthernet0/0/0/0\n ipv4 address 192.0.2.1 255.255.255.0\n!\n".to_vec(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections,
    }]).builder.build().unwrap()
    };
    let t = build(BTreeMap::new());
    let a = run(
        &t,
        "GigabitEthernet0/0/0/0",
        "192.0.2.2",
        "203.0.113.1",
        443,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:?}");
    assert!(has(&steps, "vrf route table not collected"), "{steps:?}");
    assert!(
        a.branches()
            .flat_map(|b| b.steps)
            .any(|s| s.reason.code == rsim_core::ReasonCode::NotCollected
                && !s.provenance.is_empty())
    );
    let b = a.branches().next().unwrap();
    let last = b.steps.last().unwrap();
    assert_eq!(last.function.as_str(), "pe1/route");
    assert_eq!(last.reason.code, rsim_core::ReasonCode::NotCollected);
    assert!(last.reason.detail.contains("in VRF default"));
    assert!(
        last.provenance
            .iter()
            .any(|s| s.file.as_ref() == "pe1/config" && s.first_line == 2),
        "{:?}",
        last.provenance
    );
    let t=build(BTreeMap::from([("rib".into(),(b"VRF: default\n\nGateway of last resort is not set\n\nC    192.0.2.0/24 is directly connected, 3d04h, GigabitEthernet0/0/0/0\n".to_vec(),"pe1/rib".into()))]));
    let (k, path) = only(&run(
        &t,
        "GigabitEthernet0/0/0/0",
        "192.0.2.2",
        "203.0.113.1",
        443,
    ));
    assert_eq!(k, VerdictKind::Drop, "{path:?}");
    assert!(has(&path, "no route in VRF default"));
}

#[test]
fn an_ipv4_route_before_the_first_vrf_line_is_a_route_of_the_default_vrf() {
    let mut s = sections();
    let text = RIB.replacen("VRF: default\n", "", 1);
    s.insert("rib".into(), (text.into_bytes(), "pe1/rib".into()));
    let doc = iosxr::read_text(CONFIG);
    let cfg = iosxr::read(
        &doc,
        &iosxr::table(&RouteTables::uniform(true, iosxr::dynamic_vrfs(&doc))),
    );
    let names = iosxr::names(&cfg);
    let base = iosxr::state::read(&sections(), &names)
        .rib
        .unwrap()
        .unwrap();
    let parsed = iosxr::state::read(&s, &names).rib.unwrap().unwrap();
    let rows = |r: &iosxr::state::Rib| {
        r.paths
            .iter()
            .map(|p| (p.vrf.clone(), p.prefix, p.gateway))
            .collect::<Vec<_>>()
    };
    assert_eq!(rows(&parsed), rows(&base));
    assert_eq!(base.unread.len(), parsed.unread.len());
    let mut expected = base;
    // Rib::tables records explicit headers only. Rows before the first
    // header are in the default VRF by construction.
    assert!(expected.tables.remove("default"));
    for s in expected
        .paths
        .iter_mut()
        .map(|p| &mut p.span)
        .chain(expected.unread.iter_mut().map(|p| &mut p.span))
    {
        assert_eq!(s.file.as_ref(), "pe1/rib");
        s.first_line -= 1;
        s.last_line -= 1;
    }
    assert_eq!(parsed, expected);
}

#[test]
fn a_port_with_a_peer_and_no_link_gives_no_exit() {
    for (peer, mac) in [(true, false), (true, true), (false, true)] {
        let mut observed = sections();
        observed.get_mut("lldp").unwrap().0 = include_str!("../fixtures/iosxr/lldp.txt")
            .replace(
                "Local Interface: GigabitEthernet0/0/0/1",
                "Local Interface: GigabitEthernet0/0/0/3",
            )
            .into_bytes();
        if !mac {
            observed.get_mut("interfaces").unwrap().0 = include_str!(
                "../fixtures/iosxr/interfaces.txt"
            )
            .replace(
                "  Hardware is GigabitEthernet, address is 0000.5e00.5330 (bia 0000.5e00.5330)\n",
                "",
            )
            .into_bytes();
        }
        let mut inputs = vec![Input::Iosxr {
            name: "pe1".into(),
            config: CONFIG.to_vec(),
            file: "pe1/config".into(),
            collected: Collected::default(),
            sections: observed,
        }];
        if peer {
            inputs.push(Input::Nxos {
                name:"core1".into(),
                config:b"hostname core1\nvlan 10\ninterface Ethernet1/2\n switchport\n switchport access vlan 10\n no shutdown\n".to_vec(),
                file:"core1/config".into(),
                collected:Collected::default(),
                sections:BTreeMap::from([("interfaces".into(),(br#"{"TABLE_interface":{"ROW_interface":[{"interface":"Ethernet1/2","admin_state":"up","state":"up"}]}}"#.to_vec(),"core1/interfaces".into()))]),
            });
        }
        let e = assemble(inputs);
        let port = ("pe1".to_string(), "GigabitEthernet0/0/0/3".to_string());
        // The XR reader cannot create a usable local handoff with no
        // source MAC. Its discovery observation still identifies core1.
        assert_eq!(e.links.contains_key(&port), peer && mac, "{:?}", e.notes);
        let t = e.builder.build().unwrap();
        let a = run(&t, "Bundle-Ether10", "198.51.100.2", "192.0.2.77", 443);
        if peer && mac {
            assert!(
                a.branches().all(|b| b
                    .steps
                    .iter()
                    .any(|s| s.function.as_str().starts_with("core1/"))),
                "{:?}",
                show(&a)
            );
        } else if peer {
            let (kind, steps) = only(&a);
            assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
            assert!(has(&steps, "no MAC"), "{steps:?}");
        } else {
            assert_eq!(only(&a).0, VerdictKind::Exit);
        }
    }
}

#[test]
fn the_xr_ipv6_routes_survive_a_missing_ipv4_section() {
    let mut s = ipv6_sections();
    assert!(s.remove("rib").is_some());
    let t = enabled_estate(s).builder.build().unwrap();
    let from = "GigabitEthernet0/0/0/3";
    let (_, steps) = only(&run(&t, from, "2001:db8:99::9", "2001:db8:100::1", 443));
    assert!(has(&steps, "pe1/out/Bundle-Ether10"), "{steps:#?}");
    let (v, steps) = only(&run(
        &t,
        "Bundle-Ether20.100",
        "192.0.2.20",
        "203.0.113.70",
        443,
    ));
    assert_eq!(v, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "vrf route table not collected"), "{steps:#?}");
}
