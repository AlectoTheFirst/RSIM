//! The incoming interface of a local packet can differ from the
//! interface whose address the packet names.

use super::*;
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_test_support::delta;

const CORE: &str = "Bundle-Ether10";
const MGMT: &str = "MgmtEth0/RP0/CPU0/0";
const GATE: &str = "pe1/local/gate";

fn input(config: &str) -> Input {
    Input::Iosxr {
        name: "pe1".into(),
        config: config.as_bytes().to_vec(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: ipv6_sections(),
    }
}

fn base() -> &'static str {
    std::str::from_utf8(CONFIG).unwrap()
}

fn model(config: &str) -> Twin {
    assemble(vec![input(config)]).builder.build().unwrap()
}

fn inband(grant: &str) -> String {
    base().replacen(
        "  out-of-band\n",
        &format!("  inband\n   interface Bundle-Ether10\n{grant}   !\n  !\n  out-of-band\n"),
        1,
    )
}

fn local(t: &Twin, port: u16) -> Answer {
    run(t, CORE, "198.51.100.2", "203.0.113.1", port)
}

fn udp(t: &Twin, port: u16) -> Answer {
    let packet = Header::request(ip("198.51.100.2"), ip("203.0.113.1"), rsim_core::PROTO_UDP)
        .with_src_port(40000)
        .with_dst_port(port);
    Executor::new(t)
        .run(
            &Query::path(t, &packet)
                .with_ingress("pe1", CORE)
                .without_reply(),
        )
        .unwrap()
}

#[test]
fn management_ethernet_keeps_its_default_until_explicit_parity() {
    for parity in ["", "enable-inband-behaviour", "enable-inband-behavior", ""] {
        let config = if parity.is_empty() {
            base().to_owned()
        } else {
            base().replace("   vrf MGMT\n", &format!("   {parity}\n   vrf MGMT\n"))
        };
        let t = model(&config);
        let management = |port| run(&t, MGMT, "192.0.2.63", "192.0.2.250", port);
        let ssh = management(22);
        let (kind, steps) = only(&ssh);
        assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
        assert!(has(&steps, "MPP SSH allow"));
        let lines = spans_of(&ssh, GATE);
        for key in [
            "management-plane",
            "vrf MGMT",
            "interface MgmtEth0/RP0/CPU0/0",
            "allow SSH",
        ] {
            let n = 1 + config
                .lines()
                .position(|v| v.trim() == key && v.starts_with(' '))
                .unwrap();
            assert!(lines.contains(&format!("pe1/config:{n}-{n}")), "{lines:?}");
        }
        let https = management(443);
        let (kind, steps) = only(&https);
        if parity.is_empty() {
            assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
            assert!(has(&steps, "MPP HTTPS management Ethernet default"));
        } else {
            assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
            assert!(has(&steps, "MPP HTTPS default deny"));
        }
        assert_eq!(only(&management(9443)).0, VerdictKind::Deliver);
        for port in [22, 23, 80, 443, 830] {
            let answer = local(&t, port);
            assert_eq!(
                only(&answer).0,
                VerdictKind::Drop,
                "{port} {:?}",
                only(&answer).1
            );
            assert!(has(&only(&answer).1, GATE));
        }
        for port in [69, 161] {
            assert_eq!(only(&udp(&t, port)).0, VerdictKind::Drop);
        }
        for port in [22, 162, 443] {
            assert_eq!(only(&udp(&t, port)).0, VerdictKind::Deliver);
        }
        let transit = run(&t, CORE, "198.51.100.2", "192.0.2.77", 443);
        assert_eq!(only(&transit).0, VerdictKind::Exit);
        assert!(!has(&only(&transit).1, GATE));
    }
}

#[test]
fn grants_use_the_arrival_interface_and_union_only_the_listed_peers() {
    let config = inband(
        "    allow HTTPS peer\n     address ipv4 198.51.100.2\n     address ipv6 2001:db8:10::/80\n    !\n",
    );
    let t = model(&config);
    for (src, dst, expected) in [
        ("198.51.100.2", "203.0.113.1", VerdictKind::Deliver),
        ("198.51.100.6", "203.0.113.1", VerdictKind::Drop),
        ("2001:db8:10::9", "2001:db8::1", VerdictKind::Deliver),
        ("2001:db8:10:0:1::9", "2001:db8::1", VerdictKind::Drop),
    ] {
        let a = run(&t, CORE, src, dst, 443);
        let (kind, steps) = only(&a);
        assert_eq!(kind, expected, "{src} {steps:?}");
        assert!(has(&steps, "MPP HTTPS"));
        assert_eq!(only(&run(&t, CORE, src, dst, 9443)).0, VerdictKind::Deliver);
    }
    // Admit the same IPv6 packet at another routed interface. This
    // ingress has an IPv4 ACL, which cannot decide the IPv6 request.
    let other = model(&config.replace(
        "interface GigabitEthernet0/0/0/3\n",
        "interface GigabitEthernet0/0/0/3\n ipv6 enable\n",
    ));
    let from_elsewhere = run(
        &other,
        "GigabitEthernet0/0/0/3",
        "2001:db8:10::9",
        "2001:db8::1",
        443,
    );
    assert_eq!(only(&from_elsewhere).0, VerdictKind::Drop);
    assert!(has(&only(&from_elsewhere).1, "MPP HTTPS default deny"));
    assert_eq!(only(&local(&t, 22)).0, VerdictKind::Drop);
    let spans = spans_of(&local(&t, 443), GATE);
    let n = 1 + config
        .lines()
        .position(|row| row.trim() == "address ipv4 198.51.100.2")
        .unwrap();
    assert!(spans.contains(&format!("pe1/config:{n}-{n}")), "{spans:?}");
}

#[test]
fn an_unread_peer_only_affects_possible_grants_with_no_independent_permit() {
    for (peer, expected) in [
        ("198.51.100.2", VerdictKind::Deliver),
        ("198.51.100.6", VerdictKind::Drop),
        ("incomplete", VerdictKind::Unknown),
        ("198.51.100.2", VerdictKind::Deliver),
    ] {
        let config = inband(&format!(
            "    allow SSH peer\n     address ipv4 {peer}\n     address ipv4 198.51.100.9\n    !\n"
        ));
        let t = model(&config);
        let (kind, steps) = only(&local(&t, 22));
        assert_eq!(kind, expected, "{peer} {steps:?}");
        if expected == VerdictKind::Unknown {
            assert!(has(&steps, "MPP SSH unread grant or peer"), "{steps:?}");
        }
        assert_eq!(
            only(&run(&t, CORE, "198.51.100.9", "203.0.113.1", 22)).0,
            VerdictKind::Deliver
        );
        assert_eq!(
            only(&run(&t, CORE, "2001:db8:10::9", "2001:db8::1", 22)).0,
            VerdictKind::Drop
        );
        assert_eq!(only(&local(&t, 443)).0, VerdictKind::Drop);
        assert_eq!(only(&local(&t, 9443)).0, VerdictKind::Deliver);
    }
}

#[test]
fn local_protection_precedes_residual_local_gates_and_tracks_listener_changes() {
    let config = base().replace(
        "ssh server v2",
        "ssh server v2\nssh server port 5520\nssh server netconf port 832",
    );
    let t = model(&config);
    for port in [5520, 832] {
        assert_eq!(only(&local(&t, port)).0, VerdictKind::Drop);
    }
    for port in [22, 830, 9443] {
        assert_eq!(only(&local(&t, port)).0, VerdictKind::Deliver);
    }
    let config = config.replace(
        "control-plane\n",
        "lpts pifib hardware police\n flow ssh known rate 300\n!\ncontrol-plane\n",
    );
    let t = model(&config);
    let (kind, steps) = only(&local(&t, 5520));
    assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
    assert!(!has(&steps, "pe1/local/unhandled"));
    let ssh = run(&t, MGMT, "192.0.2.63", "192.0.2.250", 5520);
    let (kind, steps) = only(&ssh);
    assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
    assert!(has(&steps, "MPP SSH allow"));
    assert!(has(&steps, "pe1/local/unhandled"));
    assert!(has(&steps, "lpts pifib hardware police not lowered"));
}

#[test]
fn edited_and_restored_grants_agree_with_their_own_full_observation() {
    let allowed = inband("    allow HTTPS\n");
    for (initial, changed, expected) in [
        (base(), allowed.as_str(), VerdictKind::Deliver),
        (allowed.as_str(), base(), VerdictKind::Drop),
    ] {
        let layer = Layer::Source(SourcePatch::ReplaceSection {
            device: "pe1".into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text: changed.into(),
        });
        let builds = delta::source_scenario(
            vec![input(initial)],
            &BTreeMap::new(),
            &BTreeMap::from([(
                ("pe1".to_string(), "config".to_string()),
                "base".to_string(),
            )]),
            &[layer],
            BTreeMap::from([("pe1".into(), changed.as_bytes().to_vec())]),
        );
        for estate in builds {
            let t = estate.builder.build().unwrap();
            let (kind, steps) = only(&local(&t, 443));
            assert_eq!(kind, expected, "{steps:?}");
            assert!(has(&steps, "MPP HTTPS"));
            assert_eq!(only(&local(&t, 22)).0, VerdictKind::Drop);
            assert_eq!(only(&local(&t, 9443)).0, VerdictKind::Deliver);
        }
    }
}

#[test]
fn management_bindings_are_vrf_specific_except_for_inband_interface_all() {
    let control = inband("    allow all\n");
    for (selector, allowed, core) in [
        ("interface Bundle-Ether20.100", false, false),
        ("vrf RED\n   interface Bundle-Ether20.100", true, false),
        ("interface all", true, true),
        ("interface Bundle-Ether10", false, true),
    ] {
        let config = control.replacen(
            "   interface Bundle-Ether10\n",
            &format!("   {selector}\n"),
            1,
        );
        let t = model(&config);
        let red = run(&t, "Bundle-Ether20.100", "192.0.2.20", "192.0.2.1", 443);
        assert_eq!(
            only(&red).0,
            if allowed {
                VerdictKind::Deliver
            } else {
                VerdictKind::Drop
            },
            "{selector} {:?}",
            only(&red).1
        );
        assert_eq!(
            only(&local(&t, 443)).0,
            if core {
                VerdictKind::Deliver
            } else {
                VerdictKind::Drop
            }
        );
    }
}

#[test]
fn a_missing_listener_and_an_unread_override_have_different_scopes() {
    let absent = base().replace("netconf-yang agent\n ssh\n!\n", "");
    let t = model(&absent);
    assert_eq!(only(&local(&t, 830)).0, VerdictKind::Deliver);
    let unknown =
        model(&absent.replace("ssh server v2", "ssh server v2\nssh server port incomplete"));
    for port in [5520, 5529] {
        let (kind, steps) = only(&local(&unknown, port));
        assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
        assert!(has(&steps, "MPP SSH unread listener port"));
        for observation in [5520, 5529] {
            let config = absent.replace(
                "ssh server v2",
                &format!("ssh server v2\nssh server port {observation}"),
            );
            let observed = model(&config);
            assert_eq!(
                only(&local(&observed, port)).0,
                if observation == port {
                    VerdictKind::Drop
                } else {
                    VerdictKind::Deliver
                }
            );
        }
    }
    assert_eq!(only(&local(&unknown, 443)).0, VerdictKind::Drop);
    assert_eq!(only(&local(&unknown, 5530)).0, VerdictKind::Deliver);
    assert_eq!(only(&local(&unknown, 830)).0, VerdictKind::Deliver);
    assert_eq!(only(&udp(&unknown, 5520)).0, VerdictKind::Deliver);
}
