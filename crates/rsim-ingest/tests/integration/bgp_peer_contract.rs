//! Independent peer inputs. Check what both the session inventory and
//! routing consume, including settings the model cannot safely lower.
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::links::{AsnValue, PeerSource};
use rsim_routing::bgp::{Asn, Family};
use serde_json::json;

const PEER: &str = "192.0.2.2";

fn read(platform: &str, text: &str) -> Estate {
    let name = "edge".to_string();
    let file = "edge/config".to_string();
    let config = text.as_bytes().to_vec();
    let collected = Default::default();
    let sections = Default::default();
    let edge = match platform {
        "nxos" => Input::Nxos {
            name,
            config,
            file,
            collected,
            sections,
        },
        "iosxe" => Input::Iosxe {
            name,
            config,
            file,
            collected,
            sections,
        },
        "iosxr" => Input::Iosxr {
            name,
            config,
            file,
            collected,
            sections,
        },
        "vyos" => Input::Vyos {
            name,
            config,
            file,
            collected,
        },
        _ => unreachable!(),
    };
    assemble(vec![edge])
}

fn check(e: &Estate, active: bool, policy: Option<&str>) {
    let facts = &e.bgp["edge"];
    let [peer] = facts.as_slice() else {
        panic!("{facts:?}")
    };
    assert_eq!(peer.peer.to_string(), PEER);
    assert_eq!(peer.peer_asn.value, AsnValue::Known(vec![64501]));
    assert_eq!(peer.shutdown, Some(false));
    assert_eq!(peer.policy_in.as_deref(), policy);
    assert_eq!(peer.families.iter().any(|f| f == "ipv4-unicast"), active);
    assert!(!peer.peer_asn.spans.is_empty());
    let build = e.bgp_routing.as_ref().unwrap();
    let p = build
        .input
        .processes
        .iter()
        .find(|p| p.vrf == "default")
        .unwrap_or_else(|| panic!("{:?}", build.gaps));
    let n = &p.neighbors[&PEER.parse::<std::net::IpAddr>().unwrap()];
    assert_eq!(n.remote_as, Asn(64501));
    assert!(!n.shutdown);
    assert_eq!(n.import_policy.as_deref(), policy);
    assert_eq!(
        p.families(n)
            .is_some_and(|fs| fs.contains(&Family::Ipv4Unicast)),
        active
    );
}

#[test]
fn nxos_template_precedence_survives_reordering_and_explicit_override() {
    let early = "      inherit peer-policy FIRST 10";
    let late = "      inherit peer-policy LAST 20";
    for (a, b) in [(early, late), (late, early)] {
        for direct in [true, false] {
            let own = if direct {
                "      route-map DIRECT in"
            } else {
                ""
            };
            let config = format!(
                "hostname edge
feature bgp
route-map FIRST-IN permit 10
route-map LAST-IN permit 10
route-map DIRECT permit 10
router bgp 64500
  router-id 192.0.2.1
  template peer-policy FIRST
    route-map FIRST-IN in
  template peer-policy LAST
    route-map LAST-IN in
  neighbor {PEER}
    remote-as 64501
    address-family ipv4 unicast
{a}
{b}
{own}
"
            );
            check(
                &read("nxos", &config),
                true,
                Some(if direct { "DIRECT" } else { "FIRST-IN" }),
            );
        }
    }
}

#[test]
fn iosxe_template_precedence_takes_the_highest_sequence_number() {
    use rsim_ingest::scenario::Layer;
    use rsim_routing::bgp::{
        Network, NetworkRoute, Offer, RouteKey, RouteState, export, network_offer,
    };
    use rsim_test_support::delta::held_scenario;
    use std::collections::BTreeMap;

    let injected = "external-route inject edge default 192.0.2.2 198.51.100.0/24 as-path 64501";
    let rib = b"Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP

Gateway of last resort is not set

C    192.0.2.0/30 is directly connected, GigabitEthernet1
L    192.0.2.1/32 is directly connected, GigabitEthernet1
C    203.0.113.0/24 is directly connected, GigabitEthernet2
L    203.0.113.1/32 is directly connected, GigabitEthernet2
";
    let low = "  inherit peer-policy LOW 10";
    let high = "  inherit peer-policy HIGH 20";
    for (a, b, own, winner) in [
        (low, high, "", "HIGH"),
        (high, low, "", "HIGH"),
        (
            "  inherit peer-policy LOW 20",
            "  inherit peer-policy HIGH 10",
            "",
            "LOW",
        ),
        (low, high, "  route-map DIRECT in", "DIRECT"),
    ] {
        let config = format!(
            "hostname edge
interface GigabitEthernet1
 ip address 192.0.2.1 255.255.255.252
!
interface GigabitEthernet2
 ip address 203.0.113.1 255.255.255.0
!
router bgp 64500
 bgp router-id 192.0.2.1
 template peer-policy LOW
  route-map LOW in
  route-map LOW out
 exit-peer-policy
 template peer-policy HIGH
  route-map HIGH in
  route-map HIGH out
 exit-peer-policy
 template peer-policy BOTH
{a}
{b}
{own}
 exit-peer-policy
 neighbor {PEER} remote-as 64501
 address-family ipv4
  neighbor {PEER} activate
  neighbor {PEER} inherit peer-policy BOTH
 exit-address-family
!
route-map LOW deny 10
!
route-map HIGH permit 10
!
route-map DIRECT deny 10
!
end
"
        );
        let device = Input::Iosxe {
            name: "edge".into(),
            file: "edge/config".into(),
            config: config.into_bytes(),
            collected: Default::default(),
            sections: BTreeMap::from([("rib".into(), (rib.to_vec(), "edge/rib".into()))]),
        };
        let (e, reuse) = held_scenario(
            vec![device],
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[Layer::parse(injected).unwrap()],
        )
        .unwrap();
        assert!(reuse.is_some());
        check(&e, true, Some(winner));
        let build = e.bgp_routing.as_ref().unwrap();
        let p = &build.input.processes[0];
        let n = &p.neighbors[&PEER.parse::<std::net::IpAddr>().unwrap()];
        let outbound = if winner == "LOW" { "LOW" } else { "HIGH" };
        assert_eq!(e.bgp["edge"][0].policy_out.as_deref(), Some(outbound));
        assert_eq!(n.export_policy.as_deref(), Some(outbound));
        let key = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        let result = build.result.as_deref().unwrap().as_ref().unwrap();
        let state = result.routes.route("edge", "default", &key);
        if winner == "HIGH" {
            assert!(
                matches!(state.as_deref(), Some(RouteState::Selected(_))),
                "{state:?}"
            );
        } else {
            assert!(state.is_none(), "{state:?}");
        }
        let local = Network {
            key: RouteKey::unicast("203.0.113.0/24".parse().unwrap()),
            policy: None,
            spans: vec![],
        };
        let Offer::Path(path) = network_offer(p, &local, NetworkRoute::Present { metric: Some(0) })
        else {
            panic!("the connected network must originate");
        };
        let sent = export(p, n, "192.0.2.1".parse().unwrap(), &local.key, &path);
        if outbound == "HIGH" {
            assert!(matches!(sent, Offer::Path(_)), "{sent:?}");
        } else {
            assert_eq!(sent, Offer::None);
        }
    }
}

#[test]
fn iosxe_duplicate_activation_and_negation_preserve_the_effective_family() {
    for (last, active) in [("activate", true), ("no", false)] {
        let negation = if last == "no" { "no " } else { "" };
        let config = format!(
            "hostname edge
router bgp 64500
 bgp router-id 192.0.2.1
 no bgp default ipv4-unicast
 neighbor UP peer-group
 neighbor UP remote-as 64501
 neighbor {PEER} peer-group UP
 address-family ipv4
  neighbor {PEER} activate
  {negation}neighbor {PEER} activate
 exit-address-family
!
end
"
        );
        check(&read("iosxe", &config), active, None);
    }
}

#[test]
fn iosxr_neighbor_overrides_group_shutdown_in_both_consumers() {
    let config = format!(
        "hostname edge
router bgp 64500
 bgp router-id 192.0.2.1
 address-family ipv4 unicast
 !
 neighbor-group UP
  remote-as 64501
  shutdown
 !
 neighbor {PEER}
  use neighbor-group UP
  shutdown inheritance-disable
  address-family ipv4 unicast
  !
 !
!
end
"
    );
    check(&read("iosxr", &config), true, None);
}

#[test]
fn vyos_peer_group_remote_as_yields_to_the_local_setting() {
    let config = json!({"protocols":{"bgp":{
        "system-as":"64500","parameters":{"router-id":"192.0.2.1"},
        "peer-group":{"UP":{"remote-as":"64502","address-family":{"ipv4-unicast":{}}}},
        "neighbor":{(PEER):{"peer-group":"UP","remote-as":"64501","address-family":{"ipv4-unicast":{}}}}
    }}});
    check(&read("vyos", &config.to_string()), true, None);
}

#[test]
fn explicit_transport_modes_and_prefix_actions_cannot_silently_disappear() {
    // The test asks only for uncertainty on unsupported session options.
    // No implicit threshold, reset timer or passive open is assumed.
    for (vendor, option, af) in [
        ("iosxe", "transport connection-mode passive", false),
        ("iosxe", "transport multi-session", false),
        ("nxos", "transport connection-mode passive", false),
        ("iosxe", "maximum-prefix 1", true),
        ("iosxe", "maximum-prefix 2 50 warning-only", true),
        ("iosxe", "maximum-prefix 2 50 restart 5", true),
    ] {
        let config = if vendor == "iosxe" {
            let neighbor = format!("neighbor {PEER} {option}");
            let (global, local) = if af {
                ("".to_string(), neighbor)
            } else {
                (neighbor, "".to_string())
            };
            format!(
                "hostname edge
router bgp 64500
 bgp router-id 192.0.2.1
 neighbor {PEER} remote-as 64501
 {global}
 address-family ipv4
  neighbor {PEER} activate
  {local}
 exit-address-family
!
end
"
            )
        } else {
            format!(
                "hostname edge
feature bgp
router bgp 64500
  router-id 192.0.2.1
  neighbor {PEER}
    remote-as 64501
    {option}
    address-family ipv4 unicast
"
            )
        };
        let without = config
            .replace(&format!("neighbor {PEER} {option}"), "")
            .replace(option, "");
        for (text, restricted) in [(&without, false), (&config, true)] {
            let e = read(vendor, text);
            let b = e.bgp_routing.as_ref().unwrap();
            let keyword = option.split_whitespace().next().unwrap();
            let parsed = if vendor == "iosxe" {
                use rsim_ingest::iosxe as v;
                let doc = v::read_text(text.as_bytes());
                let table = v::table(&rsim_ingest::route_tables::RouteTables::uniform(
                    true,
                    v::dynamic_vrfs(&doc),
                ));
                v::read(&doc, &table).bgp_routing
            } else {
                use rsim_ingest::nxos as v;
                let doc = v::read_text(text.as_bytes());
                let table = v::table(&rsim_ingest::route_tables::RouteTables::uniform(
                    true,
                    v::dynamic_vrfs(&doc),
                ));
                v::read(&doc, &table).bgp_routing
            };
            let matching = parsed
                .gaps
                .iter()
                .filter(|g| g.text.contains(keyword))
                .collect::<Vec<_>>();
            assert_eq!(
                matching.len(),
                usize::from(restricted),
                "{vendor} {option} {:?}",
                parsed.gaps
            );
            if restricted {
                let gap = matching[0];
                assert_eq!(gap.vrf, "default");
                assert!(gap.text.contains(option), "{gap:?}");
                let owner = parsed
                    .processes
                    .iter()
                    .find(|p| p.vrf == "default")
                    .unwrap();
                assert_eq!(owner.neighbors.len(), 1);
                assert!(
                    owner
                        .neighbors
                        .contains_key(&PEER.parse::<std::net::IpAddr>().unwrap())
                );
                let stanza = text.split_once(option).unwrap().0;
                assert!(
                    stanza
                        .lines()
                        .rev()
                        .find(|line| line.contains("neighbor "))
                        .unwrap()
                        .contains(PEER)
                );
                assert!(gap.families.contains(&Family::Ipv4Unicast), "{gap:?}");
                let line = text.lines().position(|l| l.contains(option)).unwrap() as u32 + 1;
                assert!(
                    gap.spans
                        .iter()
                        .any(|s| s.first_line == line && s.last_line == line),
                    "{gap:?}"
                );
            } else {
                check(&e, true, None);
            }
            assert_eq!(
                b.gaps.values().flatten().any(|g| g.contains(keyword)),
                restricted,
                "{vendor} {option} {:?}",
                b.gaps
            );
        }
    }
}

#[test]
fn an_iosxe_dynamic_session_requires_exactly_one_resolved_range() {
    use rsim_ingest::bgp::{Collected, SESSIONS, VRF_SESSIONS};
    use rsim_ingest::estate::assemble_with;
    use std::collections::BTreeMap;
    let summary = "BGP router identifier 192.0.2.1, local AS number 64500
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
*203.0.113.7    4        64504      40      42       12    0    0 00:20:00        1
";
    let sections = BTreeMap::from([(
        "edge".into(),
        BTreeMap::from([
            (
                SESSIONS.into(),
                Collected::Fresh(summary.as_bytes().to_vec(), "edge/bgp_sessions".into()),
            ),
            (
                VRF_SESSIONS.into(),
                Collected::Fresh(vec![], "edge/bgp_vrf_sessions".into()),
            ),
        ]),
    )]);
    for overlap in [false, true] {
        let extra = if overlap {
            " bgp listen range 203.0.113.0/25 peer-group DYNAMIC\n"
        } else {
            ""
        };
        let config = format!(
            "hostname edge
router bgp 64500
 bgp router-id 192.0.2.1
 neighbor DYNAMIC peer-group
 neighbor DYNAMIC remote-as 64504
 bgp listen range 203.0.113.0/24 peer-group DYNAMIC
{extra}!
end
"
        );
        let device = Input::Iosxe {
            name: "edge".into(),
            file: "edge/config".into(),
            config: config.into_bytes(),
            collected: Default::default(),
            sections: Default::default(),
        };
        let e = assemble_with(vec![device], &sections);
        let facts = &e.bgp["edge"];
        let peer = facts
            .iter()
            .find(|f| f.peer.to_string() == "203.0.113.7")
            .unwrap_or_else(|| panic!("{facts:?}"));
        assert_eq!(peer.observed_asn, Some(64504));
        assert!(peer.sessions[0].established);
        if overlap {
            assert_eq!(peer.source, PeerSource::Observed);
            assert!(
                matches!(&peer.local_asn.value,AsnValue::Unknown(s) if s.contains("more than one listen range"))
            );
        } else {
            assert_eq!(
                peer.source,
                PeerSource::Dynamic("203.0.113.0/24".parse().unwrap())
            );
            assert_eq!(peer.peer_asn.value, AsnValue::Known(vec![64504]));
        }
        let build = e.bgp_routing.as_ref().unwrap();
        assert!(
            build
                .gaps
                .values()
                .flatten()
                .any(|g| g.contains("listen range"))
        );
        assert!(build.input.processes.iter().all(|p| p.neighbors.is_empty()));
    }
}

#[test]
fn unsupported_peers_have_scoped_reasons_and_never_create_active_neighbors() {
    let configs = [
        (
            "nxos",
            format!(
                "hostname edge
feature bgp
router bgp 64500
  router-id 192.0.2.1
  neighbor {PEER}
    inherit peer-session LOST
    address-family ipv4 unicast
  neighbor 198.51.100.0/26
    remote-as route-map CHOOSE
    address-family ipv4 unicast
"
            ),
            "LOST",
            "198.51.100.0/26",
        ),
        (
            "iosxe",
            format!(
                "hostname edge
router bgp 64500
 bgp router-id 192.0.2.1
 neighbor UP peer-group
 neighbor UP remote-as 64502
 bgp listen range 198.51.100.0/26 peer-group UP
 neighbor {PEER} inherit peer-session LOST
!
end
"
            ),
            "LOST",
            "198.51.100.0/26",
        ),
        (
            "iosxr",
            format!(
                "hostname edge
router bgp 64500
 bgp router-id 192.0.2.1
 address-family ipv4 unicast
 !
 neighbor {PEER}
  use neighbor-group LOST
  address-family ipv4 unicast
  !
 !
!
end
"
            ),
            "LOST",
            "",
        ),
        (
            "vyos",
            json!({"protocols":{"bgp":{
                "system-as":"64500","parameters":{"router-id":"192.0.2.1"},
                "neighbor":{(PEER):{"remote-as":"auto"},"eth3":{"remote-as":"external"}}
            }}})
            .to_string(),
            "remote-as auto",
            "eth3",
        ),
    ];
    for (vendor, text, reason, other) in configs {
        let e = read(vendor, &text);
        let facts = &e.bgp["edge"];
        let peer = facts.iter().find(|p| p.peer.to_string() == PEER).unwrap();
        assert!(
            matches!(&peer.peer_asn.value,AsnValue::Unknown(s) if s.contains(reason)),
            "{vendor} {peer:?}"
        );
        let b = e.bgp_routing.as_ref().unwrap();
        let has_gap = |s: &str| b.gaps.values().flatten().any(|g| g.contains(s));
        assert!(has_gap(reason), "{vendor} {:?}", b.gaps);
        assert!(
            b.input.processes.iter().all(|p| p.neighbors.is_empty()),
            "{vendor} {:?}",
            b.input.processes
        );
        if !other.is_empty() {
            let f = facts.iter().find(|f| f.peer.to_string() == other).unwrap();
            if other.contains('/') {
                assert_eq!(f.source, PeerSource::ListenRange);
            }
            assert!(has_gap(other), "{vendor} {:?}", b.gaps);
        }
    }
}
