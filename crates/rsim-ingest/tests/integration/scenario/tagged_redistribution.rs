//! r1 originates its LAN as an OSPF E2. Only r2 runs both protocols.
//! r3 has no default, so its only possible path to the LAN is the eBGP
//! advertisement from r2. The static route on r1 is solely for the reply.

use super::*;
use rsim_core::{FieldValue::Known, ReasonCode, Verdict};
use rsim_ingest::estate;
use rsim_routing::Platform;
use rsim_routing::bgp::{IgpSource, OspfRouteType, RouteKey, RouteState};
use serde_json::json;
use std::fmt::Write;

const LAN: &str = "203.0.113.64/26";
const TARGET: &str = "203.0.113.65";
const SOURCE: &str = "198.51.100.6";
const XE: &str = "GigabitEthernet1/0/1";

fn origin(tag: u32) -> String {
    format!(
        "hostname r1
ip routing
interface {XE}
 ip address 198.51.100.1 255.255.255.252
 ip ospf 1 area 0
 ip ospf network point-to-point
 ip ospf cost 10
 no shutdown
!
interface GigabitEthernet1/0/3
 ip address 203.0.113.65 255.255.255.192
 no shutdown
!
ip route 198.51.100.4 255.255.255.252 198.51.100.2
router ospf 1
 router-id 192.0.2.1
 redistribute connected metric 37 metric-type 2 subnets tag {tag}
!
end
"
    )
}

fn border(profile: Platform) -> (&'static str, &'static str, String) {
    match profile {
        Platform::Iosxe => (
            XE,
            "GigabitEthernet1/0/2",
            "hostname r2
ip routing
interface GigabitEthernet1/0/1
 ip address 198.51.100.2 255.255.255.252
 ip ospf 1 area 0
 ip ospf network point-to-point
 ip ospf cost 10
 no shutdown
!
interface GigabitEthernet1/0/2
 ip address 198.51.100.5 255.255.255.252
 no shutdown
!
route-map TAGGED permit 10
 match tag 42
!
router ospf 1
 router-id 192.0.2.2
!
router bgp 64502
 bgp router-id 192.0.2.2
 neighbor 198.51.100.6 remote-as 64503
 address-family ipv4
  neighbor 198.51.100.6 activate
  redistribute ospf 1 match external 2 route-map TAGGED
 exit-address-family
!
end
"
            .into(),
        ),
        Platform::Iosxr => (
            "TenGigE0/0/0/1",
            "TenGigE0/0/0/2",
            "hostname r2
interface TenGigE0/0/0/1
 ipv4 address 198.51.100.2 255.255.255.252
!
interface TenGigE0/0/0/2
 ipv4 address 198.51.100.5 255.255.255.252
!
route-policy TAGGED
  if tag eq 42 then
    pass
  else
    drop
  endif
end-policy
!
route-policy PASS
  pass
end-policy
!
router ospf 1
 router-id 192.0.2.2
 area 0
  interface TenGigE0/0/0/1
   cost 10
   network point-to-point
  !
 !
!
router bgp 64502
 bgp router-id 192.0.2.2
 address-family ipv4 unicast
  redistribute ospf 1 match external 2 route-policy TAGGED
 !
 neighbor 198.51.100.6
  remote-as 64503
  address-family ipv4 unicast
   route-policy PASS in
   route-policy PASS out
  !
 !
!
end
"
            .into(),
        ),
        Platform::Nxos => (
            "Ethernet1/1",
            "Ethernet1/2",
            "hostname r2
feature ospf
feature bgp
interface Ethernet1/1
  no switchport
  ip address 198.51.100.2/30
  ip router ospf 1 area 0.0.0.0
  ip ospf network point-to-point
  ip ospf cost 10
  no shutdown
interface Ethernet1/2
  no switchport
  ip address 198.51.100.5/30
  no shutdown
route-map TAGGED permit 10
  match tag 42
router ospf 1
  router-id 192.0.2.2
router bgp 64502
  router-id 192.0.2.2
  address-family ipv4 unicast
    redistribute ospf 1 route-map TAGGED
  neighbor 198.51.100.6
    remote-as 64503
    address-family ipv4 unicast
"
            .into(),
        ),
        Platform::FrrTraditional | Platform::FrrDatacenter => {
            let name = if profile == Platform::FrrTraditional {
                "traditional"
            } else {
                "datacenter"
            };
            let config = json!({
                "system":{"host-name":"r2","frr":{"profile":name}},
                "interfaces":{"ethernet":{
                    "eth1":{"address":["198.51.100.2/30"]},
                    "eth2":{"address":["198.51.100.5/30"]}
                }},
                "policy":{"route-map":{
                    "TAGGED":{"rule":{"10":{"action":"permit","match":{"tag":"42"}}}},
                    "PASS":{"rule":{"10":{"action":"permit"}}}
                }},
                "protocols":{
                    "ospf":{"parameters":{"router-id":"192.0.2.2"},
                            "interface":{"eth1":{"area":"0","network":"point-to-point","cost":"10"}}},
                    "bgp":{"system-as":"64502","parameters":{"router-id":"192.0.2.2"},
                           "address-family":{"ipv4-unicast":{"redistribute":{"ospf":{"route-map":"TAGGED"}}}},
                           "neighbor":{"198.51.100.6":{"remote-as":"64503","address-family":{
                               "ipv4-unicast":{"route-map":{"import":"PASS","export":"PASS"}}
                           }}}}
                }
            });
            (
                "eth1",
                "eth2",
                serde_json::to_string_pretty(&config).unwrap(),
            )
        }
    }
}

const EDGE: &str = "hostname r3
feature bgp
interface Ethernet1/1
  no switchport
  ip address 198.51.100.6/30
  no shutdown
interface Ethernet1/3
  no switchport
  ip address 203.0.113.129/26
  no shutdown
router bgp 64503
  router-id 192.0.2.3
  neighbor 198.51.100.5
    remote-as 64502
    address-family ipv4 unicast
";

struct End<'a> {
    local: &'a str,
    address: u8,
    remote: &'a str,
    peer: &'a str,
    far: u8,
}

fn observed(
    profile: Platform,
    name: &str,
    config: String,
    ends: &[End<'_>],
    advertised: bool,
) -> Input {
    let xr = profile == Platform::Iosxr;
    let ios = xr || profile == Platform::Iosxe;
    let nx = profile == Platform::Nxos;
    let mut col = Collected::default();
    let mut interfaces = String::new();
    let mut lldp = String::new();
    let mut adjacencies = Vec::new();
    let mut peers = Vec::new();
    let mut arp = if xr {
        "Address         Age        Hardware Addr   State      Type  Interface\n".to_string()
    } else {
        "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n".to_string()
    };
    let mut rib = String::from("Gateway of last resort is not set\n\n");
    let mut route = |prefix: &str, protocol: &str, via: Option<&str>, port: &str| {
        col.routes.push(RouteRow {
            vrf: "default".into(),
            prefix: prefix.into(),
            protocol: protocol.into(),
            selected: true,
            next_hop: via.map(Into::into),
            interface: Some(port.into()),
            kind: None,
            active: None,
            span: row_span(name, "routes", "b1", col.routes.len() as u64),
            distance: None,
            metric: None,
        });
    };
    let mut addresses = Vec::new();
    for end in ends {
        let local = end.local;
        let peer = format!("198.51.100.{}", end.far);
        let mac = format!("0000.5e00.530{}", end.far);
        let remote = end.remote;
        let other = end.peer;
        let span = |section| row_span(name, section, "b2", u64::from(end.address));
        addresses.push((
            local,
            format!("198.51.100.{}", end.address),
            if end.address <= 2 {
                "198.51.100.0/30"
            } else {
                "198.51.100.4/30"
            },
            end.address,
        ));
        if ios {
            let field = if xr { "Interface" } else { "Intf" };
            writeln!(lldp,"------------------------------------------------\nLocal {field}: {local}\nChassis id: {mac}\nPort id: {remote}\nSystem Name: {other}\n\nSystem Description:\nExample IOS Software\n\nTime remaining: 100 seconds\nSystem Capabilities: R\nEnabled Capabilities: R").unwrap();
            if xr {
                writeln!(arp, "{peer}    00:00:41   {mac}  Dynamic    ARPA  {local}").unwrap();
            } else {
                writeln!(arp, "Internet  {peer:<21} 1   {mac}  ARPA   {local}").unwrap();
            }
        } else {
            if nx {
                peers.push(json!({"chassis_id":mac,"l_port_id":local.replace("Ethernet","Eth"),"port_id":remote,"sys_name":other,"ttl":120}));
            } else {
                adjacencies.push(rsim_ingest::links::Neighbour {
                    port: local.into(),
                    name: Some(other.into()),
                    remote_port: Some(remote.into()),
                    chassis: None,
                    port_mac: None,
                    span: span("lldp"),
                });
            }
            col.neighbours.push(NeighbourRow {
                interface: local.into(),
                ip: peer.as_str().into(),
                mac: Some(format!("00:00:5e:00:53:0{}", end.far).as_str().into()),
                state: Some("REACHABLE".into()),
                span: span("arp"),
            });
        }
    }
    if name == "r1" {
        addresses.push(("GigabitEthernet1/0/3", TARGET.into(), LAN, 3));
    }
    if name == "r3" {
        addresses.push(("Ethernet1/3", "203.0.113.129".into(), "203.0.113.128/26", 7));
    }
    for (port, ip, network, octet) in addresses {
        if ios {
            let mac = format!("0000.5e00.530{octet}");
            let age = if xr { "1d00h, " } else { "" };
            if xr {
                writeln!(interfaces,"{port} is up, line protocol is up\n  Hardware is TenGigE, address is {mac} (bia {mac})\n  Internet address is {ip}/30\n  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)\n").unwrap();
            } else {
                writeln!(interfaces,"{port} is up, line protocol is up\n  Hardware is Gigabit Ethernet, address is {mac} (bia {mac})\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set").unwrap();
            }
            writeln!(rib,"C    {network} is directly connected, {age}{port}\nL    {ip}/32 is directly connected, {age}{port}").unwrap();
        } else {
            route(network, if nx { "direct" } else { "connected" }, None, port);
            route(&format!("{ip}/32"), "local", None, port);
            col.links.push(LinkRow {
                interface: port.into(),
                mac: Some(format!("00:00:5e:00:53:0{octet}").as_str().into()),
                admin_up: Some(true),
                oper_state: Some("UP".into()),
                parent: None,
                vlan: None,
                span: row_span(name, "links", "b3", u64::from(octet)),
            });
        }
    }
    match name {
        "r1" => writeln!(rib, "S    198.51.100.4/30 [1/0] via 198.51.100.2").unwrap(),
        "r2" if ios => writeln!(
            rib,
            "O E2 {LAN} [110/37] via 198.51.100.1, 1d00h, {}",
            ends[0].local
        )
        .unwrap(),
        "r2" => route(
            LAN,
            if nx { "ospf-1" } else { "ospf" },
            Some("198.51.100.1"),
            ends[0].local,
        ),
        "r3" if advertised => route(LAN, "bgp-64503", Some("198.51.100.5"), ends[0].local),
        "r3" => {}
        _ => unreachable!(),
    }
    let file = format!("{name}/config");
    let config = config.into_bytes();
    let sections = |raw: Vec<(&str, String)>| {
        raw.into_iter()
            .map(|(key, value)| (key.into(), (value.into_bytes(), format!("{name}/{key}"))))
            .collect()
    };
    if ios {
        writeln!(lldp, "Total entries displayed: {}", ends.len()).unwrap();
        let key = if xr { "rib" } else { "rib_global" };
        let sections = sections(vec![
            ("interfaces", interfaces),
            ("arp", arp),
            ("lldp", lldp),
            (key, rib),
        ]);
        if xr {
            Input::Iosxr {
                name: name.into(),
                file,
                config,
                sections,
                collected: col,
            }
        } else {
            Input::Iosxe {
                name: name.into(),
                file,
                config,
                sections,
                collected: col,
            }
        }
    } else if nx {
        let lldp = json!({"TABLE_nbor_detail":{"ROW_nbor_detail":peers}});
        Input::Nxos {
            name: name.into(),
            file,
            config,
            collected: col,
            sections: sections(vec![("lldp", lldp.to_string())]),
        }
    } else {
        col.lldp = Some(Ok(adjacencies));
        Input::Vyos {
            name: name.into(),
            file,
            config,
            collected: col,
        }
    }
}

fn network(profile: Platform, tag: u32) -> Vec<Input> {
    let (left, right, config) = border(profile);
    let r1 = End {
        local: XE,
        address: 1,
        remote: left,
        peer: "r2",
        far: 2,
    };
    let core = End {
        local: left,
        address: 2,
        remote: XE,
        peer: "r1",
        far: 1,
    };
    let upstream = End {
        local: right,
        address: 5,
        remote: "Ethernet1/1",
        peer: "r3",
        far: 6,
    };
    let edge = End {
        local: "Ethernet1/1",
        address: 6,
        remote: right,
        peer: "r2",
        far: 5,
    };
    vec![
        observed(Platform::Iosxe, "r1", origin(tag), &[r1], false),
        observed(profile, "r2", config, &[core, upstream], false),
        observed(Platform::Nxos, "r3", EDGE.into(), &[edge], tag == 42),
    ]
}

fn check_routes(e: &Estate, profile: Platform, tag: u32, source: &str) {
    let bgp = e.bgp_routing.as_ref().unwrap();
    let prefix = LAN.parse::<Prefix>().unwrap();
    let session = bgp
        .input
        .processes
        .iter()
        .find(|p| p.device == "r2")
        .unwrap();
    assert_eq!(session.platform, Some(profile));
    let [export] = session.redistributions.as_slice() else {
        panic!("one OSPF export expected on {profile:?}");
    };
    assert_eq!(export.policy.as_deref(), Some("TAGGED"));
    assert!(export.spans.iter().any(|s| s.file.as_ref() == "r2/config"));
    assert!(
        session.policy.policies["TAGGED"]
            .spans
            .iter()
            .any(|s| s.file.as_ref() == "r2/config")
    );
    assert_eq!(bgp.input.sessions.len(), 1, "{profile:?} {:?}", bgp.notes);
    let mut routes = bgp
        .input
        .igp_routes
        .iter()
        .filter(|r| r.device == "r2" && r.vrf == "default" && r.prefix == prefix);
    let route = routes
        .next()
        .unwrap_or_else(|| panic!("{profile:?} {:?} {:?}", bgp.gaps, e.notes));
    assert!(routes.next().is_none());
    assert!(matches!(
        &route.source,
        IgpSource::Ospf {
            route_type: OspfRouteType::External2,
            ..
        }
    ));
    assert!(route.unknown.is_none(), "{route:?}");
    let line = origin(tag)
        .lines()
        .position(|line| line.starts_with(" redistribute connected "))
        .unwrap() as u32
        + 1;
    assert!(
        route.spans.contains(&SourceSpan::line(source, line)),
        "{profile:?} {source} {route:?}"
    );
    assert_eq!(
        (route.metric, route.tag, route.next_hop),
        (37, Some(tag), Some(ip("198.51.100.1"))),
        "{profile:?}"
    );
    let result = bgp.result.as_deref().unwrap().as_ref().unwrap();
    let key = RouteKey::unicast(prefix);
    assert!(!result.affected.contains(&key));
    for (device, via) in [("r2", "198.51.100.1"), ("r3", "198.51.100.5")] {
        let state = result.routes.route(device, "default", &key);
        if tag == 42 {
            let Some(RouteState::Selected(selected)) = state.as_deref() else {
                panic!("{profile:?} {device} {state:?} {:?}", bgp.gaps);
            };
            assert_eq!(
                selected.best.next_hop,
                Some(ip(via)),
                "{profile:?} {device}"
            );
            if device == "r2" {
                assert_eq!(selected.best.tag, Some(tag));
            }
        } else {
            assert!(state.is_none(), "{profile:?} {device} {state:?}");
        }
    }
    let installed = bgp.installed.get(&("r3".into(), "default".into()));
    assert!(!installed.is_some_and(|t| t.unknown.contains(&prefix)));
    assert_eq!(
        installed.and_then(|t| t.routes.get(&prefix)).copied(),
        (tag == 42).then_some(false)
    );
    if tag == 42 {
        assert_eq!(
            installed.unwrap().next_hops[&prefix],
            std::collections::BTreeSet::from([ip("198.51.100.5")])
        );
    }
}

fn tuple(answer: &Answer, from: &str, to: &str, reply: bool) {
    assert_eq!(answer.branch_count(), 1, "{:?}", text(answer));
    let pair = answer.branches().next().unwrap().packets.witness().unwrap();
    let (sport, dport, flags) = if reply {
        (443, 40000, 0x12)
    } else {
        (40000, 443, 2)
    };
    for h in [&pair.original, &pair.current] {
        assert_eq!((h.src_ip, h.dst_ip), (Known(ip(from)), Known(ip(to))));
        assert_eq!(
            (h.src_port, h.dst_port, h.tcp_flags),
            (Known(sport), Known(dport), Known(flags))
        );
    }
}

fn via(answer: &Answer, device: &str, gateway: &str) {
    let branch = answer.branches().next().unwrap();
    assert!(
        branch
            .steps
            .iter()
            .any(|s| s.device.as_ref().is_some_and(|d| d.as_str() == device)
                && s.reason.code == ReasonCode::Routed
                && s.reason.detail.contains(gateway)
                && !s.provenance.is_empty()),
        "{device} via {gateway}: {:?}",
        text(answer)
    );
}

fn check_packets(t: &Twin, profile: Platform, tag: u32) -> [Answer; 3] {
    let (_, right, _) = border(profile);
    // Use real interface addresses as request owners so that the last
    // reverse hop terminates at a specific device even with no host model.
    let send = |device: &str, ingress: &str, from: &str, to: &str, hops: &[&str]| {
        let h = Header::request(ip(from), ip(to), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        let a = Executor::new(t)
            .run(&Query::path(t, &h).with_ingress(device, ingress))
            .unwrap();
        tuple(&a, from, to, false);
        assert_eq!(path(&a).0, hops, "{profile:?} {tag} {:?}", text(&a));
        if hops.len() == 1 {
            assert!(
                matches!(a.branches().next().unwrap().verdict,Verdict::Drop(r) if r.code==ReasonCode::NoRoute),
                "{:?}",
                text(&a)
            );
            assert!(a.replies.is_empty());
        } else {
            assert_eq!(path(&a).1, VerdictKind::Deliver, "{:?}", text(&a));
            assert_eq!(a.replies.len(), 1);
            let back = a.reply_of(0).expect("delivery has one owned reply");
            tuple(back, to, from, true);
            assert_eq!(
                path(back).0,
                hops.iter().rev().copied().collect::<Vec<_>>(),
                "{:?}",
                text(back)
            );
            assert_eq!(path(back).1, VerdictKind::Deliver, "{:?}", text(back));
        }
        a
    };
    let expected: &[&str] = if tag == 42 {
        &["r3", "r2", "r1"]
    } else {
        &["r3"]
    };
    let queried = send("r3", "Ethernet1/3", SOURCE, TARGET, expected);
    if tag == 42 {
        via(&queried, "r3", "198.51.100.5");
        via(&queried, "r2", "198.51.100.1");
        via(queried.reply_of(0).unwrap(), "r1", "198.51.100.2");
    }
    let igp = send("r2", right, "198.51.100.2", TARGET, &["r2", "r1"]);
    via(&igp, "r2", "198.51.100.1");
    let adjacent = send("r3", "Ethernet1/3", SOURCE, "198.51.100.5", &["r3", "r2"]);
    [queried, igp, adjacent]
}

#[test]
fn external_tag_alone_controls_native_reimport_and_the_downstream_reply() {
    let sessions = BTreeMap::new();
    for profile in [
        Platform::Iosxe,
        Platform::Iosxr,
        Platform::Nxos,
        Platform::FrrTraditional,
        Platform::FrrDatacenter,
    ] {
        for (old, new) in [(42, 7), (7, 42)] {
            let devices = network(profile, old);
            let snapshot = assemble(devices.clone());
            check_routes(&snapshot, profile, old, "r1/config");
            let original = twin(snapshot);
            let before = check_packets(&original, profile, old);
            let base = estate::assemble_base(devices.clone(), &sessions, &original).unwrap();
            let layers = [replace("r1", "hash-r1", &origin(new))];
            let full =
                estate::assemble_scenario(devices.clone(), &sessions, &hashes(), &layers).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &original,
                devices,
                &sessions,
                &hashes(),
                &layers,
            )
            .unwrap();
            delta::same(&full, &held, &original).unwrap();

            // Independently reseed the changed observation, including the
            // presence or absence of the route on the downstream RIB.
            let observed = assemble(network(profile, new));
            let source = "layer 1: replace-section r1/config";
            let [fresh, incremental, _] = [(full, source), (held, source), (observed, "r1/config")]
                .map(|(estate, file)| {
                    check_routes(&estate, profile, new, file);
                    check_packets(&twin(estate), profile, new)
                });
            for (a, b) in fresh.iter().zip(&incremental) {
                delta::same_path(a, b);
            }
            for (a, b) in before.iter().zip(check_packets(&original, profile, old)) {
                delta::same_path(a, &b);
            }
        }
    }
}
