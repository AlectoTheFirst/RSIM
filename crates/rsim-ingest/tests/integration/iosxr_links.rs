//! The IOS-XR summary for the link join, the links of an IOS-XR router to
//! an NX-OS switch and to a second IOS-XR router in the estate, and HSRP,
//! on the synthetic running config and text sections of `pe1`, with the
//! switch `core1` and the router `pe2` written here.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{FieldValue, Header, Mac, PROTO_ICMP, PROTO_TCP, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::{Collected, LinkRow, NeighbourRow, row_span};
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::iosxr;
use rsim_ingest::route_tables::RouteTables;

type Sections = BTreeMap<String, (Vec<u8>, String)>;

const CONFIG: &[u8] = include_bytes!("../fixtures/iosxr/running-config.txt");

fn sections() -> Sections {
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

fn pe1(sections: Sections) -> Input {
    Input::Iosxr {
        name: "pe1".into(),
        config: CONFIG.to_vec(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections,
    }
}

const CORE1: &str = "hostname core1
interface port-channel10
  no switchport
  ip address 198.51.100.2/30
  no shutdown
interface Ethernet1/1
  no switchport
  channel-group 10 mode active
  no shutdown
interface Ethernet1/2
  no switchport
  channel-group 10 mode active
  no shutdown
interface Ethernet1/3
  no switchport
  ip address 198.51.100.129/26
  no shutdown
ip route 203.0.113.0/24 198.51.100.1
";

const CORE1_LLDP: &str = r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
    {"l_port_id":"Eth1/1","sys_name":"pe1.example.net","chassis_id":"0000.5e00.5300","port_id":"GigabitEthernet0/0/0/0"},
    {"l_port_id":"Eth1/2","sys_name":"pe1.example.net","chassis_id":"0000.5e00.5300","port_id":"GigabitEthernet0/0/0/1"}]}}"#;

/// The NX-OS switch on the other end of `Bundle-Ether10` of pe1.
fn core1() -> Input {
    let link = |i: &str, mac: &str, n: u64| LinkRow {
        interface: i.into(),
        mac: Some(mac.into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span("core1", "links", "b1", n),
    };
    let arp = |i: &str, ip: &str, mac: &str, n: u64| NeighbourRow {
        interface: i.into(),
        ip: ip.into(),
        mac: Some(mac.into()),
        state: Some("REACHABLE".into()),
        span: row_span("core1", "neighbours", "b2", n),
    };
    Input::Nxos {
        name: "core1".into(),
        config: CORE1.as_bytes().to_vec(),
        file: "core1/config".into(),
        collected: Collected {
            links: vec![
                link("port-channel10", "00:00:5e:00:53:02", 0),
                link("Ethernet1/3", "00:00:5e:00:53:50", 1),
            ],
            neighbours: vec![
                arp("port-channel10", "198.51.100.1", "00:00:5e:00:53:01", 0),
                arp("Ethernet1/3", "198.51.100.130", "00:00:5e:00:53:60", 1),
            ],
            ..Collected::default()
        },
        // A reciprocal discovery row identifies a cable. It does not
        // establish that either port was selected by LACP.
        sections: BTreeMap::from([
            (
                "lldp".to_string(),
                (CORE1_LLDP.as_bytes().to_vec(), "core1/lldp".to_string()),
            ),
            (
                "bundle_members".into(),
                (
                    b"10    Po10(RU)    Eth      LACP      Eth1/1(P)    Eth1/2(P)\n".to_vec(),
                    "core1/bundle_members".into(),
                ),
            ),
        ]),
    }
}

const PE2_CONFIG: &str = "Tue Nov 17 10:00:00.000 UTC
hostname pe2
vrf RED
!
interface Bundle-Ether20
!
interface Bundle-Ether20.100
 vrf RED
 ipv4 address 192.0.2.2 255.255.255.192
 encapsulation dot1q 100
!
interface GigabitEthernet0/0/0/2
 bundle id 20 mode on
!
interface GigabitEthernet0/0/0/5
 vrf RED
 ipv4 address 198.51.100.249 255.255.255.252
!
router hsrp
 interface Bundle-Ether20.100
  address-family ipv4
   hsrp 1
    address 192.0.2.3
    mac-address 0000.5e00.53a1
   !
   hsrp 2
    address 192.0.2.4
    mac-address 0000.5e00.53a2
   !
  !
 !
!
end
";

const PE2_INTERFACES: &str = "Tue Nov 17 10:00:01.000 UTC
Bundle-Ether20 is up, line protocol is up
  Interface state transitions: 1
  Hardware is Aggregated Ethernet interface(s), address is 0000.5e00.5370
  Internet address is Unknown
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation ARPA,
  Full-duplex, 1000Mb/s

Bundle-Ether20.100 is up, line protocol is up
  Interface state transitions: 1
  Hardware is VLAN sub-interface(s), address is 0000.5e00.5370
  Internet address is 192.0.2.2/26
  MTU 1518 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation 802.1Q Virtual LAN, VLAN Id 100,  loopback not set,

GigabitEthernet0/0/0/2 is up, line protocol is up
  Interface state transitions: 1
  Hardware is GigabitEthernet, address is 0000.5e00.5372 (bia 0000.5e00.5372)
  Internet address is Unknown
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation ARPA,

GigabitEthernet0/0/0/5 is up, line protocol is up
  Interface state transitions: 1
  Hardware is GigabitEthernet, address is 0000.5e00.5375 (bia 0000.5e00.5375)
  Internet address is 198.51.100.249/30
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation ARPA,
";

const PE2_RIB: &str = "Tue Nov 17 10:00:02.000 UTC

VRF: RED

Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
       L - local, (!) - FRR Backup path

Gateway of last resort is not set

C    192.0.2.0/26 is directly connected, 3d04h, Bundle-Ether20.100
L    192.0.2.2/32 is directly connected, 3d04h, Bundle-Ether20.100
C    198.51.100.248/30 is directly connected, 3d04h, GigabitEthernet0/0/0/5
L    198.51.100.249/32 is directly connected, 3d04h, GigabitEthernet0/0/0/5
";

/// The ARP rows of pe2, with the virtual MACs of the groups 1 and 3.
const PE2_ARP: &str = "Tue Nov 17 10:00:03.000 UTC

-------------------------------------------------------------------------------
0/0/CPU0
-------------------------------------------------------------------------------
Address         Age        Hardware Addr   State      Type  Interface
192.0.2.2       -          0000.5e00.5370  Interface  ARPA  BE20.100
192.0.2.1       00:00:41   0000.5e00.5320  Dynamic    ARPA  BE20.100
192.0.2.3       00:00:41   0000.5e00.53a1  Dynamic    ARPA  BE20.100
192.0.2.5       00:00:41   0000.5e00.53a3  Dynamic    ARPA  BE20.100
198.51.100.249  -          0000.5e00.5375  Interface  ARPA  Gi0/0/0/5
198.51.100.250  00:00:41   0000.5e00.5376  Dynamic    ARPA  Gi0/0/0/5
";

const PE2_LLDP: &str = "Tue Nov 17 10:00:06.000 UTC
Capability codes:
        (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
        (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other

------------------------------------------------
Local Interface: GigabitEthernet0/0/0/2
Chassis id: 0000.5e00.5300
Port id: GigabitEthernet0/0/0/2
Port Description: red-customer
System Name: pe1

System Description:
Example XR Software, Version 7.11.2

Time remaining: 101 seconds
Hold Time: 120 seconds
System Capabilities: R
Enabled Capabilities: R
Management Addresses:
  IPv4 address: 192.0.2.250
Peer MAC Address: 00:00:5e:00:53:42

Total entries displayed: 1

";

const PE2_HSRP: &str = "Tue Nov 17 10:00:05.000 UTC

IPv4 Groups:
                     P indicates configured to preempt.
                     |
Interface   Grp  Pri P State   Active addr     Standby addr    Group addr
BE20.100      1  100   Standby 192.0.2.1       local           192.0.2.3
BE20.100      2  110 P Active  local           192.0.2.1       192.0.2.4
";

/// The second router, on the other end of `Bundle-Ether20` of pe1.
fn pe2() -> Input {
    let sections = [
        ("interfaces", PE2_INTERFACES),
        ("rib", PE2_RIB),
        ("arp", PE2_ARP),
        ("lldp", PE2_LLDP),
        ("hsrp", PE2_HSRP),
    ]
    .into_iter()
    .map(|(n, t)| (n.to_string(), (t.as_bytes().to_vec(), format!("pe2/{n}"))))
    .collect();
    Input::Iosxr {
        name: "pe2".into(),
        config: PE2_CONFIG.as_bytes().to_vec(),
        file: "pe2/config".into(),
        collected: Collected::default(),
        sections,
    }
}

/// The estate of pe1 with its sections changed by `change`, core1 and pe2.
fn estate_with(change: impl Fn(&mut Sections)) -> Estate {
    let mut s = sections();
    change(&mut s);
    assemble(vec![core1(), pe1(s), pe2()])
}

fn estate() -> Estate {
    estate_with(|_| {})
}

fn twin_of(e: Estate) -> Twin {
    e.builder.build().expect("the twin builds")
}

fn twin() -> Twin {
    twin_of(estate())
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn query(t: &Twin, device: &str, ingress: &str, src: &str, dst: &str, reply: bool) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22);
    run(t, &h, device, ingress, reply)
}

fn run(t: &Twin, h: &Header, device: &str, ingress: &str, reply: bool) -> Answer {
    let q = Query::path(t, h).with_ingress(device, ingress);
    let q = if reply { q } else { q.without_reply() };
    Executor::new(t).run(&q).expect("the query runs")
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

fn only(a: &Answer) -> (VerdictKind, Vec<String>) {
    let mut v = show(a);
    assert_eq!(v.len(), 1, "{v:#?}");
    v.remove(0)
}

fn has(steps: &[String], function: &str) -> bool {
    steps.iter().any(|s| s.split(' ').next() == Some(function))
}

fn mac(s: &str) -> Mac {
    s.parse().unwrap()
}

#[test]
fn a_bundle_to_the_2_switches_of_a_vpc_pair_is_a_forwarding_choice() {
    use rsim_core::NetFunction as _;
    let doc = iosxr::read_text(CONFIG);
    let cfg = iosxr::read(
        &doc,
        &iosxr::table(&RouteTables::uniform(true, iosxr::dynamic_vrfs(&doc))),
    );
    let peer = |dev: &str| rsim_ingest::links::Peer {
        target: rsim_core::FunctionId::new(format!("{dev}/port/port-channel20/in")),
        far: (dev.to_string(), "port-channel20".to_string()),
        provenance: Vec::new(),
        remote: None,
    };
    let ext = rsim_ingest::links::External {
        peers: BTreeMap::from([(
            "Bundle-Ether20".to_string(),
            vec![peer("vpcb"), peer("vpca")],
        )]),
        ..Default::default()
    };
    let (low, _) = iosxr::lower(
        "pe1",
        "pe1/config".into(),
        &iosxr::profile(),
        &cfg,
        &sections(),
        &ext,
    );
    assert!(
        !low.notes.iter().any(|n| n.contains("more than one peer")),
        "{:#?}",
        low.notes
    );
    let ctx = rsim_core::Context {
        neighbour: rsim_core::Attr::Known(rsim_core::NeighbourTarget::Link),
        ..Default::default()
    };
    let arena = rsim_core::SetArena::standalone();
    let input = rsim_core::PacketSet::single(
        &arena,
        &Header::request(ip("192.0.2.10"), ip("198.51.100.1"), PROTO_TCP),
    );
    let mut seen = Vec::new();
    for f in &low.functions {
        let any: &dyn std::any::Any = f.as_ref();
        let Some(e) = any.downcast_ref::<rsim_functions::Egress>() else {
            continue;
        };
        if !e.interface.as_str().starts_with("Bundle-Ether20") {
            continue;
        }
        let out = e.apply(&input, &ctx, &rsim_core::FlowState::new());
        assert_eq!(out.len(), 2, "{}", e.interface);
        for (branch, peer) in out.iter().zip(["vpca", "vpcb"]) {
            assert_eq!(branch.packets.project_original(), input.project_original());
            assert_eq!(
                branch.outcome,
                rsim_core::Outcome::Forward(rsim_core::FunctionId::new(format!(
                    "{peer}/port/port-channel20/in"
                )))
            );
        }
        let alternatives: Vec<(rsim_core::AlternativeKind, String, u32, u32)> = out
            .iter()
            .filter_map(|b| {
                let a = b.alternative.as_ref()?;
                Some((a.kind, a.label.clone(), a.index, a.count))
            })
            .collect();
        assert_eq!(
            alternatives,
            [
                (
                    rsim_core::AlternativeKind::Choice,
                    "vpca/port/port-channel20/in".to_string(),
                    0,
                    2
                ),
                (
                    rsim_core::AlternativeKind::Choice,
                    "vpcb/port/port-channel20/in".to_string(),
                    1,
                    2
                ),
            ],
            "{}: {out:#?}",
            e.interface
        );
        seen.push(e.interface.to_string());
    }
    seen.sort();
    assert_eq!(seen, ["Bundle-Ether20.100", "Bundle-Ether20.200"]);
    // The frames from the 2 switches enter at the hand-off of the bundle.
    assert!(
        low.functions
            .iter()
            .any(|f| f.id().as_str() == "pe1/handoff/Bundle-Ether20"),
        "{:#?}",
        low.notes
    );
}

#[test]
fn the_summary_of_the_router() {
    let doc = iosxr::read_text(CONFIG);
    let cfg = iosxr::read(
        &doc,
        &iosxr::table(&RouteTables::uniform(true, iosxr::dynamic_vrfs(&doc))),
    );
    let (_, sum) = iosxr::lower(
        "pe1",
        "pe1/config".into(),
        &iosxr::profile(),
        &cfg,
        &sections(),
        &Default::default(),
    );
    assert_eq!(sum.host_name.as_deref(), Some("pe1"));
    let ports: Vec<&str> = sum.entries.keys().map(String::as_str).collect();
    assert_eq!(
        ports,
        [
            "Bundle-Ether10",
            "Bundle-Ether20",
            "GigabitEthernet0/0/0/3",
            "MgmtEth0/RP0/CPU0/0"
        ]
    );
    assert_eq!(
        sum.entries["Bundle-Ether20"].as_str(),
        "pe1/handoff/Bundle-Ether20"
    );
    assert_eq!(sum.port_macs["Bundle-Ether10"], mac("00:00:5e:00:53:01"));
    assert_eq!(sum.port_macs["Bundle-Ether20"], mac("00:00:5e:00:53:20"));
    assert_eq!(&*sum.port_spans["Bundle-Ether10"].file, "pe1/interfaces");
    assert_eq!(sum.facts["GigabitEthernet0/0/0/3"].speed_mbps, Some(1000));
    assert_eq!(sum.facts["GigabitEthernet0/0/0/3"].full_duplex, Some(true));
    assert_eq!(sum.facts["Bundle-Ether10"].speed_mbps, Some(20_000));
    // The bundle members, and the short names of the sections.
    assert_eq!(sum.port("Gi0/0/0/1"), "Bundle-Ether10");
    assert_eq!(sum.port("GigabitEthernet0/0/0/2"), "Bundle-Ether20");
    assert_eq!(sum.port("Gi0/0/0/3"), "GigabitEthernet0/0/0/3");
    // The layer 3 addresses by the dot1q VLAN of the sub-interfaces, with
    // the IPv6 addresses.
    let l3 = |p: &str, v: Option<u16>| -> Vec<String> {
        sum.l3[p][&v]
            .iter()
            .map(|(a, l)| format!("{a}/{l}"))
            .collect()
    };
    assert_eq!(sum.l3["Bundle-Ether20"].len(), 2);
    assert_eq!(
        l3("Bundle-Ether20", Some(100)),
        ["192.0.2.1/26", "192.0.2.65/26"]
    );
    assert_eq!(l3("Bundle-Ether20", Some(200)), ["192.0.2.129/26"]);
    assert_eq!(
        l3("Bundle-Ether10", None),
        ["198.51.100.1/30", "2001:db8:10::1/64"]
    );
    // The LLDP and CDP rows.
    assert!(sum.neighbour_section);
    let rows: Vec<(String, Option<&str>, Option<&str>)> = sum
        .neighbours
        .iter()
        .map(|n| {
            (
                sum.port(&n.port),
                n.name.as_deref(),
                n.remote_port.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (
                "Bundle-Ether10".into(),
                Some("core1.example.net"),
                Some("Ethernet1/2")
            ),
            (
                "Bundle-Ether20".into(),
                Some("pe2"),
                Some("GigabitEthernet0/0/0/2")
            ),
            ("Bundle-Ether10".into(), Some("core1"), Some("Ethernet1/1")),
            ("Bundle-Ether10".into(), Some("core1"), Some("Ethernet1/2")),
        ]
    );
    assert_eq!(sum.neighbours[0].chassis, Some(mac("00:00:5e:00:53:51")));
    assert_eq!(&*sum.neighbours[0].span.file, "pe1/lldp");
    assert_eq!(&*sum.neighbours[2].span.file, "pe1/cdp");
    // The next hops of each VRF, the backup path too.
    for hop in ["203.0.113.254", "198.51.100.2", "203.0.113.9", "192.0.2.10"] {
        assert!(sum.next_hops.contains(&ip(hop)), "{hop}");
    }
    // The ARP rows of the sub-interfaces with their VLAN, and of an
    // untagged port with no VLAN.
    let arp: BTreeSet<(Option<u16>, String)> = sum
        .arp
        .iter()
        .map(|(v, a, _, _)| (*v, a.to_string()))
        .collect();
    assert!(arp.contains(&(Some(100), "192.0.2.10".into())));
    assert!(arp.contains(&(Some(200), "192.0.2.130".into())));
    assert!(arp.contains(&(None, "198.51.100.2".into())));
    assert!(sum.ports.is_empty() && sum.macs.is_empty());
}

#[test]
fn a_bundle_below_its_minimum_active_bandwidth_is_not_up_after_a_member_link_down() {
    use rsim_ingest::scenario::{CHANNEL_NOT_KNOWN, Layer};
    let route = |t: &Twin| {
        t.functions().find_map(|f| {
            let any: &dyn std::any::Any = f.as_ref();
            let lookup = any.downcast_ref::<rsim_functions::RouteLookup>()?;
            if lookup.meta.device.as_str() != "pe1" {
                return None;
            }
            lookup
                .tables
                .get(&rsim_core::VrfId::new("default"))?
                .get(&"198.51.100.0/30".parse().unwrap())
        })
    };
    for (minimum, kbps, survives) in [
        ("bandwidth 1500000", "1000000", Some(false)),
        ("bandwidth 1000000", "1000000", Some(true)),
        ("bandwidth 900000", "1000000", Some(true)),
        ("bandwidth 150000", "100000", Some(false)),
        ("bandwidth 1500000", "-", None),
        ("links 2", "1000000", Some(false)),
        ("links 1", "1000000", Some(true)),
    ] {
        let mut router = pe1(sections());
        let Input::Iosxr {
            config, sections, ..
        } = &mut router
        else {
            unreachable!()
        };
        // Isolate directly connected routing from the full fixture's
        // dynamic protocols, inbound ACL and default route.
        *config = format!(
            "hostname pe1
interface Bundle-Ether10
 ipv4 address 198.51.100.1 255.255.255.252
 bundle minimum-active {minimum}
!
interface GigabitEthernet0/0/0/0
 bundle id 10 mode active
!
interface GigabitEthernet0/0/0/1
 bundle id 10 mode active
!
interface GigabitEthernet0/0/0/3
 ipv4 address 203.0.113.2 255.255.255.0
!
end
"
        )
        .into_bytes();
        sections.retain(|name, _| {
            matches!(
                name.as_str(),
                "rib" | "interfaces" | "arp" | "bundle_members" | "lldp" | "cdp"
            )
        });
        // The shared collection has LLDP on member 1 and CDP on both
        // members. Supply matching LLDP rows on both cables so that
        // losing member 1 leaves independent evidence for member 0.
        let rows = &mut sections.get_mut("lldp").unwrap().0;
        let divider = "------------------------------------------------\n";
        let mut pieces = std::str::from_utf8(rows).unwrap().split(divider);
        let header = pieces.next().unwrap();
        let second = pieces.next().unwrap();
        let first = second
            .replace("GigabitEthernet0/0/0/1", "GigabitEthernet0/0/0/0")
            .replace("Ethernet1/2", "Ethernet1/1")
            .replace("to-pe1-b", "to-pe1-a")
            .replace("53:52", "53:51");
        *rows = format!("{header}{divider}{first}{divider}{second}Total entries displayed: 2\n")
            .into_bytes();
        let rib = &mut sections.get_mut("rib").unwrap().0;
        let original = std::str::from_utf8(rib).unwrap();
        let mut selected = original
            .split_once("Gateway of last resort")
            .unwrap()
            .0
            .to_owned();
        selected.push_str("Gateway of last resort is not set\n\n");
        for line in original.split("VRF: BLUE").next().unwrap().lines() {
            if (line.starts_with("C ") || line.starts_with("L "))
                && (line.ends_with("Bundle-Ether10") || line.ends_with("GigabitEthernet0/0/0/3"))
            {
                selected.push_str(line);
                selected.push('\n');
            }
        }
        *rib = selected.into_bytes();
        // Use the same negotiated rate on both members. The missing
        // speed case loses the surviving member's telemetry only.
        let rate = if kbps == "100000" { 100_000 } else { 1_000_000 };
        let rows = &mut sections.get_mut("bundle_members").unwrap().0;
        *rows = std::str::from_utf8(rows)
            .unwrap()
            .split_once("Bundle-Ether20")
            .unwrap()
            .0
            .replace("0x0001     1000000", &format!("0x0001     {kbps}"))
            .replace("0x0002     1000000", &format!("0x0002     {rate}"))
            .into_bytes();
        let rows = &mut sections.get_mut("interfaces").unwrap().0;
        *rows = std::str::from_utf8(rows)
            .unwrap()
            .split("\n\n")
            .filter(|s| {
                s.contains("Bundle-Ether10 is up")
                    || s.starts_with("GigabitEthernet0/0/0/0 ")
                    || s.starts_with("GigabitEthernet0/0/0/1 ")
                    || s.starts_with("GigabitEthernet0/0/0/3 ")
            })
            .map(|s| {
                if s.starts_with("GigabitEthernet0/0/0/3 ") {
                    s.to_string()
                } else {
                    s.replace("20000000 Kbit", &format!("{} Kbit", rate * 2))
                        .replace("20000Mb/s", &format!("{}Mb/s", rate / 500))
                        .replace("1000000 Kbit", &format!("{rate} Kbit"))
                        .replace("9216 bytes", "1514 bytes")
                }
            })
            .collect::<Vec<_>>()
            .join("\n\n")
            .into_bytes();
        rows.push(b'\n');
        let mut switch = core1();
        let Input::Nxos {
            config, sections, ..
        } = &mut switch
        else {
            unreachable!()
        };
        *config = CORE1
            .replace(
                "hostname core1\n",
                "hostname core1\nfeature lacp\nfeature lldp\n",
            )
            .into_bytes();
        sections.insert("bundle_members".into(), (
            b"Group Port-       Type     Protocol  Member Ports\n      Channel\n--------------------------------------------------------------------------------\n10    Po10(RU)    Eth      LACP      Eth1/1(P)    Eth1/2(P)\n".to_vec(),
            "core1/bundle_members".into(),
        ));
        let devices = vec![switch, router];
        let path = |t: &Twin| {
            let mut h = Header::request(ip("203.0.113.10"), ip("198.51.100.2"), PROTO_ICMP);
            h.icmp_type = FieldValue::Known(8);
            h.icmp_code = FieldValue::Known(0);
            only(&run(t, &h, "pe1", "GigabitEthernet0/0/0/3", false))
        };
        let base = twin_of(assemble(devices.clone()));
        let initial = route(&base).unwrap();
        assert_eq!(initial.next_hops()[0].interface.as_str(), "Bundle-Ether10");
        assert_eq!(path(&base).0, VerdictKind::Deliver);
        for endpoint in ["pe1:GigabitEthernet0/0/0/1", "core1:Ethernet1/2"] {
            let layers = [Layer::parse(&format!("link-down {endpoint}")).unwrap()];
            let (after, reused) = rsim_test_support::delta::held_scenario(
                devices.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers,
            )
            .unwrap();
            assert!(reused.is_some());
            let key = ("pe1".into(), "Bundle-Ether10".into());
            let joined = after.links.contains_key(&key);
            let twin = twin_of(after);
            let (verdict, steps) = path(&twin);
            let applied = route(&twin);
            match survives {
                Some(true) => {
                    assert!(joined, "{minimum} {kbps} {endpoint} {steps:?}");
                    assert_eq!(applied.unwrap().next_hops(), initial.next_hops());
                    assert_eq!(verdict, VerdictKind::Deliver, "{steps:?}");
                    assert!(has(&steps, "core1/handoff/port-channel10"));
                }
                Some(false) => {
                    assert!(
                        !joined && applied.is_none(),
                        "{minimum} {kbps} {endpoint} {steps:?}"
                    );
                    assert_eq!(verdict, VerdictKind::Drop, "{steps:?}");
                    assert!(!has(&steps, "pe1/out/Bundle-Ether10"));
                }
                None => {
                    assert_eq!(applied.unwrap().unknown_reason(), Some(CHANNEL_NOT_KNOWN));
                    assert_eq!(verdict, VerdictKind::Unknown, "{steps:?}");
                    assert!(!has(&steps, "core1/handoff/port-channel10"));
                }
            }
            let local = query(
                &twin,
                "core1",
                "Ethernet1/3",
                "198.51.100.130",
                "198.51.100.129",
                false,
            );
            assert_eq!(only(&local).0, VerdictKind::Deliver);
        }
    }
}

#[test]
fn a_path_crosses_from_the_switch_to_the_router() {
    let t = twin();
    spans::assert_spans(&t);
    spans::assert_shared_files(&t, "core1/config");
    crate::binding_spans(
        &t,
        &[
            ("core1/in/Ethernet1/3", "core1/config", 14, 17),
            ("pe1/in/Bundle-Ether20.100", "pe1/config", 125, 132),
            ("pe2/in/Bundle-Ether20.100", "pe2/config", 7, 10),
        ],
    );
    let a = query(
        &t,
        "core1",
        "Ethernet1/3",
        "198.51.100.130",
        "203.0.113.1",
        false,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
    for f in [
        "core1/out/port-channel10",
        "pe1/handoff/Bundle-Ether10",
        "pe1/in/Bundle-Ether10",
        "pe1/local/gate",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    let b = &a.branches().next().unwrap();
    let files: BTreeSet<String> = b
        .steps
        .iter()
        .filter(|s| s.function.as_str() == "core1/out/port-channel10")
        .flat_map(|s| s.provenance.iter())
        .map(|s| s.file.to_string())
        .collect();
    // The LLDP rows of the NX-OS switch are rows of a JSON table.
    for f in ["core1/lldp#row", "pe1/lldp", "pe1/cdp", "pe1/interfaces"] {
        assert!(files.contains(f), "{f} not in {files:?}");
    }
}

#[test]
fn a_path_crosses_from_the_router_to_the_switch() {
    let t = twin();
    let mut h = Header::request(ip("203.0.113.10"), ip("198.51.100.129"), PROTO_ICMP);
    h.icmp_type = FieldValue::Known(8);
    h.icmp_code = FieldValue::Known(0);
    let a = run(&t, &h, "pe1", "GigabitEthernet0/0/0/3", false);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for f in [
        "pe1/acl-in/GigabitEthernet0/0/0/3",
        "pe1/out/Bundle-Ether10",
        "core1/handoff/port-channel10",
        "core1/in/port-channel10",
        "core1/deliver",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    // The link step names the speed of both ends, and the frame leaves
    // with the MAC of the bundle and no tag.
    let b = &a.branches().next().unwrap();
    let out = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "pe1/out/Bundle-Ether10")
        .unwrap();
    assert!(
        out.reason.detail.contains("20000 Mbit/s full duplex"),
        "{}",
        out.reason.detail
    );
    let w = out.output.witness().unwrap();
    assert_eq!(
        w.current.src_mac,
        FieldValue::Known(mac("00:00:5e:00:53:01"))
    );
    assert_eq!(
        w.current.dst_mac,
        FieldValue::Known(mac("00:00:5e:00:53:02"))
    );
    assert_eq!(w.current.vlan, FieldValue::Absent);
}

#[test]
fn a_sub_interface_sends_its_dot1q_vlan_to_the_active_router_of_the_group() {
    let t = twin();
    // Group 1: pe1 is active, pe2 is standby.
    let a = query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        "192.0.2.3",
        false,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
    for f in [
        "pe2/out/Bundle-Ether20.100",
        "pe1/handoff/Bundle-Ether20",
        "pe1/in/Bundle-Ether20.100",
        "pe1/local/gate",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    let b = &a.branches().next().unwrap();
    let out = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "pe2/out/Bundle-Ether20.100")
        .unwrap();
    let w = out.output.witness().unwrap();
    assert_eq!(w.current.vlan, FieldValue::Known(100));
    assert_eq!(
        w.current.dst_mac,
        FieldValue::Known(mac("00:00:5e:00:53:a1"))
    );
    // Group 2: pe2 is active and delivers on its own.
    let (verdict, steps) = only(&query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        "192.0.2.4",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Deliver);
    assert!(has(&steps, "pe2/deliver"), "{steps:#?}");
    assert!(!has(&steps, "pe1/handoff/Bundle-Ether20"), "{steps:#?}");
}

#[test]
fn the_standby_router_sends_to_the_virtual_mac_of_the_active_router() {
    let t = twin_of(estate());
    let (verdict, steps) = only(&query(
        &t,
        "pe1",
        "Bundle-Ether20.100",
        "192.0.2.20",
        "192.0.2.4",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for f in [
        "pe1/qos-out/Bundle-Ether20.100",
        "pe1/out/Bundle-Ether20.100",
        "pe2/handoff/Bundle-Ether20",
        "pe2/in/Bundle-Ether20.100",
        "pe2/deliver",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    assert!(!has(&steps, "pe1/deliver"), "{steps:#?}");
}

fn unresolved_hsrp(t: &Twin, group: u32, addr: &str, observed: bool) {
    let config_line = if group == 1 { 274 } else { 286 };
    for (device, ingress, src, terminal) in [
        (
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            "pe1/handoff/Bundle-Ether20",
        ),
        ("pe1", "Bundle-Ether20.100", "192.0.2.20", "pe1/route"),
    ] {
        let a = query(t, device, ingress, src, addr, false);
        let (k, path) = only(&a);
        assert_eq!(k, VerdictKind::Unknown, "{path:?}");
        let b = a.branches().next().unwrap();
        let step = b.steps.last().unwrap();
        assert_eq!(step.function.as_str(), terminal, "{path:?}");
        if device == "pe2" {
            assert!(
                step.reason
                    .detail
                    .contains("Bundle-Ether20.100: virtual MAC of an HSRP group of unknown state"),
                "{path:?}"
            );
        } else {
            assert!(
                step.reason.detail.contains(&format!("{addr}/32"))
                    && step.reason.detail.contains("VRF RED, no next hop"),
                "{path:?}"
            );
        }
        let spans = &step.provenance;
        assert!(
            spans
                .iter()
                .any(|s| s.file.as_ref() == "pe1/config" && s.first_line == config_line),
            "{terminal} {spans:?}"
        );
        // Group 1 is active in the group-3 fixture. Its row is part
        // of the receiving port's MAC set, independent of group 3.
        assert_eq!(
            spans
                .iter()
                .any(|s| s.file.as_ref() == "pe1/hsrp" && s.first_line == 7),
            observed || (group == 3 && device == "pe2"),
            "{terminal} {spans:?}"
        );
    }
}

#[test]
fn a_group_with_no_row_in_show_hsrp_gives_unknown_for_its_address_and_mac() {
    let e = estate();
    assert!(
        e.notes["pe1"].iter().any(|n| n
            == "Bundle-Ether20.100: HSRP group 3: 0 IPv4 rows of the group in show hsrp, virtual address and MAC unknown"),
        "{:#?}",
        e.notes["pe1"]
    );
    let t = twin_of(e);
    // The virtual MAC of the group at the hand-off.
    let (verdict, steps) = only(&query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        "192.0.2.5",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "pe1/handoff/Bundle-Ether20"), "{steps:#?}");
    assert!(!has(&steps, "pe1/in/Bundle-Ether20.100"), "{steps:#?}");
    // The virtual address at the route lookup.
    let (verdict, steps) = only(&query(
        &t,
        "pe1",
        "Bundle-Ether20.100",
        "192.0.2.20",
        "192.0.2.5",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "pe1/route"), "{steps:#?}");
    // The other MACs of the port stay exact.
    let (verdict, steps) = only(&query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        "192.0.2.3",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
    unresolved_hsrp(&t, 3, "192.0.2.5", false);
}

#[test]
fn a_state_that_cannot_be_read_gives_unknown() {
    let bogus = |s: &mut Sections| {
        let (b, _) = s.get_mut("hsrp").unwrap();
        *b = String::from_utf8(b.clone())
            .unwrap()
            .replace("P Active  local", "P Resign  local")
            .into_bytes();
    };
    let without = |s: &mut Sections| {
        s.remove("hsrp");
    };
    for (change, why) in [
        (
            &bogus as &dyn Fn(&mut Sections),
            "state \"Resign\" not known",
        ),
        (&without, "no show hsrp section"),
    ] {
        let e = estate_with(change);
        let note =
            format!("Bundle-Ether20.100: HSRP group 1: {why}, virtual address and MAC unknown");
        assert!(e.notes["pe1"].contains(&note), "{:#?}", e.notes["pe1"]);
        let t = twin_of(e);
        unresolved_hsrp(&t, 1, "192.0.2.3", why.contains("Resign"));
        let healthy = twin_of(estate());
        let (k, path) = only(&query(
            &healthy,
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            "192.0.2.3",
            false,
        ));
        assert_eq!(k, VerdictKind::Drop, "{path:?}");
        assert!(has(&path, "pe1/local/gate"), "{path:?}");
        for (device, ingress, src) in [
            ("pe2", "GigabitEthernet0/0/0/5", "198.51.100.250"),
            ("pe1", "Bundle-Ether20.100", "192.0.2.20"),
        ] {
            let (verdict, steps) = only(&query(&t, device, ingress, src, "192.0.2.3", false));
            assert_eq!(verdict, VerdictKind::Unknown, "{why}: {steps:#?}");
            assert!(!has(&steps, "pe1/deliver"), "{steps:#?}");
        }
    }
}

#[test]
fn an_active_version_1_group_above_255_with_no_mac_address_line_makes_the_port_unknown() {
    let config = String::from_utf8_lossy(CONFIG)
        .replacen(
            "   hsrp 1\n    address 192.0.2.3\n",
            "   hsrp 256\n    address 192.0.2.3\n",
            1,
        )
        .replace("    mac-address 0000.5e00.53a1\n", "");
    let mut sections = sections();
    let (b, _) = sections.get_mut("hsrp").unwrap();
    let hsrp = String::from_utf8(b.clone()).unwrap();
    let row = "BE20.100      1  110 P Active  local           192.0.2.2";
    assert!(hsrp.contains(row));
    *b = hsrp
        .replacen(
            row,
            "BE20.100    256  110 P Active  local           192.0.2.2",
            1,
        )
        .into_bytes();
    let e = assemble(vec![
        core1(),
        Input::Iosxr {
            name: "pe1".into(),
            config: config.into_bytes(),
            file: "pe1/config".into(),
            collected: Collected::default(),
            sections,
        },
        pe2(),
    ]);
    assert!(
        e.notes["pe1"].iter().any(|n| n
            == "Bundle-Ether20.100: HSRP group 256: no virtual MAC of the HSRP version and the group number, virtual MAC not known"),
        "{:#?}",
        e.notes["pe1"]
    );
    let t = twin_of(e);
    // Each frame of the port is unknown.
    let (verdict, steps) = only(&query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        "192.0.2.1",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "pe1/handoff/Bundle-Ether20"), "{steps:#?}");
    // The virtual address of the active group stays a local route.
    let (verdict, steps) = only(&query(
        &t,
        "pe1",
        "Bundle-Ether20.100",
        "192.0.2.20",
        "192.0.2.3",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
}

/// pe2 with the sub-interface `Bundle-Ether20.300` on VLAN 300 and ARP rows
/// for 192.0.2.193, a MAC of pe1, 192.0.2.200, a MAC of no router, and
/// 192.0.2.250, the virtual MAC of VRRP group 1.
fn pe2_with_vlan_300() -> Input {
    pe2_with_encapsulation("encapsulation dot1q 300")
}

/// pe2 with the sub-interface `Bundle-Ether20.300` of the line `encap`.
fn pe2_with_encapsulation(encap: &str) -> Input {
    let config = PE2_CONFIG.replace(
        "interface GigabitEthernet0/0/0/2\n",
        &format!("interface Bundle-Ether20.300\n vrf RED\n ipv4 address 192.0.2.194 255.255.255.192\n {encap}\n!\ninterface GigabitEthernet0/0/0/2\n"),
    );
    let interfaces = PE2_INTERFACES.replace(
        "GigabitEthernet0/0/0/2 is up",
        "Bundle-Ether20.300 is up, line protocol is up
  Interface state transitions: 1
  Hardware is VLAN sub-interface(s), address is 0000.5e00.5370
  Internet address is 192.0.2.194/26
  MTU 1518 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation 802.1Q Virtual LAN, VLAN Id 300,  loopback not set,

GigabitEthernet0/0/0/2 is up",
    );
    let rib = format!(
        "{PE2_RIB}C    192.0.2.192/26 is directly connected, 3d04h, Bundle-Ether20.300\n\
         L    192.0.2.194/32 is directly connected, 3d04h, Bundle-Ether20.300\n"
    );
    let arp = format!(
        "{PE2_ARP}192.0.2.193     00:00:41   0000.5e00.5320  Dynamic    ARPA  BE20.300\n\
         192.0.2.200     00:00:41   0000.5e00.5390  Dynamic    ARPA  BE20.300\n\
         192.0.2.201     00:00:41   0000.5e00.0201  Dynamic    ARPA  BE20.300\n\
         192.0.2.250     00:00:41   0000.5e00.0101  Dynamic    ARPA  BE20.300\n"
    );
    let sections = [
        ("interfaces", interfaces.as_str()),
        ("rib", rib.as_str()),
        ("arp", arp.as_str()),
        ("lldp", PE2_LLDP),
        ("hsrp", PE2_HSRP),
    ]
    .into_iter()
    .map(|(n, t)| (n.to_string(), (t.as_bytes().to_vec(), format!("pe2/{n}"))))
    .collect();
    Input::Iosxr {
        name: "pe2".into(),
        config: config.into_bytes(),
        file: "pe2/config".into(),
        collected: Collected::default(),
        sections,
    }
}

/// pe1 with `stanza` added before `Loopback0`.
fn pe1_with(stanza: &str) -> Input {
    let config = String::from_utf8_lossy(CONFIG).replacen(
        "\ninterface Loopback0\n",
        &format!("\n{stanza}interface Loopback0\n"),
        1,
    );
    Input::Iosxr {
        name: "pe1".into(),
        config: config.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }
}

#[test]
fn a_vlan_of_a_sub_interface_that_is_not_lowered_gives_unknown() {
    let l2 = "interface Bundle-Ether20.300 l2transport\n encapsulation dot1q 300\n!\n";
    let routed = "interface Bundle-Ether20.300\n vrf BLUE\n ipv4 address 192.0.2.193 255.255.255.192\n encapsulation dot1q 300 second-dot1q any\n!\n";
    let unnumbered = "interface Bundle-Ether20.300\n vrf BLUE\n ipv4 unnumbered Loopback0\n encapsulation dot1q 300\n!\n";
    let ipv6 = "interface Bundle-Ether20.300\n vrf BLUE\n ipv6 address 2001:db8::1/64\n encapsulation dot1q 300\n!\n";
    for (stanza, dst) in [
        (l2, "192.0.2.200"),
        (l2, "192.0.2.193"),
        (unnumbered, "192.0.2.193"),
        (ipv6, "192.0.2.193"),
    ] {
        let t = twin_of(assemble(vec![
            core1(),
            pe1_with(stanza),
            pe2_with_vlan_300(),
        ]));
        let (verdict, steps) = only(&query(
            &t,
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            dst,
            false,
        ));
        if stanza == ipv6 {
            // The ARP row selects the physical MAC of pe1. VLAN 300
            // identifies the subinterface even without an IPv6 RIB.
            assert_eq!(verdict, VerdictKind::Drop, "{stanza}{dst}: {steps:#?}");
            assert!(
                steps.iter().any(|s| s
                    == "pe1/in/Bundle-Ether20.300 IPv4 processing disabled on Bundle-Ether20.300"),
                "{steps:#?}"
            );
        } else {
            assert_eq!(verdict, VerdictKind::Unknown, "{stanza}{dst}: {steps:#?}");
        }
        assert!(has(&steps, "pe1/handoff/Bundle-Ether20"), "{steps:#?}");
        // A frame of a VLAN of a lowered sub-interface is not affected.
        let (verdict, steps) = only(&query(
            &t,
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            "192.0.2.3",
            false,
        ));
        assert_eq!(verdict, VerdictKind::Drop, "{stanza}: {steps:#?}");
        assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
    }
    // The wildcard accepts an inner tag, but a single tag cannot select it.
    for (encap, dst, expected) in [
        ("encapsulation dot1q 300", "192.0.2.200", VerdictKind::Drop),
        ("encapsulation dot1q 300", "192.0.2.193", VerdictKind::Drop),
        (
            "encapsulation dot1q 300 second-dot1q 5",
            "192.0.2.193",
            VerdictKind::Unknown,
        ),
    ] {
        let t = twin_of(assemble(vec![
            core1(),
            pe1_with(routed),
            pe2_with_encapsulation(encap),
        ]));
        let (kind, steps) = only(&query(
            &t,
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            dst,
            false,
        ));
        assert_eq!(kind, expected, "{encap} {dst}: {steps:#?}");
        assert!(
            steps
                .last()
                .unwrap()
                .starts_with("pe1/handoff/Bundle-Ether20"),
            "{steps:#?}"
        );
        assert!(!has(&steps, "pe1/in/Bundle-Ether20.300"));
    }
    // With no such sub-interface, the frames of VLAN 300 to a MAC of pe1
    // are dropped.
    let t = twin_of(assemble(vec![
        core1(),
        pe1(sections()),
        pe2_with_vlan_300(),
    ]));
    for (dst, kind) in [
        ("192.0.2.200", VerdictKind::Drop),
        ("192.0.2.193", VerdictKind::Drop),
    ] {
        let (verdict, steps) = only(&query(
            &t,
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            dst,
            false,
        ));
        assert_eq!(verdict, kind, "{dst}: {steps:#?}");
        assert!(
            steps
                .iter()
                .any(|s| s.starts_with("pe1/handoff/Bundle-Ether20")),
            "{steps:#?}"
        );
    }
}

/// pe2 with the address 203.0.113.130/26 on the untagged `Bundle-Ether20`,
/// and an ARP row of 203.0.113.140 on it.
fn pe2_with_untagged_bundle() -> Input {
    let config = PE2_CONFIG.replacen(
        "interface Bundle-Ether20\n!\n",
        "interface Bundle-Ether20\n vrf RED\n ipv4 address 203.0.113.130 255.255.255.192\n!\n",
        1,
    );
    let interfaces = PE2_INTERFACES.replacen(
        "Internet address is Unknown",
        "Internet address is 203.0.113.130/26",
        1,
    );
    let rib = format!(
        "{PE2_RIB}C    203.0.113.128/26 is directly connected, 3d04h, Bundle-Ether20\n\
         L    203.0.113.130/32 is directly connected, 3d04h, Bundle-Ether20\n"
    );
    let arp = format!(
        "{PE2_ARP}203.0.113.130   -          0000.5e00.5370  Interface  ARPA  BE20\n\
         203.0.113.140   00:00:41   0000.5e00.5391  Dynamic    ARPA  BE20\n"
    );
    let sections = [
        ("interfaces", interfaces.as_str()),
        ("rib", rib.as_str()),
        ("arp", arp.as_str()),
        ("lldp", PE2_LLDP),
        ("hsrp", PE2_HSRP),
    ]
    .into_iter()
    .map(|(n, t)| (n.to_string(), (t.as_bytes().to_vec(), format!("pe2/{n}"))))
    .collect();
    Input::Iosxr {
        name: "pe2".into(),
        config: config.into_bytes(),
        file: "pe2/config".into(),
        collected: Collected::default(),
        sections,
    }
}

#[test]
fn an_untagged_frame_of_an_l2transport_sub_interface_with_no_tag_is_unknown() {
    let query_140 = |t: &Twin| {
        only(&query(
            t,
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            "203.0.113.140",
            false,
        ))
    };
    let l2 = "interface Bundle-Ether20.400 l2transport\n encapsulation untagged\n!\n";
    let t = twin_of(assemble(vec![
        core1(),
        pe1_with(l2),
        pe2_with_untagged_bundle(),
    ]));
    let (verdict, steps) = query_140(&t);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        steps
            .iter()
            .any(|s| s.starts_with("pe1/handoff/Bundle-Ether20 ")
                && s.contains("Bundle-Ether20.400 l2transport not lowered")),
        "{steps:#?}"
    );
    // The unrelated HSRP group on VLAN 100 cannot own an untagged frame.
    let t = twin_of(assemble(vec![
        core1(),
        pe1(sections()),
        pe2_with_untagged_bundle(),
    ]));
    let (verdict, steps) = query_140(&t);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(
        steps
            .last()
            .unwrap()
            .starts_with("pe1/handoff/Bundle-Ether20"),
        "{steps:#?}"
    );
    assert!(!has(&steps, "pe1/in/Bundle-Ether20.100"));
}

#[test]
fn a_sub_interface_with_2_tags_sends_and_takes_the_frames_of_both_tags() {
    let encap = "encapsulation dot1q 300 second-dot1q 5";
    let stanza = format!(
        "interface Bundle-Ether20.300\n vrf BLUE\n ipv4 address 192.0.2.193 255.255.255.192\n {encap}\n!\n"
    );
    // The local route needs evidence that the newly configured
    // sub-interface is up. The parent alone cannot establish that fact.
    let live_pe1 = || {
        let mut input = pe1_with(&stanza);
        let Input::Iosxr { sections, .. } = &mut input else {
            unreachable!()
        };
        sections.get_mut("interfaces").unwrap().0.extend_from_slice(
            b"\nBundle-Ether20.300 is up, line protocol is up\n  Hardware is VLAN sub-interface(s), address is 0000.5e00.5320\n  Internet address is 192.0.2.193/26\n  MTU 1522 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)\n"
        );
        input
    };
    let t = twin_of(assemble(vec![
        core1(),
        live_pe1(),
        pe2_with_encapsulation(encap),
    ]));
    let (verdict, steps) = only(&query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        "192.0.2.193",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
    assert!(
        steps.contains(
            &"pe1/handoff/Bundle-Ether20/mac VLAN 300, inner VLAN 5 to pe1/in/Bundle-Ether20.300"
                .to_string()
        ),
        "{steps:#?}"
    );
    // A frame with one tag of the outer VLAN is not a frame of the
    // sub-interface.
    let t = twin_of(assemble(vec![core1(), live_pe1(), pe2_with_vlan_300()]));
    let (verdict, steps) = only(&query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        "192.0.2.193",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(
        steps
            .last()
            .unwrap()
            .starts_with("pe1/handoff/Bundle-Ether20"),
        "{steps:#?}"
    );
    assert!(!has(&steps, "pe1/in/Bundle-Ether20.300"));
}

#[test]
fn an_egress_with_no_link_stays_without_a_link() {
    let mut h = Header::request(ip("203.0.113.10"), ip("198.51.100.129"), PROTO_ICMP);
    h.icmp_type = FieldValue::Known(8);
    h.icmp_code = FieldValue::Known(0);
    for linked in [false, true] {
        let mut inputs = vec![pe1(sections())];
        if linked {
            inputs.push(core1());
        }
        let t = twin_of(assemble(inputs));
        let a = run(&t, &h, "pe1", "GigabitEthernet0/0/0/3", false);
        let (kind, steps) = only(&a);
        assert!(has(&steps, "pe1/out/Bundle-Ether10"), "{steps:#?}");
        assert_eq!(has(&steps, "core1/handoff/port-channel10"), linked);
        if linked {
            assert_eq!(kind, VerdictKind::Deliver, "{steps:#?}");
            assert!(has(&steps, "core1/deliver"));
        } else {
            assert_eq!(kind, VerdictKind::Unknown, "{steps:#?}");
            let b = a.branches().next().unwrap();
            let last = b.steps.last().unwrap();
            assert_eq!(last.function.as_str(), "pe1/out/Bundle-Ether10");
            assert_eq!(last.reason.code, rsim_core::ReasonCode::NoLink);
            assert!(
                !steps
                    .iter()
                    .any(|s| s.starts_with("pe1/handoff") || s.starts_with("core1/"))
            );
        }
    }
}

#[test]
fn two_builds_give_the_same_answers() {
    let (a, b) = (twin(), twin());
    for (device, ingress, src, dst) in [
        ("core1", "Ethernet1/3", "198.51.100.130", "203.0.113.1"),
        (
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            "192.0.2.3",
        ),
        (
            "pe2",
            "GigabitEthernet0/0/0/5",
            "198.51.100.250",
            "192.0.2.5",
        ),
        ("pe1", "Bundle-Ether20.100", "192.0.2.20", "192.0.2.5"),
    ] {
        let q = |t: &Twin| query(t, device, ingress, src, dst, true);
        let (left, right) = (q(&a), q(&b));
        assert_eq!(show(&left), show(&right));
        rsim_test_support::delta::same_answer(&left, &right);
    }
    assert_eq!(estate().notes, estate().notes);
}

const SUB_300: &str = "interface Bundle-Ether20.300\n vrf BLUE\n ipv4 address 192.0.2.193 255.255.255.192\n encapsulation dot1q 300\n!\n";
const VRRP_300: &str = "router vrrp\n interface Bundle-Ether20.300\n  address-family ipv4\n   vrrp 1\n    address 192.0.2.250\n   !\n  !\n !\n!\n";

/// The path from pe2 to `dst` with pe1 of `pe1`.
fn vrrp_run(pe1: Input, dst: &str) -> (VerdictKind, Vec<String>) {
    let t = twin_of(assemble(vec![core1(), pe1, pe2_with_vlan_300()]));
    only(&query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        dst,
        false,
    ))
}

#[test]
fn a_frame_to_the_virtual_mac_of_a_master_vrrp_group_gives_a_route_lookup() {
    let (verdict, steps) = vrrp_run(pe1_with(&format!("{SUB_300}{VRRP_300}")), "192.0.2.250");
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
    for f in [
        "pe1/handoff/Bundle-Ether20",
        "pe1/in/Bundle-Ether20.300",
        "pe1/local/gate",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    assert!(
        steps.iter().any(|s| s.starts_with("pe1/route")),
        "{steps:#?}"
    );
    // A frame to a MAC of no router is not for pe1.
    let config = String::from_utf8_lossy(CONFIG).replacen(HSRP_IPV6, "", 1);
    let (verdict, steps) = vrrp_run(
        pe1_config_with_sub_300(&format!("{VRRP_300}{config}")),
        "192.0.2.200",
    );
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
}

#[test]
fn a_vrrp_group_whose_state_is_not_collected_is_unknown() {
    let mut sections = sections();
    sections.remove("vrrp");
    // An indented OSPF attachment also names Loopback0. Only insert
    // the subinterface and VRRP process before the top-level stanza.
    let config = String::from_utf8_lossy(CONFIG).replace(
        "\ninterface Loopback0\n",
        &format!("\n{SUB_300}{VRRP_300}interface Loopback0\n"),
    );
    assert_eq!(config.matches(SUB_300).count(), 1);
    let pe1 = Input::Iosxr {
        name: "pe1".into(),
        config: config.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections,
    };
    let (verdict, steps) = vrrp_run(pe1, "192.0.2.250");
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(!has(&steps, "pe1/deliver"), "{steps:#?}");
    let last = steps.last().unwrap();
    assert!(
        last.starts_with("pe1/handoff/Bundle-Ether20 ")
            && last.contains("Bundle-Ether20.300: virtual MAC of an VRRP group of unknown state"),
        "{last}"
    );
    let (k, restored) = vrrp_run(pe1_with(&format!("{SUB_300}{VRRP_300}")), "192.0.2.250");
    assert_eq!(k, VerdictKind::Drop, "{restored:?}");
    assert!(has(&restored, "pe1/in/Bundle-Ether20.300") && has(&restored, "pe1/local/gate"));
}

#[test]
fn ipv6_vrrp_owns_only_its_assigned_mac() {
    let empty = VRRP_300.replace(
        "address-family ipv4\n   vrrp 1\n    address 192.0.2.250\n",
        "address-family ipv6\n   vrrp 1\n",
    );
    let parsed = iosxr::read(
        &iosxr::read_text(empty.as_bytes()),
        &iosxr::table(&RouteTables::uniform(true, Default::default())),
    );
    assert!(parsed.vrrp6.is_empty());
    assert_eq!(parsed.vrrp_other.len(), 1);
    let vr = empty.replace("   vrrp 1\n", "   vrrp 1\n    address linklocal fe80::1\n");
    let config = pe1_config_with_router(&vr);
    for (status, admitted) in [("Master", true), ("Backup", false)] {
        let mut receiver = pe1_config_with_sub_300(&config);
        let Input::Iosxr {
            config, sections, ..
        } = &mut receiver
        else {
            unreachable!()
        };
        *config = String::from_utf8_lossy(config)
            .replace(
                " encapsulation dot1q 300",
                " ipv6 address 2001:db8:300::1/64\n encapsulation dot1q 300",
            )
            .into_bytes();
        let master = if admitted { "local" } else { "FE80::2" };
        sections.get_mut("vrrp").unwrap().0 = format!("IPv6 Virtual Routers:\nInterface   vrID Prio A P State    Master addr     VRouter addr\nBE20.300       1  100   P {status}   {master}           FE80::1\n").into_bytes();
        let t = twin_of(assemble(vec![core1(), receiver, pe2_with_vlan_300()]));
        check_handoff(&t, "192.0.2.200", 300, "00:00:5e:00:53:90", false);
        check_handoff(&t, "192.0.2.193", 300, "00:00:5e:00:53:20", true);
        check_handoff(&t, "192.0.2.201", 300, "00:00:5e:00:02:01", admitted);
        check_handoff(&t, "192.0.2.250", 300, "00:00:5e:00:01:01", false);
    }
}

/// The IPv6 address family of the HSRP groups of `Bundle-Ether20.100` in
/// the running config of pe1.
const HSRP_IPV6: &str =
    "  address-family ipv6\n   hsrp 1\n    address linklocal autoconfig\n   !\n  !\n";

/// pe1 with `config` as its running config and `SUB_300` added before
/// `Loopback0`.
fn pe1_config_with_sub_300(config: &str) -> Input {
    let mut sections = sections();
    if !config.contains("router vrrp\n interface") {
        sections.get_mut("vrrp").unwrap().0.clear();
    }
    let hsrp = &mut sections.get_mut("hsrp").unwrap().0;
    if !config.contains("router hsrp\n interface") {
        hsrp.clear();
    } else if !config.contains(HSRP_IPV6) {
        let end = std::str::from_utf8(hsrp)
            .unwrap()
            .find("IPv6 Groups:")
            .unwrap();
        hsrp.truncate(end);
    }
    sections.get_mut("interfaces").unwrap().0.extend_from_slice(
        b"\nBundle-Ether20.300 is up, line protocol is up\n  Hardware is VLAN sub-interface(s), address is 0000.5e00.5320\n  Internet address is 192.0.2.193/26\n  MTU 1518 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)\n  Encapsulation 802.1Q Virtual LAN, VLAN Id 300,  loopback not set,\n"
    );
    let rib = &mut sections.get_mut("rib").unwrap().0;
    *rib = String::from_utf8_lossy(rib).replace("VRF: BLUE\n", "VRF: BLUE\nC    192.0.2.192/26 is directly connected, 3d04h, Bundle-Ether20.300\nL    192.0.2.193/32 is directly connected, 3d04h, Bundle-Ether20.300\n").into_bytes();
    let vrfs = &mut sections.get_mut("vrfs").unwrap().0;
    *vrfs = String::from_utf8_lossy(vrfs)
        .replace(
            "  Bundle-Ether20.200\n",
            "  Bundle-Ether20.200\n  Bundle-Ether20.300\n",
        )
        .into_bytes();
    Input::Iosxr {
        name: "pe1".into(),
        config: config
            .replacen(
                "\ninterface Loopback0\n",
                &format!("\n{SUB_300}interface Loopback0\n"),
                1,
            )
            .into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections,
    }
}

fn check_handoff(t: &Twin, dst: &str, vlan: u16, address: &str, admitted: bool) {
    let a = query(
        t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        dst,
        false,
    );
    let (kind, steps) = only(&a);
    let branch = a.branches().next().unwrap();
    let sent = branch
        .steps
        .iter()
        .find(|step| step.function.as_str() == format!("pe2/out/Bundle-Ether20.{vlan}"))
        .unwrap_or_else(|| panic!("{steps:#?}"));
    let wire = sent.output.witness().unwrap();
    assert_eq!(wire.current.vlan, FieldValue::Known(vlan));
    assert_eq!(sent.output.single_dst_mac(), Some(mac(address)));
    assert_eq!(wire.current.dst_ip, FieldValue::Known(ip(dst)));
    assert!(has(&steps, "pe1/handoff/Bundle-Ether20"), "{steps:#?}");
    assert_eq!(
        has(&steps, &format!("pe1/in/Bundle-Ether20.{vlan}")),
        admitted,
        "{steps:#?}"
    );
    if !admitted {
        assert_eq!(kind, VerdictKind::Drop, "{steps:#?}");
        let last = branch.steps.last().unwrap();
        assert!(
            last.function
                .as_str()
                .starts_with("pe1/handoff/Bundle-Ether20")
        );
        assert_eq!(last.reason.code, rsim_core::ReasonCode::Denied);
    }
}

#[test]
fn ipv6_hsrp_on_vlan_100_does_not_change_ownership_on_vlan_300() {
    let full = String::from_utf8_lossy(CONFIG);
    assert!(full.contains(HSRP_IPV6));
    for config in [full.replacen(HSRP_IPV6, "", 1), full.into_owned()] {
        let t = twin_of(assemble(vec![
            core1(),
            pe1_config_with_sub_300(&config),
            pe2_with_vlan_300(),
        ]));
        check_handoff(&t, "192.0.2.200", 300, "00:00:5e:00:53:90", false);
        check_handoff(&t, "192.0.2.193", 300, "00:00:5e:00:53:20", true);
        check_handoff(&t, "192.0.2.3", 100, "00:00:5e:00:53:a1", true);
    }
}

/// The running config of pe1 with `router` in place of its `router hsrp`
/// stanza.
fn pe1_config_with_router(router: &str) -> String {
    let config = String::from_utf8_lossy(CONFIG).into_owned();
    let start = config.find("router hsrp\n").expect("router hsrp");
    let end = config.find("mpls ldp\n").expect("mpls ldp");
    format!("{}{router}{}", &config[..start], &config[end..])
}

#[test]
fn unsupported_hsrp_line_preserves_its_source_and_does_not_create_a_group() {
    let table = iosxr::table(&RouteTables::uniform(true, Default::default()));
    let doc = iosxr::read_text(b"router hsrp\n message state disable\n!\n");
    let cfg = iosxr::read(&doc, &table);
    assert_eq!(
        table.state(&["router hsrp", "message state disable"]),
        rsim_ingest::State::Unhandled
    );
    assert_eq!(cfg.hsrp_top.len(), 1);
    assert_eq!(cfg.hsrp_top[0].0, "message state disable");
    assert_eq!((cfg.hsrp_top[0].1.first, cfg.hsrp_top[0].1.last), (2, 2));
    assert!(cfg.hsrp.is_empty());
    let config = String::from_utf8_lossy(CONFIG).replace(HSRP_IPV6, "");
    for active in [true, false] {
        let mut receiver = pe1_config_with_sub_300(&config);
        let Input::Iosxr { sections, .. } = &mut receiver else {
            unreachable!()
        };
        if !active {
            let rows = &mut sections.get_mut("hsrp").unwrap().0;
            *rows = String::from_utf8_lossy(rows)
                .replace(
                    "P Active  local           192.0.2.2",
                    "P Standby 192.0.2.2       local",
                )
                .into_bytes();
        }
        let t = twin_of(assemble(vec![core1(), receiver, pe2_with_vlan_300()]));
        check_handoff(&t, "192.0.2.3", 100, "00:00:5e:00:53:a1", active);
        check_handoff(&t, "192.0.2.200", 300, "00:00:5e:00:53:90", false);
    }
}

#[test]
fn vrrp_state_logging_does_not_change_forwarding() {
    let table = iosxr::table(&RouteTables::uniform(true, Default::default()));
    assert_eq!(
        table.state(&["router vrrp", "message state disable"]),
        rsim_ingest::State::Irrelevant
    );
    for router in [
        "router vrrp\n!\n",
        "router vrrp\n message state disable\n!\n",
    ] {
        let config = pe1_config_with_router(router);
        let cfg = iosxr::read(&iosxr::read_text(config.as_bytes()), &table);
        assert!(cfg.vrrp_top.is_empty() && cfg.vrrp.is_empty() && cfg.vrrp6.is_empty());
        let t = twin_of(assemble(vec![
            core1(),
            pe1_config_with_sub_300(&config),
            pe2_with_vlan_300(),
        ]));
        check_handoff(&t, "192.0.2.200", 300, "00:00:5e:00:53:90", false);
        check_handoff(&t, "192.0.2.193", 300, "00:00:5e:00:53:20", true);
    }
}

/// pe1 with `Bundle-Ether20` as a port with `l2transport` and no
/// sub-interface, and with no `router hsrp`.
fn pe1_with_l2transport_bundle() -> Input {
    let config = pe1_config_with_router("");
    let start = config
        .find("interface Bundle-Ether20\n")
        .expect("Bundle-Ether20");
    let end = config.find("interface Loopback0\n").expect("Loopback0");
    let config = format!(
        "{}interface Bundle-Ether20\n description to-red-customer\n l2transport\n !\n!\n{}",
        &config[..start],
        &config[end..]
    );
    Input::Iosxr {
        name: "pe1".into(),
        config: config.into_bytes(),
        file: "pe1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }
}

#[test]
fn a_port_with_l2transport_and_no_address_makes_each_frame_unknown() {
    let at_handoff = |steps: &[String]| {
        steps.iter().any(|s| {
            s.starts_with("pe1/handoff/Bundle-Ether20")
                && s.contains("Bundle-Ether20/l2transport not lowered")
        })
    };
    // A frame of VLAN 300 to a MAC of no router.
    let (verdict, steps) = vrrp_run(pe1_with_l2transport_bundle(), "192.0.2.200");
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(at_handoff(&steps), "{steps:#?}");
    // An untagged frame to a MAC of no router.
    let t = twin_of(assemble(vec![
        core1(),
        pe1_with_l2transport_bundle(),
        pe2_with_untagged_bundle(),
    ]));
    let (verdict, steps) = only(&query(
        &t,
        "pe2",
        "GigabitEthernet0/0/0/5",
        "198.51.100.250",
        "203.0.113.140",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(at_handoff(&steps), "{steps:#?}");
}

const LPTS: &str = "lpts pifib hardware police\n flow ssh known rate 300\n!\n";

#[test]
fn an_lpts_policy_makes_only_the_packets_to_the_router_unknown() {
    // Exercise LPTS on its own. The out-of-band policy otherwise
    // rejects in-band SSH before it can reach the policer.
    let mut device = pe1(sections());
    let Input::Iosxr { config, .. } = &mut device else {
        unreachable!()
    };
    let text = std::str::from_utf8(config).unwrap();
    assert_eq!(text.matches(FIXTURE_MPP).count(), 1);
    *config = text.replace(FIXTURE_MPP, LPTS).into_bytes();
    let t = twin_of(assemble(vec![core1(), device, pe2()]));
    let (verdict, steps) = only(&query(
        &t,
        "core1",
        "Ethernet1/3",
        "198.51.100.130",
        "203.0.113.1",
        false,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        steps
            .iter()
            .any(|s| s.contains("lpts pifib hardware police not lowered")),
        "{steps:#?}"
    );
    assert!(!has(&steps, "pe1/deliver"), "{steps:#?}");
    let mut h = Header::request(ip("203.0.113.10"), ip("198.51.100.129"), PROTO_ICMP);
    h.icmp_type = FieldValue::Known(8);
    h.icmp_code = FieldValue::Known(0);
    let (verdict, steps) = only(&run(&t, &h, "pe1", "GigabitEthernet0/0/0/3", false));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
}

/// The `control-plane` stanza of the running config of pe1.
const FIXTURE_MPP: &str = "control-plane\n management-plane\n  out-of-band\n   vrf MGMT\n   interface MgmtEth0/RP0/CPU0/0\n    allow SSH\n   !\n  !\n !\n!\n";
const INBAND_MPP: &str = "control-plane\n management-plane\n  inband\n   interface all\n    allow SSH\n   !\n  !\n !\n!\n";

#[test]
fn management_plane_protection_admits_ssh_only_on_designated_interfaces() {
    let config = String::from_utf8_lossy(CONFIG).into_owned();
    assert!(config.contains(FIXTURE_MPP));
    let to_loopback = |control_plane: &str| {
        let pe1 = Input::Iosxr {
            name: "pe1".into(),
            config: config.replacen(FIXTURE_MPP, control_plane, 1).into_bytes(),
            file: "pe1/config".into(),
            collected: Collected::default(),
            sections: sections(),
        };
        let t = twin_of(assemble(vec![core1(), pe1, pe2()]));
        let local = only(&query(
            &t,
            "core1",
            "Ethernet1/3",
            "198.51.100.130",
            "203.0.113.1",
            false,
        ));
        let mut h = Header::request(ip("203.0.113.10"), ip("198.51.100.129"), PROTO_ICMP);
        h.icmp_type = FieldValue::Known(8);
        h.icmp_code = FieldValue::Known(0);
        let transit = only(&run(&t, &h, "pe1", "GigabitEthernet0/0/0/3", false));
        (local, transit)
    };
    for (mpp, expected) in [
        (FIXTURE_MPP, VerdictKind::Drop),
        (INBAND_MPP, VerdictKind::Deliver),
        (FIXTURE_MPP, VerdictKind::Drop),
    ] {
        let ((verdict, steps), (transit, transit_steps)) = to_loopback(mpp);
        assert_eq!(verdict, expected, "{steps:#?}");
        assert!(has(&steps, "pe1/local/gate"), "{steps:#?}");
        assert_eq!(
            has(&steps, "pe1/deliver"),
            expected == VerdictKind::Deliver,
            "{steps:#?}"
        );
        assert_eq!(transit, VerdictKind::Deliver, "{transit_steps:#?}");
        assert!(!has(&transit_steps, "pe1/local/gate"), "{transit_steps:#?}");
    }
    let ((verdict, steps), (transit, transit_steps)) = to_loopback("control-plane\n!\n");
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "pe1/deliver"), "{steps:#?}");
    assert_eq!(transit, VerdictKind::Deliver, "{transit_steps:#?}");
}

#[test]
fn hsrp_use_bia_selects_only_the_observed_burned_in_address_on_its_interface() {
    let base = String::from_utf8_lossy(CONFIG)
        .replace(HSRP_IPV6, "")
        .replace("    mac-address 0000.5e00.53a1\n", "");
    for enabled in [false, true] {
        let config = if enabled {
            base.replace(
                "router hsrp\n interface Bundle-Ether20.100\n",
                "router hsrp\n interface Bundle-Ether20.100\n  hsrp use-bia\n",
            )
        } else {
            base.clone()
        };
        let mut receiver = pe1_config_with_sub_300(&config);
        let Input::Iosxr { sections, .. } = &mut receiver else {
            unreachable!()
        };
        let rows = &mut sections.get_mut("interfaces").unwrap().0;
        *rows = String::from_utf8_lossy(rows).replacen("address is 0000.5e00.5320\n  Internet address is 192.0.2.1/26", "address is 0000.5e00.5320 (bia 0000.5e00.53b0)\n  Internet address is 192.0.2.1/26",1).into_bytes();
        let mut peer = pe2_with_vlan_300();
        let Input::Iosxr { sections, .. } = &mut peer else {
            unreachable!()
        };
        let arp = &mut sections.get_mut("arp").unwrap().0;
        arp.extend_from_slice(b"192.0.2.6       00:00:41   0000.0c07.ac01  Dynamic    ARPA  BE20.100\n192.0.2.7       00:00:41   0000.5e00.53b0  Dynamic    ARPA  BE20.100\n");
        let t = twin_of(assemble(vec![core1(), receiver, peer]));
        check_handoff(&t, "192.0.2.200", 300, "00:00:5e:00:53:90", false);
        check_handoff(&t, "192.0.2.6", 100, "00:00:0c:07:ac:01", !enabled);
        check_handoff(&t, "192.0.2.7", 100, "00:00:5e:00:53:b0", enabled);
    }
}

use rsim_test_support::spans;

fn sibling_gateways(
    sibling_mac: Option<&str>,
    destination_mac: &str,
    standby: bool,
    conflict: bool,
) -> Twin {
    let mut receiver = pe1(sections());
    let Input::Iosxr {
        config, sections, ..
    } = &mut receiver
    else {
        unreachable!()
    };
    let group = match sibling_mac {
        Some(mac) => format!("   hsrp 1\n    address 192.0.2.140\n    mac-address {mac}\n"),
        None => "   hsrp 256 version 1\n    address 192.0.2.140\n".to_string(),
    };
    let mut text = String::from_utf8_lossy(config)
        .replace(HSRP_IPV6, "")
        .replace(FIXTURE_MPP, "")
        .replace(" ipv4 verify unicast source reachable-via rx\n", "")
        .replace("router hsrp\n", &format!("router hsrp\n interface Bundle-Ether20.200\n  address-family ipv4\n{group}   !\n  !\n !\n"));
    if conflict {
        text = text.replace("mac-address 0000.5e00.53a3", "mac-address 0000.5e00.53a1");
    }
    *config = text.into_bytes();
    if standby {
        let (bytes, _) = sections.get_mut("hsrp").unwrap();
        *bytes = String::from_utf8_lossy(bytes).replace("\nIPv6 Groups:", "BE20.200      1  100   Standby 192.0.2.130     local           192.0.2.140\n\nIPv6 Groups:").into_bytes();
    }
    let mut sender = pe2_with_encapsulation("encapsulation dot1q 200");
    let Input::Iosxr {
        config, sections, ..
    } = &mut sender
    else {
        unreachable!()
    };
    let adapt = |bytes: &mut Vec<u8>| {
        *bytes = String::from_utf8_lossy(bytes)
            .replace("VLAN Id 300", "VLAN Id 200")
            .replace("192.0.2.192/", "192.0.2.128/")
            .replace("192.0.2.194", "192.0.2.130")
            .replace("192.0.2.193", "192.0.2.129")
            .replace("192.0.2.200", "192.0.2.140")
            .replace("0000.5e00.5390", destination_mac)
            .into_bytes();
    };
    adapt(config);
    for name in ["interfaces", "rib", "arp"] {
        adapt(&mut sections.get_mut(name).unwrap().0);
    }
    twin_of(assemble(vec![core1(), receiver, sender]))
}

#[test]
fn a_reused_virtual_mac_is_scoped_to_the_receiving_tag() {
    for (vmac, standby, conflict) in [
        ("0000.5e00.53a1", false, false),
        ("0000.5e00.53b1", false, false),
        ("0000.5e00.53a1", true, false),
        ("0000.5e00.53a1", false, true),
    ] {
        let t = sibling_gateways(Some(vmac), vmac, standby, conflict);
        let send = |dst| {
            query(
                &t,
                "pe2",
                "GigabitEthernet0/0/0/5",
                "198.51.100.250",
                dst,
                false,
            )
        };
        let (kind, steps) = only(&send("192.0.2.3"));
        assert!(has(&steps, "pe2/out/Bundle-Ether20.100"), "{steps:#?}");
        assert_eq!(
            has(&steps, "pe1/in/Bundle-Ether20.100"),
            !conflict,
            "{steps:#?}"
        );
        assert_eq!(
            kind,
            if conflict {
                VerdictKind::Unknown
            } else {
                VerdictKind::Deliver
            },
            "{steps:#?}"
        );
        let a = send("192.0.2.140");
        let (kind, steps) = only(&a);
        let wire = a
            .branches()
            .next()
            .unwrap()
            .steps
            .iter()
            .find(|s| s.function.as_str() == "pe2/out/Bundle-Ether20.300")
            .unwrap_or_else(|| panic!("{steps:#?}"))
            .output
            .witness()
            .unwrap();
        assert_eq!(wire.current.vlan, FieldValue::Known(200));
        assert!(has(&steps, "pe1/handoff/Bundle-Ether20"), "{steps:#?}");
        assert!(!has(&steps, "pe1/in/Bundle-Ether20.200"), "{steps:#?}");
        assert_eq!(
            kind,
            if standby {
                VerdictKind::Drop
            } else {
                VerdictKind::Unknown
            },
            "{steps:#?}"
        );
    }
}

#[test]
fn a_virtual_mac_active_only_on_vlan_100_does_not_admit_vlan_200() {
    for (sibling, expected) in [
        (Some("0000.5e00.53b1"), VerdictKind::Drop),
        (None, VerdictKind::Unknown),
    ] {
        let t = sibling_gateways(sibling, "0000.5e00.53a1", false, false);
        let send = |dst| {
            query(
                &t,
                "pe2",
                "GigabitEthernet0/0/0/5",
                "198.51.100.250",
                dst,
                false,
            )
        };
        let (kind, steps) = only(&send("192.0.2.3"));
        assert_eq!(kind, VerdictKind::Deliver, "{steps:#?}");
        assert!(has(&steps, "pe1/in/Bundle-Ether20.100"), "{steps:#?}");
        if sibling.is_some() {
            let (kind, steps) = only(&send("192.0.2.129"));
            assert_eq!(kind, VerdictKind::Deliver, "{steps:#?}");
            assert!(has(&steps, "pe1/in/Bundle-Ether20.200"), "{steps:#?}");
        }
        let a = send("192.0.2.140");
        let (kind, steps) = only(&a);
        let branch = a.branches().next().unwrap();
        let wire = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == "pe2/out/Bundle-Ether20.300")
            .unwrap_or_else(|| panic!("{steps:#?}"))
            .output
            .witness()
            .unwrap();
        assert_eq!(wire.current.vlan, FieldValue::Known(200));
        assert_eq!(
            wire.current.dst_mac,
            FieldValue::Known(mac("00:00:5e:00:53:a1"))
        );
        assert_eq!(kind, expected, "{steps:#?}");
        assert!(has(&steps, "pe1/handoff/Bundle-Ether20"), "{steps:#?}");
        assert!(!has(&steps, "pe1/in/Bundle-Ether20.200"), "{steps:#?}");
    }
}
