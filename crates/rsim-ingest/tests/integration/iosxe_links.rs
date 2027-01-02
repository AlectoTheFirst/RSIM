//! The IOS-XE summary for the link join, the links of the router `edge1`
//! to the IOS-XR routers `pe1` and `pe3`, HSRP and VRRP, and the layer 2
//! part of the Catalyst switch `acc1` with its router `dist1`, on the
//! synthetic running configs and text sections of `edge1` and `acc1`. The
//! sections of `pe1` come from the IOS-XR fixtures; `pe3` and `dist1` are
//! written here.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{
    Attr, Branch, BridgeDomainId, Context, FieldValue, FlowState, Outcome, PacketSet, PortId,
    SetSpec,
};
use rsim_core::{
    FunctionId, FunctionKind, Header, InterfaceId, Mac, PROTO_TCP, Prefix, PrefixTable, SourceSpan,
};
use rsim_core::{TriePrefixTable, VerdictKind, VlanTag};
use rsim_engine::{Answer, Executor, Query, Twin, check_partition};
use rsim_functions::{HostMac, HostResolution, Meta};
use rsim_ingest::collected::Collected;
use rsim_ingest::estate::{Estate, Input, assemble};

use delta::assemble_scenario;
use rsim_ingest::links::{PortVlans, Summary};
use rsim_ingest::route_tables::RouteTables;
use rsim_ingest::scenario::{Layer, STP_AFTER_LINK_DOWN, SourcePatch};
use rsim_ingest::{iosxe, iosxr};
use rsim_test_support::delta;

type Sections = BTreeMap<String, (Vec<u8>, String)>;

const EDGE1: &[u8] = include_bytes!("../fixtures/iosxe/running-config.txt");
const ACC1: &[u8] = include_bytes!("../fixtures/iosxe/switch-config.txt");

/// The sections of an IOS-XE device that have a fixture with the prefix.
fn fixtures(device: &str, prefix: &str) -> Sections {
    iosxe::SECTIONS
        .iter()
        .filter_map(|n| {
            let path = format!(
                "{}/tests/fixtures/iosxe/{prefix}{n}.txt",
                env!("CARGO_MANIFEST_DIR")
            );
            let bytes = std::fs::read(path).ok()?;
            Some((n.to_string(), (bytes, format!("{device}/{n}"))))
        })
        .collect()
}

fn text_sections(device: &str, list: &[(&str, &str)]) -> Sections {
    list.iter()
        .map(|(n, t)| {
            (
                n.to_string(),
                (t.as_bytes().to_vec(), format!("{device}/{n}")),
            )
        })
        .collect()
}

fn xe(name: &str, config: &[u8], sections: Sections) -> Input {
    Input::Iosxe {
        name: name.into(),
        config: config.to_vec(),
        file: format!("{name}/config"),
        collected: Collected::default(),
        sections,
    }
}

fn xr(name: &str, config: &[u8], sections: Sections) -> Input {
    Input::Iosxr {
        name: name.into(),
        config: config.to_vec(),
        file: format!("{name}/config"),
        collected: Collected::default(),
        sections,
    }
}

/// The LLDP row of pe1 for its link to GigabitEthernet0 of edge1.
const PE1_TO_EDGE1: &str = "------------------------------------------------
Local Interface: GigabitEthernet0/0/0/3
Chassis id: 0000.5e00.53f2
Port id: Gi0
Port Description: management
System Name: edge1

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 99 seconds
Hold Time: 120 seconds
System Capabilities: R
Enabled Capabilities: R
Management Addresses:
  IPv4 address: 203.0.113.10
Peer MAC Address: 00:00:5e:00:53:31

Total entries displayed: 3";

/// The IOS-XR router pe1 of the IOS-XR fixtures, with an LLDP row of its
/// link to edge1.
fn pe1() -> Input {
    let sections = iosxr::SECTIONS
        .iter()
        .filter(|n| !n.contains("ipv6"))
        .map(|n| {
            let path = format!(
                "{}/tests/fixtures/iosxr/{n}.txt",
                env!("CARGO_MANIFEST_DIR")
            );
            let mut bytes = std::fs::read(path).unwrap();
            if *n == "lldp" {
                bytes = String::from_utf8(bytes)
                    .unwrap()
                    .replace("Total entries displayed: 2", PE1_TO_EDGE1)
                    .into_bytes();
            }
            (n.to_string(), (bytes, format!("pe1/{n}")))
        })
        .collect();
    xr(
        "pe1",
        include_bytes!("../fixtures/iosxr/running-config.txt"),
        sections,
    )
}

const PE3_CONFIG: &str = "Tue Nov 17 10:00:00.000 UTC
hostname pe3
vrf RED
!
vrf BLUE
!
interface GigabitEthernet0/0/0/0
 description to-edge1-lan
!
interface GigabitEthernet0/0/0/0.100
 vrf RED
 ipv4 address 192.0.2.4 255.255.255.192
 encapsulation dot1q 100
!
interface GigabitEthernet0/0/0/0.200
 vrf BLUE
 ipv4 address 192.0.2.131 255.255.255.192
 encapsulation dot1q 200
!
interface GigabitEthernet0/0/0/5
 description to-edge1-wan
 ipv4 address 198.51.100.5 255.255.255.252
!
interface GigabitEthernet0/0/0/6
 ipv4 address 198.51.100.65 255.255.255.192
!
end
";

const PE3_INTERFACES: &str = "Tue Nov 17 10:00:01.000 UTC
GigabitEthernet0/0/0/0 is up, line protocol is up
  Interface state transitions: 1
  Hardware is GigabitEthernet, address is 0000.5e00.5390 (bia 0000.5e00.5390)
  Internet address is Unknown
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation ARPA,
  Full-duplex, 1000Mb/s, link type is force-up

GigabitEthernet0/0/0/0.100 is up, line protocol is up
  Interface state transitions: 1
  Hardware is VLAN sub-interface(s), address is 0000.5e00.5390
  Internet address is 192.0.2.4/26
  MTU 1518 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation 802.1Q Virtual LAN, VLAN Id 100,  loopback not set,

GigabitEthernet0/0/0/0.200 is up, line protocol is up
  Interface state transitions: 1
  Hardware is VLAN sub-interface(s), address is 0000.5e00.5390
  Internet address is 192.0.2.131/26
  MTU 1518 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation 802.1Q Virtual LAN, VLAN Id 200,  loopback not set,

GigabitEthernet0/0/0/5 is up, line protocol is up
  Interface state transitions: 1
  Hardware is GigabitEthernet, address is 0000.5e00.5305 (bia 0000.5e00.5305)
  Internet address is 198.51.100.5/30
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation ARPA,
  Full-duplex, 1000Mb/s, link type is force-up

GigabitEthernet0/0/0/6 is up, line protocol is up
  Interface state transitions: 1
  Hardware is GigabitEthernet, address is 0000.5e00.5396 (bia 0000.5e00.5396)
  Internet address is 198.51.100.65/26
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation ARPA,
";

const PE3_RIB: &str = "Tue Nov 17 10:00:02.000 UTC

VRF: default

Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
       L - local, (!) - FRR Backup path

Gateway of last resort is not set

C    198.51.100.4/30 is directly connected, 3d04h, GigabitEthernet0/0/0/5
L    198.51.100.5/32 is directly connected, 3d04h, GigabitEthernet0/0/0/5
C    198.51.100.64/26 is directly connected, 3d04h, GigabitEthernet0/0/0/6
L    198.51.100.65/32 is directly connected, 3d04h, GigabitEthernet0/0/0/6

VRF: RED

Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
       L - local, (!) - FRR Backup path

Gateway of last resort is not set

C    192.0.2.0/26 is directly connected, 3d04h, GigabitEthernet0/0/0/0.100
L    192.0.2.4/32 is directly connected, 3d04h, GigabitEthernet0/0/0/0.100

VRF: BLUE

Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
       L - local, (!) - FRR Backup path

Gateway of last resort is not set

C    192.0.2.128/26 is directly connected, 3d04h, GigabitEthernet0/0/0/0.200
L    192.0.2.131/32 is directly connected, 3d04h, GigabitEthernet0/0/0/0.200
";

/// The ARP rows of pe3: the MAC of edge1 on each sub-interface, and the
/// virtual MAC of HSRP group 2 of edge1.
const PE3_ARP: &str = "Tue Nov 17 10:00:03.000 UTC

-------------------------------------------------------------------------------
0/0/CPU0
-------------------------------------------------------------------------------
Address         Age        Hardware Addr   State      Type  Interface
192.0.2.4       -          0000.5e00.5390  Interface  ARPA  Gi0/0/0/0.100
192.0.2.2       00:00:41   0000.5e00.5311  Dynamic    ARPA  Gi0/0/0/0.100
192.0.2.3       00:00:41   0000.5e00.53a2  Dynamic    ARPA  Gi0/0/0/0.100
192.0.2.131     -          0000.5e00.5390  Interface  ARPA  Gi0/0/0/0.200
192.0.2.129     00:00:41   0000.5e00.5311  Dynamic    ARPA  Gi0/0/0/0.200
198.51.100.5    -          0000.5e00.5305  Interface  ARPA  Gi0/0/0/5
198.51.100.6    00:00:41   0000.5e00.5314  Dynamic    ARPA  Gi0/0/0/5
";

const PE3_LLDP: &str = "Tue Nov 17 10:00:06.000 UTC
Capability codes:
        (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
        (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other

------------------------------------------------
Local Interface: GigabitEthernet0/0/0/0
Chassis id: 0000.5e00.53f2
Port id: Gi0/0/1
Port Description: LAN trunk
System Name: edge1

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 101 seconds
Hold Time: 120 seconds
System Capabilities: R
Enabled Capabilities: R
Management Addresses:
  IPv4 address: 198.51.100.6
Peer MAC Address: 00:00:5e:00:53:11

------------------------------------------------
Local Interface: GigabitEthernet0/0/0/5
Chassis id: 0000.5e00.53f2
Port id: Gi0/0/4
Port Description: second provider uplink
System Name: edge1

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 101 seconds
Hold Time: 120 seconds
System Capabilities: R
Enabled Capabilities: R
Management Addresses:
  IPv4 address: 198.51.100.6
Peer MAC Address: 00:00:5e:00:53:14

Total entries displayed: 2
";

/// The IOS-XR router on the trunk of edge1 and on its second provider
/// uplink.
fn pe3() -> Input {
    xr(
        "pe3",
        PE3_CONFIG.as_bytes(),
        text_sections(
            "pe3",
            &[
                ("interfaces", PE3_INTERFACES),
                ("rib", PE3_RIB),
                ("arp", PE3_ARP),
                ("lldp", PE3_LLDP),
            ],
        ),
    )
}

/// The estate of edge1 with its sections changed by `change`, pe1 and pe3.
fn routers_with(change: impl Fn(&mut Sections)) -> Estate {
    let mut s = fixtures("edge1", "");
    change(&mut s);
    assemble(vec![xe("edge1", EDGE1, s), pe1(), pe3()])
}

fn routers() -> Estate {
    routers_with(|_| {})
}

/// A section of edge1 with one text replaced.
fn replace(name: &'static str, from: &'static str, to: &'static str) -> impl Fn(&mut Sections) {
    move |s: &mut Sections| {
        let (b, _) = s.get_mut(name).unwrap();
        let text = String::from_utf8(b.clone()).unwrap();
        assert!(text.contains(from), "{from}");
        *b = text.replace(from, to).into_bytes();
    }
}

const DIST1_CONFIG: &str = "hostname dist1
!
interface Port-channel1
 description downlink to acc1
 no ip address
!
interface Port-channel1.99
 encapsulation dot1Q 99
 ip address 198.51.100.1 255.255.255.0
!
interface GigabitEthernet0/0/0
 no ip address
 channel-group 1 mode active
!
interface GigabitEthernet0/0/1
 no ip address
 channel-group 1 mode active
!
ip route 192.0.2.0 255.255.255.128 198.51.100.10
!
end
";

const DIST1_INTERFACES: &str = "Port-channel1 is up, line protocol is up
  Hardware is GEChannel, address is 0000.5e00.53e1 (bia 0000.5e00.53e1)
  Description: downlink to acc1
  MTU 1500 bytes, BW 2000000 Kbit/sec, DLY 10 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation 802.1Q Virtual LAN, Vlan ID  1., loopback not set
  Full Duplex, 1000Mbps, link type is auto, media type is RJ45
Port-channel1.99 is up, line protocol is up
  Hardware is GEChannel, address is 0000.5e00.53e1 (bia 0000.5e00.53e1)
  Internet address is 198.51.100.1/24
  MTU 1500 bytes, BW 2000000 Kbit/sec, DLY 10 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation 802.1Q Virtual LAN, Vlan ID  99.
GigabitEthernet0/0/0 is up, line protocol is up
  Hardware is ISR4331-3x1GE, address is 0000.5e00.53e2 (bia 0000.5e00.53e2)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation ARPA, loopback not set
  Full Duplex, 1000Mbps, link type is auto, media type is RJ45
GigabitEthernet0/0/1 is up, line protocol is up
  Hardware is ISR4331-3x1GE, address is 0000.5e00.53e3 (bia 0000.5e00.53e3)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation ARPA, loopback not set
  Full Duplex, 1000Mbps, link type is auto, media type is RJ45
";

const DIST1_RIB: &str = "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP

Gateway of last resort is not set

      192.0.2.0/24 is variably subnetted, 1 subnets, 1 masks
S        192.0.2.0/25 [1/0] via 198.51.100.10
      198.51.100.0/24 is variably subnetted, 2 subnets, 2 masks
C        198.51.100.0/24 is directly connected, Port-channel1.99
L        198.51.100.1/32 is directly connected, Port-channel1.99
";

const DIST1_ARP: &str = "Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  198.51.100.1            -   0000.5e00.53e1  ARPA   Port-channel1.99
Internet  198.51.100.10           2   0000.5e00.5382  ARPA   Port-channel1.99
";

const DIST1_LLDP: &str = "------------------------------------------------
Local Intf: Gi0/0/0
Chassis id: 0000.5e00.5384
Port id: Gi1/0/47
Port Description: uplink member
System Name: acc1.example.test

System Description:
Example IOS XE Software, Version 17.06.05

Time remaining: 110 seconds
System Capabilities: B,R
Enabled Capabilities: B,R
Management Addresses:
    IP: 198.51.100.10
Auto Negotiation - supported, enabled
Physical media capabilities:
    1000baseT(FD)
Media Attachment Unit type: 30
Vlan ID: 1

------------------------------------------------
Local Intf: Gi0/0/1
Chassis id: 0000.5e00.5384
Port id: Gi1/0/48
Port Description: uplink member
System Name: acc1.example.test

System Description:
Example IOS XE Software, Version 17.06.05

Time remaining: 110 seconds
System Capabilities: B,R
Enabled Capabilities: B,R
Management Addresses:
    IP: 198.51.100.10
Auto Negotiation - supported, enabled
Physical media capabilities:
    1000baseT(FD)
Media Attachment Unit type: 30
Vlan ID: 1


Total entries displayed: 2
";

/// The router on the uplink port channel of acc1.
fn dist1() -> Input {
    xe(
        "dist1",
        DIST1_CONFIG.as_bytes(),
        text_sections(
            "dist1",
            &[
                ("interfaces", DIST1_INTERFACES),
                ("rib", DIST1_RIB),
                ("arp", DIST1_ARP),
                ("lldp", DIST1_LLDP),
            ],
        ),
    )
}

/// The running config of acc1 without the lines that make its access ports
/// and Vlan10 `Unknown`: the voice VLAN, the port security, the storm
/// control and the DHCP relay.
fn acc1_clean() -> Vec<u8> {
    let mut text = String::from_utf8(ACC1.to_vec()).unwrap();
    for line in [
        " switchport voice vlan 20\n",
        " switchport port-security\n",
        " storm-control broadcast level 10.00\n",
        " ip helper-address 192.0.2.53\n",
    ] {
        assert!(text.contains(line), "{line}");
        text = text.replace(line, "");
    }
    text.into_bytes()
}

fn campus_with(acc1_config: &[u8]) -> Estate {
    assemble(vec![
        xe("acc1", acc1_config, fixtures("acc1", "switch-")),
        dist1(),
    ])
}

fn campus() -> Estate {
    campus_with(&acc1_clean())
}

/// The host 192.0.2.50 on the access port GigabitEthernet1/0/2 of acc1, in
/// VLAN 10, with the MAC of its ARP row and Vlan10 as its gateway.
fn with_host(e: Estate) -> Twin {
    with_host_to(e, "00:00:5e:00:53:81")
}

/// The host of [`with_host`] with the gateway MAC `gateway`.
fn with_host_to(mut e: Estate, gateway: &str) -> Twin {
    let p = iosxe::profile();
    let span = SourceSpan::line("host.test", 1);
    let mut hosts: TriePrefixTable<HostMac> = TriePrefixTable::new();
    hosts.insert(
        Prefix::host(ip("192.0.2.50")),
        HostMac {
            mac: mac("00:00:5e:00:53:b0"),
            spans: vec![span.clone()],
        },
    );
    e.builder.add(HostResolution {
        meta: Meta::new("acc1/host/GigabitEthernet1/0/2", "acc1", &p).with_span(span.clone()),
        interface: InterfaceId::new("GigabitEthernet1/0/2"),
        hosts,
        local: vec!["192.0.2.0/25".parse().unwrap()],
        gateway: vec![HostMac {
            mac: mac(gateway),
            spans: vec![span],
        }],
        next: FunctionId::new("acc1/port/GigabitEthernet1/0/2/in"),
    });
    e.builder.build().expect("the twin builds")
}

fn twin_of(e: Estate) -> Twin {
    e.builder.build().expect("the twin builds")
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn mac(s: &str) -> Mac {
    s.parse().unwrap()
}

fn office(t: &Twin) -> Answer {
    query(
        t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    )
}

fn virtual_address(t: &Twin) -> Answer {
    query(
        t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "192.0.2.126",
    )
}

fn assert_gateway(t: &Twin, active: bool) {
    let (kind, steps) = only(&office(t));
    if active {
        assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
        assert!(
            has(&steps, "acc1/handoff/Vlan10") && has(&steps, "dist1/deliver"),
            "{steps:?}"
        );
    } else {
        assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
        assert!(
            has(&steps, "acc1/svi/Vlan10/out") || has(&steps, "acc1/mac-miss"),
            "{steps:?}"
        );
        assert!(
            !has(&steps, "acc1/in/Vlan10") && !has(&steps, "dist1/deliver"),
            "{steps:?}"
        );
    }
}

fn query(t: &Twin, device: &str, ingress: &str, src: &str, dst: &str) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22)
        .with_tcp_flags(0x02);
    let q = Query::path(t, &h)
        .with_ingress(device, ingress)
        .without_reply();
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

fn says(steps: &[String], text: &str) -> bool {
    steps.iter().any(|s| s.contains(text))
}

fn summary_of(name: &str, config: &[u8], sections: &Sections) -> Summary {
    let doc = iosxe::read_text(config);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let (_, sum) = iosxe::lower(
        name,
        format!("{name}/config").as_str().into(),
        &iosxe::profile(),
        &cfg,
        sections,
        &Default::default(),
    );
    sum
}

#[test]
fn the_sections_parse_through_their_templates() {
    let doc = iosxe::read_text(EDGE1);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let st = iosxe::state::read(&fixtures("edge1", ""), &iosxe::names(&cfg));
    let lldp = st.l3.lldp.unwrap().unwrap();
    assert_eq!(lldp.len(), 3);
    let cdp = st.l3.cdp.unwrap().unwrap();
    assert_eq!(cdp.len(), 1);
    for (row, local, name, remote, section, line) in [
        (
            &lldp[0],
            "GigabitEthernet0",
            "pe1.example.test",
            "Gi0/0/0/3",
            "lldp",
            2,
        ),
        (
            &lldp[1],
            "GigabitEthernet0/0/1",
            "pe3",
            "GigabitEthernet0/0/0/0",
            "lldp",
            22,
        ),
        (
            &lldp[2],
            "GigabitEthernet0/0/4",
            "pe3",
            "GigabitEthernet0/0/0/5",
            "lldp",
            42,
        ),
        (
            &cdp[0],
            "GigabitEthernet0/0/4",
            "pe3",
            "GigabitEthernet0/0/0/5",
            "cdp",
            6,
        ),
    ] {
        assert_eq!(
            (
                row.port.as_str(),
                row.name.as_deref(),
                row.remote_port.as_deref()
            ),
            (local, Some(name), Some(remote))
        );
        assert_eq!(row.span.file.as_ref(), format!("edge1/{section}"));
        assert!(
            (row.span.first_line..=row.span.last_line).contains(&line),
            "{row:?}"
        );
    }
    for (i, row) in st
        .l3
        .hsrp
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .iter()
        .enumerate()
    {
        assert_eq!(
            row.span,
            SourceSpan::line("edge1/hsrp", 4 + u32::try_from(i).unwrap())
        );
    }
    let hsrp: Vec<(String, u32, String, Option<IpAddr>)> = st
        .l3
        .hsrp
        .unwrap()
        .unwrap()
        .into_iter()
        .map(|r| (r.interface, r.group, r.state, r.address))
        .collect();
    assert_eq!(
        hsrp,
        [
            (
                "GigabitEthernet0/0/1.100".to_string(),
                1,
                "Standby".to_string(),
                Some(ip("192.0.2.1"))
            ),
            (
                "GigabitEthernet0/0/1.100".to_string(),
                2,
                "Active".to_string(),
                Some(ip("192.0.2.3"))
            ),
        ]
    );
    let vrrp = st.vrrp.unwrap().unwrap();
    assert_eq!(
        (
            vrrp[0].interface.as_str(),
            vrrp[0].group,
            vrrp[0].state.as_str(),
            vrrp[0].address
        ),
        (
            "GigabitEthernet0/0/1.200",
            10,
            "Backup",
            Some(ip("192.0.2.130"))
        )
    );
    assert_eq!(&*vrrp[0].span.file, "edge1/vrrp");

    assert_eq!(vrrp.len(), 1);
    assert_eq!(vrrp[0].span, SourceSpan::line("edge1/vrrp", 2));
}

#[test]
fn the_summary_of_the_router() {
    let sum = summary_of("edge1", EDGE1, &fixtures("edge1", ""));
    assert_eq!(sum.host_name.as_deref(), Some("edge1"));
    let ports: Vec<&str> = sum.entries.keys().map(String::as_str).collect();
    assert_eq!(
        ports,
        [
            "GigabitEthernet0",
            "GigabitEthernet0/0/0",
            "GigabitEthernet0/0/1",
            "GigabitEthernet0/0/3",
            "GigabitEthernet0/0/4",
            "GigabitEthernet0/0/5",
            "GigabitEthernet0/0/7",
        ]
    );
    assert_eq!(
        sum.entries["GigabitEthernet0/0/1"].as_str(),
        "edge1/handoff/GigabitEthernet0/0/1"
    );
    assert_eq!(sum.port_macs["GigabitEthernet0"], mac("00:00:5e:00:53:31"));
    assert_eq!(
        sum.port_macs["GigabitEthernet0/0/1"],
        mac("00:00:5e:00:53:11")
    );
    assert_eq!(
        &*sum.port_spans["GigabitEthernet0/0/4"].file,
        "edge1/interfaces"
    );
    assert_eq!(sum.facts["GigabitEthernet0/0/4"].speed_mbps, Some(1000));
    assert_eq!(sum.facts["GigabitEthernet0/0/4"].full_duplex, Some(true));
    // The addresses of the trunk by the dot1Q VLAN of its sub-interfaces.
    let l3 = |p: &str, v: Option<u16>| -> Vec<String> {
        sum.l3[p][&v]
            .iter()
            .map(|(a, l)| format!("{a}/{l}"))
            .collect()
    };
    assert_eq!(
        l3("GigabitEthernet0/0/1", Some(100)),
        ["192.0.2.2/26", "192.0.2.66/26"]
    );
    assert_eq!(l3("GigabitEthernet0/0/1", Some(200)), ["192.0.2.129/26"]);
    assert_eq!(l3("GigabitEthernet0", None), ["203.0.113.10/24"]);
    // The LLDP and CDP rows with the short names resolved.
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
                "GigabitEthernet0".into(),
                Some("pe1.example.test"),
                Some("Gi0/0/0/3")
            ),
            (
                "GigabitEthernet0/0/1".into(),
                Some("pe3"),
                Some("GigabitEthernet0/0/0/0")
            ),
            (
                "GigabitEthernet0/0/4".into(),
                Some("pe3"),
                Some("GigabitEthernet0/0/0/5")
            ),
            (
                "GigabitEthernet0/0/4".into(),
                Some("pe3"),
                Some("GigabitEthernet0/0/0/5")
            ),
        ]
    );
    assert_eq!(sum.neighbours[0].chassis, Some(mac("00:00:5e:00:53:f1")));
    assert_eq!(&*sum.neighbours[3].span.file, "edge1/cdp");
    // The next hops of the route table and of the static routes.
    for hop in [
        "198.51.100.1",
        "198.51.100.5",
        "203.0.113.1",
        "198.51.100.9",
    ] {
        assert!(sum.next_hops.contains(&ip(hop)), "{hop}");
    }
    // A router has no switch port.
    assert!(sum.ports.is_empty() && sum.vlans.is_empty());
}

#[test]
fn the_summary_of_the_switch() {
    let sum = summary_of("acc1", ACC1, &fixtures("acc1", "switch-"));
    assert_eq!(sum.host_name.as_deref(), Some("acc1"));
    // The switch ports: the uplink port channel is exact, and the access
    // ports with lines that are not lowered give `Unknown`.
    let ports: Vec<(&str, Option<&PortVlans>)> = sum
        .ports
        .iter()
        .map(|(p, v)| (p.as_str(), v.as_ref()))
        .collect();
    let trunk = PortVlans {
        native: None,
        tagged: BTreeSet::from([10, 20, 99]),
        edge: false,
    };
    assert_eq!(
        ports,
        [
            ("GigabitEthernet1/0/1", None),
            ("GigabitEthernet1/0/2", None),
            ("Port-channel1", Some(&trunk)),
        ]
    );
    assert_eq!(
        sum.entries["Port-channel1"].as_str(),
        "acc1/port/Port-channel1/in"
    );
    assert_eq!(
        sum.entries["GigabitEthernet0/0"].as_str(),
        "acc1/handoff/GigabitEthernet0/0"
    );
    assert_eq!(sum.port_macs["Port-channel1"], mac("00:00:5e:00:53:87"));
    assert_eq!(sum.port("Gi1/0/48"), "Port-channel1");
    assert_eq!(sum.facts["Port-channel1"].speed_mbps, Some(1000));
    // The VLANs with an SVI, and the ARP rows of the SVIs.
    assert_eq!(sum.vlans.keys().copied().collect::<Vec<_>>(), [10, 99]);
    assert_eq!(
        sum.vlans[&10].local,
        ["192.0.2.0/25".parse::<Prefix>().unwrap()]
    );
    assert_eq!(
        sum.vlans[&10].gateway.as_ref().map(|g| g.mac),
        Some(mac("00:00:5e:00:53:81"))
    );
    let arp: Vec<(u16, String)> = sum
        .arp
        .iter()
        .map(|(v, a, _, _)| (v.expect("VLAN"), a.to_string()))
        .collect();
    assert_eq!(
        arp,
        [(10, "192.0.2.50".into()), (99, "198.51.100.1".into())]
    );
    // No MAC table is collected, so no MAC has a port.
    assert!(sum.macs.is_empty());
    assert!(sum.next_hops.contains(&ip("198.51.100.1")));
    assert_eq!(sum.neighbours.len(), 2);
}

#[test]
fn a_path_crosses_from_the_ios_xr_router_to_the_ios_xe_router() {
    let t = twin_of(routers());
    let (verdict, steps) = only(&query(
        &t,
        "pe1",
        "Bundle-Ether10",
        "198.51.100.2",
        "203.0.113.10",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for f in [
        "pe1/out/GigabitEthernet0/0/0/3",
        "edge1/handoff/GigabitEthernet0",
        "edge1/in/GigabitEthernet0",
        "edge1/deliver",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    assert!(says(&steps, "in VRF MGMT"), "{steps:#?}");
}

#[test]
fn a_path_crosses_from_the_ios_xe_router_to_the_ios_xr_router() {
    let e = routers();
    let t = twin_of(e);
    let a = query(
        &t,
        "edge1",
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.65",
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for f in [
        "edge1/snat",
        "edge1/out/GigabitEthernet0/0/4",
        "pe3/handoff/GigabitEthernet0/0/0/5",
        "pe3/in/GigabitEthernet0/0/0/5",
        "pe3/deliver",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    // The link carries the LLDP and CDP rows of both ends.
    let files: BTreeSet<String> = a
        .branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .filter(|s| s.function.as_str() == "edge1/out/GigabitEthernet0/0/4")
        .flat_map(|s| s.provenance.iter())
        .map(|s| s.file.to_string())
        .collect();
    for f in ["edge1/lldp", "edge1/cdp", "pe3/lldp"] {
        assert!(files.contains(f), "{f} not in {files:?}");
    }
}

#[test]
fn the_active_hsrp_group_takes_its_virtual_mac_at_the_hand_off() {
    let t = twin_of(routers());
    let answer = query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.100",
        "192.0.2.20",
        "192.0.2.3",
    );
    let (verdict, steps) = only(&answer);
    for f in [
        "pe3/out/GigabitEthernet0/0/0/0.100",
        "edge1/handoff/GigabitEthernet0/0/1",
        "edge1/in/GigabitEthernet0/0/1.100",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    // The zone-member line of the sub-interface is not lowered.
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "edge1/acl-in/GigabitEthernet0/0/1.100"));

    let branch = answer.branches().next().unwrap();
    let handoff = branch
        .steps
        .iter()
        .find(|step| step.function.as_str() == "edge1/handoff/GigabitEthernet0/0/1")
        .unwrap();
    let packet = handoff.input.witness().unwrap().current;
    assert_eq!(
        (packet.vlan, packet.dst_mac),
        (
            FieldValue::Known(100),
            FieldValue::Known(mac("00:00:5e:00:53:a2"))
        )
    );
    let last = branch.steps.last().unwrap();
    assert_eq!(
        last.function.as_str(),
        "edge1/acl-in/GigabitEthernet0/0/1.100"
    );
    assert!(
        last.reason.detail.contains("zone-member security INSIDE"),
        "{steps:?}"
    );
}

#[test]
fn a_standby_hsrp_group_does_not_take_its_virtual_mac() {
    let e = routers_with(replace(
        "hsrp",
        "100   Active  local           192.0.2.4",
        "100   Standby 192.0.2.4       local    ",
    ));
    let t = twin_of(e);
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.100",
        "192.0.2.20",
        "192.0.2.3",
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(
        says(&steps, "destination MAC not a MAC of the router"),
        "{steps:#?}"
    );
    assert!(!has(&steps, "edge1/in/GigabitEthernet0/0/1.100"));
}

#[test]
fn an_active_group_with_no_virtual_mac_makes_the_port_unknown() {
    let e = routers_with(replace(
        "hsrp",
        "110 P Standby 192.0.2.4       local    ",
        "110 P Active  local           192.0.2.4",
    ));
    assert!(
        e.notes["edge1"].iter().any(|n| n
            == "GigabitEthernet0/0/1.100: HSRP group 1: no mac-address line, none in show standby brief, virtual MAC not known"),
        "{:#?}",
        e.notes["edge1"]
    );
    let t = twin_of(e);
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.100",
        "192.0.2.20",
        "192.0.2.3",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(says(&steps, "virtual MAC not known"), "{steps:#?}");
    assert!(!has(&steps, "edge1/in/GigabitEthernet0/0/1.100"));
}

#[test]
fn a_state_that_cannot_be_read_gives_unknown() {
    let bogus = replace("hsrp", "100   Active  local", "100   Resign  local");
    let without = |s: &mut Sections| {
        s.remove("hsrp");
    };
    for (change, why) in [
        (
            &bogus as &dyn Fn(&mut Sections),
            "state \"Resign\" not known",
        ),
        (&without, "no show standby brief section"),
    ] {
        let e = routers_with(change);
        let note = format!(
            "GigabitEthernet0/0/1.100: HSRP group 2: {why}, virtual address and MAC unknown"
        );
        assert!(e.notes["edge1"].contains(&note), "{:#?}", e.notes["edge1"]);
        let t = twin_of(e);
        let sibling = query(
            &t,
            "edge1",
            "GigabitEthernet0/0/7",
            "198.51.100.40",
            "198.51.100.33",
        );
        assert_eq!(only(&sibling).0, VerdictKind::Deliver);
        let unresolved = query(
            &t,
            "pe3",
            "GigabitEthernet0/0/0/0.100",
            "192.0.2.20",
            "192.0.2.3",
        );
        let last = *unresolved.branches().next().unwrap().steps.last().unwrap();
        assert!(
            last.function
                .as_str()
                .starts_with("edge1/handoff/GigabitEthernet0/0/1")
        );
        assert_eq!(
            last.input.witness().unwrap().current.vlan,
            FieldValue::Known(100)
        );
        assert_eq!(
            last.input.witness().unwrap().current.dst_mac,
            FieldValue::Known(mac("00:00:5e:00:53:a2"))
        );
        assert!(
            last.provenance
                .iter()
                .any(|span| span.file.as_ref() == "edge1/config"),
            "{last:?}"
        );
        let (verdict, steps) = only(&query(
            &t,
            "pe3",
            "GigabitEthernet0/0/0/0.100",
            "192.0.2.20",
            "192.0.2.3",
        ));
        assert_eq!(verdict, VerdictKind::Unknown, "{why}: {steps:#?}");
        assert!(
            has(&steps, "edge1/handoff/GigabitEthernet0/0/1"),
            "{steps:#?}"
        );
        assert!(
            !has(&steps, "edge1/in/GigabitEthernet0/0/1.100"),
            "{steps:#?}"
        );
    }
}

#[test]
fn the_vrrp_master_owns_the_virtual_address_and_the_backup_does_not() {
    let to_vip = |t: &Twin| {
        only(&query(
            t,
            "edge1",
            "GigabitEthernet0/0/7",
            "198.51.100.40",
            "192.0.2.130",
        ))
    };
    // Backup: the virtual address is not local, and each other route of the
    // VRF is unknown.
    let (verdict, steps) = to_vip(&twin_of(routers()));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(says(&steps, "route 0.0.0.0/0 in VRF BLUE"), "{steps:#?}");
    assert!(!has(&steps, "edge1/deliver"));
    // The master owns the address. Its brief table gives no virtual MAC for VLAN 200.
    let e = routers_with(replace(
        "vrrp",
        "Y  Backup  192.0.2.131 ",
        "Y  Master  192.0.2.129 ",
    ));
    assert!(
        e.notes["edge1"].iter().any(|n| n
            == "GigabitEthernet0/0/1.200: VRRP group 10: none in show vrrp brief, virtual MAC not known"),
        "{:#?}",
        e.notes["edge1"]
    );
    let t = twin_of(e);
    let (verdict, steps) = to_vip(&t);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.100",
        "192.0.2.20",
        "192.0.2.3",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, "pe3/out/GigabitEthernet0/0/0/0.100"),
        "{steps:#?}"
    );
    assert!(
        has(&steps, "edge1/handoff/GigabitEthernet0/0/1"),
        "{steps:#?}"
    );
    assert!(
        steps.iter().any(|step| step == "edge1/handoff/GigabitEthernet0/0/1/mac VLAN 100 to edge1/in/GigabitEthernet0/0/1.100"),
        "{steps:#?}"
    );
    assert!(
        has(&steps, "edge1/in/GigabitEthernet0/0/1.100"),
        "{steps:#?}"
    );
    let stop = steps.last().unwrap();
    assert!(
        stop.starts_with("edge1/acl-in/GigabitEthernet0/0/1.100 config not supported, ACL ")
            && stop.contains("rule GigabitEthernet0/0/1.100: options not lowered: standby 1 track 1 decrement 20, zone-member security INSIDE, ip nat inside in VRF RED"),
        "{steps:#?}"
    );
    assert!(!says(&steps, "VRRP group 10"), "{steps:#?}");

    let a = query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.200",
        "192.0.2.140",
        "192.0.2.129",
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    let branch = a.branches().next().unwrap();
    let wire = branch
        .steps
        .iter()
        .find(|s| s.function.as_str() == "pe3/out/GigabitEthernet0/0/0/0.200")
        .unwrap_or_else(|| panic!("{steps:#?}"));
    assert_eq!(
        wire.output.witness().unwrap().current.vlan,
        FieldValue::Known(200)
    );
    let stop = steps.last().unwrap();
    assert!(
        stop.starts_with("edge1/handoff/GigabitEthernet0/0/1 config not supported, ACL ")
            && stop
                .contains("rule GigabitEthernet0/0/1.200: virtual MAC not known for VRRP group 10"),
        "{steps:#?}"
    );
    assert!(
        !has(&steps, "edge1/in/GigabitEthernet0/0/1.200"),
        "{steps:#?}"
    );
    // A state that is not known: the virtual address has no next hop.
    let e = routers_with(replace("vrrp", "Y  Backup ", "Y  Fault  "));
    let (verdict, steps) = to_vip(&twin_of(e));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        says(&steps, "route 192.0.2.130/32 in VRF BLUE"),
        "{steps:#?}"
    );
}

#[test]
fn a_frame_from_the_router_reaches_the_svi_of_the_switch_over_the_trunk() {
    let t = twin_of(campus());
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "192.0.2.1",
    ));
    // The control plane policy of acc1 makes the packet to acc1 unknown.
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    for f in [
        "dist1/out/Port-channel1.99",
        "acc1/port/Port-channel1/in",
        "acc1/mac",
        "acc1/svi/Vlan99/out",
        "acc1/handoff/Vlan99",
        "acc1/in/Vlan99",
        "acc1/local/policer",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
}

#[test]
fn a_frame_with_the_tag_of_the_native_vlan_of_a_trunk_is_unknown() {
    let trunk = " description uplink to dist1\n switchport trunk allowed vlan 10,20,99\n";
    let text = String::from_utf8(acc1_clean()).unwrap();
    assert!(text.contains(trunk));
    let native = text.replacen(
        trunk,
        &format!("{trunk} switchport trunk native vlan 99\n"),
        1,
    );
    let t = twin_of(campus_with(native.as_bytes()));
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "192.0.2.1",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        says(
            &steps,
            "tagged frame of the native VLAN, device behaviour not known"
        ),
        "{steps:#?}"
    );
    assert!(!has(&steps, "acc1/mac"), "{steps:#?}");
}

#[test]
fn a_host_on_an_access_port_reaches_the_router_through_the_svi() {
    let t = with_host(campus());
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("acc1/host/GigabitEthernet1/0/2", "host.test", 1, 1),
            ("acc1/port/GigabitEthernet1/0/2/in", "acc1/config", 79, 82),
        ],
    );
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for f in [
        "acc1/port/GigabitEthernet1/0/2/in",
        "acc1/handoff/Vlan10",
        "acc1/in/Vlan10",
        "acc1/out/Vlan99",
        "acc1/svi/Vlan99/in",
        "acc1/port/Port-channel1/out",
        "dist1/handoff/Port-channel1",
        "dist1/in/Port-channel1.99",
        "dist1/deliver",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    // The router is on the far end of the link of the port channel.
    assert!(says(&steps, "on port Port-channel1"), "{steps:#?}");
}

#[test]
fn with_no_mac_table_a_frame_to_a_host_is_unknown() {
    let t = twin_of(campus());
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "192.0.2.50",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "acc1/out/Vlan10"), "{steps:#?}");
    assert!(has(&steps, "acc1/mac-miss"), "{steps:#?}");
    assert!(says(&steps, "MAC table not collected"), "{steps:#?}");
}

#[test]
fn a_flood_copy_toward_the_trunk_is_unknown() {
    let doc = iosxe::read_text(&acc1_clean());
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let (low, _) = iosxe::lower(
        "acc1",
        "acc1/config".into(),
        &iosxe::profile(),
        &cfg,
        &fixtures("acc1", "switch-"),
        &Default::default(),
    );
    let flood = low
        .functions
        .iter()
        .find(|f| f.id().as_str() == "acc1/flood")
        .expect("a flood");
    let next: Vec<String> = flood.successors().iter().map(|f| f.to_string()).collect();
    // The trunk goes through the function of the spanning tree state, which
    // is not collected; an edge access port gets its copy.
    assert!(
        next.contains(&"acc1/port/Port-channel1/stp".to_string()),
        "{next:?}"
    );
    assert!(
        next.contains(&"acc1/port/GigabitEthernet1/0/2/out".to_string()),
        "{next:?}"
    );
    assert!(
        !next.contains(&"acc1/port/Port-channel1/out".to_string()),
        "{next:?}"
    );
}

#[test]
fn an_access_port_with_lines_that_are_not_lowered_is_unknown() {
    let e = campus_with(ACC1);
    assert!(
        e.notes["acc1"].iter().any(|n| n
            == "GigabitEthernet1/0/2: options not lowered: storm-control broadcast level 10.00"),
        "{:#?}",
        e.notes["acc1"]
    );
    let t = with_host(e);
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, "acc1/port/GigabitEthernet1/0/2/in"),
        "{steps:#?}"
    );
    assert!(!has(&steps, "acc1/mac"), "{steps:#?}");

    assert!(
        says(&steps, "storm-control broadcast level 10.00"),
        "{steps:?}"
    );
    let clean = with_host(campus());
    let (kind, path) = only(&office(&clean));
    assert_eq!(kind, VerdictKind::Deliver, "{path:?}");
    assert!(has(&path, "acc1/mac") && has(&path, "dist1/deliver"));
}

#[test]
fn a_switch_port_with_no_mode_line_is_unknown() {
    let config = String::from_utf8(acc1_clean()).unwrap();
    let config = config.replace(
        "interface GigabitEthernet1/0/2\n switchport access vlan 10\n switchport mode access\n",
        "interface GigabitEthernet1/0/2\n switchport access vlan 10\n",
    );
    let e = campus_with(config.as_bytes());
    assert!(
        e.notes["acc1"].iter().any(|n| n
            == "GigabitEthernet1/0/2: options not lowered: no switchport mode line, mode negotiated"),
        "{:#?}",
        e.notes["acc1"]
    );

    let port = "acc1/port/GigabitEthernet1/0/2/in";
    for (mode, tag, expected) in [
        ("", None, None),
        ("", Some(10), None),
        ("access", None, Some(10)),
        ("trunk", Some(10), Some(10)),
        ("trunk", Some(99), Some(99)),
    ] {
        let text = if mode.is_empty() {
            config.clone()
        } else {
            config.replace(
                "interface GigabitEthernet1/0/2\n",
                &format!("interface GigabitEthernet1/0/2\n switchport mode {mode}\n"),
            )
        };
        let t = twin_of(campus_with(text.as_bytes()));
        let packet = tagged_frames(&t, tag, None);
        let rows = apply(&t, port, &packet, None);
        let [row] = rows.as_slice() else {
            panic!("{mode} {tag:?} {rows:?}")
        };
        if let Some(v) = expected {
            assert_eq!(
                row.outcome,
                Outcome::Forward(FunctionId::new("acc1/mac")),
                "{mode} {tag:?} {row:?}"
            );
            assert_eq!(
                row.ctx.bridge_domain,
                Attr::Known(BridgeDomainId::new(format!("acc1/vlan{v}")))
            );
        } else {
            assert_eq!(row.outcome, Outcome::Unknown, "{tag:?}");
            assert!(row.reason.detail.contains("mode negotiated"), "{row:?}");
        }
    }
}

#[test]
fn a_vlan_filter_makes_the_ports_of_its_vlans_unknown() {
    let config = String::from_utf8(acc1_clean()).unwrap().replacen(
        "vlan 100,200\n!\n",
        "vlan 100,200\n!\nvlan access-map BLOCK 10\n match ip address 101\n action drop\n!\nvlan filter BLOCK vlan-list 10\n!\n",
        1,
    );
    let t = with_host(campus_plus(
        config.as_bytes(),
        &[("mac_table", ACC1_MAC_TABLE)],
    ));
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, "acc1/port/GigabitEthernet1/0/2/in"),
        "{steps:#?}"
    );
    assert!(says(&steps, "VLAN 10"), "{steps:#?}");
    assert!(!has(&steps, "acc1/mac"), "{steps:#?}");

    let blocked = office(&t);
    let last = *blocked.branches().next().unwrap().steps.last().unwrap();
    assert!(
        last.reason
            .detail
            .contains("VLAN 10 with a line not lowered"),
        "{last:?}"
    );
    let doc = iosxe::read_text(config.as_bytes());
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    assert_eq!(cfg.filtered_vlans, [(10, 10)]);
    let plain = with_host(campus_with(
        config
            .replace("vlan filter BLOCK vlan-list 10\n", "")
            .as_bytes(),
    ));
    assert_eq!(only(&office(&plain)).0, VerdictKind::Deliver);
    assert!(
        last.provenance
            .iter()
            .any(|s| s.file.as_ref() == "acc1/config"),
        "{last:?}"
    );
    let other = query(&t, "acc1", "Vlan99", "198.51.100.50", "198.51.100.1");
    assert_eq!(only(&other).0, VerdictKind::Deliver, "{:?}", show(&other));

    for vlan in [10, 99] {
        let input = tagged_frames(&t, Some(vlan), None);
        let rows = apply(&t, "acc1/port/Port-channel1/tags", &input, None);
        let [tagged] = rows.as_slice() else {
            panic!("{rows:?}")
        };
        assert_eq!(
            tagged.ctx.bridge_domain,
            Attr::Known(BridgeDomainId::new(format!("acc1/vlan{vlan}")))
        );
        if vlan == 99 {
            assert_eq!(
                tagged.outcome,
                Outcome::Forward(FunctionId::new("acc1/mac"))
            );
        } else {
            assert_eq!(
                tagged.outcome,
                Outcome::Forward(FunctionId::new("acc1/port/Port-channel1/stp-in"))
            );
            for direction in ["in", "out"] {
                let gate = format!("acc1/port/Port-channel1/stp-{direction}");
                let rows = apply(&t, &gate, &tagged.packets, Some(vlan));
                let [stop] = rows.as_slice() else {
                    panic!("{rows:?}")
                };
                assert_eq!(stop.outcome, Outcome::Unknown);
                assert!(
                    stop.reason
                        .detail
                        .contains("VLAN 10 with a line not lowered")
                );
            }
        }
    }
}

#[test]
fn a_vlan_that_is_not_lowered_makes_its_svi_unknown() {
    let filter = "vlan 300\n!\nvlan access-map BLOCK 10\n match ip address 101\n action drop\n!\nvlan filter BLOCK vlan-list 300\n!\n";
    for extra in ["vlan 300\n state suspend\n!\n", filter] {
        let config = String::from_utf8(acc1_clean())
            .unwrap()
            .replacen("vlan 100,200\n!\n", &format!("vlan 100,200\n!\n{extra}"), 1)
            .replacen(
                "interface Vlan99\n",
                "interface Vlan300\n ip address 203.0.113.65 255.255.255.192\n!\ninterface Vlan99\n",
                1,
            );
        let e = campus_with(config.as_bytes());
        assert!(
            e.notes["acc1"]
                .iter()
                .any(|n| n.starts_with("Vlan300: options not lowered: ") && n.contains("VLAN 300")),
            "{extra}: {:#?}",
            e.notes["acc1"]
        );
        let t = twin_of(e);
        let (verdict, steps) = only(&query(
            &t,
            "acc1",
            "Vlan300",
            "203.0.113.70",
            "198.51.100.1",
        ));
        assert_eq!(verdict, VerdictKind::Unknown, "{extra}: {steps:#?}");
        assert!(has(&steps, "acc1/acl-in/Vlan300"), "{extra}: {steps:#?}");
        assert!(says(&steps, "VLAN 300"), "{extra} {steps:?}");
        let doc = iosxe::read_text(config.as_bytes());
        let cfg = iosxe::read(
            &doc,
            &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
        );
        assert_eq!(cfg.filtered_vlans.contains(&(300, 300)), extra == filter);
        assert_eq!(
            cfg.vlans.iter().any(|v| v.ranges.contains(&(300, 300))
                && v.unhandled.iter().any(|s| s.contains("state suspend"))),
            extra != filter
        );
        let other = query(&t, "acc1", "Vlan99", "198.51.100.50", "198.51.100.1");
        assert_eq!(only(&other).0, VerdictKind::Deliver, "{:?}", show(&other));
    }
}

#[test]
fn a_control_plane_policy_makes_only_the_packets_to_the_switch_unknown_at_the_policer() {
    let t = with_host(campus());
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "198.51.100.10",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert_eq!(
        steps.last().map(String::as_str),
        Some("acc1/local/policer policer acc1:control-plane:system-cpp-policy not evaluated"),
        "{steps:#?}"
    );
    assert!(!has(&steps, "acc1/local/gate"), "{steps:#?}");
    assert!(!has(&steps, "acc1/deliver"), "{steps:#?}");
    let line = iosxe::read_text(&acc1_clean())
        .root
        .get("control-plane")
        .and_then(|c| c.get("service-policy input system-cpp-policy"))
        .unwrap()
        .first_line;
    let policer = t
        .function(&FunctionId::new("acc1/local/policer"))
        .expect("the policer");
    assert_eq!(policer.kind(), FunctionKind::Policing);
    assert_eq!(
        policer
            .provenance()
            .iter()
            .map(|s| (s.first_line, s.last_line))
            .collect::<Vec<_>>(),
        [(line, line)]
    );
    // A packet through the switch is not affected.
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(!has(&steps, "acc1/local/policer"), "{steps:#?}");
    // An unhandled line of the stanza gives its gate before the policer.
    let config = String::from_utf8(acc1_clean()).unwrap().replacen(
        " service-policy input system-cpp-policy\n",
        " service-policy input system-cpp-policy\n service-policy output COPP-OUT\n",
        1,
    );
    let t = twin_of(campus_with(config.as_bytes()));
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "198.51.100.10",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        says(
            &steps,
            "control-plane/service-policy output COPP-OUT not lowered"
        ),
        "{steps:#?}"
    );
    assert!(!has(&steps, "acc1/local/policer"), "{steps:#?}");
    // An empty control-plane stanza changes no packet.
    let config = String::from_utf8(acc1_clean()).unwrap().replacen(
        " service-policy input system-cpp-policy\n",
        "",
        1,
    );
    let t = twin_of(campus_with(config.as_bytes()));
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "198.51.100.10",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
}

#[test]
fn the_tagging_of_the_native_vlan_makes_each_trunk_unknown() {
    for option in [
        "vlan dot1q tag native",
        "vlan dot1q tag native exclude control",
    ] {
        let config = String::from_utf8(acc1_clean()).unwrap().replacen(
            "vtp mode transparent\n",
            &format!("vtp mode transparent\n{option}\n"),
            1,
        );
        let e = campus_plus(config.as_bytes(), &[("mac_table", ACC1_MAC_TABLE)]);
        assert!(
            e.notes["acc1"]
                .iter()
                .any(|n| n == &format!("Port-channel1: options not lowered: {option}")),
            "{:#?}",
            e.notes["acc1"]
        );
        let t = twin_of(e);
        let (verdict, steps) = only(&query(
            &t,
            "acc1",
            "GigabitEthernet1/0/2",
            "192.0.2.50",
            "198.51.100.1",
        ));
        assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
        assert!(!has(&steps, "dist1/handoff/Port-channel1"), "{steps:#?}");
        let stop = steps.last().unwrap();
        assert!(
            stop.starts_with("acc1/port/Port-channel1/out ") && stop.contains(option),
            "{steps:#?}"
        );
        let input = tagged_frames(&t, None, None);
        let access = apply(&t, "acc1/port/GigabitEthernet1/0/2/in", &input, None);
        assert_eq!(access.len(), 1);
        assert_eq!(
            access[0].outcome,
            Outcome::Forward(FunctionId::new("acc1/mac"))
        );
        assert_eq!(
            access[0].ctx.bridge_domain,
            Attr::Known(BridgeDomainId::new("acc1/vlan10"))
        );
    }
}

/// The estate of edge1 with one line of its running config changed, pe1
/// and the router `pe3` given.
fn routers_with_config(from: &str, to: &str, pe3: Input) -> Estate {
    routers_with_lines(&[(from, to)], pe3)
}

/// The estate of edge1 with each text `from` of its running config replaced
/// by `to`, pe1 and the router `pe3` given.
fn routers_with_lines(changes: &[(&str, &str)], pe3: Input) -> Estate {
    let mut config = String::from_utf8(EDGE1.to_vec()).unwrap();
    for (from, to) in changes {
        assert!(config.contains(from), "{from}");
        config = config.replacen(from, to, 1);
    }
    assemble(vec![
        xe("edge1", config.as_bytes(), fixtures("edge1", "")),
        pe1(),
        pe3,
    ])
}

/// pe3 with the address of VLAN 100 on its port to edge1, so it sends
/// untagged frames to edge1.
fn pe3_untagged() -> Input {
    let config = PE3_CONFIG.replacen(
        " description to-edge1-lan\n!\ninterface GigabitEthernet0/0/0/0.100\n vrf RED\n ipv4 address 192.0.2.4 255.255.255.192\n encapsulation dot1q 100\n!\n",
        " description to-edge1-lan\n vrf RED\n ipv4 address 192.0.2.4 255.255.255.192\n!\n",
        1,
    );
    assert_ne!(config, PE3_CONFIG);
    let rib = PE3_RIB.replace("GigabitEthernet0/0/0/0.100", "GigabitEthernet0/0/0/0");
    let arp = PE3_ARP.replace("Gi0/0/0/0.100", "Gi0/0/0/0");
    let mut interfaces = PE3_INTERFACES.replacen(
        "Internet address is Unknown",
        "Internet address is 192.0.2.4/26",
        1,
    );
    let start = interfaces.find("GigabitEthernet0/0/0/0.100 is").unwrap();
    let end = interfaces.find("GigabitEthernet0/0/0/0.200 is").unwrap();
    interfaces.replace_range(start..end, "");
    xr(
        "pe3",
        config.as_bytes(),
        text_sections(
            "pe3",
            &[
                ("interfaces", &interfaces),
                ("rib", &rib),
                ("arp", &arp),
                ("lldp", PE3_LLDP),
            ],
        ),
    )
}

#[test]
fn a_sub_interface_with_a_vlan_that_is_not_lowered_makes_its_frames_unknown() {
    for (line, why) in [
        (
            " encapsulation dot1Q 100 native\n",
            "native VLAN of GigabitEthernet0/0/1.100 not lowered",
        ),
        (
            " encapsulation dot1Q 100 second-dot1q any\n",
            "dot1q VLAN of GigabitEthernet0/0/1.100 not read",
        ),
    ] {
        let t = twin_of(routers_with_config(
            " encapsulation dot1Q 100\n",
            line,
            pe3(),
        ));
        let (verdict, steps) = only(&query(
            &t,
            "pe3",
            "GigabitEthernet0/0/0/0.100",
            "192.0.2.20",
            "192.0.2.3",
        ));
        assert_eq!(verdict, VerdictKind::Unknown, "{line}: {steps:#?}");
        assert!(
            has(&steps, "edge1/handoff/GigabitEthernet0/0/1"),
            "{line}: {steps:#?}"
        );
        assert!(says(&steps, why), "{line}: {steps:#?}");
        assert!(
            !has(&steps, "edge1/in/GigabitEthernet0/0/1.100"),
            "{line}: {steps:#?}"
        );
    }
}

/// pe3 with the line `encap` in place of the line `from`.
fn pe3_with_encapsulation(from: &str, encap: &str) -> Input {
    let config = PE3_CONFIG.replacen(from, &format!(" {encap}\n"), 1);
    assert_ne!(config, PE3_CONFIG);
    xr(
        "pe3",
        config.as_bytes(),
        text_sections(
            "pe3",
            &[
                ("interfaces", PE3_INTERFACES),
                ("rib", PE3_RIB),
                ("arp", PE3_ARP),
                ("lldp", PE3_LLDP),
            ],
        ),
    )
}

#[test]
fn a_sub_interface_with_2_tags_sends_and_takes_the_frames_of_both_tags() {
    // The route map of the sub-interface is not lowered.
    let edge1 = [
        (
            " encapsulation dot1Q 200\n",
            " encapsulation dot1Q 200 second-dot1q 20\n",
        ),
        (" ip policy route-map PBR-BLUE\n", ""),
    ];
    let t = twin_of(routers_with_lines(
        &edge1,
        pe3_with_encapsulation(
            " encapsulation dot1q 200\n",
            "encapsulation dot1q 200 second-dot1q 20",
        ),
    ));
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.200",
        "192.0.2.140",
        "192.0.2.129",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(
        says(
            &steps,
            "edge1/handoff/GigabitEthernet0/0/1 VLAN 200, inner VLAN 20 to edge1/in/GigabitEthernet0/0/1.200"
        ),
        "{steps:#?}"
    );
    let f = t
        .function(&FunctionId::new("edge1/out/GigabitEthernet0/0/1.200"))
        .unwrap();
    let any: &dyn std::any::Any = f.as_ref();
    let egress = any.downcast_ref::<rsim_functions::Egress>().unwrap();
    assert_eq!(
        egress.tag,
        rsim_functions::Tag::Two(VlanTag::dot1q(200), VlanTag::dot1q(20))
    );
    // A frame with the outer tag only is not a frame of the sub-interface.
    let t = twin_of(routers_with_lines(&edge1, pe3()));
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.200",
        "192.0.2.140",
        "192.0.2.129",
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
}

#[test]
fn a_native_sub_interface_makes_the_untagged_frames_unknown() {
    // With a tagged sub-interface, the untagged frame has no interface.
    let t = twin_of(routers_with_config(
        " encapsulation dot1Q 100\n",
        " encapsulation dot1Q 100\n",
        pe3_untagged(),
    ));
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0",
        "192.0.2.20",
        "192.0.2.3",
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(
        says(&steps, "no router interface for untagged frames"),
        "{steps:#?}"
    );
    let t = twin_of(routers_with_config(
        " encapsulation dot1Q 100\n",
        " encapsulation dot1Q 100 native\n",
        pe3_untagged(),
    ));
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0",
        "192.0.2.20",
        "192.0.2.3",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        says(
            &steps,
            "native VLAN of GigabitEthernet0/0/1.100 not lowered"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_port_with_a_layer_3_line_that_is_not_lowered_makes_the_untagged_frames_unknown() {
    for line in [" ip address dhcp\n", " ip unnumbered Loopback0\n"] {
        let estate = routers_with_config(
            " description LAN trunk\n no ip address\n",
            &format!(" description LAN trunk\n{line}"),
            pe3_untagged(),
        );
        let notes = &estate.notes["edge1"];
        assert!(
            notes.iter().any(|n| n.contains("GigabitEthernet0/0/1")
                && n.contains(if line.contains("dhcp") {
                    "dynamic IPv4 address not established"
                } else {
                    line.trim()
                })),
            "{line} {notes:?}"
        );
        let t = twin_of(estate);
        let (verdict, steps) = only(&query(
            &t,
            "pe3",
            "GigabitEthernet0/0/0/0",
            "192.0.2.20",
            "192.0.2.3",
        ));
        assert_eq!(verdict, VerdictKind::Unknown, "{line}: {steps:#?}");
        assert!(
            says(&steps, "GigabitEthernet0/0/1 not lowered"),
            "{line}: {steps:#?}"
        );
    }

    let numbered = twin_of(routers_with_config(
        " description LAN trunk\n no ip address\n",
        " description LAN trunk\n ip address 192.0.2.3 255.255.255.128\n",
        pe3_untagged(),
    ));
    let (_, steps) = only(&query(
        &numbered,
        "pe3",
        "GigabitEthernet0/0/0/0",
        "192.0.2.20",
        "192.0.2.3",
    ));
    assert!(has(&steps, "edge1/in/GigabitEthernet0/0/1"), "{steps:?}");
}

#[test]
fn enabling_only_link_local_ipv6_keeps_the_native_handoff_routed() {
    let base = " description LAN trunk\n no ip address\n";
    for command in ["ipv6 enable", "ipv6 address fe80::9 link-local"] {
        let t = twin_of(routers_with_config(
            base,
            &format!("{base} {command}\n"),
            pe3_untagged(),
        ));
        let (kind, steps) = only(&query(
            &t,
            "pe3",
            "GigabitEthernet0/0/0/0",
            "192.0.2.20",
            "192.0.2.2",
        ));
        assert_eq!(kind, VerdictKind::Drop, "{command} {steps:?}");
        assert!(
            says(&steps, "IPv4 processing disabled on GigabitEthernet0/0/1"),
            "{steps:?}"
        );
    }
}

#[test]
fn an_ipv6_only_parent_rejects_untagged_ipv4_and_keeps_the_tagged_child() {
    let base = " description LAN trunk\n no ip address\n";
    let v6 = format!("{base} ipv6 address 2001:db8::2/64\n");
    let t = twin_of(routers_with_config(base, &v6, pe3_untagged()));
    // .2 has the parent's physical MAC. The stale .3 ARP record uses
    // the HSRP MAC of VLAN 100. Neither enables untagged IPv4.
    for dst in ["192.0.2.2", "192.0.2.3"] {
        let (kind, steps) = only(&query(
            &t,
            "pe3",
            "GigabitEthernet0/0/0/0",
            "192.0.2.20",
            dst,
        ));
        assert_eq!(kind, VerdictKind::Drop, "{steps:#?}");
        assert!(
            has(&steps, "edge1/handoff/GigabitEthernet0/0/1"),
            "{steps:#?}"
        );
        assert!(
            !has(&steps, "edge1/vrf") && !has(&steps, "edge1/dnat") && !has(&steps, "edge1/route")
        );
        if dst == "192.0.2.2" {
            assert!(
                says(&steps, "IPv4 processing disabled on GigabitEthernet0/0/1"),
                "{steps:#?}"
            );
        }
    }
    let ask = |src, dst| only(&query(&t, "edge1", "GigabitEthernet0/0/1", src, dst));
    let local = ask("2001:db8::1", "2001:db8::2");
    assert_eq!(local.0, VerdictKind::Deliver, "{local:#?}");
    for dst in [
        "192.0.2.193",
        "192.0.2.200",
        "203.0.113.20",
        "203.0.113.100",
    ] {
        let (kind, steps) = ask("192.0.2.20", dst);
        assert_eq!(kind, VerdictKind::Drop, "{steps:#?}");
        assert_eq!(steps.len(), 1, "{steps:#?}");
        assert!(says(
            &steps,
            "IPv4 processing disabled on GigabitEthernet0/0/1"
        ));
    }
    let tagged = |t: &Twin| {
        let answer = query(
            t,
            "pe3",
            "GigabitEthernet0/0/0/0.100",
            "192.0.2.20",
            "192.0.2.3",
        );
        let (kind, steps) = only(&answer);
        assert!(has(&steps, "edge1/in/GigabitEthernet0/0/1.100"));
        assert!(has(&steps, "edge1/acl-in/GigabitEthernet0/0/1.100"));
        (
            kind,
            steps
                .into_iter()
                .map(|s| s.split_once(' ').unwrap().0.to_string())
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        tagged(&twin_of(routers_with_config(base, &v6, pe3()))),
        tagged(&twin_of(routers()))
    );
}

#[test]
fn with_no_vtp_mode_line_the_vlans_of_each_switch_port_are_not_known() {
    let config = String::from_utf8(acc1_clean())
        .unwrap()
        .replace("vtp mode transparent\n", "");
    let sum = summary_of("acc1", config.as_bytes(), &fixtures("acc1", "switch-"));
    assert!(!sum.ports.is_empty());
    assert!(sum.ports.values().all(Option::is_none), "{:?}", sum.ports);
    let e = campus_with(config.as_bytes());
    assert!(
        e.notes["acc1"].iter().any(|n| n
            == "Port-channel1: options not lowered: no vtp mode line, VLANs not in the running config"),
        "{:#?}",
        e.notes["acc1"]
    );
}

#[test]
fn two_builds_give_the_same_answers() {
    let compare = |a: &Twin, b: &Twin, device: &str, ingress: &str, src: &str, dst: &str| {
        delta::same_answer_without_replies(
            &query(a, device, ingress, src, dst),
            &query(b, device, ingress, src, dst),
        );
        let with_reply = |t: &Twin| {
            let packet = Header::request(ip(src), ip(dst), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(22)
                .with_tcp_flags(2);
            Executor::new(t)
                .run(&Query::path(t, &packet).with_ingress(device, ingress))
                .unwrap()
        };
        delta::same_answer(&with_reply(a), &with_reply(b));
    };
    let (a, b) = (twin_of(routers()), twin_of(routers()));
    for (device, ingress, src, dst) in [
        ("pe1", "Bundle-Ether10", "198.51.100.2", "203.0.113.10"),
        (
            "edge1",
            "GigabitEthernet0/0/5",
            "192.0.2.200",
            "198.51.100.65",
        ),
        (
            "pe3",
            "GigabitEthernet0/0/0/0.100",
            "192.0.2.20",
            "192.0.2.3",
        ),
        (
            "edge1",
            "GigabitEthernet0/0/7",
            "198.51.100.40",
            "192.0.2.130",
        ),
    ] {
        compare(&a, &b, device, ingress, src, dst);
    }
    let (a, b) = (with_host(campus()), with_host(campus()));
    for (device, ingress, src, dst) in [
        ("acc1", "GigabitEthernet1/0/2", "192.0.2.50", "198.51.100.1"),
        ("dist1", "Port-channel1.99", "198.51.100.50", "192.0.2.50"),
    ] {
        compare(&a, &b, device, ingress, src, dst);
    }
    assert_eq!(routers().notes, routers().notes);
    assert_eq!(campus().notes, campus().notes);
}

/// The HSRP group of Vlan10 of acc1, in the state `state`.
fn campus_with_group(state: &str) -> Estate {
    assemble(campus_group_inputs(state))
}

/// The inputs of [`campus_with_group`].
fn campus_group_inputs(state: &str) -> Vec<Input> {
    let config = String::from_utf8(acc1_clean()).unwrap().replace(
        " ip address 192.0.2.1 255.255.255.128\n",
        " ip address 192.0.2.1 255.255.255.128\n standby 1 ip 192.0.2.126\n standby 1 mac-address 0000.5e00.53a9\n",
    );
    let mut sections = fixtures("acc1", "switch-");
    let hsrp = format!(
        "                     P indicates configured to preempt.
                     |
Interface   Grp  Pri P State   Active          Standby         Virtual IP
Vl10        1    110 P {state:<7} local           192.0.2.2       192.0.2.126
"
    );
    sections.insert(
        "hsrp".to_string(),
        (hsrp.into_bytes(), "acc1/hsrp".to_string()),
    );
    vec![xe("acc1", config.as_bytes(), sections), dist1()]
}

/// The scenario of acc1 with the active HSRP group of Vlan10 and a merge
/// layer with the lines `lines` of Vlan10.
fn group_layer(lines: &str) -> Estate {
    let layers = [Layer::Source(SourcePatch::MergeSnippet {
        device: "acc1".into(),
        section: "config".into(),
        text: format!("interface Vlan10\n{lines}"),
    })];
    delta::held_scenario(
        campus_group_inputs("Active"),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &layers,
    )
    .expect("the scenario builds")
    .0
}

#[test]
fn an_active_router_with_a_higher_priority_stays_active() {
    let e = group_layer(" standby 1 priority 200\n");
    assert!(
        !e.notes["acc1"]
            .iter()
            .any(|n| n.starts_with("Vlan10: HSRP group 1:")),
        "{:#?}",
        e.notes["acc1"]
    );
    assert_eq!(e.previews.len(), 1);
    let preview = &e.previews[0];
    assert!(
        preview
            .stanzas_added
            .iter()
            .chain(&preview.stanzas_modified)
            .any(|p| p == &["interface Vlan10", "standby 1 priority 200"]),
        "{preview:?}"
    );
    let cfg =
        iosxe::read_text(b"interface Vlan10\n standby 1 ip 192.0.2.126\n standby 1 priority 200\n");
    let groups = rsim_ingest::scenario::fhrp::config_groups(&cfg.root);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].priority_on(None), 200);
    let t = with_host_to(e, "00:00:5e:00:53:a9");
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "dist1/deliver"), "{steps:#?}");

    let answer = office(&t);
    assert!(
        answer
            .branches()
            .next()
            .unwrap()
            .steps
            .iter()
            .flat_map(|s| s.provenance.iter())
            .any(|s| s.file.contains("layer 1: merge-snippet acc1/config")),
        "{:?}",
        answer.branches().next().unwrap().steps
    );
}

#[test]
fn an_active_router_with_a_lower_priority_is_unknown() {
    let e = group_layer(" standby 1 priority 90\n");
    assert!(
        e.notes["acc1"].iter().any(|n| n
            == "Vlan10: HSRP group 1: active router not known after a layer changes the group: acc1 Vlan10 has a lower priority, and a router outside the twin can take the group, virtual address and MAC unknown"),
        "{:#?}",
        e.notes["acc1"]
    );
    let t = with_host_to(e, "00:00:5e:00:53:a9");
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(!has(&steps, "dist1/deliver"), "{steps:#?}");

    assert_gateway(&t, false);
    let (kind, via) = only(&virtual_address(&t));
    assert_eq!(kind, VerdictKind::Unknown, "{via:?}");
    assert!(
        !has(&via, "acc1/local/policer") && says(&via, "192.0.2.126"),
        "{via:?}"
    );
    let physical = query(&t, "acc1", "Vlan99", "198.51.100.50", "198.51.100.1");
    assert_eq!(
        only(&physical).0,
        VerdictKind::Deliver,
        "{:?}",
        show(&physical)
    );
}

#[test]
fn the_active_group_of_an_svi_takes_its_virtual_mac_and_address() {
    let t = with_host_to(campus_with_group("Active"), "00:00:5e:00:53:a9");
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for f in [
        "acc1/svi/Vlan10/out",
        "acc1/handoff/Vlan10",
        "dist1/deliver",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "192.0.2.126",
    ));
    // The control plane policy of acc1 makes the packet to acc1 unknown.
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "acc1/local/policer"), "{steps:#?}");
    // On the standby switch the virtual MAC is on another switch, which the
    // twin cannot place with no MAC table.
    let t = with_host_to(campus_with_group("Standby"), "00:00:5e:00:53:a9");
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "acc1/mac-miss"), "{steps:#?}");
    // A state that is not known makes the hand-off of the SVI unknown.
    let e = campus_with_group("Resign");
    assert!(
        e.notes["acc1"].iter().any(|n| n
            == "Vlan10: HSRP group 1: state \"Resign\" not known, virtual address and MAC unknown"),
        "{:#?}",
        e.notes["acc1"]
    );
    let t = with_host_to(e, "00:00:5e:00:53:81");
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "acc1/svi/Vlan10/out"), "{steps:#?}");
    assert!(!has(&steps, "acc1/in/Vlan10"), "{steps:#?}");
}

const ACC1_MAC_TABLE: &str = "          Mac Address Table
-------------------------------------------

Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 All    0100.0ccc.cccc    STATIC      CPU
  10    0000.5e00.5381    STATIC      Vl10
  10    0000.5e00.53b0    DYNAMIC     Gi1/0/2
  99    0000.5e00.53e1    DYNAMIC     Po1
Total Mac Addresses for this criterion: 4
";

const ACC1_STP: &str = "
VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    32778
             Address     0000.5e00.53e0
             Cost        3
             Port        25 (Port-channel1)
             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi1/0/1             Desg FWD 4         128.1    P2p Edge
Gi1/0/2             Desg FWD 4         128.2    P2p Edge
Po1                 Root FWD 3         128.25   P2p

VLAN0020
  Spanning tree enabled protocol rstp
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Po1                 Root FWD 3         128.25   P2p

VLAN0099
  Spanning tree enabled protocol rstp
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Po1                 Root FWD 3         128.25   P2p
";

const ACC1_VLANS: &str = "
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Gi1/0/3
10   USERS                            active    Gi1/0/1, Gi1/0/2
20   VOICE                            active
99   MGMT                             active
1002 fddi-default                     act/unsup
";

/// The sections of acc1 with the sections `extra` added or replaced.
fn acc1_sections(extra: &[(&str, &str)]) -> Sections {
    let mut sections = fixtures("acc1", "switch-");
    for (n, t) in extra {
        sections.insert(n.to_string(), (t.as_bytes().to_vec(), format!("acc1/{n}")));
    }
    sections
}

/// The campus with the sections `extra` of acc1.
fn campus_plus(config: &[u8], extra: &[(&str, &str)]) -> Estate {
    assemble(vec![xe("acc1", config, acc1_sections(extra)), dist1()])
}

/// Probe the spanning-tree decision for each VLAN separately.
fn flood_of(config: &[u8], extra: &[(&str, &str)]) -> (Vec<String>, Vec<String>, String) {
    let doc = iosxe::read_text(config);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let (low, _) = iosxe::lower(
        "acc1",
        "acc1/config".into(),
        &iosxe::profile(),
        &cfg,
        &acc1_sections(extra),
        &Default::default(),
    );
    let find = |id: &str| low.functions.iter().find(|f| f.id().as_str() == id);
    let next = find("acc1/flood")
        .expect("a flood")
        .successors()
        .iter()
        .map(|f| f.to_string())
        .collect();
    let t = twin_of(campus_plus(config, extra));
    let mut stp = String::new();
    if find("acc1/port/Port-channel1/stp").is_some() {
        for vlan in [10, 20, 99] {
            let input = tagged_frames(&t, Some(vlan), None);
            let targets = flood_targets(&t, vlan);
            if targets
                .get("Port-channel1")
                .is_some_and(|id| id.ends_with("/stp"))
            {
                let rows = apply(&t, "acc1/port/Port-channel1/stp", &input, Some(vlan));
                let [row] = rows.as_slice() else {
                    panic!("{rows:?}")
                };
                assert_eq!(row.outcome, Outcome::Unknown, "{vlan} {row:?}");
                stp.push_str(&row.reason.detail);
            }
        }
    }
    (next, low.notes.clone(), stp)
}

fn flood_targets(t: &Twin, vlan: u16) -> BTreeMap<String, String> {
    let input = tagged_frames(t, Some(vlan), None);
    let ctx = Context {
        bridge_domain: Attr::Known(BridgeDomainId::new(format!("acc1/vlan{vlan}"))),
        ingress_port: Attr::Known(PortId::new("test")),
        ..Default::default()
    };
    let branches = t.function(&FunctionId::new("acc1/flood")).unwrap().apply(
        &input,
        &ctx,
        &FlowState::default(),
    );
    let mut targets = BTreeMap::new();
    let mut indexes = BTreeSet::new();
    assert!(!branches.is_empty());
    for branch in &branches {
        let Some(copy) = &branch.flood_copy else {
            assert_eq!(branch.outcome, Outcome::Drop);
            continue;
        };
        assert_eq!(copy.count as usize, branches.len());
        assert!(copy.index < copy.count && indexes.insert(copy.index));
        assert_eq!(branch.ctx.bridge_domain, ctx.bridge_domain);
        assert_eq!(branch.packets, input);
        let Outcome::Forward(id) = &branch.outcome else {
            panic!("{vlan} {branch:?}")
        };
        assert!(
            targets
                .insert(copy.port.to_string(), id.to_string())
                .is_none(),
            "{vlan} {branch:?}"
        );
    }
    targets
}

fn contains(list: &[String], item: &str) -> bool {
    list.iter().any(|x| x == item)
}

#[test]
fn with_the_mac_table_a_frame_to_a_host_reaches_its_endpoint() {
    let t = twin_of(campus_plus(&acc1_clean(), &[("mac_table", ACC1_MAC_TABLE)]));
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "192.0.2.50",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for f in [
        "acc1/out/Vlan10",
        "acc1/mac",
        "acc1/port/GigabitEthernet1/0/2/out",
    ] {
        assert!(has(&steps, f), "{f} not in {steps:#?}");
    }
    assert!(!has(&steps, "acc1/mac-miss"), "{steps:#?}");
}

#[test]
fn the_endpoint_of_an_arp_row_sits_on_the_edge_port_of_its_mac() {
    let sum = summary_of(
        "acc1",
        &acc1_clean(),
        &acc1_sections(&[("mac_table", ACC1_MAC_TABLE)]),
    );
    let port = |v: u16, m: &str| sum.macs.get(&(v, mac(m))).map(|x| x.0.clone());
    assert_eq!(
        port(10, "00:00:5e:00:53:b0").as_deref(),
        Some("GigabitEthernet1/0/2")
    );
    assert_eq!(
        port(99, "00:00:5e:00:53:e1").as_deref(),
        Some("Port-channel1")
    );
    // The row of the MAC of the SVI is not a row of the table.
    assert_eq!(port(10, "00:00:5e:00:53:81"), None);
    let t = twin_of(campus_plus(&acc1_clean(), &[("mac_table", ACC1_MAC_TABLE)]));
    // The host sends from its own port through its host resolution.
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "acc1/host/GigabitEthernet1/0/2"), "{steps:#?}");
    assert!(has(&steps, "dist1/deliver"), "{steps:#?}");
}

#[test]
fn the_spanning_tree_gives_the_flood_copy_of_each_forwarding_port() {
    let config = acc1_clean();
    // Without the section, the trunk goes through the function of the
    // state that is not collected.
    let (next, _, stp) = flood_of(&config, &[]);
    assert!(contains(&next, "acc1/port/Port-channel1/stp"), "{next:?}");
    assert!(stp.contains("spanning tree state not collected"));
    // Forwarding in each VLAN: the copy goes to the egress.
    let (next, _, stp) = flood_of(&config, &[("spanning_tree", ACC1_STP)]);
    assert!(contains(&next, "acc1/port/Port-channel1/out"), "{next:?}");
    assert!(!contains(&next, "acc1/port/Port-channel1/stp"), "{next:?}");
    assert!(stp.is_empty(), "{stp}");
    assert!(
        contains(&next, "acc1/port/GigabitEthernet1/0/2/out"),
        "{next:?}"
    );
    // Blocking in each VLAN: no copy at all.
    let blocked = ACC1_STP.replace("Root FWD", "Altn BLK");
    let (next, _, _) = flood_of(&config, &[("spanning_tree", &blocked)]);
    assert!(
        !next
            .iter()
            .any(|n| n.starts_with("acc1/port/Port-channel1/")),
        "{next:?}"
    );
    // An edge port that blocks gets no copy either.
    let edge_blocked = ACC1_STP.replace(
        "Gi1/0/2             Desg FWD",
        "Gi1/0/2             Desg BLK",
    );
    let (next, _, _) = flood_of(&config, &[("spanning_tree", &edge_blocked)]);
    assert!(
        !contains(&next, "acc1/port/GigabitEthernet1/0/2/out"),
        "{next:?}"
    );

    for (state, trunk, edge) in [
        (None, Some("stp"), true),
        (Some(ACC1_STP), Some("out"), true),
        (Some(blocked.as_str()), None, true),
        (Some(edge_blocked.as_str()), Some("out"), false),
    ] {
        let t = twin_of(campus_plus(
            &config,
            &state
                .into_iter()
                .map(|s| ("spanning_tree", s))
                .collect::<Vec<_>>(),
        ));
        for vlan in [10, 20, 99] {
            let targets = flood_targets(&t, vlan);
            assert_eq!(
                targets.get("Port-channel1").cloned(),
                trunk.map(|s| format!("acc1/port/Port-channel1/{s}")),
                "{vlan} {targets:?}"
            );
            assert_eq!(
                targets.contains_key("GigabitEthernet1/0/2"),
                edge && vlan == 10,
                "{vlan} {targets:?}"
            );
        }
    }
}

/// The config and the spanning tree section of acc1 with the trunk
/// GigabitEthernet1/0/20 of the VLANs 10, 20 and 100, which does not forward
/// in each of them.
fn second_trunk() -> (Vec<u8>, String) {
    let config = String::from_utf8(acc1_clean()).unwrap().replace(
        "interface GigabitEthernet1/0/3\n",
        "interface GigabitEthernet1/0/20\n switchport trunk allowed vlan 10,20,100\n switchport mode trunk\n!\ninterface GigabitEthernet1/0/3\n",
    );
    let row = "Gi1/0/20            Altn BLK 4         128.20   P2p\n";
    let po1 = "Po1                 Root FWD 3         128.25   P2p\n";
    let stp = format!(
        "{}\nVLAN0100\n  Spanning tree enabled protocol rstp\nInterface           Role Sts Cost      Prio.Nbr Type\n------------------- ---- --- --------- -------- --------------------------------\n{row}",
        ACC1_STP.replace(po1, &format!("{po1}{row}"))
    );
    (config.into_bytes(), stp)
}

/// The campus with the second trunk of acc1 and the layers `layers`.
fn ring(layers: &[&str]) -> Estate {
    ring_with_mac_row(layers, "")
}

fn ring_with_mac_row(layers: &[&str], row: &str) -> Estate {
    let (config, stp) = second_trunk();
    // The MAC table has no row of the host, so the twin places no endpoint.
    let macs = ACC1_MAC_TABLE.replace("  10    0000.5e00.53b0    DYNAMIC     Gi1/0/2\n", row);
    let inputs = vec![
        xe(
            "acc1",
            &config,
            acc1_sections(&[("mac_table", &macs), ("spanning_tree", &stp)]),
        ),
        dist1(),
    ];
    let layers: Vec<Layer> = layers.iter().map(|t| Layer::parse(t).unwrap()).collect();
    assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers)
        .expect("the scenario builds")
}

/// The flood copies of a frame of the host on GigabitEthernet1/0/2 of acc1
/// to a MAC that the MAC table does not have: the port, the verdict, the
/// reason of the last step and the files of its provenance.
fn flood_copies(e: Estate) -> BTreeMap<String, (VerdictKind, String, Vec<String>)> {
    flood_copies_to(e, "00:00:5e:00:53:99")
}

fn flood_copies_to(e: Estate, dst: &str) -> BTreeMap<String, (VerdictKind, String, Vec<String>)> {
    let t = with_host_to(e, dst);
    let a = query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    );
    let mut out = BTreeMap::new();
    let mut ordinals = BTreeSet::new();
    let mut count = None;
    for b in a.branches() {
        let copy = b
            .steps
            .iter()
            .find(|s| s.function.to_string() == "acc1/flood")
            .expect("a flood step");
        let port = copy
            .reason
            .detail
            .strip_prefix("flood copy to port ")
            .and_then(|r| r.split(',').next())
            .expect("a port");
        let last = b.steps.last().unwrap();
        let data = copy.flood_copy.as_ref().unwrap();
        assert_eq!(data.port.as_str(), port);
        assert!(copy.reason.detail.contains("bridge domain acc1/vlan10"));
        assert_eq!(copy.output, copy.input);
        assert!(matches!(copy.outcome, Outcome::Forward(_)));
        assert!(ordinals.insert(data.index), "duplicate raw copy {data:?}");
        assert_eq!(*count.get_or_insert(data.count), data.count);
        assert!(data.index < data.count);
        if port == "GigabitEthernet1/0/20" {
            assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
            assert!(
                last.provenance
                    .iter()
                    .any(|span| span.file.as_ref() == "acc1/spanning_tree"),
                "{last:?}"
            );
            assert!(
                last.provenance
                    .iter()
                    .any(|span| span.file.starts_with("layer ")),
                "{last:?}"
            );
        }
        let previous = out.insert(
            port.to_string(),
            (
                b.verdict.kind(),
                last.reason.detail.clone(),
                last.provenance.iter().map(|p| p.file.to_string()).collect(),
            ),
        );
        assert!(previous.is_none(), "duplicate {port} {out:?}");
    }
    assert_eq!(Some(out.len()), count.map(|n| n as usize));
    out
}

#[test]
fn a_link_down_layer_makes_a_blocked_port_unknown_in_the_vlans_of_the_downed_port() {
    let trunk = "GigabitEthernet1/0/20";
    // In the base, the trunk gets no copy.
    let base = flood_copies(ring(&[]));
    assert!(!base.contains_key(trunk), "{base:#?}");
    // Port-channel1 has the VLANs 10, 20 and 99. The trunk blocks in the
    // VLANs 10, 20 and 100.
    let down = flood_copies(ring(&["link-down acc1:Port-channel1"]));
    let (verdict, reason, files) = &down[trunk];
    assert_eq!(*verdict, VerdictKind::Unknown);
    assert!(
        reason.contains(&format!("{trunk}: {STP_AFTER_LINK_DOWN} in VLAN 10, 20,")),
        "{reason}"
    );
    let files: BTreeSet<&str> = files.iter().map(String::as_str).collect();
    assert_eq!(
        files,
        BTreeSet::from([
            "acc1/spanning_tree",
            "layer 1: link-down acc1:Port-channel1"
        ])
    );
    // The ports that forward keep their copies.
    for port in ["GigabitEthernet1/0/1", "svi/Vlan10"] {
        assert_eq!(down[port], base[port], "{port}");
    }
    // The logical link survives the first member loss. Losing both
    // members changes the tree in the same VLANs as losing the channel.
    let members = [
        "link-down acc1:GigabitEthernet1/0/47",
        "link-down acc1:GigabitEthernet1/0/48",
    ];
    let surviving = flood_copies(ring(&members[..1]));
    assert!(!surviving.contains_key(trunk), "{surviving:#?}");
    assert_eq!(flood_copies(ring(&members))[trunk].1, *reason);
    // An edge port is not a port toward another bridge.
    let edge = flood_copies(ring(&["link-down acc1:GigabitEthernet1/0/1"]));
    assert!(!edge.contains_key(trunk), "{edge:#?}");
    // A routed port has no VLAN.
    let routed = flood_copies(ring(&["link-down acc1:GigabitEthernet0/0"]));
    assert_eq!(routed, base);

    for (layers, invalidated) in [
        (&[][..], false),
        (&members[..1], false),
        (&members[..], true),
        (&["link-down acc1:Port-channel1"][..], true),
        (&["link-down acc1:GigabitEthernet1/0/1"][..], false),
    ] {
        let t = twin_of(ring(layers));
        for vlan in [10, 20, 100] {
            let targets = flood_targets(&t, vlan);
            assert_eq!(
                targets.contains_key(trunk),
                invalidated && vlan != 100,
                "{layers:?} {vlan} {targets:?}"
            );
        }
    }
}

/// The switches can share VLANs 10, 20 and 100 over a separate trunk.
/// GigabitEthernet1/0/20 stays blocked on acc1 in the base.
fn access_pair(linked: bool) -> Vec<Input> {
    let (config, stp) = second_trunk();
    let macs = ACC1_MAC_TABLE.replace("  10    0000.5e00.53b0    DYNAMIC     Gi1/0/2\n", "");
    let uplink = "interface GigabitEthernet1/0/21\n switchport trunk allowed vlan 10,20,100\n switchport mode trunk\n!\n";
    let config = String::from_utf8(config).unwrap().replace(
        "interface GigabitEthernet1/0/20\n",
        &format!("{uplink}interface GigabitEthernet1/0/20\n"),
    );
    let peer = format!("hostname acc2\nvtp mode transparent\nvlan 10,20,100\n!\n{uplink}");
    let row = "Gi1/0/21            Desg FWD 4         128.21   P2p\n";
    let blocked = "Gi1/0/20            Altn BLK 4         128.20   P2p\n";
    let tree = stp.replace(blocked, &format!("{blocked}{row}"));
    let mut sections = acc1_sections(&[("mac_table", &macs), ("spanning_tree", &tree)]);
    if linked {
        let lldp = include_str!("../fixtures/iosxe/switch-lldp.txt").replace(
            "Total entries displayed: 2",
            "------------------------------------------------
Local Intf: Gi1/0/21
Chassis id: 0000.5e00.53a2
Port id: Gi1/0/21
System Name: acc2

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 108 seconds
System Capabilities: B,R
Enabled Capabilities: B

Total entries displayed: 3",
        );
        sections.insert("lldp".into(), (lldp.into_bytes(), "acc1/lldp".into()));
    }
    let peer_tree = [10, 20, 100].map(|v| format!(
        "VLAN{v:04}\n  Spanning tree enabled protocol rstp\nInterface           Role Sts Cost      Prio.Nbr Type\n------------------- ---- --- --------- -------- --------------------------------\n{row}"
    )).join("\n");
    vec![
        xe("acc1", config.as_bytes(), sections),
        xe(
            "acc2",
            peer.as_bytes(),
            text_sections("acc2", &[("spanning_tree", &peer_tree)]),
        ),
        dist1(),
    ]
}

#[test]
fn a_device_down_layer_has_the_vlans_of_the_ports_of_the_device_and_of_the_far_ends() {
    let trunk = "GigabitEthernet1/0/20";
    // The far end of the link of dist1 is Port-channel1 of acc1.
    let far = flood_copies(ring(&["device-down dist1"]));
    assert!(
        far[trunk]
            .1
            .contains(&format!("{STP_AFTER_LINK_DOWN} in VLAN 10, 20,")),
        "{}",
        far[trunk].1
    );
    // A shared VLAN number alone does not connect the two switches.
    let layers = [Layer::parse("device-down acc2").unwrap()];
    let down = |linked| {
        flood_copies(
            assemble_scenario(
                access_pair(linked),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers,
            )
            .expect("the scenario builds"),
        )
    };
    assert_eq!(far[trunk].0, VerdictKind::Unknown);
    assert!(far[trunk].2.iter().any(|s| s.contains("device-down dist1")));
    let isolated = down(false);
    assert!(!isolated.contains_key(trunk), "{isolated:#?}");
    let own = down(true);
    assert!(
        own[trunk]
            .1
            .contains(&format!("{STP_AFTER_LINK_DOWN} in VLAN 10, 20, 100,")),
        "{}",
        own[trunk].1
    );

    assert_eq!(own[trunk].0, VerdictKind::Unknown);
    assert!(own[trunk].2.iter().any(|s| s.contains("device-down acc2")));
}

#[test]
fn a_source_layer_of_the_layer_2_topology_makes_a_blocked_port_unknown_in_each_vlan() {
    let (config, stp) = second_trunk();
    let macs = ACC1_MAC_TABLE.replace("  10    0000.5e00.53b0    DYNAMIC     Gi1/0/2\n", "");
    let inputs = vec![
        xe(
            "acc1",
            &config,
            acc1_sections(&[("mac_table", &macs), ("spanning_tree", &stp)]),
        ),
        dist1(),
    ];
    let layer = Layer::Source(SourcePatch::MergeSnippet {
        device: "acc1".into(),
        section: "config".into(),
        text: "interface GigabitEthernet1/0/1\n shutdown\n".into(),
    });
    let t = twin_of(
        assemble_scenario(
            inputs.clone(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            std::slice::from_ref(&layer),
        )
        .unwrap(),
    );
    for vlan in [10, 20, 100] {
        let targets = flood_targets(&t, vlan);
        assert!(
            targets["GigabitEthernet1/0/20"].contains("stp"),
            "{vlan} {targets:?}"
        );
    }
    let e = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[layer])
        .expect("the scenario builds");
    let copies = flood_copies(e);
    let (verdict, reason, _) = &copies["GigabitEthernet1/0/20"];
    assert_eq!(*verdict, VerdictKind::Unknown);
    assert!(
        reason.contains(&format!(
            "{} in VLAN 10, 20, 100,",
            rsim_ingest::scenario::STP_AFTER_TOPOLOGY_CHANGE
        )),
        "{reason}"
    );
}

#[test]
fn the_build_on_a_held_base_lowers_again_a_switch_whose_spanning_tree_a_layer_changes() {
    let inputs = access_pair(true);
    let layers = [Layer::parse("device-down acc2").unwrap()];
    let (_, reused) = delta::held_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers)
        .expect("the scenario builds");
    let reused = reused.expect("the twin of the snapshot builds");
    assert!(!reused.lowered.contains("acc1"), "{reused:?}");
    // The channel loss reaches acc2 only through the shared trunk.
    let layers = [Layer::parse("link-down acc1:Port-channel1").unwrap()];
    for linked in [false, true] {
        let (_, reused) = delta::held_scenario(
            access_pair(linked),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers,
        )
        .expect("the scenario builds");
        let reused = reused.expect("the twin of the snapshot builds");
        assert!(reused.parsed.contains("acc2"), "{reused:?}");
        assert_eq!(reused.lowered.contains("acc2"), !linked, "{reused:?}");
    }
}

#[test]
fn losing_the_last_port_of_vlan_99_withdraws_the_route_to_the_gateway() {
    let t = with_host(ring(&["link-down acc1:Port-channel1"]));
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(
        says(&steps, "acc1/route no route in VRF default"),
        "{steps:#?}"
    );
    assert!(!has(&steps, "acc1/svi/Vlan99/in"), "{steps:#?}");
}

#[test]
fn a_disabled_channel_flushes_a_learned_destination_but_keeps_a_static_binding() {
    let down = ["link-down acc1:Port-channel1"];
    let learned = "  10    0000.5e00.53a8    DYNAMIC     Po1\n";
    let dst = "00:00:5e:00:53:a8";
    let copies = flood_copies_to(ring_with_mac_row(&down, learned), dst);
    assert_eq!(copies, flood_copies_to(ring(&down), dst));
    assert_eq!(copies.len(), 3, "{copies:#?}");
    for port in [
        "GigabitEthernet1/0/1",
        "svi/Vlan10",
        "GigabitEthernet1/0/20",
    ] {
        assert!(copies.contains_key(port), "{copies:#?}");
    }
    assert!(
        copies["GigabitEthernet1/0/20"]
            .1
            .contains(STP_AFTER_LINK_DOWN)
    );
    let e = ring_with_mac_row(&down, &learned.replace("DYNAMIC", "STATIC "));
    let t = with_host_to(e, dst);
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(
        has(&steps, "acc1/mac-static-down/Port-channel1"),
        "{steps:#?}"
    );
    let t = with_host_to(ring_with_mac_row(&[], learned), dst);
    let restored = show(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert!(
        restored
            .iter()
            .all(|(_, steps)| has(steps, "acc1/port/Port-channel1/out")),
        "{restored:#?}"
    );
    assert!(!restored.is_empty());

    assert_eq!(restored.len(), 1, "{restored:?}");
    assert!(!has(&restored[0].1, "acc1/flood"));
}

#[test]
fn a_port_with_no_known_state_in_a_vlan_of_the_flood_is_unknown() {
    let config = acc1_clean();
    // No tree of VLAN 99: the copy of the trunk in VLAN 99 is unknown, and
    // the copies in VLANs 10 and 20 go to the egress.
    let no_99 = &ACC1_STP[..ACC1_STP.find("\nVLAN0099").unwrap()];
    let (next, _, stp) = flood_of(&config, &[("spanning_tree", no_99)]);
    assert!(contains(&next, "acc1/port/Port-channel1/stp"), "{next:?}");
    assert!(contains(&next, "acc1/port/Port-channel1/out"), "{next:?}");
    assert!(
        stp.contains("Port-channel1: spanning tree state not known in VLAN 99"),
        "{stp}"
    );
    // A state word that is not known.
    let odd = ACC1_STP.replace(
        "Po1                 Root FWD",
        "Po1                 Root XYZ",
    );
    let (next, _, stp) = flood_of(&config, &[("spanning_tree", &odd)]);
    assert!(contains(&next, "acc1/port/Port-channel1/stp"), "{next:?}");
    assert!(stp.contains("not known in VLAN 10, 20, 99"), "{stp}");
    // An MST instance, which the section does not map to VLANs.
    let mst = "\nMST0\n  Spanning tree enabled protocol mstp\nInterface           Role Sts Cost      Prio.Nbr Type\n------------------- ---- --- --------- -------- --------------------------------\nPo1                 Root FWD 3         128.25   P2p\n";
    let (next, notes, _) = flood_of(&config, &[("spanning_tree", mst)]);
    assert!(contains(&next, "acc1/port/Port-channel1/stp"), "{next:?}");
    assert!(
        notes
            .iter()
            .any(|n| n.starts_with("section spanning_tree not read")),
        "{notes:#?}"
    );

    for (state, unknown) in [
        (no_99, &[99][..]),
        (odd.as_str(), &[10, 20, 99][..]),
        (mst, &[10, 20, 99][..]),
    ] {
        let t = twin_of(campus_plus(&config, &[("spanning_tree", state)]));
        for vlan in [10, 20, 99] {
            let next = flood_targets(&t, vlan);
            let id = if unknown.contains(&vlan) {
                "stp"
            } else {
                "out"
            };
            assert_eq!(
                next["Port-channel1"],
                format!("acc1/port/Port-channel1/{id}"),
                "{state} {vlan}"
            );
        }
    }
}

#[test]
fn show_vlan_brief_gives_the_vlans_of_a_switch_with_no_vtp_mode_line() {
    let config = String::from_utf8(acc1_clean())
        .unwrap()
        .replace("vtp mode transparent\n", "");
    let transparent = acc1_clean();
    let suspended = ACC1_VLANS.replace(
        "20   VOICE                            active",
        "20   VOICE                            suspended",
    );
    let status = "VLAN 20: status suspended in show vlan brief";
    for cfg in [config.as_bytes(), transparent.as_slice()] {
        for (inventory, unavailable) in [(ACC1_VLANS, false), (suspended.as_str(), true)] {
            let sum = summary_of("acc1", cfg, &acc1_sections(&[("vlans", inventory)]));
            assert_eq!(sum.ports.len(), 3);
            assert!(sum.ports.values().all(Option::is_some), "{:?}", sum.ports);
            let trunk = sum.ports["Port-channel1"].as_ref().unwrap();
            assert_eq!(trunk.native, None);
            assert_eq!(trunk.tagged, BTreeSet::from([10, 20, 99]));
            assert_eq!(
                sum.ports["GigabitEthernet1/0/2"].as_ref().unwrap().native,
                Some(10)
            );

            let e = campus_plus(cfg, &[("vlans", inventory)]);
            let notice = format!("{status}, forwarding in this VLAN unknown");
            let notes = e.notes.get("acc1");
            assert_eq!(
                notes
                    .into_iter()
                    .flatten()
                    .filter(|n| *n == &notice)
                    .count(),
                usize::from(unavailable),
                "{notes:?}"
            );
            // Both VLANs of this path remain active. Only the local control
            // plane policer prevents a definitive answer for the switch IP.
            let (verdict, steps) = only(&query(
                &twin_of(e),
                "dist1",
                "Port-channel1.99",
                "198.51.100.50",
                "192.0.2.1",
            ));
            assert_eq!(verdict, VerdictKind::Unknown, "{steps:?}");
            assert!(has(&steps, "acc1/port/Port-channel1/in"), "{steps:?}");
            assert_eq!(
                steps.last().map(String::as_str),
                Some(
                    "acc1/local/policer policer acc1:control-plane:system-cpp-policy not evaluated"
                ),
                "{steps:?}"
            );

            // Exercise the data plane with the MAC table and a forwarding
            // tree. Switching VLAN 20 off must spare the other two VLANs.
            let t = twin_of(campus_plus(
                cfg,
                &[
                    ("vlans", inventory),
                    ("mac_table", ACC1_MAC_TABLE),
                    ("spanning_tree", ACC1_STP),
                ],
            ));
            let (verdict, steps) = only(&query(
                &t,
                "dist1",
                "Port-channel1.99",
                "198.51.100.50",
                "192.0.2.50",
            ));
            assert_eq!(verdict, VerdictKind::Deliver, "{steps:?}");
            for step in [
                "acc1/port/Port-channel1/in",
                "acc1/out/Vlan10",
                "acc1/port/GigabitEthernet1/0/2/out",
            ] {
                assert!(has(&steps, step), "{steps:?}");
            }

            for vlan in [10, 20, 99] {
                let input = tagged_frames(&t, Some(vlan), None);
                let rows = apply(&t, "acc1/port/Port-channel1/tags", &input, None);
                let [tagged] = rows.as_slice() else {
                    panic!("{vlan} {rows:?}")
                };
                assert_eq!(
                    tagged.ctx.bridge_domain,
                    Attr::Known(BridgeDomainId::new(format!("acc1/vlan{vlan}")))
                );
                let flood = flood_targets(&t, vlan);
                if unavailable && vlan == 20 {
                    assert_eq!(
                        tagged.outcome,
                        Outcome::Forward(FunctionId::new("acc1/port/Port-channel1/stp-in"))
                    );
                    assert_eq!(flood["Port-channel1"], "acc1/port/Port-channel1/stp-out");
                    for direction in ["in", "out"] {
                        let gate = format!("acc1/port/Port-channel1/stp-{direction}");
                        let rows = apply(&t, &gate, &tagged.packets, Some(vlan));
                        let [stop] = rows.as_slice() else {
                            panic!("{direction} {rows:?}")
                        };
                        assert_eq!(stop.outcome, Outcome::Unknown);
                        assert_eq!(stop.reason.code, rsim_core::ReasonCode::IncompleteTable);
                        assert_eq!(stop.reason.detail, format!("Port-channel1: {status}"));
                        assert!(
                            stop.spans
                                .iter()
                                .any(|span| span.file.as_ref() == "acc1/vlans"
                                    && span.first_line <= 6
                                    && span.last_line >= 6),
                            "{:?}",
                            stop.spans
                        );
                    }
                } else {
                    assert_eq!(
                        tagged.outcome,
                        Outcome::Forward(FunctionId::new("acc1/mac"))
                    );
                    assert_eq!(flood["Port-channel1"], "acc1/port/Port-channel1/out");
                }
            }
        }
    }

    // A trunk dedicated to the suspended VLAN has no usable membership.
    // The access ports remain known in the same transparent-mode snapshot.
    let voice_only = String::from_utf8(transparent).unwrap().replace(
        "switchport trunk allowed vlan 10,20,99",
        "switchport trunk allowed vlan 20",
    );
    let sum = summary_of(
        "acc1",
        voice_only.as_bytes(),
        &acc1_sections(&[("vlans", &suspended)]),
    );
    assert!(sum.ports["Port-channel1"].is_none(), "{:?}", sum.ports);
    assert!(
        sum.ports["GigabitEthernet1/0/2"].is_some(),
        "{:?}",
        sum.ports
    );
}

/// `show standby` of the group 1 of Vlan10 of acc1 in the state `state`,
/// with the active router `active` and the virtual MAC `vmac`.
fn standby(state: &str, active: &str, vmac: &str) -> String {
    format!(
        "Vlan10 - Group 1
  State is {state}
    2 state changes, last state change 1w2d
  Virtual IP address is 192.0.2.126
  Active virtual MAC address is {vmac} (MAC In Use)
    Local virtual MAC address is {vmac} (v1 default)
  Hello time 3 sec, hold time 10 sec
    Next hello sent in 1.264 secs
  Preemption enabled
  Active router is {active}
  Standby router is 192.0.2.2, priority 100 (expires in 9.808 sec)
  Priority 110 (configured 110)
  Group name is \"hsrp-Vl10-1\" (default)
"
    )
}

/// acc1 with the HSRP group 1 of Vlan10 and no `mac-address` line.
fn acc1_group_config() -> Vec<u8> {
    String::from_utf8(acc1_clean())
        .unwrap()
        .replace(
            " ip address 192.0.2.1 255.255.255.128\n",
            " ip address 192.0.2.1 255.255.255.128\n standby 1 ip 192.0.2.126\n",
        )
        .into_bytes()
}

#[test]
fn show_standby_gives_the_virtual_mac_of_the_active_group() {
    let text = standby("Active", "local", "0000.5e00.53a9");
    let e = campus_plus(&acc1_group_config(), &[("hsrp_detail", &text)]);
    assert!(
        !e.notes["acc1"].iter().any(|n| n.contains("HSRP group 1")),
        "{:#?}",
        e.notes["acc1"]
    );
    let t = twin_of(e);
    let (verdict, steps) = only(&query(
        &t,
        "dist1",
        "Port-channel1.99",
        "198.51.100.50",
        "192.0.2.126",
    ));
    // The control plane policy of acc1 makes the packet to acc1 unknown.
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "acc1/local/policer"), "{steps:#?}");
    // With the brief form only, the virtual MAC is not known.
    let brief = "Interface   Grp  Pri P State   Active          Standby         Virtual IP
Vl10        1    110 P Active  local           192.0.2.2       192.0.2.126
";
    let e = campus_plus(&acc1_group_config(), &[("hsrp", brief)]);
    assert!(
        e.notes["acc1"].iter().any(|n| n
            == "Vlan10: HSRP group 1: no mac-address line, none in show standby brief, virtual MAC not known"),
        "{:#?}",
        e.notes["acc1"]
    );

    let brief_only = with_host_to(e, "00:00:5e:00:53:a9");
    assert_gateway(&brief_only, false);
    let detailed = with_host_to(
        campus_plus(&acc1_group_config(), &[("hsrp_detail", &text)]),
        "00:00:5e:00:53:a9",
    );
    assert_gateway(&detailed, true);
}

#[test]
fn a_contradiction_of_show_standby_makes_the_group_unknown() {
    for (text, why) in [
        (
            standby(
                "Active",
                "192.0.2.2, priority 120 (expires in 8.000 sec)",
                "0000.5e00.53a9",
            ),
            "state Active and another active router in show standby",
        ),
        (
            standby("Standby", "local", "0000.5e00.53a9"),
            "state Standby and the router itself as the active router in show standby",
        ),
    ] {
        let e = campus_plus(&acc1_group_config(), &[("hsrp_detail", &text)]);
        let note = format!("Vlan10: HSRP group 1: {why}, virtual address and MAC unknown");
        assert!(e.notes["acc1"].contains(&note), "{:#?}", e.notes["acc1"]);
        let t = with_host_to(e, "00:00:5e:00:53:a9");
        assert_gateway(&t, false);
        let (kind, via) = only(&virtual_address(&t));
        assert_eq!(kind, VerdictKind::Unknown, "{via:?}");
        assert!(!has(&via, "acc1/local/policer"), "{via:?}");
    }
    let config = String::from_utf8(acc1_group_config()).unwrap().replace(
        " standby 1 ip 192.0.2.126\n",
        " standby 1 ip 192.0.2.126\n standby 1 mac-address 0000.5e00.53aa\n",
    );
    let text = standby("Active", "local", "0000.5e00.53a9");
    let e = campus_plus(config.as_bytes(), &[("hsrp_detail", &text)]);
    assert!(
        e.notes["acc1"].iter().any(|n| n.starts_with(
            "Vlan10: HSRP group 1: virtual MAC 00:00:5e:00:53:a9 in show standby, 00:00:5e:00:53:aa in the config"
        )),
        "{:#?}",
        e.notes["acc1"]
    );

    let fixed = config.replace("0000.5e00.53aa", "0000.5e00.53a9");
    let t = with_host_to(
        campus_plus(fixed.as_bytes(), &[("hsrp_detail", &text)]),
        "00:00:5e:00:53:a9",
    );
    assert_gateway(&t, true);
    assert!(has(&only(&virtual_address(&t)).1, "acc1/local/policer"));
}

#[test]
fn a_standby_group_with_no_virtual_mac_gives_its_vlan_no_gateway() {
    let brief = "Interface   Grp  Pri P State   Active          Standby         Virtual IP
Vl10        1    90  P Standby 192.0.2.2       local           192.0.2.126
";
    let sum = summary_of(
        "acc1",
        &acc1_group_config(),
        &acc1_sections(&[("hsrp", brief)]),
    );
    let info = &sum.vlans[&10];
    assert!(!info.hosts.entries().is_empty(), "{info:?}");
    assert!(info.gateway.is_none(), "{:?}", info.gateway);
}

#[test]
fn show_vrrp_gives_the_virtual_mac_of_the_master() {
    let text = "GigabitEthernet0/0/1.200 - Group 10
  State is Master
  Virtual IP address is 192.0.2.130
  Virtual MAC address is 0000.5e00.53aa
  Advertisement interval is 1.000 sec
  Preemption enabled
  Priority is 120
  Master Router is 192.0.2.129 (local), priority is 120
  Master Advertisement interval is 1.000 sec
  Master Down interval is 3.531 sec
";
    let e = routers_with(|s: &mut Sections| {
        s.insert(
            "vrrp_detail".into(),
            (text.as_bytes().to_vec(), "edge1/vrrp_detail".into()),
        );
    });
    assert!(
        !e.notes["edge1"].iter().any(|n| n.contains("VRRP group 10")),
        "{:#?}",
        e.notes["edge1"]
    );
    let t = twin_of(e);
    let (verdict, steps) = only(&query(
        &t,
        "edge1",
        "GigabitEthernet0/0/7",
        "198.51.100.40",
        "192.0.2.130",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    // The frames of the trunk pass the hand-off; the unknown part is the
    // zone-member line of the sub-interface.
    let (_, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.100",
        "192.0.2.20",
        "192.0.2.3",
    ));
    assert!(
        !says(&steps, "VRRP group 10 of GigabitEthernet0/0/1.200"),
        "{steps:#?}"
    );
    assert!(
        has(&steps, "edge1/in/GigabitEthernet0/0/1.100"),
        "{steps:#?}"
    );
}

#[test]
fn a_trunk_with_no_allowed_list_carries_the_vlans_of_show_vlan_brief_without_the_reserved_ones() {
    let config = String::from_utf8(acc1_clean())
        .unwrap()
        .replace("vtp mode transparent\n", "")
        .replacen(" switchport trunk allowed vlan 10,20,99\n", "", 1);
    let sum = summary_of(
        "acc1",
        config.as_bytes(),
        &acc1_sections(&[("vlans", ACC1_VLANS)]),
    );
    // The VLANs of the section and of the `vlan` lines, with no reserved
    // VLAN 1002.
    assert_eq!(
        sum.ports["Port-channel1"]
            .as_ref()
            .map(|p| p.tagged.clone()),
        Some(BTreeSet::from([10, 20, 99, 100, 200])),
        "{:?}",
        sum.ports
    );
}

#[test]
fn a_show_vrrp_that_the_template_cannot_read_leaves_the_brief_form_to_decide() {
    let v3 = "GigabitEthernet0/0/1.200 - Group 10 - Address-Family IPv4
  State is BACKUP
  State duration 1 hours 2 mins 3.456 secs
  Virtual IP address is 192.0.2.130
  Virtual MAC address is 0000.5E00.53AA
  Advertise time 1000 msec
  Preemption enabled
  Priority is 120
  Master Router is 192.0.2.131, priority is 130
  Master Advertisement interval is 1000 msec (expires in 456 msec)
  Master Down interval is unknown
  FLAGS: 0/1
";
    let e = routers_with(|s: &mut Sections| {
        s.insert(
            "vrrp_detail".into(),
            (v3.as_bytes().to_vec(), "edge1/vrrp_detail".into()),
        );
    });
    assert!(
        e.notes["edge1"]
            .iter()
            .any(|n| n.starts_with("section vrrp_detail not read")),
        "{:#?}",
        e.notes["edge1"]
    );
    let to_vip = |t: &Twin| {
        show(&query(
            t,
            "edge1",
            "GigabitEthernet0/0/7",
            "198.51.100.40",
            "192.0.2.130",
        ))
    };
    let backup = to_vip(&twin_of(e));
    assert_eq!(backup, to_vip(&twin_of(routers())));
    assert_eq!(backup.len(), 1);
    assert_eq!(backup[0].0, VerdictKind::Unknown);
    assert!(says(&backup[0].1, "route 0.0.0.0/0 in VRF BLUE"));
    let master = routers_with(|s| {
        s.insert(
            "vrrp_detail".into(),
            (v3.as_bytes().to_vec(), "edge1/vrrp_detail".into()),
        );
        replace("vrrp", "Y  Backup  192.0.2.131 ", "Y  Master  192.0.2.129 ")(s)
    });
    let master = to_vip(&twin_of(master));
    assert_eq!(master.len(), 1);
    assert_eq!(master[0].0, VerdictKind::Deliver, "{master:?}");
}

#[test]
fn the_mtu_of_show_interfaces_is_the_layer_3_mtu() {
    let e = routers();
    let mtu = |device: &str, interface: &str| {
        e.mtu
            .get(&(device.to_string(), interface.to_string()))
            .map(|m| m.bytes)
    };
    assert_eq!(mtu("edge1", "GigabitEthernet0/0/0"), Some(1500));
    assert_eq!(mtu("edge1", "GigabitEthernet0/0/1.100"), Some(1500));
    assert_eq!(mtu("edge1", "Loopback0"), None, "encapsulation LOOPBACK");
    assert_eq!(mtu("pe1", "Bundle-Ether10"), Some(9202), "9216 less 14");
    assert_eq!(mtu("pe1", "Bundle-Ether20"), Some(1500), "1514 less 14");
    assert_eq!(mtu("pe1", "Bundle-Ether20.100"), Some(1500), "1518 less 18");
    assert_eq!(mtu("pe1", "GigabitEthernet0/0/0/3"), Some(1500));
    assert_eq!(mtu("pe1", "Loopback0"), None, "encapsulation Loopback");
    let m = &e.mtu[&("pe1".to_string(), "Bundle-Ether20.100".to_string())];
    assert_eq!(&*m.span.file, "pe1/interfaces");
    assert!(
        m.span.first_line <= 27 && 27 <= m.span.last_line,
        "{:?}",
        m.span
    );
}

#[test]
fn the_egress_of_an_interface_has_the_layer_3_mtu_of_the_interface() {
    let t = twin_of(routers());
    let mtu = |device: &str, interface: &str| {
        t.functions()
            .find_map(|f| {
                let any: &dyn std::any::Any = f.as_ref();
                let e = any.downcast_ref::<rsim_functions::Egress>()?;
                (e.meta.device.as_str() == device && e.interface.as_str() == interface)
                    .then_some(e.mtu)
            })
            .unwrap_or_else(|| panic!("no egress {device}:{interface}"))
    };
    assert_eq!(mtu("pe1", "Bundle-Ether10"), Some(9202));
    assert_eq!(mtu("pe1", "Bundle-Ether20.100"), Some(1500));
    assert_eq!(mtu("edge1", "GigabitEthernet0/0/0"), Some(1500));
}

#[test]
fn a_frame_to_a_mac_of_no_router_is_unknown_on_a_port_with_glbp() {
    let standby = replace(
        "hsrp",
        "100   Active  local           192.0.2.4",
        "100   Standby 192.0.2.4       local    ",
    );
    let text = String::from_utf8(EDGE1.to_vec()).unwrap();
    let from = " description RED users\n";
    assert!(text.contains(from));
    let config = text.replacen(from, &format!("{from} glbp 1 ip 192.0.2.5\n"), 1);
    let mut sections = fixtures("edge1", "");
    standby(&mut sections);
    let estate = assemble(vec![xe("edge1", config.as_bytes(), sections), pe1(), pe3()]);
    assert!(
        estate.notes["edge1"].iter().any(|note| note
            .contains("GigabitEthernet0/0/1.100: options not lowered: glbp 1 ip 192.0.2.5")),
        "{:?}",
        estate.notes["edge1"]
    );
    let t = twin_of(estate);
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.100",
        "192.0.2.20",
        "192.0.2.3",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        says(
            &steps,
            "GigabitEthernet0/0/1.100: virtual MAC ownership not known"
        ),
        "{steps:#?}"
    );

    assert!(
        says(&steps, "GLBP group of GigabitEthernet0/0/1.100"),
        "{steps:?}"
    );
}

#[test]
fn an_ipv6_traffic_filter_makes_its_switch_port_unknown() {
    let config = String::from_utf8(acc1_clean()).unwrap().replace(
        "interface GigabitEthernet1/0/2\n switchport access vlan 10\n switchport mode access\n",
        "interface GigabitEthernet1/0/2\n switchport access vlan 10\n switchport mode access\n ipv6 traffic-filter V6IN in\n",
    );
    let t = with_host(campus_with(config.as_bytes()));
    let (verdict, steps) = only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        says(&steps, "layer 3 option on a switch port not lowered"),
        "{steps:#?}"
    );
}

/// The notes of the lowering of acc1 with the section `bundle_members`
/// `text`.
fn acc1_notes_with_bundles(text: &str) -> Vec<String> {
    let mut sections = fixtures("acc1", "switch-");
    sections.insert(
        "bundle_members".into(),
        (text.as_bytes().to_vec(), "acc1/bundle_members".into()),
    );
    let doc = iosxe::read_text(ACC1);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let (lowered, _) = iosxe::lower(
        "acc1",
        "acc1/config".into(),
        &iosxe::profile(),
        &cfg,
        &sections,
        &Default::default(),
    );
    lowered.notes
}

#[test]
fn a_proved_member_can_satisfy_the_minimum_despite_an_unread_peer() {
    let head = "Group  Port-channel  Protocol    Ports\n\
------+-------------+-----------+-----------------------------------------------\n";
    for (members, why) in [
        (
            "Gi1/0/47(P)     Gi1/0/48(I)",
            "member state I of Port-channel1 not known",
        ),
        (
            "Gi1/0/47(P*)    Gi1/0/48(P)",
            "member state P* of Port-channel1 not known",
        ),
        (
            "Gi1/0/47(P)     Gi1/0/48(x)",
            "member state x of Port-channel1 not known",
        ),
    ] {
        let text = format!("{head}1      Po1(SU)         LACP      {members}\n");
        let notes = acc1_notes_with_bundles(&text);
        assert!(
            notes.iter().any(|n| n.contains(why)),
            "{members}: {notes:#?}"
        );
        let (verdict, steps) = host_to_router_with_bundles(&text);
        assert_eq!(verdict, VerdictKind::Deliver, "{members}: {steps:#?}");
    }
    let notes = acc1_notes_with_bundles("% Invalid input detected at '^' marker.\n");
    // The failed attempt remains visible. The interface itself
    // reports a working channel before any member failure.
    let want = "section bundle_members not read: the answer is an error";
    assert!(notes.iter().any(|n| n.starts_with(want)), "{notes:#?}");
    let (verdict, steps) = host_to_router_with_bundles("% Invalid input detected at '^' marker.\n");
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
}

/// The verdict and the steps of a packet of the host of [`with_host`] to
/// dist1 across the uplink port channel of acc1, with the section
/// `bundle_members` `text` of acc1.
fn host_to_router_with_bundles(text: &str) -> (VerdictKind, Vec<String>) {
    let mut sections = fixtures("acc1", "switch-");
    sections.insert(
        "bundle_members".into(),
        (text.as_bytes().to_vec(), "acc1/bundle_members".into()),
    );
    let t = with_host(assemble(vec![xe("acc1", &acc1_clean(), sections), dist1()]));
    only(&query(
        &t,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    ))
}

#[test]
fn an_xr_bundle_missing_its_status_uses_its_own_line_and_active_rows() {
    let text = "Bundle-Ether10
  Port                  Device           State        Port ID         B/W, kbps
  --------------------  ---------------  -----------  --------------  ----------
  Gi0/0/0/0             Local            Active       0x8000, 0x0001     1000000
  Gi0/0/0/1             Local            Active       0x8000, 0x0002     1000000
";
    for report in [
        text.to_string(),
        text.replace("Bundle-Ether10\n", "Bundle-Ether10\n  Status: Up\n"),
    ] {
        xr_after_cut(&report, true);
        let t = twin_of(assemble(vec![
            xe("edge1", EDGE1, fixtures("edge1", "")),
            pe1_with_bundles(&report),
            pe3(),
        ]));
        let ask = |dst| only(&query(&t, "pe1", "Bundle-Ether10", "198.51.100.2", dst));
        // The default gateway is .254 (MAC ending in 5332). The far
        // Ethernet endpoint is edge1 Gi0 (.10, MAC ending in 5331).
        let (kind, steps) = ask("192.0.2.10");
        assert!(says(&steps, "via 203.0.113.254"), "{steps:?}");
        assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
        assert!(
            says(&steps, "destination MAC not a MAC of the router"),
            "{steps:?}"
        );
        let (kind, steps) = ask("203.0.113.10");
        assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
        assert!(has(&steps, "edge1/deliver"));
    }
}

fn xr_after_cut(report: &str, known: bool) {
    let mut input = pe1_with_bundles(report);
    let Input::Iosxr { config, .. } = &mut input else {
        unreachable!()
    };
    *config=b"hostname pe1\ninterface Bundle-Ether10\n ipv4 address 198.51.100.1 255.255.255.252\n bundle minimum-active links 1\n!\ninterface GigabitEthernet0/0/0/0\n bundle id 10 mode active\n!\ninterface GigabitEthernet0/0/0/1\n bundle id 10 mode active\n!\ninterface GigabitEthernet0/0/0/3\n ipv4 address 203.0.113.2 255.255.255.0\n!\ninterface Loopback0\n ipv4 address 203.0.113.1 255.255.255.255\n!\n".to_vec();
    let cut = Layer::link_down("pe1:GigabitEthernet0/0/0/0").unwrap();
    let e = assemble_scenario(vec![input], &BTreeMap::new(), &BTreeMap::new(), &[cut]).unwrap();
    if !known {
        assert!(
            e.notes["pe1"].iter().any(
                |note| note.contains("section bundle_members not read: the answer is an error")
            ),
            "{:?}",
            e.notes["pe1"]
        );
    }
    let t = twin_of(e);
    let probe = |dst| query(&t, "pe1", "GigabitEthernet0/0/0/3", "203.0.113.4", dst);
    let owner = probe("198.51.100.1");
    assert_eq!(
        owner.single_summary().unwrap().kind(),
        Some(if known {
            VerdictKind::Deliver
        } else {
            VerdictKind::Unknown
        }),
        "{:?}",
        show(&owner)
    );
    if !known {
        let mut choices = show(&owner).into_iter().map(|(k, _)| k).collect::<Vec<_>>();
        choices.sort();
        assert_eq!(
            choices,
            [VerdictKind::Deliver, VerdictKind::Unknown],
            "{:?}",
            show(&owner)
        );
        for (verdict, steps) in show(&owner) {
            assert!(
                says(
                    &steps,
                    "0 to 1 active members of Bundle-Ether10, 1 required"
                ),
                "{steps:?}"
            );
            if verdict == VerdictKind::Deliver {
                assert!(says(&steps, "Bundle-Ether10 active") && has(&steps, "pe1/deliver"));
            } else {
                assert!(
                    says(&steps, "Bundle-Ether10 inactive")
                        && says(
                            &steps,
                            "gateway of the seeded route not on a connected subnet"
                        )
                );
            }
        }
    }
    assert_eq!(only(&probe("203.0.113.1")).0, VerdictKind::Deliver);
}

/// pe1 of [`pe1`] with the section `bundle_members` `text`.
fn pe1_with_bundles(text: &str) -> Input {
    let Input::Iosxr {
        name,
        config,
        file,
        collected,
        mut sections,
    } = pe1()
    else {
        unreachable!("pe1 is an IOS-XR router")
    };
    sections.insert(
        "bundle_members".into(),
        (text.as_bytes().to_vec(), "pe1/bundle_members".into()),
    );
    Input::Iosxr {
        name,
        config,
        file,
        collected,
        sections,
    }
}

#[test]
fn a_live_routed_bundle_survives_an_unread_member_section() {
    let t = twin_of(assemble(vec![
        xe("edge1", EDGE1, fixtures("edge1", "")),
        pe1_with_bundles("% Invalid input detected at '^' marker.\n"),
        pe3(),
    ]));
    let (verdict, steps) = only(&query(
        &t,
        "pe1",
        "Bundle-Ether10",
        "198.51.100.2",
        "192.0.2.10",
    ));
    // The aggregate line protocol and the selected connected route
    // establish the ingress despite a failed member read. The far end
    // is not the selected .254 gateway.
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(says(&steps, "via 203.0.113.254"), "{steps:#?}");
    assert!(
        says(&steps, "destination MAC not a MAC of the router"),
        "{steps:#?}"
    );
    let (kind, steps) = only(&query(
        &t,
        "pe1",
        "Bundle-Ether10",
        "198.51.100.2",
        "203.0.113.10",
    ));
    assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
    assert!(has(&steps, "edge1/deliver"));

    xr_after_cut("% Invalid input detected at '^' marker.\n", false);
}

#[test]
fn a_member_that_the_etherchannel_summary_does_not_bundle_keeps_its_port_name() {
    let mut sections = fixtures("acc1", "switch-");
    let sum = summary_of("acc1", ACC1, &sections);
    assert_eq!(sum.port("Gi1/0/48"), "Port-channel1");
    sections.insert(
        "bundle_members".into(),
        (
            b"Group  Port-channel  Protocol    Ports\n\
------+-------------+-----------+-----------------------------------------------\n\
1      Po1(SU)         LACP      Gi1/0/47(P)     Gi1/0/48(s)\n"
                .to_vec(),
            "acc1/bundle_members".into(),
        ),
    );
    let doc = iosxe::read_text(ACC1);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let (lowered, sum) = iosxe::lower(
        "acc1",
        "acc1/config".into(),
        &iosxe::profile(),
        &cfg,
        &sections,
        &Default::default(),
    );
    assert_eq!(sum.port("Gi1/0/47"), "Port-channel1");
    assert_eq!(sum.port("Gi1/0/48"), "GigabitEthernet1/0/48");
    let notes: Vec<&String> = lowered
        .notes
        .iter()
        .filter(|n| n.contains("member state"))
        .collect();
    assert_eq!(
        notes,
        ["GigabitEthernet1/0/48: member state s of Port-channel1, not in the port channel"]
    );
}

#[test]
fn the_arp_rows_of_an_untagged_routed_port_have_no_vlan() {
    let sum = summary_of("edge1", EDGE1, &fixtures("edge1", ""));
    let rows: Vec<String> = sum
        .arp
        .iter()
        .filter(|(vlan, ..)| vlan.is_none())
        .map(|(_, ip, m, _)| format!("{ip} {m:?}"))
        .collect();
    assert!(
        rows.contains(&"198.51.100.1 00:00:5e:00:53:01".to_string()),
        "{rows:?}"
    );

    let mut sorted = rows;
    sorted.sort();
    assert_eq!(
        sorted,
        [
            "192.0.2.200 00:00:5e:00:53:c8",
            "192.0.2.220 00:00:5e:00:53:dc",
            "198.51.100.1 00:00:5e:00:53:01",
            "198.51.100.5 00:00:5e:00:53:05"
        ]
    );
    assert_eq!(sum.arp.len(), 4);
    let tagged = summary_of("acc1", &acc1_clean(), &fixtures("acc1", "switch-"));
    let mut rows = tagged
        .arp
        .iter()
        .map(|(vlan, addr, m, _)| (*vlan, *addr, *m))
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| row.1);
    assert_eq!(
        rows,
        [
            (Some(10), ip("192.0.2.50"), mac("00:00:5e:00:53:b0")),
            (Some(99), ip("198.51.100.1"), mac("00:00:5e:00:53:e1"))
        ]
    );
}

#[test]
fn a_port_with_only_an_ipv6_address_is_no_switch_port() {
    let from = "interface GigabitEthernet1/0/47\n description uplink member\n switchport trunk allowed vlan 10,20,99\n switchport mode trunk\n channel-group 1 mode active\n";
    let text = String::from_utf8(acc1_clean()).unwrap();
    assert!(text.contains(from));
    for line in ["ipv6 address 2001:db8:10::1/64", "ipv6 address dhcp"] {
        let text = text.replacen(
            from,
            &format!("interface GigabitEthernet1/0/47\n description uplink member\n {line}\n"),
            1,
        );
        let t = twin_of(campus_with(text.as_bytes()));
        let port = |p: &str| t.function(&FunctionId::new(format!("acc1/port/{p}/in")));
        assert!(port("GigabitEthernet1/0/1").is_some(), "{line}");
        assert!(port("GigabitEthernet1/0/47").is_none(), "{line}");
    }
}

#[test]
fn a_vlan_section_with_no_row_is_not_read() {
    let e = campus_plus(
        &acc1_clean(),
        &[("vlans", "% Invalid input detected at '^' marker.\n")],
    );
    assert!(
        e.notes["acc1"]
            .iter()
            .any(|n| n == "section vlans not read: no VLAN row"),
        "{:#?}",
        e.notes["acc1"]
    );
    let sum = summary_of(
        "acc1",
        &acc1_clean(),
        &acc1_sections(&[("vlans", "% Invalid input detected at '^' marker.\n")]),
    );
    assert!(sum.ports["Port-channel1"].is_some(), "{:?}", sum.ports);

    let clean = summary_of("acc1", &acc1_clean(), &acc1_sections(&[]));
    assert_eq!(sum.ports, clean.ports);
    assert_eq!(
        sum.ports["Port-channel1"].as_ref().unwrap().tagged,
        BTreeSet::from([10, 20, 99])
    );
}

/// The member descriptions and the port channel of each member of a
/// lowered config.
fn members(sum: &Summary, ports: &[&str]) -> Vec<(String, Option<String>, bool)> {
    ports
        .iter()
        .map(|p| {
            (
                p.to_string(),
                sum.channel.get(*p).cloned(),
                sum.descriptions.contains_key(*p),
            )
        })
        .collect()
}

#[test]
fn the_lowering_gives_the_port_channel_and_the_description_of_each_member() {
    let switched = summary_of("acc1", ACC1, &fixtures("acc1", "switch-"));
    let m = members(
        &switched,
        &["GigabitEthernet1/0/47", "GigabitEthernet1/0/48"],
    );
    assert!(
        m.iter()
            .all(|(_, c, d)| c.as_deref() == Some("Port-channel1") && *d),
        "{m:?}"
    );

    let routed = b"hostname r1
interface Port-channel2
 no switchport
 ip address 192.0.2.1 255.255.255.252
interface GigabitEthernet0/0/1
 description to EQX-R1
 no switchport
 channel-group 2 mode active
interface GigabitEthernet0/0/2
 description to EQX-R1-B
 no switchport
 channel-group 2 mode active
";
    let sum = summary_of("r1", routed, &Sections::new());
    let m = members(&sum, &["GigabitEthernet0/0/1", "GigabitEthernet0/0/2"]);
    assert!(
        m.iter()
            .all(|(_, c, d)| c.as_deref() == Some("Port-channel2") && *d),
        "{m:?}"
    );

    for (port, desc, line) in [
        ("GigabitEthernet0/0/1", "to EQX-R1", 6),
        ("GigabitEthernet0/0/2", "to EQX-R1-B", 10),
    ] {
        assert_eq!(
            sum.descriptions[port],
            (desc.into(), SourceSpan::line("r1/config", line))
        );
    }
    let config = std::str::from_utf8(ACC1).unwrap();
    for port in ["GigabitEthernet1/0/47", "GigabitEthernet1/0/48"] {
        let line = config
            .lines()
            .position(|l| l == format!("interface {port}"))
            .unwrap()
            + 2;
        assert_eq!(
            switched.descriptions[port],
            (
                "uplink member".into(),
                SourceSpan::line("acc1/config", u32::try_from(line).unwrap())
            )
        );
    }
}

#[test]
fn the_ios_xr_lowering_gives_the_bundle_and_the_description_of_each_member() {
    let text = b"hostname pe9
interface Bundle-Ether3
 ipv4 address 192.0.2.5 255.255.255.252
interface TenGigE0/0/0/1
 description to EQX-R2
 bundle id 3 mode active
interface TenGigE0/0/0/2
 description to EQX-R2-B
 bundle id 3 mode active
";
    let doc = iosxr::read_text(text);
    let cfg = iosxr::read(
        &doc,
        &iosxr::table(&RouteTables::uniform(true, iosxr::dynamic_vrfs(&doc))),
    );
    let (_, sum) = iosxr::lower(
        "pe9",
        "pe9/config".into(),
        &iosxr::profile(),
        &cfg,
        &Sections::new(),
        &Default::default(),
    );
    let m = members(&sum, &["TenGigE0/0/0/1", "TenGigE0/0/0/2"]);
    assert!(
        m.iter()
            .all(|(_, c, d)| c.as_deref() == Some("Bundle-Ether3") && *d),
        "{m:?}"
    );

    for (port, desc, line) in [
        ("TenGigE0/0/0/1", "to EQX-R2", 5),
        ("TenGigE0/0/0/2", "to EQX-R2-B", 8),
    ] {
        assert_eq!(
            sum.descriptions[port],
            (desc.into(), SourceSpan::line("pe9/config", line))
        );
    }
}

/// The VyOS router r1 with the subinterface `eth1.100.20` of the S-tag 100
/// with the protocol `protocol` and the C-tag 20, on the trunk of pe3.
fn r1_stacked(protocol: Option<&str>) -> Input {
    use rsim_ingest::collected::{LinkRow, NeighbourRow, RouteRow, row_span};
    let protocol = protocol.map_or(String::new(), |p| format!("\"protocol\": \"{p}\", "));
    let config = format!(
        r#"{{"interfaces": {{"ethernet": {{"eth1": {{"hw-id": "00:00:5e:00:53:11",
            "vif-s": {{"100": {{{protocol}"vif-c": {{"20": {{"address": "192.0.2.2/26"}}}}}}}}}}}}}}}}"#
    );
    let collected = Collected {
        links: vec![LinkRow {
            interface: "eth1".into(),
            mac: Some("00:00:5e:00:53:11".into()),
            admin_up: Some(true),
            oper_state: Some("UP".into()),
            parent: None,
            vlan: None,
            span: row_span("r1", "links", "b1", 0),
        }],
        routes: vec![RouteRow {
            vrf: "default".into(),
            prefix: "192.0.2.0/26".into(),
            protocol: "connected".into(),
            selected: true,
            next_hop: None,
            interface: Some("eth1.100.20".into()),
            kind: None,
            active: None,
            span: row_span("r1", "routes", "b2", 0),
            distance: None,
            metric: None,
        }],
        neighbours: vec![NeighbourRow {
            interface: "eth1.100.20".into(),
            ip: "192.0.2.4".into(),
            mac: Some("00:00:5e:00:53:90".into()),
            state: Some("REACHABLE".into()),
            span: row_span("r1", "neighbours", "b3", 0),
        }],
        ..Collected::default()
    };
    Input::Vyos {
        name: "r1".into(),
        config: config.into_bytes(),
        file: "r1/config".into(),
        collected,
    }
}

/// pe3 with the sub-interface of VLAN 100 on the S-tag 100 and the C-tag 20,
/// and r1 in place of edge1 on its trunk.
fn pe3_to_r1() -> Input {
    let config = PE3_CONFIG.replacen(
        " encapsulation dot1q 100\n",
        " encapsulation dot1q 100 second-dot1q 20\n",
        1,
    );
    let lldp = PE3_LLDP.replacen(
        "Chassis id: 0000.5e00.53f2\nPort id: Gi0/0/1\nPort Description: LAN trunk\nSystem Name: edge1\n",
        "Chassis id: 0000.5e00.5311\nPort id: eth1\nPort Description: LAN trunk\nSystem Name: r1\n",
        1,
    );
    assert_ne!(lldp, PE3_LLDP);
    xr(
        "pe3",
        config.as_bytes(),
        text_sections(
            "pe3",
            &[
                ("interfaces", PE3_INTERFACES),
                ("rib", PE3_RIB),
                ("arp", PE3_ARP),
                ("lldp", &lldp),
            ],
        ),
    )
}

#[test]
fn a_vyos_subinterface_of_an_s_tag_and_a_c_tag_sends_and_takes_the_frames_of_both_tags() {
    let t = twin_of(assemble(vec![pe3_to_r1(), r1_stacked(Some("802.1q"))]));
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.100",
        "192.0.2.20",
        "192.0.2.2",
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(
        says(
            &steps,
            "r1/handoff/eth1 VLAN 100, inner VLAN 20 to r1/in/eth1.100.20"
        ),
        "{steps:#?}"
    );
    let (verdict, steps) = only(&query(&t, "r1", "eth1.100.20", "192.0.2.20", "192.0.2.4"));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(
        says(
            &steps,
            "pe3/handoff/GigabitEthernet0/0/0/0 VLAN 100, inner VLAN 20 to pe3/in/GigabitEthernet0/0/0/0.100"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_vyos_s_tag_with_no_protocol_has_the_tpid_0x88a8() {
    let t = twin_of(assemble(vec![pe3_to_r1(), r1_stacked(None)]));
    let (verdict, steps) = only(&query(
        &t,
        "pe3",
        "GigabitEthernet0/0/0/0.100",
        "192.0.2.20",
        "192.0.2.2",
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        says(&steps, "2 VLAN tags, device behaviour not known"),
        "{steps:#?}"
    );
    let (verdict, steps) = only(&query(&t, "r1", "eth1.100.20", "192.0.2.20", "192.0.2.4"));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        says(
            &steps,
            "pe3/handoff/GigabitEthernet0/0/0/0 2 VLAN tags, device behaviour not known"
        ),
        "{steps:#?}"
    );
}

/// The campus with the `dot1q-tunnel` port GigabitEthernet1/0/30 of VLAN
/// 100, the trunk GigabitEthernet1/0/31 of VLAN 100 and the trunk
/// GigabitEthernet1/0/32 with the line `mapping` and the VLAN 200 on acc1.
fn qinq_campus(mapping: &str) -> Estate {
    let text = String::from_utf8(acc1_clean()).unwrap().replacen(
        "interface GigabitEthernet0/0\n",
        &format!(
            "interface GigabitEthernet1/0/30\n switchport access vlan 100\n switchport mode dot1q-tunnel\n l2protocol-tunnel cdp\n!\n\
             interface GigabitEthernet1/0/31\n switchport trunk allowed vlan 100\n switchport mode trunk\n!\n\
             interface GigabitEthernet1/0/32\n switchport trunk allowed vlan 200\n switchport mode trunk\n{mapping}!\n\
             interface GigabitEthernet0/0\n"
        ),
        1,
    );
    campus_with(text.as_bytes())
}

/// The branches of the function `f` for `input` in the bridge domain of
/// `vlan`, or with no bridge domain. The branches partition the input.
fn apply(t: &Twin, f: &str, input: &PacketSet, vlan: Option<u16>) -> Vec<Branch> {
    let ctx = Context {
        bridge_domain: match vlan {
            Some(v) => Attr::Known(BridgeDomainId::new(format!("acc1/vlan{v}"))),
            None => Attr::Unset,
        },
        ingress_port: Attr::Known(PortId::new("test")),
        ..Context::default()
    };
    let out = t
        .function(&FunctionId::new(f))
        .unwrap_or_else(|| panic!("no function {f}"))
        .apply(input, &ctx, &FlowState::default());
    check_partition(input, &out).unwrap();
    out
}

/// The frames with the outer VLAN `outer` and the inner VLAN `inner`, or
/// untagged with no `outer`.
fn tagged_frames(t: &Twin, outer: Option<u16>, inner: Option<u16>) -> PacketSet {
    let set = PacketSet::from_spec(
        &t.arena(None),
        &SetSpec {
            vlan: outer.map(|v| vec![(v, v)]),
            inner_vlan: inner.map(|v| vec![(v, v)]),
            ..SetSpec::default()
        },
    );
    if outer.is_some() {
        set
    } else {
        set.set_vlan(None)
    }
}

/// The outer VLAN and the inner VLAN of a frame of the only branch.
fn only_tags(out: &[Branch]) -> (FieldValue<u16>, FieldValue<u16>) {
    assert_eq!(out.len(), 1, "{out:#?}");
    let w = out[0].packets.witness().unwrap().current;
    (w.vlan, w.inner_vlan)
}

#[test]
fn a_tunnel_port_of_ios_xe_pushes_and_removes_the_tag_of_its_vlan() {
    let e = qinq_campus("");
    let unread = e.unread["acc1"].clone();
    assert!(
        !unread
            .iter()
            .any(|l| l.contains("dot1q-tunnel") || l.contains("l2protocol-tunnel")),
        "{unread:#?}"
    );
    let t = twin_of(e);
    for (input, inner) in [
        (tagged_frames(&t, None, None), FieldValue::Absent),
        (tagged_frames(&t, Some(20), None), FieldValue::Known(20)),
    ] {
        let pushed = apply(&t, "acc1/port/GigabitEthernet1/0/30/in", &input, None);
        assert_eq!(
            pushed[0].outcome,
            Outcome::Forward(FunctionId::new("acc1/port/GigabitEthernet1/0/30/tunnel"))
        );
        let out = apply(
            &t,
            "acc1/port/GigabitEthernet1/0/30/tunnel",
            &pushed[0].packets,
            None,
        );
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("acc1/mac"))
        );
        assert_eq!(
            out[0].ctx.bridge_domain,
            Attr::Known(BridgeDomainId::new("acc1/vlan100"))
        );
        let trunk = apply(
            &t,
            "acc1/port/GigabitEthernet1/0/31/out",
            &out[0].packets,
            Some(100),
        );
        assert_eq!(only_tags(&trunk), (FieldValue::Known(100), inner));
        let expected = input.push_vlan(100, 0x8100);
        assert!(expected.full.is_empty());
        assert_eq!(out[0].packets, expected.done);
        assert_eq!(trunk[0].packets, expected.done);
        assert_eq!(trunk[0].packets.pop_vlan(), input);
    }
    // The trunk takes the frames of the tunnel VLAN with 2 tags, and the
    // tunnel port sends them with the inner tag only.
    let two = tagged_frames(&t, Some(100), Some(20));
    let out = apply(&t, "acc1/port/GigabitEthernet1/0/31/in", &two, None);
    // The native VLAN 1 is not allowed on the trunk, so `in` sends a tagged
    // frame to `tags`.
    assert_eq!(
        out[0].outcome,
        Outcome::Forward(FunctionId::new("acc1/port/GigabitEthernet1/0/31/tags"))
    );
    let out = apply(
        &t,
        "acc1/port/GigabitEthernet1/0/31/tags",
        &out[0].packets,
        None,
    );
    assert_eq!(
        out[0].outcome,
        Outcome::Forward(FunctionId::new("acc1/mac"))
    );
    let out = apply(&t, "acc1/port/GigabitEthernet1/0/30/out", &two, Some(100));
    assert_eq!(only_tags(&out), (FieldValue::Known(20), FieldValue::Absent));

    assert_eq!(out[0].packets, two.pop_vlan());
}

#[test]
fn a_vlan_mapping_of_ios_xe_translates_the_tag_in_both_directions() {
    let t = twin_of(qinq_campus(" switchport vlan mapping 110 200\n"));
    let out = apply(
        &t,
        "acc1/port/GigabitEthernet1/0/32/in",
        &tagged_frames(&t, Some(110), None),
        None,
    );
    // The native VLAN 1 is not allowed on the trunk, so `in` sends a tagged
    // frame to `tags`.
    assert_eq!(
        out[0].outcome,
        Outcome::Forward(FunctionId::new("acc1/port/GigabitEthernet1/0/32/tags"))
    );
    let out = apply(
        &t,
        "acc1/port/GigabitEthernet1/0/32/tags",
        &out[0].packets,
        None,
    );
    assert_eq!(out.len(), 1, "{out:#?}");
    assert_eq!(
        out[0].ctx.bridge_domain,
        Attr::Known(BridgeDomainId::new("acc1/vlan200"))
    );
    let out = apply(
        &t,
        "acc1/port/GigabitEthernet1/0/32/out",
        &tagged_frames(&t, None, None),
        Some(200),
    );
    assert_eq!(
        only_tags(&out),
        (FieldValue::Known(110), FieldValue::Absent)
    );
    let out = apply(
        &t,
        "acc1/port/GigabitEthernet1/0/32/in",
        &tagged_frames(&t, Some(200), None),
        None,
    );
    let out = apply(
        &t,
        "acc1/port/GigabitEthernet1/0/32/tags",
        &out[0].packets,
        None,
    );
    assert_eq!(out[0].outcome, Outcome::Unknown);
    assert_eq!(
        out[0].reason.detail,
        "frame with the translated VLAN 200 of a VLAN mapping"
    );
}

#[test]
fn a_selective_qinq_mapping_of_ios_xe_pushes_the_service_tag() {
    let e = qinq_campus(" switchport vlan mapping 20 dot1q-tunnel 200\n");
    let paths: Vec<&str> = e.coverage["acc1"].ranked().iter().map(|r| r.0).collect();
    assert!(
        !paths
            .iter()
            .any(|p| p.contains("switchport vlan mapping 20 dot1q-tunnel 200")),
        "{paths:#?}"
    );
    let t = twin_of(e);
    let customer = tagged_frames(&t, Some(20), None);
    let out = apply(&t, "acc1/port/GigabitEthernet1/0/32/in", &customer, None);
    let tags = "acc1/port/GigabitEthernet1/0/32/tags";
    assert_eq!(out[0].outcome, Outcome::Forward(FunctionId::new(tags)));
    let pushed = apply(&t, tags, &out[0].packets, None);
    assert_eq!(
        only_tags(&pushed),
        (FieldValue::Known(200), FieldValue::Known(20))
    );
    assert_eq!(
        pushed[0].ctx.bridge_domain,
        Attr::Known(BridgeDomainId::new("acc1/vlan200"))
    );
    assert_eq!(
        pushed[0].outcome,
        Outcome::Forward(FunctionId::new("acc1/mac"))
    );

    assert_eq!(pushed[0].packets, customer.push_vlan(200, 0x8100).done);
    let popped = apply(
        &t,
        "acc1/port/GigabitEthernet1/0/32/out",
        &pushed[0].packets,
        Some(200),
    );
    assert_eq!(popped.len(), 1);
    assert_eq!(popped[0].packets, customer);
    let other = tagged_frames(&t, Some(21), None);
    let rejected = apply(&t, tags, &other, None);
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].outcome, Outcome::Drop);
    assert_eq!(rejected[0].packets, other);
}

use rsim_test_support::spans;

#[test]
fn an_untagged_frame_on_a_trunk_whose_native_vlan_is_not_allowed_is_unknown() {
    let e = campus();
    let notes = &e.notes["acc1"];
    assert!(
        notes.contains(&"Port-channel1: native VLAN 1 not allowed, untagged frame".to_string()),
        "{notes:#?}"
    );

    let t = twin_of(e);
    for tag in [None, Some(10), Some(99)] {
        let input = tagged_frames(&t, tag, None);
        let out = apply(&t, "acc1/port/Port-channel1/in", &input, None);
        assert_eq!(out.len(), 1);
        if let Some(v) = tag {
            assert_eq!(
                out[0].outcome,
                Outcome::Forward(FunctionId::new("acc1/port/Port-channel1/tags"))
            );
            let pass = apply(&t, "acc1/port/Port-channel1/tags", &out[0].packets, None);
            assert_eq!(pass.len(), 1);
            assert_eq!(
                pass[0].ctx.bridge_domain,
                Attr::Known(BridgeDomainId::new(format!("acc1/vlan{v}")))
            );
            assert_eq!(
                pass[0].outcome,
                Outcome::Forward(FunctionId::new("acc1/mac"))
            );
        } else {
            assert_eq!(out[0].outcome, Outcome::Unknown);
            assert!(
                out[0].reason.detail.contains("native VLAN 1 not allowed"),
                "{:?}",
                out[0]
            );
        }
    }
}

// The first two access ports inject untagged traffic in VLANs 10 and 20.
// Port 3 is the existing trunk. Port 4 is an optional VLAN 10 link.
fn bridge(name: &str, peer: &str, blocked: u16, extra: &str, svi: bool, learned: bool) -> Input {
    let mut config = format!("hostname {name}\nvtp mode transparent\nip routing\nvlan 10,20\n!\n");
    let mut interfaces = String::new();
    let mut tree = String::new();
    let mut arp =
        String::from("Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n");
    let mut rib = String::from(
        "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n\nGateway of last resort is not set\n\n",
    );
    let mut rows = ACC1_MAC_TABLE
        .lines()
        .take(6)
        .collect::<Vec<_>>()
        .join("\n");
    rows.push('\n');
    let mut lldp = String::new();
    let mut ports = vec![(1, "10"), (2, "20"), (3, "10,20")];
    if !extra.is_empty() {
        ports.push((4, if extra == "trunk" { "10" } else { extra }));
    }
    if svi {
        ports.push((5, "10"));
    }
    for &(p, mode) in &ports {
        let port = format!("GigabitEthernet1/0/{p}");
        config.push_str(&format!("interface {port}\n"));
        if mode == "access" || p == 1 || p == 2 || p == 5 {
            let vlan = if p == 2 { 20 } else { 10 };
            config.push_str(&format!(
                " switchport access vlan {vlan}\n switchport mode access\n!\n"
            ));
        } else {
            config.push_str(&format!(
                " switchport trunk allowed vlan {mode}\n switchport mode trunk\n!\n"
            ));
        }
        interfaces.push_str(&format!("{port} is up, line protocol is up (connected)\n  Hardware is Gigabit Ethernet, address is 0000.5e00.53{name}{p} (bia 0000.5e00.53{name}{p})\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n"));
        let far = match p {
            3 => peer,
            4 if name == "b" && extra == "10" => "c",
            4 if name == "c" && extra == "10" => "b",
            _ => continue,
        };
        lldp.push_str(&format!("------------------------------------------------\nLocal Intf: Gi1/0/{p}\nChassis id: 0000.5e00.53{far}{p}\nPort id: Gi1/0/{p}\nSystem Name: {far}\n\nSystem Description:\nExample IOS XE Software, Version 17.09.04\n\nTime remaining: 108 seconds\nSystem Capabilities: B,R\nEnabled Capabilities: B\n\n"));
    }
    for vlan in [10, 20] {
        tree.push_str(&format!("\nVLAN{vlan:04}\n  Spanning tree enabled protocol rstp\nInterface           Role Sts Cost      Prio.Nbr Type\n------------------- ---- --- --------- -------- --------------------------------\n"));
        for &(p, mode) in &ports {
            if vlan == 10 && p == 2 || vlan == 20 && p != 2 && p != 3 {
                continue;
            }
            let state = if p == 3 && vlan == blocked {
                "Altn BLK"
            } else {
                "Desg FWD"
            };
            if mode != "access" {
                tree.push_str(&format!(
                    "Gi1/0/{p}             {state} 4         128.{p}    P2p\n"
                ));
            }
        }
        if learned {
            rows.push_str(&format!(
                "  {vlan}    0000.5e00.5399    DYNAMIC     Gi1/0/3\n"
            ));
        }
        if svi {
            config.push_str(&format!("interface Vlan{vlan}\n ip address 192.0.2.{vlan} 255.255.255.248\n no shutdown\n!\n"));
            interfaces.push_str(&format!("Vlan{vlan} is up, line protocol is up\n  Hardware is Ethernet SVI, address is 0000.5e00.53{vlan} (bia 0000.5e00.53{vlan})\n  Internet address is 192.0.2.{vlan}/29\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n"));
            rib.push_str(&format!(
                "L        192.0.2.{vlan}/32 is directly connected, Vlan{vlan}\n"
            ));
        }
    }
    if svi {
        arp.push_str("Internet  192.0.2.11              4   0000.5e00.5399  ARPA   Vlan10\n");
        rows.push_str("  10    0000.5e00.5399    DYNAMIC     Gi1/0/5\n");
    }
    lldp.push_str(&format!(
        "Total entries displayed: {}\n",
        lldp.matches("Local Intf").count()
    ));
    xe(
        name,
        config.as_bytes(),
        text_sections(
            name,
            &[
                ("interfaces", &interfaces),
                ("arp", &arp),
                ("rib", &rib),
                ("vlans", ACC1_VLANS),
                ("spanning_tree", &tree),
                ("mac_table", &rows),
                ("lldp", &lldp),
            ],
        ),
    )
}

fn frame(mut e: Estate, device: &str, vlan: u16, dst: &str) -> Answer {
    let port = if vlan == 10 {
        "GigabitEthernet1/0/1"
    } else {
        "GigabitEthernet1/0/2"
    };
    let src = ip("198.51.100.55");
    let mut hosts = TriePrefixTable::new();
    hosts.insert(
        Prefix::host(src),
        HostMac {
            mac: mac("00:00:5e:00:53:55"),
            spans: vec![],
        },
    );
    e.builder.add(HostResolution {
        meta: Meta::new(format!("{device}/inject"), device, &iosxe::profile())
            .with_span(SourceSpan::line("host.test", 1)),
        interface: InterfaceId::new(port),
        hosts,
        local: vec![],
        gateway: vec![HostMac {
            mac: mac(dst),
            spans: vec![],
        }],
        next: FunctionId::new(format!("{device}/port/{port}/in")),
    });
    let t = twin_of(e);
    let h = Header::request(src, ip(&format!("192.0.2.{vlan}")), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(&t)
        .run(&Query::path(&t, &h).with_ingress(device, port))
        .unwrap()
}

fn copies(a: &Answer, device: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    // A downstream flood reuses the parent edge in each complete path.
    // Count each raw trace edge once, before projecting onto port names.
    a.visit_steps(|s| {
        if let Some(copy) = &s.flood_copy
            && copy.flood.as_str() == format!("{device}/flood")
        {
            assert!(copy.index < copy.count);
            assert!(
                seen.insert(copy.port.to_string()),
                "duplicate {copy:?} {:?}",
                show(a)
            );
        }
    });
    seen
}

const TRUNK: &str = "GigabitEthernet1/0/3";
const EXTRA: &str = "GigabitEthernet1/0/4";
const LEARNED: &str = "00:00:5e:00:53:99";
const MISS: &str = "00:00:5e:00:53:98";

#[test]
fn a_blocked_tag_cannot_enter_the_bridge_or_leave_on_a_stale_hit() {
    for blocked in [10, 20] {
        for vlan in [20, 10] {
            let send = |dst: &str| {
                frame(
                    assemble(vec![
                        bridge("a", "b", 0, "", false, false),
                        bridge("b", "a", blocked, "", true, false),
                    ]),
                    "a",
                    vlan,
                    dst,
                )
            };
            let a = send(&format!("00:00:5e:00:53:{vlan}"));
            let (verdict, steps) = only(&a);
            let branch = a.branches().next().unwrap();
            let wire = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "a/port/GigabitEthernet1/0/3/out")
                .unwrap();
            assert_eq!(
                wire.output.witness().unwrap().current.vlan,
                FieldValue::Known(vlan)
            );
            if vlan == blocked {
                assert_eq!(verdict, VerdictKind::Drop, "{steps:?}");
                assert!(!has(&steps, "b/mac"));
                assert!(
                    branch
                        .steps
                        .last()
                        .unwrap()
                        .provenance
                        .iter()
                        .any(|s| s.file.as_ref() == "b/spanning_tree")
                );
                for dst in [MISS, LEARNED] {
                    let miss = send(dst);
                    assert_eq!(only(&miss).0, VerdictKind::Drop);
                    assert!(copies(&miss, "b").is_empty());
                }
            } else {
                assert_eq!(verdict, VerdictKind::Deliver, "{steps:?}");
                assert!(has(&steps, &format!("b/in/Vlan{vlan}")));
                assert!(has(&steps, "b/deliver"));
            }
            let reverse = frame(
                assemble(vec![
                    bridge("a", "b", 0, "", false, false),
                    bridge("b", "a", blocked, "", false, true),
                ]),
                "b",
                vlan,
                LEARNED,
            );
            let (kind, trace) = only(&reverse);
            assert_eq!(has(&trace, "a/mac"), vlan != blocked, "{trace:?}");
            if vlan == blocked {
                assert_eq!(kind, VerdictKind::Drop);
                assert!(
                    reverse
                        .branches()
                        .next()
                        .unwrap()
                        .steps
                        .last()
                        .unwrap()
                        .provenance
                        .iter()
                        .any(|s| s.file.as_ref() == "b/spanning_tree")
                );
            }
        }
    }
}

fn scenario_frame(
    inputs: Vec<Input>,
    edit: Option<&str>,
    device: &str,
    vlan: u16,
    dst: &str,
) -> Answer {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    let layers: Vec<_> = edit.into_iter().map(|s| Layer::parse(s).unwrap()).collect();
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let twin = twin_of(assemble(inputs.clone()));
    let base = assemble_base(inputs.clone(), &sessions, &twin).unwrap();
    let full = rsim_ingest::estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers)
        .unwrap();
    let held = assemble_scenario_on(&base, &twin, inputs, &sessions, &hashes, &layers).unwrap();
    delta::same(&full, &held, &twin);
    if let Some(text) = edit.and_then(|s| s.strip_prefix("link-add ")) {
        let ends: Vec<_> = text
            .split_whitespace()
            .map(|s| s.split_once(':').unwrap())
            .map(|(d, p)| (d.to_owned(), p.to_owned()))
            .collect();
        assert_eq!(full.links[&ends[0]], ends[1..]);
    }
    let a = frame(full, device, vlan, dst);
    delta::same_path(&a, &frame(held, device, vlan, dst));
    a
}

#[test]
fn a_lost_trunk_affects_only_switches_connected_in_its_vlan() {
    for connected in [false, true] {
        let extra = if connected { "10" } else { "" };
        let inputs = vec![
            bridge("a", "b", 0, "", false, false),
            bridge("b", "a", 0, extra, false, false),
            bridge("c", "d", 10, extra, false, false),
            bridge("d", "c", 0, "", false, false),
        ];
        let before = scenario_frame(inputs.clone(), None, "c", 10, MISS);
        for edit in ["link-down a:GigabitEthernet1/0/3", "device-down a"] {
            let after = scenario_frame(inputs.clone(), Some(edit), "c", 10, MISS);
            if connected {
                assert_eq!(copies(&before, "c"), BTreeSet::from([EXTRA.into()]));
                // The blocked c-d port leaves one copy toward b, then
                // one open access port on b and one through b-a.
                assert_eq!(before.branch_count(), 2, "{:?}", show(&before));
                let mut receivers = BTreeSet::new();
                for b in before.branches() {
                    let copies = b
                        .steps
                        .iter()
                        .filter_map(|s| s.flood_copy.as_ref())
                        .collect::<Vec<_>>();
                    assert_eq!(
                        (
                            copies[0].flood.as_str(),
                            copies[0].port.as_str(),
                            copies[0].count
                        ),
                        ("c/flood", EXTRA, 1)
                    );
                    assert_eq!(copies[1].flood.as_str(), "b/flood");
                    assert_eq!(copies[1].count, 2);
                    let edge = "GigabitEthernet1/0/1";
                    let receiver = if copies[1].port.as_str() == TRUNK {
                        assert_eq!(copies.len(), 3);
                        assert_eq!(
                            (
                                copies[2].flood.as_str(),
                                copies[2].port.as_str(),
                                copies[2].count
                            ),
                            ("a/flood", edge, 1)
                        );
                        "a"
                    } else {
                        assert_eq!(copies.len(), 2);
                        assert_eq!(copies[1].port.as_str(), edge);
                        "b"
                    };
                    assert!(receivers.insert(receiver));
                    let end = b.steps.last().unwrap();
                    assert_eq!(end.function.as_str(), format!("{receiver}/port/{edge}/out"));
                    assert!(
                        matches!(b.verdict,rsim_core::Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::NoLink),
                        "{:?}",
                        b.verdict
                    );
                    assert!(before.reply_for(&b).is_none());
                }
                assert_eq!(receivers, BTreeSet::from(["a", "b"]));
                assert_eq!(
                    copies(&after, "c"),
                    BTreeSet::from([EXTRA.into(), TRUNK.into()])
                );
                assert_eq!(after.branch_count(), 2, "{edit} {:?}", show(&after));
                let mut indices = BTreeSet::new();
                for b in after.branches() {
                    let copies = b
                        .steps
                        .iter()
                        .filter_map(|s| s.flood_copy.as_ref())
                        .collect::<Vec<_>>();
                    let [copy] = copies.as_slice() else {
                        panic!("{edit} {copies:?}")
                    };
                    assert_eq!(copy.flood.as_str(), "c/flood");
                    assert_eq!(copy.count, 2);
                    assert!(indices.insert(copy.index));
                    let end = b.steps.last().unwrap();
                    assert!(
                        end.function
                            .as_str()
                            .starts_with(&format!("c/port/{}/", copy.port)),
                        "{edit} {end:?}"
                    );
                    assert!(
                        matches!(b.verdict,rsim_core::Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::UnhandledStanza && r.detail.contains(&format!("{STP_AFTER_LINK_DOWN} in VLAN 10"))),
                        "{edit} {:?}",
                        b.verdict
                    );
                    assert!(after.reply_for(&b).is_none());
                }
                assert_eq!(indices, BTreeSet::from([0, 1]));
            } else {
                assert!(copies(&before, "c").is_empty());
                assert_eq!(only(&before).0, VerdictKind::Drop, "{:?}", show(&before));
                let stop = before.branches().next().unwrap();
                assert_eq!(stop.steps.last().unwrap().function.as_str(), "c/flood");
                assert!(
                    matches!(stop.verdict,rsim_core::Verdict::Drop(r) if r.code==rsim_core::ReasonCode::Denied && r.detail=="no other forwarding port, bridge domain c/vlan10")
                );
                assert!(before.replies.is_empty());
                delta::same_path(&before, &after);
            }
        }
    }
}

#[test]
fn joining_two_unlinked_access_ports_changes_both_existing_trees() {
    let inputs = vec![
        bridge("a", "b", 0, "access", false, false),
        bridge("b", "a", 0, "", false, false),
        bridge("c", "d", 0, "access", false, false),
        bridge("d", "c", 0, "", false, false),
        bridge("e", "f", 0, "", false, false),
        bridge("f", "e", 0, "", false, false),
    ];
    let edit = Some("link-add a:GigabitEthernet1/0/4 c:GigabitEthernet1/0/4");
    for (device, vlan) in [("a", 20), ("e", 10)] {
        let original = scenario_frame(inputs.clone(), None, device, vlan, MISS);
        assert_eq!(copies(&original, device), BTreeSet::from([TRUNK.into()]));
        delta::same_path(
            &original,
            &scenario_frame(inputs.clone(), edit, device, vlan, MISS),
        );
    }
    let after_loss = scenario_frame(
        inputs.clone(),
        Some("link-down a:GigabitEthernet1/0/4"),
        "a",
        10,
        MISS,
    );
    assert_eq!(copies(&after_loss, "a"), BTreeSet::from([TRUNK.into()]));
    assert!(has(&only(&after_loss).1, "b/mac"));
    for device in ["a", "c"] {
        let a = scenario_frame(inputs.clone(), edit, device, 10, MISS);
        assert_eq!(
            copies(&a, device),
            BTreeSet::from([TRUNK.into(), EXTRA.into()])
        );
        assert_eq!(a.branch_count(), 2);
        for b in a.branches() {
            assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
            assert!(
                b.steps
                    .last()
                    .unwrap()
                    .function
                    .as_str()
                    .starts_with(&format!("{device}/port/"))
            );
        }
        assert!(
            show(&a).iter().any(|(_, s)| has(
                s,
                &format!("{device}/port/{TRUNK}/stp-topology-change")
            ) && says(
                s,
                rsim_ingest::scenario::STP_AFTER_TOPOLOGY_CHANGE
            )),
            "{:?}",
            show(&a)
        );
    }
}

#[test]
fn adding_a_parallel_trunk_flushes_only_learned_transit_rows_in_the_domain() {
    let inputs = vec![
        bridge("a", "b", 0, "trunk", false, true),
        bridge("b", "a", 0, "trunk", true, false),
        bridge("c", "d", 0, "", false, true),
        bridge("d", "c", 0, "", false, false),
    ];
    let edit = Some("link-add a:GigabitEthernet1/0/4 b:GigabitEthernet1/0/4");
    let before = scenario_frame(inputs.clone(), None, "a", 10, LEARNED);
    assert_eq!(only(&before).0, VerdictKind::Deliver, "{:?}", show(&before));
    assert!(copies(&before, "a").is_empty());
    for (device, vlan) in [("a", 20), ("c", 10)] {
        let base = scenario_frame(inputs.clone(), None, device, vlan, LEARNED);
        assert!(copies(&base, device).is_empty());
        delta::same_path(
            &base,
            &scenario_frame(inputs.clone(), edit, device, vlan, LEARNED),
        );
    }
    let edge = scenario_frame(inputs.clone(), edit, "b", 10, LEARNED);
    assert_eq!(only(&edge).0, VerdictKind::Deliver);
    assert!(says(
        &only(&edge).1,
        "deliver to b/vlan10/00:00:5e:00:53:99"
    ));
    let a = scenario_frame(inputs.clone(), edit, "a", 10, LEARNED);
    assert_eq!(
        copies(&a, "a"),
        BTreeSet::from([TRUNK.into(), EXTRA.into()]),
        "{:?}",
        show(&a)
    );
    assert!(show(&a).iter().all(|(k, s)| *k == VerdictKind::Unknown
        && says(s, rsim_ingest::scenario::STP_AFTER_TOPOLOGY_CHANGE)));
    delta::same_path(&before, &scenario_frame(inputs, None, "a", 10, LEARNED));

    assert!(copies(&edge, "b").is_empty());
    assert_eq!(a.branches().count(), 2);
}

#[test]
fn conflicting_port_states_are_unknown_only_in_the_disputed_vlan() {
    for blocked_first in [false, true] {
        let send = |from: &str, vlan: u16, learned: bool| {
            let mut b = bridge("b", "a", 0, "", from == "a", learned);
            let Input::Iosxe { sections, .. } = &mut b else {
                unreachable!()
            };
            let (bytes, _) = sections.get_mut("spanning_tree").unwrap();
            let tree = std::str::from_utf8(bytes).unwrap();
            let row = tree
                .lines()
                .find(|line| line.starts_with("Gi1/0/3"))
                .unwrap();
            let blocked = row.replace("Desg FWD", "Altn BLK");
            let pair = if blocked_first {
                format!("{blocked}\n{row}")
            } else {
                format!("{row}\n{blocked}")
            };
            *bytes = tree.replacen(row, &pair, 1).into_bytes();
            let a = bridge("a", "b", 0, "", from == "b", false);
            let dst = if from == "a" {
                format!("00:00:5e:00:53:{vlan}")
            } else {
                LEARNED.to_string()
            };
            frame(assemble(vec![a, b]), from, vlan, &dst)
        };
        assert_eq!(only(&send("a", 20, false)).0, VerdictKind::Deliver);
        for (from, learned) in [("a", false), ("b", true), ("b", false)] {
            let answer = send(from, 10, learned);
            let (kind, trace) = only(&answer);
            assert_eq!(kind, VerdictKind::Unknown, "{trace:?}");
            assert!(
                says(&trace, "conflicting spanning tree states"),
                "{trace:?}"
            );
            let branch = answer.branches().next().unwrap();
            let spans = &branch.steps.last().unwrap().provenance;
            assert_eq!(
                spans
                    .iter()
                    .filter(|s| s.file.as_ref() == "b/spanning_tree")
                    .count(),
                2,
                "{spans:?}"
            );
            if from == "b" {
                assert_eq!(copies(&answer, "b").is_empty(), learned);
            }
        }
    }
}

#[test]
fn a_link_loss_guards_both_directions_of_a_disputed_port() {
    for blocked in [0, 10] {
        let inputs = vec![
            bridge("a", "b", 0, "", false, false),
            bridge("b", "a", blocked, "10", true, false),
            bridge("c", "d", 0, "10", false, false),
            bridge("d", "c", 0, "", false, false),
        ];
        let edit = "link-down b:GigabitEthernet1/0/4";
        let a = scenario_frame(inputs.clone(), Some(edit), "a", 10, "00:00:5e:00:53:10");
        assert_eq!(only(&a).0, VerdictKind::Unknown, "{:?}", show(&a));
        assert!(says(&only(&a).1, STP_AFTER_LINK_DOWN));
        assert!(a.reply_of(0).is_none());
        let control = scenario_frame(inputs.clone(), Some(edit), "a", 20, "00:00:5e:00:53:20");
        assert_eq!(only(&control).0, VerdictKind::Deliver);
        let layer = Layer::parse(edit).unwrap();
        let twin = twin_of(
            assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[layer]).unwrap(),
        );
        for dir in ["in", "out"] {
            let f = twin
                .function(&FunctionId::new(format!("b/port/{TRUNK}/stp-{dir}")))
                .unwrap();
            let input = tagged_frames(&twin, Some(10), None);
            let ctx = Context {
                bridge_domain: Attr::Known(BridgeDomainId::new("b/vlan10")),
                ..Context::default()
            };
            let branches = f.apply(&input, &ctx, &FlowState::default());
            check_partition(&input, &branches).unwrap();
            assert_eq!(branches.len(), 1);
            let branch = &branches[0];
            assert_eq!(branch.outcome, Outcome::Unknown);
            assert!(branch.reason.detail.contains(STP_AFTER_LINK_DOWN));
            assert!(
                branch
                    .spans
                    .iter()
                    .any(|s| s.file.as_ref() == "b/spanning_tree")
            );
            assert!(branch.spans.iter().any(|s| s.file.starts_with("layer 1")));
        }
    }
}

#[test]
fn an_unread_port_state_is_unknown_only_in_its_vlan() {
    let send = |from: &str, vlan: u16, learned: bool, status: &str| {
        let mut b = bridge("b", "a", 0, "", from == "a", learned);
        let Input::Iosxe { sections, .. } = &mut b else {
            unreachable!()
        };
        let (bytes, _) = sections.get_mut("spanning_tree").unwrap();
        let tree = std::str::from_utf8(bytes).unwrap();
        let trunk = tree
            .lines()
            .find(|line| line.starts_with("Gi1/0/3"))
            .unwrap();
        let edge = tree
            .lines()
            .find(|line| line.starts_with("Gi1/0/1"))
            .unwrap();
        let row = if status.is_empty() {
            String::new()
        } else {
            trunk.replace("Desg FWD", status)
        };
        *bytes = tree.replacen(trunk, &row, 1).replace(edge, "").into_bytes();
        let a = bridge("a", "b", 0, "", from == "b", false);
        let dst = if from == "a" {
            format!("00:00:5e:00:53:{vlan}")
        } else {
            LEARNED.to_string()
        };
        frame(assemble(vec![a, b]), from, vlan, &dst)
    };
    for status in ["Desg XYZ", ""] {
        assert_eq!(only(&send("a", 20, false, status)).0, VerdictKind::Deliver);
        for (from, learned) in [("a", false), ("b", true), ("b", false)] {
            let answer = send(from, 10, learned, status);
            let (kind, steps) = only(&answer);
            assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
            assert!(
                says(&steps, "spanning tree state not known in VLAN 10"),
                "{steps:?}"
            );
            if from == "b" {
                assert_eq!(copies(&answer, "b").is_empty(), learned);
            }
            if !status.is_empty() && (from == "a" || learned) {
                let branch = answer.branches().next().unwrap();
                assert!(
                    branch
                        .steps
                        .last()
                        .unwrap()
                        .provenance
                        .iter()
                        .any(|s| s.file.as_ref() == "b/spanning_tree")
                );
            }
        }
    }
    assert_eq!(
        only(&send("a", 10, false, "Desg FWD")).0,
        VerdictKind::Deliver
    );
    assert!(has(&only(&send("b", 10, true, "Desg FWD")).1, "a/mac"));
    assert_eq!(only(&send("a", 10, false, "Altn BLK")).0, VerdictKind::Drop);
    assert_eq!(only(&send("b", 10, true, "Altn BLK")).0, VerdictKind::Drop);
}

#[test]
fn a_failed_spanning_tree_read_affects_the_trunk_but_keeps_the_edge_port() {
    for from in ["a", "b"] {
        let mut b = bridge("b", "a", 0, "", from == "a", from == "b");
        let Input::Iosxe { sections, .. } = &mut b else {
            unreachable!()
        };
        sections.get_mut("spanning_tree").unwrap().0 =
            b"\nMST0\n  Spanning tree enabled protocol mstp\n".to_vec();
        let a = bridge("a", "b", 0, "", from == "b", false);
        let dst = if from == "a" {
            "00:00:5e:00:53:10"
        } else {
            LEARNED
        };
        let (kind, steps) = only(&frame(assemble(vec![a, b]), from, 10, dst));
        assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
        assert!(
            says(
                &steps,
                &format!("{TRUNK}: spanning tree state not read in VLAN 10")
            ),
            "{steps:?}"
        );
        if from == "b" {
            assert!(has(&steps, "b/mac"), "{steps:?}");
        }
    }
}

#[test]
fn an_absent_spanning_tree_section_leaves_trunk_unicast_unknown() {
    for from in ["a", "b"] {
        for missing in [false, true] {
            let a = bridge("a", "b", 0, "", from == "b", false);
            let mut b = bridge("b", "a", 0, "", from == "a", from == "b");
            if missing {
                let Input::Iosxe { sections, .. } = &mut b else {
                    unreachable!()
                };
                sections.remove("spanning_tree").unwrap();
            }
            let dst = if from == "a" {
                "00:00:5e:00:53:10"
            } else {
                LEARNED
            };
            let answer = frame(assemble(vec![a, b]), from, 10, dst);
            let (kind, trace) = only(&answer);
            if missing {
                assert_eq!(kind, VerdictKind::Unknown, "{from} {trace:?}");
                assert!(says(&trace, "spanning tree"));
                assert!(answer.replies.is_empty());
            } else {
                assert_eq!(kind, VerdictKind::Deliver, "{from} {trace:?}");
            }
        }
    }
}

#[test]
fn conflicting_bundle_member() {
    for (a, b, want) in [
        // The independent P on Gi1/0/47 proves the minimum in both orders.
        ("P", "I", VerdictKind::Deliver),
        ("I", "P", VerdictKind::Deliver),
        ("P", "P", VerdictKind::Deliver),
    ] {
        let text = format!(
            "Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n1      Po1(SU)         LACP      Gi1/0/47(P)     Gi1/0/48({a}) Gi1/0/48({b})\n"
        );
        assert_eq!(host_to_router_with_bundles(&text).0, want);
        let mut far = dist1();
        if let Input::Iosxe { name, sections, .. } = &mut far {
            sections.extend(text_sections(
                name,
                &[("bundle_members", "1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(P)\n")],
            ));
        }
        let inputs = vec![
            xe(
                "acc1",
                &acc1_clean(),
                acc1_sections(&[("bundle_members", &text)]),
            ),
            far,
        ];
        let cut = Layer::link_down("acc1:GigabitEthernet1/0/47").unwrap();
        let e = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[cut]).unwrap();
        let notes = e.notes["acc1"].clone();
        let output = office(&with_host(e));
        let expected = if a == b {
            VerdictKind::Deliver
        } else {
            VerdictKind::Unknown
        };
        assert_eq!(
            output.single_summary().unwrap().kind(),
            Some(expected),
            "{a}/{b} {notes:?} {:?}",
            show(&output)
        );
        assert_eq!(
            notes.iter().any(|n| n.contains("0 to 1 active members")),
            a != b,
            "{notes:?}"
        );
    }
}

#[test]
fn distance_255_ignored() {
    for (distance, expected) in [(255, VerdictKind::Deliver), (254, VerdictKind::Drop)] {
        let layers = [Layer::Source(SourcePatch::MergeSnippet {
            device: "acc1".into(),
            section: "config".into(),
            text: format!("ip route 198.51.100.1 255.255.255.255 Null0 {distance}\n"),
        })];
        let inputs = vec![
            xe("acc1", &acc1_clean(), fixtures("acc1", "switch-")),
            dist1(),
        ];
        let e = delta::held_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers)
            .unwrap()
            .0;
        let t = with_host(e);
        let answer = office(&t);
        let (_, steps) = only(&answer);
        let f = t.function(&FunctionId::new("acc1/route")).unwrap();
        let any: &dyn std::any::Any = f.as_ref();
        let tables = &any
            .downcast_ref::<rsim_functions::RouteLookup>()
            .unwrap()
            .tables;
        let fib = &tables[&rsim_core::VrfId::new("default")];
        assert_eq!(
            fib.get_ref(&"198.51.100.1/32".parse().unwrap()).is_some(),
            distance == 254
        );
        if distance == 254 {
            assert!(says(&steps, "discard route 198.51.100.1/32"), "{steps:?}");
            assert_eq!(
                answer
                    .branches()
                    .next()
                    .unwrap()
                    .steps
                    .last()
                    .unwrap()
                    .reason
                    .code,
                rsim_core::ReasonCode::NullRoute
            );
        } else {
            assert!(
                says(&steps, "198.51.100.0/24 in VRF default connected on Vlan99"),
                "{steps:?}"
            );
            assert!(has(&steps, "dist1/deliver"));
        }
        assert_eq!(
            only(&query(
                &t,
                "acc1",
                "GigabitEthernet1/0/2",
                "192.0.2.50",
                "198.51.100.1"
            ))
            .0,
            expected
        );
    }
}

/// Two access switch pairs with identical gateway configurations. LLDP
/// identifies both members of the port channel within each pair.
fn gateway_pairs() -> Vec<Input> {
    [
        ("acc1", "acc2", "Standby"),
        ("acc2", "acc1", "Active"),
        ("acc3", "acc4", "Standby"),
        ("acc4", "acc3", "Active"),
    ]
    .into_iter()
    .map(|(d, peer, state)| {
        let Input::Iosxe {
            config, sections, ..
        } = campus_group_inputs(state).remove(0)
        else {
            unreachable!()
        };
        let suffix = d.trim_start_matches("acc");
        let primary = if state == "Active" {
            "192.0.2.2"
        } else {
            "192.0.2.1"
        };
        let config = String::from_utf8(config)
            .unwrap()
            .replace("hostname acc1", &format!("hostname {d}"))
            .replace("192.0.2.1 ", &format!("{primary} "));
        let mut sections: Sections = sections
            .into_iter()
            .map(|(k, (bytes, file))| {
                let text = String::from_utf8(bytes)
                    .unwrap()
                    .replace("0000.5e00.538", &format!("0000.5e0{suffix}.538"))
                    .replace("192.0.2.1/", &format!("{primary}/"));
                (k, (text.into_bytes(), file.replace("acc1", d)))
            })
            .collect();
        let lldp = include_str!("../fixtures/iosxe/switch-lldp.txt")
            .replace("dist1.example.test", peer)
            .replace("Gi0/0/0", "Gi1/0/47")
            .replace("Gi0/0/1", "Gi1/0/48");
        sections.extend(text_sections(
            d,
            &[("lldp", &lldp), ("spanning_tree", ACC1_STP)],
        ));
        xe(d, config.as_bytes(), sections)
    })
    .collect()
}

#[test]
fn identical_hsrp_pairs_elect_on_their_own_port_channels() {
    let layers = [Layer::Source(SourcePatch::MergeSnippet {
        device: "acc1".into(),
        section: "config".into(),
        text: "interface Vlan10\n standby 1 preempt\n standby 1 priority 200\n".into(),
    })];
    let e =
        assemble_scenario(gateway_pairs(), &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap();
    for d in ["acc1", "acc2", "acc3", "acc4"] {
        assert!(
            !e.notes[d]
                .iter()
                .any(|n| n.contains("active router not known")),
            "{:?}",
            e.notes[d]
        );
    }
    let twin = with_host_to(e, "00:00:5e:00:53:a9");
    let answer = query(
        &twin,
        "acc1",
        "GigabitEthernet1/0/2",
        "192.0.2.50",
        "198.51.100.1",
    );
    assert!(
        show(&answer)
            .iter()
            .any(|(_, steps)| has(steps, "acc1/handoff/Vlan10")),
        "{:?}",
        show(&answer)
    );

    gateway_owners(&gateway_pairs(), &layers, PREEMPTED);
}

const GROUP_MAC: &str = "00:00:5e:00:53:a9";

/// Inject the virtual MAC on each attachment so that an inactive peer
/// cannot be hidden behind the active peer's own forwarding trace.
fn gateway_owners(inputs: &[Input], layers: &[Layer], expected: [Option<bool>; 4]) {
    for (device, want) in ["acc1", "acc2", "acc3", "acc4"].into_iter().zip(expected) {
        let e = rsim_ingest::estate::assemble_scenario(
            inputs.to_vec(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            layers,
        )
        .unwrap();
        let answer = frame(e, device, 10, GROUP_MAC);
        let trace = show(&answer);
        let owners = answer
            .branches()
            .flat_map(|b| b.steps)
            .filter(|s| s.function.as_str() == format!("{device}/handoff/Vlan10"))
            .count();
        match want {
            Some(active) => {
                assert_eq!(owners, usize::from(active), "{device} {layers:?} {trace:?}")
            }
            None => {
                assert!(!trace.is_empty());
                assert!(
                    trace.iter().all(|(kind, _)| *kind == VerdictKind::Unknown),
                    "{device} {layers:?} {trace:?}"
                );
                assert!(
                    !trace
                        .iter()
                        .any(|(_, steps)| has(steps, &format!("{device}/in/Vlan10"))),
                    "{device} {layers:?} {trace:?}"
                );
            }
        }
    }
}

const INCUMBENTS: [Option<bool>; 4] = [Some(false), Some(true), Some(false), Some(true)];
const PREEMPTED: [Option<bool>; 4] = [Some(true), Some(false), Some(false), Some(true)];
const ISOLATED: [Option<bool>; 4] = [Some(true), Some(true), Some(false), Some(true)];
const UNRESOLVED_PAIR: [Option<bool>; 4] = [None, None, Some(false), Some(true)];

fn owns_gateway(a: &Answer, d: &str) -> bool {
    show(a)
        .iter()
        .any(|(_, steps)| has(steps, &format!("{d}/handoff/Vlan10")))
}

fn vrrp_pairs() -> Vec<Input> {
    let mut inputs = gateway_pairs();
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        *config = String::from_utf8(config.clone())
            .unwrap()
            .replace(" standby 1 mac-address 0000.5e00.53a9\n", "")
            .replace(" standby 1 ip", " vrrp 1 ip")
            .into_bytes();
        let master = String::from_utf8(sections.remove("hsrp").unwrap().0)
            .unwrap()
            .contains("P Active");
        let (state, local) = if master {
            ("Master", " (local)")
        } else {
            ("Backup", "")
        };
        let detail = format!(
            "Vlan10 - Group 1
  State is {state}
  Virtual IP address is 192.0.2.126
  Virtual MAC address is 0000.5e00.53a9
  Advertisement interval is 1.000 sec
  Preemption enabled
  Priority is 100
  Master Router is 192.0.2.2{local}, priority is 100
  Master Advertisement interval is 1.000 sec
  Master Down interval is 3.531 sec
"
        );
        sections.extend(text_sections(name, &[("vrrp_detail", &detail)]));
    }
    inputs
}

#[test]
#[ignore = "slow-e2e"]
fn gateway_elections_survive_edits_reversal_and_reordering() {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    for (inputs, kind) in [(gateway_pairs(), "standby"), (vrrp_pairs(), "vrrp")] {
        gateway_owners(&inputs, &[], INCUMBENTS);
        let sessions = BTreeMap::new();
        let hashes = BTreeMap::new();
        let twin = twin_of(assemble(inputs.clone()));
        let base = assemble_base(inputs.clone(), &sessions, &twin).unwrap();
        let held = |layers: &[Layer]| {
            assemble_scenario_on(&base, &twin, inputs.clone(), &sessions, &hashes, layers).unwrap()
        };
        let path = |e, d| frame(e, d, 10, GROUP_MAC);
        let before = path(held(&[]), "acc1");
        assert!(!owns_gateway(&before, "acc1"), "{:?}", show(&before));
        let other = path(held(&[]), "acc4");
        assert!(owns_gateway(&other, "acc4"), "{:?}", show(&other));
        for layer in [
            Layer::Source(SourcePatch::MergeSnippet {
                device: "acc1".into(),
                section: "config".into(),
                text: format!("interface Vlan10\n {kind} 1 preempt\n {kind} 1 priority 200\n"),
            }),
            Layer::parse("link-down acc1:Port-channel1").unwrap(),
        ] {
            let winners = if matches!(layer, Layer::Source(_)) {
                PREEMPTED
            } else {
                ISOLATED
            };
            let layers = [layer];
            gateway_owners(&inputs, &layers, winners);
            let full =
                rsim_ingest::estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers)
                    .unwrap();
            let edited = held(&layers);
            delta::same(&full, &edited, &twin);
            let first = path(full, "acc1");
            assert!(owns_gateway(&first, "acc1"), "{kind} {:?}", show(&first));
            delta::same_path(&first, &path(edited, "acc1"));
            delta::same_path(&other, &path(held(&layers), "acc4"));
            delta::same_path(&before, &path(held(&[]), "acc1"));
            delta::same_path(&first, &path(held(&layers), "acc1"));
            let mut reversed = inputs.clone();
            reversed.reverse();
            gateway_owners(&reversed, &layers, winners);
            delta::same_path(
                &first,
                &path(
                    rsim_ingest::estate::assemble_scenario(reversed, &sessions, &hashes, &layers)
                        .unwrap(),
                    "acc1",
                ),
            );
        }
        gateway_owners(&inputs, &[], INCUMBENTS);
        let join =
            Layer::parse("link-add acc1:GigabitEthernet1/0/1 acc3:GigabitEthernet1/0/1").unwrap();
        let merged = held(&[join]);
        for d in ["acc1", "acc2", "acc3", "acc4"] {
            assert!(
                merged.notes[d]
                    .iter()
                    .any(|n| n.contains("active router not known")),
                "{d} {:?}",
                merged.notes[d]
            );
        }
        delta::same_path(&before, &path(held(&[]), "acc1"));
    }
}

#[test]
fn missing_gateway_links_leave_the_affected_pair_unknown() {
    let mut inputs = gateway_pairs();
    for input in &mut inputs[..2] {
        let Input::Iosxe { sections, .. } = input else {
            unreachable!()
        };
        sections.remove("lldp");
    }
    let edit = Layer::Source(SourcePatch::MergeSnippet {
        device: "acc1".into(),
        section: "config".into(),
        text: "interface Vlan10\n standby 1 priority 210\n".into(),
    });
    gateway_owners(&inputs, std::slice::from_ref(&edit), UNRESOLVED_PAIR);
    let e = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[edit]).unwrap();
    for d in ["acc1", "acc2"] {
        assert!(
            e.notes[d].iter().any(|n| n.contains("no observed peer")),
            "{:?}",
            e.notes[d]
        );
    }
    assert!(owns_gateway(&frame(e, "acc4", 10, GROUP_MAC), "acc4"));
}

#[test]
fn one_surviving_channel_member_keeps_a_single_gateway() {
    let layers = [Layer::parse("link-down acc1:GigabitEthernet1/0/47").unwrap()];
    let build = || {
        let mut inputs = gateway_pairs();
        for input in &mut inputs {
            let Input::Iosxe { name, sections, .. } = input else {
                unreachable!()
            };
            sections.extend(text_sections(
                name,
                &[("bundle_members", "1 Po1(SU) LACP Gi1/0/47(P) Gi1/0/48(P)\n")],
            ));
        }
        assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap()
    };
    let e = build();
    for d in ["acc1", "acc2"] {
        assert!(
            !e.notes[d]
                .iter()
                .any(|n| n.contains("active router not known")),
            "{:?}",
            e.notes[d]
        );
    }
    assert!(!owns_gateway(&frame(e, "acc1", 10, GROUP_MAC), "acc1"));
    assert!(owns_gateway(&frame(build(), "acc2", 10, GROUP_MAC), "acc2"));
}

#[test]
fn carrier_alone_does_not_prove_a_surviving_lacp_member() {
    let layers = [Layer::parse("link-down acc1:GigabitEthernet1/0/47").unwrap()];
    let e =
        assemble_scenario(gateway_pairs(), &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap();
    assert!(
        e.notes["acc1"]
            .iter()
            .any(|n| n.contains("0 to 1 active members"))
    );
    assert!(
        e.notes["acc1"]
            .iter()
            .any(|n| n.contains("active router not known"))
    );

    let unproven = frame(e, "acc1", 10, GROUP_MAC);
    assert_eq!(
        unproven.single_summary().unwrap().kind(),
        Some(VerdictKind::Unknown),
        "{:?}",
        show(&unproven)
    );
    assert!(
        !show(&unproven)
            .iter()
            .any(|(_, s)| has(s, "acc1/in/Vlan10"))
    );
    for (status, winners) in [("P", INCUMBENTS), ("D", ISOLATED)] {
        let mut inputs = gateway_pairs();
        for item in &mut inputs[..2] {
            let Input::Iosxe { name, sections, .. } = item else {
                unreachable!()
            };
            let members = format!("1 Po1(SU) LACP Gi1/0/47(P) Gi1/0/48({status})\n");
            sections.extend(text_sections(name, &[("bundle_members", &members)]));
        }
        gateway_owners(&inputs, &layers, winners);
    }
}

#[test]
fn reordering_gateway_observations_preserves_the_election() {
    let mut inputs = gateway_pairs();
    for input in &mut inputs {
        let Input::Iosxe {
            sections, config, ..
        } = input
        else {
            unreachable!()
        };
        let lldp = &mut sections.get_mut("lldp").unwrap().0;
        let text = std::str::from_utf8(lldp).unwrap();
        let second = text
            .find("\n------------------------------------------------")
            .unwrap()
            + 1;
        *lldp = format!("{}\n{}", &text[second..], &text[..second]).into_bytes();
        *config = String::from_utf8(config.clone())
            .unwrap()
            .replace(
                " standby 1 ip 192.0.2.126\n standby 1 mac-address 0000.5e00.53a9",
                " standby 1 mac-address 0000.5e00.53a9\n standby 1 ip 192.0.2.126",
            )
            .into_bytes();
    }
    let edit = Layer::Source(SourcePatch::MergeSnippet {
        device: "acc1".into(),
        section: "config".into(),
        text: "interface Vlan10\n standby 1 preempt\n standby 1 priority 200\n".into(),
    });
    gateway_owners(&inputs, std::slice::from_ref(&edit), PREEMPTED);
    let e = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[edit]).unwrap();
    assert!(owns_gateway(&frame(e, "acc1", 10, GROUP_MAC), "acc1"));
}

/// The protocols identify peers on an unobserved LAN. A repeated primary
/// address across both LANs makes the report ambiguous.
#[test]
fn gateway_peer_reports_without_lldp() {
    for hsrp in [true, false] {
        for duplicate in [false, true] {
            let mut inputs = if hsrp { gateway_pairs() } else { vrrp_pairs() };
            for (index, input) in inputs.iter_mut().enumerate() {
                let Input::Iosxe {
                    config, sections, ..
                } = input
                else {
                    unreachable!()
                };
                sections.remove("lldp");
                let offset = if index >= 2 && !duplicate { 2 } else { 0 };
                let active = index % 2 == 1;
                let n = if active { 2 } else { 1 };
                *config = String::from_utf8(config.clone())
                    .unwrap()
                    .replace(
                        &format!("192.0.2.{n} "),
                        &format!("192.0.2.{} ", offset + n),
                    )
                    .into_bytes();
                let primary = format!("192.0.2.{}", offset + 2);
                let backup = format!("192.0.2.{}", offset + 1);
                if hsrp {
                    let row = &mut sections.get_mut("hsrp").unwrap().0;
                    let head = std::str::from_utf8(row)
                        .unwrap()
                        .split("Vl10")
                        .next()
                        .unwrap();
                    let role = if active {
                        format!("Active local {backup}")
                    } else {
                        format!("Standby {primary} local")
                    };
                    *row =
                        format!("{head}Vl10        1    100 P {role} 192.0.2.126\n").into_bytes();
                } else {
                    let row = &mut sections.get_mut("vrrp_detail").unwrap().0;
                    *row = String::from_utf8(row.clone())
                        .unwrap()
                        .replace("192.0.2.2", &primary)
                        .into_bytes();
                }
            }
            let kind = if hsrp { "standby" } else { "vrrp" };
            let edit = Layer::Source(SourcePatch::MergeSnippet {
                device: "acc1".into(),
                section: "config".into(),
                text: format!("interface Vlan10\n {kind} 1 preempt\n {kind} 1 priority 200\n"),
            });
            gateway_owners(
                &inputs,
                std::slice::from_ref(&edit),
                if duplicate { [None; 4] } else { PREEMPTED },
            );
            let e = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[edit]).unwrap();
            for d in ["acc1", "acc2"] {
                assert_eq!(
                    e.notes[d]
                        .iter()
                        .any(|n| n.contains("active router not known")),
                    duplicate,
                    "{kind} {d} {:?}",
                    e.notes[d]
                );
            }
            if !duplicate {
                assert!(owns_gateway(&frame(e, "acc1", 10, GROUP_MAC), "acc1"));
            }
        }
    }
}

#[test]
fn a_global_bpdu_guard_default_keeps_switch_ports_decided() {
    for line in [
        "spanning-tree portfast bpduguard default",
        "spanning-tree pathcost method long",
        "spanning-tree loopguard default",
        "spanning-tree logging",
    ] {
        let config = String::from_utf8(acc1_clean()).unwrap().replace(
            "spanning-tree extend system-id",
            &format!("spanning-tree extend system-id\n{line}"),
        );
        let t = with_host(campus_with(config.as_bytes()));
        let (verdict, steps) = only(&query(
            &t,
            "acc1",
            "GigabitEthernet1/0/2",
            "192.0.2.50",
            "198.51.100.1",
        ));
        assert_eq!(verdict, VerdictKind::Deliver, "{line}: {steps:#?}");
    }

    for long in [false, true] {
        crate::spanning_tree::compare_path_cost_after_member_loss(long);
    }
}

#[test]
fn an_iosxe_hsrp_router_with_equal_priority_does_not_preempt() {
    let mut inputs = gateway_pairs();
    for input in inputs.iter_mut().take(2) {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        let row = &mut sections.get_mut("hsrp").unwrap().0;
        let mut text = String::from_utf8(row.clone())
            .unwrap()
            .replace("110 P", "100  ");
        if name == "acc1" {
            *config = String::from_utf8(config.clone())
                .unwrap()
                .replace("192.0.2.1 255.", "192.0.2.3 255.")
                .into_bytes();
            text = text.replace("local           192.0.2.2", "192.0.2.2       local");
        } else {
            text = text.replace("local           192.0.2.2", "local           192.0.2.3");
        }
        *row = text.into_bytes();
    }
    for (priority, holder) in [(100, "acc2"), (101, "acc1")] {
        let layers = [Layer::Source(SourcePatch::MergeSnippet {
            device: "acc1".into(),
            section: "config".into(),
            text: format!("interface Vlan10\n standby 1 preempt\n standby 1 priority {priority}\n"),
        })];
        gateway_owners(
            &inputs,
            &layers,
            if priority == 100 {
                INCUMBENTS
            } else {
                PREEMPTED
            },
        );
        let e =
            assemble_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap();
        for d in ["acc1", "acc2", "acc3", "acc4"] {
            assert!(
                !e.notes[d]
                    .iter()
                    .any(|n| n.contains("active router not known")),
                "{:?}",
                e.notes[d]
            );
        }
        // Inject on the switch being checked. The fixed host fixture
        // attaches to acc1 only, even when acc2 is the incumbent.
        let a = frame(e, holder, 10, GROUP_MAC);
        assert!(owns_gateway(&a, holder), "{:?}", show(&a));
    }
}

#[test]
fn a_standby_attachment_and_two_active_routers_keep_the_gateway_internal() {
    use rsim_ingest::collected::{NeighbourRow, RouteRow, row_span};
    for dual in [false, true] {
        let mut pair = gateway_pairs();
        pair.truncate(2);
        for (index, input) in pair.iter_mut().enumerate() {
            let Input::Iosxe { name, sections, .. } = input else {
                unreachable!()
            };
            let (state, active, standby) = match (dual, index) {
                (true, _) => ("Active", "local", "unknown"),
                (false, 0) => ("Standby", "192.0.2.2", "local"),
                _ => ("Active", "local", "192.0.2.1"),
            };
            let text = format!(
                "Interface   Grp  Pri P State   Active          Standby         Virtual IP\nVl10        1    100   {state:<7} {active:<15} {standby:<15} 192.0.2.126\n"
            );
            sections.insert("hsrp".into(), (text.into_bytes(), format!("{name}/hsrp")));
        }
        let a = frame(assemble(pair.clone()), "acc1", 10, GROUP_MAC);
        assert_eq!(owns_gateway(&a, "acc1"), dual, "{:?}", show(&a));
        let peer = frame(assemble(pair.clone()), "acc2", 10, GROUP_MAC);
        assert!(owns_gateway(&peer, "acc2"), "{:?}", show(&peer));
        if !dual {
            let (kind, trace) = only(&a);
            assert_eq!(kind, VerdictKind::Unknown, "{trace:?}");
            assert!(has(&trace, "acc1/mac-miss"), "{trace:?}");
            assert!(!owns_gateway(&peer, "acc1"));
        }
        // A separate router learned a gateway MAC on its untraced WAN.
        // No switch handoff is proven there. Its next hop can still be
        // identified as internal even while both switches claim it.
        for (ip, mac, kind) in [
            ("192.0.2.126", GROUP_MAC, VerdictKind::Unknown),
            ("192.0.2.125", "00:00:5e:00:53:ed", VerdictKind::Exit),
        ] {
            let mut inputs = pair.clone();
            let mut collected = Collected::default();
            collected.routes.push(RouteRow {
                vrf: "default".into(),
                prefix: "0.0.0.0/0".into(),
                protocol: "static".into(),
                selected: true,
                next_hop: Some(ip.into()),
                interface: Some("eth1".into()),
                kind: Some("forward".into()),
                active: Some(true),
                distance: Some(1),
                metric: Some(0),
                span: row_span("wan", "routes", "b1", 0),
            });
            collected.neighbours.push(NeighbourRow {
                interface: "eth1".into(),
                ip: ip.into(),
                mac: Some(mac.into()),
                state: Some("REACHABLE".into()),
                span: row_span("wan", "neighbours", "b2", 0),
            });
            inputs.push(Input::Vyos{name:"wan".into(),file:"wan/config".into(),collected,
                config:br#"{"interfaces":{"ethernet":{"eth0":{"address":["198.18.0.1/24"]},"eth1":{"address":["192.0.2.120/25"]}}}}"#.to_vec()});
            let t = twin_of(assemble(inputs));
            let (actual, steps) = only(&query(&t, "wan", "eth0", "198.18.0.4", "203.0.113.1"));
            assert_eq!(actual, kind, "dual active {dual}, {ip}: {steps:?}");
            assert!(has(&steps, "wan/out/eth1"), "{steps:?}");
        }
    }
}

fn routed_channel(mode: &str, minimum: &str, summary: Option<&str>) -> Input {
    let config = format!(
        "hostname edge
ip routing
interface Port-channel1
{minimum} ip address 198.51.100.1 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/0/0
 channel-group 1 mode {mode}
 no shutdown
!
interface GigabitEthernet0/0/1
 channel-group 1 mode {mode}
 no shutdown
!
interface GigabitEthernet0/0/2
 ip address 192.0.2.1 255.255.255.0
 no shutdown
!
"
    );
    let interfaces = [
        ("Port-channel1", 3),
        ("GigabitEthernet0/0/0", 0),
        ("GigabitEthernet0/0/1", 1),
        ("GigabitEthernet0/0/2", 2),
    ]
    .map(|(name, n)| {
        format!(
            "{name} is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 0000.5e00.531{n} (bia 0000.5e00.531{n})
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation ARPA, loopback not set
"
        )
    })
    .join("");
    let protocol = if mode == "on" { "-" } else { "LACP" };
    let members = format!(
        "Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n1      Po1(RU)         {protocol}      Gi0/0/0(P)     Gi0/0/1(P)\n"
    );
    let rib = "Gateway of last resort is not set\n\nC        198.51.100.0/30 is directly connected, Port-channel1\nL        198.51.100.1/32 is directly connected, Port-channel1\nC        192.0.2.0/24 is directly connected, GigabitEthernet0/0/2\nL        192.0.2.1/32 is directly connected, GigabitEthernet0/0/2\n";
    xe(
        "edge",
        config.as_bytes(),
        text_sections(
            "edge",
            &[
                ("interfaces", &interfaces),
                ("bundle_members", summary.unwrap_or(&members)),
                (
                    "arp",
                    "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\nInternet  192.0.2.2               0   0000.5e00.53c8  ARPA   GigabitEthernet0/0/2\n",
                ),
                ("rib_global", rib),
            ],
        ),
    )
}

/// IOS XE 17.x routers use 'lacp min-bundle'. A Catalyst uses
/// 'port-channel min-links'. Both count active bundled links only.
#[test]
fn the_iosxe_lacp_minimum_withdraws_a_routed_channel_after_a_cable_loss() {
    for (mode, minimum, failed) in [
        ("active", " lacp min-bundle 2\n", true),
        ("passive", " lacp min-bundle 2\n", true),
        ("active", " port-channel min-links 2\n", true),
        ("active", " lacp min-bundle 1\n", false),
        ("on", "", false),
    ] {
        let input = routed_channel(mode, minimum, None);
        for loss in [false, true] {
            let layers = if loss {
                vec![Layer::link_down("edge:GigabitEthernet0/0/0").unwrap()]
            } else {
                vec![]
            };
            let e = assemble_scenario(
                vec![input.clone()],
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers,
            )
            .unwrap();
            assert_eq!(
                e.channel_min_links
                    .get(&("edge".into(), "Port-channel1".into()))
                    .copied()
                    .unwrap_or(1),
                if failed { 2 } else { 1 },
                "{mode} {minimum}"
            );
            let t = twin_of(e);
            let ask = |dst| only(&query(&t, "edge", "GigabitEthernet0/0/2", "192.0.2.2", dst));
            let (verdict, steps) = ask("198.51.100.1");
            assert_eq!(
                verdict,
                if loss && failed {
                    VerdictKind::Drop
                } else {
                    VerdictKind::Deliver
                },
                "{mode} {minimum} {steps:?}"
            );
            assert_eq!(ask("192.0.2.1").0, VerdictKind::Deliver);
        }
    }
}

#[test]
fn an_xe_hot_standby_replaces_the_failed_active_link_and_preserves_the_reply() {
    for (first, second, standby, survives) in [
        ("P", "H", 1, true),
        ("bndl", "hot-sby", 1, true),
        ("H", "P", 0, true),
        ("P", "susp", 1, false),
    ] {
        let summary = format!("1 Po1(RU) LACP Gi0/0/0({first}) Gi0/0/1({second})");
        let input = routed_channel("active", " lacp max-bundle 1\n", Some(&summary));
        let active = 1 - standby;
        for (cuts, live) in [
            (vec![], true),
            (vec![active], survives),
            (vec![standby], true),
            (vec![active, standby], false),
            (vec![standby, active], false),
        ] {
            let layers: Vec<_> = cuts
                .iter()
                .map(|n| Layer::link_down(&format!("edge:GigabitEthernet0/0/{n}")).unwrap())
                .collect();
            let e = assemble_scenario(
                vec![input.clone()],
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers,
            )
            .unwrap();
            let t = twin_of(e);
            let request = Header::request(ip("192.0.2.2"), ip("198.51.100.1"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443)
                .with_tcp_flags(0x02);
            let q = Query::path(&t, &request).with_ingress("edge", "GigabitEthernet0/0/2");
            let answer = Executor::new(&t).run(&q).unwrap();
            let (kind, steps) = only(&answer);
            assert_eq!(
                kind,
                if live {
                    VerdictKind::Deliver
                } else {
                    VerdictKind::Drop
                },
                "{summary} {cuts:?} {steps:?}"
            );
            assert_eq!(answer.replies.len(), usize::from(live));
            if live {
                let branch = answer.branches().next().unwrap();
                assert_eq!(
                    (branch.run, branch.end),
                    (answer.replies[0].run, Some(answer.replies[0].end))
                );
                let reply = answer.reply_of(branch.index).unwrap();
                let (kind, steps) = only(reply);
                assert_eq!(kind, VerdictKind::Unknown, "{summary} {cuts:?} {steps:?}");
                let terminal = *reply.branches().next().unwrap().steps.last().unwrap();
                assert_eq!(terminal.function.as_str(), "edge/out/GigabitEthernet0/0/2");
                assert_eq!(terminal.reason.code, rsim_core::ReasonCode::NoLink);
                let expected = Header::request(ip("198.51.100.1"), ip("192.0.2.2"), PROTO_TCP)
                    .with_src_port(443)
                    .with_dst_port(40000);
                use rsim_core::HeaderField::*;
                let fields = [SrcIp, DstIp, SrcPort, DstPort, Protocol];
                assert_eq!(
                    terminal.output.project(&fields),
                    PacketSet::single(terminal.output.arena(), &expected).project(&fields)
                );
                assert!(says(&steps, "GigabitEthernet0/0/2"), "{steps:?}");
            }
            assert_eq!(
                only(&query(
                    &t,
                    "edge",
                    "GigabitEthernet0/0/2",
                    "192.0.2.2",
                    "192.0.2.1"
                ))
                .0,
                VerdictKind::Deliver
            );
        }
    }
}

#[test]
fn a_paired_hot_standby_preserves_the_single_gateway_on_either_end_of_the_cut() {
    let mut inputs = gateway_pairs();
    inputs.truncate(2);
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        *config = String::from_utf8_lossy(config)
            .replace(
                "interface Port-channel1\n",
                "interface Port-channel1\n lacp max-bundle 1\n",
            )
            .into_bytes();
        let interfaces = &mut sections.get_mut("interfaces").unwrap().0;
        *interfaces = String::from_utf8_lossy(interfaces)
            .replace("BW 2000000 Kbit/sec", "BW 1000000 Kbit/sec")
            .into_bytes();
        let state = if name == "acc1" {
            "Standby 192.0.2.2 local"
        } else {
            "Active local 192.0.2.1"
        };
        let hsrp = format!(
            "Interface Grp Pri P State Active Standby Virtual IP\nVl10 1 100   {state} 192.0.2.126\n"
        );
        // A single forwarding trunk links the two bridges. acc1 is
        // root, while acc2 owns the virtual MAC. Only one gigabit
        // member contributes to the short path cost of four.
        let (bridge, root_path, role) = if name == "acc1" {
            (
                "0000.5e01.5381",
                "             This bridge is the root",
                "Desg",
            )
        } else {
            (
                "0000.5e02.5381",
                "             Cost        4\n             Port        25 (Port-channel1)",
                "Root",
            )
        };
        let mut stp = String::new();
        for vlan in [10, 20, 99] {
            let priority = 32768 + vlan;
            stp.push_str(&format!(
                "VLAN{vlan:04}
  Spanning tree enabled protocol rstp
  Root ID    Priority    {priority}
             Address     0000.5e01.5381
{root_path}
  Bridge ID  Priority    {priority}  (priority 32768 sys-id-ext {vlan})
             Address     {bridge}
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Po1                 {role} FWD 4         128.25   P2p\n"
            ));
            if vlan == 10 {
                stp.push_str("Gi1/0/1             Desg FWD 4         128.1    P2p Edge\nGi1/0/2             Desg FWD 4         128.2    P2p Edge\n");
            }
        }
        sections.extend(text_sections(
            name,
            &[
                ("bundle_members", "1 Po1(SU) LACP Gi1/0/47(P) Gi1/0/48(H)\n"),
                ("hsrp", &hsrp),
                // The standby forwards to the virtual MAC over Po1.
                // The active peer terminates it on Vlan10.
                ("mac_table", if name=="acc1" {
                    "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n  10    0000.5e00.53a9    DYNAMIC     Po1\nTotal Mac Addresses for this criterion: 1\n"
                } else {
                    "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n  10    0000.5e00.53a9    STATIC      Vl10\nTotal Mac Addresses for this criterion: 1\n"
                }),
                ("spanning_tree", &stp),
            ],
        ));
    }
    let end = |d: &str, port| (d.to_string(), format!("GigabitEthernet1/0/{port}"));
    for layer in [
        None,
        Some(("acc1", 47)),
        Some(("acc2", 47)),
        Some(("acc1", 48)),
    ] {
        let layers: Vec<_> = layer
            .into_iter()
            .map(|(d, port)| Layer::link_down(&format!("{d}:GigabitEthernet1/0/{port}")).unwrap())
            .collect();
        let e =
            assemble_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap();
        for port in [47, 48] {
            for (here, far) in [("acc1", "acc2"), ("acc2", "acc1")] {
                let cable = end(here, port);
                let present = layer.is_none_or(|(_, p)| p != port);
                assert_eq!(
                    e.channels.contains_key(&cable),
                    present,
                    "{layer:?} {cable:?}"
                );
                assert_eq!(
                    e.member_links.get(&cable).cloned(),
                    present.then(|| end(far, port)),
                    "{layer:?} {cable:?}"
                );
            }
        }
        let active = if layer.is_some_and(|(_, port)| port == 47) {
            48
        } else {
            47
        };
        assert_eq!(
            e.member_links.get(&end("acc1", active)),
            Some(&end("acc2", active))
        );
        assert_eq!(
            e.links[&("acc1".into(), "Port-channel1".into())],
            [("acc2".into(), "Port-channel1".into())]
        );
        let answer = frame(e, "acc1", 10, GROUP_MAC);
        let trace = show(&answer);
        assert_eq!(trace.len(), 1, "{trace:?}");
        let path = &trace[0].1;
        let pos = |f: &str| {
            path.iter()
                .position(|s| s.starts_with(f))
                .unwrap_or_else(|| panic!("{layer:?} {f} {path:?}"))
        };
        assert!(pos("acc1/port/Port-channel1/out ") < pos("acc2/port/Port-channel1/in "));
        assert!(pos("acc2/port/Port-channel1/in ") < pos("acc2/handoff/Vlan10 "));
        assert!(!owns_gateway(&answer, "acc1"), "{:?}", show(&answer));
        assert!(owns_gateway(&answer, "acc2"), "{:?}", show(&answer));
    }
}

#[test]
fn xr_standby_only_contributes_bandwidth_when_it_takes_the_active_slot() {
    for (role, n, survives) in [("Standby", 1, true), ("Configured", 0, false)] {
        let rows = format!(
            "Bundle-Ether10
  Status: Up
  Local links <active/standby/configured>: 1 / {n} / 2
  Minimum active links / bandwidth: 1 / 1000000 kbps
  Maximum active links: 1
  Gi0/0/0/0 Local Active 0x0001, 0x0001 1000000
  Gi0/0/0/1 Local {role} 0x0002, 0x0002 1000000\n"
        );
        let mut router = pe1_with_bundles(&rows);
        let Input::Iosxr {
            config, sections, ..
        } = &mut router
        else {
            unreachable!()
        };
        *config = b"hostname pe1
interface Bundle-Ether10
 ipv4 address 198.51.100.1 255.255.255.252
 bundle minimum-active bandwidth 1000000
 bundle maximum-active links 1 hot-standby
!
interface GigabitEthernet0/0/0/0
 bundle id 10 mode active
 bundle port-priority 1
!
interface GigabitEthernet0/0/0/1
 bundle id 10 mode active
 bundle port-priority 2
!
interface GigabitEthernet0/0/0/3
 ipv4 address 203.0.113.2 255.255.255.0
!
end
"
        .to_vec();
        sections.retain(|name, _| {
            matches!(
                name.as_str(),
                "rib" | "interfaces" | "arp" | "bundle_members"
            )
        });
        let interfaces = &mut sections.get_mut("interfaces").unwrap().0;
        *interfaces = String::from_utf8_lossy(interfaces)
            .split("\n\n")
            .filter(|block| {
                [
                    "Bundle-Ether10",
                    "GigabitEthernet0/0/0/0",
                    "GigabitEthernet0/0/0/1",
                    "GigabitEthernet0/0/0/3",
                ]
                .iter()
                .any(|name| block.contains(&format!("{name} is up")))
            })
            .collect::<Vec<_>>()
            .join("\n\n")
            .replace("20000000 Kbit", "1000000 Kbit")
            .replace("20000Mb/s", "1000Mb/s")
            .into_bytes();
        let rib = &mut sections.get_mut("rib").unwrap().0;
        let original = std::str::from_utf8(rib).unwrap();
        let mut local = original
            .split_once("Gateway of last resort")
            .unwrap()
            .0
            .to_string();
        local.push_str("Gateway of last resort is not set\n\n");
        for line in original.lines() {
            if (line.starts_with("C ") || line.starts_with("L "))
                && (line.ends_with("Bundle-Ether10") || line.ends_with("GigabitEthernet0/0/0/3"))
            {
                local.push_str(line);
                local.push('\n');
            }
        }
        *rib = local.into_bytes();
        for (loss, live) in [(None, true), (Some(0), survives), (Some(1), true)] {
            let layers: Vec<_> = loss
                .into_iter()
                .map(|port| Layer::link_down(&format!("pe1:GigabitEthernet0/0/0/{port}")).unwrap())
                .collect();
            let e = assemble_scenario(
                vec![router.clone()],
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers,
            )
            .unwrap();
            let twin = twin_of(e);
            let ask = |dst| {
                only(&query(
                    &twin,
                    "pe1",
                    "GigabitEthernet0/0/0/3",
                    "203.0.113.10",
                    dst,
                ))
            };
            let (kind, steps) = ask("198.51.100.1");
            assert_eq!(
                kind,
                if live {
                    VerdictKind::Deliver
                } else {
                    VerdictKind::Drop
                },
                "{role} {loss:?} {steps:?}"
            );
            assert_eq!(ask("203.0.113.2").0, VerdictKind::Deliver);
        }
    }
}

/// The same carrier is up with either LACP result. Only the negotiated
/// state of the second cable distinguishes the two possible completions.
#[test]
fn the_surviving_member_decides_local_ownership_and_the_reply() {
    use VerdictKind::{Deliver, Drop, Unknown};
    let lost = Layer::link_down("edge:GigabitEthernet0/0/0").unwrap();
    for (summary, outcome, partial) in [
        ("1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(P)", Deliver, false),
        ("1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(x)", Unknown, false),
        ("1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(D)", Drop, false),
        ("1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(", Unknown, true),
        (
            "1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(P) Gi0/0/1(D)",
            Unknown,
            false,
        ),
        (
            "1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(D) Gi0/0/1(P)",
            Unknown,
            false,
        ),
        ("1 Po1(RX) LACP Gi0/0/0(P) Gi0/0/1(P)", Deliver, false),
        ("1 Po1(RX) LACP Gi0/0/0(P) Gi0/0/1(D)", Drop, false),
        ("1 Po1(RX) LACP Gi0/0/0(P) Gi0/0/1(x)", Unknown, false),
        ("1 Po1(RX) LACP Gi0/0/0(P) Gi0/0/1(", Unknown, true),
        ("1 Po1(RUD) LACP Gi0/0/0(P) Gi0/0/1(P)", Deliver, false),
        ("1 Po1(RUD) LACP Gi0/0/0(P) Gi0/0/1(D)", Drop, false),
        ("1 Po1(RUD) LACP Gi0/0/0(P) Gi0/0/1(x)", Unknown, false),
        ("1 Po1(RUD) LACP Gi0/0/0(P) Gi0/0/1(", Unknown, true),
        (
            "Number of channel-groups in use: 2\n2 Po2(RU) LACP Gi0/0/4(P)",
            Unknown,
            true,
        ),
        (
            "Number of channel-groups in use: 2\n1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(P)",
            Deliver,
            true,
        ),
    ] {
        for minimum in [1, 2] {
            let line = format!(" lacp min-bundle {minimum}\n");
            let input = routed_channel("active", &line, Some(summary));
            let e = assemble_scenario(
                vec![input],
                &BTreeMap::new(),
                &BTreeMap::new(),
                std::slice::from_ref(&lost),
            )
            .unwrap();
            assert_eq!(
                e.unread_sections
                    .get("edge")
                    .is_some_and(|s| s.contains("bundle_members")),
                partial,
                "{summary}"
            );
            let t = twin_of(e);
            let request = Header::request(ip("192.0.2.2"), ip("198.51.100.1"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443)
                .with_tcp_flags(0x02);
            let q = Query::path(&t, &request).with_ingress("edge", "GigabitEthernet0/0/2");
            let answer = Executor::new(&t).run(&q).unwrap();
            let expected = if minimum == 1 { outcome } else { Drop };
            let paths = show(&answer);
            assert_eq!(
                answer.single_summary().unwrap().kind(),
                Some(expected),
                "{summary} min {minimum}: {paths:?}"
            );
            assert_eq!(
                paths.len(),
                if expected == Unknown { 2 } else { 1 },
                "{paths:?}"
            );
            assert_eq!(
                answer.replies.len(),
                usize::from(expected != Drop),
                "{paths:?}"
            );
            for b in answer.branches() {
                if b.verdict.kind() == Deliver {
                    let reply = answer
                        .reply_of(b.index)
                        .expect("a reply on the client interface");
                    let (_, steps) = only(reply);
                    assert!(says(&steps, "GigabitEthernet0/0/2"), "{steps:?}");
                } else {
                    assert_eq!(b.verdict.kind(), Drop);
                    assert!(answer.reply_for(&b).is_none(), "{summary}");
                }
            }
            if expected == Unknown {
                for b in answer.branches() {
                    let trace = &paths[b.index].1;
                    assert!(says(trace, "0 to 1 active members"), "{trace:?}");
                    assert!(
                        b.steps
                            .iter()
                            .flat_map(|step| &step.provenance)
                            .any(|span| span.file.contains("bundle_members")),
                        "{trace:?}"
                    );
                }
            }
            let control = query(&t, "edge", "GigabitEthernet0/0/2", "192.0.2.2", "192.0.2.1");
            assert_eq!(only(&control).0, Deliver);
        }
    }
}

#[test]
fn etherchannel_detail_recovers_the_survivor_in_the_same_observation_only() {
    use VerdictKind::{Deliver, Drop, Unknown};
    let lost = Layer::link_down("edge:GigabitEthernet0/0/0").unwrap();
    for (status, group, expected) in [
        ("Up Mstr In-Bndl", 1, Deliver),
        ("Down", 1, Drop),
        ("Up Mstr In-Bndl", 2, Unknown),
    ] {
        let mut input = routed_channel(
            "active",
            " lacp min-bundle 1\n",
            Some("1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(x)"),
        );
        let Input::Iosxe { sections, .. } = &mut input else {
            unreachable!()
        };
        let detail = format!(
            "Port: Gi0/0/1\nPort state = {status}\nChannel group = {group} Mode = Active\n"
        );
        sections.insert(
            "bundle_detail".into(),
            (detail.into_bytes(), "edge/bundle_detail".into()),
        );
        let e = assemble_scenario(
            vec![input],
            &BTreeMap::new(),
            &BTreeMap::new(),
            std::slice::from_ref(&lost),
        )
        .unwrap();
        let t = twin_of(e);
        let ask = |dst| query(&t, "edge", "GigabitEthernet0/0/2", "192.0.2.2", dst);
        let owner = ask("198.51.100.1");
        assert_eq!(
            owner.single_summary().unwrap().kind(),
            Some(expected),
            "{status} {group}"
        );
        if expected == Unknown {
            let mut cases = show(&owner)
                .into_iter()
                .map(|(kind, _)| kind)
                .collect::<Vec<_>>();
            cases.sort();
            assert_eq!(cases, [Deliver, Drop]);
        } else {
            assert_eq!(only(&owner).0, expected);
        }
        assert_eq!(only(&ask("192.0.2.1")).0, Deliver);
    }

    // Go through the snapshot reader. The old active detail stays stored
    // for diagnostics, while only a fresh detail may repair a partial summary.
    use rsim_store::{
        Class, DeviceUpdate, Format, HaSetting, Keys, SectionEntry, SectionStatus, Store,
    };
    use rsim_test_support::fixture_store::{random, temporary};
    let (dir, _) = temporary();
    let store = Store::open(dir.path().join("partial"), Keys::new(random(), random())).unwrap();
    let Input::Iosxe {
        config,
        mut sections,
        ..
    } = routed_channel(
        "active",
        " lacp min-bundle 1\n",
        Some("1 Po1(RU) LACP Gi0/0/0(P) Gi0/0/1(x)"),
    )
    else {
        unreachable!()
    };
    sections.insert("config".into(), (config, String::new()));
    for (round, status, expected) in [
        (1_u64, "Up Mstr In-Bndl", Deliver),
        (2, "Up Mstr In-Bndl", Unknown),
        (3, "Down", Drop),
        (4, "Up Mstr In-Bndl", Deliver),
    ] {
        let now = round * 60_000;
        let detail =
            format!("Port: Gi0/0/1\nPort state = {status}\nChannel group = 1 Mode = Active\n");
        sections.insert("bundle_detail".into(), (detail.into_bytes(), String::new()));
        let records = sections
            .iter()
            .map(|(name, (bytes, _))| {
                let blob = store.put_blob(bytes).unwrap();
                let stale = round == 2 && name == "bundle_detail";
                SectionEntry {
                    name: name.clone(),
                    command: name.clone(),
                    class: if name == "config" {
                        Class::Configuration
                    } else {
                        Class::Observation
                    },
                    format: Format::Text,
                    change_hash: (name != "bundle_members").then_some(blob),
                    blob: Some(blob),
                    status: if stale {
                        SectionStatus::Old {
                            error: "reply timed out".into(),
                        }
                    } else {
                        SectionStatus::Fresh
                    },
                    collected_at: Some(if stale { 60_000 } else { now }),
                }
            })
            .collect();
        let mut writer = store.begin(now).unwrap();
        writer
            .add(DeviceUpdate {
                device: "edge".into(),
                vendor: "iosxe".into(),
                collected_at: now,
                sections: records,
                tables: BTreeMap::new(),
                management_address: None,
                ssh_host_key: None,
                other_names: Vec::new(),
                ha: HaSetting::None,
            })
            .unwrap();
        writer.prepare().unwrap().unwrap().publish().unwrap();
        let snapshot = store.latest().unwrap().unwrap();
        let (inputs, skipped) = rsim_ingest::estate::inputs(&store, &snapshot).unwrap();
        assert_eq!(
            skipped
                .iter()
                .any(|s| s.contains("edge/bundle_detail: stale section not used")),
            round == 2,
            "{round} {skipped:?}"
        );
        let [Input::Iosxe { sections, .. }] = inputs.as_slice() else {
            panic!("no edge input")
        };
        assert_eq!(sections.contains_key("bundle_detail"), round != 2);
        let e = assemble_scenario(
            inputs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            std::slice::from_ref(&lost),
        )
        .unwrap();
        let t = twin_of(e);
        let ask = |dst| query(&t, "edge", "GigabitEthernet0/0/2", "192.0.2.2", dst);
        let owner = ask("198.51.100.1");
        assert_eq!(
            owner.single_summary().unwrap().kind(),
            Some(expected),
            "{round} {:?}",
            show(&owner)
        );
        assert_eq!(only(&ask("192.0.2.1")).0, Deliver);
        if round == 2 {
            let mut outcomes = Vec::new();
            for branch in owner.branches() {
                outcomes.push(branch.verdict.kind());
                let spans = branch
                    .steps
                    .iter()
                    .flat_map(|s| &s.provenance)
                    .collect::<Vec<_>>();
                assert!(
                    spans
                        .iter()
                        .any(|s| s.file.starts_with("edge/bundle_members@") && s.first_line == 1),
                    "{spans:?}"
                );
                assert!(
                    !spans
                        .iter()
                        .any(|s| s.file.starts_with("edge/bundle_detail@"))
                );
            }
            outcomes.sort();
            assert_eq!(outcomes, [Deliver, Drop]);
        }
    }
}

#[test]
fn xr_bundle_status_conflicts_only_affect_the_dependent_ingress() {
    let source = include_str!("../fixtures/iosxr/bundle_members.txt");
    for (status, expected) in [
        ("Up", VerdictKind::Deliver),
        ("Down", VerdictKind::Unknown),
        // The aggregate's own up line and both explicit Active rows
        // supply the evidence missing from this status line.
        ("Unread", VerdictKind::Deliver),
    ] {
        let text = source.replacen(
            "Status:                                    Up",
            &format!("Status: {status}"),
            1,
        );
        let mut router = pe1_with_bundles(&text);
        let Input::Iosxr { config, .. } = &mut router else {
            unreachable!()
        };
        *config = b"hostname pe1
interface Bundle-Ether10
 ipv4 address 198.51.100.1 255.255.255.252
 bundle minimum-active links 1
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
interface Loopback0
 ipv4 address 203.0.113.1 255.255.255.255
!
"
        .to_vec();
        let t = twin_of(assemble(vec![router]));
        for (port, sender, want) in [
            ("Bundle-Ether10", "198.51.100.2", expected),
            (
                "GigabitEthernet0/0/0/3",
                "203.0.113.4",
                VerdictKind::Deliver,
            ),
        ] {
            let answer = query(&t, "pe1", port, sender, "203.0.113.1");
            let (kind, steps) = only(&answer);
            assert_eq!(kind, want, "{status} {steps:?}");
            let path = answer.branches().next().unwrap();
            let ingress = path.steps.first().unwrap();
            assert_eq!(ingress.function.as_str(), format!("pe1/in/{port}"));
            assert!(
                ingress
                    .provenance
                    .iter()
                    .any(|s| s.file.as_ref() == "pe1/interfaces"),
                "{status} {port} {:?}",
                ingress.provenance
            );
            if kind == VerdictKind::Unknown {
                let spans = path
                    .steps
                    .iter()
                    .flat_map(|s| &s.provenance)
                    .collect::<Vec<_>>();
                for line in [2, 5, 6] {
                    assert!(
                        spans.iter().any(
                            |s| s.file.as_ref() == "pe1/bundle_members" && s.first_line == line
                        ),
                        "{status} {line} {spans:?}"
                    );
                }
                assert!(
                    !spans
                        .iter()
                        .any(|s| s.file.as_ref() == "pe1/bundle_members" && s.first_line >= 8)
                );
                assert!(
                    answer
                        .branches()
                        .next()
                        .unwrap()
                        .steps
                        .iter()
                        .flat_map(|s| &s.provenance)
                        .any(|span| span.file.contains("bundle_members")),
                    "{steps:?}"
                );
            }
        }
    }
}

#[test]
fn iosxe_lldp_disabled_and_empty_differ_even_with_a_cdp_table() {
    for (reply, comparable) in [
        ("% LLDP is not enabled\n", false),
        ("Total entries displayed: 0\n", true),
    ] {
        let mut sections = fixtures("edge1", "");
        sections.insert(
            "lldp".into(),
            (reply.as_bytes().to_vec(), "edge1/lldp".into()),
        );
        let sum = summary_of("edge1", EDGE1, &sections);
        assert!(sum.neighbour_protocols.contains("cdp"));
        assert_eq!(sum.neighbour_protocols.contains("lldp"), comparable);
        assert!(sum.neighbours.iter().all(|n| !n.span.file.contains("lldp")));
    }
}

mod channel_edits {
    use super::*;

    const LAN: &str = "GigabitEthernet0/0/2";
    const CLIENT: &str = "192.0.2.2";
    const LOCAL: &str = "198.51.100.1";
    const REMOTE: &str = "198.51.100.2";

    fn interface(name: &str, mac: &str, address: &str, speed: u32, up: bool) -> String {
        let state = if up {
            "up, line protocol is up (connected)"
        } else {
            "down, line protocol is down (notconnect)"
        };
        let hardware = if name == "Port-channel1" {
            "GEChannel"
        } else {
            "Gigabit Ethernet"
        };
        let numbered = if address.is_empty() {
            String::new()
        } else {
            format!("  Internet address is {address}\n")
        };
        format!(
            "{name} is {state}
  Hardware is {hardware}, address is {mac} (bia {mac})
{numbered}  MTU 1500 bytes, BW {speed}000 Kbit/sec, DLY 10 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation ARPA, loopback not set
  Full-duplex, {speed}Mb/s, link type is auto, media type is RJ45
"
        )
    }

    fn neighbour(port: usize, peer: &str, chassis: &str) -> String {
        format!(
            "------------------------------------------------
Local Intf: Gi0/0/{port}
Chassis id: {chassis}
Port id: Gi0/0/{port}
Port Description: link
System Name: {peer}
Time remaining: 110 seconds
System Capabilities: B,R
Enabled Capabilities: R
"
        )
    }

    // Independent captures after LACP converges. Both ends prefer the same
    // cable. With one available slot the other compatible cable is hot standby.
    // The client has a separate cable so its return path ends at a real owner.
    fn capture(max: u8, min: u8, preferred: usize, lost: Option<usize>) -> Vec<Input> {
        let arp_header = "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n";
        let rib_header = "Gateway of last resort is not set\n\n";
        let mut inputs = Vec::new();
        for (device, id, peer, other) in [("edge", 1, "core", 2), ("core", 2, "edge", 1)] {
            let mut config = format!(
                "hostname {device}
ip routing
interface Port-channel1
 lacp max-bundle {max}
 lacp min-bundle {min}
 ip address 198.51.100.{id} 255.255.255.252
 no shutdown
!
"
            );
            let active = if lost.is_some() { 1 } else { max };
            assert!(
                active >= min,
                "this capture describes an operational channel"
            );
            let mut interfaces = interface(
                "Port-channel1",
                &format!("0000.5e00.53{id}3"),
                &format!("198.51.100.{id}/30"),
                1000 * u32::from(active),
                true,
            );
            let mut lldp = String::new();
            let mut summary = String::from(
                "Number of channel-groups in use: 1
Number of aggregators: 1
Group  Port-channel  Protocol    Ports
------+-------------+-----------+-----------------------------------------------
1      Po1(RU)         LACP     ",
            );
            for n in 0..2 {
                let name = format!("GigabitEthernet0/0/{n}");
                let priority = if n == preferred { 1 } else { 2 };
                config.push_str(&format!(
                    "interface {name}
 no ip address
 channel-group 1 mode active
 lacp port-priority {priority}
 no shutdown
!
"
                ));
                let up = lost != Some(n);
                interfaces.push_str(&interface(
                    &name,
                    &format!("0000.5e00.53{id}{n}"),
                    "",
                    1000,
                    up,
                ));
                if up {
                    lldp.push_str(&neighbour(n, peer, &format!("0000.5e00.53{other}3")));
                }
                let flag = if !up {
                    'D'
                } else if max == 1 && n != preferred && lost.is_none() {
                    'H'
                } else {
                    'P'
                };
                summary.push_str(&format!(" Gi0/0/{n}({flag})"));
            }
            summary.push('\n');
            let mut rib = format!(
                "{rib_header}C        198.51.100.0/30 is directly connected, Port-channel1
L        198.51.100.{id}/32 is directly connected, Port-channel1
"
            );
            let mut arp = format!(
                "{arp_header}Internet  198.51.100.{other}            1   0000.5e00.53{other}3  ARPA   Port-channel1\n"
            );
            if device == "edge" {
                config.push_str(&format!(
                    "interface {LAN}\n ip address 192.0.2.1 255.255.255.0\n no shutdown\n!\n"
                ));
                interfaces.push_str(&interface(
                    LAN,
                    "0000.5e00.5312",
                    "192.0.2.1/24",
                    1000,
                    true,
                ));
                lldp.push_str(&neighbour(2, "client", "0000.5e00.5332"));
                rib.push_str(&format!("C        192.0.2.0/24 is directly connected, {LAN}\nL        192.0.2.1/32 is directly connected, {LAN}\n"));
                arp.push_str(&format!(
                    "Internet  192.0.2.2               0   0000.5e00.5332  ARPA   {LAN}\n"
                ));
            } else {
                config.push_str("ip route 192.0.2.0 255.255.255.0 198.51.100.1\n");
                rib.push_str("S        192.0.2.0/24 [1/0] via 198.51.100.1\n");
            }
            config.push_str("end\n");
            let count = lldp.matches("Local Intf:").count();
            lldp.push_str(&format!("Total entries displayed: {count}\n"));
            inputs.push(xe(
                device,
                config.as_bytes(),
                text_sections(
                    device,
                    &[
                        ("interfaces", &interfaces),
                        ("rib_global", &rib),
                        ("arp", &arp),
                        ("lldp", &lldp),
                        ("bundle_members", &summary),
                    ],
                ),
            ));
        }
        let config = format!(
            "hostname client\nip routing\ninterface {LAN}\n ip address 192.0.2.2 255.255.255.0\n no shutdown\n!\nend\n"
        );
        inputs.push(xe("client", config.as_bytes(), text_sections("client", &[
            ("interfaces", &interface(LAN,"0000.5e00.5332","192.0.2.2/24",1000,true)),
            ("rib_global", &format!("{rib_header}C        192.0.2.0/24 is directly connected, {LAN}\nL        192.0.2.2/32 is directly connected, {LAN}\n")),
            ("arp",&format!("{arp_header}Internet  192.0.2.1               0   0000.5e00.5312  ARPA   {LAN}\n")),
            ("lldp",&format!("{}Total entries displayed: 1\n",neighbour(2,"edge","0000.5e00.5312"))),
        ])));
        inputs
    }

    fn edits(max: u8, min: u8) -> Vec<Layer> {
        let settings = if max == 1 {
            format!(" lacp min-bundle {min}\n lacp max-bundle {max}\n")
        } else {
            format!(" lacp max-bundle {max}\n lacp min-bundle {min}\n")
        };
        ["edge", "core"]
            .into_iter()
            .map(|device| {
                Layer::Source(SourcePatch::MergeSnippet {
                    device: device.into(),
                    section: "config".into(),
                    text: format!("interface Port-channel1\n{settings}"),
                })
            })
            .collect()
    }

    fn cut(device: &str, member: usize) -> Layer {
        Layer::link_down(&format!("{device}:GigabitEthernet0/0/{member}")).unwrap()
    }

    fn probe(twin: &Twin, dst: &str, live: bool) {
        let request = Header::request(ip(CLIENT), ip(dst), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(0x02);
        let q = Query::path(twin, &request).with_ingress("edge", LAN);
        let answer = Executor::new(twin).run(&q).unwrap();
        delta::assert_reply_coverage(&answer);
        let (kind, steps) = only(&answer);
        assert_eq!(
            kind,
            if live {
                VerdictKind::Deliver
            } else {
                VerdictKind::Drop
            },
            "{dst} {steps:?}"
        );
        assert_eq!(answer.replies.len(), usize::from(live));
        let branch = answer.branches().next().unwrap();
        if !live {
            assert!(answer.reply_of(branch.index).is_none());
            return;
        }
        let owner = if dst == REMOTE {
            "core/deliver"
        } else {
            "edge/deliver"
        };
        assert!(has(&steps, owner), "{dst} {steps:?}");
        let reply = answer.reply_of(branch.index).unwrap();
        let (kind, back) = only(reply);
        assert_eq!(kind, VerdictKind::Deliver, "{dst} {back:?}");
        assert!(
            has(&back, "edge/out/GigabitEthernet0/0/2") && has(&back, "client/deliver"),
            "{dst} {back:?}"
        );
        if dst == REMOTE {
            assert!(
                has(&steps, "edge/out/Port-channel1") && has(&steps, "core/handoff/Port-channel1"),
                "{steps:?}"
            );
            assert!(
                has(&back, "core/out/Port-channel1") && has(&back, "edge/handoff/Port-channel1"),
                "{back:?}"
            );
        }
        let tuple = reply
            .branches()
            .next()
            .unwrap()
            .packets
            .witness()
            .unwrap()
            .current;
        assert_eq!(tuple.src_ip, FieldValue::Known(ip(dst)));
        assert_eq!(tuple.dst_ip, FieldValue::Known(ip(CLIENT)));
        assert_eq!(tuple.src_port, FieldValue::Known(443));
        assert_eq!(tuple.dst_port, FieldValue::Known(40000));
        assert_eq!(tuple.tcp_flags, FieldValue::Known(0x12));
    }

    fn check(e: Estate, live: bool, lost: Option<usize>) {
        if live {
            for n in 0..2 {
                let port = format!("GigabitEthernet0/0/{n}");
                let edge = ("edge".to_owned(), port.clone());
                let core = ("core".to_owned(), port);
                assert_eq!(
                    e.member_links.get(&edge),
                    (lost != Some(n)).then_some(&core)
                );
                assert_eq!(
                    e.member_links.get(&core),
                    (lost != Some(n)).then_some(&edge)
                );
            }
        }
        let twin = twin_of(e);
        for endpoint in ["edge", "core"] {
            let connected = twin.functions().find_map(|f| {
                let any: &dyn std::any::Any = f.as_ref();
                let lookup = any.downcast_ref::<rsim_functions::RouteLookup>()?;
                if lookup.meta.device.as_str() != endpoint {
                    return None;
                }
                lookup
                    .tables
                    .get(&rsim_core::VrfId::new("default"))?
                    .get(&"198.51.100.0/30".parse().unwrap())
            });
            assert_eq!(
                connected.is_some(),
                live,
                "{endpoint}: connected channel prefix"
            );
        }
        probe(&twin, "192.0.2.1", true);
        probe(&twin, LOCAL, live);
        probe(&twin, REMOTE, live);
    }

    fn scenario(
        base: &[Input],
        layers: &[Layer],
        changed: &[&str],
        live: bool,
        lost: Option<usize>,
    ) {
        let e = delta::assemble_scenario_with_changes(
            base.to_vec(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            layers,
            changed,
        )
        .unwrap();
        check(e, live, lost);
    }

    // IOS XE 17.x EtherChannel, 1:1 redundancy. Losing the preferred
    // member activates the spare. Losing the spare preserves the active.
    #[test]
    fn lowering_the_cap_reselects_members_without_losing_the_routed_peer() {
        for preferred in [0, 1] {
            let base = capture(2, 1, preferred, None);
            check(assemble(base.clone()), true, None);
            let mut layers = edits(1, 1);
            check(assemble(capture(1, 1, preferred, None)), true, None);
            scenario(&base, &layers, &["edge", "core"], true, None);
            for (device, n) in [("edge", preferred), ("core", 1 - preferred)] {
                check(assemble(capture(1, 1, preferred, Some(n))), true, Some(n));
                let mut failed = layers.clone();
                failed.push(cut(device, n));
                scenario(&base, &failed, &["edge", "core"], true, Some(n));
                failed.push(cut(device, 1 - n));
                scenario(&base, &failed, &["edge", "core"], false, None);
            }
            layers.extend(edits(2, 1));
            scenario(&base, &layers, &[], true, None);
        }
    }

    #[test]
    fn raising_the_cap_reactivates_the_spare_before_checking_a_two_link_minimum() {
        let base = capture(1, 1, 0, None);
        check(assemble(base.clone()), true, None);
        check(assemble(capture(2, 2, 0, None)), true, None);
        let mut layers = edits(2, 2);
        scenario(&base, &layers, &["edge", "core"], true, None);
        for (device, n) in [("edge", 0), ("core", 1)] {
            let loss = cut(device, n);
            scenario(&base, std::slice::from_ref(&loss), &[], true, Some(n));
            let mut failed = layers.clone();
            failed.push(loss);
            scenario(&base, &failed, &["edge", "core"], false, Some(n));
            failed.extend(edits(2, 1));
            scenario(&base, &failed, &["edge", "core"], true, Some(n));
        }
        layers.extend(edits(1, 1));
        scenario(&base, &layers, &[], true, None);
    }
}
