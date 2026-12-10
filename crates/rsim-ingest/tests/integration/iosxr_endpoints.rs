//! The endpoints of the ARP rows of an IOS-XR sub-interface: the router
//! `xr1` with the sub-interface `GigabitEthernet0/0/0/0.20` of the dot1q tag
//! 20 on the trunk `GigabitEthernet1/0/3` of the Catalyst switch `acc1`, and
//! the host 192.0.2.140 on the access port `GigabitEthernet1/0/1` of acc1 in
//! VLAN 20. The sections of acc1 come from the IOS-XE switch fixtures.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::OnceLock;

use rsim_core::{FieldValue, Header, PROTO_TCP, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::Collected;
use rsim_ingest::estate::{Input, assemble};
use rsim_ingest::iosxe;

type Sections = BTreeMap<String, (Vec<u8>, String)>;

const ACC1: &[u8] = include_bytes!("../fixtures/iosxe/switch-config.txt");

/// The running config of acc1 with the access port `GigabitEthernet1/0/1`
/// in VLAN 20 and the trunk `GigabitEthernet1/0/3` of VLAN 20 to xr1.
fn acc1_config() -> Vec<u8> {
    let mut text = String::from_utf8(ACC1.to_vec()).unwrap();
    for (from, to) in [
        (" switchport voice vlan 20\n", ""),
        (" switchport port-security\n", ""),
        (" storm-control broadcast level 10.00\n", ""),
        (" ip helper-address 192.0.2.53\n", ""),
        (
            " description user port\n switchport access vlan 10\n",
            " description user port\n switchport access vlan 20\n",
        ),
        (
            "interface GigabitEthernet1/0/3\n shutdown\n",
            "interface GigabitEthernet1/0/3\n switchport trunk allowed vlan 20\n switchport mode trunk\n",
        ),
    ] {
        assert!(text.contains(from), "{from}");
        text = text.replace(from, to);
    }
    text.into_bytes()
}

const ACC1_LLDP: &str = "------------------------------------------------
Local Intf: Gi1/0/3
Chassis id: 0000.5e00.53d0
Port id: GigabitEthernet0/0/0/0
Port Description: to-acc1
System Name: xr1

System Description:
Example XR Software, Version 7.11.2

Time remaining: 108 seconds
System Capabilities: R
Enabled Capabilities: R
Management Addresses:
    IP: 192.0.2.129
Auto Negotiation - not supported
Physical media capabilities - not advertised
Media Attachment Unit type - not advertised
Vlan ID: - not advertised


Total entries displayed: 1
";

const ACC1_MAC_TABLE: &str = "          Mac Address Table
-------------------------------------------

Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 All    0100.0ccc.cccc    STATIC      CPU
  20    0000.5e00.53c0    DYNAMIC     Gi1/0/1
  20    0000.5e00.53d0    DYNAMIC     Gi1/0/3
Total Mac Addresses for this criterion: 3
";

/// The sections of the switch fixtures, with `GigabitEthernet1/0/3` up, the
/// LLDP row of xr1 and the MAC table.
fn acc1_sections() -> Sections {
    let mut out = Sections::new();
    for n in iosxe::SECTIONS {
        let path = format!(
            "{}/tests/fixtures/iosxe/switch-{n}.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        out.insert(n.to_string(), (bytes, format!("acc1/{n}")));
    }
    let (b, _) = out.get_mut("interfaces").unwrap();
    let from = "GigabitEthernet1/0/3 is administratively down, line protocol is down (disabled)";
    let text = String::from_utf8(b.clone()).unwrap();
    assert!(text.contains(from));
    *b = text
        .replace(
            from,
            "GigabitEthernet1/0/3 is up, line protocol is up (connected)",
        )
        .into_bytes();
    for (n, t) in [("lldp", ACC1_LLDP), ("mac_table", ACC1_MAC_TABLE)] {
        out.insert(n.to_string(), (t.as_bytes().to_vec(), format!("acc1/{n}")));
    }
    out
}

const XR1_CONFIG: &str = "Tue Nov 17 10:00:00.000 UTC
hostname xr1
interface GigabitEthernet0/0/0/0
 description to-acc1
!
interface GigabitEthernet0/0/0/0.20
 ipv4 address 192.0.2.129 255.255.255.192
 encapsulation dot1q 20
!
end
";

const XR1_INTERFACES: &str = "Tue Nov 17 10:00:01.000 UTC
GigabitEthernet0/0/0/0 is up, line protocol is up
  Interface state transitions: 1
  Hardware is GigabitEthernet, address is 0000.5e00.53d0 (bia 0000.5e00.53d0)
  Internet address is Unknown
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation ARPA,
  Full-duplex, 1000Mb/s, link type is force-up

GigabitEthernet0/0/0/0.20 is up, line protocol is up
  Interface state transitions: 1
  Hardware is VLAN sub-interface(s), address is 0000.5e00.53d0
  Internet address is 192.0.2.129/26
  MTU 1518 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation 802.1Q Virtual LAN, VLAN Id 20,  loopback not set,
";

const XR1_RIB: &str = "Tue Nov 17 10:00:02.000 UTC

VRF: default

Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
       L - local, (!) - FRR Backup path

Gateway of last resort is not set

C    192.0.2.128/26 is directly connected, 3d04h, GigabitEthernet0/0/0/0.20
L    192.0.2.129/32 is directly connected, 3d04h, GigabitEthernet0/0/0/0.20
";

/// The ARP rows of xr1: its own address and the host on the sub-interface.
const XR1_ARP: &str = "Tue Nov 17 10:00:03.000 UTC

-------------------------------------------------------------------------------
0/0/CPU0
-------------------------------------------------------------------------------
Address         Age        Hardware Addr   State      Type  Interface
192.0.2.129     -          0000.5e00.53d0  Interface  ARPA  Gi0/0/0/0.20
192.0.2.140     00:00:41   0000.5e00.53c0  Dynamic    ARPA  Gi0/0/0/0.20
";

fn twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(build)
}

fn build() -> Twin {
    let xr1: Sections = [
        ("interfaces", XR1_INTERFACES),
        ("rib", XR1_RIB),
        ("arp", XR1_ARP),
    ]
    .into_iter()
    .map(|(n, t)| (n.to_string(), (t.as_bytes().to_vec(), format!("xr1/{n}"))))
    .collect();
    let e = assemble(vec![
        Input::Iosxe {
            name: "acc1".into(),
            config: acc1_config(),
            file: "acc1/config".into(),
            collected: Collected::default(),
            sections: acc1_sections(),
        },
        Input::Iosxr {
            name: "xr1".into(),
            config: XR1_CONFIG.as_bytes().to_vec(),
            file: "xr1/config".into(),
            collected: Collected::default(),
            sections: xr1,
        },
    ]);
    e.builder.build().expect("the twin builds")
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The path of a TCP packet from the host to xr1, with the ingress that the
/// twin finds from the source address.
fn from_the_host(t: &Twin) -> Answer {
    let h = Header::request(ip("192.0.2.140"), ip("192.0.2.129"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22);
    let q = Query::path(t, &h).without_reply();
    Executor::new(t).run(&q).expect("the query runs")
}

#[test]
fn an_arp_row_of_a_sub_interface_gives_an_endpoint_in_the_vlan_of_its_tag() {
    let t = twin();
    let records: Vec<(String, String, String)> = t
        .attachments()
        .iter()
        .filter(|a| a.address == ip("192.0.2.140"))
        .map(|a| {
            (
                a.host.clone(),
                a.device.to_string(),
                a.interface.to_string(),
            )
        })
        .collect();
    assert_eq!(
        records,
        [(
            "acc1/vlan20/00:00:5e:00:53:c0".to_string(),
            "acc1".to_string(),
            "GigabitEthernet1/0/1".to_string(),
        )]
    );
    let endpoint = t
        .endpoints()
        .find(|e| e.id.to_string() == "acc1/vlan20/00:00:5e:00:53:c0")
        .expect("the endpoint of the ARP row");
    assert_eq!(endpoint.addresses, [ip("192.0.2.140")]);
}

#[test]
fn a_path_from_the_endpoint_enters_the_router_at_the_sub_interface() {
    let t = twin();
    let a = from_the_host(t);
    let mut branches: Vec<_> = a.branches().collect();
    assert_eq!(branches.len(), 1);
    let b = branches.remove(0);
    let steps: Vec<&str> = b.steps.iter().map(|s| s.function.as_str()).collect();
    assert_eq!(b.verdict.kind(), VerdictKind::Deliver, "{steps:#?}");
    assert_eq!(steps.first(), Some(&"acc1/host/GigabitEthernet1/0/1"));
    for f in [
        "acc1/port/GigabitEthernet1/0/3/out",
        "xr1/handoff/GigabitEthernet0/0/0/0",
        "xr1/in/GigabitEthernet0/0/0/0.20",
        "xr1/deliver",
    ] {
        assert!(steps.contains(&f), "{f} not in {steps:#?}");
    }
    let out = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "acc1/port/GigabitEthernet1/0/3/out")
        .unwrap();
    let w = out.output.witness().unwrap();
    assert_eq!(w.current.vlan, FieldValue::Known(20));
}
