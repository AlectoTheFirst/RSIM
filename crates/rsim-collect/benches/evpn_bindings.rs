//! Local NX-OS EVPN host joins in isolation. RSIM_EVPN_HOSTS sets the
//! number of observations (default 1000), RSIM_EVPN_VNIS the number of
//! VLANs (default 10). Repeat MACs across VLANs. Every hundredth host
//! has two candidate ports. Then withdraw the first port of each VLAN
//! with its ARP and MAC evidence still present.
//! Use a separate run with RSIM_BGP_COUNT=1 for phase heap measurements.

#[path = "support/measurement.rs"]
mod measurement;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::Ipv4Addr;
use std::time::Instant;

use rsim_core::Prefix;
use rsim_ingest::collected::{Collected, LinkRow, MacRow, NeighbourRow, row_span};
use rsim_ingest::links::Summary;
use rsim_ingest::nxos;
use rsim_ingest::route_tables::RouteTables;
use rsim_routing::bgp::{AdminValue, RouteDistinguisher};
use serde_json::json;

const VTEP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn port(index: u32, alternate: bool) -> String {
    format!(
        "Ethernet{}/{}",
        index / 24 + 1,
        1 + (index % 24) * 2 + u32::from(alternate)
    )
}

fn mac(host: u32) -> [u8; 6] {
    let [a, b, c, d] = host.to_be_bytes();
    [2, 0x5e, a, b, c, d]
}

fn address(index: u32, host: u32) -> Ipv4Addr {
    Ipv4Addr::from(0x0a00_0000 + (index << 16) + host + 2)
}

fn config(vnis: u32, withdraw: bool) -> String {
    let mut text = format!(
        "hostname leaf\nfeature nv overlay\nnv overlay evpn\nfabric forwarding anycast-gateway-mac 0000.5e00.5300\ninterface loopback1\n  ip address {VTEP}/32\n  no shutdown\n"
    );
    let mut nve = "interface nve1\n  no shutdown\n  host-reachability protocol bgp\n  source-interface loopback1\n".to_string();
    let mut evpn = "evpn\n".to_string();
    for i in 0..vnis {
        let vlan = i + 10;
        let vni = 10000 + vlan;
        writeln!(text,"vlan {vlan}\n  vn-segment {vni}\ninterface Vlan{vlan}\n  no shutdown\n  ip address 10.{i}.0.1/16\n  fabric forwarding mode anycast-gateway").unwrap();
        for alternate in [false, true] {
            if !withdraw || alternate {
                writeln!(
                    text,
                    "interface {}\n  switchport\n  switchport access vlan {vlan}\n  no shutdown",
                    port(i, alternate)
                )
                .unwrap();
            }
        }
        writeln!(
            nve,
            "  member vni {vni}\n    ingress-replication protocol bgp"
        )
        .unwrap();
        writeln!(
            evpn,
            "  vni {vni} l2\n    rd auto\n    route-target both auto"
        )
        .unwrap();
    }
    format!("{text}{nve}{evpn}router bgp 65000\n  router-id {VTEP}\n  address-family l2vpn evpn\n")
}

fn collected(hosts: u32, vnis: u32) -> Collected {
    let mut col = Collected::default();
    // The collected SVI MAC identifies the local VLAN independently
    // of the virtual anycast gateway MAC in the configuration.
    for index in 0..vnis {
        col.links.push(LinkRow {
            interface: format!("Vlan{}", index + 10).into(),
            mac: Some(format!("02:5e:01:00:00:{index:02x}").into()),
            admin_up: Some(true),
            oper_state: None,
            parent: None,
            vlan: None,
            span: row_span("leaf", "links", "base", index.into()),
        });
    }
    for row in 0..hosts {
        let index = row % vnis;
        let vlan = index + 10;
        let host = row / vnis;
        let mac = format!("02:5e:00:00:{:02x}:{:02x}", host >> 8, host & 255);
        col.neighbours.push(NeighbourRow {
            interface: format!("Vlan{vlan}").into(),
            ip: address(index, host).to_string().into(),
            mac: Some(mac.clone().into()),
            state: None,
            span: row_span("leaf", "neighbours", "base", row.into()),
        });
        for alternate in [false, true] {
            if alternate && !row.is_multiple_of(100) {
                continue;
            }
            col.macs.push(MacRow {
                vlan: vlan.into(),
                mac: mac.clone().into(),
                port: Some(port(index, alternate).into()),
                kind: Some("dynamic".into()),
                span: row_span("leaf", "mac_table", "base", col.macs.len() as u64),
            });
        }
    }
    // Physical input order must not implicitly associate the two tables.
    col.macs.reverse();
    col
}

fn verify(sum: &Summary, hosts: u32, vnis: u32, withdraw: bool) {
    let mut expected = BTreeMap::new();
    for row in 0..hosts {
        if !withdraw || row.is_multiple_of(100) {
            expected.insert(Prefix::host(address(row % vnis, row / vnis).into()), row);
        }
    }
    assert_eq!(sum.evpn_hosts.len(), expected.len());
    for binding in &sum.evpn_hosts {
        let route = &binding.route;
        let row = expected
            .remove(&route.key.prefix)
            .expect("one binding of each expected address");
        let index = row % vnis;
        let vlan = u16::try_from(index + 10).unwrap();
        let vni = 10000 + u32::from(vlan);
        assert_eq!(binding.vlan, vlan);
        assert_eq!(route.vni, vni);
        assert_eq!(route.mac, mac(row / vnis));
        assert_eq!(route.next_hop, Some(VTEP.into()));
        assert_eq!(
            route.key.rd,
            Some(RouteDistinguisher(AdminValue::Ipv4 {
                addr: VTEP,
                value: 32767 + vlan
            }))
        );
        assert_eq!(
            route.route_targets,
            BTreeSet::from([AdminValue::As2 {
                asn: 65000,
                value: vni
            }])
        );
        assert!(
            route
                .spans
                .contains(&row_span("leaf", "neighbours", "base", row.into()))
        );
        let mut ports = BTreeSet::new();
        if !withdraw {
            ports.insert(port(index, false));
        }
        if row.is_multiple_of(100) {
            ports.insert(port(index, true));
        }
        for attachment in binding.ports.iter() {
            assert!(ports.remove(&attachment.port));
            assert_eq!(attachment.forwarding, Some(true));
            let offset = u64::from(row + row.div_ceil(100))
                + u64::from(attachment.port == port(index, true));
            assert_eq!(
                attachment.span,
                row_span("leaf", "mac_table", "base", offset)
            );
        }
        assert!(ports.is_empty());
    }
}

fn main() {
    measurement::enable();
    let hosts = std::env::var("RSIM_EVPN_HOSTS").map_or(1000, |s| s.parse().unwrap());
    let vnis = std::env::var("RSIM_EVPN_VNIS").map_or(10, |s| s.parse().unwrap());
    assert!((1..=50_000).contains(&hosts));
    assert!((1..=128).contains(&vnis) && vnis <= hosts);
    let col = collected(hosts, vnis);
    let vni_rows: Vec<_> = (0..vnis)
        .map(|i| json!({"if-name":"nve1","vni":(10010+i).to_string(),"vni-state":"Up"}))
        .collect();
    let sections = BTreeMap::from([(
        "nve_vnis".into(),
        (
            serde_json::to_vec(&json!({"TABLE_nve_vni":{"ROW_nve_vni":vni_rows}})).unwrap(),
            "leaf/nve_vnis".into(),
        ),
    )]);
    let profile = nxos::profile();
    for withdraw in [false, true] {
        let text = config(vnis, withdraw);
        let heap = measurement::begin();
        let start = Instant::now();
        let doc = nxos::read_text(text.as_bytes());
        let cfg = nxos::read(
            &doc,
            &nxos::table(&RouteTables::uniform(false, nxos::dynamic_vrfs(&doc))),
        );
        let parse = start.elapsed();
        heap.finish("parse");
        let heap = measurement::begin();
        let start = Instant::now();
        let (lowered, sum) = nxos::lower(
            "leaf",
            "leaf/config".into(),
            &profile,
            &cfg,
            &col,
            &sections,
            &Default::default(),
        );
        let lower = start.elapsed();
        heap.finish("lower");
        println!(
            "hosts={hosts} macs={} vnis={vnis} withdraw={withdraw} parse_us={} lower_us={} bindings={}",
            col.macs.len(),
            parse.as_micros(),
            lower.as_micros(),
            sum.evpn_hosts.len()
        );
        assert_eq!(cfg.evis.len(), vnis as usize, "EVPN instance count");
        assert_eq!(
            lowered.evpn_next_hop,
            Some(VTEP.into()),
            "tunnel next hop, notes {:?}",
            lowered.notes.first()
        );
        assert_eq!(
            sum.vlans.len(),
            vnis as usize,
            "SVIs with collected MACs, notes {:?}",
            lowered.notes.first()
        );
        assert_eq!(sum.arp.len(), hosts as usize, "SVI neighbour rows");
        for i in 0..vnis {
            let name = port(i, true);
            assert_eq!(
                sum.ports
                    .get(&name)
                    .and_then(|p| p.as_ref())
                    .and_then(|p| p.native),
                Some((i + 10) as u16),
                "access port {name}"
            );
        }
        drop(lowered);
        verify(&sum, hosts, vnis, withdraw);
    }
}
