//! A switch with 1 bridge domain whose MAC table holds the hosts of half of
//! its ports, so the frames to the other hosts flood.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rsim_core::{
    BridgeDomainId, EndpointId, InterfaceId, Mac, NetFunction, PortId, Prefix, PrefixTable,
    SourceSpan, TriePrefixTable,
};
use rsim_engine::{AttachmentKind, AttachmentRecord, Endpoint, TwinBuilder};
use rsim_functions::{
    Flood, HostMac, HostResolution, MacEntry, MacLookup, PortEgress, PortIngress,
};

use crate::{Dev, generic_router};

/// The switch sw1 with `ports` ports on the bridge domain `site/lan`. Port
/// `k` has the host `h{k}` with the address 192.0.2.k and the MAC
/// 00:00:5e:00:53:k, and the MAC table holds the MACs of the ports 1 to
/// `ports / 2`.
pub fn wide_flood(ports: u8) -> TwinBuilder {
    let sw = Dev::new("sw1", generic_router());
    let lan = BridgeDomainId::new("site/lan");
    let net: Prefix = "192.0.2.0/24".parse().expect("a prefix");
    let span = SourceSpan::line("wide-flood", 1);
    let mut fns: Vec<Arc<dyn NetFunction>> = Vec::new();
    let mut flood_ports = Vec::new();
    let mut egress = BTreeMap::new();
    let mut mac_table = BTreeMap::new();
    let mut hosts: TriePrefixTable<HostMac> = TriePrefixTable::new();
    for k in 1..=ports {
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, k));
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, k]);
        hosts.insert(
            Prefix::host(addr),
            HostMac {
                mac,
                spans: vec![span.clone()],
            },
        );
    }
    let mut b = TwinBuilder::new();
    for k in 1..=ports {
        let pname = format!("port/{k}");
        let p = PortId::new(&pname);
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, k));
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, k]);
        let host = format!("h{k}");
        let k32 = u32::from(k);
        fns.push(Arc::new(HostResolution {
            meta: sw.meta(&format!("host/{pname}"), k32, k32),
            interface: InterfaceId::new(&pname),
            local: vec![net],
            hosts: hosts.clone(),
            gateway: Vec::new(),
            next: sw.id(&format!("{pname}/in")),
        }));
        fns.push(Arc::new(PortIngress {
            tags: rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: sw.meta(&format!("{pname}/in"), 100 + k32, 100 + k32),
            port: p.clone(),
            native: Some(lan.clone()),
            tagged: BTreeMap::new(),
            next: sw.id("mac"),
        }));
        let out_id = sw.id(&format!("{pname}/out"));
        fns.push(Arc::new(PortEgress {
            transparent: false,
            stacked: Default::default(),
            mtu: None,
            meta: sw.meta(&format!("{pname}/out"), 200 + k32, 200 + k32),
            port: p.clone(),
            native: Some(lan.clone()),
            tagged: BTreeMap::new(),
            peers: Vec::new(),
            hosts: BTreeMap::from([(mac, EndpointId::new(&host))]),
        }));
        egress.insert(p.clone(), out_id.clone());
        flood_ports.push((p.clone(), out_id));
        if k <= ports / 2 {
            mac_table.insert(
                mac,
                MacEntry {
                    port: p,
                    spans: vec![span.clone()],
                },
            );
        }
        b.endpoint(Endpoint {
            id: EndpointId::new(&host),
            addresses: vec![addr],
        });
        b.attachment(AttachmentRecord {
            address: addr,
            device: sw.name.as_str().into(),
            interface: InterfaceId::new(&pname),
            kind: AttachmentKind::Client,
            host,
            provenance: vec![span.clone()],
        });
    }
    fns.push(Arc::new(MacLookup {
        stacked: Default::default(),
        meta: sw.meta("mac", 300, 300),
        tables: BTreeMap::from([(lan.clone(), mac_table)]).into(),
        egress,
        flood: sw.id("flood"),
        hairpin: BTreeSet::new(),
        blocked: BTreeMap::new(),
    }));
    fns.push(Arc::new(Flood {
        stacked: Default::default(),
        meta: sw.meta("flood", 301, 301),
        ports: BTreeMap::from([(lan, flood_ports)]),
    }));
    for f in fns {
        b.add_arc(f);
    }
    b
}
