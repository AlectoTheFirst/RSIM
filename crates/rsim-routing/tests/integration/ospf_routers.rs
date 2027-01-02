//! Point-to-point OSPF fixtures shared by the routing tests.
use rsim_core::SourceSpan;
use rsim_routing::Platform;
use rsim_routing::ospf::build::RouterInput;
use rsim_routing::ospf::config::{Area, NetworkType, OspfInterface, Process, RouterConfig};
use rsim_routing::ospf::{AreaId, AreaType, Version};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub(super) fn iface(name: &str, area: AreaId, addr: &str, network: NetworkType) -> OspfInterface {
    let (a, len) = addr.split_once('/').unwrap();
    OspfInterface {
        secondaries: Vec::new(),
        name: name.to_string(),
        area,
        address: Some((a.parse::<IpAddr>().unwrap(), len.parse().unwrap())),
        unnumbered: false,
        cost: Some(10),
        bandwidth_kbps: None,
        network,
        loopback: network == NetworkType::Loopback,
        passive: false,
        priority: 1,
        mtu: None,
        mtu_ignore: false,
        mtu_cap: None,
        up: true,
        span: SourceSpan::line(name, 1),
    }
}

pub(super) fn p2p(name: &str, area: AreaId, addr: &str) -> OspfInterface {
    iface(name, area, addr, NetworkType::PointToPoint)
}

pub(super) fn process(
    version: Version,
    rid: Option<&str>,
    interfaces: Vec<OspfInterface>,
) -> Process {
    let mut areas = BTreeMap::new();
    for f in &interfaces {
        areas.entry(f.area).or_insert(Area {
            kind: AreaType::Normal,
            no_summary: false,
            default_cost: None,
            span: SourceSpan::line("area", 1),
        });
    }
    Process {
        version,
        vrf: "default".to_string(),
        process: "1".to_string(),
        router_id: rid.map(|id| id.parse().unwrap()),
        reference_bandwidth_mbps: None,
        max_paths: None,
        areas,
        interfaces,
        redistribute: Vec::new(),
        default_originate: None,
        passive_default: false,
        unhandled: Vec::new(),
        span: SourceSpan::line("process", 1),
    }
}

pub(super) fn router(platform: Platform, processes: Vec<Process>) -> RouterInput {
    let mut r = RouterInput::new(RouterConfig { processes }, platform);
    for p in &r.config.processes {
        let cost = match p.version {
            Version::V2 => 1,
            Version::V3 => 0,
        };
        let c = r
            .collected
            .entry((p.vrf.clone(), p.version, p.process.clone()))
            .or_default();
        for f in p
            .interfaces
            .iter()
            .filter(|f| f.loopback || f.network == NetworkType::Loopback)
        {
            c.costs.insert(f.name.clone(), cost);
        }
    }
    r
}

pub(super) fn v2(rid: &str, interfaces: Vec<OspfInterface>) -> RouterInput {
    router(
        Platform::Iosxe,
        vec![process(Version::V2, Some(rid), interfaces)],
    )
}
