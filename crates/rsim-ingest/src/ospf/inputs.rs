//! The input of the OSPF database builder for one router: its OSPF config,
//! and the networks, static routes and addresses that the builder reads for
//! the redistribution and the router ID.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::Prefix;
use rsim_routing::ospf::Version;
use rsim_routing::ospf::build::{Address, RouterInput};
use rsim_routing::ospf::config::RouterConfig;
use rsim_routing::{Origin, Platform};

/// One interface of a router in one form for all vendors.
pub struct Iface {
    pub name: String,
    pub vrf: String,
    pub up: bool,
    pub loopback: bool,
    /// The addresses with their prefix lengths.
    pub addresses: Vec<(IpAddr, u8)>,
}

/// One next hop of a static route of the config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticHop {
    pub vrf: String,
    pub prefix: Prefix,
    pub gateway: Option<IpAddr>,
    pub interface: Option<String>,
    pub distance: u8,
    /// True for a discard route, such as a VyOS `blackhole` or `Null0`.
    pub discard: bool,
    /// True if the route has options that the reader does not read.
    pub unread: bool,
}

/// The install state of a static next hop from the config and the interface
/// state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HopState {
    Usable,
    NotUsable,
    NotKnown,
}

/// An address with its prefix length, for example `192.0.2.1/24`.
pub fn address(s: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = s.split_once('/')?;
    let a: IpAddr = a.parse().ok()?;
    let l: u8 = l.parse().ok()?;
    let max = if a.is_ipv4() { 32 } else { 128 };
    (l <= max).then_some((a, l))
}

/// True for the name of a loopback interface of each vendor.
pub fn loopback_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("loopback") || n == "lo" || n.starts_with("dum")
}

/// The builder input of one router. `statics` holds each next hop of the
/// static routes of the config. `defaults` holds the VRFs and OSPF versions
/// whose route table has a default route that is not from OSPF.
///
/// A static prefix goes to the redistribution when a next hop at its lowest
/// distance is usable, each next hop at that distance is usable, and the
/// distance is below the eBGP and the OSPF distance of the platform. A
/// next hop is usable on an up interface, through a gateway in a connected
/// prefix of an up interface of the VRF, and as a discard route. A prefix
/// with a connected route, or with no next hop that can be usable, is not
/// redistributed. Each other prefix is in `RouterInput::static_gaps`.
pub fn router_input(
    config: RouterConfig,
    platform: Platform,
    ifaces: &[Iface],
    statics: &[StaticHop],
    defaults: BTreeSet<(String, Version)>,
    bandwidths: BTreeMap<String, Option<u64>>,
) -> RouterInput {
    let mut input = RouterInput::new(config, platform);
    input.bandwidths = bandwidths;
    // The protocol config alone cannot tell whether the link is operational.
    let unavailable: BTreeSet<_> = ifaces
        .iter()
        .filter(|i| !i.up)
        .map(|i| i.name.clone())
        .collect();
    if !unavailable.is_empty() {
        crate::scenario::down_ospf(&mut input.config, &unavailable);
    }
    for i in ifaces {
        for (a, l) in &i.addresses {
            let max = if a.is_ipv4() { 32 } else { 128 };
            if i.up && *l <= max {
                input
                    .connected
                    .entry(i.vrf.clone())
                    .or_default()
                    .push(Prefix::new(*a, *l));
            }
            if let IpAddr::V4(v4) = a {
                input
                    .addresses
                    .entry(i.vrf.clone())
                    .or_default()
                    .push(Address {
                        interface: i.name.clone(),
                        address: *v4,
                        loopback: i.loopback,
                        up: i.up,
                    });
            }
        }
    }
    let down: Vec<(String, Prefix)> = ifaces
        .iter()
        .filter(|i| !i.up)
        .flat_map(|i| {
            i.addresses
                .iter()
                .map(move |(a, l)| (i.vrf.clone(), Prefix::new(*a, *l)))
        })
        .collect();
    let state = |h: &StaticHop| -> HopState {
        if h.unread {
            return HopState::NotKnown;
        }
        if h.discard {
            return HopState::Usable;
        }
        if let Some(name) = &h.interface {
            return match ifaces
                .iter()
                .find(|i| i.vrf == h.vrf && i.name.eq_ignore_ascii_case(name))
            {
                Some(i) if i.up => HopState::Usable,
                Some(_) => HopState::NotUsable,
                None => HopState::NotKnown,
            };
        }
        let Some(g) = h.gateway else {
            return HopState::NotKnown;
        };
        let connected = input.connected.get(&h.vrf);
        if connected.is_some_and(|l| l.iter().any(|p| p.contains(g))) {
            HopState::Usable
        } else if down.iter().any(|(v, p)| *v == h.vrf && p.contains(g)) {
            HopState::NotUsable
        } else {
            HopState::NotKnown
        }
    };
    let dynamic = platform
        .distance(Origin::Ebgp)
        .min(platform.distance(Origin::Ospf));
    let mut by_prefix: BTreeMap<(String, Prefix), Vec<(&StaticHop, HopState)>> = BTreeMap::new();
    for h in statics {
        by_prefix
            .entry((h.vrf.clone(), h.prefix))
            .or_default()
            .push((h, state(h)));
    }
    let mut static_map: BTreeMap<String, Vec<Prefix>> = BTreeMap::new();
    let mut default_vrfs = defaults;
    for ((vrf, p), hops) in by_prefix {
        let version = if p.addr().is_ipv4() {
            Version::V2
        } else {
            Version::V3
        };
        if p.len() == 0 {
            default_vrfs.remove(&(vrf.clone(), version));
        }
        if input.connected.get(&vrf).is_some_and(|l| l.contains(&p)) {
            continue;
        }
        let live: Vec<&(&StaticHop, HopState)> = hops
            .iter()
            .filter(|(_, s)| *s != HopState::NotUsable)
            .collect();
        let Some(best) = live.iter().map(|(h, _)| h.distance).min() else {
            continue;
        };
        let at_best: Vec<&StaticHop> = live
            .iter()
            .filter(|(h, _)| h.distance == best)
            .map(|(h, _)| *h)
            .collect();
        let known = live
            .iter()
            .filter(|(h, _)| h.distance == best)
            .all(|(_, s)| *s == HopState::Usable);
        if !known || best >= dynamic {
            if p.len() == 0 {
                input.default_route_unknown.insert((vrf.clone(), version));
            }
            input.static_gaps.entry(vrf).or_default().push(p);
            continue;
        }
        for g in at_best.iter().filter_map(|h| h.gateway) {
            input
                .static_gateways
                .entry(vrf.clone())
                .or_default()
                .entry(p)
                .or_default()
                .insert(g);
        }
        static_map.entry(vrf).or_default().push(p);
    }
    for list in input.connected.values_mut().chain(static_map.values_mut()) {
        list.sort();
        list.dedup();
    }
    for (vrf, prefixes) in input.connected.iter().chain(&static_map) {
        for p in prefixes.iter().filter(|p| p.len() == 0) {
            let version = if p.addr().is_ipv4() {
                Version::V2
            } else {
                Version::V3
            };
            default_vrfs.insert((vrf.clone(), version));
        }
    }
    input.statics = static_map;
    input.default_route = default_vrfs;
    input
}

/// Only the local process can associate an interface ID with a port.
pub(crate) fn link_locals(input: &mut RouterInput, observations: &super::DeviceOspf) {
    use rsim_routing::ospf::Body;
    let mut ports = BTreeMap::new();
    for p in input
        .config
        .processes
        .iter()
        .filter(|p| p.version == Version::V3)
    {
        for f in p.interfaces.iter().filter(|f| f.up) {
            *ports.entry(&f.name).or_insert(0) += 1;
        }
    }
    for process in input
        .config
        .processes
        .iter()
        .filter(|p| p.version == Version::V3)
    {
        let Some(db) = observations
            .of(Version::V3, &process.vrf)
            .find(|db| db.process == process.process)
        else {
            continue;
        };
        if matches!((db.router_id, process.router_id), (Some(a), Some(b)) if a != b) {
            continue;
        }
        let router = process.router_id.or(db.router_id);
        for port in process.interfaces.iter().filter(|f| f.up) {
            if ports[&port.name] != 1 {
                continue;
            }
            let mut candidates = BTreeMap::new();
            for iface in db
                .interfaces
                .iter()
                .filter(|i| i.name == port.name && i.area == Some(port.area))
            {
                for ip in iface
                    .address
                    .map(|a| a.0)
                    .iter()
                    .chain(&iface.extra_addresses)
                {
                    if let IpAddr::V6(addr) = ip
                        && addr.is_unicast_link_local()
                    {
                        candidates.insert(*addr, &iface.span);
                    }
                }
                let Some(id) = iface.interface_id else {
                    continue;
                };
                if db
                    .interfaces
                    .iter()
                    .any(|other| other.name != iface.name && other.interface_id == Some(id))
                {
                    continue;
                }
                for lsa in db.iter_lsas() {
                    if !lsa.expired()
                        && Some(lsa.adv_router) == router
                        && lsa.area == Some(port.area)
                        && u32::from(lsa.lsid) == id
                        && let Body::Link {
                            address: Some(addr),
                            interface,
                            ..
                        } = &lsa.body
                        && interface.as_ref().is_none_or(|name| name == &port.name)
                        && addr.is_unicast_link_local()
                    {
                        candidates.insert(*addr, &lsa.span);
                    }
                }
            }
            if candidates.len() == 1
                && let Some((addr, span)) = candidates.pop_first()
            {
                input.link_local.insert(port.name.clone(), addr);
                input
                    .link_local_spans
                    .insert(port.name.clone(), span.clone());
            }
        }
    }
}

/// At least one key must always supply the router's own default.
/// Every possible source must agree on cost and type and have no
/// forwarding address. Only redistribution needs agreement on the tag.
fn default_from_reports(
    d: &rsim_routing::ospf::Database,
    spans: &mut BTreeSet<rsim_core::SourceSpan>,
    tags: &mut BTreeSet<Option<u32>>,
) -> Option<(u32, rsim_routing::ospf::build::ExternalType, Option<u32>)> {
    use rsim_routing::ospf::{Body, LS_INFINITY, LsaType, build::ExternalType};
    let rid = d.router_id?;
    let alternatives: BTreeMap<_, _> = d.conflicts().collect();
    let mut known = None;
    let mut present = false;
    for lsa in d
        .iter_lsas()
        .filter(|l| l.lsa_type == LsaType::External && l.adv_router == rid)
    {
        let mut required = true;
        let choices = alternatives
            .get(&lsa.key())
            .map_or(std::slice::from_ref(&lsa), Vec::as_slice);
        for report in choices {
            let Body::External {
                prefix,
                metric,
                metric_type,
                forwarding,
                tag,
                ..
            } = report.body
            else {
                required = false;
                continue;
            };
            if report.expired() || prefix.len() != 0 || metric >= LS_INFINITY {
                required = false;
                continue;
            }
            if forwarding.is_some_and(|a| !a.is_unspecified()) {
                return None;
            }
            let kind = ExternalType::of(metric_type?)?;
            spans.insert(report.span.clone());
            spans.extend(d.companion_spans(report));
            tags.insert(tag);
            let (cost, ty, agreed_tag) = known.get_or_insert((metric, kind, tag));
            if (*cost, *ty) != (metric, kind) {
                return None;
            }
            if *agreed_tag != tag {
                *agreed_tag = None;
            }
        }
        present |= required;
    }
    known.filter(|_| present)
}

pub(crate) fn supply_default(
    d: &rsim_routing::ospf::Database,
    c: &mut rsim_routing::ospf::build::CollectedProcess,
) {
    let mut spans = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let result = default_from_reports(d, &mut spans, &mut tags);
    c.default_tag_choices = (result.is_some() && tags.len() > 1 && !tags.contains(&None))
        .then(|| tags.into_iter().flatten().collect());
    c.default_originate = result.map(|(cost, kind, _)| (cost, kind));
    c.default_originate_tag = result.and_then(|(_, _, tag)| tag);
    c.default_originate_spans = if result.is_some() {
        spans.into_iter().collect()
    } else {
        Vec::new()
    };
}

#[cfg(test)]
pub(crate) fn collected_default(
    d: &rsim_routing::ospf::Database,
) -> Option<(u32, rsim_routing::ospf::build::ExternalType, Option<u32>)> {
    default_from_reports(d, &mut BTreeSet::new(), &mut BTreeSet::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, up: bool, addr: &str) -> Iface {
        Iface {
            name: name.to_string(),
            vrf: "default".to_string(),
            up,
            loopback: false,
            addresses: vec![address(addr).unwrap()],
        }
    }

    fn hop(
        prefix: &str,
        gateway: Option<&str>,
        interface: Option<&str>,
        distance: u8,
    ) -> StaticHop {
        StaticHop {
            vrf: "default".to_string(),
            prefix: prefix.parse().unwrap(),
            gateway: gateway.map(|g| g.parse().unwrap()),
            interface: interface.map(str::to_string),
            distance,
            discard: false,
            unread: false,
        }
    }

    fn input(statics: &[StaticHop]) -> RouterInput {
        router_input(
            RouterConfig::default(),
            Platform::Iosxe,
            &[
                iface("Gi1", true, "192.0.2.1/24"),
                iface("Gi2", false, "198.51.100.1/24"),
            ],
            statics,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    fn list(m: &BTreeMap<String, Vec<Prefix>>) -> Vec<String> {
        m.get("default")
            .into_iter()
            .flatten()
            .map(|p| p.to_string())
            .collect()
    }

    #[test]
    fn a_static_route_on_a_down_interface_is_not_redistributed() {
        crate::cases::check!(
            a_static_route_on_a_down_interface_is_not_redistributed_case,
            a_static_route_with_a_gateway_outside_the_connected_prefixes_is_a_gap,
        );
    }

    fn a_static_route_on_a_down_interface_is_not_redistributed_case() {
        let i = input(&[
            hop("203.0.113.0/26", Some("198.51.100.9"), None, 1),
            hop("203.0.113.64/26", None, Some("Gi2"), 1),
        ]);
        assert!(list(&i.statics).is_empty());
        assert!(list(&i.static_gaps).is_empty());
    }

    fn a_static_route_with_a_gateway_outside_the_connected_prefixes_is_a_gap() {
        let i = input(&[hop("203.0.113.0/26", Some("100.64.0.1"), None, 1)]);
        assert!(list(&i.statics).is_empty());
        assert_eq!(list(&i.static_gaps), ["203.0.113.0/26"]);
        assert_eq!(i.static_gaps.len(), 1);
        let recovered = router_input(
            RouterConfig::default(),
            Platform::Iosxe,
            &[iface("Gi3", true, "100.64.0.2/30")],
            &[hop("203.0.113.0/26", Some("100.64.0.1"), None, 1)],
            BTreeSet::new(),
            BTreeMap::new(),
        );
        assert_eq!(list(&recovered.statics), ["203.0.113.0/26"]);
        assert!(recovered.static_gaps.is_empty());
    }

    #[test]
    fn a_floating_static_route_is_a_gap_and_a_connected_prefix_is_not_a_static_route() {
        let i = input(&[
            hop("203.0.113.0/26", Some("192.0.2.9"), None, 1),
            hop("203.0.113.0/26", Some("192.0.2.10"), None, 250),
            hop("203.0.113.64/26", Some("192.0.2.9"), None, 250),
            hop("192.0.2.0/24", Some("192.0.2.9"), None, 1),
            hop("203.0.113.128/26", Some("198.51.100.9"), None, 1),
            hop("203.0.113.128/26", Some("192.0.2.11"), None, 5),
        ]);
        assert_eq!(list(&i.statics), ["203.0.113.0/26", "203.0.113.128/26"]);
        assert_eq!(list(&i.static_gaps), ["203.0.113.64/26"]);
        let gateways = |p: &str| -> Vec<String> {
            i.static_gateways["default"][&p.parse::<Prefix>().unwrap()]
                .iter()
                .map(|g| g.to_string())
                .collect()
        };
        assert_eq!(gateways("203.0.113.0/26"), ["192.0.2.9"]);
        assert_eq!(gateways("203.0.113.128/26"), ["192.0.2.11"]);
    }

    #[test]
    fn only_a_provable_originated_default_can_supply_a_route_map_metric() {
        use rsim_routing::ospf::{Body, Database, Lsa, LsaType, build::ExternalType};
        let primary = Lsa {
            lsa_type: LsaType::External,
            area: None,
            lsid: "0.0.0.0".parse().unwrap(),
            adv_router: "192.0.2.1".parse().unwrap(),
            seq: Some(0x8000_0001),
            checksum: Some(0x1a2b),
            generated: false,
            virtual_link_endpoint: false,
            age: Some(100),
            body: Body::External {
                prefix: "0.0.0.0/0".parse().unwrap(),
                metric: 50,
                metric_type: Some(1),
                forwarding: None,
                tag: Some(0),
                p_bit: false,
            },
            span: rsim_core::SourceSpan::line("r1/ospf", 1),
        };
        let expected = Some((50, ExternalType::E1, Some(0)));
        for change in [
            "metric",
            "type",
            "tag",
            "unspecified",
            "forwarding",
            "withdraw",
            "other",
        ] {
            let mut other = primary.clone();
            other.span = rsim_core::SourceSpan::line("r1/ospf", 2);
            let Body::External {
                metric,
                metric_type,
                forwarding,
                tag,
                ..
            } = &mut other.body
            else {
                unreachable!()
            };
            let result = match change {
                "metric" => {
                    *metric = 60;
                    None
                }
                "type" => {
                    *metric_type = Some(2);
                    None
                }
                "tag" => {
                    *tag = Some(7);
                    Some((50, ExternalType::E1, None))
                }
                "unspecified" => {
                    *forwarding = Some("0.0.0.0".parse().unwrap());
                    expected
                }
                "forwarding" => {
                    *forwarding = Some("192.0.2.9".parse().unwrap());
                    None
                }
                "withdraw" => {
                    other.age = Some(3600);
                    None
                }
                "other" => {
                    other.adv_router = "192.0.2.9".parse().unwrap();
                    *metric = 70;
                    expected
                }
                _ => unreachable!(),
            };
            for pair in [
                [primary.clone(), other.clone()],
                [other.clone(), primary.clone()],
            ] {
                let mut db = Database::new(Version::V2, "default", "1");
                db.router_id = Some(primary.adv_router);
                for l in pair {
                    db.insert(l);
                }
                assert_eq!(collected_default(&db), result, "{change}");
                let mut restored = primary.clone();
                restored.seq = Some(0x8000_0002);
                db.insert(restored);
                assert_eq!(collected_default(&db), expected, "{change}");
            }
        }
    }
}
