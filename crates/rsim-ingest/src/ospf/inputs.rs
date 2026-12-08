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
        if p.len() == 0 {
            let version = if p.addr().is_ipv4() {
                Version::V2
            } else {
                Version::V3
            };
            default_vrfs.insert((vrf.clone(), version));
        }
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
    input.statics = static_map;
    input.default_route = default_vrfs;
    input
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
        let i = input(&[
            hop("203.0.113.0/26", Some("198.51.100.9"), None, 1),
            hop("203.0.113.64/26", None, Some("Gi2"), 1),
        ]);
        assert!(list(&i.statics).is_empty());
        assert!(list(&i.static_gaps).is_empty());
    }

    #[test]
    fn a_static_route_with_a_gateway_outside_the_connected_prefixes_is_a_gap() {
        let i = input(&[hop("203.0.113.0/26", Some("100.64.0.1"), None, 1)]);
        assert!(list(&i.statics).is_empty());
        assert_eq!(list(&i.static_gaps), ["203.0.113.0/26"]);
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
}
