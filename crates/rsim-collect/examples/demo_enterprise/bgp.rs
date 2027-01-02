//! The tables of the BGP neighbours of the section `bgp_routes`, from the
//! BGP state of `bgpsim.rs`.
//!
//! The received and the accepted table of a neighbour hold the paths that
//! the device receives from it, and the accepted table marks the best path
//! of each prefix. A best path whose prefix the route table installs from
//! another protocol is a RIB failure. The advertised table holds the best
//! paths that the device sends to the neighbour, as the device holds them.
//! The provider of an internet edge sends the default route and
//! 192.0.2.0/24, and the import policy of the edge permits only the default
//! route. The edge advertises nothing to its provider.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

use serde_json::{Value, json};

use super::model::*;
use super::route::{Kind, Tables};

/// One path of a table.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Path {
    pub prefix: (Ipv4Addr, u8),
    pub next_hop: Ipv4Addr,
    pub as_path: Vec<u32>,
    pub origin: char,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
    pub weight: u32,
    /// The peer from which the device learned the route, `None` for a
    /// route that it originates.
    pub from: Option<Ipv4Addr>,
    /// The path is the best path of its prefix.
    pub best: bool,
    /// The route table installs the prefix from another protocol.
    pub rib_failure: bool,
    /// The communities of the path, as `<AS>:<value>` words. `None` for a
    /// path whose table row holds no communities.
    pub community: Option<String>,
}

/// Synthetic observations on Nov 2 at 08:00, 09:00 and 10:00 UTC.
/// The first poll follows 41 days of uptime. Each minute of continued
/// service carries a keepalive. Send one UPDATE per changed NLRI. The
/// provider outage at 09:47:20 stops its keepalives after minute 47.
#[derive(Default)]
pub struct History {
    pub hour: usize,
    pub devices: BTreeMap<String, Observation>,
}

#[derive(Default)]
pub struct Observation {
    pub version: usize,
    pub networks: usize,
    pub paths: usize,
    pub peak: usize,
    pub peak_hour: usize,
    pub peers: BTreeMap<Ipv4Addr, Messages>,
    pub changed_routes: BTreeSet<(Ipv4Addr, u8)>,
    installed: BTreeSet<super::route::Route>,
    local: Vec<(Ipv4Addr, u8)>,
}

struct Direction {
    count: usize,
    paths: BTreeSet<Path>,
}

pub struct Messages {
    pub received: usize,
    pub sent: usize,
    pub accepted: Vec<Path>,
    incoming: Direction,
    outgoing: Direction,
    up: bool,
}

impl Direction {
    fn next(old: Option<&Self>, paths: Vec<Path>, up: bool, was_up: bool) -> Self {
        let paths: BTreeSet<_> = paths.into_iter().collect();
        // The session has an OPEN, a KEEPALIVE and the first table
        // advertisement at startup. A loss does not send withdrawals
        // over the failed connection.
        let count = match old {
            None => 41 * 1440 + 2 + paths.len(),
            Some(old) if !up => old.count + if was_up { 47 } else { 0 },
            Some(_) if !was_up => 2 + paths.len(),
            Some(old) => {
                let updates: BTreeSet<_> = old
                    .paths
                    .symmetric_difference(&paths)
                    .map(|p| p.prefix)
                    .collect();
                old.count + 60 + updates.len()
            }
        };
        Self { count, paths }
    }
}

impl History {
    pub fn next(&self, e: &Estate, t: &Tables) -> Self {
        let hour = if self.hour == 0 { 8 } else { self.hour + 1 };
        let mut devices = BTreeMap::new();
        for (d, dev) in e.devs.iter().enumerate() {
            let Some(bgp) = &dev.bgp else {
                continue;
            };
            if dev.os == Os::Nxos {
                continue;
            }
            let old = self.devices.get(&dev.name);
            let mut view = Observation {
                installed: t.ribs[d]
                    .iter()
                    .filter(|r| r.vrf == "default")
                    .cloned()
                    .collect(),
                ..Default::default()
            };
            for (vrf, prefix) in &bgp.networks {
                if vrf == "default" && view.installed.iter().any(|r| r.prefix == *prefix) {
                    view.local.push(*prefix);
                }
            }
            if let Some(old) = old {
                view.changed_routes = view
                    .installed
                    .difference(&old.installed)
                    .map(|r| r.prefix)
                    .collect();
            }
            let mut networks: BTreeSet<_> = view.local.iter().copied().collect();
            view.paths = networks.len();
            for n in bgp.neighbors.iter().filter(|n| n.vrf == "default") {
                let rows = tables(e, t, d, n);
                networks.extend(rows.accepted.iter().map(|p| p.prefix));
                view.paths += rows.accepted.len();
                let last = old.and_then(|o| o.peers.get(&n.addr));
                let was_up = last.is_some_and(|p| p.up);
                let incoming =
                    Direction::next(last.map(|p| &p.incoming), rows.received, n.up, was_up);
                let outgoing =
                    Direction::next(last.map(|p| &p.outgoing), rows.advertised, n.up, was_up);
                view.peers.insert(
                    n.addr,
                    Messages {
                        received: incoming.count,
                        sent: outgoing.count,
                        accepted: rows.accepted,
                        incoming,
                        outgoing,
                        up: n.up,
                    },
                );
            }
            view.networks = networks.len();
            (view.peak, view.peak_hour) = match old {
                Some(last) if last.peak >= view.networks => (last.peak, last.peak_hour),
                _ => (view.networks, hour),
            };
            view.version = match old {
                None => 1 + view.paths,
                Some(last) => {
                    let changed = view.local != last.local
                        || view.peers.len() != last.peers.len()
                        || view.peers.iter().any(|(addr, peer)| {
                            !last
                                .peers
                                .get(addr)
                                .is_some_and(|p| p.accepted == peer.accepted)
                        });
                    last.version + usize::from(changed)
                }
            };
            devices.insert(dev.name.clone(), view);
        }
        Self { hour, devices }
    }
}

/// The 3 tables of a neighbour.
#[derive(Clone, Debug, Default)]
pub struct NeighborTables {
    pub received: Vec<Path>,
    pub accepted: Vec<Path>,
    pub advertised: Vec<Path>,
}

impl NeighborTables {
    /// The tables in the order of the directions of the collector:
    /// received, accepted, advertised.
    pub fn all(&self) -> [&[Path]; 3] {
        [&self.received, &self.accepted, &self.advertised]
    }
}

/// The device and the VRF of each address of an interface of the twin.
/// A shared tunnel end belongs to the first device of its pair.
pub fn owners(e: &Estate) -> BTreeMap<Ipv4Addr, (usize, String)> {
    let mut out = BTreeMap::new();
    for (d, dev) in e.devs.iter().enumerate() {
        for i in dev
            .ifaces
            .iter()
            .filter(|i| !i.anycast && i.mode != Mode::Mgmt)
        {
            for (a, _) in i.addr.iter().chain(i.secondary.iter()) {
                out.entry(*a).or_insert((d, i.vrf.clone()));
            }
        }
    }
    out
}

/// The prefixes that the provider of an internet edge sends, with the
/// prefixes that the import policy permits.
const PROVIDER: [((Ipv4Addr, u8), bool); 2] = [
    ((Ipv4Addr::new(0, 0, 0, 0), 0), true),
    ((Ipv4Addr::new(192, 0, 2, 0), 24), false),
];

/// The tables of the neighbour `n` of device `d`.
pub fn tables(e: &Estate, t: &Tables, d: usize, n: &Neighbor) -> NeighborTables {
    if e.devs[d].bgp.is_none() || !n.up {
        return NeighborTables::default();
    }
    if e.externals
        .iter()
        .any(|x| x.ip == n.addr && x.routes.is_empty())
    {
        let path = |prefix, best| Path {
            prefix,
            next_hop: n.addr,
            as_path: vec![n.remote_as],
            origin: 'i',
            local_pref: None,
            med: None,
            weight: 0,
            from: Some(n.addr),
            best,
            rib_failure: best,
            community: None,
        };
        return NeighborTables {
            received: PROVIDER.iter().map(|(p, _)| path(*p, false)).collect(),
            accepted: PROVIDER
                .iter()
                .filter(|(_, ok)| *ok)
                .map(|(p, _)| path(*p, true))
                .collect(),
            advertised: Vec::new(),
        };
    }
    if n.evpn {
        return NeighborTables::default();
    }
    let key = (d, n.vrf.clone(), n.addr);
    let non_bgp: std::collections::BTreeSet<_> = t.ribs[d]
        .iter()
        .filter(|r| r.vrf == n.vrf && !matches!(r.kind, Kind::Ebgp | Kind::Ibgp))
        .map(|r| r.prefix)
        .collect();
    let of = |x: &super::bgpsim::Rx, best: bool| Path {
        prefix: x.prefix,
        next_hop: x.next_hop.unwrap_or(Ipv4Addr::UNSPECIFIED),
        as_path: x.as_path.clone(),
        origin: x.origin,
        local_pref: x.local_pref,
        med: x.med,
        weight: x.weight,
        from: x.from,
        best,
        rib_failure: best && non_bgp.contains(&x.prefix),
        community: None,
    };
    let rx = t.bgp.received.get(&key).cloned().unwrap_or_default();
    // A router outside the twin sends each of its prefixes, and the import
    // policy keeps the paths of the BGP calculation.
    let outside: Vec<Path> = e
        .externals
        .iter()
        .filter(|x| x.ip == n.addr)
        .flat_map(|x| x.routes.iter().map(move |p| (p, &x.community)))
        .map(|(p, community)| Path {
            prefix: *p,
            next_hop: n.addr,
            as_path: vec![n.remote_as],
            origin: 'i',
            local_pref: None,
            med: None,
            weight: 0,
            from: Some(n.addr),
            best: false,
            rib_failure: false,
            community: community.clone(),
        })
        .collect();
    let received: Vec<Path> = if outside.is_empty() {
        rx.iter().map(|x| of(x, false)).collect()
    } else {
        outside
    };
    let accepted: Vec<Path> = rx
        .iter()
        .map(|x| of(x, t.bgp.is_best(d, &n.vrf, x)))
        .collect();
    let mine = t.bgp.best.get(&(d, n.vrf.clone()));
    let advertised: Vec<Path> = t
        .bgp
        .sent
        .get(&key)
        .into_iter()
        .flatten()
        .filter_map(|x| mine.and_then(|m| m.get(&x.prefix)))
        .map(|b| Path {
            best: true,
            rib_failure: false,
            ..of(b, true)
        })
        .collect();
    NeighborTables {
        received,
        accepted,
        advertised,
    }
}

fn network(p: (Ipv4Addr, u8)) -> String {
    format!("{}/{}", p.0, p.1)
}

/// The network as IOS-XE prints it: with no length when the length is the
/// classful length.
fn classful_network(p: (Ipv4Addr, u8)) -> String {
    let first = p.0.octets()[0];
    let classful = match first {
        0 if p.0.is_unspecified() => 0,
        0..=127 => 8,
        128..=191 => 16,
        192..=223 => 24,
        _ => 255,
    };
    if p.1 == classful {
        p.0.to_string()
    } else {
        network(p)
    }
}

fn path_text(p: &Path) -> String {
    let mut words: Vec<String> = p.as_path.iter().map(ToString::to_string).collect();
    words.push(p.origin.to_string());
    words.join(" ")
}

/// One row of a table whose header has the network at column `n`, the next
/// hop at column 22, Metric, LocPrf and Weight ending at the columns 47, 54
/// and 61, and the path at column 63. A network that reaches the next-hop
/// column is alone on its line.
fn row(n: usize, status: &str, net: &str, p: &Path) -> String {
    let mut head = format!("{status:<n$}{net}");
    if head.len() > 21 {
        head.push('\n');
        head.push_str(&" ".repeat(22));
    } else {
        head = format!("{head:<22}");
    }
    let lp = p.local_pref.map(|x| x.to_string()).unwrap_or_default();
    format!(
        "{head}{:<16}{:>10}{lp:>7}{:>7} {}",
        p.next_hop.to_string(),
        p.med.map(|m| m.to_string()).unwrap_or_default(),
        p.weight,
        path_text(p)
    )
}

/// The number of prefixes of a table.
fn prefixes(paths: &[Path]) -> usize {
    let mut p: Vec<(Ipv4Addr, u8)> = paths.iter().map(|x| x.prefix).collect();
    p.sort();
    p.dedup();
    p.len()
}

/// The status of a path: valid, best, or best with a RIB failure.
fn status(p: &Path) -> &'static str {
    match (p.best, p.rib_failure) {
        (true, true) => "r>",
        (true, false) => "*>",
        _ => "*",
    }
}

/// The IOS-XE answer of one table.
pub fn iosxe(dev: &Dev, paths: &[Path], version: usize) -> String {
    let n = prefixes(paths);
    if paths.is_empty() {
        return format!("\nTotal number of prefixes {n} \n");
    }
    let rid = dev
        .bgp
        .as_ref()
        .map_or(Ipv4Addr::UNSPECIFIED, |b| b.router_id);
    let mut s = format!(
        "BGP table version is {version}, local router ID is {rid}\nStatus codes: s suppressed, d damped, h history, * valid, > best, i - internal, \n              r RIB-failure, S Stale, m multipath, b backup-path, f RT-Filter, \n              x best-external, a additional-path, c RIB-compressed, \n              t secondary path, L long-lived-stale,\nOrigin codes: i - IGP, e - EGP, ? - incomplete\nRPKI validation codes: V valid, I invalid, N Not found\n\n     Network          Next Hop            Metric LocPrf Weight Path\n"
    );
    for p in paths {
        let st = format!(" {}", status(p));
        let _ = writeln!(s, "{}", row(5, &st, &classful_network(p.prefix), p));
    }
    let _ = write!(s, "\nTotal number of prefixes {n} \n");
    s
}

/// The IOS-XR answer of one table, after the time line `time`.
pub fn iosxr(dev: &Dev, direction: usize, paths: &[Path], time: &str, version: usize) -> String {
    let n = prefixes(paths);
    let (rid, asn) = dev
        .bgp
        .as_ref()
        .map_or((Ipv4Addr::UNSPECIFIED, 0), |b| (b.router_id, b.asn));
    let mut s = format!(
        "{time}BGP router identifier {rid}, local AS number {asn}\nBGP generic scan interval 60 secs\nNon-stop routing is enabled\nBGP table state: Active\nTable ID: 0xe0000000   RD version: {version}\nBGP main routing table version {version}\nBGP NSR Initial initsync version 4 (Reached)\nBGP NSR/ISSU Sync-Group versions 0/0\nBGP scan interval 60 secs\n\n"
    );
    if direction == 2 {
        s.push_str("Network            Next Hop        From            AS Path\n");
        for p in paths {
            let from = p.from.map_or("Local".to_string(), |f| f.to_string());
            let _ = writeln!(
                s,
                "{:<19}{:<16}{from:<16}{}",
                network(p.prefix),
                p.next_hop.to_string(),
                path_text(p)
            );
        }
    } else if !paths.is_empty() {
        s.push_str("Status codes: s suppressed, d damped, h history, * valid, > best\n              i - internal, r RIB-failure, S stale, N Nexthop-discard\nOrigin codes: i - IGP, e - EGP, ? - incomplete\n   Network            Next Hop            Metric LocPrf Weight Path\n");
        for p in paths {
            let _ = writeln!(s, "{}", row(3, status(p), &network(p.prefix), p));
        }
    }
    let _ = write!(s, "\nProcessed {n} prefixes, {} paths\n", paths.len());
    s
}

/// The NX-OS answer of one table.
pub fn nxos(vrf: &str, paths: &[Path]) -> String {
    if paths.is_empty() {
        return "{}\n".to_string();
    }
    let mut by: BTreeMap<(u32, u8), Vec<&Path>> = BTreeMap::new();
    for p in paths {
        by.entry((u32::from(p.prefix.0), p.prefix.1))
            .or_default()
            .push(p);
    }
    let rows: Vec<Value> = by
        .values()
        .map(|ps| {
            let list: Vec<Value> = ps
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let mut row = json!({
                        "pathnr": i.to_string(),
                        "ipnexthop": p.next_hop.to_string(),
                        "aspath": p.as_path.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "),
                        "origin": p.origin.to_string(),
                        "localpref": p.local_pref.unwrap_or(100).to_string(),
                        "metric": p.med.map(|m| m.to_string()).unwrap_or_default(),
                        "weight": p.weight.to_string(),
                        "best": p.best.to_string(),
                    });
                    if let Some(c) = &p.community {
                        row["community"] = json!(c);
                        // The synthetic cloud sends only its standard community.
                        row["extended-communities"] = json!([]);
                    }
                    row
                })
                .collect();
            json!({
                "ipprefix": network(ps[0].prefix),
                "TABLE_path": {"ROW_path": list},
            })
        })
        .collect();
    super::nxos::pretty(&json!({
        "TABLE_vrf": {"ROW_vrf": [{
            "vrf-name-out": vrf,
            "TABLE_afi": {"ROW_afi": [{
                "afi": "1",
                "TABLE_safi": {"ROW_safi": [{
                    "safi": "1",
                    "af-name": "IPv4 Unicast",
                    "TABLE_prefix": {"ROW_prefix": rows},
                }]},
            }]},
        }]},
    }))
}

/// Resolve the speaker once by its IPv4 transport. Its IPv6 transport
/// and its loopback session identify the same BGP process.
fn remote_id(e: &Estate, n: &Neighbor) -> Ipv4Addr {
    if !n.up {
        return Ipv4Addr::UNSPECIFIED;
    }
    if let Some(ext) = e.externals.iter().find(|x| x.ip == n.addr) {
        return ext.speaker_id;
    }
    let speaker = e
        .devs
        .iter()
        .find(|dev| {
            dev.ifaces
                .iter()
                .any(|i| !i.anycast && i.addr.is_some_and(|(a, _)| a == n.addr))
        })
        .expect("BGP transport owner");
    speaker.bgp.as_ref().expect("BGP process").router_id
}

/// The neighbour detail of IOS-XE and IOS-XR: the AS, the router ID and the
/// state of each neighbour of `vrfs`.
pub fn neighbor_detail(e: &Estate, dev: &Dev, vrfs: &dyn Fn(&str) -> bool, time: &str) -> String {
    let mut s = time.to_string();
    let Some(bgp) = &dev.bgp else {
        return s;
    };
    for n in bgp.neighbors.iter().filter(|n| vrfs(&n.vrf)) {
        let link = if n.remote_as == bgp.asn {
            "internal"
        } else {
            "external"
        };
        let state = if n.up {
            "Established, up for 5w6d"
        } else {
            "Idle"
        };
        let _ = writeln!(
            s,
            "BGP neighbor is {}, vrf {},  remote AS {}, {link} link\n  BGP version 4, remote router ID {}\n  BGP state = {state}\n",
            n.addr,
            n.vrf,
            n.remote_as,
            remote_id(e, n)
        );
    }
    s
}

/// The NX-OS neighbour detail.
pub fn nxos_neighbors(e: &Estate, dev: &Dev, v6: &super::v6::Map) -> String {
    let Some(bgp) = &dev.bgp else {
        return "{}\n".to_string();
    };
    let rows: Vec<Value> = bgp
        .neighbors
        .iter()
        .map(|n| (n.addr.to_string(), n))
        .chain(
            v6.neighbors(dev)
                .into_iter()
                .map(|(n, a)| (a.to_string(), n)),
        )
        .map(|(id, n)| {
            json!({
                "neighbor": id,
                "vrf": n.vrf,
                "remoteas": n.remote_as.to_string(),
                "remote-id": remote_id(e, n).to_string(),
                "state": if n.up { "Established" } else { "Idle" },
            })
        })
        .collect();
    super::nxos::pretty(&json!({"TABLE_neighbor": {"ROW_neighbor": rows}}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wan_router_accepts_the_networks_of_the_other_site_with_the_as_of_the_peer() {
        let e = super::super::build::estate(1);
        let t = super::super::route::tables(&e);
        let w = e.devs.iter().position(|d| d.name == "fra-wan1").unwrap();
        let bgp = e.devs[w].bgp.as_ref().unwrap();
        let par = bgp.neighbors.iter().find(|n| n.desc == "par-wan1").unwrap();
        let x = tables(&e, &t, w, par);
        assert!(!x.accepted.is_empty());
        assert!(x.accepted.iter().all(|p| p.as_path.first() == Some(&65020)));
        let prefixes = |v: &[Path]| v.iter().map(|p| p.prefix).collect::<Vec<_>>();
        assert_eq!(prefixes(&x.received), prefixes(&x.accepted));
        let back = e.devs.iter().position(|d| d.name == "par-wan1").unwrap();
        let fra = e.devs[back]
            .bgp
            .as_ref()
            .unwrap()
            .neighbors
            .iter()
            .find(|n| n.desc == "fra-wan1")
            .unwrap();
        let y = tables(&e, &t, back, fra);
        let sent: Vec<_> = x.advertised.iter().map(|p| p.prefix).collect();
        let got: Vec<_> = y.accepted.iter().map(|p| p.prefix).collect();
        assert_eq!(sent, got);
        let networks = |text: &str| {
            text.split_whitespace()
                .map(|cidr| {
                    let (ip, width) = cidr.split_once('/').unwrap();
                    (
                        ip.parse::<Ipv4Addr>().unwrap(),
                        width.parse::<u8>().unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let frankfurt = networks(
            "0.0.0.0/0 10.11.10.0/24 10.11.10.11/32 10.11.10.12/32 10.11.10.13/32 10.11.10.14/32
            10.11.20.0/24 10.11.20.11/32 10.11.20.12/32 10.11.30.0/24 10.11.30.11/32 10.11.30.12/32
            10.11.40.0/24 10.11.40.10/32 10.11.40.53/32 10.11.40.123/32 10.11.50.0/24 10.11.50.11/32
            10.11.50.12/32 10.11.50.21/32 10.11.90.0/24 10.12.99.0/24 10.12.110.0/24 10.12.120.0/24
            10.12.250.0/29 10.16.0.0/31 10.16.0.2/31 10.16.255.1/32 10.17.0.1/32 10.17.0.2/32
            10.17.1.0/31 10.18.0.0/31 10.18.0.2/31 10.18.255.1/32 10.18.255.2/32 10.19.0.0/31
            10.19.0.2/31 10.21.10.0/24 10.21.10.11/32 10.21.10.12/32 10.21.30.0/24 10.21.30.11/32
            10.21.40.0/24 10.21.40.10/32 10.21.40.53/32 10.21.60.0/24 10.21.60.11/32 10.21.60.12/32
            10.21.90.0/24 10.99.0.0/31 10.99.0.2/31 10.250.0.0/31 10.250.0.2/31 203.0.113.0/31",
        );
        let paris = networks(
            "0.0.0.0/0 10.21.10.0/24 10.21.10.11/32 10.21.10.12/32 10.21.30.0/24 10.21.30.11/32
            10.21.40.0/24 10.21.40.10/32 10.21.40.53/32 10.21.60.0/24 10.21.60.11/32 10.21.60.12/32
            10.21.90.0/24 10.22.99.0/24 10.22.110.0/24 10.22.120.0/24 10.22.250.0/29 10.26.0.0/31
            10.26.0.2/31 10.26.255.1/32 10.27.0.1/32 10.27.0.2/32 10.27.1.0/31 10.28.0.0/31
            10.28.0.2/31 10.28.255.1/32 10.28.255.2/32 10.29.0.0/31 10.29.0.2/31 10.99.0.0/31
            10.99.0.2/31 10.250.0.0/31 10.250.0.2/31 198.51.100.0/31",
        );
        assert_eq!(sent, frankfurt);
        assert_eq!(prefixes(&y.received), frankfurt);
        assert_eq!(prefixes(&x.accepted), paris);
        assert_eq!(prefixes(&y.advertised), paris);
    }

    #[test]
    fn the_rows_line_up_with_the_columns_of_the_header() {
        let p = Path {
            prefix: (Ipv4Addr::new(10, 21, 10, 0), 24),
            next_hop: Ipv4Addr::new(10, 250, 0, 1),
            as_path: vec![65020],
            origin: '?',
            local_pref: Some(100),
            med: None,
            weight: 0,
            from: None,
            best: true,
            rib_failure: false,
            community: None,
        };
        let r = row(5, " *>", "10.21.10.0/24", &p);
        let header = "     Network          Next Hop            Metric LocPrf Weight Path";
        assert_eq!(r.find("10.250.0.1"), header.find("Next Hop"));
        assert_eq!(r.find("65020"), header.find("Path"));
        assert_eq!(&r[54..55], "0");
        assert_eq!(&r[52..55], "100");
    }
}

#[cfg(test)]
mod history_tests {
    use super::super::{global, iosxe, route, v6};
    use super::*;

    #[test]
    fn both_transport_families_and_the_loopback_name_ams_spine1() {
        let mut e = global::estate(1);
        let spine = e.devs.iter().position(|d| d.name == "ams-spine1").unwrap();
        for id in ["10.1.0.1", "10.1.0.99", "10.1.0.1"] {
            e.devs[spine].bgp.as_mut().unwrap().router_id = id.parse().unwrap();
            let leaf = e.devs.iter().find(|d| d.name == "ams-leaf1").unwrap();
            let raw = nxos_neighbors(&e, leaf, &v6::Map::new(&e));
            let parsed: Value = serde_json::from_str(&raw).unwrap();
            let rows = parsed["TABLE_neighbor"]["ROW_neighbor"].as_array().unwrap();
            for addr in ["10.1.100.0", "10.1.0.1", "2001:db8:a01:6400::1"] {
                let found: Vec<_> = rows.iter().filter(|n| n["neighbor"] == addr).collect();
                assert_eq!(found.len(), 1);
                assert_eq!(found[0]["remote-id"], id);
            }
        }
        // Move only the transport /31 and keep the original loopbacks.
        for dev in &mut e.devs {
            for i in &mut dev.ifaces {
                if let Some((a, 31)) = &mut i.addr
                    && [ip(10, 1, 100, 0), ip(10, 1, 100, 1)].contains(a)
                {
                    *a = ip(10, 1, 100, 200 + a.octets()[3]);
                }
            }
            if let Some(b) = &mut dev.bgp {
                for n in &mut b.neighbors {
                    if [ip(10, 1, 100, 0), ip(10, 1, 100, 1)].contains(&n.addr) {
                        n.addr = ip(10, 1, 100, 200 + n.addr.octets()[3]);
                    }
                }
            }
        }
        let leaf = e.devs.iter().find(|d| d.name == "ams-leaf1").unwrap();
        let raw: Value =
            serde_json::from_str(&nxos_neighbors(&e, leaf, &v6::Map::new(&e))).unwrap();
        assert!(
            raw["TABLE_neighbor"]["ROW_neighbor"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["neighbor"] == "10.1.100.200" && r["remote-id"] == "10.1.0.1")
        );
        let enterprise = super::super::build::estate(1);
        let bl = enterprise
            .devs
            .iter()
            .find(|d| d.name == "fra-dc-bl1")
            .unwrap();
        let raw: Value =
            serde_json::from_str(&nxos_neighbors(&enterprise, bl, &v6::Map::new(&enterprise)))
                .unwrap();
        assert!(
            raw["TABLE_neighbor"]["ROW_neighbor"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["neighbor"] == "10.19.0.0" && r["remote-id"] == "10.17.0.1")
        );
    }

    fn session(raw: &str, addr: &str) -> (usize, usize, usize, usize) {
        let row: Vec<_> = raw
            .lines()
            .find(|line| line.starts_with(addr))
            .unwrap()
            .split_whitespace()
            .collect();
        assert_eq!(row[8], "5w6d");
        let value = |i: usize| row[i].parse::<usize>().unwrap();
        (value(3), value(4), value(5), value(9))
    }

    #[test]
    fn a_continuing_session_transports_the_withdrawal_and_readvertisement() {
        let mut history = History::default();
        let mut previous = None;
        // The last observation is a separate recovery experiment.
        for (cycle, up, increment) in [(1, true, 0), (2, true, 60), (3, false, 61), (2, true, 61)] {
            let e = global::estate(cycle);
            let t = route::after(&e, &history);
            let raw = |name: &str| {
                let d = e.devs.iter().position(|dev| dev.name == name).unwrap();
                iosxe::render(&e, &t, d).0
            };
            let edge = raw("ams-edge1");
            let fw = raw("ams-fw1");
            let networks = |device: &str, peer: &str| {
                let d = e.devs.iter().position(|dev| dev.name == device).unwrap();
                let neighbor = e.devs[d]
                    .bgp
                    .as_ref()
                    .unwrap()
                    .neighbors
                    .iter()
                    .find(|n| n.addr == peer.parse::<Ipv4Addr>().unwrap())
                    .unwrap();
                tables(&e, &t, d, neighbor)
            };
            let edge_paths = networks("ams-edge1", "10.1.102.0");
            let fw_paths = networks("ams-fw1", "10.1.102.1");
            let prefixes = |paths: &[Path]| paths.iter().map(|p| p.prefix).collect::<Vec<_>>();
            let default = if up {
                vec![(Ipv4Addr::UNSPECIFIED, 0)]
            } else {
                vec![]
            };
            for paths in [
                &edge_paths.advertised,
                &fw_paths.received,
                &fw_paths.accepted,
            ] {
                assert_eq!(prefixes(paths), default, "cycle {cycle}");
            }
            for paths in [
                &fw_paths.advertised,
                &edge_paths.received,
                &edge_paths.accepted,
            ] {
                assert_eq!(
                    prefixes(paths),
                    [(Ipv4Addr::new(10, 0, 0, 0), 8)],
                    "cycle {cycle}"
                );
            }

            let (rx, tx, version, count) = session(&fw["bgp_sessions"], "10.1.102.1 ");
            let (received, sent, _, _) = session(&edge["bgp_sessions"], "10.1.102.0 ");
            assert_eq!(sent, rx);
            assert_eq!(received, tx);
            assert_eq!(count, usize::from(up));
            if let Some((last, prior_version)) = previous {
                assert_eq!(rx, last + increment);
                assert_eq!(version, prior_version + usize::from(increment > 60));
            }
            previous = Some((rx, version));
            let summary = &fw["bgp_sessions"];
            let total = |kind: &str| {
                summary
                    .lines()
                    .find(|l| l.contains(kind))
                    .unwrap()
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap()
            };
            assert_eq!(session(summary, "10.1.101.0 ").3, 73);
            assert_eq!(total(" path entries"), 115 + usize::from(up));
            // 73 PROD, 4 x 10 other tenant routes, the local 10/8
            // and one default. Only the default has duplicate paths.
            assert_eq!(total(" network entries"), 115);
            assert_eq!(total(" networks peaked at"), 115);
            let edge_summary = &edge["bgp_sessions"];
            let expected = if up { 3 } else { 2 };
            assert!(
                edge_summary
                    .lines()
                    .any(|l| l == format!("{expected} network entries"))
            );
            assert!(edge_summary.contains("3 networks peaked at 08:00:00 Nov 2 2026"));
            if !up {
                assert!(edge["bgp_sessions"].contains("00:12:40 Idle"));
                assert!(
                    fw["rib_global"]
                        .lines()
                        .any(|r| r.contains("via 10.1.102.5, 00:12:40"))
                );
            }
            history = t.history;
        }
    }

    #[test]
    fn the_asr_firewall_uses_two_10g_ports_on_bay_one() {
        let mut e = global::estate(1);
        let d = e.devs.iter().position(|d| d.name == "ams-fw1").unwrap();
        let t = route::tables(&e);
        for bandwidth in [None, Some(300_000), None] {
            e.devs[d]
                .ifaces
                .iter_mut()
                .find(|i| i.name == "TenGigabitEthernet0/1/5")
                .unwrap()
                .bandwidth_kbps = bandwidth;
            let (raw, _) = iosxe::render(&e, &t, d);
            for (p, peer) in [
                ("TenGigabitEthernet0/1/5", "ams-edge1"),
                ("TenGigabitEthernet0/1/6", "ams-edge2"),
            ] {
                let (far, port) = e.far(d, p).unwrap();
                assert_eq!(e.devs[far].name, peer);
                assert_eq!(port, "TenGigabitEthernet0/1/0");
                assert_eq!(e.devs[far].iface(&port).speed, 10000);
                let (remote, _) = iosxe::render(&e, &t, far);
                let local_bw = if p.ends_with("/5") { bandwidth } else { None };
                for (capture, interface, override_bw) in
                    [(&raw, p, local_bw), (&remote, port.as_str(), None)]
                {
                    let block: Vec<_> = capture["interfaces"]
                        .split_once(&format!("{interface} is up, line protocol is up\n"))
                        .unwrap()
                        .1
                        .lines()
                        .take_while(|line| line.starts_with(' '))
                        .collect();
                    assert!(
                        block
                            .iter()
                            .any(|line| line.contains("Full-duplex, 10Gb/s"))
                    );
                    let bw = override_bw.unwrap_or(10_000_000);
                    assert!(
                        block
                            .iter()
                            .any(|line| line.contains(&format!("BW {bw} Kbit/sec")))
                    );
                    assert!(capture["config"].contains(&format!("interface {interface}\n")));
                }
                assert!(raw["lldp"].contains(&format!("System Name: {peer}\n")));
                assert!(remote["lldp"].contains("System Name: ams-fw1\n"));
            }
        }
    }
}
