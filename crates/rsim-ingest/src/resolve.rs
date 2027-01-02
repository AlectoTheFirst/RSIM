//! The recursive resolution of the next hop of a collected route path that
//! names a gateway and no interface, for all vendors.
//!
//! A gateway resolves to the longest matching route of its VRF. A path of
//! that route with an interface gives the interface, with the gateway of the
//! path, or with the resolved gateway for a connected path; a path with a
//! gateway and no interface resolves in its turn. A route of the collected
//! table resolves the way the table shows, so through a default route too.
//! A gateway with no route, a resolution that comes back to a route that it
//! already went through, and a route that was not read, is unknown, a local
//! address or a discard route leave the next hop unresolved.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{Prefix, PrefixTable, SourceSpan, TriePrefixTable};

/// The start of the reason of a route whose next hop does not resolve.
pub const NOT_RESOLVED: &str = "next hop not resolved";

/// One path of a collected route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub interface: Option<String>,
    pub gateway: Option<IpAddr>,
    /// The VRF of the gateway, if it is not the VRF of the route.
    pub vrf: Option<String>,
}

/// What a route of the table gives to a resolution through it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// The paths of a route that forwards.
    Paths(Vec<Path>),
    /// A forwarding group with an additional discard choice.
    Mixed(Vec<Path>),
    /// An address of the device itself.
    Local,
    /// A discard route.
    Null,
    /// A route that was not read or whose forwarding is not known.
    Unknown,
}

/// One resolved next hop: the egress interface and the gateway on it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hop {
    pub interface: String,
    pub gateway: Option<IpAddr>,
}

/// Where a route comes from. A collected route resolves the way the device
/// shows it; a computed route resolves through a default route only if the
/// vendor profile allows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Collected,
    Computed,
}

/// True if a route of `origin` resolves its next hop through a default
/// route, with `computed_through_default` the rules of the vendor profile.
/// A computed route resolves through a default route if each rule is
/// [`rsim_routing::ThroughDefault::Resolves`].
pub fn through_default(
    origin: Origin,
    computed_through_default: impl Into<rsim_routing::DefaultRules>,
) -> bool {
    match origin {
        Origin::Collected => true,
        Origin::Computed => {
            let rules: rsim_routing::DefaultRules = computed_through_default.into();
            rules == rsim_routing::DefaultRules::from(rsim_routing::ThroughDefault::Resolves)
        }
    }
}

/// A static route of the config with one gateway of its family and no
/// interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticHop {
    pub vrf: String,
    pub prefix: Prefix,
    pub gateway: IpAddr,
}

/// A selected route of the collected route table: true in `is_static` for
/// a static route and in `is_bgp` for a BGP route, with the gateways of its
/// paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableRoute {
    pub vrf: String,
    pub prefix: Prefix,
    pub is_static: bool,
    pub is_bgp: bool,
    pub gateways: Vec<IpAddr>,
}

/// The routes of one VRF and one address family: the prefixes for the
/// longest match and the routes of each prefix.
type FamilyTable<'a> = (TriePrefixTable<()>, BTreeMap<Prefix, Vec<&'a TableRoute>>);

/// True if the longest match of `gateway` in `trie` is a default route.
fn only_default(trie: &TriePrefixTable<()>, gateway: IpAddr) -> bool {
    trie.longest_match(gateway)
        .is_some_and(|(p, _)| p.len() == 0)
}

/// The rules of a device for a next hop whose longest match is a default
/// route, from the static routes `statics` of its config and its collected
/// route table `routes`. A VRF counts only if `complete` is true for it.
/// Each rule is `NotKnown` with no evidence and with evidence of both kinds.
///
/// - A static route of a family whose gateway matches only a default route
///   of the collected table, and whose prefix does not hold its gateway, is
///   evidence for the static rule of the family: `Resolves` if the table
///   holds a static route of its prefix through its gateway, and
///   `DoesNotResolve` if the table holds no route of its prefix.
/// - A BGP route of the collected table with a gateway that matches only a
///   default route of the table, outside its own prefix, gives `Resolves`
///   to the rule `other`.
pub fn observed_rules(
    statics: &[StaticHop],
    routes: &[TableRoute],
    complete: impl Fn(&str) -> bool,
) -> rsim_routing::DefaultRules {
    observed_family_rules(statics, routes, |v, _| complete(v))
}

pub(crate) fn observed_family_rules(
    statics: &[StaticHop],
    routes: &[TableRoute],
    complete: impl Fn(&str, bool) -> bool,
) -> rsim_routing::DefaultRules {
    let mut tables: BTreeMap<(&str, bool), FamilyTable<'_>> = BTreeMap::new();
    for r in routes {
        let t = tables
            .entry((r.vrf.as_str(), r.prefix.is_ipv4()))
            .or_insert_with(|| (TriePrefixTable::new(), BTreeMap::new()));
        t.0.insert(r.prefix, ());
        t.1.entry(r.prefix).or_default().push(r);
    }
    let rule = |resolves: bool, not: bool| match (resolves, not) {
        (true, false) => rsim_routing::ThroughDefault::Resolves,
        (false, true) => rsim_routing::ThroughDefault::DoesNotResolve,
        _ => rsim_routing::ThroughDefault::NotKnown,
    };
    let mut seen = [(false, false); 2];
    for s in statics {
        let v4 = s.prefix.is_ipv4();
        if v4 != s.gateway.is_ipv4() || s.prefix.contains(s.gateway) || !complete(&s.vrf, v4) {
            continue;
        }
        let Some((trie, by_prefix)) = tables.get(&(s.vrf.as_str(), v4)) else {
            continue;
        };
        if !only_default(trie, s.gateway) {
            continue;
        }
        let at = &mut seen[usize::from(!v4)];
        match by_prefix.get(&s.prefix) {
            None => at.1 = true,
            Some(rs)
                if rs
                    .iter()
                    .any(|r| r.is_static && r.gateways.contains(&s.gateway)) =>
            {
                at.0 = true
            }
            Some(_) => {}
        }
    }
    let bgp = tables.iter().any(|((vrf, v4), (trie, by_prefix))| {
        complete(vrf, *v4)
            && by_prefix.values().flatten().any(|r| {
                r.is_bgp
                    && r.gateways.iter().any(|g| {
                        g.is_ipv4() == *v4 && !r.prefix.contains(*g) && only_default(trie, *g)
                    })
            })
    });
    rsim_routing::DefaultRules {
        static_ipv4: rule(seen[0].0, seen[0].1),
        static_ipv6: rule(seen[1].0, seen[1].1),
        other: rule(bgp, false),
    }
}

/// The spans in their first order, each once.
fn unique(mut spans: Vec<SourceSpan>) -> Vec<SourceSpan> {
    let mut seen = BTreeSet::new();
    spans.retain(|s| seen.insert(s.clone()));
    spans
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Table {
    trie: TriePrefixTable<usize>,
    routes: Vec<(Target, Vec<SourceSpan>)>,
    /// Unread tables of the VRF in IPv4 and IPv6 order.
    unknown: [Option<Vec<SourceSpan>>; 2],
}

/// The routes of each VRF of a device, for the resolution.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Resolver {
    tables: BTreeMap<String, Table>,
}

/// A resolution that did not give a next hop: the reason and the spans of
/// the routes that it went through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unresolved {
    pub reason: String,
    pub why: String,
    pub spans: Vec<SourceSpan>,
}

#[cfg(test)]
thread_local! {
    static GATEWAY_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
struct Walk<'a> {
    discard: bool,
    // None marks an ancestor. Completed routes retain the interfaces
    // whose next hop depends on the address used to reach the route.
    routes: BTreeMap<(&'a str, Prefix), Option<Vec<&'a str>>>,
    connected: BTreeSet<(&'a str, IpAddr)>,
    hops: Vec<Hop>,
    spans: Vec<SourceSpan>,
}

impl Resolver {
    pub fn new() -> Self {
        Resolver::default()
    }

    /// Adds a route. A route of the same VRF and prefix is replaced.
    pub fn add(&mut self, vrf: &str, prefix: Prefix, target: Target, spans: Vec<SourceSpan>) {
        let t = self.tables.entry(vrf.to_string()).or_default();
        match t.trie.get(&prefix) {
            Some(i) => t.routes[*i] = (target, spans),
            None => {
                t.routes.push((target, spans));
                t.trie.insert(prefix, t.routes.len() - 1);
            }
        }
    }

    /// Makes each resolution in a VRF unknown, for example when a line of
    /// its table with no prefix was not read.
    pub fn unknown_vrf(&mut self, vrf: &str, spans: Vec<SourceSpan>) {
        self.tables.entry(vrf.to_string()).or_default().unknown =
            [Some(spans.clone()), Some(spans)];
    }

    pub(crate) fn unknown_family(&mut self, vrf: &str, ipv4: bool, span: SourceSpan) {
        self.tables.entry(vrf.to_string()).or_default().unknown[usize::from(!ipv4)]
            .get_or_insert_default()
            .push(span);
    }

    /// The hops of the paths of a route of `vrf`: a path with an interface
    /// stays as it is, and a path with a gateway and no interface resolves.
    /// The spans are those of the routes of each resolution.
    pub fn resolve(
        &self,
        vrf: &str,
        paths: &[Path],
        through_default: bool,
    ) -> Result<(Vec<Hop>, Vec<SourceSpan>), Unresolved> {
        self.resolve_paths(vrf, paths, through_default, false)
    }

    /// With discard enabled, a nonempty group resolving only to Null has
    /// no forwarding hops. Callers requiring forwarding hops alone reject mixed results.
    pub(crate) fn resolve_paths(
        &self,
        vrf: &str,
        paths: &[Path],
        through_default: bool,
        allow_discard: bool,
    ) -> Result<(Vec<Hop>, Vec<SourceSpan>), Unresolved> {
        let (hops, spans, discard) = self.resolve_choices(vrf, paths, through_default)?;
        if discard && (!allow_discard || !hops.is_empty()) {
            return Err(Unresolved {
                reason: NOT_RESOLVED.to_string(),
                why: format!("next hop through discard route in VRF {vrf}"),
                spans,
            });
        }
        Ok((hops, spans))
    }

    /// The last value records whether any path resolves to a discard.
    pub(crate) fn resolve_choices(
        &self,
        vrf: &str,
        paths: &[Path],
        through_default: bool,
    ) -> Result<(Vec<Hop>, Vec<SourceSpan>, bool), Unresolved> {
        let mut walk = Walk::default();
        for p in paths {
            match (&p.interface, p.gateway) {
                (Some(i), gw) => walk.hops.push(Hop {
                    interface: i.clone(),
                    gateway: gw,
                }),
                (None, Some(g)) => {
                    let in_vrf = p.vrf.as_deref().unwrap_or(vrf);
                    if let Err(why) = self.gateway(in_vrf, g, through_default, &mut walk) {
                        return Err(Unresolved {
                            reason: format!("{NOT_RESOLVED}: {g}"),
                            why,
                            spans: unique(walk.spans),
                        });
                    }
                }
                (None, None) => {
                    return Err(Unresolved {
                        reason: NOT_RESOLVED.to_string(),
                        why: "a path with no next hop and no interface".to_string(),
                        spans: unique(walk.spans),
                    });
                }
            }
        }
        walk.hops.sort();
        walk.hops.dedup();
        Ok((walk.hops, unique(walk.spans), walk.discard))
    }

    /// Evaluate one depth-first walk for the whole set of gateways. A
    /// completed prefix contributes its fixed hops and spans once. Only
    /// an interface without an explicit gateway uses the incoming address.
    fn gateway<'a>(
        &'a self,
        vrf: &'a str,
        g: IpAddr,
        through_default: bool,
        walk: &mut Walk<'a>,
    ) -> Result<(), String> {
        enum Task<'a> {
            Visit(&'a str, IpAddr),
            Path(&'a str, Prefix, IpAddr, &'a Path),
            Finish(&'a str, Prefix, Vec<&'a str>),
        }
        let mut stack = vec![Task::Visit(vrf, g)];
        while let Some(task) = stack.pop() {
            let (vrf, g) = match task {
                Task::Visit(vrf, g) => (vrf, g),
                Task::Finish(vrf, prefix, interfaces) => {
                    walk.routes.insert((vrf, prefix), Some(interfaces));
                    continue;
                }
                Task::Path(vrf, prefix, g, path) => {
                    match (&path.interface, path.gateway) {
                        (Some(i), gw) => walk.hops.push(Hop {
                            interface: i.clone(),
                            gateway: Some(gw.unwrap_or(g)),
                        }),
                        (None, Some(h)) => {
                            stack.push(Task::Visit(path.vrf.as_deref().unwrap_or(vrf), h))
                        }
                        (None, None) => {
                            return Err(format!(
                                "{g} through {prefix} in VRF {vrf}, path with no next hop"
                            ));
                        }
                    }
                    continue;
                }
            };
            let Some(t) = self.tables.get(vrf) else {
                return Err(format!("no route to {g} in VRF {vrf}"));
            };
            if let Some(s) = &t.unknown[usize::from(g.is_ipv6())] {
                walk.spans.extend(s.iter().cloned());
                return Err(format!("route table of VRF {vrf} not known"));
            }
            let Some((prefix, i)) = t.trie.longest_match(g) else {
                return Err(format!("no route to {g} in VRF {vrf}"));
            };
            if prefix.len() == 0 && !through_default {
                return Err(format!("{g} matches only the default route of VRF {vrf}"));
            }
            let key = (vrf, prefix);
            if let Some(done) = walk.routes.get(&key) {
                let Some(interfaces) = done else {
                    return Err(format!("resolution of {g} loops at {prefix} in VRF {vrf}"));
                };
                if !interfaces.is_empty() && walk.connected.insert((vrf, g)) {
                    walk.hops.extend(interfaces.iter().map(|&i| Hop {
                        interface: i.into(),
                        gateway: Some(g),
                    }));
                }
                continue;
            }
            #[cfg(test)]
            GATEWAY_VISITS.set(GATEWAY_VISITS.get() + 1);
            let (target, s) = &t.routes[*i];
            walk.spans.extend(s.iter().cloned());
            let paths = match target {
                Target::Paths(p) if p.is_empty() => {
                    return Err(format!("{g} through {prefix} in VRF {vrf}, no path"));
                }
                Target::Paths(p) => p,
                Target::Mixed(p) => {
                    walk.discard = true;
                    p
                }
                Target::Local => return Err(format!("{g}, local address in VRF {vrf}")),
                Target::Null => {
                    walk.discard = true;
                    walk.routes.insert(key, Some(Vec::new()));
                    continue;
                }
                Target::Unknown => {
                    return Err(format!(
                        "{g} through {prefix} in VRF {vrf}, route not read or not known"
                    ));
                }
            };
            walk.routes.insert(key, None);
            let mut interfaces: Vec<_> = paths
                .iter()
                .filter(|p| p.gateway.is_none())
                .filter_map(|p| p.interface.as_deref())
                .collect();
            if !interfaces.is_empty() {
                walk.connected.insert((vrf, g));
                interfaces.sort_unstable();
                interfaces.dedup();
            }
            stack.push(Task::Finish(vrf, prefix, interfaces));
            stack.extend(paths.iter().rev().map(|p| Task::Path(vrf, prefix, g, p)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn via(iface: Option<&str>, gw: Option<&str>) -> Path {
        Path {
            interface: iface.map(str::to_string),
            gateway: gw.map(|g| g.parse().unwrap()),
            vrf: None,
        }
    }

    fn span(n: u32) -> Vec<SourceSpan> {
        vec![SourceSpan::line("r1/routes", n)]
    }

    fn hop(iface: &str, gw: &str) -> Hop {
        Hop {
            interface: iface.into(),
            gateway: Some(gw.parse().unwrap()),
        }
    }

    /// An IGP with 2 equal paths to the loopback 203.0.113.9, a connected
    /// network and a default route.
    fn resolver() -> Resolver {
        let mut r = Resolver::new();
        r.add(
            "default",
            p("203.0.113.9/32"),
            Target::Paths(vec![
                via(Some("eth1"), Some("198.51.100.2")),
                via(Some("eth2"), Some("198.51.100.6")),
            ]),
            span(1),
        );
        r.add(
            "default",
            p("192.0.2.0/24"),
            Target::Paths(vec![via(Some("eth3"), None)]),
            span(2),
        );
        r.add(
            "default",
            p("0.0.0.0/0"),
            Target::Paths(vec![via(None, Some("192.0.2.254"))]),
            span(3),
        );
        r
    }

    fn fanout(depth: u16) -> Resolver {
        let mut r = Resolver::new();
        for i in 1..=depth {
            let paths = [1, 2]
                .into_iter()
                .map(|host| via(None, Some(&format!("2001:db8:{:x}::{host}", i - 1))))
                .collect();
            r.add(
                "blue",
                p(&format!("2001:db8:{i:x}::/64")),
                Target::Paths(paths),
                span(i.into()),
            );
        }
        r.add(
            "blue",
            p("2001:db8::/64"),
            Target::Paths(vec![via(Some("eth1"), None)]),
            span(10000),
        );
        r
    }

    #[test]
    fn recursive_collected_fanout_handles_deep_chains() {
        let r = fanout(4096);
        let root = via(None, Some("2001:db8:1000::1"));
        GATEWAY_VISITS.set(0);
        let (hops, spans) = r.resolve("blue", &[root], true).unwrap();
        assert!(GATEWAY_VISITS.get() <= 4097);
        assert_eq!(
            hops,
            [hop("eth1", "2001:db8::1"), hop("eth1", "2001:db8::2")]
        );
        assert_eq!(spans.len(), 4097);
        let mut lines: Vec<_> = spans
            .into_iter()
            .map(|s| {
                assert_eq!(s, SourceSpan::line("r1/routes", s.first_line));
                s.first_line
            })
            .collect();
        lines.sort_unstable();
        assert_eq!(lines, (1..=4096).chain([10000]).collect::<Vec<_>>());
    }

    #[test]
    fn recursive_collected_fanout_preserves_vrf_gateway_and_provenance() {
        let mut r = fanout(10);
        r.add(
            "red",
            p("2001:db8::/64"),
            Target::Paths(vec![via(Some("eth2"), None)]),
            span(10001),
        );
        let mut alternate = via(None, Some("2001:db8::2"));
        alternate.vrf = Some("red".into());
        let roots = [via(None, Some("2001:db8:a::1")), alternate];
        GATEWAY_VISITS.set(0);
        let (hops, spans) = r.resolve("blue", &roots, true).unwrap();
        assert_eq!(
            hops,
            [
                hop("eth1", "2001:db8::1"),
                hop("eth1", "2001:db8::2"),
                hop("eth2", "2001:db8::2")
            ]
        );
        let expected = (1..=10)
            .rev()
            .chain([10000, 10001])
            .flat_map(span)
            .collect::<Vec<_>>();
        assert_eq!(spans, expected);
        // One root, up to two gateways for each of ten lower prefixes,
        // and a second VRF with the same gateway.
        assert!(
            GATEWAY_VISITS.get() <= 22,
            "{} visits",
            GATEWAY_VISITS.get()
        );
        r.add("red", p("2001:db8::/64"), Target::Unknown, span(10001));
        let err = r.resolve("blue", &roots, true).unwrap_err();
        assert_eq!(err.spans, expected);
        assert_eq!(
            err.why,
            "2001:db8::2 through 2001:db8::/64 in VRF red, route not read or not known"
        );
    }

    #[test]
    fn a_next_hop_through_an_igp_with_two_paths_gives_two_hops() {
        let (hops, spans) = resolver()
            .resolve("default", &[via(None, Some("203.0.113.9"))], true)
            .unwrap();
        assert_eq!(
            hops,
            [hop("eth1", "198.51.100.2"), hop("eth2", "198.51.100.6")]
        );
        assert_eq!(spans, span(1));
    }

    #[test]
    fn a_next_hop_through_the_default_route_recurses_to_the_connected_network() {
        let r = resolver();
        let (hops, spans) = r
            .resolve("default", &[via(None, Some("203.0.113.50"))], true)
            .unwrap();
        assert_eq!(hops, [hop("eth3", "192.0.2.254")]);
        assert_eq!(spans, [span(3), span(2)].concat());
        let e = r
            .resolve("default", &[via(None, Some("203.0.113.50"))], false)
            .unwrap_err();
        assert_eq!(e.reason, "next hop not resolved: 203.0.113.50");
    }

    #[test]
    fn a_path_with_an_interface_stays_as_it_is() {
        let (hops, _) = Resolver::new()
            .resolve("default", &[via(Some("eth9"), Some("192.0.2.1"))], true)
            .unwrap();
        assert_eq!(hops, [hop("eth9", "192.0.2.1")]);
    }

    #[test]
    fn a_loop_an_unknown_route_and_a_missing_route_give_no_hop() {
        let mut r = Resolver::new();
        r.add(
            "default",
            p("198.51.100.240/28"),
            Target::Paths(vec![via(None, Some("198.51.100.250"))]),
            span(1),
        );
        r.add(
            "default",
            p("198.51.100.248/29"),
            Target::Paths(vec![via(None, Some("198.51.100.241"))]),
            span(2),
        );
        r.add("default", p("192.0.2.0/24"), Target::Unknown, span(3));
        r.add("default", p("192.0.2.128/25"), Target::Local, span(4));
        let e = r
            .resolve("default", &[via(None, Some("198.51.100.250"))], true)
            .unwrap_err();
        assert_eq!(e.reason, "next hop not resolved: 198.51.100.250");
        assert!(e.why.contains("loops at"), "{e:?}");
        assert_eq!(e.spans, [span(2), span(1)].concat());
        let e = r
            .resolve("default", &[via(None, Some("192.0.2.1"))], true)
            .unwrap_err();
        assert!(e.why.contains("not read"), "{e:?}");
        assert_eq!(e.spans, span(3));
        assert!(
            r.resolve("default", &[via(None, Some("192.0.2.129"))], true)
                .is_err()
        );
        assert!(
            r.resolve("default", &[via(None, Some("203.0.113.1"))], true)
                .is_err()
        );
        assert!(
            r.resolve("BLUE", &[via(None, Some("198.51.100.250"))], true)
                .is_err()
        );
    }

    #[test]
    fn two_paths_to_one_next_hop_are_not_a_loop() {
        let mut r = resolver();
        r.add(
            "default",
            p("198.51.100.64/26"),
            Target::Paths(vec![
                via(None, Some("203.0.113.9")),
                via(None, Some("203.0.113.9")),
            ]),
            span(5),
        );
        let (hops, spans) = r
            .resolve("default", &[via(None, Some("198.51.100.65"))], true)
            .unwrap();
        assert_eq!(
            hops,
            [hop("eth1", "198.51.100.2"), hop("eth2", "198.51.100.6")]
        );
        assert_eq!(spans, [span(5), span(1)].concat());
    }

    #[test]
    fn a_next_hop_in_another_vrf_resolves_there() {
        let mut path = via(None, Some("203.0.113.9"));
        assert!(
            resolver()
                .resolve("RED", std::slice::from_ref(&path), true)
                .is_err()
        );
        path.vrf = Some("default".into());
        let (hops, spans) = resolver().resolve("RED", &[path], true).unwrap();
        assert_eq!(
            hops,
            [hop("eth1", "198.51.100.2"), hop("eth2", "198.51.100.6")]
        );
        assert_eq!(spans, span(1));
    }

    #[test]
    fn a_family_gap_follows_the_recursive_gateway() {
        let mut r = resolver();
        r.unknown_family("default", false, SourceSpan::line("r1/routes", 9));
        assert!(
            r.resolve("default", &[via(None, Some("203.0.113.9"))], true)
                .is_ok()
        );
        let e = r
            .resolve("default", &[via(None, Some("2001:db8::1"))], true)
            .unwrap_err();
        assert_eq!(e.spans, span(9));
    }

    #[test]
    fn an_unknown_vrf_gives_no_hop() {
        let mut r = resolver();
        r.unknown_vrf("default", span(9));
        let e = r
            .resolve("default", &[via(None, Some("203.0.113.9"))], true)
            .unwrap_err();
        assert_eq!(e.spans, span(9));
    }

    #[test]
    fn only_a_computed_route_reads_the_flag_of_the_profile() {
        assert!(through_default(Origin::Collected, false));
        assert!(through_default(Origin::Collected, true));
        assert!(!through_default(Origin::Computed, false));
        assert!(through_default(Origin::Computed, true));
    }

    #[test]
    fn the_collected_table_shows_the_rule_of_a_static_route_through_a_default_route() {
        use rsim_routing::ThroughDefault;
        let hop = |vrf: &str, prefix: &str, gw: &str| StaticHop {
            vrf: vrf.to_string(),
            prefix: p(prefix),
            gateway: gw.parse().unwrap(),
        };
        let route = |prefix: &str, is_static: bool, gws: &[&str]| TableRoute {
            vrf: "default".to_string(),
            prefix: p(prefix),
            is_static,
            is_bgp: false,
            gateways: gws.iter().map(|g| g.parse().unwrap()).collect(),
        };
        let table = vec![
            route("0.0.0.0/0", true, &["192.0.2.1"]),
            route("192.0.2.0/24", false, &[]),
            route("198.51.100.0/24", true, &["203.0.113.9"]),
            route("::/0", true, &["2001:db8::1"]),
            route("2001:db8::/64", false, &[]),
            route("2001:db8:1::/48", true, &["2001:db8:9::9"]),
        ];
        let all = |_: &str| true;
        let v4 = |statics: &[StaticHop], complete: &dyn Fn(&str) -> bool| {
            observed_rules(statics, &table, complete).static_ipv4
        };
        let held = [hop("default", "198.51.100.0/24", "203.0.113.9")];
        assert_eq!(v4(&held, &all), ThroughDefault::Resolves);
        let missing = [hop("default", "203.0.113.128/25", "203.0.113.50")];
        assert_eq!(v4(&missing, &all), ThroughDefault::DoesNotResolve);
        let both = [held[0].clone(), missing[0].clone()];
        assert_eq!(v4(&both, &all), ThroughDefault::NotKnown);
        let covered = [hop("default", "203.0.113.128/25", "192.0.2.7")];
        assert_eq!(v4(&covered, &all), ThroughDefault::NotKnown);
        assert_eq!(v4(&missing, &|_| false), ThroughDefault::NotKnown);
        let red = [hop("RED", "203.0.113.128/25", "203.0.113.50")];
        assert_eq!(v4(&red, &all), ThroughDefault::NotKnown);
        let v6_held = [hop("default", "2001:db8:1::/48", "2001:db8:9::9")];
        let rules = observed_rules(&v6_held, &table, all);
        assert_eq!(rules.static_ipv6, ThroughDefault::Resolves);
        assert_eq!(rules.static_ipv4, ThroughDefault::NotKnown);
        let v6_missing = [hop("default", "2001:db8:2::/48", "2001:db8:9::9")];
        assert_eq!(
            observed_rules(&v6_missing, &table, all).static_ipv6,
            ThroughDefault::DoesNotResolve
        );
        assert_eq!(
            observed_rules(&held, &table, all).static_ipv6,
            ThroughDefault::NotKnown
        );
    }

    #[test]
    fn a_collected_bgp_route_through_a_default_route_shows_the_rule_of_other_routes() {
        use rsim_routing::ThroughDefault;
        let route = |prefix: &str, is_bgp: bool, gw: &str| TableRoute {
            vrf: "default".to_string(),
            prefix: p(prefix),
            is_static: !is_bgp,
            is_bgp,
            gateways: vec![gw.parse().unwrap()],
        };
        let mut table = vec![
            route("0.0.0.0/0", false, "192.0.2.1"),
            route("192.0.2.0/25", false, "192.0.2.1"),
            route("198.51.100.0/24", true, "192.0.2.9"),
            route("203.0.113.0/25", true, "203.0.113.100"),
        ];
        let all = |_: &str| true;
        assert_eq!(
            observed_rules(&[], &table, all).other,
            ThroughDefault::NotKnown
        );
        table.push(route("203.0.113.128/25", true, "192.0.2.200"));
        assert_eq!(
            observed_rules(&[], &table, all).other,
            ThroughDefault::Resolves
        );
        assert_eq!(
            observed_rules(&[], &table, |_| false).other,
            ThroughDefault::NotKnown
        );
    }

    #[test]
    fn a_recursive_discard_preserves_its_evidence_and_cannot_mask_a_forwarding_path() {
        let mut r = Resolver::new();
        r.add("default", p("192.0.2.250/32"), Target::Null, span(1));
        let paths = [via(None, Some("192.0.2.250")), via(Some("eth1"), None)];
        let (hops, spans) = r.resolve_paths("default", &paths[..1], true, true).unwrap();
        assert!(hops.is_empty());
        assert_eq!(spans, span(1));
        assert!(r.resolve_paths("default", &paths, true, true).is_err());
    }
}
