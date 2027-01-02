//! The BGP processes of an IOS-XE running config for the BGP calculation:
//! the process of the default VRF and of each VRF of an `address-family
//! <family> vrf <name>` stanza, with the router ID, the cluster ID, the
//! `bgp` options, `maximum-paths`, the `network` and `aggregate-address`
//! lines and the neighbours, and the route maps, the prefix lists, the
//! community lists and the AS-path lists in the form of NX-OS.
//!
//! The settings of a neighbour in a unicast family or in `l2vpn evpn` of
//! the default VRF come from its own `neighbor <peer> <keyword>` lines of
//! the address family, and for IPv4 unicast of the default VRF also of the
//! global part, then from the `template peer-policy` stanzas that it
//! inherits in descending sequence order, then from its peer
//! group. A VRF takes the router ID of its `bgp router-id` line, else the
//! one of the global part. A line of a process, a neighbour, a peer group
//! or a template that the reader does not lower, other than a line with no
//! effect on the routes, is a gap.
//!
//! A unicast family reads `redistribute connected`, `static` and `ospf
//! <id>` with the options `match`, `route-map` and `metric`, and
//! `default-information originate`. `default-information originate` of the
//! global part is a line of IPv4 unicast of the default VRF. `match
//! external` and `match nssa-external` with no type take both types.
//!
//! A `vrf definition` or an `ip vrf` gives the route distinguisher and the
//! route targets of its VRF. A `route-target` line of the VRF applies to
//! both families, and a line of an address family to that family. The
//! route targets of IPv4 apply to the VRF, and an IPv6 family with other
//! route targets is a gap of IPv6. Each `route-target` line that is not
//! read, each `import`, `export` and `route-replicate` line and the `vnid`
//! line of a VRF are gaps of their VRF. Each `route-replicate` line of a
//! `global-address-family` is a gap of the default VRF, and an `export
//! ipv4 unicast` or `export ipv6 unicast` line is a gap of the default VRF
//! too. An `address-family l2vpn` stanza of `router bgp` with a VRF and
//! `advertise l2vpn evpn` of a unicast family of a VRF are gaps of the
//! VRF.
//!
//! The line `bgp nexthop route-map <name>` of a unicast family gives the
//! rule of its VRF for a BGP next hop whose longest match is a default
//! route ([`nexthop_rules`]).

use crate::source::SourceFile;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::Prefix;
use rsim_routing::Platform;
use rsim_routing::bgp::MaximumPaths;
use rsim_routing::bgp::{
    AdminValue, Aggregate, Asn, BgpOptions, BgpProcess, Family, Network, NextHopSelf,
    OspfRouteType, RedistSource, Redistribution, RouteDistinguisher, RouteKey, VrfTargets,
};

use crate::bgp_build::CollectedBgp;
use crate::bgp_config::{
    AfSettings, DeviceBgp, FAMILIES, UNICAST, family_of, lowered, maximum_paths_count, no_effect,
    span, unicast_of, unread_route_family,
};
use crate::bgp_peers::{BgpConfig, DEFAULT_VRF, family};
use crate::coverage::{Reach, State, Table};
use crate::links::BgpPeer;
use crate::stanza::{Document, Stanza};

fn words(s: &Stanza) -> Vec<&str> {
    s.key.split_whitespace().collect()
}

fn lines(s: &Stanza) -> (u32, u32) {
    (s.first_line, s.last_line)
}

/// The handled lines of the global part of `router bgp`.
const PROCESS_LINES: &[&str] = &[
    "bgp router-id *",
    "bgp cluster-id *",
    "bgp always-compare-med",
    "bgp deterministic-med",
    "bgp bestpath compare-routerid",
    "bgp bestpath med missing-as-worst",
    "bgp bestpath med confed",
    "bgp bestpath as-path multipath-relax",
    "bgp default local-preference *",
    "no synchronization",
    "no auto-summary",
];

/// The handled `neighbor` lines of the settings of an address family, in
/// the global part and in an address family.
const NEIGHBOR_LINES: &[&str] = &[
    "neighbor * route-map * in",
    "neighbor * route-map * out",
    "neighbor * route-reflector-client",
    "neighbor * next-hop-self",
    "neighbor * next-hop-self all",
    "neighbor * send-community",
    "neighbor * send-community *",
    "neighbor * remove-private-as",
];

/// The handled lines of an address family.
const AF_LINES: &[&str] = &[
    "network *",
    "network * route-map *",
    "network * mask *",
    "network * mask * route-map *",
    "maximum-paths *",
    "maximum-paths ibgp *",
    "bgp router-id *",
    "bgp nexthop route-map *",
    "no synchronization",
    "no auto-summary",
];

/// The handled lines of a `template peer-policy`.
const TEMPLATE_LINES: &[&str] = &[
    "route-map * in",
    "route-map * out",
    "route-reflector-client",
    "next-hop-self",
    "next-hop-self all",
    "send-community",
    "send-community *",
    "remove-private-as",
];

/// Adds the handled lines that the reader lowers. Call it before the
/// entries of the routing processes and of the route maps and lists.
pub fn push_entries(t: &mut Table) {
    let tree =
        |t: &mut Table, levels: &[&str]| t.push_levels(levels, State::Handled, Reach::Subtree);
    let p = "router bgp *";
    for line in PROCESS_LINES.iter().chain(NEIGHBOR_LINES) {
        tree(t, &[p, line]);
    }

    for line in AF_LINES.iter().chain(NEIGHBOR_LINES) {
        tree(t, &[p, "address-family ..", line]);
    }
    t.push_checked(
        &[p, "address-family ..", "aggregate-address .."],
        State::Handled,
        Reach::Subtree,
        aggregate_options,
    );
    for line in TEMPLATE_LINES {
        tree(t, &[p, "template peer-policy *", line]);
    }
    for object in [
        "route-map * permit *",
        "route-map * deny *",
        "route-map * permit",
        "route-map * deny",
        "ip prefix-list ..",
        "ipv6 prefix-list ..",
        "ip community-list ..",
        "ip as-path access-list ..",
    ] {
        tree(t, &[object]);
    }
}

/// True for an `aggregate-address` line with a prefix, or an address and
/// a mask, and only the options `summary-only` and `as-set`.
fn aggregate_options(key: &str) -> bool {
    let w: Vec<&str> = key.split_whitespace().collect();
    let ["aggregate-address", _, rest @ ..] = w.as_slice() else {
        return false;
    };
    let opts = match rest {
        [m, opts @ ..] if m.parse::<Ipv4Addr>().is_ok() => opts,
        _ => rest,
    };
    opts.iter().all(|o| matches!(*o, "summary-only" | "as-set"))
}

/// A `redistribute` statement into BGP: the source, the OSPF route types of
/// `match`, the route-map and the metric.
type RedistLine = (
    RedistSource,
    Option<BTreeSet<OspfRouteType>>,
    Option<String>,
    Option<u32>,
);

/// The statement of the words of a `redistribute` line. `None` for a form
/// that the reader does not lower.
fn redistribute_words(w: &[&str]) -> Option<RedistLine> {
    let (source, mut rest) = match w {
        ["redistribute", "connected", rest @ ..] => (RedistSource::Connected, rest),
        ["redistribute", "static", rest @ ..] => (RedistSource::Static, rest),
        ["redistribute", "ospf", id, rest @ ..] if id.parse::<u32>().is_ok() => {
            (RedistSource::Ospf(Some((*id).to_string())), rest)
        }
        _ => return None,
    };
    let ospf = matches!(source, RedistSource::Ospf(_));
    let (mut types, mut policy, mut metric) = (None, None, None);
    while let Some((first, more)) = rest.split_first() {
        match (*first, more) {
            ("route-map", [m, tail @ ..]) if policy.is_none() => {
                policy = Some((*m).to_string());
                rest = tail;
            }
            ("metric", [n, tail @ ..]) if metric.is_none() => {
                metric = Some(n.parse::<u32>().ok()?);
                rest = tail;
            }
            ("match", tail) if ospf && types.is_none() => {
                use OspfRouteType::*;
                let mut set = BTreeSet::new();
                let mut t = tail;
                loop {
                    t = match t {
                        ["internal", x @ ..] => {
                            set.insert(Internal);
                            x
                        }
                        ["external", "1", x @ ..] => {
                            set.insert(External1);
                            x
                        }
                        ["external", "2", x @ ..] => {
                            set.insert(External2);
                            x
                        }
                        ["external", x @ ..] => {
                            set.extend([External1, External2]);
                            x
                        }
                        ["nssa-external", "1", x @ ..] => {
                            set.insert(NssaExternal1);
                            x
                        }
                        ["nssa-external", "2", x @ ..] => {
                            set.insert(NssaExternal2);
                            x
                        }
                        ["nssa-external", x @ ..] => {
                            set.extend([NssaExternal1, NssaExternal2]);
                            x
                        }
                        _ => break,
                    };
                }
                if set.is_empty() {
                    return None;
                }
                types = Some(set);
                rest = t;
            }
            _ => return None,
        }
    }
    Some((source, types, policy, metric))
}

/// The kind of a line of a neighbour, a peer group or a template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Line {
    /// The reader of this module reads the line.
    Read,
    /// The reader of the neighbours reads the line.
    Other,
    NoEffect,
    Gap,
}

/// Reads the words of a line of a neighbour after `neighbor <peer>`, or of
/// a template, into the settings of an address family.
fn af_line(w: &[&str], af: &mut AfSettings) -> Line {
    match w {
        ["route-map", m, "in"] => af.import = Some((*m).to_string()),
        ["route-map", m, "out"] => af.export = Some((*m).to_string()),
        ["route-reflector-client"] => af.rr_client = Some(true),
        ["next-hop-self"] => af.next_hop_self = Some(NextHopSelf::On),
        ["next-hop-self", "all"] => af.next_hop_self = Some(NextHopSelf::All),
        ["send-community"] | ["send-community", "standard"] => af.send_community = Some(true),
        ["send-community", "extended"] => af.send_community_extended = Some(true),
        ["send-community", "both"] => {
            af.send_community = Some(true);
            af.send_community_extended = Some(true);
        }
        ["remove-private-as"] => {
            af.remove_private_as = Some(rsim_routing::bgp::RemovePrivateAs::Plain)
        }
        ["remote-as", ..]
        | ["peer-group"]
        | ["peer-group", _]
        | ["update-source", _]
        | ["shutdown"]
        | ["local-as", ..]
        | ["inherit", ..]
        | ["activate"]
        | ["exit-peer-policy"]
        | ["exit-peer-session"] => return Line::Other,
        w if no_effect(w) => return Line::NoEffect,
        _ => return Line::Gap,
    }
    Line::Read
}

/// The words after `address-family`: the VRF and the family of the
/// calculation, for example `ipv4 vrf RED`. `None` for a family other than
/// IPv4 and IPv6 unicast and `l2vpn evpn`.
fn af_scope(w: &[&str]) -> (String, Option<Family>) {
    let (fam, vrf) = match w.iter().position(|x| *x == "vrf") {
        Some(i) => (&w[..i], w.get(i + 1).copied()),
        None => (w, None),
    };
    (
        vrf.unwrap_or(DEFAULT_VRF).to_string(),
        family(fam).and_then(|f| family_of(&f)),
    )
}

/// The name of a neighbour or a peer group as a key: an address in its
/// canonical text, else the name.
fn key(name: &str) -> String {
    name.parse::<IpAddr>()
        .map_or_else(|_| name.to_string(), |a| a.to_string())
}

/// A gap line: the masked text, the lines and the families.
type GapLine = (String, (u32, u32), Vec<Family>);

/// The settings of a neighbour, a peer group or a `template peer-policy` in
/// one family.
#[derive(Clone, Debug, Default)]
struct Entry {
    settings: AfSettings,
    /// The peer-policy templates that it inherits, with their sequence
    /// numbers.
    policies: Vec<(u32, String)>,
    gaps: Vec<GapLine>,
}

/// The originations and the options of the address families of a VRF.
#[derive(Default)]
struct VrfLines {
    router_id: Option<Ipv4Addr>,
    networks: Vec<Network>,
    aggregates: Vec<Aggregate>,
    family_paths: BTreeMap<Family, MaximumPaths>,
    redistributions: Vec<Redistribution>,
    default_originate: BTreeSet<Family>,
}

struct Reader<'a> {
    mask: &'a dyn Fn(&str) -> String,
    file: SourceFile<'a>,
    /// The settings of each VRF, family and name.
    af: BTreeMap<(String, Family, String), Entry>,
    /// The peer group of each VRF and name.
    group_of: BTreeMap<(String, String), String>,
    /// The peer-session templates of each VRF and name.
    sessions: BTreeMap<(String, String), Vec<String>>,
    policy_templates: BTreeMap<String, Entry>,
    /// The peer-session templates that each one inherits, and its gaps.
    session_templates: BTreeMap<String, (Vec<String>, Vec<GapLine>)>,
    vrfs: BTreeMap<String, VrfLines>,
}

/// The prefix of an address and a dotted mask.
fn with_mask(a: &str, m: &str) -> Option<Prefix> {
    let addr: Ipv4Addr = a.parse().ok()?;
    let bits = u32::from(m.parse::<Ipv4Addr>().ok()?);
    if bits.count_ones() != bits.leading_ones() {
        return None;
    }
    format!("{addr}/{}", bits.leading_ones()).parse().ok()
}

/// The prefix of a `network` or `aggregate-address` line with no mask: an
/// IPv6 prefix, or an IPv4 address with its classful length.
fn bare(a: &str) -> Option<Prefix> {
    if a.contains(':') {
        return a.parse().ok();
    }
    if !crate::bgp_table::network_ok(a) || a.contains('/') {
        return None;
    }
    crate::bgp_table::classful(a).parse().ok()
}

impl Reader<'_> {
    fn entry(&mut self, vrf: &str, f: Family, name: &str) -> &mut Entry {
        self.af.entry((vrf.to_string(), f, key(name))).or_default()
    }

    /// Reads one `neighbor <name> <words>` line of the global part, with
    /// `fam` `None`, or of an address family of `vrf`.
    fn neighbor_line(
        &mut self,
        vrf: &str,
        fam: Option<Family>,
        name: &str,
        rest: &[&str],
        s: &Stanza,
        read: &mut BTreeSet<u32>,
    ) {
        let f = fam.unwrap_or(Family::Ipv4Unicast);
        match rest {
            ["peer-group", g] => {
                self.group_of
                    .insert((vrf.to_string(), key(name)), (*g).to_string());
            }
            ["inherit", "peer-policy", t, seq @ ..] => {
                let seq = seq.first().and_then(|x| x.parse().ok()).unwrap_or(0);
                self.entry(vrf, f, name)
                    .policies
                    .push((seq, (*t).to_string()));
            }
            ["inherit", "peer-session", t, ..] => {
                self.sessions
                    .entry((vrf.to_string(), key(name)))
                    .or_default()
                    .push((*t).to_string());
            }
            _ => {
                let mask = self.mask;
                let e = self.entry(vrf, f, name);
                match af_line(rest, &mut e.settings) {
                    Line::Read => {
                        read.insert(s.first_line);
                    }
                    Line::Gap => e.gaps.push((
                        mask(&s.key),
                        lines(s),
                        fam.map_or(UNICAST.to_vec(), |f| vec![f]),
                    )),
                    Line::Other | Line::NoEffect => {}
                }
            }
        }
    }

    /// Reads one line of an address family of `vrf` in the family `f`
    /// other than a `neighbor` line. Gives false for a gap.
    fn af_item(&mut self, vrf: &str, f: Family, w: &[&str], s: &Stanza) -> bool {
        let spans = vec![span(self.file, lines(s))];
        let v = self.vrfs.entry(vrf.to_string()).or_default();
        let fits = |p: Option<Prefix>| p.map(RouteKey::unicast).filter(|k| k.family == f);
        let network = |k: RouteKey, policy: Option<&str>| Network {
            key: k,
            policy: policy.map(str::to_string),
            spans: spans.clone(),
        };
        match w {
            ["network", a, "mask", m] => fits(with_mask(a, m))
                .map(|k| v.networks.push(network(k, None)))
                .is_some(),
            ["network", a, "mask", m, "route-map", r] => fits(with_mask(a, m))
                .map(|k| v.networks.push(network(k, Some(*r))))
                .is_some(),
            ["network", a] => fits(bare(a))
                .map(|k| v.networks.push(network(k, None)))
                .is_some(),
            ["network", a, "route-map", r] => fits(bare(a))
                .map(|k| v.networks.push(network(k, Some(*r))))
                .is_some(),
            ["aggregate-address", rest @ ..] => {
                let (p, opts) = match rest {
                    [a, m, opts @ ..] if m.parse::<Ipv4Addr>().is_ok() => (with_mask(a, m), opts),
                    [a, opts @ ..] => (bare(a), opts),
                    [] => (None, rest),
                };
                if !opts.iter().all(|o| matches!(*o, "summary-only" | "as-set")) {
                    return false;
                }
                fits(p)
                    .map(|k| {
                        v.aggregates.push(Aggregate {
                            key: k,
                            summary_only: opts.contains(&"summary-only"),
                            as_set: opts.contains(&"as-set"),
                            spans: spans.clone(),
                        })
                    })
                    .is_some()
            }
            ["maximum-paths", n] => {
                let m = &mut v.family_paths.entry(f).or_default().ebgp;
                maximum_paths_count(n)
                    .filter(|n| m.is_none_or(|x| x == *n))
                    .map(|n| *m = Some(n))
                    .is_some()
            }
            ["maximum-paths", "ibgp", n] => {
                let m = &mut v.family_paths.entry(f).or_default().ibgp;
                maximum_paths_count(n)
                    .filter(|n| m.is_none_or(|x| x == *n))
                    .map(|n| *m = Some(n))
                    .is_some()
            }
            ["bgp", "router-id", a] if vrf != DEFAULT_VRF => a
                .parse::<Ipv4Addr>()
                .ok()
                .map(|x| v.router_id = Some(x))
                .is_some(),
            ["no", "synchronization"] | ["no", "auto-summary"] => true,
            ["bgp", "nexthop", "route-map", _] => true,
            ["default-information", "originate"] => {
                v.default_originate.insert(f);
                true
            }
            ["redistribute", ..] => match redistribute_words(w) {
                Some((source, ospf_match, policy, metric)) => {
                    v.redistributions.push(Redistribution {
                        family: f,
                        source,
                        ospf_match,
                        policy,
                        metric,
                        spans: spans.clone(),
                    });
                    true
                }
                None => false,
            },
            _ => false,
        }
    }

    /// The settings of a `template peer-policy` and of the templates that it
    /// inherits, with their gap lines.
    fn policy_template(
        &self,
        name: &str,
        path: &mut Vec<String>,
        gaps: &mut Vec<GapLine>,
    ) -> AfSettings {
        let Some(t) = self.policy_templates.get(name) else {
            return AfSettings::default();
        };
        if path.iter().any(|p| p == name) {
            return AfSettings::default();
        }
        path.push(name.to_string());
        let mut own = t.settings.clone();
        gaps.extend(t.gaps.iter().cloned());
        let mut more = t.policies.clone();
        more.sort_by_key(|(seq, _)| super::profile::peer_policy_order(*seq));
        for (_, n) in &more {
            let p = self.policy_template(n, path, gaps);
            own.fill(&p);
        }
        path.pop();
        own
    }

    /// The settings of a neighbour or a peer group in `vrf` and `f`: its
    /// own lines, then its peer-policy templates, then its peer group.
    fn settings(
        &self,
        vrf: &str,
        f: Family,
        name: &str,
        seen: &mut Vec<String>,
        gaps: &mut Vec<GapLine>,
    ) -> AfSettings {
        let k = key(name);
        if seen.contains(&k) {
            return AfSettings::default();
        }
        seen.push(k.clone());
        let e = self
            .af
            .get(&(vrf.to_string(), f, k.clone()))
            .cloned()
            .unwrap_or_default();
        let mut own = e.settings;
        gaps.extend(e.gaps);
        let mut policies = e.policies;
        policies.sort_by_key(|(seq, _)| super::profile::peer_policy_order(*seq));
        for (_, p) in &policies {
            let x = self.policy_template(p, &mut Vec::new(), gaps);
            own.fill(&x);
        }
        if let Some(g) = self.group_of.get(&(vrf.to_string(), k)) {
            let x = self.settings(vrf, f, g, seen, gaps);
            own.fill(&x);
        }
        own
    }

    /// The gap lines of the peer-session templates of a neighbour or a
    /// peer group, of the templates that they inherit and of its peer
    /// group.
    fn session_gaps(&self, vrf: &str, name: &str, seen: &mut Vec<String>, gaps: &mut Vec<GapLine>) {
        let k = key(name);
        if seen.contains(&k) {
            return;
        }
        seen.push(k.clone());
        let mut todo: Vec<String> = self
            .sessions
            .get(&(vrf.to_string(), k.clone()))
            .cloned()
            .unwrap_or_default();
        let mut done: Vec<String> = Vec::new();
        while let Some(t) = todo.pop() {
            if done.contains(&t) {
                continue;
            }
            if let Some((parents, g)) = self.session_templates.get(&t) {
                gaps.extend(g.iter().cloned());
                todo.extend(parents.iter().cloned());
            }
            done.push(t);
        }
        if let Some(g) = self.group_of.get(&(vrf.to_string(), k)) {
            self.session_gaps(vrf, g, seen, gaps);
        }
    }
}

/// The selected BGP routes of the collected route table by VRF and prefix,
/// with the next hops of their paths.
pub fn collected(
    cfg: &super::Config,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> Vec<CollectedBgp> {
    let st = super::state::read(sections, &super::names(cfg));
    match &st.l3.rib {
        Some(Ok(rib)) => crate::iosxr::bgp_config::collected_of(rib),
        _ => Vec::new(),
    }
}

/// The import and export route targets of one family of a VRF.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Targets {
    import: BTreeSet<AdminValue>,
    export: BTreeSet<AdminValue>,
}

impl Targets {
    /// Reads a `route-target import|export|both <value>` line. False for
    /// another line.
    fn line(&mut self, w: &[&str]) -> bool {
        let ["route-target", dir @ ("import" | "export" | "both"), v] = w else {
            return false;
        };
        let Ok(v) = v.parse::<AdminValue>() else {
            return false;
        };
        if matches!(*dir, "import" | "both") {
            self.import.insert(v);
        }
        if matches!(*dir, "export" | "both") {
            self.export.insert(v);
        }
        true
    }

    fn with(&self, other: &Targets) -> Targets {
        Targets {
            import: self.import.union(&other.import).copied().collect(),
            export: self.export.union(&other.export).copied().collect(),
        }
    }
}

/// The route distinguisher and the route targets of each VRF of a `vrf
/// definition` or an `ip vrf`. Each line that it reads goes into `read`.
/// The lines of [`read`] that import or export routes and that it does not
/// read are gaps.
fn vrf_targets(
    doc: &Document,
    file: SourceFile<'_>,
    mask: &dyn Fn(&str) -> String,
    read: &mut BTreeSet<u32>,
    out: &mut DeviceBgp,
) -> BTreeMap<String, VrfTargets> {
    let mut by = BTreeMap::new();
    for s in doc.root.children() {
        let w = words(s);
        if let ["global-address-family", fam @ ..] = w.as_slice() {
            let fams: Vec<Family> = match family(fam).and_then(|x| unicast_of(&x)) {
                Some(f) => vec![f],
                None => UNICAST.to_vec(),
            };
            for c in s.children() {
                if words(c).first() == Some(&"route-replicate") {
                    out.gap(DEFAULT_VRF, &fams, mask(&c.key), vec![span(file, lines(c))]);
                }
            }
            continue;
        }
        let vrf = match w.as_slice() {
            ["vrf", "definition", v] | ["ip", "vrf", v] => *v,
            _ => continue,
        };
        let mut t = VrfTargets {
            spans: vec![span(file, (s.first_line, s.first_line))],
            ..VrfTargets::default()
        };
        let mut common = Targets::default();
        let mut by_family: BTreeMap<Family, Targets> = BTreeMap::new();
        let check = |c: &Stanza,
                     fams: &[Family],
                     targets: &mut Targets,
                     t: &mut VrfTargets,
                     read: &mut BTreeSet<u32>,
                     out: &mut DeviceBgp| {
            let cw = words(c);
            if targets.line(&cw) {
                read.insert(c.first_line);
                t.spans.push(span(file, lines(c)));
                return;
            }
            if matches!(
                cw.as_slice(),
                ["route-target", ..] | ["import" | "export" | "vnid" | "route-replicate", ..]
            ) {
                out.gap(vrf, fams, mask(&c.key), vec![span(file, lines(c))]);
            }
            // An export into the global table is a gap of the default VRF
            // too.
            if let ["export", "ipv4" | "ipv6", "unicast", ..] = cw.as_slice() {
                out.gap(DEFAULT_VRF, fams, mask(&c.key), vec![span(file, lines(c))]);
            }
        };
        for c in s.children() {
            let cw = words(c);
            match cw.as_slice() {
                ["address-family", fam @ ..] => {
                    if let Some(f) = family(fam).and_then(|x| unicast_of(&x)) {
                        let mut ft = Targets::default();
                        for a in c.children() {
                            check(a, &[f], &mut ft, &mut t, read, out);
                        }
                        by_family.insert(f, ft);
                    }
                }
                ["rd", v] => match v.parse::<AdminValue>() {
                    Ok(x) => {
                        read.insert(c.first_line);
                        t.rd = Some(RouteDistinguisher(x));
                        t.spans.push(span(file, lines(c)));
                    }
                    Err(_) => out.gap(vrf, &UNICAST, mask(&c.key), vec![span(file, lines(c))]),
                },
                _ => check(c, &UNICAST, &mut common, &mut t, read, out),
            }
        }
        let v4 = common.with(
            &by_family
                .get(&Family::Ipv4Unicast)
                .cloned()
                .unwrap_or_default(),
        );
        if let Some(x) = by_family.get(&Family::Ipv6Unicast)
            && common.with(x) != v4
        {
            out.gap(
                vrf,
                &[Family::Ipv6Unicast],
                "ipv6 route targets other than the ipv4 route targets",
                t.spans.clone(),
            );
        }
        t.import = v4.import;
        t.export = v4.export;
        by.insert(vrf.to_string(), t);
    }
    by
}

/// True when `ip bgp-community new-format` is active in an IOS-XE running
/// config (off by default unless configured; disabled by `no ip bgp-community new-format`).
fn community_new_format(doc: &Document, read: &mut BTreeSet<u32>) -> bool {
    let mut on = false;
    for s in doc.root.children() {
        match words(s).as_slice() {
            ["ip", "bgp-community", "new-format"] => {
                read.insert(s.first_line);
                on = true;
            }
            ["no", "ip", "bgp-community", "new-format"] => {
                read.insert(s.first_line);
                on = false;
            }
            _ => {}
        }
    }
    on
}

/// Reads the BGP processes of the config with the policies and the gaps.
/// `bgp` is the BGP config after the inheritance. Each line that the reader
/// lowers goes into `read`.
pub fn read(
    doc: &Document,
    bgp: &BgpConfig,
    file: SourceFile<'_>,
    mask: &dyn Fn(&str) -> String,
    read: &mut BTreeSet<u32>,
) -> DeviceBgp {
    let mut out = DeviceBgp::default();
    let new_format = community_new_format(doc, read);
    let policy = crate::nxos::bgp_config::policies_with_format(doc, file, mask, read, new_format);
    let targets = vrf_targets(doc, file, mask, read, &mut out);
    let Some(rb) = doc
        .root
        .children()
        .iter()
        .find(|s| words(s).starts_with(&["router", "bgp"]))
    else {
        return out;
    };
    let mut listeners = BTreeMap::new();
    let mut r = Reader {
        mask,
        file,
        af: BTreeMap::new(),
        group_of: BTreeMap::new(),
        sessions: BTreeMap::new(),
        policy_templates: BTreeMap::new(),
        session_templates: BTreeMap::new(),
        vrfs: BTreeMap::new(),
    };
    let mut options = BgpOptions::default();
    let mut router_id = None;
    let mut cluster_id = None;
    let mut no_default_ipv4 = false;
    let gap = |out: &mut DeviceBgp, vrf: &str, fams: &[Family], c: &Stanza| {
        out.gap(vrf, fams, mask(&c.key), vec![span(file, lines(c))]);
    };
    for c in rb.children() {
        let w = words(c);
        match w.as_slice() {
            ["template", "peer-policy", name] => {
                let mut e = Entry::default();
                for l in c.children() {
                    let lw = words(l);
                    if let ["inherit", "peer-policy", n, seq @ ..] = lw.as_slice() {
                        let seq = seq.first().and_then(|x| x.parse().ok()).unwrap_or(0);
                        e.policies.push((seq, (*n).to_string()));
                        continue;
                    }
                    match af_line(&lw, &mut e.settings) {
                        Line::Read => {
                            read.insert(l.first_line);
                        }
                        Line::Gap => e.gaps.push((mask(&l.key), lines(l), UNICAST.to_vec())),
                        Line::Other | Line::NoEffect => {}
                    }
                }
                r.policy_templates.insert((*name).to_string(), e);
            }
            ["template", "peer-session", name] => {
                let mut parents = Vec::new();
                let mut gaps = Vec::new();
                for l in c.children() {
                    let lw = words(l);
                    match lw.as_slice() {
                        ["inherit", "peer-session", n, ..] => parents.push((*n).to_string()),
                        ["remote-as", ..]
                        | ["update-source", _]
                        | ["shutdown"]
                        | ["local-as", ..]
                        | ["inherit", ..]
                        | ["exit-peer-session"] => {}
                        w if no_effect(w) => {}
                        _ => gaps.push((mask(&l.key), lines(l), UNICAST.to_vec())),
                    }
                }
                r.session_templates
                    .insert((*name).to_string(), (parents, gaps));
            }
            ["address-family", rest @ ..] => {
                let (vrf, fam) = af_scope(rest);
                let Some(f) = fam else {
                    if (vrf != DEFAULT_VRF && rest.first() == Some(&"l2vpn"))
                        || unread_route_family(rest)
                    {
                        gap(&mut out, &vrf, &UNICAST, c);
                    }
                    continue;
                };
                if f == Family::EvpnIpPrefix {
                    if vrf != DEFAULT_VRF {
                        gap(&mut out, &vrf, &UNICAST, c);
                        continue;
                    }
                    // The `l2vpn evpn` family of the default VRF gives the
                    // settings of its neighbours.
                    for a in c.children() {
                        match words(a).as_slice() {
                            ["bgp", "listen", "range", _, "peer-group", group] => {
                                listeners.insert(a.first_line, *group);
                            }
                            ["neighbor", name, more @ ..] => {
                                r.neighbor_line(&vrf, Some(f), name, more, a, read);
                            }
                            ["no", "neighbor", _, "activate"] | ["exit-address-family"] => {}
                            w if no_effect(w) => {}
                            _ => gap(&mut out, &vrf, &[f], a),
                        }
                    }
                    continue;
                }
                for a in c.children() {
                    let aw = words(a);
                    match aw.as_slice() {
                        ["bgp", "listen", "range", _, "peer-group", group] => {
                            listeners.insert(a.first_line, *group);
                        }
                        ["neighbor", name, more @ ..] => {
                            r.neighbor_line(&vrf, Some(f), name, more, a, read);
                        }
                        ["no", "neighbor", _, "activate"] | ["exit-address-family"] => {}
                        ["no", "neighbor", ..] => gap(&mut out, &vrf, &[f], a),
                        w if r.af_item(&vrf, f, w, a) => {
                            read.insert(a.first_line);
                        }
                        w if no_effect(w) => {}
                        _ => gap(&mut out, &vrf, &[f], a),
                    }
                }
            }
            ["neighbor", name, more @ ..] => {
                r.neighbor_line(DEFAULT_VRF, None, name, more, c, read);
            }
            ["bgp", "listen", "range", _, "peer-group", group] => {
                listeners.insert(c.first_line, *group);
            }
            ["no", "neighbor", _, "activate"]
            | ["bgp", "confederation", ..]
            | ["bgp", "listen", ..]
            | ["exit-peer-session" | "exit-peer-policy" | "exit-address-family"] => {}
            ["no", "bgp", "default", "ipv4-unicast"] => no_default_ipv4 = true,
            ["no", "neighbor", ..] => gap(&mut out, DEFAULT_VRF, &UNICAST, c),
            ["bgp", rest @ ..] => {
                let ok = match rest {
                    ["router-id", a] => match a.parse::<Ipv4Addr>() {
                        Ok(x) => {
                            router_id = Some(x);
                            true
                        }
                        Err(_) => false,
                    },
                    ["cluster-id", a] => match a.parse::<Ipv4Addr>() {
                        Ok(x) => {
                            cluster_id = Some(x);
                            true
                        }
                        Err(_) => false,
                    },
                    ["always-compare-med"] => {
                        options.always_compare_med = true;
                        true
                    }
                    ["deterministic-med"] => {
                        options.deterministic_med = Some(true);
                        true
                    }
                    ["bestpath", "compare-routerid"] => {
                        options.compare_routerid = true;
                        true
                    }
                    ["bestpath", "med", "missing-as-worst"] => {
                        options.missing_as_worst = Some(true);
                        true
                    }
                    ["bestpath", "med", "confed"] => {
                        options.med_confed = true;
                        true
                    }
                    ["bestpath", "as-path", "multipath-relax"] => {
                        options.multipath_relax = true;
                        true
                    }
                    ["default", "local-preference", n] => match n.parse::<u32>() {
                        Ok(n) => {
                            options.default_local_pref = Some(n);
                            true
                        }
                        Err(_) => false,
                    },
                    _ => false,
                };
                if ok {
                    read.insert(c.first_line);
                } else if !no_effect(&w) {
                    gap(&mut out, DEFAULT_VRF, &UNICAST, c);
                }
            }
            ["no", "synchronization"] | ["no", "auto-summary"] => {
                read.insert(c.first_line);
            }
            ["default-information", "originate"] => {
                read.insert(c.first_line);
                r.vrfs
                    .entry(DEFAULT_VRF.to_string())
                    .or_default()
                    .default_originate
                    .insert(Family::Ipv4Unicast);
            }
            w if no_effect(w) => {}
            _ => gap(&mut out, DEFAULT_VRF, &UNICAST, c),
        }
    }
    let processes: Vec<String> = bgp.processes.keys().cloned().collect();
    for vrf in processes {
        let process = &bgp.processes[&vrf];
        let asn = match &process.asn.value {
            Ok(a) => *a,
            Err(e) => {
                out.gap(&vrf, &UNICAST, e.clone(), vec![span(file, lines(rb))]);
                continue;
            }
        };
        let v = r.vrfs.remove(&vrf).unwrap_or_default();
        let id = v.router_id.or(router_id);
        let mut p = BgpProcess::new("", &vrf, Some(Platform::Iosxe), Asn(asn), id);
        p.cluster_id = cluster_id;
        p.options = options.clone();
        p.options.family_paths = v.family_paths.clone();
        // The reader of the neighbours activates IPv4 unicast in the default
        // VRF by the default of the profile, and the family of the stanza in
        // a VRF.
        if vrf != DEFAULT_VRF || no_default_ipv4 {
            p.options.default_ipv4_unicast = Some(false);
        }
        p.networks = v.networks;
        p.aggregates = v.aggregates;
        p.redistributions = v.redistributions;
        p.default_originate = v.default_originate;
        if let Some(t) = targets.get(&vrf) {
            p.targets = t.clone();
        }
        p.policy = policy.clone();
        p.spans = vec![span(file, (rb.first_line, rb.first_line))];
        if let Some(id) = &process.confederation.identifier {
            match &id.value {
                Ok(a) => p.confederation_id = Some(Asn(*a)),
                Err(t) => out.gap(&vrf, &UNICAST, t.clone(), vec![span(file, id.lines)]),
            }
        }
        if let Some(peers) = &process.confederation.peers {
            match &peers.value {
                Ok(m) => p.confederation_peers = m.iter().map(|a| Asn(*a)).collect(),
                Err(t) => out.gap(&vrf, &UNICAST, t.clone(), vec![span(file, peers.lines)]),
            }
        }
        for n in bgp.neighbours.iter().filter(|n| n.vrf == vrf) {
            let name = match &n.peer {
                BgpPeer::Address(a) => listeners
                    .get(&n.lines.0)
                    .map_or_else(|| a.to_string(), |g| g.to_string()),
                BgpPeer::Range(x) => x.to_string(),
                BgpPeer::Interface(i) => i.clone(),
            };
            let mut gaps = Vec::new();
            r.session_gaps(&vrf, &name, &mut Vec::new(), &mut gaps);
            let mut af = BTreeMap::new();
            for f in FAMILIES {
                af.insert(f, r.settings(&vrf, f, &name, &mut Vec::new(), &mut gaps));
            }
            gaps.sort();
            gaps.dedup();
            for (text, l, fams) in gaps {
                out.gap(&vrf, &fams, text, vec![span(file, l)]);
            }
            match lowered(&p, n, asn, &af, file) {
                Ok(nb) => {
                    p.neighbors.insert(nb.address, nb);
                }
                Err(why) => out.gap(&vrf, &UNICAST, why, vec![span(file, n.lines)]),
            }
        }
        out.processes.push(p);
    }
    out.scope_vpn_gaps();
    out
}

/// The rule of each VRF with a `bgp nexthop route-map <name>` line in a
/// unicast family of `router bgp`, for a BGP next hop whose longest match
/// is a default route, from the route maps of `doc`. The route map of a
/// family runs on the default route of the family: a permit gives
/// `Resolves`, a deny gives `DoesNotResolve`, and a route map that is not
/// defined, has a match term other than a prefix list, has a set action or
/// a `continue`, or gives an unknown result gives `NotKnown`. A family with
/// no such line gives `Resolves`. The rule of a VRF is the rule of its
/// unicast families if they agree, else `NotKnown`. The families of a VRF
/// are its `address-family` stanzas, and IPv4 unicast in the default VRF.
pub fn nexthop_rules(doc: &Document) -> BTreeMap<String, rsim_routing::ThroughDefault> {
    use rsim_routing::ThroughDefault;
    use rsim_routing::bgp::{
        AsPath, BgpPath, Direction, MatchReads, Peer, PolicyBody, PolicyContext, PolicyResult,
        SessionKind, evaluate,
    };
    let Some(rb) = doc
        .root
        .children()
        .iter()
        .find(|s| words(s).starts_with(&["router", "bgp"]))
    else {
        return BTreeMap::new();
    };
    let mut maps: BTreeMap<String, BTreeMap<Family, Option<String>>> = BTreeMap::new();
    for c in rb.children() {
        let w = words(c);
        let ["address-family", rest @ ..] = w.as_slice() else {
            continue;
        };
        let (vrf, Some(f @ (Family::Ipv4Unicast | Family::Ipv6Unicast))) = af_scope(rest) else {
            continue;
        };
        let name = c.children().iter().find_map(|a| match words(a).as_slice() {
            ["bgp", "nexthop", "route-map", name] => Some((*name).to_string()),
            _ => None,
        });
        let at = maps.entry(vrf).or_default().entry(f).or_default();
        if name.is_some() {
            *at = name;
        }
    }
    maps.retain(|_, by| by.values().any(Option::is_some));
    if maps.is_empty() {
        return BTreeMap::new();
    }
    if let Some(by) = maps.get_mut(DEFAULT_VRF) {
        by.entry(Family::Ipv4Unicast).or_default();
    }
    let new_format = community_new_format(doc, &mut BTreeSet::new());
    let set = crate::nxos::bgp_config::policies_with_format(
        doc,
        "".into(),
        &|k: &str| k.to_string(),
        &mut BTreeSet::new(),
        new_format,
    );
    let ctx = PolicyContext {
        set: &set,
        direction: Direction::Import,
        local_address: None,
        peer_address: None,
        default_local_pref: 100,
        match_reads: MatchReads::Input,
    };
    let rule = |f: Family, name: Option<&String>| -> ThroughDefault {
        let Some(name) = name else {
            return ThroughDefault::Resolves;
        };
        let Some(policy) = set.policies.get(name) else {
            return ThroughDefault::NotKnown;
        };
        let PolicyBody::RouteMap(clauses) = &policy.body else {
            return ThroughDefault::NotKnown;
        };
        let plain = clauses.iter().all(|c| {
            c.sets.is_empty()
                && c.continue_to.is_none()
                && c.matches.iter().all(|m| {
                    matches!(
                        m,
                        rsim_routing::bgp::MatchTerm::PrefixList(_)
                            | rsim_routing::bgp::MatchTerm::PrefixSet(_)
                    )
                })
        });
        if !plain {
            return ThroughDefault::NotKnown;
        }
        let default: Prefix = match f {
            Family::Ipv6Unicast => "::/0",
            _ => "0.0.0.0/0",
        }
        .parse()
        .expect("a valid prefix");
        let path = BgpPath::new(
            Peer {
                address: None,
                router_id: None,
                asn: Asn(0),
                kind: SessionKind::Ibgp,
            },
            None,
            AsPath::sequence(&[]),
        );
        match evaluate(policy, &RouteKey::unicast(default), &path, &ctx) {
            PolicyResult::Permit(_) => ThroughDefault::Resolves,
            PolicyResult::Deny => ThroughDefault::DoesNotResolve,
            PolicyResult::Unknown(_) => ThroughDefault::NotKnown,
        }
    };
    maps.into_iter()
        .map(|(vrf, by)| {
            let rules: Vec<ThroughDefault> =
                by.iter().map(|(f, name)| rule(*f, name.as_ref())).collect();
            let r = match rules.as_slice() {
                [first, rest @ ..] if rest.iter().all(|x| x == first) => *first,
                _ => ThroughDefault::NotKnown,
            };
            (vrf, r)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    const CONFIG: &str = "\
hostname r1
router bgp 64500
 template peer-policy RR
  route-reflector-client
  route-map IN in
  soft-reconfiguration inbound
 exit-peer-policy
 !
 template peer-session IBGP
  remote-as 64500
  update-source Loopback0
  fall-over bfd
 exit-peer-session
 !
 bgp router-id 192.0.2.1
 bgp log-neighbor-changes
 bgp always-compare-med
 bgp bestpath as-path multipath-relax
 no bgp default ipv4-unicast
 neighbor GROUP peer-group
 neighbor GROUP remote-as 64501
 neighbor 192.0.2.2 inherit peer-session IBGP
 neighbor 198.51.100.1 peer-group GROUP
 neighbor 198.51.100.1 description isp
 neighbor 198.51.100.9 remote-as 64502
 neighbor 198.51.100.9 allowas-in 2
 !
 address-family ipv4
  network 203.0.113.0 mask 255.255.255.0
  network 10.0.0.0
  aggregate-address 203.0.112.0 255.255.254.0 summary-only
  aggregate-address 198.51.100.0 255.255.255.0 attribute-map SET
  maximum-paths 2
  redistribute connected
  neighbor GROUP route-map OUT out
  neighbor GROUP send-community both
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 inherit peer-policy RR 10
  neighbor 192.0.2.2 next-hop-self
  neighbor 198.51.100.1 activate
  neighbor 198.51.100.1 route-map IN in
 exit-address-family
 !
 address-family ipv4 vrf RED
  bgp router-id 192.0.2.99
  neighbor 203.0.113.9 remote-as 64510
  neighbor 203.0.113.9 activate
 exit-address-family
!
ip prefix-list LAN seq 5 permit 203.0.113.0/24 le 26
ip community-list 10 permit 64500:1
ip as-path access-list 5 permit ^64501_
!
route-map IN permit 10
 match ip address prefix-list LAN
 set local-preference 200
!
route-map OUT permit 10
 match community 10
!
vrf definition RED
 address-family ipv4
  route-target import 64500:1
";

    fn lowered() -> (DeviceBgp, BTreeSet<u32>) {
        lowered_from(CONFIG)
    }

    fn lowered_from(config: &str) -> (DeviceBgp, BTreeSet<u32>) {
        let doc = super::super::read_text(config.as_bytes());
        let mut read = BTreeSet::new();
        let rb = doc
            .root
            .children()
            .iter()
            .find(|s| s.key.starts_with("router bgp"))
            .unwrap();
        let bgp = super::super::bgp::read(rb, &mut read, &|k| k.to_string());
        let out = super::read(
            &doc,
            &bgp,
            "r1/config".into(),
            &|k| k.to_string(),
            &mut read,
        );
        (out, read)
    }

    fn addr(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_processes_take_the_options_the_originations_and_the_inherited_settings() {
        crate::cases::check!(
            the_processes_take_the_options_the_originations_and_the_inherited_settings_case,
            the_lines_that_are_not_lowered_are_gaps,
        );
    }

    fn the_processes_take_the_options_the_originations_and_the_inherited_settings_case() {
        let (d, _) = lowered();
        let p = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        assert_eq!(p.router_id, Some("192.0.2.1".parse::<Ipv4Addr>().unwrap()));
        assert!(p.options.always_compare_med && p.options.multipath_relax);
        assert_eq!(p.options.family_paths[&Family::Ipv4Unicast].ebgp, Some(2));
        assert_eq!(p.options.default_ipv4_unicast, Some(false));
        let nets: Vec<String> = p
            .networks
            .iter()
            .map(|n| n.key.prefix.to_string())
            .collect();
        assert_eq!(nets, ["203.0.113.0/24", "10.0.0.0/8"]);
        assert!(p.aggregates[0].summary_only);
        assert_eq!(p.aggregates[0].key.prefix.to_string(), "203.0.112.0/23");
        let ibgp = &p.neighbors[&addr("192.0.2.2")];
        assert_eq!(ibgp.remote_as, Asn(64500));
        assert!(ibgp.route_reflector_client);
        assert_eq!(ibgp.next_hop_self, NextHopSelf::On);
        assert_eq!(ibgp.import_policy.as_deref(), Some("IN"));
        let ebgp = &p.neighbors[&addr("198.51.100.1")];
        assert_eq!(ebgp.remote_as, Asn(64501));
        assert_eq!(ebgp.import_policy.as_deref(), Some("IN"));
        assert_eq!(ebgp.export_policy.as_deref(), Some("OUT"));
        assert!(ebgp.send_community && ebgp.send_community_extended);
        assert!(ebgp.activated.contains(&Family::Ipv4Unicast));
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        assert_eq!(
            red.router_id,
            Some("192.0.2.99".parse::<Ipv4Addr>().unwrap())
        );
        assert!(red.neighbors.contains_key(&addr("203.0.113.9")));
        assert!(p.policy.community_lists.contains_key("10"));
        assert!(p.policy.as_path_lists.contains_key("5"));
    }

    #[test]
    fn a_vrf_originates_connected_routes_without_a_neighbour() {
        let config = CONFIG.replace(
            "  neighbor 203.0.113.9 remote-as 64510\n  neighbor 203.0.113.9 activate\n",
            "  redistribute connected\n",
        );
        let (d, _) = lowered_from(&config);
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        assert!(red.neighbors.is_empty());
        assert_eq!(red.redistributions[0].source, RedistSource::Connected);
        assert!(!red.targets.import.is_empty());
        assert_eq!(red.redistributions.len(), 1);
        assert_eq!(
            red.targets.import,
            BTreeSet::from(["64500:1".parse().unwrap()])
        );
        assert!(red.targets.export.is_empty());
    }

    #[test]
    fn a_vpnv4_gap_reaches_an_ipv4_importer() {
        crate::cases::check!(
            a_vpnv4_gap_reaches_an_ipv4_importer_case,
            a_vpnv4_family_and_a_line_of_the_evpn_family_are_gaps,
        );
    }

    fn a_vpnv4_gap_reaches_an_ipv4_importer_case() {
        let cfg = CONFIG.replace(
            " address-family ipv4 vrf RED",
            " address-family vpnv4\n exit-address-family\n address-family ipv4 vrf RED",
        );
        let (d, _) = lowered_from(&cfg);
        let gaps: Vec<_> = d
            .gaps
            .iter()
            .filter(|g| g.text == "address-family vpnv4")
            .collect();
        assert!(
            gaps.iter()
                .any(|g| g.vrf == "RED" && g.families == BTreeSet::from([Family::Ipv4Unicast]))
        );
        assert!(
            gaps.iter()
                .all(|g| g.vrf != "default" || g.families.is_empty())
        );
    }

    fn a_vpnv4_family_and_a_line_of_the_evpn_family_are_gaps() {
        let config = CONFIG.replace(
            "  neighbor 198.51.100.1 route-map IN in\n",
            "  neighbor 198.51.100.1 route-map IN in\n address-family vpnv4\n  neighbor 198.51.100.1 activate\n exit-address-family\n address-family l2vpn evpn\n  bgp default route-target filter\n exit-address-family\n",
        );
        let (d, _) = lowered_from(&config);
        let texts: Vec<&str> = d.gaps.iter().map(|g| g.text.as_str()).collect();
        assert!(texts.contains(&"address-family vpnv4"), "{texts:?}");
        assert!(
            texts.contains(&"bgp default route-target filter"),
            "{texts:?}"
        );
        let vpn = d
            .gaps
            .iter()
            .filter(|g| g.vrf == "RED" && g.text == "address-family vpnv4")
            .collect::<Vec<_>>();
        assert_eq!(vpn.len(), 1);
        assert_eq!(vpn[0].families, BTreeSet::from([Family::Ipv4Unicast]));
        let evpn = d
            .gaps
            .iter()
            .find(|g| g.vrf == "default" && g.text == "bgp default route-target filter")
            .unwrap();
        assert!(evpn.families.contains(&Family::EvpnIpPrefix), "{evpn:?}");
        assert!(!d.gaps.iter().any(|g| g.vrf == "default"
            && g.families.contains(&Family::Ipv4Unicast)
            && (g.text == "address-family vpnv4" || g.text == "bgp default route-target filter")));
    }

    #[test]
    fn a_no_neighbor_line_other_than_activate_is_a_gap() {
        let config = CONFIG.replace(
            "  neighbor 198.51.100.1 route-map IN in\n",
            "  neighbor 198.51.100.1 route-map IN in\n  neighbor 198.51.100.9 activate\n  no neighbor 198.51.100.9 activate\n  no neighbor 198.51.100.1 send-community\n",
        );
        let (d, _) = lowered_from(&config);
        let texts: Vec<&str> = d.gaps.iter().map(|g| g.text.as_str()).collect();
        assert!(
            texts.contains(&"no neighbor 198.51.100.1 send-community"),
            "{texts:?}"
        );
        assert!(!texts.iter().any(|t| t.ends_with("activate")), "{texts:?}");
        let p = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        let nb = &p.neighbors[&"198.51.100.9".parse::<IpAddr>().unwrap()];
        assert!(!nb.activated.contains(&Family::Ipv4Unicast));
        assert!(nb.deactivated.contains(&Family::Ipv4Unicast));
    }

    fn the_lines_that_are_not_lowered_are_gaps() {
        let (d, _) = lowered();
        let texts: Vec<(&str, &str)> = d
            .gaps
            .iter()
            .map(|g| (g.vrf.as_str(), g.text.as_str()))
            .collect();
        for want in [
            (
                "default",
                "aggregate-address 198.51.100.0 255.255.255.0 attribute-map SET",
            ),
            ("default", "neighbor 198.51.100.9 allowas-in 2"),
            ("default", "fall-over bfd"),
        ] {
            assert!(texts.contains(&want), "{want:?} not in {texts:?}");
        }
        assert!(
            !texts
                .iter()
                .any(|(_, t)| t.starts_with("redistribute") || t.starts_with("route-target")),
            "{texts:?}"
        );
        let p = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        assert_eq!(p.redistributions.len(), 1);
        assert_eq!(p.redistributions[0].source, RedistSource::Connected);
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        let v: AdminValue = "64500:1".parse().unwrap();
        assert_eq!(red.targets.import, BTreeSet::from([v]));
    }

    #[test]
    fn the_lines_that_import_routes_into_a_vrf_are_gaps_of_the_vrf() {
        let doc = super::super::read_text(
            b"\
router bgp 64500
 bgp router-id 192.0.2.1
 address-family ipv4 vrf RED
  advertise l2vpn evpn
 exit-address-family
 !
 address-family l2vpn evpn vrf RED
 exit-address-family
!
vrf definition RED
 rd 64500:1
 vnid 10010 evpn-instance vni 10010
 address-family ipv4
  route-target import 64500:10
  route-target export 64500:10
  route-target both 64500:11
  import ipv4 unicast map FROM-GLOBAL
  export ipv4 unicast map TO-GLOBAL
  route-replicate from vrf BLUE unicast all
 exit-address-family
!
global-address-family ipv4
 route-replicate from vrf RED unicast all
!
ip vrf BLUE
 route-target export 64500:20
",
        );
        let mut read = BTreeSet::new();
        let rb = doc
            .root
            .children()
            .iter()
            .find(|s| s.key.starts_with("router bgp"))
            .unwrap();
        let bgp = super::super::bgp::read(rb, &mut read, &|k| k.to_string());
        let d = super::read(
            &doc,
            &bgp,
            "r1/config".into(),
            &|k| k.to_string(),
            &mut read,
        );
        let texts: Vec<(&str, &str)> = d
            .gaps
            .iter()
            .map(|g| (g.vrf.as_str(), g.text.as_str()))
            .collect();
        for want in [
            ("RED", "vnid 10010 evpn-instance vni 10010"),
            ("RED", "import ipv4 unicast map FROM-GLOBAL"),
            ("RED", "export ipv4 unicast map TO-GLOBAL"),
            ("default", "export ipv4 unicast map TO-GLOBAL"),
            ("RED", "advertise l2vpn evpn"),
            ("RED", "address-family l2vpn evpn vrf RED"),
            ("RED", "route-replicate from vrf BLUE unicast all"),
            ("default", "route-replicate from vrf RED unicast all"),
        ] {
            assert!(texts.contains(&want), "{want:?} not in {texts:?}");
        }
        let default: BTreeSet<&str> = texts
            .iter()
            .filter(|(v, _)| *v == "default")
            .map(|(_, t)| *t)
            .collect();
        assert_eq!(
            default,
            BTreeSet::from([
                "export ipv4 unicast map TO-GLOBAL",
                "route-replicate from vrf RED unicast all"
            ]),
            "{texts:?}"
        );
        assert!(!d.gaps.iter().any(|g| g.vrf == "BLUE"));
        for g in d.gaps.iter().filter(|g| g.vrf == "default") {
            assert_eq!(g.families, BTreeSet::from([Family::Ipv4Unicast]), "{g:?}");
        }
    }

    #[test]
    fn the_redistributions_the_default_route_and_the_route_targets_are_lowered() {
        let doc = super::super::read_text(
            b"\
router bgp 64500
 bgp router-id 192.0.2.1
 default-information originate
 address-family ipv4
  redistribute static route-map STATIC metric 50
  redistribute ospf 1 match internal external 2 route-map OSPF
  redistribute ospf 2 match nssa-external
  redistribute eigrp 10
 exit-address-family
 !
 address-family ipv4 vrf RED
  redistribute connected
  neighbor 203.0.113.9 remote-as 64510
  neighbor 203.0.113.9 activate
 exit-address-family
!
vrf definition RED
 rd 64500:7
 route-target both 64500:1
 address-family ipv4
  route-target import 64500:2
 exit-address-family
 address-family ipv6
 exit-address-family
!
",
        );
        let mut read = BTreeSet::new();
        let rb = doc
            .root
            .children()
            .iter()
            .find(|s| s.key.starts_with("router bgp"))
            .unwrap();
        let bgp = super::super::bgp::read(rb, &mut read, &|k| k.to_string());
        let d = super::read(
            &doc,
            &bgp,
            "r1/config".into(),
            &|k| k.to_string(),
            &mut read,
        );
        let texts: Vec<(&str, &str)> = d
            .gaps
            .iter()
            .map(|g| (g.vrf.as_str(), g.text.as_str()))
            .collect();
        assert_eq!(
            texts,
            [
                (
                    "RED",
                    "ipv6 route targets other than the ipv4 route targets"
                ),
                ("default", "redistribute eigrp 10"),
            ],
            "{texts:?}"
        );
        let p = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        assert!(p.default_originate.contains(&Family::Ipv4Unicast));
        let r = &p.redistributions;
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].source, RedistSource::Static);
        assert_eq!(r[0].policy.as_deref(), Some("STATIC"));
        assert_eq!(r[0].metric, Some(50));
        assert_eq!(r[1].source, RedistSource::Ospf(Some("1".to_string())));
        assert_eq!(
            r[1].ospf_match,
            Some(BTreeSet::from([
                OspfRouteType::Internal,
                OspfRouteType::External2
            ]))
        );
        assert_eq!(r[1].policy.as_deref(), Some("OSPF"));
        assert_eq!(
            r[2].ospf_match,
            Some(BTreeSet::from([
                OspfRouteType::NssaExternal1,
                OspfRouteType::NssaExternal2
            ]))
        );
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        assert!(red.default_originate.is_empty());
        assert_eq!(red.redistributions[0].source, RedistSource::Connected);
        let v = |s: &str| s.parse::<AdminValue>().unwrap();
        assert_eq!(red.targets.rd, Some(RouteDistinguisher(v("64500:7"))));
        assert_eq!(
            red.targets.import,
            BTreeSet::from([v("64500:1"), v("64500:2")])
        );
        assert_eq!(red.targets.export, BTreeSet::from([v("64500:1")]));
    }

    #[test]
    fn a_nexthop_route_map_gives_the_rule_of_its_vrf_from_the_default_route() {
        use rsim_routing::ThroughDefault;
        let config = |v6_map: &str| {
            format!(
                "router bgp 64500\n\
                 \x20address-family ipv4 vrf RED\n\
                 \x20 bgp nexthop route-map ALL\n\
                 \x20exit-address-family\n\
                 \x20address-family ipv6 vrf RED\n\
                 \x20 bgp nexthop route-map {v6_map}\n\
                 \x20exit-address-family\n\
                 \x20address-family ipv4 vrf BLUE\n\
                 \x20 bgp nexthop route-map NODEF4\n\
                 \x20exit-address-family\n\
                 \x20address-family ipv6 vrf BLUE\n\
                 \x20 bgp nexthop route-map NODEF\n\
                 \x20exit-address-family\n\
                 !\n\
                 ip prefix-list LONG4 seq 5 permit 0.0.0.0/0 ge 1\n\
                 ipv6 prefix-list LONG seq 5 permit ::/0 ge 1\n\
                 route-map ALL permit 10\n\
                 route-map NODEF4 permit 10\n\
                 \x20match ip address prefix-list LONG4\n\
                 route-map NODEF permit 10\n\
                 \x20match ipv6 address prefix-list LONG\n"
            )
        };
        let rules = |v6_map: &str| {
            let text = config(v6_map);
            super::nexthop_rules(&super::super::read_text(text.as_bytes()))
        };
        let r = rules("ALL");
        assert_eq!(r["RED"], ThroughDefault::Resolves);
        assert_eq!(r["BLUE"], ThroughDefault::DoesNotResolve);
        assert_eq!(rules("NODEF")["RED"], ThroughDefault::NotKnown);
        assert_eq!(rules("MISSING")["RED"], ThroughDefault::NotKnown);
    }

    #[test]
    fn each_handled_line_is_read() {
        let doc = super::super::read_text(CONFIG.as_bytes());
        let tables = crate::route_tables::RouteTables::uniform(true, Default::default());
        let table = super::super::table(&tables);
        let cfg = super::super::read(&doc, &table);
        assert_eq!(
            super::super::unread(&doc, &table, &cfg.read),
            Vec::<String>::new()
        );
        assert_eq!(cfg.bgp_routing.processes.len(), 2);
        crate::consumed(
            &doc,
            &table,
            &cfg.read,
            &[
                &[
                    "router bgp 64500",
                    "address-family ipv4",
                    "neighbor 198.51.100.1 activate",
                ],
                &[
                    "router bgp 64500",
                    "address-family ipv4 vrf RED",
                    "neighbor 203.0.113.9 activate",
                ],
                &["route-map IN permit 10", "set local-preference 200"],
            ],
        );
    }

    #[test]
    fn negotiated_capability_orf_keeps_the_prefix_filter_in_its_family() {
        let config = "router bgp 64500
 neighbor 192.0.2.2 remote-as 64501
 address-family ipv4
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 capability orf prefix-list receive
 exit-address-family
";
        let (d, _) = lowered_from(config);
        assert_eq!(d.gaps.len(), 1, "{:?}", d.gaps);
        let gap = &d.gaps[0];
        assert_eq!(gap.vrf, "default");
        assert_eq!(gap.families, BTreeSet::from([Family::Ipv4Unicast]));
        assert_eq!(
            gap.text,
            "neighbor 192.0.2.2 capability orf prefix-list receive"
        );
        assert_eq!(gap.spans, [span("r1/config".into(), (5, 5))]);
    }
}
