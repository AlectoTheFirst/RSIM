//! The BGP processes of an NX-OS running config for the BGP calculation:
//! the process of the default VRF and of each `vrf` stanza with its router
//! ID, cluster ID, `bestpath` options, global `graceful-shutdown aware`,
//! `maximum-paths`, `network` and
//! `aggregate-address` lines and neighbours, and the route maps, the prefix
//! lists, the community lists and the AS-path lists. The line `nexthop
//! suppress-default-resolution` of `router bgp` gives the rules of the
//! device ([`super::config::Config::bgp_suppress_default`]).
//!
//! The settings of a neighbour in a unicast family or in `l2vpn evpn` come
//! from its own address-family lines, then from the `template peer-policy`
//! stanzas that the family inherits in the order of their sequence numbers,
//! then from the `template peer` stanzas that the neighbour inherits. A
//! line of a process, a neighbour or a template that the reader does not
//! lower, other than a line with no effect on the routes, is a gap.
//!
//! A unicast family of a process reads `redistribute direct`, `static` and
//! `ospf <tag>` with their route-map, `default-information originate`, and
//! `advertise l2vpn evpn` in a VRF. A `vrf context` gives the VNI, the route
//! distinguisher and the route targets of its VRF. `rd auto` is the router
//! ID of the default VRF and the VRF ID: 3 for the first `vrf context` other
//! than `management`, and one more for each next one. `route-target auto` is
//! the AS and the VNI, for a 2-byte AS. The VRF IDs and the auto values are
//! not confirmed against a device. Each unicast family has its own import
//! and export route targets. An `import` and an `export` line of a family of
//! a `vrf context`, a `route-target` line that is not read, and the
//! `address-family l2vpn evpn` stanza of a `vrf` of `router bgp` are gaps of
//! their VRF. An `export vrf default` line is a gap of the default VRF too.

use crate::source::SourceFile;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::Platform;
use rsim_routing::bgp::MaximumPaths;
use rsim_routing::bgp::{
    AdminValue, Aggregate, AsPathLine, AsPathList, AsPathTerm, Asn, BgpOptions, BgpOrigin,
    BgpProcess, Clause, Cmp, Community, CommunityLine, CommunityList, CommunityTerm, Continue,
    Family, MatchTerm, MedSet, Network, NextHopMatch, NextHopSelf, NextHopSet, PolicyBody,
    PolicySet, PrefixList, PrefixListEntry, RedistSource, Redistribution, RemovePrivateAs,
    RouteDistinguisher, RouteKey, RoutePolicy, RouteTypeMatch, SetAction, VrfTargets,
};

use crate::bgp_build::CollectedBgp;
use crate::bgp_config::{
    AfSettings, DeviceBgp, FAMILIES, UNICAST, family_words, lowered, maximum_paths_count,
    no_effect, span, unicast_words, unread_route_family,
};
use crate::bgp_peers::{BgpConfig, DEFAULT_VRF};
use crate::coverage::{Reach, State, Table};
use crate::stanza::{Document, Stanza};

fn words(s: &Stanza) -> Vec<&str> {
    s.key.split_whitespace().collect()
}

fn lines(s: &Stanza) -> (u32, u32) {
    (s.first_line, s.last_line)
}

/// The handled lines of an address family of a neighbour, of a `template
/// peer` and of a `template peer-policy`.
const AF_LINES: &[&str] = &[
    "route-map * in",
    "route-map * out",
    "route-reflector-client",
    "next-hop-self",
    "next-hop-self all",
    "next-hop-third-party",
    "no next-hop-third-party",
    "send-community",
    "send-community standard",
    "send-community extended",
    "send-community both",
];

/// The handled `remove-private-as` lines of a neighbour and of a `template
/// peer`.
const REMOVE_PRIVATE_LINES: &[&str] = &[
    "remove-private-as",
    "remove-private-as all",
    "remove-private-as replace-as",
];

/// The `remove-private-as` line of the words `w`.
fn remove_private(w: &[&str]) -> Option<RemovePrivateAs> {
    match w {
        ["remove-private-as"] => Some(RemovePrivateAs::Plain),
        ["remove-private-as", "all"] => Some(RemovePrivateAs::All),
        ["remove-private-as", "replace-as"] => Some(RemovePrivateAs::ReplaceAs),
        _ => None,
    }
}

/// The handled lines of a unicast address family of a process.
const PROCESS_AF_LINES: &[&str] = &[
    "network *",
    "network * route-map *",
    "aggregate-address *",
    "aggregate-address * summary-only",
    "aggregate-address * as-set",
    "aggregate-address * as-set summary-only",
    "aggregate-address * summary-only as-set",
    "maximum-paths *",
    "maximum-paths ibgp *",
];

/// The handled lines of a process.
const PROCESS_LINES: &[&str] = &[
    "router-id *",
    "cluster-id *",
    "bestpath always-compare-med",
    "bestpath compare-routerid",
    "bestpath med missing-as-worst",
    "bestpath med confed",
    "bestpath med non-deterministic",
    "bestpath as-path multipath-relax",
];

const UNICAST_AFS: [&str; 2] = ["address-family ipv4 unicast", "address-family ipv6 unicast"];

/// Adds the handled lines that the reader lowers. Call it before the
/// entries of the routing processes and of the route maps and lists.
pub fn push_entries(t: &mut Table) {
    let tree =
        |t: &mut Table, levels: &[&str]| t.push_levels(levels, State::Handled, Reach::Subtree);
    let p = "router bgp *";
    for line in [
        "undefined-policy any action permit",
        "undefined-policy any default-action permit",
        "no undefined-policy any action permit",
        "no undefined-policy any default-action permit",
    ] {
        tree(t, &[p, line]);
    }
    for scope in [vec![p], vec![p, "vrf *"]] {
        let at = |extra: &[&str]| -> Vec<String> {
            scope
                .iter()
                .chain(extra)
                .map(|s| (*s).to_string())
                .collect()
        };
        let push = |t: &mut Table, v: Vec<String>| {
            tree(t, &v.iter().map(String::as_str).collect::<Vec<_>>());
        };
        for line in PROCESS_LINES {
            push(t, at(&[line]));
        }
        for af in UNICAST_AFS {
            for line in PROCESS_AF_LINES {
                push(t, at(&[af, line]));
            }
        }
        let mut stanzas = vec!["neighbor *", "neighbor * remote-as .."];
        if scope.len() == 1 {
            stanzas.push("template peer *");
        }
        for stanza in stanzas {
            push(t, at(&[stanza, "disable-connected-check"]));
            push(t, at(&[stanza, "ebgp-multihop *"]));
            for line in REMOVE_PRIVATE_LINES {
                push(t, at(&[stanza, line]));
            }
            for af in UNICAST_AFS {
                for line in AF_LINES {
                    push(t, at(&[stanza, af, line]));
                }
            }
        }
        if scope.len() == 1 {
            push(
                t,
                at(&["template peer-session *", "disable-connected-check"]),
            );
            push(t, at(&["template peer-session *", "ebgp-multihop *"]));
            for line in AF_LINES {
                push(t, at(&["template peer-policy *", line]));
            }
            push(t, at(&["graceful-shutdown aware"]));
            push(t, at(&["no graceful-shutdown aware"]));
            push(t, at(&["nexthop suppress-default-resolution"]));
        }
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

/// The route policies and the lists of the config, also of an IOS-XE
/// config. The prefix lists are held as `ip <name>` and `ipv6 <name>`. A
/// community list with a number from 1 to 99 is a standard list, and from
/// 100 an expanded list. A prefix list with a line that is
/// not read is left out, so each match on it is unknown. A route map line
/// that is not read is an unknown match term after `match` and an unknown
/// action otherwise. Each line goes into `read`.
pub fn policies(
    doc: &Document,
    file: SourceFile<'_>,
    mask: &dyn Fn(&str) -> String,
    read: &mut BTreeSet<u32>,
) -> PolicySet {
    policies_with_format(doc, file, mask, read, true)
}

/// Like [`policies`], with explicit control over whether expanded community
/// lists match communities in `high:low` new-format (`new_format = true`) or
/// legacy 32-bit decimal format (`new_format = false`, IOS-XE default without
/// `ip bgp-community new-format`).
pub fn policies_with_format(
    doc: &Document,
    file: SourceFile<'_>,
    mask: &dyn Fn(&str) -> String,
    read: &mut BTreeSet<u32>,
    new_format: bool,
) -> PolicySet {
    let mut clauses: BTreeMap<String, Vec<Clause>> = BTreeMap::new();
    let mut prefixes: BTreeMap<String, (Vec<PrefixListEntry>, bool)> = BTreeMap::new();
    let mut communities: BTreeMap<String, Vec<CommunityLine>> = BTreeMap::new();
    let mut paths: BTreeMap<String, Vec<AsPathLine>> = BTreeMap::new();
    // Keep only an ordinal and the masked text in the policy. Borrow the
    // input while reading to recognise a repeated unsupported predicate.
    let mut predicates = BTreeMap::<&str, usize>::new();
    for s in doc.root.children() {
        let w = words(s);
        match w.as_slice() {
            ["route-map", name, action @ ("permit" | "deny"), rest @ ..] => {
                read.insert(s.first_line);
                let seq = match rest {
                    [] => Some(10),
                    [n] => n.parse().ok(),
                    _ => None,
                };
                let mut c = Clause::new(seq.unwrap_or(0), *action == "permit");
                if seq.is_none() {
                    c.sets.push(SetAction::Unhandled(mask(&s.key)));
                }
                c.spans.push(span(file, lines(s)));
                for l in s.children() {
                    read.insert(l.first_line);
                    clause_line(&mut c, &words(l), &mask(&l.key), || {
                        let next = predicates.len();
                        *predicates.entry(&l.key).or_insert(next)
                    });
                }
                clauses.entry((*name).to_string()).or_default().push(c);
            }
            [ip @ ("ip" | "ipv6"), "prefix-list", name, rest @ ..] => {
                read.insert(s.first_line);
                let e = prefixes
                    .entry(format!("{ip} {name}"))
                    .or_insert((Vec::new(), true));
                if let ["description", ..] = rest {
                    continue;
                }
                let prev = e.0.last().map_or(0, |x| x.seq);
                match prefix_entry(rest, prev, *ip == "ipv6") {
                    Some(x) => e.0.push(x),
                    None => e.1 = false,
                }
            }
            [
                "ip",
                "community-list",
                kind @ ("standard" | "expanded"),
                name,
                rest @ ..,
            ] => {
                read.insert(s.first_line);
                let list = communities.entry((*name).to_string()).or_default();
                let prev = list.last().map_or(0, |x| x.seq);
                list.push(community_line(
                    rest,
                    prev,
                    *kind == "expanded",
                    new_format,
                    &mask(&s.key),
                ));
            }
            ["ip", "community-list", number, rest @ ..] if number.parse::<u16>().is_ok() => {
                read.insert(s.first_line);
                let expanded = number.parse::<u16>().is_ok_and(|n| n >= 100);
                let list = communities.entry((*number).to_string()).or_default();
                let prev = list.last().map_or(0, |x| x.seq);
                list.push(community_line(
                    rest,
                    prev,
                    expanded,
                    new_format,
                    &mask(&s.key),
                ));
            }
            ["ip", "as-path", "access-list", name, rest @ ..] => {
                read.insert(s.first_line);
                let list = paths.entry((*name).to_string()).or_default();
                let prev = list.last().map_or(0, |x| x.seq);
                list.push(as_path_line(rest, prev, &mask(&s.key)));
            }
            _ => {}
        }
    }
    let mut set = PolicySet::default();
    for (name, mut list) in clauses {
        list.sort_by_key(|c| c.seq);
        reconcile_clauses(&mut list);
        let spans = list.iter().flat_map(|c| c.spans.iter().cloned()).collect();
        set.policies.insert(
            name.clone(),
            RoutePolicy {
                name,
                body: PolicyBody::RouteMap(list),
                spans,
            },
        );
    }
    for (name, (entries, ok)) in prefixes {
        if ok {
            set.prefix_lists.insert(name, PrefixList::new(entries));
        }
    }
    for (name, list) in communities {
        set.community_lists.insert(name, CommunityList::new(list));
    }
    for (name, list) in paths {
        set.as_path_lists.insert(name, AsPathList::new(list));
    }
    set
}

/// One sequence identifies one clause. A repeated copy has the same
/// effect once, including a continue. With conflicting definitions, keep
/// the guards so only a route that reaches one of them is uncertain.
fn reconcile_clauses(list: &mut Vec<Clause>) {
    list.dedup_by(|a, b| {
        if a.seq == b.seq
            && a.permit == b.permit
            && a.matches == b.matches
            && a.sets == b.sets
            && a.continue_to == b.continue_to
        {
            b.spans.append(&mut a.spans);
            return true;
        }
        false
    });
    for copies in list.chunk_by_mut(|a, b| a.seq == b.seq) {
        if copies.len() > 1 {
            for clause in copies {
                // A deny does not evaluate set actions. Make the unknown
                // disposition the first action of every conflicting clause.
                clause.permit = true;
                clause.sets.insert(
                    0,
                    SetAction::Unhandled("conflicting route-map sequence".into()),
                );
            }
        }
    }
}

/// Reads one line of a route map clause into the clause.
fn clause_line(c: &mut Clause, w: &[&str], text: &str, predicate: impl FnOnce() -> usize) {
    match w {
        ["description", ..] => {}
        ["continue"] => c.continue_to = Some(Continue::Next),
        ["continue", n] => match n.parse() {
            Ok(n) => c.continue_to = Some(Continue::Seq(n)),
            Err(_) => c.sets.push(SetAction::Unhandled(text.to_string())),
        },
        ["match", rest @ ..] => {
            c.matches
                .push(match_term(rest).unwrap_or_else(|| MatchTerm::Opaque {
                    id: predicate(),
                    text: text.to_string(),
                }))
        }
        ["set", rest @ ..] => c
            .sets
            .push(set_action(rest).unwrap_or_else(|| SetAction::Unhandled(text.to_string()))),
        _ => c.sets.push(SetAction::Unhandled(text.to_string())),
    }
}

fn names(v: &[&str], prefix: &str) -> Vec<String> {
    v.iter().map(|n| format!("{prefix} {n}")).collect()
}

/// The match term of the words after `match`.
fn match_term(w: &[&str]) -> Option<MatchTerm> {
    let plain = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    Some(match w {
        ["ip", "address", "prefix-list", n @ ..] if !n.is_empty() => {
            MatchTerm::PrefixList(names(n, "ip"))
        }
        ["ipv6", "address", "prefix-list", n @ ..] if !n.is_empty() => {
            MatchTerm::PrefixList(names(n, "ipv6"))
        }
        ["ip", "next-hop", "prefix-list", n @ ..] if !n.is_empty() => {
            MatchTerm::NextHop(NextHopMatch::PrefixList(names(n, "ip")))
        }
        ["ipv6", "next-hop", "prefix-list", n @ ..] if !n.is_empty() => {
            MatchTerm::NextHop(NextHopMatch::PrefixList(names(n, "ipv6")))
        }
        ["community", n @ ..] if !n.is_empty() && !n.contains(&"exact-match") => {
            MatchTerm::CommunityList {
                names: plain(n),
                every: false,
            }
        }
        ["as-path", n @ ..] if !n.is_empty() => MatchTerm::AsPathList(plain(n)),
        ["route-type", k] => MatchTerm::RouteType(match *k {
            "internal" => RouteTypeMatch::Internal,
            "external" => RouteTypeMatch::External,
            "local" => RouteTypeMatch::Local,
            _ => return None,
        }),
        ["tag", v @ ..] if !v.is_empty() => MatchTerm::Tag(
            v.iter()
                .map(|x| x.parse().ok())
                .collect::<Option<Vec<u32>>>()?,
        ),
        ["metric", v] => MatchTerm::Med(Cmp::Eq, v.parse().ok()?),
        _ => return None,
    })
}

/// The MED of `set metric`: a value, `+<n>` or `-<n>`.
pub(crate) fn med(v: &str) -> Option<MedSet> {
    if let Some(x) = v.strip_prefix('+') {
        return x.parse().ok().map(MedSet::Add);
    }
    if let Some(x) = v.strip_prefix('-') {
        return x.parse().ok().map(MedSet::Subtract);
    }
    v.parse().ok().map(MedSet::Value)
}

/// The origin of a word.
pub(crate) fn origin(w: &str) -> Option<BgpOrigin> {
    match w {
        "igp" => Some(BgpOrigin::Igp),
        "egp" => Some(BgpOrigin::Egp),
        "incomplete" => Some(BgpOrigin::Incomplete),
        _ => None,
    }
}

/// The set action of the words after `set`.
fn set_action(w: &[&str]) -> Option<SetAction> {
    Some(match w {
        ["local-preference", v] => SetAction::LocalPref(v.parse().ok()?),
        ["metric", v] => SetAction::Med(med(v)?),
        ["weight", v] => SetAction::Weight(v.parse().ok()?),
        ["origin", o] => SetAction::Origin(origin(o)?),
        ["community", "none"] => SetAction::CommunityReplace(Vec::new()),
        ["community", rest @ ..] => {
            let (vals, additive) = match rest.split_last() {
                Some((&"additive", v)) => (v, true),
                _ => (rest, false),
            };
            if vals.is_empty() {
                return None;
            }
            let cs = vals
                .iter()
                .map(|v| v.parse::<Community>().ok())
                .collect::<Option<Vec<_>>>()?;
            if additive {
                SetAction::CommunityAdd(cs)
            } else {
                SetAction::CommunityReplace(cs)
            }
        }
        ["comm-list", name, "delete"] => SetAction::CommunityDelete((*name).to_string()),
        ["extcommunity", "rt", rest @ .., "additive"] if !rest.is_empty() => {
            SetAction::RouteTargetAdd(
                rest.iter()
                    .map(|v| v.parse::<AdminValue>().ok())
                    .collect::<Option<Vec<_>>>()?,
            )
        }
        ["as-path", "prepend", "last-as", n] => SetAction::AsPathPrependLastAs(n.parse().ok()?),
        ["as-path", "prepend", asns @ ..] if !asns.is_empty() => SetAction::AsPathPrepend(
            asns.iter()
                .map(|a| a.parse::<Asn>().ok())
                .collect::<Option<Vec<_>>>()?,
        ),
        ["ip" | "ipv6", "next-hop", "peer-address"] => SetAction::NextHop(NextHopSet::PeerAddress),
        ["ip" | "ipv6", "next-hop", "unchanged"] => SetAction::NextHop(NextHopSet::Unchanged),
        ["ip" | "ipv6", "next-hop", a] => SetAction::NextHop(NextHopSet::Address(a.parse().ok()?)),
        ["tag", v] => SetAction::Tag(v.parse().ok()?),
        _ => return None,
    })
}

/// One line of a prefix list after its name: `[seq <n>] permit|deny
/// <prefix> [ge <n>] [le <n>] [eq <n>]`.
fn prefix_entry(w: &[&str], prev: u32, v6: bool) -> Option<PrefixListEntry> {
    let (seq, permit, rest) = seq_action(w, prev)?;
    let [p, opts @ ..] = rest else {
        return None;
    };
    let prefix: Prefix = p.parse().ok()?;
    if prefix.is_ipv4() == v6 {
        return None;
    }
    let (mut ge, mut le, mut eq) = (None, None, None);
    let mut i = 0;
    while i < opts.len() {
        let v: u8 = opts.get(i + 1)?.parse().ok()?;
        match opts[i] {
            "ge" if ge.is_none() && eq.is_none() => ge = Some(v),
            "le" if le.is_none() && eq.is_none() => le = Some(v),
            "eq" if ge.is_none() && le.is_none() && eq.is_none() => eq = Some(v),
            _ => return None,
        }
        i += 2;
    }
    let entry = PrefixListEntry::new(seq, permit, prefix, ge, le, eq);
    (entry.min_len >= prefix.len()
        && entry.min_len <= entry.max_len
        && entry.max_len <= if v6 { 128 } else { 32 })
    .then_some(entry)
}

/// The sequence number, the action and the rest of a list line after its
/// name: `[seq <n>] permit|deny <rest>`.
fn seq_action<'a>(w: &'a [&'a str], prev: u32) -> Option<(u32, bool, &'a [&'a str])> {
    let (seq, rest): (u32, &[&str]) = match w {
        ["seq", n, rest @ ..] => (n.parse().ok()?, rest),
        _ => (prev.checked_add(5)?, w),
    };
    match rest {
        ["permit", r @ ..] => Some((seq, true, r)),
        ["deny", r @ ..] => Some((seq, false, r)),
        _ => None,
    }
}

/// A quoted or plain pattern of the words of a list line.
fn pattern(w: &[&str]) -> String {
    let t = w.join(" ");
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .map_or(t.clone(), str::to_string)
}

/// One line of a community list after its name.
fn community_line(
    w: &[&str],
    prev: u32,
    expanded: bool,
    new_format: bool,
    text: &str,
) -> CommunityLine {
    let unhandled = |seq| CommunityLine {
        seq,
        permit: false,
        term: CommunityTerm::Unhandled(text.to_string()),
    };
    let Some((seq, permit, rest)) = seq_action(w, prev) else {
        return unhandled(prev.saturating_add(5));
    };
    if rest.is_empty() {
        return unhandled(seq);
    }
    if expanded {
        return if new_format {
            CommunityLine::expanded(seq, permit, &pattern(rest))
        } else {
            CommunityLine::expanded_decimal(seq, permit, &pattern(rest))
        };
    }
    if rest == ["internet"] {
        return CommunityLine {
            seq,
            permit,
            term: CommunityTerm::Internet,
        };
    }
    match rest
        .iter()
        .map(|v| v.parse::<Community>().ok())
        .collect::<Option<Vec<_>>>()
    {
        Some(cs) => CommunityLine {
            seq,
            permit,
            term: CommunityTerm::All(cs),
        },
        None => CommunityLine {
            seq,
            permit,
            term: CommunityTerm::Unhandled(text.to_string()),
        },
    }
}

/// One line of an AS-path access list after its name.
fn as_path_line(w: &[&str], prev: u32, text: &str) -> AsPathLine {
    match seq_action(w, prev) {
        Some((seq, permit, rest)) if !rest.is_empty() => {
            AsPathLine::regex(seq, permit, &pattern(rest))
        }
        _ => AsPathLine {
            seq: prev.saturating_add(5),
            permit: false,
            term: AsPathTerm::Unhandled(text.to_string()),
        },
    }
}

/// The kind of a line of a neighbour, a template or an address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Line {
    /// The reader of this module reads the line.
    Read,
    /// Another reader reads the line: the session settings, the
    /// inheritance or a stanza.
    Other,
    NoEffect,
    Gap,
}

/// Reads one line of a unicast address family of a neighbour, a `template
/// peer` or a `template peer-policy` into `af`.
fn af_line(w: &[&str], af: &mut AfSettings) -> Line {
    match w {
        // NX-OS 10.3: warning-only logs crossings but never tears down the
        // session. Ordinary limits and restart still require counter state.
        ["maximum-prefix", limit, "warning-only"] if limit.parse::<u32>().is_ok_and(|n| n > 0) => {
            return Line::NoEffect;
        }
        ["maximum-prefix", limit, percent, "warning-only"]
            if limit.parse::<u32>().is_ok_and(|n| n > 0)
                && percent.parse::<u8>().is_ok_and(|n| (1..=100).contains(&n)) =>
        {
            return Line::NoEffect;
        }
        ["route-map", m, "in"] => af.import = Some((*m).to_string()),
        ["route-map", m, "out"] => af.export = Some((*m).to_string()),
        ["route-reflector-client"] => af.rr_client = Some(true),
        ["next-hop-self"] => af.next_hop_self = Some(NextHopSelf::On),
        ["next-hop-self", "all"] => af.next_hop_self = Some(NextHopSelf::All),
        ["next-hop-third-party"] => af.third_party_next_hop = Some(true),
        ["no", "next-hop-third-party"] => af.third_party_next_hop = Some(false),
        ["send-community"] | ["send-community", "standard"] => af.send_community = Some(true),
        ["send-community", "extended"] => af.send_community_extended = Some(true),
        ["send-community", "both"] => {
            af.send_community = Some(true);
            af.send_community_extended = Some(true);
        }
        ["inherit", ..] => return Line::Other,
        w if no_effect(w) => return Line::NoEffect,
        _ => return Line::Gap,
    }
    Line::Read
}

/// The kind of a line of a neighbour or a template outside its address
/// families.
fn session_line(w: &[&str]) -> Line {
    match w {
        w if remove_private(w).is_some() => Line::Read,
        ["remote-as", ..]
        | ["inherit", ..]
        | ["update-source", _]
        | ["shutdown"]
        | ["shutdown", "inheritance-disable"]
        | ["local-as", ..]
        | ["address-family", ..] => Line::Other,
        w if no_effect(w) => Line::NoEffect,
        _ => Line::Gap,
    }
}

/// The templates of a `router bgp` stanza by kind and name, for example
/// `peer-policy` and its name.
type Templates<'a> = BTreeMap<(String, String), &'a Stanza>;

/// A line that is a gap, with its lines.
type GapLine = (String, (u32, u32));

struct Reader<'a> {
    templates: Templates<'a>,
    mask: &'a dyn Fn(&str) -> String,
}

impl Reader<'_> {
    /// The settings of the family `f` of a neighbour or a `template peer`
    /// stanza: its own lines, then its peer-policy templates, then its peer
    /// templates. A gap line of a source goes into `gaps`.
    fn af_of(
        &self,
        s: &Stanza,
        f: Family,
        path: &mut Vec<String>,
        gaps: &mut Vec<GapLine>,
    ) -> AfSettings {
        let mut own = AfSettings::default();
        let mut policies: Vec<(u32, String)> = Vec::new();
        for c in s.children() {
            let w = words(c);
            match w.as_slice() {
                ["address-family", fam @ ..] if family_words(fam) == Some(f) => {
                    for a in c.children() {
                        let aw = words(a);
                        if let ["inherit", "peer-policy", name, rest @ ..] = aw.as_slice() {
                            let seq = rest.first().and_then(|x| x.parse().ok()).unwrap_or(0);
                            policies.push((seq, (*name).to_string()));
                        } else if af_line(&aw, &mut own) == Line::Gap {
                            gaps.push(((self.mask)(&a.key), lines(a)));
                        }
                    }
                }
                w => {
                    if let Some(r) = remove_private(w) {
                        own.remove_private_as = Some(r);
                    }
                }
            }
        }
        policies.sort();
        for (_, name) in &policies {
            let p = self.policy_template(name, path, gaps);
            own.fill(&p);
        }
        for c in s.children() {
            if let ["inherit", kind @ ("peer" | "peer-session"), name] = words(c).as_slice() {
                let key = format!("{kind} {name}");
                if let Some(t) = self
                    .templates
                    .get(&((*kind).to_string(), (*name).to_string()))
                    && !path.contains(&key)
                {
                    path.push(key);
                    let x = self.af_of(t, f, path, gaps);
                    path.pop();
                    own.fill(&x);
                }
            }
        }
        own
    }

    /// The settings of a `template peer-policy` and of the peer-policy
    /// templates that it inherits.
    fn policy_template(
        &self,
        name: &str,
        path: &mut Vec<String>,
        gaps: &mut Vec<GapLine>,
    ) -> AfSettings {
        let key = format!("peer-policy {name}");
        let Some(t) = self
            .templates
            .get(&("peer-policy".to_string(), name.to_string()))
        else {
            return AfSettings::default();
        };
        if path.contains(&key) {
            return AfSettings::default();
        }
        path.push(key);
        let mut own = AfSettings::default();
        let mut more: Vec<(u32, String)> = Vec::new();
        for c in t.children() {
            let w = words(c);
            if let ["inherit", "peer-policy", n, rest @ ..] = w.as_slice() {
                let seq = rest.first().and_then(|x| x.parse().ok()).unwrap_or(0);
                more.push((seq, (*n).to_string()));
            } else if af_line(&w, &mut own) == Line::Gap {
                gaps.push(((self.mask)(&c.key), lines(c)));
            }
        }
        more.sort();
        for (_, n) in &more {
            let p = self.policy_template(n, path, gaps);
            own.fill(&p);
        }
        path.pop();
        own
    }

    /// The gap lines outside the address families of a neighbour or a
    /// template and of the peer and peer-session templates that it
    /// inherits.
    fn session_gaps(
        &self,
        s: &Stanza,
        path: &mut Vec<String>,
        gaps: &mut Vec<GapLine>,
        multihop: &mut Option<(u8, u32)>,
        ttl_gaps: &mut Vec<GapLine>,
    ) {
        let mut inherited = Vec::new();
        let mut bypass = None;
        for c in s.children() {
            let w = words(c);
            if let ["ebgp-multihop", value] = w.as_slice()
                && multihop.is_none()
                && let Ok(ttl @ 2..=255) = value.parse::<u8>()
            {
                *multihop = Some((ttl, c.first_line));
            } else if w.as_slice() == ["disable-connected-check"] {
                // A loopback peer on the adjacent router still uses TTL 1.
                bypass = Some((1, c.first_line));
            } else if matches!(
                w.as_slice(),
                ["ebgp-multihop" | "ttl-security", ..]
                    | ["no", "ebgp-multihop" | "ttl-security", ..]
            ) {
                ttl_gaps.push(((self.mask)(&c.key), lines(c)));
            } else if session_line(&w) == Line::Gap {
                gaps.push(((self.mask)(&c.key), lines(c)));
            }
            if let ["inherit", kind @ ("peer" | "peer-session"), name, ..] = w.as_slice() {
                let key = format!("{kind} {name}");
                if let Some(t) = self
                    .templates
                    .get(&((*kind).to_string(), (*name).to_string()))
                    && !path.contains(&key)
                {
                    path.push(key);
                    let mut parent = None;
                    self.session_gaps(t, path, gaps, &mut parent, ttl_gaps);
                    if let Some(setting) = parent {
                        inherited.push(setting);
                    }
                    path.pop();
                }
            }
        }
        // A command on this neighbor or template overrides an inherited
        // value irrespective of text order. Disabling the connected check
        // alone does not reset a configured multihop TTL.
        if multihop.is_none() {
            for (ttl, line) in inherited {
                if ttl == 1 {
                    bypass.get_or_insert((ttl, line));
                } else if let Some((previous, _)) = *multihop {
                    if previous != ttl {
                        ttl_gaps.push((format!("ebgp-multihop {ttl}"), (line, line)));
                    }
                } else {
                    *multihop = Some((ttl, line));
                }
            }
            if multihop.is_none() {
                *multihop = bypass;
            }
        }
    }
}

/// Marks the lines of a stanza that [`af_line`] reads, and the
/// `remove-private-as` lines.
fn mark_af(s: &Stanza, read: &mut BTreeSet<u32>) {
    for c in s.children() {
        let w = words(c);
        match w.as_slice() {
            ["address-family", fam @ ..] if family_words(fam).is_some() => {
                for a in c.children() {
                    if af_line(&words(a), &mut AfSettings::default()) == Line::Read {
                        read.insert(a.first_line);
                    }
                }
            }
            w if remove_private(w).is_some() => {
                read.insert(c.first_line);
            }
            _ => {}
        }
    }
}

/// The selected BGP routes of the collected route rows by VRF and prefix,
/// with the next hops of their rows. A next hop with a `%vrf` suffix gives
/// its address. A VRF with an unread route row has no route.
pub fn collected(col: &crate::collected::Collected) -> Vec<CollectedBgp> {
    let gated = col.unread_route_vrfs();
    let mut by: BTreeMap<(String, Prefix), CollectedBgp> = BTreeMap::new();
    for r in col.routes.iter().filter(|r| {
        r.selected
            && super::profile::protocol_word(r.protocol.as_str()) == "bgp"
            && !gated.contains_key(&*r.vrf)
    }) {
        let Some(prefix) = r.prefix.value() else {
            continue;
        };
        let hop = r
            .next_hop
            .as_ref()
            .and_then(|g| g.text().split('%').next()?.parse::<IpAddr>().ok());
        by.entry((r.vrf.to_string(), prefix))
            .or_insert_with(|| CollectedBgp::new(r.vrf.to_string(), prefix))
            .add_path(hop, r.span.clone());
    }
    by.into_values().collect()
}

/// The VRF of the source interface of the NVE interface, or `None` for the
/// default VRF.
fn underlay(doc: &Document) -> Option<String> {
    let top = doc.root.children();
    let nve = top.iter().find(|s| {
        matches!(words(s).as_slice(), ["interface", n] if n.to_ascii_lowercase().starts_with("nve"))
    })?;
    let src = nve
        .children()
        .iter()
        .find_map(|c| match words(c).as_slice() {
            ["source-interface", i] => Some((*i).to_string()),
            _ => None,
        })?;
    let i = top.iter().find(
        |s| matches!(words(s).as_slice(), ["interface", n] if n.eq_ignore_ascii_case(&src)),
    )?;
    let vrf = i
        .children()
        .iter()
        .find_map(|c| match words(c).as_slice() {
            ["vrf", "member", v] => Some((*v).to_string()),
            _ => None,
        })?;
    (vrf != DEFAULT_VRF).then_some(vrf)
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
    let policy = policies(doc, file, mask, read);
    let contexts = vrf_contexts(doc, file, mask, read, &mut out);
    let Some(rb) = doc
        .root
        .children()
        .iter()
        .find(|s| words(s).starts_with(&["router", "bgp"]))
    else {
        return out;
    };
    let mut templates = Templates::new();
    for c in rb.children() {
        if let ["template", kind, name] = words(c).as_slice() {
            templates.insert(((*kind).to_string(), (*name).to_string()), c);
            mark_af(c, read);
            if *kind == "peer-policy" {
                for l in c.children() {
                    if af_line(&words(l), &mut AfSettings::default()) == Line::Read {
                        read.insert(l.first_line);
                    }
                }
            }
        }
    }
    let r = Reader { templates, mask };
    let global_id = rb
        .children()
        .iter()
        .find_map(|c| match words(c).as_slice() {
            ["router-id", a] => a.parse::<Ipv4Addr>().ok(),
            _ => None,
        });
    let ctx = Scope {
        r: &r,
        bgp,
        policy: &policy,
        file,
    };
    ctx.scope(rb, DEFAULT_VRF, global_id, read, &mut out);
    for c in rb.children() {
        if let ["vrf", v] = words(c).as_slice() {
            ctx.scope(c, v, None, read, &mut out);
        }
    }
    // Both commands apply at the router level, across all VRFs.
    let (aware, permit_undefined) = out
        .processes
        .iter()
        .find(|p| p.vrf == DEFAULT_VRF)
        .map(|p| {
            (
                p.options.graceful_shutdown_aware,
                p.options.permit_undefined_policy,
            )
        })
        .unwrap_or_default();
    for p in &mut out.processes {
        p.options.graceful_shutdown_aware = aware;
        p.options.permit_undefined_policy = permit_undefined;
    }
    let mut gaps = Vec::new();
    for p in out.processes.iter_mut().filter(|p| p.vrf != DEFAULT_VRF) {
        let Some(c) = contexts.get(&p.vrf) else {
            if p.targets.advertise_evpn {
                gaps.push((
                    p.vrf.clone(),
                    "advertise l2vpn evpn with no vrf context".to_string(),
                    p.spans.clone(),
                ));
            }
            continue;
        };
        match c.targets(p.asn.0, global_id) {
            Ok(t) => {
                let advertise = p.targets.advertise_evpn;
                p.targets = VrfTargets {
                    advertise_evpn: advertise,
                    advertised_families: std::mem::take(&mut p.targets.advertised_families),
                    ..t
                };
                if advertise && c.vni.is_none() {
                    gaps.push((
                        p.vrf.clone(),
                        "advertise l2vpn evpn with no vni".to_string(),
                        c.spans.clone(),
                    ));
                }
                if advertise && p.targets.rd.is_none() {
                    gaps.push((
                        p.vrf.clone(),
                        "advertise l2vpn evpn with no rd".to_string(),
                        c.spans.clone(),
                    ));
                }
            }
            Err(why) => gaps.push((p.vrf.clone(), why, c.spans.clone())),
        }
    }
    let underlay = underlay(doc);
    match &underlay {
        Some(v) if !contexts.contains_key(v) => {
            for p in out.processes.iter().filter(|p| p.vrf != DEFAULT_VRF) {
                gaps.push((
                    p.vrf.clone(),
                    format!("underlay VRF {v} of the NVE source interface with no vrf context"),
                    p.spans.clone(),
                ));
            }
        }
        Some(_) | None => {
            for p in &mut out.processes {
                p.targets.evpn_underlay.clone_from(&underlay);
            }
        }
    }
    for (vrf, text, spans) in gaps {
        out.gap(&vrf, &UNICAST, text, spans);
    }
    out
}

/// A route target of a `route-target` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rt {
    Auto,
    Value(AdminValue),
}

/// The route targets of one family of a `vrf context`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FamilyTargets {
    import: BTreeSet<Rt>,
    export: BTreeSet<Rt>,
    evpn_import: BTreeSet<Rt>,
    evpn_export: BTreeSet<Rt>,
}

/// The lines of a `vrf context` for the BGP calculation.
#[derive(Clone, Debug, Default)]
struct VrfContext {
    vni: Option<u32>,
    /// `None` for `rd auto`, with the VRF ID of the context.
    rd: Option<Result<AdminValue, u16>>,
    ipv4: Option<FamilyTargets>,
    ipv6: Option<FamilyTargets>,
    spans: Vec<SourceSpan>,
}

impl VrfContext {
    /// The targets of the VRF of AS `asn`. `router_id` is the router ID of
    /// the default VRF.
    fn targets(&self, asn: u32, router_id: Option<Ipv4Addr>) -> Result<VrfTargets, String> {
        let rd = match self.rd {
            None => None,
            Some(Ok(v)) => Some(RouteDistinguisher(v)),
            Some(Err(id)) => match router_id {
                Some(addr) => Some(RouteDistinguisher(AdminValue::Ipv4 { addr, value: id })),
                None => return Err("rd auto with no router-id".to_string()),
            },
        };
        let auto = || -> Result<AdminValue, String> {
            let vni = self
                .vni
                .ok_or_else(|| "route-target auto with no vni".to_string())?;
            let asn = u16::try_from(asn)
                .map_err(|_| format!("route-target auto with the 4-byte AS {asn}"))?;
            Ok(AdminValue::As2 { asn, value: vni })
        };
        let set = |rts: &BTreeSet<Rt>| -> Result<BTreeSet<AdminValue>, String> {
            rts.iter()
                .map(|r| match r {
                    Rt::Auto => auto(),
                    Rt::Value(v) => Ok(*v),
                })
                .collect()
        };
        let empty = FamilyTargets::default();
        let t = self.ipv4.as_ref().unwrap_or(&empty);
        let v6 = self.ipv6.as_ref().unwrap_or(&empty);
        let ipv6 = if v6 == t {
            None
        } else {
            Some(Box::new(rsim_routing::bgp::FamilyRouteTargets {
                import: set(&v6.import)?,
                export: set(&v6.export)?,
                evpn_import: set(&v6.evpn_import)?,
                evpn_export: set(&v6.evpn_export)?,
            }))
        };
        Ok(VrfTargets {
            ipv6,
            rd,
            import: set(&t.import)?,
            export: set(&t.export)?,
            evpn_import: set(&t.evpn_import)?,
            evpn_export: set(&t.evpn_export)?,
            advertise_evpn: false,
            advertised_families: BTreeSet::new(),
            evpn_next_hop: None,
            evpn_underlay: None,
            spans: self.spans.clone(),
        })
    }
}

/// The `vrf context` stanzas by VRF. The lines that it reads go into
/// `read`, and the `import` and `export` lines and the `route-target` lines
/// that it does not read are gaps.
fn vrf_contexts(
    doc: &Document,
    file: SourceFile<'_>,
    mask: &dyn Fn(&str) -> String,
    read: &mut BTreeSet<u32>,
    out: &mut DeviceBgp,
) -> BTreeMap<String, VrfContext> {
    let mut by = BTreeMap::new();
    let mut next_id: u16 = 3;
    for s in doc.root.children() {
        let w = words(s);
        let ["vrf", "context", vrf] = w.as_slice() else {
            continue;
        };
        let id = if *vrf == "management" {
            2
        } else {
            let id = next_id;
            next_id = next_id.saturating_add(1);
            id
        };
        let mut c = VrfContext {
            spans: vec![span(file, (s.first_line, s.first_line))],
            ..VrfContext::default()
        };
        for af in s.children() {
            let w = words(af);
            let here = span(file, lines(af));
            match w.as_slice() {
                ["vni", n] => match n.parse::<u32>() {
                    Ok(n) => {
                        read.insert(af.first_line);
                        c.vni = Some(n);
                        c.spans.push(here);
                    }
                    Err(_) => out.gap(vrf, &UNICAST, mask(&af.key), vec![here]),
                },
                ["rd", "auto"] => {
                    read.insert(af.first_line);
                    c.rd = Some(Err(id));
                    c.spans.push(here);
                }
                ["rd", v] => match v.parse::<AdminValue>() {
                    Ok(x) => {
                        read.insert(af.first_line);
                        c.rd = Some(Ok(x));
                        c.spans.push(here);
                    }
                    Err(_) => out.gap(vrf, &UNICAST, mask(&af.key), vec![here]),
                },
                ["address-family", fam @ ..] => {
                    let Some(f) = unicast_words(fam) else {
                        continue;
                    };
                    let mut t = FamilyTargets::default();
                    for l in af.children() {
                        let lw = words(l);
                        let rt = |v: &str| match v {
                            "auto" => Some(Rt::Auto),
                            x => x.parse::<AdminValue>().ok().map(Rt::Value),
                        };
                        let parsed = match lw.as_slice() {
                            [
                                "route-target",
                                dir @ ("import" | "export" | "both"),
                                v,
                                rest @ ..,
                            ] if matches!(rest, [] | ["evpn"]) => {
                                rt(v).map(|r| (*dir, r, !rest.is_empty()))
                            }
                            _ => None,
                        };
                        match (parsed, lw.as_slice()) {
                            (Some((dir, r, evpn)), _) => {
                                read.insert(l.first_line);
                                let (imp, exp) = if evpn {
                                    (&mut t.evpn_import, &mut t.evpn_export)
                                } else {
                                    (&mut t.import, &mut t.export)
                                };
                                if matches!(dir, "import" | "both") {
                                    imp.insert(r);
                                }
                                if matches!(dir, "export" | "both") {
                                    exp.insert(r);
                                }
                                c.spans.push(span(file, lines(l)));
                            }
                            (None, ["route-target", ..] | ["import" | "export", ..]) => {
                                out.gap(vrf, &[f], mask(&l.key), vec![span(file, lines(l))]);
                                // An export into the default VRF is a gap of
                                // the default VRF too.
                                if let ["export", "vrf", "default", ..] = lw.as_slice() {
                                    out.gap(
                                        DEFAULT_VRF,
                                        &[f],
                                        mask(&l.key),
                                        vec![span(file, lines(l))],
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                    if f == Family::Ipv4Unicast {
                        c.ipv4 = Some(t);
                    } else {
                        c.ipv6 = Some(t);
                    }
                }
                _ => {}
            }
        }
        by.insert((*vrf).to_string(), c);
    }
    by
}

struct Scope<'a, 'b> {
    r: &'a Reader<'b>,
    bgp: &'a BgpConfig,
    policy: &'a PolicySet,
    file: SourceFile<'a>,
}

impl Scope<'_, '_> {
    /// Reads the process of the default VRF or of a `vrf` stanza.
    /// `default_id` is the router ID of a VRF with no `router-id` line.
    fn scope(
        &self,
        sc: &Stanza,
        vrf: &str,
        default_id: Option<Ipv4Addr>,
        read: &mut BTreeSet<u32>,
        out: &mut DeviceBgp,
    ) {
        let file = self.file;
        let mask = self.r.mask;
        let mut options = BgpOptions::default();
        let mut router_id = default_id;
        let mut cluster_id = None;
        let mut networks = Vec::new();
        let mut aggregates = Vec::new();
        let mut redistributions = Vec::new();
        let mut default_originate = BTreeSet::new();
        let mut advertised_families = BTreeSet::new();
        let mut family_paths: BTreeMap<Family, MaximumPaths> = BTreeMap::new();
        let top = vrf == DEFAULT_VRF;
        for c in sc.children() {
            if c.key.starts_with("neighbor ") {
                mark_af(c, read);
            }
        }
        for c in sc.children() {
            let w = words(c);
            let gap = |out: &mut DeviceBgp, fams: &[Family]| {
                out.gap(vrf, fams, mask(&c.key), vec![span(file, lines(c))]);
            };
            match w.as_slice() {
                ["router-id", a] => match a.parse::<Ipv4Addr>() {
                    Ok(x) => {
                        read.insert(c.first_line);
                        router_id = Some(x);
                    }
                    Err(_) => gap(out, &UNICAST),
                },
                ["cluster-id", a] => match a.parse::<Ipv4Addr>() {
                    Ok(x) => {
                        read.insert(c.first_line);
                        cluster_id = Some(x);
                    }
                    Err(_) => gap(out, &UNICAST),
                },
                ["bestpath", rest @ ..] => {
                    match rest {
                        ["always-compare-med"] => options.always_compare_med = true,
                        ["compare-routerid"] => options.compare_routerid = true,
                        ["med", "missing-as-worst"] => options.missing_as_worst = Some(true),
                        ["med", "confed"] => options.med_confed = true,
                        ["med", "non-deterministic"] => options.deterministic_med = Some(false),
                        ["as-path", "multipath-relax"] => options.multipath_relax = true,
                        _ => {
                            gap(out, &UNICAST);
                            continue;
                        }
                    }
                    read.insert(c.first_line);
                }
                ["address-family", fam @ ..] => {
                    let Some(f) = unicast_words(fam) else {
                        if matches!(fam, ["l2vpn", "evpn"]) && top {
                            // The calculation keeps each EVPN route at each
                            // process of the default VRF.
                            for a in c.children() {
                                match words(a).as_slice() {
                                    ["retain", "route-target", "all"] => {
                                        read.insert(a.first_line);
                                    }
                                    ["maximum-paths", n]
                                        if maximum_paths_count(n).is_some_and(|n| {
                                            let m = &mut family_paths
                                                .entry(Family::EvpnIpPrefix)
                                                .or_default()
                                                .ebgp;
                                            m.is_none_or(|x| x == n).then(|| *m = Some(n)).is_some()
                                        }) =>
                                    {
                                        read.insert(a.first_line);
                                    }
                                    ["maximum-paths", "ibgp", n]
                                        if maximum_paths_count(n).is_some_and(|n| {
                                            let m = &mut family_paths
                                                .entry(Family::EvpnIpPrefix)
                                                .or_default()
                                                .ibgp;
                                            m.is_none_or(|x| x == n).then(|| *m = Some(n)).is_some()
                                        }) =>
                                    {
                                        read.insert(a.first_line);
                                    }
                                    w if no_effect(w) => {}
                                    _ => out.gap(
                                        vrf,
                                        &UNICAST,
                                        mask(&a.key),
                                        vec![span(file, lines(a))],
                                    ),
                                }
                            }
                        } else if matches!(fam, ["l2vpn", "evpn"]) || unread_route_family(fam) {
                            gap(out, &UNICAST);
                        }
                        continue;
                    };
                    for a in c.children() {
                        let aw = words(a);
                        let agap = |out: &mut DeviceBgp| {
                            out.gap(vrf, &[f], mask(&a.key), vec![span(file, lines(a))]);
                        };
                        let key = |p: &str| -> Option<RouteKey> {
                            let p: Prefix = p.parse().ok()?;
                            let k = RouteKey::unicast(p);
                            (k.family == f).then_some(k)
                        };
                        let spans = vec![span(file, lines(a))];
                        let ok = match aw.as_slice() {
                            ["network", p] => key(p).map(|k| {
                                networks.push(Network {
                                    key: k,
                                    policy: None,
                                    spans,
                                })
                            }),
                            ["network", p, "route-map", m] => key(p).map(|k| {
                                networks.push(Network {
                                    key: k,
                                    policy: Some((*m).to_string()),
                                    spans,
                                })
                            }),
                            ["aggregate-address", p, opts @ ..]
                                if opts.iter().all(|o| matches!(*o, "summary-only" | "as-set")) =>
                            {
                                key(p).map(|k| {
                                    aggregates.push(Aggregate {
                                        key: k,
                                        summary_only: opts.contains(&"summary-only"),
                                        as_set: opts.contains(&"as-set"),
                                        spans,
                                    })
                                })
                            }
                            ["maximum-paths", n] => maximum_paths_count(n).and_then(|n| {
                                let m = &mut family_paths.entry(f).or_default().ebgp;
                                (m.is_none_or(|x| x == n)).then(|| *m = Some(n))
                            }),
                            ["maximum-paths", "ibgp", n] => maximum_paths_count(n).and_then(|n| {
                                let m = &mut family_paths.entry(f).or_default().ibgp;
                                (m.is_none_or(|x| x == n)).then(|| *m = Some(n))
                            }),
                            ["redistribute", src, rest @ ..] => {
                                let source = match (*src, rest) {
                                    ("direct", ["route-map", _]) => Some(RedistSource::Connected),
                                    ("static", ["route-map", _]) => Some(RedistSource::Static),
                                    ("ospf", [tag, "route-map", _]) => {
                                        Some(RedistSource::Ospf(Some((*tag).to_string())))
                                    }
                                    _ => None,
                                };
                                source.map(|source| {
                                    redistributions.push(Redistribution {
                                        family: f,
                                        source,
                                        ospf_match: None,
                                        policy: rest.last().map(|m| (*m).to_string()),
                                        metric: None,
                                        spans,
                                    })
                                })
                            }
                            ["default-information", "originate"] => {
                                default_originate.insert(f);
                                Some(())
                            }
                            ["advertise", "l2vpn", "evpn"] if !top => {
                                advertised_families.insert(f);
                                Some(())
                            }
                            w if no_effect(w) => {
                                continue;
                            }
                            _ => None,
                        };
                        match ok {
                            Some(()) => {
                                read.insert(a.first_line);
                            }
                            None => agap(out),
                        }
                    }
                }
                // The 10.6(3) command reference spells this "action" and
                // the BGP guide "default-action". The negation restores deny.
                [
                    "undefined-policy",
                    "any",
                    "action" | "default-action",
                    "permit",
                ]
                | [
                    "no",
                    "undefined-policy",
                    "any",
                    "action" | "default-action",
                    "permit",
                ] if top => {
                    options.permit_undefined_policy = w[0] != "no";
                    read.insert(c.first_line);
                }
                ["graceful-shutdown", "aware"] if top => {
                    options.graceful_shutdown_aware = Some(true);
                    read.insert(c.first_line);
                }
                ["nexthop", "suppress-default-resolution"] if top => {
                    read.insert(c.first_line);
                }
                ["no", "graceful-shutdown", "aware"] if top => {
                    options.graceful_shutdown_aware = Some(false);
                    read.insert(c.first_line);
                }
                // Global maintenance applies to routes in every BGP process.
                // Peer activation goes through session_gaps in its own VRF.
                ["graceful-shutdown", ..] | ["no", "graceful-shutdown", ..] if top => {
                    let text = mask(&c.key);
                    let source = span(file, lines(c));
                    for target in self.bgp.processes.keys() {
                        out.gap(target, &UNICAST, text.clone(), vec![source.clone()]);
                    }
                }
                ["neighbor", ..] | ["confederation", ..] | ["local-as", _] => {}
                ["template", ..] | ["vrf", _] if top => {}
                w if no_effect(w) => {}
                _ => gap(out, &UNICAST),
            }
        }
        options.family_paths = family_paths;
        let process = self.bgp.processes.get(vrf);
        let asn = match process.map(|p| &p.asn.value) {
            Some(Ok(a)) => *a,
            Some(Err(e)) => {
                out.gap(vrf, &UNICAST, e.clone(), vec![span(file, lines(sc))]);
                return;
            }
            None => return,
        };
        let mut p = BgpProcess::new("", vrf, Some(Platform::Nxos), Asn(asn), router_id);
        p.cluster_id = cluster_id;
        p.options = options;
        p.networks = networks;
        p.aggregates = aggregates;
        p.redistributions = redistributions;
        p.default_originate = default_originate;
        p.targets.advertise_evpn = !advertised_families.is_empty();
        p.targets.advertised_families = advertised_families;
        p.policy = self.policy.clone();
        p.spans = vec![span(file, (sc.first_line, sc.first_line))];
        if let Some(c) = process.map(|x| &x.confederation) {
            if let Some(id) = &c.identifier {
                match &id.value {
                    Ok(a) => p.confederation_id = Some(Asn(*a)),
                    Err(t) => out.gap(vrf, &UNICAST, t.clone(), vec![span(file, id.lines)]),
                }
            }
            if let Some(peers) = &c.peers {
                match &peers.value {
                    Ok(m) => p.confederation_peers = m.iter().map(|a| Asn(*a)).collect(),
                    Err(t) => out.gap(vrf, &UNICAST, t.clone(), vec![span(file, peers.lines)]),
                }
            }
        }
        for n in self.bgp.neighbours.iter().filter(|n| n.vrf == vrf) {
            let Some(ns) = sc.children().iter().find(|c| c.first_line == n.lines.0) else {
                continue;
            };
            let mut gaps = Vec::new();
            let mut path = Vec::new();
            let mut multihop = None;
            let mut ttl_gaps = Vec::new();
            self.r
                .session_gaps(ns, &mut path, &mut gaps, &mut multihop, &mut ttl_gaps);
            for (text, l) in gaps.drain(..) {
                out.gap(vrf, &UNICAST, text, vec![span(file, l)]);
            }
            let mut af = BTreeMap::new();
            for f in FAMILIES {
                let mut path = Vec::new();
                af.insert(f, self.r.af_of(ns, f, &mut path, &mut gaps));
                // Only an EVPN family can carry both unicast families.
                let families = if f.is_evpn() {
                    &UNICAST[..]
                } else {
                    std::slice::from_ref(&f)
                };
                for (text, l) in gaps.drain(..) {
                    // A configured shutdown precludes any inbound UPDATE.
                    // A prefix counter cannot change this peer's reachability.
                    if n.resolved
                        .settings
                        .shutdown
                        .as_ref()
                        .is_some_and(|s| s.value)
                        && text.starts_with("maximum-prefix ")
                    {
                        continue;
                    }
                    out.gap(vrf, families, text, vec![span(file, l)]);
                }
            }
            let result = lowered(&p, n, asn, &af, file);
            let unresolved_ttl = !ttl_gaps.is_empty();
            if unresolved_ttl {
                let families = result.as_ref().map_or(&UNICAST[..], |nb| {
                    crate::bgp_config::transport_families(&p, nb)
                });
                for (text, l) in ttl_gaps {
                    out.gap(vrf, families, text, vec![span(file, l)]);
                }
            }
            match result {
                Ok(mut nb) => {
                    nb.connected_check_unknown |= unresolved_ttl;
                    if let Some((ttl, line)) = multihop {
                        read.insert(line);
                        if !unresolved_ttl
                            && p.session_kind(&nb) == rsim_routing::bgp::SessionKind::Ebgp
                        {
                            nb.ebgp_multihop = Some(ttl);
                        }
                        nb.spans.push(span(file, (line, line)));
                    }
                    p.neighbors.insert(nb.address, nb);
                }
                Err(why) => out.gap(vrf, &UNICAST, why, vec![span(file, n.lines)]),
            }
        }
        out.processes.push(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_routing::bgp::{
        AsPath, BgpPath, Direction, Peer, PolicyContext, PolicyResult, SessionKind, evaluate,
    };
    use std::net::IpAddr;

    const CONFIG: &str = "\
ip prefix-list LAN seq 5 permit 203.0.113.0/24 le 26
ip prefix-list BAD seq 5 permit 203.0.113.0/24 le
ipv6 prefix-list V6 seq 5 permit 2001:db8::/32 le 64
ip community-list standard KEEP seq 10 permit 64496:100
ip community-list expanded ANY seq 10 permit \"^64496:.*\"
ip as-path access-list FROM-64496 seq 10 permit \"^64496_\"
route-map IN permit 10
  match ip address prefix-list LAN
  set local-preference 200
  continue 30
route-map IN deny 20
  match as-path FROM-64496
route-map IN permit 30
  match community KEEP
  set community 64496:200 additive
route-map IN permit 40
  match ip address prefix-list BAD
route-map ODD permit 10
  set extcommunity color 7
router bgp 64500
  router-id 192.0.2.11
  bestpath as-path multipath-relax
  bestpath med non-deterministic
  no graceful-shutdown aware
  log-neighbor-changes
  template peer-policy RR
    route-reflector-client
    route-map IN in
  template peer IBGP
    remote-as 64500
    update-source loopback0
    address-family ipv4 unicast
      next-hop-self
      inherit peer-policy RR 10
  address-family ipv4 unicast
    network 203.0.113.64/26
    aggregate-address 203.0.113.0/24 summary-only
    maximum-paths 4
    redistribute direct route-map IN
  neighbor 192.0.2.12
    inherit peer IBGP
  neighbor 198.51.100.2
    remote-as 64501
    allowas-in 2
    remove-private-as replace-as
    address-family ipv4 unicast
      route-map IN out
      send-community both
  neighbor 198.51.100.6
    remote-as 64502
    remove-private-as all
    address-family ipv4 unicast
  vrf RED
    address-family ipv4 unicast
      advertise l2vpn evpn
vrf context RED
  address-family ipv4 unicast
    route-target both auto evpn
";

    fn lowered() -> (DeviceBgp, BTreeSet<u32>) {
        lowered_from(CONFIG)
    }

    fn lowered_from(config: &str) -> (DeviceBgp, BTreeSet<u32>) {
        let doc = crate::stanza::read_indented(config);
        let mut read = BTreeSet::new();
        let bgp = crate::nxos::bgp::read(
            doc.root
                .children()
                .iter()
                .find(|s| s.key.starts_with("router bgp"))
                .unwrap(),
            &mut read,
            &|k| k.to_string(),
        );
        let out = super::read(
            &doc,
            &bgp,
            "n1/config".into(),
            &|k| k.to_string(),
            &mut read,
        );
        (out, read)
    }

    fn path(prefix: &str) -> (RouteKey, BgpPath) {
        let peer = Peer {
            address: Some("198.51.100.2".parse::<IpAddr>().unwrap()),
            router_id: Some("198.51.100.2".parse().unwrap()),
            asn: Asn(64501),
            kind: SessionKind::Ebgp,
        };
        (
            RouteKey::unicast(prefix.parse().unwrap()),
            BgpPath::new(peer, None, AsPath::sequence(&[64501])),
        )
    }

    fn run(set: &PolicySet, name: &str, prefix: &str, as_path: &[u32]) -> PolicyResult {
        let (key, mut p) = path(prefix);
        p.as_path = AsPath::sequence(as_path);
        let ctx = PolicyContext {
            set,
            direction: Direction::Import,
            local_address: None,
            peer_address: None,
            default_local_pref: 100,
            match_reads: rsim_routing::bgp::MatchReads::Input,
        };
        evaluate(&set.policies[name], &key, &p, &ctx)
    }

    #[test]
    fn two_exact_match_lines_stay_distinct_unknown_terms() {
        let config = "\
route-map RM deny 10
  match community FIRST_LIST exact-match
route-map RM permit 20
  match community SECOND_LIST exact-match
";
        for mask in [crate::nxos::mask as fn(&str) -> String, crate::iosxe::mask] {
            for same in [false, true] {
                let config = if same {
                    config.replace("SECOND_LIST", "FIRST_LIST")
                } else {
                    config.to_string()
                };
                let doc = crate::stanza::read_indented(&config);
                let set = policies(&doc, "n1/config".into(), &mask, &mut BTreeSet::new());
                let result = run(&set, "RM", "203.0.113.0/24", &[64501]);
                if same {
                    assert_eq!(result, PolicyResult::Deny);
                } else {
                    assert!(matches!(result, PolicyResult::Unknown(_)));
                }
                let rendered = format!("{set:?} {result:?}");
                assert!(rendered.contains("<secret>"));
                assert!(!rendered.contains("FIRST_LIST") && !rendered.contains("SECOND_LIST"));
            }
        }
    }

    #[test]
    fn a_route_map_with_continue_sets_the_local_preference_and_reaches_its_target() {
        let (d, _) = lowered();
        let set = &d.processes[0].policy;
        match run(set, "IN", "203.0.113.64/26", &[64501]) {
            PolicyResult::Permit(p) => assert_eq!(p.local_pref, Some(200)),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            run(set, "IN", "198.51.100.0/24", &[64496, 64501]),
            PolicyResult::Deny
        );
        assert!(set.prefix_lists.contains_key("ip LAN"));
        assert!(set.prefix_lists.contains_key("ipv6 V6"));
        assert!(!set.prefix_lists.contains_key("ip BAD"));
        // The clause 40 refers to a prefix list that is left out.
        assert!(matches!(
            run(set, "IN", "198.51.100.0/24", &[64501]),
            PolicyResult::Unknown(_)
        ));
        assert!(set.community_lists.contains_key("ANY"));
        match &set.policies["ODD"].body {
            PolicyBody::RouteMap(c) => {
                assert!(matches!(c[0].sets[0], SetAction::Unhandled(_)));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn next_hop_third_party_of_a_family_sets_the_rule_of_the_neighbour() {
        let config = CONFIG
            .replace(
                "      route-map IN out\n",
                "      route-map IN out\n      next-hop-third-party\n",
            )
            .replace(
                "    remove-private-as all\n    address-family ipv4 unicast\n",
                "    remove-private-as all\n    address-family ipv4 unicast\n      no next-hop-third-party\n",
            );
        let (d, _) = lowered_from(&config);
        let p = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        let rule = |a: &str| p.neighbors[&a.parse::<IpAddr>().unwrap()].third_party_next_hop;
        assert_eq!(rule("198.51.100.2"), Some(true));
        assert_eq!(rule("198.51.100.6"), Some(false));
        assert_eq!(rule("192.0.2.12"), None);
        assert!(
            d.gaps
                .iter()
                .all(|g| !g.text.contains("next-hop-third-party")),
            "{:?}",
            d.gaps
        );
    }

    #[test]
    fn remove_private_as_is_inherited_from_a_session_template() {
        let (d, _) = lowered_from(
            "router bgp 64500
  router-id 192.0.2.11
  template peer-session EBGP
    remote-as 64999
    remove-private-as
  neighbor 198.51.100.2
    inherit peer-session EBGP
    address-family ipv4 unicast
  neighbor 198.51.100.6
    inherit peer-session EBGP
    remove-private-as replace-as
    address-family ipv4 unicast
",
        );
        let peers = &d.processes[0].neighbors;
        let setting = |ip: &str| peers[&ip.parse::<IpAddr>().unwrap()].remove_private_as;
        assert_eq!(setting("198.51.100.2"), RemovePrivateAs::Plain);
        assert_eq!(setting("198.51.100.6"), RemovePrivateAs::ReplaceAs);
    }

    #[test]
    fn the_processes_take_the_options_the_originations_and_the_inherited_family_settings() {
        crate::cases::check!(
            the_processes_take_the_options_the_originations_and_the_inherited_family_settings_case,
            the_lines_that_are_not_lowered_are_gaps,
        );
    }

    fn the_processes_take_the_options_the_originations_and_the_inherited_family_settings_case() {
        let (d, _) = lowered();
        let p = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        assert_eq!(p.vrf, "default");
        assert_eq!(p.router_id, Some("192.0.2.11".parse::<Ipv4Addr>().unwrap()));
        assert!(p.options.multipath_relax);
        assert_eq!(p.options.deterministic_med, Some(false));
        assert_eq!(p.options.family_paths[&Family::Ipv4Unicast].ebgp, Some(4));
        assert_eq!(p.networks.len(), 1);
        assert!(p.aggregates[0].summary_only);
        let ibgp = &p.neighbors[&"192.0.2.12".parse::<IpAddr>().unwrap()];
        assert_eq!(ibgp.remote_as, Asn(64500));
        assert!(ibgp.route_reflector_client);
        assert_eq!(ibgp.next_hop_self, NextHopSelf::On);
        assert_eq!(ibgp.import_policy.as_deref(), Some("IN"));
        assert!(ibgp.activated.contains(&Family::Ipv4Unicast));
        let ebgp = &p.neighbors[&"198.51.100.2".parse::<IpAddr>().unwrap()];
        assert_eq!(ebgp.export_policy.as_deref(), Some("IN"));
        assert!(ebgp.send_community && ebgp.send_community_extended);
        assert_eq!(ebgp.remove_private_as, RemovePrivateAs::ReplaceAs);
        let all = &p.neighbors[&"198.51.100.6".parse::<IpAddr>().unwrap()];
        assert_eq!(all.remove_private_as, RemovePrivateAs::All);
        assert_eq!(p.options.graceful_shutdown_aware, Some(false));
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        assert_eq!(red.options.graceful_shutdown_aware, Some(false));
    }

    fn the_lines_that_are_not_lowered_are_gaps() {
        let (d, _) = lowered();
        let texts: Vec<(&str, &str)> = d
            .gaps
            .iter()
            .map(|g| (g.vrf.as_str(), g.text.as_str()))
            .collect();
        for want in [
            ("default", "allowas-in 2"),
            ("RED", "route-target auto with no vni"),
        ] {
            assert!(texts.contains(&want), "{want:?} not in {texts:?}");
        }
        assert!(
            !texts.iter().any(|(_, t)| t.starts_with("redistribute")),
            "{texts:?}"
        );
        let p = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        assert_eq!(p.redistributions.len(), 1);
        assert_eq!(p.redistributions[0].source, RedistSource::Connected);
        assert_eq!(p.redistributions[0].policy.as_deref(), Some("IN"));
        assert_eq!(p.redistributions[0].family, Family::Ipv4Unicast);
        assert!(
            !texts.iter().any(|(_, t)| t.contains("router-id")),
            "{texts:?}"
        );
        assert_eq!(d.processes.len(), 2);
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        assert_eq!(red.router_id, None);
    }

    #[test]
    fn a_line_of_the_top_evpn_family_that_is_not_read_is_a_gap() {
        let doc = crate::stanza::read_indented(
            "\
router bgp 64500
  router-id 192.0.2.11
  address-family l2vpn evpn
    retain route-target all
    maximum-paths 4
    dampening
  address-family vpnv4 unicast
",
        );
        let mut read = BTreeSet::new();
        let bgp = crate::nxos::bgp::read(
            doc.root
                .children()
                .iter()
                .find(|s| s.key.starts_with("router bgp"))
                .unwrap(),
            &mut read,
            &|k| k.to_string(),
        );
        let d = super::read(
            &doc,
            &bgp,
            "n1/config".into(),
            &|k| k.to_string(),
            &mut read,
        );
        let texts: Vec<&str> = d.gaps.iter().map(|g| g.text.as_str()).collect();
        assert_eq!(texts, ["dampening", "address-family vpnv4 unicast"]);
        let p = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        assert_eq!(
            p.options.of_family(Family::EvpnIpPrefix).maximum_paths_ebgp,
            Some(4)
        );
    }

    #[test]
    fn the_lines_that_import_routes_into_a_vrf_are_gaps_of_the_vrf() {
        let doc = crate::stanza::read_indented(
            "\
router bgp 64500
  router-id 192.0.2.11
  vrf RED
    address-family ipv4 unicast
      advertise l2vpn evpn
    address-family l2vpn evpn
vrf context RED
  vni 10010
  address-family ipv4 unicast
    route-target import 64500:10
    route-target export 64500:10 evpn
    route-target both auto evpn
    import vrf default map ALL
    export vrf default map ALL
",
        );
        let mut read = BTreeSet::new();
        let bgp = crate::nxos::bgp::read(
            doc.root
                .children()
                .iter()
                .find(|s| s.key.starts_with("router bgp"))
                .unwrap(),
            &mut read,
            &|k| k.to_string(),
        );
        let d = super::read(
            &doc,
            &bgp,
            "n1/config".into(),
            &|k| k.to_string(),
            &mut read,
        );
        let texts: Vec<(&str, &str)> = d
            .gaps
            .iter()
            .map(|g| (g.vrf.as_str(), g.text.as_str()))
            .collect();
        for want in [
            ("RED", "import vrf default map ALL"),
            ("RED", "export vrf default map ALL"),
            ("default", "export vrf default map ALL"),
            ("RED", "address-family l2vpn evpn"),
            ("RED", "advertise l2vpn evpn with no rd"),
        ] {
            assert!(texts.contains(&want), "{want:?} not in {texts:?}");
        }
        assert_eq!(texts.len(), 5, "{texts:?}");
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        let v = |s: &str| s.parse::<AdminValue>().unwrap();
        assert!(red.targets.advertise_evpn);
        assert_eq!(red.targets.import, BTreeSet::from([v("64500:10")]));
        assert_eq!(red.targets.export, BTreeSet::new());
        assert_eq!(
            red.targets.evpn_export,
            BTreeSet::from([v("64500:10"), v("64500:10010")])
        );
        assert_eq!(red.targets.evpn_import, BTreeSet::from([v("64500:10010")]));
    }

    #[test]
    fn type_five_permissions_survive_target_lowering_without_cross_family_inheritance() {
        let line = "advertise l2vpn evpn";
        for rt in ["64500:4", "64500:6"] {
            for v4 in [false, true] {
                for v6 in [false, true] {
                    let mut cfg = format!(
                        "vrf context RED
  vni 10010
  rd 64500:10
  address-family ipv4 unicast
    route-target both 64500:4 evpn
  address-family ipv6 unicast
    route-target both {rt} evpn
router bgp 64500
  router-id 192.0.2.11
  vrf RED
    address-family ipv4 unicast\n"
                    );
                    if v4 {
                        cfg.push_str(&format!("      {line}\n"));
                    }
                    cfg.push_str("    address-family ipv6 unicast\n");
                    if v6 {
                        cfg.push_str(&format!("      {line}\n"));
                    }
                    for unsupported in [false, true] {
                        let mut text = cfg.clone();
                        if unsupported {
                            text.push_str("      advertise l2vpn evpn route-map FILTER\n");
                        }
                        let (d, _) = lowered_from(&text);
                        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
                        let t = &red.targets;
                        assert_eq!(t.advertise_evpn, v4 || v6);
                        assert_eq!(t.advertised_families.contains(&Family::Ipv4Unicast), v4);
                        assert_eq!(t.advertised_families.contains(&Family::Ipv6Unicast), v6);
                        assert_eq!(d.gaps.len(), usize::from(unsupported), "{:?}", d.gaps);
                        if unsupported {
                            let gap = &d.gaps[0];
                            assert_eq!(gap.vrf, "RED");
                            assert_eq!(gap.families, BTreeSet::from([Family::Ipv6Unicast]));
                            assert_eq!(gap.spans.len(), 1);
                            assert!(gap.text.contains("route-map FILTER"));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn separate_imports_and_exports_for_ipv6_and_ipv4() {
        let (d, _) = lowered_from(
            "vrf context RED
  vni 10010
  rd 64500:10
  address-family ipv4 unicast
    route-target both 64500:4 evpn
  address-family ipv6 unicast
    route-target export 64500:6 evpn
    route-target import 64500:16 evpn
router bgp 64500
  router-id 192.0.2.11
  vrf RED
    address-family ipv4 unicast
      advertise l2vpn evpn
    address-family ipv6 unicast
      advertise l2vpn evpn
",
        );
        assert!(d.gaps.is_empty(), "{:?}", d.gaps);
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        let global = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        let mut red = red.clone();
        red.targets.evpn_next_hop = Some("192.0.2.11".parse().unwrap());
        for (prefix, rt) in [
            ("198.51.100.0/24", "64500:4"),
            ("2001:db8:20::/64", "64500:6"),
        ] {
            let (key, p) = path(prefix);
            let rsim_routing::bgp::Offer::Path(result) =
                rsim_routing::bgp::evpn_export(&red, global, &p, &key)
            else {
                panic!("missing {prefix}")
            };
            assert_eq!(
                result.route_targets().collect::<Vec<_>>(),
                vec![rt.parse().unwrap()]
            );
        }
    }
    #[test]
    fn rd_auto_takes_the_router_id_of_the_default_vrf_and_the_vrf_id() {
        let doc = crate::stanza::read_indented(
            "\
vrf context management
vrf context BLUE
  vni 20001
vrf context RED
  vni 10010
  rd auto
  address-family ipv4 unicast
    route-target both auto
    route-target both auto evpn
router bgp 64500
  router-id 192.0.2.11
  neighbor 192.0.2.1
    remote-as 64500
    update-source loopback0
    address-family l2vpn evpn
      send-community
      send-community extended
  vrf RED
    address-family ipv4 unicast
      advertise l2vpn evpn
      redistribute direct route-map ALL
      redistribute ospf 1 route-map ALL
      default-information originate
",
        );
        let mut read = BTreeSet::new();
        let bgp = crate::nxos::bgp::read(
            doc.root
                .children()
                .iter()
                .find(|s| s.key.starts_with("router bgp"))
                .unwrap(),
            &mut read,
            &|k| k.to_string(),
        );
        let d = super::read(
            &doc,
            &bgp,
            "n1/config".into(),
            &|k| k.to_string(),
            &mut read,
        );
        assert!(d.gaps.is_empty(), "{:?}", d.gaps);
        let red = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
        let rd: AdminValue = "192.0.2.11:4".parse().unwrap();
        assert_eq!(red.targets.rd, Some(RouteDistinguisher(rd)));
        let auto: AdminValue = "64500:10010".parse().unwrap();
        assert_eq!(red.targets.import, BTreeSet::from([auto]));
        assert_eq!(red.targets.evpn_export, BTreeSet::from([auto]));
        assert!(red.default_originate.contains(&Family::Ipv4Unicast));
        assert_eq!(
            red.redistributions
                .iter()
                .map(|r| r.source.clone())
                .collect::<Vec<_>>(),
            vec![
                RedistSource::Connected,
                RedistSource::Ospf(Some("1".to_string()))
            ]
        );
        let top = d.processes.iter().find(|p| p.vrf == "default").unwrap();
        let n = &top.neighbors[&"192.0.2.1".parse::<IpAddr>().unwrap()];
        assert_eq!(n.activated, BTreeSet::from([Family::EvpnIpPrefix]));
        assert!(n.send_community_extended);
    }

    #[test]
    fn each_handled_line_is_read() {
        let doc = crate::stanza::read_indented(CONFIG);
        let tables = crate::route_tables::RouteTables::uniform(true, Default::default());
        let table = crate::nxos::table(&tables);
        let cfg = crate::nxos::read(&doc, &table);
        assert_eq!(
            crate::nxos::unread(&doc, &table, &cfg.read),
            Vec::<String>::new()
        );
        let (_, read) = lowered();
        assert!(!read.is_empty());
        crate::consumed(
            &doc,
            &table,
            &cfg.read,
            &[
                &[
                    "router bgp 64500",
                    "neighbor 198.51.100.2",
                    "remote-as 64501",
                ],
                &[
                    "router bgp 64500",
                    "address-family ipv4 unicast",
                    "network 203.0.113.64/26",
                ],
                &["route-map IN permit 10", "set local-preference 200"],
            ],
        );
    }

    #[test]
    fn the_collected_selection_leaves_out_each_vrf_with_an_unread_route_row() {
        const PROTOCOL: &str = "bgp-64496";
        let row = |vrf: &str, prefix: &str, i: u64| crate::collected::RouteRow {
            vrf: vrf.into(),
            prefix: prefix.into(),
            protocol: PROTOCOL.into(),
            selected: true,
            next_hop: Some("192.0.2.1".into()),
            interface: None,
            kind: None,
            active: None,
            span: crate::collected::row_span("r1", "routes", "b1", i),
            distance: None,
            metric: None,
        };
        let mut col = crate::collected::Collected {
            routes: vec![
                row("default", "198.51.100.0/24", 0),
                row("BLUE", "198.51.100.0/24", 1),
                row("RED", "198.51.100.0/24", 2),
                row("RED", "not a prefix", 3),
            ],
            unread_routes: vec![crate::collected::UnreadRoute {
                vrf: Some("default".into()),
                span: crate::collected::row_span("r1", "routes", "b1", 4),
            }],
            ..crate::collected::Collected::default()
        };
        let vrfs = |col: &crate::collected::Collected| -> Vec<String> {
            collected(col).into_iter().map(|c| c.vrf).collect()
        };
        assert_eq!(vrfs(&col), ["BLUE"]);
        col.unread_routes[0].vrf = None;
        assert!(vrfs(&col).is_empty());
    }

    #[test]
    fn graceful_shutdown_awareness_is_global_and_invalid_overrides_are_local_gaps() {
        for (global, misplaced, expected) in [
            (
                "graceful-shutdown aware",
                "no graceful-shutdown aware",
                Some(true),
            ),
            (
                "no graceful-shutdown aware",
                "graceful-shutdown aware",
                Some(false),
            ),
            ("router-id 192.0.2.1", "graceful-shutdown activate", None),
        ] {
            let config = format!(
                "router bgp 64500\n  {global}\n  vrf RED\n    {misplaced}\n  vrf BLUE\n    router-id 192.0.2.2\n"
            );
            let (d, read) = lowered_from(&config);
            assert_eq!(d.processes.len(), 3);
            for p in &d.processes {
                assert_eq!(
                    p.options.graceful_shutdown_aware, expected,
                    "{} in {config}",
                    p.vrf
                );
            }
            assert!(read.contains(&2));
            assert!(!read.contains(&4));
            assert_eq!(d.gaps.len(), 1, "{:?}", d.gaps);
            let mut table = Table::new(&[]);
            push_entries(&mut table);
            assert_eq!(table.state(&["router bgp 64500", global]), State::Handled);
            assert_eq!(
                table.state(&["router bgp 64500", "vrf RED", misplaced]),
                State::Unhandled
            );
            let gap = &d.gaps[0];
            assert_eq!(gap.vrf, "RED");
            assert_eq!(gap.families, BTreeSet::from(UNICAST));
            assert_eq!(gap.text, misplaced);
            assert_eq!(gap.spans, [span("n1/config".into(), (4, 4))]);
        }
    }

    #[test]
    fn graceful_shutdown_activation_gaps_follow_global_and_peer_scope() {
        for (command, global) in [
            ("graceful-shutdown activate", false),
            ("graceful-shutdown activate", true),
            ("graceful-shutdown activate route-map DRAIN", true),
        ] {
            let at_top = if global {
                format!("  {command}\n")
            } else {
                String::new()
            };
            let at_peer = if global {
                String::new()
            } else {
                format!("      {command}\n")
            };
            let config = format!(
                "router bgp 64500
{at_top}  vrf RED
    neighbor 192.0.2.2
      remote-as 64501
{at_peer}      address-family ipv4 unicast
  vrf BLUE
    router-id 192.0.2.3
"
            );
            let (d, read) = lowered_from(&config);
            let line = if global { 2 } else { 5 };
            assert!(!read.contains(&line));
            let gaps = d
                .gaps
                .iter()
                .map(|g| g.vrf.as_str())
                .collect::<BTreeSet<_>>();
            let want = if global {
                BTreeSet::from(["default", "RED", "BLUE"])
            } else {
                BTreeSet::from(["RED"])
            };
            assert_eq!(gaps, want, "{config} {:?}", d.gaps);
            assert_eq!(d.gaps.len(), want.len());
            for gap in &d.gaps {
                assert_eq!(gap.families, BTreeSet::from(UNICAST));
                assert_eq!(gap.text, command);
                assert_eq!(gap.spans, [span("n1/config".into(), (line, line))]);
            }
        }
    }

    #[test]
    fn nxos_session_templates_supply_the_nearest_outbound_ttl_in_either_text_order() {
        for (extra, expected) in [("", 2), ("    ebgp-multihop 9\n", 9)] {
            for before in [true, false] {
                let (prior, later) = if before { (extra, "") } else { ("", extra) };
                let config = format!(
                    "router bgp 64500
  template peer-session DEFAULTS
    ebgp-multihop 5
  template peer-session REMOTE
    inherit peer-session DEFAULTS
    ebgp-multihop 2
  neighbor 192.0.2.2
    remote-as 64501
{prior}    inherit peer-session REMOTE
{later}    address-family ipv4 unicast
  neighbor 192.0.2.3
    remote-as 64501
    inherit peer-session DEFAULTS
    address-family ipv4 unicast
"
                );
                let (d, read) = lowered_from(&config);
                assert!(d.gaps.is_empty(), "{config} {:?}", d.gaps);
                let p = &d.processes[0];
                for (peer, ttl) in [("192.0.2.2", expected), ("192.0.2.3", 5)] {
                    let n = &p.neighbors[&peer.parse::<IpAddr>().unwrap()];
                    assert_eq!(n.ebgp_multihop, Some(ttl), "{config}");
                    let line = config
                        .lines()
                        .position(|l| l.trim() == format!("ebgp-multihop {ttl}"))
                        .unwrap() as u32
                        + 1;
                    assert!(read.contains(&line));
                    assert!(n.spans.contains(&span("n1/config".into(), (line, line))));
                }
            }
        }
    }

    #[test]
    fn hop_limit_gaps_keep_the_command_source_and_possible_families() {
        let both = BTreeSet::from(UNICAST);
        for (af, families) in [
            ("ipv4 unicast", BTreeSet::from([Family::Ipv4Unicast])),
            ("ipv6 unicast", BTreeSet::from([Family::Ipv6Unicast])),
            (
                "ipv6 unicast\n      address-family ipv4 unicast",
                both.clone(),
            ),
            ("l2vpn evpn", both.clone()),
        ] {
            for (inherited, duplicate, command) in [
                (true, false, "ttl-security hops 1"),
                (true, false, "ebgp-multihop 5"),
                (true, false, "ebgp-multihop invalid"),
                (false, true, "ebgp-multihop 7"),
                (false, false, "no ttl-security hops 1"),
                (false, false, "no ebgp-multihop 5"),
            ] {
                let (template, option) = if inherited {
                    (
                        format!("  template peer-session ISP\n    {command}\n"),
                        "inherit peer-session ISP",
                    )
                } else {
                    (String::new(), command)
                };
                let first = if duplicate {
                    "      ebgp-multihop 5\n"
                } else {
                    ""
                };
                let config = format!(
                    "router bgp 64500
{template}  vrf RED
    neighbor 192.0.2.2
      remote-as 64501
{first}      {option}
      address-family {af}
  vrf BLUE
    router-id 192.0.2.22
"
                );
                let line = config.lines().position(|s| s.trim() == command).unwrap() as u32 + 1;
                let (d, read) = lowered_from(&config);
                if command == "ebgp-multihop 5" {
                    assert!(d.gaps.is_empty(), "{config} {:?}", d.gaps);
                    assert!(read.contains(&line));
                    let p = d.processes.iter().find(|p| p.vrf == "RED").unwrap();
                    let n = &p.neighbors[&"192.0.2.2".parse::<IpAddr>().unwrap()];
                    assert_eq!(n.ebgp_multihop, Some(5));
                    assert_eq!(
                        crate::bgp_config::transport_families(p, n)
                            .iter()
                            .copied()
                            .collect::<BTreeSet<_>>(),
                        families
                    );
                    continue;
                }
                assert_eq!(d.gaps.len(), 1, "{config} {:?}", d.gaps);
                let gap = &d.gaps[0];
                assert_eq!(gap.vrf, "RED");
                assert_eq!(gap.families, families, "{config} {gap:?}");
                assert_eq!(gap.text, command);
                assert_eq!(gap.spans, [span("n1/config".into(), (line, line))]);
                assert!(!read.contains(&line));
                if duplicate {
                    assert!(read.contains(&(line - 1)));
                }
            }
        }
        let (unresolved, _) = lowered_from(
            "router bgp 64500
  neighbor 192.0.2.2
    inherit peer-session ABSENT
    ttl-security hops 1
    address-family ipv6 unicast
",
        );
        let gap = unresolved
            .gaps
            .iter()
            .find(|g| g.text == "ttl-security hops 1")
            .unwrap();
        assert_eq!(gap.families, both);
        assert_eq!(gap.spans, [span("n1/config".into(), (4, 4))]);
    }

    #[test]
    fn negotiated_capability_additional_paths_keeps_only_the_affected_family_open() {
        for (af, f) in [("ipv4", Family::Ipv4Unicast), ("ipv6", Family::Ipv6Unicast)] {
            for inherited in [false, true] {
                let (template, option, line) = if inherited {
                    (
                        "  template peer-policy ADD\n    capability additional-paths receive\n",
                        "inherit peer-policy ADD 10",
                        3,
                    )
                } else {
                    ("", "capability additional-paths receive", 6)
                };
                let config = format!(
                    "router bgp 64500
{template}  vrf RED
    neighbor 192.0.2.2
      remote-as 64501
      address-family {af} unicast
        {option}
  vrf BLUE
    router-id 192.0.2.22
"
                );
                let (d, read) = lowered_from(&config);
                assert_eq!(d.gaps.len(), 1, "{config} {:?}", d.gaps);
                let gap = &d.gaps[0];
                assert_eq!(gap.vrf, "RED");
                assert_eq!(gap.families, BTreeSet::from([f]));
                assert_eq!(gap.text, "capability additional-paths receive");
                assert_eq!(gap.spans, [span("n1/config".into(), (line, line))]);
                assert!(!read.contains(&line));
            }
        }
    }
}
