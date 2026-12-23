//! The BGP processes of the config of a device for the BGP calculation, in
//! the form of `rsim_routing::bgp`, and the gaps of the config: the lines
//! and the neighbours that the calculation does not evaluate.
//!
//! A neighbour is lowered with the settings of its unicast and EVPN address
//! families. A neighbour whose families have different settings, an
//! unknown AS, an inheritance gap, an unresolved listen range and a neighbour named by
//! its interface are gaps.

use crate::source::SourceFile;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::SourceSpan;
use rsim_routing::bgp::{Asn, BgpProcess, Family, LocalAs, Neighbor, NextHopSelf, RemovePrivateAs};

use crate::bgp_peers::{BgpConfig, Neighbour, RemoteAs, parse_asn};
use crate::links::{AddressValue, AsnValue, BgpPeer, BgpPeerFact, PeerSource};

/// An explicit BGP peer path limit must be positive. The upper bound
/// depends on the platform, release and address family.
pub(crate) fn maximum_paths_count(value: &str) -> Option<u32> {
    value.parse().ok().filter(|&n| n != 0)
}

/// The unicast families.
pub const UNICAST: [Family; 2] = [Family::Ipv4Unicast, Family::Ipv6Unicast];

/// A session's transport matters to its advertised families, independently
/// of the peer address. EVPN and unresolved activation can reach either family.
pub(crate) fn transport_families(p: &BgpProcess, n: &Neighbor) -> &'static [Family] {
    if let Some(active) = p.families(n)
        && active.len() == 1
    {
        match active.first() {
            Some(Family::Ipv4Unicast) => return &[Family::Ipv4Unicast],
            Some(Family::Ipv6Unicast) => return &[Family::Ipv6Unicast],
            _ => {}
        }
    }
    &UNICAST
}

/// The families of the calculation: the unicast families and the EVPN IP
/// prefix routes of the `l2vpn evpn` family.
pub const FAMILIES: [Family; 3] = [
    Family::Ipv4Unicast,
    Family::Ipv6Unicast,
    Family::EvpnIpPrefix,
];

/// The start of the reason of a gap.
pub const GAP: &str = "bgp gap";

/// A line or a neighbour of the BGP config that the calculation does not
/// evaluate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Gap {
    pub vrf: String,
    /// The unicast families that the gap can reach.
    pub families: BTreeSet<Family>,
    /// The line through the mask of the vendor, or the neighbour with the
    /// reason.
    pub text: String,
    pub spans: Vec<SourceSpan>,
}

/// The BGP config of one device for the calculation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceBgp {
    /// The process of each VRF with a known AS.
    pub processes: Vec<BgpProcess>,
    pub gaps: Vec<Gap>,
}

impl DeviceBgp {
    /// Adds a gap of `vrf` for `families`.
    pub fn gap(
        &mut self,
        vrf: &str,
        families: &[Family],
        text: impl Into<String>,
        spans: Vec<SourceSpan>,
    ) {
        self.gaps.push(Gap {
            vrf: vrf.to_string(),
            families: families.iter().copied().collect(),
            text: text.into(),
            spans,
        });
    }

    /// RFC 4364 section 4.3. VPN NLRI can reach a unicast RIB through
    /// its import targets. Keep the source diagnostic even on a PE with
    /// no importing VRF, but do not invalidate global unicast.
    pub fn scope_vpn_gaps(&mut self) {
        let mut imports = Vec::new();
        for gap in &mut self.gaps {
            if gap.vrf != "default" {
                continue;
            }
            let mut words = gap.text.split_whitespace();
            let family = match (words.next(), words.next()) {
                (Some("address-family"), Some("vpnv4")) => Family::Ipv4Unicast,
                (Some("address-family"), Some("vpnv6")) => Family::Ipv6Unicast,
                _ => continue,
            };
            gap.families.clear();
            for p in &self.processes {
                if !p.targets.import.is_empty() {
                    imports.push(Gap {
                        vrf: p.vrf.clone(),
                        families: BTreeSet::from([family]),
                        ..gap.clone()
                    });
                }
            }
        }
        self.gaps.extend(imports);
    }
}

/// A summary identifies the peer. It cannot replace a missing AS rule or
/// resolve a conflict between the configured and observed AS.
fn dynamic_error(f: &BgpPeerFact) -> Option<&str> {
    let AsnValue::Known(allowed) = &f.peer_asn.value else {
        return Some("remote AS not resolved");
    };
    for asn in f.sessions.iter().filter_map(|row| row.peer_asn.as_deref()) {
        if !parse_asn(asn).is_some_and(|a| allowed.contains(&a)) {
            return Some("remote AS disagrees with summary");
        }
    }
    match &f.source_address {
        AddressValue::Unknown(why) => Some(why),
        AddressValue::Known(_) => None,
    }
}

/// Expand only the addresses selected by the inventory join. Keep the
/// original stanza lines so vendor readers can apply the group's policies.
pub(crate) fn routing_peers(
    cfg: &BgpConfig,
    base: &DeviceBgp,
    facts: &[BgpPeerFact],
) -> (BgpConfig, Vec<Gap>) {
    use crate::bgp::{IPV4_UNICAST, Outcome};
    let mut neighbours = Vec::new();
    let mut gaps = Vec::new();
    for n in &cfg.neighbours {
        let BgpPeer::Range(range) = n.peer else {
            neighbours.push(n.clone());
            continue;
        };
        let Some(listener) = facts.iter().find(|f| f.vrf == n.vrf && f.peer == n.peer) else {
            neighbours.push(n.clone());
            continue;
        };
        let mut families = listener.families.clone();
        if !n.resolved.settings.families.contains_key(IPV4_UNICAST)
            && let Some(p) = base.processes.iter().find(|p| p.vrf == n.vrf)
            && p.options
                .default_ipv4_unicast
                .or_else(|| p.profile()?.default_ipv4_unicast)
                == Some(true)
        {
            families.insert(IPV4_UNICAST.into());
        }
        let mut gap = |why: &str, f: &BgpPeerFact, names: &BTreeSet<String>| {
            let scope = names
                .iter()
                .map(|name| unicast_of(name))
                .collect::<Option<BTreeSet<_>>>();
            let mut spans = listener.spans.clone();
            spans.extend(f.sessions.iter().map(|row| row.span.clone()));
            gaps.push(Gap {
                vrf: n.vrf.clone(),
                families: scope
                    .filter(|s| !s.is_empty() && listener.open_families().is_none())
                    .unwrap_or_else(|| UNICAST.into_iter().collect()),
                text: format!("listen range {range}: {why}"),
                spans,
            });
        };
        if let Some(why) = listener.open_families() {
            gap(why, listener, &families);
        } else if !matches!(
            listener.section.outcome,
            Outcome::Complete | Outcome::CompleteEmpty
        ) || families.is_empty()
        {
            gap("incomplete session summary", listener, &families);
        } else {
            let missing: BTreeSet<_> = families
                .iter()
                .filter(|af| !listener.section.scope.covers(&n.vrf, af))
                .cloned()
                .collect();
            if !missing.is_empty() {
                gap("family absent from session summary", listener, &missing);
            }
        }
        for f in facts.iter().filter(|f| f.vrf == n.vrf) {
            match (&f.source, &f.peer) {
                (PeerSource::Observed, BgpPeer::Address(a)) if range.contains(*a) => {
                    gap(
                        &format!("peer {a} has no unique resolved range"),
                        f,
                        &families,
                    );
                }
                (PeerSource::Dynamic(p), BgpPeer::Address(a)) if *p == range => {
                    if let Some(why) = dynamic_error(f) {
                        gap(&format!("peer {a}: {why}"), f, &families);
                        continue;
                    }
                    // A summary can cover the VRF but list only other peers
                    // in one of the configured families.
                    for af in &families {
                        if listener.section.scope.covers(&n.vrf, af)
                            && !f.sessions.iter().any(|row| match &row.family {
                                Some(family) => family == af,
                                None => families.len() == 1,
                            })
                        {
                            gap(
                                &format!("peer {a} has no {af} session row"),
                                f,
                                &BTreeSet::from([af.clone()]),
                            );
                        }
                    }
                    neighbours.push(Neighbour {
                        peer: f.peer.clone(),
                        ..n.clone()
                    });
                }
                _ => {}
            }
        }
    }
    (
        BgpConfig {
            processes: cfg.processes.clone(),
            neighbours,
        },
        gaps,
    )
}

/// Adds a gap of both unicast families with the reason
/// [`crate::collected::ROUTES_NOT_READ`] for each VRF of a process of `bgp`
/// and of the route rows of `col` with an unread route row.
pub fn unread_route_gaps(bgp: &mut DeviceBgp, col: &crate::collected::Collected) {
    let mut gated = col.unread_route_vrfs();
    for p in &bgp.processes {
        let spans = col.unread_routes_of(&p.vrf);
        if !spans.is_empty() {
            gated.insert(p.vrf.clone(), spans);
        }
    }
    for (vrf, spans) in gated {
        bgp.gap(
            &vrf,
            &[Family::Ipv4Unicast, Family::Ipv6Unicast],
            crate::collected::ROUTES_NOT_READ,
            spans,
        );
    }
}

/// The family of the name of a family of the session sections, for
/// example `ipv4-unicast`. `None` for a family other than IPv4 and IPv6
/// unicast.
pub fn unicast_of(name: &str) -> Option<Family> {
    match name {
        "ipv4-unicast" => Some(Family::Ipv4Unicast),
        "ipv6-unicast" => Some(Family::Ipv6Unicast),
        _ => None,
    }
}

/// True if the words after `address-family` name a family whose routes
/// reach a unicast route table and that the readers do not lower: VPNv4,
/// VPNv6 and labeled unicast.
pub fn unread_route_family(words: &[&str]) -> bool {
    matches!(
        words,
        ["vpnv4" | "vpnv6", ..] | ["ipv4" | "ipv6", "labeled-unicast", ..]
    )
}

/// The unicast family of the words after `address-family`, for example
/// `ipv4 unicast`.
pub fn unicast_words(words: &[&str]) -> Option<Family> {
    crate::bgp_peers::family(words).and_then(|f| unicast_of(&f))
}

/// The family of the name of a family of the session sections: a unicast
/// family, or the EVPN IP prefix routes for `l2vpn-evpn`.
pub fn family_of(name: &str) -> Option<Family> {
    match name {
        "l2vpn-evpn" => Some(Family::EvpnIpPrefix),
        _ => unicast_of(name),
    }
}

/// The family of the calculation of the words after `address-family`, for
/// example `l2vpn evpn`.
pub fn family_words(words: &[&str]) -> Option<Family> {
    crate::bgp_peers::family(words).and_then(|f| family_of(&f))
}

/// The settings of a neighbour in one address family. Each is `None` when
/// no line of the neighbour or of its sources states it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AfSettings {
    pub import: Option<String>,
    pub export: Option<String>,
    pub rr_client: Option<bool>,
    pub next_hop_self: Option<NextHopSelf>,
    pub send_community: Option<bool>,
    pub send_community_extended: Option<bool>,
    pub remove_private_as: Option<RemovePrivateAs>,
    /// NX-OS `next-hop-third-party`, `Some(false)` for `no
    /// next-hop-third-party`.
    pub third_party_next_hop: Option<bool>,
    /// IOS-XR `next-hop-unchanged`, `Some(false)` for `next-hop-unchanged
    /// inheritance-disable`.
    pub next_hop_unchanged: Option<bool>,
}

impl AfSettings {
    /// Takes each setting of `other` that this one does not state.
    pub fn fill(&mut self, other: &AfSettings) {
        fn f<T: Clone>(own: &mut Option<T>, o: &Option<T>) {
            if own.is_none() {
                own.clone_from(o);
            }
        }
        f(&mut self.import, &other.import);
        f(&mut self.export, &other.export);
        f(&mut self.rr_client, &other.rr_client);
        f(&mut self.next_hop_self, &other.next_hop_self);
        f(&mut self.send_community, &other.send_community);
        f(
            &mut self.send_community_extended,
            &other.send_community_extended,
        );
        f(&mut self.remove_private_as, &other.remove_private_as);
        f(&mut self.third_party_next_hop, &other.third_party_next_hop);
        f(&mut self.next_hop_unchanged, &other.next_hop_unchanged);
    }
}

/// The span of the lines `lines` of `file`.
pub fn span(file: SourceFile<'_>, lines: (u32, u32)) -> SourceSpan {
    file.span(lines.0, lines.1.max(lines.0))
}

/// The neighbour of a process from the config after the inheritance and the
/// settings of each family of [`FAMILIES`] that it activates. `asn` is the AS of
/// the process. The communities are sent only when a line states it. Gives
/// the reason when the neighbour is not lowered.
pub fn neighbor(
    n: &Neighbour,
    asn: u32,
    af: &BTreeMap<Family, AfSettings>,
    file: SourceFile<'_>,
) -> Result<Neighbor, String> {
    let address: IpAddr = match &n.peer {
        BgpPeer::Address(a) => *a,
        BgpPeer::Range(p) => return Err(format!("listen range {p}")),
        BgpPeer::Interface(i) => return Err(format!("neighbor {i} named by its interface")),
    };
    if let Some(g) = n.resolved.gaps.first() {
        return Err(format!("neighbor {address}: {g}"));
    }
    let s = &n.resolved.settings;
    let remote = match s.remote_as.as_ref().map(|r| &r.value) {
        Some(RemoteAs::Asn(a)) => Asn(*a),
        Some(RemoteAs::Internal) => Asn(asn),
        Some(RemoteAs::External) => {
            return Err(format!("neighbor {address}: remote-as external"));
        }
        Some(RemoteAs::Auto) => return Err(format!("neighbor {address}: remote-as auto")),
        Some(RemoteAs::RouteMap(m)) => {
            return Err(format!("neighbor {address}: remote-as route-map {m}"));
        }
        Some(RemoteAs::Unreadable(t)) => {
            return Err(format!("neighbor {address}: remote-as {t} not read"));
        }
        None => return Err(format!("neighbor {address}: no remote-as")),
    };
    let mut out = Neighbor::new(address, remote);
    if let Some(l) = &s.local_as {
        let Some(a) = l.value.asn else {
            return Err(format!(
                "neighbor {address}: local-as {} not read",
                l.value.text
            ));
        };
        out.local_as = Some(LocalAs {
            asn: Asn(a),
            no_prepend: l.value.no_prepend,
            replace_as: l.value.replace_as,
            dual_as: l.value.dual_as,
        });
    }
    out.shutdown = s.shutdown.as_ref().is_some_and(|x| x.value);
    for (name, v) in &s.families {
        if let Some(f) = family_of(name) {
            if v.value {
                out.activated.insert(f);
            } else {
                out.deactivated.insert(f);
            }
        }
    }
    if af.values().any(|a| a.rr_client.is_some()) {
        out.reflector_families = Some(
            af.iter()
                .filter_map(|(f, a)| (a.rr_client == Some(true)).then_some(f.session()))
                .collect(),
        );
    }
    let mut chosen: Option<&AfSettings> = None;
    for f in &out.activated {
        let a = af.get(f);
        match (chosen, a) {
            (None, Some(a)) => chosen = Some(a),
            (Some(c), Some(a)) if c != a => {
                let mut same_family = c.clone();
                same_family.rr_client = a.rr_client;
                if same_family == *a {
                    continue;
                }
                return Err(format!(
                    "neighbor {address}: address families with different settings"
                ));
            }
            _ => {}
        }
    }
    if let Some(a) = chosen {
        out.import_policy.clone_from(&a.import);
        out.export_policy.clone_from(&a.export);
        out.route_reflector_client = a.rr_client.unwrap_or(false);
        out.next_hop_self = a.next_hop_self.unwrap_or_default();
        out.send_community = a.send_community.unwrap_or(false);
        out.send_community_extended = a.send_community_extended.unwrap_or(false);
        out.remove_private_as = a.remove_private_as.unwrap_or_default();
        out.third_party_next_hop = a.third_party_next_hop;
        out.next_hop_unchanged = a.next_hop_unchanged.unwrap_or(false);
    }
    let mut lines = vec![n.lines];
    lines.extend(n.resolved.lines.iter().copied());
    out.spans = lines.into_iter().map(|l| span(file, l)).collect();
    Ok(out)
}

/// The neighbour `n` of the process `p` as [`neighbor`] lowers it, with the
/// communities of the profile of `p` for its session kind where the
/// settings state no `send-community` line.
pub fn lowered(
    p: &BgpProcess,
    n: &Neighbour,
    asn: u32,
    af: &BTreeMap<Family, AfSettings>,
    file: SourceFile<'_>,
) -> Result<Neighbor, String> {
    let mut nb = neighbor(n, asn, af, file)?;
    let Some(profile) = p.profile() else {
        return Ok(nb);
    };
    let (standard, extended) = profile.send_community(p.session_kind(&nb));
    let a = nb.activated.iter().find_map(|f| af.get(f));
    if a.is_none_or(|a| a.send_community.is_none()) {
        nb.send_community = standard;
    }
    if a.is_none_or(|a| a.send_community_extended.is_none()) {
        nb.send_community_extended = extended;
    }
    Ok(nb)
}

/// True if the words of a BGP line of a process, a neighbour or an address
/// family start with a word of a line with no effect on the routes: the
/// description, the logging, the timers, the passwords, BFD, graceful
/// restart, soft reconfiguration, path MTU discovery and event history.
/// Connection modes constrain which end can initiate, and multi-session
/// changes the association of address families with transport sessions.
/// A capability can change the routes that reach the peer. The vendor
/// reader handles any exceptions with no effect on a steady state.
pub fn no_effect(words: &[&str]) -> bool {
    const FIRST: &[&str] = &[
        "description",
        "log-neighbor-changes",
        "timers",
        "password",
        "bfd",
        "graceful-restart",
        "graceful-restart-helper",
        "soft-reconfiguration",
        "event-history",
        "fast-external-fallover",
        "low-memory",
        "nsr",
        "advertise-pip",
        "dynamic-capability",
    ];
    match words {
        [] => true,
        ["bgp", "log", ..] | ["bgp", "log-neighbor-changes", ..] => true,
        ["bgp", "graceful-restart", ..] => true,
        ["transport", "path-mtu-discovery"] => true,
        ["no", rest @ ..] => no_effect(rest),
        [w, ..] => FIRST.contains(w),
    }
}

/// The unicast families of a gap of a line below the address family
/// `family` of a process, or of the process itself for `None`.
pub fn families_of(family: Option<Family>) -> Vec<Family> {
    match family {
        Some(f) => vec![f],
        None => UNICAST.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collected::{Collected, ROUTES_NOT_READ, UnreadRoute, row_span};

    #[test]
    fn each_vrf_with_an_unread_route_row_is_a_gap_of_both_unicast_families() {
        let span = row_span("r1", "routes", "b1", 0);
        let col = Collected {
            unread_routes: vec![UnreadRoute {
                vrf: Some("RED".into()),
                span: span.clone(),
            }],
            ..Collected::default()
        };
        let mut bgp = DeviceBgp::default();
        unread_route_gaps(&mut bgp, &col);
        assert_eq!(
            bgp.gaps,
            [Gap {
                vrf: "RED".into(),
                families: [Family::Ipv4Unicast, Family::Ipv6Unicast]
                    .into_iter()
                    .collect(),
                text: ROUTES_NOT_READ.into(),
                spans: vec![span],
            }]
        );
    }
}
