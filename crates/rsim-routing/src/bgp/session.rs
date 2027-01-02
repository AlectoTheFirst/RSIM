//! The sessions between processes and the transfer of a path over one
//! session: the export of the sender and the receipt of the receiver.
//!
//! The export of a best path `best` to the neighbour `n`:
//! - The path is not sent back to the peer that it came from.
//! - A path with NO_ADVERTISE is not sent. A path with NO_EXPORT is not
//!   sent to an eBGP peer. A path with NO_EXPORT_SUBCONFED is not sent to
//!   an eBGP or a confederation eBGP peer (RFC 1997).
//! - A path from an iBGP peer goes to an iBGP peer only when one of the 2
//!   peers is a route-reflector client. The reflected path gets the
//!   ORIGINATOR_ID of the iBGP peer that it came from, if it has none, and
//!   the cluster ID of the sender before its CLUSTER_LIST (RFC 4456 8).
//! - The weight is 0 on each session. To an eBGP or a confederation eBGP peer,
//!   the ORIGINATOR_ID and the CLUSTER_LIST are removed. To an iBGP or a
//!   confederation eBGP peer, a path with no local preference gets the default
//!   local preference of the sender.
//! - Under `EbgpMed::BeforePolicy`, a path to an eBGP peer that the sender
//!   does not originate and that is not leaked from another VRF loses its
//!   MED before the export policy.
//! - The export policy of the neighbour runs on this path with the local
//!   address of the session. Under `ReflectedSets::WithEnforce` with no
//!   `ibgp policy out enforce-modifications`, a reflected path that the
//!   export policy permits keeps its attributes and its next hop.
//! - To an eBGP peer, the local preference is removed after policy evaluation,
//!   under `EbgpMed::AfterPolicy` a path that the sender does not originate
//!   loses its MED unless the export policy sets a MED (RFC 4271 5.1.4), the
//!   private AS numbers are removed by the rule of `remove-private-as` before
//!   or after the export policy by the order of the profile, and with an order that is not known only when the 2 orders
//!   give the same result, the confederation segments are removed and the
//!   confederation ID, or else the AS of the sender, is prepended. The plain
//!   `remove-private-as` follows the rule of the profile. `all` removes each
//!   private AS, and `replace-as` replaces each private AS with the local
//!   AS. Both give `Unknown` for a path with a private AS and a private
//!   local AS. A `local-as` prepends the local AS,
//!   and the AS of the sender after it unless `replace-as` is set. The next
//!   hop becomes the local address of the session, except for a local EVPN
//!   IP prefix path, which keeps its tunnel end, for a next hop that the
//!   export policy sets or keeps with `unchanged`, for each next hop with
//!   `Neighbor::next_hop_unchanged`, and, with no `next-hop-self`, for a
//!   next hop in the connected prefix of the address of the peer under the
//!   rule `Neighbor::third_party_next_hop`, else `ThirdPartyNextHop` of the
//!   profile. Such a next hop under `ThirdPartyNextHop::NotKnown`, and a
//!   next hop with no `next-hop-self` and a `PeerSubnet` that is not known,
//!   give `Unknown`. A path with no next hop gets the local address.
//! - To a confederation eBGP peer, the member AS of the sender is prepended
//!   in an AS_CONFED_SEQUENCE (RFC 5065). The next hop becomes the local
//!   address of the session for a local path, a path with no next hop, a
//!   path that is leaked from another VRF, and with `next-hop-self` or
//!   `next-hop-self all`.
//! - To an iBGP peer, the next hop becomes the local address of the session
//!   for a local path, a path with no next hop, a path that is leaked from
//!   another VRF, with `next-hop-self all`, and with `next-hop-self` for a
//!   path that is not reflected. FRR keeps a redistributed gateway
//!   unless the neighbour or policy requests a next-hop change.
//! - A path that is leaked from another VRF goes to an iBGP or a
//!   confederation eBGP peer by the rule of the profile. With no known
//!   rule, the path is unknown.
//! - A next hop that a set action of the export policy sets is kept.
//! - Without `send_community` the standard and the large communities are
//!   removed. Without `send_community_extended` the extended communities
//!   are removed. The fields hold the effective settings of the platform.
//! - With `graceful_shutdown`, the path gets the GRACEFUL_SHUTDOWN community
//!   on the sessions of the send rule of the profile, and a send rule
//!   that is not known gives `Unknown`. The `GshutSendPreference` rule of
//!   the profile gives the local preference 0 to an iBGP or a
//!   confederation peer, or `Unknown`.
//! - Under `GshutReceive::LowestPreference` with no `no graceful-shutdown
//!   aware`, a path with the GRACEFUL_SHUTDOWN community to an iBGP or a
//!   confederation peer gives `Unknown`.
//! - The sent path has the sender as its peer, the IGP cost 0, no tag and no
//!   leak.
//!
//! The receipt of a path from the neighbour `n`:
//! - An eBGP path whose AS path holds the confederation ID (or the AS when
//!   not in a confederation) or the `local-as` of the receiver is rejected. A
//!   confederation eBGP path whose confederation segments hold the member AS
//!   of the receiver is rejected. An eBGP or a confederation eBGP path whose
//!   AS path is not read gives `Unknown` when the import policy permits it,
//!   unless the collected selection of the receiver marks a path from the
//!   neighbour.
//! - A path whose ORIGINATOR_ID is the router ID of the receiver, or whose
//!   CLUSTER_LIST holds the cluster ID of the receiver, is rejected.
//! - The path gets the peer of the session and the weight 0. An eBGP path
//!   loses its local preference and, with a `local-as` with no
//!   `no-prepend`, gets the local AS prepended.
//! - The import policy of the neighbour runs on this path.
//! - With `graceful_shutdown` of the neighbour, the path follows the
//!   `GshutNeighbor` rule of the profile. Then a path with the
//!   GRACEFUL_SHUTDOWN community follows the receive rule of the profile.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use super::policy::{
    Direction, PolicyBody, PolicyEffects, PolicyResult, SetAction, Statement,
    neighbor_policy_next_hop, policy_reads,
};
use super::process::{BgpProcess, Neighbor, NextHopSelf, PeerSubnet, PolicySet, RemovePrivateAs};
use super::profile::{
    BgpProfile, EbgpMed, GshutNeighbor, GshutReceive, GshutSend, GshutSendPreference, LeakedIbgp,
    PrivateRule, ReflectedSets, ThirdPartyNextHop,
};
use super::stage::{ObjectRef, RoutingStage};
use super::{
    AsPath, Asn, BgpPath, Community, Peer, Reason, RouteKey, SegmentKind, SessionKind, Unknown,
};

/// One end of a session: the process and the address of the neighbour in
/// the neighbours of that process.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionEnd {
    pub device: String,
    pub vrf: String,
    pub neighbor: IpAddr,
}

/// A session between 2 processes of the twin. The neighbour address of
/// one end is the local address of the other end.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Session {
    pub a: SessionEnd,
    pub b: SessionEnd,
}

/// The result of a transfer step on a path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(
    clippy::large_enum_variant,
    reason = "the path variant is the common value, and a box adds an allocation to each copy"
)]
pub enum Offer {
    /// The step does not send the path, rejects it or denies it.
    None,
    Path(BgpPath),
    Unknown(Unknown),
}

pub(crate) fn families_carry(
    process: &BgpProcess,
    n: &Neighbor,
    key: &RouteKey,
) -> Result<bool, Unknown> {
    let family = key.family.session();
    match process.families(n) {
        Some(f) => Ok(f.contains(&family)),
        // An unknown IPv4 default cannot revive an explicitly disabled
        // IPv6 or EVPN family.
        None if n.inactive_families.contains_key(&family)
            || (n.deactivated.contains(&family) && !n.activated.contains(&family)) =>
        {
            Ok(false)
        }
        None => Err(Unknown::new(
            Reason::AddressFamilyNotKnown,
            format!(
                "neighbor {} at {} {}",
                n.address, process.device, process.vrf
            ),
        )),
    }
}

fn policy_offer(r: PolicyResult) -> Offer {
    match r {
        PolicyResult::Permit(p) => Offer::Path(p),
        PolicyResult::Deny => Offer::None,
        PolicyResult::Unknown(u) => Offer::Unknown(u),
    }
}

/// A session can be definitively disabled even without vendor defaults.
fn missing_profile(process: &BgpProcess, neighbor: &Neighbor, key: &RouteKey) -> Offer {
    if neighbor.shutdown || matches!(families_carry(process, neighbor, key), Ok(false)) {
        return Offer::None;
    }
    Offer::Unknown(Unknown::new(Reason::NoBgpProfile, process.device.clone()))
}

/// The path that `sender` sends to its neighbour `neighbor` for the best
/// path `best` of `key`. `local_address` is the address of the sender on
/// the session.
pub fn export(
    sender: &BgpProcess,
    neighbor: &Neighbor,
    local_address: IpAddr,
    key: &RouteKey,
    best: &BgpPath,
) -> Offer {
    let Some(profile) = sender.profile() else {
        return missing_profile(sender, neighbor, key);
    };
    match export_with(sender, profile, neighbor, local_address, key, best) {
        // Even an unknown private-AS rewrite or leak rule cannot
        // produce an advertisement through an unconditional denial.
        Offer::Unknown(_)
            if super::policy::denies_all(sender, neighbor.export_policy.as_deref()) =>
        {
            Offer::None
        }
        other => other,
    }
}

/// Exclusions independent of the content of a possible advertisement.
pub(super) fn receive_unknown(
    receiver: &BgpProcess,
    neighbor: &Neighbor,
    key: &RouteKey,
    cause: Unknown,
    import_denied: bool,
) -> Offer {
    if neighbor.shutdown || import_denied {
        return Offer::None;
    }
    match families_carry(receiver, neighbor, key) {
        Ok(true) => Offer::Unknown(cause),
        Ok(false) => Offer::None,
        Err(err) => Offer::Unknown(err),
    }
}

/// [`export`] under the BGP defaults `profile`.
fn export_with(
    sender: &BgpProcess,
    profile: BgpProfile,
    neighbor: &Neighbor,
    local_address: IpAddr,
    key: &RouteKey,
    best: &BgpPath,
) -> Offer {
    export_checked(sender, profile, neighbor, local_address, key, best, |_| {
        false
    })
}

/// Only an observation of this particular update can prove that missing
/// communities did not suppress it. It cannot prove a policy result.
pub(super) fn export_checked(
    sender: &BgpProcess,
    profile: BgpProfile,
    neighbor: &Neighbor,
    local_address: IpAddr,
    key: &RouteKey,
    best: &BgpPath,
    observed: impl FnOnce(&BgpPath) -> bool,
) -> Offer {
    if neighbor.shutdown || best.peer.address == Some(neighbor.address) {
        return Offer::None;
    }
    match families_carry(sender, neighbor, key) {
        Ok(true) => {}
        Ok(false) => return Offer::None,
        Err(u) => return Offer::Unknown(u),
    }
    let out = sender.session_kind(neighbor);
    let has = |c: Community| best.communities.contains(&c);
    if has(Community::NO_ADVERTISE)
        || (has(Community::NO_EXPORT) && out == SessionKind::Ebgp)
        || (has(Community::NO_EXPORT_SUBCONFED)
            && matches!(out, SessionKind::Ebgp | SessionKind::ConfedEbgp))
    {
        return Offer::None;
    }
    if best.leaked.is_some() && matches!(out, SessionKind::Ibgp | SessionKind::ConfedEbgp) {
        let known = match profile.leaked_ibgp {
            LeakedIbgp::NextHopSelf => {
                out != SessionKind::Ibgp || neighbor.next_hop_self != NextHopSelf::On
            }
            LeakedIbgp::NotKnown => false,
        };
        if !known {
            return Offer::Unknown(Unknown::new(
                Reason::VendorRuleNotKnown,
                format!(
                    "advertisement of a leaked path to neighbor {} at {}",
                    neighbor.address, sender.device
                ),
            ));
        }
    }
    let reflect =
        out == SessionKind::Ibgp && best.peer.kind == SessionKind::Ibgp && best.leaked.is_none();
    if reflect {
        let from_client = best
            .peer
            .address
            .and_then(|a| sender.neighbors.get(&a))
            .is_some_and(|n| n.client_in(key.family));
        if !from_client && !neighbor.client_in(key.family) {
            return Offer::None;
        }
    }
    let local = matches!(best.peer.kind, SessionKind::Local(_));
    let mut p = best.clone();
    p.replace_weight(0);
    if out == SessionKind::Ebgp
        && profile.ebgp_med == EbgpMed::BeforePolicy
        && !local
        && best.leaked.is_none()
    {
        p.replace_med(None);
    }
    match out {
        SessionKind::Ebgp => {
            p.originator_id = None;
            p.cluster_list.clear();
        }
        SessionKind::ConfedEbgp => {
            p.originator_id = None;
            p.cluster_list.clear();
            if p.local_pref.is_none() && p.scalars().local_pref.resolved() {
                p.local_pref = Some(profile.default_local_pref(&sender.options));
            }
        }
        _ => {
            if p.local_pref.is_none() && p.scalars().local_pref.resolved() {
                p.local_pref = Some(profile.default_local_pref(&sender.options));
            }
        }
    }
    // The reflected path needs a known ORIGINATOR_ID and cluster ID.
    let mut id_unknown = None;
    if reflect {
        if p.originator_id.is_none() {
            p.originator_id = best.peer.router_id;
            if p.originator_id.is_none() {
                id_unknown = Some(format!(
                    "originator id of the path from {} at {}",
                    best.peer
                        .address
                        .map_or_else(|| "the device".to_string(), |a| a.to_string()),
                    sender.device
                ));
            }
        }
        match sender.cluster_id() {
            Some(c) => p.cluster_list.insert(0, c),
            None => id_unknown = Some(format!("cluster id of {}", sender.device)),
        }
    }
    let policy = |input: &BgpPath| {
        neighbor_policy_next_hop(
            sender,
            neighbor,
            Direction::Export,
            key,
            input,
            Some(&profile),
            Some(local_address),
        )
    };
    let local_as = neighbor
        .local_as
        .map_or(sender.confederation_id.unwrap_or(sender.asn), |l| l.asn);
    let strip = |path: &AsPath| {
        let stripped = match neighbor.remove_private_as {
            RemovePrivateAs::Off => Ok(path.clone()),
            RemovePrivateAs::Plain => {
                strip_private(path, profile.remove_private.rule, neighbor.remote_as)
            }
            RemovePrivateAs::All | RemovePrivateAs::ReplaceAs if !has_private(path) => {
                Ok(path.clone())
            }
            RemovePrivateAs::All | RemovePrivateAs::ReplaceAs if local_as.is_private() => {
                Err("a private local as")
            }
            RemovePrivateAs::All => Ok(replace_private(path, None)),
            RemovePrivateAs::ReplaceAs => Ok(replace_private(path, Some(local_as))),
        };
        stripped.map_err(|why| {
            Unknown::new(
                Reason::VendorRuleNotKnown,
                format!(
                    "remove-private-as of neighbor {} at {}: {why}",
                    neighbor.address, sender.device
                ),
            )
        })
    };
    let after = || -> Result<_, Unknown> {
        let (result, effects) = policy(&p);
        Ok(match result {
            PolicyResult::Permit(mut q) => {
                q.as_path = strip(&q.as_path)?;
                (PolicyResult::Permit(q), effects)
            }
            other => (other, effects),
        })
    };
    let before = || -> Result<_, Unknown> {
        let mut x = p.clone();
        x.as_path = strip(&x.as_path)?;
        Ok(policy(&x))
    };
    let ran = if out != SessionKind::Ebgp || neighbor.remove_private_as == RemovePrivateAs::Off {
        Ok(policy(&p))
    } else {
        let both = || match (before(), after()) {
            (Ok(x), Ok(y)) if x == y => Ok(x),
            (Err(u), _) | (_, Err(u)) => Err(u),
            _ => Err(Unknown::new(
                Reason::VendorRuleNotKnown,
                format!(
                    "order of remove-private-as and the export policy of neighbor {} at {}",
                    neighbor.address, sender.device
                ),
            )),
        };
        let matches_as_path = || {
            neighbor.export_policy.as_deref().is_some_and(|n| {
                super::policy::matches_as_path(&sender.policy, n)
                    || prepends_last_as(&sender.policy, n)
            })
        };
        match profile.remove_private.before_policy {
            Some(true)
                if !profile.remove_private.as_path_match_order_known && matches_as_path() =>
            {
                both()
            }
            Some(true) => before(),
            Some(false) => after(),
            // With no export policy, the 2 orders give the same path.
            None if neighbor.export_policy.is_none() => before(),
            None => both(),
        }
    };
    let (result, effects) = match ran {
        Ok(x) => x,
        Err(u) => return Offer::Unknown(u),
    };
    let (mut q, mut effects) = match result {
        PolicyResult::Permit(q) => (q, effects),
        PolicyResult::Deny => return Offer::None,
        PolicyResult::Unknown(u) => return Offer::Unknown(u),
    };
    if reflect && !best.reflection().resolved() {
        return Offer::Unknown(Unknown::new(
            Reason::PathAttributesNotCollected,
            format!(
                "reflection attributes of the path at {} to {}",
                sender.device, neighbor.address
            ),
        ));
    }
    if let Some(why) = id_unknown {
        return Offer::Unknown(Unknown::new(Reason::RouterIdNotKnown, why));
    }
    let apply_sets = match profile.reflected_sets {
        ReflectedSets::Applied => true,
        ReflectedSets::WithEnforce => sender.options.ibgp_policy_out_enforce_modifications,
        ReflectedSets::WithOutboundPolicy => sender.options.allow_reflected_policy,
    };
    if reflect && !apply_sets {
        q = p.clone();
        effects = PolicyEffects::default();
    }
    if out == SessionKind::Ebgp && neighbor.remove_private_as != RemovePrivateAs::Off {
        // Other unread ASes can change whether private ASes survive.
        q.as_path_subset = false;
    }
    match out {
        SessionKind::Ebgp => {
            q.replace_local_pref(None);
            if profile.ebgp_med == EbgpMed::AfterPolicy
                && !local
                && !effects.med_set
                && (q.med.is_some() || !q.scalars().med.resolved())
            {
                if best.leaked.is_some() && best.peer.address.is_none() {
                    return Offer::Unknown(Unknown::new(
                        Reason::VendorRuleNotKnown,
                        format!(
                            "med of a leaked local path to neighbor {} at {}",
                            neighbor.address, sender.device
                        ),
                    ));
                }
                q.replace_med(None);
            }
            let own = sender.confederation_id.unwrap_or(sender.asn);
            let path = q.as_path.without_confed();
            q.as_path = match neighbor.local_as {
                None => path.prepend(&[own]),
                Some(l) if l.replace_as => path.prepend(&[l.asn]),
                Some(l) => path.prepend(&[l.asn, own]),
            };
            let keep = effects.next_hop_set
                || neighbor.next_hop_unchanged
                || (local && key.family.is_evpn());
            match q.next_hop {
                Some(_) if keep => {}
                Some(_) if neighbor.next_hop_self != NextHopSelf::Off => {
                    q.next_hop = Some(local_address);
                }
                Some(h) if h != local_address => {
                    let shared = match neighbor.subnet {
                        PeerSubnet::Connected(s) => s.contains(h),
                        PeerSubnet::Unconnected => false,
                        PeerSubnet::NotKnown => {
                            return Offer::Unknown(Unknown::new(
                                Reason::PeerSubnetNotKnown,
                                format!(
                                    "subnet of neighbor {} at {} for the next hop {h}",
                                    neighbor.address, sender.device
                                ),
                            ));
                        }
                    };
                    let rule = match neighbor.third_party_next_hop {
                        Some(true) => ThirdPartyNextHop::Kept,
                        Some(false) => ThirdPartyNextHop::Replaced,
                        None => profile.third_party_next_hop,
                    };
                    match rule {
                        ThirdPartyNextHop::Kept if shared => {}
                        ThirdPartyNextHop::NotKnown if shared => {
                            return Offer::Unknown(Unknown::new(
                                Reason::VendorRuleNotKnown,
                                format!(
                                    "third-party next hop of the path to neighbor {} at {}",
                                    neighbor.address, sender.device
                                ),
                            ));
                        }
                        _ => q.next_hop = Some(local_address),
                    }
                }
                _ => q.next_hop = Some(local_address),
            }
        }
        SessionKind::ConfedEbgp => {
            q.as_path = q.as_path.prepend_confed(sender.asn);
            let self_hop = (local && !key.family.is_evpn())
                || best.leaked.is_some()
                || q.next_hop.is_none()
                || neighbor.next_hop_self != NextHopSelf::Off;
            if self_hop && !effects.next_hop_set {
                q.next_hop = Some(local_address);
            }
        }
        _ => {
            let keep_gateway = match best.peer.kind {
                SessionKind::Local(super::LocalOrigin::Redistribute) => {
                    profile.keep_redistributed_gateway()
                }
                SessionKind::Local(super::LocalOrigin::Network) => profile.keep_network_gateway(),
                _ => false,
            };
            let self_hop = (local && !key.family.is_evpn() && !keep_gateway)
                || best.leaked.is_some()
                || q.next_hop.is_none()
                || neighbor.next_hop_self == NextHopSelf::All
                || (neighbor.next_hop_self == NextHopSelf::On && !reflect);
            if self_hop && !effects.next_hop_set {
                q.next_hop = Some(local_address);
            }
        }
    }
    // A definite export denial above is independent of unread communities.
    // Even when communities are stripped on the wire, NO_ADVERTISE on
    // the selected path can prevent the advertisement (RFC 1997).
    if !best.communities_known && !observed(&q) {
        return Offer::Unknown(Unknown::new(
            Reason::PathAttributesNotCollected,
            format!(
                "communities of the path at {} to {}",
                sender.device, neighbor.address
            ),
        ));
    }
    q.export_witness = None;
    q.receipt = None;
    let mut evidence = q.community_evidence();
    if !neighbor.send_community {
        q.communities.clear();
        q.communities_known = true;
        q.large_communities.clear();
        evidence.large = super::AttributeEvidence::Known;
    }
    if !neighbor.send_community_extended {
        q.ext_communities.clear();
        evidence.extended = super::AttributeEvidence::Known;
    }
    q.set_community_evidence(evidence);
    if out != SessionKind::Ebgp
        && profile.gshut_receive == GshutReceive::LowestPreference
        && sender.options.graceful_shutdown_aware != Some(false)
        && best.communities.contains(&Community::GRACEFUL_SHUTDOWN)
    {
        return Offer::Unknown(Unknown::new(
            Reason::VendorRuleNotKnown,
            format!(
                "local preference of a graceful shutdown path to neighbor {} at {}",
                neighbor.address, sender.device
            ),
        ));
    }
    if neighbor.graceful_shutdown {
        let lowest = match (profile.gshut_send_preference, out) {
            (GshutSendPreference::IbgpLowest, SessionKind::Ebgp) => false,
            (GshutSendPreference::IbgpLowest, _) => true,
            (GshutSendPreference::EbgpUnchanged, SessionKind::Ebgp) => false,
            (GshutSendPreference::EbgpUnchanged, _) | (GshutSendPreference::NotKnown, _) => {
                return Offer::Unknown(Unknown::new(
                    Reason::VendorRuleNotKnown,
                    format!(
                        "preference of a path to neighbor {} in graceful shutdown at {}",
                        neighbor.address, sender.device
                    ),
                ));
            }
        };
        let send = match profile.gshut_send {
            GshutSend::WithSendCommunity => neighbor.send_community,
            GshutSend::EbgpWithSendCommunity => out == SessionKind::Ebgp && neighbor.send_community,
            GshutSend::NotEbgp => out != SessionKind::Ebgp,
            GshutSend::NotKnown if neighbor.send_community => true,
            GshutSend::NotKnown => {
                return Offer::Unknown(Unknown::new(
                    Reason::VendorRuleNotKnown,
                    format!(
                        "graceful shutdown community to neighbor {} at {} with no send-community",
                        neighbor.address, sender.device
                    ),
                ));
            }
        };
        if send {
            q.communities.insert(Community::GRACEFUL_SHUTDOWN);
        }
        if lowest {
            q.replace_local_pref(Some(0));
        }
    }
    q.peer_id_choices = None;
    q.peer = Peer {
        address: Some(local_address),
        router_id: sender.router_id,
        asn: sender.asn,
        kind: out,
    };
    q.set_reflection(if out == SessionKind::Ibgp {
        best.reflection()
    } else {
        Default::default()
    });
    q.igp_cost = 0;
    q.tag = None;
    q.tag_choices = None;
    q.redistributed_distance = None;
    q.tag_evidence = super::AttributeEvidence::Known;
    q.leaked = None;
    Offer::Path(q)
}

/// True if the policy `name` and each policy that it applies are defined
/// and hold no AS path set action, no unhandled set action and no
/// unhandled statement.
pub fn keeps_as_path(set: &PolicySet, name: &str) -> bool {
    as_path_dependencies(set, name, |_| {})
}

/// Visit the complete policy dependency chain used to justify an unchanged AS path.
pub fn as_path_dependencies(
    set: &PolicySet,
    name: &str,
    mut visit: impl FnMut(&super::RoutePolicy),
) -> bool {
    let changes = |a: &SetAction| {
        matches!(
            a,
            SetAction::AsPathPrepend(_)
                | SetAction::AsPathPrependLastAs(_)
                | SetAction::Unhandled(_)
        )
    };
    // A shared callee can be justified once. A back edge to a policy
    // still being examined is an unresolved transformation.
    let mut finished = BTreeSet::new();
    let mut active = BTreeSet::new();
    let mut names = vec![(name, false)];
    while let Some((n, leaving)) = names.pop() {
        if leaving {
            active.remove(n);
            finished.insert(n);
            continue;
        }
        if finished.contains(n) {
            continue;
        }
        if !active.insert(n) {
            return false;
        }
        names.push((n, true));
        let Some(policy) = set.policies.get(n) else {
            return false;
        };
        visit(policy);
        match &policy.body {
            PolicyBody::RouteMap(clauses) => {
                if clauses.iter().flat_map(|c| &c.sets).any(changes) {
                    return false;
                }
            }
            PolicyBody::Rpl(stmts) => {
                let mut stack: Vec<&Statement> = stmts.iter().collect();
                while let Some(st) = stack.pop() {
                    match st {
                        Statement::If {
                            branches,
                            otherwise,
                        } => {
                            for (_, body) in branches {
                                stack.extend(body);
                            }
                            stack.extend(otherwise);
                        }
                        Statement::Set(a) if changes(a) => return false,
                        Statement::Unhandled(_) => return false,
                        Statement::Apply(callee) => names.push((callee, false)),
                        Statement::Set(_) | Statement::Pass | Statement::Drop | Statement::Done => {
                        }
                    }
                }
            }
        }
    }
    true
}

/// True if the policy `name` of `set`, or a policy that it applies, has a
/// `set as-path prepend last-as` action.
fn prepends_last_as(set: &PolicySet, name: &str) -> bool {
    let mut seen = BTreeSet::new();
    let mut names = vec![name];
    while let Some(n) = names.pop() {
        if !seen.insert(n) {
            continue;
        }
        let Some(policy) = set.policies.get(n) else {
            continue;
        };
        match &policy.body {
            PolicyBody::RouteMap(clauses) => {
                if clauses
                    .iter()
                    .flat_map(|c| &c.sets)
                    .any(|a| matches!(a, SetAction::AsPathPrependLastAs(_)))
                {
                    return true;
                }
            }
            PolicyBody::Rpl(stmts) => {
                let mut stack: Vec<&Statement> = stmts.iter().collect();
                while let Some(st) = stack.pop() {
                    match st {
                        Statement::If {
                            branches,
                            otherwise,
                        } => {
                            for (_, body) in branches {
                                stack.extend(body);
                            }
                            stack.extend(otherwise);
                        }
                        Statement::Set(SetAction::AsPathPrependLastAs(_)) => return true,
                        Statement::Apply(callee) => names.push(callee),
                        Statement::Set(_)
                        | Statement::Pass
                        | Statement::Drop
                        | Statement::Done
                        | Statement::Unhandled(_) => {}
                    }
                }
            }
        }
    }
    false
}

/// The AS path `path` after the plain `remove-private-as` of the rule
/// `rule` toward the peer AS `peer`, on the AS numbers outside the
/// confederation segments. An empty segment is removed. Err with the reason
/// when the rule does not settle the path.
/// True if `path` has a private AS outside the confederation segments.
fn has_private(path: &AsPath) -> bool {
    path.without_confed()
        .segments
        .iter()
        .any(|s| s.asns.iter().any(|a| a.is_private()))
}

/// `path` with each private AS outside the confederation segments
/// replaced with `with`, or removed with `None`. An AS_SET holds each AS
/// once (RFC 4271 4.3).
fn replace_private(path: &AsPath, with: Option<Asn>) -> AsPath {
    let mut out = path.clone();
    for s in &mut out.segments {
        if matches!(s.kind, SegmentKind::Sequence | SegmentKind::Set) {
            s.asns = s
                .asns
                .iter()
                .filter_map(|&a| if a.is_private() { with } else { Some(a) })
                .collect();
        }
        if s.kind == SegmentKind::Set {
            let mut seen = BTreeSet::new();
            s.asns.retain(|a| seen.insert(*a));
        }
    }
    out.segments.retain(|s| !s.asns.is_empty());
    out
}

fn strip_private(path: &AsPath, rule: PrivateRule, peer: Asn) -> Result<AsPath, &'static str> {
    let outside: Vec<Asn> = path
        .without_confed()
        .segments
        .iter()
        .flat_map(|s| s.asns.iter().copied())
        .collect();
    if !outside.iter().any(|a| a.is_private()) {
        return Ok(path.clone());
    }
    let all_private = outside.iter().all(|a| a.is_private());
    let has_peer = outside.contains(&peer);
    let remove = |drop: &dyn Fn(Asn) -> bool| {
        let mut out = path.clone();
        for s in &mut out.segments {
            if matches!(s.kind, SegmentKind::Sequence | SegmentKind::Set) {
                s.asns.retain(|a| !drop(*a));
            }
        }
        out.segments.retain(|s| !s.asns.is_empty());
        out
    };
    match rule {
        PrivateRule::AllPrivateKeepPeer if all_private => Ok(remove(&|a| a != peer)),
        PrivateRule::AllPrivateKeepPeer => Ok(path.clone()),
        PrivateRule::AllPrivatePeerAbsent if all_private && !has_peer => Ok(remove(&|_| true)),
        PrivateRule::AllPrivatePeerAbsent => Ok(path.clone()),
        PrivateRule::EachPrivate if has_peer => Err("a path with the AS of the peer"),
        PrivateRule::EachPrivate => Ok(remove(&|a| a.is_private())),
        PrivateRule::AllPrivateElseNotKnown if all_private && !has_peer => Ok(remove(&|_| true)),
        PrivateRule::AllPrivateElseNotKnown if has_peer => Err("a path with the AS of the peer"),
        PrivateRule::AllPrivateElseNotKnown => Err("a path with public and private AS numbers"),
    }
}

/// The path that `receiver` accepts from its neighbour `neighbor` for the
/// sent path `sent` of `key`. `sender_router_id` is the router ID of the
/// sender, `None` when it is not known. An ORIGINATOR_ID or a CLUSTER_LIST
/// loop check that needs a router ID or a cluster ID of the receiver that
/// is not known gives `Unknown` for a path that the import policy permits.
pub fn receive(
    receiver: &BgpProcess,
    neighbor: &Neighbor,
    sender_router_id: Option<Ipv4Addr>,
    key: &RouteKey,
    sent: &BgpPath,
) -> Offer {
    receive_with_local(
        receiver,
        neighbor,
        neighbor.local_address,
        sender_router_id,
        key,
        sent,
        false,
    )
}

/// [`receive`] with the local address `local_address` of the session.
/// `accepted` is true when the collected selection of the receiver marks a
/// path from the neighbour. This can settle a missing external AS loop
/// check or the missing reflector loop check of a unique received seed.
/// A definite loop still excludes the path.
pub(crate) fn receive_with_local(
    receiver: &BgpProcess,
    neighbor: &Neighbor,
    local_address: Option<IpAddr>,
    sender_router_id: Option<Ipv4Addr>,
    key: &RouteKey,
    sent: &BgpPath,
    accepted: bool,
) -> Offer {
    let Some(profile) = receiver.profile() else {
        return missing_profile(receiver, neighbor, key);
    };
    if neighbor.shutdown {
        return Offer::None;
    }
    match families_carry(receiver, neighbor, key) {
        Ok(true) => {}
        Ok(false) => return Offer::None,
        Err(u) => return Offer::Unknown(u),
    }
    let kind = receiver.session_kind(neighbor);
    let path = &sent.as_path;
    let check_internal = kind == SessionKind::Ibgp && profile.check_ibgp_as_loop() && !accepted;
    let loop_unknown = !sent.as_path_known
        && !accepted
        && (matches!(kind, SessionKind::Ebgp | SessionKind::ConfedEbgp) || check_internal);
    let looped = match kind {
        _ if !sent.has_as_membership_evidence() => false,
        SessionKind::Ebgp => {
            let own = receiver.confederation_id.unwrap_or(receiver.asn);
            path.contains(own) || neighbor.local_as.is_some_and(|l| path.contains(l.asn))
        }
        SessionKind::ConfedEbgp => path.contains_confed(receiver.asn),
        SessionKind::Ibgp if check_internal => path.contains(receiver.asn),
        _ => false,
    };
    let mut id_unknown = None;
    let originator_loop = match (sent.originator_id, receiver.router_id) {
        (Some(o), Some(r)) => o == r,
        (Some(_), None) => {
            id_unknown = Some(format!("router id of {}", receiver.device));
            false
        }
        (None, _) => false,
    };
    let cluster_loop = match receiver.cluster_id() {
        Some(c) => sent.cluster_list.contains(&c),
        None if !sent.cluster_list.is_empty() => {
            id_unknown = Some(format!("cluster id of {}", receiver.device));
            false
        }
        None => false,
    };
    let reflection = sent.reflection();
    if looped
        || (originator_loop && reflection.originator_id.resolved())
        || (cluster_loop && reflection.cluster_list.resolved())
    {
        return Offer::None;
    }
    let mut p = sent.clone();
    p.receipt = None;
    p.replace_weight(0);
    p.igp_cost = 0;
    p.tag = None;
    p.tag_choices = None;
    p.redistributed_distance = None;
    p.tag_evidence = super::AttributeEvidence::Known;
    if kind == SessionKind::Ebgp {
        p.replace_local_pref(None);
        if let Some(l) = neighbor.local_as.filter(|l| !l.no_prepend) {
            p.as_path = p.as_path.prepend(&[l.asn]);
        }
    }
    if sent.peer.address != Some(neighbor.address) || sender_router_id.is_some() {
        p.peer_id_choices = None;
    }
    p.peer = Peer {
        address: Some(neighbor.address),
        router_id: sender_router_id,
        asn: neighbor.remote_as,
        kind,
    };
    p.set_reflection(sent.reflection());
    let (result, _) = neighbor_policy_next_hop(
        receiver,
        neighbor,
        Direction::Import,
        key,
        &p,
        Some(&profile),
        local_address.or(neighbor.local_address),
    );
    let offer = match policy_offer(result) {
        Offer::Path(path) => drained_receipt(profile, receiver, neighbor, kind, path),
        other => other,
    };
    let offer = match offer {
        Offer::Path(mut path) if path.communities.contains(&Community::GRACEFUL_SHUTDOWN) => {
            match profile.gshut_receive {
                GshutReceive::Ignore => Offer::Path(path),
                GshutReceive::EbgpLowest => {
                    if kind == SessionKind::Ebgp {
                        path.replace_local_pref(Some(0));
                    }
                    Offer::Path(path)
                }
                GshutReceive::LowestPreference => Offer::Path(path),
                GshutReceive::NotKnown => Offer::Unknown(Unknown::new(
                    Reason::VendorRuleNotKnown,
                    format!(
                        "graceful shutdown preference of the path from {} at {}",
                        neighbor.address, receiver.device
                    ),
                )),
            }
        }
        other => other,
    };
    match (offer, id_unknown) {
        (Offer::Path(_), _) if loop_unknown => Offer::Unknown(Unknown::new(
            Reason::PathAttributesNotCollected,
            format!(
                "as path of the path from {} at {}",
                neighbor.address, receiver.device
            ),
        )),
        (Offer::Path(_), _)
            if !accepted && kind == SessionKind::Ibgp && !sent.reflection().resolved() =>
        {
            Offer::Unknown(Unknown::new(
                Reason::PathAttributesNotCollected,
                format!(
                    "reflection attributes of the path from {} at {}",
                    neighbor.address, receiver.device
                ),
            ))
        }
        (Offer::Path(_), Some(why)) => Offer::Unknown(Unknown::new(Reason::RouterIdNotKnown, why)),
        (offer, _) => offer,
    }
}

/// The receipt rule of `graceful_shutdown` of `neighbor` on `path`, a path
/// of a session of `kind` at `receiver` after the import policy.
pub(crate) fn drained_receipt(
    profile: BgpProfile,
    receiver: &BgpProcess,
    neighbor: &Neighbor,
    kind: SessionKind,
    mut path: BgpPath,
) -> Offer {
    if !neighbor.graceful_shutdown {
        return Offer::Path(path);
    }
    match profile.gshut_neighbor {
        GshutNeighbor::EbgpTagged => {
            if kind == SessionKind::Ebgp {
                path.communities.insert(Community::GRACEFUL_SHUTDOWN);
                path.replace_local_pref(Some(0));
            }
            Offer::Path(path)
        }
        GshutNeighbor::NotKnown => Offer::Unknown(Unknown::new(
            Reason::VendorRuleNotKnown,
            format!(
                "path from neighbor {} in graceful shutdown at {}",
                neighbor.address, receiver.device
            ),
        )),
    }
}

/// The transfer stage of one direction of a session: the export of the end
/// `a` of `session` at `sender` and the receipt of the end `b` at
/// `receiver`.
pub struct SessionStage<'a> {
    pub sender: &'a BgpProcess,
    pub receiver: &'a BgpProcess,
    pub session: &'a Session,
}

impl SessionStage<'_> {
    fn end_reads(p: &BgpProcess, out: &mut BTreeSet<ObjectRef>) {
        out.insert(ObjectRef::Profile(p.platform));
        out.insert(ObjectRef::Process {
            device: p.device.clone(),
            vrf: p.vrf.clone(),
        });
    }
}

impl RoutingStage for SessionStage<'_> {
    /// The key and the best path of the sender.
    type Input = (RouteKey, BgpPath);
    /// The sent path and the accepted path.
    type Output = (Offer, Offer);

    fn name(&self) -> &'static str {
        "bgp session"
    }

    /// The profiles and the processes of both ends, each neighbour of the
    /// sender, the neighbour of the receiver, and the export and the import
    /// policy with the policies and the lists that they use.
    fn reads(&self) -> BTreeSet<ObjectRef> {
        let (s, r) = (self.sender, self.receiver);
        let mut out = BTreeSet::new();
        Self::end_reads(s, &mut out);
        Self::end_reads(r, &mut out);
        for a in s.neighbors.keys() {
            out.insert(ObjectRef::Neighbor {
                device: s.device.clone(),
                vrf: s.vrf.clone(),
                address: *a,
            });
        }
        out.insert(ObjectRef::Neighbor {
            device: r.device.clone(),
            vrf: r.vrf.clone(),
            address: self.session.b.neighbor,
        });
        if let Some(name) = s
            .neighbors
            .get(&self.session.a.neighbor)
            .and_then(|n| n.export_policy.as_ref())
        {
            policy_reads(&s.policy, name, &s.device, &s.vrf, &mut out);
        }
        if let Some(name) = r
            .neighbors
            .get(&self.session.b.neighbor)
            .and_then(|n| n.import_policy.as_ref())
        {
            policy_reads(&r.policy, name, &r.device, &r.vrf, &mut out);
        }
        out
    }

    /// A neighbour that a process does not hold sends or accepts nothing.
    fn run(&self, input: &(RouteKey, BgpPath)) -> (Offer, Offer) {
        let (key, best) = input;
        let (Some(ns), Some(nr)) = (
            self.sender.neighbors.get(&self.session.a.neighbor),
            self.receiver.neighbors.get(&self.session.b.neighbor),
        ) else {
            return (Offer::None, Offer::None);
        };
        let sent = export(self.sender, ns, self.session.b.neighbor, key, best);
        let accepted = match &sent {
            Offer::Path(p) => receive_with_local(
                self.receiver,
                nr,
                Some(self.session.a.neighbor),
                self.sender.router_id,
                key,
                p,
                false,
            ),
            Offer::Unknown(cause) => receive_unknown(
                self.receiver,
                nr,
                key,
                cause.clone(),
                super::policy::denies_all(self.receiver, nr.import_policy.as_deref()),
            ),
            Offer::None => Offer::None,
        };
        (sent, accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::Family;
    use crate::bgp::Leaked;
    use crate::bgp::lists::{AsPathLine, AsPathList};
    use crate::bgp::policy::{Clause, MatchTerm, MedSet, NextHopSet, RoutePolicy};
    use crate::bgp::profile::RemovePrivate;
    use crate::platform::Platform;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// r2 of AS 65002 on `platform` with the address 192.0.2.2, the eBGP
    /// neighbour 192.0.2.3 of AS 65003 on 192.0.2.0/24, the iBGP
    /// route-reflector clients 192.0.2.10 and 192.0.2.11, and the export
    /// policy `OUT` with the set actions `sets` to each neighbour.
    fn r2(platform: Platform, sets: Vec<SetAction>) -> BgpProcess {
        let mut p = BgpProcess::new(
            "r2",
            "default",
            Some(platform),
            Asn(65002),
            Ipv4Addr::new(192, 0, 2, 2),
        );
        let mut c = Clause::new(10, true);
        c.sets = sets;
        p.policy.policies.insert(
            "OUT".to_string(),
            RoutePolicy {
                name: "OUT".to_string(),
                body: PolicyBody::RouteMap(vec![c]),
                spans: Vec::new(),
            },
        );
        for (a, asn) in [
            ("192.0.2.3", 65003),
            ("192.0.2.10", 65002),
            ("192.0.2.11", 65002),
        ] {
            let mut n = Neighbor::new(ip(a), Asn(asn));
            n.activated = [Family::Ipv4Unicast].into();
            n.export_policy = Some("OUT".to_string());
            n.subnet = PeerSubnet::Connected("192.0.2.0/24".parse().unwrap());
            n.route_reflector_client = asn == 65002;
            p.neighbors.insert(ip(a), n);
        }
        p
    }

    fn learned(kind: SessionKind, from: &str, next_hop: &str, asns: &[u32]) -> BgpPath {
        BgpPath::new(
            Peer {
                address: Some(ip(from)),
                router_id: Some(Ipv4Addr::new(192, 0, 2, 99)),
                asn: Asn(asns.first().copied().unwrap_or(65002)),
                kind,
            },
            Some(ip(next_hop)),
            AsPath::sequence(asns),
        )
    }

    fn to(p: &BgpProcess, neighbor: &str, best: &BgpPath) -> Offer {
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        export(p, &p.neighbors[&ip(neighbor)], ip("192.0.2.2"), &key, best)
    }

    fn path_of(o: Offer) -> BgpPath {
        match o {
            Offer::Path(p) => p,
            other => panic!("{other:?}"),
        }
    }

    fn reason_of(o: &Offer) -> Reason {
        match o {
            Offer::Unknown(u) => u.reason,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn path_proof_distinguishes_shared_applies_from_recursion() {
        let mut set = PolicySet::default();
        for (name, calls) in [
            ("entry", vec!["a", "b"]),
            ("a", vec!["leaf"]),
            ("b", vec!["leaf"]),
            ("leaf", vec![]),
        ] {
            set.policies.insert(
                name.into(),
                RoutePolicy {
                    name: name.into(),
                    body: PolicyBody::Rpl(
                        calls
                            .into_iter()
                            .map(|n| Statement::Apply(n.into()))
                            .collect(),
                    ),
                    spans: vec![],
                },
            );
        }
        let mut visited = Vec::new();
        assert!(as_path_dependencies(&set, "entry", |p| visited.push(p.name.clone())));
        visited.sort();
        assert_eq!(visited, ["a", "b", "entry", "leaf"]);
        set.policies.get_mut("leaf").unwrap().body =
            PolicyBody::Rpl(vec![Statement::Apply("entry".into())]);
        assert!(!keeps_as_path(&set, "entry"));
    }

    #[test]
    fn a_policy_keeps_the_as_path_with_no_prepend_and_no_unhandled_construct() {
        let mut set = PolicySet::default();
        let map = |sets: Vec<SetAction>| {
            let mut c = Clause::new(10, true);
            c.sets = sets;
            PolicyBody::RouteMap(vec![c])
        };
        for (name, body) in [
            ("LP", map(vec![SetAction::LocalPref(200)])),
            ("PRE", map(vec![SetAction::AsPathPrepend(vec![Asn(65002)])])),
            ("ODD", map(vec![SetAction::Unhandled("set x".to_string())])),
            (
                "RPL",
                PolicyBody::Rpl(vec![Statement::Apply("LP".to_string()), Statement::Pass]),
            ),
            (
                "RPL-PRE",
                PolicyBody::Rpl(vec![Statement::Apply("PRE".to_string())]),
            ),
        ] {
            set.policies.insert(
                name.to_string(),
                RoutePolicy {
                    name: name.to_string(),
                    body,
                    spans: Vec::new(),
                },
            );
        }
        assert!(keeps_as_path(&set, "LP"));
        assert!(keeps_as_path(&set, "RPL"));
        for name in ["PRE", "ODD", "RPL-PRE", "MISSING"] {
            assert!(!keeps_as_path(&set, name), "{name}");
        }
    }

    #[test]
    fn an_ebgp_peer_on_the_subnet_of_the_next_hop_gets_the_third_party_next_hop() {
        let best = learned(SessionKind::Ebgp, "192.0.2.1", "192.0.2.1", &[65001]);
        for platform in [Platform::Iosxe, Platform::Nxos, Platform::FrrTraditional] {
            let sent = path_of(to(&r2(platform, Vec::new()), "192.0.2.3", &best));
            assert_eq!(sent.next_hop, Some(ip("192.0.2.1")), "{platform:?}");
        }
        let sent = to(&r2(Platform::Iosxr, Vec::new()), "192.0.2.3", &best);
        assert_eq!(reason_of(&sent), Reason::VendorRuleNotKnown);
        let far = learned(SessionKind::Ebgp, "198.51.100.1", "198.51.100.1", &[65001]);
        let sent = path_of(to(&r2(Platform::Nxos, Vec::new()), "192.0.2.3", &far));
        assert_eq!(sent.next_hop, Some(ip("192.0.2.2")));
        let mut p = r2(Platform::Iosxe, Vec::new());
        p.neighbors.get_mut(&ip("192.0.2.3")).unwrap().subnet = PeerSubnet::NotKnown;
        assert_eq!(
            reason_of(&to(&p, "192.0.2.3", &best)),
            Reason::PeerSubnetNotKnown
        );
        p.neighbors.get_mut(&ip("192.0.2.3")).unwrap().subnet = PeerSubnet::Unconnected;
        assert_eq!(
            path_of(to(&p, "192.0.2.3", &best)).next_hop,
            Some(ip("192.0.2.2"))
        );
    }

    #[test]
    fn the_next_hop_knobs_of_a_neighbour_decide_the_next_hop_to_an_ebgp_peer() {
        let best = learned(SessionKind::Ebgp, "192.0.2.1", "192.0.2.1", &[65001]);
        let far = learned(SessionKind::Ebgp, "198.51.100.1", "198.51.100.1", &[65001]);
        let with = |platform, set: &dyn Fn(&mut Neighbor)| {
            let mut p = r2(platform, Vec::new());
            set(p.neighbors.get_mut(&ip("192.0.2.3")).unwrap());
            p
        };
        let hop = |p: &BgpProcess, b: &BgpPath| path_of(to(p, "192.0.2.3", b)).next_hop;
        let third = with(Platform::Nxos, &|n| n.third_party_next_hop = Some(true));
        assert_eq!(hop(&third, &best), Some(ip("192.0.2.1")));
        assert_eq!(hop(&third, &far), Some(ip("192.0.2.2")));
        let own = with(Platform::Nxos, &|n| n.third_party_next_hop = Some(false));
        assert_eq!(hop(&own, &best), Some(ip("192.0.2.2")));
        let unchanged = with(Platform::Iosxr, &|n| n.next_hop_unchanged = true);
        assert_eq!(hop(&unchanged, &best), Some(ip("192.0.2.1")));
        assert_eq!(hop(&unchanged, &far), Some(ip("198.51.100.1")));
        for platform in [Platform::Iosxe, Platform::Nxos, Platform::FrrTraditional] {
            let p = with(platform, &|n| {
                n.next_hop_self = NextHopSelf::On;
                n.subnet = PeerSubnet::NotKnown;
            });
            assert_eq!(hop(&p, &best), Some(ip("192.0.2.2")), "{platform:?}");
        }
    }

    #[test]
    fn frr_removes_the_med_before_the_export_policy_and_cisco_after_it() {
        let mut best = learned(SessionKind::Ibgp, "192.0.2.10", "198.51.100.1", &[]);
        best.med = Some(50);
        best.as_path_known = false;
        let sent = |platform, sets: Vec<SetAction>, b: &BgpPath| {
            path_of(to(&r2(platform, sets), "192.0.2.3", b)).med
        };
        for platform in [Platform::Iosxe, Platform::FrrTraditional] {
            assert_eq!(sent(platform, Vec::new(), &best), None, "{platform:?}");
        }
        let add = vec![SetAction::Med(MedSet::Add(10))];
        assert_eq!(sent(Platform::FrrTraditional, add.clone(), &best), Some(10));
        assert_eq!(sent(Platform::Iosxe, add, &best), Some(60));
        let mut local = best.clone();
        local.peer = Peer {
            address: None,
            router_id: None,
            asn: Asn(65002),
            kind: SessionKind::Local(super::super::LocalOrigin::Network),
        };
        for platform in [Platform::Iosxe, Platform::FrrTraditional] {
            assert_eq!(sent(platform, Vec::new(), &local), Some(50), "{platform:?}");
        }
        let leak = Some(Box::new(Leaked {
            vrf: "RED".to_string(),
            evpn: false,
        }));
        let mut leaked = best.clone();
        leaked.leaked.clone_from(&leak);
        assert_eq!(
            sent(Platform::FrrTraditional, Vec::new(), &leaked),
            Some(50)
        );
        assert_eq!(sent(Platform::Iosxe, Vec::new(), &leaked), None);
        let mut leaked_local = leaked.clone();
        leaked_local.peer.address = None;
        leaked_local.peer.kind = SessionKind::Ibgp;
        assert_eq!(
            reason_of(&to(
                &r2(Platform::Iosxe, Vec::new()),
                "192.0.2.3",
                &leaked_local
            )),
            Reason::VendorRuleNotKnown
        );
    }

    #[test]
    fn reflected_preference_changes_the_winner_only_when_the_profile_allows_it() {
        crate::cases::check!(
            reflected_preference_changes_the_winner_only_when_the_profile_allows_it_case,
            frr_reflected_sets_require_explicit_permission,
        );
    }

    fn reflected_preference_changes_the_winner_only_when_the_profile_allows_it_case() {
        use crate::bgp::{Decision, LocalOrigin, decide};
        let path = learned(SessionKind::Ibgp, "192.0.2.10", "192.0.2.10", &[]);
        let mut other = learned(SessionKind::Ibgp, "192.0.2.12", "192.0.2.12", &[]);
        other.local_pref = Some(200);
        let mut local = path.clone();
        local.peer.address = None;
        local.peer.kind = SessionKind::Local(LocalOrigin::Network);
        for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
            for enabled in [false, true] {
                for (from, to_client) in
                    [(true, true), (false, true), (true, false), (false, false)]
                {
                    let mut rr = r2(platform, vec![SetAction::LocalPref(300)]);
                    rr.options.allow_reflected_policy = enabled;
                    rr.neighbors
                        .get_mut(&ip("192.0.2.10"))
                        .unwrap()
                        .route_reflector_client = from;
                    rr.neighbors
                        .get_mut(&ip("192.0.2.11"))
                        .unwrap()
                        .route_reflector_client = to_client;
                    assert_eq!(path_of(to(&rr, "192.0.2.11", &local)).local_pref, Some(300));
                    let sent = to(&rr, "192.0.2.11", &path);
                    if !from && !to_client {
                        assert_eq!(sent, Offer::None);
                        continue;
                    }
                    let reflected = path_of(sent);
                    assert_eq!(reflected.local_pref, Some(if enabled { 300 } else { 100 }));
                    for reverse in [false, true] {
                        let mut paths = [reflected.clone(), other.clone()];
                        if reverse {
                            paths.reverse();
                        }
                        let result = decide(&paths, &rr.options, rr.profile().as_ref());
                        assert!(
                            matches!(result,Decision::Best{best,..} if best==usize::from(enabled==reverse)),
                            "{result:?}"
                        );
                    }
                    rr.policy.policies.get_mut("OUT").unwrap().body =
                        PolicyBody::RouteMap(vec![Clause::new(10, false)]);
                    assert_eq!(to(&rr, "192.0.2.11", &path), Offer::None);
                }
            }
        }
    }
    fn frr_reflected_sets_require_explicit_permission() {
        let best = learned(SessionKind::Ibgp, "192.0.2.10", "192.0.2.10", &[]);
        for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
            let mut reflector = r2(platform, vec![SetAction::LocalPref(300)]);
            let sent = path_of(to(&reflector, "192.0.2.11", &best));
            assert_eq!(sent.local_pref, Some(100));
            reflector.options.allow_reflected_policy = true;
            assert_eq!(
                path_of(to(&reflector, "192.0.2.11", &best)).local_pref,
                Some(300)
            );
            reflector.options.allow_reflected_policy = false;
            reflector.policy.policies.get_mut("OUT").unwrap().body =
                PolicyBody::RouteMap(vec![Clause::new(10, false)]);
            assert_eq!(to(&reflector, "192.0.2.11", &best), Offer::None);
        }
    }

    #[test]
    fn an_iosxr_reflector_applies_the_set_actions_to_a_reflected_path_only_with_enforce_modifications()
     {
        let best = learned(SessionKind::Ibgp, "192.0.2.10", "192.0.2.10", &[]);
        let sets = vec![
            SetAction::LocalPref(200),
            SetAction::NextHop(NextHopSet::Address(ip("192.0.2.50"))),
        ];
        let p = r2(Platform::Iosxr, sets.clone());
        let sent = path_of(to(&p, "192.0.2.11", &best));
        assert_eq!(
            (sent.local_pref, sent.next_hop),
            (Some(100), Some(ip("192.0.2.10")))
        );
        let mut enforced = p.clone();
        enforced.options.ibgp_policy_out_enforce_modifications = true;
        let sent = path_of(to(&enforced, "192.0.2.11", &best));
        assert_eq!(
            (sent.local_pref, sent.next_hop),
            (Some(200), Some(ip("192.0.2.50")))
        );
        let iosxe = r2(Platform::Iosxe, sets);
        assert_eq!(
            path_of(to(&iosxe, "192.0.2.11", &best)).local_pref,
            Some(200)
        );
        let mut deny = r2(Platform::Iosxr, Vec::new());
        deny.policy.policies.insert(
            "OUT".to_string(),
            RoutePolicy {
                name: "OUT".to_string(),
                body: PolicyBody::RouteMap(vec![Clause::new(10, false)]),
                spans: Vec::new(),
            },
        );
        assert_eq!(to(&deny, "192.0.2.11", &best), Offer::None);
    }

    #[test]
    fn stripping_and_adding_communities_preserve_independent_evidence() {
        use crate::bgp::{CommunityEvidence, LargeCommunity};
        let rt = "65002:42".parse().unwrap();
        let mut p = r2(Platform::Nxos, vec![SetAction::RouteTargetAdd(vec![rt])]);
        let mut row = learned(SessionKind::Ebgp, "192.0.2.10", "192.0.2.10", &[64500]);
        row.set_community_evidence(CommunityEvidence::UNREAD);
        row.large_communities.insert(LargeCommunity(64500, 1, 2));
        for extended in [true, false] {
            for send in [true, false] {
                let n = p.neighbors.get_mut(&ip("192.0.2.3")).unwrap();
                n.send_community = send;
                n.send_community_extended = extended;
                let wire = path_of(to(&p, "192.0.2.3", &row));
                let evidence = wire.community_evidence();
                assert_eq!(wire.route_targets().any(|t| t == rt), extended);
                assert_eq!(evidence.extended.resolved(), !extended);
                assert_eq!(
                    wire.large_communities,
                    if send {
                        [LargeCommunity(64500, 1, 2)].into()
                    } else {
                        Default::default()
                    }
                );
                assert!(wire.communities.is_empty());
                assert_eq!(
                    wire.route_targets().collect::<Vec<_>>(),
                    if extended { vec![rt] } else { vec![] }
                );
                assert_eq!(evidence.large.resolved(), !send);
                assert!(wire.communities_known);
            }
        }
    }

    #[test]
    fn unread_reflector_fields_do_not_prove_a_loop_free_ibgp_receipt() {
        let mut p = r2(Platform::Iosxe, vec![]);
        let mut n = p.neighbors[&ip("192.0.2.10")].clone();
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let clean = learned(SessionKind::Ibgp, "192.0.2.10", "192.0.2.10", &[]);
        let receipt = |p: &BgpProcess, n: &Neighbor, path: &BgpPath| {
            receive(p, n, path.peer.router_id, &key, path)
        };
        assert!(matches!(receipt(&p, &n, &clean), Offer::Path(_)));
        let mut originator = clean.clone();
        originator.originator_id = p.router_id;
        let mut cluster = clean.clone();
        cluster.cluster_list.push(p.cluster_id().unwrap());
        // The same peer, AS path and next hop permit all three completions.
        // RFC 4456 section 8 rejects either kind of reflection loop.
        assert_eq!(receipt(&p, &n, &originator), Offer::None);
        assert_eq!(receipt(&p, &n, &cluster), Offer::None);
        let mut unread = clean;
        unread.attributes_collected = false;
        assert_eq!(
            reason_of(&receipt(&p, &n, &unread)),
            Reason::PathAttributesNotCollected
        );
        n.import_policy = Some("deny".into());
        p.policy.policies.insert(
            "deny".into(),
            RoutePolicy {
                name: "deny".into(),
                body: PolicyBody::RouteMap(vec![Clause::new(10, false)]),
                spans: vec![],
            },
        );
        assert_eq!(receipt(&p, &n, &unread), Offer::None);
    }

    #[test]
    fn unread_reflector_fields_preserve_independent_exclusions_and_wire_resets() {
        use crate::bgp::{AttributeEvidence, ReflectionEvidence};
        let p = r2(Platform::Iosxe, vec![]);
        let n = &p.neighbors[&ip("192.0.2.10")];
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        for field in [true, false] {
            let mut row = learned(SessionKind::Ibgp, "192.0.2.10", "192.0.2.10", &[]);
            let mut evidence = ReflectionEvidence::default();
            if field {
                evidence.originator_id = AttributeEvidence::Unread;
            } else {
                evidence.cluster_list = AttributeEvidence::Unread;
            }
            row.set_reflection(evidence);
            assert_eq!(
                reason_of(&to(&p, "192.0.2.11", &row)),
                Reason::PathAttributesNotCollected
            );
            assert_eq!(to(&p, "192.0.2.10", &row), Offer::None);
            let external = path_of(to(&p, "192.0.2.3", &row));
            assert_eq!(external.reflection(), ReflectionEvidence::default());
            assert_eq!(external.originator_id, None);
            assert!(external.cluster_list.is_empty());
            if field {
                row.cluster_list.push(p.cluster_id().unwrap());
            } else {
                row.originator_id = p.router_id;
            }
            assert_eq!(receive(&p, n, row.peer.router_id, &key, &row), Offer::None);
        }
    }

    #[test]
    fn a_path_with_an_unread_as_path_has_an_unknown_loop_check_and_as_path_match() {
        let mut p = r2(Platform::Iosxe, Vec::new());
        let n = p.neighbors[&ip("192.0.2.3")].clone();
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let mut sent = learned(SessionKind::Ebgp, "192.0.2.3", "192.0.2.3", &[]);
        sent.as_path_known = false;
        let got = receive(&p, &n, None, &key, &sent);
        assert_eq!(reason_of(&got), Reason::PathAttributesNotCollected);
        let got = receive_with_local(&p, &n, None, None, &key, &sent, true);
        assert!(
            matches!(got, Offer::Path(ref q) if !q.as_path_known),
            "{got:?}"
        );
        sent.as_path_known = true;
        assert!(matches!(receive(&p, &n, None, &key, &sent), Offer::Path(_)));
        p.policy.as_path_lists.insert(
            "5".to_string(),
            AsPathList::new(vec![AsPathLine::regex(10, true, "_65001_")]),
        );
        let mut deny = Clause::new(10, false);
        deny.matches
            .push(MatchTerm::AsPathList(vec!["5".to_string()]));
        p.policy.policies.insert(
            "IN".to_string(),
            RoutePolicy {
                name: "IN".to_string(),
                body: PolicyBody::RouteMap(vec![deny, Clause::new(20, true)]),
                spans: Vec::new(),
            },
        );
        let mut ibgp = Neighbor::new(ip("192.0.2.10"), Asn(65002));
        ibgp.activated = [Family::Ipv4Unicast].into();
        ibgp.import_policy = Some("IN".to_string());
        p.neighbors.insert(ibgp.address, ibgp.clone());
        let mut row = learned(SessionKind::Ibgp, "192.0.2.10", "192.0.2.10", &[]);
        assert!(matches!(
            receive(&p, &ibgp, None, &key, &row),
            Offer::Path(_)
        ));
        row.as_path_known = false;
        assert_eq!(
            reason_of(&receive(&p, &ibgp, None, &key, &row)),
            Reason::PathAttributesNotCollected
        );

        // An unsupported expression remains unevaluable even after
        // collection supplies the full path.
        p.policy.as_path_lists.insert(
            "5".into(),
            AsPathList::new(vec![AsPathLine {
                seq: 10,
                permit: true,
                term: crate::bgp::AsPathTerm::Unhandled("unsupported".into()),
            }]),
        );
        for known in [false, true] {
            row.as_path_known = known;
            assert_eq!(
                reason_of(&receive(&p, &ibgp, None, &key, &row)),
                Reason::PolicyClauseNotEvaluated
            );
        }
    }

    /// r1 of AS 64496 with an eBGP neighbour 192.0.2.2 of AS 64511, the
    /// plain `remove-private-as` and an export policy with the set action
    /// `set`.
    fn sender(set: SetAction) -> (BgpProcess, Neighbor) {
        let mut p = BgpProcess::new(
            "r1",
            "default",
            Some(Platform::Iosxe),
            Asn(64496),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        let mut c = Clause::new(10, true);
        c.sets.push(set);
        p.policy.policies.insert(
            "OUT".to_string(),
            RoutePolicy {
                name: "OUT".to_string(),
                body: PolicyBody::RouteMap(vec![c]),
                spans: Vec::new(),
            },
        );
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let mut n = Neighbor::new(address, Asn(64511));
        n.activated = [Family::Ipv4Unicast].into();
        n.export_policy = Some("OUT".to_string());
        n.remove_private_as = RemovePrivateAs::Plain;
        n.subnet = PeerSubnet::Connected("192.0.2.0/30".parse().unwrap());
        p.neighbors.insert(address, n.clone());
        (p, n)
    }

    fn sent(set: SetAction, asns: &[u32]) -> Offer {
        let profile = BgpProfile {
            remove_private: RemovePrivate {
                rule: PrivateRule::AllPrivatePeerAbsent,
                before_policy: Some(true),
                as_path_match_order_known: false,
            },
            ..BgpProfile::of(Platform::Iosxe)
        };
        let (p, n) = sender(set);
        let hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let best = BgpPath::new(
            Peer {
                address: Some(hop),
                router_id: Some(Ipv4Addr::new(192, 0, 2, 9)),
                asn: Asn(64496),
                kind: SessionKind::Ibgp,
            },
            Some(hop),
            AsPath::sequence(asns),
        );
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        export_with(
            &p,
            profile,
            &n,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            &key,
            &best,
        )
    }

    fn as_path(o: &Offer) -> AsPath {
        match o {
            Offer::Path(p) => p.as_path.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_removal_before_the_policy_with_an_unknown_order_runs_both_orders_for_prepend_last_as() {
        // Before the policy, the removal empties the path, and prepend
        // last-as has no AS. After the policy, the removal empties the
        // prepended path. The 2 results differ.
        match sent(SetAction::AsPathPrependLastAs(1), &[65010]) {
            Offer::Unknown(u) => assert_eq!(u.reason, Reason::VendorRuleNotKnown, "{u:?}"),
            other => panic!("{other:?}"),
        }
        // The removal does not change a path with a public AS, so the 2
        // orders give the same path.
        assert_eq!(
            as_path(&sent(SetAction::AsPathPrependLastAs(1), &[65010, 64500])),
            AsPath::sequence(&[64496, 65010, 65010, 64500])
        );
        // A plain prepend runs the removal before the policy only.
        assert_eq!(
            as_path(&sent(SetAction::AsPathPrepend(vec![Asn(65020)]), &[65010])),
            AsPath::sequence(&[64496, 65020])
        );
    }
}
