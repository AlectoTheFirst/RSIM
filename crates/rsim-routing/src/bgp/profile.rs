//! The BGP defaults of each platform.
//!
//! The sources of the values:
//! - FRR `bgpd/bgp_vty.c` gives deterministic MED on for the datacenter
//!   profile only, and `ebgp-requires-policy` on for the traditional profile
//!   only.
//! - FRR `bgpd/bgpd.c` `bgp_create` sets the maximum paths to the build value
//!   `multipath_num`.
//! - The FRR user guide gives the decision order, and states that only the
//!   IPv4 unicast family is enabled by default.
//! - Cisco document 13753, "BGP Best Path Selection Algorithm", gives the
//!   decision order, the MED 0 of a path with no MED unless
//!   missing-as-worst is set, and the rank of a local path from `network` or
//!   `redistribute` above a local aggregate.
//! - The NX-OS command references give `med non-deterministic` and `med
//!   missing-as-worst` as disabled by default.
//! - The other values are not confirmed against a device. These are the
//!   deterministic MED default of IOS-XE and IOS-XR, missing-as-worst on
//!   IOS-XR and FRR, the local weight 32768, the rank of a local aggregate on
//!   NX-OS and IOS-XR, the IPv4 unicast activation of NX-OS and IOS-XR, and
//!   the route that a later match reads. The eBGP rule with no policy of the
//!   Cisco platforms, the result of an undefined neighbour policy and the
//!   maximum paths of the Cisco platforms come from HST `simul/platforms.py`
//!   and `simul/bestpath.py`.
//! - The MED rule of the paths with only confederation segments: the
//!   IOS and IOS-XE BGP command reference of `bgp bestpath med confed`
//!   states that with no such line the MED of the paths from confederation
//!   peers is not compared. The IOS-XR and NX-OS command references give
//!   the line as the one that turns the compare on. FRR `bgpd/bgp_route.c`
//!   `bgp_path_info_cmp` compares the MED of 2 paths with no AS outside the
//!   confederation segments (`internal_as_route`).
//! - The communities that a neighbour sends with no `send-community` line:
//!   the IOS and IOS-XE BGP command reference states that no community is
//!   sent. The IOS-XR BGP command reference states that the communities go
//!   to each iBGP peer and to an eBGP peer only with
//!   `send-community-ebgp` and `send-extended-community-ebgp`. FRR sends
//!   each community by default (`bgpd/bgp_vty.c`, the user guide "Default:
//!   enabled"). The Cisco Nexus 9000 Series NX-OS Unicast Routing
//!   Configuration Guide and the NX-OS BGP command reference of
//!   `send-community` state that NX-OS sends no standard and no extended
//!   community to an iBGP or an eBGP neighbour with no such line.
//! - The plain `remove-private-as`: FRR `bgpd/bgp_route.c`
//!   `bgp_peer_remove_private_as` acts when each AS is private and keeps
//!   the AS of the peer, after the outbound route map. The Cisco Nexus 9000
//!   Series NX-OS Unicast Routing Configuration Guide, Release 10.2(x),
//!   "Configuring Advanced BGP", "Guidelines and Limitations for Advanced
//!   BGP", removes the private AS numbers only when each AS of the path is
//!   private and the AS of the eBGP neighbour is not in the path, and gives
//!   `remove-private-as all`, which removes each private AS, and
//!   `remove-private-as replace-as`, which replaces each private AS
//!   (https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/102x/configuration/Unicast-routing/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-release-102x/m-n9k-configuring-advanced-bgp-102x.html).
//!   The Release 10.5(x) guide, "Configuring Route Policy Manager",
//!   "Guidelines for replacing the BGP AS-path attribute", states that
//!   `remove-private-as` is applied before the outbound route map
//!   (https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m_configuring_route_policy_manager.html).
//!   The IOS-XR rule differs by release: the IOS XR Routing Command
//!   Reference 4.3.x, "BGP Commands", `remove-private-as`, drops a leading
//!   sequence of private AS numbers without the AS of the neighbour
//!   (https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r4-3/routing/command/reference/b_routing_cr43xxr12k/b_routing_cr43xxr12k_chapter_01.html),
//!   and the BGP Configuration Guide for NCS 5500, Release 24.x,
//!   "Implementing BGP", "Remove and Replace Private AS Numbers from AS
//!   Path in BGP", removes the private AS numbers also from a path with
//!   public AS numbers
//!   (https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/bgp/24xx/configuration/guide/b-bgp-cg-ncs5500-24xx/implementing-bgp.html).
//!   The Cisco IOS IP Routing: BGP Command Reference, `neighbor
//!   remove-private-as`, gives the same 2 rules before and from 15.1(2)T
//!   (https://www.cisco.com/c/en/us/td/docs/ios/iproute_bgp/command/reference/irg_book/irg_bgp3.html).
//!   So IOS-XR and IOS-XE remove the AS numbers of a path where each AS is
//!   private and the AS of the peer is not in the path, and each other
//!   path with a private AS is not known. No IOS-XR or IOS-XE document
//!   states the order of the removal against the outbound policy, so the
//!   order is not known.
//! - The GRACEFUL_SHUTDOWN community: FRR `bgpd/bgp_route.c` `bgp_update`
//!   (tag frr-10.7.1) gives the local preference 0 to an eBGP path with the
//!   community after `bgp_input_modifier`, the inbound route map
//!   (https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_route.c).
//!   For a peer with `PEER_FLAG_GRACEFUL_SHUTDOWN`, `subgroup_announce_check`
//!   (lines 3007 to 3017) sets the local preference 0 to an iBGP, a
//!   confederation or an EBGP-OAD peer, and adds the community with
//!   `bgp_attr_add_gshut_community` (lines 2322 to 2353) to each other
//!   peer. `bgp_packet_attribute` in `bgpd/bgp_attr.c` (line 5685) sends
//!   the communities only with `send-community`
//!   (https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_attr.c).
//!   The Cisco Nexus 9000 Series NX-OS Unicast Routing Configuration
//!   Guide, Release 10.2(x), "Configuring Advanced BGP", "Graceful Shutdown
//!   Aware and Activate", states that a path with the community has the
//!   lowest priority in the best-path calculation, and "Graceful Shutdown
//!   with Route Maps" states that `graceful-shutdown aware` is on from
//!   NX-OS 9.3(1). No NX-OS document places the step against the weight
//!   and the local preference, so a decision where the order changes the
//!   best path is not known. The sender needs `send-community`. The BGP
//!   Configuration Guide for Cisco 8000, "BGP graceful maintenance",
//!   states that a receiver acts only through a route policy, and that the
//!   community goes to an eBGP peer only with `send-community-gshut-ebgp`
//!   (https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/bgp/bgp-config-cisco8000/r-wrapper-for-graceful-maintenance/c-bgp-graceful-maintenance.html).
//!   The same guide states that the routes received from a neighbour in
//!   graceful maintenance get a local `graceful-shut` attribute with the
//!   lowest preference in the route selection. The step of that attribute
//!   in the decision is not stated.
//!   The IP Routing Configuration Guide, Cisco IOS XE 17.x, "BGP Graceful
//!   Shutdown", gives only a receiver policy and states that the sender
//!   sends the community, with no rule for a neighbour with no
//!   `send-community` line
//!   (https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/ip-routing/b-ip-routing/m_irg-grace-shut.html).
//!   That guide gives no rule for the paths that a router receives from a
//!   neighbour in graceful shutdown, and gives the local preference of a
//!   sent path only as a value of the `neighbor shutdown graceful` line.
//!   The NX-OS guide gives no local preference of a path that a router
//!   with `graceful-shutdown activate` sends to an iBGP peer. The IOS-XR
//!   guide states that the routes are re-advertised with a lower
//!   preference, and gives no default local preference and no default
//!   AS-path prepend. So a path to an iBGP or a confederation peer of a
//!   neighbour in graceful shutdown is not known on the 3 Cisco platforms,
//!   and so is each path on IOS-XR.
//! - A path received from a neighbour in graceful shutdown: FRR
//!   `bgpd/bgp_route.c` `bgp_update` (tag frr-10.7.1) adds the community
//!   with the local preference 0 (`bgp_attr_add_gshut_community`) to a path
//!   from an eBGP peer with `PEER_FLAG_GRACEFUL_SHUTDOWN`, after the inbound
//!   route map, and changes no path from an iBGP or a confederation peer
//!   (https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_route.c).
//!   The NX-OS, IOS-XE and IOS-XR guides above give no such rule, so the
//!   path is not known on these platforms.
//! - The NX-OS guide above gives no local preference that the router sends
//!   to an iBGP or a confederation peer for a path with the
//!   GRACEFUL_SHUTDOWN community under `graceful-shutdown aware`, so that
//!   path is not known.
//! - A path that is leaked from another VRF or imported from EVPN: FRR
//!   `bgpd/bgp_route.c` `subgroup_announce_check` (tag frr-10.7.1) sends an
//!   imported path to an iBGP peer with no reflection check, and sets the
//!   local address as its next hop (`BGP_PATH_ANNC_NH_SELF`) unless the
//!   outbound route map sets the next hop. A plain `next-hop-self` to an
//!   iBGP peer takes another branch of the same code, so that case is not
//!   known. No IOS-XE, NX-OS or IOS-XR document states the rule, so the
//!   advertisement of such a path to an iBGP or a confederation eBGP peer
//!   is not known on these platforms.
//! - The MED of a `network` path: FRR `bgpd/bgp_route.c`
//!   `bgp_static_update` gives the MED 0. IOS-XE, IOS-XR and NX-OS copy the
//!   IGP metric of the route of the prefix into the MED, an owner decision
//!   from the BGP origination rules of Cisco.
//! - The next hop of a path to an eBGP peer: the IP Routing: BGP
//!   Configuration Guide, Cisco IOS XE Everest 16.8, "BGP Next Hop
//!   Unchanged", states that a next hop in the subnet of the peering
//!   address of the eBGP peer is not changed (third-party next hop)
//!   (https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/configuration/xe-16-8/irg-xe-16-8-book/irg-next-hop.pdf).
//!   FRR `bgpd/bgp_updgrp_packet.c` `bpacket_reformat_for_peer` keeps the
//!   IPv4 and the IPv6 next hop of each path to an eBGP peer when
//!   `bgp_multiaccess_check_v4` or `bgp_multiaccess_check_v6` of
//!   `bgpd/bgp_nexthop.c` finds the next hop and the address of the peer
//!   in the same connected prefix. The Cisco Nexus 9000 NX-OS Unicast
//!   Routing Configuration Guide 9.2(x), "Configuring Advanced BGP", gives
//!   the line `next-hop-third-party` of the address family of a neighbour
//!   (`Neighbor::third_party_next_hop`). Cisco `cisco-network-node-utils`
//!   `cmd_ref/bgp_neighbor_af.yaml` gives `next_hop_third_party` the
//!   `default_value: true` on NX-OS, and the Ansible module
//!   `nxos_bgp_neighbor_af` reads a config with no `no
//!   next-hop-third-party` line as on, so NX-OS keeps such a next hop. No
//!   IOS-XR document states the rule, so a next hop in that prefix is not
//!   known on IOS-XR. The IOS XR Routing Command
//!   Reference 4.3, `next-hop-unchanged`, disables the change of the next
//!   hop to an eBGP peer (`Neighbor::next_hop_unchanged`).
//! - The set actions on a reflected path: the IOS XR Routing Command
//!   Reference 4.3, "BGP Commands", `ibgp policy out enforce-modifications`,
//!   states that the line is disabled by default, and that with the line
//!   each change of the outbound policy for an iBGP peer is in the update
//!   (https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r4-3/routing/command/reference/b_routing_cr43xxr12k/b_routing_cr43xxr12k_chapter_01.html).
//!   With no such line, a reflected path keeps its attributes and its next
//!   hop, and the Cisco Unified MPLS TechNote 119191 states that a `set
//!   next-hop` of such a policy does not work.
//! - The MED of a path to an eBGP peer: FRR `bgpd/bgp_route.c`
//!   `subgroup_announce_check` removes the MED of a path to an eBGP peer
//!   when the path does not come from `bgp->peer_self`, before the outbound
//!   route map. A path that `leak_update` of `bgpd/bgp_mplsvpn.c` leaks
//!   into a VRF has `peer_self` of that VRF. The Cisco TechNote 112965
//!   "BGP MED attribute" states that a MED of a route learned from a peer
//!   is not passed to an eBGP peer, and that a route of `network` or
//!   `redistribute` goes to an eBGP peer with its MED. It does not state
//!   the order of the removal and the export policy.
//! - A received path whose next hop is an address of the receiving router:
//!   RFC 4271 6.3 states that such a route should be ignored. FRR
//!   `bgpd/bgp_route.c` `bgp_update` filters the path after the inbound
//!   route map with the reason "martian or self next-hop" when
//!   `bgp_update_martian_nexthop` finds the next hop in `address_hash` of
//!   `bgpd/bgp_nexthop.c`, the connected addresses of the BGP instance, on
//!   iBGP and eBGP sessions. `bgp allow-martian-nexthop` turns the check
//!   off (`BgpOptions::allow_martian_nexthop`). The IOS debug line "DENIED
//!   due to: ... NEXTHOP is our own address" of a Cisco Community thread
//!   (https://community.cisco.com/t5/routing/ebgp-peer-returning-update-message-back-upstream/m-p/4431141)
//!   shows the same rule on IOS-XE. Each platform drops such a path.
//! - NX-OS 10.6(x), BGP, Undefined Policies, denies redistribution,
//!   network origination and neighbor updates for a missing route map.
//!   The optional process-wide permit action starts at 10.6(3).
//!   https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/configuring-bgp.html
//! - Other redistribution defaults come from HST `simul/platforms.py`.
//!   These include the OSPF route types that
//!   `redistribute ospf` offers, and the default route that a
//!   redistribution leaves out. The default route rule of FRR is not
//!   known. The iBGP rule of a redistribution of BGP into an IGP comes from
//!   the IOS-XR, IOS-XE and NX-OS command references of `bgp
//!   redistribute-internal`. FRR offers the iBGP routes. These rules are
//!   not confirmed against a device.

use super::decision::DecisionStep;
use super::process::BgpOptions;
use super::{Community, SessionKind};
use crate::platform::{Origin, Platform};

/// The result of a neighbour policy name that no policy defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UndefinedPolicy {
    /// Each route is denied.
    Deny,
    /// The rule of a neighbour with no policy applies.
    NoPolicy,
}

/// The route that a match term reads after an earlier set action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatchReads {
    /// The route as it entered the policy.
    Input,
    /// The route with the set actions so far.
    Output,
}

/// The defaults of a `redistribute` statement of a platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedistributeDefaults {
    /// True if a statement whose route-map is not defined redistributes
    /// each route. False if it redistributes none.
    pub undefined_permits: bool,
    /// True if `redistribute ospf` with no `match` clause offers only the
    /// intra-area and the inter-area routes.
    pub ospf_internal_only: bool,
    /// True if a redistribution into BGP leaves out a default route without
    /// `default-information originate`. `None` when it is not known.
    pub excludes_default: Option<bool>,
    /// True if a redistribution of BGP into an IGP offers the iBGP routes
    /// with no `bgp redistribute-internal`.
    pub ibgp_into_igp: bool,
}

/// The MED step of 2 paths with only confederation segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfedMed {
    /// The paths are paths of the local AS, and their MED compares with
    /// each path of the local AS. `bgp bestpath med confed` changes
    /// nothing.
    Local,
    /// The MED of such a path compares with no other path. With `bgp
    /// bestpath med confed`, the MED compares among such paths.
    Knob,
}

/// The rule of the plain `remove-private-as` line of a neighbour on an
/// eBGP session, on the AS numbers outside the confederation segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrivateRule {
    /// When each AS of the path is private, each AS other than the AS of
    /// the peer is removed.
    AllPrivateKeepPeer,
    /// When each AS of the path is private and the AS of the peer is not in
    /// the path, each AS is removed.
    AllPrivatePeerAbsent,
    /// Each private AS is removed. A path with the AS of the peer is not
    /// known.
    EachPrivate,
    /// When each AS of the path is private and the AS of the peer is not in
    /// the path, each AS is removed. Each other path with a private AS is
    /// not known.
    AllPrivateElseNotKnown,
}

/// The removal of the private AS numbers of a platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemovePrivate {
    pub rule: PrivateRule,
    /// True if the removal runs before the export policy, false if after
    /// it. `None` when the order is not known.
    pub before_policy: Option<bool>,
    /// False if the order is not known for an export policy that matches
    /// the AS path. The removal then runs in both orders for such a policy.
    pub as_path_match_order_known: bool,
}

/// The action of a receiver on a path with the GRACEFUL_SHUTDOWN community.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GshutReceive {
    /// The path keeps its attributes. Only a policy acts on the community.
    Ignore,
    /// A path from an eBGP peer gets the local preference 0 after the
    /// import policy.
    EbgpLowest,
    /// The receiver lowers the preference by a value that is not known.
    NotKnown,
    /// The path keeps its local preference, and ranks below each path with
    /// no GRACEFUL_SHUTDOWN community in the decision. The local preference
    /// that the router sends to an iBGP or a confederation peer for the
    /// path is not known. `no graceful-shutdown aware` turns the rule off.
    LowestPreference,
}

/// The action of a receiver on a path from a neighbour with
/// `graceful_shutdown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GshutNeighbor {
    /// A path from an eBGP peer gets the GRACEFUL_SHUTDOWN community and
    /// the local preference 0 after the import policy. A path from another
    /// peer keeps its attributes.
    EbgpTagged,
    /// The rule is not known.
    NotKnown,
}

/// The sessions on which a sender with `graceful-shutdown` sends the
/// GRACEFUL_SHUTDOWN community.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GshutSend {
    /// Each session with `send-community`.
    WithSendCommunity,
    /// Each eBGP session with `send-community`.
    EbgpWithSendCommunity,
    /// Each session other than an eBGP session.
    NotEbgp,
    /// Each session with `send-community`. A session with no
    /// `send-community` line is not known.
    NotKnown,
}

/// The other attributes of a path that a sender sends to a neighbour with
/// `graceful_shutdown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GshutSendPreference {
    /// The local preference 0 to an iBGP or a confederation peer, and no
    /// change to an eBGP peer.
    IbgpLowest,
    /// No change to an eBGP peer. A path to an iBGP or a confederation peer
    /// is not known.
    EbgpUnchanged,
    /// Each path is not known.
    NotKnown,
}

/// The advertisement of a path that is leaked from another VRF or imported
/// from EVPN to an iBGP or a confederation eBGP peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeakedIbgp {
    /// The path is sent with no reflection check, with the local address
    /// as its next hop. A plain `next-hop-self` to an iBGP peer is not
    /// known.
    NextHopSelf,
    /// The rule is not known.
    NotKnown,
}

/// The MED of the path of a `network` statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkMed {
    /// The value.
    Fixed(u32),
    /// The IGP metric of the route of the prefix: 0 for a connected, a
    /// local or a static route, and the metric of an OSPF route.
    FromIgp,
}

/// The next hop of a path to an eBGP peer whose next hop is in the
/// connected prefix of the address of the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThirdPartyNextHop {
    /// The path keeps its next hop.
    Kept,
    /// The path gets the local address of the session.
    Replaced,
    /// The rule is not known.
    NotKnown,
}

/// The set actions of the export policy on a reflected path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReflectedSets {
    /// The reflected path gets the set actions.
    Applied,
    /// The reflected path gets the set actions only with IOS-XR `ibgp
    /// policy out enforce-modifications`.
    WithEnforce,
    /// FRR 10.2, Peer Filtering. Attribute changes require
    /// `bgp route-reflector allow-outbound-policy`.
    WithOutboundPolicy,
}

/// The removal of the MED of a path to an eBGP peer that the router does
/// not originate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EbgpMed {
    /// The MED is removed before the export policy, except on a path that
    /// is leaked from another VRF.
    BeforePolicy,
    /// The MED is removed after the export policy unless the policy sets a
    /// MED.
    AfterPolicy,
}

/// The decision order of RFC 4271 9.1.2.2 with the vendor steps, the same
/// on IOS-XE, NX-OS, IOS-XR and FRR. The step `GracefulShutdown` compares
/// only under [`GshutReceive::LowestPreference`].
pub const DECISION_ORDER: &[DecisionStep] = &[
    DecisionStep::RedistributionDistance,
    DecisionStep::GracefulShutdown,
    DecisionStep::Weight,
    DecisionStep::LocalPreference,
    DecisionStep::LocallyOriginated,
    DecisionStep::AsPathLength,
    DecisionStep::Origin,
    DecisionStep::Med,
    DecisionStep::ExternalOverInternal,
    DecisionStep::IgpCost,
    DecisionStep::OldestPath,
    DecisionStep::RouterId,
    DecisionStep::ClusterListLength,
    DecisionStep::NeighborAddress,
];

/// The BGP defaults of a platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BgpProfile {
    pub platform: Platform,
    pub order: &'static [DecisionStep],
    /// The default of deterministic MED.
    pub deterministic_med: bool,
    /// True if the config cannot turn deterministic MED off.
    pub deterministic_med_fixed: bool,
    /// The default of missing-as-worst.
    pub missing_as_worst: bool,
    /// The default of the rule that an eBGP session with no policy in a
    /// direction drops the routes of that direction.
    pub ebgp_requires_policy: bool,
    /// True if the config can set `ebgp-requires-policy`.
    pub ebgp_requires_policy_configurable: bool,
    /// True if a local path from `network` or `redistribute` ranks above a
    /// local aggregate.
    pub aggregate_below_network: bool,
    pub default_local_pref: u32,
    /// The weight of a local path.
    pub local_weight: u32,
    /// The default maximum paths. `None` when it is a build value.
    pub maximum_paths_ebgp: Option<u32>,
    pub maximum_paths_ibgp: Option<u32>,
    /// Equal eBGP paths from the same peer AS may differ after that AS.
    pub ebgp_multipath_by_peer_as: bool,
    /// True if a neighbour activates IPv4 unicast with no activation line.
    /// `None` when the version decides.
    pub default_ipv4_unicast: Option<bool>,
    pub undefined_policy: UndefinedPolicy,
    /// Route-map matches after a continue. RPL guards always read the input.
    pub match_reads: MatchReads,
    pub redistribute: RedistributeDefaults,
    pub confed_med: ConfedMed,
    /// Prefer a confederation peer to an internal peer before IGP cost.
    pub prefer_confed_external: bool,
    /// The standard and the extended communities that a neighbour with no
    /// `send-community` line sends on an iBGP or a confederation session.
    pub send_community_ibgp: (bool, bool),
    /// The same on an eBGP session.
    pub send_community_ebgp: (bool, bool),
    pub remove_private: RemovePrivate,
    pub gshut_receive: GshutReceive,
    pub gshut_send: GshutSend,
    pub gshut_neighbor: GshutNeighbor,
    pub gshut_send_preference: GshutSendPreference,
    pub leaked_ibgp: LeakedIbgp,
    pub network_med: NetworkMed,
    pub third_party_next_hop: ThirdPartyNextHop,
    pub reflected_sets: ReflectedSets,
    pub ebgp_med: EbgpMed,
}

/// FRR 9.1 bgp_community.h and set_community_string in bgp_community.c.
pub(super) fn frr_community_name(c: Community) -> Option<&'static str> {
    Some(match c {
        Community::GRACEFUL_SHUTDOWN => "graceful-shutdown",
        Community(0xFFFF_0001) => "accept-own",
        Community(0xFFFF_0002) => "route-filter-translated-v4",
        Community(0xFFFF_0003) => "route-filter-v4",
        Community(0xFFFF_0004) => "route-filter-translated-v6",
        Community(0xFFFF_0005) => "route-filter-v6",
        Community(0xFFFF_0006) => "llgr-stale",
        Community(0xFFFF_0007) => "no-llgr",
        Community(0xFFFF_0008) => "accept-own-nexthop",
        Community(0xFFFF_029A) => "blackhole",
        Community::NO_EXPORT => "no-export",
        Community::NO_ADVERTISE => "no-advertise",
        Community::NO_EXPORT_SUBCONFED => "local-AS",
        Community(0xFFFF_FF04) => "no-peer",
        _ => return None,
    })
}

impl BgpProfile {
    /// Cisco document 213402 distinguishes IOS from NX-OS for a
    /// static or IGP next hop of a route advertised to an internal peer.
    pub(super) fn keep_network_gateway(&self) -> bool {
        self.platform == Platform::Iosxe
    }

    /// FRR also keeps the gateway on redistribution to an internal peer.
    pub(super) fn keep_redistributed_gateway(&self) -> bool {
        self.keep_network_gateway()
            || matches!(
                self.platform,
                Platform::FrrTraditional | Platform::FrrDatacenter
            )
    }

    /// FRR checks the receiving AS even on internal sessions.
    pub(super) fn check_ibgp_as_loop(&self) -> bool {
        matches!(
            self.platform,
            Platform::FrrTraditional | Platform::FrrDatacenter
        )
    }

    /// Only FRR can compare a redistribution distance before weight.
    pub(super) fn frr_distance_order(&self) -> bool {
        matches!(
            self.platform,
            Platform::FrrTraditional | Platform::FrrDatacenter
        )
    }

    pub(super) fn internal_set_med(&self) -> bool {
        matches!(self.platform, Platform::Nxos | Platform::Iosxr)
    }

    pub(super) fn frr_multipath(&self) -> bool {
        matches!(
            self.platform,
            Platform::FrrTraditional | Platform::FrrDatacenter
        )
    }

    /// FRR 9.1 route_map_apply_ext clears a pending permit on a miss.
    /// route_set_aspath_prepend reads only a leading AS_SEQUENCE.
    pub(super) fn frr_route_map(&self) -> bool {
        matches!(
            self.platform,
            Platform::FrrTraditional | Platform::FrrDatacenter
        )
    }

    /// The standard and the extended communities that a neighbour with no
    /// `send-community` line sends on a session of `kind`.
    pub fn send_community(&self, kind: SessionKind) -> (bool, bool) {
        if kind == SessionKind::Ebgp {
            self.send_community_ebgp
        } else {
            self.send_community_ibgp
        }
    }

    /// The BGP defaults of a platform.
    pub fn of(platform: Platform) -> BgpProfile {
        let base = BgpProfile {
            platform,
            order: DECISION_ORDER,
            ebgp_multipath_by_peer_as: false,
            deterministic_med: false,
            deterministic_med_fixed: false,
            missing_as_worst: false,
            ebgp_requires_policy: false,
            ebgp_requires_policy_configurable: false,
            aggregate_below_network: true,
            default_local_pref: 100,
            local_weight: 32_768,
            maximum_paths_ebgp: Some(1),
            maximum_paths_ibgp: Some(1),
            default_ipv4_unicast: Some(false),
            undefined_policy: UndefinedPolicy::Deny,
            match_reads: MatchReads::Input,
            redistribute: RedistributeDefaults {
                undefined_permits: false,
                ospf_internal_only: false,
                excludes_default: Some(true),
                ibgp_into_igp: false,
            },
            confed_med: ConfedMed::Knob,
            prefer_confed_external: false,
            send_community_ibgp: (false, false),
            send_community_ebgp: (false, false),
            remove_private: RemovePrivate {
                rule: PrivateRule::AllPrivateElseNotKnown,
                before_policy: None,
                as_path_match_order_known: false,
            },
            gshut_receive: GshutReceive::Ignore,
            gshut_send: GshutSend::WithSendCommunity,
            gshut_neighbor: GshutNeighbor::NotKnown,
            gshut_send_preference: GshutSendPreference::EbgpUnchanged,
            leaked_ibgp: LeakedIbgp::NotKnown,
            network_med: NetworkMed::FromIgp,
            third_party_next_hop: ThirdPartyNextHop::NotKnown,
            reflected_sets: ReflectedSets::Applied,
            ebgp_med: EbgpMed::AfterPolicy,
        };
        match platform {
            Platform::Iosxe => BgpProfile {
                default_ipv4_unicast: Some(true),
                third_party_next_hop: ThirdPartyNextHop::Kept,
                gshut_send: GshutSend::NotKnown,
                redistribute: RedistributeDefaults {
                    ospf_internal_only: true,
                    ..base.redistribute
                },
                ..base
            },
            Platform::Nxos => BgpProfile {
                deterministic_med: true,
                third_party_next_hop: ThirdPartyNextHop::Kept,
                // NX-OS sends no standard and no extended community with
                // no `send-community` line.
                send_community_ibgp: (false, false),
                send_community_ebgp: (false, false),
                remove_private: RemovePrivate {
                    rule: PrivateRule::AllPrivatePeerAbsent,
                    before_policy: Some(true),
                    as_path_match_order_known: true,
                },
                gshut_receive: GshutReceive::LowestPreference,
                ..base
            },
            Platform::Iosxr => BgpProfile {
                deterministic_med: true,
                deterministic_med_fixed: true,
                ebgp_requires_policy: true,
                undefined_policy: UndefinedPolicy::NoPolicy,
                match_reads: MatchReads::Output,
                send_community_ibgp: (true, true),
                gshut_send: GshutSend::NotEbgp,
                gshut_send_preference: GshutSendPreference::NotKnown,
                reflected_sets: ReflectedSets::WithEnforce,
                redistribute: RedistributeDefaults {
                    undefined_permits: true,
                    ..base.redistribute
                },
                ..base
            },
            Platform::FrrTraditional | Platform::FrrDatacenter => {
                let datacenter = platform == Platform::FrrDatacenter;
                BgpProfile {
                    deterministic_med: datacenter,
                    reflected_sets: ReflectedSets::WithOutboundPolicy,
                    ebgp_requires_policy: !datacenter,
                    ebgp_requires_policy_configurable: true,
                    aggregate_below_network: false,
                    maximum_paths_ebgp: None,
                    maximum_paths_ibgp: None,
                    ebgp_multipath_by_peer_as: true,
                    default_ipv4_unicast: Some(true),
                    match_reads: MatchReads::Output,
                    redistribute: RedistributeDefaults {
                        undefined_permits: false,
                        ospf_internal_only: false,
                        excludes_default: None,
                        ibgp_into_igp: true,
                    },
                    confed_med: ConfedMed::Local,
                    prefer_confed_external: true,
                    send_community_ibgp: (true, true),
                    send_community_ebgp: (true, true),
                    remove_private: RemovePrivate {
                        rule: PrivateRule::AllPrivateKeepPeer,
                        before_policy: Some(false),
                        as_path_match_order_known: true,
                    },
                    gshut_receive: GshutReceive::EbgpLowest,
                    gshut_send: GshutSend::EbgpWithSendCommunity,
                    gshut_neighbor: GshutNeighbor::EbgpTagged,
                    gshut_send_preference: GshutSendPreference::IbgpLowest,
                    leaked_ibgp: LeakedIbgp::NextHopSelf,
                    network_med: NetworkMed::Fixed(0),
                    third_party_next_hop: ThirdPartyNextHop::Kept,
                    ebgp_med: EbgpMed::BeforePolicy,
                    ..base
                }
            }
        }
    }

    /// The administrative distance of a path of `kind`. A confederation
    /// eBGP path has the iBGP distance.
    pub fn distance(&self, kind: SessionKind) -> u8 {
        let origin = match kind {
            SessionKind::Ebgp => Origin::Ebgp,
            SessionKind::Ibgp | SessionKind::ConfedEbgp => Origin::Ibgp,
            SessionKind::Local(_) => Origin::LocalBgp,
        };
        self.platform.distance(origin)
    }

    /// True if deterministic MED applies under `options`.
    pub fn deterministic_med(&self, options: &BgpOptions) -> bool {
        if self.deterministic_med_fixed {
            return self.deterministic_med;
        }
        options.deterministic_med.unwrap_or(self.deterministic_med)
    }

    /// True if a missing MED is the worst MED under `options`.
    pub fn missing_as_worst(&self, options: &BgpOptions) -> bool {
        options.missing_as_worst.unwrap_or(self.missing_as_worst)
    }

    /// True if a session of `kind` with no policy in a direction permits
    /// the routes of that direction. Only an eBGP session can drop them.
    pub fn no_policy_permits(&self, kind: SessionKind, options: &BgpOptions) -> bool {
        if kind != SessionKind::Ebgp {
            return true;
        }
        let requires = if self.ebgp_requires_policy_configurable {
            options
                .ebgp_requires_policy
                .unwrap_or(self.ebgp_requires_policy)
        } else {
            self.ebgp_requires_policy
        };
        !requires
    }

    /// The maximum paths for a best path of `kind` under `options`. `None`
    /// when the platform default is a build value and the config sets
    /// none. A local path has no multipath.
    pub fn maximum_paths(&self, kind: SessionKind, options: &BgpOptions) -> Option<u32> {
        let configured = match kind {
            SessionKind::Ebgp => options.maximum_paths_ebgp.or(self.maximum_paths_ebgp),
            SessionKind::ConfedEbgp if self.frr_multipath() => {
                options.maximum_paths_ebgp.or(self.maximum_paths_ebgp)
            }
            SessionKind::Ibgp | SessionKind::ConfedEbgp => {
                options.maximum_paths_ibgp.or(self.maximum_paths_ibgp)
            }
            SessionKind::Local(_) => Some(1),
        };
        configured.or(options.frr_build_limit.filter(|_| self.frr_multipath()))
    }

    /// The local preference of a path with none under `options`.
    pub fn default_local_pref(&self, options: &BgpOptions) -> u32 {
        options
            .default_local_pref
            .unwrap_or(self.default_local_pref)
    }
}
