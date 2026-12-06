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
//!   the AS of the peer, after the outbound route map. The NX-OS 10.2(x)
//!   configuration guide states the rule of NX-OS and the removal before
//!   the outbound route map. The Cisco Nexus 9000 Series NX-OS Unicast
//!   Routing Configuration Guide and command reference give `remove-private-as
//!   all`, which removes each private AS also from a path with a public AS,
//!   and `remove-private-as replace-as`, which replaces each private AS with
//!   the local AS. Both act on an eBGP session with a public local AS,
//!   before the outbound route map. The IOS-XR BGP command reference removes each
//!   private AS, and the outbound order of IOS-XR runs the removal of the
//!   neighbour before the `route-policy out`, an owner decision. The Cisco
//!   IOS and IOS-XE BGP command reference of `neighbor remove-private-as`
//!   removes the private AS numbers when each AS of the path is private and
//!   the AS of the peer is not in the path. The removal on IOS-XE runs
//!   before the `set as-path prepend` of the outbound route map, a lab
//!   result of the owner. The order against a `match as-path` term of the
//!   outbound route map is not known.
//! - The GRACEFUL_SHUTDOWN community: FRR `bgpd/bgp_route.c` gives the
//!   local preference 0 to an eBGP path with the community after the
//!   import policy, and sends the community with `send-community`. The
//!   Cisco Nexus 9000 Series NX-OS Unicast Routing Configuration Guide
//!   states that `graceful-shutdown aware` is on by default from NX-OS
//!   9.3(1), and that a path with the community then has the lowest
//!   preference in the best-path selection with no change of its local
//!   preference. The sender needs `send-community`. The IOS-XR configuration guide states that a
//!   receiver acts only through a policy, and that the community goes to
//!   an eBGP peer only with `send-community-gshut-ebgp`. The IOS-XE
//!   configuration guide gives only a receiver policy. IOS-XE sends no
//!   standard community with no `send-community` line, and the community
//!   is a standard community (RFC 8326), so IOS-XE sends it only with
//!   `send-community`, an owner decision.
//! - The MED of a `network` path: FRR `bgpd/bgp_route.c`
//!   `bgp_static_update` gives the MED 0. IOS-XE, IOS-XR and NX-OS copy the
//!   IGP metric of the route of the prefix into the MED, an owner decision
//!   from the BGP origination rules of Cisco.
//! - The redistribution defaults come from HST `simul/platforms.py`: the
//!   result of an undefined route-map, the OSPF route types that
//!   `redistribute ospf` offers, and the default route that a
//!   redistribution leaves out. The default route rule of FRR is not
//!   known. The iBGP rule of a redistribution of BGP into an IGP comes from
//!   the IOS-XR, IOS-XE and NX-OS command references of `bgp
//!   redistribute-internal`. FRR offers the iBGP routes. These rules are
//!   not confirmed against a device.

use super::SessionKind;
use super::decision::DecisionStep;
use super::process::BgpOptions;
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
    /// no GRACEFUL_SHUTDOWN community in the decision. `no
    /// graceful-shutdown aware` turns the rule off.
    LowestPreference,
}

/// The sessions on which a sender with `graceful-shutdown` sends the
/// GRACEFUL_SHUTDOWN community.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GshutSend {
    /// Each session with `send-community`.
    WithSendCommunity,
    /// Each session other than an eBGP session.
    NotEbgp,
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

/// The decision order of RFC 4271 9.1.2.2 with the vendor steps, the same
/// on IOS-XE, NX-OS, IOS-XR and FRR. The step `GracefulShutdown` compares
/// only under [`GshutReceive::LowestPreference`].
pub const DECISION_ORDER: &[DecisionStep] = &[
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
    /// True if a neighbour activates IPv4 unicast with no activation line.
    /// `None` when the version decides.
    pub default_ipv4_unicast: Option<bool>,
    pub undefined_policy: UndefinedPolicy,
    pub match_reads: MatchReads,
    pub redistribute: RedistributeDefaults,
    pub confed_med: ConfedMed,
    /// The standard and the extended communities that a neighbour with no
    /// `send-community` line sends on an iBGP or a confederation session.
    pub send_community_ibgp: (bool, bool),
    /// The same on an eBGP session.
    pub send_community_ebgp: (bool, bool),
    pub remove_private: RemovePrivate,
    pub gshut_receive: GshutReceive,
    pub gshut_send: GshutSend,
    pub network_med: NetworkMed,
}

impl BgpProfile {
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
            send_community_ibgp: (false, false),
            send_community_ebgp: (false, false),
            remove_private: RemovePrivate {
                rule: PrivateRule::AllPrivatePeerAbsent,
                before_policy: Some(true),
                as_path_match_order_known: false,
            },
            gshut_receive: GshutReceive::Ignore,
            gshut_send: GshutSend::WithSendCommunity,
            network_med: NetworkMed::FromIgp,
        };
        match platform {
            Platform::Iosxe => BgpProfile {
                default_ipv4_unicast: Some(true),
                redistribute: RedistributeDefaults {
                    ospf_internal_only: true,
                    ..base.redistribute
                },
                ..base
            },
            Platform::Nxos => BgpProfile {
                deterministic_med: true,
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
                redistribute: RedistributeDefaults {
                    undefined_permits: true,
                    ..base.redistribute
                },
                ..base
            },
            Platform::Iosxr => BgpProfile {
                deterministic_med: true,
                deterministic_med_fixed: true,
                ebgp_requires_policy: true,
                undefined_policy: UndefinedPolicy::NoPolicy,
                match_reads: MatchReads::Output,
                send_community_ibgp: (true, true),
                remove_private: RemovePrivate {
                    rule: PrivateRule::EachPrivate,
                    before_policy: Some(true),
                    as_path_match_order_known: true,
                },
                gshut_send: GshutSend::NotEbgp,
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
                    ebgp_requires_policy: !datacenter,
                    ebgp_requires_policy_configurable: true,
                    aggregate_below_network: false,
                    maximum_paths_ebgp: None,
                    maximum_paths_ibgp: None,
                    default_ipv4_unicast: Some(true),
                    match_reads: MatchReads::Output,
                    redistribute: RedistributeDefaults {
                        undefined_permits: false,
                        ospf_internal_only: false,
                        excludes_default: None,
                        ibgp_into_igp: true,
                    },
                    confed_med: ConfedMed::Local,
                    send_community_ibgp: (true, true),
                    send_community_ebgp: (true, true),
                    remove_private: RemovePrivate {
                        rule: PrivateRule::AllPrivateKeepPeer,
                        before_policy: Some(false),
                        as_path_match_order_known: true,
                    },
                    gshut_receive: GshutReceive::EbgpLowest,
                    gshut_send: GshutSend::WithSendCommunity,
                    network_med: NetworkMed::Fixed(0),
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
        match kind {
            SessionKind::Ebgp => options.maximum_paths_ebgp.or(self.maximum_paths_ebgp),
            SessionKind::Ibgp | SessionKind::ConfedEbgp => {
                options.maximum_paths_ibgp.or(self.maximum_paths_ibgp)
            }
            SessionKind::Local(_) => Some(1),
        }
    }

    /// The local preference of a path with none under `options`.
    pub fn default_local_pref(&self, options: &BgpOptions) -> u32 {
        options
            .default_local_pref
            .unwrap_or(self.default_local_pref)
    }
}
