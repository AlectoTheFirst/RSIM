//! The BGP process of one device and VRF.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::{Prefix, SourceSpan};

use super::lists::{AsPathList, CommunityList, PrefixList};
use super::policy::RoutePolicy;
use super::profile::{BgpProfile, UndefinedPolicy};
use super::{AdminValue, Asn, Family, RouteDistinguisher, RouteKey, SessionKind};
use crate::platform::Platform;

/// The `maximum-paths` lines of one address family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaximumPaths {
    pub ebgp: Option<u32>,
    pub ibgp: Option<u32>,
}

/// The options of a process that change the decision and the policy
/// defaults. `None` takes the default of the profile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpOptions {
    /// Major and minor FRR release when the platform evidence identifies it.
    pub frr_release: Option<(u16, u16)>,
    /// Multipath capacity of the identified build, before per-family overrides.
    pub frr_build_limit: Option<u32>,
    /// `bgp always-compare-med`, `bestpath med always` on IOS-XR.
    pub always_compare_med: bool,
    /// `bgp bestpath med confed`: the MED of 2 paths with only
    /// confederation segments compares.
    pub med_confed: bool,
    /// `bgp deterministic-med`. NX-OS `bestpath med non-deterministic`
    /// gives `Some(false)`.
    pub deterministic_med: Option<bool>,
    /// `bgp bestpath med missing-as-worst`.
    pub missing_as_worst: Option<bool>,
    /// `bgp bestpath compare-routerid`.
    pub compare_routerid: bool,
    /// `bgp bestpath as-path multipath-relax`: a multipath needs an AS path
    /// of the same length, and not the same AS path.
    pub multipath_relax: bool,
    /// `maximum-paths` for the eBGP paths of the decision.
    /// [`BgpOptions::of_family`] sets it from `family_paths`.
    pub maximum_paths_ebgp: Option<u32>,
    /// `maximum-paths ibgp` of the decision. [`BgpOptions::of_family`] sets
    /// it from `family_paths`.
    pub maximum_paths_ibgp: Option<u32>,
    /// The `maximum-paths` lines of each address family of the config.
    pub family_paths: BTreeMap<Family, MaximumPaths>,
    /// `bgp ebgp-requires-policy` of FRR.
    pub ebgp_requires_policy: Option<bool>,
    /// `bgp default local-preference`.
    pub default_local_pref: Option<u32>,
    /// `bgp default ipv4-unicast`. `Some(false)` for `no bgp default
    /// ipv4-unicast`.
    pub default_ipv4_unicast: Option<bool>,
    /// `bgp network import-check` of FRR. `Some(false)` originates a
    /// `network` statement with no route of its prefix. `None` and
    /// `Some(true)` originate it only with that route.
    pub network_import_check: Option<bool>,
    /// NX-OS `graceful-shutdown aware`. `Some(false)` for `no
    /// graceful-shutdown aware`.
    pub graceful_shutdown_aware: Option<bool>,
    /// NX-OS `undefined-policy any action permit` under `router bgp`.
    pub permit_undefined_policy: bool,
    /// IOS-XR `ibgp policy out enforce-modifications`.
    pub ibgp_policy_out_enforce_modifications: bool,
    /// FRR `bgp route-reflector allow-outbound-policy`.
    pub allow_reflected_policy: bool,
    /// FRR `bgp allow-martian-nexthop`: a received path whose next hop is
    /// an address of the router is a candidate.
    pub allow_martian_nexthop: bool,
}

impl BgpOptions {
    /// The options of a decision of a key of `family`: the maximum paths
    /// of the family when `family_paths` has the family.
    pub fn of_family(&self, family: Family) -> std::borrow::Cow<'_, BgpOptions> {
        match self.family_paths.get(&family.session()) {
            Some(m) => {
                let mut o = self.clone();
                o.maximum_paths_ebgp = m.ebgp;
                o.maximum_paths_ibgp = m.ibgp;
                std::borrow::Cow::Owned(o)
            }
            None => std::borrow::Cow::Borrowed(self),
        }
    }
}

/// The `local-as` of a neighbour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalAs {
    pub asn: Asn,
    pub no_prepend: bool,
    pub replace_as: bool,
    pub dual_as: bool,
}

/// The `next-hop-self` of a neighbour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NextHopSelf {
    #[default]
    Off,
    /// `next-hop-self`: the routes that are not reflected.
    On,
    /// `next-hop-self all` or `force`: each route.
    All,
}

/// The `remove-private-as` line of a neighbour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemovePrivateAs {
    #[default]
    Off,
    /// The plain line, with the rule of the profile.
    Plain,
    /// NX-OS `remove-private-as all`: each private AS is removed.
    All,
    /// NX-OS `remove-private-as replace-as`: each private AS is replaced
    /// with the local AS.
    ReplaceAs,
}

/// The connected prefix of the VRF of a process that holds the address of
/// a neighbour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PeerSubnet {
    /// The longest connected prefix that holds the address.
    Connected(Prefix),
    /// No connected prefix holds the address.
    Unconnected,
    #[default]
    NotKnown,
}

/// One neighbour of a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub address: IpAddr,
    /// The local address of the session, from `update-source` or the
    /// interface.
    pub local_address: Option<IpAddr>,
    pub remote_as: Asn,
    /// The connected prefix that holds `address`.
    pub subnet: PeerSubnet,
    /// NX-OS `next-hop-third-party` (`Some(true)`) or `no
    /// next-hop-third-party` (`Some(false)`) of the address family.
    pub third_party_next_hop: Option<bool>,
    /// IOS-XR `next-hop-unchanged` of the address family.
    pub next_hop_unchanged: bool,
    pub local_as: Option<LocalAs>,
    pub route_reflector_client: bool,
    /// Explicit family scope when reflection is configured separately.
    pub reflector_families: Option<BTreeSet<Family>>,
    pub next_hop_self: NextHopSelf,
    pub send_community: bool,
    pub send_community_extended: bool,
    pub remove_private_as: RemovePrivateAs,
    /// The name of the import policy.
    pub import_policy: Option<String>,
    /// The name of the export policy.
    pub export_policy: Option<String>,
    /// The families that the config activates.
    pub activated: BTreeSet<Family>,
    /// The families that the config deactivates (`no neighbor activate`).
    pub deactivated: BTreeSet<Family>,
    /// Operationally inactive address families and the rows establishing
    /// that state at either end of the session.
    pub inactive_families: BTreeMap<Family, Vec<SourceSpan>>,
    /// Explicit eBGP transport TTL. The session builder checks transport
    /// evidence before a session can carry routes.
    pub ebgp_multihop: Option<u8>,
    /// A transport override was present but its effect is not established.
    pub connected_check_unknown: bool,
    pub shutdown: bool,
    /// RFC 8326 graceful shutdown of the neighbour. The sent and the
    /// received paths follow the `GshutSend` and `GshutNeighbor` rules of
    /// the BGP profile.
    pub graceful_shutdown: bool,
    pub spans: Vec<SourceSpan>,
}

impl Neighbor {
    /// EVPN types 2 and 5 share one address family for route reflection.
    pub fn client_in(&self, family: Family) -> bool {
        self.reflector_families
            .as_ref()
            .map_or(self.route_reflector_client, |families| {
                families.contains(&family.session())
            })
    }

    /// A neighbour with no option.
    pub fn new(address: IpAddr, remote_as: Asn) -> Neighbor {
        Neighbor {
            address,
            local_address: None,
            remote_as,
            subnet: PeerSubnet::NotKnown,
            third_party_next_hop: None,
            next_hop_unchanged: false,
            local_as: None,
            route_reflector_client: false,
            reflector_families: None,
            next_hop_self: NextHopSelf::Off,
            send_community: false,
            send_community_extended: false,
            remove_private_as: RemovePrivateAs::Off,
            import_policy: None,
            export_policy: None,
            activated: BTreeSet::new(),
            deactivated: BTreeSet::new(),
            inactive_families: BTreeMap::new(),
            ebgp_multihop: None,
            connected_check_unknown: false,
            shutdown: false,
            graceful_shutdown: false,
            spans: Vec::new(),
        }
    }
}

/// A `network` statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub key: RouteKey,
    /// The route-map of the statement.
    pub policy: Option<String>,
    pub spans: Vec<SourceSpan>,
}

/// An EVPN MAC/IP advertisement route that the process of the default VRF
/// originates for a host that the device learned on a local port of a
/// layer 2 VNI (RFC 7432 section 9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacIp {
    /// The key of family [`Family::EvpnMacIp`] with the route
    /// distinguisher of the EVPN instance of the layer 2 VNI.
    pub key: RouteKey,
    /// The MAC address of the host.
    pub mac: [u8; 6],
    /// The layer 2 VNI.
    pub vni: u32,
    /// The next hop: the address of the tunnel end. `None` when it is not
    /// known.
    pub next_hop: Option<IpAddr>,
    /// The export route targets of the EVPN instance and, with symmetric
    /// IRB, of the VRF of the layer 3 VNI (RFC 9135 section 5.1).
    pub route_targets: BTreeSet<AdminValue>,
    /// The router MAC of the tunnel end with symmetric IRB (RFC 9135
    /// section 8.1).
    pub router_mac: Option<[u8; 6]>,
    pub spans: Vec<SourceSpan>,
}

impl MacIp {
    /// The VLAN-based service uses Ethernet tag zero unless specified.
    pub fn nlri(&self) -> RouteKey {
        let tag = self.key.binding.map_or(0, |(tag, _)| tag);
        RouteKey {
            binding: Some((tag, self.mac)),
            ..self.key
        }
    }
}

/// An `aggregate-address` statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aggregate {
    pub key: RouteKey,
    pub summary_only: bool,
    pub as_set: bool,
    pub spans: Vec<SourceSpan>,
}

/// The source protocol of a `redistribute` statement into BGP.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedistSource {
    Connected,
    Static,
    /// The OSPF process of the name, or each OSPF process of the VRF for
    /// `None`.
    Ospf(Option<String>),
}

/// The type of an OSPF route for a redistribution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OspfRouteType {
    /// An intra-area or an inter-area route.
    Internal,
    External1,
    External2,
    NssaExternal1,
    NssaExternal2,
}

/// A `redistribute` statement of a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redistribution {
    /// The unicast family of the statement.
    pub family: Family,
    pub source: RedistSource,
    /// The OSPF route types of a `match` clause. `None` takes the default
    /// of the profile.
    pub ospf_match: Option<BTreeSet<OspfRouteType>>,
    /// The route-map or the route policy of the statement.
    pub policy: Option<String>,
    /// The metric of the statement. The redistributed path has it as its
    /// MED. With none, the MED is the metric of the route.
    pub metric: Option<u32>,
    pub spans: Vec<SourceSpan>,
}

/// Explicit route targets for a single unicast address family.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyRouteTargets {
    pub import: BTreeSet<AdminValue>,
    pub export: BTreeSet<AdminValue>,
    pub evpn_import: BTreeSet<AdminValue>,
    pub evpn_export: BTreeSet<AdminValue>,
}

/// The route distinguisher and the route targets of the VRF of a process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VrfTargets {
    /// An explicit IPv6 scope, including an empty one, overrides the common
    /// target sets. A shared scope needs no additional allocation.
    pub ipv6: Option<Box<FamilyRouteTargets>>,
    /// The route distinguisher of the EVPN IP prefix routes of the VRF.
    pub rd: Option<RouteDistinguisher>,
    /// The route targets that the VRF imports from the other VRFs of the
    /// device.
    pub import: BTreeSet<AdminValue>,
    /// The route targets of the unicast routes that the VRF exports to the
    /// other VRFs of the device.
    pub export: BTreeSet<AdminValue>,
    /// The route targets of the EVPN IP prefix routes that the VRF imports.
    pub evpn_import: BTreeSet<AdminValue>,
    /// The route targets of the EVPN IP prefix routes that the VRF exports.
    pub evpn_export: BTreeSet<AdminValue>,
    /// `advertise l2vpn evpn`: the unicast selections of the VRF are EVPN
    /// IP prefix routes of the process of the default VRF of the device.
    pub advertise_evpn: bool,
    /// Enabled unicast families. An empty set with advertisement enabled
    /// preserves the unrestricted setting of existing programmatic inputs.
    pub advertised_families: BTreeSet<Family>,
    /// The next hop of the EVPN IP prefix routes of the VRF: the address
    /// of the tunnel end of the device. `None` when it is not known.
    pub evpn_next_hop: Option<IpAddr>,
    /// The VRF where the next hops of the EVPN IP prefix routes of the
    /// device resolve, the VRF of the underlay. `None` is the default VRF.
    pub evpn_underlay: Option<String>,
    pub spans: Vec<SourceSpan>,
}

impl VrfTargets {
    pub fn import_for(&self, family: Family) -> &BTreeSet<AdminValue> {
        if let (Family::Ipv6Unicast, Some(v6)) = (family, &self.ipv6) {
            &v6.import
        } else {
            &self.import
        }
    }

    pub fn export_for(&self, family: Family) -> &BTreeSet<AdminValue> {
        if let (Family::Ipv6Unicast, Some(v6)) = (family, &self.ipv6) {
            &v6.export
        } else {
            &self.export
        }
    }

    pub fn evpn_import_for(&self, family: Family) -> &BTreeSet<AdminValue> {
        if let (Family::Ipv6Unicast, Some(v6)) = (family, &self.ipv6) {
            &v6.evpn_import
        } else {
            &self.evpn_import
        }
    }

    pub fn evpn_export_for(&self, family: Family) -> &BTreeSet<AdminValue> {
        if let (Family::Ipv6Unicast, Some(v6)) = (family, &self.ipv6) {
            &v6.evpn_export
        } else {
            &self.evpn_export
        }
    }

    pub fn imports_evpn(&self) -> bool {
        !self.evpn_import.is_empty() || !self.evpn_import_for(Family::Ipv6Unicast).is_empty()
    }

    pub fn leaks_to(&self, to: &Self) -> bool {
        [Family::Ipv4Unicast, Family::Ipv6Unicast]
            .into_iter()
            .any(|f| !self.export_for(f).is_disjoint(to.import_for(f)))
    }

    pub fn advertises(&self, family: Family) -> bool {
        self.advertise_evpn
            && !family.is_evpn()
            && (self.advertised_families.is_empty() || self.advertised_families.contains(&family))
    }
}

/// The policies and lists of a process by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicySet {
    pub policies: BTreeMap<String, RoutePolicy>,
    pub prefix_lists: BTreeMap<String, PrefixList>,
    pub community_lists: BTreeMap<String, CommunityList>,
    pub as_path_lists: BTreeMap<String, AsPathList>,
}

/// The BGP process of one device and VRF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BgpProcess {
    pub device: String,
    pub vrf: String,
    /// The platform of the device. `None` for a platform with no BGP
    /// profile.
    pub platform: Option<Platform>,
    pub asn: Asn,
    /// `None` when the config states no router ID.
    pub router_id: Option<Ipv4Addr>,
    /// `None` takes the router ID (RFC 4456 7).
    pub cluster_id: Option<Ipv4Addr>,
    /// The confederation identifier.
    pub confederation_id: Option<Asn>,
    /// The other member ASs of the confederation.
    pub confederation_peers: BTreeSet<Asn>,
    pub options: BgpOptions,
    /// The neighbours by address.
    pub neighbors: BTreeMap<IpAddr, Neighbor>,
    /// Outside peers whose unobserved alternatives could replace a lost route.
    pub uncovered: BTreeMap<Prefix, BTreeSet<IpAddr>>,
    pub networks: Vec<Network>,
    /// The EVPN MAC/IP advertisement routes of the process of the default
    /// VRF.
    pub mac_ips: Vec<MacIp>,
    /// Type 2 keys whose local attachment cannot be established.
    pub uncertain_attachments: BTreeMap<RouteKey, String>,
    pub aggregates: Vec<Aggregate>,
    pub redistributions: Vec<Redistribution>,
    /// `default-information originate`, by unicast address family: a
    /// redistribution can offer a default route for each listed family.
    pub default_originate: BTreeSet<Family>,
    pub targets: VrfTargets,
    pub policy: PolicySet,
    pub spans: Vec<SourceSpan>,
}

impl BgpProcess {
    /// A process with no neighbour, origination or policy.
    pub fn new(
        device: impl Into<String>,
        vrf: impl Into<String>,
        platform: Option<Platform>,
        asn: Asn,
        router_id: impl Into<Option<Ipv4Addr>>,
    ) -> BgpProcess {
        BgpProcess {
            device: device.into(),
            vrf: vrf.into(),
            platform,
            asn,
            router_id: router_id.into(),
            cluster_id: None,
            confederation_id: None,
            confederation_peers: BTreeSet::new(),
            options: BgpOptions::default(),
            neighbors: BTreeMap::new(),
            uncovered: BTreeMap::new(),
            networks: Vec::new(),
            mac_ips: Vec::new(),
            uncertain_attachments: BTreeMap::new(),
            aggregates: Vec::new(),
            redistributions: Vec::new(),
            default_originate: BTreeSet::new(),
            targets: VrfTargets::default(),
            policy: PolicySet::default(),
            spans: Vec::new(),
        }
    }

    /// The BGP profile with the process-wide policy action applied.
    pub fn profile(&self) -> Option<BgpProfile> {
        let mut profile = BgpProfile::of(self.platform?);
        if profile.platform == Platform::Nxos && self.options.permit_undefined_policy {
            profile.undefined_policy = UndefinedPolicy::NoPolicy;
            profile.redistribute.undefined_permits = true;
        }
        Some(profile)
    }

    /// The cluster ID: the configured one or the router ID. `None` when
    /// neither is known.
    pub fn cluster_id(&self) -> Option<Ipv4Addr> {
        self.cluster_id.or(self.router_id)
    }

    /// The kind of the session to `n`. The session is iBGP when the remote
    /// AS is the `local-as` of the neighbour, or the AS of the process with
    /// no `local-as` or with `dual-as`. It is
    /// confederation eBGP when the remote AS is another member AS of the
    /// confederation, and eBGP otherwise.
    pub fn session_kind(&self, n: &Neighbor) -> SessionKind {
        let local = n.local_as.map_or(self.asn, |l| l.asn);
        if n.remote_as == local
            || (n.local_as.is_some_and(|l| l.dual_as) && n.remote_as == self.asn)
        {
            SessionKind::Ibgp
        } else if self.confederation_id.is_some() && self.confederation_peers.contains(&n.remote_as)
        {
            SessionKind::ConfedEbgp
        } else {
            SessionKind::Ebgp
        }
    }

    /// The families of the session to `n`: the activated families, and
    /// IPv4 unicast when it is active by default and not deactivated. `None`
    /// when that default decides and is not known for the platform.
    pub fn families(&self, n: &Neighbor) -> Option<BTreeSet<Family>> {
        let mut out = n.activated.clone();
        out.retain(|f| !n.inactive_families.contains_key(f));
        if out.contains(&Family::Ipv4Unicast)
            || n.deactivated.contains(&Family::Ipv4Unicast)
            || n.inactive_families.contains_key(&Family::Ipv4Unicast)
        {
            return Some(out);
        }
        let default = self
            .options
            .default_ipv4_unicast
            .or_else(|| self.profile().and_then(|p| p.default_ipv4_unicast))?;
        if default {
            out.insert(Family::Ipv4Unicast);
        }
        Some(out)
    }
}
