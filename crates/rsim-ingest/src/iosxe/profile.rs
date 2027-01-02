//! The vendor behaviour profile of IOS-XE.

use crate::gate::{Entry, Scope};
use crate::nxos::config::AceWords;
use crate::nxos::config::OptionArgs::{Flags, Operator, Words};
use rsim_core::{SourceSpan, VrfId};
use rsim_functions::{PortTranslation, RouteProtocol, RuleAction, UnzonedInterface, VendorProfile};
use rsim_routing::{DefaultRules, ThroughDefault};

use crate::nxos::names::Types;
use crate::scenario::ImpactDomain::{Bgp, Filter, ForwardingOnly, Igp, L2Topology, LinkAttributes};
use crate::scenario::ImpactTable;
use crate::scenario::{LineRule, MergeRules};
use crate::session_check::FilterRules;

/// Release-specific defaults from an unambiguous show version record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Catalyst {
    C9500Xe179,
    C9300Xe179,
    C9300Xe1714,
}

pub(crate) fn catalyst(bytes: &[u8], file: &str) -> Option<(Catalyst, SourceSpan)> {
    let rows = super::state::parse_command("show version", bytes, file).ok()?;
    let mut records = rows.records();
    let (row, span) = records.next()?;
    if records.next().is_some() {
        return None;
    }
    let mut release = rows.text(row, "VERSION").split('.');
    if release.next()? != "17" {
        return None;
    }
    let minor = release.next()?.parse::<u8>().ok()?;
    let mut models = rows.list(row, "HARDWARE").into_iter();
    let classify = |model: &str| match (model.split('-').next()?, minor) {
        ("C9500" | "C9500X", 9) => Some(Catalyst::C9500Xe179),
        ("C9300", 9) => Some(Catalyst::C9300Xe179),
        ("C9300", 14) => Some(Catalyst::C9300Xe1714),
        _ => None,
    };
    let first = classify(&models.next()?)?;
    models
        .all(|m| classify(&m) == Some(first))
        .then_some((first, span))
}

/// Catalyst 9500, IOS XE 17.9, Layer 2 Configuration Guide, page 20.
/// Catalyst 9300, IOS XE 17.9, Layer 2/3 Commands, pathcost method.
pub(crate) fn long_path_cost(model: Catalyst) -> Option<bool> {
    match model {
        Catalyst::C9500Xe179 => Some(true),
        Catalyst::C9300Xe179 => Some(false),
        Catalyst::C9300Xe1714 => None,
    }
}

/// Cisco document 24330,
/// "Spanning Tree Port Cost Calculation", gives the IOS short table
/// and the recalculation rule for a channel member failure. The long
/// method uses the aggregate bit rate. Do not interpolate short costs.
pub(crate) fn channel_cost(member_mbps: u64, active: usize, long: bool) -> Option<u32> {
    let mbps = member_mbps.checked_mul(active.try_into().ok()?)?;
    if long {
        return Some((20_000_000_u64.checked_div(mbps)?).clamp(1, 200_000_000) as u32);
    }
    match (member_mbps, active) {
        (10, 1) => Some(100),
        (100, 1) => Some(19),
        (1000, 1) => Some(4),
        (1000, 2) => Some(3),
        (1000, 3..=7) | (10_000, 1) => Some(2),
        (1000, 8) | (10_000, 2) => Some(1),
        _ => None,
    }
}

/// The VRF of an interface with no `vrf forwarding` line, and of the global
/// table of `show ip route vrf *`: "Forwarding table | The default for an
/// interface is the global routing table", table "Default VRF
/// Configuration" of the chapter "Configuring Multi-VRF CE" of the "IP
/// Routing Configuration Guide, Cisco IOS XE Cupertino 17.9.x (Catalyst
/// 9300 Switches)"
/// (<https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-9/configuration_guide/rtng/b_179_rtng_9300_cg/configuring_multi_vrf_ce.html>).
/// The name `default` is the name of the global table in the twin.
pub const DEFAULT_VRF: &str = "default";

/// True if a BGP neighbour of the global table is active in IPv4 unicast
/// with no `neighbor <peer> activate` line, unless the config has `no bgp
/// default ipv4-unicast`: "Routing information for the IPv4 unicast address
/// family is advertised by default for each BGP routing session configured
/// with the neighbor remote-as router configuration command unless you
/// configure the no bgp default ipv4-unicast router configuration command",
/// section "Customizing a BGP Peer" of "IP Routing Configuration Guide,
/// Cisco IOS XE 17.x", chapter "BGP 4"
/// (<https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/ip-routing/b-ip-routing/m_irg-bgp4.html>).
pub const BGP_DEFAULT_IPV4_UNICAST: bool = true;

/// IOS XE Everest 16.6, "Peer Policy Templates". Direct settings take
/// priority. Both readers fill missing settings from higher sequences first.
pub(super) fn peer_policy_order(sequence: u32) -> u32 {
    match sequence {
        0 => 0,
        n => u32::MAX - n,
    }
}

/// Cisco IOS-XE on a router.
///
/// - `acl_default`: a packet that matches no entry of an IPv4 access list
///   is denied. The chapter "IP Access List Overview" of the IOS XE security
///   configuration guide gives the implicit deny.
/// - `snat_port`: a successful Basic NAT binding changes only the
///   address (RFC 3022 sections 2.1 and 4.1). Only `overload` requests PAT.
///   See IOS XE 17.x, Configuring Dynamic Translation of Inside Source
///   Addresses and Overloading of Inside Global Addresses.
/// - The order of the ACLs, the route lookup and the NAT: the Cisco document
///   "Understand the NAT Order of Operation", sections "Inside-to-Outside"
///   and "Outside-to-Inside"
///   (<https://www.cisco.com/c/en/us/support/docs/ip/network-address-translation-nat/6209-5.html>).
/// - The VRF of an interface with no `vrf forwarding` line is [`DEFAULT_VRF`].
pub fn profile() -> VendorProfile {
    VendorProfile {
        name: "iosxe".to_string(),
        acl_default: RuleAction::Deny,
        firewall_default: RuleAction::Deny,
        unzoned_interface: UnzonedInterface::Unknown,
        snat_port: PortTranslation::Preserve,
        intra_zone_default: None,
        default_vrf: Some(VrfId::new(DEFAULT_VRF)),
        processing_delay_ns: None,
        source: vec![
            SourceSpan::line(
                "Cisco IOS XE Security Configuration Guide: IP Access List Overview",
                1,
            ),
            SourceSpan::line(
                "https://www.cisco.com/c/en/us/support/docs/ip/network-address-translation-nat/6209-5.html",
                1,
            ),
        ],
    }
}

/// The platform name of IOS-XE in the template index.
pub const PLATFORM: &str = "cisco_ios";

/// The words after the match of an IPv4 ACL entry, from the command
/// `permit (IP)` of the Cisco IOS Security Command Reference. The match
/// options narrow the match set. `log` and `log-input` change neither the
/// match set nor the action. Each other word makes the entry an unhandled
/// rule for its packets. Not confirmed against a device.
pub const ACE_WORDS: AceWords = AceWords {
    // Cisco IOS XE 17.x, Creating an IP Access List and Applying It
    // to an Interface, "Filtering Packets Based on TCP Flags".
    bare_flags_any: true,
    // Cisco IOS XE 17, ACLs Configuration Guide, Access Control Lists, IP fragments.
    permit_later: true,
    narrow: &[
        ("dscp", Words(1)),
        ("precedence", Words(1)),
        ("tos", Words(1)),
        ("fragments", Words(0)),
        ("time-range", Words(1)),
        ("option", Words(1)),
        ("ttl", Operator),
        ("ack", Words(0)),
        ("fin", Words(0)),
        ("psh", Words(0)),
        ("rst", Words(0)),
        ("syn", Words(0)),
        ("urg", Words(0)),
        ("match-any", Flags),
        ("match-all", Flags),
    ],
    inert: &[("log", Words(0)), ("log-input", Words(0))],
};

/// The interface types of IOS-XE with their short forms, in lower case.
pub const INTERFACE_TYPES: Types = &[
    ("gigabitethernet", &["gi", "gig", "ge"]),
    ("twogigabitethernet", &["tw"]),
    ("fivegigabitethernet", &["fi"]),
    ("tengigabitethernet", &["te", "ten"]),
    ("twentyfivegige", &["twe"]),
    ("fortygigabitethernet", &["fo"]),
    ("hundredgige", &["hu"]),
    ("fastethernet", &["fa"]),
    ("appgigabitethernet", &["ap"]),
    ("port-channel", &["po"]),
    ("loopback", &["lo"]),
    ("vlan", &["vl"]),
    ("tunnel", &["tu"]),
    ("bdi", &["bd"]),
    ("null", &["nu"]),
];

/// An interface with no `shutdown` line is administratively up: "Port
/// enable state | All ports are enabled", table "Default Layer 2 Ethernet
/// Interface Configuration", section "Default Ethernet Interface
/// Configuration" of the chapter "Configuring Interface Characteristics" of
/// the "Interface and Hardware Components Configuration Guide, Cisco IOS XE
/// Dublin 17.12.x (Catalyst 9300 Switches)"
/// (<https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/int_hw/b_1712_int_and_hw_9300_cg/configuring_interface_characteristics.html>).
pub const UP_WITHOUT_SHUTDOWN: bool = true;

/// A static NAT rule with no port keeps the port. The section "Address Only
/// Translation" of the chapter "Configuring Network Address Translation" of
/// the "IP Addressing Services Configuration Guide, Cisco IOS XE 17.14.x
/// (Catalyst 9300 Switches)"
/// (<https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/configuration_guide/ip/b_1714_ip_9300_cg/configuring_network_address_translation.html>)
/// translates "only the address fields" and "not the transport ports" for a
/// rule of the type `ip nat inside source static local-ip global-ip`.
pub const STATIC_NAT_KEEPS_PORT: bool = true;

/// IOS-XE keeps state only for a NAT translation, and a flow that no rule
/// translates gets no session. The chapter "Configuring Network Address
/// Translation" of the "IP Addressing Services Configuration Guide, Cisco
/// IOS XE 17.14.x (Catalyst 9300 Switches)", section "Using Network Address
/// Translation to Route Packets to the Outside Network (Inside Source
/// Address Translation)"
/// (<https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/configuration_guide/ip/b_1714_ip_9300_cg/configuring_network_address_translation.html>),
/// states "The NAT module inserts a fully qualified flow entry corresponding
/// to the translated packet, into its translation database" and "The packet
/// gets forwarded without any address translation in the absence of a
/// successful rule match". The stateful zone-based firewall is not lowered.
/// `iosxe/table.rs` has no entry for `zone security`, `zone-pair security`,
/// `policy-map type inspect` and `zone-member security`, so they are
/// unhandled. A `zone-member security` line makes each packet `Unknown` at
/// the input and the output ACL of its interface, and `zone-pair security`
/// has the gate scope of the device.
pub const KEEPS_UNTRANSLATED_FLOWS: bool = false;

/// The words of `show interfaces`: the interface state and the line
/// protocol state.
pub const STATE_UP: &str = "up";
pub const STATE_DOWN: &str = "down";
pub const STATE_ADMIN_DOWN: &str = "administratively down";

/// The age of an ARP row of an address of the router itself in
/// `show ip arp`. Such a row is not a neighbour.
pub const ARP_OWN_AGE: &str = "-";

/// The flags of a route line of `show ip route` that the lowering does not
/// model: a next hop override and an override from PfR. The route of such a
/// line is not read.
pub const ROUTE_FLAGS_NOT_LOWERED: &[&str] = &["%", "p"];

/// The header line of the route table of a VRF in `show ip route vrf *`.
/// The routes before the first such line are the global table.
pub const VRF_HEADER: &str = "Routing Table:";

/// The lines that start the header of a route table: the code legend and
/// the gateway of last resort.
pub const TABLE_HEADERS: &[&str] = &["Codes:", "Gateway of last resort"];

/// The HSRP state word of the active router in `show standby` and
/// `show standby brief`, in lower case.
pub const HSRP_ACTIVE: &str = "active";

/// The HSRP state words of a router that is not the active router, in lower
/// case. Each other word is a state that is not known.
pub const HSRP_NOT_ACTIVE: &[&str] = &["standby", "speak", "listen", "init"];

/// The VRRP state word of the master in `show vrrp` and `show vrrp brief`,
/// in lower case.
pub const VRRP_MASTER: &str = "master";

/// The VRRP state words of a router that is not the master, in lower case.
/// Each other word is a state that is not known.
pub const VRRP_NOT_MASTER: &[&str] = &["backup", "init"];

/// The interface types that cannot end a link, in lower case.
pub const NO_LINK: &[&str] = &["loopback", "null", "tunnel", "vlan", "bdi"];

/// VLAN 1 is the default VLAN of a Catalyst switch and exists with no
/// `vlan` line: "VLAN 1 is the default VLAN and is created during system
/// initialization", chapter "Configuring VLANs" of the "VLAN Configuration
/// Guide, Cisco IOS XE 17.14.x (Catalyst 9300 Switches)"
/// (<https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/configuration_guide/vlan/b_1714_vlan_9300_cg/configuring_vlans.html>).
/// The VLAN of an access port and the native VLAN of a trunk with no line:
/// "VLAN 1 (Layer 2 interfaces only)", the table of [`UP_WITHOUT_SHUTDOWN`].
pub const DEFAULT_VLAN: u16 = 1;

/// The native VLANs whose untagged frames a trunk drops when its allowed
/// VLANs do not hold the native VLAN. No IOS XE document states it, and an
/// untagged frame on such a trunk is `Unknown`.
pub const UNTAGGED_DROP_VLANS: &[u16] = &[];

/// The VTP modes in which the running config holds the VLANs of a switch:
/// "If the VTP mode is transparent, they are also saved in the device
/// running configuration file", the chapter of [`DEFAULT_VLAN`], and "A
/// device in VTP off mode functions in the same manner as a VTP transparent
/// device", section "VTP Modes" of the chapter "Configuring VTP" of the
/// "VLAN Configuration Guide, Cisco IOS XE 17.17.x (Catalyst 9300)"
/// (<https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-17/configuration_guide/vlan/b_1717_vlan_9300_cg/configuring_vtp.html>).
/// In the modes `server` and `client`, and with no `vtp mode` line, the
/// section `vlans` (`show vlan brief`) gives the VLANs, and with no such
/// section the VLANs of a switch port are not known.
pub const VTP_MODES_WITH_VLAN_LINES: &[&str] = &["transparent", "off"];

/// The status word of a VLAN that forwards in `show vlan brief`, in lower
/// case. A VLAN with another status, such as `act/lshut` or `suspended`,
/// except [`VLAN_UNSUPPORTED`], makes each port that carries it `Unknown`.
/// Not confirmed against a device.
pub const VLAN_ACTIVE: &str = "active";

/// The status word in `show vlan brief` of a reserved VLAN that the switch
/// does not support, such as 1002 to 1005. Such a VLAN is not a VLAN of the
/// switch, so a trunk with no allowed list does not carry it. Not confirmed
/// against a device.
pub const VLAN_UNSUPPORTED: &str = "act/unsup";

// Cisco IOS XE 17.x, Configuring Spanning Tree Protocol, Port Priority.
pub(crate) const STP_PRIORITY_STEP: u16 = 16;

/// The port state words of `show spanning-tree` of a port that forwards,
/// in lower case.
pub const STP_FORWARDING: &[&str] = &["fwd"];

/// The port state words of `show spanning-tree` of a port that does not
/// forward: blocking, listening, learning, broken and disabled, in lower
/// case. Each other word is a state that is not known. Not confirmed
/// against a device.
pub const STP_NOT_FORWARDING: &[&str] = &["blk", "lis", "lrn", "bkn", "dis"];

/// The start of the header of an MST instance in `show spanning-tree`. The
/// section does not give the VLANs of an instance.
pub const STP_MST_HEADER: &str = "MST";

/// The word of `show standby` for the router itself as the active router.
pub const HSRP_LOCAL: &str = "local";

/// The line before the answer of a VRF in the section `arp_vrfs`, and the
/// end of that line for a VRF whose command failed.
pub const ARP_VRF_LINE: &str = "VRF: ";
pub const ARP_VRF_FAILED: &str = " failed";

/// A switch port with a `switchport` line and no `switchport mode` line
/// negotiates its mode with its neighbour (DTP), so its mode is not known:
/// "the default switchport mode is dynamic auto", section "Default IEEE
/// 802.1Q Tunneling Configuration" of the chapter "Configuring IEEE 802.1Q
/// Tunneling" of the "Layer 2 Configuration Guide, Cisco IOS XE 17.15.x
/// (Catalyst 9300 Switches)" (<https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-15/configuration_guide/lyr2/b_1715_lyr2_9300_cg/configuring_ieee_802_1q_tunneling.html>).
pub const MODE_WITHOUT_LINE: &str = "no switchport mode line, mode negotiated";

/// The route codes of `show ip route` of a route that a routing protocol
/// gave. The codes are case-sensitive: `o` is ODR, a learned route of
/// another protocol. Each code that is not here and not in
/// [`STATIC_CODES`] is a learned route of another protocol.
pub const LEARNED_CODES: &[(&str, RouteProtocol)] = &[
    ("B", RouteProtocol::Bgp),
    ("O", RouteProtocol::Ospf),
    ("i", RouteProtocol::Isis),
    ("D", RouteProtocol::Eigrp),
    ("R", RouteProtocol::Rip),
];

/// The route codes of a route that no routing protocol gave: `S`, a static
/// route, and `U`, a per-user static route.
pub const STATIC_CODES: &[&str] = &["S", "U"];

/// The rules of `cfg` for the next hop of a computed route whose longest
/// match is a default route. A collected route resolves the way the device
/// shows it.
///
/// - An IPv4 static route follows `observed`, the rules that the collected
///   route table of the device shows ([`crate::resolve::observed_rules`]).
/// - An IPv6 static route does not resolve through a default route. The
///   line `ipv6 route static resolve default` makes it resolve.
/// - A route of each other kind in `vrf` resolves through a default route,
///   and follows the `bgp nexthop route-map` lines of the VRF
///   (`Config::bgp_nexthop`) if it has one ([`other_rule`]).
pub fn computed_through_default(
    cfg: &super::config::Config,
    vrf: &str,
    observed: DefaultRules,
) -> DefaultRules {
    DefaultRules {
        static_ipv4: observed.static_ipv4,
        static_ipv6: cfg.ipv6_resolve_default.is_some().into(),
        other: other_rule(
            cfg.bgp_nexthop
                .get(vrf)
                .copied()
                .unwrap_or(ThroughDefault::Resolves),
            observed.other,
        ),
    }
}

/// The rule `config` of the config for a route of a kind other than static,
/// `NotKnown` if it is `DoesNotResolve` and the collected route table shows
/// `Resolves` (`observed`).
pub fn other_rule(config: ThroughDefault, observed: ThroughDefault) -> ThroughDefault {
    match (config, observed) {
        (ThroughDefault::DoesNotResolve, ThroughDefault::Resolves) => ThroughDefault::NotKnown,
        _ => config,
    }
}

/// The encapsulations of `show interfaces` whose MTU is the layer 3 MTU:
/// the MTU of IOS-XE holds no Ethernet header and no 802.1Q tag. Not
/// confirmed against a device.
pub const MTU_ENCAPSULATIONS: &[&str] = &["ARPA", "802.1Q Virtual LAN"];

/// IOS XE 16, IP Access List Entry Sequence Numbering, "Sequence
/// Numbering Behavior". Named IPv4 lists start at 10 and advance by 10.
pub(crate) const ACL_SEQUENCE_STEP: u64 = 10;

/// The merge rules of an IOS-XE running config for a `merge-snippet` layer.
///
/// - A running config holds the lines of `kept_negations` as lines. It
///   holds no `no shutdown` line.
/// - A new entry of an ACL with no sequence number is the last entry.
/// - A `standby` or `vrrp` line of a group takes the place of the line of
///   the same group with the same command word, and a `track` line the
///   line of the same group and object. A secondary virtual address is
///   added.
pub const MERGE: MergeRules = MergeRules {
    negation: "no",
    indent: 1,
    last_line: Some("end"),
    lines: &[
        ("interface */lacp max-bundle ..", LineRule::Replace(2)),
        ("spanning-tree vlan * priority *", LineRule::Replace(4)),
        ("spanning-tree priority *", LineRule::Replace(2)),
        ("interface */spanning-tree cost *", LineRule::Replace(2)),
        (
            "interface */spanning-tree port-priority *",
            LineRule::Replace(2),
        ),
        (
            "interface */spanning-tree vlan * cost *",
            LineRule::Replace(4),
        ),
        (
            "interface */spanning-tree vlan * port-priority *",
            LineRule::Replace(4),
        ),
        ("interface */channel-group ..", LineRule::Replace(1)),
        ("interface */port-channel min-links *", LineRule::Replace(2)),
        ("interface */lacp min-bundle *", LineRule::Replace(2)),
        ("description ..", LineRule::Replace(1)),
        ("mtu ..", LineRule::Replace(1)),
        ("ip mtu ..", LineRule::Replace(2)),
        ("hostname ..", LineRule::Replace(1)),
        ("interface */ip address * * secondary", LineRule::Add),
        ("interface */ip address ..", LineRule::Replace(2)),
        ("interface */ip directed-broadcast ..", LineRule::Replace(2)),
        ("interface */ipv6 address ..", LineRule::Add),
        ("interface */ipv6 enable", LineRule::Same),
        ("interface */vrf forwarding ..", LineRule::Replace(2)),
        ("interface */ip ospf cost ..", LineRule::Replace(3)),
        ("interface */ip ospf network ..", LineRule::Replace(3)),
        ("interface */ip ospf priority ..", LineRule::Replace(3)),
        ("interface */ip access-group * in", LineRule::Same),
        ("interface */ip access-group * out", LineRule::Same),
        ("interface */zone-member security ..", LineRule::Replace(2)),
        ("interface */standby version ..", LineRule::Replace(2)),
        ("interface */standby * ip * secondary", LineRule::Add),
        ("interface */standby * track ..", LineRule::Replace(4)),
        ("interface */standby * ..", LineRule::Replace(3)),
        ("interface */vrrp * ip * secondary", LineRule::Add),
        ("interface */vrrp * track ..", LineRule::Replace(4)),
        ("interface */vrrp * ..", LineRule::Replace(3)),
        ("interface */switchport autostate exclude", LineRule::Same),
        ("interface */switchport mode ..", LineRule::Replace(2)),
        (
            "interface */switchport access vlan ..",
            LineRule::Replace(3),
        ),
        (
            "interface */switchport trunk native vlan ..",
            LineRule::Replace(4),
        ),
        (
            "interface */switchport trunk allowed vlan add ..",
            LineRule::Add,
        ),
        (
            "interface */switchport trunk allowed vlan ..",
            LineRule::Group(4),
        ),
        (
            "ip access-list ../permit ..",
            LineRule::Implicit(ACL_SEQUENCE_STEP),
        ),
        (
            "ip access-list ../deny ..",
            LineRule::Implicit(ACL_SEQUENCE_STEP),
        ),
        ("ip access-list ../remark ..", LineRule::Add),
        ("ip access-list ../* permit ..", LineRule::Ordered),
        ("ip access-list ../* deny ..", LineRule::Ordered),
        ("ip access-list ../* remark ..", LineRule::Ordered),
        ("interface */ipv6 traffic-filter * in", LineRule::Same),
        ("interface */ipv6 traffic-filter * out", LineRule::Same),
        (
            "ipv6 access-list ../sequence * permit ..",
            LineRule::Ordered,
        ),
        ("ipv6 access-list ../sequence * deny ..", LineRule::Ordered),
        ("ipv6 access-list ../permit ..", LineRule::Add),
        ("ipv6 access-list ../deny ..", LineRule::Add),
        ("ipv6 access-list ../remark ..", LineRule::Add),
        ("ip prefix-list * seq * ..", LineRule::Replace(5)),
        ("ip route ..", LineRule::Add),
        ("ipv6 route ..", LineRule::Add),
        ("router bgp ..", LineRule::Single(2)),
        ("router-id ..", LineRule::Replace(1)),
        ("bgp router-id ..", LineRule::Replace(2)),
        ("neighbor * remote-as ..", LineRule::Replace(3)),
        ("neighbor * update-source ..", LineRule::Replace(3)),
        ("neighbor * description ..", LineRule::Replace(3)),
        ("neighbor * route-map * in", LineRule::Replace(2)),
        ("neighbor * route-map * out", LineRule::Replace(2)),
        ("network ..", LineRule::Add),
        ("passive-interface ..", LineRule::Add),
        ("route-map */set local-preference ..", LineRule::Replace(2)),
        ("route-map */set metric ..", LineRule::Replace(2)),
        ("route-map */set weight ..", LineRule::Replace(2)),
    ],
    kept_negations: &[
        "no autostate",
        "no ip address",
        "no switchport",
        "no ip redirects",
        "no ip proxy-arp",
    ],
};

/// The impact domains of the stanzas of IOS-XE.
pub const IMPACT: &ImpactTable = &[
    ("interface */standby * preempt ..", &[ForwardingOnly]),
    ("interface */vrrp * preempt ..", &[ForwardingOnly]),
    ("interface */vrrp * priority *", &[ForwardingOnly]),
    ("router bgp ..", &[Bgp]),
    ("router ospf ..", &[Igp]),
    ("router ospfv3 ..", &[Igp]),
    ("interface */ip ospf ..", &[Igp]),
    ("interface */ospfv3 ..", &[Igp]),
    ("route-map ..", &[ForwardingOnly, Igp, Bgp]),
    ("ip prefix-list ..", &[Igp, Bgp]),
    ("ipv6 prefix-list ..", &[Igp, Bgp]),
    ("ip community-list ..", &[Bgp]),
    ("ip as-path access-list ..", &[Bgp]),
    (
        "object-group network ..",
        &[Filter, ForwardingOnly, Igp, Bgp],
    ),
    ("ip access-list ..", &[Filter, ForwardingOnly, Igp, Bgp]),
    ("ipv6 access-list ..", &[Filter, ForwardingOnly, Igp, Bgp]),
    ("access-list ..", &[Filter, ForwardingOnly, Igp, Bgp]),
    ("interface */ip access-group ..", &[Filter]),
    ("interface */ipv6 traffic-filter ..", &[Filter]),
    ("interface */zone-member ..", &[Filter]),
    ("zone security ..", &[Filter]),
    ("zone-pair ..", &[Filter]),
    ("class-map ..", &[Filter, ForwardingOnly]),
    ("policy-map ..", &[Filter, ForwardingOnly]),
    ("ip nat ..", &[ForwardingOnly]),
    ("interface */ip nat ..", &[ForwardingOnly]),
    ("vlan ..", &[L2Topology]),
    (
        "interface */switchport autostate exclude",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    (
        "interface */no switchport autostate exclude",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    ("interface */switchport ..", &[L2Topology]),
    ("spanning-tree ..", &[L2Topology]),
    ("no spanning-tree vlan *", &[L2Topology]),
    ("interface */spanning-tree ..", &[L2Topology]),
    ("interface */channel-group ..", &[L2Topology]),
    // A gateway priority can change the virtual MAC owner.
    ("interface */standby * priority *", &[ForwardingOnly]),
    (
        "interface */no switchport",
        &[L2Topology, ForwardingOnly, Igp, Bgp],
    ),
    (
        "interface */encapsulation ..",
        &[L2Topology, ForwardingOnly, Igp, Bgp],
    ),
    ("interface */port-channel min-links *", &[L2Topology]),
    ("interface */lacp min-bundle *", &[L2Topology]),
    ("interface */lacp max-bundle ..", &[L2Topology]),
    ("interface */mtu ..", &[LinkAttributes]),
    ("interface */ip mtu ..", &[LinkAttributes]),
    ("interface */speed ..", &[LinkAttributes]),
    ("interface */duplex ..", &[LinkAttributes]),
    ("interface */bandwidth ..", &[LinkAttributes]),
    ("interface */ip address ..", &[ForwardingOnly, Igp, Bgp]),
    ("interface */no ip address", &[ForwardingOnly, Igp, Bgp]),
    ("interface */ip directed-broadcast ..", &[ForwardingOnly]),
    ("interface */no ip directed-broadcast", &[ForwardingOnly]),
    ("interface */ipv6 address ..", &[ForwardingOnly, Igp, Bgp]),
    ("interface */ipv6 enable", &[ForwardingOnly, Igp, Bgp]),
    ("interface */vrf forwarding ..", &[ForwardingOnly, Igp, Bgp]),
    (
        "interface */autostate",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    (
        "interface */no autostate",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    (
        "interface */shutdown",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    ("ip route ..", &[ForwardingOnly, Igp, Bgp]),
    ("ipv6 route ..", &[ForwardingOnly, Igp, Bgp]),
    ("ipv6 unicast-routing", &[ForwardingOnly, Igp, Bgp]),
    ("no ipv6 unicast-routing", &[ForwardingOnly, Igp, Bgp]),
    ("vrf definition ..", &[ForwardingOnly, Igp, Bgp]),
    ("hostname ..", &[]),
    ("banner ..", &[]),
    ("logging ..", &[]),
    ("ntp ..", &[]),
    ("snmp-server ..", &[]),
    ("username ..", &[]),
    ("line ..", &[]),
    ("aaa ..", &[]),
    ("clock ..", &[]),
    ("interface */description ..", &[]),
];

/// The rules of the filters of IOS-XE for the check of the sessions.
pub const FILTERS: FilterRules = FilterRules {
    stateless: true,
    before_route: true,
    own_packets: &[
        "control-plane ..",
        "ip access-list match-local-traffic",
        "ipv6 access-list match-local-traffic",
    ],
    own_packets_with: &[],
    open_mode: "connection-mode",
};

/// The TPID of both tags of a sub-interface with `encapsulation dot1Q
/// <outer> second-dot1q <inner>`: 0x8100. "IEEE 802.1Q-in-Q VLAN Tag
/// Termination", Cisco IOS configuration guide, section "Configuring the
/// Interfaces for IEEE 802.1Q-in-Q VLAN Tag Termination", where the line
/// `dot1q tunneling ethertype` sets the outer Ethertype for peers that use
/// 0x9100 or 0x9200, and 0x8100 is the default. That line is unhandled, and
/// a sub-interface takes the unhandled lines of its parent port.
pub const SECOND_DOT1Q_TPID: u16 = rsim_core::bits::TPID_8021Q;

/// The TPIDs of a VLAN tag that a port of IOS-XE reads: 0x8100, the default
/// Ethertype of the line `dot1q tunneling ethertype` in the source of
/// [`SECOND_DOT1Q_TPID`]. That line is unhandled. A frame with another TPID
/// is `Unknown`.
pub const PORT_TPIDS: &[u16] = &[SECOND_DOT1Q_TPID];

/// The tag rules of a switch port of IOS-XE. A frame of VLAN 0 goes to the
/// native VLAN on a trunk and is dropped on an access port: "Troubleshoot
/// Unknown Protocol Drops in Catalyst 9000 Switches", Cisco document
/// 224586. The access port rule does not hold with `switchport voice vlan
/// dot1p`, a line that the lowering does not read. A frame with the tag of
/// the native VLAN is `Unknown` on a trunk and on an access port. On a trunk
/// with no `vlan dot1q tag native` line, "Cisco Catalyst 9000 Series
/// Switches, IOS XE Layer 2 Configuration Guide", chapter "Configuring VLAN
/// Trunks", states that a trunk takes the untagged frames and the frames
/// tagged with the native VLAN, and the Silicon One switches C9500X and
/// C9600X drop such a frame in the defects CSCvv89010 and CSCww08111. The
/// twin does not know the hardware model of a switch. A trunk with the `vlan
/// dot1q tag native` line is not lowered.
pub fn port_tags(trunk: bool, native: Option<u16>) -> rsim_functions::TagRules {
    let mut t = rsim_functions::TagRules::not_known(PORT_TPIDS, native);
    if trunk {
        t.priority_tagged = rsim_functions::TagAction::Native;
    } else {
        t.priority_tagged = rsim_functions::TagAction::Drop;
    }
    t
}

/// The TPID of the tag that a `dot1q-tunnel` port pushes: 0x8100. Cisco
/// document 217726, "Configure and Troubleshoot QinQ and L2PT on Catalyst
/// 9000 Switches"
/// (<https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-switch/217726-configure-and-verify-and-troubleshoot-qi.html>),
/// calls the added tag "the second IEEE 802.1Q tag of the
/// SVLAN" and states no TPID; 0x8100 is the TPID of an IEEE 802.1Q tag.
/// The same document: "a switchport configured in 802.1Q tunnel mode
/// accepts traffic with 802.1Q tags too", "The SVLAN tag is added to the
/// received VLAN stack", and the tunnel port at the far end "strips off the
/// SVLAN tag" and keeps the customer tag. A frame with 2 tags on a tunnel
/// port is `Unknown`. The switch forwards a frame with 2 tags by its outer
/// tag in the VLAN of a tunnel port, and a trunk keeps the inner tag of
/// such a frame: "The double-tagged traffic is forwarded by L2 in the
/// provider network based only on SVLAN Media Access Control (MAC) table
/// information", section "Network Diagram". In each other VLAN a frame with
/// 2 tags is `Unknown`.
pub const TUNNEL_TPID: u16 = rsim_core::bits::TPID_8021Q;

/// True: a `dot1q-tunnel` port puts an untagged frame in its access VLAN.
/// Section "IEEE 802.1Q Tunnel Ports in a Service Provider Network" of
/// the chapter "Configuring IEEE 802.1Q Tunneling" of
/// [`MODE_WITHOUT_LINE`]: the packets of a tunnel port "are treated as untagged
/// packets, whether they are untagged or already tagged with IEEE 802.1Q
/// headers", and "The packets are encapsulated with the metro tag VLAN ID
/// (set to the access VLAN of the tunnel port)". Not confirmed against a
/// device.
pub const TUNNEL_TAKES_UNTAGGED: bool = true;

/// A VLAN mapping of IOS-XE needs no line other than its own. "Layer 2
/// Configuration Guide, Cisco IOS XE 17.9.x (Catalyst 9300 Switches)",
/// chapter "Configuring VLAN Mapping": `switchport vlan mapping <vlan-id>
/// <translated-id>` on a trunk maps the customer VLAN to the translated
/// VLAN at the ingress, and "Symmetrical mapping to the customer C-VLAN
/// occurs when packets exit the port". No section states the handling of a
/// frame with the tag of the translated VLAN, and it is `Unknown`. A
/// selective mapping with `dot1q-tunnel` pushes the service tag on ingress
/// and removes it on egress. This behaviour lacks device confirmation.
pub const VLAN_MAPPING_ENABLED: bool = true;

/// The VLANs that a VLAN mapping cannot use: "Default native VLANs,
/// user-configured native VLANs, and reserved VLANs cannot be used for VLAN
/// mapping", chapter "Configuring VLAN Mapping", section "Restrictions for
/// VLAN Mapping". The reserved VLANs are 1002 to 1005. The native VLAN of
/// the port gives `Unknown` too.
pub const VLAN_MAPPING_RESERVED: &[(u16, u16)] = &[(1002, 1005)];

/// The member states of `show etherchannel summary`, after HST
/// `cisco_common.parse_mtu`. Cisco NCS 520, IOS XE 17 EtherChannel
/// Configuration Guide, EtherChannel Summary, also prints `bndl`
/// for `P`, `hot-sby` for `H` and `susp` for `s`. The
/// flag `I` of a member that forwards on its own is not in `known`, so the
/// port channel of such a member gives `Unknown`.
pub const BUNDLE: crate::bundles::Rules = crate::bundles::Rules {
    form: crate::bundles::Form::Summary,
    bundled: "P",
    known: &["P", "bndl", "D", "H", "hot-sby", "s", "susp", "r", "M", "w"],
};

/// The scope of each unhandled top-level stanza and VRF stanza
/// ([`crate::gate`]). A top-level stanza with no entry gives `Unknown` for
/// each packet of the device, and a stanza below `vrf definition` or `ip
/// vrf` with no entry for each packet of its VRF.
///
/// - The IPv6 routing lines have the scope `Ipv6Only`. They change only
///   IPv6 packets (Cisco IOS XE IPv6 Configuration Guide, "Implementing
///   IPv6 Addressing and Basic Connectivity" and "IPv6 Static Routing").
///   `ipv6 local policy route-map` has the scope `Ipv6Only`: it enables
///   "local policy-based routing (PBR) for IPv6 packets" (Cisco IOS IPv6
///   Command Reference, chapter "IPv6 Commands: ipv6 h to ipv6 mi").
/// - `class-map` and `policy-map` act only through a `service-policy` line
///   of an interface, and `zone security` and `policy-map type inspect`
///   only through a `zone-member security` line of an interface and a
///   `zone-pair security` stanza (Cisco IOS XE Quality of Service Solutions
///   Configuration Guide, "Modular Quality of Service Command-Line
///   Interface"; Cisco IOS XE Security Configuration Guide, "Zone-Based
///   Policy Firewall"). The lowering reads the `service-policy` lines, and
///   `zone-member security` and `zone-pair security` give `Unknown`.
/// - The routing processes, the route maps and the lists of the routing
///   policies, and the routing lines of a VRF stanza: the classification
///   table marks them unhandled only in a VRF with no collected route rows,
///   and the route lookup of such a VRF gives `Unknown` with the reason
///   `vrf route table not collected`.
/// - `ip nat`, `vlan filter` and `vlan dot1q tag native`: their readers
///   give `Unknown` for the packets that they change. A `vlan access-map`
///   acts only through a `vlan filter` line (Cisco IOS XE Security
///   Configuration Guide, "Configuring VLAN Maps").
/// - `vlan configuration <list>` has the scope `Vlan`: its lines apply to
///   the VLANs of its list (Cisco IOS XE Layer 2 Configuration Guide,
///   "Configuring VLANs").
/// - `bfd`: it changes the detection of a failed neighbour. The collected
///   route table gives its result, and the filter check of a scenario
///   reads the use of BFD.
///
/// Each unhandled line below `control-plane` has the scope `LocalInput`: a
/// control plane policy acts on the packets to the device (Cisco IOS XE
/// QoS: Policing and Shaping Configuration Guide, "Control Plane Policing",
/// https://www.cisco.com/en/US/docs/ios-xml/ios/qos_plcshp/configuration/xe-3s/qos-plcshp-ctrl-pln-plc.html).
/// The line `service-policy input <policy>` is handled, and the lowering
/// gives `Unknown` at the policer for each packet to the device. An empty
/// `control-plane` stanza is known-irrelevant.
pub const GATE: &[Entry] = &[
    ("bfd ..", Scope::None),
    ("control-plane/..", Scope::LocalInput),
    ("ipv6 multicast-routing ..", Scope::Ipv6Only),
    ("ipv6 local policy route-map ..", Scope::Ipv6Only),
    ("class-map ..", Scope::None),
    ("policy-map ..", Scope::None),
    ("zone security ..", Scope::None),
    ("router bgp ..", Scope::None),
    ("router ospf ..", Scope::None),
    ("router eigrp ..", Scope::None),
    ("router isis ..", Scope::None),
    ("router rip ..", Scope::None),
    ("route-map ..", Scope::None),
    ("ip prefix-list ..", Scope::None),
    ("ip community-list ..", Scope::None),
    ("ip as-path ..", Scope::None),
    ("ip bgp-community ..", Scope::None),
    ("vrf definition */rd ..", Scope::None),
    ("vrf definition */route-target ..", Scope::None),
    (
        "vrf definition */address-family ipv4/route-target ..",
        Scope::None,
    ),
    (
        "vrf definition */address-family ipv4/import ..",
        Scope::None,
    ),
    (
        "vrf definition */address-family ipv4/export ..",
        Scope::None,
    ),
    ("ip vrf */rd ..", Scope::None),
    ("ip vrf */route-target ..", Scope::None),
    ("ip nat ..", Scope::None),
    ("vlan filter ..", Scope::None),
    ("vlan access-map ..", Scope::None),
    ("vlan configuration ..", Scope::Vlan),
    ("vlan dot1q tag native ..", Scope::None),
];

/// The ICMPv6 types with an implicit rule of an IPv6 access list before its
/// implicit deny, each with true for a permit and false for a rule that is
/// not known. "Every IPv6 ACL has implicit permit icmp any any nd-na,
/// permit icmp any any nd-ns, and deny ipv6 any any statements as its last
/// match conditions" (Cisco IOS IPv6 Command Reference, `deny (IPv6)`), and
/// "IPv6 ACLs on the Cisco ASR 1000 platform do not contain implicit permit
/// rules" (Security and VPN Configuration Guide, Cisco IOS XE 17.x, "IPv6
/// Access Control Lists"). The lowering does not read the platform, so the
/// rule of the 2 types is not known.
pub const ACL6_IMPLICIT: &[(u8, bool)] = &[(135, false), (136, false)];

#[cfg(test)]
mod tests {
    use rsim_functions::TagAction;

    use crate::scenario::patch::merge_text;

    #[test]
    fn a_standby_or_vrrp_line_takes_the_place_of_the_line_of_its_group() {
        let base = "interface Vlan10\n ip address 192.0.2.2 255.255.255.0\n standby 1 ip 192.0.2.1\n standby 1 priority 110\n standby 1 preempt\n standby 2 priority 90\n vrrp 3 ip 198.51.100.1\n vrrp 3 priority 100\nend\n";
        let merge =
            |snippet: &str| merge_text(base, snippet, crate::iosxe::read_text, &super::MERGE);
        assert_eq!(
            merge("interface Vlan10\n standby 1 priority 200\n vrrp 3 priority 150\n").unwrap(),
            base.replace("standby 1 priority 110", "standby 1 priority 200")
                .replace("vrrp 3 priority 100", "vrrp 3 priority 150")
        );
        assert_eq!(
            merge("interface Vlan10\n standby 1 ip 192.0.2.3 secondary\n").unwrap(),
            base.replace(
                " vrrp 3 priority 100\n",
                " vrrp 3 priority 100\n standby 1 ip 192.0.2.3 secondary\n"
            )
        );
        assert_eq!(
            merge("interface Vlan10\n standby 1 track 5 decrement 20\n").unwrap(),
            base.replace(
                " vrrp 3 priority 100\n",
                " vrrp 3 priority 100\n standby 1 track 5 decrement 20\n"
            )
        );
    }

    #[test]
    fn a_trunk_keeps_a_frame_with_the_tag_of_the_native_vlan_unknown() {
        crate::cases::check!(
            a_trunk_keeps_a_frame_with_the_tag_of_the_native_vlan_unknown_case,
            an_access_port_keeps_a_frame_with_the_tag_of_its_vlan_unknown,
        );
    }

    fn a_trunk_keeps_a_frame_with_the_tag_of_the_native_vlan_unknown_case() {
        assert!(matches!(
            super::port_tags(true, Some(1)).native_tagged,
            TagAction::Unknown(_)
        ));
    }

    #[test]
    fn a_trunk_takes_a_frame_of_vlan_0_into_the_native_vlan() {
        assert_eq!(
            super::port_tags(true, Some(1)).priority_tagged,
            TagAction::Native
        );
    }

    fn an_access_port_keeps_a_frame_with_the_tag_of_its_vlan_unknown() {
        assert!(matches!(
            super::port_tags(false, Some(10)).native_tagged,
            TagAction::Unknown(_)
        ));
    }
}
