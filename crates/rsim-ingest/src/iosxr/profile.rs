//! The vendor behaviour profile of IOS-XR.

use crate::gate::{Entry, Scope};
use crate::nxos::config::AceWords;
use crate::nxos::config::OptionArgs::{Flags, Operator, Words};
use rsim_core::{SourceSpan, VrfId};
use rsim_functions::{PortTranslation, RouteProtocol, RuleAction, UnzonedInterface, VendorProfile};
use rsim_routing::DefaultRules;

use crate::nxos::names::Types;
use crate::scenario::ImpactDomain::{Bgp, Filter, ForwardingOnly, Igp, L2Topology, LinkAttributes};
use crate::scenario::ImpactTable;
use crate::scenario::{LineRule, MergeRules};
use crate::session_check::FilterRules;

/// The VRF of an interface with no `vrf` line, and the VRF name of the
/// global table in `show route vrf all ipv4`.
pub const DEFAULT_VRF: &str = "default";

/// MPP protects new inbound management requests, irrespective of the
/// addressed local interface. Selecting any management interface enables
/// the inband default deny for the entire protected protocol list. The
/// route processor Ethernet default remains permit until explicit parity.
/// Cisco NCS 5500 System Security Configuration Guide 7.11.x, "Implementing
/// Management Plane Protection", restrictions, inband step 6 and tables 2–3:
/// https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/security/711x/configuration/guide/b-system-security-cg-ncs5500-711x/implementing-management-plane-protection.html
/// Cisco NCS 5500 Secure Shell Commands, "ssh server port" (7.7.1+) and
/// "ssh server netconf" give the configurable listeners and default ports:
/// https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/security/b-system-security-cr-ncs5500/secure-shell-commands.html
pub const MPP_SERVICES: &[(&str, u8, u16)] = &[
    ("SSH", 6, 22),
    ("TELNET", 6, 23),
    ("HTTP", 6, 80),
    ("HTTPS", 6, 443),
    ("NETCONF", 6, 830),
    ("SNMP", 17, 161),
    ("TFTP", 17, 69),
];

pub const SSH_PORTS: std::ops::RangeInclusive<u16> = 5520..=5529;

/// The start of the line that starts the table of a VRF in
/// `show route vrf all ipv4`.
pub const RIB_VRF_HEADER: &str = "VRF: ";

/// Cisco IOS-XR on an ASR 9000 or an NCS router.
///
/// - `acl_default`: a packet that matches no entry of an IPv4 access list
///   is denied. The chapter "Implementing Access Lists and Prefix Lists" of
///   the IOS XR IP addresses and services configuration guide gives the
///   implicit deny.
/// - The router has no NAT and no session state on the forwarding path.
/// - The VRF of an interface with no `vrf` line is `default`.
///
/// None of the values is confirmed against a device.
pub fn profile() -> VendorProfile {
    VendorProfile {
        name: "iosxr".to_string(),
        acl_default: RuleAction::Deny,
        firewall_default: RuleAction::Deny,
        unzoned_interface: UnzonedInterface::Unknown,
        snat_port: PortTranslation::Preserve,
        intra_zone_default: None,
        default_vrf: Some(VrfId::new(DEFAULT_VRF)),
        processing_delay_ns: None,
        source: vec![SourceSpan::line(
            "Cisco IOS XR IP Addresses and Services Configuration Guide: Implementing Access Lists and Prefix Lists",
            1,
        )],
    }
}

/// The words after the match of an IPv4 ACL entry, from the command
/// `permit (IPv4)` of the Cisco IOS XR IP Addresses and Services Command
/// Reference. The match options narrow the match set. `log`, `log-input`
/// and `counter` change neither the match set nor the action. Each other
/// word, for example `nexthop1` of ACL-based forwarding, makes the entry an
/// unhandled rule for its packets. Not confirmed against a device.
pub const ACE_WORDS: AceWords = AceWords {
    bare_flags_any: false,
    // Cisco 8000 IOS XR 7.6, Implementing Access Lists, IP Extended Access Lists with Fragment Control.
    permit_later: true,
    narrow: &[
        ("dscp", Words(1)),
        ("precedence", Words(1)),
        ("fragments", Words(0)),
        ("fragment-type", Words(1)),
        ("packet-length", Operator),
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
    inert: &[
        ("log", Words(0)),
        ("log-input", Words(0)),
        ("counter", Words(1)),
    ],
};

/// The interface types of IOS-XR with their short forms, in lower case.
pub const INTERFACE_TYPES: Types = &[
    ("gigabitethernet", &["gi", "gige", "ge"]),
    ("tengige", &["te", "tengigabitethernet"]),
    ("twentyfivegige", &["tf"]),
    ("fortygige", &["fo"]),
    ("fiftygige", &["fi"]),
    ("hundredgige", &["hu"]),
    ("fourhundredgige", &["fh"]),
    ("bundle-ether", &["be"]),
    ("loopback", &["lo"]),
    ("mgmteth", &["mg"]),
    ("bvi", &["bv"]),
    ("tunnel-ip", &["ti"]),
    ("tunnel-te", &["tt"]),
    ("null", &["nu"]),
];

/// An interface with no `shutdown` line is administratively up: the running
/// config of IOS-XR prints `shutdown` for each interface that is down. Not
/// confirmed against a device.
pub const UP_WITHOUT_SHUTDOWN: bool = true;

/// The keyword of an ACL entry for all IPv4 protocols.
pub const ALL_IPV4: &str = "ipv4";

/// The route codes of `show route` that the lowering reads: a local address
/// and a connected network. Each other code is a route with next hops. A
/// trailing `*` marks a candidate default route.
pub const LOCAL_CODE: &str = "L";
pub const CONNECTED_CODE: &str = "C";

/// The marker of a backup path (LFA or PIC) in `show route`. A backup path
/// does not forward while the primary path is up.
pub const BACKUP_MARK: &str = "(!)";

/// The words of `show interfaces`: the interface state and the line
/// protocol state.
pub const STATE_UP: &str = "up";
pub const STATE_DOWN: &str = "down";
pub const STATE_ADMIN_DOWN: &str = "administratively down";

/// The ARP state of an address of the router itself in `show arp`. Such a
/// row is not a neighbour.
pub const ARP_OWN: &str = "Interface";

/// The platform name of IOS-XR in the template index.
pub const PLATFORM: &str = "cisco_xr";

/// The name of the chassis row of `show inventory`, whose PID is the
/// platform and whose serial is the serial of the router.
pub const CHASSIS_ENTRY: &str = "Rack 0";

/// The HSRP state word of the active router in `show hsrp`, in lower case.
pub const HSRP_ACTIVE: &str = "active";

/// The HSRP state words of a router that is not the active router, in
/// lower case. Each other word is a state that is not known.
pub const HSRP_NOT_ACTIVE: &[&str] = &["standby", "speak", "listen", "init"];

/// The VRRP state word of the master in `show vrrp`, in lower case. The
/// master installs a route of each virtual address unless the group has
/// `accept-mode disable` (Cisco IOS-XR command reference, VRRP commands),
/// so a virtual address of a master is a local route.
pub const VRRP_MASTER: &str = "master";

/// The VRRP state words of a router that is not the master, in lower case.
/// Each other word is a state that is not known.
pub const VRRP_NOT_MASTER: &[&str] = &["backup", "init"];

/// The virtual MAC of the IPv4 VRRP group `vrid`: 00-00-5E-00-01-{VRID}
/// (RFC 5798, section 7.3). IOS-XR has no command that sets the MAC. A group
/// number outside 1 to 255 has no virtual MAC.
pub fn vrrp_vmac(vrid: u32) -> Option<rsim_core::Mac> {
    let id = u8::try_from(vrid).ok().filter(|v| *v != 0)?;
    Some(rsim_core::Mac([0x00, 0x00, 0x5e, 0x00, 0x01, id]))
}

/// RFC 9568 section 7.3 assigns the IPv6 VRRP MAC by virtual router ID.
pub fn vrrp6_vmac(id: u8) -> rsim_core::Mac {
    rsim_core::Mac([0, 0, 0x5e, 0, 2, id])
}

/// The HSRP version of a group with no version line: `hsrp <group> version
/// <n>` and `hsrp version <n>` of the address family set another version
/// (Cisco IOS XR IP Addresses and Services Command Reference, HSRP
/// commands). The value is not confirmed against a device.
pub const HSRP_DEFAULT_VERSION: u8 = 1;

/// The virtual MAC of the IPv4 HSRP group `group` of the HSRP version
/// `version` with no `mac-address` line: 0000.0c07.acXX for version 1, with
/// XX the group number 0 to 255 (RFC 2281), and 0000.0c9f.fXXX for version
/// 2, with XXX the group number 0 to 4095 (Cisco IOS XR IP Addresses and
/// Services Configuration Guide, HSRP chapter). Another version, or a group
/// number outside the range of its version, has no virtual MAC. The values
/// come from these documents and are not confirmed against a device.
pub fn hsrp_vmac(version: u8, group: u32) -> Option<rsim_core::Mac> {
    match version {
        1 => {
            let g = u8::try_from(group).ok()?;
            Some(rsim_core::Mac([0x00, 0x00, 0x0c, 0x07, 0xac, g]))
        }
        2 if group <= 0x0fff => {
            let [_, _, hi, lo] = group.to_be_bytes();
            Some(rsim_core::Mac([0x00, 0x00, 0x0c, 0x9f, 0xf0 | hi, lo]))
        }
        _ => None,
    }
}

/// The route codes of `show route` of a route that a routing protocol gave.
/// The codes are case-sensitive. Each code that is not here and not in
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

/// The rules of a VRF for the next hop of a computed route whose longest
/// match is a default route. A collected route resolves the way the device
/// shows it.
///
/// - A static route follows `observed`, the rules that the collected route
///   table of the device shows for its family
///   ([`crate::resolve::observed_rules`]).
/// - The route of each other kind does not resolve through a default route.
///   The line `nexthop resolution allow-default` of the BGP process of the
///   VRF, `allow_default`, makes it resolve.
pub fn computed_through_default(observed: DefaultRules, allow_default: bool) -> DefaultRules {
    DefaultRules {
        static_ipv4: observed.static_ipv4,
        static_ipv6: observed.static_ipv6,
        other: allow_default.into(),
    }
}

/// The bytes of the Ethernet header that the layer 2 MTU of the `mtu` line
/// and of `show interfaces` holds on top of the layer 3 packet, for the
/// encapsulation `ARPA`. "MTU Behavior on Cisco IOS XR and Cisco IOS
/// Routers", Cisco document 116350: "the mtu command that configures the L2
/// MTU includes 14 bytes for an Ethernet interface (without dot1q)". Cisco
/// 8000 Interfaces and Hardware Component Configuration Guide, "IP MTU":
/// "When Ethernet MTU and no IP MTU is configured, IP MTU value in the
/// hardware is Ethernet MTU-14B."
pub const ETHERNET_HEADER_BYTES: u64 = 14;

/// The interface types whose layer 2 MTU holds the Ethernet header of
/// [`ETHERNET_HEADER_BYTES`], as the lower case names of
/// [`INTERFACE_TYPES`].
pub const ETHERNET_TYPES: &[&str] = &[
    "gigabitethernet",
    "tengige",
    "twentyfivegige",
    "fortygige",
    "fiftygige",
    "hundredgige",
    "fourhundredgige",
    "bundle-ether",
    "mgmteth",
];

/// The TPID of both tags of a sub-interface with `encapsulation dot1q
/// <outer> second-dot1q <inner>`: "Understand IOS XR L2VPN Services and
/// Features", Cisco document 116453, section "Incoming Interface Matching",
/// where this form "uses the Ethertype 0x8100 for the outer and inner tags".
/// A `dot1q tunneling ethertype` line on the parent port is unhandled, and a
/// sub-interface with 2 tags takes the unhandled lines of its parent port.
pub const SECOND_DOT1Q_TPID: u16 = rsim_core::bits::TPID_8021Q;

/// The TPIDs of a VLAN tag that a port of IOS-XR reads: 0x8100, the
/// Ethertype of the dot1q tags in the source of [`SECOND_DOT1Q_TPID`]. A
/// frame with another TPID is `Unknown`.
pub const PORT_TPIDS: &[u16] = &[SECOND_DOT1Q_TPID];

/// The bytes of one 802.1Q tag that the layer 2 MTU of a sub-interface and
/// of `show interfaces` holds on top of the Ethernet header, for the
/// encapsulation `802.1Q Virtual LAN` with one VLAN. Cisco document 116350:
/// "The sub-interface MTU is computed from the main interface MTU (1514);
/// add 4 bytes for each dot1q tag."
pub const DOT1Q_TAG_BYTES: u64 = 4;

/// The encapsulation words of `show interfaces`.
pub const ENCAP_ARPA: &str = "ARPA";
pub const ENCAP_DOT1Q: &str = "802.1Q Virtual LAN";

/// The merge rules of an IOS-XR running config for a `merge-snippet` layer.
///
/// - A running config holds no negated line.
/// - An entry of an ACL starts with its sequence number.
pub const MERGE: MergeRules = MergeRules {
    negation: "no",
    indent: 1,
    last_line: Some("end"),
    lines: &[
        ("ssh server port *", LineRule::Replace(3)),
        ("ssh server netconf port *", LineRule::Replace(4)),
        (
            "control-plane/management-plane/*/interface */allow *",
            LineRule::Replace(2),
        ),
        (
            "control-plane/management-plane/*/interface */allow * peer/address * *",
            LineRule::Add,
        ),
        (
            "interface */bundle maximum-active links ..",
            LineRule::Replace(3),
        ),
        (
            "router hsrp/interface */address-family ipv4/hsrp */priority *",
            LineRule::Replace(1),
        ),
        (
            "router hsrp/interface */address-family ipv4/hsrp */preempt ..",
            LineRule::Replace(1),
        ),
        (
            "router vrrp/interface */address-family ipv4/vrrp */priority *",
            LineRule::Replace(1),
        ),
        (
            "router vrrp/interface */address-family ipv4/vrrp */preempt ..",
            LineRule::Replace(1),
        ),
        ("interface */bundle id ..", LineRule::Replace(2)),
        (
            "interface */bundle minimum-active links *",
            LineRule::Replace(3),
        ),
        (
            "interface */bundle minimum-active bandwidth *",
            LineRule::Replace(3),
        ),
        ("description ..", LineRule::Replace(1)),
        ("mtu ..", LineRule::Replace(1)),
        ("ip mtu ..", LineRule::Replace(2)),
        ("interface */ipv4 mtu ..", LineRule::Replace(2)),
        ("interface */ipv6 mtu ..", LineRule::Replace(2)),
        ("hostname ..", LineRule::Replace(1)),
        ("interface */ipv4 address * * secondary", LineRule::Add),
        ("interface */ipv4 address ..", LineRule::Replace(2)),
        ("interface */ipv6 address ..", LineRule::Add),
        ("interface */ipv6 enable", LineRule::Same),
        ("interface */vrf ..", LineRule::Replace(1)),
        ("interface */ipv4 access-group * ingress", LineRule::Same),
        ("interface */ipv4 access-group * egress", LineRule::Same),
        ("interface */ipv6 access-group * ingress", LineRule::Same),
        ("interface */ipv6 access-group * egress", LineRule::Same),
        ("interface */cost ..", LineRule::Replace(1)),
        ("interface */network ..", LineRule::Replace(1)),
        ("interface */priority ..", LineRule::Replace(1)),
        ("interface */passive ..", LineRule::Replace(1)),
        ("ipv4 access-list ../* permit ..", LineRule::Ordered),
        ("ipv4 access-list ../* deny ..", LineRule::Ordered),
        ("ipv4 access-list ../* remark ..", LineRule::Ordered),
        ("ipv6 access-list ../* permit ..", LineRule::Ordered),
        ("ipv6 access-list ../* deny ..", LineRule::Ordered),
        ("router bgp ..", LineRule::Single(2)),
        ("router-id ..", LineRule::Replace(1)),
        ("bgp router-id ..", LineRule::Replace(2)),
        ("remote-as ..", LineRule::Replace(1)),
        ("update-source ..", LineRule::Replace(1)),
        ("local-as ..", LineRule::Replace(1)),
        ("route-policy * in", LineRule::Same),
        ("route-policy * out", LineRule::Same),
        ("address-family */network ..", LineRule::Add),
        ("set local-preference ..", LineRule::Replace(2)),
        ("set med ..", LineRule::Replace(2)),
        ("set weight ..", LineRule::Replace(2)),
    ],
    kept_negations: &[],
};

/// The impact domains of the stanzas of IOS-XR.
pub const IMPACT: &ImpactTable = &[
    ("control-plane/management-plane", &[ForwardingOnly]),
    ("ssh server port ..", &[ForwardingOnly]),
    ("ssh server netconf ..", &[ForwardingOnly]),
    ("netconf-yang agent ..", &[ForwardingOnly]),
    (
        "router vrrp/interface */address-family ipv4/vrrp */preempt ..",
        &[ForwardingOnly],
    ),
    (
        "router hsrp/interface */address-family ipv4/hsrp */preempt ..",
        &[ForwardingOnly],
    ),
    (
        "router hsrp/interface */address-family ipv4/hsrp */priority *",
        &[ForwardingOnly],
    ),
    (
        "router vrrp/interface */address-family ipv4/vrrp */priority *",
        &[ForwardingOnly],
    ),
    ("router bgp ..", &[Bgp]),
    ("router ospf ..", &[Igp]),
    ("router ospfv3 ..", &[Igp]),
    ("router static ..", &[ForwardingOnly, Igp, Bgp]),
    ("route-policy ..", &[Igp, Bgp]),
    ("prefix-set ..", &[Igp, Bgp]),
    ("community-set ..", &[Bgp]),
    ("as-path-set ..", &[Bgp]),
    ("ipv4 access-list ..", &[Filter, ForwardingOnly, Igp, Bgp]),
    ("ipv6 access-list ..", &[Filter, ForwardingOnly, Igp, Bgp]),
    ("interface */ipv4 access-group ..", &[Filter]),
    ("interface */ipv6 access-group ..", &[Filter]),
    (
        "interface */encapsulation ..",
        &[L2Topology, ForwardingOnly, Igp, Bgp],
    ),
    ("interface */bundle id ..", &[L2Topology]),
    ("interface */bundle minimum-active links *", &[L2Topology]),
    ("interface */bundle maximum-active links ..", &[L2Topology]),
    (
        "interface */bundle minimum-active bandwidth *",
        &[L2Topology],
    ),
    ("interface */mtu ..", &[LinkAttributes]),
    ("interface */bandwidth ..", &[LinkAttributes]),
    ("interface */ipv4 address ..", &[ForwardingOnly, Igp, Bgp]),
    ("interface */ipv6 address ..", &[ForwardingOnly, Igp, Bgp]),
    ("interface */ipv6 enable", &[ForwardingOnly, Igp, Bgp]),
    ("interface */vrf ..", &[ForwardingOnly, Igp, Bgp]),
    ("interface */shutdown", &[ForwardingOnly, Igp, Bgp]),
    ("vrf ..", &[ForwardingOnly, Igp, Bgp]),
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

/// The rules of the filters of IOS-XR for the check of the sessions.
pub const FILTERS: FilterRules = FilterRules {
    stateless: true,
    before_route: true,
    own_packets: &["lpts ..", "control-plane .."],
    own_packets_with: &[],
    open_mode: "session-open-mode",
};

/// The member states of `show bundle`, after HST `cisco_common.parse_mtu`:
/// `Active` is a member that forwards.
pub const BUNDLE: crate::bundles::Rules = crate::bundles::Rules {
    form: crate::bundles::Form::Bundle,
    bundled: "Active",
    known: &["Active", "Standby", "Configured", "Detached", "Negotiating"],
};

/// The scope of each unhandled top-level stanza and VRF stanza
/// ([`crate::gate`]). A top-level stanza with no entry gives `Unknown` for
/// each packet of the router, and a stanza below `vrf` with no entry for
/// each packet of its VRF. The entries with the scope `None`:
///
/// - The routing processes, the route maps and the lists of the routing
///   policies, and the routing lines of a VRF stanza: the classification
///   table marks them unhandled only in a VRF with no collected route rows,
///   and the route lookup of such a VRF gives `Unknown` with the reason
///   `vrf route table not collected`.
/// - `interface * l2transport` and `router vrrp`: their readers give
///   `Unknown` for the frames of the sub-interface and for the VRRP
///   interfaces.
/// - `bfd`: it changes the detection of a failed neighbour. The collected
///   route table gives its result, and the filter check of a scenario
///   reads the use of BFD.
/// - `mpls ldp`: LDP binds labels to the prefixes of the IGP routes (Cisco
///   IOS XR MPLS Configuration Guide, "Implementing MPLS Label
///   Distribution Protocol"). An IPv4 packet takes the next hop of the
///   collected route table, and a path through a label switched path in
///   another VRF gives `Unknown` in the route lookup.
/// - `ftp client`: the FTP client of the router sends no transit packet.
///
/// `lpts` has the scope `LocalInput`: its policers act on the packets to
/// the router (IP Addresses and Services Command Reference for Cisco 8000
/// Series Routers, `lpts pifib hardware police`,
/// https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/ip-addresses/b-ip-addresses-cr-8k.pdf).
/// Remaining unhandled children of `control-plane` are local only. Management
/// Plane Protection limits the interfaces and the peers of the management
/// packets to the router (System Security Configuration Guide for Cisco
/// 8000 Series Routers, "Implementing Management Plane Protection",
/// https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/security/79x/b-system-security-cg-cisco8000-79x/implementing-management-plane-protection.html).
/// An empty `control-plane` is known-irrelevant.
pub const GATE: &[Entry] = &[
    // The policy definition cannot affect other interfaces. The QoS
    // model forwards even when the class and marking are not evaluated.
    ("class-map ..", Scope::None),
    ("policy-map ..", Scope::None),
    ("lpts ..", Scope::LocalInput),
    ("control-plane/..", Scope::LocalInput),
    ("bfd ..", Scope::None),
    ("mpls ldp ..", Scope::None),
    ("ftp client ..", Scope::None),
    ("router bgp ..", Scope::None),
    ("router ospf ..", Scope::None),
    ("router isis ..", Scope::None),
    ("router eigrp ..", Scope::None),
    ("router rip ..", Scope::None),
    ("router static ..", Scope::None),
    ("router vrrp ..", Scope::None),
    ("route-policy ..", Scope::None),
    ("end-policy", Scope::None),
    ("prefix-set ..", Scope::None),
    ("community-set ..", Scope::None),
    ("as-path-set ..", Scope::None),
    ("extcommunity-set ..", Scope::None),
    ("rpl ..", Scope::None),
    ("end-set", Scope::None),
    ("vrf */address-family ..", Scope::None),
    ("vrf */rd ..", Scope::None),
    ("interface * l2transport", Scope::None),
];

/// The ICMPv6 types with an implicit rule of an IPv6 access list before its
/// implicit deny, each with true for a permit and false for a rule that is
/// not known. "Every IPv6 ACL has implicit permit icmp any any nd-na,
/// permit icmp any any nd-ns, and deny ipv6 any any statements" (IP
/// Addresses and Services Command Reference for Cisco 8000 Series Routers,
/// chapter "Access List Commands").
pub const ACL6_IMPLICIT: &[(u8, bool)] = &[(135, true), (136, true)];
