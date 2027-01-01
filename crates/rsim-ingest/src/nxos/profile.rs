//! The vendor behaviour profile of NX-OS.

use crate::gate::{Entry, Scope};
use crate::nxos::config::AceWords;
use crate::nxos::config::OptionArgs::{Operator, Words};
use crate::scenario::ImpactDomain::{Bgp, Filter, ForwardingOnly, Igp, L2Topology, LinkAttributes};
use crate::scenario::ImpactTable;
use crate::scenario::{LineRule, MergeRules};
use crate::session_check::FilterRules;
use rsim_core::{SourceSpan, VrfId};
use rsim_functions::{PortTranslation, RouteProtocol, RuleAction, UnzonedInterface, VendorProfile};
use rsim_routing::{DefaultRules, ThroughDefault};

/// Cisco Nexus 9000 NX-OS Security Configuration Guide 10.3(x),
/// Configure Control Plane Policing, strict policy maps and CoPP and
/// the Management Interface. All strict classes transmit conforming
/// traffic and drop violations. The management port bypasses CoPP.
pub(super) const STRICT_COPP: &str = "copp-system-p-policy-strict";
pub(super) const COPP_BYPASS: &str = "mgmt0";

/// Cisco NX-OS on a Nexus switch.
///
/// - `acl_default`: a packet that matches no entry of an IP ACL is denied.
///   The section "Implicit Rules for IP and MAC ACLs" of the NX-OS security
///   configuration guide gives the implicit rules.
/// - `snat_port`: the source port of a dynamic NAT rule with no `overload`
///   is unknown. The chapter "Configuring Static and Dynamic NAT
///   Translation" of the "Cisco Nexus 9000 Series NX-OS Interfaces
///   Configuration Guide, Release 10.4(x)"
///   (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-104x/m_configuring_static_and_dynamic_nat_translation_9x.html>)
///   states the port only for PAT: "With dynamic NAT and Port Address
///   Translation (PAT), each host uses a different address or port for each
///   subsequent translation".
/// - The same chapter: "Egress ACLs are not applied to translated packets",
///   and no NX-OS document gives the order of an input ACL and the NAT. The
///   packets that a NAT rule translates are `Unknown` when an ingress
///   interface of the rule has an input ACL or an egress interface of the
///   rule has an output ACL ([`NAT_ACL_ORDER_KNOWN`]). An input ACL filters
///   the header that a packet has at the port.
/// - `default_vrf`: "All Layer 3 interfaces exist in the default VRF until
///   assigned to another VRF", section "VRF Types and Characteristics" of
///   the chapter "Configure Layer 3 virtualization" of the "Cisco Nexus 9000
///   Series NX-OS Unicast Routing Configuration Guide, Release 10.5(x)"
///   (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m_configuring_layer_3_virtualization.html>).
pub fn profile() -> VendorProfile {
    VendorProfile {
        name: "nxos".to_string(),
        acl_default: RuleAction::Deny,
        firewall_default: RuleAction::Deny,
        unzoned_interface: UnzonedInterface::Unknown,
        snat_port: PortTranslation::Allocate,
        intra_zone_default: None,
        default_vrf: Some(VrfId::new("default")),
        processing_delay_ns: None,
        source: vec![SourceSpan::line(
            "Cisco Nexus 9000 NX-OS Security Configuration Guide: Implicit Rules for IP and MAC ACLs",
            1,
        )],
    }
}

/// True if the NAT rules of an interface with an ACL are lowered. No NX-OS document gives the order of an input ACL and the NAT,
/// and an output ACL applies to the packet before its translation ("VRF
/// aware NAT supports egress ACLs that are applied to the original packet,
/// not on the NAT translated packet", the chapter of `snat_port` in
/// [`profile`]).
pub const NAT_ACL_ORDER_KNOWN: bool = false;

/// The interface kinds of `ip unnumbered`, by the start of the lower-case
/// name: a port and a port channel, each with `medium p2p`, after the
/// section "IP Unnumbered" of the chapter "Configuring IPv4" of the "Cisco
/// Nexus 9000 Series NX-OS Unicast Routing Configuration Guide". An
/// `ip unnumbered` line on another interface makes the packets of the
/// interface `Unknown`. Not confirmed against a device.
pub const UNNUMBERED_KINDS: &[&str] = &["ethernet", "port-channel"];

/// True if an unnumbered port sends a routed packet to the far end of its
/// link with no ARP of the next-hop address. Not confirmed against a
/// device.
pub const UNNUMBERED_NO_ARP: bool = true;

/// The VLAN of an access port with no `switchport access vlan`: "Access
/// VLAN ID | VLAN1", section "Default Settings for Layer 2 Interfaces" of
/// the chapter "Configuring Layer 2 Interfaces" of the "Cisco Nexus 9000
/// Series NX-OS Interfaces Configuration Guide, Release 6.x"
/// (<https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/6-x/interfaces/configuration/guide/b_Cisco_Nexus_9000_Series_NX-OS_Interfaces_Configuration_Guide/b_Cisco_Nexus_9000_Series_NX-OS_Interfaces_Configuration_Guide_chapter_011.html>).
/// The same section of the Release 10.6(x) guide has an empty table.
pub const ACCESS_VLAN: u16 = 1;

/// The native VLAN of a trunk port with no `switchport trunk native vlan`:
/// "Native VLAN ID | VLAN1", the section of [`ACCESS_VLAN`]. "By default,
/// all VLANs are allowed on all trunk interfaces", section "Configure Trunk
/// Ports" of the chapter of [`DEFAULT_MODE_IS_ACCESS`].
pub const NATIVE_VLAN: u16 = 1;

/// The native VLANs whose untagged frames a trunk drops when its allowed
/// VLANs do not hold the native VLAN: "When you remove VLAN1, all data
/// traffic for VLAN1 on this port is blocked", section "Managing Allowed
/// VLANs on Trunk Ports" of the chapter of [`DEFAULT_MODE_IS_ACCESS`]. No
/// section states it for another native VLAN, and an untagged frame on such
/// a trunk is `Unknown`.
pub const UNTAGGED_DROP_VLANS: &[u16] = &[1];

/// The mode of a switch port with `switchport` and no `switchport mode` is
/// access: "On Cisco NX-OS interfaces, the default value of interface mode
/// is access", section "Guidelines and Limitations for Layer 2 Interfaces"
/// of the chapter "Configuring Layer 2 Interfaces" of the "Cisco Nexus 9000
/// Series NX-OS Interfaces Configuration Guide, Release 10.6(x)"
/// (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-106x/m_configuring_layer_2_interfaces_9x.html>).
///
/// A trunk puts the untagged frames in its native VLAN: "all untagged
/// traffic travels on the default port VLAN ID for the trunk port", section
/// "Native VLAN IDs for Trunk Ports" of the same chapter.
pub const DEFAULT_MODE_IS_ACCESS: bool = true;

/// True if a `dot1q-tunnel` port puts an untagged frame in its access VLAN.
/// The chapter "Configuring Q-in-Q VLAN Tunnels" of [`TUNNEL_TPID`] states
/// only the push of the tag on a tagged frame, so an untagged frame on a
/// tunnel port is `Unknown`.
pub const TUNNEL_TAKES_UNTAGGED: bool = false;

/// The platform of the NX-OS text sections in the index of `rsim-textfsm`.
pub const PLATFORM: &str = "cisco_nxos";

// Cisco NX-OS 10.6(x), Configuring Rapid PVST+, Port Priority.
pub(crate) const STP_PRIORITY_STEP: u16 = 32;

/// The port state words of `show spanning-tree` of a port that forwards, in
/// lower case: the rows `FWD` under the header `Role Sts` of the example
/// output of `show spanning-tree vlan 10`, heading "show spanning-tree vlan
/// 10" of "Spanning-Tree Commands", Cisco Nexus 9000 Series NX-API CLI
/// Reference
/// (<https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/spanning-tree-commands/>).
/// "Forwarding—The Layer 2 LAN port forwards frames", chapter "Configuring
/// Rapid PVST+ Using Cisco NX-OS" of the "Cisco Nexus 9000 Series NX-OS
/// Layer 2 Switching Configuration Guide, Release 10.6(x)"
/// (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/layer-2-switching/cisco-nexus-9000-series-nx-os-layer-2-switching-configuration-guide-106x/m-configuring-rapid-pvst.html>).
pub const STP_FORWARDING: &[&str] = &["fwd"];

/// Cisco documents `Altn BLK` as a blocked alternate on NX-OS. See
/// Nexus 9000 NX-OS 9.3(x), Configuring Multi-Homing, Layer 2 Gateway
/// STP, and the Rapid PVST+ CLI example on page 14 of
/// <https://www.cisco.com/c/dam/en/us/products/collateral/switches/nexus-7000-series-switches/C07-572830-00_Agg_Dsgn_Config_DG.pdf>.
pub const STP_NOT_FORWARDING: &[&str] = &["blk"];

/// The start of the header of an MST instance in `show spanning-tree`, for
/// example `MST0000`. The section does not give the VLANs of an instance.
pub const STP_MST_HEADER: &str = "MST";

/// The Cisco guide "Design and Configuration Guide: Best Practices for
/// Virtual Port Channels (vPC) on Cisco Nexus Series Switches", the source of
/// the vPC rules: the loop avoidance rule (page 7), HSRP and VRRP in the
/// active-active mode of the data plane (page 86), and `peer-gateway`
/// (page 118). Not confirmed against a device.
pub const VPC_GUIDE: &str = "https://www.cisco.com/c/dam/en/us/td/docs/switches/datacenter/sw/design/vpc_design/vpc_best_practices_design_guide.pdf";

/// The Cisco guide "Cisco Nexus 9000 Series NX-OS VXLAN Configuration
/// Guide", the source of the VXLAN rules: the UDP port, the ingress
/// replication and the split horizon of a frame out of the tunnel.
pub const VXLAN_GUIDE: &str = "Cisco Nexus 9000 Series NX-OS VXLAN Configuration Guide";

/// The UDP destination port of a VXLAN packet: "For Cisco Nexus NX-OS, the
/// UDP port number is 4789", section "Guidelines and Limitations for VXLAN"
/// of the chapter "Configuring VXLAN" of the "Cisco Nexus 9000 Series NX-OS
/// VXLAN Configuration Guide, Release 10.3(x)"
/// (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/vxlan/cisco-nexus-9000-series-nx-os-vxlan-configuration-guide-release-103x/m_configuring_vxlan_93x.html>).
/// IANA gives the UDP port 4789 the service name `vxlan`
/// (<https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=4789>).
pub const VXLAN_UDP_PORT: u16 = rsim_functions::profile::VXLAN_UDP_PORT;

/// The bytes that a VXLAN encapsulation adds to a layer 3 packet: the inner
/// Ethernet header of 14 bytes, the VXLAN header of 8 bytes, the outer UDP
/// header of 8 bytes and the outer IPv4 header of 20 bytes or IPv6 header
/// of 40 bytes. RFC 7348, section 5, "VXLAN Frame Format".
pub const VXLAN_OVERHEAD: rsim_functions::Overhead = rsim_functions::Overhead {
    ipv4: Some(50),
    ipv6: Some(70),
};

/// The words after the match of an IPv4 ACL entry, from the syntax of the
/// IPv4 ACL rule in "Cisco Nexus 9000 Series NX-OS Command Reference
/// (Configuration Commands), Release 10.3(x)", chapter "N Commands", the
/// entries of the command mode `/exec/configure/ipacl`
/// (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/config/b_n9k_config_commands_103x/m_n_cmds.html>).
/// The match options narrow the match set. `log` changes neither the match
/// set nor the action. Each other word, for example `redirect`
/// or `tcp-flags-mask` ("The tcp-flags-mask option is not
/// supported", chapter "Configure IP ACLs" of the Cisco Nexus 9000 Series
/// NX-OS Security Configuration Guide, Release 10.4(x)), makes the entry an
/// unhandled rule for its packets.
pub const ACE_WORDS: AceWords = AceWords {
    bare_flags_any: false,
    // The default match of a transport condition depends on the chassis.
    permit_later: false,
    narrow: &[
        ("fragments", Words(0)),
        ("dscp", Words(1)),
        ("precedence", Words(1)),
        ("time-range", Words(1)),
        ("packet-length", Operator),
        ("ttl", Words(1)),
        ("ack", Words(0)),
        ("fin", Words(0)),
        ("psh", Words(0)),
        ("rst", Words(0)),
        ("syn", Words(0)),
        ("urg", Words(0)),
        ("tcp-option-length", Words(1)),
        ("http-method", Words(1)),
        ("vlan", Words(1)),
    ],
    inert: &[("log", Words(0))],
};

/// A static NAT rule with no port leaves the port of the translated packet
/// unknown. The chapter "Configuring Static and Dynamic NAT Translation" of
/// the Cisco Nexus 9000 Series NX-OS Interfaces Configuration Guide states no
/// port for a static rule with no port.
pub const STATIC_NAT_KEEPS_PORT: bool = false;

/// NX-OS keeps state only for a NAT translation, and a flow that no rule
/// translates gets no session. The chapter "Configuring Static and Dynamic
/// NAT Translation" of the "Cisco Nexus 9000 Series NX-OS Interfaces
/// Configuration Guide, Release 10.4(x)", section "Dynamic NAT Overview"
/// (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-104x/m_configuring_static_and_dynamic_nat_translation_9x.html>),
/// states "Dynamic NAT translations do not exist in the NAT translation
/// table until a device receives traffic that requires translation".
pub const KEEPS_UNTRANSLATED_FLOWS: bool = false;

/// The function where an encapsulated packet enters the layer 3 chain of
/// the switch: a route lookup of the underlay VRF whose next hops go to a
/// next-hop resolution of the outer header. The sessions of the switch do
/// not apply to the outer header.
///
/// The chapter "Configuring VXLAN ACL" of the "Cisco Nexus 9000 Series
/// NX-OS VXLAN Configuration Guide, Release 10.6(x)"
/// (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/vxlan/cisco-nexus-9000-series-nx-os-vxlan-configuration-guide-release-106x/m_configuring_acl.html>)
/// gives no filter of the outer header by a router ACL of an uplink: table
/// 1, "ACL Options That Can Be Used for VXLAN Traffic on Cisco Nexus
/// 9300-FX/FX2/FX3/GX/GX2/H2R/H1", scenarios 4 and 5, and section
/// "Guidelines and Limitations for VXLAN ACLs": "A router ACL (RACL) on an
/// SVI and the Layer 3 uplink ports is not supported to filter the
/// encapsulated VXLAN traffic". No section states the NAT of the outer
/// header. So these packets are `Unknown`:
///
/// - the outer header at an egress with an output ACL or a NAT role,
/// - a VXLAN packet to a local tunnel end at an underlay interface with an
///   input ACL or a NAT role.
pub const VXLAN_ENTRY: &str = "vxlan/route";

/// The status words that the lowering reads, compared with no regard to
/// case. Each other word gives `Unknown`.
///
/// - The vPC peer status `peer-ok`: "peer-ok value: 3", "vPC peer adjacency
///   ok", field `vpc-peer-status` of the entry "show vpc", chapter "V Show
///   Commands" of the "Cisco Nexus 9000 Series NX-OS Command Reference (Show
///   Commands), Release 6.1(2)I2(2)"
///   (<https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/6-x/command_reference/show_612I22/b_n9k_show_command_ref/b_n9k_show_command_ref_chapter_010101.html>),
///   and `"vpc-peer-status": "peer-ok"` in the example of "show vpc" of "vPC
///   Commands", Cisco Nexus 9000 Series NX-API CLI Reference
///   (<https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/vpc-commands/>).
/// - The HSRP states `Active` and `Standby`: "Standby" value: 7 and "Active"
///   value: 8, field `sh_group_state` of the entry "show hsrp", chapter "H
///   Show Commands" of the same reference
///   (<https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/6-x/command_reference/show_612I22/b_n9k_show_command_ref/b_n9k_show_command_ref_chapter_01000.html>),
///   and `"sh_group_state": "Active"` and `"sh_group_state": "Standby"` in
///   "HSRP Commands", Cisco Nexus 9000 Series NX-API CLI Reference
///   (<https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/hsrp-commands/>).
/// - The VRRP states `Master` and `Backup`: "Backup" (value: 2) and "Master"
///   (value: 3), field `sh_group_state` of the entry "show vrrp" of the
///   chapter "V Show Commands" of the vPC entry.
pub const STATE_WORDS: [&str; 5] = ["peer-ok", "active", "standby", "master", "backup"];

/// The protocol words of `clientname` in `show ip route vrf all`, before
/// the `-` of the instance, for example `bgp` of `bgp-65001` and `ospf` of
/// `ospf-1`. Each word that is not here and not in [`STATIC_WORDS`] is a
/// learned route of another protocol.
pub const LEARNED_WORDS: &[(&str, RouteProtocol)] = &[
    ("bgp", RouteProtocol::Bgp),
    ("ospf", RouteProtocol::Ospf),
    ("isis", RouteProtocol::Isis),
    ("eigrp", RouteProtocol::Eigrp),
    ("rip", RouteProtocol::Rip),
];

/// The `clientname` words of a route that no routing protocol gave:
/// `static`, `am`, the host route of an adjacency, `hsrp` and `vrrp`, the
/// route of a virtual address, and `broadcast` and `discard`.
pub const STATIC_WORDS: &[&str] = &["static", "am", "hsrp", "vrrp", "broadcast", "discard"];

/// The protocol word of a `clientname`: the word before the `-` of the
/// instance.
pub fn protocol_word(clientname: &str) -> &str {
    clientname.split('-').next().unwrap_or_default()
}

/// The rules for the next hop of a computed route whose longest match is a
/// default route. A collected route resolves the way the device shows it.
///
/// - A static route follows `observed`, the rules that the collected route
///   table of the device shows ([`crate::resolve::observed_rules`]).
/// - A route of each other kind resolves through a default route. With the
///   line `nexthop suppress-default-resolution` of `router bgp`,
///   `suppress`, it does not resolve through a default route in each VRF
///   ([`crate::iosxe::profile::other_rule`]).
pub fn computed_through_default(observed: DefaultRules, suppress: bool) -> DefaultRules {
    let config = if suppress {
        ThroughDefault::DoesNotResolve
    } else {
        ThroughDefault::Resolves
    };
    DefaultRules {
        other: crate::iosxe::profile::other_rule(config, observed.other),
        ..observed
    }
}

/// The merge rules of an NX-OS running config for a `merge-snippet` layer.
///
/// - A running config holds the lines of `kept_negations` as lines.
/// - An entry of an IP ACL starts with its sequence number.
pub const MERGE: MergeRules = MergeRules {
    negation: "no",
    indent: 2,
    last_line: None,
    lines: &[
        ("interface */lacp max-bundle ..", LineRule::Replace(2)),
        ("interface */hsrp */priority *", LineRule::Replace(1)),
        ("interface */hsrp */preempt ..", LineRule::Replace(1)),
        ("interface */vrrp */priority *", LineRule::Replace(1)),
        ("interface */vrrp */preempt ..", LineRule::Replace(1)),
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
        ("interface */lacp min-links *", LineRule::Replace(2)),
        ("description ..", LineRule::Replace(1)),
        ("mtu ..", LineRule::Replace(1)),
        ("ip mtu ..", LineRule::Replace(2)),
        ("hostname ..", LineRule::Replace(1)),
        ("interface */ip address * secondary", LineRule::Add),
        ("interface */ip address ..", LineRule::Replace(2)),
        ("interface */ipv6 address ..", LineRule::Add),
        ("interface */ipv6 forward", LineRule::Same),
        ("interface */ip forward", LineRule::Same),
        ("interface */ipv6 link-local ..", LineRule::Replace(2)),
        ("interface */vrf member ..", LineRule::Replace(2)),
        ("interface */ip router ospf ..", LineRule::Replace(3)),
        ("interface */ip ospf cost ..", LineRule::Replace(3)),
        ("interface */ip ospf network ..", LineRule::Replace(3)),
        ("interface */ip ospf priority ..", LineRule::Replace(3)),
        ("interface */ip ospf passive-interface", LineRule::Same),
        ("interface */ip access-group * in", LineRule::Same),
        ("interface */ip access-group * out", LineRule::Same),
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
        ("ip access-list ../* permit ..", LineRule::Ordered),
        ("ip access-list ../* deny ..", LineRule::Ordered),
        ("ip access-list ../* remark ..", LineRule::Ordered),
        ("ipv6 access-list ../* permit ..", LineRule::Ordered),
        ("ipv6 access-list ../* deny ..", LineRule::Ordered),
        ("ip prefix-list * seq * ..", LineRule::Replace(5)),
        ("ip route ..", LineRule::Add),
        ("ipv6 route ..", LineRule::Add),
        ("feature ..", LineRule::Add),
        ("router bgp ..", LineRule::Single(2)),
        ("router-id ..", LineRule::Replace(1)),
        ("remote-as ..", LineRule::Replace(1)),
        ("update-source ..", LineRule::Replace(1)),
        ("local-as ..", LineRule::Replace(1)),
        ("route-map * in", LineRule::Same),
        ("route-map * out", LineRule::Same),
        ("prefix-list * in", LineRule::Same),
        ("prefix-list * out", LineRule::Same),
        ("network ..", LineRule::Add),
        ("route-map */set local-preference ..", LineRule::Replace(2)),
        ("route-map */set metric ..", LineRule::Replace(2)),
        ("route-map */set weight ..", LineRule::Replace(2)),
    ],
    kept_negations: &[
        "no autostate",
        "no system default interface-vlan autostate",
        "no shutdown",
        "no switchport",
        "no ip redirects",
        "no ipv6 redirects",
    ],
};

/// The impact domains of the stanzas of NX-OS.
pub const IMPACT: &ImpactTable = &[
    ("interface */hsrp */priority *", &[ForwardingOnly]),
    ("interface */vrrp */priority *", &[ForwardingOnly]),
    ("interface */hsrp */preempt ..", &[ForwardingOnly]),
    ("interface */vrrp */preempt ..", &[ForwardingOnly]),
    ("feature ospf", &[Igp]),
    ("feature ospfv3", &[Igp]),
    ("feature bgp", &[Bgp]),
    ("feature interface-vlan", &[L2Topology, ForwardingOnly]),
    ("feature vpc", &[L2Topology]),
    ("feature lacp", &[L2Topology]),
    ("feature nv overlay", &[L2Topology, ForwardingOnly]),
    (
        "feature vn-segment-vlan-based",
        &[L2Topology, ForwardingOnly],
    ),
    ("router bgp ..", &[Bgp]),
    ("router ospf ..", &[Igp]),
    ("router ospfv3 ..", &[Igp]),
    ("interface */ip router ospf ..", &[Igp]),
    ("interface */ip ospf ..", &[Igp]),
    ("interface */ipv6 router ospfv3 ..", &[Igp]),
    ("interface */ospfv3 ..", &[Igp]),
    ("route-map ..", &[ForwardingOnly, Igp, Bgp]),
    ("ip prefix-list ..", &[Igp, Bgp]),
    ("ipv6 prefix-list ..", &[Igp, Bgp]),
    ("ip community-list ..", &[Bgp]),
    ("ip as-path access-list ..", &[Bgp]),
    ("ip access-list ..", &[Filter, ForwardingOnly, Igp, Bgp]),
    ("ipv6 access-list ..", &[Filter, ForwardingOnly, Igp, Bgp]),
    ("copp profile ..", &[Filter, Igp, Bgp]),
    ("control-plane/service-policy input ..", &[Filter, Igp, Bgp]),
    ("interface */epbr ..", &[Filter, ForwardingOnly]),
    ("interface */ip access-group ..", &[Filter]),
    ("interface */ipv6 traffic-filter ..", &[Filter]),
    ("vlan ..", &[L2Topology]),
    ("interface */switchport ..", &[L2Topology]),
    (
        "system default interface-vlan autostate",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    (
        "no system default interface-vlan autostate",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    ("spanning-tree ..", &[L2Topology]),
    ("no spanning-tree vlan *", &[L2Topology]),
    ("interface */spanning-tree ..", &[L2Topology]),
    ("interface */channel-group ..", &[L2Topology]),
    ("interface */vpc ..", &[L2Topology]),
    (
        "interface */no switchport",
        &[L2Topology, ForwardingOnly, Igp, Bgp],
    ),
    (
        "interface */encapsulation ..",
        &[L2Topology, ForwardingOnly, Igp, Bgp],
    ),
    ("interface */lacp min-links *", &[L2Topology]),
    ("interface */lacp max-bundle ..", &[L2Topology]),
    ("interface */mtu ..", &[LinkAttributes]),
    ("interface */speed ..", &[LinkAttributes]),
    ("interface */duplex ..", &[LinkAttributes]),
    ("interface */bandwidth ..", &[LinkAttributes]),
    ("interface */ip address ..", &[ForwardingOnly, Igp, Bgp]),
    ("interface */ipv6 address ..", &[ForwardingOnly, Igp, Bgp]),
    ("interface */ipv6 forward", &[ForwardingOnly, Igp, Bgp]),
    ("interface */ip forward", &[ForwardingOnly, Igp, Bgp]),
    (
        "interface */ipv6 link-local ..",
        &[ForwardingOnly, Igp, Bgp],
    ),
    ("interface */vrf member ..", &[ForwardingOnly, Igp, Bgp]),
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
    (
        "interface */no shutdown",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    ("ip route ..", &[ForwardingOnly, Igp, Bgp]),
    ("ipv6 route ..", &[ForwardingOnly, Igp, Bgp]),
    ("vrf context ..", &[ForwardingOnly, Igp, Bgp]),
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

/// The stanzas of NX-OS that set the VXLAN tunnel end of the switch, its
/// VNIs and its router MAC, as paths of [`crate::coverage::Entry`].
const TUNNEL: &[&str] = &[
    "feature nv overlay",
    "feature vn-segment-vlan-based",
    "nv overlay ..",
    "vlan */vn-segment ..",
    "vrf context */vni ..",
    "evpn",
    "fabric forwarding ..",
];

/// True if the stanza at `path` sets the VXLAN tunnel end of the switch
/// in the config `before` or the config `after`: a stanza of [`TUNNEL`], a
/// stanza of an `nve` interface, or a stanza of the source interface of an
/// `nve` interface.
pub fn tunnel_stanza(
    before: &crate::stanza::Stanza,
    after: &crate::stanza::Stanza,
    path: &[String],
) -> bool {
    if TUNNEL
        .iter()
        .any(|p| crate::scenario::preview::under(p, path))
    {
        return true;
    }
    let Some(first) = path.first() else {
        return false;
    };
    let nve = |key: &str| {
        matches!(key.split_whitespace().collect::<Vec<_>>().as_slice(),
            ["interface", name] if name.to_ascii_lowercase().starts_with("nve"))
    };
    if nve(first) {
        return true;
    }
    [before, after].iter().any(|root| {
        root.children()
            .iter()
            .filter(|c| nve(&c.key))
            .flat_map(|c| c.children())
            .any(|c| {
                matches!(c.key.split_whitespace().collect::<Vec<_>>().as_slice(),
                    ["source-interface", i] if first.split_whitespace().eq(["interface", *i]))
            })
    })
}

/// The rules of the filters of NX-OS for the check of the sessions.
pub const FILTERS: FilterRules = FilterRules {
    stateless: true,
    before_route: true,
    own_packets: &["copp ..", "control-plane .."],
    own_packets_with: &[],
    open_mode: "connection-mode",
};

/// The tag rules of a switch port of NX-OS. On a trunk, a frame with the
/// tag of the native VLAN goes to the native VLAN with no tag: "all packets
/// that enter the device with an 802.1Q tag that matches the value of the
/// native VLAN on the trunk are stripped of any tagging and egress the
/// trunk port as untagged packets", section "Native VLAN Tagging Behavior"
/// of the chapter of [`DEFAULT_MODE_IS_ACCESS`]. A frame of VLAN 0, a priority
/// tag, is dropped on each switch port: "Cisco Nexus 9000 Series NX-OS
/// Interfaces Configuration Guide", Release 10.6(x), section "Guidelines and
/// Limitations" of "Configuring Layer 2 Interfaces", "802.1p priority-tag or
/// VLAN 0 packet is not supported". The handling of a tagged frame of the
/// VLAN of an access port has no source and is `Unknown`.
pub fn port_tags(trunk: bool, native: Option<u16>) -> rsim_functions::TagRules {
    let mut t = rsim_functions::TagRules::not_known(PORT_TPIDS, native);
    if trunk {
        t.native_tagged = rsim_functions::TagAction::Native;
    }
    t.priority_tagged = rsim_functions::TagAction::Drop;
    t
}

/// The TPID of the tag that a `dot1q-tunnel` port pushes. The source of the
/// Q-in-Q tunnels and the VLAN mapping of NX-OS is "Cisco Nexus 9000 Series
/// NX-OS Interfaces Configuration Guide, Release 10.6(x)", chapter
/// "Configuring Q-in-Q VLAN Tunnels"
/// (<https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-106x/m_configuring_q-in-q_vlan_tunnels_9x.html>).
///
/// - A `dot1q-tunnel` port puts each tagged customer frame in its access
///   VLAN and pushes the tag of that VLAN: "You assign the tunnel port
///   interface to an access VLAN ID that is unique to each customer",
///   section "Q-in-Q Tunneling". No section states the handling of an
///   untagged frame on a tunnel port, and such a frame is `Unknown`
///   ([`TUNNEL_TAKES_UNTAGGED`]). A frame with 2 tags on the port is
///   `Unknown`:
///   "Hierarchical tagging, or multi-level dot1q tagging Q-in-Q, is not
///   supported".
/// - The switch forwards a frame with 2 tags by its outer tag in the VLAN
///   of a tunnel port: "MAC address learning for Q-in-Q tagged packets is
///   based on the outer VLAN (Service Provider VLAN) tag", section
///   "Guidelines and Limitations for Q-in-Q Tunneling and Layer 2 Protocol
///   Tunneling". A trunk keeps the inner tag of such a frame. A trunk whose
///   native VLAN is a tunnel VLAN gives `Unknown` for a frame with 2 tags,
///   section "Native VLAN Hazards". A transit trunk can switch a frame
///   with 2 tags by the outer VLAN without a local tunnel port. A VLAN
///   with a VNI excludes this forwarding mode.
/// - `switchport vlan mapping <vlan> <translated vlan>` on a trunk puts the
///   frames of the tag `<vlan>` in the translated VLAN, and the trunk sends
///   the frames of the translated VLAN with the tag `<vlan>`: "On the
///   outgoing interface, traffic is converted back to the original VLAN",
///   section "Port VLAN Mappings". The mapping needs
///   `switchport vlan mapping enable`: "VLAN translation is disabled by
///   default", section "Configure Port VLAN Mapping on VLANs". No section
///   states the handling of a frame with the tag of the translated VLAN,
///   and it is `Unknown`. A selective mapping with `dot1q-tunnel` pushes
///   the service tag on ingress and removes it on egress. The `inner`
///   form is unsupported.
/// - The TPID of the pushed tag: "The switch default EtherType is 0x8100
///   for 802.1Q and Q-in-Q encapsulations", section "Change the EtherType
///   for Q-in-Q". The line `switchport dot1q ethertype` is unhandled.
///
/// Not confirmed against a device.
pub const TUNNEL_TPID: u16 = rsim_core::bits::TPID_8021Q;

/// The TPIDs of a VLAN tag that a port of NX-OS reads: 0x8100. "The switch
/// default EtherType is 0x8100 for 802.1Q and Q-in-Q encapsulations",
/// section "Change the EtherType for Q-in-Q" of the chapter of
/// [`TUNNEL_TPID`]. The line `switchport dot1q ethertype` is unhandled. A
/// frame with another TPID is `Unknown`.
///
/// A routed sub-interface reads 1 tag, from `encapsulation dot1q
/// <vlan-id>`. The Cisco Nexus 9000 Series NX-OS Interfaces Configuration
/// Guide gives no form with a second tag for a routed sub-interface.
pub const PORT_TPIDS: &[u16] = &[rsim_core::bits::TPID_8021Q];

/// The VLANs that a VLAN mapping cannot use. The chapter of
/// [`TUNNEL_TPID`] states none. The native VLAN of the port gives `Unknown`.
pub const VLAN_MAPPING_RESERVED: &[(u16, u16)] = &[];

/// The member states of `show port-channel summary`, after HST
/// `cisco_common.parse_mtu`: `P` is a member that forwards. The
/// flag `I` of a member that forwards on its own is not in `known`, so the
/// port channel of such a member gives `Unknown`.
pub const BUNDLE: crate::bundles::Rules = crate::bundles::Rules {
    form: crate::bundles::Form::Summary,
    bundled: "P",
    known: &["P", "D", "H", "s", "r", "M", "w"],
};

/// The scope of each unhandled top-level stanza and VRF stanza
/// ([`crate::gate`]). A top-level stanza with no entry gives `Unknown` for
/// each packet of the switch, and a stanza below `vrf context` with no
/// entry for each packet of its VRF. The entries with the scope `None`:
///
/// - The routing processes, the route maps and the lists of the routing
///   policies, and the routing lines of a VRF stanza: the classification
///   table marks them unhandled only in a VRF with no collected route rows,
///   and the route lookup of such a VRF gives `Unknown` with the reason
///   `vrf route table not collected`.
/// - `vlan filter` and `vlan dot1q tag native`: the reader of the VLANs
///   gives `Unknown` for the ports and the SVIs of their VLANs. A `vlan
///   access-map` acts only through a `vlan filter` line (Cisco Nexus 9000
///   Series NX-OS Security Configuration Guide, "Configuring VLAN ACLs").
/// - `ip nat`: the NAT lowering gives `Unknown` for each form that it does
///   not read.
/// - `ip ospf` and `bfd`: they change the OSPF adjacencies and the
///   detection of a failed neighbour. The collected OSPF state and route
///   table give their result, and the filter check of a scenario reads the
///   use of BFD.
/// - `ip pim` and `ip igmp`: the multicast lookup reads the collected
///   multicast routes.
///
/// `vlan configuration <list>` has the scope `Vlan`: its lines, such as
/// IGMP snooping, apply to the VLANs of its list (Cisco Nexus 9000 Series
/// NX-OS Multicast Routing Configuration Guide, "Configuring IGMP
/// Snooping").
///
/// `copp` and each line below `control-plane` have the scope
/// `LocalInput`: control plane policing acts on the packets to the switch
/// (Cisco Nexus 9000 Series NX-OS Security Configuration Guide, chapter
/// "Configuring Control Plane Policing"). An empty `control-plane` stanza
/// is known-irrelevant.
pub const GATE: &[Entry] = &[
    // The policy definition cannot affect other interfaces. The QoS
    // model forwards even when the class and marking are not evaluated.
    ("class-map ..", Scope::None),
    ("policy-map ..", Scope::None),
    ("system qos", Scope::None),
    // Nexus 9000 NX-OS 10.3(x) ePBR Configuration Guide, Configuring
    // ePBR L3, step 14. Only an interface binding applies the policy.
    // Forward and reverse select the chain for incoming traffic.
    ("epbr service *", Scope::None),
    ("epbr policy *", Scope::None),
    ("copp ..", Scope::LocalInput),
    ("control-plane/..", Scope::LocalInput),
    ("ip ospf ..", Scope::None),
    ("bfd ..", Scope::None),
    ("router bgp ..", Scope::None),
    ("router ospf ..", Scope::None),
    ("router eigrp ..", Scope::None),
    ("router isis ..", Scope::None),
    ("router rip ..", Scope::None),
    ("route-map ..", Scope::None),
    ("ip prefix-list ..", Scope::None),
    ("ip community-list ..", Scope::None),
    ("ip as-path ..", Scope::None),
    ("evpn", Scope::None),
    ("ip pim ..", Scope::None),
    ("ip igmp ..", Scope::None),
    ("vrf context */rd ..", Scope::None),
    ("vrf context */address-family ..", Scope::None),
    ("vlan filter ..", Scope::None),
    ("vlan access-map ..", Scope::None),
    ("vlan configuration ..", Scope::Vlan),
    ("vlan dot1q tag native ..", Scope::None),
    ("ip nat ..", Scope::None),
];

/// The ICMPv6 types with an implicit rule of an IPv6 access list before its
/// implicit deny, each with true for a permit and false for a rule that is
/// not known. The Nexus 7000 guide lists implicit permits of `nd-na`,
/// `nd-ns`, `router-advertisement` and `router-solicitation` (Cisco Nexus
/// 7000 Series NX-OS Security Configuration Guide, "Configuring IP ACLs").
/// The Nexus 9000 guide lists only `deny ipv6 any any`, and states that
/// Router Solicitation (133) and Router Advertisement (134) packets are
/// denied by the implicit rule while "Neighbor Solicitation (NS) and
/// Neighbor Advertisement (NA) messages do not match under the implicit
/// rule" (Cisco Nexus 9000 Series NX-OS Security Configuration Guide,
/// Release 10.3(x) / 10.4(x), "Configure IP ACLs").
/// When the `version` section does not identify the platform, all 4 types
/// stay unknown.
pub const ACL6_IMPLICIT: &[(u8, bool)] = &[(133, false), (134, false), (135, false), (136, false)];

/// Implicit IPv6 ACL rules for Cisco Nexus 9000 switches: NS (135) and NA
/// (136) are implicitly permitted; RS (133) and RA (134) fall through to
/// the implicit `deny ipv6 any any`.
pub const ACL6_IMPLICIT_N9K: &[(u8, bool)] = &[(135, true), (136, true)];

/// Implicit IPv6 ACL rules for Cisco Nexus 7000 switches: RS (133), RA
/// (134), NS (135) and NA (136) are implicitly permitted.
pub const ACL6_IMPLICIT_N7K: &[(u8, bool)] = &[(133, true), (134, true), (135, true), (136, true)];

/// Default handling of an interface ACL entry with a transport condition.
/// The Nexus 7000 NX-OS 8.x Security Configuration Guide, Configuring IP ACLs,
/// applies the IP part of a permit and skips a deny for a later fragment.
/// The Cisco NX-OS Software Hardening Guide, Filtering IP Fragments,
/// demonstrates a default IPv4 port permit. It does not settle a transport
/// deny that comes before any matching permit on other Nexus platforms.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LaterMatch {
    Permit,
    PortPermit { limited_ipv6_egress: bool },
}

/// The Nexus 9000 releases whose Security Configuration Guides document
/// permit-all for undefined and empty interface ACLs and whose Interfaces
/// Configuration Guides exclude fragmented PAT and dynamic NAT.
pub(super) fn documented_n9k(chassis: &str, version: &str) -> bool {
    let Some((train, build)) = version.trim().split_once('(') else {
        return false;
    };
    let Some((patch, _)) = build.split_once(')') else {
        return false;
    };
    let chassis = chassis.to_ascii_lowercase();
    (chassis.contains("nexus9000") || chassis.contains("nexus 9") || chassis.contains("n9k"))
        && matches!(train, "9.3" | "10.4" | "10.5" | "10.6")
        && !patch.is_empty()
        && patch.bytes().all(|b| b.is_ascii_digit())
}

/// The implicit ICMPv6 rules and later fragment handling from `show version`.
pub(super) fn acl_profile(chassis_id: Option<&str>) -> (&'static [(u8, bool)], LaterMatch) {
    let lower = chassis_id.unwrap_or_default().to_ascii_lowercase();
    if lower.contains("nexus9000") || lower.contains("nexus 9") || lower.contains("n9k") {
        // Cisco Nexus 9000 NX-OS 10.4(x), Configure IP ACLs, limitations
        // for the Nexus 9804 and 9808. Their egress RACL cannot match IPv6 fragments.
        let limited_ipv6_egress = lower.contains("9804") || lower.contains("9808");
        (
            ACL6_IMPLICIT_N9K,
            LaterMatch::PortPermit {
                limited_ipv6_egress,
            },
        )
    } else if lower.contains("nexus7000") || lower.contains("nexus 7") || lower.contains("n7k") {
        (ACL6_IMPLICIT_N7K, LaterMatch::Permit)
    } else {
        (
            ACL6_IMPLICIT,
            LaterMatch::PortPermit {
                limited_ipv6_egress: false,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use rsim_functions::TagAction;

    #[test]
    fn only_9804_and_9808_limit_egress_ipv6_fragment_matching() {
        let limited = |id| {
            matches!(
                super::acl_profile(Some(id)).1,
                super::LaterMatch::PortPermit {
                    limited_ipv6_egress: true
                }
            )
        };
        assert!(limited("Nexus9000 C9804"));
        assert!(limited("N9K-C9808"));
        assert!(!limited("N9K-C93180YC"));
        assert!(!limited("Nexus7000 C7010"));
    }

    #[test]
    fn a_frame_of_vlan_0_is_dropped_on_a_trunk_and_an_access_port() {
        assert_eq!(
            super::port_tags(true, Some(1)).priority_tagged,
            TagAction::Drop
        );
        assert_eq!(
            super::port_tags(false, Some(10)).priority_tagged,
            TagAction::Drop
        );
    }
}
