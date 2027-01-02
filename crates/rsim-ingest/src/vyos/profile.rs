//! The vendor behaviour profile of VyOS.

use crate::scenario::ImpactDomain::{Bgp, Filter, ForwardingOnly, Igp, L2Topology, LinkAttributes};
use crate::scenario::ImpactTable;
use crate::session_check::FilterRules;
use rsim_core::{SourceSpan, VrfId};
use rsim_functions::{PortTranslation, RouteProtocol, RuleAction, UnzonedInterface, VendorProfile};

/// The paths of the unhandled stanzas that a reader of the lowering gives
/// `Unknown` for, with the segments of [`crate::coverage::Entry`]. An entry
/// covers the stanza at its path and each stanza below it.
///
/// - The global filters apply to forwarded packets, packets to the router
///   and packets from the router respectively. Unsupported children of a
///   hook gate its family at that hook.
/// - An option of a firewall, NAT or policy route rule makes the rule
///   unhandled (`Rule::unhandled`), and `policy route6` gives `Unknown` for
///   the IPv6 packets of its interfaces.
/// - `firewall zone * member vrf` makes the zone of each interface of the
///   VRF unknown.
/// - The access lists and the community lists act only through a route map
///   or a routing process, whose readers give an unknown term or a gap for
///   a node that names one.
/// - The unhandled lines of `protocols bgp`, `ospf` and `ospfv3` and the
///   `vni` of a VRF are gaps of the routing calculation, and with no
///   collected route rows the routes other than the connected and the local
///   routes are unknown.
/// - A group of `high-availability vrrp group` makes each frame of the
///   hand-off of the port of its interface to a MAC that the hand-off does
///   not hold unknown.
///
/// Each other unhandled stanza outside the lines of an interface makes each
/// packet that enters the router `Unknown` (`Config::device_unhandled`).
/// `policy local-route` and `local-route6` are such stanzas: `vyos-1x`
/// (`src/conf_mode/policy_local-route.py`) installs each rule as an `ip rule`
/// or `ip -6 rule` with the priority of its number and the selectors `from`,
/// `to`, `ipproto`, `sport`, `dport`, `fwmark` and `iif`, so it matches
/// forwarded packets too.
pub const SCOPED: &[&str] = &[
    "firewall/ipv4/forward",
    "firewall/ipv6/forward",
    "firewall/ipv4/input",
    "firewall/ipv6/input",
    "firewall/ipv4/output",
    "firewall/ipv6/output",
    "firewall/ipv4/name/*/rule/*",
    "firewall/ipv6/name/*/rule/*",
    "firewall/zone/*/member/vrf",
    "nat/source/rule/*",
    "nat/destination/rule/*",
    "policy/route/*/rule/*",
    "policy/route6",
    "policy/access-list",
    "policy/access-list6",
    "policy/large-community-list",
    "policy/extcommunity-list",
    "protocols/bgp",
    "protocols/ospf",
    "protocols/ospfv3",
    "vrf/name/*/protocols/bgp",
    "vrf/name/*/protocols/ospf",
    "vrf/name/*/protocols/ospfv3",
    "vrf/name/*/vni",
    "high-availability/vrrp/group",
];

/// True if [`SCOPED`] covers the unhandled stanza at `path`, the path of the
/// coverage report.
pub fn scoped(path: &str) -> bool {
    let keys: Vec<&str> = path.split('/').collect();
    SCOPED.iter().any(|p| {
        let segments: Vec<&str> = p.split('/').collect();
        segments.len() <= keys.len()
            && segments
                .iter()
                .zip(&keys)
                .all(|(s, k)| crate::coverage::matches(s, k))
    })
}

/// VyOS `member interface` entries use the interface names of the
/// nftables zone sets. nftables 1.0.3 supports a trailing wildcard in a set.
pub(super) fn zone_member(member: &str, interface: &str) -> Option<bool> {
    match member.split_once('*') {
        None => Some(member == interface),
        Some((prefix, "")) => Some(interface.starts_with(prefix)),
        Some((prefix, _)) => (!interface.starts_with(prefix)).then_some(false),
    }
}

/// Linux IPv4 masquerade selects a primary address on the interface
/// whose subnet contains the next hop (the destination for a connected route). Overlapping subnets leave the
/// primary or the order of selection unresolved.
pub(super) fn masquerade_primaries(
    addresses: impl Iterator<Item = (std::net::IpAddr, u8)>,
) -> Vec<(std::net::IpAddr, rsim_core::Prefix)> {
    let mut entries = Vec::new();
    for (addr, len) in addresses {
        if !addr.is_ipv4()
            || len > 32
            || addr.is_loopback()
            || addr.is_unspecified()
            || addr.is_multicast()
        {
            return Vec::new();
        }
        entries.push((addr, rsim_core::Prefix::new(addr, len)));
    }
    entries.sort_unstable();
    entries.dedup();
    entries
        .iter()
        .copied()
        .filter(|(addr, prefix)| {
            !entries.iter().any(|(other, net)| {
                (other != addr || net != prefix) && (prefix.contains(*other) || net.contains(*addr))
            })
        })
        .collect()
}

/// True: the policy route runs before the destination NAT on the
/// prerouting hook. The `vyos-1x` templates of the branches
/// `sagitta-public-unmaintained` (VyOS 1.4), `circinus-public-unmaintained`
/// (VyOS 1.5) and `rolling` put the chain `VYOS_PBR_PREROUTING` of the
/// table `vyos_mangle` at the priority -150
/// (<https://github.com/vyos/vyos-1x/blob/rolling/data/templates/firewall/nftables-policy.j2>),
/// and the chain `PREROUTING` of the table `vyos_nat` at the priority -100
/// (<https://github.com/vyos/vyos-1x/blob/rolling/data/templates/firewall/nftables-nat.j2>).
pub const PBR_BEFORE_DNAT: bool = true;

/// The connection state of a packet with no session: the Linux connection
/// tracking with `nf_conntrack_tcp_loose` 1. The `vyos-1x` definition
/// `interface-definitions/system_conntrack.xml.in` gives `system conntrack
/// tcp loose` the default `enable`, and a config line below `system
/// conntrack tcp` is unhandled.
/// VyOS 1.4 and 1.5 use netfilter. The NAT hooks of `vyos_nat` run at
/// priorities -100 and 100. Linux `nf_nat_packet` inverts the binding by
/// hook on replies. Tracked datagrams use `nf_defrag_ipv4` or `nf_defrag_ipv6`
/// and ICMP association needs the inner tuple (`nf_conntrack_inet_error`).
pub const FIRST_PACKET: rsim_functions::FirstPacket = rsim_functions::FirstPacket::Netfilter;

/// The route tables of the action `set table` of a policy route rule other
/// than `main`: 1 to 200, the validator `numeric --range 1-200` of
/// `interface-definitions/include/firewall/set-packet-modifications-table-and-vrf.xml.i`
/// of `vyos-1x`, branch `rolling`. A VRF has a table from 100 to 65535
/// (`interface-definitions/vrf.xml.in`), and the commit refuses a VRF with
/// no table with the error "table id is mandatory" in
/// `src/conf_mode/vrf.py` of the branches `sagitta-public-unmaintained`,
/// `circinus-public-unmaintained` and `rolling`
/// (<https://github.com/vyos/vyos-1x/blob/rolling/src/conf_mode/vrf.py>). A
/// rule with a table of a VRF, with a table outside this range, or in a
/// config with a VRF with no table is `Unknown`.
pub const PBR_TABLES: std::ops::RangeInclusive<u32> = 1..=200;

/// After local connection tracking, the global output filter precedes
/// VYOS_ZONE_OUTPUT. Source NAT runs in postrouting.
pub(super) fn output_chain(filter: bool, zones: bool) -> Vec<&'static str> {
    [
        filter.then_some("filter-out"),
        zones.then_some("policy-out"),
        Some("snat"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The DSCP of the outer header of a WireGuard packet. The Linux driver sets
/// the outer TOS with `ip_tunnel_ecn_encap(0, ...)` in
/// `drivers/net/wireguard/send.c`: DSCP 0 and the ECN of the inner packet.
pub const WIREGUARD_OUTER_DSCP: u8 = 0;

/// The bytes that a WireGuard encapsulation adds to a packet: the header of
/// a transport data message of 16 bytes, the Poly1305 tag of 16 bytes, the
/// outer UDP header of 8 bytes and the outer IPv4 header of 20 bytes or
/// IPv6 header of 40 bytes. "WireGuard: Next Generation Kernel Network
/// Tunnel", section 5.4.6, "Subsequent Messages: Transport Data Messages".
pub const WIREGUARD_OVERHEAD: rsim_functions::Overhead = rsim_functions::Overhead {
    ipv4: Some(60),
    ipv6: Some(80),
};

/// The UDP ports of the packets that a gate path of a relay changes, by
/// path. The DHCP relay takes the DHCP ports of RFC 2131 section 4.1, and
/// the DHCPv6 relay the ports of RFC 8415 section 7.2. The mDNS repeater
/// takes the port 5353 of RFC 6762 section 5. The broadcast relay takes the
/// ports of its config.
pub const RELAY_PORTS: &[(&str, (u16, u16))] = &[
    ("service/dhcp-relay", (67, 68)),
    ("service/dhcpv6-relay", (546, 547)),
    ("service/mdns", (5353, 5353)),
];

/// An IPsec interface alone covers ESP, AH and the UDP endpoints
/// for IKE and NAT traversal. Other options can select additional traffic.
pub(super) const IPSEC_PROTOCOLS: [u8; 2] = [50, 51];
pub(super) const IPSEC_UDP_PORTS: [(u16, u16); 2] = [(500, 500), (4500, 4500)];

/// The TPIDs of a VLAN tag that a port of VyOS reads: 0x8100, the TPID of
/// IEEE 802.1Q. The VyOS documentation, Configuration, Interfaces,
/// Ethernet, section "Regular VLANs (802.1q)": "IEEE 802.1q, often referred
/// to as Dot1q, is the industry standard for implementing VLANs on Ethernet
/// networks". A frame with another TPID and no `vif-s` of its tag is
/// `Unknown`.
pub const PORT_TPIDS: &[u16] = &[rsim_core::bits::TPID_8021Q];

/// The VLAN IDs of a `vif`, `vif-s` or `vif-c` subinterface that the
/// lowering reads: 1 to 4094. The CLI of `vyos-1x` accepts 0 to 4094
/// (`interface-definitions/include/interface/vif.xml.i`, validator `numeric
/// --range 0-4094`). The VLAN ID 0 is the null VLAN ID of a priority-tagged
/// frame (IEEE 802.1Q, table "Reserved VID values"), and the Linux handling
/// of a subinterface of VLAN 0 is not modelled. Each other key is an
/// unhandled stanza of its subinterface.
pub const VLAN_IDS: std::ops::RangeInclusive<u16> = 1..=4094;

/// The TPID of the S-tag of a `vif-s` subinterface for its `protocol`.
/// `802.1ad` gives 0x88a8, `802.1q` gives 0x8100, and another value gives
/// `None`. With no `protocol`, the S-tag has the TPID 0x88a8. Sources: the
/// VyOS documentation, Configuration, Interfaces, Ethernet, section
/// "802.1ad (QinQ)", where `vif-s` is the S-tag with the Ethertype 0x88a8,
/// and the completion help of `set interfaces ethernet <name> vif-s <id>
/// protocol`, which marks `802.1ad` as the default.
pub fn vif_s_tpid(protocol: Option<&str>) -> Option<u16> {
    match protocol {
        None | Some("802.1ad") => Some(0x88a8),
        Some("802.1q") => Some(rsim_core::bits::TPID_8021Q),
        Some(_) => None,
    }
}

/// The family of a possible default route on a dynamic access interface.
pub(super) fn access_default(option: &str, v6: bool) -> bool {
    match option {
        "pppoe" => true,
        "dhcp" => !v6,
        "dhcpv6" | "ipv6-autoconf" | "dhcpv6-pd" => v6,
        _ => false,
    }
}

/// VyOS uses the nftables ICMP type names directly (`vyos-1x`,
/// `python/vyos/firewall.py` and nft(8), "ICMP TYPE TYPE").
pub(super) fn icmp_type(name: &str) -> Option<u8> {
    Some(match name {
        "echo-reply" => 0,
        "destination-unreachable" => 3,
        "source-quench" => 4,
        "redirect" => 5,
        "echo-request" => 8,
        "router-advertisement" => 9,
        "router-solicitation" => 10,
        "time-exceeded" => 11,
        "parameter-problem" => 12,
        "timestamp-request" => 13,
        "timestamp-reply" => 14,
        "info-request" => 15,
        "info-reply" => 16,
        "address-mask-request" => 17,
        "address-mask-reply" => 18,
        _ => return None,
    })
}

/// The IPv6 firewall emits the type name as an nftables ICMPv6 type.
/// See vyos-1x circinus python/vyos/firewall.py and nft(8), table 21.
pub(super) fn icmpv6_type(name: &str) -> Option<u8> {
    Some(match name {
        "destination-unreachable" => 1,
        "packet-too-big" => 2,
        "time-exceeded" => 3,
        "parameter-problem" => 4,
        "echo-request" => 128,
        "echo-reply" => 129,
        "mld-listener-query" => 130,
        "mld-listener-report" => 131,
        "mld-listener-done" | "mld-listener-reduction" => 132,
        "nd-router-solicit" => 133,
        "nd-router-advert" => 134,
        "nd-neighbor-solicit" => 135,
        "nd-neighbor-advert" => 136,
        "nd-redirect" => 137,
        "router-renumbering" => 138,
        "ind-neighbor-solicit" => 141,
        "ind-neighbor-advert" => 142,
        "mld2-listener-report" => 143,
        _ => return None,
    })
}

/// VyOS 1.4 and 1.5.
///
/// - `firewall_default`: the default action of a zone is `drop`.
/// - `snat_port`: the source port of a source NAT rule with no translation
///   port is `Unknown`. `vyos-1x` (`python/vyos/nat.py`, branch `rolling`)
///   writes such a rule as `snat to <address>` or `masquerade`, and the
///   nft(8) man page, section "NAT STATEMENTS"
///   (<https://www.netfilter.org/projects/nftables/manpage.html>), states
///   "The snat and masquerade statements specify that the source
///   address/port of the packet should be modified" and gives no rule that
///   keeps the port.
/// - `intra_zone_default`: traffic between 2 interfaces of one zone with no
///   `intra-zone-filtering` is accepted. The documentation of 1.5 says
///   "allowed by default", and the zone template of `vyos-1x` returns these
///   packets to the forward hook, which accepts them.
/// - An interface in no zone: the lowering puts it in the zone `(no zone)`.
///   Traffic from it to a zone member gets the default action of the zone
///   of the member, because it enters that zone chain and matches no rule
///   set. Traffic to it enters no zone chain, and the forward hook accepts
///   it. The documentation says that this traffic cannot flow; that holds
///   only with a global forward filter, which the templates of `vyos-1x`
///   show. `unzoned_interface` stays unknown for an interface that the
///   lowering does not know.
///
/// The values come from the VyOS documentation, Configuration, Firewall,
/// "Zone Based Firewall"
/// (<https://docs.vyos.io/en/latest/configuration/firewall/zone.html>), and
/// from the chains `VYOS_ZONE_FORWARD` and `VZONE_<zone>` of the template
/// `data/templates/firewall/nftables-zone.j2` of `vyos-1x` on the branches
/// `sagitta-public-unmaintained` and `circinus-public-unmaintained`. They
/// are not confirmed against a device.
pub fn profile() -> VendorProfile {
    VendorProfile {
        name: "vyos".to_string(),
        acl_default: RuleAction::Deny,
        firewall_default: RuleAction::Deny,
        unzoned_interface: UnzonedInterface::Unknown,
        snat_port: PortTranslation::Allocate,
        intra_zone_default: Some(RuleAction::Permit),
        default_vrf: Some(VrfId::new("default")),
        processing_delay_ns: None,
        source: vec![
            SourceSpan::line(
                "https://docs.vyos.io/en/latest/configuration/firewall/zone.html",
                1,
            ),
            SourceSpan::line(
                "https://github.com/vyos/vyos-1x/blob/circinus-public-unmaintained/data/templates/firewall/nftables-zone.j2",
                1,
            ),
        ],
    }
}

/// The protocol words of a route of FRR, `show ip route json` and `show ipv6
/// route json`, that a routing protocol gave. Each word that is not here and
/// not in [`STATIC_WORDS`] is a learned route of another protocol.
pub const LEARNED_WORDS: &[(&str, RouteProtocol)] = &[
    ("bgp", RouteProtocol::Bgp),
    ("ospf", RouteProtocol::Ospf),
    ("ospf6", RouteProtocol::Ospf),
    ("isis", RouteProtocol::Isis),
    ("eigrp", RouteProtocol::Eigrp),
    ("rip", RouteProtocol::Rip),
];

/// The protocol words of FRR for a route that no routing protocol gave:
/// `static`, `kernel` for a route that another process installed, for
/// example PPPoE or DHCP, and `table` for a route of another kernel table.
pub const STATIC_WORDS: &[&str] = &["static", "kernel", "table"];

/// True if the next hop of a computed route resolves through a default
/// route, for the FRR profile of `system frr profile`. A collected route
/// resolves the way the device shows it.
///
/// - The FRR User Manual, page "Zebra", section "Nexthop Tracking"
///   (<https://docs.frrouting.org/en/latest/zebra.html>), on `ip nht
///   resolve-via-default`: "Allow IPv4 nexthop tracking to resolve via the
///   default route", and "This is enabled by default for a traditional
///   profile".
/// - `vyos-1x` on the branch `rolling`,
///   `interface-definitions/system_frr.xml.in`: the leaf `system frr
///   profile` takes `traditional` or `datacenter` and has
///   `<defaultValue>traditional</defaultValue>`.
///
/// The profile `traditional` and a config with no profile give true. The
/// profile `datacenter` gives false, and a computed route whose next hop
/// resolves only through a default route is not installed. A profile
/// outside [`FRR_PROFILES`] makes each packet that enters the router
/// `Unknown`. This is the profile fallback. Use
/// [`super::config::Config::nht_via_default`] for the effective rule
/// after the default or named VRF's IPv4 or IPv6 override.
pub fn computed_through_default(frr_profile: Option<&str>) -> bool {
    frr_profile.is_none_or(|p| p == "traditional")
}

/// The values of `system frr profile` in `vyos-1x`
/// `interface-definitions/system_frr.xml.in`.
pub const FRR_PROFILES: &[&str] = &["traditional", "datacenter"];

/// The label of the version line of `show version`, for example
/// `Version:          VyOS 1.4.0`. The word after [`VERSION_NAME`] is the
/// version.
pub const VERSION_LINE: &str = "Version:";

/// The word before the version on the version line.
pub const VERSION_NAME: &str = "VyOS";

/// vyos-1x python/vyos/nat.py, parse_nat_rule (sagitta and circinus):
/// the bare network target emits "prefix to <network>" without a port.
/// Current code emits a catch-all map instead. Do not select the older
/// generator by a rolling version string or an unknown release.
pub(crate) fn bare_prefix_omits_port(release: &str) -> bool {
    let mut parts = release.split('.');
    matches!((parts.next(), parts.next()), (Some("1"), Some("4" | "5")))
        && parts.all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

/// The label of the hardware model line of `show version`.
pub const MODEL_LINE: &str = "Hardware model:";

/// The label of the serial line of `show version`. The serial is the rest
/// of that line only.
pub const SERIAL_LINE: &str = "Hardware S/N:";

/// The impact domains of the stanzas of a VyOS config.
pub const IMPACT: &ImpactTable = &[
    ("firewall", &[Filter]),
    ("nat", &[ForwardingOnly]),
    ("nat66", &[ForwardingOnly]),
    ("policy", &[ForwardingOnly, Igp, Bgp]),
    ("protocols/bgp", &[Bgp]),
    ("protocols/ospf", &[Igp]),
    ("protocols/ospfv3", &[Igp]),
    ("protocols/static", &[ForwardingOnly, Igp, Bgp]),
    ("system/frr/profile", &[ForwardingOnly, Igp, Bgp]),
    ("system/ip/disable-forwarding", &[ForwardingOnly]),
    ("service/broadcast-relay", &[ForwardingOnly]),
    ("service/mdns", &[ForwardingOnly]),
    ("interfaces/bridge", &[L2Topology, ForwardingOnly, Igp, Bgp]),
    ("interfaces/*/*/address", &[ForwardingOnly, Igp, Bgp]),
    (
        "interfaces/*/*/disable",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    ("interfaces/*/*/vrf", &[ForwardingOnly, Igp, Bgp]),
    ("interfaces/*/*/mtu", &[LinkAttributes]),
    ("interfaces/*/*/description", &[]),
    ("interfaces/*/*/vif/*/address", &[ForwardingOnly, Igp, Bgp]),
    (
        "interfaces/*/*/vif/*/disable",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    ("interfaces/*/*/vif/*/vrf", &[ForwardingOnly, Igp, Bgp]),
    ("interfaces/*/*/vif/*/mtu", &[LinkAttributes]),
    ("interfaces/*/*/vif/*/description", &[]),
    (
        "interfaces/*/*/vif-s/*/protocol",
        &[ForwardingOnly, Igp, Bgp],
    ),
    (
        "interfaces/*/*/vif-s/*/address",
        &[ForwardingOnly, Igp, Bgp],
    ),
    (
        "interfaces/*/*/vif-s/*/disable",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    ("interfaces/*/*/vif-s/*/vrf", &[ForwardingOnly, Igp, Bgp]),
    ("interfaces/*/*/vif-s/*/mtu", &[LinkAttributes]),
    ("interfaces/*/*/vif-s/*/description", &[]),
    (
        "interfaces/*/*/vif-s/*/vif-c/*/address",
        &[ForwardingOnly, Igp, Bgp],
    ),
    (
        "interfaces/*/*/vif-s/*/vif-c/*/disable",
        &[ForwardingOnly, L2Topology, Igp, Bgp],
    ),
    (
        "interfaces/*/*/vif-s/*/vif-c/*/vrf",
        &[ForwardingOnly, Igp, Bgp],
    ),
    ("interfaces/*/*/vif-s/*/vif-c/*/mtu", &[LinkAttributes]),
    ("interfaces/*/*/vif-s/*/vif-c/*/description", &[]),
    ("system", &[]),
];

/// The rules of the filters of VyOS for the check of the sessions.
pub const FILTERS: FilterRules = FilterRules {
    stateless: false,
    before_route: false,
    own_packets: &["firewall"],
    own_packets_with: &[
        "firewall/ipv4/output",
        "firewall/ipv6/output",
        "firewall/zone/*/local-zone",
    ],
    open_mode: "passive",
};

/// The kinds of a collected route row of a next hop that discards the
/// packets: the FRR next hop keys `blackhole`, `reject` and `unreachable`,
/// which the VyOS route extract of `rsim-collect` writes in the column
/// `kind`. A row of a routes table of version 1 has the word in the column
/// `interface`.
pub const NULL_HOPS: &[&str] = &["blackhole", "reject", "unreachable"];

/// The Linux operational states of a link that passes packets: `UP`, and
/// `UNKNOWN`, which the kernel document `Documentation/networking/operstates.rst`
/// says to consider for user data, because not each driver sets the state.
pub const OPER_UP: &[&str] = &["UP", "UNKNOWN"];

/// The `auto-cost reference-bandwidth` that VyOS writes into the FRR config
/// of OSPFv2 and OSPFv3 when the config has none: the `defaultValue` of
/// `interface-definitions/include/ospf/auto-cost.xml.i` of `vyos-1x`, and
/// the assert of `smoketest/scripts/cli/test_protocols_ospf.py`.
pub const OSPF_REFERENCE_BANDWIDTH_MBPS: u32 = 100;

/// The number of equal-cost OSPF paths of a VyOS router with no
/// `maximum-paths` node: `MULTIPATH_NUM` of the FRR build of VyOS, 64 in the
/// VyOS documentation of `protocols ospf maximum-paths`.
pub const OSPF_MAXIMUM_PATHS: u32 = 64;
