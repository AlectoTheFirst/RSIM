//! The classification of the lines of an IOS-XE running config.

use std::collections::BTreeMap;

use super::profile::DEFAULT_VRF;
use crate::coverage::{Entry, Reach, State, Table};
use crate::route_tables::{RouteTables, VRF, lines, words};
use crate::stanza::Document;
use Reach::{Node, Subtree};
use State::{Handled, Irrelevant, Unhandled};

const fn e(path: &'static str, state: State, reach: Reach) -> Entry {
    Entry { path, state, reach }
}

/// The lines with no effect on the forwarding: the build lines before the
/// config, the management of the device, the accounts, the logging, the
/// time, the banners, and the certificates and the keys of the device
/// (`crypto pki`, `crypto key`, `crypto logging`). The IPsec and IKE
/// stanzas of `crypto` and the tracked objects of `track` are unhandled,
/// and the mask hides their secrets in the report.
///
/// The global `ipv6` lines of this table, from the Cisco IOS IPv6 Command
/// Reference: `ipv6 host` defines "a static host name-to-address mapping in
/// the host name cache" and `ipv6 icmp error-interval` configures "the
/// interval and bucket size for IPv6 Internet Control Message Protocol
/// (ICMP) error messages" (chapter "IPv6 Commands: ipv6 h to ipv6 mi"), and
/// `ipv6 dhcp pool` configures "a Dynamic Host Configuration Protocol (DHCP)
/// for IPv6 server configuration information pool" (chapter "IPv6 Commands:
/// ipv6 a to ipv6 g"), which an unhandled `ipv6 dhcp server` line of an
/// interface uses. Each other global `ipv6` line with no entry is
/// unhandled.
const MANAGEMENT: &[Entry] = &[
    e("Building configuration...", Irrelevant, Subtree),
    e("Current configuration ..", Irrelevant, Subtree),
    e("end", Irrelevant, Subtree),
    e("version ..", Irrelevant, Subtree),
    e("service ..", Irrelevant, Subtree),
    e("no service ..", Irrelevant, Subtree),
    e("hostname ..", Irrelevant, Subtree),
    e("boot-start-marker", Irrelevant, Subtree),
    e("boot-end-marker", Irrelevant, Subtree),
    e("boot ..", Irrelevant, Subtree),
    e("logging ..", Irrelevant, Subtree),
    e("no logging ..", Irrelevant, Subtree),
    e("aaa ..", Irrelevant, Subtree),
    e("no aaa ..", Irrelevant, Subtree),
    e("username ..", Irrelevant, Subtree),
    e("enable ..", Irrelevant, Subtree),
    e("tacacs server ..", Irrelevant, Subtree),
    e("tacacs-server ..", Irrelevant, Subtree),
    e("radius server ..", Irrelevant, Subtree),
    e("radius-server ..", Irrelevant, Subtree),
    e("key chain ..", Irrelevant, Subtree),
    e("login ..", Irrelevant, Subtree),
    e("ip domain ..", Irrelevant, Subtree),
    e("ip domain-name ..", Irrelevant, Subtree),
    e("ip domain-lookup", Irrelevant, Subtree),
    e("no ip domain lookup", Irrelevant, Subtree),
    e("no ip domain-lookup", Irrelevant, Subtree),
    e("ip name-server ..", Irrelevant, Subtree),
    e("ip http ..", Irrelevant, Subtree),
    e("no ip http ..", Irrelevant, Subtree),
    e("ip ssh ..", Irrelevant, Subtree),
    e("ip scp ..", Irrelevant, Subtree),
    e("ip tftp ..", Irrelevant, Subtree),
    e("ip ftp ..", Irrelevant, Subtree),
    e("ip forward-protocol ..", Irrelevant, Subtree),
    e("ip sla ..", Irrelevant, Subtree),
    e("crypto pki ..", Irrelevant, Subtree),
    e("crypto key ..", Irrelevant, Subtree),
    e("crypto logging ..", Irrelevant, Subtree),
    e("ipv6 host ..", Irrelevant, Subtree),
    e("ipv6 icmp error-interval ..", Irrelevant, Subtree),
    e("ipv6 dhcp pool ..", Irrelevant, Subtree),
    e("license ..", Irrelevant, Subtree),
    e("snmp-server ..", Irrelevant, Subtree),
    e("no snmp-server ..", Irrelevant, Subtree),
    e("snmp ..", Irrelevant, Subtree),
    e("ntp ..", Irrelevant, Subtree),
    e("clock ..", Irrelevant, Subtree),
    e("line ..", Irrelevant, Subtree),
    e("banner ..", Irrelevant, Subtree),
    e("control-plane", Irrelevant, Node),
    e("platform ..", Irrelevant, Subtree),
    e("no platform ..", Irrelevant, Subtree),
    e("redundancy ..", Irrelevant, Subtree),
    e("diagnostic ..", Irrelevant, Subtree),
    e("memory ..", Irrelevant, Subtree),
    e("archive ..", Irrelevant, Subtree),
    e("call-home ..", Irrelevant, Subtree),
    e("subscriber ..", Irrelevant, Subtree),
    e("multilink ..", Irrelevant, Subtree),
    e("switch * provision ..", Irrelevant, Subtree),
    e("transceiver ..", Irrelevant, Subtree),
    e("vtp ..", Irrelevant, Subtree),
    e("cdp ..", Irrelevant, Subtree),
    e("lldp ..", Irrelevant, Subtree),
];

/// The handled lines and the options of the handled stanzas with no effect
/// on the forwarding. The speed, the duplex and the negotiation of a port
/// are known-irrelevant, because the collected interface state gives the
/// link state. The lines `ipv6 nd`, `ipv6 redirects` and `ipv6
/// unreachables` of an interface are known-irrelevant, and the IPv6
/// addresses of an interface are read.
const FORWARDING: &[Entry] = &[
    e("interface *", Handled, Node),
    e("interface */autostate", Handled, Subtree),
    e("interface */no autostate", Handled, Subtree),
    e("interface */switchport autostate exclude", Handled, Subtree),
    e(
        "interface */no switchport autostate exclude",
        Handled,
        Subtree,
    ),
    e("interface */shutdown", Handled, Subtree),
    e("interface */no shutdown", Handled, Subtree),
    e("interface */vrf forwarding *", Handled, Subtree),
    e("interface */ip vrf forwarding *", Handled, Subtree),
    e("interface */ip address ..", Handled, Subtree),
    e("interface */no ip address", Handled, Subtree),
    e("interface */ipv6 address ..", Handled, Subtree),
    e("interface */ip access-group * in", Handled, Subtree),
    e("interface */ip access-group * out", Handled, Subtree),
    e("interface */ipv6 traffic-filter * in", Handled, Subtree),
    e("interface */ipv6 traffic-filter * out", Handled, Subtree),
    e("interface */ip nat inside", Handled, Subtree),
    e("interface */ip nat outside", Handled, Subtree),
    e("interface */service-policy input *", Handled, Subtree),
    e("interface */service-policy output *", Handled, Subtree),
    e("control-plane/service-policy input *", Handled, Subtree),
    e("interface */mtu *", Handled, Subtree),
    e("interface */ip mtu *", Handled, Subtree),
    e("interface */encapsulation dot1Q ..", Handled, Subtree),
    e("interface */channel-group ..", Handled, Subtree),
    e("interface */port-channel min-links *", Handled, Subtree),
    e("interface */lacp min-bundle *", Handled, Subtree),
    e("interface */lacp max-bundle *", Handled, Subtree),
    e("lacp system-priority *", Irrelevant, Subtree),
    e("interface */switchport", Handled, Subtree),
    e("interface */no switchport", Handled, Subtree),
    e("interface */switchport mode access", Handled, Subtree),
    e("interface */switchport mode trunk", Handled, Subtree),
    e("interface */switchport mode dot1q-tunnel", Handled, Subtree),
    e("interface */switchport vlan mapping * *", Handled, Subtree),
    e(
        "interface */switchport vlan mapping * dot1q-tunnel *",
        Handled,
        Subtree,
    ),
    // `l2protocol-tunnel` changes only the frames of the layer 2 protocols
    // that it names, such as CDP: Cisco document 217726, "Configure and
    // Troubleshoot QinQ and L2PT on Catalyst 9000 Switches".
    e("interface */l2protocol-tunnel ..", Irrelevant, Subtree),
    e("interface */switchport access vlan *", Handled, Subtree),
    e(
        "interface */switchport trunk native vlan *",
        Handled,
        Subtree,
    ),
    e(
        "interface */switchport trunk allowed vlan ..",
        Handled,
        Subtree,
    ),
    e(
        "interface */switchport trunk encapsulation dot1q",
        Handled,
        Subtree,
    ),
    e("interface */switchport nonegotiate", Irrelevant, Subtree),
    e("interface */standby version *", Handled, Subtree),
    e("interface */standby * ip ..", Handled, Subtree),
    e("interface */standby * priority *", Handled, Subtree),
    e("interface */standby * preempt ..", Handled, Subtree),
    e("interface */standby * mac-address *", Handled, Subtree),
    e("interface */standby * timers ..", Irrelevant, Subtree),
    e(
        "interface */standby * authentication ..",
        Irrelevant,
        Subtree,
    ),
    e("interface */standby * name ..", Irrelevant, Subtree),
    e("interface */vrrp * ip ..", Handled, Subtree),
    e("interface */vrrp * priority *", Handled, Subtree),
    e("interface */vrrp * preempt ..", Handled, Subtree),
    e("interface */vrrp * timers ..", Irrelevant, Subtree),
    e("interface */vrrp * authentication ..", Irrelevant, Subtree),
    e("interface */vrrp * description ..", Irrelevant, Subtree),
    e("interface */description ..", Handled, Subtree),
    e("interface */negotiation ..", Irrelevant, Subtree),
    e("interface */speed ..", Irrelevant, Subtree),
    e("interface */duplex ..", Irrelevant, Subtree),
    e("interface */load-interval ..", Irrelevant, Subtree),
    e("interface */carrier-delay ..", Irrelevant, Subtree),
    e("interface */keepalive ..", Irrelevant, Subtree),
    e("interface */no keepalive", Irrelevant, Subtree),
    e("interface */cdp ..", Irrelevant, Subtree),
    e("interface */no cdp ..", Irrelevant, Subtree),
    e("interface */lldp ..", Irrelevant, Subtree),
    e("interface */no lldp ..", Irrelevant, Subtree),
    e("interface */logging event ..", Irrelevant, Subtree),
    e("interface */no logging event ..", Irrelevant, Subtree),
    e("interface */power inline ..", Irrelevant, Subtree),
    e("interface */udld ..", Irrelevant, Subtree),
    e("interface */lacp ..", Irrelevant, Subtree),
    e("interface */bandwidth *", Handled, Subtree),
    e("interface */bandwidth ..", Irrelevant, Subtree),
    e("interface */delay ..", Irrelevant, Subtree),
    e("interface */ip redirects", Irrelevant, Subtree),
    e("interface */ip directed-broadcast", Handled, Subtree),
    e("interface */ip directed-broadcast *", Handled, Subtree),
    e("interface */no ip directed-broadcast", Handled, Subtree),
    e("interface */no ip redirects", Irrelevant, Subtree),
    e("interface */ip unreachables", Irrelevant, Subtree),
    e("interface */no ip unreachables", Irrelevant, Subtree),
    e("interface */no ip proxy-arp", Irrelevant, Subtree),
    e("interface */no snmp trap link-status", Irrelevant, Subtree),
    e("interface */ipv6 enable", Handled, Subtree),
    e("interface */ipv6 nd ..", Irrelevant, Subtree),
    e("interface */ipv6 redirects", Irrelevant, Subtree),
    e("interface */no ipv6 redirects", Irrelevant, Subtree),
    e("interface */ipv6 unreachables", Irrelevant, Subtree),
    e("interface */no ipv6 unreachables", Irrelevant, Subtree),
    e("vrf definition *", Handled, Node),
    e("vrf definition */description ..", Irrelevant, Subtree),
    e("vrf definition */address-family ipv4", Handled, Node),
    e(
        "vrf definition */address-family ipv6 ..",
        Irrelevant,
        Subtree,
    ),
    e("vrf definition */exit-address-family", Irrelevant, Subtree),
    e("ip vrf *", Handled, Node),
    e("ip vrf */description ..", Irrelevant, Subtree),
    e("ip access-list match-local-traffic", Handled, Node),
    e("ipv6 access-list match-local-traffic", Handled, Node),
    e("object-group network *", Handled, Node),
    e("object-group network */host *", Handled, Subtree),
    e("object-group network */* *", Handled, Subtree),
    e("object-group network */description ..", Irrelevant, Subtree),
    e("ip access-list extended *", Handled, Node),
    e("ip access-list extended */*", Handled, Subtree),
    e("ip access-list standard *", Handled, Node),
    e("ip access-list standard */*", Handled, Subtree),
    e("access-list ..", Handled, Subtree),
    e("ipv6 access-list *", Handled, Node),
    e("ipv6 access-list */*", Handled, Subtree),
    e("ip route ..", Handled, Subtree),
    e("ip routing", Handled, Subtree),
    e("no ip routing", Handled, Subtree),
    e("ip nat inside source ..", Handled, Subtree),
    e("ip nat pool ..", Handled, Subtree),
    e("ip nat translation ..", Irrelevant, Subtree),
    e("vtp mode *", Handled, Subtree),
    e("vlan *", Handled, Node),
    e("vlan */name ..", Handled, Subtree),
    e("ipv6 unicast-routing", Handled, Subtree),
    e("no ipv6 unicast-routing", Handled, Subtree),
    e("ipv6 multicast-routing ..", Unhandled, Subtree),
    e("ipv6 route ..", Handled, Subtree),
    e("ipv6 nat ..", Unhandled, Subtree),
];

/// The classification table, with the mask of the secrets. The routing
/// lines of a VRF with collected route rows are known-irrelevant, because
/// its routes come from the route table; the routing lines of a VRF
/// without rows are unhandled. The route maps, the lists of the routing
/// policies and the routing lines of an interface are known-irrelevant only
/// if each VRF with a dynamic protocol has rows. The BGP and OSPF lines
/// that a reader reads are handled in each VRF.
pub fn table(tables: &RouteTables) -> Table {
    let mut t = Table::new(MANAGEMENT).with_mask(super::mask);
    for entry in FORWARDING {
        t.push(entry.path, entry.state, entry.reach);
    }
    let default = tables.routing(DEFAULT_VRF);
    let shared = tables.shared();
    crate::stp::push_entries(&mut t);
    super::bgp_config::push_entries(&mut t);
    super::bgp::push_entries(&mut t, tables);
    super::ospf_config::push_entries(&mut t, tables);
    for p in ["router bgp", "router eigrp", "router rip"] {
        t.push_levels(&[&format!("{p} ..")], default, Subtree);
        for af in ["address-family ipv4", "address-family ipv4 unicast"] {
            tables.push_vrfs(&mut t, &[&format!("{p} .."), &format!("{af} vrf {VRF} ..")]);
        }
    }
    for p in ["router ospf", "router isis"] {
        t.push_levels(&[&format!("{p} ..")], default, Subtree);
        tables.push_vrfs(&mut t, &[&format!("{p} * vrf {VRF} ..")]);
        tables.push_vrfs(&mut t, &[&format!("{p} .."), &format!("vrf {VRF}")]);
    }
    for object in [
        "route-map ..",
        "ip prefix-list ..",
        "ip community-list ..",
        "ip as-path ..",
        "ip bgp-community ..",
    ] {
        t.push_levels(&[object], shared, Subtree);
    }
    for option in [
        "ip ospf ..",
        "ip router ..",
        "ip authentication ..",
        "ip summary-address ..",
    ] {
        t.push_levels(&["interface *", option], shared, Subtree);
    }
    for option in ["rd ..", "route-target .."] {
        tables.push_vrfs(&mut t, &[&format!("vrf definition {VRF}"), option]);
        tables.push_vrfs(&mut t, &[&format!("ip vrf {VRF}"), option]);
    }
    for option in ["route-target ..", "import ..", "export .."] {
        tables.push_vrfs(
            &mut t,
            &[
                &format!("vrf definition {VRF}"),
                "address-family ipv4",
                option,
            ],
        );
    }
    t
}

/// The VRFs whose config has a dynamic routing protocol, each with the
/// lines that show it: a routing process gives the default VRF, or the VRF
/// of its `vrf` word, and the VRF of each of its `address-family ipv4 vrf`,
/// `address-family ipv4 unicast vrf` and `vrf` lines; the route distinguisher, a route target or an address
/// family of a VRF gives that VRF; an `ip router` line or an `ip ospf`
/// line with an area gives the VRF of the interface.
pub fn dynamic_vrfs(doc: &Document) -> BTreeMap<String, Vec<(u32, u32)>> {
    let mut out: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
    let mut add = |vrf: &str, l: (u32, u32)| out.entry(vrf.to_string()).or_default().push(l);
    for s in doc.root.children() {
        let w = words(s);
        match w.as_slice() {
            [
                "router",
                "bgp" | "ospf" | "eigrp" | "isis" | "rip",
                rest @ ..,
            ] => {
                match rest {
                    [_, "vrf", v, ..] => add(v, lines(s)),
                    _ => add(DEFAULT_VRF, lines(s)),
                }
                for c in s.children() {
                    match words(c).as_slice() {
                        ["address-family", "ipv4", "vrf", v, ..]
                        | ["address-family", "ipv4", "unicast", "vrf", v, ..]
                        | ["vrf", v] => add(v, lines(c)),
                        _ => {}
                    }
                }
            }
            ["vrf", "definition", v] | ["ip", "vrf", v] => {
                for c in s.children() {
                    if matches!(
                        words(c).first(),
                        Some(&("rd" | "route-target" | "address-family"))
                    ) {
                        add(v, lines(c));
                    }
                }
            }
            ["interface", _] => {
                let vrf = s
                    .children()
                    .iter()
                    .find_map(|c| match words(c).as_slice() {
                        ["vrf", "forwarding", v] | ["ip", "vrf", "forwarding", v] => {
                            Some((*v).to_string())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| DEFAULT_VRF.to_string());
                for c in s.children() {
                    let cw = words(c);
                    if cw.starts_with(&["ip", "router"])
                        || (cw.starts_with(&["ip", "ospf"]) && cw.get(3) == Some(&"area"))
                    {
                        add(&vrf, lines(c));
                    }
                }
            }
            _ => {}
        }
    }
    out
}
