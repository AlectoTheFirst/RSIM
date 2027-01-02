//! The classification of the stanzas of a VyOS 1.4 or 1.5 configuration.

use std::collections::BTreeMap;

use super::config::NO_ROUTES;
use crate::coverage::{Entry, Reach, State, Table};
use crate::route_tables::{RouteTables, VRF, lines};
use crate::stanza::{Document, Stanza};
use Reach::{Node, Subtree};
use State::{Handled, Irrelevant, Unhandled};

/// The name of the main VRF in the collected route rows.
const DEFAULT_VRF: &str = "default";

const fn e(path: &'static str, state: State, reach: Reach) -> Entry {
    Entry { path, state, reach }
}

/// The interface kinds with handled stanzas.
const KINDS: &[&str] = &["ethernet", "dummy", "loopback", "pppoe", "wireguard"];

/// The firewall group kinds with the option of their members.
const GROUPS: &[(&str, &str)] = &[
    ("address-group", "address"),
    ("network-group", "network"),
    ("port-group", "port"),
    ("ipv6-address-group", "address"),
    ("ipv6-network-group", "network"),
    ("interface-group", "interface"),
];

/// The options of an interface or a VLAN subinterface, relative to the
/// interface.
const INTERFACE_OPTIONS: &[(&str, State, Reach)] = &[
    ("address", Handled, Subtree),
    ("disable", Handled, Subtree),
    ("description", Handled, Subtree),
    ("hw-id", Irrelevant, Subtree),
    ("mtu", Handled, Subtree),
    ("ip/adjust-mss", Irrelevant, Subtree),
    ("ipv6/adjust-mss", Irrelevant, Subtree),
    ("ip", Handled, Node),
    ("ipv6", Handled, Node),
    ("ipv6/address", Handled, Subtree),
    ("duplex", Irrelevant, Subtree),
    ("speed", Irrelevant, Subtree),
    ("offload", Irrelevant, Subtree),
    ("ring-buffer", Irrelevant, Subtree),
    ("dhcpv6-options", Handled, Subtree),
    ("authentication", Irrelevant, Subtree),
    ("source-interface", Handled, Subtree),
    ("no-peer-dns", Irrelevant, Subtree),
    ("default-route", Handled, Subtree),
    ("private-key", Irrelevant, Subtree),
    ("port", Handled, Subtree),
    ("peer", Handled, Node),
    ("peer/*", Handled, Node),
    ("peer/*/allowed-ips", Handled, Subtree),
    ("peer/*/address", Handled, Subtree),
    ("peer/*/port", Handled, Subtree),
    ("peer/*/disable", Handled, Subtree),
    ("peer/*/public-key", Handled, Subtree),
    ("peer/*/preshared-key", Irrelevant, Subtree),
    ("peer/*/persistent-keepalive", Irrelevant, Subtree),
    ("peer/*/description", Irrelevant, Subtree),
];

/// The options of a firewall or NAT rule, relative to the rule.
const RULE_OPTIONS: &[(&str, State, Reach)] = &[
    ("action", Handled, Subtree),
    ("disable", Handled, Subtree),
    ("protocol", Handled, Subtree),
    ("state", Handled, Subtree),
    ("description", Irrelevant, Subtree),
    ("log", Irrelevant, Subtree),
    ("source", Handled, Node),
    ("source/address", Handled, Subtree),
    ("source/port", Handled, Node),
    ("source/group", Handled, Node),
    ("source/group/address-group", Handled, Subtree),
    ("source/group/network-group", Handled, Subtree),
    ("source/group/port-group", Handled, Subtree),
    ("destination", Handled, Node),
    ("destination/address", Handled, Subtree),
    ("destination/port", Handled, Node),
    ("destination/group", Handled, Node),
    ("destination/group/address-group", Handled, Subtree),
    ("destination/group/network-group", Handled, Subtree),
    ("destination/group/port-group", Handled, Subtree),
    ("inbound-interface", Handled, Node),
    ("inbound-interface/name", Handled, Subtree),
    ("inbound-interface/group", Handled, Subtree),
    ("outbound-interface", Handled, Node),
    ("outbound-interface/name", Handled, Subtree),
    ("outbound-interface/group", Handled, Subtree),
    ("translation", Handled, Node),
    ("translation/address", Handled, Subtree),
    ("translation/port", Handled, Subtree),
];

/// The fixed entries.
const ENTRIES: &[Entry] = &[
    e("interfaces", Handled, Node),
    e("firewall", Handled, Node),
    e("firewall/zone", Handled, Node),
    e("firewall/zone/*", Handled, Node),
    e("firewall/zone/*/interface", Handled, Subtree),
    e("firewall/zone/*/member", Handled, Node),
    e("firewall/zone/*/member/interface", Handled, Subtree),
    e("firewall/zone/*/member/vrf", Unhandled, Subtree),
    e("firewall/zone/*/from", Handled, Node),
    e("firewall/zone/*/from/*", Handled, Node),
    e("firewall/zone/*/from/*/firewall", Handled, Node),
    e("firewall/zone/*/from/*/firewall/name", Handled, Subtree),
    e(
        "firewall/zone/*/from/*/firewall/ipv6-name",
        Handled,
        Subtree,
    ),
    e("firewall/zone/*/default-action", Handled, Subtree),
    e("firewall/zone/*/intra-zone-filtering", Handled, Subtree),
    e("firewall/zone/*/local-zone", Handled, Subtree),
    e("firewall/zone/*/default-log", Irrelevant, Subtree),
    e("firewall/zone/*/description", Irrelevant, Subtree),
    e("firewall/ipv4", Handled, Node),
    e("firewall/ipv6", Handled, Node),
    e("firewall/ipv4/forward", Handled, Node),
    e("firewall/ipv6/forward", Handled, Node),
    e("firewall/ipv4/input", Handled, Node),
    e("firewall/ipv6/input", Handled, Node),
    e("firewall/ipv4/output", Handled, Node),
    e("firewall/ipv6/output", Handled, Node),
    e("firewall/ipv4/forward/filter", Handled, Node),
    e("firewall/ipv6/forward/filter", Handled, Node),
    e(
        "firewall/ipv4/forward/filter/default-action",
        Handled,
        Subtree,
    ),
    e(
        "firewall/ipv6/forward/filter/default-action",
        Handled,
        Subtree,
    ),
    e(
        "firewall/ipv4/forward/filter/default-log",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv6/forward/filter/default-log",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv4/forward/filter/description",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv6/forward/filter/description",
        Irrelevant,
        Subtree,
    ),
    e("firewall/ipv4/forward/filter/rule", Handled, Node),
    e("firewall/ipv6/forward/filter/rule", Handled, Node),
    e("firewall/ipv4/forward/filter/rule/*", Handled, Node),
    e("firewall/ipv6/forward/filter/rule/*", Handled, Node),
    e("firewall/ipv4/input/filter", Handled, Node),
    e("firewall/ipv6/input/filter", Handled, Node),
    e(
        "firewall/ipv4/input/filter/default-action",
        Handled,
        Subtree,
    ),
    e(
        "firewall/ipv6/input/filter/default-action",
        Handled,
        Subtree,
    ),
    e(
        "firewall/ipv4/input/filter/default-log",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv6/input/filter/default-log",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv4/input/filter/description",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv6/input/filter/description",
        Irrelevant,
        Subtree,
    ),
    e("firewall/ipv4/input/filter/rule", Handled, Node),
    e("firewall/ipv6/input/filter/rule", Handled, Node),
    e("firewall/ipv4/input/filter/rule/*", Handled, Node),
    e("firewall/ipv6/input/filter/rule/*", Handled, Node),
    e("firewall/ipv4/output/filter", Handled, Node),
    e("firewall/ipv6/output/filter", Handled, Node),
    e(
        "firewall/ipv4/output/filter/default-action",
        Handled,
        Subtree,
    ),
    e(
        "firewall/ipv6/output/filter/default-action",
        Handled,
        Subtree,
    ),
    e(
        "firewall/ipv4/output/filter/default-log",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv6/output/filter/default-log",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv4/output/filter/description",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/ipv6/output/filter/description",
        Irrelevant,
        Subtree,
    ),
    e("firewall/ipv4/output/filter/rule", Handled, Node),
    e("firewall/ipv6/output/filter/rule", Handled, Node),
    e("firewall/ipv4/output/filter/rule/*", Handled, Node),
    e("firewall/ipv6/output/filter/rule/*", Handled, Node),
    e("firewall/ipv4/name", Handled, Node),
    e("firewall/ipv6/name", Handled, Node),
    e("firewall/ipv4/name/*", Handled, Node),
    e("firewall/ipv6/name/*", Handled, Node),
    e("firewall/ipv4/name/*/default-action", Handled, Subtree),
    e("firewall/ipv6/name/*/default-action", Handled, Subtree),
    e("firewall/ipv4/name/*/default-log", Irrelevant, Subtree),
    e("firewall/ipv6/name/*/default-log", Irrelevant, Subtree),
    e("firewall/ipv4/name/*/description", Irrelevant, Subtree),
    e("firewall/ipv6/name/*/description", Irrelevant, Subtree),
    e("firewall/ipv4/name/*/rule", Handled, Node),
    e("firewall/ipv6/name/*/rule", Handled, Node),
    e("firewall/ipv4/name/*/rule/*", Handled, Node),
    e("firewall/ipv6/name/*/rule/*", Handled, Node),
    e("firewall/group", Handled, Node),
    e("firewall/global-options", Handled, Node),
    e("firewall/global-options/state-policy", Handled, Subtree),
    e("firewall/global-options/all-ping", Irrelevant, Subtree),
    e(
        "firewall/global-options/broadcast-ping",
        Irrelevant,
        Subtree,
    ),
    e("firewall/global-options/ip-src-route", Irrelevant, Subtree),
    e(
        "firewall/global-options/ipv6-src-route",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/global-options/receive-redirects",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/global-options/ipv6-receive-redirects",
        Irrelevant,
        Subtree,
    ),
    e(
        "firewall/global-options/send-redirects",
        Irrelevant,
        Subtree,
    ),
    e("firewall/global-options/log-martians", Irrelevant, Subtree),
    e("firewall/global-options/syn-cookies", Irrelevant, Subtree),
    e(
        "firewall/global-options/twa-hazards-protection",
        Irrelevant,
        Subtree,
    ),
    e("nat", Handled, Node),
    e("nat/source", Handled, Node),
    e("nat/destination", Handled, Node),
    e("nat/source/rule", Handled, Node),
    e("nat/destination/rule", Handled, Node),
    e("nat/source/rule/*", Handled, Node),
    e("nat/destination/rule/*", Handled, Node),
    e("policy", Handled, Node),
    e("policy/route", Handled, Node),
    e("policy/route/*", Handled, Node),
    e("policy/route/*/interface", Handled, Subtree),
    e("policy/route/*/description", Irrelevant, Subtree),
    e("policy/route/*/rule", Handled, Node),
    e("policy/route/*/rule/*", Handled, Node),
    e("policy/route/*/rule/*/set", Handled, Node),
    e("policy/route/*/rule/*/set/table", Handled, Subtree),
    e("policy/route6", Unhandled, Subtree),
    e("policy/prefix-list", Handled, Subtree),
    e("policy/prefix-list6", Handled, Subtree),
    e("protocols", Handled, Node),
    e("protocols/static", Handled, Node),
    e("protocols/static/route", Handled, Subtree),
    e("protocols/static/route6", Handled, Subtree),
    e("protocols/static/table", Handled, Node),
    e("protocols/static/table/*", Handled, Node),
    e("protocols/static/table/*/route", Handled, Subtree),
    e("protocols/static/table/*/route6", Handled, Subtree),
    e("protocols/static/table/*/description", Irrelevant, Subtree),
    e("protocols/pim", Irrelevant, Subtree),
    e("protocols/igmp-proxy", Irrelevant, Subtree),
    e("qos", Handled, Subtree),
    e("service", Irrelevant, Node),
    e("service/haproxy", Unhandled, Subtree),
    e("service/webproxy", Unhandled, Subtree),
    e("service/dhcp-relay", Unhandled, Subtree),
    e("service/dhcpv6-relay", Unhandled, Subtree),
    e("service/broadcast-relay", Unhandled, Subtree),
    e("service/mdns", Unhandled, Subtree),
    e("system", Irrelevant, Node),
    e("system/ip", Handled, Node),
    e("system/ip/disable-forwarding", Handled, Subtree),
    e("system/ip/arp", Irrelevant, Subtree),
    e("system/ipv6", Handled, Node),
    e("system/ipv6/neighbor", Irrelevant, Subtree),
    e("system/sysctl", Unhandled, Subtree),
    // Classify each child. Capacity settings cannot change the path of a
    // fresh flow. Modules and TCP tracking settings remain unhandled.
    e("system/conntrack", Irrelevant, Node),
    e("system/conntrack/table-size", Irrelevant, Subtree),
    e("system/conntrack/hash-size", Irrelevant, Subtree),
    e("system/conntrack/expect-table-size", Irrelevant, Subtree),
    e("system/conntrack/timeout", Irrelevant, Subtree),
    e("system/conntrack/log", Irrelevant, Subtree),
    e("container", Irrelevant, Subtree),
    e("pki", Irrelevant, Subtree),
    e("vpn", Irrelevant, Node),
    e("high-availability", Irrelevant, Node),
    e("high-availability/vrrp", Irrelevant, Node),
    e("high-availability/vrrp/group", Unhandled, Subtree),
    e("vrf/name/*/table", Handled, Subtree),
    e("vrf/name/*/description", Irrelevant, Subtree),
];

/// The services of the router that change no forwarding result: the
/// management access, the name, time and address services for hosts,
/// LLDP, monitoring and the console. The VyOS 1.4 and 1.5 documentation,
/// Configuration, Service, describes each one. Each other child of
/// `service` is unhandled.
const SERVICES: &[&str] = &[
    "config-sync",
    "console-server",
    "dhcp-server",
    "dhcpv6-server",
    "dns",
    "https",
    "lldp",
    "monitoring",
    "ntp",
    "router-advert",
    "salt-minion",
    "snmp",
    "ssh",
    "tftp-server",
];

/// The system settings that change no forwarding result: the names, the
/// logins, the logs, the time, the console, the flow and sFlow accounting,
/// the options of the boot and the hardware, the crypto acceleration and
/// the scheduled tasks.
/// The VyOS 1.4 and 1.5 documentation, Configuration, System, describes
/// each one. Each other child of `system` is unhandled.
const SYSTEM: &[&str] = &[
    "acceleration",
    "config-management",
    "console",
    "domain-name",
    "domain-search",
    "flow-accounting",
    "host-name",
    "lcd",
    "login",
    "logs",
    "name-server",
    "option",
    "proxy",
    "sflow",
    "static-host-mapping",
    "syslog",
    "task-scheduler",
    "time-zone",
    "update-check",
    "watchdog",
    "wireless",
];

/// The firewall group kinds that only a rule names. A rule that names one
/// is unhandled.
const RULE_ONLY_GROUPS: &[&str] = &["domain-group", "dynamic-group", "mac-group", "remote-group"];

/// The classification table. The BGP configuration of a VRF with collected
/// route rows is known-irrelevant, because its routes come from the route
/// table; the BGP configuration of a VRF without rows is unhandled.
pub fn table(tables: &RouteTables) -> Table {
    let mut t = Table::new(ENTRIES);
    for s in SERVICES {
        t.push(&format!("service/{s}"), Irrelevant, Subtree);
    }
    for s in SYSTEM {
        t.push(&format!("system/{s}"), Irrelevant, Subtree);
    }
    for family in ["ip", "ipv6"] {
        t.push(&format!("vrf/name/*/{family}"), Handled, Node);
        for scope in ["system", "vrf/name/*"] {
            let at = format!("{scope}/{family}/nht");
            t.push(&at, Handled, Node);
            t.push(&format!("{at}/no-resolve-via-default"), Handled, Node);
        }
    }
    t.push("system/frr", Handled, Node);
    t.push("system/frr/profile", Handled, Subtree);
    for g in RULE_ONLY_GROUPS {
        t.push(&format!("firewall/group/{g}"), Irrelevant, Subtree);
    }
    super::bgp_config::push_entries(&mut t);
    super::bgp::push_entries(&mut t, tables);
    super::ospf_config::push_entries(&mut t);
    t.push("protocols/bgp", tables.routing(DEFAULT_VRF), Subtree);
    tables.push_vrfs(&mut t, &["vrf", "name", VRF, "protocols", "bgp"]);
    for kind in KINDS {
        let base = format!("interfaces/{kind}");
        t.push(&base, Handled, Node);
        t.push(&format!("{base}/*/vif"), Handled, Node);
        t.push(&format!("{base}/*/vif-s"), Handled, Node);
        t.push(&format!("{base}/*/vif-s/*/protocol"), Handled, Subtree);
        t.push(&format!("{base}/*/vif-s/*/vif-c"), Handled, Node);
        for prefix in [
            format!("{base}/*"),
            format!("{base}/*/vif/*"),
            format!("{base}/*/vif-s/*"),
            format!("{base}/*/vif-s/*/vif-c/*"),
        ] {
            t.push(&prefix, Handled, Node);
            for (opt, state, reach) in INTERFACE_OPTIONS {
                t.push(&format!("{prefix}/{opt}"), *state, *reach);
            }
        }
    }
    for (kind, field) in GROUPS {
        let base = format!("firewall/group/{kind}");
        t.push(&base, Handled, Node);
        t.push(&format!("{base}/*"), Handled, Node);
        t.push(&format!("{base}/*/{field}"), Handled, Subtree);
        t.push(&format!("{base}/*/include"), Handled, Subtree);
        t.push(&format!("{base}/*/description"), Irrelevant, Subtree);
    }
    let rules = [
        "policy/route/*/rule/*",
        "firewall/ipv4/name/*/rule/*",
        "firewall/ipv6/name/*/rule/*",
        "firewall/ipv4/forward/filter/rule/*",
        "firewall/ipv6/forward/filter/rule/*",
        "firewall/ipv4/input/filter/rule/*",
        "firewall/ipv6/input/filter/rule/*",
        "firewall/ipv4/output/filter/rule/*",
        "firewall/ipv6/output/filter/rule/*",
        "nat/source/rule/*",
        "nat/destination/rule/*",
    ];
    for rule in rules {
        let nat = rule.starts_with("nat/");
        if !nat {
            let key = if rule.starts_with("firewall/ipv6/") {
                "icmpv6"
            } else {
                "icmp"
            };
            t.push(&format!("{rule}/{key}"), Handled, Node);
            t.push(&format!("{rule}/{key}/type-name"), Handled, Subtree);
        }
        for (opt, state, reach) in RULE_OPTIONS {
            if opt.starts_with("translation") && !nat {
                continue;
            }
            t.push(&format!("{rule}/{opt}"), *state, *reach);
        }
    }
    t
}

/// The VRFs whose config has a routing protocol that adds routes, each
/// with the lines of its stanza: `protocols` gives the main VRF, and
/// `vrf name <name> protocols` gives that VRF.
pub fn dynamic_vrfs(doc: &Document) -> BTreeMap<String, Vec<(u32, u32)>> {
    let mut out: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
    let mut add = |vrf: &str, protocols: &Stanza| {
        for p in protocols.children() {
            if !NO_ROUTES.contains(&p.key.as_str()) {
                out.entry(vrf.to_string()).or_default().push(lines(p));
            }
        }
    };
    if let Some(p) = doc.root.get("protocols") {
        add(DEFAULT_VRF, p);
    }
    if let Some(names) = doc.root.at(&["vrf", "name"]) {
        for v in names.children() {
            if let Some(p) = v.get("protocols") {
                add(&v.key, p);
            }
        }
    }
    out
}
