//! The handlers of a VyOS configuration: typed structures from the stanza
//! tree. Each handler records the stanzas that it reads.

use std::collections::{BTreeMap, BTreeSet};

use crate::stanza::{Body, Document, Stanza};

/// A line range of the canonical form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Lines {
    pub first: u32,
    pub last: u32,
}

impl Lines {
    fn of(s: &Stanza) -> Lines {
        Lines {
            first: s.first_line,
            last: s.last_line,
        }
    }
}

/// The kind of an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Ethernet,
    Dummy,
    Loopback,
    Pppoe,
    Wireguard,
}

/// An interface or a VLAN subinterface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// The name of the interface in the kernel, for example `eth0.10`.
    pub name: String,
    pub kind: Kind,
    /// The static addresses with their prefix length, for example
    /// `192.0.2.1/24`.
    pub addresses: Vec<String>,
    /// The address options that the device sets at run time, for example
    /// `dhcp`, `dhcpv6` or `autoconf`.
    pub dynamic: Vec<String>,
    pub disabled: bool,
    /// The underlay interface of a PPPoE interface.
    pub source_interface: Option<String>,
    /// The VRF of the interface, `None` for the default VRF.
    pub vrf: Option<String>,
    /// The listen port of a WireGuard interface.
    pub port: Option<String>,
    /// The peers of a WireGuard interface that are not disabled, in name
    /// order.
    pub peers: Vec<WireguardPeer>,
    /// The text of the `description` option.
    pub description: Option<(String, Lines)>,
    /// The IP MTU of the `mtu` option, `None` with no option or with a
    /// value that is not a number. The OSPF reader reads it from the stanza.
    pub mtu: Option<u32>,
    /// The path and the lines of each unhandled stanza of the interface,
    /// from the coverage report ([`set_unhandled`]).
    pub unhandled: Vec<(String, Lines)>,
    /// The VLAN tags of a subinterface, the outer tag first: one tag for a
    /// `vif` or a `vif-s`, 2 tags for a `vif-c`. Empty for an interface with
    /// no tag.
    pub tags: Vec<rsim_core::VlanTag>,
    pub lines: Lines,
}

/// Gives each interface the unhandled stanzas of the coverage report inside
/// its lines, and the config each other unhandled stanza that
/// [`super::profile::scoped`] does not cover. An unhandled stanza of an
/// interface is an unhandled stanza of each subinterface below it too: of
/// the `vif` and `vif-s` subinterfaces of a port, and of the `vif-c`
/// subinterfaces of a `vif-s`. `at` holds the first line, the last line and
/// the path of each unhandled stanza.
pub fn set_unhandled(c: &mut Config, at: &[(u32, u32, String)]) {
    c.device_unhandled.clear();
    // An unsupported tracking child already has its masked path and
    // exact source in coverage. Add a gate here only for malformed values
    // at known paths. Both kinds keep their family and VRF in invalid_nht.
    if !c.invalid_nht.is_empty() {
        let covered: BTreeSet<_> = at
            .iter()
            .map(|(first, last, _)| Lines {
                first: *first,
                last: *last,
            })
            .collect();
        c.device_unhandled.extend(
            c.invalid_nht
                .iter()
                .filter(|(_, _, _, lines)| !covered.contains(lines))
                .map(|(vrf, _, path, lines)| (format!("{path} in VRF {vrf}"), *lines)),
        );
    }
    for (first, last, path) in at {
        let lines = Lines {
            first: *first,
            last: *last,
        };
        let inner = c
            .interfaces
            .iter()
            .filter(|i| i.lines.first <= *first && *last <= i.lines.last)
            .min_by_key(|i| i.lines.last - i.lines.first)
            .map(|i| i.lines);
        if let Some(outer) = inner.filter(|_| path.starts_with("interfaces/")) {
            for i in c
                .interfaces
                .iter_mut()
                .filter(|i| outer.first <= i.lines.first && i.lines.last <= outer.last)
            {
                i.unhandled.push((path.clone(), lines));
            }
        } else if !super::profile::scoped(path) {
            // Retain the device gate's system family label after splitting
            // out tracking. Attribute it only to the offending sibling.
            let gate = match path.rsplit_once('/') {
                Some((family @ ("system/ip" | "system/ipv6"), key)) if key != "nht" => family,
                _ => path,
            };
            c.device_unhandled.push((gate.to_string(), lines));
        }
    }
}

/// The public key associates runtime observations with the configured peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireguardPeer {
    pub public_key: Option<String>,
    pub observation: Option<rsim_core::SourceSpan>,
    pub sessions: Vec<rsim_functions::ObservedTransport>,
    pub transport_gap: bool,
    pub transport_spans: Vec<rsim_core::SourceSpan>,
    pub name: String,
    pub allowed_ips: Vec<String>,
    pub unread_allowed: Vec<Lines>,
    pub endpoint_conflicts: Vec<rsim_core::SourceSpan>,
    pub allowed_rows: Vec<(rsim_core::SourceSpan, Vec<String>)>,
    /// The address of the endpoint.
    pub address: Option<String>,
    /// The UDP port of the endpoint.
    pub port: Option<String>,
    pub lines: Lines,
}

/// The action of a firewall rule or of a default action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Accept,
    Drop,
    Reject,
    /// An action that the handler does not know. The rule is unhandled.
    Other(String),
}

impl Action {
    fn parse(s: &str) -> Action {
        match s {
            "accept" => Action::Accept,
            "drop" => Action::Drop,
            "reject" => Action::Reject,
            other => Action::Other(other.to_string()),
        }
    }
}

/// The source or the destination of a rule, as text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Side {
    pub address: Option<String>,
    pub port: Option<String>,
    pub address_group: Option<String>,
    pub network_group: Option<String>,
    pub port_group: Option<String>,
}

/// The match options of a rule, as text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleMatch {
    pub protocol: Option<String>,
    pub source: Side,
    pub destination: Side,
    pub inbound_interface: Option<String>,
    pub outbound_interface: Option<String>,
    /// The interface group of `inbound-interface group`.
    pub inbound_group: Option<String>,
    /// The interface group of `outbound-interface group`.
    pub outbound_group: Option<String>,
    pub icmp_type_name: Option<String>,
    pub state: Vec<String>,
}

/// A rule of a firewall rule set, a NAT rule or a policy route rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub number: u32,
    pub action: Option<Action>,
    pub matches: RuleMatch,
    pub disabled: bool,
    /// The translation address of a NAT rule, for example `masquerade`.
    pub translation_address: Option<String>,
    pub translation_port: Option<String>,
    /// The table of a policy route rule, for example `main` or `100`.
    pub table: Option<String>,
    /// The options with no handler. A rule with such an option is
    /// unhandled.
    pub unhandled: Vec<String>,
    /// True if a `set` option of the rule has no handler. The action of the
    /// rule on the matched packets is then not known.
    pub unknown_set: bool,
    pub lines: Lines,
}

/// The IP family of a rule set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

/// A named firewall rule set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSet {
    pub family: Family,
    pub name: String,
    pub default_action: Option<Action>,
    /// The rules, by rule number.
    pub rules: Vec<Rule>,
    pub lines: Lines,
}

/// The rule sets of the traffic from one zone to another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneFrom {
    pub from: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub lines: Lines,
}

/// A firewall zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    pub name: String,
    pub members: Vec<String>,
    /// VRFs specified by `member vrf` or through the older `interface` leaf.
    pub member_vrfs: Vec<String>,
    pub local: bool,
    pub default_action: Option<Action>,
    /// The action of the traffic between 2 interfaces of the zone.
    pub intra_zone: Option<Action>,
    pub from: Vec<ZoneFrom>,
    pub lines: Lines,
}

/// The actions of the global state policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatePolicy {
    pub established: Option<Action>,
    pub related: Option<Action>,
    pub invalid: Option<Action>,
    pub lines: Lines,
}

/// A static route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticRoute {
    pub prefix: String,
    /// The table, `None` for the main table.
    pub table: Option<String>,
    pub gateways: Vec<String>,
    pub interfaces: Vec<String>,
    pub blackhole: bool,
    /// The administrative distance of each next hop that states one, by
    /// `next-hop <address>`, `interface <name>` or `blackhole`.
    pub distances: BTreeMap<String, u8>,
    pub unhandled: Vec<String>,
    pub lines: Lines,
}

/// A policy route set with its interfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRoute {
    /// `V4` for `policy route`, `V6` for `policy route6`.
    pub family: Family,
    pub name: String,
    pub interfaces: Vec<String>,
    pub rules: Vec<Rule>,
    pub lines: Lines,
}

/// A QoS policy on an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qos {
    pub interface: String,
    pub direction: String,
    pub policy: String,
    pub lines: Lines,
}

/// The handled parts of a VyOS configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// The value of `system host-name`.
    pub host_name: Option<String>,
    pub interfaces: Vec<Interface>,
    pub zones: Vec<Zone>,
    pub rule_sets: Vec<RuleSet>,
    pub address_groups: Groups,
    pub network_groups: Groups,
    pub port_groups: Groups,
    /// The groups of `firewall group interface-group`, with the interface
    /// names of `interface`.
    pub interface_groups: Groups,
    pub ipv6_address_groups: Groups,
    pub ipv6_network_groups: Groups,
    pub state_policy: StatePolicy,
    pub source_nat: Vec<Rule>,
    pub destination_nat: Vec<Rule>,
    pub policy_routes: Vec<PolicyRoute>,
    pub static_routes: Vec<StaticRoute>,
    pub qos: Vec<Qos>,
    /// The global forward filter of each family (`firewall ipv4 forward
    /// filter` and `ipv6 forward filter`), named `ipv4 forward filter` and
    /// `ipv6 forward filter`.
    pub forward_filters: Vec<RuleSet>,
    /// The families whose `forward` node has a child that the handlers do
    /// not read, such as `raw`, or whose forward filter has such a child.
    pub forward_unhandled: Vec<Family>,
    /// The global input filter of each family (`firewall ipv4 input
    /// filter` and `ipv6 input filter`), named `ipv4 input filter` and
    /// `ipv6 input filter`.
    pub input_filters: Vec<RuleSet>,
    /// The families whose `input` node has a child that the handlers do
    /// not read, such as `raw`, or whose input filter has such a child.
    pub input_unhandled: Vec<Family>,
    /// The global output filter of each family (`firewall ipv4 output
    /// filter` and `ipv6 output filter`), named `ipv4 output filter` and
    /// `ipv6 output filter`.
    pub output_filters: Vec<RuleSet>,
    /// The families whose `output` node has a child that the handlers do
    /// not read, such as `raw`, or whose output filter has such a child.
    pub output_unhandled: Vec<Family>,
    /// True if the config has policy routes of the packets of the router
    /// itself (`policy local-route` or `local-route6`), which the handlers
    /// do not read.
    pub local_route: bool,
    /// The children of `protocols` that can add routes, for example `bgp`
    /// or `ospf`.
    pub routing_protocols: Vec<(String, Lines)>,
    /// The interface of each group of `high-availability vrrp group`, with
    /// the lines of the group.
    pub vrrp: Vec<(String, Lines)>,
    /// The path and the lines of each unhandled stanza outside the lines of
    /// an interface that [`super::profile::scoped`] does not cover
    /// ([`set_unhandled`]).
    pub device_unhandled: Vec<(String, Lines)>,
    /// The values of `vrf name * table`.
    pub vrf_tables: Vec<String>,
    /// True if a VRF of `vrf name` has no `table`.
    pub vrf_without_table: bool,
    /// The value of `system frr profile`.
    pub frr_profile: Option<String>,
    /// Explicit suppression by VRF and transport family, IPv4 then IPv6.
    pub nht_disabled: BTreeMap<String, [Option<Lines>; 2]>,
    /// A malformed tracking command cannot establish a usable default.
    pub invalid_nht: Vec<(String, bool, String, Lines)>,
    /// The lines of `system frr`.
    pub frr_lines: Lines,
    /// The UDP ports of `service broadcast-relay id * port`, `None` when an
    /// id has no port that the reader can read.
    pub broadcast_relay_ports: Option<Vec<u16>>,
    /// The kernel forwarding switch affects transit after local delivery
    /// has been distinguished. Keep its own lines for the deny rule.
    pub ip_forwarding_disabled: Option<Lines>,
    pub(crate) relay_interfaces: BTreeMap<u16, BTreeSet<String>>,
    pub(crate) service_interfaces: BTreeMap<String, BTreeSet<String>>,
    pub(crate) server_ports: Option<Vec<u16>>,
    pub(crate) bond_networks: Option<Vec<rsim_core::Prefix>>,
    pub(crate) strict_validation: bool,
    /// The BGP processes, neighbours and listen ranges.
    pub bgp: crate::bgp_peers::BgpConfig,
    /// The BGP processes and the gaps for the BGP calculation, with no file
    /// in the spans.
    pub bgp_routing: crate::bgp_config::DeviceBgp,
    /// The first lines of the stanzas that the handlers read.
    pub read: BTreeSet<u32>,
}

impl Config {
    /// Source of the explicit tracking override in this routing table.
    pub fn nht_suppression(&self, vrf: &str, ipv6: bool) -> Option<Lines> {
        self.nht_disabled.get(vrf)?[usize::from(ipv6)]
    }

    /// Source of an unreadable tracking setting, including malformed containers.
    pub fn invalid_nht_for(&self, vrf: &str, ipv6: bool) -> Option<Lines> {
        self.invalid_nht
            .iter()
            .find(|(name, v6, _, _)| name == vrf && *v6 == ipv6)
            .map(|(_, _, _, lines)| *lines)
    }

    /// The FRR profile supplies the default independently for each family.
    pub fn nht_via_default(&self, vrf: &str, ipv6: bool) -> bool {
        self.invalid_nht_for(vrf, ipv6).is_none()
            && self.nht_suppression(vrf, ipv6).is_none()
            && super::profile::computed_through_default(self.frr_profile.as_deref())
    }

    /// The rule set of a family and a name.
    pub fn rule_set(&self, family: Family, name: &str) -> Option<&RuleSet> {
        self.rule_sets
            .iter()
            .find(|r| r.family == family && r.name == name)
    }
}

/// Firewall groups by name: the members with the members of the `include`
/// groups, or the reason that the members are not known.
pub type Groups = BTreeMap<String, Result<Vec<String>, String>>;

/// The children of `protocols` that add no routes to the route table.
pub(crate) const NO_ROUTES: &[&str] = &["static", "pim", "igmp-proxy"];

struct Reader {
    read: BTreeSet<u32>,
}

fn read_nht(r: &mut Reader, root: &Stanza, vrf: &str, c: &mut Config) {
    for (index, family) in ["ip", "ipv6"].into_iter().enumerate() {
        let Some(container) = r.at(root, &[family]) else {
            continue;
        };
        let invalid = |path: String, s: &Stanza| (vrf.to_string(), index == 1, path, Lines::of(s));
        if !matches!(container.body, Body::Object(_)) {
            c.invalid_nht.push(invalid(family.to_string(), container));
            continue;
        }
        let Some(node) = r.at(container, &["nht"]) else {
            continue;
        };
        if !matches!(node.body, Body::Object(_)) {
            c.invalid_nht.push(invalid(format!("{family}/nht"), node));
            continue;
        }
        for child in node.children() {
            if child.key != "no-resolve-via-default" {
                c.invalid_nht.push(invalid(format!("{family}/nht"), child));
            }
        }
        let Some(flag) = node.get("no-resolve-via-default") else {
            continue;
        };
        r.mark(flag);
        let lines = Lines::of(flag);
        let valid = match &flag.body {
            Body::Object(options) => options.is_empty(),
            Body::Scalar(s) => s.is_empty() || s == "null",
            Body::Array(_) => false,
        };
        if !valid {
            // Nested settings retain their individual coverage spans.
            for child in flag.children() {
                c.invalid_nht.push(invalid(
                    format!("{family}/nht/no-resolve-via-default"),
                    child,
                ));
            }
            c.invalid_nht.push(invalid(
                format!("{family}/nht/no-resolve-via-default"),
                flag,
            ));
            continue;
        }
        c.nht_disabled.entry(vrf.to_string()).or_default()[index] = Some(lines);
    }
}

impl Reader {
    fn mark(&mut self, s: &Stanza) {
        self.read.insert(s.first_line);
    }

    fn mark_all(&mut self, s: &Stanza) {
        self.read.insert(s.first_line);
        for c in s.children() {
            self.mark_all(c);
        }
    }

    /// The child at a path, with the stanzas on the path marked.
    fn at<'a>(&mut self, s: &'a Stanza, path: &[&str]) -> Option<&'a Stanza> {
        let mut cur = s;
        for k in path {
            cur = cur.get(k)?;
            self.mark(cur);
        }
        Some(cur)
    }

    /// The texts of a leaf, with the leaf marked as a whole.
    fn texts(&mut self, s: &Stanza, key: &str) -> Vec<String> {
        match s.get(key) {
            Some(c) => {
                self.mark_all(c);
                c.texts().into_iter().map(str::to_string).collect()
            }
            None => Vec::new(),
        }
    }

    fn text(&mut self, s: &Stanza, key: &str) -> Option<String> {
        self.texts(s, key).into_iter().next()
    }

    /// True if the stanza has the key, with the key marked as a whole.
    fn flag(&mut self, s: &Stanza, key: &str) -> bool {
        match s.get(key) {
            Some(c) => {
                self.mark_all(c);
                true
            }
            None => false,
        }
    }
}

fn members(s: &Stanza) -> &[Stanza] {
    match &s.body {
        Body::Object(c) => c,
        _ => &[],
    }
}

// A partially readable list cannot exclude any other attachment.
fn selector_values(s: &Stanza) -> Option<Vec<&str>> {
    let values = match &s.body {
        Body::Scalar(value) => vec![value.as_str()],
        Body::Array(items) => items.iter().map(Stanza::text).collect::<Option<Vec<_>>>()?,
        Body::Object(_) => return None,
    };
    (!values.is_empty()
        && values
            .iter()
            .all(|v| !v.trim().is_empty() && !matches!(*v, "null" | "true" | "false")))
    .then_some(values)
}

/// Retain the selectors even when a service cannot be simulated. A
/// missing selector cannot be treated as an empty list of permitted inputs.
fn read_gate_selectors(root: &Stanza, c: &mut Config) {
    for (path, suffix) in [
        ("service/mdns", &["repeater", "interface"][..]),
        ("protocols/mpls", &["interface"][..]),
        ("service/upnp", &["wan-interface"][..]),
        ("vpn/ipsec", &["interface"][..]),
    ] {
        let keys = path.split('/').collect::<Vec<_>>();
        if let Some(stanza) = root.at(&keys)
            && let Some(names) = stanza.at(suffix).and_then(selector_values)
            && (path != "vpn/ipsec" || members(stanza).len() == 1)
        {
            c.service_interfaces
                .insert(path.into(), names.into_iter().map(str::to_owned).collect());
        }
    }
    if let Some(ids) = root.at(&["service", "broadcast-relay", "id"]) {
        let mut unknown = BTreeSet::new();
        for relay in members(ids) {
            let Some(port) = relay
                .get("port")
                .and_then(Stanza::text)
                .and_then(|p| p.parse::<u16>().ok())
            else {
                continue;
            };
            let names = relay
                .get("interface")
                .and_then(selector_values)
                .unwrap_or_default();
            if names.is_empty() {
                unknown.insert(port);
            } else {
                c.relay_interfaces
                    .entry(port)
                    .or_default()
                    .extend(names.into_iter().map(str::to_owned));
            }
        }
        c.relay_interfaces.retain(|p, _| !unknown.contains(p));
    }
    if let Some(servers) = root.at(&["high-availability", "virtual-server"]) {
        c.server_ports = members(servers)
            .iter()
            .map(|s| s.get("port")?.text()?.parse().ok())
            .collect::<Option<Vec<_>>>()
            .filter(|v| !v.is_empty());
    }
    if let Some(bonds) = root.at(&["interfaces", "bonding"]) {
        let addresses = members(bonds)
            .iter()
            .map(|b| {
                if members(b).len() != 1 {
                    return None;
                }
                selector_values(b.get("address")?)
            })
            .collect::<Option<Vec<_>>>();
        c.bond_networks = addresses
            .and_then(|rows| {
                rows.into_iter()
                    .flatten()
                    .map(|s| {
                        let (ip, len) = s.split_once('/')?;
                        let ip: std::net::IpAddr = ip.parse().ok()?;
                        let len = len.parse::<u8>().ok()?;
                        (len <= if ip.is_ipv4() { 32 } else { 128 })
                            .then(|| rsim_core::Prefix::new(ip, len))
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .filter(|v| !v.is_empty());
    }
    c.strict_validation = root
        .at(&["firewall", "global-options", "source-validation"])
        .and_then(Stanza::text)
        == Some("strict");
}

/// Reads the handled parts of a VyOS configuration.
pub fn read(doc: &Document) -> Config {
    let mut r = Reader {
        read: BTreeSet::new(),
    };
    let root = &doc.root;
    let mut c = Config {
        host_name: root
            .at(&["system", "host-name"])
            .and_then(|s| s.text())
            .map(str::to_string),
        broadcast_relay_ports: root
            .at(&["service", "broadcast-relay", "id"])
            .and_then(|ids| {
                members(ids)
                    .iter()
                    .map(|id| id.get("port")?.text()?.parse::<u16>().ok())
                    .collect()
            }),
        ..Config::default()
    };
    if let Some(off) = r.at(root, &["system", "ip", "disable-forwarding"]) {
        c.ip_forwarding_disabled = Some(Lines::of(off));
    }
    read_gate_selectors(root, &mut c);
    if let Some(ifs) = r.at(root, &["interfaces"]) {
        read_interfaces(&mut r, ifs, &mut c);
    }
    if let Some(fw) = r.at(root, &["firewall"]) {
        read_firewall(&mut r, fw, &mut c);
    }
    if let Some(nat) = r.at(root, &["nat"]) {
        if let Some(src) = r.at(nat, &["source", "rule"]) {
            c.source_nat = read_rules(&mut r, src, RuleKind::Nat);
        }
        if let Some(dst) = r.at(nat, &["destination", "rule"]) {
            c.destination_nat = read_rules(&mut r, dst, RuleKind::Nat);
        }
    }
    if let Some(policy) = root.get("policy") {
        c.local_route = policy.get("local-route").is_some() || policy.get("local-route6").is_some();
    }
    if let Some(policy) = r.at(root, &["policy"]) {
        for (key, family) in [("route", Family::V4), ("route6", Family::V6)] {
            let Some(route) = r.at(policy, &[key]) else {
                continue;
            };
            for p in members(route) {
                r.mark(p);
                let rules = r
                    .at(p, &["rule"])
                    .map(|x| read_rules(&mut r, x, RuleKind::Policy))
                    .unwrap_or_default();
                c.policy_routes.push(PolicyRoute {
                    family,
                    name: p.key.clone(),
                    interfaces: r.texts(p, "interface"),
                    rules,
                    lines: Lines::of(p),
                });
            }
        }
    }
    if let Some(groups) = root
        .get("high-availability")
        .and_then(|h| h.get("vrrp"))
        .and_then(|v| v.get("group"))
    {
        for g in members(groups) {
            if let Some(i) = g.get("interface").and_then(Stanza::text) {
                c.vrrp.push((i.to_string(), Lines::of(g)));
            }
        }
    }
    if let Some(protocols) = root.get("protocols") {
        c.routing_protocols = members(protocols)
            .iter()
            .filter(|p| !NO_ROUTES.contains(&p.key.as_str()))
            .map(|p| (p.key.clone(), Lines::of(p)))
            .collect();
    }
    if let Some(st) = r.at(root, &["protocols"]).and_then(|p| p.get("static")) {
        r.mark(st);
        if let Some(routes) = st.get("route") {
            r.mark(routes);
            read_static(&mut r, routes, None, &mut c);
        }
        if let Some(routes) = st.get("route6") {
            r.mark(routes);
            read_static(&mut r, routes, None, &mut c);
        }
        if let Some(tables) = st.get("table") {
            r.mark(tables);
            for t in members(tables) {
                r.mark(t);
                for key in ["route", "route6"] {
                    if let Some(routes) = t.get(key) {
                        r.mark(routes);
                        read_static(&mut r, routes, Some(t.key.clone()), &mut c);
                    }
                }
            }
        }
    }
    if let Some(system) = root.get("system") {
        read_nht(&mut r, system, "default", &mut c);
    }
    if let Some(frr) = r.at(root, &["system", "frr"]) {
        c.frr_profile = r.text(frr, "profile");
        c.frr_lines = Lines::of(frr);
    }
    if let Some(names) = r.at(root, &["vrf", "name"]) {
        for v in members(names) {
            r.mark(v);
            read_nht(&mut r, v, &v.key, &mut c);
            let tables = r.texts(v, "table");
            if tables.is_empty() {
                c.vrf_without_table = true;
            }
            c.vrf_tables.extend(tables);
        }
    }
    if let Some(qos) = r.at(root, &["qos"]) {
        r.mark_all(qos);
        if let Some(ifs) = qos.get("interface") {
            for i in members(ifs) {
                for d in members(i) {
                    c.qos.push(Qos {
                        interface: i.key.clone(),
                        direction: d.key.clone(),
                        policy: d.text().unwrap_or_default().to_string(),
                        lines: Lines::of(d),
                    });
                }
            }
        }
    }
    c.bgp = super::bgp::read(root, &mut r.read);
    c.bgp_routing = super::bgp_config::read(root, &c.bgp, "".into(), &mut r.read);
    super::ospf_config::mark(root, &mut r.read);
    c.read = r.read;
    c
}

fn read_interfaces(r: &mut Reader, ifs: &Stanza, c: &mut Config) {
    let kinds = [
        ("ethernet", Kind::Ethernet),
        ("dummy", Kind::Dummy),
        ("loopback", Kind::Loopback),
        ("pppoe", Kind::Pppoe),
        ("wireguard", Kind::Wireguard),
    ];
    for (key, kind) in kinds {
        let Some(group) = ifs.get(key) else {
            continue;
        };
        r.mark(group);
        for i in members(group) {
            r.mark(i);
            let parent = read_interface(r, i, i.key.clone(), kind);
            let parent_disabled = parent.disabled;
            c.interfaces.push(parent);
            if let Some(vifs) = i.get("vif") {
                r.mark(vifs);
                for v in members(vifs) {
                    r.mark(v);
                    let name = format!("{}.{}", i.key, v.key);
                    let mut vif = read_interface(r, v, name, kind);
                    vif.disabled |= parent_disabled;
                    match vlan(&v.key) {
                        Some(id) => vif.tags = vec![rsim_core::VlanTag::dot1q(id)],
                        None => vif.unhandled.push((
                            format!("interfaces {key} {} vif {}", i.key, v.key),
                            Lines::of(v),
                        )),
                    }
                    c.interfaces.push(vif);
                }
            }
            if let Some(stacks) = i.get("vif-s") {
                r.mark(stacks);
                for v in members(stacks) {
                    read_stacked(r, c, i, v, (key, kind), parent_disabled);
                }
            }
        }
    }
}

/// The VLAN ID of the key of a subinterface, in
/// [`super::profile::VLAN_IDS`].
fn vlan(key: &str) -> Option<u16> {
    key.parse::<u16>()
        .ok()
        .filter(|id| super::profile::VLAN_IDS.contains(id))
}

/// Reads a `vif-s` subinterface `v` of the interface `i` and its `vif-c`
/// subinterfaces. The S-tag has the TPID of `protocol`
/// ([`super::profile::vif_s_tpid`]). A VLAN or a protocol that does not
/// read is an unhandled stanza of the subinterface.
fn read_stacked(
    r: &mut Reader,
    c: &mut Config,
    i: &Stanza,
    v: &Stanza,
    (key, kind): (&str, Kind),
    parent_disabled: bool,
) {
    r.mark(v);
    let path = format!("interfaces {key} {} vif-s {}", i.key, v.key);
    let mut outer = read_interface(r, v, format!("{}.{}", i.key, v.key), kind);
    outer.disabled |= parent_disabled;
    let protocol = r.text(v, "protocol");
    let tag = match (
        vlan(&v.key),
        super::profile::vif_s_tpid(protocol.as_deref()),
    ) {
        (Some(vlan), Some(tpid)) => Some(rsim_core::VlanTag { vlan, tpid }),
        (None, _) | (_, None) => None,
    };
    match tag {
        Some(t) => outer.tags = vec![t],
        None => outer.unhandled.push((path.clone(), Lines::of(v))),
    }
    if let Some(inner) = v.get("vif-c") {
        r.mark(inner);
        for cv in members(inner) {
            r.mark(cv);
            let name = format!("{}.{}.{}", i.key, v.key, cv.key);
            let mut sub = read_interface(r, cv, name, kind);
            sub.disabled |= outer.disabled;
            match (tag, vlan(&cv.key)) {
                (Some(t), Some(id)) => sub.tags = vec![t, rsim_core::VlanTag::dot1q(id)],
                (None, _) | (_, None) => sub
                    .unhandled
                    .push((format!("{path} vif-c {}", cv.key), Lines::of(cv))),
            }
            c.interfaces.push(sub);
        }
    }
    c.interfaces.push(outer);
}

fn read_interface(r: &mut Reader, s: &Stanza, name: String, kind: Kind) -> Interface {
    let mut addresses = Vec::new();
    let mut dynamic = Vec::new();
    // texts only returns scalar members. Keep an unread member from
    // turning the remaining addresses into an apparently complete list.
    let mut unhandled = Vec::new();
    if let Some(node) = s.get("address") {
        match &node.body {
            Body::Scalar(_) => {}
            Body::Object(_) => unhandled.push(("address".into(), Lines::of(node))),
            Body::Array(items) => {
                for item in items.iter().filter(|x| x.text().is_none()) {
                    unhandled.push(("address".into(), Lines::of(item)));
                }
            }
        }
    }
    for a in r.texts(s, "address") {
        if a.contains('/') {
            addresses.push(a);
        } else {
            dynamic.push(a);
        }
    }
    if let Some(v6) = s.get("ipv6") {
        r.mark(v6);
        if let Some(a) = v6.get("address") {
            r.mark_all(a);
            for opt in members(a) {
                dynamic.push(format!("ipv6-{}", opt.key));
            }
        }
    }
    if let Some(ip) = s.get("ip") {
        r.mark(ip);
    }
    if let Some(pd) = s.get("dhcpv6-options") {
        r.mark_all(pd);
        dynamic.push("dhcpv6-pd".to_string());
    }
    if kind == Kind::Pppoe {
        dynamic.push("pppoe".to_string());
        r.flag(s, "default-route");
    }
    let mut peers = Vec::new();
    if let Some(ps) = s.get("peer") {
        r.mark(ps);
        for p in members(ps) {
            r.mark(p);
            let peer = WireguardPeer {
                public_key: r.text(p, "public-key"),
                observation: None,
                sessions: Vec::new(),
                transport_gap: false,
                transport_spans: Vec::new(),
                name: p.key.clone(),
                allowed_ips: r.texts(p, "allowed-ips"),
                unread_allowed: p
                    .get("allowed-ips")
                    .into_iter()
                    .flat_map(|node| match &node.body {
                        Body::Array(items) => items.as_slice(),
                        _ => std::slice::from_ref(node),
                    })
                    .filter(|item| {
                        item.text()
                            .is_none_or(|s| s.parse::<rsim_core::Prefix>().is_err())
                    })
                    .map(Lines::of)
                    .collect(),
                endpoint_conflicts: Vec::new(),
                allowed_rows: Vec::new(),
                address: r.text(p, "address"),
                port: r.text(p, "port"),
                lines: Lines::of(p),
            };
            if !r.flag(p, "disable") {
                peers.push(peer);
            }
        }
    }
    peers.sort_by(|a, b| a.name.cmp(&b.name));
    let description = match s.get("description") {
        Some(d) => r.text(s, "description").map(|t| (t, Lines::of(d))),
        None => None,
    };
    Interface {
        description,
        name,
        kind,
        addresses,
        dynamic,
        disabled: r.flag(s, "disable"),
        source_interface: r.text(s, "source-interface"),
        vrf: r.text(s, "vrf"),
        port: r.text(s, "port"),
        mtu: r.text(s, "mtu").and_then(|t| t.parse().ok()),
        peers,
        unhandled,
        tags: Vec::new(),
        lines: Lines::of(s),
    }
}

fn read_base_filter(
    r: &mut Reader,
    fw: &Stanza,
    family: &str,
    f: Family,
    hook: &str,
    filters: &mut Vec<RuleSet>,
    unhandled_families: &mut Vec<Family>,
) {
    let Some(node) = fw.at(&[family, hook]) else {
        return;
    };
    r.mark(node);
    let mut unhandled = members(node).iter().any(|x| x.key != "filter");
    if let Some(filter) = node.get("filter") {
        r.mark(filter);
        unhandled |= members(filter).iter().any(|x| {
            !["rule", "default-action", "default-log", "description"].contains(&x.key.as_str())
        });
        let rules = r
            .at(filter, &["rule"])
            .map(|x| read_rules(r, x, RuleKind::Firewall(f)))
            .unwrap_or_default();
        filters.push(RuleSet {
            family: f,
            name: format!("{family} {hook} filter"),
            // `default-action` of a base chain has the default value `accept`.
            default_action: Some(
                r.text(filter, "default-action")
                    .map_or(Action::Accept, |a| Action::parse(&a)),
            ),
            rules,
            lines: Lines::of(filter),
        });
    }
    if unhandled {
        unhandled_families.push(f);
    }
}

fn read_firewall(r: &mut Reader, fw: &Stanza, c: &mut Config) {
    for (family, f) in [("ipv4", Family::V4), ("ipv6", Family::V6)] {
        read_base_filter(
            r,
            fw,
            family,
            f,
            "forward",
            &mut c.forward_filters,
            &mut c.forward_unhandled,
        );
        read_base_filter(
            r,
            fw,
            family,
            f,
            "input",
            &mut c.input_filters,
            &mut c.input_unhandled,
        );
        read_base_filter(
            r,
            fw,
            family,
            f,
            "output",
            &mut c.output_filters,
            &mut c.output_unhandled,
        );
    }
    if let Some(groups) = fw.get("group") {
        r.mark(groups);
        for key in [
            "address-group",
            "network-group",
            "port-group",
            "ipv6-address-group",
            "ipv6-network-group",
            "interface-group",
        ] {
            let Some(g) = groups.get(key) else {
                continue;
            };
            r.mark_all(g);
            let (field, map) = match key {
                "port-group" => ("port", &mut c.port_groups),
                "network-group" => ("network", &mut c.network_groups),
                "ipv6-network-group" => ("network", &mut c.ipv6_network_groups),
                "ipv6-address-group" => ("address", &mut c.ipv6_address_groups),
                "interface-group" => ("interface", &mut c.interface_groups),
                _ => ("address", &mut c.address_groups),
            };
            *map = read_groups(g, field);
        }
    }
    if let Some(sp) = r.at(fw, &["global-options", "state-policy"]) {
        r.mark_all(sp);
        let action = |k: &str| {
            sp.at(&[k, "action"])
                .and_then(Stanza::text)
                .map(Action::parse)
        };
        c.state_policy = StatePolicy {
            established: action("established"),
            related: action("related"),
            invalid: action("invalid"),
            lines: Lines::of(sp),
        };
    }
    for (key, family) in [("ipv4", Family::V4), ("ipv6", Family::V6)] {
        let Some(names) = r.at(fw, &[key, "name"]) else {
            continue;
        };
        for n in members(names) {
            r.mark(n);
            let rules = r
                .at(n, &["rule"])
                .map(|x| read_rules(r, x, RuleKind::Firewall(family)))
                .unwrap_or_default();
            c.rule_sets.push(RuleSet {
                family,
                name: n.key.clone(),
                // `default-action` of a named rule set defaults to `drop` (VyOS 1.4).
                default_action: Some(
                    r.text(n, "default-action")
                        .map_or(Action::Drop, |a| Action::parse(&a)),
                ),
                rules,
                lines: Lines::of(n),
            });
        }
    }
    if let Some(zones) = r.at(fw, &["zone"]) {
        for z in members(zones) {
            r.mark(z);
            let mut from = Vec::new();
            if let Some(f) = z.get("from") {
                r.mark(f);
                for x in members(f) {
                    r.mark(x);
                    let fwk = x.get("firewall");
                    if let Some(fwk) = fwk {
                        r.mark(fwk);
                    }
                    from.push(ZoneFrom {
                        from: x.key.clone(),
                        ipv4: fwk.and_then(|f| r.text(f, "name")),
                        ipv6: fwk.and_then(|f| r.text(f, "ipv6-name")),
                        lines: Lines::of(x),
                    });
                }
            }
            let (mut members_of, mut member_vrfs) = z
                .get("member")
                .map(|m| {
                    r.mark(m);
                    (r.texts(m, "interface"), r.texts(m, "vrf"))
                })
                .unwrap_or_default();
            // VyOS 1.4 and 1.5 use a direct interface leaf. The firewall
            // 17-to-18 migration moves VRF names from that leaf to member
            // vrf. Keep that uncertainty on interfaces of the named VRF.
            for name in r.texts(z, "interface") {
                if c.interfaces.iter().any(|i| i.vrf.as_ref() == Some(&name)) {
                    member_vrfs.push(name);
                } else {
                    members_of.push(name);
                }
            }
            let intra = z.get("intra-zone-filtering").map(|i| {
                r.mark_all(i);
                i.get("action")
                    .and_then(Stanza::text)
                    .map_or(Action::Other("firewall".into()), Action::parse)
            });
            c.zones.push(Zone {
                name: z.key.clone(),
                members: members_of,
                member_vrfs,
                local: r.flag(z, "local-zone"),
                default_action: r.text(z, "default-action").map(|a| Action::parse(&a)),
                intra_zone: intra,
                from,
                lines: Lines::of(z),
            });
        }
    }
}

/// The options that a rule handler reads. An option that is not here makes
/// the rule unhandled.
const RULE_KEYS: &[&str] = &[
    "action",
    "disable",
    "protocol",
    "state",
    "source",
    "destination",
    "inbound-interface",
    "outbound-interface",
    "translation",
    "set",
];

const SIDE_KEYS: &[&str] = &["address", "port", "group"];
const GROUP_KEYS: &[&str] = &["address-group", "network-group", "port-group"];

/// The members of an option other than `known`, each as `<key> <member>`.
fn others(s: &Stanza, key: &str, known: &[&str]) -> Vec<String> {
    members(s)
        .iter()
        .filter(|o| !known.contains(&o.key.as_str()))
        .map(|o| format!("{key} {}", o.key))
        .collect()
}

/// The groups of one kind, each with the members of its `include` groups.
/// An include of a group that does not exist, or an option other than
/// `field`, `include` and `description`, makes the members of the group
/// unknown.
fn read_groups(g: &Stanza, field: &str) -> Groups {
    let texts = |x: &Stanza, k: &str| -> Vec<String> {
        x.get(k)
            .map(|v| v.texts().into_iter().map(str::to_string).collect())
            .unwrap_or_default()
    };
    let by_name: BTreeMap<&str, &Stanza> = members(g).iter().map(|x| (x.key.as_str(), x)).collect();
    let mut out = Groups::new();
    for name in by_name.keys() {
        let mut values: Vec<String> = Vec::new();
        let mut problem = None;
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut visiting = BTreeSet::new();
        let mut stack = vec![((*name).to_string(), false)];
        while let Some((n, leaving)) = stack.pop() {
            if leaving {
                visiting.remove(n.as_str());
                continue;
            }
            if field == "port" && visiting.contains(n.as_str()) {
                problem = Some(format!("port group {n} has a circular include"));
                break;
            }
            let Some(x) = by_name.get(n.as_str()) else {
                problem = Some(format!("{} {n} does not exist", g.key));
                break;
            };
            if !seen.insert(x.key.as_str()) {
                continue;
            }
            let invalid = |v: &Stanza| match &v.body {
                crate::stanza::Body::Object(_) => true,
                crate::stanza::Body::Array(items) => items.iter().any(|item| item.text().is_none()),
                crate::stanza::Body::Scalar(_) => false,
            };
            if !matches!(x.body, crate::stanza::Body::Object(_))
                || [field, "include"]
                    .iter()
                    .any(|k| x.get(k).is_some_and(invalid))
            {
                problem = Some(format!("{} {n} has invalid members", g.key));
                break;
            }
            if let Some(o) = members(x)
                .iter()
                .find(|o| ![field, "include", "description"].contains(&o.key.as_str()))
            {
                problem = Some(format!("{} {n} has the option {}", g.key, o.key));
                break;
            }
            for v in texts(x, field) {
                if !values.contains(&v) {
                    values.push(v);
                }
            }
            visiting.insert(x.key.as_str());
            stack.push((n, true));
            stack.extend(
                texts(x, "include")
                    .into_iter()
                    .rev()
                    .map(|name| (name, false)),
            );
        }
        out.insert((*name).to_string(), problem.map_or(Ok(values), Err));
    }
    out
}

#[derive(Clone, Copy)]
enum RuleKind {
    Nat,
    Policy,
    Firewall(Family),
}

/// Only a policy route rule reads `set table`. NAT has no ICMP type selector.
fn read_rules(r: &mut Reader, rules: &Stanza, kind: RuleKind) -> Vec<Rule> {
    let reads_table = matches!(kind, RuleKind::Policy);
    let icmp_key = match kind {
        RuleKind::Nat => None,
        RuleKind::Firewall(Family::V6) => Some("icmpv6"),
        RuleKind::Firewall(Family::V4) | RuleKind::Policy => Some("icmp"),
    };
    let mut out = Vec::new();
    for x in members(rules) {
        r.mark(x);
        let mut unhandled = Vec::new();
        for opt in members(x) {
            if !RULE_KEYS.contains(&opt.key.as_str())
                && Some(opt.key.as_str()) != icmp_key
                && opt.key != "description"
                && opt.key != "log"
            {
                unhandled.push(opt.key.clone());
            }
        }
        let side = |r: &mut Reader, key: &str, unhandled: &mut Vec<String>| -> Side {
            let Some(s) = x.get(key) else {
                return Side::default();
            };
            r.mark(s);
            for o in members(s) {
                if !SIDE_KEYS.contains(&o.key.as_str()) {
                    unhandled.push(format!("{key} {}", o.key));
                }
            }
            let mut side = Side {
                address: s.get("address").and_then(|address| {
                    r.mark_all(address);
                    let value = match &address.body {
                        Body::Array(items) if items.len() == 1 => items[0].text(),
                        _ => address.text(),
                    };
                    if value.is_none() {
                        unhandled.push(format!("{key} address"));
                    }
                    value.map(str::to_string)
                }),
                port: s.get("port").and_then(|port| {
                    r.mark(port);
                    if port.text().is_none() {
                        unhandled.push(format!("{key} port"));
                    }
                    port.text().map(str::to_string)
                }),
                ..Side::default()
            };
            if let Some(g) = s.get("group") {
                r.mark(g);
                for o in members(g) {
                    if !GROUP_KEYS.contains(&o.key.as_str()) {
                        unhandled.push(format!("{key} group {}", o.key));
                    }
                }
                side.address_group = r.text(g, "address-group");
                side.network_group = r.text(g, "network-group");
                side.port_group = r.text(g, "port-group");
            }
            side
        };
        let source = side(r, "source", &mut unhandled);
        let destination = side(r, "destination", &mut unhandled);
        let iface = |r: &mut Reader, key: &str, unhandled: &mut Vec<String>| {
            x.get(key).and_then(|s| {
                r.mark(s);
                if !matches!(s.body, Body::Object(_)) {
                    unhandled.push(key.to_string());
                    return None;
                }
                unhandled.extend(others(s, key, &["name", "group"]));
                Some((r.text(s, "name"), r.text(s, "group")))
            })
        };
        let (inbound_interface, inbound_group) =
            iface(r, "inbound-interface", &mut unhandled).unwrap_or_default();
        let (outbound_interface, outbound_group) =
            iface(r, "outbound-interface", &mut unhandled).unwrap_or_default();
        let icmp_type_name = icmp_key.and_then(|key| {
            let s = x.get(key)?;
            r.mark(s);
            unhandled.extend(others(s, key, &["type-name"]));
            let name = r.text(s, "type-name");
            if name.is_none() && (s.get("type-name").is_some() || members(s).is_empty()) {
                unhandled.push(format!("{key} type-name"));
            }
            name
        });
        let (translation_address, translation_port) = match x.get("translation") {
            Some(t) => {
                r.mark(t);
                unhandled.extend(others(t, "translation", &["address", "port"]));
                (r.text(t, "address"), r.text(t, "port"))
            }
            None => (None, None),
        };
        let mut unknown_set = false;
        let table = x.get("set").and_then(|s| {
            r.mark(s);
            for o in members(s) {
                if !(reads_table && o.key == "table") {
                    unhandled.push(format!("set {}", o.key));
                    unknown_set = true;
                }
            }
            if reads_table {
                r.text(s, "table")
            } else {
                None
            }
        });
        let state = r.texts(x, "state");
        if state.is_empty() && x.get("state").is_some() {
            unhandled.push("state".to_string());
        }
        out.push(Rule {
            number: x.key.parse().unwrap_or(u32::MAX),
            action: r.text(x, "action").map(|a| Action::parse(&a)),
            matches: RuleMatch {
                protocol: r.text(x, "protocol"),
                source,
                destination,
                inbound_interface,
                outbound_interface,
                inbound_group,
                outbound_group,
                icmp_type_name,
                state,
            },
            disabled: r.flag(x, "disable"),
            translation_address,
            translation_port,
            table,
            unhandled,
            unknown_set,
            lines: Lines::of(x),
        });
    }
    out.sort_by_key(|x| x.number);
    out
}

/// An explicit disable or distance 255 removes a static next hop.
fn eligible(r: &mut Reader, h: &Stanza, key: &str, route: &mut StaticRoute) -> bool {
    if h.get("disable").is_some() && key != "blackhole" {
        return false;
    }
    let Some(d) = r.text(h, "distance") else {
        return true;
    };
    match d.parse::<u8>() {
        Ok(255) => return false,
        Ok(n) if n > 0 => {
            route.distances.insert(key.to_string(), n);
        }
        _ => route.unhandled.push(format!("{key} distance {d}")),
    }
    true
}

fn read_static(r: &mut Reader, routes: &Stanza, table: Option<String>, c: &mut Config) {
    for p in members(routes) {
        r.mark(p);
        let mut route = StaticRoute {
            prefix: p.key.clone(),
            table: table.clone(),
            gateways: Vec::new(),
            interfaces: Vec::new(),
            blackhole: false,
            distances: BTreeMap::new(),
            unhandled: Vec::new(),
            lines: Lines::of(p),
        };
        let mut excluded = false;
        for opt in members(p) {
            match opt.key.as_str() {
                "next-hop" | "interface" => {
                    r.mark_all(opt);
                    for h in members(opt) {
                        let key = format!("{} {}", opt.key, h.key);
                        if !eligible(r, h, &key, &mut route) {
                            excluded = true;
                            continue;
                        }
                        route.unhandled.extend(others(h, &key, &["distance"]));
                        if opt.key == "next-hop" {
                            route.gateways.push(h.key.clone());
                        } else {
                            route.interfaces.push(h.key.clone());
                        }
                    }
                }
                "blackhole" => {
                    r.mark_all(opt);
                    route
                        .unhandled
                        .extend(others(opt, "blackhole", &["distance"]));
                    route.blackhole = eligible(r, opt, "blackhole", &mut route);
                    excluded |= !route.blackhole;
                }
                "description" => r.mark_all(opt),
                other => route.unhandled.push(other.to_string()),
            }
        }
        if !excluded
            || route.blackhole
            || !route.interfaces.is_empty()
            || !route.gateways.is_empty()
            || !route.unhandled.is_empty()
        {
            c.static_routes.push(route);
        }
    }
}
