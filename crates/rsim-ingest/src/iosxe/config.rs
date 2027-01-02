//! The handlers of an IOS-XE running config: the typed structures of the
//! handled lines.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use rsim_core::Mac;

use crate::coverage::{State, Table};
pub use crate::nxos::config::Lines;
use crate::nxos::config::{
    Ace, Acl, AclAction, AddrSpec, Address, FhrpKind, NatKind, NatPool, NatRole, NatRule, PortMode,
    PortSpec, StaticRoute, ace, addr_spec, mask_len, nat_rule, static_route, vlan_list,
};
use crate::stanza::{Document, Stanza};

fn lines_of(s: &Stanza) -> Lines {
    Lines {
        first: s.first_line,
        last: s.last_line,
    }
}

/// An HSRP group (`standby`) or a VRRP group (`vrrp`) of an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FhrpGroup {
    pub kind: FhrpKind,
    pub group: u32,
    /// The virtual addresses, the primary first.
    pub addresses: Vec<(Ipv4Addr, Lines)>,
    pub priority: Option<(u32, Lines)>,
    pub preempt: Option<Lines>,
    /// The virtual MAC of `standby <group> mac-address`.
    pub mac: Option<(Mac, Lines)>,
    /// The masked handled lines of the group that the handler cannot read.
    pub unhandled: Vec<String>,
    /// The first line and the last line of the group.
    pub lines: Lines,
}

/// An interface, a sub-interface, a port-channel or an SVI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    /// `Some(false)` with `shutdown`, `Some(true)` with `no shutdown`, and
    /// `None` with neither.
    pub admin_up: Option<bool>,
    /// The VRF of `vrf forwarding` or `ip vrf forwarding`.
    pub vrf: Option<(String, Lines)>,
    pub addresses: Vec<Address>,
    /// The line `no ip address`.
    pub no_address: Option<Lines>,
    /// The line of an address that the config does not state:
    /// `ip address dhcp` or `ip address negotiated`.
    pub dynamic_address: Option<Lines>,
    /// An ACL qualifier can restrict the broadcast to part of the traffic.
    pub directed_broadcast: Option<(Option<bool>, Lines)>,
    /// The IPv6 addresses with their prefix lengths, as written.
    pub ipv6: Vec<(String, Lines)>,
    /// The line `ipv6 enable`.
    pub ipv6_enable: Option<Lines>,
    /// The line of an IPv6 address that the config does not state:
    /// `ipv6 address dhcp` or `ipv6 address autoconfig`.
    pub ipv6_dynamic: Option<Lines>,
    /// The IPv4 ACLs of the `in` and the `out` direction.
    pub acl_in: Option<(String, Lines)>,
    pub acl_out: Option<(String, Lines)>,
    /// The IPv6 access list of each direction, of `ipv6 traffic-filter`.
    pub acl6_in: Option<(String, Lines)>,
    pub acl6_out: Option<(String, Lines)>,
    pub nat: Option<(NatRole, Lines)>,
    /// The QoS policies of the input and the output.
    pub qos_in: Option<(String, Lines)>,
    pub qos_out: Option<(String, Lines)>,
    pub mtu: Option<(u32, Lines)>,
    pub ip_mtu: Option<(u32, Lines)>,
    /// The VLAN of `encapsulation dot1Q`, true for a `native` VLAN. The
    /// outer VLAN with `second-dot1q`.
    pub dot1q: Option<(u16, bool, Lines)>,
    /// The inner VLAN of `encapsulation dot1Q <outer> second-dot1q <inner>`.
    pub second_dot1q: Option<u16>,
    /// The port-channel of a member port, from `channel-group`.
    pub channel_group: Option<(u32, Lines)>,
    /// LACP active or passive, independent of static or PAgP channels.
    pub lacp: bool,
    /// Catalyst `port-channel min-links` or IOS XE router `lacp min-bundle`.
    pub min_links: Option<u32>,
    /// Maximum simultaneous active ports. Standby members occupy no slot.
    pub max_links: Option<u32>,
    /// `Some(true)` with a `switchport` line, `Some(false)` with
    /// `no switchport`, and `None` with neither.
    pub switchport: Option<bool>,
    pub mode: Option<PortMode>,
    pub access_vlan: Option<u16>,
    pub native_vlan: Option<u16>,
    /// The allowed VLANs of a trunk as ranges. `None` allows each VLAN.
    pub allowed: Option<Vec<(u16, u16)>>,
    /// The pairs of `switchport vlan mapping <vlan> <translated vlan>`, in
    /// config order.
    pub vlan_mapping: Vec<(u16, u16)>,
    /// Selective Q-in-Q entries `switchport vlan mapping <list> dot1q-tunnel <outer>`.
    pub selective_qinq: Vec<(Vec<(u16, u16)>, u16)>,
    /// The HSRP version of `standby version`.
    pub hsrp_version: Option<(u8, Lines)>,
    /// The HSRP and VRRP groups, in the order of their first lines.
    pub fhrp: Vec<FhrpGroup>,
    /// The lines of the `glbp` groups.
    pub glbp: Vec<Lines>,
    /// Fixed GRE peer. The encapsulation lines remain unhandled.
    pub gre_peer: Option<Ipv4Addr>,
    /// The text of the `description` line.
    pub description: Option<(String, Lines)>,
    /// The masked lines that the handlers do not read: the unhandled
    /// options and the handled lines with a form that the handler cannot
    /// read.
    pub unhandled: Vec<String>,
    pub lines: Lines,
}

/// A VRF of `vrf definition` or of `ip vrf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vrf {
    pub name: String,
    /// The lines that turn on IPv4 in the VRF: the `address-family ipv4`
    /// stanza of `vrf definition`, or the whole `ip vrf` stanza, which is
    /// IPv4 only. `None` for a VRF with no IPv4.
    pub ipv4: Option<Lines>,
    pub lines: Lines,
}

/// A `vlan` stanza.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vlan {
    /// The VLANs of the stanza as ranges.
    pub ranges: Vec<(u16, u16)>,
    pub name: Option<(String, Lines)>,
    /// The masked lines of the stanza that no handler reads.
    pub unhandled: Vec<String>,
    pub lines: Lines,
}

/// The typed structures of a running config.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// VLAN instances for a current MST observation.
    pub mst: Option<crate::stp::Mst>,
    /// Marking policies and class maps defined in the same running config.
    pub marking: crate::nxos::marking::Policies,
    /// The name of the line `hostname`.
    pub hostname: Option<String>,
    /// True with `ip routing`, false with `no ip routing`.
    pub ip_routing: Option<(bool, Lines)>,
    /// True with the line `ipv6 unicast-routing`.
    pub ipv6_routing: bool,
    pub interfaces: Vec<Interface>,
    pub vrfs: BTreeMap<String, Vrf>,
    /// The IPv4 access lists, named and numbered. An entry of a standard
    /// list is an entry of the protocol `ip` with any destination.
    pub acls: BTreeMap<String, Acl>,
    pub standard_acls: BTreeSet<String>,
    pub address_groups: BTreeMap<String, Vec<AddrSpec>>,
    /// The IPv6 access lists by name.
    pub acls6: BTreeMap<String, Acl>,
    /// Global output ACL switches for local IPv4 and IPv6 packets.
    pub match_local: [Option<Lines>; 2],
    /// The static routes. The VRF of a route of the global table is
    /// `default`.
    pub static_routes: Vec<StaticRoute>,
    /// The line `ipv6 route static resolve default`.
    pub ipv6_resolve_default: Option<Lines>,
    /// The lines `ip route static install-routes-recurse-via-nexthop`.
    pub recurse_via_nexthop: Vec<Lines>,
    pub nat_rules: Vec<NatRule>,
    pub nat_pools: BTreeMap<String, NatPool>,
    pub vlans: Vec<Vlan>,
    /// The masked `vlan` lines whose list the handler cannot read.
    pub unreadable_vlans: Vec<String>,
    /// A disabled VLAN tree cannot supply bridge roles in a scenario.
    pub disabled_trees: Vec<(u16, u16, Lines)>,
    /// The VLANs of the `vlan filter` lines, which the lowering does not
    /// model. A list that the handler cannot read gives each VLAN.
    pub filtered_vlans: Vec<(u16, u16)>,
    /// The masked line `vlan dot1q tag native`, which the lowering does not
    /// model.
    pub native_tagging: Option<String>,
    /// The mode of `vtp mode`.
    pub vtp_mode: Option<(String, Lines)>,
    /// The policy of the line `service-policy input <policy>` of
    /// `control-plane`.
    pub control_plane_policy: Option<(String, Lines)>,
    /// The VRFs with a dynamic routing protocol, with the lines that show
    /// it.
    pub dynamic_vrfs: BTreeMap<String, Vec<(u32, u32)>>,
    /// The BGP processes, neighbours and listen ranges.
    pub bgp: crate::bgp_peers::BgpConfig,
    /// The BGP processes and the gaps for the BGP calculation, with no file
    /// in the spans.
    pub bgp_routing: crate::bgp_config::DeviceBgp,
    /// The rule of each VRF with a `bgp nexthop route-map` line for a BGP
    /// next hop whose longest match is a default route
    /// ([`super::bgp_config::nexthop_rules`]).
    pub bgp_nexthop: BTreeMap<String, rsim_routing::ThroughDefault>,
    /// The unhandled top-level and VRF stanzas with a scope
    /// ([`crate::gate::find`]).
    pub gates: Vec<crate::gate::Gate>,
    /// The first line of each stanza that a handler read.
    pub read: BTreeSet<u32>,
}

struct R<'a> {
    table: &'a Table,
    read: BTreeSet<u32>,
}

impl R<'_> {
    fn mark(&mut self, s: &Stanza) {
        self.read.insert(s.first_line);
    }

    fn state(&self, path: &[&str]) -> State {
        self.table.state(path)
    }

    /// The masked keys of the stanzas below a stanza that the table
    /// classifies as unhandled, at the top of each unhandled part.
    fn unhandled_children(&self, parent: &Stanza) -> Vec<String> {
        let mut out = Vec::new();
        let mut path = vec![parent.key.as_str()];
        self.unhandled_below(parent, &mut path, &mut out);
        out
    }

    fn unhandled_below<'a>(&self, s: &'a Stanza, path: &mut Vec<&'a str>, out: &mut Vec<String>) {
        for c in s.children() {
            path.push(&c.key);
            if self.table.state(path) == State::Unhandled {
                out.push(self.table.report_key(&c.key));
            } else {
                self.unhandled_below(c, path, out);
            }
            path.pop();
        }
    }
}

fn words(s: &str) -> Vec<&str> {
    s.split_whitespace().collect()
}

/// Reads the handled lines of a running config. `table` decides which
/// lines are handled.
pub fn read(doc: &Document, table: &Table) -> Config {
    let mut r = R {
        table,
        read: BTreeSet::new(),
    };
    let mut cfg = Config {
        mst: crate::stp::Mst::read(doc, &mut r.read),
        marking: crate::nxos::marking::Policies::read(doc),
        ..Config::default()
    };
    for s in doc.root.children() {
        let w = words(&s.key);
        match w.as_slice() {
            ["spanning-tree", ..] if table.state(&[&s.key]) == State::Handled => r.mark(s),
            ["no", "spanning-tree", "vlan", list] => {
                let ranges = vlan_list(list).unwrap_or_else(|| vec![(1, 4094)]);
                cfg.disabled_trees
                    .extend(ranges.into_iter().map(|(a, b)| (a, b, lines_of(s))));
                r.mark(s);
            }
            ["hostname", name] => cfg.hostname = Some((*name).to_string()),
            ["router", "bgp", _] => {
                let table = r.table;
                cfg.bgp = super::bgp::read(s, &mut r.read, &|k| table.report_key(k));
            }
            ["interface", name] => {
                let i = interface(&mut r, s, name);
                cfg.interfaces.push(i);
            }
            ["vrf", "definition", name] => {
                r.mark(s);
                let mut v = Vrf {
                    name: (*name).to_string(),
                    ipv4: None,
                    lines: lines_of(s),
                };
                for c in s.children() {
                    if r.state(&[&s.key, &c.key]) == State::Handled {
                        r.mark(c);
                        if c.key == "address-family ipv4" {
                            v.ipv4 = Some(lines_of(c));
                        }
                    }
                }
                cfg.vrfs.insert(v.name.clone(), v);
            }
            ["ip", "vrf", name] => {
                r.mark(s);
                cfg.vrfs.insert(
                    (*name).to_string(),
                    Vrf {
                        name: (*name).to_string(),
                        ipv4: Some(lines_of(s)),
                        lines: lines_of(s),
                    },
                );
            }
            ["object-group", "network", name] => {
                let mut members = Vec::new();
                for child in s.children() {
                    let entry = words(&child.key);
                    let prefix = match entry.as_slice() {
                        ["host", address] => address
                            .parse::<Ipv4Addr>()
                            .ok()
                            .map(|ip| format!("{ip}/32")),
                        [address, mask] => address
                            .parse::<Ipv4Addr>()
                            .ok()
                            .zip(mask_len(mask))
                            .map(|(ip, bits)| format!("{ip}/{bits}")),
                        ["description", ..] => continue,
                        _ => None,
                    };
                    let Some(prefix) = prefix else {
                        members.clear();
                        break;
                    };
                    members.push(AddrSpec::Prefix(prefix));
                }
                if !members.is_empty() {
                    r.mark(s);
                    for c in s.children() {
                        r.mark(c);
                    }
                    cfg.address_groups.insert((*name).into(), members);
                }
            }
            ["ip", "access-list", kind @ ("extended" | "standard"), name] => {
                r.mark(s);
                if *kind == "standard" {
                    cfg.standard_acls.insert((*name).to_string());
                }
                let acl = named_acl(&mut r, s, name, *kind == "standard");
                cfg.acls.insert((*name).to_string(), acl);
            }
            ["access-list", ..] => {
                r.mark(s);
                if let Some(name) = w.get(1)
                    && name.parse().is_ok_and(standard_number)
                {
                    cfg.standard_acls.insert((*name).to_string());
                }
                numbered_acl_line(&r, s, &w, &mut cfg.acls);
            }
            [
                family @ ("ip" | "ipv6"),
                "access-list",
                "match-local-traffic",
            ] => {
                r.mark(s);
                cfg.match_local[usize::from(*family == "ipv6")] = Some(lines_of(s));
            }
            ["ipv6", "access-list", name] => {
                r.mark(s);
                let acl = ipv6_acl(&mut r, s, name);
                cfg.acls6.insert((*name).to_string(), acl);
            }
            ["ipv6", "route", "static", "resolve", "default"] => {
                r.mark(s);
                cfg.ipv6_resolve_default = Some(lines_of(s));
            }
            [
                "ip",
                "route",
                "static",
                "install-routes-recurse-via-nexthop",
                ..,
            ] => {
                r.mark(s);
                cfg.recurse_via_nexthop.push(lines_of(s));
            }
            ["ip" | "ipv6", "route", "vrf", vrf, rest @ ..] => {
                r.mark(s);
                cfg.static_routes.push(static_route(vrf, rest, lines_of(s)));
            }
            ["ip" | "ipv6", "route", rest @ ..] => {
                r.mark(s);
                cfg.static_routes
                    .push(static_route("default", rest, lines_of(s)));
            }
            ["ipv6", "unicast-routing"] | ["no", "ipv6", "unicast-routing"] => {
                r.mark(s);
                cfg.ipv6_routing = w[0] != "no";
            }
            ["ip", "routing"] => {
                r.mark(s);
                cfg.ip_routing = Some((true, lines_of(s)));
            }
            ["no", "ip", "routing"] => {
                r.mark(s);
                cfg.ip_routing = Some((false, lines_of(s)));
            }
            ["ip", "nat", "inside", "source", ..] => {
                r.mark(s);
                let (kind, vrf) = nat_kind(&w, table);
                cfg.nat_rules.push(NatRule {
                    kind,
                    vrf,
                    lines: lines_of(s),
                });
            }
            ["ip", "nat", "pool", rest @ ..] => {
                r.mark(s);
                match rest {
                    [name, start, end, ..]
                        if start.parse::<Ipv4Addr>().is_ok() && end.parse::<Ipv4Addr>().is_ok() =>
                    {
                        cfg.nat_pools.insert(
                            (*name).to_string(),
                            NatPool {
                                start: (*start).to_string(),
                                end: (*end).to_string(),
                                lines: lines_of(s),
                            },
                        );
                    }
                    _ => cfg.nat_rules.push(NatRule {
                        kind: NatKind::Other(table.report_key(&s.key)),
                        vrf: None,
                        lines: lines_of(s),
                    }),
                }
                for c in s.children() {
                    r.mark(c);
                }
            }
            ["ip", "nat", ..] if r.state(&[&s.key]) == State::Unhandled => {
                cfg.nat_rules.push(NatRule {
                    kind: NatKind::Other(table.report_key(&s.key)),
                    vrf: None,
                    lines: lines_of(s),
                });
            }
            ["vlan", "filter", rest @ ..] if r.state(&[&s.key]) == State::Unhandled => {
                let list = match rest {
                    [_, "vlan-list", list] => vlan_list(list),
                    _ => None,
                };
                cfg.filtered_vlans
                    .extend(list.unwrap_or_else(|| vec![(1, 4094)]));
            }
            ["vlan", "dot1q", "tag", "native", ..] if r.state(&[&s.key]) == State::Unhandled => {
                cfg.native_tagging = Some(table.report_key(&s.key));
            }
            ["control-plane"] => {
                for c in s.children() {
                    if r.state(&[&s.key, &c.key]) != State::Handled {
                        continue;
                    }
                    if let ["service-policy", "input", policy] = words(&c.key).as_slice() {
                        r.mark(c);
                        cfg.control_plane_policy = Some(((*policy).to_string(), lines_of(c)));
                    }
                }
            }
            ["vtp", "mode", m] if r.state(&[&s.key]) == State::Handled => {
                r.mark(s);
                cfg.vtp_mode = Some(((*m).to_string(), lines_of(s)));
            }
            ["vlan", list] if r.state(&[&s.key]) == State::Handled => {
                r.mark(s);
                let Some(ranges) = vlan_list(list) else {
                    cfg.unreadable_vlans.push(table.report_key(&s.key));
                    continue;
                };
                let mut v = Vlan {
                    ranges,
                    name: None,
                    unhandled: r.unhandled_children(s),
                    lines: lines_of(s),
                };
                for c in s.children() {
                    if let ["name", n, ..] = words(&c.key).as_slice() {
                        r.mark(c);
                        v.name = Some(((*n).to_string(), lines_of(c)));
                    }
                }
                cfg.vlans.push(v);
            }
            _ => {}
        }
    }
    nat_route_maps(doc, table, &mut cfg.nat_rules);
    cfg.bgp_routing = super::bgp_config::read(
        doc,
        &cfg.bgp,
        "".into(),
        &|k| table.report_key(k),
        &mut r.read,
    );
    cfg.bgp_nexthop = super::bgp_config::nexthop_rules(doc);
    cfg.read = r.read;
    cfg.dynamic_vrfs = super::table::dynamic_vrfs(doc);
    cfg.gates = crate::gate::find(doc, table, super::profile::GATE, |k| {
        k.strip_prefix("vrf definition ")
            .or_else(|| k.strip_prefix("ip vrf "))
    });
    let ospf = super::ospf_config::read_lines(doc, &cfg, table);
    cfg.read.extend(ospf);
    cfg
}

/// The kind and the VRF of an `ip nat inside source` line. The words
/// `vrf <name>` after the first 7 words give the VRF, and a line with
/// another `vrf` word is a form that the lowering does not read. A static
/// rule with a final `extendable` is a static rule with that word as its
/// uncertain word; each other line with `extendable` is a form that the
/// lowering does not read. `route-map <name>` in the place of `list <acl>`
/// gives a [`NatKind::RouteMap`], whose ACLs [`nat_route_maps`] reads.
fn nat_kind(w: &[&str], table: &Table) -> (NatKind, Option<String>) {
    let other = || NatKind::Other(table.report_key(&w.join(" ")));
    let mut words = w.to_vec();
    let vrf = match words.iter().skip(7).position(|x| *x == "vrf") {
        Some(i) if 7 + i + 1 < words.len() => {
            let v = words[7 + i + 1].to_string();
            words.remove(7 + i);
            words.remove(7 + i);
            Some(v)
        }
        Some(_) => return (other(), None),
        None => None,
    };
    if words.contains(&"vrf") {
        return (other(), vrf);
    }
    let kind = if let Some((&"extendable", rest)) = words.split_last() {
        match nat_rule(rest, table) {
            NatKind::Static {
                protocol,
                local,
                local_port,
                global,
                global_port,
                ..
            } => NatKind::Static {
                protocol,
                local,
                local_port,
                global,
                global_port,
                uncertain: Some("extendable".into()),
            },
            _ => other(),
        }
    } else if words.get(4) == Some(&"route-map") {
        words[4] = "list";
        match nat_rule(&words, table) {
            NatKind::List {
                acl,
                target,
                overload,
            } => NatKind::RouteMap {
                name: acl,
                acls: Ok(Vec::new()),
                lines: Vec::new(),
                target,
                overload,
            },
            _ => other(),
        }
    } else {
        match nat_rule(&words, table) {
            NatKind::Other(_) => other(),
            k => k,
        }
    };
    (kind, vrf)
}

/// Reads the route map of each [`NatKind::RouteMap`] rule. The route map
/// gives its ACLs when each sequence is `permit` and holds only `match ip
/// address <acl> ...` lines, at least 1 of them. The ACLs of each sequence
/// come in the order of the line, and the sequences in the order of their
/// numbers. A sequence with no number is sequence 10. Each other route map
/// gives the reason why the lowering does not read it.
fn nat_route_maps(doc: &Document, table: &Table, rules: &mut [NatRule]) {
    for rule in rules.iter_mut() {
        let NatKind::RouteMap {
            name, acls, lines, ..
        } = &mut rule.kind
        else {
            continue;
        };
        let mut seqs: Vec<(Option<u32>, &Stanza, bool)> = Vec::new();
        for s in doc.root.children() {
            if let ["route-map", n, action @ ("permit" | "deny"), rest @ ..] =
                words(&s.key).as_slice()
                && *n == name.as_str()
            {
                let seq = match rest {
                    [] => Some(10),
                    [x] => x.parse().ok(),
                    _ => None,
                };
                seqs.push((seq, s, *action == "permit"));
            }
        }
        seqs.sort_by_key(|x| x.0);
        *lines = seqs.iter().map(|x| lines_of(x.1)).collect();
        *acls = route_map_acls(name, &seqs, table);
    }
}

/// The ACLs of the sequences of a route map for [`nat_route_maps`].
fn route_map_acls(
    name: &str,
    seqs: &[(Option<u32>, &Stanza, bool)],
    table: &Table,
) -> Result<Vec<String>, String> {
    if seqs.is_empty() {
        return Err(format!("route-map {name} not in the config"));
    }
    let mut out = Vec::new();
    for (seq, s, permit) in seqs {
        let Some(seq) = seq else {
            return Err(format!(
                "route-map {name}: {} not lowered",
                table.report_key(&s.key)
            ));
        };
        if !permit {
            return Err(format!(
                "route-map {name} sequence {seq} is a deny sequence"
            ));
        }
        let mut matched = false;
        for c in s.children() {
            match words(&c.key).as_slice() {
                ["match", "ip", "address", acls @ ..]
                    if !acls.is_empty() && !acls.contains(&"prefix-list") =>
                {
                    matched = true;
                    out.extend(acls.iter().map(|a| (*a).to_string()));
                }
                _ => {
                    return Err(format!(
                        "route-map {name} sequence {seq}: {} not lowered",
                        table.report_key(&c.key)
                    ));
                }
            }
        }
        if !matched {
            return Err(format!(
                "route-map {name} sequence {seq} has no match ip address line"
            ));
        }
    }
    Ok(out)
}

/// An IPv4 address with a dotted mask, as `address/length`, and the words
/// after it.
fn ipv4_prefix<'a, 'b>(w: &'a [&'b str]) -> Option<(String, &'a [&'b str])> {
    let [a, m, rest @ ..] = w else {
        return None;
    };
    a.parse::<Ipv4Addr>().ok()?;
    let len = mask_len(m)?;
    Some((format!("{a}/{len}"), rest))
}

/// The IOS XE interface command reference, "tunnel mode", gives GRE as
/// the default. A point-to-point tunnel resolves its inner next hop to
/// the configured peer, without ARP. Leave multipoint modes separate.
fn gre_peer(s: &Stanza) -> Option<Ipv4Addr> {
    let mut source = false;
    let mut peer = None;
    for child in s.children() {
        match words(&child.key).as_slice() {
            ["tunnel", "source", _, ..] if !source => source = true,
            ["tunnel", "destination", addr] if peer.is_none() => peer = Some(addr.parse().ok()?),
            ["tunnel", "mode", "gre", "ip"] => {}
            ["tunnel", "source" | "destination" | "mode", ..] => return None,
            _ => {}
        }
    }
    peer.filter(|_| source)
}

fn interface(r: &mut R, s: &Stanza, name: &str) -> Interface {
    r.mark(s);
    let mut i = Interface {
        name: name.to_string(),
        lines: lines_of(s),
        unhandled: r.unhandled_children(s),
        gre_peer: name.starts_with("Tunnel").then(|| gre_peer(s)).flatten(),
        ..Interface::default()
    };
    for c in s.children() {
        if words(&c.key).first() == Some(&"glbp") {
            i.glbp.push(lines_of(c));
        }
        if r.state(&[&s.key, &c.key]) != State::Handled {
            continue;
        }
        r.mark(c);
        if !interface_line(&mut i, c) {
            i.unhandled.push(r.table.report_key(&c.key));
        }
    }
    i
}

/// Reads a handled line of an interface into the interface. False for a
/// line with a form that the handler cannot read.
fn interface_line(i: &mut Interface, c: &Stanza) -> bool {
    let lines = lines_of(c);
    let vlan = |v: &str| v.parse::<u16>().ok().filter(|v| (1..=4094).contains(v));
    match words(&c.key).as_slice() {
        // The spanning tree reader applies these settings per VLAN.
        ["spanning-tree", ..] => {}
        // The scenario applies the effective SVI setting in Plan::svi_down.
        ["autostate"] | ["no", "autostate"] if crate::nxos::layer2::svi_vlan(&i.name).is_some() => {
        }
        ["switchport", "autostate", "exclude"] | ["no", "switchport", "autostate", "exclude"] => {}
        ["shutdown"] => i.admin_up = Some(false),
        ["no", "shutdown"] => i.admin_up = Some(true),
        ["description", ..] => {
            i.description = Some((crate::nxos::config::description_text(&c.key), lines));
        }
        ["vrf", "forwarding", v] | ["ip", "vrf", "forwarding", v] => {
            i.vrf = Some(((*v).to_string(), lines));
        }
        ["no", "ip", "address"] => i.no_address = Some(lines),
        ["no", "ip", "directed-broadcast"] => i.directed_broadcast = Some((Some(false), lines)),
        ["ip", "directed-broadcast"] => i.directed_broadcast = Some((Some(true), lines)),
        ["ip", "directed-broadcast", _] => i.directed_broadcast = Some((None, lines)),
        ["ip", "address", "dhcp", ..] | ["ip", "address", "negotiated", ..] => {
            i.dynamic_address = Some(lines);
        }
        ["ip", "address", rest @ ..] => {
            let secondary = match ipv4_prefix(rest) {
                Some((prefix, [])) => (prefix, false),
                Some((prefix, ["secondary"])) => (prefix, true),
                _ => return false,
            };
            i.addresses.push(Address {
                prefix: secondary.0,
                secondary: secondary.1,
                lines,
            });
        }
        ["ipv6", "address", "dhcp" | "autoconfig", ..] => i.ipv6_dynamic = Some(lines),
        ["ipv6", "address", a] => i.ipv6.push(((*a).to_string(), lines)),
        ["ipv6", "address", _, "link-local"] => i.ipv6_enable = Some(lines),
        ["ipv6", "address", ..] => i.ipv6_dynamic = Some(lines),
        ["ipv6", "enable"] => i.ipv6_enable = Some(lines),
        // `ospf_config` reads the OSPF lines and the bandwidth.
        ["bandwidth", _] | ["ip", "ospf", ..] | ["ipv6", "ospf", ..] | ["ospfv3", ..] => {}
        ["ip", "access-group", acl, dir @ ("in" | "out")] => {
            let a = Some(((*acl).to_string(), lines));
            if *dir == "in" {
                i.acl_in = a;
            } else {
                i.acl_out = a;
            }
        }
        ["ipv6", "traffic-filter", acl, dir @ ("in" | "out")] => {
            let a = Some(((*acl).to_string(), lines));
            if *dir == "in" {
                i.acl6_in = a;
            } else {
                i.acl6_out = a;
            }
        }
        ["ip", "nat", "inside"] => i.nat = Some((NatRole::Inside, lines)),
        ["ip", "nat", "outside"] => i.nat = Some((NatRole::Outside, lines)),
        ["service-policy", dir @ ("input" | "output"), policy] => {
            let q = Some(((*policy).to_string(), lines));
            if *dir == "input" {
                i.qos_in = q;
            } else {
                i.qos_out = q;
            }
        }
        ["mtu", n] => match n.parse() {
            Ok(n) => i.mtu = Some((n, lines)),
            Err(_) => return false,
        },
        ["ip", "mtu", n] => match n.parse() {
            Ok(n) => i.ip_mtu = Some((n, lines)),
            Err(_) => return false,
        },
        ["encapsulation", "dot1Q", v, rest @ ..] => match (vlan(v), rest) {
            (Some(v), []) => i.dot1q = Some((v, false, lines)),
            (Some(v), ["native"]) => i.dot1q = Some((v, true, lines)),
            (Some(v), ["second-dot1q", c]) => match vlan(c) {
                Some(c) => {
                    i.dot1q = Some((v, false, lines));
                    i.second_dot1q = Some(c);
                }
                None => return false,
            },
            _ => return false,
        },
        ["channel-group", n, options @ ..] => match n.parse() {
            Ok(n) => {
                i.channel_group = Some((n, lines));
                i.lacp = options
                    .windows(2)
                    .any(|w| matches!(w, ["mode", "active" | "passive"]));
            }
            Err(_) => return false,
        },
        ["port-channel", "min-links", n] | ["lacp", "min-bundle", n] => match n.parse::<u32>() {
            Ok(n) if n > 0 => i.min_links = Some(n),
            _ => return false,
        },
        ["lacp", "max-bundle", n] => match n.parse::<u32>() {
            Ok(n) if n > 0 => i.max_links = Some(n),
            _ => return false,
        },
        ["switchport"] => i.switchport = Some(true),
        ["no", "switchport"] => i.switchport = Some(false),
        [
            "switchport",
            "mode",
            m @ ("access" | "trunk" | "dot1q-tunnel"),
        ] => {
            i.switchport = Some(true);
            i.mode = Some(match *m {
                "access" => PortMode::Access,
                "trunk" => PortMode::Trunk,
                _ => PortMode::Tunnel,
            });
        }
        ["switchport", "vlan", "mapping", a, b] => match (vlan(a), vlan(b)) {
            (Some(a), Some(b)) => i.vlan_mapping.push((a, b)),
            _ => return false,
        },
        ["switchport", "vlan", "mapping", list, "dot1q-tunnel", outer] => {
            match (vlan_list(list), vlan(outer)) {
                (Some(ranges), Some(outer)) => i.selective_qinq.push((ranges, outer)),
                _ => return false,
            }
        }
        ["switchport", "access", "vlan", v] => {
            i.switchport = Some(true);
            match vlan(v) {
                Some(v) => i.access_vlan = Some(v),
                None => return false,
            }
        }
        ["switchport", "trunk", "native", "vlan", v] => {
            i.switchport = Some(true);
            match vlan(v) {
                Some(v) => i.native_vlan = Some(v),
                None => return false,
            }
        }
        ["switchport", "trunk", "allowed", "vlan", rest @ ..] => {
            i.switchport = Some(true);
            // The implicit trunk list is all VLANs. Both add and remove
            // operate on that list and leave disjoint, ordered intervals.
            let (op, values) = match rest {
                ["none"] => ("set", Vec::new()),
                ["all"] => ("set", vec![(1, 4094)]),
                [op @ ("add" | "remove"), list] => {
                    let Some(v) = vlan_list(list) else {
                        return false;
                    };
                    (*op, v)
                }
                [list] => {
                    let Some(v) = vlan_list(list) else {
                        return false;
                    };
                    ("set", v)
                }
                _ => return false,
            };
            let mut active = [false; 4096];
            if op != "set" {
                for &(a, b) in i.allowed.as_deref().unwrap_or(&[(1, 4094)]) {
                    active[usize::from(a)..=usize::from(b)].fill(true);
                }
            }
            for (a, b) in values {
                active[usize::from(a)..=usize::from(b)].fill(op != "remove");
            }
            let mut ranges = Vec::new();
            let mut start = None;
            for (v, on) in (1u16..=4095).zip(&active[1..]) {
                if *on {
                    start.get_or_insert(v);
                } else if let Some(first) = start.take() {
                    ranges.push((first, v - 1));
                }
            }
            i.allowed = Some(ranges);
        }
        ["switchport", "trunk", "encapsulation", "dot1q"] => i.switchport = Some(true),
        ["standby", "version", v] => match v.parse() {
            Ok(v @ (1 | 2)) => i.hsrp_version = Some((v, lines)),
            _ => return false,
        },
        [kind @ ("standby" | "vrrp"), n, rest @ ..] => {
            let kind = if *kind == "standby" {
                FhrpKind::Hsrp
            } else {
                FhrpKind::Vrrp
            };
            let Ok(n) = n.parse::<u32>() else {
                return false;
            };
            fhrp_line(i, kind, n, rest, &c.key, lines);
        }
        _ => return false,
    }
    true
}

/// Reads a handled line of an HSRP or a VRRP group into its group. A line
/// with a form that the handler cannot read goes to the unhandled lines of
/// the group, through the mask.
fn fhrp_line(i: &mut Interface, kind: FhrpKind, n: u32, w: &[&str], key: &str, lines: Lines) {
    let at = match i.fhrp.iter().position(|g| g.kind == kind && g.group == n) {
        Some(at) => at,
        None => {
            i.fhrp.push(FhrpGroup {
                kind,
                group: n,
                addresses: Vec::new(),
                priority: None,
                preempt: None,
                mac: None,
                unhandled: Vec::new(),
                lines,
            });
            i.fhrp.len() - 1
        }
    };
    let g = &mut i.fhrp[at];
    g.lines.first = g.lines.first.min(lines.first);
    g.lines.last = g.lines.last.max(lines.last);
    let read = match w {
        ["ip", a] => a.parse().map(|a| g.addresses.insert(0, (a, lines))).is_ok(),
        ["ip", a, "secondary"] => a.parse().map(|a| g.addresses.push((a, lines))).is_ok(),
        ["priority", p] => p.parse().map(|p| g.priority = Some((p, lines))).is_ok(),
        ["preempt", ..] => {
            g.preempt = Some(lines);
            true
        }
        ["mac-address", m] => crate::nxos::state::mac(m)
            .map(|m| g.mac = Some((m, lines)))
            .is_some(),
        _ => false,
    };
    if !read {
        g.unhandled.push(super::mask(key));
    }
}

/// Reads an entry of a standard access list: a source address, with an
/// address alone as a host, and the words of the profile after it.
fn standard_ace(seq: &str, action: AclAction, w: &[&str], lines: Lines) -> Option<Ace> {
    let mut i = 0;
    let source = match w {
        [a, rest @ ..]
            if a.parse::<Ipv4Addr>().is_ok()
                && rest.first().is_none_or(|m| m.parse::<Ipv4Addr>().is_err()) =>
        {
            i = 1;
            AddrSpec::Prefix(format!("{a}/32"))
        }
        _ => addr_spec(w, &mut i)?,
    };
    let mut e = Ace {
        seq: seq.to_string(),
        action,
        protocol: "ip".into(),
        source,
        source_port: PortSpec::Any,
        destination: AddrSpec::Any,
        destination_port: PortSpec::Any,
        icmp: None,
        established: false,
        permit_later: false,
        fragments: false,
        dscp: None,
        tcp_flags: Vec::new(),
        unhandled: Vec::new(),
        other: Vec::new(),
        lines,
    };
    crate::nxos::config::ace_options(&mut e, w, i, &super::profile::ACE_WORDS);
    Some(e)
}

fn sequence(acl: &Acl, explicit: Option<&str>) -> Option<String> {
    if let Some(seq) = explicit {
        return Some(seq.to_string());
    }
    let last = match acl.entries.last() {
        Some(e) => e.seq.parse::<u64>().ok()?,
        None => 0,
    };
    Some(
        last.checked_add(super::profile::ACL_SEQUENCE_STEP)?
            .to_string(),
    )
}

/// Reads an entry with its action and its words after the action, and adds
/// it to the list. An entry with no sequence number gets the number of the
/// entry before it plus 10, as IOS-XE numbers it.
pub(super) fn add_entry(
    acl: &mut Acl,
    seq: Option<&str>,
    action: &str,
    rest: &[&str],
    standard: bool,
    lines: Lines,
) -> bool {
    let action = if action == "permit" {
        AclAction::Permit
    } else {
        AclAction::Deny
    };
    let Some(seq) = sequence(acl, seq) else {
        acl.unreadable
            .push(format!("ACL sequence overflow on line {}", lines.first));
        return true;
    };
    let entry = if standard {
        standard_ace(&seq, action, rest, lines)
    } else {
        let translated;
        let rest = if rest.contains(&"object-group") {
            translated = rest
                .iter()
                .map(|w| {
                    if *w == "object-group" {
                        "addrgroup"
                    } else {
                        *w
                    }
                })
                .collect::<Vec<_>>();
            translated.as_slice()
        } else {
            rest
        };
        ace(&seq, action, rest, lines, &super::profile::ACE_WORDS)
    };
    match entry {
        Some(e) => {
            acl.entries.push(e);
            true
        }
        None => false,
    }
}

fn named_acl(r: &mut R, s: &Stanza, name: &str, standard: bool) -> Acl {
    let mut acl = Acl {
        name: name.to_string(),
        entries: Vec::new(),
        fragment_default: None,
        unreadable: Vec::new(),
        lines: lines_of(s),
    };
    for c in s.children() {
        r.mark(c);
        let w = words(&c.key);
        let (seq, rest) = match w.as_slice() {
            [seq, rest @ ..] if seq.parse::<u64>().is_ok() => (Some(*seq), rest),
            rest => (None, rest),
        };
        let ok = match rest {
            ["remark", ..] => true,
            [action @ ("permit" | "deny"), rest @ ..] => {
                add_entry(&mut acl, seq, action, rest, standard, lines_of(c))
            }
            _ => false,
        };
        if !ok {
            acl.unreadable.push(r.table.report_key(&c.key));
        }
    }
    acl
}

/// Reads an `ipv6 access-list <name>` stanza. An entry has its sequence
/// number as `sequence <n>` before the action or as the last 2 words, and
/// an entry with none takes the number of the entry before it plus 10.
fn ipv6_acl(r: &mut R, s: &Stanza, name: &str) -> Acl {
    let mut acl = Acl {
        name: name.to_string(),
        entries: Vec::new(),
        fragment_default: None,
        unreadable: Vec::new(),
        lines: lines_of(s),
    };
    for c in s.children() {
        r.mark(c);
        let w = words(&c.key);
        let number = |n: &&str| n.parse::<u64>().is_ok();
        let (seq, rest) = match w.as_slice() {
            ["sequence", n, rest @ ..] if number(n) => (Some(*n), rest),
            [rest @ .., "sequence", n] if number(n) => (Some(*n), rest),
            rest => (None, rest),
        };
        let ok = match rest {
            ["remark", ..] => true,
            [action @ ("permit" | "deny"), rest @ ..] => {
                let action = if *action == "permit" {
                    AclAction::Permit
                } else {
                    AclAction::Deny
                };
                let Some(seq) = sequence(&acl, seq) else {
                    acl.unreadable
                        .push(format!("ACL sequence overflow on line {}", c.first_line));
                    continue;
                };
                let e = crate::nxos::config::ace6(
                    &seq,
                    action,
                    rest,
                    lines_of(c),
                    &super::profile::ACE_WORDS,
                );
                e.map(|e| acl.entries.push(e)).is_some()
            }
            _ => false,
        };
        if !ok {
            acl.unreadable.push(r.table.report_key(&c.key));
        }
    }
    acl
}

/// True for the number of a standard numbered access list.
fn standard_number(n: u32) -> bool {
    (1..=99).contains(&n) || (1300..=1999).contains(&n)
}

/// True for the number of an extended numbered access list.
fn extended_number(n: u32) -> bool {
    (100..=199).contains(&n) || (2000..=2699).contains(&n)
}

/// Reads a line `access-list <number> ..` into the list of its number.
fn numbered_acl_line(r: &R, s: &Stanza, w: &[&str], acls: &mut BTreeMap<String, Acl>) {
    let name = w.get(1).copied().unwrap_or_default();
    let acl = acls.entry(name.to_string()).or_insert_with(|| Acl {
        name: name.to_string(),
        entries: Vec::new(),
        fragment_default: None,
        unreadable: Vec::new(),
        lines: lines_of(s),
    });
    acl.lines.last = acl.lines.last.max(s.last_line);
    let number = name.parse::<u32>().ok();
    let ok = match (number, &w[2.min(w.len())..]) {
        (Some(_), ["remark", ..]) => true,
        (Some(n), [action @ ("permit" | "deny"), rest @ ..])
            if standard_number(n) || extended_number(n) =>
        {
            add_entry(acl, None, action, rest, standard_number(n), lines_of(s))
        }
        _ => false,
    };
    if !ok {
        acl.unreadable.push(r.table.report_key(&s.key));
    }
}
