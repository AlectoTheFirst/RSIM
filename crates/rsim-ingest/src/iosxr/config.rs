//! The handlers of an IOS-XR running config: the typed structures of the
//! handled lines.

use std::collections::{BTreeMap, BTreeSet};

use super::profile::DEFAULT_VRF;
use crate::coverage::{State, Table};
pub use crate::nxos::config::Lines;
use crate::nxos::config::{Acl, AclAction, mask_len};
use crate::stanza::{Document, Stanza};

fn lines_of(s: &Stanza) -> Lines {
    Lines {
        first: s.first_line,
        last: s.last_line,
    }
}

/// An IPv4 address of an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// The address with its prefix length, for example `192.0.2.1/24`.
    pub prefix: String,
    pub secondary: bool,
    pub lines: Lines,
}

/// An interface or a sub-interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    /// True with a `shutdown` line.
    pub shutdown: bool,
    pub vrf: Option<(String, Lines)>,
    pub addresses: Vec<Address>,
    /// The IPv6 addresses with their prefix lengths, as written.
    pub ipv6: Vec<(String, Lines)>,
    /// Enables IPv6 without a global address.
    pub ipv6_enable: Option<Lines>,
    /// The IPv4 ACLs of the `ingress` and the `egress` direction.
    pub acl_in: Option<(String, Lines)>,
    pub acl_out: Option<(String, Lines)>,
    /// The IPv6 access list of each direction, of `ipv6 access-group`.
    pub acl6_in: Option<(String, Lines)>,
    pub acl6_out: Option<(String, Lines)>,
    /// The QoS policies of the input and the output.
    pub qos_in: Option<(String, Lines)>,
    pub qos_out: Option<(String, Lines)>,
    /// The VLAN of `encapsulation dot1q`, the outer VLAN with
    /// `second-dot1q`.
    pub dot1q: Option<(u16, Lines)>,
    /// The inner VLAN of `encapsulation dot1q <outer> second-dot1q <inner>`.
    pub second_dot1q: Option<u16>,
    /// A known outer tag requiring an unspecified inner tag.
    pub stacked_outer: Option<u16>,
    /// The bundle of a member port, from `bundle id`.
    pub bundle: Option<(u32, Lines)>,
    /// Configured `bundle minimum-active links <N>` on a bundle interface.
    pub min_links: Option<u32>,
    /// Maximum simultaneous active ports. Standby members occupy no slot.
    pub max_links: Option<u32>,
    /// Minimum total bandwidth of locally active members, in kbps.
    pub min_bandwidth: Option<u64>,
    /// The layer 2 MTU of the `mtu` line.
    pub mtu: Option<(u32, Lines)>,
    /// The IPv4 MTU of the `ipv4 mtu` line.
    pub ipv4_mtu: Option<(u32, Lines)>,
    /// The IPv6 MTU of the `ipv6 mtu` line.
    pub ipv6_mtu: Option<(u32, Lines)>,
    /// The `bandwidth` of the interface in kb/s.
    pub bandwidth: Option<(u64, Lines)>,
    /// The text of the `description` line.
    pub description: Option<(String, Lines)>,
    /// The masked lines of the options that the handlers do not read: the
    /// unhandled options and the handled lines with a form that the handler
    /// cannot read.
    pub unhandled: Vec<String>,
    pub lines: Lines,
}

/// A sub-interface with `l2transport`, or a port with an `l2transport`
/// line. The handlers do not lower it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2Transport {
    pub name: String,
    /// The VLAN of an `encapsulation dot1q <vlan>` line with no other word.
    pub dot1q: Option<u16>,
    /// False only with an `encapsulation dot1q <vlan>` line that gives
    /// `dot1q` or an `encapsulation untagged` line: frames with no tag can
    /// match the sub-interface.
    pub untagged: bool,
    /// False only with an `encapsulation untagged` line: tagged frames can
    /// match the sub-interface.
    pub tagged: bool,
    /// The line `shutdown`.
    pub shutdown: bool,
    /// The masked key of the stanza.
    pub key: String,
    pub lines: Lines,
}

/// An IPv4 group of `router hsrp` or `router vrrp`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FhrpGroup {
    /// The interface of the `interface` stanza of the router stanza.
    pub interface: String,
    pub group: u32,
    /// The version of `hsrp <group> version <n>`, of `vrrp <group> version
    /// <n>`, or of `hsrp version <n>` of the address family of a group with
    /// no version on its group line. The number is `None` for a version word
    /// that the reader cannot read.
    pub version: Option<(Option<u8>, Lines)>,
    /// The virtual addresses, the primary first.
    pub addresses: Vec<(std::net::Ipv4Addr, Lines)>,
    pub priority: Option<(u32, Lines)>,
    pub preempt: Option<Lines>,
    /// The interface's `hsrp use-bia` instruction.
    pub use_bia: Option<Lines>,
    /// The virtual MAC of `mac-address`, an HSRP line.
    pub mac: Option<(rsim_core::Mac, Lines)>,
    /// The masked lines of the group, its interface and its router stanza
    /// that the handlers do not read.
    pub unhandled: Vec<String>,
    pub lines: Lines,
}

/// Only the MAC ownership of a VRRPv3 group is used at the handoff.
#[derive(Clone, Debug)]
pub struct Vrrp6 {
    pub interface: String,
    pub group: u8,
    pub address: Option<std::net::Ipv6Addr>,
    pub lines: Lines,
}

/// The typed structures of a running config.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// Marking policies and class maps defined in the same running config.
    pub marking: crate::nxos::marking::Policies,
    /// The name of the line `hostname`.
    pub hostname: Option<String>,
    pub interfaces: Vec<Interface>,
    /// The `l2transport` sub-interfaces and the ports with an `l2transport`
    /// line.
    pub l2transport: Vec<L2Transport>,
    /// The VRFs of the config, with the lines of their `vrf` stanza.
    pub vrfs: BTreeMap<String, Lines>,
    /// The IPv4 access lists.
    pub acls: BTreeMap<String, Acl>,
    /// The IPv6 access lists by name.
    pub acls6: BTreeMap<String, Acl>,
    /// The IPv4 HSRP groups.
    pub hsrp: Vec<FhrpGroup>,
    /// The IPv4 VRRP groups.
    pub vrrp: Vec<FhrpGroup>,
    pub vrrp6: Vec<Vrrp6>,
    /// The interfaces of `router hsrp` with an IPv6 address family or with
    /// no IPv4 group that the reader reads, with the lines of their stanza.
    pub hsrp_other: Vec<(String, Lines)>,
    /// The interfaces of `router vrrp` with an IPv6 address family or with
    /// no IPv4 group that the reader reads, with the lines of their stanza.
    pub vrrp_other: Vec<(String, Lines)>,
    /// The unhandled lines of `router hsrp` outside an interface, with their
    /// lines.
    pub hsrp_top: Vec<(String, Lines)>,
    /// The unhandled lines of `router vrrp` outside an interface, with their
    /// lines.
    pub vrrp_top: Vec<(String, Lines)>,
    /// The VRFs with a dynamic routing protocol, with the lines that show
    /// it.
    pub dynamic_vrfs: BTreeMap<String, Vec<(u32, u32)>>,
    /// The BGP processes, neighbours and listen ranges.
    pub bgp: crate::bgp_peers::BgpConfig,
    /// The VRFs whose BGP process has the line `nexthop resolution
    /// allow-default`.
    pub bgp_allow_default: BTreeSet<String>,
    /// The BGP processes and the gaps for the BGP calculation, with no file
    /// in the spans.
    pub bgp_routing: crate::bgp_config::DeviceBgp,
    /// The IPv4 and IPv6 static routes of `router static`, for the computed
    /// route table.
    pub static_routes: Vec<crate::nxos::config::StaticRoute>,
    /// The OSPFv2 and OSPFv3 processes of `router ospf` and `router
    /// ospfv3`.
    pub ospf: Vec<super::ospf_config::OspfProcess>,
    /// Management Plane Protection for requests to the router.
    pub management: super::management::Protection,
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

    /// The masked keys of the children of a stanza that the table
    /// classifies as unhandled.
    fn unhandled_children(&self, parent: &Stanza) -> Vec<String> {
        parent
            .children()
            .iter()
            .filter(|c| self.table.state(&[&parent.key, &c.key]) == State::Unhandled)
            .map(|c| self.table.report_key(&c.key))
            .collect()
    }
}

fn words(s: &str) -> Vec<&str> {
    s.split_whitespace().collect()
}

/// Reads the handled lines of a running config. `table` decides which
/// options of an interface are unhandled.
pub fn read(doc: &Document, table: &Table) -> Config {
    let mut r = R {
        table,
        read: BTreeSet::new(),
    };
    let mut cfg = Config {
        marking: crate::nxos::marking::Policies::read(doc),
        ..Config::default()
    };
    for s in doc.root.children() {
        let w = words(&s.key);
        match w.as_slice() {
            ["hostname", name] => cfg.hostname = Some((*name).to_string()),
            ["interface", name] => {
                let i = interface(&mut r, s, name);
                if s.children().iter().any(|c| c.key == "l2transport") {
                    cfg.l2transport.push(port_l2transport(&r, s, name));
                }
                cfg.interfaces.push(i);
            }
            ["interface", name, "l2transport"] => {
                cfg.l2transport.push(l2transport(&r, s, name));
            }
            ["vrf", name] => {
                r.mark(s);
                cfg.vrfs.insert((*name).to_string(), lines_of(s));
            }
            ["object-group", "network", "ipv4", _] => {
                r.mark(s);
                for child in s.children() {
                    if matches!(words(&child.key).as_slice(), ["host", _]) {
                        r.mark(child);
                    }
                }
            }
            ["ipv4", "access-list", name] => {
                r.mark(s);
                let acl = access_list(&mut r, &doc.root, s, name, false);
                cfg.acls.insert((*name).to_string(), acl);
            }
            ["ipv6", "access-list", name] => {
                r.mark(s);
                let acl = access_list(&mut r, &doc.root, s, name, true);
                cfg.acls6.insert((*name).to_string(), acl);
            }
            ["router", "hsrp"] => {
                r.mark(s);
                let (groups, other, top) = router_groups(&mut r, s, "hsrp", &mut cfg.vrrp6);
                cfg.hsrp.extend(groups);
                cfg.hsrp_other.extend(other);
                cfg.hsrp_top.extend(top);
            }
            ["router", "vrrp"] => {
                r.mark(s);
                let (groups, other, top) = router_groups(&mut r, s, "vrrp", &mut cfg.vrrp6);
                cfg.vrrp.extend(groups);
                cfg.vrrp_other.extend(other);
                cfg.vrrp_top.extend(top);
            }
            ["router", "bgp", _] => {
                let table = r.table;
                cfg.bgp = super::bgp::read(s, &mut r.read, &|k| table.report_key(k));
                cfg.bgp_allow_default = allow_default(s);
            }
            ["router", "static"] => cfg.static_routes = router_static(s),
            ["router", "ospf" | "ospfv3", _] => {
                let table = r.table;
                cfg.ospf
                    .extend(super::ospf_config::read(s, &mut r.read, table));
            }
            _ => {}
        }
    }
    cfg.bgp_routing = super::bgp_config::read(
        doc,
        &cfg.bgp,
        "".into(),
        &|k| table.report_key(k),
        &mut r.read,
    );
    cfg.management = super::management::read(doc, &mut r.read);
    cfg.read = r.read;
    cfg.dynamic_vrfs = super::table::dynamic_vrfs(doc);
    cfg.gates = crate::gate::find(doc, table, super::profile::GATE, |k| {
        k.strip_prefix("vrf ").filter(|v| !v.contains(' '))
    });
    cfg
}

/// The VRFs of `router bgp` with the line `nexthop resolution
/// allow-default`: the default VRF for the line of the process, and the VRF
/// of each `vrf` stanza with the line.
fn allow_default(s: &Stanza) -> BTreeSet<String> {
    let has = |st: &Stanza| {
        st.children()
            .iter()
            .any(|c| words(&c.key) == ["nexthop", "resolution", "allow-default"])
    };
    let mut out = BTreeSet::new();
    if has(s) {
        out.insert(DEFAULT_VRF.to_string());
    }
    for c in s.children() {
        if let ["vrf", v] = words(&c.key).as_slice()
            && has(c)
        {
            out.insert((*v).to_string());
        }
    }
    out
}

/// The static routes of `router static`, from the `address-family ipv4
/// unicast` and `address-family ipv6 unicast` stanzas of the default VRF and
/// of each `vrf` stanza.
fn router_static(s: &Stanza) -> Vec<crate::nxos::config::StaticRoute> {
    let mut out = Vec::new();
    let mut family = |vrf: &str, af: &Stanza| {
        for c in af.children() {
            out.push(static_line(vrf, &words(&c.key), lines_of(c)));
        }
    };
    for c in s.children() {
        match words(&c.key).as_slice() {
            ["address-family", "ipv4" | "ipv6", "unicast"] => family(DEFAULT_VRF, c),
            ["vrf", v] => {
                for af in c.children() {
                    if matches!(
                        words(&af.key).as_slice(),
                        ["address-family", "ipv4" | "ipv6", "unicast"]
                    ) {
                        family(v, af);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// One route line of `router static`. The prefix comes first. The
/// interface, the next hop, the distance, `tag <n>` and `description
/// <text>` are optional. Each other word is unhandled.
fn static_line(vrf: &str, w: &[&str], lines: Lines) -> crate::nxos::config::StaticRoute {
    let mut r = crate::nxos::config::StaticRoute {
        vrf: vrf.to_string(),
        prefix: String::new(),
        interface: None,
        next_hop: None,
        preference: rsim_routing::Platform::Iosxr.distance(rsim_routing::Origin::Static),
        tag: None,
        unhandled: Vec::new(),
        lines,
    };
    let Some((prefix, rest)) = route_prefix(w) else {
        r.unhandled
            .push(format!("prefix {}", w.first().unwrap_or(&"")));
        return r;
    };
    r.prefix = prefix;
    let mut distance = None;
    let mut i = 0;
    while let Some(word) = rest.get(i) {
        match *word {
            "tag" => {
                i += 1;
                r.tag = rest.get(i).and_then(|n| n.parse().ok());
                if r.tag.is_none() {
                    r.unhandled.push("tag".to_string());
                }
            }
            "description" => break,
            // A numeric track object is not an administrative distance.
            "track" if rest.get(i + 1).is_some_and(|s| s.parse::<u32>().is_ok()) => {
                i += 1;
                r.unhandled.push(format!("track {}", rest[i]));
            }
            a if a.parse::<std::net::IpAddr>().is_ok() && r.next_hop.is_none() => {
                r.next_hop = Some(a.to_string());
            }
            n if distance.is_none()
                && (r.next_hop.is_some() || r.interface.is_some())
                && n.parse::<u8>().is_ok_and(|v| v > 0) =>
            {
                distance = n.parse::<u8>().ok();
            }
            n if n.chars().next().is_some_and(char::is_alphabetic)
                && n.chars().any(|c| c.is_ascii_digit())
                && r.interface.is_none()
                && distance.is_none() =>
            {
                r.interface = Some(n.to_string());
            }
            other => r.unhandled.push(other.to_string()),
        }
        i += 1;
    }
    if let Some(d) = distance {
        r.preference = d;
    }
    r
}

/// An IPv4 address with a dotted mask or a prefix length, or an IPv6
/// address with a prefix length, as `address/length`.
fn route_prefix<'a, 'b>(w: &'a [&'b str]) -> Option<(String, &'a [&'b str])> {
    let (first, rest) = w.split_first()?;
    if let Some((a, len)) = first.split_once('/') {
        let max = match a.parse::<std::net::IpAddr>().ok()? {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        let len: u8 = len.parse().ok().filter(|l| *l <= max)?;
        return Some((format!("{a}/{len}"), rest));
    }
    first.parse::<std::net::Ipv4Addr>().ok()?;
    let (m, rest) = rest.split_first()?;
    let len = mask_len(m)?;
    Some((format!("{first}/{len}"), rest))
}

fn l2transport(r: &R, s: &Stanza, name: &str) -> L2Transport {
    let encap: Vec<Vec<&str>> = s
        .children()
        .iter()
        .map(|c| words(&c.key))
        .filter(|w| w.first() == Some(&"encapsulation"))
        .collect();
    let (dot1q, untagged, tagged) = match encap.as_slice() {
        [w] => match w.as_slice() {
            ["encapsulation", "dot1q", v] => match v.parse::<u16>() {
                Ok(v) if (1..=4094).contains(&v) => (Some(v), false, true),
                _ => (None, true, true),
            },
            ["encapsulation", "untagged"] => (None, true, false),
            _ => (None, true, true),
        },
        _ => (None, true, true),
    };
    let shutdown = s
        .children()
        .iter()
        .any(|c| words(&c.key).as_slice() == ["shutdown"]);
    L2Transport {
        name: name.to_string(),
        dot1q,
        untagged,
        tagged,
        shutdown,
        key: r.table.report_key(&s.key),
        lines: lines_of(s),
    }
}

/// A port with an `l2transport` line: it takes the tagged and the untagged
/// frames to each MAC.
fn port_l2transport(r: &R, s: &Stanza, name: &str) -> L2Transport {
    L2Transport {
        name: name.to_string(),
        dot1q: None,
        untagged: true,
        tagged: true,
        shutdown: s
            .children()
            .iter()
            .any(|c| words(&c.key).as_slice() == ["shutdown"]),
        key: format!("{}/l2transport", r.table.report_key(&s.key)),
        lines: lines_of(s),
    }
}

fn interface(r: &mut R, s: &Stanza, name: &str) -> Interface {
    r.mark(s);
    let mut i = Interface {
        name: name.to_string(),
        lines: lines_of(s),
        unhandled: r.unhandled_children(s),
        ..Interface::default()
    };
    for c in s.children() {
        let lines = lines_of(c);
        let mut unreadable = false;
        let handled = match words(&c.key).as_slice() {
            ["shutdown"] => {
                i.shutdown = true;
                true
            }
            ["description", ..] => {
                i.description = Some((crate::nxos::config::description_text(&c.key), lines));
                true
            }
            ["vrf", v] => {
                i.vrf = Some(((*v).to_string(), lines));
                true
            }
            ["ipv4", "address", rest @ ..] => {
                match route_prefix(rest).filter(|(p, _)| !p.contains(':')) {
                    Some((prefix, [])) => i.addresses.push(Address {
                        prefix,
                        secondary: false,
                        lines,
                    }),
                    Some((prefix, ["secondary"])) => i.addresses.push(Address {
                        prefix,
                        secondary: true,
                        lines,
                    }),
                    _ => unreadable = true,
                }
                true
            }
            ["ipv6", "address", a] => {
                i.ipv6.push(((*a).to_string(), lines));
                true
            }
            ["ipv6", "address", _, "link-local"] | ["ipv6", "enable"] => {
                i.ipv6_enable = Some(lines);
                true
            }
            ["ipv6", "address", ..] => {
                unreadable = true;
                true
            }
            ["ipv4", "access-group", acl, dir @ ("ingress" | "egress")] => {
                let a = Some(((*acl).to_string(), lines));
                if *dir == "ingress" {
                    i.acl_in = a;
                } else {
                    i.acl_out = a;
                }
                true
            }
            ["ipv6", "access-group", acl, dir @ ("ingress" | "egress")] => {
                let a = Some(((*acl).to_string(), lines));
                if *dir == "ingress" {
                    i.acl6_in = a;
                } else {
                    i.acl6_out = a;
                }
                true
            }
            ["service-policy", dir @ ("input" | "output"), policy] => {
                let q = Some(((*policy).to_string(), lines));
                if *dir == "input" {
                    i.qos_in = q;
                } else {
                    i.qos_out = q;
                }
                true
            }
            ["encapsulation", "dot1q", rest @ ..] => {
                let vlan = |v: &str| v.parse::<u16>().ok().filter(|v| (1..=4094).contains(v));
                match rest {
                    [v] => match vlan(v) {
                        Some(v) => i.dot1q = Some((v, lines)),
                        None => unreadable = true,
                    },
                    [v, "second-dot1q", "any"] => {
                        i.stacked_outer = vlan(v);
                        unreadable = true;
                    }
                    [v, "second-dot1q", c] => match (vlan(v), vlan(c)) {
                        (Some(v), Some(c)) => {
                            i.dot1q = Some((v, lines));
                            i.second_dot1q = Some(c);
                        }
                        _ => unreadable = true,
                    },
                    _ => unreadable = true,
                }
                true
            }
            ["bundle", "id", n, "mode", ..] => {
                match n.parse() {
                    Ok(n) => i.bundle = Some((n, lines)),
                    Err(_) => unreadable = true,
                }
                true
            }
            ["bundle", "minimum-active", "bandwidth", n] => {
                match n.parse::<u64>() {
                    Ok(n) if n > 0 => i.min_bandwidth = Some(n),
                    _ => unreadable = true,
                }
                true
            }
            ["bundle", "minimum-active", "links", n] => {
                match n.parse::<u32>() {
                    Ok(n) if n > 0 => i.min_links = Some(n),
                    _ => unreadable = true,
                }
                true
            }
            ["bundle", "maximum-active", "links", n]
            | ["bundle", "maximum-active", "links", n, "hot-standby"] => {
                match n.parse::<u32>() {
                    Ok(n) if n > 0 => i.max_links = Some(n),
                    _ => unreadable = true,
                }
                true
            }
            ["mtu", n] => {
                match n.parse() {
                    Ok(n) => i.mtu = Some((n, lines)),
                    Err(_) => unreadable = true,
                }
                true
            }
            [family @ ("ipv4" | "ipv6"), "mtu", n] => {
                match n.parse() {
                    Ok(n) if *family == "ipv4" => i.ipv4_mtu = Some((n, lines)),
                    Ok(n) => i.ipv6_mtu = Some((n, lines)),
                    Err(_) => unreadable = true,
                }
                true
            }
            ["bandwidth", n] => {
                match n.parse() {
                    Ok(n) => i.bandwidth = Some((n, lines)),
                    Err(_) => unreadable = true,
                }
                true
            }
            _ => false,
        };
        if handled {
            r.mark(c);
        }
        if unreadable {
            i.unhandled.push(r.table.report_key(&c.key));
        }
    }
    i
}

/// The masked keys of the stanzas below a stanza, at any depth, that the
/// table classifies as unhandled. `path` holds the keys from the root to the
/// stanza.
fn unhandled_below(r: &R, path: &mut Vec<String>, s: &Stanza, out: &mut Vec<String>) {
    for c in s.children() {
        path.push(c.key.clone());
        let keys: Vec<&str> = path.iter().map(String::as_str).collect();
        if r.table.state(&keys) == State::Unhandled {
            out.push(r.table.report_key(&c.key));
        } else {
            unhandled_below(r, path, c, out);
        }
        path.pop();
    }
}

/// The IPv4 groups, the interfaces of other groups and the unhandled
/// lines outside an interface of `router hsrp` or `router vrrp`.
type Groups = (Vec<FhrpGroup>, Vec<(String, Lines)>, Vec<(String, Lines)>);

/// The IPv4 groups of `router hsrp` or `router vrrp`, whose group lines
/// start with `word`, the interfaces with an IPv6 address family or with no
/// IPv4 group that the reader reads, and the unhandled lines of the router
/// stanza outside an interface. An unhandled line of a group, of its
/// interface or of the router stanza goes to the unhandled lines of the
/// groups that it can change.
fn router_groups(r: &mut R, s: &Stanza, word: &str, vrrp6: &mut Vec<Vrrp6>) -> Groups {
    let mut out = Vec::new();
    let mut other = Vec::new();
    let mut top: Vec<(String, Lines)> = Vec::new();
    for c in s.children() {
        let mut path = vec![s.key.clone(), c.key.clone()];
        let keys: Vec<&str> = path.iter().map(String::as_str).collect();
        let name = match words(&c.key).as_slice() {
            ["interface", name] if r.table.state(&keys) == State::Handled => (*name).to_string(),
            _ => {
                if r.table.state(&keys) == State::Unhandled {
                    top.push((r.table.report_key(&c.key), lines_of(c)));
                }
                continue;
            }
        };
        r.mark(c);
        let mut iface_lines = Vec::new();
        let mut groups = Vec::new();
        let mut af_version: Option<(Option<u8>, Lines)> = None;
        let mut ipv6 = false;
        let mut use_bia = None;
        let before = vrrp6.len();
        for af in c.children() {
            path.push(af.key.clone());
            let keys: Vec<&str> = path.iter().map(String::as_str).collect();
            let state = r.table.state(&keys);
            if word == "hsrp" && af.key == "hsrp use-bia" {
                r.mark(af);
                use_bia = Some(lines_of(af));
                path.pop();
                continue;
            }
            if word == "vrrp" && af.key == "address-family ipv6" {
                r.mark(af);
                for group in af.children() {
                    let parts = words(&group.key);
                    let ["vrrp", id] = parts.as_slice() else {
                        ipv6 = true;
                        continue;
                    };
                    r.mark(group);
                    let Some(group_id) = id.parse::<u8>().ok().filter(|n| *n > 0) else {
                        ipv6 = true;
                        continue;
                    };
                    let mut addresses = Vec::new();
                    for c in group.children() {
                        if let ["address", "linklocal", address] = words(&c.key).as_slice() {
                            r.mark(c);
                            if *address == "autoconfig" {
                                addresses.push(None);
                            } else if let Ok(ip) = address.parse::<std::net::Ipv6Addr>()
                                && ip.is_unicast_link_local()
                            {
                                addresses.push(Some(ip));
                            }
                        }
                    }
                    if let [address] = addresses.as_slice() {
                        vrrp6.push(Vrrp6 {
                            interface: name.clone(),
                            group: group_id,
                            address: *address,
                            lines: lines_of(group),
                        });
                    } else {
                        ipv6 = true;
                    }
                }
                path.pop();
                continue;
            }
            ipv6 |= words(&af.key).starts_with(&["address-family", "ipv6"]);
            if words(&af.key).as_slice() != ["address-family", "ipv4"] || state != State::Handled {
                if state == State::Unhandled {
                    iface_lines.push(r.table.report_key(&af.key));
                } else {
                    unhandled_below(r, &mut path, af, &mut iface_lines);
                }
                path.pop();
                continue;
            }
            r.mark(af);
            for g in af.children() {
                path.push(g.key.clone());
                let keys: Vec<&str> = path.iter().map(String::as_str).collect();
                let handled = r.table.state(&keys) == State::Handled;
                let w = words(&g.key);
                if let ([k, "version", v], true) = (w.as_slice(), handled)
                    && *k == word
                {
                    r.mark(g);
                    let v = v.parse::<u8>().ok();
                    if v.is_none() {
                        iface_lines.push(r.table.report_key(&g.key));
                    }
                    af_version = Some((v, lines_of(g)));
                    path.pop();
                    continue;
                }
                let parsed = match w.as_slice() {
                    [k, n] if *k == word => n.parse::<u32>().ok().map(|n| (n, None)),
                    [k, n, "version", v] if *k == word => n
                        .parse::<u32>()
                        .ok()
                        .zip(v.parse::<u8>().ok())
                        .map(|(n, v)| (n, Some(v))),
                    _ => None,
                };
                match (handled, parsed) {
                    (true, Some((n, v))) => {
                        r.mark(g);
                        groups.push(group(r, &mut path, g, &name, n, v));
                    }
                    (true, None) => {
                        r.mark(g);
                        iface_lines.push(r.table.report_key(&g.key));
                    }
                    (false, _) => {
                        if r.table.state(&keys) == State::Unhandled {
                            iface_lines.push(r.table.report_key(&g.key));
                        } else {
                            unhandled_below(r, &mut path, g, &mut iface_lines);
                        }
                    }
                }
                path.pop();
            }
            path.pop();
        }
        if ipv6 || (groups.is_empty() && before == vrrp6.len()) || !iface_lines.is_empty() {
            other.push((name.clone(), lines_of(c)));
        }
        for mut g in groups {
            g.use_bia = use_bia;
            if g.version.is_none() {
                g.version = af_version;
            }
            g.unhandled.extend(iface_lines.iter().cloned());
            out.push(g);
        }
    }
    for g in &mut out {
        g.unhandled.extend(top.iter().map(|(k, _)| k.clone()));
    }
    (out, other, top)
}

fn group(
    r: &mut R,
    path: &mut Vec<String>,
    s: &Stanza,
    iface: &str,
    n: u32,
    v: Option<u8>,
) -> FhrpGroup {
    let mut g = FhrpGroup {
        interface: iface.to_string(),
        group: n,
        version: v.map(|v| (Some(v), lines_of(s))),
        lines: lines_of(s),
        ..FhrpGroup::default()
    };
    for c in s.children() {
        path.push(c.key.clone());
        let keys: Vec<&str> = path.iter().map(String::as_str).collect();
        let state = r.table.state(&keys);
        path.pop();
        if state != State::Handled {
            if state == State::Unhandled {
                g.unhandled.push(r.table.report_key(&c.key));
            }
            continue;
        }
        r.mark(c);
        let lines = lines_of(c);
        let read = match words(&c.key).as_slice() {
            ["address", a] | ["address", a, "secondary"] => match a.parse() {
                Ok(a) => {
                    if words(&c.key).len() == 2 {
                        g.addresses.insert(0, (a, lines));
                    } else {
                        g.addresses.push((a, lines));
                    }
                    true
                }
                Err(_) => false,
            },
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
            g.unhandled.push(r.table.report_key(&c.key));
        }
    }
    g
}

/// Resolve a complete list of IPv4 hosts only. Any other member, including
/// a nested group or a second definition, leaves membership uncertain.
fn host_group<'a>(root: &'a Stanza, name: &str) -> Option<Vec<&'a str>> {
    let key = format!("object-group network ipv4 {name}");
    let mut groups = root.children().iter().filter(|s| s.key == key);
    let group = groups.next()?;
    if groups.next().is_some() || group.children().is_empty() {
        return None;
    }
    group
        .children()
        .iter()
        .map(|member| {
            let w = words(&member.key);
            match w.as_slice() {
                ["host", a] if a.parse::<std::net::Ipv4Addr>().is_ok() => Some(*a),
                _ => None,
            }
        })
        .collect()
}

fn access_list(r: &mut R, root: &Stanza, s: &Stanza, name: &str, v6: bool) -> Acl {
    let mut acl = Acl {
        name: name.to_string(),
        entries: Vec::new(),
        fragment_default: None,
        unreadable: Vec::new(),
        lines: lines_of(s),
    };
    for (i, c) in s.children().iter().enumerate() {
        r.mark(c);
        let w = words(&c.key);
        match w.as_slice() {
            [_, "remark", ..] => {}
            [seq, action @ ("permit" | "deny"), rest @ ..] => {
                let action = if *action == "permit" {
                    AclAction::Permit
                } else {
                    AclAction::Deny
                };
                let read = if v6 {
                    crate::nxos::config::ace6
                } else {
                    crate::nxos::config::ace
                };
                if !v6 && let ["ipv4", "any", "net-group", group] = rest {
                    if let Some(hosts) = host_group(root, group) {
                        let entries = hosts
                            .into_iter()
                            .map(|host| {
                                read(
                                    seq,
                                    action,
                                    &["ipv4", "any", "host", host],
                                    lines_of(c),
                                    &super::profile::ACE_WORDS,
                                )
                            })
                            .collect::<Option<Vec<_>>>();
                        if let Some(entries) = entries {
                            acl.entries.extend(entries);
                            continue;
                        }
                    }
                    // If the next rule unconditionally takes this action,
                    // neither possible group membership can change admission.
                    if let Some(next) = s.children().get(i + 1) {
                        let nw = words(&next.key);
                        if matches!(nw.as_slice(), [n,a,"ipv4","any","any"]
                            if *a==w[1] && seq.parse::<u64>().ok().zip(n.parse::<u64>().ok()).is_some_and(|(x,y)|x<y))
                        {
                            continue;
                        }
                    }
                }
                match read(seq, action, rest, lines_of(c), &super::profile::ACE_WORDS) {
                    Some(e) => acl.entries.push(e),
                    None => acl.unreadable.push(r.table.report_key(&c.key)),
                }
            }
            _ => acl.unreadable.push(r.table.report_key(&c.key)),
        }
    }
    acl
}
