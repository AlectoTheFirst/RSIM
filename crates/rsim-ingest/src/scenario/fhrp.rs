//! HSRP and VRRP elections on each LAN affected by a scenario.
//! The stanza forms are those of NX-OS
//! (`interface X/hsrp N/ip A`), IOS-XE (`interface X/standby N ip A`) and
//! IOS-XR (`router hsrp/interface X/address-family ipv4/hsrp N/address
//! A`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use crate::links::{Election, FhrpState};
use crate::stanza::Stanza;

/// The priority of a group with no `priority` line: 100 on HSRP (Cisco
/// IOS-XE, NX-OS and IOS-XR) and on VRRP (RFC 5798 6.1).
pub const DEFAULT_PRIORITY: u32 = 100;

/// The priority of the VRRP router that owns the virtual address (RFC 5798
/// 6.1).
pub const OWNER_PRIORITY: u32 = 255;

/// The words of a group line that change no election: the virtual MAC,
/// the name, the authentication, the timers, the version and the BFD
/// session of the group.
const NO_ELECTION: &[&str] = &[
    "mac-address",
    "name",
    "authentication",
    "timers",
    "timer",
    "version",
    "bfd",
    "accept-mode",
    "advertisement-interval",
    "vrrpv2",
    "use-bia",
    "description",
];

/// A group of a config.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Group {
    /// The keys of the stanzas above the group.
    path: Vec<String>,
    /// The kind word and the number of the group key, such as `hsrp` and
    /// `10`, with ` ipv6` after the number of an IPv6 group.
    id: [String; 2],
    vips: Vec<IpAddr>,
    /// True if a line of the group has the word `track`.
    tracked: bool,
    priority: Option<u32>,
    /// `Some(true)` with a `preempt` line, `Some(false)` with `no preempt`
    /// or `preempt disable`.
    preempt: Option<bool>,
    /// True with a `shutdown` line in the group.
    shutdown: bool,
    /// The lines of the group that the election does not read.
    unread: Vec<String>,
}

/// A group of a config with the facts of its election.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigGroup {
    /// The config name of the interface of the group.
    pub interface: String,
    pub vrf: String,
    /// True for HSRP, false for VRRP.
    pub hsrp: bool,
    pub group: u32,
    pub vips: Vec<IpAddr>,
    pub priority: Option<u32>,
    pub preempt: Option<bool>,
    pub shutdown: bool,
    pub tracked: bool,
    pub unread: Vec<String>,
}

pub(crate) type Domain = (bool, u32, String, Option<u16>);

impl ConfigGroup {
    pub(crate) fn domain(&self) -> Domain {
        let vlan = crate::nxos::layer2::svi_vlan(&self.interface);
        (self.hsrp, self.group, self.vrf.clone(), vlan)
    }

    /// The preempt setting: the `preempt` line, else off on HSRP (Cisco
    /// IOS-XE, NX-OS and IOS-XR) and on on VRRP (RFC 5798 6.1).
    pub fn preempts(&self) -> bool {
        self.preempt.unwrap_or(!self.hsrp)
    }

    /// The priority of the group on an interface with the primary address
    /// `ip`: 255 for the VRRP owner of a virtual address, else the
    /// `priority` line or [`DEFAULT_PRIORITY`].
    pub fn priority_on(&self, ip: Option<Ipv4Addr>) -> u32 {
        if !self.hsrp && ip.is_some_and(|ip| self.vips.contains(&IpAddr::V4(ip))) {
            OWNER_PRIORITY
        } else {
            self.priority.unwrap_or(DEFAULT_PRIORITY)
        }
    }
}

/// The reason of a group whose active router a layer changes and whose
/// election is not known, with `why`.
pub fn not_known(why: &str) -> String {
    format!("active router not known after a layer changes the group: {why}")
}

fn words(key: &str) -> Vec<&str> {
    key.split_whitespace().collect()
}

/// The key without a leading `no`, and true if it had one.
fn negation(key: &str) -> (bool, &str) {
    match key.strip_prefix("no ") {
        Some(rest) => (true, rest.trim_start()),
        None => (false, key),
    }
}

/// The kind word and the number of a group key.
fn group_id(key: &str) -> Option<[String; 2]> {
    let w = words(key);
    match w.as_slice() {
        [kind @ ("hsrp" | "vrrp" | "standby"), n, rest @ ..] if n.parse::<u32>().is_ok() => {
            let v6 = matches!(rest, ["ipv6", ..] | ["address-family", "ipv6", ..]);
            let n = if v6 {
                format!("{n} ipv6")
            } else {
                (*n).to_string()
            };
            Some([(*kind).to_string(), n])
        }
        _ => None,
    }
}

/// Reads the words `w` of a line of a group, after the kind word and the
/// number on a line of IOS-XE. `negated` is true for a line with `no`.
fn read_line(g: &mut Group, w: &[&str], negated: bool) {
    match w {
        [] | ["ipv6", ..] | ["address-family", ..] => {}
        ["ip" | "address", a, rest @ ..]
            if rest.iter().all(|r| matches!(*r, "secondary" | "primary")) =>
        {
            match a.parse() {
                Ok(a) => g.vips.push(a),
                Err(_) => g.unread.push(w.join(" ")),
            }
        }
        ["priority", p, ..] if !negated => match p.parse() {
            Ok(p) => g.priority = Some(p),
            Err(_) => g.unread.push(w.join(" ")),
        },
        ["priority", ..] => g.priority = None,
        ["preempt", "disable"] => g.preempt = Some(false),
        ["preempt", ..] => g.preempt = Some(!negated),
        ["track", ..] => g.tracked = true,
        ["shutdown"] => g.shutdown = !negated,
        [first, ..] if NO_ELECTION.contains(first) => {}
        _ => g.unread.push(w.join(" ")),
    }
}

fn walk(s: &Stanza, path: &mut Vec<String>, out: &mut Vec<Group>) {
    for c in s.children() {
        let (negated, key) = negation(&c.key);
        if let Some(id) = group_id(key) {
            let w = words(key);
            let at = out
                .iter()
                .position(|g| g.path == *path && g.id == id)
                .unwrap_or_else(|| {
                    out.push(Group {
                        path: path.clone(),
                        id,
                        vips: Vec::new(),
                        tracked: false,
                        priority: None,
                        preempt: None,
                        shutdown: false,
                        unread: Vec::new(),
                    });
                    out.len() - 1
                });
            let g = &mut out[at];
            read_line(g, &w[2..], negated);
            for gc in c.children() {
                let (negated, key) = negation(&gc.key);
                read_line(g, &words(key), negated);
                if !gc.children().is_empty() {
                    g.unread.push(key.to_string());
                }
            }
        } else {
            path.push(c.key.clone());
            walk(c, path, out);
            path.pop();
        }
    }
}

fn groups(root: &Stanza) -> Vec<Group> {
    let mut out = Vec::new();
    walk(root, &mut Vec::new(), &mut out);
    out
}

/// The interface name of a stanza path: the name of its last `interface`
/// key.
fn interface_of(path: &[String]) -> Option<String> {
    path.iter().rev().find_map(|k| match words(k).as_slice() {
        ["interface", name] => Some((*name).to_string()),
        _ => None,
    })
}

/// The groups of the config `root` with an interface.
pub fn config_groups(root: &Stanza) -> Vec<ConfigGroup> {
    groups(root)
        .into_iter()
        .filter_map(|g| {
            let group = g.id[1].parse().ok()?;
            let interface = interface_of(&g.path)?;
            let key = format!("interface {interface}");
            let vrf = root
                .children()
                .iter()
                .find(|c| c.key == key)
                .and_then(|i| {
                    i.children()
                        .iter()
                        .find_map(|c| match words(&c.key).as_slice() {
                            ["vrf", "member" | "forwarding", name]
                            | ["ip", "vrf", "forwarding", name]
                            | ["vrf", name] => Some(name.to_string()),
                            _ => None,
                        })
                })
                .unwrap_or_else(|| "default".into());
            Some(ConfigGroup {
                interface,
                vrf,
                hsrp: g.id[0] != "vrrp",
                group,
                vips: g.vips,
                priority: g.priority,
                preempt: g.preempt,
                shutdown: g.shutdown,
                tracked: g.tracked,
                unread: g.unread,
            })
        })
        .collect()
}

/// The primary IPv4 address of the top-level stanza `interface <name>` of
/// the config `root`: its `ip address` or `ipv4 address` line with no
/// `secondary`, as `A M` or `A/L`.
pub fn interface_address(root: &Stanza, name: &str) -> Option<Ipv4Addr> {
    let key = format!("interface {name}");
    let i = root.children().iter().find(|c| c.key == key)?;
    i.children()
        .iter()
        .find_map(|c| match words(&c.key).as_slice() {
            ["ip" | "ipv4", "address", a, rest @ ..] if !rest.contains(&"secondary") => {
                a.split('/').next()?.parse().ok()
            }
            _ => None,
        })
}

/// The virtual addresses of the groups that the change of the stanza at
/// `leaf` from the config `before` to the config `after` can give another
/// active router: a line of the group, a `shutdown` line of an interface
/// above the group, a stanza above the group, and a top-level `track`
/// object for each group with a `track` line.
pub fn changed(before: &Stanza, after: &Stanza, leaf: &[String]) -> BTreeSet<IpAddr> {
    changed_keys(before, after, leaf)
        .into_iter()
        .map(|k| k.3)
        .collect()
}

pub(crate) fn changed_keys(
    before: &Stanza,
    after: &Stanza,
    leaf: &[String],
) -> BTreeSet<GatewayKey> {
    let shutdown = leaf.len() >= 2
        && matches!(
            leaf.last().map(String::as_str),
            Some("shutdown" | "no shutdown")
        );
    let track = leaf
        .first()
        .is_some_and(|k| words(k).first() == Some(&"track"));
    let mut out = BTreeSet::new();
    for g in groups(before).into_iter().chain(groups(after)) {
        let n = g.path.len();
        let hit = (leaf.len() <= n && g.path[..leaf.len()] == *leaf)
            || (leaf.len() > n
                && leaf[..n] == g.path[..]
                && group_id(negation(&leaf[n]).1).as_ref() == Some(&g.id))
            || (shutdown && g.path.contains(&leaf[leaf.len() - 2]))
            || (track && g.tracked);
        if hit
            && let Some(i) = interface_of(&g.path)
            && let Ok(group) = g.id[1].parse::<u32>()
        {
            out.extend(
                g.vips
                    .into_iter()
                    .map(|v| (i.clone(), g.id[0] != "vrrp", group, v)),
            );
        }
    }
    out
}

/// The virtual addresses of the groups of the config `root` on the
/// interfaces `down`, and of each group with a `track` line when `down` is
/// not empty.
pub fn down(root: &Stanza, down: &BTreeSet<String>) -> BTreeSet<IpAddr> {
    let mut out = BTreeSet::new();
    if down.is_empty() {
        return out;
    }
    for g in groups(root) {
        let on_down = g.path.iter().any(|k| match words(k).as_slice() {
            ["interface", name] => down.contains(*name),
            _ => false,
        });
        if on_down || g.tracked {
            out.extend(g.vips);
        }
    }
    out
}

/// A router of a group in the election after the layers of a scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub device: String,
    /// The config name of the interface of the group.
    pub interface: String,
    /// True for HSRP, false for VRRP.
    pub hsrp: bool,
    /// The priority after the layers ([`ConfigGroup::priority_on`]).
    pub priority: u32,
    /// The preempt setting after the layers ([`ConfigGroup::preempts`]).
    pub preempt: bool,
    /// The primary IPv4 address of the interface.
    pub ip: Option<Ipv4Addr>,
    /// True if the group is in the config after the layers, the group and
    /// its interface are up, and the device is on.
    pub eligible: bool,
    /// The priority in the config of the base, `None` for a group that is
    /// not in the base.
    pub base_priority: Option<u32>,
    /// The collected state of a group of the base, `None` when the base
    /// holds no state of the group.
    pub collected: Option<FhrpState>,
    /// Why the election of the router is not known: a `track` line or a
    /// line that the election does not read.
    pub unknown: Option<String>,
}

impl Member {
    fn is(&self, other: &Member) -> bool {
        self.device == other.device && self.interface == other.interface
    }
}

/// The candidates that take the group from a router with the priority
/// `floor`: the eligible routers other than `skip` with preempt on and a
/// higher priority. `Err` when an HSRP router with preempt on has the
/// priority `floor` and a higher address than `at` on an unknown profile.
/// IOS-XE 17.x Network Services Configuration Guide, HSRP Priority and
/// Preemption: equal priority never displaces an active router on IOS-XE.
fn takers<'a>(
    members: &'a [Member],
    skip: &[&Member],
    floor: u32,
    at: Option<Ipv4Addr>,
    iosxe: &BTreeSet<&str>,
) -> Result<Vec<&'a Member>, String> {
    let mut out = Vec::new();
    for m in members.iter().filter(|m| {
        m.eligible
            && (m.preempt || (!m.hsrp && m.priority == OWNER_PRIORITY))
            && !skip.iter().any(|s| s.is(m))
    }) {
        if m.priority > floor {
            out.push(m);
        } else if m.hsrp
            && !iosxe.contains(m.device.as_str())
            && m.priority == floor
            && (m.ip.is_none() || m.ip > at)
        {
            return Err(format!(
                "{} {} preempts at the priority {floor} of the active router",
                m.device, m.interface
            ));
        }
    }
    Ok(out)
}

/// A duplicate primary address at the highest priority does not
/// provide a tie-breaker, regardless of inventory order.
fn highest_address<'a>(members: &[&'a Member]) -> Result<&'a Member, String> {
    let best = members
        .iter()
        .copied()
        .max_by_key(|m| m.ip)
        .ok_or("no candidate")?;
    if members.iter().filter(|m| m.ip == best.ip).count() > 1 {
        return Err("multiple candidates share the highest priority and primary address".into());
    }
    Ok(best)
}

/// The router that takes the group among the candidates `takers`: the
/// highest priority, and on VRRP the higher primary address at an equal
/// priority (RFC 5798 6.4.3). 2 HSRP candidates with the highest priority
/// give `Err`.
fn winner<'a>(takers: &[&'a Member]) -> Result<Option<&'a Member>, String> {
    let Some(top) = takers.iter().map(|m| m.priority).max() else {
        return Ok(None);
    };
    let tops: Vec<&Member> = takers
        .iter()
        .copied()
        .filter(|m| m.priority == top)
        .collect();
    match tops.as_slice() {
        [one] => Ok(Some(*one)),
        [first, ..] if !first.hsrp && tops.iter().all(|m| m.ip.is_some()) => {
            highest_address(&tops).map(Some)
        }
        _ => Err(format!(
            "{} routers preempt with the priority {top}",
            tops.len()
        )),
    }
}

/// The active router of a group after the layers of a scenario, from the
/// routers of the group in the twin.
///
/// - The collected state gives the active router of the base. It must be
///   one router of the twin, and each router of the base needs a known
///   state.
/// - An eligible active router stays active unless an eligible router with
///   preempt on and a higher priority takes the group (RFC 2281 5.2, RFC
///   5798 6.4.2). The router with the highest such priority takes it. A
///   router outside the twin with preempt on has at most the base priority
///   of the active router, so the taker must have a higher priority than
///   that, and an active router that keeps the group must keep at least
///   its base priority.
/// - When the HSRP active router leaves the group, the standby router of the
///   collected state takes it (RFC 2281 5), then a router with preempt on
///   and a higher priority. The standby router must keep at least its base
///   priority.
/// - When the VRRP master leaves the group, an eligible owner of the
///   virtual address takes it. Otherwise the highest eligible priority wins.
pub fn elect(members: &[Member]) -> Election {
    elect_with(members, &BTreeSet::new())
}

fn elect_with(members: &[Member], iosxe: &BTreeSet<&str>) -> Election {
    let unknown = |why: String| Election::Unknown(not_known(&why));
    if let Some(m) = members.iter().find(|m| m.unknown.is_some()) {
        let why = m.unknown.clone().unwrap_or_default();
        return unknown(format!("{} {}: {why}", m.device, m.interface));
    }
    let Some(first) = members.first() else {
        return unknown("no router of the group in the twin".into());
    };
    if members.iter().any(|m| m.hsrp != first.hsrp) {
        return unknown("HSRP and VRRP groups with the virtual address".into());
    }
    let base: Vec<&Member> = members
        .iter()
        .filter(|m| m.base_priority.is_some())
        .collect();
    for m in &base {
        match &m.collected {
            None => {
                return unknown(format!("{} {}: no collected state", m.device, m.interface));
            }
            Some(FhrpState::Unknown(why)) => {
                return unknown(format!("{} {}: {why}", m.device, m.interface));
            }
            Some(_) => {}
        }
    }
    let active: Vec<&Member> = base
        .iter()
        .copied()
        .filter(|m| m.collected == Some(FhrpState::Active))
        .collect();
    let a = match active.as_slice() {
        [a] => *a,
        [] => return unknown("no router of the twin is active in the collected state".into()),
        more => {
            return unknown(format!(
                "{} active routers in the collected state",
                more.len()
            ));
        }
    };
    let chosen = |m: &Member| Election::Active {
        device: m.device.clone(),
        interface: m.interface.clone(),
    };
    let (holder, base_floor) = if a.eligible {
        (a, a.base_priority.unwrap_or(a.priority))
    } else if first.hsrp {
        let standby: Vec<&Member> = base
            .iter()
            .copied()
            .filter(|m| m.collected == Some(FhrpState::Standby))
            .collect();
        match standby.as_slice() {
            [s] if s.eligible => (*s, s.base_priority.unwrap_or(s.priority)),
            [s] => {
                return unknown(format!(
                    "the standby router {} {} leaves the group",
                    s.device, s.interface
                ));
            }
            _ => return unknown("no standby router of the twin in the collected state".into()),
        }
    } else {
        let eligible: Vec<&Member> = members.iter().filter(|m| m.eligible).collect();
        return match winner(&eligible) {
            Ok(Some(w)) => chosen(w),
            Ok(None) => unknown("no eligible VRRP router remains in the group".into()),
            Err(why) => unknown(why),
        };
    };
    let takers = match takers(members, &[a, holder], holder.priority, holder.ip, iosxe) {
        Ok(t) => t,
        Err(why) => return unknown(why),
    };
    match winner(&takers) {
        Err(why) => unknown(why),
        Ok(Some(w)) if w.priority > base_floor => chosen(w),
        Ok(Some(w)) => unknown(format!(
            "{} {} takes the group with the priority {}, and a router outside the twin can have a higher one",
            w.device, w.interface, w.priority
        )),
        Ok(None) if holder.priority >= base_floor => chosen(holder),
        Ok(None) => unknown(format!(
            "{} {} has a lower priority, and a router outside the twin can take the group",
            holder.device, holder.interface
        )),
    }
}

/// Elects the active router inside one connected L2 partition of an FHRP group
/// after a scenario link/device failure splits the group into 2 or more
/// disconnected components (RFC 2281 §5.7, RFC 5798 §§6.1, 6.4.2).
pub fn elect_partition(members: &[Member]) -> Election {
    partition_with(members, &BTreeSet::new(), false)
}

fn partition_with(members: &[Member], iosxe: &BTreeSet<&str>, standby_elsewhere: bool) -> Election {
    let unknown = |why: String| Election::Unknown(not_known(&why));
    if let Some(m) = members.iter().find(|m| m.unknown.is_some()) {
        let why = m.unknown.clone().unwrap_or_default();
        return unknown(format!("{} {}: {why}", m.device, m.interface));
    }
    let eligible: Vec<&Member> = members.iter().filter(|m| m.eligible).collect();
    if eligible.is_empty() {
        return unknown("no eligible router in the partition".into());
    }
    if !standby_elsewhere
        && eligible
            .iter()
            .all(|m| m.hsrp && m.collected == Some(FhrpState::Other))
    {
        return unknown("no collected standby router in the group".into());
    }
    if eligible.len() == 1 {
        let m = eligible[0];
        return Election::Active {
            device: m.device.clone(),
            interface: m.interface.clone(),
        };
    }
    // If this partition still contains the base active router, run the normal
    // election within the partition.
    if eligible
        .iter()
        .any(|m| m.collected == Some(FhrpState::Active))
    {
        return elect_with(members, iosxe);
    }
    // Otherwise the base active router is unreachable in another partition:
    // the highest-priority eligible router in this partition takes over,
    // breaking ties by highest primary IPv4 address (RFC 2281 §5.7 / RFC 5798 §6.4.3).
    let Some(top) = eligible.iter().map(|m| m.priority).max() else {
        return unknown("no eligible router in the partition".into());
    };
    let tops: Vec<&Member> = eligible
        .iter()
        .copied()
        .filter(|m| m.priority == top)
        .collect();
    match tops.as_slice() {
        [one] => Election::Active {
            device: one.device.clone(),
            interface: one.interface.clone(),
        },
        [..] if tops.iter().all(|m| m.ip.is_some()) => {
            let best = match highest_address(&tops) {
                Ok(best) => best,
                Err(why) => return unknown(why),
            };
            Election::Active {
                device: best.device.clone(),
                interface: best.interface.clone(),
            }
        }
        _ => unknown(format!(
            "{} routers tie with priority {top} in a split partition",
            tops.len()
        )),
    }
}

/// The groups of a config, each with the primary address of its interface.
pub type DeviceGroups = Vec<(ConfigGroup, Option<Ipv4Addr>)>;

/// The groups of the config `root` with the primary addresses of their
/// interfaces ([`interface_address`]).
pub fn device_groups(root: &Stanza) -> DeviceGroups {
    config_groups(root)
        .into_iter()
        .map(|g| {
            let ip = interface_address(root, &g.interface);
            (g, ip)
        })
        .collect()
}

mod observations;
mod topology;
use crate::links::{Decision, Elections, GatewayKey};
use rsim_core::SourceSpan;
pub(crate) use topology::Network;
use topology::{Components, Location, Node};

type Router = (String, String);
type GroupId = (bool, u32, IpAddr);
pub(crate) type Results = BTreeMap<String, Elections>;

#[derive(Debug)]
struct Participant {
    group: std::sync::Arc<ConfigGroup>,
    ip: Option<Ipv4Addr>,
    location: Location,
    opaque_stp: bool,
    report: Option<Ipv4Addr>,
    topology_edit: bool,
    inferred: bool,
    unavailable: bool,
    iosxe: bool,
    eligible: bool,
    state: Option<FhrpState>,
    sources: Vec<SourceSpan>,
}

type Peers = BTreeMap<Router, Participant>;

/// Only the gateway interfaces and their component labels survive the pass.
#[derive(Default, Debug)]
pub(crate) struct View(BTreeMap<GroupId, Peers>);

impl View {
    pub(crate) fn read(
        groups: &BTreeMap<String, DeviceGroups>,
        net: &Network<'_>,
        off: &BTreeSet<String>,
        opaque: &BTreeSet<usize>,
    ) -> Self {
        let mut components = Components::default();
        let mut view = Self::build(
            groups,
            |d, g| components.locate(net, d, g),
            |d, key| net.summaries.get(d)?.fhrp_states.get(key).cloned(),
            |d, i| off.contains(d) || net.down(d, i),
        );
        let mut observations = observations::Observations::default();
        for (&(hsrp, group, _), peers) in &mut view.0 {
            let protocol = if hsrp { "HSRP" } else { "VRRP" };
            for ((d, i), p) in peers.iter_mut() {
                if let Some(sum) = net.summaries.get(d) {
                    p.report = sum
                        .fhrp_peers
                        .get(&(i.clone(), protocol.to_owned(), group))
                        .copied();
                    p.topology_edit = sum.tunnel_changed
                        || net.changes.get(d).is_some_and(|sc| {
                            crate::nxos::layer2::svi_vlan(i).map_or_else(
                                || !sc.down.is_empty() || sc.stp.any_topology(),
                                |v| sc.stp.has(v),
                            )
                        });
                    if let Some(spans) =
                        sum.fhrp_sources
                            .get(&(i.clone(), protocol.to_owned(), group))
                    {
                        p.sources.extend_from_slice(spans);
                    }
                    if let Some(v) = crate::nxos::layer2::svi_vlan(i)
                        && let Some(sc) = net.changes.get(d)
                    {
                        p.opaque_stp =
                            sc.stp.has(v) && sc.stp.causes(v).all(|n| opaque.contains(&n));
                        p.sources
                            .extend(sc.stp.causes(v).filter_map(|n| sc.spans.get(n).cloned()));
                    }
                }
            }
            observations.corroborate(net, peers, hsrp);
        }
        view
    }

    fn build(
        groups: &BTreeMap<String, DeviceGroups>,
        mut locate: impl FnMut(&str, &ConfigGroup) -> Location,
        collected: impl Fn(&str, &(String, String, u32)) -> Option<FhrpState>,
        down: impl Fn(&str, &str) -> bool,
    ) -> Self {
        let mut view = View::default();
        for (d, list) in groups {
            for (g, ip) in list {
                let shared = std::sync::Arc::new(g.clone());
                for &vip in g.vips.iter().filter(|v| v.is_ipv4()) {
                    let what = if g.hsrp { "HSRP" } else { "VRRP" };
                    let p = Participant {
                        group: shared.clone(),
                        ip: *ip,
                        location: locate(d, g),
                        opaque_stp: false,
                        report: None,
                        topology_edit: false,
                        inferred: false,
                        unavailable: false,
                        iosxe: false,
                        sources: Vec::new(),
                        eligible: !g.shutdown && !down(d, &g.interface),
                        state: collected(d, &(g.interface.clone(), what.into(), g.group)),
                    };
                    view.0
                        .entry((g.hsrp, g.group, vip))
                        .or_default()
                        .insert((d.clone(), g.interface.clone()), p);
                }
            }
        }
        view
    }

    /// Historical membership bounds the election. It cannot supply an
    /// eligible candidate or a current priority.
    pub(crate) fn profiles(
        &mut self,
        vendors: &BTreeMap<String, String>,
        unavailable: &BTreeSet<String>,
    ) {
        for peers in self.0.values_mut() {
            for ((d, _), p) in peers {
                p.iosxe = vendors.get(d).is_some_and(|v| v == "iosxe");
                p.unavailable = unavailable.contains(d);
                p.eligible &= !p.unavailable;
            }
        }
    }

    pub(crate) fn elections(
        &self,
        after: &Self,
        changed: &BTreeSet<(String, GatewayKey)>,
    ) -> Results {
        let mut out = Results::new();
        let empty = Peers::new();
        for (&(hsrp, group, vip), now) in &after.0 {
            let base = self.0.get(&(hsrp, group, vip)).unwrap_or(&empty);
            let key = |i: &String| (i.clone(), hsrp, group, vip);
            let mut successors: BTreeMap<&Node, BTreeSet<&Node>> = BTreeMap::new();
            // An unhandled stanza can invalidate the spanning tree without
            // changing a single link. Keep collected gateway state while
            // every member can still reach the same LAN. A group edit
            // still needs a confirmed path and can give Unknown.
            let mut opaque_lan = BTreeMap::new();
            let mut parts: BTreeMap<&Node, Vec<&Router>> = BTreeMap::new();
            let mut touched = BTreeSet::new();
            let mut old_touched = BTreeSet::new();
            let mut possible: BTreeMap<&Node, BTreeSet<&Node>> = BTreeMap::new();
            let mut gaps: BTreeMap<Domain, BTreeSet<&Node>> = BTreeMap::new();
            for (id, p) in now {
                if !p.eligible {
                    if p.group.shutdown && base.get(id).is_none_or(|b| b.eligible) {
                        out.entry(id.0.clone()).or_default().insert(
                            key(&id.1),
                            Decision {
                                election: Election::Inactive,
                                sources: p.sources.clone().into(),
                            },
                        );
                    }
                    continue;
                }
                let loc = &p.location;
                parts.entry(&loc.known).or_default().push(id);
                possible
                    .entry(&loc.possible)
                    .or_default()
                    .insert(&loc.known);
                if loc.gap.is_some() {
                    gaps.entry(p.group.domain()).or_default().insert(&loc.known);
                }
                if let Some(b) = base.get(id).filter(|b| b.eligible) {
                    successors
                        .entry(&b.location.known)
                        .or_default()
                        .insert(&loc.known);
                    let candidate = p.opaque_stp.then_some(&loc.possible);
                    let shared = opaque_lan.entry(&b.location.known).or_insert(candidate);
                    if *shared != candidate {
                        *shared = None;
                    }
                    // A change of the lowest bridge in a LAN alone
                    // does not change the election. A split or merge of
                    // known peers is detected from the membership below.
                    let uncertain = |l: &Location| l.known != l.possible;
                    if !p.opaque_stp
                        && ((b.location.possible != loc.possible
                            && (uncertain(&b.location) || uncertain(loc)))
                            || b.location.gap != loc.gap)
                    {
                        touched.insert(&loc.known);
                    }
                } else {
                    touched.insert(&loc.known);
                }
                if changed.contains(&(id.0.clone(), key(&id.1)))
                    || base
                        .get(id)
                        .is_some_and(|b| b.group != p.group || b.ip != p.ip)
                {
                    touched.insert(&loc.known);
                }
            }
            // A departing active router still supplies the collected state
            // for its standby. It cannot connect two surviving partitions.
            for (id, b) in base {
                if b.eligible && !now.get(id).is_some_and(|p| p.eligible) {
                    old_touched.insert(&b.location.known);
                    if let Some(dest) = successors.get(&b.location.known)
                        && dest.len() == 1
                        && let Some(only) = dest.first()
                    {
                        parts.entry(*only).or_default().push(id);
                    }
                }
            }
            for (old, dest) in &successors {
                if (dest.len() > 1 && opaque_lan[old].is_none()) || old_touched.contains(old) {
                    touched.extend(dest.iter().copied());
                }
            }
            // Uncertain links and gaps can overlap. Visit each set of
            // possible peers once, even when both ends have missing data.
            let mut candidates = BTreeMap::<_, Vec<_>>::new();
            for roots in possible
                .values()
                .chain(gaps.values())
                .filter(|s| s.len() > 1)
            {
                let first = *roots.first().unwrap();
                for &root in roots.iter().skip(1) {
                    candidates.entry(first).or_default().push(root);
                    candidates.entry(root).or_default().push(first);
                }
            }
            let mut pending: Vec<_> = touched.iter().copied().collect();
            while let Some(root) = pending.pop() {
                for &peer in candidates.get(root).into_iter().flatten() {
                    if touched.insert(peer) {
                        pending.push(peer);
                    }
                }
            }
            for (root, ids) in parts {
                if !touched.contains(root)
                    && ids
                        .iter()
                        .filter_map(|id| base.get(id))
                        .map(|p| &p.location.known)
                        .all(|n| n == root)
                {
                    continue;
                }
                let mut origins = BTreeSet::new();
                let mut split = false;
                let mut gap = None;
                let mut iosxe = BTreeSet::new();
                let mut domains = BTreeSet::new();
                let mut members = Vec::new();
                let mut sources = BTreeSet::new();
                let mut evidence = BTreeSet::new();
                for id in ids {
                    let b = base.get(id);
                    let a = now.get(id);
                    for (snapshot, p) in [a, b].into_iter().enumerate() {
                        if let Some(p) = p {
                            sources.extend(p.sources.iter().cloned());
                            if evidence.insert((snapshot, &p.location.possible)) {
                                sources.extend(p.location.links.iter().cloned());
                            }
                        }
                    }
                    if let Some(old) = b.filter(|p| p.eligible) {
                        origins.insert(&old.location.known);
                        if successors
                            .get(&old.location.known)
                            .is_some_and(|s| s.len() > 1)
                        {
                            split = true;
                            if old.inferred {
                                gap = Some(format!(
                                    "{} {} needs a confirmed forwarding path after the topology change. Collected peer observations alone cannot establish a partition",
                                    id.0, id.1
                                ));
                            }
                        }
                    }
                    if let Some(p) = a.filter(|p| p.eligible) {
                        if possible[&p.location.possible].len() > 1 {
                            gap = Some(p.location.uncertain_path.clone().unwrap_or_else(|| {
                                format!("{} {} has no confirmed forwarding path to its peers. Check spanning tree and port channel state", id.0, id.1)
                            }));
                        } else if gaps.get(&p.group.domain()).is_some_and(|s| s.len() > 1)
                            && p.location.gap.is_some()
                        {
                            gap = p.location.gap.clone();
                        }
                    }
                    if let Some(p) = a.filter(|p| p.eligible) {
                        domains.insert(p.group.domain());
                        if p.iosxe {
                            iosxe.insert(id.0.as_str());
                        }
                    }
                    let unknown = [a, b].into_iter().flatten().find_map(|p| {
                        if p.group.tracked {
                            Some("a track line".to_string())
                        } else if !p.group.unread.is_empty() {
                            Some(format!("lines {} not read", p.group.unread.join(", ")))
                        } else {
                            None
                        }
                    });
                    members.push(Member {
                        device: id.0.clone(),
                        interface: id.1.clone(),
                        hsrp,
                        priority: a.map_or(0, |p| p.group.priority_on(p.ip)),
                        preempt: a.is_some_and(|p| p.group.preempts()),
                        ip: a.or(b).and_then(|p| p.ip),
                        eligible: a.is_some_and(|p| p.eligible),
                        base_priority: b.map(|p| p.group.priority_on(p.ip)),
                        collected: b.and_then(|p| p.state.clone()),
                        unknown,
                    });
                }
                if !touched.contains(root) && origins.len() < 2 {
                    continue;
                }
                let standby = |p: &Participant| {
                    p.state == Some(FhrpState::Standby) && origins.contains(&p.location.known)
                };
                // A missing participant can outrank a surviving backup.
                // The address owner and observed HSRP standby have first
                // claim, and the current active stays unless preempted.
                if !members.iter().any(|m| {
                    m.eligible
                        && (m.collected == Some(FhrpState::Active)
                            || (m.hsrp && m.collected == Some(FhrpState::Standby))
                            || (!m.hsrp && m.priority == OWNER_PRIORITY))
                }) && let Some(((d, i), _)) = base
                    .iter()
                    .find(|(_, p)| p.unavailable && domains.contains(&p.group.domain()))
                {
                    gap.get_or_insert_with(|| format!("{d} {i} has no current gateway state"));
                }
                let result = if let Some(why) = gap {
                    Election::Unknown(not_known(&why))
                } else if origins.len() > 1 {
                    Election::Unknown(not_known(
                        "the link joins separate gateway domains with no collected election for the joined LAN",
                    ))
                } else if split {
                    partition_with(&members, &iosxe, base.values().any(standby))
                } else {
                    elect_with(&members, &iosxe)
                };
                let result = Decision {
                    election: result,
                    sources: sources.into_iter().collect(),
                };
                for m in members.into_iter().filter(|m| m.eligible) {
                    out.entry(m.device)
                        .or_default()
                        .insert(key(&m.interface), result.clone());
                }
            }
        }
        out
    }
}

/// Elections from configuration alone. Matching routers without link
/// evidence have uncertain membership.
pub fn elect_all(
    changed: &BTreeSet<IpAddr>,
    base: &BTreeMap<String, DeviceGroups>,
    after: &BTreeMap<String, DeviceGroups>,
    added: &BTreeSet<String>,
    collected: impl Fn(&str, &(String, String, u32)) -> Option<FhrpState>,
    down: impl Fn(&str, &str) -> bool,
) -> BTreeMap<(String, GatewayKey), Election> {
    let mut before = base.clone();
    let mut edits = BTreeSet::new();
    for (d, list) in after {
        if !added.contains(d) {
            before.entry(d.clone()).or_insert_with(|| list.clone());
        }
        for (g, _) in list {
            for &vip in g.vips.iter().filter(|v| changed.contains(v)) {
                edits.insert((d.clone(), (g.interface.clone(), g.hsrp, g.group, vip)));
            }
        }
    }
    let missing = |d: &str, g: &ConfigGroup| {
        let known = Node::Routed(d.into(), g.interface.clone(), None);
        Location {
            possible: known.clone(),
            known,
            gap: Some(format!("{d} {} has no link evidence", g.interface)),
            uncertain_path: None,
            links: Default::default(),
        }
    };
    let old = View::build(&before, missing, &collected, |_, _| false);
    let new = View::build(after, missing, collected, down);
    old.elections(&new, &edits)
        .into_iter()
        .flat_map(|(d, map)| {
            map.into_iter()
                .filter(|(k, _)| changed.contains(&k.3))
                .map(move |(k, v)| ((d.clone(), k), v.election))
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::read_indented;

    #[test]
    fn independent_hsrp_domains() {
        let groups = |cfg| device_groups(&read_indented(cfg).root);
        let after = BTreeMap::from([
            (
                "acc1".to_string(),
                groups("interface Vlan10\n standby 1 ip 192.0.2.126\n standby 1 priority 200\n"),
            ),
            (
                "acc2".to_string(),
                groups("interface Vlan20\n vrf forwarding BLUE\n standby 2 ip 192.0.2.126\n"),
            ),
        ]);
        let result = elect_all(
            &ips(&["192.0.2.126"]),
            &BTreeMap::new(),
            &after,
            &BTreeSet::new(),
            |_, _| Some(FhrpState::Active),
            |_, _| false,
        );
        assert_eq!(result.len(), 2);
        for ((name, _), e) in result {
            assert!(matches!(e,Election::Active{device,..} if device==name));
        }
    }

    #[test]
    fn priority_edits_replace_the_value_in_the_target_group() {
        use crate::scenario::patch::merge_text;
        for protocol in ["hsrp", "vrrp"] {
            let nx = format!(
                "interface Vlan10\n  {protocol} 10\n    priority 120\n  {protocol} 20\n    priority 130\n"
            );
            let xr = format!(
                "router {protocol}\n interface GigabitEthernet0/0/0/1\n  address-family ipv4\n   {protocol} 10\n    priority 120\n   {protocol} 20\n    priority 130\nend\n"
            );
            let edit = |s: &str| format!("{}priority 150\n", s.split_once("priority").unwrap().0);
            assert_eq!(
                merge_text(
                    &nx,
                    &edit(&nx),
                    crate::nxos::read_text,
                    &crate::nxos::profile::MERGE
                )
                .unwrap(),
                nx.replace("120", "150")
            );
            assert_eq!(
                merge_text(
                    &xr,
                    &edit(&xr),
                    crate::iosxr::read_text,
                    &crate::iosxr::profile::MERGE
                )
                .unwrap(),
                xr.replace("120", "150")
            );
        }
    }

    #[test]
    fn one_router_can_own_the_same_address_in_two_vrfs() {
        let text = "interface Vlan10\n vrf forwarding A\n standby 10 ip 192.0.2.1\ninterface Vlan20\n vrf forwarding B\n standby 10 ip 192.0.2.1\n";
        let before = BTreeMap::from([("r".into(), device_groups(&read_indented(text).root))]);
        let result = elect_all(
            &ips(&["192.0.2.1"]),
            &before,
            &before,
            &BTreeSet::new(),
            |_, _| Some(FhrpState::Active),
            |_, _| false,
        );
        assert_eq!(result.len(), 2);
        let map: Elections = result
            .into_iter()
            .map(|((_, k), v)| {
                (
                    k,
                    Decision {
                        election: v,
                        sources: Default::default(),
                    },
                )
            })
            .collect();
        let vip = "192.0.2.1".parse().unwrap();
        for i in ["Vlan10", "Vlan20"] {
            assert_eq!(
                Election::of(&map, "r", i, "HSRP", 10, [vip].into_iter(), &mut vec![]),
                Some(Ok(true))
            );
            assert_eq!(
                Election::of(&map, "r", i, "VRRP", 10, [vip].into_iter(), &mut vec![]),
                None
            );
        }
    }

    fn ips(v: &[&str]) -> BTreeSet<IpAddr> {
        v.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn leaf(p: &str) -> Vec<String> {
        p.split('/').map(str::to_string).collect()
    }

    #[test]
    fn a_priority_line_of_a_group_changes_its_addresses() {
        let before = read_indented(
            "interface Vlan10\n  hsrp 10\n    ip 192.0.2.1\ninterface Vlan20\n  hsrp 20\n    ip 192.0.2.65\n",
        );
        let after = read_indented(
            "interface Vlan10\n  hsrp 10\n    ip 192.0.2.1\n    priority 200\ninterface Vlan20\n  hsrp 20\n    ip 192.0.2.65\n",
        );
        assert_eq!(
            changed(
                &before.root,
                &after.root,
                &leaf("interface Vlan10/hsrp 10/priority 200")
            ),
            ips(&["192.0.2.1"])
        );
        let xe = read_indented(
            "interface Vlan10\n standby 10 ip 198.51.100.1\n standby 10 priority 200\n standby 11 ip 198.51.100.2\n",
        );
        assert_eq!(
            changed(
                &xe.root,
                &xe.root,
                &leaf("interface Vlan10/standby 10 priority 200")
            ),
            ips(&["198.51.100.1"])
        );
        assert_eq!(
            changed(&xe.root, &xe.root, &leaf("interface Vlan10/shutdown")),
            ips(&["198.51.100.1", "198.51.100.2"])
        );
        assert!(changed(&xe.root, &xe.root, &leaf("interface Vlan10/mtu 9000")).is_empty());
    }

    #[test]
    fn a_track_object_changes_the_groups_with_a_track_line() {
        let c = read_indented(
            "track 1 interface Ethernet1/1 line-protocol\ninterface Vlan10\n standby 10 ip 198.51.100.1\n standby 10 track 1 decrement 20\ninterface Vlan20\n standby 20 ip 198.51.100.65\n",
        );
        assert_eq!(
            changed(
                &c.root,
                &c.root,
                &leaf("track 1 interface Ethernet1/1 line-protocol")
            ),
            ips(&["198.51.100.1"])
        );
        assert_eq!(
            down(&c.root, &BTreeSet::from(["Vlan20".to_string()])),
            ips(&["198.51.100.1", "198.51.100.65"])
        );
        assert!(down(&c.root, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn the_groups_of_each_vendor_form_give_priority_and_preempt() {
        let xe = read_indented(
            "interface Vlan10\n ip address 192.0.2.2 255.255.255.0\n standby 1 ip 192.0.2.1\n standby 1 priority 110\n standby 1 preempt delay minimum 30\n vrrp 2 ip 192.0.2.9\n no vrrp 2 preempt\n",
        );
        let g = config_groups(&xe.root);
        assert_eq!(g.len(), 2);
        assert!(g[0].hsrp && g[0].priority == Some(110) && g[0].preempts());
        assert!(!g[1].hsrp && g[1].priority.is_none() && !g[1].preempts());
        assert_eq!(
            interface_address(&xe.root, "Vlan10"),
            Some("192.0.2.2".parse().unwrap())
        );
        let nx = read_indented(
            "interface Vlan10\n  ip address 198.51.100.2/24\n  hsrp 10\n    ip 198.51.100.1\n  vrrp 20\n    address 198.51.100.2\n    shutdown\n",
        );
        let g = config_groups(&nx.root);
        assert!(g[0].hsrp && !g[0].preempts() && g[0].priority_on(None) == 100);
        let owner = interface_address(&nx.root, "Vlan10");
        assert!(!g[1].hsrp && g[1].preempts() && g[1].shutdown);
        assert_eq!(g[1].priority_on(owner), OWNER_PRIORITY);
        let xr = read_indented(
            "router hsrp\n interface GigabitEthernet0/0/0/1\n  address-family ipv4\n   hsrp 5\n    address 203.0.113.1\n    priority 120\n    track object T1\n",
        );
        let g = config_groups(&xr.root);
        assert_eq!(g[0].interface, "GigabitEthernet0/0/0/1");
        assert!(g[0].tracked && g[0].priority == Some(120));
    }

    fn member(device: &str, priority: u32, preempt: bool, ip: &str, state: FhrpState) -> Member {
        Member {
            device: device.into(),
            interface: "Vlan10".into(),
            hsrp: true,
            priority,
            preempt,
            ip: Some(ip.parse().unwrap()),
            eligible: true,
            base_priority: Some(100),
            collected: Some(state),
            unknown: None,
        }
    }

    #[test]
    fn duplicate_primary_addresses_do_not_break_priority_ties() {
        let a = member("a", 150, true, "192.0.2.2", FhrpState::Other);
        let b = member("b", 150, true, "192.0.2.2", FhrpState::Standby);
        let duplicate = Election::Unknown("active router not known after a layer changes the group: multiple candidates share the highest priority and primary address".into());
        let vrrp = |m: Member| Member {
            hsrp: false,
            collected: Some(FhrpState::Other),
            ..m
        };
        let old = Member {
            hsrp: false,
            ..member("old", 100, false, "192.0.2.3", FhrpState::Active)
        };
        let all_other = Member {
            collected: Some(FhrpState::Other),
            ..b.clone()
        };
        assert_eq!(elect_partition(&[a.clone(), all_other]), Election::Unknown("active router not known after a layer changes the group: no collected standby router in the group".into()));
        for mut pair in [[a.clone(), b.clone()], [b, a]] {
            assert_eq!(elect_partition(&pair), duplicate);
            let [one, two] = pair.clone().map(vrrp);
            assert_eq!(elect(&[old.clone(), one, two]), duplicate);
            pair.iter_mut().find(|m| m.device == "b").unwrap().ip =
                Some("192.0.2.4".parse().unwrap());
            assert_eq!(elect_partition(&pair), active("b"));
            let [one, two] = pair.map(vrrp);
            assert_eq!(elect(&[old.clone(), one, two]), active("b"));
        }
    }

    fn active(device: &str) -> Election {
        Election::Active {
            device: device.into(),
            interface: "Vlan10".into(),
        }
    }

    #[test]
    fn an_hsrp_router_with_a_higher_priority_takes_the_group_only_with_preempt() {
        let a = member("r1", 100, false, "192.0.2.2", FhrpState::Active);
        let b = member("r2", 200, false, "192.0.2.3", FhrpState::Standby);
        assert_eq!(elect(&[a.clone(), b.clone()]), active("r1"));
        let b = Member { preempt: true, ..b };
        assert_eq!(elect(&[a.clone(), b.clone()]), active("r2"));
        // An equal priority with a higher address and preempt is not known.
        let b = Member { priority: 100, ..b };
        let pair = [a, b];
        assert_eq!(elect(&pair), Election::Unknown("active router not known after a layer changes the group: r2 Vlan10 preempts at the priority 100 of the active router".into()));
        assert_eq!(elect_with(&pair, &BTreeSet::from(["r2"])), active("r1"));
    }

    #[test]
    fn the_hsrp_standby_router_takes_the_group_when_the_active_router_leaves() {
        let a = Member {
            eligible: false,
            ..member("r1", 110, true, "192.0.2.2", FhrpState::Active)
        };
        let b = member("r2", 100, false, "192.0.2.3", FhrpState::Standby);
        assert_eq!(elect(&[a.clone(), b.clone()]), active("r2"));
        // A standby router with a lower priority than in the base is not
        // known, since a router outside the twin can take the group.
        let b = Member { priority: 90, ..b };
        assert!(matches!(elect(&[a, b]), Election::Unknown(_)));
    }

    #[test]
    fn a_lower_priority_of_the_active_router_is_not_known() {
        let a = member("r1", 90, false, "192.0.2.2", FhrpState::Active);
        let b = member("r2", 80, true, "192.0.2.3", FhrpState::Other);
        assert_eq!(elect(&[a.clone(), b.clone()]), Election::Unknown("active router not known after a layer changes the group: r1 Vlan10 has a lower priority, and a router outside the twin can take the group".into()));
        assert_eq!(elect(&[Member { priority: 100, ..a }, b]), active("r1"));
    }

    #[test]
    fn the_vrrp_owner_takes_the_group_and_a_tracked_router_is_not_known() {
        let a = Member {
            hsrp: false,
            ..member("r1", 150, true, "192.0.2.2", FhrpState::Active)
        };
        let owner = Member {
            hsrp: false,
            base_priority: None,
            collected: None,
            ..member("r2", OWNER_PRIORITY, true, "192.0.2.1", FhrpState::Other)
        };
        assert_eq!(elect(&[a.clone(), owner.clone()]), active("r2"));
        // At an equal VRRP priority the backup does not preempt.
        let b = Member {
            hsrp: false,
            ..member("r3", 150, true, "192.0.2.9", FhrpState::Other)
        };
        assert_eq!(elect(&[a.clone(), b]), active("r1"));
        // A non-owner can cross the incumbent's priority as the track changes.
        let contender = Member {
            priority: 160,
            ..owner
        };
        assert_eq!(elect(&[a.clone(), contender.clone()]), active("r2"));
        assert_eq!(
            elect(&[
                a.clone(),
                Member {
                    priority: 140,
                    ..contender.clone()
                }
            ]),
            active("r1")
        );
        let tracked = Member {
            unknown: Some("track 1".into()),
            ..contender
        };
        assert_eq!(
            elect(&[a, tracked]),
            Election::Unknown(
                "active router not known after a layer changes the group: r2 Vlan10: track 1"
                    .into()
            )
        );
    }

    #[test]
    fn a_vrrp_owner_takes_the_group_with_preempt_off() {
        let a = Member {
            hsrp: false,
            ..member("r1", 100, true, "192.0.2.2", FhrpState::Active)
        };
        let b = Member {
            hsrp: false,
            ..member("r2", 254, false, "192.0.2.126", FhrpState::Other)
        };
        assert_eq!(elect(&[a.clone(), b.clone()]), active("r1"));
        assert_eq!(
            elect(&[
                a,
                Member {
                    priority: OWNER_PRIORITY,
                    ..b
                }
            ]),
            active("r2")
        );
    }

    #[test]
    fn a_split_partition_without_the_collected_standby_is_unknown() {
        let listener = member("r2", 100, false, "192.0.2.2", FhrpState::Other);
        assert!(
            matches!(elect_partition(std::slice::from_ref(&listener)), Election::Unknown(why) if why.contains("standby"))
        );
        let standby = Member {
            collected: Some(FhrpState::Standby),
            ..listener
        };
        assert_eq!(elect_partition(&[standby]), active("r2"));
    }

    #[test]
    fn a_vrrp_master_loss_with_a_member_outside_the_twin_is_unknown() {
        let groups: BTreeMap<_,_> = [("r1",1,200),("r2",2,100),("r3",3,150)].into_iter().map(|(name,ip,priority)| {
            let text = format!("interface Vlan10\n ip address 192.0.2.{ip} 255.255.255.0\n vrrp 1 ip 192.0.2.126\n vrrp 1 priority {priority}\n");
            (name.to_string(), device_groups(&read_indented(&text).root))
        }).collect();
        let view = |failed: bool, missing: bool| {
            let mut view = View::build(
                &groups,
                |_, _| {
                    let known = Node::Bridge("switch".into(), 10);
                    Location {
                        possible: known.clone(),
                        known,
                        gap: None,
                        uncertain_path: None,
                        links: Default::default(),
                    }
                },
                |d, _| match d {
                    "r1" => Some(FhrpState::Active),
                    "r3" if missing => None,
                    _ => Some(FhrpState::Other),
                },
                |d, _| failed && d == "r1",
            );
            if missing {
                view.profiles(&BTreeMap::new(), &BTreeSet::from(["r3".to_string()]));
            }
            view
        };
        let elected =
            |missing| view(false, missing).elections(&view(true, missing), &BTreeSet::new());
        assert_eq!(
            elected(false)["r2"].values().next().unwrap().election,
            active("r3")
        );
        let unknown = elected(true);
        assert!(
            matches!(&unknown["r2"].values().next().unwrap().election, Election::Unknown(why) if why.contains("r3"))
        );
        assert!(!unknown.contains_key("r3"));
    }
}
