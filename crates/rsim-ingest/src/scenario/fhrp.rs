//! The HSRP and VRRP groups whose active router the layers of a scenario
//! can change, by their virtual addresses, and the election of the active
//! router of such a group. The stanza forms are those of NX-OS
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

impl ConfigGroup {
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
            Some(ConfigGroup {
                interface: interface_of(&g.path)?,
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
        if hit {
            out.extend(g.vips);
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
/// priority `floor` and a higher address than `at`: no source gives the
/// HSRP preemption at an equal priority.
fn takers<'a>(
    members: &'a [Member],
    skip: &[&Member],
    floor: u32,
    at: Option<Ipv4Addr>,
) -> Result<Vec<&'a Member>, String> {
    let mut out = Vec::new();
    for m in members
        .iter()
        .filter(|m| m.eligible && m.preempt && !skip.iter().any(|s| s.is(m)))
    {
        if m.priority > floor {
            out.push(m);
        } else if m.hsrp && m.priority == floor && (m.ip.is_none() || m.ip > at) {
            return Err(format!(
                "{} {} preempts at the priority {floor} of the active router",
                m.device, m.interface
            ));
        }
    }
    Ok(out)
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
            Ok(tops.iter().copied().max_by_key(|m| m.ip))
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
///   virtual address takes it. With no owner, the next master is not known.
pub fn elect(members: &[Member]) -> Election {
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
    let takers = match takers(members, &[a, holder], holder.priority, holder.ip) {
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
    let unknown = |why: String| Election::Unknown(not_known(&why));
    if let Some(m) = members.iter().find(|m| m.unknown.is_some()) {
        let why = m.unknown.clone().unwrap_or_default();
        return unknown(format!("{} {}: {why}", m.device, m.interface));
    }
    let eligible: Vec<&Member> = members.iter().filter(|m| m.eligible).collect();
    if eligible.is_empty() {
        return unknown("no eligible router in the partition".into());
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
        return elect(members);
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
            let best = tops.iter().copied().max_by_key(|m| m.ip).unwrap();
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

/// The election ([`elect`]) of each IPv4 virtual address of `changed` from
/// the groups of the twin with the address: the groups of the base config
/// `base` of each device with a source layer, the groups `after` of each
/// device after the layers, the base groups of each other device that is
/// not in `added`, the collected state `collected` of a device and a key
/// of [`crate::links::Summary::fhrp_states`], and `down` for a device and
/// an interface that is down or of a device that is off.
pub fn elect_all(
    changed: &BTreeSet<IpAddr>,
    base: &BTreeMap<String, DeviceGroups>,
    after: &BTreeMap<String, DeviceGroups>,
    added: &BTreeSet<String>,
    collected: impl Fn(&str, &(String, String, u32)) -> Option<FhrpState>,
    down: impl Fn(&str, &str) -> bool,
) -> BTreeMap<IpAddr, Election> {
    let devices: BTreeSet<&String> = base.keys().chain(after.keys()).collect();
    let mut out = BTreeMap::new();
    for vip in changed.iter().filter(|v| v.is_ipv4()) {
        let with = |list: Option<&DeviceGroups>| -> DeviceGroups {
            list.into_iter()
                .flatten()
                .filter(|(g, _)| g.vips.contains(vip))
                .cloned()
                .collect()
        };
        let mut members = Vec::new();
        for d in &devices {
            let now = with(after.get(*d));
            let was = match base.get(*d) {
                Some(b) => with(Some(b)),
                None if added.contains(*d) => Vec::new(),
                None => now.clone(),
            };
            let ifaces: BTreeSet<&str> = now
                .iter()
                .chain(&was)
                .map(|(g, _)| g.interface.as_str())
                .collect();
            for i in ifaces {
                let a = now.iter().find(|(g, _)| g.interface == i);
                let b = was.iter().find(|(g, _)| g.interface == i);
                let Some((g, _)) = a.or(b) else {
                    continue;
                };
                let unknown = [a, b].into_iter().flatten().find_map(|(g, _)| {
                    if g.tracked {
                        Some("a track line".to_string())
                    } else if !g.unread.is_empty() {
                        Some(format!("lines {} not read", g.unread.join(", ")))
                    } else {
                        None
                    }
                });
                let what = if g.hsrp { "HSRP" } else { "VRRP" };
                members.push(Member {
                    device: (*d).clone(),
                    interface: i.to_string(),
                    hsrp: g.hsrp,
                    priority: a.map_or(0, |(g, ip)| g.priority_on(*ip)),
                    preempt: a.is_some_and(|(g, _)| g.preempts()),
                    ip: a.and_then(|x| x.1).or(b.and_then(|x| x.1)),
                    eligible: a.is_some_and(|(g, _)| !g.shutdown) && !down(d.as_str(), i),
                    base_priority: b.map(|(g, ip)| g.priority_on(*ip)),
                    collected: b.and_then(|(g, _)| {
                        collected(d.as_str(), &(i.to_string(), what.to_string(), g.group))
                    }),
                    unknown,
                });
            }
        }
        out.insert(*vip, elect(&members));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::read_indented;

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
        assert!(matches!(elect(&[a, b]), Election::Unknown(_)));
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
        assert!(matches!(elect(&[a, b]), Election::Unknown(_)));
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
        let tracked = Member {
            unknown: Some("track 1".into()),
            ..owner
        };
        assert!(matches!(elect(&[a, tracked]), Election::Unknown(_)));
    }
}
