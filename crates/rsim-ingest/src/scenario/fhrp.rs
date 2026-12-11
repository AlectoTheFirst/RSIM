//! The HSRP and VRRP groups whose active router the layers of a scenario
//! can change, by their virtual addresses. The stanza forms are those of
//! NX-OS (`interface X/hsrp N/ip A`), IOS-XE (`interface X/standby N ip A`)
//! and IOS-XR (`router hsrp/interface X/address-family ipv4/hsrp N/address
//! A`).

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::stanza::Stanza;

/// The reason of a group whose virtual address is in the set of the
/// scenario.
pub const CHANGED: &str = "active router not known after a layer changes the group";

/// A group of a config.
#[derive(Debug, PartialEq, Eq)]
struct Group {
    /// The keys of the stanzas above the group.
    path: Vec<String>,
    /// The first 2 words of the group key, such as `hsrp 10` or `standby 10`.
    id: [String; 2],
    vips: Vec<IpAddr>,
    /// True if a line of the group has the word `track`.
    tracked: bool,
}

fn words(key: &str) -> Vec<&str> {
    key.split_whitespace().collect()
}

/// The kind word and the number of a group key.
fn group_id(key: &str) -> Option<[String; 2]> {
    match words(key).as_slice() {
        [kind @ ("hsrp" | "vrrp" | "standby"), n, ..] if n.parse::<u32>().is_ok() => {
            Some([(*kind).to_string(), (*n).to_string()])
        }
        _ => None,
    }
}

/// The virtual address of a group line: `ip A` or `address A`, after the
/// kind word and the number on a line of IOS-XE.
fn vip(w: &[&str]) -> Option<IpAddr> {
    match w {
        ["ip" | "address", a, ..] => a.parse().ok(),
        _ => None,
    }
}

fn walk(s: &Stanza, path: &mut Vec<String>, out: &mut Vec<Group>) {
    for c in s.children() {
        if let Some(id) = group_id(&c.key) {
            let w = words(&c.key);
            let at = out
                .iter()
                .position(|g| g.path == *path && g.id == id)
                .unwrap_or_else(|| {
                    out.push(Group {
                        path: path.clone(),
                        id,
                        vips: Vec::new(),
                        tracked: false,
                    });
                    out.len() - 1
                });
            let g = &mut out[at];
            g.vips.extend(vip(&w[2..]));
            g.tracked |= w.contains(&"track");
            for gc in c.children() {
                let gw = words(&gc.key);
                g.vips.extend(vip(&gw));
                g.tracked |= gw.first() == Some(&"track");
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
                && group_id(&leaf[n]).as_ref() == Some(&g.id))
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
}
