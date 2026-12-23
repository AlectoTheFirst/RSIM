//! Look up BFD activation for a single BGP peer or OSPF interface.
use std::collections::BTreeSet;

use crate::session_check::BfdScope;
use crate::stanza::Stanza;

fn setting(words: &[&str]) -> Option<bool> {
    match words {
        ["no", "bfd", ..] | ["bfd", .., "disable"] => Some(false),
        ["bfd"] | ["bfd", "fast-detect"] | ["fall-over", "bfd", ..] => Some(true),
        _ => None,
    }
}

/// Follow only references of this peer. A local disable overrides inheritance.
fn bgp(
    root: &Stanza,
    group: &str,
    name: &str,
    seen: &mut BTreeSet<(String, String)>,
) -> Option<bool> {
    let key = (group.to_string(), name.to_string());
    if !seen.insert(key) {
        return None;
    }
    let mut parents = Vec::new();
    for c in root.children() {
        let w: Vec<_> = c.key.split_whitespace().collect();
        let body = match w.as_slice() {
            ["neighbor", peer, tail @ ..]
                if group == "neighbor" && *peer == name && !tail.is_empty() =>
            {
                if let Some(value) = setting(tail) {
                    return Some(value);
                }
                match tail {
                    ["peer-group", g] => parents.push(("neighbor", *g)),
                    ["inherit", "peer-session", g] => parents.push(("peer-session", *g)),
                    _ => {}
                }
                continue;
            }
            ["template", kind, g] | [kind, g] if *kind == group && *g == name => c,
            [kind] if *kind == group => {
                let Some(child) = c.get(name) else { continue };
                child
            }
            _ => continue,
        };
        for l in body.children() {
            let w: Vec<_> = l.key.split_whitespace().collect();
            if let Some(value) = setting(&w) {
                return Some(value);
            }
            match w.as_slice() {
                ["inherit", kind @ ("peer" | "peer-session"), g]
                | ["use", kind @ ("neighbor-group" | "session-group"), g] => {
                    parents.push((*kind, *g))
                }
                ["peer-group"] => {
                    if let Some(g) = l.text() {
                        parents.push(("peer-group", g));
                    }
                }
                _ => {}
            }
        }
    }
    parents.into_iter().find_map(|(g, n)| bgp(root, g, n, seen))
}

fn ospf_interface(s: &Stanza, name: &str) -> Option<bool> {
    if s.key
        .strip_prefix("interface ")
        .unwrap_or(&s.key)
        .eq_ignore_ascii_case(name)
    {
        return s.children().iter().find_map(|line| {
            let words: Vec<_> = line.key.split_whitespace().collect();
            setting(&words)
        });
    }
    s.children().iter().find_map(|c| ospf_interface(c, name))
}

fn ospf(root: &Stanza, name: &str, ipv4: bool) -> bool {
    let mut instance = None;
    for port in root.children().iter().filter(|s| {
        s.key
            .strip_prefix("interface ")
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
    }) {
        for line in port.children() {
            let words: Vec<_> = line.key.split_whitespace().collect();
            match words.as_slice() {
                ["ip", "router", "ospf", id, ..] if ipv4 => instance = Some(*id),
                ["ipv6", "router", "ospfv3", id, ..] if !ipv4 => instance = Some(*id),
                ["ip", "ospf", tail @ ..] if ipv4 => {
                    if let Some(v) = setting(tail) {
                        return v;
                    }
                }
                ["ipv6", "ospf", tail @ ..] | ["ospfv3", tail @ ..] if !ipv4 => {
                    if let Some(v) = setting(tail) {
                        return v;
                    }
                }
                _ => {}
            }
        }
    }
    let family = if ipv4 { "ipv4" } else { "ipv6" };
    for c in root.children() {
        let words: Vec<_> = c.key.split_whitespace().collect();
        match words.as_slice() {
            ["router", "ospf", ..] if ipv4 => {}
            ["router", "ospfv3", ..] | ["ipv6", "router", "ospf", ..] if !ipv4 => {}
            ["protocols"] => {
                if let Some(proc) = c.get(if ipv4 { "ospf" } else { "ospfv3" })
                    && let Some(v) = ospf_interface(proc, name)
                {
                    return v;
                }
                continue;
            }
            _ => continue,
        }
        if let Some(v) = ospf_interface(c, name) {
            return v;
        }
        if instance.is_some_and(|tag| words.last() != Some(&tag)) {
            continue;
        }
        if c.get("bfd all-interfaces").is_some()
            || (instance.is_some()
                && (c.get("bfd").is_some() || c.get(&format!("bfd {family}")).is_some()))
        {
            return true;
        }
    }
    false
}

pub(super) fn stanza_has_bfd(root: &Stanza, scope: &BfdScope) -> bool {
    match scope {
        BfdScope::BgpNeighbor(addr) => {
            let name = addr.to_string();
            root.children().iter().any(|c| {
                let process = if c.key.starts_with("router bgp ") || c.key == "router bgp" {
                    c
                } else if c.key == "protocols" {
                    let Some(b) = c.get("bgp") else { return false };
                    b
                } else {
                    return false;
                };
                std::iter::once(process)
                    .chain(
                        process
                            .children()
                            .iter()
                            .filter(|s| s.key.starts_with("vrf ")),
                    )
                    .any(|s| bgp(s, "neighbor", &name, &mut BTreeSet::new()).unwrap_or(false))
            })
        }
        BfdScope::OspfInterface { name, ipv4 } => ospf(root, name, *ipv4),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::read_indented;

    #[test]
    fn nxos_process_bfd_only_applies_to_its_interfaces_and_family() {
        let config = "interface Ethernet1/1\n  ip router ospf 1 area 0\ninterface Ethernet1/2\n  ip router ospf 2 area 0\nrouter ospf 1\n  bfd ipv4\nrouter ospf 2\n";
        let has = |name: &str, ipv4| {
            stanza_has_bfd(
                &read_indented(config).root,
                &BfdScope::OspfInterface {
                    name: name.to_string(),
                    ipv4,
                },
            )
        };
        assert!(has("Ethernet1/1", true));
        assert!(!has("Ethernet1/2", true));
        assert!(!has("Ethernet1/1", false));
    }

    #[test]
    fn bfd_uses_the_named_peer_template_and_honours_a_local_disable() {
        let root = read_indented(
            "router bgp 64500\n  template peer-session ISP\n    bfd\n  neighbor 192.0.2.1\n    inherit peer-session ISP\n  neighbor 192.0.2.2\n    inherit peer-session ISP\n    no bfd\n  neighbor 192.0.2.3\n    description bfd\n",
        );
        let has =
            |ip: &str| stanza_has_bfd(&root.root, &BfdScope::BgpNeighbor(ip.parse().unwrap()));
        assert!(has("192.0.2.1"));
        assert!(!has("192.0.2.2"));
        assert!(!has("192.0.2.3"));
    }
}
