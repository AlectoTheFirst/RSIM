//! The coverage of a cluster: the classification of the keys of each
//! section, and the reason why a guest port is not lowered.

use crate::coverage::{Coverage, Reach, State, Table, classify as classify_doc};
use crate::pve::profile;
use crate::pve::read::{Cluster, Guest, Nic, Node};
use crate::velocloud::json::Parsed;

use Reach::{Node as N, Subtree as S};
use State::{Handled as H, Irrelevant as I};

/// The interface types that the lowering handles.
pub const HANDLED_TYPES: &[&str] = &["bridge", "bond", "eth", "vlan"];

fn is_net(key: &str) -> bool {
    key.strip_prefix("net")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn table(section: &str) -> Table {
    let mut t = Table::new(&[]);
    let rows = |t: &mut Table, base: &[&str], keys: &[(&str, State)]| {
        for (k, s) in keys {
            let mut l: Vec<String> = base.iter().map(|b| (*b).to_string()).collect();
            l.push((*k).to_string());
            let levels: Vec<&str> = l.iter().map(String::as_str).collect();
            t.push_levels(&levels, *s, S);
        }
    };
    match section {
        "version" => {
            t.push("*", I, S);
            t.push("version", H, S);
        }
        "cluster_status" => {
            t.push("*", H, N);
            t.push("*/*", I, S);
            rows(&mut t, &["*"], &[("type", H), ("name", H)]);
        }
        "resources" => {
            t.push("*", H, N);
            t.push("*/*", I, S);
            rows(
                &mut t,
                &["*"],
                &[
                    ("type", H),
                    ("vmid", H),
                    ("node", H),
                    ("name", H),
                    ("status", H),
                    ("template", H),
                ],
            );
        }
        "network" => {
            t.push("*", H, N);
            t.push("*/gap", H, S);
            t.push("*/*", H, N);
            rows(
                &mut t,
                &["*", "*"],
                &[
                    ("iface", H),
                    ("type", H),
                    ("bridge_ports", H),
                    ("bridge_vlan_aware", H),
                    ("bridge_vids", H),
                    ("slaves", H),
                    ("cidr", H),
                    ("cidr6", H),
                    ("mtu", H),
                    ("vlan-id", H),
                    ("vlan-raw-device", H),
                    ("address", I),
                    ("address6", I),
                    ("netmask", I),
                    ("netmask6", I),
                    ("gateway", I),
                    ("gateway6", I),
                    ("active", I),
                    ("autostart", I),
                    ("altnames", I),
                    ("families", I),
                    ("method", I),
                    ("method6", I),
                    ("priority", I),
                    ("exists", I),
                    ("bridge_stp", I),
                    ("bridge_fd", I),
                    ("bond_mode", I),
                    ("bond-primary", I),
                    ("bond_xmit_hash_policy", I),
                    ("comments", I),
                ],
            );
        }
        "guest_config" => {
            t.push("*", H, N);
            t.push("*/gap", H, S);
            t.push("*/type", H, S);
            t.push("*/node", H, S);
            t.push("*/config", H, N);
            rows(
                &mut t,
                &["*", "config"],
                &[
                    ("gap", H),
                    ("name", H),
                    ("hostname", H),
                    ("template", H),
                    ("agent", I),
                    ("tags", I),
                ],
            );
            t.push_checked(&["*", "config", "*"], H, S, is_net);
            t.push_checked(&["*", "config", "*"], H, S, |k| k.starts_with("ipconfig"));
        }
        "guest_interfaces" => {
            t.push("*", H, N);
            t.push("*/gap", H, S);
            t.push("*/*", H, N);
            t.push("*/*/*", I, S);
            rows(
                &mut t,
                &["*", "*"],
                &[
                    ("name", H),
                    ("hardware-address", H),
                    ("hwaddr", H),
                    ("ip-addresses", H),
                ],
            );
        }
        "firewall" => {
            t.push("cluster", H, N);
            t.push("cluster/gap", H, S);
            t.push("cluster/options", H, N);
            t.push("cluster/options/gap", H, S);
            t.push("cluster/options/enable", H, S);
            t.push("cluster/options/digest", I, S);
            t.push("nodes", H, N);
            t.push("nodes/*", H, N);
            t.push("nodes/*/gap", H, S);
            t.push("nodes/*/options", H, N);
            t.push("nodes/*/options/gap", H, S);
            t.push("nodes/*/options/nftables", H, S);
            t.push("nodes/*/options/digest", I, S);
            t.push("guests", H, N);
            t.push("guests/*", H, N);
            t.push("guests/*/gap", H, S);
            t.push("guests/*/options", H, N);
            t.push("guests/*/options/gap", H, S);
            t.push("guests/*/options/enable", H, S);
            t.push("guests/*/options/digest", I, S);
        }
        "sdn" => {
            t.push("vnets", H, N);
            t.push("vnets/gap", H, S);
            t.push("vnets/*", H, N);
            t.push("vnets/*/vnet", H, S);
            t.push("vnets/*/digest", I, S);
            t.push("zones", H, N);
            t.push("controllers", H, N);
            t.push("subnets", H, N);
        }
        _ => {}
    }
    t
}

/// The coverage of the sections of a cluster.
pub fn classify(p: &Parsed) -> Coverage {
    let mut cov = Coverage::default();
    for (name, section) in &p.sections {
        let c = classify_doc(&section.doc, &table(name));
        for (s, n) in c.lines {
            *cov.lines.entry(s).or_default() += n;
        }
        for (path, (n, lines)) in c.unhandled {
            let e = cov.unhandled.entry(format!("{name}/{path}")).or_default();
            e.0 += n;
            e.1 += lines;
        }
    }
    cov
}

/// The reason why the port of a guest NIC is not lowered, or none for a
/// handled port. A port is not lowered when the network of its node is a
/// gap, when its bridge is not a Linux bridge of the node or is an SDN
/// VNet, when it has a key that the lowering does not handle, or when a
/// firewall can act on it or its firewall read is a gap.
pub fn port_reason(c: &Cluster, node: &Node, g: &Guest, nic: &Nic) -> Option<String> {
    let net = format!("net{}", nic.index);
    if let Err(e) = &node.interfaces {
        return Some(format!("network of node {} not collected: {e}", node.name));
    }
    let Some(bridge) = nic.bridge.as_deref() else {
        return Some(format!("{net} of guest {} has no bridge", g.vmid));
    };
    match &c.vnets {
        Ok(v) if v.contains(bridge) => {
            return Some(format!("SDN VNet {bridge} not lowered"));
        }
        _ => {}
    }
    let Some(b) = node.iface(bridge) else {
        return Some(format!(
            "bridge {bridge} not in the network of node {}",
            node.name
        ));
    };
    if b.kind != "bridge" {
        return Some(format!("bridge {bridge} of type {} not lowered", b.kind));
    }
    if let Some(p) = b
        .ports
        .iter()
        .filter_map(|p| node.iface(p))
        .find(|p| !HANDLED_TYPES.contains(&p.kind.as_str()))
    {
        return Some(format!("port {} of type {} not lowered", p.name, p.kind));
    }
    if let Some(k) = nic.unhandled.first() {
        return Some(format!("{k} on {net} of guest {} not lowered", g.vmid));
    }
    if !b.vlan_aware && !nic.trunks.is_empty() {
        return Some(format!(
            "trunks on {net} of guest {} on bridge {bridge} that is not VLAN-aware not lowered",
            g.vmid
        ));
    }
    let datacenter = match &c.firewall.cluster {
        Ok(e) => Ok(e.as_ref().map_or(profile::DATACENTER_FIREWALL, |x| x.0)),
        Err(e) => Err(format!("datacenter firewall not collected: {e}")),
    };
    if matches!(datacenter, Ok(false)) {
        return None;
    }
    match c.firewall.nftables.get(&node.name) {
        Some(Ok(true)) => match &datacenter {
            Ok(true) => {
                return Some(format!(
                    "nftables firewall of node {} not lowered",
                    node.name
                ));
            }
            Ok(false) => {}
            Err(e) => return Some(e.clone()),
        },
        Some(Ok(false)) => {}
        Some(Err(e)) => {
            return Some(format!("firewall of node {} not collected: {e}", node.name));
        }
        None => return Some(format!("firewall of node {} not collected", node.name)),
    }
    if nic.firewall {
        match c.firewall.guests.get(&g.vmid) {
            Some(Ok(e)) => {
                let guest = e.as_ref().map_or(profile::GUEST_FIREWALL, |x| x.0);
                match &datacenter {
                    Ok(true) if guest => {
                        return Some(format!("firewall of guest {} not lowered", g.vmid));
                    }
                    Ok(_) => {}
                    Err(e) => return Some(e.clone()),
                }
            }
            Some(Err(e)) => {
                return Some(format!("firewall of guest {} not collected: {e}", g.vmid));
            }
            None => return Some(format!("firewall of guest {} not collected", g.vmid)),
        }
    }
    None
}
