//! IOS-XR Management Plane Protection. An attachment activates protection
//! for every managed protocol. Each allowance applies to requests arriving
//! on that interface, even when the addressed IP belongs to a loopback.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::{AddrCond, InterfaceId, MatchFields, PortCond, Prefix, RulePredicate, ValueCond};
use rsim_functions::{Rule, RuleAction, policy::IngressRule};

use super::config::Lines;
use super::lower::Port;
use super::profile::{DEFAULT_VRF, MPP_SERVICES, SSH_PORTS};
use crate::coverage::{Reach::Node, State::Handled, Table};
use crate::nxos::{lower::L, names::Names};
use crate::stanza::{Document, Stanza};

#[derive(Clone, Debug)]
struct Grant {
    service: String,
    source: AddrCond,
    unread: bool,
    lines: Vec<Lines>,
}

#[derive(Clone, Debug)]
struct Attachment {
    inband: bool,
    name: String,
    vrfs: BTreeMap<String, Lines>,
    grants: Vec<Grant>,
    lines: Vec<Lines>,
}

/// The configured local admission policy. An empty management-plane
/// stanza does not enable filtering.
#[derive(Clone, Debug, Default)]
pub struct Protection {
    interfaces: Vec<Attachment>,
    parity: Option<Lines>,
    netconf: Option<Lines>,
    ports: BTreeMap<&'static str, (Option<u16>, Lines)>,
}

fn line(s: &Stanza) -> Lines {
    Lines {
        first: s.first_line,
        last: s.first_line,
    }
}

fn service(key: &str) -> Option<String> {
    let name = key.split_whitespace().nth(1)?.to_ascii_uppercase();
    (name == "ALL" || MPP_SERVICES.iter().any(|&(s, _, _)| s == name)).then_some(name)
}

fn peer(key: &str) -> Option<Prefix> {
    let mut words = key.split_whitespace();
    if words.next()? != "address" {
        return None;
    }
    let family = words.next()?;
    let value = words.next()?;
    let prefix = value.parse::<Prefix>().ok()?;
    (words.next().is_none() && family == if prefix.is_ipv4() { "ipv4" } else { "ipv6" })
        .then_some(prefix)
}

pub(super) fn push_entries(t: &mut Table) {
    for selector in [
        "ssh server port ..",
        "ssh server netconf port ..",
        "ssh server netconf",
    ] {
        t.push_levels(&[selector], Handled, Node);
    }
    t.push_levels(&["netconf-yang agent", "ssh"], Handled, Node);
    let head = ["control-plane", "management-plane"];
    t.push_levels(&head, Handled, Node);
    for band in ["inband", "out-of-band"] {
        let path = [head[0], head[1], band];
        t.push_levels(&path, Handled, Node);
        t.push_levels(&[head[0], head[1], band, "vrf *"], Handled, Node);
        let port = [head[0], head[1], band, "interface *"];
        t.push_levels(&port, Handled, Node);
        for allow in ["allow *", "allow * peer"] {
            t.push_checked(
                &[head[0], head[1], band, port[3], allow],
                Handled,
                Node,
                |s| service(s).is_some(),
            );
        }
        t.push_checked(
            &[
                head[0],
                head[1],
                band,
                port[3],
                "allow * peer",
                "address * *",
            ],
            Handled,
            Node,
            |s| peer(s).is_some(),
        );
    }
    for parity in ["enable-inband-behaviour", "enable-inband-behavior"] {
        t.push_levels(&[head[0], head[1], "out-of-band", parity], Handled, Node);
    }
}

fn grants(i: &Stanza, read: &mut BTreeSet<u32>) -> Vec<Grant> {
    let mut out = Vec::new();
    for a in i.children() {
        let words: Vec<_> = a.key.split_whitespace().collect();
        if words.first() != Some(&"allow") {
            continue;
        }
        read.insert(a.first_line);
        let name = service(&a.key);
        let base = Grant {
            service: name.clone().unwrap_or_else(|| "ALL".into()),
            source: AddrCond::Any,
            unread: name.is_none(),
            lines: vec![line(a)],
        };
        if let ["allow", _, "peer"] = words.as_slice()
            && !a.children().is_empty()
        {
            for source in a.children() {
                read.insert(source.first_line);
                let mut grant = base.clone();
                grant.lines.push(line(source));
                if let Some(prefix) = peer(&source.key) {
                    grant.source = AddrCond::In(vec![prefix]);
                } else {
                    grant.unread = true;
                    // A broken IPv4 peer cannot authorize an IPv6 source.
                    grant.source = match source.key.split_whitespace().nth(1) {
                        Some("ipv4") => AddrCond::prefixes(&["0.0.0.0/0"]),
                        Some("ipv6") => AddrCond::prefixes(&["::/0"]),
                        _ => AddrCond::Any,
                    };
                }
                out.push(grant);
            }
        } else {
            let mut grant = base;
            grant.unread |= words.len() != 2 || !a.children().is_empty();
            out.push(grant);
        }
    }
    out
}

impl Protection {
    fn band(&mut self, head: &Stanza, band: &Stanza, read: &mut BTreeSet<u32>) {
        let inband = band.key == "inband";
        if !inband && band.key != "out-of-band" {
            return;
        }
        read.insert(band.first_line);
        let mut vrfs = BTreeMap::new();
        for child in band.children() {
            if let Some(vrf) = child.key.strip_prefix("vrf ") {
                vrfs.insert(vrf.to_string(), line(child));
                read.insert(child.first_line);
            } else if !inband
                && matches!(
                    child.key.as_str(),
                    "enable-inband-behaviour" | "enable-inband-behavior"
                )
            {
                self.parity = Some(line(child));
                read.insert(child.first_line);
            }
        }
        for i in band.children() {
            let Some(name) = i.key.strip_prefix("interface ") else {
                continue;
            };
            read.insert(i.first_line);
            self.interfaces.push(Attachment {
                inband,
                name: name.to_string(),
                vrfs: vrfs.clone(),
                grants: grants(i, read),
                lines: vec![line(head), line(band), line(i)],
            });
        }
    }
}

pub(super) fn read(doc: &Document, read: &mut BTreeSet<u32>) -> Protection {
    let mut policy = Protection::default();
    for root in doc.root.children() {
        if root.key == "control-plane" {
            for head in root
                .children()
                .iter()
                .filter(|h| h.key == "management-plane")
            {
                read.insert(head.first_line);
                for band in head.children() {
                    policy.band(head, band, read);
                }
            }
        } else if root.key == "netconf-yang agent" {
            for child in root.children().iter().filter(|c| c.key == "ssh") {
                read.insert(child.first_line);
                policy.netconf = Some(line(child));
            }
        } else if let Some(server) = root.key.strip_prefix("ssh server ") {
            let listener = match server.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["port", p] => Some((
                    "SSH",
                    p.parse().ok().filter(|port| SSH_PORTS.contains(port)),
                )),
                ["netconf", "port", p] => {
                    Some(("NETCONF", p.parse::<u16>().ok().filter(|&port| port != 0)))
                }
                ["port", ..] => Some(("SSH", None)),
                ["netconf", "port", ..] => Some(("NETCONF", None)),
                ["netconf"] => {
                    read.insert(root.first_line);
                    policy.netconf = Some(line(root));
                    None
                }
                _ => None,
            };
            if let Some((name, port)) = listener {
                if port.is_some() {
                    read.insert(root.first_line);
                }
                policy.ports.insert(name, (port, line(root)));
            }
        }
    }
    policy
}

fn management_ethernet(p: &Port) -> bool {
    p.i.name.to_ascii_lowercase().starts_with("mgmteth")
}

impl Attachment {
    fn ingress(&self, active: &[Port], names: &Names) -> BTreeSet<InterfaceId> {
        let name = names.resolve(&self.name);
        active
            .iter()
            .filter(|port| {
                if self.inband && management_ethernet(port) {
                    return false;
                }
                // IOS XR ASR 9000 7.11.x, MPP restrictions. The inband
                // interface all selector spans VRFs.
                if self.inband && self.name == "all" {
                    return true;
                }
                (self.name == "all" || name == port.i.name)
                    && if self.vrfs.is_empty() {
                        port.vrf() == DEFAULT_VRF
                    } else {
                        self.vrfs.contains_key(port.vrf())
                    }
            })
            .map(|port| InterfaceId::new(&port.i.name))
            .collect()
    }
}

impl Protection {
    pub(super) fn rules(&self, l: &L, active: &[Port], names: &Names) -> Vec<IngressRule> {
        if self.interfaces.is_empty() {
            return Vec::new();
        }
        let mut permits = Vec::new();
        let mut gaps = Vec::new();
        let mut denies = Vec::new();
        let mut unknown_ports = Vec::new();
        let mgmt: BTreeSet<_> = active
            .iter()
            .filter(|p| management_ethernet(p))
            .map(|p| InterfaceId::new(&p.i.name))
            .collect();
        let scopes: Vec<_> = self
            .interfaces
            .iter()
            .map(|i| (i, i.ingress(active, names)))
            .collect();
        for &(name, protocol, default) in MPP_SERVICES {
            let custom = self.ports.get(name);
            let mut evidence = Vec::new();
            if let Some(&(_, lines)) = custom {
                evidence.push(l.span(lines));
            } else if name == "NETCONF" {
                // Older profiles lack this selector. Require a configured
                // listener or a concrete protocol reference.
                if let Some(lines) = self.netconf {
                    evidence.push(l.span(lines));
                } else if !self
                    .interfaces
                    .iter()
                    .flat_map(|i| &i.grants)
                    .any(|g| g.service == name)
                {
                    continue;
                }
            }
            // An unread override does not establish a default. Only its
            // feasible listener ports can remain undecidable, after all
            // other definite grants and restrictions have been applied.
            let port = custom.map_or(Some(default), |&(p, _)| p);
            let dst_port = match port {
                Some(port) => PortCond::one(port),
                None if name == "SSH" => PortCond::In(vec![(*SSH_PORTS.start(), *SSH_PORTS.end())]),
                None => PortCond::In(vec![(1, u16::MAX)]),
            };
            let mut possible = Vec::new();
            let predicate = |src_ip| {
                RulePredicate::exact(MatchFields {
                    src_ip,
                    protocol: ValueCond::one(protocol),
                    dst_port: dst_port.clone(),
                    ..MatchFields::any()
                })
            };
            let mut sources = evidence.clone();
            for (i, scope) in &scopes {
                let mut binding = evidence.clone();
                binding.extend(
                    i.lines
                        .iter()
                        .chain(i.vrfs.values())
                        .copied()
                        .map(|s| l.span(s)),
                );
                sources.extend(binding.iter().cloned());
                for grant in i
                    .grants
                    .iter()
                    .filter(|g| g.service == "ALL" || g.service == name)
                {
                    let mut spans = binding.clone();
                    spans.extend(grant.lines.iter().map(|&s| l.span(s)));
                    sources.extend(grant.lines.iter().map(|&s| l.span(s)));
                    if scope.is_empty() {
                        continue;
                    }
                    let mut rule = if grant.unread {
                        Rule::unhandled_within(
                            format!("MPP {name} unread grant or peer"),
                            predicate(grant.source.clone()),
                            spans[0].clone(),
                        )
                    } else {
                        Rule::new(
                            format!("MPP {name} allow"),
                            predicate(grant.source.clone()),
                            RuleAction::Permit,
                        )
                    };
                    rule.spans = spans;
                    let group = if grant.unread {
                        &mut gaps
                    } else if port.is_none() {
                        &mut possible
                    } else {
                        &mut permits
                    };
                    group.push((Some(scope.clone()), rule));
                }
            }
            if let Some(parity) = self.parity {
                sources.push(l.span(parity));
            } else if !mgmt.is_empty() {
                let mut rule = Rule::new(
                    format!("MPP {name} management Ethernet default"),
                    predicate(AddrCond::Any),
                    RuleAction::Permit,
                );
                rule.spans = sources.clone();
                let group = if port.is_some() {
                    &mut permits
                } else {
                    &mut possible
                };
                group.push((Some(mgmt.clone()), rule));
            }
            sources.sort();
            sources.dedup();
            if port.is_none() {
                let mut rule = Rule::unhandled_within(
                    format!("MPP {name} unread listener port"),
                    predicate(AddrCond::Any),
                    sources[0].clone(),
                );
                rule.spans = sources;
                unknown_ports.extend(possible);
                unknown_ports.push((None, rule));
            } else {
                let mut rule = Rule::new(
                    format!("MPP {name} default deny"),
                    predicate(AddrCond::Any),
                    RuleAction::Deny,
                );
                rule.spans = sources;
                denies.push((None, rule));
            }
        }
        // Grants are a union. A damaged grant cannot overturn an
        // independently proven permit. Only protected requests fall through
        // to the denies. The ACL default permits other local IP traffic.
        permits.extend(gaps);
        permits.extend(denies);
        permits.extend(unknown_ports);
        permits
    }
}
