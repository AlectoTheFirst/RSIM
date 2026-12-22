use super::topology::{Network, Node};
use super::{FhrpState, Participant, Peers, Router};
use rsim_core::{Mac, Prefix, PrefixTable, SourceSpan};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

/// ARP alone cannot distinguish a direct neighbour from a proxy. The
/// address must also appear in the MAC table on a forwarding port.
type Learned = Option<(Mac, Vec<SourceSpan>)>;

#[derive(Default)]
pub(super) struct Observations {
    indexed: BTreeSet<String>,
    learned: BTreeMap<(String, u16, Ipv4Addr), Learned>,
}

impl Observations {
    fn index(&mut self, net: &Network<'_>, d: &str) {
        if self.indexed.contains(d) {
            return;
        }
        self.indexed.insert(d.to_owned());
        let Some(s) = net.summaries.get(d) else {
            return;
        };
        for (v, ip, mac, span) in &s.arp {
            let (Some(v), IpAddr::V4(ip)) = (v, ip) else {
                continue;
            };
            let key = (d.to_owned(), *v, *ip);
            let learned = s.macs.get(&(*v, *mac)).and_then(|(port, source)| {
                let pv = s
                    .ports
                    .get(port)?
                    .as_ref()
                    .or_else(|| s.translated_ports.get(port).map(|p| &p.local))?;
                if pv.native != Some(*v) && !pv.tagged.contains(v) {
                    return None;
                }
                if net.forwarding(d, port, &Node::Bridge(d.into(), *v), true) != Some(true) {
                    return None;
                }
                Some((*mac, vec![span.clone(), source.clone()]))
            });
            self.learned
                .entry(key)
                .and_modify(|previous| match (previous.as_mut(), &learned) {
                    (Some((a, evidence)), Some((b, more))) if a == b => {
                        evidence.extend_from_slice(more)
                    }
                    _ => *previous = None,
                })
                .or_insert(learned);
        }
    }

    /// The physical address of the SVI. A virtual MAC is deliberately
    /// absent from this index, even on a VRRP address owner.
    fn own<'a>(
        net: &'a Network<'_>,
        id: &Router,
        p: &Participant,
    ) -> Option<&'a rsim_functions::HostMac> {
        let v = crate::nxos::layer2::svi_vlan(&id.1)?;
        let info = net.summaries.get(&id.0)?.vlans.get(&v)?;
        let ip = IpAddr::V4(p.ip?);
        if p.group.vips.contains(&ip) {
            return None;
        }
        info.hosts.get(&Prefix::host(ip))
    }

    fn learned(&self, id: &Router, ip: Ipv4Addr) -> Option<&(Mac, Vec<SourceSpan>)> {
        let v = crate::nxos::layer2::svi_vlan(&id.1)?;
        self.learned.get(&(id.0.clone(), v, ip))?.as_ref()
    }

    /// Observations establish election membership only. They never add
    /// a cable, a forwarding path or a missing router to the estate.
    pub(super) fn corroborate(&mut self, net: &Network<'_>, peers: &mut Peers, hsrp: bool) {
        if peers.len() < 2
            || !peers
                .values()
                .any(|p| p.location.gap.is_some() || p.location.known != p.location.possible)
        {
            return;
        }
        let mut owners = BTreeMap::new();
        let mut physical = BTreeMap::new();
        let mut sizes = BTreeMap::new();
        for (id, p) in peers.iter() {
            *sizes.entry(&p.location.known).or_insert(0usize) += 1;
            if let Some(ip) = p.ip {
                owners
                    .entry(ip)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(id));
                if let Some(mac) = Self::own(net, id, p) {
                    physical
                        .entry((ip, mac.mac))
                        .and_modify(|v| *v = None)
                        .or_insert(Some(id));
                }
            }
        }
        let mut matches = Vec::new();
        for (id, p) in peers.iter() {
            if !p.eligible || p.topology_edit || sizes[&p.location.known] != 1 {
                continue;
            }
            if !matches!(
                (&p.state, hsrp),
                (Some(FhrpState::Standby), true) | (Some(FhrpState::Other), false)
            ) {
                continue;
            }
            let Some(primary) = p.ip else { continue };
            let mut proof = Vec::new();
            let reported = p
                .report
                .filter(|ip| *ip != primary && !ip.is_unspecified())
                .and_then(|remote| owners.get(&remote).copied().flatten())
                .filter(|active| {
                    !hsrp
                        || (owners.get(&primary) == Some(&Some(id))
                            && peers[*active].report == Some(primary))
                });
            let candidate = if let Some(active) = reported {
                active
            } else {
                // Both local physical MACs must be learned in the other
                // router's VLAN. One ARP or FDB row cannot identify a LAN.
                let Some(v) = crate::nxos::layer2::svi_vlan(&id.1) else {
                    continue;
                };
                if Self::own(net, id, p).is_none() {
                    continue;
                }
                self.index(net, &id.0);
                let key = |ip| (id.0.clone(), v, ip);
                let start = key(p.report.unwrap_or(Ipv4Addr::UNSPECIFIED));
                let end = key(p.report.unwrap_or(Ipv4Addr::BROADCAST));
                let mut candidates =
                    self.learned
                        .range(start..=end)
                        .filter_map(|((_, _, remote), entry)| {
                            let (mac, spans) = entry.as_ref()?;
                            let active = physical.get(&(*remote, *mac)).copied().flatten()?;
                            (*remote != primary && peers[active].state == Some(FhrpState::Active))
                                .then_some((active, spans))
                        });
                let Some((active, spans)) = candidates.next() else {
                    continue;
                };
                if candidates.next().is_some() {
                    continue;
                }
                proof.extend_from_slice(spans);
                self.index(net, &active.0);
                let Some((back, spans)) = self.learned(active, primary) else {
                    continue;
                };
                if physical.get(&(primary, *back)) != Some(&Some(id)) {
                    continue;
                }
                proof.extend_from_slice(spans);
                for r in [id, active] {
                    if let Some(host) = Self::own(net, r, &peers[r]) {
                        proof.extend_from_slice(&host.spans);
                    }
                }
                active
            };
            let a = &peers[candidate];
            if !a.eligible
                || a.topology_edit
                || a.state != Some(FhrpState::Active)
                || candidate.0 == id.0
                || a.location.known == p.location.known
                || (hsrp && a.report.is_some_and(|peer| peer != primary))
            {
                continue;
            }
            // A known cut takes precedence over an old peer report.
            let missing = a.location.gap.is_some()
                && p.location.gap.is_some()
                && a.location.known == a.location.possible
                && p.location.known == p.location.possible;
            let uncertain_path = a.location.possible == p.location.possible;
            if !missing && !uncertain_path {
                continue;
            }
            matches.push((id.clone(), candidate.clone(), proof));
        }
        for (id, active, proof) in matches {
            let source = peers.get_mut(&active).unwrap();
            source.location.gap = None;
            source.inferred = true;
            let known = source.location.known.clone();
            let possible = source.location.possible.clone();
            let links = source.location.links.clone();
            let p = peers.get_mut(&id).unwrap();
            if p.location.possible != possible {
                p.sources.extend(p.location.links.iter().cloned());
                p.location.links = links;
            }
            p.location.known = known;
            p.location.possible = possible;
            p.location.gap = None;
            p.inferred = true;
            p.sources.extend(proof);
        }
    }
}
