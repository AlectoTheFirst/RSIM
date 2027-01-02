//! Resolve the MACs in a bridge domain once, keeping a port's own
//! interface observations local to that attachment.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{BridgeDomainId, Mac, Prefix, PrefixTable, SourceSpan, TriePrefixTable};
use rsim_functions::HostMac;
use rsim_functions::layer2::SharedHosts;

use crate::links::VlanInfo;

pub(super) struct PortOwners<'a> {
    pub native: Option<&'a BridgeDomainId>,
    pub segment: Option<&'a VlanInfo>,
    pub mac: Mac,
    /// The NIC followed by the guest interface observations for this MAC.
    pub spans: Vec<SourceSpan>,
    pub addrs: &'a [(IpAddr, u8, Vec<SourceSpan>)],
}

#[derive(Default)]
struct Claim<'a> {
    segment: Vec<SourceSpan>,
    ports: Vec<(usize, &'a [SourceSpan])>,
}

impl Claim<'_> {
    fn proof(&self, ports: &[PortOwners<'_>], local: Option<usize>) -> Vec<SourceSpan> {
        let mut spans = self.segment.clone();
        for &(i, extra) in &self.ports {
            let nic = &ports[i].spans;
            let selected = if local == Some(i) {
                &nic[..]
            } else {
                &nic[..1]
            };
            for span in selected.iter().chain(extra) {
                if !spans.contains(span) {
                    spans.push(span.clone());
                }
            }
        }
        spans
    }
}

pub(super) fn owner_tables(ports: &[PortOwners<'_>]) -> Vec<SharedHosts> {
    let mut groups = BTreeMap::<_, Vec<usize>>::new();
    for (i, port) in ports.iter().enumerate() {
        if !port.addrs.is_empty() {
            // A port without a known native domain sees only itself.
            groups.entry(port.native.ok_or(i)).or_default().push(i);
        }
    }
    let mut tables = vec![SharedHosts::default(); ports.len()];
    for indices in groups.into_values() {
        let mut owners: BTreeMap<Prefix, BTreeMap<Mac, Claim<'_>>> = BTreeMap::new();
        if let Some(segment) = ports[indices[0]].segment {
            for (prefix, host) in segment.hosts.entries() {
                owners
                    .entry(prefix)
                    .or_default()
                    .entry(host.mac)
                    .or_default()
                    .segment = host.spans.clone();
            }
        }
        for &i in &indices {
            let port = &ports[i];
            for (address, _, extra) in port.addrs {
                owners
                    .entry(Prefix::host(*address))
                    .or_default()
                    .entry(port.mac)
                    .or_default()
                    .ports
                    .push((i, extra));
            }
        }
        let mut domain = TriePrefixTable::new();
        for (prefix, macs) in owners {
            let shared = macs.len() > 1;
            let mut list = Vec::with_capacity(macs.len());
            for (mac, claim) in macs {
                let spans = claim.proof(ports, None);
                for &(i, _) in &claim.ports {
                    if shared {
                        tables[i].sources.insert(prefix, mac);
                    }
                    if ports[i].spans.len() > 1 {
                        let own = claim.proof(ports, Some(i));
                        if own != spans {
                            tables[i].evidence.insert((prefix, mac), own);
                        }
                    }
                }
                list.push(HostMac { mac, spans });
            }
            domain.insert(prefix, list);
        }
        domain.shrink_to_fit();
        let domain = Arc::new(domain);
        for i in indices {
            tables[i].domain = domain.clone();
        }
    }
    tables
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_functions::layer2::HostOwners;

    // Independent per-NIC lowering. Start from the segment and visit all
    // guest ports in declaration order, including repeated owners.
    fn independent(ports: &[PortOwners<'_>], i: usize) -> TriePrefixTable<Vec<HostMac>> {
        let port = &ports[i];
        let mut owners: BTreeMap<Prefix, BTreeMap<Mac, Vec<SourceSpan>>> = BTreeMap::new();
        if let Some(segment) = port.segment {
            for (prefix, host) in segment.hosts.entries() {
                owners
                    .entry(prefix)
                    .or_default()
                    .insert(host.mac, host.spans.clone());
            }
        }
        for (j, other) in ports.iter().enumerate() {
            if j != i && (port.native.is_none() || port.native != other.native) {
                continue;
            }
            for (a, _, extra) in other.addrs {
                let spans = owners
                    .entry(Prefix::host(*a))
                    .or_default()
                    .entry(other.mac)
                    .or_default();
                let nic = if j == i {
                    &port.spans[..]
                } else {
                    std::slice::from_ref(&other.spans[0])
                };
                for span in nic.iter().chain(extra) {
                    if !spans.contains(span) {
                        spans.push(span.clone());
                    }
                }
            }
        }
        owners
            .into_iter()
            .map(|(prefix, macs)| {
                (
                    prefix,
                    macs.into_iter()
                        .map(|(mac, spans)| HostMac { mac, spans })
                        .collect(),
                )
            })
            .collect()
    }

    fn mac(i: usize) -> Mac {
        Mac([2, 0, 0, 0, (i >> 8) as u8, i as u8])
    }

    fn spans(i: usize) -> Vec<SourceSpan> {
        let row = i as u32 + 1;
        vec![
            SourceSpan::line("nic", row),
            SourceSpan::row("interfaces", row),
        ]
    }

    #[test]
    fn moved_guests_duplicate_owners_and_unplaced_ports_match_independent_evidence() {
        let blue = BridgeDomainId::new("vmbr0v10");
        let red = BridgeDomainId::new("vmbr0v20");
        let address = "192.0.2.1".parse().unwrap();
        let segment = VlanInfo {
            hosts: [(
                Prefix::host(address),
                HostMac {
                    mac: mac(0),
                    spans: vec![SourceSpan::line("uplink", 1)],
                },
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let addrs = [
            (address, 24, vec![SourceSpan::row("sightings", 1)]),
            (
                "2001:db8::1".parse().unwrap(),
                64,
                vec![SourceSpan::line("nic", 1)],
            ),
        ];
        for moved in [false, true] {
            let domains = [
                Some(&blue),
                Some(if moved { &red } else { &blue }),
                Some(&blue),
                Some(&red),
                None,
                None,
            ];
            let ports: Vec<_> = domains
                .into_iter()
                .enumerate()
                .map(|(i, native)| PortOwners {
                    native,
                    segment: (native == Some(&blue)).then_some(&segment),
                    mac: mac(if i == 2 { 0 } else { i }),
                    spans: spans(i),
                    addrs: &addrs,
                })
                .collect();
            let tables = owner_tables(&ports);
            assert!(Arc::ptr_eq(&tables[0].domain, &tables[2].domain));
            assert!(!Arc::ptr_eq(&tables[4].domain, &tables[5].domain));
            for (i, shared) in tables.iter().enumerate() {
                let mut actual = (*shared.domain).clone();
                for (prefix, hosts) in shared.table().entries() {
                    let mut owners = hosts.clone();
                    for host in &mut owners {
                        host.spans = shared.evidence(prefix, host).to_vec();
                    }
                    actual.insert(prefix, owners);
                }
                assert_eq!(actual, independent(&ports, i));
            }
        }
    }

    #[test]
    fn owner_storage_grows_with_nics_and_addresses_in_one_domain() {
        let domain = BridgeDomainId::new("vmbr0v10");
        for count in [1, 16, 128] {
            for addresses in [1, 8] {
                let rows: Vec<Vec<_>> = (0..count)
                    .map(|i| {
                        (0..addresses)
                            .map(|j| {
                                (
                                    IpAddr::from([
                                        0x2001_u16,
                                        0xdb8,
                                        0,
                                        0,
                                        0,
                                        0,
                                        (i + 1) as u16,
                                        j as u16,
                                    ]),
                                    64,
                                    vec![SourceSpan::row("sightings", j + 1)],
                                )
                            })
                            .collect()
                    })
                    .collect();
                let ports: Vec<_> = rows
                    .iter()
                    .enumerate()
                    .map(|(i, addrs)| PortOwners {
                        native: Some(&domain),
                        segment: None,
                        mac: mac(i),
                        spans: spans(i),
                        addrs,
                    })
                    .collect();
                let tables = owner_tables(&ports);
                let domain = &tables[0].domain;
                let expected = count * addresses as usize;
                assert_eq!(domain.len(), expected);
                assert_eq!(tables.len(), count);
                assert!(tables.iter().all(|t| Arc::ptr_eq(&t.domain, domain)));
                assert!(
                    tables
                        .iter()
                        .all(|t| t.evidence.len() == addresses as usize)
                );
                let independent = independent(&ports, 0);
                assert_eq!(independent.len(), expected);
                eprintln!(
                    "nics={count} addresses_per_nic={addresses} separate_trie_bytes={} shared_trie_bytes={} local_proofs={expected}",
                    independent.heap_bytes() * count,
                    domain.heap_bytes()
                );
            }
        }
    }
}
