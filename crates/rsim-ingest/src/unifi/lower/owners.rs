//! One owner index per site network. The VLAN join can export only
//! unambiguous addresses, while attachments must see all candidate MACs.
use std::collections::BTreeMap;
use std::sync::Arc;

use rsim_core::{Mac, Prefix, PrefixTable, SourceSpan, TriePrefixTable};
use rsim_functions::HostMac;
use rsim_functions::layer2::SharedHosts;

pub(super) type Owners = BTreeMap<Prefix, BTreeMap<Mac, Vec<SourceSpan>>>;

#[derive(Default)]
pub(super) struct HostDomains {
    domains: BTreeMap<usize, Arc<TriePrefixTable<Vec<HostMac>>>>,
    vlans: BTreeMap<usize, TriePrefixTable<HostMac>>,
}

impl HostDomains {
    pub(super) fn new(networks: BTreeMap<usize, Owners>) -> Self {
        let mut hosts = Self::default();
        for (net, owners) in networks {
            let mut domain = TriePrefixTable::new();
            for (prefix, macs) in owners {
                let list: Vec<HostMac> = macs
                    .into_iter()
                    .map(|(mac, spans)| HostMac { mac, spans })
                    .collect();
                if let [single] = list.as_slice() {
                    hosts
                        .vlans
                        .entry(net)
                        .or_default()
                        .insert(prefix, single.clone());
                }
                domain.insert(prefix, list);
            }
            domain.shrink_to_fit();
            hosts.domains.insert(net, Arc::new(domain));
        }
        hosts
    }

    pub(super) fn attachment(&self, network: usize) -> SharedHosts {
        SharedHosts {
            domain: self.domains.get(&network).cloned().unwrap_or_default(),
            sources: BTreeMap::new(),
            evidence: BTreeMap::new(),
        }
    }

    pub(super) fn vlan(&self, network: usize) -> TriePrefixTable<HostMac> {
        self.vlans.get(&network).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn port_count_does_not_multiply_owner_tables_or_merge_networks() {
        for hosts in [1, 16, 1024] {
            let prefix = |i| Prefix::host(IpAddr::from([0x2001_u16, 0xdb8, 0, 0, 0, 0, 0, i]));
            let mac = |i: u16| Mac([2, 0, 0, 0, (i >> 8) as u8, i as u8]);
            let claim = |i| (mac(i), vec![SourceSpan::row("clients", i as u32 + 1)]);
            let mut owners: Owners = (0..hosts)
                .map(|i| (prefix(i), BTreeMap::from([claim(i)])))
                .collect();
            owners.get_mut(&prefix(0)).unwrap().extend([claim(hosts)]);
            let other = BTreeMap::from([(prefix(0), BTreeMap::from([claim(9)]))]);
            let domains = HostDomains::new(BTreeMap::from([(10, owners.clone()), (20, other)]));
            let joined = domains.vlan(10);
            assert_eq!(joined.len(), hosts as usize - 1);
            assert!(joined.get(&prefix(0)).is_none());
            assert_eq!(domains.vlan(20).get(&prefix(0)).unwrap().mac, mac(9));
            assert!(domains.attachment(30).domain.is_empty());
            for ports in [1, 32, 256] {
                let attachments: Vec<_> = (0..ports).map(|_| domains.attachment(10)).collect();
                let table = &attachments[0].domain;
                assert_eq!(attachments.len(), ports);
                assert!(attachments.iter().all(|a| Arc::ptr_eq(&a.domain, table)));
                let other = domains.attachment(20);
                assert!(!Arc::ptr_eq(&other.domain, table));
                assert_eq!(other.domain.len(), 1);
                let red = other.domain.get(&prefix(0)).unwrap();
                assert_eq!(red.len(), 1);
                assert_eq!((red[0].mac, red[0].spans.clone()), claim(9));
                assert!(attachments.iter().all(|t| t.evidence.is_empty()));
                assert_eq!(table.len(), owners.len());
                for (p, claims) in &owners {
                    let actual: Vec<_> = table
                        .get(p)
                        .unwrap()
                        .iter()
                        .map(|h| (h.mac, &h.spans))
                        .collect();
                    assert_eq!(
                        actual,
                        claims.iter().map(|(m, s)| (*m, s)).collect::<Vec<_>>()
                    );
                }
                eprintln!(
                    "ports={ports} hosts={hosts} separate_trie_bytes={} shared_trie_bytes={}",
                    table.heap_bytes() * ports,
                    table.heap_bytes()
                );
            }
        }
    }
}
