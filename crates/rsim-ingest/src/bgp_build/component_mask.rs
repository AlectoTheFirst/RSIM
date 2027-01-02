//! Shared direct BGP masks for comparison with the public ordered table.
//! Recursive candidates require the full ordinary installation.

use super::*;

/// One set of placeholders shared by every process in a component.
pub struct ComponentMask(BTreeMap<Prefix, Route>);

/// The installed local exceptions and their shared placeholders.
pub struct MaskedTable<'a> {
    local: IgpTable,
    shared: Option<&'a BTreeMap<Prefix, Route>>,
}

impl ComponentMask {
    pub fn new(prefixes: &BTreeSet<Prefix>) -> Self {
        Self(
            prefixes
                .iter()
                .map(|&p| {
                    let mut reason = format!("bgp route {p}");
                    reason.shrink_to_fit();
                    (p, Route::unknown(BGP, reason, Vec::new()))
                })
                .collect(),
        )
    }

    pub fn install(
        &self,
        mut table: IgpTable,
        local: &BTreeSet<Prefix>,
        held: Option<&Installed>,
    ) -> MaskedTable<'_> {
        if table.cands.iter().any(|c| !c.gateways.is_empty()) {
            let all = self
                .0
                .keys()
                .copied()
                .chain(local.iter().copied())
                .collect();
            table.install(&all, held);
            return MaskedTable {
                local: table,
                shared: None,
            };
        }
        // Every tie with a non-BGP candidate belongs to the installer.
        // Look up those prefixes in the component without scanning it.
        let mut exceptions: BTreeSet<_> = local
            .iter()
            .filter(|p| !self.0.contains_key(*p))
            .copied()
            .collect();
        exceptions.extend(
            table
                .cands
                .iter()
                .map(|c| c.prefix)
                .filter(|p| self.0.contains_key(p)),
        );
        table.install_mask(exceptions.into_iter(), held, true);
        MaskedTable {
            local: table,
            shared: Some(&self.0),
        }
    }
}

impl MaskedTable<'_> {
    pub fn lookup(&self, addr: IpAddr) -> Option<(Prefix, &Route)> {
        self.local.lookup_with(addr, self.shared)
    }

    pub fn resolve(&self, addr: IpAddr) -> Resolution {
        self.local
            .resolve_with(addr, self.local.through_default.other, self.shared)
    }

    /// Materialize only when a caller needs the public ordered table.
    pub fn into_table(mut self) -> IgpTable {
        if let Some(shared) = self.shared {
            for (&p, route) in shared {
                self.local.routes.entry(p).or_insert_with(|| route.clone());
            }
        }
        self.local
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_local_entries_win_before_shorter_masks_and_defaults() {
        let p: Prefix = "192.0.2.0/24".parse().unwrap();
        let shared = BTreeSet::from([
            p,
            "192.0.0.0/16".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ]);
        let masks = ComponentMask::new(&shared);
        let local = BTreeSet::from([p, "::/0".parse().unwrap()]);
        for distance in [1, 20, 200] {
            for recursive in [false, true] {
                let mut candidate = Candidate::new(
                    p,
                    distance,
                    Route::new(RouteKind::Null, vec![], vec![SourceSpan::line("edge", 3)]),
                );
                if recursive {
                    candidate.gateways.push("192.0.3.1".parse().unwrap());
                }
                let mut expected = IgpTable::new(vec![candidate], true, 20);
                let actual = masks.install(expected.clone(), &local, None);
                expected.install_component(&shared, &local, None);
                for remote in ["198.51.100.1", "2001:db9::1"] {
                    assert!(actual.lookup(remote.parse().unwrap()).is_none());
                }
                let destination = "192.0.2.1".parse().unwrap();
                let (matched, route) = actual.lookup(destination).unwrap();
                assert_eq!(matched, p);
                if distance <= 20 && !recursive {
                    assert_eq!(route.kind, RouteKind::Null);
                    assert_eq!(route.spans, [SourceSpan::line("edge", 3)]);
                    assert_eq!(
                        actual.resolve(destination),
                        Resolution::Resolved { cost: 0 }
                    );
                } else {
                    assert!(route.unknown_reason().is_some(), "{route:?}");
                }
                for (address, network) in [
                    ("192.0.3.1", "192.0.0.0/16"),
                    ("2001:db8::3", "2001:db8::/32"),
                ] {
                    let addr = address.parse().unwrap();
                    let (match_prefix, r) = actual.lookup(addr).unwrap();
                    assert_eq!(match_prefix, network.parse().unwrap());
                    assert_eq!(r.kind, BGP);
                    assert_eq!(
                        actual.resolve(addr),
                        Resolution::Unknown(format!(
                            "route {network} unknown: bgp route {network}"
                        ))
                    );
                }
                for addr in [
                    "192.0.2.1",
                    "192.0.3.1",
                    "198.51.100.1",
                    "2001:db8::3",
                    "2001:db9::1",
                ] {
                    let ip = addr.parse().unwrap();
                    assert_eq!(actual.lookup(ip), expected.lookup(ip));
                    assert_eq!(actual.resolve(ip), expected.resolve(ip));
                }
                assert_eq!(actual.into_table(), expected);
            }
        }
    }
}
