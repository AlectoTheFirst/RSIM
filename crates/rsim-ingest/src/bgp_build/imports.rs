//! Destination ranges of unseen IOS XR advertisements. A path keeps its
//! ticket through nested branches and applied policies. A later drop
//! cancels the ticket, while done accepts immediately.

use super::{BgpProcess, Family, IpAddr, Ipv4Addr, Prefix, SourceSpan};
use rsim_routing::bgp::{
    Guard, MatchTerm, PolicyBody, PrefixList, PrefixListEntry, SetAction, Statement,
};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
struct Path {
    root: Prefix,
    min: u8,
    max: u8,
    ticket: bool,
    restricted: bool,
}

impl Path {
    /// Split the length interval first. Within the overlap, the siblings
    /// on the path from the old root to the match cover the remainder.
    fn split(self, entry: &PrefixListEntry, misses: &mut Vec<Self>) -> Option<Self> {
        let root = if self.root.len() >= entry.prefix.len() {
            self.root
        } else {
            entry.prefix
        };
        let min = self.min.max(entry.min_len).max(root.len());
        let max = self.max.min(entry.max_len);
        if min > max || !self.root.contains(root.addr()) || !entry.prefix.contains(root.addr()) {
            misses.push(self);
            return None;
        }
        if self.min < min {
            misses.push(Self {
                max: min - 1,
                ..self
            });
        }
        if self.max > max {
            misses.push(Self {
                min: max + 1,
                ..self
            });
        }
        for len in self.root.len() + 1..=root.len() {
            let sibling = match root.addr() {
                IpAddr::V4(addr) => IpAddr::V4((u32::from(addr) ^ (1 << (32 - len))).into()),
                IpAddr::V6(addr) => IpAddr::V6((u128::from(addr) ^ (1 << (128 - len))).into()),
            };
            misses.push(Self {
                root: Prefix::new(sibling, len),
                min,
                max,
                ..self
            });
        }
        Some(Self {
            root,
            min,
            max,
            restricted: true,
            ..self
        })
    }
}

struct Projection<'a> {
    process: &'a BgpProcess,
    left: usize,
    accepted: BTreeSet<(Prefix, u8, u8)>,
    sources: BTreeSet<SourceSpan>,
}

type Paths = Vec<Path>;

impl Projection<'_> {
    fn charge(&mut self, count: usize) -> Option<()> {
        self.left = self.left.checked_sub(count)?;
        Some(())
    }

    fn destination<'a>(
        &mut self,
        lists: impl Iterator<Item = Option<&'a PrefixList>>,
        mut pending: Paths,
    ) -> Option<(Paths, Paths)> {
        let mut matched = Vec::new();
        for list in lists {
            for entry in &list?.entries {
                // An XR prefix set consists only of permit entries.
                if !entry.permit {
                    return None;
                }
                self.charge(pending.len() + 1)?;
                let mut misses = Vec::new();
                for path in pending {
                    if let Some(hit) = path.split(entry, &mut misses) {
                        matched.push(hit);
                    }
                }
                self.charge(misses.len())?;
                pending = misses;
            }
        }
        Some((matched, pending))
    }

    fn guard(&mut self, guard: &Guard, mut paths: Paths, depth: usize) -> Option<(Paths, Paths)> {
        if depth >= 64 {
            return None;
        }
        self.charge(paths.len() + 1)?;
        match guard {
            Guard::Term(MatchTerm::PrefixList(names)) => {
                let set = &self.process.policy;
                self.destination(names.iter().map(|name| set.prefix_lists.get(name)), paths)
            }
            Guard::Term(MatchTerm::PrefixSet(list)) => {
                self.destination([Some(list)].into_iter(), paths)
            }
            Guard::Term(MatchTerm::Opaque { .. } | MatchTerm::Unhandled(_)) => None,
            // An unseen path can have either value of an attribute predicate.
            Guard::Term(_) => Some((paths.clone(), paths)),
            Guard::Not(g) => {
                let (yes, no) = self.guard(g, paths, depth + 1)?;
                Some((no, yes))
            }
            Guard::And(terms) | Guard::Or(terms) => {
                let and = matches!(guard, Guard::And(_));
                let mut stopped = Vec::new();
                for term in terms {
                    if paths.is_empty() {
                        break;
                    }
                    let (yes, no) = self.guard(term, paths, depth + 1)?;
                    if and {
                        paths = yes;
                        stopped.extend(no);
                    } else {
                        paths = no;
                        stopped.extend(yes);
                    }
                }
                Some(if and {
                    (paths, stopped)
                } else {
                    (stopped, paths)
                })
            }
        }
    }

    fn accept(&mut self, path: Path) -> Option<()> {
        // An unrestricted arm makes the whole projection inconclusive.
        if !path.restricted {
            return None;
        }
        self.accepted.insert((path.root, path.min, path.max));
        Some(())
    }

    fn policy(&mut self, name: &str, paths: Paths, depth: usize) -> Option<Paths> {
        let policy = self.process.policy.policies.get(name)?;
        let PolicyBody::Rpl(body) = &policy.body else {
            return None;
        };
        self.sources.extend(policy.spans.iter().cloned());
        self.block(body, paths, depth)
    }

    fn block(&mut self, body: &[Statement], mut paths: Paths, depth: usize) -> Option<Paths> {
        if depth >= 64 {
            return None;
        }
        for stmt in body {
            if paths.is_empty() {
                break;
            }
            self.charge(paths.len() + 1)?;
            match stmt {
                Statement::Unhandled(_) | Statement::Set(SetAction::Unhandled(_)) => return None,
                Statement::Pass | Statement::Set(_) => {
                    for path in &mut paths {
                        path.ticket = true;
                    }
                }
                Statement::Drop => return Some(Vec::new()),
                Statement::Done => {
                    for path in paths {
                        self.accept(path)?;
                    }
                    return Some(Vec::new());
                }
                Statement::Apply(name) => paths = self.policy(name, paths, depth + 1)?,
                Statement::If {
                    branches,
                    otherwise,
                } => {
                    let mut next = Vec::new();
                    for (guard, branch) in branches {
                        if paths.is_empty() {
                            break;
                        }
                        let (yes, no) = self.guard(guard, paths, 0)?;
                        next.extend(self.block(branch, yes, depth + 1)?);
                        paths = no;
                    }
                    next.extend(self.block(otherwise, paths, depth + 1)?);
                    paths = next;
                }
            }
        }
        Some(paths)
    }
}

/// Keep compact ranges even when they could be enumerated. These are
/// possible imports, with no known received rows or path attributes.
pub(super) fn project(
    process: &BgpProcess,
    name: &str,
    families: &BTreeSet<Family>,
    remaining: &mut usize,
    spans: &mut Vec<SourceSpan>,
) -> Option<Vec<(Prefix, u8, u8)>> {
    let paths = families
        .iter()
        .filter_map(|family| {
            let (addr, max) = match family {
                Family::Ipv4Unicast => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32),
                Family::Ipv6Unicast => (IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 128),
                _ => return None,
            };
            Some(Path {
                root: Prefix::new(addr, 0),
                min: 0,
                max,
                ticket: false,
                restricted: false,
            })
        })
        .collect();
    let mut projection = Projection {
        process,
        // Bound symbolic splits and policy calls independently of the
        // number of ranges retained across all neighbours.
        left: 65536,
        accepted: BTreeSet::new(),
        sources: BTreeSet::new(),
    };
    for path in projection.policy(name, paths, 0)? {
        if path.ticket {
            projection.accept(path)?;
        }
    }
    *remaining = remaining.checked_sub(projection.accepted.len())?;
    spans.extend(projection.sources);
    Some(projection.accepted.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_routing::bgp::{
        AsPath, Asn, BgpPath, Direction, MatchReads, Peer, PolicyContext, PolicyResult, RouteKey,
        RoutePolicy, SessionKind, evaluate,
    };

    fn destination(root: &str, min: u8, max: u8) -> Guard {
        Guard::Term(MatchTerm::PrefixSet(PrefixList::set(&[(
            root.parse().unwrap(),
            min,
            max,
        )])))
    }

    fn policy(name: &str, body: Vec<Statement>) -> RoutePolicy {
        RoutePolicy {
            name: name.into(),
            body: PolicyBody::Rpl(body),
            spans: vec![SourceSpan::line(name, 1)],
        }
    }

    #[test]
    fn bounded_ticket_paths_agree_with_the_policy_for_every_covering_length() {
        use Statement::*;
        let mut p = BgpProcess::new("x2", "blue", None, Asn(64500), None);
        let all = BTreeSet::from([Family::Ipv4Unicast, Family::Ipv6Unicast]);
        let broad = destination("10.1.0.0/16", 16, 32);
        let denied = destination("10.1.8.0/21", 23, 26);
        let ipv6 = destination("2001:db8:1::/48", 61, 96);
        p.policy.policies.insert(
            "sub".into(),
            policy(
                "sub",
                vec![If {
                    branches: vec![(denied.clone(), vec![Drop]), (ipv6.clone(), vec![Done])],
                    otherwise: vec![Set(SetAction::LocalPref(123))],
                }],
            ),
        );
        let condition = Guard::Or(vec![broad.clone(), ipv6.clone()]);
        for (case, body) in [
            vec![If {
                branches: vec![(condition.clone(), vec![Apply("sub".into())])],
                otherwise: vec![],
            }],
            vec![
                If {
                    branches: vec![(condition, vec![Apply("sub".into())])],
                    otherwise: vec![],
                },
                Drop,
            ],
            vec![
                Pass,
                If {
                    branches: vec![(Guard::Not(Box::new(broad.clone())), vec![Drop])],
                    otherwise: vec![],
                },
            ],
            vec![If {
                branches: vec![(denied.clone(), vec![Drop]), (broad.clone(), vec![Pass])],
                otherwise: vec![],
            }],
            vec![If {
                branches: vec![(
                    Guard::And(vec![broad, Guard::Not(Box::new(denied))]),
                    vec![Done],
                )],
                otherwise: vec![Drop],
            }],
        ]
        .into_iter()
        .enumerate()
        {
            p.policy.policies.insert("IN".into(), policy("IN", body));
            let mut sources = Vec::new();
            let ranges = project(&p, "IN", &all, &mut 4096, &mut sources).unwrap();
            assert!(sources.contains(&SourceSpan::line("IN", 1)));
            let v4 = project(
                &p,
                "IN",
                &BTreeSet::from([Family::Ipv4Unicast]),
                &mut 4096,
                &mut Vec::new(),
            )
            .unwrap();
            assert_eq!(
                v4,
                ranges
                    .iter()
                    .copied()
                    .filter(|(root, ..)| root.is_ipv4())
                    .collect::<Vec<_>>()
            );
            let ctx = PolicyContext {
                set: &p.policy,
                direction: Direction::Import,
                local_address: None,
                peer_address: None,
                default_local_pref: 100,
                match_reads: MatchReads::Input,
            };
            let peer = Peer {
                address: None,
                asn: Asn(64504),
                router_id: None,
                kind: SessionKind::Ebgp,
            };
            let path = BgpPath::new(peer, None, AsPath::sequence(&[64504]));
            for addr in [
                "10.1.0.1",
                "10.1.8.1",
                "10.1.16.1",
                "10.2.0.1",
                "2001:db8:1::1",
                "2001:db8:2::1",
            ] {
                let in_v4 = addr.starts_with("10.1.");
                let in_denied = addr == "10.1.8.1";
                let in_v6 = addr == "2001:db8:1::1";
                let addr = addr.parse().unwrap();
                for len in 0..=Prefix::host(addr).len() {
                    let prefix = Prefix::new(addr, len);
                    let accepted = match evaluate(
                        &p.policy.policies["IN"],
                        &RouteKey::unicast(prefix),
                        &path,
                        &ctx,
                    ) {
                        PolicyResult::Permit(_) => true,
                        PolicyResult::Deny => false,
                        other => panic!("{other:?}"),
                    };
                    let denied = in_denied && (23..=26).contains(&len);
                    let eligible = in_v4 && (16..=32).contains(&len);
                    let v6 = in_v6 && (61..=96).contains(&len);
                    let want = match case {
                        0 => eligible && !denied || v6,
                        1 => v6,
                        2 => eligible,
                        3 | 4 => eligible && !denied,
                        _ => unreachable!(),
                    };
                    assert_eq!(accepted, want, "case {case} {prefix}");
                    assert_eq!(
                        v4.iter()
                            .any(|(root, min, max)| root.contains(addr)
                                && (*min..=*max).contains(&len)),
                        want && in_v4,
                        "case {case} {prefix}"
                    );
                    assert_eq!(
                        accepted,
                        ranges
                            .iter()
                            .any(|(root, min, max)| root.contains(addr)
                                && (*min..=*max).contains(&len)),
                        "{prefix} {ranges:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn unbounded_or_opaque_paths_preserve_family_uncertainty() {
        use Statement::*;
        let mut p = BgpProcess::new("x2", "red", None, Asn(64500), None);
        for body in [
            vec![Pass],
            vec![Set(SetAction::LocalPref(123))],
            vec![Unhandled("unsupported".into())],
            vec![Apply("IN".into())],
            vec![If {
                branches: vec![(destination("10.1.0.0/16", 16, 24), vec![Pass])],
                otherwise: vec![Done],
            }],
            vec![If {
                branches: vec![(
                    Guard::Term(MatchTerm::Opaque {
                        id: 1,
                        text: "unknown".into(),
                    }),
                    vec![Done],
                )],
                otherwise: vec![Drop],
            }],
        ] {
            p.policy.policies.insert("IN".into(), policy("IN", body));
            let ranges = super::super::import_ranges(
                &p,
                Some("IN"),
                &BTreeSet::from([Family::Ipv4Unicast]),
                &mut 4096,
                &mut Vec::new(),
            );
            assert_eq!(ranges, vec![("0.0.0.0/0".parse().unwrap(), 0, 32)]);
        }
    }
}
