//! One region with two reflectors and dual-attached clients. Prefixes use
//! rotating external exits. A tied client prefers its own eBGP path. The
//! reflectors prefer the lowest client ID among the best exits.

use std::net::Ipv4Addr;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::Platform;
use rsim_routing::bgp::{
    Asn, BaseBgp, BgpInput, BgpProcess, BgpResult, Community, ConvergenceKind, Family, RouteKey,
    RouteState, Session, compute, compute_on, install_candidates,
};

use super::{Connected, measure, neighbor, out, seed, setting, v4};
use crate::end;

fn addr(network: Ipv4Addr, offset: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(network) + offset)
}

fn router(i: u32) -> Ipv4Addr {
    addr(v4(10, 0, 0, 1), i)
}

fn upstream(i: u32) -> Ipv4Addr {
    addr(v4(198, 18, 0, 0), 2 * i)
}

fn key(row: u32) -> RouteKey {
    RouteKey::unicast(Prefix::host(addr(v4(198, 19, 0, 0), row).into()))
}

struct Fabric {
    speakers: u32,
    rows: u32,
    exits: u32,
    tie_every: u32,
    diverse: bool,
    fixed_exits: bool,
}

impl Fabric {
    fn tied(&self, row: u32) -> bool {
        self.tie_every > 0 && row.is_multiple_of(self.tie_every)
    }

    fn input(&self) -> BgpInput {
        let mut input = BgpInput::default();
        for i in 0..self.speakers {
            let mut p = BgpProcess::new(
                format!("speaker-{i}"),
                "default",
                Some(Platform::Iosxe),
                Asn(65001),
                router(i),
            );
            if i >= 2 {
                for rr in 0..2 {
                    let r = &mut input.processes[rr as usize];
                    let mut client = neighbor(router(i), 65001, router(rr), Family::Ipv4Unicast);
                    client.route_reflector_client = true;
                    r.neighbors.insert(router(i).into(), client);
                    p.neighbors.insert(
                        router(rr).into(),
                        neighbor(router(rr), 65001, router(i), Family::Ipv4Unicast),
                    );
                    input.sessions.push(Session {
                        a: end(&r.device, "default", router(i)),
                        b: end(&p.device, "default", router(rr)),
                    });
                }
                p.neighbors.insert(
                    upstream(i).into(),
                    neighbor(
                        upstream(i),
                        64500,
                        addr(upstream(i), 1),
                        Family::Ipv4Unicast,
                    ),
                );
            }
            input.processes.push(p);
        }
        for row in 0..self.rows {
            for rank in 0..self.exits {
                let i = if self.fixed_exits {
                    2 + rank
                } else {
                    2 + (row + rank) % (self.speakers - 2)
                };
                let mut s = seed(&input.processes[i as usize].device, key(row), 1);
                s.neighbor = upstream(i).into();
                s.path.peer.address = Some(s.neighbor);
                s.path.peer.router_id = Some(upstream(i));
                s.path.next_hop = Some(s.neighbor);
                s.received = false;
                s.path.local_pref = Some(if self.tied(row) { 200 } else { 200 - rank });
                if self.diverse {
                    s.path.communities.insert(Community::new(64500, row as u16));
                }
                s.path
                    .spans
                    .push(SourceSpan::new(&s.device, row + 1, row + 1));
                input.seeds.push(s);
            }
        }
        input
    }

    fn verify(&self, input: &BgpInput, result: &BgpResult, withdrawn: u32) {
        assert_eq!(result.worst, ConvergenceKind::Converged);
        assert_eq!(result.routes.len(), (self.speakers * self.rows) as usize);
        let clients = self.speakers - 2;
        for row in 0..self.rows {
            let lost = u32::from(row < withdrawn);
            let first = if self.fixed_exits {
                lost
            } else {
                row % clients
            };
            let exits = self.exits - lost;
            let wraps = first + exits > clients;
            let selected = if self.tied(row) && wraps { 0 } else { first };
            for i in 0..self.speakers {
                let own = i >= 2 && (i - 2 + clients - first) % clients < exits;
                let exit = if self.tied(row) && own {
                    i
                } else {
                    selected + 2
                };
                let device = &input.processes[i as usize].device;
                let state = result.routes.route(device, "default", &key(row)).unwrap();
                let RouteState::Selected(s) = &*state else {
                    panic!("{device} {row}: {state:?}")
                };
                assert_eq!(s.best.next_hop, Some(upstream(exit).into()));
                let pref = if self.tied(row) { 200 } else { 200 - lost };
                assert_eq!(s.best.local_pref, Some(pref));
                let reflected = i >= 2 && i != exit;
                assert_eq!(s.best.originator_id, reflected.then(|| router(exit)));
                assert_eq!(s.best.cluster_list.len(), usize::from(reflected));
                let span =
                    SourceSpan::new(&input.processes[exit as usize].device, row + 1, row + 1);
                assert!(s.best.spans.contains(&span));
            }
        }
    }

    fn withdraw(&self, label: &str, input: &BgpInput, result: &BgpResult, n: u32) {
        let mut edited = input.clone();
        let first = std::net::IpAddr::from(upstream(2));
        let end = key(n);
        edited.seeds.retain(|s| s.neighbor != first || s.key >= end);
        assert_eq!(input.seeds.len() - edited.seeds.len(), n as usize);
        let base = BaseBgp {
            input,
            igp: &Connected,
            result,
        };
        let scenario = format!("{label} withdrawn={n}");
        let held = || {
            measure(&format!("{scenario} phase=held"), || {
                compute_on(&edited, &Connected, &base).unwrap()
            })
        };
        let full = || {
            measure(&format!("{scenario} phase=full"), || {
                compute(&edited, &Connected).unwrap()
            })
        };
        let (held, full) = if setting("RSIM_ROUTING_FULL_FIRST", 0, 0, 1) != 0 {
            let fresh = full();
            (held(), fresh)
        } else {
            (held(), full())
        };
        self.verify(&edited, &held, n);
        assert!(held == full, "{scenario} routing results differ");
        let candidates = install_candidates(&held, &edited.processes);
        assert!(
            candidates == install_candidates(&full, &edited.processes),
            "{scenario} installation differs"
        );
        assert_eq!(candidates.len(), self.speakers as usize);
        let mut changed = 0u32;
        for i in 0..self.speakers {
            let p = &input.processes[i as usize];
            let rows = &candidates[&(p.device.clone(), p.vrf.clone())];
            assert_eq!(rows.len(), self.rows as usize);
            for (row, candidate) in (0..self.rows).zip(rows) {
                assert_eq!(candidate.prefix, key(row).prefix);
                // Only another tied external exit keeps its own path.
                let own = self.tied(row) && (3..2 + self.exits).contains(&i);
                let exit = if own {
                    i
                } else if row < n {
                    3
                } else {
                    2
                };
                let gateway = std::net::IpAddr::from(upstream(exit));
                assert_eq!(candidate.gateways, [gateway]);
                let prior = result.routes.route(&p.device, &p.vrf, &key(row)).unwrap();
                let RouteState::Selected(before) = prior.as_ref() else {
                    unreachable!()
                };
                changed += u32::from(before.best.next_hop != Some(gateway));
            }
        }
        let tied = (0..n).filter(|&row| self.tied(row)).count() as u32;
        assert_eq!(changed, n * self.speakers - tied * (self.exits - 1));
        out(format!("{scenario} changed_gateways={changed}"));
    }
}

pub(super) fn run(case: &str) {
    super::search_metrics::validate_sparse(setting("RSIM_ROUTING_VALIDATE_SPARSE", 0, 0, 1) != 0);
    let speakers = setting("RSIM_ROUTING_SPEAKERS", 10, 4, 1000);
    let fabric = Fabric {
        speakers,
        rows: setting("RSIM_ROUTING_ROWS", 100, 1, 50_000),
        exits: setting("RSIM_ROUTING_PEERS", 2, 1, (speakers - 2).min(12)),
        tie_every: setting("RSIM_ROUTING_TIE_EVERY", 2, 0, 50_000),
        diverse: setting("RSIM_ROUTING_DIVERSE", 0, 0, 1) != 0,
        fixed_exits: case == "withdrawal",
    };
    if fabric.fixed_exits {
        assert!(
            fabric.exits >= 2 && fabric.rows >= 2,
            "withdrawal needs at least two exits and prefixes"
        );
    }
    let input = fabric.input();
    let label = format!(
        "case={case} speakers={speakers} prefixes={} exits={} tie_every={} diverse={} sessions={} seeds={}",
        fabric.rows,
        fabric.exits,
        fabric.tie_every,
        fabric.diverse,
        input.sessions.len(),
        input.seeds.len()
    );
    let base_label = if fabric.fixed_exits {
        format!("{label} phase=base")
    } else {
        label.clone()
    };
    let result = measure(&base_label, || compute(&input, &Connected).unwrap());
    fabric.verify(&input, &result, 0);
    if fabric.fixed_exits {
        for n in [0, 1, fabric.rows] {
            fabric.withdraw(&label, &input, &result, n);
        }
    }
}
