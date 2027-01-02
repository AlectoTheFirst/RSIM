//! A site is an independent eBGP star. The hub filters traffic to its
//! server LAN. Each access router has its own client LAN. Removing a
//! network statement leaves the connected subnet and its hosts in place.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_cli::commands::Loaded;
use rsim_contract::twin::TwinJson;
use rsim_core::{MatchFields, NeighbourTarget, PROTO_TCP, Prefix, SourceSpan};
use rsim_engine::{Twin, TwinBuilder};
use rsim_functions::{
    EgressMode, FirewallPolicy, Neighbour, Route, RouteKind, RouteLookup, RouteNextHop,
    RouteProtocol, RuleAction, ZoneRole, ZoneScope,
};
use rsim_routing::bgp::{
    AsPath, Asn, BaseBgp, BgpInput, BgpProcess, BgpResult, ConvergenceKind, Family, IgpView,
    Neighbor, Network, NetworkRoute, PeerSubnet, Resolution, RouteKey, RouteState, Session,
    SessionEnd, compute, compute_on, install_candidates,
};
use rsim_routing::{Candidate, Platform, ThroughDefault, install_with_profile};
use rsim_topologies::{Dev, endpoint, generic_router, rule, with_proto_dport};

use super::{capped, readers, stage};

pub const ROUTERS: usize = 10;
pub const HOSTS: u8 = 5;
pub const RULES: u16 = 60;
const VRF: &str = "default";
const PROFILE: Platform = Platform::Iosxe;

pub fn device(site: usize, node: usize) -> String {
    format!("s{site:04}-r{node}")
}

pub fn address(site: usize, node: usize, host: u8) -> Ipv4Addr {
    let subnet = (site * ROUTERS + node) as u16;
    Ipv4Addr::new(10, (subnet >> 8) as u8, subnet as u8, host)
}

pub fn lan(site: usize, node: usize) -> Prefix {
    Prefix::new(address(site, node, 0).into(), 24)
}

fn wire(site: usize, spoke: usize, access_end: bool) -> IpAddr {
    let offset = 32 * site + 2 * spoke + usize::from(access_end);
    Ipv4Addr::new(172, 16, (offset >> 8) as u8, offset as u8).into()
}

fn peers(node: usize) -> std::ops::Range<usize> {
    if node == 0 { 1..ROUTERS } else { 0..1 }
}

fn asn(node: usize) -> u32 {
    64512 + node as u32
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    Healthy,
    Withdraw,
    Churn,
    AllHubs,
}

impl Event {
    pub(super) fn withdrawn(self, site: usize, node: usize) -> bool {
        match self {
            Self::Healthy => false,
            Self::Withdraw => site == 0 && node == 0,
            Self::Churn => site == 0 && (2..=4).contains(&node),
            Self::AllHubs => node == 0,
        }
    }

    pub fn reachable(self, site: usize) -> bool {
        !self.withdrawn(site, 0)
    }
}

#[derive(Default)]
struct Underlay {
    lan: BTreeMap<String, Prefix>,
    neighbors: BTreeMap<String, BTreeSet<IpAddr>>,
}

impl IgpView for Underlay {
    fn resolve(&self, device: &str, vrf: &str, hop: IpAddr) -> Resolution {
        if vrf == VRF && self.neighbors.get(device).is_some_and(|s| s.contains(&hop)) {
            Resolution::Resolved { cost: 0 }
        } else {
            Resolution::Unresolved
        }
    }

    fn network_route(&self, device: &str, vrf: &str, prefix: Prefix) -> NetworkRoute {
        if vrf == VRF && self.lan.get(device) == Some(&prefix) {
            NetworkRoute::Present { metric: Some(0) }
        } else {
            NetworkRoute::Absent
        }
    }
}

struct Plan {
    site: usize,
    input: BgpInput,
    view: Underlay,
}

impl Plan {
    fn new(site: usize, event: Event) -> Self {
        let mut input = BgpInput::default();
        let mut view = Underlay::default();
        for node in 0..ROUTERS {
            let name = device(site, node);
            let mut router = BgpProcess::new(
                &name,
                VRF,
                Some(PROFILE),
                Asn(asn(node)),
                address(site, node, 1),
            );
            router.options.maximum_paths_ebgp = Some(1);
            router.options.network_import_check = Some(true);
            let span = |line| SourceSpan::line(format!("{name}.conf"), line);
            let subnet = lan(site, node);
            view.lan.insert(name.clone(), subnet);
            if !event.withdrawn(site, node) {
                router.networks.push(Network {
                    key: RouteKey::unicast(subnet),
                    policy: None,
                    spans: vec![span(10)],
                });
            }
            for far in peers(node) {
                let spoke = node.max(far);
                let local = wire(site, spoke, node != 0);
                let remote = wire(site, spoke, far != 0);
                let mut peer = Neighbor::new(remote, Asn(asn(far)));
                peer.local_address = Some(local);
                peer.subnet = PeerSubnet::Connected(Prefix::new(local, 31));
                peer.activated.insert(Family::Ipv4Unicast);
                peer.spans.push(span(20 + far as u32));
                router.neighbors.insert(remote, peer);
                view.neighbors
                    .entry(name.clone())
                    .or_default()
                    .insert(remote);
                if node == 0 {
                    input.sessions.push(Session {
                        a: SessionEnd {
                            device: name.clone(),
                            vrf: VRF.into(),
                            neighbor: remote,
                        },
                        b: SessionEnd {
                            device: device(site, far),
                            vrf: VRF.into(),
                            neighbor: local,
                        },
                    });
                }
            }
            input.processes.push(router);
        }
        Self { site, input, view }
    }
}

struct Domain {
    plan: Plan,
    result: BgpResult,
}

impl Domain {
    fn solve(plan: Plan, previous: Option<&Self>) -> Self {
        let result = if let Some(old) = previous {
            compute_on(
                &plan.input,
                &plan.view,
                &BaseBgp {
                    input: &old.plan.input,
                    igp: &old.plan.view,
                    result: &old.result,
                },
            )
        } else {
            compute(&plan.input, &plan.view)
        }
        .expect("eBGP calculation");
        Self { plan, result }
    }

    // Independent path oracle. Each remote LAN has just one origin. A spoke
    // reaches another spoke through exactly two autonomous systems.
    fn verify(&self, event: Event) {
        let site = self.plan.site;
        assert_eq!(self.result.worst, ConvergenceKind::Converged);
        let mut count = 0;
        for node in 0..ROUTERS {
            let name = device(site, node);
            for owner in 0..ROUTERS {
                let key = RouteKey::unicast(lan(site, owner));
                let route = self.result.routes.route(&name, VRF, &key);
                if event.withdrawn(site, owner) {
                    assert!(route.is_none(), "retained withdrawal on {name}");
                    continue;
                }
                count += 1;
                let Some(RouteState::Selected(path)) = route.as_deref() else {
                    panic!("missing selection on {name} for {key:?}");
                };
                assert_eq!(path.multipath().count(), 1);
                let expected = if node == owner {
                    vec![]
                } else if node == 0 || owner == 0 {
                    vec![asn(owner)]
                } else {
                    vec![asn(0), asn(owner)]
                };
                assert_eq!(path.best.as_path, AsPath::sequence(&expected));
                if node != owner {
                    let hop = if node == 0 {
                        wire(site, owner, true)
                    } else {
                        wire(site, node, false)
                    };
                    assert_eq!(path.best.next_hop, Some(hop));
                }
            }
        }
        assert_eq!(self.result.routes.len(), count);
    }
}

fn firewall(b: &mut TwinBuilder, dev: &Dev) {
    let ports: Vec<_> = (1..ROUTERS).map(|p| format!("p{p}")).collect();
    let mut zones: Vec<_> = ports.iter().map(|p| (p.as_str(), "access")).collect();
    zones.push(("lan", "dmz"));
    b.add(dev.zone("source", ZoneRole::Source, &zones, "session-lookup", 40))
        .add(dev.session_lookup("route"))
        .add(dev.zone("destination", ZoneRole::Destination, &zones, "policy", 60));
    let rules = (1..=RULES)
        .map(|i| {
            let (port, action) = if i == RULES {
                (443, RuleAction::Permit)
            } else {
                (10_000 + i, RuleAction::Deny)
            };
            let line = u32::from(i) + 100;
            (
                ZoneScope::between("access", "dmz"),
                rule(
                    &i.to_string(),
                    with_proto_dport(MatchFields::any(), PROTO_TCP, port),
                    action,
                    dev.span(line, line),
                ),
            )
        })
        .collect();
    b.add(FirewallPolicy::new(
        dev.meta("policy", 100, 160),
        "access-to-dmz".into(),
        rules,
        RuleAction::Deny,
        dev.id("session-commit"),
    ))
    .add(dev.session_commit("nexthop"));
}

fn router(
    b: &mut TwinBuilder,
    site: usize,
    node: usize,
    mut candidates: Vec<Candidate>,
    event: Event,
) -> usize {
    let name = device(site, node);
    let dev = Dev::new(&name, generic_router());
    let first = if node == 0 { "source" } else { "route" };
    let after = if node == 0 { "destination" } else { "nexthop" };
    b.add(dev.vrf(&[], first, 1));
    if node == 0 {
        firewall(b, &dev);
    }
    let mut next = dev.nexthop(&[], &[], 80);
    let mut port = |iface: &str, prefix, peer: Option<&str>, line| {
        b.add(dev.ingress(iface, "vrf", line)).add(dev.egress(
            iface,
            EgressMode::Routed,
            peer.map(|p| (p, Some(100))),
            line,
        ));
        next.egress
            .insert(iface.into(), dev.id(&format!("out/{iface}")));
        candidates.push(Candidate::new(
            prefix,
            0,
            Route::new(
                RouteKind::Connected,
                vec![RouteNextHop {
                    interface: iface.into(),
                    gateway: None,
                    next: dev.id(after),
                }],
                vec![dev.span(line, line)],
            ),
        ));
    };
    port("lan", lan(site, node), None, 2);
    for far in peers(node) {
        let hop = wire(site, node.max(far), far != 0);
        let link = format!("p{far}");
        let other = device(site, far);
        let line = 200 + far as u32;
        port(
            &link,
            Prefix::new(hop, 31),
            Some(&format!("{other}/in/p{node}")),
            line,
        );
        next.neighbours.push(
            hop,
            Neighbour {
                interface: link.into(),
                target: NeighbourTarget::Link,
                owner: other,
                mac: None,
                spans: vec![dev.span(line, line)],
                assumption: None,
            },
        );
    }
    for n in 10..10 + HOSTS {
        let addr = address(site, node, n);
        let id = format!("{name}-h{n}");
        let mut h = endpoint(&id, &addr.to_string(), dev.id("in/lan"));
        let span = SourceSpan::row(format!("{name}.clients"), u32::from(n - 9));
        h.record.provenance = vec![span.clone()];
        if n == 10 {
            b.edge_interface(h.edge);
        }
        b.endpoint(h.endpoint).attachment(h.record);
        next.neighbours.push(
            addr.into(),
            Neighbour {
                interface: "lan".into(),
                target: NeighbourTarget::Endpoint(id.as_str().into()),
                owner: id,
                mac: None,
                spans: vec![span],
                assumption: None,
            },
        );
    }
    b.add(next);
    let fib = install_with_profile(candidates, ThroughDefault::DoesNotResolve, PROFILE);
    let mut expected = 1 + peers(node).len();
    for owner in 0..ROUTERS {
        if owner == node {
            continue;
        }
        let installed = fib.get(&lan(site, owner));
        if event.withdrawn(site, owner) {
            assert!(installed.is_none());
            continue;
        }
        let route = installed.expect("the route must resolve over its connected link");
        assert_eq!(route.kind, RouteKind::Learned(RouteProtocol::Bgp));
        let (iface, hop) = if node == 0 {
            (format!("p{owner}"), wire(site, owner, true))
        } else {
            ("p0".to_string(), wire(site, node, false))
        };
        assert_eq!(
            route.next_hops(),
            &[RouteNextHop {
                interface: iface.into(),
                gateway: Some(hop),
                next: dev.id(after),
            }]
        );
        assert!(!route.spans.is_empty());
        expected += 1;
    }
    assert_eq!(fib.len(), expected);
    b.add(RouteLookup {
        meta: dev.meta("route", 3, 10),
        tables: BTreeMap::from([(VRF.into(), fib)]),
        fallback: None,
        local: None,
    });
    expected
}

pub struct Model {
    domains: Vec<Arc<Domain>>,
    pub loaded: Loaded,
    pub event: Event,
    pub rows: usize,
}

impl Model {
    pub fn build(sites: usize, event: Event, previous: Option<&Self>) -> Self {
        let started = Instant::now();
        let method = if previous.is_some() { "held" } else { "full" };
        let plans: Vec<_> = stage(event, method, "inputs", || {
            (0..sites)
                .map(|site| {
                    let same = previous.is_some_and(|old| {
                        (0..ROUTERS).all(|node| {
                            event.withdrawn(site, node) == old.event.withdrawn(site, node)
                        })
                    });
                    (!same).then(|| Plan::new(site, event))
                })
                .collect()
        });
        let changed = plans.iter().flatten().count();
        let domains: Vec<_> = stage(event, method, "convergence", || {
            plans
                .into_iter()
                .enumerate()
                .map(|(index, plan)| {
                    let prior = previous.map(|old| &old.domains[index]);
                    match plan {
                        Some(plan) => Arc::new(Domain::solve(plan, prior.map(Arc::as_ref))),
                        None => Arc::clone(prior.unwrap()),
                    }
                })
                .collect()
        });
        let mut selections = 0;
        let mut rounds = 0;
        for domain in &domains {
            domain.verify(event);
            selections += domain.result.routes.len();
            rounds += domain.result.groups.iter().map(|g| g.rounds).sum::<usize>();
        }
        let (builder, rows) = stage(event, method, "install_and_policy", || {
            let mut builder = TwinBuilder::new();
            let mut rows = 0;
            for d in &domains {
                let mut candidates = install_candidates(&d.result, &d.plan.input.processes);
                let site = d.plan.site;
                for node in 0..ROUTERS {
                    let routes = candidates
                        .remove(&(device(site, node), VRF.into()))
                        .unwrap_or_default();
                    rows += router(&mut builder, site, node, routes, event);
                }
                assert!(candidates.is_empty());
            }
            if let Some(old) = previous {
                builder.share_twin(&old.loaded.twin);
            }
            (builder, rows)
        });
        let twin = stage(event, method, "twin", || builder.build().unwrap());
        assert_eq!(twin.device_count(), ROUTERS * sites);
        assert_eq!(
            twin.endpoints().count(),
            ROUTERS * sites * usize::from(HOSTS)
        );
        assert_eq!(twin.attachments().len(), twin.endpoints().count());
        if !capped::COUNT.load(Ordering::Relaxed) && !readers::ACTIVE.load(Ordering::Relaxed) {
            println!(
                "event={event:?} method={method} phase=checked_build ns={}",
                started.elapsed().as_nanos()
            );
        }
        println!(
            "event={event:?} method={method} sites={sites} recomputed_sites={changed} selections={selections} imported={} installed={rows} retained_group_rounds={rounds}",
            rows - sites * (ROUTERS + 2 * (ROUTERS - 1))
        );
        Self {
            domains,
            loaded: loaded(twin),
            event,
            rows,
        }
    }

    pub fn agree(&self, other: &Self) {
        assert_eq!(self.event, other.event);
        assert_eq!(self.rows, other.rows);
        assert_eq!(self.domains.len(), other.domains.len());
        for (a, b) in self.domains.iter().zip(&other.domains) {
            assert_eq!(a.plan.input, b.plan.input);
            assert_eq!(a.result, b.result);
        }
        let (a, b) = (&self.loaded.twin, &other.loaded.twin);
        assert_eq!(
            a.endpoints().collect::<Vec<_>>(),
            b.endpoints().collect::<Vec<_>>()
        );
        assert_eq!(a.attachments(), b.attachments());
        assert_eq!(a.functions().count(), b.functions().count());
        for (x, y) in a.functions().zip(b.functions()) {
            assert_eq!(x.id(), y.id());
            assert!(
                x.same(y.as_ref()) && y.same(x.as_ref()),
                "changed function {}",
                x.id()
            );
        }
    }
}

fn loaded(twin: Twin) -> Loaded {
    Loaded {
        twin,
        identity: TwinJson::builtin("combined").unwrap(),
        coverage: Default::default(),
        bgp: Default::default(),
        facts: Default::default(),
        seen: Vec::new(),
        fabric: Default::default(),
        guests: Vec::new(),
        mtu: Default::default(),
        guard: Default::default(),
        unguarded: Default::default(),
        validation: Default::default(),
        ospf_guard: Default::default(),
        tables: Default::default(),
        source: None,
        previews: Vec::new(),
        control: Default::default(),
        links: Default::default(),
        channels: Default::default(),
        member_links: Default::default(),
        scenario_base: Default::default(),
    }
}
