//! The check of the filters of a scenario on the packets of the BGP
//! sessions and the OSPF adjacencies between devices of the twin.
//!
//! The check runs the packets of a session on 2 twins with the collected
//! route tables: the twin of the base and the twin with the source layers.
//! A packet starts at the interface that receives it from its sender, and
//! the twin starts no packet at a device.
//!
//! A BGP connection that one end opens has 2 classes of packets:
//!
//! - the packets of the end that opens it, to the port 179, with the flag
//!   SYN
//! - the packets of the other end, from the port 179, with the flags SYN and
//!   ACK
//!
//! An OSPFv2 adjacency has 2 classes of packets in each direction: the
//! packets to 224.0.0.5 and the packets to the address of the neighbour.
//! BFD has the packets to the UDP ports 3784 and 3785.
//!
//! A BGP session that the base does not have runs only on the twin with the
//! source layers, with the route tables of the pass with the source layers.
//! The filters take it down when they drop each connection. It comes up
//! when one connection delivers its 2 classes, and else it is not decided.
//!
//! The result of a class is `Deliver` if each packet arrives at the device
//! of the other end, `Drop` if a function drops each packet, and not known
//! in each other case. A packet of a session or an adjacency of the base
//! that ends at the function [`crate::nxos::lower::LOCAL_GATE`],
//! [`crate::nxos::lower::LOCAL_RESIDUAL`] or
//! [`crate::nxos::lower::LOCAL_POLICER`] of the device of the other end
//! arrives at that device. A packet of a session
//! that the base does not have and that ends there is not known. A layer
//! that changes a stanza of [`FilterRules::own_packets`] leaves the session
//! and the adjacencies of the device not decided. A packet to 224.0.0.5 arrives when it gets to the
//! route lookup of the device. A class with no step, for example at an
//! interface with no ingress function, is not known.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rsim_core::{
    Destination, Fragment, FunctionKind, PROTO_TCP, PROTO_UDP, PacketSet, Prefix, SetSpec,
    SourceSpan, Verdict,
};
use rsim_engine::{Executor, Query, Twin};
use rsim_functions::RouteKind;
use rsim_routing::bgp::{Session, SessionEnd};

use crate::bgp_build::IgpTable;

/// The port of BGP.
const BGP: u16 = 179;
/// The ports of the end that opens a connection.
const CLIENT: (u16, u16) = (1024, 65535);
const SYN: u8 = 0x02;
const SYN_ACK: u8 = 0x12;
const PROTO_OSPF: u8 = 89;
/// The address of all OSPFv2 routers.
const ALL_OSPF: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
/// The address of all OSPFv3 routers.
const ALL_OSPF_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5);
/// The ports of the BFD control packets and the BFD echo packets.
const BFD: [u16; 2] = [3784, 3785];
/// The source ports of BFD.
const BFD_SOURCE: (u16, u16) = (49152, 65535);

const NOT_KNOWN: &str = "the result of the filters is not known";

/// The session or interface whose BFD configuration is queried.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BfdScope {
    BgpNeighbor(IpAddr),
    OspfInterface { name: String, ipv4: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BfdResult {
    Unaffected,
    Down,
    Unknown,
}

/// The rules of the filters of a vendor for the check.
#[derive(Debug)]
pub struct FilterRules {
    /// True if no filter of the vendor keeps the state of a connection. A
    /// drop of a packet from the port 179 is then a drop of each such
    /// packet.
    pub stateless: bool,
    /// True if the filters of a packet to the device are before its route
    /// lookup. The check then evaluates them on a packet to 224.0.0.5.
    pub before_route: bool,
    /// The paths of the stanzas that can filter the packets of the device
    /// itself, as paths of [`crate::coverage::Entry`]. The twin does not
    /// evaluate them on those packets.
    pub own_packets: &'static [&'static str],
    /// The stanzas with which the device filters its own packets. With no
    /// path, a stanza of `own_packets` is enough.
    pub own_packets_with: &'static [&'static str],
    /// The word of a line that selects the end that opens the connection.
    pub open_mode: &'static str,
}

/// A device with a layer that changes a filter.
#[derive(Clone, Debug, Default)]
pub struct Changed {
    /// The spans of the layers.
    pub spans: Vec<SourceSpan>,
    /// True if a layer changes a filter of the packets of the device
    /// itself.
    pub own: bool,
}

/// The result of the check of a BGP session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterCheck {
    pub session: Session,
    /// True for a session that the filters take down. False for a session
    /// whose state the check does not decide.
    pub down: bool,
    /// The reason of a session that is not decided.
    pub text: String,
    /// The spans of the layers that change a filter on the packets of the
    /// session.
    pub spans: Vec<SourceSpan>,
}

/// An OSPFv2 interface of the base that is up and not passive.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OspfPort {
    pub device: String,
    pub interface: String,
    pub address: IpAddr,
    pub len: u8,
}

/// The result of the check of an OSPF adjacency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdjacencyCheck {
    /// The device and the interface of each end.
    pub ends: [(String, String); 2],
    /// True for an adjacency that the filters take down. False for an
    /// adjacency whose state the check does not decide.
    pub down: bool,
    /// The reason of an adjacency that is not decided.
    pub text: String,
    pub spans: Vec<SourceSpan>,
}

/// The inputs of the check.
pub struct Check<'a> {
    /// The twin of the base.
    pub base: &'a Twin,
    /// The twin with the source layers.
    pub now: &'a Twin,
    pub changed: &'a BTreeMap<String, Changed>,
    /// The computed route table of each device and VRF of the base.
    pub igp: &'a BTreeMap<(String, String), IgpTable>,
    /// The computed route table of each device and VRF with the source
    /// layers.
    pub now_igp: &'a BTreeMap<(String, String), IgpTable>,
    /// The rules of the vendor of a device.
    pub rules: &'a dyn Fn(&str) -> Option<&'static FilterRules>,
    /// True if a key of the config of a device has the word.
    pub word: &'a dyn Fn(&str, &str) -> bool,
    /// True if BFD is configured on the device for the given BGP neighbor or
    /// OSPF interface.
    pub bfd: &'a dyn Fn(&str, &BfdScope) -> bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Deliver,
    Drop,
    Other,
}

/// Where a packet of a class arrives.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arrival {
    /// The delivery to the device.
    Device,
    /// The route lookup of the device.
    RouteLookup,
}

/// The result of a class of packets on one twin.
struct Seen {
    kind: Kind,
    /// The devices of the steps.
    devices: BTreeSet<String>,
    /// The devices that drop a packet.
    drops: BTreeSet<String>,
}

/// The result of a class of packets on the 2 twins.
struct Class {
    base: Kind,
    now: Kind,
    /// True if a step of the class is on a device with a changed filter.
    touched: bool,
    /// True if each device that drops a packet in the twin with the source
    /// layers has filters with no state.
    stateless: bool,
    /// The devices with a changed filter on the steps.
    devices: BTreeSet<String>,
}

impl Class {
    fn changed(&self) -> bool {
        self.touched && (self.base != self.now || self.now == Kind::Other)
    }
}

fn host(a: IpAddr) -> Prefix {
    Prefix::host(a)
}

/// The packets of a BGP connection from `from` to `to`: of the end that
/// opens it, or of the other end.
fn tcp(from: IpAddr, to: IpAddr, opens: bool) -> SetSpec {
    let (src_port, dst_port, flags) = if opens {
        (CLIENT, (BGP, BGP), SYN)
    } else {
        ((BGP, BGP), CLIENT, SYN_ACK)
    };
    SetSpec {
        src_ip: Some(vec![host(from)]),
        dst_ip: Some(vec![host(to)]),
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
        src_port: Some(vec![src_port]),
        dst_port: Some(vec![dst_port]),
        tcp_flags: Some(vec![(flags, flags)]),
        fragment: Some(vec![Fragment::Unfragmented]),
        ..SetSpec::default()
    }
}

fn ospf(from: IpAddr, to: IpAddr) -> SetSpec {
    SetSpec {
        src_ip: Some(vec![host(from)]),
        dst_ip: Some(vec![host(to)]),
        protocol: Some(vec![(PROTO_OSPF, PROTO_OSPF)]),
        fragment: Some(vec![Fragment::Unfragmented]),
        ..SetSpec::default()
    }
}

fn bfd(from: IpAddr, to: IpAddr, port: u16) -> SetSpec {
    SetSpec {
        src_ip: Some(vec![host(from)]),
        dst_ip: Some(vec![host(to)]),
        protocol: Some(vec![(PROTO_UDP, PROTO_UDP)]),
        src_port: Some(vec![BFD_SOURCE]),
        dst_port: Some(vec![(port, port)]),
        fragment: Some(vec![Fragment::Unfragmented]),
        ..SetSpec::default()
    }
}

impl Seen {
    fn observe(
        &mut self,
        nodes: &[rsim_engine::ExecNode],
        to: &str,
        arrival: Arrival,
        local_gate: bool,
        gates: &[String],
        kinds: &mut BTreeSet<Kind>,
    ) {
        // A shared suffix may be reached both through and around the lookup.
        let mut pending = vec![(0, false)];
        let mut visited = vec![[false; 2]; nodes.len()];
        while let Some((index, prior)) = pending.pop() {
            if std::mem::replace(&mut visited[index][usize::from(prior)], true) {
                continue;
            }
            for edge in &nodes[index].edges {
                let step = &edge.step;
                let device = step.device.as_ref().map(ToString::to_string);
                self.devices.extend(device.iter().cloned());
                let lookup = prior
                    || (step.kind == FunctionKind::RouteLookup && device.as_deref() == Some(to));
                if let Some(next) = edge.next {
                    pending.push((next, lookup));
                    continue;
                }
                let gated = gates.iter().any(|g| step.function.as_str() == g);
                kinds.insert(match edge.end.as_ref().map(|end| &end.verdict) {
                    _ if arrival == Arrival::RouteLookup && lookup => Kind::Deliver,
                    _ if arrival == Arrival::Device && local_gate && gated => Kind::Deliver,
                    Some(Verdict::Deliver(Destination::Device(d)))
                        if arrival == Arrival::Device && d.as_str() == to =>
                    {
                        Kind::Deliver
                    }
                    Some(Verdict::Drop(_)) => match device {
                        Some(d) => {
                            self.drops.insert(d);
                            Kind::Drop
                        }
                        None => Kind::Other,
                    },
                    _ => Kind::Other,
                });
            }
        }
    }
}

impl Check<'_> {
    fn run(
        &self,
        twin: &Twin,
        at: &[(String, String)],
        spec: &SetSpec,
        to: &str,
        arrival: Arrival,
        local_gate: bool,
    ) -> Seen {
        let mut kinds = BTreeSet::new();
        let mut seen = Seen {
            kind: Kind::Other,
            devices: BTreeSet::new(),
            drops: BTreeSet::new(),
        };
        for (device, interface) in at {
            let arena = twin.arena(None);
            let q = Query::set(PacketSet::from_spec(&arena, spec))
                .with_ingress(device.as_str(), interface.as_str())
                .without_reply();
            let Ok(a) = Executor::new(twin).run(&q) else {
                kinds.insert(Kind::Other);
                continue;
            };
            let gates = [
                format!("{to}/{}", crate::nxos::lower::LOCAL_GATE),
                format!("{to}/{}", crate::nxos::lower::LOCAL_RESIDUAL),
                format!("{to}/{}", crate::nxos::lower::LOCAL_POLICER),
            ];
            for run in &a.runs {
                let rsim_engine::RunBody::Walked(nodes) = &run.body else {
                    kinds.insert(Kind::Other);
                    continue;
                };
                seen.observe(nodes, to, arrival, local_gate, &gates, &mut kinds);
            }
        }
        if let (Some(k), 1) = (kinds.first(), kinds.len()) {
            seen.kind = *k;
        }
        seen
    }

    /// The interface that receives a packet to the address `gateway` on
    /// the network of that address: the interface of the connected route of
    /// the address, at the device with the address. `device` limits the
    /// devices. `None` if not exactly 1 device has the address.
    fn receiver(
        tables: &BTreeMap<(String, String), IgpTable>,
        gateway: IpAddr,
        device: Option<&str>,
    ) -> Option<(String, String)> {
        let mut found = BTreeSet::new();
        for ((d, _), t) in tables {
            if device.is_some_and(|x| x != d) {
                continue;
            }
            let owns = t
                .lookup(gateway)
                .is_some_and(|(p, r)| r.kind == RouteKind::Local && p == Prefix::host(gateway));
            if !owns {
                continue;
            }
            let port = t
                .routes
                .iter()
                .filter(|(p, r)| r.kind == RouteKind::Connected && p.contains(gateway))
                .max_by_key(|(p, _)| p.len())
                .and_then(|(_, r)| r.next_hops().first())
                .map(|h| h.interface.to_string())?;
            found.insert((d.clone(), port));
        }
        match found.len() {
            1 => found.pop_first(),
            _ => None,
        }
    }

    /// The interfaces that receive the packets of `x` to the address `to`
    /// of the device `peer` by the route tables `tables`, and true if the
    /// route of `x` is connected. The list is empty if an interface is not
    /// known.
    fn hops(
        tables: &BTreeMap<(String, String), IgpTable>,
        x: &SessionEnd,
        peer: &str,
        to: IpAddr,
    ) -> (Vec<(String, String)>, bool) {
        let table = tables.get(&(x.device.clone(), x.vrf.clone()));
        let Some((_, route)) = table.and_then(|t| t.lookup(to)) else {
            return (Vec::new(), false);
        };
        if route.kind == RouteKind::Connected {
            return (
                Self::receiver(tables, to, Some(peer)).into_iter().collect(),
                true,
            );
        }
        let mut out = BTreeSet::new();
        for h in route.next_hops() {
            match h.gateway.and_then(|g| Self::receiver(tables, g, None)) {
                Some(at) => out.insert(at),
                None => return (Vec::new(), false),
            };
        }
        (out.into_iter().collect(), false)
    }

    /// The class of the packets `spec` to the device `to` at the interfaces
    /// `at`.
    fn class(&self, at: &[(String, String)], spec: &SetSpec, to: &str, arrival: Arrival) -> Class {
        let base = self.run(self.base, at, spec, to, arrival, true);
        let now = self.run(self.now, at, spec, to, arrival, true);
        // The devices of the steps, the devices of the interfaces and the
        // device of the other end, with a changed filter.
        let to = to.to_string();
        let devices: BTreeSet<String> = base
            .devices
            .union(&now.devices)
            .chain(at.iter().map(|(d, _)| d))
            .chain(std::iter::once(&to))
            .filter(|d| self.changed.contains_key(*d))
            .cloned()
            .collect();
        let stateless = |d: &String| (self.rules)(d).is_some_and(|r| r.stateless);
        Class {
            stateless: now.drops.iter().all(stateless),
            base: base.kind,
            now: now.kind,
            touched: !devices.is_empty(),
            devices,
        }
    }

    /// The spans of the layers of the devices.
    fn spans(&self, devices: &BTreeSet<String>) -> Vec<SourceSpan> {
        devices
            .iter()
            .filter_map(|d| self.changed.get(d))
            .flat_map(|c| c.spans.clone())
            .collect()
    }

    /// BGP fast detection requires both endpoints. A one-sided configuration
    /// cannot take an established BGP session down when an ACL changes.
    /// OSPF interface checks retain their separate activation rule.
    fn bfd_changed(
        &self,
        scopes: [(&str, BfdScope); 2],
        ends: [(&str, IpAddr); 2],
        at: [&[(String, String)]; 2],
        devices: &mut BTreeSet<String>,
    ) -> BfdResult {
        let enabled = |(d, s): &(&str, BfdScope)| (self.bfd)(d, s);
        let active = match scopes[0].1 {
            BfdScope::BgpNeighbor(_) => scopes.iter().all(enabled),
            BfdScope::OspfInterface { .. } => scopes.iter().any(enabled),
        };
        if !active {
            return BfdResult::Unaffected;
        }
        let mut blocked = false;
        let mut changed = false;
        for (from, to) in [(0, 1), (1, 0)] {
            for port in BFD {
                let spec = bfd(ends[from].1, ends[to].1, port);
                let c = self.class(at[from], &spec, ends[to].0, Arrival::Device);
                if port == 3784 && c.base == Kind::Deliver && c.now == Kind::Drop {
                    blocked = true;
                }
                changed |= c.changed();
                devices.extend(c.devices);
            }
        }
        if blocked {
            BfdResult::Down
        } else if changed {
            BfdResult::Unknown
        } else {
            BfdResult::Unaffected
        }
    }

    /// The check of one session. `None` for a session with no change.
    fn session(&self, s: &Session) -> Option<FilterCheck> {
        let (a, b) = (&s.a, &s.b);
        // The address of each end is the neighbour address of the other end.
        let (addr_a, addr_b) = (b.neighbor, a.neighbor);
        let (at_b, direct_a) = Self::hops(self.igp, a, &b.device, addr_b);
        let (at_a, direct_b) = Self::hops(self.igp, b, &a.device, addr_a);
        let ends = [&a.device, &b.device];
        let direct = direct_a && direct_b;
        if direct && !ends.iter().any(|d| self.changed.contains_key(*d)) {
            return None;
        }
        let class = |at: &[(String, String)], from: IpAddr, to: (&String, IpAddr), opens: bool| {
            self.class(at, &tcp(from, to.1, opens), to.0, Arrival::Device)
        };
        // The connection that `a` opens, then the connection that `b` opens.
        let opened = [
            [
                class(&at_b, addr_a, (&b.device, addr_b), true),
                class(&at_a, addr_b, (&a.device, addr_a), false),
            ],
            [
                class(&at_a, addr_b, (&a.device, addr_a), true),
                class(&at_b, addr_a, (&b.device, addr_b), false),
            ],
        ];
        let own = ends
            .iter()
            .any(|d| self.changed.get(*d).is_some_and(|c| c.own));
        let classes = || opened.iter().flatten();
        let mut devices: BTreeSet<String> = classes().flat_map(|c| c.devices.clone()).collect();
        devices.extend(
            ends.iter()
                .filter(|d| self.changed.contains_key(**d))
                .map(|d| (*d).clone()),
        );
        let check = |down: bool, text: &str, devices: &BTreeSet<String>| {
            Some(FilterCheck {
                session: s.clone(),
                down,
                text: text.to_string(),
                spans: self.spans(devices),
            })
        };
        // The packets of the end that opens a connection have no state. A
        // drop of the packets of the other end is a drop of each such
        // packet only with no state in the filters.
        let shut =
            |c: &[Class; 2]| c[0].now == Kind::Drop || (c[1].now == Kind::Drop && c[1].stateless);
        let changed = classes().any(Class::changed);
        if (own || changed) && opened.iter().all(shut) {
            return if opened.iter().any(|c| c[0].base == Kind::Deliver) {
                check(true, "", &devices)
            } else {
                let text = "the twin of the base does not deliver the packets";
                check(false, text, &devices)
            };
        }
        if own {
            let text = "the filters of the packets of the device itself changed";
            return check(false, text, &devices);
        }
        if changed {
            let open = |c: &&[Class; 2]| c.iter().all(|x| x.now == Kind::Deliver);
            let one_end = |d: &String| (self.rules)(d).is_none_or(|r| (self.word)(d, r.open_mode));
            match opened.iter().filter(open).count() {
                2 => {}
                1 if !ends.iter().any(|d| one_end(d)) => {}
                1 => {
                    let text = "the end that opens the connection is not read";
                    return check(false, text, &devices);
                }
                _ => return check(false, NOT_KNOWN, &devices),
            }
        }
        if direct {
            match self.bfd_changed(
                [
                    (&a.device, BfdScope::BgpNeighbor(a.neighbor)),
                    (&b.device, BfdScope::BgpNeighbor(b.neighbor)),
                ],
                [(&a.device, addr_a), (&b.device, addr_b)],
                [&at_b, &at_a],
                &mut devices,
            ) {
                BfdResult::Unaffected => {}
                BfdResult::Down => return check(true, "", &devices),
                BfdResult::Unknown => return check(false, NOT_KNOWN, &devices),
            }
        }
        None
    }

    /// The check of each session, in the order of the sessions.
    pub fn sessions(&self, sessions: &[Session]) -> Vec<FilterCheck> {
        sessions.iter().filter_map(|s| self.session(s)).collect()
    }

    /// The check of a session that the base does not have, on the twin with
    /// the source layers and its route tables. `None` for a session whose
    /// packets the filters let through.
    fn new_session(&self, s: &Session) -> Option<FilterCheck> {
        let (a, b) = (&s.a, &s.b);
        let (addr_a, addr_b) = (b.neighbor, a.neighbor);
        let (at_b, direct_a) = Self::hops(self.now_igp, a, &b.device, addr_b);
        let (at_a, direct_b) = Self::hops(self.now_igp, b, &a.device, addr_a);
        let ends = [&a.device, &b.device];
        let run = |at: &[(String, String)], from: IpAddr, to: (&String, IpAddr), opens: bool| {
            self.run(
                self.now,
                at,
                &tcp(from, to.1, opens),
                to.0,
                Arrival::Device,
                false,
            )
        };
        // The connection that `a` opens, then the connection that `b` opens.
        let opened = [
            [
                run(&at_b, addr_a, (&b.device, addr_b), true),
                run(&at_a, addr_b, (&a.device, addr_a), false),
            ],
            [
                run(&at_a, addr_b, (&a.device, addr_a), true),
                run(&at_b, addr_a, (&b.device, addr_b), false),
            ],
        ];
        let mut devices: BTreeSet<String> = opened
            .iter()
            .flatten()
            .flat_map(|c| c.devices.iter().cloned())
            .chain(ends.iter().map(|d| (*d).clone()))
            .filter(|d| self.changed.contains_key(d))
            .collect();
        let check = |down: bool, text: &str, devices: &BTreeSet<String>| {
            Some(FilterCheck {
                session: s.clone(),
                down,
                text: text.to_string(),
                spans: self.spans(devices),
            })
        };
        let stateless = |c: &Seen| {
            c.drops
                .iter()
                .all(|d| (self.rules)(d).is_some_and(|r| r.stateless))
        };
        let shut = |c: &[Seen; 2]| {
            c[0].kind == Kind::Drop || (c[1].kind == Kind::Drop && stateless(&c[1]))
        };
        if opened.iter().all(shut) {
            return check(true, "", &devices);
        }
        if ends
            .iter()
            .any(|d| self.changed.get(*d).is_some_and(|c| c.own))
        {
            let text = "the filters of the packets of the device itself changed";
            return check(false, text, &devices);
        }
        let open = |c: &&[Seen; 2]| c.iter().all(|x| x.kind == Kind::Deliver);
        let one_end = |d: &String| (self.rules)(d).is_none_or(|r| (self.word)(d, r.open_mode));
        match opened.iter().filter(open).count() {
            2 => {}
            1 if !ends.iter().any(|d| one_end(d)) => {}
            1 => {
                let text = "the end that opens the connection is not read";
                return check(false, text, &devices);
            }
            _ => return check(false, NOT_KNOWN, &devices),
        }
        if direct_a
            && direct_b
            && (self.bfd)(&a.device, &BfdScope::BgpNeighbor(a.neighbor))
            && (self.bfd)(&b.device, &BfdScope::BgpNeighbor(b.neighbor))
        {
            let ends = [(&a.device, addr_a), (&b.device, addr_b)];
            let at = [&at_b, &at_a];
            let mut blocked = false;
            let mut unknown = false;
            for (from, to) in [(0, 1), (1, 0)] {
                for port in BFD {
                    let spec = bfd(ends[from].1, ends[to].1, port);
                    let c = self.run(
                        self.now,
                        at[from],
                        &spec,
                        ends[to].0,
                        Arrival::Device,
                        false,
                    );
                    devices.extend(
                        c.devices
                            .iter()
                            .filter(|d| self.changed.contains_key(*d))
                            .cloned(),
                    );
                    if port == 3784 && c.kind == Kind::Drop {
                        blocked = true;
                    } else if c.kind != Kind::Deliver {
                        unknown = true;
                    }
                }
            }
            if blocked {
                return check(true, "", &devices);
            }
            if unknown {
                return check(false, NOT_KNOWN, &devices);
            }
        }
        None
    }

    /// The check of each session of `sessions` that the base does not have,
    /// in the order of the sessions. The second list holds the sessions
    /// whose packets the filters let through.
    pub fn new_sessions(&self, sessions: &[Session]) -> (Vec<FilterCheck>, Vec<Session>) {
        let mut checks = Vec::new();
        let mut clear = Vec::new();
        for s in sessions {
            match self.new_session(s) {
                Some(c) => checks.push(c),
                None => clear.push(s.clone()),
            }
        }
        (checks, clear)
    }

    /// The check of the adjacency of 2 ports of one network. `pair` is true
    /// if the network has no other port.
    fn adjacency(&self, x: &OspfPort, y: &OspfPort, pair: bool) -> Option<AdjacencyCheck> {
        if ![x, y].iter().any(|p| self.changed.contains_key(&p.device)) {
            return None;
        }
        let mut devices: BTreeSet<String> = BTreeSet::new();
        let (mut blocked, mut changed) = (false, false);
        let at = |p: &OspfPort| vec![(p.device.clone(), p.interface.clone())];
        for (from, to) in [(x, y), (y, x)] {
            let at = at(to);
            let all_ospf = if from.address.is_ipv6() {
                IpAddr::V6(ALL_OSPF_V6)
            } else {
                IpAddr::V4(ALL_OSPF)
            };
            let hello = ospf(from.address, all_ospf);
            let hello = self.class(&at, &hello, &to.device, Arrival::RouteLookup);
            let unicast = ospf(from.address, to.address);
            let unicast = self.class(&at, &unicast, &to.device, Arrival::Device);
            // A device whose filters are after the route lookup gives no
            // result for a packet to 224.0.0.5 / ff02::5.
            let evaluated = (self.rules)(&to.device).is_some_and(|r| r.before_route);
            let own = self
                .changed
                .get(&to.device)
                .is_some_and(|c| !evaluated || c.own);
            blocked |= evaluated && hello.base == Kind::Deliver && hello.now == Kind::Drop;
            changed |= own || hello.changed() || unicast.changed();
            devices.extend(hello.devices);
            devices.extend(unicast.devices);
            if own {
                devices.insert(to.device.clone());
            }
        }
        let check = |down: bool, text: &str, devices: &BTreeSet<String>| {
            Some(AdjacencyCheck {
                ends: [x, y].map(|p| (p.device.clone(), p.interface.clone())),
                down,
                text: text.to_string(),
                spans: self.spans(devices),
            })
        };
        if blocked && pair {
            return check(true, "", &devices);
        }
        if blocked || changed {
            return check(false, NOT_KNOWN, &devices);
        }
        let (at_x, at_y) = (at(x), at(y));
        match self.bfd_changed(
            [
                (
                    &x.device,
                    BfdScope::OspfInterface {
                        name: x.interface.clone(),
                        ipv4: x.address.is_ipv4(),
                    },
                ),
                (
                    &y.device,
                    BfdScope::OspfInterface {
                        name: y.interface.clone(),
                        ipv4: y.address.is_ipv4(),
                    },
                ),
            ],
            [(&x.device, x.address), (&y.device, y.address)],
            [&at_y, &at_x],
            &mut devices,
        ) {
            BfdResult::Unaffected => None,
            BfdResult::Down if pair => check(true, "", &devices),
            BfdResult::Down | BfdResult::Unknown => check(false, NOT_KNOWN, &devices),
        }
    }

    /// The check of the OSPFv2 adjacency of each 2 ports of a network, in the
    /// order of the networks and the ports.
    pub fn adjacencies(&self, ports: &[OspfPort]) -> Vec<AdjacencyCheck> {
        let mut networks: BTreeMap<Prefix, Vec<&OspfPort>> = BTreeMap::new();
        for p in ports.iter().filter(|p| p.address.is_ipv4()) {
            networks
                .entry(Prefix::new(p.address, p.len))
                .or_default()
                .push(p);
        }
        let mut out = Vec::new();
        for members in networks.values_mut() {
            members.sort();
            members.dedup();
            for (i, x) in members.iter().enumerate() {
                for y in members[i + 1..].iter().filter(|y| y.device != x.device) {
                    out.extend(self.adjacency(x, y, members.len() == 2));
                }
            }
        }
        out
    }

    /// The check of each OSPFv3 adjacency between IPv6 OSPF interfaces
    /// connected by `links`.
    pub fn adjacencies_v3(
        &self,
        ports: &[OspfPort],
        links: &BTreeMap<(String, String), Vec<(String, String)>>,
    ) -> Vec<AdjacencyCheck> {
        let by_end: BTreeMap<(&str, &str), &OspfPort> = ports
            .iter()
            .filter(|p| p.address.is_ipv6())
            .map(|p| ((p.device.as_str(), p.interface.as_str()), p))
            .collect();
        let mut out = Vec::new();
        for (&(d, i), &x) in &by_end {
            let Some(far) = links.get(&(d.to_string(), i.to_string())) else {
                continue;
            };
            for (fd, fi) in far {
                if (d, i) >= (fd.as_str(), fi.as_str()) {
                    continue;
                }
                let Some(&y) = by_end.get(&(fd.as_str(), fi.as_str())) else {
                    continue;
                };
                if y.device == x.device {
                    continue;
                }
                let pair = far.len() == 1
                    && links
                        .get(&(fd.clone(), fi.clone()))
                        .is_some_and(|back| back.len() == 1);
                out.extend(self.adjacency(x, y, pair));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{
        Delay, Outcome, QosView, Reason, ReasonCode, RibGuardFlag, SetArena, TraceStep, Uniform,
    };
    use rsim_engine::{End, ExecEdge, ExecNode};

    #[test]
    fn a_join_retains_both_arrival_states() {
        let packets = PacketSet::from_spec(&SetArena::standalone(), &SetSpec::default());
        let edge = |kind, next: Option<usize>| {
            let reason = Reason::new(ReasonCode::Denied, "policy");
            ExecEdge {
                step: TraceStep {
                    function: "r1/filter".into(),
                    kind,
                    device: Some("r1".into()),
                    input: packets.clone(),
                    output: packets.clone(),
                    reason: reason.clone(),
                    outcome: next.map_or(Outcome::Drop, |_| Outcome::Forward("r1/filter".into())),
                    provenance: Vec::new(),
                    delay: Delay::zero(),
                    alternative: None,
                    flood_copy: None,
                    qos: QosView {
                        dscp: Uniform::Varies,
                        ecn: Uniform::Varies,
                        traffic_class: Default::default(),
                        drop_precedence: Default::default(),
                        queue: Default::default(),
                    },
                    rate_condition: None,
                    mtu: None,
                    assumption: None,
                    rib_guard: RibGuardFlag::NotApplicable,
                    reply_session: None,
                },
                next,
                end: next.is_none().then(|| End {
                    verdict: Verdict::Drop(reason),
                    ctx: Default::default(),
                    state: Default::default(),
                }),
            }
        };
        let node = |edges| ExecNode {
            function: "r1/filter".into(),
            edges,
        };
        let mut nodes = [
            node(vec![
                edge(FunctionKind::Ingress, Some(1)),
                edge(FunctionKind::Ingress, Some(2)),
            ]),
            node(vec![edge(FunctionKind::RouteLookup, Some(2))]),
            node(vec![edge(FunctionKind::AclMatch, None)]),
        ];
        for _ in 0..2 {
            let mut seen = Seen {
                kind: Kind::Other,
                devices: BTreeSet::new(),
                drops: BTreeSet::new(),
            };
            let mut kinds = BTreeSet::new();
            seen.observe(&nodes, "r1", Arrival::RouteLookup, false, &[], &mut kinds);
            assert_eq!(kinds, BTreeSet::from([Kind::Deliver, Kind::Drop]));
            nodes[0].edges.reverse();
        }
    }
}
