//! The check of the filters of a scenario on the packets of the BGP
//! sessions with both ends in the twin.
//!
//! The check runs the packets of a session on 2 twins with the collected
//! route tables: the twin of the base and the twin with the source layers.
//! A packet starts at the interface that receives it from its sender, and
//! the twin starts no packet at a device. A connection that one end opens
//! has 2 classes of packets:
//!
//! - the packets of the end that opens it, to the port 179, with the flag
//!   SYN
//! - the packets of the other end, from the port 179, with the flags SYN and
//!   ACK
//!
//! The result of a class is `Deliver` if each packet arrives at the device
//! of the other end, `Drop` if a function drops each packet, and not known
//! in each other case.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{
    Destination, Fragment, PROTO_TCP, PacketSet, Prefix, SetSpec, SourceSpan, Verdict,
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

/// The rules of the filters of a vendor for the check.
#[derive(Debug)]
pub struct FilterRules {
    /// True if no filter of the vendor keeps the state of a connection. A
    /// drop of a packet from the port 179 is then a drop of each such
    /// packet.
    pub stateless: bool,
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

/// The result of the check of a session.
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

/// The inputs of the check.
pub struct Check<'a> {
    /// The twin of the base.
    pub base: &'a Twin,
    /// The twin with the source layers.
    pub now: &'a Twin,
    pub changed: &'a BTreeMap<String, Changed>,
    /// The computed route table of each device and VRF of the base.
    pub igp: &'a BTreeMap<(String, String), IgpTable>,
    /// The rules of the vendor of a device.
    pub rules: &'a dyn Fn(&str) -> Option<&'static FilterRules>,
    /// True if the config of a device has a line with the word
    /// [`FilterRules::open_mode`].
    pub open_mode: &'a dyn Fn(&str) -> bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Deliver,
    Drop,
    Other,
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
    /// True if the twin with the source layers drops each packet of the
    /// class, also with the state of a connection.
    dropped: bool,
    /// The devices with a changed filter on the steps.
    devices: BTreeSet<String>,
}

impl Class {
    fn changed(&self) -> bool {
        self.touched && (self.base != self.now || self.now == Kind::Other)
    }
}

impl Check<'_> {
    fn run(&self, twin: &Twin, at: &[(String, String)], spec: &SetSpec, to: &str) -> Seen {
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
            for b in a.branches() {
                let on = |s: &&rsim_core::TraceStep| s.device.as_ref().map(ToString::to_string);
                seen.devices.extend(b.steps.iter().filter_map(on));
                kinds.insert(match b.verdict {
                    Verdict::Deliver(Destination::Device(d)) if d.to_string() == to => {
                        Kind::Deliver
                    }
                    Verdict::Drop(_) => match b.steps.last().and_then(on) {
                        Some(d) => {
                            seen.drops.insert(d);
                            Kind::Drop
                        }
                        None => Kind::Other,
                    },
                    _ => Kind::Other,
                });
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
    fn receiver(&self, gateway: IpAddr, device: Option<&str>) -> Option<(String, String)> {
        let mut found = BTreeSet::new();
        for ((d, _), t) in self.igp {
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
    /// of the device `peer`, and true if the route of `x` is connected.
    /// The list is empty if an interface is not known.
    fn hops(&self, x: &SessionEnd, peer: &str, to: IpAddr) -> (Vec<(String, String)>, bool) {
        let table = self.igp.get(&(x.device.clone(), x.vrf.clone()));
        let Some((_, route)) = table.and_then(|t| t.lookup(to)) else {
            return (Vec::new(), false);
        };
        if route.kind == RouteKind::Connected {
            return (self.receiver(to, Some(peer)).into_iter().collect(), true);
        }
        let mut out = BTreeSet::new();
        for h in route.next_hops() {
            match h.gateway.and_then(|g| self.receiver(g, None)) {
                Some(at) => out.insert(at),
                None => return (Vec::new(), false),
            };
        }
        (out.into_iter().collect(), false)
    }

    /// The class of the packets from `from` to `to` at the interfaces `at`.
    fn class(
        &self,
        at: &[(String, String)],
        from: IpAddr,
        to: (&str, IpAddr),
        opens: bool,
    ) -> Class {
        let host = |a: IpAddr| Prefix::new(a, if a.is_ipv4() { 32 } else { 128 });
        let (src_port, dst_port, flags) = if opens {
            (CLIENT, (BGP, BGP), SYN)
        } else {
            ((BGP, BGP), CLIENT, SYN_ACK)
        };
        let spec = SetSpec {
            src_ip: Some(vec![host(from)]),
            dst_ip: Some(vec![host(to.1)]),
            protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
            src_port: Some(vec![src_port]),
            dst_port: Some(vec![dst_port]),
            tcp_flags: Some(vec![(flags, flags)]),
            fragment: Some(vec![Fragment::Unfragmented]),
            ..SetSpec::default()
        };
        let base = self.run(self.base, at, &spec, to.0);
        let now = self.run(self.now, at, &spec, to.0);
        let devices: BTreeSet<String> = base
            .devices
            .union(&now.devices)
            .filter(|d| self.changed.contains_key(*d))
            .cloned()
            .collect();
        let stateless = |d: &String| (self.rules)(d).is_some_and(|r| r.stateless);
        Class {
            dropped: now.kind == Kind::Drop && (opens || now.drops.iter().all(stateless)),
            base: base.kind,
            now: now.kind,
            touched: at.is_empty() || !devices.is_empty(),
            devices,
        }
    }

    /// The check of one session. `None` for a session with no change.
    fn session(&self, s: &Session) -> Option<FilterCheck> {
        let (a, b) = (&s.a, &s.b);
        // The address of each end is the neighbour address of the other end.
        let (addr_a, addr_b) = (b.neighbor, a.neighbor);
        let (at_b, direct_a) = self.hops(a, &b.device, addr_b);
        let (at_a, direct_b) = self.hops(b, &a.device, addr_a);
        let ends = [&a.device, &b.device];
        if direct_a && direct_b && !ends.iter().any(|d| self.changed.contains_key(*d)) {
            return None;
        }
        // The connection that `a` opens, then the connection that `b` opens.
        let opened = [
            [
                self.class(&at_b, addr_a, (&b.device, addr_b), true),
                self.class(&at_a, addr_b, (&a.device, addr_a), false),
            ],
            [
                self.class(&at_a, addr_b, (&a.device, addr_a), true),
                self.class(&at_b, addr_a, (&b.device, addr_b), false),
            ],
        ];
        let own = ends
            .iter()
            .any(|d| self.changed.get(*d).is_some_and(|c| c.own));
        let classes = || opened.iter().flatten();
        if !own && !classes().any(Class::changed) {
            return None;
        }
        let mut devices: BTreeSet<&String> = classes().flat_map(|c| &c.devices).collect();
        devices.extend(ends.iter().filter(|d| self.changed.contains_key(**d)));
        let spans: Vec<SourceSpan> = devices
            .iter()
            .filter_map(|d| self.changed.get(*d))
            .flat_map(|c| c.spans.clone())
            .collect();
        let check = |down: bool, text: &str| {
            Some(FilterCheck {
                session: s.clone(),
                down,
                text: text.to_string(),
                spans: spans.clone(),
            })
        };
        let open = |c: &[Class; 2]| c.iter().all(|x| x.now == Kind::Deliver);
        let shut = |c: &[Class; 2]| c.iter().any(|x| x.dropped);
        if opened.iter().all(shut) {
            return if opened.iter().any(|c| c[0].base == Kind::Deliver) {
                check(true, "")
            } else {
                check(false, "the twin of the base does not deliver the packets")
            };
        }
        if own {
            return check(
                false,
                "the filters of the packets of the device itself changed",
            );
        }
        match opened.iter().filter(|c| open(c)).count() {
            2 => None,
            1 if !ends.iter().any(|d| (self.open_mode)(d)) => None,
            1 => check(false, "the end that opens the connection is not read"),
            _ => check(false, "the result of the filters is not known"),
        }
    }

    /// The check of each session, in the order of the sessions.
    pub fn sessions(&self, sessions: &[Session]) -> Vec<FilterCheck> {
        sessions.iter().filter_map(|s| self.session(s)).collect()
    }
}
