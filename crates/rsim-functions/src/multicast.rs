//! The multicast route lookup.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{
    AddrCond, Attr, Branch, Context, ContextAttr, Dependency, FloodCopy, FlowState, FunctionId,
    FunctionKind, InterfaceId, Mac, MatchFields, NetFunction, PacketSet, PortId, Prefix,
    ReasonCode, RulePredicate, SourceSpan, VrfId,
};

use crate::common::{Derived, Meta, push_nonempty};
use crate::forwarding::meta_methods;

/// One multicast route: an (S,G) route with a source, or a (*,G) route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McastRoute {
    pub source: Option<IpAddr>,
    pub group: Prefix,
    /// The incoming interface of the reverse path check.
    pub iif: Option<InterfaceId>,
    /// The outgoing interfaces with their next function, in the order of
    /// the copies. An unread output has no known interface or successor.
    pub oifs: Vec<Option<(InterfaceId, FunctionId)>>,
    pub spans: Vec<SourceSpan>,
}

/// Looks up the multicast routes of the VRF for packets to a multicast
/// group. A packet that passes the reverse path check gets one copy for
/// each outgoing interface, other than its incoming interface, with the
/// destination MAC of its group. The multicast route state is collected
/// state that changes with the traffic, so a packet with no route, or a
/// packet that only a (*,G) route matches and that fails its reverse path
/// check, is `Unknown`.
#[derive(Clone, Debug, PartialEq)]
pub struct MulticastLookup {
    pub meta: Meta,
    /// The routes of each VRF, the (S,G) routes before the (*,G) routes.
    pub routes: BTreeMap<VrfId, Vec<McastRoute>>,
    /// The function of the packets to a unicast destination. `None` gives
    /// them `Unknown`.
    pub unicast: Option<FunctionId>,
    /// The incoming interface of the reverse path check in place of the
    /// ingress interface, for a packet that the device sends itself.
    pub rpf_interface: Option<InterfaceId>,
    /// Why the routes are not known. With a reason, each multicast packet is
    /// `Unknown`.
    pub unknown: Option<String>,
    /// The predicate of each route of each VRF, built from `routes`.
    pub compiled: Derived<BTreeMap<VrfId, Vec<RulePredicate>>>,
}

impl MulticastLookup {
    fn compiled(&self) -> &BTreeMap<VrfId, Vec<RulePredicate>> {
        self.compiled.get_or_init(|| {
            self.routes
                .iter()
                .map(|(v, rs)| (v.clone(), rs.iter().map(McastRoute::predicate).collect()))
                .collect()
        })
    }
}

/// The predicate of the multicast destination ranges.
pub(crate) static MULTICAST: std::sync::LazyLock<RulePredicate> =
    std::sync::LazyLock::new(multicast);

/// The multicast destination ranges of IPv4 and IPv6.
fn multicast() -> RulePredicate {
    RulePredicate::exact(MatchFields {
        dst_ip: AddrCond::prefixes(&["224.0.0.0/4", "ff00::/8"]),
        ..MatchFields::any()
    })
}

/// The destination MAC of a multicast group: for IPv4 `01:00:5e` and the
/// low 23 bits of the group, for IPv6 `33:33` and the low 32 bits of the
/// group (RFC 2464 section 7).
pub fn group_mac(group: IpAddr) -> Option<Mac> {
    match group {
        IpAddr::V4(a) => {
            let o = a.octets();
            Some(Mac([0x01, 0x00, 0x5e, o[1] & 0x7f, o[2], o[3]]))
        }
        IpAddr::V6(a) => {
            let o = a.octets();
            Some(Mac([0x33, 0x33, o[12], o[13], o[14], o[15]]))
        }
    }
}

impl McastRoute {
    fn predicate(&self) -> RulePredicate {
        RulePredicate::exact(MatchFields {
            src_ip: match self.source {
                Some(s) => AddrCond::In(vec![Prefix::host(s)]),
                None => AddrCond::Any,
            },
            dst_ip: AddrCond::In(vec![self.group]),
            ..MatchFields::any()
        })
    }

    fn name(&self) -> String {
        match self.source {
            Some(s) => format!("({s}, {})", self.group),
            None => format!("(*, {})", self.group),
        }
    }
}

impl NetFunction for MulticastLookup {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::MulticastLookup);

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for s in self.routes.values().flatten().flat_map(|r| &r.spans) {
            f(s);
        }
    }

    fn requires(&self) -> Vec<ContextAttr> {
        let mut v = vec![ContextAttr::Vrf];
        if self.rpf_interface.is_none() {
            v.push(ContextAttr::IngressInterface);
        }
        v
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::EgressInterface]
    }
    /// The branch of the unicast packets keeps the context. The successor
    /// of that branch is not the successor of an outgoing interface.
    fn provides_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        if self.unicast.as_ref() == Some(next) {
            Vec::new()
        } else {
            self.provides()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        self.routes
            .keys()
            .map(|v| Dependency::RouteTable(self.meta.device.clone(), v.clone()))
            .collect()
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        std::iter::once(&*MULTICAST)
            .chain(self.compiled().values().flatten())
            .collect()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self
            .routes
            .values()
            .flatten()
            .flat_map(|r| r.oifs.iter().flatten().map(|o| o.1.clone()))
            .chain(self.unicast.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        self.apply_with_room(input, ctx, state, usize::MAX)
    }

    fn apply_bounded(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
    ) -> Option<Vec<Branch>> {
        let out = self.apply_with_room(input, ctx, state, room);
        self.meta.bounded(input, ctx, state, room, out)
    }
}

impl MulticastLookup {
    fn apply_with_room(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
    ) -> Vec<Branch> {
        let mut out = Vec::new();
        let s = input.split(&MULTICAST);
        let unicast = match &self.unicast {
            Some(next) => self.meta.forward(
                s.unmatched,
                next,
                ReasonCode::Passed,
                "a unicast destination",
                ctx.clone(),
                state,
            ),
            None => self.meta.unknown(
                s.unmatched,
                ReasonCode::IncompleteTable,
                "a unicast destination at a multicast lookup",
                ctx,
                state,
            ),
        };
        push_nonempty(&mut out, unicast);
        push_nonempty(
            &mut out,
            self.meta.unknown(
                s.uncertain,
                ReasonCode::UnknownAttribute,
                "destination address not known",
                ctx,
                state,
            ),
        );
        let mut rest = s.matched;
        if rest.is_empty() {
            return out;
        }
        if let Some(why) = &self.unknown {
            out.push(
                self.meta
                    .unknown(rest, ReasonCode::IncompleteTable, why.clone(), ctx, state),
            );
            return out;
        }
        let Some(vrf) = ctx.vrf.known() else {
            out.push(self.meta.unknown(
                rest,
                ReasonCode::UnknownAttribute,
                "VRF not known",
                ctx,
                state,
            ));
            return out;
        };
        let Some(incoming) = self
            .rpf_interface
            .as_ref()
            .or_else(|| ctx.ingress_interface.known())
        else {
            out.push(self.meta.unknown(
                rest,
                ReasonCode::UnknownAttribute,
                "ingress interface not known",
                ctx,
                state,
            ));
            return out;
        };
        let predicates = self.compiled().get(vrf);
        let routes = self.routes.get(vrf).map_or(&[][..], Vec::as_slice);
        // Keep route order for selection and every record for a conflicting key.
        let mut by_key = BTreeMap::<_, Vec<_>>::new();
        for row in routes {
            by_key.entry((row.source, row.group)).or_default().push(row);
        }
        for (i, r) in routes.iter().enumerate() {
            if out.len() > room {
                return out;
            }
            if rest.is_empty() {
                break;
            }
            let p = predicates.and_then(|ps| ps.get(i));
            let sp = rest.split(p.expect("a predicate of each route"));
            rest = sp.unmatched;
            push_nonempty(
                &mut out,
                self.meta.unknown(
                    sp.uncertain,
                    ReasonCode::MatchUnknown,
                    format!("match of {} not known", r.name()),
                    ctx,
                    state,
                ),
            );
            let m = sp.matched;
            if m.is_empty() {
                continue;
            }
            let peers = &by_key[&(r.source, r.group)];
            let outputs = |route: &McastRoute| {
                let known: std::collections::BTreeSet<_> =
                    route.oifs.iter().flatten().cloned().collect();
                (known, route.oifs.iter().filter(|o| o.is_none()).count())
            };
            if peers.len() > 1 && {
                let expected = outputs(r);
                peers
                    .iter()
                    .skip(1)
                    .any(|other| other.iif != r.iif || outputs(other) != expected)
            } {
                let spans = peers
                    .iter()
                    .flat_map(|row| row.spans.iter().cloned())
                    .collect();
                out.push(
                    self.meta
                        .unknown(
                            m,
                            ReasonCode::IncompleteTable,
                            format!("{} in VRF {vrf}, conflicting multicast routes", r.name()),
                            ctx,
                            state,
                        )
                        .with_spans(spans),
                );
                continue;
            }
            let Some(iif) = &r.iif else {
                out.push(
                    self.meta
                        .unknown(
                            m,
                            ReasonCode::IncompleteTable,
                            format!("{} in VRF {vrf}, incoming interface not known", r.name()),
                            ctx,
                            state,
                        )
                        .with_spans(r.spans.clone()),
                );
                continue;
            };
            if iif != incoming {
                let detail = format!(
                    "{} in VRF {vrf}, reverse path check fails, incoming interface {iif}",
                    r.name()
                );
                let b = if r.source.is_some() {
                    self.meta.drop(m, ReasonCode::Denied, detail, ctx, state)
                } else {
                    self.meta
                        .unknown(m, ReasonCode::IncompleteTable, detail, ctx, state)
                };
                out.push(b.with_spans(r.spans.clone()));
                continue;
            }
            let mut seen = std::collections::BTreeSet::new();
            let left = room.saturating_sub(out.len());
            let oifs: Vec<_> = r
                .oifs
                .iter()
                .filter(|o| {
                    o.as_ref()
                        .is_none_or(|(i, _)| i != incoming && seen.insert(i))
                })
                .take(left.saturating_add(1))
                .collect();
            if oifs.len() > left {
                out.push(
                    self.meta
                        .over_limit(m, ctx, state)
                        .with_spans(r.spans.clone()),
                );
                continue;
            }
            if oifs.is_empty() {
                out.push(
                    self.meta
                        .drop(
                            m,
                            ReasonCode::NoRoute,
                            format!("{} in VRF {vrf}, no other outgoing interface", r.name()),
                            ctx,
                            state,
                        )
                        .with_spans(r.spans.clone()),
                );
                continue;
            }
            let set = m.multicast_mac(true);
            let count = u32::try_from(oifs.len()).expect("too many interfaces");
            let key: std::sync::Arc<str> = r.name().into();
            for (k, output) in oifs.into_iter().enumerate() {
                let (branch, port) = match output {
                    Some((oif, next)) => {
                        let mut c = ctx.clone();
                        c.egress_interface = Attr::Known(oif.clone());
                        let b = self.meta.forward(
                            set.clone(),
                            next,
                            ReasonCode::Routed,
                            format!("{key} in VRF {vrf} copy to {oif}"),
                            c,
                            state,
                        );
                        (b, PortId::new(oif.to_string()))
                    }
                    None => (
                        self.meta.unknown(
                            set.clone(),
                            ReasonCode::IncompleteTable,
                            format!("{key} in VRF {vrf}, outgoing interface not known"),
                            ctx,
                            state,
                        ),
                        PortId::new(format!("unread output {}", k + 1)),
                    ),
                };
                let mut b = branch.with_spans(r.spans.clone());
                b.flood_copy = Some(FloodCopy {
                    flood: self.meta.id.clone(),
                    key: key.clone(),
                    port,
                    index: u32::try_from(k).expect("too many interfaces"),
                    count,
                });
                out.push(b);
            }
        }
        push_nonempty(
            &mut out,
            self.meta.unknown(
                rest,
                ReasonCode::IncompleteTable,
                format!("no collected multicast route in VRF {vrf}"),
                ctx,
                state,
            ),
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multicast_lookup_keeps_the_predicate_of_each_route() {
        let route = |group: &str| McastRoute {
            source: None,
            group: group.parse().unwrap(),
            iif: None,
            oifs: Vec::new(),
            spans: Vec::new(),
        };
        let f = MulticastLookup {
            meta: Meta {
                id: FunctionId::new("r1/mcast"),
                device: "r1".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            routes: BTreeMap::from([(
                VrfId::new("default"),
                vec![route("233.252.0.0/24"), route("233.252.1.0/24")],
            )]),
            unicast: None,
            rpf_interface: None,
            unknown: None,
            compiled: Default::default(),
        };
        let first = f.predicates();
        assert_eq!(first.len(), 3);
        assert_eq!(*first[0], multicast());
        assert_eq!(*first[1], route("233.252.0.0/24").predicate());
        assert_eq!(*first[2], route("233.252.1.0/24").predicate());
        assert_eq!(f.predicates().len(), first.len());
        for (dst, hits) in [
            ("233.252.0.255", [true, true, false]),
            ("233.252.1.0", [true, false, true]),
            ("233.252.2.0", [true, false, false]),
            ("192.0.2.1", [false; 3]),
        ] {
            let h = rsim_core::Header::request(
                "192.0.2.2".parse().unwrap(),
                dst.parse().unwrap(),
                rsim_core::PROTO_UDP,
            );
            for (p, hit) in first.iter().zip(hits) {
                assert_eq!(
                    p.classify(&h),
                    if hit {
                        rsim_core::MatchClass::Match
                    } else {
                        rsim_core::MatchClass::NoMatch
                    }
                );
            }
        }
        assert!(
            first
                .iter()
                .zip(f.predicates())
                .all(|(a, b)| std::ptr::eq(*a, b))
        );
    }

    #[test]
    fn a_multicast_lookup_with_no_ingress_interface_is_unknown() {
        let oif = |i: &str| (InterfaceId::new(i), FunctionId::new(format!("r1/out/{i}")));
        let f = MulticastLookup {
            meta: Meta {
                id: FunctionId::new("r1/mcast"),
                device: "r1".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            routes: BTreeMap::from([(
                VrfId::new("default"),
                vec![McastRoute {
                    source: None,
                    group: "233.252.0.0/24".parse().unwrap(),
                    iif: Some("eth0".into()),
                    oifs: vec![Some(oif("eth1")), Some(oif("eth2"))],
                    spans: Vec::new(),
                }],
            )]),
            unicast: None,
            rpf_interface: None,
            unknown: None,
            compiled: Default::default(),
        };
        let spec = rsim_core::SetSpec {
            src_ip: Some(vec!["192.0.2.1/32".parse().unwrap()]),
            dst_ip: Some(vec!["233.252.0.5/32".parse().unwrap()]),
            ..rsim_core::SetSpec::default()
        };
        let input = PacketSet::from_spec(&rsim_core::SetArena::standalone(), &spec);
        let ctx = Context {
            vrf: Attr::Known(VrfId::new("default")),
            ..Context::default()
        };
        let out = f.apply(&input, &ctx, &FlowState::default());
        let outcomes: Vec<&rsim_core::Outcome> = out.iter().map(|b| &b.outcome).collect();
        assert_eq!(outcomes, [&rsim_core::Outcome::Unknown]);
        assert_eq!(out[0].packets, input);
        assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
        let mut ctx = ctx;
        ctx.ingress_interface = Attr::Known("eth0".into());
        let matched = f.apply(&input, &ctx, &FlowState::new());
        assert_eq!(matched.len(), 2);
        for (i, b) in matched.iter().enumerate() {
            assert_eq!(
                b.outcome,
                rsim_core::Outcome::Forward(FunctionId::new(format!("r1/out/eth{}", i + 1)))
            );
            assert_eq!(b.packets.project_original(), input);
        }
        ctx.ingress_interface = Attr::Known("eth9".into());
        let mismatch = f.apply(&input, &ctx, &FlowState::new());
        assert_eq!(mismatch.len(), 1);
        assert_eq!(mismatch[0].outcome, rsim_core::Outcome::Unknown);
        assert_eq!(mismatch[0].reason.code, ReasonCode::IncompleteTable);
        let mut f = f;
        f.routes.get_mut(&VrfId::new("default")).unwrap()[0].iif = None;
        ctx.ingress_interface = Attr::Known("eth0".into());
        let missing = f.apply(&input, &ctx, &FlowState::new());
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].outcome, rsim_core::Outcome::Unknown);
        assert_eq!(missing[0].reason.code, ReasonCode::IncompleteTable);
        assert_ne!(missing[0].reason, mismatch[0].reason);
    }

    #[test]
    fn repeated_multicast_records_keep_first_receiver_order_and_unread_copies() {
        use rsim_core::{Header, PROTO_UDP, SetArena};
        let vrf = VrfId::new("one");
        let oif = |n| {
            Some((
                InterfaceId::new(format!("eth{n}")),
                FunctionId::new(format!("r/{n}")),
            ))
        };
        let mut outputs = Vec::new();
        for n in (1..=1024).rev() {
            outputs.extend([oif(n), oif(n)]);
        }
        outputs.extend([None, None, oif(0)]);
        let route = McastRoute {
            source: None,
            group: "233.252.0.1/32".parse().unwrap(),
            iif: Some("eth0".into()),
            oifs: outputs,
            spans: vec![SourceSpan::line("table", 1)],
        };
        let mut duplicate = route.clone();
        duplicate.oifs.reverse();
        duplicate.spans = vec![SourceSpan::line("table", 2)];
        let f = MulticastLookup {
            meta: Meta {
                id: "r/mcast".into(),
                device: "r".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            routes: BTreeMap::from([
                (vrf.clone(), vec![route.clone(), duplicate]),
                ("other".into(), vec![route]),
            ]),
            unicast: None,
            rpf_interface: None,
            unknown: None,
            compiled: Default::default(),
        };
        let ctx = Context {
            vrf: Attr::Known(vrf),
            ingress_interface: Attr::Known("eth0".into()),
            ..Default::default()
        };
        let p = PacketSet::single(
            &SetArena::standalone(),
            &Header::request(
                "192.0.2.1".parse().unwrap(),
                "233.252.0.1".parse().unwrap(),
                PROTO_UDP,
            ),
        );
        let branches = f.apply(&p, &ctx, &FlowState::new());
        assert_eq!(branches.len(), 1026);
        let wire = p.rewrite(&rsim_core::Rewrite {
            dst_mac: Some(rsim_core::FieldValue::Known(Mac([1, 0, 0x5e, 0x7c, 0, 1]))),
            ..Default::default()
        });
        for (i, b) in branches.iter().enumerate() {
            let copy = b.flood_copy.as_ref().unwrap();
            assert_eq!(copy.count, 1026);
            assert_eq!(copy.index as usize, i);
            assert_eq!(b.packets.project_original(), p);
            assert_eq!(b.spans, [SourceSpan::line("table", 1)]);
            assert_eq!(b.packets, wire);
            if i < 1024 {
                assert_eq!(copy.port.as_str(), format!("eth{}", 1024 - i));
                assert_eq!(
                    b.outcome,
                    rsim_core::Outcome::Forward(FunctionId::new(format!("r/{}", 1024 - i)))
                );
                assert_eq!(
                    b.ctx.egress_interface,
                    Attr::Known(InterfaceId::new(copy.port.as_str()))
                );
            } else {
                assert_eq!(b.outcome, rsim_core::Outcome::Unknown);
                assert_eq!(copy.port.as_str(), format!("unread output {}", i + 1));
                assert_eq!(b.ctx.egress_interface, Attr::Unset);
                assert_eq!(b.reason.code, ReasonCode::IncompleteTable);
            }
        }
    }

    #[test]
    fn the_group_mac_has_the_low_23_bits_of_the_group() {
        let m = group_mac("233.252.0.20".parse().unwrap()).unwrap();
        assert_eq!(m, Mac([0x01, 0x00, 0x5e, 0x7c, 0x00, 0x14]));
    }

    #[test]
    fn the_group_mac_of_an_ipv6_group_has_the_low_32_bits_of_the_group() {
        assert_eq!(
            group_mac("ff02::1:ff00:53".parse().unwrap()),
            Some(Mac([0x33, 0x33, 0xff, 0x00, 0x00, 0x53]))
        );
    }
}
