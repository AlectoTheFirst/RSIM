//! The port of a host on a bridge: the state of the port and the addresses
//! of the host behind it.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{
    AddrField, Branch, Context, ContextAttr, Dependency, FlowState, FunctionId, FunctionKind,
    NetFunction, PacketSet, PortId, Prefix, ReasonCode, SourceSpan, TriePrefixTable,
};

use crate::common::{Derived, Meta, push_nonempty};
use crate::forwarding::meta_methods;
use crate::layer2::with_inner_tag;
use crate::routing::single_destination;

/// The state of a host port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortState {
    Up,
    /// An up port with routes through it. A route alone cannot establish
    /// whether the host will accept or forward the packet.
    NextHop(BTreeMap<IpAddr, Vec<SourceSpan>>),
    /// The port is down. The text is the reason, for example
    /// `guest 110 stopped`.
    Down(String),
    /// The host behind the port is not lowered. The text is the reason.
    NotLowered(String),
    /// The table identifying the host or service was not collected.
    NotCollected(String),
}

/// A frame to a host port. `Up` sends a packet to an address of the host to
/// `next` with the context unchanged. `Down` drops each packet, and
/// `NotLowered` makes each packet unknown.
#[derive(Clone, Debug, PartialEq)]
pub struct HostPort {
    pub meta: Meta,
    pub port: PortId,
    pub state: PortState,
    /// The addresses of the host.
    pub addresses: Vec<Prefix>,
    pub next: Option<FunctionId>,
    /// The prefix table of `addresses`, built from them.
    pub table: Derived<TriePrefixTable<()>>,
}

impl HostPort {
    fn up(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let (matched_sets, mut unmatched, uncertain) = match self.addresses.as_slice() {
            [] => (Vec::new(), input.clone(), input.empty()),
            [only] => {
                let s = input.split_prefix(AddrField::Dst, *only);
                let matched = if s.matched.is_empty() {
                    Vec::new()
                } else {
                    vec![s.matched]
                };
                (matched, s.unmatched, s.uncertain)
            }
            addrs => {
                let table = self.table.get_or_init(|| {
                    let mut t: TriePrefixTable<()> = addrs.iter().map(|p| (*p, ())).collect();
                    t.shrink_to_fit();
                    t
                });
                let part = input.partition_by_prefix(AddrField::Dst, table);
                (
                    part.matched.into_iter().map(|(_, _, s)| s).collect(),
                    part.unmatched,
                    part.uncertain,
                )
            }
        };
        let mut out = Vec::new();
        for set in matched_sets {
            let b = match &self.next {
                Some(next) => self.meta.forward(
                    set,
                    next,
                    ReasonCode::Resolved,
                    format!("destination address of the host on port {}", self.port),
                    ctx.clone(),
                    state,
                ),
                None => self.meta.unknown(
                    set,
                    ReasonCode::UnknownAttribute,
                    format!("no egress of port {}", self.port),
                    ctx,
                    state,
                ),
            };
            push_nonempty(&mut out, b);
        }
        if let PortState::NextHop(routes) = &self.state {
            for (&address, spans) in routes {
                if unmatched.is_empty() {
                    break;
                }
                let part = unmatched.split_prefix(AddrField::Dst, Prefix::host(address));
                unmatched = part.unmatched.union(&part.uncertain);
                if !part.matched.is_empty() {
                    out.push(self.meta.unknown(
                        part.matched,
                        ReasonCode::UnknownAttribute,
                        format!("The route to {address} uses port {} as a next hop. The guest may accept or forward the packet.", self.port),
                        ctx,
                        state,
                    ).with_spans(spans.clone()));
                }
            }
        }
        let other = match single_destination(&unmatched) {
            Some(a) => format!(
                "destination {a} not an address of the host on port {}",
                self.port
            ),
            None => format!(
                "destination not an address of the host on port {}",
                self.port
            ),
        };
        push_nonempty(
            &mut out,
            self.meta
                .unknown(unmatched, ReasonCode::UnknownAttribute, other, ctx, state),
        );
        push_nonempty(
            &mut out,
            self.meta.unknown(
                uncertain,
                ReasonCode::UnknownAttribute,
                "destination address not known",
                ctx,
                state,
            ),
        );
        out
    }
}

impl NetFunction for HostPort {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::HostPort);

    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.next.iter().cloned().collect()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let mut out = Vec::new();
        match &self.state {
            PortState::Down(text) => push_nonempty(
                &mut out,
                self.meta
                    .drop(input.clone(), ReasonCode::Denied, text.clone(), ctx, state),
            ),
            PortState::NotCollected(text) => push_nonempty(
                &mut out,
                self.meta.unknown(
                    input.clone(),
                    ReasonCode::NotCollected,
                    text.clone(),
                    ctx,
                    state,
                ),
            ),
            PortState::NotLowered(text) => push_nonempty(
                &mut out,
                self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    text.clone(),
                    ctx,
                    state,
                ),
            ),
            PortState::Up | PortState::NextHop(_) => {
                out = with_inner_tag(&self.meta, input, ctx, state, |input| {
                    self.up(input, ctx, state)
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{Attr, DeviceId, FieldValue, Header, Outcome, PROTO_UDP, SetArena, SetSpec};

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    fn port(state: PortState) -> HostPort {
        HostPort {
            table: Default::default(),
            meta: Meta {
                id: FunctionId::new("n1/tap101i0/check"),
                device: "n1".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            port: PortId::new("tap101i0"),
            state,
            addresses: vec!["192.0.2.101/32".parse().unwrap()],
            next: Some(FunctionId::new("n1/tap101i0/out")),
        }
    }

    fn ctx() -> Context {
        Context {
            device: Attr::Known(DeviceId::new("n1")),
            ..Context::default()
        }
    }

    fn to(dst: &str) -> PacketSet {
        let h = Header::request(ip("192.0.2.10"), ip(dst), PROTO_UDP);
        PacketSet::single(&SetArena::standalone(), &h)
    }

    #[test]
    fn an_up_port_sends_a_packet_to_the_host_with_the_context_unchanged() {
        let out = port(PortState::Up).apply(&to("192.0.2.101"), &ctx(), &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("n1/tap101i0/out"))
        );
        assert_eq!(out[0].ctx, ctx());
    }

    #[test]
    fn an_up_port_makes_a_packet_to_another_address_unknown() {
        let out = port(PortState::Up).apply(&to("192.0.2.102"), &ctx(), &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(
            out[0].reason.detail,
            "destination 192.0.2.102 not an address of the host on port tap101i0"
        );
    }

    #[test]
    fn an_up_port_splits_a_set_of_destinations() {
        let spec = SetSpec {
            dst_ip: Some(vec!["192.0.2.0/24".parse().unwrap()]),
            ..SetSpec::default()
        };
        let input = PacketSet::from_spec(&SetArena::standalone(), &spec);
        let out = port(PortState::Up).apply(&input, &ctx(), &FlowState::default());
        let forward: Vec<_> = out
            .iter()
            .filter(|b| matches!(b.outcome, Outcome::Forward(_)))
            .collect();
        assert_eq!(forward.len(), 1);
        assert_eq!(
            forward[0].packets.witness().unwrap().current.dst_ip,
            FieldValue::Known(ip("192.0.2.101"))
        );
        assert!(
            out.iter()
                .any(|b| b.reason.detail
                    == "destination not an address of the host on port tap101i0")
        );
    }

    #[test]
    fn an_up_port_with_2_addresses_keeps_its_prefix_table() {
        let mut f = port(PortState::Up);
        f.addresses.push("2001:db8::101/128".parse().unwrap());
        let spec = SetSpec {
            dst_ip: Some(vec!["192.0.2.100/31".parse().unwrap()]),
            ..SetSpec::default()
        };
        let input = PacketSet::from_spec(&SetArena::standalone(), &spec);
        let first = f.apply(&input, &ctx(), &FlowState::default());
        let again = f.apply(&input, &ctx(), &FlowState::default());
        let fresh = f.clone().apply(&input, &ctx(), &FlowState::default());
        assert_eq!(first, again);
        assert_eq!(first, fresh);
        let forward: Vec<_> = first
            .iter()
            .filter(|b| matches!(b.outcome, Outcome::Forward(_)))
            .collect();
        assert_eq!(forward.len(), 1);
        assert_eq!(
            forward[0].packets.witness().unwrap().current.dst_ip,
            FieldValue::Known(ip("192.0.2.101"))
        );
    }

    #[test]
    fn a_down_port_drops_each_packet_with_its_reason() {
        let f = port(PortState::Down("guest 110 stopped".into()));
        let out = f.apply(&to("192.0.2.101"), &ctx(), &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Drop);
        assert_eq!(out[0].reason.code, ReasonCode::Denied);
        assert_eq!(out[0].reason.detail, "guest 110 stopped");
    }

    #[test]
    fn a_port_that_is_not_lowered_makes_each_packet_unknown() {
        let f = port(PortState::NotLowered(
            "layer 3 of node n1 not lowered".into(),
        ));
        let out = f.apply(&to("192.0.2.101"), &ctx(), &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
        assert_eq!(out[0].reason.detail, "layer 3 of node n1 not lowered");
    }

    #[test]
    fn an_up_port_makes_a_frame_with_an_inner_tag_unknown() {
        let spec = SetSpec {
            dst_ip: Some(vec!["192.0.2.101/32".parse().unwrap()]),
            vlan: Some(vec![(10, 10)]),
            inner_vlan: Some(vec![(20, 20)]),
            ..SetSpec::default()
        };
        let input = PacketSet::from_spec(&SetArena::standalone(), &spec);
        let out = port(PortState::Up).apply(&input, &ctx(), &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(
            out[0].reason.detail,
            "2 VLAN tags, device behaviour not known"
        );
    }
}
