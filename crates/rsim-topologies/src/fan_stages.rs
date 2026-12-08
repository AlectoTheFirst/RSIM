//! A chain of equal-cost stages on 1 device, with a test function that sends
//! its input to each of its successors.

use rsim_core::{
    Alternative, AlternativeKind, Attr, Branch, Context, ContextAttr, Dependency, Destination,
    DeviceId, EndpointId, FlowState, FunctionId, FunctionKind, HeaderField, InterfaceId,
    NetFunction, Outcome, PacketSet, Reason, ReasonCode, SourceSpan,
};
use rsim_engine::TwinBuilder;
use rsim_functions::Meta;

use crate::generic_router;

/// Sends its input with no change of the context to each successor as the
/// alternatives of 1 choice, or to its 1 successor. With no successor, it
/// delivers its input to the endpoint `host` on the interface `eth0` of its
/// device and sets the device and the egress interface.
#[derive(Debug, PartialEq)]
struct Fan {
    meta: Meta,
    next: Vec<FunctionId>,
    ingress: Option<InterfaceId>,
}

impl Fan {
    fn last(&self) -> bool {
        self.next.is_empty()
    }
}

impl NetFunction for Fan {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::VrfSelection
    }
    fn device(&self) -> Option<&DeviceId> {
        Some(&self.meta.device)
    }
    fn ingress_interface(&self) -> Option<&InterfaceId> {
        self.ingress.as_ref()
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        if self.last() {
            vec![ContextAttr::Device, ContextAttr::EgressInterface]
        } else {
            Vec::new()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        Vec::new()
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        Vec::new()
    }
    fn provenance(&self) -> &[SourceSpan] {
        &self.meta.provenance
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.next.clone()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let forward = |next: &FunctionId| {
            self.meta.forward(
                input.clone(),
                next,
                ReasonCode::Passed,
                "",
                ctx.clone(),
                state,
            )
        };
        match self.next.as_slice() {
            [] => {
                let mut out = ctx.clone();
                out.device = Attr::Known(self.meta.device.clone());
                out.egress_interface = Attr::Known(InterfaceId::new("eth0"));
                vec![self.meta.branch(
                    input.clone(),
                    Outcome::Deliver(Destination::Endpoint(EndpointId::new("host"))),
                    Reason::new(ReasonCode::Passed, "delivered"),
                    out,
                    state,
                )]
            }
            [one] => vec![forward(one)],
            many => many
                .iter()
                .enumerate()
                .map(|(i, next)| {
                    forward(next).with_alternative(Alternative {
                        kind: AlternativeKind::Choice,
                        choice: self.meta.id.clone(),
                        key: String::new(),
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        count: u32::try_from(many.len()).unwrap_or(u32::MAX),
                        label: format!("via {next}"),
                    })
                })
                .collect(),
        }
    }
}

/// A chain of `stages` stages of `width` equal-cost paths on the device r1.
/// `s{i}` sends its input to `p{i}-0` to `p{i}-{width - 1}`, each of them
/// sends it to `s{i + 1}`, and `s{stages}` delivers it to the endpoint `host`
/// on the interface `eth0`. `s0` is the ingress of `eth0`, so the reply of a
/// delivered packet takes the same stages. A walk has `width^stages` paths
/// and `stages * (width + 1) + 1` function applications.
pub fn fan_stages(stages: usize, width: usize) -> TwinBuilder {
    let profile = generic_router();
    let f = |id: String, next: Vec<String>| Fan {
        meta: Meta::new(id.as_str(), "r1", &profile),
        next: next
            .into_iter()
            .map(|s| FunctionId::new(s.as_str()))
            .collect(),
        ingress: None,
    };
    let mut b = TwinBuilder::new();
    for i in 0..stages {
        let paths: Vec<String> = (0..width).map(|j| format!("p{i}-{j}")).collect();
        let mut s = f(format!("s{i}"), paths.clone());
        if i == 0 {
            s.ingress = Some(InterfaceId::new("eth0"));
        }
        b.add(s);
        for p in paths {
            b.add(f(p, vec![format!("s{}", i + 1)]));
        }
    }
    let mut last = f(format!("s{stages}"), Vec::new());
    if stages == 0 {
        last.ingress = Some(InterfaceId::new("eth0"));
    }
    b.add(last);
    b
}
