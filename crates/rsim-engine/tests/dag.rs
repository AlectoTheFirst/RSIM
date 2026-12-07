//! The walk of a query as a DAG: shared subtrees, the branch limit and the
//! branch count.

use rsim_core::{
    Alternative, AlternativeKind, Branch, Context, ContextAttr, Dependency, Destination, DeviceId,
    FlowState, FunctionId, FunctionKind, HeaderField, InterfaceId, NetFunction, Outcome, PacketSet,
    Reason, ReasonCode, SourceSpan, Verdict,
};
use rsim_engine::{
    Answer, AttachmentKind, AttachmentRecord, ExecOptions, Executor, Query, RunBody, Summary, Twin,
    TwinBuilder,
};
use rsim_functions::Meta;
use rsim_topologies::*;

/// Sends its input with no change of the context to each successor as the
/// alternatives of 1 choice, to its 1 successor, or, with no successor, to
/// its device.
#[derive(Debug, PartialEq)]
struct Fan {
    meta: Meta,
    next: Vec<FunctionId>,
    ingress: Option<InterfaceId>,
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
        Vec::new()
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
            [] => vec![self.meta.branch(
                input.clone(),
                Outcome::Deliver(Destination::Device(self.meta.device.clone())),
                Reason::new(ReasonCode::Passed, "delivered"),
                ctx.clone(),
                state,
            )],
            [one] => vec![forward(one)],
            many => many
                .iter()
                .enumerate()
                .map(|(i, next)| {
                    forward(next).with_alternative(Alternative {
                        kind: AlternativeKind::Choice,
                        choice: self.meta.id.clone(),
                        key: String::new(),
                        index: u32::try_from(i).unwrap(),
                        count: u32::try_from(many.len()).unwrap(),
                        label: format!("via {next}"),
                    })
                })
                .collect(),
        }
    }
}

/// A chain of `n` diamonds on the device r1: `s{i}` sends its input to
/// `a{i}` and `b{i}`, both send it to `s{i+1}`, and `s{n}` delivers it. The
/// walk has `2^n` paths.
fn diamonds(n: usize) -> Twin {
    diamonds_builder(n).build().unwrap()
}

fn diamonds_builder(n: usize) -> TwinBuilder {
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
    for i in 0..n {
        let mut s = f(format!("s{i}"), vec![format!("a{i}"), format!("b{i}")]);
        if i == 0 {
            s.ingress = Some(InterfaceId::new("eth0"));
        }
        b.add(s);
        b.add(f(format!("a{i}"), vec![format!("s{}", i + 1)]));
        b.add(f(format!("b{i}"), vec![format!("s{}", i + 1)]));
    }
    b.add(f(format!("s{n}"), Vec::new()));
    b
}

fn run(twin: &Twin, opts: ExecOptions) -> Answer {
    let q = Query::path(twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80))
        .with_ingress("r1", "eth0")
        .without_reply();
    Executor::with_options(twin, opts).run(&q).unwrap()
}

/// The number of function applications of the walk with the id `f`.
fn applications(a: &Answer, f: &str) -> usize {
    let RunBody::Walked(nodes) = &a.runs[0].body else {
        panic!("the run has no walk")
    };
    nodes.iter().filter(|n| n.function.as_str() == f).count()
}

fn delivered() -> Summary {
    Summary::Same(Verdict::Deliver(Destination::Device(DeviceId::new("r1"))))
}

#[test]
fn the_second_branch_of_a_2_way_choice_shares_the_subtree_of_the_first() {
    let twin = diamonds(1);
    let a = run(&twin, ExecOptions::default());
    assert_eq!(a.single_summary(), Some(&delivered()));
    assert_eq!(applications(&a, "s1"), 1);
    let RunBody::Walked(nodes) = &a.runs[0].body else {
        panic!("the run has no walk")
    };
    assert_eq!(nodes.len(), 4);
    assert_eq!(a.runs[0].branch_count(), 2);
    assert_eq!(a.branches().len(), 2);
}

#[test]
fn a_chain_of_10_diamonds_delivers_each_of_its_1024_paths() {
    let twin = diamonds(10);
    let a = run(&twin, ExecOptions::default());
    assert_eq!(a.single_summary(), Some(&delivered()));
    let RunBody::Walked(nodes) = &a.runs[0].body else {
        panic!("the run has no walk")
    };
    assert_eq!(nodes.len(), 31);
    assert_eq!(a.runs[0].branch_count(), 1024);
    let branches = a.branches();
    assert_eq!(branches.len(), 1024);
    assert!(
        branches
            .iter()
            .all(|b| b.verdict == &Verdict::Deliver(Destination::Device(DeviceId::new("r1"))))
    );
}

#[test]
fn a_run_with_more_paths_than_the_branch_limit_ends_with_the_reason_of_the_limit() {
    let twin = diamonds(20);
    let q =
        Query::path(&twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80)).with_ingress("r1", "eth0");
    let started = std::time::Instant::now();
    let a = Executor::new(&twin).run(&q).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    let Some(Verdict::Unknown(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert_eq!(r.code, ReasonCode::StepBudget);
    assert_eq!(r.detail, "branch limit 100000 reached");
    assert!(matches!(a.runs[0].body, RunBody::Ended(_)));
    assert_eq!(a.branches().len(), 1);
    assert!(a.replies.is_empty());

    let limit = |max_branches| ExecOptions {
        max_branches,
        ..ExecOptions::default()
    };
    let a = run(&diamonds(10), limit(1023));
    assert!(matches!(a.runs[0].body, RunBody::Ended(_)));
    let a = run(&diamonds(10), limit(1024));
    assert_eq!(a.single_summary(), Some(&delivered()));
}

#[test]
fn the_branch_count_of_a_run_saturates() {
    let twin = diamonds(70);
    let a = run(
        &twin,
        ExecOptions {
            max_branches: usize::MAX,
            ..ExecOptions::default()
        },
    );
    assert_eq!(a.single_summary(), Some(&delivered()));
    assert_eq!(a.runs[0].branch_count(), usize::MAX);
}

#[test]
fn the_ends_of_steps_that_keep_the_context_share_its_arc() {
    let profile = generic_router();
    let mut b = TwinBuilder::new();
    b.add(Fan {
        meta: Meta::new("s0", "r1", &profile),
        next: vec![FunctionId::new("a0"), FunctionId::new("b0")],
        ingress: Some(InterfaceId::new("eth0")),
    });
    for id in ["a0", "b0"] {
        b.add(Fan {
            meta: Meta::new(id, "r1", &profile),
            next: Vec::new(),
            ingress: None,
        });
    }
    let twin = b.build().unwrap();
    let a = run(&twin, ExecOptions::default());
    let RunBody::Walked(nodes) = &a.runs[0].body else {
        panic!("the run has no walk")
    };
    let ends: Vec<&rsim_engine::End> = nodes
        .iter()
        .flat_map(|n| &n.edges)
        .filter_map(|e| e.end.as_ref())
        .collect();
    assert_eq!(ends.len(), 2);
    assert!(std::sync::Arc::ptr_eq(&ends[0].ctx, &ends[1].ctx));
    assert!(std::sync::Arc::ptr_eq(&ends[0].state, &ends[1].state));
}

#[test]
fn the_branch_index_of_a_run_after_a_saturated_run_saturates() {
    let mut b = diamonds_builder(70);
    b.attachment(AttachmentRecord {
        address: ip("192.0.2.1"),
        device: DeviceId::new("r1"),
        interface: InterfaceId::new("eth0"),
        kind: AttachmentKind::Client,
        host: "client".into(),
        provenance: Vec::new(),
    });
    let twin = b.build().unwrap();
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["192.0.2.0/31".parse().unwrap()]),
        ..rsim_core::SetSpec::default()
    };
    let q = Query::set(PacketSet::from_spec(&twin.arena(None), &spec)).without_reply();
    let opts = ExecOptions {
        max_branches: usize::MAX,
        ..ExecOptions::default()
    };
    let a = Executor::with_options(&twin, opts).run(&q).unwrap();
    let counts: Vec<usize> = a.runs.iter().map(rsim_engine::Run::branch_count).collect();
    assert_eq!(counts, [usize::MAX, 1]);
}
