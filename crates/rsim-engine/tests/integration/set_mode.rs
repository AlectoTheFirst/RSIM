//! Set mode: a reply through a source NAT that selects a port, the node
//! budget, the flood rule with a flood function that exists only in the
//! tests, and the 2 rules that join concrete mode and set mode.

use std::sync::OnceLock;

use proptest::prelude::*;
use rsim_core::{
    Branch, Context, ContextAttr, Dependency, Destination, EndpointId, FieldValue, FloodCopy,
    FlowState, FunctionId, FunctionKind, Header, HeaderField, InterfaceId, MatchFields,
    NetFunction, Outcome, PROTO_TCP, PROTO_UDP, PacketPair, PacketSet, PortCond, PortId, Prefix,
    Reason, ReasonCode, RulePredicate, SourceSpan, Verdict, VrfId,
};
use rsim_engine::{
    Answer, ExecOptions, Executor, Mode, PATH_RUN_ROOM, Query, ReplyResult, SET_RUN_ROOM, Summary,
    Sweep, Twin, TwinBuilder,
};
use rsim_functions::{EgressMode, Ingress, McastRoute, Meta, MulticastLookup};
use rsim_topologies::*;

fn deliver(e: &str) -> Verdict {
    Verdict::Deliver(Destination::Endpoint(EndpointId::new(e)))
}

#[test]
fn a_reply_through_a_source_nat_that_selects_a_port_matches_its_session() {
    let twin = mini_enterprise(MiniOpts {
        snat_selects_port: true,
        ..MiniOpts::default()
    })
    .build()
    .unwrap();
    let a = Executor::new(&twin)
        .run(&Query::path(
            &twin,
            &udp("172.31.10.20", 40000, "10.20.0.53", 53),
        ))
        .unwrap();
    // The inline IPS after the firewall reads the source port, which the
    // source NAT made unknown, so its result is not known.
    let Some(Verdict::Unknown(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert!(r.detail.contains("source port unknown"), "{r:?}");
    let b = &a.branches().next().unwrap();
    let snat = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "fra01-fgt-01/snat")
        .unwrap();
    assert_eq!(
        snat.output.witness().unwrap().current.src_port,
        FieldValue::Unknown
    );
    // The reply of the translated packets at the session lookup of the
    // firewall, with the flow state of the branch, matches the session.
    let reply = b.packets.reply();
    let lookup = twin.function(&fid("fra01-fgt-01/session-lookup")).unwrap();
    let ctx = Context {
        device: rsim_core::Attr::Known("fra01-fgt-01".into()),
        vrf: rsim_core::Attr::Known(VrfId::new("root")),
        ..Context::default()
    };
    let out = lookup.apply(&reply, &ctx, b.state);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].reason.code, ReasonCode::SessionMatched);
    let back = out[0].packets.witness().unwrap().current;
    assert_eq!(back.dst_port, FieldValue::Known(40000));
    assert_eq!(back.dst_ip, FieldValue::Known(ip("172.31.10.20")));
}

#[test]
fn a_set_query_with_many_sources_through_snat_delivers_replies() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let arena = twin.arena(None);
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["172.31.10.0/24".parse().unwrap()]),
        dst_ip: Some(vec!["10.20.0.53/32".parse().unwrap()]),
        protocol: Some(vec![(PROTO_UDP, PROTO_UDP)]),
        src_port: Some(vec![(40000, 40001)]),
        dst_port: Some(vec![(53, 53)]),
        ..rsim_core::SetSpec::default()
    };
    let a = Executor::new(&twin)
        .run(&Query::set(PacketSet::from_spec(&arena, &spec)))
        .unwrap();
    assert!(!a.replies.is_empty());
    let mut delivered_guest = false;
    for r in &a.replies {
        let rsim_engine::ReplyResult::Ran(ans) = &r.result else {
            panic!("reply did not run: {r:?}");
        };
        for p in &ans.summary {
            assert_ne!(
                p.summary.kind(),
                Some(rsim_core::VerdictKind::Unknown),
                "unexpected unknown reply part: {:?}",
                p.summary
            );
            if p.summary == Summary::Same(deliver("guest-client")) {
                delivered_guest = true;
            }
        }
    }
    assert!(
        delivered_guest,
        "172.31.10.20 did not deliver reply to guest-client"
    );
}

/// The summary parts with a witness of each part.
fn view(a: &Answer) -> Vec<String> {
    let mut v: Vec<String> = a
        .summary
        .iter()
        .map(|p| {
            format!(
                "{:?} {:?}",
                p.summary,
                p.packets.witness().map(|w| w.original)
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn a_run_over_the_node_budget_splits_its_input() {
    let twin = ecmp().build().unwrap();
    let untagged = |mut h: Header| {
        h = h.untagged();
        h
    };
    let run_with = |budget, hs: &[Header], sweep| {
        let arena = twin.arena(None);
        let mut s = PacketSet::single(&arena, &hs[0]);
        for h in &hs[1..] {
            s = s.union(&PacketSet::single(&arena, h));
        }
        let opts = ExecOptions {
            node_budget: budget,
            max_runs: 8,
            sweep,
            ..ExecOptions::default()
        };
        Executor::with_options(&twin, opts)
            .run(&Query::set(s).without_reply())
            .unwrap()
    };
    let run = |budget, hs: &[Header]| run_with(budget, hs, Sweep::default());
    let one = [untagged(tcp("10.1.0.10", 40000, "10.4.0.10", 80))];
    let two = [
        untagged(tcp("10.1.0.10", 40000, "10.4.0.10", 80)),
        untagged(tcp("10.1.0.10", 40001, "10.4.0.10", 22)),
    ];
    // A budget that the input arena does not have gives each run its own
    // arena, so the node counts are those of the runs. With no sweep, no
    // node is made twice.
    let n1 = run_with(Some(usize::MAX), &one, Sweep::Off).runs[0]
        .input
        .arena()
        .local_nodes();
    let full = run_with(Some(usize::MAX), &two, Sweep::Off);
    let n2 = full.runs[0].input.arena().local_nodes();
    assert!(n1 < n2, "{n1} {n2}");
    // A budget below the need of the 2 packets and above the need of one.
    let split = run(Some(n2 - 1), &two);
    assert!(split.runs.len() >= 2, "{}", split.runs.len());
    assert_eq!(view(&split), view(&full));
    assert_eq!(split.summary.len(), full.summary.len());
    // A part over the budget at the run limit does not split again. The
    // request has unstated fields, so it has many original requests.
    let tiny = run(Some(50), &one);
    assert!(tiny.runs.len() <= 8);
    for p in &tiny.summary {
        let Summary::Same(Verdict::Unknown(r)) = &p.summary else {
            panic!("{:?}", p.summary)
        };
        assert_eq!(r.code, ReasonCode::SetBudget);
    }
    // One original request that is over the budget cannot split.
    let mut h = one[0].clone();
    h.src_mac = FieldValue::Known(rsim_core::Mac([0; 6]));
    h.dst_mac = FieldValue::Known(rsim_core::Mac([0; 6]));
    h = h.with_dscp(0).with_ecn(0).with_tcp_flags(0x02);
    let single = run(Some(50), &[h]);
    assert_eq!(single.runs.len(), 1);
    let Some(Verdict::Unknown(r)) = single.verdict() else {
        panic!("{:?}", single.summary)
    };
    assert_eq!(r.code, ReasonCode::SetBudget);
    assert!(r.detail.contains("one original request"), "{r:?}");
}

/// A flood to 2 ports. Copy 0 delivers the DNS packets and drops the
/// others. Copy 1 drops all packets.
#[derive(Debug, PartialEq)]
struct TestFlood {
    meta: Meta,
}

impl NetFunction for TestFlood {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::Flood
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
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
        Vec::new()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let dns = RulePredicate::exact(MatchFields {
            dst_port: PortCond::one(53),
            ..MatchFields::any()
        });
        let split = input.split(&dns);
        let copy = |index: u32| FloodCopy {
            flood: self.meta.id.clone(),
            key: String::new(),
            port: PortId::new(format!("p{index}")),
            index,
            count: 2,
        };
        let mut out = Vec::new();
        let mut push = |set: PacketSet, outcome: Outcome, index: u32| {
            if set.is_empty() {
                return;
            }
            let mut b = self.meta.branch(
                set,
                outcome,
                Reason::new(ReasonCode::Passed, "flood copy"),
                ctx.clone(),
                state,
            );
            b.flood_copy = Some(copy(index));
            out.push(b);
        };
        let other = split.unmatched.union(&split.uncertain);
        push(
            split.matched.clone(),
            Outcome::Deliver(Destination::Endpoint(EndpointId::new("server"))),
            0,
        );
        push(other, Outcome::Drop, 0);
        push(input.clone(), Outcome::Drop, 1);
        out
    }
}

fn flood_twin() -> Twin {
    let p = nxos();
    let mut b = TwinBuilder::new();
    b.add(Ingress {
        meta: Meta::new("sw/in/p9", "sw", &p),
        interface: "p9".into(),
        next: fid("sw/flood"),
    });
    b.add(TestFlood {
        meta: Meta::new("sw/flood", "sw", &p),
    });
    b.build().unwrap()
}

#[test]
fn a_flood_keeps_the_partition_in_each_copy_and_delivers_if_a_copy_delivers() {
    let twin = flood_twin();
    let arena = twin.arena(None);
    let dns = udp("10.0.0.1", 40000, "10.0.0.2", 53);
    let web = udp("10.0.0.1", 40000, "10.0.0.2", 80);
    let s = PacketSet::single(&arena, &dns).union(&PacketSet::single(&arena, &web));
    // The executor checks the partition rule in each copy.
    let a = Executor::new(&twin)
        .run(&Query::set(s).with_ingress("sw", "p9").without_reply())
        .unwrap();
    assert_eq!(a.summary.len(), 2, "{:?}", a.summary);
    for p in &a.summary {
        let pair = |h: &Header| PacketPair {
            original: h.clone(),
            current: h.clone(),
        };
        let w = p.packets.witness().unwrap();
        let want = if w.original.dst_port == FieldValue::Known(53) {
            assert!(p.packets.contains(&pair(&w.original)));
            Summary::Same(deliver("server"))
        } else {
            Summary::Same(Verdict::Drop(Reason::new(ReasonCode::Passed, "flood copy")))
        };
        assert_eq!(p.summary, want);
    }
}

/// A switch with 2 multicast routes from `e4`: one to `e1` and `e2`, and
/// one to `e1`, `e2` and `e3`.
fn mcast_twin() -> Twin {
    let dev = Dev::new("sw", nxos());
    let mut b = TwinBuilder::new();
    b.add(dev.ingress("e4", "vrf", 1));
    b.add(dev.vrf(&[("e4", "default")], "mroute", 2));
    let oif = |i: &str| (InterfaceId::new(i), fid(&format!("sw/out/{i}")));
    let route = |group: &str, oifs: &[&str]| McastRoute {
        source: None,
        group: Prefix::host(ip(group)),
        iif: Some(InterfaceId::new("e4")),
        oifs: oifs.iter().map(|i| oif(i)).collect(),
        spans: Vec::new(),
    };
    b.add(MulticastLookup {
        compiled: Default::default(),
        meta: Meta::new("sw/mroute", "sw", &nxos()),
        routes: [(
            VrfId::new("default"),
            vec![
                route("233.252.0.1", &["e1", "e2"]),
                route("233.252.0.2", &["e1", "e2", "e3"]),
            ],
        )]
        .into(),
        unicast: None,
        rpf_interface: None,
        unknown: None,
    });
    for i in ["e1", "e2", "e3"] {
        b.add(dev.egress(i, EgressMode::Transparent, None, 3));
    }
    b.build().unwrap()
}

#[test]
fn the_copies_of_2_multicast_routes_keep_the_partition_of_each_route() {
    let twin = mcast_twin();
    let arena = twin.arena(None);
    let one = udp("192.0.2.1", 40000, "233.252.0.1", 5000);
    let two = udp("192.0.2.1", 40000, "233.252.0.2", 5000);
    let s = PacketSet::single(&arena, &one).union(&PacketSet::single(&arena, &two));
    let a = Executor::new(&twin)
        .run(
            &Query::set(s.clone())
                .with_ingress("sw", "e4")
                .without_reply(),
        )
        .unwrap();
    let mut covered = s.empty();
    for p in &a.summary {
        covered = covered.union(&p.packets);
    }
    assert_eq!(covered.project_original(), s.project_original());
    let copies = |h: &Header| {
        let a = Executor::new(&twin)
            .run(
                &Query::path(&twin, h)
                    .with_ingress("sw", "e4")
                    .without_reply(),
            )
            .unwrap();
        a.branches().count()
    };
    assert_eq!(copies(&one), 2);
    assert_eq!(copies(&two), 3);
}

// ------------------------------------------------------------ the 2 rules

const ADDRS: [&str; 6] = [
    "172.31.10.20",
    "10.20.0.53",
    "198.51.100.7",
    "203.0.113.10",
    "10.1.0.10",
    "10.4.0.10",
];

prop_compose! {
    fn header()(
        src in 0..ADDRS.len(),
        dst in 0..ADDRS.len(),
        proto in prop_oneof![Just(PROTO_TCP), Just(PROTO_UDP)],
        sport in prop::option::of(prop_oneof![Just(53u16), Just(123), Just(40000)]),
        dport in prop::option::of(prop_oneof![Just(22u16), Just(53), Just(80), Just(443)]),
        dscp in prop::option::of(prop_oneof![Just(0u8), Just(46)]),
    ) -> Header {
        let mut h = Header::request(ip(ADDRS[src]), ip(ADDRS[dst]), proto);
        if let Some(p) = sport {
            h = h.with_src_port(p);
        }
        if let Some(p) = dport {
            h = h.with_dst_port(p);
        }
        if let Some(d) = dscp {
            h = h.with_dscp(d);
        }
        h
    }
}

fn twins() -> Vec<Twin> {
    vec![
        mini_enterprise(MiniOpts::default()).build().unwrap(),
        edge_dnat(EdgeOpts::default()).build().unwrap(),
        ecmp().build().unwrap(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Rule 1: for a packet with all fields stated, the path query and the
    /// set query give the same result. Rule 2: a path query with unstated
    /// fields that gives `Deliver`, `Exit` or `Drop` gives it for each member.
    #[test]
    fn concrete_mode_and_set_mode_agree(t in 0..3usize, h in header()) {
        let twins = twins();
        let twin = &twins[t];
        let ex = Executor::new(twin);
        let path = ex.run(&Query::path(twin, &h).without_reply()).unwrap();
        let set = ex.run(&Query::set(Query::path(twin, &h).packets).without_reply()).unwrap();
        let path_summary = path.single_summary().unwrap().clone();
        if let Summary::Same(v @ (Verdict::Deliver(_) | Verdict::Exit(_) | Verdict::Drop(_))) =
            &path_summary
        {
            for p in &set.summary {
                prop_assert_eq!(&p.summary, &Summary::Same(v.clone()));
            }
        }
        for p in &set.summary {
            let w = p.packets.witness().unwrap();
            let one = ex.run(&Query::path(twin, &w.original).without_reply()).unwrap();
            prop_assert_eq!(one.single_summary(), Some(&p.summary), "{:?}", w.original);
        }
    }
}

/// The verdicts, the steps and the members of each set of an answer and of
/// its replies.
fn render(a: &Answer) -> String {
    let mut out = String::new();
    for p in &a.summary {
        out += &format!("part {:?} {:?}\n", p.summary, p.packets.describe());
    }
    for b in a.branches() {
        out += &format!(
            "branch {} {:?} {:?}\n",
            b.index,
            b.verdict,
            b.packets.describe()
        );
        for s in &b.steps {
            out += &format!(
                "  {} {:?} {:?} {:?} {:?}\n",
                s.function,
                s.outcome,
                s.reason,
                s.input.describe(),
                s.output.describe()
            );
        }
    }
    for (i, r) in a.forward_replies() {
        match r {
            ReplyResult::Ran(x) => {
                out += &format!("reply {i}\n{}", render(x));
            }
            ReplyResult::NotRun(d) => {
                out += &format!("reply {i} not run {d}\n");
            }
        }
    }
    out
}

fn mini_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| mini_enterprise(MiniOpts::default()).build().unwrap())
}

fn ecmp_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| ecmp().build().unwrap())
}

/// Runs the union of `hs` as a set query with its replies.
fn run_set(twin: &Twin, hs: &[Header], opts: ExecOptions) -> Answer {
    let arena = twin.arena(None);
    let mut s = PacketSet::single(&arena, &hs[0]);
    for h in &hs[1..] {
        s = s.union(&PacketSet::single(&arena, h));
    }
    Executor::with_options(twin, opts)
        .run(&Query::set(s))
        .unwrap()
}

const SWEEPS: [Sweep; 3] = [
    Sweep::EachStep { reuse: false },
    Sweep::EachStep { reuse: true },
    Sweep::Grown(1),
];

#[test]
fn a_sweep_of_the_arena_of_a_walk_changes_no_answer() {
    let queries: Vec<(&Twin, Vec<Header>)> = vec![
        (
            mini_twin(),
            vec![udp("172.31.10.20", 40000, "10.20.0.53", 53)],
        ),
        (
            mini_twin(),
            vec![
                tcp("172.31.10.20", 40000, "10.20.0.53", 53),
                udp("172.31.10.21", 40001, "10.20.0.53", 53),
                tcp("172.31.10.22", 40002, "10.20.0.80", 80),
            ],
        ),
        (
            ecmp_twin(),
            vec![
                tcp("10.1.0.10", 40000, "10.4.0.10", 80).untagged(),
                tcp("10.1.0.10", 40001, "10.4.0.10", 22).untagged(),
            ],
        ),
    ];
    for (twin, hs) in queries {
        let opts = |sweep| ExecOptions {
            sweep,
            ..ExecOptions::default()
        };
        let want = render(&run_set(twin, &hs, opts(Sweep::Off)));
        for sweep in SWEEPS {
            let a = run_set(twin, &hs, opts(sweep));
            assert_eq!(render(&a), want, "{sweep:?}");
            let freed = a.runs.iter().any(|r| r.input.arena().freed_nodes() > 0);
            assert!(freed, "{sweep:?}");
        }
    }
}

#[test]
fn a_query_near_the_node_budget_gives_the_same_answer_with_each_sweep() {
    let twin = ecmp_twin();
    let hs = [
        tcp("10.1.0.10", 40000, "10.4.0.10", 80).untagged(),
        tcp("10.1.0.10", 40001, "10.4.0.10", 22).untagged(),
    ];
    let opts = |node_budget, sweep| ExecOptions {
        node_budget,
        max_runs: 8,
        sweep,
        ..ExecOptions::default()
    };
    let full = run_set(twin, &hs, opts(Some(usize::MAX), Sweep::Off));
    let n = full.runs[0].input.arena().local_nodes();
    let mut budgets: Vec<usize> = (1..=24).map(|i| n * i / 20).collect();
    budgets.extend([50, n - 1, n, n + 1]);
    let mut split = false;
    for budget in budgets {
        let want = run_set(twin, &hs, opts(Some(budget), Sweep::Off));
        split |= want.runs.len() > full.runs.len();
        for sweep in SWEEPS.into_iter().chain([Sweep::default()]) {
            let a = run_set(twin, &hs, opts(Some(budget), sweep));
            assert_eq!(a.runs.len(), want.runs.len(), "{budget} {sweep:?}");
            assert_eq!(render(&a), render(&want), "{budget} {sweep:?}");
        }
    }
    assert!(split);
}

#[test]
fn the_run_arena_of_a_path_query_through_3_devices_holds_its_nodes_from_the_start() {
    let twin = mini_twin();
    let q = Query::path(twin, &udp("172.31.10.20", 40000, "10.20.0.53", 53));
    let opts = ExecOptions {
        sweep: Sweep::Off,
        ..ExecOptions::default()
    };
    let a = Executor::with_options(twin, opts).run(&q).unwrap();
    let start = twin.run_arena(None, Mode::Path).node_capacity();
    let [r] = a.runs.as_slice() else {
        panic!("{} runs", a.runs.len())
    };
    assert!(r.input.arena().local_nodes() > 4096);
    assert_eq!(r.input.arena().node_capacity(), start);
}

#[test]
fn a_large_query_does_not_change_the_start_capacity_of_a_later_arena() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let small = Query::path(&twin, &udp("172.31.10.20", 40000, "10.20.0.53", 53));
    Executor::new(&twin).run(&small).unwrap();
    let capacity = || [Mode::Path, Mode::Set].map(|m| twin.run_arena(None, m).node_capacity());
    let before = capacity();
    assert!(before[0] >= PATH_RUN_ROOM && before[0] < 2 * PATH_RUN_ROOM);
    assert!(before[1] >= SET_RUN_ROOM && before[1] < 2 * SET_RUN_ROOM);
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["172.31.10.0/24".parse().unwrap()]),
        dst_ip: Some(vec!["10.0.0.0/8".parse().unwrap()]),
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP), (PROTO_UDP, PROTO_UDP)]),
        ..rsim_core::SetSpec::default()
    };
    let large = Query::set(PacketSet::from_spec(&twin.arena(None), &spec));
    let a = Executor::new(&twin).run(&large).unwrap();
    let most = a.runs.iter().map(|r| r.input.arena().local_nodes()).max();
    assert!(most > Some(4096), "{most:?}");
    assert_eq!(capacity(), before);
}

#[test]
fn a_run_past_the_sweep_threshold_frees_nodes_and_gives_the_answer_with_no_sweep() {
    let twin = wide_flood(16).build().unwrap();
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["192.0.2.1/32".parse().unwrap()]),
        dst_ip: Some(vec!["192.0.2.0/27".parse().unwrap()]),
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
        ..rsim_core::SetSpec::default()
    };
    let run = |opts: ExecOptions| {
        let q = Query::set(PacketSet::from_spec(&twin.arena(None), &spec)).without_reply();
        Executor::with_options(&twin, opts).run(&q).unwrap()
    };
    // The features `sweep-check` and `sweep-each-step` set another default.
    let sweep = if cfg!(any(feature = "sweep-check", feature = "sweep-each-step")) {
        Sweep::Grown(Sweep::THRESHOLD)
    } else {
        ExecOptions::default().sweep
    };
    let swept = run(ExecOptions {
        sweep,
        ..ExecOptions::default()
    });
    let [r] = swept.runs.as_slice() else {
        panic!("{} runs", swept.runs.len())
    };
    let arena = r.input.arena();
    assert!(
        arena.local_nodes() > Sweep::THRESHOLD,
        "{}",
        arena.local_nodes()
    );
    assert!(arena.freed_nodes() > 0);
    let off = run(ExecOptions {
        sweep: Sweep::Off,
        ..ExecOptions::default()
    });
    assert_eq!(off.runs[0].input.arena().freed_nodes(), 0);
    assert_eq!(render(&swept), render(&off));
}
