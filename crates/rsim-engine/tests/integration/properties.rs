//! Property tests: the branches partition the input in each alternative of a
//! forwarding choice, the result is deterministic, the branch count of a run
//! is the length of its branch list, and a function with no QoS write leaves
//! the marking and the class unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use proptest::prelude::*;
use rsim_core::{
    AddrCond, AlternativeKind, Attr, BridgeDomainId, Context, FieldValue, FlowState, Header,
    InterfaceId, Mac, Match, MatchFields, NeighbourTarget, NetFunction, Outcome, PROTO_ICMP,
    PROTO_TCP, PROTO_UDP, PacketSet, PortCond, PortId, Prefix, PrefixTable, Rewrite, RulePredicate,
    SetArena, SetBase, SourceSpan, TriePrefixTable, Uniform, ValueCond, VlanTag,
};
use rsim_engine::{Executor, Query, Twin, check_partition};
use rsim_functions::{
    AclMatch, Egress, EgressMode, HostMac, HostPort, HostResolution, Link, MacLookup, Meta,
    PortEgress, PortIngress, PortState, Rule, RuleAction, RuleBody, Tag, TagOp, TagRules, TagStack,
};
use rsim_topologies::*;

const ADDRS: [&str; 13] = [
    "172.31.10.20",
    "10.20.0.53",
    "10.20.0.254",
    "198.51.100.7",
    "203.0.113.10",
    "10.20.0.11",
    "8.8.8.8",
    "192.0.2.5",
    "172.31.10.99",
    // The ECMP, loop and hairpin topologies.
    "10.4.0.10",
    "10.9.0.10",
    "10.1.0.20",
    "10.1.0.10",
];

fn field<T: Copy + std::fmt::Debug>(
    v: impl Strategy<Value = T>,
) -> impl Strategy<Value = FieldValue<T>> {
    prop_oneof![
        4 => v.prop_map(FieldValue::Known),
        1 => Just(FieldValue::Unstated),
        1 => Just(FieldValue::Unknown),
    ]
}

prop_compose! {
    fn header()(
        src in 0..ADDRS.len(),
        dst in 0..ADDRS.len(),
        proto in prop_oneof![Just(PROTO_TCP), Just(PROTO_UDP), Just(PROTO_ICMP)],
        sport in field(prop_oneof![Just(22u16), Just(53), Just(123), Just(443), Just(40000)]),
        dport in field(prop_oneof![Just(22u16), Just(23), Just(53), Just(80), Just(443), Just(444), Just(8443)]),
        dscp in field(0u8..64),
        later_fragment in prop::bool::weighted(0.1),
    ) -> Header {
        let mut h = Header::request(ip(ADDRS[src]), ip(ADDRS[dst]), proto);
        if h.src_port.is_present() {
            h.src_port = sport;
            h.dst_port = dport;
        }
        h.dscp = dscp;
        if later_fragment {
            h = h.as_later_fragment();
        }
        h
    }
}

fn twins() -> &'static [Twin] {
    static TWINS: OnceLock<Vec<Twin>> = OnceLock::new();
    TWINS.get_or_init(|| {
        vec![
            mini_enterprise(MiniOpts::default()).build().unwrap(),
            mini_enterprise(MiniOpts {
                unhandled_policy_rule: true,
                ..MiniOpts::default()
            })
            .build()
            .unwrap(),
            edge_dnat(EdgeOpts::default()).build().unwrap(),
            ecmp().build().unwrap(),
            hairpin().build().unwrap(),
            leaf_spine().build().unwrap(),
        ]
    })
}

const STARTS: [&str; 5] = ["guest-client", "fra01-dns", "client", "server", "host1"];

/// Every `(twin_index, attachment_index)` pair whose host is in `STARTS`.
fn start_pairs() -> &'static [(usize, usize)] {
    static PAIRS: OnceLock<Vec<(usize, usize)>> = OnceLock::new();
    PAIRS.get_or_init(|| {
        let mut out = Vec::new();
        for (t, twin) in twins().iter().enumerate() {
            for host in STARTS {
                if let Some(i) = twin.attachments().iter().position(|r| r.host == host) {
                    out.push((t, i));
                }
            }
        }
        assert!(!out.is_empty());
        out
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Every function application satisfies the partition rule and the QoS
    /// rule (the executor checks both at each step), and the answer is the
    /// same on a second run.
    #[test]
    fn queries_keep_the_contract_and_are_deterministic(
        pair in 0..1000usize,
        h in header(),
    ) {
        let pairs = start_pairs();
        let (t, att) = pairs[pair % pairs.len()];
        let twin = &twins()[t];
        let rec = &twin.attachments()[att];
        let q = Query::path(twin, &h).with_ingress(rec.device.clone(), rec.interface.clone());
        let a = Executor::new(twin).run(&q);
        prop_assert!(a.is_ok(), "{:?}", a.err());
        let a = a.unwrap();
        let again = Executor::new(twin).run(&q).unwrap();
        let verdicts = |a: &rsim_engine::Answer| -> Vec<String> {
            a.branches()
                .map(|b| format!("{:?} {:?}", b.verdict, b.packets.witness()))
                .collect()
        };
        prop_assert_eq!(verdicts(&a), verdicts(&again));
        let common = twin.arena(None);
        prop_assert_eq!(super::determinism::normalized(&a,&common),super::determinism::normalized(&again,&common));
        prop_assert!(branch_counts_agree(&a));

        // Only the tunnel ends of these twins write QoS fields: the outer
        // header has its own marking. So each step with an output outside a
        // tunnel shows the marking of the request. A DSCP that the request
        // does not state has all values.
        let want = match h.dscp {
            FieldValue::Unstated => Uniform::Varies,
            v => Uniform::Value(v),
        };
        for b in a.branches() {
            for s in &b.steps {
                let tunnelled = s
                    .output
                    .witness()
                    .is_some_and(|w| w.current.inner.is_some());
                if tunnelled {
                    continue;
                }
                prop_assert_eq!(s.qos.dscp, want);
                prop_assert!(s.function_qos_unset());
            }
        }
    }
}

/// True if the branch count of each run of the answer and of its replies is
/// the length of the branch list of the run.
fn branch_counts_agree(a: &rsim_engine::Answer) -> bool {
    let runs = a
        .runs
        .iter()
        .enumerate()
        .all(|(r, run)| run.branch_count() == run.branches(r).count());
    let replies = a.replies.iter().all(|r| match &r.result {
        rsim_engine::ReplyResult::Ran(x) => branch_counts_agree(x),
        rsim_engine::ReplyResult::NotRun(_) => true,
    });
    runs && replies
}

trait QosUnset {
    fn function_qos_unset(&self) -> bool;
}

impl QosUnset for rsim_core::TraceStep {
    fn function_qos_unset(&self) -> bool {
        self.qos.traffic_class == rsim_core::Attr::Unset && self.qos.queue == rsim_core::Attr::Unset
    }
}

// ------------------------------------------------------------ ordered rules

fn addr_cond() -> impl Strategy<Value = AddrCond> {
    prop_oneof![
        Just(AddrCond::Any),
        prop::sample::subsequence(
            vec![
                "10.20.0.0/24",
                "10.0.0.0/8",
                "172.31.0.0/16",
                "8.8.8.8/32",
                "203.0.113.10/32"
            ],
            1..3
        )
        .prop_map(|v| AddrCond::prefixes(&v)),
    ]
}

prop_compose! {
    fn a_match()(
        src in addr_cond(),
        dst in addr_cond(),
        proto in prop_oneof![Just(ValueCond::Any), Just(ValueCond::one(PROTO_TCP)), Just(ValueCond::one(PROTO_UDP))],
        sport in prop_oneof![Just(PortCond::Any), Just(PortCond::In(vec![(0, 1023)]))],
        dport in prop_oneof![Just(PortCond::Any), Just(PortCond::one(53)), Just(PortCond::one(443)), Just(PortCond::one(444)), Just(PortCond::In(vec![(20, 80)]))],
        dscp in prop_oneof![Just(ValueCond::Any), Just(ValueCond::one(11)), Just(ValueCond::one(46))],
    ) -> Match {
        MatchFields { src_ip: src, dst_ip: dst, protocol: proto, src_port: sport, dst_port: dport, dscp, ..MatchFields::any() }.into()
    }
}

fn a_rule() -> impl Strategy<Value = Rule<RuleAction>> {
    let action = prop_oneof![Just(RuleAction::Permit), Just(RuleAction::Deny)];
    prop_oneof![
        6 => (a_match(), action.clone()).prop_map(|(m, a)| Rule::new("r", RulePredicate::exact(m), a)),
        // An object with members that are not known: the definite set is
        // narrower than the upper bound, and inside it. The upper bound never
        // constrains the ECN.
        2 => (a_match(), action).prop_map(|(m, a)| {
            Rule::new("bounded", RulePredicate::bounded(m.clone().with_ecn(ValueCond::one(1)), m), a)
        }),
        1 => Just(Rule::unhandled("unhandled", SourceSpan::line("x.conf", 1))),
        1 => a_match().prop_map(|m| {
            Rule::unhandled_within("within", RulePredicate::exact(m), SourceSpan::line("x.conf", 2))
        }),
    ]
}

/// Compare the generated fields directly. Unknown and unstated fields may
/// match a nontrivial condition, but cannot prove it.
fn satisfies(m: &Match, h: &Header, possible: bool) -> bool {
    fn field<T>(v: FieldValue<T>, possible: bool, test: impl FnOnce(T) -> bool) -> bool {
        match v {
            FieldValue::Known(x) => test(x),
            FieldValue::Absent => false,
            FieldValue::Unknown | FieldValue::Unstated => possible,
        }
    }
    let address = |c: &AddrCond, v| match c {
        AddrCond::Any => true,
        AddrCond::In(ps) => field(v, possible, |a| {
            ps.iter().any(|p| {
                let (std::net::IpAddr::V4(x), std::net::IpAddr::V4(y)) = (p.addr(), a) else {
                    panic!("the generator uses IPv4")
                };
                (u32::from(x) ^ u32::from(y)).leading_zeros() >= u32::from(p.len())
            })
        }),
    };
    let number = |c: &ValueCond, v| match c {
        ValueCond::Any => true,
        ValueCond::In(xs) => field(v, possible, |x| xs.contains(&x)),
    };
    let port = |c: &PortCond, v| match c {
        PortCond::Any => true,
        PortCond::In(rs) => field(v, possible, |x| {
            rs.iter().any(|&(lo, hi)| lo <= x && x <= hi)
        }),
    };
    address(m.src_ip(), h.src_ip)
        && address(m.dst_ip(), h.dst_ip)
        && number(m.protocol(), h.protocol)
        && number(m.dscp(), h.dscp)
        && number(m.ecn(), h.ecn)
        && port(m.src_port(), h.src_port)
        && port(m.dst_port(), h.dst_port)
}

/// The oracle for a fixed marking: the actions of all possible first-match
/// rules, from the regions `F_i^+ = M_i^+ minus the union of M_k^- for k < i`.
/// The packet has a definite action if all possible first-match rules agree.
fn oracle_for_header(
    rules: &[Rule<RuleAction>],
    default: RuleAction,
    h: &Header,
) -> Option<RuleAction> {
    let mut possible: Vec<Option<RuleAction>> = Vec::new();
    for r in rules {
        match &r.body {
            // An unhandled rule: M- is empty, M+ is all packets, and its
            // action is not known.
            RuleBody::Unhandled => {
                possible.push(None);
            }
            // An unhandled rule for the packets of its upper bound.
            RuleBody::UnhandledWithin { within } => {
                if satisfies(within.upper(), h, true) {
                    possible.push(None);
                }
            }
            RuleBody::Handled { predicate, action } => {
                if satisfies(predicate.upper(), h, true) {
                    possible.push(Some(*action));
                    if satisfies(predicate.definite(), h, false) {
                        return agree(&possible);
                    }
                }
            }
        }
    }
    possible.push(Some(default));
    agree(&possible)
}

/// Ordered-rule evaluation correlates an unknown DSCP marking across rules so a
/// miss on an earlier rule constrains the same field on later rules. The packet
/// has a definite action if every legal DSCP assignment gives the same action.
fn oracle(rules: &[Rule<RuleAction>], default: RuleAction, h: &Header) -> Option<RuleAction> {
    fn cases<T: Copy>(v: FieldValue<T>, xs: impl IntoIterator<Item = T>) -> Vec<FieldValue<T>> {
        match v {
            FieldValue::Unknown => xs.into_iter().map(FieldValue::Known).collect(),
            _ => vec![v],
        }
    }
    // One representative from each class defined by the generated ranges.
    let src = cases(h.src_port, [0, 1024]);
    let dst = cases(h.dst_port, [0, 20, 53, 54, 81, 443, 444, 445]);
    let mut candidate = h.clone();
    let mut first = None;
    for dscp in cases(h.dscp, 0..64) {
        candidate.dscp = dscp;
        for &sport in &src {
            candidate.src_port = sport;
            for &dport in &dst {
                candidate.dst_port = dport;
                let action = oracle_for_header(rules, default, &candidate)?;
                if first.is_some_and(|x| x != action) {
                    return None;
                }
                first = Some(action);
            }
        }
    }
    first
}

fn agree(v: &[Option<RuleAction>]) -> Option<RuleAction> {
    let first = v[0]?;
    v.iter().all(|a| *a == Some(first)).then_some(first)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The ACL partitions its input, is deterministic, and agrees with the
    /// first-match regions of the ordered rules.
    #[test]
    fn ordered_rules_partition_and_agree_with_the_first_match_regions(
        rules in prop::collection::vec(a_rule(), 0..6),
        default in prop_oneof![Just(RuleAction::Permit), Just(RuleAction::Deny)],
        h in header(),
    ) {
        let acl = AclMatch {
            meta: Meta::new("dev/acl", "dev", &tippingpoint()),
            acl: "acl".into(),
            rules: rules.clone(),
            default,
            next: fid("dev/next"),
            skips_local: false,
        };
        let base = SetBase::build(acl.rules.iter().filter_map(|r| match &r.body {
            RuleBody::Handled { predicate, .. } => Some(predicate),
            RuleBody::UnhandledWithin { within } => Some(within),
            RuleBody::Unhandled => None,
        }))
        .unwrap();
        let arena = SetArena::new(&base, None);
        let input = PacketSet::single(&arena, &h);
        let out = acl.apply(&input, &Context::default(), &FlowState::new());
        prop_assert!(check_partition(&input, &out).is_ok(), "{:?}", check_partition(&input, &out));
        prop_assert_eq!(&out, &acl.apply(&input, &Context::default(), &FlowState::new()));
        let action = |o: &Outcome| match o {
            Outcome::Forward(_) => Some(RuleAction::Permit),
            Outcome::Drop => Some(RuleAction::Deny),
            Outcome::Unknown => None,
            Outcome::Deliver(_) | Outcome::Exit(_) => unreachable!(),
        };
        // A definite result of the concrete oracle holds for each member.
        if let Some(a) = oracle(&rules, default, &h) {
            for b in &out {
                prop_assert_eq!(action(&b.outcome), Some(a));
            }
        }
        // The witness of each branch has all fields stated, and the oracle
        // gives the action of its branch.
        for b in &out {
            let w = b.packets.witness().unwrap();
            prop_assert_eq!(action(&b.outcome), oracle(&rules, default, &w.current), "{:?}", w.current);
        }
    }
}

#[test]
fn the_first_marking_decision_survives_a_later_write() {
    let rule = |line, mark, action| {
        Rule::new(
            format!("rule-{line}"),
            RulePredicate::exact(MatchFields {
                protocol: ValueCond::one(PROTO_TCP),
                dst_port: PortCond::one(443),
                dscp: ValueCond::one(mark),
                ..MatchFields::any()
            }),
            action,
        )
        .with_span(SourceSpan::line("policy", line))
    };
    let acl = AclMatch {
        meta: Meta::new("dev/acl", "dev", &tippingpoint()),
        acl: "acl".into(),
        rules: vec![
            rule(1, 11, RuleAction::Permit),
            rule(2, 11, RuleAction::Deny),
            rule(3, 46, RuleAction::Deny),
        ],
        default: RuleAction::Permit,
        next: fid("dev/next"),
        skips_local: false,
    };
    let arena = SetArena::standalone();
    let empty = PacketSet::single(&arena, &tcp("192.0.2.1", 40001, "203.0.113.1", 443)).empty();
    let mut expected = [(); 3].map(|_| empty.clone());
    for dport in [443, 444] {
        for dscp in 0..64 {
            let h = tcp("192.0.2.1", 40001, "203.0.113.1", dport)
                .with_ecn(3)
                .with_dscp(dscp);
            let decision = match (dport, dscp) {
                (443, 11) => 1,
                (443, 46) => 2,
                _ => 0,
            };
            expected[decision] = expected[decision].union(&PacketSet::single(&arena, &h));
        }
    }
    let input = expected[0].union(&expected[1]).union(&expected[2]);
    let apply = |input| acl.apply(input, &Context::default(), &FlowState::new());
    let out = apply(&input);
    assert_eq!(out.len(), 3);
    check_partition(&input, &out).unwrap();
    for (packets, line, outcome) in [
        (&expected[0], None, Outcome::Forward(fid("dev/next"))),
        (&expected[1], Some(1), Outcome::Forward(fid("dev/next"))),
        (&expected[2], Some(3), Outcome::Drop),
    ] {
        let b = out.iter().find(|b| &b.packets == packets).unwrap();
        assert_eq!(b.outcome, outcome);
        assert_eq!(
            b.spans,
            line.map(|n| SourceSpan::line("policy", n))
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
    let second = expected[1].rewrite(&Rewrite {
        dscp: Some(FieldValue::Known(46)),
        ..Rewrite::default()
    });
    let after = apply(&second);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].outcome, Outcome::Drop);
    assert_eq!(after[0].spans, [SourceSpan::line("policy", 3)]);
    assert_eq!(after[0].packets, second);
    let pair = second.witness().unwrap();
    assert_eq!(pair.original.dscp, FieldValue::Known(11));
    assert_eq!(pair.current.dscp, FieldValue::Known(46));
    assert_eq!(pair.current.ecn, FieldValue::Known(3));
}

fn port_state() -> impl Strategy<Value = PortState> {
    prop_oneof![
        3 => Just(PortState::Up),
        1 => Just(PortState::Down("guest 110 stopped".into())),
        1 => Just(PortState::NotLowered("not lowered".into())),
    ]
}

proptest! {
    /// A host port partitions its input and is deterministic.
    #[test]
    fn a_host_port_partitions_its_input(
        state in port_state(),
        addresses in prop::collection::btree_set(0..ADDRS.len(), 0..3),
        mut h in header(),
        tagged in prop::bool::weighted(0.2),
    ) {
        if tagged {
            h.vlan = FieldValue::Known(10);
            h.inner_vlan = FieldValue::Known(20);
        }
        let mut f = HostPort {
            table: Default::default(),
            meta: Meta::new("n1/tap101i0/check", "n1", &tippingpoint()),
            port: "tap101i0".into(),
            state,
            addresses: addresses.iter().map(|i| format!("{}/32", ADDRS[*i]).parse().unwrap()).collect(),
            next: Some(fid("n1/tap101i0/out")),
        };
        let arena = SetArena::standalone();
        let input = PacketSet::single(&arena, &h);
        let out = f.apply(&input, &Context::default(), &FlowState::new());
        prop_assert!(check_partition(&input, &out).is_ok(), "{:?}", check_partition(&input, &out));
        prop_assert_eq!(&out, &f.apply(&input, &Context::default(), &FlowState::new()));
        f.addresses = vec!["203.0.113.19/32".parse().unwrap()];
        f.table = Default::default();
        for (port,plain,tagged) in [
            (PortState::Up, Outcome::Forward(fid("n1/tap101i0/out")), Outcome::Unknown),
            (PortState::Down("stopped".into()), Outcome::Drop, Outcome::Drop),
            (PortState::NotLowered("unsupported".into()), Outcome::Unknown, Outcome::Unknown),
        ] {
            f.state = port;
            let single = udp("192.0.2.1",40001,"203.0.113.19",53).untagged();
            let mut double = udp("192.0.2.1",40001,"203.0.113.19",53);
            double.vlan = FieldValue::Known(10);
            double.inner_vlan = FieldValue::Known(20);
            double.l2_priority = FieldValue::Known(3);
            double.inner_l2_priority = FieldValue::Known(1);
            double.vlan_tpid = FieldValue::Known(0x88a8);
            double.inner_vlan_tpid = FieldValue::Known(0x8100);
            for (frame,decision) in [(single,plain),(double,tagged)] {
                let packets = PacketSet::single(&arena,&frame);
                let out = f.apply(&packets,&Context::default(),&FlowState::new());
                prop_assert_eq!(out.len(),1);
                prop_assert_eq!(&out[0].outcome,&decision);
                prop_assert_eq!(&out[0].packets,&packets);
            }
        }
    }
}

proptest! {
    /// An egress with 2 or more links partitions its input in each
    /// alternative of its forwarding choice, in the order of the peers, and
    /// is deterministic.
    #[test]
    fn an_egress_with_2_or_more_links_partitions_each_alternative(
        peers in prop::collection::vec(prop::option::weighted(0.8, 0u8..6), 0..5),
        headers in prop::collection::vec(header(), 1..4),
        routed in prop::bool::ANY,
        tag in prop_oneof![
            Just(Tag::Keep),
            Just(Tag::Untagged),
            Just(Tag::Vlan(VlanTag::dot1q(10))),
        ],
    ) {
        let f = Egress {
            mtu: None,
            meta: Meta::new("r1/out/po1", "r1", &generic_router()),
            interface: InterfaceId::new("po1"),
            mode: if routed { EgressMode::Routed } else { EgressMode::Transparent },
            links: peers
                .iter()
                .map(|p| Link {
                    peer: p.map(|n| fid(&format!("sw{n}/in/po1"))),
                    delay_ns: None,
                    provenance: Vec::new(),
                    facts: None,
                })
                .collect(),
            rewrite: Rewrite::default(),
            tag,
            exit: None,
        };
        let ctx = Context {
            neighbour: Attr::Known(NeighbourTarget::Link),
            ..Context::default()
        };
        let arena = SetArena::standalone();
        let input = headers
            .iter()
            .map(|h| PacketSet::single(&arena, h))
            .reduce(|a, b| a.union(&b))
            .unwrap();
        let out = f.apply(&input, &ctx, &FlowState::new());
        prop_assert!(check_partition(&input, &out).is_ok(), "{:?}", check_partition(&input, &out));
        prop_assert_eq!(&out, &f.apply(&input, &ctx, &FlowState::new()));
        let mut expected: Vec<_> = peers.iter().flatten().map(|n| fid(&format!("sw{n}/in/po1"))).collect();
        expected.sort();
        let peered = expected.len();
        if peered==0 {
            prop_assert_eq!(out.len(),1);
            prop_assert_eq!(&out[0].outcome,&Outcome::Unknown);
            prop_assert_eq!(out[0].reason.code,rsim_core::ReasonCode::NoLink);
            prop_assert_eq!(&out[0].packets,&input);
        } else {
            let packets = match tag {
                Tag::Keep => input.clone(),
                Tag::Untagged => input.set_vlan(None),
                Tag::Vlan(_) => input.set_vlan(Some(VlanTag::dot1q(10))).clear_inner_vlan(),
                Tag::Two(..) => unreachable!(),
            };
            prop_assert_eq!(out.len(),peered);
            for (b,target) in out.iter().zip(expected) {
                if let Some(alt)=&b.alternative {
                    prop_assert_eq!(&alt.label,&target.to_string());
                }
                prop_assert_eq!(&b.outcome,&Outcome::Forward(target));
                prop_assert_eq!(&b.packets,&packets);
            }
        }
        if peered >= 2 {
            prop_assert_eq!(out.len(), peered);
            let mut last: Option<String> = None;
            for (i, b) in out.iter().enumerate() {
                let a = b.alternative.as_ref().unwrap();
                prop_assert_eq!(a.kind, AlternativeKind::Choice);
                prop_assert_eq!(a.index as usize, i);
                prop_assert_eq!(a.count as usize, peered);
                prop_assert!(last.as_ref() <= Some(&a.label));
                last = Some(a.label.clone());
            }
        } else {
            prop_assert!(out.iter().all(|b| b.alternative.is_none()));
        }
    }

    /// A host resolution with 2 or more gateways partitions its input in
    /// each candidate gateway and is deterministic.
    #[test]
    fn a_host_resolution_with_2_or_more_gateways_partitions_each_candidate(
        known in prop::collection::btree_set(0..ADDRS.len(), 1..6),
        local in prop::collection::btree_set(
            prop_oneof![Just("10.20.0.0/24"), Just("172.31.10.0/24"), Just("192.0.2.0/24")],
            0..3,
        ),
        gateways in prop::collection::btree_set(0xa0u8..0xb0, 2..5),
        headers in prop::collection::vec(header(), 1..4),
    ) {
        let host = |m: u8| HostMac {
            mac: Mac([0x00, 0x00, 0x5e, 0x00, 0x53, m]),
            spans: Vec::new(),
        };
        let mut hosts = TriePrefixTable::new();
        for (i, a) in known.iter().enumerate() {
            hosts.insert(Prefix::host(ip(ADDRS[*a])), host(u8::try_from(i).unwrap()));
        }
        let mut f = HostResolution {
            meta: Meta::new("sw1/host/port/1", "sw1", &generic_router()),
            interface: InterfaceId::new("port/1"),
            hosts,
            local: local.iter().map(|p| p.parse().unwrap()).collect(),
            gateway: gateways.iter().map(|m| host(*m)).collect(),
            next: fid("sw1/port/1/in"),
        };
        let arena = SetArena::standalone();
        let input = headers
            .iter()
            .map(|h| PacketSet::single(&arena, &h.clone().untagged()))
            .reduce(|a, b| a.union(&b))
            .unwrap();
        let out = f.apply(&input, &Context::default(), &FlowState::new());
        prop_assert!(check_partition(&input, &out).is_ok(), "{:?}", check_partition(&input, &out));
        prop_assert_eq!(&out, &f.apply(&input, &Context::default(), &FlowState::new()));
        for b in &out {
            if let Some(a) = &b.alternative {
                prop_assert_eq!(a.kind, AlternativeKind::Candidate);
                prop_assert_eq!(a.count as usize, gateways.len());
                prop_assert!(b.assumption.is_some());
            }
        }
        let source = ADDRS[*known.first().unwrap()];
        let query = |dst| PacketSet::single(&arena,&udp(source,40002,dst,53).untagged());
        let off_link = query("203.0.113.33");
        let choices = f.apply(&off_link,&Context::default(),&FlowState::new());
        prop_assert_eq!(choices.len(),gateways.len());
        let image = |input:&PacketSet,dst| input.rewrite(&Rewrite {
            src_mac: Some(FieldValue::Known(host(0).mac)),
            dst_mac: Some(FieldValue::Known(host(dst).mac)),
            ..Rewrite::default()
        });
        for (i,(b,m)) in choices.iter().zip(&gateways).enumerate() {
            let alt = b.alternative.as_ref().unwrap();
            prop_assert_eq!(alt.index as usize,i);
            prop_assert_eq!(alt.count as usize,gateways.len());
            prop_assert_eq!(alt.kind,AlternativeKind::Candidate);
            prop_assert!(b.assumption.is_some());
            prop_assert_eq!(&b.outcome,&Outcome::Forward(fid("sw1/port/1/in")));
            prop_assert_eq!(&b.packets,&image(&off_link,*m));
        }
        f.local.push("203.0.113.0/24".parse().unwrap());
        f.hosts.insert(Prefix::host(ip("203.0.113.33")),host(0xee));
        let local = f.apply(&off_link,&Context::default(),&FlowState::new());
        prop_assert_eq!(local.len(),1);
        prop_assert!(local[0].alternative.is_none());
        prop_assert_eq!(&local[0].outcome,&Outcome::Forward(fid("sw1/port/1/in")));
        prop_assert_eq!(&local[0].packets,&image(&off_link,0xee));
        let missing = query("203.0.113.34");
        let gap = f.apply(&missing,&Context::default(),&FlowState::new());
        prop_assert_eq!(gap.len(),1);
        prop_assert_eq!(&gap[0].outcome,&Outcome::Unknown);
        prop_assert_eq!(&gap[0].packets,&missing);
    }
}

proptest! {
    /// The port functions of a bridge domain whose frames can have an inner
    /// tag, and the push of the tag of a tunnel port, partition their input
    /// and are deterministic.
    #[test]
    fn the_functions_of_a_stacked_bridge_domain_partition_their_input(
        frames in prop::collection::vec(
            (
                prop::option::of(prop_oneof![Just(1u16), Just(20), Just(21), Just(300)]),
                prop::option::of(prop_oneof![Just(5u16), Just(7)]),
                prop_oneof![Just(0x8100u16), Just(0x88a8)],
                header(),
            ),
            1..5,
        ),
        native in prop::bool::ANY,
        stacked in prop::bool::ANY,
    ) {
        let arena = SetArena::standalone();
        let input = frames
            .iter()
            .map(|(outer, inner, tpid, h)| {
                let mut h = h.clone().untagged();
                if let Some(v) = outer {
                    h.vlan = FieldValue::Known(*v);
                    h.vlan_tpid = FieldValue::Known(*tpid);
                    h.l2_priority = FieldValue::Known(0);
                    if let Some(c) = inner {
                        h.inner_vlan = FieldValue::Known(*c);
                        h.inner_vlan_tpid = FieldValue::Known(0x8100);
                        h.inner_l2_priority = FieldValue::Known(0);
                    }
                }
                PacketSet::single(&arena, &h)
            })
            .reduce(|a, b| a.union(&b))
            .unwrap();
        let bd = |v: u16| BridgeDomainId::new(format!("sw1/vlan{v}"));
        let stacked_bds: BTreeSet<BridgeDomainId> = if stacked {
            BTreeSet::from([bd(300)])
        } else {
            BTreeSet::new()
        };
        let mut tags = TagRules::not_known(&[0x8100], Some(1));
        tags.tpids = BTreeSet::from([0x8100]);
        if stacked {
            tags.stacked = BTreeSet::from([300]);
        }
        tags.unknown = BTreeMap::from([(21, "frame with the translated VLAN 21".to_string())]);
        let p = generic_router();
        let ingress = PortIngress {
            meta: Meta::new("sw1/port/1/in", "sw1", &p),
            port: PortId::new("port/1"),
            native: Some(bd(1)),
            tagged: BTreeMap::from([(20, bd(20)), (300, bd(300))]),
            tags,
            next: fid("sw1/mac"),
        };
        let push = TagStack {
            meta: Meta::new("sw1/port/2/in", "sw1", &p),
            port: PortId::new("port/2"),
            op: TagOp::Push(VlanTag::dot1q(300)),
            next: fid("sw1/port/2/tunnel"),
        };
        let lookup = MacLookup {
            meta: Meta::new("sw1/mac", "sw1", &p),
            tables: BTreeMap::new().into(),
            egress: BTreeMap::new(),
            flood: fid("sw1/flood"),
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::new(),
            stacked: stacked_bds.clone(),
        };
        let egress = PortEgress {
            transparent: false,
            meta: Meta::new("sw1/port/3/out", "sw1", &p),
            port: PortId::new("port/3"),
            native: native.then(|| bd(300)),
            tagged: if native {
                BTreeMap::new()
            } else {
                BTreeMap::from([(bd(300), VlanTag::dot1q(300))])
            },
            peers: vec![rsim_functions::PortPeer {
                target: fid("sw2/port/1/in"),
                link: None,
            }],
            hosts: BTreeMap::new(),
            stacked: stacked_bds,
            mtu: None,
        };
        let in_300 = Context {
            bridge_domain: Attr::Known(bd(300)),
            ingress_port: Attr::Known(PortId::new("port/1")),
            ..Context::default()
        };
        let mut sample = udp("192.0.2.1",40001,"203.0.113.5",53).untagged();
        sample.dst_mac = FieldValue::Known(Mac([2,0,0,0,0,5]));
        let packet = |v, tpid| {
            let mut h = sample.clone();
            if let Some(v) = v {
                h.vlan = FieldValue::Known(v);
                h.vlan_tpid = FieldValue::Known(tpid);
                h.l2_priority = FieldValue::Known(3);
            }
            PacketSet::single(&arena,&h)
        };
        let apply = |f:&dyn NetFunction,packets:&PacketSet,ctx:&Context| {
            let mut out = f.apply(packets,ctx,&FlowState::new());
            assert_eq!(out.len(),1,"{}",f.id());
            out.pop().unwrap()
        };
        for (v,tpid,domain) in [
            (None,0x8100,Some(1)),(Some(20),0x8100,Some(20)),
            (Some(21),0x8100,None),(Some(20),0x88a8,None)
        ] {
            let packets = packet(v,tpid);
            let b = apply(&ingress,&packets,&Context::default());
            prop_assert_eq!(&b.packets,&packets);
            if let Some(v)=domain {
                prop_assert_eq!(b.outcome, Outcome::Forward(fid("sw1/mac")));
                prop_assert_eq!(b.ctx.bridge_domain,Attr::Known(bd(v)));
            } else {
                prop_assert_eq!(b.outcome, Outcome::Unknown);
            }
        }
        let customer = packet(Some(20),0x8100);
        let pushed = apply(&push,&customer,&Context::default());
        prop_assert_eq!(pushed.outcome,Outcome::Forward(fid("sw1/port/2/tunnel")));
        let frame = pushed.packets.witness().unwrap().current;
        prop_assert_eq!(frame.vlan,FieldValue::Known(300));
        prop_assert_eq!(frame.inner_vlan,FieldValue::Known(20));
        prop_assert_eq!(frame.inner_l2_priority,FieldValue::Known(3));
        prop_assert_eq!(frame.inner_vlan_tpid,FieldValue::Known(0x8100));
        let accepted = apply(&ingress,&pushed.packets,&Context::default());
        if stacked {
            prop_assert_eq!(accepted.outcome,Outcome::Forward(fid("sw1/mac")));
            prop_assert_eq!(&accepted.ctx.bridge_domain,&Attr::Known(bd(300)));
            let hop = apply(&lookup,&accepted.packets,&accepted.ctx);
            prop_assert_eq!(hop.outcome,Outcome::Forward(fid("sw1/flood")));
            prop_assert_eq!(&hop.packets,&pushed.packets);
            let sent = apply(&egress,&hop.packets,&hop.ctx);
            prop_assert_eq!(sent.outcome,Outcome::Forward(fid("sw2/port/1/in")));
            prop_assert_eq!(sent.packets,if native {customer} else {pushed.packets});
        } else {
            prop_assert_eq!(accepted.outcome,Outcome::Unknown);
        }
        for (f, ctx) in [
            (&ingress as &dyn NetFunction, Context::default()),
            (&push, Context::default()),
            (&lookup, in_300.clone()),
            (&egress, in_300),
        ] {
            let out = f.apply(&input, &ctx, &FlowState::new());
            prop_assert!(check_partition(&input, &out).is_ok(), "{}: {:?}", f.id(), check_partition(&input, &out));
            prop_assert_eq!(&out, &f.apply(&input, &ctx, &FlowState::new()));
        }
    }
}
