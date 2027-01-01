//! Property tests: the branches partition the input in each alternative of a
//! forwarding choice, the result is deterministic, the branch count of a run
//! is the length of its branch list, and a function with no QoS write leaves
//! the marking and the class unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use proptest::prelude::*;
use rsim_core::{
    AddrCond, AlternativeKind, Attr, BridgeDomainId, Context, FieldValue, FlowState, Header,
    InterfaceId, Mac, Match, MatchClass, MatchFields, NeighbourTarget, NetFunction, Outcome,
    PROTO_ICMP, PROTO_TCP, PROTO_UDP, PacketSet, PortCond, PortId, Prefix, PrefixTable, Rewrite,
    RulePredicate, SetArena, SetBase, SourceSpan, TriePrefixTable, Uniform, ValueCond, VlanTag,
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
        dport in field(prop_oneof![Just(22u16), Just(23), Just(53), Just(80), Just(443), Just(8443)]),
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
        dport in prop_oneof![Just(PortCond::Any), Just(PortCond::one(53)), Just(PortCond::In(vec![(20, 80)]))],
        dscp in prop_oneof![Just(ValueCond::Any), Just(ValueCond::one(46))],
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
                if within.classify(h) != MatchClass::NoMatch {
                    possible.push(None);
                }
            }
            RuleBody::Handled { predicate, action } => match predicate.classify(h) {
                MatchClass::NoMatch => {}
                MatchClass::Uncertain => possible.push(Some(*action)),
                MatchClass::Match => {
                    possible.push(Some(*action));
                    return agree(&possible);
                }
            },
        }
    }
    possible.push(Some(default));
    agree(&possible)
}

/// Ordered-rule evaluation correlates an unknown DSCP marking across rules so a
/// miss on an earlier rule constrains the same field on later rules. The packet
/// has a definite action if every legal DSCP assignment gives the same action.
fn oracle(rules: &[Rule<RuleAction>], default: RuleAction, h: &Header) -> Option<RuleAction> {
    if h.dscp != FieldValue::Unknown {
        return oracle_for_header(rules, default, h);
    }
    let mut candidate = h.clone();
    candidate.dscp = FieldValue::Known(0);
    let first = oracle_for_header(rules, default, &candidate)?;
    for dscp in 1..64u8 {
        candidate.dscp = FieldValue::Known(dscp);
        if oracle_for_header(rules, default, &candidate) != Some(first) {
            return None;
        }
    }
    Some(first)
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
        let f = HostPort {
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
    }
}

proptest! {
    /// An egress with 2 or more links partitions its input in each
    /// alternative of its forwarding choice, in the order of the peers, and
    /// is deterministic.
    #[test]
    fn an_egress_with_2_or_more_links_partitions_each_alternative(
        peers in prop::collection::vec(prop::option::weighted(0.8, 0u8..6), 2..5),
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
        let peered = peers.iter().filter(|p| p.is_some()).count();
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
        let f = HostResolution {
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
