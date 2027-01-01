//! A bounded NAT fixture. The harness supplies reservations and their
//! lifetimes. SourceNat generates the two address choices for each fixed
//! port, and real session lookup and commit process each admissible choice.

use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    AddrCond, Attr, Context, FieldValue::Known, FlowState, Header, Mac, MatchFields, NetFunction,
    PROTO_UDP, PacketPair, PacketSet, PortCond, Prefix, ReasonCode, RulePredicate, SetArena,
};
use rsim_functions::{
    Meta, NatAction, PortTranslation, Rule, SessionCommit, SessionLookup, SourceNat,
};

const POOL: [(&str, u16); 4] = [
    ("198.51.100.10", 42000),
    ("198.51.100.10", 42001),
    ("198.51.100.11", 42000),
    ("198.51.100.11", 42001),
];
const SERVER: (&str, u16) = ("203.0.113.53", 53);
const CLIENTS: [(&str, u16); 2] = [("192.0.2.10", 40000), ("192.0.2.11", 40001)];

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn datagram((src, sport): (&str, u16), (dst, dport): (&str, u16)) -> Header {
    let mut h = Header::request(ip(src), ip(dst), PROTO_UDP)
        .with_src_port(sport)
        .with_dst_port(dport)
        .with_dscp(0)
        .with_ecn(0)
        .untagged();
    let mac = |id| Known(Mac([0, 0, 0x5e, 0, 0x53, id]));
    (h.src_mac, h.dst_mac) = if src == SERVER.0 {
        (mac(2), mac(1))
    } else {
        (mac(1), mac(2))
    };
    h
}

fn meta(device: &str, operation: &str) -> Meta {
    Meta {
        id: format!("{device}/{operation}").into(),
        device: device.into(),
        provenance: vec![rsim_core::SourceSpan::line("synthetic-nat", 1)],
        processing_delay_ns: None,
        profile: "test".into(),
    }
}

fn context(device: &str, vrf: &str) -> Context {
    Context {
        device: Attr::Known(device.into()),
        vrf: Attr::Known(vrf.into()),
        egress_interface: Attr::Known("outside".into()),
        ..Default::default()
    }
}

fn lookup(device: &str) -> SessionLookup {
    SessionLookup {
        meta: meta(device, "lookup"),
        next: format!("{device}/nat").into(),
        states: Default::default(),
    }
}

fn candidates(ar: &Arc<SetArena>, client: (&str, u16)) -> PacketSet {
    let input = PacketSet::single(ar, &datagram(client, SERVER));
    let mut possibilities = input.empty();
    for port in [42000, 42001] {
        let nat = SourceNat::new(
            meta("fw", "nat"),
            "pool".into(),
            vec![(
                None,
                Rule::new(
                    "10",
                    RulePredicate::exact(MatchFields::any()),
                    NatAction::TranslatePool {
                        start: ip("198.51.100.10"),
                        end: ip("198.51.100.11"),
                        port: PortTranslation::To(port),
                    },
                ),
            )],
            "fw/commit".into(),
        );
        let mut initial = lookup("fw").apply(&input, &context("fw", "blue"), &FlowState::new());
        assert_eq!(initial.len(), 1);
        let first = initial.remove(0);
        let mut branches = nat.apply(&first.packets, &first.ctx, &first.state);
        assert_eq!(branches.len(), 1);
        let branch = branches.remove(0);
        assert_eq!(branch.reason.code, ReasonCode::Translated);
        assert!(possibilities.intersect(&branch.packets).is_empty());
        possibilities = possibilities.union(&branch.packets);
        for wire in POOL.into_iter().filter(|p| p.1 == port) {
            let selected = PacketSet::pair(
                ar,
                &PacketPair {
                    original: datagram(client, SERVER),
                    current: datagram(wire, SERVER),
                },
            );
            assert!(!selected.is_empty() && selected.is_subset(&branch.packets));
            let commit = SessionCommit {
                meta: meta("fw", "commit"),
                next: "fw/out".into(),
                keep_untranslated: true,
            };
            let mut committed = commit.apply(&selected, &branch.ctx, &branch.state);
            assert_eq!(committed.len(), 1);
            let mut state = committed.remove(0).state;
            assert_eq!(state.sessions(&"fw".into()).len(), 1);
            assert!(branch.state.sessions(&"fw".into()).is_empty());
            state.start_reply();
            let original = datagram(SERVER, client);
            let restored = PacketSet::single(ar, &original);
            for other in POOL {
                let probe = PacketSet::pair(
                    ar,
                    &PacketPair {
                        original: original.clone(),
                        current: datagram(SERVER, other),
                    },
                );
                for (owner, vrf) in [("fw", "blue"), ("other", "blue"), ("fw", "red")] {
                    let results = lookup(owner).apply(&probe, &context(owner, vrf), &state);
                    assert_eq!(results.len(), 1);
                    let expected = other == wire && owner == "fw" && vrf == "blue";
                    assert_eq!(
                        results[0].reason.code == ReasonCode::SessionMatched,
                        expected
                    );
                    assert_eq!(
                        &results[0].packets,
                        if expected { &restored } else { &probe }
                    );
                }
            }
        }
    }
    possibilities
}

/// Remove reservations by current address and port, independently of the
/// original sender. The control builds each legal pair from literal tuples.
fn available(
    ar: &Arc<SetArena>,
    client: (&str, u16),
    all: &PacketSet,
    occupied: usize,
) -> PacketSet {
    let mut remaining = all.clone();
    let mut explicit = all.empty();
    for (i, wire) in POOL.into_iter().enumerate() {
        if occupied & (1 << i) == 0 {
            explicit = explicit.union(&PacketSet::pair(
                ar,
                &PacketPair {
                    original: datagram(client, SERVER),
                    current: datagram(wire, SERVER),
                },
            ));
        } else {
            let split = remaining.split(&RulePredicate::exact(MatchFields {
                src_ip: AddrCond::In(vec![Prefix::host(ip(wire.0))]),
                src_port: PortCond::one(wire.1),
                ..MatchFields::any()
            }));
            assert!(split.uncertain.is_empty() && !split.matched.is_empty());
            remaining = split.unmatched;
        }
    }
    assert_eq!(remaining, explicit);
    assert_eq!(remaining.is_empty(), occupied == 15);
    remaining
}

#[test]
fn all_reservations_in_a_two_address_two_port_pool() {
    let ar = SetArena::standalone();
    let [a, b] = CLIENTS.map(|client| candidates(&ar, client));
    let mut singles = 0;
    let mut simultaneous = 0;
    for occupied in 0..16 {
        let first = available(&ar, CLIENTS[0], &a, occupied);
        let independent = available(&ar, CLIENTS[1], &b, occupied);
        for (i, wire) in POOL.into_iter().enumerate() {
            let pair = |client| PacketPair {
                original: datagram(client, SERVER),
                current: datagram(wire, SERVER),
            };
            assert_eq!(first.contains(&pair(CLIENTS[0])), occupied & (1 << i) == 0);
            if occupied & (1 << i) != 0 {
                continue;
            }
            singles += 1;
            // A reservation made at t=0 expires at t=2. A separate history
            // and the state at expiry can both assign the same tuple to B.
            for t in [1, 2, 3] {
                let busy = if t < 2 { occupied | (1 << i) } else { occupied };
                let next = available(&ar, CLIENTS[1], &b, busy);
                assert_eq!(next.contains(&pair(CLIENTS[1])), t >= 2);
                if t >= 2 {
                    assert_eq!(next, independent);
                    continue;
                }
                for (j, second) in POOL.into_iter().enumerate() {
                    let probe = PacketPair {
                        original: datagram(CLIENTS[1], SERVER),
                        current: datagram(second, SERVER),
                    };
                    let permitted = i != j && occupied & (1 << j) == 0;
                    assert_eq!(next.contains(&probe), permitted);
                    simultaneous += usize::from(permitted);
                }
            }
        }
        assert!(ar.fault().is_none());
    }
    assert_eq!((singles, simultaneous), (32, 48));
}
