//! Exercise the route maps as read from IOS XE and NX-OS text. Each expectation
//! comes from the source clauses and the address or AS token at the edge.
use rsim_ingest::estate::{Input, assemble};
use rsim_routing::bgp::{
    AsPath, Asn, BgpPath, Direction, MatchReads, Peer, PolicyContext, PolicyResult, PolicySet,
    RouteKey, SessionKind, evaluate,
};

fn read(lines: &str) -> PolicySet {
    let config = format!(
        "hostname edge\n{lines}\nrouter bgp 64500\n bgp router-id 192.0.2.1\n neighbor 192.0.2.2 remote-as 64501\n neighbor 192.0.2.2 route-map IN in\n"
    );
    policies(Input::Iosxe {
        name: "edge".into(),
        file: "edge/config".into(),
        config: config.into_bytes(),
        collected: Default::default(),
        sections: Default::default(),
    })
}

fn policies(input: Input) -> PolicySet {
    let e = assemble(vec![input]);
    let set = e
        .bgp_routing
        .unwrap()
        .input
        .processes
        .into_iter()
        .find(|p| p.vrf == "default")
        .unwrap()
        .policy;
    assert!(!set.policies["IN"].spans.is_empty());
    set
}

fn run(set: &PolicySet, prefix: &str, tail: u32) -> PolicyResult {
    let peer = Peer {
        address: Some("192.0.2.2".parse().unwrap()),
        router_id: None,
        asn: Asn(64501),
        kind: SessionKind::Ebgp,
    };
    let route = BgpPath::new(peer, None, AsPath::sequence(&[64501, tail]));
    let ctx = PolicyContext {
        set,
        direction: Direction::Import,
        local_address: None,
        peer_address: None,
        default_local_pref: 100,
        match_reads: MatchReads::Input,
    };
    evaluate(
        &set.policies["IN"],
        &RouteKey::unicast(prefix.parse().unwrap()),
        &route,
        &ctx,
    )
}

#[test]
fn numeric_order_and_continue_use_address_family_boundaries_and_whole_as_tokens() {
    for (family, default, inside, below, host, other, bits) in [
        (
            "ip",
            "0.0.0.0/0",
            "192.0.2.0/24",
            "192.0.2.0/31",
            "192.0.2.1/32",
            "198.51.100.1/32",
            32,
        ),
        (
            "ipv6",
            "::/0",
            "2001:db8::/64",
            "2001:db8::/127",
            "2001:db8::1/128",
            "2001:db8:1::1/128",
            128,
        ),
    ] {
        let set = read(&format!(
            "{family} prefix-list P seq 100 deny {default} le {bits}
{family} prefix-list P seq 20 permit {inside} ge {bits}
{family} prefix-list D seq 5 permit {default}
ip as-path access-list 5 permit _64502$
route-map IN permit 100
 set metric 123
route-map IN deny 40
route-map IN permit 20
 match {family} address prefix-list P D
 match as-path 5
 set local-preference 202
 continue 100"
        ));
        for prefix in [default, inside, below, host, other] {
            for tail in [64502, 164502, 645020] {
                let result = run(&set, prefix, tail);
                if tail == 64502 && [default, host].contains(&prefix) {
                    let PolicyResult::Permit(path) = result else {
                        panic!("{prefix} {tail} {result:?}")
                    };
                    assert_eq!((path.local_pref, path.med), (Some(202), Some(123)));
                } else {
                    assert_eq!(result, PolicyResult::Deny, "{prefix} {tail}");
                }
            }
        }
    }
}

#[test]
fn malformed_as_patterns_only_affect_routes_that_can_reach_a_different_action() {
    for equal in [true, false] {
        let fallback = if equal { "permit" } else { "deny" };
        let set = read(&format!(
            "ip prefix-list P seq 5 permit 192.0.2.0/24
ip as-path access-list 5 permit [1-
route-map IN permit 10
 match as-path 5
 match ip address prefix-list P
route-map IN {fallback} 20"
        ));
        let hit = run(&set, "192.0.2.0/24", 64502);
        let miss = run(&set, "198.51.100.0/24", 64502);
        if equal {
            assert!(matches!(hit, PolicyResult::Permit(_)), "{hit:?}");
            assert!(matches!(miss, PolicyResult::Permit(_)), "{miss:?}");
        } else {
            assert!(
                matches!(hit, PolicyResult::Unknown(ref u) if u.reason==rsim_routing::bgp::Reason::PolicyClauseNotEvaluated && !u.details.is_empty()),
                "{hit:?}"
            );
            assert_eq!(miss, PolicyResult::Deny);
        }
    }
}

#[test]
fn conflicting_route_map_sequences_cannot_be_settled_by_snapshot_order() {
    crate::cases::check!(
        conflicting_route_map_sequences_cannot_be_settled_by_snapshot_order_case,
        conflicting_prefix_list_sequences_cannot_be_settled_by_snapshot_order,
    );
}

fn conflicting_route_map_sequences_cannot_be_settled_by_snapshot_order_case() {
    for (a, b) in [("permit", "permit"), ("permit", "deny"), ("deny", "permit")] {
        let set = read(&format!("route-map IN {a} 10\nroute-map IN {b} 10"));
        let result = run(&set, "192.0.2.0/24", 64502);
        let spans = &set.policies["IN"].spans;
        assert_eq!(
            spans.iter().map(|s| s.first_line).collect::<Vec<_>>(),
            [2, 3]
        );
        if a == b {
            assert!(matches!(result, PolicyResult::Permit(_)), "{result:?}");
        } else {
            assert!(
                matches!(result, PolicyResult::Unknown(ref u) if u.reason==rsim_routing::bgp::Reason::PolicyClauseNotEvaluated && u.details.iter().any(|s|s.contains("conflicting route-map sequence"))),
                "{a} {b} {result:?}"
            );
        }
    }
}

fn conflicting_prefix_list_sequences_cannot_be_settled_by_snapshot_order() {
    for (a, b) in [("permit", "permit"), ("permit", "deny"), ("deny", "permit")] {
        let set = read(&format!(
            "ip prefix-list P seq 5 {a} 192.0.2.0/24
ip prefix-list P seq 5 {b} 192.0.2.0/24
route-map IN permit 10
 match ip address prefix-list P"
        ));
        let result = run(&set, "192.0.2.0/24", 64502);
        let entries = &set.prefix_lists["ip P"].entries;
        assert_eq!(
            entries
                .iter()
                .map(|r| (r.seq, r.permit))
                .collect::<Vec<_>>(),
            [(5, a == "permit"), (5, b == "permit")]
        );
        assert_eq!(run(&set, "198.51.100.0/24", 64502), PolicyResult::Deny);
        if a == b {
            assert!(matches!(result, PolicyResult::Permit(_)), "{result:?}");
        } else {
            assert!(
                matches!(result, PolicyResult::Unknown(ref u) if u.reason==rsim_routing::bgp::Reason::PolicyClauseNotEvaluated && !u.details.is_empty()),
                "{a} {b} {result:?}"
            );
        }
    }
}

#[test]
fn invalid_ge_and_le_limits_cannot_become_a_permit_or_deny() {
    let control = read(
        "ip prefix-list P seq 5 permit 192.0.2.0/24 ge 25 le 32\nroute-map IN permit 10\n match ip address prefix-list P",
    );
    assert!(matches!(
        run(&control, "192.0.2.1/32", 64502),
        PolicyResult::Permit(_)
    ));
    assert_eq!(run(&control, "192.0.2.0/24", 64502), PolicyResult::Deny);
    for bounds in ["ge 30 le 29", "ge 33", "le 33", "ge 16", "le 23"] {
        let set = read(&format!(
            "ip prefix-list P seq 5 permit 192.0.2.0/24 {bounds}
route-map IN permit 10
 match ip address prefix-list P"
        ));
        let result = run(&set, "192.0.2.1/32", 64502);
        assert!(
            matches!(result, PolicyResult::Unknown(ref u) if u.reason==rsim_routing::bgp::Reason::PolicyClauseNotEvaluated && !u.details.is_empty()),
            "{bounds} {result:?}"
        );
    }
}

#[test]
fn explicit_sequence_after_the_highest_nxos_prefix_entry_needs_no_increment() {
    let set = policies(Input::Nxos {
        name: "edge".into(),
        file: "edge/config".into(),
        config: b"hostname edge
feature bgp
ip prefix-list P seq 4294967294 deny 0.0.0.0/0 le 32
ip prefix-list P seq 10 permit 192.0.2.0/24
route-map IN permit 10
  match ip address prefix-list P
router bgp 64500
  router-id 192.0.2.1
  neighbor 192.0.2.2
    remote-as 64501
    address-family ipv4 unicast
      route-map IN in
"
        .to_vec(),
        collected: Default::default(),
        sections: Default::default(),
    });
    assert!(matches!(
        run(&set, "192.0.2.0/24", 64502),
        PolicyResult::Permit(_)
    ));
    assert_eq!(run(&set, "198.51.100.0/24", 64502), PolicyResult::Deny);
}

#[test]
fn ambiguity_stops_at_the_disputed_guard_and_a_known_earlier_match_wins() {
    for lines in [
        "ip prefix-list P seq 10 permit 192.0.2.0/24
ip prefix-list P seq 10 deny 192.0.2.0/24
ip prefix-list P seq 5 permit 198.51.100.0/24
route-map IN permit 10
 match ip address prefix-list P",
        "ip prefix-list P seq 5 permit 192.0.2.0/24
ip prefix-list Q seq 5 permit 198.51.100.0/24
route-map IN permit 5
 match ip address prefix-list Q
route-map IN permit 10
 match ip address prefix-list P
route-map IN deny 10
 match ip address prefix-list P",
    ] {
        let set = read(lines);
        assert!(matches!(
            run(&set, "192.0.2.0/24", 64502),
            PolicyResult::Unknown(ref u) if u.reason==rsim_routing::bgp::Reason::PolicyClauseNotEvaluated && !u.details.is_empty()
        ));
        assert!(matches!(
            run(&set, "198.51.100.0/24", 64502),
            PolicyResult::Permit(_)
        ));
        assert_eq!(run(&set, "203.0.113.0/24", 64502), PolicyResult::Deny);
    }
}

#[test]
fn a_repeated_continue_retains_both_spans_and_adds_the_metric_once() {
    let clause = "route-map IN permit 10\n set metric +5\n continue";
    let set = read(&format!("{clause}\n{clause}\nroute-map IN permit 20"));
    let PolicyResult::Permit(path) = run(&set, "192.0.2.0/24", 64502) else {
        panic!("permit")
    };
    assert_eq!(path.med, Some(5));
    assert_eq!(set.policies["IN"].spans.len(), 3);
    let spans = &set.policies["IN"].spans;
    assert_eq!(
        spans
            .iter()
            .map(|s| (s.file.as_ref(), s.first_line, s.last_line))
            .collect::<Vec<_>>(),
        [
            ("edge/config", 2, 4),
            ("edge/config", 5, 7),
            ("edge/config", 8, 8)
        ]
    );
}
