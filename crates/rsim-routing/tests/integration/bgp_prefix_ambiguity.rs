//! Two equal Boolean outcomes can hide a disputed sequence when class
//! signatures use whichever source row happened to appear first.
use crate::bgp_common::*;
use rsim_core::SourceSpan;
use rsim_routing::Platform;
use rsim_routing::bgp::{
    BaseBgp, Clause, MatchTerm, PolicyBody, PrefixList, PrefixListEntry, RoutePolicy, RouteState,
    compute_on, install_candidates,
};

const ALLOW: &str = "192.0.2.0/24";
const DENY: &str = "198.51.100.0/24";
const DISPUTED: &str = "203.0.113.0/24";
const PEER: &str = "192.0.2.9";

fn configured(reverse: bool, conflict: bool) -> Lab {
    let mut lab = Lab::default();
    lab.router("edge", Platform::Iosxe, 64501, "192.0.2.1");
    for (line, prefix) in [(1, ALLOW), (2, DENY), (3, DISPUTED)] {
        lab.seed("edge", PEER, 64502, prefix, &[64502], None);
        lab.input
            .seeds
            .last_mut()
            .unwrap()
            .path
            .spans
            .push(SourceSpan::line("edge/received", line));
    }
    let entry =
        |seq, action, prefix| PrefixListEntry::new(seq, action, pfx(prefix), None, None, None);
    let mut entries = vec![
        entry(5, true, ALLOW),
        entry(10, false, DENY),
        entry(20, true, DISPUTED),
    ];
    if conflict {
        entries.push(entry(20, false, DISPUTED));
    }
    if reverse {
        entries.reverse();
        lab.input.seeds.reverse();
    }
    let policy = &mut lab.proc("edge").policy;
    policy
        .prefix_lists
        .insert("P".into(), PrefixList::new(entries));
    let mut clause = Clause::new(10, true);
    clause.matches.push(MatchTerm::PrefixList(vec!["P".into()]));
    policy.policies.insert(
        "IN".into(),
        RoutePolicy {
            name: "IN".into(),
            body: PolicyBody::RouteMap(vec![clause]),
            spans: vec![],
        },
    );
    lab.neighbor_mut("edge", PEER).import_policy = Some("IN".into());
    lab
}

#[test]
fn an_ambiguous_match_never_shares_a_permit_or_deny_representative() {
    for reversed in [false, true] {
        let base = configured(!reversed, false);
        let result = base.run();
        assert!(best(&result, "edge", DISPUTED).is_some());
        let held = BaseBgp {
            input: &base.input,
            igp: &base.igp,
            result: &result,
        };
        let now = configured(reversed, true);
        let fresh = now.run();
        assert_eq!(compute_on(&now.input, &now.igp, &held).unwrap(), fresh);
        let allowed = best(&fresh, "edge", ALLOW).unwrap();
        assert_eq!(allowed.best.next_hop, Some(ip(PEER)));
        assert!(
            allowed
                .best
                .spans
                .contains(&SourceSpan::line("edge/received", 1))
        );
        assert!(state(&fresh, "edge", DENY).is_none());
        assert!(matches!(
            state(&fresh, "edge", DISPUTED),
            Some(RouteState::Unknown(_))
        ));
        let routes = install_candidates(&fresh, &now.input.processes);
        let rows = &routes[&("edge".into(), "default".into())];
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.iter()
                .map(|r| r.prefix)
                .collect::<std::collections::BTreeSet<_>>(),
            [pfx(DISPUTED), pfx(ALLOW)].into()
        );
        let Some(RouteState::Unknown(u)) = state(&fresh, "edge", DISPUTED) else {
            unreachable!()
        };
        assert!(
            u.details
                .iter()
                .any(|d| d.contains("IN 10: PrefixList([\"P\"])")),
            "{u}"
        );
        let disputed = now
            .input
            .seeds
            .iter()
            .find(|s| s.key == key(DISPUTED))
            .unwrap();
        assert_eq!(disputed.path.spans, [SourceSpan::line("edge/received", 3)]);
        for row in rows {
            if row.prefix == pfx(DISPUTED) {
                assert!(row.route.unknown_reason().is_some());
            } else {
                assert_eq!(row.prefix, pfx(ALLOW));
                assert_eq!(row.gateways, [ip(PEER)]);
            }
        }
        let edited = BaseBgp {
            input: &now.input,
            igp: &now.igp,
            result: &fresh,
        };
        assert_eq!(compute_on(&base.input, &base.igp, &edited).unwrap(), result);
    }
}
