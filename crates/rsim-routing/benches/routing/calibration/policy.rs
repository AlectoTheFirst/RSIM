//! A large external table at one edge, plus small tables at the other
//! speakers. Every peer applies the same import policy. Different MEDs
//! establish a known winner even when the last clause matches.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::bgp::{
    AsPath, AsPathLine, AsPathList, BaseBgp, BgpInput, BgpResult, Clause, Cmp, Community,
    ConvergenceKind, MatchTerm, PolicyBody, Reason, RouteKey, RoutePolicy, RouteState, SetAction,
    compute, compute_on, install_candidates,
};

use super::{Connected, LIVE, PEAK, edge, measure, out, reset_peak, seed, setting, v4};

struct Case {
    speakers: u8,
    rows: u32,
    peers: u8,
    terms: u32,
    diverse: bool,
    late: bool,
    length: usize,
    alternatives: u32,
    malformed: bool,
}

fn key(row: u32) -> RouteKey {
    // The test range 198.18.0.0/15 holds all 100,000 heavy-table rows.
    let addr = Ipv4Addr::from(u32::from(v4(198, 18, 0, 0)) + row);
    RouteKey::unicast(Prefix::host(addr.into()))
}

impl Case {
    fn input(&self) -> BgpInput {
        let mut input = BgpInput::default();
        let mut clauses = Vec::new();
        let hit = if self.late { self.terms - 1 } else { 0 };
        for i in 0..self.terms {
            let mut clause = Clause::new(i + 1, true);
            if i == hit {
                clause
                    .matches
                    .push(MatchTerm::AsPathList(vec!["upstream".into()]));
                clause.sets.push(SetAction::LocalPref(200));
            } else {
                clause.matches.push(MatchTerm::Med(Cmp::Eq, 1000 + i));
            }
            clauses.push(clause);
        }
        let policy = RoutePolicy {
            name: "accept".into(),
            body: PolicyBody::RouteMap(clauses),
            spans: vec![SourceSpan::new("policy", 1, self.terms)],
        };
        let mut path = vec![64501; self.length];
        path[0] = 64500;
        let first = if self.alternatives == 0 {
            "64500".to_string()
        } else {
            let options = (0..=self.alternatives)
                .rev()
                .map(|n| (64500 + n).to_string())
                .collect::<Vec<_>>();
            format!("({})", options.join("|"))
        };
        let expression = format!("^{first}{}$", " 64501".repeat(self.length - 1));
        for index in 1..=self.speakers {
            let mut p = edge(index, self.peers);
            p.policy
                .policies
                .insert(policy.name.clone(), policy.clone());
            p.policy.as_path_lists.insert(
                "upstream".into(),
                AsPathList::new(vec![AsPathLine::regex(
                    1,
                    true,
                    if self.malformed && index == 2 {
                        "["
                    } else {
                        &expression
                    },
                )]),
            );
            for n in p.neighbors.values_mut() {
                n.import_policy = Some(policy.name.clone());
            }
            let rows = if index == 1 { self.rows } else { 1 };
            for peer in 1..=self.peers {
                let file: Arc<str> = format!("{}/peer-{peer}", p.device).into();
                for row in 0..rows {
                    let mut s = seed(&p.device, key(row), peer);
                    if self.length > 1 {
                        s.path.as_path = AsPath::sequence(&path);
                    }
                    s.path.med = Some(u32::from(peer));
                    if self.diverse {
                        s.path
                            .communities
                            .insert(Community::new(64500 + (row >> 16) as u16, row as u16));
                    }
                    s.path.spans = vec![SourceSpan::with_file(file.clone(), row + 1, row + 1)];
                    input.seeds.push(s);
                }
            }
            input.processes.push(p);
        }
        input
    }

    fn verify(&self, result: &BgpResult, withdrawn: u32, edited: bool) {
        if self.malformed {
            assert_eq!(result.worst, ConvergenceKind::Unknown);
            assert_eq!(result.affected, [key(0)].into());
        } else {
            assert_eq!(result.worst, ConvergenceKind::Converged);
        }
        let expected = self.rows as usize + usize::from(self.speakers) - 1;
        assert_eq!(result.routes.len(), expected);
        assert_eq!(result.groups.len(), self.rows as usize);
        for index in 1..=self.speakers {
            let device = format!("edge-{index}");
            let rows = if index == 1 { self.rows } else { 1 };
            for row in 0..rows {
                let peer = if index == 1 && row < withdrawn { 2 } else { 1 };
                let route = result.routes.route(&device, "default", &key(row)).unwrap();
                if self.malformed && index == 2 {
                    let RouteState::Unknown(reason) = &*route else {
                        panic!("{device} {row}: {route:?}")
                    };
                    assert!(
                        reason
                            .to_string()
                            .contains(Reason::PolicyClauseNotEvaluated.text()),
                        "{reason:?}"
                    );
                    continue;
                }
                let RouteState::Selected(s) = &*route else {
                    panic!("{device} {row}: {route:?}")
                };
                assert_eq!(s.best.next_hop, Some(v4(192, 0, 2, peer).into()));
                let expected_pref = if edited && index == 1 { 250 } else { 200 };
                assert_eq!(s.best.local_pref, Some(expected_pref));
                assert_eq!(s.best.med, Some(u32::from(peer)));
                assert!(s.best.spans.contains(&SourceSpan::new(
                    format!("{device}/peer-{peer}"),
                    row + 1,
                    row + 1
                )));
            }
        }
    }
}

fn traverse(label: &str, result: &BgpResult) {
    let routes = &result.routes;
    for mode in ["table", "ordered", "point"] {
        // Only the point measurement needs a list of positions. Keep its
        // preparation and storage outside all three measurement intervals.
        let points =
            (mode == "point").then(|| routes.iter_by_table().map(|(at, _)| at).collect::<Vec<_>>());
        let start = reset_peak();
        let t = Instant::now();
        let mut count = 0;
        match mode {
            "table" => {
                for row in routes.iter_by_table() {
                    std::hint::black_box(row);
                    count += 1;
                }
            }
            "ordered" => {
                let mut last = None;
                for (at, row) in routes.iter() {
                    assert!(last.is_none_or(|prior| prior < at));
                    last = Some(at);
                    std::hint::black_box(row);
                    count += 1;
                }
            }
            _ => {
                for at in points.unwrap() {
                    std::hint::black_box(routes.get(at).unwrap());
                    count += 1;
                }
            }
        }
        let us = t.elapsed().as_micros();
        let peak = PEAK.load(Ordering::Relaxed) - start;
        assert_eq!(count, routes.len());
        out(format!(
            "{label} phase={mode} rows={count} us={us} peak_delta={peak}"
        ));
    }
    for (at, state) in routes.iter() {
        assert_eq!(routes.get(at).as_deref(), Some(&*state));
    }
}

pub(super) fn run() {
    let case = Case {
        speakers: setting("RSIM_ROUTING_SPEAKERS", 20, 1, 100) as u8,
        rows: setting("RSIM_ROUTING_ROWS", 100, 2, 100_000),
        peers: setting("RSIM_ROUTING_PEERS", 4, 2, 12) as u8,
        terms: setting("RSIM_ROUTING_TERMS", 50, 1, 500),
        diverse: setting("RSIM_ROUTING_DIVERSE", 0, 0, 1) != 0,
        late: setting("RSIM_ROUTING_LATE", 1, 0, 1) != 0,
        length: setting("RSIM_ROUTING_PATH_LENGTH", 1, 1, 128) as usize,
        alternatives: setting("RSIM_ROUTING_REGEX_ALTERNATIVES", 0, 0, 127),
        malformed: setting("RSIM_ROUTING_MALFORMED", 0, 0, 1) != 0,
    };
    assert!(
        !case.malformed || case.speakers >= 2,
        "the malformed policy requires a second speaker"
    );
    let full_first = setting("RSIM_ROUTING_FULL_FIRST", 0, 0, 1) != 0;
    let mut label = format!(
        "case=policy speakers={} rows_per_peer={} peers={} terms={} diverse={} late={} path_length={} malformed={} full_first={full_first}",
        case.speakers,
        case.rows,
        case.peers,
        case.terms,
        case.diverse,
        case.late,
        case.length,
        case.malformed
    );
    if case.alternatives != 0 {
        label.push_str(&format!(" regex_alternatives={}", case.alternatives));
    }
    let start = reset_peak();
    let t = Instant::now();
    let input = case.input();
    let us = t.elapsed().as_micros();
    let held = LIVE.load(Ordering::Relaxed) - start;
    let peak = PEAK.load(Ordering::Relaxed) - start;
    out(format!(
        "{label} phase=generate seeds={} us={us} peak_delta={peak} held_delta={held}",
        input.seeds.len()
    ));
    let result = measure(&format!("{label} phase=base"), || {
        compute(&input, &Connected).unwrap()
    });
    case.verify(&result, 0, false);
    traverse(&label, &result);
    {
        let start = reset_peak();
        let t = Instant::now();
        let candidates = install_candidates(&result, &input.processes);
        let us = t.elapsed().as_micros();
        let peak = PEAK.load(Ordering::Relaxed) - start;
        let count = candidates.values().map(Vec::len).sum::<usize>();
        assert_eq!(count, result.routes.len());
        out(format!(
            "{label} phase=install_candidates rows={count} us={us} peak_delta={peak}"
        ));
    }
    let base = BaseBgp {
        input: &input,
        igp: &Connected,
        result: &result,
    };
    let edit = setting("RSIM_ROUTING_POLICY_EDIT", 0, 0, 1) != 0;
    for (withdrawn, edited) in [(0, false), (1, false), (case.rows, false)]
        .into_iter()
        .chain(edit.then_some((0, true)))
    {
        let mut modified = input.clone();
        let end = key(withdrawn);
        modified.seeds.retain(|s| {
            !(s.device == "edge-1" && s.neighbor == IpAddr::from(v4(192, 0, 2, 1)) && s.key < end)
        });
        assert_eq!(input.seeds.len() - modified.seeds.len(), withdrawn as usize);
        let mut scenario = format!("{label} withdrawn={withdrawn}");
        if edited {
            let policy = modified.processes[0]
                .policy
                .policies
                .get_mut("accept")
                .unwrap();
            let PolicyBody::RouteMap(clauses) = &mut policy.body else {
                unreachable!()
            };
            let hit = if case.late { clauses.len() - 1 } else { 0 };
            clauses[hit].sets = vec![SetAction::LocalPref(250)];
            scenario.push_str(" edited=edge-1");
        }
        let held = || {
            measure(&format!("{scenario} phase=held"), || {
                compute_on(&modified, &Connected, &base).unwrap()
            })
        };
        let full = || {
            measure(&format!("{scenario} phase=full"), || {
                compute(&modified, &Connected).unwrap()
            })
        };
        let (held, full) = if full_first {
            let fresh = full();
            (held(), fresh)
        } else {
            (held(), full())
        };
        case.verify(&held, withdrawn, edited);
        assert_eq!(held, full);
    }
}
