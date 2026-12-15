//! Hold the effect count constant while crossing the witness row cap.
//! Then vary the number of independent choices to hit the exact adjacent
//! row counts. Every speaker shares one prefix and has only external seeds.

use std::collections::BTreeSet;
use std::net::IpAddr;

use rsim_core::Prefix;
use rsim_routing::bgp::{BgpInput, Convergence, Event, RouteKey, RouteState, compute};

use super::{Connected, edge, measure, out, seed, setting, v4};

fn sample(rows: usize, choices: &[u8], retained: usize) {
    let effects: usize = choices.iter().copied().map(usize::from).product();
    let mut input = BgpInput::default();
    let key = RouteKey::unicast(Prefix::host(v4(203, 0, 113, 1).into()));
    for i in 0..rows {
        let peers = choices.get(i).copied().unwrap_or(1);
        let mut p = edge(1, peers);
        p.device = format!("node-{i}");
        for j in 1..=peers {
            input.seeds.push(seed(&p.device, key, j));
        }
        input.processes.push(p);
    }
    let label = format!(
        "case=witness speakers={rows} effects={effects} logical_rows={}",
        rows * effects
    );
    let r = measure(&label, || compute(&input, &Connected).unwrap());
    assert_eq!(r.groups.len(), 1);
    let g = &r.groups[0];
    assert_eq!(g.parts.len(), rows);
    assert_eq!(g.outcome_count(), Some(effects));
    assert!(
        r.events
            .iter()
            .any(|e| matches!(e, Event::Search { outcomes, .. } if *outcomes == effects))
    );
    let Convergence::MultipleStableOutcomes { outcomes } = &g.convergence else {
        panic!("{label} lost a complete count")
    };
    assert_eq!(outcomes.len(), retained);
    let mut distinct = BTreeSet::new();
    for outcome in outcomes {
        assert_eq!(outcome.routes.len(), rows);
        let mut combination = vec![0; choices.len()];
        for (&at, state) in &outcome.routes {
            let at = r.position(0, at).unwrap();
            assert_eq!(at.key(), key);
            assert_eq!(at.vrf(), "default");
            let i: usize = at.device().strip_prefix("node-").unwrap().parse().unwrap();
            assert!(i < rows);
            let RouteState::Selected(s) = state else {
                panic!("{label} witness contains an unresolved selection")
            };
            let Some(IpAddr::V4(peer)) = s.best.next_hop else {
                panic!("{label} witness missing an IPv4 hop")
            };
            let j = peer.octets()[3];
            assert_eq!(peer, v4(192, 0, 2, j));
            if let Some(slot) = combination.get_mut(i) {
                assert!((1..=choices[i]).contains(&j));
                *slot = j;
            } else {
                assert_eq!(j, 1);
            }
        }
        assert!(!combination.contains(&0));
        assert!(distinct.insert(combination));
    }
    assert!(retained * rows <= 262_144);
    out(format!(
        "{label} witnesses={retained} retained_rows={}",
        retained * rows
    ));
}

pub(super) fn run() {
    let rows = setting("RSIM_ROUTING_ROWS", 16, 16, 20165) as usize;
    match rows {
        16 => {
            sample(rows, &[2; 6], 64);
            sample(rows, &[7, 9], 63);
            sample(rows, &[13], 13);
        }
        4095 | 4096 => sample(rows, &[2; 6], 64),
        // The abbreviated set contains the base plus one change per tie.
        4097 => sample(rows, &[2; 6], 7),
        // 63 * 4161 = 262143 and 13 * 20165 = 262145.
        4161 => sample(rows, &[7, 9], 63),
        20165 => sample(rows, &[13], 12),
        _ => panic!("witness rows must be 16, 4095, 4096, 4097, 4161 or 20165"),
    }
}
