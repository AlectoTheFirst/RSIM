//! Compare ordered candidate selection with exhaustive pairs. The
//! identical-region fast path runs before either selection strategy.

use std::{collections::HashMap, hint::black_box, time::Instant};

use rsim_core::{PROTO_UDP, PacketSet, Prefix, SetArena, SetSpec, Unstated};

#[path = "../src/blast/regions.rs"]
mod regions;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

type Hit = (usize, usize, PacketSet);

fn compare(before: &[PacketSet], after: &[PacketSet], indexed: bool) -> (usize, usize, Vec<Hit>) {
    #[allow(
        clippy::mutable_key_type,
        reason = "The key uses only the arena address and edge."
    )]
    let exact: HashMap<_, _> = after.iter().enumerate().map(|(i, p)| (p, i)).collect();
    let mut matched = 0;
    let mut pairs = 0;
    let mut hits = Vec::new();
    let unmatched = before.iter().filter(|p| !exact.contains_key(*p)).count();
    let index = regions::Regions::new(
        if indexed { unmatched } else { 0 },
        before.iter(),
        after.iter(),
    );
    for (i, p) in before.iter().enumerate() {
        if let Some(&j) = exact.get(p) {
            matched += 1;
            hits.push((i, j, p.clone()));
            continue;
        }
        for &j in index.candidates(p).iter() {
            pairs += 1;
            let part = p.intersect(&after[j]);
            if !part.is_empty() {
                hits.push((i, j, part));
            }
        }
    }
    (matched, pairs, hits)
}

fn main() {
    run::report("regions", false, false);
    for n in [8u32, 32, 64] {
        let arena = SetArena::standalone();
        let host = |base: &str, i| Prefix::host(format!("{base}.{i}").parse().unwrap());
        let subnet =
            |base: &str| Prefix::new(format!("{base}.0").parse().unwrap(), 32 - n.ilog2() as u8);
        let rows = |source: &str, cross: bool, port| -> Vec<_> {
            (0..n)
                .map(|i| {
                    let (src, dst) = if cross {
                        (subnet(source), host("198.51.100", i))
                    } else {
                        (host(source, i), subnet("198.51.100"))
                    };
                    PacketSet::from_query_spec(
                        &arena,
                        &SetSpec {
                            src_ip: Some(vec![src]),
                            dst_ip: Some(vec![dst]),
                            protocol: Some(vec![(PROTO_UDP, PROTO_UDP)]),
                            dst_port: Some(vec![(53, port)]),
                            ..Default::default()
                        },
                        Unstated::Defaults,
                    )
                })
                .collect()
        };
        let before = rows("192.0.2", false, 54);
        for (case, after, count) in [
            ("aligned", before.clone(), n),
            ("disjoint", rows("203.0.113", false, 54), 0),
            ("sparse", rows("192.0.2", false, 53), n),
            ("crossed", rows("192.0.2", true, 54), n * n),
        ] {
            let expected = compare(&before, &after, false).2;
            assert_eq!(expected.len(), count as usize);
            assert_eq!(compare(&before, &after, true).2, expected);
            for cold in [false, true] {
                for sample in 0..4 {
                    for indexed in [sample % 2 == 0, sample % 2 == 1] {
                        let trial = if cold {
                            arena.scratch(None)
                        } else {
                            arena.clone()
                        };
                        let copy = |rows: &[PacketSet]| {
                            rows.iter().map(|p| p.copy_to(&trial)).collect::<Vec<_>>()
                        };
                        let (left, right) = (copy(&before), copy(&after));
                        let start = Instant::now();
                        let (exact, pairs, hits) = black_box(compare(&left, &right, indexed));
                        let ns = start.elapsed().as_nanos();
                        assert_eq!(hits.len(), expected.len());
                        for ((i, j, set), (bi, aj, want)) in hits.iter().zip(&expected) {
                            assert_eq!((i, j), (bi, aj));
                            assert_eq!(set, &want.copy_to(&trial));
                        }
                        assert_eq!(trial.fault(), None);
                        println!(
                            "n={n} case={case} cold={cold} indexed={indexed} sample={sample} exact={exact} pairs={pairs} hits={count} ns={ns}"
                        );
                    }
                }
            }
        }
    }
}
