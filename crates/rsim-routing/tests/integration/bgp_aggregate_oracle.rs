//! RFC 4271 section 9.2.2.2. The ordered common history is independent
//! of where the incoming speakers split a run of sequence segments.
use crate::bgp_common::*;
use rsim_routing::Platform;
use rsim_routing::bgp::{
    Aggregate, AsPath, AsSegment, Asn, BestPath, BgpOrigin, Community, Offer, SegmentKind,
    aggregate_as_path, aggregate_offer,
};
use std::collections::BTreeSet;

fn seq(numbers: &[u32]) -> AsSegment {
    AsSegment {
        kind: SegmentKind::Sequence,
        asns: numbers.iter().copied().map(Asn).collect(),
    }
}

fn split(numbers: &[u32], at: usize) -> AsPath {
    let (a, b) = numbers.split_at(at);
    AsPath {
        segments: [a, b]
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(seq)
            .collect(),
    }
}

#[test]
fn aggregate_common_history_crosses_a_full_segment_without_counting_a_set_as_a_sequence() {
    let common: Vec<u32> = (100_000..100_256).collect();
    let mut left = common.clone();
    left.push(64501);
    let mut right = common.clone();
    right.push(64502);
    for a in [2, 80, 255] {
        for b in [2, 128, 255] {
            let actual = aggregate_as_path(&[&split(&left, a), &split(&right, b)]);
            assert_eq!(actual.len(), 257, "splits {a} and {b}");
            let (last, leading) = actual.segments.split_last().unwrap();
            assert!(
                leading
                    .iter()
                    .all(|s| s.kind == SegmentKind::Sequence && (1..=255).contains(&s.asns.len()))
            );
            let ordered: Vec<_> = leading
                .iter()
                .flat_map(|s| s.asns.iter().map(|a| a.0))
                .collect();
            assert_eq!(ordered, common);
            assert_eq!(
                last,
                &AsSegment {
                    kind: SegmentKind::Set,
                    asns: vec![Asn(64501), Asn(64502)]
                }
            );
        }
    }
}

#[test]
fn folding_any_two_contributors_preserves_the_next_extension_and_withdrawal() {
    let mut lab = Lab::default();
    let process = lab.router("border", Platform::Iosxe, 64500, "192.0.2.1");
    let summary = Aggregate {
        key: key("203.0.113.0/24"),
        as_set: true,
        summary_only: true,
        spans: vec![],
    };
    let offer = |items: &[BestPath]| match aggregate_offer(process, &summary, items) {
        Offer::None => BestPath::None,
        Offer::Path(p) => BestPath::Path(p),
        Offer::Unknown(u) => BestPath::Unknown(u),
    };
    let histories = [
        [64501, 64502, 64503, 64504],
        [64501, 64502, 64503, 64505],
        [64501, 64502, 64506, 64501],
    ];
    let origins = [BgpOrigin::Igp, BgpOrigin::Egp, BgpOrigin::Incomplete];
    for at in 1..=4 {
        for mask in 0u8..8 {
            let contributors: Vec<_> = histories
                .iter()
                .enumerate()
                .map(|(i, history)| {
                    if mask & (1 << i) == 0 {
                        return BestPath::None;
                    }
                    let mut path = ebgp("192.0.2.2", history);
                    path.as_path = split(history, at);
                    path.origin = origins[i];
                    path.communities.insert(Community::new(64501, i as u16));
                    BestPath::Path(path)
                })
                .collect();
            // The common prefix for any two histories ends after 64502
            // unless only the first two are present.
            let expected = match mask {
                0 => None,
                1 => Some("64501 64502 64503 64504"),
                2 => Some("64501 64502 64503 64505"),
                3 => Some("64501 64502 64503 {64504,64505}"),
                4 => Some("64501 64502 64506 64501"),
                5 => Some("64501 64502 {64503,64504,64506}"),
                6 => Some("64501 64502 {64503,64505,64506}"),
                7 => Some("64501 64502 {64503,64504,64505,64506}"),
                _ => unreachable!(),
            };
            let full = offer(&contributors);
            if let Some(history) = expected {
                let BestPath::Path(p) = &full else {
                    panic!("{full:?}")
                };
                assert_eq!(p.as_path.to_string(), history, "mask {mask} cut {at}");
                let present = (0..3).filter(|i| mask & (1 << i) != 0);
                assert_eq!(p.origin, origins[present.clone().next_back().unwrap()]);
                let communities: BTreeSet<_> =
                    present.map(|i| Community::new(64501, i as u16)).collect();
                assert_eq!(p.communities, communities);
            } else {
                assert_eq!(full, BestPath::None);
            }
            for order in permutations(3) {
                let mut partial = BestPath::None;
                for i in order {
                    partial = offer(&[partial, contributors[i].clone()]);
                }
                assert_eq!(partial, full);
                assert_eq!(offer(&[partial, contributors[0].clone()]), full);
            }
        }
    }
}
