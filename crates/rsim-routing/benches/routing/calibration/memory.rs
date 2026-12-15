//! Compare unconditional and guarded writes on paths with shared
//! attributes. The scalar evidence must change even on an equal write.

use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::SourceSpan;
use rsim_routing::bgp::{
    AsSegment, Asn, AttributeEvidence, BestPath, BgpAttr, BgpInput, BgpPath, BgpProcess, Community,
    Neighbor, Observed, RouteKey, RouteState, Seed, Selection,
};

use super::{LIVE, PEAK, out, reset_peak, seed, v4};

fn paths(diverse: bool) -> Vec<BgpPath> {
    let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
    let mut template = seed("edge", key, 1).path;
    template.local_pref = Some(100);
    template.communities.insert(Community::new(64500, 1));
    template.cluster_list.push(v4(192, 0, 2, 99));
    let file: Arc<str> = "peer".into();
    (1..=10_000u16)
        .map(|row| {
            let mut path = template.clone();
            if diverse {
                path.communities.insert(Community::new(64501, row));
            }
            let line = u32::from(row);
            path.spans
                .push(SourceSpan::with_file(file.clone(), line, line));
            path
        })
        .collect()
}

fn write(input: &[BgpPath], guarded: bool, change_every: usize) -> Vec<BgpPath> {
    input
        .iter()
        .enumerate()
        .map(|(i, original)| {
            let mut p = original.clone();
            let changed = change_every != 0 && i.is_multiple_of(change_every);
            let weight = if changed { 50 } else { 0 };
            let pref = Some(if changed { 200 } else { 100 });
            if !guarded || p.weight != weight || p.scalars().weight != AttributeEvidence::Known {
                p.replace_weight(weight);
            }
            if !guarded
                || p.local_pref != pref
                || p.scalars().local_pref != AttributeEvidence::Known
            {
                p.replace_local_pref(pref);
            }
            p
        })
        .collect()
}

fn capacities(paths: &[BgpPath]) {
    let mut unique = std::collections::BTreeSet::new();
    let mut spans = 0;
    let mut segments = 0;
    let mut asns = 0;
    let mut clusters = 0;
    let mut communities = 0;
    for path in paths {
        spans += path.spans.capacity() * size_of::<SourceSpan>();
        if !unique.insert(Arc::as_ptr(&path.attr)) {
            continue;
        }
        segments += path.as_path.segments.capacity() * size_of::<AsSegment>();
        asns += path
            .as_path
            .segments
            .iter()
            .map(|s| s.asns.capacity() * size_of::<Asn>())
            .sum::<usize>();
        clusters += path.cluster_list.capacity() * size_of::<std::net::Ipv4Addr>();
        communities += path.communities.len();
    }
    out(format!(
        "paths={} attr_blocks={} span_bytes={spans} segment_bytes={segments} asn_bytes={asns} cluster_bytes={clusters} community_entries={communities}",
        paths.len(),
        unique.len()
    ));
}

pub(super) fn run() {
    out(format!(
        "inline_bytes input={} process={} neighbor={} seed={} observed={} path={} attr={} best_path={} selection={} route_state={} span={}",
        size_of::<BgpInput>(),
        size_of::<BgpProcess>(),
        size_of::<Neighbor>(),
        size_of::<Seed>(),
        size_of::<Observed>(),
        size_of::<BgpPath>(),
        size_of::<BgpAttr>(),
        size_of::<BestPath>(),
        size_of::<Selection>(),
        size_of::<RouteState>(),
        size_of::<SourceSpan>()
    ));
    for diverse in [false, true] {
        let mut input = paths(diverse);
        capacities(&input);
        for change_every in [0, 10, 1] {
            for sample in 0..5 {
                let mut reference = None;
                for guarded in [sample % 2 != 0, sample % 2 == 0] {
                    let start = reset_peak();
                    let t = Instant::now();
                    let result = write(&input, guarded, change_every);
                    let us = t.elapsed().as_micros();
                    let held = LIVE.load(Ordering::Relaxed) - start;
                    let peak = PEAK.load(Ordering::Relaxed) - start;
                    let shared = input
                        .iter()
                        .zip(&result)
                        .filter(|(a, b)| Arc::ptr_eq(&a.attr, &b.attr))
                        .count();
                    out(format!(
                        "case=memory diverse={diverse} change_every={change_every} sample={sample} guarded={guarded} us={us} held_delta={held} peak_delta={peak} shared={shared}"
                    ));
                    if let Some(expected) = &reference {
                        assert_eq!(expected, &result);
                    } else {
                        reference = Some(result);
                    }
                }
            }
        }
        // A missing value cannot become known merely by skipping a write.
        input[0].attributes_collected = false;
        let guarded = write(&input[..1], true, 0);
        assert_eq!(guarded, write(&input[..1], false, 0));
        assert_eq!(guarded[0].scalars().weight, AttributeEvidence::Known);
        assert_eq!(guarded[0].scalars().local_pref, AttributeEvidence::Known);
        assert_eq!(guarded[0].scalars().med, AttributeEvidence::Unread);
    }
}
