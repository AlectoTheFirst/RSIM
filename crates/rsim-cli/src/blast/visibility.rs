use super::*;
use rsim_core::{Prefix, Reason, ReasonCode, SetSpec, Unstated, Verdict};
use rsim_engine::{Executor, Query, Summary};

#[test]
fn crossed_results_retain_only_the_ordered_visible_prefix() {
    let twin = rsim_topologies::fan_stages(0, 2).build().unwrap();
    let arena = twin.arena(None);
    let packet = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
    let seed = Executor::new(&twin)
        .run(&Query::path(&twin, &packet).with_ingress("r1", "eth0"))
        .unwrap();
    let n = if cfg!(debug_assertions) { 8u32 } else { 64 };
    let answer = |cross: bool| {
        let mut a = seed.clone();
        a.summary = (0..n)
            .map(|i| {
                let p = |base: &str, host: bool| {
                    if host {
                        Prefix::host(format!("{base}.{i}").parse().unwrap())
                    } else {
                        Prefix::new(format!("{base}.0").parse().unwrap(), 32 - n.ilog2() as u8)
                    }
                };
                let mut part = seed.summary[0].clone();
                part.packets = PacketSet::from_query_spec(
                    &arena,
                    &SetSpec {
                        src_ip: Some(vec![p("192.0.2", !cross)]),
                        dst_ip: Some(vec![p("198.51.100", cross)]),
                        ..Default::default()
                    },
                    Unstated::Defaults,
                );
                part.summary = Summary::Same(Verdict::Unknown(Reason::new(
                    ReasonCode::MatchUnknown,
                    format!("unread object {cross} {i}"),
                )));
                part
            })
            .collect();
        a.input = a
            .summary
            .iter()
            .fold(a.summary[0].packets.empty(), |s, p| s.union(&p.packets));
        a
    };
    let (b, a) = (answer(false), answer(true));
    let (all, delta) = changes(&b, &a, &arena).unwrap();
    assert_eq!(delta.len(), (n * n) as usize);
    for limit in [0, 1, 7, delta.len()] {
        let (expected, total) = changes_json(&delta, limit).unwrap();
        let (actual, rows, count) = visible_changes(&b, &a, &arena, limit).unwrap();
        assert_eq!(actual, all);
        assert_eq!(count, total);
        assert_eq!(json!(rows), json!(expected));
    }
}
