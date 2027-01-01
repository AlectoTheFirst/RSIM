//! A clipped BGP read must not withdraw a session from the saved
//! inventory. A complete empty page can replace the retained rows.

use super::*;

#[tokio::test(start_paused = true)]
async fn malformed_bgp_continuation_retains_both_peers_until_a_complete_empty_page() {
    let v = Vco::small(Duration::ZERO);
    let id = v.dev(0);
    let mut e = env(v, orchestrator());
    let first = bgp_path("ent-a");
    let second = format!("{BASE}/enterprises/ent-a/bgpSessions?nextPageLink=second%20page");
    let loaded = fixture("bgp_sessions.json");
    let expected = [
        row(&["edge-branch", "10.10.10.254", "65000", "ESTABLISHED"]),
        row(&["edge-hub", "172.16.20.1", "65001", "IDLE"]),
    ];
    let name = "bgp_sessions";
    let initial = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let pin = e.c.store().snapshot(initial).unwrap();
    let current = e.entry(&id, name);
    assert_eq!(current.status, SectionStatus::Fresh);
    assert_eq!(e.rows(&VELOCLOUD_BGP_SESSION, &id), expected);
    let old = e.entry(&id, "edges");
    e.v.t.reply(
        &id,
        &second,
        Ok(br#"{"data":[],"metaData":{"nextPageLink":5}}"#.to_vec()),
    );
    for (index, page) in [
        json!({"data":[loaded["data"][0]],"metaData":{"nextPageLink":"second page"}}),
        json!({"data":[],"metaData":{"nextPageLink":null}}),
        loaded,
    ]
    .into_iter()
    .enumerate()
    {
        e.v.t.clear_log();
        e.v.t.reply(&id, &first, Ok(page.to_string().into_bytes()));
        tokio::time::advance(Duration::from_secs(65)).await;
        let cycle = e.c.run_cycle().await.unwrap();
        assert!(cycle.snapshot.is_some(), "{cycle:?}");
        let commands: Vec<_> =
            e.v.commands()
                .into_iter()
                .filter(|s| s.contains("/bgpSessions"))
                .collect();
        let entry = e.entry(&id, name);
        if index == 0 {
            assert_eq!(commands, [first.clone(), second.clone()]);
            assert_eq!(cycle.failed, std::slice::from_ref(&id));
            assert!(matches!(entry.status, SectionStatus::Old { .. }));
            assert_eq!(
                (entry.blob, entry.collected_at),
                (current.blob, current.collected_at)
            );
            assert_eq!(e.rows(&VELOCLOUD_BGP_SESSION, &id), expected);
        } else {
            assert_eq!(commands, std::slice::from_ref(&first));
            assert!(cycle.failed.is_empty());
            assert_eq!(entry.status, SectionStatus::Fresh);
            assert!(entry.collected_at > current.collected_at);
            if index == 1 {
                assert_eq!(e.json(&id, name), json!([]));
                assert!(e.rows(&VELOCLOUD_BGP_SESSION, &id).is_empty());
            } else {
                assert_eq!(entry.blob, current.blob);
                assert_eq!(e.rows(&VELOCLOUD_BGP_SESSION, &id), expected);
            }
        }
        assert_eq!(e.entry(&id, "edges").blob, old.blob);
        let prior =
            e.c.store()
                .read_table(&pin, &VELOCLOUD_BGP_SESSION)
                .unwrap();
        assert_eq!(prior.len(), 1);
        assert_eq!(prior[0].0, id);
        assert_eq!(text(&prior[0].1, &VELOCLOUD_BGP_SESSION), expected);
    }
}
