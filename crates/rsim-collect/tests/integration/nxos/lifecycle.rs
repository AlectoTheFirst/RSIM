//! Device reachability and a failed ARP command are independent.

use super::*;

#[tokio::test(start_paused = true)]
async fn arp_timeout_retains_only_the_previous_observation_until_recovery() {
    let mut e = env();
    let cmd = "show ip arp vrf all | json";
    assert_eq!(command("arp"), cmd);
    let read = |s: &Snapshot| s.devices["n1"].section("arp").unwrap().clone();
    let initial = [v(&["Vlan10", "192.0.2.20", "00:00:5e:00:53:20", "-"])];
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let pin = latest(&e);
    let good = read(&pin);
    assert_eq!(good.status, SectionStatus::Fresh);
    assert_eq!(rows(&e, &NEIGHBOURS), initial);
    let links = rows(&e, &LINKS);
    assert_eq!(links.len(), 3);
    let answer = fixture("arp.json");
    for (response, mac) in [
        (Err(TransportError::Timeout), None),
        (
            Ok(answer.replace("5320", "5321").into_bytes()),
            Some("00:00:5e:00:53:21"),
        ),
        (Ok(answer.into_bytes()), Some("00:00:5e:00:53:20")),
    ] {
        e.t.clear_log();
        e.t.reply("n1", cmd, response);
        tokio::time::advance(Duration::from_secs(65)).await;
        let r = e.c.run_cycle().await.unwrap();
        assert!(r.snapshot.is_some(), "{r:?}");
        assert!(e.t.log().contains(&("n1".into(), cmd.into())));
        assert_eq!(status(&e, "interfaces"), SectionStatus::Fresh);
        assert_eq!(rows(&e, &LINKS), links);
        let entry = read(&latest(&e));
        match mac {
            None => {
                assert!(matches!(entry.status, SectionStatus::Old { .. }));
                assert_eq!(
                    (entry.blob, entry.collected_at),
                    (good.blob, good.collected_at)
                );
                assert_eq!(rows(&e, &NEIGHBOURS), initial);
            }
            Some(mac) => {
                assert_eq!(entry.status, SectionStatus::Fresh);
                assert!(entry.collected_at > good.collected_at);
                assert_eq!(
                    rows(&e, &NEIGHBOURS),
                    [v(&["Vlan10", "192.0.2.20", mac, "-"])]
                );
            }
        }
        let pinned = e.c.store().read_table(&pin, &NEIGHBOURS).unwrap();
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].0, "n1");
        let batch = &pinned[0].1;
        assert_eq!(batch.num_rows(), 1);
        let macs = batch
            .column_by_name("mac")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(macs.value(0), "00:00:5e:00:53:20");
    }
}
