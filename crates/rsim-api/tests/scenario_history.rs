//! Rehearse a switch in both directions on an isolated database, including
//! edits written after cutover and a crash before transaction commit.
use rsim_api::whatif_store::PgScenarioStore;
use rsim_cli::scenarios::{File, ScenarioStore, Scenarios, Select};
use rsim_contract::scenario::{EditIn, LayerIn};
use rsim_inventory::{Db, NewScenario, Publication, ScenarioPublication, ScenarioWrite};
use std::sync::Arc;

const BASE: &str = "snapshot-2026-11-22-140512";
fn setup(name: &str) -> Option<(tokio::runtime::Runtime, Db, PgScenarioStore)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let db = rt.block_on(rsim_inventory::test_database(name))?;
    let store = PgScenarioStore::new(&db, rt.handle().clone());
    Some((rt, db, store))
}

fn layer(i: usize) -> LayerIn {
    LayerIn {
        title: Some(format!("change {i}")),
        edits: vec![EditIn::State {
            text: format!("device-down r{i}"),
        }],
        enabled: Some(i % 3 != 1),
    }
}

fn append(store: &PgScenarioStore, file: &mut File, i: usize) {
    let key = format!("op-{i}");
    store
        .publish_revision(
            &file.name,
            &file.name,
            "ann",
            Select {
                key: Some(&key),
                ..Select::default()
            },
            &mut |mut view| {
                assert_eq!(view.total, file.revisions.len());
                assert_eq!(view.file.revisions, [file.revisions[file.head()].clone()]);
                assert!(view.history.is_empty());
                view.file.add_layer("ann", &layer(i))?;
                view.file.remember(Some(&key), "add");
                Ok(Some(view.file))
            },
        )
        .unwrap();
    file.add_layer("ann", &layer(i)).unwrap();
    file.remember(Some(&key), "add");
}

#[test]
fn reverse_conversion_keeps_later_changes_and_replay_keys() {
    let Some((rt, db, store)) = setup("reverse_history") else {
        return;
    };
    assert_eq!(store.convert_history(false).unwrap(), 0);
    let mut file = File::create("a", BASE, "ann").unwrap();
    store
        .update("a", "ann", &mut |_| Ok(Some(file.clone())))
        .unwrap();
    append(&store, &mut file, 0);
    let old = store.read("a").unwrap();
    assert_eq!(old.file, file);
    assert_eq!(store.convert_history(true).unwrap(), 1);
    assert_eq!(store.read("a").unwrap(), old);
    for i in 1..13 {
        append(&store, &mut file, i);
    }
    let reopened = PgScenarioStore::new(&db, rt.handle().clone());
    assert_eq!(reopened.read("a").unwrap().file, file);
    let scenarios = Scenarios::with_store(Arc::new(reopened.clone()));
    let reference = rsim_cli::scenarios::MemoryStore::new();
    reference
        .update("a", "ann", &mut |_| Ok(Some(file.clone())))
        .unwrap();
    let reference = Scenarios::with_store(Arc::new(reference));
    for n in 1..=file.revisions.len() {
        let revision = format!("r{n}");
        let mut out = scenarios.get("a", Some(&revision)).unwrap();
        assert_eq!(out.author.as_deref(), Some("ann"));
        assert!(!out.revisions.is_empty());
        for rev in &out.revisions {
            assert_eq!(rev.author, "ann", "{} writer", rev.revision);
        }
        for layer in &out.layers {
            assert_eq!(layer.author, "ann", "{} layer {}", revision, layer.layer);
        }
        out.meta = Default::default();
        assert_eq!(
            serde_json::to_value(out).unwrap(),
            serde_json::to_value(reference.get("a", Some(&revision)).unwrap()).unwrap()
        );
        assert_eq!(
            scenarios.export_spec("a", Some(&revision)).unwrap(),
            file.to_spec(n - 1)
        );
    }
    assert!(scenarios.export_file("a").unwrap().get("keys").is_none());
    let saved = reopened.read("a").unwrap();
    let audit = rt.block_on(db.audit(100, None)).unwrap().records;
    assert_eq!(reopened.convert_history(false).unwrap(), 1);
    assert_eq!(reopened.read("a").unwrap(), saved);
    assert!(!audit.is_empty());
    assert!(audit.windows(2).all(|pair| pair[0].id > pair[1].id));
    for event in &audit {
        assert_eq!(event.actor, "ann");
        assert_eq!(event.key, "a");
        assert_eq!(event.kind, "scenario");
    }
    assert_eq!(rt.block_on(db.audit(100, None)).unwrap().records, audit);
    append(&reopened, &mut file, 13);
    let extended = rt.block_on(db.audit(100, None)).unwrap().records;
    assert_eq!(extended[0].actor, "ann");
    assert_eq!(&extended[1..], audit);
    assert_eq!(reopened.convert_history(true).unwrap(), 1);
    assert_eq!(rt.block_on(db.audit(100, None)).unwrap().records, extended);
    assert_eq!(reopened.read("a").unwrap().file, file);
    let replay = reopened
        .select(
            "a",
            Select {
                key: Some("op-12"),
                receipt: true,
                ..Select::default()
            },
        )
        .unwrap();
    assert_eq!((replay.number, replay.slots), (14, 13));
    assert!(replay.file.pool.is_empty());
    assert!(replay.file.revisions[0].layers.is_empty());
    assert!(replay.history.is_empty());
    reopened.rename("a", "moved", "ann").unwrap();
    assert_eq!(
        reopened.read("moved").unwrap().file,
        file.renamed("moved").unwrap()
    );
    assert_eq!(reopened.summaries().unwrap()[0].revision, "r15");
}

#[test]
fn conflicting_identity_and_incomplete_tree_leave_the_head_unchanged() {
    let Some((rt, db, store)) = setup("history_failure") else {
        return;
    };
    let file = File::create("a", BASE, "ann").unwrap();
    store
        .update("a", "ann", &mut |_| Ok(Some(file.clone())))
        .unwrap();
    let old = rt.block_on(db.scenario_snapshot("a")).unwrap();
    assert!(store.delete("a", "ann").unwrap());
    store
        .update("a", "ann", &mut |_| Ok(Some(file.clone())))
        .unwrap();
    let scope = NewScenario::workspace();
    let stale = rt
        .block_on(db.publish_layer(&old, "ann", None, &scope, None))
        .unwrap();
    assert_eq!(stale, Publication::Stale);

    assert_eq!(store.convert_history(true).unwrap(), 1);
    let captured = rt.block_on(db.capture_scenario("a", None, true)).unwrap();
    let before = store.read("a").unwrap();
    let mut manifest = captured.row.as_ref().unwrap().body.clone();
    manifest["head"] = 2.into();
    let invalid = ScenarioWrite {
        description: String::new(),
        suites: vec![],
        body: serde_json::json!({"manifest":manifest,"entries":{},"nodes":{},
            "keys":{"failed":{"request":"add","revision":1}},
            "revisions":[{"number":2,"root":"absent","slots":1,"header":file.revisions[0],"hash":"000000000000"}]}),
    };
    let failed = rt.block_on(db.publish_roots(ScenarioPublication {
        previous: &captured,
        destination: "a",
        actor: "ann",
        access: None,
        scope: &scope,
        write: &invalid,
    }));
    assert!(failed.is_err());
    assert_eq!(store.read("a").unwrap(), before);
    assert_eq!(rt.block_on(db.audit(100, None)).unwrap().records.len(), 3);
    assert!(
        store
            .select(
                "a",
                Select {
                    key: Some("failed"),
                    receipt: true,
                    ..Select::default()
                }
            )
            .unwrap()
            .file
            .keys
            .is_empty()
    );
}

/// A disposable schema records time from the row update to its deferred
/// trigger at commit. This excludes acquisition, final checks and WAL flush.
#[test]
fn postgres_history_growth() {
    let first = std::env::var_os("RSIM_TRIAL_REVERSE").is_some();
    for roots in [first, !first] {
        measure_history(roots);
    }
}

fn measure_history(roots: bool) {
    use rsim_contract::scenario::{LayerChange, LayerReceipt};
    use rsim_inventory::RevisionSelection;
    use std::time::Instant;

    let name = if roots {
        "history_roots"
    } else {
        "history_file"
    };
    let Some((rt, db, store)) = setup(name) else {
        return;
    };
    assert_eq!(store.convert_history(roots).unwrap(), 0);
    let client = rt.block_on(async {
        let config = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
        let mut cfg: tokio_postgres::Config = config.parse().unwrap();
        cfg.options(format!("-c search_path=t_{name}_{}",std::process::id()));
        let (client, connection) = cfg.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        client.batch_execute("
            CREATE TABLE update_times (id bigint PRIMARY KEY, started timestamptz, elapsed bigint);
            CREATE FUNCTION time_update() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_ARGV[0]='start' THEN
                    INSERT INTO update_times VALUES (NEW.scenario_id,clock_timestamp(),0)
                    ON CONFLICT(id) DO UPDATE SET started=excluded.started;
                ELSE
                    UPDATE update_times SET elapsed=(extract(epoch FROM clock_timestamp()-started)*1000000)::bigint
                    WHERE id=NEW.scenario_id;
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER start_timer AFTER UPDATE ON scenarios FOR EACH ROW EXECUTE FUNCTION time_update('start');
            CREATE CONSTRAINT TRIGGER end_timer AFTER UPDATE ON scenarios DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW EXECUTE FUNCTION time_update('end')").await.unwrap();
        client
    });
    let metrics = || {
        let r = rt
            .block_on(client.query_one(
                "SELECT (SELECT count(*) FROM scenario_nodes n WHERE n.scenario_id=s.scenario_id),
                    t.elapsed
             FROM scenarios s JOIN update_times t ON s.scenario_id=t.id WHERE name='a'",
                &[],
            ))
            .unwrap();
        (r.get::<_, i64>(0), r.get::<_, i64>(1))
    };
    // All changes below affect only slots one and two. The right half of
    // these power-of-two trees must retain both its keys and stored rows.
    let right_subtree = || {
        let rows=rt.block_on(client.query(
          "WITH RECURSIVE current_root AS (
             SELECT n.scenario_id,n.r FROM scenarios s
             JOIN scenario_revisions rev USING (scenario_id)
             JOIN scenario_nodes n ON n.scenario_id=s.scenario_id AND n.node=rev.root
             WHERE s.name='a' ORDER BY rev.number DESC LIMIT 1
           ), tree AS (
             SELECT n.node,n.l,n.r,n.scenario_id,n.xmin::text AS written
             FROM current_root root JOIN scenario_nodes n ON n.scenario_id=root.scenario_id AND n.node=root.r
             UNION ALL
             SELECT n.node,n.l,n.r,n.scenario_id,n.xmin::text FROM tree t
             JOIN scenario_nodes n ON n.scenario_id=t.scenario_id AND n.node IN (t.l,t.r)
           ) SELECT node,written FROM tree ORDER BY node",&[])).unwrap();
        rows.into_iter()
            .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
            .collect::<Vec<_>>()
    };
    let scenarios = Scenarios::with_store(Arc::new(store.clone()));
    let cases = [(8, 0), (8, 32), (8, 128), (32, 0), (128, 0), (256, 0)];
    for (slots, toggles) in cases.into_iter().chain(roots.then_some((512, 0))) {
        let mut file = File::create("a", BASE, "ann").unwrap();
        for i in 0..slots - 1 {
            file.add_layer("ann", &layer(i)).unwrap();
        }
        let toggle = |file: &mut File, tag: &str| {
            let enabled = !file.revisions[file.head()].layers[0].enabled;
            file.change_layer(
                "ann",
                1,
                tag,
                &LayerChange {
                    enabled: Some(enabled),
                    ..Default::default()
                },
            )
        };
        for _ in 0..toggles {
            let first = &file.revisions[file.head()].layers[0];
            let tag = format!("\"{}.{}\"", first.key, u8::from(first.enabled));
            toggle(&mut file, &tag).unwrap();
        }
        store
            .update("a", "ann", &mut |_| Ok(Some(file.clone())))
            .unwrap();
        let snapshot = rt.block_on(db.capture_scenario("a", None, true)).unwrap();
        let mut input = serde_json::to_vec(&snapshot.row.as_ref().unwrap().body)
            .unwrap()
            .len();
        if roots {
            let selected = rt
                .block_on(db.selected_revision(
                    &snapshot,
                    RevisionSelection {
                        number: None,
                        key: None,
                        history: false,
                        receipt: false,
                        revert: false,
                    },
                ))
                .unwrap()
                .unwrap();
            input += serde_json::to_vec(&selected).unwrap().len();
        }
        let start = Instant::now();
        append(&store, &mut file, slots - 1);
        let append_us = start.elapsed().as_micros();
        let (nodes, locked_us) = metrics();
        let stable = right_subtree();
        assert_eq!(stable.len(), if roots { slots - 1 } else { 0 });
        let mut order = file.revisions[file.head()].layers.clone();
        let current = || {
            let view = store.select("a", Select::default()).unwrap();
            view.file.revisions[view.file.head()].layers.clone()
        };
        assert_eq!(current(), order);
        let start = Instant::now();
        let reopened = PgScenarioStore::new(&db, rt.handle().clone());
        let head = reopened.select("a", Select::default()).unwrap();
        let reopen_us = start.elapsed().as_micros();
        assert_eq!(head.slots, slots);
        let start = Instant::now();
        let chosen = format!("r{}", slots / 2 + 1);
        let selected = store
            .select(
                "a",
                Select {
                    revision: Some(&chosen),
                    ..Default::default()
                },
            )
            .unwrap();
        let random_us = start.elapsed().as_micros();
        assert_eq!(selected.slots, slots / 2);
        assert_eq!(
            selected.file.revisions[selected.file.head()].layers,
            file.revisions[slots / 2].layers
        );
        let start = Instant::now();
        assert_eq!(store.summaries().unwrap()[0].layers, slots);
        let list_us = start.elapsed().as_micros();
        let start = Instant::now();
        let exported = store.read("a").unwrap().file;
        assert_eq!(exported, file);
        let export = serde_json::to_vec(&exported).unwrap().len();
        let export_us = start.elapsed().as_micros();
        let out = scenarios.get("a", None).unwrap();
        let full = serde_json::to_vec(&out).unwrap().len();
        let receipt = serde_json::to_vec(&LayerReceipt {
            rsim_json: rsim_contract::json::VERSION,
            kind: "layer_receipt".into(),
            scenario: out.scenario,
            revision: out.revision,
        })
        .unwrap()
        .len();

        let start = Instant::now();
        store
            .publish_revision("a", "a", "ann", Select::default(), &mut |mut view| {
                toggle(&mut view.file, &out.layers[0].etag)?;
                Ok(Some(view.file))
            })
            .unwrap();
        let front_us = start.elapsed().as_micros();
        let (after_front, front_lock_us) = metrics();
        order[0].enabled = !order[0].enabled;
        assert_eq!(current(), order, "front roots={roots} slots={slots}");
        assert_eq!(right_subtree(), stable, "front roots={roots} slots={slots}");
        let start = Instant::now();
        store
            .publish_revision("a", "a", "ann", Select::default(), &mut |mut view| {
                view.file.delete_layer("ann", 2, &out.layers[1].etag)?;
                Ok(Some(view.file))
            })
            .unwrap();
        let delete_us = start.elapsed().as_micros();
        let (after_delete, delete_lock_us) = metrics();
        order.remove(1);
        assert_eq!(current(), order, "delete roots={roots} slots={slots}");
        assert_eq!(
            right_subtree(),
            stable,
            "delete roots={roots} slots={slots}"
        );
        let start = Instant::now();
        store
            .publish_revision(
                "a",
                "a",
                "ann",
                Select {
                    revision: Some(&chosen),
                    revert: true,
                    ..Default::default()
                },
                &mut |mut view| {
                    let mut r = view.file.revisions[0].clone();
                    r.action = format!("revert to {chosen}");
                    view.file.revisions.push(r);
                    Ok(Some(view.file))
                },
            )
            .unwrap();
        let revert_us = start.elapsed().as_micros();
        let (after_revert, revert_lock_us) = metrics();
        assert_eq!(after_delete, after_revert);
        assert_eq!(
            current(),
            file.revisions[slots / 2].layers,
            "revert roots={roots} slots={slots}"
        );
        assert_eq!(
            store.select("a", Select::default()).unwrap().slots,
            slots / 2
        );
        println!(
            "roots={roots} slots={slots} toggles={toggles} nodes={nodes} selected_bytes={input} export_bytes={export} full_bytes={full} receipt_bytes={receipt} append_us={append_us} lock_us={locked_us} reopen_us={reopen_us} random_us={random_us} list_us={list_us} export_us={export_us} front_nodes={} front_us={front_us} front_lock_us={front_lock_us} delete_nodes={} delete_us={delete_us} delete_lock_us={delete_lock_us} revert_nodes={} revert_us={revert_us} revert_lock_us={revert_lock_us}",
            after_front - nodes,
            after_delete - after_front,
            after_revert - after_delete
        );
    }
}

#[test]
fn stored_route_change_and_revert_match_fresh_config_bytes_and_replies() {
    use rsim_cli::scenarios::{Plan, StoreBases};
    use rsim_cli::{commands, tables};
    use rsim_contract::scenario::{RevertIn, ScenarioIn};
    use rsim_contract::table::Selection;
    use rsim_test_support::fixture_store;
    use serde_json::json;

    let Some((_rt, _db, store)) = setup("history_outcomes") else {
        return;
    };
    let (root, _) = fixture_store::temporary();
    let data = root.path().join("triangle");
    fixture_store::write_triangle(&data);
    let path = data.to_str().unwrap();
    let bases = StoreBases(path);
    let scenarios = Scenarios::with_store(Arc::new(store.clone()));
    let initial = scenarios
        .create(
            &bases,
            "ann",
            None,
            &ScenarioIn {
                name: "route".into(),
                base: None,
            },
        )
        .unwrap();
    let text = "interface Ethernet1/1\n  ip ospf cost 100\n";
    let change = LayerIn {
        edits: vec![EditIn::MergeSnippet {
            device: "r1".into(),
            section: "config".into(),
            text: text.into(),
        }],
        ..Default::default()
    };
    let changed = scenarios
        .add_layer(&bases, "ann", Some("change"), "route", &change)
        .unwrap();
    assert_eq!(changed.out.previews.as_ref().unwrap()[0].layer, 1);
    let reverted = scenarios
        .revert(
            &bases,
            "ann",
            Some("undo"),
            "route",
            &RevertIn {
                revision: "r1".into(),
            },
        )
        .unwrap();
    assert_eq!(reverted.out.twin.id, initial.out.twin.id);
    let original = commands::load_store(path).unwrap();
    let changed_data = root.path().join("repriced");
    fixture_store::write_repriced_triangle(&changed_data);
    let edited = commands::load_store(changed_data.to_str().unwrap()).unwrap();
    assert_ne!(
        fixture_store::config_hash(&data, "r1"),
        fixture_store::config_hash(&changed_data, "r1")
    );

    let args = json!({"topology":"store","ingress":"r1/Ethernet1/3","source.ip":"203.0.113.10",
        "destination.ip":"203.0.113.74","network.transport":"tcp",
        "source.port":40000,"destination.port":22,"reply":true});
    let query = rsim_cli::args::query(args.as_object().unwrap(), &[]).unwrap();
    // The host-facing links are open, so a response is not generated.
    // Send the reverse flow explicitly to check the asymmetric metric.
    let reverse = json!({"topology":"store","ingress":"r2/Ethernet1/3","source.ip":"203.0.113.74",
        "destination.ip":"203.0.113.10","network.transport":"tcp","source.port":22,"destination.port":40000,"reply":true});
    let reverse = rsim_cli::args::query(reverse.as_object().unwrap(), &[]).unwrap();
    let selection = Selection {
        columns: Some(
            ["device", "vrf", "prefix", "kind", "next_hops"]
                .map(String::from)
                .to_vec(),
        ),
        ..Default::default()
    };
    let outcome = |loaded: &commands::Loaded, detour: bool| {
        let routes = tables::show("store", loaded, "fib", &selection).unwrap();
        assert!(routes.next_cursor.is_none());
        let verify = |back: bool| {
            let answer = commands::path(if back { &reverse } else { &query }, loaded)
                .unwrap()
                .answer;
            assert!(answer.branches_cut.is_none());
            assert_eq!(answer.branches.len(), 1);
            let branch = &answer.branches[0];
            assert_eq!(branch.verdict.kind, "unknown");
            let reason = branch.verdict.reason.as_ref().unwrap();
            assert_eq!(reason.code, "no_link");
            assert_eq!(reason.detail, "no link on interface Ethernet1/3");
            assert!(answer.replies.is_empty());
            let mut routers = branch
                .steps
                .iter()
                .filter_map(|s| s.device.as_deref())
                .collect::<Vec<_>>();
            routers.dedup();
            let want = if back {
                vec!["r2", "r1"]
            } else if detour {
                vec!["r1", "r3", "r2"]
            } else {
                vec!["r1", "r2"]
            };
            assert_eq!(routers, want);
            let hops = branch
                .steps
                .iter()
                .filter(|s| s.function.ends_with("/route"))
                .collect::<Vec<_>>();
            assert_eq!(hops.len(), want.len());
            let via = if back {
                "198.51.100.1 on Ethernet1/1"
            } else if detour {
                "198.51.100.6 on Ethernet1/2"
            } else {
                "198.51.100.2 on Ethernet1/1"
            };
            assert!(hops[0].reason.detail.ends_with(via), "{:?}", hops[0].reason);
            for (step, owner) in hops.iter().zip(want) {
                assert_eq!(step.function, format!("{owner}/route"));
                assert!(
                    step.provenance
                        .iter()
                        .any(|span| span.file.starts_with(&format!("{owner}/"))
                            && span.first_line > 0
                            && span.last_line >= span.first_line),
                    "{:?}",
                    step.provenance
                );
            }
            let (src, dst, sport, dport) = if back {
                ("203.0.113.74", "203.0.113.10", 22, 40000)
            } else {
                ("203.0.113.10", "203.0.113.74", 40000, 22)
            };
            let packets = json!(branch.packets);
            let members = packets["members"].as_array().unwrap();
            assert!(!members.is_empty());
            for member in members {
                for side in ["original", "current"] {
                    let h = &member[side];
                    assert_eq!(h["source.ip"]["known"], src);
                    assert_eq!(h["destination.ip"]["known"], dst);
                    assert_eq!(h["source.port"]["known"], sport);
                    assert_eq!(h["destination.port"]["known"], dport);
                    assert_eq!(h["network.iana_number"]["known"], 6);
                }
            }
            json!([
                branch.index,
                branch.verdict,
                branch.packets,
                branch.steps.iter().map(|s| &s.function).collect::<Vec<_>>(),
                answer.replies
            ])
        };
        json!({"routes":routes.rows,"forward":verify(false),"reverse":verify(true)})
    };
    let before = outcome(&original, false);
    let mut after = outcome(&edited, true);
    // The independent snapshot has a collected-only BGP route. There is
    // no BGP process in the fixture. A cost edit invalidates this one
    // observation, so its scenario projection must be unknown.
    let bgp = json!([
        "r1",
        "default",
        "192.0.2.128/25",
        "bgp",
        ["198.51.100.2@Ethernet1/1"]
    ]);
    let remote = json!([
        "r1",
        "default",
        "203.0.113.64/26",
        "ospf",
        ["198.51.100.6@Ethernet1/2"]
    ]);
    assert!(
        after["routes"].as_array().unwrap().contains(&remote),
        "{:?}",
        after["routes"]
    );
    let mut observed = after["routes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|row| **row == bgp);
    *observed.next().unwrap() = json!(["r1", "default", "192.0.2.128/25", "unknown", []]);
    assert!(observed.next().is_none());
    assert_ne!(before["routes"], after["routes"]);
    assert_ne!(before["forward"], after["forward"]);
    assert_eq!(before["reverse"], after["reverse"]);
    assert_eq!(outcome(changed.twin.as_ref().unwrap(), true), after);
    for roots in [true, false, true] {
        assert_eq!(store.convert_history(roots).unwrap(), 1);
        for (number, expected) in [("r1", &before), ("r2", &after), ("r3", &before)] {
            let view = store
                .select(
                    "route",
                    Select {
                        revision: Some(number),
                        ..Default::default()
                    },
                )
                .unwrap();
            let plan = Plan::of(&view.file, &view.file.revisions[0]).unwrap();
            let restored = commands::load_scenario(path, "route", BASE, &plan).unwrap();
            assert_eq!(outcome(&restored, number == "r2"), *expected);
            if number != "r2" {
                assert_eq!(restored.identity.id, initial.out.twin.id);
            }
            if number == "r2" {
                assert_eq!(
                    plan.previews(&restored.previews),
                    *changed.out.previews.as_ref().unwrap()
                );
                assert_eq!(restored.identity.id, changed.out.twin.id);
            }
        }
    }
}

#[test]
fn retired_history_keeps_receipts_available_without_permitting_import() {
    let Some((rt, db, store)) = setup("retired_history") else {
        return;
    };
    let mut file = File::create("a", BASE, "ann").unwrap();
    file.add_layer("ann", &layer(0)).unwrap();
    file.revert("ann", "base").unwrap();
    file.pool.values_mut().next().unwrap().edits[0] = EditIn::State {
        text: "retired syntax".into(),
    };
    file.check().unwrap();
    assert!(file.clone().imported(None).is_err());
    store
        .update("a", "ann", &mut |_| Ok(Some(file.clone())))
        .unwrap();
    append(&store, &mut file, 2);
    let reopened = PgScenarioStore::new(&db, rt.handle().clone());
    assert_eq!(reopened.read("a").unwrap().file, file);
    let receipt = reopened
        .select(
            "a",
            Select {
                key: Some("op-2"),
                receipt: true,
                ..Select::default()
            },
        )
        .unwrap();
    assert_eq!((receipt.number, receipt.slots), (4, 1));
    assert!(receipt.file.pool.is_empty());
    assert_eq!(reopened.summaries().unwrap()[0].revision, "r4");
    assert!(
        reopened
            .select(
                "a",
                Select {
                    history: true,
                    ..Select::default()
                }
            )
            .is_err()
    );
    assert!(reopened.convert_history(true).is_err());
    assert_eq!(reopened.convert_history(false).unwrap(), 1);
    assert_eq!(reopened.read("a").unwrap().file, file);
}
