use super::*;
use crate::file::etag;
use rsim_contract::scenario::{EditIn, LayerChange, LayerIn};
use serde_json::Value;

const BASE: &str = "snapshot-2026-11-22-140512";
const NEXT: &str = "snapshot-2026-11-22-140513";

fn layer(i: usize) -> LayerIn {
    LayerIn {
        title: Some(format!("step {i}")),
        edits: vec![EditIn::State {
            text: format!("device-down r{i}"),
        }],
        ..Default::default()
    }
}

fn append(history: &mut History, i: usize) -> Value {
    let (mut view, source) = history
        .select(Select::default(), ScenarioMeta::default())
        .unwrap();
    assert_eq!(view.file.revisions.len(), 1);
    assert!(view.history.is_empty());
    assert!(view.file.keys.is_empty());
    view.file.add_layer("operator", &layer(i)).unwrap();
    view.file.remember(Some(&format!("key-{i}")), "request");
    let delta = source.prepare(view.file, "change").unwrap();
    let parameters = delta.parameters();
    history.apply(delta).unwrap();
    parameters
}

fn new_history() -> History {
    History::from_file(File::create("change", BASE, "operator").unwrap()).unwrap()
}

fn compare(history: &History, file: &File) {
    assert_eq!(&history.materialize(), file);
    assert_eq!(
        history.brief(ScenarioMeta::default()),
        layers::brief(file).unwrap()
    );
    for i in 0..file.revisions.len() {
        let name = format!("r{}", i + 1);
        let (mut view, _) = history
            .select(
                Select {
                    revision: Some(&name),
                    history: true,
                    ..Select::default()
                },
                ScenarioMeta::default(),
            )
            .unwrap();
        assert_eq!(view.file.revisions, [file.revisions[i].clone()]);
        assert_eq!(
            Plan::of(&view.file, &view.file.revisions[0]).unwrap(),
            Plan::of(file, &file.revisions[i]).unwrap()
        );
        assert_eq!(view.file.to_spec(0), file.to_spec(i));
        let mut out = layers::out(&view.file, 0, None).unwrap();
        view.complete(&mut out).unwrap();
        assert_eq!(
            serde_json::to_value(out).unwrap(),
            serde_json::to_value(layers::out(file, i, None).unwrap()).unwrap()
        );
    }
}

#[test]
fn shared_roots_match_the_reference_for_every_revision() {
    let mut history = new_history();
    let mut file = history.materialize();
    for i in 0..12 {
        append(&mut history, i);
        file.add_layer("operator", &layer(i)).unwrap();
        file.remember(Some(&format!("key-{i}")), "request");
    }
    for i in 0..9 {
        let action = |f: &mut File| {
            let at = if i < 5 { 0 } else { 2 };
            let tag = etag(&f.revisions[f.head()].layers[at]);
            match i {
                0..=4 => f.change_layer(
                    "operator",
                    at + 1,
                    &tag,
                    &LayerChange {
                        enabled: Some(i % 2 == 1),
                        ..Default::default()
                    },
                ),
                5..=6 => f.delete_layer("ann", at + 1, &tag),
                7 => f.rebase("ann", NEXT, &[]),
                _ => f.revert("ann", "base"),
            }
            .unwrap()
        };
        let (mut view, source) = history
            .select(Select::default(), ScenarioMeta::default())
            .unwrap();
        action(&mut file);
        action(&mut view.file);
        let delta = source.prepare(view.file, "change").unwrap();
        assert!(delta.parameters()["nodes"].as_object().unwrap().len() <= 6);
        history.apply(delta).unwrap();
    }
    let (mut view, source) = history
        .select(
            Select {
                revision: Some("r6"),
                revert: true,
                history: true,
                ..Select::default()
            },
            ScenarioMeta::default(),
        )
        .unwrap();
    view.file.revisions.push(Revision {
        author: "ann".into(),
        action: "revert to r6".into(),
        ..view.file.revisions[0].clone()
    });
    let delta = source.prepare(view.file, "change").unwrap();
    assert!(delta.parameters()["nodes"].as_object().unwrap().is_empty());
    history.apply(delta).unwrap();
    let root = history.revisions.last().unwrap().root.0.as_ref().unwrap();
    assert!(Arc::ptr_eq(
        root,
        history.revisions[5].root.0.as_ref().unwrap()
    ));
    file.revert("ann", "r6").unwrap();
    compare(&history, &file);
    let restored = History::from_file(history.materialize()).unwrap();
    compare(&restored, &file);

    let (mut view, source) = history
        .select(
            Select {
                history: true,
                ..Select::default()
            },
            ScenarioMeta::default(),
        )
        .unwrap();
    view.rename("renamed").unwrap();
    view.file.describe(Some(""), Some(&[])).unwrap();
    history
        .apply(source.prepare(view.file, "renamed").unwrap())
        .unwrap();
    compare(&history, &file.renamed("renamed").unwrap());
}

#[test]
fn each_append_writes_one_path_and_receipt_replay_reads_no_slots() {
    let mut history = new_history();
    for i in 0..257usize {
        let patch = append(&mut history, i);
        assert!(patch["nodes"].as_object().unwrap().len() <= 2 + (i + 1).ilog2() as usize);
        assert_eq!(patch["entries"].as_object().unwrap().len(), 1);
        assert_eq!(patch["revisions"].as_array().unwrap().len(), 1);
        assert_eq!(patch["keys"].as_object().unwrap().len(), 1);
    }
    let (view, _) = history
        .select(
            Select {
                key: Some("key-31"),
                receipt: true,
                ..Select::default()
            },
            ScenarioMeta::default(),
        )
        .unwrap();
    assert_eq!((view.number, view.slots, view.total), (33, 32, 258));
    assert!(view.history.is_empty());
    assert!(view.file.revisions[0].layers.is_empty());
    assert!(view.file.pool.is_empty());
    assert_eq!(
        view.file.replay(Some("key-31"), "request").unwrap(),
        Some(0)
    );
    assert!(view.file.replay(Some("key-31"), "different").is_err());
    assert!(Root::restore(&[1, 0], &[], None).is_err());
    assert!(Root::restore(&[], &[], Some("missing")).is_err());
}

#[test]
fn slot_positions_survive_deletes_and_a_new_append() {
    let mut history = new_history();
    for i in 0..40 {
        append(&mut history, i);
    }
    for i in 0..29 {
        let (mut view, source) = history
            .select(Select::default(), ScenarioMeta::default())
            .unwrap();
        let at = (i * 17) % view.slots;
        let tag = etag(&view.file.revisions[0].layers[at]);
        view.file.delete_layer("operator", at + 1, &tag).unwrap();
        history
            .apply(source.prepare(view.file, "change").unwrap())
            .unwrap();
        if i % 2 == 1 {
            append(&mut history, 40 + i);
        }
        let tree = &history.revisions.last().unwrap().root;
        let mut positions = vec![];
        tree.0
            .as_ref()
            .unwrap()
            .walk(&mut |at, _| positions.push(at));
        let restored = Root::restore(&positions, &tree.slots(), tree.id()).unwrap();
        assert_eq!(restored.slots(), tree.slots());
    }
}

#[test]
fn history_growth() {
    for count in [8, 32, 128, 256, 512] {
        let mut history = new_history();
        let (mut total, mut copied, mut last) = (0, 0, 0);
        let start = std::time::Instant::now();
        for i in 0..count {
            let patch = append(&mut history, i);
            copied += patch["nodes"].as_object().unwrap().len();
            last = serde_json::to_vec(&patch).unwrap().len();
            total += last;
        }
        let write_us = start.elapsed().as_micros();
        let file = history.materialize();
        let bytes = serde_json::to_vec(&file).unwrap().len();
        let records = history.parameters();
        let distinct = records["nodes"].as_object().unwrap().len();
        let normalized = serde_json::to_vec(&records).unwrap().len();
        let (mut view, _) = history
            .select(
                Select {
                    history: true,
                    ..Select::default()
                },
                ScenarioMeta::default(),
            )
            .unwrap();
        let active = serde_json::to_vec(&view.file).unwrap().len();
        let mut out = layers::out(&view.file, 0, None).unwrap();
        view.complete(&mut out).unwrap();
        let response = serde_json::to_vec(&out).unwrap().len();
        println!(
            "layers={count} nodes={distinct} copied={copied} export={bytes} normalized={normalized} last_delta={last} cumulative_delta={total} active={active} full_reply={response} append_us={write_us}"
        );
    }
}

#[test]
fn disabled_edit_limits_and_failed_rebase_leave_the_saved_roots_unchanged() {
    let mut history = new_history();
    for count in [0, 1, 256, 257] {
        let (mut view, source) = history
            .select(Select::default(), ScenarioMeta::default())
            .unwrap();
        let before = history.materialize();
        let layer = LayerIn {
            enabled: Some(false),
            edits: vec![
                EditIn::State {
                    text: "device-down r1".into()
                };
                count
            ],
            title: None,
        };
        let result = view.file.add_layer("ann", &layer);
        if matches!(count, 0 | 257) {
            assert!(result.is_err());
            assert_eq!(history.materialize(), before);
        } else {
            result.unwrap();
            history
                .apply(source.prepare(view.file, "change").unwrap())
                .unwrap();
        }
    }
    let before = history.materialize();
    let (mut view, _) = history
        .select(Select::default(), ScenarioMeta::default())
        .unwrap();
    let failed = view.file.rebase(
        "ann",
        NEXT,
        &[rsim_contract::scenario::BaseHash {
            layer: 1,
            edit: 1,
            base_hash: "unavailable".into(),
        }],
    );
    assert!(failed.is_err());
    assert_eq!(
        view.file.revisions,
        [before.revisions[before.head()].clone()]
    );
    assert_eq!(history.materialize(), before);
    compare(&History::from_file(before.clone()).unwrap(), &before);
}

#[test]
fn archive_restoration_checks_each_node_and_revision_before_returning_a_file() {
    let mut history = new_history();
    for i in 0..8 {
        append(&mut history, i);
    }
    let records = history.parameters();
    assert_eq!(
        restore_file(records.clone()).unwrap(),
        history.materialize()
    );
    let mut missing = records.clone();
    missing["nodes"].as_object_mut().unwrap().clear();
    assert!(restore_file(missing).is_err());
    let mut swapped = records.clone();
    let leaf = swapped["revisions"][1]["root"]
        .as_str()
        .unwrap()
        .to_string();
    swapped["nodes"][&leaf]["enabled"] = false.into();
    assert!(restore_file(swapped).is_err());
    let mut stale_summary = records;
    stale_summary["revisions"][2]["hash"] = "unrelated".into();
    assert!(restore_file(stale_summary).is_err());
}
