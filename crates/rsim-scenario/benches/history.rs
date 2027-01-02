//! Count retained slots, serialized history and cumulative append traffic.
//! Each sample reopens the serialized file and checks the first revision.
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;
use rsim_contract::scenario::{BaseHash, EditIn, LayerIn, ScenarioMeta};
use rsim_scenario::File;
use rsim_scenario::{
    history::{History, Select},
    layers,
};
use std::time::Instant;

fn main() {
    run::report("scenario_history", false, false);
    measure_deltas();
    for n in [8, 32, 128, 256] {
        let mut file = File::create("change", "snapshot-2026-11-22-140512", "operator").unwrap();
        let mut cumulative = 0;
        let mut write_us = 0;
        let mut bytes = Vec::new();
        for i in 0..n {
            let start = Instant::now();
            let layer = LayerIn {
                title: Some(format!("step {i}")),
                edits: vec![EditIn::State {
                    text: format!("device-down r{i}"),
                }],
                ..Default::default()
            };
            file.add_layer("operator", &layer).unwrap();
            bytes = serde_json::to_vec(&file).unwrap();
            write_us += start.elapsed().as_micros();
            cumulative += bytes.len();
        }
        let start = Instant::now();
        let loaded: File = serde_json::from_slice(&bytes).unwrap();
        loaded.check().unwrap();
        let read_us = start.elapsed().as_micros();
        assert_eq!(loaded, file);
        assert!(loaded.revisions[0].layers.is_empty());
        let slots: usize = loaded.revisions.iter().map(|r| r.layers.len()).sum();
        assert_eq!(slots, n * (n + 1) / 2);
        println!(
            "layers={n} slots={slots} bytes={} written_bytes={cumulative} write_us={write_us} read_us={read_us}",
            bytes.len()
        );

        let mut base = File::create("patch", "snapshot-2026-11-22-140512", "operator").unwrap();
        base.add_layer(
            "operator",
            &LayerIn {
                edits: (0..n)
                    .map(|i| EditIn::ReplaceSection {
                        device: format!("r{i}"),
                        section: "config".into(),
                        base_hash: "aa".into(),
                        text: format!("hostname r{i}\n"),
                    })
                    .collect(),
                ..Default::default()
            },
        )
        .unwrap();
        let hashes: Vec<_> = (1..=n)
            .map(|edit| BaseHash {
                layer: 1,
                edit,
                base_hash: "bb".into(),
            })
            .collect();
        let start = Instant::now();
        base.rebase("operator", "snapshot-2026-11-22-140513", &hashes)
            .unwrap();
        let us = start.elapsed().as_micros();
        assert_eq!(base.pool.len(), 2);
        assert_ne!(base.revisions[1].layers, base.revisions[2].layers);
        for (index, snapshot, hash) in [
            (1, "snapshot-2026-11-22-140512", "aa"),
            (2, "snapshot-2026-11-22-140513", "bb"),
        ] {
            let revision = &base.revisions[index];
            assert_eq!(revision.base, snapshot);
            assert_eq!(revision.layers.len(), 1);
            let slot = &revision.layers[0];
            assert!(slot.enabled);
            let edits = &base.pool[&slot.key].edits;
            assert_eq!(edits.len(), n);
            for (i, edit) in edits.iter().enumerate() {
                assert_eq!(
                    *edit,
                    EditIn::ReplaceSection {
                        device: format!("r{i}"),
                        section: "config".into(),
                        base_hash: hash.into(),
                        text: format!("hostname r{i}\n"),
                    }
                );
            }
        }
        println!(
            "rebase_edits={n} entries={} bytes={} us={us}",
            base.pool.len(),
            serde_json::to_vec(&base).unwrap().len()
        );
    }
}

fn layer(i: usize) -> LayerIn {
    LayerIn {
        title: Some(format!("step {i}")),
        edits: vec![EditIn::State {
            text: format!("device-down r{i}"),
        }],
        ..Default::default()
    }
}

fn append(history: &mut History, i: usize) -> serde_json::Value {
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
    History::from_file(File::create("change", "snapshot-2026-11-22-140512", "operator").unwrap())
        .unwrap()
}

fn measure_deltas() {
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
        assert_eq!(out.layers.len(), count);
        assert_eq!(out.revisions.len(), count + 1);
        assert_eq!(view.file.revisions[0], file.revisions[count]);
        let response = serde_json::to_vec(&out).unwrap().len();
        println!(
            "layers={count} nodes={distinct} copied={copied} export={bytes} normalized={normalized} last_delta={last} cumulative_delta={total} active={active} full_reply={response} append_us={write_us}"
        );
    }
}
