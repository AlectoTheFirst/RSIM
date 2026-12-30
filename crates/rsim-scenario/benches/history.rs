//! Count retained slots, serialized history and cumulative append traffic.
//! Each sample reopens the serialized file and checks the first revision.
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;
use rsim_contract::scenario::{BaseHash, EditIn, LayerIn};
use rsim_scenario::File;
use std::time::Instant;

fn main() {
    run::report("scenario_history", false, false);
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
        println!(
            "rebase_edits={n} entries={} bytes={} us={us}",
            base.pool.len(),
            serde_json::to_vec(&base).unwrap().len()
        );
    }
}
