//! Exercise the offline recovery path with the public folder store.
#![allow(clippy::disallowed_methods)]
use rsim_contract::scenario::{EditIn, LayerIn};
use rsim_scenario::{File, Folder, ScenarioStore, history::Select};

#[test]
fn materializing_a_converted_folder_preserves_later_edits_and_retry_keys() {
    let path = std::env::temp_dir().join(format!("rsim-recovery-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let open = || Folder::open(path.to_str().unwrap(), None).unwrap();
    let mut reference = File::create("a", "snapshot-2026-11-22-140512", "ann").unwrap();
    open()
        .update("a", "ann", &mut |_| Ok(Some(reference.clone())))
        .unwrap();

    let other = path.join(".a.staging");
    std::fs::write(&other, b"unrelated").unwrap();
    let data = path.join(".a.history");
    let head = path.join("a.json");
    let append = |file: &mut File, i: usize, key: &str| {
        file.add_layer(
            "ann",
            &LayerIn {
                title: Some(format!("step {i}")),
                enabled: Some(i % 3 != 1),
                edits: vec![EditIn::State {
                    text: format!("device-down r{i}"),
                }],
            },
        )
        .unwrap();
        file.remember(Some(key), "save");
    };
    for i in 0..32 {
        let key = format!("action-{i}");
        let req = Select {
            key: Some(&key),
            ..Select::default()
        };
        let mut save = |mut view: rsim_scenario::history::View| {
            append(&mut view.file, i, &key);
            Ok(Some(view.file))
        };
        if i == 15 {
            open().update("a", "ann", &mut Ok).unwrap();
            std::fs::write(&data, b"unrelated").unwrap();
            // Conversion must leave an occupied path and the old file alone.
            assert!(
                open()
                    .publish_revision("a", "a", "ann", req, &mut save)
                    .is_err()
            );
            assert_eq!(std::fs::read(&data).unwrap(), b"unrelated");
            assert_eq!(open().read("a").unwrap().file, reference);
            std::fs::rename(&data, path.join("other-data")).unwrap();
        }
        open()
            .publish_revision("a", "a", "ann", req, &mut save)
            .unwrap();
        append(&mut reference, i, &key);
    }
    assert!(data.exists());
    assert_eq!(std::fs::read(&other).unwrap(), b"unrelated");
    assert_eq!(
        std::fs::read(path.join("other-data")).unwrap(),
        b"unrelated"
    );
    assert_eq!(open().read("a").unwrap().file, reference);
    for n in [33, 2, 12, 1, 21, 32, 7] {
        let revision = format!("r{n}");
        let req = Select {
            revision: Some(&revision),
            ..Select::default()
        };
        assert_eq!(
            open().select("a", req).unwrap().file.revisions[0],
            reference.revisions[n - 1]
        );
    }

    // Use the ordinary locked, complete-file writer with no semantic edit.
    open().update("a", "ann", &mut Ok).unwrap();
    assert!(!data.exists());
    let restored: File = serde_json::from_slice(&std::fs::read(head).unwrap()).unwrap();
    assert_eq!(restored, reference);
    assert_eq!(
        restored.replay(Some("action-31"), "save").unwrap(),
        Some(32)
    );
    assert_eq!(open().read("a").unwrap().file, reference);
    std::fs::remove_dir_all(path).unwrap();
}
