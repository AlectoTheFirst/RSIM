use super::*;
use crate::{Folder, ScenarioStore};
use rsim_contract::scenario::{EditIn, LayerChange, LayerIn};

#[test]
fn committed_prefix_survives_restart_revert_replay_and_rename() {
    let path = std::env::temp_dir().join(format!("rsim-journal-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let open = || Folder::open(path.to_str().unwrap(), None).unwrap();
    let mut reference = File::create("a", "snapshot-2026-11-22-140512", "operator").unwrap();
    open()
        .update("a", "operator", &mut |_| Ok(Some(reference.clone())))
        .unwrap();
    let mut written = 0;
    let mut compact = 0;
    let mut pretty = 0;
    let mut previous = 0;
    for i in 0..if cfg!(debug_assertions) { 32 } else { 257 } {
        let key = format!("click-{i}");
        let add = |file: &mut File| {
            file.add_layer(
                "operator",
                &LayerIn {
                    title: Some(format!("step {i}")),
                    edits: vec![EditIn::State {
                        text: format!("device-down r{i}"),
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
            file.remember(Some(&key), "add");
        };
        add(&mut reference);
        let req = Select {
            key: Some(&key),
            receipt: true,
            ..Select::default()
        };
        let folder = open();
        folder
            .publish_revision("a", "a", "operator", req, &mut |mut view| {
                assert_eq!(view.total, i + 1);
                add(&mut view.file);
                Ok(Some(view.file))
            })
            .unwrap();
        let data = folder.data_path("a");
        let length = data.metadata().map_or(0, |m| m.len());
        let delta = length - previous + folder.file("a").metadata().unwrap().len();
        written += delta;
        compact += serde_json::to_vec(&reference).unwrap().len();
        pretty += serde_json::to_vec_pretty(&reference).unwrap().len() + 1;
        previous = length;
        if [8, 32, 128, 256, 257].contains(&(i + 1)) {
            println!(
                "folder edits={} log_bytes={length} last_write={delta} cumulative_bytes={written} original_compact={compact} original_pretty={pretty}",
                i + 1
            );
        }
        let receipt = open().select("a", req).unwrap();
        assert_eq!(receipt.number, i + 2);
        assert_eq!(receipt.file.replay(Some(&key), "add").unwrap(), Some(0));
    }
    let folder = open();
    let data = folder.data_path("a");
    assert!(data.exists());
    assert!(written < 5 * serde_json::to_vec(&reference).unwrap().len() as u64);
    // Bytes beyond the committed end could be a partial or a complete unpublished write.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&data)
        .unwrap()
        .write_all(&[1; 4096])
        .unwrap();
    let req = Select {
        revision: Some("r10"),
        history: true,
        revert: true,
        ..Select::default()
    };
    let selected = open().select("a", req).unwrap();
    assert_eq!(selected.file.revisions[0], reference.revisions[9]);
    assert_eq!(selected.history.len(), reference.revisions.len());
    reference.revert("operator", "r10").unwrap();
    open()
        .publish_revision("a", "a", "operator", req, &mut |mut view| {
            view.file.revisions.push(Revision {
                action: "revert to r10".into(),
                ..view.file.revisions[0].clone()
            });
            Ok(Some(view.file))
        })
        .unwrap();
    assert!(data.metadata().unwrap().len() < previous + 1024);
    let change = |f: &mut File| {
        let etag = crate::file::etag(&f.revisions[f.head()].layers[1]);
        f.change_layer(
            "operator",
            2,
            &etag,
            &LayerChange {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
        let etag = crate::file::etag(&f.revisions[f.head()].layers[0]);
        f.delete_layer("operator", 1, &etag).unwrap();
    };
    change(&mut reference);
    for delete in [false, true] {
        open()
            .publish_revision("a", "a", "operator", Select::default(), &mut |mut v| {
                let f = &mut v.file;
                if delete {
                    let etag = crate::file::etag(&f.revisions[0].layers[0]);
                    f.delete_layer("operator", 1, &etag)?;
                } else {
                    let etag = crate::file::etag(&f.revisions[0].layers[1]);
                    f.change_layer(
                        "operator",
                        2,
                        &etag,
                        &LayerChange {
                            enabled: Some(false),
                            ..Default::default()
                        },
                    )?;
                }
                Ok(Some(v.file))
            })
            .unwrap();
    }
    assert_eq!(open().read("a").unwrap().file, reference);
    assert_eq!(
        open().summaries().unwrap()[0],
        crate::layers::brief(&reference).unwrap()
    );
    open().rename("a", "renamed", "operator").unwrap();
    assert_eq!(
        open().read("renamed").unwrap().file,
        reference.renamed("renamed").unwrap()
    );
    assert!(!data.exists());
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn an_unpublished_append_does_not_consume_a_retry_key_and_a_damaged_record_is_refused() {
    let path = std::env::temp_dir().join(format!("rsim-journal-stages-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let open = || Folder::open(path.to_str().unwrap(), None).unwrap();
    let original = File::create("a", "snapshot-2026-11-22-140512", "operator").unwrap();
    let folder = open();
    {
        let dir = folder.publication_lock().unwrap();
        folder.promote(&dir, original.clone()).unwrap();
    }
    let req = Select {
        key: Some("click-1"),
        receipt: true,
        ..Select::default()
    };
    let mut add = |mut view: View| -> Result<Option<File>, QueryError> {
        assert_eq!(view.total, 1);
        assert!(view.file.replay(req.key, "save")?.is_none());
        view.file.add_layer(
            "ann",
            &LayerIn {
                edits: vec![EditIn::State {
                    text: "device-down r1".into(),
                }],
                ..Default::default()
            },
        )?;
        view.file.remember(req.key, "save");
        Ok(Some(view.file))
    };
    let StoredFile::Indexed(mut log) = folder.current("a").unwrap() else {
        panic!("expected a history")
    };
    let (view, source) = log.select(req).unwrap();
    let data = source
        .prepare(add(view).unwrap().unwrap(), "a")
        .unwrap()
        .parameters();
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .open(&log.path)
        .unwrap();
    append(&mut out, &mut log.head, data).unwrap();
    drop(out);
    drop(log);
    assert_eq!(open().read("a").unwrap().file, original);
    open()
        .publish_revision("a", "a", "ann", req, &mut add)
        .unwrap();
    let replay = open().select("a", req).unwrap();
    assert_eq!(replay.number, 2);
    assert_eq!(replay.file.replay(req.key, "save").unwrap(), Some(0));
    let file = folder.file("a");
    let good = std::fs::read(&file).unwrap();
    let mut damaged: Value = serde_json::from_slice(&good).unwrap();
    damaged["buckets"][0] = Value::from(1u64);
    std::fs::write(&file, serde_json::to_vec(&damaged).unwrap()).unwrap();
    assert!(open().select("a", req).is_err());
    std::fs::write(&file, good).unwrap();
    let data = folder.data_path("a");
    let mut damaged = std::fs::read(&data).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&data, damaged).unwrap();
    assert!(open().select("a", Select::default()).is_err());
    std::fs::remove_dir_all(path).unwrap();
}
