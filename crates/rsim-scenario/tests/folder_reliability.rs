//! Exercise the public folder store through independent opens.
#![allow(clippy::disallowed_methods)]
use rsim_contract::scenario::{EditIn, LayerIn};
use rsim_scenario::{File, Folder, ScenarioStore, history::Select};
use std::path::Path;

fn open(path: &Path) -> Folder {
    Folder::open(path.to_str().unwrap(), None).unwrap()
}

fn layer(i: usize) -> LayerIn {
    LayerIn {
        edits: vec![EditIn::State {
            text: format!("device-down r{i}"),
        }],
        ..Default::default()
    }
}

fn create(path: &Path, author: &str) {
    let mut f = File::create("a", "snapshot-2026-11-22-140512", author).unwrap();
    for i in 0..15 {
        f.add_layer(author, &layer(i)).unwrap()
    }
    let folder = open(path);
    folder
        .update("a", author, &mut |_| Ok(Some(f.clone())))
        .unwrap();
    folder
        .publish_revision("a", "a", author, Select::default(), &mut |mut v| {
            v.file.add_layer(author, &layer(15))?;
            Ok(Some(v.file))
        })
        .unwrap();
    assert!(path.join(".a.history").exists());
}

#[test]
fn simultaneous_retries_after_reopen_commit_once() {
    let path = std::env::temp_dir().join(format!("rsim-retry-{}", std::process::id()));
    create(&path, "ann");
    let barrier = std::sync::Barrier::new(8);
    let req = Select {
        key: Some("click-1"),
        receipt: true,
        ..Select::default()
    };
    std::thread::scope(|s| {
        let mut jobs = vec![];
        for _ in 0..8 {
            jobs.push(s.spawn(|| {
                let folder = open(&path);
                let mut saved = false;
                barrier.wait();
                folder
                    .publish_revision("a", "a", "ann", req, &mut |mut v| {
                        if v.file.replay(req.key, "save")?.is_some() {
                            return Ok(None);
                        }
                        v.file.add_layer("ann", &layer(16))?;
                        v.file.remember(req.key, "save");
                        saved = true;
                        Ok(Some(v.file))
                    })
                    .unwrap();
                saved
            }));
        }
        let writes = jobs
            .into_iter()
            .map(|j| usize::from(j.join().unwrap()))
            .sum::<usize>();
        assert_eq!(writes, 1);
    });
    let receipt = open(&path).select("a", req).unwrap();
    assert_eq!((receipt.total, receipt.slots), (18, 17));
    let full = open(&path).read("a").unwrap().file;
    assert_eq!(full.replay(req.key, "save").unwrap(), Some(17));
    assert_eq!(full.revisions[17].layers.len(), 17);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn mismatched_backup_or_truncated_history_never_becomes_a_new_head() {
    let root = std::env::temp_dir().join(format!("rsim-restore-{}", std::process::id()));
    let left = root.join("left");
    let right = root.join("right");
    create(&left, "ann");
    create(&right, "bob");
    let head = std::fs::read(left.join("a.json")).unwrap();
    let file = left.join(".a.history");
    let good = std::fs::read(&file).unwrap();
    let other = std::fs::read(right.join(".a.history")).unwrap();
    assert_eq!(good.len(), other.len());
    for bytes in [&other[..], &good[..good.len() - 1]] {
        std::fs::write(&file, bytes).unwrap();
        let folder = open(&left);
        assert!(folder.read("a").is_err());
        let res = folder.publish_revision("a", "a", "ann", Select::default(), &mut |_| {
            panic!("invalid source reached the writer")
        });
        assert!(res.is_err());
        assert_eq!(std::fs::read(left.join("a.json")).unwrap(), head);
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
    }
    std::fs::write(&file, good).unwrap();
    assert_eq!(open(&left).read("a").unwrap().file.head(), 16);
    std::fs::remove_dir_all(root).unwrap();
}
