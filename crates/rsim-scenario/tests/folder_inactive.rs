//! Saving a valid layer still works when an old, inactive layer cannot be rendered.
#![allow(clippy::disallowed_methods)]
use rsim_contract::scenario::{EditIn, LayerIn};
use rsim_scenario::{File, Folder, ScenarioStore, history::Select};

#[test]
fn a_receipt_for_a_valid_change_never_requires_an_inactive_edit_to_render() {
    let dir = std::env::temp_dir().join(format!("rsim-archived-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let open = || Folder::open(dir.to_str().unwrap(), None).unwrap();
    let layer = |i| LayerIn {
        edits: vec![EditIn::State {
            text: format!("device-down r{i}"),
        }],
        ..Default::default()
    };
    let mut previous = File::create("a", "snapshot-2026-11-22-140512", "ann").unwrap();
    for i in 0..16 {
        previous.add_layer("ann", &layer(i)).unwrap();
    }
    previous.revert("ann", "base").unwrap();
    previous.pool.values_mut().next().unwrap().edits[0] = EditIn::State {
        text: "retired syntax".into(),
    };
    assert!(serde_json::to_vec(&previous).unwrap().len() > 4096);
    open()
        .update("a", "ann", &mut |_| Ok(Some(previous.clone())))
        .unwrap();
    let req = Select {
        key: Some("click"),
        receipt: true,
        ..Select::default()
    };
    let mut commits = 0;
    for _ in 0..2 {
        open()
            .publish_revision("a", "a", "ann", req, &mut |mut view| {
                if view.file.replay(req.key, "add")?.is_some() {
                    return Ok(None);
                }
                assert!(view.file.pool.is_empty());
                view.file.add_layer("ann", &layer(18))?;
                view.file.remember(req.key, "add");
                commits += 1;
                Ok(Some(view.file))
            })
            .unwrap();
    }
    assert_eq!(commits, 1);
    previous.add_layer("ann", &layer(18)).unwrap();
    previous.remember(req.key, "add");
    assert_eq!(open().read("a").unwrap().file, previous);
    assert_eq!(open().select("a", req).unwrap().number, 19);
    assert!(
        open()
            .select(
                "a",
                Select {
                    history: true,
                    ..Select::default()
                }
            )
            .is_err()
    );
    std::fs::remove_dir_all(dir).unwrap();
}
