//! Streamed contributors use section-relative row indices and the ordinary
//! snapshot format, including after an aborted replacement.

use arrow_array::{StringArray, UInt64Array};
use rsim_store::*;
use std::collections::BTreeMap;

fn row(name: &str) -> Row {
    vec![
        Cell::Str(name.into()),
        Cell::U64(100),
        Cell::Str("full".into()),
    ]
}

#[test]
fn failed_late_batch_preserves_the_prior_update_and_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Keys::new([1; 32], [2; 32]);
    let store = Store::open(dir.path(), keys.clone()).unwrap();
    let mut cycle = store.begin(1000).unwrap();
    let plain = vec![b'x'; 3 * 65536 + 1];
    let large = store.put_blob(&plain).unwrap();
    let small = store.put_blob(b"small").unwrap();
    let update = DeviceUpdate {
        device: "router".into(),
        vendor: "vyos".into(),
        collected_at: 1,
        sections: [("a", large), ("b", small)]
            .into_iter()
            .map(|(name, blob)| SectionEntry {
                name: name.into(),
                command: format!("show {name}"),
                class: Class::Observation,
                format: Format::Text,
                change_hash: Some(blob),
                blob: Some(blob),
                status: SectionStatus::Fresh,
                collected_at: Some(1),
            })
            .collect(),
        tables: BTreeMap::from([(
            "link_speeds".into(),
            vec![(large, vec![row("a")]), (small, vec![])],
        )]),
        management_address: None,
        ssh_host_key: None,
        other_names: vec![],
        ha: HaSetting::None,
    };
    let mut batches = [
        Some(vec![row("b"), row("c")]),
        Some(vec![row("d")]),
        None,
        Some(vec![row("e")]),
        None,
    ]
    .into_iter();
    cycle
        .add_with_bgp_batches(update.clone(), None, || Ok(batches.next().unwrap()))
        .unwrap();
    assert!(batches.next().is_none());
    let mut invalid = [Some(vec![row("f")]), Some(vec![vec![Cell::Bool(false)]])].into_iter();
    let error = cycle
        .add_with_bgp_batches(update, None, || Ok(invalid.next().unwrap()))
        .unwrap_err();
    assert!(
        matches!(error,StoreError::Invalid(ref cause) if cause=="row 0 of link_speeds has 1 cells, the table has 3 columns"),
        "{error}"
    );
    assert!(invalid.next().is_none());
    assert_eq!(store.head().unwrap(), None);
    cycle.prepare().unwrap().unwrap().publish().unwrap();
    drop(store);
    let reopened = Store::open(dir.path(), keys).unwrap();
    assert_eq!(reopened.read_blob(&large).unwrap(), plain);
    let snapshot = reopened.latest().unwrap().unwrap();
    let rows = reopened.read_table(&snapshot, &LINK_SPEEDS).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "router");
    assert_eq!(rows[0].1.num_rows(), 5);
    let names = rows[0]
        .1
        .column_by_name("interface")
        .unwrap()
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(
        names.iter().collect::<Vec<_>>(),
        ["a", "b", "c", "d", "e"].map(Some)
    );
    let index = rows[0]
        .1
        .column_by_name("index")
        .unwrap()
        .as_any()
        .downcast_ref::<UInt64Array>()
        .unwrap();
    assert_eq!(index.values().as_ref(), [0, 1, 2, 3, 0]);
}
