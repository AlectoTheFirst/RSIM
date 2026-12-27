//! CI compares the same reader workload on both sides of the format change.

use std::path::Path;
use std::time::Instant;

use arrow_array::{BooleanArray, StringArray, UInt64Array};
use rsim_store::{ColType, Keys, ROUTES, Store, TABLES};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let data = Path::new(&args[1]);
    let keys = load_keys(data);
    let store = Store::open_read(data.join("store"), keys).unwrap();
    match args[2].as_str() {
        "read" => selective(&store),
        "digest" => digest(&store),
        _ => panic!("unknown probe"),
    }
}

fn selective(store: &Store) {
    let snapshot = store.latest().unwrap().unwrap();
    let start = Instant::now();
    let mut rows = 0;
    for _ in 0..100 {
        let selected = store
            .read_table_of(&snapshot, &ROUTES, |device| device == "ams-bl1")
            .unwrap();
        assert_eq!(selected.len(), 1);
        rows += std::hint::black_box(selected[0].1.num_rows());
    }
    let micros = start.elapsed().as_micros();
    assert!(rows > 0);
    println!("100 reads of ams-bl1 routes, {rows} rows in {micros} us");
}

// Include every cell, including nulls and source references. Only the digest
// leaves the process. The old and converted stores share a naming key.
fn digest(store: &Store) {
    let mut hash = blake3::Hasher::new();
    let head = store.head().unwrap().unwrap();
    assert_eq!(head, 2);
    for cycle in 0..=head {
        let snapshot = store.snapshot(cycle).unwrap();
        serde_json::to_writer(&mut hash, &(&snapshot.manifest, &snapshot.devices)).unwrap();
        for device in snapshot.devices.values() {
            for id in device.sections.iter().filter_map(|s| s.blob) {
                let bytes = store.read_blob(&id).unwrap();
                hash.update(blake3::hash(&bytes).as_bytes());
            }
        }
        for table in TABLES {
            for (device, batch) in store.read_table(&snapshot, table).unwrap() {
                serde_json::to_writer(&mut hash, &(table.name, device, batch.num_rows())).unwrap();
                for (column, array) in table.all_columns().zip(batch.columns()) {
                    macro_rules! values {
                        ($ty:ty) => {{
                            let values = array.as_any().downcast_ref::<$ty>().unwrap();
                            serde_json::to_writer(&mut hash, &values.iter().collect::<Vec<_>>())
                                .unwrap();
                        }};
                    }
                    match column.ty {
                        ColType::Str => values!(StringArray),
                        ColType::Bool => values!(BooleanArray),
                        ColType::U64 => values!(UInt64Array),
                    }
                }
            }
        }
    }
    println!("{}", hash.finalize().to_hex());
}
