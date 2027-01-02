//! Independent route roster and Parquet checks for the leaf-spine fixture.
use serde_json::{Value, json};
pub const COLUMNS: [&str; 8] = [
    "device",
    "vrf",
    "prefix",
    "kind",
    "function",
    "next_hops",
    "provenance",
    "reason",
];

pub fn leaf(n: u8) -> Vec<Value> {
    let name = format!("leaf{n}");
    let mut rows = Vec::new();
    for tenant in [false, true] {
        for dest in 1..=4 {
            let rank = dest - u8::from(dest > n);
            let line = match (tenant, n == dest) {
                (true, true) => 11,
                (false, true) => 12,
                (true, false) => 11 + 2 * rank,
                (false, false) => 12 + 2 * rank,
            };
            let (kind, hops) = match (tenant, n == dest) {
                (true, true) => ("connected", json!(["eth9"])),
                (false, true) => ("local", json!([])),
                (true, false) => ("static", json!([format!("192.0.2.{dest}@nve1")])),
                (false, false) => (
                    "static",
                    json!([
                        format!("172.16.1.{}@eth1", n * 2),
                        format!("172.16.2.{}@eth2", n * 2)
                    ]),
                ),
            };
            let (vrf, prefix) = if tenant {
                ("tenant", format!("10.{dest}.0.0/24"))
            } else {
                ("default", format!("192.0.2.{dest}/32"))
            };
            rows.push(json!([
                name,
                vrf,
                prefix,
                kind,
                format!("{name}/route"),
                hops,
                [format!("{name}.conf:{line}-{line}")],
                null
            ]));
        }
    }
    rows
}

pub fn all() -> Vec<Value> {
    let mut rows: Vec<_> = (1..=4).flat_map(leaf).collect();
    // Only spine2 has the route to leaf4.
    for (spine, count) in [(1, 3), (2, 4)] {
        for dest in 1..=count {
            let name = format!("spine{spine}");
            let line = 9 + dest;
            rows.push(json!([
                name,
                "default",
                format!("192.0.2.{dest}/32"),
                "static",
                format!("{name}/route"),
                [format!("172.16.{spine}.{}@eth{dest}", dest * 2 + 1)],
                [format!("{name}.conf:{line}-{line}")],
                null
            ]));
        }
    }
    rows
}

pub fn check_parquet(bytes: Vec<u8>, columns: &[&str], expected: &[Value]) {
    use parquet::file::reader::{FileReader, SerializedFileReader};
    use parquet::record::Field;
    fn cell(field: &Field) -> Value {
        match field {
            Field::Null => Value::Null,
            Field::Str(s) => json!(s),
            Field::ListInternal(list) => Value::Array(list.elements().iter().map(cell).collect()),
            other => panic!("unexpected FIB field {other:?}"),
        }
    }
    let file = SerializedFileReader::new(bytes::Bytes::from(bytes)).unwrap();
    let meta = file.metadata().file_metadata();
    assert_eq!(meta.num_rows() as usize, expected.len());
    assert_eq!(
        meta.schema()
            .get_fields()
            .iter()
            .map(|f| f.name())
            .collect::<Vec<_>>(),
        columns
    );
    let mut rows = Vec::new();
    for record in file.get_row_iter(None).unwrap() {
        let record = record.unwrap();
        let values = record
            .get_column_iter()
            .map(|(_, value)| cell(value))
            .collect();
        rows.push(Value::Array(values));
    }
    assert_eq!(rows, expected);
}
