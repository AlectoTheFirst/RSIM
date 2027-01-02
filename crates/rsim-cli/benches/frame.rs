//! The lookups of the collected tables on generated frames: a table `mac`
//! and a table `arp` of `RSIM_FRAME_DEVICES` devices (default 1,000) with
//! `RSIM_FRAME_ROWS` rows for each device (default 1,000).
//!
//! The benchmark prints the build time of each frame, the time of the first
//! selection that builds an index, and the median time of a selection after
//! it: a page of the rows of one device, the rows of one MAC address, the
//! addresses inside a /24, the rows of one port with no index, and the
//! export of all rows as CSV and as Parquet. For the table `mac`, it also
//! prints the time of the frame of each device and of the table frame from
//! the device frames.

use std::io::Write;
use std::time::{Duration, Instant};

use rsim_cli::frame::{self, Cell, Frame, FrameBuilder};
use rsim_contract::table::{self, Selection};

fn env(k: &str, default: usize) -> usize {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn out(line: String) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{line}");
    let _ = o.flush();
}

/// The median time of `n` runs.
fn median(n: usize, mut f: impl FnMut()) -> Duration {
    let mut v: Vec<Duration> = (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect();
    v.sort();
    v[n / 2]
}

fn ms(d: Duration) -> String {
    format!("{:.3} ms", d.as_secs_f64() * 1000.0)
}

/// The time of the first selection, which builds the index, and the median
/// time of 21 selections after it.
fn lookup(
    what: &str,
    def: &'static table::TableDef,
    f: &Frame,
    sel: &Selection,
    expected: usize,
) -> frame::Page {
    let t = Instant::now();
    let p = frame::show(def, f, sel).unwrap();
    let first = t.elapsed();
    assert_eq!(p.total, expected, "{what}");
    assert_eq!(p.rows.len(), expected.min(100), "{what}");
    let later = median(21, || {
        frame::show(def, f, sel).unwrap();
    });
    let again = frame::show(def, f, sel).unwrap();
    assert_eq!(again.total, p.total, "{what}");
    assert_eq!(again.rows, p.rows, "{what}");
    assert_eq!(again.next, p.next, "{what}");
    out(format!(
        "{} {what}: {} rows, first {}, then {}",
        def.name,
        p.total,
        ms(first),
        ms(later)
    ));
    p
}

/// The cells of a row of the table `def`: the named cells, and null in each
/// other column.
fn row<'a>(def: &table::TableDef, named: &[(&str, Cell<'a>)]) -> Vec<Cell<'a>> {
    def.columns
        .iter()
        .map(|c| {
            named
                .iter()
                .find(|(n, _)| *n == c.name)
                .map_or(Cell::Null, |(_, v)| *v)
        })
        .collect()
}

/// The MAC address of the row `r` of the device `d`.
fn mac_of(r: usize, d: usize) -> String {
    format!(
        "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
        (r >> 8) & 0xff,
        r & 0xff,
        (d >> 8) & 0xff,
        d & 0xff
    )
}

fn filter(column: &str, value: &str) -> Selection {
    Selection {
        filters: [(column.to_string(), vec![value.to_string()])].into(),
        limit: Some(100),
        ..Selection::default()
    }
}

fn verify_mac(
    def: &'static table::TableDef,
    f: &Frame,
    joined: &Frame,
    devices: usize,
    per: usize,
) {
    use arrow_array::{Array, cast::AsArray, types::UInt64Type};
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    let selection = Selection::default();
    let export = frame::export(def, f, &selection).unwrap();
    let csv = frame::csv(f, &export);
    let joined_export = frame::export(def, joined, &selection).unwrap();
    assert!(
        csv == frame::csv(joined, &joined_export),
        "per-device frames differ from a single frame"
    );
    let mut records = std::str::from_utf8(&csv).unwrap().lines();
    assert_eq!(
        records.next().unwrap(),
        def.columns
            .iter()
            .map(|c| c.name)
            .collect::<Vec<_>>()
            .join(",")
    );
    let parquet = frame::parquet(f, &export).unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new(bytes::Bytes::from(parquet))
        .unwrap()
        .build()
        .unwrap();
    // Device, VLAN, MAC and port form the primary key. Neither the order
    // of insertion nor either serialization defines the expected order.
    let mut offsets = (0..per).collect::<Vec<_>>();
    offsets.sort_by_cached_key(|&r| (r % 20, r % 65536, format!("eth{}", r % 48)));
    let mut device_order = (0..devices).collect::<Vec<_>>();
    device_order.sort_by_cached_key(|d| format!("sw{d:05}"));
    let mut expected = device_order
        .iter()
        .flat_map(|&d| offsets.iter().map(move |&r| (d, r)));
    for batch in reader {
        let b = batch.unwrap();
        for i in 0..b.num_rows() {
            let (d, r) = expected.next().expect("surplus MAC");
            let device = format!("sw{d:05}");
            let port = format!("eth{}", r % 48);
            let vlan = 10 + r % 20;
            let mac = mac_of(r, d);
            // The first five fixture cells are scalars without quoting.
            let line = records.next().expect("missing CSV row");
            let cells = line.split(',').take(5).collect::<Vec<_>>();
            assert_eq!(
                cells,
                [device.as_str(), &vlan.to_string(), &mac, &port, "dynamic"]
            );
            for (col, target) in [(0, device.as_str()), (2, &mac), (3, &port), (4, "dynamic")] {
                assert!(!b.column(col).is_null(i));
                assert_eq!(b.column(col).as_string::<i32>().value(i), target);
            }
            assert!(!b.column(1).is_null(i));
            assert_eq!(
                b.column(1).as_primitive::<UInt64Type>().value(i),
                vlan as u64
            );
            assert!(b.column(5).is_null(i));
        }
    }
    assert!(records.next().is_none() && expected.next().is_none());
    let device = format!("sw{:05}", devices / 2);
    let page = frame::show(def, joined, &filter("device", &device)).unwrap();
    assert_eq!(page.total, per);
    assert_eq!(page.rows.len(), per.min(100));
    for (row, r) in page.rows.iter().zip(offsets) {
        assert_eq!(row[0], device);
        assert_eq!(row[2], mac_of(r, devices / 2));
    }
    if devices > 3 && per > 7 && devices <= 65536 && per <= 65536 {
        let selected = frame::show(def, joined, &filter("mac", "02:00:00:07:00:03")).unwrap();
        assert_eq!((selected.total, selected.rows.len()), (1, 1));
        assert_eq!(
            serde_json::json!(&selected.rows[0][..5]),
            serde_json::json!(["sw00003", 17, "02:00:00:07:00:03", "eth7", "dynamic"])
        );
    }
}

fn main() {
    let devices = env("RSIM_FRAME_DEVICES", 1000);
    let per = env("RSIM_FRAME_ROWS", 1000);
    out(format!(
        "{devices} devices, {per} rows for each device, {} rows",
        devices * per
    ));

    let mac = table::table("mac").unwrap();
    let t = Instant::now();
    let mut b = FrameBuilder::new(mac);
    let span: [String; 1] = ["sw/mac_table@b#row".to_string()];
    for d in 0..devices {
        let device = format!("sw{d:05}");
        for r in 0..per {
            let m = mac_of(r, d);
            let port = format!("eth{}", r % 48);
            b.push(&row(
                mac,
                &[
                    ("device", Cell::Text(&device)),
                    ("vlan", Cell::Integer(10 + (r % 20) as u64)),
                    ("mac", Cell::Text(&m)),
                    ("port", Cell::Text(&port)),
                    ("kind", Cell::Text("dynamic")),
                    ("provenance", Cell::List(&span)),
                ],
            ));
        }
    }
    let f = b.finish(&rsim_cli::tables::key_text);
    out(format!("mac build: {}", ms(t.elapsed())));
    // The frame of each device, and the table frame from the device frames,
    // as a twin of a new snapshot makes it when 1 device changed.
    let t = Instant::now();
    let parts: Vec<Frame> = (0..devices)
        .map(|d| {
            let device = format!("sw{d:05}");
            let mut b = FrameBuilder::new(mac);
            for r in 0..per {
                let m = mac_of(r, d);
                let port = format!("eth{}", r % 48);
                b.push(&row(
                    mac,
                    &[
                        ("device", Cell::Text(&device)),
                        ("vlan", Cell::Integer(10 + (r % 20) as u64)),
                        ("mac", Cell::Text(&m)),
                        ("port", Cell::Text(&port)),
                        ("kind", Cell::Text("dynamic")),
                        ("provenance", Cell::List(&span)),
                    ],
                ));
            }
            b.finish(&rsim_cli::tables::key_text)
        })
        .collect();
    let each = t.elapsed();
    out(format!(
        "mac device frames: {} for {devices} devices, {} for 1 device",
        ms(each),
        ms(each / devices as u32)
    ));
    let refs: Vec<&Frame> = parts.iter().collect();
    let t = Instant::now();
    let joined = frame::concat(mac, &refs);
    out(format!(
        "mac table frame from the device frames: {} rows, {}",
        joined.len(),
        ms(t.elapsed())
    ));
    verify_mac(mac, &f, &joined, devices, per);
    drop(parts);
    let one = format!("sw{:05}", devices / 2);
    for (label, select, total) in [
        ("one device", filter("device", &one), per),
        (
            "one MAC address",
            filter("mac", "02:00:00:07:00:03"),
            (3..devices).step_by(65536).count() * (7..per).step_by(65536).count(),
        ),
        (
            "one port, no index",
            filter("port", "eth7"),
            devices * (7..per).step_by(48).count(),
        ),
    ] {
        let expected = frame::show(mac, &joined, &select).unwrap();
        let actual = lookup(label, mac, &f, &select, total);
        assert_eq!(actual.total, expected.total, "{label}");
        assert_eq!(actual.rows, expected.rows, "{label}");
        assert_eq!(actual.next, expected.next, "{label}");
    }
    drop(joined);
    let all = Selection::default();
    let t = Instant::now();
    let e = frame::export(mac, &f, &all).unwrap();
    let csv = frame::csv(&f, &e);
    out(format!(
        "mac export CSV: {} bytes, {}",
        csv.len(),
        ms(t.elapsed())
    ));
    let t = Instant::now();
    let e = frame::export(mac, &f, &all).unwrap();
    let pq = frame::parquet(&f, &e).unwrap();
    out(format!(
        "mac export Parquet: {} bytes, {}",
        pq.len(),
        ms(t.elapsed())
    ));
    drop(f);

    let arp = table::table("arp").unwrap();
    let t = Instant::now();
    let mut b = FrameBuilder::new(arp);
    for d in 0..devices {
        let device = format!("r{d:05}");
        for r in 0..per {
            let ip = format!("10.{}.{}.{}", d % 256, r / 250 + (d / 256) * 8, r % 250);
            let m = format!(
                "02:01:{:02x}:{:02x}:{:02x}:{:02x}",
                (r >> 8) & 0xff,
                r & 0xff,
                (d >> 8) & 0xff,
                d & 0xff
            );
            b.push(&row(
                arp,
                &[
                    ("device", Cell::Text(&device)),
                    ("interface", Cell::Text("eth0")),
                    ("ip", Cell::Text(&ip)),
                    ("mac", Cell::Text(&m)),
                    ("state", Cell::Text("reachable")),
                    ("provenance", Cell::List(&span)),
                ],
            ));
        }
    }
    let f = b.finish(&rsim_cli::tables::key_text);
    out(format!("arp build: {}", ms(t.elapsed())));
    let inside = Selection {
        typed: [("ip.in_prefix".to_string(), "10.7.1.0/24".to_string())].into(),
        limit: Some(100),
        ..Selection::default()
    };
    let in_prefix = if devices > 7 {
        per.saturating_sub(250).min(250)
    } else {
        0
    };
    let page = lookup("addresses inside a /24", arp, &f, &inside, in_prefix);
    for row in page.rows {
        assert_eq!(row[0], "r00007");
        assert!(
            row.iter()
                .any(|v| v.as_str().is_some_and(|s| s.starts_with("10.7.1.")))
        );
    }
    lookup(
        "one device",
        arp,
        &f,
        &filter("device", "r00007"),
        if devices > 7 { per } else { 0 },
    );
}
