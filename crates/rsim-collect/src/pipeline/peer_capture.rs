//! A real source, both staged handoffs and a cancelled publication followed
//! by a retry. The reference keeps its complete capture for comparison.

use super::*;
use crate::{CaptureBgp, DEFAULT_INTERVAL, TransportError, bgp, fake::FakeTransport, vyos};
use rsim_store::{Keys, ROUTES};
use serde_json::json;
use std::net::Ipv4Addr;

#[test]
fn staged_peer_capture_survives_cancellation_and_reopens_with_exact_rows() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Keys::new([1; 32], [2; 32]);
    let store = Arc::new(Store::open(dir.path(), keys.clone()).unwrap());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let device = Device {
        id: "router".into(),
        vendor: Vendor::Vyos,
        address: "203.0.113.1".into(),
        credential: "lab".into(),
        site: None,
        capture_bgp: CaptureBgp::All,
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    };
    let ssh = Arc::new(FakeTransport::default());
    ssh.reply_else(TransportError::Command("unsupported".into()));
    let source = vyos::VyosSource::new(ssh.clone());
    let mut summary = json!({"ipv4Unicast": {"peers": {}}});
    for i in 1..=16 {
        let address = Ipv4Addr::new(192, 0, 2, i);
        summary["ipv4Unicast"]["peers"][address.to_string()] = json!({});
        for direction in 0..3 {
            let command = vyos::bgp_route_command("default", address, direction);
            let result = if (i, direction) == (8, 1) {
                Err(TransportError::Timeout)
            } else {
                let size = if (i, direction) == (1, 0) {
                    1024 * 1024
                } else {
                    512
                };
                Ok(serde_json::to_vec(&"r".repeat(size - 2)).unwrap())
            };
            ssh.reply(&device.id, &command, result);
        }
    }
    let routes = (0..2049)
        .map(|i| json!({"protocol": "static", "selected": true, "metric": i}))
        .collect::<Vec<_>>();
    for spec in source.sections(&device) {
        let value = match spec.name {
            "config" => json!({}),
            bgp::SESSIONS => summary.clone(),
            "routes_ipv4" => json!({"198.51.100.0/24": routes}),
            _ => continue,
        };
        ssh.reply(
            &device.id,
            &spec.command,
            Ok(serde_json::to_vec(&value).unwrap()),
        );
    }
    let started = std::time::Instant::now();
    let sections = rt.block_on(source.fetch(&device, Duration::from_secs(20).into()));
    let capture = Capture {
        device,
        collected_at: 1,
        sections,
    };
    let expected = crate::classify::classify(&keys, &capture, None, false, &|_| None);
    let combined = expected
        .sections
        .iter()
        .find(|s| s.name == bgp::ROUTES)
        .unwrap()
        .blob
        .unwrap();
    let staged_bytes: usize = capture
        .sections
        .iter()
        .filter_map(|s| s.result.as_ref().ok())
        .map(Vec::len)
        .sum();
    let mut raw_read = 0;
    let (capture, mut file, credit) = {
        let raw = Budget::new(store.clone(), 4096);
        let pending = rt.block_on(raw.queue(capture)).unwrap();
        rt.block_on(async {
            assert!(
                tokio::time::timeout(Duration::from_millis(1), raw.ready())
                    .await
                    .is_err()
            );
        });
        pending.into_parts()
    };
    let classified = classify_owned(
        &keys,
        capture,
        None,
        false,
        &|_| Ok(None),
        &mut |_, bytes| store.put_blob(bytes).map(|_| ()),
        |resident| {
            assert!(resident.is_empty());
            let bytes = file.as_mut().unwrap().read(&store)?;
            raw_read += bytes.len();
            Ok(bytes)
        },
    )
    .unwrap();
    drop(credit);
    drop(file);
    assert_eq!(staged_bytes, raw_read);
    assert_eq!(expected.sections, classified.sections);
    assert_eq!(expected.tables, classified.tables);
    assert_eq!(expected.extract_errors, classified.extract_errors);
    let parts = &classified.tables[ROUTES.name];
    let rows = parts.iter().map(|(_, rows)| rows.len()).sum::<usize>();
    assert_eq!(rows, 2049);
    let blocks = parts
        .iter()
        .flat_map(|(_, rows)| rows.chunks(1024))
        .collect::<Vec<_>>();
    let row_bytes: usize = blocks
        .iter()
        .map(|b| serde_json::to_vec(b).unwrap().len())
        .sum();
    for publish in [false, true] {
        let staged = rt
            .block_on(Budget::new(store.clone(), 4096).queue(classified.clone()))
            .unwrap();
        assert!(
            staged
                .value
                .tables
                .values()
                .flatten()
                .all(|(_, rows)| rows.is_empty())
        );
        let (send, receive) = mpsc::channel(1);
        assert!(
            send.blocking_send((
                Ok(staged),
                Attempt {
                    forced: false,
                    completed_at: 2
                }
            ))
            .is_ok()
        );
        drop(send);
        let (approve, approval) = tokio::sync::oneshot::channel();
        if publish {
            approve.send(Ok(())).unwrap();
        } else {
            drop(approve);
        }
        let stored = store_stage(
            receive,
            BTreeMap::from([("router".into(), false)]),
            approval,
            &store,
            None,
            2,
            &BTreeSet::from(["router".into()]),
            BTreeMap::new(),
            None,
            false,
            None,
            None,
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        if publish {
            assert!(stored.unwrap().snapshot.is_some());
        } else {
            assert!(matches!(stored, Err(CollectError::Stage(_))));
            assert_eq!(store.head().unwrap(), None);
        }
    }
    let elapsed = started.elapsed();
    drop(store);
    let reopened = Store::open(dir.path(), keys).unwrap();
    let snapshot = reopened.latest().unwrap().unwrap();
    assert_eq!(snapshot.devices["router"].sections, expected.sections);
    assert_eq!(
        snapshot.devices["router"].tables[ROUTES.name].rows,
        rows as u64
    );
    let batches = reopened.read_table(&snapshot, &ROUTES).unwrap();
    assert_eq!(
        batches.iter().map(|(_, b)| b.num_rows()).sum::<usize>(),
        rows
    );
    use arrow_array::{Array, BooleanArray, StringArray, UInt64Array};
    let mut ordinal = 0u64;
    for (device, batch) in &batches {
        assert_eq!(device, "router");
        let text = |name: &str| {
            batch
                .column_by_name(name)
                .unwrap()
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap()
        };
        let numbers = |name: &str| {
            batch
                .column_by_name(name)
                .unwrap()
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap()
        };
        let selected = batch
            .column_by_name("selected")
            .unwrap()
            .as_any()
            .downcast_ref::<BooleanArray>()
            .unwrap();
        for row in 0..batch.num_rows() {
            for (field, expected) in [
                ("device", "router"),
                ("prefix", "198.51.100.0/24"),
                ("protocol", "static"),
            ] {
                assert!(text(field).is_valid(row));
                assert_eq!(text(field).value(row), expected, "{ordinal} {field}");
            }
            assert!(selected.is_valid(row) && selected.value(row), "{ordinal}");
            for field in ["index", "metric"] {
                assert!(numbers(field).is_valid(row));
                assert_eq!(numbers(field).value(row), ordinal, "{ordinal} {field}");
            }
            ordinal += 1;
        }
    }
    assert_eq!(ordinal, 2049);
    for (index, bytes) in expected.blobs {
        let hash = expected.sections[index].blob.unwrap();
        assert_eq!(reopened.read_blob(&hash).unwrap(), bytes);
    }
    eprintln!(
        "peers=16 combined={} staged={staged_bytes} reread={raw_read} rows={rows} blocks={} row_bytes_per_attempt={row_bytes} including_reference_cancel_and_retry={elapsed:?}",
        reopened.read_blob(&combined).unwrap().len(),
        blocks.len()
    );
}
