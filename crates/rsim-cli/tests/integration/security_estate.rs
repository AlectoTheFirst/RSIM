use arrow_array::{Array, StringArray, UInt64Array};
use rsim_cli::{args, commands};
use rsim_test_support::security::{ANSWERS, MARKER, legacy_estate};
use serde_json::Value;

#[test]
fn each_history_prefix_has_exactly_the_requested_cycles() {
    for count in 0..=3 {
        let dir = tempfile::tempdir().unwrap();
        let store = legacy_estate(dir.path(), count);
        assert_eq!(store.head().unwrap(), (count as u64).checked_sub(1));
        assert_eq!(store.latest().unwrap().is_none(), count == 0);
    }
}

#[test]
fn each_cycle_preserves_the_rule_and_link_observation() {
    let dir = tempfile::tempdir().unwrap();
    let store = legacy_estate(dir.path(), 3);
    let controls: Value = serde_json::from_str(include_str!(
        "../../../../deploy/tests/security/fixtures/estate.json"
    ))
    .unwrap();
    assert_eq!(controls["answers"].as_array().unwrap().len(), ANSWERS.len());
    assert_eq!(controls["marker"], MARKER);
    assert_eq!(controls["draft_owner"], rsim_test_support::security::OWNER);
    for (cycle, expected) in ANSWERS.iter().enumerate() {
        let snapshot = store.snapshot(cycle as u64).unwrap();
        let control = &controls["answers"][cycle];
        assert_eq!(control["cycle"], snapshot.manifest.cycle);
        assert_eq!(control["time_ms"], snapshot.manifest.time);
        assert_eq!(control["line"], expected.source_line);
        assert_eq!(control["mtu"], expected.mtu);
        assert_eq!(control["verdict"], expected.verdict);
        let blob = snapshot.devices["r1"]
            .section("config")
            .unwrap()
            .blob
            .unwrap();
        let file = format!("r1/config@{:.12}", blob.to_string());
        let raw = String::from_utf8(store.read_blob(&blob).unwrap()).unwrap();
        assert!(raw.contains(MARKER));
        let rule = raw.lines().nth(expected.source_line as usize - 1).unwrap();
        let action = if cycle == 1 { "deny" } else { "permit" };
        assert_eq!(rule.trim(), format!("10 {action} ip any host 203.0.113.65"));
        let batches = store
            .read_table_of(&snapshot, &rsim_store::LINKS, |d| d == "r1")
            .unwrap();
        assert_eq!(batches.len(), 1);
        let batch = &batches[0].1;
        let interfaces = batch
            .column_by_name("interface")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let mtu = batch
            .column_by_name("mtu")
            .unwrap()
            .as_any()
            .downcast_ref::<UInt64Array>()
            .unwrap();
        let row = interfaces
            .iter()
            .position(|v| v == Some("Ethernet1/3"))
            .unwrap();
        assert!(!mtu.is_null(row));
        assert_eq!(mtu.value(row), expected.mtu);

        let twin =
            commands::load_store_at(dir.path().to_str().unwrap(), Some(cycle as u64), &[]).unwrap();
        for target in ["query", "neighbor"] {
            let mut input = controls["query"].clone();
            input["topology"] = "store".into();
            input["destination.ip"] = controls[target]["destination.ip"].clone();
            let destination = input["destination.ip"].as_str().unwrap();
            let verdict = if target == "query" {
                expected.verdict
            } else {
                controls[target]["verdict"].as_str().unwrap()
            };
            let query = args::query(input.as_object().unwrap(), &[]).unwrap();
            let answer = commands::path(&query, &twin).unwrap().answer;
            assert_eq!(answer.branches.len(), 1);
            let branch = &answer.branches[0];
            assert_eq!(
                branch.verdict.kind, verdict,
                "cycle {cycle}, {destination} {:?}",
                branch.verdict.reason
            );
            if target == "query" {
                assert!(
                    branch
                        .steps
                        .iter()
                        .flat_map(|step| &step.provenance)
                        .any(|span| span.file == file
                            && span.first_line == expected.source_line
                            && span.last_line == expected.source_line),
                    "cycle {cycle}"
                );
            }
        }
    }
    assert_eq!(store.head().unwrap(), Some(2));
}

#[test]
fn separate_installations_share_no_blob_names_for_the_same_capture() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let left = legacy_estate(a.path(), 1);
    let right = legacy_estate(b.path(), 1);
    let capture = |store: &rsim_store::Store| {
        store.snapshot(0).unwrap().devices["r1"]
            .section("config")
            .unwrap()
            .blob
            .unwrap()
    };
    let one = capture(&left);
    let two = capture(&right);
    assert_ne!(one, two);
    assert_eq!(
        left.read_blob(&one).unwrap(),
        right.read_blob(&two).unwrap()
    );
    assert!(left.read_blob(&two).is_err());
    assert!(right.read_blob(&one).is_err());
}

#[test]
fn deployment_controls_cover_all_cases_and_distinct_service_identities() {
    let controls: Value = serde_json::from_str(include_str!(
        "../../../../deploy/tests/security/fixtures/estate.json"
    ))
    .unwrap();
    let cases: Value = serde_json::from_str(include_str!(
        "../../../../deploy/tests/security/fixtures/expectations.json"
    ))
    .unwrap();
    assert_eq!(cases.as_object().unwrap().len(), 18);
    for id in 1..=18 {
        assert!(!cases[format!("E{id:02}")].as_object().unwrap().is_empty());
    }
    assert_eq!(
        controls["subjects"],
        serde_json::json!(rsim_test_support::security::SUBJECTS)
    );
    for (field, count) in [("installations", 2), ("services", 15)] {
        let names = controls[field].as_array().unwrap();
        assert_eq!(names.len(), count);
        let unique: std::collections::BTreeSet<_> =
            names.iter().map(|name| name.as_str().unwrap()).collect();
        assert_eq!(unique.len(), count);
        assert!(!unique.contains(""));
    }
    for count in 0..=3 {
        assert_eq!(
            controls["prefixes"][format!("estate-{count}")],
            serde_json::json!((0..count).collect::<Vec<_>>())
        );
    }
}
