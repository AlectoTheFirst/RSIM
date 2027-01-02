//! The Equinix source on a fake API: the order and the bodies of the reads,
//! the paging, the dependent reads, the Network Edge sections, the failed
//! reads, the secrets and the change hashes of 2 cycles.

use std::sync::Arc;
use std::time::Duration;

use rsim_collect::equinix::{
    Account, DEVICE_PROPERTIES, EDGE_DEVICES, EDGE_LINKS, EdgeBinding, EquinixSource,
    PORT_PROPERTIES, PORTS, PortBinding, SEARCH, edge_interfaces, search_body,
};
use rsim_collect::fake::FakeTransport;
use rsim_collect::redact::REDACTED;
use rsim_collect::*;
use rsim_store::Store;
use serde_json::{Value, json};

use crate::keys;

/// 2026-11-23 08:00:00 UTC.
const T0: u64 = 1_795_420_800_000;
const ID: &str = "equinix-lab";
const INTERVAL: Duration = Duration::from_secs(900);

fn device() -> Device {
    Device {
        id: ID.into(),
        vendor: Vendor::Equinix,
        address: "https://api.equinix.com".into(),
        credential: ID.into(),
        site: None,
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: INTERVAL,
    }
}

fn get(path: &str, offset: usize, limit: u32) -> String {
    format!("{path}?offset={offset}&limit={limit}")
}

fn search(properties: [&str; 2], values: &[&str], offset: usize, limit: u32) -> String {
    let values: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    format!(
        "POST {SEARCH} {}",
        search_body(properties, &values, offset, limit)
    )
}

fn port(uuid: &str) -> Value {
    json!({
        "uuid": uuid,
        "name": format!("lab-{uuid}"),
        "state": "ACTIVE",
        "encapsulation": {"type": "DOT1Q", "tagProtocolId": "0x8100"},
        "changeLog": {"createdDateTime": "2026-01-01T00:00:00Z"},
    })
}

fn connection(uuid: &str, a: &str, z: &str, changed: &str) -> Value {
    let end = |p: &str| {
        json!({"accessPoint": {
            "type": "COLO",
            "port": {"uuid": p},
            "linkProtocol": {"type": "DOT1Q", "vlanTag": 100},
            "authenticationKey": "fake-service-key",
        }})
    };
    json!({
        "uuid": uuid,
        "type": "EVPL_VC",
        "state": "ACTIVE",
        "aSide": end(a),
        "zSide": end(z),
        "changeLog": {"updatedDateTime": changed},
    })
}

fn page(items: Value, total: usize) -> Vec<u8> {
    json!({"data": items, "pagination": {"total": total, "offset": 0}})
        .to_string()
        .into_bytes()
}

fn ok(t: &FakeTransport, command: &str, body: Vec<u8>) {
    t.reply(ID, command, Ok(body));
}

fn source(t: &Arc<FakeTransport>, account: Account) -> EquinixSource {
    EquinixSource::new(t.clone()).with_account(ID, account)
}

async fn fetch(src: &EquinixSource) -> Vec<RawSection> {
    src.fetch(&device(), Timeouts::from(Duration::from_secs(300)))
        .await
}

fn by_name<'a>(sections: &'a [RawSection], name: &str) -> &'a Result<Vec<u8>, TransportError> {
    &sections
        .iter()
        .find(|s| s.spec.name == name)
        .unwrap()
        .result
}

fn json_of(r: &Result<Vec<u8>, TransportError>) -> Value {
    serde_json::from_slice(r.as_ref().unwrap()).unwrap()
}

fn commands(t: &FakeTransport) -> Vec<String> {
    t.log().into_iter().map(|(_, c)| c).collect()
}

/// The ports p1, p2 and p3 on 2 pages of 2 with a total, and one connection
/// page as a list.
fn account_api(t: &FakeTransport, changed: &str) {
    ok(
        t,
        &get(PORTS, 0, 2),
        page(json!([port("p3"), port("p1")]), 3),
    );
    ok(t, &get(PORTS, 2, 2), page(json!([port("p2")]), 3));
    ok(
        t,
        &search(PORT_PROPERTIES, &["p1", "p2", "p3"], 0, 2),
        json!([connection("c2", "p1", "p2", changed)])
            .to_string()
            .into_bytes(),
    );
}

fn small_pages() -> Account {
    Account {
        network_edge: false,
        page_size: 2,
        ..Account::default()
    }
}

#[tokio::test]
async fn the_ports_and_their_connections_read_in_order_with_all_pages() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    account_api(&t, "2026-01-01T00:00:00Z");
    let out = fetch(&source(&t, small_pages())).await;
    let names: Vec<&str> = out.iter().map(|s| s.spec.name).collect();
    assert_eq!(names, ["ports", "connections", "bindings"]);
    assert_eq!(
        commands(&t),
        [
            get(PORTS, 0, 2),
            get(PORTS, 2, 2),
            search(PORT_PROPERTIES, &["p1", "p2", "p3"], 0, 2)
        ]
    );
    let ports = json_of(by_name(&out, "ports"));
    let uuids: Vec<&str> = ports
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["uuid"].as_str().unwrap())
        .collect();
    assert_eq!(uuids, ["p1", "p2", "p3"]);
    let c = json_of(by_name(&out, "connections"));
    assert_eq!(c[0]["aSide"]["accessPoint"]["authenticationKey"], REDACTED);
    assert_eq!(c[0]["aSide"]["accessPoint"]["linkProtocol"]["vlanTag"], 100);
}

#[tokio::test]
async fn a_page_with_no_total_ends_the_read_when_it_is_short_or_empty() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(
        &t,
        &get(PORTS, 0, 2),
        json!([port("p1"), port("p2")]).to_string().into_bytes(),
    );
    ok(&t, &get(PORTS, 2, 2), b"[]".to_vec());
    ok(
        &t,
        &search(PORT_PROPERTIES, &["p1", "p2"], 0, 2),
        page(json!([]), 0),
    );
    let out = fetch(&source(&t, small_pages())).await;
    assert_eq!(json_of(by_name(&out, "ports")).as_array().unwrap().len(), 2);
    assert_eq!(json_of(by_name(&out, "connections")), json!([]));
    assert_eq!(t.calls(), 3);
}

#[tokio::test]
async fn a_null_element_of_a_page_fails_the_section() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(&t, &get(PORTS, 0, 2), page(json!([port("p1"), null]), 3));
    let out = fetch(&source(&t, small_pages())).await;
    assert_eq!(
        by_name(&out, "ports"),
        &Err(TransportError::Command(format!(
            "{PORTS}: item 2 of a page is not an object"
        )))
    );
    assert!(
        !commands(&t).contains(&get(PORTS, 2, 2)),
        "{:?}",
        commands(&t)
    );
}

#[tokio::test]
async fn an_empty_page_before_the_total_fails_the_section() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(
        &t,
        &get(PORTS, 0, 2),
        page(json!([port("p1"), port("p2")]), 5),
    );
    ok(&t, &get(PORTS, 2, 2), page(json!([]), 5));
    let out = fetch(&source(&t, small_pages())).await;
    assert_eq!(
        by_name(&out, "ports"),
        &Err(TransportError::Command(format!(
            "{PORTS}: paging stopped at 2 of 5 items"
        )))
    );
    assert_eq!(
        by_name(&out, "connections"),
        &Err(TransportError::Command(
            "not sent: the read of ports failed".into()
        ))
    );
    assert_eq!(t.calls(), 2);
}

#[tokio::test]
async fn an_account_with_no_port_sends_no_search() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
    let out = fetch(&source(&t, Account::default())).await;
    assert_eq!(json_of(by_name(&out, "ports")), json!([]));
    assert_eq!(json_of(by_name(&out, "connections")), json!([]));
    assert_eq!(commands(&t), [get(PORTS, 0, 100)]);
}

#[tokio::test]
async fn a_status_fails_its_section_with_its_reason() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(&t, &get(PORTS, 0, 100), page(json!([port("p1")]), 1));
    t.reply_status(
        ID,
        &search(PORT_PROPERTIES, &["p1"], 0, 100),
        400,
        "{\"errorCode\":\"EQ-3040016\"}",
    );
    let out = fetch(&source(&t, Account::default())).await;
    let Err(TransportError::Command(e)) = by_name(&out, "connections") else {
        panic!("a 400 of the search fails the section");
    };
    assert!(
        e.starts_with(&format!("HTTP 400 for {SEARCH}")) && e.contains("EQ-3040016"),
        "{e}"
    );

    for (status, want) in [(403, "not authorized"), (429, "rate")] {
        let t = Arc::new(FakeTransport::new(Duration::ZERO));
        t.reply_status(ID, &get(PORTS, 0, 100), status, "{\"error\":\"rate\"}");
        let out = fetch(&source(&t, Account::default())).await;
        let Err(TransportError::Command(e)) = by_name(&out, "ports") else {
            panic!("HTTP {status} fails the section");
        };
        assert!(e.contains(want), "{e}");
    }
}

#[tokio::test]
async fn a_login_that_fails_fails_each_section_and_sends_nothing_more() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let login =
        TransportError::Connect("the token request of the client lab-id gave HTTP 401".into());
    t.reply(ID, &get(PORTS, 0, 100), Err(login.clone()));
    let account = Account {
        network_edge: true,
        page_size: 100,
        ..Account::default()
    };
    let out = fetch(&source(&t, account)).await;
    assert_eq!(
        out.iter().map(|s| s.spec.name).collect::<Vec<_>>(),
        [
            "ports",
            "connections",
            "bindings",
            "edge_devices",
            "edge_links",
            "edge_connections"
        ]
    );
    assert!(
        out.iter()
            .filter(|s| s.spec.name != "bindings")
            .all(|s| s.result == Err(login.clone()))
    );
    assert_eq!(json_of(by_name(&out, "bindings")), json!([]));
    assert_eq!(t.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn failed_login_cycle() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let command = get(PORTS, 0, 100);
    let clock = Arc::new(TokioClock::new(T0));
    t.reply(
        ID,
        &command,
        Err(TransportError::Connect("HTTP 401".into())),
    );
    let mut c = Collector::new(
        Store::open(dir.path(), keys::keys()).unwrap(),
        Box::new(vec![device()]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        clock.clone(),
    )
    .unwrap()
    .with_source(Arc::new(source(&t, Account::default())));
    for delay in [60_000, 120_000] {
        let now = clock.now_ms();
        let report = c.run_cycle().await.unwrap();
        assert_eq!(report.failed, [ID]);
        assert!(report.collected.is_empty());
        assert_eq!(c.scheduler().due_at(&device()), now + delay);
        tokio::time::advance(Duration::from_millis(delay)).await;
    }
    ok(&t, &command, page(json!([]), 0));
    let now = clock.now_ms();
    let report = c.run_cycle().await.unwrap();
    assert_eq!(report.collected, [ID]);
    assert!(report.failed.is_empty());
    assert_eq!(c.scheduler().due_at(&device()), now + 900_000);
}

fn edge_device(uuid: &str) -> Value {
    json!({
        "uuid": uuid,
        "name": "ne-1",
        "deviceTypeCode": "C8000V",
        "vendorConfig": {"adminPassword": "fake-admin"},
        "interfaces": [{"id": 3, "name": "GigabitEthernet3", "macAddress": "00:00:5e:00:53:01"}],
    })
}

#[tokio::test]
async fn network_edge_reads_the_devices_the_links_and_their_connections() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
    ok(
        &t,
        &get(EDGE_DEVICES, 0, 100),
        page(json!([edge_device("d1")]), 1),
    );
    ok(
        &t,
        &get(EDGE_LINKS, 0, 100),
        page(
            json!([{"uuid": "l1", "groupName": "lg", "linkDevices": []}]),
            1,
        ),
    );
    ok(
        &t,
        &search(DEVICE_PROPERTIES, &["d1"], 0, 100),
        page(json!([]), 0),
    );
    let account = Account {
        network_edge: true,
        page_size: 100,
        ..Account::default()
    };
    let src = source(&t, account);
    assert_eq!(src.sections(&device()).len(), 6);
    let out = fetch(&src).await;
    assert!(out.iter().all(|s| s.result.is_ok()), "{out:?}");
    let devices = json_of(by_name(&out, "edge_devices"));
    assert_eq!(devices[0]["vendorConfig"], REDACTED);
    assert_eq!(
        devices[0]["interfaces"][0]["macAddress"],
        "00:00:5e:00:53:01"
    );
    assert_eq!(
        commands(&t),
        [
            get(PORTS, 0, 100),
            get(EDGE_DEVICES, 0, 100),
            get(EDGE_LINKS, 0, 100),
            search(DEVICE_PROPERTIES, &["d1"], 0, 100),
        ]
    );
}

fn provisioned(uuid: &str, interfaces: Value) -> Value {
    json!({"uuid": uuid, "name": uuid, "status": "PROVISIONED", "interfaces": interfaces})
}

#[tokio::test]
async fn an_edge_device_list_with_the_operational_status_reads_no_interfaces() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let devices = json!([provisioned(
        "d1",
        json!([
            {"id": 3, "name": "GigabitEthernet3", "status": "ASSIGNED", "operationalStatus": "UP"},
            {"id": 4, "name": "GigabitEthernet4", "status": "AVAILABLE"},
        ])
    )]);
    ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
    ok(&t, &get(EDGE_DEVICES, 0, 100), page(devices.clone(), 1));
    ok(&t, &get(EDGE_LINKS, 0, 100), page(json!([]), 0));
    ok(
        &t,
        &search(DEVICE_PROPERTIES, &["d1"], 0, 100),
        page(json!([]), 0),
    );
    let src = source(
        &t,
        Account {
            network_edge: true,
            page_size: 100,
            ..Account::default()
        },
    );
    let out = fetch(&src).await;
    assert!(out.iter().all(|s| s.result.is_ok()), "{out:?}");
    assert_eq!(json_of(by_name(&out, "edge_devices")), devices);
    assert_eq!(
        commands(&t),
        [
            get(PORTS, 0, 100),
            get(EDGE_DEVICES, 0, 100),
            get(EDGE_LINKS, 0, 100),
            search(DEVICE_PROPERTIES, &["d1"], 0, 100),
        ]
    );
}

#[tokio::test]
async fn an_assigned_interface_with_no_operational_status_is_read_from_its_device() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let devices = json!([
        provisioned(
            "d1",
            json!([
                {"id": 3, "name": "GigabitEthernet3", "status": "ASSIGNED"},
                {"id": 4, "name": "GigabitEthernet4", "status": "ASSIGNED", "operationalStatus": null},
                {"id": 5, "name": "GigabitEthernet5", "status": "ASSIGNED", "operationalStatus": "UP"},
            ])
        ),
        provisioned(
            "d2",
            json!([{"id": 1, "name": "eth1", "status": "ASSIGNED"}])
        ),
        json!({"uuid": "d3", "status": "PROVISIONING",
               "interfaces": [{"id": 1, "name": "eth1", "status": "ASSIGNED"}]}),
    ]);
    ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
    ok(&t, &get(EDGE_DEVICES, 0, 100), page(devices, 3));
    ok(&t, &get(EDGE_LINKS, 0, 100), page(json!([]), 0));
    ok(
        &t,
        &search(DEVICE_PROPERTIES, &["d1", "d2", "d3"], 0, 100),
        page(json!([]), 0),
    );
    ok(
        &t,
        &edge_interfaces("d1"),
        json!([
            {"id": 4, "operationStatus": "DOWN"},
            {"id": 3, "operationStatus": "UP"},
            {"id": 5, "operationStatus": "DOWN"},
        ])
        .to_string()
        .into_bytes(),
    );
    t.reply_status(ID, &edge_interfaces("d2"), 404, "{}");
    let src = source(
        &t,
        Account {
            network_edge: true,
            page_size: 100,
            ..Account::default()
        },
    );
    let out = fetch(&src).await;
    assert!(out.iter().all(|s| s.result.is_ok()), "{out:?}");
    let got = json_of(by_name(&out, "edge_devices"));
    let d1 = &got[0]["interfaces"];
    assert_eq!(d1[0]["operationStatus"], "UP");
    assert_eq!(d1[1]["operationStatus"], "DOWN");
    assert_eq!(d1[2].get("operationStatus"), None);
    assert_eq!(d1[2]["operationalStatus"], "UP");
    assert_eq!(got[1]["interfaces"][0].get("operationStatus"), None);
    assert_eq!(got[2]["interfaces"][0].get("operationStatus"), None);
    assert_eq!(
        commands(&t),
        [
            get(PORTS, 0, 100),
            get(EDGE_DEVICES, 0, 100),
            edge_interfaces("d1"),
            edge_interfaces("d2"),
            get(EDGE_LINKS, 0, 100),
            search(DEVICE_PROPERTIES, &["d1", "d2", "d3"], 0, 100),
        ]
    );
}

#[tokio::test]
async fn fallback_status_conflicts_are_local_and_order_independent() {
    use std::collections::BTreeMap;

    use rsim_ingest::{equinix, velocloud::Parsed};

    let mut rows = [
        json!({"id": 3, "operationStatus": "UP"}),
        json!({"id": "3", "operationStatus": "DOWN"}),
        json!({"id": 4, "operationStatus": "UP"}),
        json!({"id": "4", "operationStatus": "UP"}),
        json!({"id": 5, "operationStatus": "DOWN"}),
    ];
    let mut first = None;
    for _ in 0..2 {
        rows.reverse();
        let t = Arc::new(FakeTransport::new(Duration::ZERO));
        let interfaces = json!([
            {"id": 3, "name": "eth3", "status": "ASSIGNED"},
            {"id": 4, "name": "eth4", "status": "ASSIGNED"},
            {"id": 5, "name": "eth5", "status": "ASSIGNED", "operationalStatus": "UP"},
            {"id": 6, "name": "eth6", "status": "ASSIGNED"}
        ]);
        ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
        ok(
            &t,
            &get(EDGE_DEVICES, 0, 100),
            page(json!([provisioned("d1", interfaces)]), 1),
        );
        ok(
            &t,
            &edge_interfaces("d1"),
            serde_json::to_vec(&rows).unwrap(),
        );
        ok(&t, &get(EDGE_LINKS, 0, 100), page(json!([]), 0));
        ok(
            &t,
            &search(DEVICE_PROPERTIES, &["d1"], 0, 100),
            page(json!([]), 0),
        );
        let src = source(
            &t,
            Account {
                network_edge: true,
                page_size: 100,
                ..Account::default()
            },
        );
        let out = fetch(&src).await;
        let data = by_name(&out, "edge_devices").as_ref().unwrap();
        assert_eq!(
            first.get_or_insert_with(|| data.clone()).as_slice(),
            data.as_slice()
        );
        let parsed = Parsed::new(&BTreeMap::from([(
            "edge_devices".into(),
            (data.clone(), "edge_devices".into()),
        )]));
        assert!(equinix::coverage::classify(&parsed).unhandled.is_empty());
        let account = equinix::read(ID, &parsed);
        let interfaces = &account.edge_devices[0].interfaces;
        assert_eq!(interfaces[0].operation_status, None);
        let evidence = interfaces[0].fallback_conflict.as_ref().unwrap();
        assert!(evidence.contains("DOWN") && evidence.contains("UP"));
        let d = &account.edge_devices[0];
        let reason = equinix::edge::not_up(d, &interfaces[0]).unwrap();
        assert!(reason.contains("DOWN") && reason.contains("UP"));
        assert_eq!(equinix::edge::not_up(d, &interfaces[1]), None);
        assert_eq!(interfaces[1].operation_status.as_deref(), Some("UP"));
        assert_eq!(interfaces[2].operation_status.as_deref(), Some("UP"));
        assert_eq!(interfaces[3].operation_status, None);
        assert_eq!(interfaces[3].fallback_conflict, None);
    }
}

#[tokio::test]
async fn an_interface_read_with_an_item_with_no_id_fails_the_edge_devices() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let devices = json!([provisioned(
        "d1",
        json!([{"id": 3, "name": "GigabitEthernet3", "status": "ASSIGNED"}])
    )]);
    ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
    ok(&t, &get(EDGE_DEVICES, 0, 100), page(devices, 1));
    ok(&t, &get(EDGE_LINKS, 0, 100), page(json!([]), 0));
    ok(
        &t,
        &search(DEVICE_PROPERTIES, &["d1"], 0, 100),
        page(json!([]), 0),
    );
    ok(
        &t,
        &edge_interfaces("d1"),
        json!([{"interfaceId": 3, "name": "GigabitEthernet3", "operationStatus": "UP"}])
            .to_string()
            .into_bytes(),
    );
    let src = source(
        &t,
        Account {
            network_edge: true,
            page_size: 100,
            ..Account::default()
        },
    );
    let out = fetch(&src).await;
    let Err(TransportError::Command(e)) = by_name(&out, "edge_devices") else {
        panic!("the edge devices are read: {out:?}");
    };
    assert_eq!(
        e,
        &format!("{}: interface 1 has no id", edge_interfaces("d1"))
    );
    for sibling in ["ports", "edge_links"] {
        assert_eq!(json_of(by_name(&out, sibling)), json!([]), "{sibling}");
    }
}

#[tokio::test]
async fn an_account_with_no_network_edge_has_the_edge_sections_absent() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
    t.reply_status(ID, &get(EDGE_DEVICES, 0, 100), 404, "{}");
    t.reply_status(ID, &get(EDGE_LINKS, 0, 100), 404, "{}");
    let account = Account {
        network_edge: true,
        page_size: 100,
        ..Account::default()
    };
    let out = fetch(&source(&t, account)).await;
    for name in ["edge_devices", "edge_links", "edge_connections"] {
        let s = out.iter().find(|s| s.spec.name == name).unwrap();
        assert!(s.absent(), "{name}: {:?}", s.result);
    }
    assert!(
        !out.iter()
            .any(|s| s.spec.name == "connections" && s.result.is_err())
    );
    assert_eq!(t.calls(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_malformed_link_member_changes_the_snapshot() {
    let minute = Duration::from_secs(60);
    let dev = Device {
        interval: minute,
        ..device()
    };
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys::keys()).unwrap();
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
    ok(&t, &get(EDGE_DEVICES, 0, 100), page(json!([]), 0));
    let account = Account {
        network_edge: true,
        page_size: 100,
        ..Account::default()
    };
    let mut c = Collector::new(
        store,
        Box::new(vec![dev]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(source(&t, account)));

    for (third, changed) in [
        (None, true),
        (Some(Value::Null), true),
        (Some(Value::Null), false),
        (None, true),
        (Some(json!("unread")), true),
        (Some(json!("unread")), false),
        (None, true),
    ] {
        let mut members = vec![
            json!({"deviceUuid": "d1", "interfaceId": 2}),
            json!({"deviceUuid": "d2", "interfaceId": 6}),
        ];
        members.extend(third);
        let links = json!([{"uuid": "g", "status": "PROVISIONED", "linkDevices": members}]);
        ok(&t, &get(EDGE_LINKS, 0, 100), page(links.clone(), 1));
        let r = c.run_cycle().await.unwrap();
        assert!(r.failed.is_empty(), "{r:?}");
        assert_eq!(r.snapshot.is_some(), changed, "{links}");
        let snapshot = c.store().latest().unwrap().unwrap();
        let entry = snapshot.devices[ID].section("edge_links").unwrap();
        let bytes = c.store().read_blob(&entry.blob.unwrap()).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), links);
        tokio::time::advance(minute).await;
    }
}

/// The scheduler forces each collection of a device whose interval is
/// 900 s or more, so the test of the keep lists uses 60 s.
#[tokio::test(start_paused = true)]
async fn a_cycle_with_only_a_changed_time_writes_no_snapshot() {
    let minute = Duration::from_secs(60);
    let dev = Device {
        interval: minute,
        ..device()
    };
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TokioClock::new(T0));
    let store = Store::open(dir.path(), keys::keys()).unwrap();
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    account_api(&t, "2026-01-01T00:00:00Z");
    let mut c = Collector::new(
        store,
        Box::new(vec![dev]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        clock.clone(),
    )
    .unwrap()
    .with_source(Arc::new(source(&t, small_pages())));
    let r = c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty(), "{r:?}");
    assert!(r.snapshot.is_some());

    tokio::time::advance(minute).await;
    account_api(&t, "2026-06-01T00:00:00Z");
    let r = c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty(), "{r:?}");
    assert_eq!(r.snapshot, None);

    tokio::time::advance(minute).await;
    let mut ended = connection("c2", "p1", "p2", "2026-06-01T00:00:00Z");
    ended["state"] = json!("DEPROVISIONED");
    ok(
        &t,
        &search(PORT_PROPERTIES, &["p1", "p2", "p3"], 0, 2),
        json!([ended]).to_string().into_bytes(),
    );
    let r = c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some(), "{r:?}");
}

#[tokio::test]
async fn the_bindings_of_the_account_are_a_section_with_no_read() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    ok(&t, &get(PORTS, 0, 100), page(json!([]), 0));
    let binding = |p: &str, d: &str, q: &str| PortBinding {
        fabric_port: p.into(),
        device: d.into(),
        port: q.into(),
    };
    let account = Account {
        bindings: vec![
            binding("p2", "sw-b", "Ethernet1/49"),
            binding("p1", "sw-a", "Ethernet1/49"),
        ],
        edge_bindings: vec![
            EdgeBinding {
                edge_device: "XX-EDGE-RTR-01".into(),
                device: "rtr-ne".into(),
            },
            EdgeBinding {
                edge_device: "bbbbbbbb-0000-4000-8000-000000000001".into(),
                device: "fw-ne".into(),
            },
        ],
        ..Account::default()
    };
    let out = fetch(&source(&t, account)).await;
    assert_eq!(
        json_of(by_name(&out, "bindings")),
        json!([
            {"device": "sw-a", "fabric_port": "p1", "port": "Ethernet1/49"},
            {"device": "sw-b", "fabric_port": "p2", "port": "Ethernet1/49"},
            {"device": "rtr-ne", "edge_device": "XX-EDGE-RTR-01"},
            {"device": "fw-ne", "edge_device": "bbbbbbbb-0000-4000-8000-000000000001"},
        ])
    );
    assert_eq!(t.calls(), 1);
}

#[tokio::test]
async fn replay_network_edge_device_pages_and_interface_status() {
    use rsim_ingest::{equinix, velocloud::Parsed};
    use std::collections::{BTreeMap, BTreeSet};

    let sample = json!({
        "edge_device_pages": [{"data": [provisioned("d1", json!([
            {"id":1,"name":"eth0","type":"DATA","status":"ASSIGNED"},
            {"id":2,"name":"eth1","type":"DATA","status":"AVAILABLE"},
            {"id":8,"name":"eth7","type":"SSH","status":null}
        ]))]}],
        "interface_pages": {"d1": [{"id":"1","operationStatus":"UP"}]}
    });
    let (bytes, expected) = crate::replay::capture(
        "EDGE",
        sample.to_string().as_bytes(),
        json!([
            ["d1", "1", "eth0", "ASSIGNED", "UP"],
            ["d1", "2", "eth1", "AVAILABLE", null],
            ["d1", "8", "eth7", null, null]
        ]),
    );
    let raw: Value = serde_json::from_slice(&bytes).expect("Network Edge pages as JSON");
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let mut ids = BTreeSet::new();
    let mut offset = 0;
    for page in raw["edge_device_pages"].as_array().expect("device pages") {
        let items = page
            .get("data")
            .unwrap_or(page)
            .as_array()
            .expect("devices");
        ok(
            &t,
            &get(EDGE_DEVICES, offset, 100),
            page.to_string().into_bytes(),
        );
        offset += items.len();
        for device in items {
            let id = device["uuid"].as_str().expect("device uuid");
            ids.insert(id);
            let path = edge_interfaces(id);
            if let Some(reply) = raw["interface_pages"].get(id) {
                ok(&t, &path, reply.to_string().into_bytes());
            } else {
                t.reply_status(ID, &path, 404, "{}");
            }
        }
    }
    let ids: Vec<_> = ids.into_iter().collect();
    for path in [PORTS, EDGE_LINKS] {
        ok(&t, &get(path, 0, 100), page(json!([]), 0));
    }
    ok(
        &t,
        &search(DEVICE_PROPERTIES, &ids, 0, 100),
        page(json!([]), 0),
    );
    let out = fetch(&source(
        &t,
        Account {
            network_edge: true,
            page_size: 100,
            ..Account::default()
        },
    ))
    .await;
    let devices = by_name(&out, "edge_devices")
        .as_ref()
        .unwrap_or_else(|_| panic!("cannot read devices"));
    let sections = BTreeMap::from([(
        "edge_devices".into(),
        (devices.clone(), "edge_devices".into()),
    )]);
    let account = equinix::read(ID, &Parsed::new(&sections));
    let mut rows = Vec::new();
    for d in account.edge_devices {
        for i in d.interfaces {
            assert!(
                i.operation_conflict.is_none(),
                "conflicting operational states"
            );
            rows.push(json!([d.uuid, i.id, i.name, i.status, i.operation_status]));
        }
    }
    assert!(
        !rows.is_empty() && Value::Array(rows) == expected,
        "Network Edge rows differ"
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_connection_page_keeps_the_old_binding_until_recovery_or_no_ports() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let loaded = || account_api(&t, "2026-01-01T00:00:00Z");
    loaded();
    let mut run = crate::refresh::Refresh::new(device(), Arc::new(source(&t, small_pages())));
    run.cycle().await;
    let (binding, before) = run.current("connections");
    assert_eq!(
        before[0]["aSide"]["accessPoint"]["linkProtocol"]["vlanTag"],
        100
    );
    let search = search(PORT_PROPERTIES, &["p1", "p2", "p3"], 0, 2);
    t.clear_log();
    t.reply_status(ID, &search, 403, "read denied");
    run.cycle().await;
    assert!(commands(&t).contains(&search));
    run.retained(&binding);
    assert_eq!(run.current("ports").1.as_array().unwrap().len(), 3);
    loaded();
    run.cycle().await;
    let (restored, after) = run.current("connections");
    assert_eq!(before, after);
    assert!(restored.collected_at > binding.collected_at);
    t.clear_log();
    ok(&t, &get(PORTS, 0, 2), page(json!([]), 0));
    run.cycle().await;
    assert_eq!(commands(&t), [get(PORTS, 0, 2)]);
    assert_eq!(run.current("connections").1, json!([]));
    assert_eq!(run.current("ports").1, json!([]));
}
