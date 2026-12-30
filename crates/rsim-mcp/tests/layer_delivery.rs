//! Size the successful JSON-RPC response, including the escaped copy of the tool result.
use rsim_cli::scenarios::Scenarios;
use rsim_mcp::{server::Server, tools::Tools};
use rsim_test_support::fixture_store;
use serde_json::{Value, json};

fn call(name: &str, args: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "jsonrpc":"2.0","id":"request \"one\"\\\n".repeat(8),"method":"tools/call",
        "params":{"name":name,"arguments":args,"_meta":{
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientCapabilities":{}
        }}
    }))
    .unwrap()
}

fn read(s: &mut Server, op: &str, args: Value) -> Value {
    let line = s.handle_line(&call(op, args)).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["result"]["isError"], false, "{line}");
    v["result"]["structuredContent"].clone()
}

fn start(t: &Tools, store: Scenarios, modern: bool) -> Server {
    let tools = t.clone().with_scenarios(store);
    let mut s = if modern {
        Server::without_handshake(tools)
    } else {
        let mut s = Server::new(tools);
        s.handle_line(br#"{"jsonrpc":"2.0","method":"initialize","id":0}"#)
            .unwrap();
        s
    };
    assert_eq!(
        read(&mut s, "create_scenario", json!({"scenario":"a"}))["revision"],
        "r1"
    );
    s
}

fn layer() -> Value {
    json!({"scenario":"a","title":"link \"one\" \\ backup",
        "edits":[{"kind":"state","text":"link-down r1:Ethernet1/1"}]})
}

#[test]
fn the_complete_envelope_must_fit_before_an_unkeyed_write() {
    let (root, _) = fixture_store::temporary();
    let data = root.path().join("triangle");
    fixture_store::write_triangle(&data);
    let t = Tools::with_store(data.display().to_string())
        .reload_store()
        .for_author("operator", true);
    for modern in [true, false] {
        for receipt in [false, true] {
            let mut args = layer();
            if receipt {
                args["receipt"] = json!(true);
            }
            let request = call("add_layer", args);
            let mut control = start(&t, Scenarios::memory(), modern);
            let expected = control.handle_line(&request).unwrap();
            let value: Value = serde_json::from_str(&expected).unwrap();
            assert_eq!(value["result"]["structuredContent"]["revision"], "r2");
            assert_eq!(value["result"]["resultType"].is_string(), modern);
            assert_eq!(
                value["result"]["structuredContent"]["kind"],
                if receipt { "layer_receipt" } else { "scenario" }
            );
            let inner = value["result"]["content"][0]["text"].as_str().unwrap();
            assert!(inner.len() < expected.len() - 1);
            for size in [expected.len() - 1, expected.len(), expected.len() + 1] {
                let path = root
                    .path()
                    .join(format!("layers-{modern}-{receipt}-{size}"));
                let open = || Scenarios::open(path.to_str().unwrap(), None).unwrap();
                let mut s = start(&t, open(), modern);
                let before = t.models().stats().builds;
                let result = s.handle_line_bounded(&request, size);
                assert_eq!(t.models().stats().builds, before + 1);
                if size < expected.len() {
                    let current = open().get("a", None).unwrap();
                    assert_eq!(current.revision, "r1");
                    assert!(current.layers.is_empty());
                    if let Ok(Some(bytes)) = result {
                        let failure: Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(failure["result"]["isError"], true);
                        assert_eq!(
                            failure["result"]["structuredContent"]["error"]["code"],
                            "resource_limit"
                        );
                    } else {
                        assert!(result.is_err());
                    }
                    assert_eq!(s.handle_line(&request).unwrap(), expected);
                    assert_eq!(t.models().stats().builds, before + 2);
                } else {
                    assert_eq!(result.unwrap().unwrap(), expected.as_bytes());
                }
                assert_eq!(open().get("a", None).unwrap().layers.len(), 1);
            }
        }
    }
}

#[test]
fn a_receipt_replay_survives_lost_delivery_without_another_build() {
    let (root, _) = fixture_store::temporary();
    let data = root.path().join("triangle");
    fixture_store::write_triangle(&data);
    let t = Tools::with_store(data.display().to_string())
        .reload_store()
        .for_author("operator", true);
    let mut s = start(&t, Scenarios::memory(), true);
    let mut args = layer();
    args["idempotency_key"] = json!("one");
    assert!(
        s.handle_line_bounded(&call("add_layer", args.clone()), 32)
            .is_err()
    );
    let saved = read(&mut s, "get_scenario", json!({"scenario":"a"}));
    assert_eq!(saved["revision"], "r2");
    let before = t.models().stats().builds;
    args["receipt"] = json!(true);
    let receipt = read(&mut s, "add_layer", args);
    assert_eq!(
        receipt,
        json!({"rsim_json":2,"kind":"layer_receipt","scenario":"a","revision":"r2"})
    );
    assert_eq!(t.models().stats().builds, before);
    assert_eq!(read(&mut s, "get_scenario", json!({"scenario":"a"})), saved);
}

fn refusal(s: &mut Server, op: &str, args: Value, code: &str) {
    let line = s.handle_line(&call(op, args)).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["result"]["isError"], true, "{line}");
    assert_eq!(
        v["result"]["structuredContent"]["error"]["code"], code,
        "{line}"
    );
}

#[test]
fn receipt_writes_validate_the_base_and_replays_check_permissions() {
    let (root, _) = fixture_store::temporary();
    let data = root.path().join("triangle");
    fixture_store::write_triangle(&data);
    let store = Scenarios::memory();
    let tools = Tools::with_store(data.display().to_string())
        .reload_store()
        .for_author("operator", true);
    let mut server = start(&tools, store.clone(), true);
    let mut add = layer();
    add["receipt"] = json!(true);
    add["idempotency_key"] = json!("first");
    let mut invalid = add.clone();
    invalid["edits"][0]["text"] = json!("link-down r1:Ethernet9/9");
    refusal(&mut server, "add_layer", invalid, "layer_conflict");
    assert!(store.file("a").unwrap().keys.is_empty());

    let saved = read(&mut server, "add_layer", add.clone());
    assert_eq!(saved["revision"], "r2");
    let etag = store.get("a", None).unwrap().layers[0].etag.clone();
    let change = json!({"scenario":"a","layer":1,"etag":etag,"idempotency_key":"second","receipt":true,"title":"new"});
    let updated = read(&mut server, "change_layer", change.clone());
    assert_eq!(updated["revision"], "r3");
    let mut stale = change.clone();
    stale["idempotency_key"] = json!("stale");
    refusal(&mut server, "change_layer", stale, "twin_changed");

    let mut denied = Server::without_handshake(
        tools
            .clone()
            .with_scenarios(store.clone())
            .for_author("reader", false),
    );
    refusal(&mut denied, "add_layer", add.clone(), "forbidden");
    for device in ["r1", "r2"] {
        fixture_store::write_triangle_config(&data, device, "interface loopback8\n");
        tools.twin("store").unwrap();
        tools.wait_store();
    }
    let before = tools.models().stats().builds;
    assert_eq!(read(&mut server, "change_layer", change), updated);
    assert_eq!(read(&mut server, "add_layer", add.clone()), saved);
    assert_eq!(tools.models().stats().builds, before);
    add["idempotency_key"] = json!("third");
    refusal(&mut server, "add_layer", add, "snapshot_replaced");
    let file = store.file("a").unwrap();
    assert_eq!(file.revisions.len(), 3);
    assert_eq!(file.keys.len(), 2);
}

#[test]
fn concurrent_receipts_for_one_action_validate_and_append_once() {
    let (root, _) = fixture_store::temporary();
    let data = root.path().join("triangle");
    fixture_store::write_triangle(&data);
    let tools = Tools::with_store(data.display().to_string())
        .reload_store()
        .for_author("operator", true);
    let store = Scenarios::memory();
    start(&tools, store.clone(), true);
    let mut args = layer();
    args["idempotency_key"] = json!("same-click");
    args["receipt"] = json!(true);
    let before = tools.models().stats().builds;
    std::thread::scope(|scope| {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        for _ in 0..4 {
            let mut s = Server::without_handshake(tools.clone().with_scenarios(store.clone()));
            let args = args.clone();
            let barrier = barrier.clone();
            scope.spawn(move || {
                barrier.wait();
                assert_eq!(read(&mut s, "add_layer", args)["revision"], "r2");
            });
        }
    });
    assert_eq!(tools.models().stats().builds, before + 1);
    assert_eq!(store.file("a").unwrap().revisions.len(), 2);
}

#[test]
fn a_receipt_never_renders_superseded_edits_or_exposes_their_text() {
    use rsim_cli::scenarios::{MemoryStore, ScenarioStore};
    use rsim_contract::scenario::{EditIn, LayerIn};
    use rsim_mcp::tools::ToolAccess;
    use std::sync::Arc;

    let (root, _) = fixture_store::temporary();
    let data = root.path().join("triangle");
    fixture_store::write_triangle(&data);
    let tools = Tools::with_store(data.display().to_string()).reload_store();
    let memory = Arc::new(MemoryStore::new());
    let store = Scenarios::with_store(memory.clone());
    start(&tools, store.clone(), true);
    // Stand in for a retired edit syntax in r2. Full history must parse it.
    // The active revision r3 has no layers.
    memory
        .update("a", "fixture", &mut |old| {
            let mut file = old.unwrap();
            file.add_layer(
                "fixture",
                &LayerIn {
                    edits: vec![EditIn::State {
                        text: "device-down r1".into(),
                    }],
                    ..LayerIn::default()
                },
            )?;
            file.revert("fixture", "base")?;
            file.pool.values_mut().next().unwrap().edits[0] = EditIn::State {
                text: "retired syntax".into(),
            };
            Ok(Some(file))
        })
        .unwrap();
    assert!(store.get("a", None).is_err());
    let writer = tools
        .clone()
        .with_scenarios(store.clone())
        .with_access(ToolAccess {
            author: "operator".into(),
            scopes: Some(vec!["rsim.whatif.write".into()]),
            allowed_tables: Some(Vec::new()),
        });
    let mut server = Server::without_handshake(writer);
    let mut args = layer();
    args["idempotency_key"] = json!("new");
    args["receipt"] = json!(true);
    let before = tools.models().stats().builds;
    for _ in 0..2 {
        assert_eq!(
            read(&mut server, "add_layer", args.clone()),
            json!({"rsim_json":2,"kind":"layer_receipt","scenario":"a","revision":"r4"})
        );
    }
    assert_eq!(tools.models().stats().builds, before + 1);
    assert_eq!(store.file("a").unwrap().revisions.len(), 4);
    assert!(store.get("a", None).is_err());
}
