//! A receipt confirms an earlier save and cannot append to a replacement scenario.
use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_cli::scenarios::{LayerMutation, LayerReply, LayerRequest, Scenarios};
use rsim_contract::scenario::{BaseState, LayerIn, ScenarioIn};
use rsim_test_support::fixture_store;
use serde_json::{Value, json};
use std::sync::Arc;

fn request(
    state: &State,
    method: &str,
    path: &str,
    body: &Value,
    key: Option<&str>,
    status: u16,
) -> Response {
    let mut req = Request {
        method: method.into(),
        path: path.into(),
        body: serde_json::to_vec(body).unwrap(),
        ..Request::default()
    };
    req.headers.insert("host".into(), "127.0.0.1:8787".into());
    if let Some(key) = key {
        req.headers.insert("idempotency-key".into(), key.into());
    }
    let r = handle(state, &req);
    assert_eq!(
        r.status,
        status,
        "{method} {path} {}",
        String::from_utf8_lossy(&r.body)
    );
    r
}

fn layer() -> Value {
    json!({"title":"link \"one\" \\ backup","edits":[{"kind":"state","text":"link-down r1:Ethernet1/1"}]})
}

fn confirm(store: Scenarios) {
    let (root, _) = fixture_store::temporary();
    let data = root.path().join("triangle");
    fixture_store::write_triangle(&data);
    let s = State::new(Settings {
        listen: ([127, 0, 0, 1], 8787).into(),
        store: Some(data.display().to_string()),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
    .with_scenarios(store.clone());
    let path = "/v1/scenarios/change/layers";
    let key = Some("action-1");
    let create = || {
        request(
            &s,
            "POST",
            "/v1/scenarios",
            &json!({"name":"change"}),
            None,
            201,
        )
    };
    let post = |body: &Value, key, status| request(&s, "POST", path, body, key, status);
    let lookup = json!({"receipt_for":layer()});
    create();
    post(&lookup, None, 422);
    post(&lookup, key, 409);
    assert_eq!(store.file("change").unwrap().revisions.len(), 1);

    // Ignore the answer, then perform a deliberate second identical add.
    post(&layer(), key, 201);
    post(&layer(), Some("action-2"), 201);
    let before = store.file("change").unwrap();
    let answer = post(&lookup, key, 201);
    assert_eq!(
        answer.header("location"),
        Some("/v1/scenarios/change/layers/1")
    );
    assert_eq!(answer.header("cache-control"), Some("no-store"));
    assert_eq!(
        serde_json::from_slice::<Value>(&answer.body).unwrap(),
        json!({"rsim_json":2,"kind":"layer_receipt","scenario":"change","revision":"r2"})
    );
    let mut other = lookup.clone();
    other["receipt_for"]["title"] = json!("another");
    post(&other, key, 422);
    post(
        &json!({"receipt_for":layer(),"edits":layer()["edits"]}),
        key,
        422,
    );
    assert_eq!(store.file("change").unwrap(), before);
    assert_eq!(before.revisions.len(), 3);
    assert_eq!(before.revisions[2].layers.len(), 2);

    request(
        &s,
        "PATCH",
        "/v1/scenarios/change",
        &json!({"rename":"moved"}),
        None,
        200,
    );
    post(&lookup, key, 404);
    create();
    post(&lookup, key, 409);
    assert_eq!(store.file("change").unwrap().revisions.len(), 1);
    assert_eq!(store.file("moved").unwrap().revisions.len(), 3);

    // Compare the bounded JSON against a normal HTTP response, including
    // base_state and the database timestamp when present.
    let reference = post(&layer(), None, 201);
    let n = reference.body.len();
    let tools = rsim_mcp::tools::Tools::with_store(data.display().to_string()).reload_store();
    let body: LayerIn = serde_json::from_value(layer()).unwrap();
    for (name, limit) in [("trial1", n - 1), ("trial2", n), ("trial3", n + 1)] {
        store
            .create(
                &tools,
                "rsim-api",
                None,
                &ScenarioIn {
                    name: name.into(),
                    base: None,
                },
            )
            .unwrap();
        let response = store.layer_json(
            &tools,
            "rsim-api",
            LayerRequest {
                name,
                key: None,
                mutation: LayerMutation::Add(&body),
                reply: LayerReply::Full,
            },
            limit,
            |_| Some(BaseState::Current),
            |_| Ok(()),
        );
        let out = store.get(name, None).unwrap();
        if limit < n {
            assert_eq!(
                response.err().unwrap().code,
                rsim_cli::ErrorCode::ResourceLimit
            );
            assert_eq!(out.revision, "r1");
        } else {
            let bytes = response.unwrap().bytes;
            assert_eq!(bytes.len(), n);
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["base_state"], "current");
            assert_eq!(json["revision"], "r2");
            assert_eq!(json["updated_at"], json!(out.meta.updated_at));
            assert_eq!(out.layers.len(), 1);
        }
    }
}

#[test]
fn memory_receipt_and_response_boundaries() {
    confirm(Scenarios::memory());
}

#[test]
fn postgres_receipt_and_response_boundaries() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let Some(db) = rt.block_on(rsim_inventory::test_database("api_layer_delivery")) else {
        return;
    };
    let store = rsim_api::whatif_store::PgScenarioStore::new(&db, rt.handle().clone());
    confirm(Scenarios::with_store(Arc::new(store)));
}
