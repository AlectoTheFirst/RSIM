//! Sign-in, access tiers, atomic scopes, table allowlists and admin routes of
//! the API. Tests with a database need `RSIM_TEST_DATABASE_URL`; with it unset
//! they print that they are skipped and pass.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use rsim_api::auth::{COOKIE_HTTP, COOKIE_HTTPS, Gate, Prefix, gate_of};
use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_api::inventory::InventoryHandle;
use rsim_api::openapi::all_routes;
use serde_json::{Value, json};

const PORT: u16 = 8787;
const HOST: &str = "127.0.0.1:8787";
const ORIGIN: &str = "http://127.0.0.1:8787";
const PUBLIC: &str = "https://rsim.example.net";
const PROXY: &str = "10.42.0.7";
const PASSWORD: &str = "a long test password";

fn settings() -> Settings {
    Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: None,
        allow_origins: vec![],
        max_body: 64 * 1024,
        public_origins: vec![PUBLIC.into()],
        trusted_proxies: vec![Prefix::parse("10.42.0.0/16").unwrap()],
    }
}

fn with_db(name: &str) -> Option<(State, tokio::runtime::Runtime)> {
    with_settings(name, settings())
}

fn with_settings(name: &str, options: Settings) -> Option<(State, tokio::runtime::Runtime)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let db = rt.block_on(rsim_inventory::test_database(name))?;
    let key = rsim_inventory::SecretKey::parse(&"ab".repeat(32)).unwrap();
    let s = State::new(options).with_inventory(
        InventoryHandle::new(Arc::new(db), rt.handle().clone()).with_secret_key(key),
    );
    Some((s, rt))
}

fn req(method: &str, path: &str) -> Request {
    let mut headers = BTreeMap::from([("host".to_string(), HOST.to_string())]);
    if !matches!(method, "GET" | "HEAD") {
        headers.insert("origin".into(), ORIGIN.into());
    }
    Request {
        method: method.into(),
        path: path.into(),
        query: Vec::new(),
        headers,
        body: Vec::new(),
        peer: Some([127, 0, 0, 1].into()),
    }
}

fn with_body(mut r: Request, v: Value) -> Request {
    r.headers
        .insert("content-type".into(), "application/json".into());
    r.body = v.to_string().into_bytes();
    r
}

fn bearer(mut r: Request, token: &str) -> Request {
    r.headers.remove("origin");
    r.headers
        .insert("authorization".into(), format!("Bearer {token}"));
    r
}

fn cookie(mut r: Request, c: &str) -> Request {
    r.headers.insert("cookie".into(), c.into());
    r
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("{e}: {:?}", String::from_utf8_lossy(&r.body)))
}

fn session_of(r: &Response) -> String {
    r.header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

fn setup(s: &State) -> String {
    let r = handle(
        s,
        &with_body(
            req("POST", "/v1/auth/setup"),
            json!({"name": "admin", "password": PASSWORD}),
        ),
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    session_of(&r)
}

#[test]
fn long_query_urls_survive_a_server_restart_with_the_same_inventory() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let Some(db) = rt.block_on(rsim_inventory::test_database("query_restart")) else {
        return;
    };
    let server = || {
        State::new(settings()).with_inventory(InventoryHandle::new(
            Arc::new(db.reopen()),
            rt.handle().clone(),
        ))
    };
    let s = server();
    let session = setup(&s);
    let query = json!({
        "mode": "set",
        "source.ip": (0..120).map(|i| format!("10.1.{i}.0/24")).collect::<Vec<_>>().join(","),
        "destination.ip": "10.2.0.10",
        "network.transport": "tcp"
    });
    let create = cookie(
        with_body(req("POST", "/v1/twins/builtin.leaf-spine/queries"), query),
        &session,
    );
    let response = handle(&s, &create);
    assert_eq!(response.status, 303);
    let url = response.header("location").unwrap();
    assert!(url.contains("/queries/h"));
    let read = cookie(req("GET", url), &session);
    let first = handle(&s, &read);
    assert_eq!(first.status, 200);
    drop(s);
    let restarted = server();
    assert_eq!(handle(&restarted, &req("GET", url)).status, 401);
    let replay = handle(&restarted, &read);
    assert_eq!(replay.status, 200);
    assert_eq!(replay.body, first.body);
    assert_eq!(handle(&restarted, &create).header("location"), Some(url));
}

fn new_token(s: &State, c: &str, scopes: &[&str]) -> String {
    let r = handle(
        s,
        &cookie(
            with_body(
                req("POST", "/v1/auth/tokens"),
                json!({"name": "t", "scopes": scopes}),
            ),
            c,
        ),
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    json(&r)["token"].as_str().unwrap().to_string()
}

fn concrete(path: &str) -> String {
    path.split('/')
        .map(|s| if s.starts_with('{') { "x" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

#[test]
fn each_route_except_the_open_routes_needs_a_user() {
    let Some((s, _rt)) = with_db("api_auth_gate") else {
        return;
    };
    let public = [
        ("POST", "/v1/auth/login"),
        ("GET", "/v1/auth/setup"),
        ("POST", "/v1/auth/setup"),
        ("POST", "/v1/webhooks/github/{slug}"),
    ];
    let mut seen = std::collections::BTreeSet::new();
    let mut checked = 0;
    for r in all_routes() {
        let m = r.method.to_ascii_uppercase();
        let res = handle(&s, &req(&m, &concrete(r.path)));
        let open = public.contains(&(m.as_str(), r.path));
        assert_eq!(gate_of(r) == Gate::Open, open, "{m} {}", r.path);
        if open {
            assert!(seen.insert((m.clone(), r.path)));
            assert_ne!(res.status, 401, "{m} {}", r.path);
        } else {
            assert_eq!(res.status, 401, "{m} {}", r.path);
            checked += 1;
        }
    }
    assert_eq!(seen.len(), public.len());
    assert!(checked > 40, "{checked}");
    let mcp = handle(&s, &req("POST", "/mcp"));
    assert_eq!(mcp.status, 401);
    for open in ["/", "/healthz", "/readyz", "/v1/auth/setup"] {
        assert_eq!(handle(&s, &req("GET", open)).status, 200, "{open}");
    }
}

#[test]
fn the_setup_makes_one_admin_and_then_closes() {
    let Some((s, _rt)) = with_db("api_auth_setup") else {
        return;
    };
    assert_eq!(
        json(&handle(&s, &req("GET", "/v1/auth/setup")))["open"],
        true
    );
    let c = setup(&s);
    assert!(c.starts_with(&format!("{COOKIE_HTTP}=")));
    assert_eq!(
        json(&handle(&s, &req("GET", "/v1/auth/setup")))["open"],
        false
    );
    let again = handle(
        &s,
        &with_body(
            req("POST", "/v1/auth/setup"),
            json!({"name": "second", "password": PASSWORD}),
        ),
    );
    assert_eq!(again.status, 409);
    let me = json(&handle(&s, &cookie(req("GET", "/v1/auth/me"), &c)));
    assert_eq!(me["name"], "admin");
    assert_eq!(me["auth_source"], "local");
    assert_eq!(me["tiers"], json!(["admin"]));
}

#[test]
fn a_sign_in_gives_a_session_that_ends_at_sign_out() {
    crate::cases::check!(
        a_sign_in_gives_a_session_that_ends_at_sign_out_case,
        a_cookie_request_that_changes_data_needs_its_origin,
    );
}

fn a_sign_in_gives_a_session_that_ends_at_sign_out_case() {
    let Some((s, _rt)) = with_db("api_auth_sign_in") else {
        return;
    };
    setup(&s);
    let bad = handle(
        &s,
        &with_body(
            req("POST", "/v1/auth/login"),
            json!({"name": "admin", "password": "not the password"}),
        ),
    );
    assert_eq!(bad.status, 401);
    let unknown = handle(
        &s,
        &with_body(
            req("POST", "/v1/auth/login"),
            json!({"name": "nobody", "password": "not the password"}),
        ),
    );
    assert_eq!(json(&unknown)["detail"], json(&bad)["detail"]);
    assert_eq!(unknown.status, 401);
    assert_eq!(unknown.body, bad.body);
    for failure in [&bad, &unknown] {
        assert!(failure.header("set-cookie").is_none());
    }
    let ok = handle(
        &s,
        &with_body(
            req("POST", "/v1/auth/login"),
            json!({"name": "admin", "password": PASSWORD}),
        ),
    );
    assert_eq!(ok.status, 200);
    let set = ok.header("set-cookie").unwrap();
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
    let c = session_of(&ok);
    assert_eq!(handle(&s, &cookie(req("GET", "/v1/twins"), &c)).status, 200);
    let out = handle(&s, &cookie(req("POST", "/v1/auth/logout"), &c));
    assert_eq!(out.status, 204);
    assert!(out.header("set-cookie").unwrap().contains("Max-Age=0"));
    assert_eq!(handle(&s, &cookie(req("GET", "/v1/twins"), &c)).status, 401);
}

#[test]
fn five_failed_sign_ins_give_429() {
    let Some((s, _rt)) = with_db("api_auth_limit") else {
        return;
    };
    setup(&s);
    let try_once = |pw: &str| {
        handle(
            &s,
            &with_body(
                req("POST", "/v1/auth/login"),
                json!({"name": "admin", "password": pw}),
            ),
        )
    };
    for _ in 0..5 {
        assert_eq!(try_once("wrong password!").status, 401);
    }
    let r = try_once(PASSWORD);
    assert_eq!(r.status, 429);
    let wait: u64 = r.header("retry-after").unwrap().parse().unwrap();
    assert!((1..=900).contains(&wait));
    let mut other = with_body(
        req("POST", "/v1/auth/login"),
        json!({"name": "admin", "password": PASSWORD}),
    );
    other.peer = Some("192.0.2.7".parse::<IpAddr>().unwrap());
    assert_eq!(handle(&s, &other).status, 200);
}

#[test]
fn a_token_has_only_its_scopes_and_cannot_manage_tokens() {
    let Some((s, _rt)) = with_db("api_auth_tokens") else {
        return;
    };
    let c = setup(&s);
    let read = new_token(&s, &c, &["rsim.twin.query"]);
    assert!(read.starts_with("rsim_"));
    let create = bearer(
        with_body(
            req("POST", "/v1/twins/builtin.leaf-spine/queries"),
            json!({
                "source.ip":"10.1.0.10","destination.ip":"10.2.0.10","network.transport":"tcp",
                "source.port":40000,"destination.port":22,"reply":false
            }),
        ),
        &read,
    );
    let redirect = handle(&s, &create);
    assert_eq!(redirect.status, 303);
    let query = redirect.header("location").unwrap();
    assert!(query.starts_with("/v1/twins/builtin.leaf-spine/queries/"));
    let get = bearer(req("GET", query), &read);
    let result = handle(&s, &get);
    assert_eq!(result.status, 200);
    assert_eq!(json(&result)["twin"]["id"], "builtin.leaf-spine");
    assert!(json(&result)["answer"].is_object());
    assert_eq!(
        handle(&s, &bearer(req("GET", "/v1/twins"), &read)).status,
        200
    );
    let put = handle(
        &s,
        &bearer(
            with_body(
                req("PUT", "/v1/inventory/credentials/x"),
                json!({"source": "env", "key": "X"}),
            ),
            &read,
        ),
    );
    assert_eq!(put.status, 403);
    assert_eq!(json(&put)["code"], "forbidden");
    let mint = handle(
        &s,
        &bearer(
            with_body(
                req("POST", "/v1/auth/tokens"),
                json!({"name": "more", "scopes": ["rsim.twin.query"]}),
            ),
            &read,
        ),
    );
    assert_eq!(mint.status, 403);
    assert_eq!(json(&mint)["code"], "forbidden");
    assert_eq!(
        json(&mint)["detail"],
        "this route needs a browser session, not an API token"
    );
    let events = json(&handle(&s, &cookie(req("GET", "/v1/admin/events"), &c)));
    let refused: Vec<&Value> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event"] == "refused")
        .collect();
    assert_eq!(refused.len(), 2, "{events}");

    let list = json(&handle(&s, &cookie(req("GET", "/v1/auth/tokens"), &c)));
    let id = list["tokens"][0]["id"].as_i64().unwrap();
    assert!(!list.to_string().contains(&read));
    let del = handle(
        &s,
        &cookie(req("DELETE", &format!("/v1/auth/tokens/{id}")), &c),
    );
    assert_eq!(del.status, 204);
    assert_eq!(handle(&s, &get).status, 401);
    assert_eq!(handle(&s, &create).status, 401);
    assert_eq!(
        handle(&s, &bearer(req("GET", "/v1/twins"), &read)).status,
        401
    );
    assert_eq!(
        handle(&s, &bearer(req("GET", "/v1/twins"), "not-a-token")).status,
        401
    );
}

fn mcp_call(s: &State, token: &str, name: &str, arguments: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "rsim-test", "version": "1"}
        }}
    });
    let mut r = bearer(with_body(req("POST", "/mcp"), body), token);
    for (k, v) in [
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", "tools/call"),
        ("mcp-name", name),
    ] {
        r.headers.insert(k.into(), v.into());
    }
    let r = handle(s, &r);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    json(&r)["result"].clone()
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_scenario_write_needs_its_scope_and_a_session_write_needs_its_origin() {
    let Some((s, _rt)) = with_db("api_auth_scenarios") else {
        return;
    };
    let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-auth-scenarios");
    let _ = std::fs::remove_dir_all(&folder);
    let named = rsim_cli::scenarios::Scenarios::open(&folder.display().to_string(), None).unwrap();
    let s = s.with_scenarios(named);
    let c = setup(&s);
    let no_mcp = new_token(&s, &c, &["rsim.whatif.read"]);
    let read = new_token(&s, &c, &["rsim.whatif.read", "rsim.mcp"]);
    let write = new_token(
        &s,
        &c,
        &["rsim.whatif.read", "rsim.whatif.write", "rsim.mcp"],
    );

    // Without rsim.mcp, /mcp returns HTTP 403.
    let mut blocked = bearer(with_body(req("POST", "/mcp"), json!({})), &no_mcp);
    blocked
        .headers
        .insert("mcp-protocol-version".into(), "2026-07-28".into());
    assert_eq!(handle(&s, &blocked).status, 403);

    let mut writes = 0;
    for r in all_routes().filter(|r| r.path.starts_with("/v1/scenarios")) {
        let m = r.method.to_ascii_uppercase();
        let path = concrete(r.path);
        let call = |token: &str| {
            let mut q = bearer(with_body(req(&m, &path), json!({})), token);
            q.headers.insert("if-match".into(), "\"x.1\"".into());
            handle(&s, &q)
        };
        let res = call(&read);
        if m == "GET" {
            assert!(matches!(res.status, 200 | 404), "{m} {path} {}", res.status);
            continue;
        }
        assert_eq!(res.status, 403, "{m} {path}");
        assert_eq!(json(&res)["code"], "forbidden", "{m} {path}");
        let res = call(&write);
        assert!(
            !matches!(res.status, 401 | 403),
            "{m} {path} {}",
            res.status
        );
        let mut q = cookie(with_body(req(&m, &path), json!({})), &c);
        q.headers.remove("origin");
        let res = handle(&s, &q);
        assert_eq!(res.status, 403, "{m} {path}");
        assert_eq!(json(&res)["code"], "forbidden_origin", "{m} {path}");
        let res = handle(&s, &cookie(with_body(req(&m, &path), json!({})), &c));
        assert!(
            !matches!(res.status, 401 | 403),
            "{m} {path} {}",
            res.status
        );
        writes += 1;
    }
    assert_eq!(writes, 9);

    let list = mcp_call(&s, &read, "list_scenarios", json!({}));
    assert_eq!(list["structuredContent"]["scenarios"], json!([]));
    for (tool, arguments) in [
        ("create_scenario", json!({"scenario": "a"})),
        ("clone_scenario", json!({"scenario": "a", "name": "b"})),
        (
            "add_layer",
            json!({"scenario": "a", "edits": [{"kind": "state", "text": "device-down r1"}]}),
        ),
        (
            "change_layer",
            json!({"scenario": "a", "layer": 1, "etag": "\"x.1\"", "enabled": false}),
        ),
        (
            "delete_layer",
            json!({"scenario": "a", "layer": 1, "etag": "\"x.1\""}),
        ),
        (
            "rebase_scenario",
            json!({"scenario": "a", "base": "snapshot-2026-11-22-140512"}),
        ),
        (
            "revert_scenario",
            json!({"scenario": "a", "revision": "base"}),
        ),
    ] {
        let r = mcp_call(&s, &read, tool, arguments.clone());
        assert_eq!(r["isError"], true, "{tool}");
        assert_eq!(
            r["structuredContent"]["error"]["code"], "forbidden",
            "{tool}"
        );
        let r = mcp_call(&s, &write, tool, arguments);
        assert_ne!(
            r["structuredContent"]["error"]["code"], "forbidden",
            "{tool}"
        );
    }
    assert!(!folder.join("a.json").exists());

    // Exercise successful writes with a real base as well as the no-store
    // route guards above. Each transport reads the other's revision.
    let data = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-auth-write");
    let _ = std::fs::remove_dir_all(&data);
    rsim_test_support::fixture_store::write_triangle(&data);
    let (writer, _runtime) = with_settings(
        "api_auth_write",
        Settings {
            store: Some(data.display().to_string()),
            ..settings()
        },
    )
    .unwrap();
    let writer = writer.with_scenarios(rsim_cli::scenarios::Scenarios::memory());
    let session = setup(&writer);
    let token = new_token(
        &writer,
        &session,
        &["rsim.whatif.read", "rsim.whatif.write", "rsim.mcp"],
    );
    let create = with_body(req("POST", "/v1/scenarios"), json!({"name":"drain"}));
    let created = handle(&writer, &bearer(create, &token));
    assert_eq!(created.status, 201, "{}", json(&created));
    assert_eq!(json(&created)["revision"], "r1");
    let read = mcp_call(&writer, &token, "get_scenario", json!({"scenario":"drain"}));
    assert_eq!(read["structuredContent"]["revision"], "r1");
    let change = mcp_call(
        &writer,
        &token,
        "add_layer",
        json!({"scenario":"drain",
        "edits":[{"kind":"state","text":"link-down r1:Ethernet1/1"}]}),
    );
    assert_eq!(change["isError"], false, "{change}");
    let result = &change["structuredContent"];
    assert_eq!(result["revision"], "r2");
    let current = handle(&writer, &bearer(req("GET", "/v1/scenarios/drain"), &token));
    assert_eq!(current.status, 200);
    let v = json(&current);
    assert_eq!(v["twin"], result["twin"]);
    assert_eq!(v["revision"], "r2");
    assert_eq!(v["layers"][0]["edits"], json!(["link-down r1:Ethernet1/1"]));
    let post = with_body(req("POST", "/v1/scenarios"), json!({"name":"browser"}));
    let mut missing = cookie(post.clone(), &session);
    missing.headers.remove("origin");
    assert_eq!(handle(&writer, &missing).status, 403);
    let ok = handle(&writer, &cookie(post, &session));
    assert_eq!(ok.status, 201);
    assert_eq!(json(&ok)["revision"], "r1");
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn custom_tier_table_allowlist_and_whatif_isolation_are_enforced() {
    let Some((s, _rt)) = with_db("api_auth_tiers_tables") else {
        return;
    };
    let c = setup(&s);

    // Create a custom tier restricted to the `fib` table only, with no what-if or own tokens.
    let put_tier = handle(
        &s,
        &cookie(
            with_body(
                req("PUT", "/v1/admin/tiers/fib-reader"),
                json!({
                    "scopes": ["rsim.twin.tables"],
                    "allowed_tables": ["fib"],
                    "default_own_tokens": false
                }),
            ),
            &c,
        ),
    );
    assert_eq!(
        put_tier.status,
        200,
        "{}",
        String::from_utf8_lossy(&put_tier.body)
    );

    // Create a user on that tier.
    let put_user = handle(
        &s,
        &cookie(
            with_body(
                req("PUT", "/v1/admin/users/analyst"),
                json!({"tier": "fib-reader", "password": PASSWORD}),
            ),
            &c,
        ),
    );
    assert_eq!(put_user.status, 200);
    let login = handle(
        &s,
        &with_body(
            req("POST", "/v1/auth/login"),
            json!({"name": "analyst", "password": PASSWORD}),
        ),
    );
    assert_eq!(login.status, 200);
    let uc = session_of(&login);

    // Own tokens are denied by default for non-admin/non-superuser tiers.
    assert_eq!(
        handle(&s, &cookie(req("GET", "/v1/auth/tokens"), &uc)).status,
        403
    );

    let mint = handle(
        &s,
        &cookie(
            with_body(
                req("POST", "/v1/auth/tokens"),
                json!({"name":"table","scopes":["rsim.twin.tables"]}),
            ),
            &uc,
        ),
    );
    assert_eq!(mint.status, 403);
    assert_eq!(json(&mint)["code"], "forbidden");
    assert_eq!(
        json(&mint)["detail"],
        "this route needs the scope rsim.tokens.own"
    );
    // GET /v1/tables returns only `fib`.
    let tables = json(&handle(&s, &cookie(req("GET", "/v1/tables"), &uc)));
    let names: Vec<&str> = tables["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["fib"]);

    // Allowed table succeeds; disallowed table returns 403.
    assert_eq!(
        handle(
            &s,
            &cookie(
                req("GET", "/v1/twins/builtin.mini-enterprise/tables/fib/rows"),
                &uc
            )
        )
        .status,
        200
    );
    assert_eq!(
        handle(
            &s,
            &cookie(
                req(
                    "GET",
                    "/v1/twins/builtin.mini-enterprise/tables/devices/rows"
                ),
                &uc
            )
        )
        .status,
        403
    );

    // ?down= requires rsim.whatif.read.
    let mut down_req = cookie(
        req("GET", "/v1/twins/builtin.mini-enterprise/tables/fib/rows"),
        &uc,
    );
    down_req.query.push(("down".into(), "r1:eth0".into()));
    assert_eq!(handle(&s, &down_req).status, 403);

    // Batch checks per-item scopes and table allowlists.
    let batch_res = handle(
        &s,
        &cookie(
            with_body(
                req("POST", "/v1/twins/builtin.mini-enterprise/batch"),
                json!({
                    "items": [
                        {"op": "table", "table": "fib"},
                        {"op": "table", "table": "devices"},
                        {"op": "claim", "claim": "no-loops"}
                    ]
                }),
            ),
            &uc,
        ),
    );
    assert_eq!(batch_res.status, 200);
    let lines: Vec<Value> = String::from_utf8(batch_res.body)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["table"], "fib");
    assert_eq!(lines[0]["twin"]["id"], "builtin.mini-enterprise");
    assert_eq!(
        lines[0]["rows"][0],
        json!([
            "fra01-core-01",
            "corp",
            "10.20.0.0/24",
            "connected",
            "fra01-core-01/route",
            ["vlan100"],
            ["fra01-core-01.conf:60-60"],
            null
        ])
    );
    for (problem, detail) in [
        (&lines[1], "access to table devices is not permitted"),
        (&lines[2], "batch claim requires the scope rsim.twin.claims"),
    ] {
        assert_eq!(problem["status"], 403);
        assert_eq!(problem["detail"], detail);
        let mut keys: Vec<_> = problem
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["code", "detail", "rsim_json", "status", "title", "type"]
        );
    }
    assert_eq!(lines[0]["kind"], "table_rows");
    assert_eq!(lines[1]["code"], "forbidden");
    assert_eq!(lines[2]["code"], "forbidden");

    // Admin can configure SSO provider and group mapping.
    let prov = handle(
        &s,
        &cookie(
            with_body(
                req("PUT", "/v1/admin/sso/providers/corp"),
                json!({
                    "display_name": "Corp OIDC",
                    "protocol": "oidc",
                    "enabled": true,
                    "issuer_url": "https://idp.example.com",
                    "client_id": "rsim",
                    "client_secret": "top-secret-value"
                }),
            ),
            &c,
        ),
    );
    assert_eq!(prov.status, 200, "{}", String::from_utf8_lossy(&prov.body));
    let pj = json(&prov);
    assert_eq!(pj["has_secret"], true);
    assert!(!prov.body.windows(16).any(|w| w == b"top-secret-value"));

    let setup_state = json(&handle(&s, &req("GET", "/v1/auth/setup")));
    assert_eq!(setup_state["sso_providers"][0]["slug"], "corp");

    let gm = handle(
        &s,
        &cookie(
            with_body(
                req("POST", "/v1/admin/groups"),
                json!({
                    "provider": "corp",
                    "external_group": "net-ops",
                    "tier": "fib-reader",
                    "manage_own_api_keys": true,
                    "enabled": true
                }),
            ),
            &c,
        ),
    );
    assert_eq!(gm.status, 201, "{}", String::from_utf8_lossy(&gm.body));
}

#[test]
fn a_disabled_user_loses_the_session_and_the_tokens() {
    let Some((s, _rt)) = with_db("api_auth_disable") else {
        return;
    };
    let c = setup(&s);
    let put = handle(
        &s,
        &cookie(
            with_body(
                req("PUT", "/v1/admin/users/ops"),
                json!({
                    "tier": "change-assessor",
                    "manage_own_api_keys": true,
                    "password": PASSWORD
                }),
            ),
            &c,
        ),
    );
    assert_eq!(put.status, 200, "{:?}", String::from_utf8_lossy(&put.body));
    let ok = handle(
        &s,
        &with_body(
            req("POST", "/v1/auth/login"),
            json!({"name": "ops", "password": PASSWORD}),
        ),
    );
    let ops = session_of(&ok);
    let t = new_token(&s, &ops, &["rsim.twin.query", "rsim.whatif.write"]);
    assert_eq!(
        handle(&s, &cookie(req("GET", "/v1/admin/users"), &ops)).status,
        403
    );
    assert_eq!(ok.status, 200);
    assert_eq!(
        handle(&s, &cookie(req("GET", "/v1/twins"), &ops)).status,
        200
    );
    assert_eq!(handle(&s, &bearer(req("GET", "/v1/twins"), &t)).status, 200);
    let disabled = handle(
        &s,
        &cookie(
            with_body(
                req("PUT", "/v1/admin/users/ops"),
                json!({"tier": "change-assessor", "disabled": true}),
            ),
            &c,
        ),
    );
    assert_eq!(disabled.status, 200);
    assert_eq!(
        handle(&s, &cookie(req("GET", "/v1/twins"), &ops)).status,
        401
    );
    assert_eq!(handle(&s, &bearer(req("GET", "/v1/twins"), &t)).status, 401);
}

fn a_cookie_request_that_changes_data_needs_its_origin() {
    let Some((s, _rt)) = with_db("api_auth_origin") else {
        return;
    };
    let c = setup(&s);
    let mut r = cookie(req("POST", "/v1/auth/logout"), &c);
    r.headers.remove("origin");
    let no_origin = handle(&s, &r);
    assert_eq!(no_origin.status, 403);
    assert_eq!(json(&no_origin)["code"], "forbidden_origin");
    r.headers
        .insert("origin".into(), "https://evil.example".into());
    assert_eq!(handle(&s, &r).status, 403);
}

#[test]
fn behind_a_trusted_proxy_the_cookie_is_secure_and_the_host_is_public() {
    let Some((s, _rt)) = with_db("api_auth_proxy") else {
        return;
    };
    let through = |r: Request, peer: &str| {
        let mut r = r;
        r.peer = Some(peer.parse::<IpAddr>().unwrap());
        r.headers.insert("host".into(), "rsim.example.net".into());
        if r.headers.contains_key("origin") {
            r.headers.insert("origin".into(), PUBLIC.into());
        }
        r.headers.insert("x-forwarded-proto".into(), "https".into());
        r.headers
            .insert("x-forwarded-for".into(), "203.0.113.9, 10.42.0.3".into());
        r
    };
    let body = json!({"name": "admin", "password": PASSWORD});
    let r = handle(
        &s,
        &through(with_body(req("POST", "/v1/auth/setup"), body), PROXY),
    );
    assert_eq!(r.status, 201);
    let set = r.header("set-cookie").unwrap();
    assert!(set.starts_with(&format!("{COOKIE_HTTPS}=")) && set.contains("; Secure"));
    assert!(r.header("strict-transport-security").is_some());
    let c = session_of(&r);
    let me = handle(&s, &through(cookie(req("GET", "/v1/auth/me"), &c), PROXY));
    assert_eq!(me.status, 200);
    let ev = json(&handle(
        &s,
        &through(cookie(req("GET", "/v1/admin/events"), &c), PROXY),
    ));
    assert_eq!(ev["events"][0]["client"], "203.0.113.9");
    let direct = handle(
        &s,
        &through(cookie(req("GET", "/v1/auth/me"), &c), "192.0.2.50"),
    );
    assert_eq!(direct.status, 401);
}

#[test]
fn the_probes_accept_each_host_and_other_routes_do_not() {
    let s = State::new(settings());
    let mut r = req("GET", "/healthz");
    r.headers.insert("host".into(), "10.42.1.5:8787".into());
    assert_eq!(handle(&s, &r).status, 200);
    r.path = "/v1/twins".into();
    assert_eq!(handle(&s, &r).status, 403);
    r.headers.insert("host".into(), "rsim.example.net".into());
    assert_eq!(handle(&s, &r).status, 200);
}

#[test]
fn with_no_database_the_server_has_no_sign_in() {
    let s = State::new(settings());
    assert_eq!(handle(&s, &req("GET", "/v1/twins")).status, 200);
    let setup = json(&handle(&s, &req("GET", "/v1/auth/setup")));
    assert_eq!(
        setup,
        json!({
            "open": false,
            "sign_in": false,
            "local_enabled": false,
            "sso_providers": []
        })
    );
}

#[test]
fn the_site_routes_need_the_inventory_scopes() {
    let Some((s, _rt)) = with_db("api_auth_sites") else {
        return;
    };
    let c = setup(&s);
    let read = new_token(&s, &c, &["rsim.inventory.read"]);
    let collect = new_token(&s, &c, &["rsim.inventory.collect"]);
    let write = new_token(&s, &c, &["rsim.inventory.write"]);
    let status = |r: Request, token: &str| handle(&s, &bearer(r, token)).status;
    let list = || req("GET", "/v1/inventory/sites");
    let put = || with_body(req("PUT", "/v1/inventory/sites/ams"), json!({}));
    let delete = || req("DELETE", "/v1/inventory/sites/ams");
    let import = || req("POST", "/v1/inventory/devices/ih/import-sites");

    assert_eq!(status(list(), &read), 200);
    assert_eq!(status(list(), &collect), 403);
    for token in [&read, &collect] {
        assert_eq!(status(put(), token), 403);
        assert_eq!(status(delete(), token), 403);
        assert_eq!(status(import(), token), 403);
    }
    assert_eq!(status(put(), &write), 200);
    assert_eq!(status(import(), &write), 404);
    assert_eq!(status(delete(), &write), 200);
}
