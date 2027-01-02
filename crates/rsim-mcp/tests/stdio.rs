//! The MCP tools work over stdio with the two protocol revisions, the
//! answers are equal to the answers of `rsim`, and the server writes
//! nothing.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

const TOPOLOGIES: [&str; 8] = [
    "mini-enterprise",
    "edge-dnat",
    "ecmp",
    "routing-loop",
    "hairpin",
    "chain",
    "leaf-spine",
    "equinix-fabric",
];

/// An empty folder for one test, below the temporary folder of cargo.
#[allow(clippy::disallowed_methods)]
fn empty_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-mcp-{name}"));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[allow(clippy::disallowed_methods)]
fn remove_dir(dir: &Path) {
    std::fs::remove_dir(dir).unwrap();
}

/// Runs the server in `dir` with `dir` as the temporary folder, sends the
/// messages and gives the response lines.
fn session(dir: &Path, messages: &[Value]) -> Vec<Value> {
    session_with(dir, &[], messages)
}

/// [`session`] with server arguments.
fn session_with(dir: &Path, args: &[&str], messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsim-mcp"))
        .args(args)
        .current_dir(dir)
        .env("TMPDIR", dir)
        .env("TMP", dir)
        .env("TEMP", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("rsim-mcp starts");
    {
        let mut stdin = child.stdin.take().unwrap();
        for m in messages {
            let line = serde_json::to_string(m).unwrap();
            stdin.write_all(line.as_bytes()).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.is_empty() || text.ends_with('\n'));
    text.lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).expect("each stdout line is JSON");
            assert_eq!(v["jsonrpc"], "2.0", "{l}");
            v
        })
        .collect()
}

/// Runs the server in `dir`, sends each line of bytes as it is and gives
/// the response lines.
fn raw_session(dir: &Path, lines: &[Vec<u8>]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsim-mcp"))
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for l in lines {
            stdin.write_all(l).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn stored(topology: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsim-cli/tests/golden")
        .join(format!("{topology}.json"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The arguments of `path_query` from the query of a stored answer.
fn stored_args(topology: &str) -> Value {
    let v: Value = serde_json::from_str(&stored(topology)).unwrap();
    let mut args = v["query"].as_object().unwrap().clone();
    args.retain(|_, v| !v.is_null());
    Value::Object(args)
}

fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "rsim-test", "version": "1"}
    })
}

/// A request. With `modern`, the params carry the request metadata.
fn request(id: u64, method: &str, mut params: Value, modern: bool) -> Value {
    if modern {
        params["_meta"] = modern_meta();
    }
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn call(id: u64, tool: &str, args: Value, modern: bool) -> Value {
    request(
        id,
        "tools/call",
        json!({"name": tool, "arguments": args}),
        modern,
    )
}

/// The tool calls of a session, from id 100.
fn tool_calls(modern: bool) -> Vec<Value> {
    let mut m = Vec::new();
    let mut id = 100;
    for t in TOPOLOGIES {
        m.push(call(id, "list_devices", json!({"topology": t}), modern));
        id += 1;
    }
    for t in TOPOLOGIES {
        let mut args = stored_args(t);
        args["form"] = json!("full");
        m.push(call(id, "path_query", args, modern));
        id += 1;
    }
    let mut step = stored_args("edge-dnat");
    step["branch"] = json!(0);
    step["step"] = json!(3);
    m.push(call(id, "explain_step", step.clone(), modern));
    step["reply_of"] = json!(0);
    step["step"] = json!(2);
    m.push(call(id + 1, "explain_step", step, modern));
    let mut bad = stored_args("edge-dnat");
    bad["ingress"] = json!("nobody/eth0");
    m.push(call(id + 2, "path_query", bad, modern));
    let set = stored_args("set-mini-enterprise");
    let mut full = set.clone();
    full["form"] = json!("full");
    m.push(call(id + 3, "set_query", full, modern));
    let mut step = set;
    step["mode"] = json!("set");
    step["branch"] = json!(1);
    step["step"] = json!(7);
    m.push(call(id + 4, "explain_step", step, modern));
    // With no form, a query gives the summary.
    m.push(call(
        id + 5,
        "path_query",
        stored_args("leaf-spine"),
        modern,
    ));
    m.push(call(
        id + 6,
        "set_query",
        stored_args("set-mini-enterprise"),
        modern,
    ));
    m.push(call(id + 7, "list_tables", json!({}), modern));
    m.push(call(
        id + 8,
        "table_query",
        json!({
            "topology": "leaf-spine",
            "table": "fib",
            "verb": "lpm",
            "address": "10.2.0.10",
            "filters": {"device": ["leaf1"]}
        }),
        modern,
    ));
    m.push(call(
        id + 9,
        "table_query",
        json!({"topology": "leaf-spine", "table": "colours"}),
        modern,
    ));
    m.push(call(id + 10, "list_claims", json!({}), modern));
    m.push(call(
        id + 11,
        "run_claim",
        json!({
            "topology": "leaf-spine",
            "claim": "no-unknown",
            "query": {
                "source.ip": "10.1.0.10",
                "destination.ip": "10.3.0.10",
                "network.transport": "udp",
                "destination.port": 53
            }
        }),
        modern,
    ));
    m
}

fn by_id(responses: &[Value], id: u64) -> &Value {
    let mut matching = responses.iter().filter(|r| r["id"] == id);
    let response = matching
        .next()
        .unwrap_or_else(|| panic!("no response {id}"));
    assert!(matching.next().is_none(), "multiple responses for {id}");
    assert_eq!(response["jsonrpc"], "2.0");
    assert_ne!(
        response.get("result").is_some(),
        response.get("error").is_some()
    );
    response
}

/// Link r1-r2 carries the direct path. Losing it changes the next
/// hop without supplying an attachment for the destination host.
fn detour(radius: &Value) {
    let rerouted = radius["causes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["impact"] == "rerouted")
        .collect::<Vec<_>>();
    assert_eq!(rerouted.len(), 1);
    let cause = rerouted[0];
    assert_eq!(cause["before_devices"], json!(["r1", "r2"]));
    assert_eq!(cause["after_devices"], json!(["r1", "r3", "r2"]));
    assert_eq!(cause["function"], "r1/route");
    assert_eq!(cause["after_detail"], "no link on interface Ethernet1/3");
    assert_eq!(
        cause["after_step"]["reason"]["detail"],
        "203.0.113.64/26 (ospf) in VRF default via 198.51.100.6 on Ethernet1/2"
    );
    let packets = cause["packets"]["members"].as_array().unwrap();
    assert_eq!(packets.len(), 1);
    let header = &packets[0]["original"];
    assert_eq!(header["source.ip"]["known"], "203.0.113.10");
    assert_eq!(header["destination.ip"]["known"], "203.0.113.74");
    assert_eq!(header["network.iana_number"]["known"], 6);
    assert_eq!(header["destination.port"]["known"], 22);
}

/// Checks the results of [`tool_calls`].
fn check_tool_results(responses: &[Value], modern: bool) {
    let mut id = 100;
    for t in TOPOLOGIES {
        let r = &by_id(responses, id)["result"];
        assert_eq!(r["isError"], false, "{t}");
        let text = r["content"][0]["text"].as_str().unwrap();
        assert_eq!(r["content"][0]["type"], "text");
        assert_eq!(
            serde_json::from_str::<Value>(text).unwrap(),
            r["structuredContent"]
        );
        assert_eq!(r["structuredContent"]["kind"], "devices");
        assert_eq!(r["structuredContent"]["topology"], t);
        let twin = rsim_cli::commands::load(t).unwrap();
        assert_eq!(
            text,
            rsim_cli::json::to_text(&rsim_cli::commands::devices(t, &twin), false)
        );
        assert_eq!(r.get("resultType").is_some(), modern);
        id += 1;
    }
    for t in TOPOLOGIES {
        let r = &by_id(responses, id)["result"];
        assert_eq!(r["isError"], false, "{t}");
        let text = r["content"][0]["text"].as_str().unwrap();
        assert_eq!(
            format!("{text}\n"),
            stored(t),
            "{t}: the text item differs from rsim path"
        );
        assert_eq!(
            serde_json::from_str::<Value>(text).unwrap(),
            r["structuredContent"]
        );
        id += 1;
    }
    let answer: Value = serde_json::from_str(&stored("edge-dnat")).unwrap();
    let r = &by_id(responses, id)["result"]["structuredContent"];
    assert_eq!(r["kind"], "step");
    assert_eq!(r["trace_step"], answer["answer"]["branches"][0]["steps"][3]);
    let r = &by_id(responses, id + 1)["result"]["structuredContent"];
    assert_eq!(r["reply_of"], 0);
    assert_eq!(
        r["trace_step"],
        answer["answer"]["replies"][0]["answer"]["branches"][0]["steps"][2]
    );
    let r = &by_id(responses, id + 2)["result"];
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["kind"], "error");
    assert_eq!(r["structuredContent"]["error"]["code"], "unknown_ingress");
    let r = &by_id(responses, id + 3)["result"];
    assert_eq!(r["isError"], false);
    let text = r["content"][0]["text"].as_str().unwrap();
    assert_eq!(format!("{text}\n"), stored("set-mini-enterprise"));
    let set: Value = serde_json::from_str(&stored("set-mini-enterprise")).unwrap();
    let r = &by_id(responses, id + 4)["result"]["structuredContent"];
    assert_eq!(r["kind"], "step");
    assert_eq!(r["trace_step"], set["answer"]["branches"][1]["steps"][7]);
    let r = &by_id(responses, id + 7)["result"]["structuredContent"];
    assert_eq!(r["kind"], "tables");
    assert!(
        r["tables"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "fib")
    );
    let r = &by_id(responses, id + 8)["result"]["structuredContent"];
    assert_eq!(r["kind"], "table_rows", "{r}");
    assert_eq!(r["rows"][0][2], "10.2.0.0/24");
    assert_eq!(r["rows"][0][5], json!(["192.0.2.2@nve1"]));
    let r = &by_id(responses, id + 9)["result"];
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["error"]["code"], "unknown_table");
    let r = &by_id(responses, id + 10)["result"]["structuredContent"];
    assert_eq!(r["kind"], "claims");
    let r = &by_id(responses, id + 11)["result"]["structuredContent"];
    assert_eq!(r["kind"], "claim", "{r}");
    assert_eq!(r["result"], "confirmed", "{r}");
    for (n, file) in [
        (5, "leaf-spine.summary"),
        (6, "set-mini-enterprise.summary"),
    ] {
        let r = &by_id(responses, id + n)["result"];
        assert_eq!(r["isError"], false, "{file}");
        let text = r["content"][0]["text"].as_str().unwrap();
        assert_eq!(format!("{text}\n"), stored(file), "{file}");
    }
}

fn check_tools_list(r: &Value) {
    let tools = r["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "list_devices",
            "path_query",
            "set_query",
            "explain_step",
            "list_tables",
            "table_query",
            "search",
            "list_claims",
            "run_claim",
            "get_topology",
            "impact_report",
            "blast_radius",
            "sweep"
        ]
    );
    for t in tools {
        assert!(t["description"].is_string());
        assert_eq!(t["inputSchema"]["type"], "object");
        assert_eq!(t["outputSchema"]["type"], "object");
        assert_eq!(t["inputSchema"]["additionalProperties"], false);
        let properties = t["inputSchema"]["properties"].as_object().unwrap();
        let required = t["inputSchema"]["required"].as_array().cloned();
        for name in required.unwrap_or_default().iter() {
            let name = name.as_str().unwrap();
            assert!(
                properties.contains_key(name),
                "{}: the required name {name} is not in properties",
                t["name"]
            );
        }
        for (name, p) in properties {
            assert!(
                p["description"].is_string(),
                "{}: {name} has no description",
                t["name"]
            );
        }
    }
}

/// Checks that each argument of a call of `tool` is in the input schema of
/// the tool, with the JSON type of the schema where the schema states one.
/// Checks that the arguments of a call are valid against the input schema
/// that the tool list gives.
fn check_args_in_schema(list: &Value, tool: &str, args: &Value) {
    let t = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == tool)
        .unwrap_or_else(|| panic!("no tool {tool}"));
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler
        .add_resource("urn:rsim:input", t["inputSchema"].clone())
        .unwrap();
    let idx = compiler.compile("urn:rsim:input", &mut schemas).unwrap();
    if let Err(e) = schemas.validate(args, idx) {
        panic!("{tool}: the arguments are not valid against the input schema: {e}");
    }
}

/// Checks that the structured content of a result is valid against the
/// output schema that the tool list gives.
fn check_output_in_schema(list: &Value, tool: &str, out: &Value) {
    let t = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == tool)
        .unwrap_or_else(|| panic!("no tool {tool}"));
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler
        .add_resource("urn:rsim:output", t["outputSchema"].clone())
        .unwrap();
    let idx = compiler.compile("urn:rsim:output", &mut schemas).unwrap();
    if let Err(e) = schemas.validate(out, idx) {
        panic!("{tool}: the result is not valid against the output schema: {e}");
    }
}

#[test]
fn each_call_matches_the_listed_input_schema() {
    let dir = empty_dir("schema");
    let step = json!({
        "topology": "mini-enterprise",
        "source.ip": "172.31.10.20",
        "destination.ip": "10.20.0.53",
        "network.transport": "udp",
        "destination.port": 53,
        "branch": 0,
        "step": 7
    });
    let mut messages = vec![
        request(1, "server/discover", json!({}), true),
        request(2, "tools/list", json!({}), true),
        call(3, "explain_step", step.clone(), true),
    ];
    let calls = tool_calls(true);
    messages.extend(calls.iter().cloned());
    let responses = session(&dir, &messages);

    let list = &by_id(&responses, 2)["result"];
    check_tools_list(list);
    assert_eq!(list["tools"][3]["name"], "explain_step");
    let schema = &list["tools"][3]["inputSchema"];
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler
        .add_resource("urn:rsim:step", schema.clone())
        .unwrap();
    let idx = compiler.compile("urn:rsim:step", &mut schemas).unwrap();
    for (field, wrong) in [
        ("branch", json!("0")),
        ("step", json!(false)),
        ("mode", json!("walk")),
    ] {
        let mut bad = step.clone();
        bad[field] = wrong;
        assert!(schemas.validate(&bad, idx).is_err(), "{bad}");
    }
    let explain = &schema["properties"];
    for name in ["branch", "step"] {
        assert_eq!(explain[name]["type"], "integer", "{name}");
    }
    assert_eq!(explain["reply_of"]["type"], json!(["integer", "null"]));
    assert_eq!(schema["$defs"]["QueryMode"]["enum"], json!(["path", "set"]));
    check_args_in_schema(list, "explain_step", &step);
    for c in &calls {
        let p = &c["params"];
        let tool = p["name"].as_str().unwrap();
        check_args_in_schema(list, tool, &p["arguments"]);
        let r = &by_id(&responses, c["id"].as_u64().unwrap())["result"];
        check_output_in_schema(list, tool, &r["structuredContent"]);
    }

    let r = &by_id(&responses, 3)["result"];
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["kind"], "step");
    let result = &r["structuredContent"];
    assert_eq!(result["branch"], 0);
    assert_eq!(result["step"], 7);
    assert_eq!(result["trace_step"]["function"], "fra01-fgt-01/policy");
    assert_eq!(result["trace_step"]["reason"]["code"], "permitted");
    assert_eq!(result["trace_step"]["outcome"]["next"], "fra01-fgt-01/snat");
    let mut args = step.as_object().unwrap().clone();
    args.remove("branch");
    args.remove("step");
    let q = rsim_cli::args::query(&args, &[]).unwrap();
    let twin = rsim_cli::commands::load("mini-enterprise").unwrap();
    let answer = rsim_cli::json::to_text(&rsim_cli::commands::path(&q, &twin).unwrap(), false);
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        r["structuredContent"]["trace_step"],
        answer["answer"]["branches"][0]["steps"][7]
    );

    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "rsim-mcp wrote a file"
    );
    remove_dir(&dir);
}

#[test]
fn tools_work_over_stdio_with_discover_and_request_metadata() {
    let dir = empty_dir("modern");
    let mut messages = vec![
        request(1, "server/discover", json!({}), true),
        request(2, "tools/list", json!({}), true),
    ];
    messages.extend(tool_calls(true));
    let responses = session(&dir, &messages);
    assert_eq!(responses.len(), messages.len());

    let d = &by_id(&responses, 1)["result"];
    assert_eq!(d["resultType"], "complete");
    assert_eq!(d["supportedVersions"], json!(["2026-07-28", "2025-11-25"]));
    assert_eq!(d["capabilities"], json!({"tools": {"listChanged": false}}));
    assert_eq!(
        d["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "rsim-mcp"
    );
    assert_eq!(d["ttlMs"], 3_600_000);
    assert_eq!(d["cacheScope"], "public");

    let l = &by_id(&responses, 2)["result"];
    assert_eq!(l["resultType"], "complete");
    assert_eq!(l["ttlMs"], 3_600_000);
    assert_eq!(l["cacheScope"], "public");
    check_tools_list(l);
    check_tool_results(&responses, true);

    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "rsim-mcp wrote a file"
    );
    remove_dir(&dir);
}

#[test]
fn tools_work_over_stdio_with_initialize() {
    let dir = empty_dir("legacy");
    let mut messages = vec![
        request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "rsim-test", "version": "1"}
            }),
            false,
        ),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        request(2, "ping", json!({}), false),
        request(3, "tools/list", json!({}), false),
    ];
    messages.extend(tool_calls(false));
    messages.push(request(4, "server/discover", json!({}), true));
    messages.push(request(5, "tools/list", json!({}), true));
    let responses = session(&dir, &messages);
    assert_eq!(
        responses.len(),
        messages.len() - 1,
        "a notification has no response"
    );

    let i = &by_id(&responses, 1)["result"];
    assert_eq!(i["protocolVersion"], "2025-11-25");
    assert_eq!(i["capabilities"], json!({"tools": {"listChanged": false}}));
    assert_eq!(i["serverInfo"]["name"], "rsim-mcp");
    assert_eq!(by_id(&responses, 2)["result"], json!({}));
    let l = &by_id(&responses, 3)["result"];
    assert!(l.get("resultType").is_none());
    assert!(l.get("ttlMs").is_none());
    assert!(l.get("cacheScope").is_none());
    check_tools_list(l);
    check_tool_results(&responses, false);
    assert_eq!(
        by_id(&responses, 4)["error"]["code"],
        -32601,
        "server/discover is not a method after initialize"
    );
    let l = &by_id(&responses, 5)["result"];
    assert!(
        l.get("resultType").is_none(),
        "_meta is ignored after initialize"
    );
    check_tools_list(l);

    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "rsim-mcp wrote a file"
    );
    remove_dir(&dir);
}

#[test]
fn initialize_with_another_revision_gets_2025_11_25() {
    let dir = empty_dir("other-revision");
    let r = session(
        &dir,
        &[request(
            1,
            "initialize",
            json!({"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "rsim-test", "version": "1"}}),
            false,
        )],
    );
    assert_eq!(r[0]["result"]["protocolVersion"], "2025-11-25");
    remove_dir(&dir);
}

#[test]
fn protocol_faults_give_json_rpc_errors() {
    let dir = empty_dir("faults");
    let meta_old = json!({
        "io.modelcontextprotocol/protocolVersion": "2025-11-25",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let lines = [
        "not json".to_string(),
        "[1,2]".to_string(),
        r#"{"jsonrpc":"2.0","id":1,"method":"resources/list","params":{}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#.to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list",
               "params": {"_meta": meta_old}})
        .to_string(),
        call(4, "no_such_tool", json!({}), true).to_string(),
        call(5, "path_query", json!({"topology": "ecmp"}), true).to_string(),
        request(6, "ping", json!({}), true).to_string(),
    ];
    let mut bytes: Vec<Vec<u8>> = lines.iter().map(|l| l.clone().into_bytes()).collect();
    bytes.insert(1, vec![0xff, 0xfe]);
    let r = raw_session(&dir, &bytes);
    assert_eq!(r.len(), bytes.len());
    for (i, response) in r.iter().enumerate() {
        let expected = if i < 3 { Value::Null } else { json!(i - 2) };
        assert_eq!(response.get("id"), Some(&expected), "{response}");
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response.get("result").is_some(), i == 7);
        assert_eq!(response.get("error").is_some(), i != 7);
    }
    assert_eq!(r[0]["error"]["code"], -32700);
    assert_eq!(r[0]["id"], Value::Null);
    assert_eq!(r[1]["error"]["code"], -32700, "a line that is not UTF-8");
    assert_eq!(r[2]["error"]["code"], -32600);
    assert_eq!(r[3]["error"]["code"], -32601);
    assert_eq!(r[4]["error"]["code"], -32602);
    assert_eq!(r[5]["error"]["code"], -32022);
    assert_eq!(
        r[5]["error"]["data"],
        json!({"supported": ["2026-07-28"], "requested": "2025-11-25"})
    );
    assert_eq!(r[6]["error"]["code"], -32602);
    assert_eq!(r[7]["result"]["isError"], true);
    assert_eq!(
        r[7]["result"]["structuredContent"]["error"]["code"],
        "invalid_query"
    );
    assert_eq!(
        r[8]["error"]["code"], -32601,
        "ping is not a method of 2026-07-28"
    );
    remove_dir(&dir);
}

use rsim_test_support::fixture_store;

#[test]
fn the_store_topology_answers_a_path_query_and_writes_nothing() {
    let (_root, data) = fixture_store::temporary();
    let before = files(&data);
    let dir = empty_dir("store");
    let folder = data.display().to_string();
    let args = json!({
        "topology": "store",
        "source.ip": "192.0.2.70",
        "destination.ip": "192.0.2.50",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 8123,"form":"full"
    });
    let messages = vec![
        request(1, "server/discover", json!({}), true),
        request(2, "tools/list", json!({}), true),
        call(3, "path_query", args, true),
        call(
            4,
            "list_devices",
            json!({"topology": "store:/elsewhere"}),
            true,
        ),
    ];
    let r = session_with(&dir, &["--store", &folder], &messages);
    let tools = by_id(&r, 2)["result"]["tools"].as_array().unwrap();
    let names = tools[1]["inputSchema"]["properties"]["topology"]["enum"].to_string();
    assert!(names.contains("\"store\""), "{names}");
    let answer = &by_id(&r, 3)["result"]["structuredContent"]["answer"];
    let branches = answer["branches"].as_array().unwrap();
    assert_eq!(branches.len(), 1, "{answer}");
    assert_eq!(branches[0]["verdict"]["kind"], "deliver");
    assert_eq!(
        branches[0]["verdict"]["destination"]["endpoint"],
        "h1-005351"
    );
    assert!(
        branches[0]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["function"] == "r1/handoff/eth0"),
        "{:?}",
        branches[0]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| &s["function"])
            .collect::<Vec<_>>()
    );
    assert_eq!(files(&data), before);
    assert_eq!(by_id(&r, 4)["result"]["isError"], true);
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "the server wrote a file"
    );
    remove_dir(&dir);
}

#[test]
fn unknown_topology_devices_reject_the_whole_stdio_filter() {
    let dir = empty_dir("unknown-topology-devices");
    let view = |id, devices: &[&str]| {
        call(
            id,
            "get_topology",
            json!({"topology":"leaf-spine", "layers":["physical"], "devices":devices}),
            true,
        )
    };
    let responses = session(
        &dir,
        &[
            view(1, &["leaf1"]),
            view(2, &["missing"]),
            view(3, &["leaf1", "missing"]),
            view(4, &["leaf1"]),
        ],
    );
    remove_dir(&dir);
    for id in [1, 4] {
        let result = &by_id(&responses, id)["result"];
        assert_eq!(result["isError"], false, "{result}");
        let nodes = result["structuredContent"]["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["id"], "leaf1");
    }
    for id in [2, 3] {
        let result = &by_id(&responses, id)["result"];
        assert_eq!(result["isError"], true, "{result}");
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "invalid_filter"
        );
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn candidate_and_regression_are_independent_over_stdio() {
    for unknown in [true, false] {
        let root = empty_dir(if unknown {
            "impact-unknown"
        } else {
            "impact-fail"
        });
        let (data, suites, scenarios) = (
            root.join("data"),
            root.join("suites"),
            root.join("scenarios"),
        );
        std::fs::create_dir_all(&suites).unwrap();
        let (claim, gate, edit, class) = if unknown {
            fixture_store::write_triangle_unread(&data);
            (
                "reachable",
                "unknown",
                json!({"kind":"merge-snippet","device":"r1","section":"config",
                "text":"ip access-list CLIENT-IN\n  5 deny tcp any any\n"}),
                "changed",
            )
        } else {
            fixture_store::write_triangle(&data);
            (
                "isolated",
                "pass",
                json!({"kind":"state","text":"link-down r1:Ethernet1/1"}),
                "rerouted",
            )
        };
        let query = json!({"ingress":"r1/Ethernet1/3","source.ip":"203.0.113.10",
            "destination.ip":"203.0.113.65","network.transport":"tcp","source.port":40000,"destination.port":22});
        let suite = json!({"rsim_suite":1, "name":"check", "assertions":[{"name":"office","claim":claim,"query":query}]});
        std::fs::write(suites.join("check.json"), suite.to_string()).unwrap();
        let mut path = query.clone();
        path["topology"] = json!("store");
        path["form"] = json!("full");
        let mut candidate = path.clone();
        candidate["scenario"] = json!("edit");
        let messages = [
            request(1, "server/discover", json!({}), true),
            call(2, "create_scenario", json!({"scenario":"edit"}), true),
            call(
                3,
                "add_layer",
                json!({"scenario":"edit","edits":[edit]}),
                true,
            ),
            call(
                4,
                "impact_report",
                json!({"topology":"store","scenario":"edit"}),
                true,
            ),
            call(5, "path_query", path, true),
            call(6, "path_query", candidate, true),
        ];
        let args = [
            "--store",
            data.to_str().unwrap(),
            "--scenarios",
            scenarios.to_str().unwrap(),
            "--suites",
            suites.to_str().unwrap(),
        ];
        let response = session_with(&root, &args, &messages);
        for id in 2..=6 {
            assert_eq!(
                by_id(&response, id)["result"]["isError"],
                false,
                "{response:?}"
            );
        }
        let v = &by_id(&response, 4)["result"]["structuredContent"];
        assert_eq!(v["candidate"], "fail");
        assert_eq!(v["regression"], gate);
        assert_eq!(v["forwarding"][0]["changes"], json!([class]));
        for (id, key) in [(5, "against"), (6, "twin")] {
            let path = &by_id(&response, id)["result"]["structuredContent"];
            assert_eq!(path["twin"]["id"], v[key]["id"]);
            let branches = path["answer"]["branches"].as_array().unwrap();
            assert_eq!(branches.len(), 1);
            let b = &branches[0];
            if unknown {
                let step = b["steps"].as_array().unwrap().last().unwrap();
                assert_eq!(step["function"], "r1/acl-in/Ethernet1/3");
                let (kind, code, detail) = if id == 5 {
                    (
                        "unknown",
                        "match_unknown",
                        "rule members not known: address group OFFICE, ACL r1:acl:CLIENT-IN rule CLIENT-IN/10, line 27",
                    )
                } else {
                    (
                        "drop",
                        "denied",
                        "denied, ACL r1:acl:CLIENT-IN rule CLIENT-IN/5, line 27",
                    )
                };
                assert_eq!(b["verdict"]["kind"], kind);
                assert_eq!(step["reason"]["code"], code);
                assert_eq!(step["reason"]["detail"], detail);
                assert_eq!(step["provenance"][1]["first_line"], 27);
                assert_eq!(step["provenance"][1]["last_line"], 27);
                let file = step["provenance"][1]["file"].as_str().unwrap();
                if id == 5 {
                    assert!(file.starts_with("r1/config@"));
                } else {
                    assert_eq!(file, "layer 1: merge-snippet r1/config");
                }
            } else {
                assert_eq!(b["verdict"]["kind"], "deliver");
                let devices = if id == 5 {
                    vec!["r1", "r2"]
                } else {
                    vec!["r1", "r3", "r2"]
                };
                assert_eq!(path_devices(path), devices);
            }
        }
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn sweep_previews_and_refuses_before_execution_over_stdio() {
    let dir = empty_dir("sweep-contract");
    let data = dir.join("data");
    fixture_store::write_sweep_links(&data);
    let cases = fixture_store::sweep_cases(64, 1024);
    let messages: Vec<_> = cases.iter().enumerate().map(|(i,c)| {
        let mut body = json!({"topology":"store","unit":c.unit, "preview":c.preview,"ingress":c.ingress(),
            "source.ip":"203.0.113.10","destination.ip":"203.0.113.74","network.transport":"tcp","destination.port":22});
        if c.scope { body["links"] = json!(["r1:port-channel10"]); }
        if let Some(n) = c.depth { body["depth"] = json!(n); }
        if let Some(n) = c.members { body["members"] = json!(n); }
        call(i as u64 + 1, "sweep", body, true)
    }).collect();
    let responses = session_with(&dir, &["--store", &data.display().to_string()], &messages);
    assert_eq!(responses.len(), cases.len());
    for (i, c) in cases.into_iter().enumerate() {
        let r = &by_id(&responses, i as u64 + 1)["result"];
        let v = &r["structuredContent"];
        assert_eq!(r["isError"], c.expected.is_err(), "{i}: {r}");
        match c.expected {
            Err(why) => {
                assert_eq!(v["error"]["code"], "invalid_query");
                assert!(
                    v["error"]["detail"].as_str().unwrap().contains(&why),
                    "{i}: {r}"
                );
                assert!(v.get("members").is_none());
            }
            Ok(count) => {
                let rows = v["members"].as_array().unwrap();
                if c.preview {
                    assert!(rows.is_empty());
                    assert_eq!(v["combinations"], count, "{i}: {v}");
                } else {
                    assert_eq!(rows.len(), count);
                    assert_eq!(rows[0]["result"], "unknown", "{v}");
                    assert_eq!(rows[0]["changed"], json!([]));
                    assert_eq!(rows[0]["paths"], json!({"added":0,"removed":0,"changed":0}));
                    for side in ["before", "after"] {
                        assert_eq!(rows[0]["symmetry"][side], "unknown");
                    }
                    assert_eq!(v["completion"]["requested"], count);
                    assert_eq!(v["completion"]["completed"], count);
                    assert_eq!(v["completion"]["refused"], 0);
                    if c.unit == "logical" {
                        assert_eq!(rows[0]["layer"], "link-down r1:port-channel10");
                    }
                    if c.depth == Some(2) {
                        assert_eq!(
                            rows[0]["layers"],
                            json!(["link-down r1:Ethernet1/4", "link-down r1:Ethernet1/5"])
                        );
                    }
                }
            }
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_failed_initial_store_build_has_no_served_snapshot_over_stdio() {
    let dir = empty_dir("first-build-error");
    let data = triangle_data("first-build-error");
    fixture_store::write_broken_snapshot(&data);
    let r = session_with(
        &dir,
        &["--store", &data.display().to_string()],
        &[
            request(1, "server/discover", json!({}), true),
            call(2, "list_devices", json!({"topology":"store"}), true),
            call(3, "list_devices", json!({"topology":"leaf-spine"}), true),
        ],
    );
    let result = &by_id(&r, 2)["result"];
    assert_eq!(result["isError"], true, "{result}");
    assert_eq!(result["structuredContent"]["error"]["code"], "store");
    assert!(result["structuredContent"].get("freshness").is_none());
    assert!(result["_meta"].get("rsim/freshness").is_none());
    assert_eq!(by_id(&r, 3)["result"]["isError"], false);
    std::fs::remove_dir_all(data).unwrap();
    remove_dir(&dir);
}

fn topology_filters_reject_unpublished_argument_forms_over_stdio() {
    let dir = empty_dir("topology-filters");
    let mut messages = vec![call(
        1,
        "get_topology",
        json!({"topology":"leaf-spine", "devices":["leaf1"]}),
        true,
    )];
    for (i, key) in ["device", "layer", "format", "down", "scenario"]
        .into_iter()
        .enumerate()
    {
        let mut args = json!({"topology":"leaf-spine"});
        args[key] = json!("leaf1");
        messages.push(call(i as u64 + 2, "get_topology", args, true));
    }
    let responses = session(&dir, &messages);
    remove_dir(&dir);
    assert_eq!(by_id(&responses, 1)["result"]["isError"], false);
    for id in 2..=6 {
        let result = &by_id(&responses, id)["result"];
        assert_eq!(result["isError"], true, "{id} {result}");
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "invalid_query"
        );
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn safe_section_and_rule_diagnostics_reach_stdio() {
    let dir = empty_dir("safe-rule-diagnostic");
    let data = dir.join("data");
    fixture_store::write_triangle_unread(&data);
    let messages = [
        request(1, "server/discover", json!({}), true),
        call(2, "list_devices", json!({"topology":"store"}), true),
        call(
            3,
            "path_query",
            json!({
                "topology":"store","ingress":"r1/Ethernet1/3","source.ip":"203.0.113.10",
                "destination.ip":"203.0.113.65","network.transport":"tcp","source.port":40000,
                "destination.port":22,"reply":false,"form":"full",
            }),
            true,
        ),
        call(
            4,
            "path_query",
            json!({
                "topology":"store","ingress":"r1/Ethernet1/3","source.ip":"203.0.113.10",
                "destination.ip":"203.0.113.65","network.transport":"udp","source.port":40000,
                "destination.port":22,"reply":false,"form":"full",
            }),
            true,
        ),
    ];
    let r = session_with(&dir, &["--store", &data.display().to_string()], &messages);
    assert!(
        !serde_json::to_string(&r)
            .unwrap()
            .contains("PRIVATE-PARSER-MARKER")
    );
    let devices = &by_id(&r, 2)["result"]["structuredContent"];
    assert_eq!(devices["freshness"]["failed_devices"], 1);
    let r1 = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device"] == "r1")
        .unwrap();
    assert_eq!(r1["collection"]["failed_sections"][0]["state"], "unread");
    assert_eq!(r1["collection"]["failed_sections"][0]["section"], "vlans");
    let answer = &by_id(&r, 3)["result"]["structuredContent"];
    assert!(answer.to_string().contains("address group OFFICE"));
    let config_file = format!("r1/config@{:.12}", fixture_store::config_hash(&data, "r1"));
    let first_rule = fixture_store::triangle_config("r1").lines().count() + 3;
    assert!(answer.to_string().contains(&config_file));
    for (id, detail) in [(3, "address group OFFICE"), (4, "CLIENT-IN/20")] {
        let response = &by_id(&r, id)["result"]["structuredContent"];
        assert_eq!(response["twin"]["id"], answer["twin"]["id"]);
        let branches = response["answer"]["branches"].as_array().unwrap();
        assert!(!branches.is_empty());
        for branch in branches {
            let acl = branch["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| step["function"] == "r1/acl-in/Ethernet1/3")
                .unwrap();
            assert!(acl["reason"]["detail"].as_str().unwrap().contains(detail));
            assert!(
                acl["provenance"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|span| span["file"] == config_file
                        && span["first_line"] == first_rule + usize::from(id == 4)
                        && span["last_line"] == span["first_line"]),
                "{acl}"
            );
            if id == 3 {
                assert_eq!(acl["reason"]["code"], "match_unknown");
                assert_eq!(branch["verdict"]["kind"], "unknown");
            } else {
                assert_eq!(acl["reason"]["code"], "permitted");
                assert_eq!(branch["verdict"]["kind"], "deliver");
            }
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn catalog_tools_reject_unknown_arguments_over_stdio() {
    crate::cases::check!(
        catalog_tools_reject_unknown_arguments_over_stdio_case,
        topology_filters_reject_unpublished_argument_forms_over_stdio,
    );
}

fn catalog_tools_reject_unknown_arguments_over_stdio_case() {
    let dir = empty_dir("catalog-arguments");
    let responses = session(
        &dir,
        &[
            call(
                1,
                "list_tables",
                json!({"topology":"leaf-spine","device":"leaf1"}),
                true,
            ),
            call(2, "list_claims", json!({"x":1}), true),
            call(3, "list_tables", json!({}), true),
            call(4, "list_claims", json!({}), true),
            call(
                5,
                "get_topology",
                json!({"topology":"leaf-spine", "devices":["leaf1"]}),
                true,
            ),
            call(
                6,
                "get_topology",
                json!({"topology":"leaf-spine", "device":["leaf1"]}),
                true,
            ),
        ],
    );
    remove_dir(&dir);
    for id in [3, 4, 5] {
        let r = &by_id(&responses, id)["result"];
        assert_eq!(r["isError"], false, "{r}");
    }
    for id in [6, 1, 2] {
        let r = &by_id(&responses, id)["result"];
        assert_eq!(r["isError"], true, "request {id}");
        assert_eq!(r["structuredContent"]["error"]["code"], "invalid_query");
    }
}

/// The devices of the steps of the one branch of a full path answer, each
/// once in order.
fn path_devices(v: &Value) -> Vec<String> {
    let branches = v["answer"]["branches"].as_array().unwrap();
    assert_eq!(branches.len(), 1, "{v:#}");
    let mut out: Vec<String> = Vec::new();
    for s in branches[0]["steps"].as_array().unwrap() {
        let d = s["function"].as_str().unwrap().split('/').next().unwrap();
        if out.last().map(String::as_str) != Some(d) {
            out.push(d.to_string());
        }
    }
    out
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_argument_down_gives_the_scenario_answer_and_its_layers() {
    let data = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-mcp-scenario-data");
    let _ = std::fs::remove_dir_all(&data);
    fixture_store::write_triangle(&data);
    let dir = empty_dir("scenario");
    let folder = data.display().to_string();
    let query = json!({
        "topology": "store",
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
        "reply": false,
        "form": "full"
    });
    let mut down = query.clone();
    down["down"] = json!(["r1:Ethernet1/1"]);
    let mut claim_query = query.as_object().unwrap().clone();
    claim_query.remove("topology");
    claim_query.remove("form");
    let messages = vec![
        request(1, "server/discover", json!({}), true),
        request(2, "tools/list", json!({}), true),
        call(3, "path_query", query.clone(), true),
        call(4, "path_query", down.clone(), true),
        call(
            5,
            "table_query",
            json!({
                "topology": "store",
                "table": "fib",
                "filters": {"device": ["r1"]},
                "down": ["r1:Ethernet1/1"]
            }),
            true,
        ),
        call(
            6,
            "run_claim",
            json!({
                "topology": "store",
                "claim": "no-unknown",
                "query": claim_query,
                "down": ["r1:Ethernet1/1"]
            }),
            true,
        ),
        call(
            7,
            "path_query",
            json!({
                "topology": "leaf-spine",
                "source.ip": "10.1.0.10",
                "destination.ip": "10.3.0.10",
                "down": ["leaf1:eth1"]
            }),
            true,
        ),
        call(
            8,
            "path_query",
            json!({
                "topology": "store",
                "source.ip": "203.0.113.10",
                "destination.ip": "203.0.113.74",
                "down": "r1:Ethernet1/1"
            }),
            true,
        ),
        call(9, "path_query", down.clone(), true),
    ];
    let r = session_with(&dir, &["--store", &folder], &messages);
    let list = &by_id(&r, 2)["result"];
    check_tools_list(list);
    for t in list["tools"].as_array().unwrap() {
        let layered = [
            "path_query",
            "set_query",
            "explain_step",
            "table_query",
            "search",
            "run_claim",
            "impact_report",
            "blast_radius",
            "sweep",
        ]
        .contains(&t["name"].as_str().unwrap());
        let p = &t["inputSchema"]["properties"]["down"];
        assert_eq!(p.is_object(), layered, "{}", t["name"]);
    }
    check_args_in_schema(list, "path_query", &down);

    let base = &by_id(&r, 3)["result"]["structuredContent"];
    assert_eq!(base["twin"]["layers"], json!([]));
    assert_eq!(path_devices(base), ["r1", "r2"]);

    let result = &by_id(&r, 4)["result"];
    assert_eq!(result["isError"], false, "{result}");
    let v = &result["structuredContent"];
    assert_eq!(v["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    let snapshot = base["twin"]["id"].as_str().unwrap();
    assert_eq!(v["twin"]["base"], snapshot);
    let id = v["twin"]["id"].as_str().unwrap();
    assert!(id.starts_with(&format!("{snapshot}~~")), "{id}");
    assert_eq!(path_devices(v), ["r1", "r3", "r2"]);
    assert!(
        v.to_string().contains("layer 1: link-down r1:Ethernet1/1"),
        "{v:#}"
    );
    // The answer is the answer of `rsim` on the same scenario.
    let mut args = query.as_object().unwrap().clone();
    args.remove("form");
    let q = rsim_cli::args::query(&args, &[]).unwrap();
    let twin =
        rsim_cli::commands::load_with(&format!("store:{folder}"), &["r1:Ethernet1/1".to_string()])
            .unwrap();
    let text = rsim_cli::json::to_text(&rsim_cli::commands::path(&q, &twin).unwrap(), false);
    assert_eq!(result["content"][0]["text"], text.as_str());
    // A second call gives the same bytes.
    assert_eq!(by_id(&r, 9)["result"]["content"], result["content"]);

    let table = &by_id(&r, 5)["result"];
    assert_eq!(table["isError"], false, "{table}");
    let rows = &table["structuredContent"];
    assert_eq!(rows["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    let columns = rows["columns"].as_array().unwrap();
    let at = columns.iter().position(|c| c == "prefix").unwrap();
    let lan: Vec<String> = rows["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r[at] == "203.0.113.64/26")
        .map(Value::to_string)
        .collect();
    assert_eq!(lan.len(), 1, "{rows:#}");
    assert!(lan[0].contains("198.51.100.6@Ethernet1/2"), "{}", lan[0]);
    assert!(!lan[0].contains("@Ethernet1/1"), "{}", lan[0]);
    assert!(
        lan[0].contains("layer 1: link-down r1:Ethernet1/1"),
        "{}",
        lan[0]
    );

    let claim = &by_id(&r, 6)["result"];
    assert_eq!(claim["isError"], false, "{claim}");
    assert_eq!(
        claim["structuredContent"]["twin"]["layers"],
        json!(["link-down r1:Ethernet1/1"])
    );

    let detail = &claim["structuredContent"];
    assert_eq!(detail["twin"]["id"], id);
    assert_eq!(detail["result"], "refuted");
    assert_eq!(
        detail["counts"],
        json!({"confirmed":0,"refuted":2,"unknown":0})
    );
    let witnesses = detail["evidence"].as_array().unwrap();
    assert_eq!(witnesses.len(), 2);
    assert_eq!(
        witnesses[0]["detail"],
        "NoLink: no link on interface Ethernet1/3"
    );
    for answer in [base, v] {
        let branches = answer["answer"]["branches"].as_array().unwrap();
        assert_eq!(branches.len(), 1);
        assert_eq!(branches[0]["verdict"]["kind"], "unknown");
        assert_eq!(branches[0]["verdict"]["reason"]["code"], "no_link");
        assert_eq!(
            branches[0]["verdict"]["reason"]["detail"],
            "no link on interface Ethernet1/3"
        );
    }
    let route = v["answer"]["branches"][0]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["function"] == "r1/route")
        .unwrap();
    assert_eq!(
        route["reason"]["detail"],
        "203.0.113.64/26 (ospf) in VRF default via 198.51.100.6 on Ethernet1/2"
    );
    assert!(
        route["provenance"]
            .as_array()
            .unwrap()
            .iter()
            .any(|span| span["file"] == "layer 1: link-down r1:Ethernet1/1")
    );
    for id in [7, 8] {
        let e = &by_id(&r, id)["result"];
        assert_eq!(e["isError"], true, "{e}");
        assert_eq!(e["structuredContent"]["error"]["code"], "invalid_query");
    }
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "the server wrote a file"
    );
    remove_dir(&dir);
}

/// Each file below `dir` with its bytes.
#[allow(clippy::disallowed_methods)]
fn files(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_scenario_tools_write_only_the_files_of_the_scenario_folder() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-mcp-named");
    let _ = std::fs::remove_dir_all(&root);
    let (data, scenarios) = (root.join("data"), root.join("scenarios"));
    fixture_store::write_triangle(&data);
    let before = files(&data);
    let dir = empty_dir("named-cwd");
    let (folder, named) = (data.display().to_string(), scenarios.display().to_string());
    let query = json!({
        "topology": "store",
        "scenario": "a",
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
        "reply": false,
        "form": "full"
    });
    let layer = json!({
        "scenario": "a",
        "title": "drain",
        "edits": [{"kind": "state", "text": "link-down r1:Ethernet1/1"}]
    });
    let messages = vec![
        request(1, "server/discover", json!({}), true),
        request(2, "tools/list", json!({}), true),
        call(3, "create_scenario", json!({"scenario": "a"}), true),
        call(4, "add_layer", layer, true),
        call(5, "path_query", query, true),
        call(
            6,
            "add_layer",
            json!({"scenario": "a", "edits": [{"kind": "state", "text": "device-down r9"}]}),
            true,
        ),
        call(7, "get_scenario", json!({"scenario": "a"}), true),
        call(
            8,
            "sweep",
            json!({
                "topology": "store",
                "scenario": "a",
                "ingress": "r1/Ethernet1/3",
                "source.ip": "203.0.113.10",
                "destination.ip": "203.0.113.74",
                "network.transport": "tcp",
                "destination.port": 22,
                "links": ["r3:Ethernet1/2"],
            }),
            true,
        ),
        call(
            9,
            "blast_radius",
            json!({"topology":"store","scenario":"a","ingress":"r1/Ethernet1/3",
                "source.ip":"203.0.113.10","destination.ip":"203.0.113.74",
                "network.transport":"tcp","destination.port":22}),
            true,
        ),
    ];
    let args = ["--store", folder.as_str(), "--scenarios", named.as_str()];
    let r = session_with(&dir, &args, &messages);
    let tools = by_id(&r, 2)["result"]["tools"].as_array().unwrap();
    let hint = |name: &str| {
        let t = tools.iter().find(|t| t["name"] == name);
        t.unwrap_or_else(|| panic!("no tool {name}"))["annotations"]["readOnlyHint"].clone()
    };
    assert_eq!(tools.len(), 22);
    for name in ["list_scenarios", "get_scenario", "path_query"] {
        assert_eq!(hint(name), true, "{name}");
    }
    for name in [
        "create_scenario",
        "rebase_scenario",
        "revert_scenario",
        "clone_scenario",
        "add_layer",
        "change_layer",
        "delete_layer",
    ] {
        assert_eq!(hint(name), false, "{name}");
    }
    assert!(tools[1]["inputSchema"]["properties"]["scenario"].is_object());
    let created = &by_id(&r, 3)["result"];
    assert_eq!(created["isError"], false, "{created}");
    let added = &by_id(&r, 4)["result"]["structuredContent"];
    let twin = added["twin"]["id"].as_str().unwrap();
    assert!(twin.contains("~a~"), "{twin}");
    assert_eq!(added["layers"][0]["author"], "rsim-mcp");
    let answer = &by_id(&r, 5)["result"]["structuredContent"];
    assert_eq!(answer["twin"]["id"], twin);
    assert_eq!(path_devices(answer), ["r1", "r3", "r2"]);
    let refused = &by_id(&r, 6)["result"];
    assert_eq!(refused["isError"], true);
    assert_eq!(
        refused["structuredContent"]["error"]["code"],
        "layer_conflict"
    );
    let now = &by_id(&r, 7)["result"]["structuredContent"];
    assert_eq!(now["revision"], "r2");
    // The sweep of the scenario twin: the member has the layer of the
    // scenario and its own layer.
    let sweep = &by_id(&r, 8)["result"]["structuredContent"];
    assert_eq!(sweep["twin"]["id"], twin);
    let radius = &by_id(&r, 9)["result"]["structuredContent"];
    assert_eq!(radius["twin"], sweep["twin"]);
    assert_eq!(radius["changed_total"], 0);
    assert_eq!(radius["changed"], json!([]));
    assert_eq!(radius["causes"].as_array().unwrap().len(), 1);
    assert_eq!(
        radius["paths"]["counts"],
        json!({"added":0,"removed":0,"changed":1})
    );
    detour(radius);
    assert_eq!(radius["scenario_view"], sweep["scenario_view"]);
    assert_eq!(
        sweep["scenario_view"],
        json!({"scenario":"a","origin":"workspace","revision":"r2",
        "layers_total":1,"disabled_layers":[]})
    );
    assert_eq!(sweep["completion"]["requested"], 1);
    assert_eq!(sweep["completion"]["refused"], 0);
    assert_eq!(sweep["links_total"], 2);
    assert_eq!(sweep["members"].as_array().unwrap().len(), 1);
    let member = &sweep["members"][0];
    assert_eq!(member["layer"], "link-down r2:Ethernet1/2");
    assert_eq!(member["far"], json!(["r3:Ethernet1/2"]));
    assert_eq!(member["result"], "changed", "{member}");

    assert_eq!(files(&data), before, "the server wrote to the store");
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "the server wrote a file"
    );
    let written: Vec<String> = files(&scenarios)
        .keys()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(written, [".a.lock", "a.json"]);

    // A server with no scenario folder has no scenario tool.
    let list = [request(2, "tools/list", json!({}), true)];
    let r = session_with(&dir, &["--store", folder.as_str()], &list);
    check_tools_list(&by_id(&r, 2)["result"]);
    let tools = by_id(&r, 2)["result"]["tools"].as_array().unwrap();
    assert!(tools[1]["inputSchema"]["properties"]["scenario"].is_null());

    // A scenario folder in the data folder is refused at the start.
    let inside = format!("{folder}/scenarios");
    let out = Command::new(env!("CARGO_BIN_EXE_rsim-mcp"))
        .args(["--store", folder.as_str(), "--scenarios", inside.as_str()])
        .current_dir(&dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(files(&data), before);
    remove_dir(&dir);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_suite_tools_read_the_suite_folder_and_write_nothing() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-mcp-suites");
    let _ = std::fs::remove_dir_all(&root);
    let (data, suites) = (root.join("data"), root.join("suites"));
    fixture_store::write_triangle(&data);
    std::fs::create_dir_all(&suites).unwrap();
    let flow = |dst: &str| {
        json!({
            "ingress": "r1/Ethernet1/3",
            "source.ip": "203.0.113.10",
            "destination.ip": dst,
            "network.transport": "tcp",
            "source.port": 40000,
            "destination.port": 22,
        })
    };
    let suite = json!({
        "rsim_suite": 1,
        "name": "guardrails",
        "assertions": [
            {"name": "to-r2", "claim": "reachable", "query": flow("203.0.113.65")},
            {"name": "bgp-net", "claim": "isolated", "query": flow("192.0.2.130")},
        ]
    });
    std::fs::write(suites.join("guardrails.json"), suite.to_string()).unwrap();
    let before = (files(&data), files(&suites));
    let dir = empty_dir("suites-cwd");
    let (folder, named) = (data.display().to_string(), suites.display().to_string());
    let down = json!(["r1:Ethernet1/1"]);
    let messages = vec![
        request(1, "server/discover", json!({}), true),
        request(2, "tools/list", json!({}), true),
        call(3, "list_suites", json!({}), true),
        call(
            4,
            "run_suite",
            json!({"topology": "store", "suite": "guardrails"}),
            true,
        ),
        call(
            5,
            "run_suite",
            json!({"topology": "store", "suite": "guardrails", "down": down}),
            true,
        ),
        call(
            6,
            "impact_report",
            json!({"topology": "store", "down": down, "limit": 3}),
            true,
        ),
        call(7, "impact_report", json!({"topology": "store"}), true),
        call(
            8,
            "run_suite",
            json!({"topology": "store", "suite": "none"}),
            true,
        ),
        call(
            9,
            "blast_radius",
            json!({
                "topology": "store",
                "ingress": "r1/Ethernet1/3",
                "source.ip": "203.0.113.10",
                "destination.ip": ["203.0.113.74", "192.0.2.130"],
                "network.transport": "tcp",
                "destination.port": 22,
                "down": down,
                "limit": 5,
            }),
            true,
        ),
        call(
            10,
            "sweep",
            json!({
                "topology": "store",
                "ingress": "r1/Ethernet1/3",
                "source.ip": "203.0.113.10",
                "destination.ip": "203.0.113.74",
                "network.transport": "tcp",
                "destination.port": 22,
                "down": down,
                "devices": ["r3"],
            }),
            true,
        ),
        call(
            11,
            "sweep",
            json!({"topology": "store", "ingress": "r1/Ethernet1/3", "members": 2}),
            true,
        ),
        call(
            12,
            "blast_radius",
            json!({"topology": "store", "ingress": "r1/Ethernet1/3"}),
            true,
        ),
        call(
            13,
            "run_suite",
            json!({"topology":"store","suite":"guardrails"}),
            true,
        ),
    ];
    let args = ["--store", folder.as_str(), "--suites", named.as_str()];
    let r = session_with(&dir, &args, &messages);
    let list = &by_id(&r, 2)["result"];
    let tools = list["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 15);
    for name in [
        "list_suites",
        "run_suite",
        "impact_report",
        "blast_radius",
        "sweep",
    ] {
        let t = tools.iter().find(|t| t["name"] == name);
        let t = t.unwrap_or_else(|| panic!("no tool {name}"));
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{name}");
    }
    let result = |id: u64| {
        let v = &by_id(&r, id)["result"];
        assert_eq!(v["isError"], false, "{v}");
        &v["structuredContent"]
    };
    let listed = result(3);
    check_output_in_schema(list, "list_suites", listed);
    assert_eq!(
        listed["suites"],
        json!([{"suite": "guardrails", "assertions": 2}])
    );
    let base = result(4);
    check_output_in_schema(list, "run_suite", base);
    assert_eq!(base["result"], "pass");
    let with_down = result(5);
    assert_eq!(with_down["result"], "unknown");
    assert_eq!(
        with_down["twin"]["layers"],
        json!(["link-down r1:Ethernet1/1"])
    );
    assert_eq!(result(13), base);
    assert_eq!(base["assertions"].as_array().unwrap().len(), 2);
    assert_eq!(base["assertions"][0]["name"], "to-r2");
    assert_eq!(base["assertions"][0]["result"], "pass");
    assert_eq!(with_down["assertions"][0], base["assertions"][0]);
    assert_eq!(base["assertions"][1]["name"], "bgp-net");
    assert_eq!(base["assertions"][1]["result"], "pass");
    assert_eq!(with_down["assertions"][1]["result"], "unknown");
    assert_eq!(
        with_down["assertions"][1]["evidence"][0]["detail"],
        "IncompleteTable: route 192.0.2.128/25 (bgp) in VRF default, bgp route not computed: no bgp process of the vrf"
    );
    let impact = result(6);
    check_output_in_schema(list, "impact_report", impact);
    assert_eq!(impact["suites"], json!(["guardrails"]));
    assert_eq!(impact["confirmed"]["routes_total"], 9);
    assert_eq!(impact["confirmed"]["routes"].as_array().unwrap().len(), 3);
    assert_eq!(impact["uncertain"][0]["cause"], "U16");
    let u = &impact["uncertain"][0];
    assert_eq!(u["routes_total"], 1);
    assert_eq!(u["routes"][0]["prefix"], "192.0.2.128/25");
    assert_eq!(u["routes"][0]["device"], "r1");
    assert_eq!(u["assertions"][0]["assertion"], "bgp-net");
    let radius = result(9);
    detour(radius);
    assert_eq!(radius["causes"].as_array().unwrap().len(), 2);
    let region = &radius["changed"][0];
    assert_eq!(region["before"]["verdict"]["reason"]["code"], "no_route");
    assert_eq!(
        region["after"]["verdict"]["reason"]["code"],
        "incomplete_table"
    );
    let packets = region["packets"]["members"].as_array().unwrap();
    assert_eq!(packets.len(), 1);
    let request = &packets[0]["original"];
    assert_eq!(request["source.ip"]["known"], "203.0.113.10");
    assert_eq!(request["destination.ip"]["known"], "192.0.2.130");
    assert_eq!(request["destination.port"]["known"], 22);
    assert_eq!(request["network.iana_number"]["known"], 6);
    check_output_in_schema(list, "blast_radius", radius);
    assert_eq!(
        radius["twin"]["layers"],
        json!(["link-down r1:Ethernet1/1"])
    );
    assert_eq!(radius["changed_total"], 1);
    assert_eq!(radius["changed"][0]["after"]["verdict_kind"], "unknown");
    // With the link from r1 to r2 down, each other link is on the path.
    let sweep = result(10);
    check_output_in_schema(list, "sweep", sweep);
    assert_eq!(sweep["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    assert_eq!(sweep["links_total"], 2);
    let members = sweep["members"].as_array().unwrap();
    let layers: Vec<&str> = members
        .iter()
        .map(|m| m["layer"].as_str().unwrap())
        .collect();
    assert_eq!(
        layers,
        ["link-down r1:Ethernet1/2", "link-down r2:Ethernet1/2"]
    );
    for m in members {
        assert_eq!(m["result"], "changed", "{m}");
    }
    for (id, code) in [
        (7, "invalid_query"),
        (8, "unknown_suite"),
        (11, "invalid_query"),
        (12, "invalid_query"),
    ] {
        let refused = &by_id(&r, id)["result"];
        assert_eq!(refused["isError"], true, "{refused}");
        assert_eq!(refused["structuredContent"]["error"]["code"], code);
    }

    assert_eq!((files(&data), files(&suites)), before);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    remove_dir(&dir);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_caller_with_no_write_scope_reads_a_scenario_and_writes_none() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-mcp-read-only");
    let _ = std::fs::remove_dir_all(&root);
    let named = rsim_cli::scenarios::Scenarios::open(&root.display().to_string(), None).unwrap();
    let tools = rsim_mcp::tools::Tools::default()
        .with_scenarios(named)
        .for_author("reader", false);
    let args = |v: Value| v.as_object().unwrap().clone();
    for (tool, arguments) in [
        ("create_scenario", json!({"scenario": "a"})),
        ("add_layer", json!({"scenario": "a", "edits": []})),
        (
            "change_layer",
            json!({"scenario": "a", "layer": 1, "etag": "x"}),
        ),
        (
            "delete_layer",
            json!({"scenario": "a", "layer": 1, "etag": "x"}),
        ),
        ("rebase_scenario", json!({"scenario": "a", "base": "x"})),
        (
            "revert_scenario",
            json!({"scenario": "a", "revision": "r1"}),
        ),
        ("clone_scenario", json!({"scenario": "a", "name": "b"})),
    ] {
        let out = tools.call(tool, &args(arguments)).unwrap();
        assert!(out.is_error, "{tool}");
        let v: Value = serde_json::from_str(&out.json).unwrap();
        assert_eq!(v["error"]["code"], "forbidden", "{tool}");
    }
    let out = tools.call("list_scenarios", &args(json!({}))).unwrap();
    assert!(!out.is_error, "{}", out.json);
    assert!(!root.exists());
}

/// A server process that answers each tool call before the next one is
/// sent. A thread sends each stderr line to `log`.
struct Live {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    log: std::sync::mpsc::Receiver<String>,
    next: u64,
}

/// The longest wait for the build of a twin: 600 steps of 50 ms.
const BUILD_STEPS: u32 = 600;
const STEP: std::time::Duration = std::time::Duration::from_millis(50);

impl Live {
    /// Starts the server in `dir` with `dir` as the temporary folder.
    fn start(dir: &Path, args: &[&str]) -> Live {
        use std::io::BufRead;
        let mut child = Command::new(env!("CARGO_BIN_EXE_rsim-mcp"))
            .args(args)
            .current_dir(dir)
            .env("TMPDIR", dir)
            .env("TMP", dir)
            .env("TEMP", dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("rsim-mcp starts");
        let stdin = child.stdin.take().unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let stderr = std::io::BufReader::new(child.stderr.take().unwrap());
        let (send, log) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Live {
            child,
            stdin,
            stdout,
            log,
            next: 1,
        }
    }

    /// The twin ID of the answer of `list_devices` on the store.
    fn store_twin(&mut self) -> String {
        use std::io::BufRead;
        let id = self.next;
        self.next += 1;
        let m = call(id, "list_devices", json!({"topology": "store"}), true);
        writeln!(self.stdin, "{}", serde_json::to_string(&m).unwrap()).unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).expect("each stdout line is JSON");
        assert_eq!(v["id"], id, "{v}");
        assert_eq!(v["result"]["isError"], false, "{v}");
        v["result"]["structuredContent"]["twin"]["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Calls `list_devices` on the store until the twin `name` answers, at
    /// most [`BUILD_STEPS`] times.
    fn wait_for_twin(&mut self, name: &str) {
        let mut last = String::new();
        for _ in 0..BUILD_STEPS {
            last = self.store_twin();
            if last == name {
                return;
            }
            std::thread::sleep(STEP);
        }
        assert_eq!(last, name, "the twin of the new snapshot is not built");
    }

    /// The first stderr line that holds `text`, after a wait of at most
    /// [`BUILD_STEPS`] steps.
    fn wait_for_log(&self, text: &str) -> String {
        for _ in 0..BUILD_STEPS {
            match self.log.recv_timeout(STEP) {
                Ok(line) if line.contains(text) => return line,
                Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(e) => panic!("stderr ends before a line with {text}: {e}"),
            }
        }
        panic!("no stderr line with {text}");
    }

    /// Closes stdin, checks the exit and that stdout holds no other line,
    /// and gives the stderr lines that `wait_for_log` did not take.
    fn end(self) -> Vec<String> {
        use std::io::Read;
        let Live {
            mut child,
            stdin,
            mut stdout,
            log,
            ..
        } = self;
        drop(stdin);
        assert!(child.wait().unwrap().success());
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "");
        log.iter().collect()
    }
}

#[allow(clippy::disallowed_methods)]
fn open_store(dir: &Path) -> rsim_store::Store {
    rsim_store::Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap()
}

/// A fresh data folder with the triangle store, below the temporary folder
/// of cargo.
#[allow(clippy::disallowed_methods)]
fn triangle_data(name: &str) -> PathBuf {
    let data = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-mcp-{name}-data"));
    let _ = std::fs::remove_dir_all(&data);
    fixture_store::write_triangle(&data);
    data
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_new_snapshot_answers_the_next_call_from_the_old_twin_and_a_later_call_from_the_new_twin() {
    let data = triangle_data("reload");
    let dir = empty_dir("reload");
    let folder = data.display().to_string();
    let before = files(&data);
    let mut s = Live::start(&dir, &["--store", &folder]);
    let first = s.store_twin();
    assert_eq!(files(&data), before, "the server wrote in the data folder");

    let time = fixture_store::write_triangle_config(&data, "r1", "interface loopback8\n");
    let second = rsim_contract::twin::snapshot_name(time);
    assert_ne!(second, first);
    let written = files(&data);
    assert_eq!(s.store_twin(), first);
    s.wait_for_twin(&second);
    assert_eq!(s.store_twin(), second);

    let log = s.end();
    assert!(log.iter().all(|l| !l.contains("does not build")), "{log:?}");
    assert_eq!(files(&data), written, "the server wrote in the data folder");
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "the server wrote a file"
    );
    remove_dir(&dir);
}

#[test]
fn the_agent_knows_which_snapshot_answered_after_a_build_failure() {
    let data = triangle_data("agent-reload-failure");
    let tools = rsim_mcp::tools::Tools::with_store(data.display().to_string()).reload_store();
    let arguments = json!({"topology":"store"});
    let list = || {
        tools
            .call("list_devices", arguments.as_object().unwrap())
            .unwrap()
    };
    let current = list().freshness.unwrap();
    assert_eq!(current.newest.as_ref(), Some(&current.served));
    assert_eq!(current.reload_error, None);

    let broken = rsim_contract::twin::snapshot_name(fixture_store::write_broken_snapshot(&data));
    let started = list();
    assert!(!started.is_error);
    assert_eq!(started.freshness.unwrap().served, current.served);
    tools.wait_store();
    let result = list();
    assert!(!result.is_error);
    let value: Value = serde_json::from_str(&result.json).unwrap();
    assert_eq!(value["twin"]["id"], current.served);
    let status = &value["freshness"];
    assert_eq!(status["served"], current.served);
    assert_eq!(status["newest"], broken);
    assert_eq!(
        status["reload_error"],
        json!({"code":"build_failed","snapshot":broken})
    );
    assert!(status["loading"].is_null());
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_failed_configuration_read_stops_only_traffic_through_that_switch() {
    let data = triangle_data("failed-configuration");
    let store = open_store(&data);
    let mut previous = store.latest().unwrap().unwrap();
    let mut device = previous.devices.remove("r2").unwrap();
    let last = device.section("config").unwrap().collected_at.unwrap();
    let now = previous.manifest.time + 1000;
    for section in &mut device.sections {
        section.status = rsim_store::SectionStatus::Old {
            error: "private collector detail".into(),
        };
    }
    let mut cycle = store.begin(now).unwrap();
    cycle
        .add(rsim_store::DeviceUpdate {
            device: device.device,
            vendor: device.vendor,
            collected_at: now,
            sections: device.sections,
            tables: Default::default(),
            management_address: device.management_address,
            ssh_host_key: device.ssh_host_key,
            other_names: device.other_names,
            ha: device.ha,
        })
        .unwrap();
    cycle.prepare().unwrap().unwrap().publish().unwrap();
    drop(store);

    let dir = empty_dir("failed-configuration");
    let query = |ingress: &str, dst: &str| {
        json!({
            "topology": "store",
            "ingress": ingress,
            "source.ip": "203.0.113.10",
            "destination.ip": dst,
            "network.transport": "tcp",
            "source.port": 40000,
            "destination.port": 22,
            "reply": false,
            "form": "full"
        })
    };
    // The local routes on r2 and r3 terminate at the switches. The
    // triangle has ARP entries for their LAN hosts but no final link.
    let messages = vec![
        request(1, "server/discover", json!({}), true),
        request(2, "tools/list", json!({}), true),
        call(3, "list_devices", json!({"topology":"store"}), true),
        call(
            4,
            "path_query",
            query("r1/Ethernet1/3", "203.0.113.65"),
            true,
        ),
        call(
            5,
            "path_query",
            query("r1/Ethernet1/3", "203.0.113.129"),
            true,
        ),
        call(
            6,
            "path_query",
            query("r2/Ethernet1/1", "203.0.113.65"),
            true,
        ),
        call(
            7,
            "path_query",
            query("r1/Ethernet1/3", "203.0.113.138"),
            true,
        ),
        call(
            8,
            "path_query",
            query("r1/Ethernet1/3", "203.0.113.74"),
            true,
        ),
    ];
    let r = session_with(&dir, &["--store", &data.display().to_string()], &messages);
    let list = &by_id(&r, 2)["result"];
    let result = &by_id(&r, 3)["result"];
    let devices = &result["structuredContent"];
    check_output_in_schema(list, "list_devices", devices);
    assert_eq!(result["_meta"]["rsim/freshness"], devices["freshness"]);
    assert_eq!(devices["freshness"]["failed_devices"], 1);
    let stale = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device"] == "r2")
        .unwrap();
    assert_eq!(stale["collection"]["state"], "failed");
    assert_eq!(
        stale["collection"]["config_collected_at"],
        rsim_contract::twin::utc_time(last)
    );
    assert!(!result.to_string().contains("private collector detail"));
    let path = |id| &by_id(&r, id)["result"]["structuredContent"];
    let served = &devices["freshness"]["served"];
    assert!(served.is_string());
    for (id, dst) in [
        (4, "203.0.113.65"),
        (5, "203.0.113.129"),
        (6, "203.0.113.65"),
        (7, "203.0.113.138"),
        (8, "203.0.113.74"),
    ] {
        assert_eq!(&path(id)["twin"]["id"], served);
        let rows = path(id)["answer"]["branches"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let packets = rows[0]["packets"]["members"].as_array().unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0]["original"]["destination.ip"]["known"], dst);
    }
    for id in [4, 6, 8] {
        let v = path(id);
        check_output_in_schema(list, "path_query", v);
        let verdict = &v["answer"]["branches"][0]["verdict"];
        assert_eq!(verdict["kind"], "unknown", "{v:#}");
        assert_eq!(verdict["reason"]["code"], "not_collected", "{v:#}");
    }
    assert_eq!(path_devices(path(4)), ["r1", "r2"]);
    assert_eq!(path_devices(path(8)), ["r1", "r2"]);
    assert_eq!(path_devices(path(7)), ["r1", "r3"]);
    let unlinked = &path(7)["answer"]["branches"][0]["verdict"];
    assert_eq!(unlinked["kind"], "unknown");
    assert_eq!(unlinked["reason"]["code"], "no_link");
    assert_eq!(path_devices(path(5)), ["r1", "r3"]);
    assert_eq!(
        path(5)["answer"]["branches"][0]["verdict"]["kind"],
        "deliver"
    );

    fixture_store::write_triangle_config(&data, "r2", "interface loopback8\n");
    let recovered = session_with(
        &dir,
        &["--store", &data.display().to_string()],
        &messages[..4],
    );
    let restored = &by_id(&recovered, 4)["result"];
    assert_eq!(restored["_meta"]["rsim/freshness"]["failed_devices"], 0);
    let next = &restored["_meta"]["rsim/freshness"]["served"];
    assert!(next.is_string());
    assert_ne!(next, served);
    assert_eq!(next, &restored["structuredContent"]["twin"]["id"]);
    assert_eq!(next, &restored["_meta"]["rsim/freshness"]["newest"]);
    assert_eq!(
        restored["structuredContent"]["answer"]["branches"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(restored["structuredContent"].get("freshness").is_none());
    assert_eq!(
        restored["structuredContent"]["answer"]["branches"][0]["verdict"]["kind"],
        "deliver"
    );
    remove_dir(&dir);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_snapshot_that_does_not_build_keeps_the_current_twin_and_gives_reload_error() {
    let data = triangle_data("reload-broken");
    let dir = empty_dir("reload-broken");
    let folder = data.display().to_string();
    let tools = rsim_mcp::tools::Tools::with_store(folder.clone()).reload_store();
    let mut s = Live::start(&dir, &["--store", &folder]);
    let first = s.store_twin();
    assert_eq!(tools.twin("store").unwrap().identity.id, first);

    let broken = rsim_contract::twin::snapshot_name(fixture_store::write_broken_snapshot(&data));
    assert_eq!(s.store_twin(), first);
    let line = s.wait_for_log(&broken);
    assert!(line.contains("does not build"), "{line}");
    assert_eq!(s.store_twin(), first);
    s.end();

    // The state of the store that `rsim-api` gives as `reload_error`.
    assert_eq!(tools.twin("store").unwrap().identity.id, first);
    tools.wait_store();
    let st = tools.store_status().unwrap();
    assert_eq!(st.held.as_deref(), Some(first.as_str()));
    assert_eq!(st.newest.as_deref(), Some(broken.as_str()));
    assert_eq!(st.loading, None);
    assert_eq!(st.head_error, None);
    let (snapshot, detail) = st.failed.expect("reload_error");
    assert_eq!(snapshot, broken);
    assert!(!detail.is_empty());
    assert_eq!(tools.twin("store").unwrap().identity.id, first);
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "the server wrote a file"
    );
    remove_dir(&dir);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_store_with_no_new_snapshot_starts_no_build() {
    let data = triangle_data("reload-same");
    let dir = empty_dir("reload-same");
    let folder = data.display().to_string();
    let tools = rsim_mcp::tools::Tools::with_store(folder.clone()).reload_store();
    let a = tools.twin("store").unwrap();
    assert_eq!(a.identity.id, tools.twin("store").unwrap().identity.id);
    let status = tools.store_status().unwrap();
    assert_eq!((status.scheduled, status.completed), (1, 1));
    assert_eq!(status.loading, None);
    let st = tools.store_status().unwrap();
    assert_eq!(st.loading, None);
    assert_eq!(st.held.as_deref(), Some(a.identity.id.as_str()));
    assert_eq!(st.newest, st.held);
    assert_eq!((st.previous, st.failed, st.head_error), (None, None, None));
    assert_eq!(a.identity.id, tools.twin("store").unwrap().identity.id);
    let status = tools.store_status().unwrap();
    assert_eq!((status.scheduled, status.completed), (1, 1));
    assert_eq!(status.loading, None);

    let mut s = Live::start(&dir, &["--store", &folder]);
    for _ in 0..3 {
        assert_eq!(s.store_twin(), a.identity.id);
    }
    let log = s.end();
    assert!(log.iter().all(|l| !l.contains("does not build")), "{log:?}");
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "the server wrote a file"
    );
    remove_dir(&dir);
}

#[test]
fn mac_cells_follow_the_snapshot_of_the_neighbour_read() {
    let (_root, dir) = fixture_store::temporary();
    let cwd = empty_dir("mac-joins");
    let folder = dir.display().to_string();
    let mut ids = std::collections::BTreeSet::new();
    for failed in [None, Some("neighbours"), None] {
        fixture_store::write_join_snapshot(&dir, failed);
        let messages = [call(
            1,
            "table_query",
            json!({"topology":"store","table":"mac","verb":"show"}),
            true,
        )];
        let replies = session_with(&cwd, &["--store", &folder], &messages);
        let result = &by_id(&replies, 1)["result"]["structuredContent"];
        let id = result["twin"]["id"].as_str().unwrap();
        assert!(ids.insert(id.to_owned()));
        let status = &by_id(&replies, 1)["result"]["_meta"]["rsim/freshness"];
        assert_eq!(status["served"], id);
        assert_eq!(status["newest"], id);
        let col = |field: &str| {
            result["columns"]
                .as_array()
                .unwrap()
                .iter()
                .position(|v| v == field)
                .unwrap()
        };
        let matches = result["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r[col("mac")] == "02:00:00:00:00:10")
            .count();
        assert_eq!(matches, 1);
        let row = result["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r[col("mac")] == "02:00:00:00:00:10")
            .unwrap();
        assert_eq!(row[col("device")], "r1");
        assert_eq!(row[col("port")], "eth0.10");
        assert_eq!(row[col("vlan")], 10);
        assert_eq!(
            row[col("ip")],
            if failed.is_some() {
                Value::Null
            } else {
                json!(["198.51.100.10"])
            }
        );
        assert_eq!(
            row[col("ip_reason")],
            if failed.is_some() {
                json!("not_found")
            } else {
                Value::Null
            }
        );
    }
    remove_dir(&cwd);
}

#[test]
fn a_missing_named_peer_is_visible_in_both_claim_representations() {
    let dir = empty_dir("missing-peer");
    let messages = [
        request(1, "server/discover", json!({}), true),
        call(
            2,
            "run_claim",
            json!({"topology":"leaf-spine","claim":"bgp-peers-up",
            "devices":["leaf1","absent-router","absent-router"]}),
            true,
        ),
        call(
            3,
            "run_claim",
            json!({"topology":"leaf-spine","claim":"bgp-peers-up","devices":["leaf1"]}),
            true,
        ),
        call(
            4,
            "run_claim",
            json!({"topology":"leaf-spine","claim":"rib-fib-agree","devices":["leaf1","absent-router","absent-router"]}),
            true,
        ),
        call(
            5,
            "run_claim",
            json!({"topology":"leaf-spine","claim":"rib-fib-agree","devices":["leaf1"]}),
            true,
        ),
    ];
    let replies = session(&dir, &messages);
    remove_dir(&dir);
    let result = &by_id(&replies, 2)["result"];
    assert_eq!(result["isError"], false, "{result}");
    let claim = &result["structuredContent"];
    assert_eq!(claim["result"], "unknown", "{claim}");
    assert_eq!(claim["counts"]["unknown"], 1);
    assert_eq!(claim["evidence"][0]["subject"], "absent-router");
    assert_eq!(claim["evidence"][0]["reason"], "not_in_twin");
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("absent-router"),
        "{result}"
    );
    let read = |id| {
        let result = &by_id(&replies, id)["result"];
        assert_eq!(result["isError"], false);
        &result["structuredContent"]
    };
    // This topology has no BGP process. Use a claim with a row per
    // device to distinguish an empty peer list from a lost leaf.
    assert_eq!(read(3)["detail"], "no BGP neighbour in scope");
    assert_eq!(
        read(3)["counts"],
        json!({"confirmed":0,"refuted":0,"unknown":0})
    );
    assert_eq!(read(3)["evidence"], json!([]));
    assert_eq!(read(4)["counts"]["unknown"], 2);
    assert_eq!(read(4)["evidence"][0]["subject"], "absent-router");
    assert_eq!(read(4)["evidence"][1]["subject"], "leaf1");
    assert_eq!(read(4)["evidence"][1]["reason"], "not_compared");
    assert_eq!(read(5)["counts"]["unknown"], 1);
    assert_eq!(read(5)["evidence"], json!([read(4)["evidence"][1]]));
}

#[path = "../../../tests/cases.rs"]
mod cases;
