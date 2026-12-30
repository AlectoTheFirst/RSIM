//! The MCP protocol on stdio: one JSON-RPC 2.0 message on each line.
//!
//! The server serves the revisions `2026-07-28` and `2025-11-25`. A request
//! with no handshake uses `2026-07-28` and carries its revision in
//! `params._meta`. An `initialize` request selects `2025-11-25` for the rest
//! of the process.

use std::io::{BufRead, Write};

use serde::Serialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};

use crate::tools::{Output, Tools, definitions};

pub const MODERN: &str = "2026-07-28";
pub const LEGACY: &str = "2025-11-25";
const SUPPORTED: [&str; 2] = [MODERN, LEGACY];

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
const TTL_MS: u64 = 3_600_000;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_VERSION: i64 = -32022;

/// A JSON-RPC error.
#[derive(Debug, Serialize)]
pub struct RpcError {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }
}

#[derive(Serialize)]
struct Response<'a, R: Serialize> {
    jsonrpc: &'static str,
    id: &'a Value,
    result: R,
}

#[derive(Serialize)]
struct ErrorResponse<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    error: RpcError,
}

#[derive(Serialize)]
struct TextItem<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    text: &'a str,
}

#[derive(Serialize)]
struct ToolResult<'a> {
    #[serde(rename = "resultType", skip_serializing_if = "Option::is_none")]
    result_type: Option<&'static str>,
    content: [TextItem<'a>; 1],
    #[serde(rename = "structuredContent")]
    structured_content: &'a RawValue,
    #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
    meta: Option<&'a Value>,
    #[serde(rename = "isError")]
    is_error: bool,
}

impl<'a> ToolResult<'a> {
    fn new(
        raw: &'a RawValue,
        result_type: Option<&'static str>,
        meta: Option<&'a Value>,
        is_error: bool,
    ) -> Self {
        Self {
            result_type,
            content: [TextItem {
                kind: "text",
                text: raw.get(),
            }],
            structured_content: raw,
            meta,
            is_error,
        }
    }
}

/// Run the transport encoder against the remaining capacity without keeping
/// a second copy of the envelope. The text item escapes the tool JSON.
struct Remaining(usize);

impl Write for Remaining {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(data.len())
            .ok_or_else(|| std::io::Error::other("MCP response too large"))?;
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keep the tool JSON once and borrow it for both wire representations.
enum ResultBody {
    Data(Value),
    Tool {
        raw: Box<RawValue>,
        result_type: Option<&'static str>,
        meta: Option<Value>,
        is_error: bool,
    },
}

impl Serialize for ResultBody {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Data(data) => data.serialize(serializer),
            Self::Tool {
                raw,
                result_type,
                meta,
                is_error,
            } => ToolResult::new(raw, *result_type, meta.as_ref(), *is_error).serialize(serializer),
        }
    }
}

/// The state of one server process.
pub struct Server {
    /// True after an `initialize` request: the process uses `2025-11-25`.
    legacy: bool,
    /// False for a server that serves only `2026-07-28`: `initialize` is
    /// then not a method.
    handshake: bool,
    tools: Tools,
}

impl Default for Server {
    fn default() -> Self {
        Server::new(Tools::default())
    }
}

impl Server {
    /// A server with these tools.
    pub fn new(tools: Tools) -> Server {
        Server {
            legacy: false,
            handshake: true,
            tools,
        }
    }

    /// A server with these tools that serves only `2026-07-28`, for a
    /// transport with no session.
    pub fn without_handshake(tools: Tools) -> Server {
        Server {
            legacy: false,
            handshake: false,
            tools,
        }
    }
}

fn server_info() -> Value {
    json!({"name": "rsim-mcp", "version": env!("CARGO_PKG_VERSION")})
}

fn capabilities() -> Value {
    json!({"tools": {"listChanged": false}})
}

fn to_line<T: Serialize>(v: &T) -> String {
    match serde_json::to_string(v) {
        Ok(s) => s,
        Err(e) => unreachable!("the protocol types serialize to JSON without error: {e}"),
    }
}

fn error_line(id: &Value, error: RpcError) -> String {
    to_line(&ErrorResponse {
        jsonrpc: "2.0",
        id,
        error,
    })
}

impl Server {
    /// Reads messages until the end of the input and writes one response
    /// line for each request.
    pub fn serve(
        &mut self,
        mut input: impl BufRead,
        mut output: impl Write,
    ) -> std::io::Result<()> {
        let mut line = Vec::new();
        loop {
            line.clear();
            if input.read_until(b'\n', &mut line)? == 0 {
                return Ok(());
            }
            if let Some(out) = self.handle_line(&line) {
                output.write_all(out.as_bytes())?;
                output.write_all(b"\n")?;
                output.flush()?;
            }
        }
    }

    /// The response to one line, or `None` for a notification, a response
    /// or an empty line.
    pub fn handle_line(&mut self, line: &[u8]) -> Option<String> {
        self.handle_line_bounded(line, usize::MAX)
            .expect("an unrestricted MCP response serializes")
            .map(|bytes| String::from_utf8(bytes).expect("JSON is UTF-8"))
    }

    /// The HTTP transport reserves space for the entire JSON-RPC envelope.
    /// No part of a failed encoding is passed to the socket.
    pub fn handle_line_bounded(
        &mut self,
        line: &[u8],
        limit: usize,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let bounded_error = |line: String| {
            if line.len() > limit {
                return Err(std::io::Error::other("MCP response too large"));
            }
            Ok(Some(line.into_bytes()))
        };
        if line.trim_ascii().is_empty() {
            return Ok(None);
        }
        let msg: Value = match serde_json::from_slice(line) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("rsim-mcp: a line is not JSON: {e}");
                return bounded_error(error_line(
                    &Value::Null,
                    RpcError::new(PARSE_ERROR, "Parse error"),
                ));
            }
        };
        let Some(obj) = msg.as_object() else {
            return bounded_error(error_line(
                &Value::Null,
                RpcError::new(INVALID_REQUEST, "Invalid Request: not an object"),
            ));
        };
        let method = obj.get("method").and_then(Value::as_str);
        let id = obj.get("id");
        if method.is_none()
            && id.is_some()
            && (obj.contains_key("result") || obj.contains_key("error"))
        {
            // A response from the client. The server sends no request, so
            // there is nothing to match.
            return Ok(None);
        }
        let valid_id = matches!(id, None | Some(Value::String(_)) | Some(Value::Number(_)));
        let (Some(method), true, Some("2.0")) =
            (method, valid_id, obj.get("jsonrpc").and_then(Value::as_str))
        else {
            let id = id.filter(|_| valid_id).unwrap_or(&Value::Null);
            return bounded_error(error_line(
                id,
                RpcError::new(INVALID_REQUEST, "Invalid Request"),
            ));
        };
        let params = obj.get("params");
        let Some(id) = id else {
            // A notification. `notifications/initialized` and all other
            // notifications need no action.
            return Ok(None);
        };
        let result = match self.request(method, params, limit, id) {
            Ok(result) => result,
            Err(e) => {
                eprintln!("rsim-mcp: {method}: error {}: {}", e.code, e.message);
                return bounded_error(error_line(id, e));
            }
        };
        let mut bytes = rsim_cli::service::Buffer::new(limit);
        serde_json::to_writer(
            &mut bytes,
            &Response {
                jsonrpc: "2.0",
                id,
                result,
            },
        )
        .map_err(std::io::Error::other)?;
        Ok(Some(bytes.into_bytes()))
    }

    fn request(
        &mut self,
        method: &str,
        params: Option<&Value>,
        limit: usize,
        id: &Value,
    ) -> Result<ResultBody, RpcError> {
        if method == "initialize" && self.handshake {
            self.legacy = true;
            return Ok(ResultBody::Data(json!({
                "protocolVersion": LEGACY,
                "capabilities": capabilities(),
                "serverInfo": server_info()
            })));
        }
        if self.legacy {
            return match method {
                "ping" => Ok(ResultBody::Data(json!({}))),
                "tools/list" => Ok(ResultBody::Data(
                    json!({"tools": self.visible_definitions()}),
                )),
                "tools/call" => self.tools_call(params, None, limit, id),
                _ => Err(not_found(method)),
            };
        }
        if !matches!(method, "server/discover" | "tools/list" | "tools/call") {
            return Err(not_found(method));
        }
        check_meta(params)?;
        match method {
            "server/discover" => Ok(ResultBody::Data(json!({
                "resultType": "complete",
                "supportedVersions": SUPPORTED,
                "capabilities": capabilities(),
                "_meta": {META_SERVER_INFO: server_info()},
                "ttlMs": TTL_MS,
                "cacheScope": "public"
            }))),
            "tools/list" => Ok(ResultBody::Data(json!({
                "resultType": "complete",
                "tools": self.visible_definitions(),
                "ttlMs": TTL_MS,
                "cacheScope": if self.tools.is_scoped() { "private" } else { "public" }
            }))),
            _ => self.tools_call(params, Some("complete"), limit, id),
        }
    }

    fn visible_definitions(&self) -> Value {
        let all = definitions(
            &self.tools.names(),
            self.tools.has_scenarios(),
            self.tools.has_suites(),
        );
        if !self.tools.is_scoped() {
            return all;
        }
        let Value::Array(items) = all else {
            return all;
        };
        Value::Array(
            items
                .into_iter()
                .filter(|item| {
                    item.get("name")
                        .and_then(Value::as_str)
                        .and_then(Tools::required_scope)
                        .is_none_or(|scope| self.tools.has_scope(scope))
                })
                .collect(),
        )
    }

    fn tools_call(
        &mut self,
        params: Option<&Value>,
        result_type: Option<&'static str>,
        limit: usize,
        id: &Value,
    ) -> Result<ResultBody, RpcError> {
        let params = params.and_then(Value::as_object).ok_or_else(|| {
            RpcError::new(INVALID_PARAMS, "Invalid params: params is not an object")
        })?;
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::new(INVALID_PARAMS, "Invalid params: name is not a string"))?;
        let empty = Map::new();
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(m)) => m,
            Some(_) => {
                return Err(RpcError::new(
                    INVALID_PARAMS,
                    "Invalid params: arguments is not an object",
                ));
            }
        };
        // Scenario writes carry no freshness metadata. Use the same response
        // types as the final encoder, including the actual request ID.
        let preflight = |json: &str| {
            if limit == usize::MAX {
                return Ok(());
            }
            let raw = serde_json::from_str::<&RawValue>(json).expect("tool output is JSON");
            let result = ToolResult::new(raw, result_type, None, false);
            serde_json::to_writer(
                Remaining(limit),
                &Response {
                    jsonrpc: "2.0",
                    id,
                    result,
                },
            )
            .map_err(|_| {
                rsim_cli::QueryError::new(
                    rsim_cli::ErrorCode::ResourceLimit,
                    "the layer response exceeds the MCP byte limit",
                )
            })
        };
        let Some(Output {
            json,
            is_error,
            freshness,
        }) = self.tools.call_bounded(name, arguments, limit, &preflight)
        else {
            return Err(RpcError::new(
                INVALID_PARAMS,
                format!("Unknown tool: {name}"),
            ));
        };
        let raw = RawValue::from_string(json).expect("tool output is JSON");
        Ok(ResultBody::Tool {
            raw,
            result_type,
            meta: freshness.map(|f| json!({"rsim/freshness": f})),
            is_error,
        })
    }
}

fn not_found(method: &str) -> RpcError {
    RpcError::new(METHOD_NOT_FOUND, format!("Method not found: {method}"))
}

/// Checks the request metadata of a request with no handshake. The error
/// for a revision other than `2026-07-28` lists only `2026-07-28` as
/// supported.
fn check_meta(params: Option<&Value>) -> Result<(), RpcError> {
    let missing = |what: &str| RpcError::new(INVALID_PARAMS, format!("Invalid params: {what}"));
    let meta = params
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
        .ok_or_else(|| missing("params._meta is not given"))?;
    let version = meta
        .get(META_VERSION)
        .and_then(Value::as_str)
        .ok_or_else(|| missing(&format!("params._meta[\"{META_VERSION}\"] is not given")))?;
    if !meta.get(META_CAPABILITIES).is_some_and(Value::is_object) {
        return Err(missing(&format!(
            "params._meta[\"{META_CAPABILITIES}\"] is not given"
        )));
    }
    if version != MODERN {
        return Err(RpcError {
            code: UNSUPPORTED_VERSION,
            message: "Unsupported protocol version".to_string(),
            data: Some(json!({"supported": [MODERN], "requested": version})),
        });
    }
    Ok(())
}

#[cfg(test)]
mod response_tests {
    use super::*;
    #[test]
    fn lost_or_oversized_layer_answers_replay_the_committed_revision() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let tools = Tools::with_store(dir.display().to_string())
            .reload_store()
            .with_scenarios(rsim_cli::scenarios::Scenarios::memory())
            .for_author("operator", true);
        let mut server = Server::new(tools.clone());
        server
            .handle_line(br#"{"jsonrpc":"2.0","method":"initialize","id":0}"#)
            .unwrap();
        let call = |name: &str, arguments: Value| {
            serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":name,"arguments":arguments}}))
            .unwrap()
        };
        let read = |s: &mut Server, name: &str, args: Value| {
            let response = s.handle_line(&call(name, args)).unwrap();
            serde_json::from_str::<Value>(&response).unwrap()["result"]["structuredContent"].clone()
        };
        assert_eq!(
            read(&mut server, "create_scenario", json!({"scenario":"a"}))["revision"],
            "r1"
        );
        let mut add = json!({"scenario":"a","idempotency_key":"first","edits":[{"kind":"state","text":"link-down r1:Ethernet1/1"}]});
        let before = tools.models().stats().builds;
        // The envelope can fail after commit. No answer reaches the caller.
        assert!(
            server
                .handle_line_bounded(&call("add_layer", add.clone()), 32)
                .is_err()
        );
        assert_eq!(tools.models().stats().builds, before + 1);
        add["receipt"] = json!(true);
        let response = server
            .handle_line_bounded(&call("add_layer", add.clone()), 512)
            .unwrap()
            .unwrap();
        let receipt =
            &serde_json::from_slice::<Value>(&response).unwrap()["result"]["structuredContent"];
        assert_eq!(receipt["kind"], "layer_receipt");
        assert_eq!(receipt["revision"], "r2");
        assert!(receipt.get("layers").is_none());
        let full = read(&mut server, "get_scenario", json!({"scenario":"a"}));
        assert_eq!(full["layers"].as_array().unwrap().len(), 1);
        let mut change = json!({"scenario":"a","layer":1,"etag":full["layers"][0]["etag"],"title":"new","idempotency_key":"second"});
        drop(read(&mut server, "change_layer", change.clone()));
        let edited = read(&mut server, "change_layer", change.clone());
        assert_eq!(edited["revision"], "r3");
        change["title"] = json!("conflict");
        assert_eq!(
            read(&mut server, "change_layer", change)["error"]["code"],
            "invalid_query"
        );
        let delete = json!({"scenario":"a","layer":1,"etag":edited["layers"][0]["etag"],"idempotency_key":"third","receipt":true});
        drop(read(&mut server, "delete_layer", delete.clone()));
        assert_eq!(read(&mut server, "delete_layer", delete)["revision"], "r4");
        assert_eq!(read(&mut server, "add_layer", add)["revision"], "r2");
        let head = read(&mut server, "get_scenario", json!({"scenario":"a"}));
        assert_eq!(head["revision"], "r4");
        assert_eq!(head["layers"], json!([]));
        assert_eq!(tools.models().stats().active, 0);
    }

    #[test]
    fn bounded_responses_include_the_entire_envelope_and_keep_legacy_bytes() {
        let mut server = Server::default();
        server
            .handle_line(br#"{"jsonrpc":"2.0","method":"initialize","id":0}"#)
            .unwrap();
        let request=br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_claims","arguments":{}}}"#;
        let expected = server.handle_line(request).unwrap();
        assert!(expected.contains("structuredContent"));
        assert!(
            server
                .handle_line_bounded(request, expected.len() - 1)
                .is_err()
        );
        assert_eq!(
            server
                .handle_line_bounded(request, expected.len())
                .unwrap()
                .unwrap(),
            expected.into_bytes()
        );
    }
}
