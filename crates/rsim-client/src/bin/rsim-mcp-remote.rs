//! Installed as rsim-mcp. A bounded newline transport, no local data handlers.
use rsim_client::{Client, Failure, MIGRATION, Result, write_json};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Read},
    path::Path,
    process::ExitCode,
};
const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-11-25";
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const INFO: &str = "io.modelcontextprotocol/serverInfo";
const LIMIT: u64 = 1 << 20;
fn error(id: &Value, code: i64, msg: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":msg}})
}

#[derive(Default)]
struct Bridge {
    legacy: bool,
    started: bool,
    denied: bool,
}
impl Bridge {
    fn handle(
        &mut self,
        mut req: Value,
        post: impl FnOnce(&Value) -> Result<Value>,
    ) -> Option<Value> {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        if req["jsonrpc"] != "2.0" || !req["method"].is_string() {
            return Some(error(&Value::Null, -32600, "Invalid request"));
        }
        if req.get("id").is_none() {
            return None;
        }
        if !id.is_string() && !id.is_i64() {
            return Some(error(&Value::Null, -32600, "Invalid request"));
        }
        let failed = || error(&id, -32000, "Request unavailable");
        if self.denied {
            return Some(failed());
        }
        let init = req["method"] == "initialize";
        if init {
            if self.started
                || !req["params"]["protocolVersion"].is_string()
                || !req["params"]["capabilities"].is_object()
            {
                return Some(error(&id, -32602, "Invalid initialization"));
            }
            req["method"] = "server/discover".into();
            req["params"] = json!({});
        } else if self.legacy && req["method"] == "ping" {
            return Some(json!({"jsonrpc":"2.0","id":id,"result":{}}));
        } else if !matches!(
            req["method"].as_str(),
            Some("tools/list" | "tools/call" | "server/discover")
        ) {
            return Some(error(&id, -32601, "Method not found"));
        }
        if init || self.legacy {
            if req["params"].is_null() {
                req["params"] = json!({});
            }
            if !req["params"].is_object() {
                return Some(error(&id, -32602, "Invalid parameters"));
            }
            req["params"]["_meta"] = json!({(VERSION):MODERN,(CAPABILITIES):{}});
        } else {
            let meta = &req["params"]["_meta"];
            if !meta[VERSION].is_string() || !meta[CAPABILITIES].is_object() {
                return Some(error(&id, -32602, "Protocol metadata required"));
            }
            if meta[VERSION] != MODERN {
                let mut e = error(&id, -32022, "Unsupported protocol version");
                e["error"]["data"] = json!({"supported":[MODERN]});
                return Some(e);
            }
        }
        let mut reply = match post(&req) {
            Ok(reply) => reply,
            Err(e) => {
                self.denied = e == Failure::Denied;
                return Some(failed());
            }
        };
        if !reply["result"].is_object() {
            return Some(failed());
        }
        self.started = true;
        if init {
            let result = &reply["result"];
            if !result["supportedVersions"]
                .as_array()
                .is_some_and(|v| v.iter().any(|item| item == LEGACY))
                || !result["capabilities"].is_object()
                || !result["_meta"][INFO].is_object()
            {
                return Some(failed());
            }
            self.legacy = true;
            reply["result"] = json!({"protocolVersion":LEGACY,"capabilities":result["capabilities"],"serverInfo":result["_meta"][INFO]});
        } else if self.legacy {
            let fields = reply["result"].as_object_mut()?;
            for key in ["resultType", "ttlMs", "cacheScope"] {
                fields.remove(key);
            }
        }
        Some(reply)
    }
}
fn run() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 1 && args[0] == "--help" {
        println!("rsim-mcp --profile /absolute/profile.json\n{MIGRATION}");
        return Ok(());
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("rsim-mcp {} ({MODERN})", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.len() != 2 || args[0] != "--profile" {
        return Err(Failure::Profile);
    }
    let client = Client::open(Path::new(&args[1]))?;
    let (mut stdin, mut stdout) = (io::stdin().lock(), io::stdout().lock());
    let mut bridge = Bridge::default();
    loop {
        let mut line = zeroize::Zeroizing::new(Vec::new());
        let n = stdin
            .by_ref()
            .take(LIMIT + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| Failure::Input)?;
        if n == 0 {
            break;
        }
        if n as u64 > LIMIT {
            return Err(Failure::Input);
        }
        let reply = match serde_json::from_slice(&line) {
            Ok(v) => bridge.handle(v, |request| client.rpc(request)),
            Err(_) => Some(error(&Value::Null, -32700, "Parse error")),
        };
        if let Some(value) = reply {
            write_json(&mut stdout, &value)?;
        }
    }
    Ok(())
}
fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("rsim-mcp: request aborted")));
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rsim-mcp: {}", e.detail());
            ExitCode::from(2)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_discovery_and_tool_calls_are_authenticated() {
        let mut bridge = Bridge::default();
        let init = json!({"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":LEGACY,"capabilities":{}},"id":2});
        let reply=bridge.handle(init,|r|{
            assert_eq!(r["method"],"server/discover");
            assert_eq!(r["params"]["_meta"][VERSION],MODERN);
            Ok(json!({"id":2,"jsonrpc":"2.0","result":{"supportedVersions":[MODERN,LEGACY],"capabilities":{},"_meta":{(INFO):{}}}}))
        }).unwrap();
        assert_eq!(reply["result"]["protocolVersion"], LEGACY);
        let list = json!({"jsonrpc":"2.0","id":3,"method":"tools/list"});
        assert_eq!(
            bridge
                .handle(list.clone(), |_| Err(Failure::Denied))
                .unwrap()["error"]["code"],
            -32000
        );
        assert!(
            bridge
                .handle(list, |_| panic!("context must be closed"))
                .unwrap()
                .get("error")
                .is_some()
        );
    }
}
