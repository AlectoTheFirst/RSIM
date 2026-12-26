//! The terminal model produces local resource selectors. Never use a selector
//! as a URL. Only a registered body operation can cross this boundary.
use rsim_client::{Client, Download, Failure, Result, export_bytes};
use rsim_contract::registry::policy::{self, Call, Destination, Transfer};
use rsim_tui::{
    app::{Done, Job},
    client::ApiError,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub struct Remote {
    client: Client,
    visible: BTreeSet<String>,
    closed: std::sync::Arc<AtomicBool>,
    files: std::sync::Arc<AtomicUsize>,
}

fn error(e: Failure) -> ApiError {
    match e {
        Failure::Denied => ApiError::Unauthorized {
            title: e.detail().into(),
        },
        Failure::Status(409) => ApiError::Problem {
            status: 409,
            code: "snapshot_replaced".into(),
            title: "Reload the snapshot".into(),
            detail: String::new(),
        },
        _ => ApiError::Failed(e.detail().into()),
    }
}

fn list(v: &str) -> Value {
    json!(v.split(',').collect::<Vec<_>>())
}
fn number(s: &str) -> Result<Value> {
    s.parse::<u64>()
        .map(Value::from)
        .map_err(|_| Failure::Input)
}
fn put(map: &mut Map<String, Value>, key: &str, value: Value) -> Result<()> {
    if map.insert(key.into(), value).is_some() {
        return Err(Failure::Input);
    }
    Ok(())
}
fn call(path: &str, pairs: Vec<(String, String)>, body: Option<Value>) -> Result<Call> {
    let segments = path
        .strip_prefix('/')
        .ok_or(Failure::Input)?
        .split('/')
        .collect::<Vec<_>>();
    let route = policy::route(if body.is_some() { "POST" } else { "GET" }, &segments)
        .ok_or(Failure::Input)?;
    let table = segments.get(3) == Some(&"tables");
    let operation = if route.operation == "listDevices" && table {
        "queryTable"
    } else {
        route.operation
    };
    let mut args = match body {
        Some(Value::Object(m)) => m,
        None => Map::new(),
        _ => return Err(Failure::Input),
    };
    let mut snapshot = None;
    let mut against = None;
    if table && route.operation == "listDevices" {
        put(&mut args, "table", "devices".into())?;
    }
    for (field, v) in route.path[1..].split('/').zip(segments) {
        if !field.starts_with('{') {
            continue;
        }
        let key = &field[1..field.len() - 1];
        match key {
            "twin" => {
                if v != "store" {
                    snapshot = Some(v.into())
                }
            }
            "branch" | "step" => put(&mut args, key, number(v)?)?,
            "qid" => put(&mut args, "reference", v.into())?,
            _ => put(&mut args, key, v.into())?,
        }
    }
    let mut sel = Map::new();
    let mut filters = Map::new();
    let mut typed = Map::new();
    let mut down = Vec::new();
    for (k, v) in pairs {
        let key = k.as_str();
        match key {
            "against" if against.is_none() => against = Some(v),
            "down" => down.push(v),
            "limit" if table => put(&mut sel, key, number(&v)?)?,
            "cursor" if table => put(&mut sel, key, v.into())?,
            "columns" | "sort" if table => put(&mut sel, key, list(&v))?,
            "format" if operation == "exportTable" => put(&mut args, key, v.into())?,
            "count" if operation == "topTable" => put(&mut args, key, number(&v)?)?,
            "column" | "address" if matches!(operation, "topTable" | "lpmTable") => {
                put(&mut args, key, v.into())?
            }
            "ascending" if operation == "topTable" => put(
                &mut args,
                key,
                v.parse::<bool>().map_err(|_| Failure::Input)?.into(),
            )?,
            _ if table && key.contains('.') => put(&mut typed, key, v.into())?,
            _ if table => put(&mut filters, key, list(&v))?,
            "device" if matches!(operation, "runClaim" | "diffClaim" | "getTopology") => {
                put(&mut args, "devices", list(&v))?
            }
            "layer" | "claim" if operation == "getTopology" => {
                put(&mut args, &format!("{key}s"), list(&v))?
            }
            "protocol" | "family" if operation == "getTopology" => put(&mut args, key, list(&v))?,
            "reply_of" | "hops" | "min" | "limit" => put(&mut args, key, number(&v)?)?,
            "source_lines" => put(
                &mut args,
                key,
                v.parse::<bool>().map_err(|_| Failure::Input)?.into(),
            )?,
            _ => put(&mut args, key, v.into())?,
        }
    }
    if !down.is_empty() && !args.contains_key("reference") {
        put(&mut args, "down", json!(down))?;
    }
    if !filters.is_empty() {
        put(&mut sel, "filters", filters.into())?;
    }
    if !typed.is_empty() {
        put(&mut sel, "typed", typed.into())?;
    }
    if operation == "exportTable" {
        put(&mut args, "selection", sel.into())?;
        put(&mut args, "transfer", json!(transfer()))?;
    } else {
        for (k, v) in sel {
            put(&mut args, &k, v)?;
        }
    }
    Ok(Call {
        operation: operation.into(),
        snapshot,
        against,
        arguments: args,
    })
}

fn transfer() -> Transfer {
    Transfer {
        destination: Destination::PrivateFile,
        retention_seconds: 60,
        purpose: "Interactive table inspection".into(),
    }
}

impl Remote {
    pub fn connect(path: &Path) -> Result<Self> {
        let client = Client::open(path)?;
        let capabilities = client.operation(&Call {
            operation: "capabilities".into(),
            snapshot: None,
            against: None,
            arguments: Map::new(),
        })?;
        let visible = serde_json::from_value(capabilities.value["operations"].clone())
            .map_err(|_| Failure::Denied)?;
        Ok(Self {
            client,
            visible,
            closed: Default::default(),
            files: Default::default(),
        })
    }
    fn send(
        &self,
        path: &str,
        pairs: Vec<(String, String)>,
        body: Option<Value>,
        destination: Option<&Path>,
    ) -> Result<Value> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Failure::Denied);
        }
        let call = call(path, pairs, body)?;
        let op = call.operation.as_str();
        if !self.visible.contains(op) {
            return match op {
                "listClaims" => Ok(json!({"claims":[]})),
                "listTables" => Ok(json!({"tables":[]})),
                "listTopologies" => Ok(json!({"twins":[]})),
                _ => Err(Failure::Status(403)),
            };
        }
        if op == "exportTable" && destination != Some(Path::new("private")) {
            return Err(Failure::Input);
        }
        let reply = self.client.operation(&call)?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Failure::Denied);
        }
        if op == "createQuery" {
            return Ok(json!({"qid":reply.reference.ok_or(Failure::Network)?}));
        }
        if op != "exportTable" {
            return Ok(reply.value);
        }
        let bytes = export_bytes(&reply.value)?;
        let file = Download::create(&bytes, &transfer())?;
        let handle = file.handle();
        let files = self.files.clone();
        files
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 4).then_some(n + 1)
            })
            .map_err(|_| Failure::Output)?;
        let closed = self.closed.clone();
        std::thread::spawn(move || {
            while !closed.load(Ordering::Acquire) && !file.remaining().is_zero() {
                std::thread::sleep(file.remaining().min(std::time::Duration::from_millis(100)));
            }
            drop(file);
            files.fetch_sub(1, Ordering::AcqRel);
        });
        Ok(json!({"rsim_private_handle":handle,"length":bytes.len()}))
    }
    pub fn execute(&self, job: Job) -> Done {
        let (id, answer) = match job {
            Job::Json { id, path, query } => (id, self.send(&path, query, None, None)),
            Job::Post {
                id,
                path,
                query,
                body,
            } => (id, self.send(&path, query, Some(body), None)),
            Job::Download {
                id,
                path,
                query,
                to,
            } => (id, self.send(&path, query, None, Some(&to))),
        };
        if matches!(answer, Err(Failure::Denied)) {
            self.closed.store(true, Ordering::Release);
        }
        Done::Json {
            id,
            result: answer.map_err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_body_operations_reach_the_service() {
        let args = vec![
            ("name".into(), "hidden".into()),
            ("columns".into(), "name,role".into()),
            ("limit".into(), "4".into()),
        ];
        let op = call("/v1/twins/snapshot-a/tables/devices/rows", args, None).unwrap();
        assert_eq!(op.operation, "queryTable");
        assert_eq!(op.arguments["filters"]["name"], json!(["hidden"]));
        assert_eq!(op.arguments["limit"], 4);
        assert!(call("/v1/twins/store/queries/raw?key=x", vec![], None).is_err());
    }
}
