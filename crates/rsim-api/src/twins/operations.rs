//! The installed API accepts selectors only inside authenticated bodies.
//! All reads, including MCP, use the same pinned graph and policy.
use super::*;
use crate::whatif_store::installed::View;
use crate::{handler::Request, qid::installed::Link};
use rsim_contract::{
    json::AnswerJson,
    registry::{
        self,
        policy::{self, Call, Proof, Resource},
    },
};
use rsim_inventory::installation::Identity;
use rsim_mcp::tools::{ToolAccess, Tools};
use serde_json::{Map, Value, json};

const STORE: &str = "store";
const DENIED: Error = Error::Service(Fault::Forbidden);
type Args = Map<String, Value>;
pub(crate) struct Answer {
    pub value: Value,
    pub reference: Option<String>,
}
struct Invocation {
    call: Call,
    rpc: Option<Value>,
}

fn invalid<T>(_: T) -> Error {
    Error::InvalidQuery
}
fn json_value(v: impl Serialize) -> Result<Value> {
    serde_json::to_value(v).map_err(|_| Error::Service(Fault::Integrity))
}
fn field<'a>(args: &'a Args, name: &str) -> Result<&'a str> {
    args.get(name)
        .and_then(Value::as_str)
        .ok_or(Error::InvalidQuery)
}
fn query_error(e: rsim_cli::QueryError) -> Error {
    match e.code {
        rsim_cli::ErrorCode::Store => Error::Service(Fault::Integrity),
        rsim_cli::ErrorCode::Forbidden | rsim_cli::ErrorCode::ReadOnlyScenario => DENIED,
        rsim_cli::ErrorCode::UnknownSuite | rsim_cli::ErrorCode::UnknownScenario => {
            Error::Service(Fault::PrivateMiss)
        }
        rsim_cli::ErrorCode::ScenarioStore => Error::Service(Fault::Integrity),
        rsim_cli::ErrorCode::SnapshotReplaced => Error::Service(Fault::ReplacedSnapshot),
        _ => Error::InvalidQuery,
    }
}

impl Invocation {
    fn parse(req: &Request) -> Result<Self> {
        if req.path == "/v1/operations" {
            let call: Call = serde_json::from_slice(&req.body).map_err(|_| DENIED)?;
            if call.operation == "mcpMessage" {
                return Err(DENIED);
            }
            return Ok(Self { call, rpc: None });
        }
        if req.path != "/mcp" {
            return Err(DENIED);
        }
        let rpc: Value = serde_json::from_slice(&req.body).map_err(|_| DENIED)?;
        if rpc["jsonrpc"] != "2.0"
            || !(rpc["id"].is_string() || rpc["id"].is_i64())
            || !rsim_mcp::server::valid_metadata(rpc.get("params"))
        {
            return Err(DENIED);
        }
        let (operation, arguments) = match rpc["method"].as_str() {
            Some("tools/call") => {
                let name = rpc["params"]["name"].as_str().ok_or(DENIED)?;
                let entry = registry::by_tool(name).ok_or(DENIED)?;
                let args = match &rpc["params"]["arguments"] {
                    Value::Object(map) => map.clone(),
                    Value::Null => Args::new(),
                    _ => return Err(DENIED),
                };
                if policy::tool(name).is_none() {
                    return Err(DENIED);
                }
                (entry.id, args)
            }
            Some("tools/list" | "server/discover") => ("mcpMessage", Args::new()),
            _ => return Err(DENIED),
        };
        Ok(Self {
            call: Call {
                operation: operation.to_string(),
                snapshot: None,
                against: None,
                arguments,
            },
            rpc: Some(rpc),
        })
    }

    fn target(&self) -> Result<QueryTarget> {
        let c = &self.call;
        if c.arguments.get("topology").is_some_and(|s| s != STORE)
            || c.against
                .as_ref()
                .is_some_and(|s| s.len() > 128 || !s.is_ascii() || s.is_empty())
            || c.against.is_some()
                != matches!(
                    c.operation.as_str(),
                    "diffClaim" | "diffQuery" | "diffTable"
                )
            || matches!(c.operation.as_str(), "prepareUnmask" | "getConfigText")
                && c.snapshot.is_none()
        {
            return Err(DENIED);
        }
        QueryTarget::operation(c, self.rpc.is_some()).map_err(Error::Service)
    }
}

pub(crate) fn target(req: &Request) -> std::result::Result<QueryTarget, Fault> {
    Invocation::parse(req)
        .and_then(|i| i.target())
        .map_err(|e| match e {
            Error::Service(f) => f,
            _ => Fault::Forbidden,
        })
}

fn access(identity: &Identity) -> ToolAccess {
    ToolAccess {
        author: identity
            .subject
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        scopes: Some(identity.scopes.clone()),
        allowed_tables: identity.tables.clone(),
    }
}
fn checked<'a>(
    ready: &'a Ready,
    graph: &StagedGraph,
    name: Option<&str>,
) -> Result<&'a Arc<Loaded>> {
    let slot = ready.slots.select(name)?;
    if !graph.snapshots().any(|(_, r)| *r == slot.manifest) || slot.name != slot.value.identity.id {
        return Err(Error::Service(Fault::Integrity));
    }
    Ok(&slot.value)
}
fn catalogue(user: &Identity, tools: Tools) -> Result<Value> {
    let entries = policy::installed_operations()
        .filter(|name| {
            let Some(p) = policy::operation(name) else {
                return false;
            };
            p.allows(user.delegation.is_none(), |s| user.has(s))
                && registry::OPERATIONS
                    .iter()
                    .find(|op| op.id == *name)
                    .is_none_or(|op| {
                        op.tool.is_none_or(|t| tools.visible(t))
                            && (!registry::is_scenario(op) || tools.has_scenarios())
                            && (!registry::is_suite(op) || tools.has_suites())
                    })
        })
        .collect::<std::collections::BTreeSet<_>>();
    Ok(
        json!({"operations":entries,"tables":user.tables,"scopes":user.scopes,"session":user.delegation.is_none()}),
    )
}
fn string_list(value: Option<Value>) -> Result<Vec<String>> {
    value
        .map(serde_json::from_value)
        .transpose()
        .map_err(invalid)
        .map(Option::unwrap_or_default)
}

fn tool(tools: &Tools, name: &str, mut args: Args) -> Result<Value> {
    if !matches!(name, "list_tables" | "list_claims" | "list_suites")
        && !registry::by_tool(name).is_some_and(registry::is_scenario)
    {
        args.insert("topology".into(), STORE.into());
    }
    let out = tools.call(name, &args).ok_or(DENIED)?;
    if out.is_error {
        let v: Value = serde_json::from_str(&out.json).map_err(invalid)?;
        return Err(
            match v
                .pointer("/error/code")
                .or_else(|| v.get("code"))
                .and_then(Value::as_str)
            {
                Some("store" | "integrity") => Error::Service(Fault::Integrity),
                Some("forbidden" | "read_only_scenario") => DENIED,
                Some("unknown_suite" | "unknown_scenario") => Error::Service(Fault::PrivateMiss),
                Some("snapshot_replaced") => Error::Service(Fault::ReplacedSnapshot),
                Some("scenario_store") => Error::Service(Fault::Integrity),
                _ => Error::InvalidQuery,
            },
        );
    }
    serde_json::from_str(&out.json).map_err(|_| Error::Service(Fault::Integrity))
}

fn named_twin(
    tools: &Tools,
    base: &str,
    name: &str,
    revision: Option<&str>,
) -> Result<Arc<Loaded>> {
    let scenarios = tools.scenarios().map_err(query_error)?;
    // Browser twin IDs identify the layers by hash. CLI revisions use r1, r2, ...
    let plan = if let Some(id) = revision
        .and_then(|r| rsim_contract::twin::ScenarioRef::parse(&format!("{base}~{name}~{r}")))
    {
        scenarios
            .resolve(&id)
            .map_err(query_error)?
            .ok_or(Error::Service(Fault::PrivateMiss))?
    } else {
        scenarios.at(name, revision).map_err(query_error)?
    };
    tools.named(&plan).map_err(query_error)
}

fn report_base(args: &mut Args, snapshot: Option<&str>, base: &str) -> Result<()> {
    if let Some(against) = args.remove("against")
        && against != base
        && !(snapshot.is_none() && against == STORE)
    {
        return Err(Error::InvalidQuery);
    }
    Ok(())
}

fn comparison(
    name: &str,
    mut args: Args,
    reference: &str,
    tools: &Tools,
    other: Option<&Arc<Loaded>>,
) -> Result<Value> {
    let down = string_list(args.remove("down"))?;
    let current = tools
        .scenario(tools.twin(STORE).map_err(query_error)?, &down)
        .map_err(query_error)?;
    let against = other.map(Arc::as_ref);
    args.insert("topology".into(), STORE.into());
    match name {
        "diffTable" => {
            let table = field(&args, "table")?;
            let s = serde_json::from_value(Value::Object(
                args.get("selection")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_else(|| {
                        let mut sel = args.clone();
                        sel.remove("table");
                        sel.remove("topology");
                        sel
                    }),
            ))
            .map_err(invalid)?;
            let other = against.ok_or(DENIED)?;
            json_value(
                rsim_cli::tables::diff(STORE, &current, other, table, &s).map_err(query_error)?,
            )
        }
        "diffClaim" => {
            let a = serde_json::from_value(Value::Object(args)).map_err(invalid)?;
            let other = against.ok_or(DENIED)?;
            let before = rsim_cli::claims::run(STORE, other, &a).map_err(query_error)?;
            let after = rsim_cli::claims::run(STORE, &current, &a).map_err(query_error)?;
            json_value(rsim_cli::diff::claim(&before, after))
        }
        "diffQuery" | "getPathDrawing" => {
            let set = rsim_cli::args::mode(&args).map_err(query_error)?;
            args.remove("mode");
            if name == "getPathDrawing" {
                let answer = if set {
                    commands::run_set(
                        &rsim_cli::args::set_query(&args, &[]).map_err(query_error)?,
                        &current,
                    )
                } else {
                    commands::run(
                        &rsim_cli::args::query(&args, &[]).map_err(query_error)?,
                        &current,
                    )
                }
                .map_err(query_error)?;
                return json_value(rsim_cli::topology::drawing(STORE, &current, &answer));
            }
            let answer = |t: &Loaded| -> Result<AnswerJson> {
                Ok(if set {
                    commands::set(
                        &rsim_cli::args::set_query(&args, &[]).map_err(query_error)?,
                        t,
                    )
                    .map_err(query_error)?
                    .answer
                } else {
                    commands::path(&rsim_cli::args::query(&args, &[]).map_err(query_error)?, t)
                        .map_err(query_error)?
                        .answer
                })
            };
            let other = against.ok_or(DENIED)?;
            json_value(rsim_cli::diff::query(
                STORE,
                reference,
                &current.identity,
                &other.identity,
                &answer(other)?,
                &answer(&current)?,
            ))
        }
        _ => Err(DENIED),
    }
}

fn execute(
    ready: &Ready,
    graph: &StagedGraph,
    c: Call,
    rpc: Option<Value>,
    user: Identity,
    reference: Option<String>,
    view: Arc<View>,
) -> Result<Value> {
    let name = c.operation.as_str();
    if name == "getMe" {
        return Ok(
            json!({"name":user.name,"subject":access(&user).author,"source":user.source,
            "tiers":user.tiers,"scopes":user.scopes,"allowed_tables":user.tables,"session":user.delegation.is_none(),
            "tables":user.tables,"auth_source":user.source,"via":if user.delegation.is_none(){"session"}else{"token"}}),
        );
    }
    if name == "listTopologies" {
        if rpc.is_some() {
            return Ok(
                json!({"rsim_json":rsim_contract::json::VERSION,"kind":"topologies","topologies":[STORE]}),
            );
        }
        let state = ready.slots.status();
        return Ok(
            json!({"rsim_json":rsim_contract::json::VERSION,"kind":"twins",
            "twins":[{"id":STORE,"held":state.current,"previous":state.previous,"newest":state.newest,
            "stale":state.stale,"loading":null,"reload_error":null,"changed_devices":null,"removed_devices":null}]}),
        );
    }
    if name == "getEntry" {
        return json_value(ready.slots.status());
    }
    if name == "capabilities" {
        return catalogue(
            &user,
            view.tools(Tools::default().with_access(access(&user)), false),
        );
    }
    let twin = checked(ready, graph, c.snapshot.as_deref())?;
    let other = c
        .against
        .as_deref()
        .map(|s| checked(ready, graph, Some(s)))
        .transpose()?;
    let policy = policy::operation(name).ok_or(DENIED)?;
    let draft = policy.resource == Resource::Draft;
    let layer_draft = policy.resource != Resource::Workspace
        && crate::whatif_store::installed::draft_selector(&c);
    let mut tools = view.tools(
        Tools::pinned(twin.clone(), access(&user)),
        draft || layer_draft,
    );
    let mut args = c.arguments.clone();
    if name == "mcpMessage" {
        let request = rpc.ok_or(DENIED)?;
        let mut server = rsim_mcp::server::Server::without_handshake(tools);
        let wire = serde_json::to_vec(&request).map_err(invalid)?;
        let text = server.handle_line(&wire).ok_or(DENIED)?;
        let mut data: Value = serde_json::from_str(&text).map_err(invalid)?;
        let result = data
            .get_mut("result")
            .and_then(Value::as_object_mut)
            .ok_or(DENIED)?;
        result.insert("cacheScope".into(), "private".into());
        result.insert("ttlMs".into(), 0.into());
        return Ok(data);
    }
    if let Some(answer) = view
        .operation(&c, &tools, &access(&user).author)
        .map_err(query_error)?
    {
        return Ok(answer);
    }
    if draft {
        if let Some(id) = args.remove("draft") {
            args.insert("scenario".into(), id);
        }
        let method = match name {
            "listDrafts" => "list_scenarios",
            "getDraft" => "get_scenario",
            "addDraftLayer" => "add_layer",
            "changeDraftLayer" => "change_layer",
            "deleteDraftLayer" => "delete_layer",
            "revertDraft" => "revert_scenario",
            _ => return Err(DENIED),
        };
        return tool(&tools, method, args);
    }
    if matches!(name, "getImpact" | "blastRadius") {
        report_base(&mut args, c.snapshot.as_deref(), &twin.identity.id)?;
    }
    if policy.resource != Resource::Workspace {
        if let Some(scenario) = args.remove("scenario") {
            if args.contains_key("down")
                || !matches!(
                    name,
                    "diffQuery" | "diffTable" | "diffClaim" | "getPathDrawing" | "getTopology"
                ) && !registry::OPERATIONS
                    .iter()
                    .any(|op| op.id == name && op.layers)
            {
                return Err(DENIED);
            }
            let revision = args.remove("revision");
            let revision = revision
                .as_ref()
                .map(|r| r.as_str().ok_or(DENIED))
                .transpose()?;
            let named = named_twin(
                &tools,
                &twin.identity.id,
                scenario.as_str().ok_or(DENIED)?,
                revision,
            )?;
            tools = view.tools(
                Tools::pinned_layer(named, twin.clone(), access(&user)),
                layer_draft,
            );
        } else if args.contains_key("revision") || args.contains_key("draft") {
            return Err(DENIED);
        }
    }
    let report_transfer = args.contains_key("transfer")
        && matches!(
            name,
            "getTopology" | "getImpact" | "blastRadius" | "sweepLinks"
        );
    if report_transfer {
        args.remove("transfer");
    }
    match name {
        "getTopology" if report_transfer => {
            let format = args.remove("format").ok_or(DENIED)?;
            let method = registry::OPERATIONS
                .iter()
                .find(|r| r.id == name)
                .and_then(|r| r.tool)
                .ok_or(DENIED)?;
            let out: rsim_contract::topology::TopologyOut =
                serde_json::from_value(tool(&tools, method, args)?).map_err(invalid)?;
            let text = match format.as_str() {
                Some("graphml") => out.graphml(),
                Some("d2") => out.d2(),
                Some("mermaid") => out.mermaid(),
                _ => return Err(DENIED),
            };
            Ok(json!({"text":text}))
        }
        "exportTable" => {
            use base64::Engine;
            let table = field(&args, "table")?;
            if !user.allows(table)
                || args.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "table" | "format" | "transfer" | "selection" | "topology"
                    )
                })
            {
                return Err(DENIED);
            }
            let selection = args
                .get("selection")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(invalid)?
                .unwrap_or_default();
            let (bytes, media_type) =
                rsim_cli::tables::export(twin, table, field(&args, "format")?, &selection)
                    .map_err(query_error)?;
            if bytes.len() > 16 * 1024 * 1024 {
                return Err(Error::Service(Fault::Oversize));
            }
            Ok(
                json!({"media_type":media_type,"bytes":base64::engine::general_purpose::STANDARD.encode(bytes)}),
            )
        }
        "getTwin" => Ok(
            json!({"rsim_json":rsim_contract::json::VERSION,"kind":"twin","topology":STORE,"twin":twin.identity}),
        ),
        "getSourceLines" => {
            let file = field(&args, "file")?;
            let (first, last) =
                rsim_cli::sources::parse_range(field(&args, "lines")?).map_err(query_error)?;
            json_value(
                rsim_cli::sources::lines(STORE, twin, file, first, last).map_err(query_error)?,
            )
        }
        "listConfigSections" => json_value(
            rsim_cli::config::sections(STORE, twin, field(&args, "device")?)
                .map_err(query_error)?,
        ),
        "getConfigText" => {
            let (first, last) = if let Some(lines) = args.get("lines").and_then(Value::as_str) {
                rsim_cli::sources::parse_range(lines).map_err(query_error)?
            } else {
                (1, u32::MAX)
            };
            json_value(
                rsim_cli::config::text(
                    STORE,
                    twin,
                    field(&args, "device")?,
                    field(&args, "section")?,
                    first,
                    last,
                )
                .map_err(query_error)?,
            )
        }
        "getCoverage" => {
            let mut fields = Vec::new();
            for (key, value) in &args {
                if !matches!(key.as_str(), "cursor" | "limit") {
                    return Err(Error::InvalidQuery);
                }
                fields.push((
                    key.clone(),
                    value
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| value.to_string()),
                ));
            }
            let request = Request {
                query: fields,
                ..Request::default()
            };
            json_value(crate::handler::coverage_report(STORE, twin, &request).map_err(invalid)?)
        }
        "diffTable" | "diffClaim" | "diffQuery" | "getPathDrawing" => comparison(
            name,
            args,
            reference.as_deref().unwrap_or_default(),
            &tools,
            other,
        ),
        "summarizeTable" | "lpmTable" | "topTable" | "uniqueTable" => {
            let verb = match name {
                "summarizeTable" => "summarize",
                "lpmTable" => "lpm",
                "topTable" => "top",
                _ => "unique",
            };
            args.insert("verb".into(), verb.into());
            tool(&tools, "table_query", args)
        }
        _ => {
            let entry = registry::OPERATIONS
                .iter()
                .find(|op| op.id == name)
                .ok_or(DENIED)?;
            let method = entry.tool.ok_or(DENIED)?;
            tool(&tools, method, args)
        }
    }
}

impl Twins {
    pub(crate) async fn operation(
        &self,
        permit: &QueryPermit,
        req: &Request,
        recipients: &rsim_inventory::scoped::Recipients,
    ) -> Result<Answer> {
        let mut input = Invocation::parse(req)?;
        if &input.target()? != permit.target() {
            return Err(DENIED);
        }
        let grant = permit.target().requirements().ok_or(DENIED)?;
        let mut call = input.call;
        if grant.policy.proof == Proof::Unmask {
            permit
                .consume_configuration()
                .await
                .map_err(Error::Service)?;
        }
        if matches!(call.operation.as_str(), "prepareUnmask" | "prepareApproval") {
            let proof = if call.operation == "prepareApproval" {
                call = serde_json::from_value(call.arguments.remove("request").ok_or(DENIED)?)
                    .map_err(invalid)?;
                Proof::Witness
            } else {
                call.operation = "getConfigText".into();
                Proof::Unmask
            };
            let target = Invocation { call, rpc: None }.target()?;
            if !target
                .requirements()
                .is_some_and(|r| r.policy.proof == proof && permit.identity().permits(r))
            {
                return Err(DENIED);
            }
            let digest = target
                .resource(permit.lease())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            return Ok(Answer {
                value: json!({"target":digest}),
                reference: None,
            });
        }
        if call.operation == "getOpenApi" {
            return Ok(Answer {
                value: policy::installed_schema(),
                reference: None,
            });
        }
        if grant.policy.resource == Resource::Admin && grant.policy.change == policy::Change::Read
            || matches!(call.operation.as_str(), "listTokens" | "listSshPins")
        {
            let argument = |name: &str, default: i32| -> Result<i32> {
                match call.arguments.get(name) {
                    None => Ok(default),
                    Some(v) => i32::try_from(v.as_i64().ok_or(DENIED)?).map_err(invalid),
                }
            };
            let start = argument("offset", 0)?;
            let limit = argument("limit", 100)?;
            let mut value = permit
                .directory(start, limit)
                .await
                .map_err(Error::Service)?;
            if call.operation == "listSshPins" {
                let entry = self.output(permit)?.0;
                let key = entry
                    .ready
                    .get()
                    .and_then(|ready| ready.workspace.as_ref())
                    .ok_or(Error::Service(Fault::Authority))?;
                permit.revalidate().await.map_err(Error::Service)?;
                crate::inventory::installed::label_pins(permit, key, &mut value)
                    .await
                    .map_err(Error::Service)?;
                entry.check()?;
            }
            let field = match call.operation.as_str() {
                "listUsers" => Some("users"),
                "listTokens" | "listAllTokens" => Some("tokens"),
                "listGroupMappings" => Some("mappings"),
                "listTiers" => Some("tiers"),
                "listSsoProviders" => Some("providers"),
                "listAuthEvents" => Some("events"),
                "listSshPins" => Some("pins"),
                "getAuthSettings" => None,
                _ => return Err(DENIED),
            };
            let value = if let Some(field) = field {
                let more = value
                    .as_array()
                    .is_some_and(|rows| rows.len() == limit as usize);
                json!({(field):value,"next_offset":more.then_some(start+limit)})
            } else {
                value
            };
            return Ok(Answer {
                value,
                reference: None,
            });
        }
        if grant.policy.resource == Resource::Integration {
            let entry = self.output(permit)?.0;
            let ready = entry.ready.get().ok_or(Error::Service(Fault::Authority))?;
            let key = ready
                .workspace
                .as_ref()
                .ok_or(Error::Service(Fault::Authority))?;
            let base = if call.operation == "putGithubSource" {
                Some(ready.slots.select(call.snapshot.as_deref())?.name.as_str())
            } else {
                None
            };
            permit.revalidate().await.map_err(Error::Service)?;
            let value = crate::github::installed::execute(permit, key, recipients, call, base)
                .await
                .map_err(Error::Service)?;
            entry.check()?;
            return Ok(Answer {
                value,
                reference: None,
            });
        }
        if grant.policy.resource == Resource::Inventory {
            let entry = self.output(permit)?.0;
            let key = entry
                .ready
                .get()
                .and_then(|r| r.workspace.as_ref())
                .ok_or(Error::Service(Fault::Authority))?;
            permit.revalidate().await.map_err(Error::Service)?;
            let value = crate::inventory::installed::execute(permit, key, recipients, call)
                .await
                .map_err(Error::Service)?;
            entry.check()?;
            return Ok(Answer {
                value,
                reference: None,
            });
        }
        if !matches!(
            grant.policy.proof,
            Proof::None | Proof::Unmask | Proof::Transfer
        ) {
            return Err(DENIED);
        }
        if matches!(
            grant.policy.resource,
            Resource::Inventory | Resource::Integration | Resource::Admin | Resource::Batch
        ) || !matches!(
            grant.policy.change,
            policy::Change::Read | policy::Change::Write | policy::Change::Export
        ) {
            return Err(DENIED);
        }
        let entry = self.output(permit)?.0;
        let key = entry
            .ready
            .get()
            .and_then(|r| r.references.as_ref())
            .ok_or(Error::Service(Fault::Authority))?;
        let mut link = Link::prepare(&mut call, permit, key)
            .await
            .map_err(Error::Service)?;
        let workspace = entry
            .ready
            .get()
            .and_then(|r| r.workspace.as_ref())
            .ok_or(Error::Service(Fault::Authority))?;
        let view = Arc::new(
            View::load(permit, workspace, &call)
                .await
                .map_err(Error::Service)?,
        );
        let write = view.clone();
        let identity = permit.identity().clone();
        let reference = link.reference.clone();
        let rpc = input.rpc.take();
        let id = rpc
            .as_ref()
            .filter(|v| v["method"] == "tools/call")
            .map(|v| v["id"].clone());
        let mut value = self
            .read(permit, move |ready, graph| {
                execute(ready, graph, call, rpc, identity, reference, view)
            })
            .await?;
        entry.check()?;
        write
            .commit(permit, workspace)
            .await
            .map_err(Error::Service)?;
        link.finish(permit, key).await.map_err(Error::Service)?;
        entry.check()?;
        if let Some(id) = id {
            let text = serde_json::to_string(&value).map_err(invalid)?;
            value = json!({"jsonrpc":"2.0","id":id,"result":{"resultType":"complete",
                "content":[{"type":"text","text":text}],"structuredContent":value,"isError":false}});
            if let Some(reference) = &link.reference {
                value["result"]["_meta"] = json!({"rsim/reference":reference});
            }
        }
        Ok(Answer {
            value,
            reference: link.reference,
        })
    }
}

// Every member gets its own attribution, session check and audit reservation.
// Authorize the complete set before starting even the first engine call.
fn members(call: Call) -> Result<Vec<Request>> {
    let list = call
        .arguments
        .get("items")
        .and_then(Value::as_array)
        .ok_or(DENIED)?;
    if list.len() > 64 {
        return Err(Error::Service(Fault::Oversize));
    }
    if list.is_empty() || call.arguments.len() != 1 {
        return Err(DENIED);
    }
    list.iter()
        .map(|item| {
            let mut args = item.as_object().cloned().ok_or(DENIED)?;
            let operation = match args
                .remove("op")
                .and_then(|v| v.as_str().map(str::to_owned))
                .as_deref()
            {
                Some("table") => "queryTable",
                Some("claim") => "runClaim",
                Some("query") => {
                    let mut query = args
                        .remove("query")
                        .and_then(|v| v.as_object().cloned())
                        .ok_or(DENIED)?;
                    if let Some(form) = args.remove("form") {
                        query.insert("form".into(), form);
                    }
                    if !args.is_empty() {
                        return Err(DENIED);
                    }
                    args = query;
                    "createQuery"
                }
                _ => return Err(DENIED),
            };
            let member = Call {
                operation: operation.to_string(),
                snapshot: call.snapshot.clone(),
                against: None,
                arguments: args,
            };
            let body = serde_json::to_vec(&member).map_err(invalid)?;
            Ok(Request {
                method: "POST".to_string(),
                path: "/v1/operations".to_string(),
                body,
                ..Request::default()
            })
        })
        .collect()
}

pub(crate) async fn batch(
    twins: &Twins,
    outer: &QueryPermit,
    db: &rsim_inventory::Db,
    credential: Option<&str>,
    req: &Request,
    held: &mut Vec<rsim_inventory::installation::Release>,
) -> Result<Answer> {
    let invocation = Invocation::parse(req)?;
    if invocation.call.operation != "runBatch" || &invocation.target()? != outer.target() {
        return Err(DENIED);
    }
    let requests = members(invocation.call)?;
    let mut granted = std::collections::VecDeque::new();
    let result = async {
        for member in &requests {
            outer.check().map_err(Error::Service)?;
            let target = target(member).map_err(Error::Service)?;
            let permit = rsim_inventory::installation::authorize_query(
                db,
                outer.lease(),
                credential,
                target,
            )
            .await
            .map_err(Error::Service)?;
            let same = permit.identity() == outer.identity();
            granted.push_back(permit);
            if !same {
                return Err(DENIED);
            }
        }
        let mut items = Vec::with_capacity(requests.len());
        let mut size = 0usize;
        for member in &requests {
            let permit = granted.front().ok_or(DENIED)?;
            let answer = twins.operation(permit, member, &Default::default()).await?;
            size = size.saturating_add(serde_json::to_vec(&answer.value).map_err(invalid)?.len());
            if size > 16 * 1024 * 1024 {
                return Err(Error::Service(Fault::Oversize));
            }
            items.push(answer.value);
        }
        while let Some(permit) = granted.pop_front() {
            held.push(permit.release(200).await.map_err(Error::Service)?);
        }
        Ok(Answer {
            value: Value::Array(items),
            reference: None,
        })
    }
    .await;
    let mut failed = false;
    for permit in granted {
        failed |= permit.interrupt().await.is_err();
    }
    if failed {
        return Err(Error::Service(Fault::Audit));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparisons_and_reports_keep_the_unmodified_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        rsim_test_support::fixture_store::write_triangle(dir.path());
        let base = Arc::new(commands::load(&format!("store:{}", dir.path().display())).unwrap());
        let access = ToolAccess {
            author: "operator".into(),
            ..Default::default()
        };
        let tools = Tools::pinned(base.clone(), access.clone())
            .with_scenarios(rsim_cli::scenarios::Scenarios::memory());
        let args = |v: Value| v.as_object().unwrap().clone();
        let query = json!({
            "ingress":"r1/Ethernet1/3", "source.ip":"203.0.113.10", "destination.ip":"203.0.113.74",
            "network.transport":"tcp", "source.port":40000, "destination.port":22, "reply":false
        });
        let mut inline = args(query.clone());
        inline.insert("down".into(), json!(["r1:Ethernet1/1"]));
        let diff = comparison("diffQuery", inline, "query", &tools, Some(&base)).unwrap();
        assert_eq!(diff["against"]["id"], base.identity.id);
        assert_ne!(diff["twin"]["id"], diff["against"]["id"]);
        assert!(!diff["diff"]["branches"].as_array().unwrap().is_empty());

        tool(
            &tools,
            "create_scenario",
            args(json!({"scenario":"wan","base":base.identity.id})),
        )
        .unwrap();
        let scenario = tool(
            &tools,
            "add_layer",
            args(json!({
                "scenario":"wan","edits":[{"kind":"state","text":"link-down r1:Ethernet1/1"}]
            })),
        )
        .unwrap();
        let id = scenario["twin"]["id"].as_str().unwrap();
        let hash = id.rsplit_once('~').unwrap().1;
        let named = named_twin(&tools, &base.identity.id, "wan", Some(hash)).unwrap();
        assert_eq!(named.identity.id, id);
        assert_eq!(
            named_twin(&tools, &base.identity.id, "wan", Some("r2"))
                .unwrap()
                .identity
                .id,
            id
        );
        let candidate = Tools::pinned_layer(named, base.clone(), access);
        let named_diff = comparison(
            "diffQuery",
            args(query.clone()),
            "query",
            &candidate,
            Some(&base),
        )
        .unwrap();
        assert_eq!(named_diff["against"]["id"], base.identity.id);
        assert_eq!(named_diff["twin"]["id"], id);
        assert!(
            !named_diff["diff"]["branches"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        for (method, mut fields) in [
            ("impact_report", Args::new()),
            ("blast_radius", args(query)),
        ] {
            fields.insert("against".into(), json!(base.identity.id));
            report_base(&mut fields, Some(&base.identity.id), &base.identity.id).unwrap();
            let result = tool(&candidate, method, fields).unwrap();
            assert_eq!(result["against"]["id"], base.identity.id);
            assert_eq!(result["twin"]["id"], id);
        }
        let mut wrong = args(json!({"against":"old"}));
        assert_eq!(
            report_base(&mut wrong, Some(&base.identity.id), &base.identity.id),
            Err(Error::InvalidQuery)
        );
    }

    #[test]
    fn batch_binds_each_item_and_rejects_unmapped_ops() {
        let mut c: Call = serde_json::from_value(
            json!({"operation":"runBatch","snapshot":"cycle-0","arguments":{"items":[
            {"op":"query","query":{"source.ip":"192.0.2.12"}},
            {"op":"table","table":"fib"},{"op":"claim","claim":"x"}]}}),
        )
        .unwrap();
        let requests = members(c.clone()).unwrap();
        let requirements = requests
            .iter()
            .map(|r| target(r).unwrap().requirements().unwrap().clone())
            .collect::<Vec<_>>();
        assert_eq!(requirements[1].tables, ["fib"]);
        assert!(requirements[0].allows(true, |s| s == "rsim.twin.query", |_| false));
        assert!(!requirements[2].allows(true, |s| s == "rsim.twin.query", |_| true));
        c.arguments["items"][1]["op"] = "deleteUser".into();
        assert!(members(c).is_err());
    }
}
