//! The tools of the server: their definitions and their calls.

use std::sync::Arc;

use rsim_cli::application::Application;
use rsim_cli::json::{self, ErrorOut};
use rsim_cli::scenarios::{
    Bases, LayerMutation, LayerReply, LayerRequest, Resolved, Scenarios, Written,
};
use rsim_cli::{QueryError, args, commands, tables};
use rsim_cli::{model::Loaded, service};
use rsim_contract::args::Form;
use rsim_contract::args::{TableQueryArgs, TableVerb};
use rsim_contract::claim::ClaimArgs;
use rsim_contract::registry;
use rsim_contract::scenario::{
    AddLayerArgs, ChangeLayerArgs, CloneIn, CloneScenarioArgs, CreateScenarioArgs, DeleteLayerArgs,
    LayerChange, LayerIn, RebaseArgs, RebaseIn, RevertArgs, RevertIn, ScenarioArgs, ScenarioIn,
};
use rsim_contract::twin::Freshness;
use serde::Serialize;
use serde_json::{Map, Value, json};

/// The result of a tool: the output object as compact JSON, and true if it
/// is the error object.
pub struct Output {
    pub json: String,
    pub is_error: bool,
    pub freshness: Option<Freshness>,
}

use crate::lifecycle::Models;
pub use crate::lifecycle::{Cache, CacheStats, Recent, SCENARIOS, STORE, StoreStatus};

/// Runs tools. It keeps the twin of each topology that a call named, the
/// last [`SCENARIOS`] scenario twins by twin ID, and no answer. With a store, the topology `store` is the newest snapshot of the
/// store when the first call names it; with `reload_store`, it is the newest
/// built snapshot, and a newer snapshot builds in the background. The
/// clones of one `Tools` share its cache of twins.
#[derive(Clone)]
pub struct Tools {
    application: Application,
    /// The author of the layers and the revisions that a call writes.
    author: String,
    /// False if a call cannot write a scenario.
    write: bool,
    /// Optional atomic scopes of the caller. `None` means unrestricted.
    scopes: Option<Vec<String>>,
    /// Optional table allowlist of the caller. `None` permits all tables.
    allowed_tables: Option<Vec<String>>,
    /// True when serving over HTTP so `sweep` enforces the lower server cap.
    server_sweep_cap: bool,
}

/// Per-request access policy for MCP tool calls.
#[derive(Clone, Debug, Default)]
pub struct ToolAccess {
    pub author: String,
    pub scopes: Option<Vec<String>>,
    pub allowed_tables: Option<Vec<String>>,
}

/// The author of a write with no user.
pub const AUTHOR: &str = "rsim-mcp";

impl Default for Tools {
    fn default() -> Self {
        Tools {
            application: Application::default(),
            author: AUTHOR.to_string(),
            write: true,
            scopes: None,
            allowed_tables: None,
            server_sweep_cap: false,
        }
    }
}

impl Bases for Tools {
    fn newest(&self) -> Result<String, QueryError> {
        self.application.models.newest()
    }

    fn check(&self, base: &str) -> Result<(), QueryError> {
        self.application.models.check(base)
    }

    fn build(
        &self,
        name: &str,
        base: &str,
        plan: &rsim_cli::scenarios::Plan,
    ) -> Result<Loaded, QueryError> {
        self.application.models.build(name, base, plan)
    }
}

impl Tools {
    pub fn with_store(folder: String) -> Tools {
        Self::from_application(Application::with_store(folder))
    }

    pub fn from_application(application: Application) -> Self {
        Tools {
            application,
            ..Tools::default()
        }
    }

    pub fn reload_store(mut self) -> Tools {
        self.application.models = self.application.models.reload_store();
        self
    }

    pub fn models(&self) -> &Models {
        &self.application.models
    }

    pub fn wait_store(&self) {
        self.application.models.wait_store()
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.application.models.names()
    }

    pub fn cold_store(&self) -> bool {
        self.application.models.cold_store()
    }

    pub fn twin(&self, topology: &str) -> Result<Arc<Loaded>, QueryError> {
        self.application.models.twin(topology)
    }

    pub fn scenario(&self, base: Arc<Loaded>, down: &[String]) -> Result<Arc<Loaded>, QueryError> {
        self.application.models.scenario(base, down)
    }

    /// The twin of a topology name with the layers of `layers`.
    fn twin_with(&self, topology: &str, layers: &Layers) -> Result<Arc<Loaded>, QueryError> {
        let Some(name) = &layers.scenario else {
            let base = self.twin(topology)?;
            return self.scenario(base, &layers.down);
        };
        let invalid = |d: &str| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, d.to_string());
        if !layers.down.is_empty() {
            return Err(invalid("a call takes down or scenario"));
        }
        if topology != STORE {
            return Err(invalid("a scenario needs the topology store"));
        }
        self.named(&self.scenarios()?.head(name)?)
    }

    /// The layers of a call as the layers of the twin of a sweep.
    fn sweep_layers(
        &self,
        layers: &Layers,
    ) -> Result<(Arc<Loaded>, rsim_cli::blast::Layers), QueryError> {
        Ok(match &layers.scenario {
            Some(name) => {
                if !layers.down.is_empty() {
                    return Err(QueryError::new(
                        rsim_cli::ErrorCode::InvalidQuery,
                        "a call takes down or scenario".to_string(),
                    ));
                }
                let r = self.scenarios()?.head(name)?;
                (
                    self.application.models.comparison_model(&r)?,
                    rsim_cli::blast::Layers {
                        layers: r.plan.layers.clone(),
                        named: Some((r.name, r.plan)),
                    },
                )
            }
            None => (
                self.twin_with(STORE, layers)?,
                rsim_cli::blast::Layers {
                    layers: commands::layers(&layers.down)?,
                    named: None,
                },
            ),
        })
    }

    /// Enforces the HTTP server member cap on `sweep` tool calls.
    pub fn with_server_sweep_cap(mut self) -> Tools {
        self.server_sweep_cap = true;
        self
    }

    /// The configured store data folder, if any.
    pub fn store_path(&self) -> Option<&str> {
        self.application.models.store_path()
    }

    /// The same tools with the named scenarios of a scenario folder.
    pub fn with_scenarios(mut self, scenarios: Scenarios) -> Tools {
        self.application.named = Some(scenarios);
        self
    }

    /// The same tools with the suites of a suite folder.
    pub fn with_suites(mut self, suites: rsim_cli::suites::Suites) -> Tools {
        self.application.suites = Some(suites);
        self
    }

    pub fn suites(&self) -> Result<&rsim_cli::suites::Suites, QueryError> {
        self.application.suites()
    }

    pub fn has_suites(&self) -> bool {
        self.application.has_suites()
    }

    pub fn select_suites(
        &self,
        names: Option<&[String]>,
    ) -> Result<Vec<rsim_contract::suite::SuiteFile>, QueryError> {
        self.application.select_suites(names)
    }

    pub fn base_of(&self, twin: &Loaded) -> Result<Arc<Loaded>, QueryError> {
        self.application.models.base_of(twin)
    }

    /// The same tools for the calls of `author`. With `write` false, a call
    /// cannot write a scenario.
    pub fn for_author(mut self, author: &str, write: bool) -> Tools {
        self.author = author.to_string();
        self.write = write;
        self.scopes = None;
        self.allowed_tables = None;
        self
    }

    /// The same tools with per-request author, atomic scopes and table allowlist.
    pub fn with_access(mut self, access: ToolAccess) -> Tools {
        self.author = access.author;
        self.write = access
            .scopes
            .as_ref()
            .is_none_or(|s| s.iter().any(|x| x == "rsim.whatif.write"));
        self.scopes = access.scopes;
        self.allowed_tables = access.allowed_tables;
        self
    }

    /// True when the caller is subject to atomic scope enforcement.
    pub fn is_scoped(&self) -> bool {
        self.scopes.is_some()
    }

    /// True if the caller holds `scope`.
    pub fn has_scope(&self, scope: &str) -> bool {
        match &self.scopes {
            None => scope != "rsim.whatif.write" || self.write,
            Some(list) => list.iter().any(|s| s == scope),
        }
    }

    /// True if the caller is permitted to read `table`.
    pub fn allows_table(&self, table: &str) -> bool {
        match &self.allowed_tables {
            None => true,
            Some(list) => list.iter().any(|t| t == table),
        }
    }

    /// Domain scope required for an MCP tool name.
    pub fn required_scope(tool: &str) -> Option<&'static str> {
        match tool {
            "list_devices" | "path_query" | "set_query" | "explain_step" => Some("rsim.twin.query"),
            "get_topology" => Some("rsim.twin.topology"),
            "list_tables" | "table_query" | "search" => Some("rsim.twin.tables"),
            "list_claims" | "run_claim" | "list_suites" | "run_suite" => Some("rsim.twin.claims"),
            "list_scenarios" | "get_scenario" | "impact_report" | "blast_radius" | "sweep" => {
                Some("rsim.whatif.read")
            }
            "create_scenario" | "clone_scenario" | "rebase_scenario" | "revert_scenario"
            | "add_layer" | "change_layer" | "delete_layer" => Some("rsim.whatif.write"),
            _ => None,
        }
    }

    fn require_scope(&self, scope: &str, subject: &str) -> Result<(), QueryError> {
        if self.has_scope(scope) {
            Ok(())
        } else {
            Err(QueryError::new(
                rsim_cli::ErrorCode::Forbidden,
                format!("{subject} requires the scope {scope}"),
            ))
        }
    }

    /// The named scenarios of the server.
    pub fn scenarios(&self) -> Result<&Scenarios, QueryError> {
        self.application.scenarios()
    }

    pub fn has_scenarios(&self) -> bool {
        self.application.has_scenarios()
    }

    pub fn named(&self, r: &Resolved) -> Result<Arc<Loaded>, QueryError> {
        self.application.models.named(r)
    }

    pub fn forget_scenario(&self, name: &str) {
        self.application.models.forget_scenario(name)
    }

    pub fn keep(&self, written: Written) -> rsim_contract::scenario::ScenarioOut {
        self.application.models.keep(written)
    }

    /// Calls a tool of the named scenarios. `None` is a name that is not
    /// such a tool.
    fn scenario_call(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
        response_limit: usize,
        preflight: &dyn Fn(&str) -> Result<(), QueryError>,
    ) -> Option<Result<String, QueryError>> {
        let op = registry::by_tool(name).filter(|op| registry::is_scenario(op))?;
        Some((|| {
            let s = self.scenarios()?;
            if op.effect == registry::Effect::ScenarioWrite && !self.has_scope("rsim.whatif.write")
            {
                return Err(QueryError::new(
                    rsim_cli::ErrorCode::Forbidden,
                    format!("the tool {name} requires the scope rsim.whatif.write"),
                ));
            }
            fn read<T: serde::de::DeserializeOwned>(
                arguments: &Map<String, Value>,
            ) -> Result<T, QueryError> {
                serde_json::from_value(Value::Object(arguments.clone()))
                    .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            }
            let who = self.author.as_str();
            let layer = |name: &str,
                         key: Option<&str>,
                         receipt: Option<bool>,
                         mutation: LayerMutation<'_>| {
                let reply = if receipt.unwrap_or(false) {
                    LayerReply::Receipt
                } else {
                    LayerReply::Full
                };
                let response = s.layer_json(
                    self,
                    who,
                    LayerRequest {
                        name,
                        key,
                        mutation,
                        reply,
                    },
                    response_limit,
                    |_| None,
                    preflight,
                )?;
                self.application.models.keep_twin(response.twin);
                Ok(String::from_utf8(response.bytes).expect("JSON is UTF-8"))
            };
            let written = match name {
                "list_scenarios" => {
                    if !arguments.is_empty() {
                        return Err(QueryError::new(
                            rsim_cli::ErrorCode::InvalidQuery,
                            "list_scenarios takes no argument".to_string(),
                        ));
                    }
                    return s.list().map(|o| text(&o));
                }
                "get_scenario" => {
                    let a: ScenarioArgs = read(arguments)?;
                    return s.get(&a.scenario, a.revision.as_deref()).map(|o| text(&o));
                }
                "create_scenario" => {
                    let a: CreateScenarioArgs = read(arguments)?;
                    let body = ScenarioIn {
                        name: a.scenario,
                        base: a.base,
                    };
                    s.create(self, who, None, &body)
                }
                "clone_scenario" => {
                    let a: CloneScenarioArgs = read(arguments)?;
                    let body = CloneIn {
                        name: a.name,
                        revision: a.revision,
                    };
                    s.clone_as(self, who, None, &a.scenario, &body)
                }
                "add_layer" => {
                    let a: AddLayerArgs = read(arguments)?;
                    let body = LayerIn {
                        title: a.title,
                        enabled: a.enabled,
                        edits: a.edits,
                    };
                    return layer(
                        &a.scenario,
                        a.idempotency_key.as_deref(),
                        a.receipt,
                        LayerMutation::Add(&body),
                    );
                }
                "change_layer" => {
                    let a: ChangeLayerArgs = read(arguments)?;
                    let body = LayerChange {
                        title: a.title,
                        enabled: a.enabled,
                        edits: a.edits,
                    };
                    return layer(
                        &a.scenario,
                        a.idempotency_key.as_deref(),
                        a.receipt,
                        LayerMutation::Edit {
                            layer: a.layer,
                            etag: &a.etag,
                            change: Some(&body),
                        },
                    );
                }
                "delete_layer" => {
                    let a: DeleteLayerArgs = read(arguments)?;
                    return layer(
                        &a.scenario,
                        a.idempotency_key.as_deref(),
                        a.receipt,
                        LayerMutation::Edit {
                            layer: a.layer,
                            etag: &a.etag,
                            change: None,
                        },
                    );
                }
                "rebase_scenario" => {
                    let a: RebaseArgs = read(arguments)?;
                    let body = RebaseIn {
                        base: a.base,
                        base_hashes: a.base_hashes,
                    };
                    s.rebase(self, who, &a.scenario, &body)
                }
                "revert_scenario" => {
                    let a: RevertArgs = read(arguments)?;
                    let body = RevertIn {
                        revision: a.revision,
                    };
                    s.revert(self, who, None, &a.scenario, &body)
                }
                _ => {
                    return Err(QueryError::new(
                        rsim_cli::ErrorCode::Internal,
                        format!("{name} has no call"),
                    ));
                }
            };
            encode(&self.keep(written?), response_limit)
        })())
    }

    pub fn store_status(&self) -> Option<StoreStatus> {
        self.application.models.store_status()
    }

    pub fn store_snapshot(
        &self,
        second: u64,
    ) -> Result<(Option<Arc<Loaded>>, Arc<Loaded>), QueryError> {
        self.application.models.store_snapshot(second)
    }

    /// Calls the tool `name`. `None` is a name that is not a tool.
    pub fn call(&self, name: &str, arguments: &Map<String, Value>) -> Option<Output> {
        self.call_bounded(name, arguments, usize::MAX, &|_| Ok(()))
    }

    pub(crate) fn call_bounded(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
        response_limit: usize,
        preflight: &dyn Fn(&str) -> Result<(), QueryError>,
    ) -> Option<Output> {
        if let Some(scope) = Self::required_scope(name)
            && let Err(e) = self.require_scope(scope, &format!("the tool {name}"))
        {
            return Some(error(e));
        }
        if let Some(r) = self.scenario_call(name, arguments, response_limit, preflight) {
            return Some(match r {
                Ok(json) => Output {
                    json,
                    is_error: false,
                    freshness: None,
                },
                Err(e) => error(e),
            });
        }
        let mut arguments = arguments.clone();
        let layers = match registry::by_tool(name) {
            Some(op) if op.layers => match take_layers(&mut arguments) {
                Ok(d) => d,
                Err(e) => return Some(error(e)),
            },
            _ => Layers::default(),
        };
        if (!layers.down.is_empty() || layers.scenario.is_some())
            && let Err(e) = self.require_scope("rsim.whatif.read", "what-if layers")
        {
            return Some(error(e));
        }
        let (arguments, down) = (&arguments, &layers);
        let freshness = std::cell::OnceCell::new();
        let observe = |twin: &Arc<Loaded>| {
            if let Some(status) = self.application.models.freshness(twin) {
                let _ = freshness.set(status);
            }
        };
        let with_layers = |topology: &str| self.twin_with(topology, down).inspect(observe);
        let r = match name {
            "list_devices" => args::topology(arguments)
                .and_then(|t| {
                    self.twin(&t)
                        .inspect(observe)
                        .map(|twin| commands::devices(&t, &twin))
                })
                .and_then(|o| answer(&o, freshness.get(), response_limit)),
            "path_query" => args::form(arguments).and_then(|form| {
                args::query(arguments, &["form", "compact"]).and_then(|q| {
                    let compact = match arguments.get("compact") {
                        None | Some(Value::Bool(false)) => false,
                        Some(Value::Bool(true)) if form == Form::Full => true,
                        _ => {
                            return Err(QueryError::new(
                                rsim_cli::ErrorCode::InvalidQuery,
                                "compact must be boolean and requires form full when true",
                            ));
                        }
                    };
                    let t = with_layers(&q.topology)?;
                    if compact {
                        let full = service::Request::Path(&q).execute(&t)?.full()?;
                        return answer(&json::compact(full)?, freshness.get(), response_limit);
                    }
                    match form {
                        Form::Full => commands::path(&q, &t)
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                        f => commands::path_brief(&q, &t, f)
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                    }
                })
            }),
            "set_query" => args::form(arguments).and_then(|form| {
                args::set_query(arguments, &["form", "compact"]).and_then(|q| {
                    let compact = match arguments.get("compact") {
                        None | Some(Value::Bool(false)) => false,
                        Some(Value::Bool(true)) if form == Form::Full => true,
                        _ => {
                            return Err(QueryError::new(
                                rsim_cli::ErrorCode::InvalidQuery,
                                "compact must be boolean and requires form full when true",
                            ));
                        }
                    };
                    let t = with_layers(&q.topology)?;
                    if compact {
                        let full = service::Request::Set(&q).execute(&t)?.full()?;
                        return answer(&json::compact(full)?, freshness.get(), response_limit);
                    }
                    match form {
                        Form::Full => commands::set(&q, &t)
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                        f => commands::set_brief(&q, &t, f)
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                    }
                })
            }),
            "explain_step" => args::source_lines(arguments).and_then(|lines| {
                if lines {
                    self.require_scope("rsim.twin.sources", "source_lines")?;
                }
                let with_lines = |mut o: rsim_contract::json::StepOut, t: &Loaded| {
                    if lines {
                        rsim_cli::sources::attach(&mut o, t);
                    }
                    answer(&o, freshness.get(), response_limit)
                };
                match args::mode(arguments) {
                    Ok(false) => args::step(arguments).and_then(|(q, at)| {
                        let t = with_layers(&q.topology)?;
                        commands::explain(&q, at, &t).and_then(|o| with_lines(o, &t))
                    }),
                    Ok(true) => args::set_step(arguments).and_then(|(q, at)| {
                        let t = with_layers(&q.topology)?;
                        commands::explain_set(&q, at, &t).and_then(|o| with_lines(o, &t))
                    }),
                    Err(e) => Err(e),
                }
            }),
            "list_tables" | "list_claims" | "list_suites" if !arguments.is_empty() => {
                Err(QueryError::new(
                    rsim_cli::ErrorCode::InvalidQuery,
                    format!("{name} takes no argument"),
                ))
            }
            "list_tables" => {
                let cat = tables::catalog();
                if self.allowed_tables.is_none() {
                    Ok(text(&cat))
                } else {
                    #[derive(Serialize)]
                    struct FilteredTablesOut<'a> {
                        rsim_json: u32,
                        kind: &'a str,
                        tables: Vec<&'static rsim_contract::table::TableDef>,
                    }
                    let filtered = FilteredTablesOut {
                        rsim_json: cat.rsim_json,
                        kind: &cat.kind,
                        tables: cat
                            .tables
                            .iter()
                            .filter(|t| self.allows_table(t.name))
                            .collect(),
                    };
                    Ok(text(&filtered))
                }
            }
            "search" => serde_json::from_value::<rsim_contract::args::SearchArgs>(Value::Object(
                arguments.clone(),
            ))
            .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            .and_then(|a| {
                let twin = with_layers(&a.topology)?;
                tables::search_permitted(&a.topology, &twin, &a.q, |name| self.allows_table(name))
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "list_claims" => Ok(text(&rsim_cli::claims::catalog())),
            "list_suites" => self
                .suites()
                .and_then(|s| s.list())
                .and_then(|o| answer(&o, freshness.get(), response_limit)),
            "run_suite" => serde_json::from_value::<rsim_contract::suite::SuiteArgs>(
                Value::Object(arguments.clone()),
            )
            .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            .and_then(|a| {
                let suite = self.suites()?.read(&a.suite)?;
                let twin = with_layers(&a.topology)?;
                rsim_cli::suites::run(&a.topology, &twin, &suite)
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "impact_report" => serde_json::from_value::<rsim_contract::impact::ImpactArgs>(
                Value::Object(arguments.clone()),
            )
            .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            .and_then(|a| {
                let suites = self.select_suites(a.suites.as_deref())?;
                let twin = with_layers(&a.topology)?;
                let base = self.base_of(&twin)?;
                rsim_cli::impact::report(&a.topology, &twin, &base, &suites, a.limit)
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "blast_radius" => args::set_query(arguments, &["limit"]).and_then(|q| {
                let limit = args::count(arguments, "limit")?;
                let (twin, layers) = if q.topology == STORE && down.scenario.is_some() {
                    let selected = self.sweep_layers(down)?;
                    observe(&selected.0);
                    selected
                } else {
                    (
                        with_layers(&q.topology)?,
                        rsim_cli::blast::Layers::default(),
                    )
                };
                let base = if layers.named.is_some() && layers.layers.is_empty() {
                    Arc::clone(&twin)
                } else {
                    self.base_of(&twin)?
                };
                rsim_cli::blast::radius_on(&q, &twin, &base, limit, layers.named_plan(), None)
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "sweep" => args::set_query(arguments, &args::SWEEP_FIELDS).and_then(|q| {
                let select = args::selector(arguments)?;
                let members = args::count(arguments, "members")?;
                let limit = args::count(arguments, "limit")?;
                let Some(data) = self.store_path().filter(|_| q.topology == STORE) else {
                    return Err(QueryError::new(
                        rsim_cli::ErrorCode::InvalidQuery,
                        "a sweep needs the topology store".to_string(),
                    ));
                };
                let options = args::sweep_options(arguments)?;
                let (twin, layers) = self.sweep_layers(down)?;
                observe(&twin);
                let base = if layers.layers.is_empty() {
                    twin.clone()
                } else {
                    self.base_of(&twin)?
                };
                let (default, maximum) = if self.server_sweep_cap {
                    (
                        rsim_contract::blast::SERVER_MEMBER_LIMIT,
                        rsim_contract::blast::SERVER_MEMBER_LIMIT_MAX,
                    )
                } else {
                    (
                        rsim_contract::blast::MEMBER_LIMIT,
                        rsim_contract::blast::MEMBER_LIMIT_MAX,
                    )
                };
                self.application
                    .models
                    .sweep_on(&base, &twin, options.preview, || {
                        rsim_cli::blast::sweep_with_cap(
                            &q, &twin, &base, data, &layers, &select, members, limit, default,
                            maximum, options,
                        )
                    })
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "get_topology" => serde_json::from_value::<rsim_contract::args::TopologyViewArgs>(
                Value::Object(arguments.clone()),
            )
            .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            .and_then(|a| {
                let t = a.topology.clone();
                let twin = self.twin(&t).inspect(observe)?;
                rsim_cli::topology::topology(&t, &twin, &a)
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "run_claim" => serde_json::from_value::<ClaimArgs>(Value::Object(arguments.clone()))
                .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
                .and_then(|a| {
                    let t = a.topology.clone();
                    let twin = with_layers(&t)?;
                    rsim_cli::claims::run(&t, &twin, &a)
                        .and_then(|o| answer(&o, freshness.get(), response_limit))
                }),
            "table_query" => {
                serde_json::from_value::<TableQueryArgs>(Value::Object(arguments.clone()))
                    .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
                    .and_then(|a| {
                        let t = a.topology.clone();
                        let twin = with_layers(&t)?;
                        let s = &a.selection;
                        let name = a.table.as_str();
                        if !self.allows_table(name) {
                            return Err(QueryError::new(
                                rsim_cli::ErrorCode::Forbidden,
                                format!("access to table {name} is not permitted"),
                            ));
                        }
                        match a.verb.unwrap_or_default() {
                            TableVerb::Show => tables::show(&t, &twin, name, s)
                                .and_then(|o| answer(&o, freshness.get(), response_limit)),
                            TableVerb::Top => tables::top(
                                &t,
                                &twin,
                                name,
                                a.column.as_deref().unwrap_or_default(),
                                a.count.unwrap_or(5),
                                a.ascending.unwrap_or(false),
                                s,
                            )
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                            TableVerb::Lpm => tables::lpm(
                                &t,
                                &twin,
                                name,
                                a.column.as_deref().unwrap_or("prefix"),
                                a.address.as_deref().unwrap_or_default(),
                                s,
                            )
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                            TableVerb::Unique => {
                                let mut sel = s.clone();
                                let columns = sel.columns.take().unwrap_or_default();
                                tables::unique(&t, &twin, name, &columns, &sel)
                                    .and_then(|o| answer(&o, freshness.get(), response_limit))
                            }
                            TableVerb::Summarize => tables::summarize(&t, &twin, name, s)
                                .and_then(|o| answer(&o, freshness.get(), response_limit)),
                        }
                    })
            }
            _ => return None,
        };
        Some(match r {
            Ok(json) => Output {
                json,
                is_error: false,
                freshness: freshness.into_inner(),
            },
            Err(e) => error(e),
        })
    }
}

/// The output of an error.
fn error(e: QueryError) -> Output {
    Output {
        json: text(&ErrorOut::new(e)),
        is_error: true,
        freshness: None,
    }
}

/// The layers of a call: the link-down layers of an unnamed scenario, or a
/// named scenario.
#[derive(Default)]
struct Layers {
    down: Vec<String>,
    scenario: Option<String>,
}

/// Takes the arguments `down` and `scenario` out of the arguments.
fn take_layers(arguments: &mut Map<String, Value>) -> Result<Layers, QueryError> {
    let scenario = match arguments.remove("scenario") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => {
            return Err(QueryError::new(
                rsim_cli::ErrorCode::InvalidQuery,
                "scenario is not a scenario name".to_string(),
            ));
        }
    };
    Ok(Layers {
        down: take_down(arguments)?,
        scenario,
    })
}

/// Takes the argument `down` out of the arguments: a list of
/// `<device>:<interface>`, or none.
fn take_down(arguments: &mut Map<String, Value>) -> Result<Vec<String>, QueryError> {
    let invalid = || {
        QueryError::new(
            rsim_cli::ErrorCode::InvalidQuery,
            "down is not a list of <device>:<interface>".to_string(),
        )
    };
    match arguments.remove("down") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|v| match v {
                Value::String(s) => Ok(s),
                _ => Err(invalid()),
            })
            .collect(),
        Some(_) => Err(invalid()),
    }
}

/// Include warnings in the result itself for clients that omit MCP metadata.
fn answer<T: Serialize>(
    value: &T,
    status: Option<&Freshness>,
    limit: usize,
) -> Result<String, QueryError> {
    #[derive(Serialize)]
    struct WithStatus<'a, T> {
        #[serde(flatten)]
        value: &'a T,
        freshness: &'a Freshness,
    }
    if let Some(freshness) = status
        && (freshness.failed_devices > 0
            || freshness.loading.is_some()
            || freshness.reload_error.is_some()
            || freshness.newest.as_ref() != Some(&freshness.served))
    {
        return encode(&WithStatus { value, freshness }, limit);
    }
    encode(value, limit)
}

fn encode<T: Serialize>(value: &T, limit: usize) -> Result<String, QueryError> {
    let mut buffer = rsim_cli::service::Buffer::new(limit);
    if serde_json::to_writer(&mut buffer, value).is_err() {
        return Err(if buffer.exceeded {
            QueryError::new(
                rsim_cli::ErrorCode::ResourceLimit,
                "tool result exceeds response capacity, narrow the request",
            )
        } else {
            QueryError::new(
                rsim_cli::ErrorCode::Internal,
                "could not encode the tool result",
            )
        });
    }
    Ok(String::from_utf8(buffer.into_bytes()).expect("JSON is UTF-8"))
}

fn text<T: Serialize>(v: &T) -> String {
    json::to_text(v, false)
}

/// The tool definitions, from the registry of operations. `names` are the
/// topology names. With `scenarios`, the list has the tools of the named
/// scenarios. With `suites`, it has the tools of the suites.
pub fn definitions(names: &[&str], scenarios: bool, suites: bool) -> Value {
    Value::Array(
        registry::OPERATIONS
            .iter()
            .filter(|op| scenarios || !registry::is_scenario(op))
            .filter(|op| suites || !registry::is_suite(op))
            .filter_map(|op| {
                Some(json!({
                    "name": op.tool?,
                    "description": op.description,
                    "inputSchema": registry::tool_input(op, names, scenarios),
                    "outputSchema": registry::tool_output(op),
                    "annotations": {"readOnlyHint": op.effect == registry::Effect::Read}
                }))
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn search_chooses_exact_or_substring_matching_within_the_allowlist() {
        for allowed in [vec!["functions".to_owned()], vec![]] {
            let client = super::Tools::default().with_access(super::ToolAccess {
                author: "reader".into(),
                scopes: Some(vec!["rsim.twin.tables".into()]),
                allowed_tables: Some(allowed.clone()),
            });
            let args = serde_json::json!({"topology":"leaf-spine","q":"eth9"});
            let response = client.call("search", args.as_object().unwrap()).unwrap();
            assert!(!response.is_error, "{}", response.json);
            let result: serde_json::Value = serde_json::from_str(&response.json).unwrap();
            let names: Vec<_> = result["groups"]
                .as_array()
                .unwrap()
                .iter()
                .map(|g| g["table"].as_str().unwrap())
                .collect();
            assert_eq!(names, allowed);
            if !allowed.is_empty() {
                let group = &result["groups"][0];
                assert_eq!(group["total"], 8);
                assert_eq!(group["columns"][0], "function");
                let hits: Vec<_> = group["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r[0].as_str().unwrap())
                    .collect();
                let expected: Vec<_> = (1..=4)
                    .flat_map(|n| [format!("leaf{n}/in/eth9"), format!("leaf{n}/out/eth9")])
                    .collect();
                assert_eq!(hits, expected);
            }
        }
    }

    #[test]
    fn scoped_tools_enforce_domain_scopes_and_table_allowlists() {
        let base = super::Tools::default();
        let scoped = base.with_access(super::ToolAccess {
            author: "analyst".into(),
            scopes: Some(vec!["rsim.twin.tables".into()]),
            allowed_tables: Some(vec!["fib".into()]),
        });
        let empty = serde_json::Map::new();
        // Path query is forbidden without rsim.twin.query.
        let denied = scoped.call("list_devices", &empty).unwrap();
        assert!(denied.is_error);
        assert!(denied.json.contains("forbidden"), "{}", denied.json);

        // list_tables returns only fib.
        let list = scoped.call("list_tables", &empty).unwrap();
        assert!(!list.is_error);
        let parsed: serde_json::Value = serde_json::from_str(&list.json).unwrap();
        let names: Vec<&str> = parsed["tables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["fib"]);

        // table_query on disallowed table is forbidden.
        let mut args = serde_json::Map::new();
        args.insert("topology".into(), serde_json::json!("mini-enterprise"));
        args.insert("table".into(), serde_json::json!("devices"));
        let denied_tbl = scoped.call("table_query", &args).unwrap();
        assert!(denied_tbl.is_error);
        assert!(denied_tbl.json.contains("forbidden"), "{}", denied_tbl.json);

        // table_query on allowed table succeeds.
        args.insert("table".into(), serde_json::json!("fib"));
        let ok_tbl = scoped.call("table_query", &args).unwrap();
        assert!(!ok_tbl.is_error, "{}", ok_tbl.json);

        // What-if down argument requires rsim.whatif.read.
        args.insert("down".into(), serde_json::json!(["r1:eth0"]));
        let denied_down = scoped.call("table_query", &args).unwrap();
        assert!(denied_down.is_error);
        assert!(
            denied_down.json.contains("rsim.whatif.read"),
            "{}",
            denied_down.json
        );
    }

    #[test]
    fn no_tool_gives_the_config_of_a_device() {
        let serde_json::Value::Array(tools) = super::definitions(&[], true, true) else {
            panic!("the definitions are not a list");
        };
        // The allowlist binds aliases to operations and the allowed response types.
        // A new alias or a configuration response on an old alias needs review.
        let approved = [
            (
                "list_devices",
                "listDevices",
                vec![rsim_contract::schema::<rsim_contract::json::DevicesOut>()],
            ),
            (
                "path_query",
                "runPathQuery",
                vec![
                    rsim_contract::schema::<rsim_contract::json::PathBriefOut>(),
                    rsim_contract::schema::<rsim_contract::json::PathAnswerOut>(),
                    rsim_contract::schema::<rsim_contract::json::CompactTraceOut>(),
                ],
            ),
            (
                "set_query",
                "runSetQuery",
                vec![
                    rsim_contract::schema::<rsim_contract::json::SetBriefOut>(),
                    rsim_contract::schema::<rsim_contract::json::SetAnswerOut>(),
                    rsim_contract::schema::<rsim_contract::json::CompactTraceOut>(),
                ],
            ),
            (
                "explain_step",
                "getStep",
                vec![rsim_contract::schema::<rsim_contract::json::StepOut>()],
            ),
            (
                "list_tables",
                "listTables",
                vec![rsim_contract::schema::<rsim_contract::table::TablesOut>()],
            ),
            (
                "table_query",
                "queryTable",
                vec![
                    rsim_contract::schema::<rsim_contract::table::TableOut>(),
                    rsim_contract::schema::<rsim_contract::table::UniqueOut>(),
                    rsim_contract::schema::<rsim_contract::table::SummarizeOut>(),
                ],
            ),
            (
                "search",
                "searchTwin",
                vec![rsim_contract::schema::<rsim_contract::table::SearchOut>()],
            ),
            (
                "list_claims",
                "listClaims",
                vec![rsim_contract::schema::<rsim_contract::claim::ClaimsOut>()],
            ),
            (
                "run_claim",
                "runClaim",
                vec![rsim_contract::schema::<rsim_contract::claim::ClaimOut>()],
            ),
            (
                "get_topology",
                "getTopology",
                vec![rsim_contract::schema::<rsim_contract::topology::TopologyOut>()],
            ),
            (
                "list_suites",
                "listSuites",
                vec![rsim_contract::schema::<rsim_contract::suite::SuitesOut>()],
            ),
            (
                "run_suite",
                "runSuite",
                vec![rsim_contract::schema::<rsim_contract::suite::SuiteOut>()],
            ),
            (
                "impact_report",
                "getImpact",
                vec![rsim_contract::schema::<rsim_contract::impact::ImpactOut>()],
            ),
            (
                "blast_radius",
                "blastRadius",
                vec![rsim_contract::schema::<rsim_contract::blast::BlastRadiusOut>()],
            ),
            (
                "sweep",
                "sweepLinks",
                vec![rsim_contract::schema::<rsim_contract::blast::SweepOut>()],
            ),
            (
                "list_scenarios",
                "listScenarios",
                vec![rsim_contract::schema::<rsim_contract::scenario::ScenariosOut>()],
            ),
            (
                "create_scenario",
                "createScenario",
                vec![rsim_contract::schema::<rsim_contract::scenario::ScenarioOut>()],
            ),
            (
                "get_scenario",
                "getScenario",
                vec![rsim_contract::schema::<rsim_contract::scenario::ScenarioOut>()],
            ),
            (
                "rebase_scenario",
                "rebaseScenario",
                vec![rsim_contract::schema::<rsim_contract::scenario::ScenarioOut>()],
            ),
            (
                "revert_scenario",
                "revertScenario",
                vec![rsim_contract::schema::<rsim_contract::scenario::ScenarioOut>()],
            ),
            (
                "clone_scenario",
                "cloneScenario",
                vec![rsim_contract::schema::<rsim_contract::scenario::ScenarioOut>()],
            ),
            (
                "add_layer",
                "addLayer",
                vec![
                    rsim_contract::schema::<rsim_contract::scenario::ScenarioOut>(),
                    rsim_contract::schema::<rsim_contract::scenario::LayerReceipt>(),
                ],
            ),
            (
                "change_layer",
                "changeLayer",
                vec![
                    rsim_contract::schema::<rsim_contract::scenario::ScenarioOut>(),
                    rsim_contract::schema::<rsim_contract::scenario::LayerReceipt>(),
                ],
            ),
            (
                "delete_layer",
                "deleteLayer",
                vec![
                    rsim_contract::schema::<rsim_contract::scenario::ScenarioOut>(),
                    rsim_contract::schema::<rsim_contract::scenario::LayerReceipt>(),
                ],
            ),
        ];
        assert_eq!(tools.len(), approved.len());
        for (alias, id, expected) in approved {
            let op = rsim_contract::registry::by_tool(alias).unwrap();
            assert_eq!(op.id, id);
            let actual: Vec<_> = op.outputs.iter().map(|render| render()).collect();
            assert_eq!(actual, expected, "{alias}");
            let matches: Vec<_> = tools.iter().filter(|t| t["name"] == alias).collect();
            assert_eq!(matches.len(), 1, "{alias}");
            let schema = &matches[0]["outputSchema"];
            let any = schema["anyOf"].as_array().unwrap();
            assert_eq!(any.len(), expected.len() + 1, "{alias}");
            for (wire, allowed) in any.iter().zip(&expected) {
                assert_eq!(wire["properties"], allowed["properties"], "{alias}");
                assert_eq!(wire["required"], allowed["required"], "{alias}");
            }
            assert_eq!(
                schema["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                ["freshness"]
            );
        }
        for id in ["listConfigSections", "getConfigText"] {
            let op = rsim_contract::registry::OPERATIONS
                .iter()
                .find(|o| o.id == id)
                .unwrap();
            assert_eq!(op.tool, None, "{id}");
        }
    }
}
