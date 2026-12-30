//! The registry of the operations. The MCP tools, the CLI commands and the
//! HTTP routes come from it.

use serde_json::{Value, json};

use crate::args::{
    ConfigSectionsArgs, ConfigTextArgs, LayerArgs, PathQueryArgs, SearchArgs, SetQueryArgs,
    StepArgs, TableQueryArgs, TopologyArgs, TopologyViewArgs,
};
use crate::blast::{BlastRadiusArgs, BlastRadiusOut, SweepArgs, SweepOut};
use crate::claim::{ClaimArgs, ClaimOut, ClaimsOut};
use crate::impact::{ImpactArgs, ImpactOut};
use crate::json::{
    DevicesOut, ErrorOut, PathAnswerOut, PathBriefOut, SetAnswerOut, SetBriefOut, StepOut,
    TopologiesOut,
};
use crate::scenario::{
    AddLayerArgs, ChangeLayerArgs, CloneScenarioArgs, CreateScenarioArgs, DeleteLayerArgs,
    NamedArgs, RebaseArgs, RevertArgs, ScenarioArgs, ScenarioOut, ScenariosOut,
};
use crate::schema;
use crate::source::{ConfigSectionsOut, ConfigTextOut};
use crate::suite::{SuiteArgs, SuiteOut, SuitesOut};
use crate::table::{SearchOut, SummarizeOut, TableOut, TablesOut, UniqueOut};
use crate::topology::TopologyOut;

/// What an operation changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// It changes nothing.
    Read,
    /// It writes scenario files.
    ScenarioWrite,
}

/// An HTTP method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Patch,
    Delete,
}

/// One operation of the registry.
#[derive(Clone, Copy, Debug)]
pub struct Operation {
    /// The `operationId` of the OpenAPI document.
    pub id: &'static str,
    pub description: &'static str,
    pub effect: Effect,
    /// The name of the MCP tool, if the operation is a tool.
    pub tool: Option<&'static str>,
    /// The command of `rsim`, if the operation is a command.
    pub command: Option<&'static str>,
    /// The HTTP method and path, if the operation is an HTTP operation.
    pub http: Option<(Method, &'static str)>,
    /// The schema of the arguments, if the operation takes arguments.
    pub input: Option<fn() -> Value>,
    /// True if the tool takes the layers of [`LayerArgs`] on a store twin.
    pub layers: bool,
    /// The schemas of the success outputs.
    pub outputs: &'static [fn() -> Value],
}

/// The operations, in a fixed order.
pub const OPERATIONS: &[Operation] = &[
    Operation {
        id: "listTopologies",
        description: "Twins",
        effect: Effect::Read,
        tool: None,
        command: None,
        http: Some((Method::Get, "/v1/twins")),
        input: None,
        layers: false,
        outputs: &[schema::<TopologiesOut>],
    },
    Operation {
        id: "listDevices",
        description: "Devices",
        effect: Effect::Read,
        tool: Some("list_devices"),
        command: Some("devices"),
        http: Some((Method::Get, "/v1/twins/{twin}/tables/devices/rows")),
        input: Some(schema::<TopologyArgs>),
        layers: false,
        outputs: &[schema::<DevicesOut>],
    },
    Operation {
        id: "runPathQuery",
        description: "Path query",
        effect: Effect::Read,
        tool: Some("path_query"),
        command: Some("path"),
        http: Some((Method::Post, "/v1/twins/{twin}/queries")),
        input: Some(schema::<PathQueryArgs>),
        layers: true,
        outputs: &[
            schema::<PathBriefOut>,
            schema::<PathAnswerOut>,
            schema::<crate::json::CompactTraceOut>,
        ],
    },
    Operation {
        id: "runSetQuery",
        description: "Set query",
        effect: Effect::Read,
        tool: Some("set_query"),
        command: Some("set"),
        http: Some((Method::Post, "/v1/twins/{twin}/queries")),
        input: Some(schema::<SetQueryArgs>),
        layers: true,
        outputs: &[
            schema::<SetBriefOut>,
            schema::<SetAnswerOut>,
            schema::<crate::json::CompactTraceOut>,
        ],
    },
    Operation {
        id: "getStep",
        description: "Trace step",
        effect: Effect::Read,
        tool: Some("explain_step"),
        command: Some("explain"),
        http: Some((
            Method::Get,
            "/v1/twins/{twin}/queries/{qid}/branches/{b}/steps/{s}",
        )),
        input: Some(schema::<StepArgs>),
        layers: true,
        outputs: &[schema::<StepOut>],
    },
    Operation {
        id: "listTables",
        description: "Table catalog",
        effect: Effect::Read,
        tool: Some("list_tables"),
        command: Some("tables"),
        http: Some((Method::Get, "/v1/tables")),
        input: Some(empty),
        layers: false,
        outputs: &[schema::<TablesOut>],
    },
    Operation {
        id: "queryTable",
        description: "Table query",
        effect: Effect::Read,
        tool: Some("table_query"),
        command: Some("<twin> <table>"),
        http: Some((Method::Get, "/v1/twins/{twin}/tables/{table}/rows")),
        input: Some(schema::<TableQueryArgs>),
        layers: true,
        outputs: &[
            schema::<TableOut>,
            schema::<UniqueOut>,
            schema::<SummarizeOut>,
        ],
    },
    Operation {
        id: "searchTwin",
        description: "Search",
        effect: Effect::Read,
        tool: Some("search"),
        command: Some("<twin> search"),
        http: Some((Method::Get, "/v1/twins/{twin}/search")),
        input: Some(schema::<SearchArgs>),
        layers: true,
        outputs: &[schema::<SearchOut>],
    },
    Operation {
        id: "listClaims",
        description: "Claim catalog",
        effect: Effect::Read,
        tool: Some("list_claims"),
        command: Some("<twin> claim list"),
        http: Some((Method::Get, "/v1/claims")),
        input: Some(empty),
        layers: false,
        outputs: &[schema::<ClaimsOut>],
    },
    Operation {
        id: "runClaim",
        description: "Claim result",
        effect: Effect::Read,
        tool: Some("run_claim"),
        command: Some("<twin> claim run"),
        http: Some((Method::Get, "/v1/twins/{twin}/claims/{claim}")),
        input: Some(schema::<ClaimArgs>),
        layers: true,
        outputs: &[schema::<ClaimOut>],
    },
    Operation {
        id: "getTopology",
        description: "Topology",
        effect: Effect::Read,
        tool: Some("get_topology"),
        command: Some("<twin> topology"),
        http: Some((Method::Get, "/v1/twins/{twin}/topology")),
        input: Some(schema::<TopologyViewArgs>),
        layers: false,
        outputs: &[schema::<TopologyOut>],
    },
    Operation {
        id: "listConfigSections",
        description: "Config sections",
        effect: Effect::Read,
        tool: None,
        command: Some("<twin> config sections"),
        http: Some((Method::Get, "/v1/twins/{twin}/config/sections")),
        input: Some(schema::<ConfigSectionsArgs>),
        layers: false,
        outputs: &[schema::<ConfigSectionsOut>],
    },
    Operation {
        id: "getConfigText",
        description: "Config text",
        effect: Effect::Read,
        tool: None,
        command: Some("<twin> config show"),
        http: Some((Method::Get, "/v1/twins/{twin}/config")),
        input: Some(schema::<ConfigTextArgs>),
        layers: false,
        outputs: &[schema::<ConfigTextOut>],
    },
    Operation {
        id: "listSuites",
        description: "Suites",
        effect: Effect::Read,
        tool: Some("list_suites"),
        command: None,
        http: Some((Method::Get, "/v1/suites")),
        input: Some(empty),
        layers: false,
        outputs: &[schema::<SuitesOut>],
    },
    Operation {
        id: "runSuite",
        description: "Suite result",
        effect: Effect::Read,
        tool: Some("run_suite"),
        command: Some("suite"),
        http: Some((Method::Get, "/v1/twins/{twin}/suites/{suite}")),
        input: Some(schema::<SuiteArgs>),
        layers: true,
        outputs: &[schema::<SuiteOut>],
    },
    Operation {
        id: "getImpact",
        description: "Impact report",
        effect: Effect::Read,
        tool: Some("impact_report"),
        command: Some("impact"),
        http: Some((Method::Get, "/v1/twins/{twin}/impact")),
        input: Some(schema::<ImpactArgs>),
        layers: true,
        outputs: &[schema::<ImpactOut>],
    },
    Operation {
        id: "blastRadius",
        description: "Blast radius of a set query",
        effect: Effect::Read,
        tool: Some("blast_radius"),
        command: Some("blast-radius"),
        http: Some((Method::Post, "/v1/twins/{twin}/blast-radius")),
        input: Some(no_form::<BlastRadiusArgs>),
        layers: true,
        outputs: &[schema::<BlastRadiusOut>],
    },
    Operation {
        id: "sweepLinks",
        description: "Sweep of the link failures for a set query",
        effect: Effect::Read,
        tool: Some("sweep"),
        command: Some("sweep"),
        http: Some((Method::Post, "/v1/twins/{twin}/sweep")),
        input: Some(no_form::<SweepArgs>),
        layers: true,
        outputs: &[schema::<SweepOut>],
    },
    Operation {
        id: "listScenarios",
        description: "Scenarios",
        effect: Effect::Read,
        tool: Some("list_scenarios"),
        command: Some("scenario list"),
        http: Some((Method::Get, "/v1/scenarios")),
        input: Some(empty),
        layers: false,
        outputs: &[schema::<ScenariosOut>],
    },
    Operation {
        id: "createScenario",
        description: "New scenario",
        effect: Effect::ScenarioWrite,
        tool: Some("create_scenario"),
        command: Some("scenario create"),
        http: Some((Method::Post, "/v1/scenarios")),
        input: Some(schema::<CreateScenarioArgs>),
        layers: false,
        outputs: &[schema::<ScenarioOut>],
    },
    Operation {
        id: "getScenario",
        description: "Scenario",
        effect: Effect::Read,
        tool: Some("get_scenario"),
        command: Some("scenario show"),
        http: Some((Method::Get, "/v1/scenarios/{scenario}")),
        input: Some(schema::<ScenarioArgs>),
        layers: false,
        outputs: &[schema::<ScenarioOut>],
    },
    Operation {
        id: "rebaseScenario",
        description: "Rebase",
        effect: Effect::ScenarioWrite,
        tool: Some("rebase_scenario"),
        command: Some("scenario rebase"),
        http: Some((Method::Patch, "/v1/scenarios/{scenario}")),
        input: Some(schema::<RebaseArgs>),
        layers: false,
        outputs: &[schema::<ScenarioOut>],
    },
    Operation {
        id: "revertScenario",
        description: "Revert",
        effect: Effect::ScenarioWrite,
        tool: Some("revert_scenario"),
        command: Some("scenario revert"),
        http: Some((Method::Post, "/v1/scenarios/{scenario}/revert")),
        input: Some(schema::<RevertArgs>),
        layers: false,
        outputs: &[schema::<ScenarioOut>],
    },
    Operation {
        id: "cloneScenario",
        description: "Clone",
        effect: Effect::ScenarioWrite,
        tool: Some("clone_scenario"),
        command: Some("scenario clone"),
        http: Some((Method::Post, "/v1/scenarios/{scenario}/clone")),
        input: Some(schema::<CloneScenarioArgs>),
        layers: false,
        outputs: &[schema::<ScenarioOut>],
    },
    Operation {
        id: "addLayer",
        description: "New layer",
        effect: Effect::ScenarioWrite,
        tool: Some("add_layer"),
        command: Some("scenario add-layer"),
        http: Some((Method::Post, "/v1/scenarios/{scenario}/layers")),
        input: Some(schema::<AddLayerArgs>),
        layers: false,
        outputs: &[
            schema::<ScenarioOut>,
            schema::<crate::scenario::LayerReceipt>,
        ],
    },
    Operation {
        id: "changeLayer",
        description: "Layer change",
        effect: Effect::ScenarioWrite,
        tool: Some("change_layer"),
        command: Some("scenario change-layer"),
        http: Some((Method::Patch, "/v1/scenarios/{scenario}/layers/{n}")),
        input: Some(schema::<ChangeLayerArgs>),
        layers: false,
        outputs: &[
            schema::<ScenarioOut>,
            schema::<crate::scenario::LayerReceipt>,
        ],
    },
    Operation {
        id: "deleteLayer",
        description: "Layer removal",
        effect: Effect::ScenarioWrite,
        tool: Some("delete_layer"),
        command: Some("scenario delete-layer"),
        http: Some((Method::Delete, "/v1/scenarios/{scenario}/layers/{n}")),
        input: Some(schema::<DeleteLayerArgs>),
        layers: false,
        outputs: &[
            schema::<ScenarioOut>,
            schema::<crate::scenario::LayerReceipt>,
        ],
    },
];

/// The schema of an operation with no arguments.
fn empty() -> Value {
    json!({"type": "object", "properties": {}})
}

/// The operation of an MCP tool.
pub fn by_tool(tool: &str) -> Option<&'static Operation> {
    OPERATIONS.iter().find(|o| o.tool == Some(tool))
}

/// True for an operation that reads the suite folder of a server.
pub fn is_suite(op: &Operation) -> bool {
    matches!(op.id, "listSuites" | "runSuite")
}

/// True for an operation on the named scenarios.
pub fn is_scenario(op: &Operation) -> bool {
    op.http
        .is_some_and(|(_, path)| path.starts_with("/v1/scenarios"))
}

/// The schema of `T`, which has the fields of a set query, with no answer
/// form.
fn no_form<T: schemars::JsonSchema>() -> Value {
    let mut s = schema::<T>();
    if let Some(Value::Object(p)) = s.get_mut("properties") {
        p.remove("form");
    }
    if let Some(Value::Object(d)) = s.get_mut("$defs") {
        d.remove("Form");
    }
    s
}

/// The input schema of a tool: the schema of its arguments and, with
/// `layers`, the fields of [`LayerArgs`], with the topology names as an
/// enumeration and no other field. With `scenarios`, a tool with `layers`
/// also has the fields of [`NamedArgs`].
pub fn tool_input(op: &Operation, topologies: &[&str], scenarios: bool) -> Value {
    let mut s = op.input.map_or_else(|| json!({"type": "object"}), |f| f());
    if matches!(op.tool, Some("path_query" | "set_query")) {
        s["properties"]["compact"] =
            json!({"type":"boolean","description":"Return the trace dictionary with form full"});
    }
    let mut extra = Vec::new();
    if op.layers {
        extra.push(schema::<LayerArgs>());
        if scenarios {
            extra.push(schema::<NamedArgs>());
        }
    }
    for mut e in extra {
        if let (Some(Value::Object(props)), Value::Object(more)) =
            (s.get_mut("properties"), e["properties"].take())
        {
            props.extend(more);
        }
    }
    if let Some(t) = s.pointer_mut("/properties/topology") {
        t["enum"] = json!(topologies);
    }
    s["additionalProperties"] = json!(false);
    s
}

/// The output schema of a tool: one of its success outputs, or the error
/// object.
pub fn tool_output(op: &Operation) -> Value {
    let mut any: Vec<Value> = op.outputs.iter().map(|f| strip(f())).collect();
    any.push(strip(schema::<ErrorOut>()));
    let mut defs = serde_json::Map::new();
    let freshness = schema::<crate::twin::Freshness>();
    for s in op
        .outputs
        .iter()
        .map(|f| f())
        .chain([schema::<ErrorOut>(), freshness.clone()])
    {
        if let Some(Value::Object(d)) = s.get("$defs") {
            for (k, v) in d {
                defs.insert(k.clone(), v.clone());
            }
        }
    }
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {"freshness": strip(freshness)},
        "anyOf": any,
        "$defs": defs
    })
}

/// A schema with no `$schema` and no `$defs`, for a place inside another
/// schema that holds the definitions.
fn strip(mut s: Value) -> Value {
    if let Value::Object(m) = &mut s {
        m.remove("$schema");
        m.remove("$defs");
    }
    s
}
