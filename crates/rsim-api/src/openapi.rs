//! The OpenAPI 3.1 document of the API, generated from the route table and
//! the schemas of the contract types.

use serde_json::{Map, Value, json};

use rsim_contract::args::{PathQueryArgs, SetQueryArgs};
use rsim_contract::blast::{BlastRadiusArgs, BlastRadiusOut, SweepArgs, SweepOut};
use rsim_contract::claim::{ClaimOut, ClaimsOut};
use rsim_contract::diff::{ClaimDiffOut, QueryDiffOut};
use rsim_contract::impact::ImpactOut;
use rsim_contract::json::{PathAnswerOut, PathBriefOut, SetAnswerOut, SetBriefOut, StepOut};
use rsim_contract::schema;
use rsim_contract::source::{ConfigSectionsOut, ConfigTextOut, SourceLinesOut};
use rsim_contract::suite::{SuiteFile, SuiteOut, SuitesOut};
use rsim_contract::table::{SearchOut, SummarizeOut, TableDiffOut, TableOut, TablesOut, UniqueOut};
use rsim_contract::topology::TopologyOut;

use crate::handler::contract_version;

/// One HTTP operation of the API.
pub struct Route {
    pub method: &'static str,
    pub path: &'static str,
    pub id: &'static str,
    pub summary: &'static str,
    /// The query parameters: name and description.
    pub query: &'static [(&'static str, &'static str)],
    /// The schemas of the request body, if the operation takes one.
    pub body: &'static [fn() -> Value],
    /// The status of a success and the schemas of its body.
    pub ok: (u16, &'static [fn() -> Value]),
}

fn object() -> Value {
    json!({"type": "object"})
}

/// The URL selects the twin and the answer form.
fn query_body(mut body: Value, set: bool) -> Value {
    let required = body["required"].as_array_mut().unwrap();
    required.retain(|name| name != "topology");
    if set {
        required.push(json!("mode"));
    }
    let fields = &mut body["properties"];
    fields["topology"] = json!({"description": "Ignored. The URL selects the twin."});
    fields["form"] = json!({"description": "Ignored. Select the answer form in the URL."});
    fields["mode"] = if set {
        json!({"const": "set"})
    } else {
        json!({"enum": ["path", null], "description": "Omitted or null selects a path query."})
    };
    body
}

fn full_answer(mut body: Value) -> Value {
    body["properties"]["comparison"] = json!({"$ref": "#/components/schemas/QueryDiffOut"});
    body["properties"]["drawing"] = json!({"$ref": "#/components/schemas/TopologyOut"});
    body
}

const ANSWER_QUERY: &[(&str, &str)] = &[
    ("form", "Answer form"),
    ("against", "Compare a full answer with this twin"),
    (
        "compact",
        "Use a response-local trace dictionary with form=full",
    ),
    (
        "drawing",
        "Include the path drawing with form=full (requires rsim.twin.topology)",
    ),
];

const SELECTION: &[(&str, &str)] = &[
    ("columns", "Columns"),
    ("sort", "Sort order"),
    ("limit", "Page size"),
    ("cursor", "Cursor"),
];

/// The first segments after `/v1/twins/{twin}/` of the routes that take
/// the parameter `down`.
const LAYERED: [&str; 8] = [
    "queries",
    "tables",
    "claims",
    "search",
    "suites",
    "impact",
    "blast-radius",
    "sweep",
];

/// True if the route of the segments after `/v1/twins/{twin}` reads the
/// suite folder.
pub fn reads_suites(rest: &[&str]) -> bool {
    matches!(rest.first(), Some(&"suites" | &"impact"))
}

/// True if the route of the segments after `/v1/twins/{twin}` takes the
/// parameter `down`.
pub fn takes_layers(rest: &[&str]) -> bool {
    rest.first().is_some_and(|s| LAYERED.contains(s))
}

/// The topology view accepts exactly these HTTP query keys. The MCP
/// schema uses arrays named `devices` and `layers` instead.
pub(crate) const TOPOLOGY_QUERY: &[(&str, &str)] = &[
    ("level", "Level"),
    ("layer", "Layers"),
    ("device", "Devices"),
    ("around", "Devices at the centre of the neighbourhood"),
    ("hops", "Hops"),
    ("claims", "Claims"),
    ("protocol", "Underlay protocols: bgp, ospf"),
    ("family", "Address families of the underlay BGP sessions"),
    ("format", "Format"),
];

/// The routes, in a fixed order.
pub const ROUTES: &[Route] = &[
    Route {
        method: "get",
        path: "/v1",
        id: "getEntry",
        summary: "Entry point",
        query: &[],
        body: &[],
        ok: (200, &[object]),
    },
    Route {
        method: "get",
        path: "/v1/openapi.json",
        id: "getOpenApi",
        summary: "OpenAPI document",
        query: &[],
        body: &[],
        ok: (200, &[object]),
    },
    Route {
        method: "get",
        path: "/v1/tables",
        id: "listTables",
        summary: "Table catalog",
        query: &[],
        body: &[],
        ok: (200, &[schema::<TablesOut>]),
    },
    Route {
        method: "get",
        path: "/v1/claims",
        id: "listClaims",
        summary: "Claim catalog",
        query: &[],
        body: &[],
        ok: (200, &[schema::<ClaimsOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins",
        id: "listTopologies",
        summary: "Twins",
        query: &[],
        body: &[],
        ok: (200, &[object]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}",
        id: "getTwin",
        summary: "Twin",
        query: &[],
        body: &[],
        ok: (200, &[object]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/tables/{table}/rows",
        id: "queryTable",
        summary: "Table rows",
        query: SELECTION,
        body: &[],
        ok: (200, &[schema::<TableOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/tables/{table}/summary",
        id: "summarizeTable",
        summary: "Table summary",
        query: &[],
        body: &[],
        ok: (200, &[schema::<SummarizeOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/tables/{table}/unique",
        id: "uniqueTable",
        summary: "Distinct values",
        query: &[("columns", "Columns")],
        body: &[],
        ok: (200, &[schema::<UniqueOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/tables/{table}/top",
        id: "topTable",
        summary: "Top rows",
        query: &[
            ("column", "Column"),
            ("count", "Row count"),
            ("ascending", "Ascending"),
        ],
        body: &[],
        ok: (200, &[schema::<TableOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/tables/{table}/lpm",
        id: "lpmTable",
        summary: "Longest prefix match",
        query: &[("address", "Address"), ("column", "Prefix column")],
        body: &[],
        ok: (200, &[schema::<TableOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/tables/{table}/export",
        id: "exportTable",
        summary: "Table export",
        query: &[
            ("format", "File format"),
            ("columns", "Columns"),
            ("sort", "Sort order"),
        ],
        body: &[],
        ok: (200, &[]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/tables/{table}/diff",
        id: "diffTable",
        summary: "Table difference",
        query: &[
            ("against", "Compared twin"),
            ("columns", "Columns"),
            ("limit", "Page size"),
            ("cursor", "Cursor"),
        ],
        body: &[],
        ok: (200, &[schema::<TableDiffOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/search",
        id: "searchTwin",
        summary: "Search",
        query: &[("q", "Search text")],
        body: &[],
        ok: (200, &[schema::<SearchOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/coverage",
        id: "getCoverage",
        summary: "Coverage report",
        query: &[("limit", "Page size"), ("cursor", "Cursor")],
        body: &[],
        ok: (200, &[schema::<TableOut>]),
    },
    Route {
        method: "post",
        path: "/v1/twins/{twin}/queries",
        id: "createQuery",
        summary: "New query",
        query: ANSWER_QUERY,
        body: &[
            || query_body(schema::<PathQueryArgs>(), false),
            || query_body(schema::<SetQueryArgs>(), true),
        ],
        ok: (303, &[object]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/queries/{qid}",
        id: "getQuery",
        summary: "Query answer",
        query: ANSWER_QUERY,
        body: &[],
        ok: (
            200,
            &[
                schema::<PathBriefOut>,
                schema::<SetBriefOut>,
                || full_answer(schema::<rsim_contract::json::CompactTraceOut>()),
                || full_answer(schema::<PathAnswerOut>()),
                || full_answer(schema::<SetAnswerOut>()),
            ],
        ),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/queries/{qid}/branches/{branch}/steps/{step}",
        id: "getStep",
        summary: "Trace step",
        query: &[
            ("reply_of", "Reply of branch"),
            ("source_lines", "Source lines"),
        ],
        body: &[],
        ok: (200, &[schema::<StepOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/sources",
        id: "getSourceLines",
        summary: "Source lines",
        query: &[("file", "Source file"), ("lines", "Line range")],
        body: &[],
        ok: (200, &[schema::<SourceLinesOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/config/sections",
        id: "listConfigSections",
        summary: "Config sections",
        query: &[("device", "Device")],
        body: &[],
        ok: (200, &[schema::<ConfigSectionsOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/config",
        id: "getConfigText",
        summary: "Config text",
        query: &[
            ("device", "Device"),
            ("section", "Section"),
            ("lines", "Line range"),
        ],
        body: &[],
        ok: (200, &[schema::<ConfigTextOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/queries/{qid}/claims/{claim}",
        id: "runQueryClaim",
        summary: "Query claim",
        query: &[("min", "Minimum MTU")],
        body: &[],
        ok: (200, &[schema::<ClaimOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/claims/{claim}",
        id: "runClaim",
        summary: "Claim",
        query: &[("device", "Devices"), ("min", "Minimum MTU")],
        body: &[],
        ok: (200, &[schema::<ClaimOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/claims/{claim}/diff",
        id: "diffClaim",
        summary: "Claim difference",
        query: &[
            ("against", "Compared twin"),
            ("device", "Devices"),
            ("min", "Minimum MTU"),
        ],
        body: &[],
        ok: (200, &[schema::<ClaimDiffOut>]),
    },
    Route {
        method: "get",
        path: "/v1/suites",
        id: "listSuites",
        summary: "Suites",
        query: &[],
        body: &[],
        ok: (200, &[schema::<SuitesOut>]),
    },
    Route {
        method: "put",
        path: "/v1/suites/{suite}",
        id: "putSuite",
        summary: "Suite",
        query: &[],
        body: &[schema::<SuiteFile>],
        ok: (200, &[schema::<SuiteFile>]),
    },
    Route {
        method: "delete",
        path: "/v1/suites/{suite}",
        id: "deleteSuite",
        summary: "Suite removal",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/suites/{suite}",
        id: "runSuite",
        summary: "Suite result",
        query: &[],
        body: &[],
        ok: (200, &[schema::<SuiteOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/impact",
        id: "getImpact",
        summary: "Impact report",
        query: &[
            ("against", "Compared twin"),
            ("suite", "Suites"),
            ("limit", "Most route changes of each list"),
        ],
        body: &[],
        ok: (200, &[schema::<ImpactOut>]),
    },
    Route {
        method: "post",
        path: "/v1/twins/{twin}/blast-radius",
        id: "blastRadius",
        summary: "Blast radius",
        query: &[("against", "Compared twin")],
        body: &[schema::<BlastRadiusArgs>],
        ok: (200, &[schema::<BlastRadiusOut>]),
    },
    Route {
        method: "post",
        path: "/v1/twins/{twin}/sweep",
        id: "sweepLinks",
        summary: "Link failure sweep",
        query: &[],
        body: &[schema::<SweepArgs>],
        ok: (200, &[schema::<SweepOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/topology",
        id: "getTopology",
        summary: "Topology",
        query: TOPOLOGY_QUERY,
        body: &[],
        ok: (200, &[schema::<TopologyOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/queries/{qid}/topology",
        id: "getPathDrawing",
        summary: "Path drawing",
        query: &[("format", "Format")],
        body: &[],
        ok: (200, &[schema::<TopologyOut>]),
    },
    Route {
        method: "get",
        path: "/v1/twins/{twin}/queries/{qid}/diff",
        id: "diffQuery",
        summary: "Query difference",
        query: &[("against", "Compared twin")],
        body: &[],
        ok: (200, &[schema::<QueryDiffOut>]),
    },
    Route {
        method: "post",
        path: "/v1/twins/{twin}/batch",
        id: "runBatch",
        summary: "Batch",
        query: &[],
        body: &[object],
        ok: (200, &[object]),
    },
    Route {
        method: "post",
        path: "/mcp",
        id: "mcpMessage",
        summary: "MCP message",
        query: &[],
        body: &[object],
        ok: (200, &[object]),
    },
];

/// Moves the definitions of a schema into `components`, with each
/// reference to them, and gives a reference to the schema.
fn component(mut s: Value, components: &mut Map<String, Value>) -> Value {
    fn rewrite(v: &mut Value) {
        match v {
            Value::Object(m) => {
                if let Some(Value::String(r)) = m.get_mut("$ref")
                    && let Some(rest) = r.strip_prefix("#/$defs/")
                {
                    *r = format!("#/components/schemas/{rest}");
                }
                for c in m.values_mut() {
                    rewrite(c);
                }
            }
            Value::Array(a) => a.iter_mut().for_each(rewrite),
            _ => {}
        }
    }
    rewrite(&mut s);
    let Value::Object(mut m) = s else {
        return s;
    };
    m.remove("$schema");
    if let Some(Value::Object(defs)) = m.remove("$defs") {
        for (k, v) in defs {
            components.insert(k, v);
        }
    }
    match m.get("title").and_then(Value::as_str).map(str::to_string) {
        Some(name)
            if m.get("type").is_some() || m.get("oneOf").is_some() || m.get("anyOf").is_some() =>
        {
            components.insert(name.clone(), Value::Object(m));
            json!({"$ref": format!("#/components/schemas/{name}")})
        }
        _ => Value::Object(m),
    }
}

fn one_of(list: &[fn() -> Value], components: &mut Map<String, Value>) -> Value {
    let v: Vec<Value> = list.iter().map(|f| component(f(), components)).collect();
    match v.as_slice() {
        [one] => one.clone(),
        _ => json!({"oneOf": v}),
    }
}

/// Each route of the API: the twin routes, the inventory routes and the
/// sign-in and admin routes.
pub fn all_routes() -> impl Iterator<Item = &'static Route> {
    ROUTES
        .iter()
        .chain(crate::scenarios::ROUTES)
        .chain(crate::drafts::ROUTES)
        .chain(crate::github::ROUTES)
        .chain(crate::inventory::ROUTES)
        .chain(crate::inventory::sites::ROUTES)
        .chain(crate::auth::ROUTES)
}

/// The security requirement of a gate: none for an open route, a session
/// for a route of the browser session, else a session or a token with the
/// scope or with one of the scopes.
fn security(route: &Route) -> Value {
    use crate::auth::Gate;
    if crate::inventory::sites::ROUTES
        .iter()
        .any(|r| r.id == route.id)
    {
        let scopes = crate::inventory::sites::SCOPES;
        return json!([{"session": scopes}, {"token": scopes}]);
    }
    match crate::auth::gate_of(route) {
        Gate::Open => json!([]),
        Gate::SessionScope(s) => json!([{"session": [s]}]),
        Gate::SignedIn => json!([{"session": []}, {"token": []}]),
        Gate::Scope(s) => json!([{"session": [s]}, {"token": [s]}]),
        Gate::AnyScope(list) => list
            .iter()
            .flat_map(|s| [json!({"session": [s]}), json!({"token": [s]})])
            .collect(),
    }
}

/// The OpenAPI document.
/// The operations whose success is a file, with the media types of the
/// file.
const FILES: &[(&str, &[&str])] = &[(
    "exportTable",
    &["text/csv", "application/vnd.apache.parquet"],
)];

pub fn document() -> Value {
    let mut components = Map::new();
    let mut paths = Map::new();
    for r in all_routes() {
        let mut params: Vec<Value> = r
            .path
            .split('/')
            .filter_map(|seg| seg.strip_prefix('{')?.strip_suffix('}'))
            .map(|name| {
                json!({"name": name, "in": "path", "required": true, "schema": {"type": "string"}})
            })
            .collect();
        params.extend(r.query.iter().map(|(name, d)| {
            let required = matches!((r.id, *name), ("deviceSites", "device") | ("siteMembers", "site"));
            let schema = if r.id == "deviceSites" && *name == "device" {
                json!({"type": "array", "items": {"type": "string"}, "minItems":1, "maxItems":64})
            } else if r.id == "getTopology" && *name == "around" {
                json!({"type": "array", "items": {"type": "string"}})
            } else {
                json!({"type": "string"})
            };
            json!({"name": name, "in": "query", "required": required, "description": d, "schema": schema})
        }));
        let rest: Vec<&str> = r
            .path
            .strip_prefix("/v1/twins/{twin}/")
            .map(|p| p.split('/').collect())
            .unwrap_or_default();
        if takes_layers(&rest) {
            params.push(json!({
                "name": "down",
                "in": "query",
                "required": false,
                "description": "Links down, each as <device>:<interface>",
                "schema": {"type": "array", "items": {"type": "string"}}
            }));
        }
        let headers = crate::scenarios::HEADERS.iter().filter(|h| h.0 == r.id);
        params.extend(headers.map(|(_, name, required, d)| {
            json!({"name": name, "in": "header", "required": required, "description": d, "schema": {"type": "string"}})
        }));
        let files = FILES.iter().find(|(id, _)| *id == r.id).map(|f| f.1);
        let success = if let Some(media) = files {
            let content: Map<String, Value> = media
                .iter()
                .map(|m| {
                    (
                        m.to_string(),
                        json!({"schema": {"type": "string", "format": "binary"}}),
                    )
                })
                .collect();
            json!({"description": "Success", "content": content})
        } else if r.ok.1.is_empty() {
            json!({"description": "Success"})
        } else {
            json!({
                "description": "Success",
                "content": {"application/json": {"schema": one_of(r.ok.1, &mut components)}}
            })
        };
        let mut op = json!({
            "operationId": r.id,
            "summary": r.summary,
            "parameters": params,
            "responses": {
                r.ok.0.to_string(): success,
                "default": {
                    "description": "Problem",
                    "content": {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}}
                }
            },
            "security": security(r)
        });
        if !r.body.is_empty() {
            op["requestBody"] = json!({
                "required": true,
                "content": {"application/json": {"schema": one_of(r.body, &mut components)}}
            });
        }
        let entry = paths.entry(r.path.to_string()).or_insert_with(|| json!({}));
        entry[r.method] = op;
    }
    let capacity = component(
        schema::<rsim_contract::error::ModelCapacity>(),
        &mut components,
    );
    components.insert(
        "Problem".into(),
        json!({
            "type": "object",
            "description": "Problem",
            "properties": {
                "type": {"type": "string"},
                "title": {"type": "string"},
                "status": {"type": "integer"},
                "detail": {"type": "string"},
                "capacity": capacity,
                "node_count": {"type": "integer", "minimum": 0, "description": "Node count of an oversized topology view"},
                "code": {"type": "string"},
                "rsim_json": {"type": "integer"}
            },
            "required": ["type", "title", "status", "detail", "code", "rsim_json"]
        }),
    );
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "rsim",
            "version": contract_version(),
            "description": "rsim REST API",
            "license": {"name": "Apache-2.0", "identifier": "Apache-2.0"}
        },
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "paths": paths,
        "components": {
            "schemas": components,
            "securitySchemes": {
                "session": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": crate::auth::COOKIE_HTTPS,
                    "description": "Session cookie"
                },
                "token": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "API token"
                }
            }
        }
    })
}
