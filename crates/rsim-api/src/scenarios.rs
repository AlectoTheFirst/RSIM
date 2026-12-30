//! The routes `/v1/scenarios` of the named scenarios. A write changes only
//! the scenario store of the server.

use rsim_contract::error::QueryError;
use rsim_contract::scenario::{
    BaseState, CloneIn, LayerChange, LayerIn, RevertIn, ScenarioImportIn, ScenarioIn, ScenarioOut,
    ScenarioPatchIn, ScenarioSpec, ScenariosOut,
};
use rsim_contract::schema;
use rsim_inventory::Principal;

use crate::handler::{Request, Response, State, from_query_error};
use crate::inventory::{body, json_out};
use crate::openapi::Route;
use crate::problem::{Problem, problem};

/// The author of a write of a server with no sign-in.
const AUTHOR: &str = "rsim-api";

const REVISION: &[(&str, &str)] = &[("revision", "Revision")];

const EXPORT: &[(&str, &str)] = &[
    ("revision", "Revision"),
    ("format", "spec, or file for rsim_scenario 1"),
];

/// The routes of the named scenarios.
pub const ROUTES: &[Route] = &[
    Route {
        method: "get",
        path: "/v1/scenarios",
        id: "listScenarios",
        summary: "Scenarios",
        query: &[],
        body: &[],
        ok: (200, &[schema::<ScenariosOut>]),
    },
    Route {
        method: "post",
        path: "/v1/scenarios",
        id: "createScenario",
        summary: "New scenario",
        query: &[],
        body: &[schema::<ScenarioIn>],
        ok: (201, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "get",
        path: "/v1/scenarios/{scenario}",
        id: "getScenario",
        summary: "Scenario",
        query: REVISION,
        body: &[],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "patch",
        path: "/v1/scenarios/{scenario}",
        id: "patchScenario",
        summary: "Scenario change",
        query: &[],
        body: &[schema::<ScenarioPatchIn>],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "delete",
        path: "/v1/scenarios/{scenario}",
        id: "deleteScenario",
        summary: "Scenario removal",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    Route {
        method: "get",
        path: "/v1/scenarios/{scenario}/export",
        id: "exportScenario",
        summary: "Export",
        query: EXPORT,
        body: &[],
        ok: (200, &[schema::<ScenarioSpec>]),
    },
    Route {
        method: "post",
        path: "/v1/scenarios/import",
        id: "importScenario",
        summary: "Import",
        query: &[],
        body: &[schema::<ScenarioImportIn>],
        ok: (201, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "post",
        path: "/v1/scenarios/{scenario}/revert",
        id: "revertScenario",
        summary: "Revert",
        query: &[],
        body: &[schema::<RevertIn>],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "post",
        path: "/v1/scenarios/{scenario}/clone",
        id: "cloneScenario",
        summary: "Clone",
        query: &[],
        body: &[schema::<CloneIn>],
        ok: (201, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "post",
        path: "/v1/scenarios/{scenario}/layers",
        id: "addLayer",
        summary: "New layer",
        query: &[],
        body: &[schema::<LayerIn>],
        ok: (201, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "patch",
        path: "/v1/scenarios/{scenario}/layers/{n}",
        id: "changeLayer",
        summary: "Layer change",
        query: &[],
        body: &[schema::<LayerChange>],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "delete",
        path: "/v1/scenarios/{scenario}/layers/{n}",
        id: "deleteLayer",
        summary: "Layer removal",
        query: &[],
        body: &[],
        ok: (200, &[schema::<ScenarioOut>]),
    },
];

/// The header parameters of the routes: the operation, the header, true
/// for a required header, and the description.
pub const HEADERS: &[(&str, &str, bool, &str)] = &[
    (
        "createScenario",
        "Idempotency-Key",
        false,
        "Idempotency key",
    ),
    (
        "revertScenario",
        "Idempotency-Key",
        false,
        "Idempotency key",
    ),
    ("cloneScenario", "Idempotency-Key", false, "Idempotency key"),
    ("addLayer", "Idempotency-Key", false, "Idempotency key"),
    ("changeLayer", "If-Match", true, "ETag of the layer"),
    ("deleteLayer", "If-Match", true, "ETag of the layer"),
    ("changeDraftLayer", "If-Match", true, "ETag of the layer"),
    ("deleteDraftLayer", "If-Match", true, "ETag of the layer"),
];

/// The ETag of the header `If-Match`.
pub(crate) fn if_match(req: &Request) -> Result<&str, Problem> {
    req.headers
        .get("if-match")
        .map(String::as_str)
        .ok_or_else(|| {
            problem(
                428,
                "precondition_required",
                "If-Match with the ETag of the layer is missing".into(),
            )
        })
}

/// The number of the layer of a path segment.
pub(crate) fn layer(seg: &str) -> Result<usize, Problem> {
    seg.parse()
        .ok()
        .filter(|n| *n > 0 && !seg.starts_with(['0', '+']))
        .ok_or_else(|| {
            problem(
                404,
                "not_found",
                format!("{seg} is not a layer number, from 1"),
            )
        })
}

/// The state of the base of a scenario: the current twin, the previous
/// twin, or a snapshot that the server does not hold. `None` for a server
/// with no store.
pub(crate) fn base_state(state: &State, base: &str) -> Option<BaseState> {
    let st = state.tools().store_status()?;
    Some(if st.held.as_deref() == Some(base) {
        BaseState::Current
    } else if st.previous.as_deref() == Some(base) {
        BaseState::Previous
    } else {
        BaseState::Stale
    })
}

pub(crate) fn with_status(out: &ScenarioOut, status: u16, location: Option<String>) -> Response {
    let mut res = json_out(out);
    res.status = status;
    if let Some(l) = location {
        res.headers.push(("location".into(), l));
    }
    res
}

/// The route of the segments after `/v1/scenarios`.
pub fn route(
    state: &State,
    req: &Request,
    rest: &[&str],
    user: Option<&Principal>,
) -> Result<Response, Problem> {
    let tools = state.tools();
    let scenarios = tools.scenarios().map_err(from_query_error)?;
    let scenarios = user.map_or_else(|| scenarios.clone(), |u| for_user(scenarios, u));
    let author = user.map_or(AUTHOR, |u| u.name.as_str());
    let key = req.headers.get("idempotency-key").map(String::as_str);
    let not_allowed = |allowed: &str| {
        problem(
            405,
            "method_not_allowed",
            format!("{} not allowed, allowed {allowed}", req.method),
        )
    };
    let written = |r: Result<rsim_cli::scenarios::Written, QueryError>| {
        r.map(|w| {
            let mut out = tools.keep(w);
            out.base_state = base_state(state, &out.base);
            out
        })
        .map_err(from_query_error)
    };
    let param = |name: &str| {
        req.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    match (rest, req.method.as_str()) {
        ([], "GET") => {
            let mut out = scenarios.list().map_err(from_query_error)?;
            for b in &mut out.scenarios {
                b.base_state = base_state(state, &b.base);
            }
            Ok(json_out(&out))
        }
        ([], "POST") => {
            let b: ScenarioIn = body(req)?;
            let out = written(scenarios.create(tools, author, key, &b))?;
            let location = format!("/v1/scenarios/{}", out.scenario);
            Ok(with_status(&out, 201, Some(location)))
        }
        ([], _) => Err(not_allowed("GET, POST")),
        (["import"], "POST") => {
            let b: ScenarioImportIn = body(req)?;
            let out = written(scenarios.import(tools, author, &b))?;
            let location = format!("/v1/scenarios/{}", out.scenario);
            Ok(with_status(&out, 201, Some(location)))
        }
        ([name], "GET") => {
            crate::github::rebase_held(state, name)?;
            let mut out = scenarios
                .get(name, param("revision"))
                .map_err(from_query_error)?;
            out.base_state = base_state(state, &out.base);
            Ok(json_out(&out))
        }
        ([name], "PATCH") => {
            let b: ScenarioPatchIn = body(req)?;
            let out = written(scenarios.patch(tools, author, name, &b))?;
            if out.scenario != *name {
                tools.forget_scenario(name);
            }
            Ok(with_status(&out, 200, None))
        }
        ([name], "DELETE") => {
            scenarios.delete(name, author).map_err(from_query_error)?;
            tools.forget_scenario(name);
            Ok(Response {
                status: 204,
                headers: Vec::new(),
                body: Vec::new(),
            })
        }
        ([_], _) => Err(not_allowed("GET, PATCH, DELETE")),
        ([name, "export"], "GET") => match param("format").unwrap_or("spec") {
            "spec" => {
                let spec = scenarios
                    .export_spec(name, param("revision"))
                    .map_err(from_query_error)?;
                Ok(json_out(&spec))
            }
            "file" if param("revision").is_none() => Ok(json_out(
                &scenarios.export_file(name).map_err(from_query_error)?,
            )),
            "file" => Err(problem(
                422,
                "invalid_query",
                "the format file holds each revision and takes no revision".into(),
            )),
            other => Err(problem(
                422,
                "invalid_query",
                format!("{other:?} is not a format: spec or file"),
            )),
        },
        ([_, "export"], _) => Err(not_allowed("GET")),
        ([name, "revert"], "POST") => {
            let b: RevertIn = body(req)?;
            let out = written(scenarios.revert(tools, author, key, name, &b))?;
            Ok(with_status(&out, 200, None))
        }
        ([name, "clone"], "POST") => {
            let b: CloneIn = body(req)?;
            let out = written(scenarios.clone_as(tools, author, key, name, &b))?;
            let location = format!("/v1/scenarios/{}", out.scenario);
            Ok(with_status(&out, 201, Some(location)))
        }
        ([name, "layers"], "POST") => {
            let b: LayerIn = body(req)?;
            let out = written(scenarios.add_layer(tools, author, key, name, &b))?;
            let location = format!("/v1/scenarios/{name}/layers/{}", out.layers.len());
            Ok(with_status(&out, 201, Some(location)))
        }
        ([_, "revert" | "clone" | "layers"], _) => Err(not_allowed("POST")),
        ([name, "layers", n], "PATCH") => {
            let (n, etag) = (layer(n)?, if_match(req)?);
            let b: LayerChange = body(req)?;
            let out = written(scenarios.change_layer(tools, author, name, n, etag, &b))?;
            Ok(with_status(&out, 200, None))
        }
        ([name, "layers", n], "DELETE") => {
            let (n, etag) = (layer(n)?, if_match(req)?);
            let out = written(scenarios.delete_layer(tools, author, name, n, etag))?;
            Ok(with_status(&out, 200, None))
        }
        ([_, "layers", _], _) => Err(not_allowed("PATCH, DELETE")),
        _ => Err(problem(
            404,
            "not_found",
            format!("{} is not a resource", req.path),
        )),
    }
}

/// True if the user can write a scenario: a server with no sign-in, or a
/// user with the scope.
pub fn can_write(user: Option<&Principal>) -> bool {
    user.is_none_or(|u| u.has(rsim_inventory::SCOPE_WHATIF_WRITE))
}

/// Keep the actor and token identifiers with the write through publication.
pub(crate) fn for_user(
    s: &rsim_cli::scenarios::Scenarios,
    u: &Principal,
) -> rsim_cli::scenarios::Scenarios {
    s.for_user(
        u.user_id,
        match u.via {
            rsim_inventory::Via::Session => None,
            rsim_inventory::Via::Token(id) => Some(id),
        },
    )
}
