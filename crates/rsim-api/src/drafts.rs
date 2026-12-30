//! The routes `/v1/drafts` of the drafts: private scenarios of one user,
//! each with the name `d-<16 hex digits>`. A user has at most
//! [`rsim_contract::scenario::MAX_DRAFTS`] drafts. In the inventory database a draft lives 24 hours
//! after its last read or write. A server with no sign-in keeps its drafts
//! in memory with one owner.

use std::sync::Arc;

use rsim_cli::scenarios::{
    LayerMutation, LayerReply, LayerRequest, MemoryStore, Scenarios, Written,
};
use rsim_contract::error::QueryError;
use rsim_contract::scenario::{
    DraftIn, LayerChange, LayerIn, PromoteIn, RevertIn, ScenarioImportIn, ScenarioOut,
    ScenarioPatchIn, ScenarioSpec, ScenariosOut, is_draft_name,
};
use rsim_contract::schema;
use rsim_inventory::Principal;

use crate::handler::{Request, Response, State, from_query_error};
use crate::inventory::{body, json_out};
use crate::openapi::Route;
use crate::problem::{Problem, problem};
use crate::scenarios::{base_state, if_match, layer, layer_response, with_status};
use crate::whatif_store::PgScenarioStore;

/// The author of a write of a server with no sign-in.
const AUTHOR: &str = "rsim-api";

const EXPORT: &[(&str, &str)] = &[("revision", "Revision")];

/// The routes of the drafts.
pub const ROUTES: &[Route] = &[
    Route {
        method: "get",
        path: "/v1/drafts",
        id: "listDrafts",
        summary: "Drafts",
        query: &[],
        body: &[],
        ok: (200, &[schema::<ScenariosOut>]),
    },
    Route {
        method: "post",
        path: "/v1/drafts",
        id: "createDraft",
        summary: "New draft",
        query: &[],
        body: &[schema::<DraftIn>],
        ok: (201, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "get",
        path: "/v1/drafts/{draft}",
        id: "getDraft",
        summary: "Draft",
        query: &[("revision", "Revision")],
        body: &[],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "patch",
        path: "/v1/drafts/{draft}",
        id: "patchDraft",
        summary: "Draft change",
        query: &[],
        body: &[schema::<ScenarioPatchIn>],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "delete",
        path: "/v1/drafts/{draft}",
        id: "deleteDraft",
        summary: "Draft removal",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    Route {
        method: "post",
        path: "/v1/drafts/{draft}/revert",
        id: "revertDraft",
        summary: "Draft revert",
        query: &[],
        body: &[schema::<RevertIn>],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "post",
        path: "/v1/drafts/{draft}/layers",
        id: "addDraftLayer",
        summary: "New draft layer",
        query: &[],
        body: &[schema::<LayerIn>],
        ok: (201, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "patch",
        path: "/v1/drafts/{draft}/layers/{n}",
        id: "changeDraftLayer",
        summary: "Draft layer change",
        query: &[],
        body: &[schema::<LayerChange>],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "delete",
        path: "/v1/drafts/{draft}/layers/{n}",
        id: "deleteDraftLayer",
        summary: "Draft layer removal",
        query: &[],
        body: &[],
        ok: (200, &[schema::<ScenarioOut>]),
    },
    Route {
        method: "get",
        path: "/v1/drafts/{draft}/export",
        id: "exportDraft",
        summary: "Draft export",
        query: EXPORT,
        body: &[],
        ok: (200, &[schema::<ScenarioSpec>]),
    },
    Route {
        method: "post",
        path: "/v1/drafts/{draft}/promote",
        id: "promoteDraft",
        summary: "Promotion",
        query: &[],
        body: &[schema::<PromoteIn>],
        ok: (201, &[schema::<ScenarioOut>]),
    },
];

/// The draft store of a server.
#[derive(Clone, Debug)]
pub enum Drafts {
    /// The drafts of a server with no sign-in, which all have one owner.
    Memory(MemoryStore),
    /// The drafts of the inventory database, each of one user.
    Database(PgScenarioStore),
}

impl Drafts {
    /// The drafts of the user `user`. A database store gives no draft to a
    /// request with no user.
    pub fn of(&self, user: Option<&Principal>) -> Option<Scenarios> {
        match (self, user) {
            (Drafts::Memory(m), _) => Some(Scenarios::with_store(Arc::new(m.clone()))),
            (Drafts::Database(p), Some(u)) => Some(crate::scenarios::for_user(
                &Scenarios::with_store(Arc::new(p.drafts(u.user_id))),
                u,
            )),
            (Drafts::Database(_), None) => None,
        }
    }
}

/// A new draft name from 8 random bytes.
fn new_name() -> Result<String, Problem> {
    use aws_lc_rs::rand::SecureRandom;
    let mut bytes = [0u8; 8];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| problem(500, "internal", "no random bytes".into()))?;
    Ok(format!(
        "d-{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

fn invalid(detail: &str) -> Problem {
    problem(422, "invalid_query", detail.into())
}

/// The route of the segments after `/v1/drafts`.
pub fn route(
    state: &State,
    req: &Request,
    rest: &[&str],
    user: Option<&Principal>,
) -> Result<Response, Problem> {
    let drafts = state
        .drafts
        .as_ref()
        .and_then(|d| d.of(user))
        .ok_or_else(|| problem(404, "unknown_scenario", "the server has no drafts".into()))?;
    let tools = state.models();
    let author = user.map_or(AUTHOR, |u| u.name.as_str());
    let not_allowed = |allowed: &str| {
        problem(
            405,
            "method_not_allowed",
            format!("{} not allowed, allowed {allowed}", req.method),
        )
    };
    let out = |w: Written| {
        let mut out = tools.keep(w);
        out.base_state = base_state(state, &out.base);
        out
    };
    let written = |r: Result<Written, QueryError>| r.map(out).map_err(from_query_error);
    let param = |name: &str| {
        req.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    // Each route except the list and a new draft names a draft.
    if let Some(id) = rest.first()
        && !is_draft_name(id)
    {
        return Err(problem(404, "unknown_scenario", format!("no draft {id}")));
    }
    match (rest, req.method.as_str()) {
        ([], "GET") => {
            let mut list = drafts.list().map_err(from_query_error)?;
            for b in &mut list.scenarios {
                b.base_state = base_state(state, &b.base);
            }
            Ok(json_out(&list))
        }
        ([], "POST") => {
            let b: DraftIn = body(req)?;
            let draft = create(state, &drafts, author, &b)?;
            let location = format!("/v1/drafts/{}", draft.scenario);
            Ok(with_status(&draft, 201, Some(location)))
        }
        ([], _) => Err(not_allowed("GET, POST")),
        ([id], "GET") => {
            let mut o = drafts
                .get(id, param("revision"))
                .map_err(from_query_error)?;
            o.base_state = base_state(state, &o.base);
            Ok(json_out(&o))
        }
        ([id], "PATCH") => {
            let b: ScenarioPatchIn = body(req)?;
            if b.rename.is_some() {
                return Err(invalid("a draft keeps its name; promote it to name it"));
            }
            let o = written(drafts.patch(tools, author, id, &b))?;
            Ok(with_status(&o, 200, None))
        }
        ([id], "DELETE") => {
            drafts.delete(id, author).map_err(from_query_error)?;
            tools.forget_scenario(id);
            Ok(Response {
                status: 204,
                headers: Vec::new(),
                body: Vec::new(),
            })
        }
        ([_], _) => Err(not_allowed("GET, PATCH, DELETE")),
        ([id, "revert"], "POST") => {
            let b: RevertIn = body(req)?;
            let o = written(drafts.revert(tools, author, None, id, &b))?;
            Ok(with_status(&o, 200, None))
        }
        ([id, "layers"], "POST") => {
            let b: LayerIn = body(req)?;
            layer_response(
                state,
                &drafts,
                author,
                LayerRequest {
                    name: id,
                    key: None,
                    mutation: LayerMutation::Add(&b),
                    reply: LayerReply::Full,
                },
                "drafts",
            )
        }
        ([id, "promote"], "POST") => {
            let b: PromoteIn = body(req)?;
            let o = promote(state, &drafts, user, author, id, &b.name)?;
            let location = format!("/v1/scenarios/{}", o.scenario);
            Ok(with_status(&o, 201, Some(location)))
        }
        ([_, "revert" | "layers" | "promote"], _) => Err(not_allowed("POST")),
        ([id, "layers", n], "PATCH" | "DELETE") => {
            let (layer, etag) = (layer(n)?, if_match(req)?);
            let change = (req.method == "PATCH")
                .then(|| body::<LayerChange>(req))
                .transpose()?;
            layer_response(
                state,
                &drafts,
                author,
                LayerRequest {
                    name: id,
                    key: None,
                    mutation: LayerMutation::Edit {
                        layer,
                        etag,
                        change: change.as_ref(),
                    },
                    reply: LayerReply::Full,
                },
                "drafts",
            )
        }
        ([_, "layers", _], _) => Err(not_allowed("PATCH, DELETE")),
        ([id, "export"], "GET") => {
            let spec = drafts
                .export_spec(id, param("revision"))
                .map_err(from_query_error)?;
            Ok(json_out(&spec))
        }
        ([_, "export"], _) => Err(not_allowed("GET")),
        _ => Err(problem(
            404,
            "not_found",
            format!("{} is not a resource", req.path),
        )),
    }
}

/// A new draft on the base of `b`, or on the newest snapshot, or a copy of
/// a shared scenario, with the first layer of `b`. Publish only after the
/// complete first revision and optional layer have been validated.
fn create(
    state: &State,
    drafts: &Scenarios,
    author: &str,
    b: &DraftIn,
) -> Result<ScenarioOut, Problem> {
    let tools = state.models();
    if let Some(Drafts::Database(p)) = &state.drafts {
        p.call(p.db().0.prune_expired_drafts())
            .map_err(|e| problem(500, "scenario_store", e.to_string()))?;
    }
    let id = new_name()?;
    let shared = b
        .clone_from
        .as_ref()
        .map(|_| state.application.scenarios())
        .transpose()
        .map_err(from_query_error)?;
    let w = drafts
        .create_draft(tools, author, &id, b, shared)
        .map_err(from_query_error)?;
    let mut o = tools.keep(w);
    o.base_state = base_state(state, &o.base);
    Ok(o)
}

/// Makes the draft `id` the shared scenario `name` and removes the draft.
fn promote(
    state: &State,
    drafts: &Scenarios,
    user: Option<&Principal>,
    author: &str,
    id: &str,
    name: &str,
) -> Result<ScenarioOut, Problem> {
    if is_draft_name(name) {
        return Err(invalid("the name of a draft is not a scenario name"));
    }
    let tools = state.models();
    let shared = state.application.scenarios().map_err(from_query_error)?;
    match &state.drafts {
        Some(Drafts::Database(p)) => {
            let owner = user.map(|u| u.user_id);
            p.call(p.db().0.promote_draft(id, owner, name, author))
                .map_err(|e| match e {
                    rsim_inventory::Error::NotFound(d) => problem(404, "unknown_scenario", d),
                    rsim_inventory::Error::Conflict(d) => problem(409, "scenario_exists", d),
                    rsim_inventory::Error::Invalid(d) => problem(422, "invalid_query", d),
                    e => problem(500, "scenario_store", e.to_string()),
                })?;
        }
        _ => {
            let file = drafts.file(id).map_err(from_query_error)?;
            let file =
                serde_json::to_value(&file).map_err(|e| problem(500, "internal", e.to_string()))?;
            let import = ScenarioImportIn {
                file: Some(file),
                name: Some(name.to_string()),
                ..ScenarioImportIn::default()
            };
            shared
                .import(tools, author, &import)
                .map_err(from_query_error)?;
            drafts.delete(id, author).map_err(from_query_error)?;
        }
    }
    tools.forget_scenario(id);
    let mut o = shared.get(name, None).map_err(from_query_error)?;
    o.base_state = base_state(state, &o.base);
    Ok(o)
}
