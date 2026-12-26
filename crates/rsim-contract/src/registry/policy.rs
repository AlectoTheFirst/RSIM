//! Closed operation policy shared by all transports. A binding includes the
//! HTTP method. Neither unknown spellings nor path prefixes inherit rights.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const Q: &str = "rsim.twin.query";
const TABLES: &str = "rsim.twin.tables";
const CLAIMS: &str = "rsim.twin.claims";
const TOPO: &str = "rsim.twin.topology";
const SOURCES: &str = "rsim.twin.sources";
const CONFIG: &str = "rsim.twin.config";
const COVER: &str = "rsim.twin.coverage";
const EXPORT: &str = "rsim.twin.export";
const WHATIF: &str = "rsim.whatif.read";
const WRITE: &str = "rsim.whatif.write";
const OWN: &str = "rsim.tokens.own";
const INV: &str = "rsim.inventory.read";
const EDIT: &str = "rsim.inventory.write";
const PINS: &str = "rsim.inventory.pins";
const COLLECT: &str = "rsim.inventory.collect";
const ADMIN: &str = "rsim.admin";
pub const MCP: &str = "rsim.mcp";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    Caller,
    Admin,
    Twin,
    Catalogue,
    Query,
    Reference,
    Table,
    TableSet,
    Span,
    Workspace,
    Draft,
    Inventory,
    Integration,
    Tool,
    Batch,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Read,
    Identity,
    Write,
    Dispatch,
    Export,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authentication {
    Exchange,
    Session,
    Principal,
    Signed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    None,
    Fresh,
    Unmask,
    Witness,
    Grant,
    Transfer,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quota {
    Activity,
    Transfer,
    SignIn,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Setup,
    Live,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Principal,
    Workspace,
    Service,
    Installation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audit {
    Access,
    Control,
    Delivery,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub scopes: &'static [&'static str],
    pub resource: Resource,
    pub change: Change,
    pub authentication: Authentication,
    pub proof: Proof,
    pub quota: Quota,
    pub phase: Phase,
}

impl Policy {
    pub fn owner(self) -> Owner {
        match self.resource {
            Resource::Caller | Resource::Draft | Resource::Reference | Resource::Query => {
                Owner::Principal
            }
            Resource::Workspace => Owner::Workspace,
            Resource::Integration => Owner::Service,
            _ => Owner::Installation,
        }
    }
    pub fn audit(self) -> Audit {
        match self.change {
            Change::Read => Audit::Access,
            Change::Write | Change::Identity => Audit::Control,
            Change::Dispatch | Change::Export => Audit::Delivery,
        }
    }
    pub fn allows(self, session: bool, has: impl Fn(&str) -> bool) -> bool {
        self.phase == Phase::Live
            && match self.authentication {
                Authentication::Principal => true,
                Authentication::Session => session,
                _ => false,
            }
            && self.scopes.iter().all(|scope| has(scope))
    }
    pub fn is_reference(self) -> bool {
        matches!(self.resource, Resource::Query | Resource::Reference)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Route {
    pub method: &'static str,
    pub path: &'static str,
    pub openapi: &'static str,
    pub registry: &'static str,
    pub operation: &'static str,
}
macro_rules! route {
    ($m:literal,$p:literal,$o:literal,$r:literal,$id:literal) => {
        Route {
            method: $m,
            path: $p,
            openapi: $o,
            registry: $r,
            operation: $id,
        }
    };
}
macro_rules! rule {
    ([$($s:ident),*],$resource:ident,$change:ident,$auth:ident,$proof:ident,$quota:ident,$phase:ident) => {
        Policy {scopes:&[$($s),*],resource:Resource::$resource,change:Change::$change,
            authentication:Authentication::$auth,proof:Proof::$proof,quota:Quota::$quota,phase:Phase::$phase}
    };
}
pub mod workloads;
include!("policy/bindings.rs");

/// Match exactly one template shape. Registered aliases must agree on policy.
pub fn route(method: &str, segments: &[&str]) -> Option<&'static Route> {
    ROUTES.iter().find(|r| {
        if r.method != method {
            return false;
        }
        let mut path = r.path[1..].split('/');
        segments.iter().all(|part| {
            !part.is_empty()
                && *part != "."
                && *part != ".."
                && !part.contains(['/', '\\', '?', '#', '\0'])
                && path
                    .next()
                    .is_some_and(|p| p == *part || p.starts_with('{') && p.ends_with('}'))
        }) && path.next().is_none()
    })
}

/// Installed commands for the body-based protocol. Identity changes
/// have a separate, interactive authority exchange.
pub fn installed_operations() -> impl Iterator<Item = &'static str> {
    ROUTES
        .iter()
        .map(|r| r.operation)
        .chain([
            "capabilities",
            "inventoryDevices",
            "prepareApproval",
            "prepareUnmask",
            "runPathQuery",
            "runSetQuery",
        ])
        .chain(super::OPERATIONS.iter().map(|r| r.id))
}

pub fn access_intent(operation: &str) -> Option<&'static str> {
    Some(match operation {
        "signIn" => "login",
        "createToken" => "issue",
        "revokeToken" => "revoke",
        "deleteUser" => "disable_user",
        "putUser" => "user",
        "putTier" => "tier",
        "deleteTier" => "retire_tier",
        "createGroupMapping" | "putGroupMapping" => "mapping",
        "deleteGroupMapping" => "retire_mapping",
        "putSsoProvider" => "provider",
        "deleteSsoProvider" => "retire_provider",
        "putAuthSettings" => "settings",
        "revokeAnyToken" => "revoke_delegation",
        _ => return None,
    })
}

pub fn installed_schema() -> serde_json::Value {
    use serde_json::json;
    let ids = installed_operations()
        .filter(|s| {
            operation(s).is_some_and(|p| {
                p.phase == Phase::Live
                    && p.change != Change::Identity
                    && !matches!(
                        p.authentication,
                        Authentication::Signed | Authentication::Exchange
                    )
            }) && *s != "mcpMessage"
        })
        .collect::<std::collections::BTreeSet<_>>();
    let mut schema = json!({"openapi":"3.1.0","info":{"title":"rsim installed API","version":"2"},
        "components":{"securitySchemes":{"session":{"type":"apiKey","in":"cookie","name":"__Host-rsim_session"},
            "token":{"type":"http","scheme":"bearer"}}},
        "paths":{"/v1/operations":{"post":{"operationId":"invoke","security":[{"session":[]},{"token":[]}],
            "requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,
                "required":["operation"],"properties":{"operation":{"type":"string","enum":ids},
                    "snapshot":{"type":"string"},"against":{"type":"string"},"arguments":{"type":"object"}}}}}},
            "responses":{"200":{"description":"Authorized JSON v2 response"},"default":{"description":"Request unavailable"}}}},
            "/v1/auth/access":{"post":{"operationId":"access","responses":{"200":{"description":"Challenge or committed decision"}}}},
            "/mcp":{"post":{"operationId":"mcpMessage","security":[{"session":[]},{"token":[]}],
                "responses":{"200":{"description":"Authorized JSON-RPC response"}}}}}});
    let paths = &mut schema["paths"];
    for (path, id, credential) in [
        ("/v1/auth/setup", "enroll", false),
        ("/v1/auth/login", "localLogin", false),
        ("/v1/auth/logout", "signOut", true),
        ("/v1/auth/federation/start", "startFederation", false),
        ("/v1/auth/federation/callback", "acceptFederation", false),
        ("/v1/auth/federation/removal", "removeIdentity", false),
        ("/v1/twins/status", "status", true),
        ("/v1/twins/query", "point", true),
    ] {
        let security = if id == "signOut" {
            json!([{"session":[]}])
        } else if credential {
            json!([{"session":[]},{"token":[]}])
        } else {
            json!([])
        };
        let mut post = json!({"operationId":id,"security":security,
            "responses":{"2XX":{"description":"Accepted"},"default":{"description":"Request unavailable"}}});
        if !matches!(id, "status" | "signOut") {
            let mime = if id == "acceptFederation" {
                "application/x-www-form-urlencoded"
            } else {
                "application/json"
            };
            post["requestBody"] =
                json!({"required":true,"content":{(mime):{"schema":{"type":"object"}}}});
        }
        paths[path] = json!({"post":post});
    }
    paths["/v1/auth/access"]["post"]["responses"]["202"] = json!({"description":"Bound challenge"});
    paths["/v1/auth/access"]["post"]["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":{
        "type":"object","additionalProperties":false,"required":["intent"],"properties":{
            "intent":{"type":"object","required":["operation"],"properties":{"operation":{"type":"string"}}},
            "password":{"type":"string","writeOnly":true},"response":{"type":"object","writeOnly":true}}}}}});
    paths["/v1/operations"]["post"]["parameters"] = json!([{"name":"X-Rsim-Context","in":"header","schema":{"type":"string","pattern":"^[0-9a-f]{32}$"}}]);
    paths["/v1/operations"]["post"]["responses"]["200"]["headers"] = json!({
        "X-Rsim-Context":{"schema":{"type":"string","pattern":"^[0-9a-f]{32}$"}},
        "X-Rsim-Query-Reference":{"schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{32}$"}}
    });
    schema
}

pub fn tool(name: &str) -> Option<Policy> {
    let entry = super::by_tool(name)?;
    let rule = operation(entry.id)?;
    (rule.authentication == Authentication::Principal).then_some(rule)
}

/// Stable operation numbers for the allow reason in authenticated audit events.
/// Append new names. Existing numbers are part of the receipt format.
#[rustfmt::skip]
pub fn audit_code(name:&str)->Option<u16>{
    Some(match name {
        "prepareApproval" => 1139,
        "addDraftLayer" => 1000,
        "addLayer" => 1001,
        "blastRadius" => 1002,
        "capabilities" => 1003,
        "changeDraftLayer" => 1004,
        "changeLayer" => 1005,
        "cloneScenario" => 1006,
        "collectDevice" => 1007,
        "collectGroup" => 1008,
        "createDraft" => 1009,
        "createGroupMapping" => 1010,
        "createQuery" => 1011,
        "createScenario" => 1012,
        "createToken" => 1013,
        "deleteCredential" => 1014,
        "deleteDevice" => 1015,
        "deleteDraft" => 1016,
        "deleteDraftLayer" => 1017,
        "deleteEdgeDeviceBinding" => 1018,
        "deleteFabricPortBinding" => 1019,
        "deleteGithubSource" => 1020,
        "deleteGroup" => 1021,
        "deleteGroupMapping" => 1022,
        "deleteJumpHost" => 1023,
        "deleteLayer" => 1024,
        "deleteRoute" => 1025,
        "deleteSavedQuery" => 1026,
        "deleteScenario" => 1027,
        "deleteSite" => 1028,
        "deleteSsoProvider" => 1029,
        "deleteSuite" => 1030,
        "deleteTier" => 1031,
        "deleteUser" => 1032,
        "diffClaim" => 1033,
        "diffQuery" => 1034,
        "diffTable" => 1035,
        "exportDraft" => 1036,
        "exportScenario" => 1037,
        "exportTable" => 1038,
        "getAuthSettings" => 1039,
        "getCollection" => 1040,
        "getConfigText" => 1041,
        "getCoverage" => 1042,
        "getDevice" => 1043,
        "getDraft" => 1044,
        "getEntry" => 1045,
        "getGroup" => 1046,
        "getImpact" => 1047,
        "getInventory" => 1048,
        "getMe" => 1049,
        "getOpenApi" => 1050,
        "getPathDrawing" => 1051,
        "getQuery" => 1052,
        "getSavedQuery" => 1053,
        "getScenario" => 1054,
        "getSecretKey" => 1055,
        "getSetup" => 1056,
        "getSourceLines" => 1057,
        "getStep" => 1058,
        "getTopology" => 1059,
        "getTwin" => 1060,
        "githubWebhook" => 1061,
        "ignoreDevice" => 1062,
        "importScenario" => 1063,
        "importSites" => 1064,
        "inventoryDevices" => 1065,
        "listAllTokens" => 1066,
        "listAudit" => 1067,
        "listAuthEvents" => 1068,
        "listBindings" => 1069,
        "listClaims" => 1070,
        "listConfigSections" => 1071,
        "listCredentials" => 1072,
        "listDevices" => 1073,
        "listDrafts" => 1074,
        "listGithubSources" => 1075,
        "listGroupMappings" => 1076,
        "listGroups" => 1077,
        "listIgnoredDevices" => 1078,
        "listJumpHosts" => 1079,
        "listRoutes" => 1080,
        "listSavedQueries" => 1081,
        "listScenarios" => 1082,
        "listSites" => 1083,
        "listSshPins" => 1084,
        "listSsoProviders" => 1085,
        "listSuites" => 1086,
        "listTables" => 1087,
        "listTiers" => 1088,
        "listTokens" => 1089,
        "listTopologies" => 1090,
        "listUsers" => 1091,
        "listVendors" => 1092,
        "lpmTable" => 1093,
        "mcpMessage" => 1094,
        "patchDraft" => 1095,
        "patchScenario" => 1096,
        "prepareUnmask" => 1097,
        "promoteDraft" => 1098,
        "putAuthSettings" => 1099,
        "putCollection" => 1100,
        "putCredential" => 1101,
        "putDevice" => 1102,
        "putEdgeDeviceBinding" => 1103,
        "putFabricPortBinding" => 1104,
        "putGithubSource" => 1105,
        "putGroup" => 1106,
        "putGroupMapping" => 1107,
        "putJumpHost" => 1108,
        "putRoute" => 1109,
        "putSavedQuery" => 1110,
        "putSite" => 1111,
        "putSsoProvider" => 1112,
        "putSuite" => 1113,
        "putTier" => 1114,
        "putUser" => 1115,
        "queryTable" => 1116,
        "rebaseScenario" => 1117,
        "replacePin" => 1118,
        "revertDraft" => 1119,
        "revertScenario" => 1120,
        "revokeAnyToken" => 1121,
        "revokeToken" => 1122,
        "runBatch" => 1123,
        "runClaim" => 1124,
        "runPathQuery" => 1125,
        "runQueryClaim" => 1126,
        "runSetQuery" => 1127,
        "runSuite" => 1128,
        "searchTwin" => 1129,
        "setUp" => 1130,
        "signIn" => 1131,
        "signOut" => 1132,
        "stopIgnoringDevice" => 1133,
        "summarizeTable" => 1134,
        "sweepLinks" => 1135,
        "syncGithubSource" => 1136,
        "topTable" => 1137,
        "uniqueTable" => 1138,
        _=>return None,
    })
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Destination {
    Terminal,
    PrivateFile,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transfer {
    pub destination: Destination,
    pub retention_seconds: u32,
    pub purpose: String,
}
impl Transfer {
    pub fn valid(&self) -> bool {
        !self.purpose.trim().is_empty()
            && self.purpose.len() <= 255
            && !self.purpose.chars().any(char::is_control)
            && match self.destination {
                Destination::Terminal => self.retention_seconds == 0,
                Destination::PrivateFile => (1..=3600).contains(&self.retention_seconds),
            }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub against: Option<String>,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirements {
    pub policy: Policy,
    pub operation: String,
    pub mcp: bool,
    pub overlay: bool,
    pub source_lines: bool,
    pub claims: bool,
    pub tables: Vec<String>,
}

impl Requirements {
    pub fn allows(
        &self,
        session: bool,
        has: impl Fn(&str) -> bool,
        table: impl Fn(&str) -> bool,
    ) -> bool {
        self.policy.allows(session, &has)
            && (!self.mcp || has(MCP))
            && (!self.overlay || has(WHATIF))
            && (!self.source_lines || has(SOURCES))
            && (!self.claims || has(CLAIMS))
            && self.tables.iter().all(|t| table(t))
    }
}

/// Names of selectors have the same meaning for direct calls and replays.
pub fn uses_overlay(args: &Map<String, Value>) -> bool {
    args.iter().any(|(key, value)| {
        (matches!(
            key.as_str(),
            "scenario"
                | "revision"
                | "layers"
                | "down"
                | "changes"
                | "overlay"
                | "draft"
                | "scenario_id"
                | "scenario_revision"
        ) && !value.is_null()
            && !value.as_array().is_some_and(Vec::is_empty))
            || value.as_object().is_some_and(uses_overlay)
            || value
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x.as_object().is_some_and(uses_overlay)))
    })
}

pub fn requirements(name: &str, args: &Map<String, Value>, mcp: bool) -> Option<Requirements> {
    let mut policy = operation(name)?;
    audit_code(name)?;
    // Explicit report transfers are freshly executed under the same domain
    // policy plus export scope. They must never authorize a cached result.
    if args.contains_key("transfer")
        && matches!(
            name,
            "getTopology" | "getImpact" | "blastRadius" | "sweepLinks"
        )
    {
        policy.scopes = if name == "getTopology" {
            &[TOPO, EXPORT]
        } else {
            &[WHATIF, Q, EXPORT]
        };
        policy.change = Change::Export;
        policy.proof = Proof::Transfer;
        policy.quota = Quota::Transfer;
    }
    if policy.proof == Proof::Transfer {
        let transfer: Transfer = serde_json::from_value(args.get("transfer")?.clone()).ok()?;
        if mcp || !transfer.valid() {
            return None;
        }
    } else if args.contains_key("transfer") {
        return None;
    }
    if mcp
        && name != "mcpMessage"
        && !super::OPERATIONS
            .iter()
            .any(|op| op.id == name && op.tool.is_some())
    {
        return None;
    }
    let mut tables = Vec::new();
    if policy.resource == Resource::Table {
        let table = if name == "listDevices" {
            "devices"
        } else {
            args.get("table")?.as_str()?
        };
        if table.is_empty() || table.len() > 128 {
            return None;
        }
        tables.push(table.to_owned());
    }
    if policy.resource == Resource::TableSet {
        if let Some(list) = args.get("tables").filter(|v| !v.is_null()) {
            for table in list.as_array()? {
                tables.push(table.as_str()?.to_owned());
            }
        }
        if let Some(table) = args.get("table").filter(|v| !v.is_null()) {
            tables.push(table.as_str()?.to_owned());
        }
    }
    Some(Requirements {
        policy,
        operation: name.to_owned(),
        mcp,
        overlay: if name == "getTopology" {
            args.contains_key("scenario") || args.contains_key("down")
        } else {
            uses_overlay(args)
        },
        source_lines: args.get("source_lines").is_some_and(|v| v == true),
        claims: args
            .get("claims")
            .is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
            || args.contains_key("suites"),
        tables,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_and_bindings_agree() {
        for entry in super::super::OPERATIONS {
            let rule = operation(entry.id).unwrap_or_else(|| panic!("missing {}", entry.id));
            if let Some((method, path)) = entry.http {
                assert!(
                    ROUTES.iter().any(|r| r.registry == entry.id
                        && r.path == path
                        && r.method.eq_ignore_ascii_case(&format!("{method:?}"))
                        && operation(r.operation) == Some(rule)),
                    "{}",
                    entry.id
                );
            }
            if let Some(name) = entry.tool {
                assert_eq!(tool(name), Some(rule), "{name}");
            }
        }
        for r in ROUTES {
            assert!(operation(r.operation).is_some());
            assert!(audit_code(r.operation).is_some());
            if !r.registry.is_empty() {
                assert!(
                    super::super::OPERATIONS
                        .iter()
                        .any(|op| op.id == r.registry)
                );
            }
        }
        assert!(route("DELETE", &["v1", "twins", "a", "search"]).is_none());
        assert!(route("GET", &["v1", "twins", "a", "secret"]).is_none());
        assert!(operation("unknown").is_none());
        assert!(tool("unknown").is_none());
    }
    #[test]
    fn nested_and_transport_scopes_intersect() {
        let args = serde_json::json!({"scenario":"a","table":"routes"});
        let r = requirements("queryTable", args.as_object().unwrap(), true).unwrap();
        for absent in [WHATIF, TABLES, MCP] {
            assert!(!r.allows(false, |s| s != absent, |_| true));
        }
        assert!(!r.allows(false, |_| true, |_| false));
        assert!(r.allows(false, |_| true, |t| t == "routes"));
        assert!(!operation("getConfigText").unwrap().allows(false, |_| true));
        assert!(
            !operation("exportTable")
                .unwrap()
                .allows(true, |s| s == TABLES)
        );
    }
}
