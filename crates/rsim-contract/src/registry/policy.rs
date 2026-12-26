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

pub fn tool(name: &str) -> Option<Policy> {
    let entry = super::by_tool(name)?;
    let rule = operation(entry.id)?;
    (rule.authentication == Authentication::Principal).then_some(rule)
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
    let policy = operation(name)?;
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
