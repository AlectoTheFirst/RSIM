//! The table catalog of `GET /v1/tables`, the claim catalog of
//! `GET /v1/claims` and the twin list of `GET /v1/twins`, read into owned
//! types.

use rsim_contract::table::ColumnType;
use rsim_contract::twin::{ScenarioRef, TwinJson, snapshot_second};
use serde::Deserialize;
use serde_json::Value;

/// The answer of `GET /v1/tables`.
#[derive(Clone, Debug, Deserialize)]
pub struct Catalog {
    pub tables: Vec<TableEntry>,
}

/// One table of the catalog.
#[derive(Clone, Debug, Deserialize)]
pub struct TableEntry {
    pub name: String,
    pub description: String,
    pub key: Vec<String>,
    pub columns: Vec<ColumnEntry>,
    pub verbs: Vec<String>,
    pub needs: String,
}

/// One column of a table.
#[derive(Clone, Debug, Deserialize)]
pub struct ColumnEntry {
    pub name: String,
    pub description: String,
    #[serde(rename = "type")]
    pub kind: ColumnType,
    pub semantic: String,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub refers_to: Option<(String, String)>,
}

impl Catalog {
    pub fn table(&self, name: &str) -> Option<&TableEntry> {
        self.tables.iter().find(|t| t.name == name)
    }

    /// The tables with a column `device` of the semantic type `device`,
    /// other than `devices`, in the order of the catalog.
    pub fn device_tables(&self) -> Vec<&TableEntry> {
        self.tables
            .iter()
            .filter(|t| t.name != "devices")
            .filter(|t| {
                t.columns
                    .iter()
                    .any(|c| c.name == "device" && c.semantic == "device")
            })
            .collect()
    }
}

impl TableEntry {
    pub fn column(&self, name: &str) -> Option<&ColumnEntry> {
        self.columns.iter().find(|c| c.name == name)
    }
}

/// The answer of `GET /v1/claims`.
#[derive(Clone, Debug, Deserialize)]
pub struct ClaimCatalog {
    pub claims: Vec<ClaimEntry>,
}

/// One claim of the catalog.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ClaimEntry {
    pub name: String,
    pub description: String,
    pub scopes: Vec<String>,
    pub reads: Vec<String>,
}

/// The answer of `GET /v1/twins`.
#[derive(Clone, Debug, Deserialize)]
pub struct TwinList {
    pub twins: Vec<TwinEntry>,
}

/// One twin of the list. The entry `store` has the snapshot names of the
/// store.
#[derive(Clone, Debug, Deserialize)]
pub struct TwinEntry {
    pub id: String,
    #[serde(default)]
    pub held: Option<String>,
    #[serde(default)]
    pub previous: Option<String>,
    #[serde(default)]
    pub newest: Option<String>,
    #[serde(default)]
    pub loading: Option<String>,
    #[serde(default)]
    pub reload_error: Option<Value>,
}

impl TwinList {
    pub fn entry(&self, id: &str) -> Option<&TwinEntry> {
        self.twins.iter().find(|t| t.id == id)
    }

    /// The list advertises the store, not every retained snapshot or
    /// named revision. The API checks access and retention on use.
    pub(crate) fn selectable(&self, id: &str) -> bool {
        if id.starts_with("builtin.") {
            return self.entry(id).is_some() && TwinJson::parse(id).is_ok();
        }
        self.entry("store").is_some()
            && (id == "store" || snapshot_second(id).is_some() || ScenarioRef::parse(id).is_some())
    }

    /// The twin that a view pins for the name `id`: the snapshot name of
    /// `held` for `store`, else `id`. `None` if the store has no held
    /// snapshot.
    pub fn pin(&self, id: &str) -> Option<String> {
        if id != "store" {
            return Some(id.to_string());
        }
        self.entry("store")
            .and_then(|s| s.held.clone())
            .filter(|id| snapshot_second(id).is_some())
    }

    /// The held snapshot of the store if it is newer than the snapshot
    /// `pinned`. Snapshot names compare as text.
    pub fn newer_than(&self, pinned: &str) -> Option<String> {
        if !pinned.starts_with("snapshot-") {
            return None;
        }
        self.pin("store").filter(|h| h.as_str() > pinned)
    }

    /// The twin of the start: `store` if the list has it, else the first
    /// twin.
    pub fn first(&self) -> Option<String> {
        self.entry("store")
            .map(|t| t.id.clone())
            .or_else(|| self.twins.first().map(|t| t.id.clone()))
    }

    /// The previous snapshot of the store when it is older than the
    /// snapshot `pinned`.
    pub fn previous_of(&self, pinned: &str) -> Option<String> {
        if !pinned.starts_with("snapshot-") {
            return None;
        }
        self.entry("store")
            .and_then(|s| s.previous.clone())
            .filter(|p| p.as_str() < pinned)
    }

    /// The detail of the reload error of the store.
    pub fn reload_error(&self) -> Option<String> {
        let e = self.entry("store")?.reload_error.as_ref()?;
        Some(
            e.get("detail")
                .and_then(Value::as_str)
                .unwrap_or("reload error")
                .to_string(),
        )
    }
}

/// The groups of the sidebar of the Tables tab with their tables, in the
/// order of the sidebar. A table of no group is in the group `Other`.
pub const TABLE_GROUPS: [(&str, &[&str]); 5] = [
    (
        "Inventory",
        &[
            "devices",
            "interfaces",
            "endpoints",
            "attachments",
            "edge-interfaces",
            "neighbours",
            "fabric-connections",
            "guests",
        ],
    ),
    ("Forwarding", &["fib", "functions", "routes", "links"]),
    ("Layer 2", &["mac", "arp"]),
    (
        "Routing",
        &["bgp-sessions", "ospf-guard", "rib-guard", "sdwan-paths"],
    ),
    ("Coverage", &["coverage"]),
];

/// The position and the name of the group of a table in the sidebar.
pub fn table_group(name: &str) -> (usize, &'static str) {
    TABLE_GROUPS
        .iter()
        .position(|(_, tables)| tables.contains(&name))
        .map_or((TABLE_GROUPS.len(), "Other"), |i| (i, TABLE_GROUPS[i].0))
}
