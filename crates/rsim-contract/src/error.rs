//! Query errors and their codes.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Error code
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// An admitted work or memory limit prevents this request.
    ResourceLimit,
    UnknownTopology,
    UnknownIngress,
    InvalidQuery,
    NoSuchStep,
    StartRequiresContext,
    ContractViolation,
    /// Store not readable
    Store,
    UnknownTable,
    InvalidFilter,
    /// No source text
    NoSourceText,
    /// Not masked
    NotMasked,
    /// Not a source span
    NotASourceSpan,
    Internal,
    UnknownScenario,
    ScenarioExists,
    /// Layer refused on the base
    LayerConflict,
    /// Scenario changed by another write
    TwinChanged,
    /// Scenario store not readable or not writable
    ScenarioStore,
    /// Base snapshot not held
    SnapshotReplaced,
    UnknownSuite,
    /// Suite file not valid
    InvalidSuite,
    /// Scope missing
    Forbidden,
    /// Draft limit reached
    DraftLimit,
    /// Scenario read only
    ReadOnlyScenario,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::ResourceLimit => "resource_limit",
            ErrorCode::UnknownTopology => "unknown_topology",
            ErrorCode::UnknownIngress => "unknown_ingress",
            ErrorCode::InvalidQuery => "invalid_query",
            ErrorCode::NoSuchStep => "no_such_step",
            ErrorCode::StartRequiresContext => "start_requires_context",
            ErrorCode::ContractViolation => "contract_violation",
            ErrorCode::Store => "store",
            ErrorCode::UnknownTable => "unknown_table",
            ErrorCode::InvalidFilter => "invalid_filter",
            ErrorCode::NoSourceText => "no_source_text",
            ErrorCode::NotMasked => "not_masked",
            ErrorCode::NotASourceSpan => "not_a_source_span",
            ErrorCode::Internal => "internal",
            ErrorCode::UnknownScenario => "unknown_scenario",
            ErrorCode::ScenarioExists => "scenario_exists",
            ErrorCode::LayerConflict => "layer_conflict",
            ErrorCode::TwinChanged => "twin_changed",
            ErrorCode::ScenarioStore => "scenario_store",
            ErrorCode::SnapshotReplaced => "snapshot_replaced",
            ErrorCode::UnknownSuite => "unknown_suite",
            ErrorCode::InvalidSuite => "invalid_suite",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::DraftLimit => "draft_limit",
            ErrorCode::ReadOnlyScenario => "read_only_scenario",
        }
    }
}

/// The operation blocked by the model budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModelPhase {
    Preparation,
    Change,
    Retention,
}

/// Admission weights in bytes. Required includes the shared parent when
/// the operation depends on it. Held includes reservations by active workers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ModelCapacity {
    pub phase: ModelPhase,
    pub required_bytes: usize,
    pub budget_bytes: usize,
    pub held_bytes: usize,
    /// Releasing other readers or workers can make this operation fit.
    pub retryable: bool,
}

/// Query error
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QueryError {
    pub code: ErrorCode,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<Box<ModelCapacity>>,
    /// Number of nodes in a topology view rejected for exceeding the limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_count: Option<usize>,
}

impl QueryError {
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        QueryError {
            code,
            detail: detail.into(),
            capacity: None,
            node_count: None,
        }
    }
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "error {}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for QueryError {}
