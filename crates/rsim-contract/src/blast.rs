//! The blast radius of the layers of a twin for a set query, and the sweep
//! of the link failures of a twin.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::args::SetQueryArgs;
use crate::claim::Evidence;
use crate::json::{PacketSetJson, StepLineJson, SummaryResultJson, VERSION, VerdictJson};
use crate::query::SetEcho;
use crate::table::{DiffCounts, RowChange};
use crate::twin::TwinJson;

/// The most rows of each list of a blast radius with no limit in the
/// request.
pub const ROW_LIMIT: usize = 50;
/// The most rows that a request can ask for.
pub const ROW_LIMIT_MAX: usize = 1000;
/// The most members of a sweep with no limit in the request.
pub const MEMBER_LIMIT: usize = 64;
/// The most members that a local CLI request can ask for.
pub const MEMBER_LIMIT_MAX: usize = 1024;
/// The most members of a sweep on the HTTP server with no limit in the request.
pub const SERVER_MEMBER_LIMIT: usize = 16;
/// The most members that an HTTP or HTTP-MCP request can ask for.
pub const SERVER_MEMBER_LIMIT_MAX: usize = 32;

/// Blast radius of a set query
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BlastRadiusArgs {
    #[serde(flatten)]
    pub query: SetQueryArgs,
    /// Most rows of each list
    pub limit: Option<usize>,
}

/// Failure unit for a link sweep
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SweepUnit {
    #[default]
    Logical,
    Physical,
    Both,
}

/// Sweep of the link failures for a set query
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SweepArgs {
    #[serde(flatten)]
    pub query: SetQueryArgs,
    /// Devices whose links fail, each link of the twin with no value
    pub devices: Option<Vec<String>>,
    /// Links that fail, each as `<device>:<interface>`
    pub links: Option<Vec<String>>,
    /// Failure unit
    pub unit: Option<SweepUnit>,
    /// Simultaneous failures per scenario
    pub depth: Option<usize>,
    /// Count scenarios without running them
    pub preview: Option<bool>,
    /// Most scenarios
    pub members: Option<usize>,
    /// Most rows of each list of a link
    pub limit: Option<usize>,
}

/// Packets with a changed result
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ResultChange {
    pub packets: PacketSetJson,
    /// Result in `against`, or null for packets with no result
    pub before: Option<SummaryResultJson>,
    /// Result in the twin, or null for packets with no result
    pub after: Option<SummaryResultJson>,
}

/// Stateful symmetry in 2 twins
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SymmetryDiff {
    /// State in `against`: symmetric, asymmetric, reply fails, not delivered or unknown
    pub before: String,
    /// State in the twin
    pub after: String,
    /// Refuted rows of the twin that `against` does not have
    pub regressions: Vec<Evidence>,
    /// Regression count
    pub regressions_total: usize,
    /// Evidence missing from the comparison
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
}

/// Path of one twin
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PathSide {
    /// Branch index
    pub index: usize,
    pub verdict: VerdictJson,
    /// Devices of the steps, each once in order
    pub devices: Vec<String>,
    /// The step at `first_step`, if the path has it
    pub step: Option<StepLineJson>,
}

/// Changed path
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PathChange {
    pub change: RowChange,
    /// Path in the twin, or in `against` for a removed path
    pub path: PathSide,
    /// Path in `against`, for a changed path
    pub before: Option<PathSide>,
    /// Index of the first step that differs, for a changed path
    pub first_step: Option<usize>,
    /// True if the reply of a changed path differs
    pub reply_changed: bool,
}

/// Changed paths
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PathDiff {
    /// Counts of all changes
    pub counts: DiffCounts,
    pub paths: Vec<PathChange>,
    /// Evidence missing from the comparison
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
}

/// Impact class of a cause
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ImpactKind {
    Broken,
    Unverified,
    Rerouted,
    Recovered,
    ReasonChanged,
    EvidenceChanged,
    Changed,
}

/// Collapsed L2 flood at a divergence point
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlastFlood {
    /// Flood function
    pub function: String,
    /// Flooding device
    pub device: Option<String>,
    /// Number of ports flooded
    pub ports: usize,
}

/// Grouped cause of changed forwarding
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BlastCause {
    pub impact: ImpactKind,
    /// Verdict kind in `against`, or `none` for added flows
    pub before: String,
    /// Verdict kind in the twin, or `none` for removed flows
    pub after: String,
    /// Device of the first differing step
    pub device: Option<String>,
    /// Function of the first differing step
    pub function: Option<String>,
    /// First differing step in `against`
    pub before_step: Option<StepLineJson>,
    /// First differing step in the twin
    pub after_step: Option<StepLineJson>,
    /// Collapsed flood when the divergence ends in an L2 flood
    pub flood: Option<BlastFlood>,
    /// Verdict detail in `against`
    pub before_detail: Option<String>,
    /// Verdict detail in the twin
    pub after_detail: Option<String>,
    /// Devices of an example path in `against`
    pub before_devices: Vec<String>,
    /// Devices of an example path in the twin, stopping at a collapsed flood
    pub after_devices: Vec<String>,
    /// Affected packets
    pub packets: PacketSetJson,
    /// Logical flow count
    pub flow_count: usize,
    /// Distinct ingress points affected by this cause
    pub entry_points: Vec<String>,
    /// Count of distinct ingress points affected by this cause
    pub entry_points_total: usize,
}

/// Saved revision selected for this comparison. Disabled layers still
/// occupy their original positions even though they do not enter the twin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScenarioView {
    pub scenario: String,
    pub revision: String,
    pub origin: crate::scenario::ScenarioOrigin,
    /// Number of user layers, including disabled ones
    pub layers_total: usize,
    /// Disabled user layers, numbered from one
    pub disabled_layers: Vec<usize>,
}

/// Blast radius
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BlastRadiusOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: TwinJson,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_view: Option<ScenarioView>,
    /// Compared twin
    pub against: TwinJson,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub against_view: Option<ScenarioView>,
    pub query: SetEcho,
    /// Compared packets
    pub compared: PacketSetJson,
    /// Packets with a changed result
    pub changed: Vec<ResultChange>,
    /// Count of the packet sets with a changed result
    pub changed_total: usize,
    pub symmetry: SymmetryDiff,
    /// Changed paths
    pub paths: PathDiff,
    /// Grouped causes of changed forwarding
    pub causes: Vec<BlastCause>,
    /// Count of the grouped causes
    pub causes_total: usize,
    /// Evidence missing from the comparison
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
}

impl BlastRadiusOut {
    pub const KIND: &'static str = "blast_radius";
    pub const FORWARDING_CAUSES: &'static str = "forwarding causes";

    /// JSON v2 retains a numeric field even if the comparison stopped.
    pub fn cause_count(&self) -> Option<usize> {
        (!self
            .incomplete
            .iter()
            .any(|scope| scope == Self::FORWARDING_CAUSES))
        .then_some(self.causes_total)
    }
}

/// Link failure of a sweep
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SweepMember {
    /// Layer text
    pub layer: String,
    /// All layers for simultaneous failures
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<String>,
    pub device: String,
    pub interface: String,
    /// Other ports of the link, each as `<device>:<interface>`
    pub far: Vec<String>,
    /// same, changed, unknown or refused
    pub result: String,
    /// Refusal of the layer or build error of the twin
    pub detail: Option<String>,
    /// Forwarding changes across all compared packets
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarding: Vec<ImpactKind>,
    /// Packets with a changed result
    pub changed: Vec<ResultChange>,
    /// Count of the packet sets with a changed result
    pub changed_total: usize,
    /// Counts of the changed paths
    pub paths: DiffCounts,
    pub symmetry: Option<SymmetryDiff>,
    /// Evidence missing from the comparison
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
}

/// Completed and incomplete comparisons partition the requested members.
/// A completed comparison can still expose genuine network uncertainty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SweepCompletion {
    pub requested: usize,
    pub completed: usize,
    /// Members with a refusal or a missing part of the comparison
    pub incomplete: usize,
    /// Incomplete members whose build or query was refused
    pub refused: usize,
}

/// Sweep of the link failures
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SweepOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    /// Twin that each member is compared with
    pub twin: TwinJson,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_view: Option<ScenarioView>,
    pub query: SetEcho,
    /// Link count of the twin
    pub links_total: usize,
    /// Number of selected scenarios in a preview. Execution capacity is unchecked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub combinations: Option<usize>,
    /// Execution counts. Absent for a cardinality preview or older output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<SweepCompletion>,
    pub members: Vec<SweepMember>,
}

impl SweepOut {
    pub const KIND: &'static str = "sweep";

    pub fn new(topology: &str, twin: TwinJson, query: SetEcho) -> Self {
        SweepOut {
            rsim_json: VERSION,
            kind: Self::KIND.into(),
            topology: topology.to_string(),
            twin,
            scenario_view: None,
            query,
            links_total: 0,
            combinations: None,
            completion: None,
            members: Vec::new(),
        }
    }
}
