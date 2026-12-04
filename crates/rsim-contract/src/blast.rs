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

/// Sweep of the link failures for a set query
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SweepArgs {
    #[serde(flatten)]
    pub query: SetQueryArgs,
    /// Devices whose links fail, each link of the twin with no value
    pub devices: Option<Vec<String>>,
    /// Links that fail, each as `<device>:<interface>`
    pub links: Option<Vec<String>>,
    /// Most links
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
}

/// Blast radius
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BlastRadiusOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: TwinJson,
    /// Compared twin
    pub against: TwinJson,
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
}

impl BlastRadiusOut {
    pub const KIND: &'static str = "blast_radius";
}

/// Link failure of a sweep
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SweepMember {
    /// Layer text
    pub layer: String,
    pub device: String,
    pub interface: String,
    /// Other ports of the link, each as `<device>:<interface>`
    pub far: Vec<String>,
    /// same, changed or refused
    pub result: String,
    /// Refusal of the layer or build error of the twin
    pub detail: Option<String>,
    /// Packets with a changed result
    pub changed: Vec<ResultChange>,
    /// Count of the packet sets with a changed result
    pub changed_total: usize,
    /// Counts of the changed paths
    pub paths: DiffCounts,
    pub symmetry: Option<SymmetryDiff>,
}

/// Sweep of the link failures
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SweepOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    /// Twin that each member is compared with
    pub twin: TwinJson,
    pub query: SetEcho,
    /// Link count of the twin
    pub links_total: usize,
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
            query,
            links_total: 0,
            members: Vec::new(),
        }
    }
}
