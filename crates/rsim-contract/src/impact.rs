//! The impact report: the changes from the twin `against` to a twin, in the
//! buckets confirmed, uncertain by cause, and unchanged.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::claim::{ClaimResult, Evidence};
use crate::diff::EvidenceChange;
use crate::json::{AclValidationJson, VERSION};
use crate::suite::SuiteResult;
use crate::table::RowChange;
use crate::twin::TwinJson;

/// The default of the most route changes of each list.
pub const ROUTE_LIMIT: usize = 1000;
/// The most route changes of each list that a request can ask for.
pub const ROUTE_LIMIT_MAX: usize = 100_000;

/// Route
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteSide {
    /// Route kind
    pub kind: String,
    pub next_hops: Vec<String>,
    /// Unobserved next-hop selection
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<String>,
    /// Reason of an unknown route
    pub unknown: Option<String>,
}

/// Changed route
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteChange {
    pub change: RowChange,
    pub device: String,
    pub vrf: String,
    pub prefix: String,
    /// Route lookup function
    pub function: String,
    /// Route of `against`
    pub before: Option<RouteSide>,
    /// Route of the twin
    pub after: Option<RouteSide>,
}

/// Session state
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionSide {
    pub state: String,
    /// Reason of the state
    pub cause: String,
}

/// Changed session
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionChange {
    pub change: RowChange,
    /// bgp or ospf
    pub protocol: String,
    pub device: String,
    pub vrf: String,
    /// Peer address, or router ID of an OSPF neighbour
    pub peer: String,
    /// Device of the peer
    pub far: Option<String>,
    /// Interface of an OSPF adjacency
    pub interface: Option<String>,
    /// OSPF version
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf_version: Option<String>,
    /// OSPF process name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    /// State of `against`
    pub before: Option<SessionSide>,
    /// State of the twin
    pub after: Option<SessionSide>,
}

/// Changed convergence
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConvergenceChange {
    pub change: RowChange,
    /// Part of the route calculation
    pub scope: String,
    /// State of `against`
    pub before: Option<String>,
    /// State of the twin
    pub after: Option<String>,
    pub detail: String,
}

/// Changed assertion or candidate validation that blocks approval
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AssertionChange {
    /// Suite name
    pub suite: String,
    /// Assertion name
    pub assertion: String,
    pub claim: String,
    /// Expected result
    pub expect: ClaimResult,
    /// Claim result of `against`
    pub claim_before: ClaimResult,
    /// Claim result of the twin
    pub claim_after: ClaimResult,
    /// Result of `against`
    pub before: SuiteResult,
    /// Result of the twin
    pub after: SuiteResult,
    /// Changed evidence rows
    pub rows: Vec<EvidenceChange>,
    /// Candidate policy checks and incomplete calculations that block approval, including issues
    /// already present on the baseline. The rows above remain a diff.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub validation: Vec<Evidence>,
}

/// Changed stateful symmetry of the flow of an assertion
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SymmetryChange {
    /// Suite name
    pub suite: String,
    /// First assertion with the query of the flow
    pub assertion: String,
    /// State of the baseline, including policy disagreement on either leg
    pub before: String,
    /// State of the twin
    pub after: String,
    /// True for a symmetric flow whose reply fails or is asymmetric in the twin
    pub regression: bool,
    pub detail: String,
}

/// Unhandled config lines
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnhandledChange {
    pub device: String,
    /// Coverage path
    pub path: String,
    /// Stanza count
    pub stanzas: usize,
    /// Line count
    pub lines: usize,
}

/// Confirmed impact
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Confirmed {
    /// Changed routes with a known route in the twin
    pub routes: Vec<RouteChange>,
    /// Total of such routes
    pub routes_total: usize,
    pub sessions: Vec<SessionChange>,
    pub convergence: Vec<ConvergenceChange>,
    pub assertions: Vec<AssertionChange>,
    pub symmetry: Vec<SymmetryChange>,
    /// Previous counts for unhandled paths absent from the candidate
    /// coverage of a device examined in both models.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_unhandled: Vec<UnhandledChange>,
}

/// Uncertain impact of one cause
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Uncertain {
    /// U15, U16, U17, W0, S4, unhandled-stanza, convergence, routing_budget, routing_internal, session or other
    pub cause: String,
    /// Reason text
    pub reason: String,
    /// Data that resolves the cause
    pub needs: String,
    /// Routes that are unknown in the twin
    pub routes: Vec<RouteChange>,
    /// Total of such routes
    pub routes_total: usize,
    pub sessions: Vec<SessionChange>,
    pub convergence: Vec<ConvergenceChange>,
    /// Ports with a spanning tree state that is not known
    pub ports: Vec<String>,
    pub unhandled: Vec<UnhandledChange>,
    pub assertions: Vec<AssertionChange>,
    pub symmetry: Vec<SymmetryChange>,
}

/// VRF of a device
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct VrfRef {
    pub device: String,
    pub vrf: String,
}

/// Unchanged scope
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Unchanged {
    /// The compared data
    pub compared: Vec<String>,
    /// Devices with no difference in the compared data
    pub devices: Vec<String>,
    /// VRFs with an equal forwarding table on the devices with a difference
    pub vrfs: Vec<VrfRef>,
}

/// ACL checks for each observation, independent of the packets in any suite.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AclComparison {
    pub before: Vec<AclValidationJson>,
    pub after: Vec<AclValidationJson>,
}

/// Forwarding changes for a distinct query, named by its first assertion
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ForwardingChange {
    pub suite: String,
    pub assertion: String,
    /// Null when the forwarding comparison exceeded its limit
    pub changes: Option<Vec<crate::blast::ImpactKind>>,
}

/// Impact report
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImpactOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: TwinJson,
    /// Compared twin
    pub against: TwinJson,
    /// Suites
    pub suites: Vec<String>,
    /// Snapshot checks even for reports without suites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_validation: Option<AclComparison>,
    /// Result of all assertions on the candidate
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<SuiteResult>,
    /// Regression gate against the baseline
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regression: Option<SuiteResult>,
    /// Changes to suite flows independent of the assertion results
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarding: Vec<ForwardingChange>,
    pub confirmed: Confirmed,
    /// Uncertain impact, one entry for each cause
    pub uncertain: Vec<Uncertain>,
    pub unchanged: Unchanged,
}

impl ImpactOut {
    pub const KIND: &'static str = "impact";

    pub fn new(topology: &str, twin: TwinJson, against: TwinJson) -> Self {
        ImpactOut {
            rsim_json: VERSION,
            kind: Self::KIND.into(),
            topology: topology.to_string(),
            twin,
            against,
            suites: Vec::new(),
            acl_validation: None,
            candidate: None,
            regression: None,
            forwarding: Vec::new(),
            confirmed: Confirmed::default(),
            uncertain: Vec::new(),
            unchanged: Unchanged::default(),
        }
    }
}

/// Impact report
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImpactArgs {
    /// Topology
    pub topology: String,
    /// Suite names, each suite of the server with no value
    pub suites: Option<Vec<String>>,
    /// Most route changes of each list
    pub limit: Option<usize>,
}
