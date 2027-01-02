//! The claims: assessment questions about the network that rsim confirms
//! or refutes, with evidence rows. Data that is not collected gives
//! `unknown`, never `confirmed`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::twin::TwinJson;

/// Claim result
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ClaimResult {
    Confirmed,
    Refuted,
    Unknown,
}

/// Claim
#[derive(Clone, Copy, Debug, Serialize, JsonSchema)]
pub struct ClaimDef {
    pub name: &'static str,
    pub description: &'static str,
    /// Scopes
    pub scopes: &'static [&'static str],
    /// Read data
    pub reads: &'static [&'static str],
}

/// The claims, in a fixed order.
pub const CLAIMS: &[ClaimDef] = &[
    ClaimDef {
        name: "link-speed-duplex",
        description: "Same speed and duplex on both link ends",
        scopes: &["twin", "devices", "query"],
        reads: &["speed and duplex of both link ends"],
    },
    ClaimDef {
        name: "path-mtu",
        description: "Same MTU on both link ends, at least the minimum",
        scopes: &["twin", "devices", "query"],
        reads: &["MTU of both link ends", "path MTU of each query branch"],
    },
    ClaimDef {
        name: "no-unknown",
        description: "No Unknown branch",
        scopes: &["query"],
        reads: &["query answer"],
    },
    ClaimDef {
        name: "reachable",
        description: "Each path delivers to the destination",
        scopes: &["query"],
        reads: &["query answer"],
    },
    ClaimDef {
        name: "isolated",
        description: "Each path drops",
        scopes: &["query"],
        reads: &["query answer"],
    },
    ClaimDef {
        name: "stateful-symmetry",
        description: "Reply through the stateful devices of the request",
        scopes: &["query"],
        reads: &["query answer with its reply"],
    },
    ClaimDef {
        name: "bgp-peers-up",
        description: "BGP neighbours established",
        scopes: &["twin", "devices", "query"],
        reads: &["BGP neighbours of the config", "BGP session sections"],
    },
    ClaimDef {
        name: "bgp-peers-agree",
        description: "BGP peerings agree",
        scopes: &["twin", "devices", "query"],
        reads: &[
            "BGP neighbours and listen ranges of the config",
            "local addresses and collected routes",
            "BGP session sections",
        ],
    },
    ClaimDef {
        name: "rib-fib-agree",
        description: "Computed routes agree with the collected routes",
        scopes: &["twin", "devices"],
        reads: &[
            "connected and static routes of the config",
            "OSPF databases",
            "collected route tables",
        ],
    },
];

/// The claim of a name.
pub fn claim(name: &str) -> Option<&'static ClaimDef> {
    CLAIMS.iter().find(|c| c.name == name)
}

/// Evidence row
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Evidence {
    /// Subject
    pub subject: String,
    pub result: ClaimResult,
    pub expected: Option<Value>,
    pub observed: Option<Value>,
    /// Reason code
    pub reason: String,
    pub detail: String,
    /// Source spans
    pub provenance: Vec<String>,
}

/// Counts
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Counts {
    pub confirmed: usize,
    pub refuted: usize,
    pub unknown: usize,
}

/// Claim result
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClaimOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: TwinJson,
    pub claim: String,
    /// Scope
    pub scope: String,
    pub result: ClaimResult,
    pub counts: Counts,
    /// Detail
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub evidence: Vec<Evidence>,
    /// Incomplete calculations and checks outside the claimed fact, such
    /// as a return filter on a forward claim. Excluded from the counts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub validation: Vec<Evidence>,
}

impl ClaimOut {
    /// Claim evidence followed by validation of other parts of the query.
    pub fn rows(&self) -> impl Iterator<Item = &Evidence> {
        self.evidence.iter().chain(&self.validation)
    }
}

/// Claim catalog
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ClaimsOut {
    pub rsim_json: u32,
    pub kind: String,
    pub claims: &'static [ClaimDef],
}

/// The result of evidence rows: one refuted row refutes the claim; with no
/// refuted row, one unknown row makes it unknown; with no row, it is
/// unknown, because nothing confirms it.
pub fn combine(evidence: &[Evidence]) -> (ClaimResult, Counts) {
    let mut c = Counts::default();
    for e in evidence {
        match e.result {
            ClaimResult::Confirmed => c.confirmed += 1,
            ClaimResult::Refuted => c.refuted += 1,
            ClaimResult::Unknown => c.unknown += 1,
        }
    }
    let r = if c.refuted > 0 {
        ClaimResult::Refuted
    } else if c.unknown > 0 || c.confirmed == 0 {
        ClaimResult::Unknown
    } else {
        ClaimResult::Confirmed
    };
    (r, c)
}

/// The arguments of a claim.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClaimArgs {
    /// Topology
    pub topology: String,
    /// Claim
    pub claim: String,
    /// Devices
    pub devices: Option<Vec<String>>,
    /// Path query
    pub query: Option<Map<String, Value>>,
    /// Minimum MTU
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(r: ClaimResult) -> Evidence {
        Evidence {
            subject: "s".into(),
            result: r,
            expected: None,
            observed: None,
            reason: "x".into(),
            detail: String::new(),
            provenance: Vec::new(),
        }
    }

    #[test]
    fn one_refuted_row_refutes_and_one_unknown_row_makes_it_unknown() {
        use ClaimResult::*;
        let check = |results: &[ClaimResult], expected, counts| {
            let evidence = results.iter().copied().map(row).collect::<Vec<_>>();
            let (out, c) = combine(&evidence);
            assert_eq!(out, expected, "{results:?}");
            assert_eq!((c.confirmed, c.refuted, c.unknown), counts, "{results:?}");
        };
        check(&[], Unknown, (0, 0, 0));
        check(&[Confirmed, Confirmed], Confirmed, (2, 0, 0));
        check(&[Confirmed, Unknown], Unknown, (1, 0, 1));
        check(&[Confirmed, Refuted], Refuted, (1, 1, 0));
        check(&[Unknown, Unknown], Unknown, (0, 0, 2));
        check(&[Refuted, Refuted], Refuted, (0, 2, 0));
        for (a, b) in [(Refuted, Unknown), (Unknown, Refuted)] {
            check(&[a, b], Refuted, (0, 1, 1));
            for rows in [[Confirmed, a, b], [a, Confirmed, b], [a, b, Confirmed]] {
                check(&rows, Refuted, (1, 1, 1));
            }
        }
    }
}
