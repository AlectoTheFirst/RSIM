//! The guardrail suites: named lists of assertions, each a claim with its
//! arguments and the result that it must give.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::claim::{ClaimResult, Counts, Evidence};
use crate::json::VERSION;
use crate::twin::TwinJson;

/// The version of the suite file.
pub const SUITE_VERSION: u32 = 1;

/// Suite
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuiteFile {
    /// File version, 1
    pub rsim_suite: u32,
    /// Suite name
    pub name: String,
    pub assertions: Vec<Assertion>,
}

/// Assertion
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    /// Assertion name
    pub name: String,
    /// Claim
    pub claim: String,
    /// Devices
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<String>>,
    /// Path query
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<Map<String, Value>>,
    /// Minimum MTU
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u64>,
    /// Expected result, confirmed with no value
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<ClaimResult>,
}

impl Assertion {
    /// The result that the claim must give.
    pub fn expected(&self) -> ClaimResult {
        self.expect.unwrap_or(ClaimResult::Confirmed)
    }
}

/// Suite result
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SuiteResult {
    Pass,
    Fail,
    Unknown,
}

/// The expectation check before validating the observed policy.
/// Returns `Pass` if the claim gives the expected
/// result, `Unknown` if the claim is unknown and another result is
/// expected, else `Fail`.
pub fn judge(expect: ClaimResult, result: ClaimResult) -> SuiteResult {
    if result == expect {
        SuiteResult::Pass
    } else if result == ClaimResult::Unknown {
        SuiteResult::Unknown
    } else {
        SuiteResult::Fail
    }
}

/// The result of a suite: `Fail` with a failed assertion, else `Unknown`
/// with an unknown assertion, else `Pass`.
pub fn combine(results: impl Iterator<Item = SuiteResult>) -> SuiteResult {
    results.fold(SuiteResult::Pass, |all, r| match (all, r) {
        (SuiteResult::Fail, _) | (_, SuiteResult::Fail) => SuiteResult::Fail,
        (SuiteResult::Unknown, _) | (_, SuiteResult::Unknown) => SuiteResult::Unknown,
        _ => SuiteResult::Pass,
    })
}

/// Assertion result
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AssertionOut {
    /// Assertion name
    pub name: String,
    pub claim: String,
    /// Scope
    pub scope: String,
    /// Expected result
    pub expect: ClaimResult,
    /// Claim result
    pub claim_result: ClaimResult,
    pub result: SuiteResult,
    pub counts: Counts,
    /// Detail
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// Non-confirmed claim rows, incomplete work and additional policy checks for this query.
    /// Counts refer to the claimed fact alone.
    pub evidence: Vec<Evidence>,
}

/// Suite result
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SuiteOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: TwinJson,
    /// Suite name
    pub suite: String,
    pub result: SuiteResult,
    pub assertions: Vec<AssertionOut>,
}

/// Suite of a list
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SuiteBrief {
    /// Suite name
    pub suite: String,
    /// Assertion count
    pub assertions: usize,
}

/// Suites
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SuitesOut {
    pub rsim_json: u32,
    pub kind: String,
    pub suites: Vec<SuiteBrief>,
}

impl SuitesOut {
    pub fn new(suites: Vec<SuiteBrief>) -> Self {
        SuitesOut {
            rsim_json: VERSION,
            kind: "suites".into(),
            suites,
        }
    }
}

/// Suite run
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuiteArgs {
    /// Topology
    pub topology: String,
    /// Suite name
    pub suite: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_assertion_passes_with_the_expected_result_and_is_unknown_with_an_unknown_claim() {
        use ClaimResult::{Confirmed, Refuted, Unknown};
        assert_eq!(judge(Confirmed, Confirmed), SuiteResult::Pass);
        assert_eq!(judge(Refuted, Refuted), SuiteResult::Pass);
        assert_eq!(judge(Unknown, Unknown), SuiteResult::Pass);
        assert_eq!(judge(Confirmed, Refuted), SuiteResult::Fail);
        assert_eq!(judge(Refuted, Confirmed), SuiteResult::Fail);
        assert_eq!(judge(Unknown, Confirmed), SuiteResult::Fail);
        assert_eq!(judge(Confirmed, Unknown), SuiteResult::Unknown);
        assert_eq!(judge(Refuted, Unknown), SuiteResult::Unknown);
        assert_eq!(judge(Unknown, Refuted), SuiteResult::Fail);
        let all = |r: &[SuiteResult]| combine(r.iter().copied());
        assert_eq!(all(&[]), SuiteResult::Pass);
        assert_eq!(
            all(&[SuiteResult::Pass, SuiteResult::Unknown]),
            SuiteResult::Unknown
        );
        assert_eq!(
            all(&[SuiteResult::Unknown, SuiteResult::Fail, SuiteResult::Pass]),
            SuiteResult::Fail
        );
    }

    #[test]
    fn a_suite_file_reads_with_the_default_result_and_refuses_another_field() {
        let s: SuiteFile = serde_json::from_str(
            r#"{"rsim_suite":1,"name":"core","assertions":[{"name":"mtu","claim":"path-mtu","min":1500}]}"#,
        )
        .unwrap();
        assert_eq!(s.assertions[0].expected(), ClaimResult::Confirmed);
        assert_eq!(
            s.assertions,
            [Assertion {
                name: "mtu".into(),
                claim: "path-mtu".into(),
                min: Some(1500),
                devices: None,
                query: None,
                expect: None
            }]
        );
        let mut invalid = serde_json::to_value(&s).unwrap();
        invalid["more"] = serde_json::json!(1);
        assert!(serde_json::from_value::<SuiteFile>(invalid).is_err());
        assert!(
            serde_json::from_str::<SuiteFile>(
                r#"{"rsim_suite":1,"name":"core","assertions":[],"more":1}"#
            )
            .is_err()
        );
    }
}
