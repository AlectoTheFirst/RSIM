//! The named scenarios: the edits of a layer, the request bodies, the tool
//! arguments and the outputs.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::json::VERSION;
use crate::twin::TwinJson;

/// The most bytes of a scenario name.
pub const NAME_BYTES: usize = 63;

/// True if `name` is a scenario name: a name of the twin identifier grammar
/// with at most [`NAME_BYTES`] bytes.
pub fn is_scenario_name(name: &str) -> bool {
    crate::twin::is_name(name) && name.len() <= NAME_BYTES
}

/// Edit
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EditIn {
    /// State layer
    State {
        /// Layer text, for example link-down core1:eth1
        text: String,
    },
    /// Semantic layer
    Semantic {
        /// Layer text, for example ospf-cost core1:eth1 100
        text: String,
    },
    /// Macro
    Macro {
        /// Layer text, for example drain-device core1
        text: String,
    },
    /// Section replacement
    ReplaceSection {
        device: String,
        section: String,
        /// Hash of the section in the base snapshot
        base_hash: String,
        /// Section text
        text: String,
    },
    /// Config snippet
    MergeSnippet {
        device: String,
        section: String,
        /// Config lines or a JSON object
        text: String,
    },
    /// Stanza patch
    PatchStanza {
        device: String,
        section: String,
        /// Path of stanza keys
        path: Vec<PathStep>,
        op: PatchOp,
        /// Text of set, insert-before and insert-after
        text: Option<String>,
    },
    /// New device
    AddDevice {
        device: String,
        /// vyos, nxos, iosxr or iosxe
        vendor: String,
        /// Config text
        text: String,
    },
}

/// Path step
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathStep {
    /// Stanza key
    pub key: String,
    /// Position among the stanzas with the same key, from 0
    pub index: Option<usize>,
}

/// Patch operation
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PatchOp {
    Set,
    Delete,
    InsertBefore,
    InsertAfter,
}

/// New scenario
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScenarioIn {
    /// Scenario name
    pub name: String,
    /// Base snapshot
    pub base: Option<String>,
}

/// New layer
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LayerIn {
    pub title: Option<String>,
    pub enabled: Option<bool>,
    pub edits: Vec<EditIn>,
}

/// Layer change
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LayerChange {
    pub title: Option<String>,
    pub enabled: Option<bool>,
    pub edits: Option<Vec<EditIn>>,
}

/// Base hash of a section replacement
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BaseHash {
    /// Layer number, from 1
    pub layer: usize,
    /// Edit number in the layer, from 1
    pub edit: usize,
    /// Hash of the section in the new base snapshot
    pub base_hash: String,
}

/// Rebase
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RebaseIn {
    /// Base snapshot
    pub base: String,
    pub base_hashes: Option<Vec<BaseHash>>,
}

/// Revert
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevertIn {
    /// Revision, or base for no layer
    pub revision: String,
}

/// Clone
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloneIn {
    /// Name of the new scenario
    pub name: String,
    /// Revision of the source scenario
    pub revision: Option<String>,
}

/// Origin
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioOrigin {
    /// Private draft
    Draft,
    #[default]
    Workspace,
    /// Branch of a Git repository
    GithubBranch,
    /// Pull request of a Git repository
    GithubPr,
}

impl ScenarioOrigin {
    pub const ALL: [ScenarioOrigin; 4] = [
        ScenarioOrigin::Draft,
        ScenarioOrigin::Workspace,
        ScenarioOrigin::GithubBranch,
        ScenarioOrigin::GithubPr,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ScenarioOrigin::Draft => "draft",
            ScenarioOrigin::Workspace => "workspace",
            ScenarioOrigin::GithubBranch => "github_branch",
            ScenarioOrigin::GithubPr => "github_pr",
        }
    }

    pub fn parse(text: &str) -> Option<ScenarioOrigin> {
        ScenarioOrigin::ALL.into_iter().find(|o| o.as_str() == text)
    }

    /// True for a scenario that only the sync of its repository writes.
    pub fn read_only(self) -> bool {
        matches!(
            self,
            ScenarioOrigin::GithubBranch | ScenarioOrigin::GithubPr
        )
    }

    fn is_workspace(&self) -> bool {
        *self == ScenarioOrigin::Workspace
    }
}

/// Base state
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BaseState {
    /// Base is the current twin
    Current,
    /// Base is the previous twin
    Previous,
    /// Base is not held
    Stale,
}

/// The version number of the portable scenario.
pub const SPEC_VERSION: u32 = 1;

/// The most bytes of a scenario description.
pub const DESCRIPTION_BYTES: usize = 1000;

/// The most layers of a portable scenario.
pub const SPEC_LAYERS: usize = 256;

/// Portable scenario
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScenarioSpec {
    /// Version, 1
    pub rsim_scenario_spec: u32,
    /// Scenario name
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Suite names
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suites: Vec<String>,
    #[serde(default)]
    pub layers: Vec<SpecLayer>,
}

/// Portable layer
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpecLayer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default = "enabled")]
    pub enabled: bool,
    pub edits: Vec<EditIn>,
}

fn enabled() -> bool {
    true
}

/// Origin and source of a scenario
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScenarioMeta {
    #[serde(default, skip_serializing_if = "ScenarioOrigin::is_workspace")]
    pub origin: ScenarioOrigin,
    /// Time of the last write, UTC
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Git source
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_slug: Option<String>,
    /// Git branch
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    /// Git commit
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha: Option<String>,
    /// Pull request number
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u32>,
    /// Pull request URL
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    /// Sync error
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_error: Option<String>,
}

/// Import
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScenarioImportIn {
    /// Portable scenario
    pub spec: Option<ScenarioSpec>,
    /// Scenario file with rsim_scenario 1
    pub file: Option<serde_json::Value>,
    /// Name of the new scenario
    pub name: Option<String>,
    /// Base snapshot of a portable scenario
    pub base: Option<String>,
}

/// Scenario change
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScenarioPatchIn {
    /// Base snapshot
    pub base: Option<String>,
    pub base_hashes: Option<Vec<BaseHash>>,
    pub description: Option<String>,
    /// Suite names
    pub suites: Option<Vec<String>>,
    /// New scenario name
    pub rename: Option<String>,
}

/// The most drafts of one user.
pub const MAX_DRAFTS: usize = 8;

/// True if `name` is the name of a draft: `d-` and 16 lower-case hex
/// digits.
pub fn is_draft_name(name: &str) -> bool {
    name.strip_prefix("d-").is_some_and(|h| {
        h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// New draft
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DraftIn {
    /// Base snapshot
    pub base: Option<String>,
    /// Scenario to copy
    pub clone_from: Option<String>,
    /// Revision of the scenario to copy
    pub revision: Option<String>,
    /// First layer
    pub layer: Option<LayerIn>,
}

/// Promotion
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromoteIn {
    /// Scenario name
    pub name: String,
}

/// The named scenario of a query on a store twin
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NamedArgs {
    /// Scenario name
    pub scenario: Option<String>,
}

/// Scenario
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScenarioArgs {
    /// Scenario name
    pub scenario: String,
    pub revision: Option<String>,
}

/// New scenario
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateScenarioArgs {
    /// Scenario name
    pub scenario: String,
    /// Base snapshot
    pub base: Option<String>,
}

/// Clone
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloneScenarioArgs {
    /// Scenario name
    pub scenario: String,
    /// Name of the new scenario
    pub name: String,
    pub revision: Option<String>,
}

/// Acknowledgement of a layer write. Use get_scenario to read this revision.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LayerReceipt {
    pub rsim_json: u32,
    pub kind: String,
    pub scenario: String,
    pub revision: String,
}

/// New layer
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddLayerArgs {
    /// Scenario name
    pub scenario: String,
    pub title: Option<String>,
    pub enabled: Option<bool>,
    pub edits: Vec<EditIn>,
    /// Reuse this key when retrying the same layer request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Return only the scenario name and the committed revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<bool>,
}

/// Layer change
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeLayerArgs {
    /// Scenario name
    pub scenario: String,
    /// Layer number, from 1
    pub layer: usize,
    /// ETag of the layer
    pub etag: String,
    pub title: Option<String>,
    pub enabled: Option<bool>,
    pub edits: Option<Vec<EditIn>>,
    /// Reuse this key when retrying the same layer request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Return only the scenario name and the committed revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<bool>,
}

/// Layer removal
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteLayerArgs {
    /// Scenario name
    pub scenario: String,
    /// Layer number, from 1
    pub layer: usize,
    /// ETag of the layer
    pub etag: String,
    /// Reuse this key when retrying the same layer request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Return only the scenario name and the committed revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<bool>,
}

/// Rebase
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RebaseArgs {
    /// Scenario name
    pub scenario: String,
    /// Base snapshot
    pub base: String,
    pub base_hashes: Option<Vec<BaseHash>>,
}

/// Revert
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevertArgs {
    /// Scenario name
    pub scenario: String,
    /// Revision, or base for no layer
    pub revision: String,
}

/// Layer
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LayerOut {
    /// Layer number, from 1
    pub layer: usize,
    pub title: Option<String>,
    pub enabled: bool,
    pub author: String,
    pub etag: String,
    /// Edits, each with the hash of its text
    pub edits: Vec<String>,
}

/// Revision
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RevisionOut {
    pub revision: String,
    pub action: String,
    pub author: String,
    /// Base snapshot
    pub base: String,
    /// Twin
    pub twin: String,
}

/// Unhandled stanza
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnhandledLineOut {
    /// First line
    pub line: u32,
    /// Coverage path
    pub path: String,
}

/// Preview of a source edit
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PreviewOut {
    /// Layer number, from 1
    pub layer: usize,
    /// Edit number in the layer, from 1
    pub edit: usize,
    pub device: String,
    pub stanzas_added: Vec<Vec<String>>,
    pub stanzas_modified: Vec<Vec<String>>,
    pub stanzas_removed: Vec<Vec<String>>,
    pub unhandled_lines: Vec<UnhandledLineOut>,
    pub impact_domains: Vec<String>,
}

/// Scenario
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScenarioOut {
    pub rsim_json: u32,
    pub kind: String,
    /// Scenario name
    pub scenario: String,
    /// Base snapshot
    pub base: String,
    pub revision: String,
    pub twin: TwinJson,
    pub layers: Vec<LayerOut>,
    pub revisions: Vec<RevisionOut>,
    /// Previews of the source edits of the enabled layers
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previews: Option<Vec<PreviewOut>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Suite names
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suites: Vec<String>,
    /// Author of the newest revision
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_state: Option<BaseState>,
    #[serde(flatten)]
    pub meta: ScenarioMeta,
}

impl ScenarioOut {
    pub const KIND: &'static str = "scenario";
}

/// Scenario of a list
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScenarioBrief {
    /// Scenario name
    pub scenario: String,
    /// Base snapshot
    pub base: String,
    pub revision: String,
    /// Twin
    pub twin: String,
    /// Layer count
    pub layers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Suite names
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suites: Vec<String>,
    /// Author of the newest revision
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_state: Option<BaseState>,
    #[serde(flatten)]
    pub meta: ScenarioMeta,
}

/// Scenarios
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScenariosOut {
    pub rsim_json: u32,
    pub kind: String,
    pub scenarios: Vec<ScenarioBrief>,
}

impl ScenariosOut {
    pub fn new(scenarios: Vec<ScenarioBrief>) -> Self {
        ScenariosOut {
            rsim_json: VERSION,
            kind: "scenarios".into(),
            scenarios,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_edit_reads_from_its_kind() {
        let e: EditIn =
            serde_json::from_str(r#"{"kind":"state","text":"link-down r1:eth0"}"#).unwrap();
        assert_eq!(
            e,
            EditIn::State {
                text: "link-down r1:eth0".into()
            }
        );
        let e: EditIn = serde_json::from_str(
            r#"{"kind":"patch-stanza","device":"r1","section":"config","path":[{"key":"interface eth0"}],"op":"insert-after","text":"x"}"#,
        )
        .unwrap();
        assert_eq!(
            e,
            EditIn::PatchStanza {
                device: "r1".into(),
                section: "config".into(),
                path: vec![PathStep {
                    key: "interface eth0".into(),
                    index: None
                }],
                op: PatchOp::InsertAfter,
                text: Some("x".into())
            }
        );
        let e: EditIn = serde_json::from_str(
            r#"{"kind":"add-device","device":"r4","vendor":"nxos","text":"hostname r4\n"}"#,
        )
        .unwrap();
        assert_eq!(
            e,
            EditIn::AddDevice {
                device: "r4".into(),
                vendor: "nxos".into(),
                text: "hostname r4\n".into()
            }
        );
        for (kind, expected) in [
            ("semantic", EditIn::Semantic { text: "a".into() }),
            ("macro", EditIn::Macro { text: "a".into() }),
        ] {
            let e: EditIn =
                serde_json::from_value(serde_json::json!({"kind": kind, "text": "a"})).unwrap();
            assert_eq!(e, expected);
            assert_eq!(
                serde_json::to_value(&e).unwrap(),
                serde_json::json!({"kind":kind,"text":"a"})
            );
        }
        assert!(serde_json::from_str::<EditIn>(r#"{"kind":"state","text":"a","more":1}"#).is_err());
    }

    #[test]
    fn a_portable_scenario_reads_with_defaults_and_refuses_an_unknown_key() {
        let s: ScenarioSpec = serde_json::from_str(
            r#"{"rsim_scenario_spec":1,"name":"a","layers":[{"edits":[{"kind":"macro","text":"drain-device r1"}]}]}"#,
        )
        .unwrap();
        assert!(s.layers[0].enabled);
        assert_eq!(s.layers.len(), 1);
        assert_eq!(
            s.layers[0].edits,
            [EditIn::Macro {
                text: "drain-device r1".into()
            }]
        );
        assert_eq!(s.description, None);
        let back = serde_json::to_value(&s).unwrap();
        assert_eq!(back["layers"][0]["enabled"], true);
        assert_eq!(
            back["layers"],
            serde_json::json!([{"enabled":true,"edits":[{"kind":"macro","text":"drain-device r1"}]}])
        );
        assert!(back.get("suites").is_none());
        assert!(
            serde_json::from_str::<ScenarioSpec>(r#"{"rsim_scenario_spec":1,"name":"a","x":1}"#)
                .is_err()
        );
    }

    #[test]
    fn an_origin_reads_from_its_text_and_a_workspace_origin_is_not_written() {
        use ScenarioOrigin::*;
        let expected = [
            (Draft, "draft", false),
            (Workspace, "workspace", false),
            (GithubBranch, "github_branch", true),
            (GithubPr, "github_pr", true),
        ];
        assert_eq!(ScenarioOrigin::ALL, expected.map(|(origin, _, _)| origin));
        for (origin, name, read_only) in expected {
            assert_eq!(origin.as_str(), name);
            assert_eq!(ScenarioOrigin::parse(name), Some(origin));
            assert_eq!(serde_json::to_value(origin).unwrap(), name);
            assert_eq!(origin.read_only(), read_only, "{name}");
        }
        let meta = serde_json::to_value(ScenarioMeta::default()).unwrap();
        assert_eq!(meta, serde_json::json!({}));
    }

    #[test]
    fn a_draft_name_is_d_and_16_hex_digits() {
        assert!(is_draft_name("d-0123456789abcdef"));
        for bad in [
            "d-0123456789abcde",
            "d-0123456789ABCDEF",
            "x-0123456789abcdef",
            "d-",
        ] {
            assert!(!is_draft_name(bad), "{bad}");
        }
        assert!(is_scenario_name("d-0123456789abcdef"));
    }

    #[test]
    fn a_scenario_name_is_a_name_of_at_most_63_bytes() {
        assert!(is_scenario_name("dc-move-2"));
        assert!(is_scenario_name(&"a".repeat(63)));
        assert!(!is_scenario_name(&"a".repeat(64)));
        for bad in ["", "A", "a.b", "a~b", "a b", "a/b"] {
            assert!(!is_scenario_name(bad), "{bad}");
        }
    }
}
