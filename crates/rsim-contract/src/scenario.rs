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

/// New layer
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddLayerArgs {
    /// Scenario name
    pub scenario: String,
    pub title: Option<String>,
    pub enabled: Option<bool>,
    pub edits: Vec<EditIn>,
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
        assert!(matches!(
            e,
            EditIn::PatchStanza {
                op: PatchOp::InsertAfter,
                ..
            }
        ));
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
        for kind in ["semantic", "macro"] {
            let e: EditIn =
                serde_json::from_value(serde_json::json!({"kind": kind, "text": "a"})).unwrap();
            assert_eq!(serde_json::to_value(&e).unwrap()["kind"], kind);
        }
        assert!(serde_json::from_str::<EditIn>(r#"{"kind":"state","text":"a","more":1}"#).is_err());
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
