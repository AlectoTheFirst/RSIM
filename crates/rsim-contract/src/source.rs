//! The masked text of the source lines of a source span, and the text of a
//! config section.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::QueryError;

/// The largest number of lines of one answer. The lines after it are cut.
pub const MAX_LINES: u32 = 200;

/// Source line
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SourceLineJson {
    pub number: u32,
    /// Text
    pub text: String,
}

/// Line range
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LineRangeJson {
    pub first_line: u32,
    pub last_line: u32,
}

/// Source lines
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SourceTextJson {
    pub file: String,
    pub first_line: u32,
    pub last_line: u32,
    pub lines: Vec<SourceLineJson>,
    pub left_out: Vec<LineRangeJson>,
    pub cut: u32,
    pub note: Option<String>,
}

/// Source lines
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SourceLinesOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub source: SourceTextJson,
}

/// Span source lines
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum StepSourceJson {
    Lines(SourceTextJson),
    Refused {
        file: String,
        first_line: u32,
        last_line: u32,
        error: QueryError,
    },
}

/// The largest number of lines of one answer of a config section.
pub const MAX_CONFIG_LINES: u32 = 2000;

/// Section format
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SectionFormat {
    Text,
    Json,
}

/// Config section
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfigSectionJson {
    pub section: String,
    pub file: String,
    pub format: SectionFormat,
    /// Line count
    pub lines: u32,
}

/// Config sections
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigSectionsOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub device: String,
    pub sections: Vec<ConfigSectionJson>,
}

/// Config text
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfigTextJson {
    pub device: String,
    pub section: String,
    pub file: String,
    pub format: SectionFormat,
    /// Line count of the section
    pub total_lines: u32,
    pub first_line: u32,
    pub last_line: u32,
    pub lines: Vec<SourceLineJson>,
    /// First line after the answer
    pub next_line: Option<u32>,
}

/// Config text
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigTextOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub config: ConfigTextJson,
}
