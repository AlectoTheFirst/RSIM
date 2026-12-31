//! The JSON output, version 2.
//!
//! Each type serializes its fields in the order of declaration. An optional
//! value that is not there is `null`, and no field is left out. Enumeration
//! values are the Rust names in snake case.

use std::borrow::Cow;
use std::sync::Arc;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::QueryError;
use crate::query::{QueryEcho, SetEcho};

/// Query input
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum QueryJson {
    Path(Box<QueryEcho>),
    Set(Box<SetEcho>),
}

/// The version number of the JSON output.
pub const VERSION: u32 = 2;

// ------------------------------------------------------------ top level

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TopologiesOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topologies: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DevicesOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub devices: Vec<DeviceJson>,
    pub endpoints: Vec<EndpointJson>,
    pub attachments: Vec<AttachmentJson>,
    pub edge_interfaces: Vec<EdgeInterfaceJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DeviceJson {
    pub device: String,
    pub functions: Vec<FunctionJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<CollectionJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AclValidationJson {
    /// Index of the reply record when the forward listing ends before
    /// that reply. Listed replies carry checks inside their own answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlisted_reply: Option<usize>,
    pub device: String,
    pub family: String,
    pub list: String,
    pub interface: Option<String>,
    pub direction: Option<String>,
    pub rule: Option<u64>,
    pub fields: Vec<String>,
    pub unread: bool,
    /// The local policy actions for this query. Snapshot checks have no packet.
    pub configured: Option<String>,
    pub observed: Option<String>,
    pub provenance: Vec<SpanJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CollectionJson {
    /// Distinct IPv4 interface policy checks. A configured result can differ
    /// from the action in the collected list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_validation: Vec<AclValidationJson>,
    pub state: String,
    pub manifest_time: String,
    pub config_collected_at: Option<String>,
    pub failed_sections: Vec<FailedSectionJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct FailedSectionJson {
    pub section: String,
    pub state: String,
    pub last_success: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct FunctionJson {
    pub function: String,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EndpointJson {
    pub endpoint: String,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AttachmentJson {
    pub address: String,
    pub device: String,
    pub interface: String,
    pub kind: String,
    pub host: String,
    pub provenance: Vec<SpanJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EdgeInterfaceJson {
    pub device: String,
    pub interface: String,
    pub networks: Vec<String>,
    pub provenance: Vec<SpanJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PathAnswerOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub query: QueryEcho,
    /// Notes
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub answer: AnswerJson,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SetAnswerOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub query: SetEcho,
    pub answer: AnswerJson,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StepOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub query: QueryJson,
    pub reply_of: Option<usize>,
    pub branch: usize,
    pub step: usize,
    pub trace_step: TraceStepJson,
    /// Source lines
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_lines: Option<Vec<crate::source::StepSourceJson>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ErrorOut {
    pub rsim_json: u32,
    pub kind: String,
    pub error: QueryError,
}

impl ErrorOut {
    pub fn new(error: QueryError) -> Self {
        ErrorOut {
            rsim_json: VERSION,
            kind: "error".into(),
            error,
        }
    }
}

// ------------------------------------------------------------ answer

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AnswerJson {
    /// Distinct IPv4 interface policy checks. A configured result can differ
    /// from the action in the collected list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_validation: Vec<AclValidationJson>,
    pub mode: String,
    pub input: PacketSetJson,
    pub ingress: Vec<IngressJson>,
    pub summary: Vec<PartJson>,
    /// Present on complete set listings when some exits share forwarding decisions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarding_groups: Vec<ForwardingGroupJson>,
    pub branches: Vec<BranchJson>,
    pub replies: Vec<ReplyJson>,
    /// Cut branch list
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches_cut: Option<BranchesCutJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches_overflow: Option<bool>,
}

/// Original requests and the listed forward branches that carry them.
/// A singleton can be one of several alternatives for the same requests.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ForwardingGroupJson {
    pub packets: PacketSetJson,
    /// Zero-based forward branch indexes in execution order.
    pub branches: Vec<usize>,
    /// Encapsulation functions in traversal order.
    pub tunnels: Vec<String>,
}

/// Cut branch list. `branches` holds the first `listed` branches of the
/// answer, and `replies` holds the replies of those branches only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BranchesCutJson {
    /// Listed branches
    pub listed: usize,
    /// Branches of the answer
    pub total: usize,
}

/// Ingress
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct IngressJson {
    pub packets: PacketSetJson,
    pub found: bool,
    pub device: Option<String>,
    pub interface: Option<String>,
    pub function: Option<String>,
    pub resolved_by: Option<String>,
    pub network: Option<String>,
    pub host_confirmed: bool,
    pub provenance: Vec<SpanJson>,
    pub reason: Option<ReasonJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PartJson {
    pub packets: PacketSetJson,
    pub result: SummaryResultJson,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SummaryResultJson {
    pub kind: String,
    pub verdict: Option<VerdictJson>,
    /// Verdict
    pub verdict_kind: Option<String>,
    /// All outcomes for a path-dependent result
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verdict_kinds: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct VerdictJson {
    /// Verdict
    pub kind: String,
    pub destination: Option<DestinationJson>,
    pub reason: Option<ReasonJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DestinationJson {
    pub endpoint: Option<String>,
    pub device: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReasonJson {
    pub code: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BranchJson {
    pub index: usize,
    pub verdict: VerdictJson,
    pub packets: PacketSetJson,
    pub delay: DelayJson,
    /// Path MTU
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<PathMtuJson>,
    pub steps: Vec<TraceStepJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_trip: Option<DelayJson>,
}

/// Path MTU
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PathMtuJson {
    pub bytes: Option<u64>,
    pub upper_bound: bool,
    /// Links outside a tunnel
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside_tunnel: Option<MtuBoundJson>,
    /// Links inside a tunnel
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside_tunnel: Option<MtuBoundJson>,
    pub missing: Vec<MtuGapJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct MtuBoundJson {
    pub bytes: Option<u64>,
    pub upper_bound: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct MtuGapJson {
    /// MTU gap kind
    pub kind: String,
    pub function: String,
}

/// MTU condition
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct MtuConditionJson {
    /// MTU condition kind
    pub kind: String,
    pub bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReplyJson {
    pub forward_branch: usize,
    pub ran: bool,
    pub not_run_reason: Option<String>,
    pub answer: Option<AnswerJson>,
    /// Session number
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DelayJson {
    pub known_ns: u64,
    pub lower_bound: bool,
    pub missing: Vec<DelayGapJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DelayGapJson {
    pub kind: String,
    pub function: String,
}

// ------------------------------------------------------------ trace step

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TraceStepJson {
    pub index: usize,
    pub function: String,
    pub kind: String,
    pub device: Option<String>,
    #[schemars(with = "PacketSetJson")]
    pub input: Arc<PacketSetJson>,
    #[schemars(with = "PacketSetJson")]
    pub output: Arc<PacketSetJson>,
    pub outcome: OutcomeJson,
    pub reason: ReasonJson,
    pub provenance: Vec<SpanJson>,
    pub delay: DelayJson,
    pub alternative: Option<AlternativeJson>,
    pub flood_copy: Option<FloodCopyJson>,
    pub qos: QosJson,
    pub rate_condition: Option<RateConditionJson>,
    /// MTU condition
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<MtuConditionJson>,
    pub rib_guard: String,
    /// Assumption
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
}

impl TraceStepJson {
    /// The active header at the input of this step.
    pub fn wireguard_transport(&self) -> bool {
        self.input
            .members
            .iter()
            .any(|m| m.current.encap.iter().any(|e| e.kind == "wireguard"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct OutcomeJson {
    /// Verdict kind
    pub kind: String,
    pub next: Option<String>,
    pub destination: Option<DestinationJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SpanJson {
    pub file: String,
    pub first_line: u32,
    pub last_line: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AlternativeJson {
    pub choice: String,
    pub key: String,
    pub index: u32,
    pub count: u32,
    pub label: String,
    /// Alternative kind
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct FloodCopyJson {
    pub flood: String,
    pub port: String,
    pub index: u32,
    pub count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct QosJson {
    pub dscp: UniformJson,
    pub ecn: UniformJson,
    pub traffic_class: AttrJson,
    pub drop_precedence: AttrJson,
    pub queue: AttrJson,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RateConditionJson {
    pub function: String,
    pub rate_bps: Option<u64>,
    pub exceed_action: String,
    pub evaluated: bool,
}

/// QoS field
#[derive(Clone, Debug)]
pub enum UniformJson {
    Value(FieldJson<u8>),
    Varies,
    None,
}

#[derive(Serialize)]
struct ValueWrap<'a, T: Serialize> {
    value: &'a T,
}

impl Serialize for UniformJson {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            UniformJson::Value(v) => ValueWrap { value: v }.serialize(s),
            UniformJson::Varies => s.serialize_str("varies"),
            UniformJson::None => s.serialize_str("none"),
        }
    }
}

/// Context attribute
#[derive(Clone, Debug)]
pub enum AttrJson {
    Known(u8),
    Unset,
    Unknown,
}

#[derive(Serialize)]
struct KnownWrap<'a, T: Serialize> {
    known: &'a T,
}

impl Serialize for AttrJson {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            AttrJson::Known(v) => KnownWrap { known: v }.serialize(s),
            AttrJson::Unset => s.serialize_str("unset"),
            AttrJson::Unknown => s.serialize_str("unknown"),
        }
    }
}

// ------------------------------------------------------------ packet set

/// Packet set
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PacketSetJson {
    pub members: Vec<MemberJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct MemberJson {
    pub original: HeaderJson,
    pub current: HeaderJson,
}

/// Header field value
#[derive(Clone, Debug)]
pub enum FieldJson<T> {
    Known(T),
    /// Network prefix with the original host bits.
    Translated(String),
    In(Vec<serde_json::Value>),
    Unknown,
    Absent,
    Original,
}

#[derive(Serialize)]
struct InWrap<'a> {
    #[serde(rename = "in")]
    values: &'a [serde_json::Value],
}

impl<T: Serialize> Serialize for FieldJson<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            FieldJson::Known(v) => KnownWrap { known: v }.serialize(s),
            FieldJson::Translated(prefix) => {
                #[derive(Serialize)]
                struct Mapping<'a> {
                    translated: &'a str,
                }
                Mapping { translated: prefix }.serialize(s)
            }
            FieldJson::In(v) => InWrap { values: v }.serialize(s),
            FieldJson::Unknown => s.serialize_str("unknown"),
            FieldJson::Absent => s.serialize_str("absent"),
            FieldJson::Original => s.serialize_str("original"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct HeaderJson {
    #[serde(rename = "source.mac")]
    pub source_mac: FieldJson<String>,
    #[serde(rename = "destination.mac")]
    pub destination_mac: FieldJson<String>,
    #[serde(rename = "network.vlan.id")]
    pub vlan_id: FieldJson<u16>,
    pub l2_priority: FieldJson<u8>,
    /// TPID
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "network.vlan.tpid")]
    pub vlan_tpid: Option<FieldJson<u16>>,
    /// Inner tag
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "network.inner.vlan.id")]
    pub inner_vlan_id: Option<FieldJson<u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_l2_priority: Option<FieldJson<u8>>,
    /// Inner TPID
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "network.inner.vlan.tpid")]
    pub inner_vlan_tpid: Option<FieldJson<u16>>,
    #[serde(rename = "source.ip")]
    pub source_ip: FieldJson<String>,
    #[serde(rename = "destination.ip")]
    pub destination_ip: FieldJson<String>,
    #[serde(rename = "network.iana_number")]
    pub iana_number: FieldJson<u8>,
    pub dscp: FieldJson<u8>,
    pub ecn: FieldJson<u8>,
    pub fragment: FieldJson<String>,
    #[serde(rename = "source.port")]
    pub source_port: FieldJson<u16>,
    #[serde(rename = "destination.port")]
    pub destination_port: FieldJson<u16>,
    pub tcp_flags: FieldJson<u8>,
    pub icmp_type: FieldJson<u8>,
    pub icmp_code: FieldJson<u8>,
    pub mpls_tc: FieldJson<u8>,
    pub encap: Vec<EncapJson>,
    /// Inner header
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inner: Option<Box<HeaderJson>>,
}

/// Encapsulation header
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EncapJson {
    pub kind: String,
    pub src: Option<FieldJson<String>>,
    pub dst: Option<FieldJson<String>>,
    pub vni: Option<FieldJson<u32>>,
    pub label: Option<FieldJson<u32>>,
    /// Segment
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<FieldJson<u32>>,
}

/// The JSON text of a value: compact on one line, or indented.
pub fn to_text<T: Serialize>(v: &T, pretty: bool) -> String {
    let r = if pretty {
        serde_json::to_string_pretty(v)
    } else {
        serde_json::to_string(v)
    };
    match r {
        Ok(s) => s,
        Err(e) => unreachable!("the view types serialize to JSON without error: {e}"),
    }
}

// ------------------------------------------------------------ hand-written forms

#[derive(Deserialize)]
#[serde(untagged)]
enum WordOr<K> {
    Known { known: K },
    Word(String),
}

impl<'de> Deserialize<'de> for AttrJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match WordOr::<u8>::deserialize(d)? {
            WordOr::Known { known } => Ok(AttrJson::Known(known)),
            WordOr::Word(w) => match w.as_str() {
                "unset" => Ok(AttrJson::Unset),
                "unknown" => Ok(AttrJson::Unknown),
                _ => Err(D::Error::custom(format!("{w:?} is not unset or unknown"))),
            },
        }
    }
}

impl JsonSchema for AttrJson {
    fn schema_name() -> Cow<'static, str> {
        "AttrJson".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Context attribute",
            "oneOf": [
                {
                    "type": "object",
                    "properties": {"known": {"type": "integer", "minimum": 0, "maximum": 255}},
                    "required": ["known"],
                    "additionalProperties": false
                },
                {"enum": ["unset", "unknown"]}
            ]
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ValueOr {
    Value { value: FieldJson<u8> },
    Word(String),
}

impl<'de> Deserialize<'de> for UniformJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match ValueOr::deserialize(d)? {
            ValueOr::Value { value } => Ok(UniformJson::Value(value)),
            ValueOr::Word(w) => match w.as_str() {
                "varies" => Ok(UniformJson::Varies),
                "none" => Ok(UniformJson::None),
                _ => Err(D::Error::custom(format!("{w:?} is not varies or none"))),
            },
        }
    }
}

impl JsonSchema for UniformJson {
    fn schema_name() -> Cow<'static, str> {
        "UniformJson".into()
    }
    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let value = generator.subschema_for::<FieldJson<u8>>();
        json_schema!({
            "description": "QoS field",
            "oneOf": [
                {
                    "type": "object",
                    "properties": {"value": value},
                    "required": ["value"],
                    "additionalProperties": false
                },
                {"enum": ["varies", "none"]}
            ]
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FieldRepr<T> {
    Known {
        known: T,
    },
    Translated {
        translated: String,
    },
    In {
        #[serde(rename = "in")]
        values: Vec<serde_json::Value>,
    },
    Word(String),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for FieldJson<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match FieldRepr::<T>::deserialize(d)? {
            FieldRepr::Known { known } => Ok(FieldJson::Known(known)),
            FieldRepr::Translated { translated } => Ok(FieldJson::Translated(translated)),
            FieldRepr::In { values } => Ok(FieldJson::In(values)),
            FieldRepr::Word(w) => match w.as_str() {
                "unknown" => Ok(FieldJson::Unknown),
                "absent" => Ok(FieldJson::Absent),
                "original" => Ok(FieldJson::Original),
                _ => Err(D::Error::custom(format!(
                    "{w:?} is not unknown, absent or original"
                ))),
            },
        }
    }
}

impl<T: JsonSchema> JsonSchema for FieldJson<T> {
    fn schema_name() -> Cow<'static, str> {
        format!("Field_{}", T::schema_name()).into()
    }
    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let known = generator.subschema_for::<T>();
        let mut choices = serde_json::json!([
                {
                    "type": "object",
                    "properties": {"known": known},
                    "required": ["known"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {"in": {"type": "array"}},
                    "required": ["in"],
                    "additionalProperties": false
                },
                {"enum": ["unknown", "absent", "original"]}
        ]);
        if T::schema_name() == String::schema_name() {
            choices.as_array_mut().unwrap().push(serde_json::json!({
                "type":"object","properties":{"translated":{"type":"string"}},
                "required":["translated"],"additionalProperties":false
            }));
        }
        json_schema!({"description": "Header field value", "oneOf": choices})
    }
}

// ------------------------------------------------------------ brief forms

/// Brief path answer
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PathBriefOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub form: crate::args::Form,
    pub query: QueryEcho,
    /// Notes
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub answer: AnswerBriefJson,
}

/// Brief set answer
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SetBriefOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: crate::twin::TwinJson,
    pub form: crate::args::Form,
    pub query: SetEcho,
    pub answer: AnswerBriefJson,
}

/// Brief answer
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AnswerBriefJson {
    /// Distinct IPv4 interface policy checks. A configured result can differ
    /// from the action in the collected list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_validation: Vec<AclValidationJson>,
    pub mode: String,
    pub ingress: Vec<IngressBriefJson>,
    pub summary: Vec<PartJson>,
    /// Present on complete set listings when some exits share forwarding decisions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarding_groups: Vec<ForwardingGroupJson>,
    pub branches: Vec<BranchBriefJson>,
    pub replies: Vec<ReplyBriefJson>,
    /// Cut branch list
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches_cut: Option<BranchesCutJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches_overflow: Option<bool>,
}

/// Brief ingress
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct IngressBriefJson {
    pub found: bool,
    pub device: Option<String>,
    pub interface: Option<String>,
    pub function: Option<String>,
    pub resolved_by: Option<String>,
    pub reason: Option<ReasonJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
}

/// Brief branch
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BranchBriefJson {
    pub index: usize,
    pub verdict: VerdictJson,
    pub delay: DelayJson,
    pub step_count: usize,
    pub steps: Vec<StepLineJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_trip: Option<DelayJson>,
}

/// Brief trace step
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StepLineJson {
    pub index: usize,
    pub function: String,
    pub device: Option<String>,
    /// Verdict kind
    pub outcome: String,
    pub reason: ReasonJson,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
}

/// Brief reply
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReplyBriefJson {
    pub forward_branch: usize,
    pub ran: bool,
    pub not_run_reason: Option<String>,
    pub answer: Option<Box<AnswerBriefJson>>,
}

impl AnswerBriefJson {
    /// The brief form of a full answer. With `Form::Summary`, a branch has
    /// no step lines; with `Form::Steps`, it has one for each step.
    pub fn from_answer(a: &AnswerJson, form: crate::args::Form) -> Self {
        let lines = form == crate::args::Form::Steps;
        AnswerBriefJson {
            acl_validation: a.acl_validation.clone(),
            mode: a.mode.clone(),
            ingress: a
                .ingress
                .iter()
                .map(|i| IngressBriefJson {
                    found: i.found,
                    assumption: i.assumption.clone(),
                    device: i.device.clone(),
                    interface: i.interface.clone(),
                    function: i.function.clone(),
                    resolved_by: i.resolved_by.clone(),
                    reason: i.reason.clone(),
                })
                .collect(),
            summary: a.summary.clone(),
            forwarding_groups: a.forwarding_groups.clone(),
            branches: a
                .branches
                .iter()
                .map(|b| BranchBriefJson {
                    index: b.index,
                    verdict: b.verdict.clone(),
                    delay: b.delay.clone(),
                    round_trip: b.round_trip.clone(),
                    step_count: b.steps.len(),
                    steps: if lines {
                        b.steps
                            .iter()
                            .map(|s| StepLineJson {
                                index: s.index,
                                function: s.function.clone(),
                                device: s.device.clone(),
                                outcome: s.outcome.kind.clone(),
                                reason: s.reason.clone(),
                                assumption: s.assumption.clone(),
                            })
                            .collect()
                    } else {
                        Vec::new()
                    },
                })
                .collect(),
            replies: a
                .replies
                .iter()
                .map(|r| ReplyBriefJson {
                    forward_branch: r.forward_branch,
                    ran: r.ran,
                    not_run_reason: r.not_run_reason.clone(),
                    answer: r
                        .answer
                        .as_ref()
                        .map(|x| Box::new(AnswerBriefJson::from_answer(x, form))),
                })
                .collect(),
            branches_cut: a.branches_cut,
            branches_overflow: a.branches_overflow,
        }
    }
}

impl PathBriefOut {
    /// The brief form of a full path answer.
    pub fn from_full(o: &PathAnswerOut, form: crate::args::Form) -> Self {
        PathBriefOut {
            rsim_json: o.rsim_json,
            kind: "path_brief".into(),
            topology: o.topology.clone(),
            twin: o.twin.clone(),
            form,
            query: o.query.clone(),
            notes: o.notes.clone(),
            answer: AnswerBriefJson::from_answer(&o.answer, form),
        }
    }
}

impl SetBriefOut {
    /// The brief form of a full set answer.
    pub fn from_full(o: &SetAnswerOut, form: crate::args::Form) -> Self {
        SetBriefOut {
            rsim_json: o.rsim_json,
            kind: "set_brief".into(),
            topology: o.topology.clone(),
            twin: o.twin.clone(),
            form,
            query: o.query.clone(),
            answer: AnswerBriefJson::from_answer(&o.answer, form),
        }
    }
}

/// A complete path or set result. Only the compact representation carries
/// the trace separately from the other branch fields.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum FullResult {
    Path(Box<PathAnswerOut>),
    Set(Box<SetAnswerOut>),
}

impl FullResult {
    pub fn answer(&self) -> &AnswerJson {
        match self {
            Self::Path(p) => &p.answer,
            Self::Set(s) => &s.answer,
        }
    }
}

/// A compact result preserves every listed branch and the full cutoffs.
/// Its branch steps are stored in the trace dictionary for this answer.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CompactTraceOut {
    pub rsim_json: u32,
    pub kind: String,
    pub result: FullResult,
    pub trace: TraceDictionary,
}

/// All indices are zero-based and local to this response.
#[derive(Default, Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TraceDictionary {
    #[schemars(with = "Vec<PacketSetJson>")]
    pub packets: Vec<Arc<PacketSetJson>>,
    pub sources: Vec<SpanJson>,
    pub steps: Vec<CompactStepJson>,
    /// Step IDs for each forward branch in listing order, then recursively
    /// for each reply answer in reply order. An empty trace still has a row.
    pub branches: Vec<Vec<usize>>,
}

/// Input and output index packets. Each provenance entry indexes sources.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CompactStepJson {
    pub index: usize,
    pub function: String,
    pub kind: String,
    pub device: Option<String>,
    pub input: usize,
    pub output: usize,
    pub outcome: OutcomeJson,
    pub reason: ReasonJson,
    pub provenance: Vec<usize>,
    pub delay: DelayJson,
    pub alternative: Option<AlternativeJson>,
    pub flood_copy: Option<FloodCopyJson>,
    pub qos: QosJson,
    pub rate_condition: Option<RateConditionJson>,
    /// MTU condition
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<MtuConditionJson>,
    pub rib_guard: String,
    /// Assumption
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
}
