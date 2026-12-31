//! Optional transport observations. The device manifest supplies the
//! device, collection time, command and status of the section.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Rows from a successful UniFi controller response. A failed request can
/// still carry a populated data array. Older snapshots may contain such
/// replies even if their manifest marked the section fresh.
pub fn unifi_rows(reply: &Value) -> Option<&[Value]> {
    if reply.get("error").is_some()
        || reply
            .get("meta")
            .is_some_and(|meta| meta.get("rc").and_then(Value::as_str) != Some("ok"))
    {
        return None;
    }
    reply
        .get("data")
        .unwrap_or(reply)
        .as_array()
        .map(Vec::as_slice)
}

pub const WIREGUARD: &str = "wireguard";
pub const WIREGUARD_STATS: &str = "wireguard_stats";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardSnapshot {
    pub interfaces: BTreeMap<String, Interface>,
    pub unavailable: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    pub vrf: String,
    pub listen_port: Option<u16>,
    /// Indexed by the public key in the operational peer list.
    pub peers: BTreeMap<String, Peer>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub endpoint: Option<SocketAddr>,
    /// An explicit absence or conflicting endpoints and their one-based rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_rows: Vec<(u32, Option<SocketAddr>)>,
    pub allowed_ips: Option<Vec<String>>,
    /// Distinct conflicting lists with their one-based rows in the allowed-ips output.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_rows: Vec<(u32, Vec<String>)>,
    pub keepalive_seconds: Option<u16>,
    pub sessions: Vec<UdpSession>,
    pub coverage: Coverage,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Complete,
    Partial,
    #[default]
    Unavailable,
}

/// Conntrack tuples in wire order. The reply destination is the source
/// after source NAT for a locally initiated flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpSession {
    pub original: [SocketAddr; 2],
    pub reply: [SocketAddr; 2],
    pub seen_reply: bool,
}
