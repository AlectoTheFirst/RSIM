//! The OSPF sections of a router: for OSPFv2 and OSPFv3 the process, the
//! interfaces, the neighbours and one section for each LSA type of the
//! link-state database. Each section is optional: a device with no OSPF
//! refuses the command, and the section is absent.
//!
//! Publish instance headers and expiry. Suppress clock movement that
//! preserves every pairwise age comparison in one scoped LSA key.
//! The OSPFv2 commands are the commands of the HST collector. The OSPFv3
//! commands follow the command names of each vendor. No command is
//! confirmed on a device.

pub(crate) mod peers;

use std::collections::BTreeMap;

use rsim_store::{Class, Format, Hash, Keys};
use serde_json::Value;

use crate::bgp::Part;
use crate::{RawSection, SectionSpec};

/// The search path that each FRR command sets.
const PATH: &str = "PATH=/usr/sbin:/sbin:/usr/bin:/bin";

/// The OSPFv2 sections, in the order of the fetch: the process, the
/// interfaces, the neighbours, and the router, network, summary,
/// ASBR-summary, external and NSSA external LSAs.
pub const V2: [&str; 9] = [
    "ospf",
    "ospf_interfaces",
    "ospf_neighbors",
    "ospf_lsdb_router",
    "ospf_lsdb_network",
    "ospf_lsdb_summary",
    "ospf_lsdb_asbr_summary",
    "ospf_lsdb_external",
    "ospf_lsdb_nssa_external",
];

/// The OSPFv3 sections, in the order of the fetch: the process, the
/// interfaces, the neighbours, and the router, network, inter-area-prefix,
/// inter-area-router, AS-external, NSSA, link and intra-area-prefix LSAs.
pub const V3: [&str; 11] = [
    "ospfv3",
    "ospfv3_interfaces",
    "ospfv3_neighbors",
    "ospfv3_lsdb_router",
    "ospfv3_lsdb_network",
    "ospfv3_lsdb_inter_area_prefix",
    "ospfv3_lsdb_inter_area_router",
    "ospfv3_lsdb_external",
    "ospfv3_lsdb_nssa",
    "ospfv3_lsdb_link",
    "ospfv3_lsdb_intra_area_prefix",
];

/// True for the name of an OSPF section.
pub fn is_ospf(name: &str) -> bool {
    V2.contains(&name) || V3.contains(&name)
}

/// The volatile line starts and word shapes of the Cisco text sections.
/// IOS XR prints the time of the command before each answer.
macro_rules! cisco {
    ($($p:expr),* $(,)?) => {
        &["Mon ", "Tue ", "Wed ", "Thu ", "Fri ", "Sat ", "Sun ", $($p),*]
    };
}

/// The change hash below also includes the effective ages.
const CISCO_LSDB: &[&str] = cisco!["LS age:"];
/// The SPF runs, the counts, the checksum sums and the elapsed times of
/// the process. An elapsed time is `00:00:22`, `1d02h`, `1w6d`, `1y2w` or
/// `5h12m`.
const CISCO_PROCESS: &[&str] = cisco![
    "SPF algorithm",
    "Number of ",
    "Checksum Sum",
    "Last SPF",
    "Flood list length",
    "~#:#:#",
    "~#:#:#.#",
    "~#d#h",
    "~#w#d",
    "~#y#w",
    "~#h#m",
];
/// The timers and the counts of the interfaces.
const CISCO_INTERFACES: &[&str] = cisco![
    "Hello due in",
    "Index ",
    "Last flood scan",
    "LS Ack List",
    "Next ",
    "Neighbor Count",
    "Adjacent neighbor count",
    "~#:#:#",
    "~#:#:#.#",
];
/// The dead times and the up times of the neighbours.
const CISCO_NEIGHBORS: &[&str] = cisco!["~#:#:#", "~#d#h", "~#w#d", "~#y#w", "~#h#m", "~#ms"];

const NXOS_LSDB: &[&str] = &[
    "/*/*/*/*/*/*/*/*/*/age",
    "/*/*/*/*/*/*/*/*/*/lsa_age",
    "/*/*/*/*/*/*/age",
    "/*/*/*/*/*/*/lsa_age",
];
/// The times and the counters of the NX-OS process, interface and
/// neighbour rows, and of the area rows of the process.
const NXOS_STATE: &[&str] = &[
    "/*/*/*/*time*",
    "/*/*/*/*spf*",
    "/*/*/*/*cnt*",
    "/*/*/*/*count*",
    "/*/*/*/*cksum*",
    "/*/*/*/*/*/*/*time*",
    "/*/*/*/*/*/*/*spf*",
    "/*/*/*/*/*/*/*cnt*",
    "/*/*/*/*/*/*/*count*",
    "/*/*/*/*/*/*/*cksum*",
    "/*/*/*/*/*/*/*due*",
    "/*/*/*/*/*/*/*dead*",
    "/*/*/*/*/*/*/*expir*",
    "/*/*/*/*/*/*/uptime",
];

/// The FRR OSPFv2 patterns below the answer of each VRF, and below the VRF
/// name in the answer of a named VRF.
macro_rules! frr_v2 {
    ($($p:literal),* $(,)?) => {
        &[$(concat!("/*/answer/", $p)),*, $(concat!("/*/answer/*/", $p)),*]
    };
}

const FRR_V2_LSDB: &[&str] = frr_v2!["*/areas/*/*/lsaAge", "asExternalLinkStates/*/lsaAge"];
/// The timers and the counters of the FRR OSPFv2 process, interfaces and
/// neighbours of each VRF.
const FRR_V2_STATE: &[&str] = frr_v2![
    "*Msecs",
    "*Msec",
    "spf*",
    "lsa*",
    "*Count*",
    "areas/*/spf*",
    "areas/*/lsa*",
    "areas/*/*Count*",
    "areas/*/*Number*",
    "interfaces/*/timer*",
    "interfaces/*/*Msecs",
    "interfaces/*/*Count*",
    "neighbors/*/*/*Msecs",
    "neighbors/*/*/*Timer*",
    "neighbors/*/*/*Count*",
    "neighbors/*/*/upTime*",
];
// A default-only answer keeps its original form. Combined answers
// contain one entry per command. Some versions add a VRF object inside it.
macro_rules! frr_v3 {
    ($($p:literal),* $(,)?) => {
        &[$($p),*, $(concat!("/*/answer", $p)),*, $(concat!("/*/answer/*", $p)),*]
    };
}
const FRR_V3_LSDB: &[&str] = frr_v3!["/*/*/lsa/*/age", "/*/*/lsa/*/duration"];
/// The timers and the counters of the FRR OSPFv3 process, interfaces and
/// neighbours.
const FRR_V3_STATE: &[&str] = frr_v3![
    "/running",
    "/*Msecs",
    "/spf*",
    "/numberOf*",
    "/AuthTrailer*",
    "/areas/*/spf*",
    "/areas/*/numberOf*",
    "/areas/*/lsaStatistics",
    "/*/pendingLsa*",
    "/*/*SendThread",
    "/*/numberOf*",
    "/neighbors/*/deadTime",
    "/neighbors/*/duration",
];

fn spec(
    name: &'static str,
    command: String,
    format: Format,
    volatile: &'static [&'static str],
) -> SectionSpec {
    SectionSpec {
        name,
        command,
        class: Class::Observation,
        format,
        volatile,
        extracts: &[],
        keep: &[],
        optional: true,
    }
}

fn is_lsdb(name: &str) -> bool {
    name.contains("_lsdb_")
}

/// A section has one LSA type and version, but it can contain many
/// databases. A clock in a different process, VRF or area has no bearing
/// on which instance wins. Accept both dotted and numeric LS IDs.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct AgeKey {
    vrf: String,
    process: String,
    area: Option<u32>,
    router: Option<u32>,
    id: Option<u32>,
}

fn identifier(value: &str) -> Option<u32> {
    let word = value.split_whitespace().next()?;
    word.parse::<std::net::Ipv4Addr>()
        .ok()
        .map(u32::from)
        .or_else(|| word.parse().ok())
}

#[derive(Default)]
struct Ages {
    rows: Vec<(AgeKey, Option<u32>)>,
    // Only the cross-device pass needs to correlate external bodies.
    copies: Option<Vec<peers::Instance>>,
}

impl Ages {
    fn json(&mut self, value: &Value, scope: &AgeKey, areas: bool) {
        match value {
            Value::Object(map) => {
                let first = |keys: &[&str]| {
                    keys.iter().find_map(|k| match map.get(*k) {
                        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                        Some(Value::Number(n)) => Some(n.to_string()),
                        Some(Value::Bool(b)) => Some(b.to_string()),
                        _ => None,
                    })
                };
                let mut key = scope.clone();
                if let Some(vrf) = first(&["cname", "vrf_name_out", "vrf"]) {
                    key.vrf = vrf;
                }
                if let Some(process) = first(&["ptag", "process_tag", "instance"]) {
                    key.process = process;
                }
                if let Some(area) = first(&["aid", "area", "area_id", "areaId"]) {
                    key.area = identifier(&area);
                }
                if let Some(adv) = first(&[
                    "advrouter",
                    "adv_router",
                    "adv_rtr",
                    "advrtr",
                    "advertisedRouter",
                    "advertisingRouter",
                ]) {
                    key.router = identifier(&adv);
                    key.id = first(&["lsid", "id", "link_id", "ls_id", "lsId", "linkStateId"])
                        .as_deref()
                        .and_then(identifier);
                    let age = first(&["lsaAge", "age", "lsa_age"]).and_then(|v| v.parse().ok());
                    if let Some(copies) = &mut self.copies {
                        copies.push(peers::Instance::json(&first));
                    }
                    self.rows.push((key, age));
                    return;
                }
                for (name, v) in map {
                    if areas {
                        let area = AgeKey {
                            area: identifier(name),
                            ..key.clone()
                        };
                        self.json(v, &area, false);
                    } else if v.get("answer").is_some() {
                        let vrf = AgeKey {
                            vrf: name.clone(),
                            ..key.clone()
                        };
                        self.json(v, &vrf, false);
                    } else {
                        self.json(v, &key, name == "areas");
                    }
                }
            }
            Value::Array(values) => {
                for v in values {
                    self.json(v, scope, false);
                }
            }
            _ => {}
        }
    }

    fn text(&mut self, bytes: &[u8]) {
        let mut scope = AgeKey::default();
        let mut reporter = None;
        for line in String::from_utf8_lossy(bytes).lines().map(str::trim) {
            if let Some(vrf) = line.strip_prefix("OSPF VRF: ") {
                scope = AgeKey {
                    vrf: vrf.to_owned(),
                    ..AgeKey::default()
                };
            } else if let Some((_, rest)) = line.split_once("(Process ID ") {
                reporter = line
                    .split_once("Router with ID (")
                    .and_then(|(_, tail)| tail.split_once(')'))
                    .and_then(|(id, _)| identifier(id));
                // A named IOS process header includes the VRF here.
                scope.process = rest.split(')').next().unwrap_or_default().to_owned();
                scope.area = None;
            } else if line.contains("Link States") {
                scope.area = line
                    .split_once("(Area ")
                    .and_then(|(_, s)| identifier(s.trim_end_matches(')')));
            } else if let Some(value) = line.strip_prefix("LS age:") {
                let age = value
                    .split(|c: char| !c.is_ascii_digit())
                    .find(|s| !s.is_empty())
                    .and_then(|s| s.parse().ok());
                if let Some(copies) = &mut self.copies {
                    copies.push(peers::Instance::text(reporter));
                }
                self.rows.push((scope.clone(), age));
            } else if let Some((key, _)) = self.rows.last_mut() {
                if let Some(copy) = self.copies.as_mut().and_then(|v| v.last_mut()) {
                    copy.field(line);
                }
                if let Some(value) = line.strip_prefix("Link State ID:") {
                    key.id = identifier(value);
                }
                if let Some(value) = line.strip_prefix("Advertising Router:") {
                    key.router = identifier(value);
                }
            }
        }
    }

    fn hash(&self, keys: &Keys, body: Hash) -> Hash {
        // RFC 2328 section 13.1 and Appendix B. For each live instance
        // count the rows it beats and the rows that beat it by age alone.
        // Each set is a prefix or suffix in age order. The two counts per
        // row preserve the pairwise comparisons without ordering ties.
        const MAX_AGE: u32 = 3600;
        const MAX_AGE_DIFF: u32 = 900;
        let mut live = BTreeMap::<_, Vec<u32>>::new();
        for (key, age) in &self.rows {
            if let Some(a) = *age
                && a < MAX_AGE
            {
                live.entry(key).or_default().push(a);
            }
        }
        for ages in live.values_mut() {
            ages.sort_unstable();
        }
        let mut identity = format!("ospf:instances-v2:{body}").into_bytes();
        for (key, age) in &self.rows {
            match *age {
                None => identity.push(0),
                Some(MAX_AGE..) => identity.push(1),
                Some(a) => {
                    let ages = &live[key];
                    let younger = ages.partition_point(|v| v + MAX_AGE_DIFF < a);
                    let older = ages.len() - ages.partition_point(|v| *v <= a + MAX_AGE_DIFF);
                    identity.push(2);
                    identity.extend_from_slice(&(younger as u64).to_le_bytes());
                    identity.extend_from_slice(&(older as u64).to_le_bytes());
                }
            }
        }
        keys.hash(&identity)
    }
}

pub(crate) fn instance_hash(
    keys: &Keys,
    spec: &SectionSpec,
    bytes: &[u8],
    body: Hash,
) -> Result<Hash, String> {
    if !is_lsdb(spec.name) || !is_ospf(spec.name) {
        return Ok(body);
    }
    let mut ages = Ages::default();
    match spec.format {
        Format::Json => ages.json(
            &serde_json::from_slice(bytes).map_err(|e| e.to_string())?,
            &AgeKey::default(),
            false,
        ),
        Format::Text => ages.text(bytes),
    }
    Ok(ages.hash(keys, body))
}

/// The OSPF sections of an NX-OS switch: JSON for all VRFs.
pub fn nxos() -> Vec<SectionSpec> {
    let v2 = [
        "",
        "interface ",
        "neighbors ",
        "database router detail ",
        "database network detail ",
        "database summary detail ",
        "database asbr-summary detail ",
        "database external detail ",
        "database nssa-external detail ",
    ];
    let v3 = [
        "",
        "interface ",
        "neighbors ",
        "database router detail ",
        "database network detail ",
        "database inter-area-prefix detail ",
        "database inter-area-router detail ",
        "database external detail ",
        "database nssa detail ",
        "database link detail ",
        "database intra-area-prefix detail ",
    ];
    let both = V2
        .iter()
        .zip(v2)
        .map(|(n, c)| (*n, format!("show ip ospf {c}vrf all | json")))
        .chain(
            V3.iter()
                .zip(v3)
                .map(|(n, c)| (*n, format!("show ospfv3 {c}vrf all | json"))),
        );
    both.map(|(n, c)| {
        let volatile = if is_lsdb(n) { NXOS_LSDB } else { NXOS_STATE };
        spec(n, c, Format::Json, volatile)
    })
    .collect()
}

fn cisco_specs(v2: [&str; 9], v3: [&str; 11]) -> Vec<SectionSpec> {
    V2.iter()
        .zip(v2)
        .chain(V3.iter().zip(v3))
        .map(|(n, c)| {
            let volatile = if is_lsdb(n) {
                CISCO_LSDB
            } else if n.ends_with("_interfaces") {
                CISCO_INTERFACES
            } else if n.ends_with("_neighbors") {
                CISCO_NEIGHBORS
            } else {
                CISCO_PROCESS
            };
            spec(n, c.to_string(), Format::Text, volatile)
        })
        .collect()
}

/// The OSPF sections of an IOS XE device: each process of each VRF.
pub fn iosxe() -> Vec<SectionSpec> {
    cisco_specs(
        [
            "show ip ospf",
            "show ip ospf interface",
            "show ip ospf neighbor",
            "show ip ospf database router",
            "show ip ospf database network",
            "show ip ospf database summary",
            "show ip ospf database asbr-summary",
            "show ip ospf database external",
            "show ip ospf database nssa-external",
        ],
        [
            "show ipv6 ospf",
            "show ipv6 ospf interface",
            "show ipv6 ospf neighbor",
            "show ipv6 ospf database router",
            "show ipv6 ospf database network",
            "show ipv6 ospf database inter-area prefix",
            "show ipv6 ospf database inter-area router",
            "show ipv6 ospf database external",
            "show ipv6 ospf database nssa-external",
            "show ipv6 ospf database link",
            "show ipv6 ospf database prefix",
        ],
    )
}

/// The default IOS XR commands. Cisco NCS 5500 OSPF and OSPFv3
/// command references, show ospf database and show ospfv3 database.
/// The typed database commands already give the detail. Named scopes
/// insert the VRF immediately after the protocol.
pub fn iosxr() -> Vec<SectionSpec> {
    cisco_specs(
        [
            "show ospf",
            "show ospf interface",
            "show ospf neighbor",
            "show ospf database router",
            "show ospf database network",
            "show ospf database summary",
            "show ospf database asbr-summary",
            "show ospf database external",
            "show ospf database nssa-external",
        ],
        [
            "show ospfv3",
            "show ospfv3 interface",
            "show ospfv3 neighbor",
            "show ospfv3 database router",
            "show ospfv3 database network",
            "show ospfv3 database inter-area prefix",
            "show ospfv3 database inter-area router",
            "show ospfv3 database external",
            "show ospfv3 database nssa-external",
            "show ospfv3 database link",
            "show ospfv3 database prefix",
        ],
    )
}

/// The `show ip ospf` words of each OSPFv2 section of FRR.
const FRR_V2_WORDS: [&str; 9] = [
    "",
    "interface",
    "neighbor",
    "database router",
    "database network",
    "database summary",
    "database asbr-summary",
    "database external",
    "database nssa-external",
];

/// The `show ipv6 ospf6` words of each OSPFv3 section of FRR.
const FRR_V3_WORDS: [&str; 11] = [
    "",
    "interface",
    "neighbor",
    "database router detail",
    "database network detail",
    "database inter-prefix detail",
    "database inter-router detail",
    "database as-external detail",
    "database type-7 detail",
    "database link detail",
    "database intra-prefix detail",
];

/// The FRR command of an OSPFv2 section in a VRF. The VRF comes after
/// `ospf`, as the grammar of FRR has it.
pub fn frr_v2_command(name: &str, vrf: &str) -> Option<String> {
    let i = V2.iter().position(|n| *n == name)?;
    let scope = if vrf == crate::bgp::DEFAULT_VRF {
        String::new()
    } else {
        format!("vrf {vrf} ")
    };
    let words = FRR_V2_WORDS[i];
    let sep = if words.is_empty() { "" } else { " " };
    Some(format!(
        r#"{PATH} vtysh -c "show ip ospf {scope}{words}{sep}json""#
    ))
}

/// FRR 9.1, ospf6d, Showing OSPF6 Information. The VRF precedes
/// the process, interface, neighbour or database selector.
fn frr_v3_command(name: &str, vrf: &str) -> Option<String> {
    let words = FRR_V3_WORDS[V3.iter().position(|n| *n == name)?];
    let scope = if vrf == crate::bgp::DEFAULT_VRF {
        String::new()
    } else {
        format!("vrf {vrf} ")
    };
    let sep = if words.is_empty() { "" } else { " " };
    Some(format!(
        r#"{PATH} vtysh -c "show ipv6 ospf6 {scope}{words}{sep}json""#
    ))
}

/// The OSPF sections of a VyOS router, expanded per configured VRF.
pub fn vyos() -> Vec<SectionSpec> {
    let v2 = V2.iter().zip(FRR_V2_WORDS).map(|(n, w)| {
        let sep = if w.is_empty() { "" } else { " " };
        let volatile = if is_lsdb(n) {
            FRR_V2_LSDB
        } else {
            FRR_V2_STATE
        };
        spec(
            n,
            format!(r#"{PATH} vtysh -c "show ip ospf [vrf <vrf>] {w}{sep}json""#),
            Format::Json,
            volatile,
        )
    });
    let v3 = V3.iter().zip(FRR_V3_WORDS).map(|(n, w)| {
        let sep = if w.is_empty() { "" } else { " " };
        let volatile = if is_lsdb(n) {
            FRR_V3_LSDB
        } else {
            FRR_V3_STATE
        };
        spec(
            n,
            format!(r#"{PATH} vtysh -c "show ipv6 ospf6 {w}{sep}json""#),
            Format::Json,
            volatile,
        )
    });
    v2.chain(v3).collect()
}

/// Compatibility view for callers that ask only whether OSPFv3 is
/// active in the main table.
pub fn vyos_plan(config: &[u8]) -> Result<(Vec<String>, bool), String> {
    let (v2, v3) = vyos_vrfs(config)?;
    Ok((v2, v3.iter().any(|vrf| vrf == crate::bgp::DEFAULT_VRF)))
}

/// Keep both versions independent. A named IPv6-only instance must
/// neither require a default one nor trigger reads of an IPv4 process.
pub(crate) fn vyos_vrfs(config: &[u8]) -> Result<(Vec<String>, Vec<String>), String> {
    let v: Value =
        serde_json::from_slice(config).map_err(|e| format!("the config is not JSON: {e}"))?;
    let scopes = |protocol: &str| {
        let path = format!("/protocols/{protocol}");
        let mut vrfs = Vec::new();
        if v.pointer(&path).is_some() {
            vrfs.push(crate::bgp::DEFAULT_VRF.to_string());
        }
        if let Some(Value::Object(names)) = v.pointer("/vrf/name") {
            let mut named = Vec::new();
            for (name, node) in names {
                if node.pointer(&path).is_none() {
                    continue;
                }
                if name.is_empty()
                    || !name.bytes().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':')
                    })
                {
                    return Err(format!("invalid {protocol} VRF name"));
                }
                named.push(name.clone());
            }
            named.sort();
            vrfs.extend(named);
        }
        Ok(vrfs)
    };
    Ok((scopes("ospf")?, scopes("ospfv3")?))
}

/// A command for each configured VRF of the section's OSPF version.
pub(crate) fn vyos_parts(name: &str, vrfs: &[String]) -> Vec<Part> {
    vrfs.iter()
        .filter_map(|v| {
            Some(Part {
                head: v.clone(),
                command: frr_v2_command(name, v).or_else(|| frr_v3_command(name, v))?,
            })
        })
        .collect()
}

/// The answers of the VRFs as one JSON object by VRF. Each VRF is
/// `{"answer": <answer>}`, with an answer that is not JSON as a string, or
/// `{"failed": <error>}`.
pub(crate) fn combine_vrfs(parts: &[Part], answers: &[RawSection]) -> Vec<u8> {
    let mut top = serde_json::Map::new();
    for (p, a) in parts.iter().zip(answers) {
        let v = match &a.result {
            Ok(bytes) => {
                let answer = serde_json::from_slice::<Value>(bytes)
                    .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(bytes).into_owned()));
                serde_json::json!({ "answer": answer })
            }
            Err(e) => serde_json::json!({ "failed": e.to_string() }),
        };
        top.insert(p.head.clone(), v);
    }
    Value::Object(top).to_string().into_bytes()
}

#[cfg(test)]
#[path = "../tests/support/ospf_catalog.rs"]
mod ospf_catalog;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vrfs_of_a_vyos_config_and_the_commands_of_a_vrf() {
        let config = br#"{"protocols":{"ospf":{"area":{"0":{}}},"ospfv3":{}},
            "vrf":{"name":{"RED":{"protocols":{"ospf":{}}},"BLUE":{"table":"100"}}}}"#;
        assert_eq!(
            vyos_plan(config).unwrap(),
            (vec!["default".to_string(), "RED".to_string()], true)
        );
        assert_eq!(
            frr_v2_command("ospf_lsdb_router", "RED").unwrap(),
            r#"PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh -c "show ip ospf vrf RED database router json""#
        );
        assert_eq!(
            frr_v2_command("ospf", "default").unwrap(),
            r#"PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh -c "show ip ospf json""#
        );
    }

    #[test]
    fn each_vendor_has_each_section_once() {
        for (vendor, specs) in [
            ("nxos", nxos()),
            ("iosxe", iosxe()),
            ("iosxr", iosxr()),
            ("vyos", vyos()),
        ] {
            ospf_catalog::check(vendor, specs.iter().map(|s| (s.name, s.command.as_str())));
            let names: Vec<&str> = specs.iter().map(|s| s.name).collect();
            assert_eq!(
                names,
                V2.iter().chain(V3.iter()).copied().collect::<Vec<_>>()
            );
            assert!(specs.iter().all(|s| s.optional));
        }
    }
}
