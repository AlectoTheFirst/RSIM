//! The BGP sections of a router: the sections
//! that combine the answers of several commands, and the neighbours whose
//! tables a fetch reads.
//!
//! With [`CaptureBgp::Sessions`], a source reads the summary of each BGP
//! session: the state and the prefix counts. With [`CaptureBgp::All`], it
//! also reads the neighbour detail and the 3 tables of each neighbour of the
//! session answers of the same cycle, in the unicast family of the
//! neighbour address: `ipv4 unicast` for an IPv4 address and `ipv6 unicast`
//! for an IPv6 address. A listen range is never a neighbour of a command; a
//! dynamic peer that a session answer lists is.

pub(crate) mod stream;

use std::collections::BTreeSet;
use std::net::IpAddr;

use rsim_store::{Hash, Keys};
use serde_json::Value;

use crate::cli::CliRules;
pub use crate::device::CaptureBgp;
use crate::{BoxFuture, RawSection, SectionSpec, Timeouts, TransportError, fetch_sections};

/// The section of the summary of each session.
pub const SESSIONS: &str = "bgp_sessions";
/// The section of the summary of each session of IPv6 unicast, on IOS XE
/// and IOS XR.
pub const SESSIONS_IPV6: &str = "bgp_sessions_ipv6";
/// The section of the IPv4 summaries of named VRFs on IOS XE and IOS XR.
pub const VRF_SESSIONS: &str = "bgp_vrf_sessions";
/// The section of the IPv6 unicast summary of each VRF of the BGP process,
/// on IOS XE and IOS XR, in the form of the section of the IPv4 summaries.
pub const VRF_SESSIONS_IPV6: &str = "bgp_vrf_sessions_ipv6";
/// The section of the neighbour detail.
pub const NEIGHBORS: &str = "bgp_neighbors";
/// The section of the 3 tables of each neighbour.
pub const ROUTES: &str = "bgp_routes";

/// The 3 tables of a neighbour, by the names of the combined sections: the
/// received table before the inbound policy, the accepted table and the
/// advertised table.
pub const DIRECTIONS: [&str; 3] = ["received-routes", "routes", "advertised-routes"];

/// The VRF of the global table.
pub const DEFAULT_VRF: &str = "default";

/// The line before the answer of each VRF in a combined text section of the
/// VRFs: `VRF: <name>`, or `VRF: <name> failed` for a failed command.
pub const VRF_LINE: &str = "VRF: ";
/// The line before the answer of each table of a neighbour in a combined
/// text section: `NEIGHBOR: <vrf> <address> <direction>`, or the same line
/// with ` failed` for a failed command.
pub const NEIGHBOR_LINE: &str = "NEIGHBOR: ";
/// The word after the head of a part whose command failed.
pub const FAILED: &str = "failed";

/// Keep the current prefix population even when all other peer fields stay
/// equal. The ordinary text filter drops all numbers after the AS, including
/// the count in State/PfxRcd. Add just the last column of each peer row, in
/// the order of the VRFs and peers already covered by the section hash.
pub(crate) fn summary_hash(
    keys: &Keys,
    vendor: crate::Vendor,
    section: &str,
    bytes: &[u8],
    body: Hash,
) -> Hash {
    use crate::Vendor::{Iosxe, Iosxr, Vyos};
    if !matches!(
        section,
        SESSIONS | SESSIONS_IPV6 | VRF_SESSIONS | VRF_SESSIONS_IPV6
    ) || !matches!(vendor, Iosxe | Iosxr | Vyos)
    {
        return body;
    }
    // FRR keeps both counts in the JSON projection. Version the result
    // there too, so a response missing a count cannot reuse a legacy blob
    // whose count was present but discarded by the old projection.
    let mut identity = b"bgp-summary-v2".to_vec();
    identity.extend(body.0);
    if vendor != Vyos {
        let text = String::from_utf8_lossy(bytes);
        let mut lines = text.lines().peekable();
        while let Some(line) = lines.next() {
            let mut fields = line.split_whitespace();
            let Some(first) = fields.next() else { continue };
            if first.trim_start_matches('*').parse::<IpAddr>().is_err() {
                continue;
            }
            // A long IPv6 address can occupy its own line.
            if fields.clone().next().is_none()
                && let Some(rest) = lines.next_if(|next| next.starts_with(char::is_whitespace))
            {
                fields = rest.split_whitespace();
            }
            identity.push(0xff);
            // Skip the speaker/version, AS, five counters and up time.
            for word in fields.skip(8) {
                identity.extend(word.as_bytes());
                identity.push(0);
            }
        }
    }
    keys.hash(&identity)
}

/// A neighbour whose tables a fetch reads.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Peer {
    pub vrf: String,
    pub address: IpAddr,
}

/// One command of a combined section, with the head of its answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Part {
    pub head: String,
    pub command: String,
}

/// The parts of the tables of the neighbours: for each neighbour in order,
/// the 3 directions. `command` gives the command of a VRF, an address and
/// the index of a direction in [`DIRECTIONS`].
pub(crate) fn route_parts(
    peers: &BTreeSet<Peer>,
    command: impl Fn(&str, IpAddr, usize) -> String,
) -> Vec<Part> {
    peers
        .iter()
        .flat_map(|p| {
            DIRECTIONS.iter().enumerate().map(|(i, d)| Part {
                head: format!("{} {} {d}", p.vrf, p.address),
                command: command(&p.vrf, p.address, i),
            })
        })
        .collect()
}

/// Reads the commands of the parts, with the class, the format and the
/// volatile parts of `spec`.
pub(crate) async fn fetch_parts<'a, F>(
    spec: &SectionSpec,
    parts: &[Part],
    timeouts: Timeouts,
    serial: bool,
    read: F,
) -> Vec<RawSection>
where
    F: Fn(String) -> BoxFuture<'a, Result<Vec<u8>, TransportError>>,
{
    let specs = parts
        .iter()
        .map(|p| SectionSpec {
            command: p.command.clone(),
            ..spec.clone()
        })
        .collect();
    fetch_sections(specs, timeouts, serial, read).await
}

/// True for the error of a device that cannot be reached.
fn unreachable(e: &TransportError) -> bool {
    matches!(e, TransportError::Connect(_) | TransportError::Timeout)
}

/// The result of a combined section. `parts` is the list of parts, or the
/// error of the section that names them; `what` names that section in the
/// error. A device that cannot be reached gives the error of the
/// connection, so the section keeps its last blob: when the section of the
/// parts fails in this way, and when each part fails in this way. Another
/// failure of the section of the parts makes the section absent.
pub(crate) fn combined(
    parts: Result<&[Part], &TransportError>,
    what: &str,
    answers: &[RawSection],
    combine: impl FnOnce(&[Part], &[RawSection]) -> Vec<u8>,
) -> Result<Vec<u8>, TransportError> {
    match parts {
        Err(e) if unreachable(e) => Err(e.clone()),
        Err(e) => Err(TransportError::NotFound(format!("{what} failed: {e}"))),
        Ok(parts) => match answers.first().map(|a| &a.result) {
            Some(Err(e))
                if answers
                    .iter()
                    .all(|a| a.result.as_ref().is_err_and(unreachable)) =>
            {
                Err(e.clone())
            }
            _ => Ok(combine(parts, answers)),
        },
    }
}

/// The answers as one text: for each part, the line `<line><head>` and its
/// answer, or the line `<line><head> failed`.
#[cfg(test)]
pub(crate) fn combine_text(line: &str, parts: &[Part], answers: &[RawSection]) -> Vec<u8> {
    let mut out = Vec::new();
    for (part, a) in parts.iter().zip(answers) {
        match &a.result {
            Ok(bytes) => {
                out.extend_from_slice(format!("{line}{}\n", part.head).as_bytes());
                out.extend_from_slice(bytes);
                if !bytes.is_empty() && !bytes.ends_with(b"\n") {
                    out.push(b'\n');
                }
            }
            Err(_) => out.extend_from_slice(format!("{line}{} {FAILED}\n", part.head).as_bytes()),
        }
    }
    out
}

/// The tables of the neighbours as one JSON object: VRF, then address, then
/// direction. Each direction is `{"answer": <answer>}`, with an answer that
/// is not JSON as a string, or `{"failed": <error>}`.
#[cfg(test)]
pub(crate) fn combine_json(peers: &BTreeSet<Peer>, answers: &[RawSection]) -> Vec<u8> {
    #[cfg(all(test, feature = "vyos"))]
    fetch_tests::observe(answers);
    // Keep references in the same lexical key order as serde_json::Map.
    // Parse and release one answer at a time instead of retaining the
    // parsed trees of every peer alongside the raw and combined bytes.
    use std::collections::BTreeMap;
    let mut top = BTreeMap::new();
    let mut answers = answers.iter();
    for p in peers {
        let vrf = top.entry(p.vrf.as_str()).or_insert_with(BTreeMap::new);
        let tables = DIRECTIONS
            .into_iter()
            .zip(answers.by_ref())
            .collect::<BTreeMap<_, _>>();
        vrf.insert(p.address.to_string(), tables);
    }
    let mut out = Vec::new();
    object(&mut out, top, |out, vrf| {
        object(out, vrf, |out, tables| {
            object(out, tables, |out, section| {
                let (name, value) = match &section.result {
                    Ok(bytes) => (
                        "answer",
                        serde_json::from_slice::<Value>(bytes).unwrap_or_else(|_| {
                            Value::String(String::from_utf8_lossy(bytes).into_owned())
                        }),
                    ),
                    Err(e) => ("failed", Value::String(e.to_string())),
                };
                serde_json::to_writer(out, &BTreeMap::from([(name, value)]))
                    .expect("a Vec accepts JSON");
            });
        });
    });
    out
}

#[cfg(test)]
fn object<K: AsRef<str>, V>(
    out: &mut Vec<u8>,
    values: std::collections::BTreeMap<K, V>,
    write: impl Fn(&mut Vec<u8>, V),
) {
    out.push(b'{');
    for (i, (key, value)) in values.into_iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        serde_json::to_writer(&mut *out, key.as_ref()).expect("a Vec accepts JSON");
        out.push(b':');
        write(out, value);
    }
    out.push(b'}');
}

/// The commands of a section that come from the answers of the sections
/// before it: the parts or the error of the section that names them, the
/// name of that section for the error, and the line before each answer in
/// the combined text.
pub(crate) struct Plan {
    pub parts: Result<Vec<Part>, TransportError>,
    pub what: &'static str,
    pub line: &'static str,
}

/// Reads the text sections of a Cisco device. The sections named in
/// `derived` come last, in the order of `specs`; `plan` gives the commands
/// of each from the sections before it, after the rules. The rules apply
/// to each answer on its own, so that a rejection fails one part and the
/// banner is the head of all answers.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_text<'a, F>(
    specs: Vec<SectionSpec>,
    derived: &[&str],
    rules: &CliRules,
    banner_each: bool,
    timeouts: Timeouts,
    serial: bool,
    read: F,
    plan: impl Fn(&SectionSpec, &[RawSection]) -> Plan,
) -> Vec<RawSection>
where
    F: Fn(String) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> + Copy,
{
    let (fixed, later): (Vec<SectionSpec>, Vec<SectionSpec>) =
        specs.into_iter().partition(|s| !derived.contains(&s.name));
    let mut out = fetch_sections(fixed, timeouts, serial, read).await;
    rules.apply(&mut out, false);
    let mut banner = stream::Banner::new(banner_each && rules.strip_banner);
    for section in &out {
        if let Ok(bytes) = &section.result {
            banner.observe(bytes);
        }
    }
    let fixed = out.len();
    let mut starts = Vec::new();
    for spec in later {
        let p = plan(&spec, &out);
        let (result, offsets) =
            stream::text(&spec, p, rules, &mut banner, timeouts, serial, read).await;
        starts.push(offsets);
        out.push(RawSection { spec, result });
    }
    let len = banner.len();
    if len != 0 {
        for section in &mut out[..fixed] {
            if let Ok(bytes) = &mut section.result {
                bytes.drain(..len);
            }
        }
        for (section, offsets) in out[fixed..].iter_mut().zip(starts) {
            if let Ok(bytes) = &mut section.result {
                stream::strip(bytes, offsets, len);
            }
        }
    }
    out
}

/// The text of a section of `sections` after the rules. A section that is
/// not there gives [`TransportError::NotFound`].
pub(crate) fn text_of(sections: &[RawSection], name: &str) -> Result<String, TransportError> {
    let s = sections
        .iter()
        .find(|s| s.spec.name == name)
        .ok_or_else(|| TransportError::NotFound(format!("the section {name} is not read")))?;
    s.result
        .as_ref()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .map_err(Clone::clone)
}

/// The parts of the session summaries of the VRFs of the running config:
/// `vrfs` reads the names from the config and `command` gives the command
/// of a VRF.
pub(crate) fn vrf_session_plan(
    view: &[RawSection],
    vrfs: impl Fn(&str) -> Vec<String>,
    command: impl Fn(&str) -> String,
) -> Plan {
    Plan {
        parts: text_of(view, "config").map(|config| {
            vrfs(&config)
                .into_iter()
                .map(|n| Part {
                    command: command(&n),
                    head: n,
                })
                .collect()
        }),
        what: "the running config",
        line: VRF_LINE,
    }
}

/// The parts of the tables of the neighbours of the text summaries: the
/// IPv4 neighbours of the global table, [`SESSIONS`], and of the VRFs,
/// `vrf_sessions`, and the IPv6 neighbours of [`SESSIONS_IPV6`] and
/// [`VRF_SESSIONS_IPV6`].
pub(crate) fn text_route_plan(
    view: &[RawSection],
    vrf_sessions: &str,
    command: impl Fn(&str, IpAddr, usize) -> String,
) -> Plan {
    Plan {
        parts: text_of(view, SESSIONS).map(|global| {
            let mut peers = BTreeSet::new();
            text_peers(&global, DEFAULT_VRF, false, &mut peers);
            if let Ok(vrfs) = text_of(view, vrf_sessions) {
                vrf_text_peers(&vrfs, false, &mut peers);
            }
            if let Ok(global) = text_of(view, SESSIONS_IPV6) {
                text_peers(&global, DEFAULT_VRF, true, &mut peers);
            }
            if let Ok(vrfs) = text_of(view, VRF_SESSIONS_IPV6) {
                vrf_text_peers(&vrfs, true, &mut peers);
            }
            route_parts(&peers, command)
        }),
        what: "the session summary",
        line: NEIGHBOR_LINE,
    }
}

/// The neighbours of a text summary: the first word of each line that is
/// an address, after the mark `*` of a dynamic peer. With `v6`, only the
/// IPv6 addresses are neighbours, else only the IPv4 addresses.
pub(crate) fn text_peers(text: &str, vrf: &str, v6: bool, out: &mut BTreeSet<Peer>) {
    for line in text.lines() {
        let Some(first) = line.split_whitespace().next() else {
            continue;
        };
        if let Ok(address) = first.trim_start_matches('*').parse::<IpAddr>()
            && address.is_ipv6() == v6
        {
            out.insert(Peer {
                vrf: vrf.to_string(),
                address,
            });
        }
    }
}

/// The neighbours of the parts of a combined text section of the VRFs: each
/// line `VRF: <name>` starts the answer of a VRF. `v6` selects the family
/// of the addresses, as in [`text_peers`].
pub(crate) fn vrf_text_peers(text: &str, v6: bool, out: &mut BTreeSet<Peer>) {
    let mut vrf: Option<&str> = None;
    for line in text.lines() {
        if let Some(head) = line.strip_prefix(VRF_LINE) {
            let head = head.trim();
            vrf = (!head.ends_with(&format!(" {FAILED}"))).then_some(head);
            continue;
        }
        if let Some(v) = vrf {
            text_peers(line, v, v6, out);
        }
    }
}

/// The names of the VRFs of the BGP process in a Cisco running config: the
/// lines of the `router bgp` block, one level in, for which `vrf` gives a
/// name. The block ends at the next line with no indentation.
pub(crate) fn config_bgp_vrfs(config: &str, vrf: impl Fn(&str) -> Option<&str>) -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut inside = false;
    for line in config.lines() {
        if !line.starts_with(' ') {
            inside = line.trim_end().starts_with("router bgp ");
            continue;
        }
        if inside
            && let Some(name) = vrf(line)
            && name.bytes().all(|b| b.is_ascii_graphic())
        {
            out.insert(name.to_string());
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_settings_read_and_the_default_reads_all_bgp() {
        assert_eq!(CaptureBgp::parse("all"), Some(CaptureBgp::All));
        assert_eq!(CaptureBgp::parse("off"), Some(CaptureBgp::Off));
        assert_eq!(CaptureBgp::parse("none"), None);
        assert_eq!(CaptureBgp::default(), CaptureBgp::All);
    }

    #[test]
    fn the_peers_of_a_summary_skip_the_headers_and_keep_a_dynamic_peer() {
        let text = "BGP router identifier 192.0.2.1, local AS number 64500\n\
                    Neighbor        V    AS MsgRcvd\n\
                    192.0.2.2       4 64501     10\n\
                    *198.51.100.7   4 64502     11\n\
                    2001:db8::1     4 64503      1\n";
        let mut peers = BTreeSet::new();
        text_peers(text, "default", false, &mut peers);
        let got: Vec<String> = peers.iter().map(|p| p.address.to_string()).collect();
        assert_eq!(got, ["192.0.2.2", "198.51.100.7"]);
        let mut peers = BTreeSet::new();
        text_peers(text, "default", true, &mut peers);
        let got: Vec<String> = peers.iter().map(|p| p.address.to_string()).collect();
        assert_eq!(got, ["2001:db8::1"]);
        let mut peers = BTreeSet::new();
        vrf_text_peers(
            "VRF: BLUE failed\nVRF: RED\n203.0.113.9 4 64504 1\n",
            false,
            &mut peers,
        );
        assert_eq!(
            peers.into_iter().collect::<Vec<_>>(),
            [Peer {
                vrf: "RED".into(),
                address: "203.0.113.9".parse().unwrap()
            }]
        );
    }

    #[test]
    fn the_vrfs_of_the_bgp_block_in_name_order() {
        let config = "vrf definition RED\n!\nrouter bgp 64500\n bgp log-neighbor-changes\n \
                      address-family ipv4 vrf RED\n  neighbor 192.0.2.2 activate\n \
                      exit-address-family\n address-family ipv4 vrf BLUE\n \
                      address-family ipv6 vrf GREEN\n!\nrouter ospf 1\n address-family ipv4 vrf X\n";
        let vrfs = config_bgp_vrfs(config, |l| {
            l.trim().strip_prefix("address-family ipv4 vrf ")
        });
        assert_eq!(vrfs, ["BLUE", "RED"]);
    }

    #[test]
    fn streamed_peer_tables_have_the_same_bytes_as_the_combined_tree() {
        fn tree(peers: &BTreeSet<Peer>, answers: &[RawSection]) -> Vec<u8> {
            let mut top = serde_json::Map::new();
            let mut answers = answers.iter();
            for p in peers {
                let vrf = top
                    .entry(p.vrf.clone())
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                let mut tables = serde_json::Map::new();
                for d in DIRECTIONS {
                    let Some(a) = answers.next() else { break };
                    let v = match &a.result {
                        Ok(bytes) => {
                            let answer =
                                serde_json::from_slice::<Value>(bytes).unwrap_or_else(|_| {
                                    Value::String(String::from_utf8_lossy(bytes).into_owned())
                                });
                            serde_json::json!({ "answer": answer })
                        }
                        Err(e) => serde_json::json!({ "failed": e.to_string() }),
                    };
                    tables.insert(d.to_string(), v);
                }
                if let Value::Object(m) = vrf {
                    m.insert(p.address.to_string(), Value::Object(tables));
                }
            }
            Value::Object(top).to_string().into_bytes()
        }
        let peers = ["192.0.2.2", "192.0.2.10", "2001:db8::1"]
            .into_iter()
            .map(|address| Peer {
                vrf: "blue with a \"quote".into(),
                address: address.parse().unwrap(),
            })
            .collect();
        let sections = (0..9)
            .map(|i| RawSection {
                spec: SectionSpec {
                    name: ROUTES,
                    command: String::new(),
                    class: rsim_store::Class::Observation,
                    format: rsim_store::Format::Json,
                    volatile: &[],
                    extracts: &[],
                    keep: &[],
                    optional: true,
                },
                result: match i % 3 {
                    0 => Ok(br#"{ "b" : 10, "a": [] }"#.to_vec()),
                    1 => Err(TransportError::Command("failed command".into())),
                    _ => Ok(b"plain text".to_vec()),
                },
            })
            .collect::<Vec<_>>();
        for n in 0..=sections.len() {
            assert_eq!(
                combine_json(&peers, &sections[..n]),
                tree(&peers, &sections[..n])
            );
        }
    }
}

#[cfg(all(test, feature = "vyos"))]
mod fetch_tests;
