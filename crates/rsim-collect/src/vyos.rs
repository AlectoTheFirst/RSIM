//! The VyOS source: read-only commands over SSH.
//!
//! The BGP sections follow the setting of the device, [`CaptureBgp`]: the
//! FRR summary of the sessions of all VRFs and address families, and with
//! `all` the neighbour detail and the tables of each IPv4 unicast
//! neighbour. The summary and the tables of a neighbour are confirmed on
//! one router with one eBGP neighbour in IPv4 unicast in the default VRF; a
//! named VRF, another address family, an empty table and the neighbour
//! detail are not confirmed on a device.

mod wireguard;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

use rsim_store::{
    ADDRESSES, Cell, Class, Format, LINK_SPEEDS, LINKS, NEIGHBOURS, ROUTES, Row, TableSchema,
};
use serde_json::Value;

use crate::bgp::{self, CaptureBgp, Peer};
use crate::ospf;
use crate::{
    BoxFuture, Device, Extract, RawSection, SectionSpec, Source, Ssh, Timeouts, TransportError,
    Vendor, fetch_sections,
};

/// The search path that each operational command sets, because `ip` is in
/// different directories in different VyOS releases.
pub const PATH: &str = "PATH=/usr/sbin:/sbin:/usr/bin:/bin";

/// The wrapper that runs an operational mode command, such as `show`, in
/// the shell of an SSH exec, which has no operational mode.
pub const OP_MODE: &str = "/opt/vyatta/bin/vyatta-op-cmd-wrapper";

/// The command that prints the name, the speed in Mbit/s and the duplex of
/// each link, one link on each line. A value that the kernel does not give
/// is `unknown`.
pub const SPEED_COMMAND: &str = concat!(
    "PATH=/usr/sbin:/sbin:/usr/bin:/bin sh -c '",
    "for i in /sys/class/net/*; do ",
    "n=$(basename \"$i\"); ",
    "s=$(cat \"$i/speed\" 2>/dev/null || echo unknown); ",
    "d=$(cat \"$i/duplex\" 2>/dev/null || echo unknown); ",
    "echo \"$n $s $d\"; ",
    "done'"
);

/// The section of the LLDP neighbours.
pub const LLDP: &str = "lldp";

/// The command of [`LLDP`]: the neighbours of `lldpd` in the form `json0`,
/// whose structure does not change with the number of interfaces and
/// neighbours. The op mode command `show lldp neighbors detail` of VyOS runs
/// `lldpcli` with no `sudo`. A refused socket or a non-zero exit status
/// fails the section.
pub const LLDP_COMMAND: &str =
    "PATH=/usr/sbin:/sbin:/usr/bin:/bin lldpcli -f json0 show neighbors details";

/// The volatile members of [`LLDP`]: the age and the index of each
/// neighbour and the TTL of its port.
const LLDP_VOLATILE: &[&str] = &[
    "/lldp/*/interface/*/age",
    "/lldp/*/interface/*/rid",
    "/lldp/*/interface/*/port/*/ttl",
];

/// Checks the shape of an answer of [`LLDP_COMMAND`]: one object with only
/// the list `lldp` of one object, whose only member is `interface`, a list
/// of objects with a text `name` that is not empty and a chassis id and a
/// port id with a text `value` that is not empty. The chassis id and the
/// port id are mandatory TLVs of LLDP (IEEE 802.1AB). The `json0` writer of lldpd
/// (`src/client/json_writer.c`, <https://github.com/lldpd/lldpd>) puts each
/// element in a list of one object, so an answer with no neighbour is
/// `{"lldp": [{}]}`. An answer of another shape, such as the text of a
/// socket that `lldpcli` cannot open, is an error of the section.
fn lldp_answer(result: Result<Vec<u8>, TransportError>) -> Result<Vec<u8>, TransportError> {
    let bytes = result?;
    let bad = |why: String| TransportError::Command(format!("the lldp answer {why}"));
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| bad(format!("is not JSON: {e}")))?;
    if let Some(k) = v.as_object().and_then(|o| o.keys().find(|k| *k != "lldp")) {
        return Err(bad(format!("has the member {k}")));
    }
    let Some(Value::Array(tops)) = v.get("lldp") else {
        return Err(bad("has no list lldp".into()));
    };
    let [Value::Object(top)] = tops.as_slice() else {
        return Err(bad(format!(
            "has a list lldp of {} items, not 1 object",
            tops.len()
        )));
    };
    if let Some(k) = top.keys().find(|k| *k != "interface") {
        return Err(bad(format!("has the member {k} in the list lldp")));
    }
    match top.get("interface") {
        None => Ok(bytes),
        Some(Value::Array(list))
            if list.iter().all(|i| {
                i.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                    && lldp_id(i, "chassis")
                    && lldp_id(i, "port")
            }) =>
        {
            Ok(bytes)
        }
        Some(_) => Err(bad("has an interface list of another shape".into())),
    }
}

/// True if the first object of the list `key` of the interface `i` has an
/// `id` list whose first object has a text `value` that is not empty.
fn lldp_id(i: &Value, key: &str) -> bool {
    i.get(key)
        .and_then(|l| l.get(0))
        .and_then(|x| x.get("id"))
        .and_then(|l| l.get(0))
        .and_then(|x| x.get("value"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

/// True if the config has `service lldp`, which runs `lldpd`.
fn lldp_service(config: &[u8]) -> Result<bool, String> {
    let v: Value =
        serde_json::from_slice(config).map_err(|e| format!("the config is not JSON: {e}"))?;
    Ok(v.pointer("/service/lldp").is_some())
}

/// Reads a VyOS router.
pub struct VyosSource {
    ssh: Arc<dyn Ssh>,
}

impl VyosSource {
    pub fn new(ssh: Arc<dyn Ssh>) -> VyosSource {
        VyosSource { ssh }
    }
}

fn spec(
    name: &'static str,
    command: &str,
    class: Class,
    format: Format,
    volatile: &'static [&'static str],
    extracts: &'static [&'static dyn Extract],
) -> SectionSpec {
    SectionSpec {
        name,
        command: command.to_string(),
        class,
        format,
        volatile,
        extracts,
        keep: &[],
        optional: false,
    }
}

/// The sections of a VyOS router without its BGP sections.
fn base_sections() -> Vec<SectionSpec> {
    use Class::{Configuration, Observation};
    use Format::{Json, Text};
    const ROUTE_VOLATILE: &[&str] = &["/*/*/uptime", "/*/*/*/uptime"];
    vec![
        spec(
            "config",
            &format!("{OP_MODE} show configuration json"),
            Configuration,
            Json,
            &[],
            &[],
        ),
        spec(
            "version",
            &format!("{OP_MODE} show version"),
            Configuration,
            Text,
            &["Uptime:"],
            &[],
        ),
        spec(
            "links",
            &format!("{PATH} ip -d -j link show"),
            Observation,
            Json,
            &[
                "/*/linkinfo/info_data/*_timer",
                "/*/linkinfo/info_slave_data/*_timer",
            ],
            &[&LinkExtract],
        ),
        spec(
            "addresses",
            &format!("{PATH} ip -j addr show"),
            Observation,
            Json,
            &[
                "/*/addr_info/*/valid_life_time",
                "/*/addr_info/*/preferred_life_time",
            ],
            &[&AddrExtract],
        ),
        spec(
            "neighbours",
            &format!("{PATH} ip -j neigh show"),
            Observation,
            Json,
            &[],
            &[&NeighExtract],
        ),
        spec(
            "link_speeds",
            SPEED_COMMAND,
            Observation,
            Text,
            &[],
            &[&SpeedExtract],
        ),
        spec(
            "routes_ipv4",
            &format!(r#"{PATH} vtysh -c "show ip route vrf all json""#),
            Observation,
            Json,
            ROUTE_VOLATILE,
            &[&FamilyRoutes { ipv6: false }],
        ),
        spec(
            "routes_ipv6",
            &format!(r#"{PATH} vtysh -c "show ipv6 route vrf all json""#),
            Observation,
            Json,
            ROUTE_VOLATILE,
            &[&FamilyRoutes { ipv6: true }],
        ),
    ]
}

impl Source for VyosSource {
    fn vendor(&self) -> Vendor {
        Vendor::Vyos
    }

    fn sections(&self, device: &Device) -> Vec<SectionSpec> {
        sections_with(device.capture_bgp)
    }

    /// Reads the sections, then the LLDP section, then the 3 tables of each
    /// IPv4 unicast neighbour of the BGP sessions, then the OSPF sections.
    /// The LLDP section is read when the config of the same cycle has
    /// `service lldp`, and else it is absent. An LLDP answer that
    /// [`lldp_answer`] refuses fails the section. A failed, absent or
    /// unreadable answer of the sessions makes the section of the tables
    /// absent, except a connect error or a timeout, which the section takes
    /// as its error, as it does when each of its commands ends in one. Each
    /// OSPFv2 section combines the answers of the VRFs with `protocols ospf`
    /// in the config of the same cycle, and the OSPFv3 sections are read
    /// when the main table has `protocols ospfv3`; else the sections are
    /// absent.
    fn fetch<'a>(
        &'a self,
        device: &'a Device,
        timeouts: Timeouts,
    ) -> BoxFuture<'a, Vec<RawSection>> {
        Box::pin(async move {
            let serial = self.ssh.serial(device);
            let read = |command: String| -> BoxFuture<'a, _> {
                let ssh = self.ssh.clone();
                Box::pin(async move { ssh.run(device, &command).await })
            };
            let (fixed, derived): (Vec<SectionSpec>, Vec<SectionSpec>) = self
                .sections(device)
                .into_iter()
                .partition(|s| s.name != bgp::ROUTES && s.name != LLDP && !ospf::is_ospf(s.name));
            let mut out = fetch_sections(fixed, timeouts, serial, read).await;
            out.iter_mut().for_each(bgp_answer);
            if let Some(config) = out
                .iter()
                .find(|s| s.spec.name == "config")
                .and_then(|s| s.result.as_ref().ok())
            {
                let observations = wireguard::collect(config, timeouts, serial, read).await;
                out.extend(observations);
            }
            let plan = out.iter().find(|s| s.spec.name == "config").map(|s| {
                s.result
                    .clone()
                    .and_then(|b| ospf::vyos_plan(&b).map_err(TransportError::NotFound))
            });
            for spec in derived {
                if spec.name == LLDP {
                    let config = out.iter().find(|s| s.spec.name == "config");
                    let result = match config.map(|s| &s.result) {
                        None => Err(TransportError::NotFound("the config is not read".into())),
                        Some(Err(e @ (TransportError::Connect(_) | TransportError::Timeout))) => {
                            Err(e.clone())
                        }
                        Some(Err(e)) => {
                            Err(TransportError::NotFound(format!("the config failed: {e}")))
                        }
                        Some(Ok(b)) => match lldp_service(b) {
                            Err(e) => Err(TransportError::NotFound(e)),
                            Ok(false) => Err(TransportError::NotFound(
                                "no service lldp in the config".into(),
                            )),
                            Ok(true) => lldp_answer(
                                fetch_sections(vec![spec.clone()], timeouts, serial, read)
                                    .await
                                    .remove(0)
                                    .result,
                            ),
                        },
                    };
                    out.push(RawSection { spec, result });
                    continue;
                }
                if spec.name != bgp::ROUTES {
                    let result = match &plan {
                        None => Err(TransportError::NotFound("the config is not read".into())),
                        Some(Err(e @ (TransportError::Connect(_) | TransportError::Timeout))) => {
                            Err(e.clone())
                        }
                        Some(Err(e)) => {
                            Err(TransportError::NotFound(format!("the config failed: {e}")))
                        }
                        Some(Ok((vrfs, v3))) => {
                            if ospf::V3.contains(&spec.name) {
                                if *v3 {
                                    let mut a =
                                        fetch_sections(vec![spec.clone()], timeouts, serial, read)
                                            .await;
                                    a.iter_mut().for_each(ospf_answer);
                                    a.remove(0).result
                                } else {
                                    Err(TransportError::NotFound("no OSPFv3 in the config".into()))
                                }
                            } else if vrfs.is_empty() {
                                Err(TransportError::NotFound("no OSPF in the config".into()))
                            } else {
                                let parts = ospf::vyos_parts(spec.name, vrfs);
                                let mut answers =
                                    bgp::fetch_parts(&spec, &parts, timeouts, serial, read).await;
                                answers.iter_mut().for_each(ospf_answer);
                                bgp::combined(
                                    Ok(parts.as_slice()),
                                    "the config",
                                    &answers,
                                    ospf::combine_vrfs,
                                )
                            }
                        }
                    };
                    out.push(RawSection { spec, result });
                    continue;
                }
                let peers = out
                    .iter()
                    .find(|s| s.spec.name == bgp::SESSIONS)
                    .map_or_else(
                        || Err(TransportError::NotFound("the sessions are not read".into())),
                        |s| s.result.clone(),
                    )
                    .and_then(|b| session_peers(&b));
                let parts = match &peers {
                    Ok(p) => Ok(bgp::route_parts(p, |v, a, d| match a {
                        std::net::IpAddr::V4(a) => bgp_route_command(v, a, d),
                        std::net::IpAddr::V6(_) => {
                            unreachable!("the session peers are IPv4 neighbours")
                        }
                    })),
                    Err(e) => Err(e.clone()),
                };
                let mut answers = match &parts {
                    Ok(parts) => bgp::fetch_parts(&spec, parts, timeouts, serial, read).await,
                    Err(_) => Vec::new(),
                };
                answers.iter_mut().for_each(bgp_answer);
                let result =
                    bgp::combined(parts.as_deref(), "the session summary", &answers, |_, a| {
                        bgp::combine_json(peers.as_ref().expect("the parts have peers"), a)
                    });
                out.push(RawSection { spec, result });
            }
            out
        })
    }
}

/// The section of the BGP sessions: FRR `show bgp vrf all summary json`.
pub const BGP_SESSIONS_COMMAND: &str =
    r#"PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh -c "show bgp vrf all summary json""#;

/// The command of a table of a neighbour, with the index of its direction
/// in [`bgp::DIRECTIONS`]. The VRF comes before the address family, as the
/// grammar of FRR has it.
pub fn bgp_route_command(vrf: &str, peer: Ipv4Addr, direction: usize) -> String {
    let scope = if vrf == bgp::DEFAULT_VRF {
        String::new()
    } else {
        format!("vrf {vrf} ")
    };
    format!(
        r#"{PATH} vtysh -c "show bgp {scope}ipv4 unicast neighbors {peer} {} json""#,
        bgp::DIRECTIONS[direction]
    )
}

/// The members of the BGP sessions that the change hash covers: the local
/// AS and the router ID of each VRF and address family, and the AS and the
/// state of each neighbour, under a VRF or, in the form with no VRF level,
/// at the top. The VRF, the address family and the address are the keys on
/// these paths. The counters and the up times are not in the list.
const BGP_SESSION_KEEP: &[&str] = &[
    "/*/*/as",
    "/*/*/routerId",
    "/*/*/vrfName",
    "/*/*/peers/*/remoteAs",
    "/*/*/peers/*/localAs",
    "/*/*/peers/*/state",
    "/*/*/peers/*/peerState",
    "/*/as",
    "/*/routerId",
    "/*/peers/*/remoteAs",
    "/*/peers/*/localAs",
    "/*/peers/*/state",
    "/*/peers/*/peerState",
    "/warning",
];

/// The timers, the counters, the up times and the TCP ports of the
/// neighbour detail of each VRF.
const BGP_NEIGHBOR_TIMES: &[&str] = &[
    "/*/*/bgpTimer*",
    "/*/*/port*",
    "/*/*/*Msecs",
    "/*/*/*Msec",
    "/*/*/*Epoch",
    "/*/*/*Thread",
    "/*/*/messageStats",
    "/*/*/connections*",
    "/*/*/lastReset*",
    "/*/*/*Time*",
    "/*/*/addressFamilyInfo/*/*Counter",
    "/*/*/addressFamilyInfo/*/packetQueueLength",
];

/// The table versions of the tables of the neighbours.
const BGP_ROUTE_TIMES: &[&str] = &["/*/*/*/answer/*ableVersion"];

/// The sections of a VyOS router with the BGP sections of the default
/// setting.
pub fn sections() -> Vec<SectionSpec> {
    sections_with(CaptureBgp::default())
}

/// The sections of a VyOS router with the BGP sections of a setting, in
/// the order of the fetch.
pub fn sections_with(capture: CaptureBgp) -> Vec<SectionSpec> {
    use Class::Observation;
    use Format::Json;
    let mut out = base_sections();
    out.push(SectionSpec {
        optional: true,
        ..spec(LLDP, LLDP_COMMAND, Observation, Json, LLDP_VOLATILE, &[])
    });
    let bgp_spec = |name, command: &str, volatile, keep| SectionSpec {
        keep,
        optional: true,
        ..spec(name, command, Observation, Json, volatile, &[])
    };
    if capture.sessions() {
        out.push(bgp_spec(
            bgp::SESSIONS,
            BGP_SESSIONS_COMMAND,
            &[],
            BGP_SESSION_KEEP,
        ));
    }
    if capture.all() {
        out.push(bgp_spec(
            bgp::NEIGHBORS,
            &format!(r#"{PATH} vtysh -c "show ip bgp vrf all neighbors json""#),
            BGP_NEIGHBOR_TIMES,
            &[],
        ));
        out.push(bgp_spec(
            bgp::ROUTES,
            &format!(
                r#"{PATH} vtysh -c "show bgp [vrf <vrf>] ipv4 unicast neighbors <address> <direction> json""#
            ),
            BGP_ROUTE_TIMES,
            &[],
        ));
    }
    out.extend(ospf::vyos());
    out
}

/// An answer of a BGP command: an empty answer is `{}`, and an answer whose
/// first line starts with `%`, such as the answer of a router with no BGP
/// instance, makes the section absent with that line. The other sections
/// keep their answers.
fn bgp_answer(section: &mut RawSection) {
    if ![bgp::SESSIONS, bgp::NEIGHBORS, bgp::ROUTES].contains(&section.spec.name) {
        return;
    }
    let Ok(bytes) = &section.result else { return };
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.is_empty() {
        section.result = Ok(b"{}".to_vec());
    } else if text.starts_with('%') {
        let line = text.lines().next().unwrap_or_default().to_string();
        section.result = Err(TransportError::NotFound(line));
    }
}

/// An answer of an OSPF command: an empty answer is `{}`, and an answer
/// whose first line starts with `%`, such as the answer of a router with
/// no OSPF instance, gives the error of a command that the device does not
/// have.
fn ospf_answer(section: &mut RawSection) {
    let Ok(bytes) = &section.result else { return };
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.is_empty() {
        section.result = Ok(b"{}".to_vec());
    } else if text.starts_with('%') {
        let line = text.lines().next().unwrap_or_default().to_string();
        section.result = Err(TransportError::NotFound(line));
    }
}

/// The IPv4 unicast neighbours of the BGP sessions: the addresses of
/// `ipv4Unicast/peers` of each VRF, or of the top in the form with no VRF
/// level. An answer that is not a JSON object gives
/// [`TransportError::NotFound`].
fn session_peers(bytes: &[u8]) -> Result<BTreeSet<Peer>, TransportError> {
    let mut out = BTreeSet::new();
    let top = match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(top)) => top,
        Ok(_) => {
            return Err(TransportError::NotFound(
                "the session summary is not a JSON object".into(),
            ));
        }
        Err(e) => {
            return Err(TransportError::NotFound(format!(
                "the session summary is not JSON: {e}"
            )));
        }
    };
    let mut add = |vrf: &str, family: Option<&Value>| {
        let Some(Value::Object(peers)) = family.and_then(|f| f.get("peers")) else {
            return;
        };
        for p in peers.keys() {
            if let Ok(address) = p.parse::<Ipv4Addr>().map(std::net::IpAddr::V4) {
                out.insert(Peer {
                    vrf: vrf.to_string(),
                    address,
                });
            }
        }
    };
    if top.contains_key("ipv4Unicast") {
        add(bgp::DEFAULT_VRF, top.get("ipv4Unicast"));
    } else {
        for (vrf, v) in &top {
            add(vrf, v.get("ipv4Unicast"));
        }
    }
    Ok(out)
}

fn json(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}

fn array(v: &Value) -> Result<&Vec<Value>, String> {
    v.as_array()
        .ok_or_else(|| "the reply is not a JSON array".to_string())
}

fn s(v: &Value, key: &str) -> Cell {
    match v.get(key).and_then(Value::as_str) {
        Some(x) => Cell::Str(x.to_string()),
        None => Cell::Null,
    }
}

fn n(v: &Value, key: &str) -> Cell {
    match v.get(key).and_then(Value::as_u64) {
        Some(x) => Cell::U64(x),
        None => Cell::Null,
    }
}

fn required(v: &Value, key: &str, what: &str) -> Result<String, String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("{what} has no {key}"))
}

/// `ip -d -j link show`.
pub struct LinkExtract;

fn link_up(l: &Value) -> Result<bool, String> {
    let flags = l
        .get("flags")
        .and_then(Value::as_array)
        .filter(|flags| flags.iter().all(Value::is_string))
        .ok_or("a link has no readable flags")?;
    Ok(flags.iter().any(|x| x.as_str() == Some("UP")))
}

impl Extract for LinkExtract {
    fn table(&self) -> &'static TableSchema {
        &LINKS
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        array(&v)?
            .iter()
            .map(|l| {
                let up = link_up(l)?;
                let vlan = l
                    .get("linkinfo")
                    .filter(|i| i.get("info_kind").and_then(Value::as_str) == Some("vlan"))
                    .and_then(|i| i.get("info_data"))
                    .map_or(Cell::Null, |d| n(d, "id"));
                Ok(vec![
                    Cell::Str(required(l, "ifname", "a link")?),
                    s(l, "address"),
                    n(l, "mtu"),
                    Cell::Bool(up),
                    s(l, "operstate"),
                    s(l, "link"),
                    vlan,
                ])
            })
            .collect()
    }
}

/// `ip -j addr show`.
pub struct AddrExtract;

impl Extract for AddrExtract {
    fn table(&self) -> &'static TableSchema {
        &ADDRESSES
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        let mut out = Vec::new();
        for l in array(&v)? {
            let ifname = required(l, "ifname", "an interface")?;
            for a in l
                .get("addr_info")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let local = required(a, "local", "an address")?;
                let len = a
                    .get("prefixlen")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("address {local} has no prefixlen"))?;
                out.push(vec![
                    Cell::Str(ifname.clone()),
                    Cell::Str(format!("{local}/{len}")),
                ]);
            }
        }
        Ok(out)
    }
}

/// `ip -j neigh show`.
pub struct NeighExtract;

fn neighbour_state(row: &Value) -> Option<String> {
    let values = row.get("state")?.as_array()?;
    let names: Vec<_> = values.iter().filter_map(Value::as_str).collect();
    Some(names.join(","))
}

/// VyOS excludes failed neighbours. A UniFi station additionally needs
/// one recognised state to confirm its WLAN.
pub(crate) fn neighbour_hash(
    keys: &rsim_store::Keys,
    bytes: &[u8],
) -> Result<rsim_store::Hash, String> {
    let mut value = json(bytes)?;
    // Keep malformed containers intact for the extractor's error report.
    for row in value.as_array_mut().into_iter().flatten() {
        let state = match neighbour_state(row).as_deref() {
            Some("REACHABLE" | "STALE" | "DELAY" | "PROBE" | "PERMANENT") => "confirmed",
            Some(s) if s.contains("FAILED") || s.contains("INCOMPLETE") => "failed",
            _ => "unconfirmed",
        };
        if let Some(object) = row.as_object_mut() {
            object.insert("state".into(), Value::from(state));
        }
    }
    value.sort_all_objects();
    let mut data = b"vyos:neighbours-v1:".to_vec();
    serde_json::to_writer(&mut data, &value).map_err(|e| e.to_string())?;
    Ok(keys.hash(&data))
}

impl Extract for NeighExtract {
    fn table(&self) -> &'static TableSchema {
        &NEIGHBOURS
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        array(&v)?
            .iter()
            .map(|e| {
                Ok(vec![
                    Cell::Str(required(e, "dev", "a neighbour")?),
                    Cell::Str(required(e, "dst", "a neighbour")?),
                    s(e, "lladdr"),
                    neighbour_state(e).map_or(Cell::Null, Cell::Str),
                ])
            })
            .collect()
    }
}

/// The output of [`SPEED_COMMAND`]. A value that is not known is null.
pub struct SpeedExtract;

impl Extract for SpeedExtract {
    fn table(&self) -> &'static TableSchema {
        &LINK_SPEEDS
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
        Ok(text
            .lines()
            .filter_map(|line| {
                let mut it = line.split_whitespace();
                let name = it.next()?;
                let speed = it.next().and_then(|x| x.parse::<u64>().ok());
                let duplex = it.next().filter(|d| *d == "full" || *d == "half");
                Some(vec![
                    Cell::Str(name.to_string()),
                    speed.map_or(Cell::Null, Cell::U64),
                    duplex.map_or(Cell::Null, |d| Cell::Str(d.to_string())),
                ])
            })
            .collect())
    }
}

/// `show ip route vrf all json` and `show ipv6 route vrf all json` of FRR.
/// The reply is an object of VRFs, each an object of prefixes, or one
/// object of prefixes. Each next hop of a route with `fib` true gives one
/// row, and each next hop when no next hop has `fib` true. The column
/// `interface` holds `interfaceName`. The column `kind` holds the word of
/// `NULL_HOPS` that the next hop has true, else `forward`. The column
/// `active` holds the `active` member of the next hop, and null when the
/// next hop has no `active` member. A route with no next hop gives one row
/// with a null kind and a null `active`.
pub struct RouteExtract;

/// The FRR keys of a next hop that discards the packets, in the order of
/// their check.
pub const NULL_HOPS: [&str; 3] = ["blackhole", "reject", "unreachable"];

/// The kind of a next hop: the first word of `NULL_HOPS` that the next hop
/// has true, else `forward`.
fn hop_kind(h: &Value) -> Cell {
    let word = NULL_HOPS
        .iter()
        .find(|k| h.get(**k).and_then(Value::as_bool) == Some(true))
        .copied()
        .unwrap_or("forward");
    Cell::Str(word.to_string())
}

/// Only an omitted gateway can describe a direct hop. Keep an unread
/// address in the text column without copying arbitrary JSON into it.
fn gateway(hop: &Value) -> Cell {
    match hop.get("ip") {
        None => Cell::Null,
        Some(Value::String(ip)) => Cell::Str(ip.clone()),
        Some(_) => Cell::Str("invalid gateway type".into()),
    }
}

fn wrong_family(prefix: &str, ipv6: bool) -> bool {
    let address = prefix.split_once('/').map_or(prefix, |(ip, _)| ip);
    address
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_ipv6() != ipv6)
}

/// Recheck inputs that older extractors accepted with a different meaning.
pub(crate) fn needs_refresh(section: &str, bytes: &[u8]) -> bool {
    fn contains(v: &Value, ipv6: bool) -> bool {
        match v {
            Value::Object(map) => map.iter().any(|(key, value)| {
                (value.is_array() && wrong_family(key, ipv6)) || contains(value, ipv6)
            }),
            Value::Array(routes) => routes.iter().any(|r| {
                r.get("nexthops")
                    .and_then(Value::as_array)
                    .is_some_and(|hops| {
                        hops.iter()
                            .any(|h| h.get("ip").is_some_and(|ip| !ip.is_string()))
                    })
            }),
            _ => false,
        }
    }
    match section {
        "routes_ipv4" | "routes_ipv6" => {
            json(bytes).is_ok_and(|v| contains(&v, section == "routes_ipv6"))
        }
        "links" => json(bytes)
            .is_ok_and(|v| array(&v).is_ok_and(|rows| rows.iter().any(|l| link_up(l).is_err()))),
        _ => false,
    }
}

struct FamilyRoutes {
    ipv6: bool,
}

impl Extract for FamilyRoutes {
    fn table(&self) -> &'static TableSchema {
        &ROUTES
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        route_rows(bytes, Some(self.ipv6))
    }
}

impl Extract for RouteExtract {
    fn table(&self) -> &'static TableSchema {
        &ROUTES
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        route_rows(bytes, None)
    }
}

fn route_rows(bytes: &[u8], ipv6: Option<bool>) -> Result<Vec<Row>, String> {
    let v = json(bytes)?;
    let top = v.as_object().ok_or("the reply is not a JSON object")?;
    let flat = top.values().all(Value::is_array);
    let vrfs: Vec<(&str, &serde_json::Map<String, Value>)> = if flat {
        vec![("default", top)]
    } else {
        top.iter()
            .map(|(k, p)| {
                p.as_object()
                    .map(|p| (k.as_str(), p))
                    .ok_or_else(|| format!("vrf {k} is not a JSON object"))
            })
            .collect::<Result<_, _>>()?
    };
    let mut out = Vec::new();
    for (vrf, prefixes) in vrfs {
        for (prefix, routes) in prefixes {
            if ipv6.is_some_and(|expected| wrong_family(prefix, expected)) {
                return Err(format!("prefix {prefix} belongs to another address family"));
            }
            let routes = routes
                .as_array()
                .ok_or_else(|| format!("prefix {prefix} is not a JSON array"))?;
            for r in routes {
                let vrf = r.get("vrfName").and_then(Value::as_str).unwrap_or(vrf);
                let base = |hop: Option<&Value>| {
                    vec![
                        Cell::Str(vrf.to_string()),
                        Cell::Str(prefix.clone()),
                        r.get("protocol")
                            .and_then(Value::as_str)
                            .map_or(Cell::Str("unknown".into()), |p| Cell::Str(p.into())),
                        Cell::Bool(r.get("selected").and_then(Value::as_bool).unwrap_or(false)),
                        n(r, "distance"),
                        n(r, "metric"),
                        hop.map_or(Cell::Null, gateway),
                        hop.map_or(Cell::Null, |h| s(h, "interfaceName")),
                        hop.map_or(Cell::Null, hop_kind),
                        hop.and_then(|h| h.get("active"))
                            .and_then(Value::as_bool)
                            .map_or(Cell::Null, Cell::Bool),
                    ]
                };
                let hops: Vec<&Value> = r
                    .get("nexthops")
                    .and_then(Value::as_array)
                    .map(|h| h.iter().collect())
                    .unwrap_or_default();
                let fib: Vec<&Value> = hops
                    .iter()
                    .copied()
                    .filter(|h| h.get("fib").and_then(Value::as_bool) == Some(true))
                    .collect();
                let hops = if fib.is_empty() { hops } else { fib };
                if hops.is_empty() {
                    out.push(base(None));
                } else {
                    out.extend(hops.into_iter().map(|h| base(Some(h))));
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vyos_rejects_cross_family_rows() {
        for (prefix, ipv6) in [("198.51.100.10/32", false), ("2001:db8::1/128", true)] {
            let bytes = serde_json::to_vec(
                &serde_json::json!({"default":{(prefix):[{"protocol":"local","selected":true}]}}),
            )
            .unwrap();
            assert!(FamilyRoutes { ipv6 }.rows(&bytes).is_ok());
            assert!(FamilyRoutes { ipv6: !ipv6 }.rows(&bytes).is_err());
        }
    }

    #[test]
    fn malformed_link_flags() {
        for raw in [
            r#"[{"ifname":"eth0"}]"#,
            r#"[{"ifname":"eth0","flags":"UP"}]"#,
            r#"[{"ifname":"eth0","flags":[1]}]"#,
        ] {
            assert!(LinkExtract.rows(raw.as_bytes()).is_err());
        }
        let rows = LinkExtract
            .rows(br#"[{"ifname":"eth0","flags":["UP"]},{"ifname":"eth1","flags":[]}]"#)
            .unwrap();
        assert_eq!(rows[0][3], Cell::Bool(true));
        assert_eq!(rows[1][3], Cell::Bool(false));
    }

    fn text(c: &Cell) -> &str {
        match c {
            Cell::Str(s) => s,
            _ => "-",
        }
    }

    /// The prefix, the gateway, the interface and the kind of each row.
    fn hops(bytes: &str) -> Vec<[String; 4]> {
        RouteExtract
            .rows(bytes.as_bytes())
            .unwrap()
            .into_iter()
            .map(|r| [&r[1], &r[6], &r[7], &r[8]].map(|c| text(c).to_string()))
            .collect()
    }

    #[test]
    fn a_route_gives_its_fib_next_hops_and_the_kind_of_each_next_hop() {
        let answer = r#"{
            "198.51.100.0/24": [{"protocol": "static", "selected": true, "nexthops": [
                {"ip": "203.0.113.9", "active": true, "recursive": true},
                {"ip": "192.0.2.1", "interfaceName": "eth0", "fib": true, "active": true}
            ]}],
            "203.0.113.0/24": [{"protocol": "static", "selected": true, "nexthops": [
                {"fib": true, "active": true, "unreachable": true, "blackhole": true}
            ]}],
            "203.0.113.64/26": [{"protocol": "static", "selected": true, "nexthops": [
                {"fib": true, "active": true, "reject": true}
            ]}],
            "203.0.113.128/25": [{"protocol": "static", "selected": false, "nexthops": [
                {"ip": "192.0.2.2", "interfaceName": "eth1", "active": false}
            ]}],
            "203.0.113.192/26": [{"protocol": "connected", "selected": true, "nexthops": [
                {"interfaceName": "blackhole", "fib": true, "active": true}
            ]}],
            "203.0.113.240/28": [{"protocol": "kernel", "selected": true}]
        }"#;
        let row = |a: [&str; 4]| a.map(str::to_string);
        assert_eq!(
            hops(answer),
            [
                row(["198.51.100.0/24", "192.0.2.1", "eth0", "forward"]),
                row(["203.0.113.0/24", "-", "-", "blackhole"]),
                row(["203.0.113.128/25", "192.0.2.2", "eth1", "forward"]),
                row(["203.0.113.192/26", "-", "blackhole", "forward"]),
                row(["203.0.113.240/28", "-", "-", "-"]),
                row(["203.0.113.64/26", "-", "-", "reject"]),
            ]
        );
    }

    #[test]
    fn a_next_hop_gives_its_active_flag_and_a_next_hop_with_no_active_member_a_null_flag() {
        let answer = r#"{
            "198.51.100.0/24": [{"protocol": "static", "selected": true, "nexthops": [
                {"ip": "192.0.2.1", "interfaceName": "eth0", "fib": true, "active": true},
                {"ip": "192.0.2.2", "interfaceName": "eth1", "active": false}
            ]}],
            "203.0.113.0/24": [{"protocol": "static", "selected": true, "nexthops": [
                {"ip": "192.0.2.3", "interfaceName": "eth1", "active": false}
            ]}],
            "203.0.113.128/25": [{"protocol": "connected", "selected": true, "nexthops": [
                {"directlyConnected": true, "interfaceName": "eth2"}
            ]}],
            "203.0.113.240/28": [{"protocol": "kernel", "selected": true}]
        }"#;
        let active: Vec<(String, String, Cell)> = RouteExtract
            .rows(answer.as_bytes())
            .unwrap()
            .into_iter()
            .map(|r| {
                (
                    text(&r[1]).to_string(),
                    text(&r[7]).to_string(),
                    r[9].clone(),
                )
            })
            .collect();
        let row = |p: &str, i: &str, c: Cell| (p.to_string(), i.to_string(), c);
        assert_eq!(
            active,
            [
                row("198.51.100.0/24", "eth0", Cell::Bool(true)),
                row("203.0.113.0/24", "eth1", Cell::Bool(false)),
                row("203.0.113.128/25", "eth2", Cell::Null),
                row("203.0.113.240/28", "-", Cell::Null),
            ]
        );
    }
}
