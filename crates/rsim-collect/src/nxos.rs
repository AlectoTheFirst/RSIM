//! The NX-OS source: read-only `show` commands over SSH, most of them with
//! `| json`.
//!
//! After the fetch, each JSON answer is put in one shape: an empty answer is
//! `{}`, and each `ROW_x` that NX-OS prints as one object for a table with
//! one row becomes a list. The keep lists of the sections, the extracts and
//! the ingestion then see only lists.
//!
//! The BGP sections follow the setting of the device, [`CaptureBgp`]: the
//! sessions of all VRFs, or of the global table when the switch refuses the
//! form of all VRFs, and with `all` the neighbour detail and the tables of
//! each neighbour, in the unicast family of its address. The BGP commands
//! of IPv4 are the commands of the HST collector and their JSON keys are
//! not confirmed on a device.
//!
//! The sections `rib_ipv6` and `ipv6_neighbors` and the `ipv6 unicast`
//! tables of a neighbour are not commands of the HST collector. Their JSON
//! keys are not confirmed on a device.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use rsim_store::{
    ADDRESSES, Cell, Class, Format, LINK_SPEEDS, LINKS, MAC_TABLE, NEIGHBOURS, ROUTES, Row,
    TableSchema,
};
use serde_json::Value;

use crate::bgp::{self, CaptureBgp, Peer};
use crate::cli::CliRules;
use crate::{
    BoxFuture, Device, Extract, RawSection, SectionSpec, Source, Ssh, Timeouts, TransportError,
    Vendor, fetch_sections,
};

/// The CLI rules of NX-OS: the Cisco rules with no banner strip, because
/// each JSON answer starts with the same line.
pub const RULES: CliRules = CliRules {
    strip_banner: false,
    ..CliRules::CISCO
};

/// The answer of a device with no CDP to the CDP command, with exit status
/// 0.
const CDP_OFF: &str = "Note: CDP not enabled";

/// The setup commands of a shell on NX-OS.
pub const SHELL_SETUP: [&str; 2] = ["terminal length 0", "terminal width 511"];

/// Reads an NX-OS switch.
pub struct NxosSource {
    ssh: Arc<dyn Ssh>,
    native: BTreeSet<String>,
}

impl NxosSource {
    pub fn new(ssh: Arc<dyn Ssh>) -> NxosSource {
        NxosSource {
            ssh,
            native: BTreeSet::new(),
        }
    }

    /// Sends `| json native` in place of `| json` to a device. NX-OS 9.3
    /// and later have it. A large table, such as a full route table, needs
    /// it, because the plain `| json` pipe stops with `JSONScripterror`.
    pub fn with_native_json(mut self, device: &str) -> NxosSource {
        self.native.insert(device.to_string());
        self
    }
}

const fn row(
    name: &'static str,
    command: &'static str,
    class: Class,
    format: Format,
    optional: bool,
) -> Spec {
    Spec {
        name,
        command,
        class,
        format,
        optional,
        volatile: &[],
        keep: &[],
        extracts: &[],
    }
}

/// A section of the static list.
#[derive(Clone, Copy)]
struct Spec {
    name: &'static str,
    command: &'static str,
    class: Class,
    format: Format,
    optional: bool,
    volatile: &'static [&'static str],
    keep: &'static [&'static str],
    extracts: &'static [&'static dyn Extract],
}

impl Spec {
    const fn keep(self, keep: &'static [&'static str]) -> Spec {
        Spec { keep, ..self }
    }

    const fn volatile(self, volatile: &'static [&'static str]) -> Spec {
        Spec { volatile, ..self }
    }

    const fn extracts(self, extracts: &'static [&'static dyn Extract]) -> Spec {
        Spec { extracts, ..self }
    }
}

/// The fields of `show interface` that the ingestion reads. The counters,
/// the rates and the times change on each read and are not in the list.
const INTERFACE_KEEP: &[&str] = &[
    "/TABLE_interface/ROW_interface/*/interface",
    "/TABLE_interface/ROW_interface/*/admin_state",
    "/TABLE_interface/ROW_interface/*/svi_admin_state",
    "/TABLE_interface/ROW_interface/*/state",
    "/TABLE_interface/ROW_interface/*/svi_line_proto",
    "/TABLE_interface/ROW_interface/*/eth_ip_addr",
    "/TABLE_interface/ROW_interface/*/eth_ip_mask",
    "/TABLE_interface/ROW_interface/*/svi_ip_addr",
    "/TABLE_interface/ROW_interface/*/svi_ip_mask",
    "/TABLE_interface/ROW_interface/*/eth_hw_addr",
    "/TABLE_interface/ROW_interface/*/svi_mac",
    "/TABLE_interface/ROW_interface/*/eth_speed",
    "/TABLE_interface/ROW_interface/*/eth_duplex",
    "/TABLE_interface/ROW_interface/*/eth_bw",
    "/TABLE_interface/ROW_interface/*/svi_bw",
    "/TABLE_interface/ROW_interface/*/desc",
    "/TABLE_interface/ROW_interface/*/svi_desc",
    "/TABLE_interface/ROW_interface/*/*mtu*",
    "/TABLE_interface/ROW_interface/*/eth_mode",
];

const VERSION_KEEP: &[&str] = &[
    "/nxos_ver_str",
    "/sys_ver_str",
    "/host_name",
    "/proc_board_id",
    "/chassis_id",
];

const ROUTE_KEEP: &[&str] = &[
    "/TABLE_vrf/ROW_vrf/*/vrf-name-out",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/ipprefix",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/ipnexthop",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/ifname",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/clientname",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/metric",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/pref",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/ubest",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/segid",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/tunnelid",
    "/TABLE_vrf/ROW_vrf/*/TABLE_addrf/ROW_addrf/*/TABLE_prefix/ROW_prefix/*/TABLE_path/ROW_path/*/encap",
];

/// The times and ages of a table with one level of rows, for the sections
/// whose JSON keys are not confirmed on a device. A removal is used, not a
/// keep list: a key that does not match then makes more versions, and a
/// change is never missed.
const TABLE_TIMES: &[&str] = &["/*/*/*/*uptime*", "/*/*/*/*up-time*", "/*/*/*/*expir*"];

/// The up times of `show nve vni ingress-replication`, in the VNI rows and
/// in the peer rows below them. The keys are not confirmed on a device.
const IR_TIMES: &[&str] = &[
    "/*/*/*/*up-time*",
    "/*/*/*/*uptime*",
    "/*/*/*/*/*/*/*up-time*",
    "/*/*/*/*/*/*/*uptime*",
];

/// The times and ages of `show ip mroute`: the VRF rows, the route rows and
/// the outgoing interface rows. The keys are not confirmed on a device.
const MROUTE_TIMES: &[&str] = &[
    "/*/*/*/*/*/*/*uptime*",
    "/*/*/*/*/*/*/*expir*",
    "/*/*/*/*/*/*/*/*/*/*uptime*",
    "/*/*/*/*/*/*/*/*/*/*expir*",
    "/*/*/*/*/*/*/*/*/*/*/*/*/*uptime*",
    "/*/*/*/*/*/*/*/*/*/*/*/*/*expir*",
];

const MAC_KEEP: &[&str] = &[
    "/TABLE_mac_address/ROW_mac_address/*/disp_vlan",
    "/TABLE_mac_address/ROW_mac_address/*/disp_mac_addr",
    "/TABLE_mac_address/ROW_mac_address/*/disp_port",
    "/TABLE_mac_address/ROW_mac_address/*/disp_type",
];

const ARP_KEEP: &[&str] = &[
    "/TABLE_vrf/ROW_vrf/*/vrf-name-out",
    "/TABLE_vrf/ROW_vrf/*/TABLE_adj/ROW_adj/*/ip-addr-out",
    "/TABLE_vrf/ROW_vrf/*/TABLE_adj/ROW_adj/*/mac",
    "/TABLE_vrf/ROW_vrf/*/TABLE_adj/ROW_adj/*/intf-out",
];

/// The times of `show ipv6 neighbor`, in the neighbour rows below the VRF
/// rows and below the address family rows. The keys are not confirmed on a
/// device.
const ND_TIMES: &[&str] = &[
    "/*/*/*/*/*/*/*time*",
    "/*/*/*/*/*/*/*age*",
    "/*/*/*/*/*/*/*/*/*/*time*",
    "/*/*/*/*/*/*/*/*/*/*age*",
];

const LLDP_KEEP: &[&str] = &[
    "/TABLE_nbor_detail/ROW_nbor_detail/*/l_port_id",
    "/TABLE_nbor_detail/ROW_nbor_detail/*/sys_name",
    "/TABLE_nbor_detail/ROW_nbor_detail/*/chassis_id",
    "/TABLE_nbor_detail/ROW_nbor_detail/*/port_id",
    "/TABLE_nbor_detail/ROW_nbor_detail/*/sys_desc",
    "/TABLE_nbor_detail/ROW_nbor_detail/*/port_desc",
];

/// The fields of `show spanning-tree` that the NX-OS reference documents:
/// the VLAN of each tree and the name of each port. The reference has no key
/// for the state of a port, so the change hash does not cover it.
const STP_KEEP: &[&str] = &[
    "/TABLE_tree/ROW_tree/*/tree_id",
    "/TABLE_tree/ROW_tree/*/tree_tree_type",
    "/TABLE_tree/ROW_tree/*/TABLE_port/ROW_port/*/if_index",
];

const CDP_KEEP: &[&str] = &[
    "/TABLE_cdp_neighbor_brief_info/ROW_cdp_neighbor_brief_info/*/device_id",
    "/TABLE_cdp_neighbor_brief_info/ROW_cdp_neighbor_brief_info/*/intf_id",
    "/TABLE_cdp_neighbor_brief_info/ROW_cdp_neighbor_brief_info/*/port_id",
];

/// The sections of an NX-OS switch, in the order of the fetch.
const SPECS: &[Spec] = {
    use Class::{Configuration, Observation};
    use Format::{Json, Text};
    &[
        row("config", "show running-config", Configuration, Text, false).volatile(&["!"]),
        row("version", "show version | json", Configuration, Json, false).keep(VERSION_KEEP),
        row(
            "interfaces",
            "show interface | json",
            Observation,
            Json,
            false,
        )
        .keep(INTERFACE_KEEP)
        .extracts(&[&LinkExtract, &AddrExtract, &SpeedExtract]),
        row(
            "lldp",
            "show lldp neighbors detail | json",
            Observation,
            Json,
            true,
        )
        .keep(LLDP_KEEP),
        row("cdp", "show cdp neighbors | json", Observation, Json, true).keep(CDP_KEEP),
        row("vlans", "show vlan | json", Observation, Json, false),
        row(
            "bundle_members",
            "show port-channel summary",
            Observation,
            Text,
            true,
        ),
        row(
            "bundle_detail",
            "show port-channel database",
            Observation,
            Text,
            true,
        )
        .volatile(&[
            "Age of the port-channel",
            "Time since last bundle",
            "Time since last unbundle",
        ]),
        row("copp_status", "show copp status", Observation, Text, true)
            .volatile(&["Last Config Operation Timestamp:"]),
        row("vrfs", "show vrf | json", Configuration, Json, false),
        row(
            "rib",
            "show ip route vrf all | json",
            Observation,
            Json,
            false,
        )
        .keep(ROUTE_KEEP)
        .extracts(&[&RouteExtract { ipv4: true }]),
        row(
            "mac_table",
            "show mac address-table | json",
            Observation,
            Json,
            false,
        )
        .keep(MAC_KEEP)
        .extracts(&[&MacExtract]),
        row("arp", "show ip arp vrf all | json", Observation, Json, true)
            .keep(ARP_KEEP)
            .extracts(&[&ArpExtract]),
        row(
            RIB_IPV6,
            "show ipv6 route vrf all | json",
            Observation,
            Json,
            true,
        )
        .keep(ROUTE_KEEP)
        .extracts(&[&RouteExtract { ipv4: false }]),
        row(
            IPV6_NEIGHBORS,
            "show ipv6 neighbor vrf all | json",
            Observation,
            Json,
            true,
        )
        .volatile(ND_TIMES)
        .extracts(&[&NdExtract]),
        row(
            "vrf_interfaces",
            "show vrf interface | json",
            Observation,
            Json,
            false,
        ),
        row(
            "acl",
            "show ip access-lists | json",
            Configuration,
            Json,
            false,
        ),
        row(
            "trunks",
            "show interface trunk | json",
            Observation,
            Json,
            true,
        ),
        row("hsrp", "show hsrp all | json", Observation, Json, true),
        row("vrrp", "show vrrp detail | json", Observation, Json, true),
        row("vpc", "show vpc | json", Observation, Json, true),
        row("stp", "show spanning-tree | json", Observation, Json, true).keep(STP_KEEP),
        row(
            "nve_peers",
            "show nve peers | json",
            Observation,
            Json,
            true,
        )
        .volatile(TABLE_TIMES),
        row("nve_vnis", "show nve vni | json", Observation, Json, true).volatile(TABLE_TIMES),
        row(
            "nve_ir",
            "show nve vni ingress-replication | json",
            Observation,
            Json,
            true,
        )
        .volatile(IR_TIMES),
        row(
            "spanning_tree",
            "show spanning-tree",
            Observation,
            Text,
            true,
        ),
        row(
            "evpn_macs",
            "show l2route evpn mac all | json",
            Observation,
            Json,
            true,
        )
        .volatile(TABLE_TIMES),
        row(
            "evpn_mac_ips",
            "show l2route evpn mac-ip all | json",
            Observation,
            Json,
            true,
        )
        .volatile(TABLE_TIMES),
        row(
            "mroutes",
            "show ip mroute vrf all | json",
            Observation,
            Json,
            true,
        )
        .volatile(MROUTE_TIMES),
        row(
            "pim_neighbors",
            "show ip pim neighbor vrf all | json",
            Observation,
            Json,
            true,
        )
        .volatile(MROUTE_TIMES),
    ]
};

/// The section of the IPv6 route tables of all VRFs.
pub const RIB_IPV6: &str = "rib_ipv6";
/// The section of the IPv6 neighbour tables of all VRFs.
pub const IPV6_NEIGHBORS: &str = "ipv6_neighbors";

/// The section of the sessions of the global table, which the fetch reads
/// only when the switch refuses the form of all VRFs. Else the section is
/// absent.
pub const BGP_SESSIONS_DEFAULT: &str = "bgp_sessions_default";

/// The command of the sessions of all VRFs.
pub const BGP_SESSIONS_COMMAND: &str = "show bgp sessions vrf all | json";
/// The command of the sessions of the global table.
pub const BGP_SESSIONS_DEFAULT_COMMAND: &str = "show bgp sessions | json";

/// The command of a table of a neighbour in the unicast family of its
/// address, with the index of its direction in [`bgp::DIRECTIONS`].
pub fn bgp_route_command(vrf: &str, peer: IpAddr, direction: usize) -> String {
    let scope = if vrf == bgp::DEFAULT_VRF {
        String::new()
    } else {
        format!("vrf {vrf} ")
    };
    let family = if peer.is_ipv6() { "ipv6" } else { "ipv4" };
    format!(
        "show bgp {scope}{family} unicast neighbors {peer} {} | json",
        bgp::DIRECTIONS[direction]
    )
}

/// The times, the counters and the ports of a session row of
/// `show bgp sessions`. The keys are not confirmed on a device, so a
/// removal is used, not a keep list: the VRF, the address, the AS and the
/// state stay in the change hash.
const BGP_SESSION_TIMES: &[&str] = &[
    "/*/*/*/*/*/*/last*",
    "/*/*/*/*/*/*/*time*",
    "/*/*/*/*/*/*/*flap*",
    "/*/*/*/*/*/*/connections*",
    "/*/*/*/*/*/*/notification*",
    "/*/*/*/*/*/*/*port",
];

/// The times and the counters of the neighbour detail, in the neighbour
/// rows of one or of 2 levels of tables, and the table versions and the
/// prefix counts of the rows of the subsequent address families below
/// them. The keys are not confirmed on a device.
const BGP_NEIGHBOR_TIMES: &[&str] = &[
    "/*/*/*/*time*",
    "/*/*/*/*msg*",
    "/*/*/*/*bytes*",
    "/*/*/*/*sent*",
    "/*/*/*/*recv*",
    "/*/*/*/*rcvd*",
    "/*/*/*/*read*",
    "/*/*/*/*write*",
    "/*/*/*/*flap*",
    "/*/*/*/conns*",
    "/*/*/*/connections*",
    "/*/*/*/keepalive",
    "/*/*/*/*port",
    "/*/*/*/fd",
    "/*/*/*/*/*/*/*/*/*/*version*",
    "/*/*/*/*/*/*/*/*/*/pfx*",
    "/*/*/*/*/*/*/*time*",
    "/*/*/*/*/*/*/*msg*",
    "/*/*/*/*/*/*/*bytes*",
    "/*/*/*/*/*/*/*sent*",
    "/*/*/*/*/*/*/*recv*",
    "/*/*/*/*/*/*/*rcvd*",
    "/*/*/*/*/*/*/*read*",
    "/*/*/*/*/*/*/*write*",
    "/*/*/*/*/*/*/*flap*",
    "/*/*/*/*/*/*/conns*",
    "/*/*/*/*/*/*/connections*",
    "/*/*/*/*/*/*/keepalive",
    "/*/*/*/*/*/*/*port",
    "/*/*/*/*/*/*/fd",
    "/*/*/*/*/*/*/*/*/*/*/*/*/*version*",
    "/*/*/*/*/*/*/*/*/*/*/*/*/pfx*",
];

/// The table versions of the tables of the neighbours, at the levels of the
/// VRF, the address family and the subsequent address family of each
/// answer. The keys are not confirmed on a device.
const BGP_ROUTE_TIMES: &[&str] = &[
    "/*/*/*/answer/*version*",
    "/*/*/*/answer/*/*/*/*version*",
    "/*/*/*/answer/*/*/*/*/*/*/*version*",
    "/*/*/*/answer/*/*/*/*/*/*/*/*/*/*version*",
];

/// The BGP sections of a setting.
fn bgp_specs(capture: CaptureBgp) -> Vec<Spec> {
    use Class::Observation;
    use Format::Json;
    let mut out = Vec::new();
    if capture.sessions() {
        out.push(
            row(bgp::SESSIONS, BGP_SESSIONS_COMMAND, Observation, Json, true)
                .volatile(BGP_SESSION_TIMES),
        );
        out.push(
            row(
                BGP_SESSIONS_DEFAULT,
                BGP_SESSIONS_DEFAULT_COMMAND,
                Observation,
                Json,
                true,
            )
            .volatile(BGP_SESSION_TIMES),
        );
    }
    if capture.all() {
        out.push(
            row(
                bgp::NEIGHBORS,
                "show bgp vrf all neighbors | json",
                Observation,
                Json,
                true,
            )
            .volatile(BGP_NEIGHBOR_TIMES),
        );
        out.push(
            row(
                bgp::ROUTES,
                "show bgp [vrf <vrf>] <ipv4|ipv6> unicast neighbors <address> <direction> | json",
                Observation,
                Json,
                true,
            )
            .volatile(BGP_ROUTE_TIMES),
        );
    }
    out
}

/// The sections whose commands come from the answers of other sections.
const DERIVED: [&str; 2] = [BGP_SESSIONS_DEFAULT, bgp::ROUTES];

/// The command with `| json native` in place of a final `| json`.
fn native(command: &str) -> String {
    if command.ends_with("| json") {
        format!("{command} native")
    } else {
        command.to_string()
    }
}

/// The sections of an NX-OS switch with the BGP sections of the default
/// setting. With `native_json`, each JSON command ends with `| json native`.
pub fn sections(native_json: bool) -> Vec<SectionSpec> {
    sections_with(native_json, CaptureBgp::default())
}

/// The sections of an NX-OS switch with the BGP sections of a setting, in
/// the order of the fetch.
pub fn sections_with(native_json: bool, capture: CaptureBgp) -> Vec<SectionSpec> {
    let mut out: Vec<SectionSpec> = SPECS
        .iter()
        .copied()
        .chain(bgp_specs(capture))
        .map(|s| SectionSpec {
            name: s.name,
            command: if native_json {
                native(s.command)
            } else {
                s.command.to_string()
            },
            class: s.class,
            format: s.format,
            volatile: s.volatile,
            extracts: s.extracts,
            keep: s.keep,
            optional: s.optional,
        })
        .collect();
    out.extend(crate::ospf::nxos().into_iter().map(|s| SectionSpec {
        command: if native_json {
            native(&s.command)
        } else {
            s.command.clone()
        },
        ..s
    }));
    out.sort_by_key(|s| DERIVED.contains(&s.name));
    out
}

/// The neighbours of an answer of `show bgp sessions` after [`shape`]:
/// each `neighbor-id` that is an address, of each row of each VRF row. An
/// answer that is
/// not JSON gives [`TransportError::NotFound`].
fn json_peers(bytes: &[u8]) -> Result<BTreeSet<Peer>, TransportError> {
    let mut out = BTreeSet::new();
    let v = serde_json::from_slice::<Value>(bytes)
        .map_err(|e| TransportError::NotFound(format!("the session summary is not JSON: {e}")))?;
    for vr in rows(&v, "vrf") {
        let vrf = vrf(vr);
        for n in rows(vr, "neighbor") {
            if let Some(address) = text(n, "neighbor-id").and_then(|a| a.parse().ok()) {
                out.insert(Peer {
                    vrf: vrf.clone(),
                    address,
                });
            }
        }
    }
    Ok(out)
}

/// True for the error of a device that cannot be reached.
fn unreachable(e: &TransportError) -> bool {
    matches!(e, TransportError::Connect(_) | TransportError::Timeout)
}

/// Makes each `ROW_x` that is one object a list with that object, and each
/// `ROW_x` that is null an empty list.
pub fn rows_as_lists(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, c) in m.iter_mut() {
                if k.starts_with("ROW_") {
                    match c {
                        Value::Object(_) => *c = Value::Array(vec![c.take()]),
                        Value::Null => *c = Value::Array(Vec::new()),
                        _ => {}
                    }
                }
                rows_as_lists(c);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(rows_as_lists),
        _ => {}
    }
}

/// Puts a JSON answer in its one shape. An answer that is not JSON stays as
/// it is, and the section then fails alone.
fn shape(section: &mut RawSection) {
    if section.spec.format != Format::Json {
        return;
    }
    let Ok(bytes) = &section.result else { return };
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.is_empty() {
        section.result = Ok(b"{}".to_vec());
        return;
    }
    if text.trim_end_matches('.') == CDP_OFF {
        section.result = Err(TransportError::NotFound(CDP_OFF.into()));
        return;
    }
    if section.spec.name == "lldp"
        && matches!(
            text.trim_end_matches('.'),
            "% LLDP is not enabled" | "Note: LLDP not enabled"
        )
    {
        section.result = Err(TransportError::NotFound("LLDP not enabled".into()));
        return;
    }
    if let Ok(mut v) = serde_json::from_str::<Value>(text) {
        rows_as_lists(&mut v);
        let discovery = match section.spec.name {
            "lldp" => Some("nbor_detail"),
            "cdp" => Some("cdp_neighbor_brief_info"),
            _ => None,
        };
        if let Some(table) = discovery
            && !v.as_object().is_some_and(serde_json::Map::is_empty)
            && !v
                .get(format!("TABLE_{table}"))
                .and_then(|t| t.get(format!("ROW_{table}")))
                .is_some_and(Value::is_array)
        {
            // A malformed container cannot contradict a link. Keep a
            // valid array, even if individual rows need diagnostics.
            section.result = Err(TransportError::Command(format!("unreadable ROW_{table}")));
            return;
        }
        // A malformed container can disappear under the keep list.
        if (matches!(section.spec.name, "rib" | RIB_IPV6)
            && validate_rib(&v, section.spec.name == "rib").is_err())
            || (section.spec.name == "mac_table" && rib_rows(&v, "mac_address").is_err())
            || (section.spec.name == "interfaces" && rib_rows(&v, "interface").is_err())
        {
            section.spec.keep = &[];
        }
        section.result = Ok(v.to_string().into_bytes());
    }
}

impl Source for NxosSource {
    fn vendor(&self) -> Vendor {
        Vendor::Nxos
    }

    fn sections(&self, device: &Device) -> Vec<SectionSpec> {
        sections_with(self.native.contains(&device.id), device.capture_bgp)
    }

    /// Reads the sections of the static list. When the switch refuses the
    /// sessions of all VRFs, the fetch then reads the sessions of the
    /// global table, [`BGP_SESSIONS_DEFAULT`]. Then it reads the 3 tables
    /// of each neighbour of the first of the 2 sessions sections whose
    /// answer is JSON. A failed, absent or unreadable answer of the
    /// sessions makes the section of the tables absent, except a
    /// connect error or a timeout, which the section takes as its error, as
    /// it does when each of its commands ends in one.
    fn fetch<'a>(
        &'a self,
        device: &'a Device,
        timeouts: Timeouts,
    ) -> BoxFuture<'a, Vec<RawSection>> {
        Box::pin(async move {
            let serial = self.ssh.serial(device);
            let banner_each = self.ssh.banner_each_command(device);
            let native_json = self.native.contains(&device.id);
            let read = |command: String| -> BoxFuture<'a, _> {
                let ssh = self.ssh.clone();
                Box::pin(async move { ssh.run(device, &command).await })
            };
            let (fixed, derived): (Vec<SectionSpec>, Vec<SectionSpec>) = self
                .sections(device)
                .into_iter()
                .partition(|s| !DERIVED.contains(&s.name));
            let mut out = fetch_sections(fixed, timeouts, serial, read).await;
            RULES.apply(&mut out, banner_each);
            out.iter_mut().for_each(shape);
            for spec in derived {
                let result = if spec.name == BGP_SESSIONS_DEFAULT {
                    let all = out.iter().find(|s| s.spec.name == bgp::SESSIONS);
                    match all.map(|s| &s.result) {
                        Some(Err(TransportError::NotFound(_))) => {
                            let mut a =
                                fetch_sections(vec![spec.clone()], timeouts, serial, read).await;
                            RULES.apply(&mut a, banner_each);
                            a.iter_mut().for_each(shape);
                            a.remove(0).result
                        }
                        Some(Err(e)) if unreachable(e) => Err(e.clone()),
                        _ => Err(TransportError::NotFound(
                            "not sent: the sessions of all VRFs did not refuse".into(),
                        )),
                    }
                } else {
                    let peers = [bgp::SESSIONS, BGP_SESSIONS_DEFAULT]
                        .iter()
                        .filter_map(|n| out.iter().find(|s| s.spec.name == *n))
                        .map(|s| {
                            s.result
                                .as_deref()
                                .map_err(Clone::clone)
                                .and_then(json_peers)
                        })
                        .reduce(|a, b| match (&a, &b) {
                            (Ok(_), _) => a,
                            (_, Ok(_)) => b,
                            (Err(e), _) if unreachable(e) => a,
                            _ => b,
                        })
                        .unwrap_or_else(|| {
                            Err(TransportError::NotFound("the sessions are not read".into()))
                        });
                    bgp::stream::json(
                        &spec,
                        peers,
                        |v, a, d| {
                            let c = bgp_route_command(v, a, d);
                            if native_json { native(&c) } else { c }
                        },
                        timeouts,
                        serial,
                        read,
                        |answer| {
                            // NX-OS JSON never strips a common head.
                            RULES.apply(std::slice::from_mut(answer), false);
                            shape(answer);
                        },
                    )
                    .await
                };
                out.push(RawSection { spec, result });
            }
            out
        })
    }
}
fn json(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}

/// The rows of the top table of an answer. `{}` is an empty table. An
/// answer with other members and no `TABLE_t` has another shape, and the
/// extract fails, so that an unknown answer is not read as an empty table.
fn top_rows<'v>(v: &'v Value, table: &str) -> Result<&'v [Value], String> {
    let m = v.as_object().ok_or("the answer is not a JSON object")?;
    if m.is_empty() {
        return Ok(&[]);
    }
    if !m.contains_key(&format!("TABLE_{table}")) {
        return Err(format!("the answer has no TABLE_{table}"));
    }
    if table == "interface" {
        return rib_rows(v, table);
    }
    Ok(rows(v, table))
}

/// The rows of a table: `TABLE_t` then `ROW_t`, a list after [`shape`].
fn rows<'v>(v: &'v Value, table: &str) -> &'v [Value] {
    v.get(format!("TABLE_{table}"))
        .and_then(|t| t.get(format!("ROW_{table}")))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// A text field. NX-OS prints numbers as strings or as numbers.
fn text(r: &Value, key: &str) -> Option<String> {
    match r.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn first(r: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| text(r, k))
}

fn number(r: &Value, keys: &[&str]) -> Option<u64> {
    first(r, keys).and_then(|s| s.trim().parse().ok())
}

fn cell(s: Option<String>) -> Cell {
    s.map_or(Cell::Null, Cell::Str)
}

/// A MAC address in the form `00:00:5e:00:53:01`. NX-OS prints
/// `0000.5e00.5301`. A text that is not a MAC address gives `None`.
pub fn mac(s: &str) -> Option<String> {
    let hex: String = s.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12
        || s.chars()
            .any(|c| !c.is_ascii_hexdigit() && !".:-".contains(c))
    {
        return None;
    }
    let hex = hex.to_ascii_lowercase();
    Some(
        (0..6)
            .map(|i| &hex[2 * i..2 * i + 2])
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// The prefix length of a mask: a length or a dotted mask.
fn mask_len(mask: &str) -> Option<u8> {
    let mask = mask.trim().trim_start_matches('/');
    if let Ok(n) = mask.parse::<u8>() {
        return (n <= 32).then_some(n);
    }
    let a: std::net::Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(a);
    let n = bits.leading_ones();
    (bits.checked_shl(n).unwrap_or(0) == 0).then(|| u8::try_from(n).expect("at most 32"))
}

struct LinkExtract;
struct AddrExtract;
struct SpeedExtract;
struct RouteExtract {
    ipv4: bool,
}
struct MacExtract;
struct ArpExtract;
struct NdExtract;

impl Extract for LinkExtract {
    fn table(&self) -> &'static TableSchema {
        &LINKS
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        top_rows(&v, "interface")?
            .iter()
            .map(|r| {
                let name = text(r, "interface").ok_or("an interface has no name")?;
                let mut status = rsim_store::transport::NxosLink::default();
                status.observe(r);
                let oper = match status.oper {
                    rsim_store::transport::Observation::Known(up) => {
                        Some(if up { "up" } else { "down" }.to_owned())
                    }
                    rsim_store::transport::Observation::Missing => {
                        first(r, &["state", "svi_line_proto"])
                    }
                    rsim_store::transport::Observation::Conflict => None,
                };
                let parent = name.split_once('.').map(|(p, _)| p.to_string());
                let vlan = name
                    .strip_prefix("Vlan")
                    .and_then(|n| n.parse::<u64>().ok());
                Ok(vec![
                    Cell::Str(name.clone()),
                    cell(first(r, &["eth_hw_addr", "svi_mac"]).and_then(|m| mac(&m))),
                    number(r, &["eth_mtu", "svi_mtu"]).map_or(Cell::Null, Cell::U64),
                    status.admin.value().map_or(Cell::Null, Cell::Bool),
                    cell(oper),
                    cell(parent),
                    vlan.map_or(Cell::Null, Cell::U64),
                ])
            })
            .collect()
    }
}

impl Extract for AddrExtract {
    fn table(&self) -> &'static TableSchema {
        &ADDRESSES
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        let mut out = Vec::new();
        for r in top_rows(&v, "interface")? {
            let name = text(r, "interface").ok_or("an interface has no name")?;
            for (a, m) in [
                ("eth_ip_addr", "eth_ip_mask"),
                ("svi_ip_addr", "svi_ip_mask"),
            ] {
                if let (Some(addr), Some(mask)) = (text(r, a), text(r, m)) {
                    let len = mask_len(&mask)
                        .ok_or_else(|| format!("{name}: the mask {mask} is not valid"))?;
                    out.push(vec![
                        Cell::Str(name.clone()),
                        Cell::Str(format!("{addr}/{len}")),
                    ]);
                }
            }
        }
        Ok(out)
    }
}

/// The speed in Mbit/s of `1000 Mb/s` or `10 Gb/s`. `auto-speed` and other
/// texts give `None`.
fn mbps(s: &str) -> Option<u64> {
    let mut w = s.split_whitespace();
    let n: u64 = w.next()?.parse().ok()?;
    match w.next()? {
        "Mb/s" => Some(n),
        "Gb/s" => Some(n * 1000),
        _ => None,
    }
}

impl Extract for SpeedExtract {
    fn table(&self) -> &'static TableSchema {
        &LINK_SPEEDS
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        top_rows(&v, "interface")?
            .iter()
            .filter(|r| r.get("eth_speed").is_some() || r.get("eth_duplex").is_some())
            .map(|r| {
                let name = text(r, "interface").ok_or("an interface has no name")?;
                let duplex = text(r, "eth_duplex").filter(|d| d == "full" || d == "half");
                Ok(vec![
                    Cell::Str(name),
                    text(r, "eth_speed")
                        .and_then(|s| mbps(&s))
                        .map_or(Cell::Null, Cell::U64),
                    cell(duplex),
                ])
            })
            .collect()
    }
}

/// The VRF of a row: `vrf-name-out`, with `default` for an empty name.
fn vrf(r: &Value) -> String {
    text(r, "vrf-name-out")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "default".into())
}

fn selected_path(path: &Value) -> bool {
    text(path, "ubest").is_none_or(|b| b.eq_ignore_ascii_case("true") || b == "1")
}

fn path_problem(prefix: &Value) -> Option<String> {
    let paths = rows(prefix, "path");
    if (prefix.get("TABLE_path").is_some() && !prefix["TABLE_path"]["ROW_path"].is_array())
        || paths.iter().any(|path| !path.is_object())
    {
        return Some("unreadable ROW_path".into());
    }
    let expected = number(prefix, &["ucast-nhops"])?;
    let count = paths.iter().filter(|p| selected_path(p)).count();
    (expected > count as u64)
        .then(|| format!("ucast-nhops {expected}, selected ROW_path count {count}"))
}

fn rib_rows<'a>(parent: &'a Value, table: &str) -> Result<&'a [Value], String> {
    let Some(container) = parent.get(format!("TABLE_{table}")) else {
        return Ok(&[]);
    };
    container
        .get(format!("ROW_{table}"))
        .and_then(Value::as_array)
        .filter(|list| list.iter().all(Value::is_object))
        .map(Vec::as_slice)
        .ok_or_else(|| format!("unreadable ROW_{table}"))
}

fn route_prefix(row: &Value) -> Option<&str> {
    let prefix = row.get("ipprefix")?.as_str()?;
    let Some((address, len)) = prefix.split_once('/') else {
        return prefix.parse::<IpAddr>().ok().map(|_| prefix);
    };
    let len = len.parse::<u8>().ok()?;
    let (bits, zeros) = match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => (32, ip.to_bits().trailing_zeros()),
        IpAddr::V6(ip) => (128, ip.to_bits().trailing_zeros()),
    };
    (len <= bits && u32::from(bits - len) <= zeros).then_some(prefix)
}

/// A command selects a single family. Older replies omit the marker,
/// but a contradictory marker cannot establish even an empty table.
fn family_matches(af: &Value, ipv4: bool) -> bool {
    let name = if ipv4 { "ipv4" } else { "ipv6" };
    af.get("addrf")
        .is_none_or(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(name)))
}

fn validate_rib(v: &Value, ipv4: bool) -> Result<(), String> {
    top_rows(v, "vrf")?;
    for vr in rib_rows(v, "vrf")? {
        for af in rib_rows(vr, "addrf")? {
            if !family_matches(af, ipv4) {
                return Err(format!("VRF {}: unexpected route address family", vrf(vr)));
            }
            for p in rib_rows(af, "prefix")? {
                let prefix = route_prefix(p)
                    .ok_or_else(|| format!("vrf {}: a route has no prefix", vrf(vr)))?;
                if prefix.contains(':') == ipv4 {
                    return Err(format!(
                        "VRF {}, route {prefix}: unexpected address family",
                        vrf(vr)
                    ));
                }
                if let Some(why) = path_problem(p) {
                    return Err(format!("VRF {}, route {prefix}: {why}", vrf(vr)));
                }
            }
        }
    }
    Ok(())
}

impl Extract for RouteExtract {
    fn table(&self) -> &'static TableSchema {
        &ROUTES
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        route_rows(bytes, false, self.ipv4)
    }

    fn partial_rows(&self, bytes: &[u8]) -> Option<Vec<Row>> {
        route_rows(bytes, true, self.ipv4).ok()
    }
}

/// One row for each path. A path with `ubest` false is not selected; a
/// path with no `ubest` is selected. The next hop is kept as NX-OS
/// prints it, also with a `%vrf` suffix of a next hop in another VRF.
/// The kind and the `active` flag of the next hop are null.
fn route_rows(bytes: &[u8], partial: bool, ipv4: bool) -> Result<Vec<Row>, String> {
    let v = json(bytes)?;
    if !partial {
        validate_rib(&v, ipv4)?;
    }
    let mut out = Vec::new();
    for vr in top_rows(&v, "vrf")? {
        let vrf = vrf(vr);
        for af in rows(vr, "addrf") {
            if !family_matches(af, ipv4) {
                continue;
            }
            for p in rows(af, "prefix") {
                let Some(prefix) = route_prefix(p) else {
                    continue;
                };
                if partial && (prefix.contains(':') == ipv4 || path_problem(p).is_some()) {
                    continue;
                }
                for path in rows(p, "path") {
                    let selected = selected_path(path);
                    out.push(vec![
                        Cell::Str(vrf.clone()),
                        Cell::Str(prefix.to_string()),
                        Cell::Str(text(path, "clientname").unwrap_or_else(|| "unknown".into())),
                        Cell::Bool(selected),
                        number(path, &["pref"]).map_or(Cell::Null, Cell::U64),
                        number(path, &["metric"]).map_or(Cell::Null, Cell::U64),
                        cell(text(path, "ipnexthop")),
                        cell(text(path, "ifname")),
                        Cell::Null,
                        Cell::Null,
                    ]);
                }
            }
        }
    }
    Ok(out)
}

impl Extract for MacExtract {
    fn table(&self) -> &'static TableSchema {
        &MAC_TABLE
    }

    /// An entry with the VLAN `-`, such as the MAC address of the router,
    /// gives no row.
    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        let mut out = Vec::new();
        top_rows(&v, "mac_address")?;
        for r in rib_rows(&v, "mac_address")? {
            let Some(vlan) = text(r, "disp_vlan").and_then(|x| x.trim().parse::<u64>().ok()) else {
                continue;
            };
            let raw = text(r, "disp_mac_addr").ok_or("a MAC entry has no address")?;
            let addr = mac(&raw).ok_or_else(|| format!("{raw} is not a MAC address"))?;
            out.push(vec![
                Cell::U64(vlan),
                Cell::Str(addr),
                cell(text(r, "disp_port").filter(|p| !p.is_empty())),
                cell(text(r, "disp_type")),
            ]);
        }
        Ok(out)
    }
}

impl Extract for ArpExtract {
    fn table(&self) -> &'static TableSchema {
        &NEIGHBOURS
    }

    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        let mut out = Vec::new();
        for vr in top_rows(&v, "vrf")? {
            for r in rows(vr, "adj") {
                let (Some(interface), Some(ip)) = (text(r, "intf-out"), text(r, "ip-addr-out"))
                else {
                    return Err("an ARP entry has no interface or address".into());
                };
                out.push(vec![
                    Cell::Str(interface),
                    Cell::Str(ip),
                    cell(text(r, "mac").and_then(|m| mac(&m))),
                    Cell::Null,
                ]);
            }
        }
        Ok(out)
    }
}

impl Extract for NdExtract {
    fn table(&self) -> &'static TableSchema {
        &NEIGHBOURS
    }

    /// One row for each neighbour of each VRF row: the rows of `TABLE_adj`
    /// below each `TABLE_afi` row, else below the VRF row. The address is
    /// `ipv6-addr`, else `ip-addr-out`.
    fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
        let v = json(bytes)?;
        let mut out = Vec::new();
        for vr in top_rows(&v, "vrf")? {
            let families = rows(vr, "afi");
            let holders: Vec<&Value> = if families.is_empty() {
                vec![vr]
            } else {
                families.iter().collect()
            };
            for h in holders {
                for r in rows(h, "adj") {
                    let (Some(interface), Some(ip)) =
                        (text(r, "intf-out"), first(r, &["ipv6-addr", "ip-addr-out"]))
                    else {
                        return Err("an IPv6 neighbour has no interface or address".into());
                    };
                    let ip: std::net::Ipv6Addr = ip
                        .parse()
                        .map_err(|_| format!("{ip} is not an IPv6 address"))?;
                    out.push(vec![
                        Cell::Str(interface),
                        Cell::Str(ip.to_string()),
                        cell(text(r, "mac").and_then(|m| mac(&m))),
                        Cell::Null,
                    ]);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_mac_container() {
        assert!(
            MacExtract
                .rows(br#"{"TABLE_mac_address":{"ROW_mac_address":"truncated"}}"#)
                .is_err()
        );
        assert!(
            MacExtract
                .rows(br#"{"TABLE_mac_address":{"ROW_mac_address":[1]}}"#)
                .is_err()
        );
        assert!(MacExtract.rows(b"{}").unwrap().is_empty());
    }

    #[test]
    fn the_ipv6_neighbours_read_with_and_with_no_family_rows() {
        let adj = r#"{"ROW_adj":[{"intf-out":"Ethernet1/49","ipv6-addr":"2001:DB8:1::1","time-stamp":"00:04:12","mac":"0000.5e00.5301"}]}"#;
        for answer in [
            format!(
                r#"{{"TABLE_vrf":{{"ROW_vrf":[{{"vrf-name-out":"default","TABLE_afi":{{"ROW_afi":[{{"afi":"ipv6","TABLE_adj":{adj}}}]}}}}]}}}}"#
            ),
            format!(
                r#"{{"TABLE_vrf":{{"ROW_vrf":[{{"vrf-name-out":"default","TABLE_adj":{adj}}}]}}}}"#
            ),
        ] {
            let rows = NdExtract.rows(answer.as_bytes()).unwrap();
            assert_eq!(
                rows,
                [vec![
                    Cell::Str("Ethernet1/49".into()),
                    Cell::Str("2001:db8:1::1".into()),
                    Cell::Str("00:00:5e:00:53:01".into()),
                    Cell::Null,
                ]]
            );
        }
        assert_eq!(NdExtract.rows(b"{}").unwrap(), Vec::<Row>::new());
        let bad = r#"{"TABLE_vrf":{"ROW_vrf":[{"TABLE_adj":{"ROW_adj":[{"intf-out":"Ethernet1/1","ipv6-addr":"192.0.2.1"}]}}]}}"#;
        assert!(NdExtract.rows(bad.as_bytes()).is_err());
    }

    #[test]
    fn the_command_of_a_table_has_the_family_of_the_neighbour_address() {
        assert_eq!(
            bgp_route_command("default", "192.0.2.2".parse().unwrap(), 1),
            "show bgp ipv4 unicast neighbors 192.0.2.2 routes | json"
        );
        assert_eq!(
            bgp_route_command("RED", "2001:db8::2".parse().unwrap(), 0),
            "show bgp vrf RED ipv6 unicast neighbors 2001:db8::2 received-routes | json"
        );
    }

    #[test]
    fn a_single_row_becomes_a_list() {
        let mut v: Value = serde_json::from_str(
            r#"{"TABLE_vrf":{"ROW_vrf":{"vrf-name-out":"default","TABLE_adj":{"ROW_adj":null}}}}"#,
        )
        .unwrap();
        rows_as_lists(&mut v);
        assert_eq!(
            v,
            serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_adj":{"ROW_adj":[]}}]}})
        );
    }

    #[test]
    fn macs_masks_and_speeds_read() {
        assert_eq!(mac("0000.5E00.5301").as_deref(), Some("00:00:5e:00:53:01"));
        assert_eq!(
            mac("00:00:5e:00:53:01").as_deref(),
            Some("00:00:5e:00:53:01")
        );
        assert_eq!(mac("-"), None);
        assert_eq!(mask_len("24"), Some(24));
        assert_eq!(mask_len("255.255.255.0"), Some(24));
        assert_eq!(mask_len("255.0.255.0"), None);
        assert_eq!(mbps("10 Gb/s"), Some(10_000));
        assert_eq!(mbps("1000 Mb/s"), Some(1000));
        assert_eq!(mbps("auto-speed"), None);
    }

    #[test]
    fn native_json_changes_only_json_commands() {
        let s = sections(true);
        assert_eq!(s[0].command, "show running-config");
        assert_eq!(s[1].command, "show version | json native");
        let names: BTreeSet<&str> = s.iter().map(|x| x.name).collect();
        assert_eq!(names.len(), s.len(), "the section names are unique");
    }
}
