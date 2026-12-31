//! The IOS XR source: read-only `show` commands over SSH, each answer as
//! text. The commands of IPv4 are the commands of the HST collector, which
//! has not run against a live IOS XR router; they are not confirmed on a
//! device.
//!
//! The BGP sections follow the setting of the device, [`CaptureBgp`]: the
//! session summary of the global table and of each VRF of the `router bgp`
//! block, for IPv4 unicast and for IPv6 unicast, and with `all` the
//! neighbour detail and the tables of each neighbour in the unicast family
//! of its address.
//!
//! The IPv6 sections are not commands of the HST collector and are not
//! confirmed on a device: the route tables `rib_ipv6`, the neighbour tables
//! `ipv6_neighbors`, the summaries `bgp_sessions_ipv6` and
//! `bgp_vrf_sessions_ipv6`, and the `ipv6 unicast` tables of a neighbour.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use rsim_store::{Class, Format};

use crate::bgp::{self, CaptureBgp};
use crate::cli::CliRules;
use crate::ospf;
use crate::{BoxFuture, Device, RawSection, SectionSpec, Source, Ssh, Timeouts, Vendor};

/// The CLI rules of IOS XR: the Cisco rules.
pub const RULES: CliRules = CliRules::CISCO;

/// The setup commands of a shell on IOS XR.
pub const SHELL_SETUP: [&str; 2] = ["terminal length 0", "terminal width 512"];

/// IOS XR prints the time of the command before each answer, for example
/// `Tue Nov 17 20:52:43.123 UTC`. Each list of volatile parts starts with
/// these line starts.
macro_rules! volatile {
    ($($p:expr),* $(,)?) => {
        &["Mon ", "Tue ", "Wed ", "Thu ", "Fri ", "Sat ", "Sun ", $($p),*]
    };
}

/// The ages of a route, an ARP entry or a timer: `00:01:23`, `1d02h`,
/// `3w2d` and `1y2w`.
macro_rules! ages {
    ($($p:expr),* $(,)?) => {
        volatile!["~#:#:#", "~#d#h", "~#w#d", "~#y#w", "~#h#m", $($p),*]
    };
}

const CONFIG: &[&str] = volatile![
    "Building configuration",
    "!! IOS XR Configuration",
    "!! Last configuration change",
];
const VERSION: &[&str] = volatile!["=*uptime is", "System uptime"];
/// The counters, the rates, the load and reliability and the times of the
/// last packets.
const INTERFACES: &[&str] = volatile![
    "=# ",
    "reliability ",
    "Reliability ",
    "Received ",
    "Output ",
    "Last link flapped",
    "Last input",
    "Last clearing",
];
const LLDP: &[&str] = volatile!["Time remaining", "Age:"];
const CDP: &[&str] = volatile!["Holdtime"];
const AGES: &[&str] = ages![];
const HSRP: &[&str] = ages![
    "Next hello",
    "Last state change",
    "Last coup",
    "Last resign"
];
const TIME: &[&str] = volatile![];
/// The age of an IPv6 neighbour is a number of seconds.
const ND: &[&str] = ages!["^VRF: *", "~#"];

/// The section of the IPv6 route tables of all VRFs.
pub const RIB_IPV6: &str = "rib_ipv6";
/// The section of the IPv6 neighbour tables of all VRFs.
pub const IPV6_NEIGHBORS: &str = "ipv6_neighbors";

/// One section of the static list: the name, the command, the class,
/// whether a device can refuse it and the volatile parts.
type Spec = (
    &'static str,
    &'static str,
    Class,
    bool,
    &'static [&'static str],
);

const SPECS: &[Spec] = {
    use Class::{Configuration, Observation};
    &[
        (
            "config",
            "show running-config",
            Configuration,
            false,
            CONFIG,
        ),
        ("version", "show version", Configuration, false, VERSION),
        (
            "interfaces",
            "show interfaces",
            Observation,
            false,
            INTERFACES,
        ),
        (
            "lldp",
            "show lldp neighbors detail",
            Observation,
            true,
            LLDP,
        ),
        ("cdp", "show cdp neighbors detail", Observation, true, CDP),
        ("bundle_members", "show bundle", Observation, true, TIME),
        ("vrfs", "show vrf all detail", Configuration, false, TIME),
        ("rib", "show route vrf all ipv4", Observation, false, AGES),
        ("arp", "show arp vrf all", Observation, true, AGES),
        (RIB_IPV6, "show route vrf all ipv6", Observation, true, AGES),
        (
            IPV6_NEIGHBORS,
            "show ipv6 neighbors vrf all",
            Observation,
            true,
            ND,
        ),
        ("inventory", "show inventory", Configuration, true, TIME),
        ("hsrp", "show hsrp", Observation, true, HSRP),
        ("vrrp", "show vrrp", Observation, true, TIME),
    ]
};

/// The section of the session summary of each VRF of the BGP process. Each
/// answer follows a line `VRF: <name>`, and a VRF whose command fails has
/// the line `VRF: <name> failed`.
pub const BGP_VRF_SESSIONS: &str = "bgp_vrf_sessions";

/// The section of the neighbour detail of the VRFs.
pub const BGP_VRF_NEIGHBORS: &str = "bgp_vrf_neighbors";

/// The command of the session summary of the global table.
pub const BGP_SESSIONS_COMMAND: &str = "show bgp summary";

/// The command of the session summary of a VRF.
pub fn bgp_vrf_sessions_command(vrf: &str) -> String {
    format!("show bgp vrf {vrf} ipv4 unicast summary")
}

/// The command of the IPv6 unicast session summary of the global table.
pub const BGP_SESSIONS_IPV6_COMMAND: &str = "show bgp ipv6 unicast summary";

/// The command of the IPv6 unicast session summary of a VRF.
pub fn bgp_vrf_sessions_ipv6_command(vrf: &str) -> String {
    format!("show bgp vrf {vrf} ipv6 unicast summary")
}

/// The keyword of each direction of [`bgp::DIRECTIONS`] in a command.
const DIRECTION_WORDS: [&str; 3] = ["received routes", "routes", "advertised-routes"];

/// The command of a table of a neighbour in the unicast family of its
/// address, with the index of its direction in [`bgp::DIRECTIONS`].
pub fn bgp_route_command(vrf: &str, peer: IpAddr, direction: usize) -> String {
    let scope = match (peer.is_ipv6(), vrf == bgp::DEFAULT_VRF) {
        (false, true) => String::new(),
        (false, false) => format!("vrf {vrf} ipv4 unicast "),
        (true, true) => "ipv6 unicast ".to_string(),
        (true, false) => format!("vrf {vrf} ipv6 unicast "),
    };
    format!(
        "show bgp {scope}neighbors {peer} {}",
        DIRECTION_WORDS[direction]
    )
}

/// The numbers and the ages of a session summary: the table versions, the
/// message counters, the queues, the prefix counts and the up and down
/// times. The change hash covers addresses, AS numbers and state words.
const BGP_COUNTERS: &[&str] = volatile![
    "^VRF: *",
    "^BGP router identifier * local AS number *",
    // Address, version or speaker, and remote AS. IPv6 can wrap after the address.
    "^*.* # *",
    "^*:* # *",
    "^# #",
    "~#",
    "~#/#",
    "~#:#:#",
    "~#d#h",
    "~#w#d",
    "~#y#w",
    "~#h#m"
];
/// The numbers, the times and the ages of the neighbour detail, also with a
/// fraction of a second or a final `;`.
const BGP_NEIGHBORS: &[&str] = volatile![
    "^VRF: *",
    "^BGP neighbor is * remote AS *",
    "~#",
    "~#/#",
    "~#;",
    "~#.",
    "~#:#:#",
    "~#:#:#.#",
    "~#d#h",
    "~#w#d",
    "~#y#w",
    "~#h#m",
];
/// The table versions of a table of a neighbour.
const BGP_ROUTES: &[&str] = volatile![
    "Table ID:",
    "BGP main routing table version",
    "BGP NSR",
    "BGP table version",
];

/// The sections of an IOS XR router with the BGP sections of the default
/// setting. A text answer keeps its raw bytes; the change hash leaves out
/// the volatile parts.
pub fn sections() -> Vec<SectionSpec> {
    sections_with(CaptureBgp::default())
}

fn text(
    name: &'static str,
    command: &str,
    class: Class,
    optional: bool,
    volatile: &'static [&'static str],
) -> SectionSpec {
    SectionSpec {
        name,
        command: command.to_string(),
        class,
        format: Format::Text,
        volatile,
        extracts: &[],
        keep: &[],
        optional,
    }
}

/// The sections of an IOS XR router with the BGP sections of a setting, in
/// the order of the fetch.
pub fn sections_with(capture: CaptureBgp) -> Vec<SectionSpec> {
    use Class::Observation;
    let mut out: Vec<SectionSpec> = SPECS
        .iter()
        .map(|(name, command, class, optional, volatile)| {
            text(name, command, *class, *optional, volatile)
        })
        .collect();
    if capture.sessions() {
        out.push(text(
            bgp::SESSIONS,
            BGP_SESSIONS_COMMAND,
            Observation,
            true,
            BGP_COUNTERS,
        ));
        out.push(text(
            BGP_VRF_SESSIONS,
            "show bgp vrf <name> ipv4 unicast summary",
            Observation,
            true,
            BGP_COUNTERS,
        ));
        out.push(text(
            bgp::SESSIONS_IPV6,
            BGP_SESSIONS_IPV6_COMMAND,
            Observation,
            true,
            BGP_COUNTERS,
        ));
        out.push(text(
            bgp::VRF_SESSIONS_IPV6,
            "show bgp vrf <name> ipv6 unicast summary",
            Observation,
            true,
            BGP_COUNTERS,
        ));
    }
    if capture.all() {
        out.push(text(
            bgp::NEIGHBORS,
            "show bgp neighbors",
            Observation,
            true,
            BGP_NEIGHBORS,
        ));
        out.push(text(
            BGP_VRF_NEIGHBORS,
            "show bgp vrf all neighbors",
            Observation,
            true,
            BGP_NEIGHBORS,
        ));
        out.push(text(
            bgp::ROUTES,
            "show bgp [vrf <vrf>] [<ipv4|ipv6> unicast] neighbors <address> <direction>",
            Observation,
            true,
            BGP_ROUTES,
        ));
    }
    out.extend(crate::ospf::iosxr());
    out.sort_by_key(|s| DERIVED.contains(&s.name));
    out
}

/// The sections whose commands come from the answers of other sections.
const DERIVED: [&str; 3] = [BGP_VRF_SESSIONS, bgp::VRF_SESSIONS_IPV6, bgp::ROUTES];

/// Reads an IOS XR router.
pub struct IosxrSource {
    ssh: Arc<dyn Ssh>,
}

impl IosxrSource {
    pub fn new(ssh: Arc<dyn Ssh>) -> IosxrSource {
        IosxrSource { ssh }
    }
}

impl Source for IosxrSource {
    fn vendor(&self) -> Vendor {
        Vendor::Iosxr
    }

    fn sections(&self, device: &Device) -> Vec<SectionSpec> {
        sections_with(device.capture_bgp)
    }

    /// Reads the sections of the static list, then the IPv4 and the IPv6
    /// session summary of each VRF of the `router bgp` block of the running
    /// config in name order, then the 3 tables of each neighbour of the
    /// session summaries. A failed or absent running config makes the section
    /// [`BGP_VRF_SESSIONS`] absent, and a failed or absent summary of the
    /// global table makes the section of the tables absent, except a
    /// connect error or a timeout, which the section takes as its error, as
    /// it does when each of its commands ends in one.
    fn fetch<'a>(
        &'a self,
        device: &'a Device,
        timeouts: Timeouts,
    ) -> BoxFuture<'a, Vec<RawSection>> {
        Box::pin(async move {
            let read = |command: String| -> BoxFuture<'a, _> {
                let ssh = self.ssh.clone();
                Box::pin(async move { ssh.run(device, &command).await })
            };
            let mut out = bgp::fetch_text(
                self.sections(device),
                &DERIVED,
                &RULES,
                self.ssh.banner_each_command(device),
                timeouts,
                self.ssh.serial(device),
                read,
                |spec, view| match spec.name {
                    BGP_VRF_SESSIONS => {
                        bgp::vrf_session_plan(view, bgp_vrfs, bgp_vrf_sessions_command)
                    }
                    bgp::VRF_SESSIONS_IPV6 => {
                        bgp::vrf_session_plan(view, bgp_vrfs, bgp_vrf_sessions_ipv6_command)
                    }
                    _ => bgp::text_route_plan(view, BGP_VRF_SESSIONS, bgp_route_command),
                },
            )
            .await;
            let Ok(config) = bgp::text_of(&out, "config") else {
                return out;
            };
            let (v2, v3) = ospf_vrfs(&config);
            if v2.is_empty() && v3.is_empty() {
                return out;
            }
            // IOS XR excludes the default VRF from "vrf all". Keep
            // the default reads, including their original bytes when no
            // named process exists. A named response needs its command
            // scope even when the process header omits the VRF.
            let vrfs = |name| if ospf::V2.contains(&name) { &v2 } else { &v3 };
            let specs: Vec<_> = ospf::iosxr()
                .into_iter()
                .filter(|s| !vrfs(s.name).is_empty())
                .collect();
            let derived: Vec<_> = specs.iter().map(|s| s.name).collect();
            let named = bgp::fetch_text(
                specs,
                &derived,
                &RULES,
                self.ssh.banner_each_command(device),
                timeouts,
                self.ssh.serial(device),
                read,
                |spec, _| {
                    let prefix = if ospf::V2.contains(&spec.name) {
                        "show ospf"
                    } else {
                        "show ospfv3"
                    };
                    bgp::Plan {
                        parts: Ok(vrfs(spec.name)
                            .iter()
                            .map(|name| bgp::Part {
                                head: name.clone(),
                                command: spec.command.replacen(
                                    prefix,
                                    &format!("{prefix} vrf {name}"),
                                    1,
                                ),
                            })
                            .collect()),
                        what: "the OSPF config",
                        line: "OSPF VRF: ",
                    }
                },
            )
            .await;
            for named_section in named {
                let base = out
                    .iter_mut()
                    .find(|raw| raw.spec.name == named_section.spec.name)
                    .expect("OSPF default command");
                let scopes = vrfs(base.spec.name);
                if base.result.is_err() && named_section.result.is_err() {
                    continue;
                }
                let mut bytes = Vec::new();
                match &base.result {
                    Ok(answer) => {
                        bytes.extend_from_slice(b"OSPF VRF: default\n");
                        bytes.extend_from_slice(answer);
                        if !bytes.ends_with(b"\n") {
                            bytes.push(b'\n');
                        }
                    }
                    // An XR process may consist solely of VRF stanzas.
                    Err(crate::TransportError::NotFound(_)) => {}
                    Err(_) => bytes.extend_from_slice(b"OSPF VRF: default failed\n"),
                }
                match named_section.result {
                    Ok(answers) => bytes.extend(answers),
                    Err(_) => {
                        for vrf in scopes {
                            bytes.extend_from_slice(format!("OSPF VRF: {vrf} failed\n").as_bytes());
                        }
                    }
                }
                base.result = Ok(bytes);
            }
            out
        })
    }
}

/// Restrict discovery to the direct VRF children of each process.
/// A repeated name in two processes requires one read for that VRF.
fn ospf_vrfs(config: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut v2, mut v3) = (BTreeSet::new(), BTreeSet::new());
    let mut process = None;
    for line in config.lines() {
        if !line.starts_with(' ') {
            let mut words = line.split_whitespace();
            process = match (words.next(), words.next()) {
                (Some("router"), Some("ospf")) => Some(false),
                (Some("router"), Some("ospfv3")) => Some(true),
                _ => None,
            };
        } else if let Some(ipv6) = process
            && let Some(name) = line.trim_end().strip_prefix(" vrf ")
            && !matches!(name, "" | "all" | "default")
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':'))
        {
            let set = if ipv6 { &mut v3 } else { &mut v2 };
            set.insert(name.to_string());
        }
    }
    (v2, v3)
}

/// The VRFs of the `router bgp` block: the lines `vrf <name>` one space in.
fn bgp_vrfs(config: &str) -> Vec<String> {
    bgp::config_bgp_vrfs(config, |l| {
        l.strip_prefix(' ')
            .filter(|l| !l.starts_with(' '))
            .and_then(|l| l.trim_end().strip_prefix("vrf "))
            .map(str::trim)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vrfs_of_the_bgp_block_are_one_level_in() {
        let config = "Tue Nov 17 20:52:43.123 UTC\nvrf RED\n!\nrouter bgp 64500\n \
                      address-family ipv4 unicast\n !\n vrf RED\n  rd 64500:1\n  \
                      neighbor 192.0.2.2\n   remote-as 64501\n !\n vrf BLUE\n !\n!\n";
        assert_eq!(bgp_vrfs(config), ["BLUE", "RED"]);
    }

    #[test]
    fn the_commands_of_a_neighbour() {
        let p: IpAddr = "192.0.2.2".parse().unwrap();
        let v6: IpAddr = "2001:db8::2".parse().unwrap();
        assert_eq!(
            bgp_route_command("default", v6, 1),
            "show bgp ipv6 unicast neighbors 2001:db8::2 routes"
        );
        assert_eq!(
            bgp_route_command("RED", v6, 0),
            "show bgp vrf RED ipv6 unicast neighbors 2001:db8::2 received routes"
        );
        assert_eq!(
            bgp_route_command("default", p, 0),
            "show bgp neighbors 192.0.2.2 received routes"
        );
        assert_eq!(
            bgp_route_command("RED", p, 2),
            "show bgp vrf RED ipv4 unicast neighbors 192.0.2.2 advertised-routes"
        );
    }
}
