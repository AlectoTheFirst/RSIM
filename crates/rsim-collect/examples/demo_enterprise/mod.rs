//! The generator of the demo estate: the command replies of each device in
//! each cycle, in the layout that `rsim_collect::demo` reads.

pub mod bgp;
pub mod bgpsim;
pub mod build;
pub mod global;
pub mod iosxe;
pub mod iosxr;
pub mod model;
pub mod nxos;
pub mod ospf;
pub mod route;
pub mod v6;

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use rsim_collect::demo::{COMMANDS, DEVICES, cycle_dir};
use rsim_collect::{CaptureBgp, SectionSpec};
use rsim_store::Format;

use model::{Estate, Os};

/// The number of cycles.
pub const CYCLES: usize = 3;

/// The files of each device, by device and file name.
type Files = BTreeMap<String, BTreeMap<String, Vec<u8>>>;

/// True for a section whose commands come from the answers of other
/// sections, and for the sessions of the global table of NX-OS, which the
/// source sends only when the switch refuses the sessions of all VRFs.
fn derived(s: &SectionSpec) -> bool {
    s.command.contains('<')
        || s.command.contains('[')
        || s.name == rsim_collect::nxos::BGP_SESSIONS_DEFAULT
}

fn file_name(s: &SectionSpec) -> String {
    let ext = if s.format == Format::Json {
        "json"
    } else {
        "txt"
    };
    format!("{}.{ext}", s.name)
}

/// The IPv6 sections with a command of their own. A device of an estate
/// with no IPv6 address has no reply of them, and its `commands.txt` has
/// no line of them.
const IPV6_SECTIONS: [&str; 4] = [
    "rib_ipv6",
    "rib_ipv6_global",
    "ipv6_neighbors",
    rsim_collect::bgp::SESSIONS_IPV6,
];

/// The BGP setting of the collector for a device: all BGP tables for a
/// device with BGP, else the sessions.
pub fn capture(dev: &model::Dev) -> CaptureBgp {
    if dev.bgp.is_some() {
        CaptureBgp::All
    } else {
        CaptureBgp::Sessions
    }
}

/// The files of a device: a reply for each command that its source sends,
/// and the list of the commands.
fn device_files(e: &Estate, t: &route::Tables, d: usize) -> BTreeMap<String, Vec<u8>> {
    let dev = &e.devs[d];
    let cap = capture(dev);
    let (specs, mut replies, vrfs) = match dev.os {
        Os::Nxos => (
            rsim_collect::nxos::sections_with(false, cap),
            nxos::render(e, t, d),
            BTreeMap::new(),
        ),
        Os::Iosxe => {
            let (r, v) = iosxe::render(e, t, d);
            (rsim_collect::iosxe::sections_with(cap), r, v)
        }
        Os::Iosxr => (
            rsim_collect::iosxr::sections_with(cap),
            iosxr::render(e, t, d),
            BTreeMap::new(),
        ),
    };
    let mut files = BTreeMap::new();
    let mut commands = String::new();
    for s in specs.iter().filter(|s| !derived(s)) {
        let Some(text) = replies.remove(s.name) else {
            assert!(
                IPV6_SECTIONS.contains(&s.name)
                    || s.name == "bundle_detail"
                    || (s.name == "bundle_members"
                        && !dev
                            .ifaces
                            .iter()
                            .any(|i| matches!(i.mode, model::Mode::Member(..)))),
                "{}: no reply of {}",
                dev.name,
                s.name
            );
            continue;
        };
        let f = file_name(s);
        commands.push_str(&format!("{f}\t{}\n", s.command));
        files.insert(f, text.into_bytes());
    }
    // The IOS-XE management VRF advertises both address families. It
    // has an IPv4 address, no IPv6 routes and no IPv6 neighbours.
    for (vrf, arp) in vrfs {
        use rsim_collect::iosxe as xe;
        for (section, command, text) in [
            (xe::ARP_VRFS, xe::arp_vrf_command(&vrf), arp),
            (
                xe::RIB_IPV6_VRFS,
                xe::ipv6_route_vrf_command(&vrf),
                format!("IPv6 Routing Table - {vrf} - 0 entries\n"),
            ),
            (
                xe::IPV6_NEIGHBORS_VRFS,
                xe::ipv6_neighbors_vrf_command(&vrf),
                "IPv6 Address                              Age Link-layer Addr State Interface\n"
                    .into(),
            ),
        ] {
            let f = format!("{section}.{vrf}.txt");
            commands.push_str(&format!("{f}\t{command}\n"));
            files.insert(f, text.into_bytes());
        }
    }
    if let Some(b) = &dev.bgp {
        for n in &b.neighbors {
            let tables = bgp::tables(e, t, d, n);
            for (i, paths) in tables.all().into_iter().enumerate() {
                let dir = rsim_collect::bgp::DIRECTIONS[i];
                let (command, text, ext) = match dev.os {
                    Os::Nxos => (
                        rsim_collect::nxos::bgp_route_command(&n.vrf, n.addr.into(), i),
                        bgp::nxos(&n.vrf, paths),
                        "json",
                    ),
                    Os::Iosxe => (
                        rsim_collect::iosxe::bgp_route_command(&n.vrf, n.addr.into(), i),
                        bgp::iosxe(dev, paths, t.history.devices[&dev.name].version),
                        "txt",
                    ),
                    Os::Iosxr => (
                        rsim_collect::iosxr::bgp_route_command(&n.vrf, n.addr.into(), i),
                        bgp::iosxr(
                            dev,
                            i,
                            paths,
                            iosxr::TIME,
                            t.history.devices[&dev.name].version,
                        ),
                        "txt",
                    ),
                };
                let f = format!(
                    "{}.{}.{}.{dir}.{ext}",
                    rsim_collect::bgp::ROUTES,
                    n.vrf,
                    n.addr
                );
                commands.push_str(&format!("{f}\t{command}\n"));
                files.insert(f, text.into_bytes());
            }
        }
    }
    let map = v6::Map::new(e);
    for (n, a) in map.neighbors(dev) {
        let tables = bgp::tables(e, t, d, n);
        for (i, paths) in tables.all().into_iter().enumerate() {
            let f = format!(
                "{}.{}.{}.{}.json",
                rsim_collect::bgp::ROUTES,
                n.vrf,
                a.to_string().replace(':', "-"),
                rsim_collect::bgp::DIRECTIONS[i]
            );
            let command = rsim_collect::nxos::bgp_route_command(&n.vrf, a.into(), i);
            commands.push_str(&format!("{f}\t{command}\n"));
            files.insert(f, v6::bgp_table(&map, paths).into_bytes());
        }
    }
    assert!(
        replies.is_empty(),
        "{}: replies with no command: {:?}",
        dev.name,
        replies.keys()
    );
    files.insert(COMMANDS.to_string(), commands.into_bytes());
    files
}

/// The files of each device of an estate, and the list of the devices.
fn cycle(e: Estate, history: &mut bgp::History) -> (Files, String) {
    let t = if history.hour == 0 {
        route::tables(&e)
    } else {
        route::after(&e, history)
    };
    let mut files = Files::new();
    let mut devices = String::new();
    let mut order: Vec<usize> = (0..e.devs.len()).collect();
    order.sort_by(|a, b| e.devs[*a].name.cmp(&e.devs[*b].name));
    for d in order {
        let dev = &e.devs[d];
        devices.push_str(&format!(
            "{} {} {} {}\n",
            dev.name,
            dev.os.vendor(),
            dev.mgmt,
            capture(dev).name()
        ));
        files.insert(dev.name.clone(), device_files(&e, &t, d));
    }
    *history = t.history;
    (files, devices)
}

/// Writes the demo folder: the list of the devices, all files of cycle 1,
/// and in each later cycle the files that differ from the cycle before it.
/// The files of an earlier run in the folder are replaced.
pub fn generate(out: &Path) -> io::Result<()> {
    generate_with(out, build::estate)
}

/// Writes the folder of the global estate, in the layout of `generate`.
pub fn generate_global(out: &Path) -> io::Result<()> {
    generate_with(out, global::estate)
}

/// Generates a global estate in a new directory. Never replace a recorded demo.
pub fn generate_scaled(out: &Path, count: &str) -> io::Result<()> {
    let population = global::population(count)?;
    std::fs::create_dir(out)?;
    write_cycles(out, |n| global::with_population(n, Some(population)))
}

/// Replace the recorded cycles of a fixed demo.
fn generate_with(out: &Path, estate: fn(usize) -> Estate) -> io::Result<()> {
    std::fs::create_dir_all(out)?;
    for entry in std::fs::read_dir(out)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("cycle-") {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    write_cycles(out, estate)
}

/// Apply clocks only to actual observations. Identical replies are
/// carried in the demo replay, retaining their previous acquisition time.
fn measured(bytes: &[u8], name: &str, cycle: usize) -> Vec<u8> {
    let hour = 7 + cycle;
    if cycle == 1 {
        return bytes.to_vec();
    }
    let Ok(input) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let mut result = input.to_string();
    if input.starts_with(iosxr::TIME) {
        result = result.replacen(
            iosxr::TIME,
            &format!("Mon Nov  2 {hour:02}:00:00.000 UTC\n"),
            1,
        );
    }
    if name == "config.txt" {
        // The ACL edits are applied fifteen minutes before capture.
        result = result
            .replacen("07:30:00", &format!("{:02}:45:00", hour - 1), 1)
            .replacen(
                "!Time: Mon Nov  2 08:00:00",
                &format!("!Time: Mon Nov  2 {hour:02}:00:00"),
                1,
            );
    }
    result.into_bytes()
}

fn write_cycles(out: &Path, estate: impl Fn(usize) -> Estate) -> io::Result<()> {
    let mut before: Option<Files> = None;
    let mut history = bgp::History::default();
    for n in 1..=CYCLES {
        let (files, devices) = cycle(estate(n), &mut history);
        if n == 1 {
            std::fs::write(out.join(DEVICES), devices)?;
        }
        let dir = out.join(cycle_dir(n));
        for (device, list) in &files {
            for (name, bytes) in list {
                let same = before
                    .as_ref()
                    .and_then(|b| b.get(device))
                    .and_then(|b| b.get(name))
                    .is_some_and(|b| b == bytes);
                if same {
                    continue;
                }
                std::fs::create_dir_all(dir.join(device))?;
                std::fs::write(dir.join(device).join(name), measured(bytes, name, n))?;
            }
        }
        std::fs::create_dir_all(&dir)?;
        before = Some(files);
    }
    Ok(())
}
