//! The seed of a new store from the recorded replies of a demo estate,
//! through the fake transport and the sources of the vendors, with no
//! network.
//!
//! A demo folder holds `devices.txt`, with one line `<id> <vendor>
//! <address> [<capture_bgp>]` for each device, where `<capture_bgp>` is
//! `off`, `sessions` or `all` and is `sessions` when the line has none,
//! and one folder `cycle-<n>` for each cycle,
//! from 1. The folder of a device in a cycle holds `commands.txt`, with one
//! line `<file><TAB><command>` for each command that the source sends, and
//! the reply files. A cycle folder holds only the files that differ from the
//! cycle before it: the replies of a cycle are the files of the cycles up to
//! it, and a file of a later cycle replaces the file of the same name. The
//! device refuses a command with no line in `commands.txt`, so an optional
//! section of that command is absent.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rsim_store::{Hash, Keys, SectionStatus, Store};

use crate::iosxe::IosxeSource;
use crate::iosxr::IosxrSource;
use crate::nxos::NxosSource;
use crate::{
    BoxFuture, CaptureBgp, Clock, Collector, CycleReport, DEFAULT_INTERVAL, Device, Limits,
    Schedule, Ssh, TransportError, Vendor,
};

/// The time of the first cycle: 2026-11-02 08:00:00 UTC, in milliseconds
/// since the Unix epoch.
pub const START_MS: u64 = 1_793_606_400_000;

/// The time between 2 cycles: one hour.
pub const CYCLE_MS: u64 = 3_600_000;

/// The file of the devices of a demo folder.
pub const DEVICES: &str = "devices.txt";

/// The file of the commands of a device in a cycle.
pub const COMMANDS: &str = "commands.txt";

/// The folder of cycle `n`, from 1.
pub fn cycle_dir(n: usize) -> String {
    format!("cycle-{n}")
}

/// A clock that shows the time that the seed sets.
#[derive(Debug, Default)]
struct SetClock(AtomicU64);

impl Clock for SetClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The devices of a demo folder.
pub fn devices(folder: &Path) -> Result<Vec<Device>, String> {
    let path = folder.join(DEVICES);
    let text = String::from_utf8(read(&path)?).map_err(|e| format!("{}: {e}", path.display()))?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let (id, vendor, address, capture) = match w.as_slice() {
                [id, vendor, address] => (id, vendor, address, CaptureBgp::Sessions),
                [id, vendor, address, c] => (
                    id,
                    vendor,
                    address,
                    CaptureBgp::parse(c).ok_or_else(|| {
                        format!("{}: {c} is not a BGP capture setting", path.display())
                    })?,
                ),
                _ => {
                    return Err(format!(
                        "{}: the line {l:?} is not <id> <vendor> <address> [<capture_bgp>]",
                        path.display()
                    ));
                }
            };
            let vendor = Vendor::ALL
                .into_iter()
                .find(|v| v.name() == *vendor)
                .ok_or_else(|| format!("{}: {vendor} is not a vendor", path.display()))?;
            Ok(Device {
                id: (*id).to_string(),
                vendor,
                address: (*address).to_string(),
                credential: "demo".into(),
                site: None,
                capture_bgp: capture,
                route: Default::default(),
                interval: DEFAULT_INTERVAL,
            })
        })
        .collect()
}

/// The cycle folders of a demo folder, from cycle 1 with no gap.
fn cycles(folder: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    while folder.join(cycle_dir(out.len() + 1)).is_dir() {
        out.push(folder.join(cycle_dir(out.len() + 1)));
    }
    if out.is_empty() {
        return Err(format!("{}: no folder {}", folder.display(), cycle_dir(1)));
    }
    Ok(out)
}

// Keep short replies in the index. Large routing tables otherwise remain
// resident for the entire replay, even while another device is collected.
const INLINE_BYTES: usize = 64 * 1024;

enum Reply {
    Inline(Vec<u8>),
    File(PathBuf, Hash),
}

impl Reply {
    fn index(path: PathBuf, keys: &Keys) -> Result<Self, String> {
        let bytes = read(&path)?;
        if bytes.len() <= INLINE_BYTES {
            Ok(Self::Inline(bytes))
        } else {
            Ok(Self::File(path, keys.hash(&bytes)))
        }
    }

    fn bytes(&self, keys: &Keys) -> Result<Vec<u8>, String> {
        match self {
            Self::Inline(bytes) => Ok(bytes.clone()),
            Self::File(path, hash) => {
                let bytes = read(path)?;
                if keys.hash(&bytes) != *hash {
                    return Err(format!("{} changed during replay", path.display()));
                }
                Ok(bytes)
            }
        }
    }
}

type Files = BTreeMap<(String, String), Arc<Reply>>;

/// File names only resolve through the directory entries of the current
/// and preceding cycles. A command cannot select an arbitrary path.
fn overlay(cycle: &Path, files: &mut Files, keys: &Keys) -> Result<(), String> {
    let entries = std::fs::read_dir(cycle).map_err(|e| format!("{}: {e}", cycle.display()))?;
    for d in entries {
        let d = d.map_err(|e| format!("{}: {e}", cycle.display()))?;
        if !d.path().is_dir() {
            continue;
        }
        let device = d.file_name().to_string_lossy().into_owned();
        let inner =
            std::fs::read_dir(d.path()).map_err(|e| format!("{}: {e}", d.path().display()))?;
        for f in inner {
            let f = f.map_err(|e| format!("{}: {e}", d.path().display()))?;
            let name = f.file_name().to_string_lossy().into_owned();
            files.insert(
                (device.clone(), name),
                Arc::new(Reply::index(f.path(), keys)?),
            );
        }
    }
    Ok(())
}

/// A cycle owns its command index. The file overlay may advance only
/// after the collector has finished using these replies.
struct Replay {
    keys: Arc<Keys>,
    devices: BTreeMap<String, BTreeMap<String, Arc<Reply>>>,
}

impl Ssh for Replay {
    fn run<'a>(
        &'a self,
        device: &'a Device,
        command: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let Some(reply) = self.devices.get(&device.id).and_then(|d| d.get(command)) else {
                return Err(TransportError::NotFound("no reply is recorded".into()));
            };
            if let Reply::Inline(bytes) = reply.as_ref() {
                return Ok(bytes.clone());
            }
            let keys = self.keys.clone();
            let reply = reply.clone();
            tokio::task::spawn_blocking(move || reply.bytes(&keys))
                .await
                .map_err(|e| TransportError::Command(e.to_string()))?
                .map_err(TransportError::Command)
        })
    }
}

fn load(device: &str, files: &Files, keys: &Keys) -> Result<BTreeMap<String, Arc<Reply>>, String> {
    let commands = files
        .get(&(device.to_string(), COMMANDS.to_string()))
        .ok_or_else(|| format!("{device}: no {COMMANDS}"))?;
    let commands = commands.bytes(keys)?;
    let text = String::from_utf8_lossy(&commands);
    let mut replies = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let (file, command) = line
            .split_once('\t')
            .ok_or_else(|| format!("{device}/{COMMANDS}: the line {line:?} has no tab"))?;
        let bytes = files
            .get(&(device.to_string(), file.to_string()))
            .ok_or_else(|| format!("{device}: no file {file}"))?;
        replies.insert(command.to_string(), bytes.clone());
    }
    Ok(replies)
}

/// Writes the cycles of a demo folder into a store that has no snapshot.
/// Each cycle runs at its own time from [`START_MS`]. A failed device, a
/// failed extract or a section that is not fresh or absent is an error.
pub async fn seed(store: Store, folder: &Path) -> Result<Vec<CycleReport>, String> {
    if store.latest().map_err(|e| e.to_string())?.is_some() {
        return Err(format!(
            "{}: the store has a snapshot; the seed writes only a new store",
            store.dir().display()
        ));
    }
    let devices = devices(folder)?;
    let cycles = cycles(folder)?;
    let keys = Arc::new(store.keys().clone());
    let clock = Arc::new(SetClock::default());
    let mut collector = Collector::new(
        store,
        Box::new(devices.clone()),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        clock.clone(),
    )
    .map_err(|e| e.to_string())?;
    let mut files = BTreeMap::new();
    let mut reports = Vec::new();
    for (i, cycle) in cycles.iter().enumerate() {
        overlay(cycle, &mut files, &keys)?;
        let replay = Arc::new(Replay {
            keys: keys.clone(),
            devices: devices
                .iter()
                .map(|d| Ok((d.id.clone(), load(&d.id, &files, &keys)?)))
                .collect::<Result<_, String>>()?,
        });
        collector = collector
            .with_source(Arc::new(NxosSource::new(replay.clone())))
            .with_source(Arc::new(IosxeSource::new(replay.clone())))
            .with_source(Arc::new(IosxrSource::new(replay)));
        let step = u64::try_from(i).unwrap_or(u64::MAX);
        clock.0.store(START_MS + step * CYCLE_MS, Ordering::SeqCst);
        let r = collector.run_cycle().await.map_err(|e| e.to_string())?;
        let name = cycle_dir(i + 1);
        if !r.failed.is_empty() {
            return Err(format!("{name}: the devices {:?} failed", r.failed));
        }
        if let Some((d, s, e)) = r.extract_errors.first() {
            return Err(format!("{name}: {d}/{s}: the extract failed: {e}"));
        }
        let snap = collector
            .store()
            .latest()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("{name}: no snapshot"))?;
        for (d, m) in &snap.devices {
            for s in &m.sections {
                match &s.status {
                    SectionStatus::Fresh | SectionStatus::Absent { .. } => {}
                    SectionStatus::Old { error } | SectionStatus::Missing { error } => {
                        return Err(format!("{name}: {d}/{}: {error}", s.name));
                    }
                }
            }
        }
        reports.push(r);
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn recorded_replies_are_shared_and_pinned_to_the_cycle_that_supplied_them() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join(DEVICES), "r1 iosxe 192.0.2.1\n").unwrap();
        let device = devices(root).unwrap().remove(0);
        let keys = Arc::new(Keys::new([1; 32], [2; 32]));
        let first = root.join(cycle_dir(1));
        let next = root.join(cycle_dir(2));
        for cycle in [&first, &next] {
            fs::create_dir_all(cycle.join("r1")).unwrap();
        }
        let path = first.join("r1/routes");
        let body = vec![b'1'; INLINE_BYTES + 1];
        fs::write(&path, &body).unwrap();
        fs::write(first.join("r1/ports"), "active").unwrap();
        fs::write(
            first.join("r1").join(COMMANDS),
            "routes\tshow ip route\nroutes\tshow ip route vrf default\nports\tshow interfaces\n",
        )
        .unwrap();
        let mut files = Files::new();
        let run = |files: &Files| Replay {
            keys: keys.clone(),
            devices: BTreeMap::from([(device.id.clone(), load(&device.id, files, &keys).unwrap())]),
        };
        overlay(&first, &mut files, &keys).unwrap();
        let base = run(&files);
        let routes = &base.devices["r1"]["show ip route"];
        assert!(matches!(routes.as_ref(), Reply::File(..)));
        assert!(Arc::ptr_eq(
            routes,
            &base.devices["r1"]["show ip route vrf default"]
        ));
        assert!(Arc::ptr_eq(
            &base.devices["r1"]["show interfaces"],
            &files[&("r1".into(), "ports".into())]
        ));
        assert_eq!(base.run(&device, "show ip route").await.unwrap(), body);
        assert!(matches!(
            base.run(&device, "no command").await,
            Err(TransportError::NotFound(_))
        ));
        // Replacing a recorded file behind the index cannot supply a new
        // answer to an old command, even when the length is unchanged.
        fs::write(&path, vec![b'2'; body.len()]).unwrap();
        assert!(matches!(
            base.run(&device, "show ip route").await,
            Err(TransportError::Command(_))
        ));
        fs::write(&path, &body).unwrap();
        fs::write(next.join("r1/routes"), "no routes").unwrap();
        overlay(&next, &mut files, &keys).unwrap();
        let later = run(&files);
        assert_eq!(
            later.run(&device, "show ip route").await.unwrap(),
            b"no routes"
        );
        assert_eq!(
            later.run(&device, "show interfaces").await.unwrap(),
            b"active"
        );
        assert_eq!(base.run(&device, "show ip route").await.unwrap(), body);
    }
}
