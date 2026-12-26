//! Independent path and table controls for snapshot recovery tests.

use crate::fixture_store::{self, Os, TIME};
use rsim_store::{Cell, Store};
use std::path::Path;

pub const MARKER: &str = "FIXTURE_RECOVERY_ACL";
pub const OWNER: &str = "owner-a";
pub const SUBJECTS: [&str; 5] = [OWNER, "admin-a", "reader-a", "delegate-a", "disabled-a"];

/// PostgreSQL receives only a salted SCRAM verifier for a disposable service role.
#[cfg(feature = "postgres")]
pub fn login_statement(role: &str, password: &str) -> String {
    assert!(matches!(
        role,
        "rsim_migrator"
            | "rsim_authority"
            | "rsim_grant_admin"
            | "rsim_api"
            | "rsim_collector"
            | "rsim_rotation"
            | "rsim_git"
            | "rsim_webhook"
            | "rsim_audit"
            | "rsim_backup"
            | "rsim_prune"
            | "rsim_dump"
            | "rsim_restore"
            | "rsim_verifier"
            | "rsim_converter"
    ));
    assert!(password.len() == 64 && password.bytes().all(|c| c.is_ascii_hexdigit()));
    let verifier = postgres_protocol::password::scram_sha_256(password.as_bytes());
    format!("ALTER ROLE {role} LOGIN PASSWORD '{verifier}'")
}

/// Copy one file between the disposable source and the independent recovery fixture.
pub fn copy_artifact(source: &Path, destination: &Path) -> std::io::Result<u64> {
    std::fs::copy(source, destination)
}

/// Private directories and local handoff for the disposable installation.
#[cfg(target_os = "linux")]
pub mod installation {
    use std::{
        fs, io,
        os::unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::UnixStream,
        },
        path::Path,
        time::Duration,
    };

    pub fn private_mount(path: &Path) -> io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }

    pub fn identity_socket(path: &Path) -> io::Result<()> {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }

    pub fn retain_recording(source: &Path, destination: &Path) -> io::Result<()> {
        fs::rename(source, destination)
    }

    pub fn dump_transport() -> io::Result<(UnixStream, UnixStream)> {
        let (output, input) = UnixStream::pair()?;
        output.set_write_timeout(Some(Duration::from_secs(30)))?;
        input.set_nonblocking(true)?;
        Ok((output, input))
    }
}

pub struct Expected {
    pub verdict: &'static str,
    pub source_line: u32,
    pub mtu: u64,
}

/// Indexed by the zero-based cycle number.
pub const ANSWERS: [Expected; 3] = [
    Expected {
        verdict: "deliver",
        source_line: 2,
        mtu: 1500,
    },
    Expected {
        verdict: "drop",
        source_line: 2,
        mtu: 1450,
    },
    Expected {
        verdict: "deliver",
        source_line: 3,
        mtu: 1492,
    },
];

/// The raw configuration of the mock switch. The second LAN remains reachable.
pub fn config(cycle: usize) -> String {
    let rules = [
        "  10 permit ip any host 203.0.113.65",
        "  10 deny ip any host 203.0.113.65",
        "  5 deny ip any host 192.0.2.99\n  10 permit ip any host 203.0.113.65",
    ];
    let base = fixture_store::triangle_config("r1").replacen(
        "interface Ethernet1/3\n",
        &format!("interface Ethernet1/3\n  ip access-group {MARKER} in\n"),
        1,
    );
    format!(
        "ip access-list {MARKER}\n{}\n  20 permit ip any any\n{base}",
        rules[cycle]
    )
}

/// A fresh legacy input for conversion and independent engine checks.
/// The caller supplies an empty directory for each installation.
pub fn legacy_estate(dir: &Path, count: usize) -> Store {
    assert!(count <= ANSWERS.len());
    assert!(dir.read_dir().unwrap().next().is_none());
    let store = Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap();
    for (number, mtu) in [1500, 1450, 1492].into_iter().take(count).enumerate() {
        let time = TIME + number as u64 * 1000;
        let mut cycle = store.begin(time).unwrap();
        for mut update in fixture_store::triangle_updates(&store, None, None) {
            if number > 0 && update.device != "r1" {
                continue;
            }
            update.collected_at = time;
            for section in &mut update.sections {
                section.collected_at = Some(time);
            }
            if update.device == "r1" {
                let raw = config(number);
                let links = format!(r#"{{"interface":"Ethernet1/3","mtu":{mtu}}}"#);
                for (name, data) in [("config", raw), ("links", links)] {
                    let blob = store.put_blob(data.as_bytes(), &mut Os).unwrap();
                    let entry = update.sections.iter_mut().find(|s| s.name == name).unwrap();
                    entry.blob = Some(blob);
                    entry.change_hash = Some(
                        rsim_store::change_hash(store.keys(), entry.format, data.as_bytes(), &[])
                            .unwrap(),
                    );
                    if name == "links" {
                        let (source, rows) = &mut update.tables.get_mut(name).unwrap()[0];
                        *source = blob;
                        let row = rows
                            .iter_mut()
                            .find(|row| matches!(&row[0], Cell::Str(s) if s == "Ethernet1/3"))
                            .unwrap();
                        row[2] = Cell::U64(mtu);
                    }
                }
            }
            cycle.add(update).unwrap();
        }
        cycle.prepare().unwrap().unwrap().publish().unwrap();
    }
    store
}

/// Test dependencies have no network transport. Count attempts even on failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Endpoint {
    Device,
    Identity,
    Git,
    KeyProvider,
    Audit,
    Callback,
    Notification,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interrupt {
    Prepare,
    DatabaseCommit,
    Finalize,
    AuditCommit,
    Handoff,
    FileSync,
    DirectorySync,
    Export,
    Dump,
    Restore,
}

pub type GitRevision = ([u8; 32], Vec<u8>);

#[derive(Default)]
pub struct Controls {
    elapsed: std::time::Duration,
    revoked: std::collections::BTreeSet<&'static str>,
    git: Option<GitRevision>,
    unavailable: std::collections::BTreeSet<Endpoint>,
    attempts: std::collections::BTreeMap<Endpoint, usize>,
    interrupt: Option<(Interrupt, usize)>,
    receipts: std::collections::BTreeMap<[u8; 16], [u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Offline(Endpoint),
    Interrupted(Interrupt),
    ConflictingEvent,
    UnknownSubject,
    UnknownCycle,
}

impl Controls {
    pub fn elapsed(&self) -> std::time::Duration {
        self.elapsed
    }

    pub fn advance(&mut self, by: std::time::Duration) {
        self.elapsed += by;
    }

    pub fn disconnect(&mut self, endpoint: Endpoint) {
        self.unavailable.insert(endpoint);
    }

    pub fn reconnect(&mut self, endpoint: Endpoint) {
        self.unavailable.remove(&endpoint);
    }

    pub fn attempts(&self, endpoint: Endpoint) -> usize {
        self.attempts.get(&endpoint).copied().unwrap_or_default()
    }

    pub fn request(&mut self, endpoint: Endpoint) -> Result<(), Failure> {
        *self.attempts.entry(endpoint).or_default() += 1;
        if self.unavailable.contains(&endpoint) {
            return Err(Failure::Offline(endpoint));
        }
        Ok(())
    }

    pub fn device_config(&mut self, cycle: usize) -> Result<String, Failure> {
        self.request(Endpoint::Device)?;
        if cycle >= ANSWERS.len() {
            return Err(Failure::UnknownCycle);
        }
        Ok(config(cycle))
    }

    pub fn groups(&mut self, subject: &str) -> Result<&'static [&'static str], Failure> {
        self.request(Endpoint::Identity)?;
        if self.revoked.contains(subject) {
            return Ok(&[]);
        }
        match subject {
            OWNER => Ok(&["owners"]),
            "admin-a" => Ok(&["admins"]),
            "delegate-a" => Ok(&["delegates"]),
            "reader-a" => Ok(&["readers"]),
            "disabled-a" => Ok(&[]),
            _ => Err(Failure::UnknownSubject),
        }
    }

    pub fn remove_groups(&mut self, subject: &'static str) -> Result<(), Failure> {
        if !SUBJECTS.contains(&subject) {
            return Err(Failure::UnknownSubject);
        }
        self.revoked.insert(subject);
        Ok(())
    }

    pub fn set_git_revision(&mut self, revision: [u8; 32], contents: Vec<u8>) {
        self.git = Some((revision, contents));
    }

    pub fn fetch_git(&mut self) -> Result<Option<GitRevision>, Failure> {
        self.request(Endpoint::Git)?;
        Ok(self.git.clone())
    }

    /// The receiver acknowledges an identical retry once per logical event.
    pub fn receive(&mut self, id: [u8; 16], digest: [u8; 32]) -> Result<usize, Failure> {
        self.request(Endpoint::Audit)?;
        if *self.receipts.entry(id).or_insert(digest) != digest {
            return Err(Failure::ConflictingEvent);
        }
        Ok(self.receipts.len())
    }

    pub fn interrupt_after(&mut self, point: Interrupt, successful_visits: usize) {
        self.interrupt = Some((point, successful_visits));
    }

    pub fn visit(&mut self, point: Interrupt) -> Result<(), Failure> {
        if let Some((target, remaining)) = &mut self.interrupt
            && *target == point
        {
            if *remaining == 0 {
                self.interrupt = None;
                return Err(Failure::Interrupted(point));
            }
            *remaining -= 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_changes_and_outages_are_isolated_by_site() {
        let mut a = Controls::default();
        let mut b = Controls::default();
        assert_eq!(a.groups("delegate-a").unwrap(), &["delegates"]);
        a.remove_groups("delegate-a").unwrap();
        a.advance(std::time::Duration::from_secs(300));
        assert!(a.groups("delegate-a").unwrap().is_empty());
        assert_eq!(b.groups("delegate-a").unwrap(), &["delegates"]);
        assert_eq!(b.elapsed(), std::time::Duration::ZERO);
        a.set_git_revision([1; 32], vec![1]);
        a.disconnect(Endpoint::Git);
        assert_eq!(a.fetch_git(), Err(Failure::Offline(Endpoint::Git)));
        assert_eq!(b.fetch_git(), Ok(None));
        a.reconnect(Endpoint::Git);
        assert_eq!(a.fetch_git(), Ok(Some(([1; 32], vec![1]))));
        assert_eq!(a.attempts(Endpoint::Git), 2);
        a.disconnect(Endpoint::KeyProvider);
        assert_eq!(
            a.request(Endpoint::KeyProvider),
            Err(Failure::Offline(Endpoint::KeyProvider))
        );
        b.request(Endpoint::KeyProvider).unwrap();
    }

    #[test]
    fn interruption_is_scoped_and_fires_once() {
        let mut controls = Controls::default();
        controls.interrupt_after(Interrupt::FileSync, 1);
        controls.visit(Interrupt::FileSync).unwrap();
        controls.visit(Interrupt::DirectorySync).unwrap();
        assert_eq!(
            controls.visit(Interrupt::FileSync),
            Err(Failure::Interrupted(Interrupt::FileSync))
        );
        controls.visit(Interrupt::FileSync).unwrap();
    }

    #[test]
    fn outage_and_conflicting_retries_leave_the_receiver_unchanged() {
        let mut controls = Controls::default();
        let id = [1; 16];
        controls.disconnect(Endpoint::Audit);
        assert_eq!(
            controls.receive(id, [2; 32]),
            Err(Failure::Offline(Endpoint::Audit))
        );
        controls.reconnect(Endpoint::Audit);
        assert_eq!(controls.receive(id, [3; 32]), Ok(1));
        assert_eq!(
            controls.receive(id, [2; 32]),
            Err(Failure::ConflictingEvent)
        );
        assert_eq!(controls.receive(id, [3; 32]), Ok(1));
        assert_eq!(controls.attempts(Endpoint::Audit), 4);
        assert_eq!(controls.attempts(Endpoint::Device), 0);
    }
}
