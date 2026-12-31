//! Observed port states for Cisco MST. Instance numbers are local to the
//! bridge's region. A current row needs no simulated root election.
use std::collections::{BTreeMap, BTreeSet};

use rsim_core::SourceSpan;

use crate::{
    iosxe::state::{Stp, StpState},
    names::Names,
    nxos::config::{Lines, vlan_list},
    stanza::Document,
};

/// The active VLANs of one device, their local MST instances and the
/// running-config lines that establish the mapping.
#[derive(Clone, Debug, Default)]
pub struct Mst {
    pub(super) region: super::cisco::MstRegion,
    vlans: BTreeMap<u16, (u16, Lines)>,
}

impl Mst {
    pub(crate) fn read(doc: &Document, read: &mut BTreeSet<u32>) -> Option<Self> {
        let config = doc.root.children();
        let mode = config.iter().find(|s| s.key == "spanning-tree mode mst")?;
        let mut region = super::cisco::MstRegion::default();
        let mut vlans = BTreeMap::new();
        let mut explicit = BTreeMap::new();
        let mut disputed = BTreeSet::new();
        for item in config {
            if let Some(list) = item.key.strip_prefix("vlan ")
                && let Some(ranges) = vlan_list(list)
            {
                for (a, b) in ranges {
                    for v in a..=b {
                        vlans.insert(
                            v,
                            (
                                0,
                                Lines {
                                    first: mode.first_line,
                                    last: mode.first_line,
                                },
                            ),
                        );
                    }
                }
            }
            if item.key != "spanning-tree mst configuration" {
                continue;
            }
            for child in item.children() {
                let words: Vec<_> = child.key.split_whitespace().collect();
                match words.as_slice() {
                    ["name", value] => region.name = (*value).to_owned(),
                    ["revision", n] => region.revision = n.parse().ok()?,
                    ["instance", n, "vlan", list @ ..] => {
                        let id = n.parse::<u16>().ok().filter(|n| *n <= 4094)?;
                        let lines = Lines {
                            first: child.first_line,
                            last: child.last_line,
                        };
                        for (a, b) in vlan_list(&list.join(""))? {
                            for v in a..=b {
                                if explicit
                                    .insert(v, (id, lines))
                                    .is_some_and(|(old, _)| old != id)
                                {
                                    disputed.insert(v);
                                }
                            }
                        }
                    }
                    _ => return None,
                }
                read.insert(child.first_line);
            }
        }
        vlans.extend(explicit);
        vlans.retain(|v, _| !disputed.contains(v));
        region.vlans = vlans
            .iter()
            .filter_map(|(&v, &(id, _))| (id != 0).then_some((v, id)))
            .collect();
        Some(Self { region, vlans })
    }

    pub(super) fn vlans(&self) -> impl Iterator<Item = u16> + '_ {
        self.vlans.keys().copied()
    }

    pub(crate) fn instance(&self, vlan: u16) -> Option<(u16, Lines)> {
        self.vlans.get(&vlan).copied()
    }

    /// Keep a port's own observed state even if other rows lack enough
    /// information to calculate a new tree. Repeated headers and conflicting
    /// VLAN assignments cannot lend their rows to another instance.
    pub(crate) fn ports(&self, section: &(Vec<u8>, String), names: &Names) -> Result<Stp, String> {
        let (bytes, file) = section;
        let text = String::from_utf8_lossy(bytes);
        let mut trees = BTreeMap::<u16, Rows>::new();
        let mut active = None;
        let mut table = false;
        let mut conflicts = BTreeSet::new();
        for (index, line) in rsim_textfsm::split_lines(&text).enumerate() {
            let line = line.trim();
            if line.starts_with("VLAN") {
                return Err("both VLAN and MST port tables".into());
            }
            if let Some(id) = line.strip_prefix("MST") {
                table = false;
                active = id.parse::<u16>().ok().filter(|id| *id <= 4094);
                if let Some(id) = active
                    && trees.insert(id, Rows::default()).is_some()
                {
                    conflicts.insert(id);
                }
                continue;
            }
            let Some(rows) = active.and_then(|id| trees.get_mut(&id)) else {
                continue;
            };
            let words: Vec<_> = line.split_whitespace().collect();
            let span = SourceSpan::line(file, index as u32 + 1);
            match words.as_slice() {
                ["Spanning", "tree", "enabled", "protocol", "mstp"] => rows.mstp = true,
                ["Vlans", "mapped:", rest @ ..] => {
                    let mapped = rows.mapped.get_or_insert_with(BTreeSet::new);
                    for (a, b) in vlan_list(&rest.join("")).unwrap_or_default() {
                        mapped.extend(a..=b);
                    }
                }
                ["Interface", "Role", "Sts", "Cost", "Prio.Nbr", "Type"] => table = true,
                [port, role, status, _, _, ..] if table && !line.starts_with('-') => {
                    let state = match (*role, *status) {
                        ("Root" | "Desg" | "Mstr", "FWD") => StpState::Forwarding,
                        ("Altn" | "Back", "BLK") => StpState::NotForwarding,
                        _ => StpState::Unknown((*status).to_string()),
                    };
                    let entry = rows
                        .ports
                        .entry(names.resolve(port))
                        .or_insert_with(|| (state.clone(), span.clone()));
                    if entry.0 != state && !matches!(entry.0, StpState::Conflict(_)) {
                        entry.0 = StpState::Conflict(span);
                    }
                }
                _ => {}
            }
        }
        let mut out = Stp::new();
        for (&v, &(id, _)) in &self.vlans {
            let Some(rows) = trees.get(&id) else { continue };
            if !rows.mstp
                || conflicts.contains(&id)
                || rows.mapped.as_ref().is_some_and(|m| !m.contains(&v))
                || trees.iter().any(|(other, r)| {
                    *other != id && r.mapped.as_ref().is_some_and(|m| m.contains(&v))
                })
            {
                continue;
            }
            for (name, row) in &rows.ports {
                out.insert((name.clone(), v), row.clone());
            }
        }
        if out.is_empty() {
            return Err("no MST port state with a matching VLAN assignment".into());
        }
        Ok(out)
    }
}

#[derive(Default)]
struct Rows {
    mstp: bool,
    mapped: Option<BTreeSet<u16>>,
    ports: BTreeMap<String, (StpState, SourceSpan)>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn contradictory_or_clipped_mst_reports_leave_independent_port_evidence_intact() {
        let doc = crate::iosxe::read_text(b"spanning-tree mode mst\nspanning-tree mst configuration\n name LAB\n revision 3\n instance 1 vlan 10\n instance 2 vlan 20\nvlan 10,20,30\n");
        let map = Mst::read(&doc, &mut BTreeSet::new()).unwrap();
        let first = "MST1\n Spanning tree enabled protocol mstp\nInterface Role Sts Cost Prio.Nbr Type\nGi1/1 Desg FWD 4 128.1 P2p\n";
        let second = "MST2\n Spanning tree enabled protocol mstp\nInterface Role Sts Cost Prio.Nbr Type\nGi1/1 Altn BLK 4 128.1 P2p\n";
        let ist = "MST0\n Spanning tree enabled protocol mstp\nInterface Role Sts Cost Prio.Nbr Type\nGi1/1 Mstr FWD 4 128.1 P2p Bound(RSTP)\n";
        let read = |s: &str| {
            map.ports(
                &(format!("{first}{ist}{s}").into_bytes(), "tree".into()),
                &Names::default(),
            )
            .unwrap()
        };
        let row = ("Gi1/1".to_string(), 20);
        for extra in [second, "MST2\n", second] {
            let ports = read(extra);
            for v in [10, 30] {
                assert_eq!(ports[&("Gi1/1".into(), v)].0, StpState::Forwarding);
            }
            if extra == second {
                assert_eq!(ports[&row].0, StpState::NotForwarding);
            } else {
                assert!(!ports.contains_key(&row));
            }
        }
        let conflict = read(&format!("{second}Gi1/1 Root FWD 4 128.1 P2p\n"));
        assert!(matches!(conflict[&row].0, StpState::Conflict(_)));
        assert!(!read(&format!("{second}{second}")).contains_key(&row));
        let inconsistent =
            read(&second.replace("Interface Role", "Vlans mapped: 50\nInterface Role"));
        assert!(!inconsistent.contains_key(&row));
        assert_eq!(
            inconsistent[&("Gi1/1".to_string(), 10)].0,
            StpState::Forwarding
        );
    }
}
