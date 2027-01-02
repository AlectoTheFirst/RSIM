//! Cisco bridge and port vectors from the running config and show spanning-tree.

use super::solver::{BridgeId, Role};
use crate::{iosxe, names::Names, nxos, stanza::Stanza};
use rsim_core::SourceSpan;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MISSING_PORT: &str = "no observed spanning tree port identifier";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Mode {
    Stp,
    Rstp,
    Pvst,
    RapidPvst,
    Mst,
}

/// MST region identity and VLAN-to-instance map (`vlan -> instance`, with
/// unmapped VLANs belonging to IST instance 0).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MstRegion {
    pub(crate) name: String,
    pub(crate) revision: u16,
    pub(crate) vlans: BTreeMap<u16, u16>,
}

impl Mode {
    pub(crate) fn common(self) -> bool {
        matches!(self, Self::Stp | Self::Rstp)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Missing,
    Contradiction,
    Unsupported,
    UnsupportedMst,
    Limit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Issue {
    pub(crate) kind: Kind,
    pub(crate) detail: &'static str,
    pub(crate) spans: Vec<SourceSpan>,
}

fn issue(kind: Kind, detail: &'static str, spans: &[SourceSpan]) -> Issue {
    Issue {
        kind,
        detail,
        spans: spans.to_vec(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Port {
    pub(crate) id: u16,
    number_mask: u16,
    pub(crate) cost: u32,
    /// Cost in the same observation as the root, before a local cost edit.
    pub(super) observed_cost: u32,
    pub(crate) role: Role,
    pub(crate) forwarding: bool,
    pub(crate) edge: bool,
    pub(crate) configured_cost: bool,
    configured_priority: bool,
    pub(crate) observed: bool,
    pub(crate) spans: Vec<SourceSpan>,
    vlan_cost: bool,
    vlan_priority: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Observation {
    pub(crate) mode: Mode,
    pub(crate) mst_region: Option<MstRegion>,
    pub(crate) bridge: BridgeId,
    configured_priority: bool,
    pub(crate) root: BridgeId,
    pub(crate) root_cost: Option<u32>,
    pub(crate) root_port: Option<String>,
    pub(crate) ports: BTreeMap<String, Port>,
    pub(crate) spans: Vec<SourceSpan>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct Evidence {
    pub(super) long_cost: Option<bool>,
    pub(super) cost_source: Option<SourceSpan>,
    pub(crate) vlans: BTreeMap<u16, Result<Observation, Issue>>,
    interfaces: BTreeMap<String, Vec<Setting>>,
    removed: BTreeMap<u16, BTreeMap<String, Issue>>,
    members: BTreeMap<String, crate::bundles::Member>,
    member_span: Option<SourceSpan>,
    pub(super) vpc_role: Option<(bool, SourceSpan)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Setting {
    words: String,
    span: SourceSpan,
}

#[derive(Default)]
struct Settings {
    mode: Option<Mode>,
    priority: Option<u16>,
    cost: Option<u32>,
    vlan_cost: bool,
    vlan_priority: bool,
    edge: bool,
    spans: Vec<SourceSpan>,
}

fn setting(stanza: &Stanza, file: &str) -> Option<Setting> {
    let line = stanza.key.to_ascii_lowercase();
    if line == "spanning-tree mst configuration" {
        return None;
    }
    let words = line.strip_prefix("spanning-tree ").or_else(|| {
        (line.starts_with("no spanning-tree") || line == "spanning-tree").then_some(line.as_str())
    })?;
    Some(Setting {
        words: words.into(),
        span: SourceSpan::line(file, stanza.first_line),
    })
}

fn mst_list(text: &str) -> Option<Vec<(u16, u16)>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let a: u16 = a.trim().parse().ok()?;
        let b: u16 = b.trim().parse().ok()?;
        if a > b || b > 4094 {
            return None;
        }
        out.push((a, b));
    }
    (!out.is_empty()).then_some(out)
}

fn settings(lines: &[Setting], id: u16, is_mst: bool, interface: bool) -> Result<Settings, Issue> {
    use Kind::*;
    let mut out = Settings::default();
    for line in lines {
        let w: Vec<_> = line.words.split_whitespace().collect();
        let scoped = matches!(w.first(), Some(&"vlan" | &"mst"));
        let args = match w.as_slice() {
            ["no", "spanning-tree", "vlan", list] if !interface && !is_mst => {
                if nxos::config::vlan_list(list)
                    .is_some_and(|ranges| !ranges.iter().any(|&(a, b)| a <= id && id <= b))
                {
                    continue;
                }
                return Err(issue(
                    Unsupported,
                    "spanning tree disabled for VLAN",
                    std::slice::from_ref(&line.span),
                ));
            }
            ["vlan", list, rest @ ..] => {
                if is_mst {
                    continue;
                }
                let Some(ranges) = nxos::config::vlan_list(list) else {
                    return Err(issue(
                        Unsupported,
                        "invalid spanning tree VLAN range",
                        std::slice::from_ref(&line.span),
                    ));
                };
                if !ranges.iter().any(|&(a, b)| a <= id && id <= b) {
                    continue;
                }
                rest
            }
            ["mst", list, rest @ ..] => {
                if !is_mst {
                    continue;
                }
                let Some(ranges) = mst_list(list) else {
                    return Err(issue(
                        Unsupported,
                        "invalid spanning tree MST instance range",
                        std::slice::from_ref(&line.span),
                    ));
                };
                if !ranges.iter().any(|&(a, b)| a <= id && id <= b) {
                    continue;
                }
                rest
            }
            rest => rest,
        };
        out.spans.push(line.span.clone());
        let unsupported = || {
            issue(
                Unsupported,
                "unsupported spanning tree constraint",
                &out.spans,
            )
        };
        let conflict = || {
            issue(
                Contradiction,
                "conflicting spanning tree settings",
                &out.spans,
            )
        };
        match args {
            ["mode", word] if !interface && !scoped => {
                let mode = match *word {
                    "stp" => Mode::Stp,
                    "rstp" => Mode::Rstp,
                    "pvst" => Mode::Pvst,
                    "rapid-pvst" => Mode::RapidPvst,
                    "mst" => Mode::Mst,
                    _ => return Err(unsupported()),
                };
                if out.mode.replace(mode).is_some_and(|old| old != mode) {
                    return Err(conflict());
                }
            }
            // The collected cost already reflects the path cost method.
            // PortFast guard acts on edge ports. Such a port cannot become
            // an inter-switch link without a fresh operational observation.
            ["extend", "system-id"]
            | ["logging"]
            | ["pathcost", "method", "long" | "short"]
            | ["portfast", "bpduguard", "default"]
            | ["loopguard", "default"]
                if !interface && !scoped => {}
            ["priority", value] if !interface => {
                let p = value
                    .parse::<u16>()
                    .ok()
                    .filter(|n| n.is_multiple_of(4096))
                    .ok_or_else(unsupported)?;
                if out.priority.replace(p).is_some_and(|old| old != p) {
                    return Err(conflict());
                }
                out.vlan_priority = scoped;
            }
            ["port-priority", value] if interface => {
                let p = value
                    .parse::<u16>()
                    .ok()
                    .filter(|n| *n <= 240 && n.is_multiple_of(16))
                    .ok_or_else(unsupported)?;
                if out.priority.is_some_and(|old| old != p) && out.vlan_priority == scoped {
                    return Err(conflict());
                }
                if scoped || !out.vlan_priority {
                    out.priority = Some(p);
                    out.vlan_priority = scoped
                }
            }
            ["cost", value] if interface => {
                let c = path_cost(value).ok_or_else(unsupported)?;
                if out.cost.is_some_and(|old| old != c) && out.vlan_cost == scoped {
                    return Err(conflict());
                }
                if scoped || !out.vlan_cost {
                    out.cost = Some(c);
                    out.vlan_cost = scoped
                }
            }
            ["portfast"] | ["portfast", "edge"] | ["port", "type", "edge"] if interface => {
                out.edge = true
            }
            // An observed edge with BPDU guard cannot become a bridge
            // link without fresh evidence of operational state.
            ["bpduguard", "enable"] if interface => out.edge = true,
            ["port", "type", "network"] if interface => {
                return Err(issue(
                    Missing,
                    "bridge assurance state not established",
                    &out.spans,
                ));
            }
            ["link-type", "point-to-point"] if interface => {}
            _ => return Err(unsupported()),
        }
    }
    Ok(out)
}

fn path_cost(text: &str) -> Option<u32> {
    text.parse().ok().filter(|n| (1..=200_000_000).contains(n))
}

impl Port {
    fn apply(&mut self, settings: Settings, scenario: bool) -> Result<(), Issue> {
        self.spans.extend(settings.spans);
        let cost = settings.cost.unwrap_or(self.cost);
        if settings
            .priority
            .is_some_and(|p| (p << 8) & self.number_mask != 0)
        {
            return Err(issue(
                Kind::Unsupported,
                "invalid spanning tree port priority",
                &self.spans,
            ));
        }
        let id = settings.priority.map_or(self.id, |priority| {
            (priority << 8) | (self.id & self.number_mask)
        });
        if (!scenario && (cost != self.cost || id != self.id)) || (settings.edge && !self.edge) {
            return Err(issue(
                Kind::Contradiction,
                "port settings disagree with spanning tree observation",
                &self.spans,
            ));
        }
        self.cost = cost;
        self.id = id;
        self.configured_cost = settings.cost.is_some();
        self.configured_priority = settings.priority.is_some();
        self.vlan_cost = settings.vlan_cost;
        self.vlan_priority = settings.vlan_priority;
        Ok(())
    }
}

impl Evidence {
    pub(super) fn read_members(
        &mut self,
        vendor: &str,
        sections: &BTreeMap<String, (Vec<u8>, String)>,
    ) {
        if self.long_cost.is_none() {
            if vendor == "nxos" {
                self.long_cost = Some(false);
            } else if vendor == "iosxe"
                && let Some((bytes, file)) = sections.get("version")
                && let Some((model, span)) = iosxe::profile::catalyst(bytes, file)
                && let Some(long) = iosxe::profile::long_path_cost(model)
            {
                self.long_cost = Some(long);
                self.cost_source = Some(span);
            }
        }
        if vendor == "nxos"
            && let Some((bytes, file)) = sections.get("vpc")
            && let Ok(raw) = serde_json::from_slice::<serde_json::Value>(bytes)
            && let Some(role) = raw.get("vpc-role").and_then(|v| v.as_str())
        {
            let primary = match role.trim().to_ascii_lowercase().as_str() {
                "primary" | "secondary, operational primary" => Some(true),
                "secondary" | "primary, operational secondary" => Some(false),
                _ => None,
            };
            self.vpc_role = primary.map(|value| (value, SourceSpan::line(file, 1)));
        }
        let (types, rules) = match vendor {
            "iosxe" => (iosxe::INTERFACE_TYPES, &iosxe::profile::BUNDLE),
            "nxos" => (nxos::names::TYPES, &nxos::profile::BUNDLE),
            _ => return,
        };
        let names = Names::with_types(types, self.interfaces.keys().map(String::as_str));
        let (members, coverage) = crate::iosxr::state::bundles(sections, rules, &names);
        self.members = members.and_then(Result::ok).unwrap_or_default();
        let source = sections
            .get("bundle_detail")
            .filter(|(_, file)| {
                coverage
                    .groups
                    .values()
                    .any(|g| g.spans.iter().any(|s| s.file.as_ref() == file))
            })
            .or_else(|| sections.get("bundle_members"));
        if let Some((bytes, path)) = source {
            let text = String::from_utf8_lossy(bytes);
            self.member_span = Some(SourceSpan::new(path, 1, text.lines().count().max(1) as u32));
        }
    }

    /// Only a logical channel with the same active members as the
    /// operational observation can retain its collected path cost.
    pub(super) fn channel(
        &self,
        name: &str,
        active: &BTreeMap<String, String>,
    ) -> Result<Option<&SourceSpan>, Issue> {
        if !name.to_ascii_lowercase().starts_with("port-channel") {
            return Ok(None);
        }
        let mut count = 0;
        for (port, channel) in active {
            if channel != name {
                continue;
            }
            let member = self
                .members
                .get(port)
                .filter(|m| m.aggregate.eq_ignore_ascii_case(name));
            // The physical map includes hot standby for later cable
            // selection. An idle spare contributes no current path cost.
            if member.is_some_and(crate::bundles::Member::standby) {
                continue;
            }
            count += 1;
            if !member.is_some_and(|m| m.bundled == Some(true)) {
                return Err(issue(
                    Kind::Missing,
                    "active channel membership not established",
                    self.member_span.as_slice(),
                ));
            }
        }
        if count == 0
            || self.members.iter().any(|(port, member)| {
                member.aggregate.eq_ignore_ascii_case(name)
                    && member.bundled != Some(false)
                    && active.get(port).is_none_or(|c| c != name)
            })
        {
            return Err(issue(
                Kind::Missing,
                "incomplete logical channel membership",
                self.member_span.as_slice(),
            ));
        }
        Ok(self.member_span.as_ref())
    }

    /// An observed value that included an explicit setting cannot establish
    /// the default after removal. A port matters only if it still participates.
    pub(super) fn check_removals(&mut self, old: &Self) {
        for (&vlan, current) in &mut self.vlans {
            let (Some(Ok(before)), Ok(after)) = (old.vlans.get(&vlan), current.as_ref()) else {
                continue;
            };
            if before.configured_priority && !after.configured_priority {
                *current = Err(issue(
                    Kind::Missing,
                    "bridge priority unknown after removing configured priority",
                    &before.spans,
                ));
                continue;
            }
            for (name, port) in &after.ports {
                let Some(previous) = before.ports.get(name) else {
                    continue;
                };
                let detail = if previous.configured_cost && !port.configured_cost {
                    "path cost unknown after removing configured cost"
                } else if previous.configured_priority && !port.configured_priority {
                    "port priority unknown after removing configured priority"
                } else {
                    continue;
                };
                self.removed
                    .entry(vlan)
                    .or_default()
                    .insert(name.clone(), issue(Kind::Missing, detail, &previous.spans));
            }
        }
    }

    /// A scenario can add a VLAN to a known logical port. Only the number
    /// and unambiguous interface-wide settings can come from another VLAN.
    pub(crate) fn port(&self, vlan: u16, name: &str) -> Result<Port, Issue> {
        use Kind::*;
        let missing = || issue(Missing, MISSING_PORT, &[]);
        let target = self
            .vlans
            .get(&vlan)
            .ok_or_else(missing)?
            .as_ref()
            .map_err(Clone::clone)?;
        if let Some(gap) = self.removed.get(&vlan).and_then(|ports| ports.get(name)) {
            return Err(gap.clone());
        }
        if let Some(port) = target.ports.get(name) {
            return Ok(port.clone());
        }
        let is_mst = target.mode == Mode::Mst;
        let id = if is_mst {
            target
                .mst_region
                .as_ref()
                .and_then(|r| r.vlans.get(&vlan).copied())
                .unwrap_or(0)
        } else {
            vlan
        };
        let settings = settings(
            self.interfaces.get(name).ok_or_else(|| {
                issue(
                    Missing,
                    "no configured interface for the spanning tree port",
                    &[],
                )
            })?,
            id,
            is_mst,
            true,
        )?;
        let mut donor: Option<Port> = None;
        for (&other_vlan, observation) in &self.vlans {
            let Ok(other) = observation else { continue };
            if self
                .removed
                .get(&other_vlan)
                .is_some_and(|ports| ports.contains_key(name))
            {
                continue;
            }
            let Some(port) = other.ports.get(name) else {
                continue;
            };
            if other.mode != target.mode || port.edge {
                return Err(issue(
                    Unsupported,
                    "incompatible logical port observation",
                    &port.spans,
                ));
            }
            if (port.vlan_cost && settings.cost.is_none())
                || (port.vlan_priority && settings.priority.is_none())
            {
                return Err(issue(
                    Missing,
                    "VLAN-specific port setting cannot establish another VLAN's value",
                    &port.spans,
                ));
            }
            if let Some(old) = &mut donor {
                old.spans.extend_from_slice(&port.spans);
                if old.id & old.number_mask != port.id & port.number_mask
                    || (settings.priority.is_none() && old.id != port.id)
                    || (settings.cost.is_none() && old.cost != port.cost)
                {
                    return Err(issue(
                        Contradiction,
                        "logical port observations disagree",
                        &old.spans,
                    ));
                }
            } else {
                donor = Some(port.clone());
            }
        }
        if donor.is_none()
            && (settings.edge || settings.cost.is_some() || settings.priority.is_some())
        {
            return Err(issue(
                Missing,
                "cannot establish the port vector from interface settings alone",
                &settings.spans,
            ));
        }
        let mut port = donor.ok_or_else(missing)?;
        port.observed = false;
        port.apply(settings, true)?;
        Ok(port)
    }
}

struct Profile {
    priority_step: u16,
    forwarding: &'static [&'static str],
    blocked: &'static [&'static str],
    default_mode: Option<Mode>,
}

pub(crate) fn read(
    vendor: &str,
    config: &[u8],
    file: &str,
    section: Option<&(Vec<u8>, String)>,
    scenario: bool,
) -> Evidence {
    let mut evidence = Evidence::default();
    let Some((bytes, path)) = section else {
        return evidence;
    };
    let (doc, types, profile) = match vendor {
        "iosxe" => (
            iosxe::read_text(config),
            iosxe::INTERFACE_TYPES,
            Profile {
                priority_step: iosxe::profile::STP_PRIORITY_STEP,
                forwarding: iosxe::profile::STP_FORWARDING,
                blocked: iosxe::profile::STP_NOT_FORWARDING,
                default_mode: None,
            },
        ),
        "nxos" => (
            nxos::read_text(config),
            nxos::names::TYPES,
            Profile {
                priority_step: nxos::profile::STP_PRIORITY_STEP,
                forwarding: nxos::profile::STP_FORWARDING,
                blocked: nxos::profile::STP_NOT_FORWARDING,
                default_mode: Some(Mode::RapidPvst),
            },
        ),
        _ => return evidence,
    };
    let mut global = Vec::new();
    let mapping = super::Mst::read(&doc, &mut BTreeSet::new());
    let configured_vlans: BTreeSet<_> = mapping.iter().flat_map(super::Mst::vlans).collect();
    let mst_region = mapping.map(|m| m.region);
    for line in doc.root.children() {
        let lower = line.key.to_ascii_lowercase();
        if let Some(method @ ("short" | "long")) =
            lower.strip_prefix("spanning-tree pathcost method ")
        {
            evidence.long_cost = Some(method == "long");
            evidence.cost_source = Some(SourceSpan::line(file, line.first_line));
        }
        if let Some(name) = line.key.strip_prefix("interface ") {
            let rows = evidence
                .interfaces
                .entry(name.trim().to_owned())
                .or_default();
            rows.extend(line.children().iter().filter_map(|s| setting(s, file)));
        } else if let Some(item) = setting(line, file) {
            global.push(item);
        }
    }
    let names = Names::with_types(types, evidence.interfaces.keys().map(String::as_str));
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<_> = rsim_textfsm::split_lines(&text).collect();
    let mut error = None;
    let mut starts: Vec<(usize, u16, bool)> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("VLAN") {
            if let Ok(vlan @ 1..=4094) = v.parse::<u16>() {
                starts.push((i, vlan, false));
                continue;
            }
        } else if let Some(inst) = line.strip_prefix("MST") {
            if let Ok(id @ 0..=4094) = inst.parse::<u16>() {
                starts.push((i, id, true));
                continue;
            }
        } else if !line.starts_with('%') {
            continue;
        }
        error = Some(issue(
            Kind::Unsupported,
            "unsupported spanning tree section",
            &[SourceSpan::line(path, (i + 1) as u32)],
        ));
    }
    let mut seen_mst = BTreeSet::new();
    for (i, &(start, id, is_mst)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(lines.len(), |next| next.0);
        let header = SourceSpan::line(path, (start + 1) as u32);
        if is_mst {
            let region = mst_region.clone().unwrap_or_default();
            let block = Block {
                global: &global,
                interfaces: &evidence.interfaces,
                names: &names,
                profile: &profile,
                mst_region: Some(&region),
                scenario,
            };
            let obs_res = if let Some(e) = &error {
                Err(e.clone())
            } else if !seen_mst.insert(id) {
                Err(issue(
                    Kind::Contradiction,
                    "duplicate spanning tree VLAN",
                    &[header],
                ))
            } else {
                block.observe_instance(id, true, header, &lines[start + 1..end])
            };
            let (result, mapped_vlans): (Result<Observation, Issue>, Vec<u16>) = match obs_res {
                Ok((obs, mapped)) => (Ok(obs), mapped),
                Err(e) => (Err(e), Vec::new()),
            };
            let target_vlans: Vec<u16> = if id > 0 {
                let mut vs: BTreeSet<u16> = region
                    .vlans
                    .iter()
                    .filter(|(_, inst)| **inst == id)
                    .map(|(v, _)| *v)
                    .collect();
                vs.extend(mapped_vlans);
                vs.into_iter().collect()
            } else {
                let mut vs: BTreeSet<u16> = if !mapped_vlans.is_empty() {
                    mapped_vlans.into_iter().collect()
                } else {
                    configured_vlans
                        .iter()
                        .copied()
                        .filter(|v| !region.vlans.contains_key(v))
                        .collect()
                };
                if vs.is_empty() {
                    vs.insert(1);
                }
                vs.into_iter().collect()
            };
            for vlan in target_vlans {
                evidence.vlans.insert(vlan, result.clone());
            }
            continue;
        }
        let vlan = id;
        let result = if let Some(e) = &error {
            Err(e.clone())
        } else if let Some(previous) = evidence.vlans.get(&vlan) {
            let mut spans = match previous {
                Ok(v) => v.spans.clone(),
                Err(e) => e.spans.clone(),
            };
            spans.push(header);
            Err(issue(
                Kind::Contradiction,
                "duplicate spanning tree VLAN",
                &spans,
            ))
        } else {
            let block = Block {
                global: &global,
                interfaces: &evidence.interfaces,
                names: &names,
                profile: &profile,
                mst_region: None,
                scenario,
            };
            block
                .observe_instance(vlan, false, header, &lines[start + 1..end])
                .map(|(obs, _)| obs)
        };
        evidence.vlans.insert(vlan, result);
    }
    evidence
}

struct Block<'a> {
    global: &'a [Setting],
    interfaces: &'a BTreeMap<String, Vec<Setting>>,
    names: &'a Names,
    profile: &'a Profile,
    mst_region: Option<&'a MstRegion>,
    scenario: bool,
}

impl Block<'_> {
    fn observe_instance(
        &self,
        id: u16,
        is_mst: bool,
        header: SourceSpan,
        lines: &[&str],
    ) -> Result<(Observation, Vec<u16>), Issue> {
        use Kind::*;
        let config = settings(self.global, id, is_mst, false)?;
        let mut spans = config.spans;
        spans.push(header.clone());
        let mut mode = config.mode.or(self.profile.default_mode);
        if is_mst && mode.is_none() {
            mode = Some(Mode::Mst);
        }
        if config.vlan_priority && mode.is_some_and(Mode::common) {
            return Err(issue(
                Unsupported,
                "per-VLAN priority in a common tree",
                &spans,
            ));
        }
        let mut root = None;
        let mut bridge = None;
        let mut root_cost = None;
        let mut root_port = None;
        let mut local_root = false;
        let mut protocol = false;
        let mut pending = None;
        let mut table = false;
        let mut ports = BTreeMap::new();
        let mut ids = BTreeMap::new();
        let mut mapped_vlans = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let w: Vec<_> = line.split_whitespace().collect();
            if w.is_empty() || line.trim_start().starts_with("---") {
                continue;
            }
            let span = SourceSpan::line(&header.file, header.first_line + i as u32 + 1);
            if table {
                if ports.len() >= 4095 {
                    return Err(issue(Limit, "spanning tree port limit reached", &[span]));
                }
                let name = self.names.resolve(w[0]);
                let port = self.port(id, is_mst, &name, &w, span.clone())?;
                if mode.is_some_and(Mode::common) && (port.vlan_cost || port.vlan_priority) {
                    return Err(issue(
                        Unsupported,
                        "per-VLAN port setting in a common tree",
                        &port.spans,
                    ));
                }
                if let Some(other) = ids.insert(port.id, span.clone()) {
                    return Err(issue(
                        Contradiction,
                        "duplicate spanning tree port ID",
                        &[other, span],
                    ));
                }
                if let Some(mut other) = ports.insert(name, port) {
                    other.spans.push(span);
                    return Err(issue(
                        Contradiction,
                        "duplicate spanning tree port",
                        &other.spans,
                    ));
                }
                continue;
            }
            spans.push(span);
            let bad = || issue(Contradiction, "contradictory spanning tree header", &spans);
            let invalid = || issue(Unsupported, "unreadable spanning tree header", &spans);
            match w.as_slice() {
                ["Spanning", "tree", "enabled", "protocol", word] => {
                    if protocol {
                        return Err(bad());
                    }
                    // The protocol alone cannot distinguish a common tree
                    // from a separate tree for each VLAN.
                    let Some(active_mode) = mode else {
                        return Err(issue(Missing, "spanning tree mode not configured", &spans));
                    };
                    let ok = match *word {
                        "rstp" => matches!(active_mode, Mode::RapidPvst | Mode::Rstp),
                        "ieee" | "stp" => matches!(active_mode, Mode::Pvst | Mode::Stp),
                        "mstp" => active_mode == Mode::Mst,
                        _ => return Err(invalid()),
                    };
                    if !ok {
                        return Err(issue(
                            Contradiction,
                            "spanning tree protocol disagrees with configured mode",
                            &spans,
                        ));
                    }
                    protocol = true;
                }
                ["Vlans", "mapped:", rest @ ..] if is_mst => {
                    spans.pop();
                    let joined = rest.join("");
                    if let Some(ranges) = nxos::config::vlan_list(&joined) {
                        for (lo, hi) in ranges {
                            mapped_vlans.extend(lo..=hi);
                        }
                    }
                }
                [
                    "Regional" | "CIST" | "Internal" | "Rem" | "Operational" | "Configured",
                    ..,
                ] if is_mst => {
                    spans.pop();
                }
                [
                    kind @ ("Root" | "Bridge"),
                    "ID",
                    "Priority",
                    value,
                    rest @ ..,
                ] => {
                    let priority = value.parse::<u16>().map_err(|_| invalid())?;
                    if !mode.is_some_and(Mode::common) && priority & 0xfff != id {
                        return Err(bad());
                    }
                    if !rest.is_empty() {
                        let ["(priority", base, "sys-id-ext", extension] = rest else {
                            return Err(invalid());
                        };
                        let base = base.parse::<u16>().map_err(|_| invalid())?;
                        let extension = extension
                            .trim_end_matches(')')
                            .parse::<u16>()
                            .map_err(|_| invalid())?;
                        if priority & 0xf000 != base || priority & 0xfff != extension {
                            return Err(bad());
                        }
                    }
                    if pending.replace((*kind == "Root", priority)).is_some() {
                        return Err(bad());
                    }
                }
                ["Address", address] => {
                    let (is_root, priority) = pending.take().ok_or_else(invalid)?;
                    let bytes = nxos::state::mac(address).ok_or_else(invalid)?.0;
                    if bytes == [0; 6] || bytes[0] & 1 != 0 {
                        return Err(invalid());
                    }
                    let mac = bytes
                        .into_iter()
                        .fold(0u64, |acc, b| (acc << 8) | u64::from(b));
                    let target = if is_root { &mut root } else { &mut bridge };
                    if target.replace(BridgeId { priority, mac }).is_some() {
                        return Err(bad());
                    }
                }
                ["This", "bridge", "is", "the", "root"] => local_root = true,
                ["Cost", value] => {
                    if root_cost
                        .replace(value.parse().map_err(|_| invalid())?)
                        .is_some()
                    {
                        return Err(bad());
                    }
                }
                ["Port", id, name] => {
                    let name = name
                        .strip_prefix('(')
                        .and_then(|n| n.strip_suffix(')'))
                        .ok_or_else(invalid)?;
                    let n = id.parse::<u16>().map_err(|_| invalid())?;
                    if root_port.replace((n, self.names.resolve(name))).is_some() {
                        return Err(bad());
                    }
                }
                ["Interface", "Role", "Sts", "Cost", "Prio.Nbr", "Type"] => table = true,
                ["Hello" | "Aging", "Time", ..] => {
                    spans.pop();
                }
                _ => return Err(invalid()),
            }
        }
        if pending.is_some() {
            return Err(issue(
                Missing,
                "incomplete spanning tree identifier",
                &spans,
            ));
        }
        let (Some(root), Some(mut bridge)) = (root, bridge) else {
            return Err(issue(Missing, "missing root or local bridge ID", &[header]));
        };
        if !protocol || !table {
            return Err(issue(
                Missing,
                "incomplete spanning tree observation",
                &spans,
            ));
        }
        if local_root && bridge != root
            || bridge == root && (root_port.is_some() || root_cost.is_some_and(|c| c != 0))
        {
            return Err(issue(
                Contradiction,
                "root identification disagrees with local bridge",
                &spans,
            ));
        }
        if let Some((id, name)) = &root_port {
            let Some(port) = ports.get(name) else {
                return Err(issue(Missing, "root port observation missing", &spans));
            };
            if port.id & port.number_mask != *id || port.role != Role::Root {
                spans.extend_from_slice(&port.spans);
                return Err(issue(
                    Contradiction,
                    "root port disagrees with port row",
                    &spans,
                ));
            }
        }
        if let Some(p) = config.priority {
            let effective = p | (bridge.priority & 0xfff);
            if !self.scenario && effective != bridge.priority {
                return Err(issue(
                    Contradiction,
                    "configured bridge priority disagrees with observation",
                    &spans,
                ));
            }
            bridge.priority = effective;
        }
        let Some(mode) = mode else {
            return Err(issue(Missing, "spanning tree mode not configured", &spans));
        };
        Ok((
            Observation {
                mode,
                mst_region: self.mst_region.cloned(),
                bridge,
                configured_priority: config.priority.is_some(),
                root,
                root_cost,
                root_port: root_port.map(|(_, name)| name),
                ports,
                spans,
            },
            mapped_vlans,
        ))
    }

    fn port(
        &self,
        instance: u16,
        is_mst: bool,
        name: &str,
        w: &[&str],
        span: SourceSpan,
    ) -> Result<Port, Issue> {
        use Kind::*;
        let bad = || {
            issue(
                Unsupported,
                "unsupported spanning tree port row",
                std::slice::from_ref(&span),
            )
        };
        let [_, role, state, cost, id, flags @ ..] = w else {
            return Err(bad());
        };
        let edge = match flags {
            ["P2p"] => false,
            ["P2p", "Edge"] | ["Edge", "P2p"] => true,
            _ => return Err(bad()),
        };
        let role = match *role {
            "Root" => Role::Root,
            "Desg" => Role::Designated,
            "Altn" => Role::Alternate,
            _ => return Err(bad()),
        };
        let state = state.to_ascii_lowercase();
        let forwarding = if self.profile.forwarding.contains(&state.as_str()) {
            true
        } else if state == "blk" && self.profile.blocked.contains(&state.as_str()) {
            false
        } else {
            return Err(bad());
        };
        if forwarding == (role == Role::Alternate) || edge && role != Role::Designated {
            return Err(issue(
                Contradiction,
                "spanning tree role disagrees with port state",
                &[span],
            ));
        }
        let (priority, number) = id.split_once('.').ok_or_else(bad)?;
        let priority = priority.parse::<u16>().map_err(|_| bad())?;
        let number = number.parse::<u16>().map_err(|_| bad())?;
        let step = self.profile.priority_step;
        let number_mask = (step << 8) - 1;
        if priority > 255 || !priority.is_multiple_of(step) || !(1..=number_mask).contains(&number)
        {
            return Err(bad());
        }
        let cost = path_cost(cost).ok_or_else(bad)?;
        let mut port = Port {
            id: (priority << 8) | number,
            number_mask,
            cost,
            observed_cost: cost,
            role,
            forwarding,
            edge,
            observed: true,
            configured_cost: false,
            configured_priority: false,
            vlan_cost: false,
            vlan_priority: false,
            spans: vec![span],
        };
        let Some(lines) = self.interfaces.get(name) else {
            return Err(issue(
                Missing,
                "port absent from running config",
                &port.spans,
            ));
        };
        port.apply(settings(lines, instance, is_mst, true)?, self.scenario)?;
        Ok(port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::patch::merge_text;

    const XE: &str = "spanning-tree mode rapid-pvst\ninterface GigabitEthernet1/0/1\n switchport mode trunk\ninterface GigabitEthernet1/0/5\n switchport mode trunk\n";
    const TREE: &str = "VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    4106
             Address     0000.5e00.5310
             Cost        4
             Port        42 (GigabitEthernet1/0/1)
  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)
             Address     0000.5e00.5320
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi1/0/1             Root FWD 4         128.42   P2p
Gi1/0/5             Altn BLK 4         128.43   P2p
";
    const P: &str = "GigabitEthernet1/0/5";
    fn observe(config: &str, tree: &str, scenario: bool) -> Evidence {
        read(
            "iosxe",
            config.as_bytes(),
            "config",
            Some(&(tree.as_bytes().to_vec(), "stp".into())),
            scenario,
        )
    }

    #[test]
    fn the_mode_and_observed_vectors_keep_their_sources() {
        for (configured, protocol, expected) in [
            ("rapid-pvst", "rstp", Mode::RapidPvst),
            ("pvst", "ieee", Mode::Pvst),
            ("stp", "ieee", Mode::Stp),
            ("rstp", "rstp", Mode::Rstp),
        ] {
            let e = observe(
                &XE.replace("rapid-pvst", configured),
                &TREE.replace("rstp", protocol),
                false,
            );
            let obs = e.vlans[&10].as_ref().unwrap();
            assert_eq!(obs.mode, expected);
            assert_eq!(
                obs.bridge,
                BridgeId {
                    priority: 32778,
                    mac: 0x0000_5e00_5320
                }
            );
            assert_eq!(obs.root.priority, 4106);
            assert_eq!(obs.root_cost, Some(4));
            assert_eq!(obs.root_port.as_deref(), Some("GigabitEthernet1/0/1"));
            assert!(obs.spans.contains(&SourceSpan::line("config", 1)));
            assert!(obs.spans.contains(&SourceSpan::line("stp", 8)));
            let port = &obs.ports[P];
            assert_eq!(
                (port.id, port.cost, port.role, port.forwarding),
                (0x802b, 4, Role::Alternate, false)
            );
            assert_eq!(port.spans, [SourceSpan::line("stp", 12)]);
        }
        let no_mode = XE.lines().skip(1).collect::<Vec<_>>().join("\n");
        assert_eq!(
            observe(&no_mode, TREE, false).vlans[&10]
                .as_ref()
                .unwrap_err()
                .kind,
            Kind::Missing
        );
    }

    fn a_repeated_priority_without_an_address_cannot_confirm_the_root() {
        let text = TREE.replace("Interface ", "  Root ID    Priority    8202\nInterface ");
        let evidence = observe(XE, &text, false);
        assert_eq!(
            evidence.vlans[&10].as_ref().unwrap_err().kind,
            Kind::Missing
        );
    }

    #[test]
    fn the_active_members_of_a_channel_must_agree_with_the_observation() {
        let cfg = format!(
            "{XE}interface GigabitEthernet1/0/6\n switchport mode trunk\ninterface Port-channel1\n switchport mode trunk\n"
        );
        let mut data = observe(&cfg, TREE, false);
        let mut active = BTreeMap::from([(P.to_string(), "Port-channel1".to_string())]);
        assert!(data.channel("Port-channel1", &active).is_err());
        let text = "1      Po1(SU)         LACP      Gi1/0/1(P)     Gi1/0/5(P)\n";
        data.read_members(
            "iosxe",
            &BTreeMap::from([(
                "bundle_members".into(),
                (text.as_bytes().to_vec(), "members".into()),
            )]),
        );
        assert!(data.channel("Port-channel1", &active).is_err());
        active.insert("GigabitEthernet1/0/1".into(), "Port-channel1".into());
        assert_eq!(
            data.channel("Port-channel1", &active).unwrap(),
            Some(&SourceSpan::line("members", 1))
        );
        active.insert("GigabitEthernet1/0/6".into(), "Port-channel1".into());
        assert!(data.channel("Port-channel1", &active).is_err());
        assert_eq!(data.channel(P, &active), Ok(None));
        let with_spare = text.replace("Gi1/0/1(P)", "Gi1/0/1(P) Gi1/0/6(H)");
        data.read_members(
            "iosxe",
            &BTreeMap::from([(
                "bundle_members".into(),
                (with_spare.into_bytes(), "members".into()),
            )]),
        );
        assert!(data.channel("Port-channel1", &active).is_ok());
    }

    #[test]
    fn explicit_edits_replace_cost_and_priority_only_in_the_scenario() {
        let base = format!("{XE} spanning-tree vlan 10 cost 4\n");
        let text=merge_text(&base,"spanning-tree vlan 10 priority 8192\ninterface GigabitEthernet1/0/5\n spanning-tree vlan 10 cost 12\n spanning-tree vlan 10 port-priority 64\n",iosxe::read_text,&iosxe::profile::MERGE).unwrap();
        assert!(!text.contains("vlan 10 cost 4"));
        assert_eq!(
            observe(&text, TREE, false).vlans[&10]
                .as_ref()
                .unwrap_err()
                .kind,
            Kind::Contradiction
        );
        let e = observe(&text, TREE, true);
        let obs = e.vlans[&10].as_ref().unwrap();
        assert_eq!(obs.bridge.priority, 8202);
        let port = &obs.ports[P];
        assert_eq!((port.cost, port.id), (12, 0x402b));
        assert!(port.configured_cost);
        assert_eq!(port.spans.len(), 3);
    }

    #[test]
    fn uncertain_or_inconsistent_evidence_cannot_validate_a_tree() {
        crate::cases::check!(
            uncertain_or_inconsistent_evidence_cannot_validate_a_tree_case,
            a_repeated_priority_without_an_address_cannot_confirm_the_root,
        );
    }

    fn uncertain_or_inconsistent_evidence_cannot_validate_a_tree_case() {
        for (tree,kind) in [
            (TREE.replace("Altn BLK","Altn FWD"),Kind::Contradiction),
            (TREE.replace("128.43","128.42"),Kind::Contradiction),
            (TREE.replace("Altn BLK","Altn LRN"),Kind::Unsupported),
            (TREE.replace("P2p","Shr"),Kind::Unsupported),
            (TREE.replace("128.43","128.0"),Kind::Unsupported),
            (TREE.replace("  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)\n             Address     0000.5e00.5320\n",""),Kind::Missing),
        ]{assert_eq!(observe(XE,&tree,false).vlans[&10].as_ref().unwrap_err().kind,kind);}
        let guarded = observe(&format!("{XE} spanning-tree guard root\n"), TREE, false);
        assert_eq!(
            guarded.vlans[&10].as_ref().unwrap_err().kind,
            Kind::Unsupported
        );
    }

    fn vlan_20() -> String {
        TREE.replace("VLAN0010", "VLAN0020")
            .replace("4106", "4116")
            .replace("32778", "32788")
            .replace("ext 10", "ext 20")
    }

    #[test]
    fn removing_bridge_priority_invalidates_only_its_vlan() {
        let trees = format!("{TREE}\n{}", vlan_20());
        let base = format!("spanning-tree vlan 10 priority 32768\n{XE}");
        let old = observe(&base, &trees, false);
        let mut changed = observe(XE, &trees, true);
        changed.check_removals(&old);
        let gap = changed.vlans[&10].as_ref().unwrap_err();
        assert_eq!(gap.kind, Kind::Missing);
        assert!(gap.spans.contains(&SourceSpan::line("config", 1)));
        assert_eq!(changed.vlans[&20].as_ref().unwrap().bridge.priority, 32788);
        assert_eq!(old.vlans[&10].as_ref().unwrap().bridge.priority, 32778);
    }

    #[test]
    fn removing_port_settings_cannot_restore_a_stale_port_vector() {
        let trees = format!("{TREE}\n{}", vlan_20());
        for setting in ["cost 4", "port-priority 128"] {
            let base = format!("{XE} spanning-tree vlan 10 {setting}\n");
            let old = observe(&base, &trees, false);
            let mut changed = observe(XE, &trees, true);
            changed.check_removals(&old);
            let gap = changed.port(10, P).unwrap_err();
            assert_eq!(gap.kind, Kind::Missing);
            assert!(gap.spans.contains(&SourceSpan::line("config", 6)));
            assert_eq!(changed.port(20, P).unwrap().cost, 4);
            assert_eq!(changed.port(10, "GigabitEthernet1/0/1").unwrap().id, 0x802a);
            assert_eq!(old.port(10, P).unwrap().id, 0x802b);
        }
    }

    #[test]
    fn removal_cannot_supply_a_donor_but_a_remaining_explicit_value_can() {
        let trees = format!("{TREE}\n{}", vlan_20().split_once("Gi1/0/5").unwrap().0);
        let base = format!("{XE} spanning-tree cost 9\n spanning-tree vlan 10 cost 4\n");
        let old = observe(&base, &trees, false);
        let mut removed = observe(XE, &trees, true);
        removed.check_removals(&old);
        assert_eq!(removed.port(20, P).unwrap_err().kind, Kind::Missing);
        let mut inherited = observe(&format!("{XE} spanning-tree cost 9\n"), &trees, true);
        inherited.check_removals(&old);
        assert_eq!(inherited.port(10, P).unwrap().cost, 9);
        assert_eq!(inherited.port(20, P).unwrap().cost, 9);
    }

    #[test]
    fn a_new_vlan_can_reuse_a_logical_port_number_but_a_new_port_cannot() {
        let second = TREE
            .replace("VLAN0010", "VLAN0020")
            .replace("4106", "4116")
            .replace("32778", "32788")
            .replace("ext 10", "ext 20");
        let tree = format!("{}\n{second}", TREE.split_once("Gi1/0/5").unwrap().0);
        let e = observe(XE, &tree, true);
        let p = e.port(10, P).unwrap();
        assert!(!p.observed);
        assert_eq!(p.id, 0x802b);
        assert_eq!(
            e.port(10, "GigabitEthernet1/0/43").unwrap_err().kind,
            Kind::Missing
        );
        let interface = "GigabitEthernet1/0/43";
        let new = format!("{XE}interface {interface}\n switchport mode trunk\n");
        assert_eq!(
            observe(&new, &tree, true)
                .port(10, interface)
                .unwrap_err()
                .detail,
            MISSING_PORT
        );
        for setting in ["portfast", "cost 1999", "port-priority 64"] {
            let configured = observe(&format!("{new} spanning-tree {setting}\n"), &tree, true);
            assert_ne!(
                configured.port(10, interface).unwrap_err().detail,
                MISSING_PORT,
                "{setting}"
            );
        }
        let scoped = observe(&format!("{XE} spanning-tree vlan 20 cost 4\n"), &tree, true);
        assert_eq!(scoped.port(10, P).unwrap_err().kind, Kind::Missing);
    }

    #[test]
    fn nxos_port_channel_rows_give_a_13_bit_port_number() {
        let base =
            "spanning-tree mode rapid-pvst\ninterface port-channel20\ninterface Ethernet1/5\n";
        for number in [4096u16, 4115] {
            let tree = TREE
                .replace(
                    "42 (GigabitEthernet1/0/1)",
                    &format!("{number} (port-channel20)"),
                )
                .replace("Gi1/0/1", "Po20")
                .replace("Gi1/0/5", "Eth1/5")
                .replace("128.42", &format!("128.{number}"))
                .replace("Altn BLK", "Desg FWD");
            let section = (tree.into_bytes(), "stp".into());
            for (priority, edit) in [(128u16, ""), (64, "  spanning-tree port-priority 64\n")] {
                let cfg = base.replace("interface Ethernet", &format!("{edit}interface Ethernet"));
                let e = read(
                    "nxos",
                    cfg.as_bytes(),
                    "config",
                    Some(&section),
                    !edit.is_empty(),
                );
                let obs = e.vlans[&10].as_ref().unwrap();
                assert_eq!(obs.ports["port-channel20"].id, (priority << 8) | number);
            }
            let xe = TREE.replace("128.42", &format!("128.{number}"));
            assert_eq!(
                observe(XE, &xe, false).vlans[&10]
                    .as_ref()
                    .unwrap_err()
                    .kind,
                Kind::Unsupported
            );
        }
    }

    #[test]
    fn nxos_resolves_interface_names_and_rejects_unconfirmed_state_words() {
        let config =
            b"spanning-tree mode rapid-pvst\ninterface Ethernet1/1\ninterface Ethernet1/5\n";
        let tree = TREE
            .replace("GigabitEthernet1/0/1", "Ethernet1/1")
            .replace("Gi1/0/", "Eth1/");
        let nx = |s: &str| {
            read(
                "nxos",
                config,
                "config",
                Some(&(s.as_bytes().to_vec(), "stp".into())),
                false,
            )
        };
        let blocked = nx(&tree);
        let port = &blocked.vlans[&10].as_ref().unwrap().ports["Ethernet1/5"];
        assert_eq!(port.role, Role::Alternate);
        assert!(!port.forwarding);
        assert_eq!(
            nx(&tree.replace("Altn BLK", "Altn LRN")).vlans[&10]
                .as_ref()
                .unwrap_err()
                .kind,
            Kind::Unsupported
        );
        let valid = nx(&tree.replace("Altn BLK", "Desg FWD"));
        assert!(valid.vlans[&10].as_ref().unwrap().ports["Ethernet1/5"].forwarding);
    }

    #[test]
    fn mst_sections_map_to_configured_vlans_and_apply_instance_settings() {
        let cfg = "\
spanning-tree mode mst
spanning-tree mst configuration
 name DC1
 revision 2
 instance 1 vlan 10,20
spanning-tree mst 1 priority 8192
vlan 10,20,30
interface GigabitEthernet1/0/1
 switchport mode trunk
interface GigabitEthernet1/0/5
 switchport mode trunk
 spanning-tree mst 1 cost 100
";
        let tree = "\
MST0
  Spanning tree enabled protocol mstp
  Root ID    Priority    32768
             Address     0000.5e00.5310
             Cost        4
             Port        42 (GigabitEthernet1/0/1)
  Bridge ID  Priority    32768  (priority 32768 sys-id-ext 0)
             Address     0000.5e00.5320
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi1/0/1             Root FWD 4         128.42   P2p
Gi1/0/5             Altn BLK 4         128.43   P2p

MST1
  Spanning tree enabled protocol mstp
  Root ID    Priority    4097
             Address     0000.5e00.5310
             Cost        100
             Port        42 (GigabitEthernet1/0/1)
  Bridge ID  Priority    8193   (priority 8192 sys-id-ext 1)
             Address     0000.5e00.5320
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi1/0/1             Root FWD 100       128.42   P2p
Gi1/0/5             Altn BLK 100       128.43   P2p
";
        let e = observe(cfg, tree, false);
        let obs10 = e.vlans[&10].as_ref().expect("VLAN 10 mapped to MST1");
        assert_eq!(obs10.mode, Mode::Mst);
        assert_eq!(obs10.bridge.priority, 8193);
        assert_eq!(obs10.ports[P].cost, 100);
        assert!(obs10.ports[P].configured_cost);
        assert_eq!(e.vlans[&20], e.vlans[&10]);
        let obs30 = e.vlans[&30].as_ref().expect("VLAN 30 mapped to MST0");
        assert_eq!(obs30.bridge.priority, 32768);
        assert_eq!(obs30.ports[P].cost, 4);
    }
}
