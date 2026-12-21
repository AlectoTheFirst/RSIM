//! The reader of the sections of a branch into a [`Branch`]: the locations,
//! the devices, the patch panels with their ports and the cables with their
//! 2 endpoints. Each record keeps the span of its row.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::SourceSpan;

use crate::velocloud::json::{J, Parsed};

/// The status of a device that the device match and the cable trace leave
/// out.
pub const RETIRED: &str = "decommissioned";

/// The role of the location of a site.
pub const SITE: &str = "site";

/// The longest chain of hosting devices that [`Branch::sites`] follows.
pub const HOST_DEPTH: usize = 8;

/// A location of the section `locations`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    pub id: String,
    /// `region`, `country`, `metro`, `site`, `room`, `rack` or `other`.
    pub role: String,
    pub name: Option<String>,
    pub shortname: Option<String>,
    pub parent_id: Option<String>,
    pub span: SourceSpan,
}

/// A device of the section `devices`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub source_kind: String,
    /// True for the port of a provider, which is no device of the twin.
    pub provider_port: bool,
    pub name: Option<String>,
    pub serial: Option<String>,
    pub status: Option<String>,
    /// The management address, with or without a prefix length.
    pub primary_address: Option<String>,
    pub rack_id: Option<String>,
    pub hosting_device_id: Option<String>,
    pub deployment_location_id: Option<String>,
    /// The identifier of a provider port at its provider.
    pub external_id: Option<String>,
    pub span: SourceSpan,
}

impl Device {
    /// True for a device with the status [`RETIRED`].
    pub fn retired(&self) -> bool {
        self.status.as_deref() == Some(RETIRED)
    }

    /// The name, else the id.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }
}

/// A port of a patch panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub id: String,
    pub name: Option<String>,
    /// The label of the port.
    pub port_id: Option<String>,
    /// The `id` of the rear port of a front port.
    pub rear_port_id: Option<String>,
    pub span: SourceSpan,
}

impl Port {
    /// The label, else the name, else the id.
    pub fn label(&self) -> &str {
        self.port_id
            .as_deref()
            .or(self.name.as_deref())
            .unwrap_or(&self.id)
    }
}

/// A patch panel of the section `patch_panels`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Panel {
    pub id: String,
    pub panel_id: Option<String>,
    pub name: Option<String>,
    pub panel_type: Option<String>,
    pub rack_id: Option<String>,
    pub front_ports: Vec<Port>,
    pub rear_ports: Vec<Port>,
    pub span: SourceSpan,
}

impl Panel {
    /// The `panel_id`, else the name, else the id.
    pub fn label(&self) -> &str {
        self.panel_id
            .as_deref()
            .or(self.name.as_deref())
            .unwrap_or(&self.id)
    }
}

/// The role of an endpoint of a cable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Interface,
    PanelFront,
    PanelRear,
    Console,
    Unknown,
}

impl Role {
    fn of(text: Option<&str>) -> Role {
        match text {
            Some("interface") => Role::Interface,
            Some("panel_front") => Role::PanelFront,
            Some("panel_rear") => Role::PanelRear,
            Some("console") => Role::Console,
            _ => Role::Unknown,
        }
    }
}

/// An endpoint of a cable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub role: Role,
    pub source_kind: String,
    /// The `id` of the interface or of the port of a patch panel.
    pub id: String,
    /// The `id` of the device and the name of the interface, for an
    /// interface or a console port.
    pub interface: Option<(String, String)>,
}

/// A cable of the section `cables`, with 2 endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cable {
    pub id: String,
    pub name: Option<String>,
    /// The printed label.
    pub cable_id: Option<String>,
    pub cable_type: Option<String>,
    pub length_cm: Option<u32>,
    pub endpoints: [Endpoint; 2],
    pub span: SourceSpan,
}

impl Cable {
    /// The name, else the id.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }
}

/// The sections of a branch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Branch {
    /// The store device.
    pub device: String,
    pub locations: Vec<Location>,
    pub devices: Vec<Device>,
    pub panels: Vec<Panel>,
    pub cables: Vec<Cable>,
    pub notes: Vec<String>,
}

/// The locations and the devices of a branch by their `id`.
struct Tree<'a> {
    locations: BTreeMap<&'a str, &'a Location>,
    devices: BTreeMap<&'a str, &'a Device>,
}

impl<'a> Tree<'a> {
    /// The location with the role [`SITE`] at or above the location `start`.
    fn site_above(&self, start: &str) -> Option<&'a Location> {
        let mut cur = self.locations.get(start).copied();
        // A chain with more steps than locations has a cycle.
        for _ in 0..=self.locations.len() {
            let l = cur?;
            if l.role == SITE {
                return Some(l);
            }
            cur = l
                .parent_id
                .as_deref()
                .and_then(|p| self.locations.get(p).copied());
        }
        None
    }

    fn site(&self, d: &Device, depth: usize) -> Option<&'a Location> {
        if let Some(s) = d.rack_id.as_deref().and_then(|r| self.site_above(r)) {
            return Some(s);
        }
        if depth > 0
            && let Some(h) = d
                .hosting_device_id
                .as_deref()
                .and_then(|h| self.devices.get(h).copied())
            && let Some(s) = self.site(h, depth - 1)
        {
            return Some(s);
        }
        d.deployment_location_id
            .as_deref()
            .and_then(|l| self.site_above(l))
    }
}

impl Branch {
    /// The site of each device, by the `id` of the device: the location
    /// with the role [`SITE`] at or above its rack, else the site of its
    /// hosting device, else the site at or above the location of its
    /// deployment.
    pub fn sites(&self) -> BTreeMap<&str, &Location> {
        let tree = Tree {
            locations: self.locations.iter().map(|l| (l.id.as_str(), l)).collect(),
            devices: self.devices.iter().map(|d| (d.id.as_str(), d)).collect(),
        };
        self.devices
            .iter()
            .filter_map(|d| Some((d.id.as_str(), tree.site(d, HOST_DEPTH)?)))
            .collect()
    }
}

/// The ids that 2 or more records of a section have, each with a note.
fn duplicates<'a>(
    section: &str,
    ids: impl Iterator<Item = &'a str>,
    notes: &mut Vec<String>,
) -> BTreeSet<String> {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for id in ids {
        *count.entry(id).or_default() += 1;
    }
    let mut out = BTreeSet::new();
    for (id, n) in count {
        if n > 1 {
            notes.push(format!(
                "{section}: the id {id} is on {n} records, not read"
            ));
            out.insert(id.to_string());
        }
    }
    out
}

/// The records of a list section, each with its `id`. A record with no
/// `id` gives a note.
fn rows<'a>(p: &'a Parsed, section: &str, notes: &mut Vec<String>) -> Vec<(String, J<'a>)> {
    let Some(root) = p.root(section) else {
        if !p.sections.contains_key(section)
            && !notes.iter().any(|n| n.starts_with(&format!("{section}: ")))
        {
            notes.push(format!("{section}: section not collected"));
        }
        return Vec::new();
    };
    if !root.v.is_array() {
        notes.push(format!("{section}: not a list"));
        return Vec::new();
    }
    let mut out = Vec::new();
    for x in root.elems() {
        match x.str("id") {
            Some(id) => out.push((id.to_string(), x)),
            None => notes.push(format!(
                "{section}: the record at line {} has no id, not read",
                x.s.first_line
            )),
        }
    }
    out
}

fn port(id: String, x: J<'_>) -> Port {
    Port {
        id,
        name: x.text("name"),
        port_id: x.text("port_id"),
        rear_port_id: x.text("rear_port_id"),
        span: x.span(),
    }
}

/// The ports of the list `key` of a patch panel.
fn ports(x: J<'_>, key: &str) -> Vec<Port> {
    x.list(key)
        .into_iter()
        .filter_map(|p| Some(port(p.str("id")?.to_string(), p)))
        .collect()
}

fn endpoint(x: J<'_>) -> Option<Endpoint> {
    let interface = match (x.str("device_id"), x.str("interface_name")) {
        (Some(d), Some(n)) => Some((d.to_string(), n.to_string())),
        _ => None,
    };
    Some(Endpoint {
        role: Role::of(x.str("role")),
        source_kind: x.str("source_kind").unwrap_or_default().to_string(),
        id: x.str("id").filter(|id| !id.trim().is_empty())?.to_string(),
        interface,
    })
}

/// Reads the sections of the branch of the store device `device`.
///
/// A warning of `meta.schema_warnings` gives the note `schema warning:
/// <text>`. The records of an `id` that 2 or more records of a section, or
/// 2 or more ports of the patch panels, have are left out with a note. A
/// cable with a count of endpoints other than 2 is left out with a note.
pub fn read(device: &str, p: &Parsed) -> Branch {
    let mut notes: Vec<String> = p.notes.clone();
    match p.root("meta") {
        Some(meta) => {
            for w in meta
                .get("schema_warnings")
                .map(J::elems)
                .unwrap_or_default()
            {
                if let Some(text) = w.v.as_str() {
                    notes.push(format!("schema warning: {text}"));
                }
            }
        }
        None if !p.sections.contains_key("meta")
            && !notes.iter().any(|n| n.starts_with("meta: ")) =>
        {
            notes.push("meta: section not collected".to_string());
        }
        None => {}
    }

    let mut locations: Vec<Location> = rows(p, "locations", &mut notes)
        .into_iter()
        .map(|(id, x)| Location {
            id,
            role: x.str("role").unwrap_or("other").to_string(),
            name: x.text("name"),
            shortname: x.text("shortname"),
            parent_id: x.text("parent_id"),
            span: x.span(),
        })
        .collect();
    let twice = duplicates(
        "locations",
        locations.iter().map(|l| l.id.as_str()),
        &mut notes,
    );
    locations.retain(|l| !twice.contains(&l.id));

    let mut devices: Vec<Device> = rows(p, "devices", &mut notes)
        .into_iter()
        .map(|(id, x)| Device {
            id,
            source_kind: x.str("source_kind").unwrap_or_default().to_string(),
            provider_port: x.bool("is_provider_port").unwrap_or(false),
            name: x.text("name"),
            serial: x.text("serial"),
            status: x.text("status"),
            primary_address: x.text("primary_address"),
            rack_id: x.text("rack_id"),
            hosting_device_id: x.text("hosting_device_id"),
            deployment_location_id: x.text("deployment_location_id"),
            external_id: x.text("external_id"),
            span: x.span(),
        })
        .collect();
    let twice = duplicates("devices", devices.iter().map(|d| d.id.as_str()), &mut notes);
    devices.retain(|d| !twice.contains(&d.id));

    let mut panels: Vec<Panel> = rows(p, "patch_panels", &mut notes)
        .into_iter()
        .map(|(id, x)| Panel {
            id,
            panel_id: x.text("panel_id"),
            name: x.text("name"),
            panel_type: x.text("panel_type"),
            rack_id: x.text("rack_id"),
            front_ports: ports(x, "front_ports"),
            rear_ports: ports(x, "rear_ports"),
            span: x.span(),
        })
        .collect();
    let twice = duplicates(
        "patch_panels",
        panels.iter().map(|p| p.id.as_str()),
        &mut notes,
    );
    panels.retain(|p| !twice.contains(&p.id));
    let twice = duplicates(
        "patch_panels ports",
        panels
            .iter()
            .flat_map(|p| p.front_ports.iter().chain(&p.rear_ports))
            .map(|p| p.id.as_str()),
        &mut notes,
    );
    for panel in &mut panels {
        panel.front_ports.retain(|p| !twice.contains(&p.id));
        panel.rear_ports.retain(|p| !twice.contains(&p.id));
    }

    let mut owners = BTreeMap::new();
    for panel in &panels {
        for port in &panel.front_ports {
            owners.insert(port.id.as_str(), (panel.id.as_str(), Role::PanelFront));
        }
        for port in &panel.rear_ports {
            owners.insert(port.id.as_str(), (panel.id.as_str(), Role::PanelRear));
        }
    }
    let mut cables: Vec<Cable> = Vec::new();
    let records = rows(p, "cables", &mut notes);
    let twice = duplicates(
        "cables",
        records.iter().map(|(id, _)| id.as_str()),
        &mut notes,
    );
    for (id, x) in records {
        let ends = x.get("endpoints");
        let name = x.text("name");
        let label = name.as_deref().unwrap_or(&id);
        let count = ends.and_then(|e| e.v.as_array()).map_or(0, Vec::len);
        if count != 2 {
            notes.push(format!(
                "cables: the endpoint count of the cable {label} is {count}, not read"
            ));
            continue;
        }
        let rows = ends.map(J::elems).unwrap_or_default();
        let [a, b] = rows.as_slice() else {
            notes.push(format!(
                "cables: cannot read the endpoints of cable {label}"
            ));
            continue;
        };
        let (Some(left), Some(right)) = (endpoint(*a), endpoint(*b)) else {
            notes.push(format!("cables: an endpoint of cable {label} has no id"));
            continue;
        };
        let conflict = [(*a, &left), (*b, &right)].into_iter().find(|(row, end)| {
            owners.get(end.id.as_str()).is_some_and(|&(panel, role)| {
                end.role != role || row.str("panel_id").is_some_and(|id| id != panel)
            })
        });
        if let Some((_, end)) = conflict {
            notes.push(format!(
                "cables: the panel or side of port {} conflicts with cable {label}",
                end.id
            ));
            continue;
        }
        cables.push(Cable {
            id,
            name,
            cable_id: x.text("cable_id"),
            cable_type: x.text("cable_type"),
            length_cm: x.int("length_cm").and_then(|n| u32::try_from(n).ok()),
            endpoints: [left, right],
            span: x.span(),
        });
    }
    cables.retain(|c| !twice.contains(&c.id));

    Branch {
        device: device.to_string(),
        locations,
        devices,
        panels,
        cables,
        notes,
    }
}
