//! The trace of each cable path between 2 interfaces across the patch
//! panels: `interface, cable, (panel port, paired panel port, cable)*,
//! interface`.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::SourceSpan;

use super::read::{Branch, Cable, Device, Endpoint, Panel, Port, Role};

/// The largest number of patch panels of one path.
pub const MAX_HOPS: usize = 16;

/// An interface at the end of a path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct End {
    /// The `id` of the device.
    pub device: String,
    /// The name of the interface.
    pub interface: String,
    /// The `id` of the interface.
    pub endpoint: String,
}

/// A path between 2 interfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TracedCable {
    pub a: End,
    pub b: End,
    /// The `id` of each cable, from `a` to `b`.
    pub cables: Vec<String>,
    /// The span of each cable, from `a` to `b`.
    pub spans: Vec<SourceSpan>,
    /// The label of each port of a patch panel, from `a` to `b`. Each patch
    /// panel gives 2 ports.
    pub panel_ports: Vec<String>,
}

impl TracedCable {
    /// The number of patch panels of the path.
    pub fn hops(&self) -> usize {
        self.panel_ports.len() / 2
    }
}

/// The paths of a branch and the notes of the paths that are not traced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Traced {
    /// The paths, in the order of their ends.
    pub cables: Vec<TracedCable>,
    pub notes: Vec<String>,
}

/// Why a walk gives no path.
enum Stop {
    /// A console port, a device with the status `decommissioned`, or an
    /// endpoint with 2 or more cables, which has its own note.
    Skip,
    Note(String),
}

/// A port of a patch panel.
struct PortRef<'a> {
    panel: &'a Panel,
    port: &'a Port,
    front: bool,
}

struct Graph<'a> {
    branch: &'a Branch,
    devices: BTreeMap<&'a str, &'a Device>,
    ports: BTreeMap<&'a str, PortRef<'a>>,
    /// The front ports of each rear port.
    fronts: BTreeMap<(&'a str, &'a str), Vec<&'a str>>,
    /// The cables of each endpoint, by their position in the branch.
    cables: BTreeMap<&'a str, Vec<usize>>,
}

impl<'a> Graph<'a> {
    fn new(branch: &'a Branch) -> Graph<'a> {
        let mut ports = BTreeMap::new();
        let mut fronts: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
        for panel in &branch.panels {
            for port in &panel.front_ports {
                if let Some(rear) = port.rear_port_id.as_deref() {
                    fronts
                        .entry((panel.id.as_str(), rear))
                        .or_default()
                        .push(port.id.as_str());
                }
                let front = true;
                ports.insert(port.id.as_str(), PortRef { panel, port, front });
            }
            for port in &panel.rear_ports {
                let front = false;
                ports.insert(port.id.as_str(), PortRef { panel, port, front });
            }
        }
        let mut cables: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, c) in branch.cables.iter().enumerate() {
            for e in &c.endpoints {
                cables.entry(e.id.as_str()).or_default().push(i);
            }
        }
        Graph {
            branch,
            devices: branch.devices.iter().map(|d| (d.id.as_str(), d)).collect(),
            ports,
            fronts,
            cables,
        }
    }

    /// True for an endpoint with exactly 1 cable.
    fn single(&self, endpoint: &str) -> bool {
        self.cables.get(endpoint).is_some_and(|c| c.len() == 1)
    }

    /// The interface of an endpoint with the role `interface`.
    fn end(&self, cable: &Cable, e: &Endpoint) -> Result<End, Stop> {
        let Some((device, interface)) = &e.interface else {
            return Err(Stop::Note(format!(
                "cable {}: the endpoint {} has no device and no interface name, not traced",
                cable.label(),
                e.id
            )));
        };
        let Some(d) = self.devices.get(device.as_str()) else {
            return Err(Stop::Note(format!(
                "cable {}: the device {device} of {interface} is not in the section devices, not traced",
                cable.label()
            )));
        };
        if d.retired() || !self.single(&e.id) {
            return Err(Stop::Skip);
        }
        Ok(End {
            device: device.clone(),
            interface: interface.clone(),
            endpoint: e.id.clone(),
        })
    }

    /// The text of a port with its patch panel.
    fn port_text(p: &PortRef<'_>) -> String {
        format!("{} of the patch panel {}", p.port.label(), p.panel.label())
    }

    /// The path from the endpoint `from` of the cable at `start`.
    fn walk(&self, start: usize, from: usize) -> Result<TracedCable, Stop> {
        let first = &self.branch.cables[start];
        let a = self.end(first, &first.endpoints[from])?;
        let origin = format!(
            "{} {}",
            self.devices[a.device.as_str()].label(),
            a.interface
        );
        let note = |c: &Cable, text: String| {
            Stop::Note(format!(
                "cable {}: the path from {origin} {text}, not traced",
                c.label()
            ))
        };
        let mut cables = Vec::new();
        let mut spans = Vec::new();
        let mut panel_ports = Vec::new();
        let mut seen: BTreeSet<&str> = BTreeSet::from([first.endpoints[from].id.as_str()]);
        let mut shared = false;
        let mut cur = first;
        let mut far = &first.endpoints[1 - from];
        loop {
            cables.push(cur.id.clone());
            spans.push(cur.span.clone());
            if !seen.insert(far.id.as_str()) {
                return Err(note(cur, format!("comes back to the endpoint {}", far.id)));
            }
            let arrived = match far.role {
                Role::Interface => {
                    let b = self.end(cur, far)?;
                    if shared {
                        return Err(Stop::Skip);
                    }
                    return Ok(TracedCable {
                        a,
                        b,
                        cables,
                        spans,
                        panel_ports,
                    });
                }
                Role::Console => return Err(Stop::Skip),
                Role::Unknown => {
                    return Err(note(
                        cur,
                        format!(
                            "ends at the endpoint {} of the kind {}, which has no role",
                            far.id, far.source_kind
                        ),
                    ));
                }
                Role::PanelFront | Role::PanelRear => match self.ports.get(far.id.as_str()) {
                    Some(p) => p,
                    None => {
                        return Err(note(
                            cur,
                            format!("ends at the port {}, which no patch panel has", far.id),
                        ));
                    }
                },
            };
            if panel_ports.len() == 2 * MAX_HOPS {
                return Err(note(cur, format!("has more than {MAX_HOPS} patch panels")));
            }
            shared |= !self.single(&far.id);
            let cassette = |rear: &PortRef<'_>, n: usize| {
                note(
                    cur,
                    format!(
                        "stops at the rear port {}, which has {n} front ports",
                        Self::port_text(rear)
                    ),
                )
            };
            let pair: &str = if arrived.front {
                let Some(rear) = arrived.port.rear_port_id.as_deref() else {
                    return Err(note(
                        cur,
                        format!(
                            "stops at the front port {}, which has no rear port",
                            Self::port_text(arrived)
                        ),
                    ));
                };
                let key = (arrived.panel.id.as_str(), rear);
                let n = self.fronts.get(&key).map_or(0, Vec::len);
                if n > 1 {
                    return Err(match self.ports.get(rear) {
                        Some(r) => cassette(r, n),
                        None => cassette(arrived, n),
                    });
                }
                rear
            } else {
                let key = (arrived.panel.id.as_str(), far.id.as_str());
                match self.fronts.get(&key).map(Vec::as_slice) {
                    Some([one]) => one,
                    Some(many) if many.len() > 1 => return Err(cassette(arrived, many.len())),
                    _ => {
                        return Err(note(
                            cur,
                            format!(
                                "stops at the rear port {}, which has no front port",
                                Self::port_text(arrived)
                            ),
                        ));
                    }
                }
            };
            let Some(paired) = self.ports.get(pair) else {
                return Err(note(
                    cur,
                    format!(
                        "stops at the port {}, whose paired port {pair} no patch panel has",
                        Self::port_text(arrived)
                    ),
                ));
            };
            if paired.panel.id != arrived.panel.id || paired.front == arrived.front {
                return Err(note(
                    cur,
                    format!(
                        "stops at {} because {pair} is not on the opposite side of that panel",
                        Self::port_text(arrived)
                    ),
                ));
            }
            if !seen.insert(pair) {
                return Err(note(cur, format!("comes back to the endpoint {pair}")));
            }
            panel_ports.push(arrived.port.label().to_string());
            panel_ports.push(paired.port.label().to_string());
            let next = match self.cables.get(pair).map(Vec::as_slice) {
                Some([one]) => &self.branch.cables[*one],
                Some(many) if many.len() > 1 => return Err(Stop::Skip),
                _ => {
                    return Err(note(
                        cur,
                        format!(
                            "ends at the port {}, which has no cable",
                            Self::port_text(paired)
                        ),
                    ));
                }
            };
            far = if next.endpoints[0].id == pair {
                &next.endpoints[1]
            } else {
                &next.endpoints[0]
            };
            cur = next;
        }
    }
}

/// Traces each path of the branch from each endpoint with the role
/// `interface`.
///
/// A path that ends at a console port, or at an interface of a device with
/// the status `decommissioned`, is left out. An endpoint with 2 or more
/// cables gives 1 note, and each path through it is left out. Each other
/// path that does not end at an interface gives a note: an endpoint with no
/// role, a rear port with 2 or more front ports, a port with no paired port
/// or no cable, a path that comes back to one of its endpoints, and a path
/// with more than [`MAX_HOPS`] patch panels.
pub fn trace(branch: &Branch) -> Traced {
    let g = Graph::new(branch);
    let mut out = Traced::default();
    for (e, list) in &g.cables {
        if list.len() > 1 {
            out.notes.push(format!(
                "the endpoint {e} is on {} cables, not traced",
                list.len()
            ));
        }
    }
    let mut done: BTreeSet<&str> = BTreeSet::new();
    for (i, c) in branch.cables.iter().enumerate() {
        for (from, e) in c.endpoints.iter().enumerate() {
            if e.role != Role::Interface || done.contains(e.id.as_str()) {
                continue;
            }
            match g.walk(i, from) {
                Ok(t) => {
                    done.insert(e.id.as_str());
                    if let Some((far, _)) = g.cables.get_key_value(t.b.endpoint.as_str()) {
                        done.insert(*far);
                    }
                    out.cables.push(t);
                }
                Err(Stop::Note(n)) => out.notes.push(n),
                Err(Stop::Skip) => {}
            }
        }
    }
    out.cables
        .sort_by(|x, y| x.a.cmp(&y.a).then_with(|| x.b.cmp(&y.b)));
    out
}
