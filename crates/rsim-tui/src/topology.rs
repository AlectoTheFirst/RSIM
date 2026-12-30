//! The topology view (`Screen::Topology`): the topology of a scope of the
//! twin, or the drawing of the paths of the query of the query view, with
//! the links that are down in the link-down layers, the selection of a
//! device, the move of the view and the packet replay on the map.

use std::collections::BTreeSet;
use std::time::Duration;

use ratatui::crossterm::event::{KeyCode, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use rsim_contract::table::UniqueOut;
use rsim_contract::topology::{TopoEdge, TopologyOut};
use serde_json::Value;

use crate::app::{App, Focus, Job, LineKind, Screen, TableView, Want, step};
use crate::client::ApiError;
use crate::command::{Form, Scope, Sel};
use crate::layout::{CARD_H, Layout, LinkKind, NodeIn, layout};
use crate::query::QueryView;

/// The largest number of devices that the view draws, the limit
/// `MAX_DRAWN` of the browser UI.
pub const MAX_DRAWN: usize = 300;

/// The rows that a turn of the wheel moves the view.
pub const WHEEL_ROWS: i32 = 3;

/// The columns that a sideways turn of the wheel moves the view.
pub const WHEEL_COLUMNS: i32 = 6;

/// What the view draws.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The topology of a scope of the twin.
    Twin(Scope),
    /// The paths of the query of the query view.
    Query,
}

/// A request of the topology view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece {
    /// `GET .../queries/{qid}/topology`
    Drawing,
    /// `GET .../topology`
    Twin,
    /// `GET .../topology` with `around` set to a device of the paths and
    /// `hops=1`.
    Around,
    /// The row of the selected device in `devices`.
    DeviceRow,
    /// The rows of the selected device in `interfaces`.
    Interfaces,
    /// The link pairs of the table `links` with the link-down layers.
    Links,
    /// The guest NICs of the one device of a scope in `guests`.
    Guests,
    /// The devices of the vendor `pve` in `devices`.
    Hosts,
}

impl Piece {
    fn label(self) -> &'static str {
        match self {
            Self::Drawing => "Paths",
            Self::Twin => "Topology",
            Self::Around => "Neighbours",
            Self::DeviceRow => "Device facts",
            Self::Interfaces => "Interfaces",
            Self::Links => "Link states",
            Self::Guests => "Guests",
            Self::Hosts => "Hosts",
        }
    }

    fn partial(self, value: &Value) -> Option<String> {
        let n = value.get("rows")?.as_array()?.len();
        let total = value["total"].as_u64();
        if value["next_cursor"].is_null() && total.is_none_or(|t| t <= n as u64) {
            return None;
        }
        let label = self.label();
        Some(match total {
            Some(total) => format!("{label} {n} of {total} rows"),
            None => format!("{label} {n} rows, more available"),
        })
    }
}

/// The nodes of an answer and its links as pairs of node ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Graph {
    pub nodes: Vec<NodeIn>,
    pub links: Vec<(String, String)>,
}

/// The time from the last change of the selection to the request of the
/// device panel.
pub const CARD_WAIT: Duration = Duration::from_millis(200);

/// The most rows of `interfaces` of the device panel.
pub const CARD_INTERFACES: usize = 100;

/// The device panel: the device, its values of `devices` and its
/// interfaces with the state and the peer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceCard {
    first_request: u64,
    pub issues: Vec<String>,
    pub device: String,
    /// The non-null values of the columns `vendor`, `platform`,
    /// `os_version` and `management_address`.
    pub facts: Option<Vec<(String, String)>>,
    /// The interface, the state, the peer device and the peer interface.
    pub interfaces: Option<Vec<[String; 4]>>,
}

/// The state of the topology view.
#[derive(Clone, Debug, PartialEq)]
pub struct TopologyView {
    pub issues: Vec<String>,
    pub source: Source,
    /// The paths of the query: the nodes and the links of the drawing.
    pub paths: Option<Graph>,
    /// The roots of the layout: the nodes of the drawing with no link into
    /// them.
    pub roots: Vec<String>,
    /// The physical links of the twin.
    pub twin: Option<Graph>,
    /// The guest NICs of the one device of a scope, each a card with a
    /// link from the device.
    pub guests: Option<Graph>,
    /// The devices of the vendor `pve`, which the layout puts below their
    /// switches.
    pub hosts: BTreeSet<String>,
    /// The link-down layers of the requests.
    pub layers: Vec<String>,
    /// The pairs `(device, peer_device)` of the table `links` with the
    /// link-down layers.
    pub up: BTreeSet<(String, String)>,
    /// The requests of `links` that have no answer yet.
    pub links_left: usize,
    /// The nodes of the drawing and the devices next to the devices of the
    /// paths.
    pub near: BTreeSet<String>,
    /// The requests of the neighbours of the paths that have no answer yet.
    pub around_left: usize,
    /// True if the devices next to the paths make more than `MAX_DRAWN`
    /// devices.
    pub crowded: bool,
    /// True while the map of a query shows the devices next to the paths.
    pub neighbours: bool,
    /// The device panel of the selected device.
    pub card: Option<DeviceCard>,
    /// The time since the selection changed, until the request of the
    /// device panel.
    pub card_wait: Option<Duration>,
    pub layout: Option<Layout>,
    /// The number of devices of a scope above `MAX_DRAWN`.
    pub too_many: Option<usize>,
    /// The selected card, by its index in `Layout::cards`.
    pub selected: Option<usize>,
    /// The cell of the layout at the top left corner of the map, or `None`
    /// for the layout in the centre.
    pub pan: Option<(i32, i32)>,
    /// The cell of the last mouse event of a drag.
    pub drag: Option<(u16, u16)>,
    /// The map area of the last frame.
    pub area: Rect,
    /// The view that `Esc` goes back to.
    pub back: Screen,
}

impl TopologyView {
    pub fn new(source: Source, back: Screen, layers: Vec<String>) -> TopologyView {
        TopologyView {
            issues: Vec::new(),
            source,
            paths: None,
            roots: Vec::new(),
            twin: None,
            guests: None,
            hosts: BTreeSet::new(),
            layers,
            up: BTreeSet::new(),
            links_left: 0,
            near: BTreeSet::new(),
            around_left: 0,
            crowded: false,
            neighbours: true,
            card: None,
            card_wait: None,
            layout: None,
            too_many: None,
            selected: None,
            pan: None,
            drag: None,
            area: Rect::default(),
            back,
        }
    }

    pub(crate) fn current(&self, id: u64, piece: Piece) -> bool {
        if !matches!(piece, Piece::DeviceRow | Piece::Interfaces) {
            return true;
        }
        let Some(card) = &self.card else {
            return false;
        };
        let device = self
            .selected
            .and_then(|i| self.layout.as_ref()?.cards.get(i)?.device.as_ref());
        id >= card.first_request && device == Some(&card.device)
    }

    fn select_device(&mut self, i: usize) {
        if self.selected != Some(i) {
            self.card = None;
        }
        self.selected = Some(i);
        self.card_wait = Some(Duration::ZERO);
    }

    /// The cell of the layout at the top left corner of `area`.
    pub fn pan_in(&self, area: Rect) -> (i32, i32) {
        if let Some(p) = self.pan {
            return p;
        }
        let Some(l) = &self.layout else {
            return (0, 0);
        };
        (
            (l.width - i32::from(area.width)) / 2,
            (l.height - i32::from(area.height)) / 2,
        )
    }

    /// The card at a cell of the screen.
    pub fn card_at(&self, column: u16, row: u16) -> Option<usize> {
        let l = self.layout.as_ref()?;
        let a = self.area;
        if !(a.x..a.right()).contains(&column) || !(a.y..a.bottom()).contains(&row) {
            return None;
        }
        let (px, py) = self.pan_in(a);
        let x = i32::from(column - a.x) + px;
        let y = i32::from(row - a.y) + py;
        l.cards.iter().position(|c| c.contains(x, y))
    }

    /// Moves the view so that the selected card is in the map area.
    fn show_selected(&mut self) {
        let (Some(l), Some(i)) = (&self.layout, self.selected) else {
            return;
        };
        let Some(c) = l.cards.get(i) else {
            return;
        };
        let a = self.area;
        if a.width == 0 || a.height == 0 {
            return;
        }
        let (mut px, mut py) = self.pan_in(a);
        let (w, h) = (i32::from(a.width), i32::from(a.height));
        if c.x < px {
            px = c.x - 1;
        } else if c.x + c.w > px + w {
            px = c.x + c.w + 1 - w;
        }
        if c.y < py {
            py = c.y - 1;
        } else if c.y + CARD_H > py + h {
            py = c.y + CARD_H + 1 - h;
        }
        self.pan = Some((px, py));
    }

    /// Moves the view by a number of cells.
    fn move_by(&mut self, dx: i32, dy: i32) {
        let (px, py) = self.pan_in(self.area);
        self.pan = Some((px + dx, py + dy));
    }

    /// The devices of the link-down layers.
    fn layer_devices(&self) -> BTreeSet<String> {
        self.layers
            .iter()
            .filter_map(|l| l.split_once(':').map(|(d, _)| d.to_string()))
            .collect()
    }

    /// True if no link of the pair `(a, b)` is in the table `links` with
    /// the layers and an end is a device of a layer.
    fn is_down(&self, a: &str, b: &str, devices: &BTreeSet<String>) -> bool {
        (devices.contains(a) || devices.contains(b))
            && !self.up.contains(&(a.to_string(), b.to_string()))
            && !self.up.contains(&(b.to_string(), a.to_string()))
    }

    /// Makes the layout when each answer arrived.
    fn build(&mut self) {
        let Some(twin) = &self.twin else {
            return;
        };
        if self.links_left > 0 || (self.source == Source::Query && self.paths.is_none()) {
            return;
        }
        let devices = self.layer_devices();
        let mut nodes = twin.nodes.clone();
        let mut links: Vec<(String, String, LinkKind)> = twin
            .links
            .iter()
            .map(|(a, b)| {
                let kind = if self.is_down(a, b, &devices) {
                    LinkKind::Down
                } else {
                    LinkKind::Plain
                };
                (a.clone(), b.clone(), kind)
            })
            .collect();
        if let Some(g) = &self.guests {
            nodes.extend(g.nodes.iter().cloned());
            links.extend(
                g.links
                    .iter()
                    .map(|(a, b)| (a.clone(), b.clone(), LinkKind::Plain)),
            );
        }
        let mut roots = Vec::new();
        if let Some(p) = &self.paths {
            nodes.extend(p.nodes.iter().cloned());
            links.extend(
                p.links
                    .iter()
                    .map(|(a, b)| (a.clone(), b.clone(), LinkKind::Path)),
            );
            roots.clone_from(&self.roots);
        } else if let Source::Twin(s) = &self.source
            && let Some(c) = &s.around
        {
            roots.push(c.clone());
        }
        if let (false, Some(p)) = (self.neighbours, &self.paths) {
            let keep: BTreeSet<String> = p.nodes.iter().map(|n| n.id.clone()).collect();
            nodes.retain(|n| keep.contains(&n.id));
            links.retain(|(a, b, _)| keep.contains(a) && keep.contains(b));
        }
        let count = nodes
            .iter()
            .map(|n| n.id.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        if count > MAX_DRAWN {
            self.too_many = Some(count);
            self.layout = None;
            return;
        }
        self.too_many = None;
        let l = layout(&nodes, &links, &roots, &self.hosts);
        self.selected = match (&self.layout, self.selected) {
            (Some(old), Some(i)) => old
                .cards
                .get(i)
                .and_then(|previous| l.cards.iter().position(|c| c.id == previous.id)),
            _ => self.selected.filter(|&i| i < l.cards.len()),
        };
        if self.selected.is_none() {
            self.card = None;
        }
        self.layout = Some(l);
    }
}

/// The node count of the 422 of `GET .../topology` for a view of more than
/// 2000 nodes, whose detail starts with "the view has <n> nodes".
pub(crate) fn node_count(e: &ApiError) -> Option<usize> {
    let ApiError::Problem {
        status: 422,
        detail,
        ..
    } = e
    else {
        return None;
    };
    let rest = detail.strip_prefix("the view has ")?;
    let (n, rest) = rest.split_once(' ')?;
    if !rest.starts_with("nodes") {
        return None;
    }
    n.parse().ok()
}

/// The nodes of a topology answer.
fn nodes_of(t: &TopologyOut) -> Vec<NodeIn> {
    t.nodes
        .iter()
        .map(|n| NodeIn {
            id: n.id.clone(),
            label: n.label.clone(),
            device: n.device.clone(),
        })
        .collect()
}

fn pair(e: &TopoEdge) -> (String, String) {
    (e.from.clone(), e.to.clone())
}

/// The links of a path drawing: the `physical` and `underlay` edges, and
/// an `overlay` edge with an end that no other edge has. The roots are the
/// nodes that no edge goes to.
fn drawing_graph(t: &TopologyOut) -> (Graph, Vec<String>) {
    let mut links: Vec<(String, String)> = t
        .edges
        .iter()
        .filter(|e| e.layer != "overlay")
        .map(pair)
        .collect();
    let joined: BTreeSet<&str> = links
        .iter()
        .flat_map(|(a, b)| [a.as_str(), b.as_str()])
        .collect();
    let overlay: Vec<(String, String)> = t
        .edges
        .iter()
        .filter(|e| {
            e.layer == "overlay"
                && (!joined.contains(e.from.as_str()) || !joined.contains(e.to.as_str()))
        })
        .map(pair)
        .collect();
    links.extend(overlay);
    let into: BTreeSet<&str> = links.iter().map(|(_, b)| b.as_str()).collect();
    let roots = t
        .nodes
        .iter()
        .filter(|n| !into.contains(n.id.as_str()))
        .map(|n| n.id.clone())
        .collect();
    (
        Graph {
            nodes: nodes_of(t),
            links,
        },
        roots,
    )
}

/// The source of the paths and the end of each path outside its devices,
/// with the links from the first device and to the last device of each
/// path. The ids of the nodes start with `source:` and `end:`.
fn ends(q: &QueryView) -> Graph {
    let mut g = Graph::default();
    let Some(a) = &q.answer else {
        return g;
    };
    let selected = q.group.and_then(|_| q.selected_path());
    let label = selected
        .and_then(|at| a.parts.get(at.forward))
        .and_then(|part| part.fields.iter().find(|(k, _)| k == "source.ip"))
        .map(|(_, v)| v.as_str())
        .or_else(|| q.body.get("source.ip").and_then(|v| v.as_str()))
        .unwrap_or("source")
        .to_string();
    let source = format!("source:{label}");
    let mut ids = BTreeSet::new();
    for p in &a.paths {
        if selected.is_some_and(|at| at.forward != p.index) {
            continue;
        }
        let devices = p.devices();
        let (Some(first), Some(last)) = (devices.first(), devices.last()) else {
            continue;
        };
        if ids.insert(source.clone()) {
            g.nodes.push(NodeIn {
                id: source.clone(),
                label: label.clone(),
                device: None,
            });
        }
        g.links.push((source.clone(), first.clone()));
        if let Some(end) = p.end() {
            let id = format!("end:{end}");
            if ids.insert(id.clone()) {
                g.nodes.push(NodeIn {
                    id: id.clone(),
                    label: end,
                    device: None,
                });
            }
            g.links.push((last.clone(), id));
        }
    }
    g.links.sort();
    g.links.dedup();
    g
}

/// The devices of the rows of `devices`.
fn hosts_of(value: &Value) -> BTreeSet<String> {
    let columns: Vec<String> = value
        .get("columns")
        .and_then(Value::as_array)
        .map(|c| {
            c.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    value
        .get("rows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|row| cell(&columns, row, "device"))
        .filter(|d| !d.is_empty())
        .collect()
}

/// The guest NICs of the rows of `guests`: a card `guest:<endpoint>` for
/// each row with an endpoint, with a link from its device.
fn guests_graph(value: &Value) -> Graph {
    let columns: Vec<String> = value
        .get("columns")
        .and_then(Value::as_array)
        .map(|c| {
            c.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut g = Graph::default();
    for row in value
        .get("rows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let device = cell(&columns, row, "device");
        let endpoint = cell(&columns, row, "endpoint");
        if device.is_empty() || endpoint.is_empty() {
            continue;
        }
        let id = format!("guest:{endpoint}");
        g.nodes.push(NodeIn {
            id: id.clone(),
            label: endpoint,
            device: None,
        });
        g.links.push((device, id));
    }
    g
}

/// The value of a cell of a row of a table answer as a text; empty for a
/// null value.
fn cell(columns: &[String], row: &Value, name: &str) -> String {
    columns
        .iter()
        .position(|c| c == name)
        .and_then(|k| row.get(k))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            v => v.to_string(),
        })
        .unwrap_or_default()
}

impl App {
    /// Advances the time since the selection of the map changed, and gives
    /// the requests of the device panel when it reaches `CARD_WAIT`.
    pub(crate) fn topology_tick(&mut self, dt: Duration) -> Vec<Job> {
        let Some(v) = &mut self.topology else {
            return Vec::new();
        };
        let Some(t) = &mut v.card_wait else {
            return Vec::new();
        };
        *t += dt;
        if *t < CARD_WAIT {
            return Vec::new();
        }
        v.card_wait = None;
        let device = v
            .layout
            .as_ref()
            .zip(v.selected)
            .and_then(|(l, i)| l.cards.get(i))
            .and_then(|c| c.device.clone());
        let Some(device) = device else {
            v.card = None;
            return Vec::new();
        };
        if v.card.as_ref().is_some_and(|c| c.device == device) {
            return Vec::new();
        }
        v.card = Some(DeviceCard {
            first_request: self.next_id + 1,
            device: device.clone(),
            ..DeviceCard::default()
        });
        let Some(twin) = self.pinned.clone() else {
            return Vec::new();
        };
        let generation = self.topo_gen;
        let mut jobs = Vec::new();
        for (piece, table, limit) in [
            (Piece::DeviceRow, "devices", 1),
            (Piece::Interfaces, "interfaces", CARD_INTERFACES),
        ] {
            let mut query = self.down();
            query.push(("device".to_string(), device.clone()));
            query.push(("limit".to_string(), limit.to_string()));
            jobs.push(self.json(
                Want::Topology { generation, piece },
                format!("/v1/twins/{twin}/tables/{table}/rows"),
                query,
            ));
        }
        jobs
    }

    /// Takes the rows of a request of the device panel when the device is
    /// still the device of the panel.
    fn card_done(&mut self, piece: Piece, value: &Value) {
        let Some(card) = self.topology.as_mut().and_then(|v| v.card.as_mut()) else {
            return;
        };
        let columns: Vec<String> = value["columns"]
            .as_array()
            .map(|c| {
                c.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let rows = value["rows"].as_array().cloned().unwrap_or_default();
        if rows
            .first()
            .is_some_and(|r| cell(&columns, r, "device") != card.device)
        {
            return;
        }
        match piece {
            Piece::DeviceRow => {
                card.facts = Some(
                    rows.first()
                        .map(|r| {
                            ["vendor", "platform", "os_version", "management_address"]
                                .iter()
                                .map(|c| (c.replace('_', " "), cell(&columns, r, c)))
                                .filter(|(_, v)| !v.is_empty())
                                .collect()
                        })
                        .unwrap_or_default(),
                );
            }
            _ => {
                card.interfaces = Some(
                    rows.iter()
                        .map(|r| {
                            [
                                cell(&columns, r, "interface"),
                                cell(&columns, r, "oper_state"),
                                cell(&columns, r, "peer_device"),
                                cell(&columns, r, "peer_interface"),
                            ]
                        })
                        .collect(),
                );
            }
        }
    }

    /// The request of the devices of `ids` and their physical links.
    fn twin_job(&mut self, generation: u64, ids: &[String]) -> Job {
        let twin = self.pinned.clone().unwrap_or_default();
        self.json(
            Want::Topology {
                generation,
                piece: Piece::Twin,
            },
            format!("/v1/twins/{twin}/topology"),
            vec![
                ("device".to_string(), ids.join(",")),
                ("layer".to_string(), "physical".to_string()),
            ],
        )
    }

    /// The request of the devices of the scope when the last request of
    /// the neighbours of the paths has its answer: the nodes of the
    /// drawing and their neighbours, or only the nodes of the drawing when
    /// they make more than `MAX_DRAWN` devices.
    fn near_done(&mut self, generation: u64) -> Vec<Job> {
        let Some(v) = &mut self.topology else {
            return Vec::new();
        };
        v.around_left = v.around_left.saturating_sub(1);
        if v.around_left > 0 {
            return Vec::new();
        }
        let drawn: Vec<String> = v
            .paths
            .iter()
            .flat_map(|g| g.nodes.iter())
            .filter(|n| !n.id.starts_with("source:") && !n.id.starts_with("end:"))
            .map(|n| n.id.clone())
            .collect();
        let ids: Vec<String> = if v.crowded || v.near.len() > MAX_DRAWN {
            if !v.crowded {
                v.issues.push(format!(
                    "Paths only. {} devices with neighbours exceed the limit of {MAX_DRAWN}",
                    v.near.len()
                ));
            }
            v.crowded = true;
            drawn
        } else {
            v.near.iter().cloned().collect()
        };
        vec![self.twin_job(generation, &ids)]
    }

    /// The 422 of a request of the neighbours of the paths: the view draws
    /// the paths with no neighbours.
    pub(crate) fn around_refused(&mut self) -> Vec<Job> {
        let generation = self.topo_gen;
        if let Some(v) = &mut self.topology {
            v.crowded = true;
        }
        self.near_done(generation)
    }

    /// The command `topology`: the drawing of the paths of the query in the
    /// query view and in its map with no flag, else the topology of the
    /// scope.
    pub(crate) fn topology_command(&mut self, scope: Scope) -> Vec<Job> {
        let on_query = self.screen == Screen::Query
            || (self.screen == Screen::Topology
                && self
                    .topology
                    .as_ref()
                    .is_some_and(|v| v.source == Source::Query));
        if scope.is_empty() && on_query {
            return self.open_query_map();
        }
        self.open_topology(Source::Twin(scope))
    }

    /// The view that `Esc` of a new topology view goes back to.
    fn topology_back(&self) -> Screen {
        match (self.screen, &self.topology) {
            (Screen::Topology, Some(v)) => v.back,
            (s, _) => s,
        }
    }

    /// Opens the topology view of a scope of the twin.
    pub(crate) fn open_topology(&mut self, source: Source) -> Vec<Job> {
        if self.pinned.is_none() {
            self.error = Some("no twin is selected".into());
            return Vec::new();
        }
        let back = self.topology_back();
        if let Some(q) = &mut self.query {
            q.map = false;
        }
        self.topology = Some(TopologyView::new(source, back, self.layers.clone()));
        self.show_topology();
        self.topology_requests()
    }

    /// Opens the drawing of the paths of the query of the query view.
    fn open_query_map(&mut self) -> Vec<Job> {
        let Some(qid) = self.query.as_ref().and_then(|q| q.qid.clone()) else {
            self.error = Some("the query has no answer".into());
            return Vec::new();
        };
        if let Some(q) = &mut self.query {
            q.map = true;
        }
        self.topology = Some(TopologyView::new(
            Source::Query,
            Screen::Query,
            self.layers.clone(),
        ));
        self.show_topology();
        self.map_jobs(&qid)
    }

    fn show_topology(&mut self) {
        self.clear_stale(Screen::Topology);
        self.screen = Screen::Topology;
        self.panel = None;
        self.focus = Focus::Main;
        self.slide = None;
        self.error = None;
    }

    /// The requests of the drawing of the paths of the query `qid`, with
    /// the selection and the place of the view kept.
    pub(crate) fn map_jobs(&mut self, qid: &str) -> Vec<Job> {
        let layers = self.layers.clone();
        if let Some(v) = &mut self.topology {
            let mut fresh = TopologyView::new(Source::Query, v.back, layers);
            fresh.selected = v.selected;
            fresh.pan = v.pan;
            fresh.area = v.area;
            *v = fresh;
        }
        self.topology_requests_of(Some(qid))
    }

    /// Requests the topology view again, with the selection and the place
    /// of the view kept.
    pub(crate) fn rerun_topology(&mut self) -> Vec<Job> {
        let Some(v) = &self.topology else {
            return Vec::new();
        };
        match v.source.clone() {
            Source::Query => self.rerun_query(),
            Source::Twin(scope) => {
                let layers = self.layers.clone();
                if let Some(v) = &mut self.topology {
                    let mut fresh = TopologyView::new(Source::Twin(scope), v.back, layers);
                    fresh.selected = v.selected;
                    fresh.pan = v.pan;
                    fresh.area = v.area;
                    *v = fresh;
                }
                self.topology_requests()
            }
        }
    }

    fn topology_requests(&mut self) -> Vec<Job> {
        self.topology_requests_of(None)
    }

    /// The first requests of the view: the drawing of the query `qid` or
    /// the topology of the scope, and the pairs of `links` with the layers.
    fn topology_requests_of(&mut self, qid: Option<&str>) -> Vec<Job> {
        self.topo_gen += 1;
        let generation = self.topo_gen;
        let Some(twin) = self.pinned.clone() else {
            return Vec::new();
        };
        let down = self.down();
        let mut jobs = Vec::new();
        match (qid, self.topology.as_ref().map(|v| v.source.clone())) {
            (Some(qid), _) => {
                jobs.push(self.json(
                    Want::Topology {
                        generation,
                        piece: Piece::Drawing,
                    },
                    format!("/v1/twins/{twin}/queries/{qid}/topology"),
                    down.clone(),
                ));
            }
            (None, Some(Source::Twin(scope))) => {
                let mut query = scope.query();
                query.push(("layer".into(), "physical".into()));
                jobs.push(self.json(
                    Want::Topology {
                        generation,
                        piece: Piece::Twin,
                    },
                    format!("/v1/twins/{twin}/topology"),
                    query,
                ));
                if let ([device], None) = (scope.devices.as_slice(), &scope.around) {
                    jobs.push(self.json(
                        Want::Topology {
                            generation,
                            piece: Piece::Guests,
                        },
                        format!("/v1/twins/{twin}/tables/guests/rows"),
                        vec![
                            ("device".to_string(), device.clone()),
                            ("columns".to_string(), "device,endpoint,port".to_string()),
                            ("limit".to_string(), "1000".to_string()),
                        ],
                    ));
                }
            }
            _ => return Vec::new(),
        }
        jobs.push(self.json(
            Want::Topology {
                generation,
                piece: Piece::Hosts,
            },
            format!("/v1/twins/{twin}/tables/devices/rows"),
            vec![
                ("vendor".to_string(), "pve".to_string()),
                ("columns".to_string(), "device".to_string()),
                ("limit".to_string(), "1000".to_string()),
            ],
        ));
        let devices: Vec<String> = self
            .topology
            .as_ref()
            .map(|v| v.layer_devices().into_iter().collect())
            .unwrap_or_default();
        if !devices.is_empty() {
            for column in ["device", "peer_device"] {
                let mut query = vec![
                    ("columns".to_string(), "device,peer_device".to_string()),
                    (column.to_string(), devices.join(",")),
                ];
                query.extend(down.iter().cloned());
                jobs.push(self.json(
                    Want::Topology {
                        generation,
                        piece: Piece::Links,
                    },
                    format!("/v1/twins/{twin}/tables/links/unique"),
                    query,
                ));
            }
            if let Some(v) = &mut self.topology {
                v.links_left = 2;
            }
        }
        jobs
    }

    pub(crate) fn topology_failed(&mut self, piece: Piece, error: &ApiError) -> Vec<Job> {
        if let Some(v) = &mut self.topology {
            match piece {
                Piece::DeviceRow | Piece::Interfaces => {
                    if let Some(card) = &mut v.card {
                        card.issues
                            .push(format!("{} unavailable. {error}", piece.label()));
                    }
                }
                Piece::Hosts | Piece::Guests => v
                    .issues
                    .push(format!("{} unavailable. {error}", piece.label())),
                Piece::Around => {
                    v.issues.push(format!("Neighbours unavailable. {error}"));
                    return self.around_refused();
                }
                Piece::Links | Piece::Drawing | Piece::Twin => {
                    v.issues
                        .push(format!("{} unavailable. {error}", piece.label()));
                    self.error = Some(error.to_string());
                }
            }
        }
        Vec::new()
    }

    /// The answer of a request of the topology view.
    pub(crate) fn topology_done(
        &mut self,
        generation: u64,
        piece: Piece,
        value: Value,
    ) -> Vec<Job> {
        if generation != self.topo_gen {
            return Vec::new();
        }
        let Some(twin) = self.pinned.clone() else {
            return Vec::new();
        };
        let unreadable = |e: serde_json::Error| format!("the answer is not readable: {e}");
        let mut jobs = Vec::new();
        if let Some(v) = &mut self.topology
            && let Some(message) = piece.partial(&value)
        {
            if matches!(piece, Piece::Interfaces | Piece::DeviceRow) {
                if let Some(card) = &mut v.card {
                    card.issues.push(message);
                }
            } else {
                v.issues.push(message);
            }
        }
        match piece {
            Piece::Drawing => {
                let mut out = match serde_json::from_value::<TopologyOut>(value) {
                    Ok(o) => o,
                    Err(e) => {
                        self.error = Some(unreadable(e));
                        return Vec::new();
                    }
                };
                if let Some(q) = &self.query
                    && q.group.is_some()
                    && let Some(at) = q.selected_path()
                    && let Some(path) = q.answer.as_ref().and_then(|a| a.paths.get(at.forward))
                {
                    out.edges.retain(|e| e.branches.contains(&path.index));
                    let mut ids: BTreeSet<_> = path.devices().into_iter().collect();
                    for edge in &out.edges {
                        ids.insert(edge.from.clone());
                        ids.insert(edge.to.clone());
                    }
                    out.nodes.retain(|n| ids.contains(&n.id));
                }
                let (mut graph, _) = drawing_graph(&out);
                let ids: Vec<String> = graph.nodes.iter().map(|n| n.id.clone()).collect();
                let devices: Vec<String> = graph
                    .nodes
                    .iter()
                    .filter_map(|n| n.device.clone())
                    .collect();
                if let Some(q) = &self.query {
                    let e = ends(q);
                    graph.nodes.extend(e.nodes);
                    graph.links.extend(e.links);
                }
                let into: BTreeSet<&str> = graph.links.iter().map(|(_, b)| b.as_str()).collect();
                let roots = graph
                    .nodes
                    .iter()
                    .filter(|n| !into.contains(n.id.as_str()))
                    .map(|n| n.id.clone())
                    .collect();
                let Some(v) = &mut self.topology else {
                    return Vec::new();
                };
                if let Some(cut) = self
                    .query
                    .as_ref()
                    .and_then(|q| q.answer.as_ref())
                    .and_then(|a| a.results.iter().find_map(|r| r.cut))
                {
                    v.issues
                        .push(format!("Paths {} of {} listed", cut.listed, cut.total));
                }
                v.paths = Some(graph);
                v.roots = roots;
                if ids.len() > MAX_DRAWN {
                    v.twin = Some(Graph::default());
                } else if devices.is_empty() {
                    jobs.push(self.twin_job(generation, &ids));
                } else {
                    v.near = ids.iter().cloned().collect();
                    v.around_left = devices.len();
                    for d in devices {
                        jobs.push(self.json(
                            Want::Topology {
                                generation,
                                piece: Piece::Around,
                            },
                            format!("/v1/twins/{twin}/topology"),
                            vec![
                                ("around".to_string(), d),
                                ("hops".to_string(), "1".to_string()),
                                ("layer".to_string(), "physical".to_string()),
                            ],
                        ));
                    }
                }
            }
            Piece::DeviceRow | Piece::Interfaces => {
                self.card_done(piece, &value);
                return Vec::new();
            }
            Piece::Around => {
                let out = match serde_json::from_value::<TopologyOut>(value) {
                    Ok(o) => o,
                    Err(e) => {
                        self.error = Some(unreadable(e));
                        return Vec::new();
                    }
                };
                if let Some(v) = &mut self.topology {
                    v.near
                        .extend(out.nodes.iter().filter_map(|n| n.device.clone()));
                }
                return self.near_done(generation);
            }
            Piece::Twin => {
                let out = match serde_json::from_value::<TopologyOut>(value) {
                    Ok(o) => o,
                    Err(e) => {
                        self.error = Some(unreadable(e));
                        return Vec::new();
                    }
                };
                if let Some(v) = &mut self.topology {
                    v.twin = Some(Graph {
                        nodes: nodes_of(&out),
                        links: out
                            .edges
                            .iter()
                            .filter(|e| e.layer == "physical")
                            .map(pair)
                            .collect(),
                    });
                }
            }
            Piece::Guests => {
                if let Some(v) = &mut self.topology {
                    v.guests = Some(guests_graph(&value));
                }
            }
            Piece::Hosts => {
                if let Some(v) = &mut self.topology {
                    v.hosts = hosts_of(&value);
                }
            }
            Piece::Links => {
                let out = match serde_json::from_value::<UniqueOut>(value) {
                    Ok(o) => o,
                    Err(e) => {
                        self.error = Some(unreadable(e));
                        return Vec::new();
                    }
                };
                let at = |name: &str| out.columns.iter().position(|c| c == name);
                let (Some(d), Some(p)) = (at("device"), at("peer_device")) else {
                    self.error = Some("the links answer has no device or peer_device".into());
                    return Vec::new();
                };
                if let Some(v) = &mut self.topology {
                    for row in &out.rows {
                        if let (Some(a), Some(b)) = (
                            row.get(d).and_then(Value::as_str),
                            row.get(p).and_then(Value::as_str),
                        ) {
                            v.up.insert((a.to_string(), b.to_string()));
                        }
                    }
                    v.links_left = v.links_left.saturating_sub(1);
                }
            }
        }
        let Some(v) = &mut self.topology else {
            return jobs;
        };
        let had = v.too_many.is_some();
        v.build();
        let field = !had
            && v.too_many.is_some()
            && matches!(v.source, Source::Twin(_))
            && self.screen == Screen::Topology
            && self.focus != Focus::Line;
        if field {
            self.edit(LineKind::Device, "");
        }
        jobs
    }

    /// The device field for the 422 of a scope above the node limit of the
    /// server.
    pub(crate) fn topology_too_many(&mut self, e: &ApiError) -> Vec<Job> {
        let Some(v) = &mut self.topology else {
            return Vec::new();
        };
        v.too_many = node_count(e);
        v.layout = None;
        if self.screen == Screen::Topology && self.focus != Focus::Line {
            self.edit(LineKind::Device, "");
        }
        Vec::new()
    }

    /// The topology view of the scope around a device of the device field,
    /// with the hops of the current scope.
    pub(crate) fn topology_device(&mut self, text: &str) -> Vec<Job> {
        let device = text.trim();
        if device.is_empty() {
            return Vec::new();
        }
        let hops = match self.topology.as_ref().map(|v| &v.source) {
            Some(Source::Twin(s)) => s.hops,
            _ => None,
        };
        self.open_topology(Source::Twin(Scope {
            devices: Vec::new(),
            around: Some(device.to_string()),
            hops,
        }))
    }

    /// The keys of the topology view.
    pub(crate) fn topology_keys(&self) -> Vec<(&'static str, &'static str)> {
        let Some(v) = &self.topology else {
            return vec![("Esc", "back")];
        };
        if v.too_many.is_some() {
            return vec![("Enter", "device"), ("Esc", "back")];
        }
        let mut k = vec![("Enter", "open")];
        if v.source == Source::Query {
            k.push(("n", "neighbours"));
        }
        if matches!(&v.source, Source::Twin(s) if s.around.is_some()) {
            k.extend([("+", "more hops"), ("-", "fewer hops")]);
        }
        if v.source == Source::Query {
            let playing = self
                .query
                .as_ref()
                .and_then(|q| q.replay.as_ref())
                .is_some_and(|r| r.playing);
            k.extend([
                ("p", if playing { "pause" } else { "replay" }),
                (".", "next"),
                (",", "previous"),
            ]);
        }
        k.push(("Esc", "back"));
        k
    }

    /// A key of the topology view.
    pub(crate) fn topology_key(&mut self, code: KeyCode) -> Vec<Job> {
        let Some(v) = &mut self.topology else {
            self.screen = Screen::Tables;
            return Vec::new();
        };
        match code {
            KeyCode::Esc => {
                self.screen = v.back;
                self.focus = Focus::Main;
                if v.source == Source::Query
                    && let Some(q) = &mut self.query
                {
                    q.map = false;
                }
                Vec::new()
            }
            KeyCode::Char('p') | KeyCode::Char('.') | KeyCode::Char(',')
                if v.source == Source::Query =>
            {
                self.replay_key(code)
            }
            KeyCode::Enter if v.too_many.is_some() => {
                self.edit(LineKind::Device, "");
                Vec::new()
            }
            KeyCode::Char('n') if v.source == Source::Query => {
                v.neighbours = !v.neighbours;
                v.selected = None;
                v.card = None;
                v.build();
                Vec::new()
            }
            KeyCode::Char('+') | KeyCode::Char('-') => {
                let Source::Twin(scope) = &v.source else {
                    return Vec::new();
                };
                if scope.around.is_none() {
                    return Vec::new();
                }
                let mut scope = scope.clone();
                let hops = scope.hops.unwrap_or(1);
                scope.hops = Some(if code == KeyCode::Char('+') {
                    hops + 1
                } else {
                    hops.saturating_sub(1).max(1)
                });
                if scope.hops == Some(hops) {
                    return Vec::new();
                }
                let back = v.back;
                let jobs = self.open_topology(Source::Twin(scope));
                if let Some(v) = &mut self.topology {
                    v.back = back;
                }
                jobs
            }
            KeyCode::Enter => {
                let device = v
                    .layout
                    .as_ref()
                    .zip(v.selected)
                    .and_then(|(l, i)| l.cards.get(i))
                    .and_then(|c| c.device.clone());
                let Some(d) = device else {
                    return Vec::new();
                };
                let mut view = TableView::new(
                    "devices",
                    Form::Show,
                    Sel::filtered(vec![("device".into(), d)]),
                );
                view.open_row = true;
                self.open_table(view)
            }
            KeyCode::Up
            | KeyCode::Down
            | KeyCode::PageUp
            | KeyCode::PageDown
            | KeyCode::Home
            | KeyCode::End => {
                let n = v.layout.as_ref().map_or(0, |l| l.cards.len());
                if n == 0 {
                    return Vec::new();
                }
                v.select_device(match v.selected {
                    None if matches!(code, KeyCode::End) => n - 1,
                    None => 0,
                    Some(at) => step(at, n, code, 10),
                });
                v.show_selected();
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// A mouse event in the topology view: a click selects a device, a drag
    /// moves the view and the wheel moves it up, down, left and right.
    pub(crate) fn topology_mouse(&mut self, m: MouseEvent) -> Vec<Job> {
        let Some(v) = &mut self.topology else {
            return Vec::new();
        };
        let a = v.area;
        let inside = (a.x..a.right()).contains(&m.column) && (a.y..a.bottom()).contains(&m.row);
        match m.kind {
            MouseEventKind::ScrollUp => v.move_by(0, -WHEEL_ROWS),
            MouseEventKind::ScrollDown => v.move_by(0, WHEEL_ROWS),
            MouseEventKind::ScrollLeft => v.move_by(-WHEEL_COLUMNS, 0),
            MouseEventKind::ScrollRight => v.move_by(WHEEL_COLUMNS, 0),
            MouseEventKind::Down(MouseButton::Left) if inside => {
                v.drag = Some((m.column, m.row));
                if let Some(i) = v.card_at(m.column, m.row) {
                    v.select_device(i);
                }
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                if let Some((c, r)) = v.drag {
                    let dx = i32::from(m.column) - i32::from(c);
                    let dy = i32::from(m.row) - i32::from(r);
                    v.move_by(-dx, -dy);
                    v.drag = Some((m.column, m.row));
                }
            }
            MouseEventKind::Up(MouseButton::Left) => v.drag = None,
            _ => {}
        }
        Vec::new()
    }
}
