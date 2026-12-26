//! The commands that `rsim` and `rsim-mcp` share. Each command takes a
//! twin and gives a JSON output object or a query error.

use crate::json::FromEngine;
use std::collections::BTreeMap;

use rsim_contract::twin::TwinJson;
use rsim_engine::{Answer, Executor, Twin};

use crate::error::{ErrorCode, QueryError};
use crate::json::{
    AttachmentJson, DeviceJson, DevicesOut, EdgeInterfaceJson, EndpointJson, FunctionJson,
    PathAnswerOut, SpanJson, StepOut, VERSION, snake,
};
use crate::json::{QueryJson, SetAnswerOut};
use crate::query::QueryInput;
use crate::set_query::SetInput;

#[cfg(target_os = "linux")]
#[path = "protected/mod.rs"]
pub mod protected;

/// The prefix of a topology name that names the data folder of a store.
pub const STORE_PREFIX: &str = "store:";

/// A twin with its identity.
pub struct Loaded {
    pub twin: Twin,
    pub identity: TwinJson,
    /// The coverage report of each device of a store twin; empty for a
    /// hand-built topology of the tests.
    pub coverage: BTreeMap<String, rsim_ingest::coverage::Coverage>,
    /// The BGP peer facts of each device of a store twin; empty for a
    /// hand-built topology of the tests.
    pub bgp: BTreeMap<String, Vec<rsim_ingest::links::BgpPeerFact>>,
    /// The facts of each device of a store twin, by twin device; empty for
    /// a hand-built topology of the tests.
    pub facts: BTreeMap<String, rsim_ingest::facts::DeviceFacts>,
    /// The LLDP and CDP records of a store twin that name a neighbour with
    /// no device in the twin; empty for a hand-built topology of the tests.
    pub seen: Vec<rsim_ingest::links::SeenNeighbour>,
    /// The circuits of each Equinix account of a store twin; empty for a
    /// hand-built topology.
    pub fabric: BTreeMap<String, Vec<rsim_ingest::equinix::CircuitRow>>,
    /// One row for each NIC of each guest of each Proxmox VE cluster of a
    /// store twin; empty for a hand-built topology.
    pub guests: Vec<rsim_ingest::pve::lower::GuestRow>,
    /// The MTU of the interfaces of the IOS-XR, IOS-XE, UniFi and VeloCloud
    /// devices of a store twin; empty for a hand-built topology.
    pub mtu: rsim_ingest::mtu::Mtus,
    /// The RIB guard rows of each device with collected route rows.
    pub guard: BTreeMap<String, Vec<rsim_guard::Row>>,
    /// The reason of each VRF of a route lookup whose table the RIB guard
    /// does not compare, by device and VRF.
    pub unguarded: BTreeMap<String, BTreeMap<String, String>>,
    /// The OSPF database guard rows of each device.
    pub ospf_guard: BTreeMap<String, Vec<rsim_guard::ospf::LsaRow>>,
    /// The columns of the tables of the twin, built when a request first
    /// names a table.
    pub tables: crate::tables::TableCache,
    /// The store and the snapshot of a store twin, for the text of its
    /// source lines; none for a hand-built topology of the tests.
    pub source: Option<crate::sources::SourceStore>,
    /// The previews of the source layers of a scenario, in the order of
    /// the layers.
    pub previews: Vec<rsim_ingest::scenario::Preview>,
    /// The BGP sessions, the OSPF adjacencies and the convergence of the
    /// route calculation of a store twin.
    pub control: rsim_ingest::control::Control,
    /// The far ends of each port with a link, by device and port. A
    /// hand-built topology has none.
    pub links: BTreeMap<(String, String), Vec<(String, String)>>,
    /// Logical port of each active channel member.
    pub channels: BTreeMap<(String, String), String>,
    /// Both directions of each proven physical bundle cable.
    pub member_links: BTreeMap<(String, String), (String, String)>,
    /// The base of the scenarios of a store twin, built when a scenario is
    /// first built on the twin.
    pub scenario_base: std::sync::Mutex<Option<std::sync::Arc<rsim_ingest::estate::Base>>>,
}

impl Loaded {
    pub(crate) fn check_source(&self) -> Result<(), QueryError> {
        if let Some(source) = &self.source {
            source
                .store
                .reader()
                .check()
                .map_err(|_| QueryError::new(ErrorCode::Store, "snapshot unavailable"))?;
        }
        Ok(())
    }
}

impl std::ops::Deref for Loaded {
    type Target = Twin;
    fn deref(&self) -> &Twin {
        &self.twin
    }
}

/// The twin of `store:<folder>`: the newest snapshot of the store in the
/// data folder of `rsim-collect`. The folder holds the store in `store` and
/// the store keys in `keys`.
pub fn load(topology: &str) -> Result<Loaded, QueryError> {
    if let Some(folder) = topology.strip_prefix(STORE_PREFIX) {
        return load_store(folder);
    }
    fixture(topology)
}

/// The twin of `topology` with a link-down layer for each
/// `<device>:<interface>` of `down`, in order. With no layer, it is the
/// twin of [`load`]. A layer needs a store twin.
pub fn load_with(topology: &str, down: &[String]) -> Result<Loaded, QueryError> {
    if down.is_empty() {
        return load(topology);
    }
    let layers = layers(down)?;
    let Some(folder) = topology.strip_prefix(STORE_PREFIX) else {
        return Err(QueryError::new(
            ErrorCode::InvalidQuery,
            format!(
                "{topology} is not a store twin; a link-down layer needs {STORE_PREFIX}<data folder>"
            ),
        ));
    };
    load_store_at(folder, None, &layers)
}

/// The layers of a command on a store twin: the links of `--down`, or the
/// named scenario of `--scenario` in the scenario folder of `--scenarios`.
#[derive(Clone, Debug, Default)]
pub struct LayerOptions {
    pub down: Vec<String>,
    pub scenario: Option<String>,
    pub scenarios: Option<String>,
}

/// The twin of `topology` with the layers of `layers`: the twin of
/// [`load_with`], or the twin of the newest revision of the named
/// scenario. It writes nothing.
pub fn load_layered(topology: &str, layers: &LayerOptions) -> Result<Loaded, QueryError> {
    load_query_twin(topology, layers, &[])
}

/// Apply the owner marks only to the twin of this CLI query.
pub fn load_query_twin(
    topology: &str,
    options: &LayerOptions,
    edges: &[String],
) -> Result<Loaded, QueryError> {
    let Some(name) = &options.scenario else {
        if edges.is_empty() {
            return load_with(topology, &options.down);
        }
        let folder = topology
            .strip_prefix(STORE_PREFIX)
            .ok_or_else(|| QueryError::new(ErrorCode::InvalidQuery, "--edge needs a store twin"))?;
        return load_layers(folder, None, &layers(&options.down)?, None, edges);
    };
    let layers = options;
    let invalid = |d: String| QueryError::new(ErrorCode::InvalidQuery, d);
    if !layers.down.is_empty() {
        return Err(invalid("a command takes --down or --scenario".into()));
    }
    let Some(folder) = &layers.scenarios else {
        return Err(invalid("--scenario needs --scenarios <folder>".into()));
    };
    let Some(data) = topology.strip_prefix(STORE_PREFIX) else {
        return Err(invalid(format!(
            "{topology} is not a store twin; a scenario needs {STORE_PREFIX}<data folder>"
        )));
    };
    let r = crate::scenarios::Scenarios::open(folder, Some(data))?.head(name)?;
    let cycle = base_cycle(&open_store(data)?, &r.base)?;
    load_layers(
        data,
        Some(cycle),
        &r.plan.layers,
        Some((&r.name, &r.plan)),
        edges,
    )
}

/// The twin of [`load_layered`], built on `base`, the twin of
/// [`load_base`] for the same arguments: each function that the layers do
/// not change is the function of `base`. It writes nothing.
pub fn load_layered_on(
    topology: &str,
    layers: &LayerOptions,
    base: &Loaded,
) -> Result<Loaded, QueryError> {
    let Some(data) = topology.strip_prefix(STORE_PREFIX) else {
        return load_layered(topology, layers);
    };
    match (&layers.scenario, &layers.scenarios) {
        (Some(name), Some(folder)) if layers.down.is_empty() => {
            let r = crate::scenarios::Scenarios::open(folder, Some(data))?.head(name)?;
            if r.base != base.identity.id {
                return Err(QueryError::new(
                    ErrorCode::InvalidQuery,
                    format!("the base of {name} changed"),
                ));
            }
            load_on(base, data, &r.plan.layers, Some((&r.name, &r.plan)))
        }
        (None, _) => load_on(base, data, &self::layers(&layers.down)?, None),
        _ => load_layered(topology, layers),
    }
}

/// The twin that the layers of `layers` change: the twin of `topology`
/// with no layer, or the snapshot of the base of the named scenario. It
/// writes nothing.
pub fn load_base(topology: &str, layers: &LayerOptions) -> Result<Loaded, QueryError> {
    let (Some(name), Some(folder), Some(data)) = (
        &layers.scenario,
        &layers.scenarios,
        topology.strip_prefix(STORE_PREFIX),
    ) else {
        return load(topology);
    };
    let r = crate::scenarios::Scenarios::open(folder, Some(data))?.head(name)?;
    let cycle = base_cycle(&open_store(data)?, &r.base)?;
    load_store_at(data, Some(cycle), &[])
}

/// The twin of `topology` with the layers of `layers`, the snapshot twin
/// that it is built on, the data folder of the store and the layers. A
/// twin with no layer is its own base. It writes nothing.
pub fn load_for_sweep(
    topology: &str,
    layers: &LayerOptions,
) -> Result<(Option<Loaded>, Loaded, String, crate::blast::Layers), QueryError> {
    let invalid = |d: String| QueryError::new(ErrorCode::InvalidQuery, d);
    let Some(data) = topology.strip_prefix(STORE_PREFIX) else {
        return Err(invalid(format!(
            "{topology} is not a store twin; a sweep needs {STORE_PREFIX}<data folder>"
        )));
    };
    let base;
    let plan = match (&layers.scenario, &layers.scenarios) {
        (Some(_), _) if !layers.down.is_empty() => {
            return Err(invalid("a command takes --down or --scenario".into()));
        }
        (Some(_), None) => return Err(invalid("--scenario needs --scenarios <folder>".into())),
        (Some(name), Some(folder)) => {
            let r = crate::scenarios::Scenarios::open(folder, Some(data))?.head(name)?;
            let cycle = base_cycle(&open_store(data)?, &r.base)?;
            base = load_store_at(data, Some(cycle), &[])?;
            crate::blast::Layers {
                layers: r.plan.layers.clone(),
                named: Some((r.name, r.plan)),
            }
        }
        (None, _) => {
            base = load(topology)?;
            crate::blast::Layers {
                layers: self::layers(&layers.down)?,
                named: None,
            }
        }
    };
    let twin = if plan.layers.is_empty() {
        None
    } else {
        let named = plan.named.as_ref().map(|(n, p)| (n.as_str(), p));
        Some(load_on(&base, data, &plan.layers, named)?)
    };
    Ok((twin, base, data.to_string(), plan))
}

/// The link-down layers of `<device>:<interface>` texts, in order.
pub fn layers(down: &[String]) -> Result<Vec<rsim_ingest::scenario::Layer>, QueryError> {
    down.iter()
        .map(|d| {
            rsim_ingest::scenario::Layer::link_down(d)
                .map_err(|e| QueryError::new(ErrorCode::InvalidQuery, format!("down: {e}")))
        })
        .collect()
}

/// A twin that is not `store:<folder>`: none in the product.
#[cfg(not(feature = "test-fixtures"))]
fn fixture(topology: &str) -> Result<Loaded, QueryError> {
    Err(QueryError::new(
        ErrorCode::UnknownTopology,
        format!("{topology} is not a twin; a twin comes from a store: {STORE_PREFIX}<data folder>"),
    ))
}

/// A hand-built topology of the tests by its name.
#[cfg(feature = "test-fixtures")]
fn fixture(topology: &str) -> Result<Loaded, QueryError> {
    let unknown = || {
        QueryError::new(
            ErrorCode::UnknownTopology,
            format!(
                "{topology} is not a twin; the hand-built topologies of the tests are {}",
                rsim_topologies::names().join(", ")
            ),
        )
    };
    let twin = rsim_topologies::builtin(topology).ok_or_else(unknown)?;
    let identity = TwinJson::builtin(topology).map_err(|_| unknown())?;
    Ok(Loaded {
        twin,
        identity,
        coverage: BTreeMap::new(),
        bgp: BTreeMap::new(),
        facts: BTreeMap::new(),
        seen: Vec::new(),
        fabric: BTreeMap::new(),
        mtu: BTreeMap::new(),
        guard: BTreeMap::new(),
        unguarded: BTreeMap::new(),
        ospf_guard: BTreeMap::new(),
        guests: Vec::new(),
        tables: Default::default(),
        source: None,
        previews: Vec::new(),
        control: Default::default(),
        links: BTreeMap::new(),
        channels: Default::default(),
        member_links: Default::default(),
        scenario_base: Default::default(),
    })
}

/// A background reload follows HEAD if retention expired its target
/// between the head read and the acquisition of the snapshot lock.
pub fn load_at_time(folder: &str, time: u64) -> Result<Loaded, String> {
    let store = open_store(folder).map_err(|e| e.detail)?;
    let cycle = || store.cycle_at(time / 1000).map_err(|e| e.to_string());
    let result = match cycle() {
        Ok(Some(c)) => load_store_at(folder, Some(c), &[]).map_err(|e| e.detail),
        Ok(None) => Err(format!(
            "{} not in the store",
            rsim_contract::twin::snapshot_name(time)
        )),
        Err(e) => Err(e),
    };
    if result.is_err()
        && store
            .head_manifest()
            .is_ok_and(|head| head.is_some_and(|m| m.time > time))
        && matches!(cycle(), Ok(None))
    {
        return load_store(folder).map_err(|e| e.detail);
    }
    result
}

/// The twin of the newest snapshot of a store. It reads the store and
/// writes nothing.
pub fn load_store(folder: &str) -> Result<Loaded, QueryError> {
    load_store_at(folder, None, &[])
}

/// The store in a data folder, opened to read: the folder holds the store
/// in `store` and the store keys in `keys`.
pub fn open_store(folder: &str) -> Result<rsim_store::Store, QueryError> {
    let err = |d: String| QueryError::new(ErrorCode::Store, d);
    let folder = home_path(folder);
    let keys = std::fs::read_to_string(format!("{folder}/keys"))
        .map_err(|e| err(format!("{folder}/keys: {e}")))?;
    let keys = rsim_store::Keys::from_hex(&keys).map_err(|e| err(e.to_string()))?;
    rsim_store::Store::open_read(format!("{folder}/store"), keys).map_err(|e| err(e.to_string()))
}

/// A data folder with `~/` replaced by the home folder.
fn home_path(folder: &str) -> String {
    match (folder.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => folder.to_string(),
    }
}

/// True for a data folder with no store keys and no store: the collector
/// has not written to it yet.
pub fn new_data_folder(folder: &str) -> bool {
    let folder = std::path::PathBuf::from(home_path(folder));
    !folder.join("keys").exists() && !folder.join("store").exists()
}

/// The twin of the snapshot `cycle` of a store, or of its newest snapshot
/// with `None`, with the layers in order. With no layer, it is the twin of
/// the snapshot. It reads the store and writes nothing.
pub fn load_store_at(
    folder: &str,
    cycle: Option<u64>,
    layers: &[rsim_ingest::scenario::Layer],
) -> Result<Loaded, QueryError> {
    load_layers(folder, cycle, layers, None, &[])
}

/// The cycle of the snapshot `base` of a store.
pub fn base_cycle(store: &rsim_store::Store, base: &str) -> Result<u64, QueryError> {
    let second = crate::scenarios::base_second(base)?;
    store
        .cycle_at(second)
        .map_err(|e| QueryError::new(ErrorCode::Store, e.to_string()))?
        .ok_or_else(|| {
            QueryError::new(
                ErrorCode::SnapshotReplaced,
                format!("the store has no snapshot {base}"),
            )
        })
}

/// The twin of the scenario `name` on the snapshot `base` of a store, with
/// the layers of `plan`. It reads the store and writes nothing.
pub fn load_scenario(
    folder: &str,
    name: &str,
    base: &str,
    plan: &rsim_scenario::Plan,
) -> Result<Loaded, QueryError> {
    let cycle = base_cycle(&open_store(folder)?, base)?;
    load_scenario_at(folder, cycle, name, plan)
}

/// [`load_scenario`] on the snapshot `cycle`.
pub fn load_scenario_at(
    folder: &str,
    cycle: u64,
    name: &str,
    plan: &rsim_scenario::Plan,
) -> Result<Loaded, QueryError> {
    load_layers(folder, Some(cycle), &plan.layers, Some((name, plan)), &[])
}

/// The twin of [`load_store_at`], or of the named scenario `named`, whose
/// plan holds `layers`. A layer of a named scenario that the build refuses
/// is a layer conflict.
fn load_layers(
    folder: &str,
    cycle: Option<u64>,
    layers: &[rsim_ingest::scenario::Layer],
    named: Option<(&str, &rsim_scenario::Plan)>,
    edges: &[String],
) -> Result<Loaded, QueryError> {
    let err = |d: String| QueryError::new(ErrorCode::Store, d);
    let (store, snap) = open_store(folder)?
        .pinned_snapshot(cycle)
        .map_err(|e| err(e.to_string()))?
        .ok_or_else(|| err(format!("{folder} has no snapshot")))?;
    let mut built = match named {
        Some((_, plan)) => {
            rsim_ingest::estate::build_scenario_as(&store, &snap, layers, &plan.labels)
        }
        None => rsim_ingest::estate::build_scenario(&store, &snap, layers),
    };
    if !edges.is_empty()
        && let Ok(estate) = &mut built
    {
        mark_edges(&mut estate.builder, edges)?;
    }
    let time = snap.manifest.time;
    let mut result = loaded(built, store, snap, layers, named)?;
    if !edges.is_empty() {
        let mut texts = std::mem::take(&mut result.identity.layers);
        texts.extend(edges.iter().map(|edge| format!("edge {edge}")));
        result.identity = match named {
            Some((name, plan)) => {
                let mut labels = plan.labels.clone();
                labels.resize(texts.len(), "edge".into());
                TwinJson::named(time, name, &labels, texts)
            }
            None => TwinJson::scenario(time, texts),
        };
    }
    Ok(result)
}

fn mark_edges(builder: &mut rsim_engine::TwinBuilder, edges: &[String]) -> Result<(), QueryError> {
    use rsim_functions::{Egress, EgressMode, ExitMark};
    let mut pending = std::collections::BTreeSet::new();
    for spec in edges {
        let Some((device, interface)) = spec
            .split_once(':')
            .filter(|(d, i)| !d.is_empty() && !i.is_empty())
        else {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                format!("edge {spec} needs <device>:<interface>"),
            ));
        };
        pending.insert((
            rsim_core::DeviceId::new(device),
            rsim_core::InterfaceId::new(interface),
        ));
    }
    builder.replace(|f| {
        let any: &dyn std::any::Any = f;
        let e = any.downcast_ref::<Egress>()?;
        if e.mode != EgressMode::Routed
            || !e.links.is_empty()
            || !pending.remove(&(e.meta.device.clone(), e.interface.clone()))
        {
            return None;
        }
        let mut marked = e.clone();
        marked.exit = Some(ExitMark::Owner);
        Some(std::sync::Arc::new(marked))
    });
    if let Some((device, interface)) = pending.first() {
        return Err(QueryError::new(
            ErrorCode::InvalidQuery,
            format!("{device}:{interface} is not an unlinked routed interface"),
        ));
    }
    Ok(())
}

/// The twin of [`load_store_at`] or of [`load_scenario_at`] on the
/// snapshot of the store twin `base`, built on that twin: each function
/// that the layers do not change is the function of `base`. The scenario
/// shares the snapshot lock and the store keys of `base`.
pub fn load_on(
    base: &Loaded,
    _folder: &str,
    layers: &[rsim_ingest::scenario::Layer],
    named: Option<(&str, &rsim_scenario::Plan)>,
) -> Result<Loaded, QueryError> {
    let err = |d: String| QueryError::new(ErrorCode::Store, d);
    let Some(source) = base
        .source
        .as_ref()
        .filter(|_| base.identity.layers.is_empty())
    else {
        return Err(QueryError::new(
            ErrorCode::InvalidQuery,
            format!("{} is not a snapshot of a store", base.identity.id),
        ));
    };
    base.check_source()?;
    let held = {
        // A second caller waits here for the build of the base. A failed
        // build leaves the slot empty.
        let mut slot = base
            .scenario_base
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        base.check_source()?;
        match slot.as_ref() {
            Some(held) => held.clone(),
            None => {
                let built =
                    rsim_ingest::estate::base(source.store.reader(), &source.snapshot, &base.twin)
                        .map_err(|e| err(e.to_string()))?;
                base.check_source()?;
                slot.insert(std::sync::Arc::new(built)).clone()
            }
        }
    };
    let labels = named.map(|(_, plan)| plan.labels.as_slice());
    let built = rsim_ingest::estate::build_scenario_on(
        &held,
        &base.twin,
        source.store.reader(),
        &source.snapshot,
        layers,
        labels,
    );
    base.check_source()?;
    let result = loaded(
        built,
        source.store.read_handle(),
        source.snapshot.clone(),
        layers,
        named,
    );
    base.check_source()?;
    result
}

/// The twin of the estate of a build on a snapshot. A layer of a named
/// scenario that the build refuses is a layer conflict.
fn loaded(
    built: Result<rsim_ingest::estate::Estate, rsim_ingest::estate::ScenarioError>,
    store: impl Into<crate::sources::Reader>,
    snap: rsim_store::Snapshot,
    layers: &[rsim_ingest::scenario::Layer],
    named: Option<(&str, &rsim_scenario::Plan)>,
) -> Result<Loaded, QueryError> {
    let err = |d: String| QueryError::new(ErrorCode::Store, d);
    let estate = match (built, named) {
        (Ok(e), _) => e,
        (Err(rsim_ingest::estate::ScenarioError::Store(e)), _) => return Err(err(e.to_string())),
        (Err(rsim_ingest::estate::ScenarioError::Layer(e)), None) => {
            return Err(QueryError::new(ErrorCode::InvalidQuery, e.text));
        }
        (Err(rsim_ingest::estate::ScenarioError::Layer(e)), Some((_, plan))) => {
            let detail = match e.layer.and_then(|n| plan.labels.get(n)) {
                Some(label) => format!("layer {label}: {}", e.text),
                None => e.text,
            };
            return Err(QueryError::new(ErrorCode::LayerConflict, detail));
        }
    };
    let previews = estate.previews.clone();
    let control = estate.control.clone();
    let links = estate.links.clone();
    let channels = estate.channels.clone();
    let coverage = estate.coverage.clone();
    let bgp = estate.bgp.clone();
    let facts = estate.facts.clone();
    let seen = estate.seen.clone();
    let fabric = estate.fabric.clone();
    let mtu = estate.mtu.clone();
    let guard = estate.guard.clone();
    let unguarded = estate.unguarded.clone();
    let ospf_guard = estate.ospf_guard.clone();
    let guests = estate.guests.clone();
    let twin = estate.builder.build().map_err(|errors| {
        let text: Vec<String> = errors.iter().map(ToString::to_string).collect();
        err(format!("the twin does not build: {}", text.join("; ")))
    })?;
    let identity = match named {
        Some((name, plan)) => plan.identity_at(name, snap.manifest.time),
        None if layers.is_empty() => TwinJson::snapshot(snap.manifest.time),
        None => TwinJson::scenario(
            snap.manifest.time,
            layers.iter().map(|l| l.text()).collect(),
        ),
    };
    Ok(Loaded {
        twin,
        identity,
        coverage,
        bgp,
        facts,
        seen,
        fabric,
        mtu,
        guard,
        unguarded,
        ospf_guard,
        guests,
        tables: Default::default(),
        source: Some(
            crate::sources::SourceStore::from_reader(store.into(), snap)
                .with_unread(estate.unread_sections),
        ),
        previews,
        control,
        links,
        channels,
        member_links: estate.member_links,
        scenario_base: Default::default(),
    })
}

/// The names of the hand-built topologies of the tests, in a fixed order;
/// none in the product.
pub fn topology_names() -> Vec<&'static str> {
    #[cfg(feature = "test-fixtures")]
    return rsim_topologies::names();
    #[cfg(not(feature = "test-fixtures"))]
    Vec::new()
}

impl Loaded {
    pub(crate) fn collection(&self, device: &str) -> Option<rsim_contract::json::CollectionJson> {
        let owner = self
            .facts
            .get(device)
            .map_or(device, |facts| facts.store_device.as_str());
        self.source.as_ref()?.collection(owner)
    }
}

pub fn devices(topology: &str, twin: &Loaded) -> DevicesOut {
    let mut by_device: BTreeMap<String, Vec<FunctionJson>> = BTreeMap::new();
    for f in twin.functions() {
        if let Some(d) = f.device() {
            by_device
                .entry(d.to_string())
                .or_default()
                .push(FunctionJson {
                    function: f.id().to_string(),
                    kind: snake(&f.kind()),
                });
        }
    }
    // A failed read of a controller can leave it without any functions.
    // Keep its collection record visible alongside the forwarding devices.
    for name in twin.facts.keys() {
        if !by_device.contains_key(name)
            && twin
                .collection(name)
                .is_some_and(|c| !c.failed_sections.is_empty())
        {
            by_device.insert(name.clone(), Vec::new());
        }
    }
    DevicesOut {
        rsim_json: VERSION,
        kind: "devices".into(),
        topology: topology.to_string(),
        twin: twin.identity.clone(),
        devices: by_device
            .into_iter()
            .map(|(device, functions)| DeviceJson {
                collection: twin.collection(&device),
                device,
                functions,
            })
            .collect(),
        endpoints: twin
            .endpoints()
            .map(|e| EndpointJson {
                endpoint: e.id.to_string(),
                addresses: e.addresses.iter().map(|a| a.to_string()).collect(),
            })
            .collect(),
        attachments: twin
            .attachments()
            .iter()
            .map(|a| AttachmentJson {
                address: a.address.to_string(),
                device: a.device.to_string(),
                interface: a.interface.to_string(),
                kind: snake(&a.kind),
                host: a.host.clone(),
                provenance: a.provenance.iter().map(SpanJson::new).collect(),
            })
            .collect(),
        edge_interfaces: twin
            .edge_interfaces()
            .iter()
            .map(|e| EdgeInterfaceJson {
                device: e.device.to_string(),
                interface: e.interface.to_string(),
                networks: e.networks.iter().map(|n| n.to_string()).collect(),
                provenance: e.provenance.iter().map(SpanJson::new).collect(),
            })
            .collect(),
    }
}

/// Runs the query on the twin and gives the engine answer.
pub fn run(input: &QueryInput, twin: &Twin) -> Result<Answer, QueryError> {
    let q = input.to_query(twin)?;
    Executor::new(twin)
        .run(&q)
        .map_err(|e| crate::error::from_exec(&e))
}

pub fn path(input: &QueryInput, twin: &Loaded) -> Result<PathAnswerOut, QueryError> {
    twin.check_source()?;
    let answer = run(input, twin)?;
    twin.check_source()?;
    Ok(PathAnswerOut {
        rsim_json: VERSION,
        kind: "path_answer".into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        query: input.echo(),
        notes: input.notes(),
        answer: crate::json::try_answer_json(&answer)?,
    })
}

/// The answer of a path query in a brief form, with no description of the
/// packet sets of the trace steps.
pub fn path_brief(
    input: &QueryInput,
    twin: &Loaded,
    form: rsim_contract::args::Form,
) -> Result<rsim_contract::json::PathBriefOut, QueryError> {
    let answer = run(input, twin)?;
    Ok(rsim_contract::json::PathBriefOut {
        rsim_json: VERSION,
        kind: "path_brief".into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        form,
        query: input.echo(),
        notes: input.notes(),
        answer: crate::json::try_brief_json(&answer, form)?,
    })
}

/// The answer of a set query in a brief form.
pub fn set_brief(
    input: &SetInput,
    twin: &Loaded,
    form: rsim_contract::args::Form,
) -> Result<rsim_contract::json::SetBriefOut, QueryError> {
    let answer = run_set(input, twin)?;
    Ok(rsim_contract::json::SetBriefOut {
        rsim_json: VERSION,
        kind: "set_brief".into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        form,
        query: input.echo(),
        answer: crate::json::try_brief_json(&answer, form)?,
    })
}

/// The indexes of one trace step. With `reply_of`, `branch` and `step` are
/// indexes in the reply of that forward branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepRef {
    pub reply_of: Option<usize>,
    pub branch: usize,
    pub step: usize,
}

/// Runs the set query on the twin and gives the engine answer.
pub fn run_set(input: &SetInput, twin: &Twin) -> Result<Answer, QueryError> {
    let q = input.to_query(twin)?;
    Executor::new(twin)
        .run(&q)
        .map_err(|e| crate::error::from_exec(&e))
}

pub fn set(input: &SetInput, twin: &Loaded) -> Result<SetAnswerOut, QueryError> {
    let answer = run_set(input, twin)?;
    Ok(SetAnswerOut {
        rsim_json: VERSION,
        kind: "set_answer".into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        query: input.echo(),
        answer: crate::json::try_answer_json(&answer)?,
    })
}

/// Runs the query again and gives one trace step of the answer.
pub fn explain(input: &QueryInput, at: StepRef, twin: &Loaded) -> Result<StepOut, QueryError> {
    let forward = run(input, twin)?;
    step_of(
        &forward,
        at,
        &input.topology,
        &twin.identity,
        QueryJson::Path(Box::new(input.echo())),
    )
}

/// Runs the set query again and gives one trace step of the answer.
pub fn explain_set(input: &SetInput, at: StepRef, twin: &Loaded) -> Result<StepOut, QueryError> {
    let forward = run_set(input, twin)?;
    step_of(
        &forward,
        at,
        &input.topology,
        &twin.identity,
        QueryJson::Set(Box::new(input.echo())),
    )
}

fn step_of(
    forward: &Answer,
    at: StepRef,
    topology: &str,
    twin: &TwinJson,
    query: QueryJson,
) -> Result<StepOut, QueryError> {
    let no_such = |d: String| QueryError::new(ErrorCode::NoSuchStep, d);
    let count = |a: &Answer| {
        a.checked_branch_count()
            .map_or_else(|| format!("more than {}", usize::MAX), |n| n.to_string())
    };
    let answer: &Answer = match at.reply_of {
        None => forward,
        Some(n) => forward.reply_of(n).ok_or_else(|| {
            no_such(format!(
                "forward branch {n} has no reply that ran; the answer has {} forward branches",
                count(forward)
            ))
        })?,
    };
    let branch = answer.branch_at(at.branch).ok_or_else(|| {
        no_such(format!(
            "branch {} is not in the answer; the answer has {} branches",
            at.branch,
            count(answer)
        ))
    })?;
    let step = branch.steps.get(at.step).ok_or_else(|| {
        no_such(format!(
            "step {} is not in branch {}; the branch has {} steps",
            at.step,
            at.branch,
            branch.steps.len()
        ))
    })?;
    Ok(StepOut {
        rsim_json: VERSION,
        kind: "step".into(),
        topology: topology.to_string(),
        twin: twin.clone(),
        query,
        reply_of: at.reply_of,
        branch: at.branch,
        step: at.step,
        trace_step: crate::json::try_trace_step_json(at.step, step)?,
        source_lines: None,
    })
}
