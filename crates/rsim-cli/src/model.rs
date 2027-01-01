//! Model acquisition and immutable snapshot identity for all clients.
use crate::error::{ErrorCode, QueryError};
use rsim_contract::twin::TwinJson;
use rsim_engine::Twin;
use std::collections::BTreeMap;

/// The prefix of a topology name that names the data folder of a store.
pub const STORE_PREFIX: &str = "store:";

/// A shared slot allows the cache to release an idle prepared parent
/// without releasing the snapshot or its source evidence.
#[derive(Default)]
pub struct PreparationSlot {
    parent: std::sync::Mutex<Option<std::sync::Arc<rsim_ingest::estate::Base>>>,
    pub(crate) demand: crate::demand::Demand,
}

impl std::ops::Deref for PreparationSlot {
    type Target = std::sync::Mutex<Option<std::sync::Arc<rsim_ingest::estate::Base>>>;
    fn deref(&self) -> &Self::Target {
        &self.parent
    }
}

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
    /// Model evidence specific to one device and object.
    pub validation: std::collections::BTreeSet<rsim_ingest::estate::Validation>,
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
    pub scenario_base: std::sync::Arc<PreparationSlot>,
}

impl std::ops::Deref for Loaded {
    type Target = Twin;
    fn deref(&self) -> &Twin {
        &self.twin
    }
}

/// The twin of `store:<folder>`: the newest snapshot of the store in the
/// data folder of `rsim-collect`.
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

/// A comparison already needs a scenario base. Decode once on the same
/// pin used for every follow-up edit. Keep ordinary loads on the lazy path.
pub fn load_for_changes(folder: &str, cycle: Option<u64>) -> Result<Loaded, QueryError> {
    let err = |e: rsim_store::StoreError| QueryError::new(ErrorCode::Store, e.to_string());
    let (store, snap) = open_store(folder)?
        .pinned_snapshot(cycle)
        .map_err(err)?
        .ok_or_else(|| QueryError::new(ErrorCode::Store, format!("{folder} has no snapshot")))?;
    let (estate, base) = rsim_ingest::estate::build_for_changes(&store, &snap).map_err(err)?;
    let mut twin = loaded(Ok(estate), store, snap, &[], None)?;
    twin.scenario_base = std::sync::Arc::new(PreparationSlot {
        parent: std::sync::Mutex::new(Some(std::sync::Arc::new(base))),
        demand: Default::default(),
    });
    Ok(twin)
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
        if let Some(data) = topology.strip_prefix(STORE_PREFIX)
            && !layers.down.is_empty()
        {
            return load_for_changes(data, None);
        }
        return load(topology);
    };
    let r = crate::scenarios::Scenarios::open(folder, Some(data))?.head(name)?;
    let cycle = base_cycle(&open_store(data)?, &r.base)?;
    load_for_changes(data, Some(cycle))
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
            base = load_for_changes(data, Some(cycle))?;
            crate::blast::Layers {
                layers: r.plan.layers.clone(),
                named: Some((r.name, r.plan)),
            }
        }
        (None, _) => {
            base = load_for_changes(data, None)?;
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
        validation: Default::default(),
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

/// The twin of the newest snapshot of a store. It reads the store and
/// writes nothing.
pub fn load_store(folder: &str) -> Result<Loaded, QueryError> {
    load_store_at(folder, None, &[])
}

/// Opens the collector store and its separate key files for reading.
pub fn open_store(folder: &str) -> Result<rsim_store::Store, QueryError> {
    let folder = std::path::PathBuf::from(home_path(folder));
    let keys = rsim_store::Keys::load_for(&folder)
        .map_err(|e| QueryError::new(ErrorCode::Store, format!("read store keys: {e}")))?;
    rsim_store::Store::open_read(folder.join("store"), keys)
        .map_err(|e| QueryError::new(ErrorCode::Store, e.to_string()))
}

/// A data folder with `~/` replaced by the home folder.
fn home_path(folder: &str) -> String {
    match (folder.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => folder.to_string(),
    }
}

/// A missing store is distinct from an inaccessible or damaged store.
pub fn new_data_folder(folder: &str) -> bool {
    let folder = std::path::PathBuf::from(home_path(folder));
    matches!(
        folder.join("store").symlink_metadata(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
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

/// Prepare once on the pinned base. If preparation fails, the next caller
/// can retry. Read-only requests never acquire the initialization lock.
pub fn prepared_base(
    base: &Loaded,
) -> Result<std::sync::Arc<rsim_ingest::estate::Base>, QueryError> {
    prepare_with(base, |_| Ok(()))
}

/// Register retained inputs while holding the initialization lock. If
/// admission fails, a subsequent call can retry without a stale charge.
pub fn prepare_with(
    base: &Loaded,
    register: impl FnOnce(std::sync::Weak<dyn Send + Sync>) -> Result<(), QueryError>,
) -> Result<std::sync::Arc<rsim_ingest::estate::Base>, QueryError> {
    prepare_reserved(
        base,
        |_| Ok(()),
        |(), pin| {
            let weak = std::sync::Arc::downgrade(pin);
            register(weak)
        },
    )
    .map(|(held, ())| held)
}

/// Reserve and register under one initialization lock. If creation or
/// registration fails the reservation drops and the slot stays unchanged.
pub(crate) fn prepare_reserved<R, W>(
    base: &Loaded,
    reserve: impl FnOnce(Option<&std::sync::Arc<rsim_ingest::estate::Base>>) -> Result<R, QueryError>,
    register: impl FnOnce(R, &std::sync::Arc<rsim_ingest::estate::Base>) -> Result<W, QueryError>,
) -> Result<(std::sync::Arc<rsim_ingest::estate::Base>, W), QueryError> {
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
    let held = {
        // A second caller waits here for the build of the base. A failed
        // build leaves the slot empty.
        let reader = base.scenario_base.demand.join();
        let mut slot = reader.lock(&base.scenario_base, || {});
        let reservation = reserve(slot.as_ref())?;
        let parent = match slot.as_ref() {
            Some(held) => held.clone(),
            None => {
                let built = reader
                    .producer()
                    .scope(|| {
                        rsim_ingest::estate::base(&source.store, &source.snapshot, &base.twin)
                    })
                    .map_err(|e| err(e.to_string()))?;
                std::sync::Arc::new(built)
            }
        };
        let work = register(reservation, &parent)?;
        if slot.is_none() {
            *slot = Some(parent.clone());
        }
        (parent, work)
    };
    Ok(held)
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
    load_member(base, layers, named, None)
}

pub(crate) fn load_member(
    base: &Loaded,
    layers: &[rsim_ingest::scenario::Layer],
    named: Option<(&str, &rsim_scenario::Plan)>,
    sweep: Option<&rsim_ingest::estate::ScenarioSweep<'_>>,
) -> Result<Loaded, QueryError> {
    let labels = named.map(|(_, plan)| plan.labels.as_slice());
    if let Some(prefix) = sweep {
        let source = base.source.as_ref().expect("prepared store base");
        return loaded(
            prefix.build(layers, labels),
            source.store.read_handle(),
            source.snapshot.clone(),
            layers,
            named,
        );
    }
    let held = prepared_base(base)?;
    let source = base.source.as_ref().expect("prepared store base");
    let built = rsim_ingest::estate::build_scenario_on(
        &held,
        &base.twin,
        &source.store,
        &source.snapshot,
        layers,
        labels,
    );
    loaded(
        built,
        source.store.read_handle(),
        source.snapshot.clone(),
        layers,
        named,
    )
}

fn build_error(errors: Vec<rsim_engine::BuildError>) -> QueryError {
    let code = if matches!(
        errors.as_slice(),
        [rsim_engine::BuildError::RoutingBudget(_)]
    ) {
        ErrorCode::ResourceLimit
    } else {
        ErrorCode::Store
    };
    let text: Vec<String> = errors.iter().map(ToString::to_string).collect();
    QueryError::new(
        code,
        format!("the twin does not build: {}", text.join("; ")),
    )
}

#[test]
fn cannot_publish_a_twin_with_an_unrepresentable_routing_table() {
    let mut builder = rsim_engine::TwinBuilder::new();
    builder.reject_routing_limit("BGP result storage limit exceeded");
    for attempt in [builder.clone(), builder] {
        let errors = attempt.build().unwrap_err();
        assert!(matches!(
            errors.as_slice(),
            [rsim_engine::BuildError::RoutingBudget(_)]
        ));
        let error = build_error(errors);
        assert_eq!(error.code, ErrorCode::ResourceLimit);
        assert!(error.detail.contains("BGP result storage limit exceeded"));
    }
    let other = rsim_engine::BuildError::SetBase("base".into());
    assert_eq!(build_error(vec![other]).code, ErrorCode::Store);
}

/// The twin of the estate of a build on a snapshot. A layer of a named
/// scenario that the build refuses is a layer conflict.
fn loaded(
    built: Result<rsim_ingest::estate::Estate, rsim_ingest::estate::ScenarioError>,
    store: rsim_store::Store,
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
    let previews = estate.previews;
    let mut control = estate.control;
    control.bgp_coverage = estate.bgp_coverage;
    let links = estate.links;
    let channels = estate.channels;
    let coverage = estate.coverage;
    let bgp = estate.bgp;
    let facts = estate.facts;
    let seen = estate.seen;
    let fabric = estate.fabric;
    let mtu = estate.mtu;
    let guard = estate.guard;
    let unguarded = estate.unguarded;
    let ospf_guard = estate.ospf_guard;
    let guests = estate.guests;
    let twin = estate.builder.build().map_err(build_error)?;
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
        validation: estate.validation,
        ospf_guard,
        guests,
        tables: Default::default(),
        source: Some(
            crate::sources::SourceStore::new(store, snap).with_unread(estate.unread_sections),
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

pub(crate) fn acl_check(
    issue: &rsim_ingest::estate::Validation,
) -> Option<crate::json::AclValidationJson> {
    use crate::json::{AclValidationJson, FromEngine, SpanJson};
    let rsim_ingest::estate::EvidenceProblem::Acl {
        rule,
        interface,
        direction,
        fields,
        unread,
    } = &issue.problem
    else {
        return None;
    };
    Some(AclValidationJson {
        unlisted_reply: None,
        device: issue.device.clone(),
        family: "ipv4".into(),
        list: issue.object.clone(),
        rule: *rule,
        interface: interface.clone(),
        direction: direction.map(String::from),
        fields: fields.iter().map(|f| (*f).into()).collect(),
        unread: *unread,
        configured: None,
        observed: None,
        provenance: issue.spans.iter().map(SpanJson::new).collect(),
    })
}

impl Loaded {
    pub(crate) fn collection(&self, device: &str) -> Option<rsim_contract::json::CollectionJson> {
        let owner = self
            .facts
            .get(device)
            .map_or(device, |facts| facts.store_device.as_str());
        let mut health = self.source.as_ref()?.collection(owner)?;
        for issue in self.validation.iter().filter(|v| v.device == device) {
            let state = match &issue.problem {
                rsim_ingest::estate::EvidenceProblem::Acl { unread, .. } => {
                    health.acl_validation.extend(acl_check(issue));
                    if *unread { "unread" } else { "conflict" }
                }
                rsim_ingest::estate::EvidenceProblem::Stale => "stale",
                rsim_ingest::estate::EvidenceProblem::Unavailable => "missing",
            };
            if health.state == "fresh" {
                health.state = "partial".into();
            }
            if !health
                .failed_sections
                .iter()
                .any(|s| s.section == issue.section)
            {
                health
                    .failed_sections
                    .push(rsim_contract::json::FailedSectionJson {
                        section: issue.section.into(),
                        state: state.into(),
                        last_success: None,
                    });
            }
        }
        Some(health)
    }
}

impl Loaded {
    /// Retention charge for the model cache. Count route storage on every
    /// model, including shared tables. The function, guard and device
    /// allowances account for graph, policy and decoded evidence overhead.
    /// This is a cache weight, not a process memory measurement.
    pub fn cache_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>()
            .saturating_add(self.device_count().saturating_mul(64 * 1024))
            .saturating_add(self.function_count().saturating_mul(4096));
        for function in self.functions() {
            let any: &dyn std::any::Any = function.as_ref();
            if let Some(lookup) = any.downcast_ref::<rsim_functions::RouteLookup>() {
                bytes = bytes.saturating_add(lookup.cache_bytes());
            }
        }
        // Count each alternative's indexes and only the retained
        // forwarding tables not already charged to the primary graph.
        for graph in self.twin.alternatives() {
            bytes = bytes
                .saturating_add(graph.device_count().saturating_mul(64 * 1024))
                .saturating_add(graph.function_count().saturating_mul(4096));
            for f in graph.functions() {
                if self
                    .twin
                    .function(f.id())
                    .is_some_and(|other| std::sync::Arc::ptr_eq(f, other))
                {
                    continue;
                }
                let any: &dyn std::any::Any = f.as_ref();
                if let Some(lookup) = any.downcast_ref::<rsim_functions::RouteLookup>() {
                    bytes = bytes.saturating_add(lookup.cache_bytes());
                }
            }
        }
        for rows in self.guard.values() {
            bytes = bytes.saturating_add(
                rows.capacity()
                    .saturating_mul(std::mem::size_of::<rsim_guard::Row>() + 512),
            );
        }
        for rows in self.ospf_guard.values() {
            bytes = bytes.saturating_add(
                rows.capacity()
                    .saturating_mul(std::mem::size_of::<rsim_guard::ospf::LsaRow>() + 512),
            );
        }
        for layer in &self.identity.layers {
            bytes = bytes.saturating_add(layer.capacity());
        }
        bytes
    }
}

impl Loaded {
    /// Estimated additional bytes for decoded stage inputs, source evidence
    /// and the prepared routing state. The retained enterprise fixture used
    /// 2.9 times the snapshot weight. This is a cache weight, not an RSS cap.
    pub fn preparation_bytes(&self) -> usize {
        Self::preparation_weight(self.cache_bytes())
    }

    pub(crate) fn preparation_weight(model: usize) -> usize {
        model.saturating_mul(3)
    }
}
