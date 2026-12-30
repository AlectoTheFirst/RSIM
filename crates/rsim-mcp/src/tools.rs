//! The tools of the server: their definitions and their calls.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};

use rsim_cli::json::{self, ErrorOut};
use rsim_cli::scenarios::{Bases, Resolved, Scenarios, Written};
use rsim_cli::{QueryError, args, commands, tables};
use rsim_cli::{model::Loaded, service};
use rsim_contract::args::Form;
use rsim_contract::args::{TableQueryArgs, TableVerb};
use rsim_contract::claim::ClaimArgs;
use rsim_contract::registry;
use rsim_contract::scenario::{
    AddLayerArgs, ChangeLayerArgs, CloneIn, CloneScenarioArgs, CreateScenarioArgs, DeleteLayerArgs,
    LayerChange, LayerIn, RebaseArgs, RebaseIn, RevertArgs, RevertIn, ScenarioArgs, ScenarioIn,
};
use rsim_contract::twin::{Freshness, ReloadError, TwinJson, snapshot_name};
use serde::Serialize;
use serde_json::{Map, Value, json};

/// The result of a tool: the output object as compact JSON, and true if it
/// is the error object.
pub struct Output {
    pub json: String,
    pub is_error: bool,
    pub freshness: Option<Freshness>,
}

/// The topology name of the store of the server.
pub const STORE: &str = "store";

/// A cache of values by key. The build of a value holds only the slot of
/// its key: a call for another key does not wait, and the calls for one key
/// build its value once. A failed build is not kept.
pub struct Cache<T> {
    slots: Mutex<BTreeMap<String, Slot<T>>>,
}

type Slot<T> = Arc<Mutex<Option<Arc<T>>>>;

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Cache {
            slots: Mutex::new(BTreeMap::new()),
        }
    }
}

impl<T> Cache<T> {
    /// The value of `key`, built with `load` if the cache has none.
    pub fn get_or_load<E>(
        &self,
        key: &str,
        load: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E> {
        let slot = {
            let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
            Arc::clone(slots.entry(key.to_string()).or_default())
        };
        let mut value = slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(v) = &*value {
            return Ok(Arc::clone(v));
        }
        let v = Arc::new(load()?);
        *value = Some(Arc::clone(&v));
        Ok(v)
    }
}

/// The number of scenario twins that the tools hold.
pub const SCENARIOS: usize = 4;

const BUILD_LIMIT: usize = 4;
const REQUEST_LIMIT: usize = 16;
const CACHE_BYTES: usize = 512 * 1024 * 1024;

/// Admission is separate from slot ownership. Completed values remain
/// charged through the last external Arc, including after invalidation.
struct Accounting<T> {
    active: usize,
    waiting: usize,
    calls: usize,
    builds: u64,
    coalesced: u64,
    pins: Vec<(Weak<T>, usize)>,
}

struct Lease<'a, T> {
    cache: &'a Recent<T>,
    building: bool,
}
impl<T> Drop for Lease<'_, T> {
    fn drop(&mut self) {
        let mut state = self.cache.account();
        if self.building {
            state.active -= 1;
            self.cache.available.notify_one();
        } else {
            state.calls -= 1;
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub active: usize,
    pub waiting: usize,
    pub completed: usize,
    pub builds: u64,
    pub coalesced: u64,
    pub live_bytes: usize,
    pub retired_pins: usize,
}

fn busy() -> QueryError {
    QueryError::new(
        rsim_cli::ErrorCode::ResourceLimit,
        "scenario model capacity reached, retry after active requests finish",
    )
}

/// A cache of the values of the last `cap` keys that a call named. The
/// build of a value holds only the slot of its key, and the calls for one
/// key build its value once. A failed build is not kept.
pub struct Recent<T> {
    cap: usize,
    byte_limit: usize,
    accounting: Mutex<Accounting<T>>,
    available: Condvar,
    /// The keys with their slots, the key of the newest call last.
    slots: Mutex<VecDeque<RecentEntry<T>>>,
}

struct RecentEntry<T> {
    key: String,
    slot: Slot<T>,
    ready: bool,
}

impl<T> Recent<T> {
    pub fn new(cap: usize) -> Self {
        Recent {
            cap,
            byte_limit: CACHE_BYTES,
            accounting: Mutex::new(Accounting {
                active: 0,
                waiting: 0,
                calls: 0,
                builds: 0,
                coalesced: 0,
                pins: Vec::new(),
            }),
            available: Condvar::new(),
            slots: Mutex::new(VecDeque::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<RecentEntry<T>>> {
        self.slots.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn account(&self) -> MutexGuard<'_, Accounting<T>> {
        self.accounting.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn stats(&self) -> CacheStats {
        let completed = self.lock().iter().filter(|e| e.ready).count();
        let mut state = self.account();
        state.pins.retain(|(pin, _)| pin.strong_count() > 0);
        CacheStats {
            active: state.active,
            waiting: state.waiting,
            completed,
            builds: state.builds,
            coalesced: state.coalesced,
            live_bytes: state.pins.iter().map(|(_, n)| *n).sum(),
            retired_pins: state.pins.len().saturating_sub(completed),
        }
    }

    fn build_lease(&self) -> Result<Lease<'_, T>, QueryError> {
        let mut state = self.account();
        state.waiting += 1;
        let (mut state, _) = self
            .available
            .wait_timeout_while(state, std::time::Duration::from_secs(5), |s| {
                s.active >= BUILD_LIMIT
            })
            .unwrap_or_else(|e| e.into_inner());
        state.waiting -= 1;
        if state.active >= BUILD_LIMIT {
            return Err(busy());
        }
        state.active += 1;
        state.builds += 1;
        Ok(Lease {
            cache: self,
            building: true,
        })
    }

    fn charge(&self, value: &Arc<T>, bytes: usize) -> Result<(), QueryError> {
        if bytes > self.byte_limit {
            return Err(busy());
        }
        loop {
            let mut state = self.account();
            state.pins.retain(|(pin, _)| pin.strong_count() > 0);
            let held: usize = state.pins.iter().map(|(_, n)| *n).sum();
            if held <= self.byte_limit - bytes {
                state.pins.push((Arc::downgrade(value), bytes));
                return Ok(());
            }
            drop(state);
            // Never drop a value under either lock. A reader can keep an
            // evicted value alive, so check the ledger again after eviction.
            let retired = {
                let mut slots = self.lock();
                let Some(i) = slots.iter().position(|e| e.ready) else {
                    return Err(busy());
                };
                slots.remove(i)
            };
            drop(retired);
        }
    }

    fn bounded(
        &self,
        key: &str,
        load: impl FnOnce() -> Result<T, QueryError>,
        weight: impl FnOnce(&T) -> usize,
    ) -> Result<Arc<T>, QueryError> {
        {
            let mut state = self.account();
            if state.calls >= REQUEST_LIMIT {
                return Err(busy());
            }
            state.calls += 1;
        }
        let _request = Lease {
            cache: self,
            building: false,
        };
        self.load_arc(key, || {
            let _builder = self.build_lease()?;
            let value = Arc::new(load()?);
            self.charge(&value, weight(&value))?;
            Ok(value)
        })
    }

    /// Releases each key for which `release` is true.
    pub fn forget(&self, release: impl Fn(&str) -> bool) {
        let mut retired = Vec::new();
        let mut slots = self.lock();
        for i in (0..slots.len()).rev() {
            if release(&slots[i].key) {
                retired.push(slots.remove(i).expect("a present slot"));
            }
        }
        // Releasing the last reference may destroy a complete twin.
        drop(slots);
        drop(retired);
    }

    /// The value of `key`, built with `load` if the cache has none. The key
    /// becomes the newest key. After a build, the cache releases the oldest
    /// keys above `cap`.
    pub fn get_or_load<E>(
        &self,
        key: &str,
        load: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E> {
        self.load_arc(key, || load().map(Arc::new))
    }

    fn load_arc<E>(
        &self,
        key: &str,
        load: impl FnOnce() -> Result<Arc<T>, E>,
    ) -> Result<Arc<T>, E> {
        let slot = {
            let mut slots = self.lock();
            let entry = slots
                .iter()
                .position(|e| e.key == key)
                .and_then(|i| slots.remove(i))
                .unwrap_or_else(|| RecentEntry {
                    key: key.to_string(),
                    slot: Slot::default(),
                    ready: false,
                });
            let slot = Arc::clone(&entry.slot);
            slots.push_back(entry);
            slot
        };
        let mut value = match slot.try_lock() {
            Ok(value) => value,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                self.account().coalesced += 1;
                slot.lock().unwrap_or_else(|p| p.into_inner())
            }
        };
        if let Some(v) = &*value {
            return Ok(Arc::clone(v));
        }
        // An unwinding loader must release an unfinished slot just like an
        // ordinary error. Resume the panic after releasing both locks.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(load)) {
            Ok(Ok(v)) => {
                *value = Some(Arc::clone(&v));
                // Track completion under the directory lock. A cache hit
                // holding a slot lock must still count against the cap.
                let mut slots = self.lock();
                let mut retired = Vec::new();
                let mut completed = 0;
                for i in (0..slots.len()).rev() {
                    let entry = &mut slots[i];
                    entry.ready |= Arc::ptr_eq(&entry.slot, &slot);
                    if entry.ready {
                        completed += 1;
                        if completed > self.cap {
                            retired.push(slots.remove(i).expect("a present slot"));
                        }
                    }
                }
                drop(slots);
                drop(value);
                drop(retired);
                Ok(v)
            }
            failed => {
                // A waiting caller can retry on this same slot. Unlink it
                // only when the directory and this call own the last handles.
                let mut slots = self.lock();
                if Arc::strong_count(&slot) == 2 {
                    slots.retain(|e| !Arc::ptr_eq(&e.slot, &slot));
                }
                drop(value);
                drop(slot);
                drop(slots);
                match failed {
                    Ok(result) => result,
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
        }
    }

    /// The keys in the order of their last call, the newest last.
    pub fn keys(&self) -> Vec<String> {
        self.lock().iter().map(|entry| entry.key.clone()).collect()
    }
}

/// Runs tools. It keeps the twin of each topology that a call named, the
/// last [`SCENARIOS`] scenario twins by twin ID, and no answer. With a store, the topology `store` is the newest snapshot of the
/// store when the first call names it; with `reload_store`, it is the newest
/// built snapshot, and a newer snapshot builds in the background. The
/// clones of one `Tools` share its cache of twins.
#[derive(Clone)]
pub struct Tools {
    twins: Arc<Cache<Loaded>>,
    scenarios: Arc<Recent<Loaded>>,
    store: Option<String>,
    reload: Option<Arc<Reload<Loaded>>>,
    /// The cycle of `HEAD` of the last read and the time of its snapshot.
    head: Arc<Mutex<Option<(u64, u64)>>>,
    /// The named scenarios, if the server has a scenario folder.
    named: Option<Scenarios>,
    /// The suites, if the server has a suite folder.
    suites: Option<rsim_cli::suites::Suites>,
    /// The author of the layers and the revisions that a call writes.
    author: String,
    /// False if a call cannot write a scenario.
    write: bool,
    /// Optional atomic scopes of the caller. `None` means unrestricted.
    scopes: Option<Vec<String>>,
    /// Optional table allowlist of the caller. `None` permits all tables.
    allowed_tables: Option<Vec<String>>,
    /// True when serving over HTTP so `sweep` enforces the lower server cap.
    server_sweep_cap: bool,
}

/// Per-request access policy for MCP tool calls.
#[derive(Clone, Debug, Default)]
pub struct ToolAccess {
    pub author: String,
    pub scopes: Option<Vec<String>>,
    pub allowed_tables: Option<Vec<String>>,
}

/// The author of a write with no user.
pub const AUTHOR: &str = "rsim-mcp";

impl Default for Tools {
    fn default() -> Self {
        Tools {
            twins: Arc::default(),
            scenarios: Arc::new(Recent::new(SCENARIOS)),
            store: None,
            reload: None,
            head: Arc::default(),
            named: None,
            suites: None,
            author: AUTHOR.to_string(),
            write: true,
            scopes: None,
            allowed_tables: None,
            server_sweep_cap: false,
        }
    }
}

impl Bases for Tools {
    fn newest(&self) -> Result<String, QueryError> {
        Ok(self.twin(STORE)?.identity.base.clone())
    }

    fn check(&self, base: &str) -> Result<(), QueryError> {
        self.held(base).map(|_| ())
    }

    fn build(
        &self,
        name: &str,
        base: &str,
        plan: &rsim_cli::scenarios::Plan,
    ) -> Result<Loaded, QueryError> {
        let twin = self.held(base)?;
        match (&self.store, &twin.source) {
            (Some(folder), Some(_)) => {
                commands::load_on(&twin, folder, &plan.layers, Some((name, plan)))
            }
            _ => Err(QueryError::new(
                rsim_cli::ErrorCode::UnknownTopology,
                "the server has no store".to_string(),
            )),
        }
    }
}

/// The build of the value of a version, with the text of its error.
type Load<T> = Arc<dyn Fn(u64) -> Result<T, String> + Send + Sync>;
type OnRetire<T> = Arc<dyn Fn(&T) + Send + Sync>;

/// A value that follows the newest version of its source. The current value
/// is the value of the newest version that is built, and it answers each
/// call with no wait. A newer version builds on its own thread; when it is
/// built, it becomes the current value and the older current value becomes
/// the previous value. Before a build starts, the previous value is
/// released, so at most 2 values are held. A version that does not build
/// is not built again, and the current value stays.
struct Reload<T> {
    held: Mutex<Held<T>>,
    /// Signals the end of a build.
    idle: Condvar,
    /// Outlives the worker's reference to the snapshots during publication.
    publishing: Arc<Mutex<()>>,
    load: Load<T>,
    version: fn(&T) -> Option<u64>,
    on_retire: Option<OnRetire<T>>,
}

struct Held<T> {
    current: Option<Arc<T>>,
    previous: Option<Arc<T>>,
    /// Sequence numbers distinguish reads completed out of order, even
    /// when a read returns an error or an absent pointer.
    issued: u64,
    observed: u64,
    /// Last observed version of the source.
    newest: Option<u64>,
    /// The version that builds now.
    building: Option<u64>,
    /// The newest version that did not build, with the text of its error.
    failed: Option<(u64, String)>,
    /// The error of the last read of the newest version.
    head_error: Option<String>,
}

impl<T: Send + Sync + 'static> Reload<T> {
    fn new(load: Load<T>, version: fn(&T) -> Option<u64>) -> Self {
        Reload {
            held: Mutex::new(Held {
                current: None,
                previous: None,
                issued: 0,
                observed: 0,
                newest: None,
                building: None,
                failed: None,
                head_error: None,
            }),
            idle: Condvar::new(),
            publishing: Arc::new(Mutex::new(())),
            load,
            version,
            on_retire: None,
        }
    }

    fn with_on_retire(mut self, f: OnRetire<T>) -> Self {
        self.on_retire = Some(f);
        self
    }

    fn lock(&self) -> MutexGuard<'_, Held<T>> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The lock of the state after the first build, if one runs.
    fn lock_built(&self) -> MutexGuard<'_, Held<T>> {
        let mut h = self.lock();
        while h.current.is_none() && h.building.is_some() {
            h = self.idle.wait(h).unwrap_or_else(|p| p.into_inner());
        }
        h
    }

    /// A copy of the state.
    fn status(&self) -> Held<T> {
        let h = self.lock();
        Held {
            current: h.current.clone(),
            previous: h.previous.clone(),
            issued: h.issued,
            observed: h.observed,
            newest: h.newest,
            building: h.building,
            failed: h.failed.clone(),
            head_error: h.head_error.clone(),
        }
    }

    /// The current value or the previous value whose version `matches`,
    /// with no read of the newest version.
    fn find(&self, matches: impl Fn(u64) -> bool) -> Option<Arc<T>> {
        let h = self.lock();
        [&h.current, &h.previous]
            .into_iter()
            .flatten()
            .find(|v| (self.version)(v).is_some_and(&matches))
            .cloned()
    }

    /// Waits for the build and for the worker to release its snapshot pins.
    fn wait(&self) {
        let mut h = self.lock();
        while h.building.is_some() {
            h = self.idle.wait(h).unwrap_or_else(|p| p.into_inner());
        }
        drop(h);
        // The worker clears building before it can drop its own reference.
        drop(self.publishing.lock().unwrap_or_else(|p| p.into_inner()));
    }

    /// The build of a version, with a panic as an error.
    fn build(&self, version: u64) -> Result<T, String> {
        let load = Arc::clone(&self.load);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| load(version)))
            .unwrap_or_else(|_| Err("the build stopped with a panic".to_string()))
    }

    /// The current value. `head` reads the newest version, through the
    /// current value when there is one.
    ///
    /// With no current value, the call builds the value of the newest
    /// version and waits for it, and the other calls wait for that build; a
    /// version that did not build gives its error until a newer version
    /// comes, and no newest version gives an error. With a current value,
    /// the call gets it at once, and if the newest version is newer and is
    /// not the version that did not build, the call starts its build on its
    /// own thread when no build runs. A head that cannot be read keeps the
    /// current value and is recorded.
    fn newest(
        self: &Arc<Self>,
        head: impl FnOnce(Option<&T>) -> Result<Option<u64>, String>,
    ) -> Result<Arc<T>, String> {
        let (ticket, current) = {
            let mut h = self.lock_built();
            h.issued += 1;
            (h.issued, h.current.clone())
        };
        let head = head(current.as_deref());
        let mut h = self.lock_built();
        let current = h.current.clone();
        if ticket < h.observed {
            return current.ok_or_else(|| {
                h.head_error
                    .clone()
                    .or_else(|| h.failed.as_ref().map(|(_, text)| text.clone()))
                    .unwrap_or_else(|| "the store has no snapshot".into())
            });
        }
        h.observed = ticket;
        let head = match head {
            Ok(head) => {
                h.head_error = None;
                h.newest = head;
                head
            }
            Err(text) => {
                h.head_error = Some(text.clone());
                h.newest = None;
                return current.ok_or(text);
            }
        };
        let failed = |h: &Held<T>, head: u64| h.failed.as_ref().is_some_and(|f| f.0 >= head);
        if let Some(v) = current {
            let newer = head.filter(|&head| {
                h.building.is_none()
                    && !(self.version)(&v).is_some_and(|c| c >= head)
                    && !failed(&h, head)
            });
            if let Some(head) = newer {
                let retired = h.previous.take();
                h.building = Some(head);
                drop(h);
                if let (Some(r), Some(cb)) = (&retired, &self.on_retire) {
                    cb(r);
                }
                drop(retired);
                let r = Arc::clone(self);
                let spawned = std::thread::Builder::new()
                    .name("rsim-reload".into())
                    .spawn(move || r.background(head));
                if let Err(e) = spawned {
                    let mut h = self.lock();
                    h.building = None;
                    h.failed = Some((head, format!("the build thread does not start: {e}")));
                    drop(h);
                    self.idle.notify_all();
                }
            }
            return Ok(v);
        }
        let Some(head) = head else {
            return Err("the store has no snapshot".to_string());
        };
        if let Some((_, text)) = h.failed.as_ref().filter(|_| failed(&h, head)) {
            return Err(text.clone());
        }
        h.building = Some(head);
        drop(h);
        let out = self.build(head);
        let mut h = self.lock();
        h.building = None;
        let out = match out {
            Ok(v) => {
                let v = Arc::new(v);
                h.current = Some(Arc::clone(&v));
                h.failed = None;
                Ok(v)
            }
            Err(text) => {
                h.failed = Some((head, text.clone()));
                Err(text)
            }
        };
        drop(h);
        self.idle.notify_all();
        out
    }

    /// The build of the version `head` on the build thread.
    fn background(self: Arc<Self>, head: u64) {
        let out = self.build(head);
        let publishing = Arc::clone(&self.publishing);
        let _publication = publishing.lock().unwrap_or_else(|p| p.into_inner());
        let mut h = self.lock();
        match out {
            Ok(v) => {
                h.previous = h.current.take();
                h.current = Some(Arc::new(v));
                h.failed = None;
            }
            Err(text) => h.failed = Some((head, text)),
        }
        h.building = None;
        drop(h);
        self.idle.notify_all();
        drop(self);
    }
}

/// The state of the store of the tools, each snapshot by its name: the
/// current twin, the previous twin, the newest snapshot of the store, the
/// snapshot whose twin builds now, the newest snapshot that did not build
/// with its error, and the error of the last read of the newest snapshot.
/// `changed_devices` and `removed_devices` are the counts of the snapshot
/// of the current twin (`SourceStore::changed_devices`,
/// `SourceStore::removed_devices`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreStatus {
    pub held: Option<String>,
    pub changed_devices: Option<usize>,
    pub removed_devices: Option<usize>,
    pub previous: Option<String>,
    pub newest: Option<String>,
    pub loading: Option<String>,
    pub failed: Option<(String, String)>,
    pub head_error: Option<String>,
}

/// The time of the snapshot of a store twin, in milliseconds since the Unix
/// epoch: the version of the reload.
fn time_of(t: &Loaded) -> Option<u64> {
    t.source.as_ref().map(|s| s.snapshot.manifest.time)
}

/// A background reload follows HEAD if retention expired its target
/// between the head read and the acquisition of the snapshot lock.
fn load_at_time(folder: &str, time: u64) -> Result<Loaded, String> {
    let store = commands::open_store(folder).map_err(|e| e.detail)?;
    let cycle = || store.cycle_at(time / 1000).map_err(|e| e.to_string());
    let result = match cycle() {
        Ok(Some(c)) => commands::load_store_at(folder, Some(c), &[]).map_err(|e| e.detail),
        Ok(None) => Err(format!("{} not in the store", snapshot_name(time))),
        Err(e) => Err(e),
    };
    if result.is_err()
        && store
            .head_manifest()
            .is_ok_and(|head| head.is_some_and(|m| m.time > time))
        && matches!(cycle(), Ok(None))
    {
        return commands::load_store(folder).map_err(|e| e.detail);
    }
    result
}

impl Tools {
    /// Tools with the topology `store` for the store in a data folder.
    pub fn with_store(folder: String) -> Tools {
        Tools {
            store: Some(folder),
            ..Tools::default()
        }
    }

    /// The same tools with the topology `store` as the newest built
    /// snapshot of the store. A call for the store reads the newest
    /// snapshot; if it is newer than the current twin, the twin of the
    /// newest snapshot builds on its own thread while the current twin
    /// answers, and then becomes the current twin. The tools keep the
    /// previous twin until the next build starts. The first call builds the
    /// twin and waits for it. If a snapshot does not build, its error goes
    /// to stderr and to the state of the store, and it is not built again.
    pub fn reload_store(mut self) -> Tools {
        if let Some(folder) = self.store.clone() {
            let load: Load<Loaded> = Arc::new(move |time| {
                load_at_time(&folder, time).inspect_err(|e| {
                    eprintln!(
                        "rsim: {} of the store does not build: {e}",
                        snapshot_name(time)
                    );
                })
            });
            let scenarios = Arc::clone(&self.scenarios);
            let on_retire: OnRetire<Loaded> = Arc::new(move |retired| {
                let prefix = format!("{}~", retired.identity.id);
                scenarios.forget(|id| id.starts_with(&prefix));
            });
            self.reload = Some(Arc::new(
                Reload::new(load, time_of).with_on_retire(on_retire),
            ));
        }
        self
    }

    /// Waits until no build of the twin `store` runs.
    pub fn wait_store(&self) {
        if let Some(r) = &self.reload {
            r.wait();
        }
    }

    /// The time of the newest snapshot of the store, read through the store
    /// of `held` when there is one; none for a new data folder. The time of
    /// the manifest of a cycle is read once.
    fn store_head(&self, held: Option<&Loaded>) -> Result<Option<u64>, String> {
        let opened;
        let store = match held.and_then(|t| t.source.as_ref()) {
            Some(s) => &s.store,
            None => {
                let Some(folder) = &self.store else {
                    return Ok(None);
                };
                if commands::new_data_folder(folder) {
                    return Ok(None);
                }
                opened = commands::open_store(folder).map_err(|e| e.detail)?;
                &opened
            }
        };
        let Some(cycle) = store.head().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let mut head = self.head.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((c, time)) = *head
            && c == cycle
        {
            return Ok(Some(time));
        }
        let time = store
            .snapshot_manifest(cycle)
            .map_err(|e| e.to_string())?
            .time;
        *head = Some((cycle, time));
        Ok(Some(time))
    }

    /// The topology names: the hand-built topologies of the tests, then `store` if the
    /// server has a store.
    pub fn names(&self) -> Vec<&'static str> {
        let mut v = commands::topology_names();
        if self.store.is_some() {
            v.push(STORE);
        }
        v
    }

    /// Admission hint only. The handler still resolves and authorizes the snapshot.
    pub fn cold_store(&self) -> bool {
        self.reload
            .as_ref()
            .is_some_and(|r| r.lock().current.is_none())
    }

    /// The twin of a topology name: `store` for the store of the server, or
    /// a hand-built topology of the tests. Only the names of `names` go into
    /// the cache.
    pub fn twin(&self, topology: &str) -> Result<Arc<Loaded>, QueryError> {
        let source = match (&self.store, topology) {
            (Some(folder), STORE) => format!("{}{folder}", commands::STORE_PREFIX),
            (_, t) if t.starts_with(commands::STORE_PREFIX) => {
                return Err(QueryError::new(
                    rsim_cli::ErrorCode::UnknownTopology,
                    format!("{t}: a store is set only when the server starts"),
                ));
            }
            _ => topology.to_string(),
        };
        if !self.names().contains(&topology) {
            return commands::load(&source).map(Arc::new);
        }
        if let (STORE, Some(r)) = (topology, &self.reload) {
            return r
                .newest(|held| self.store_head(held))
                .map_err(|text| QueryError::new(rsim_cli::ErrorCode::Store, text));
        }
        self.twins.get_or_load(topology, || commands::load(&source))
    }

    /// The scenario twin of the snapshot of the store twin `base` with a
    /// link-down layer for each `<device>:<interface>` of `down`, in order.
    /// With no layer, it is `base`. The tools hold the last [`SCENARIOS`]
    /// scenario twins by twin ID.
    pub fn scenario(&self, base: Arc<Loaded>, down: &[String]) -> Result<Arc<Loaded>, QueryError> {
        if down.is_empty() {
            return Ok(base);
        }
        if base.identity.id.contains('~') {
            return Err(QueryError::new(
                rsim_cli::ErrorCode::InvalidQuery,
                format!("{} is a scenario twin and takes no down", base.identity.id),
            ));
        }
        let layers = commands::layers(down)?;
        let (Some(folder), Some(source)) = (&self.store, &base.source) else {
            return Err(QueryError::new(
                rsim_cli::ErrorCode::InvalidQuery,
                format!(
                    "{} is not a store twin, and a link-down layer needs a store twin",
                    base.identity.id
                ),
            ));
        };
        let texts: Vec<String> = layers.iter().map(|l| l.text()).collect();
        let manifest = &source.snapshot.manifest;
        let id = TwinJson::scenario(manifest.time, texts.clone()).id;
        let load = || commands::load_on(&base, folder, &layers, None);
        let twin = self.scenarios.bounded(&id, load, Loaded::cache_bytes)?;
        if twin.identity.layers == texts {
            return Ok(twin);
        }
        // Another list of layers with the same twin ID is held.
        self.scenarios.bounded(
            &format!("{}:{:?}", twin.identity.id, texts),
            load,
            Loaded::cache_bytes,
        )
    }

    /// The twin of a topology name with the layers of `layers`.
    fn twin_with(&self, topology: &str, layers: &Layers) -> Result<Arc<Loaded>, QueryError> {
        let Some(name) = &layers.scenario else {
            return self.scenario(self.twin(topology)?, &layers.down);
        };
        let invalid = |d: &str| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, d.to_string());
        if !layers.down.is_empty() {
            return Err(invalid("a call takes down or scenario"));
        }
        if topology != STORE {
            return Err(invalid("a scenario needs the topology store"));
        }
        self.named(&self.scenarios()?.head(name)?)
    }

    /// The layers of a call as the layers of the twin of a sweep.
    fn sweep_layers(
        &self,
        layers: &Layers,
    ) -> Result<(Arc<Loaded>, rsim_cli::blast::Layers), QueryError> {
        Ok(match &layers.scenario {
            Some(name) => {
                if !layers.down.is_empty() {
                    return Err(QueryError::new(
                        rsim_cli::ErrorCode::InvalidQuery,
                        "a call takes down or scenario".to_string(),
                    ));
                }
                let r = self.scenarios()?.head(name)?;
                (
                    self.named(&r)?,
                    rsim_cli::blast::Layers {
                        layers: r.plan.layers.clone(),
                        named: Some((r.name, r.plan)),
                    },
                )
            }
            None => (
                self.twin_with(STORE, layers)?,
                rsim_cli::blast::Layers {
                    layers: commands::layers(&layers.down)?,
                    named: None,
                },
            ),
        })
    }

    /// Enforces the HTTP server member cap on `sweep` tool calls.
    pub fn with_server_sweep_cap(mut self) -> Tools {
        self.server_sweep_cap = true;
        self
    }

    /// The configured store data folder, if any.
    pub fn store_path(&self) -> Option<&str> {
        self.store.as_deref()
    }

    /// The same tools with the named scenarios of a scenario folder.
    pub fn with_scenarios(mut self, scenarios: Scenarios) -> Tools {
        self.named = Some(scenarios);
        self
    }

    /// The same tools with the suites of a suite folder.
    pub fn with_suites(mut self, suites: rsim_cli::suites::Suites) -> Tools {
        self.suites = Some(suites);
        self
    }

    /// The suites of the server.
    pub fn suites(&self) -> Result<&rsim_cli::suites::Suites, QueryError> {
        self.suites.as_ref().ok_or_else(|| {
            QueryError::new(
                rsim_cli::ErrorCode::UnknownSuite,
                "the server has no suite folder".to_string(),
            )
        })
    }

    /// True if the server has a suite folder.
    pub fn has_suites(&self) -> bool {
        self.suites.is_some()
    }

    /// The suites `names` of the server, or each suite with `None`. A
    /// server with no suite folder has no suite.
    pub fn select_suites(
        &self,
        names: Option<&[String]>,
    ) -> Result<Vec<rsim_contract::suite::SuiteFile>, QueryError> {
        match (&self.suites, names) {
            (None, None) => Ok(Vec::new()),
            (None, Some(_)) => self.suites().map(|_| Vec::new()),
            (Some(s), names) => s.select(names),
        }
    }

    /// The twin of the base snapshot of a twin with layers.
    pub fn base_of(&self, twin: &Loaded) -> Result<Arc<Loaded>, QueryError> {
        if twin.identity.id == twin.identity.base {
            return Err(QueryError::new(
                rsim_cli::ErrorCode::InvalidQuery,
                format!("{} has no layer", twin.identity.id),
            ));
        }
        self.held(&twin.identity.base)
    }

    /// The same tools for the calls of `author`. With `write` false, a call
    /// cannot write a scenario.
    pub fn for_author(mut self, author: &str, write: bool) -> Tools {
        self.author = author.to_string();
        self.write = write;
        self.scopes = None;
        self.allowed_tables = None;
        self
    }

    /// The same tools with per-request author, atomic scopes and table allowlist.
    pub fn with_access(mut self, access: ToolAccess) -> Tools {
        self.author = access.author;
        self.write = access
            .scopes
            .as_ref()
            .is_none_or(|s| s.iter().any(|x| x == "rsim.whatif.write"));
        self.scopes = access.scopes;
        self.allowed_tables = access.allowed_tables;
        self
    }

    /// True when the caller is subject to atomic scope enforcement.
    pub fn is_scoped(&self) -> bool {
        self.scopes.is_some()
    }

    /// True if the caller holds `scope`.
    pub fn has_scope(&self, scope: &str) -> bool {
        match &self.scopes {
            None => scope != "rsim.whatif.write" || self.write,
            Some(list) => list.iter().any(|s| s == scope),
        }
    }

    /// True if the caller is permitted to read `table`.
    pub fn allows_table(&self, table: &str) -> bool {
        match &self.allowed_tables {
            None => true,
            Some(list) => list.iter().any(|t| t == table),
        }
    }

    /// Domain scope required for an MCP tool name.
    pub fn required_scope(tool: &str) -> Option<&'static str> {
        match tool {
            "list_devices" | "path_query" | "set_query" | "explain_step" => Some("rsim.twin.query"),
            "get_topology" => Some("rsim.twin.topology"),
            "list_tables" | "table_query" | "search" => Some("rsim.twin.tables"),
            "list_claims" | "run_claim" | "list_suites" | "run_suite" => Some("rsim.twin.claims"),
            "list_scenarios" | "get_scenario" | "impact_report" | "blast_radius" | "sweep" => {
                Some("rsim.whatif.read")
            }
            "create_scenario" | "clone_scenario" | "rebase_scenario" | "revert_scenario"
            | "add_layer" | "change_layer" | "delete_layer" => Some("rsim.whatif.write"),
            _ => None,
        }
    }

    fn require_scope(&self, scope: &str, subject: &str) -> Result<(), QueryError> {
        if self.has_scope(scope) {
            Ok(())
        } else {
            Err(QueryError::new(
                rsim_cli::ErrorCode::Forbidden,
                format!("{subject} requires the scope {scope}"),
            ))
        }
    }

    /// The named scenarios of the server.
    pub fn scenarios(&self) -> Result<&Scenarios, QueryError> {
        self.named.as_ref().ok_or_else(|| {
            QueryError::new(
                rsim_cli::ErrorCode::UnknownScenario,
                "the server has no scenario folder".to_string(),
            )
        })
    }

    /// True if the server has a scenario folder.
    pub fn has_scenarios(&self) -> bool {
        self.named.is_some()
    }

    /// The twin of the snapshot `base` that the tools hold as the current
    /// or the previous twin of the store.
    fn held(&self, base: &str) -> Result<Arc<Loaded>, QueryError> {
        let second = rsim_cli::scenarios::base_second(base)?;
        let (found, current) = self.store_snapshot(second)?;
        if let Some(twin) = found {
            return Ok(twin);
        }
        let newest = &current.identity.id;
        Err(if current.identity.snapshot_second() > Some(second) {
            QueryError::new(
                rsim_cli::ErrorCode::SnapshotReplaced,
                format!("{base} is replaced by {newest}"),
            )
        } else {
            QueryError::new(
                rsim_cli::ErrorCode::UnknownTopology,
                format!("{base} not built, newest built snapshot {newest}"),
            )
        })
    }

    /// The twin of a revision of a named scenario. The tools hold it with
    /// the last [`SCENARIOS`] scenario twins by twin ID.
    pub fn named(&self, r: &Resolved) -> Result<Arc<Loaded>, QueryError> {
        self.held(&r.base)?;
        let load = || self.build(&r.name, &r.base, &r.plan);
        let twin = self
            .scenarios
            .bounded(&r.identity.id, load, Loaded::cache_bytes)?;
        if twin.identity.layers == r.identity.layers {
            return Ok(twin);
        }
        // Another list of layers with the same twin ID is held.
        self.scenarios.bounded(
            &format!("{}:{:?}", twin.identity.id, r.identity.layers),
            load,
            Loaded::cache_bytes,
        )
    }

    /// Releases the held twins of the revisions of the scenario `name`.
    pub fn forget_scenario(&self, name: &str) {
        let infix = format!("~{name}~");
        let shared = format!(
            "~{}~",
            rsim_contract::twin::ScenarioKey::Shared(name).segment()
        );
        self.scenarios
            .forget(|id| id.contains(&infix) || id.contains(&shared));
    }

    /// Holds the twin that a write built with the scenario twins.
    pub fn keep(&self, written: Written) -> rsim_contract::scenario::ScenarioOut {
        if let Some(twin) = written.twin {
            let id = twin.identity.id.clone();
            let _ = self
                .scenarios
                .bounded(&id, || Ok(twin), Loaded::cache_bytes);
        }
        written.out
    }

    /// Calls a tool of the named scenarios. `None` is a name that is not
    /// such a tool.
    fn scenario_call(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
    ) -> Option<Result<String, QueryError>> {
        let op = registry::by_tool(name).filter(|op| registry::is_scenario(op))?;
        Some((|| {
            let s = self.scenarios()?;
            if op.effect == registry::Effect::ScenarioWrite && !self.has_scope("rsim.whatif.write")
            {
                return Err(QueryError::new(
                    rsim_cli::ErrorCode::Forbidden,
                    format!("the tool {name} requires the scope rsim.whatif.write"),
                ));
            }
            fn read<T: serde::de::DeserializeOwned>(
                arguments: &Map<String, Value>,
            ) -> Result<T, QueryError> {
                serde_json::from_value(Value::Object(arguments.clone()))
                    .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            }
            let who = self.author.as_str();
            let written = match name {
                "list_scenarios" => {
                    if !arguments.is_empty() {
                        return Err(QueryError::new(
                            rsim_cli::ErrorCode::InvalidQuery,
                            "list_scenarios takes no argument".to_string(),
                        ));
                    }
                    return s.list().map(|o| text(&o));
                }
                "get_scenario" => {
                    let a: ScenarioArgs = read(arguments)?;
                    return s.get(&a.scenario, a.revision.as_deref()).map(|o| text(&o));
                }
                "create_scenario" => {
                    let a: CreateScenarioArgs = read(arguments)?;
                    let body = ScenarioIn {
                        name: a.scenario,
                        base: a.base,
                    };
                    s.create(self, who, None, &body)
                }
                "clone_scenario" => {
                    let a: CloneScenarioArgs = read(arguments)?;
                    let body = CloneIn {
                        name: a.name,
                        revision: a.revision,
                    };
                    s.clone_as(self, who, None, &a.scenario, &body)
                }
                "add_layer" => {
                    let a: AddLayerArgs = read(arguments)?;
                    let body = LayerIn {
                        title: a.title,
                        enabled: a.enabled,
                        edits: a.edits,
                    };
                    s.add_layer(self, who, None, &a.scenario, &body)
                }
                "change_layer" => {
                    let a: ChangeLayerArgs = read(arguments)?;
                    let body = LayerChange {
                        title: a.title,
                        enabled: a.enabled,
                        edits: a.edits,
                    };
                    s.change_layer(self, who, &a.scenario, a.layer, &a.etag, &body)
                }
                "delete_layer" => {
                    let a: DeleteLayerArgs = read(arguments)?;
                    s.delete_layer(self, who, &a.scenario, a.layer, &a.etag)
                }
                "rebase_scenario" => {
                    let a: RebaseArgs = read(arguments)?;
                    let body = RebaseIn {
                        base: a.base,
                        base_hashes: a.base_hashes,
                    };
                    s.rebase(self, who, &a.scenario, &body)
                }
                "revert_scenario" => {
                    let a: RevertArgs = read(arguments)?;
                    let body = RevertIn {
                        revision: a.revision,
                    };
                    s.revert(self, who, None, &a.scenario, &body)
                }
                _ => {
                    return Err(QueryError::new(
                        rsim_cli::ErrorCode::Internal,
                        format!("{name} has no call"),
                    ));
                }
            };
            written.map(|w| text(&self.keep(w)))
        })())
    }

    /// The state of the store of the tools that follow its newest snapshot,
    /// after a call for the store when a twin is held, so a newer snapshot
    /// starts its build. `None` with no such store.
    pub fn store_status(&self) -> Option<StoreStatus> {
        let r = self.reload.as_ref()?;
        // Before the first call, report the pointer without starting a build.
        let initial = r.lock().current.is_none().then(|| self.store_head(None));
        if initial.is_none() {
            let _ = self.twin(STORE);
        }
        let st = r.status();
        let id = |t: Option<Arc<Loaded>>| t.map(|t| t.identity.id.clone());
        let head = match initial {
            Some(head) if st.observed == 0 => head,
            _ => st.head_error.map_or(Ok(st.newest), Err),
        };
        let source = st.current.as_deref().and_then(|t| t.source.as_ref());
        Some(StoreStatus {
            changed_devices: source.and_then(|s| s.changed_devices()),
            removed_devices: source.map(|s| s.removed_devices()),
            head_error: head.as_ref().err().cloned(),
            newest: head.ok().flatten().map(snapshot_name),
            held: id(st.current),
            previous: id(st.previous),
            loading: st.building.map(snapshot_name),
            failed: st.failed.map(|(t, e)| (snapshot_name(t), e)),
        })
    }

    /// The twin of the snapshot of the second `second` of the store, if the
    /// tools hold it as the current or the previous twin, and the current
    /// twin. The call is a call for the store, so a newer snapshot starts
    /// its build.
    pub fn store_snapshot(
        &self,
        second: u64,
    ) -> Result<(Option<Arc<Loaded>>, Arc<Loaded>), QueryError> {
        let current = self.twin(STORE)?;
        let at = |t: u64| t / 1000 == second;
        let found = match &self.reload {
            Some(r) => r.find(at),
            None => time_of(&current)
                .is_some_and(at)
                .then(|| Arc::clone(&current)),
        };
        Ok((found, current))
    }

    /// Use the snapshot of the actual answer even if a background build
    /// published a different twin while the query ran.
    fn freshness(&self, twin: &Loaded) -> Option<Freshness> {
        let source = twin.source.as_ref()?;
        let state = self.reload.as_ref()?.status();
        let reload_error = if state.head_error.is_some() || state.newest.is_none() {
            Some(ReloadError {
                snapshot: None,
                code: "head_unavailable".into(),
            })
        } else {
            state.failed.map(|(at, _)| ReloadError {
                snapshot: Some(snapshot_name(at)),
                code: "build_failed".into(),
            })
        };
        Some(Freshness {
            served: snapshot_name(source.snapshot.manifest.time),
            newest: state.newest.map(snapshot_name),
            loading: state.building.map(snapshot_name),
            reload_error,
            failed_devices: source.failed_devices(),
        })
    }

    /// Calls the tool `name`. `None` is a name that is not a tool.
    pub fn call(&self, name: &str, arguments: &Map<String, Value>) -> Option<Output> {
        self.call_bounded(name, arguments, usize::MAX)
    }

    pub(crate) fn call_bounded(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
        response_limit: usize,
    ) -> Option<Output> {
        if let Some(scope) = Self::required_scope(name)
            && let Err(e) = self.require_scope(scope, &format!("the tool {name}"))
        {
            return Some(error(e));
        }
        if let Some(r) = self.scenario_call(name, arguments) {
            return Some(match r {
                Ok(json) => Output {
                    json,
                    is_error: false,
                    freshness: None,
                },
                Err(e) => error(e),
            });
        }
        let mut arguments = arguments.clone();
        let layers = match registry::by_tool(name) {
            Some(op) if op.layers => match take_layers(&mut arguments) {
                Ok(d) => d,
                Err(e) => return Some(error(e)),
            },
            _ => Layers::default(),
        };
        if (!layers.down.is_empty() || layers.scenario.is_some())
            && let Err(e) = self.require_scope("rsim.whatif.read", "what-if layers")
        {
            return Some(error(e));
        }
        let (arguments, down) = (&arguments, &layers);
        let freshness = std::cell::OnceCell::new();
        let observe = |twin: &Arc<Loaded>| {
            if let Some(status) = self.freshness(twin) {
                let _ = freshness.set(status);
            }
        };
        let with_layers = |topology: &str| self.twin_with(topology, down).inspect(observe);
        let r = match name {
            "list_devices" => args::topology(arguments)
                .and_then(|t| {
                    self.twin(&t)
                        .inspect(observe)
                        .map(|twin| commands::devices(&t, &twin))
                })
                .and_then(|o| answer(&o, freshness.get(), response_limit)),
            "path_query" => args::form(arguments).and_then(|form| {
                args::query(arguments, &["form", "compact"]).and_then(|q| {
                    let compact = match arguments.get("compact") {
                        None | Some(Value::Bool(false)) => false,
                        Some(Value::Bool(true)) if form == Form::Full => true,
                        _ => {
                            return Err(QueryError::new(
                                rsim_cli::ErrorCode::InvalidQuery,
                                "compact must be boolean and requires form full when true",
                            ));
                        }
                    };
                    let t = with_layers(&q.topology)?;
                    if compact {
                        let full = service::Request::Path(&q).execute(&t)?.full()?;
                        return answer(&json::compact(full)?, freshness.get(), response_limit);
                    }
                    match form {
                        Form::Full => commands::path(&q, &t)
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                        f => commands::path_brief(&q, &t, f)
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                    }
                })
            }),
            "set_query" => args::form(arguments).and_then(|form| {
                args::set_query(arguments, &["form", "compact"]).and_then(|q| {
                    let compact = match arguments.get("compact") {
                        None | Some(Value::Bool(false)) => false,
                        Some(Value::Bool(true)) if form == Form::Full => true,
                        _ => {
                            return Err(QueryError::new(
                                rsim_cli::ErrorCode::InvalidQuery,
                                "compact must be boolean and requires form full when true",
                            ));
                        }
                    };
                    let t = with_layers(&q.topology)?;
                    if compact {
                        let full = service::Request::Set(&q).execute(&t)?.full()?;
                        return answer(&json::compact(full)?, freshness.get(), response_limit);
                    }
                    match form {
                        Form::Full => commands::set(&q, &t)
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                        f => commands::set_brief(&q, &t, f)
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                    }
                })
            }),
            "explain_step" => args::source_lines(arguments).and_then(|lines| {
                if lines {
                    self.require_scope("rsim.twin.sources", "source_lines")?;
                }
                let with_lines = |mut o: rsim_contract::json::StepOut, t: &Loaded| {
                    if lines {
                        rsim_cli::sources::attach(&mut o, t);
                    }
                    answer(&o, freshness.get(), response_limit)
                };
                match args::mode(arguments) {
                    Ok(false) => args::step(arguments).and_then(|(q, at)| {
                        let t = with_layers(&q.topology)?;
                        commands::explain(&q, at, &t).and_then(|o| with_lines(o, &t))
                    }),
                    Ok(true) => args::set_step(arguments).and_then(|(q, at)| {
                        let t = with_layers(&q.topology)?;
                        commands::explain_set(&q, at, &t).and_then(|o| with_lines(o, &t))
                    }),
                    Err(e) => Err(e),
                }
            }),
            "list_tables" | "list_claims" | "list_suites" if !arguments.is_empty() => {
                Err(QueryError::new(
                    rsim_cli::ErrorCode::InvalidQuery,
                    format!("{name} takes no argument"),
                ))
            }
            "list_tables" => {
                let cat = tables::catalog();
                if self.allowed_tables.is_none() {
                    Ok(text(&cat))
                } else {
                    #[derive(Serialize)]
                    struct FilteredTablesOut<'a> {
                        rsim_json: u32,
                        kind: &'a str,
                        tables: Vec<&'static rsim_contract::table::TableDef>,
                    }
                    let filtered = FilteredTablesOut {
                        rsim_json: cat.rsim_json,
                        kind: &cat.kind,
                        tables: cat
                            .tables
                            .iter()
                            .filter(|t| self.allows_table(t.name))
                            .collect(),
                    };
                    Ok(text(&filtered))
                }
            }
            "search" => serde_json::from_value::<rsim_contract::args::SearchArgs>(Value::Object(
                arguments.clone(),
            ))
            .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            .and_then(|a| {
                let twin = with_layers(&a.topology)?;
                tables::search_permitted(&a.topology, &twin, &a.q, |name| self.allows_table(name))
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "list_claims" => Ok(text(&rsim_cli::claims::catalog())),
            "list_suites" => self
                .suites()
                .and_then(|s| s.list())
                .and_then(|o| answer(&o, freshness.get(), response_limit)),
            "run_suite" => serde_json::from_value::<rsim_contract::suite::SuiteArgs>(
                Value::Object(arguments.clone()),
            )
            .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            .and_then(|a| {
                let suite = self.suites()?.read(&a.suite)?;
                let twin = with_layers(&a.topology)?;
                rsim_cli::suites::run(&a.topology, &twin, &suite)
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "impact_report" => serde_json::from_value::<rsim_contract::impact::ImpactArgs>(
                Value::Object(arguments.clone()),
            )
            .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            .and_then(|a| {
                let suites = self.select_suites(a.suites.as_deref())?;
                let twin = with_layers(&a.topology)?;
                let base = self.base_of(&twin)?;
                rsim_cli::impact::report(&a.topology, &twin, &base, &suites, a.limit)
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "blast_radius" => args::set_query(arguments, &["limit"]).and_then(|q| {
                let limit = args::count(arguments, "limit")?;
                let twin = with_layers(&q.topology)?;
                let base = self.base_of(&twin)?;
                rsim_cli::blast::radius(&q, &twin, &base, limit)
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "sweep" => args::set_query(arguments, &args::SWEEP_FIELDS).and_then(|q| {
                let select = args::selector(arguments)?;
                let members = args::count(arguments, "members")?;
                let limit = args::count(arguments, "limit")?;
                let Some(data) = self.store.as_deref().filter(|_| q.topology == STORE) else {
                    return Err(QueryError::new(
                        rsim_cli::ErrorCode::InvalidQuery,
                        "a sweep needs the topology store".to_string(),
                    ));
                };
                let (twin, layers) = self.sweep_layers(down)?;
                observe(&twin);
                let base = if layers.layers.is_empty() {
                    twin.clone()
                } else {
                    self.base_of(&twin)?
                };
                let (default, maximum) = if self.server_sweep_cap {
                    (
                        rsim_contract::blast::SERVER_MEMBER_LIMIT,
                        rsim_contract::blast::SERVER_MEMBER_LIMIT_MAX,
                    )
                } else {
                    (
                        rsim_contract::blast::MEMBER_LIMIT,
                        rsim_contract::blast::MEMBER_LIMIT_MAX,
                    )
                };
                rsim_cli::blast::sweep_with_cap(
                    &q,
                    &twin,
                    &base,
                    data,
                    &layers,
                    &select,
                    members,
                    limit,
                    default,
                    maximum,
                    args::sweep_options(arguments)?,
                )
                .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "get_topology" => serde_json::from_value::<rsim_contract::args::TopologyViewArgs>(
                Value::Object(arguments.clone()),
            )
            .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
            .and_then(|a| {
                let t = a.topology.clone();
                let twin = self.twin(&t).inspect(observe)?;
                rsim_cli::topology::topology(&t, &twin, &a)
                    .and_then(|o| answer(&o, freshness.get(), response_limit))
            }),
            "run_claim" => serde_json::from_value::<ClaimArgs>(Value::Object(arguments.clone()))
                .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
                .and_then(|a| {
                    let t = a.topology.clone();
                    let twin = with_layers(&t)?;
                    rsim_cli::claims::run(&t, &twin, &a)
                        .and_then(|o| answer(&o, freshness.get(), response_limit))
                }),
            "table_query" => {
                serde_json::from_value::<TableQueryArgs>(Value::Object(arguments.clone()))
                    .map_err(|e| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, e.to_string()))
                    .and_then(|a| {
                        let t = a.topology.clone();
                        let twin = with_layers(&t)?;
                        let s = &a.selection;
                        let name = a.table.as_str();
                        if !self.allows_table(name) {
                            return Err(QueryError::new(
                                rsim_cli::ErrorCode::Forbidden,
                                format!("access to table {name} is not permitted"),
                            ));
                        }
                        match a.verb.unwrap_or_default() {
                            TableVerb::Show => tables::show(&t, &twin, name, s)
                                .and_then(|o| answer(&o, freshness.get(), response_limit)),
                            TableVerb::Top => tables::top(
                                &t,
                                &twin,
                                name,
                                a.column.as_deref().unwrap_or_default(),
                                a.count.unwrap_or(5),
                                a.ascending.unwrap_or(false),
                                s,
                            )
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                            TableVerb::Lpm => tables::lpm(
                                &t,
                                &twin,
                                name,
                                a.column.as_deref().unwrap_or("prefix"),
                                a.address.as_deref().unwrap_or_default(),
                                s,
                            )
                            .and_then(|o| answer(&o, freshness.get(), response_limit)),
                            TableVerb::Unique => {
                                let mut sel = s.clone();
                                let columns = sel.columns.take().unwrap_or_default();
                                tables::unique(&t, &twin, name, &columns, &sel)
                                    .and_then(|o| answer(&o, freshness.get(), response_limit))
                            }
                            TableVerb::Summarize => tables::summarize(&t, &twin, name, s)
                                .and_then(|o| answer(&o, freshness.get(), response_limit)),
                        }
                    })
            }
            _ => return None,
        };
        Some(match r {
            Ok(json) => Output {
                json,
                is_error: false,
                freshness: freshness.into_inner(),
            },
            Err(e) => error(e),
        })
    }
}

/// The output of an error.
fn error(e: QueryError) -> Output {
    Output {
        json: text(&ErrorOut::new(e)),
        is_error: true,
        freshness: None,
    }
}

/// The layers of a call: the link-down layers of an unnamed scenario, or a
/// named scenario.
#[derive(Default)]
struct Layers {
    down: Vec<String>,
    scenario: Option<String>,
}

/// Takes the arguments `down` and `scenario` out of the arguments.
fn take_layers(arguments: &mut Map<String, Value>) -> Result<Layers, QueryError> {
    let scenario = match arguments.remove("scenario") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => {
            return Err(QueryError::new(
                rsim_cli::ErrorCode::InvalidQuery,
                "scenario is not a scenario name".to_string(),
            ));
        }
    };
    Ok(Layers {
        down: take_down(arguments)?,
        scenario,
    })
}

/// Takes the argument `down` out of the arguments: a list of
/// `<device>:<interface>`, or none.
fn take_down(arguments: &mut Map<String, Value>) -> Result<Vec<String>, QueryError> {
    let invalid = || {
        QueryError::new(
            rsim_cli::ErrorCode::InvalidQuery,
            "down is not a list of <device>:<interface>".to_string(),
        )
    };
    match arguments.remove("down") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|v| match v {
                Value::String(s) => Ok(s),
                _ => Err(invalid()),
            })
            .collect(),
        Some(_) => Err(invalid()),
    }
}

/// Include warnings in the result itself for clients that omit MCP metadata.
fn answer<T: Serialize>(
    value: &T,
    status: Option<&Freshness>,
    limit: usize,
) -> Result<String, QueryError> {
    #[derive(Serialize)]
    struct WithStatus<'a, T> {
        #[serde(flatten)]
        value: &'a T,
        freshness: &'a Freshness,
    }
    if let Some(freshness) = status
        && (freshness.failed_devices > 0
            || freshness.loading.is_some()
            || freshness.reload_error.is_some()
            || freshness.newest.as_ref() != Some(&freshness.served))
    {
        return encode(&WithStatus { value, freshness }, limit);
    }
    encode(value, limit)
}

fn encode<T: Serialize>(value: &T, limit: usize) -> Result<String, QueryError> {
    let mut buffer = rsim_cli::service::Buffer::new(limit);
    if serde_json::to_writer(&mut buffer, value).is_err() {
        return Err(if buffer.exceeded {
            QueryError::new(
                rsim_cli::ErrorCode::ResourceLimit,
                "tool result exceeds response capacity, narrow the request",
            )
        } else {
            QueryError::new(
                rsim_cli::ErrorCode::Internal,
                "could not encode the tool result",
            )
        });
    }
    Ok(String::from_utf8(buffer.into_bytes()).expect("JSON is UTF-8"))
}

fn text<T: Serialize>(v: &T) -> String {
    json::to_text(v, false)
}

/// The tool definitions, from the registry of operations. `names` are the
/// topology names. With `scenarios`, the list has the tools of the named
/// scenarios. With `suites`, it has the tools of the suites.
pub fn definitions(names: &[&str], scenarios: bool, suites: bool) -> Value {
    Value::Array(
        registry::OPERATIONS
            .iter()
            .filter(|op| scenarios || !registry::is_scenario(op))
            .filter(|op| suites || !registry::is_suite(op))
            .filter_map(|op| {
                Some(json!({
                    "name": op.tool?,
                    "description": op.description,
                    "inputSchema": registry::tool_input(op, names, scenarios),
                    "outputSchema": registry::tool_output(op),
                    "annotations": {"readOnlyHint": op.effect == registry::Effect::Read}
                }))
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::{Cache, Load, Recent, Reload};
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::sync::mpsc::channel;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[test]
    fn a_scenario_and_a_request_keep_their_sources_while_a_new_run_builds() {
        use rsim_cli::{commands, config, sources, tables};
        use rsim_test_support::fixture_store;

        let (_root, dir) = fixture_store::temporary();
        let folder = dir.display().to_string();
        let gate = Arc::new(Mutex::new(()));
        let wait = Arc::clone(&gate);
        let path = folder.clone();
        let (entered, started) = channel();
        let first = fixture_store::TIME;
        let load: Load<commands::Loaded> = Arc::new(move |time| {
            if time != first {
                entered.send(()).unwrap();
                drop(wait.lock().unwrap_or_else(|e| e.into_inner()));
            }
            super::load_at_time(&path, time)
        });
        let r = Arc::new(Reload::new(load, super::time_of));
        let current = r.newest(|_| Ok(Some(first))).unwrap();
        let scenario = commands::load_on(&current, &folder, &[], None).unwrap();
        let hash = current.source.as_ref().unwrap().snapshot.devices["r1"]
            .section("config")
            .unwrap()
            .blob
            .unwrap();
        let file = format!("r1/config@{}", &hash.to_string()[..12]);
        let store = rsim_store::Store::open(dir.join("store"), fixture_store::keys(&dir)).unwrap();
        let second = first + 1000;
        let mut cycle = store.begin(second).unwrap();
        cycle.remove("r1");
        cycle.prepare().unwrap().unwrap().publish().unwrap();
        let hold = gate.lock().unwrap();
        let request = r.newest(|_| Ok(Some(second))).unwrap();
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let third = second + 1000;
        let mut cycle = store.begin(third).unwrap();
        cycle.write_unchanged();
        cycle.prepare().unwrap().unwrap().publish().unwrap();
        store.prune(u64::MAX).unwrap();
        assert_eq!(store.cycle_at(second / 1000).unwrap(), None);
        assert!(Arc::ptr_eq(&request, &current));
        let evidence = |t: &commands::Loaded| {
            assert!(!sources::text(t, &file, 1, 200).unwrap().lines.is_empty());
            assert_eq!(
                tables::frame(t, tables::def("routes").unwrap())
                    .unwrap()
                    .len(),
                4
            );
            config::text("store", t, "r1", "config", 1, 200).unwrap();
        };
        evidence(&request);
        drop(hold);
        r.wait();
        assert_eq!(
            r.status().current.as_deref().and_then(super::time_of),
            Some(third)
        );
        drop(current);
        drop(r);
        store.prune(u64::MAX).unwrap();
        evidence(&request);
        drop(request);
        store.prune(u64::MAX).unwrap();
        evidence(&scenario);
        drop(scenario);
        store.prune(u64::MAX).unwrap();
        assert!(store.read_blob(&hash).is_err());
    }

    #[test]
    fn a_cached_key_does_not_wait_for_the_build_of_another_key() {
        let cache: Arc<Cache<u32>> = Arc::default();
        assert_eq!(*cache.get_or_load("a", || Ok::<_, ()>(1)).unwrap(), 1);
        let (started_tx, started_rx) = channel();
        let (go_tx, go_rx) = channel::<()>();
        let slow = {
            let cache = Arc::clone(&cache);
            std::thread::spawn(move || {
                cache
                    .get_or_load("b", || {
                        started_tx.send(()).unwrap();
                        go_rx.recv().unwrap();
                        Ok::<_, ()>(2)
                    })
                    .map(|v| *v)
            })
        };
        started_rx.recv().unwrap();
        let (done_tx, done_rx) = channel();
        let fast = {
            let cache = Arc::clone(&cache);
            std::thread::spawn(move || {
                let v = cache.get_or_load("a", || Ok::<_, ()>(9)).map(|v| *v);
                done_tx.send(v).unwrap();
            })
        };
        let got = done_rx.recv_timeout(Duration::from_secs(10));
        go_tx.send(()).unwrap();
        assert_eq!(got, Ok(Ok(1)), "the cached key waited for the build");
        fast.join().unwrap();
        assert_eq!(slow.join().unwrap(), Ok(2));
    }

    /// A source for the tests: a head that a test sets, the versions that
    /// do not build, a gate that holds each build, and a count of the
    /// builds. The version 99 panics.
    #[derive(Default)]
    struct Source {
        head: AtomicU64,
        builds: AtomicUsize,
        bad: Mutex<Vec<u64>>,
        gate: Mutex<()>,
    }

    impl Source {
        fn set(&self, head: u64) {
            self.head.store(head, SeqCst);
        }
        fn builds(&self) -> usize {
            self.builds.load(SeqCst)
        }
        fn bad(&self, v: &[u64]) {
            *self.bad.lock().unwrap() = v.to_vec();
        }
    }

    fn reload(s: &Arc<Source>) -> Arc<Reload<u64>> {
        let src = Arc::clone(s);
        let load: Load<u64> = Arc::new(move |v| {
            src.builds.fetch_add(1, SeqCst);
            let _gate = src.gate.lock().unwrap_or_else(|p| p.into_inner());
            assert_ne!(v, 99, "the version 99 panics");
            if src.bad.lock().unwrap().contains(&v) {
                Err(format!("{v} does not build"))
            } else {
                Ok(v)
            }
        });
        Arc::new(Reload::new(load, |v| Some(*v)))
    }

    fn newest(r: &Arc<Reload<u64>>, s: &Source) -> Result<u64, String> {
        r.newest(|_| Ok(Some(s.head.load(SeqCst)))).map(|v| *v)
    }

    fn held(r: &Reload<u64>) -> (Option<u64>, Option<u64>) {
        let st = r.status();
        (st.current.map(|v| *v), st.previous.map(|v| *v))
    }

    #[test]
    fn only_a_newer_observation_can_set_or_clear_a_head_error() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        r.newest(|_| Ok(Some(1))).unwrap();
        r.newest(|_| {
            r.newest(|_| Err("unavailable".into())).unwrap();
            Ok(Some(2))
        })
        .unwrap();
        assert_eq!(r.status().head_error.as_deref(), Some("unavailable"));
        assert_eq!(r.status().building, None);
        r.newest(|_| {
            r.newest(|_| Ok(Some(1))).unwrap();
            Err("stale".into())
        })
        .unwrap();
        assert_eq!(r.status().head_error, None);
        assert_eq!(r.status().newest, Some(1));
    }

    #[test]
    fn a_late_head_read_cannot_replace_the_newer_snapshot_or_revive_its_scenarios() {
        let s = Arc::new(Source::default());
        let reload = reload(&s);
        s.set(1);
        let old = reload.newest(|_| Ok(Some(1))).unwrap();
        let cache = Recent::new(2);
        let pending = std::sync::Barrier::new(2);
        let published = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let late = scope.spawn(|| {
                reload.newest(|current| {
                    let read = current.copied();
                    pending.wait();
                    published.wait();
                    Ok(read)
                })
            });
            pending.wait();
            s.set(2);
            let during = newest(&reload, &s);
            reload.wait();
            published.wait();
            assert_eq!(during, Ok(1));
            assert_eq!(*late.join().unwrap().unwrap(), 2);
            assert_eq!(reload.status().newest, Some(2));
            assert_eq!(held(&reload), (Some(2), Some(1)));
        });
        // A retired scenario may finish for its original reader, but
        // cannot replace a scenario admitted for a later snapshot.
        let (ready, started) = channel();
        let (release, wait) = channel();
        std::thread::scope(|scope| {
            let scenarios = &cache;
            let load = scope.spawn(move || {
                scenarios.get_or_load("1/edit", || {
                    ready.send(()).unwrap();
                    wait.recv().unwrap();
                    Ok::<_, ()>(1)
                })
            });
            started.recv().unwrap();
            cache.forget(|key| key.starts_with("1/"));
            let current = cache.get_or_load("2/edit", || Ok::<_, ()>(2)).unwrap();
            release.send(()).unwrap();
            let retired = load.join().unwrap().unwrap();
            assert_eq!((*retired, *current), (1, 2));
            assert_eq!(cache.keys(), ["2/edit"]);
        });
        s.set(3);
        assert_eq!(newest(&reload, &s), Ok(2));
        reload.wait();
        assert_eq!(held(&reload), (Some(3), Some(2)));
        let released = Arc::downgrade(&old);
        assert_eq!(*old, 1);
        drop(old);
        assert!(released.upgrade().is_none());
    }

    #[test]
    fn waiting_releases_the_workers_reference_on_success_and_failure() {
        let s = Arc::new(Source::default());
        s.bad(&[3]);
        let r = reload(&s);
        s.set(1);
        assert_eq!(newest(&r, &s), Ok(1));
        for (version, previous) in [(2, Some(1)), (3, None)] {
            s.set(version);
            assert_eq!(newest(&r, &s), Ok(version - 1));
            r.wait();
            assert_eq!(Arc::strong_count(&r), 1);
            assert_eq!(held(&r), (Some(2), previous));
        }
        let current = Arc::downgrade(&r.find(|v| v == 2).unwrap());
        drop(r);
        assert!(current.upgrade().is_none());
    }

    #[test]
    fn a_newer_version_builds_on_a_thread_while_the_current_value_answers() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        s.set(1);
        assert_eq!(newest(&r, &s), Ok(1));
        assert_eq!(newest(&r, &s), Ok(1));
        assert_eq!(s.builds(), 1);
        s.set(2);
        let gate = s.gate.lock().unwrap();
        assert_eq!(
            newest(&r, &s),
            Ok(1),
            "the call does not wait for the build"
        );
        assert_eq!(r.status().building, Some(2));
        assert_eq!(newest(&r, &s), Ok(1));
        drop(gate);
        r.wait();
        assert_eq!(s.builds(), 2, "one build of 2");
        assert_eq!(newest(&r, &s), Ok(2));
        assert_eq!(held(&r), (Some(2), Some(1)));
        assert_eq!(r.find(|v| v == 1).map(|v| *v), Some(1));
        assert_eq!(r.find(|v| v == 2).map(|v| *v), Some(2));
        assert_eq!(r.find(|v| v == 3), None);
    }

    #[test]
    fn previous_snapshot_destructor_can_read_publication_state() {
        struct Snapshot {
            version: u64,
            owner: std::sync::Weak<Reload<Snapshot>>,
            released: std::sync::mpsc::Sender<(u64, bool)>,
        }
        impl Drop for Snapshot {
            fn drop(&mut self) {
                if let Some(owner) = self.owner.upgrade() {
                    let unlocked = owner.held.try_lock().is_ok();
                    self.released.send((self.version, unlocked)).unwrap();
                }
            }
        }
        let (released, check) = channel();
        let r = Arc::new_cyclic(|weak: &std::sync::Weak<Reload<Snapshot>>| {
            let owner = weak.clone();
            let load: Load<Snapshot> = Arc::new(move |version| {
                Ok(Snapshot {
                    version,
                    owner: owner.clone(),
                    released: released.clone(),
                })
            });
            Reload::new(load, |s| Some(s.version))
        });
        for version in 1..=3 {
            r.newest(|_| Ok(Some(version))).unwrap();
            r.wait();
        }
        assert_eq!(check.try_recv(), Ok((1, true)));
        let held = r.status();
        assert_eq!(held.current.unwrap().version, 3);
        assert_eq!(held.previous.unwrap().version, 2);
    }

    #[test]
    fn a_build_releases_the_previous_value_so_at_most_2_values_are_held() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        s.set(1);
        assert_eq!(newest(&r, &s), Ok(1));
        s.set(2);
        assert_eq!(newest(&r, &s), Ok(1));
        r.wait();
        let one = Arc::downgrade(&r.find(|v| v == 1).unwrap());
        s.set(3);
        let gate = s.gate.lock().unwrap();
        assert_eq!(newest(&r, &s), Ok(2));
        assert_eq!(held(&r), (Some(2), None));
        assert!(one.upgrade().is_none(), "the previous value is freed");
        drop(gate);
        r.wait();
        assert_eq!(held(&r), (Some(3), Some(2)));
        assert_eq!(r.find(|v| v == 1), None);
    }

    #[test]
    fn a_version_that_does_not_build_keeps_the_current_value_and_is_not_built_again() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        s.set(1);
        assert_eq!(newest(&r, &s), Ok(1));
        s.set(2);
        s.bad(&[2]);
        assert_eq!(newest(&r, &s), Ok(1));
        r.wait();
        for _ in 0..3 {
            assert_eq!(newest(&r, &s), Ok(1));
        }
        assert_eq!(s.builds(), 2);
        assert_eq!(r.status().failed, Some((2, "2 does not build".to_string())));
        s.set(3);
        assert_eq!(newest(&r, &s), Ok(1));
        r.wait();
        assert_eq!(newest(&r, &s), Ok(3));
        assert_eq!(r.status().failed, None);
    }

    #[test]
    fn a_failed_first_build_is_not_built_again_until_the_head_changes() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        s.set(1);
        s.bad(&[1]);
        assert_eq!(newest(&r, &s), Err("1 does not build".to_string()));
        assert_eq!(newest(&r, &s), Err("1 does not build".to_string()));
        assert_eq!(s.builds(), 1);
        s.set(2);
        assert_eq!(newest(&r, &s), Ok(2));
    }

    #[test]
    fn the_calls_during_the_first_build_wait_for_it() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        s.set(1);
        let gate = s.gate.lock().unwrap();
        let calls: Vec<_> = (0..3)
            .map(|_| {
                let (r, s) = (Arc::clone(&r), Arc::clone(&s));
                std::thread::spawn(move || newest(&r, &s))
            })
            .collect();
        while s.builds() == 0 {
            std::thread::yield_now();
        }
        drop(gate);
        for c in calls {
            assert_eq!(c.join().unwrap(), Ok(1));
        }
        assert_eq!(s.builds(), 1);
    }

    #[test]
    fn a_build_that_panics_is_a_failed_build() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        s.set(1);
        assert_eq!(newest(&r, &s), Ok(1));
        s.set(99);
        assert_eq!(newest(&r, &s), Ok(1));
        r.wait();
        assert_eq!(newest(&r, &s), Ok(1));
        assert_eq!(r.status().failed.map(|f| f.0), Some(99));
    }

    #[test]
    fn a_head_that_cannot_be_read_keeps_the_value_and_is_recorded() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        s.set(1);
        assert_eq!(newest(&r, &s), Ok(1));
        assert_eq!(r.newest(|_| Err("no HEAD".to_string())).map(|v| *v), Ok(1));
        assert_eq!(r.status().head_error, Some("no HEAD".to_string()));
        assert_eq!(newest(&r, &s), Ok(1));
        assert_eq!(r.status().head_error, None);
    }

    #[test]
    fn a_store_with_no_snapshot_gives_an_error_and_no_build() {
        let s = Arc::new(Source::default());
        let r = reload(&s);
        assert_eq!(
            r.newest(|_| Ok(None)).map(|v| *v),
            Err("the store has no snapshot".to_string())
        );
        assert_eq!(s.builds(), 0);
    }

    #[test]
    fn retired_scenarios_release_after_unlocking_the_directory_and_last_reader() {
        struct Probe {
            cache: std::sync::Weak<Recent<Probe>>,
            released: std::sync::mpsc::Sender<bool>,
        }
        impl Drop for Probe {
            fn drop(&mut self) {
                if let Some(cache) = self.cache.upgrade() {
                    let unlocked = cache.slots.try_lock().is_ok();
                    self.released.send(unlocked).unwrap();
                }
            }
        }
        for forget in [false, true] {
            for held in [false, true] {
                let (released, check) = channel();
                let cache = Arc::new(Recent::new(1));
                let load = || {
                    Ok::<_, ()>(Probe {
                        cache: Arc::downgrade(&cache),
                        released: released.clone(),
                    })
                };
                let old = cache.get_or_load("old", load).unwrap();
                let reader = held.then(|| Arc::clone(&old));
                drop(old);
                if forget {
                    cache.forget(|key| key == "old");
                } else {
                    cache.get_or_load("new", load).unwrap();
                }
                if held {
                    assert!(check.try_recv().is_err());
                }
                drop(reader);
                assert!(check.try_recv().unwrap(), "forget={forget}, held={held}");
            }
        }
    }

    #[test]
    fn trimming_completed_entries_keeps_an_in_flight_build() {
        let c = Recent::new(1);
        let (start, started) = channel();
        let (release, wait) = channel();
        std::thread::scope(|scope| {
            let cache = &c;
            let build = scope.spawn(move || {
                cache.get_or_load("busy", || {
                    start.send(()).unwrap();
                    wait.recv().unwrap();
                    Ok::<_, ()>(1)
                })
            });
            started.recv().unwrap();
            c.get_or_load("other", || Ok::<_, ()>(2)).unwrap();
            let keys = c.keys();
            release.send(()).unwrap();
            build.join().unwrap().unwrap();
            assert!(keys.contains(&"busy".to_string()), "{keys:?}");
            assert_eq!(c.keys().len(), 1);
        });
    }

    #[test]
    fn panicking_scenario_builds_leave_no_failed_entries() {
        let cache = Recent::new(1);
        let held = cache.get_or_load("held", || Ok::<_, ()>(1)).unwrap();
        for key in ["a", "b", "c"] {
            let failed = std::panic::catch_unwind(|| {
                cache.get_or_load(key, || -> Result<i32, ()> { panic!("build interrupted") })
            });
            assert!(failed.is_err());
            assert_eq!(cache.keys(), ["held"]);
        }
        let retry = cache.get_or_load("a", || Ok::<_, ()>(2)).unwrap();
        assert_eq!((*held, *retry), (1, 2));
        assert_eq!(cache.keys(), ["a"]);
    }

    #[test]
    fn the_recent_cache_holds_the_last_keys_and_no_failed_build() {
        let c: Recent<u32> = Recent::new(2);
        let ok = |v: u32| move || Ok::<_, &str>(v);
        assert_eq!(c.get_or_load("a", ok(1)).map(|v| *v), Ok(1));
        assert_eq!(c.get_or_load("b", ok(2)).map(|v| *v), Ok(2));
        assert_eq!(c.get_or_load("a", ok(9)).map(|v| *v), Ok(1));
        assert_eq!(c.get_or_load("c", ok(3)).map(|v| *v), Ok(3));
        assert_eq!(c.keys(), ["a", "c"]);
        assert_eq!(c.get_or_load("b", ok(4)).map(|v| *v), Ok(4));
        assert_eq!(c.keys(), ["c", "b"]);
        assert_eq!(c.get_or_load("d", || Err::<u32, _>("no")), Err("no"));
        assert_eq!(c.keys(), ["c", "b"]);
        assert_eq!(c.get_or_load("c", ok(8)).map(|v| *v), Ok(3));
    }

    #[test]
    fn a_name_that_is_not_a_topology_takes_no_slot() {
        let tools = super::Tools::default();
        assert!(tools.twin("nothing").is_err());
        let slots = tools.twins.slots.lock().unwrap();
        assert!(slots.is_empty(), "{:?}", slots.keys().collect::<Vec<_>>());
    }

    #[test]
    fn the_calls_for_one_key_build_it_once_and_a_failed_build_is_not_kept() {
        let cache: Arc<Cache<u32>> = Arc::default();
        assert_eq!(cache.get_or_load("a", || Err::<u32, _>("no")), Err("no"));
        let builds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let threads: Vec<_> = (0..4)
            .map(|i| {
                let cache = Arc::clone(&cache);
                let builds = Arc::clone(&builds);
                std::thread::spawn(move || {
                    *cache
                        .get_or_load("a", || {
                            builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            std::thread::yield_now();
                            Ok::<_, ()>(i)
                        })
                        .unwrap()
                })
            })
            .collect();
        let values: Vec<u32> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(values.windows(2).all(|w| w[0] == w[1]), "{values:?}");
    }

    #[test]
    fn search_chooses_exact_or_substring_matching_within_the_allowlist() {
        for allowed in [vec!["functions".to_owned()], vec![]] {
            let client = super::Tools::default().with_access(super::ToolAccess {
                author: "reader".into(),
                scopes: Some(vec!["rsim.twin.tables".into()]),
                allowed_tables: Some(allowed.clone()),
            });
            let args = serde_json::json!({"topology":"leaf-spine","q":"eth9"});
            let response = client.call("search", args.as_object().unwrap()).unwrap();
            assert!(!response.is_error, "{}", response.json);
            let result: serde_json::Value = serde_json::from_str(&response.json).unwrap();
            let names: Vec<_> = result["groups"]
                .as_array()
                .unwrap()
                .iter()
                .map(|g| g["table"].as_str().unwrap())
                .collect();
            assert_eq!(names, allowed);
        }
    }

    #[test]
    fn scoped_tools_enforce_domain_scopes_and_table_allowlists() {
        let base = super::Tools::default();
        let scoped = base.with_access(super::ToolAccess {
            author: "analyst".into(),
            scopes: Some(vec!["rsim.twin.tables".into()]),
            allowed_tables: Some(vec!["fib".into()]),
        });
        let empty = serde_json::Map::new();
        // Path query is forbidden without rsim.twin.query.
        let denied = scoped.call("list_devices", &empty).unwrap();
        assert!(denied.is_error);
        assert!(denied.json.contains("forbidden"), "{}", denied.json);

        // list_tables returns only fib.
        let list = scoped.call("list_tables", &empty).unwrap();
        assert!(!list.is_error);
        let parsed: serde_json::Value = serde_json::from_str(&list.json).unwrap();
        let names: Vec<&str> = parsed["tables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["fib"]);

        // table_query on disallowed table is forbidden.
        let mut args = serde_json::Map::new();
        args.insert("topology".into(), serde_json::json!("mini-enterprise"));
        args.insert("table".into(), serde_json::json!("devices"));
        let denied_tbl = scoped.call("table_query", &args).unwrap();
        assert!(denied_tbl.is_error);
        assert!(denied_tbl.json.contains("forbidden"), "{}", denied_tbl.json);

        // table_query on allowed table succeeds.
        args.insert("table".into(), serde_json::json!("fib"));
        let ok_tbl = scoped.call("table_query", &args).unwrap();
        assert!(!ok_tbl.is_error, "{}", ok_tbl.json);

        // What-if down argument requires rsim.whatif.read.
        args.insert("down".into(), serde_json::json!(["r1:eth0"]));
        let denied_down = scoped.call("table_query", &args).unwrap();
        assert!(denied_down.is_error);
        assert!(
            denied_down.json.contains("rsim.whatif.read"),
            "{}",
            denied_down.json
        );
    }

    #[test]
    fn no_tool_gives_the_config_of_a_device() {
        let serde_json::Value::Array(tools) = super::definitions(&[], true, true) else {
            panic!("the definitions are not a list");
        };
        assert!(!tools.is_empty());
        for t in &tools {
            let name = t["name"].as_str().unwrap();
            assert!(!name.contains("config"), "{name}");
        }
        for id in ["listConfigSections", "getConfigText"] {
            let op = rsim_contract::registry::OPERATIONS
                .iter()
                .find(|o| o.id == id)
                .unwrap();
            assert_eq!(op.tool, None, "{id}");
        }
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    #[test]
    fn externally_pinned_models_stay_charged_until_the_last_reader_releases_them() {
        let mut cache = Recent::new(1);
        cache.byte_limit = 10;
        let load = |k: &str, n: usize| cache.bounded(k, || Ok(n), |v| *v);
        let first = load("a", 6).unwrap();
        let second = load("b", 4).unwrap();
        assert_eq!(cache.stats().live_bytes, 10);
        assert_eq!(cache.stats().retired_pins, 1);
        assert_eq!(
            load("c", 8).unwrap_err().code,
            rsim_cli::ErrorCode::ResourceLimit
        );
        assert_eq!((*first, *second), (6, 4));
        drop((first, second));
        assert_eq!(cache.stats().live_bytes, 0);
        assert_eq!(*load("c", 8).unwrap(), 8);
        assert_eq!(cache.stats().active, 0);
        assert!(load("d", 11).is_err());
        assert_eq!(cache.keys(), ["c"]);
    }

    #[test]
    fn different_builds_and_waiters_are_bounded_and_failures_release_capacity() {
        let cache = Recent::new(4);
        let gate = std::sync::Barrier::new(BUILD_LIMIT + 1);
        let end = std::sync::Barrier::new(BUILD_LIMIT + 1);
        std::thread::scope(|scope| {
            for n in 0..REQUEST_LIMIT {
                let (cache, gate, end) = (&cache, &gate, &end);
                scope.spawn(move || {
                    cache.bounded(
                        &n.to_string(),
                        || {
                            if n < BUILD_LIMIT {
                                gate.wait();
                                end.wait();
                            }
                            Ok(n)
                        },
                        |_| 1,
                    )
                });
                if n + 1 == BUILD_LIMIT {
                    gate.wait();
                }
            }
            let start = std::time::Instant::now();
            while cache.stats().waiting != REQUEST_LIMIT - BUILD_LIMIT
                && start.elapsed() < std::time::Duration::from_secs(2)
            {
                std::thread::yield_now();
            }
            let stats = cache.stats();
            let refused = cache.bounded("extra", || Ok(100), |_| 1);
            end.wait();
            assert_eq!(stats.active, BUILD_LIMIT);
            assert_eq!(stats.waiting, REQUEST_LIMIT - BUILD_LIMIT);
            assert_eq!(
                refused.unwrap_err().code,
                rsim_cli::ErrorCode::ResourceLimit
            );
        });
        assert_eq!(cache.stats().active, 0);
        assert_eq!(cache.stats().waiting, 0);
        assert_eq!(cache.stats().completed, 4);
        assert_eq!(cache.stats().builds, REQUEST_LIMIT as u64);
    }
}
