//! Snapshot acquisition, immutable scenario resolutions and retention shared
//! by both server transports. Protocol and per-user access stay with the caller.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};

use crate::scenarios::{Bases, Resolved, Written};
use crate::{QueryError, commands, model::Loaded};
use rsim_contract::error::{ModelCapacity, ModelPhase};
use rsim_contract::twin::{Freshness, ReloadError, TwinJson, snapshot_name};

#[cfg(feature = "test-fixtures")]
thread_local! {
    static LEASE_WAIT:std::cell::Cell<std::time::Duration>=const {std::cell::Cell::new(std::time::Duration::ZERO)};
}

/// Time spent waiting for a model build lease on this worker since the
/// previous sample. Keep measurement out of production and the engine.
#[cfg(feature = "test-fixtures")]
pub fn take_lease_wait() -> std::time::Duration {
    LEASE_WAIT.take()
}

/// The topology name of the store of the server.
pub const STORE: &str = "store";

/// A cache of values by key. The build of a value holds only the slot of
/// its key: a call for another key does not wait, and the calls for one key
/// build its value once. A failed build is not kept.
pub struct Cache<T> {
    slots: Mutex<BTreeMap<String, Slot<T>>>,
}

type Slot<T> = Arc<Shared<T>>;
struct Shared<T> {
    demand: crate::demand::Demand,
    value: Mutex<Option<Arc<T>>>,
    #[cfg(test)]
    waiting: std::sync::atomic::AtomicUsize,
}
impl<T> Default for Shared<T> {
    fn default() -> Self {
        Self {
            demand: Default::default(),
            value: Mutex::new(None),
            #[cfg(test)]
            waiting: Default::default(),
        }
    }
}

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
        let reader = slot.demand.join();
        let mut value = reader.lock(&slot.value, || {
            #[cfg(test)]
            slot.waiting
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        if let Some(v) = &*value {
            return Ok(Arc::clone(v));
        }
        let v = Arc::new(reader.producer().scope(load)?);
        *value = Some(Arc::clone(&v));
        Ok(v)
    }
}

/// The number of scenario twins that the tools hold.
pub const SCENARIOS: usize = 4;

const BUILD_LIMIT: usize = 4;
const REQUEST_LIMIT: usize = 16;
/// Default service budget in bytes for change preparation and scenarios.
pub const CACHE_BYTES: usize = 512 * 1024 * 1024;

struct Parent {
    pin: Weak<rsim_ingest::estate::Base>,
    slot: Weak<crate::model::PreparationSlot>,
    bytes: usize,
}

impl Parent {
    fn take_idle(&self) -> Option<Arc<rsim_ingest::estate::Base>> {
        let slot = self.slot.upgrade()?;
        // Never wait on an initializer while holding the ledger. A worker
        // keeps its own Arc until it has finished reading this parent.
        let mut held = match slot.try_lock() {
            Ok(held) => held,
            Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        held.take_if(|value| {
            Arc::strong_count(value) == 1 && self.pin.ptr_eq(&Arc::downgrade(value))
        })
    }
}

/// Admission is separate from slot ownership. Completed values remain
/// charged through the last external Arc, including after invalidation.
struct Accounting<T> {
    active: usize,
    waiting: usize,
    calls: usize,
    builds: u64,
    coalesced: u64,
    pins: Vec<(Weak<T>, usize)>,
    children: Vec<(Weak<()>, usize)>,
    parents: Vec<Parent>,
    reserved: usize,
}

impl<T> Accounting<T> {
    fn live_bytes(&mut self) -> usize {
        self.pins.retain(|(pin, _)| pin.strong_count() > 0);
        self.children.retain(|(pin, _)| pin.strong_count() > 0);
        self.parents.retain(|parent| parent.pin.strong_count() > 0);
        self.pins
            .iter()
            .map(|(_, n)| *n)
            .chain(self.children.iter().map(|(_, n)| *n))
            .chain(self.parents.iter().map(|p| p.bytes))
            .sum()
    }
}

/// A worker owns the reservation until it either hands a charge to
/// a retained value or exits, including unwinding and error paths.
struct Reservation<'a, T> {
    cache: &'a Recent<T>,
    bytes: usize,
}

impl<T> Reservation<'_, T> {
    fn transfer(&mut self, bytes: usize, record: impl FnOnce(&mut Accounting<T>)) {
        let mut state = self.cache.account();
        assert!(bytes <= self.bytes);
        record(&mut state);
        self.bytes -= bytes;
        state.reserved -= bytes;
    }
}

impl<T> Drop for Reservation<'_, T> {
    fn drop(&mut self) {
        if self.bytes != 0 {
            self.cache.account().reserved -= self.bytes;
        }
    }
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
    pub reserved_bytes: usize,
    pub budget_bytes: usize,
    pub parent_bytes: usize,
    pub retired_pins: usize,
}

fn busy() -> QueryError {
    QueryError::new(
        crate::ErrorCode::ResourceLimit,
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
                children: Vec::new(),
                parents: Vec::new(),
                reserved: 0,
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
        let live_bytes = state.live_bytes();
        CacheStats {
            active: state.active,
            waiting: state.waiting,
            completed,
            builds: state.builds,
            coalesced: state.coalesced,
            live_bytes,
            reserved_bytes: state.reserved,
            budget_bytes: self.byte_limit,
            parent_bytes: state.parents.iter().map(|p| p.bytes).sum(),
            retired_pins: (state.pins.len() + state.children.len()).saturating_sub(completed),
        }
    }

    fn build_lease(&self) -> Result<Lease<'_, T>, QueryError> {
        #[cfg(feature = "test-fixtures")]
        let start = std::time::Instant::now();
        let mut state = self.account();
        state.waiting += 1;
        let (mut state, _) = self
            .available
            .wait_timeout_while(state, std::time::Duration::from_secs(5), |s| {
                s.active >= BUILD_LIMIT
            })
            .unwrap_or_else(|e| e.into_inner());
        #[cfg(feature = "test-fixtures")]
        LEASE_WAIT.set(LEASE_WAIT.get() + start.elapsed());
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
        self.reserve(bytes, 0, ModelPhase::Retention)?
            .transfer(bytes, |state| {
                state.pins.push((Arc::downgrade(value), bytes))
            });
        Ok(())
    }

    fn refusal(
        &self,
        phase: ModelPhase,
        required: usize,
        held: usize,
        retryable: bool,
    ) -> QueryError {
        let budget = self.byte_limit;
        let action = if retryable {
            "retry after other workers or readers release capacity"
        } else {
            "reduce the model or provision a larger model budget"
        };
        let mut error = QueryError::new(
            crate::ErrorCode::ResourceLimit,
            format!(
                "scenario model {phase:?} requires {required} bytes, budget {budget} bytes, held {held} bytes, {action}"
            ),
        );
        error.capacity = Some(Box::new(ModelCapacity {
            phase,
            required_bytes: required,
            budget_bytes: budget,
            held_bytes: held,
            retryable,
        }));
        error
    }

    /// An impossible fit cannot improve while waiting for a worker.
    fn check_size(&self, phase: ModelPhase, required: usize) -> Result<(), QueryError> {
        if required != usize::MAX && required <= self.byte_limit {
            return Ok(());
        }
        let mut state = self.account();
        let held = state.live_bytes() + state.reserved;
        Err(self.refusal(phase, required, held, false))
    }

    /// The fixed charge is already held and cannot be evicted during this
    /// operation. Include it in the minimum fit, never charge it twice.
    fn reserve(
        &self,
        bytes: usize,
        fixed: usize,
        phase: ModelPhase,
    ) -> Result<Reservation<'_, T>, QueryError> {
        let required = bytes.saturating_add(fixed);
        let budget = self.byte_limit;
        self.check_size(phase, required)?;
        loop {
            let mut state = self.account();
            let held = state.live_bytes() + state.reserved;
            if held <= budget - bytes {
                state.reserved += bytes;
                return Ok(Reservation { cache: self, bytes });
            }
            drop(state);
            // Drop outside both locks. An evicted key may still have
            // readers. Recheck the weak pins before promising its bytes.
            let retired = {
                let mut slots = self.lock();
                slots
                    .iter()
                    .position(|e| e.ready)
                    .and_then(|i| slots.remove(i))
            };
            if retired.is_none() {
                let mut state = self.account();
                let held = state.live_bytes() + state.reserved;
                if held <= budget - bytes {
                    continue;
                }
                let parent = state
                    .parents
                    .iter()
                    .find_map(Parent::take_idle)
                    .ok_or_else(|| self.refusal(phase, required, held, true))?;
                drop(state);
                drop(parent);
            }
            drop(retired);
        }
    }

    fn request(&self) -> Result<Lease<'_, T>, QueryError> {
        let mut state = self.account();
        if state.calls >= REQUEST_LIMIT {
            return Err(busy());
        }
        state.calls += 1;
        Ok(Lease {
            cache: self,
            building: false,
        })
    }

    fn construct<V>(&self, load: impl FnOnce() -> Result<V, QueryError>) -> Result<V, QueryError> {
        let _request = self.request()?;
        let _builder = self.build_lease()?;
        load()
    }

    #[cfg(test)]
    fn bounded(
        &self,
        key: &str,
        load: impl FnOnce() -> Result<T, QueryError>,
        weight: impl FnOnce(&T) -> usize,
    ) -> Result<Arc<T>, QueryError> {
        let _request = self.request()?;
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
        let reader = slot.demand.join();
        let mut value = reader.lock(&slot.value, || self.account().coalesced += 1);
        if let Some(v) = &*value {
            return Ok(Arc::clone(v));
        }
        // An unwinding loader must release an unfinished slot just like an
        // ordinary error. Resume the panic after releasing both locks.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reader.producer().scope(load)
        })) {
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

/// A shared store and its model cache. A clone shares in-flight builds.
#[derive(Clone)]
pub struct Models {
    twins: Arc<Cache<Loaded>>,
    scenarios: Arc<Recent<Loaded>>,
    store: Option<String>,
    reload: Option<Arc<Reload<Loaded>>>,
    /// The cycle of `HEAD` of the last read and the time of its snapshot.
    head: Arc<Mutex<Option<(u64, u64)>>>,
}

impl Default for Models {
    fn default() -> Self {
        Models {
            twins: Arc::default(),
            scenarios: Arc::new(Recent::new(SCENARIOS)),
            store: None,
            reload: None,
            head: Arc::default(),
        }
    }
}

/// Preparation and a member build run in sequence. The 40-device model
/// weighed 13.6 MB, with peaks of 45 MB for preparation and 32.3 MB for a
/// change on the held parent. Round up in whole model weights.
struct Estimate {
    phase: ModelPhase,
    parent: usize,
    scratch: usize,
    comparison: usize,
}

impl Estimate {
    fn preparation(base: &Loaded) -> Self {
        let model = base.cache_bytes();
        Self {
            phase: ModelPhase::Preparation,
            parent: Loaded::preparation_weight(model),
            scratch: model,
            comparison: 0,
        }
    }

    fn change(base: &Loaded, comparison: usize) -> Self {
        let model = base.cache_bytes();
        Self {
            phase: ModelPhase::Change,
            parent: Loaded::preparation_weight(model),
            scratch: model.saturating_mul(3),
            comparison,
        }
    }

    /// A prepared parent needs no temporary preparation space.
    fn scratch(&self, prepared: bool) -> usize {
        if prepared && self.phase == ModelPhase::Preparation {
            0
        } else {
            self.scratch
        }
    }

    fn minimum(&self, prepared: bool) -> usize {
        self.parent
            .saturating_add(self.scratch(prepared))
            .saturating_add(self.comparison)
    }
}

/// A strong pin prevents eviction between initialization and the last use
/// by a worker. The worker's separate reservation covers its high water mark.
struct Work<'a> {
    _parent: Arc<rsim_ingest::estate::Base>,
    reserved: Reservation<'a, Loaded>,
    parent_bytes: usize,
}

impl Work<'_> {
    fn retain(mut self, child: &Loaded) -> Result<(), QueryError> {
        let bytes = child.cache_bytes();
        let cache = self.reserved.cache;
        if bytes > self.reserved.bytes {
            // An edit may add functions or routes. Extend admission before
            // returning the model to a writer or making a cache slot ready.
            let mut growth = cache.reserve(
                bytes - self.reserved.bytes,
                self.parent_bytes.saturating_add(self.reserved.bytes),
                ModelPhase::Retention,
            )?;
            self.reserved.bytes = bytes;
            growth.bytes = 0;
        }
        let source = child.source.as_ref().ok_or_else(|| {
            QueryError::new(crate::ErrorCode::Internal, "a store change lost its source")
        })?;
        let pin = Arc::downgrade(&source.model_pin);
        self.reserved
            .transfer(bytes, |state| state.children.push((pin, bytes)));
        Ok(())
    }
}

impl Recent<Loaded> {
    fn charged(&self, parent: &Arc<rsim_ingest::estate::Base>) -> bool {
        let pin = Arc::downgrade(parent);
        self.account()
            .parents
            .iter()
            .any(|entry| entry.pin.ptr_eq(&pin))
    }

    fn work(&self, base: &Loaded, estimate: Estimate) -> Result<Work<'_>, QueryError> {
        let parent_bytes = estimate.parent;
        let (parent, reserved) = crate::model::prepare_reserved(
            base,
            |existing| {
                let charged = existing.is_some_and(|parent| self.charged(parent));
                let scratch = estimate.scratch(existing.is_some());
                let (extra, fixed) = if charged {
                    (scratch, parent_bytes)
                } else {
                    (parent_bytes.saturating_add(scratch), 0)
                };
                Ok((
                    self.reserve(
                        extra,
                        fixed.saturating_add(estimate.comparison),
                        estimate.phase,
                    )?,
                    charged,
                ))
            },
            |(mut reserved, charged), parent| {
                if !charged {
                    reserved.transfer(parent_bytes, |state| {
                        state.parents.push(Parent {
                            pin: Arc::downgrade(parent),
                            slot: Arc::downgrade(&base.scenario_base),
                            bytes: parent_bytes,
                        });
                    });
                }
                Ok(reserved)
            },
        )?;
        Ok(Work {
            _parent: parent,
            reserved,
            parent_bytes,
        })
    }

    fn prepare(&self, base: &Loaded) -> Result<(), QueryError> {
        self.work(base, Estimate::preparation(base)).map(drop)
    }

    fn change_request(&self, base: &Loaded) -> Result<Lease<'_, Loaded>, QueryError> {
        let request = self.request();
        if request.is_err() {
            // A full request queue can also mask permanent oversize.
            self.check_size(ModelPhase::Change, Estimate::change(base, 0).minimum(false))?;
        }
        request
    }

    fn change(
        &self,
        base: &Loaded,
        load: impl FnOnce() -> Result<Loaded, QueryError>,
    ) -> Result<Loaded, QueryError> {
        let _request = self.change_request(base)?;
        self.build_change(base, load)
    }

    fn build_change(
        &self,
        base: &Loaded,
        load: impl FnOnce() -> Result<Loaded, QueryError>,
    ) -> Result<Loaded, QueryError> {
        let estimate = Estimate::change(base, 0);
        self.check_size(estimate.phase, estimate.minimum(false))?;
        let _builder = self.build_lease()?;
        let work = self.work(base, estimate)?;
        let child = load()?;
        work.retain(&child)?;
        Ok(child)
    }

    fn cached_change(
        &self,
        key: &str,
        base: &Loaded,
        load: impl FnOnce() -> Result<Loaded, QueryError>,
    ) -> Result<Arc<Loaded>, QueryError> {
        let _request = self.change_request(base)?;
        self.load_arc(key, || self.build_change(base, load).map(Arc::new))
    }
}

impl Bases for Models {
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
        plan: &crate::scenarios::Plan,
    ) -> Result<Loaded, QueryError> {
        let twin = self.held(base)?;
        self.scenarios
            .change(&twin, || self.load_named_on(&twin, name, plan))
    }
}

impl Models {
    pub fn stats(&self) -> CacheStats {
        self.scenarios.stats()
    }

    /// The caller resolves the snapshot before admission. A sweep acquires
    /// one lease for all of its sequential member builds.
    pub fn sweep<V>(
        &self,
        base: &Loaded,
        preview: bool,
        build: impl FnOnce() -> Result<V, QueryError>,
    ) -> Result<V, QueryError> {
        self.sweep_on(base, base, preview, build)
    }

    /// The comparison twin remains pinned throughout a named or layered
    /// sweep. Its charge is part of the minimum simultaneous requirement.
    pub fn sweep_on<V>(
        &self,
        base: &Loaded,
        comparison: &Loaded,
        preview: bool,
        build: impl FnOnce() -> Result<V, QueryError>,
    ) -> Result<V, QueryError> {
        if preview {
            return build();
        }
        let pinned = {
            let state = self.scenarios.account();
            let retained = comparison.source.as_ref().and_then(|source| {
                let pin = Arc::downgrade(&source.model_pin);
                state
                    .children
                    .iter()
                    .find_map(|(held, bytes)| held.ptr_eq(&pin).then_some(*bytes))
            });
            retained
                .or_else(|| {
                    state.pins.iter().find_map(|(held, bytes)| {
                        std::ptr::eq(held.as_ptr(), comparison).then_some(*bytes)
                    })
                })
                .unwrap_or(0)
        };
        let estimate = Estimate::change(base, pinned);
        self.scenarios
            .check_size(estimate.phase, estimate.minimum(false))?;
        self.scenarios.construct(|| {
            let _work = self.scenarios.work(base, estimate)?;
            build()
        })
    }

    fn load_named_on(
        &self,
        twin: &Loaded,
        name: &str,
        plan: &crate::scenarios::Plan,
    ) -> Result<Loaded, QueryError> {
        match (&self.store, &twin.source) {
            (Some(folder), Some(_)) => {
                commands::load_on(twin, folder, &plan.layers, Some((name, plan)))
            }
            _ => Err(QueryError::new(
                crate::ErrorCode::UnknownTopology,
                "the server has no store".to_string(),
            )),
        }
    }
}

/// The build of the value of a version, with the text of its error.
type Load<T> = Arc<dyn Fn(u64) -> Result<T, String> + Send + Sync>;
type Initial<T> = Arc<dyn Fn(u64) -> Result<T, QueryError> + Send + Sync>;
type OnRetire<T> = Arc<dyn Fn(&T) + Send + Sync>;

/// A value that follows the newest version of its source. The current value
/// is the value of the newest version that is built, and it answers each
/// call with no wait. A newer version builds on its own thread; when it is
/// built, it becomes the current value and the older current value becomes
/// the previous value. Before a build starts, the previous value is
/// released, so at most 2 values are held. A version that does not build
/// is not built again, and the current value stays.
struct Reload<T> {
    cold: crate::demand::Demand,
    held: Mutex<Held<T>>,
    /// Signals the end of a build.
    idle: Condvar,
    /// Outlives the worker's reference to the snapshots during publication.
    publishing: Arc<Mutex<()>>,
    load: Load<T>,
    version: fn(&T) -> Option<u64>,
    on_retire: Option<OnRetire<T>>,
    admission: Option<Arc<Recent<T>>>,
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
    scheduled: u64,
    completed: u64,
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
            cold: Default::default(),
            held: Mutex::new(Held {
                current: None,
                previous: None,
                issued: 0,
                observed: 0,
                scheduled: 0,
                completed: 0,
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
            admission: None,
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
            let (next, status) = self
                .idle
                .wait_timeout(h, crate::demand::POLL)
                .unwrap_or_else(|p| p.into_inner());
            if status.timed_out() {
                drop(next);
                rsim_core::work::check();
                h = self.lock();
            } else {
                h = next;
            }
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
            scheduled: h.scheduled,
            completed: h.completed,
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
    fn build(&self, version: u64, first: Option<Initial<T>>) -> Result<T, QueryError> {
        let build = || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match first {
                Some(load) => load(version),
                None => (self.load)(version)
                    .map_err(|detail| QueryError::new(crate::ErrorCode::Store, detail)),
            }))
            .unwrap_or_else(|payload| {
                if payload.is::<rsim_core::work::Cancelled>() {
                    std::panic::resume_unwind(payload);
                }
                Err(QueryError::new(
                    crate::ErrorCode::Store,
                    "the build stopped with a panic",
                ))
            })
        };
        match &self.admission {
            Some(cache) => cache.construct(build),
            None => build(),
        }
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
    #[cfg(test)]
    fn newest(
        self: &Arc<Self>,
        head: impl FnOnce(Option<&T>) -> Result<Option<u64>, String>,
    ) -> Result<Arc<T>, String> {
        self.newest_with(head, None).map_err(|e| e.detail)
    }

    fn newest_with(
        self: &Arc<Self>,
        head: impl FnOnce(Option<&T>) -> Result<Option<u64>, String>,
        first: Option<Initial<T>>,
    ) -> Result<Arc<T>, QueryError> {
        let reader = self.cold.join();
        let store = |text| QueryError::new(crate::ErrorCode::Store, text);
        let (ticket, current) = {
            let mut h = self.lock_built();
            h.issued += 1;
            (h.issued, h.current.clone())
        };
        if reader.cancelled() {
            return Err(QueryError::new(
                crate::ErrorCode::ResourceLimit,
                "model request cancelled",
            ));
        }
        let head = head(current.as_deref());
        let mut h = self.lock_built();
        let current = h.current.clone();
        if ticket < h.observed {
            return current
                .ok_or_else(|| {
                    h.head_error
                        .clone()
                        .or_else(|| h.failed.as_ref().map(|(_, text)| text.clone()))
                        .unwrap_or_else(|| "the store has no snapshot".into())
                })
                .map_err(store);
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
                return current.ok_or_else(|| store(text));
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
                h.scheduled += 1;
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
            return Err(store("the store has no snapshot".to_string()));
        };
        if let Some((_, text)) = h.failed.as_ref().filter(|_| failed(&h, head)) {
            return Err(store(text.clone()));
        }
        h.scheduled += 1;
        h.building = Some(head);
        drop(h);
        let out = reader
            .producer()
            .run(|| self.build(head, first))
            .unwrap_or_else(|_| {
                Err(QueryError::new(
                    crate::ErrorCode::ResourceLimit,
                    "model build cancelled",
                ))
            });
        let mut h = self.lock();
        h.completed += 1;
        h.building = None;
        let out = match out {
            Ok(v) => {
                let v = Arc::new(v);
                h.current = Some(Arc::clone(&v));
                h.failed = None;
                Ok(v)
            }
            Err(error) => {
                if error.code == crate::ErrorCode::Store {
                    h.failed = Some((head, error.detail.clone()));
                }
                Err(error)
            }
        };
        drop(h);
        self.idle.notify_all();
        out
    }

    /// The build of the version `head` on the build thread.
    fn background(self: Arc<Self>, head: u64) {
        let out = self.build(head, None);
        let publishing = Arc::clone(&self.publishing);
        let _publication = publishing.lock().unwrap_or_else(|p| p.into_inner());
        let mut h = self.lock();
        match out {
            Ok(v) => {
                h.previous = h.current.take();
                h.current = Some(Arc::new(v));
                h.failed = None;
            }
            Err(error) if error.code == crate::ErrorCode::Store => {
                h.failed = Some((head, error.detail))
            }
            Err(_) => {} // Admission can be retried at this same HEAD.
        }
        h.completed += 1;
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
    /// Build attempts since opening this store, including the first load.
    pub scheduled: u64,
    /// Attempts that returned a result, including a failed construction.
    pub completed: u64,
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
    let load = |cycle| commands::load_store_at(folder, cycle, &[]).map_err(|e| e.detail);
    let store = commands::open_store(folder).map_err(|e| e.detail)?;
    let cycle = || store.cycle_at(time / 1000).map_err(|e| e.to_string());
    let result = match cycle() {
        Ok(Some(c)) => load(Some(c)),
        Ok(None) => Err(format!("{} not in the store", snapshot_name(time))),
        Err(e) => Err(e),
    };
    if result.is_err()
        && store
            .head_manifest()
            .is_ok_and(|head| head.is_some_and(|m| m.time > time))
        && matches!(cycle(), Ok(None))
    {
        return load(None);
    }
    result
}

impl Models {
    /// Tools with the topology `store` for the store in a data folder.
    pub fn with_store(folder: String) -> Models {
        Self::with_store_budget(folder, CACHE_BYTES)
    }

    /// Set the service budget for scenario preparation, builds and retention.
    /// Snapshot reads are available even if no change can fit.
    pub fn with_store_budget(folder: String, bytes: usize) -> Models {
        let mut scenarios = Recent::new(SCENARIOS);
        scenarios.byte_limit = bytes;
        Models {
            scenarios: Arc::new(scenarios),
            store: Some(folder),
            ..Models::default()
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
    pub fn reload_store(mut self) -> Models {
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
            let mut reload = Reload::new(load, time_of).with_on_retire(on_retire);
            reload.admission = Some(Arc::clone(&self.scenarios));
            self.reload = Some(Arc::new(reload));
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
        self.resolve(topology, false)
    }

    pub fn for_changes(&self, topology: &str) -> Result<Arc<Loaded>, QueryError> {
        let twin = self.resolve(topology, true)?;
        if topology == STORE {
            let reader = twin.scenario_base.demand.join();
            let parent = reader.lock(&twin.scenario_base, || {}).clone();
            if parent
                .as_ref()
                .is_none_or(|held| !self.scenarios.charged(held))
            {
                let estimate = Estimate::preparation(&twin);
                self.scenarios
                    .check_size(estimate.phase, estimate.minimum(parent.is_some()))?;
                let prepare = || self.scenarios.work(&twin, estimate).map(drop);
                if parent.is_some() {
                    prepare()?;
                } else {
                    self.scenarios.construct(prepare)?;
                }
            }
        }
        Ok(twin)
    }

    fn resolve(&self, topology: &str, changes: bool) -> Result<Arc<Loaded>, QueryError> {
        let source = match (&self.store, topology) {
            (Some(folder), STORE) => format!("{}{folder}", commands::STORE_PREFIX),
            (_, t) if t.starts_with(commands::STORE_PREFIX) => {
                return Err(QueryError::new(
                    crate::ErrorCode::UnknownTopology,
                    format!("{t}: a store is set only when the server starts"),
                ));
            }
            _ => topology.to_string(),
        };
        if !self.names().contains(&topology) {
            return commands::load(&source).map(Arc::new);
        }
        let prepare = |twin: Loaded| {
            self.scenarios.prepare(&twin)?;
            Ok(twin)
        };
        if let (STORE, Some(r)) = (topology, &self.reload) {
            let first = if changes && self.cold_store() {
                let folder = self.store.clone().expect("store reload");
                let cache = Arc::clone(&self.scenarios);
                Some(Arc::new(move |time| {
                    let twin = load_at_time(&folder, time)
                        .map_err(|detail| QueryError::new(crate::ErrorCode::Store, detail))?;
                    cache.prepare(&twin)?;
                    Ok(twin)
                }) as Initial<Loaded>)
            } else {
                None
            };
            return r.newest_with(|held| self.store_head(held), first);
        }
        self.twins.get_or_load(topology, || {
            self.scenarios.construct(|| {
                if changes && topology == STORE {
                    prepare(commands::load(&source)?)
                } else {
                    commands::load(&source)
                }
            })
        })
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
                crate::ErrorCode::InvalidQuery,
                format!("{} is a scenario twin and takes no down", base.identity.id),
            ));
        }
        let layers = commands::layers(down)?;
        let (Some(folder), Some(source)) = (&self.store, &base.source) else {
            return Err(QueryError::new(
                crate::ErrorCode::InvalidQuery,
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
        let twin = self.scenarios.cached_change(&id, &base, load)?;
        if twin.identity.layers == texts {
            return Ok(twin);
        }
        // Another list of layers with the same twin ID is held.
        self.scenarios
            .cached_change(&format!("{}:{:?}", twin.identity.id, texts), &base, load)
    }

    /// The configured store data folder, if any.
    pub fn store_path(&self) -> Option<&str> {
        self.store.as_deref()
    }

    /// The twin of the base snapshot of a twin with layers.
    pub fn base_of(&self, twin: &Loaded) -> Result<Arc<Loaded>, QueryError> {
        if twin.identity.id == twin.identity.base {
            return Err(QueryError::new(
                crate::ErrorCode::InvalidQuery,
                format!("{} has no layer", twin.identity.id),
            ));
        }
        self.held(&twin.identity.base)
    }

    /// The twin of the snapshot `base` that the tools hold as the current
    /// or the previous twin of the store.
    fn held(&self, base: &str) -> Result<Arc<Loaded>, QueryError> {
        let second = crate::scenarios::base_second(base)?;
        let (found, current) = self.snapshot(second, false)?;
        if let Some(twin) = found {
            return Ok(twin);
        }
        let newest = &current.identity.id;
        Err(if current.identity.snapshot_second() > Some(second) {
            QueryError::new(
                crate::ErrorCode::SnapshotReplaced,
                format!("{base} is replaced by {newest}"),
            )
        } else {
            QueryError::new(
                crate::ErrorCode::UnknownTopology,
                format!("{base} not built, newest built snapshot {newest}"),
            )
        })
    }

    /// Blast radius and sweep carry the selected revision separately.
    /// With no active edits they can use the pinned snapshot directly.
    pub fn comparison_model(&self, r: &Resolved) -> Result<Arc<Loaded>, QueryError> {
        if r.plan.layers.is_empty() {
            self.held(&r.base)
        } else {
            self.named(r)
        }
    }

    /// The twin of a revision of a named scenario. The tools hold it with
    /// the last [`SCENARIOS`] scenario twins by twin ID.
    pub fn named(&self, r: &Resolved) -> Result<Arc<Loaded>, QueryError> {
        let base = self.held(&r.base)?;
        let load = || self.load_named_on(&base, &r.name, &r.plan);
        let twin = self.scenarios.cached_change(&r.identity.id, &base, load)?;
        if twin.identity.layers == r.identity.layers {
            return Ok(twin);
        }
        // Another list of layers with the same twin ID is held.
        self.scenarios.cached_change(
            &format!("{}:{:?}", twin.identity.id, r.identity.layers),
            &base,
            load,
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
        self.keep_twin(written.twin);
        written.out
    }

    /// Retain the already validated model only after publication succeeds.
    pub fn keep_twin(&self, twin: Option<Loaded>) {
        if let Some(twin) = twin {
            let id = twin.identity.id.clone();
            let _ = self.scenarios.load_arc(&id, || {
                let twin = Arc::new(twin);
                let charged = twin.source.as_ref().is_some_and(|source| {
                    let pin = Arc::downgrade(&source.model_pin);
                    self.scenarios
                        .account()
                        .children
                        .iter()
                        .any(|(held, _)| held.ptr_eq(&pin))
                });
                if !charged {
                    self.scenarios.charge(&twin, twin.cache_bytes())?;
                }
                Ok::<_, QueryError>(twin)
            });
        }
    }

    /// The state of the store of the tools that follow its newest snapshot,
    /// after a call for the store when a twin is held, so a newer snapshot
    /// starts its build. `None` with no such store.
    pub fn store_status(&self) -> Option<StoreStatus> {
        let r = self.reload.as_ref()?;
        // Before the first call, report the pointer without starting a build.
        let cold = r.lock().current.is_none();
        let initial = cold.then(|| self.store_head(None));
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
            scheduled: st.scheduled,
            completed: st.completed,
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
        self.snapshot(second, false)
    }

    pub fn snapshot(
        &self,
        second: u64,
        changes: bool,
    ) -> Result<(Option<Arc<Loaded>>, Arc<Loaded>), QueryError> {
        let current = self.resolve(STORE, changes)?;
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
    pub fn freshness(&self, twin: &Loaded) -> Option<Freshness> {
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
        let tools = super::Models::default();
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
                    cache
                        .get_or_load("a", || {
                            builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let deadline = std::time::Instant::now() + Duration::from_secs(10);
                            while cache.slots.lock().unwrap()["a"].waiting.load(SeqCst) < 3 {
                                assert!(
                                    std::time::Instant::now() < deadline,
                                    "three readers must block on the retry"
                                );
                                std::thread::yield_now();
                            }
                            Ok::<_, ()>(i)
                        })
                        .unwrap()
                })
            })
            .collect();
        let values: Vec<Arc<u32>> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            values.windows(2).all(|w| Arc::ptr_eq(&w[0], &w[1])),
            "{values:?}"
        );
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn losing_the_last_vyos_ingress_withdraws_only_that_device() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("single-port");
        rsim_test_support::fixture_store::write_mac_estate(&dir, 2, 1);
        let folder = dir.display().to_string();
        let models = Models::with_store(folder.clone()).reload_store();
        let base = models.twin(STORE).unwrap();
        let local = |t: &Loaded, device: &str| {
            let input = serde_json::json!({
                "topology": STORE, "ingress": format!("{device}/eth0"),
                "network.transport": "tcp", "tcp_flags": ["rst"],
                "source.ip": "192.0.2.10", "destination.ip": "192.0.2.1",
                "source.port": 40000, "destination.port": 443
            });
            let q = crate::args::query(input.as_object().unwrap(), &[]).unwrap();
            let result = serde_json::to_value(commands::path(&q, t).unwrap()).unwrap();
            let branches = result["answer"]["branches"].as_array().unwrap();
            assert_eq!(branches.len(), 1);
            assert_eq!(branches[0]["verdict"]["kind"], "deliver");
            assert_eq!(branches[0]["verdict"]["destination"]["device"], device);
        };
        for (lost, kept) in [("switch1", "switch2"), ("switch2", "switch1")] {
            local(&base, lost);
            let down = [format!("{lost}:eth0")];
            let held = models.scenario(base.clone(), &down).unwrap();
            let fresh = commands::load_with(&format!("store:{folder}"), &down).unwrap();
            for changed in [&*held, &fresh] {
                assert!(changed.facts.contains_key(lost));
                assert!(
                    !changed
                        .functions()
                        .any(|f| f.device().is_some_and(|d| d.as_str() == lost))
                );
                local(changed, kept);
                local(changed, "router");
            }
            local(&models.twin(STORE).unwrap(), lost);
        }
    }

    #[test]
    fn change_intent_charges_the_shared_parent_once_and_reads_stay_lazy() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let folder = dir.display().to_string();
        let models = Models::with_store(folder.clone()).reload_store();
        let base = models.twin(STORE).unwrap();
        assert_eq!(models.stats().parent_bytes, 0);
        assert!(base.scenario_base.lock().unwrap().is_none());
        assert_eq!(models.stats().builds, 1);
        let down = ["r1:Ethernet1/1".to_string()];
        let twins = std::thread::scope(|scope| {
            let builders = (0..4)
                .map(|_| scope.spawn(|| models.scenario(base.clone(), &down).unwrap()))
                .collect::<Vec<_>>();
            builders
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(twins.iter().all(|other| Arc::ptr_eq(&twins[0], other)));
        let weight = base.preparation_bytes();
        assert_eq!(models.stats().parent_bytes, weight);
        assert_eq!(models.stats().builds, 2);
        let changed = models
            .scenario(base.clone(), &["r1:Ethernet1/2".to_string()])
            .unwrap();
        assert_eq!(models.stats().parent_bytes, weight);
        assert_eq!(models.stats().builds, 3);
        models.scenarios.forget(|_| true);
        assert_eq!(models.stats().retired_pins, 2);
        drop((twins, changed));
        assert_eq!(models.stats().live_bytes, weight);
        let combined = Models::with_store(folder).reload_store();
        let prepared = combined.for_changes(STORE).unwrap();
        assert_eq!(prepared.identity, base.identity);
        assert_eq!(combined.stats().live_bytes, weight);
        assert_eq!(combined.stats().builds, 1);
        assert!(Arc::ptr_eq(&prepared, &combined.twin(STORE).unwrap()));
        let ledger = Arc::clone(&models.scenarios);
        drop(models);
        assert_eq!(ledger.stats().parent_bytes, weight);
        drop(base);
        assert_eq!(ledger.stats().live_bytes, 0);
    }

    #[test]
    fn refused_preparation_does_not_poison_a_lazy_or_cold_load() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let mut models = Models::with_store(dir.display().to_string());
        Arc::get_mut(&mut models.scenarios).unwrap().byte_limit = 0;
        let models = models.reload_store();
        assert!(
            matches!(models.for_changes(STORE), Err(e) if e.code == rsim_cli::ErrorCode::ResourceLimit)
        );
        let base = models.twin(STORE).unwrap();
        assert!(
            models
                .scenario(base.clone(), &["r1:Ethernet1/1".to_string()])
                .is_err()
        );
        assert!(base.scenario_base.lock().unwrap().is_none());
        assert_eq!(models.stats().active, 0);
        assert_eq!(models.stats().live_bytes, 0);
        assert!(models.scenarios.keys().is_empty());
        let other = Recent::<Loaded>::new(1);
        other.construct(|| other.prepare(&base)).unwrap();
        assert_eq!(other.stats().parent_bytes, base.preparation_bytes());
    }

    #[test]
    fn mac_estate_cannot_fit_even_when_all_readers_leave() {
        let cache = Recent::<usize>::new(4);
        // 2,731 devices and 43,696 functions with one MAC row per switch.
        // Even the retained parent alone exceeded an empty service budget.
        let model = 358_953_828;
        let parent = Loaded::preparation_weight(model);
        assert_eq!(parent, 1_076_861_484);
        for bytes in [parent, parent + model, parent + 3 * model, usize::MAX] {
            let Err(error) = cache.reserve(bytes, 0, ModelPhase::Preparation) else {
                panic!("oversized preparation was admitted")
            };
            assert_eq!(error.code, crate::ErrorCode::ResourceLimit);
            assert!(!error.detail.contains("retry"));
            assert_eq!(
                error.capacity.as_deref(),
                Some(&ModelCapacity {
                    phase: ModelPhase::Preparation,
                    required_bytes: bytes,
                    budget_bytes: 536_870_912,
                    held_bytes: 0,
                    retryable: false,
                })
            );
            assert_eq!(cache.stats().reserved_bytes, 0);
        }
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("small-mac");
        rsim_test_support::fixture_store::write_mac_estate(&dir, 2, 1);
        let base = commands::load_store(dir.to_str().unwrap()).unwrap();
        assert_eq!(base.device_count(), 3);
        assert!(base.identity.layers.is_empty());
        assert_eq!(base.twin.alternatives().len(), 0);
        let mut routes = 0;
        let mut functions = 0;
        for f in base.functions() {
            functions += 1;
            let any: &dyn std::any::Any = f.as_ref();
            if let Some(lookup) = any.downcast_ref::<rsim_functions::RouteLookup>() {
                routes += lookup.cache_bytes();
            }
        }
        assert!(routes > 0);
        let guard = base
            .guard
            .values()
            .map(|v| v.capacity() * (std::mem::size_of::<rsim_guard::Row>() + 512))
            .sum::<usize>();
        let ospf = base
            .ospf_guard
            .values()
            .map(|v| v.capacity() * (std::mem::size_of::<rsim_guard::ospf::LsaRow>() + 512))
            .sum::<usize>();
        let bytes =
            std::mem::size_of::<Loaded>() + 3 * 65536 + functions * 4096 + routes + guard + ospf;
        assert_eq!(base.cache_bytes(), bytes);
        let prep = Estimate::preparation(&base);
        assert_eq!(prep.minimum(false), 4 * bytes);
        assert_eq!(prep.minimum(true), 3 * bytes);
        assert_eq!(Estimate::change(&base, bytes).minimum(true), 7 * bytes);
        let reservation = cache
            .reserve(prep.minimum(false), 0, ModelPhase::Preparation)
            .unwrap();
        assert_eq!(cache.stats().reserved_bytes, 4 * bytes);
        drop(reservation);
        assert_eq!(cache.stats().reserved_bytes, 0);
    }

    #[test]
    fn preparation_and_change_have_distinct_minimum_budgets() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let folder = dir.display().to_string();
        let model = commands::load_store(&folder).unwrap().cache_bytes();
        for (phase, required) in [
            (ModelPhase::Preparation, 4 * model),
            (ModelPhase::Change, 6 * model),
        ] {
            for budget in [required - 1, required, required + 1] {
                let models = Models::with_store_budget(folder.clone(), budget).reload_store();
                let base = models.twin(STORE).unwrap();
                assert_eq!(base.cache_bytes(), model);
                assert_eq!(models.sweep(&base, true, || Ok(7)).unwrap(), 7);
                assert_eq!(models.stats().parent_bytes, 0);
                assert!(base.scenario_base.lock().unwrap().is_none());
                let result = if phase == ModelPhase::Preparation {
                    models.for_changes(STORE).map(drop)
                } else {
                    models.sweep(&base, false, || {
                        assert!(budget >= required);
                        assert_eq!(models.stats().reserved_bytes, 3 * model);
                        Ok(())
                    })
                };
                if budget < required {
                    let capacity = result.unwrap_err().capacity.unwrap();
                    assert_eq!(capacity.phase, phase);
                    assert_eq!(capacity.required_bytes, required);
                    assert_eq!(capacity.budget_bytes, budget);
                    assert!(!capacity.retryable);
                    assert_eq!(models.stats().live_bytes, 0);
                    assert!(base.scenario_base.lock().unwrap().is_none());
                } else {
                    result.unwrap();
                    assert_eq!(models.stats().live_bytes, 3 * model);
                    assert!(base.scenario_base.lock().unwrap().is_some());
                }
                assert_eq!(models.stats().reserved_bytes, 0);
                assert!(Arc::ptr_eq(&base, &models.twin(STORE).unwrap()));
            }
        }
    }

    #[test]
    fn a_route_comparison_preserves_exact_fit_admission() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle_with_config(
            &dir,
            Some(("r1", "ip route 198.18.0.0/15 Null0\n")),
        );
        let folder = dir.display().to_string();
        let weight = commands::load_store(&folder).unwrap().cache_bytes();
        let models = Models::with_store_budget(folder, 6 * weight).reload_store();
        let base = models.for_changes(STORE).unwrap();
        assert!(
            base.guard["r1"]
                .iter()
                .any(|row| row.prefix.to_string() == "198.18.0.0/15"
                    && row.category == rsim_guard::Category::OnlyComputed)
        );
        let request = serde_json::json!({
            "topology": STORE,
            "ingress": "r1/Ethernet1/3",
            "source.ip": "203.0.113.1",
            "destination.ip": "203.0.113.65",
            "network.transport": "tcp",
            "source.port": 40000,
            "destination.port": 443
        });
        let query = crate::args::query(request.as_object().unwrap(), &[]).unwrap();
        let probe = || {
            let answer = commands::path(&query, &base).unwrap();
            assert_eq!(answer.answer.branches[0].verdict.kind, "deliver");
            assert_eq!(base.cache_bytes(), weight);
            assert_eq!(models.stats().parent_bytes, 3 * weight);
        };
        probe();
        let child = models
            .scenario(base.clone(), &["r1:Ethernet1/1".into()])
            .unwrap();
        assert_eq!(child.identity.layers, ["link-down r1:Ethernet1/1"]);
        probe();
        assert_eq!(models.stats().live_bytes, 3 * weight + child.cache_bytes());
    }

    #[test]
    fn permanent_oversize_precedes_worker_and_request_limits() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let folder = dir.display().to_string();
        let model = commands::load_store(&folder).unwrap().cache_bytes();
        let budget = 4 * model - 1;
        let models = Models::with_store_budget(folder, budget).reload_store();
        let base = models.twin(STORE).unwrap();
        let check = || {
            let before = models.stats();
            let refused = |error: QueryError, phase, required_bytes| {
                assert_eq!(error.code, crate::ErrorCode::ResourceLimit);
                assert_eq!(
                    error.capacity.as_deref(),
                    Some(&ModelCapacity {
                        phase,
                        required_bytes,
                        budget_bytes: budget,
                        held_bytes: 0,
                        retryable: false,
                    })
                );
                assert_eq!(models.stats(), before);
            };
            refused(
                models.for_changes(STORE).map(drop).unwrap_err(),
                ModelPhase::Preparation,
                4 * model,
            );
            refused(
                models
                    .scenario(base.clone(), &["r1:Ethernet1/1".into()])
                    .map(drop)
                    .unwrap_err(),
                ModelPhase::Change,
                6 * model,
            );
            refused(
                models
                    .scenarios
                    .change(&base, || panic!("oversized edit started"))
                    .map(drop)
                    .unwrap_err(),
                ModelPhase::Change,
                6 * model,
            );
            refused(
                models
                    .sweep::<()>(&base, false, || panic!("oversized sweep started"))
                    .unwrap_err(),
                ModelPhase::Change,
                6 * model,
            );
            assert_eq!(models.sweep(&base, true, || Ok(1)).unwrap(), 1);
            assert!(base.scenario_base.lock().unwrap().is_none());
            assert!(Arc::ptr_eq(&base, &models.twin(STORE).unwrap()));
            assert_eq!(models.stats(), before);
        };
        check();
        let workers: Vec<_> = (0..BUILD_LIMIT)
            .map(|_| models.scenarios.build_lease().unwrap())
            .collect();
        assert_eq!(models.stats().active, BUILD_LIMIT);
        check();
        let requests: Vec<_> = (0..REQUEST_LIMIT)
            .map(|_| models.scenarios.request().unwrap())
            .collect();
        check();
        drop((workers, requests));
        check();
    }

    #[test]
    fn a_full_request_queue_recovers_when_the_change_fits() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let folder = dir.display().to_string();
        let model = commands::load_store(&folder).unwrap().cache_bytes();
        let models = Models::with_store_budget(folder, 6 * model).reload_store();
        let base = models.twin(STORE).unwrap();
        let down = ["r1:Ethernet1/1".into()];
        let mut requests: Vec<_> = (0..REQUEST_LIMIT)
            .map(|_| models.scenarios.request().unwrap())
            .collect();
        let before = models.stats();
        assert_eq!(
            models.scenario(base.clone(), &down).map(drop).unwrap_err(),
            busy()
        );
        assert_eq!(models.stats(), before);
        assert!(Arc::ptr_eq(&base, &models.twin(STORE).unwrap()));
        drop(requests.pop().unwrap());
        let twin = models.scenario(base.clone(), &down).unwrap();
        assert_eq!(models.stats().builds, before.builds + 1);
        assert_eq!(twin.identity.layers, ["link-down r1:Ethernet1/1"]);
        assert_eq!(models.stats().live_bytes, 3 * model + twin.cache_bytes());
    }

    #[test]
    fn a_sweep_keeps_the_charge_of_an_externally_built_comparison() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let folder = dir.display().to_string();
        let model = commands::load_store(&folder).unwrap().cache_bytes();
        let models = Models::with_store_budget(folder.clone(), 6 * model).reload_store();
        let base = models.twin(STORE).unwrap();
        let down = ["r1:Ethernet1/1".into()];
        let layers = commands::layers(&down).unwrap();
        let child = commands::load_on(&base, &folder, &layers, None).unwrap();
        let before = models.stats().builds;
        models.keep_twin(Some(child));
        let pinned = models.scenario(base.clone(), &down).unwrap();
        let ready = models.for_changes(STORE).unwrap();
        assert!(Arc::ptr_eq(&base, &ready));
        let held = models.stats();
        assert_eq!(held.builds, before);
        assert_eq!(held.live_bytes, 3 * model + pinned.cache_bytes());
        let refused = models
            .sweep_on::<()>(&base, &pinned, false, || panic!("comparison cannot fit"))
            .unwrap_err();
        let limit = refused.capacity.unwrap();
        assert!(!limit.retryable);
        assert_eq!(limit.required_bytes, 6 * model + pinned.cache_bytes());
        assert_eq!(limit.held_bytes, held.live_bytes);
        assert_eq!(models.stats(), held);
        drop(pinned);
        models.sweep(&base, false, || Ok(())).unwrap();
        assert_eq!(models.stats().live_bytes, 3 * model);
    }

    #[test]
    fn required_comparison_is_permanent_but_an_unrelated_pin_can_leave() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let folder = dir.display().to_string();
        let model = commands::load_store(&folder).unwrap().cache_bytes();
        let models = Models::with_store_budget(folder, 6 * model).reload_store();
        let base = models.twin(STORE).unwrap();
        let child = models
            .scenario(base.clone(), &["r1:Ethernet1/1".into()])
            .unwrap();
        let refused = models
            .sweep_on::<()>(&base, &child, false, || panic!("cannot fit"))
            .unwrap_err();
        let capacity = refused.capacity.unwrap();
        assert_eq!(capacity.required_bytes, 6 * model + child.cache_bytes());
        assert!(!capacity.retryable);
        let busy = models
            .sweep::<()>(&base, false, || panic!("still pinned"))
            .unwrap_err();
        let pressure = busy.capacity.unwrap();
        assert!(pressure.retryable);
        assert_eq!(pressure.required_bytes, 6 * model);
        assert_eq!(pressure.held_bytes, 3 * model + child.cache_bytes());
        assert_eq!(models.stats().retired_pins, 1);
        assert!(Arc::ptr_eq(&base, &models.twin(STORE).unwrap()));
        drop(child);
        models.sweep(&base, false, || Ok(())).unwrap();
        assert_eq!(models.stats().retired_pins, 0);
        assert_eq!(models.stats().reserved_bytes, 0);
    }

    #[test]
    fn only_an_idle_preparation_can_be_evicted_to_admit_another() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let folder = dir.display().to_string();
        let first = commands::load_store(&folder).unwrap();
        let next = commands::load_store(&folder).unwrap();
        let mut cache = Recent::new(4);
        cache.byte_limit = 4 * first.cache_bytes();
        cache.construct(|| cache.prepare(&first)).unwrap();
        let reader = commands::prepared_base(&first).unwrap();
        let refused = cache.construct(|| cache.prepare(&next)).unwrap_err();
        assert!(refused.capacity.unwrap().retryable);
        assert!(Arc::ptr_eq(
            &reader,
            &commands::prepared_base(&first).unwrap()
        ));
        assert!(next.scenario_base.lock().unwrap().is_none());
        drop(reader);
        cache.construct(|| cache.prepare(&next)).unwrap();
        assert!(first.scenario_base.lock().unwrap().is_none());
        assert!(next.scenario_base.lock().unwrap().is_some());
        assert_eq!(cache.stats().parent_bytes, next.preparation_bytes());
    }

    #[test]
    fn a_validated_writer_keeps_one_charge_through_publication() {
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let folder = dir.display().to_string();
        let models = Models::with_store(folder.clone()).reload_store();
        let base = models.twin(STORE).unwrap();
        let layers = commands::layers(&["r1:Ethernet1/1".into()]).unwrap();
        let child = models
            .scenarios
            .change(&base, || commands::load_on(&base, &folder, &layers, None))
            .unwrap();
        let expected = base.preparation_bytes() + child.cache_bytes();
        assert_eq!(models.stats().live_bytes, expected);
        models.keep_twin(Some(child));
        assert_eq!(models.stats().live_bytes, expected);
        assert_eq!(models.stats().completed, 1);
        models.scenarios.forget(|_| true);
        assert_eq!(models.stats().live_bytes, base.preparation_bytes());
    }

    #[test]
    fn reservations_follow_each_worker_through_failure_and_unwind() {
        let mut cache = Recent::<usize>::new(4);
        cache.byte_limit = 10;
        let held = cache.reserve(6, 0, ModelPhase::Change).unwrap();
        let result = std::panic::catch_unwind(|| {
            let _reservation = cache.reserve(4, 0, ModelPhase::Change).unwrap();
            assert_eq!(cache.stats().reserved_bytes, 10);
            assert!(cache.reserve(1, 0, ModelPhase::Change).is_err());
            panic!("simulated worker panic")
        });
        let payload = result.unwrap_err();
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"simulated worker panic")
        );
        assert_eq!(cache.stats().reserved_bytes, 6);
        drop(held);
        assert_eq!(cache.stats().reserved_bytes, 0);
    }

    #[test]
    fn retired_first_of_five_models_is_charged_once_for_all_readers() {
        for readers in [1, 4, 8] {
            let mut cache = Recent::new(4);
            cache.byte_limit = 5;
            let load = |i: usize| cache.bounded(&i.to_string(), || Ok(i), |_| 1);
            let held: Vec<_> = (0..readers).map(|_| load(1).unwrap()).collect();
            for i in 2..=5 {
                drop(load(i).unwrap());
            }
            assert_eq!(cache.stats().builds, 5);
            assert_eq!(cache.stats().live_bytes, 5);
            assert_eq!(cache.stats().retired_pins, 1);
            assert_eq!(cache.keys(), ["2", "3", "4", "5"]);
            let mut readers = held.into_iter();
            let last = readers.next().unwrap();
            drop(readers);
            assert_eq!(cache.stats().live_bytes, 5);
            drop(last);
            assert_eq!(cache.stats().live_bytes, 4);
        }
    }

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

#[cfg(test)]
mod demand_tests {
    use super::*;
    use rsim_core::work::{self, Stop};
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn an_abandoned_waiter_leaves_while_the_producer_is_still_running() {
        let recent = Recent::<u32>::new(1);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let demand = Stop::when(move || flag.load(Ordering::Acquire));
        let ready = Barrier::new(2);
        let release = Barrier::new(2);
        let (done, receive) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let producer = s.spawn(|| {
                recent.get_or_load("model", || {
                    ready.wait();
                    release.wait();
                    Ok::<_, ()>(41)
                })
            });
            ready.wait();
            let waiter = s.spawn(|| {
                let cancelled = demand
                    .run(|| recent.get_or_load("model", || Ok::<_, ()>(42)))
                    .is_err();
                done.send(cancelled).unwrap();
            });
            while recent.stats().coalesced == 0 {
                std::thread::yield_now();
            }
            stop.store(true, Ordering::Release);
            let detached = receive.recv_timeout(std::time::Duration::from_secs(3));
            release.wait();
            waiter.join().unwrap();
            assert_eq!(detached, Ok(true));
            assert_eq!(*producer.join().unwrap().unwrap(), 41);
        });
    }

    #[test]
    fn only_a_surviving_reader_can_publish_an_in_flight_build() {
        for keep in [true, false] {
            let recent = Recent::<u32>::new(1);
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            let producer = Stop::when(move || flag.load(Ordering::Acquire));
            let ready = Barrier::new(2);
            let release = Barrier::new(2);
            std::thread::scope(|s| {
                let first = s.spawn(|| {
                    producer.run(|| {
                        recent.get_or_load("model", || {
                            ready.wait();
                            release.wait();
                            work::check();
                            Ok::<_, ()>(41)
                        })
                    })
                });
                ready.wait();
                let second =
                    keep.then(|| s.spawn(|| recent.get_or_load("model", || Ok::<_, ()>(42))));
                if keep {
                    while recent.stats().coalesced == 0 {
                        std::thread::yield_now();
                    }
                }
                stop.store(true, Ordering::Release);
                release.wait();
                assert!(first.join().unwrap().is_err());
                if let Some(waiter) = second {
                    assert_eq!(*waiter.join().unwrap().unwrap(), 41);
                }
            });
            assert_eq!(recent.stats().completed, usize::from(keep));
            let next = recent.get_or_load("model", || Ok::<_, ()>(43)).unwrap();
            assert_eq!(*next, if keep { 41 } else { 43 });
        }
    }
}
