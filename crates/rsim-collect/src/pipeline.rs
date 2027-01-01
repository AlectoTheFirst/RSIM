#[cfg(feature = "ssh")]
mod external;
mod payload;
#[cfg(all(test, feature = "vyos"))]
mod peer_capture;

use payload::{Budget, Pending, QUEUE_BYTES};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsim_store::{
    Class, DeviceManifest, DeviceUpdate, HaSetting, Hash, HostKeyPin, Pruned, QueuedBytes, Row,
    Snapshot, Store, StoreError,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::{
    Capture, Classified, Device, Due, Inventory, Schedule, Scheduler, Source, Timeouts, TrustStore,
    Vendor, classify::classify_owned,
};

/// The time in milliseconds since the Unix epoch.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// A clock that follows the `tokio` time from a start time. With paused
/// `tokio` time, it moves only when the runtime moves the time.
#[derive(Clone, Copy, Debug)]
pub struct TokioClock {
    epoch_ms: u64,
    start: tokio::time::Instant,
}

impl TokioClock {
    /// A clock that shows `epoch_ms` now.
    pub fn new(epoch_ms: u64) -> TokioClock {
        TokioClock {
            epoch_ms,
            start: tokio::time::Instant::now(),
        }
    }

    /// A clock that starts at the system time.
    pub fn system() -> TokioClock {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        TokioClock::new(now)
    }
}

impl Clock for TokioClock {
    fn now_ms(&self) -> u64 {
        let e = self.start.elapsed().as_millis();
        self.epoch_ms
            .saturating_add(u64::try_from(e).unwrap_or(u64::MAX))
    }
}

/// Receives the devices that changed in a published snapshot.
pub trait Sink: Send + Sync {
    fn changed(&self, snapshot: u64, devices: &[(String, Vec<Class>)]);
}

/// The limits of a collection cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The devices with a fetch in flight.
    pub devices: usize,
    /// The devices of one vendor with a fetch in flight.
    pub per_vendor: usize,
    /// The capacity of each channel between 2 stages.
    pub channel: usize,
    /// The time for one section.
    pub section_timeout: Duration,
    /// The time for all sections of one device. The sections that are read
    /// in this time keep their results.
    pub device_timeout: Duration,
    /// The captures that the classify and hash stage processes at the same
    /// time.
    pub workers: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            devices: 512,
            per_vendor: 512,
            channel: 256,
            section_timeout: Duration::from_secs(20),
            device_timeout: Duration::from_secs(45),
            workers: 32,
        }
    }
}

/// The time limits of the reads of one device, in place of the times of
/// the `Limits` of the cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeLimits {
    /// The time for one section.
    pub section: Duration,
    /// The time for all sections of the device.
    pub device: Duration,
}

/// An error that stops a cycle.
#[derive(Debug)]
pub enum CollectError {
    Store(StoreError),
    /// A stage task stopped with a fault.
    Stage(String),
    /// The inventory has two devices with one id.
    Inventory(String),
}

impl fmt::Display for CollectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CollectError::Store(e) => write!(f, "store: {e}"),
            CollectError::Stage(e) => write!(f, "stage: {e}"),
            CollectError::Inventory(e) => write!(f, "inventory: {e}"),
        }
    }
}

impl std::error::Error for CollectError {}

impl From<StoreError> for CollectError {
    fn from(e: StoreError) -> Self {
        CollectError::Store(e)
    }
}

/// The result of one cycle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CycleReport {
    /// The time of the cycle, in milliseconds since the Unix epoch.
    pub time: u64,
    /// The number of devices that were due.
    pub due: usize,
    /// The published snapshot. `None` if no device changed, no device is
    /// removed and the inventory version is the version of the manifest of
    /// `HEAD`.
    pub snapshot: Option<u64>,
    /// The devices with no successful section.
    pub failed: Vec<String>,
    /// The devices with a successful section, in id order.
    pub collected: Vec<String>,
    /// The devices with new content, with the classes of the changed
    /// sections.
    pub changed: Vec<(String, Vec<Class>)>,
    /// The device, the section and the error of each extract that failed.
    pub extract_errors: Vec<(String, String, String)>,
    /// The devices removed from the store. A replacement from another
    /// vendor that is not due yet leaves the name empty.
    pub removed: Vec<String>,
    /// The prune after the published snapshot, if one runs.
    pub pruned: Option<Pruned>,
    /// The error of the prune. The collector goes on.
    pub prune_error: Option<String>,
}

/// The history of the store with no setting.
pub const DEFAULT_HISTORY: Duration = Duration::from_secs(30 * 86_400);

/// The least time between 2 prunes of the store.
pub const PRUNE_INTERVAL: Duration = Duration::from_secs(3_600);

/// The longest wait between 2 cycles, and so between 2 reads of the
/// inventory.
pub const WAKE_LIMIT: Duration = Duration::from_secs(60);

/// Collects the devices of an inventory into a store.
pub struct Collector {
    store: Arc<Store>,
    inventory: Box<dyn Inventory>,
    sources: BTreeMap<Vendor, Arc<dyn Source>>,
    scheduler: Scheduler,
    limits: Limits,
    times: Arc<BTreeMap<String, TimeLimits>>,
    clock: Arc<dyn Clock>,
    sinks: Vec<Arc<dyn Sink>>,
    state: Arc<BTreeMap<String, DeviceManifest>>,
    /// The time of the newest snapshot of the store.
    newest: Option<u64>,
    /// Published cycle used to classify unchanged sections.
    parent: Option<u64>,
    history: Duration,
    /// The devices that the schedule never makes due.
    manual: BTreeSet<String>,
    /// The devices of a request that the next cycle collects.
    requested: BTreeSet<String>,
    /// The time of the last prune.
    pruned_at: Option<u64>,
    /// The pins of the SSH host keys that the device manifests record.
    trust: Option<Arc<TrustStore>>,
    /// The other names of each device, which the device manifests record.
    other_names: Arc<BTreeMap<String, Vec<String>>>,
    /// The HA setting of each device, which the device manifests record.
    ha: Arc<BTreeMap<String, HaSetting>>,
}

impl fmt::Debug for Collector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Collector")
            .field("store", &self.store.dir())
            .field("vendors", &self.sources.keys().collect::<Vec<_>>())
            .field("limits", &self.limits)
            .field("times", &self.times)
            .finish()
    }
}

impl Collector {
    /// A collector that continues from the newest snapshot of the store.
    pub fn new(
        store: Store,
        inventory: Box<dyn Inventory>,
        schedule: Schedule,
        limits: Limits,
        clock: Arc<dyn Clock>,
    ) -> Result<Collector, CollectError> {
        let latest = store.latest()?;
        let parent = latest.as_ref().map(|s| s.manifest.cycle);
        let newest = latest.as_ref().map(|s| s.manifest.time);
        let state = latest.map(|s| s.devices).unwrap_or_default();
        Ok(Collector {
            newest,
            parent,
            history: DEFAULT_HISTORY,
            manual: BTreeSet::new(),
            requested: BTreeSet::new(),
            pruned_at: None,
            trust: None,
            other_names: Arc::new(BTreeMap::new()),
            ha: Arc::new(BTreeMap::new()),
            store: Arc::new(store),
            inventory,
            sources: BTreeMap::new(),
            scheduler: Scheduler::new(schedule),
            limits: Limits {
                devices: limits.devices.max(1),
                per_vendor: limits.per_vendor.max(1),
                channel: limits.channel.max(1),
                workers: limits.workers.max(1),
                ..limits
            },
            times: Arc::new(BTreeMap::new()),
            clock,
            sinks: Vec::new(),
            state: Arc::new(state),
        })
    }

    /// Adds the source of a vendor.
    pub fn with_source(mut self, source: Arc<dyn Source>) -> Collector {
        self.sources.insert(source.vendor(), source);
        self
    }

    /// Sets the time limits of the device with the id `device`.
    pub fn with_time_limits(mut self, device: &str, limits: TimeLimits) -> Collector {
        Arc::make_mut(&mut self.times).insert(device.to_string(), limits);
        self
    }

    /// Replaces the inventory, the sources and the time limits of the
    /// devices before a cycle. The schedule state of each unchanged device
    /// stays; a device whose address, vendor, credential, site or route
    /// changed drops its backoff state.
    pub fn reconfigure(
        &mut self,
        inventory: Box<dyn Inventory>,
        sources: Vec<Arc<dyn Source>>,
        times: BTreeMap<String, TimeLimits>,
    ) {
        let prev: BTreeMap<String, Device> = self
            .inventory
            .devices()
            .into_iter()
            .map(|d| (d.id.clone(), d))
            .collect();
        for d in inventory.devices() {
            if prev.get(&d.id).is_some_and(|old| {
                old.address != d.address
                    || old.vendor != d.vendor
                    || old.credential != d.credential
                    || (!d.vendor.ssh() && old.site != d.site)
                    || old.route != d.route
            }) {
                self.scheduler.forget(&d.id);
            }
        }
        self.inventory = inventory;
        self.sources = sources.into_iter().map(|s| (s.vendor(), s)).collect();
        self.times = Arc::new(times);
    }

    /// Drops the scheduler state of a device so it is due on the next cycle.
    pub fn forget(&mut self, device: &str) {
        self.scheduler.forget(device);
    }

    /// Sets the devices that only a request makes due.
    pub fn set_manual(&mut self, devices: BTreeSet<String>) {
        self.manual = devices;
    }

    /// Requests a collection of the devices in the next cycle. The
    /// collection of a requested device is forced. A device that is not in
    /// the inventory of that cycle is not collected.
    pub fn request(&mut self, devices: impl IntoIterator<Item = String>) {
        self.requested.extend(devices);
    }

    /// Sets the history of the store: a prune deletes the snapshots that
    /// are older, except the newest snapshot.
    pub fn set_history(&mut self, history: Duration) {
        self.history = history;
    }

    /// Sets the trust store whose SSH host key pins the device manifests
    /// record.
    pub fn set_trust(&mut self, trust: Arc<TrustStore>) {
        self.trust = Some(trust);
    }

    /// Sets the other names of each device, by device. A device with no
    /// entry has no other name.
    pub fn set_other_names(&mut self, names: BTreeMap<String, Vec<String>>) {
        self.other_names = Arc::new(names);
    }

    /// Sets the HA setting of each device, by device. A device with no
    /// entry has the setting `none`.
    pub fn set_ha(&mut self, ha: BTreeMap<String, HaSetting>) {
        self.ha = Arc::new(ha);
    }

    /// Adds a sink.
    pub fn with_sink(mut self, sink: Arc<dyn Sink>) -> Collector {
        self.sinks.push(sink);
        self
    }

    /// The time of the clock of the collector.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The time of the next cycle: the earliest due time of the devices of
    /// the inventory that are not manual, `now` for a requested device and
    /// for a device of the store that the inventory does not have, and at
    /// most [`WAKE_LIMIT`] after `now`.
    pub fn next_wake(&self, now: u64) -> u64 {
        if !self.requested.is_empty() {
            return now;
        }
        let all = self.inventory.devices();
        let inventory: BTreeSet<_> = all.iter().map(|d| (&d.id, d.vendor.name())).collect();
        if self
            .state
            .iter()
            .any(|(id, m)| !inventory.contains(&(id, m.vendor.as_str())))
        {
            return now;
        }
        let devices: Vec<Device> = all
            .iter()
            .filter(|d| !self.manual.contains(&d.id))
            .cloned()
            .collect();
        let limit = now.saturating_add(u64::try_from(WAKE_LIMIT.as_millis()).unwrap_or(u64::MAX));
        self.scheduler
            .next_due(&devices)
            .map_or(limit, |t| t.min(limit))
    }

    /// Runs a cycle at each wake time of [`Collector::next_wake`] until
    /// `stop` is ready, and gives each report to `report`. A store error
    /// stops the collector.
    pub async fn run(
        &mut self,
        stop: impl Future<Output = ()>,
        mut report: impl FnMut(&CycleReport),
    ) -> Result<(), CollectError> {
        tokio::pin!(stop);
        loop {
            let now = self.clock.now_ms();
            let wait = Duration::from_millis(self.next_wake(now).saturating_sub(now));
            tokio::select! {
                _ = &mut stop => return Ok(()),
                _ = tokio::time::sleep(wait) => {
                    report(&self.run_cycle().await?);
                }
            }
        }
    }

    /// Collects the due devices and writes one snapshot. The snapshot
    /// removes each device of the store that is not in the inventory. A
    /// cycle with no changed device and no removal writes a snapshot only
    /// when the inventory version differs from the version of the manifest
    /// of `HEAD`. That snapshot has the devices of `HEAD` and the inventory
    /// version of the cycle. A cycle that writes a snapshot in the second
    /// of the newest snapshot, or before it, first waits for the next
    /// second, so each snapshot has its own second.
    /// After a written snapshot, and at most once in [`PRUNE_INTERVAL`],
    /// the store deletes the snapshots that are older than the history.
    pub async fn run_cycle(&mut self) -> Result<CycleReport, CollectError> {
        let mut now = self.clock.now_ms();
        let devices = self.inventory.devices();
        let inventory_version = self.inventory.version();
        let mut ids = BTreeSet::new();
        if let Some(d) = devices.iter().find(|d| !ids.insert(d.id.clone())) {
            return Err(CollectError::Inventory(format!(
                "two devices have the id {}",
                d.id
            )));
        }
        // Classification can omit data inherited from the last snapshot.
        // Another writer may have changed that snapshot between cycles.
        if self.store.head()? != self.parent {
            let latest = self.store.latest()?;
            self.parent = latest.as_ref().map(|s| s.manifest.cycle);
            self.newest = latest.as_ref().map(|s| s.manifest.time);
            self.state = Arc::new(latest.map(|s| s.devices).unwrap_or_default());
        }
        let parent = self.parent;
        let scheduled: Vec<Device> = devices
            .iter()
            .filter(|d| !self.manual.contains(&d.id))
            .cloned()
            .collect();
        let mut due: BTreeMap<_, _> = self
            .scheduler
            .due(now, &scheduled)
            .into_iter()
            .map(|job| (job.device.id.clone(), job))
            .collect();
        // Keep manual requests pending until the cycle commits. A cancelled
        // or failed cycle must retry them even outside the normal schedule.
        for d in devices.iter().filter(|d| self.requested.contains(&d.id)) {
            due.entry(d.id.clone())
                .or_insert_with(|| Due {
                    device: d.clone(),
                    forced: true,
                })
                .forced = true;
        }
        // A manual replacement has no manifest until its first request.
        for d in &devices {
            if self.state.get(&d.id).is_some_and(|m| !d.owns(m)) && !due.contains_key(&d.id) {
                ids.remove(&d.id);
            }
        }
        // The UniFi site and the VeloCloud enterprise select API scopes,
        // not geographic sites of individual switches or routers.
        let sites: BTreeMap<_, _> = devices
            .iter()
            .filter(|d| {
                ids.contains(&d.id)
                    && matches!(
                        d.vendor,
                        Vendor::Vyos | Vendor::Nxos | Vendor::Iosxe | Vendor::Iosxr
                    )
            })
            .filter_map(|d| Some((d.id.clone(), d.site.clone()?)))
            .collect();
        let idle = due.is_empty() && self.state.keys().all(|d| ids.contains(d));
        let inventory_changed = self
            .store
            .head_manifest()?
            .is_some_and(|m| m.inventory_version != inventory_version || m.sites != sites);
        if idle && !inventory_changed {
            self.requested.clear();
            return Ok(CycleReport {
                time: now,
                ..CycleReport::default()
            });
        }
        if let Some(newest) = self.newest.filter(|t| t / 1000 >= now / 1000) {
            let next = (newest / 1000 + 1) * 1000;
            tokio::time::sleep(Duration::from_millis(next - now)).await;
            now = self.clock.now_ms().max(next);
        }
        let mut report = CycleReport {
            time: now,
            due: due.len(),
            ..CycleReport::default()
        };
        for source in self.sources.values() {
            source.begin_cycle();
        }

        let cap = self.limits.channel;
        let expected = due
            .iter()
            .map(|(id, job)| (id.clone(), job.forced))
            .collect();
        let (approve, approval) = tokio::sync::oneshot::channel();
        let (cap_tx, cap_rx) = mpsc::channel(cap);
        let (cls_tx, cls_rx) = mpsc::channel(cap);

        let fetch = fetch_stage(
            due.into_values(),
            cap_tx,
            self.sources.clone(),
            self.limits,
            self.times.clone(),
            self.clock.clone(),
            Budget::new(self.store.clone(), QUEUE_BYTES),
        );
        let process = process_stage(
            cap_rx,
            cls_tx,
            self.store.clone(),
            self.state.clone(),
            self.limits.workers,
            Budget::new(self.store.clone(), QUEUE_BYTES),
        );
        // The store stage runs on its own thread for the whole cycle.
        let store = self.store.clone();
        let prune_interval = u64::try_from(PRUNE_INTERVAL.as_millis()).unwrap_or(u64::MAX);
        let cutoff = self
            .pruned_at
            .is_none_or(|t| now.saturating_sub(t) >= prune_interval)
            .then(|| {
                now.saturating_sub(u64::try_from(self.history.as_millis()).unwrap_or(u64::MAX))
            });
        let trust = self.trust.clone();
        let other_names = self.other_names.clone();
        let ha = self.ha.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("rsim-store-writer".into())
            .spawn(move || {
                let _ = done_tx.send(store_stage(
                    cls_rx,
                    expected,
                    approval,
                    &store,
                    parent,
                    now,
                    &ids,
                    sites,
                    inventory_version,
                    inventory_changed,
                    cutoff,
                    trust.as_deref(),
                    &other_names,
                    &ha,
                ));
            })
            .map_err(|e| CollectError::Stage(e.to_string()))?;

        // The writer drains the bounded channel concurrently, but may
        // publish only after both supervisors have joined every worker.
        let (fetched, processed) = tokio::join!(fetch, process);
        let _ = approve.send(fetched.and(processed));
        let Stored {
            snapshot,
            results,
            removed,
            pruned,
        } = done_rx
            .await
            .map_err(|_| CollectError::Stage("the store stage stopped".into()))??;
        self.requested.clear();

        for r in &results {
            // Successful reads keep the cycle cadence. Backoff starts when
            // the device finishes, before any wait for classification.
            let at = if r.failed {
                r.attempt.completed_at
            } else {
                now
            };
            self.scheduler
                .record(&r.device.id, at, r.attempt.forced, r.failed);
            if r.failed {
                report.failed.push(r.device.id.clone());
            } else {
                report.collected.push(r.device.id.clone());
            }
            for (section, e) in &r.extract_errors {
                report
                    .extract_errors
                    .push((r.device.id.clone(), section.clone(), e.clone()));
            }
        }
        if let Some(p) = pruned {
            self.pruned_at = Some(now);
            match p {
                Ok(p) => report.pruned = Some(p),
                Err(e) => report.prune_error = Some(e.to_string()),
            }
        }
        if let Some(s) = snapshot {
            self.newest = Some(s.manifest.time);
            self.parent = Some(s.manifest.cycle);
            report.snapshot = Some(s.manifest.cycle);
            for d in &removed {
                self.scheduler.forget(d);
            }
            report.removed = removed;
            report.changed = results
                .iter()
                .filter(|r| !r.changed.is_empty())
                .map(|r| (r.device.id.clone(), r.changed.clone()))
                .collect();
            self.state = Arc::new(s.devices);
            if !report.changed.is_empty() {
                for sink in &self.sinks {
                    sink.changed(s.manifest.cycle, &report.changed);
                }
            }
        }
        report.failed.sort();
        report.changed.sort();
        report.extract_errors.sort();
        Ok(report)
    }
}

/// Fetches the due devices within the limits. A device in `times` gets its
/// own time limits. A fetch keeps its permits until the next stage takes
/// its capture, so a full channel stops new fetches.
async fn fetch_stage(
    jobs: impl IntoIterator<Item = Due>,
    out: mpsc::Sender<(Pending<Capture>, Attempt)>,
    sources: BTreeMap<Vendor, Arc<dyn Source>>,
    limits: Limits,
    times: Arc<BTreeMap<String, TimeLimits>>,
    clock: Arc<dyn Clock>,
    budget: Budget,
) -> Result<(), CollectError> {
    // Move the existing due list into FIFO queues. A vendor is ready
    // exactly once while it has both jobs and capacity.
    let mut pending = BTreeMap::<Vendor, VecDeque<Due>>::new();
    let mut active = BTreeMap::<Vendor, usize>::new();
    for job in jobs {
        pending.entry(job.device.vendor).or_default().push_back(job);
    }
    let mut ready: VecDeque<_> = pending.keys().copied().collect();
    let mut tasks: JoinSet<Result<Vendor, CollectError>> = JoinSet::new();
    while !ready.is_empty() || !tasks.is_empty() {
        if tasks.len() >= limits.devices || ready.is_empty() {
            let vendor = tasks
                .join_next()
                .await
                .expect("a fetch is active")
                .map_err(worker_error)??;
            let count = active
                .get_mut(&vendor)
                .expect("a vendor has an active fetch");
            if *count == limits.per_vendor && !pending[&vendor].is_empty() {
                ready.push_back(vendor);
            }
            *count -= 1;
            continue;
        }
        let vendor = ready.pop_front().unwrap();
        let jobs = pending.get_mut(&vendor).unwrap();
        let job = jobs.pop_front().unwrap();
        let count = active.entry(vendor).or_default();
        *count += 1;
        if *count < limits.per_vendor && !jobs.is_empty() {
            ready.push_back(vendor);
        }
        let source = sources.get(&job.device.vendor).cloned();
        let out = out.clone();
        let clock = clock.clone();
        let time = times.get(&job.device.id).copied().unwrap_or(TimeLimits {
            section: limits.section_timeout,
            device: limits.device_timeout,
        });
        let budget = budget.clone();
        tasks.spawn(async move {
            budget.ready().await;
            let collected_at = clock.now_ms();
            let sections = match source {
                Some(s) => {
                    let timeouts = Timeouts {
                        section: time.section,
                        deadline: Some(tokio::time::Instant::now() + time.device),
                    };
                    s.fetch(&job.device, timeouts).await
                }
                None => Vec::new(),
            };
            let capture = Capture {
                device: job.device,
                collected_at,
                sections,
            };
            let attempt = Attempt {
                forced: job.forced,
                completed_at: clock.now_ms(),
            };
            let capture = budget.queue(capture).await?;
            out.send((capture, attempt))
                .await
                .map_err(|_| CollectError::Stage("classification stopped".into()))?;
            Ok::<_, CollectError>(vendor)
        });
    }
    Ok(())
}

fn worker_error(error: tokio::task::JoinError) -> CollectError {
    CollectError::Stage(format!("collection worker {} stopped", error.id()))
}

/// Classifies the captures and stores their new blobs, with up to
/// `workers` captures at the same time. The blobs are written before the
/// snapshot that names them.
async fn process_stage(
    mut captures: mpsc::Receiver<(Pending<Capture>, Attempt)>,
    out: mpsc::Sender<(Result<Pending<Classified>, StoreError>, Attempt)>,
    store: Arc<Store>,
    state: Arc<BTreeMap<String, DeviceManifest>>,
    workers: usize,
    budget: Budget,
) -> Result<(), CollectError> {
    let permits = Arc::new(Semaphore::new(workers));
    let mut tasks = JoinSet::new();
    while let Some((capture, attempt)) = captures.recv().await {
        let Ok(permit) = permits.clone().acquire_owned().await else {
            break;
        };
        let store = store.clone();
        let state = state.clone();
        let out = out.clone();
        let budget = budget.clone();
        tasks.spawn(async move {
            budget.ready().await;
            let dev_id = capture.value.device.id.clone();
            let c = tokio::task::spawn_blocking(move || {
                let (capture, mut staged, _credits) = capture.into_parts();
                let prev = state.get(&capture.device.id);
                let old = |h: &Hash| store.read_blob(h).map(Some);
                classify_owned(
                    store.keys(),
                    capture,
                    prev,
                    attempt.forced,
                    &old,
                    &mut |_, bytes| store.put_blob(bytes).map(|_| ()),
                    |resident| match &mut staged {
                        Some(file) => file.read(&store),
                        None => Ok(resident),
                    },
                )
            })
            .await;
            let classified = c.unwrap_or_else(|_| {
                Err(StoreError::Invalid(format!(
                    "device {dev_id}: classification worker panicked"
                )))
            });
            let classified = match classified {
                Ok(c) => Ok(budget.queue(c).await?),
                Err(e) => Err(e),
            };
            let sent = out.send((classified, attempt)).await;
            drop(permit);
            sent.map_err(|_| CollectError::Stage("storage stopped".into()))
        });
        while let Some(joined) = tasks.try_join_next() {
            joined.map_err(worker_error)??;
        }
    }
    while let Some(joined) = tasks.join_next().await {
        joined.map_err(worker_error)??;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Attempt {
    forced: bool,
    completed_at: u64,
}

struct DeviceResult {
    device: Device,
    attempt: Attempt,
    failed: bool,
    changed: Vec<Class>,
    extract_errors: Vec<(String, String)>,
}

/// The output of the store stage.
struct Stored {
    /// The published snapshot. `None` if no device changed, no device is
    /// removed and `inventory_changed` of the store stage is false.
    snapshot: Option<Snapshot>,
    results: Vec<DeviceResult>,
    removed: Vec<String>,
    /// The prune after the published snapshot, if one runs.
    pruned: Option<Result<Pruned, StoreError>>,
}

/// The pinned SSH host key of a device of an SSH vendor.
#[cfg(feature = "ssh")]
fn host_key(trust: &TrustStore, device: &Device) -> Option<HostKeyPin> {
    device
        .vendor
        .ssh()
        .then(|| trust.ssh_host_key(device))
        .flatten()
}

#[cfg(not(feature = "ssh"))]
fn host_key(_: &TrustStore, _: &Device) -> Option<HostKeyPin> {
    None
}

/// Writes the classified devices as one snapshot that removes each device
/// of the base snapshot that is not in `inventory` and records the
/// inventory version. Each device manifest of an SSH vendor records the
/// pin of its host key in `trust`. Each device manifest records the other
/// names of its device in `other_names` and its HA setting in `ha`. A device
/// of the base snapshot and of `inventory` that the cycle does not collect,
/// and whose other names or HA setting differ from those of its manifest,
/// gets its manifest with the other names of `other_names` and the HA
/// setting of `ha`. With `inventory_changed`, the snapshot is
/// written also when no device changed and no device is removed. With
/// `cutoff`, a published snapshot is followed by a prune of the snapshots
/// before `cutoff`.
#[allow(clippy::too_many_arguments)]
fn store_stage(
    mut rx: mpsc::Receiver<(Result<Pending<Classified>, StoreError>, Attempt)>,
    expected: BTreeMap<String, bool>,
    approval: tokio::sync::oneshot::Receiver<Result<(), CollectError>>,
    store: &Store,
    parent: Option<u64>,
    time: u64,
    inventory: &BTreeSet<String>,
    sites: BTreeMap<String, String>,
    inventory_version: Option<u64>,
    inventory_changed: bool,
    cutoff: Option<u64>,
    trust: Option<&TrustStore>,
    other_names: &BTreeMap<String, Vec<String>>,
    ha: &BTreeMap<String, HaSetting>,
) -> Result<Stored, CollectError> {
    let names_of = |d: &str| other_names.get(d).cloned().unwrap_or_default();
    let ha_of = |d: &str| ha.get(d).copied().unwrap_or_default();
    let mut cycle = store.begin(time)?;
    if cycle.base().map(|s| s.manifest.cycle) != parent {
        return Err(StoreError::Conflict("snapshot changed during collection".into()).into());
    }
    cycle.set_inventory_version(inventory_version);
    cycle.set_sites(sites);
    if inventory_changed {
        cycle.write_unchanged();
    }
    let removed: Vec<String> = cycle
        .base()
        .map(|s| {
            s.devices
                .keys()
                .filter(|d| !inventory.contains(*d))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    for d in &removed {
        cycle.remove(d);
    }
    #[cfg(feature = "ssh")]
    let ages = crate::ospf::peers::Observations::new(cycle.base(), inventory, &expected);
    let mut results = BTreeMap::new();
    let mut add = |c: Classified, attempt: Attempt, mut staged: Option<&mut QueuedBytes>| {
        let unexpected =
            || StoreError::Invalid(format!("unexpected collection result for {}", c.device.id));
        if expected.get(&c.device.id) != Some(&attempt.forced) {
            return Err(unexpected());
        }
        let std::collections::btree_map::Entry::Vacant(slot) = results.entry(c.device.id.clone())
        else {
            return Err(unexpected());
        };
        let tables: BTreeMap<String, Vec<(Hash, Vec<Row>)>> = c
            .tables
            .into_iter()
            .map(|(t, parts)| {
                let parts = parts
                    .into_iter()
                    .filter_map(|(i, rows)| c.sections[i].blob.map(|b| (b, rows)))
                    .collect();
                (t, parts)
            })
            .collect();
        // A device that the collector did not reach keeps the address of
        // its previous manifest.
        let management_address = if c.failed {
            cycle
                .base()
                .and_then(|s| s.devices.get(&c.device.id))
                .filter(|m| c.device.owns(m))
                .and_then(|m| m.management_address.clone())
        } else {
            Some(c.device.address.clone())
        };
        let capture_bgp = matches!(
            c.device.vendor,
            Vendor::Vyos | Vendor::Nxos | Vendor::Iosxe | Vendor::Iosxr
        )
        .then_some(c.device.capture_bgp);
        cycle.add_capture_batches(
            DeviceUpdate {
                device: c.device.id.clone(),
                vendor: c.device.vendor.name().to_string(),
                collected_at: c.collected_at,
                sections: c.sections,
                tables,
                management_address,
                ssh_host_key: trust.and_then(|t| host_key(t, &c.device)),
                other_names: names_of(&c.device.id),
                ha: ha_of(&c.device.id),
            },
            capture_bgp,
            c.device.console_site().map(str::to_string),
            || {
                let Some(file) = &mut staged else {
                    return Ok(None);
                };
                let bytes = file.read(store)?;
                if bytes.is_empty() {
                    return Ok(None);
                }
                Ok(Some(serde_json::from_slice(&bytes)?))
            },
        )?;
        slot.insert(DeviceResult {
            device: c.device,
            attempt,
            failed: c.failed,
            changed: c.changed.into_iter().collect(),
            extract_errors: c.extract_errors,
        });
        Ok(())
    };
    #[cfg(feature = "ssh")]
    external::receive(&mut rx, store, ages, &mut add)?;
    #[cfg(not(feature = "ssh"))]
    while let Some((c, attempt)) = rx.blocking_recv() {
        let (c, mut staged, _credits) = c?.into_parts();
        add(c, attempt, staged.as_mut())?;
    }
    approval
        .blocking_recv()
        .map_err(|_| CollectError::Stage("collection cancelled".into()))??;
    if expected.len() != results.len() {
        return Err(StoreError::Invalid(format!(
            "received {} of {} scheduled collection results",
            results.len(),
            expected.len()
        ))
        .into());
    }
    let restated: Vec<(String, DeviceManifest)> = cycle
        .base()
        .map(|s| {
            s.devices
                .iter()
                .filter(|(d, m)| {
                    inventory.contains(*d)
                        && !results.contains_key(*d)
                        && (m.other_names != names_of(d.as_str()) || m.ha != ha_of(d.as_str()))
                })
                .map(|(d, m)| (d.clone(), m.clone()))
                .collect()
        })
        .unwrap_or_default();
    for (d, m) in restated {
        cycle.add_capture_batches(
            DeviceUpdate {
                other_names: names_of(&d),
                ha: ha_of(&d),
                device: d,
                vendor: m.vendor,
                collected_at: m.collected_at,
                sections: m.sections,
                tables: BTreeMap::new(),
                management_address: m.management_address,
                ssh_host_key: m.ssh_host_key,
            },
            m.capture_bgp,
            m.console_site,
            || Ok(None),
        )?;
    }
    let snapshot = match cycle.prepare()? {
        Some(p) => Some(p.publish()?),
        None => None,
    };
    let pruned = cutoff
        .filter(|_| snapshot.is_some())
        .map(|c| store.prune(c));
    Ok(Stored {
        snapshot,
        results: results.into_values().collect(),
        removed,
        pruned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeTransport;
    use crate::{RawSection, SectionSpec, TransportError};
    use rsim_store::Format;

    fn budget(dir: &tempfile::TempDir, bytes: usize) -> Budget {
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        Budget::new(Arc::new(store), bytes)
    }

    struct OneSection(Arc<FakeTransport>);

    impl Source for OneSection {
        fn vendor(&self) -> Vendor {
            Vendor::Vyos
        }
        fn sections(&self, _: &Device) -> Vec<SectionSpec> {
            vec![SectionSpec {
                name: "config",
                command: "show".into(),
                class: Class::Configuration,
                format: Format::Text,
                volatile: &[],
                extracts: &[],
                keep: &[],
                optional: false,
            }]
        }
        fn fetch<'a>(
            &'a self,
            device: &'a Device,
            timeouts: Timeouts,
        ) -> crate::BoxFuture<'a, Vec<RawSection>> {
            let t = self.0.clone();
            Box::pin(crate::fetch_sections(
                self.sections(device),
                timeouts,
                false,
                move |c| {
                    let t = t.clone();
                    let d = device.clone();
                    Box::pin(async move { crate::Ssh::run(t.as_ref(), &d, &c).await })
                },
            ))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_channel_stops_the_fetch() {
        let t = Arc::new(FakeTransport::new(Duration::from_millis(10)));
        let mut sources: BTreeMap<Vendor, Arc<dyn Source>> = BTreeMap::new();
        sources.insert(Vendor::Vyos, Arc::new(OneSection(t.clone())));
        let limits = Limits {
            devices: 2,
            per_vendor: 2,
            channel: 1,
            ..Limits::default()
        };
        let mut jobs = Vec::new();
        // The test does not read the output channel.
        let (out_tx, mut out_rx) = mpsc::channel(1);
        for i in 0..20 {
            jobs.push(Due {
                device: Device {
                    id: format!("r{i:02}"),
                    vendor: Vendor::Vyos,
                    address: "192.0.2.1".into(),
                    credential: "lab".into(),
                    site: None,
                    capture_bgp: Default::default(),
                    route: Default::default(),
                    interval: crate::DEFAULT_INTERVAL,
                },
                forced: false,
            });
        }
        let dir = tempfile::tempdir().unwrap();
        let stage = tokio::spawn(fetch_stage(
            jobs,
            out_tx,
            sources,
            limits,
            Arc::new(BTreeMap::new()),
            Arc::new(TokioClock::new(0)),
            budget(&dir, QUEUE_BYTES),
        ));
        tokio::time::sleep(Duration::from_secs(10)).await;
        // One capture in the channel and 2 fetches that wait to send it.
        assert_eq!(t.calls(), 3);
        assert!(t.max_devices() <= 2);
        let mut n = 0;
        while out_rx.recv().await.is_some() {
            n += 1;
        }
        stage.await.unwrap().unwrap();
        assert_eq!((n, t.calls()), (20, 20));
    }

    fn vyos(id: &str) -> Device {
        Device {
            id: id.into(),
            vendor: Vendor::Vyos,
            address: "192.0.2.1".into(),
            credential: "lab".into(),
            site: None,
            capture_bgp: Default::default(),
            route: Default::default(),
            interval: crate::DEFAULT_INTERVAL,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn byte_pressure_stops_new_fetches_even_when_the_channel_has_room() {
        let transport = Arc::new(FakeTransport::new(Duration::from_millis(10)));
        let mut sources: BTreeMap<Vendor, Arc<dyn Source>> = BTreeMap::new();
        sources.insert(Vendor::Vyos, Arc::new(OneSection(transport.clone())));
        let mut jobs = Vec::new();
        for i in 0..4 {
            let id = format!("r{i}");
            transport.reply(&id, "show", Ok(vec![i; 1024]));
            jobs.push(Due {
                device: vyos(&id),
                forced: true,
            });
        }
        let limits = Limits {
            devices: 1,
            per_vendor: 1,
            channel: 8,
            ..Limits::default()
        };
        let (tx, mut rx) = mpsc::channel(limits.channel);
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap());
        let fetch = tokio::spawn(fetch_stage(
            jobs,
            tx,
            sources,
            limits,
            Arc::new(BTreeMap::new()),
            Arc::new(TokioClock::new(0)),
            Budget::new(store.clone(), 512),
        ));
        for i in 0..4 {
            let (pending, attempt) = rx.recv().await.unwrap();
            assert!(
                pending.value.sections[0]
                    .result
                    .as_ref()
                    .unwrap()
                    .is_empty()
            );
            let (capture, lease) = pending.open(&store).unwrap();
            assert_eq!(capture.sections[0].result.as_ref().unwrap(), &vec![i; 1024]);
            assert!(attempt.forced);
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(transport.calls(), usize::from(i) + 1);
            drop(capture);
            drop(lease);
        }
        fetch.await.unwrap().unwrap();
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn failures_retry_from_each_completion_and_successes_keep_the_cycle_schedule() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        let transport = Arc::new(FakeTransport::new(Duration::from_secs(15)));
        transport.reply("a", "show", Ok(b"config".to_vec()));
        let devices = ["a", "b", "c", "d", "e", "f"].map(vyos);
        let clock = Arc::new(TokioClock::new(0));
        let mut collector = Collector::new(
            store,
            Box::new(devices.to_vec()),
            Schedule {
                spread: false,
                slack: Duration::ZERO,
                ..Schedule::default()
            },
            Limits {
                devices: 1,
                ..Limits::default()
            },
            clock.clone(),
        )
        .unwrap()
        .with_source(Arc::new(OneSection(transport)));

        let report = collector.run_cycle().await.unwrap();
        assert_eq!(report.collected, ["a"]);
        assert_eq!(report.failed, ["b", "c", "d", "e", "f"]);
        assert_eq!(clock.now_ms(), 90_000);
        let schedule = &collector.scheduler;
        assert_eq!(schedule.due_at(&devices[0]), 60_000);
        assert_eq!(schedule.due_at(&devices[1]), 90_000);
        assert_eq!(schedule.due_at(&devices[5]), 150_000);
        assert!(schedule.due(149_999, &devices[5..]).is_empty());
        assert!(schedule.due(150_000, &devices[5..])[0].forced);
        assert!(!schedule.due(899_999, &devices[..1])[0].forced);
        assert!(schedule.due(900_000, &devices[..1])[0].forced);

        let second = collector.run_cycle().await.unwrap();
        assert_eq!(second.collected, ["a"]);
        assert_eq!(second.failed, ["b"]);
        assert_eq!(clock.now_ms(), 120_000);
        assert_eq!(collector.scheduler.due_at(&devices[0]), 150_000);
        assert_eq!(collector.scheduler.due_at(&devices[1]), 240_000);
        assert_eq!(collector.scheduler.due_at(&devices[5]), 150_000);
    }

    struct CycleSource {
        vendor: Vendor,
        attempt: Arc<std::sync::atomic::AtomicUsize>,
        starts: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl Source for CycleSource {
        fn vendor(&self) -> Vendor {
            self.vendor
        }
        fn sections(&self, _: &Device) -> Vec<SectionSpec> {
            vec![SectionSpec {
                name: "config",
                command: "show".into(),
                class: Class::Configuration,
                format: Format::Text,
                volatile: &[],
                extracts: &[],
                keep: &[],
                optional: false,
            }]
        }
        fn fetch<'a>(
            &'a self,
            device: &'a Device,
            _: Timeouts,
        ) -> crate::BoxFuture<'a, Vec<RawSection>> {
            Box::pin(async move {
                let attempt = self.attempt.load(std::sync::atomic::Ordering::Relaxed);
                self.starts.lock().unwrap().push(device.id.clone());
                if device.id == "a" {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    self.starts.lock().unwrap().push("finished a".into());
                }
                assert!(device.id != "b" || attempt != 2, "synthetic fetch failure");
                vec![RawSection {
                    spec: self.sections(device).remove(0),
                    result: Ok(format!("cycle {attempt}").into_bytes()),
                }]
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_fetch_preserves_head_and_retries_every_requested_device() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        let mut third = vyos("c");
        third.vendor = Vendor::Nxos;
        let mut collector = Collector::new(
            store,
            Box::new(vec![vyos("a"), vyos("b"), third]),
            Schedule::default(),
            Limits {
                devices: 3,
                per_vendor: 1,
                channel: 1,
                ..Limits::default()
            },
            Arc::new(TokioClock::new(0)),
        )
        .unwrap();
        let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
        for vendor in [Vendor::Vyos, Vendor::Nxos] {
            collector = collector.with_source(Arc::new(CycleSource {
                vendor,
                attempt: attempt.clone(),
                starts: starts.clone(),
            }));
        }
        let first = collector.run_cycle().await.unwrap();
        assert_eq!(first.collected, ["a", "b", "c"]);
        {
            let log = starts.lock().unwrap();
            let position = |name| log.iter().position(|v| v == name).unwrap();
            assert!(position("c") < position("finished a"));
            assert!(position("b") > position("finished a"));
        }
        let saved = collector.store().latest().unwrap();
        attempt.store(2, std::sync::atomic::Ordering::Relaxed);
        collector.request(first.collected);
        assert!(matches!(
            collector.run_cycle().await,
            Err(CollectError::Stage(_))
        ));
        assert_eq!(collector.store().latest().unwrap(), saved);
        attempt.store(3, std::sync::atomic::Ordering::Relaxed);
        let retry = collector.run_cycle().await.unwrap();
        assert_eq!(retry.due, 3);
        assert_eq!(retry.collected, ["a", "b", "c"]);
        let restored = collector.store().latest().unwrap().unwrap();
        for m in restored.devices.values() {
            assert_eq!(
                collector
                    .store()
                    .read_blob(&m.sections[0].blob.unwrap())
                    .unwrap(),
                b"cycle 3"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_retries_forced_work_without_publishing_a_partial_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut col = Collector::new(
            store,
            Box::new(vec![vyos("a"), vyos("b")]),
            Schedule::default(),
            Limits::default(),
            Arc::new(TokioClock::new(0)),
        )
        .unwrap()
        .with_source(Arc::new(CycleSource {
            vendor: Vendor::Vyos,
            attempt: attempt.clone(),
            starts: starts.clone(),
        }));
        let first = col.run_cycle().await.unwrap();
        col.request(first.collected);
        attempt.store(3, std::sync::atomic::Ordering::Relaxed);
        starts.lock().unwrap().clear();
        // Cross the snapshot's one-second publication boundary first.
        tokio::time::advance(Duration::from_secs(2)).await;
        // One fetch can finish. The other sleeps for 100 ms.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), col.run_cycle())
                .await
                .is_err()
        );
        assert_eq!(starts.lock().unwrap().len(), 2);
        assert_eq!(col.store().head().unwrap(), first.snapshot);
        attempt.store(4, std::sync::atomic::Ordering::Relaxed);
        let recovered = col.run_cycle().await.unwrap();
        assert_eq!(recovered.collected, ["a", "b"]);
        let snapshot = col.store().latest().unwrap().unwrap();
        assert_eq!(snapshot.manifest.parent, first.snapshot);
        for manifest in snapshot.devices.values() {
            assert_eq!(
                col.store()
                    .read_blob(&manifest.sections[0].blob.unwrap())
                    .unwrap(),
                b"cycle 4"
            );
        }
    }

    #[tokio::test]
    async fn a_closed_stage_and_a_cancelled_worker_are_errors() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let dir = tempfile::tempdir().unwrap();
        let closed = fetch_stage(
            [Due {
                device: vyos("a"),
                forced: true,
            }],
            tx,
            BTreeMap::new(),
            Limits::default(),
            Arc::new(BTreeMap::new()),
            Arc::new(TokioClock::new(0)),
            budget(&dir, QUEUE_BYTES),
        )
        .await;
        assert!(matches!(closed, Err(CollectError::Stage(_))));
        let task = tokio::spawn(std::future::pending::<()>());
        task.abort();
        assert!(matches!(
            worker_error(task.await.unwrap_err()),
            CollectError::Stage(_)
        ));
        let panicked = tokio::spawn(async { panic!("synthetic process failure") });
        assert!(matches!(
            worker_error(panicked.await.unwrap_err()),
            CollectError::Stage(_)
        ));
    }

    #[test]
    fn the_writer_requires_approval_and_exactly_one_valid_result_per_job() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        let stage =
            |items: &[&str], approval: Option<Result<(), CollectError>>, invalid_table: bool| {
                let (tx, rx) = mpsc::channel(3);
                let (approve, approved) = tokio::sync::oneshot::channel();
                for id in items {
                    let mut result = Classified {
                        device: vyos(id),
                        collected_at: 1,
                        sections: Vec::new(),
                        blobs: Vec::new(),
                        tables: BTreeMap::new(),
                        changed: BTreeSet::new(),
                        failed: true,
                        extract_errors: Vec::new(),
                    };
                    if invalid_table {
                        result.tables.insert("absent-table".into(), Vec::new());
                    }
                    tx.blocking_send((
                        Ok(Pending::test_item(result)),
                        Attempt {
                            forced: true,
                            completed_at: 1,
                        },
                    ))
                    .unwrap();
                }
                drop(tx);
                if let Some(value) = approval {
                    approve.send(value).unwrap();
                } else {
                    drop(approve);
                }
                store_stage(
                    rx,
                    BTreeMap::from([("a".into(), true), ("b".into(), true)]),
                    approved,
                    &store,
                    None,
                    1000,
                    &BTreeSet::from(["a".into(), "b".into()]),
                    BTreeMap::new(),
                    None,
                    false,
                    None,
                    None,
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                )
            };
        let both = ["a", "b"];
        assert!(stage(&["a"], Some(Ok(())), false).is_err());
        assert!(stage(&["a", "a"], Some(Ok(())), false).is_err());
        assert!(stage(&["a", "c"], Some(Ok(())), false).is_err());
        assert!(stage(&both, None, false).is_err());
        assert!(
            stage(
                &both,
                Some(Err(CollectError::Stage("worker failed".into()))),
                false
            )
            .is_err()
        );
        assert!(matches!(
            stage(&both, Some(Ok(())), true),
            Err(CollectError::Store(_))
        ));
        assert_eq!(store.head().unwrap(), None);
        let committed = stage(&["b", "a"], Some(Ok(())), false).unwrap();
        assert_eq!(
            committed
                .results
                .iter()
                .map(|r| r.device.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(store.latest().unwrap().is_some());
    }

    #[tokio::test]
    async fn duplicate_inventory_ids_never_schedule_or_publish() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        let mut col = Collector::new(
            store,
            Box::new(vec![vyos("a"), vyos("a")]),
            Schedule::default(),
            Limits::default(),
            Arc::new(TokioClock::new(0)),
        )
        .unwrap();
        assert!(matches!(
            col.run_cycle().await,
            Err(CollectError::Inventory(_))
        ));
        assert!(col.store().head().unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_site_only_edit_keeps_the_ssh_schedule_and_capture() {
        let dir = tempfile::tempdir().unwrap();
        let keys = || rsim_store::Keys::new([1; 32], [2; 32]);
        let store = Store::open(dir.path(), keys()).unwrap();
        let t = Arc::new(FakeTransport::new(Duration::ZERO));
        t.reply("r1", "show", Ok(b"config".to_vec()));
        let mut device = vyos("r1");
        let mut collector = Collector::new(
            store,
            Box::new(vec![device.clone()]),
            Schedule {
                spread: false,
                ..Schedule::default()
            },
            Limits::default(),
            Arc::new(TokioClock::new(0)),
        )
        .unwrap()
        .with_source(Arc::new(OneSection(t)));
        collector.run_cycle().await.unwrap();
        let first = collector.store().latest().unwrap().unwrap();
        device.site = Some("fra-1".into());
        collector.reconfigure(Box::new(vec![device]), vec![], BTreeMap::new());
        assert_eq!(collector.run_cycle().await.unwrap().due, 0);
        let next = Store::open_read(dir.path(), keys())
            .unwrap()
            .latest()
            .unwrap()
            .unwrap();
        assert_eq!(next.manifest.sites["r1"], "fra-1");
        assert_eq!(next.devices, first.devices);
    }

    #[tokio::test(start_paused = true)]
    async fn bgp_request_mode_survives_without_peer_commands() {
        use crate::CaptureBgp;
        use rsim_ingest::bgp_routes::Capture as RouteCapture;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        let transport = Arc::new(FakeTransport::new(Duration::ZERO));
        let modes = [CaptureBgp::Off, CaptureBgp::Sessions, CaptureBgp::All];
        let devices = modes.map(|mode| {
            let mut device = vyos(mode.name());
            device.capture_bgp = mode;
            transport.reply(mode.name(), "show", Ok(b"{}".to_vec()));
            device
        });
        let mut collector = Collector::new(
            store,
            Box::new(devices.to_vec()),
            Schedule {
                spread: false,
                ..Schedule::default()
            },
            Limits::default(),
            Arc::new(TokioClock::new(1_795_420_800_000)),
        )
        .unwrap()
        .with_source(Arc::new(OneSection(transport)));
        let cycle = collector.run_cycle().await.unwrap().snapshot.unwrap();
        let store = collector.store();
        let snapshot = store.snapshot(cycle).unwrap();
        let estate = rsim_ingest::estate::build(store, &snapshot).unwrap();
        for mode in modes {
            let manifest = &snapshot.devices[mode.name()];
            assert!(manifest.section("bgp_routes").is_none());
            assert_eq!(
                serde_json::to_value(manifest).unwrap()["capture_bgp"],
                mode.name()
            );
            let coverage = &estate.bgp_coverage[mode.name()];
            assert_eq!(coverage.requested, Some(mode));
            assert_eq!(coverage.cycle, Some(cycle));
            assert_eq!(coverage.collected_at, None);
            assert!(coverage.commands.is_empty());
            let expected = match mode {
                CaptureBgp::Off => RouteCapture::Off,
                CaptureBgp::Sessions => RouteCapture::SessionsOnly,
                CaptureBgp::All => RouteCapture::NotRequested,
            };
            assert_eq!(coverage.capture, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_manual_device_is_collected_only_on_a_request() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        let t = Arc::new(FakeTransport::new(Duration::ZERO));
        for id in ["auto1", "manual1"] {
            t.reply(id, "show", Ok(b"config".to_vec()));
        }
        let mut c = Collector::new(
            store,
            Box::new(vec![vyos("auto1"), vyos("manual1")]),
            Schedule {
                spread: false,
                ..Schedule::default()
            },
            Limits::default(),
            Arc::new(TokioClock::new(1_795_420_800_000)),
        )
        .unwrap()
        .with_source(Arc::new(OneSection(t.clone())));
        c.set_manual(BTreeSet::from(["manual1".to_string()]));
        let devices =
            |t: &FakeTransport| -> Vec<String> { t.log().into_iter().map(|(d, _)| d).collect() };

        let r = c.run_cycle().await.unwrap();
        assert_eq!(r.due, 1);
        assert_eq!(devices(&t), ["auto1"]);
        let now = c.now_ms();
        assert!(c.next_wake(now) > now);

        c.request(["manual1".to_string()]);
        assert_eq!(c.next_wake(now), now);
        tokio::time::advance(Duration::from_secs(1)).await;
        t.clear_log();
        let r = c.run_cycle().await.unwrap();
        assert_eq!(r.due, 1);
        assert_eq!(devices(&t), ["manual1"]);
        let now = c.now_ms();
        assert!(c.next_wake(now) > now);

        // The request is used once.
        tokio::time::advance(Duration::from_secs(1)).await;
        t.clear_log();
        let r = c.run_cycle().await.unwrap();
        assert_eq!(r.due, 0);
        assert!(devices(&t).is_empty());
    }

    /// 5 sections, read one after the other, each in 2 s.
    struct SlowSerial;

    impl Source for SlowSerial {
        fn vendor(&self) -> Vendor {
            Vendor::Vyos
        }
        fn sections(&self, _: &Device) -> Vec<SectionSpec> {
            ["s0", "s1", "s2", "s3", "s4"]
                .into_iter()
                .map(|name| SectionSpec {
                    name,
                    command: format!("show {name}"),
                    class: Class::Observation,
                    format: Format::Text,
                    volatile: &[],
                    extracts: &[],
                    keep: &[],
                    optional: false,
                })
                .collect()
        }
        fn fetch<'a>(
            &'a self,
            device: &'a Device,
            timeouts: Timeouts,
        ) -> crate::BoxFuture<'a, Vec<RawSection>> {
            Box::pin(crate::fetch_sections(
                self.sections(device),
                timeouts,
                true,
                |c| {
                    Box::pin(async move {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        Ok(c.into_bytes())
                    })
                },
            ))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_device_timeout_keeps_the_sections_that_were_read() {
        let mut sources: BTreeMap<Vendor, Arc<dyn Source>> = BTreeMap::new();
        sources.insert(Vendor::Vyos, Arc::new(SlowSerial));
        let limits = Limits {
            section_timeout: Duration::from_secs(20),
            device_timeout: Duration::from_secs(5),
            ..Limits::default()
        };
        let mut jobs = Vec::new();
        let (out_tx, mut out_rx) = mpsc::channel(1);
        jobs.push(Due {
            device: Device {
                id: "r1".into(),
                vendor: Vendor::Vyos,
                address: "192.0.2.1".into(),
                credential: "lab".into(),
                site: None,
                capture_bgp: Default::default(),
                route: Default::default(),
                interval: crate::DEFAULT_INTERVAL,
            },
            forced: false,
        });
        let start = tokio::time::Instant::now();
        let dir = tempfile::tempdir().unwrap();
        let stage = tokio::spawn(fetch_stage(
            jobs,
            out_tx,
            sources,
            limits,
            Arc::new(BTreeMap::new()),
            Arc::new(TokioClock::new(0)),
            budget(&dir, QUEUE_BYTES),
        ));
        let (capture, _) = out_rx.recv().await.unwrap();
        stage.await.unwrap().unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        let results: Vec<_> = capture
            .value
            .sections
            .iter()
            .map(|s| s.result.clone())
            .collect();
        let not_sent = Err(TransportError::Connect(
            "not sent: the time of the device ended".into(),
        ));
        assert_eq!(
            results,
            [
                Ok(b"show s0".to_vec()),
                Ok(b"show s1".to_vec()),
                Err(TransportError::Timeout),
                not_sent.clone(),
                not_sent,
            ]
        );
        assert!(!capture.value.failed());
    }

    #[tokio::test]
    async fn reconfigure_resets_backoff_when_device_connection_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), rsim_store::Keys::new([1; 32], [2; 32])).unwrap();
        let d1 = vyos("r1");
        let mut c = Collector::new(
            store,
            Box::new(vec![d1.clone()]),
            Schedule::default(),
            Limits::default(),
            Arc::new(TokioClock::new(1_000)),
        )
        .unwrap();
        c.scheduler.record("r1", 1_000, true, true);
        assert_eq!(c.scheduler().failures("r1"), 1);

        c.reconfigure(Box::new(vec![d1.clone()]), vec![], BTreeMap::new());
        assert_eq!(c.scheduler().failures("r1"), 1);

        let mut changed = d1;
        changed.address = "192.0.2.2".into();
        c.reconfigure(Box::new(vec![changed]), vec![], BTreeMap::new());
        assert_eq!(c.scheduler().failures("r1"), 0);
    }
}
