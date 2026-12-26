//! Protected twins for the API. Only authorized query results leave this
//! facade. No reader, frame or mutable scenario cache crosses a publication.

use rsim_cli::commands::{
    self, Loaded,
    protected::{self, LoadError},
};
use rsim_contract::json::PathAnswerOut;
use rsim_inventory::{
    installation::{QueryAction, QueryPermit, QueryTarget},
    lease::Lease,
    publication::{PinKind, PinnedGraph},
    security::Fault,
};
use rsim_store::immutable::{self, Access, StagedGraph, Store};
use serde::Serialize;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::watch;

#[cfg(test)]
pub(crate) mod estate;
mod gate;
pub(crate) mod operations;
pub(crate) mod slots;
#[cfg(test)]
mod tests;

use gate::Gate;
use slots::Slots;

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Service(Fault),
    Busy,
    NoSnapshot,
    InvalidQuery,
    Build,
}

impl Error {
    fn retires_reader(self) -> bool {
        matches!(self, Self::Service(fault) if fault.http_status() >= 500 || fault == Fault::Limited)
    }

    pub fn http_status(self) -> u16 {
        match self {
            Self::Service(fault) => fault.http_status(),
            Self::Busy => Fault::Limited.http_status(),
            Self::NoSnapshot => 404,
            Self::InvalidQuery => 422,
            Self::Build => 503,
        }
    }
}

fn unavailable<T>(_: T) -> Error {
    Error::Service(Fault::Authority)
}

impl From<immutable::Error> for Error {
    fn from(error: immutable::Error) -> Self {
        match error {
            immutable::Error::Integrity => Self::Service(Fault::Integrity),
            immutable::Error::Capacity => Self::Busy,
            immutable::Error::Limit => Self::Service(Fault::Limited),
            _ => unavailable(error),
        }
    }
}

impl From<LoadError> for Error {
    fn from(error: LoadError) -> Self {
        match error {
            LoadError::Read(error) => error.into(),
            LoadError::Compilation | LoadError::Capacity => Self::Build,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Status {
    pub current: Option<String>,
    pub previous: Option<String>,
    pub newest: Option<String>,
    pub stale: bool,
}

#[derive(Serialize)]
pub struct Point {
    pub served: String,
    pub stale: bool,
    pub answer: PathAnswerOut,
}

pub(crate) struct Ready {
    pub(crate) slots: Slots<Arc<Loaded>>,
    references: Option<rsim_inventory::installation::ReferenceKey>,
    workspace: Option<rsim_inventory::installation::WorkspaceKey>,
    descriptor: rsim_store::codec::Digest,
    reopen: Box<dyn Fn() -> Result<StagedGraph> + Send + Sync>,
}

impl Ready {
    /// The public name can survive a rotation. Bind the pair to the exact
    /// signed publication too, including its registry digest and epochs.
    pub(crate) fn build(
        reopen: impl Fn() -> Result<StagedGraph> + Send + Sync + 'static,
        mut load: impl FnMut(Arc<StagedGraph>, u64) -> std::result::Result<Loaded, LoadError>,
    ) -> Result<Self> {
        let graph = Arc::new(reopen()?);
        let slots = Slots::build(graph.snapshots().copied(), |snapshot| {
            load(graph.clone(), snapshot.cycle).map(Arc::new)
        })?;
        let ready = Self {
            slots,
            references: None,
            workspace: None,
            descriptor: graph.descriptor().digest(),
            reopen: Box::new(reopen),
        };
        // Repeat verification after compilation, including on a stale fallback.
        ready.verify()?;
        Ok(ready)
    }

    pub(crate) fn verify(&self) -> Result<StagedGraph> {
        let graph = (self.reopen)()?;
        if graph.descriptor().digest() != self.descriptor {
            return Err(Error::Service(Fault::Integrity));
        }
        Ok(graph)
    }
}

struct Entry {
    lease: Lease,
    retired: watch::Sender<bool>,
    ready: OnceLock<Ready>,
}

impl Entry {
    fn check(&self) -> Result<()> {
        self.lease.check().map_err(Error::Service)?;
        if *self.retired.borrow() {
            return Err(Error::Service(Fault::Authority));
        }
        Ok(())
    }

    fn matches(&self, permit: &QueryPermit) -> bool {
        let request = permit.lease();
        self.lease.tuple() == request.tuple()
            && self.lease.tuple().publication == permit.graph()
            && self.lease.service() == request.service()
            && self.lease.instance() == request.instance()
            && self.lease.boot() == request.boot()
            && self.lease.key() == request.key()
    }
}

/// Keep the build pin alive through the last write. The request's own
/// authority is checked separately by the release permit.
pub(crate) struct Output(Arc<Entry>);

impl Output {
    pub(crate) fn check(&self) -> Result<()> {
        self.0.check()
    }
}

type Active = Arc<Mutex<Option<Arc<Entry>>>>;

/// A dropped or failed build cannot leave a partial pair or replace a newer build.
struct Pending<'a> {
    owner: &'a Twins,
    entry: Arc<Entry>,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.entry.ready.get().is_none() {
            self.owner.retire(Some(&self.entry));
        }
    }
}

#[derive(Default)]
pub struct Twins {
    active: Active,
}

impl Twins {
    fn retire(&self, expected: Option<&Arc<Entry>>) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = &*active
            && expected.is_none_or(|entry| Arc::ptr_eq(old, entry))
        {
            old.retired.send_replace(true);
            let discard = active.take();
            drop(active);
            drop(discard);
        }
    }

    pub(crate) fn ready_for(&self, lease: &Lease) -> bool {
        self.active.lock().ok().is_some_and(|active| {
            active.as_ref().is_some_and(|entry| {
                entry.ready.get().is_some()
                    && entry.lease.lease_id() == lease.lease_id()
                    && entry.lease.tuple() == lease.tuple()
                    && entry.lease.key() == lease.key()
                    && entry.check().is_ok()
            })
        })
    }

    pub fn invalidate(&self) {
        self.retire(None);
    }

    fn begin(&self, lease: Lease) -> Result<Pending<'_>> {
        let (retired, mut closed) = watch::channel(false);
        let entry = Arc::new(Entry {
            lease: lease.clone(),
            retired,
            ready: OnceLock::new(),
        });
        let old = {
            let mut active = self.active.lock().map_err(unavailable)?;
            let old = active.replace(entry.clone());
            if let Some(old) = &old {
                old.retired.send_replace(true);
            }
            old
        };
        drop(old);
        let owner = Arc::downgrade(&self.active);
        let held = Arc::downgrade(&entry);
        tokio::spawn(async move {
            tokio::select! {
                _ = closed.changed() => {}
                _ = lease.cancelled() => {
                    if let (Some(active), Some(held)) = (owner.upgrade(), held.upgrade()) {
                        Twins { active }.retire(Some(&held));
                    }
                }
            }
        });
        Ok(Pending { owner: self, entry })
    }

    /// Build the newest two retained snapshots, starting with the older one.
    /// The configured access object checks its grants on every key operation.
    pub async fn preload<A: Access + Send + Sync + 'static>(
        &self,
        pin: PinnedGraph,
        store: Arc<Store>,
        access: Arc<A>,
    ) -> Result<Status> {
        let pending = self.begin(pin.lease().clone())?;
        let entry = &pending.entry;
        entry.check()?;
        if !matches!(pin.kind(), PinKind::Read | PinKind::Build)
            || pin.lease().service() != "rsim_api"
            || pin.descriptor().digest() != pin.lease().tuple().publication.digest.0
        {
            return Err(Error::Service(Fault::Forbidden));
        }
        let gate = Arc::new(Gate {
            pin,
            access,
            retired: entry.retired.subscribe(),
        });
        let mut closed = gate.retired.clone();
        let task = tokio::task::spawn_blocking(move || {
            let source = store.clone();
            let access = gate.clone();
            let references = rsim_inventory::installation::ReferenceKey::derive(gate.naming_key()?);
            let workspace = rsim_inventory::installation::WorkspaceKey::derive(gate.naming_key()?);
            let mut ready = Ready::build(
                move || gate.verify(&store).map_err(Error::from),
                |graph, cycle| protected::load(source.clone(), graph, access.clone(), cycle),
            )?;
            ready.references = Some(references);
            ready.workspace = Some(workspace);
            Ok::<_, Error>(ready)
        });
        let ready = tokio::select! {
            _ = entry.lease.cancelled() => return Err(Error::Service(Fault::Authority)),
            _ = closed.changed() => return Err(Error::Service(Fault::Authority)),
            result = task => result.map_err(unavailable)??,
        };
        let status = ready.slots.status();
        let active = self.active.lock().map_err(unavailable)?;
        if !active.as_ref().is_some_and(|held| Arc::ptr_eq(held, entry)) {
            return Err(Error::Service(Fault::Authority));
        }
        entry.check()?;
        entry.ready.set(ready).map_err(unavailable)?;
        Ok(status)
    }

    pub(crate) fn output(&self, permit: &QueryPermit) -> Result<Output> {
        permit.check().map_err(Error::Service)?;
        let entry = self
            .active
            .lock()
            .map_err(unavailable)?
            .clone()
            .ok_or(Error::Service(Fault::Authority))?;
        if entry.ready.get().is_none() || !entry.matches(permit) {
            return Err(Error::Service(Fault::Authority));
        }
        if let Err(error) = entry.check() {
            self.retire(Some(&entry));
            return Err(error);
        }
        Ok(Output(entry))
    }

    async fn read<T: Send + 'static>(
        &self,
        permit: &QueryPermit,
        run: impl FnOnce(&Ready, &StagedGraph) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let entry = self.output(permit)?.0;
        let result = async {
            permit.check().map_err(Error::Service)?;
            entry.check()?;
            permit.revalidate().await.map_err(Error::Service)?;
            entry.check()?;
            let held = entry.clone();
            let request = permit.lease().clone();
            let mut closed = entry.retired.subscribe();
            let task = tokio::task::spawn_blocking(move || {
                held.check()?;
                let ready = held.ready.get().ok_or(Error::Service(Fault::Authority))?;
                let graph = ready.verify()?;
                request.check().map_err(Error::Service)?;
                held.check()?;
                let value = run(ready, &graph)?;
                held.check()?;
                request.check().map_err(Error::Service)?;
                Ok(value)
            });
            let output: Result<T> = tokio::select! {
                _ = closed.changed() => return Err(Error::Service(Fault::Authority)),
                _ = entry.lease.cancelled() => return Err(Error::Service(Fault::Authority)),
                _ = permit.lease().cancelled() => return Err(Error::Service(Fault::Authority)),
                result = task => result.map_err(unavailable)?,
            };
            // Evict after a protected read failure even if authorization
            // also changes while the failed operation is in flight.
            if matches!(output, Err(error) if error.retires_reader()) {
                return output;
            }
            permit.revalidate().await.map_err(Error::Service)?;
            entry.check()?;
            output
        }
        .await;
        if matches!(result, Err(error) if error.retires_reader()) {
            self.retire(Some(&entry));
        }
        result
    }

    pub async fn status(&self, permit: &QueryPermit) -> Result<Status> {
        let target = QueryTarget::new(QueryAction::Status, None, &[]).map_err(Error::Service)?;
        if permit.target() != &target {
            return Err(Error::Service(Fault::Forbidden));
        }
        self.read(permit, |ready, _| Ok(ready.slots.status())).await
    }

    pub async fn point(&self, permit: &QueryPermit, body: &[u8]) -> Result<Point> {
        let name = permit.target().snapshot();
        let target = QueryTarget::new(QueryAction::Point, name, body).map_err(Error::Service)?;
        if permit.target() != &target {
            return Err(Error::Service(Fault::Forbidden));
        }
        let name = name.map(str::to_owned);
        let mut args: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(body).map_err(|_| Error::InvalidQuery)?;
        args.insert("topology".into(), "store".into());
        let input = rsim_cli::args::query(&args, &[]).map_err(|_| Error::InvalidQuery)?;
        self.read(permit, move |ready, graph| {
            ready.slots.point(graph, name.as_deref(), &input)
        })
        .await
    }
}

impl<T: std::borrow::Borrow<Loaded>> Slots<T> {
    pub(crate) fn point(
        &self,
        graph: &StagedGraph,
        name: Option<&str>,
        input: &rsim_cli::QueryInput,
    ) -> Result<Point> {
        let slot = self.select(name)?;
        if !graph
            .snapshots()
            .any(|(_, reference)| *reference == slot.manifest)
            || slot.name != slot.value.borrow().identity.id
        {
            return Err(Error::Service(Fault::Integrity));
        }
        let answer = commands::path(input, slot.value.borrow()).map_err(|e| match e.code {
            rsim_cli::ErrorCode::UnknownIngress | rsim_cli::ErrorCode::InvalidQuery => {
                Error::InvalidQuery
            }
            rsim_cli::ErrorCode::Store => Error::Service(Fault::Authority),
            _ => Error::Build,
        })?;
        Ok(Point {
            served: slot.name.clone(),
            stale: self.status().stale,
            answer,
        })
    }
}
