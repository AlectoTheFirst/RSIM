//! Both slots come from one verified history and become visible together.
use super::{Error, Result, Status};
use rsim_cli::commands::protected::LoadError;
use rsim_contract::twin::snapshot_name;
use rsim_inventory::security::Fault;
use rsim_store::codec::{Reference, Snapshot};
use std::collections::BTreeSet;

pub(crate) struct Slot<T> {
    pub name: String,
    pub manifest: Reference,
    pub value: T,
}

pub(crate) struct Slots<T> {
    current: Option<Slot<T>>,
    previous: Option<Slot<T>>,
    newest: Option<String>,
    retained: BTreeSet<String>,
}

impl<T> Slots<T> {
    pub fn build(
        history: impl DoubleEndedIterator<Item = (Snapshot, Reference)>,
        mut compile: impl FnMut(Snapshot) -> std::result::Result<T, LoadError>,
    ) -> Result<Self> {
        let mut history = history.rev();
        let latest = history.next();
        let older = history.next();
        let newest = latest.map(|(snapshot, _)| snapshot_name(snapshot.time_ms));
        let retained = history
            .map(|(snapshot, _)| snapshot_name(snapshot.time_ms))
            .collect();
        let mut build = |(snapshot, manifest): (Snapshot, Reference)| {
            compile(snapshot).map(|value| Slot {
                name: snapshot_name(snapshot.time_ms),
                manifest,
                value,
            })
        };
        let mut previous = older.map(&mut build).transpose()?;
        let current = match latest.map(build).transpose() {
            Ok(slot) => slot,
            Err(LoadError::Compilation | LoadError::Capacity) if previous.is_some() => {
                previous.take()
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            current,
            previous,
            newest,
            retained,
        })
    }

    pub fn status(&self) -> Status {
        let current = self.current.as_ref().map(|slot| slot.name.clone());
        Status {
            stale: current != self.newest,
            current,
            previous: self.previous.as_ref().map(|slot| slot.name.clone()),
            newest: self.newest.clone(),
        }
    }

    pub fn select(&self, name: Option<&str>) -> Result<&Slot<T>> {
        let current = self.current.as_ref().ok_or(Error::NoSnapshot)?;
        let Some(name) = name else { return Ok(current) };
        if current.name == name {
            return Ok(current);
        }
        if let Some(slot) = &self.previous
            && slot.name == name
        {
            return Ok(slot);
        }
        if self.newest.as_deref() == Some(name) {
            return Err(Error::Build);
        }
        if self.retained.contains(name) {
            return Err(Error::Service(Fault::ReplacedSnapshot));
        }
        Err(Error::Service(Fault::PrivateMiss))
    }
}
