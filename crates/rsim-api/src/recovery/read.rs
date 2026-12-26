//! Use the same verified preload, selector, point evaluator and table reader
//! as the protected API. No alternate query path for older snapshots.
use super::{Controls, Digest, Fault, Result, sha256};
use crate::twins::{Error, Ready};
use aws_lc_rs::digest::{Context, SHA256};
use rsim_cli::{commands::protected, tables};
use rsim_contract::twin::snapshot_name;
use rsim_store::immutable::{Access, Store, Trust};
use std::sync::Arc;

pub(super) fn fault(error: Error) -> Fault {
    match error {
        Error::Busy => Fault::Limited,
        Error::Service(fault) if fault.http_status() >= 500 || fault == Fault::Limited => fault,
        _ => Fault::Integrity,
    }
}

pub(super) fn preload<A: Access + Send + Sync + 'static>(
    store: Arc<Store>,
    reader: Arc<A>,
    trust: Trust,
    c: &Controls,
    registry: u64,
) -> Result<Ready> {
    let (counter, digest) = (c.publication_counter, c.publication_digest);
    let source = store.clone();
    let access = reader.clone();
    let reopen = move || {
        let graph = source.verify(&trust, access.as_ref(), counter, digest)?;
        if graph.descriptor().record().registry_revision != registry {
            return Err(Error::Service(Fault::Integrity));
        }
        Ok(graph)
    };
    {
        let graph = Arc::new(reopen().map_err(fault)?);
        if graph.snapshots().count() as u64 != c.history_count
            || graph
                .snapshots()
                .rev()
                .zip(&c.answers)
                .any(|((s, _), a)| s.cycle != a.cycle || s.time_ms != a.time_ms)
        {
            return Err(Fault::Integrity);
        }
        // Check older retained history one build at a time. No third slot,
        // table cache or query capability survives the iteration.
        for (snapshot, _) in graph.snapshots().rev().skip(2) {
            let loaded =
                protected::load(store.clone(), graph.clone(), reader.clone(), snapshot.cycle)
                    .map_err(|e| fault(e.into()))?;
            if loaded.identity.id != snapshot_name(snapshot.time_ms) {
                return Err(Fault::Integrity);
            }
        }
    }
    let ready = Ready::build(reopen, |graph, cycle| {
        protected::load(store.clone(), graph, reader.clone(), cycle)
    })
    .map_err(fault)?;
    let status = ready.slots.status();
    if status.stale
        || status.current != status.newest
        || status.current != c.answers.first().map(|a| snapshot_name(a.time_ms))
        || status.previous != c.answers.get(1).map(|a| snapshot_name(a.time_ms))
    {
        return Err(Fault::Integrity);
    }
    Ok(ready)
}

#[derive(Clone, Copy)]
pub(super) enum Request {
    Status,
    Empty,
    Point(usize, bool),
    Older,
}

pub(super) fn requests(c: &Controls) -> Vec<Request> {
    let mut list = vec![Request::Status];
    if c.answers.is_empty() {
        list.push(Request::Empty);
    }
    for i in 0..c.answers.len() {
        list.push(Request::Point(i, false));
        list.push(Request::Point(i, true));
    }
    if c.history_count > 2 {
        list.push(Request::Older);
    }
    list
}

pub(super) struct Outcome {
    pub status: u16,
    pub digest: Digest,
}

// Stream the same serialized response into the receipt without retaining
// a second copy, logging any output or releasing it to the caller.
struct Body(Context);

impl std::io::Write for Body {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Outcome {
    fn success(value: &impl serde::Serialize) -> Result<Self> {
        let mut body = Body(Context::new(&SHA256));
        serde_json::to_writer(&mut body, value).map_err(|_| Fault::Integrity)?;
        let mut digest = [0; 32];
        digest.copy_from_slice(body.0.finish().as_ref());
        Ok(Self {
            status: 200,
            digest,
        })
    }

    fn failure(error: Error) -> Self {
        let status = error.http_status();
        Self {
            status,
            digest: sha256(&status.to_be_bytes()),
        }
    }

    pub fn chain(&self, before: Digest) -> Digest {
        sha256(&[&before[..], &self.status.to_be_bytes(), &self.digest].concat())
    }
}

impl Request {
    pub fn run(self, ready: &Ready, c: &Controls) -> Result<Outcome> {
        let graph = ready.verify().map_err(fault)?;
        let slots = &ready.slots;
        let (index, neighbor) = match self {
            Self::Status => return Outcome::success(&slots.status()),
            Self::Empty => {
                return match slots.point(&graph, None, &c.input(false)?) {
                    Err(e @ Error::NoSnapshot) => Ok(Outcome::failure(e)),
                    _ => Err(Fault::Integrity),
                };
            }
            Self::Older => {
                let (s, _) = graph.snapshots().rev().nth(2).ok_or(Fault::Integrity)?;
                return match slots.point(&graph, Some(&snapshot_name(s.time_ms)), &c.input(false)?)
                {
                    Err(e @ Error::Service(Fault::ReplacedSnapshot)) => Ok(Outcome::failure(e)),
                    _ => Err(Fault::Integrity),
                };
            }
            Self::Point(index, neighbor) => (index, neighbor),
        };
        let expected = c.answers.get(index).ok_or(Fault::Integrity)?;
        let name = snapshot_name(expected.time_ms);
        let point = slots
            .point(&graph, Some(&name), &c.input(neighbor)?)
            .map_err(fault)?;
        if point.served != name || point.stale {
            return Err(Fault::Integrity);
        }
        let [branch] = point.answer.answer.branches.as_slice() else {
            return Err(Fault::Integrity);
        };
        if neighbor {
            if branch.verdict.kind != "deliver" {
                return Err(Fault::Integrity);
            }
        } else {
            let twin = &slots.select(Some(&name)).map_err(fault)?.value;
            let source = twin.source.as_ref().ok_or(Fault::Integrity)?;
            let blob = source
                .snapshot
                .devices
                .get(&c.device)
                .and_then(|device| device.section(&c.section))
                .and_then(|section| section.blob)
                .ok_or(Fault::Integrity)?;
            let file = format!("{}/{}@{:.12}", c.device, c.section, blob.to_string());
            let matches = branch
                .steps
                .iter()
                .flat_map(|step| &step.provenance)
                .any(|span| {
                    span.file == file
                        && span.first_line == expected.line
                        && span.last_line == expected.line
                });
            let rows = tables::collected_mtu(twin).map_err(|_| Fault::Integrity)?;
            let mtu = rows
                .get(&(c.device.clone(), c.interface.clone()))
                .and_then(|row| row.0);
            if branch.verdict.kind != expected.verdict.name()
                || !matches
                || mtu != Some(expected.mtu)
            {
                return Err(Fault::Integrity);
            }
        }
        Outcome::success(&point)
    }
}
