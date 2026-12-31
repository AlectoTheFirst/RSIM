//! A device-local clock comparison cannot see the other end of an
//! adjacency. Hold only pending external observations until every device
//! has been classified. Use a single anonymous encrypted queue for those
//! responses and any simultaneous table updates. The normal row writer
//! consumes each staged batch exactly once.

use rsim_store::{QueuedBytes, Store, StoreError};
use tokio::sync::mpsc;

use crate::ospf::peers::Observations;

use super::{Attempt, Classified, Pending};

pub(super) fn receive(
    rx: &mut mpsc::Receiver<(Result<Pending<Classified>, StoreError>, Attempt)>,
    store: &Store,
    mut ages: Observations,
    mut accept: impl FnMut(Classified, Attempt, Option<&mut QueuedBytes>) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let mut held = Vec::new();
    let mut current = None;
    let mut next = || -> Result<Option<Vec<u8>>, StoreError> {
        loop {
            if let Some((blocks, _)) = &mut current
                && let Some(bytes) = Iterator::next(blocks)
            {
                return Result::map(bytes, Some);
            }
            // Release the previous permit before waiting for a producer.
            drop(current.take());
            let Some((input, attempt)) = rx.blocking_recv() else {
                return Ok(None);
            };
            let (mut value, mut staged, credits) = input?.into_parts();
            ages.observe(&value.device.id, &value.sections);
            if value.blobs.is_empty() {
                accept(value, attempt, staged.as_mut())?;
                continue;
            }
            for (index, bytes) in &mut value.blobs {
                if let Some(file) = &mut staged {
                    *bytes = file.read(store)?;
                }
                ages.defer(&value.device.id, &value.sections[*index], bytes)?;
            }
            let mut rows = value.tables.values().map(Vec::len).sum::<usize>();
            let count = if staged.is_some() {
                value.blobs.len()
            } else {
                usize::MAX
            };
            let queued = std::iter::from_fn(move || {
                if rows == 0 {
                    return None;
                }
                let block = staged.as_mut()?.read(store);
                if block.as_ref().is_ok_and(Vec::is_empty) {
                    rows -= 1;
                }
                Some(block)
            });
            let blocks = value.take_blocks().take(count).chain(queued);
            current = Some((blocks, credits));
            held.push((value, attempt));
        }
    };
    let mut blocks = std::iter::from_fn(|| next().transpose()).peekable();
    if blocks.peek().is_none() {
        return Ok(());
    }
    let mut file = store.stage_bytes(blocks)?;
    let changed = ages.changed(store)?;
    for (mut value, attempt) in held {
        for (index, _) in std::mem::take(&mut value.blobs) {
            let bytes = file.read(store)?;
            let entry = &mut value.sections[index];
            if changed.contains(&(value.device.id.clone(), entry.name.clone())) {
                entry.blob = Some(store.put_blob(&bytes)?);
                entry.collected_at = Some(value.collected_at);
                value.changed.insert(entry.class);
            }
        }
        accept(value, attempt, Some(&mut file))?;
    }
    Ok(())
}
