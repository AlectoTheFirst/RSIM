//! Each handoff has a separate byte allowance. Never wait for more
//! credits while holding an uncharged reply or a partially acquired batch.
//! Completed producers that cannot fit stage their data before waiting.
use std::sync::Arc;

use rsim_store::{Cell, QueuedBytes, Row, Store, StoreError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{Capture, Classified, CollectError, worker_error};

pub(super) const QUEUE_BYTES: usize = 256 << 20;

#[derive(Clone)]
pub(super) struct Budget {
    store: Arc<Store>,
    credits: Arc<Semaphore>,
    limit: usize,
}

#[derive(Debug)]
pub(super) struct Pending<T> {
    pub(super) value: T,
    staged: Option<QueuedBytes>,
    permit: OwnedSemaphorePermit,
}

pub(super) trait Payload: Send + 'static {
    fn bytes(&self) -> usize;
    fn stage(&mut self, store: &Store) -> Result<QueuedBytes, StoreError>;
    #[cfg(test)]
    fn restore(&mut self, store: &Store, file: &mut QueuedBytes) -> Result<(), StoreError>;
}

impl Budget {
    pub(super) fn new(store: Arc<Store>, limit: usize) -> Self {
        Self {
            store,
            credits: Arc::new(Semaphore::new(limit)),
            limit,
        }
    }

    /// Check for downstream pressure before starting another device. This
    /// wait is outside the device's timeout.
    pub(super) async fn ready(&self) {
        drop(self.credits.acquire().await.expect("open queue"));
    }

    pub(super) async fn queue<T: Payload>(&self, mut value: T) -> Result<Pending<T>, CollectError> {
        let bytes = value.bytes();
        let weight = bytes.min(self.limit) as u32;
        if bytes <= self.limit
            && let Ok(permit) = self.credits.clone().try_acquire_many_owned(weight)
        {
            return Ok(Pending {
                value,
                staged: None,
                permit,
            });
        }
        let store = self.store.clone();
        let (value, staged) = tokio::task::spawn_blocking(move || {
            let staged = value.stage(&store)?;
            Ok::<_, StoreError>((value, staged))
        })
        .await
        .map_err(worker_error)??;
        // A payload larger than the queue stays on disk until the sole
        // consumer with all credits actually starts processing it.
        let permit = self
            .credits
            .clone()
            .acquire_many_owned(weight)
            .await
            .expect("open queue");
        Ok(Pending {
            value,
            staged: Some(staged),
            permit,
        })
    }
}

impl<T: Payload> Pending<T> {
    /// Hold the permit until the worker has finished with the payload.
    pub(super) fn into_parts(self) -> (T, Option<QueuedBytes>, OwnedSemaphorePermit) {
        (self.value, self.staged, self.permit)
    }

    #[cfg(test)]
    pub(super) fn open(mut self, store: &Store) -> Result<(T, OwnedSemaphorePermit), StoreError> {
        if let Some(mut file) = self.staged {
            self.value.restore(store, &mut file)?;
        }
        Ok((self.value, self.permit))
    }

    #[cfg(test)]
    pub(super) fn test_item(value: T) -> Self {
        Self {
            value,
            staged: None,
            permit: Arc::new(Semaphore::new(0))
                .try_acquire_many_owned(0)
                .unwrap(),
        }
    }
}

impl Payload for Capture {
    fn bytes(&self) -> usize {
        self.sections
            .iter()
            .filter_map(|s| s.result.as_ref().ok())
            .map(Vec::capacity)
            .sum()
    }

    fn stage(&mut self, store: &Store) -> Result<QueuedBytes, StoreError> {
        store.stage_bytes(
            self.sections
                .iter_mut()
                .filter_map(|s| s.result.as_mut().ok())
                .map(|bytes| Ok(std::mem::take(bytes))),
        )
    }

    #[cfg(test)]
    fn restore(&mut self, store: &Store, file: &mut QueuedBytes) -> Result<(), StoreError> {
        for bytes in self
            .sections
            .iter_mut()
            .filter_map(|s| s.result.as_mut().ok())
        {
            *bytes = file.read(store)?;
        }
        Ok(())
    }
}

impl Classified {
    // Leave only the manifest and contributor identities in memory.
    // Numbered raw observations precede any table batches in both queues.
    pub(super) fn take_blocks(
        &mut self,
    ) -> impl Iterator<Item = Result<Vec<u8>, StoreError>> + use<> {
        let blobs = self
            .blobs
            .iter_mut()
            .map(|(_, bytes)| std::mem::take(bytes))
            .collect::<Vec<_>>();
        let tables = self
            .tables
            .values_mut()
            .flatten()
            .map(|(_, rows)| std::mem::take(rows))
            .collect::<Vec<_>>();
        blobs
            .into_iter()
            .map(Ok)
            .chain(tables.into_iter().flat_map(|rows| {
                let mut rows = rows.into_iter();
                std::iter::from_fn(move || {
                    let batch: Vec<_> = rows.by_ref().take(1024).collect();
                    (!batch.is_empty())
                        .then(|| serde_json::to_vec(&batch).map_err(StoreError::from))
                })
                .chain(std::iter::once(Ok(Vec::new())))
            }))
    }
}

impl Payload for Classified {
    fn bytes(&self) -> usize {
        self.tables
            .values()
            .flatten()
            .map(|(_, rows)| {
                rows.capacity() * size_of::<Row>()
                    + rows
                        .iter()
                        .map(|r| {
                            r.capacity() * size_of::<Cell>()
                                + r.iter()
                                    .map(|cell| match cell {
                                        Cell::Str(s) => s.capacity(),
                                        _ => 0,
                                    })
                                    .sum::<usize>()
                        })
                        .sum::<usize>()
            })
            .sum::<usize>()
            + self
                .blobs
                .iter()
                .map(|(_, bytes)| bytes.capacity())
                .sum::<usize>()
    }

    fn stage(&mut self, store: &Store) -> Result<QueuedBytes, StoreError> {
        store.stage_bytes(self.take_blocks())
    }

    #[cfg(test)]
    fn restore(&mut self, store: &Store, file: &mut QueuedBytes) -> Result<(), StoreError> {
        for (_, bytes) in &mut self.blobs {
            *bytes = file.read(store)?;
        }
        for (_, rows) in self.tables.values_mut().flatten() {
            loop {
                let block = file.read(store)?;
                if block.is_empty() {
                    break;
                }
                rows.extend(serde_json::from_slice::<Vec<Row>>(&block)?);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Device, RawSection, SectionSpec, TransportError, Vendor};
    use rsim_store::{Class, Format, Keys};
    use std::collections::BTreeMap;

    fn capture(peers: usize, bytes: usize) -> Capture {
        let sections = (0..peers * 3)
            .map(|i| RawSection {
                spec: SectionSpec {
                    name: "bgp_routes",
                    command: format!("peer table {i}"),
                    class: Class::Observation,
                    format: Format::Text,
                    volatile: &[],
                    extracts: &[],
                    keep: &[],
                    optional: true,
                },
                result: if i == 1 {
                    Err(TransportError::Timeout)
                } else {
                    Ok(vec![b'A' + (i % 26) as u8; bytes])
                },
            })
            .collect();
        Capture {
            device: Device {
                id: "router".into(),
                vendor: Vendor::Vyos,
                address: "192.0.2.1".into(),
                credential: "lab".into(),
                site: None,
                capture_bgp: crate::CaptureBgp::All,
                route: Default::default(),
                interval: crate::DEFAULT_INTERVAL,
            },
            collected_at: 1,
            sections,
        }
    }

    #[tokio::test]
    async fn a_blocked_sink_holds_only_the_byte_budget_and_releases_it_after_work() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), Keys::new([1; 32], [2; 32])).unwrap());
        const LIMIT: usize = 64 * 1024;
        let raw = Budget::new(store.clone(), LIMIT);
        let rows = Budget::new(store.clone(), LIMIT);
        for peers in [1, 16, 64] {
            for bytes in [512, 16 * 1024] {
                let input = capture(peers, bytes);
                let payload = input.bytes();
                let pending = raw.queue(input).await.unwrap();
                assert_eq!(
                    raw.credits.available_permits(),
                    LIMIT.saturating_sub(payload)
                );
                let resident = pending.value.bytes();
                assert_eq!(resident, if payload > LIMIT { 0 } else { payload });
                eprintln!(
                    "peers={peers} bytes_per_table={bytes} payload={payload} queued={resident}"
                );
                let (input, permit) = pending.open(&store).unwrap();
                for (i, section) in input.sections.iter().enumerate() {
                    if i == 1 {
                        assert_eq!(section.result, Err(TransportError::Timeout));
                    } else {
                        assert_eq!(
                            section.result.as_ref().unwrap(),
                            &vec![b'A' + (i % 26) as u8; bytes]
                        );
                    }
                }
                let mut classified = crate::classify(store.keys(), &input, None, true, &|_| None);
                assert!(!classified.failed);
                assert_eq!(classified.blobs.len(), peers * 3 - 1);
                for (i, blob) in std::mem::take(&mut classified.blobs) {
                    assert_eq!(
                        classified.sections[i].blob,
                        Some(store.put_blob(&blob).unwrap())
                    );
                }
                drop(input);
                drop(permit);
                assert_eq!(raw.credits.available_permits(), LIMIT);

                let data = vec![
                    vec![
                        Cell::Str("eth0".into()),
                        Cell::Str("192.0.2.10".into()),
                        Cell::U64(100),
                        Cell::Bool(true),
                        Cell::Null
                    ];
                    1025
                ];
                classified.tables = BTreeMap::from([(
                    "neighbours".into(),
                    vec![(0, data.clone()), (2, Vec::new())],
                )]);
                let held = rows.queue(classified).await.unwrap();
                assert_eq!(held.value.bytes(), 0);
                assert_eq!(rows.credits.available_permits(), 0);
                let blocked = rows.ready();
                tokio::pin!(blocked);
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(blocked.as_mut().poll(&mut cx).is_pending());
                let (classified, permit) = held.open(&store).unwrap();
                assert_eq!(
                    classified.tables["neighbours"],
                    [(0, data), (2, Vec::new())]
                );
                assert!(blocked.as_mut().poll(&mut cx).is_pending());
                drop(classified);
                drop(permit);
                blocked.await;
                assert_eq!(rows.credits.available_permits(), LIMIT);
            }
        }
        let held = raw.queue(capture(1, 32 * 1024)).await.unwrap();
        assert_eq!(raw.credits.available_permits(), 0);
        let waiter = tokio::spawn({
            let raw = raw.clone();
            async move { raw.queue(capture(1, 1024)).await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(held);
        let pending = waiter.await.unwrap().unwrap();
        assert_eq!(raw.credits.available_permits(), LIMIT - 2048);
        drop(pending);
        assert_eq!(raw.credits.available_permits(), LIMIT);
    }
    #[cfg(feature = "ssh")]
    #[tokio::test]
    async fn a_deferred_clock_preserves_every_concurrent_table_batch() {
        use crate::ospf::peers::Observations;
        use crate::pipeline::{Attempt, external};
        use tokio::sync::mpsc;

        for limit in [64, 1 << 20] {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(Store::open(dir.path(), Keys::new([1; 32], [2; 32])).unwrap());
            let mut input = capture(2, 8);
            input.sections[0].spec = crate::ospf::iosxe()
                .into_iter()
                .find(|s| s.name == "ospf_lsdb_external")
                .unwrap();
            input.sections[0].result = Ok(b"LS age: 100\n".to_vec());
            let mut value = crate::classify(store.keys(), &input, None, false, &|_| None);
            for (i, blob) in std::mem::take(&mut value.blobs) {
                assert_eq!(value.sections[i].blob, Some(store.put_blob(&blob).unwrap()));
            }
            let retained = value.sections[0].clone();
            value.blobs.push((0, b"LS age: 102\n".to_vec()));
            let rows = (0..2050).map(|id| vec![Cell::U64(id)]).collect::<Vec<_>>();
            value.tables =
                BTreeMap::from([("routes".into(), vec![(2, rows.clone()), (3, Vec::new())])]);
            let budget = Budget::new(store.clone(), limit);
            let held = budget.queue(value).await.unwrap();
            assert_eq!(held.staged.is_some(), limit == 64);
            let (send, mut recv) = mpsc::channel(1);
            let attempt = Attempt {
                forced: false,
                completed_at: 4,
            };
            assert!(send.send((Ok(held), attempt)).await.is_ok());
            drop(send);
            let count = tokio::task::spawn_blocking(move || {
                let mut count = 0;
                external::receive(
                    &mut recv,
                    &store,
                    Observations::default(),
                    |c, _, staged| {
                        count += 1;
                        assert_eq!(c.sections[0], retained);
                        assert!(c.blobs.is_empty());
                        assert!(c.tables["routes"].iter().all(|(_, rows)| rows.is_empty()));
                        let file = staged.unwrap();
                        for batch in rows.chunks(1024) {
                            let decoded: Vec<Row> = serde_json::from_slice(&file.read(&store)?)?;
                            assert_eq!(decoded, batch);
                        }
                        assert!(file.read(&store)?.is_empty());
                        assert!(file.read(&store)?.is_empty());
                        assert!(file.read(&store).is_err());
                        Ok(())
                    },
                )
                .unwrap();
                count
            })
            .await
            .unwrap();
            assert_eq!(count, 1);
            assert_eq!(budget.credits.available_permits(), limit);
        }
    }
}
