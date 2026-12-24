use super::*;
use arrow_buffer::{MemoryPool, MemoryReservation};
use std::sync::{Arc, Mutex};

#[derive(Debug)]
struct Limits {
    capacity: usize,
    workers: usize,
}

#[derive(Debug)]
struct Shared {
    limits: Limits,
    use_now: Mutex<(usize, usize)>,
}

/// One budget per deployment. Headroom is never available to table operations.
#[derive(Clone, Debug)]
pub struct Budget(Arc<Shared>);

impl Budget {
    pub fn new(total_bytes: usize, headroom: usize, max_workers: usize) -> Result<Self> {
        if headroom == 0 || total_bytes <= headroom || max_workers == 0 {
            return Err(Error::Capacity);
        }
        Ok(Self(Arc::new(Shared {
            limits: Limits {
                capacity: total_bytes - headroom,
                workers: max_workers,
            },
            use_now: Mutex::new((0, 0)),
        })))
    }

    pub fn used(&self) -> usize {
        self.0
            .use_now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
    }

    pub fn request(&self, limit: usize) -> Result<Request> {
        if limit == 0 || limit > self.0.limits.capacity {
            return Err(Error::Capacity);
        }
        Ok(Request {
            shared: self.clone(),
            limit,
            used: Arc::new(Mutex::new(0)),
        })
    }
}

/// Clones share both the request limit and the deployment budget.
#[derive(Clone, Debug)]
pub struct Request {
    shared: Budget,
    limit: usize,
    used: Arc<Mutex<usize>>,
}

#[derive(Debug)]
pub(super) struct Credit {
    request: Request,
    bytes: usize,
    worker: bool,
}

impl Request {
    pub(super) fn reserve(&self, bytes: usize, worker: bool) -> Result<Credit> {
        let global = &self.shared.0;
        let mut counters = global.use_now.lock().map_err(|_| Error::Capacity)?;
        let mut used = self.used.lock().map_err(|_| Error::Capacity)?;
        if bytes > global.limits.capacity - counters.0
            || bytes > self.limit - *used
            || (worker && counters.1 >= global.limits.workers)
        {
            return Err(Error::Capacity);
        }
        counters.0 += bytes;
        counters.1 += usize::from(worker);
        *used += bytes;
        Ok(Credit {
            request: self.clone(),
            bytes,
            worker,
        })
    }

    /// The decoded allocation is already reserved while the output is built.
    /// All shared Arrow buffers keep the final charge until the last slice drops.
    pub(super) fn retain(&self, batch: &RecordBatch) -> Result<()> {
        let bytes = batch.get_array_memory_size();
        if bytes > wire::MAX_BATCH {
            return Err(Error::Oversize);
        }
        let pool = Retained(Arc::new(self.reserve(bytes, false)?));
        batch.claim(&pool);
        Ok(())
    }
}

impl Credit {
    /// Transfer the reservation from the exited process to bounded output construction.
    pub(super) fn worker_finished(&mut self, bytes: usize) -> Result<()> {
        if !self.worker || bytes > self.bytes {
            return Err(Error::Capacity);
        }
        let mut counters = self
            .request
            .shared
            .0
            .use_now
            .lock()
            .map_err(|_| Error::Capacity)?;
        let mut used = self.request.used.lock().map_err(|_| Error::Capacity)?;
        counters.0 -= self.bytes - bytes;
        counters.1 -= 1;
        *used -= self.bytes - bytes;
        self.bytes = bytes;
        self.worker = false;
        Ok(())
    }
}

impl Drop for Credit {
    fn drop(&mut self) {
        let mut counters = self
            .request
            .shared
            .0
            .use_now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut used = self
            .request
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        counters.0 -= self.bytes;
        counters.1 -= usize::from(self.worker);
        *used -= self.bytes;
    }
}

#[derive(Debug)]
struct Retained(Arc<Credit>);

#[derive(Debug)]
struct BufferCredit {
    _credit: Arc<Credit>,
    size: usize,
}

impl MemoryReservation for BufferCredit {
    fn size(&self) -> usize {
        self.size
    }
    fn resize(&mut self, new_size: usize) {
        self.size = new_size;
    }
}

impl MemoryPool for Retained {
    fn reserve(&self, size: usize) -> Box<dyn MemoryReservation> {
        Box::new(BufferCredit {
            _credit: self.0.clone(),
            size,
        })
    }
    fn available(&self) -> isize {
        0
    }
    fn used(&self) -> usize {
        self.0.bytes
    }
    fn capacity(&self) -> usize {
        self.0.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_requests_preserve_headroom_and_worker_capacity() {
        let memory = Budget::new(1024, 128, 1).unwrap();
        let first = memory.request(800).unwrap();
        let second = memory.request(800).unwrap();
        let mut running = first.reserve(768, true).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                assert!(matches!(second.reserve(1, true), Err(Error::Capacity)));
                assert!(matches!(second.reserve(129, false), Err(Error::Capacity)));
                assert!(matches!(
                    first.clone().reserve(33, false),
                    Err(Error::Capacity)
                ));
                let _other = second.reserve(128, false).unwrap();
                assert_eq!(memory.used(), 896);
            });
        });
        running.worker_finished(128).unwrap();
        let other = second.reserve(768, true).unwrap();
        assert_eq!(memory.used(), 896);
        drop(other);
        drop(running);
        assert_eq!(memory.used(), 0);
    }
}
