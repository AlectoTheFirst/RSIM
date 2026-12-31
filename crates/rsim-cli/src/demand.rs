//! Cancellation belongs to a reader. A shared producer checks the demand
//! of the whole generation, independently of the thread doing the build.

use rsim_core::work::Stop;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError, Weak};

/// Blocking waiters poll only while a producer owns the slot. Finishing
/// readers wake waiters immediately, including on failure or cancellation.
pub(super) const POLL: std::time::Duration = std::time::Duration::from_millis(10);

#[derive(Default)]
pub(super) struct Demand(Mutex<Arc<Mutex<Generation>>>);

#[derive(Default)]
struct Generation {
    readers: Vec<Weak<Stop>>,
    closed: bool,
    released: Arc<Condvar>,
}

pub(super) struct Reader {
    token: Arc<Stop>,
    generation: Arc<Mutex<Generation>>,
}

impl Demand {
    /// Joining and observing the final cancellation serialize on the
    /// generation. A late reader waits for the old slot to unwind, then
    /// starts again with its own generation.
    pub fn join(&self) -> Reader {
        let token = Arc::new(Stop::current());
        let mut current = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut generation = current.lock().unwrap_or_else(|e| e.into_inner());
        if generation.closed {
            drop(generation);
            *current = Arc::default();
            generation = current.lock().unwrap_or_else(|e| e.into_inner());
        }
        generation
            .readers
            .retain(|reader| reader.strong_count() != 0);
        generation.readers.push(Arc::downgrade(&token));
        drop(generation);
        Reader {
            token,
            generation: current.clone(),
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.generation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .released
            .notify_all();
    }
}

impl Reader {
    // Drop the value guard before dropping the reader. A reader can
    // detach from a shared calculation while the producer continues.
    pub fn lock<'a, T>(&self, slot: &'a Mutex<T>, contended: impl FnOnce()) -> MutexGuard<'a, T> {
        let mut count = Some(contended);
        loop {
            rsim_core::work::check();
            let generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
            match slot.try_lock() {
                Ok(value) => return value,
                Err(TryLockError::Poisoned(p)) => return p.into_inner(),
                Err(TryLockError::WouldBlock) => {}
            }
            if let Some(record) = count.take() {
                drop(generation);
                record();
                continue;
            }
            let released = generation.released.clone();
            drop(
                released
                    .wait_timeout(generation, POLL)
                    .unwrap_or_else(|p| p.into_inner()),
            );
        }
    }

    pub fn producer(&self) -> Stop {
        let state = self.generation.clone();
        Stop::when(move || {
            let mut generation = state.lock().unwrap_or_else(|e| e.into_inner());
            if !generation.closed
                && !generation
                    .readers
                    .iter()
                    .filter_map(Weak::upgrade)
                    .any(|token| !token.stopped())
            {
                generation.closed = true;
            }
            generation.closed
        })
    }

    pub fn cancelled(&self) -> bool {
        self.token.stopped()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn cancellation_of_the_first_reader_only_stops_the_last_unwanted_build() {
        let demand = Demand::default();
        let departed = Arc::new(AtomicBool::new(false));
        let flag = departed.clone();
        let first = Stop::when(move || flag.load(Ordering::Acquire)).scope(|| demand.join());
        let second = demand.join();
        let producer = first.producer();
        departed.store(true, Ordering::Release);
        assert!(first.cancelled());
        assert!(!producer.stopped());
        drop(second);
        assert!(producer.stopped());
        let next = demand.join();
        assert!(!next.producer().stopped());
        assert!(producer.stopped());
    }
}
