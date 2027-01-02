//! Cooperative cancellation of read-only calculations. There is no clock
//! in a calculation. The caller supplies demand and owns the abort boundary.

use std::cell::{Cell, RefCell};
use std::sync::Arc;

#[derive(Clone, Default)]
pub struct Stop(Option<Arc<dyn Fn() -> bool + Send + Sync>>);

/// Private abort payload. Unwind drops partial results and worker resources
/// without confusing a stopped search with a completed routing outcome.
#[derive(Debug)]
pub struct Cancelled(());

thread_local! {
    static CURRENT:RefCell<Stop>=const {RefCell::new(Stop(None))};
    static REMAINING:Cell<u8>=const {Cell::new(0)};
}

impl Stop {
    pub fn when(test: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(test)))
    }

    pub fn current() -> Self {
        CURRENT.with_borrow(Clone::clone)
    }

    pub fn stopped(&self) -> bool {
        self.0.as_ref().is_some_and(|stop| stop())
    }

    /// Propagate the caller's demand to this worker, including nested work.
    pub fn scope<T>(&self, work: impl FnOnce() -> T) -> T {
        struct Restore(Stop, u8);
        impl Drop for Restore {
            fn drop(&mut self) {
                CURRENT.set(std::mem::take(&mut self.0));
                REMAINING.set(self.1);
            }
        }
        let _restore = Restore(CURRENT.replace(self.clone()), REMAINING.replace(0));
        check();
        let value = work();
        check();
        value
    }

    /// Catch only cooperative stops. A genuine panic stays a panic.
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> Result<T, Cancelled> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.scope(work))) {
            Ok(v) => Ok(v),
            Err(payload) => match payload.downcast::<Cancelled>() {
                Ok(stop) => Err(*stop),
                Err(panic) => std::panic::resume_unwind(panic),
            },
        }
    }
}

/// Check at a phase boundary, outside any publication lock.
pub fn check() {
    if CURRENT.with_borrow(Stop::stopped) {
        std::panic::resume_unwind(Box::new(Cancelled(())));
    }
}

/// Poll at least once per 128 counted iterations on each worker.
#[inline]
pub fn tick() {
    let remaining = REMAINING.get();
    if remaining == 0 {
        check();
        REMAINING.set(127);
    } else {
        REMAINING.set(remaining - 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    #[test]
    fn workers_abort_by_count_and_restore_the_outer_scope() {
        let flag = Arc::new(AtomicBool::new(false));
        let copy = flag.clone();
        let token = Stop::when(move || copy.load(Ordering::Acquire));
        assert_eq!(
            token
                .run(|| {
                    for _ in 0..256 {
                        tick()
                    }
                    7
                })
                .unwrap(),
            7
        );
        let nested = Stop::when(|| true);
        let mut count = 0;
        let result = token.run(|| {
            tick();
            assert!(
                nested
                    .run(|| panic!("the inner token was cancelled"))
                    .is_err()
            );
            assert!(!Stop::current().stopped());
            flag.store(true, Ordering::Release);
            assert!(Stop::current().stopped());
            for _ in 0..128 {
                tick();
                count += 1;
            }
        });
        assert!(result.is_err());
        assert_eq!(count, 127);
        assert!(!Stop::current().stopped());
        assert!(
            std::thread::spawn(move || token.run(|| ()))
                .join()
                .unwrap()
                .is_err()
        );
    }
}
