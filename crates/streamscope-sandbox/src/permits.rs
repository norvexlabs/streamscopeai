//! The instances that exist at once.
//!
//! Scripts run on the thread that asks, as any other work of a request does, so the threads that
//! serve requests already bound how many run. The pool holds more instances than that: a caller
//! never waits here in a service, and in anything else (a test with many threads) it waits for a
//! place instead of failing.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

pub struct Places {
    running: Mutex<usize>,
    changed: Condvar,
    total: usize,
}

impl Places {
    pub fn new(total: usize) -> Self {
        Self { running: Mutex::new(0), changed: Condvar::new(), total }
    }

    fn lock(&self) -> MutexGuard<'_, usize> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes a place, waiting while every one is held. A holder gives its place back within its
    /// run's time limit, so the wait ends.
    pub fn take(&self) -> Place<'_> {
        let running = self.lock();
        let mut running = self.changed.wait_while(running, |r| *r >= self.total).unwrap_or_else(PoisonError::into_inner);
        *running += 1;
        self.changed.notify_all();
        Place { places: self }
    }

    /// Blocks while nothing runs.
    pub fn wait_until_busy(&self) {
        let running = self.lock();
        drop(self.changed.wait_while(running, |r| *r == 0).unwrap_or_else(PoisonError::into_inner));
    }
}

pub struct Place<'a> {
    places: &'a Places,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        *self.places.lock() -= 1;
        self.places.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_caller_waits_for_the_place_that_is_given_back() {
        let places = Places::new(2);
        let first = places.take();
        let _second = places.take();
        let got = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let _third = places.take();
                got.store(true, Ordering::SeqCst);
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(!got.load(Ordering::SeqCst), "every place is held");
            drop(first);
        });
        assert!(got.load(Ordering::SeqCst), "the place given back was taken");
    }

    #[test]
    fn the_clock_waits_while_nothing_runs() {
        let places = Places::new(1);
        let woke = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                places.wait_until_busy();
                woke.store(true, Ordering::SeqCst);
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(!woke.load(Ordering::SeqCst), "nothing runs");
            // The place is held until the clock has seen it: one given back before the waiting
            // thread looks again is a run the clock rightly never sees.
            let place = places.take();
            while !woke.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(place);
        });
        assert!(woke.load(Ordering::SeqCst));
    }
}
