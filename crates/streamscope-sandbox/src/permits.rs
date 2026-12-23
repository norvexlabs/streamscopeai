//! The instances that exist at once.
//!
//! Scripts run on the thread that asks, as any other work of a request does, so the threads that
//! serve requests already bound how many run. The pool holds more instances than that: a caller
//! never waits here in a service, and in anything else (a test with many threads) it waits for a
//! place instead of failing.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// What runs. Each kind has its own places: one never waits for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Script,
    Program,
}

pub struct Places {
    /// By [`Kind`].
    running: Mutex<[usize; 2]>,
    changed: Condvar,
    totals: [usize; 2],
}

impl Places {
    pub fn new(scripts: usize, programs: usize) -> Self {
        Self { running: Mutex::new([0; 2]), changed: Condvar::new(), totals: [scripts, programs] }
    }

    fn lock(&self) -> MutexGuard<'_, [usize; 2]> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes a place, waiting while every one of its kind is held. A holder gives its place back
    /// within its run's time limit, so the wait ends.
    pub fn take(&self, kind: Kind) -> Place<'_> {
        let at = kind as usize;
        let running = self.lock();
        let mut running =
            self.changed.wait_while(running, |r| r[at] >= self.totals[at]).unwrap_or_else(PoisonError::into_inner);
        running[at] += 1;
        self.changed.notify_all();
        Place { places: self, kind }
    }

    /// Blocks while nothing runs.
    pub fn wait_until_busy(&self) {
        let running = self.lock();
        drop(self.changed.wait_while(running, |r| *r == [0; 2]).unwrap_or_else(PoisonError::into_inner));
    }
}

pub struct Place<'a> {
    places: &'a Places,
    kind: Kind,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.places.lock()[self.kind as usize] -= 1;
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
        let places = Places::new(2, 1);
        let first = places.take(Kind::Script);
        let _second = places.take(Kind::Script);
        let got = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let _third = places.take(Kind::Script);
                got.store(true, Ordering::SeqCst);
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(!got.load(Ordering::SeqCst), "every place is held");
            drop(places.take(Kind::Program));
            drop(first);
        });
        assert!(got.load(Ordering::SeqCst), "the place given back was taken");
    }

    #[test]
    fn the_clock_waits_while_nothing_runs() {
        for kind in [Kind::Script, Kind::Program] {
            the_clock_wakes_for(kind);
        }
    }

    fn the_clock_wakes_for(kind: Kind) {
        let places = Places::new(1, 1);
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
            let place = places.take(kind);
            while !woke.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(place);
        });
        assert!(woke.load(Ordering::SeqCst));
    }
}
