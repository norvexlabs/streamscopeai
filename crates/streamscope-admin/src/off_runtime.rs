//! Slow CPU work, off the runtime's own threads and bounded.
//!
//! The runtime has few threads (one on a small host), and every request takes its
//! turns on them: a password hash or a large parse made there holds up all the
//! others. `spawn_blocking` alone would run hundreds at once, each with its memory,
//! so each kind of work has a [`Lane`].

use std::sync::{Arc, LazyLock};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// One kind of work: as much of it at once as the runtime has threads. The rest
/// waits its turn, and must hold no database connection meanwhile
/// (`lint-one-connection.py`).
pub(crate) struct Lane(LazyLock<Arc<Semaphore>>);

/// The right to run one piece of a lane's work.
pub(crate) struct Turn {
    _held: OwnedSemaphorePermit,
}

impl Lane {
    pub(crate) const fn new() -> Self {
        Self(LazyLock::new(|| {
            use streamscope_core::runtime::{worker_threads, Role};
            Arc::new(Semaphore::new(worker_threads(Role::ControlPlane)))
        }))
    }

    /// Wait for a turn. `Err` says why there is none.
    pub(crate) async fn wait_turn(&self) -> Result<Turn, String> {
        self.0.clone().acquire_owned().await.map(|held| Turn { _held: held }).map_err(|e| e.to_string())
    }

    /// Wait for a turn and run `work` in it.
    pub(crate) async fn run_off_runtime<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        self.wait_turn().await?.run_in_turn(work).await.map(|(_, done)| done)
    }
}

impl Turn {
    /// Run `work` on a blocking thread, and give the turn back with its result. The
    /// turn goes with the work: a caller that left makes no room for another piece
    /// while its own still runs.
    pub(crate) async fn run_in_turn<T: Send + 'static>(
        self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<(Turn, T), String> {
        tokio::task::spawn_blocking(move || {
            let done = work();
            (self, done)
        })
        .await
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// Four times as much work as the lane takes, its callers gone at once: what they
    /// started still counts, so no more than the lane's share ever runs together. (A piece
    /// lasts longer than all the calls take, so uncounted ones would overlap.)
    #[tokio::test]
    async fn a_lane_runs_no_more_than_its_share_even_when_callers_leave() {
        static LANE: Lane = Lane::new();
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        static MOST: AtomicUsize = AtomicUsize::new(0);
        static DONE: AtomicUsize = AtomicUsize::new(0);
        let share = LANE.0.available_permits();
        let work = || {
            MOST.fetch_max(RUNNING.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            RUNNING.fetch_sub(1, Ordering::SeqCst);
            DONE.fetch_add(1, Ordering::SeqCst);
        };
        for _ in 0..share * 4 {
            let _ = tokio::time::timeout(Duration::from_millis(1), LANE.run_off_runtime(work)).await;
        }
        LANE.run_off_runtime(work).await.unwrap();
        assert!(DONE.load(Ordering::SeqCst) > 1, "the work of callers that left ran");
        assert!(MOST.load(Ordering::SeqCst) <= share, "{} ran at once in a lane of {share}", MOST.load(Ordering::SeqCst));
    }
}
