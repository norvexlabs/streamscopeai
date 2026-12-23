//! A process-wide memory budget that holders share without ever waiting.
//!
//! A holder starts with no share ([`MemoryBudget::hold`]) and grows it, before
//! it keeps more, to the bytes it then holds ([`Hold::grow_to`]; a caller
//! counting a body by a multiple of its length multiplies). Growth takes only
//! what is free, at once — [`Refused::Busy`] while others hold the rest,
//! [`Refused::Exceeded`] when the share alone would need more than the whole
//! budget.
//! Nothing holds part of the budget while it waits for more, so the budget
//! cannot deadlock or stall anything. A share shrinks to what its holder keeps
//! ([`Hold::shrink_to`]) and is released when the [`Hold`] drops.
//!
//! A share is an estimate of what the process holds, counted in KiB, not an
//! allocator count: what it bounds is the sum of the holders in flight, which
//! nothing else does.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// A share of the process's memory: `percent` of its limit, never under
/// `floor_mb`, and `no_limit_mb` when the process has no limit.
pub struct MemoryShare {
    pub percent: u64,
    pub floor_mb: u64,
    pub no_limit_mb: u64,
}

/// A byte ceiling: `explicit_mb` when set (its 0 means what the setting says),
/// else the `share` of the process's memory `limit`.
pub fn memory_share_bytes(explicit_mb: Option<u64>, limit: Option<u64>, share: &MemoryShare) -> u64 {
    const MB: u64 = 1024 * 1024;
    match (explicit_mb, limit) {
        (Some(mb), _) => mb.saturating_mul(MB),
        (None, Some(limit)) => (limit / 100 * share.percent).max(share.floor_mb * MB),
        (None, None) => share.no_limit_mb * MB,
    }
}

/// The budget is counted in units of this many bytes.
const UNIT: u64 = 1024;

/// Why a share could not grow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Others hold the part of the budget this growth needs.
    Busy,
    /// The share alone would need more than the whole budget: it is never
    /// admitted, whoever holds what.
    Exceeded,
}

/// One process's budget.
#[derive(Debug)]
pub struct MemoryBudget {
    units: Arc<Semaphore>,
    total: u32,
    /// Refusals, cumulative: busy, exceeded.
    refused: Arc<[AtomicU64; 2]>,
}

/// A holder's share of a [`MemoryBudget`], released when dropped.
#[derive(Debug)]
pub struct Hold {
    units: Arc<Semaphore>,
    total: u32,
    permit: OwnedSemaphorePermit,
    refused: Arc<[AtomicU64; 2]>,
}

const BUSY: usize = 0;
const EXCEEDED: usize = 1;

/// The units `bytes` of the budget take.
fn units_for(bytes: u64) -> u64 {
    bytes.div_ceil(UNIT)
}

impl MemoryBudget {
    /// A budget of exactly `budget_bytes`, at least one unit.
    pub fn exactly(budget_bytes: u64) -> Self {
        let max = u32::try_from(Semaphore::MAX_PERMITS).unwrap_or(u32::MAX);
        let total = u32::try_from(units_for(budget_bytes).max(1)).unwrap_or(u32::MAX).min(max);
        Self { units: Arc::new(Semaphore::new(total as usize)), total, refused: Arc::default() }
    }

    /// The bytes of the budget the holders in flight hold now.
    pub fn held_bytes(&self) -> u64 {
        u64::from(self.total).saturating_sub(self.units.available_permits() as u64) * UNIT
    }

    /// The whole budget, in bytes.
    pub fn limit_bytes(&self) -> u64 {
        u64::from(self.total) * UNIT
    }

    /// Refusals since the process started: `(busy, exceeded)`.
    pub fn refusals(&self) -> (u64, u64) {
        (self.refused[BUSY].load(Ordering::Relaxed), self.refused[EXCEEDED].load(Ordering::Relaxed))
    }

    /// The largest body the whole budget admits at `footprint` bytes held per
    /// body byte.
    pub fn largest_body(&self, footprint: u64) -> u64 {
        self.limit_bytes() / footprint.max(1)
    }

    /// Count a refusal a holder of this budget met elsewhere (another budget
    /// it holds beside this one had no room), as [`Refused::Busy`].
    pub fn count_busy(&self) {
        self.refused[BUSY].fetch_add(1, Ordering::Relaxed);
    }

    /// A share of nothing yet, for one holder.
    pub fn hold(&self) -> Hold {
        // Zero permits are always free on a semaphore nothing closes.
        let permit = match self.units.clone().try_acquire_many_owned(0) {
            Ok(permit) => permit,
            Err(_) => unreachable!("a memory budget's semaphore is never closed"),
        };
        Hold { units: self.units.clone(), total: self.total, permit, refused: self.refused.clone() }
    }
}

impl Hold {
    /// The units held.
    pub fn held(&self) -> u32 {
        self.permit.num_permits() as u32
    }

    /// The bytes held.
    pub fn held_bytes(&self) -> u64 {
        u64::from(self.held()) * UNIT
    }

    /// Grow the share to `bytes`, from what is free, without waiting.
    pub fn grow_to(&mut self, bytes: u64) -> Result<(), Refused> {
        let want = units_for(bytes);
        let held = u64::from(self.held());
        if want <= held {
            return Ok(());
        }
        if want > u64::from(self.total) {
            self.refused[EXCEEDED].fetch_add(1, Ordering::Relaxed);
            return Err(Refused::Exceeded);
        }
        match self.units.clone().try_acquire_many_owned((want - held) as u32) {
            Ok(more) => {
                self.permit.merge(more);
                Ok(())
            }
            Err(_) => {
                self.refused[BUSY].fetch_add(1, Ordering::Relaxed);
                Err(Refused::Busy)
            }
        }
    }

    /// [`Self::grow_to`] for a holder that does without when there is no room:
    /// whether it grew. Nothing is refused, so nothing is counted.
    pub fn grow_if_free(&mut self, bytes: u64) -> bool {
        let more = units_for(bytes).saturating_sub(u64::from(self.held()));
        let Ok(more) = u32::try_from(more) else { return false };
        self.units.clone().try_acquire_many_owned(more).map(|more| self.permit.merge(more)).is_ok()
    }

    /// Shrink the share to `bytes` kept, releasing the rest; it never grows.
    pub fn shrink_to(&mut self, bytes: u64) {
        let keep = units_for(bytes).min(u64::from(self.held())) as usize;
        let excess = self.permit.num_permits() - keep;
        drop(self.permit.split(excess));
    }
}

/// The slack an allocation may keep past what it holds before
/// [`exact_string`] and [`exact_bytes`] move it: an eighth.
const SLACK_DIVISOR: usize = 8;

/// `s` in an allocation of about its own length. A string grown by doubling (a
/// serializer's writer) may occupy up to twice what it holds, and a budget
/// counts what it holds: one kept, rather than used at once, is copied out —
/// never shrunk in place, which an allocator may leave where it is when the
/// block shrinks by less than half.
pub fn exact_string(s: String) -> String {
    if s.capacity() - s.len() > s.len() / SLACK_DIVISOR { String::from(s.as_str()) } else { s }
}

/// [`exact_string`] for bytes.
pub fn exact_bytes(v: Vec<u8>) -> Vec<u8> {
    if v.capacity() - v.len() > v.len() / SLACK_DIVISOR { v.as_slice().to_vec() } else { v }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    const KIB: u64 = 1024;

    #[test]
    fn a_share_grows_only_into_what_no_one_holds_and_never_past_the_budget() {
        let pool = MemoryBudget::exactly(600 * KIB);
        assert_eq!(pool.largest_body(6), 100 * KIB);
        let mut a = pool.hold();
        assert_eq!(a.held(), 0, "a holder starts holding nothing");
        a.grow_to(240 * KIB).expect("room");
        assert_eq!(a.held(), 240);
        let mut b = pool.hold();
        b.grow_to(360 * KIB).expect("exactly the rest");
        assert_matches!(pool.hold().grow_to(1), Err(Refused::Busy), "the budget is full");
        assert!(a.grow_to(240 * KIB).is_ok(), "what it holds needs no more");
        assert_matches!(a.grow_to(240 * KIB + 1), Err(Refused::Busy), "the rest is held");
        drop(b);
        assert!(a.grow_to(600 * KIB).is_ok(), "the whole budget, once free");
        assert_matches!(a.grow_to(600 * KIB + 1), Err(Refused::Exceeded), "past the whole budget, whoever holds what");
        assert_eq!(pool.refusals(), (2, 1));
        assert_eq!(pool.held_bytes(), pool.limit_bytes(), "a holds the whole budget");
        drop(a);
        assert_eq!(pool.held_bytes(), 0, "a share given back is no longer held");
    }

    #[test]
    fn a_share_that_can_do_without_is_not_counted_refused() {
        let pool = MemoryBudget::exactly(10 * KIB);
        let mut a = pool.hold();
        assert!(a.grow_if_free(4 * KIB));
        assert!(a.grow_if_free(10 * KIB), "up to the last unit");
        assert_eq!(a.held(), 10);
        let mut b = pool.hold();
        assert!(!b.grow_if_free(1), "nothing is free");
        assert!(!b.grow_if_free(u64::MAX));
        assert_eq!((b.held(), pool.refusals()), (0, (0, 0)));
    }

    #[test]
    fn a_shrunk_or_dropped_share_is_given_back() {
        let pool = MemoryBudget::exactly(100 * KIB);
        let mut a = pool.hold();
        a.grow_to(100 * KIB).expect("all of it");
        a.shrink_to(10 * KIB);
        assert_eq!(a.held(), 10);
        assert!(pool.hold().grow_to(90 * KIB).is_ok(), "the rest is free again");
        a.shrink_to(1_000 * KIB);
        assert_eq!(a.held(), 10, "shrinking never grows");
        a.shrink_to(0);
        assert_eq!(a.held(), 0);
        drop(a);
        assert!(pool.hold().grow_to(100 * KIB).is_ok(), "everything given back");
    }

    #[test]
    fn a_kept_string_or_buffer_occupies_about_its_length() {
        let mut doubled = String::with_capacity(4096);
        doubled.push_str(&"x".repeat(2100));
        let exact = exact_string(doubled);
        assert_eq!(exact.len(), 2100);
        assert_eq!(exact.capacity(), 2100, "past an eighth of slack, the string is copied out");
        // At an eighth of slack or under it, the string stays where it is.
        let mut tight = String::with_capacity(2100 + 2100 / 8);
        tight.push_str(&"y".repeat(2100));
        let at = tight.as_ptr();
        let kept = exact_string(tight);
        assert_eq!((kept.as_ptr(), kept.capacity()), (at, 2100 + 2100 / 8), "not moved");
        let mut over = String::with_capacity(2100 + 2100 / 8 + 1);
        over.push_str(&"z".repeat(2100));
        assert_eq!(exact_string(over).capacity(), 2100, "one byte past an eighth is moved");

        let mut bytes = Vec::with_capacity(8192);
        bytes.extend_from_slice(&[7u8; 3000]);
        let bytes = exact_bytes(bytes);
        assert_eq!((bytes.len(), bytes.capacity()), (3000, 3000));
        assert!(bytes.iter().all(|&b| b == 7), "the bytes are kept");
        let mut tight = Vec::with_capacity(3000);
        tight.extend_from_slice(&[1u8; 3000]);
        let at = tight.as_ptr();
        let kept = exact_bytes(tight);
        assert_eq!(kept.as_ptr(), at, "a tight buffer is not moved");
    }
}
