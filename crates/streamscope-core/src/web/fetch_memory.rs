//! The memory a process's in-flight built-in fetches may hold together.
//!
//! A fetch holds its body (up to the tenant's `fetch_max_bytes`), and its
//! extraction raises the process's peak by five to seven times that body (a
//! 10 MB page: 50–70 MB) — so a few dozen concurrent fetches of large pages,
//! from one caller or many, would take the process past its memory limit and
//! down for every tenant. Every fetch therefore holds a share of ONE budget
//! ([`FetchMemory`], sized by `WEB_FETCH_MEMORY_MIB`) for as long as its body
//! and text live, by one rule: **the share grows only from bytes received,
//! and never waits.**
//!
//! - A fetch starts with no share ([`FetchMemory::hold`]); before each chunk
//!   of its body is kept, the share grows to what the body then needs
//!   ([`Hold::grow_to`]) — an advertised `Content-Length` reserves nothing, so
//!   a site that announces a large body and then sends nothing holds nothing.
//! - Growth takes only what is free, at once: a fetch that cannot grow is
//!   [`WebError::FetchMemoryBusy`] (the model's `too_many_requests`) while
//!   other fetches hold the rest, and [`WebError::FetchMemoryExceeded`] when
//!   the body alone needs more than the whole budget. Nothing ever holds part
//!   of the budget while it waits for more — not a fetch, not a substitution
//!   round holding one finished page while another of its calls reads — so
//!   the budget cannot deadlock or stall anything.
//! - The share travels with the body into the extraction and back
//!   (`fetch::extract_off_thread`), so a fetch dropped mid-way (a cancelled
//!   call, a client gone) gives it back only when its body is freed. Once
//!   the page is extracted the share **shrinks** to the text kept
//!   ([`Hold::shrink_to`]), and it is released when the [`Hold`] drops.
//!
//! A share is the body's length times [`FOOTPRINT_PER_BODY_BYTE`], held in a
//! [`MemoryBudget`] of its own: request bodies have theirs
//! ([`crate::proxy::request_memory`]), so a flood of one never refuses the
//! other.

use crate::memory_budget::{self, MemoryBudget, Refused};

use super::types::WebError;

/// What a process holds per byte of a body while it is read and extracted:
/// the body, its decoded copy and parse tree during extraction (the measured
/// peak is five to seven times the body), and the text extracted.
pub const FOOTPRINT_PER_BODY_BYTE: u64 = 8;

/// The smallest budget a process runs with, whatever `WEB_FETCH_MEMORY_MIB`
/// says: room for one 2 MiB page (16 MiB).
pub const MIN_BUDGET_BYTES: u64 = 2 * 1024 * 1024 * FOOTPRINT_PER_BODY_BYTE;

/// One process's budget for its in-flight fetches.
#[derive(Debug)]
pub struct FetchMemory(MemoryBudget);

/// A fetch's share of a [`FetchMemory`], released when dropped, with the
/// largest body the whole budget admits (what a page too large is told).
#[derive(Debug)]
pub struct Hold(memory_budget::Hold, u64);

impl FetchMemory {
    /// A budget of `budget_bytes`, at least [`MIN_BUDGET_BYTES`].
    pub fn new(budget_bytes: u64) -> Self {
        Self::exactly(budget_bytes.max(MIN_BUDGET_BYTES))
    }

    /// A budget of exactly `budget_bytes`, at least one unit.
    pub(crate) fn exactly(budget_bytes: u64) -> Self {
        Self(MemoryBudget::exactly(budget_bytes))
    }

    /// The bytes of the budget the fetches in flight hold now.
    pub fn held_bytes(&self) -> u64 {
        self.0.held_bytes()
    }

    /// The whole budget, in bytes.
    pub fn limit_bytes(&self) -> u64 {
        self.0.limit_bytes()
    }

    /// Growths refused since the process started: `(busy, exceeded)`.
    pub fn refusals(&self) -> (u64, u64) {
        self.0.refusals()
    }

    /// The process's budget, sized by `WEB_FETCH_MEMORY_MIB`.
    pub fn global() -> &'static Self {
        static GLOBAL: std::sync::LazyLock<FetchMemory> = std::sync::LazyLock::new(|| {
            FetchMemory::new(crate::settings::core_settings().web_fetch_memory_mib.saturating_mul(1024 * 1024))
        });
        &GLOBAL
    }

    /// The largest body the whole budget admits.
    pub fn largest_body(&self) -> u64 {
        self.0.largest_body(FOOTPRINT_PER_BODY_BYTE)
    }

    /// A share of nothing yet, for one fetch.
    pub fn hold(&self) -> Hold {
        Hold(self.0.hold(), self.largest_body())
    }
}

impl Hold {
    /// The units held.
    pub fn held(&self) -> u32 {
        self.0.held()
    }

    /// Grow the share to what a body of `body_len` bytes needs, from what is
    /// free, without waiting.
    pub fn grow_to(&mut self, body_len: u64) -> Result<(), WebError> {
        self.0.grow_to(body_len.saturating_mul(FOOTPRINT_PER_BODY_BYTE)).map_err(|refused| match refused {
            Refused::Busy => WebError::FetchMemoryBusy,
            Refused::Exceeded => WebError::FetchMemoryExceeded { limit_bytes: self.1 },
        })
    }

    /// Shrink the share to `bytes` kept, releasing the rest; it never grows.
    pub fn shrink_to(&mut self, bytes: u64) {
        self.0.shrink_to(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    const KIB: u64 = 1024;

    /// A budget for bodies of `bodies` bytes.
    fn budget_for_bodies(bodies: u64) -> FetchMemory {
        FetchMemory::exactly(bodies * FOOTPRINT_PER_BODY_BYTE)
    }

    #[test]
    fn a_share_grows_only_into_what_no_one_holds_and_never_past_the_budget() {
        let pool = budget_for_bodies(100 * KIB);
        assert_eq!(pool.largest_body(), 100 * KIB);
        let mut a = pool.hold();
        assert_eq!(a.held(), 0, "a fetch starts holding nothing");
        a.grow_to(40 * KIB).expect("room");
        let mut b = pool.hold();
        b.grow_to(60 * KIB).expect("exactly the rest");
        assert_matches!(pool.hold().grow_to(1), Err(WebError::FetchMemoryBusy), "the budget is full");
        assert!(a.grow_to(40 * KIB).is_ok(), "what it holds needs no more");
        assert_matches!(a.grow_to(40 * KIB + 1), Err(WebError::FetchMemoryBusy), "the rest is held");
        drop(b);
        assert!(a.grow_to(100 * KIB).is_ok(), "the whole budget, once free");
        assert_matches!(
            a.grow_to(100 * KIB + 1),
            Err(WebError::FetchMemoryExceeded { limit_bytes }) if limit_bytes == 100 * KIB,
            "past the whole budget: too large, whoever holds what"
        );
        // Each refusal counted under its reason; the growths that fit are not.
        assert_eq!(pool.refusals(), (2, 1));
        assert_eq!(pool.limit_bytes(), 100 * KIB * FOOTPRINT_PER_BODY_BYTE);
        assert_eq!(pool.held_bytes(), pool.limit_bytes(), "a holds the whole budget");
        drop(a);
        assert_eq!(pool.held_bytes(), 0, "a share given back is no longer held");
    }

    #[test]
    fn a_shrunk_or_dropped_share_is_given_back() {
        let pool = budget_for_bodies(100 * KIB);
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
    fn a_budget_is_never_below_one_two_mib_page() {
        assert_eq!(FetchMemory::new(0).largest_body(), 2 * 1024 * KIB);
        assert_eq!(FetchMemory::new(MIN_BUDGET_BYTES + 8 * KIB).largest_body(), 2 * 1024 * KIB + KIB);
    }
}
