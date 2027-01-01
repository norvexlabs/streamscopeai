//! The values read from the stores, in memory: one [`Cell`] for each secret in use,
//! kept up to date by its own task for as long as a configuration holds it.
//!
//! What a request sees never depends on the store being there at that moment: it takes
//! the value held. It waits, a bounded time, only for a first value and for a value
//! read again because an upstream has just refused the one held.
//!
//! - A store that does not answer keeps the last value until it is too old. A store that
//!   answers "not there" or "not allowed" ends it at once.
//! - The number of reads belongs to the store, not to the traffic: each cell has its
//!   interval, refusals ask for more with longer and longer gaps, and every read passes
//!   the store's own limit.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::backend::{Content, Outcome, Unavailable, Unusable, Why};
use super::declared::{Made, Stores, stores};
use super::reference::{SecretPath, SecretRef, StoreName};

/// How long a request waits for a first value, or for one read again.
pub const PATIENCE: Duration = Duration::from_secs(3);
/// How long the start of a process waits for the first reads.
const FIRST_PASS: Duration = Duration::from_secs(30);
/// The first wait after a read that gave no value. It doubles up to the interval.
const RETRY: Duration = Duration::from_secs(5);
/// The shortest gap between two reads asked for by refusals. It doubles, up to
/// [`LONGEST_ASK_GAP`], while the value stays the same.
const ASK_GAP: Duration = Duration::from_secs(10);
/// Some refusals are not about the credential (a model that a key may not use), and may
/// never stop: a key replaced among them is still taken after this time at most.
const LONGEST_ASK_GAP: Duration = Duration::from_secs(60);
/// The shortest gap before a read that an administrator asks for.
const TEST_GAP: Duration = Duration::from_secs(2);

/// How often a cell looks whether someone still holds it.
const LOOK_AROUND: Duration = Duration::from_secs(60);
/// The longest wait that a store can ask for.
const LONGEST_WAIT: Duration = Duration::from_secs(3600);

/// Why a reference gives no value now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Miss {
    #[error("no store of this name is declared")]
    NoStore,
    #[error("the store's declaration has an error")]
    StoreUnusable,
    #[error("the organization may not use this secret")]
    NotGranted,
    #[error("the reference is not valid")]
    BadReference,
    #[error("the store has not answered yet")]
    Pending,
    #[error("the store has no such secret")]
    NotFound,
    #[error("the store does not allow the gateway to read this secret")]
    Denied,
    #[error("the store has no such secret, or does not allow the gateway to read it")]
    NotFoundOrDenied,
    #[error("{0}")]
    Unusable(Unusable),
    #[error("{0}")]
    Unavailable(Why),
}

/// What was taken out of an item, by the field asked for.
type Taken = HashMap<Option<String>, Result<Arc<str>, Unusable>>;

struct Held {
    content: Content,
    version: Option<String>,
    usable_until: Instant,
    /// Each field's credential, taken out of the content once.
    taken: Mutex<Taken>,
}

#[derive(Clone)]
enum Current {
    Pending,
    Held(Arc<Held>),
    Missing(Miss),
}

impl Current {
    fn content(&self) -> Option<&Content> {
        if let Self::Held(held) = self { Some(&held.content) } else { None }
    }
}

#[derive(Clone)]
struct State {
    current: Current,
    /// Reads that ended, whatever they gave.
    attempts: u64,
    /// Those that gave another content.
    changes: u64,
    /// Those after which the store wants no read for some time.
    pauses: u64,
    /// The last read gave no answer about the secret.
    failing: Option<Unavailable>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    /// An upstream refused the value held, or new egress lists may let the store answer.
    Refusal,
    Administrator,
}

/// Reads asked for, beside those of the interval.
struct Ask {
    /// One is asked for and has not begun.
    asked: Option<By>,
    /// Reads that began. One is running when more began than ended.
    begun: u64,
    /// Who asked for the last that began.
    begun_by: Option<By>,
    /// It was asked for while another asked read was running.
    follows: bool,
    /// The same of [`Self::asked`].
    asked_while_asked: bool,
    not_before: Instant,
    gap: Duration,
    /// [`Self::not_before`] for an administrator, whose tests say nothing of the upstream.
    test_not_before: Instant,
}

/// The read that answers someone who asked. An earlier one does too, when it is followed by
/// a pause, and when it gives a refusal another content: an administrator wants the last one.
struct Turn {
    by: By,
    read: u64,
    changes: u64,
    pauses: u64,
}

impl Turn {
    fn came(&self, state: &State) -> bool {
        state.attempts >= self.read || state.pauses > self.pauses || (self.by == By::Refusal && state.changes > self.changes)
    }
}

/// The reads in a row after which the next one comes sooner than the interval.
#[derive(Default)]
struct Unsettled {
    /// They gave no value.
    failures: u32,
    /// They gave the same item, with a blank text in it: most often one that is being
    /// written. Some items keep a blank field for good, so they are not counted as failures.
    blanks: u32,
}

impl Unsettled {
    /// How many there are of them after a read that gave `answered`.
    fn after(&mut self, answered: Option<&Content>, changed: bool) -> u32 {
        let Some(content) = answered else {
            self.failures = self.failures.saturating_add(1);
            return self.failures;
        };
        self.failures = 0;
        let before = if changed { 0 } else { self.blanks };
        self.blanks = if content.has_blank() { before.saturating_add(1) } else { 0 };
        self.blanks
    }
}

/// One secret of one store, as it was last read.
pub struct Cell {
    store: StoreName,
    path: SecretPath,
    state: watch::Sender<State>,
    ask: Mutex<Ask>,
    /// Requests that wait for the next read.
    waiting: AtomicUsize,
    wake: Notify,
}

impl std::fmt::Debug for Cell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cell({}/{})", self.store.as_str(), self.path.as_str())
    }
}

/// What the console and the metrics say of a cell. It holds no value.
#[derive(Debug, Clone)]
pub struct Status {
    pub version: Option<String>,
    /// Why it has no value.
    pub miss: Option<Miss>,
    /// The store does not answer now; a value held is still used.
    pub failing: Option<Why>,
}

impl Cell {
    fn new(store: StoreName, path: SecretPath) -> Self {
        Self {
            store,
            path,
            state: watch::Sender::new(State { current: Current::Pending, attempts: 0, changes: 0, pauses: 0, failing: None }),
            ask: Mutex::new(Ask {
                asked: None,
                begun: 0,
                begun_by: None,
                follows: false,
                asked_while_asked: false,
                not_before: Instant::now(),
                gap: ASK_GAP,
                test_not_before: Instant::now(),
            }),
            waiting: AtomicUsize::new(0),
            wake: Notify::new(),
        }
    }

    /// The credential held now.
    pub fn now(&self, field: Option<&str>) -> Result<Arc<str>, Miss> {
        let held = match &self.state.borrow().current {
            Current::Held(held) => held.clone(),
            Current::Pending => return Err(Miss::Pending),
            Current::Missing(miss) => return Err(*miss),
        };
        if Instant::now() >= held.usable_until {
            return Err(Miss::Unavailable(Why::Unreachable));
        }
        let mut taken = held.taken.lock().unwrap_or_else(PoisonError::into_inner);
        let value = match taken.get(&field.map(str::to_string)) {
            Some(value) => value.clone(),
            None => {
                let value = held.content.credential(field);
                taken.insert(field.map(str::to_string), value.clone());
                value
            }
        };
        value.map_err(Miss::Unusable)
    }

    /// The credential, after a wait of at most [`PATIENCE`] when none was read yet.
    pub async fn get(&self, field: Option<&str>) -> Result<Arc<str>, Miss> {
        match self.now(field) {
            Err(Miss::Pending) => {
                self.wait_until(|s| s.attempts > 0).await;
                self.now(field)
            }
            known => known,
        }
    }

    /// An upstream refused `used`: the value that replaces it, if there is one. `None`:
    /// sending again would send the same.
    pub async fn refused(&self, used: &str, field: Option<&str>) -> Option<Arc<str>> {
        let another = || self.now(field).ok().filter(|value| **value != *used);
        if let Some(value) = another() {
            return Some(value);
        }
        if let Some(turn) = self.ask_by(By::Refusal) {
            self.wait_until(|s| turn.came(s)).await;
        }
        // Without a turn too: a read may have ended since the first look.
        another()
    }

    /// The credential as the store gives it now, for an administrator who tries it. One
    /// read a moment ago is not read again.
    pub async fn fresh(&self, field: Option<&str>) -> Result<Arc<str>, Miss> {
        if let Some(turn) = self.ask_by(By::Administrator) {
            self.wait_until(|s| turn.came(s)).await;
        }
        self.now(field)
    }

    /// Ask for a read, because the value held was refused. False: it was read, or asked
    /// for, too short a time ago.
    pub fn ask(&self) -> bool {
        self.ask_by(By::Refusal).is_some()
    }

    /// A read that is running may have been given the value just before it was replaced, so
    /// it answers nobody who asks after its start: the next one does. That one is shared by
    /// all refusals until it ends, so refusals without an end are never reads without a pause.
    fn ask_by(&self, by: By) -> Option<Turn> {
        let mut ask = self.ask.lock().unwrap_or_else(PoisonError::into_inner);
        let (attempts, changes, pauses) = {
            let state = self.state.borrow();
            (state.attempts, state.changes, state.pauses)
        };
        let running = ask.begun > attempts;
        let now = Instant::now();
        let may = match by {
            By::Refusal => !(running && ask.follows) && now >= ask.not_before,
            // They look at what they have just corrected.
            By::Administrator => running || now >= ask.test_not_before,
        };
        if ask.asked.is_none() && may {
            ask.asked = Some(by);
            ask.asked_while_asked = running && ask.begun_by.is_some();
            self.wake.notify_one();
        } else if ask.asked.is_some() && by == By::Administrator {
            ask.asked = Some(by);
        }
        match ask.asked {
            Some(_) => Some(Turn { by, read: ask.begun + 1, changes, pauses }),
            None => running.then_some(Turn { by, read: ask.begun, changes, pauses }),
        }
    }

    /// A read begins. Returns who asked for it.
    fn begin(&self) -> Option<By> {
        let mut ask = self.ask.lock().unwrap_or_else(PoisonError::into_inner);
        let by = ask.asked.take();
        ask.follows = by.is_some() && ask.asked_while_asked;
        ask.asked_while_asked = false;
        ask.begun += 1;
        ask.begun_by = by;
        by
    }

    fn asked(&self) -> bool {
        self.ask.lock().unwrap_or_else(PoisonError::into_inner).asked.is_some()
    }

    /// Wait for a read that makes `enough` true, at most [`PATIENCE`].
    async fn wait_until(&self, enough: impl FnMut(&State) -> bool) {
        struct Waiting<'a>(&'a AtomicUsize);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.waiting.fetch_add(1, Ordering::Relaxed);
        let _waiting = Waiting(&self.waiting);
        let mut state = self.state.subscribe();
        self.wake.notify_one();
        // Late or not, the caller reads what is held.
        let _ = tokio::time::timeout(PATIENCE, state.wait_for(enough)).await;
    }

    /// What its store said at the last read: `None` before the first.
    fn answer(&self) -> Option<Result<(), Why>> {
        let state = self.state.borrow();
        match &state.failing {
            Some(unavailable) => Some(Err(unavailable.why)),
            None => (state.attempts > 0).then_some(Ok(())),
        }
    }

    pub fn status(&self, field: Option<&str>) -> Status {
        let (version, failing) = {
            let state = self.state.borrow();
            let version = match &state.current {
                Current::Held(held) => held.version.clone(),
                _ => None,
            };
            (version, state.failing.as_ref().map(|u| u.why))
        };
        Status { version, miss: self.now(field).err(), failing }
    }

    /// Take in what the read that began last gave. Returns when to read again.
    fn settle(&self, outcome: Outcome, made: &Made, stale_max: Duration, unsettled: &mut Unsettled) -> Duration {
        let now = Instant::now();
        let before = self.state.borrow().clone();
        let mut failing = None;
        let mut store_asks = Duration::ZERO;
        let current = match outcome {
            Outcome::Value { content, version } => {
                let taken = match &before.current {
                    // The same content keeps what was taken out of it.
                    Current::Held(held) if held.content == content => {
                        held.taken.lock().unwrap_or_else(PoisonError::into_inner).clone()
                    }
                    _ => HashMap::new(),
                };
                Current::Held(Arc::new(Held { content, version, usable_until: now + stale_max.max(made.refresh * 2), taken: Mutex::new(taken) }))
            }
            Outcome::NotFound => Current::Missing(Miss::NotFound),
            Outcome::Denied => Current::Missing(Miss::Denied),
            Outcome::NotFoundOrDenied => Current::Missing(Miss::NotFoundOrDenied),
            Outcome::Unusable(why) => Current::Missing(Miss::Unusable(why)),
            Outcome::Unavailable(unavailable) => {
                store_asks = unavailable.retry_after.unwrap_or_default().min(LONGEST_WAIT);
                let kept = match &before.current {
                    Current::Held(held) if now < held.usable_until => before.current.clone(),
                    _ => Current::Missing(Miss::Unavailable(unavailable.why)),
                };
                failing = Some(unavailable);
                kept
            }
        };
        let changed = before.current.content() != current.content();
        self.log(&before, &current, failing.as_ref(), changed);

        let answered = current.content().filter(|_| failing.is_none());
        let next = match unsettled.after(answered, changed) {
            0 => made.refresh,
            n => RETRY.saturating_mul(1 << (n - 1).min(16)).min(made.refresh),
        };
        let next = jitter(next).max(store_asks);
        {
            // The state is published under the lock of the asks: who asks sees both as they
            // were before this read's end, or both as they are after it.
            let mut ask = self.ask.lock().unwrap_or_else(PoisonError::into_inner);
            if changed {
                ask.gap = ASK_GAP;
            } else if ask.begun_by == Some(By::Refusal) {
                ask.gap = (ask.gap * 2).min(LONGEST_ASK_GAP);
            }
            // Refusals wait for another value, and a changed one is. What the store asks to
            // wait holds for everyone.
            let pause = !store_asks.is_zero();
            if pause || (changed && ask.asked == Some(By::Refusal)) {
                ask.asked = None;
            }
            ask.not_before = now + ask.gap.max(store_asks);
            ask.test_not_before = now + TEST_GAP.max(store_asks);
            self.state.send_replace(State {
                current,
                attempts: before.attempts + 1,
                changes: before.changes + u64::from(changed),
                pauses: before.pauses + u64::from(pause),
                failing,
            });
        }
        next
    }

    /// One line at each change, not one at each read.
    fn log(&self, before: &State, current: &Current, failing: Option<&Unavailable>, changed: bool) {
        let (store, path) = (self.store.as_str(), self.path.as_str());
        match (failing, current) {
            (Some(u), _) if before.failing.as_ref().map(|b| b.why) != Some(u.why) => {
                let held = matches!(current, Current::Held(_));
                tracing::warn!(store, path, detail = u.detail, last_value_used = held, "secret store: {}", u.why);
            }
            (None, Current::Missing(miss)) if !matches!(&before.current, Current::Missing(b) if b == miss) => {
                tracing::warn!(store, path, "secret store: {miss}");
            }
            (None, Current::Held(held)) if changed || before.failing.is_some() => {
                tracing::info!(store, path, version = held.version, changed, "secret read");
            }
            _ => {}
        }
    }
}

/// The reads one store takes in a minute. A tenth is kept for the secrets a request
/// waits for.
struct Limit {
    per_minute: f64,
    left: Mutex<(f64, Instant)>,
}

impl Limit {
    fn new(per_minute: u32) -> Self {
        Self { per_minute: per_minute.into(), left: Mutex::new((per_minute.into(), Instant::now())) }
    }

    /// Take one read, or how long until there may be one.
    fn take(&self, urgent: bool) -> Result<(), Duration> {
        let mut left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let filled = left.0 + now.duration_since(left.1).as_secs_f64() * self.per_minute / 60.0;
        *left = (filled.min(self.per_minute), now);
        let needed = 1.0 + if urgent { 0.0 } else { (self.per_minute / 10.0).floor() };
        if left.0 >= needed {
            left.0 -= 1.0;
            return Ok(());
        }
        Err(Duration::from_secs_f64((needed - left.0) * 60.0 / self.per_minute) + Duration::from_millis(1))
    }
}

/// Every cell of a process.
pub struct Cells {
    stores: &'static Stores,
    limits: BTreeMap<StoreName, Limit>,
    stale_max: Duration,
    cells: Mutex<HashMap<(StoreName, SecretPath), Weak<Cell>>>,
    /// What each store said last, kept once nobody holds the secret that it was asked for.
    last: Mutex<HashMap<StoreName, Result<(), Why>>>,
    /// When reads could start: a store is asked only once the platform's egress lists
    /// are known, else each first read is refused.
    opened: watch::Sender<Option<Instant>>,
}

impl Cells {
    pub fn new(stores: &'static Stores, stale_max: Duration) -> Self {
        let limits = stores
            .iter()
            .filter_map(|store| Some((store.name.clone(), Limit::new(store.made.as_ref().ok()?.reads_per_minute))))
            .collect();
        Self { stores, limits, stale_max, cells: Mutex::default(), last: Mutex::default(), opened: watch::Sender::new(None) }
    }

    fn made(&self, store: &StoreName) -> Result<(&'static Made, &Limit), Miss> {
        let made = self.stores.get(store).ok_or(Miss::NoStore)?.made.as_ref().map_err(|_| Miss::StoreUnusable)?;
        Ok((made, self.limits.get(store).ok_or(Miss::StoreUnusable)?))
    }

    /// The cell of this secret, which is read from now on for as long as someone holds
    /// it. A second holder shares it.
    pub fn hold(&'static self, reference: &SecretRef) -> Result<Arc<Cell>, Miss> {
        self.made(&reference.store)?;
        let key = (reference.store.clone(), reference.path.clone());
        let mut cells = self.cells.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cell) = cells.get(&key).and_then(Weak::upgrade) {
            return Ok(cell);
        }
        cells.retain(|_, cell| cell.strong_count() > 0);
        let cell = Arc::new(Cell::new(key.0.clone(), key.1.clone()));
        cells.insert(key, Arc::downgrade(&cell));
        tokio::spawn(self.keep(cell.clone()));
        Ok(cell)
    }

    /// The egress lists are installed, maybe the same: reads start, and a store that they did
    /// not allow is asked again. Another failure keeps its own time.
    pub fn open(&self) {
        self.opened.send_if_modified(|opened| {
            let first = opened.is_none();
            opened.get_or_insert_with(Instant::now);
            first
        });
        for cell in self.live() {
            let refused = matches!(&cell.state.borrow().failing, Some(u) if u.why == Why::NotAllowed);
            if refused {
                cell.ask.lock().unwrap_or_else(PoisonError::into_inner).asked.get_or_insert(By::Refusal);
                cell.wake.notify_one();
            }
        }
    }

    pub fn live(&self) -> Vec<Arc<Cell>> {
        self.cells.lock().unwrap_or_else(PoisonError::into_inner).values().filter_map(Weak::upgrade).collect()
    }

    /// Whether this store answers, as the last reads of its secrets say, the ones in use
    /// before any other: `None` when none was read here.
    pub fn answers(&self, store: &StoreName) -> Option<Result<(), Why>> {
        let mut answers = None;
        for cell in self.live().iter().filter(|cell| cell.store == *store) {
            match cell.answer() {
                Some(Err(why)) => return Some(Err(why)),
                Some(Ok(())) => answers = Some(Ok(())),
                None => {}
            }
        }
        answers.or_else(|| self.last.lock().unwrap_or_else(PoisonError::into_inner).get(store).copied())
    }

    /// How many secrets are in each of [`crate::metrics::catalog::SECRET_STATES`]. One
    /// that was not read yet is in none.
    pub fn states(&self) -> [u64; 4] {
        let mut states = [0; 4];
        for cell in self.live() {
            let state = cell.state.borrow();
            let at = match (&state.current, &state.failing) {
                (Current::Pending, _) => continue,
                (Current::Held(_), None) => 0,
                (Current::Held(_), Some(_)) => 1,
                (Current::Missing(_), Some(_)) => 2,
                (Current::Missing(_), None) => 3,
            };
            states[at] += 1;
        }
        states
    }

    /// Whether each cell was read once, or enough time was given to that. A process
    /// that takes traffic before would make its first requests wait.
    pub fn first_pass_ended(&self) -> bool {
        let opened = *self.opened.borrow();
        opened.is_some_and(|at| at.elapsed() >= FIRST_PASS) || self.live().iter().all(|c| c.state.borrow().attempts > 0)
    }

    /// Wait until each secret was read once, at most [`PATIENCE`]: a configuration is
    /// published after that, so that its requests find their credentials.
    pub async fn first_reads(&self) {
        if self.opened.borrow().is_none() {
            return;
        }
        let until = Instant::now() + PATIENCE;
        for cell in self.live() {
            let _ = tokio::time::timeout_at(until, cell.state.subscribe().wait_for(|s| s.attempts > 0)).await;
        }
    }

    /// Whether only its own task holds `cell`: it is then taken off the list. Under the
    /// lock [`Self::hold`] shares it with, so a new holder never gets a cell without a task.
    fn let_go(&self, cell: &Arc<Cell>) -> bool {
        let mut cells = self.cells.lock().unwrap_or_else(PoisonError::into_inner);
        let unused = Arc::strong_count(cell) == 1;
        if unused {
            cells.remove(&(cell.store.clone(), cell.path.clone()));
            if let Some(answer) = cell.answer() {
                self.last.lock().unwrap_or_else(PoisonError::into_inner).insert(cell.store.clone(), answer);
            }
        }
        unused
    }

    /// Keep one cell up to date until nobody else holds it.
    async fn keep(&'static self, cell: Arc<Cell>) {
        let mut opened = self.opened.subscribe();
        let Ok((made, limit)) = self.made(&cell.store) else { return };
        if opened.wait_for(Option::is_some).await.is_err() {
            return;
        }
        let mut unsettled = Unsettled::default();
        while !self.let_go(&cell) {
            while let Err(wait) = limit.take(cell.waiting.load(Ordering::Relaxed) > 0) {
                // Someone who starts to wait for it changes its turn.
                let _ = tokio::time::timeout(jitter(wait), cell.wake.notified()).await;
            }
            let asked = cell.begin().is_some();
            let outcome = made.backend.read(&cell.path, asked).await;
            let until = Instant::now() + cell.settle(outcome, made, self.stale_max, &mut unsettled);
            while Instant::now() < until && !cell.asked() {
                if self.let_go(&cell) {
                    return;
                }
                let turn = until.min(Instant::now() + LOOK_AROUND);
                let _ = tokio::time::timeout_at(turn, cell.wake.notified()).await;
            }
        }
    }
}

/// A fifth more or less, so that the cells of many gateways do not ask together.
fn jitter(wait: Duration) -> Duration {
    wait.mul_f64(rand::random_range(0.8..1.2))
}

/// The process's cells.
pub fn cells() -> &'static Cells {
    static CELLS: LazyLock<Cells> = LazyLock::new(|| Cells::new(stores(), crate::settings::core_settings().secret_stale_max));
    &CELLS
}

#[cfg(test)]
#[path = "cells_tests.rs"]
pub(crate) mod tests;
