//! The dispatch gate — who gets the next free slot on a saturated model.
//!
//! An engine schedules what it has been handed; it cannot know that one user
//! sent a thousand requests and another sent two. So the gateway holds a request
//! back while every endpoint that could serve it is busy, and releases held
//! requests in an order it decides: the most important class first, and within a
//! class the user who has consumed the least, weighted by their workspace's
//! share. That is weighted max-min fairness, engaged only under saturation — an
//! unsaturated pool never queues anything and costs one atomic read. A request
//! goes to the engine its session prefers: a turn sent elsewhere re-reads its
//! whole history into a cold cache, and the allocation evicts what that
//! engine's own paused sessions had cached. So a request whose engine is full
//! waits for it for a short grace ([`AFFINITY_GRACE`]) even while another
//! engine has room — held, or arriving — and within a class the request whose
//! engine just freed goes first. Never ahead of a more important class: what
//! a more important request turned down for its own engine, nobody behind it
//! takes.
//!
//! Two independent facts say an endpoint is busy: the gateway's own count of
//! requests in flight there, and the engine's own waiting queue, read from its
//! metrics. The second is shared truth across gateway replicas, which is what
//! keeps N replicas from each filling the same engine. A metrics read that fails
//! is NOT read as "busy" — that would stall a healthy pool — it simply leaves
//! the in-flight count as the only bound.
//!
//! Every counter here is LOCAL to this process. A dispatch decision is local by
//! nature: it orders the requests this replica is holding right now, and merging
//! that across the fleet would both lag and multiply the idle-return lift. Spend
//! and quota stay on the fleet-convergent counters, which is where they belong.
//!
//! A request over its rate limit whose workspace uses spare capacity
//! ([`GateRequest::over_limit`]) takes only what everyone within their limit
//! leaves: it is released after every one of them that could take the same
//! engine, whatever the classes; it gives its place up to any of them; it goes
//! only to an engine whose room is known ([`Room::proven`]); and it waits for
//! no engine of its own, so it never keeps one closed to anybody.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use uuid::Uuid;

use crate::ids::{UserId, WorkspaceId};

use super::adaptive_concurrency::{AdaptiveDecisions, AdaptiveState, AdaptiveWindow, ItlTarget, Observation};

/// What the gate was asked for, and what it decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateOutcome {
    /// Dispatched with no wait — the common case.
    Immediate,
    /// Held until an endpoint freed up.
    Held,
}

/// Why a request will not be dispatched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateRefusal {
    /// The class is sheddable and the pool is saturated: refused at once rather
    /// than held.
    Shed,
    /// Held until its deadline without a slot coming free.
    Timeout,
    /// The gateway is holding as many requests as it may.
    Overloaded,
    /// The process is shutting down and will not start new upstream work.
    ShuttingDown,
    /// The same request arrived again while this copy waited: its client gave
    /// up on it and sent it again, and the re-send waits in its place
    /// ([`GateRequest::resend_key`]).
    Superseded,
}

/// A refusal, and how long the gate held the request before it: zero for one
/// refused on arrival — as a dispatch on arrival waited zero — so a request
/// the gate never held reports no wait, however long the call took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    pub reason: GateRefusal,
    pub waited: Duration,
}

impl Refused {
    /// Refused on arrival: never held.
    fn at_once(reason: GateRefusal) -> Self {
        Self { reason, waited: Duration::ZERO }
    }
}

impl GateRefusal {
    /// The word an audit row and an operator see.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shed => "shed",
            Self::Timeout => "queue_timeout",
            Self::Overloaded => "gateway_saturated",
            Self::ShuttingDown => "shutting_down",
            Self::Superseded => "superseded",
        }
    }
}

/// Whose consumption a request counts in: one user inside one workspace.
pub type FairnessScope = (WorkspaceId, UserId);

/// What a caller must tell the gate about the request.
#[derive(Debug, Clone)]
pub struct GateRequest {
    /// The endpoints that could serve this request, in the order routing chose.
    pub endpoints: Vec<GateEndpoint>,
    /// The replica routing put first for this request's session — where its
    /// cache is — named by id, so no reordering of `endpoints` can change
    /// which one it is. `None` once that one has failed the request (it is
    /// gone from `endpoints`), and ignored when it is not one the gate bounds:
    /// the request then has no engine of its own to wait for.
    pub preferred: Option<Uuid>,
    /// The class's rank; `None` when the tenant has no classes.
    pub rank: Option<i32>,
    /// The class itself, so what is held can be reported per class. Decides
    /// nothing: the order is the rank's.
    pub class_id: Option<Uuid>,
    /// A sheddable class is refused instead of held.
    pub sheddable: bool,
    /// The caller is over a rate limit and may use only spare capacity: behind
    /// every request within its limit, and only where room is known.
    pub over_limit: bool,
    pub scope: FairnessScope,
    /// The workspace's share of the pool (≥ 1).
    pub weight: u32,
    /// Input tokens, charged at admission so a long prompt does not dispatch
    /// free.
    pub input_tokens: u32,
    /// What an output token costs relative to an input token for this model.
    pub output_weight: f64,
    /// How long this request may be held.
    pub ttl: Duration,
    /// What makes another request the same one sent again
    /// ([`super::session_detector::request_key`]). A request with the same key waiting
    /// in this request's own pool for at least
    /// [`GateSettings::resend_min_age`] is a copy its client gave up on: the
    /// arrival takes its place in the queue and the copy is refused
    /// [`GateRefusal::Superseded`]. A copy already dispatched, or waiting for
    /// another pool, is never touched. Per process: a re-send reaching another
    /// replica finds nothing to replace. `None` replaces nothing. A request
    /// over its limit replaces only a copy that is over it too: one within it was
    /// counted, and keeps the place its caller is entitled to.
    pub resend_key: Option<[u8; 32]>,
}

/// One endpoint a request may be dispatched to, with the capacity it declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateEndpoint {
    pub id: Uuid,
    /// How many requests the gateway may have in flight here.
    pub max_in_flight: Option<u32>,
    /// How long the engine's own queue may grow before we stop releasing.
    pub waiting_threshold: Option<u32>,
    /// Whether the in-flight limit is LEARNED from the engine's readings
    /// ([`super::adaptive_concurrency`]). `max_in_flight` is then its ceiling.
    pub adaptive: bool,
}

impl GateEndpoint {
    /// An endpoint that declares no bound, fixed or learned, is not gated.
    pub fn gated(&self) -> bool {
        self.max_in_flight.is_some() || self.waiting_threshold.is_some() || self.adaptive
    }
}

/// What one endpoint's engine last reported about itself.
///
/// A dispatch decision reads the queue length directly, against the
/// endpoint's queue bound. Everything here also steers a learned in-flight
/// limit, one control step per reading ([`AdaptiveWindow::observe`]), and rides
/// the live load report ([`DispatchGate::snapshot`]), which drops a reading
/// once it is too old to act on — so none of it can stand as a stale figure.
#[derive(Debug, Clone, Copy)]
pub struct EndpointLoad {
    pub waiting: u32,
    /// Requests the engine is running now, when it publishes that gauge.
    pub running: Option<u32>,
    /// The engine's KV-cache use, a fraction in `[0, 1]`, when published.
    pub kv_usage: Option<f64>,
    pub read_at: Instant,
    /// The engine's own cumulative counters: preemptions, first tokens,
    /// inter-token latency and the finished requests' prompt and answer tokens
    /// steer a learned limit; all of them, prefix-cache hits included, reach
    /// the live load report.
    pub counters: super::qos_metrics::EngineCounters,
    /// The endpoint's cumulative dispatch count when this reading was taken.
    /// What the gate has sent since is `dispatched - mark`, capped by what is
    /// still in flight: a request that has finished is in neither the engine's
    /// queue nor this estimate, and a reading taken while a poll was still
    /// collecting must not forget the dispatches that happened in between.
    pub mark: u64,
    /// Data-parallel ranks the engine reported (≥ 1), for the batch-cap advice.
    pub ranks: u32,
    /// Tokens the engine's KV cache holds (`EngineInfo::kv_capacity_tokens`),
    /// when it publishes its cache configuration. Reported, never acted on.
    pub kv_capacity_tokens: Option<u64>,
}

/// Cumulative counters and live gauges, in the shape every other subsystem here
/// reports: counters only ever rise, gauges are read as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateStats {
    pub held_total: u64,
    pub shed_total: u64,
    pub timeout_total: u64,
    pub overloaded_total: u64,
    pub superseded_total: u64,
    /// Requests refused because the process was shutting down: never let in,
    /// or still waiting when the queues were cleared.
    pub shutting_down_total: u64,
    /// Requests over their rate limit dispatched on spare capacity.
    pub over_limit_total: u64,
    pub queue_depth: u64,
    pub in_flight: u64,
    /// The time each decided request spent at the gate, by
    /// [`WaitOutcome`] (in `catalog::DISPATCH_WAIT_OUTCOMES` order).
    pub wait: [WaitHistogram; 2],
}

/// How a request the gate decided on left it. Index order is
/// `catalog::DISPATCH_WAIT_OUTCOMES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Dispatched,
    Refused,
}

/// One series of the dispatch-wait histogram: CUMULATIVE per-bucket counts
/// against `metrics::DISPATCH_WAIT_BOUNDS_US` (last slot: overflow) and the
/// sum of the waits, in µs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaitHistogram {
    pub buckets: [u64; crate::metrics::DISPATCH_WAIT_BUCKET_COUNT],
    pub sum_us: u64,
}

/// The live form of [`WaitHistogram`]: two relaxed increments per decision.
#[derive(Debug, Default)]
struct WaitSeries {
    buckets: [AtomicU64; crate::metrics::DISPATCH_WAIT_BUCKET_COUNT],
    sum_us: AtomicU64,
}

impl WaitSeries {
    fn record(&self, waited: Duration) {
        let us = u64::try_from(waited.as_micros()).unwrap_or(u64::MAX);
        let bounds = &crate::metrics::DISPATCH_WAIT_BOUNDS_US;
        let at = bounds.iter().position(|b| us <= *b).unwrap_or(bounds.len());
        self.buckets[at].fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
    }

    fn read(&self) -> WaitHistogram {
        WaitHistogram {
            buckets: std::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed)),
            sum_us: self.sum_us.load(Ordering::Relaxed),
        }
    }
}

/// What the gate holds right now, for the live load report. Gauges, read as
/// they are — except each learned window's decisions, which are its own
/// cumulative counts.
#[derive(Debug, Clone, Default)]
pub struct GateSnapshot {
    /// Requests in flight at each endpoint the gate has dispatched to.
    pub in_flight: HashMap<Uuid, u32>,
    /// Each endpoint's engine reading that the gate is still applying, with its
    /// age. A reading too old to act on is absent, exactly as the dispatch
    /// decision treats it.
    pub engine: HashMap<Uuid, (EndpointLoad, Duration)>,
    /// How many requests are held, per set of endpoints that could serve them
    /// and per class (`None`: a tenant with no classes). Every endpoint of one
    /// set belongs to one server: a set is the replicas of one route target.
    pub held: Vec<HeldCount>,
    /// Each endpoint whose in-flight limit is learned, and where it stands.
    pub adaptive: HashMap<Uuid, AdaptiveStatus>,
    /// Endpoints whose engine has been asked — answered or failed — at the
    /// place the configuration states for it now (its URL and engine stamp).
    /// One not in it has not been asked there yet (a gateway just started, a
    /// new URL, a Relearn): its missing reading is no silence.
    pub asked: std::collections::HashSet<Uuid>,
    /// The highest each gauge reached since the previous report: filled only by
    /// [`DispatchGate::report_snapshot`], which also starts the next interval.
    pub peaks: GatePeaks,
}

/// The highest value each gauge reached over one reporting interval. A report
/// reads instants once per heartbeat; the gate counts on every dispatch and
/// hears the engine every few seconds, so these keep what happened in between.
/// Each is at least the instant the same snapshot reports.
#[derive(Debug, Clone, Default)]
pub struct GatePeaks {
    pub in_flight: HashMap<Uuid, u32>,
    /// Requests held, per pool (the sorted endpoint set) and in total.
    pub held_pool: HashMap<Vec<Uuid>, u32>,
    /// The same per pool and class.
    pub held_class: HashMap<(Vec<Uuid>, Option<Uuid>), u32>,
    /// The engine's highest gauges over the readings taken in the interval.
    pub engine: HashMap<Uuid, EnginePeak>,
}

/// One engine's highest readings over an interval; a gauge it does not publish
/// stays `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct EnginePeak {
    pub waiting: u32,
    pub running: Option<u32>,
    pub kv_usage: Option<f64>,
    /// The most running in any ONE reading that also had a queue: what the
    /// engine sustained while it kept requests waiting — not a capacity, since
    /// an engine queues on its per-step token budget as well as on its memory
    /// or batch cap. Not `running` filtered by `waiting` afterwards — the two
    /// peaks may come from different readings.
    pub running_queued: Option<u32>,
}

impl EnginePeak {
    fn fold(&mut self, load: &EndpointLoad) {
        self.waiting = self.waiting.max(load.waiting);
        self.running = max_opt(self.running, load.running);
        self.kv_usage = max_opt(self.kv_usage, load.kv_usage);
        if load.waiting > 0 {
            self.running_queued = max_opt(self.running_queued, load.running);
        }
    }
}

/// Keep the windows `keep` names; the decisions of each one dropped join
/// `retired`, so the process's total never loses them. Every path that
/// removes a window goes through here.
fn retain_windows(
    windows: &mut HashMap<Uuid, AdaptiveWindow>,
    retired: &mut AdaptiveDecisions,
    keep: impl Fn(&Uuid) -> bool,
) {
    windows.retain(|id, window| {
        let kept = keep(id);
        if !kept {
            retired.add(&window.decisions());
        }
        kept
    });
}

/// A time between tokens in whole microseconds: what the heartbeat carries.
fn itl_micros(seconds: f64) -> u32 {
    // `as` saturates: a figure beyond u32 microseconds (over an hour a token)
    // is reported as the most it can say, never wrapped.
    (seconds * 1e6).round() as u32
}

/// The larger of two optional readings; one that is absent defers to the other.
pub fn max_opt<T: PartialOrd + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if b > a { b } else { a }),
        (a, b) => a.or(b),
    }
}

/// Where one endpoint's learned in-flight limit stands. Also what a replica
/// reports on its heartbeat (`EndpointLoadReport::adaptive`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AdaptiveStatus {
    /// The limit applied now: the window while its engine reading is fresh,
    /// else [`AdaptiveWindow::unheard_limit`] (`None`: nothing is bounded).
    pub limit: Option<u32>,
    pub state: AdaptiveState,
    /// The engine's time between tokens at low load, in microseconds
    /// ([`AdaptiveWindow::low_load_itl`]); what an automatic token-latency
    /// target is a multiple of. `None` until learned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub low_load_itl_us: Option<u32>,
    /// What the window has done since it was created, cumulative. `None`
    /// from a gateway that does not report it, and before a window exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<AdaptiveDecisions>,
}

/// Requests held for one pool, of one class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldCount {
    /// The pool: the endpoints that could serve them, sorted.
    pub endpoints: Vec<Uuid>,
    pub class_id: Option<Uuid>,
    pub count: u32,
}

/// One endpoint's bounds as the configuration states them
/// ([`DispatchGate::adopt_configuration`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointBounds {
    /// Whether the gate bounds the endpoint at all
    /// (`EndpointConfig::gated`, the one definition).
    pub gated: bool,
    /// The fixed in-flight limit, or — when `adaptive` — the learned one's ceiling.
    pub max_in_flight: Option<u32>,
    pub waiting_threshold: Option<u32>,
    pub adaptive: bool,
    /// The token-latency target a learned window keeps its engine within (its
    /// server's setting).
    pub itl_target: ItlTarget,
    /// Where the endpoint is: a learned window is about one machine.
    pub url: String,
    /// When its engine became the one it is now, as the administrator stated
    /// it (`EndpointConfig::engine_since`): a learned window is about one
    /// engine, so another stamp is another engine, as another URL is.
    pub engine_since: Option<i64>,
    /// Whether the metrics poller reads its engine
    /// (`EndpointConfig::engine_read`, the one definition).
    pub engine_read: bool,
}

/// Where the configuration places an endpoint, relative to where it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Still there (or no configuration adopted yet).
    Here,
    /// Configured elsewhere now: what was read there is about another machine.
    Moved,
    /// No longer configured at all.
    Dropped,
}

/// Operator-owned bounds.
#[derive(Debug, Clone, Copy)]
pub struct GateSettings {
    /// How long an engine's own reading is worth acting on. A reading that
    /// stops being refreshed — the engine restarted, its metrics port went
    /// away, the network broke — must EXPIRE rather than stand: a stale
    /// "busy" is otherwise the permanent answer for an endpoint that is idle,
    /// and every request for it would be held and then refused for ever.
    pub load_max_age: Duration,
    /// The hold a class that names no TTL of its own gets.
    pub default_ttl: Duration,
    /// The longest hold anything may ask for: how long a caller's connection
    /// may sit with nothing sent on it. Shutdown does not depend on it —
    /// [`DispatchGate::begin_shutdown`] refuses every hold at once.
    pub max_ttl: Duration,
    /// How many requests this process may hold at once.
    pub max_held: usize,
    /// And how many of those one pool may take, so a single saturated engine
    /// cannot consume the whole budget and refuse everyone else's.
    pub max_held_per_pool: usize,
    /// How long a request must have waited before the same request arriving
    /// again supersedes it ([`GateRequest::resend_key`]). A client that gave
    /// up has waited its own timeout first; identical requests sent together —
    /// sampling several answers, a fixed-body load test — arrive within
    /// milliseconds of each other and are all held. Not an operator setting.
    pub resend_min_age: Duration,
}

impl Default for GateSettings {
    fn default() -> Self {
        Self {
            load_max_age: Duration::from_secs(30),
            default_ttl: Duration::from_secs(10),
            // The proxy's own default (`QOS_QUEUE_TTL_MAX_MS`): keep in step.
            max_ttl: Duration::from_secs(540),
            max_held: 512,
            max_held_per_pool: 128,
            resend_min_age: Duration::from_secs(1),
        }
    }
}

/// A dispatched request's hold on an endpoint slot. Releasing it — on drop, by
/// any path, including a panic — hands the slot to the next waiter.
#[derive(Debug)]
pub struct GatePermit {
    gate: Option<Arc<DispatchGate>>,
    endpoint: Uuid,
    scope: FairnessScope,
    weight: u32,
    output_weight: f64,
    pub outcome: GateOutcome,
    pub waited: Duration,
}

impl GatePermit {
    /// A permit for a pool the gate does not manage: costs nothing and releases
    /// nothing.
    pub fn ungated() -> Self {
        Self {
            gate: None,
            endpoint: Uuid::nil(),
            scope: (WorkspaceId::new(Uuid::nil()), UserId::new(Uuid::nil())),
            weight: 1,
            output_weight: 2.0,
            outcome: GateOutcome::Immediate,
            waited: Duration::ZERO,
        }
    }

    /// The endpoint this request was admitted to, when the gate chose one.
    pub fn endpoint(&self) -> Option<Uuid> {
        self.gate.as_ref().map(|_| self.endpoint)
    }

    /// Charge the output this request produced, so the next decision between
    /// this user and another accounts for what they actually consumed.
    pub fn charge_output(&self, tokens: u32) {
        if let Some(gate) = &self.gate {
            gate.charge(self.scope, f64::from(tokens) * self.output_weight / f64::from(self.weight));
        }
    }
}

impl Drop for GatePermit {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.take() {
            gate.release(self.endpoint, self.scope);
        }
    }
}

/// A slot a release handed to a waiter, which frees itself if the waiter never
/// takes it.
///
/// `oneshot::Sender::send` succeeds while the receiver still EXISTS, not when it
/// is read — and a caller whose client disconnected is dropped without ever
/// polling. Sending the reservation itself, rather than an endpoint id the
/// receiver was trusted to convert, is what makes the count correct on that
/// path: the value's own `Drop` runs in the caller's task and gives the slot
/// back. Without it a cancelled caller leaked one slot per release, and a
/// replica's in-flight count climbed to its limit and stayed there.
struct SlotGrant {
    gate: Option<Arc<DispatchGate>>,
    endpoint: Uuid,
    scope: FairnessScope,
    /// What the waiter was charged when the slot was reserved for it. Returned
    /// with the slot if it never takes it: a request that did not run must not
    /// cost its caller, or a client that keeps disconnecting while queued falls
    /// behind for work no engine ever did.
    charge: f64,
}

impl SlotGrant {
    /// Take the slot, disarming the release on drop.
    fn claim(mut self) -> Uuid {
        self.gate = None;
        self.endpoint
    }

    /// Give the slot back WITHOUT going through `release` — for the one path
    /// that undoes a reservation while already holding the gate's lock.
    fn defuse(&mut self) {
        self.gate = None;
    }
}

impl Drop for SlotGrant {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.take() {
            gate.refund(self.scope, self.charge);
            gate.release(self.endpoint, self.scope);
        }
    }
}

/// How long a request whose session's engine is full waits for that engine
/// rather than going to another with room ([`Inner::next_release`]): about the
/// time a busy engine takes to free a slot, set against re-reading a long
/// history into a cold cache. It runs from the first time another engine
/// COULD have taken it, however long it had waited before that — under
/// saturation most waiters have waited longer than any grace — and never into
/// the last stretch of its hold ([`affinity_ends`]), so waiting for its engine
/// is never what runs it out.
pub const AFFINITY_GRACE: Duration = Duration::from_secs(5);

/// The last instant a request held from `started` for `ttl` may still wait
/// for its session's engine rather than take another: its deadline less the
/// grace, or less half its hold when that is shorter.
fn affinity_ends(started: Instant, ttl: Duration) -> Instant {
    // A hold too long to be an instant (an operator's "never refuse") waits
    // for its engine not at all, rather than panicking under the gate lock.
    started.checked_add(ttl - AFFINITY_GRACE.min(ttl / 2)).unwrap_or(started)
}

/// A caller's place in the queue, given up if the caller is dropped while it
/// still holds it ([`DispatchGate::acquire`]).
struct QueuedGuard<'a> {
    gate: &'a Arc<DispatchGate>,
    seq: u64,
    /// The queue it waits in: the only one looked through for it.
    key: Vec<Uuid>,
    armed: bool,
}

impl Drop for QueuedGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            // Not found ⇒ a release took it first: the slot is in the channel,
            // and the grant's own drop gives it back.
            self.gate.forget_waiter(&self.key, self.seq);
        }
    }
}

/// A waiter's place in the release order, lowest first: whether it is over its
/// rate limit, its class rank, whether it would miss its session's endpoint,
/// its caller's weighted consumption, and its place in arrival order
/// ([`Waiter::place`], [`Inner::next_release`]).
type ReleaseOrder = (bool, i32, bool, f64, u64);

/// A waiter's place in the give-way order, highest first: whether it is over
/// its rate limit, its class rank, its caller's weighted consumption, and its
/// place in arrival order ([`Inner::least_important_waiter`]).
type GiveWayOrder = (bool, i32, f64, u64);

/// What a waiter that gave its place up was.
struct GaveWay {
    place: u64,
    passed_over_at: Option<Instant>,
    over_limit: bool,
}

/// What an endpoint has to give now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Room {
    /// Nothing says it is full.
    free: bool,
    /// Something says it is not: an in-flight limit applies, or its engine
    /// reported its own queue recently. Without either, `free` is only silence
    /// — enough for a request within its limit, never for one over it.
    proven: bool,
}

impl Room {
    const NONE: Self = Self { free: false, proven: false };

    fn serves(self, over_limit: bool) -> bool {
        self.free && (self.proven || !over_limit)
    }
}

/// One waiting request.
struct Waiter {
    /// [`GateRequest::over_limit`].
    over_limit: bool,
    rank: i32,
    class_id: Option<Uuid>,
    scope: FairnessScope,
    /// The endpoints that can serve it, in the order routing chose.
    order: Vec<Uuid>,
    /// The one its session prefers ([`GateRequest::preferred`]), when it is
    /// among them — where its earlier turns ran, and so where their prefix is
    /// cached. `None`: it has no engine of its own to wait for, as no waiter
    /// over its limit has.
    preferred: Option<Uuid>,
    /// Until when it may still wait for its own engine rather than take another
    /// ([`affinity_ends`]).
    affinity_ends: Instant,
    /// When another engine could first have taken it — it turned that engine
    /// down for its own, or a waiter of its class that keeps its own engine
    /// went instead: the grace runs from here.
    passed_over_at: Option<Instant>,
    /// What this request costs its user the moment it is DISPATCHED. Held here
    /// rather than charged at enqueue: a request that is refused or gives up
    /// never ran, so charging it would put its user behind for work nobody did,
    /// and queueing ten requests would look like consuming ten.
    charge: f64,
    /// The waiter's identity — unique, never inherited: its own deadline, its
    /// caller's drop and the release look it up by this.
    seq: u64,
    /// Its place in arrival order, which breaks a tie between two users on the
    /// same counter: its own `seq`, or the place of the copy it superseded, so
    /// a re-send is not sent to the back for its client's impatience.
    place: u64,
    /// [`GateRequest::resend_key`].
    resend_key: Option<[u8; 32]>,
    /// When it joined the queue.
    since: Instant,
    /// The slot a release hands it, or the refusal that took its place away.
    tx: oneshot::Sender<Result<SlotGrant, GateRefusal>>,
}

impl Waiter {
    /// Whether, sent to `endpoint`, it would miss its own engine while it may
    /// still wait for it: it has one, `endpoint` is not it, and its grace has
    /// not run out.
    fn misses(&self, endpoint: Uuid, now: Instant) -> bool {
        self.preferred.is_some_and(|p| p != endpoint)
            && now < self.affinity_ends
            && self.passed_over_at.is_none_or(|t| now < t + AFFINITY_GRACE)
    }

    /// The engines it may look at: `open` leaves out those a more important
    /// waiter keeps for itself, which a waiter in the last stretch of its own
    /// hold ([`affinity_ends`]) need not respect — unless it is over its limit:
    /// that one never takes what a request within its limit turned down.
    fn view<'a, T>(&self, now: Instant, open: &'a T, room: &'a T) -> &'a T {
        if self.over_limit || now < self.affinity_ends { open } else { room }
    }

    /// Where it would go now: its own engine when that has room, else the
    /// first in its routing order that does.
    fn endpoint_in(&self, room: &HashMap<Uuid, Room>) -> Option<Uuid> {
        let has_room = |id: &Uuid| room.get(id).is_some_and(|r| r.serves(self.over_limit));
        self.preferred.filter(has_room).or_else(|| self.order.iter().copied().find(has_room))
    }
}

/// A user's weighted consumption — the one figure the release order, the
/// give-way order and the pass-over test all read; never a different one.
fn consumption(counters: &HashMap<FairnessScope, Counter>, scope: FairnessScope) -> f64 {
    counters.get(&scope).map_or(0.0, |c| c.weighted)
}

/// The fairness account of what a user takes beyond their limit: apart from
/// their own, so spare capacity used while nobody wanted it never puts their
/// requests within the limit behind a colleague's — and orders the requests
/// beyond a limit among themselves. Its second half names the account alone,
/// no user of the organisation.
fn over_limit_scope((workspace, user): FairnessScope) -> FairnessScope {
    (workspace, UserId::new(Uuid::from_u128(!user.uuid().as_u128())))
}

/// What one user has consumed here, in weighted tokens.
#[derive(Debug, Clone, Copy, Default)]
struct Counter {
    weighted: f64,
    /// How many of this user's requests are in flight. A user with none is
    /// idle, and an idle user's counter is lifted to the floor on return rather
    /// than banking credit for the wait.
    active: u32,
}

#[derive(Default)]
struct Inner {
    /// Copied from the settings so the headroom checks, which only see `Inner`,
    /// can age a reading out.
    load_max_age: Duration,
    /// Requests this gateway has in flight at each endpoint.
    in_flight: HashMap<Uuid, u32>,
    /// How many this gateway has ever dispatched to each endpoint. Monotonic:
    /// a reading records the value it was taken at, and the difference is what
    /// the engine's own gauge has not seen yet.
    dispatched: HashMap<Uuid, u64>,
    /// The bounds each endpoint declared when it was last asked for. The
    /// configuration is re-read on every request, so this follows an operator's
    /// edit without the gate subscribing to anything.
    limits: HashMap<Uuid, u32>,
    thresholds: HashMap<Uuid, u32>,
    /// The learned window of each endpoint that declares one; `limits` is then
    /// its ceiling.
    windows: HashMap<Uuid, AdaptiveWindow>,
    /// The engine each window was learned against: its URL and stamp.
    window_urls: HashMap<Uuid, (String, Option<i64>)>,
    /// Endpoints whose bounds the configuration last stated
    /// (`adopt_configuration`), with the URL and engine stamp it stated for
    /// each and whether their engine is read: their bounds are read from
    /// `limits` / `thresholds`, never from a request.
    configured: HashMap<Uuid, (String, Option<i64>, bool)>,
    /// Whether any configuration has been adopted: from then on a reading is
    /// recorded only for an endpoint, and a URL, the configuration states.
    adopted: bool,
    /// [`GateSnapshot::asked`]: set by every read of where the configuration
    /// places the endpoint, answered ([`DispatchGate::record_read`]) or failed
    /// ([`DispatchGate::record_failure`]); cleared when the configuration
    /// states the endpoint anew (`adopt_configuration`).
    asked: std::collections::HashSet<Uuid>,
    /// Adaptive endpoints a request found full since their last reading — the
    /// only thing that lets a window grow.
    limited: std::collections::HashSet<Uuid>,
    /// What each endpoint's engine last said about itself.
    load: HashMap<Uuid, EndpointLoad>,
    /// Waiters, by the set of endpoints that can serve them. Keyed by the
    /// endpoint ids so two aliases on one engine queue together, which is what
    /// makes the fairness between them real.
    queues: HashMap<Vec<Uuid>, Vec<Waiter>>,
    /// Weighted consumption per (workspace, user).
    counters: HashMap<FairnessScope, Counter>,
    /// Which of them are [`over_limit_scope`] accounts. Cleared with them.
    over_limit_accounts: std::collections::HashSet<FairnessScope>,
    held: usize,
    seq: u64,
    shutting_down: bool,
    /// The current reporting interval's peaks ([`GatePeaks`]). Raised where the
    /// gauge rises — a dispatch, an enqueue, a reading — and restarted from the
    /// instant values by [`DispatchGate::report_snapshot`].
    peaks: GatePeaks,
    /// The decisions of every window removed or replaced since the process
    /// started: with the live windows', the process's cumulative total
    /// ([`DispatchGate::adaptive_decisions_total`]), which never falls as
    /// windows come and go.
    retired_decisions: AdaptiveDecisions,
    /// The earliest grace a waiter waiting for its own engine started or
    /// renewed in the current pump ([`Inner::next_release`]): when the queue
    /// must be looked at again, though no slot frees and no reading lands.
    grace_wake: Option<Instant>,
    /// When the gate's own timer will next look at the queue
    /// ([`DispatchGate::arm_wake`]); `None` when no timer is set.
    wake_at: Option<Instant>,
}

/// The gate itself: one per proxy process, held on `AppState`.
#[derive(Debug)]
pub struct DispatchGate {
    inner: Mutex<Inner>,
    settings: GateSettings,
    held_total: AtomicU64,
    shed_total: AtomicU64,
    timeout_total: AtomicU64,
    overloaded_total: AtomicU64,
    superseded_total: AtomicU64,
    shutting_down_total: AtomicU64,
    over_limit_total: AtomicU64,
    /// The time at the gate of every request it decided on, by
    /// [`WaitOutcome`]: observed once, in [`DispatchGate::acquire`].
    wait: [WaitSeries; 2],
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("in_flight", &self.in_flight.len())
            .field("queues", &self.queues.len())
            .field("held", &self.held)
            .finish()
    }
}

impl DispatchGate {
    pub fn new(settings: GateSettings) -> Self {
        Self {
            inner: Mutex::new(Inner {
                load_max_age: settings.load_max_age,
                ..Inner::default()
            }),
            settings,
            held_total: AtomicU64::new(0),
            shed_total: AtomicU64::new(0),
            timeout_total: AtomicU64::new(0),
            overloaded_total: AtomicU64::new(0),
            superseded_total: AtomicU64::new(0),
            shutting_down_total: AtomicU64::new(0),
            over_limit_total: AtomicU64::new(0),
            wait: Default::default(),
        }
    }

    pub fn settings(&self) -> &GateSettings {
        &self.settings
    }

    /// How many requests this gateway has dispatched to an endpoint, ever.
    ///
    /// Read at the instant a reading is taken and stored on it, so what the
    /// engine's gauge has not seen yet can be worked out from the difference.
    pub fn dispatch_mark(&self, endpoint: Uuid) -> u64 {
        self.lock().dispatched.get(&endpoint).copied().unwrap_or(0)
    }

    /// Record what an endpoint's engine reports about itself.
    #[cfg(test)]
    pub(crate) fn record_load(self: &Arc<Self>, endpoint: Uuid, load: EndpointLoad) {
        let mut inner = self.lock();
        self.record_locked(&mut inner, endpoint, load);
    }

    /// Where the configuration last adopted places `endpoint`, relative to
    /// `url`, the place it was read at.
    pub fn placement(&self, endpoint: Uuid, url: &str) -> Placement {
        self.lock().placement(endpoint, url)
    }

    /// [`Self::record_load`] for a reading the poller took from `url`, unless
    /// the configuration has since moved the endpoint elsewhere or dropped it:
    /// a pass reads the targets of the configuration it started under, and
    /// what it heard from the old machine (or about an endpoint since dropped)
    /// must not stand. Records it only where [`Placement::Here`], and returns
    /// the placement. Before any configuration is adopted, every reading is.
    pub fn record_read(self: &Arc<Self>, endpoint: Uuid, url: &str, load: EndpointLoad) -> Placement {
        let mut inner = self.lock();
        let placement = inner.placement(endpoint, url);
        if placement == Placement::Here {
            self.record_locked(&mut inner, endpoint, load);
        }
        placement
    }

    /// A read the poller took from `url` that failed: no reading, but the
    /// engine has been asked there ([`GateSnapshot::asked`]) — where the
    /// configuration still places the endpoint. Returns the placement.
    pub fn record_failure(&self, endpoint: Uuid, url: &str) -> Placement {
        let mut inner = self.lock();
        let placement = inner.placement(endpoint, url);
        if placement == Placement::Here {
            inner.asked.insert(endpoint);
        }
        placement
    }

    fn record_locked(self: &Arc<Self>, inner: &mut Inner, endpoint: Uuid, load: EndpointLoad) {
        // A reading is an answer: the engine has been asked where it is.
        inner.asked.insert(endpoint);
        // A window whose readings had gone stale resumes from scratch: what it
        // last compared with is from before the silence.
        if !inner.fresh(endpoint)
            && let Some(window) = inner.windows.get_mut(&endpoint)
        {
            window.resume();
        }
        inner.load.insert(endpoint, load);
        inner.peaks.engine.entry(endpoint).or_default().fold(&load);
        let adaptive = inner.observe(endpoint, &load);
        // Its queue may have drained, or its window grown, since the last
        // read: serve whoever this makes room for rather than waiting for the
        // next release. Only a reading some bound depends on can make room —
        // one taken for the dashboards alone releases nothing, so it does not
        // scan the queues.
        if adaptive || inner.thresholds.contains_key(&endpoint) {
            self.pump(inner);
        }
    }

    /// Reconsider the queue.
    ///
    /// Releases and new readings pump on their own, but neither covers an
    /// endpoint whose reading simply EXPIRES: nothing is released (a
    /// queue-gated endpoint holds no in-flight count of ours) and no reading
    /// arrives. Without a periodic nudge the requests already waiting sit out
    /// their deadline while anything arriving after the expiry goes straight
    /// out — the same pool answering two callers differently for no reason
    /// either can see. The metrics poller calls this every tick.
    pub fn reconsider(self: &Arc<Self>) {
        let mut inner = self.lock();
        self.pump(&mut inner);
    }

    /// Forget every endpoint the configuration no longer has.
    ///
    /// An endpoint with work still in flight is kept whatever the configuration
    /// says: its permits will come back and must find their counter. Everything
    /// else is per-endpoint state that would otherwise accumulate for the life
    /// of the process, and a stale reading kept under an id that is later reused
    /// would be read as that new endpoint's.
    pub fn retain_endpoints(
        &self,
        live: &std::collections::HashSet<Uuid>,
        gated: &std::collections::HashSet<Uuid>,
    ) {
        let mut inner = self.lock();
        let busy: std::collections::HashSet<Uuid> = inner.busy();
        let keep = |id: &Uuid| live.contains(id) || busy.contains(id);
        inner.load.retain(|id, _| keep(id));
        inner.limited.retain(|id| keep(id));
        inner.in_flight.retain(|id, _| keep(id));
        inner.dispatched.retain(|id, _| keep(id));
        inner.peaks.in_flight.retain(|id, _| keep(id));
        inner.peaks.engine.retain(|id, _| keep(id));
        // An endpoint the configuration still has, but which declares no
        // capacity any more, is not gated: its old bounds must not go on being
        // applied to whoever is already queued on it, because the release path
        // reads these and a new request now takes the ungated fast path without
        // ever coming back to correct them. One the configuration has DROPPED is
        // the opposite case — what it was admitted under is the only description
        // of it left, so a busy one keeps its bounds until it is idle.
        let declared = |id: &Uuid| {
            if live.contains(id) { gated.contains(id) } else { busy.contains(id) }
        };
        inner.limits.retain(|id, _| declared(id));
        inner.thresholds.retain(|id, _| declared(id));
        let Inner { windows, window_urls, retired_decisions, .. } = &mut *inner;
        retain_windows(windows, retired_decisions, |id| declared(id));
        window_urls.retain(|id, _| windows.contains_key(id));
    }

    /// Apply the configuration's bounds to every live endpoint. From then on
    /// the gate reads an endpoint's bounds from here, never from a request —
    /// which carries a routing snapshot that may be a change behind — so this
    /// is the ONE owner of them: the fixed limit (or, when learned, the
    /// ceiling), the engine-queue bound, and the learned window. An endpoint
    /// whose limit is learned gets a window here, and starts learning from its
    /// engine before the first request; one whose limit no longer is, or whose
    /// URL or engine stamp changed (another machine or another engine: what was
    /// learned is about the old one), loses it. A switch of any kind therefore applies to whoever is already
    /// queued. An endpoint the configuration dropped keeps what it was
    /// admitted under ([`Self::retain_endpoints`] decides when that goes).
    ///
    /// Returns the endpoints the configuration now asks a reading of that the
    /// gate does not have: one whose engine is read and which it states for the
    /// first time, at another URL, or with its engine read where it was not; or
    /// one it gives a learned window. The caller reads those engines then rather
    /// than at its next pass. An endpoint stated for the first time, at
    /// another URL or with another engine stamp also loses its peaks and "found full" mark — about another
    /// machine, or from before it was dropped — and its reading too unless work
    /// is in flight or waiting on it: a reading is what holds its queue back,
    /// and forgetting it would release the whole queue to an engine never read
    /// (the new machine's reading replaces it as soon as it is taken).
    pub fn adopt_configuration(&self, bounds: &HashMap<Uuid, EndpointBounds>) -> std::collections::HashSet<Uuid> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut unread = std::collections::HashSet::new();
        for (id, b) in bounds {
            match inner.configured.get(id) {
                Some((url, since, was_read)) if *url == b.url && *since == b.engine_since => {
                    if b.engine_read && !was_read {
                        unread.insert(*id);
                    }
                    // An engine no longer read has not been asked once it is
                    // read again: its last answer may be any age by then.
                    if !b.engine_read {
                        inner.asked.remove(id);
                    }
                }
                _ => {
                    if !inner.busy().contains(id) {
                        inner.load.remove(id);
                    }
                    inner.peaks.engine.remove(id);
                    inner.limited.remove(id);
                    inner.asked.remove(id);
                    if b.engine_read {
                        unread.insert(*id);
                    }
                }
            }
        }
        inner.adopted = true;
        inner.configured =
            bounds.iter().map(|(id, b)| (*id, (b.url.clone(), b.engine_since, b.engine_read))).collect();
        let Inner { asked, configured, .. } = &mut *inner;
        asked.retain(|id| configured.contains_key(id));
        let Inner { windows, window_urls, retired_decisions, .. } = &mut *inner;
        retain_windows(windows, retired_decisions, |id| {
            bounds.get(id).is_none_or(|b| b.adaptive && window_urls.get(id) == Some(&(b.url.clone(), b.engine_since)))
        });
        for (id, b) in bounds {
            if b.adaptive {
                match inner.windows.get_mut(id) {
                    Some(window) => window.set_latency_target(b.itl_target),
                    None => {
                        let mut window = AdaptiveWindow::new(b.max_in_flight);
                        window.set_latency_target(b.itl_target);
                        inner.windows.insert(*id, window);
                        inner.window_urls.insert(*id, (b.url.clone(), b.engine_since));
                        unread.insert(*id);
                    }
                }
            }
            match b.max_in_flight {
                Some(max) => inner.limits.insert(*id, max),
                None => inner.limits.remove(id),
            };
            match b.waiting_threshold {
                Some(threshold) => inner.thresholds.insert(*id, threshold),
                None => inner.thresholds.remove(id),
            };
        }
        let Inner { windows, window_urls, .. } = inner;
        window_urls.retain(|id, _| windows.contains_key(id));
        unread
    }

    /// Refuse everything that would have to WAIT, and hold nothing further: a
    /// request held past the shutdown grace period is a request nobody ever
    /// answers. What can be dispatched right now still is — the replica is
    /// still in rotation for a few seconds, and refusing work it could do would
    /// make every rolling restart an outage for the callers in flight.
    pub fn begin_shutdown(&self) {
        let mut inner = self.lock();
        inner.shutting_down = true;
        inner.queues.clear();
        inner.held = 0;
    }

    pub fn stats(&self) -> GateStats {
        let inner = self.lock();
        GateStats {
            held_total: self.held_total.load(Ordering::Relaxed),
            shed_total: self.shed_total.load(Ordering::Relaxed),
            timeout_total: self.timeout_total.load(Ordering::Relaxed),
            overloaded_total: self.overloaded_total.load(Ordering::Relaxed),
            superseded_total: self.superseded_total.load(Ordering::Relaxed),
            shutting_down_total: self.shutting_down_total.load(Ordering::Relaxed),
            over_limit_total: self.over_limit_total.load(Ordering::Relaxed),
            queue_depth: inner.held as u64,
            in_flight: inner.in_flight.values().map(|v| u64::from(*v)).sum(),
            wait: self.wait.each_ref().map(WaitSeries::read),
        }
    }

    /// What the learned windows have decided since the process started,
    /// summed: the live windows' counts and those of every window removed or
    /// replaced. Cumulative — it never falls, whatever the configuration does.
    pub fn adaptive_decisions_total(&self) -> AdaptiveDecisions {
        let inner = self.lock();
        let mut total = inner.retired_decisions;
        for window in inner.windows.values() {
            total.add(&window.decisions());
        }
        total
    }

    /// What this process holds right now. Leaves the reporting interval alone:
    /// its `peaks` are empty ([`Self::report_snapshot`] is the one reader).
    pub fn snapshot(&self) -> GateSnapshot {
        self.lock().snapshot()
    }

    /// What the live load report sends on a heartbeat: [`Self::snapshot`] plus
    /// the peaks since the previous call, which this call ends — the next
    /// interval starts from the instants reported here, so a peak is never
    /// below its own beat's instant and never carries over a burst already
    /// reported. A heartbeat that is lost loses its interval's peaks, as it
    /// loses its instants.
    pub fn report_snapshot(&self) -> GateSnapshot {
        let mut inner = self.lock();
        let mut snapshot = inner.snapshot();
        // What is true now: the floor of this interval's peaks, and where the
        // next interval starts — built once, under the one lock.
        let now = Inner::interval_start(&snapshot);
        let mut peaks = std::mem::replace(&mut inner.peaks, now.clone());
        for (id, n) in now.in_flight {
            let p = peaks.in_flight.entry(id).or_insert(0);
            *p = (*p).max(n);
        }
        for (key, n) in now.held_class {
            let c = peaks.held_class.entry(key).or_insert(0);
            *c = (*c).max(n);
        }
        for (pool, n) in now.held_pool {
            let p = peaks.held_pool.entry(pool).or_insert(0);
            *p = (*p).max(n);
        }
        // An engine reading too old to report has no peak to report either;
        // the engine's next interval starts at its next reading.
        peaks.engine.retain(|id, _| snapshot.engine.contains_key(id));
        for (id, (load, _)) in &snapshot.engine {
            peaks.engine.entry(*id).or_default().fold(load);
        }
        snapshot.peaks = peaks;
        snapshot
    }

    /// Ask for a slot, holding the request if every endpoint is busy.
    ///
    /// The one place a decision's wait is observed: a dispatch with the time
    /// it was held (zero for one a slot took on arrival, as a queue-time
    /// histogram observes every request it scheduled), a refusal with the
    /// time it was held before it (zero for one refused on arrival). A pool
    /// the gate does not manage decided nothing and is not observed; a request
    /// whose caller is dropped while held never comes back here, so its wait
    /// is not observed either. Nor is one over its rate limit, here or in the
    /// refusal totals: that spare capacity ran out is the limit doing its work,
    /// not a pool short of capacity, which is what these figures (and the
    /// alerts on them) say.
    pub async fn acquire(
        self: &Arc<Self>,
        mut req: GateRequest,
    ) -> Result<GatePermit, Refused> {
        let over_limit = req.over_limit;
        if over_limit {
            req.scope = over_limit_scope(req.scope);
        }
        let decided = self.decide(req).await;
        match &decided {
            Ok(permit) if permit.gate.is_none() => {}
            _ if over_limit => {}
            Ok(permit) => self.wait[WaitOutcome::Dispatched as usize].record(permit.waited),
            Err(refused) => self.wait[WaitOutcome::Refused as usize].record(refused.waited),
        }
        decided
    }

    /// [`Self::acquire`]'s decision.
    async fn decide(
        self: &Arc<Self>,
        req: GateRequest,
    ) -> Result<GatePermit, Refused> {
        let gated: Vec<GateEndpoint> = req.endpoints.iter().copied().filter(|e| e.gated()).collect();
        if gated.is_empty() {
            // Nothing declares capacity: this pool is not gated, so the request
            // goes straight out and no state is touched.
            return Ok(GatePermit::ungated());
        }

        let started = Instant::now();
        let ttl = req.ttl.min(self.settings.max_ttl);
        let (mut rx, seq, key) = {
            let mut inner = self.lock();
            inner.remember(&gated);
            if req.over_limit {
                inner.over_limit_accounts.insert(req.scope);
            }
            // What the request costs its user when it goes out: the prompt, at
            // admission, so a long one is not free until its answer exists.
            let charge = f64::from(req.input_tokens) / f64::from(req.weight.max(1));

            // Sorted: the key names a SET of endpoints, and routing hands them
            // over in a per-request order (session affinity, round-robin, the
            // breaker's health reorder). Keyed as given, one pool would split
            // into a queue per ordering — each with its own share of the hold
            // budget, which is the very thing that share exists to bound.
            let order: Vec<Uuid> = gated.iter().map(|e| e.id).collect();
            let mut queue_key = order.clone();
            queue_key.sort_unstable();
            // Shutting down refuses what would have to WAIT, not what can go out
            // now: the replica stays in its load balancer's rotation for some
            // seconds after SIGTERM, and turning away requests it could serve
            // would make an ordinary rolling restart look like an outage. A
            // sheddable class is refused instead of held, and so is a request
            // over its limit where no engine's room is known.
            let may_wait = !inner.shutting_down
                && !req.sheddable
                && (!req.over_limit || gated.iter().any(|e| inner.room_of(e).proven));
            // A copy of this request still waiting is one its client gave up
            // on: refused here, before anything is measured, so the re-send
            // takes its place rather than being refused for the room the copy
            // holds — or put behind it.
            let inherited = req
                .resend_key
                .filter(|_| may_wait)
                .and_then(|k| inner.supersede(&queue_key, k, started.checked_sub(self.settings.resend_min_age), req.over_limit));
            if inherited.is_some() {
                self.superseded_total.fetch_add(1, Ordering::Relaxed);
            }
            let preferred = req.preferred.filter(|p| !req.over_limit && order.contains(p));

            let picked = inner.pick(&gated, req.over_limit);
            // Every adaptive endpoint passed over was full: its window was
            // pressed against, which is what lets it grow — while its reading
            // is fresh. Unheard, the window is not what refused.
            let passed_over = picked.map_or(gated.len(), |(index, _)| index);
            for e in &gated[..passed_over] {
                if inner.window_is_full(e.id) {
                    inner.limited.insert(e.id);
                }
            }
            // A request goes out at once only when nobody is held for these
            // endpoints — held requests are released in their order
            // ([`Inner::next_release`]), never overtaken by an arrival — and
            // when it would land on its own engine: one whose engine is full
            // while another has room waits for its own, for the same grace as
            // a held one ([`AFFINITY_GRACE`]). A request that may not wait has
            // no engine of its own to wait for.
            // A queue is removed with its last waiter (`take_waiter`), so a key
            // present is a pool someone waits in.
            let queued = inner.queues.keys().any(|k| k.iter().any(|id| order.contains(id)));
            let misses = may_wait && picked.is_some_and(|(_, e)| preferred.is_some_and(|p| p != e));
            if let Some((_, endpoint)) = picked.filter(|_| !queued && !misses) {
                inner.charge_scope(req.scope, charge);
                inner.start(endpoint, req.scope);
                inner.raise_in_flight_peak(endpoint);
                return Ok(self.permit(endpoint, &req, GateOutcome::Immediate, Duration::ZERO));
            }
            if picked.is_none() && !may_wait {
                return Err(Refused::at_once(self.unwaited_refusal(&req, inner.shutting_down)));
            }
            // Two bounds, because one is not enough. The process-wide budget is
            // what stops the gateway holding more than it can afford; the
            // per-pool share is what stops ONE saturated pool taking all of it,
            // which would turn another tenant's momentary busy endpoint into an
            // immediate refusal through a knob they cannot see.
            //
            // A full budget refuses the least important request this POOL holds
            // rather than the one arriving: released by class, it would
            // otherwise be ADMITTED by arrival, and a long-holding Background
            // burst that filled the pool would turn every Interactive request
            // after it into an immediate refusal. Only a strictly less
            // important waiter gives way, so between equals the one already
            // waiting keeps its place. Only one waiting on an engine this
            // request could use (its own pool, or one a retry narrowed or
            // widened, sharing an endpoint with it), even when only the
            // process-wide budget is full: an endpoint is one tenant's, and a
            // class rank is that tenant's own number, so reaching further would
            // let one tenant refuse another's requests. A waiter over its
            // limit is the exception: it holds only spare places, so it gives
            // a process-wide one up to any request within its limit.
            //
            // When the pool's own share is what is full, only a waiter of that
            // pool makes room in it: one taken from an overlapping pool would
            // leave this one over its share.
            //
            // Applied once the request has had a turn: one the pump releases at
            // once never held anything, so a pool full of waiters waiting out
            // their own engines refuses no arrival an idle engine takes, and
            // nobody gives way for it. A request that may not wait is never
            // held, so it takes no hold budget.
            let rank = req.rank.unwrap_or(0);
            let (tx, mut rx) = oneshot::channel();
            inner.seq += 1;
            let seq = inner.seq;
            // Whether it may be held at all, measured before it joins.
            let pool_full = inner.queues.get(&queue_key).map_or(0, Vec::len) >= self.settings.max_held_per_pool;
            let budget_full = may_wait && (pool_full || inner.held >= self.settings.max_held);
            inner.held += 1;
            inner.queues.entry(queue_key.clone()).or_default().push(Waiter {
                over_limit: req.over_limit,
                rank,
                class_id: req.class_id,
                scope: req.scope,
                preferred: preferred.filter(|_| may_wait && !budget_full),
                order,
                affinity_ends: affinity_ends(started, ttl),
                passed_over_at: inherited.as_ref().and_then(|copy| copy.passed_over_at),
                charge,
                seq,
                place: inherited.as_ref().map_or(seq, |copy| copy.place),
                resend_key: req.resend_key,
                since: started,
                tx,
            });
            // A slot a pump handed it: it never waited, the grant is in the
            // channel already.
            let granted = |rx: &mut oneshot::Receiver<Result<SlotGrant, GateRefusal>>| match rx.try_recv() {
                Ok(Ok(grant)) => Some(grant),
                _ => None,
            };
            let own_index = |inner: &Inner| inner.queues.get(&queue_key).and_then(|w| w.iter().position(|w| w.seq == seq));
            let leave = |inner: &mut Inner| {
                if let Some(index) = own_index(inner) {
                    inner.take_waiter(&queue_key, index);
                }
            };
            // Its turn may be now: an engine with room that no more important
            // waiter turned down. One that may not be held — it may not wait,
            // or the budget is full — has no engine of its own to wait for: an
            // idle engine takes it rather than it being refused for the sake of
            // its own full one, and it starts nobody's grace. One that may be
            // held starts its own grace here if it waits for its engine.
            self.pump(&mut inner);
            if let Some(grant) = granted(&mut rx) {
                return Ok(self.permit(grant.claim(), &req, GateOutcome::Immediate, Duration::ZERO));
            }
            if !may_wait {
                leave(&mut inner);
                return Err(Refused::at_once(self.unwaited_refusal(&req, inner.shutting_down)));
            }
            // Measured again: the pump may have released others and freed the
            // budget it was full of.
            let pool_full = inner.queues.get(&queue_key).map_or(0, |w| w.len().saturating_sub(1)) >= self.settings.max_held_per_pool;
            if budget_full && (pool_full || inner.held.saturating_sub(1) >= self.settings.max_held) {
                let refused = inner.least_important_waiter(&queue_key, pool_full, (req.over_limit, rank));
                let Some((key, index)) = refused else {
                    if !req.over_limit {
                        self.overloaded_total.fetch_add(1, Ordering::Relaxed);
                    }
                    leave(&mut inner);
                    return Err(Refused::at_once(GateRefusal::Overloaded));
                };
                if inner.give_way(&key, index, GateRefusal::Overloaded).is_some_and(|gone| !gone.over_limit) {
                    self.overloaded_total.fetch_add(1, Ordering::Relaxed);
                }
                // Held now, it waits for its own engine as any held request
                // does; the one refused may have been closing engines.
                if let Some(w) = own_index(&inner).and_then(|i| inner.queues.get_mut(&queue_key)?.get_mut(i)) {
                    w.preferred = preferred;
                }
                self.pump(&mut inner);
                if let Some(grant) = granted(&mut rx) {
                    return Ok(self.permit(grant.claim(), &req, GateOutcome::Immediate, Duration::ZERO));
                }
            }
            let queue = inner.queues.get(&queue_key).map(Vec::as_slice).unwrap_or_default();
            let pool = u32::try_from(queue.len()).unwrap_or(u32::MAX);
            let of_class = u32::try_from(queue.iter().filter(|w| w.class_id == req.class_id).count()).unwrap_or(u32::MAX);
            // Under the gate lock: allocate a key only for a pool or class the
            // interval has not seen yet.
            let peaks = &mut inner.peaks;
            match peaks.held_pool.get_mut(&queue_key) {
                Some(p) => *p = (*p).max(pool),
                None => {
                    peaks.held_pool.insert(queue_key.clone(), pool);
                }
            }
            let key = queue_key.clone();
            let class_key = (queue_key, req.class_id);
            match peaks.held_class.get_mut(&class_key) {
                Some(c) => *c = (*c).max(of_class),
                None => {
                    peaks.held_class.insert(class_key, of_class);
                }
            }
            self.held_total.fetch_add(1, Ordering::Relaxed);
            (rx, seq, key)
        };

        // A caller dropped while still queued — its client disconnected, and
        // axum drops the request future with this one inside it — takes its
        // place out of the queue with it. Left there, it would count against
        // the hold budgets until a release happened to reach it, which under a
        // steady stream of more important work is never: its own deadline
        // went with the future.
        let mut queued = QueuedGuard { gate: self, seq, key, armed: true };
        // Refused once held: the hold is the wait.
        let held = |reason| Refused { reason, waited: started.elapsed() };

        // The deadline and a release can land at the same instant. Rather than
        // dropping the receiver on a timeout — which would let a slot be handed
        // to a caller that is no longer listening, and leak it — the deadline
        // takes the queue lock and asks whether this waiter is still IN the
        // queue. Removal and release happen under that one lock, so exactly one
        // of them wins: still queued ⇒ nothing was sent and nothing can be;
        // already gone ⇒ the slot is ours and the value is waiting in the
        // channel.
        tokio::select! {
            biased;
            received = &mut rx => {
                // Out of the queue either way: released, given way, or the
                // queue cleared.
                queued.armed = false;
                match received {
                    Ok(Ok(grant)) => {
                        Ok(self.permit(grant.claim(), &req, GateOutcome::Held, started.elapsed()))
                    }
                    // A more important request took its place.
                    Ok(Err(refusal)) => Err(held(refusal)),
                    // The sender went away without sending: the gate is shutting down.
                    Err(_) => Err(held(self.shutting_down())),
                }
            },
            _ = tokio::time::sleep(ttl) => {
                queued.armed = false;
                if self.forget_waiter(&queued.key, seq) {
                    if !req.over_limit {
                        self.timeout_total.fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(held(GateRefusal::Timeout));
                }
                match rx.await {
                    Ok(Ok(grant)) => {
                        Ok(self.permit(grant.claim(), &req, GateOutcome::Held, started.elapsed()))
                    }
                    Ok(Err(refusal)) => Err(held(refusal)),
                    Err(_) => Err(held(self.shutting_down())),
                }
            }
        }
    }

    /// Whether a request over its limit could be dispatched or held on these
    /// endpoints now. A quick answer before the gateway works on a request it
    /// would refuse: [`Self::acquire`] decides, and may still refuse. A re-send
    /// whose copy waits here ([`GateRequest::resend_key`]) takes its place.
    pub fn has_spare_capacity(
        &self,
        endpoints: &[GateEndpoint],
        rank: Option<i32>,
        sheddable: bool,
        resend_key: Option<[u8; 32]>,
    ) -> bool {
        let gated: Vec<GateEndpoint> = endpoints.iter().copied().filter(GateEndpoint::gated).collect();
        let inner = self.lock();
        if inner.pick(&gated, true).is_some() {
            return true;
        }
        // A replica going away answers so itself: another one can take it now.
        if inner.shutting_down && !gated.is_empty() {
            return true;
        }
        if sheddable || !gated.iter().any(|e| inner.room_of(e).proven) {
            return false;
        }
        let mut pool: Vec<Uuid> = gated.iter().map(|e| e.id).collect();
        pool.sort_unstable();
        let given_up_by = Instant::now().checked_sub(self.settings.resend_min_age);
        if resend_key.is_some_and(|k| inner.waiting_copy(&pool, k, given_up_by, true).is_some()) {
            return true;
        }
        let pool_full = inner.queues.get(&pool).map_or(0, Vec::len) >= self.settings.max_held_per_pool;
        !(pool_full || inner.held >= self.settings.max_held)
            || inner.least_important_waiter(&pool, pool_full, (true, rank.unwrap_or(0))).is_some()
    }

    /// Why a request that may not wait is refused: the replica is shutting
    /// down, or its class is shed rather than held (counted).
    fn unwaited_refusal(&self, req: &GateRequest, shutting_down: bool) -> GateRefusal {
        if shutting_down {
            return self.shutting_down();
        }
        if !req.over_limit {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
        }
        GateRefusal::Shed
    }

    /// A refusal for want of a running process, counted.
    fn shutting_down(&self) -> GateRefusal {
        self.shutting_down_total.fetch_add(1, Ordering::Relaxed);
        GateRefusal::ShuttingDown
    }

    fn permit(
        self: &Arc<Self>,
        endpoint: Uuid,
        req: &GateRequest,
        outcome: GateOutcome,
        waited: Duration,
    ) -> GatePermit {
        if req.over_limit {
            self.over_limit_total.fetch_add(1, Ordering::Relaxed);
        }
        GatePermit {
            gate: Some(self.clone()),
            endpoint,
            scope: req.scope,
            weight: req.weight.max(1),
            output_weight: req.output_weight,
            outcome,
            waited,
        }
    }

    /// A dispatched request finished: free its slot and serve the next waiter.
    /// This runs on every exit path, including a panic, because the permit's
    /// `Drop` calls it — a slot that leaked would shrink the pool for good.
    fn release(self: &Arc<Self>, endpoint: Uuid, scope: FairnessScope) {
        let mut inner = self.lock();
        inner.finish(endpoint, scope);
        self.pump(&mut inner);
        // Consumption counters describe ONE busy period. With nothing in flight
        // and nobody waiting there is no contention to be fair about, and
        // keeping the numbers would let a user's past follow them into an
        // unrelated busy period hours later — served last for something nobody
        // is competing over any more.
        if inner.queues.is_empty() && inner.in_flight.values().all(|n| *n == 0) {
            inner.counters.clear();
            inner.over_limit_accounts.clear();
        }
    }

    fn charge(&self, scope: FairnessScope, amount: f64) {
        let mut inner = self.lock();
        inner.charge_scope(scope, amount);
    }

    /// Give back what was charged for a request that never ran.
    fn refund(&self, scope: FairnessScope, amount: f64) {
        let mut inner = self.lock();
        inner.refund_scope(scope, amount);
    }

    /// Drop the waiter that gave up, by its own identity — never by its scope,
    /// which one caller may hold several of: removing "the oldest of that
    /// scope" would take a sibling request that is still waiting and leave its
    /// caller queued with nobody able to release it.
    ///
    /// Returns whether it was still queued. `false` means a release already
    /// took it, and the slot it names is the caller's.
    ///
    /// The queue is pumped after: the waiter gone may have been one waiting
    /// for its own engine, which kept the engines it turned down closed to
    /// those behind it ([`Inner::next_release`]).
    fn forget_waiter(self: &Arc<Self>, key: &[Uuid], seq: u64) -> bool {
        let mut inner = self.lock();
        let Some(index) = inner.queues.get(key).and_then(|waiters| waiters.iter().position(|w| w.seq == seq)) else {
            return false;
        };
        let taken = inner.take_waiter(key, index).is_some();
        self.pump(&mut inner);
        taken
    }

    /// Hand every free slot to the waiter that should have it.
    fn pump(self: &Arc<Self>, inner: &mut Inner) {
        // Read once per pump: a hand-over changes only the room of the
        // endpoint it went to, which is read again right after.
        let mut room = inner.room();
        // Engines a waiter turned down for its own stay closed for the whole
        // pump: a release only takes room, so nothing in it reopens them.
        let mut closed = std::collections::HashSet::new();
        loop {
            let Some((queue_key, index, endpoint)) = inner.next_release(Instant::now(), &room, &mut closed) else {
                self.arm_wake(inner);
                return;
            };
            let waiter = inner.take_waiter(&queue_key, index).expect("waiter named by next_release");
            let (scope, charge) = (waiter.scope, waiter.charge);
            // Reserve the slot before handing it over, so no other waiter is
            // offered it in between.
            inner.charge_scope(scope, charge);
            inner.start(endpoint, scope);
            let grant = SlotGrant { gate: Some(self.clone()), endpoint, scope, charge };
            match waiter.tx.send(Ok(grant)) {
                // Counted toward the peak only once it is handed over: a slot
                // reserved for a caller already gone never reached the engine.
                Ok(()) => inner.raise_in_flight_peak(endpoint),
                Err(unsent) => {
                    // The caller is already gone. Undo the reservation in place —
                    // letting the grant's own `Drop` do it here would re-enter
                    // this lock — and offer the slot to the next waiter.
                    if let Ok(mut grant) = unsent {
                        grant.defuse();
                    }
                    inner.refund_scope(scope, charge);
                    inner.finish(endpoint, scope);
                }
            }
            room.insert(endpoint, inner.room_for_id(endpoint));
        }
    }

    /// Look at the queue again when the earliest grace this pump saw ends
    /// ([`Inner::grace_wake`]): a waiter that turned an idle engine down for
    /// its own may take it then, and nothing else may happen there to pump —
    /// an idle engine frees no slot. One timer per earliest instant; a later
    /// one already set stays and pumps for nothing. Outside a runtime (a
    /// synchronous caller) there is nothing to arm; the next release or
    /// reading pumps instead.
    fn arm_wake(self: &Arc<Self>, inner: &mut Inner) {
        let Some(at) = inner.grace_wake.take() else { return };
        let now = Instant::now();
        if inner.wake_at.is_some_and(|armed| armed > now && armed <= at) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        inner.wake_at = Some(at);
        let gate = Arc::downgrade(self);
        runtime.spawn(async move {
            tokio::time::sleep_until(at.into()).await;
            if let Some(gate) = gate.upgrade() {
                let mut inner = gate.lock();
                if inner.wake_at == Some(at) {
                    inner.wake_at = None;
                }
                gate.pump(&mut inner);
            }
        });
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock means a panic while the gate was being updated. The
        // state is a set of counters, none of which can be left in a shape that
        // makes a later decision unsafe, so recovering is strictly better than
        // refusing every request for the life of the process.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Inner {
    /// Endpoints with work in flight or WAITING on them. Their reading is what
    /// holds their queue back: forgetting it would make one look free and
    /// release the whole queue to an engine nobody read.
    fn placement(&self, endpoint: Uuid, url: &str) -> Placement {
        if !self.adopted {
            return Placement::Here;
        }
        match self.configured.get(&endpoint) {
            Some((at, _, _)) if at == url => Placement::Here,
            Some(_) => Placement::Moved,
            None => Placement::Dropped,
        }
    }

    fn busy(&self) -> std::collections::HashSet<Uuid> {
        self.in_flight
            .iter()
            .filter(|(_, n)| **n > 0)
            .map(|(id, _)| *id)
            .chain(self.queues.keys().flatten().copied())
            .collect()
    }

    /// The peaks an interval starts from: the gate's counts as `snapshot` has
    /// them now. The engine's start empty — its peak is over the readings
    /// taken in the interval, and the report folds the instant it sends.
    fn interval_start(snapshot: &GateSnapshot) -> GatePeaks {
        let mut held_pool: HashMap<Vec<Uuid>, u32> = HashMap::new();
        for h in &snapshot.held {
            *held_pool.entry(h.endpoints.clone()).or_insert(0) += h.count;
        }
        GatePeaks {
            in_flight: snapshot.in_flight.clone(),
            held_pool,
            held_class: snapshot.held.iter().map(|h| ((h.endpoints.clone(), h.class_id), h.count)).collect(),
            engine: HashMap::new(),
        }
    }

    /// What the gate holds now, with no peaks ([`DispatchGate::snapshot`]).
    fn snapshot(&self) -> GateSnapshot {
        GateSnapshot {
            in_flight: self.in_flight.clone(),
            engine: self
                .load
                .iter()
                .filter_map(|(id, load)| {
                    let age = load.read_at.elapsed();
                    (age <= self.load_max_age).then_some((*id, (*load, age)))
                })
                .collect(),
            held: {
                let mut counts: HashMap<(&Vec<Uuid>, Option<Uuid>), u32> = HashMap::new();
                for (endpoints, waiters) in &self.queues {
                    for w in waiters {
                        let n = counts.entry((endpoints, w.class_id)).or_insert(0);
                        *n = n.saturating_add(1);
                    }
                }
                counts
                    .into_iter()
                    .map(|((endpoints, class_id), count)| HeldCount {
                        endpoints: endpoints.clone(),
                        class_id,
                        count,
                    })
                    .collect()
            },
            adaptive: self
                .windows
                .iter()
                .map(|(id, window)| {
                    let applied = self.window_applies(*id);
                    (
                        *id,
                        AdaptiveStatus {
                            limit: self.limit_of(*id, self.limits.get(id).copied()),
                            state: if applied {
                                window.state()
                            } else if window.blind() || (self.load.contains_key(id) && !self.fresh(*id)) {
                                AdaptiveState::NoReading
                            } else {
                                AdaptiveState::Starting
                            },
                            low_load_itl_us: window.low_load_itl().map(itl_micros),
                            decisions: Some(window.decisions()),
                        },
                    )
                })
                .collect(),
            asked: self.asked.clone(),
            peaks: GatePeaks::default(),
        }
    }

    /// The first endpoint with room for one more request, in routing order,
    /// and its position.
    fn pick(&self, endpoints: &[GateEndpoint], over_limit: bool) -> Option<(usize, Uuid)> {
        endpoints.iter().position(|e| self.room_of(e).serves(over_limit)).map(|i| (i, endpoints[i].id))
    }

    fn room_of(&self, e: &GateEndpoint) -> Room {
        let (max, threshold) = self.bounds_of(e);
        self.room_under(e.id, max, threshold)
    }

    /// What endpoint `id` has to give under its fixed limit (or ceiling) and
    /// its queue bound.
    fn room_under(&self, id: Uuid, max: Option<u32>, threshold: Option<u32>) -> Room {
        let limit = self.limit_of(id, max);
        let in_flight = self.in_flight.get(&id).copied().unwrap_or(0);
        Room {
            free: limit.is_none_or(|max| in_flight < max) && self.queue_ok(id, threshold),
            proven: limit.is_some() || (threshold.is_some() && self.fresh(id)),
        }
    }

    /// An endpoint's fixed limit (or ceiling) and queue bound: the
    /// configuration's as the poller last applied it, never a request's own
    /// snapshot, which may be a change behind — except for an endpoint the
    /// poller has not seen yet.
    fn bounds_of(&self, e: &GateEndpoint) -> (Option<u32>, Option<u32>) {
        if self.configured.contains_key(&e.id) {
            (self.limits.get(&e.id).copied(), self.thresholds.get(&e.id).copied())
        } else {
            (e.max_in_flight, e.waiting_threshold)
        }
    }

    /// Whether the learned window is what refused a request here: it applies,
    /// and what is in flight has reached it. Only that is pressure on it.
    fn window_is_full(&self, id: Uuid) -> bool {
        self.window_applies(id)
            && self
                .limit_of(id, self.limits.get(&id).copied())
                .is_some_and(|limit| self.in_flight.get(&id).copied().unwrap_or(0) >= limit)
    }

    /// Whether this endpoint's engine reading is recent enough to act on.
    fn fresh(&self, id: Uuid) -> bool {
        self.load.get(&id).is_some_and(|l| l.read_at.elapsed() <= self.load_max_age)
    }

    /// The in-flight limit that applies to an endpoint now: its learned window
    /// while its engine is heard, else [`AdaptiveWindow::unheard_limit`] — the
    /// operator's ceiling, else the last learned window, else none.
    fn limit_of(&self, id: Uuid, ceiling: Option<u32>) -> Option<u32> {
        match self.windows.get(&id) {
            Some(window) if self.window_applies(id) => Some(window.limit(ceiling)),
            Some(window) => window.unheard_limit(ceiling),
            None => ceiling,
        }
    }

    /// Whether an endpoint's learned window is the limit now: it has a fresh
    /// reading and has taken a first reading with the KV gauge
    /// ([`AdaptiveWindow::steerable`]). Otherwise it is as good as unheard.
    fn window_applies(&self, id: Uuid) -> bool {
        self.windows.get(&id).is_some_and(AdaptiveWindow::steerable) && self.fresh(id)
    }

    /// Run one control step of an adaptive endpoint's window on a new reading.
    /// Returns whether the endpoint is adaptive.
    fn observe(&mut self, id: Uuid, load: &EndpointLoad) -> bool {
        if !self.windows.contains_key(&id) {
            return false;
        }
        // Pressed since the last reading, or still: a request queued for it
        // while the window — not some bound it had before — is full.
        let limited = self.limited.remove(&id)
            || (self.queues.iter().any(|(k, waiters)| !waiters.is_empty() && k.contains(&id))
                && self.window_is_full(id));
        let observation = Observation {
            waiting: load.waiting,
            running: load.running,
            kv_usage: load.kv_usage,
            counters: load.counters,
            in_flight: self.in_flight.get(&id).copied().unwrap_or(0),
            limited,
            ranks: load.ranks,
            at: load.read_at,
        };
        let ceiling = self.limits.get(&id).copied();
        if let Some(window) = self.windows.get_mut(&id) {
            window.observe(&observation, ceiling);
        }
        true
    }

    /// Whether the engine's own queue allows one more, as far as this replica
    /// knows. A reading that is missing OR too old is not an answer: the
    /// in-flight count remains the bound, because treating silence as "busy"
    /// would stall a healthy pool over a metrics outage — the failure this
    /// whole path exists to avoid.
    fn queue_ok(&self, id: Uuid, threshold: Option<u32>) -> bool {
        let Some(threshold) = threshold else {
            return true;
        };
        match self.load.get(&id) {
            Some(load) if load.read_at.elapsed() <= self.load_max_age => {
                // Dispatched since the reading, capped by what is still out:
                // a request that has finished sits in neither the engine's
                // queue nor this estimate, and one held in reserve and never
                // taken up was never there at all.
                let since = self
                    .dispatched
                    .get(&id)
                    .copied()
                    .unwrap_or(0)
                    .saturating_sub(load.mark);
                let in_flight = u64::from(self.in_flight.get(&id).copied().unwrap_or(0));
                u64::from(load.waiting).saturating_add(since.min(in_flight))
                    <= u64::from(threshold)
            }
            _ => true,
        }
    }

    /// Remember what these endpoints declare, for the release path — which sees
    /// only the ids a queue was keyed by.
    fn remember(&mut self, endpoints: &[GateEndpoint]) {
        for e in endpoints {
            // What the configuration states is recorded by the poller alone
            // (see `adopt_configuration`); a request fills in only an endpoint
            // the poller has not seen yet.
            if self.configured.contains_key(&e.id) {
                continue;
            }
            match e.max_in_flight {
                Some(max) => {
                    self.limits.insert(e.id, max);
                }
                None => {
                    self.limits.remove(&e.id);
                }
            }
            match e.waiting_threshold {
                Some(threshold) => {
                    self.thresholds.insert(e.id, threshold);
                }
                None => {
                    self.thresholds.remove(&e.id);
                }
            }
        }
    }

    fn start(&mut self, endpoint: Uuid, scope: FairnessScope) {
        *self.in_flight.entry(endpoint).or_insert(0) += 1;
        self.counters.entry(scope).or_default().active += 1;
        // Monotonic, and never reset: a reading records the value it was taken
        // at, so the difference is what reached the engine after it answered —
        // the estimate that stands in for a gauge that has not caught up.
        *self.dispatched.entry(endpoint).or_insert(0) += 1;
    }

    /// Raise the interval's in-flight peak to what is in flight now. Called
    /// where a slot is handed to a caller — never on a reservation that may
    /// still be undone.
    fn raise_in_flight_peak(&mut self, endpoint: Uuid) {
        let now = self.in_flight.get(&endpoint).copied().unwrap_or(0);
        let peak = self.peaks.in_flight.entry(endpoint).or_insert(0);
        *peak = (*peak).max(now);
    }

    /// The inverse of [`Self::start`]: the request is over, by any path.
    ///
    /// The dispatch counter is NOT wound back — it is a monotonic mark, not a
    /// gauge. What stops a finished request counting against the engine's queue
    /// is the in-flight cap in [`Self::queue_ok`], which also covers a
    /// reservation the caller never took up.
    fn finish(&mut self, endpoint: Uuid, scope: FairnessScope) {
        if let Some(n) = self.in_flight.get_mut(&endpoint) {
            *n = n.saturating_sub(1);
        }
        if let Some(counter) = self.counters.get_mut(&scope) {
            counter.active = counter.active.saturating_sub(1);
        }
    }

    /// Charge a user, lifting an idle user to the floor first.
    fn charge_scope(&mut self, scope: FairnessScope, amount: f64) {
        let floor = self.active_floor(self.over_limit_accounts.contains(&scope));
        let counter = self.counters.entry(scope).or_default();
        // With nobody working there is nothing to catch up to, and `floor` is
        // then infinite — lifting to it would put this user permanently out of
        // reach of every comparison that follows.
        if counter.active == 0 && floor.is_finite() {
            // Returning from idle: start level with the users who kept working,
            // never below them. Without this, a user who paused would arrive
            // with a long-banked credit and starve everyone else while they
            // spend it.
            counter.weighted = counter.weighted.max(floor);
        }
        counter.weighted += amount;
    }

    /// Undo a charge. Never below zero: the floor lift can have moved the
    /// counter up in between, and a negative counter would hand its owner every
    /// slot until it climbed back.
    fn refund_scope(&mut self, scope: FairnessScope, amount: f64) {
        if let Some(counter) = self.counters.get_mut(&scope) {
            counter.weighted = (counter.weighted - amount).max(0.0);
        }
    }

    /// The lowest counter among users with something in flight, or infinity
    /// when none of them is working. Accounts of use beyond a limit
    /// (`over_limit`) and accounts of use within one level only their own kind:
    /// across the two, either would move the order of the other.
    fn active_floor(&self, over_limit: bool) -> f64 {
        self.counters
            .iter()
            .filter(|(scope, c)| c.active > 0 && self.over_limit_accounts.contains(*scope) == over_limit)
            .map(|(_, c)| c.weighted)
            .fold(f64::INFINITY, f64::min)
    }


    /// The waiter that gives way when a full budget admits a request of
    /// standing `(over its limit, class rank)` for `pool`: among the waiters of
    /// `pool` alone (`own_pool_only`, when its share is what is full) or of
    /// every pool sharing an endpoint with it, one over its limit first, then
    /// the least important class, then the caller who has consumed the most,
    /// then the newest arrival — the release order without its affinity
    /// tie-break, which depends on which engine frees next and so says nothing
    /// yet. Only a waiter of strictly lesser standing is a candidate. When the
    /// process-wide budget is what is full and the request is within its
    /// limit, a waiter over its limit is a candidate in any pool: the places
    /// it holds are spare.
    fn least_important_waiter(&self, pool: &[Uuid], own_pool_only: bool, standing: (bool, i32)) -> Option<(Vec<Uuid>, usize)> {
        let mut last: Option<(GiveWayOrder, &Vec<Uuid>, usize)> = None;
        for (key, waiters) in &self.queues {
            let eligible = if own_pool_only { key.as_slice() == pool } else { key.iter().any(|id| pool.contains(id)) };
            let spare_places = !own_pool_only && !standing.0;
            for (i, w) in waiters.iter().enumerate() {
                if !(eligible || (spare_places && w.over_limit)) || (w.over_limit, w.rank) <= standing {
                    continue;
                }
                let place = (w.over_limit, w.rank, consumption(&self.counters, w.scope), w.place);
                if last.is_none_or(|(p, ..)| place > p) {
                    last = Some((place, key, i));
                }
            }
        }
        last.map(|(_, key, index)| (key.clone(), index))
    }

    /// Refuse a waiter to make room for another request: out of the queue,
    /// out of the hold budget, and told why.
    /// Returns what it was.
    fn give_way(&mut self, key: &[Uuid], index: usize, refusal: GateRefusal) -> Option<GaveWay> {
        let waiter = self.take_waiter(key, index)?;
        // A caller already gone has nobody to tell.
        let _ = waiter.tx.send(Err(refusal));
        Some(GaveWay { place: waiter.place, passed_over_at: waiter.passed_over_at, over_limit: waiter.over_limit })
    }

    /// Refuse the waiting copy of a request sent again
    /// ([`GateRequest::resend_key`]): a waiter with the same key that joined
    /// `pool` — the re-send's own — no later than `joined_by`. Only there does
    /// the copy's place free the room the re-send takes; a copy waiting for
    /// another pool is another attempt. `None` for `joined_by` (the monotonic
    /// clock is younger than the minimum age) matches nothing. Returns what the
    /// copy was, for the re-send to keep.
    fn supersede(&mut self, pool: &[Uuid], key: [u8; 32], joined_by: Option<Instant>, over_limit: bool) -> Option<GaveWay> {
        let index = self.waiting_copy(pool, key, joined_by, over_limit)?;
        self.give_way(pool, index, GateRefusal::Superseded)
    }

    /// Where the copy [`Self::supersede`] would refuse waits in `pool`, for a
    /// re-send of standing `over_limit`.
    fn waiting_copy(&self, pool: &[Uuid], key: [u8; 32], joined_by: Option<Instant>, over_limit: bool) -> Option<usize> {
        let joined_by = joined_by?;
        self.queues
            .get(pool)?
            .iter()
            .position(|w| w.resend_key == Some(key) && w.since <= joined_by && (w.over_limit || !over_limit))
    }

    /// Whether each endpoint a waiter names has room now. Room is a property
    /// of the endpoint, so it is read once per endpoint, not once per waiter.
    fn room(&self) -> HashMap<Uuid, Room> {
        let mut room = HashMap::new();
        for id in self.queues.keys().flatten() {
            room.entry(*id).or_insert_with(|| self.room_for_id(*id));
        }
        room
    }

    /// Take a waiter out of its queue and out of the hold budget — the one
    /// way any waiter leaves (released, given up, or giving way). An emptied
    /// queue goes with it: left behind, its key would keep naming its
    /// endpoints as waited on — busy to `retain_endpoints`, pressed to a
    /// learned window — long after the last waiter left.
    fn take_waiter(&mut self, key: &[Uuid], index: usize) -> Option<Waiter> {
        let waiters = self.queues.get_mut(key)?;
        if index >= waiters.len() {
            return None;
        }
        let waiter = waiters.remove(index);
        if waiters.is_empty() {
            self.queues.remove(key);
        }
        self.held = self.held.saturating_sub(1);
        Some(waiter)
    }

    /// The next waiter to release, and the endpoint it goes to, if any
    /// endpoint has room for it: a waiter within its rate limit before any
    /// over it; then the most important class; within it,
    /// a waiter that would go to the endpoint its session prefers before one
    /// that would land on another engine's cold cache ([`Waiter::misses`]);
    /// then the user who has consumed the least.
    ///
    /// A waiter that would miss is not sent elsewhere within its
    /// [`AFFINITY_GRACE`]: when it is the one that would go, it waits for its
    /// own engine instead, its grace starts if it had not, and every engine it
    /// could have taken stays closed to the waiters behind it for this pass —
    /// class order is never traded for a cache, so nobody less important (and
    /// no heavier user of its class) takes what it turned down. An engine may
    /// therefore stand idle while requests are held for others, for at most a
    /// grace each: the grace runs from the first time another engine could
    /// have taken the waiter, never into the last stretch of its hold
    /// ([`affinity_ends`]), and [`Self::grace_wake`] names when the earliest
    /// one ends, so the queue is looked at again then without a slot freeing.
    /// A waiter that would have gone first but for a waiter of its class
    /// keeping its own engine is marked passed over, which starts its grace
    /// too.
    ///
    /// A waiter goes to the first endpoint in its own routing order that has
    /// room, never to the first in the queue key — that is sorted by id, and
    /// would send every session to whichever replica's id sorts lowest.
    ///
    /// A linear scan, deliberately: the key it sorts by is the caller's WEIGHTED
    /// CONSUMPTION, which every dispatch and every refund moves, so an ordered
    /// structure would have to be re-keyed more often than it is read. The work
    /// is bounded by `max_held` — the gateway never holds more waiters than
    /// that, across every queue — times the endpoints a waiter can turn down,
    /// and it runs only when a slot frees, a reading lands or a grace ends.
    fn next_release(
        &mut self,
        now: Instant,
        room: &HashMap<Uuid, Room>,
        closed: &mut std::collections::HashSet<Uuid>,
    ) -> Option<(Vec<Uuid>, usize, Uuid)> {
        // Engines a more important waiter turned down in this pump (`closed`)
        // are closed to everyone after it — except a waiter in the last
        // stretch of its own hold ([`affinity_ends`]): another's wait for its
        // engine must not run it out either. Each round closes at least one
        // more engine, so this ends.
        // Copied only once something is closed: most pumps close nothing.
        let mut closed_view: Option<HashMap<Uuid, Room>> = (!closed.is_empty()).then(|| {
            let mut open = room.clone();
            open.extend(closed.iter().map(|id| (*id, Room::NONE)));
            open
        });
        loop {
            let open = closed_view.as_ref().unwrap_or(room);
            let mut best: Option<(ReleaseOrder, &Vec<Uuid>, usize, Uuid)> = None;
            for (key, waiters) in &self.queues {
                for (i, w) in waiters.iter().enumerate() {
                    let view = w.view(now, open, room);
                    let Some(endpoint) = w.endpoint_in(view) else { continue };
                    let order = (w.over_limit, w.rank, w.misses(endpoint, now), consumption(&self.counters, w.scope), w.place);
                    if best.as_ref().is_none_or(|(b, ..)| order < *b) {
                        best = Some((order, key, i, endpoint));
                    }
                }
            }
            // Cloned only for the winner: at 512 waiters, cloning per candidate
            // is a quarter of a million allocations per burst, every one of
            // them under the gate's own lock.
            let (winner, key, index, endpoint) = best.map(|(o, k, i, e)| (o, k.clone(), i, e))?;
            if winner.2 {
                let w = self.queues.get_mut(&key).and_then(|waiters| waiters.get_mut(index))?;
                let since = *w.passed_over_at.get_or_insert(now);
                let ends = (since + AFFINITY_GRACE).min(w.affinity_ends);
                self.grace_wake = Some(self.grace_wake.map_or(ends, |t| t.min(ends)));
                let closing = w.order.clone();
                // Whoever these engines could take now, but for the closing,
                // is woken when its own hold reaches its last stretch (which
                // the closing no longer holds back). One that would take one
                // away from its own engine starts its grace now too: a queue
                // behind a waiting head waits one grace in all, not one per
                // place.
                let Inner { queues, grace_wake, .. } = self;
                for w in queues.values_mut().flat_map(|waiters| waiters.iter_mut()) {
                    let Some(e) = w.endpoint_in(open) else { continue };
                    if w.over_limit || !closing.contains(&e) || now >= w.affinity_ends {
                        continue;
                    }
                    if w.passed_over_at.is_none() && w.misses(e, now) {
                        w.passed_over_at = Some(now);
                    }
                    let wake = w.passed_over_at.map_or(w.affinity_ends, |t| (t + AFFINITY_GRACE).min(w.affinity_ends));
                    *grace_wake = Some(grace_wake.map_or(wake, |t| t.min(wake)));
                }
                let view = closed_view.get_or_insert_with(|| room.clone());
                for id in closing {
                    closed.insert(id);
                    view.insert(id, Room::NONE);
                }
                continue;
            }
            // Whoever would have taken this same engine first, but for the
            // winner keeping its own engine there, has now been passed over
            // once: its grace runs from the first time. A waiter headed for
            // another engine — another pool's, another tenant's — was not
            // passed over at all. Marked before the hand-over is known to land:
            // one that fails offers the same slot again in the same pump, so a
            // marked waiter is either served there or passed over again at once.
            let Inner { queues, counters, .. } = self;
            // Only the pools that name this engine can hold such a waiter; the
            // endpoint check below decides, this only spares the other pools'
            // scan.
            let candidates = queues
                .iter_mut()
                .filter(|(k, _)| k.contains(&endpoint))
                .flat_map(|(_, waiters)| waiters.iter_mut())
                .filter(|w| w.passed_over_at.is_none());
            for w in candidates {
                let view = w.view(now, open, room);
                if w.endpoint_in(view) != Some(endpoint) || !w.misses(endpoint, now) {
                    continue;
                }
                if (w.over_limit, w.rank, false, consumption(counters, w.scope), w.place) < winner {
                    w.passed_over_at = Some(now);
                }
            }
            return Some((key, index, endpoint));
        }
    }

    /// Headroom for an endpoint named by a queue, where the caller no longer
    /// holds the endpoint's declared bounds. What the waiter declared is what
    /// admitted it to this queue, so the live in-flight count against the last
    /// known limit is what decides now.
    fn room_for_id(&self, id: Uuid) -> Room {
        self.room_under(id, self.limits.get(&id).copied(), self.thresholds.get(&id).copied())
    }
}

#[cfg(test)]
#[path = "dispatch_gate_tests.rs"]
mod tests;
