//! The adaptive in-flight limit: how many requests one gateway replica may have
//! running on one engine, learned from what the engine says about its KV cache.
//!
//! A fixed in-flight limit is a guess at a number that moves with the traffic:
//! the same engine fits two hundred short chats or twenty long agent contexts.
//! Set too low, the engine's batch runs half empty; set too high, the engine
//! admits more than its KV cache holds and PREEMPTS — evicts a running request
//! and recomputes it later — which burns the GPU on work it already did, and
//! the queue moves into the engine, where no priority or fairness applies.
//!
//! So the limit is a congestion window, run the way TCP runs one (additive
//! increase, multiplicative decrease), on the engine's own signals — the
//! approach of CONCUR (arXiv 2601.22705), which drives an AIMD window from KV
//! usage and prefix-cache hit rate. This window reads KV usage and not the
//! hit rate (see the token-latency target below). Each engine reading is one
//! control step:
//!
//! - **Back off** (to what is actually in flight × [`DECREASE_FACTOR`]) when
//!   the engine preempted since the last reading, or when its KV cache is at
//!   [`KV_CEILING`] — about to preempt. A cut that would not lower the window
//!   is no cut.
//! - **Hold** while the engine keeps a waiting queue of its own although its
//!   cache has room: something other than memory admits no more — its token
//!   budget per step, whole-prompt admission, or its batch cap — and more sent
//!   there would only wait in the engine, out of the gateway's priority order.
//!   Which of them binds is not readable from the engine's metrics (it
//!   publishes none of their settings), so the window names the queue, not a
//!   cause. It neither grows nor shrinks — shrinking would hand the engine to
//!   whatever ELSE keeps its queue full (another gateway still on a fixed
//!   limit, a direct client) and drive this replica to one.
//! - **Grow** only while requests were actually limited by the window and the
//!   cache is below [`KV_TARGET`], by no more requests than fit below it (see
//!   below): doubling until the first back-off (slow start), then
//!   [`ADDITIVE_STEP`] — one step per round trip, not per reading. A
//!   request's prompt reaches the cache only once its prefill is
//!   done, seconds after it was admitted, so a window grown on every reading
//!   outruns its own signal and floods the engine before the cache shows any
//!   of it. The round trip is the engine's mean time to first token since the
//!   last growth, [`PACE_MAX`] at most; an engine that publishes none is
//!   grown per reading.
//!
//! Every raise is capped by what it costs in memory ([`AdaptiveWindow::fit`]),
//! counted from what this replica has in flight ([`AdaptiveWindow::room`]);
//! where not one more request fits, the window holds
//! ([`AdaptiveState::MemoryBound`]). A request is counted at its END size: the
//! KV gauge counts only what running requests hold now, and each keeps growing
//! until it ends — the rest of its prefill, then every output token, ten
//! thousand of them on a reasoning turn — so requests admitted with the cache
//! at 0.85 reach the ceiling on their own. The gauge per running request is
//! what requests part-way through hold on average — a prompt and half an
//! answer — and the prompt and answer tokens of the requests the engine
//! finished say how much more one holds by its end
//! ([`AdaptiveWindow::growth`]): a ratio of the
//! engine's figures, so the end size is in the gauge's units, whatever a token
//! costs that engine in memory. The average is the larger of the recent one
//! and the run's, so requests just admitted, still filling their prompts, do
//! not dilute it. The memory committed is the larger of the gauge and the
//! running requests at their end size.
//!
//! The window holds the engine to a token-latency target
//! ([`AdaptiveWindow::set_latency_target`], [`ItlTarget`]): a larger batch does
//! more work but makes every request generate more slowly. By default the
//! target is automatic — [`AUTO_ITL_TARGET_RATIO`] times the engine's own
//! median gap between tokens at low load ([`AdaptiveWindow::low_load_itl`]), one or two
//! running per rank and none waiting, whoever sent them — so it means the same
//! on any engine. That figure is learned on every low-load interval, the
//! recent ones most, so it follows what changes the engine's speed without a
//! restart (another tenant of the GPU, a power cap); a restart — any of its
//! counters fell, which a change of its settings or model takes — forgets it,
//! and it is learned again. Until it is learned there is no target, and an
//! engine never at low load is never held to one. An operator may set the
//! target in milliseconds instead, or turn it off. Under a target, every raise
//! is one [`ADDITIVE_STEP`], and none is taken while the last judged
//! token-latency round ended above it. Rounds follow one another, each lasting
//! the pacing round trip — so a raise is not held for a round of its own: on a
//! prefill-bound engine a round long enough for long prompts to finish would
//! judge their prompt work. Each ends judged on the
//! engine's median gap between tokens over it ([`GapHistogram`] — never the
//! mean, which on a prefill-bound engine is mostly the stalls new prompts
//! cause, and no limit bounds those), against the target as it then
//! stands; one above it steps the window down to a step below what is in
//! flight, never more than halfway nor less than one step
//! ([`AdaptiveState::LatencyBound`]). Without one, the window does as much work
//! as memory holds — and the KV gauge cannot see what that costs an agent
//! workload: vLLM counts a finished request's cached blocks as free, so the
//! history of paused sessions is evicted at any gauge level as more requests
//! run, and comes back as recompute. A target bounds that too, since time per
//! token rises with the recompute, and nothing else in the window does: the
//! eviction starts wherever the running requests and the paused history no
//! longer fit together — no fixed gauge level marks it — and a falling
//! prefix-cache hit rate does not tell it from new content.
//!
//! A window nothing presses against never grows, so a quiet hour cannot wind
//! it up for the next burst; and one nothing has used for [`IDLE_RESTART`]
//! restarts from [`INITIAL_WINDOW`] (or below, where a cut left it) in slow
//! start — TCP's restart after idle (RFC 5681 §4.1). What the last burst taught
//! is about an engine state that has gone, and a burst after a quiet spell sent
//! out at it would land in the engine's own queue, where no class order
//! applies. As TCP keeps its slow-start threshold, slow start then ends at the
//! window it restarted from; beyond that the window grows by
//! [`ADDITIVE_STEP`]. Pressure that arrives while a step waits for its round
//! trip is kept for that step, not lost.
//!
//! A cut takes effect as the work above the new window finishes, and the
//! signal usually outlasts that (the admitted work still holds the cache). So
//! after a cut the window is not cut again until what is in flight has fallen
//! to it: a signal that persists THEN is a window genuinely too large. Cutting
//! on every reading while the flight drains would compound one overload into a
//! window a fraction of the engine's capacity.
//!
//! A replica with nothing in flight at the engine cuts nothing: the pressure is
//! someone else's (another replica, another consumer of the engine), and
//! cutting an idle window would only throttle this replica's next burst. The
//! first reading of a window — a new one, or one resuming after its readings
//! went stale — starts it from what is already in flight, never below: a window
//! adopted on a busy engine must not drop the limit under the work it finds.
//!
//! vLLM counts a cached block nobody references as FREE (it stays in the free
//! queue until evicted), so `kv_cache_usage_perc` is the memory running requests
//! hold — exactly what decides a preemption.
//!
//! Deliberately NOT claimed: that the window converges to one value (it
//! oscillates around the engine's capacity, as every AIMD window does), or that
//! N gateway replicas split an engine evenly (each runs its own window on the
//! same shared signals, which bounds the total but not the split), or that the
//! memory cap keeps the cache below its ceiling: the end size is a mean, a
//! request longer than it still grows past it, and that growth is caught only
//! by the [`KV_CEILING`] cut. Three things make it read low, and the cut
//! catches them too: requests still in their prefill hold less than a prompt,
//! which lowers the gauge's average (the run's too, while it is young); a
//! prompt prefix shared between requests is held once but counted in each
//! prompt, which lowers the growth; and the growth is a mean over requests
//! while the running set is weighted by how long each runs, so on a mixed
//! workload the long answers that dominate it grow by more than the mean (a
//! request the engine aborted is not counted at all). Two make it read high,
//! which errs on the side of memory: a sliding-window layer stops growing past
//! its window, and a hybrid model's state is a fixed cost. And
//! counting every running request at its end at once is conservative: run
//! staggered, they hold about the average together, so an answer-heavy
//! workload settles with the gauge near `KV_TARGET / growth`. Nor
//! is a mix claimed before a request has finished: until then the gauge alone
//! says. Nor that an automatic target is the best one for an engine: the
//! ratio is a starting point that held an agent workload's recompute down, and
//! the low-load figure counts the prompts computed in the same steps, so a
//! workload whose prompts are recomputed at low load as well would raise it.
//! Where this window held requests back, the figure is learned at one running
//! request per rank only, so a target holding it at two does not teach it its
//! own batch; another replica's window held there, or another consumer's
//! load, still does.
//! The window is per replica, like the static limit it replaces; so is what
//! it learns, read from the same engine.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::qos_metrics::{EngineCounters, GapHistogram, GapInterval};

/// Where a window starts, before any reading has said anything.
pub const INITIAL_WINDOW: f64 = 4.0;
/// Never below one request: a window of zero would hold everything for ever.
pub const MIN_WINDOW: f64 = 1.0;
/// The largest window without an operator ceiling.
pub const MAX_WINDOW: f64 = 1024.0;
/// Growth per round trip once slow start has ended, and the step down of a
/// round above the token-latency target.
pub const ADDITIVE_STEP: f64 = 2.0;
/// What a back-off keeps of the requests in flight.
pub const DECREASE_FACTOR: f64 = 0.5;
/// The window grows only while the memory committed is below this.
pub const KV_TARGET: f64 = 0.90;
/// At or above this KV use the engine is about to preempt: back off first.
pub const KV_CEILING: f64 = 0.97;
/// The slowest the workload's figures follow each sample ([`Workload`]):
/// their plain mean until there are this many over one (twenty), then an EWMA
/// — recent enough to follow a change of workload within some sixty readings
/// (two minutes at a two-second poll), long enough that one interval's burst of prompts or admissions
/// does not swing them.
pub const WORKLOAD_ALPHA: f64 = 0.05;
/// The most requests an engine may run per data-parallel rank (its running
/// count over its ranks: the engine balances them by count), in both
/// readings of an interval, for that interval's time per token to count as the
/// engine's low-load figure ([`AdaptiveWindow::low_load_itl`]).
pub const LOW_LOAD_RUNNING: u32 = 2;
/// Output tokens the low-load intervals must have generated, since the engine
/// was first heard or last restarted, before their time per token is a figure:
/// a handful of tokens is noise.
pub const LOW_LOAD_MIN_TOKENS: f64 = 200.0;
/// An [`ItlTarget::Auto`] target is this many times the engine's own low-load
/// time per token: a ratio, so it means the same on any engine, not a measured
/// optimum.
pub const AUTO_ITL_TARGET_RATIO: f64 = 3.0;
/// How long a window must go unused — nothing in flight here, nothing held
/// at it — before it restarts from [`INITIAL_WINDOW`].
pub const IDLE_RESTART: Duration = Duration::from_secs(30);
/// The longest a growth step, or a token-latency round, waits for the engine's
/// first tokens. An engine whose prefills all run long must not freeze the
/// window for ever.
pub const PACE_MAX: Duration = Duration::from_secs(60);

/// The token-latency target a learned limit keeps its engine within (its
/// server's setting), in seconds once applied
/// ([`AdaptiveWindow::set_latency_target`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItlTarget {
    /// [`AUTO_ITL_TARGET_RATIO`] times the engine's own time per token at low
    /// load, as the window has learned it by now
    /// ([`AdaptiveWindow::low_load_itl`]); no target until it has.
    #[default]
    Auto,
    /// The operator's own figure, in milliseconds between two tokens.
    Fixed { ms: u32 },
    /// No target: the limit grows as far as the engine's memory holds.
    Off,
}

/// The automatic token-latency target of an engine whose time between tokens
/// at low load is `low_load` seconds: [`AUTO_ITL_TARGET_RATIO`] times it.
/// `None` below one millisecond — a figure of next to nothing (an exporter
/// whose first bucket holds every gap reads as half its bound) would hold
/// the engine at one request.
/// The one formula the gateway applies and the console shows.
pub fn auto_itl_target(low_load: f64) -> Option<f64> {
    let target = low_load * AUTO_ITL_TARGET_RATIO;
    (target.is_finite() && target >= 0.001).then_some(target)
}

/// What the window did on the latest reading, as an operator reads it.
///
/// It rides the heartbeat and is stored as text, so a state this build does
/// not know reads as `Unknown` rather than failing the whole report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdaptiveState {
    /// Nothing asked for more, or nothing said to change.
    Steady,
    /// No reading has been compared with another yet.
    Starting,
    /// Requests were limited and the cache has room: the window grew, or will
    /// once the engine has shown what its last growth admitted.
    Probing,
    /// Requests were limited, but the memory committed is at [`KV_TARGET`],
    /// or one more request — at what each running one will hold — would take
    /// it past it: the window holds.
    MemoryBound,
    /// Requests were limited and the cache has room, but the window is at the
    /// operator's ceiling: raising the ceiling is what would let it grow.
    AtCeiling,
    /// The engine's inter-token latency is above the operator's target: the
    /// window holds, or stepped down.
    LatencyBound,
    /// The engine keeps requests waiting although its cache has room.
    EngineQueueing,
    /// The engine preempted, or its cache is full.
    BackingOff,
    /// No fresh reading — or one without the KV-cache gauge, which the window
    /// cannot be steered by: the ceiling, or the last learned limit, applies.
    NoReading,
    /// A state this build does not know.
    #[serde(other)]
    Unknown,
}

impl AdaptiveState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Steady => "steady",
            Self::Starting => "starting",
            Self::Probing => "probing",
            Self::MemoryBound => "memory_bound",
            Self::AtCeiling => "at_ceiling",
            Self::LatencyBound => "latency_bound",
            Self::EngineQueueing => "engine_queueing",
            Self::BackingOff => "backing_off",
            Self::NoReading => "no_reading",
            Self::Unknown => "unknown",
        }
    }

    /// The inverse of [`Self::as_str`], for a state stored as text. A word this
    /// build does not know is `Unknown`, as on the wire.
    pub fn from_stored(s: &str) -> Self {
        match s {
            "steady" => Self::Steady,
            "starting" => Self::Starting,
            "probing" => Self::Probing,
            "memory_bound" => Self::MemoryBound,
            "at_ceiling" => Self::AtCeiling,
            "latency_bound" => Self::LatencyBound,
            "engine_queueing" => Self::EngineQueueing,
            "backing_off" => Self::BackingOff,
            "no_reading" => Self::NoReading,
            _ => Self::Unknown,
        }
    }

    /// How much an operator needs to see this state: a view over several
    /// replicas shows the one that ranks highest. An unknown state says the
    /// least.
    pub fn pressure(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Steady => 1,
            Self::Starting => 2,
            Self::Probing => 3,
            Self::AtCeiling => 4,
            Self::LatencyBound => 5,
            Self::MemoryBound => 6,
            Self::EngineQueueing => 7,
            Self::BackingOff => 8,
            Self::NoReading => 9,
        }
    }
}

/// What one window has done since it was created, as cumulative counts: they
/// only rise, so a reader differences two reports (a fall is a new window — a
/// restarted process, or a limit switched off and on — and the interval is
/// skipped).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
// A kind a report does not carry reads as none, rather than failing the whole
// report — and the edge's outbox resends a record as it was stored.
#[serde(default)]
pub struct AdaptiveDecisions {
    /// The window was raised.
    pub grew: u64,
    /// The window stepped down: a round ended above the token-latency target.
    pub stepped_down: u64,
    /// Back-offs, by what caused them: the engine preempted, or its KV cache
    /// was at [`KV_CEILING`].
    pub cut_preemption: u64,
    pub cut_kv_full: u64,
    /// The window went back to [`INITIAL_WINDOW`] after [`IDLE_RESTART`]
    /// unused — no cut: an idle window says nothing about the engine.
    pub idle_restarts: u64,
}

impl AdaptiveDecisions {
    /// Add `other`'s counts to these.
    pub fn add(&mut self, other: &Self) {
        let Self { grew, stepped_down, cut_preemption, cut_kv_full, idle_restarts } = other;
        self.grew += grew;
        self.stepped_down += stepped_down;
        self.cut_preemption += cut_preemption;
        self.cut_kv_full += cut_kv_full;
        self.idle_restarts += idle_restarts;
    }
}

/// One engine reading, and what this replica did at the engine since the last.
#[derive(Debug, Clone, Copy)]
pub struct Observation {
    pub waiting: u32,
    pub running: Option<u32>,
    pub kv_usage: Option<f64>,
    pub counters: EngineCounters,
    /// Requests this replica has in flight at the engine now.
    pub in_flight: u32,
    /// Whether a request found the window full since the last reading.
    pub limited: bool,
    /// Data-parallel ranks the engine reported `running` for (≥ 1): `running`
    /// is their sum.
    pub ranks: u32,
    /// When the reading was taken.
    pub at: Instant,
}

/// What a reading is compared against.
#[derive(Debug, Clone, Copy)]
struct Previous {
    waiting: u32,
    running: Option<u32>,
    ranks: u32,
    counters: EngineCounters,
}

/// A point a pacing round is measured from: when, and the engine's first-token
/// counters then. The latest growth is one — what the next growth is paced
/// against — and so is the start of a token-latency round.
#[derive(Debug, Clone, Copy)]
struct Growth {
    at: Instant,
    ttft_sum: Option<f64>,
    ttft_count: Option<f64>,
}

impl Growth {
    fn at(obs: &Observation) -> Self {
        Self { at: obs.at, ttft_sum: obs.counters.ttft_sum, ttft_count: obs.counters.ttft_count }
    }
}

/// A token-latency round under way: where it started, and the engine's
/// inter-token histogram then.
#[derive(Debug, Clone, Copy)]
struct LatencyRound {
    start: Growth,
    gaps: Option<GapHistogram>,
}

impl LatencyRound {
    fn at(obs: &Observation) -> Self {
        Self { start: Growth::at(obs), gaps: obs.counters.itl_gaps }
    }
}

/// What a request running at the engine holds of its KV cache, summed over
/// the readings since the window last moved ([`AdaptiveWindow::fit`]): KV use
/// over requests running. With data-parallel ranks the KV is the fullest
/// rank's and the count the mean per rank (at least one: the fullest rank
/// holds what the gauge shows), and the room is the fullest rank's
/// alone: the engine balances its ranks by request count, not by memory, so
/// a new request may land on the fullest.
#[derive(Debug, Clone, Copy, Default)]
struct Footprint {
    kv: f64,
    running: f64,
}

impl Footprint {
    /// What one request holds at this reading, where requests run and the KV
    /// gauge says something.
    fn of(obs: &Observation) -> Option<Self> {
        let kv = obs.kv_usage?;
        let running = obs.running.filter(|r| *r > 0)?;
        // The fullest rank holds what the gauge shows, so at least one
        // request: fewer running than ranks is not a fraction of one there.
        Some(Self { kv, running: (f64::from(running) / f64::from(obs.ranks.max(1))).max(1.0) })
    }

    fn add(&mut self, obs: &Observation) {
        if let Some(reading) = Self::of(obs) {
            self.kv += reading.kv;
            self.running += reading.running;
        }
    }

    /// KV per running request; NaN with nothing summed.
    fn per_request(self) -> f64 {
        self.kv / self.running
    }
}

/// What the engine's workload says — about one request, and about the
/// engine's speed — each figure the plain mean of its first samples, then an
/// EWMA ([`WORKLOAD_ALPHA`]).
///
/// - `tokens`: the prompt and answer tokens of the requests that finished
///   between two consecutive readings (the engine's per-request counts, each taken once
///   its request ended — never the token flow, which counts a prompt whole when
///   its prefill ends and an answer a token at a time, and so reads all prompt
///   through every climb). A request holds its prompt once prefilled and grows
///   by every answer token until it ends, so while it runs it holds, on
///   average, its prompt and half its answer, and by its end
///   `(prompt + answer) / (prompt + answer / 2)` times that: between one (all
///   prompt) and two (all answer) ([`AdaptiveWindow::growth`]).
/// - `gauge`: the KV gauge per running request, as a ratio of sums over the
///   readings (a busy reading counts for its requests, as in [`Footprint`]).
///   A reading taken just after admissions
///   counts requests still in their prefill, holding a fraction of their
///   prompt; this figure is not diluted by one such burst, where the figure
///   since the window last moved is.
/// - `low_load`: the engine's median gap between tokens over the intervals in
///   which it ran 1 to [`LOW_LOAD_RUNNING`] requests per rank with none
///   waiting, at both ends ([`AdaptiveWindow::low_load_itl`]).
///
/// Each figure is a pair of per-interval sums (prompt and answer tokens, KV
/// and requests, the median gap times the gaps and the gaps), each a
/// mean-then-EWMA, read as their
/// ratio: it weighs every interval by what it counted, the recent ones most. The gauge and token
/// figures, being ratios of the engine's own figures, make an end size in the
/// gauge's units whatever a token costs the engine in memory, and count the
/// requests the gauge counts — every consumer's, each round of a gateway-run
/// tool loop as the engine request it is. They are the workload's, not the
/// window's, so nothing the window does resets them — not a raise (raises come
/// one round trip apart and long requests rarely end within one, so a figure
/// measured since the last raise would be young through every climb, where it
/// is needed), and not an idle restart (the climb back after a quiet spell is
/// the fastest there is). After a change of workload, or of what the engine
/// does at low load (another tenant of the GPU, a power cap), they follow at
/// the EWMA's pace, erring on the side of memory where requests turn lighter.
/// An engine restart — any of its counts fell, however long it went unheard
/// — forgets them all: the engine behind the endpoint may run other settings,
/// or another model.
#[derive(Debug, Clone, Copy, Default)]
struct Workload {
    /// Prompt and answer tokens of the requests finished per interval.
    tokens: Option<(f64, f64)>,
    intervals: u32,
    /// KV use and requests running per rank, each a mean-then-EWMA over the
    /// readings: their ratio is the figure.
    gauge: Option<(f64, f64)>,
    readings: u32,
    /// The median gap times the gaps, and the gaps, per low-load interval.
    low_load: Option<(f64, f64)>,
    low_load_intervals: u32,
    /// Tokens the low-load intervals generated, in all.
    low_load_tokens: f64,
    /// The last value each counter a restart is read from had — kept through
    /// readings that went stale or lacked it, so a restart behind them is
    /// still seen as one ([`Counters::of`]).
    seen: Counters,
    /// A restart was read at the latest reading: the interval from it says
    /// nothing either — were the fall one scrape short of a series, its
    /// return would read as that series' whole lifetime in one interval.
    after_restart: bool,
}

/// The engine's cumulative counts a restart is read from: tokens finished, and
/// the inter-token and first-token histograms' counts — whole numbers all,
/// never a histogram's sum of seconds, which can dip without a restart (summed
/// across processes in another order); a restart takes these down with it.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Counters([Option<f64>; 4]);

impl Counters {
    fn of(c: &EngineCounters) -> Self {
        Self([c.finished_prompt_tokens, c.finished_generation_tokens, c.itl_count, c.ttft_count])
    }

    /// These, where a reading has them, else the last ones seen.
    fn or(self, last: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i].or(last.0[i])))
    }

    /// Whether any counter fell below the last value it had.
    fn fell_from(&self, last: &Self) -> bool {
        self.0.iter().zip(&last.0).any(|(now, last)| matches!((now, last), (Some(now), Some(last)) if now < last))
    }
}

impl Workload {
    /// KV per running request over the readings; `None` with none.
    fn held(&self) -> Option<f64> {
        self.gauge.map(|(kv, running)| kv / running)
    }
}

/// Learn one interval's sums into a ratio figure: each a mean-then-EWMA step.
fn learn_pair(figure: &mut Option<(f64, f64)>, n: &mut u32, x: (f64, f64)) {
    *n = n.saturating_add(1);
    let (a, b) = figure.unzip();
    *figure = Some((learn(a, *n, x.0, WORKLOAD_ALPHA), learn(b, *n, x.1, WORKLOAD_ALPHA)));
}

/// One step of a plain-mean-then-EWMA figure: the `n`th sample `x` moves it
/// `1/n` of the way while that is more than `alpha`, then `alpha`.
fn learn(figure: Option<f64>, n: u32, x: f64, alpha: f64) -> f64 {
    let alpha = (1.0 / f64::from(n)).max(alpha);
    let mean = figure.unwrap_or(x);
    mean + alpha * (x - mean)
}

/// One engine's window at one gateway replica.
#[derive(Debug, Clone)]
pub struct AdaptiveWindow {
    window: f64,
    /// Doubling until the first back-off.
    slow_start: bool,
    previous: Option<Previous>,
    /// The latest growth, which the next one is paced against. `None` after a
    /// restart: the first growth of a busy period is not held back.
    grown: Option<Growth>,
    /// Since when nothing has been in flight here and nothing held at the
    /// window — the reading that started the idle spell.
    idle_since: Option<Instant>,
    /// Where slow start ends — TCP's `ssthresh`: the window an idle restart
    /// set back, or the one a cut left. `None` doubles until the first
    /// back-off.
    slow_start_threshold: Option<f64>,
    /// The window has restarted in the current idle spell: every later idle
    /// reading of the spell leaves it, and its threshold, alone.
    restarted: bool,
    /// The window was pressed against at a reading whose growth step was
    /// still waiting for its round trip: the next paced reading grows on it.
    pressed_unpaced: bool,
    state: AdaptiveState,
    /// Whether the window has ever been set by the engine's own behaviour — a
    /// control step that moved it, or a first reading that found work in
    /// flight. Until then it is only the starting guess.
    learned: bool,
    /// Whether the latest reading LACKED the KV-cache gauge. Such a reading is
    /// no reading to the window: it cannot grow on it, nor tell a full cache
    /// from an empty one, so it compares nothing, moves nothing and teaches
    /// nothing — and the reading after it that has the gauge seeds afresh.
    blind: bool,
    /// A cut has not yet taken effect: what is in flight is still above the
    /// window. Until it falls to it, a lasting signal cuts nothing more.
    cut_pending: bool,
    /// What one running request holds, since the window last moved.
    footprint: Footprint,
    /// What the engine's workload says about one request.
    workload: Workload,
    /// The token-latency target, as its server sets it
    /// ([`Self::latency_target`] is what applies now).
    latency_setting: ItlTarget,
    /// The token-latency round under way, while a target applies.
    latency_round: Option<LatencyRound>,
    /// The last round that ended measured the engine above the target: no
    /// raise until one ends within it.
    over_target: bool,
    /// The engine publishes its inter-token figures, as the last round that
    /// ended found (or the reading a round started at): only then does a
    /// verdict hold a raise, and only then is every raise a step
    /// ([`Self::grown_window`]).
    latency_measurable: bool,
    decisions: AdaptiveDecisions,
}

/// Whether a round started at `g` — what a growth admitted reaching the cache,
/// or a token-latency round — is done by this reading: as long has passed as
/// the engine's mean time to first token over the requests that got one since.
/// None getting one since means nothing admitted has shown up yet.
/// [`PACE_MAX`] ends any wait; an engine publishing no first-token figures —
/// or whose counters fell, a restart — ends every round at once.
///
/// Deliberately the mean of what showed since, not of every request the round
/// admitted: the quick first tokens end a round before a long prompt it let in
/// is done. A round held until then judges, on an engine whose prompts stall
/// its decodes, the prompt work alone — under a token-latency target it holds
/// the window at one request, and the queue behind it times out.
fn round_trip_done(g: Growth, obs: &Observation) -> bool {
    let elapsed = obs.at.saturating_duration_since(g.at);
    if elapsed >= PACE_MAX {
        return true;
    }
    match (rise(g.ttft_count, obs.counters.ttft_count), rise(g.ttft_sum, obs.counters.ttft_sum)) {
        (Some(count), Some(sum)) => {
            if count == 0.0 {
                return false;
            }
            elapsed.as_secs_f64() >= sum / count
        }
        _ => true,
    }
}

/// The largest the window may be: the operator's ceiling (whatever it is —
/// capping it silently would report "at ceiling" below the one they set), else
/// [`MAX_WINDOW`].
fn cap(ceiling: Option<u32>) -> f64 {
    ceiling.map_or(MAX_WINDOW, |c| f64::from(c.max(1)))
}

/// Not one more request fits below [`KV_TARGET`] ([`AdaptiveWindow::fit`]):
/// the memory, not the window, is what holds it.
fn none_fits(fit: Option<f64>) -> bool {
    fit.is_some_and(|f| f < 1.0)
}

/// How much a cumulative counter rose between two readings. `None` when either
/// is missing, or it FELL — the engine restarted, and the interval says nothing.
fn rise(previous: Option<f64>, current: Option<f64>) -> Option<f64> {
    match (previous, current) {
        (Some(p), Some(c)) if c >= p => Some(c - p),
        _ => None,
    }
}

impl AdaptiveWindow {
    /// A window with no token-latency target until it follows its server's
    /// setting ([`Self::set_latency_target`], which the dispatch gate calls as
    /// it adopts the window): a figure it was not given is not assumed.
    pub fn new(ceiling: Option<u32>) -> Self {
        Self {
            window: INITIAL_WINDOW.min(cap(ceiling)),
            slow_start: true,
            previous: None,
            grown: None,
            idle_since: None,
            slow_start_threshold: None,
            restarted: false,
            pressed_unpaced: false,
            state: AdaptiveState::Starting,
            learned: false,
            blind: false,
            cut_pending: false,
            footprint: Footprint::default(),
            workload: Workload::default(),
            latency_setting: ItlTarget::Off,
            latency_round: None,
            over_target: false,
            latency_measurable: false,
            decisions: AdaptiveDecisions::default(),
        }
    }

    /// Follow its server's token-latency target ([`ItlTarget`]). A changed
    /// setting starts its rounds afresh — what the last round measured was
    /// judged against another figure — and, on a window that has learned
    /// anything, ends slow start: that window was found under the old rule,
    /// and doubling from it (a target turned off) would send a batch the
    /// engine was never shown. A new window keeps its slow start. An
    /// [`ItlTarget::Auto`] target moving with what the window learns is no
    /// change of setting: a round is judged against the target as it stands
    /// when the round ends.
    pub fn set_latency_target(&mut self, target: ItlTarget) {
        if self.latency_setting != target {
            self.latency_setting = target;
            self.latency_round = None;
            self.over_target = false;
            self.latency_measurable = false;
            if self.learned {
                self.slow_start = false;
            }
        }
    }

    /// The token-latency target that applies now, in seconds: the operator's
    /// figure, or [`AUTO_ITL_TARGET_RATIO`] times the engine's low-load time
    /// per token once learned ([`auto_itl_target`]). `None`: no target —
    /// none set, a zero one, or an automatic one still learning.
    pub fn latency_target(&self) -> Option<f64> {
        match self.latency_setting {
            ItlTarget::Off => None,
            ItlTarget::Fixed { ms } => (ms > 0).then(|| f64::from(ms) / 1000.0),
            ItlTarget::Auto => self.low_load_itl().and_then(auto_itl_target),
        }
    }

    /// Whether a target holds the window: one applies, and the engine
    /// publishes the inter-token figures it is held against, as the last round
    /// that ended found (or the reading a round started at).
    fn latency_gates(&self) -> bool {
        self.latency_measurable && self.latency_target().is_some()
    }

    /// What the window has done since it was created ([`AdaptiveDecisions`]).
    pub fn decisions(&self) -> AdaptiveDecisions {
        self.decisions
    }

    /// The engine's median gap between tokens, in seconds, over the intervals
    /// in which it ran 1 to [`LOW_LOAD_RUNNING`] requests per rank with none
    /// waiting — whoever sent them — each interval's median weighted by the
    /// gaps it made, the recent intervals most ([`Workload`], [`GapHistogram`]). `None` until those intervals have
    /// generated [`LOW_LOAD_MIN_TOKENS`]; forgotten at an engine restart.
    /// Learned whatever the target setting: it is what an automatic target is.
    pub fn low_load_itl(&self) -> Option<f64> {
        let w = &self.workload;
        let (sum, count) = w.low_load?;
        (w.low_load_tokens >= LOW_LOAD_MIN_TOKENS && count > 0.0).then(|| sum / count)
    }

    /// The limit while the engine is NOT heard: the last learned window within
    /// the ceiling — releasing more onto an engine whose metrics stopped
    /// answering (often because it is overloaded) would drop priority and
    /// fairness at the worst moment — else, with nothing ever learned, the
    /// ceiling, else no limit: an engine never heard is not held to a starting
    /// guess. After an idle restart that is the restarted window: a burst whose
    /// engine goes unheard must not go out at the size the restart took back.
    /// Deliberately, at the price of a low limit for as long as an outage that
    /// begins right after a restart lasts — the engine is not heard, so nothing
    /// can show that more would be safe.
    pub fn unheard_limit(&self, ceiling: Option<u32>) -> Option<u32> {
        if self.learned { Some(self.limit(ceiling)) } else { ceiling }
    }

    /// The readings went stale: the next one is a first reading again, compared
    /// with nothing and starting from what is in flight then.
    pub fn resume(&mut self) {
        self.previous = None;
    }

    /// Whether the latest reading lacked the KV-cache gauge.
    pub fn blind(&self) -> bool {
        self.blind
    }

    /// Whether the window is a limit: it has taken a first reading WITH the
    /// KV-cache gauge. Before that it has not seen what is in flight, and
    /// applying it could put the limit under work already out; and without
    /// the gauge it could never grow — an engine publishing only its queue
    /// would sit at a guess for ever.
    pub fn steerable(&self) -> bool {
        self.previous.is_some()
    }

    /// How many requests may be in flight now: the window, within the ceiling.
    pub fn limit(&self, ceiling: Option<u32>) -> u32 {
        // Truncation is the intent: a window of 5.9 admits five. The value is
        // within [1, cap(ceiling)] and the cap is a u32 or MAX_WINDOW, so the
        // cast cannot saturate.
        (self.window.min(cap(ceiling)).floor() as u32).max(1)
    }

    pub fn state(&self) -> AdaptiveState {
        self.state
    }

    /// One control step, on a reading the window has not seen before.
    pub fn observe(&mut self, obs: &Observation, ceiling: Option<u32>) {
        self.blind = obs.kv_usage.is_none();
        if self.blind {
            // Not a reading the window can use (see `blind`): the next one
            // with the gauge is a first reading again.
            self.resume();
            self.state = AdaptiveState::NoReading;
            return;
        }
        let previous = self.previous.replace(Previous {
            waiting: obs.waiting,
            running: obs.running,
            ranks: obs.ranks,
            counters: obs.counters,
        });
        let kv = obs.kv_usage;
        self.learn_workload(previous.as_ref(), obs);

        let preempted = previous
            .and_then(|p| rise(p.counters.preemptions, obs.counters.preemptions))
            .is_some_and(|d| d > 0.0);
        let cache_full = kv.is_some_and(|k| k >= KV_CEILING);

        // Taken now whatever this reading does, so it is never carried twice.
        let carried = std::mem::take(&mut self.pressed_unpaced);
        let flight = f64::from(obs.in_flight);
        if previous.is_none() {
            // A first reading only seeds: never below the work already out
            // there (see the module comment), and nothing to compare with.
            // Whatever it shows is acted on at the next reading. Only work
            // above the starting guess teaches anything.
            self.moved();
            self.footprint.add(obs);
            // A new round from here; a verdict stands until one is judged —
            // readings that went stale say nothing about the latency.
            self.latency_round = None;
            self.learned |= flight > self.window;
            self.window = self.window.max(flight).clamp(MIN_WINDOW, cap(ceiling));
            self.idle_since = None;
            self.restarted = false;
            self.state = AdaptiveState::Starting;
            return;
        }
        self.restart_if_idle(obs);
        self.footprint.add(obs);
        let round_over = self.time_latency(obs);
        // Pressure a reading could not act on, waiting for its round trip,
        // counts at the next one — while there is still work out. With nothing
        // in flight nothing presses the window: the pressure ended with it.
        let pressed = obs.limited || (carried && obs.in_flight > 0);
        let before = self.window;
        if flight <= self.window {
            self.cut_pending = false;
        }
        if preempted || cache_full {
            // Half of what is in flight, never half of an unused window — and
            // never below MIN_WINDOW. Nothing more while an earlier cut has not
            // taken effect (see the module comment). A cut that would not lower
            // the window is no cut: nothing is counted, and nothing waits on
            // it. Nothing in flight here: the pressure is not this replica's
            // to relieve.
            let to = (flight * DECREASE_FACTOR).max(MIN_WINDOW);
            if obs.in_flight > 0 && to < self.window && !self.cut_pending {
                self.window = to;
                self.moved();
                self.slow_start = false;
                // TCP's `ssthresh` after a loss: what a restart's slow start
                // stops at, should this window go idle before it has grown
                // past the guess again.
                self.slow_start_threshold = Some(self.window.max(MIN_WINDOW));
                self.cut_pending = true;
                // Named by the loss first: a preemption on a full cache is a
                // preemption cut.
                let cause = if preempted {
                    &mut self.decisions.cut_preemption
                } else {
                    &mut self.decisions.cut_kv_full
                };
                *cause += 1;
            }
            self.state = if obs.in_flight > 0 { AdaptiveState::BackingOff } else { AdaptiveState::Steady };
        } else if round_over && obs.in_flight > 0 {
            // A whole round above the token-latency target: a step below what
            // runs, never more than halfway down from the window and never
            // less than one step — an oversized window would otherwise admit
            // the next burst whole, and one round of latency (perhaps another
            // consumer's) must not drop a window in a lull to what happens to
            // run. Once the last step has taken effect, so a step never
            // compounds while the flight drains to it, and only where there is
            // a step to take (at one request the window holds). Before the
            // engine's own queue: a queueing engine running slower than the
            // target is still sent fewer. Nothing in flight here: the latency
            // is someone else's.
            if flight <= self.window.floor() && self.window.floor() > MIN_WINDOW {
                let window = self.window.floor();
                self.window = (window - ADDITIVE_STEP)
                    .min((flight - ADDITIVE_STEP).max(window * DECREASE_FACTOR))
                    .max(MIN_WINDOW);
                self.moved();
                self.slow_start = false;
                self.decisions.stepped_down += 1;
            }
            self.state = AdaptiveState::LatencyBound;
        } else if let Some(p) = previous
            && obs.waiting > 0
            && p.waiting > 0
            && kv.is_some_and(|k| k < KV_TARGET)
        {
            // The engine is holding a queue of its own with memory to spare:
            // hold (see the module comment).
            self.state = AdaptiveState::EngineQueueing;
        } else if pressed && kv.is_some_and(|k| k < KV_TARGET) {
            self.grow_if_paced(obs, ceiling);
        } else if pressed {
            self.state = AdaptiveState::MemoryBound;
        } else {
            self.state = AdaptiveState::Steady;
        }
        // Learned is what the ENGINE moved; a ceiling clamp below teaches nothing.
        self.learned |= self.window != before;
        self.window = self.window.clamp(MIN_WINDOW, cap(ceiling));
    }

    /// One growth step on a reading pressed with room: none where not one more
    /// request fits below [`KV_TARGET`] ([`Self::fit`]), none while the last
    /// judged token-latency round ended above the target, none at the ceiling,
    /// none before what the last step admitted has had its round trip (the
    /// pressure waits for it), else [`Self::grown_window`] within what fits,
    /// and the next step paced against this one.
    fn grow_if_paced(&mut self, obs: &Observation, ceiling: Option<u32>) {
        let fit = self.fit(obs);
        let room = self.room(obs, fit, f64::from(obs.waiting));
        // Memory first: a window at its ceiling, or over its latency target,
        // with no room either would grow no further for either.
        if none_fits(fit) {
            self.state = AdaptiveState::MemoryBound;
        } else if self.over_target && self.latency_gates() {
            self.state = AdaptiveState::LatencyBound;
        } else if self.window >= cap(ceiling) {
            self.state = AdaptiveState::AtCeiling;
        } else if self.room(obs, fit, 0.0).is_some_and(|r| r < 1.0) {
            // More would fit, but the window's open slots already hold it:
            // nothing in flight runs in them, and nothing to raise.
            self.state = AdaptiveState::Steady;
        } else if room.is_some_and(|r| r < 1.0) {
            // What waits in the engine's queue takes the room: it holds
            // nothing yet, but will.
            self.state = AdaptiveState::MemoryBound;
        } else if !self.paced(obs) {
            self.pressed_unpaced = true;
            self.state = AdaptiveState::Probing;
        } else {
            let to = Self::within(self.window, self.grown_window(), room);
            self.grow_to(to);
            self.raised(obs);
            self.state = AdaptiveState::Probing;
        }
    }

    /// How many more requests fit below [`KV_TARGET`], each counted at what it
    /// will hold by its end.
    ///
    /// What one running request holds is the KV gauge per running request:
    /// the larger of this reading's and the mean over the readings since the
    /// window last moved ([`Footprint`]) — a raise, a cut, a step down — so a
    /// workload that changed while it held is not averaged into the next raise
    /// for longer than that. A shift to longer requests shows in the reading
    /// before the mean, which would otherwise admit them at the short ones'
    /// size. That is what requests part-way through hold on average, and a
    /// request keeps growing until it ends: the gauge counts it only as far as
    /// it has got. Its END size is the larger of that and the run's figure
    /// ([`Workload`] — which requests just admitted and still in their
    /// prefill, holding a fraction of their prompt, do not dilute), times the
    /// engine's growth ([`Self::growth`]), in the gauge's own units. The
    /// memory committed is the larger of the gauge and the running requests at
    /// the end size — the engine's count where it publishes one, else this
    /// replica's own — so requests still growing are counted at their end.
    /// Being the run's, the end size follows a shift to lighter requests only
    /// as its EWMA does, which errs on the side of memory.
    ///
    /// Before a finished request has taught the mix there is no end size, and
    /// the gauge as it stands says. `None` where nothing measured
    /// says — no request seen running, or none holding memory yet — and the
    /// raise is not capped. Whole requests, never below none.
    fn fit(&self, obs: &Observation) -> Option<f64> {
        let kv = obs.kv_usage?;
        let now = Footprint::of(obs);
        let held = now.map_or(f64::NAN, Footprint::per_request).max(self.footprint.per_request());
        // `f64::max` takes the other side of a NaN: a figure missing is no
        // figure, and with neither the end size is NaN too, which caps nothing.
        let end = self.growth().map(|growth| held.max(self.workload.held().unwrap_or(f64::NAN)) * growth);
        let per_request = end.unwrap_or(held);
        if !(per_request.is_finite() && per_request > 0.0) {
            return None;
        }
        // The gauge already counts what running requests hold now; only the
        // end size says what they will hold. An engine that publishes no
        // running count still runs this replica's own (those not waiting in
        // its queue); one that does is believed — a request between the rounds
        // of a gateway-run tool loop holds a slot here and nothing there.
        let running = match now {
            Some(f) => f.running,
            None => (f64::from(obs.in_flight) - f64::from(obs.waiting)).max(0.0) / f64::from(obs.ranks.max(1)),
        };
        let committed = kv.max(running * end.unwrap_or(0.0));
        Some(((KV_TARGET - committed) / per_request).floor().max(0.0))
    }

    /// How much more a running request holds by its end than requests
    /// running hold on average ([`Workload`]): between one and two. `None`
    /// before an interval has taught the mix.
    fn growth(&self) -> Option<f64> {
        let (prompt, answer) = self.workload.tokens?;
        let whole = prompt + answer;
        (whole > 0.0).then(|| whole / (prompt + answer / 2.0))
    }

    /// Learn the workload from a reading ([`Workload`]): what running requests
    /// hold, where requests run and the gauge says something; and, from the
    /// counters' rise since the PREVIOUS reading — two readings a scrape apart,
    /// never across readings that went stale, whose one rise would weigh
    /// minutes of traffic as one interval — the token mix of the requests that
    /// finished, the time per token at low load, and the time to first token.
    /// An interval with nothing to count says nothing, nor one with a counter
    /// missing. A counter that fell below the last value it had is an engine
    /// restart — however many readings ago that value was taken, so a restart
    /// that outlasts the readings' freshness is still seen where its counters
    /// have not yet climbed past the old ones — and what the workload taught is
    /// forgotten first: the engine behind the endpoint may run other settings,
    /// or another model.
    fn learn_workload(&mut self, previous: Option<&Previous>, obs: &Observation) {
        let now = Counters::of(&obs.counters);
        let last = self.workload.seen;
        // A reading without a counter keeps its last value: one partial
        // scrape must not hide the restart behind it.
        self.workload.seen = now.or(last);
        let after_restart = std::mem::take(&mut self.workload.after_restart);
        let restarted = now.fell_from(&last);
        if restarted {
            self.workload = Workload { seen: now, after_restart: true, ..Workload::default() };
        }
        if let Some(f) = Footprint::of(obs) {
            let w = &mut self.workload;
            w.readings = w.readings.saturating_add(1);
            let (k, r) = w.gauge.unzip();
            w.gauge = Some((learn(k, w.readings, f.kv, WORKLOAD_ALPHA), learn(r, w.readings, f.running, WORKLOAD_ALPHA)));
        }
        // An interval across a restart, or the one after it, says nothing.
        let Some(p) = previous.filter(|_| !restarted && !after_restart) else {
            return;
        };
        // Low load is one or two running per rank and nothing waiting, at both
        // ends: an engine that keeps a queue is held back by prompts it has not
        // yet admitted, and its time per token is not the low-load figure. A
        // prompt admitted at once still shares its steps with the running
        // decodes, and is counted — as a target would see it. Where this
        // window held requests back, only one running per rank counts: a
        // target holding it at two would otherwise teach the figure its own
        // batch and raise itself, while one alone batches nothing — and a
        // window a too-tight target held at one learns the engine's real
        // figure there, and is let go.
        let most = if obs.limited { 1 } else { LOW_LOAD_RUNNING };
        let low_load = |r: Option<u32>, waiting: u32, ranks: u32| {
            waiting == 0 && r.is_some_and(|r| (1..=most.saturating_mul(ranks.max(1))).contains(&r))
        };
        if low_load(p.running, p.waiting, p.ranks)
            && low_load(obs.running, obs.waiting, obs.ranks)
            && let (Some(before), Some(now)) = (p.counters.itl_gaps, obs.counters.itl_gaps)
            && let Some(GapInterval { gaps, median: Some(median) }) = now.since(&before)
        {
            // Each interval's median, weighed by the gaps it made.
            let w = &mut self.workload;
            learn_pair(&mut w.low_load, &mut w.low_load_intervals, (median * gaps, gaps));
            w.low_load_tokens += gaps;
        }
        let before = (p.counters.finished_prompt_tokens, p.counters.finished_generation_tokens);
        let after = (obs.counters.finished_prompt_tokens, obs.counters.finished_generation_tokens);
        let (Some(prompt), Some(answer)) = (rise(before.0, after.0), rise(before.1, after.1)) else {
            return;
        };
        if !(prompt.is_finite() && answer.is_finite() && prompt + answer > 0.0) {
            return;
        }
        let w = &mut self.workload;
        learn_pair(&mut w.tokens, &mut w.intervals, (prompt, answer));
    }

    /// The whole requests the window may add: what this replica has in flight
    /// plus `fit` ([`Self::fit`]), above the window's limit — less `waiting`
    /// in the engine's own queue, which holds nothing yet but will once it
    /// runs (counted whole, whoever sent it). A slot the window holds open
    /// while nothing runs in it is not room either: the KV gauge counts only
    /// what runs, so it would be counted free and filled on top of what fits.
    /// `None` where nothing caps a raise.
    fn room(&self, obs: &Observation, fit: Option<f64>, waiting: f64) -> Option<f64> {
        let running_here = (f64::from(obs.in_flight) - waiting).max(0.0);
        fit.map(|f| (running_here + f - self.window.floor()).max(0.0))
    }

    /// A raise of `window` to `to`, capped at the room ([`Self::room`]).
    fn within(window: f64, to: f64, room: Option<f64>) -> f64 {
        room.map_or(to, |r| to.min(window.floor() + r))
    }

    /// The window was raised at this reading: counted, the next growth paced
    /// against it, and what one request holds measured afresh from here.
    fn raised(&mut self, obs: &Observation) {
        self.decisions.grew += 1;
        self.grown = Some(Growth::at(obs));
        self.moved();
    }

    /// The window moved, or starts afresh: what one running request holds is
    /// measured again from here — the requests a move admits or sheds change
    /// it. What the workload says is kept ([`Workload`]).
    fn moved(&mut self) {
        self.footprint = Footprint::default();
    }

    /// End the token-latency round under way once its round trip is done
    /// ([`round_trip_done`]), and judge it: its median gap between tokens against
    /// the target as it stands now. A round in which no token was generated,
    /// or whose counters fell, says nothing: the last verdict stands, and
    /// nothing steps down. A histogram no longer published drops the verdict:
    /// the window runs as without a target until a round measures again. Returns whether a round just ended
    /// above the target. With no target applying — none set, or an automatic
    /// one still learning — nothing is timed, and no earlier verdict stands.
    fn time_latency(&mut self, obs: &Observation) -> bool {
        let Some(target) = self.latency_target() else {
            // A target that held the window and went (an automatic one whose
            // engine restarted) ends slow start, as a setting turned off
            // does: the window was found under it.
            if self.latency_measurable && self.learned {
                self.slow_start = false;
            }
            self.latency_round = None;
            self.over_target = false;
            self.latency_measurable = false;
            return false;
        };
        let Some(round) = self.latency_round else {
            // Whether the target can hold is settled per round, not per
            // scrape: one reading short of a counter changes nothing. Not
            // measurable, the window runs as without a target until a round
            // measures again, so a verdict kept across stale readings goes
            // with it, as when the histogram goes mid-round.
            self.latency_measurable = obs.counters.itl_gaps.is_some();
            self.over_target &= self.latency_measurable;
            self.latency_round = Some(LatencyRound::at(obs));
            return false;
        };
        if !round_trip_done(round.start, obs) {
            return false;
        }
        self.latency_round = Some(LatencyRound::at(obs));
        match (round.gaps, obs.counters.itl_gaps) {
            // The histogram missing now: the engine is not publishing what the
            // target is held against, and the window runs as without one until
            // a round measures again — so the last verdict goes with it.
            (_, None) => {
                self.latency_measurable = false;
                self.over_target = false;
                false
            }
            (Some(before), Some(now)) => match now.since(&before) {
                Some(interval) => {
                    self.latency_measurable = true;
                    // A round with no gap says nothing: the last verdict stands.
                    let Some(median) = interval.median else {
                        return false;
                    };
                    self.over_target = median > target;
                    self.over_target
                }
                // Counts that fell (a restart), or other bounds: the round
                // says nothing, and the standing is kept for the next.
                None => false,
            },
            // Missing at the round's start only: the next round measures.
            (None, Some(_)) => false,
        }
    }

    /// TCP's restart after idle (RFC 5681 §4.1): a window nothing has used for
    /// [`IDLE_RESTART`] goes back to [`INITIAL_WINDOW`] in slow start. An idle
    /// window says nothing about the engine, so this is no cut.
    fn restart_if_idle(&mut self, obs: &Observation) {
        // A learned window has no engine-queue bound beside it, so a request
        // held for this endpoint is held by its window — `limited`.
        if obs.in_flight > 0 || obs.limited {
            self.idle_since = None;
            self.restarted = false;
            return;
        }
        let since = *self.idle_since.get_or_insert(obs.at);
        if self.restarted || obs.at.saturating_duration_since(since) < IDLE_RESTART {
            return;
        }
        self.restarted = true;
        self.decisions.idle_restarts += 1;
        // Slow start ends at the window it restarts from when that had grown
        // past the guess. One at or below it keeps the threshold it had: a
        // cut's, so a window an overload left small grows additively as it did
        // before the spell; or none, so a window that never learned anything
        // doubles as any new one does.
        if self.window > INITIAL_WINDOW {
            self.slow_start_threshold = Some(self.window);
        }
        self.window = self.window.min(INITIAL_WINDOW);
        self.slow_start = true;
        self.cut_pending = false;
        self.grown = None;
        self.pressed_unpaced = false;
        // A latency verdict from before the spell is about an engine state that
        // has gone, as the window is.
        self.latency_round = None;
        self.over_target = false;
        self.moved();
    }

    /// The window one growth step makes: doubled in slow start, up to the
    /// slow-start threshold where one is set (reaching it ends slow start,
    /// [`Self::grow_to`]), else — or under a token-latency target —
    /// [`ADDITIVE_STEP`] more.
    fn grown_window(&self) -> f64 {
        // Under a latency target every raise is a step: a doubling judged
        // within the target can land at twice the batch that met it, and the
        // way back is a step per round. An engine that publishes no
        // inter-token figures is run as without one.
        if !self.slow_start || self.latency_gates() {
            return self.window + ADDITIVE_STEP;
        }
        let doubled = self.window * 2.0;
        match self.slow_start_threshold {
            Some(threshold) if doubled >= threshold => {
                if threshold > self.window { threshold } else { self.window + ADDITIVE_STEP }
            }
            _ => doubled,
        }
    }

    /// Take a raise to `to` — a [`Self::grown_window`], perhaps capped by the
    /// room. Slow start ends where the raise reaches its threshold, not where
    /// memory stopped it short: the threshold is still the window to return to
    /// once there is room.
    fn grow_to(&mut self, to: f64) {
        if self.slow_start && self.slow_start_threshold.is_some_and(|t| to >= t) {
            self.slow_start = false;
            self.slow_start_threshold = None;
        }
        self.window = to;
    }

    /// Whether the work the latest growth admitted can have reached the cache
    /// ([`round_trip_done`]).
    fn paced(&self, obs: &Observation) -> bool {
        self.grown.is_none_or(|g| round_trip_done(g, obs))
    }
}

#[cfg(test)]
#[path = "adaptive_concurrency_tests.rs"]
mod tests;
