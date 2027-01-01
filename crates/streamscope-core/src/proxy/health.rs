//! Per-upstream-server passive circuit breaker for the proxy data plane.
//!
//! Failover is reactive — a dead upstream still costs the *first* request of
//! every routing decision a connect-timeout before the proxy fails over. This
//! breaker makes that cost transient: it counts consecutive transport-level
//! failures (no HTTP response) per upstream server and, once a threshold trips,
//! deprioritizes that server during target selection so a healthy sibling is
//! tried first. Recovery is lazy and traffic-driven — after a cooldown the next
//! selection promotes the server to a single half-open trial; a reachable
//! response closes the breaker, another failure reopens it (same episode).
//!
//! Invariants (keep these when editing):
//! - **Fail-open**: the breaker only *reorders* candidates; it never removes the
//!   last target for an alias. [`CircuitBreaker::order_targets`] returns a
//!   permutation of every index, so an all-tripped alias keeps its original
//!   order. A false-negative can never zero out an alias.
//! - **Transport-only**: an HTTP error status (incl. 5xx) means the server
//!   answered — it counts as [`record_reachable`](CircuitBreaker::record_reachable)
//!   and does NOT trip the breaker (reactive retry already handles it). Only
//!   connect / DNS / TLS / timeout failures count as
//!   [`record_failure`](CircuitBreaker::record_failure). The caller classifies.
//! - **One half-open trial in flight** per server, claimed atomically — a second
//!   concurrent selection sees the server as `Down` until the trial resolves.
//! - **One operator event per outage episode**: only the Closed→Open edge emits
//!   a `down`, only an Open/HalfOpen→Closed edge emits an `up`; a failed
//!   half-open trial reopens the *same* episode silently.
//!
//! The half-open trial is promoted to the *front* of the candidate list so it
//! receives traffic even when a healthy sibling exists (otherwise a survivor
//! always serves first and the recovering server never gets a trial). The caller
//! validates capabilities and builds the upstream body against the first target,
//! so trial promotion assumes a **homogeneous failover pool** (the redundant-route
//! norm — same model/protocol behind one alias). In a heterogeneous pool a trial
//! request is still validated/translated against the recovering target; if that
//! target lacks a capability the request needs it may error rather than fail over
//! — bounded to roughly one request per cooldown until the pool's primary next
//! fails over and recovers the target through the fail-open path.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;

use super::outcome::ProviderLabel;
use crate::config::TenantId;
use serde::{Deserialize, Serialize};

/// A breaker health transition worth surfacing to operators. Emitted by the
/// proxy on a breaker edge, forwarded to admin over the edge channel as the
/// `health_transition_event` message, where it becomes an operator notification.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthTransitionEvent {
    pub tenant_id: uuid::Uuid,
    /// UUID of the `upstream_servers` row when the target carries one; `None`
    /// for keyless pass-through / default-upstream targets (keyed by URL host),
    /// in which case the notification cannot deep-link to a specific server.
    pub upstream_server_id: Option<String>,
    /// The replica endpoint whose breaker moved — each replica trips on its
    /// own. `None` for a pass-through target, which has no endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<uuid::Uuid>,
    /// That endpoint's URL, for the notification text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    /// Provider + model of the target that tripped/recovered (for the message).
    pub provider: String,
    pub model: String,
    /// `"down"` when the breaker opened, `"up"` when it closed.
    pub new_status: String,
    /// Short human reason (the transport error on `down`, "recovered" on `up`).
    pub reason: String,
    /// Wall-clock second the breaker OPENED for this episode — shared by the
    /// `down` + `up` events so admin dedups them as one outage episode.
    pub episode_epoch: i64,
}

/// A replica endpoint answered that it does not serve a model it was sent
/// (the engine's "model not found"). The request moved on to another endpoint
/// of the model; admin counts these so the server page can flag an endpoint
/// assumed — or listed — to serve a model it does not. Forwarded to admin as
/// the `endpoint_model_missing` message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EndpointModelMissing {
    pub tenant_id: uuid::Uuid,
    pub endpoint_id: uuid::Uuid,
    /// The endpoint's URL when it refused: admin records the report only
    /// while the endpoint still points there.
    pub url: String,
    /// The upstream model name the endpoint refused.
    pub model: String,
}

/// What the proxy reports to admin about upstream health, one channel for both.
#[derive(Clone, Debug)]
pub enum EdgeHealthEvent {
    Transition(HealthTransitionEvent),
    ModelMissing(EndpointModelMissing),
}

/// How long after its last attempt a replica endpoint still counts as one this
/// gateway routes to. Admin counts a server down only when every gateway that
/// routes to an endpoint has it out of rotation; a gateway that stopped
/// sending there this long ago has no say.
pub const ROUTES_TO_WINDOW: Duration = Duration::from_secs(600);

/// Where a target's breaker stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    /// In rotation.
    Closed,
    /// Out of rotation: cooling down, or cooled down and waiting for the next
    /// request to claim its trial.
    Open,
    /// Out of rotation with one trial request claimed: its answer closes the
    /// breaker, its failure opens it again.
    HalfOpen,
}

impl BreakerState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }

    /// Whether the breaker holds its target out of rotation: open, or open
    /// with its single trial in flight.
    pub fn holds_out(self) -> bool {
        !matches!(self, Self::Closed)
    }
}

/// One target this gateway routes to — an attempt within [`ROUTES_TO_WINDOW`],
/// answered or not — and where its breaker stands. Sent in full on every
/// heartbeat (`endpoint_states`), so admin's view is at most one beat behind
/// whatever was dropped, reordered or edited in between — a URL change, a lost
/// event, a reconnect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointState {
    pub tenant_id: uuid::Uuid,
    /// The replica endpoint. `None` for a pass-through target: the gateway is
    /// sent its URL alone, and admin finds the endpoint by it (a pass-through
    /// server has exactly one).
    pub endpoint_id: Option<uuid::Uuid>,
    /// The URL it was last reached at: admin records the state only while the
    /// endpoint still points there.
    pub url: String,
    /// The target's breaker. A pass-through's is its URL host's
    /// ([`target_key`]), shared by every pass-through to that host.
    pub breaker: BreakerState,
}

/// The last attempt this gateway made at a replica endpoint.
#[derive(Clone, Debug)]
struct Reached {
    tenant_id: TenantId,
    endpoint_id: uuid::Uuid,
    url: String,
    at: Instant,
}

/// The last attempt this gateway made at a pass-through target of one tenant:
/// its URL, under breaker `key`.
#[derive(Clone, Debug)]
struct PassedThrough {
    url: String,
    key: String,
    at: Instant,
}

impl EdgeHealthEvent {
    /// The edge→admin message type and payload. Each kind has its own type, so
    /// an admin that does not know `endpoint_model_missing` ignores it.
    pub fn into_message(self) -> (&'static str, serde_json::Value) {
        match self {
            EdgeHealthEvent::Transition(e) => {
                ("health_transition_event", serde_json::to_value(e).unwrap_or_default())
            }
            EdgeHealthEvent::ModelMissing(e) => {
                ("endpoint_model_missing", serde_json::to_value(e).unwrap_or_default())
            }
        }
    }
}

/// Build the breaker key for a target: its upstream-server UUID when present,
/// else the URL host (so keyless pass-through / default-upstream targets still
/// trip as a unit). The key only needs to be stable per physical upstream.
pub fn target_key(upstream_server_id: Option<&str>, url: &str) -> String {
    if let Some(id) = upstream_server_id {
        return id.to_string();
    }
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    let host = after_scheme.split('/').next().unwrap_or(after_scheme);
    format!("url:{host}")
}

#[derive(Debug)]
enum State {
    Closed { consecutive_failures: u32 },
    Open { opened_at: Instant, episode_epoch: i64 },
    /// A half-open trial was claimed at `claimed_at`. It resolves to Closed/Open
    /// when the trial request records its outcome — but a request can early-return
    /// (capability/translation failure) after claiming and before forwarding, so a
    /// trial older than `cooldown` is treated as stale and re-promoted to a fresh
    /// trial by `peek` / `try_claim_trial`. Without that self-heal a leaked claim
    /// would strand the server in `Down` forever and it would never recover.
    HalfOpen { claimed_at: Instant, episode_epoch: i64 },
}

struct Entry {
    state: State,
    /// The provider of the target that failed last: what an open breaker is
    /// reported under.
    provider: ProviderLabel,
    /// When a request last tried the target (an outcome recorded, or a trial
    /// claimed): an open breaker nothing tries any more — a server removed, a
    /// route moved — changes state never, and [`CircuitBreaker::stats`] counts
    /// it only within [`ROUTES_TO_WINDOW`] of this, as the stands do.
    touched: Instant,
}

/// Where a target sits in selection preference for one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// Closed — fully healthy.
    Healthy,
    /// Open and cooldown elapsed — eligible to claim the single half-open trial.
    TrialEligible,
    /// Open and still cooling, or a half-open trial already in flight.
    Down,
}

/// The transition a `record_*` call produced, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition {
    /// Closed → Open (the breaker tripped). Carries the episode epoch for dedup.
    Opened { episode_epoch: i64 },
    /// Open / HalfOpen → Closed (the server recovered).
    Recovered { episode_epoch: i64 },
}

/// Lock-free per-server circuit breaker. Cheap to share behind an `Arc`; every
/// method takes `&self` and shards on the key via [`DashMap`].
pub struct CircuitBreaker {
    entries: DashMap<String, Entry>,
    /// The last attempt at each replica endpoint, by breaker key — what
    /// [`Self::endpoint_states`] reports. Independent of `enabled`: a gateway
    /// that keeps no breaker still routes to what it reaches.
    reached: DashMap<String, Reached>,
    /// The last attempt at each pass-through target, by tenant then URL (one
    /// entry per URL): its breaker is keyed by the URL host alone, shared
    /// across tenants and URLs, while what admin hangs a stand on is one
    /// tenant's server. A tenant's few URLs are a list, so the request path
    /// finds its entry by the borrowed URL, allocating nothing.
    passed_through: DashMap<TenantId, Vec<PassedThrough>>,
    enabled: bool,
    failure_threshold: u32,
    cooldown: Duration,
    /// Transitions since the process started, cumulative, in
    /// `catalog::BREAKER_TRANSITIONS` order: opened, closed, trial_failed.
    transitions: [AtomicU64; 3],
}

/// What the breakers hold now and every transition they made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BreakerStats {
    /// Targets out of rotation by [`ProviderLabel`], in
    /// `catalog::BREAKER_STATES` order: cooling down (a target whose cooldown
    /// has elapsed stays here until a request claims its trial), and with a
    /// trial request claimed.
    pub out: [[u64; 2]; ProviderLabel::COUNT],
    /// Cumulative: opened, closed, trial_failed.
    pub transitions: [u64; 3],
}

const OPENED: usize = 0;
const CLOSED: usize = 1;
const TRIAL_FAILED: usize = 2;

impl CircuitBreaker {
    pub fn new(enabled: bool, failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            entries: DashMap::new(),
            reached: DashMap::new(),
            passed_through: DashMap::new(),
            enabled,
            // A zero threshold would trip with no margin; clamp to at least one.
            failure_threshold: failure_threshold.max(1),
            cooldown,
            transitions: Default::default(),
        }
    }

    /// The breakers' states now (one pass over the map: a scrape-rate call)
    /// and their cumulative transitions. A breaker counts only while a request
    /// tried its target within [`ROUTES_TO_WINDOW`], or within one cooldown
    /// when that is longer: routing skips a cooling-down target without
    /// touching it, and the first request after the cooldown claims its trial
    /// (and touches it) — so a breaker still on a live route is never left
    /// out, while one nothing tries any more drops out.
    pub fn stats(&self) -> BreakerStats {
        let mut out = [[0; 2]; ProviderLabel::COUNT];
        let now = Instant::now();
        let window = ROUTES_TO_WINDOW.max(self.cooldown);
        for e in self.entries.iter().filter(|e| now.duration_since(e.touched) <= window) {
            match e.state {
                State::Closed { .. } => {}
                State::Open { .. } => out[e.provider.index()][0] += 1,
                State::HalfOpen { .. } => out[e.provider.index()][1] += 1,
            }
        }
        BreakerStats { out, transitions: self.transitions.each_ref().map(|t| t.load(Ordering::Relaxed)) }
    }

    fn count(&self, transition: usize) {
        self.transitions[transition].fetch_add(1, Ordering::Relaxed);
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// `keys` reordered healthy first, WITHOUT claiming a half-open trial —
    /// for a caller that records no outcome (the response cache's embedding
    /// call), which must never hold a trial it will not resolve. Fail-open
    /// like [`Self::order_targets`]: nothing is dropped.
    pub fn healthy_first(&self, keys: &[String]) -> Vec<usize> {
        if !self.enabled {
            return (0..keys.len()).collect();
        }
        let now = Instant::now();
        let (mut healthy, mut rest): (Vec<usize>, Vec<usize>) =
            (0..keys.len()).partition(|&i| matches!(self.peek(&keys[i], now), Slot::Healthy));
        healthy.append(&mut rest);
        healthy
    }

    /// Where the breaker for `key` stands; a target it never tripped on is
    /// closed.
    fn state_of(&self, key: &str) -> BreakerState {
        self.entries.get(key).map_or(BreakerState::Closed, |e| match e.state {
            State::Closed { .. } => BreakerState::Closed,
            State::Open { .. } => BreakerState::Open,
            State::HalfOpen { .. } => BreakerState::HalfOpen,
        })
    }

    /// Note an attempt at replica endpoint `endpoint_id`, under breaker `key`,
    /// that reached it — answered or not.
    pub fn note_reached(&self, key: &str, tenant_id: TenantId, endpoint_id: uuid::Uuid, url: &str) {
        let now = Instant::now();
        // Updated under the guard `get_mut` holds: an `insert` while it is
        // alive would wait on the same shard lock for ever.
        if let Some(mut r) = self.reached.get_mut(key) {
            if r.url == url && r.tenant_id == tenant_id {
                // The hot path: one attempt after another at the same replica.
                r.at = now;
            } else {
                *r = Reached { tenant_id, endpoint_id, url: url.to_string(), at: now };
            }
            return;
        }
        self.reached.insert(key.to_string(), Reached { tenant_id, endpoint_id, url: url.to_string(), at: now });
    }

    /// Note an attempt at pass-through target `url` of `tenant_id`, under
    /// breaker `key`, that reached it — answered or not.
    pub fn note_passed_through(&self, key: &str, tenant_id: TenantId, url: &str) {
        let now = Instant::now();
        // Updated under the shard guard `entry` holds, found by the borrowed URL.
        let mut targets = self.passed_through.entry(tenant_id).or_default();
        match targets.iter_mut().find(|p| p.url == url) {
            Some(p) => {
                p.at = now;
                if p.key != key {
                    p.key = key.to_string();
                }
            }
            None => targets.push(PassedThrough { url: url.to_string(), key: key.to_string(), at: now }),
        }
    }

    /// Every replica endpoint and pass-through target this gateway routes to
    /// — reached within `window`, stretched to twice the breaker's cooldown so
    /// a target held out is still stated while it cools — with where the
    /// breaker ITSELF stands (never the report bookkeeping, which can lag it),
    /// each once: an endpoint by its id, a pass-through by its tenant and URL.
    /// Targets
    /// reached longer ago are forgotten here, an open breaker's included:
    /// nothing has tried it since its cooldown ended (not even a half-open
    /// trial, which a request to its route would claim), so this gateway no
    /// longer routes there and has no say — rather than holding a server
    /// "down" for ever after its route was removed, or its endpoint disabled
    /// and re-enabled.
    pub fn endpoint_states(&self, window: Duration) -> Vec<EndpointState> {
        let now = Instant::now();
        let window = window.max(self.cooldown.saturating_mul(2));
        self.reached.retain(|_, r| now.duration_since(r.at) <= window);
        self.passed_through.retain(|_, targets| {
            targets.retain(|p| now.duration_since(p.at) <= window);
            !targets.is_empty()
        });
        let endpoints = self.reached.iter().map(|r| EndpointState {
            tenant_id: r.tenant_id.uuid(),
            endpoint_id: Some(r.endpoint_id),
            url: r.url.clone(),
            breaker: self.state_of(r.key()),
        });
        let mut states: Vec<EndpointState> = endpoints.collect();
        for targets in self.passed_through.iter() {
            states.extend(targets.iter().map(|p| EndpointState {
                tenant_id: targets.key().uuid(),
                endpoint_id: None,
                url: p.url.clone(),
                breaker: self.state_of(&p.key),
            }));
        }
        states
    }

    /// Reorder target indices by health for one request, claiming at most one
    /// half-open trial. Returns a permutation of `0..keys.len()` ordered
    /// `[claimed-trial?, healthy.., down..]`, stable within each band. Fail-open:
    /// every index is present, so an all-down alias keeps its original order.
    pub fn order_targets(&self, keys: &[String]) -> Vec<usize> {
        if !self.enabled {
            return (0..keys.len()).collect();
        }
        let now = Instant::now();
        let mut trial: Option<usize> = None;
        let mut healthy = Vec::new();
        let mut down = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            match self.peek(key, now) {
                Slot::Healthy => healthy.push(i),
                Slot::Down => down.push(i),
                Slot::TrialEligible => {
                    if trial.is_none() && self.try_claim_trial(key, now) {
                        trial = Some(i);
                    } else {
                        down.push(i);
                    }
                }
            }
        }
        let mut out = Vec::with_capacity(keys.len());
        out.extend(trial);
        out.append(&mut healthy);
        out.append(&mut down);
        out
    }

    fn peek(&self, key: &str, now: Instant) -> Slot {
        match self.entries.get(key) {
            None => Slot::Healthy,
            Some(e) => match &e.state {
                State::Closed { .. } => Slot::Healthy,
                // An Open whose cooldown elapsed, or a HalfOpen whose trial never
                // resolved within a cooldown (a claim leaked by an early-return),
                // is eligible for a fresh trial.
                State::Open { opened_at, .. } if now.duration_since(*opened_at) >= self.cooldown => {
                    Slot::TrialEligible
                }
                State::HalfOpen { claimed_at, .. }
                    if now.duration_since(*claimed_at) >= self.cooldown =>
                {
                    Slot::TrialEligible
                }
                // Open and still cooling, or a half-open trial in flight.
                State::Open { .. } | State::HalfOpen { .. } => Slot::Down,
            },
        }
    }

    /// Atomically claim the single half-open trial — promoting an eligible `Open`,
    /// or re-claiming a `HalfOpen` whose prior trial leaked (older than cooldown).
    /// Returns `true` only for the caller that won the claim (others see `Down`).
    fn try_claim_trial(&self, key: &str, now: Instant) -> bool {
        let Some(mut e) = self.entries.get_mut(key) else {
            return false;
        };
        let episode = match e.state {
            State::Open { opened_at, episode_epoch }
                if now.duration_since(opened_at) >= self.cooldown =>
            {
                episode_epoch
            }
            State::HalfOpen { claimed_at, episode_epoch }
                if now.duration_since(claimed_at) >= self.cooldown =>
            {
                episode_epoch
            }
            _ => return false,
        };
        e.state = State::HalfOpen { claimed_at: now, episode_epoch: episode };
        e.touched = now;
        true
    }

    /// Record that `key` returned an HTTP response — reachable, whether a success
    /// or an error status. Resets the failure streak and closes the breaker if it
    /// was open. Returns `Some(Recovered)` only on an Open/HalfOpen→Closed edge.
    pub fn record_reachable(&self, key: &str) -> Option<Transition> {
        if !self.enabled {
            return None;
        }
        let mut e = self
            .entries
            .entry(key.to_string())
            .or_insert_with(|| Entry {
                state: State::Closed { consecutive_failures: 0 },
                provider: ProviderLabel::OTHER,
                touched: Instant::now(),
            });
        e.touched = Instant::now();
        match e.state {
            State::Closed { consecutive_failures } => {
                if consecutive_failures != 0 {
                    e.state = State::Closed { consecutive_failures: 0 };
                }
                None
            }
            State::Open { episode_epoch, .. } | State::HalfOpen { episode_epoch, .. } => {
                e.state = State::Closed { consecutive_failures: 0 };
                self.count(CLOSED);
                Some(Transition::Recovered { episode_epoch })
            }
        }
    }

    /// Record a transport-level failure (no HTTP response). Trips the breaker on
    /// the `failure_threshold`-th consecutive failure. A failed half-open trial
    /// reopens the *same* episode silently (returns `None`). Returns
    /// `Some(Opened)` only on the Closed→Open edge.
    pub fn record_failure(&self, key: &str, provider: ProviderLabel) -> Option<Transition> {
        if !self.enabled {
            return None;
        }
        let now = Instant::now();
        let mut e = self
            .entries
            .entry(key.to_string())
            .or_insert_with(|| Entry { state: State::Closed { consecutive_failures: 0 }, provider, touched: now });
        e.touched = now;
        e.provider = provider;
        match e.state {
            State::Closed { consecutive_failures } => {
                let n = consecutive_failures + 1;
                if n >= self.failure_threshold {
                    let episode_epoch = unix_now();
                    e.state = State::Open { opened_at: now, episode_epoch };
                    self.count(OPENED);
                    Some(Transition::Opened { episode_epoch })
                } else {
                    e.state = State::Closed { consecutive_failures: n };
                    None
                }
            }
            State::HalfOpen { episode_epoch, .. } => {
                // Trial failed → reopen the SAME episode (restart cooldown), no
                // new operator event — one `down` per outage, not per trial.
                e.state = State::Open { opened_at: now, episode_epoch };
                self.count(TRIAL_FAILED);
                None
            }
            // Already open: a fail-open last-resort attempt failed. No edge.
            State::Open { .. } => None,
        }
    }

    /// Test-only: backdate an open/half-open entry's clock so cooldown is
    /// considered elapsed without sleeping.
    #[cfg(test)]
    fn backdate(&self, key: &str, by: Duration) {
        if let Some(mut e) = self.entries.get_mut(key) {
            match &mut e.state {
                State::Open { opened_at, .. } => {
                    *opened_at = opened_at.checked_sub(by).unwrap_or(*opened_at);
                }
                State::HalfOpen { claimed_at, .. } => {
                    *claimed_at = claimed_at.checked_sub(by).unwrap_or(*claimed_at);
                }
                State::Closed { .. } => {}
            }
        }
    }
}

fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    const COOLDOWN: Duration = Duration::from_secs(30);

    const P: ProviderLabel = ProviderLabel::OTHER;

    /// `(open, half_open, transitions)` over every provider.
    fn figures(b: &CircuitBreaker) -> (u64, u64, [u64; 3]) {
        let s = b.stats();
        (s.out.iter().map(|o| o[0]).sum(), s.out.iter().map(|o| o[1]).sum(), s.transitions)
    }

    fn breaker() -> CircuitBreaker {
        CircuitBreaker::new(true, 3, COOLDOWN)
    }

    /// A gateway states every endpoint it routes to — reached within the
    /// window — at the URL it last reached, with whether its breaker holds it
    /// out; one reached longer ago is not stated at all, an open breaker's
    /// included once its cooldown is well past.
    #[test]
    fn a_gateway_states_what_it_routes_to_and_what_it_holds_out() {
        // No cooldown, so the window is the one asked for.
        let b = CircuitBreaker::new(true, 3, Duration::ZERO);
        let t = TenantId::from_config(uuid::Uuid::new_v4());
        let (reached, open_idle, forgotten) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        b.note_reached("reached", t, reached, "http://old");
        // The URL an endpoint is reached at now is the one stated.
        b.note_reached("reached", t, reached, "http://new");
        b.note_reached("forgotten", t, forgotten, "http://f");
        b.note_reached("open-idle", t, open_idle, "http://o");
        for _ in 0..3 {
            b.record_failure("open-idle", P);
        }
        std::thread::sleep(Duration::from_millis(30));
        b.note_reached("reached", t, reached, "http://new");
        assert_eq!(
            b.endpoint_states(Duration::from_millis(20)),
            vec![EndpointState {
                tenant_id: t.uuid(),
                endpoint_id: Some(reached),
                url: "http://new".into(),
                breaker: BreakerState::Closed
            }],
            "neither the idle endpoint nor the idle open breaker is still routed to"
        );
        // Tripped while routing there: stated once, and out.
        for _ in 0..3 {
            b.record_failure("reached", P);
        }
        let states = b.endpoint_states(Duration::from_secs(60));
        assert_eq!(
            states.iter().filter(|s| s.endpoint_id == Some(reached)).map(|s| s.breaker).collect::<Vec<_>>(),
            [BreakerState::Open]
        );
        // Answered again: in rotation.
        b.record_reachable("reached");
        assert!(
            b.endpoint_states(Duration::from_secs(60))
                .iter()
                .all(|s| s.endpoint_id != Some(reached) || s.breaker == BreakerState::Closed)
        );
    }

    /// The trial is stated as its own state, and held out like an open
    /// breaker; its failure states the breaker open again, its answer closed.
    #[test]
    fn a_claimed_trial_is_stated_half_open_and_resolves_either_way() {
        let b = breaker();
        let t = TenantId::from_config(uuid::Uuid::new_v4());
        let e = uuid::Uuid::new_v4();
        let key = e.to_string();
        let stated = |b: &CircuitBreaker| {
            b.endpoint_states(ROUTES_TO_WINDOW).iter().map(|s| s.breaker).collect::<Vec<_>>()
        };
        b.note_reached(&key, t, e, "http://e");
        assert_eq!(stated(&b), [BreakerState::Closed]);
        for _ in 0..3 {
            b.record_failure(&key, P);
        }
        assert_eq!(stated(&b), [BreakerState::Open]);
        b.backdate(&key, COOLDOWN);
        assert_eq!(b.order_targets(std::slice::from_ref(&key)), [0], "the trial is claimed");
        assert_eq!(stated(&b), [BreakerState::HalfOpen]);
        assert!(BreakerState::HalfOpen.holds_out() && BreakerState::Open.holds_out());
        assert!(!BreakerState::Closed.holds_out());
        b.record_failure(&key, P);
        assert_eq!(stated(&b), [BreakerState::Open], "a failed trial opens it again");
        b.backdate(&key, COOLDOWN);
        b.order_targets(std::slice::from_ref(&key));
        b.record_reachable(&key);
        assert_eq!(stated(&b), [BreakerState::Closed], "an answered trial closes it");
    }

    /// A pass-through target is stated once per tenant and URL, with no
    /// endpoint, under the breaker of its URL host — which every pass-through
    /// to that host shares; it is forgotten like an endpoint once idle.
    #[test]
    fn a_pass_through_is_stated_once_per_tenant_and_url_under_its_hosts_breaker() {
        let b = CircuitBreaker::new(true, 1, Duration::ZERO);
        let (t1, t2) = (TenantId::from_config(uuid::Uuid::new_v4()), TenantId::from_config(uuid::Uuid::new_v4()));
        let url = "https://api.example.com/v1";
        let key = target_key(None, url);
        assert_eq!(key, target_key(None, "https://api.example.com/other"), "one host, one breaker");
        b.note_passed_through(&key, t1, url);
        b.note_passed_through(&key, t1, url);
        b.note_passed_through(&key, t2, url);
        b.record_failure(&key, P);
        let mut states = b.endpoint_states(Duration::from_secs(60));
        states.sort_by_key(|s| s.tenant_id);
        let mut want = [t1, t2].map(|tenant| EndpointState {
            tenant_id: tenant.uuid(),
            endpoint_id: None,
            url: url.into(),
            breaker: BreakerState::Open,
        });
        want.sort_by_key(|s| s.tenant_id);
        assert_eq!(states, want);
        std::thread::sleep(Duration::from_millis(30));
        assert!(b.endpoint_states(Duration::from_millis(20)).is_empty(), "idle, it is no longer routed to");
    }

    /// One tenant's pass-through targets are stated one per URL, each under
    /// the breaker it was last reached under, and each forgotten on its own
    /// once idle.
    #[test]
    fn a_tenants_pass_through_urls_are_stated_and_forgotten_each_on_its_own() {
        let b = CircuitBreaker::new(true, 1, Duration::ZERO);
        let t = TenantId::from_config(uuid::Uuid::new_v4());
        let (a, c) = ("https://a.example.com/v1", "https://c.example.com/v1");
        b.note_passed_through("old", t, a);
        b.note_passed_through(&target_key(None, a), t, a);
        b.note_passed_through(&target_key(None, c), t, c);
        b.record_failure(&target_key(None, c), P);
        let mut states = b.endpoint_states(Duration::from_secs(60));
        states.sort_by(|x, y| x.url.cmp(&y.url));
        let state = |url: &str, breaker| EndpointState { tenant_id: t.uuid(), endpoint_id: None, url: url.into(), breaker };
        assert_eq!(states, [state(a, BreakerState::Closed), state(c, BreakerState::Open)], "the latest key, per URL");
        std::thread::sleep(Duration::from_millis(30));
        b.note_passed_through(&target_key(None, a), t, a);
        let states = b.endpoint_states(Duration::from_millis(20));
        assert_eq!(states, [state(a, BreakerState::Closed)], "the idle one goes, the one just reached stays");
    }

    /// An endpoint held out is stated for as long as it cools, however long
    /// that is: the window stretches to cover the cooldown.
    #[test]
    fn an_endpoint_held_out_is_stated_while_it_cools() {
        let b = CircuitBreaker::new(true, 1, Duration::from_secs(3600));
        let t = TenantId::from_config(uuid::Uuid::new_v4());
        let e = uuid::Uuid::new_v4();
        b.note_reached("e", t, e, "http://e");
        b.record_failure("e", P);
        std::thread::sleep(Duration::from_millis(30));
        let states = b.endpoint_states(Duration::from_millis(20));
        assert_eq!(states.iter().map(|s| (s.endpoint_id, s.breaker)).collect::<Vec<_>>(), [(Some(e), BreakerState::Open)]);
    }

    #[test]
    fn healthy_first_puts_a_tripped_key_last_and_claims_no_trial() {
        // No cooldown: the tripped key is immediately eligible for its trial.
        let b = CircuitBreaker::new(true, 3, Duration::ZERO);
        for _ in 0..3 {
            b.record_failure("down", P);
        }
        let keys = vec!["down".to_string(), "up".to_string()];
        assert_eq!(b.healthy_first(&keys), vec![1, 0]);
        // Still eligible: the trial is left for a caller that records its outcome.
        assert!(matches!(b.peek("down", Instant::now()), Slot::TrialEligible));
    }

    #[test]
    fn trips_open_after_threshold_consecutive_failures() {
        let b = breaker();
        assert_eq!(b.record_failure("s1", P), None);
        assert_eq!(b.record_failure("s1", P), None);
        assert_matches!(
            b.record_failure("s1", P),
            Some(Transition::Opened { .. })
        );
    }

    #[test]
    fn reachable_resets_the_failure_streak() {
        let b = breaker();
        b.record_failure("s1", P);
        b.record_failure("s1", P);
        assert_eq!(b.record_reachable("s1"), None); // reset, still Closed
        // Streak reset: two more failures must not yet trip.
        assert_eq!(b.record_failure("s1", P), None);
        assert_eq!(b.record_failure("s1", P), None);
        assert_matches!(
            b.record_failure("s1", P),
            Some(Transition::Opened { .. })
        );
    }

    #[test]
    fn open_target_is_pushed_to_the_back_while_cooling() {
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        // [a=open-cooling, b=healthy] → healthy first, open last.
        let order = b.order_targets(&["a".into(), "b".into()]);
        assert_eq!(order, vec![1, 0]);
    }

    #[test]
    fn cooldown_promotes_a_single_half_open_trial_to_the_front() {
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        b.backdate("a", COOLDOWN); // cooldown now elapsed
        // a is trial-eligible → claimed → front, ahead of healthy b.
        let order = b.order_targets(&["a".into(), "b".into()]);
        assert_eq!(order, vec![0, 1]);
        // A second concurrent selection sees the trial already in flight → a back.
        let order2 = b.order_targets(&["a".into(), "b".into()]);
        assert_eq!(order2, vec![1, 0]);
    }

    #[test]
    fn half_open_trial_success_recovers_the_route() {
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        b.backdate("a", COOLDOWN);
        b.order_targets(&["a".into()]); // claim the trial
        assert_matches!(
            b.record_reachable("a"),
            Some(Transition::Recovered { .. })
        );
        // Closed again: targets in original order, no trial.
        assert_eq!(b.order_targets(&["a".into(), "b".into()]), vec![0, 1]);
    }

    #[test]
    fn half_open_trial_failure_reopens_same_episode_without_a_new_event() {
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        b.backdate("a", COOLDOWN);
        b.order_targets(&["a".into()]); // claim trial → HalfOpen
        // Trial fails: reopen, no new `Opened` event.
        assert_eq!(b.record_failure("a", P), None);
        // Still recoverable later under the same episode.
        b.backdate("a", COOLDOWN);
        b.order_targets(&["a".into()]);
        assert_matches!(
            b.record_reachable("a"),
            Some(Transition::Recovered { .. })
        );
    }

    /// An open breaker nothing has tried for the routing window — its server
    /// removed, its route moved — is no longer counted open; tried again, it is.
    #[test]
    fn an_open_breaker_nothing_tries_any_more_is_not_counted() {
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        assert_eq!(figures(&b).0, 1);
        if let Some(mut e) = b.entries.get_mut("a") {
            e.touched = Instant::now().checked_sub(ROUTES_TO_WINDOW + Duration::from_secs(1)).unwrap_or(e.touched);
        }
        assert_eq!(figures(&b).0, 0, "untried past the window");
        assert_eq!(b.stats().transitions, [1, 0, 0], "its transitions stay counted");
        b.record_failure("a", P);
        assert_eq!(figures(&b).0, 1, "tried again: counted again");
    }

    /// A cooldown longer than the routing window keeps a breaker counted for
    /// the whole cooldown, though routing skips its target untouched.
    #[test]
    fn a_breaker_cooling_down_longer_than_the_window_stays_counted() {
        let cooldown = ROUTES_TO_WINDOW * 2;
        let b = CircuitBreaker::new(true, 1, cooldown);
        b.record_failure("a", P);
        let backdate = |by: Duration| {
            if let Some(mut e) = b.entries.get_mut("a") {
                e.touched = Instant::now().checked_sub(by).unwrap_or(e.touched);
            }
        };
        backdate(ROUTES_TO_WINDOW + Duration::from_secs(1));
        assert_eq!(b.order_targets(&["a".into(), "b".into()]), vec![1, 0], "skipped while cooling");
        assert_eq!(figures(&b).0, 1, "still within its cooldown");
        backdate(cooldown + Duration::from_secs(1));
        assert_eq!(figures(&b).0, 0, "untried past its cooldown too");
    }

    /// An open breaker is reported under the provider of its target.
    #[test]
    fn a_breaker_is_counted_under_its_provider() {
        let b = CircuitBreaker::new(true, 1, COOLDOWN);
        let (openai, groq) = (ProviderLabel::of("openai"), ProviderLabel::of("groq"));
        b.record_failure("a", openai);
        b.record_failure("b", groq);
        b.record_failure("c", groq);
        b.backdate("b", COOLDOWN);
        b.order_targets(&["b".into()]);
        let out = b.stats().out;
        assert_eq!((out[openai.index()], out[groq.index()]), ([1, 0], [1, 1]));
    }

    /// The states and transitions the metrics read follow the breaker through
    /// a whole outage: one open, a failed trial, a trial in flight, recovery.
    #[test]
    fn the_stats_follow_an_outage_through_every_state() {
        let b = breaker();
        b.record_failure("a", P);
        b.record_failure("a", P);
        assert_eq!(b.stats(), BreakerStats::default(), "two failures under the threshold open nothing");
        b.record_failure("a", P);
        assert_eq!(figures(&b), (1, 0, [1, 0, 0]));
        b.backdate("a", COOLDOWN);
        b.order_targets(&["a".into()]);
        assert_eq!(figures(&b), (0, 1, [1, 0, 0]));
        b.record_failure("a", P);
        assert_eq!(figures(&b), (1, 0, [1, 0, 1]));
        b.backdate("a", COOLDOWN);
        b.order_targets(&["a".into()]);
        b.record_reachable("a");
        assert_eq!(figures(&b), (0, 0, [1, 1, 1]));
        b.record_reachable("a");
        assert_eq!(b.stats().transitions, [1, 1, 1], "a reachable closed breaker makes no transition");
    }

    #[test]
    fn a_leaked_half_open_trial_self_heals_after_cooldown() {
        // A trial can be claimed (order_targets) but never resolved if the
        // request early-returns before forwarding. Such a stale HalfOpen must be
        // re-promoted so the server can still recover — otherwise it strands Down.
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        b.backdate("a", COOLDOWN);
        b.order_targets(&["a".into()]); // claim trial → HalfOpen, never resolved
        // While fresh, the leaked trial keeps the server out of rotation.
        assert_eq!(b.order_targets(&["a".into(), "b".into()]), vec![1, 0]);
        // Once the trial is older than a cooldown, it is re-promoted to a fresh
        // trial at the front rather than stranding the server forever.
        b.backdate("a", COOLDOWN);
        assert_eq!(b.order_targets(&["a".into(), "b".into()]), vec![0, 1]);
    }

    #[test]
    fn down_up_share_one_episode_epoch() {
        let b = breaker();
        b.record_failure("a", P);
        b.record_failure("a", P);
        let opened = b.record_failure("a", P);
        let Some(Transition::Opened { episode_epoch: e_open }) = opened else {
            panic!("expected Opened, got {opened:?}");
        };
        b.backdate("a", COOLDOWN);
        b.order_targets(&["a".into()]);
        let recovered = b.record_reachable("a");
        let Some(Transition::Recovered { episode_epoch: e_rec }) = recovered else {
            panic!("expected Recovered, got {recovered:?}");
        };
        assert_eq!(e_open, e_rec);
    }

    #[test]
    fn all_down_keeps_original_order_fail_open() {
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        for _ in 0..3 {
            b.record_failure("b", P);
        }
        // Both cooling → both Down → original order preserved, nothing dropped.
        assert_eq!(b.order_targets(&["a".into(), "b".into()]), vec![0, 1]);
    }

    #[test]
    fn disabled_is_identity_and_records_nothing() {
        let b = CircuitBreaker::new(false, 3, COOLDOWN);
        for _ in 0..10 {
            assert_eq!(b.record_failure("a", P), None);
        }
        assert_eq!(b.record_reachable("a"), None);
        assert_eq!(b.order_targets(&["a".into(), "b".into()]), vec![0, 1]);
    }
    /// Half a cooldown: unambiguously short of the threshold whatever real time
    /// the test itself takes, so the "still cooling" side never flakes.
    const HALF_COOLDOWN: Duration = Duration::from_secs(15);

    #[test]
    fn an_open_target_stays_down_until_the_cooldown_actually_elapses() {
        // The other side of `cooldown_promotes_a_single_half_open_trial`. Without
        // it, a guard that promoted a target the instant it opened would pass
        // every existing case: they all advance the clock first, so none of them
        // can tell "eligible after the cooldown" from "eligible immediately".
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        b.backdate("a", HALF_COOLDOWN);
        assert_eq!(b.peek("a", Instant::now()), Slot::Down);
        assert!(!b.try_claim_trial("a", Instant::now()));
        // And the boundary on the other side: a full cooldown IS eligible.
        b.backdate("a", HALF_COOLDOWN);
        assert_eq!(b.peek("a", Instant::now()), Slot::TrialEligible);
        assert!(b.try_claim_trial("a", Instant::now()));
    }

    #[test]
    fn a_fresh_half_open_trial_is_not_reclaimed_before_the_cooldown() {
        // Same boundary for the leaked-trial self-heal: a trial still in flight
        // must hold the single claim, or two concurrent requests both probe a
        // server that is already being probed.
        let b = breaker();
        for _ in 0..3 {
            b.record_failure("a", P);
        }
        b.backdate("a", COOLDOWN);
        assert!(b.try_claim_trial("a", Instant::now())); // → HalfOpen
        b.backdate("a", HALF_COOLDOWN);
        assert_eq!(b.peek("a", Instant::now()), Slot::Down);
        assert!(!b.try_claim_trial("a", Instant::now()));
        // Past a full cooldown the stale claim is re-promoted.
        b.backdate("a", HALF_COOLDOWN);
        assert_eq!(b.peek("a", Instant::now()), Slot::TrialEligible);
        assert!(b.try_claim_trial("a", Instant::now()));
    }

    #[test]
    fn target_key_separates_distinct_upstreams_and_folds_one_host() {
        // The key is what keeps one server's outage off another's breaker. A key
        // derivation that returned any constant would trip every upstream at
        // once, and every other test in this file uses hand-written keys, so
        // nothing else here would notice.
        assert_ne!(
            target_key(Some("srv-a"), "https://a.example/v1"),
            target_key(Some("srv-b"), "https://b.example/v1")
        );
        assert_ne!(
            target_key(None, "https://a.example/v1"),
            target_key(None, "https://b.example/v1")
        );
        // The server id wins over the URL when present...
        assert_eq!(
            target_key(Some("srv-a"), "https://a.example/v1"),
            target_key(Some("srv-a"), "https://elsewhere.example/v2")
        );
        // ...and without one, every path on a host trips as a single unit.
        assert_eq!(
            target_key(None, "https://a.example/v1/chat"),
            target_key(None, "https://a.example/v2/messages")
        );
    }

    #[test]
    fn enabled_reports_the_configured_setting() {
        assert!(breaker().enabled());
        assert!(!CircuitBreaker::new(false, 3, COOLDOWN).enabled());
    }

    #[test]
    fn the_episode_epoch_is_a_wall_clock_second() {
        // `down_up_share_one_episode_epoch` only asserts the two events AGREE,
        // which a constant satisfies. Admin dedups an outage episode by this
        // value across restarts, so it has to be a real timestamp.
        let b = breaker();
        b.record_failure("a", P);
        b.record_failure("a", P);
        let Some(Transition::Opened { episode_epoch }) = b.record_failure("a", P) else {
            panic!("expected Opened");
        };
        // Any moment after 2023-11-14, i.e. long before this code existed.
        assert!(
            episode_epoch > 1_700_000_000,
            "episode epoch {episode_epoch} is not a wall-clock second"
        );
    }
}
