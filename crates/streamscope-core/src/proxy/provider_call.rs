//! One call the gateway made to a provider, as the `gen_ai.client.*` metrics
//! time it (OpenTelemetry semantic conventions for generative AI: to a
//! provider the gateway is a client).
//!
//! A call is one target a request was sent to, its retries at the same address
//! included: it lasts until the provider answered or the gateway gave up on it,
//! and what a retry repaired is in its time, not among the failures. A target
//! that failed is recorded where the attempt is
//! ([`super::record_failed_attempt`]); the one that answered, when its answer
//! has ended ([`super::Completion`] for a conversation, the media handler for
//! the rest). A conversation that goes back to the model with what the gateway
//! searched or fetched for it makes one call each time ([`CallLog`]). So every
//! call is counted exactly once, and a failure that a fallback hid from the
//! client is still that provider's.
//!
//! A refusal of the CALLER's own credential (a key, an account, a quota that is
//! not the installation's) is no call here: it says nothing of the provider, and
//! no operator can put it right. Its request is on its audit row.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::outcome::ProviderLabel;
use crate::audit::ErrorCategory;
use crate::error::AppError;
use crate::metrics::REQUEST_DURATION_BOUNDS_US;
use crate::metrics::catalog::PROVIDER_ERROR_TYPES;

/// What the gateway asked of the provider (`gen_ai.operation.name`). The first
/// two are `catalog::INFERENCE_OPERATIONS`, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Chat,
    GenerateContent,
    Embeddings,
}

/// A call as it is sent: what a failure of it is recorded with.
#[derive(Debug, Clone, Copy)]
pub struct Sent {
    pub operation: Operation,
    pub at: Instant,
    /// What it waited for capacity before it was sent.
    pub waited: Duration,
    /// It travels on the caller's own credential ([`CallError::of_status`]).
    pub callers_credential: bool,
}

impl Sent {
    pub fn after(waited: Duration, operation: Operation, callers_credential: bool) -> Self {
        Self { operation, at: Instant::now(), waited, callers_credential }
    }

    /// The call to `provider` as it ended, now.
    pub fn ended(self, provider: ProviderLabel, end: CallEnd) -> ProviderCall {
        ProviderCall { operation: self.operation, provider, end, took: self.at.elapsed() }
    }
}

/// Why a call failed (`error.type`). Index order is
/// `catalog::PROVIDER_ERROR_TYPES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallError(u8);

impl CallError {
    pub const COUNT: usize = PROVIDER_ERROR_TYPES.len();

    const fn named(name: &str) -> Self {
        let mut i = 0;
        while i < PROVIDER_ERROR_TYPES.len() {
            if str_eq(PROVIDER_ERROR_TYPES[i], name) {
                return Self(i as u8);
            }
            i += 1;
        }
        panic!("a name PROVIDER_ERROR_TYPES has");
    }

    const TIMEOUT: Self = const { Self::named("timeout") };
    pub const CONNECTION: Self = const { Self::named("connection_error") };
    /// Another status, or an answer that broke off or could not be read.
    pub const OTHER: Self = const { Self::named("_OTHER") };

    /// The error status a provider answered; `_OTHER` for one the metric has
    /// no value for. `None` when it refuses the caller's own credential.
    pub fn of_status(status: u16, callers_credential: bool) -> Option<Self> {
        if callers_credential && matches!(status, 401 | 402 | 403 | 429) {
            return None;
        }
        let status = status.to_string();
        Some(PROVIDER_ERROR_TYPES.iter().position(|t| *t == status).map_or(Self::OTHER, |i| Self(i as u8)))
    }

    /// What a failed attempt says of the provider, `None` when nothing was
    /// sent to it (its credential could not be made, its address is refused)
    /// or it refused the caller's own credential.
    pub fn of_attempt(error: &AppError, callers_credential: bool) -> Option<Self> {
        match error {
            AppError::Upstream { status, .. } => Self::of_status(*status, callers_credential),
            AppError::UpstreamUnreadable { .. } => Some(Self::OTHER),
            AppError::UpstreamUnreachable { kind: "timeout", .. } => Some(Self::TIMEOUT),
            AppError::UpstreamUnreachable { .. } => Some(Self::CONNECTION),
            _ => None,
        }
    }

    pub const fn index(self) -> usize {
        self.0 as usize
    }

    pub const fn as_str(self) -> &'static str {
        PROVIDER_ERROR_TYPES[self.0 as usize]
    }
}

const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// How a call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEnd {
    Succeeded,
    Failed(CallError),
    /// Nothing to count: it was not followed to its end (the client left, or
    /// the gateway itself failed), so how long it would have taken is not known,
    /// or the provider refused the caller's own credential.
    Unfinished,
}

impl CallEnd {
    /// Read off a finalized record: only what the provider did is its failure.
    /// An answer the gateway's own policy then withheld was a success. `status`
    /// is the one an error of the provider named, if it did.
    pub fn of_record(category: Option<ErrorCategory>, status: Option<u16>, callers_credential: bool) -> Self {
        use ErrorCategory as C;
        match category {
            Some(C::ClientDisconnect | C::Cancelled | C::Internal) => Self::Unfinished,
            Some(C::Timeout) => Self::Failed(CallError::TIMEOUT),
            Some(C::Upstream) => match status.filter(|s| *s >= 400) {
                Some(status) => Self::of_status(status, callers_credential),
                None => Self::Failed(CallError::OTHER),
            },
            Some(C::UpstreamTruncated | C::StreamError) => Self::Failed(CallError::OTHER),
            _ => Self::Succeeded,
        }
    }

    /// The end of a call answered with `status`.
    pub fn of_status(status: u16, callers_credential: bool) -> Self {
        if status < 400 {
            return Self::Succeeded;
        }
        CallError::of_status(status, callers_credential).map_or(Self::Unfinished, Self::Failed)
    }
}

/// One call that ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCall {
    pub operation: Operation,
    pub provider: ProviderLabel,
    pub end: CallEnd,
    /// From when it was sent to the last byte of the answer, or to its failure.
    pub took: Duration,
}

/// The calls one conversation makes to the provider that answers it: the one
/// its request was sent in, then one each time the gateway goes back to the
/// model with what it searched or fetched. Shared by every copy of the request's
/// meta, so whoever writes the row counts them all, once ([`CallLog::ended`]).
#[derive(Debug, Clone, Default)]
pub struct CallLog(Arc<Mutex<Calls>>);

#[derive(Debug, Default)]
struct Calls {
    /// When the first was sent, of the attempt that answered or is under way.
    first: Option<Instant>,
    callers_credential: bool,
    /// Those that ended before the last.
    ended: Vec<(CallEnd, Duration)>,
    /// The last: when it was sent, and when its answer was read, if the
    /// gateway knows that before the record is written.
    last: Option<(Instant, Option<Instant>)>,
}

/// What a finished conversation's calls were ([`CallLog::ended`]).
#[derive(Debug, Default)]
pub struct EndedCalls {
    pub first_sent: Option<Instant>,
    pub calls: Vec<(CallEnd, Duration)>,
}

impl CallLog {
    fn with<T>(&self, f: impl FnOnce(&mut Calls) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// The request is sent to a target; an attempt before it that failed is
    /// counted on its own.
    pub fn sent(&self, sent: &Sent) {
        self.with(|c| {
            c.first = Some(sent.at);
            c.callers_credential = sent.callers_credential;
            c.last = Some((sent.at, None));
        });
    }

    /// The answer of the call under way is read whole, and the request may go on.
    pub fn answered(&self) {
        self.answered_at(Instant::now());
    }

    fn answered_at(&self, now: Instant) {
        self.with(|c| {
            if let Some((_, read)) = &mut c.last {
                *read = Some(now);
            }
        });
    }

    /// The conversation is sent to the model again: the call before it was answered.
    pub fn sent_again(&self) {
        self.sent_again_at(Instant::now());
    }

    fn sent_again_at(&self, now: Instant) {
        self.with(|c| {
            if let Some((at, read)) = c.last.replace((now, None)) {
                c.ended.push((CallEnd::Succeeded, read.unwrap_or(now).saturating_duration_since(at)));
            }
        });
    }

    /// The call under way failed; `None`: it says nothing of the provider.
    pub fn failed(&self, why: Option<CallError>) {
        self.with(|c| {
            if let Some((at, _)) = c.last.take()
                && let Some(why) = why
            {
                c.ended.push((CallEnd::Failed(why), at.elapsed()));
            }
        });
    }

    /// The gateway stopped waiting for the call under way.
    pub fn abandoned(&self) {
        self.with(|c| c.last = None);
    }

    /// Every call, the last ended as the record says, at `at`. The log is empty
    /// from here on.
    pub fn ended(&self, category: Option<ErrorCategory>, status: Option<u16>, at: Instant) -> EndedCalls {
        let mut calls = self.with(std::mem::take);
        if let Some((sent, read)) = calls.last {
            let end = match CallEnd::of_record(category, status, calls.callers_credential) {
                // It was answered before the client left.
                CallEnd::Unfinished if read.is_some() => CallEnd::Succeeded,
                end => end,
            };
            calls.ended.push((end, read.unwrap_or(at).saturating_duration_since(sent)));
        }
        EndedCalls { first_sent: calls.first, calls: calls.ended }
    }
}

/// The times between the pieces of one streamed answer, over
/// [`REQUEST_DURATION_BOUNDS_US`]. Kept with the stream it times and added to
/// the metric once, when the call has ended: a piece costs the stream one
/// clock read and no shared counter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChunkTimes {
    last: Option<Instant>,
    /// Per bound, not cumulative; the last slot is the overflow.
    pub counts: [u32; REQUEST_DURATION_BOUNDS_US.len() + 1],
    pub sum_us: u64,
}

impl ChunkTimes {
    /// A piece of the answer arrived: the time since the one before it, if any.
    pub fn arrived(&mut self) {
        self.arrived_at(Instant::now());
    }

    fn arrived_at(&mut self, now: Instant) {
        if let Some(last) = self.last.replace(now) {
            let us = u64::try_from(now.saturating_duration_since(last).as_micros()).unwrap_or(u64::MAX);
            self.counts[REQUEST_DURATION_BOUNDS_US.partition_point(|bound| *bound < us)] += 1;
            self.sum_us = self.sum_us.saturating_add(us);
        }
    }

    /// The provider's answer is over: the next piece is the first of another.
    pub fn round_ended(&mut self) {
        self.last = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl CallEnd {
        fn failure(self) -> Option<&'static str> {
            match self {
                Self::Failed(why) => Some(why.as_str()),
                _ => None,
            }
        }
    }

    fn unreachable(kind: &'static str) -> AppError {
        AppError::UpstreamUnreachable { kind, detail: String::new(), model: None }
    }

    #[test]
    fn a_failed_attempt_names_what_the_provider_did() {
        let of = |e: &AppError| CallError::of_attempt(e, false).map(CallError::as_str);
        assert_eq!(of(&AppError::upstream(429, String::new())), Some("429"));
        assert_eq!(of(&AppError::upstream(529, String::new())), Some("529"));
        // A status with no value of its own, and an error inside a success.
        assert_eq!(of(&AppError::upstream(418, String::new())), Some("_OTHER"));
        assert_eq!(of(&AppError::upstream(200, String::new())), Some("_OTHER"));
        assert_eq!(of(&AppError::upstream_unreadable(200, b"<html>")), Some("_OTHER"));
        assert_eq!(of(&unreachable("timeout")), Some("timeout"));
        assert_eq!(of(&unreachable("connection")), Some("connection_error"));
        // Nothing reached the provider: no call.
        assert_eq!(of(&AppError::Internal("no credential".into())), None);
        assert_eq!(of(&AppError::EgressRefused("private".into())), None);
    }

    #[test]
    fn a_refusal_of_the_callers_own_credential_is_not_the_providers() {
        let callers = |status| CallError::of_attempt(&AppError::upstream(status, String::new()), true).map(CallError::as_str);
        for status in [401, 402, 403, 429] {
            assert_eq!(callers(status), None, "{status}");
            assert_eq!(CallEnd::of_status(status, true), CallEnd::Unfinished);
            assert_eq!(CallEnd::of_status(status, false).failure(), Some(status.to_string().as_str()));
        }
        // What else a provider answers is its own doing, whoever's key it was.
        assert_eq!(callers(503), Some("503"));
        assert_eq!(callers(400), Some("400"));
    }

    #[test]
    fn only_what_the_provider_did_is_its_failure() {
        use ErrorCategory as C;
        let of = |category, status| CallEnd::of_record(category, status, false);
        assert_eq!(of(None, Some(200)), CallEnd::Succeeded);
        assert_eq!(of(Some(C::Policy), Some(403)), CallEnd::Succeeded, "the gateway withheld a good answer");
        assert_eq!(of(Some(C::ClientDisconnect), Some(499)), CallEnd::Unfinished);
        assert_eq!(of(Some(C::Internal), Some(500)), CallEnd::Unfinished);
        assert_eq!(of(Some(C::Timeout), Some(504)).failure(), Some("timeout"));
        assert_eq!(of(Some(C::UpstreamTruncated), Some(200)).failure(), Some("_OTHER"));
        // An error inside an answer keeps the status it names.
        assert_eq!(of(Some(C::Upstream), Some(400)).failure(), Some("400"));
        assert_eq!(of(Some(C::Upstream), Some(429)).failure(), Some("429"));
        assert_eq!(CallEnd::of_record(Some(C::Upstream), Some(429), true), CallEnd::Unfinished);
        assert_eq!(of(Some(C::Upstream), Some(200)).failure(), Some("_OTHER"));
        assert_eq!(CallEnd::of_status(399, false), CallEnd::Succeeded);
        assert_eq!(CallEnd::of_status(400, false).failure(), Some("400"));
    }

    fn sent_at(at: Instant) -> Sent {
        Sent { operation: Operation::Chat, at, waited: Duration::ZERO, callers_credential: false }
    }

    #[test]
    fn a_conversation_sent_again_after_a_search_is_one_call_each_time() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let log = CallLog::default();
        log.sent(&sent_at(at(0)));
        log.answered_at(at(4));
        log.sent_again_at(at(14));
        log.answered_at(at(17));
        log.sent_again_at(at(20));
        // A copy of the request's meta writes the row.
        let ended = log.clone().ended(None, Some(200), at(25));
        let secs: Vec<_> = ended.calls.iter().map(|(end, took)| (*end, took.as_secs())).collect();
        assert_eq!(secs, [(CallEnd::Succeeded, 4), (CallEnd::Succeeded, 3), (CallEnd::Succeeded, 5)], "the searches are no provider's time");
        assert_eq!(ended.first_sent, Some(at(0)));
        assert!(log.ended(None, Some(200), at(30)).calls.is_empty(), "counted once");
    }

    #[test]
    fn a_call_ends_as_what_became_of_it() {
        use ErrorCategory as C;
        let start = Instant::now();
        let ends = |log: &CallLog, category| -> Vec<CallEnd> {
            log.ended(category, Some(200), start + Duration::from_secs(9)).calls.into_iter().map(|(end, _)| end).collect()
        };
        // An attempt that failed is counted on its own: the log is of the next.
        let log = CallLog::default();
        log.sent(&sent_at(start));
        log.sent(&sent_at(start));
        assert_eq!(ends(&log, None), [CallEnd::Succeeded]);
        // The client left while the gateway searched: the provider had answered.
        log.sent(&sent_at(start));
        log.answered();
        assert_eq!(ends(&log, Some(C::ClientDisconnect)), [CallEnd::Succeeded]);
        // It left while the second call ran.
        log.sent(&sent_at(start));
        log.sent_again();
        assert_eq!(ends(&log, Some(C::ClientDisconnect)), [CallEnd::Succeeded, CallEnd::Unfinished]);
        // The second call failed, though the client was given what there was.
        log.sent(&sent_at(start));
        log.sent_again();
        log.failed(CallError::of_status(503, false));
        assert_eq!(ends(&log, None), [CallEnd::Succeeded, CallEnd::Failed(CallError::of_status(503, false).unwrap())]);
        log.sent(&sent_at(start));
        log.sent_again();
        log.abandoned();
        assert_eq!(ends(&log, None), [CallEnd::Succeeded]);
        assert!(ends(&CallLog::default(), None).is_empty(), "nothing was sent");
    }

    #[test]
    fn a_piece_is_timed_from_the_one_before_it_in_the_same_answer() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut t = ChunkTimes::default();
        t.arrived_at(at(0));
        assert_eq!(t.counts.iter().sum::<u32>(), 0, "the first piece follows none");
        t.arrived_at(at(10)); // on the first bound
        t.arrived_at(at(21)); // past it
        t.round_ended();
        t.arrived_at(at(5_000));
        t.arrived_at(at(605_000)); // past the last bound
        assert_eq!((t.counts[0], t.counts[1], t.counts[REQUEST_DURATION_BOUNDS_US.len()]), (1, 1, 1));
        assert_eq!(t.counts.iter().sum::<u32>(), 3, "the wait between two answers is no piece's");
        assert_eq!(t.sum_us, 600_021_000);
    }
}
