//! The memory a gateway's model request bodies in flight may hold together.
//!
//! The gateway handles a model request from its whole body: it holds the body,
//! the request parsed from it, the copy it forwards (re-encoded for another
//! provider when it translates) and the content captured for the audit — about
//! six times the body for a translated request. With nothing bounding their
//! sum, a few large requests in flight at once, from any caller, would take
//! the process past its memory limit and down for every tenant. Every model
//! request body (and every token count's) therefore holds a share of ONE
//! budget ([`RequestMemory`]), by the rule of [`crate::memory_budget`] — **a
//! share never waits** — and counts what is resident, in three phases:
//!
//! 1. **Read, at 1×** ([`read_request_body_held`]): before each chunk is kept,
//!    the share grows to the bytes received. A slow or stalled upload holds
//!    what it sent, never six times it, and the uploads being read hold at
//!    most half the budget together, so the other half is always there to
//!    admit one of them. An advertised `Content-Length` past the limit is a
//!    413 at once; it reserves nothing.
//! 2. **Admitted, at [`FOOTPRINT_PER_BODY_BYTE`]**, once, when the body is
//!    whole and before it is parsed: the only place the share takes the full
//!    footprint, always before any upstream is called. A body that cannot be
//!    admitted — there, or mid-read already at 1× — is answered 429 with
//!    `Retry-After` ([`AppError::RequestMemoryBusy`]) only once the client's
//!    upload has been read to its end (kept nowhere), so the client reads the
//!    answer instead of a reset connection.
//! 3. **Forwarded, at [`FORWARDED_FOOTPRINT`] plus [`PER_MESSAGE_BYTES`] a
//!    message** ([`forwarded`]), never past what was admitted, once no
//!    attempt can re-encode the body: what the captured content and the
//!    pipeline's request still hold while the answer streams.
//! 4. **Queued, still at [`FORWARDED_FOOTPRINT`]**: the request's audit record
//!    carries the share ([`SharedHold`]) until the outbox has stored its
//!    content or the record is lost, so records waiting for the writer stay
//!    inside the budget and a writer behind the arrival rate turns into 429s
//!    at admission, never into memory past the limit — in either
//!    `AUDIT_FAIL_MODE`. Everything a record holds is derived from the body —
//!    its strings at their own length, one entry and link hash a message — and
//!    the forwarded share counts that, so it is not re-measured there.
//!    The audit writer never takes budget, so draining cannot wait on it.
//!
//! Half the largest body the whole budget admits caps the body limit
//! ([`body_limit`]), so a body at the limit is admitted beside others in
//! flight, and one the budget could never admit is a 413 — never a 429 a
//! client would retry for ever. Requests over
//! their rate limit that use spare capacity hold at most half the budget
//! together ([`read_over_limit_body_held`]). A request already refused is read for
//! its row in a small budget of its own ([`read_refused_body_held`]). The [`Hold`] drops with what it accounts for —
//! the request's audit record once stored or lost, a token count's answer —
//! on every path, a client gone included. Content no request charged stays
//! outside it: a buffered upstream answer, an out-of-band analysis record. Every read is after authentication and the per-key
//! rate limit. MCP, A2A, media, the catch-all route and the out-of-band
//! analysis read their bodies under their own per-request caps, outside it.

use std::sync::{Arc, LazyLock};

use axum::body::Body;
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;

use crate::error::AppError;
use crate::memory_budget::{Hold, MemoryBudget, MemoryShare, Refused, memory_share_bytes};

/// What the gateway holds per byte of an admitted request body while it
/// prepares and forwards it: the body, its parsed request, the forwarded copy
/// re-encoded for another provider and the captured content.
pub const FOOTPRINT_PER_BODY_BYTE: u64 = 6;

/// What it still holds once the body is forwarded and no attempt can
/// re-encode it: the captured content and the request the pipeline keeps.
pub const FORWARDED_FOOTPRINT: u64 = 3;

/// What a queued audit record holds per message beside the message's own
/// bytes: its captured entry, its link hash and the allocations behind both,
/// rounded up. Without it, a body of many tiny messages would hold several
/// times its length in a record its share counts at three.
pub const PER_MESSAGE_BYTES: u64 = 256;

/// A frame shorter than this is copied into the body's buffer rather than kept
/// as received: a frame is a slice of the connection's read buffer, so an
/// upload sent in tiny chunks would keep many buffers (and an entry per
/// chunk) alive for a share counting only its bytes.
const COPY_BELOW: usize = 8 * 1024;

/// The budget when `REQUEST_MEMORY_MIB` is unset.
const REQUEST_MEMORY_SHARE: MemoryShare = MemoryShare { percent: 35, floor_mb: 64, no_limit_mb: 1024 };

/// How long a refused caller is told to wait: requests end and give their
/// share back within seconds, and nobody knows which one ends first.
const RETRY_AFTER_SECS: u64 = 1;

/// The process's budget for its buffered model request bodies.
pub struct RequestMemory;

static GLOBAL: LazyLock<MemoryBudget> = LazyLock::new(|| {
    MemoryBudget::exactly(budget_bytes(
        crate::settings::core_settings().request_memory_mib,
        crate::cgroup::memory_limit_bytes(),
    ))
});

/// The smallest budget a process runs with, whatever `REQUEST_MEMORY_MIB`
/// says: a value of 0 or a few MiB would hold the body limit to almost
/// nothing and refuse every request.
const MIN_BUDGET_BYTES: u64 = REQUEST_MEMORY_SHARE.floor_mb * 1024 * 1024;

/// The budget's size: `REQUEST_MEMORY_MIB` when set, else its share of the
/// process's memory `limit`; never under [`MIN_BUDGET_BYTES`].
fn budget_bytes(explicit_mib: Option<u64>, limit: Option<u64>) -> u64 {
    memory_share_bytes(explicit_mib, limit, &REQUEST_MEMORY_SHARE).max(MIN_BUDGET_BYTES)
}

/// What the uploads being read may hold together: half the whole budget.
/// The rest is always there for one of them to be admitted — a body is at
/// most a twelfth of the budget (`body_limit`), so admitting it takes at most
/// half — so uploads arriving together are never all refused for each
/// other's reads, and retried together, for ever.
static READING: LazyLock<MemoryBudget> = LazyLock::new(|| MemoryBudget::exactly(GLOBAL.limit_bytes() / 2));

/// What requests over their rate limit may hold together: half the whole
/// budget, so the other half is always there for those within theirs. Nothing
/// else bounds them — they count in no per-minute limit
/// (`rate_limit::admit_llm`) and may wait for capacity with their body held.
/// Half admits one body of any size the gateway reads ([`body_limit`]).
static OVER_LIMIT: LazyLock<MemoryBudget> = LazyLock::new(|| MemoryBudget::exactly(GLOBAL.limit_bytes() / 2));

/// What the guardrail reads beside requests that wait for nothing may hold
/// together: a quarter of the budget, so a detector that does not answer never
/// takes the room of new requests. The rows that wait for it have as much
/// (`late_row`).
static BESIDE: LazyLock<MemoryBudget> = LazyLock::new(|| MemoryBudget::exactly(GLOBAL.limit_bytes() / 4));

/// What the rows that wait for those readings may hold together
/// ([`super::late_row`]): as much.
pub(super) static WAITING_ROWS: LazyLock<Arc<MemoryBudget>> = LazyLock::new(|| Arc::new(MemoryBudget::exactly(GLOBAL.limit_bytes() / 4)));

fn advertised_length(headers: &axum::http::HeaderMap) -> Option<u64> {
    headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
}

/// What the uploads of requests over their limit may hold while they are read:
/// a cap of their own, not [`READING`], which they could otherwise fill for
/// those within theirs. A quarter of the budget, half their share, so one of
/// them can always be admitted too.
static READING_OVER_LIMIT: LazyLock<MemoryBudget> = LazyLock::new(|| MemoryBudget::exactly(OVER_LIMIT.limit_bytes() / 2));

/// What requests already refused may hold together while their bodies are read
/// for their rows, beside the whole budget: an eighth of its size.
static REFUSED: LazyLock<MemoryBudget> = LazyLock::new(|| MemoryBudget::exactly(GLOBAL.limit_bytes() / 8));

impl RequestMemory {
    /// The process's budget.
    pub fn global() -> &'static MemoryBudget {
        &GLOBAL
    }

    /// Whether a reading beside a request may take long: while half is free of what
    /// such readings hold, and of what their rows do. A detector that stopped
    /// answering would fill either, and then each request waits for its own scan, or
    /// the rows of everyone leave without their results.
    pub(crate) fn has_plenty_beside() -> bool {
        half_free(&BESIDE) && half_free(&WAITING_ROWS)
    }

    /// The budgets that what is read beside a request is counted in.
    pub(crate) fn beside(over_limit: bool) -> Vec<&'static MemoryBudget> {
        if over_limit { vec![&GLOBAL, &BESIDE, &OVER_LIMIT] } else { vec![&GLOBAL, &BESIDE] }
    }
}

fn half_free(budget: &MemoryBudget) -> bool {
    budget.held_bytes() <= budget.limit_bytes() / 2
}

/// The largest model request body this process reads: `configured`
/// (`MAX_BODY_SIZE_BYTES`), held to half the largest body the whole budget
/// admits — a body at the limit is admitted beside others in flight, never
/// only when the gateway is idle, so a client that retries a 429 is served
/// once some of them end.
pub fn body_limit(configured: usize) -> usize {
    limit_within(configured, RequestMemory::global())
}

fn limit_within(configured: usize, budget: &MemoryBudget) -> usize {
    let largest = usize::try_from(budget.largest_body(FOOTPRINT_PER_BODY_BYTE) / 2).unwrap_or(usize::MAX);
    configured.min(largest)
}

/// Log the budget once at start, and say so when it holds the configured body
/// limit lower.
pub fn log_at_start() {
    let budget = RequestMemory::global();
    let configured = crate::settings::core_settings().max_body_size;
    let limit = body_limit(configured);
    if limit < configured {
        tracing::warn!(
            budget_bytes = budget.limit_bytes(),
            configured_body_limit = configured,
            body_limit = limit,
            "the request memory budget admits a smaller model request than MAX_BODY_SIZE_BYTES: larger bodies are refused with 413 (raise the gateway's memory limit or REQUEST_MEMORY_MIB)"
        );
    } else {
        tracing::info!(budget_bytes = budget.limit_bytes(), body_limit = limit, "request memory budget");
    }
}

/// Read a model request body of at most `limit` bytes (already held to
/// [`body_limit`]), holding its share of the process's [`RequestMemory`]: the
/// bytes received while it reads, [`FOOTPRINT_PER_BODY_BYTE`] times the body
/// once it is whole. The caller keeps the [`Hold`] for as long as what it
/// accounts for lives. Past `limit`, [`AppError::PayloadTooLarge`] (413); any
/// other failure to read it, [`AppError::BadRequest`].
pub async fn read_request_body_held(
    headers: &axum::http::HeaderMap,
    body: Body,
    limit: usize,
) -> Result<(Bytes, Hold), AppError> {
    read_held(headers, body, limit, RequestMemory::global(), &READING, None).await
}

/// [`read_request_body_held`] for a request over its rate limit, which holds
/// the same share against [`OVER_LIMIT`] too, by the same rule: what it has
/// received while it reads, the full footprint once it is whole. The second
/// [`Hold`] is that one; it is kept, shrunk ([`forwarded`]) and given back
/// ([`shared`]) beside the first.
pub async fn read_over_limit_body_held(
    headers: &axum::http::HeaderMap,
    body: Body,
    limit: usize,
) -> Result<(Bytes, Hold, Hold), AppError> {
    let mut beside = OVER_LIMIT.hold();
    let (bytes, hold) = read_held(headers, body, limit, RequestMemory::global(), &READING_OVER_LIMIT, Some(&mut beside)).await?;
    Ok((bytes, hold, beside))
}

/// [`read_request_body_held`] for a request already refused, read only for what
/// its row says: held in [`REFUSED`] alone, so refusals take no room from a
/// request that can be served. With no room there it is not read, which is no
/// refusal for memory and counts as none.
pub async fn read_refused_body_held(
    headers: &axum::http::HeaderMap,
    body: Body,
    limit: usize,
) -> Result<(Bytes, Hold), AppError> {
    read_held(headers, body, limit, &REFUSED, &REFUSED, None).await
}

/// The request was forwarded and nothing will re-encode its body again: its
/// share shrinks to [`FORWARDED_FOOTPRINT`] times the body plus
/// [`PER_MESSAGE_BYTES`] for each of its `messages`. It never grows.
pub fn forwarded(hold: &mut Hold, body_len: usize, messages: usize) {
    hold.shrink_to(forwarded_bytes(body_len, messages));
}

/// What a forwarded request of `body_len` bytes and `messages` messages holds.
fn forwarded_bytes(body_len: usize, messages: usize) -> u64 {
    (body_len as u64).saturating_mul(FORWARDED_FOOTPRINT).saturating_add((messages as u64).saturating_mul(PER_MESSAGE_BYTES))
}

/// A request's share once its meta exists: held by every copy of the meta (a
/// stream's audit task keeps one) and by its audit record, and given back when
/// the last of them drops.
pub type SharedHold = Arc<(Hold, Option<Hold>)>;

/// The share of a request about to be handed to the pipeline.
/// `over_limit` is its [`read_over_limit_body_held`] share, if it has one: the two are one
/// body, so they are given back together, or requests over their limit would
/// hold past their half for as long as they stream.
pub fn shared(hold: Hold, over_limit: Option<Hold>) -> SharedHold {
    Arc::new((hold, over_limit))
}

/// A body as it is read: large frames kept as received, runs of small ones
/// copied together ([`COPY_BELOW`]), so it holds about its own length
/// however the client cut it.
#[derive(Default)]
struct BodyBuf {
    chunks: Vec<Bytes>,
    small: BytesMut,
    len: usize,
}

impl BodyBuf {
    fn push(&mut self, chunk: Bytes) {
        self.len += chunk.len();
        if chunk.len() < COPY_BELOW {
            self.small.extend_from_slice(&chunk);
            if self.small.len() >= COPY_BELOW {
                self.chunks.push(self.small.split().freeze());
            }
        } else {
            if !self.small.is_empty() {
                self.chunks.push(self.small.split().freeze());
            }
            self.chunks.push(chunk);
        }
    }

    /// The pieces it keeps, the run being copied included.
    #[cfg(test)]
    fn pieces(&self) -> usize {
        self.chunks.len() + usize::from(!self.small.is_empty())
    }

    /// The body: one piece as it is, several joined once into a buffer of
    /// exactly the body's length — a growing buffer would hold up to twice
    /// the body for the life of the request.
    fn finish(mut self) -> Bytes {
        if !self.small.is_empty() {
            self.chunks.push(self.small.split().freeze());
        }
        match self.chunks.len() {
            0 => Bytes::new(),
            1 => self.chunks.pop().unwrap_or_default(),
            _ => {
                let mut joined = BytesMut::with_capacity(self.len);
                for chunk in self.chunks {
                    joined.extend_from_slice(&chunk);
                }
                joined.freeze()
            }
        }
    }
}

async fn read_held(
    headers: &axum::http::HeaderMap,
    body: Body,
    limit: usize,
    budget: &MemoryBudget,
    reading: &MemoryBudget,
    // Another share that must have room for the body too.
    mut beside: Option<&mut Hold>,
) -> Result<(Bytes, Hold), AppError> {
    let advertised = advertised_length(headers);
    if advertised.is_some_and(|len| len > limit as u64) {
        return Err(AppError::PayloadTooLarge { limit });
    }
    let mut hold = budget.hold();
    // The same bytes, held against the reads' own cap ([`READING`]) until the
    // body is admitted.
    let mut read_hold = reading.hold();
    let mut buf = BodyBuf::default();
    let mut len: u64 = 0;
    // Set once the budget had no room: the rest of the upload is read and
    // dropped, holding nothing, and the refusal answered at its end.
    let mut busy = false;
    let mut body = body;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| crate::error::body_read_error(e, limit))?;
        let Ok(chunk) = frame.into_data() else { continue };
        len += chunk.len() as u64;
        if len > limit as u64 {
            return Err(AppError::PayloadTooLarge { limit });
        }
        if busy {
            continue;
        }
        // The whole budget counts the refusal once, whichever share had no
        // room: its own grow counts itself, the reads' cap is counted on it.
        let no_room = if read_hold.grow_to(len).is_err() {
            // Not for a request over its limit, whose reads have a cap of their
            // own: it is refused for its limit, with memory to spare.
            if beside.is_none() {
                budget.count_busy();
            }
            true
        } else {
            beside.as_mut().is_some_and(|b| b.grow_to(len).is_err()) || hold.grow_to(len).is_err()
        };
        if no_room {
            busy = true;
            buf = BodyBuf::default();
            hold = budget.hold();
            read_hold = reading.hold();
            if let Some(b) = &mut beside {
                b.shrink_to(0);
            }
            continue;
        }
        buf.push(chunk);
    }
    // Admitted at the full footprint, or refused with the upload consumed. A
    // body the whole budget cannot admit is a 413 (unreachable while `limit`
    // is held to `body_limit`), never a 429 a client would retry for ever.
    let busy_refusal = AppError::RequestMemoryBusy { retry_after_secs: RETRY_AFTER_SECS };
    if busy {
        return Err(busy_refusal);
    }
    // No longer a read: its room goes back to the uploads still arriving.
    drop(read_hold);
    if beside.is_some_and(|b| b.grow_to(len.saturating_mul(FOOTPRINT_PER_BODY_BYTE)).is_err()) {
        return Err(busy_refusal);
    }
    match hold.grow_to(len.saturating_mul(FOOTPRINT_PER_BODY_BYTE)) {
        Ok(()) => {}
        Err(Refused::Busy) => return Err(busy_refusal),
        Err(Refused::Exceeded) => {
            let largest = usize::try_from(budget.largest_body(FOOTPRINT_PER_BODY_BYTE)).unwrap_or(usize::MAX);
            return Err(AppError::PayloadTooLarge { limit: limit.min(largest) });
        }
    }
    Ok((buf.finish(), hold))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;

    #[test]
    fn there_is_plenty_up_to_half_of_a_budget() {
        let budget = MemoryBudget::exactly(20 * KIB);
        let mut hold = budget.hold();
        assert!(hold.grow_if_free(10 * KIB) && half_free(&budget));
        assert!(hold.grow_if_free(11 * KIB) && !half_free(&budget));
    }

    fn headers(content_length: Option<u64>) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        if let Some(n) = content_length {
            h.insert(axum::http::header::CONTENT_LENGTH, n.to_string().parse().expect("header"));
        }
        h
    }

    /// A budget admitting bodies of exactly `bodies` bytes.
    fn budget_for_bodies(bodies: u64) -> MemoryBudget {
        MemoryBudget::exactly(bodies * FOOTPRINT_PER_BODY_BYTE)
    }

    /// The reads' cap beside `budget`, as the process sizes it, with nothing
    /// read: room enough that it never decides a test that is not about it.
    fn reading_of(budget: &MemoryBudget) -> MemoryBudget {
        MemoryBudget::exactly(budget.limit_bytes())
    }

    /// A request over its limit holds its body against the share of those like
    /// it: refused once that is full, with room left in the whole budget; what
    /// it reserves is what it sent, never what it might send.
    #[tokio::test]
    async fn requests_over_their_limit_hold_no_more_than_their_share() {
        let budget = budget_for_bodies(100 * KIB);
        let reading = reading_of(&budget);
        let share = budget_for_bodies(10 * KIB);
        let read = async |len: u64, stated: bool| {
            let mut beside = share.hold();
            let body = Body::from(vec![b'x'; len as usize]);
            let read = read_held(&headers(stated.then_some(len)), body, 50 * KIB as usize, &budget, &reading, Some(&mut beside)).await;
            read.map(|(_, hold)| (hold, beside))
        };
        let first = read(4 * KIB, false).await.expect("no stated length takes only its own");
        let second = read(6 * KIB, true).await.expect("exactly full");
        assert_matches!(read(KIB, true).await, Err(AppError::RequestMemoryBusy { .. }));
        let mut unbounded = budget.hold();
        unbounded.grow_to(80 * KIB * FOOTPRINT_PER_BODY_BYTE).expect("the rest of the budget is the others'");
        drop(second);
        read(6 * KIB, true).await.expect("given back when it ended");
        drop(first);
    }

    /// A body sent in `chunks` chunks of `size` bytes, with no length.
    fn chunked(chunks: usize, size: usize) -> Body {
        let parts: Vec<Result<Bytes, std::io::Error>> = (0..chunks).map(|_| Ok(Bytes::from(vec![b'x'; size]))).collect();
        Body::from_stream(futures::stream::iter(parts))
    }

    #[test]
    fn the_budget_is_explicit_else_35_percent_of_the_limit_floored_else_1024_mib() {
        assert_eq!(budget_bytes(Some(200), Some(512 * MIB)), 200 * MIB);
        assert_eq!(budget_bytes(Some(200), None), 200 * MIB);
        // An explicit value is floored too, both sides of the floor.
        assert_eq!(budget_bytes(Some(0), Some(512 * MIB)), 64 * MIB);
        assert_eq!(budget_bytes(Some(63), None), 64 * MIB);
        assert_eq!(budget_bytes(Some(65), None), 65 * MIB);
        assert_eq!(budget_bytes(None, Some(1024 * MIB)), 1024 * MIB / 100 * 35);
        assert_eq!(budget_bytes(None, Some(800 * MIB)), 800 * MIB / 100 * 35);
        // The floor, both sides of it.
        assert_eq!(budget_bytes(None, Some(100 * MIB)), 64 * MIB);
        // 35 % of 182 MiB is just under 64 MiB, of 184 MiB just over.
        assert_eq!(budget_bytes(None, Some(182 * MIB)), 64 * MIB);
        assert_eq!(budget_bytes(None, Some(184 * MIB)), 184 * MIB / 100 * 35);
        assert_eq!(budget_bytes(None, Some(200 * MIB)), 200 * MIB / 100 * 35);
        assert_eq!(budget_bytes(None, None), 1024 * MIB);
    }

    #[test]
    fn the_body_limit_is_the_configured_one_held_to_half_the_largest_body_the_budget_admits() {
        let budget = budget_for_bodies(10 * MIB);
        // Half the largest body the whole budget admits, both sides of it.
        assert_eq!(limit_within(32 * MIB as usize, &budget), 5 * MIB as usize);
        assert_eq!(limit_within(5 * MIB as usize, &budget), 5 * MIB as usize);
        assert_eq!(limit_within(5 * MIB as usize + 1, &budget), 5 * MIB as usize);
        assert_eq!(limit_within(4 * MIB as usize, &budget), 4 * MIB as usize, "a smaller configured limit stands");
    }

    /// A body sent in `chunks` chunks of `size` bytes, counting the chunks the
    /// reader took.
    fn counted(chunks: usize, size: usize) -> (Body, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::Ordering;
        let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = taken.clone();
        let stream = futures::stream::iter(0..chunks).map(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; size]))
        });
        (Body::from_stream(stream), taken)
    }

    use futures::StreamExt;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn a_whole_body_is_admitted_at_its_footprint_until_the_hold_drops() {
        let budget = budget_for_bodies(100 * KIB);
        let (body, hold) = read_held(&headers(None), chunked(4, 10 * 1024), 100 * KIB as usize, &budget, &reading_of(&budget), None).await.expect("fits");
        assert_eq!(body.len(), 40 * 1024);
        assert_eq!(body.as_ref(), vec![b'x'; 40 * 1024].as_slice(), "the chunks joined in order");
        assert_eq!(budget.held_bytes(), 40 * KIB * FOOTPRINT_PER_BODY_BYTE, "the body times its footprint");
        drop(hold);
        assert_eq!(budget.held_bytes(), 0);
    }

    #[tokio::test]
    async fn a_stalled_read_holds_what_it_received_and_a_dropped_one_nothing() {
        let budget = budget_for_bodies(100 * KIB);
        let (mut tx, rx) = futures::channel::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        tx.try_send(Ok(Bytes::from(vec![b'x'; 20 * 1024]))).expect("send");
        let no_length = headers(None);
        let reading = reading_of(&budget);
        let mut read = Box::pin(read_held(&no_length, Body::from_stream(rx), 100 * KIB as usize, &budget, &reading, None));
        // The client stalls after its first chunk: the read holds that chunk
        // as received, never its footprint, while it waits for more.
        let out = tokio::time::timeout(std::time::Duration::from_millis(50), &mut read).await;
        assert!(out.is_err(), "the read was waiting for more");
        assert_eq!(budget.held_bytes(), 20 * KIB, "a stalled upload holds what it sent");
        // The body deadline, or the client gone, drops the read.
        drop(read);
        assert_eq!(budget.held_bytes(), 0, "a dropped read holds nothing");
        drop(tx);
    }

    #[tokio::test]
    async fn a_body_is_admitted_only_into_room_for_its_footprint_and_refused_once_read_to_its_end() {
        let budget = budget_for_bodies(100 * KIB);
        let mut other = budget.hold();
        // Exactly room for a 30 KiB body at its footprint: admitted.
        other.grow_to(600 * KIB - 30 * KIB * FOOTPRINT_PER_BODY_BYTE).expect("room");
        let (_, held) = read_held(&headers(None), chunked(3, 10 * 1024), 100 * KIB as usize, &budget, &reading_of(&budget), None).await.expect("exactly the rest");
        drop(held);
        // One KiB less: the body fits as read (1×), not as admitted (6×).
        other.grow_to(600 * KIB - 30 * KIB * FOOTPRINT_PER_BODY_BYTE + KIB).expect("room");
        let (body, taken) = counted(3, 10 * 1024);
        let refused = read_held(&headers(Some(30 * 1024)), body, 100 * KIB as usize, &budget, &reading_of(&budget), None).await;
        assert_matches!(refused, Err(AppError::RequestMemoryBusy { retry_after_secs: 1 }));
        assert_eq!(taken.load(Ordering::SeqCst), 3, "refused only once the upload was read to its end");
        assert_eq!(budget.held_bytes(), other.held() as u64 * KIB, "the refused body holds nothing");
    }

    #[tokio::test]
    async fn the_uploads_being_read_hold_at_most_their_own_cap() {
        let budget = budget_for_bodies(100 * KIB);
        let reading = MemoryBudget::exactly(budget.limit_bytes() / 2);
        let mut others = reading.hold();
        // Exactly room left under the reads' cap for a 10 KiB body: admitted.
        others.grow_to(300 * KIB - 10 * KIB).expect("room");
        let (_, held) = read_held(&headers(None), chunked(1, 10 * 1024), 100 * KIB as usize, &budget, &reading, None).await.expect("fits");
        assert_eq!(reading.held_bytes(), 290 * KIB, "an admitted body gives its read share back");
        drop(held);
        // One KiB less: refused though the whole budget is free, its upload
        // read to its end, the refusal counted on the whole budget.
        others.grow_to(291 * KIB).expect("room");
        let (body, taken) = counted(1, 10 * 1024);
        let refused = read_held(&headers(None), body, 100 * KIB as usize, &budget, &reading, None).await;
        assert_matches!(refused, Err(AppError::RequestMemoryBusy { .. }));
        assert_eq!(taken.load(Ordering::SeqCst), 1);
        assert_eq!(budget.held_bytes(), 0);
        assert_eq!(budget.refusals(), (1, 0));
    }

    #[tokio::test]
    async fn a_read_with_no_room_even_as_received_drains_the_rest_holding_nothing() {
        let budget = budget_for_bodies(100 * KIB);
        let mut other = budget.hold();
        other.grow_to(600 * KIB - 5 * KIB).expect("room");
        // The first 10 KiB chunk does not fit in the 5 KiB free.
        let (body, taken) = counted(3, 10 * 1024);
        let refused = read_held(&headers(None), body, 100 * KIB as usize, &budget, &reading_of(&budget), None).await;
        assert_matches!(refused, Err(AppError::RequestMemoryBusy { .. }));
        assert_eq!(taken.load(Ordering::SeqCst), 3, "the rest was read and dropped");
        assert_eq!(budget.held_bytes(), 595 * KIB, "nothing kept for it");
        assert_eq!(budget.refusals(), (1, 0), "one refusal, counted once");
        // Its rest past the limit is still a 413.
        let (body, _) = counted(3, 10 * 1024);
        let too_large = read_held(&headers(None), body, 25 * 1024, &budget, &reading_of(&budget), None).await;
        assert_matches!(too_large, Err(AppError::PayloadTooLarge { limit: 25600 }));
    }

    #[tokio::test]
    async fn an_advertised_length_past_the_limit_is_413_at_once_and_one_within_it_reserves_nothing() {
        let budget = budget_for_bodies(100 * KIB);
        let (body, taken) = counted(1, 1024);
        let too_large = read_held(&headers(Some(100 * KIB + 1)), body, 100 * KIB as usize, &budget, &reading_of(&budget), None).await;
        assert_matches!(too_large, Err(AppError::PayloadTooLarge { limit }) if limit == 100 * KIB as usize);
        assert_eq!(taken.load(Ordering::SeqCst), 0, "refused before the body");
        // The limit itself is not refused for its length; a body never sent holds nothing.
        let (body, hold) = read_held(&headers(Some(100 * KIB)), chunked(0, 0), 100 * KIB as usize, &budget, &reading_of(&budget), None).await.expect("fits");
        assert!(body.is_empty());
        assert_eq!(hold.held(), 0, "a length announced reserves nothing");
    }

    #[tokio::test]
    async fn a_body_past_the_limit_is_413_and_holds_nothing() {
        let budget = budget_for_bodies(100 * KIB);
        let refused = read_held(&headers(None), chunked(3, 10 * 1024), 25 * 1024, &budget, &reading_of(&budget), None).await;
        assert_matches!(refused, Err(AppError::PayloadTooLarge { limit: 25600 }));
        assert_eq!(budget.held_bytes(), 0);
        // Exactly the limit is read.
        let (body, _held) = read_held(&headers(None), chunked(3, 10 * 1024), 30 * 1024, &budget, &reading_of(&budget), None).await.expect("the limit itself");
        assert_eq!(body.len(), 30 * 1024);
    }

    #[tokio::test]
    async fn a_body_that_fails_to_arrive_is_a_400_and_holds_nothing() {
        let budget = budget_for_bodies(100 * KIB);
        let broken = Body::from_stream(futures::stream::iter([
            Ok::<_, std::io::Error>(Bytes::from_static(b"x")),
            Err(std::io::Error::other("reset")),
        ]));
        assert_matches!(read_held(&headers(None), broken, 16, &budget, &reading_of(&budget), None).await, Err(AppError::BadRequest(_)));
        assert_eq!(budget.held_bytes(), 0);
    }

    #[test]
    fn a_body_in_tiny_frames_keeps_a_piece_per_8_kib_not_one_per_frame() {
        let mut buf = BodyBuf::default();
        for _ in 0..(3 * COPY_BELOW) {
            buf.push(Bytes::from_static(b"x"));
        }
        assert_eq!(buf.pieces(), 3, "one piece per 8 KiB run");
        buf.push(Bytes::from(vec![b'L'; COPY_BELOW]));
        buf.push(Bytes::from_static(b"y"));
        assert_eq!(buf.pieces(), 5, "a large frame is a piece of its own");
        assert_eq!(buf.finish().len(), 4 * COPY_BELOW + 1);
    }

    #[tokio::test]
    async fn tiny_frames_are_copied_together_and_large_ones_kept_as_received() {
        let budget = budget_for_bodies(1024 * KIB);
        // A run of 1-byte frames, a large frame, then more small ones: the
        // body is every byte in order, the large frame is not copied, and
        // the share counts the bytes received.
        let large = Bytes::from(vec![b'L'; 16 * 1024]);
        let mut frames: Vec<Bytes> = (0..100).map(|i| Bytes::from(vec![b'a' + (i % 26) as u8])).collect();
        frames.push(large.clone());
        frames.extend((0..10).map(|_| Bytes::from_static(b"z")));
        let mut expected = Vec::new();
        for f in &frames {
            expected.extend_from_slice(f);
        }
        let body = Body::from_stream(futures::stream::iter(frames.into_iter().map(Ok::<_, std::io::Error>)));
        let (read, hold) = read_held(&headers(None), body, 1024 * KIB as usize, &budget, &reading_of(&budget), None).await.expect("fits");
        assert_eq!(read.as_ref(), expected.as_slice());
        assert_eq!(hold.held() as u64, (expected.len() as u64 * FOOTPRINT_PER_BODY_BYTE).div_ceil(KIB));
        // A body of one large frame is that frame, not a copy of it.
        let single = Body::from_stream(futures::stream::iter([Ok::<_, std::io::Error>(large.clone())]));
        let (read, _hold) = read_held(&headers(None), single, 1024 * KIB as usize, &budget, &reading_of(&budget), None).await.expect("fits");
        assert_eq!(read.as_ptr(), large.as_ptr());
    }

    #[tokio::test]
    async fn a_forwarded_body_shrinks_to_what_its_answer_keeps_and_never_grows() {
        let budget = budget_for_bodies(100 * KIB);
        let (body, mut hold) = read_held(&headers(None), chunked(1, 10 * 1024), 100 * KIB as usize, &budget, &reading_of(&budget), None).await.expect("fits");
        assert_eq!(budget.held_bytes(), 10 * KIB * FOOTPRINT_PER_BODY_BYTE);
        // Many messages hold more than three times the body: at most what
        // was admitted (the floor past 6x is never grown into).
        forwarded(&mut hold, body.len(), 1000);
        assert_eq!(budget.held_bytes(), 10 * KIB * FOOTPRINT_PER_BODY_BYTE, "past the admitted share: kept, not grown");
        // 40 messages: three times the body plus 256 B each, 10 KiB more.
        forwarded(&mut hold, body.len(), 40);
        assert_eq!(budget.held_bytes(), 10 * KIB * FORWARDED_FOOTPRINT + 40 * PER_MESSAGE_BYTES);
        forwarded(&mut hold, body.len(), 0);
        assert_eq!(budget.held_bytes(), 10 * KIB * FORWARDED_FOOTPRINT);
        forwarded(&mut hold, 2 * body.len(), 0);
        assert_eq!(budget.held_bytes(), 10 * KIB * FORWARDED_FOOTPRINT, "never grows");
    }
}
