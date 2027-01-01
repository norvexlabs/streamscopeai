//! Response cache for the LLM plane — an in-memory, per-replica store that
//! serves a previously-computed answer instead of calling the upstream.
//!
//! ## Identity
//!
//! A cached answer belongs to exactly one `(alias, model, invocation preset,
//! response policy, client request)` tuple. Serving one entry under a
//! different model or a different system prompt is a correctness bug, so the
//! key is split into two SHA-256 digests, both mandatory:
//!
//! - **identity** — upstream model + the resolved invocation preset + the
//!   response-shaping policy: nothing of the request. Editing the bound preset
//!   or swapping the model therefore self-invalidates every entry it produced.
//! - **content** — the client's own request: its protocol and its body as a
//!   same-protocol forward sends it, without the members that change nothing
//!   the model answers ([`UNKEYED`]), nor which request a gateway's call id
//!   names. What the gateway models of a request is
//!   lossy, so a key built from that reading would let two requests the model
//!   reads differently share an answer; the cost is that the same conversation
//!   sent on two protocols is two entries.
//!
//! ## Partitioning
//!
//! An entry is scoped to `(tenant, share-scope component, route)`. A response
//! computed for one workspace is never served to another unless the route's
//! preset explicitly opts into tenant-wide sharing — a completion can embed the
//! requester's own prompt, so widening the scope is an admin decision, not a
//! default. Tenant isolation is absolute regardless of preset.
//!
//! ## Bounds
//!
//! Per-tenant FIFO entry cap plus a global byte ceiling, both operator settings.
//! Eviction only ever drops the *storing* tenant's own oldest entries, so one
//! tenant's churn cannot evict another's. When the global ceiling is reached and
//! the storing tenant has nothing left of its own to give up, the store is
//! refused rather than stealing from a neighbour; TTL expiry reclaims the space.
//! Entries are lost on restart — a cold replica simply misses.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::domain::{FinishReason, Usage};
use crate::api::ApiRequest;
use crate::api::domain_request::{DomainContentBlock, DomainMessage, DomainRequest, DomainRole};
use crate::api::sse::ApiVersion;
use crate::config::TenantId;
use crate::ids::{UserId, WorkspaceId};

// ---------------------------------------------------------------------------
// Policy (baked per route by the admin snapshot, carried on the config wire)
// ---------------------------------------------------------------------------

/// What a cache preset does on the hot path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CacheMode {
    /// Serve only on a hash-identical request.
    Exact,
    /// Exact prefix (system + history + tools + identity) plus an
    /// embedding-similar last user message.
    Semantic,
    /// Record what *would* have been served, in audit only. The threshold-tuning
    /// mode an admin runs before enforcing.
    Observe,
}

/// A stored value read as [`CacheMode::parse`] reads it.
impl From<String> for CacheMode {
    fn from(stored: String) -> Self {
        Self::parse(&stored)
    }
}

impl CacheMode {
    /// Parse the DB / wire string. Unknown values fall back to the least
    /// surprising behaviour — `Observe` never serves from cache, so an admin
    /// running a newer mode against an older edge gets recording, not a wrong
    /// answer.
    pub fn parse(s: &str) -> Self {
        match s {
            "exact" => Self::Exact,
            "semantic" => Self::Semantic,
            _ => Self::Observe,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Semantic => "semantic",
            Self::Observe => "observe",
        }
    }

    /// Whether a hit on this mode is actually served to the client.
    pub fn serves(self) -> bool {
        matches!(self, Self::Exact | Self::Semantic)
    }
}

/// What the cache actually did for one request, recorded on its audit row.
///
/// Orthogonal to [`CacheMode`], which is the *policy*: an `Observe` alias that
/// matches produces `ObserveHit`, not `Hit`, because the answer was recorded but
/// never served. Summing savings over `Hit` alone is what keeps a tuning run
/// from reading as money saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheOutcome {
    /// An entry matched and was served. The request never reached an upstream.
    Hit,
    /// An entry matched under `observe`, and was deliberately not served.
    ObserveHit,
    /// No entry matched. The request went upstream.
    Miss,
    /// The client sent `Cache-Control: no-cache`/`no-store`, so the cache was
    /// neither read nor written. Kept distinct from `Miss` so a client opting
    /// out cannot depress the hit rate of an otherwise healthy alias.
    Bypass,
}

impl CacheOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::ObserveHit => "observe_hit",
            Self::Miss => "miss",
            Self::Bypass => "bypass",
        }
    }
}

/// The response cache's verdict on one request, as it lands on the audit row.
///
/// Carried whole rather than as three loose fields so the invariant the schema
/// depends on — mode, outcome and avoided cost are all present together or all
/// absent — cannot be broken by setting one of them at a call site.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CacheAudit {
    pub mode: CacheMode,
    pub outcome: CacheOutcome,
    pub avoided_cost: f64,
}

/// How widely a computed response may be reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CacheShareScope {
    /// Strictest: only the user who produced it.
    User,
    /// Default: the workspace that produced it.
    Workspace,
    /// Tenant-wide. A data-sharing decision — the admin UI warns before setting it.
    Tenant,
}

/// A stored value read as [`CacheShareScope::parse`] reads it.
impl From<String> for CacheShareScope {
    fn from(stored: String) -> Self {
        Self::parse(&stored)
    }
}

impl CacheShareScope {
    /// Parse the DB / wire string. Unknown values fall back to the **narrowest**
    /// scope, so a newer scope name can never widen sharing on an older edge.
    pub fn parse(s: &str) -> Self {
        match s {
            "workspace" => Self::Workspace,
            "tenant" => Self::Tenant,
            _ => Self::User,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Workspace => "workspace",
            Self::Tenant => "tenant",
        }
    }

    /// The partition discriminator for this scope. `Tenant` collapses to nil so
    /// every workspace in the tenant shares one bucket.
    pub fn partition_id(self, workspace_id: Option<WorkspaceId>, user_id: UserId) -> Uuid {
        match self {
            Self::User => user_id.uuid(),
            Self::Workspace => workspace_id.map_or(Uuid::nil(), WorkspaceId::uuid),
            Self::Tenant => Uuid::nil(),
        }
    }
}

/// The resolved caching policy for one alias — the route's referenced preset,
/// flattened to values at snapshot build so the proxy wire stays value-based
/// (a preset edit re-bakes and propagates like any other config change).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CachePolicy {
    pub mode: CacheMode,
    pub ttl_seconds: u32,
    pub threshold: f32,
    pub share_scope: CacheShareScope,
}

impl CachePolicy {
    /// Build from the four nullable columns the config snapshot projects.
    /// `None` on the mode means the route references no preset — uncached.
    pub fn from_parts(
        mode: Option<&str>,
        ttl_seconds: Option<i32>,
        threshold: Option<f32>,
        share_scope: Option<&str>,
    ) -> Option<Self> {
        let mode = CacheMode::parse(mode?);
        Some(Self {
            mode,
            // A non-positive TTL from a corrupt row would make every entry
            // instantly stale; clamp to the schema's own default instead.
            ttl_seconds: ttl_seconds.filter(|v| *v > 0).unwrap_or(3600) as u32,
            threshold: threshold.filter(|v| *v > 0.0 && *v <= 1.0).unwrap_or(0.9),
            share_scope: CacheShareScope::parse(share_scope.unwrap_or("workspace")),
        })
    }

    pub fn ttl(&self) -> Duration {
        Duration::from_secs(self.ttl_seconds as u64)
    }
}

// ---------------------------------------------------------------------------
// Tenant settings (the `system_settings.cache` blob)
// ---------------------------------------------------------------------------

/// Tenant-wide response-cache settings — typed projection of the
/// `system_settings.cache` key. Lives on `TenantConfig.cache`.
///
/// Per-alias policy is *not* here: mode, TTL, threshold and sharing scope live
/// on the named cache preset a route references. What belongs here is what the
/// tenant decides once, across every alias.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CacheSettings {
    /// Tenant-wide master switch. `false` makes every alias behave as uncached
    /// regardless of the preset it references — the one-flip incident lever, so
    /// an admin never has to edit N presets to stop serving cached answers.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Largest single response the tenant will cache, in KB. A response over
    /// this is served normally and left uncached, with an audit marker — big
    /// answers would evict many small ones for one rare reuse.
    #[serde(default = "default_max_entry_kb")]
    pub max_entry_kb: u32,

    /// Alias the gateway calls to turn a prompt into a vector, for `semantic`
    /// mode. It is an ordinary embeddings alias from the tenant's own catalog,
    /// so no separate credential exists — the tenant's routing resolves it like
    /// any other model.
    ///
    /// Unset means semantic matching is unavailable: a `semantic` preset still
    /// serves exact hits, and each request says so on its audit row rather than
    /// quietly behaving as `exact`.
    #[serde(default)]
    pub embedding_alias: Option<String>,

    /// Hard ceiling on the embedding round-trip. Exceeding it abandons the
    /// semantic lookup and takes the miss — a cache is an optimization, so it
    /// must never become the slowest part of a request.
    #[serde(default = "default_embedding_timeout_ms")]
    pub embedding_timeout_ms: u32,
}

fn default_true() -> bool {
    true
}

fn default_max_entry_kb() -> u32 {
    256
}

/// Budget for one embedding round-trip.
///
/// Sized for an embedding provider reached over the internet, which is the
/// common deployment: measured round trips to a cloud embedder run ~150 ms but
/// tail well past a second, and a budget that clips the tail turns semantic
/// matching off for those requests without the operator ever asking for that.
///
/// The asymmetry sets the number. Failing open means a too-generous budget only
/// costs latency on a provider that is already broken, whereas a too-tight one
/// silently degrades every semantic alias to exact-only — which reads exactly
/// like "semantic matching does not work". Size it for the tail, not the median:
/// a probe of the *same* model at 247 ms proves reachability, never headroom.
fn default_embedding_timeout_ms() -> u32 {
    3_000
}

impl Default for CacheSettings {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            max_entry_kb: default_max_entry_kb(),
            embedding_alias: None,
            embedding_timeout_ms: default_embedding_timeout_ms(),
        }
    }
}

impl CacheSettings {
    /// Per-entry ceiling in bytes, as the store wants it.
    pub fn max_entry_bytes(&self) -> usize {
        self.max_entry_kb as usize * 1024
    }

    pub fn embedding_timeout(&self) -> Duration {
        Duration::from_millis(self.embedding_timeout_ms as u64)
    }
}

// ---------------------------------------------------------------------------
// Key
// ---------------------------------------------------------------------------

/// Fully-qualified cache key. Every field is part of the identity — two entries
/// differing in any one of them are different answers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub tenant_id: TenantId,
    /// Share-scope discriminator (workspace id / user id / nil).
    pub partition_id: Uuid,
    /// The alias binding this answer was computed under. Also the flush grain.
    pub route_id: Uuid,
    /// Upstream model + preset + response policy (`identity_hash`).
    pub identity: [u8; 32],
    /// The client's request, as `content_hash` reads it.
    pub content: [u8; 32],
}

/// The set of entries a semantic lookup is allowed to consider: everything that
/// must match exactly, with only the final user message left to vary.
///
/// It is the [`CacheKey`] with `content` replaced by the prefix guard, so a
/// candidate found here becomes a full key by pairing the bucket with the
/// candidate's own content hash.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SemanticBucket {
    pub tenant_id: TenantId,
    pub partition_id: Uuid,
    pub route_id: Uuid,
    pub identity: [u8; 32],
    /// See `semantic_of` — covers the embedding alias too.
    pub prefix: [u8; 32],
    /// The embedding model that produced every vector in this bucket.
    ///
    /// The alias alone is not enough: one alias can resolve to several embedding
    /// models (load-balanced targets round-robin per call) and can be re-pointed
    /// at a different model. Vectors from different models are not comparable —
    /// with equal dimensions the cosine is a meaningless number that can still
    /// clear the threshold — so the producing model is part of the bucket
    /// identity. Two models therefore occupy two buckets, each internally
    /// consistent, and a re-point simply leaves the old bucket to expire.
    pub embed_model: [u8; 32],
}

impl SemanticBucket {
    /// The full key of one member of this bucket.
    fn key_for(&self, content: [u8; 32]) -> CacheKey {
        CacheKey {
            tenant_id: self.tenant_id,
            partition_id: self.partition_id,
            route_id: self.route_id,
            identity: self.identity,
            content,
        }
    }
}

/// A stored entry's position in the semantic index: which bucket it belongs to
/// and the vector that represents its prompt.
#[derive(Debug, Clone)]
pub struct SemanticIndexEntry {
    pub bucket: SemanticBucket,
    pub embedding: std::sync::Arc<[f32]>,
}

/// Cosine similarity, with every degenerate case collapsing to "no match".
///
/// A dimension mismatch means the vectors came from different embedding models.
/// The producing model is part of the bucket identity, so members of one bucket
/// are comparable by construction and this is a backstop rather than the primary
/// guard — which matters, because equal-dimension vectors from different models
/// would pass this check while comparing as meaningless numbers that can still
/// clear the threshold. Do not weaken `SemanticBucket::embed_model` on the
/// assumption that this catches a model mix-up: it only catches the subset that
/// happens to differ in width. `-1.0` can never clear a threshold, which is
/// bounded to `(0, 1]`.
fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return -1.0;
    }
    let mut dot = 0.0f32;
    let mut norm_a = 0.0f32;
    let mut norm_b = 0.0f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    if norm_a <= 0.0 || norm_b <= 0.0 || !dot.is_finite() {
        return -1.0;
    }
    let sim = dot / (norm_a.sqrt() * norm_b.sqrt());
    if sim.is_finite() { sim } else { -1.0 }
}

/// Feeds `serde_json` output straight into a digest without an intermediate
/// `Vec<u8>`.
struct HashWriter<'a>(&'a mut Sha256);

impl std::io::Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Hash a `serde_json::Value` canonically. `serde_json`'s object map is a
/// `BTreeMap` in this build (no `preserve_order` feature), so key order is
/// sorted and the byte stream is stable across runs and across the protocol the
/// value was parsed from.
fn hash_json(h: &mut Sha256, v: &serde_json::Value) {
    let _ = serde_json::to_writer(HashWriter(h), v);
}

/// Length-prefix a field so `("ab", "c")` and `("a", "bc")` can never collide.
fn hash_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn hash_opt_str(h: &mut Sha256, s: Option<&str>) {
    match s {
        Some(v) => {
            h.update([1u8]);
            hash_str(h, v);
        }
        None => h.update([0u8]),
    }
}

/// The members of a request body the key leaves out, each changing nothing
/// the model answers: the model (the route keys it), whether and how the
/// answer streams (a streamed and a whole answer are one answer, rendered
/// differently), and the caller's identity and bookkeeping (`user`,
/// `safety_identifier`, the provider prompt cache's key and retention,
/// `metadata` — keying them would split every shared-scope cache per user).
/// `store` keys: a Responses answer stored upstream has an id a later
/// `previous_response_id` names, one not stored has none.
const UNKEYED: &[&str] = &[
    "model",
    "stream",
    "stream_options",
    "user",
    "safety_identifier",
    "prompt_cache_key",
    "prompt_cache_retention",
    "metadata",
];

/// The request as the key reads it: its protocol, the headers an Anthropic
/// upstream is sent that decide what it does with the request
/// (`client::anthropic_model_headers` — the revision and every beta, the
/// forward's own derivation; none for any other upstream), and its body as a
/// same-protocol forward sends it, without [`UNKEYED`] and with each id the
/// gateway gave a call as that call's place (`call_ids::place_call_ids`).
/// What the gateway models of a request is lossy — a member it does not model,
/// where a message's text parts break — so the key reads the client's own
/// request, and a difference anywhere in it is another request. The same
/// request sent on two protocols is two entries.
struct Keyed {
    protocol: u8,
    /// The upstream's model headers, in the order they are sent.
    sent_headers: Vec<(&'static str, axum::http::HeaderValue)>,
    body: serde_json::Value,
    /// The request's own values of the [`CALLER_ECHOED`] members the key left
    /// out — what a served answer must carry in place of its producer's.
    caller: serde_json::Map<String, serde_json::Value>,
}

/// `None` when the body cannot be serialized: the request is then not cached
/// at all, never keyed by a placeholder two requests would share.
fn keyed(request: &ApiRequest, sent_headers: Vec<(&'static str, axum::http::HeaderValue)>) -> Option<Keyed> {
    let protocol = match request {
        ApiRequest::ChatCompletions(_) => 1u8,
        ApiRequest::Responses(_) => 2,
        ApiRequest::AnthropicMessages(_) => 3,
        ApiRequest::GoogleGemini(_) => 4,
    };
    let mut body = request.wire_value()?;
    let members = body.as_object_mut()?;
    let mut caller = serde_json::Map::new();
    for key in UNKEYED {
        if let Some(value) = members.remove(*key)
            && CALLER_ECHOED.contains(key)
        {
            caller.insert((*key).to_string(), value);
        }
    }
    // A gateway id names the request that gave it, which the model answers
    // nothing about: two conversations with the same calls are one entry.
    if let Some(items) = body.get_mut(request.conversation_keys().0).and_then(serde_json::Value::as_array_mut) {
        crate::api::call_ids::place_call_ids(items);
    }
    Some(Keyed { protocol, sent_headers, body, caller })
}

/// The [`UNKEYED`] members that name the CALLER — who asked and the caller's
/// bookkeeping — and that a response may echo back at its top level (an
/// OpenAI Responses object carries `metadata`, `user`, `safety_identifier`,
/// `prompt_cache_key` and `prompt_cache_retention`). Two callers share an entry
/// exactly because the key leaves these out, so a served answer carries the
/// requester's own values, never the producer's.
const CALLER_ECHOED: &[&str] = &["user", "safety_identifier", "prompt_cache_key", "prompt_cache_retention", "metadata"];

/// Put the requester's own [`CALLER_ECHOED`] values into a stored answer's
/// body: each member the body carries at its top level takes the request's
/// value, or — when the request sent none — the value an upstream reports for
/// an absent one (`metadata` an empty object, every other member `null`). A
/// member the body does not carry is never added.
fn restamp_caller(body: &mut serde_json::Value, caller: &serde_json::Map<String, serde_json::Value>) {
    let Some(members) = body.as_object_mut() else { return };
    for key in CALLER_ECHOED {
        if let Some(slot) = members.get_mut(*key) {
            *slot = match caller.get(*key) {
                Some(value) => value.clone(),
                None if *key == "metadata" => serde_json::Value::Object(serde_json::Map::new()),
                None => serde_json::Value::Null,
            };
        }
    }
}

fn hash_keyed(h: &mut Sha256, keyed: &Keyed) {
    h.update([keyed.protocol]);
    h.update((keyed.sent_headers.len() as u64).to_le_bytes());
    for (name, value) in &keyed.sent_headers {
        hash_str(h, name);
        h.update((value.as_bytes().len() as u64).to_le_bytes());
        h.update(value.as_bytes());
    }
    hash_json(h, &keyed.body);
}

fn content_of(keyed: &Keyed) -> [u8; 32] {
    let mut h = Sha256::new();
    hash_keyed(&mut h, keyed);
    h.finalize().into()
}


/// The final conversation item with its text blanked: what the semantic
/// prefix keeps of it. Only the text the query reads is blanked — the item
/// itself when it is a string (a Responses `input`), its `content` string, and
/// the `text` of each part in its `content` or `parts` — so every other member
/// (a `name`, a part's settings, how many parts) still has to match exactly.
fn without_text(item: &mut serde_json::Value) {
    match item {
        serde_json::Value::String(text) => text.clear(),
        serde_json::Value::Object(members) => {
            for key in ["content", "parts"] {
                match members.get_mut(key) {
                    Some(serde_json::Value::String(text)) => text.clear(),
                    Some(serde_json::Value::Array(parts)) => {
                        for part in parts {
                            if let Some(serde_json::Value::String(text)) = part.get_mut("text") {
                                text.clear();
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}


/// The two halves semantic mode needs: the **prefix guard** and the text to
/// embed.
///
/// Semantic matching relaxes exactly one thing — the wording of the final user
/// message. Everything else (system prompt, the entire preceding history, tool
/// definitions, response format) must still match bit-for-bit, so two requests
/// with different instructions or different histories can never collide however
/// similar their last question reads. The embedding alias is mixed into the
/// prefix as well: changing it makes previously-stored vectors incomparable, so
/// they must not share a bucket with vectors from the new model.
///
/// `None` — semantic matching does not apply, and the request falls back to
/// exact matching — when the conversation's shape makes it unsafe:
///
/// - the last message is not the user's (an assistant prefill or a tool result
///   changes what the model is being asked to do), or
/// - it carries anything but text (an image or a document drives the answer, and
///   only the text is embedded), or
/// - its text is blank (nothing to embed; every blank prompt would match every
///   other one), or
/// - its text is longer than [`MAX_EMBED_INPUT_BYTES`] — a correctness rule,
///   not a budget. The model reads the whole message, so whatever the
///   *embedding* does not read is a difference the vector cannot represent.
///   Truncating instead of declining would make "10 KB document + summarise the
///   risks" and "the same document + list the parties" embed to identical
///   bytes: a similarity of exactly 1.0, which no threshold rejects and the
///   prefix guard cannot catch, because the difference lives in the part that
///   was cut.
///
/// Takes the request as the key read it, and blanks its body in place.
fn semantic_of(request: &ApiRequest, mut keyed: Keyed, embedding_alias: &str) -> Option<SemanticRequest> {
    let body = &mut keyed.body;
    // The final conversation item, converted alone, is the one message
    // matched by meaning: it must be exactly one user message of text. An item
    // the gateway reads as more than one message (an Anthropic user turn
    // holding tool results beside its text) is matched exactly.
    let (items_key, _) = request.conversation_keys();
    let last = match body.get(items_key)? {
        serde_json::Value::Array(items) => items.len().checked_sub(1)?,
        // A Responses `input` given as a string is its one user message.
        serde_json::Value::String(_) => 0,
        _ => return None,
    };
    let item = DomainRequest::item_conversation(request, last);
    let [DomainMessage { role: DomainRole::User, content }] = item.as_slice() else {
        return None;
    };
    let mut query = String::new();
    for block in content {
        match block {
            DomainContentBlock::Text { text, .. } => {
                if !query.is_empty() {
                    query.push('\n');
                }
                query.push_str(text);
            }
            _ => return None,
        }
    }
    if query.trim().is_empty() || query.len() > MAX_EMBED_INPUT_BYTES {
        return None;
    }

    // The prefix is the whole request but that item's text.
    match body.get_mut(items_key) {
        Some(serde_json::Value::Array(items)) => items.last_mut().into_iter().for_each(without_text),
        Some(item) => without_text(item),
        None => {}
    }
    let mut h = Sha256::new();
    hash_str(&mut h, embedding_alias);
    hash_keyed(&mut h, &keyed);
    Some(SemanticRequest {
        prefix: h.finalize().into(),
        query,
    })
}

/// What a semantic lookup needs from the request: the exact-match guard and the
/// text whose meaning may vary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticRequest {
    pub prefix: [u8; 32],
    pub query: String,
}

/// Longest question the gateway will represent as a vector.
///
/// The whole question must fit, because a vector built from part of it cannot
/// distinguish requests that differ in the rest — see `semantic_of`,
/// which declines rather than truncates. Deliberately conservative: it sits
/// well under the context window of the embedding models a tenant is likely to
/// name, since an upstream that truncates internally reintroduces exactly the
/// collision this bound exists to prevent, and the gateway cannot see that
/// happen. Set an embedding model whose window exceeds this.
pub const MAX_EMBED_INPUT_BYTES: usize = 8192;

/// Identity of the **response-phase policy** a stored answer was shaped by.
///
/// A stored body is captured *after* the storing request's response transforms
/// ran, and a hit is served without re-running them. Two workspaces can resolve
/// different transform profiles, and `share_scope` `tenant`/`user` lets an entry
/// cross between them — so without this in the key, workspace B would be served
/// a body shaped by workspace A's programs while B's own were silently skipped.
/// Folding it into the identity also covers the temporal case: editing a
/// program changes its `version_hash`, so entries stored under the old one
/// become unreachable instead of serving stale output until TTL.
///
/// Deliberately conservative: every response-phase program counts, including
/// ones whose `model_filter`/`app_filter` would exclude this particular request.
/// Being too specific costs a miss; being too loose serves the wrong body.
///
/// Request-phase programs need no such treatment — the lookup runs on the
/// already-transformed request, so a request-phase difference changes
/// `content_hash` on its own.
pub fn response_policy_hash(programs: &[crate::scripting::TransformProgram]) -> [u8; 32] {
    let mut relevant: Vec<&crate::scripting::TransformProgram> = programs
        .iter()
        .filter(|p| p.phase == "response")
        .collect();
    // The effective set is resolved per profile and its order is not guaranteed
    // stable across snapshot builds; sort so an identical policy always hashes
    // identically.
    relevant.sort_by(|a, b| a.id.cmp(&b.id));
    let mut h = Sha256::new();
    h.update((relevant.len() as u64).to_le_bytes());
    for p in relevant {
        hash_str(&mut h, &p.id);
        // `version_hash` alone is NOT enough: it tracks the program's `source`
        // only, so editing a trigger, a filter, the scope, the match mode or the
        // priority would leave every stored entry serving output the new
        // configuration would not produce, until TTL. Hash every field that can
        // change what the program does to a body — `priority` included, because
        // it sets the order programs compose in.
        hash_str(&mut h, &p.version_hash);
        hash_str(&mut h, &p.scope);
        h.update(p.priority.to_le_bytes());
        hash_opt_str(&mut h, p.trigger_regex.as_deref());
        hash_opt_str(&mut h, p.match_mode.as_deref());
        hash_opt_str(&mut h, p.model_filter.as_deref());
        hash_opt_str(&mut h, p.app_filter.as_deref());
    }
    h.finalize().into()
}

/// The identity half of the key: which model, under which invocation preset
/// and response-shaping policy — what decides the answer beside the request,
/// whose every member the content half reads ([`content_hash`]).
///
/// `preset` is the resolved preset for the target **actually**
/// forwarded to — preset merge happens per-target inside the failover loop, so
/// the route row alone is not enough.
pub fn identity_hash(
    upstream_model: &str,
    upstream_model_id: Option<&str>,
    preset: &crate::proxy::preset::Preset,
    response_policy: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    hash_str(&mut h, upstream_model);
    hash_opt_str(&mut h, upstream_model_id);
    hash_json(&mut h, &serde_json::to_value(preset).unwrap_or_default());
    h.update(response_policy);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Per-request context — the one entry point the hot path calls
// ---------------------------------------------------------------------------

/// The cache decision for one request: which entry (if any) may be served, what
/// key a store would use, and the audit badges the outcome earns.
///
/// Absent entirely when the alias has no cache preset or the tenant switched
/// caching off, which is the zero-cost path — no key is hashed at all.
pub struct RequestCacheContext {
    pub key: CacheKey,
    pub policy: CachePolicy,
    pub max_entry_bytes: usize,
    /// The entry to serve. `None` on a miss, in `observe` mode, or when the
    /// client asked to bypass.
    pub served: Option<CachedResponse>,
    /// Age of an entry that matched but was NOT served (observe mode).
    observed_age: Option<Duration>,
    /// What serving the matched entry would have saved, at the alias's current
    /// rates. Zero on a miss.
    avoided_cost: f64,
    /// Cosine similarity of a semantic match. `None` on an exact match — the
    /// two are distinguishable on the audit row, which is what makes an
    /// observe-mode run answer "how many of these need semantic at all?".
    similarity: Option<f32>,
    /// Where a stored answer would sit in the semantic index. Present only when
    /// the alias does semantic matching, the request's shape supports it, and
    /// the prompt was embedded successfully.
    pub semantic: Option<SemanticIndexEntry>,
    /// The semantic stage's prefix and query, read with the key; `None` when
    /// the alias does not match by meaning or the request's shape cannot be.
    semantic_request: Option<SemanticRequest>,
    /// Why semantic matching could not run, when the alias asked for it. Purely
    /// operator-facing: an alias configured for semantic that silently degrades
    /// to exact is the failure mode nobody would otherwise notice.
    semantic_skipped: Option<&'static str>,
    /// Client sent `Cache-Control: no-cache` — neither read nor written.
    pub bypass: bool,
    /// The request asked for more than one alternative answer (`n` /
    /// `candidateCount`). Decided from the REQUEST, not the response body,
    /// because a streaming store has no body to inspect — and the SSE parser
    /// folds every choice's deltas into one accumulator, so a multi-choice
    /// stream would be stored as a garbled merge of all of them.
    pub multi_choice_request: bool,
    /// Time spent waiting on the embedding upstream. Subtracted from the proxy
    /// overhead sample: that metric means "what the gateway itself added" and is
    /// what an operator watches for a gateway regression, so charging a third
    /// party's latency to it would read as the proxy having got slower.
    pub embed_elapsed: Duration,
    /// What the embedding call cost, priced at the embed target's own rates when
    /// the call was made. Charged to this request — it is the request that
    /// caused it. Zero when nothing was embedded.
    ///
    /// **Priced at the source, never later.** A cache hit deliberately zeroes
    /// the request's pricing before the audit stage, so a figure derived there
    /// would be `$0` on precisely the rows a semantic cache exists to produce.
    pub embedding_cost: f64,
    /// Whether [`Self::embedding_cost`] is a real figure. False when the
    /// embedding model had no usable price — the triggering request badges
    /// itself so the zero is diagnosable instead of passing as free.
    pub embedding_priced: bool,
    /// Prompt tokens the embedding consumed. Reported alongside its cost and
    /// deliberately kept out of the request's own `prompt_tokens`.
    pub embedding_tokens: u32,
    /// The request's own values of the members a stored answer may echo of its
    /// producer ([`CALLER_ECHOED`]); [`Self::accept`] writes them into the
    /// entry it serves.
    caller: serde_json::Map<String, serde_json::Value>,
}

impl RequestCacheContext {
    /// Badges this outcome contributes to the request's audit row.
    pub fn badges(&self) -> Vec<crate::audit::AuditBadge> {
        let mut out = Vec::new();
        if self.bypass {
            out.push(crate::audit::AuditBadge::CacheStoreSkipped {
                reason: "client_bypass".to_string(),
            });
            return out;
        }
        if let Some(entry) = &self.served {
            out.push(crate::audit::AuditBadge::CacheHit {
                avoided_cost: self.avoided_cost,
                age_seconds: entry.age().as_secs(),
                similarity: self.similarity,
            });
        } else if let Some(age) = self.observed_age {
            out.push(crate::audit::AuditBadge::CacheObserveHit {
                age_seconds: age.as_secs(),
                similarity: self.similarity,
            });
        }
        if let Some(reason) = self.semantic_skipped {
            out.push(crate::audit::AuditBadge::CacheSemanticSkipped {
                reason: reason.to_string(),
            });
        }
        out
    }

    /// This outcome as it lands on the audit row.
    ///
    /// `avoided_cost` is what the upstream call this request skipped would
    /// have cost. It is zero unless an entry matched, and counts as money
    /// *saved* only on [`CacheOutcome::Hit`] — under observe the request still
    /// goes upstream and is billed, so there the same figure means "what
    /// enforcing would have saved".
    pub fn audit(&self) -> CacheAudit {
        let outcome = if self.bypass {
            CacheOutcome::Bypass
        } else if self.served.is_some() {
            CacheOutcome::Hit
        } else if self.observed_age.is_some() {
            CacheOutcome::ObserveHit
        } else {
            CacheOutcome::Miss
        };
        CacheAudit { mode: self.policy.mode, outcome, avoided_cost: self.avoided_cost }
    }

    /// A served hit must not be stored again, and a bypass stores nothing.
    ///
    /// An observe-mode match is also left alone: re-storing would reset the
    /// entry's `stored_at`, so `cache_observe_hit.age_seconds` would report time
    /// since the last identical request instead of true entry age — destroying
    /// the tuning signal observe mode exists to produce.
    pub fn should_store(&self) -> bool {
        !self.bypass && self.served.is_none() && self.observed_age.is_none()
    }
}

/// Whether the client asked to skip the cache for this request.
///
/// Only `no-cache` and `no-store` are honoured — the two directives that mean
/// "don't give me a stored copy". Other `Cache-Control` values (`max-age`, …)
/// are ignored rather than guessed at.
fn client_requests_bypass(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(axum::http::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|d| matches!(d.trim(), "no-cache" | "no-store"))
        })
}

/// Resolve the cache decision for one request.
///
/// Returns `None` — doing no work at all — when the alias binds no cache preset
/// or the tenant's master switch is off.
#[expect(clippy::too_many_arguments)]
pub fn request_context(
    cache: &ResponseCache,
    config: &crate::config::TenantConfig,
    target: &super::routing::UpstreamTarget,
    request: &crate::api::ApiRequest,
    tenant_id: TenantId,
    workspace_id: WorkspaceId,
    user_id: UserId,
    headers: &axum::http::HeaderMap,
    response_programs: &[crate::scripting::TransformProgram],
) -> Option<RequestCacheContext> {
    if !config.cache.enabled {
        return None;
    }
    // A sign-in target answers one subscriber's account: never looked up and
    // never stored, whatever cache policy a route binds to it. The store side
    // reads the same fact (`proxy_handler_inner`'s `cache_store`).
    if target.transport.sign_in().is_some() {
        return None;
    }
    let policy = target.cache?;
    // A target with no alias binding (BYOK pass-through) has no cache identity.
    let route_id = target.route_id?;

    // What the target's upstream is sent beside the body, as the forward
    // derives it: an Anthropic upstream reads the revision and the betas.
    let sent_headers = if target.upstream_api_version == crate::api::sse::ApiVersion::AnthropicMessages {
        crate::proxy::client::anthropic_model_headers(headers)
    } else {
        Vec::new()
    };
    let Some(keyed) = keyed(request, sent_headers) else {
        tracing::warn!(route_id = %route_id, "response cache skipped: the request body could not be serialized for its key");
        return None;
    };
    let content = content_of(&keyed);
    let multi_choice_request = asks_for_multiple_answers(&keyed.body);
    let key = CacheKey {
        tenant_id,
        partition_id: policy.share_scope.partition_id(Some(workspace_id), user_id),
        route_id,
        identity: identity_hash(
            &target.model,
            target.upstream_model_id.as_deref(),
            &target.preset,
            &response_policy_hash(response_programs),
        ),
        content,
    };

    let bypass = client_requests_bypass(headers);
    let mut ctx = RequestCacheContext {
        key,
        policy,
        max_entry_bytes: config.cache.max_entry_bytes(),
        served: None,
        observed_age: None,
        avoided_cost: 0.0,
        similarity: None,
        semantic: None,
        semantic_skipped: None,
        bypass,
        multi_choice_request,
        semantic_request: None,
        embed_elapsed: Duration::ZERO,
        embedding_cost: 0.0,
        embedding_priced: true,
        embedding_tokens: 0,
        caller: keyed.caller.clone(),
    };
    if bypass {
        return Some(ctx);
    }

    if let Some(entry) = cache.get(&ctx.key, policy.ttl()) {
        ctx.accept(entry, None, &target.pricing, config);
        return Some(ctx);
    }
    // An exact miss: the semantic stage's prefix and query, from the same
    // reading of the request — the body is blanked in place, never copied
    // again.
    ctx.semantic_request = config
        .cache
        .embedding_alias
        .as_deref()
        .filter(|a| !a.is_empty() && matches_semantically(policy.mode))
        .and_then(|alias| semantic_of(request, keyed, alias));
    Some(ctx)
}

impl RequestCacheContext {
    /// Record a matched entry as this request's outcome, pricing what it saved
    /// BEFORE the row's own pricing is zeroed — the savings figure is the cost
    /// the upstream call would have incurred.
    ///
    /// An `observe` preset takes the same match but does not serve it, so the
    /// request still goes upstream and is billed normally.
    fn accept(
        &mut self,
        entry: CachedResponse,
        similarity: Option<f32>,
        pricing: &crate::pricing::Rates,
        config: &crate::config::TenantConfig,
    ) {
        // Stated in the tenant's accounting currency, like every other figure on
        // the row — a saving reported in the provider's currency could not be
        // added to the spend it is compared against.
        self.avoided_cost = pricing
            .bill(
                &entry.usage.billed_units(),
                config.pricing.accounting_currency,
                &config.pricing.fx,
            )
            .amount();
        self.similarity = similarity;
        if self.policy.mode.serves() {
            let mut entry = entry;
            restamp_caller(&mut entry.body, &self.caller);
            self.served = Some(entry);
        } else {
            self.observed_age = Some(entry.age());
        }
    }
}

/// Did the client ask for more than one alternative answer?
///
/// Read off the request body the key reads, not the response, so it holds for a
/// streaming request that has no body yet.
fn asks_for_multiple_answers(body: &serde_json::Value) -> bool {
    // Chat Completions `n`, Gemini `generationConfig.candidateCount`.
    [body.get("n"), body.pointer("/generationConfig/candidateCount")]
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_u64)
        .any(|n| n > 1)
}

/// Whether this alias does semantic matching at all.
///
/// `Observe` is included on purpose: its whole job is to show an admin what
/// enforcing would do, and the number they need to see is the similarity of the
/// nearest stored prompt. An exact match under `observe` reports no similarity,
/// so one observe run distinguishes "exact matching would already have served
/// this" from "only semantic matching would".
fn matches_semantically(mode: CacheMode) -> bool {
    matches!(mode, CacheMode::Semantic | CacheMode::Observe)
}

/// Second-stage lookup for a semantic alias: embed this request's final user
/// message and find the nearest stored prompt behind the same prefix guard.
///
/// Runs only after [`request_context`] has already missed on the exact key, so
/// a repeated identical request never pays for an embedding. Every failure —
/// no alias configured, upstream error, timeout — leaves the request as a plain
/// miss and badges why; the cache must never turn a working request into a
/// failed one.
///
/// Also produces the [`SemanticIndexEntry`] a later store files the answer
/// under, so the embedding computed here is paid for once per miss.
pub async fn semantic_lookup(
    state: &super::AppState,
    user: &crate::auth::UserContext,
    config: &crate::config::TenantConfig,
    target: &super::routing::UpstreamTarget,
    ctx: &mut RequestCacheContext,
) {
    if ctx.bypass || ctx.served.is_some() || ctx.observed_age.is_some() {
        return;
    }
    if !matches_semantically(ctx.policy.mode) {
        return;
    }
    let Some(alias) = config.cache.embedding_alias.as_deref().filter(|a| !a.is_empty()) else {
        ctx.semantic_skipped = Some("no_embedding_alias");
        return;
    };

    // A request whose shape semantic matching cannot handle is served exactly,
    // which is complete and correct — there is nothing for an operator to fix,
    // so it is not badged.
    let Some(parts) = ctx.semantic_request.take() else {
        return;
    };

    let started = Instant::now();
    let embedded = super::cache_embed::embed(state, user, config, alias, &parts.query).await;
    ctx.embed_elapsed = started.elapsed();
    let (embedding, embed_model) = match embedded {
        Ok(e) => {
            // Charged to this request whatever happens next: the call was made,
            // and it is made on a miss as much as on a hit. Recorded here, once,
            // at the only point that knows the embed target's own rates.
            ctx.embedding_cost = e.cost;
            ctx.embedding_priced = e.priced;
            ctx.embedding_tokens = e.tokens;
            let mut h = Sha256::new();
            hash_str(&mut h, &e.model_key);
            (std::sync::Arc::<[f32]>::from(e.vector), h.finalize().into())
        }
        Err(reason) => {
            ctx.semantic_skipped = Some(reason);
            return;
        }
    };

    let bucket = SemanticBucket {
        tenant_id: ctx.key.tenant_id,
        partition_id: ctx.key.partition_id,
        route_id: ctx.key.route_id,
        identity: ctx.key.identity,
        prefix: parts.prefix,
        // Not known until the embedding call returns which model served it.
        embed_model,
    };
    if let Some((entry, similarity)) = state.response_cache.get_semantic(
        &bucket,
        &embedding,
        ctx.policy.threshold,
        ctx.policy.ttl(),
    ) {
        ctx.accept(entry, Some(similarity), &target.pricing, config);
        return;
    }
    // A miss: hand the vector to the store so this answer becomes matchable.
    ctx.semantic = Some(SemanticIndexEntry { bucket, embedding });
}

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

/// One cached answer. Holds both the served wire body (for the same-protocol
/// fast path, and as the source a stream-stored entry's Chat Completions body
/// is translated from) and the accumulated summary (for re-rendering the
/// answer as SSE).
#[derive(Debug, Clone)]
pub struct CachedResponse {
    /// The client-facing JSON body exactly as it was served.
    pub body: serde_json::Value,
    /// The protocol `body` is written in.
    pub protocol: ApiVersion,
    /// Real upstream model name that produced it (audit attribution).
    pub upstream_model: String,
    pub text: String,
    pub reasoning: String,
    pub finish_reason: Option<FinishReason>,
    pub native_finish_reason: Option<String>,
    pub usage: Usage,
    /// Approximate heap footprint, used for the global byte ceiling.
    pub size_bytes: usize,
    stored_at: Instant,
    expires_at: Instant,
    /// Which semantic bucket indexes this entry, when it has one. Held here so
    /// dropping the entry can retire its index member in the same step — an
    /// index that outlived its entry would keep a vector alive and hand out
    /// candidates that no longer exist.
    bucket: Option<SemanticBucket>,
}

impl CachedResponse {
    pub fn age(&self) -> Duration {
        self.stored_at.elapsed()
    }

    fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    /// Servable only if it satisfies BOTH the TTL it was stored under and the
    /// one in force now.
    ///
    /// The second half is what makes a preset edit take effect: an admin who
    /// cuts a preset's TTL from a day to five minutes is saying "stop serving
    /// stale answers", and entries already stored under the old TTL must obey
    /// that immediately — otherwise the field the UI presents as governing how
    /// long an answer stays servable is silently wrong for a whole day.
    /// Raising the TTL deliberately does NOT extend an entry past the expiry it
    /// was stored with; a tightening is instant, a loosening only applies to
    /// what is stored after it.
    fn is_stale(&self, now: Instant, max_age: Duration) -> bool {
        self.is_expired(now) || now.duration_since(self.stored_at) >= max_age
    }
}

/// What a caller must supply to store an entry. Separated from [`CachedResponse`]
/// so the TTL and size accounting stay owned by the store.
pub struct StoreRequest {
    pub body: serde_json::Value,
    pub protocol: ApiVersion,
    pub upstream_model: String,
    pub text: String,
    pub reasoning: String,
    pub finish_reason: Option<FinishReason>,
    pub native_finish_reason: Option<String>,
    pub usage: Usage,
    pub ttl: Duration,
    /// Where to index this answer for semantic lookup. `None` on an exact-mode
    /// alias (which needs no vector) and whenever the prompt could not be
    /// embedded — the entry is then stored exact-matchable only.
    pub semantic: Option<SemanticIndexEntry>,
}

/// Why a store was refused. Every variant surfaces as an audit marker — a
/// response that could not be cached is never silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreRejection {
    /// Entry alone exceeds the per-entry size cap.
    EntryTooLarge,
    /// The global byte ceiling is reached and the storing tenant has nothing of
    /// its own left to evict.
    CacheFull,
}

impl StoreRejection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EntryTooLarge => "entry_too_large",
            Self::CacheFull => "cache_full",
        }
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Per-tenant bookkeeping. Keeping insertion order here makes eviction O(1)
/// amortized and confines it to the tenant doing the storing.
#[derive(Default)]
struct TenantState {
    /// Insertion-ordered keys. May hold tombstones for entries already dropped
    /// by TTL-on-read; the eviction loop skips them.
    order: VecDeque<CacheKey>,
    entries: usize,
    bytes: usize,
}

/// One indexed prompt vector. `content` completes its bucket into a full
/// [`CacheKey`].
struct SemanticMember {
    content: [u8; 32],
    embedding: std::sync::Arc<[f32]>,
}

/// Most vectors one bucket will hold. A bucket is one exact prefix on one
/// alias, so it fills with rephrasings of a single question; past a point the
/// extra candidates add cosine work without adding recall. Oldest members are
/// dropped first, which only ever costs a *semantic* match — the entries
/// themselves stay exact-matchable and are evicted on their own schedule.
const MAX_SEMANTIC_MEMBERS_PER_BUCKET: usize = 128;

/// What one replica's cache is holding and how it got there.
///
/// The counters are CUMULATIVE since process start — never reset on read, so a
/// consumer derives a rate by differencing successive samples (the same
/// contract as every other operational metric). The rest are live gauges.
///
/// This is the half of cache health that no audit row can answer: a request's
/// row records what happened to *it*, never what the store is holding or what
/// it gave up to hold it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Live entries (gauge).
    pub entries: u64,
    /// Bytes those entries account for (gauge).
    pub bytes: u64,
    /// The global byte ceiling this replica enforces — the denominator for
    /// `bytes`, so a reader never has to know the operator's setting to judge
    /// how full the cache is.
    pub max_bytes: u64,
    /// Prompt vectors currently indexed (gauge), counted live rather than
    /// tracked incrementally: a vector outliving its entry is a pure leak whose
    /// only other symptom is memory, and a maintained counter would drift by the
    /// exact amount it is meant to expose.
    ///
    /// Exceeding `entries` proves a leak; the converse does not hold, since
    /// exact-mode entries carry no vector and a smaller leak hides inside them.
    pub semantic_vectors: u64,
    /// Distinct semantic buckets holding those vectors (gauge).
    pub semantic_buckets: u64,
    /// Answers admitted to the cache.
    pub stores_total: u64,
    /// Entries dropped to make room for a new one — always the storing tenant's
    /// own oldest. Rising against a flat `entries` is the signature of a cache
    /// too small for its traffic: entries are being thrown out before they can
    /// be hit, which reads identically to "nobody repeats prompts" from the
    /// audit side.
    pub evictions_total: u64,
    /// Entries dropped for reaching their TTL, on read or by the sweeper.
    /// Deliberately separate from evictions: expiry is the cache working as
    /// configured, eviction is it running out of room.
    pub expired_total: u64,
}

/// In-memory response cache. One instance per proxy replica, shared via `Arc`.
pub struct ResponseCache {
    entries: dashmap::DashMap<CacheKey, CachedResponse>,
    tenants: dashmap::DashMap<TenantId, TenantState>,
    /// Semantic index: the candidate vectors behind each exact prefix guard.
    /// Kept in step with `entries` by `store`/`drop_entry` — see
    /// [`CachedResponse::bucket`].
    semantic: dashmap::DashMap<SemanticBucket, Vec<SemanticMember>>,
    total_bytes: AtomicUsize,
    max_bytes: usize,
    max_entries_per_tenant: usize,
    /// Cumulative lifetime counters — see [`CacheStats`]. Never reset.
    stores_total: AtomicU64,
    evictions_total: AtomicU64,
    expired_total: AtomicU64,
}

impl std::fmt::Debug for ResponseCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseCache")
            .field("entries", &self.entries.len())
            .field("total_bytes", &self.total_bytes.load(Ordering::Relaxed))
            .field("max_bytes", &self.max_bytes)
            .field("max_entries_per_tenant", &self.max_entries_per_tenant)
            .finish()
    }
}

impl ResponseCache {
    pub fn new(max_bytes: usize, max_entries_per_tenant: usize) -> Self {
        Self {
            entries: dashmap::DashMap::new(),
            tenants: dashmap::DashMap::new(),
            semantic: dashmap::DashMap::new(),
            total_bytes: AtomicUsize::new(0),
            max_bytes,
            max_entries_per_tenant,
            stores_total: AtomicU64::new(0),
            evictions_total: AtomicU64::new(0),
            expired_total: AtomicU64::new(0),
        }
    }

    /// Live entry count. Metrics / tests only.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Relaxed)
    }

    /// This replica's occupancy and lifetime counters.
    ///
    /// `semantic_vectors` walks the index, so this is a heartbeat/scrape-rate
    /// call, not a hot-path one.
    pub fn stats(&self) -> CacheStats {
        let mut semantic_vectors = 0u64;
        for bucket in self.semantic.iter() {
            semantic_vectors += bucket.value().len() as u64;
        }
        CacheStats {
            entries: self.entries.len() as u64,
            bytes: self.total_bytes.load(Ordering::Relaxed) as u64,
            max_bytes: self.max_bytes as u64,
            semantic_vectors,
            semantic_buckets: self.semantic.len() as u64,
            stores_total: self.stores_total.load(Ordering::Relaxed),
            evictions_total: self.evictions_total.load(Ordering::Relaxed),
            expired_total: self.expired_total.load(Ordering::Relaxed),
        }
    }

    /// Look up a servable entry, dropping it if it is past its life. Returns a
    /// clone so the shard lock is released before the caller renders anything.
    ///
    /// `max_age` is the TTL of the policy in force RIGHT NOW, which is not
    /// necessarily the one the entry was stored under — see
    /// [`CachedResponse::is_stale`]. A stale entry is dropped rather than just
    /// skipped, so a request that finds an entry the admin has since shortened
    /// out of range reclaims its memory there and then, instead of parking it
    /// until the expiry it was stored with.
    pub fn get(&self, key: &CacheKey, max_age: Duration) -> Option<CachedResponse> {
        let now = Instant::now();
        let mut hit = None;
        let mut stale = false;
        // Scoped so the read guard is released before any mutation — DashMap's
        // per-shard lock is not reentrant, so removing while a `Ref` into the
        // same shard is alive deadlocks.
        if let Some(e) = self.entries.get(key) {
            if e.is_stale(now, max_age) {
                stale = true;
            } else {
                hit = Some(e.clone());
            }
        }
        if stale && self.drop_entry(key) {
            self.expired_total.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Find the nearest stored prompt in one semantic bucket.
    ///
    /// Every member of the bucket already shares this request's exact prefix
    /// guard — same system prompt, same history, same tools, same model, same
    /// alias — so the only thing similarity decides is whether the final
    /// question means the same. Returns the closest match at or above
    /// `threshold`, with its similarity, or `None`.
    ///
    /// Candidates are tried in descending similarity rather than assuming the
    /// best one is live: an entry can have been evicted or aged out between
    /// indexing and now, and settling for a *worse* match than the caller's
    /// threshold would be wrong, but skipping to the next-best match at or above
    /// it is exactly right.
    pub fn get_semantic(
        &self,
        bucket: &SemanticBucket,
        query: &[f32],
        threshold: f32,
        max_age: Duration,
    ) -> Option<(CachedResponse, f32)> {
        // Score under the read guard, probe outside it: `get` mutates `entries`
        // and `tenants` on a stale hit, and holding a shard lock across that is
        // how a reentrant deadlock starts.
        let mut ranked: Vec<([u8; 32], f32)> = {
            let members = self.semantic.get(bucket)?;
            members
                .iter()
                .map(|m| (m.content, cosine(query, &m.embedding)))
                .filter(|(_, sim)| *sim >= threshold)
                .collect()
        };
        // Descending similarity. `total_cmp` because a NaN would otherwise make
        // the comparator inconsistent and `sort_by` can panic on that.
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));

        for (content, sim) in ranked {
            if let Some(entry) = self.get(&bucket.key_for(content), max_age) {
                return Some((entry, sim));
            }
        }
        None
    }

    /// Insert (or replace) an entry.
    ///
    /// `max_entry_bytes` is the per-entry ceiling from tenant settings; the
    /// per-tenant entry cap and the global byte ceiling come from operator
    /// settings. Returns the rejection reason when nothing was stored.
    pub fn store(
        &self,
        key: CacheKey,
        req: StoreRequest,
        max_entry_bytes: usize,
    ) -> Result<(), StoreRejection> {
        let size_bytes = estimate_size(&req);
        if size_bytes > max_entry_bytes {
            return Err(StoreRejection::EntryTooLarge);
        }

        let now = Instant::now();
        let entry = CachedResponse {
            body: req.body,
            protocol: req.protocol,
            upstream_model: req.upstream_model,
            text: req.text,
            reasoning: req.reasoning,
            finish_reason: req.finish_reason,
            native_finish_reason: req.native_finish_reason,
            usage: req.usage,
            size_bytes,
            stored_at: now,
            expires_at: now + req.ttl,
            bucket: req.semantic.as_ref().map(|s| s.bucket.clone()),
        };

        // Everything below runs under the tenant's bookkeeping guard, INCLUDING the
        // map insert. Publishing the entry outside the guard would let a
        // concurrent `flush_tenant` or TTL `drop_entry` interleave between the
        // bookkeeping and the insert, leaving an entry with no accounting behind
        // it (unevictable) or double-decrementing one that was already dropped.
        //
        // Accounting is derived from what `insert` actually returns, never from a
        // separate earlier read, so a racing removal cannot be counted twice.
        let mut state = self.tenants.entry(key.tenant_id).or_default();

        // Reserve room: evict this tenant's own oldest entries until both the
        // per-tenant entry cap and the global byte ceiling admit the new one. The
        // check is deliberately conservative about an overwrite (it does not
        // assume the old copy's bytes come back), so at worst one extra entry is
        // evicted — never too few. Every removal settles the global counter
        // immediately, so `total_bytes` is never transiently wrong for a
        // concurrent storer on another shard.
        //
        // The drain can walk past THIS key's own queue slot. Consuming it without
        // putting one back would leave a live, counted entry in no queue at all —
        // unreachable by eviction until its TTL, and a permanently lost slot that
        // makes the per-tenant cap drift upward. So the slot is remembered here
        // and restored on every exit that leaves a live copy behind. It is
        // restored at exit rather than rotated inside the loop: rotating would
        // spin forever when that slot is the queue's only element.
        let mut popped_own_slot = false;
        // Vectors whose entries this store removes. Retired after the tenant
        // guard is released, so the two maps are never locked at once. Missing
        // this is a pure leak: the byte accounting settles as if the vector went
        // with its entry, while the `Arc` stays alive in its bucket — and it
        // would leak fastest under exactly the memory pressure that causes
        // eviction in the first place.
        let mut orphaned: Vec<(SemanticBucket, [u8; 32])> = Vec::new();
        loop {
            let global_bytes = self.total_bytes.load(Ordering::Relaxed);
            if state.entries < self.max_entries_per_tenant
                && global_bytes + size_bytes <= self.max_bytes
            {
                break;
            }
            let Some(victim) = state.order.pop_front() else {
                // Nothing of our own left to give up. Refuse rather than evicting
                // a neighbour tenant's entries — but any live copy of `key` keeps
                // living, so give it its slot back first.
                if global_bytes + size_bytes > self.max_bytes {
                    if popped_own_slot {
                        state.order.push_back(key);
                    }
                    // This exit still evicted entries on its way here, and their
                    // vectors are retired on the same terms as any other
                    // eviction. Returning straight out would strand exactly the
                    // ones freed under the heaviest memory pressure.
                    drop(state);
                    for (bucket, content) in orphaned {
                        self.retire_semantic(&bucket, content);
                    }
                    return Err(StoreRejection::CacheFull);
                }
                break;
            };
            if victim == key {
                popped_own_slot = true;
                continue; // the slot we are about to overwrite
            }
            // A tombstone (already TTL-dropped) frees nothing but still costs a
            // queue slot, so keep draining.
            if let Some((_, old)) = self.entries.remove(&victim) {
                self.total_bytes.fetch_sub(old.size_bytes, Ordering::Relaxed);
                state.bytes = state.bytes.saturating_sub(old.size_bytes);
                state.entries = state.entries.saturating_sub(1);
                self.evictions_total.fetch_add(1, Ordering::Relaxed);
                if let Some(bucket) = old.bucket {
                    orphaned.push((bucket, victim.content));
                }
            }
        }

        let content = key.content;
        let new_bucket = req.semantic.as_ref().map(|s| &s.bucket);
        match self.entries.insert(key.clone(), entry) {
            // Overwrote a live copy: the entry count is unchanged, and it needs a
            // queue slot only if the drain above consumed the one it had.
            Some(old) => {
                self.total_bytes.fetch_sub(old.size_bytes, Ordering::Relaxed);
                state.bytes = state.bytes.saturating_sub(old.size_bytes) + size_bytes;
                // The replacement may carry no vector (this request could not
                // embed) or sit in a different bucket (the tenant changed
                // embedding model). Either way the old entry's member no longer
                // has an entry claiming it, so nothing would ever retire it.
                if let Some(stale) = old.bucket.filter(|b| Some(b) != new_bucket) {
                    orphaned.push((stale, content));
                }
                if popped_own_slot {
                    state.order.push_back(key);
                }
            }
            // Genuinely new (or the old copy was dropped underneath us): one
            // entry, one slot — whether or not a stale slot was consumed above.
            None => {
                state.bytes += size_bytes;
                state.entries += 1;
                state.order.push_back(key.clone());
            }
        }
        self.total_bytes.fetch_add(size_bytes, Ordering::Relaxed);
        // Release the tenant guard before touching the semantic index: nothing
        // below needs it, and holding two maps' locks at once is a nesting the
        // next reader would have to re-derive as safe.
        drop(state);
        for (bucket, content) in orphaned {
            self.retire_semantic(&bucket, content);
        }
        // Index last: the entry is now published, so a concurrent lookup that
        // finds this vector will find the entry behind it. The reverse order
        // would hand out a candidate key that resolves to nothing.
        if let Some(sem) = req.semantic {
            self.index_semantic(sem, content);
        }
        self.stores_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Add (or refresh) one entry's vector in its bucket.
    fn index_semantic(&self, sem: SemanticIndexEntry, content: [u8; 32]) {
        let mut members = self.semantic.entry(sem.bucket).or_default();
        match members.iter_mut().find(|m| m.content == content) {
            // Re-storing the same conversation: same prompt, so the vector is
            // the same too. Replace rather than append, or the bucket would
            // accumulate duplicates of a hot key.
            Some(existing) => existing.embedding = sem.embedding,
            None => {
                if members.len() >= MAX_SEMANTIC_MEMBERS_PER_BUCKET {
                    members.remove(0);
                }
                members.push(SemanticMember {
                    content,
                    embedding: sem.embedding,
                });
            }
        }
    }

    /// Drop every entry bound to one alias. The per-route flush verb.
    pub fn flush_route(&self, tenant_id: TenantId, route_id: Uuid) -> usize {
        self.flush_matching(|k| k.tenant_id == tenant_id && k.route_id == route_id)
    }

    /// Drop every entry belonging to one tenant. The tenant-wide flush verb, and
    /// the cleanup a deleted tenant needs.
    ///
    /// The tenant's bookkeeping row is deliberately left in place — removing it
    /// could race a store that is mid-insert under that guard and orphan the
    /// entry it is about to publish. `prune_expired` reaps empty rows instead.
    pub fn flush_tenant(&self, tenant_id: TenantId) -> usize {
        self.flush_matching(|k| k.tenant_id == tenant_id)
    }

    fn flush_matching(&self, pred: impl Fn(&CacheKey) -> bool) -> usize {
        let victims: Vec<CacheKey> = self
            .entries
            .iter()
            .filter(|e| pred(e.key()))
            .map(|e| e.key().clone())
            .collect();
        // Counted from what this flush actually removed, not from the victim
        // list it collected: a concurrent TTL sweep may take an entry between
        // the two, and reporting it here would tell the operator more answers
        // were dropped than existed.
        victims.iter().filter(|k| self.drop_entry(k)).count()
    }

    /// Sweep expired entries and their queue tombstones. Runs on the proxy's
    /// existing background-task cadence — TTL-on-read alone would leave an entry
    /// nobody asks for again resident until eviction pressure reached it.
    pub fn prune_expired(&self) -> usize {
        let now = Instant::now();
        let victims: Vec<CacheKey> = self
            .entries
            .iter()
            .filter(|e| e.value().is_expired(now))
            .map(|e| e.key().clone())
            .collect();
        // Counted from what this sweep actually removed, not from the victim
        // list it collected: `drop_entry` is also the flush path, so an entry a
        // concurrent flush took first is not an expiry.
        let n = victims.iter().filter(|k| self.drop_entry(k)).count();
        self.expired_total.fetch_add(n as u64, Ordering::Relaxed);
        // Compact the per-tenant queues: drop keys whose entries are gone, and
        // forget tenants that no longer hold anything.
        self.tenants.retain(|_, state| {
            state.order.retain(|k| self.entries.contains_key(k));
            state.entries > 0 || !state.order.is_empty()
        });
        // Backstop for the semantic index: drop any vector whose entry is gone
        // and then any bucket left empty, so a tenant that stops using an alias
        // does not leave its prefixes behind forever. Every removal path already
        // retires its own vector; this makes "the index holds only live entries"
        // an invariant of the sweep rather than something each caller has to get
        // right, and a leaked vector is otherwise unbounded and invisible (the
        // byte accounting settles as if it had gone with its entry).
        self.semantic.retain(|bucket, members| {
            members.retain(|m| self.entries.contains_key(&bucket.key_for(m.content)));
            !members.is_empty()
        });
        n
    }

    /// Remove one entry and fix both the tenant and global accounting. The
    /// tenant's `order` keeps a tombstone; `prune_expired` compacts it.
    ///
    /// Returns whether THIS call was the one that removed it. Callers count
    /// their reason off that: `drop_entry` serves the TTL paths and the operator
    /// flush path alike, so a caller that counted unconditionally would book a
    /// removal a racing flush had already performed — reporting a deliberate
    /// flush as cache pressure, or the same expiry twice.
    fn drop_entry(&self, key: &CacheKey) -> bool {
        let Some((_, removed)) = self.entries.remove(key) else {
            return false;
        };
        self.total_bytes
            .fetch_sub(removed.size_bytes, Ordering::Relaxed);
        if let Some(mut state) = self.tenants.get_mut(&key.tenant_id) {
            state.bytes -= removed.size_bytes.min(state.bytes);
            state.entries = state.entries.saturating_sub(1);
        }
        // Retire the vector alongside the answer it points at.
        if let Some(bucket) = &removed.bucket {
            self.retire_semantic(bucket, key.content);
        }
        true
    }

    /// Drop one vector from its bucket. The now-possibly-empty bucket is left
    /// for `prune_expired` to reap rather than removed here, for the same
    /// reason `TenantState` is: removing it could race a store publishing into
    /// it.
    fn retire_semantic(&self, bucket: &SemanticBucket, content: [u8; 32]) {
        if let Some(mut members) = self.semantic.get_mut(bucket) {
            members.retain(|m| m.content != content);
        }
    }
}

/// Approximate heap cost of an entry. The JSON body dominates; the accumulated
/// text is counted separately because the summary is what streaming hits replay.
fn estimate_size(req: &StoreRequest) -> usize {
    let body = serde_json::to_string(&req.body).map(|s| s.len()).unwrap_or(0);
    // The prompt vector is charged to the entry that owns it — at a few
    // thousand dimensions it is not a rounding error, and the byte ceiling has
    // to see it or a semantic alias would silently overrun its budget.
    let vector = req
        .semantic
        .as_ref()
        .map(|s| s.embedding.len() * std::mem::size_of::<f32>())
        .unwrap_or(0);
    body + req.text.len() + req.reasoning.len() + req.upstream_model.len() + vector + 256
}

#[cfg(test)]
#[path = "response_cache_tests.rs"]
pub(crate) mod tests;
