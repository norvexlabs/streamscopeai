//! Typed audit badges — the contract between the proxy pipeline (setter)
//! and the admin UI (consumer).
//!
//! A badge is a single user-facing chip on the audit log row. Each variant
//! carries only the data needed for its tooltip; display label, icon, and
//! color tier live in the UI registry keyed by `code`.
//!
//! **Codes are append-only.** Add a new variant + new code; never rename.
//! Setters call [`BadgeBuilder`] (it dedupes/aggregates).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::api::sse::ApiVersion;
use crate::middleware::rate_limit::LimitBucket;

/// Which side of the request/response cycle emitted a badge: the type a tool rule names it by.
pub use crate::config::tool_rules::Phase;

/// Block kind for `BlockOverflow` (response stream block dropped fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockKind {
    Text,
    Thinking,
}

/// How a tool rule that asks ended, on one MCP call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AskOutcome {
    /// The question went to the client; the call has not run. The answer comes
    /// with the client's next request, which has its own row.
    Pending,
    /// The person allowed this call, and it was sent.
    Approved,
    /// The person refused it. It did not run.
    Refused,
    /// The question was closed without an answer. The call did not run.
    Cancelled,
    /// Nobody could be asked: the client has no way to show a question. The call
    /// did not run.
    CannotAsk,
    /// The workspace's tool policy observes: nobody was asked, and it was sent.
    NotApplied,
}

impl AskOutcome {
    /// The call ended here, without running.
    pub fn stopped(self) -> bool {
        matches!(self, Self::Refused | Self::Cancelled | Self::CannotAsk)
    }
}

/// Severity of an agent-emitted session alert.
///
/// `Info` is the default emission floor — a neutral annotation that doesn't
/// demand operator action. `Minor` requires specific evidence; `Major` is
/// reserved for active exploitation or destructive operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertLevel {
    Info,
    Minor,
    Major,
}

impl AlertLevel {
    /// The level as stored in `sessions.alert_level` and spelled on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Minor => "minor",
            Self::Major => "major",
        }
    }

    /// The level a stored `sessions.alert_level` names; `None` for any other text.
    pub fn parse(stored: &str) -> Option<Self> {
        [Self::Info, Self::Minor, Self::Major].into_iter().find(|l| l.as_str() == stored)
    }
}

/// What the guardrail did with what a detector found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailAction {
    /// Observe mode — the verdict was flagged and audited, content left
    /// untouched.
    Flag,
    /// Enforce mode — flagged content was stripped to a visible placeholder
    /// before the model saw it, or a tool call was refused for its arguments.
    Block,
}

/// A typed audit badge. Wire format is `{ "code": "<snake_case>", ...payload }`.
///
/// One variant per user-facing chip on the audit log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum AuditBadge {
    /// Request or response content was rewritten by a transform.
    /// Emitted once when at least one `injection_block` exists.
    Modified,

    /// Policy produced a rewrite that was NOT applied on the wire: the caller
    /// (an inline-AI enforcement point analyzing out-of-band) declared itself
    /// verdict-only, or the block was a thinking block the provider signed and
    /// refuses back altered. The original content went forward unmodified. The
    /// distinct code keeps the audit truthful — `modified` means the wire
    /// changed; this means it *would have*.
    ModifiedNotApplied,

    /// Context-window compression engaged.
    Compressed,

    /// Upstream returned malformed JSON; gateway repaired it.
    JsonHealed,

    /// The answer is the model's refusal (a Chat message's `refusal`, a
    /// Responses `refusal` part): its text is the refusal, not an answer.
    Refusal,

    /// Tool policy blocked one or more tool calls.
    /// `phase=request` for name-match blocks, `phase=response` for argument-match blocks.
    ToolBlocked {
        phase: Phase,
        count: u32,
        names: Vec<String>,
    },

    /// Tool block fail-closed because the buffered event count exceeded the analysis window.
    /// Operator should investigate.
    ToolBlockedOverflow {
        phase: Phase,
        count: u32,
        names: Vec<String>,
    },

    /// Tool policy would have blocked these calls, and they were not stopped:
    /// the enforcement point of an out-of-band `/v1/analyze` exchange forwards
    /// the original, or the analyzed answer had already reached the client.
    /// Never counted as a block.
    ToolBlockNotApplied {
        phase: Phase,
        count: u32,
        names: Vec<String>,
    },

    /// A streaming text/thinking block was dropped (fail-closed) because it
    /// exceeded the buffered-event cap during script analysis.
    BlockOverflow { kind: BlockKind, count: u32 },

    /// script chain failed in fail-closed mode.
    /// Tooltip lists the offending program names.
    ScriptError {
        phase: Phase,
        count: u32,
        programs: Vec<String>,
    },

    /// Cross-protocol translation happened. `not_carried` names each part of
    /// the request the target protocol or model has no channel for — a hosted
    /// tool, a provider-specific tool choice, a reasoning request to a model
    /// that does not reason — so a translation that dropped something says what.
    ProtocolTranslated {
        from: ApiVersion,
        to: ApiVersion,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        not_carried: Vec<String>,
    },

    /// The request needed a capability the alias's chosen upstream does not
    /// declare, so the gateway forwarded it to the next target in the chain
    /// that does. `from` is the displaced model and `reason` the capability
    /// that displaced it; the row's `model_used` records the model that
    /// actually served the request. Without this the substitution would be
    /// invisible — the alias's priority / load-balancing order silently did
    /// not decide this request.
    CapabilityRerouted { from: String, reason: String },

    /// Request hit the catch-all proxy (unmatched route).
    Catchall,

    /// Tool names were sanitized before forwarding upstream. Only emitted when `count > 0`.
    SanitizedToolNames { count: u32 },

    /// The *upstream model* wrote tool names of a response (streaming or
    /// non-streaming) with characters no tool name may have, and each was read
    /// as the tool that was sent under what is left. Parallel to [`Self::SanitizedToolNames`] but on the response
    /// path. Only emitted when `count > 0`. Operators inspecting the audit
    /// detail can see the original→sanitized mapping in
    /// `transform_diff.injection_blocks` entries with
    /// `transform: "response_sanitize_tool_names"`.
    ResponseSanitizedToolNames { count: u32 },

    /// One expert's alert of one level. Never written by the current agent,
    /// which raises its alerts on the session (`SessionAlert`).
    AgentAlert { axis: String, level: AlertLevel },

    /// MCP request returned a JSON-RPC error. `code` is the JSON-RPC error
    /// code (`-32xxx`) — `-32429` rate limited, `-32500` upstream credential
    /// unavailable, `-32506` blocked by policy, etc. Tooltip resolves the
    /// code to a human-readable label in the UI registry.
    McpRpcError { rpc_code: i32 },

    /// MCP upstream is using the legacy `text/event-stream` GET transport
    /// instead of Streamable HTTP. Operator-visible signal that the upstream
    /// hasn't migrated to spec 2025-03-26+.
    McpLegacySse,

    /// MCP `sampling/createMessage` was intercepted by the gateway and
    /// served via a synthetic LLM call instead of being forwarded to the
    /// connected agent. Badged on the `mcp_audit` row. The linked
    /// `llm_audit` row carries the matching [`AuditBadge::LlmSyntheticSampling`].
    McpSamplingIntercepted,

    /// The tool was found and called through a workspace's merged connection
    /// (`search`, then `call`), not on its server's own address. Badged on the
    /// `mcp_audit` row of the tool that ran.
    McpToolSearch,

    /// A tool rule asks the person before this tool runs, and how it ended.
    /// Badged on the `mcp_audit` row, by its writer.
    ToolAsked { outcome: AskOutcome },

    /// LLM call was synthesized by the gateway in response to an MCP
    /// `sampling/createMessage` interception (not initiated by an
    /// upstream client). Badged on the `llm_audit` row.
    LlmSyntheticSampling,

    /// Tool call with canonical id `web_search` or `web_fetch` was blocked
    /// by tool policy. Lands on the `mcp_audit` row alongside the generic
    /// `ToolBlocked` chip so the UI can show a per-domain icon without
    /// re-parsing the tool name. Fires on the canonical `tool_id`, not the
    /// wire name — so it covers `/mcp/web` direct calls (canonical id
    /// resolved via the `builtin-web` field profile) and any future MCP
    /// upstream that exposes a tool resolving to the same canonical id.
    WebBlocked,

    /// At least one URL in the call was denied by the URL-filter chain
    /// (allow / deny domains, future external HTTP filters). For search,
    /// counts hits removed; for fetch, the target URL itself was denied.
    WebUrlFiltered { count: u32 },

    /// Search returned hits but the URL-filter chain dropped every one of
    /// them — the model received an empty result.
    WebAllResultsFiltered,

    /// Upstream provider returned 429 (or equivalent quota exceeded).
    WebRateLimited,

    /// Fetched content was stripped from `audit_media_blobs` storage
    /// because it exceeded `media_blob_max_size_mb` or because
    /// `media_blob_storage_enabled = false`.
    WebContentStripped { reason: String },

    /// The gateway could not deliver this audit record whole — it was too
    /// large (`oversized`) or nested too deep (`too_deep`) for the edge's
    /// sync to admin-api — so its structured payload fields (params, results,
    /// diffs) were left out, and long text possibly replaced by a size note;
    /// its identity, status and counters were recorded.
    RecordStripped { reason: String },

    /// A body this record names — a conversation message, a tool set, the
    /// system prompt or a media blob — is not held by admin-api: the gateway
    /// could not deliver it, or the database refused to store it. The record
    /// is stored and its turn renders without that body.
    ContentUnavailable,

    /// Fetch refused because the target host resolved to an internal /
    /// loopback / link-local / IMDS address.
    WebSsrfRefused,

    /// Fetch refused because the URL scheme was not http/https.
    WebSchemeRefused,

    /// A server-side server-tool the client requested (Anthropic
    /// `web_search_20250305`, OpenAI Responses `web_search_preview`, Gemini
    /// `google_search`) was emulated by the gateway via the substitution
    /// loop. Badged on the orchestrating `llm_audit` row; the executor's
    /// `web_audit` rows carry `surface='substitution'` and
    /// `parent_request_id` linking back.
    ///
    /// `not_honoured` names, keys only and sorted, the members of the
    /// client's own definition the gateway's search or fetch does not apply
    /// (`user_location`, `url_sources`, `allowed_callers`, …, an unlisted member
    /// as `other`; `api::SUBSTITUTION_MEMBERS`) — never a value. Absent on a
    /// row that has none.
    WebSubstitutedServer {
        server_type: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        not_honoured: Vec<String>,
    },

    /// A client-side function-tool a known client declared (Claude Code
    /// `WebFetch`/`WebSearch`, opencode `webfetch`/`websearch`) was
    /// intercepted and routed through `WebService` instead of being
    /// echoed to the client. Badged on the orchestrating `llm_audit` row.
    /// The substituted `tool_use` is invisible to the client. Wiring lands
    /// in a follow-up PR.
    WebSubstitutedClient { client_label: String },

    /// The substitution loop hit `web.substitution_max_iterations`
    /// without the upstream emitting a final non-tool-use response. The
    /// last upstream response was forwarded to the client as-is.
    WebSubstitutionMaxIter,

    /// One of the executor calls inside the substitution loop failed; the
    /// loop surfaced the error to the upstream as a tool-execution error
    /// and continued.
    WebSubstitutionToolError,

    /// Substitution agent loop ran for a round whose upstream stream
    /// terminated without a `Done` event (idle timeout / decode error /
    /// half-close) while pending intercepted calls were queued. The loop
    /// forwarded the round's last bytes as-is and DROPPED the pending
    /// intercepts (no executor ran). Appends the dropped tool names so
    /// operators can attribute the loss.
    WebSubstitutionTruncatedStream,

    /// Rows written before mixed rounds were withheld: one upstream turn
    /// emitted both real and intercepted calls, and the intercepted ones
    /// were run and kept for the next request. Nothing emits it now; the
    /// code stays so those rows still read (codes are append-only). See
    /// `WebSubstitutionWithheld`.
    WebSubstitutionMixedPending,

    /// Re-issuing the upstream call after a substitution round failed
    /// (HTTP error, transport error, retry exhaustion). The agent loop
    /// stopped and yielded an empty response to the client (with a
    /// synthetic error marker).
    WebSubstitutionForwardFailed,

    /// Re-serializing the cumulative `DomainRequest` for the next round
    /// failed (translation / encoding error). Same client effect as
    /// `WebSubstitutionForwardFailed`.
    WebSubstitutionSerializeFailed,

    /// A request matched a substitution rule but the agent loop is
    /// streaming-only — the upstream `tool_use` echo flowed back to the
    /// client unchanged. Visible-mode + non-streaming substitution land
    /// in a follow-up release.
    WebSubstitutionNonStreaming,

    /// Cumulative `DomainRequest` body re-sent upstream across substitution
    /// rounds exceeded `web.substitution_history_max_bytes`. The
    /// agent loop dropped the oldest splice (assistant tool_use + contiguous
    /// tool_result messages) one or more times and re-translated; if the
    /// body is still over cap after the bounded truncation pass, the loop
    /// surfaces this badge and aborts via the serialize-failed path. Each
    /// truncation also emits an `injection_block` with `field="history"`
    /// and `action="truncate_oldest"`.
    WebSubstitutionHistoryCap,

    /// The substitution agent loop was cancelled mid-flight — typically
    /// the client SSE response was dropped before the loop reached its
    /// terminal round. The cancellation token threaded through
    /// `WebContext` short-circuits the in-flight executor calls and
    /// upstream re-issue so the gateway stops wasting upstream egress on a
    /// conversation the client has abandoned. Pending intercepted calls
    /// surface as `injection_blocks[]` with `reason="cancelled"`.
    WebSubstitutionCancelled,

    /// Rows written before mixed rounds were withheld: `count` results kept
    /// from an earlier request were added to this one's history. Nothing
    /// emits it now; the code stays so those rows still read.
    WebSubstitutionMixedPendingSpliced { count: u32 },

    /// Rows written before mixed rounds were withheld: `count` results kept
    /// from an earlier request could not be added to this one. Nothing emits
    /// it now; the code stays so those rows still read.
    WebSubstitutionMixedPendingSpliceFailed { count: u32 },

    /// The client sent back server-tool blocks the gateway could not put
    /// back as the call and result the upstream was sent — an Anthropic
    /// `server_tool_use` + `web_search_tool_result` / `web_fetch_tool_result`
    /// pair whose seal did not open (a fetch, an error, an edited block, a
    /// rotated key) or whose tool this request no longer runs. Each was
    /// forwarded as marked user text instead; `count` is how many. Each also
    /// leaves an `injection_blocks[]` entry with `transform="web_replay"` and
    /// `action="fold"`.
    WebReplayFolded { count: u32 },

    /// The model called a substituted web tool beside a call the client runs,
    /// in one round. The round's results are the client's to send, so the web
    /// call was not run: it was withheld from the client, and the model asks
    /// again once it has the client's results. Nothing is kept between
    /// requests. Each also leaves an `injection_blocks[]` entry with reason
    /// `withheld`.
    WebSubstitutionWithheld,

    /// The guardrail read untrusted fetched/searched
    /// content and flagged at least one item. `action=flag` in observe mode
    /// (content untouched, the would-have-blocked signal); `action=block` in
    /// enforce (content stripped to a placeholder). `categories` lists the
    /// distinct finding categories; `max_confidence` is the highest positive
    /// score across the flagged items. Aggregated on the orchestrating
    /// `llm_audit` row (substitution path) or stamped on the `mcp_audit` row
    /// (an MCP answer, `/mcp/web` included). A call's arguments raise one of
    /// their own beside the answer's: an `action` covers every category in it.
    Guardrail {
        categories: Vec<crate::guardrail::GuardrailCategory>,
        max_confidence: f32,
        action: GuardrailAction,
        /// How serious the profile says it is, the worst of several; `None` on a
        /// row of a release before profiles said it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        level: Option<super::FindingLevel>,
    },

    /// The request carried a text whose finding another row of this user
    /// already holds: it came by again. Not a finding of its own — the counts,
    /// the filters and the alarms leave it out.
    GuardrailRepeat {
        categories: Vec<crate::guardrail::GuardrailCategory>,
        max_confidence: f32,
        /// The text is a tool's description, withheld here as it was the first
        /// time. Else it is a tool's result, only flagged, on the row of the
        /// call that brought it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        described: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        level: Option<super::FindingLevel>,
    },

    /// The guardrail detector errored (timeout / transport / parse) and the
    /// tenant's `fail_mode` decided the request's fate. Surfaced so a fetch
    /// that went unscored is never silently invisible.
    GuardrailError {
        reason: String,
        /// The content was withheld for it (enforce, on a fail-closed profile).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        withheld: bool,
    },

    /// The answer came from the gateway's response cache — no upstream call was
    /// made. `avoided_cost` prices the cached response's stored token usage
    /// at the alias's current rates: what this request would have cost. The row
    /// itself is charged `$0`. `age_seconds` is how long the entry had been
    /// resident when it was served; `similarity` is present only for a
    /// semantic-mode hit.
    CacheHit {
        avoided_cost: f64,
        age_seconds: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        similarity: Option<f32>,
    },

    /// A cache preset in `observe` mode matched an entry that *would* have been
    /// served. The request still went upstream and was billed normally — this
    /// records the would-be hit so an admin can measure before enforcing.
    CacheObserveHit {
        age_seconds: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        similarity: Option<f32>,
    },

    /// A cache-enabled alias produced a response that was NOT stored, and why
    /// (`tool_calls`, `error_status`, `zero_completion`, `entry_too_large`,
    /// `cache_full`, `client_bypass`). Only ever appears on an alias with
    /// caching enabled, so a cache that never fills is diagnosable instead of
    /// silently inert.
    CacheStoreSkipped { reason: String },

    /// A cache preset asked for semantic matching, and the gateway could not do
    /// it for this request (`no_embedding_alias`, `embedding_alias_unresolved`,
    /// `embedding_failed`, `embedding_timeout`). The request was served
    /// normally and exact matching still applied — but an alias that quietly
    /// stops matching semantically looks identical to one nobody is repeating
    /// prompts on, so the reason is recorded instead of inferred.
    CacheSemanticSkipped { reason: String },

    /// The request waited for upstream capacity before it was dispatched, and
    /// for how long. It says the model was saturated and this caller's turn came
    /// after others — the one thing that explains a slow request the upstream
    /// itself served quickly.
    Queued { wait_ms: u64 },

    /// The request was served by a replica other than the one it was routed to,
    /// because that one had no room at the moment it asked.
    ///
    /// The row already names the replica that answered; what this adds is that
    /// the request MOVED, which nothing else records. It is the readable form
    /// of a fleet running hot on one replica — and, for a session pinned to a
    /// replica for its prompt cache, the reason a turn was slower than the ones
    /// around it.
    Spilled,

    /// The caller was over a rate limit (`bucket`: whose) and the request was
    /// sent all the same, on capacity nobody within their limit wanted: its
    /// workspace uses spare capacity. Without it the row would look like a
    /// limit that does not hold.
    OverLimitAdmitted { bucket: LimitBucket },

    /// No price is known for the model this request used, so its recorded cost is
    /// a floor of zero rather than a real figure.
    ///
    /// This is NOT the same as a free model, and the distinction is the point: a
    /// zero cost skips budget accrual entirely, so an enforcing budget over an
    /// unpriced model never fires. Without the badge that failure is invisible —
    /// the cap looks configured and simply does nothing. Resolve it by pricing the
    /// model on its upstream, or by linking it to a catalog entry.
    Unpriced,

    /// The request's cost is an estimate the gateway made, because the
    /// provider stated no count of what it would bill: the client left before
    /// the provider counted anything, or a media answer carried no measure
    /// the model is priced by. The estimate is charged so the budget moves;
    /// the row's token and unit counts stay what the provider counted (none
    /// for what was estimated), and its billed lines hold no estimated line.
    CostEstimated,

    /// The workspace asks for requests from a sandboxed run and this one named
    /// none. No longer stamped: `gateway_audit.attestation` alone says it. Kept
    /// so that a row stored with it is still read.
    Unattested,

    /// The request was conformed to an upstream whose API reads the target
    /// protocol differently (`dialect`: `mistral`, `openai_compatible`, or
    /// `anthropic` for what Anthropic verifies). `adapted` names each
    /// rewrite that kept the meaning (a renamed parameter, a narrowed tool
    /// choice), `not_carried` each part the upstream has no channel for, which
    /// was removed. Recorded with or without a protocol translation: a request
    /// forwarded in its own protocol is conformed too, and the row renders the
    /// request as the client sent it.
    UpstreamAdapted {
        dialect: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        adapted: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        not_carried: Vec<String>,
    },

    /// The agent raised an alert on this LLM audit row's session: its most
    /// severe level and every expert that raised one. Derived by the audit list
    /// at read time from the session's alert columns — never stored on the row
    /// (audit rows are never rewritten).
    SessionAlert { experts: Vec<String>, level: AlertLevel },

    /// The request's history ends in a cycle of tool calls repeated
    /// `streak` times, each repetition getting the same results (the agent
    /// loop guard). `call_streak` counts the calls alone, results aside.
    /// `action` is what the guard did; in observe mode it is `detected`, and
    /// `would` names what a rewriting mode would have done. `tools` are the
    /// cycle's tool names.
    ToolLoop {
        streak: u32,
        call_streak: u32,
        cycle_len: u32,
        tools: Vec<String>,
        action: ToolLoopAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        would: Option<ToolLoopAction>,
        /// The history repeats the cycle further back than the guard reads:
        /// the counts are a floor.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        capped: bool,
    },
}

/// What the agent loop guard did to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolLoopAction {
    /// Recorded only.
    Detected,
    /// A note was appended to the last tool result, asking the model to
    /// change approach.
    Nudged,
    /// Tool calls were refused for this reply, and the model asked to
    /// answer in text.
    Stopped,
    /// The stop was due, but the client forced a tool call, which a
    /// text-only reply would break: nudged instead.
    StopSkipped,
}

/// Declares [`AuditBadgeCode`]: one variant per [`AuditBadge`] variant, its
/// wire code, and the list of every code — one table, so the list and the
/// spelling cannot disagree.
macro_rules! badge_codes {
    ($($variant:ident => $code:literal),+ $(,)?) => {
        /// The `code` of an [`AuditBadge`] alone — what a badge filter names.
        /// Append-only, like the badge codes it spells. Spelled by
        /// `rename_all`, as [`AuditBadge`]'s tags are, so the published schema
        /// names the same codes (a per-variant rename from a macro argument is
        /// not seen by the schema derive); the table's `$code` must equal it
        /// (locked by `a_badge_code_spells_the_stored_tag_of_every_variant`).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum AuditBadgeCode {
            $($variant),+
        }

        impl AuditBadgeCode {
            /// Every code, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The wire code, as the badge's `code` tag spells it.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $code),+
                }
            }
        }
    };
}

badge_codes! {
    Modified => "modified",
    ModifiedNotApplied => "modified_not_applied",
    Compressed => "compressed",
    JsonHealed => "json_healed",
    Refusal => "refusal",
    ToolBlocked => "tool_blocked",
    ToolBlockedOverflow => "tool_blocked_overflow",
    ToolBlockNotApplied => "tool_block_not_applied",
    BlockOverflow => "block_overflow",
    ScriptError => "script_error",
    ProtocolTranslated => "protocol_translated",
    CapabilityRerouted => "capability_rerouted",
    Catchall => "catchall",
    SanitizedToolNames => "sanitized_tool_names",
    ResponseSanitizedToolNames => "response_sanitized_tool_names",
    AgentAlert => "agent_alert",
    SessionAlert => "session_alert",
    McpRpcError => "mcp_rpc_error",
    McpLegacySse => "mcp_legacy_sse",
    McpSamplingIntercepted => "mcp_sampling_intercepted",
    McpToolSearch => "mcp_tool_search",
    ToolAsked => "tool_asked",
    LlmSyntheticSampling => "llm_synthetic_sampling",
    CacheHit => "cache_hit",
    CacheObserveHit => "cache_observe_hit",
    CacheStoreSkipped => "cache_store_skipped",
    CacheSemanticSkipped => "cache_semantic_skipped",
    Queued => "queued",
    Spilled => "spilled",
    OverLimitAdmitted => "over_limit_admitted",
    Unpriced => "unpriced",
    CostEstimated => "cost_estimated",
    Unattested => "unattested",
    ToolLoop => "tool_loop",
    UpstreamAdapted => "upstream_adapted",
    WebBlocked => "web_blocked",
    WebUrlFiltered => "web_url_filtered",
    WebAllResultsFiltered => "web_all_results_filtered",
    WebRateLimited => "web_rate_limited",
    WebContentStripped => "web_content_stripped",
    RecordStripped => "record_stripped",
    ContentUnavailable => "content_unavailable",
    WebSsrfRefused => "web_ssrf_refused",
    WebSchemeRefused => "web_scheme_refused",
    WebSubstitutedServer => "web_substituted_server",
    WebSubstitutedClient => "web_substituted_client",
    WebSubstitutionMaxIter => "web_substitution_max_iter",
    WebSubstitutionToolError => "web_substitution_tool_error",
    WebSubstitutionTruncatedStream => "web_substitution_truncated_stream",
    WebSubstitutionMixedPending => "web_substitution_mixed_pending",
    WebSubstitutionForwardFailed => "web_substitution_forward_failed",
    WebSubstitutionSerializeFailed => "web_substitution_serialize_failed",
    WebSubstitutionNonStreaming => "web_substitution_non_streaming",
    WebSubstitutionHistoryCap => "web_substitution_history_cap",
    WebSubstitutionCancelled => "web_substitution_cancelled",
    WebSubstitutionMixedPendingSpliced => "web_substitution_mixed_pending_spliced",
    WebSubstitutionMixedPendingSpliceFailed => "web_substitution_mixed_pending_splice_failed",
    WebReplayFolded => "web_replay_folded",
    WebSubstitutionWithheld => "web_substitution_withheld",
    Guardrail => "guardrail",
    GuardrailError => "guardrail_error",
    GuardrailRepeat => "guardrail_repeat",
}

impl std::str::FromStr for AuditBadgeCode {
    type Err = String;
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == raw)
            .ok_or_else(|| format!("`{raw}` is not a badge code"))
    }
}

impl AuditBadge {
    /// Say how serious the finding is, on a badge that is one.
    pub(crate) fn set_level(&mut self, of: super::FindingLevel) {
        if let Self::Guardrail { level, .. } | Self::GuardrailRepeat { level, .. } = self {
            *level = Some(of);
        }
    }

    /// Stable wire `code` string for filtering/queries.
    pub fn code(&self) -> &'static str {
        self.badge_code().as_str()
    }

    /// The code alone — what a filter names. An exhaustive match: a new
    /// variant does not compile until it names its code.
    pub fn badge_code(&self) -> AuditBadgeCode {
        match self {
            Self::Modified => AuditBadgeCode::Modified,
            Self::ModifiedNotApplied => AuditBadgeCode::ModifiedNotApplied,
            Self::Compressed => AuditBadgeCode::Compressed,
            Self::JsonHealed => AuditBadgeCode::JsonHealed,
            Self::Refusal => AuditBadgeCode::Refusal,
            Self::ToolBlocked { .. } => AuditBadgeCode::ToolBlocked,
            Self::ToolBlockedOverflow { .. } => AuditBadgeCode::ToolBlockedOverflow,
            Self::ToolBlockNotApplied { .. } => AuditBadgeCode::ToolBlockNotApplied,
            Self::BlockOverflow { .. } => AuditBadgeCode::BlockOverflow,
            Self::ScriptError { .. } => AuditBadgeCode::ScriptError,
            Self::ProtocolTranslated { .. } => AuditBadgeCode::ProtocolTranslated,
            Self::CapabilityRerouted { .. } => AuditBadgeCode::CapabilityRerouted,
            Self::Catchall => AuditBadgeCode::Catchall,
            Self::SanitizedToolNames { .. } => AuditBadgeCode::SanitizedToolNames,
            Self::ResponseSanitizedToolNames { .. } => AuditBadgeCode::ResponseSanitizedToolNames,
            Self::AgentAlert { .. } => AuditBadgeCode::AgentAlert,
            Self::SessionAlert { .. } => AuditBadgeCode::SessionAlert,
            Self::McpRpcError { .. } => AuditBadgeCode::McpRpcError,
            Self::McpLegacySse => AuditBadgeCode::McpLegacySse,
            Self::McpSamplingIntercepted => AuditBadgeCode::McpSamplingIntercepted,
            Self::McpToolSearch => AuditBadgeCode::McpToolSearch,
            Self::ToolAsked { .. } => AuditBadgeCode::ToolAsked,
            Self::LlmSyntheticSampling => AuditBadgeCode::LlmSyntheticSampling,
            Self::CacheHit { .. } => AuditBadgeCode::CacheHit,
            Self::CacheObserveHit { .. } => AuditBadgeCode::CacheObserveHit,
            Self::CacheStoreSkipped { .. } => AuditBadgeCode::CacheStoreSkipped,
            Self::CacheSemanticSkipped { .. } => AuditBadgeCode::CacheSemanticSkipped,
            Self::Queued { .. } => AuditBadgeCode::Queued,
            Self::Spilled => AuditBadgeCode::Spilled,
            Self::OverLimitAdmitted { .. } => AuditBadgeCode::OverLimitAdmitted,
            Self::Unpriced => AuditBadgeCode::Unpriced,
            Self::CostEstimated => AuditBadgeCode::CostEstimated,
            Self::Unattested => AuditBadgeCode::Unattested,
            Self::ToolLoop { .. } => AuditBadgeCode::ToolLoop,
            Self::UpstreamAdapted { .. } => AuditBadgeCode::UpstreamAdapted,
            Self::WebBlocked => AuditBadgeCode::WebBlocked,
            Self::WebUrlFiltered { .. } => AuditBadgeCode::WebUrlFiltered,
            Self::WebAllResultsFiltered => AuditBadgeCode::WebAllResultsFiltered,
            Self::WebRateLimited => AuditBadgeCode::WebRateLimited,
            Self::WebContentStripped { .. } => AuditBadgeCode::WebContentStripped,
            Self::RecordStripped { .. } => AuditBadgeCode::RecordStripped,
            Self::ContentUnavailable => AuditBadgeCode::ContentUnavailable,
            Self::WebSsrfRefused => AuditBadgeCode::WebSsrfRefused,
            Self::WebSchemeRefused => AuditBadgeCode::WebSchemeRefused,
            Self::WebSubstitutedServer { .. } => AuditBadgeCode::WebSubstitutedServer,
            Self::WebSubstitutedClient { .. } => AuditBadgeCode::WebSubstitutedClient,
            Self::WebSubstitutionMaxIter => AuditBadgeCode::WebSubstitutionMaxIter,
            Self::WebSubstitutionToolError => AuditBadgeCode::WebSubstitutionToolError,
            Self::WebSubstitutionTruncatedStream => AuditBadgeCode::WebSubstitutionTruncatedStream,
            Self::WebSubstitutionMixedPending => AuditBadgeCode::WebSubstitutionMixedPending,
            Self::WebSubstitutionForwardFailed => AuditBadgeCode::WebSubstitutionForwardFailed,
            Self::WebSubstitutionSerializeFailed => AuditBadgeCode::WebSubstitutionSerializeFailed,
            Self::WebSubstitutionNonStreaming => AuditBadgeCode::WebSubstitutionNonStreaming,
            Self::WebSubstitutionHistoryCap => AuditBadgeCode::WebSubstitutionHistoryCap,
            Self::WebSubstitutionCancelled => AuditBadgeCode::WebSubstitutionCancelled,
            Self::WebSubstitutionMixedPendingSpliced { .. } => AuditBadgeCode::WebSubstitutionMixedPendingSpliced,
            Self::WebSubstitutionMixedPendingSpliceFailed { .. } => AuditBadgeCode::WebSubstitutionMixedPendingSpliceFailed,
            Self::WebReplayFolded { .. } => AuditBadgeCode::WebReplayFolded,
            Self::WebSubstitutionWithheld => AuditBadgeCode::WebSubstitutionWithheld,
            Self::Guardrail { .. } => AuditBadgeCode::Guardrail,
            Self::GuardrailError { .. } => AuditBadgeCode::GuardrailError,
            Self::GuardrailRepeat { .. } => AuditBadgeCode::GuardrailRepeat,
        }
    }
}

/// What one guardrail badge sums up: the distinct categories, the highest
/// confidence among them, the most serious level.
#[derive(Debug, Default, Clone)]
struct HeldFinding {
    categories: Vec<crate::guardrail::GuardrailCategory>,
    max_confidence: f32,
    level: Option<super::FindingLevel>,
}

impl HeldFinding {
    fn fold(held: &mut Option<Self>, found: Self) {
        let held = held.get_or_insert_with(Self::default);
        for category in found.categories {
            if !held.categories.contains(&category) {
                held.categories.push(category);
            }
        }
        held.max_confidence = held.max_confidence.max(found.max_confidence);
        held.level = held.level.max(found.level);
    }
}

/// Helper that aggregates badges as the pipeline runs, deduping repeat
/// emissions and rolling up per-tool / per-program detail into a single
/// variant per category.
///
/// Setters call `add_*` helpers; `finish()` drains into a `Vec<AuditBadge>`
/// for the audit record.
#[derive(Debug, Default, Clone)]
pub struct BadgeBuilder {
    modified: bool,
    modified_not_applied: bool,
    compressed: bool,
    json_healed: bool,
    refusal: bool,
    catchall: bool,
    sanitized_tool_names: u32,
    response_sanitized_tool_names: u32,
    tool_blocked_request: Vec<String>,
    tool_blocked_response: Vec<String>,
    tool_blocked_overflow_request: Vec<String>,
    tool_blocked_overflow_response: Vec<String>,
    tool_block_not_applied_request: Vec<String>,
    tool_block_not_applied_response: Vec<String>,
    block_overflow_text: u32,
    block_overflow_thinking: u32,
    script_errors_request: Vec<String>,
    script_errors_response: Vec<String>,
    protocol_translated: Option<(ApiVersion, ApiVersion)>,
    /// What the translation could not carry; emitted inside
    /// `ProtocolTranslated`, so it is only ever recorded beside it.
    not_carried: Vec<String>,
    /// Displaced primary + the capability that displaced it, when
    /// capability-aware selection moved this request off the target the alias
    /// chose. At most one per row: selection runs once, before the forward loop.
    capability_rerouted: Option<(String, String)>,
    /// The dialect a request was conformed to, with what that changed.
    upstream_adapted: Option<String>,
    upstream_adapted_changes: Vec<String>,
    upstream_not_carried: Vec<String>,
    agent_alerts: Vec<(String, AlertLevel)>,
    mcp_rpc_error: Option<i32>,
    mcp_legacy_sse: bool,
    mcp_sampling_intercepted: bool,
    mcp_tool_search: bool,
    llm_synthetic_sampling: bool,
    /// One entry per emulated server tool type, with the union of the keys
    /// every badge for it named (sorted).
    web_search_substituted_servers: Vec<(String, Vec<String>)>,
    web_search_substituted_clients: Vec<String>,
    web_search_substitution_max_iter: bool,
    web_search_substitution_tool_error: bool,
    web_search_substitution_truncated_stream: bool,
    web_search_substitution_mixed_pending: bool,
    web_search_substitution_forward_failed: bool,
    web_search_substitution_serialize_failed: bool,
    web_search_substitution_non_streaming: bool,
    web_search_substitution_history_cap: bool,
    web_search_substitution_cancelled: bool,
    /// Sum of `count` across every `WebSubstitutionMixedPendingSpliced`
    /// emission. The final emitted badge folds the running total into a
    /// single chip per audit row.
    web_search_substitution_mixed_pending_spliced_count: u32,
    /// Sum of `count` across every `WebSubstitutionMixedPendingSpliceFailed`
    /// emission. Drained entries that couldn't be folded into the wire
    /// request and were dropped.
    web_search_substitution_mixed_pending_splice_failed_count: u32,
    /// Sum of `count` across every `WebReplayFolded` emission.
    web_replay_folded_count: u32,
    web_search_substitution_withheld: bool,
    /// What the guardrail stopped, and apart from it what it only recorded: the
    /// distinct categories of each, with the highest confidence among them. The
    /// two are never one badge, whose action would be said of both.
    guardrail_blocked: Option<HeldFinding>,
    guardrail_flagged: Option<HeldFinding>,
    /// Why a detector failed on this row: the first reason, that of a text that
    /// was withheld for it before any other.
    guardrail_error: Option<String>,
    guardrail_error_withheld: bool,
    guardrail_repeat: Option<HeldFinding>,
    /// The same, of tools' descriptions: a badge of its own, as one was withheld
    /// and the other only flagged.
    guardrail_repeat_described: Option<HeldFinding>,
    /// How the response cache served this row — a hit, or an observe-mode
    /// would-be hit. At most one per row (a served hit never also observes).
    cache_serve: Option<AuditBadge>,
    /// Why the response was not stored, on a cache-enabled alias. Independent of
    /// `cache_serve` — a row can carry a serve outcome and a store refusal for
    /// unrelated reasons (e.g. a client bypass records both).
    cache_store_skipped: Option<String>,
    /// Why semantic matching could not run on a semantic alias. Independent of
    /// the other two: a request can fail to embed (so it matched exactly, or
    /// not at all) and still be stored normally.
    cache_semantic_skipped: Option<String>,
    /// Milliseconds the request waited for capacity, when it waited at all.
    queued_wait_ms: Option<u64>,
    /// Whether the request ended up on a replica other than the one it was
    /// routed to.
    spilled: bool,
    over_limit_admitted: Option<LimitBucket>,
    unpriced: bool,
    cost_estimated: bool,
    /// The agent loop guard's finding (one per request).
    tool_loop: Option<AuditBadge>,
}

impl BadgeBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// One `WebSubstitutedServer` per server type, its keys the union of
    /// every badge's for that type, sorted — the same set whatever order
    /// badges are added or builders merged in.
    fn add_substituted_server(&mut self, server_type: String, not_honoured: Vec<String>) {
        let servers = &mut self.web_search_substituted_servers;
        match servers.iter_mut().find(|(st, _)| *st == server_type) {
            Some((_, keys)) => {
                keys.extend(not_honoured);
                keys.sort();
                keys.dedup();
            }
            None => {
                let mut keys = not_honoured;
                keys.sort();
                keys.dedup();
                servers.push((server_type, keys));
            }
        }
    }

    pub fn add(&mut self, badge: AuditBadge) {
        match badge {
            AuditBadge::Modified => self.modified = true,
            AuditBadge::ModifiedNotApplied => self.modified_not_applied = true,
            AuditBadge::Compressed => self.compressed = true,
            AuditBadge::JsonHealed => self.json_healed = true,
            AuditBadge::Refusal => self.refusal = true,
            AuditBadge::Catchall => self.catchall = true,
            AuditBadge::SanitizedToolNames { count } => {
                self.sanitized_tool_names = self.sanitized_tool_names.saturating_add(count);
            }
            AuditBadge::ResponseSanitizedToolNames { count } => {
                self.response_sanitized_tool_names =
                    self.response_sanitized_tool_names.saturating_add(count);
            }
            AuditBadge::ToolBlocked { phase, names, .. } => {
                let bucket = match phase {
                    Phase::Request => &mut self.tool_blocked_request,
                    Phase::Response => &mut self.tool_blocked_response,
                };
                for n in names {
                    if !bucket.contains(&n) {
                        bucket.push(n);
                    }
                }
            }
            AuditBadge::ToolBlockNotApplied { phase, names, .. } => {
                let target = match phase {
                    Phase::Request => &mut self.tool_block_not_applied_request,
                    Phase::Response => &mut self.tool_block_not_applied_response,
                };
                for n in names {
                    if !target.contains(&n) {
                        target.push(n);
                    }
                }
            }
            AuditBadge::ToolBlockedOverflow { phase, names, .. } => {
                let bucket = match phase {
                    Phase::Request => &mut self.tool_blocked_overflow_request,
                    Phase::Response => &mut self.tool_blocked_overflow_response,
                };
                for n in names {
                    if !bucket.contains(&n) {
                        bucket.push(n);
                    }
                }
            }
            AuditBadge::BlockOverflow { kind, count } => match kind {
                BlockKind::Text => {
                    self.block_overflow_text = self.block_overflow_text.saturating_add(count);
                }
                BlockKind::Thinking => {
                    self.block_overflow_thinking =
                        self.block_overflow_thinking.saturating_add(count);
                }
            },
            AuditBadge::ScriptError {
                phase, programs, ..
            } => {
                let bucket = match phase {
                    Phase::Request => &mut self.script_errors_request,
                    Phase::Response => &mut self.script_errors_response,
                };
                for p in programs {
                    if !bucket.contains(&p) {
                        bucket.push(p);
                    }
                }
            }
            AuditBadge::ProtocolTranslated { from, to, not_carried } => {
                self.protocol_translated = Some((from, to));
                self.add_not_carried(not_carried);
            }
            AuditBadge::CapabilityRerouted { from, reason } => {
                self.capability_rerouted = Some((from, reason));
            }
            // Derived by the audit list at read time from the session; never
            // stored on a row, so there is nothing to build.
            AuditBadge::SessionAlert { .. } => {}
            // Stamped by the ingest, after every builder.
            AuditBadge::Unattested => {}
            AuditBadge::AgentAlert { axis, level } => {
                let entry = (axis, level);
                if !self.agent_alerts.contains(&entry) {
                    self.agent_alerts.push(entry);
                }
            }
            AuditBadge::McpRpcError { rpc_code } => {
                self.mcp_rpc_error = Some(rpc_code);
            }
            AuditBadge::McpLegacySse => {
                self.mcp_legacy_sse = true;
            }
            AuditBadge::McpSamplingIntercepted => {
                self.mcp_sampling_intercepted = true;
            }
            AuditBadge::McpToolSearch => {
                self.mcp_tool_search = true;
            }
            AuditBadge::LlmSyntheticSampling => {
                self.llm_synthetic_sampling = true;
            }
            // Web-search badges that target the executor's own audit row
            // are emitted directly on `web_audit` rows by the service
            // layer; the LLM/MCP `BadgeBuilder` intentionally does NOT
            // aggregate them. Substitution badges (`WebSubstituted*`)
            // belong on the orchestrating LLM audit row and ARE aggregated —
            // wiring lands in a follow-up PR; for now they're accepted but
            // not yet emitted by any caller.
            b @ (AuditBadge::WebBlocked
            | AuditBadge::ToolAsked { .. }
            | AuditBadge::WebUrlFiltered { .. }
            | AuditBadge::WebAllResultsFiltered
            | AuditBadge::WebRateLimited
            | AuditBadge::WebContentStripped { .. }
            | AuditBadge::WebSsrfRefused
            | AuditBadge::WebSchemeRefused) => {
                tracing::debug!(
                    code = b.code(),
                    "a badge its record's writer sets was handed to the BadgeBuilder; ignoring"
                );
            }
            // Set on the record by the edge outbox when it cannot ship the
            // record whole, after every builder has run — never aggregated.
            b @ AuditBadge::RecordStripped { .. } => {
                tracing::debug!(code = b.code(), "record badge handed to BadgeBuilder; ignoring (set on the record)");
            }
            // Set on the record by admin-api's ingest, after every builder has
            // run — never aggregated.
            b @ AuditBadge::ContentUnavailable => {
                tracing::debug!(code = b.code(), "record badge handed to BadgeBuilder; ignoring (set on the record)");
            }
            AuditBadge::WebSubstitutedServer { server_type, not_honoured } => {
                self.add_substituted_server(server_type, not_honoured);
            }
            AuditBadge::WebSubstitutedClient { client_label } => {
                if !self.web_search_substituted_clients.contains(&client_label) {
                    self.web_search_substituted_clients.push(client_label);
                }
            }
            AuditBadge::WebSubstitutionMaxIter => {
                self.web_search_substitution_max_iter = true;
            }
            AuditBadge::WebSubstitutionToolError => {
                self.web_search_substitution_tool_error = true;
            }
            AuditBadge::WebSubstitutionTruncatedStream => {
                self.web_search_substitution_truncated_stream = true;
            }
            AuditBadge::WebSubstitutionMixedPending => {
                self.web_search_substitution_mixed_pending = true;
            }
            AuditBadge::WebSubstitutionForwardFailed => {
                self.web_search_substitution_forward_failed = true;
            }
            AuditBadge::WebSubstitutionSerializeFailed => {
                self.web_search_substitution_serialize_failed = true;
            }
            AuditBadge::WebSubstitutionNonStreaming => {
                self.web_search_substitution_non_streaming = true;
            }
            AuditBadge::WebSubstitutionHistoryCap => {
                self.web_search_substitution_history_cap = true;
            }
            AuditBadge::WebSubstitutionCancelled => {
                self.web_search_substitution_cancelled = true;
            }
            AuditBadge::WebSubstitutionMixedPendingSpliced { count } => {
                self.web_search_substitution_mixed_pending_spliced_count = self
                    .web_search_substitution_mixed_pending_spliced_count
                    .saturating_add(count);
            }
            AuditBadge::WebSubstitutionMixedPendingSpliceFailed { count } => {
                self.web_search_substitution_mixed_pending_splice_failed_count = self
                    .web_search_substitution_mixed_pending_splice_failed_count
                    .saturating_add(count);
            }
            AuditBadge::WebReplayFolded { count } => {
                self.web_replay_folded_count = self.web_replay_folded_count.saturating_add(count);
            }
            AuditBadge::WebSubstitutionWithheld => {
                self.web_search_substitution_withheld = true;
            }
            AuditBadge::Guardrail { categories, max_confidence, action, level } => {
                self.add_guardrail(HeldFinding { categories, max_confidence, level }, action);
            }
            AuditBadge::GuardrailError { reason, withheld } => {
                self.add_guardrail_error(reason, withheld);
            }
            AuditBadge::GuardrailRepeat { categories, max_confidence, described, level } => {
                self.add_guardrail_repeat(HeldFinding { categories, max_confidence, level }, described);
            }
            b @ (AuditBadge::CacheHit { .. } | AuditBadge::CacheObserveHit { .. }) => {
                self.cache_serve = Some(b);
            }
            AuditBadge::CacheStoreSkipped { reason } => {
                self.cache_store_skipped = Some(reason);
            }
            AuditBadge::CacheSemanticSkipped { reason } => {
                self.cache_semantic_skipped = Some(reason);
            }
            AuditBadge::Queued { wait_ms } => {
                self.queued_wait_ms = Some(wait_ms);
            }
            AuditBadge::Spilled => {
                self.spilled = true;
            }
            AuditBadge::OverLimitAdmitted { bucket } => {
                self.over_limit_admitted = Some(bucket);
            }
            AuditBadge::Unpriced => {
                self.unpriced = true;
            }
            AuditBadge::CostEstimated => {
                self.cost_estimated = true;
            }
            badge @ AuditBadge::ToolLoop { .. } => {
                self.tool_loop = Some(badge);
            }
            AuditBadge::UpstreamAdapted { dialect, adapted, not_carried } => {
                self.add_upstream_adapted(dialect, adapted, not_carried);
            }
        }
    }

    pub fn add_upstream_adapted(
        &mut self,
        dialect: impl Into<String>,
        adapted: impl IntoIterator<Item = String>,
        not_carried: impl IntoIterator<Item = String>,
    ) {
        self.upstream_adapted = Some(dialect.into());
        for a in adapted {
            if !self.upstream_adapted_changes.contains(&a) {
                self.upstream_adapted_changes.push(a);
            }
        }
        for n in not_carried {
            if !self.upstream_not_carried.contains(&n) {
                self.upstream_not_carried.push(n);
            }
        }
    }

    pub fn add_modified(&mut self) {
        self.modified = true;
    }

    /// Whether the pipeline mutated the body this row (the `Modified` chip).
    pub fn is_modified(&self) -> bool {
        self.modified
    }

    /// Downgrade a `Modified` chip to `ModifiedNotApplied`: the pipeline WOULD
    /// have mutated the body, but the enforcement point could only act on the
    /// verdict (an out-of-band `/v1/analyze` caller with `enforcement:
    /// verdict_only`), so the mutation never reached the wire. Keeps the audit
    /// truthful — the row must not claim a change it did not make. No-op when
    /// nothing was modified.
    pub fn demote_modified_to_not_applied(&mut self) {
        if self.modified {
            self.modified = false;
            self.modified_not_applied = true;
        }
        // The loop guard's rewrite did not reach the wire either: recorded as
        // what it would have done.
        if let Some(AuditBadge::ToolLoop { action, would, .. }) = &mut self.tool_loop
            && *action != ToolLoopAction::Detected
        {
            *would = Some(*action);
            *action = ToolLoopAction::Detected;
        }
    }

    /// Downgrade the request phase's `ToolBlocked` names to
    /// `ToolBlockNotApplied`: an enforcement point forwarding the original
    /// still offers the model what policy removed. Keeps
    /// the audit truthful as [`Self::demote_modified_to_not_applied`] does.
    pub fn demote_request_tool_blocks_to_not_applied(&mut self) {
        for name in std::mem::take(&mut self.tool_blocked_request) {
            self.add_tool_block_not_applied(Phase::Request, name);
        }
    }

    /// A call tool policy would have blocked, and that was not stopped.
    pub fn add_tool_block_not_applied(&mut self, phase: Phase, name: impl Into<String>) {
        let target = match phase {
            Phase::Request => &mut self.tool_block_not_applied_request,
            Phase::Response => &mut self.tool_block_not_applied_response,
        };
        let name = name.into();
        if !target.contains(&name) {
            target.push(name);
        }
    }

    pub fn add_compressed(&mut self) {
        self.compressed = true;
    }

    pub fn add_json_healed(&mut self) {
        self.json_healed = true;
    }

    /// The answer is the model's refusal.
    pub fn add_refusal(&mut self) {
        self.refusal = true;
    }

    pub fn add_sanitized_tool_names(&mut self, count: u32) {
        if count > 0 {
            self.sanitized_tool_names = self.sanitized_tool_names.saturating_add(count);
        }
    }

    pub fn add_response_sanitized_tool_names(&mut self, count: u32) {
        if count > 0 {
            self.response_sanitized_tool_names =
                self.response_sanitized_tool_names.saturating_add(count);
        }
    }

    pub fn add_tool_blocked(&mut self, phase: Phase, name: impl Into<String>) {
        let bucket = match phase {
            Phase::Request => &mut self.tool_blocked_request,
            Phase::Response => &mut self.tool_blocked_response,
        };
        let name = name.into();
        if !bucket.contains(&name) {
            bucket.push(name);
        }
    }

    pub fn add_tool_blocked_overflow(&mut self, phase: Phase, name: impl Into<String>) {
        let bucket = match phase {
            Phase::Request => &mut self.tool_blocked_overflow_request,
            Phase::Response => &mut self.tool_blocked_overflow_response,
        };
        let name = name.into();
        if !bucket.contains(&name) {
            bucket.push(name);
        }
    }

    pub fn add_block_overflow(&mut self, kind: BlockKind) {
        match kind {
            BlockKind::Text => self.block_overflow_text = self.block_overflow_text.saturating_add(1),
            BlockKind::Thinking => {
                self.block_overflow_thinking = self.block_overflow_thinking.saturating_add(1);
            }
        }
    }

    pub fn add_script_error(&mut self, phase: Phase, program: impl Into<String>) {
        let bucket = match phase {
            Phase::Request => &mut self.script_errors_request,
            Phase::Response => &mut self.script_errors_response,
        };
        let program = program.into();
        if !bucket.contains(&program) {
            bucket.push(program);
        }
    }

    pub fn add_protocol_translated(&mut self, from: ApiVersion, to: ApiVersion) {
        self.protocol_translated = Some((from, to));
    }

    /// Record what a translation could not carry. Pair with
    /// [`Self::add_protocol_translated`]: the list is emitted inside that badge.
    pub fn add_not_carried(&mut self, items: impl IntoIterator<Item = String>) {
        for item in items {
            if !self.not_carried.contains(&item) {
                self.not_carried.push(item);
            }
        }
    }

    pub fn add_capability_rerouted(
        &mut self,
        from: impl Into<String>,
        reason: impl Into<String>,
    ) {
        self.capability_rerouted = Some((from.into(), reason.into()));
    }

    pub fn add_agent_alert(&mut self, axis: impl Into<String>, level: AlertLevel) {
        let entry = (axis.into(), level);
        if !self.agent_alerts.contains(&entry) {
            self.agent_alerts.push(entry);
        }
    }

    pub fn add_mcp_rpc_error(&mut self, rpc_code: i32) {
        self.mcp_rpc_error = Some(rpc_code);
    }

    pub fn add_mcp_legacy_sse(&mut self) {
        self.mcp_legacy_sse = true;
    }

    pub fn add_llm_synthetic_sampling(&mut self) {
        self.llm_synthetic_sampling = true;
    }

    /// Record a flagged guardrail verdict among those of the same action.
    fn add_guardrail(&mut self, found: HeldFinding, action: GuardrailAction) {
        let held = match action {
            GuardrailAction::Block => &mut self.guardrail_blocked,
            GuardrailAction::Flag => &mut self.guardrail_flagged,
        };
        HeldFinding::fold(held, found);
    }

    /// Record findings another row already holds, those of tools' descriptions
    /// (`described`) apart.
    fn add_guardrail_repeat(&mut self, found: HeldFinding, described: bool) {
        let repeat = if described { &mut self.guardrail_repeat_described } else { &mut self.guardrail_repeat };
        HeldFinding::fold(repeat, found);
    }

    /// Record a guardrail detector error: the first reason is kept, that of a text
    /// `withheld` for it before that of one let through.
    pub fn add_guardrail_error(&mut self, reason: impl Into<String>, withheld: bool) {
        if self.guardrail_error.is_none() || (withheld && !self.guardrail_error_withheld) {
            self.guardrail_error = Some(reason.into());
        }
        self.guardrail_error_withheld |= withheld;
    }

    /// Merge another builder's accumulated state into this one.
    pub fn extend(&mut self, other: BadgeBuilder) {
        if other.modified {
            self.modified = true;
        }
        if other.modified_not_applied {
            self.modified_not_applied = true;
        }
        if other.compressed {
            self.compressed = true;
        }
        if other.json_healed {
            self.json_healed = true;
        }
        if other.refusal {
            self.refusal = true;
        }
        if other.catchall {
            self.catchall = true;
        }
        self.sanitized_tool_names = self
            .sanitized_tool_names
            .saturating_add(other.sanitized_tool_names);
        self.response_sanitized_tool_names = self
            .response_sanitized_tool_names
            .saturating_add(other.response_sanitized_tool_names);
        for n in other.tool_blocked_request {
            if !self.tool_blocked_request.contains(&n) {
                self.tool_blocked_request.push(n);
            }
        }
        for n in other.tool_blocked_response {
            if !self.tool_blocked_response.contains(&n) {
                self.tool_blocked_response.push(n);
            }
        }
        for n in other.tool_block_not_applied_request {
            self.add_tool_block_not_applied(Phase::Request, n);
        }
        for n in other.tool_block_not_applied_response {
            self.add_tool_block_not_applied(Phase::Response, n);
        }
        for n in other.tool_blocked_overflow_request {
            if !self.tool_blocked_overflow_request.contains(&n) {
                self.tool_blocked_overflow_request.push(n);
            }
        }
        for n in other.tool_blocked_overflow_response {
            if !self.tool_blocked_overflow_response.contains(&n) {
                self.tool_blocked_overflow_response.push(n);
            }
        }
        self.block_overflow_text = self
            .block_overflow_text
            .saturating_add(other.block_overflow_text);
        self.block_overflow_thinking = self
            .block_overflow_thinking
            .saturating_add(other.block_overflow_thinking);
        for p in other.script_errors_request {
            if !self.script_errors_request.contains(&p) {
                self.script_errors_request.push(p);
            }
        }
        for p in other.script_errors_response {
            if !self.script_errors_response.contains(&p) {
                self.script_errors_response.push(p);
            }
        }
        if let Some(pair) = other.protocol_translated {
            self.protocol_translated = Some(pair);
        }
        self.add_not_carried(other.not_carried);
        if let Some(dialect) = other.upstream_adapted {
            self.add_upstream_adapted(dialect, other.upstream_adapted_changes, other.upstream_not_carried);
        }
        if let Some(pair) = other.capability_rerouted {
            self.capability_rerouted = Some(pair);
        }
        for entry in other.agent_alerts {
            if !self.agent_alerts.contains(&entry) {
                self.agent_alerts.push(entry);
            }
        }
        if let Some(code) = other.mcp_rpc_error {
            self.mcp_rpc_error = Some(code);
        }
        if let Some(b) = other.cache_serve {
            self.cache_serve = Some(b);
        }
        if let Some(reason) = other.cache_store_skipped {
            self.cache_store_skipped = Some(reason);
        }
        if let Some(reason) = other.cache_semantic_skipped {
            self.cache_semantic_skipped = Some(reason);
        }
        if other.mcp_legacy_sse {
            self.mcp_legacy_sse = true;
        }
        if other.mcp_sampling_intercepted {
            self.mcp_sampling_intercepted = true;
        }
        if other.mcp_tool_search {
            self.mcp_tool_search = true;
        }
        if other.llm_synthetic_sampling {
            self.llm_synthetic_sampling = true;
        }
        for (server_type, not_honoured) in other.web_search_substituted_servers {
            self.add_substituted_server(server_type, not_honoured);
        }
        for n in other.web_search_substituted_clients {
            if !self.web_search_substituted_clients.contains(&n) {
                self.web_search_substituted_clients.push(n);
            }
        }
        if other.web_search_substitution_max_iter {
            self.web_search_substitution_max_iter = true;
        }
        if other.web_search_substitution_tool_error {
            self.web_search_substitution_tool_error = true;
        }
        if other.web_search_substitution_truncated_stream {
            self.web_search_substitution_truncated_stream = true;
        }
        if other.web_search_substitution_mixed_pending {
            self.web_search_substitution_mixed_pending = true;
        }
        if other.web_search_substitution_forward_failed {
            self.web_search_substitution_forward_failed = true;
        }
        if other.web_search_substitution_serialize_failed {
            self.web_search_substitution_serialize_failed = true;
        }
        if other.web_search_substitution_non_streaming {
            self.web_search_substitution_non_streaming = true;
        }
        if other.web_search_substitution_history_cap {
            self.web_search_substitution_history_cap = true;
        }
        if other.web_search_substitution_cancelled {
            self.web_search_substitution_cancelled = true;
        }
        self.web_search_substitution_mixed_pending_spliced_count = self
            .web_search_substitution_mixed_pending_spliced_count
            .saturating_add(other.web_search_substitution_mixed_pending_spliced_count);
        self.web_search_substitution_mixed_pending_splice_failed_count = self
            .web_search_substitution_mixed_pending_splice_failed_count
            .saturating_add(other.web_search_substitution_mixed_pending_splice_failed_count);
        self.web_replay_folded_count = self.web_replay_folded_count.saturating_add(other.web_replay_folded_count);
        if other.web_search_substitution_withheld {
            self.web_search_substitution_withheld = true;
        }
        for (held, action) in [(other.guardrail_blocked, GuardrailAction::Block), (other.guardrail_flagged, GuardrailAction::Flag)] {
            if let Some(found) = held {
                self.add_guardrail(found, action);
            }
        }
        if let Some(found) = other.guardrail_repeat {
            self.add_guardrail_repeat(found, false);
        }
        if let Some(found) = other.guardrail_repeat_described {
            self.add_guardrail_repeat(found, true);
        }
        if let Some(reason) = other.guardrail_error {
            self.add_guardrail_error(reason, other.guardrail_error_withheld);
        }
        if other.unpriced {
            self.unpriced = true;
        }
        if other.cost_estimated {
            self.cost_estimated = true;
        }
        if let Some(wait_ms) = other.queued_wait_ms {
            self.queued_wait_ms = Some(wait_ms);
        }
        if other.spilled {
            self.spilled = true;
        }
        if let Some(bucket) = other.over_limit_admitted {
            self.over_limit_admitted = Some(bucket);
        }
        if let Some(tool_loop) = other.tool_loop {
            self.tool_loop = Some(tool_loop);
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.modified
            && !self.modified_not_applied
            && !self.compressed
            && !self.json_healed
            && !self.refusal
            && !self.catchall
            && self.sanitized_tool_names == 0
            && self.response_sanitized_tool_names == 0
            && self.tool_blocked_request.is_empty()
            && self.tool_blocked_response.is_empty()
            && self.tool_blocked_overflow_request.is_empty()
            && self.tool_blocked_overflow_response.is_empty()
            && self.tool_block_not_applied_request.is_empty()
            && self.tool_block_not_applied_response.is_empty()
            && self.block_overflow_text == 0
            && self.block_overflow_thinking == 0
            && self.script_errors_request.is_empty()
            && self.script_errors_response.is_empty()
            && self.protocol_translated.is_none()
            && self.not_carried.is_empty()
            && self.upstream_adapted.is_none()
            && self.capability_rerouted.is_none()
            && self.agent_alerts.is_empty()
            && self.mcp_rpc_error.is_none()
            && !self.mcp_legacy_sse
            && !self.mcp_sampling_intercepted
            && !self.mcp_tool_search
            && !self.llm_synthetic_sampling
            && self.web_search_substituted_servers.is_empty()
            && self.web_search_substituted_clients.is_empty()
            && !self.web_search_substitution_max_iter
            && !self.web_search_substitution_tool_error
            && !self.web_search_substitution_truncated_stream
            && !self.web_search_substitution_mixed_pending
            && !self.web_search_substitution_forward_failed
            && !self.web_search_substitution_serialize_failed
            && !self.web_search_substitution_non_streaming
            && !self.web_search_substitution_history_cap
            && !self.web_search_substitution_cancelled
            && self.web_search_substitution_mixed_pending_spliced_count == 0
            && self.web_search_substitution_mixed_pending_splice_failed_count == 0
            && self.web_replay_folded_count == 0
            && !self.web_search_substitution_withheld
            && self.guardrail_blocked.is_none()
            && self.guardrail_flagged.is_none()
            && self.guardrail_repeat.is_none()
            && self.guardrail_repeat_described.is_none()
            && self.guardrail_error.is_none()
            && self.cache_serve.is_none()
            && self.cache_store_skipped.is_none()
            && self.cache_semantic_skipped.is_none()
            && self.queued_wait_ms.is_none()
            && !self.spilled
            && self.over_limit_admitted.is_none()
            && !self.unpriced
            && !self.cost_estimated
            && self.tool_loop.is_none()
    }

    /// Drain into the final ordered badge vector for the audit record.
    pub fn finish(self) -> Vec<AuditBadge> {
        let mut out = Vec::new();
        if self.modified {
            out.push(AuditBadge::Modified);
        }
        if self.modified_not_applied {
            out.push(AuditBadge::ModifiedNotApplied);
        }
        if self.compressed {
            out.push(AuditBadge::Compressed);
        }
        if self.json_healed {
            out.push(AuditBadge::JsonHealed);
        }
        if self.refusal {
            out.push(AuditBadge::Refusal);
        }
        if !self.tool_blocked_request.is_empty() {
            out.push(AuditBadge::ToolBlocked {
                phase: Phase::Request,
                count: self.tool_blocked_request.len() as u32,
                names: self.tool_blocked_request,
            });
        }
        if !self.tool_blocked_response.is_empty() {
            out.push(AuditBadge::ToolBlocked {
                phase: Phase::Response,
                count: self.tool_blocked_response.len() as u32,
                names: self.tool_blocked_response,
            });
        }
        if !self.tool_block_not_applied_request.is_empty() {
            out.push(AuditBadge::ToolBlockNotApplied {
                phase: Phase::Request,
                count: self.tool_block_not_applied_request.len() as u32,
                names: self.tool_block_not_applied_request,
            });
        }
        if !self.tool_block_not_applied_response.is_empty() {
            out.push(AuditBadge::ToolBlockNotApplied {
                phase: Phase::Response,
                count: self.tool_block_not_applied_response.len() as u32,
                names: self.tool_block_not_applied_response,
            });
        }
        if !self.tool_blocked_overflow_request.is_empty() {
            out.push(AuditBadge::ToolBlockedOverflow {
                phase: Phase::Request,
                count: self.tool_blocked_overflow_request.len() as u32,
                names: self.tool_blocked_overflow_request,
            });
        }
        if !self.tool_blocked_overflow_response.is_empty() {
            out.push(AuditBadge::ToolBlockedOverflow {
                phase: Phase::Response,
                count: self.tool_blocked_overflow_response.len() as u32,
                names: self.tool_blocked_overflow_response,
            });
        }
        if self.block_overflow_text > 0 {
            out.push(AuditBadge::BlockOverflow {
                kind: BlockKind::Text,
                count: self.block_overflow_text,
            });
        }
        if self.block_overflow_thinking > 0 {
            out.push(AuditBadge::BlockOverflow {
                kind: BlockKind::Thinking,
                count: self.block_overflow_thinking,
            });
        }
        if !self.script_errors_request.is_empty() {
            out.push(AuditBadge::ScriptError {
                phase: Phase::Request,
                count: self.script_errors_request.len() as u32,
                programs: self.script_errors_request,
            });
        }
        if !self.script_errors_response.is_empty() {
            out.push(AuditBadge::ScriptError {
                phase: Phase::Response,
                count: self.script_errors_response.len() as u32,
                programs: self.script_errors_response,
            });
        }
        if let Some((from, to)) = self.protocol_translated {
            out.push(AuditBadge::ProtocolTranslated { from, to, not_carried: self.not_carried });
        }
        if let Some((from, reason)) = self.capability_rerouted {
            out.push(AuditBadge::CapabilityRerouted { from, reason });
        }
        if self.catchall {
            out.push(AuditBadge::Catchall);
        }
        if self.sanitized_tool_names > 0 {
            out.push(AuditBadge::SanitizedToolNames {
                count: self.sanitized_tool_names,
            });
        }
        if self.response_sanitized_tool_names > 0 {
            out.push(AuditBadge::ResponseSanitizedToolNames {
                count: self.response_sanitized_tool_names,
            });
        }
        for (axis, level) in self.agent_alerts {
            out.push(AuditBadge::AgentAlert { axis, level });
        }
        if let Some(rpc_code) = self.mcp_rpc_error {
            out.push(AuditBadge::McpRpcError { rpc_code });
        }
        if self.mcp_legacy_sse {
            out.push(AuditBadge::McpLegacySse);
        }
        if self.mcp_sampling_intercepted {
            out.push(AuditBadge::McpSamplingIntercepted);
        }
        if self.mcp_tool_search {
            out.push(AuditBadge::McpToolSearch);
        }
        if self.llm_synthetic_sampling {
            out.push(AuditBadge::LlmSyntheticSampling);
        }
        for (server_type, not_honoured) in self.web_search_substituted_servers {
            out.push(AuditBadge::WebSubstitutedServer { server_type, not_honoured });
        }
        for client_label in self.web_search_substituted_clients {
            out.push(AuditBadge::WebSubstitutedClient { client_label });
        }
        if self.web_search_substitution_max_iter {
            out.push(AuditBadge::WebSubstitutionMaxIter);
        }
        if self.web_search_substitution_tool_error {
            out.push(AuditBadge::WebSubstitutionToolError);
        }
        if self.web_search_substitution_truncated_stream {
            out.push(AuditBadge::WebSubstitutionTruncatedStream);
        }
        if self.web_search_substitution_mixed_pending {
            out.push(AuditBadge::WebSubstitutionMixedPending);
        }
        if self.web_search_substitution_forward_failed {
            out.push(AuditBadge::WebSubstitutionForwardFailed);
        }
        if self.web_search_substitution_serialize_failed {
            out.push(AuditBadge::WebSubstitutionSerializeFailed);
        }
        if self.web_search_substitution_non_streaming {
            out.push(AuditBadge::WebSubstitutionNonStreaming);
        }
        if self.web_search_substitution_history_cap {
            out.push(AuditBadge::WebSubstitutionHistoryCap);
        }
        if self.web_search_substitution_cancelled {
            out.push(AuditBadge::WebSubstitutionCancelled);
        }
        if self.web_search_substitution_mixed_pending_spliced_count > 0 {
            out.push(AuditBadge::WebSubstitutionMixedPendingSpliced {
                count: self.web_search_substitution_mixed_pending_spliced_count,
            });
        }
        if self.web_search_substitution_mixed_pending_splice_failed_count > 0 {
            out.push(AuditBadge::WebSubstitutionMixedPendingSpliceFailed {
                count: self.web_search_substitution_mixed_pending_splice_failed_count,
            });
        }
        if self.web_replay_folded_count > 0 {
            out.push(AuditBadge::WebReplayFolded { count: self.web_replay_folded_count });
        }
        if self.web_search_substitution_withheld {
            out.push(AuditBadge::WebSubstitutionWithheld);
        }
        for (held, action) in [(self.guardrail_blocked, GuardrailAction::Block), (self.guardrail_flagged, GuardrailAction::Flag)] {
            if let Some(HeldFinding { categories, max_confidence, level }) = held {
                out.push(AuditBadge::Guardrail { categories, max_confidence, action, level });
            }
        }
        if let Some(reason) = self.guardrail_error {
            out.push(AuditBadge::GuardrailError { reason, withheld: self.guardrail_error_withheld });
        }
        if let Some(HeldFinding { categories, max_confidence, level }) = self.guardrail_repeat {
            out.push(AuditBadge::GuardrailRepeat { categories, max_confidence, described: false, level });
        }
        if let Some(HeldFinding { categories, max_confidence, level }) = self.guardrail_repeat_described {
            out.push(AuditBadge::GuardrailRepeat { categories, max_confidence, described: true, level });
        }
        if let Some(b) = self.cache_serve {
            out.push(b);
        }
        if let Some(reason) = self.cache_store_skipped {
            out.push(AuditBadge::CacheStoreSkipped { reason });
        }
        if let Some(reason) = self.cache_semantic_skipped {
            out.push(AuditBadge::CacheSemanticSkipped { reason });
        }
        if let Some(wait_ms) = self.queued_wait_ms {
            out.push(AuditBadge::Queued { wait_ms });
        }
        if self.spilled {
            out.push(AuditBadge::Spilled);
        }
        if let Some(bucket) = self.over_limit_admitted {
            out.push(AuditBadge::OverLimitAdmitted { bucket });
        }
        if self.unpriced {
            out.push(AuditBadge::Unpriced);
        }
        if self.cost_estimated {
            out.push(AuditBadge::CostEstimated);
        }
        if let Some(tool_loop) = self.tool_loop {
            out.push(tool_loop);
        }
        if let Some(dialect) = self.upstream_adapted {
            out.push(AuditBadge::UpstreamAdapted {
                dialect,
                adapted: self.upstream_adapted_changes,
                not_carried: self.upstream_not_carried,
            });
        }
        out
    }
}

#[cfg(test)]
#[path = "badge_tests.rs"]
mod tests;
