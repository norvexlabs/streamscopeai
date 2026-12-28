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

/// Which side of the request/response cycle emitted this badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Request,
    Response,
}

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

    /// Tool names emitted by the *upstream model* in a response (streaming
    /// or non-streaming) were sanitized before being delivered to the
    /// client. Parallel to [`Self::SanitizedToolNames`] but on the response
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
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn empty_builder_finishes_empty() {
        assert!(BadgeBuilder::new().finish().is_empty());
    }

    /// What one finished builder says of the emulated server tools: each
    /// type once, with its keys.
    fn substituted_servers(badges: Vec<AuditBadge>) -> std::collections::BTreeMap<String, Vec<String>> {
        badges
            .into_iter()
            .filter_map(|b| match b {
                AuditBadge::WebSubstitutedServer { server_type, not_honoured } => Some((server_type, not_honoured)),
                _ => None,
            })
            .collect()
    }

    proptest::proptest! {
        /// However the `WebSubstitutedServer` badges of a request reach the
        /// row — added in any order, split between builders merged in any
        /// order — it carries ONE badge per server type, whose keys are the
        /// sorted union of every badge's for that type: no path drops a key
        /// or repeats one.
        #[test]
        fn substituted_server_keys_are_the_union_in_any_order(
            badges in proptest::collection::vec(
                (0usize..2, proptest::collection::vec(0usize..4, 0..4)),
                1..8,
            ),
            split in 0usize..8,
            merge_first in proptest::bool::ANY,
        ) {
            const TYPES: [&str; 2] = ["web_search_20250305", "web_fetch_20260209"];
            const KEYS: [&str; 4] = ["max_uses", "allowed_domains", "user_location", "other"];
            let badges: Vec<AuditBadge> = badges
                .into_iter()
                .map(|(t, keys)| AuditBadge::WebSubstitutedServer {
                    server_type: TYPES[t].to_string(),
                    not_honoured: keys.into_iter().map(|k| KEYS[k].to_string()).collect(),
                })
                .collect();
            let mut expected: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
                Default::default();
            for b in &badges {
                if let AuditBadge::WebSubstitutedServer { server_type, not_honoured } = b {
                    expected.entry(server_type.clone()).or_default().extend(not_honoured.iter().cloned());
                }
            }
            let expected: std::collections::BTreeMap<String, Vec<String>> =
                expected.into_iter().map(|(t, k)| (t, k.into_iter().collect())).collect();

            let mut forward = BadgeBuilder::new();
            for b in badges.iter().cloned() {
                forward.add(b);
            }
            let mut backward = BadgeBuilder::new();
            for b in badges.iter().rev().cloned() {
                backward.add(b);
            }
            let split = split.min(badges.len());
            let (head, tail) = badges.split_at(split);
            let mut first = BadgeBuilder::new();
            head.iter().cloned().for_each(|b| first.add(b));
            let mut second = BadgeBuilder::new();
            tail.iter().cloned().for_each(|b| second.add(b));
            let merged = if merge_first {
                first.extend(second);
                first
            } else {
                second.extend(first);
                second
            };
            for (path, builder) in [("forward", forward), ("backward", backward), ("merged", merged)] {
                let finished = builder.finish();
                let count = finished.iter().filter(|b| matches!(b, AuditBadge::WebSubstitutedServer { .. })).count();
                proptest::prop_assert_eq!(count, expected.len(), "{}", path);
                proptest::prop_assert_eq!(&substituted_servers(finished), &expected, "{}", path);
            }
        }
    }

    /// A row written before the badge named its keys decodes to none, and a
    /// badge with none is written without the field — the code
    /// `web_substituted_server` is unchanged.
    #[test]
    fn a_substituted_server_badge_without_keys_reads_and_writes_as_before() {
        let old: AuditBadge =
            serde_json::from_str(r#"{"code":"web_substituted_server","server_type":"web_search_20250305"}"#).unwrap();
        assert_eq!(
            old,
            AuditBadge::WebSubstitutedServer { server_type: "web_search_20250305".into(), not_honoured: vec![] }
        );
        assert_eq!(
            serde_json::to_value(&old).unwrap(),
            serde_json::json!({"code": "web_substituted_server", "server_type": "web_search_20250305"})
        );
        let with_keys = AuditBadge::WebSubstitutedServer {
            server_type: "web_search_20250305".into(),
            not_honoured: vec!["max_uses".into()],
        };
        assert_eq!(
            serde_json::to_value(&with_keys).unwrap(),
            serde_json::json!({"code": "web_substituted_server", "server_type": "web_search_20250305", "not_honoured": ["max_uses"]})
        );
    }

    #[test]
    fn modified_only_emits_once_when_added_twice() {
        let mut b = BadgeBuilder::new();
        b.add_modified();
        b.add_modified();
        let out = b.finish();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].code(), "modified");
    }

    #[test]
    fn tool_blocked_aggregates_across_calls() {
        let mut b = BadgeBuilder::new();
        b.add_tool_blocked(Phase::Response, "Read");
        b.add_tool_blocked(Phase::Response, "Write");
        b.add_tool_blocked(Phase::Response, "Read");
        let out = b.finish();
        assert_eq!(out.len(), 1);
        match &out[0] {
            AuditBadge::ToolBlocked { phase, count, names } => {
                assert_eq!(*phase, Phase::Response);
                assert_eq!(*count, 2);
                assert_eq!(names, &vec!["Read".to_string(), "Write".to_string()]);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn request_and_response_phases_emit_separate_badges() {
        let mut b = BadgeBuilder::new();
        b.add_tool_blocked(Phase::Request, "DeleteFile");
        b.add_tool_blocked(Phase::Response, "Bash");
        let out = b.finish();
        assert_eq!(out.len(), 2);
        let phases: Vec<_> = out
            .iter()
            .filter_map(|b| match b {
                AuditBadge::ToolBlocked { phase, .. } => Some(*phase),
                _ => None,
            })
            .collect();
        assert!(phases.contains(&Phase::Request));
        assert!(phases.contains(&Phase::Response));
    }

    #[test]
    fn extend_merges_state() {
        let mut a = BadgeBuilder::new();
        a.add_modified();
        a.add_tool_blocked(Phase::Response, "Read");
        let mut b = BadgeBuilder::new();
        b.add_compressed();
        b.add_tool_blocked(Phase::Response, "Write");
        a.extend(b);
        let out = a.finish();
        let codes: Vec<_> = out.iter().map(|b| b.code()).collect();
        assert!(codes.contains(&"modified"));
        assert!(codes.contains(&"compressed"));
        assert!(codes.contains(&"tool_blocked"));
        match out.iter().find(|b| matches!(b, AuditBadge::ToolBlocked { .. })).unwrap() {
            AuditBadge::ToolBlocked { count, .. } => assert_eq!(*count, 2),
            _ => unreachable!(),
        }
    }

    #[test]
    fn serialization_round_trip() {
        let badges = vec![
            AuditBadge::Modified,
            AuditBadge::ToolBlocked {
                phase: Phase::Response,
                count: 2,
                names: vec!["Read".into(), "Write".into()],
            },
            AuditBadge::ProtocolTranslated {
                from: ApiVersion::AnthropicMessages,
                to: ApiVersion::ChatCompletions,
                not_carried: vec!["hosted tool web_search".into()],
            },
        ];
        let s = serde_json::to_string(&badges).unwrap();
        assert!(s.contains(r#""code":"modified""#));
        assert!(s.contains(r#""code":"tool_blocked""#));
        assert!(s.contains(r#""phase":"response""#));
        assert!(s.contains(r#""from":"anthropic_messages""#));
        let round: Vec<AuditBadge> = serde_json::from_str(&s).unwrap();
        assert_eq!(round, badges);
    }

    #[test]
    fn json_healed_emits_once() {
        let mut b = BadgeBuilder::new();
        b.add_json_healed();
        b.add_json_healed();
        let out = b.finish();
        assert_eq!(out.len(), 1);
        assert_matches!(out[0], AuditBadge::JsonHealed);
    }

    #[test]
    fn sanitized_tool_names_zero_drops() {
        let mut b = BadgeBuilder::new();
        b.add_sanitized_tool_names(0);
        assert!(b.finish().is_empty());
    }

    #[test]
    fn agent_alert_emits_one_badge_per_axis_level() {
        let mut b = BadgeBuilder::new();
        b.add_agent_alert("tool_policy", AlertLevel::Major);
        b.add_agent_alert("security", AlertLevel::Minor);
        b.add_agent_alert("tool_policy", AlertLevel::Major); // duplicate, dropped
        let out = b.finish();
        let alerts: Vec<_> = out
            .iter()
            .filter_map(|b| match b {
                AuditBadge::AgentAlert { axis, level } => Some((axis.clone(), *level)),
                _ => None,
            })
            .collect();
        assert_eq!(alerts.len(), 2);
        assert!(alerts.contains(&("tool_policy".to_string(), AlertLevel::Major)));
        assert!(alerts.contains(&("security".to_string(), AlertLevel::Minor)));
    }

    #[test]
    fn mcp_rpc_error_emits_once() {
        let mut b = BadgeBuilder::new();
        b.add_mcp_rpc_error(-32429);
        b.add_mcp_rpc_error(-32506); // last code wins
        let out = b.finish();
        assert_eq!(out.len(), 1);
        match &out[0] {
            AuditBadge::McpRpcError { rpc_code } => assert_eq!(*rpc_code, -32506),
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn mcp_legacy_sse_emits_once() {
        let mut b = BadgeBuilder::new();
        b.add_mcp_legacy_sse();
        b.add_mcp_legacy_sse();
        let out = b.finish();
        assert_eq!(out.len(), 1);
        assert_matches!(out[0], AuditBadge::McpLegacySse);
    }

    #[test]
    fn mcp_badges_round_trip_serialization() {
        let badges = vec![
            AuditBadge::McpRpcError { rpc_code: -32506 },
            AuditBadge::McpLegacySse,
        ];
        let s = serde_json::to_string(&badges).unwrap();
        assert!(s.contains(r#""code":"mcp_rpc_error""#));
        assert!(s.contains(r#""rpc_code":-32506"#));
        assert!(s.contains(r#""code":"mcp_legacy_sse""#));
        let round: Vec<AuditBadge> = serde_json::from_str(&s).unwrap();
        assert_eq!(round, badges);
    }

    /// Exhaustive `match` on `AuditBadge` produces one example of every
    /// variant — adding a new variant fails to compile here, forcing the
    /// author to also touch this test.
    fn one_of_every_audit_badge_variant() -> Vec<AuditBadge> {
        // The match arms are deliberately exhaustive (no `_ => ...` wildcard)
        // so the compiler errors if a new `AuditBadge` variant is added
        // without extending this list.
        let _exhaustive: fn(AuditBadge) = |b| match b {
            AuditBadge::Modified => {}
            AuditBadge::ModifiedNotApplied => {}
            AuditBadge::Compressed => {}
            AuditBadge::JsonHealed => {}
            AuditBadge::Refusal => {}
            AuditBadge::ToolBlocked { .. } => {}
            AuditBadge::ToolBlockedOverflow { .. } => {}
            AuditBadge::ToolBlockNotApplied { .. } => {}
            AuditBadge::BlockOverflow { .. } => {}
            AuditBadge::ScriptError { .. } => {}
            AuditBadge::ProtocolTranslated { .. } => {}
            AuditBadge::CapabilityRerouted { .. } => {}
            AuditBadge::Catchall => {}
            AuditBadge::SanitizedToolNames { .. } => {}
            AuditBadge::ResponseSanitizedToolNames { .. } => {}
            AuditBadge::AgentAlert { .. } => {}
            AuditBadge::SessionAlert { .. } => {}
            AuditBadge::McpRpcError { .. } => {}
            AuditBadge::McpLegacySse => {}
            AuditBadge::McpSamplingIntercepted => {}
            AuditBadge::McpToolSearch => {}
            AuditBadge::ToolAsked { .. } => {}
            AuditBadge::Queued { .. } => {}
            AuditBadge::Spilled => {}
            AuditBadge::OverLimitAdmitted { .. } => {}
            AuditBadge::Unpriced => {}
            AuditBadge::CostEstimated => {}
            AuditBadge::Unattested => {}
            AuditBadge::ToolLoop { .. } => {}
            AuditBadge::UpstreamAdapted { .. } => {}
            AuditBadge::LlmSyntheticSampling => {}
            AuditBadge::WebBlocked => {}
            AuditBadge::WebUrlFiltered { .. } => {}
            AuditBadge::WebAllResultsFiltered => {}
            AuditBadge::WebRateLimited => {}
            AuditBadge::WebContentStripped { .. } => {}
            AuditBadge::RecordStripped { .. } => {}
            AuditBadge::ContentUnavailable => {}
            AuditBadge::WebSsrfRefused => {}
            AuditBadge::WebSchemeRefused => {}
            AuditBadge::WebSubstitutedServer { .. } => {}
            AuditBadge::WebSubstitutedClient { .. } => {}
            AuditBadge::WebSubstitutionMaxIter => {}
            AuditBadge::WebSubstitutionToolError => {}
            AuditBadge::WebSubstitutionTruncatedStream => {}
            AuditBadge::WebSubstitutionMixedPending => {}
            AuditBadge::WebSubstitutionForwardFailed => {}
            AuditBadge::WebSubstitutionSerializeFailed => {}
            AuditBadge::WebSubstitutionNonStreaming => {}
            AuditBadge::WebSubstitutionHistoryCap => {}
            AuditBadge::WebSubstitutionCancelled => {}
            AuditBadge::WebSubstitutionMixedPendingSpliced { .. } => {}
            AuditBadge::WebSubstitutionMixedPendingSpliceFailed { .. } => {}
            AuditBadge::WebReplayFolded { .. } => {}
            AuditBadge::WebSubstitutionWithheld => {}
            AuditBadge::Guardrail { .. } => {}
            AuditBadge::GuardrailRepeat { .. } => {}
            AuditBadge::GuardrailError { .. } => {}
            AuditBadge::CacheHit { .. } => {}
            AuditBadge::CacheObserveHit { .. } => {}
            AuditBadge::CacheStoreSkipped { .. } => {}
            AuditBadge::CacheSemanticSkipped { .. } => {}
        };
        vec![
            AuditBadge::Modified,
            AuditBadge::ModifiedNotApplied,
            AuditBadge::Compressed,
            AuditBadge::JsonHealed,
            AuditBadge::Refusal,
            AuditBadge::ToolBlocked {
                phase: Phase::Request,
                count: 1,
                names: vec!["t".into()],
            },
            AuditBadge::ToolBlockedOverflow {
                phase: Phase::Response,
                count: 1,
                names: vec!["t".into()],
            },
            AuditBadge::ToolBlockNotApplied {
                phase: Phase::Response,
                count: 1,
                names: vec!["t".into()],
            },
            AuditBadge::BlockOverflow {
                kind: BlockKind::Text,
                count: 1,
            },
            AuditBadge::ScriptError {
                phase: Phase::Request,
                count: 1,
                programs: vec!["p".into()],
            },
            AuditBadge::ProtocolTranslated {
                from: ApiVersion::AnthropicMessages,
                to: ApiVersion::ChatCompletions,
                not_carried: vec!["hosted tool web_search".into()],
            },
            AuditBadge::CapabilityRerouted {
                from: "text-only-primary".into(),
                reason: "Model does not support vision/image input.".into(),
            },
            AuditBadge::Catchall,
            AuditBadge::SanitizedToolNames { count: 1 },
            AuditBadge::ResponseSanitizedToolNames { count: 1 },
            AuditBadge::AgentAlert {
                axis: "x".into(),
                level: AlertLevel::Minor,
            },
            AuditBadge::SessionAlert {
                experts: vec!["x".into()],
                level: AlertLevel::Major,
            },
            AuditBadge::McpRpcError { rpc_code: -32429 },
            AuditBadge::McpLegacySse,
            AuditBadge::McpSamplingIntercepted,
            AuditBadge::McpToolSearch,
            AuditBadge::ToolAsked { outcome: AskOutcome::Pending },
            AuditBadge::LlmSyntheticSampling,
            AuditBadge::WebBlocked,
            AuditBadge::WebUrlFiltered { count: 1 },
            AuditBadge::WebAllResultsFiltered,
            AuditBadge::WebRateLimited,
            AuditBadge::WebContentStripped { reason: "size".into() },
            AuditBadge::RecordStripped { reason: "oversized".into() },
            AuditBadge::ContentUnavailable,
            AuditBadge::WebSsrfRefused,
            AuditBadge::WebSchemeRefused,
            AuditBadge::WebSubstitutedServer {
                server_type: "web_search_20250305".into(),
                not_honoured: vec!["max_uses".into()],
            },
            AuditBadge::WebSubstitutedClient {
                client_label: "claude-code:WebSearch".into(),
            },
            AuditBadge::WebSubstitutionMaxIter,
            AuditBadge::WebSubstitutionToolError,
            AuditBadge::WebSubstitutionTruncatedStream,
            AuditBadge::WebSubstitutionMixedPending,
            AuditBadge::WebSubstitutionForwardFailed,
            AuditBadge::WebSubstitutionSerializeFailed,
            AuditBadge::WebSubstitutionNonStreaming,
            AuditBadge::WebSubstitutionHistoryCap,
            AuditBadge::WebSubstitutionCancelled,
            AuditBadge::WebSubstitutionMixedPendingSpliced { count: 1 },
            AuditBadge::WebSubstitutionMixedPendingSpliceFailed { count: 1 },
            AuditBadge::WebReplayFolded { count: 1 },
            AuditBadge::WebSubstitutionWithheld,
            AuditBadge::Guardrail {
                categories: vec![crate::guardrail::GuardrailCategory::PromptInjection],
                max_confidence: 0.95,
                action: GuardrailAction::Flag,
                level: None,
            },
            AuditBadge::GuardrailError {
                reason: "timeout".into(),
                withheld: false,
            },
            AuditBadge::GuardrailRepeat {
                categories: vec![crate::guardrail::GuardrailCategory::PromptInjection],
                max_confidence: 0.95,
                described: false,
                level: Some(crate::audit::FindingLevel::Major),
            },
            AuditBadge::CacheHit {
                avoided_cost: 0.0012,
                age_seconds: 42,
                similarity: None,
            },
            AuditBadge::CacheObserveHit {
                age_seconds: 42,
                similarity: Some(0.93),
            },
            AuditBadge::CacheStoreSkipped {
                reason: "tool_calls".into(),
            },
            AuditBadge::CacheSemanticSkipped {
                reason: "embedding_timeout".into(),
            },
            AuditBadge::Queued { wait_ms: 1_500 },
            AuditBadge::Spilled,
            AuditBadge::OverLimitAdmitted { bucket: LimitBucket::Workspace },
            AuditBadge::Unpriced,
            AuditBadge::CostEstimated,
            AuditBadge::Unattested,
            AuditBadge::ToolLoop {
                streak: 3,
                call_streak: 3,
                cycle_len: 1,
                tools: vec!["bash".into()],
                action: ToolLoopAction::Detected,
                would: Some(ToolLoopAction::Nudged),
                capped: false,
            },
            AuditBadge::UpstreamAdapted {
                dialect: "mistral".into(),
                adapted: vec!["seed sent as random_seed".into()],
                not_carried: vec!["parameter user".into()],
            },
        ]
    }

    /// Variants the LLM/MCP `BadgeBuilder` intentionally **drops** on
    /// `add()` rather than aggregating: the web ones belong on
    /// `WebAuditRecord.badges` (the executor's own audit row) and would
    /// clutter the orchestrating LLM/MCP row if surfaced there;
    /// `record_stripped` is set on the record itself by the edge outbox, and
    /// `content_unavailable` by admin-api's ingest. Kept
    /// as a separate list so the completeness tests below assert these
    /// are the *only* drop-on-add variants — a future variant added to
    /// the LLM/MCP `add()` drop arm without being added here will fail
    /// `extend_preserves_every_aggregated_audit_badge_variant`.
    fn intentionally_dropped_on_llm_mcp_builder() -> &'static [&'static str] {
        &[
            "web_blocked",
            "web_url_filtered",
            "web_all_results_filtered",
            "web_rate_limited",
            "web_content_stripped",
            "web_ssrf_refused",
            "web_scheme_refused",
            // Set by the MCP handler, beside the outcome its row records.
            "tool_asked",
            "record_stripped",
            "content_unavailable",
            // Stamped by admin-api's ingest, from the record's provenance.
            "unattested",
            // Derived by the audit list from the session at read time.
            "session_alert",
        ]
    }

    /// Round-trip every aggregated `AuditBadge` variant through
    /// `add → extend → finish` and verify the same set of badge codes
    /// survives. Catches the `BadgeBuilder::extend` drift bug class —
    /// when a new builder field is added but `extend` isn't taught to
    /// merge it, the post-extend `finish()` produces fewer badges than
    /// the direct path. The exhaustive match in
    /// `one_of_every_audit_badge_variant` ensures callers can't drift
    /// this list quietly.
    #[test]
    fn extend_preserves_every_aggregated_audit_badge_variant() {
        let dropped: std::collections::HashSet<&str> =
            intentionally_dropped_on_llm_mcp_builder().iter().copied().collect();
        let aggregated: Vec<AuditBadge> = one_of_every_audit_badge_variant()
            .into_iter()
            .filter(|b| !dropped.contains(b.code()))
            .collect();

        // Direct path: add all aggregated badges to a single builder, finish.
        let mut direct = BadgeBuilder::new();
        for b in &aggregated {
            direct.add(b.clone());
        }
        let direct_codes: std::collections::HashSet<&str> =
            direct.finish().iter().map(|b| b.code()).collect();

        // Extend path: add to a "source" builder, then extend an empty
        // builder with it. extend() must merge every field.
        let mut source = BadgeBuilder::new();
        for b in &aggregated {
            source.add(b.clone());
        }
        let mut sink = BadgeBuilder::new();
        sink.extend(source);
        let extended_codes: std::collections::HashSet<&str> =
            sink.finish().iter().map(|b| b.code()).collect();

        let missing: Vec<&str> =
            direct_codes.difference(&extended_codes).copied().collect();
        assert!(
            missing.is_empty(),
            "BadgeBuilder::extend lost these badge codes — check that every \
             field on BadgeBuilder is merged in extend(): {missing:?}"
        );
        let extra: Vec<&str> =
            extended_codes.difference(&direct_codes).copied().collect();
        assert!(extra.is_empty(), "extend produced spurious codes: {extra:?}");
    }

    /// Per-variant `is_empty()` regression for *aggregated* variants:
    /// `add(badge)` must make `is_empty()` return false — otherwise
    /// `finish()` may end up dropping the entire badge set when paired
    /// with the conditional emission paths in the audit pipeline. The
    /// intentionally-dropped variants are excluded.
    #[test]
    fn add_makes_builder_non_empty_for_every_aggregated_variant() {
        let dropped: std::collections::HashSet<&str> =
            intentionally_dropped_on_llm_mcp_builder().iter().copied().collect();
        for badge in one_of_every_audit_badge_variant() {
            if dropped.contains(badge.code()) {
                continue;
            }
            let mut b = BadgeBuilder::new();
            b.add(badge.clone());
            assert!(
                !b.is_empty(),
                "add({badge:?}) left BadgeBuilder::is_empty() == true \
                 — a new variant was added without an is_empty() check"
            );
        }
    }

    /// Per-variant `finish()` regression: `add(badge).finish()` must
    /// produce a `Vec<AuditBadge>` containing at least one badge with
    /// `b.code()`. Catches the case where a field is added to `add()` /
    /// `extend()` / `is_empty()` but `finish()` doesn't emit it — both
    /// direct and extended paths route through `finish()`, so the other
    /// extend/is_empty tests would not catch this drift on their own.
    #[test]
    fn finish_emits_a_badge_for_every_aggregated_variant() {
        let dropped: std::collections::HashSet<&str> =
            intentionally_dropped_on_llm_mcp_builder().iter().copied().collect();
        for badge in one_of_every_audit_badge_variant() {
            if dropped.contains(badge.code()) {
                continue;
            }
            let expected = badge.code();
            let mut b = BadgeBuilder::new();
            b.add(badge.clone());
            let out = b.finish();
            assert!(
                out.iter().any(|x| x.code() == expected),
                "add({badge:?}).finish() did not emit a badge with code \
                 `{expected}` — finish() is missing the emit clause"
            );
        }
    }

    /// `code()` strings are append-only and must be unique — a collision
    /// would silently mask a variant in any `HashSet<&str>` aggregation
    /// (including the drift tests above). Locks the constraint at
    /// compile-test time rather than relying on the docs convention alone.
    #[test]
    fn audit_badge_codes_are_unique() {
        let codes: Vec<&str> = one_of_every_audit_badge_variant()
            .iter()
            .map(|b| b.code())
            .collect();
        let unique: std::collections::HashSet<&str> = codes.iter().copied().collect();
        assert_eq!(
            codes.len(),
            unique.len(),
            "duplicate AuditBadge `code()` strings found — codes must be \
             append-only and unique. Got: {codes:?}"
        );
    }


    /// A badge filter names a code, and the store matches it against the
    /// stored `code` tag: the two spellings must be one. Every variant's tag is
    /// its `AuditBadgeCode`, which reads back from its own spelling, and the
    /// code list names every variant once.
    #[test]
    fn a_badge_code_spells_the_stored_tag_of_every_variant() {
        let every = one_of_every_audit_badge_variant();
        for badge in &every {
            let tag = serde_json::to_value(badge).expect("a badge serializes")["code"].clone();
            let code = badge.badge_code();
            assert_eq!(tag, serde_json::Value::from(code.as_str()), "{badge:?}");
            assert_eq!(serde_json::to_value(code).expect("a code serializes"), tag);
            assert_eq!(code.as_str().parse::<AuditBadgeCode>(), Ok(code));
        }
        let covered: std::collections::HashSet<AuditBadgeCode> = every.iter().map(AuditBadge::badge_code).collect();
        assert_eq!(covered.len(), AuditBadgeCode::ALL.len(), "the code list and the variants disagree");
        assert!("no_such_badge".parse::<AuditBadgeCode>().is_err(), "an unknown code is refused, never read as no filter");
    }

    /// Lock the intentionally-dropped contract: these specific variants
    /// must NOT make the LLM/MCP builder non-empty when added (they're
    /// routed to `WebAuditRecord.badges` instead). If a future
    /// change rewires one of them onto the LLM/MCP builder, this test
    /// fails and forces the author to also remove it from the
    /// `intentionally_dropped_on_llm_mcp_builder` list.
    #[test]
    fn intentionally_dropped_variants_remain_no_op_on_add() {
        let dropped: std::collections::HashSet<&str> =
            intentionally_dropped_on_llm_mcp_builder().iter().copied().collect();
        for badge in one_of_every_audit_badge_variant() {
            if !dropped.contains(badge.code()) {
                continue;
            }
            let mut b = BadgeBuilder::new();
            b.add(badge.clone());
            assert!(
                b.is_empty(),
                "add({badge:?}) is supposed to be a no-op on the LLM/MCP \
                 builder (web-direct badges go to \
                 WebAuditRecord), but it set state. If this is \
                 intentional, remove the code from \
                 `intentionally_dropped_on_llm_mcp_builder`."
            );
        }
    }

    #[test]
    fn what_was_stopped_and_what_was_only_recorded_are_two_badges() {
        use crate::guardrail::GuardrailCategory::{Jailbreak, Pii, PromptInjection};
        let badge = |categories, max_confidence, action, level| AuditBadge::Guardrail { categories, max_confidence, action, level };
        let held = |categories: &[_], max_confidence, level| HeldFinding { categories: categories.to_vec(), max_confidence, level };
        let (minor, major) = (Some(crate::audit::FindingLevel::Minor), Some(crate::audit::FindingLevel::Major));
        let mut b = BadgeBuilder::new();
        b.add_guardrail(held(&[PromptInjection], 0.91, major), GuardrailAction::Flag);
        b.add_guardrail(held(&[Pii], 0.97, minor), GuardrailAction::Block);
        // The same again, less sure of it.
        b.add_guardrail(held(&[PromptInjection, Jailbreak], 0.50, minor), GuardrailAction::Flag);
        // Stopped in one text and let through in another: both are said.
        b.add_guardrail(held(&[PromptInjection], 0.99, None), GuardrailAction::Block);
        let both = vec![
            badge(vec![Pii, PromptInjection], 0.99, GuardrailAction::Block, minor),
            badge(vec![PromptInjection, Jailbreak], 0.91, GuardrailAction::Flag, major),
        ];
        let out = b.finish();
        assert_eq!(out, both);
        // Read back into a builder, or folded into another, they stay two.
        let mut again = BadgeBuilder::new();
        out.into_iter().for_each(|badge| again.add(badge));
        let mut folded = BadgeBuilder::new();
        folded.extend(again);
        assert_eq!(folded.finish(), both);
    }

    #[test]
    fn the_reason_of_a_withheld_text_is_the_one_kept() {
        let mut b = BadgeBuilder::new();
        for (reason, withheld) in [("timeout", false), ("refused", true), ("transport", true), ("timeout", false)] {
            b.add_guardrail_error(reason, withheld);
        }
        assert_eq!(b.finish(), [AuditBadge::GuardrailError { reason: "refused".into(), withheld: true }]);
    }

    #[test]
    fn guardrail_error_keeps_first_reason_and_emits() {
        let mut b = BadgeBuilder::new();
        b.add_guardrail_error("timeout", false);
        b.add_guardrail_error("transport", false); // first wins
        let out = b.finish();
        match out.iter().find(|x| matches!(x, AuditBadge::GuardrailError { .. })) {
            Some(AuditBadge::GuardrailError { reason, .. }) => assert_eq!(reason, "timeout"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn a_description_that_comes_back_is_a_badge_apart() {
        use crate::guardrail::GuardrailCategory::PromptInjection;
        let repeat = |max_confidence, described| AuditBadge::GuardrailRepeat { categories: vec![PromptInjection], max_confidence, described, level: None };
        let mut b = BadgeBuilder::new();
        for badge in [repeat(0.91, true), repeat(0.92, false), repeat(0.97, true)] {
            b.add(badge);
        }
        assert_eq!(b.finish(), [repeat(0.92, false), repeat(0.97, true)]);
        // A row written before the field has none: a tool's result.
        let stored = serde_json::to_value(repeat(0.5, false)).unwrap();
        assert!(stored.get("described").is_none());
        assert_eq!(serde_json::from_value::<AuditBadge>(stored).unwrap(), repeat(0.5, false));
        assert_eq!(serde_json::to_value(repeat(0.5, true)).unwrap()["described"], true);
    }

    #[test]
    fn an_alert_level_reads_back_what_it_spells() {
        for level in [AlertLevel::Info, AlertLevel::Minor, AlertLevel::Major] {
            assert_eq!(serde_json::to_value(level).unwrap(), serde_json::json!(level.as_str()));
            assert_eq!(AlertLevel::parse(level.as_str()), Some(level));
        }
        assert_eq!(AlertLevel::parse("critical"), None);
    }

    #[test]
    fn agent_alert_round_trip_serialization() {
        let badge = AuditBadge::AgentAlert {
            axis: "tool_policy".to_string(),
            level: AlertLevel::Major,
        };
        let s = serde_json::to_string(&badge).unwrap();
        assert!(s.contains(r#""code":"agent_alert""#));
        assert!(s.contains(r#""axis":"tool_policy""#));
        assert!(s.contains(r#""level":"major""#));
        let round: AuditBadge = serde_json::from_str(&s).unwrap();
        assert_eq!(round, badge);
    }

    /// Every field of the builder must survive [`BadgeBuilder::extend`].
    ///
    /// `extend` names every field by hand, so a field added without touching it
    /// is silently dropped when the response-side builder merges into the
    /// request-side one — the badge is set, and then discarded on its way to the
    /// audit row. That failure is invisible to any test that only exercises the
    /// setter.
    ///
    /// This does NOT prove [`BadgeBuilder::is_empty`] accounts for every field:
    /// with the whole struct populated, any one remaining field keeps the answer
    /// false. Catching an omission there needs a builder per field.
    ///
    /// The struct literal below is the guard: it names every field with **no**
    /// `..` rest pattern, so adding a field to `BadgeBuilder` fails to compile
    /// until it is named here, and naming it forces it through the merge.
    #[test]
    fn every_builder_field_survives_a_merge() {
        let filled = BadgeBuilder {
            modified: true,
            modified_not_applied: true,
            compressed: true,
            json_healed: true,
            refusal: true,
            catchall: true,
            sanitized_tool_names: 3,
            response_sanitized_tool_names: 4,
            tool_blocked_request: vec!["a".into()],
            tool_blocked_response: vec!["b".into()],
            tool_blocked_overflow_request: vec!["c".into()],
            tool_blocked_overflow_response: vec!["d".into()],
            tool_block_not_applied_request: vec!["e".into()],
            tool_block_not_applied_response: vec!["f".into()],
            block_overflow_text: 5,
            block_overflow_thinking: 6,
            script_errors_request: vec!["e".into()],
            script_errors_response: vec!["f".into()],
            protocol_translated: Some((ApiVersion::ChatCompletions, ApiVersion::AnthropicMessages)),
            not_carried: vec!["reasoning".into()],
            capability_rerouted: Some(("primary".into(), "vision".into())),
            agent_alerts: vec![("security".into(), AlertLevel::Major)],
            mcp_rpc_error: Some(-32601),
            mcp_legacy_sse: true,
            mcp_sampling_intercepted: true,
            mcp_tool_search: true,
            llm_synthetic_sampling: true,
            web_search_substituted_servers: vec![("srv".into(), vec!["max_uses".into()])],
            web_search_substituted_clients: vec!["cli".into()],
            web_search_substitution_max_iter: true,
            web_search_substitution_tool_error: true,
            web_search_substitution_truncated_stream: true,
            web_search_substitution_mixed_pending: true,
            web_search_substitution_forward_failed: true,
            web_search_substitution_serialize_failed: true,
            web_search_substitution_non_streaming: true,
            web_search_substitution_history_cap: true,
            web_search_substitution_cancelled: true,
            web_search_substitution_mixed_pending_spliced_count: 7,
            web_search_substitution_mixed_pending_splice_failed_count: 8,
            web_replay_folded_count: 9,
            web_search_substitution_withheld: true,
            guardrail_blocked: Some(HeldFinding { categories: vec![crate::guardrail::GuardrailCategory::PromptInjection], max_confidence: 0.9, level: None }),
            guardrail_flagged: Some(HeldFinding { categories: vec![crate::guardrail::GuardrailCategory::Pii], max_confidence: 0.7, level: None }),
            guardrail_error: Some("detector down".into()),
            guardrail_error_withheld: true,
            guardrail_repeat: Some(HeldFinding { categories: vec![crate::guardrail::GuardrailCategory::PromptInjection], max_confidence: 0.9, level: None }),
            guardrail_repeat_described: Some(HeldFinding { categories: vec![crate::guardrail::GuardrailCategory::PromptInjection], max_confidence: 0.8, level: None }),
            cache_serve: Some(AuditBadge::CacheHit {
                age_seconds: 12,
                avoided_cost: 0.5,
                similarity: None,
            }),
            cache_store_skipped: Some("tool_calls".into()),
            cache_semantic_skipped: Some("embedding_failed".into()),
            queued_wait_ms: Some(1_234),
            spilled: true,
            over_limit_admitted: Some(LimitBucket::Member),
            unpriced: true,
            cost_estimated: true,
            tool_loop: Some(AuditBadge::ToolLoop {
                streak: 3,
                call_streak: 3,
                cycle_len: 1,
                tools: vec!["bash".into()],
                action: ToolLoopAction::Nudged,
                would: None,
                capped: true,
            }),
            upstream_adapted: Some("mistral".into()),
            upstream_adapted_changes: vec!["seed sent as random_seed".into()],
            upstream_not_carried: vec!["parameter user".into()],
        };

        assert!(
            !filled.is_empty(),
            "a builder with every field set reports empty — is_empty is missing a field"
        );

        let mut merged = BadgeBuilder::new();
        merged.extend(filled.clone());

        let mut expected = filled.finish();
        let mut actual = merged.finish();
        expected.sort_by_key(|b| format!("{b:?}"));
        actual.sort_by_key(|b| format!("{b:?}"));
        assert_eq!(
            actual, expected,
            "a badge was lost merging one builder into another — extend is missing a field"
        );
    }
}
