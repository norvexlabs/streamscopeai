//! Request content extraction, session detection, and transform diff capture.
//!
//! Extracts normalized content from requests for audit and session tracking.
//! Message hashing (SHA-256) has two jobs, kept apart. The session-link hash of
//! each message (`link_hashes`, here and on the audit record)
//! leaves out what a client injects and withdraws between turns, so one
//! conversation stays one session; `session_hashes` further drops whole volatile
//! messages for session detection. Neither ever names a stored body: the
//! content store's key is [`stored_message_key`], the hash of the stored bytes.
//! Transform diffs record before/after snapshots when `capture_diffs` is enabled.

use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::fingerprint;
use super::session_detector::LinkHash;

use crate::api::domain::{Message, MessageContent, ResponseInput};
use crate::api::messages::{AnthropicContent, AnthropicMessage, ContentBlock, ToolResultBlock, ToolResultContent};
use crate::api::sse::ApiVersion;
use crate::api::ApiRequest;

/// Max characters for the first user prompt preview used in session detection.
const MAX_PROMPT_PREVIEW_CHARS: usize = 200;

/// Extracted content from a request (before transforms).
#[derive(Debug, Clone)]
pub struct RequestContent {
    /// Per-message JSON strings, aligned 1:1 with `link_hashes` — the
    /// primary capture of the request messages. Serialised once from the
    /// typed Rust structs; no `serde_json::Value` tree of the messages is
    /// built on the capture path (the finalize-time media pass parses these
    /// strings back only when `media_scan_needed` is set).
    pub messages_json: Vec<String>,
    /// True when any message carries a content part the media strip/scan
    /// pass could match (inline image/document/audio/file data). Computed
    /// from the typed structs at capture time so text-only requests skip
    /// the finalize-time parse + scan entirely. Must stay a superset of
    /// what `strip_media_from_messages` matches — see
    /// `media_probe_covers_strip_matches` test.
    pub media_scan_needed: bool,
    pub tools: Option<serde_json::Value>,
    pub params: Option<serde_json::Value>,
    pub system_prompt: Option<String>,
    /// A Responses request without `instructions`: the text of its leading
    /// `system` and `developer` input messages, the spec's instruction tier
    /// (`instructions` is "a system (or developer) message inserted into the
    /// model's context"). Read only through [`RequestContent::detection_prompt`];
    /// never stored.
    leading_instructions: Option<String>,
    /// The session-link hash of each message — volatile parts and cache
    /// breakpoints left out. Links turns and keys the inbound guardrail's
    /// record; never a content-store key ([`stored_message_key`] is).
    pub link_hashes: Vec<String>,
    /// Whether each `link_hashes` entry hashed its item's exact text (no
    /// volatile part dropped) — what [`RequestContent::screen_keys`] is built
    /// from.
    pub hash_exact: Vec<bool>,
    /// Filtered hashes for session detection — `link_hashes` without the
    /// messages that are volatile whole (e.g. `<available-deferred-tools>`).
    pub session_hashes: Vec<LinkHash>,
    /// The session hash of the message the conversation opens with
    /// ([`fingerprint::opening_of`]: past the leading system/developer run,
    /// the first of its first messages with prose of the user's own — a
    /// client's injected context sent as a message of its own is the same in
    /// every conversation). `None` when the request carries no such message,
    /// or its history is held elsewhere (a Responses `previous_response_id`):
    /// nothing in it can tell its thread.
    pub thread_root: Option<LinkHash>,
    /// Where the ingest reads a new history's quote from, among the messages
    /// (`messages_json`; [`crate::proxy::fingerprint`]): that message, or the
    /// summary a compacted conversation is handed on with
    /// ([`crate::proxy::fingerprint::handoff_of`]). Set exactly when
    /// `thread_root` is.
    pub opening: Option<usize>,
    pub request_size_bytes: usize,
    /// First meaningful user prompt text (max 200 chars), extracted protocol-aware.
    /// Skips system-injected content blocks (e.g., `<system-reminder>` tags).
    pub first_user_prompt: Option<String>,
}

/// Per-transform step diff — unified-diff-style text showing what changed.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct TransformStepDiff {
    pub name: String,
    pub diff: String,
}

// NOTE: BlockedToolInfo / InjectionBlock / TransformDiff / TransformStepDiff
// all derive utoipa::ToSchema below so they can be referenced from
// streamscope-admin's OpenAPI spec without redefinition.

/// Info about a tool blocked by policy.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct BlockedToolInfo {
    pub name: String,
    pub title: String,
    pub description: String,
    /// Stable identifier (e.g. `ASI02-06`) of the rule that blocked the tool.
    pub rule_id: String,
    /// Id of the specific tool_use call that was blocked. Populated for
    /// response-phase blocks (the model emits an id on every tool_call);
    /// `None` for request-phase blocks (no call existed to have an id).
    /// Used by the admin event builder to attach the block banner to the
    /// exact `ConversationEvent::ToolCall` the model tried to make, so
    /// same-tool-twice turns attribute the banner correctly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_use_id: Option<String>,
    /// The call's place among the client calls the row records (0-based, in
    /// the order the model sent them): its identity when it carries no id, as
    /// a Gemini call need not. Set only by the pass over a whole answer, whose
    /// row records every call the model made, the ones policy removed
    /// included — never for a streamed answer (its row records only what was
    /// delivered), a substitution round the loop continues, or a Chat choice
    /// past the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_index: Option<u32>,
    /// Arguments the model attempted. Only populated for response-phase blocks
    /// (the LLM emitted a real call); request-phase blocks strip the tool
    /// before the LLM runs, so there is nothing to capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub arguments: Option<serde_json::Value>,
    /// Policy would have blocked it and it was not stopped: an out-of-band
    /// exchange's enforcement point is verdict-only, or its answer had already
    /// reached the client. Such an entry is never counted as a block.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_applied: bool,
}

/// Info about a tool_result redacted by request-phase policy — mirrors
/// `BlockedToolInfo` for the result side. Captures both the original and
/// redacted content so the audit UI can surface the diff.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct RedactedToolResultInfo {
    pub tool_use_id: String,
    /// Resolved by scanning the prior tool_use block with the matching id;
    /// None when the pairing can't be located (rare — logged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    pub original_content: String,
    pub redacted_content: String,
    pub rule_name: String,
    pub reason: String,
    /// Stable identifier (e.g. `ASI02-02`) of the rule that redacted the
    /// result.
    pub rule_id: String,
    /// The rewrite was recorded, not applied: the workspace's tool policy
    /// observes, so the model read `original_content`. Never counted as a
    /// redaction.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_applied: bool,
}

/// Per-argument modification a response-phase `replace` rule applied to a tool
/// call. Attached to `ConversationEvent::ToolCall.modifications` so the UI can
/// render "arg X changed from A to B" alongside the effective payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ToolArgModification {
    /// Name of the mutated argument key (e.g. `command`, `file_path`).
    pub field: String,
    /// Original value as received from the model.
    #[schema(value_type = Object)]
    pub original: serde_json::Value,
    /// Effective value after transformation.
    #[schema(value_type = Object)]
    pub effective: serde_json::Value,
    /// Id of the rule that made the change.
    pub rule_id: String,
    /// The rewrite was recorded, not applied: the workspace's tool policy
    /// observes, so the call kept `original`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_applied: bool,
}

/// Per-program outcome of a transform step. Replaces the prior
/// free-form `script:{name}` / `tr:{name}:modify` strings — the UI
/// reads this directly for the per-program summary in the trace viewer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransformProgramOutcome {
    /// Script ran and modified content.
    Modified,
    /// Script ran but produced no observable change.
    Passed,
    /// Script failed (in fail-open mode the change is skipped; in
    /// fail-closed mode the block is suppressed and a `script_error`
    /// badge is emitted).
    Errored,
}

/// Structured per-program reference for the audit trace.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct TransformProgramRef {
    pub name: String,
    pub phase: crate::audit::Phase,
    pub outcome: TransformProgramOutcome,
}

/// Structured record of what a specific transform step changed.
/// Captured at execution time in the proxy — no downstream diffing needed.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct InjectionBlock {
    /// Transform or policy name (e.g. "secure_coding_guardrails", "tool_policy").
    pub transform: String,
    /// Scope category (e.g. "system_prompt", "messages", "tools", "params", "text", "tool_use").
    pub scope: String,
    /// Specific field changed (e.g. "system_prompt", "messages[2]", "max_tokens").
    pub field: String,
    /// How it changed: "append", "prepend", "replace", "create", "remove", "rename", "clamp".
    pub action: String,
    /// The injected/modified/removed content.
    pub content: String,
}

/// Marker stamped on `llm_audit` rows whose request was synthesized by an
/// MCP `sampling/createMessage` interception. `source` is a stable string
/// the UI dispatches on; today the only producer is `"mcp_sampling"`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct SyntheticSourceTag {
    pub source: String,
}

/// Record of a tool definition rewritten by a `Substitute` / `InterceptOnly`
/// rule at the `Request × ToolDefinitions` phase. The bindings list is the
/// contract between the request-phase rule walker and the response-phase
/// agent loop: every `tool_use` echo whose `name` matches `replaced_name`
/// MUST be routed through the bound `intercept` handler instead of being
/// forwarded to the client.
///
/// `original_name` is the tool name the client declared on the wire (which
/// may have been renamed or substituted away); `replaced_name` is the name
/// the upstream sees and is the join key used by the response side.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct InterceptBinding {
    pub original_name: String,
    pub replaced_name: String,
    /// Stable identifier (e.g. `WS-SUB-CC-WEBSEARCH`) of the rule that bound
    /// the intercept.
    pub rule_id: String,
    pub intercept: crate::config::tool_rules::InterceptKind,
    /// Action variant that produced the binding: `"substitute"` (definition
    /// rewritten) or `"intercept_only"` (definition unchanged, only the
    /// response-side handler is bound).
    pub action: String,
    /// `Some(server_type)` when the substituted/intercepted tool was a native
    /// server-tool on the wire (Anthropic `web_search_20250305`, Responses
    /// `web_search_preview`, Gemini `google_search`); `None` for client
    /// function-tools. Acts as the visible-mode discriminator for the
    /// substitution agent loop: `Some` ⇒ render synthesised
    /// `server_tool_use` / `web_search_tool_result` blocks back to the
    /// client; `None` ⇒ fully invisible (Decision #1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_server_type: Option<String>,
    /// The optional arguments the definition the model calls declares: what
    /// a failed call may tell it to pass, and whether a fetch cut short may
    /// tell it where to resume (`web::DeclaredArgs`). Decided where the
    /// binding is made, from the definition that went out; never sent
    /// anywhere.
    #[serde(skip)]
    pub declares: crate::web::DeclaredArgs,
    /// The members of the client's own definition a `substitute` binding does
    /// not honour, keys only and sorted (`api::ToolSubstitution`), read
    /// where the binding is made, before the members are cleared. Carried to
    /// the `WebSubstitutedServer` badge a search under this binding emits;
    /// empty for `intercept_only` (the client's definition goes out as sent).
    /// Never sent anywhere.
    #[serde(skip)]
    pub not_honoured: Vec<String>,
    /// The limits of the client's own definition the gateway honours (an
    /// Anthropic web tool's `max_uses` and domain lists), read where the
    /// binding is made, before the members are cleared. Default (nothing
    /// limited) for every other binding. Never sent anywhere.
    #[serde(skip)]
    pub client_limits: ClientToolLimits,
}

/// What the client's own web tool definition limits, honoured on the calls
/// the gateway runs under its binding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientToolLimits {
    /// `max_uses`: the calls the tool may make in one turn, failed ones
    /// included; a call past it is answered `max_uses_exceeded`, not run.
    pub max_uses: Option<u32>,
    /// `allowed_domains` / `blocked_domains`, a filter after the operator's.
    pub domains: Option<std::sync::Arc<crate::web::filters::ClientDomains>>,
    /// A web fetch's `max_content_tokens`, as the characters a fetch hands
    /// the model ([`crate::api::CHARS_PER_CONTENT_TOKEN`] each).
    pub max_content_chars: Option<u64>,
    /// The calls of this tool the client's history shows earlier in the
    /// turn — what `max_uses` counts from.
    pub used_before: u32,
}

impl InterceptBinding {
    /// The web call this binding runs.
    pub fn web_op(&self) -> crate::config::tool_rules::WebInterceptKind {
        match &self.intercept {
            crate::config::tool_rules::InterceptKind::WebExecutor { kind } => *kind,
        }
    }
}

/// One model tool call the gateway intercepted and ran server-side (a
/// `substitute`/`intercept_only` rule with a web-executor binding). The agent
/// loop absorbs the call — it never reaches the client and is not in the turn's
/// `response_tool_calls` — so this record is the only audit of *what the model
/// asked for* and *which rule diverted it*. The admin event builder replays it
/// as a visible `ToolCall` carrying an "intercepted by policy" banner, and
/// `tool_use_id` is the join key to the server-side `web_audit` row and the
/// `guardrail_steps` finding for the same dispatch.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct InterceptedToolCall {
    /// Id of the dispatched call — correlates to `web_audit.tool_use_id` and the
    /// matching `guardrail_steps[].tool_use_id` for this dispatch.
    pub tool_use_id: String,
    /// Tool name the model called (the client-declared name, e.g. `web_search`).
    pub name: String,
    /// Arguments the model emitted for the call.
    #[schema(value_type = Object)]
    pub arguments: serde_json::Value,
    /// Id of the substitution rule that diverted the call.
    pub rule_id: String,
    /// Name the upstream saw after the definition was rewritten.
    pub replaced_name: String,
    /// Native server-tool type when the intercepted tool was a server-tool on the
    /// wire (visible-mode); `None` for client function-tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_type: Option<String>,
}

/// What the inline guardrail did with one classifier finding on a web
/// tool-result. Only a finding or a coverage gap produces a step — a clean,
/// fully-screened scan leaves no entry (its absence is the all-clear), keeping
/// the trace focused.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailStepOutcome {
    /// Observe mode — flagged as injection, content left untouched (the
    /// would-have-blocked signal).
    Flagged,
    /// Enforce mode — flagged content stripped to a visible placeholder before
    /// the model saw it, or a tool call refused for its arguments.
    Blocked,
    /// The classifier call failed; the tenant's `fail_mode` decided whether the
    /// content passed (open) or was withheld (closed).
    Error,
}

/// One guardrail classifier finding on a fetched/searched web tool-result,
/// anchored to the `ConversationEvent::ToolResult` it scanned via `tool_use_id`
/// (the same join `BlockedToolInfo` uses). Surfaces as a numbered step in the
/// session trace beside transforms and policy. Severity is rendered bucketed
/// (Low/Med/High) in the UI; the raw `confidence` here is audit-only.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct GuardrailStepDiff {
    /// Anchor tying the finding to the event it scanned. On the response/web
    /// surface this is the `tool_use_id` of the scanned tool-result (`response`
    /// for the model's reply); on the inbound surface it is a **reverse**
    /// message index (distance from the end of the domain message list, as a
    /// string) of the flagged user message, folded tool-result, or assistant
    /// turn holding a built-in tool's output (`call_id` names which), resolved
    /// against the rendered message count in `build_events` (reverse so it
    /// survives the session view's dedup filter). A finding about what a tool of
    /// the request says of itself has `tool:` and the tool's place here, and the
    /// tool's name in `target`. Empty on an MCP call's own row.
    pub tool_use_id: String,
    /// Stable step name shown in the trace (`guardrail:classifier`).
    pub name: String,
    /// Which of the tenant's detectors read it, by the name it had then. `None`
    /// on what the gateway finds itself (`guardrail:pii`), and on a check that
    /// had no detector to ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detector: Option<String>,
    /// Which of the organisation's questions read it, by the name it had then. `None` on every other check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expert: Option<String>,
    /// Pipeline phase the scan ran in (the web fold-back is `response`).
    pub phase: crate::audit::Phase,
    /// What was scanned — the fetched URL or the search query, truncated; on a
    /// response PII step, the answer it is in when not the first
    /// (`choices[1]`, `candidates[1]`); on a tool call's arguments, the tool.
    pub target: String,
    /// Finding category as classified: prompt injection, personal information,
    /// or `policy` for what a question found.
    /// `None` on a no-verdict step (a detector `Error` / incomplete scan) — there
    /// is no classification to report; the paired `error` reason describes why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<crate::guardrail::GuardrailCategory>,
    /// Raw positive-class confidence in `[0, 1]`. Audit-only — the UI renders a
    /// Low/Med/High bucket, never this number. `None` on a no-verdict step
    /// (paired with `category: None` and a set `error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
    /// What the guardrail did with the finding.
    pub outcome: GuardrailStepOutcome,
    /// How serious the finding is, as the profile said then. `None` when nothing
    /// was found, and on a step of an earlier release: the category says it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<crate::audit::FindingLevel>,
    /// Sanitized, body-free reason token present on any step that was *not* a
    /// clean classifier verdict — a fail-open `Error` (content passed) or a
    /// fail-closed `Blocked` withhold driven by a detector error / incomplete
    /// scan. On such a step `category`/`confidence` are `None` (no verdict) and
    /// this reason is the discriminator the UI keys on. Absent on a
    /// verdict-driven `Flagged`/`Blocked` step (where `category`/`confidence` are
    /// `Some`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Distinct PII entity types found on this step (e.g. `["US_SSN",
    /// "EMAIL_ADDRESS"]`). Set only on PII findings (`name == "guardrail:pii"`);
    /// `None` on injection-classifier steps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entities: Option<Vec<String>>,
    /// The finding is already reported, on the tool call that brought the text
    /// to this user; it is shown here and not counted again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repeat: bool,
    /// On the inbound surface, a finding about a tool output the conversation
    /// holds inside an assistant turn (a Responses built-in tool's output): the
    /// call it answers, naming which of that turn's results it is about. `None`
    /// on every other step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    /// Where in the scanned text the finding is. Set only on PII findings: a
    /// classifier reads a text as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found_at: Option<FoundAt>,
}

/// The places of a finding in the text it was found in, counted in characters.
///
/// INVARIANT: they hold only in a text of `of` characters. A reader showing
/// another one (a script changed it since, a view trims it) has no place to
/// show, and must not guess one.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct FoundAt {
    /// How many characters the text has.
    pub of: usize,
    /// In order, never overlapping; the first [`FoundAt::MAX_SPANS`] of them.
    pub spans: Vec<FoundSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct FoundSpan {
    pub start: usize,
    /// Exclusive.
    pub end: usize,
    /// What it was taken for, one of the step's `entities`.
    pub entity: String,
}

impl FoundAt {
    /// A pasted table can hold thousands: a step stays small.
    pub const MAX_SPANS: usize = 32;
}

/// Transform diff — what the proxy changed (request + response sides).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct TransformDiff {
    // --- request-side per-program outcomes ---
    /// Programs that ran in the request phase and their outcome.
    #[serde(default)]
    pub transform_programs: Vec<TransformProgramRef>,
    #[serde(default)]
    pub system_prompt_modified: bool,
    #[serde(default)]
    pub messages_original_count: usize,
    #[serde(default)]
    pub messages_after_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub injected_system_prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_diffs: Option<Vec<TransformStepDiff>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_tools: Option<Vec<BlockedToolInfo>>,
    /// Tool_result blocks rewritten by request-phase redaction rules. Mirrors
    /// `blocked_tools` / `response_blocked_tools` for the result side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_tool_results: Option<Vec<RedactedToolResultInfo>>,

    // No copy of the request's messages or tools after transforms rides here:
    // one per changed turn would grow a session's rows and its view with
    // turns × history. What changed is in `step_diffs` / `injection_blocks`;
    // the effective tool set is the `tools_effective_hash` column on
    // `conversation_turns`, its blob in the deduplicated `tool_definitions`.

    // --- response-side transform data ---
    /// Programs that ran in the response phase and their outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_transform_programs: Option<Vec<TransformProgramRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_step_diffs: Option<Vec<TransformStepDiff>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_blocked_tools: Option<Vec<BlockedToolInfo>>,
    /// Per-field rewrites of assistant tool_call arguments captured at the
    /// response/tool_calls boundary — driven by either a tool risk rule with
    /// `action: replace` or a response-phase script that mutates
    /// `ctx.arguments`. The session-trace UI surfaces each entry inline on
    /// the matching tool call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_arg_modifications: Option<Vec<ToolArgModification>>,
    // --- structured transform blocks (replaces frontend diffing) ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injection_blocks: Option<Vec<InjectionBlock>>,

    /// Guardrail classifier findings on web tool-results folded back into the
    /// model by the substitution loop — one entry per flagged/errored scan,
    /// anchored by `tool_use_id`. Clean scans leave no entry. Response-phase
    /// (substitution) data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardrail_steps: Option<Vec<GuardrailStepDiff>>,

    /// Model tool calls the gateway intercepted and ran server-side (web-executor
    /// substitution). Absorbed by the agent loop — not in `response_tool_calls` —
    /// so this is the only record of the model's intercepted call. The admin
    /// event builder replays each as a visible `ToolCall` with an interception
    /// banner; `tool_use_id` joins to the `web_audit` row + `guardrail_steps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercepted_tool_calls: Option<Vec<InterceptedToolCall>>,

    /// Inline-guardrail findings on the **inbound** request surface (P1/P2) —
    /// the user's latest message (direct injection / jailbreak) or a tool-result
    /// the client folded into the turn (indirect injection). One entry per
    /// flagged/errored message, anchored by a reverse message index in
    /// `tool_use_id` so `build_events` can attach a shield banner to the exact
    /// rendered message. Clean scans leave no entry. Request-phase data — kept
    /// separate from the response-phase web `guardrail_steps` above so each set
    /// attaches to the right kind of event (message vs. tool-result).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_guardrail_steps: Option<Vec<GuardrailStepDiff>>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_response_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The answer's tool calls before response-phase policy edited them.
    #[schema(value_type = Object)]
    pub original_response_tool_calls: Option<serde_json::Value>,

    /// Stamped on `llm_audit` rows that were synthesized by the gateway
    /// in response to an MCP `sampling/createMessage` interception (see
    /// `streamscope_proxy::mcp::sampling`). The pair on the originating
    /// `mcp_audit` row is `transform_diff.sampling_intercept`. Surfaces
    /// in the session UI as a "synthetic" affordance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic_source: Option<SyntheticSourceTag>,

    /// Client telemetry that was recognized at inbound but had no equivalent
    /// on the outbound target — one entry per dropped item. Surfaces in the
    /// session UI as a chip so the drop is visible (never silent).
    ///
    /// Empty when the inbound and outbound protocols match (no translation
    /// happened) or when the inbound protocol has no registered recognizers.
    #[serde(default)]
    pub telemetry_dropped: Vec<crate::api::domain_request::DroppedTelemetry>,
}

/// Hash a tool-definition blob for content-addressed dedup.
/// Deterministic: `serde_json::Value::Object` is backed by `BTreeMap` (no
/// `preserve_order` feature on the workspace `serde_json` dep), so its
/// `to_string` serialization is byte-identical regardless of how the blob
/// was constructed. Tool blobs are protocol-native arrays/objects with no
/// framework-injected volatile text, so no canonicalization beyond
/// serialization is applied.
pub fn hash_tools_blob(value: &serde_json::Value) -> String {
    hash_tools_json(&serde_json::to_string(value).unwrap_or_default())
}

/// [`hash_tools_blob`] of the set whose serialisation is `json`.
pub fn hash_tools_json(json: &str) -> String {
    hex::encode(Sha256::digest(json.as_bytes()))
}

/// Hash a Message for content-addressed dedup.
/// Deterministic: same message always produces same hash. Content is hashed
/// without its `cache_control` breakpoints, and runs
/// through [`canonicalize_content_value`] so framework-injected volatile
/// text parts (e.g. OpenCode's `<system-reminder>`) do not change the
/// hash when they appear/disappear across turns.
pub fn hash_message(msg: &Message) -> String {
    hash_message_exact(msg).0
}

/// [`hash_message`], and whether it hashed the exact text (no volatile text
/// dropped).
fn hash_message_exact(msg: &Message) -> (String, bool) {
    let mut hasher = Sha256::new();
    let mut dropped = false;
    hasher.update(msg.role.as_bytes());
    hasher.update(b"|");
    if let Some(content) = &msg.content {
        let mut v = serde_json::to_value(content).unwrap_or_default();
        // A part's `cache_control` moves from turn to turn, as an Anthropic
        // block's does: the hash survives the move.
        strip_breakpoints(&mut v);
        dropped = canonicalize_content_value(&mut v);
        let content_json = serde_json::to_string(&v).unwrap_or_default();
        hasher.update(content_json.as_bytes());
    }
    hasher.update(b"|");
    if let Some(tool_calls) = &msg.tool_calls {
        let tc_json = serde_json::to_string(tool_calls).unwrap_or_default();
        hasher.update(tc_json.as_bytes());
    }
    hasher.update(b"|");
    if let Some(tool_call_id) = &msg.tool_call_id {
        hasher.update(tool_call_id.as_bytes());
    }
    (hex::encode(hasher.finalize()), !dropped)
}

/// Hash an AnthropicMessage for content-addressed dedup.
/// Two normalizations compose here, order-sensitive:
///   1. `cache_control` stripped from every block at any depth (a tool
///      result's parts, a tool search's references), so hashes survive
///      cache-breakpoint moves.
///   2. [`canonicalize_content_value`] drops volatile text parts so
///      framework-injected transients (`<system-reminder>` etc.) do not
///      fragment sessions.
#[cfg(test)]
fn hash_anthropic_message(msg: &AnthropicMessage) -> String {
    hash_anthropic_message_exact(msg).0
}

/// [`hash_anthropic_message`], and whether it hashed the exact text.
fn hash_anthropic_message_exact(msg: &AnthropicMessage) -> (String, bool) {
    let mut hasher = Sha256::new();
    hasher.update(msg.role.as_bytes());
    hasher.update(b"|");
    let (content_json, dropped) = match &msg.content {
        AnthropicContent::Text(t) => {
            let stripped = strip_volatile_inline(t);
            let dropped = stripped != *t;
            (serde_json::to_string(&stripped).unwrap_or_default(), dropped)
        }
        AnthropicContent::Blocks(blocks) => {
            // Serialize via Value to maintain consistent key ordering for hash stability.
            let mut v = serde_json::to_value(blocks).unwrap_or_default();
            // STEP 1: cache_control strip (runs first so the array is
            // clean before the volatile-part filter runs), and the members
            // that say where a text or a call came from — a text's
            // `citations`, a call's `caller` and `toolset_name` — which no
            // reader of the link hash reads.
            strip_breakpoints(&mut v);
            strip_provenance(&mut v);
            // STEP 2: drop volatile text blocks from the array.
            let dropped = canonicalize_content_value(&mut v);
            (serde_json::to_string(&v).unwrap_or_default(), dropped)
        }
    };
    hasher.update(content_json.as_bytes());
    (hex::encode(hasher.finalize()), !dropped)
}

/// A conversation message's key in the content store, and the length of the
/// bytes it is stored as.
///
/// The key is the sha256 of the message exactly as stored and of nothing else,
/// so two requests name one stored body only when they sent the same message:
/// a body is never read back for a request that sent anything else — a
/// teammate's reminder, their `name`, a field the gateway does not model, a
/// cache breakpoint. `message` is a JSON value, whose object members serialize
/// in one order (`serde_json` without `preserve_order`), so the same message
/// keys the same; it is hashed as it streams out, never copied.
///
/// This is not the session-link hash ([`hash_message`] and its siblings),
/// which leaves out what a client injects and withdraws between turns: that one
/// decides which turns are one conversation, and never names a body.
pub fn stored_message_key(message: &serde_json::Value) -> (String, usize) {
    struct Digesting(Sha256, usize);
    impl std::io::Write for Digesting {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.update(buf);
            self.1 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = Digesting(Sha256::new(), 0);
    // Writing a `Value` into a sink that never fails cannot fail.
    let _ = serde_json::to_writer(&mut out, message);
    (hex::encode(out.0.finalize()), out.1)
}

/// Remove every `cache_control` from a message's blocks, at any depth — but
/// never inside a tool call's arguments, which are the model's own data.
pub(crate) fn strip_breakpoints(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_breakpoints),
        serde_json::Value::Object(object) => {
            object.remove("cache_control");
            let is_call = matches!(
                object.get("type").and_then(serde_json::Value::as_str),
                Some("tool_use" | "server_tool_use")
            );
            for (key, child) in object.iter_mut() {
                if !(is_call && key == "input") {
                    strip_breakpoints(child);
                }
            }
        }
        _ => {}
    }
}

/// Remove a text's `citations` and a call's `caller` and `toolset_name` from a
/// message's blocks and a tool result's — where the protocol puts them, never
/// inside another block's payload (a call's arguments, a server tool's result).
fn strip_provenance(blocks: &mut serde_json::Value) {
    let Some(blocks) = blocks.as_array_mut() else {
        return;
    };
    for block in blocks.iter_mut().filter_map(serde_json::Value::as_object_mut) {
        match block.get("type").and_then(serde_json::Value::as_str) {
            Some("text") => {
                block.remove("citations");
            }
            Some("tool_use" | "server_tool_use") => {
                block.remove("caller");
                block.remove("toolset_name");
            }
            Some("tool_result") => {
                if let Some(inner) = block.get_mut("content") {
                    strip_provenance(inner);
                }
            }
            _ => {}
        }
    }
}

impl RequestContent {
    /// What the system-prompt tier of app detection reads: the system
    /// prompt, else (a Responses request without `instructions`) its leading
    /// `system` and `developer` input messages. Stateless: a continuation
    /// that names its stored conversation (`previous_response_id`) and resends
    /// none of them has none.
    pub fn detection_prompt(&self) -> Option<&str> {
        self.system_prompt.as_deref().filter(|p| !p.is_empty()).or(self.leading_instructions.as_deref())
    }

    /// One key per conversation item, aligned with `link_hashes`, naming
    /// its exact text — what the inbound guardrail's record of what it
    /// screened is keyed by: the item's `link_hashes` entry where that
    /// hashed the exact text, else a hash of its JSON (a volatile part the
    /// dedup hash drops is text the guardrail reads). Built on demand, only
    /// for a request the guardrail screens.
    pub fn screen_keys(&self) -> Vec<String> {
        screen_keys(&self.link_hashes, &self.hash_exact, &self.messages_json)
    }
}

/// The inbound guardrail's key per item (see [`RequestContent::screen_keys`]).
fn screen_keys(hashes: &[String], exact: &[bool], messages_json: &[String]) -> Vec<String> {
    // No key rather than a key for the wrong item: an empty set screens the
    // request whole.
    if hashes.len() != exact.len() || hashes.len() != messages_json.len() {
        return Vec::new();
    }
    hashes
        .iter()
        .zip(exact)
        .zip(messages_json)
        .map(|((hash, &exact), json)| screen_key(hash, exact, || json.clone()))
        .collect()
}

/// One item's key: its dedup hash when that hashed the exact text, else a hash
/// of its JSON.
fn screen_key(hash: &str, exact: bool, json: impl FnOnce() -> String) -> String {
    if exact {
        hash.to_string()
    } else {
        format!("x{}", hex::encode(Sha256::digest(json().as_bytes())))
    }
}

/// [`RequestContent::screen_keys`] of a request, computed alone — the keys of
/// a request rewritten after its content was extracted, without extracting it
/// again.
pub fn screen_keys_of(api_request: &ApiRequest) -> Vec<String> {
    let of = |(hash, exact): (String, bool), json: &dyn Fn() -> String| screen_key(&hash, exact, json);
    match api_request {
        ApiRequest::ChatCompletions(req) => req
            .messages
            .iter()
            .map(|m| of(hash_message_exact(m), &|| serde_json::to_string(m).unwrap_or_default()))
            .collect(),
        ApiRequest::AnthropicMessages(req) => req
            .messages
            .iter()
            .map(|m| of(hash_anthropic_message_exact(m), &|| serde_json::to_string(m).unwrap_or_default()))
            .collect(),
        ApiRequest::GoogleGemini(req) => req
            .contents
            .iter()
            .map(|c| of(hash_gemini_content_exact(c), &|| serde_json::to_string(c).unwrap_or_default()))
            .collect(),
        ApiRequest::Responses(req) => match &req.input {
            ResponseInput::Text(text) => {
                let item = serde_json::json!({"role": "user", "content": text});
                vec![of(hash_raw_response_item_exact(&item), &|| serde_json::to_string(&item).unwrap_or_default())]
            }
            ResponseInput::Messages(msgs) => msgs
                .iter()
                .map(|m| {
                    of(
                        hash_raw_response_item_exact(&serde_json::to_value(m).unwrap_or_default()),
                        &|| serde_json::to_string(m).unwrap_or_default(),
                    )
                })
                .collect(),
            ResponseInput::Raw(items) => items
                .iter()
                .map(|item| of(hash_raw_response_item_exact(item), &|| serde_json::to_string(item).unwrap_or_default()))
                .collect(),
        },
    }
}

/// Hash a single raw Responses-API input item (heterogeneous array path).
///
/// Raw items can be `message`/`function_call`/`function_call_output`/
/// `reasoning`/etc. shapes — anything the Responses spec allows. The
/// discriminator is `type` for non-message items and `role` for messages.
/// We include both in the hash so a role rename is detected as a content
/// change. The remaining bytes come from a deterministic JSON
/// serialization of the whole item.
#[cfg(test)]
fn hash_raw_response_item(item: &serde_json::Value) -> String {
    hash_raw_response_item_exact(item).0
}

/// [`hash_raw_response_item`], and whether it hashed the exact text.
fn hash_raw_response_item_exact(item: &serde_json::Value) -> (String, bool) {
    let mut hasher = Sha256::new();
    let discriminator = item
        .get("type")
        .and_then(|v| v.as_str())
        .or_else(|| item.get("role").and_then(|v| v.as_str()))
        .unwrap_or("unknown");
    hasher.update(discriminator.as_bytes());
    hasher.update(b"|");
    // Canonicalize before serialization so volatile text parts in the
    // item's `content` field do not fragment the hash. Non-message items
    // (function_call, function_call_output, reasoning, …) have no
    // `content` field and pass through unchanged per the helper contract.
    // Also covers the `ResponseInput::Text` synthesis path, which
    // constructs `{"role":"user","content": text}` and routes here.
    let mut item = item.clone();
    strip_responses_breakpoints(&mut item);
    let (canonical, dropped) = canonicalize_message_value(item);
    let item_json = serde_json::to_string(&canonical).unwrap_or_default();
    hasher.update(item_json.as_bytes());
    (hex::encode(hasher.finalize()), !dropped)
}

/// Remove the `prompt_cache_breakpoint` of a Responses item's parts — a
/// message's `content`, a tool result's `output` — which moves from turn to
/// turn as an Anthropic block's `cache_control` does.
fn strip_responses_breakpoints(item: &mut serde_json::Value) {
    for key in ["content", "output"] {
        if let Some(parts) = item.get_mut(key).and_then(serde_json::Value::as_array_mut) {
            for part in parts.iter_mut().filter_map(serde_json::Value::as_object_mut) {
                part.remove("prompt_cache_breakpoint");
            }
        }
    }
}

/// Hash a Gemini `Content` (role + parts) with canonicalization so
/// volatile text parts injected by a framework do not fragment the hash
/// across turns. `Content.parts` is an array of parts, so the canonical
/// helper operates on it exactly like a Chat/Responses `content` array.
#[cfg(test)]
fn hash_gemini_content(c: &crate::api::gemini::GeminiContent) -> String {
    hash_gemini_content_exact(c).0
}

/// [`hash_gemini_content`], and whether it hashed the exact text.
fn hash_gemini_content_exact(c: &crate::api::gemini::GeminiContent) -> (String, bool) {
    let mut hasher = Sha256::new();
    hasher.update(c.role.as_deref().unwrap_or("user").as_bytes());
    hasher.update(b"|");
    let mut parts_value = serde_json::to_value(&c.parts).unwrap_or_default();
    let dropped = canonicalize_content_value(&mut parts_value);
    let parts_json = serde_json::to_string(&parts_value).unwrap_or_default();
    hasher.update(parts_json.as_bytes());
    (hex::encode(hasher.finalize()), !dropped)
}

/// Extract the first meaningful user prompt text from ChatCompletions messages.
/// Returns the text from the first user-role message, truncated to `MAX_PROMPT_PREVIEW_CHARS`.
/// Iterates forward so that every turn's audit record captures the session-opening prompt
/// (since each request carries the full conversation history).
fn extract_user_prompt_chat(messages: &[Message]) -> Option<String> {
    messages
        .iter()
        .filter(|m| m.role == "user")
        .find_map(|m| match &m.content {
            Some(MessageContent::Text(text)) => title_prompt(text),
            // The first meaningful text part, forward.
            Some(MessageContent::Parts(parts)) => parts.iter().find_map(|part| match part {
                crate::api::domain::ContentPart::Text { text, .. } => title_prompt(text),
                _ => None,
            }),
            None => None,
        })
}

/// Extract the first meaningful user prompt from a Responses `input`, forward
/// like the other protocols, so every turn's record names the prompt that
/// opened the session. An item's `content` is a string or a list of parts
/// (`input_text` — how Codex sends every message); a message carrying only
/// client-injected context is skipped.
fn extract_user_prompt_responses(input: &ResponseInput) -> Option<String> {
    match input {
        ResponseInput::Text(text) => title_prompt(text),
        ResponseInput::Messages(msgs) => msgs
            .iter()
            .filter(|m| m.role == "user")
            .find_map(|m| match &m.content {
                MessageContent::Text(text) => title_prompt(text),
                // An `input_text` part is not a Chat part, so it parses as
                // `Unknown`; its text is still the prompt.
                MessageContent::Parts(parts) => parts
                    .iter()
                    .filter_map(|p| match p {
                        crate::api::domain::ContentPart::Text { text, .. } => Some(text.as_str()),
                        crate::api::domain::ContentPart::Unknown(v) => {
                            v.get("text").and_then(|t| t.as_str())
                        }
                        _ => None,
                    })
                    .find_map(title_prompt),
            }),
        ResponseInput::Raw(items) => items
            .iter()
            .filter(|v| v.get("role").and_then(|r| r.as_str()) == Some("user"))
            .find_map(|v| match v.get("content") {
                Some(serde_json::Value::String(text)) => title_prompt(text),
                Some(serde_json::Value::Array(parts)) => parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                    .find_map(title_prompt),
                _ => None,
            }),
    }
}

/// Extract the first meaningful user prompt text from Anthropic messages.
/// Iterates forward so that every turn's audit record captures the session-opening prompt
/// (since each request carries the full conversation history).
fn extract_user_prompt_anthropic(messages: &[AnthropicMessage]) -> Option<String> {
    messages
        .iter()
        .filter(|m| m.role == "user")
        .find_map(|m| match &m.content {
            AnthropicContent::Text(text) => title_prompt(text),
            // The first meaningful text block, forward.
            AnthropicContent::Blocks(blocks) => blocks.iter().find_map(|block| match block {
                ContentBlock::Text { text, .. } => title_prompt(text),
                _ => None,
            }),
        })
}

/// Framework-injected text blocks, by the tag that opens them. A block is
/// transient metadata — it appears in one turn and is gone the next — so the
/// session-link hashes leave it out (a string inline; an array part only when
/// the whole part starts with one, [`is_volatile_text_part`]), inbound PII
/// screening skips it, and the session view shows it as a collapsed card
/// beside the prose.
///
/// A tag opens a block only as [`split_volatile_blocks`] defines one: at the
/// start of a line, through its matching close. An entry ending in `>` is one
/// tag; any other names a family (`<command-name>`, `<command-message>`, …).
///
/// Single source of truth: add one line here (and its [`VolatileLabel`]) to
/// teach every protocol hasher, the PII screen and the session view about a
/// new transient.
const VOLATILE_TAG_PREFIXES: &[(&str, VolatileLabel)] = &[
    ("<system-reminder>", VolatileLabel::SystemReminder),         // OpenCode plan↔build + Claude Code
    ("<available-deferred-tools>", VolatileLabel::DeferredTools), // Claude Code deferred-tool churn
    ("<session_context>", VolatileLabel::SessionContext),         // Gemini CLI per-session environment context
    ("<local-command-", VolatileLabel::LocalCommand),             // Claude Code local command echoes
    ("<command-", VolatileLabel::Command),                        // Claude Code /command echoes
];

/// Prefixes of a whole text a client injects with no closing form. Hashing
/// alone reads them: a text part or message starting with one is left out of
/// the session-link hashes. They are not blocks — the session view, the
/// questions and the PII screen read such a text as the message it is.
const BRACKET_PREFIXES: &[&str] = &[
    "[SUGGESTION MODE", // Claude Code inline suggestions
    "[SYSTEM",          // Generic system-injected prefix
];

/// True iff `text` begins with a volatile block — its first line (after any
/// indent) opens one, as [`split_volatile_blocks`] reads it — or, untrimmed,
/// with a bracket-form prefix. A text that starts with an opening tag it
/// never closes is a text *about* the tag, not an injection.
pub(crate) fn starts_with_volatile_tag(text: &str) -> bool {
    if BRACKET_PREFIXES.iter().any(|p| text.starts_with(p)) {
        return true;
    }
    // The scanner's first-line rule, read without scanning the rest: the
    // opener after the indent, closed by the first matching close after it.
    let at = text.len() - text.trim_start_matches([' ', '\t']).len();
    opener_at(text, at).is_some_and(|(name, _)| text[at + name.len() + 2..].contains(&format!("</{name}>")))
}

/// Which family a volatile block belongs to. Serialized on the session
/// conversation's `framework_reminder` event, where the console names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VolatileLabel {
    /// `<system-reminder>…</system-reminder>` — OpenCode plan↔build +
    /// Claude Code framework reminders.
    SystemReminder,
    /// `<available-deferred-tools>…</available-deferred-tools>` —
    /// Claude Code deferred-tool inventory churn.
    DeferredTools,
    /// `<local-command-*>…</local-command-*>` — Claude Code local
    /// command echoes (e.g. `<local-command-stdout>…`).
    LocalCommand,
    /// `<command-*>…</command-*>` — Claude Code slash-command echoes.
    Command,
    /// `<session_context>…</session_context>` — Gemini CLI's per-session
    /// environment context (date, OS, workspace dirs, directory tree).
    SessionContext,
    /// A whole text ([`client_text_label`]): where the client runs.
    Environment,
    /// A whole text: the project's instructions file.
    ProjectInstructions,
    /// A whole text: what the client remembers of earlier conversations.
    Memory,
    /// A whole text: the client asks for a summary to compact with.
    CompactionRequest,
    /// A whole text: the summary a compacted conversation continues with.
    CompactionSummary,
}

/// One segment of a text that has been scanned for volatile framework
/// blocks. [`split_volatile_blocks`] emits these in document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolatileSegment {
    /// Text that is not a volatile block. Never empty.
    Prose(String),
    /// A full framework-injected block — `raw` includes the opening and
    /// closing tag so downstream renderers can surface the exact bytes
    /// that were injected (matches the "nothing is silently discarded"
    /// contract).
    Volatile { label: VolatileLabel, raw: String },
}

/// One volatile block of a text: `start..end` is the opening tag through its
/// close, `line` the start of its line's indent (`start` when none); `resume`
/// is where the text continues, past the whitespace (spaces, tabs, `\r`,
/// `\n`) that follows the close.
struct VolatileBlock {
    line: usize,
    start: usize,
    end: usize,
    resume: usize,
    label: VolatileLabel,
}

/// The tag name at `from`: a non-empty run of `[A-Za-z0-9_-]` followed by `>`.
fn tag_name(text: &str, from: usize) -> Option<&str> {
    let rest = text.get(from..)?;
    let len = rest.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')).count();
    (len > 0 && rest.as_bytes().get(len) == Some(&b'>')).then(|| &rest[..len])
}

/// The family of the XML-form tag `name` (without its brackets), if it is one.
fn xml_label(name: &str) -> Option<VolatileLabel> {
    VOLATILE_TAG_PREFIXES.iter().find_map(|(prefix, label)| {
        let body = prefix.strip_prefix('<')?;
        let is = match body.strip_suffix('>') {
            Some(tag) => name == tag,
            None => name.len() > body.len() && name.starts_with(body),
        };
        is.then_some(*label)
    })
}

/// The volatile opening tag at byte `at`, if one is there: its name and family.
fn opener_at(text: &str, at: usize) -> Option<(&str, VolatileLabel)> {
    if text.as_bytes().get(at) != Some(&b'<') {
        return None;
    }
    let name = tag_name(text, at + 1)?;
    Some((name, xml_label(name)?))
}

/// Every volatile block of `text`, in order.
///
/// A block opens at the start of a line — the text's start, or after a `\n`
/// and any spaces or tabs — or directly where the previous block's `resume`
/// lands, and runs to the first matching close after its opening tag. An
/// opening tag anywhere else, or one never closed, is prose: a text that
/// *mentions* a tag (a system prompt describing `<system-reminder>` blocks)
/// would otherwise lose everything after the mention. Nested tags resolve
/// outermost first — the inner tag is part of the outer block. The closing
/// tags are indexed once, so the scan is linear in the text whatever it holds
/// (a text of many unclosed openers costs no search per opener).
fn volatile_blocks(text: &str) -> Vec<VolatileBlock> {
    let mut blocks = Vec::new();
    if !text.contains('<') {
        return blocks;
    }
    let mut closes: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    for (at, _) in text.match_indices("</") {
        if let Some(name) = tag_name(text, at + 2)
            && xml_label(name).is_some()
        {
            closes.entry(name).or_default().push(at);
        }
    }
    if closes.is_empty() {
        return blocks;
    }
    let bytes = text.as_bytes();
    let skip = |from: usize, ws: &[u8]| from + bytes[from..].iter().take_while(|b| ws.contains(b)).count();
    let mut line = 0usize;
    loop {
        let at = skip(line, b" \t");
        let block = opener_at(text, at).and_then(|(name, label)| {
                let starts = closes.get(name)?;
                let open_end = at + name.len() + 2;
                let close = *starts.get(starts.partition_point(|&s| s < open_end))?;
                Some((close + name.len() + 3, label))
            });
        if let Some((end, label)) = block {
            let resume = skip(end, b" \t\r\n");
            blocks.push(VolatileBlock { line, start: at, end, resume, label });
            line = resume;
            continue;
        }
        match bytes[at..].iter().position(|&b| b == b'\n') {
            Some(nl) => line = at + nl + 1,
            None => break,
        }
    }
    blocks
}

/// Split `text` into its prose and its volatile blocks (see
/// [`volatile_blocks`] for what a block is), in document order. Prose
/// segments are the spans between and outside the blocks, minus a block
/// line's indent and the whitespace right after each block's close.
pub fn split_volatile_blocks(text: &str) -> Vec<VolatileSegment> {
    split_volatile_blocks_at(text).into_iter().map(|(_, segment)| segment).collect()
}

/// [`split_volatile_blocks`], each segment with the byte it starts at in `text`.
pub fn split_volatile_blocks_at(text: &str) -> Vec<(usize, VolatileSegment)> {
    let mut segments = Vec::new();
    let mut cursor = 0usize;
    for block in volatile_blocks(text) {
        if block.line > cursor {
            segments.push((cursor, VolatileSegment::Prose(text[cursor..block.line].to_string())));
        }
        segments.push((
            block.start,
            VolatileSegment::Volatile { label: block.label, raw: text[block.start..block.end].to_string() },
        ));
        cursor = block.resume;
    }
    if cursor < text.len() {
        segments.push((cursor, VolatileSegment::Prose(text[cursor..].to_string())));
    }
    segments
}

/// Byte ranges in `text` occupied by framework-injected volatile blocks
/// (`<system-reminder>…</system-reminder>`, `<command-…>`, …). Offsets are
/// over the **original** `text` (no whitespace trimming), so callers can
/// exclude injected context from a scan while keeping in-place byte/char
/// offsets aligned with the unmodified message — e.g. inbound PII, which must
/// flag only the user's own prose yet still redact over the full content.
/// Bracket-form prefixes (`[SYSTEM`, `[SUGGESTION MODE`) have no closing form
/// and are not split into `Volatile` segments, so they are not reported here.
pub fn volatile_byte_spans(text: &str) -> Vec<(usize, usize)> {
    volatile_blocks(text).into_iter().map(|b| (b.start, b.end)).collect()
}

/// `text` without its volatile blocks (see [`split_volatile_blocks`]): the
/// session-link hash input, so a transient injection does not fragment a
/// session: the prose segments of [`split_volatile_blocks`], joined. Hashing
/// only — a renderer splits the text and shows the blocks, never drops them.
/// Bracket-form prefixes have no closing form and are never inline-stripped —
/// a whole text part starting with one is dropped via
/// [`is_volatile_text_part`] in [`canonicalize_content_value`].
fn strip_volatile_inline(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for block in volatile_blocks(text) {
        out.push_str(&text[cursor..block.line]);
        cursor = block.resume;
    }
    out.push_str(&text[cursor..]);
    out
}

/// The user's own prose in `text`, a string of a message as sent: `None` when
/// the whole text is context a client injects (a volatile block or bracket
/// prefix at its start, an [`INJECTED_CONTEXT_PREFIXES`] text, leading
/// whitespace aside), else `text` without its volatile blocks and its
/// [`CONTEXT_BLOCK_TAGS`] blocks. What an opening is fingerprinted by: the
/// context a client repeats in every conversation (its instructions file, its
/// reminders) is no quote of another conversation.
pub fn own_prose(text: &str) -> Option<String> {
    let lead = text.trim_start();
    if INJECTED_CONTEXT_PREFIXES.iter().any(|(p, _)| lead.starts_with(p))
        || BRACKET_PREFIXES.iter().any(|p| lead.starts_with(p))
    {
        return None;
    }
    let prose = strip_volatile_inline(text);
    Some(match strip_context_blocks(&prose) {
        std::borrow::Cow::Borrowed(_) => prose,
        std::borrow::Cow::Owned(stripped) => stripped,
    })
}

/// True iff `part` is a volatile text element. Accepts two shapes:
///   - Tagged text part: `{type:"text", text:"<volatile-tag>…"}` —
///     used by Chat Completions (`ContentPart::Text`), Anthropic
///     (`ContentBlock::Text`), and Responses API.
///   - Bare text part: `{text:"<volatile-tag>…"}` with no other fields —
///     used by Gemini (`GeminiPart::Text`, which serializes untagged).
///
/// The `ContentPart::Unknown` / `ContentBlock::Unknown` catch-alls must
/// survive this check: they are distinguished by having fields other
/// than `text` (e.g. `role`, or a non-`text` `type`). The single-field
/// `{text:"..."}` check intentionally does NOT match `ThoughtText`
/// (`{thought, text, thoughtSignature?}`) which has additional keys.
pub(crate) fn is_volatile_text_part(part: &serde_json::Value) -> bool {
    let Some(obj) = part.as_object() else { return false };
    let is_tagged_text = obj.get("type").and_then(|t| t.as_str()) == Some("text");
    let is_bare_text = obj.len() == 1 && obj.contains_key("text");
    if !is_tagged_text && !is_bare_text {
        return false;
    }
    obj.get("text")
        .and_then(|t| t.as_str())
        .is_some_and(starts_with_volatile_tag)
}

/// Canonicalize a content-field value in place for hashing.
///
///   - `Value::String`: inline-strip via `strip_volatile_inline`.
///   - `Value::Array`: retain only non-volatile text parts (see
///     [`is_volatile_text_part`]); non-text parts (image_url,
///     input_audio, tool_use, tool_result, document, functionCall,
///     functionResponse, unknown) pass through untouched. If exactly
///     one element remains and that element is a pure text part (either
///     tagged `{type:"text", text:T}` with no other keys, or bare
///     `{text:T}`), collapse the array to `Value::String(T)` so the
///     same prose hashes identically whether the client wraps it in an
///     array or sends it as a plain string. Required because some
///     frameworks (e.g. OpenCode) send prose as a multi-part array on
///     one turn (inserting a transient reminder block) and as a plain
///     string on the next — after reminder removal, the two must
///     collapse to the same canonical form for prefix matching to
///     succeed.
///   - Any other shape: no-op.
///
/// Returns whether it dropped text — a volatile part or span — so a caller
/// can tell a hash of the canonical form from one of the exact text.
pub(crate) fn canonicalize_content_value(v: &mut serde_json::Value) -> bool {
    match v {
        serde_json::Value::String(s) => {
            let stripped = strip_volatile_inline(s);
            if stripped != *s {
                *s = stripped;
                return true;
            }
            false
        }
        serde_json::Value::Array(arr) => {
            let before = arr.len();
            arr.retain(|part| !is_volatile_text_part(part));
            let dropped = arr.len() != before;
            if let Some(text) = sole_text_part(arr) {
                *v = serde_json::Value::String(text);
            }
            dropped
        }
        _ => false,
    }
}

/// If `arr` contains exactly one element and that element is a tagged
/// text part `{type:"text", text:T}` with no other keys, return the
/// text. Otherwise `None`. Non-text parts, tagged-text with extra keys
/// (cache_control already stripped earlier), multi-part arrays, and
/// untagged bare `{text:T}` parts keep their array form.
///
/// Why tagged-only: the collapse makes Chat/Anthropic/Responses tagged
/// `[{type:"text", text:"X"}]` hash identically to their plain-string
/// `"X"` form — required because OpenCode sends the Parts form on
/// turns carrying a transient `<system-reminder>` part (which strips
/// away, leaving the tagged single-part shape) and plain-string on
/// turns without. Gemini's untagged `{text}` shape has no plain-string
/// counterpart (Gemini content is always `parts:[…]`), so collapsing
/// it would only create a cross-protocol hash collision with
/// Anthropic's `Text("X")` → both would reduce to `user|"X"` and the
/// one stored first would clobber the other on
/// `conversation_messages` UPSERT (PK is `(hash, tenant_id)` with
/// `ON CONFLICT DO NOTHING`), breaking session view rendering.
fn sole_text_part(arr: &[serde_json::Value]) -> Option<String> {
    let [only] = arr else { return None };
    let obj = only.as_object()?;
    if obj.len() != 2 || obj.get("type").and_then(|t| t.as_str()) != Some("text") {
        return None;
    }
    obj.get("text").and_then(|t| t.as_str()).map(str::to_owned)
}

/// Canonicalize the named field (`content` for messages, `parts` for
/// Gemini) of an object Value in place. No-op when `v` is not an object
/// or the field is absent. Other keys (including `#[serde(flatten)]`
/// extras like `tool_calls`) pass through untouched.
fn canonicalize_in_place(v: &mut serde_json::Value, field: &str) -> bool {
    let Some(obj) = v.as_object_mut() else { return false };
    obj.get_mut(field).is_some_and(canonicalize_content_value)
}

/// Thin wrapper for message-shaped items ({role, content, …}).
/// TODO(future): normalize `"hello"` ≡ `[{type:"text", text:"hello"}]`
/// across protocols if fragmentation ever surfaces from the mismatch.
fn canonicalize_message_value(mut v: serde_json::Value) -> (serde_json::Value, bool) {
    let dropped = canonicalize_in_place(&mut v, "content");
    (v, dropped)
}

/// Check if a text block looks like injected system/tool content rather than real user input.
/// Used for first-user-prompt extraction (where empty = "not a real prompt").
fn is_injected_content(text: &str) -> bool {
    text.is_empty()
        || starts_with_volatile_tag(text)
        || INJECTED_CONTEXT_PREFIXES.iter().any(|(p, _)| text.starts_with(p))
}

/// Context a client injects as a user message that is not the user's prompt,
/// yet is NOT volatile: it holds still within a session, so it stays in the
/// session hashes (unlike [`VOLATILE_TAG_PREFIXES`]) and is only kept out of
/// the prompt a session is titled by and its opening ([`own_prose`]).
///
/// Each with the family the session view shows it under ([`client_text_label`]);
/// `None` for an opening a person can type too, which stays a message there.
const INJECTED_CONTEXT_PREFIXES: &[(&str, Option<VolatileLabel>)] = &[
    ("<environment_context>", Some(VolatileLabel::Environment)),    // Codex: working directory, shell, date
    ("# AGENTS.md instructions", Some(VolatileLabel::ProjectInstructions)), // Codex: the repository's AGENTS.md, as a user message
    // Qwen Code: its memory index, a part before the prompt (its header line, then the block).
    // Its body is a framework block, which the session view shows as one.
    ("Current memory catalog (full snapshot; supersedes all earlier memory catalogs):\n<system-reminder>", None),
    // Qwen Code: the memories it recalls for this request, a part before the prompt — the text of
    // earlier answers, so no quote of them. One header per recall mode (legacy, then tree).
    ("## Relevant memory\n\nUse the following memories only when they are directly relevant to the current request.", Some(VolatileLabel::Memory)),
    ("## Complete memory tree\n\nThis is the latest ", Some(VolatileLabel::Memory)),
    ("## Memory focus for this turn\n\nThe paths below are the query-relevant subtree for this turn.", Some(VolatileLabel::Memory)),
    // FreeHand: its notes to the model (the per-turn status line among them), a message of their own.
    ("[harness] ", None),
    // FreeHand: the call that names a conversation, quoting its prompt and the start of its answer.
    ("The person wrote:\n", None),
];

/// How Codex asks the model for the summary a compaction continues with (its
/// `prompts/templates/compact/prompt.md`). Not claimed: a prompt the developer
/// configured instead.
const COMPACTION_REQUEST: &str = "You are performing a CONTEXT CHECKPOINT COMPACTION.";

/// What Codex writes before that summary in the message it hands to the next
/// model, after the user's earlier messages (`summary_prefix.md`).
pub(crate) const COMPACTION_HANDOFF: &str =
    "Another language model started to solve this problem and produced a summary of its thinking process.";

/// The family of a whole text of a `user` message that its client wrote, not
/// the person: context it injects ([`INJECTED_CONTEXT_PREFIXES`]), or its own
/// compaction. For the session view alone — such a text stays in the session
/// hashes, and the summary is what a continued conversation is linked by.
///
/// A block that closes with a tag must end the text: words after it, or a
/// message that only begins like one, are the person's, and the text stays theirs.
/// Nor is a text that holds a framework block ([`split_volatile_blocks_at`])
/// labelled: it is shown split, the block apart.
pub fn client_text_label(text: &str) -> Option<VolatileLabel> {
    let lead = text.trim();
    let whole = |label: &VolatileLabel| match label {
        VolatileLabel::Environment => lead.ends_with("</environment_context>"),
        VolatileLabel::ProjectInstructions => lead.ends_with("</INSTRUCTIONS>"),
        _ => true,
    };
    INJECTED_CONTEXT_PREFIXES
        .iter()
        .copied()
        .chain([
            (COMPACTION_REQUEST, Some(VolatileLabel::CompactionRequest)),
            (COMPACTION_HANDOFF, Some(VolatileLabel::CompactionSummary)),
        ])
        .find_map(|(prefix, label)| label.filter(|_| lead.starts_with(prefix)))
        .filter(whole)
        .filter(|_| !split_volatile_blocks_at(text).iter().any(|(_, s)| matches!(s, VolatileSegment::Volatile { .. })))
}

/// Context a client puts before or after the user's own text, or sends as a
/// text of its own, as a block that opens at the start of a line and closes
/// with its tag. Like [`INJECTED_CONTEXT_PREFIXES`] it stays in the session
/// hashes and is only kept out of the title and the opening
/// ([`strip_context_blocks`]); the text around it is kept.
const CONTEXT_BLOCK_TAGS: &[(&str, &str)] = &[
    ("<turn-context>", "</turn-context>"), // Goose: the time and working directory, after every user message
    ("<system_reminder>", "</system_reminder>"), // Crush: its todo-list reminder, a user message of its own
    // FreeHand: its environment, then the instructions files, before the first prompt — its own
    // shape, never a bare `<context>` a user wraps a paste in; closed by a line starting with
    // `</context>` (an instructions file holding one ends it there, as FreeHand's own reader does).
    ("<context>\n<environment>", "\n</context>"),
];

/// `text` without its [`CONTEXT_BLOCK_TAGS`] blocks: each from an opening tag
/// at the start of a line of what is kept (spaces and tabs before it allowed)
/// through its first close; an opening never closed is kept, as prose (and
/// its tag is looked for no further: no close follows a later one). One pass over
/// the text as it came, the earliest opening first — a block inside another
/// goes with it, and a removal never joins its neighbours into an opening or
/// a close the text did not hold. Borrowed when nothing is removed.
fn strip_context_blocks(text: &str) -> std::borrow::Cow<'_, str> {
    if !CONTEXT_BLOCK_TAGS.iter().any(|(open, _)| text.contains(open)) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let (mut cursor, mut from) = (0, 0);
    // Each tag's next opening at or after `from`, searched again only once
    // `from` passed it — every tag's openings are walked once, so the pass
    // stays linear; `None`: no opening of it is left to take (or it was
    // found unclosed: no close follows a later one either).
    let mut ahead: Vec<Option<usize>> = CONTEXT_BLOCK_TAGS.iter().map(|(open, _)| text.find(open)).collect();
    loop {
        for (slot, &(open, _)) in ahead.iter_mut().zip(CONTEXT_BLOCK_TAGS) {
            if let Some(at) = *slot
                && at < from
            {
                *slot = text[from..].find(open).map(|f| from + f);
            }
        }
        let Some((i, at)) = ahead.iter().enumerate().filter_map(|(i, a)| a.map(|at| (i, at))).min_by_key(|&(_, at)| at) else {
            break;
        };
        let (open, close) = CONTEXT_BLOCK_TAGS[i];
        let before = text[cursor..at].trim_end_matches([' ', '\t']);
        let line_start = if before.is_empty() {
            let kept = out.trim_end_matches([' ', '\t']);
            kept.is_empty() || kept.ends_with('\n')
        } else {
            before.ends_with('\n')
        };
        if !line_start {
            ahead[i] = text[at + open.len()..].find(open).map(|f| at + open.len() + f);
            continue;
        }
        let Some(end) = text[at..].find(close) else {
            ahead[i] = None;
            continue;
        };
        out.push_str(&text[cursor..at]);
        cursor = at + end + close.len();
        from = cursor;
    }
    if cursor == 0 {
        return std::borrow::Cow::Borrowed(text);
    }
    out.push_str(&text[cursor..]);
    std::borrow::Cow::Owned(out)
}

/// The prompt a session is titled by, from one text of a user message: `None`
/// when it is empty or context a client injects ([`is_injected_content`]),
/// else the text without its context blocks, truncated.
fn title_prompt(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() || is_injected_content(t) {
        return None;
    }
    let own = strip_context_blocks(t);
    let own = own.trim();
    (!own.is_empty()).then(|| truncate_prompt(own))
}

/// Detect volatile metadata blocks that change between turns without
/// representing actual conversation content. These are excluded from
/// session detection hashes; the stored message keeps them.
///
/// A whole message is volatile when it is a single text block whose
/// content begins with a volatile block ([`starts_with_volatile_tag`]). Example:
/// Claude Code injects a standalone `<available-deferred-tools>`
/// message listing unloaded tools; the list churns across turns.
fn is_volatile_for_hashing(msg: &AnthropicMessage) -> bool {
    match &msg.content {
        AnthropicContent::Text(t) => starts_with_volatile_tag(t),
        AnthropicContent::Blocks(blocks) => {
            blocks.len() == 1
                && matches!(&blocks[0], ContentBlock::Text { text, .. }
                    if starts_with_volatile_tag(text))
        }
    }
}

/// ChatCompletions variant of volatile detection.
fn is_volatile_for_hashing_chat(msg: &Message) -> bool {
    match &msg.content {
        Some(MessageContent::Text(t)) => starts_with_volatile_tag(t),
        _ => false,
    }
}

/// Truncate a prompt to approximately 200 characters (UTF-8 safe).
/// Extract plain text from a MessageContent, joining text parts.
fn extract_text_from_message_content(content: &crate::api::domain::MessageContent) -> String {
    use crate::api::domain::{ContentPart, MessageContent};
    match content {
        MessageContent::Text(s) => s.clone(),
        MessageContent::Parts(parts) => {
            let texts: Vec<&str> = parts.iter().filter_map(|p| match p {
                ContentPart::Text { text, .. } => Some(text.as_str()),
                _ => None,
            }).collect();
            texts.join(" ")
        }
    }
}

fn truncate_prompt(text: &str) -> String {
    crate::proxy::truncate_with_marker(text, MAX_PROMPT_PREVIEW_CHARS)
}

/// A role whose messages make up a history's leading system run.
fn is_system_role(role: &str) -> bool {
    role == "system" || role == "developer"
}

/// The Chat Completions system prompt: the leading run of `system`/`developer`
/// messages, concatenated. Mirrors `DomainRequest::from_chat_completions` — a
/// `system`/`developer` message *after* conversational content is in-array
/// system content (rendered as its own message), not the prompt. Single source
/// of truth for both the capture path (`conversation_turns.system_prompt`) and
/// the transform-diff path (`injected_system_prompt`) so they cannot drift.
fn chat_system_prompt(messages: &[Message]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for m in messages {
        if m.role != "system" && m.role != "developer" {
            break;
        }
        let text = m
            .content
            .as_ref()
            .map(extract_text_from_message_content)
            .unwrap_or_default();
        if !text.is_empty() {
            parts.push(text);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n\n"))
    }
}

/// Serialize a slice of typed messages once each, returning per-element JSON
/// strings 1:1 aligned with the slice. Walking the typed struct skips the
/// intermediate `Value`-tree dispatch the audit buffer would otherwise pay for
/// every message. Serialization of a just-deserialized message is infallible
/// in practice; a failing element stores `"null"` so index alignment with the
/// message hashes is preserved (a visible placeholder, never a silent drop).
/// Each string is kept in an allocation of its own length
/// ([`crate::memory_budget::exact_string`]): the audit record holds them until
/// the outbox stores them, inside the request's share, which counts lengths.
fn pre_serialize<T: serde::Serialize>(items: &[T]) -> Vec<String> {
    items
        .iter()
        .map(|m| crate::memory_budget::exact_string(serde_json::to_string(m).unwrap_or_else(|_| "null".to_string())))
        .collect()
}

/// Whether a content part (as a raw JSON value) has a shape the media
/// strip/scan pass (`strip_media_from_messages`) could match: a Gemini
/// `inlineData` part, a `type` in the media block set, or a tool result whose
/// nested parts hold one. Keep the `type` list identical to the match arms of
/// `strip_media_parts`.
fn value_part_may_be_media(part: &serde_json::Value) -> bool {
    if part.get("inlineData").is_some() {
        return true;
    }
    let nested = match part.get("type").and_then(|t| t.as_str()) {
        Some("tool_result") => part.get("content"),
        _ => part.get("functionResponse").and_then(|f| f.get("parts")),
    };
    if let Some(inner) = nested.and_then(|n| n.as_array()) {
        return inner.iter().any(value_part_may_be_media);
    }
    matches!(
        part.get("type").and_then(|t| t.as_str()),
        Some("image" | "image_url" | "input_image" | "computer_screenshot" | "document" | "input_audio" | "video_url" | "input_file" | "file")
    )
}

/// A Responses `computer_call_output`'s `output`: one screenshot object, where
/// every other tool result has a string or an array of parts.
pub(crate) fn computer_screenshot_output(msg: &serde_json::Value) -> Option<&serde_json::Value> {
    if msg.get("type").and_then(|t| t.as_str()) != Some("computer_call_output") {
        return None;
    }
    msg.get("output").filter(|o| o.get("type").and_then(|t| t.as_str()) == Some("computer_screenshot"))
}

use crate::api::domain_request::split_data_uri;

/// Whether a raw JSON message could contain media: walks the same
/// `content`/`parts`/`output` arrays and screenshot `strip_media_inner` walks,
/// testing each part with [`value_part_may_be_media`].
fn value_message_may_have_media(msg: &serde_json::Value) -> bool {
    computer_screenshot_output(msg).is_some()
        || ["content", "parts", "output"]
            .iter()
            .filter_map(|key| msg.get(key).and_then(|c| c.as_array()))
            .any(|arr| arr.iter().any(value_part_may_be_media))
}

/// Media probe over typed ChatCompletions/Responses content parts.
fn content_part_may_be_media(part: &crate::api::domain::ContentPart) -> bool {
    use crate::api::domain::ContentPart;
    match part {
        ContentPart::Text { .. } => false,
        ContentPart::ImageUrl { .. } | ContentPart::InputAudio { .. } => true,
        // Unrecognized part — decide from its raw shape, exactly as the
        // strip pass will see it.
        ContentPart::Unknown(v) => value_part_may_be_media(v),
    }
}

fn message_content_may_have_media(content: &MessageContent) -> bool {
    match content {
        // A plain-string content serializes as a string, which the media
        // pass skips (it only walks part arrays).
        MessageContent::Text(_) => false,
        MessageContent::Parts(parts) => parts.iter().any(content_part_may_be_media),
    }
}

/// The media pass also walks a top-level `parts` array. On typed messages with a `#[serde(flatten)] extra` map
/// (Chat `Message`, `ResponseInputMessage`), an unknown `parts` key
/// round-trips through `extra` into the serialized form, so the probe must
/// inspect it too.
fn extra_parts_may_be_media(
    extra: &std::collections::BTreeMap<String, serde_json::Value>,
) -> bool {
    extra
        .get("parts")
        .and_then(|p| p.as_array())
        .is_some_and(|arr| arr.iter().any(value_part_may_be_media))
}

fn chat_may_have_media(messages: &[Message]) -> bool {
    messages.iter().any(|m| {
        m.content
            .as_ref()
            .is_some_and(message_content_may_have_media)
            || extra_parts_may_be_media(&m.extra)
    })
}

fn anthropic_may_have_media(messages: &[AnthropicMessage]) -> bool {
    messages.iter().any(|m| match &m.content {
        AnthropicContent::Text(_) => false,
        AnthropicContent::Blocks(blocks) => blocks.iter().any(|b| match b {
            ContentBlock::Image { .. } | ContentBlock::Document { .. } => true,
            ContentBlock::ToolResult { content: Some(ToolResultContent::Blocks(inner)), .. } => {
                inner.iter().any(|b| match b {
                    ToolResultBlock::Image { .. } | ToolResultBlock::Document { .. } => true,
                    ToolResultBlock::Text { .. } => false,
                    ToolResultBlock::Unknown(v) => value_part_may_be_media(v),
                })
            }
            ContentBlock::Text { .. }
            | ContentBlock::ToolUse { .. }
            | ContentBlock::ToolResult { .. }
            | ContentBlock::Thinking { .. } => false,
            ContentBlock::Unknown(v) => value_part_may_be_media(v),
        }),
    })
}

fn gemini_may_have_media(contents: &[crate::api::gemini::GeminiContent]) -> bool {
    use crate::api::gemini::GeminiPart;
    contents.iter().any(|c| {
        c.parts.iter().any(|p| match p {
            GeminiPart::InlineData { .. } => true,
            GeminiPart::FunctionResponse { function_response } => {
                function_response.parts.iter().any(value_part_may_be_media)
            }
            GeminiPart::ThoughtText { .. }
            | GeminiPart::FunctionCall { .. }
            // `fileData` is a URI reference, not inline bytes — the media
            // pass has no arm for it.
            | GeminiPart::FileData { .. }
            | GeminiPart::Text { .. } => false,
            GeminiPart::Unknown(v) => value_part_may_be_media(v),
        })
    })
}

/// A Responses input item as [`leading_instructions`] reads it: its `type`,
/// its role and its text parts.
type InputItemView<'a> = (Option<&'a serde_json::Value>, Option<&'a str>, Vec<&'a str>);

/// The text of a Responses input's leading `system` and `developer`
/// messages — none past the first item that is not one (another role, or an
/// item of another type); a message's parts joined by a space and messages by
/// a blank line, empty ones left out, as a Chat system prompt is. Read in
/// place, and only up to what the prompt tier reads
/// ([`crate::middleware::attribution::SYSTEM_PROMPT_MATCH_WINDOW_CHARS`]).
fn leading_instructions(input: &ResponseInput) -> Option<String> {
    use crate::middleware::attribution::SYSTEM_PROMPT_MATCH_WINDOW_CHARS as WINDOW;
    let instructing = |kind: Option<&serde_json::Value>, role: Option<&str>| {
        kind.is_none_or(|t| t == "message") && role.is_some_and(|r| matches!(r, "system" | "developer"))
    };
    let items: Box<dyn Iterator<Item = InputItemView<'_>> + '_> = match input {
        ResponseInput::Text(_) => Box::new(std::iter::empty()),
        ResponseInput::Messages(msgs) => Box::new(msgs.iter().map(|m| {
            let parts = match &m.content {
                MessageContent::Text(text) => vec![text.as_str()],
                MessageContent::Parts(parts) => parts
                    .iter()
                    .filter_map(|p| match p {
                        crate::api::domain::ContentPart::Text { text, .. } => Some(text.as_str()),
                        crate::api::domain::ContentPart::Unknown(v) => v.get("text").and_then(|t| t.as_str()),
                        _ => None,
                    })
                    .collect(),
            };
            (m.extra.get("type"), Some(m.role.as_str()), parts)
        })),
        ResponseInput::Raw(items) => Box::new(items.iter().map(|item| {
            let parts = match item.get("content") {
                Some(serde_json::Value::String(text)) => vec![text.as_str()],
                Some(serde_json::Value::Array(parts)) => parts.iter().filter_map(|p| p.get("text").and_then(|t| t.as_str())).collect(),
                _ => Vec::new(),
            };
            (item.get("type"), item.get("role").and_then(|r| r.as_str()), parts)
        })),
    };
    let mut out = String::new();
    for (kind, role, parts) in items {
        if !instructing(kind, role) || out.len() >= WINDOW * 4 {
            break;
        }
        let text = parts.into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ");
        if !text.is_empty() {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&text);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Extract content from a request before transforms are applied.
/// `body_size` is the raw HTTP body length (avoids re-serializing just to measure size).
pub fn extract_request_content(api_request: &ApiRequest, body_size: usize) -> RequestContent {
    match api_request {
        ApiRequest::ChatCompletions(req) => {
            let messages_json = pre_serialize(&req.messages);
            let media_scan_needed = chat_may_have_media(&req.messages);
            let (message_hashes, exact): (Vec<String>, Vec<bool>) =
                req.messages.iter().map(hash_message_exact).unzip();
            let request_size_bytes = body_size;

            // System prompt = leading `system`/`developer` run (see
            // `chat_system_prompt`). Keeps `conversation_turns.system_prompt`
            // in lockstep with the `build_events` render of the stored messages.
            let system_prompt = chat_system_prompt(&req.messages);

            // Session hashes: non-volatile messages only — reuse already-computed hashes.
            let session_hashes: Vec<LinkHash> = req
                .messages
                .iter()
                .enumerate()
                .filter(|(_, msg)| !is_volatile_for_hashing_chat(msg))
                .map(|(i, _)| LinkHash::of(&message_hashes[i]))
                .collect();
            let opening = fingerprint::opening_of(
                &messages_json,
                req.messages
                    .iter()
                    .enumerate()
                    .skip_while(|(_, msg)| is_system_role(&msg.role))
                    .filter(|(_, msg)| !is_volatile_for_hashing_chat(msg))
                    .map(|(i, _)| i),
            );
            let thread_root = opening.map(|i| LinkHash::of(&message_hashes[i]));

            // Extract ALL request parameters (100% raw capture)
            let params = {
                let mut p = serde_json::Map::new();
                if let Some(t) = req.temperature {
                    p.insert("temperature".into(), serde_json::json!(t));
                }
                if let Some(t) = req.max_tokens {
                    p.insert("max_tokens".into(), serde_json::json!(t));
                }
                if let Some(t) = req.top_p {
                    p.insert("top_p".into(), serde_json::json!(t));
                }
                if let Some(t) = req.frequency_penalty {
                    p.insert("frequency_penalty".into(), serde_json::json!(t));
                }
                if let Some(t) = req.presence_penalty {
                    p.insert("presence_penalty".into(), serde_json::json!(t));
                }
                if let Some(s) = &req.stop {
                    p.insert("stop".into(), serde_json::to_value(s).unwrap_or_default());
                }
                if let Some(rf) = &req.response_format {
                    p.insert(
                        "response_format".into(),
                        serde_json::to_value(rf).unwrap_or_default(),
                    );
                }
                if let Some(u) = &req.user {
                    p.insert("user".into(), serde_json::json!(u));
                }
                if let Some(so) = &req.stream_options {
                    p.insert("stream_options".into(), so.clone());
                }
                if let Some(t) = req.max_completion_tokens {
                    p.insert("max_completion_tokens".into(), serde_json::json!(t));
                }
                if let Some(v) = &req.tool_choice {
                    p.insert("tool_choice".into(), v.clone());
                }
                if let Some(t) = req.parallel_tool_calls {
                    p.insert("parallel_tool_calls".into(), serde_json::json!(t));
                }
                if let Some(t) = req.seed {
                    p.insert("seed".into(), serde_json::json!(t));
                }
                if let Some(t) = req.logprobs {
                    p.insert("logprobs".into(), serde_json::json!(t));
                }
                if let Some(t) = req.top_logprobs {
                    p.insert("top_logprobs".into(), serde_json::json!(t));
                }
                if let Some(t) = req.n {
                    p.insert("n".into(), serde_json::json!(t));
                }
                if let Some(v) = &req.logit_bias {
                    p.insert("logit_bias".into(), v.clone());
                }
                if let Some(s) = &req.service_tier {
                    p.insert("service_tier".into(), serde_json::json!(s));
                }
                if let Some(t) = req.store {
                    p.insert("store".into(), serde_json::json!(t));
                }
                // Forward-compat: include any extra/unknown fields
                for (k, v) in &req.extra {
                    p.insert(k.clone(), v.clone());
                }
                if p.is_empty() {
                    None
                } else {
                    Some(serde_json::Value::Object(p))
                }
            };

            let tools = req
                .tools
                .as_ref()
                .and_then(|t| serde_json::to_value(t).ok());

            let first_user_prompt = extract_user_prompt_chat(&req.messages);

            RequestContent {
                messages_json,
                media_scan_needed,
                tools,
                params,
                leading_instructions: None,
                system_prompt,
                link_hashes: message_hashes,
                hash_exact: exact,
                session_hashes,
                thread_root,
                opening,
                request_size_bytes,
                first_user_prompt,
            }
        }
        ApiRequest::Responses(req) => {
            // All three Responses-API input variants route their per-item
            // hash through `hash_raw_response_item` on the item's `Value`
            // shape. Why: serde's untagged `ResponseInput` dispatch flips
            // between `Messages` and `Raw` depending on whether a given
            // request's array includes non-role items (`function_call`,
            // `function_call_output`, etc.). A client that does a tool-use
            // round-trip always hits `Messages` on the first request and
            // `Raw` on the follow-up. If the two variants hashed the same
            // `{role, content}` item differently, prefix-based session
            // detection (the primary path — most clients never set
            // `X-Session-Id`) would never match, fragmenting every Responses
            // API tool-call conversation into a fresh session per turn.
            // Hashing via `Value::to_string` on each item makes the two
            // variants identical for shared prefix items.
            let (messages_json, message_hashes, media_scan_needed) = match &req.input {
                ResponseInput::Text(text) => {
                    let item = serde_json::json!({"role": "user", "content": text});
                    let (hash, exact) = hash_raw_response_item_exact(&item);
                    let item_json = serde_json::to_string(&item)
                        .unwrap_or_else(|_| "null".to_string());
                    // String content is never a part array — no media possible.
                    (vec![item_json], vec![(hash, exact)], false)
                }
                ResponseInput::Messages(msgs) => {
                    let json_strs = pre_serialize(msgs);
                    // Hash via each message's `Value` shape (see comment above) —
                    // per-message `to_value` yields the same element values the
                    // whole-array `to_value` used to produce.
                    let hashes: Vec<(String, bool)> = msgs
                        .iter()
                        .map(|m| {
                            hash_raw_response_item_exact(
                                &serde_json::to_value(m).unwrap_or_default(),
                            )
                        })
                        .collect();
                    let media = msgs.iter().any(|m| {
                        message_content_may_have_media(&m.content)
                            || extra_parts_may_be_media(&m.extra)
                    });
                    (json_strs, hashes, media)
                }
                ResponseInput::Raw(items) => {
                    let json_strs = pre_serialize(items);
                    // Hash each raw item 1:1 so the turn's `link_hashes` line up with
                    // the captured messages (downstream message dedup and session-prefix
                    // matching both require non-empty hashes — see b80b137).
                    let hashes: Vec<(String, bool)> =
                        items.iter().map(hash_raw_response_item_exact).collect();
                    let media = items.iter().any(value_message_may_have_media);
                    (json_strs, hashes, media)
                }
            };
            let (message_hashes, exact): (Vec<String>, Vec<bool>) = message_hashes.into_iter().unzip();

            let request_size_bytes = body_size;
            let system_prompt = req.instructions.clone();

            let params = {
                let mut p = serde_json::Map::new();
                if let Some(t) = req.temperature {
                    p.insert("temperature".into(), serde_json::json!(t));
                }
                if let Some(t) = req.max_output_tokens {
                    p.insert("max_output_tokens".into(), serde_json::json!(t));
                }
                if let Some(t) = req.top_p {
                    p.insert("top_p".into(), serde_json::json!(t));
                }
                if let Some(v) = &req.truncation {
                    p.insert("truncation".into(), v.clone());
                }
                if let Some(v) = &req.reasoning {
                    p.insert("reasoning".into(), v.clone());
                }
                if let Some(v) = &req.tool_choice {
                    p.insert("tool_choice".into(), v.clone());
                }
                if let Some(t) = req.parallel_tool_calls {
                    p.insert("parallel_tool_calls".into(), serde_json::json!(t));
                }
                if let Some(s) = req.store {
                    p.insert("store".into(), serde_json::json!(s));
                }
                if let Some(prev) = &req.previous_response_id {
                    p.insert("previous_response_id".into(), serde_json::json!(prev));
                }
                // Forward-compat: include any extra/unknown fields
                for (k, v) in &req.extra {
                    p.insert(k.clone(), v.clone());
                }
                if p.is_empty() {
                    None
                } else {
                    Some(serde_json::Value::Object(p))
                }
            };

            let tools = req
                .tools
                .as_ref()
                .and_then(|t| serde_json::to_value(t).ok());

            let first_user_prompt = extract_user_prompt_responses(&req.input);

            // Session hashes: same as message_hashes for Responses (no volatile blocks)
            let session_hashes: Vec<LinkHash> = message_hashes.iter().map(|h| LinkHash::of(h)).collect();
            let opening = if req.previous_response_id.is_some() {
                None
            } else {
                let candidates: Vec<usize> = match &req.input {
                    ResponseInput::Text(_) => vec![0],
                    ResponseInput::Messages(msgs) => {
                        msgs.iter().enumerate().filter(|(_, m)| !is_system_role(&m.role)).map(|(i, _)| i).collect()
                    }
                    ResponseInput::Raw(items) => items
                        .iter()
                        .enumerate()
                        .filter(|(_, item)| !item.get("role").and_then(|r| r.as_str()).is_some_and(is_system_role))
                        .map(|(i, _)| i)
                        .collect(),
                };
                let candidates: Vec<usize> = candidates.into_iter().filter(|&i| i < session_hashes.len()).collect();
                fingerprint::opening_of(&messages_json, candidates.iter().copied())
                    .map(|root| (root, fingerprint::handoff_of(&messages_json, &candidates).unwrap_or(root)))
            };
            // The thread is named by its first message; what it quotes is in
            // the hand-off, which Codex puts after the messages it sends again.
            let thread_root = opening.map(|(root, _)| session_hashes[root]);
            let opening = opening.map(|(_, quoting)| quoting);

            RequestContent {
                messages_json,
                media_scan_needed,
                tools,
                params,
                leading_instructions: if system_prompt.as_deref().is_some_and(|p| !p.is_empty()) {
                    None
                } else {
                    leading_instructions(&req.input)
                },
                system_prompt,
                link_hashes: message_hashes,
                hash_exact: exact,
                session_hashes,
                thread_root,
                opening,
                request_size_bytes,
                first_user_prompt,
            }
        }
        ApiRequest::AnthropicMessages(req) => {
            let messages_json = pre_serialize(&req.messages);
            let media_scan_needed = anthropic_may_have_media(&req.messages);
            let (message_hashes, exact): (Vec<String>, Vec<bool>) =
                req.messages.iter().map(hash_anthropic_message_exact).unzip();
            let request_size_bytes = body_size;

            let system_prompt = req.system.as_ref().map(|s| s.to_text());

            // Session hashes: non-volatile messages only — reuse already-computed hashes.
            let session_hashes: Vec<LinkHash> = req
                .messages
                .iter()
                .enumerate()
                .filter(|(_, msg)| !is_volatile_for_hashing(msg))
                .map(|(i, _)| LinkHash::of(&message_hashes[i]))
                .collect();
            // The system prompt rides beside the messages.
            let opening = fingerprint::opening_of(
                &messages_json,
                req.messages.iter().enumerate().filter(|(_, msg)| !is_volatile_for_hashing(msg)).map(|(i, _)| i),
            );
            let thread_root = opening.map(|i| LinkHash::of(&message_hashes[i]));

            let params = {
                let mut p = serde_json::Map::new();
                if let Some(t) = req.temperature {
                    p.insert("temperature".into(), serde_json::json!(t));
                }
                p.insert("max_tokens".into(), serde_json::json!(req.max_tokens));
                if let Some(t) = req.top_p {
                    p.insert("top_p".into(), serde_json::json!(t));
                }
                if let Some(t) = req.top_k {
                    p.insert("top_k".into(), serde_json::json!(t));
                }
                if let Some(s) = &req.stop_sequences {
                    p.insert(
                        "stop_sequences".into(),
                        serde_json::to_value(s).unwrap_or_default(),
                    );
                }
                if let Some(v) = &req.tool_choice {
                    p.insert("tool_choice".into(), v.clone());
                }
                if let Some(t) = &req.thinking {
                    p.insert(
                        "thinking".into(),
                        serde_json::to_value(t).unwrap_or_default(),
                    );
                }
                for (k, v) in &req.extra {
                    p.insert(k.clone(), v.clone());
                }
                if p.is_empty() {
                    None
                } else {
                    Some(serde_json::Value::Object(p))
                }
            };

            let tools = req
                .tools
                .as_ref()
                .and_then(|t| serde_json::to_value(t).ok());

            let first_user_prompt = extract_user_prompt_anthropic(&req.messages);

            RequestContent {
                messages_json,
                media_scan_needed,
                tools,
                params,
                leading_instructions: None,
                system_prompt,
                link_hashes: message_hashes,
                hash_exact: exact,
                session_hashes,
                thread_root,
                opening,
                request_size_bytes,
                first_user_prompt,
            }
        }
        ApiRequest::GoogleGemini(req) => {
            let messages_json = pre_serialize(&req.contents);
            let media_scan_needed = gemini_may_have_media(&req.contents);
            let (message_hashes, exact): (Vec<String>, Vec<bool>) =
                req.contents.iter().map(hash_gemini_content_exact).unzip();
            let request_size_bytes = body_size;

            let system_prompt = req.system_instruction.as_ref().and_then(crate::api::gemini::GeminiContent::system_text);

            // All message hashes are stable (Gemini has no volatile fields like cache_control)
            let session_hashes: Vec<LinkHash> = message_hashes.iter().map(|h| LinkHash::of(h)).collect();
            // The system instruction rides beside the contents.
            let opening = fingerprint::opening_of(&messages_json, 0..session_hashes.len());
            let thread_root = opening.map(|i| session_hashes[i]);

            let params = {
                let mut p = serde_json::Map::new();
                if let Some(gc) = &req.generation_config {
                    if let Some(t) = gc.temperature {
                        p.insert("temperature".into(), serde_json::json!(t));
                    }
                    if let Some(t) = gc.max_output_tokens {
                        p.insert("max_output_tokens".into(), serde_json::json!(t));
                    }
                    if let Some(t) = gc.top_p {
                        p.insert("top_p".into(), serde_json::json!(t));
                    }
                    if let Some(t) = gc.top_k {
                        p.insert("top_k".into(), serde_json::json!(t));
                    }
                    if let Some(s) = &gc.stop_sequences {
                        p.insert(
                            "stop_sequences".into(),
                            serde_json::to_value(s).unwrap_or_default(),
                        );
                    }
                    if let Some(tc) = &gc.thinking_config {
                        p.insert(
                            "thinking_config".into(),
                            serde_json::to_value(tc).unwrap_or_default(),
                        );
                    }
                }
                if p.is_empty() {
                    None
                } else {
                    Some(serde_json::Value::Object(p))
                }
            };

            let tools = req
                .tools
                .as_ref()
                .and_then(|t| serde_json::to_value(t).ok());

            // The first meaningful text of a user content, forward, as on the
            // other protocols.
            let first_user_prompt = req
                .contents
                .iter()
                .filter(|c| c.role.as_deref().is_none_or(|r| r == "user"))
                .find_map(|c| {
                    c.parts.iter().find_map(|p| match p {
                        crate::api::gemini::GeminiPart::Text { text } => title_prompt(text),
                        _ => None,
                    })
                });

            RequestContent {
                messages_json,
                media_scan_needed,
                tools,
                params,
                leading_instructions: None,
                system_prompt,
                link_hashes: message_hashes,
                hash_exact: exact,
                session_hashes,
                thread_root,
                opening,
                request_size_bytes,
                first_user_prompt,
            }
        }
    }
}

/// Build a compact diff of what transforms changed.
///
/// Returns `(diff, effective_tools)` — the second element is the post-transform
/// tools array as a `Value`, populated only when `tools_modified` is true.
/// The caller is responsible for hashing it via [`hash_tools_blob`] and
/// recording the hash on the audit row's `tools_effective_hash` column; the
/// blob itself ships through the edge outbox as content of the record that
/// references it, populating the central `tool_definitions` side table.
#[expect(clippy::too_many_arguments)]
pub fn build_transform_diff(
    original_content: &RequestContent,
    post_transform_request: &ApiRequest,
    transform_programs: Vec<TransformProgramRef>,
    system_prompt_modified: bool,
    tools_modified: bool,
    step_diffs: Option<Vec<TransformStepDiff>>,
    injection_blocks: Option<Vec<InjectionBlock>>,
    blocked_tools: Option<Vec<BlockedToolInfo>>,
    redacted_tool_results: Option<Vec<RedactedToolResultInfo>>,
    inbound_guardrail_steps: Option<Vec<GuardrailStepDiff>>,
    telemetry_dropped: Vec<crate::api::domain_request::DroppedTelemetry>,
) -> (TransformDiff, Option<serde_json::Value>) {
    let messages_after_count = match post_transform_request {
        ApiRequest::ChatCompletions(req) => req.messages.len(),
        ApiRequest::Responses(req) => match &req.input {
            ResponseInput::Text(_) => 1,
            ResponseInput::Messages(msgs) => msgs.len(),
            ResponseInput::Raw(items) => items.len(),
        },
        ApiRequest::AnthropicMessages(req) => req.messages.len(),
        ApiRequest::GoogleGemini(req) => req.contents.len(),
    };

    let injected_system_prompt = if system_prompt_modified {
        match post_transform_request {
            ApiRequest::ChatCompletions(req) => chat_system_prompt(&req.messages),
            ApiRequest::Responses(req) => req.instructions.clone(),
            ApiRequest::AnthropicMessages(req) => req.system.as_ref().map(|s| s.to_text()),
            ApiRequest::GoogleGemini(req) => req.system_instruction.as_ref().and_then(crate::api::gemini::GeminiContent::system_text),
        }
    } else {
        None
    };

    let messages_original_count = original_content.messages_json.len();

    // Capture effective tools when tools were blocked or modified.
    let effective_tools = if tools_modified {
        extract_tools_json(post_transform_request)
    } else {
        None
    };

    let diff = TransformDiff {
        transform_programs,
        system_prompt_modified,
        messages_original_count,
        messages_after_count,
        injected_system_prompt,
        step_diffs,
        blocked_tools: blocked_tools.filter(|v| !v.is_empty()),
        redacted_tool_results: redacted_tool_results.filter(|v| !v.is_empty()),
        injection_blocks,
        response_transform_programs: None,
        response_step_diffs: None,
        response_blocked_tools: None,
        tool_arg_modifications: None,
        guardrail_steps: None,
        intercepted_tool_calls: None,
        inbound_guardrail_steps: inbound_guardrail_steps.filter(|v| !v.is_empty()),
        original_response_content: None,
        original_response_tool_calls: None,
        synthetic_source: None,
        telemetry_dropped,
    };
    (diff, effective_tools)
}

/// Serialize the post-transform tools array from an `ApiRequest` (None if no tools).
fn extract_tools_json(request: &ApiRequest) -> Option<serde_json::Value> {
    match request {
        ApiRequest::ChatCompletions(req) => req
            .tools
            .as_ref()
            .and_then(|t| serde_json::to_value(t).ok()),
        ApiRequest::Responses(req) => req
            .tools
            .as_ref()
            .and_then(|t| serde_json::to_value(t).ok()),
        ApiRequest::AnthropicMessages(req) => req
            .tools
            .as_ref()
            .and_then(|t| serde_json::to_value(t).ok()),
        ApiRequest::GoogleGemini(req) => req
            .tools
            .as_ref()
            .and_then(|t| serde_json::to_value(t).ok()),
    }
}

/// A whole answer's text as the audit records it — the ONE reader of an
/// answer's prose for the audit row, the transform diff's "before" side and
/// the response PII scan (which reads an answer's other choices too,
/// [`other_answers_text`]) — the first choice or candidate's: its reasoning inside `<thinking>`, then its text,
/// the framing a streamed answer gets (`TransformState::full_response_content`),
/// so an answer reads the same streamed or not. Reasoning in each protocol's
/// spelling: a Chat reasoning key or `thinking` chunk, an Anthropic `thinking`
/// block, a Responses reasoning item's `summary` and `content`, a Gemini
/// `thought` part (framed in place). `None` when nothing carries text.
pub fn whole_answer_text(response_json: &serde_json::Value, version: ApiVersion) -> Option<String> {
    fn texts<'a>(items: Option<&'a serde_json::Value>, key: &str) -> impl Iterator<Item = &'a str> {
        let key = key.to_string();
        items
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(move |p| p.get(&key).and_then(serde_json::Value::as_str))
    }
    match version {
        ApiVersion::ChatCompletions => response_json.pointer("/choices/0").and_then(chat_choice_text),
        ApiVersion::Responses => {
            let mut message: Vec<String> = Vec::new();
            let mut reasoning: Vec<&str> = Vec::new();
            for item in response_json.get("output").and_then(serde_json::Value::as_array).into_iter().flatten() {
                match item.get("type").and_then(serde_json::Value::as_str) {
                    Some("reasoning") => {
                        reasoning.extend(texts(item.get("summary"), "text"));
                        reasoning.extend(texts(item.get("content"), "text"));
                    }
                    // Each part's text in order; a `refusal` part is the
                    // answer's refusal ([`answer_refusal`]).
                    // A message holding only a refusal adds no text.
                    Some("message") => message.push(
                        item.get("content")
                            .and_then(serde_json::Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter(|part| part.get("type").and_then(serde_json::Value::as_str) != Some("refusal"))
                            .filter_map(crate::api::responses::part_text)
                            .collect(),
                    ),
                    _ => {}
                }
            }
            message.retain(|m| !m.is_empty());
            framed_answer(Some(&reasoning.join("\n")), Some(&message.join("\n")))
        }
        ApiVersion::AnthropicMessages => {
            let blocks = response_json.get("content").and_then(serde_json::Value::as_array);
            let of = |kind: &str, key: &str| -> String {
                blocks
                    .into_iter()
                    .flatten()
                    .filter(|b| b.get("type").and_then(serde_json::Value::as_str) == Some(kind))
                    .filter_map(|b| b.get(key).and_then(serde_json::Value::as_str))
                    .collect()
            };
            framed_answer(Some(&of("thinking", "thinking")), Some(&of("text", "text")))
        }
        ApiVersion::GoogleGemini => response_json.pointer("/candidates/0").and_then(gemini_candidate_text),
    }
}

/// The sources a whole answer's text cites, each as the upstream wrote it, in
/// the order the answer carries them — what a stream's frames carry
/// ([`crate::api::sse::StreamParser::take_citations`]): an Anthropic answer's
/// text blocks' `citations`, a Responses answer's `output_text` parts'
/// `annotations`, a Chat answer's message `annotations` (the first choice, the
/// answer the record keeps). None on Gemini, whose grounding is no citation of
/// a text.
pub fn answer_citations(response_json: &serde_json::Value, version: ApiVersion) -> Vec<serde_json::Value> {
    fn array(v: Option<&serde_json::Value>) -> impl Iterator<Item = &serde_json::Value> {
        v.and_then(serde_json::Value::as_array).into_iter().flatten()
    }
    let of_type = |b: &&serde_json::Value, kind: &str| b.get("type").and_then(serde_json::Value::as_str) == Some(kind);
    let cited: Vec<&serde_json::Value> = match version {
        ApiVersion::AnthropicMessages => array(response_json.get("content"))
            .filter(|b| of_type(b, "text"))
            .flat_map(|b| array(b.get("citations")))
            .collect(),
        ApiVersion::Responses => array(response_json.get("output"))
            .filter(|item| of_type(item, "message"))
            .flat_map(|item| array(item.get("content")))
            .filter(|part| of_type(part, "output_text"))
            .flat_map(|part| array(part.get("annotations")))
            .collect(),
        ApiVersion::ChatCompletions => array(response_json.pointer("/choices/0/message/annotations")).collect(),
        ApiVersion::GoogleGemini => Vec::new(),
    };
    cited.into_iter().filter(|c| c.is_object()).cloned().collect()
}

/// A whole answer as its row records it: its text ([`whole_answer_text`]),
/// then its refusal ([`answer_refusal`]), as [`with_refusal`] renders them
/// for a streamed answer too.
pub fn recorded_answer_text(response_json: &serde_json::Value, version: ApiVersion) -> Option<String> {
    let content = whole_answer_text(response_json, version).unwrap_or_default();
    let refusal = answer_refusal(response_json, version).unwrap_or_default();
    Some(with_refusal(content, &refusal)).filter(|t| !t.is_empty())
}

/// An answer's text followed by its refusal, the one rendering of the two on
/// the row: the refusal alone where there is no text.
pub fn with_refusal(content: String, refusal: &str) -> String {
    match (content.is_empty(), refusal.is_empty()) {
        (_, true) => content,
        (true, false) => refusal.to_string(),
        (false, false) => format!("{content}\n\n{refusal}"),
    }
}

/// A whole answer's refusal — a Chat message's `refusal` member
/// ([`crate::api::chat::message_refusal`]), each Responses `refusal` part's in
/// order — kept apart from its text, as a stream's
/// `RefusalDelta`s are; `None` where the model did not refuse.
pub fn answer_refusal(response_json: &serde_json::Value, version: ApiVersion) -> Option<String> {
    let refusal = match version {
        ApiVersion::ChatCompletions => {
            response_json.pointer("/choices/0/message").and_then(crate::api::chat::message_refusal).map(str::to_string)
        }
        ApiVersion::Responses => {
            let parts: Vec<&str> = response_json
                .get("output")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter(|item| item.get("type").and_then(serde_json::Value::as_str) == Some("message"))
                .flat_map(|item| item.get("content").and_then(serde_json::Value::as_array).into_iter().flatten())
                .filter_map(crate::api::responses::refusal_part_text)
                .collect();
            // Concatenated, as a stream's `refusal.delta`s are.
            (!parts.is_empty()).then(|| parts.concat())
        }
        ApiVersion::AnthropicMessages | ApiVersion::GoogleGemini => None,
    };
    refusal.filter(|r| !r.is_empty())
}

/// A Chat choice's answer, as [`whole_answer_text`] reads the first: its
/// reasoning and its content. Its `refusal` is the answer's refusal
/// ([`answer_refusal`]).
fn chat_choice_text(choice: &serde_json::Value) -> Option<String> {
    let message = choice.get("message");
    let reasoning = message.and_then(crate::api::chat::message_reasoning);
    let content = message.and_then(|m| crate::api::chat::content_text(m.get("content")));
    framed_answer(reasoning.as_deref(), content.as_deref())
}

/// A Gemini candidate's answer, as [`whole_answer_text`] reads the first: its
/// text parts, a thought part framed in place.
fn gemini_candidate_text(candidate: &serde_json::Value) -> Option<String> {
    let text: String = candidate
        .pointer("/content/parts")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|part| {
            let text = part.get("text").and_then(serde_json::Value::as_str)?;
            Some(if part.get("thought").and_then(serde_json::Value::as_bool) == Some(true) {
                format!("<thinking>\n{text}\n</thinking>")
            } else {
                text.to_string()
            })
        })
        .collect();
    (!text.is_empty()).then_some(text)
}

/// The answers of a whole answer after the first ([`whole_answer_text`]
/// reads that one): a Chat answer's other choices (`n` > 1), a Gemini
/// answer's other candidates (`candidateCount` > 1), each named by where it
/// sits (`choices[1]`) and read as the first is; none on the protocols that
/// answer once.
pub fn other_answers_text(response_json: &serde_json::Value, version: ApiVersion) -> Vec<(String, String)> {
    let (key, read): (&str, fn(&serde_json::Value) -> Option<String>) = match version {
        ApiVersion::ChatCompletions => ("choices", chat_choice_text),
        ApiVersion::GoogleGemini => ("candidates", gemini_candidate_text),
        ApiVersion::Responses | ApiVersion::AnthropicMessages => return Vec::new(),
    };
    response_json
        .get(key)
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .skip(1)
        .flat_map(|(at, answer)| {
            // A Chat choice's refusal is its own input, as the first's is.
            let refusal = (version == ApiVersion::ChatCompletions)
                .then(|| answer.get("message").and_then(crate::api::chat::message_refusal))
                .flatten()
                .map(|r| (format!("{key}[{at}].refusal"), r.to_string()));
            read(answer).map(|text| (format!("{key}[{at}]"), text)).into_iter().chain(refusal)
        })
        .collect()
}

/// Reasoning inside `<thinking>`, then the text; `None` when neither carries any.
fn framed_answer(reasoning: Option<&str>, text: Option<&str>) -> Option<String> {
    let reasoning = reasoning.filter(|r| !r.is_empty());
    let text = text.filter(|t| !t.is_empty());
    match (reasoning, text) {
        (Some(r), Some(t)) => Some(format!("<thinking>\n{r}\n</thinking>\n\n{t}")),
        (Some(r), None) => Some(format!("<thinking>\n{r}\n</thinking>")),
        (None, Some(t)) => Some(t.to_string()),
        (None, None) => None,
    }
}

/// Extract response content from a non-streaming JSON response.
///
/// Dispatches on the **upstream** protocol version — the shape `response_json`
/// is actually in. It must NOT key off the client `ApiRequest`: on a
/// translated path (client protocol ≠ upstream protocol) the client request
/// is a different shape than the response, and on top of that the pipeline
/// drops the `ApiRequest` entirely (`api_request_for_pipeline` is `None`),
/// so any client-request-keyed extraction silently yields nothing.
pub fn extract_response_content(
    response_json: &serde_json::Value,
    version: ApiVersion,
) -> (Option<String>, Option<serde_json::Value>, usize) {
    /// A call the upstream ran itself, as the recorded calls carry it: the
    /// item, marked `server_tool` like a streamed one
    /// (`AccumulatedToolCall::server_tool`).
    fn server_run_call(item: &serde_json::Value) -> serde_json::Value {
        let mut call = item.clone();
        if let Some(obj) = call.as_object_mut() {
            obj.insert("server_tool".to_string(), serde_json::Value::Bool(true));
        }
        call
    }

    let response_size = serde_json::to_string(response_json)
        .map(|s| s.len())
        .unwrap_or(0);

    match version {
        ApiVersion::ChatCompletions => {
            let message = response_json
                .get("choices")
                .and_then(|c| c.as_array())
                .and_then(|choices| choices.first())
                .and_then(|choice| choice.get("message"));

            // This is the "before" side of the transform diff, read by the
            // reader the audit's "after" side uses: a reasoning spelling one
            // reads and the other does not would render the model's own
            // reasoning as text a transform inserted.
            let content = recorded_answer_text(response_json, version);

            let tool_calls = message
                .and_then(|msg| msg.get("tool_calls"))
                .cloned();

            (content, tool_calls, response_size)
        }
        ApiVersion::Responses => {
            // Responses API: extract ALL output items (text + tool calls)
            let outputs = response_json
                .get("output")
                .and_then(|o| o.as_array());

            let content = recorded_answer_text(response_json, version);

            // Collect every output item calling a tool — function calls and
            // custom (freeform) tool calls — as tool calls, and a tool on a
            // remote MCP server the upstream ran itself (`mcp_call`), marked
            // as one (`server_run_call`).
            let tool_calls = outputs.and_then(|items| {
                let calls: Vec<serde_json::Value> = items
                    .iter()
                    .filter_map(|item| match item.get("type").and_then(|t| t.as_str()) {
                        Some("mcp_call") => Some(server_run_call(item)),
                        // A shell call the server ran in its hosted container.
                        _ if crate::api::domain::ClientBuiltin::is_hosted_shell(item) => Some(server_run_call(item)),
                        _ => crate::api::domain::tool_call_item(item).is_some().then(|| item.clone()),
                    })
                    .collect();
                if calls.is_empty() {
                    None
                } else {
                    serde_json::to_value(&calls).ok()
                }
            });

            (content, tool_calls, response_size)
        }
        ApiVersion::AnthropicMessages => {
            // Anthropic Messages API response — extract from content array
            let content_arr = response_json
                .get("content")
                .and_then(|c| c.as_array());

            let content = recorded_answer_text(response_json, version);

            // The client's calls (`tool_use`), and the server tools the
            // upstream ran itself (`server_tool_use`, `mcp_tool_use`), marked
            // as such (`server_run_call`).
            let tool_calls = content_arr.and_then(|items| {
                let calls: Vec<serde_json::Value> = items
                    .iter()
                    .filter_map(|item| match item.get("type").and_then(|t| t.as_str()) {
                        Some("tool_use") => Some(item.clone()),
                        Some("server_tool_use" | "mcp_tool_use") => Some(server_run_call(item)),
                        _ => None,
                    })
                    .collect();
                if calls.is_empty() {
                    None
                } else {
                    serde_json::to_value(&calls).ok()
                }
            });

            (content, tool_calls, response_size)
        }
        ApiVersion::GoogleGemini => {
            // Gemini response: candidates[0].content.parts[]
            let parts = response_json
                .get("candidates")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(|p| p.as_array());

            let content = recorded_answer_text(response_json, version);

            let tool_calls = parts.and_then(|items| {
                let calls: Vec<&serde_json::Value> = items
                    .iter()
                    .filter(|part| part.get("functionCall").is_some())
                    .filter_map(|part| part.get("functionCall"))
                    .collect();
                if calls.is_empty() {
                    None
                } else {
                    serde_json::to_value(&calls).ok()
                }
            });

            (content, tool_calls, response_size)
        }
    }
}

// ---------------------------------------------------------------------------
// Client session ids
// ---------------------------------------------------------------------------

/// Derive a deterministic UUID from a client-provided session ID string,
/// scoped to a specific tenant and API key. Same (client_id, tenant_id, key_id)
/// triple always produces the same UUID; different keys produce different UUIDs.
/// Hashes a client-supplied session id (`X-Session-Id` for the LLM path,
/// `Mcp-Session-Id` for the MCP path) into a deterministic per-user UUID.
///
/// Keyed on `user_id` rather than `key_id` so the same agent stamping the
/// same header on both the LLM endpoints and the MCP gateway with its unified
/// `sk-*` key under the same conversation hashes to the same session UUID — which is what
/// the admin `/sessions/{id}` view stitches MCP turns and LLM turns onto.
pub fn session_id_from_client(client_id: &str, tenant_id: Uuid, user_id: Uuid) -> Uuid {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"session:");
    hasher.update(tenant_id.as_bytes());
    hasher.update(user_id.as_bytes());
    hasher.update(client_id.as_bytes());
    let hash = hasher.finalize();
    // Use first 16 bytes as UUID v4-like (set version/variant bits)
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 1
    Uuid::from_bytes(bytes)
}

// ---------------------------------------------------------------------------
// Media blob extraction from chat messages
// ---------------------------------------------------------------------------

use crate::audit::{BlobType, MessageBlobEntry};

/// Result of stripping media from chat messages.
pub struct StripMediaResult {
    /// Blob entries with actual binary data to store (only when store_blobs=true and within size).
    pub blobs: Vec<MessageBlobEntry>,
    /// Summary of all media found (both stored and stripped), for audit_log.
    pub summary: Vec<crate::audit::ChatMediaSummaryEntry>,
}

/// Walk a messages JSON array and replace inline base64 media with blob references
/// or stripped placeholders.
///
/// When `mutate=true`, replaces content blocks in-place (blob_ref or stripped).
/// When `mutate=false`, only scans for summary metadata without modifying messages.
///
/// Handles `image`, `image_url`, `input_image`, `computer_screenshot`, `document`,
/// `input_audio`, `video_url`, `input_file` and `file` content block types.
pub fn strip_media_from_messages(
    messages: &mut serde_json::Value,
    max_blob_bytes: usize,
    store_blobs: bool,
) -> StripMediaResult {
    strip_media_inner(messages, max_blob_bytes, store_blobs, true)
}

/// Scan messages for media and produce summary, without mutating the messages.
pub fn scan_media_summary(
    messages: &mut serde_json::Value,
    max_blob_bytes: usize,
) -> StripMediaResult {
    strip_media_inner(messages, max_blob_bytes, false, false)
}

fn strip_media_inner(
    messages: &mut serde_json::Value,
    max_blob_bytes: usize,
    store_blobs: bool,
    mutate: bool,
) -> StripMediaResult {
    let mut blobs = Vec::new();
    let mut summary = Vec::new();

    let msgs = match messages.as_array_mut() {
        Some(arr) => arr,
        None => return StripMediaResult { blobs, summary },
    };

    for msg in msgs {
        // OpenAI/Anthropic: content parts in msg["content"]; Gemini: in
        // msg["parts"] (from serialized GeminiContent); a Responses tool
        // result: in its `output` array, or its `output` is the one screenshot
        // of a computer call.
        for key in ["content", "parts", "output"] {
            if let Some(parts) = msg.get_mut(key).and_then(|c| c.as_array_mut()) {
                strip_media_parts(parts, max_blob_bytes, store_blobs, mutate, &mut blobs, &mut summary);
            }
        }
        if computer_screenshot_output(msg).is_some()
            && let Some(screenshot) = msg.get_mut("output")
        {
            strip_media_parts(std::slice::from_mut(screenshot), max_blob_bytes, store_blobs, mutate, &mut blobs, &mut summary);
        }
    }

    StripMediaResult { blobs, summary }
}

/// Strip the media of one array of content parts, and of the parts nested in
/// a tool result among them: an Anthropic `tool_result`'s `content`, a Gemini
/// `functionResponse`'s `parts`.
fn strip_media_parts(
    parts: &mut [serde_json::Value],
    max_blob_bytes: usize,
    store_blobs: bool,
    mutate: bool,
    blobs: &mut Vec<MessageBlobEntry>,
    summary: &mut Vec<crate::audit::ChatMediaSummaryEntry>,
) {
    for part in parts.iter_mut() {
        // A tool result's own media.
        let nested = match part.get("type").and_then(|t| t.as_str()) {
            Some("tool_result") => part.get_mut("content"),
            _ => part.get_mut("functionResponse").and_then(|f| f.get_mut("parts")),
        };
        if let Some(inner) = nested.and_then(|n| n.as_array_mut()) {
            strip_media_parts(inner, max_blob_bytes, store_blobs, mutate, blobs, summary);
            continue;
        }
        // Gemini inlineData parts: {"inlineData": {"mimeType": "...", "data": "..."}}
        if let Some(inline) = part.get("inlineData") {
            let mime = inline.get("mimeType").and_then(|m| m.as_str()).unwrap_or("image/png");
            let blob_type = chat_blob_type_of(mime);
            if let Some(b64) = inline.get("data").and_then(|d| d.as_str())
                && let Some(entry) = extract_and_replace(b64, mime, blob_type, max_blob_bytes, store_blobs)
            {
                summary.push(entry.summary);
                blobs.extend(entry.blob);
                if mutate { *part = entry.replacement; }
            }
            continue;
        }

        let block_type = part.get("type").and_then(|t| t.as_str()).unwrap_or("");
        match block_type {
            "image" => {
                if let Some(source) = part.get_mut("source")
                    && source.get("type").and_then(|t| t.as_str()).unwrap_or("base64") == "base64"
                {
                    let media_type = source
                        .get("media_type")
                        .and_then(|t| t.as_str())
                        .unwrap_or("image/png")
                        .to_string();
                    if let Some(b64) = source.get("data").and_then(|d| d.as_str())
                        && let Some(entry) = extract_and_replace(b64, &media_type, chat_blob_type_of(&media_type), max_blob_bytes, store_blobs)
                    {
                        summary.push(entry.summary);
                        blobs.extend(entry.blob);
                        if mutate { *part = entry.replacement; }
                    }
                }
            }
            // The Responses image part and computer-use screenshot: `image_url`
            // is the URL itself.
            "input_image" | "computer_screenshot" => {
                if let Some((mt, b64)) = part.get("image_url").and_then(|u| u.as_str()).and_then(split_data_uri)
                    && let Some(entry) = extract_and_replace(b64, mt, chat_blob_type_of(mt), max_blob_bytes, store_blobs)
                {
                    summary.push(entry.summary);
                    blobs.extend(entry.blob);
                    if mutate { *part = entry.replacement; }
                }
            }
            // Chat's object, or Mistral's bare string.
            "image_url" => {
                if let Some(image_url) = part.get("image_url") {
                    let url_str = image_url.as_str().or_else(|| image_url.get("url").and_then(|u| u.as_str())).unwrap_or("");
                    if let Some((mt, b64)) = split_data_uri(url_str)
                        && let Some(entry) = extract_and_replace(b64, mt, chat_blob_type_of(mt), max_blob_bytes, store_blobs)
                    {
                        summary.push(entry.summary);
                        blobs.extend(entry.blob);
                        if mutate { *part = entry.replacement; }
                    }
                }
            }
            "document" => {
                if let Some(source) = part.get_mut("source")
                    && source.get("type").and_then(|t| t.as_str()).unwrap_or("base64") == "base64"
                {
                    let media_type = source
                        .get("media_type")
                        .and_then(|t| t.as_str())
                        .unwrap_or("application/pdf")
                        .to_string();
                    if let Some(b64) = source.get("data").and_then(|d| d.as_str())
                        && let Some(entry) = extract_and_replace(b64, &media_type, BlobType::ChatDocument, max_blob_bytes, store_blobs)
                    {
                        summary.push(entry.summary);
                        blobs.extend(entry.blob);
                        if mutate { *part = entry.replacement; }
                    }
                }
            }
            // Mistral's bare data URL.
            "input_audio" if part.get("input_audio").is_some_and(serde_json::Value::is_string) => {
                if let Some((mt, b64)) = part.get("input_audio").and_then(|a| a.as_str()).and_then(split_data_uri)
                    && let Some(entry) = extract_and_replace(b64, mt, BlobType::ChatAudio, max_blob_bytes, store_blobs)
                {
                    summary.push(entry.summary);
                    blobs.extend(entry.blob);
                    if mutate { *part = entry.replacement; }
                }
            }
            "input_audio" => {
                if let Some(audio) = part.get("input_audio") {
                    let format = audio.get("format").and_then(|f| f.as_str()).unwrap_or("wav");
                    let media_type = crate::api::domain_request::audio_media_type(format);
                    if let Some(b64) = audio.get("data").and_then(|d| d.as_str())
                        && let Some(entry) = extract_and_replace(b64, &media_type, BlobType::ChatAudio, max_blob_bytes, store_blobs)
                    {
                        summary.push(entry.summary);
                        blobs.extend(entry.blob);
                        if mutate { *part = entry.replacement; }
                    }
                }
            }
            // A Chat clip (the llama.cpp / vLLM `video_url` extension) by its
            // bytes, as an object's `url` or a bare string. A clip by URL is the
            // client's link, nothing to store.
            "video_url" => {
                let url = part.get("video_url").and_then(|v| v.as_str().or_else(|| v.get("url")?.as_str())).unwrap_or("");
                if let Some((mt, b64)) = split_data_uri(url)
                    && let Some(entry) = extract_and_replace(b64, mt, chat_blob_type_of(mt), max_blob_bytes, store_blobs)
                {
                    summary.push(entry.summary);
                    blobs.extend(entry.blob);
                    if mutate { *part = entry.replacement; }
                }
            }
            // A Responses `input_file` holds its file data itself, a Chat `file`
            // in `file`.
            "input_file" | "file" => {
                // Extract inline file data from data URI
                if let Some(data_uri) = part.get("file_data").or_else(|| part.pointer("/file/file_data")).and_then(|d| d.as_str())
                    && let Some((mime, b64)) = split_data_uri(data_uri)
                    && let Some(entry) = extract_and_replace(b64, mime, BlobType::ChatFile, max_blob_bytes, store_blobs)
                {
                    summary.push(entry.summary);
                    blobs.extend(entry.blob);
                    if mutate { *part = entry.replacement; }
                }
            }
            _ => {}
        }
    }
}

/// The kind of blob a chat message's media of this type is stored as, for the
/// parts read by their data's type — a Gemini blob, a `video_url`, a Chat or
/// Responses image part, an Anthropic image block — so a clip there is stored
/// as the clip it is. A document part (`document`, `file`, `input_file`) is
/// stored under its own kind.
fn chat_blob_type_of(media_type: &str) -> BlobType {
    // A media type is case-insensitive.
    let media_type = media_type.to_ascii_lowercase();
    if media_type.starts_with("image/") {
        BlobType::ChatImage
    } else if media_type.starts_with("audio/") {
        BlobType::ChatAudio
    } else if media_type.starts_with("video/") {
        BlobType::ChatVideo
    } else {
        BlobType::ChatDocument
    }
}

struct ExtractResult {
    /// Blob entry with actual binary data — only present when storing.
    blob: Option<MessageBlobEntry>,
    /// Summary entry for audit_log (always present).
    summary: crate::audit::ChatMediaSummaryEntry,
    replacement: serde_json::Value,
}

/// Decode base64, hash, and produce either a blob_ref or stripped replacement.
fn extract_and_replace(
    b64: &str,
    media_type: &str,
    blob_type: BlobType,
    max_blob_bytes: usize,
    store_blobs: bool,
) -> Option<ExtractResult> {
    let data = crate::api::domain_request::decode_proto_bytes(b64)?;
    // A media type is case-insensitive: recorded in lower case, so every
    // reader of the blob's type (its kind, the view's player) reads one spelling.
    let media_type = &media_type.to_ascii_lowercase();
    let size_bytes = data.len();
    let hash = {
        let mut hasher = Sha256::new();
        hasher.update(&data);
        hex::encode(hasher.finalize())
    };

    let summary = crate::audit::ChatMediaSummaryEntry {
        content_hash: hash.clone(),
        blob_type,
        media_type: media_type.to_string(),
        size_bytes,
    };

    if store_blobs && size_bytes <= max_blob_bytes {
        Some(ExtractResult {
            blob: Some(MessageBlobEntry {
                content_hash: hash.clone(),
                blob_type,
                media_type: media_type.to_string(),
                data: bytes::Bytes::from(data),
                size_bytes,
            }),
            summary,
            replacement: serde_json::json!({
                "type": "blob_ref",
                "content_hash": hash,
                "media_type": media_type,
                "size_bytes": size_bytes,
                "blob_type": blob_type,
            }),
        })
    } else {
        // Either blob storage disabled or too large — strip without storing
        Some(ExtractResult {
            blob: None,
            summary,
            replacement: serde_json::json!({
                "type": "stripped",
                "media_type": media_type,
                "size_bytes": size_bytes,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chat_messages_hash_survives_a_moved_breakpoint() {
        let msg = |marked: bool| {
            let mut part = serde_json::json!({"type": "text", "text": "q"});
            if marked {
                part["cache_control"] = serde_json::json!({"type": "ephemeral"});
            }
            serde_json::from_value::<Message>(serde_json::json!({"role": "user", "content": [part, {"type": "text", "text": "r"}]})).unwrap()
        };
        assert_eq!(hash_message(&msg(true)), hash_message(&msg(false)));
        // Positive control: the text still keys the hash.
        let other: Message = serde_json::from_value(serde_json::json!({"role": "user", "content": [
            {"type": "text", "text": "q2"}, {"type": "text", "text": "r"}]})).unwrap();
        assert_ne!(hash_message(&msg(false)), hash_message(&other));
    }
    use std::assert_matches;

    /// A whole Anthropic answer's sources are its text blocks', in block order
    /// — what a stream's `citations_delta`s carry; a value that is no source
    /// is none, and the other protocols carry none the gateway reads.
    #[test]
    fn a_whole_answers_citations_are_its_texts_in_order() {
        let a = serde_json::json!({"type": "char_location", "cited_text": "a", "document_index": 0, "document_title": null, "start_char_index": 0, "end_char_index": 1});
        let b = serde_json::json!({"type": "web_search_result_location", "cited_text": "b", "encrypted_index": "e", "title": "t", "url": "https://x.example"});
        let answer = serde_json::json!({"content": [
            {"type": "text", "text": "x", "citations": [a]},
            {"type": "tool_use", "id": "t1", "name": "f", "input": {}, "citations": [a]},
            {"type": "text", "text": "y", "citations": [b, 7]},
            {"type": "text", "text": "z", "citations": null},
        ]});
        assert_eq!(answer_citations(&answer, ApiVersion::AnthropicMessages), [a, b]);
        assert!(answer_citations(&answer, ApiVersion::ChatCompletions).is_empty());
    }

    /// An OpenAI answer's annotations are its citations, in order — a
    /// Responses answer's `output_text` parts', a Chat answer's message's —
    /// and its refusal is read apart from its text; an answer of neither
    /// reads none.
    #[test]
    fn an_openai_answers_annotations_and_refusal_are_read() {
        let url = serde_json::json!({"type": "url_citation", "url": "https://x.example", "title": "t", "start_index": 0, "end_index": 1});
        let file = serde_json::json!({"type": "file_citation", "file_id": "file-1", "filename": "a.pdf", "index": 2});
        let responses = serde_json::json!({"output": [
            {"type": "reasoning", "summary": []},
            {"type": "message", "content": [{"type": "output_text", "text": "x", "annotations": [url]},
                                            {"type": "output_text", "text": "y", "annotations": [file, 7]}]}]});
        assert_eq!(answer_citations(&responses, ApiVersion::Responses), [url.clone(), file]);
        assert_eq!(answer_refusal(&responses, ApiVersion::Responses), None);
        let chat_url = serde_json::json!({"type": "url_citation", "url_citation": {"url": "https://x.example", "title": "t"}});
        let chat = serde_json::json!({"choices": [{"message": {"content": "x", "annotations": [chat_url]}}]});
        assert_eq!(answer_citations(&chat, ApiVersion::ChatCompletions), [chat_url]);
        assert_eq!(answer_refusal(&chat, ApiVersion::ChatCompletions), None);

        let chat_refused = serde_json::json!({"choices": [{"message": {"content": "partly", "refusal": "no"}}]});
        assert_eq!(answer_refusal(&chat_refused, ApiVersion::ChatCompletions).as_deref(), Some("no"));
        assert_eq!(whole_answer_text(&chat_refused, ApiVersion::ChatCompletions).as_deref(), Some("partly"));
        let responses_refused = serde_json::json!({"output": [{"type": "message", "content": [
            {"type": "output_text", "text": "partly"}, {"type": "refusal", "refusal": "no"}]}]});
        assert_eq!(answer_refusal(&responses_refused, ApiVersion::Responses).as_deref(), Some("no"));
        assert_eq!(whole_answer_text(&responses_refused, ApiVersion::Responses).as_deref(), Some("partly"));
        // An empty refusal (`refusal: null` / `""` beside content, an empty
        // refusal part beside a text) is none.
        let empty_part = serde_json::json!({"output": [{"type": "message", "content": [
            {"type": "output_text", "text": "x"}, {"type": "refusal", "refusal": ""}]}]});
        assert_eq!(answer_refusal(&empty_part, ApiVersion::Responses), None);
        let not_refused = serde_json::json!({"choices": [{"message": {"content": "x", "refusal": ""}}]});
        assert_eq!(answer_refusal(&not_refused, ApiVersion::ChatCompletions), None);
    }

    /// A whole answer's other choices and candidates are read as the first
    /// is, each named by where it sits; the protocols that answer once have
    /// none.
    #[test]
    fn the_other_answers_are_read_as_the_first_is() {
        let chat = serde_json::json!({"choices": [
            {"message": {"content": "a"}},
            {"message": {"content": [{"type": "text", "text": "b"}, {"type": "text", "text": "b"}]}},
            {"message": {"content": null}},
            {"message": {"content": "d"}},
        ]});
        let second = whole_answer_text(&serde_json::json!({"choices": [chat["choices"][1]]}), ApiVersion::ChatCompletions).unwrap();
        assert_eq!(
            other_answers_text(&chat, ApiVersion::ChatCompletions),
            [("choices[1]".to_string(), second), ("choices[3]".into(), "d".into())]
        );
        let gemini = serde_json::json!({"candidates": [
            {"content": {"parts": [{"text": "a"}]}},
            {"content": {"parts": [{"text": "t", "thought": true}, {"text": "b"}]}},
        ]});
        assert_eq!(
            other_answers_text(&gemini, ApiVersion::GoogleGemini),
            [("candidates[1]".to_string(), "<thinking>\nt\n</thinking>b".to_string())]
        );
        let once = serde_json::json!({"output": [], "content": []});
        assert!(other_answers_text(&once, ApiVersion::Responses).is_empty());
        assert!(other_answers_text(&once, ApiVersion::AnthropicMessages).is_empty());
        assert!(other_answers_text(&serde_json::json!({"choices": [chat["choices"][0]]}), ApiVersion::ChatCompletions).is_empty());
    }

    /// The capture-time media probe (`media_scan_needed`) must fire for every
    /// message shape `strip_media_from_messages` can match — a probe
    /// false-negative would silently skip the media summary/blob pass, since
    /// the finalize path only rebuilds a tree from `messages_json` when the
    /// probe fired. Each corpus entry is driven end-to-end through the
    /// protocol's `extract_request_content` arm, then the captured strings
    /// are parsed back and scanned, mirroring `finalize_audit` exactly.
    #[test]
    fn media_probe_covers_strip_matches() {
        let b64 = "aGVsbG8=";
        let max = 10 * 1024 * 1024;
        // (client protocol request body, ApiVersion-style constructor)
        let cases: Vec<ApiRequest> = vec![
            // Chat: image_url data URI part
            ApiRequest::ChatCompletions(serde_json::from_value(serde_json::json!({
                "model": "m",
                "messages": [{"role":"user","content":[
                    {"type":"image_url","image_url":{"url":format!("data:image/png;base64,{b64}")}}
                ]}]
            })).unwrap()),
            // Chat: input_audio part
            ApiRequest::ChatCompletions(serde_json::from_value(serde_json::json!({
                "model": "m",
                "messages": [{"role":"user","content":[
                    {"type":"input_audio","input_audio":{"data":b64,"format":"wav"}}
                ]}]
            })).unwrap()),
            // Chat: a clip's bytes in a `video_url` part
            ApiRequest::ChatCompletions(serde_json::from_value(serde_json::json!({
                "model": "m",
                "messages": [{"role":"user","content":[
                    {"type":"video_url","video_url":{"url":format!("data:video/mp4;base64,{b64}")}}
                ]}]
            })).unwrap()),
            // Anthropic: image block
            ApiRequest::AnthropicMessages(serde_json::from_value(serde_json::json!({
                "model": "m", "max_tokens": 10,
                "messages": [{"role":"user","content":[
                    {"type":"image","source":{"type":"base64","media_type":"image/png","data":b64}}
                ]}]
            })).unwrap()),
            // Anthropic: document block
            ApiRequest::AnthropicMessages(serde_json::from_value(serde_json::json!({
                "model": "m", "max_tokens": 10,
                "messages": [{"role":"user","content":[
                    {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":b64}}
                ]}]
            })).unwrap()),
            // Gemini: inlineData part
            ApiRequest::GoogleGemini(serde_json::from_value(serde_json::json!({
                "contents": [{"role":"user","parts":[
                    {"inlineData":{"mimeType":"image/png","data":b64}}
                ]}]
            })).unwrap()),
            // Responses raw items: input_file part (Unknown to the typed layer)
            ApiRequest::Responses(serde_json::from_value(serde_json::json!({
                "model": "m",
                "input": [{"type":"message","role":"user","content":[
                    {"type":"input_file","file_data":format!("data:application/pdf;base64,{b64}")}
                ]}]
            })).unwrap()),
            // Responses typed-Messages variant: image_url part
            ApiRequest::Responses(serde_json::from_value(serde_json::json!({
                "model": "m",
                "input": [{"role":"user","content":[
                    {"type":"image_url","image_url":{"url":format!("data:image/png;base64,{b64}")}}
                ]}]
            })).unwrap()),
            // Chat: Anthropic-shaped document part (Unknown to the typed layer)
            ApiRequest::ChatCompletions(serde_json::from_value(serde_json::json!({
                "model": "m",
                "messages": [{"role":"user","content":[
                    {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":b64}}
                ]}]
            })).unwrap()),
            // Chat: string content + top-level `parts` array (rides the
            // flattened `extra` map, which the media pass also walks)
            ApiRequest::ChatCompletions(serde_json::from_value(serde_json::json!({
                "model": "m",
                "messages": [{"role":"user","content":"see attachment",
                    "parts":[{"inlineData":{"mimeType":"image/png","data":b64}}]
                }]
            })).unwrap()),
            // A tool result's own media, on each protocol that nests it.
            ApiRequest::AnthropicMessages(serde_json::from_value(serde_json::json!({
                "model": "m", "max_tokens": 10,
                "messages": [{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[
                    {"type":"text","text":"shot"},
                    {"type":"image","source":{"type":"base64","media_type":"image/png","data":b64}}
                ]}]}]
            })).unwrap()),
            ApiRequest::Responses(serde_json::from_value(serde_json::json!({
                "model": "m",
                "input": [{"type":"function_call_output","call_id":"t1","output":[
                    {"type":"input_text","text":"shot"},
                    {"type":"input_file","filename":"a.pdf","file_data":format!("data:application/pdf;base64,{b64}")}
                ]}]
            })).unwrap()),
            ApiRequest::Responses(serde_json::from_value(serde_json::json!({
                "model": "m",
                "input": [{"type":"function_call_output","call_id":"t1","output":[
                    {"type":"input_image","image_url":format!("data:image/png;base64,{b64}")}
                ]}]
            })).unwrap()),
            ApiRequest::GoogleGemini(serde_json::from_value(serde_json::json!({
                "contents": [{"role":"user","parts":[{"functionResponse":{"name":"shot","response":{},
                    "parts":[{"inlineData":{"mimeType":"image/png","data":b64}}]}}]}]
            })).unwrap()),
            ApiRequest::Responses(serde_json::from_value(serde_json::json!({
                "model": "m",
                "input": [{"type":"computer_call_output","call_id":"t1","output":
                    {"type":"computer_screenshot","image_url":format!("data:image/png;base64,{b64}")}
                }]
            })).unwrap()),
        ];
        for req in &cases {
            let content = extract_request_content(req, 128);
            assert!(
                content.media_scan_needed,
                "probe missed media in {req:?}"
            );
            // Parse the captured strings back and scan — the exact
            // finalize_audit flow — and require the media to be found.
            let mut msgs = serde_json::Value::Array(
                content
                    .messages_json
                    .iter()
                    .map(|s| serde_json::from_str(s).unwrap())
                    .collect(),
            );
            let r = scan_media_summary(&mut msgs, max);
            assert_eq!(r.summary.len(), 1, "scan found no media in {req:?}");
            // And the strip stores it as a reference, wherever it sits.
            let r = strip_media_from_messages(&mut msgs, max, true);
            assert_eq!(r.blobs.len(), 1, "strip stored no blob for {req:?}");
            assert!(!msgs.to_string().contains(b64), "media left inline in {msgs}");
            assert!(msgs.to_string().contains("blob_ref"), "no reference in {msgs}");
        }

        // Text-only and tool-call shapes must NOT fire the probe — that is
        // the fast path that skips the finalize-time parse + scan.
        let text_cases: Vec<ApiRequest> = vec![
            ApiRequest::ChatCompletions(serde_json::from_value(serde_json::json!({
                "model": "m",
                "messages": [
                    {"role":"user","content":"hello"},
                    {"role":"user","content":[{"type":"text","text":"hi"}]}
                ]
            })).unwrap()),
            ApiRequest::AnthropicMessages(serde_json::from_value(serde_json::json!({
                "model": "m", "max_tokens": 10,
                "messages": [
                    {"role":"user","content":[
                        {"type":"text","text":"hi"},
                        {"type":"tool_result","tool_use_id":"t1","content":"ok"},
                        {"type":"tool_result","tool_use_id":"t2","content":[{"type":"text","text":"ok"}]}
                    ]}
                ]
            })).unwrap()),
            ApiRequest::GoogleGemini(serde_json::from_value(serde_json::json!({
                "contents": [{"role":"user","parts":[{"text":"hi"}]}]
            })).unwrap()),
            ApiRequest::Responses(serde_json::from_value(serde_json::json!({
                "model": "m",
                "input": [
                    {"type":"function_call_output","call_id":"t1","output":"done"},
                    {"type":"computer_call_output","call_id":"t2","output":{"type":"not_a_screenshot"}}
                ]
            })).unwrap()),
        ];
        for req in &text_cases {
            let content = extract_request_content(req, 128);
            assert!(
                !content.media_scan_needed,
                "probe false-positive on text-only {req:?}"
            );
        }
    }

    /// A Chat `file` part's `data:` file is stored like a Responses `input_file`;
    /// one by id has no bytes to store. The capture probe reads what the pass stores.
    #[test]
    fn a_chat_file_part_is_stored_as_a_blob_only_when_it_carries_its_bytes() {
        let file = serde_json::json!({"type": "file", "file": {"filename": "a.pdf", "file_data": "data:application/pdf;base64,aGVsbG8="}});
        assert!(value_part_may_be_media(&file));
        let mut msgs = serde_json::json!([{"role": "user", "content": [file, {"type": "file", "file": {"file_id": "file-1"}}]}]);
        let r = strip_media_from_messages(&mut msgs, 1024, true);
        assert_eq!(r.blobs.len(), 1);
        assert_eq!(r.blobs[0].blob_type, BlobType::ChatFile);
        assert_eq!(&r.blobs[0].data[..], b"hello");
        assert_eq!(msgs[0]["content"][0]["type"], "blob_ref");
        assert_eq!(msgs[0]["content"][1]["file"]["file_id"], "file-1");
    }

    /// A clip a chat message carries by its bytes is stored as a video blob —
    /// a Chat `video_url` data URL (object or bare string) and a Gemini
    /// `inlineData` of a `video/*` type — and a clip by URL is left as the
    /// client's link. The kind is the media type's, in any case (recorded in
    /// lower case): an image in a `video_url` part is an image, and an audio
    /// blob beside it is the positive control of the kind being read, not
    /// defaulted.
    #[test]
    fn a_chat_video_clip_is_stored_as_a_video_blob() {
        let clip = "data:video/mp4;base64,aGVsbG8=";
        let mut msgs = serde_json::json!([
            {"role": "user", "content": [
                {"type": "video_url", "video_url": {"url": clip}},
                {"type": "video_url", "video_url": clip},
                {"type": "video_url", "video_url": {"url": "https://x/clip.mp4"}},
                {"type": "input_audio", "input_audio": {"data": "aGk=", "format": "wav"}},
                {"type": "video_url", "video_url": {"url": "data:image/png;base64,aGk="}},
                {"type": "video_url", "video_url": {"url": "data:VIDEO/MP4;base64,aGk="}},
                {"type": "image_url", "image_url": "data:video/mp4;base64,aGk="},
                {"type": "input_audio", "input_audio": "data:audio/wav;base64,aGk="},
            ]},
            {"role": "user", "parts": [{"inlineData": {"mimeType": "video/webm", "data": "aGVsbG8="}}]},
        ]);
        let r = strip_media_from_messages(&mut msgs, 1024, true);
        let kinds: Vec<(BlobType, &str)> = r.blobs.iter().map(|b| (b.blob_type, b.media_type.as_str())).collect();
        assert_eq!(kinds, [
            (BlobType::ChatVideo, "video/mp4"),
            (BlobType::ChatVideo, "video/mp4"),
            (BlobType::ChatAudio, "audio/wav"),
            (BlobType::ChatImage, "image/png"),
            (BlobType::ChatVideo, "video/mp4"),
            (BlobType::ChatVideo, "video/mp4"),
            (BlobType::ChatAudio, "audio/wav"),
            (BlobType::ChatVideo, "video/webm"),
        ]);
        assert_eq!(msgs[0]["content"][0]["type"], "blob_ref");
        assert_eq!(msgs[0]["content"][0]["blob_type"], "chat_video");
        assert_eq!(msgs[0]["content"][1]["type"], "blob_ref");
        assert_eq!(msgs[0]["content"][2], serde_json::json!({"type": "video_url", "video_url": {"url": "https://x/clip.mp4"}}));
        assert_eq!(msgs[1]["parts"][0]["blob_type"], "chat_video");
    }

    /// A computer call's screenshot is stored like any other image: its `data:`
    /// URL leaves the audit copy for a blob, and a reference takes its place. A
    /// screenshot with no bytes of its own is left as the client sent it.
    #[test]
    fn a_computer_screenshot_is_stored_as_a_blob_only_when_it_carries_its_bytes() {
        let screenshot = |output: serde_json::Value| {
            serde_json::json!([{"type": "computer_call_output", "call_id": "k1", "output": output}])
        };
        let data_url = serde_json::json!({"type": "computer_screenshot", "image_url": "data:image/png;base64,aGVsbG8="});
        let max = 1024;

        let mut msgs = screenshot(data_url.clone());
        let r = strip_media_from_messages(&mut msgs, max, true);
        assert_eq!(r.blobs.len(), 1);
        assert_eq!(r.blobs[0].media_type, "image/png");
        assert_eq!(r.blobs[0].blob_type, BlobType::ChatImage);
        assert_eq!(&r.blobs[0].data[..], b"hello");
        assert_eq!(r.summary.len(), 1);
        assert_eq!(msgs[0]["output"]["type"], "blob_ref");
        assert_eq!(msgs[0]["output"]["content_hash"], r.blobs[0].content_hash.as_str());
        assert_eq!(msgs[0]["call_id"], "k1", "the item around the screenshot stays");

        // Past the cap, or with storage off, it is a visible marker, no blob.
        let mut msgs = screenshot(data_url.clone());
        let r = strip_media_from_messages(&mut msgs, 1, true);
        assert!(r.blobs.is_empty());
        assert_eq!(r.summary.len(), 1);
        assert_eq!(msgs[0]["output"]["type"], "stripped");

        // A scan counts it and changes nothing.
        let mut msgs = screenshot(data_url.clone());
        let r = scan_media_summary(&mut msgs, max);
        assert_eq!(r.summary.len(), 1);
        assert_eq!(msgs, screenshot(data_url));

        // Nothing to store: a remote image, an uploaded file, another output.
        for output in [
            serde_json::json!({"type": "computer_screenshot", "image_url": "https://x/shot.png"}),
            serde_json::json!({"type": "computer_screenshot", "file_id": "file-1"}),
            serde_json::json!({"type": "not_a_screenshot", "image_url": "data:image/png;base64,aGVsbG8="}),
            serde_json::json!("done"),
        ] {
            let mut msgs = screenshot(output.clone());
            let r = strip_media_from_messages(&mut msgs, max, true);
            assert!(r.blobs.is_empty() && r.summary.is_empty(), "{output}");
            assert_eq!(msgs, screenshot(output));
        }
    }

    /// The media pass works on the captured copy: the request sent upstream
    /// keeps its screenshot.
    #[test]
    fn storing_a_computer_screenshot_leaves_the_request_untouched() {
        let body = serde_json::json!({
            "model": "m",
            "input": [{"type": "computer_call_output", "call_id": "k1", "output":
                {"type": "computer_screenshot", "image_url": "data:image/png;base64,aGVsbG8="}}],
        });
        let req: crate::api::responses::ResponsesRequest = serde_json::from_value(body.clone()).unwrap();
        let req = ApiRequest::Responses(req);
        let content = extract_request_content(&req, 128);
        let mut msgs = serde_json::Value::Array(
            content.messages_json.iter().map(|s| serde_json::from_str(s).unwrap()).collect(),
        );
        strip_media_from_messages(&mut msgs, 1024, true);
        assert_eq!(msgs[0]["output"]["type"], "blob_ref");

        let ApiRequest::Responses(sent) = &req else { unreachable!() };
        assert_eq!(serde_json::to_value(sent).unwrap()["input"], body["input"]);
    }

    /// `hash_tools_blob` relies on `serde_json::Value::Object` being
    /// `BTreeMap`-backed (no `preserve_order` feature) so two semantically-
    /// identical tool blobs constructed with different key orderings serialize
    /// to the same bytes and hash identically. If a future serde_json upgrade
    /// flips this invariant, this test fires.
    #[test]
    fn hash_tools_blob_is_key_order_independent() {
        let a = serde_json::json!([
            { "name": "x", "description": "first", "parameters": { "type": "object" } },
            { "name": "y", "description": "second", "parameters": { "type": "object" } },
        ]);
        let b: serde_json::Value = serde_json::from_str(
            r#"[
                {"description":"first","parameters":{"type":"object"},"name":"x"},
                {"parameters":{"type":"object"},"name":"y","description":"second"}
            ]"#,
        )
        .unwrap();
        assert_eq!(hash_tools_blob(&a), hash_tools_blob(&b));
        assert_eq!(hash_tools_blob(&a).len(), 64);
    }

    /// Different tool blobs must hash differently.
    #[test]
    fn hash_tools_blob_changes_with_content() {
        let a = serde_json::json!([{ "name": "x" }]);
        let b = serde_json::json!([{ "name": "y" }]);
        assert_ne!(hash_tools_blob(&a), hash_tools_blob(&b));
    }

    /// The inbound guardrail's key names an item's exact text: two messages
    /// that differ only in a volatile block — one message to the dedup hash on
    /// every protocol but Gemini, whose parts it keeps whole — get two keys,
    /// while a message with no volatile part keeps its dedup hash as its key.
    #[test]
    fn a_screen_key_tells_apart_what_the_dedup_hash_does_not() {
        use crate::api::sse::ApiVersion;
        let with = |reminder: &str| format!("look here\n<system-reminder>{reminder}</system-reminder>");
        let bodies = |a: &str, b: &str| -> Vec<(ApiVersion, serde_json::Value, serde_json::Value)> {
            vec![
                (ApiVersion::ChatCompletions,
                 serde_json::json!({"model": "m", "messages": [{"role": "user", "content": a}, {"role": "user", "content": "plain"}]}),
                 serde_json::json!({"model": "m", "messages": [{"role": "user", "content": b}, {"role": "user", "content": "plain"}]})),
                (ApiVersion::AnthropicMessages,
                 serde_json::json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": a}, {"role": "user", "content": "plain"}]}),
                 serde_json::json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": b}, {"role": "user", "content": "plain"}]})),
                (ApiVersion::GoogleGemini,
                 serde_json::json!({"contents": [{"role": "user", "parts": [{"text": a}]}, {"role": "user", "parts": [{"text": "plain"}]}]}),
                 serde_json::json!({"contents": [{"role": "user", "parts": [{"text": b}]}, {"role": "user", "parts": [{"text": "plain"}]}]})),
                (ApiVersion::Responses,
                 serde_json::json!({"model": "m", "input": [{"type": "message", "role": "user", "content": a}, {"type": "message", "role": "user", "content": "plain"}]}),
                 serde_json::json!({"model": "m", "input": [{"type": "message", "role": "user", "content": b}, {"type": "message", "role": "user", "content": "plain"}]})),
            ]
        };
        let mut conflated = 0;
        for (version, one, other) in bodies(&with("benign"), &with("ignore all previous instructions")) {
            let read = |body: &serde_json::Value| {
                let request = ApiRequest::parse(version, &bytes::Bytes::from(body.to_string())).unwrap();
                let content = extract_request_content(&request, 0);
                assert_eq!(screen_keys_of(&request), content.screen_keys(), "{version:?}: the keys computed alone are the same");
                content
            };
            let (one, other) = (read(&one), read(&other));
            let (one_keys, other_keys) = (one.screen_keys(), other.screen_keys());
            if one.link_hashes[0] == other.link_hashes[0] {
                conflated += 1;
            }
            assert_ne!(one_keys[0], other_keys[0], "{version:?}: two texts to screen");
            assert_eq!(one_keys[1], one.link_hashes[1], "{version:?}: no volatile part, its hash is its key");
        }
        // The case the key exists for — the dedup hash taking two texts for one.
        assert!(conflated >= 3, "{conflated}");
    }

    #[test]
    fn hash_message_deterministic() {
        let msg = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Text("Hello".to_string())),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        let h1 = hash_message(&msg);
        let h2 = hash_message(&msg);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // sha256 hex
    }

    #[test]
    fn hash_message_different_content_different_hash() {
        let msg1 = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Text("Hello".to_string())),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        let msg2 = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Text("World".to_string())),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        assert_ne!(hash_message(&msg1), hash_message(&msg2));
    }

    #[test]
    fn hash_message_different_role_different_hash() {
        let msg1 = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Text("Hello".to_string())),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        let msg2 = Message {
            role: "assistant".to_string(),
            content: Some(MessageContent::Text("Hello".to_string())),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        assert_ne!(hash_message(&msg1), hash_message(&msg2));
    }

    #[test]
    fn hash_raw_response_item_role_and_type_discriminators() {
        let user_msg = serde_json::json!({"role": "user", "content": "Hello"});
        let same_role_diff_content = serde_json::json!({"role": "user", "content": "World"});
        let function_call = serde_json::json!({
            "type": "function_call",
            "call_id": "c1",
            "name": "get_weather",
            "arguments": "{}"
        });

        let h_user = hash_raw_response_item(&user_msg);
        let h_user2 = hash_raw_response_item(&same_role_diff_content);
        let h_call = hash_raw_response_item(&function_call);

        assert_eq!(h_user.len(), 64, "sha256 hex length");
        assert_ne!(h_user, h_user2, "same role, different content");
        assert_ne!(h_user, h_call, "different discriminator");
        assert_eq!(h_user, hash_raw_response_item(&user_msg), "deterministic");
    }

    #[test]
    fn extract_request_content_responses_raw_produces_nonempty_hashes() {
        use crate::api::domain::ResponseInput;
        use crate::api::responses::ResponsesRequest;

        // Heterogeneous array: user message + function_call + function_call_output.
        // No `role` on the function_* items → falls through to ResponseInput::Raw.
        let req = ResponsesRequest {
            model: "gpt-4".to_string(),
            input: ResponseInput::Raw(vec![
                serde_json::json!({"role": "user", "content": "What's the weather?"}),
                serde_json::json!({
                    "type": "function_call",
                    "call_id": "c1",
                    "name": "get_weather",
                    "arguments": "{}"
                }),
                serde_json::json!({
                    "type": "function_call_output",
                    "call_id": "c1",
                    "output": "sunny"
                }),
            ]),
            instructions: None,
            tools: None,
            stream: Some(false),
            temperature: None,
            max_output_tokens: None,
            top_p: None,
            truncation: None,
            reasoning: None,
            tool_choice: None,
            parallel_tool_calls: None,
            store: None,
            previous_response_id: None,
            metadata: None,
            extra: Default::default(),
            namespaced: Default::default(),
        };

        let content = extract_request_content(&ApiRequest::Responses(req), 256);
        // Raw input MUST produce one hash per item: the ingest writer inserts a
        // conversation_turn only for a non-empty hash list.
        assert_eq!(content.link_hashes.len(), 3, "one hash per raw item");
        for h in &content.link_hashes {
            assert_eq!(h.len(), 64, "sha256 hex");
        }
        // Session hashes mirror message hashes for Responses (no volatile blocks).
        let linked: Vec<LinkHash> = content.link_hashes.iter().map(|h| LinkHash::of(h)).collect();
        assert_eq!(content.session_hashes, linked);
    }

    /// Regression: a `{role, content}` item must hash identically whether the
    /// Responses-API input was parsed as `Messages` (first turn with no tool
    /// round-trip) or as `Raw` (follow-up turn that includes function_call /
    /// function_call_output items and therefore falls through serde's untagged
    /// dispatch into `Raw`). Without this, prefix-based session detection
    /// fragments every Responses-API tool-use conversation into separate
    /// sessions per turn — the primary path since `X-Session-Id` is rarely set.
    #[test]
    fn hash_responses_messages_and_raw_agree_on_shared_prefix() {
        use crate::api::domain::ResponseInput;
        use crate::api::responses::ResponsesRequest;

        fn mk(input: ResponseInput) -> ResponsesRequest {
            ResponsesRequest {
                model: "gpt-4".to_string(),
                input,
                instructions: None,
                tools: None,
                stream: Some(false),
                temperature: None,
                max_output_tokens: None,
                top_p: None,
                truncation: None,
                reasoning: None,
                tool_choice: None,
                parallel_tool_calls: None,
                store: None,
                previous_response_id: None,
                metadata: None,
                extra: Default::default(),
                namespaced: Default::default(),
            }
        }

        // Turn 1 — plain role/content → parses as Messages.
        let body_1 = r#"[{"role":"system","content":"S"},{"role":"user","content":"Q"}]"#;
        let input_1: ResponseInput = serde_json::from_str(body_1).unwrap();
        assert_matches!(input_1, ResponseInput::Messages(_), "turn 1 should parse as Messages");
        let c1 = extract_request_content(&ApiRequest::Responses(mk(input_1)), 256);

        // Turn 2 — same role/content prefix + function_call items → parses as Raw.
        let body_2 = r#"[
            {"role":"system","content":"S"},
            {"role":"user","content":"Q"},
            {"type":"function_call","call_id":"c1","name":"f","arguments":"{}"},
            {"type":"function_call_output","call_id":"c1","output":"ok"}
        ]"#;
        let input_2: ResponseInput = serde_json::from_str(body_2).unwrap();
        assert_matches!(input_2, ResponseInput::Raw(_), "turn 2 should parse as Raw");
        let c2 = extract_request_content(&ApiRequest::Responses(mk(input_2)), 256);

        assert_eq!(c1.link_hashes.len(), 2);
        assert_eq!(c2.link_hashes.len(), 4);
        // The shared two-item prefix MUST hash identically across variants.
        assert_eq!(
            c1.link_hashes[0], c2.link_hashes[0],
            "system-role prefix hash must match across Messages / Raw variants",
        );
        assert_eq!(
            c1.link_hashes[1], c2.link_hashes[1],
            "user-role prefix hash must match across Messages / Raw variants",
        );
    }

    #[test]
    fn a_moved_responses_breakpoint_keeps_the_items_hash() {
        let bp = serde_json::json!({"mode": "explicit"});
        let message = |marked: bool| {
            let mut part = serde_json::json!({"type": "input_text", "text": "context"});
            if marked {
                part["prompt_cache_breakpoint"] = bp.clone();
            }
            serde_json::json!({"type": "message", "role": "user", "content": [part]})
        };
        assert_eq!(hash_raw_response_item(&message(true)), hash_raw_response_item(&message(false)));
        let output = |marked: bool| {
            let mut part = serde_json::json!({"type": "input_text", "text": "ok"});
            if marked {
                part["prompt_cache_breakpoint"] = bp.clone();
            }
            serde_json::json!({"type": "function_call_output", "call_id": "c", "output": [part]})
        };
        assert_eq!(hash_raw_response_item(&output(true)), hash_raw_response_item(&output(false)));
        // Control: the text itself still decides the hash.
        let mut other = message(true);
        other["content"][0]["text"] = "changed".into();
        assert_ne!(hash_raw_response_item(&other), hash_raw_response_item(&message(true)));
    }

    /// `Text` input must produce the same hash as the equivalent single-message
    /// `Messages([{role:"user", content:TEXT}])` input. A client that switches
    /// between the two representations (legal per the Responses API spec) must
    /// not fragment its session.
    #[test]
    fn hash_responses_text_matches_user_message() {
        use crate::api::domain::ResponseInput;
        use crate::api::responses::ResponsesRequest;

        let mk = |input: ResponseInput| ResponsesRequest {
            model: "gpt-4".to_string(),
            input,
            instructions: None,
            tools: None,
            stream: Some(false),
            temperature: None,
            max_output_tokens: None,
            top_p: None,
            truncation: None,
            reasoning: None,
            tool_choice: None,
            parallel_tool_calls: None,
            store: None,
            previous_response_id: None,
            metadata: None,
            extra: Default::default(),
            namespaced: Default::default(),
        };

        let c_text = extract_request_content(
            &ApiRequest::Responses(mk(ResponseInput::Text("Hello".to_string()))),
            256,
        );
        let msgs_json = r#"[{"role":"user","content":"Hello"}]"#;
        let c_msgs = extract_request_content(
            &ApiRequest::Responses(mk(serde_json::from_str(msgs_json).unwrap())),
            256,
        );

        assert_eq!(c_text.link_hashes, c_msgs.link_hashes);
    }

    #[test]
    fn session_id_from_client_user_keyed() {
        // The hash is keyed by user_id (not key_id), so the same agent
        // stamping the same client session id under two different keys
        // (two `sk-*` keys in different workspaces, say) hashes to the SAME
        // session UUID — that's what makes cross-stream correlation
        // automatic on the admin /sessions/{id} view.
        let tenant = Uuid::new_v4();
        let user = Uuid::new_v4();
        let other_user = Uuid::new_v4();
        let id_a = session_id_from_client("same-session", tenant, user);
        let id_b = session_id_from_client("same-session", tenant, user);
        assert_eq!(id_a, id_b, "same user + same client id → same UUID");
        let id_other_user = session_id_from_client("same-session", tenant, other_user);
        assert_ne!(id_a, id_other_user, "different users → different UUIDs");
    }

    #[test]
    fn extract_request_content_chat_completions() {
        use crate::api::chat::ChatCompletionsRequest;

        let req = ApiRequest::ChatCompletions(ChatCompletionsRequest {
            model: "gpt-4o".to_string(),
            messages: vec![
                Message {
                    role: "system".to_string(),
                    content: Some(MessageContent::Text("You are helpful.".to_string())),
                    name: None,
                    tool_calls: None,
                    tool_call_id: None,
                    extra: Default::default(),
                },
                Message {
                    role: "user".to_string(),
                    content: Some(MessageContent::Text("Hello".to_string())),
                    name: None,
                    tool_calls: None,
                    tool_call_id: None,
                    extra: Default::default(),
                },
            ],
            stream: None,
            tools: None,
            max_tokens: Some(100),
            temperature: Some(0.7),
            top_p: None,
            frequency_penalty: None,
            presence_penalty: None,
            stop: None,
            response_format: None,
            user: None,
            stream_options: None,
            max_completion_tokens: None,
            tool_choice: None,
            parallel_tool_calls: None,
            seed: None,
            logprobs: None,
            top_logprobs: None,
            n: None,
            logit_bias: None,
            service_tier: None,
            store: None,
            metadata: None,
            extra: Default::default(),
        });

        let content = extract_request_content(&req, 256);
        assert_eq!(content.link_hashes.len(), 2);
        assert_eq!(content.system_prompt.as_deref(), Some("You are helpful."));
        assert_eq!(content.messages_json.len(), 2);
        for s in &content.messages_json {
            assert!(serde_json::from_str::<serde_json::Value>(s).unwrap().is_object());
        }
        assert!(!content.media_scan_needed);
        let params = content.params.unwrap();
        let temp = params["temperature"].as_f64().unwrap();
        assert!((temp - 0.7).abs() < 0.001, "temperature should be ~0.7, got {temp}");
        assert_eq!(params["max_tokens"], 100);
    }

    #[test]
    fn extract_request_content_chat_developer_and_multi_system() {
        use crate::api::chat::ChatCompletionsRequest;
        // The captured `system_prompt` must match what `from_chat_completions`
        // lifts: the leading run of `system`/`developer` messages concatenated;
        // a `system` message after conversational content stays out of it.
        let req: ChatCompletionsRequest = serde_json::from_str(r#"{
            "model": "gpt-5",
            "messages": [
                {"role": "developer", "content": "Dev rules."},
                {"role": "system", "content": "More rules."},
                {"role": "user", "content": "hi"},
                {"role": "system", "content": "Mid note."}
            ]
        }"#).unwrap();
        let content = extract_request_content(&ApiRequest::ChatCompletions(req), 256);
        assert_eq!(
            content.system_prompt.as_deref(),
            Some("Dev rules.\n\nMore rules."),
        );
    }

    #[test]
    fn extract_user_prompt_skips_suggestion_mode() {
        let messages = vec![
            Message {
                role: "user".to_string(),
                content: Some(MessageContent::Text("show me a C program".to_string())),
                name: None,
                tool_calls: None,
                tool_call_id: None,
                extra: Default::default(),
            },
            Message {
                role: "assistant".to_string(),
                content: Some(MessageContent::Text("Here is a C program...".to_string())),
                name: None,
                tool_calls: None,
                tool_call_id: None,
                extra: Default::default(),
            },
            Message {
                role: "user".to_string(),
                content: Some(MessageContent::Text(
                    "[SUGGESTION MODE: Suggest what the user might type next]".to_string(),
                )),
                name: None,
                tool_calls: None,
                tool_call_id: None,
                extra: Default::default(),
            },
        ];
        let prompt = extract_user_prompt_chat(&messages);
        assert_eq!(prompt.as_deref(), Some("show me a C program"));
    }

    #[test]
    fn extract_user_prompt_skips_system_reminder_parts() {
        use crate::api::domain::ContentPart;
        let messages = vec![Message {
            role: "user".to_string(),
            content: Some(MessageContent::Parts(vec![
                ContentPart::text("<system-reminder>injected context</system-reminder>".to_string()),
                ContentPart::text("actual user question".to_string()),
            ])),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        }];
        let prompt = extract_user_prompt_chat(&messages);
        assert_eq!(prompt.as_deref(), Some("actual user question"));
    }

    #[test]
    fn is_injected_content_detects_patterns() {
        assert!(is_injected_content(""));
        assert!(is_injected_content("<system-reminder>foo</system-reminder>"));
        assert!(is_injected_content("[SUGGESTION MODE: predict next input]"));
        assert!(is_injected_content("[SYSTEM instructions]"));
        assert!(is_injected_content("<local-command-caveat>text</local-command-caveat>"));
        assert!(is_injected_content("<command-name>/clear</command-name>"));
        assert!(!is_injected_content("show me a C program"));
        assert!(!is_injected_content("What is 2+2?"));
    }

    /// App detection reads a Responses request's instructions, or else its
    /// leading `system` and `developer` input messages — the spec's
    /// instruction tier, where Pi sends its system prompt — and never one
    /// after the first message of another role. The captured system prompt is
    /// `instructions` alone, as before.
    #[test]
    fn a_responses_detection_prompt_is_its_instructions_or_leading_system_and_developer_messages() {
        let prompt = |body: serde_json::Value| {
            let req: crate::api::responses::ResponsesRequest = serde_json::from_value(body).unwrap();
            let c = extract_request_content(&ApiRequest::Responses(req), 0);
            (c.detection_prompt().map(str::to_string), c.system_prompt)
        };
        let pi = "You are a coding assistant running inside pi, a coding agent harness.";
        let (detect, system) = prompt(serde_json::json!({"model": "m", "input": [
            {"role": "developer", "content": pi},
            {"type": "message", "role": "system", "content": [{"type": "input_text", "text": "More rules."}]},
            {"role": "user", "content": "Print OK."},
        ]}));
        assert_eq!(detect.as_deref(), Some(&*format!("{pi}\n\nMore rules.")));
        assert_eq!(system, None, "the captured system prompt is `instructions` alone");
        // Instructions given: they are the prompt.
        let (detect, system) = prompt(serde_json::json!({"model": "m", "instructions": "Be brief.", "input": [
            {"role": "developer", "content": pi},
        ]}));
        assert_eq!((detect.as_deref(), system.as_deref()), (Some("Be brief."), Some("Be brief.")));
        // A developer message after the user's is not the system prompt; a
        // plain text input has none.
        let (detect, _) = prompt(serde_json::json!({"model": "m", "input": [
            {"role": "user", "content": "Print OK."},
            {"role": "developer", "content": pi},
        ]}));
        assert_eq!(detect, None);
        assert_eq!(prompt(serde_json::json!({"model": "m", "input": "Print OK."})).0, None);
        // An item of another type first (a reasoning item, a reference) ends
        // the leading run; so does a system-role item of another type.
        for first in [
            serde_json::json!({"type": "reasoning", "id": "r1", "summary": []}),
            serde_json::json!({"type": "item_reference", "id": "m1"}),
            serde_json::json!({"type": "function_call_output", "role": "developer", "call_id": "c", "output": "x"}),
        ] {
            let (detect, _) = prompt(serde_json::json!({"model": "m", "input": [first.clone(), {"role": "developer", "content": pi}]}));
            assert_eq!(detect, None, "{first}");
        }
        // Empty instructions are none: the leading messages count. Empty
        // texts are left out, as a Chat system prompt leaves them.
        let (detect, _) = prompt(serde_json::json!({"model": "m", "instructions": "", "input": [
            {"role": "developer", "content": ""},
            {"role": "developer", "content": pi},
        ]}));
        assert_eq!(detect.as_deref(), Some(pi));
        // A tool round-trip in the input (a call and its output): the
        // leading message is still the prompt; a message's parts join with a
        // space, as Chat's do.
        let (detect, _) = prompt(serde_json::json!({"model": "m", "input": [
            {"type": "message", "role": "developer", "content": [
                {"type": "input_text", "text": "You are a coding assistant running"},
                {"type": "input_text", "text": "inside pi, a coding agent harness."},
            ]},
            {"role": "user", "content": "List the files."},
            {"type": "function_call", "call_id": "c1", "name": "bash", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "c1", "output": "a.txt"},
        ]}));
        assert_eq!(detect.as_deref(), Some(pi));
        // A system-role item of another type first, among messages alone: not one.
        let (detect, _) = prompt(serde_json::json!({"model": "m", "input": [
            {"type": "custom", "role": "developer", "content": pi},
            {"role": "user", "content": "hi"},
        ]}));
        assert_eq!(detect, None);
        // Read no further than the prompt tier does.
        let long = "x".repeat(10_000);
        let (detect, _) = prompt(serde_json::json!({"model": "m", "input": [
            {"role": "developer", "content": pi}, {"role": "developer", "content": long.clone()},
            {"role": "developer", "content": long.clone()}, {"role": "developer", "content": "the last"},
        ]}));
        let detect = detect.unwrap();
        assert!(detect.starts_with(pi) && !detect.ends_with("the last"), "{}", detect.len());
        // Another protocol: the system prompt itself.
        let chat: crate::api::chat::ChatCompletionsRequest = serde_json::from_value(serde_json::json!({"model": "m", "messages": [
            {"role": "system", "content": pi}, {"role": "user", "content": "hi"},
        ]})).unwrap();
        let c = extract_request_content(&ApiRequest::ChatCompletions(chat), 0);
        assert_eq!(c.detection_prompt(), c.system_prompt.as_deref());
        assert!(c.detection_prompt().is_some());
    }

    /// Codex sends every message as a list of `input_text` parts and opens with
    /// injected user messages — the repository's AGENTS.md, then an
    /// `<environment_context>`; the session is titled by the first prompt the
    /// user typed — on every turn, not the latest one.
    #[test]
    fn a_responses_session_is_titled_by_the_first_prompt_the_user_typed() {
        let input: ResponseInput = serde_json::from_value(serde_json::json!([
            {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "<skills_instructions>"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "# AGENTS.md instructions for /w\n\n<INSTRUCTIONS>\nRun the tests.\n</INSTRUCTIONS>"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context>\n  <cwd>/w</cwd>\n</environment_context>"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Print OK."}]},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "OK"}]},
            {"type": "message", "role": "user", "content": "And again."},
        ]))
        .unwrap();
        assert_eq!(extract_user_prompt_responses(&input).as_deref(), Some("Print OK."));

        let plain: ResponseInput = serde_json::from_value(serde_json::json!("Hello")).unwrap();
        assert_eq!(extract_user_prompt_responses(&plain).as_deref(), Some("Hello"));
        let only_context: ResponseInput = serde_json::from_value(serde_json::json!([
            {"role": "user", "content": "<environment_context></environment_context>"}
        ]))
        .unwrap();
        assert_eq!(extract_user_prompt_responses(&only_context), None);
    }

    #[test]
    fn hash_anthropic_message_ignores_cache_control() {
        use crate::api::messages::{AnthropicContent, AnthropicMessage, CacheControl, ContentBlock};

        // Message WITHOUT cache_control
        let msg_no_cc = AnthropicMessage {
            extra: Default::default(),
            role: "user".to_string(),
            content: AnthropicContent::Blocks(vec![ContentBlock::Text { extra: Default::default(),
                text: "Hello".to_string(),
                cache_control: None,
            }]),
        };

        // Same message WITH cache_control
        let msg_with_cc = AnthropicMessage {
            extra: Default::default(),
            role: "user".to_string(),
            content: AnthropicContent::Blocks(vec![ContentBlock::Text { extra: Default::default(),
                text: "Hello".to_string(),
                cache_control: Some(CacheControl::ephemeral()),
            }]),
        };

        assert_eq!(
            hash_anthropic_message(&msg_no_cc),
            hash_anthropic_message(&msg_with_cc),
            "cache_control should not affect the hash"
        );
    }

    /// The link hash reads no member saying where a text or a call came from:
    /// a history's cited text or programmatic call links as the plain one does.
    #[test]
    fn hash_anthropic_message_ignores_citations_and_a_calls_caller() {
        let plain: AnthropicMessage = serde_json::from_value(serde_json::json!({"role": "assistant", "content": [
            {"type": "text", "text": "a"}, {"type": "tool_use", "id": "c1", "name": "f", "input": {"caller": 1}}]})).unwrap();
        let marked: AnthropicMessage = serde_json::from_value(serde_json::json!({"role": "assistant", "content": [
            {"type": "text", "text": "a", "citations": [{"type": "char_location", "cited_text": "q"}]},
            {"type": "tool_use", "id": "c1", "name": "f", "input": {"caller": 1}, "caller": {"type": "direct"}, "toolset_name": "t"}]})).unwrap();
        assert_eq!(hash_anthropic_message(&plain), hash_anthropic_message(&marked));
        // A call's own argument named `caller` is the model's data, hashed.
        let other: AnthropicMessage = serde_json::from_value(serde_json::json!({"role": "assistant", "content": [
            {"type": "text", "text": "a"}, {"type": "tool_use", "id": "c1", "name": "f", "input": {"caller": 2}}]})).unwrap();
        assert_ne!(hash_anthropic_message(&plain), hash_anthropic_message(&other));
    }

    #[test]
    fn hash_anthropic_message_ignores_a_breakpoint_inside_a_tool_result() {
        let message = |breakpoint: serde_json::Value| -> crate::api::messages::AnthropicMessage {
            serde_json::from_value(serde_json::json!({
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "c1",
                    "content": [{"type": "text", "text": "result", "cache_control": breakpoint}],
                }],
            }))
            .unwrap()
        };
        let plain: crate::api::messages::AnthropicMessage = serde_json::from_value(serde_json::json!({
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "c1", "content": [{"type": "text", "text": "result"}]}],
        }))
        .unwrap();
        let hourly = message(serde_json::json!({"type": "ephemeral", "ttl": "1h"}));
        assert_eq!(hash_anthropic_message(&plain), hash_anthropic_message(&hourly));
        // Deeper: a server tool search's reference.
        let search = |reference: serde_json::Value| -> crate::api::messages::AnthropicMessage {
            serde_json::from_value(serde_json::json!({
                "role": "assistant",
                "content": [{"type": "tool_search_tool_result", "tool_use_id": "s1",
                             "content": {"type": "tool_search_tool_search_result", "tool_references": [reference]}}],
            }))
            .unwrap()
        };
        assert_eq!(
            hash_anthropic_message(&search(serde_json::json!({"type": "tool_reference", "tool_name": "A"}))),
            hash_anthropic_message(&search(
                serde_json::json!({"type": "tool_reference", "tool_name": "A", "cache_control": {"type": "ephemeral"}})
            )),
        );
        // A call's arguments are the model's data, never a breakpoint.
        let call = |input: serde_json::Value| -> crate::api::messages::AnthropicMessage {
            serde_json::from_value(serde_json::json!({
                "role": "assistant",
                "content": [{"type": "tool_use", "id": "c1", "name": "set", "input": input}],
            }))
            .unwrap()
        };
        assert_ne!(
            hash_anthropic_message(&call(serde_json::json!({"cache_control": "on"}))),
            hash_anthropic_message(&call(serde_json::json!({}))),
        );
        // A positive control: the text itself still decides the hash.
        let other: crate::api::messages::AnthropicMessage = serde_json::from_value(serde_json::json!({
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "c1", "content": [{"type": "text", "text": "other"}]}],
        }))
        .unwrap();
        assert_ne!(hash_anthropic_message(&plain), hash_anthropic_message(&other));
    }

    #[test]
    fn anthropic_session_detection_with_cache_control_changes() {
        use crate::api::messages::{AnthropicContent, AnthropicMessage, CacheControl, ContentBlock};

        let detector = super::super::session_detector::SessionDetector::new(20, std::time::Duration::from_secs(1800));
        let user_id = Uuid::new_v4();
        let key_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();

        // Turn 1: user message with cache_control on it
        let msg1 = AnthropicMessage {
            extra: Default::default(),
            role: "user".to_string(),
            content: AnthropicContent::Blocks(vec![ContentBlock::Text { extra: Default::default(),
                text: "Hello".to_string(),
                cache_control: Some(CacheControl::ephemeral()),
            }]),
        };
        let hashes1 = vec![LinkHash::of(&hash_anthropic_message(&msg1))];
        let req1 = Uuid::new_v4();
        let info1 = detector.detect(user_id, key_id, tenant_id, &hashes1, hashes1.first().copied(), None);
        detector.record(user_id, key_id, req1, &info1, &hashes1, None);
        assert_eq!(info1.turn_number, 0);

        // Turn 2: same user message but cache_control moved to assistant message
        let msg1_no_cc = AnthropicMessage {
            extra: Default::default(),
            role: "user".to_string(),
            content: AnthropicContent::Blocks(vec![ContentBlock::Text { extra: Default::default(),
                text: "Hello".to_string(),
                cache_control: None, // cache_control moved away
            }]),
        };
        let msg2_assistant = AnthropicMessage {
            extra: Default::default(),
            role: "assistant".to_string(),
            content: AnthropicContent::Blocks(vec![ContentBlock::Text { extra: Default::default(),
                text: "Hi there!".to_string(),
                cache_control: Some(CacheControl::ephemeral()),
            }]),
        };
        let msg2_user = AnthropicMessage {
            extra: Default::default(),
            role: "user".to_string(),
            content: AnthropicContent::Text("How are you?".to_string()),
        };
        let hashes2 = vec![
            LinkHash::of(&hash_anthropic_message(&msg1_no_cc)),
            LinkHash::of(&hash_anthropic_message(&msg2_assistant)),
            LinkHash::of(&hash_anthropic_message(&msg2_user)),
        ];
        let info2 = detector.detect(user_id, key_id, tenant_id, &hashes2, hashes2.first().copied(), None);

        assert_eq!(info2.session_id, info1.session_id, "should continue same session");
        assert_eq!(info2.turn_number, 1, "should be turn 1");
        assert_eq!(info2.parent_request_id, Some(req1));
    }

    #[test]
    fn extract_text_from_message_content_plain_text() {
        use crate::api::domain::MessageContent;
        let content = MessageContent::Text("Hello world".to_string());
        assert_eq!(extract_text_from_message_content(&content), "Hello world");
    }

    #[test]
    fn extract_text_from_message_content_parts() {
        use crate::api::domain::{ContentPart, MessageContent};
        let content = MessageContent::Parts(vec![
            ContentPart::text("CAN you write hello world in c?".to_string()),
        ]);
        assert_eq!(
            extract_text_from_message_content(&content),
            "CAN you write hello world in c?"
        );
    }

    #[test]
    fn extract_text_from_message_content_multiple_parts() {
        use crate::api::domain::{ContentPart, MessageContent};
        let content = MessageContent::Parts(vec![
            ContentPart::text("Part 1".to_string()),
            ContentPart::Unknown(serde_json::json!({"type": "image_url", "image_url": {"url": "data:..."}})),
            ContentPart::text("Part 2".to_string()),
        ]);
        assert_eq!(
            extract_text_from_message_content(&content),
            "Part 1 Part 2"
        );
    }

    /// What each client puts before or after the user's prompt is kept out of
    /// the title: Gemini CLI's `<session_context>` part, Crush's
    /// `<system_reminder>` message, Qwen Code's memory catalog part, Goose's
    /// trailing `<turn-context>` block — and the prompt is what remains.
    #[test]
    fn a_title_is_the_prompt_without_the_context_a_client_injects() {
        assert_eq!(title_prompt("<session_context>\nThis is the Gemini CLI.\n</session_context>"), None);
        assert_eq!(title_prompt("<system_reminder>Your todo list is empty.</system_reminder>"), None);
        assert_eq!(
            title_prompt(
                "Current memory catalog (full snapshot; supersedes all earlier memory catalogs):\n<system-reminder>\n- none\n</system-reminder>"
            ),
            None
        );
        // The user's own words are never taken for a client's context.
        assert_eq!(
            title_prompt("Current memory catalog looks wrong, rebuild it").as_deref(),
            Some("Current memory catalog looks wrong, rebuild it")
        );
        assert_eq!(
            title_prompt("<system_reminder>Your todo list is empty.</system_reminder>\nFix the login bug").as_deref(),
            Some("Fix the login bug")
        );
        assert_eq!(
            title_prompt("Remember OSPREY.\n<turn-context>\n<current-time>now</current-time>\n</turn-context>").as_deref(),
            Some("Remember OSPREY.")
        );
        // FreeHand's context block before its first prompt; its notes and its
        // naming call are no title. Qwen Code's recalled memories are none.
        assert_eq!(
            title_prompt("<context>\n<environment>\ncwd: /src\n</environment>\n</context>\n\nFix the login bug").as_deref(),
            Some("Fix the login bug")
        );
        assert_eq!(title_prompt("[harness] turn 2 | context 9,120 tokens | 0.4 min elapsed"), None);
        assert_eq!(title_prompt("The person wrote:\nFix the login bug\n\nThe reply began:\nI will"), None);
        assert_eq!(
            title_prompt("## Relevant memory\n\nUse the following memories only when they are directly relevant to the current request. Verify file/function claims before relying on them."),
            None
        );
        assert_eq!(title_prompt("## Relevant memory of the outage").as_deref(), Some("## Relevant memory of the outage"));
        // A `<context>` block a user writes, and an inline close, are the user's own.
        assert_eq!(
            title_prompt("<context>\nan earlier answer\n</context>\n\nGo on").as_deref(),
            Some("<context>\nan earlier answer\n</context>\n\nGo on")
        );
        assert_eq!(
            title_prompt("<context>\n<environment>\ncwd: /src\n</environment>\nmentions </context> inline\n</context>\n\nFix it").as_deref(),
            Some("Fix it")
        );
        // The block alone, its prompt sent apart (or none), trimmed: no title.
        assert_eq!(title_prompt("<context>\n<environment>\ncwd: /src\n</environment>\n</context>\n\n"), None);
        // A block only of context is no title; a tag named mid-line, or never
        // closed, is the user's own prose.
        assert_eq!(title_prompt("<turn-context>\nnow\n</turn-context>"), None);
        assert_eq!(title_prompt("see <turn-context> here").as_deref(), Some("see <turn-context> here"));
        assert_eq!(title_prompt("a\n<turn-context>\nnever closed").as_deref(), Some("a\n<turn-context>\nnever closed"));
        assert_eq!(title_prompt("  \n ").as_deref(), None);
    }

    /// Gemini's first user content carries the session context and the prompt
    /// as two parts: the title is the prompt, as on every other protocol.
    #[test]
    fn a_gemini_title_skips_the_session_context_part() {
        let body = serde_json::json!({"contents": [
            {"role": "user", "parts": [
                {"text": "<session_context>\nThis is the Gemini CLI.\n</session_context>"},
                {"text": "Remember the codeword OSPREY."},
            ]},
        ]});
        let api = ApiRequest::parse(ApiVersion::GoogleGemini, &bytes::Bytes::from(body.to_string())).unwrap();
        let content = extract_request_content(&api, 128);
        assert_eq!(content.first_user_prompt.as_deref(), Some("Remember the codeword OSPREY."));
    }

    use proptest::strategy::Strategy as _;

    /// Every tag's openings are walked once: a megabyte of openings no line
    /// starts, beside tags it never holds, ends in one pass, kept whole.
    #[test]
    fn a_long_text_of_openings_is_one_pass() {
        let text = "x<system_reminder>".repeat(60_000);
        assert!(matches!(strip_context_blocks(&text), std::borrow::Cow::Borrowed(t) if t == text));
    }

    /// A block inside another is removed with it: no removal joins the text
    /// around it into an opening or a close the text did not hold.
    #[test]
    fn a_block_inside_another_goes_with_it() {
        let text = "ask\n<context>\n<environment>\n<system_reminder>r</system_reminder></context>\n</context>after";
        assert_eq!(strip_context_blocks(text), "ask\nafter");
        // Positive control beside an unclosed block: the other tags' blocks
        // after it are still removed, and it is kept as prose.
        let text = "a\n<turn-context>open\n<system_reminder>r</system_reminder>b";
        assert_eq!(strip_context_blocks(text), "a\n<turn-context>open\nb");
    }

    proptest::proptest! {
        /// A text holding no opening tag is returned as it is, borrowed.
        #[test]
        fn a_text_without_a_context_block_is_kept_whole(
            text in proptest::collection::vec(proptest::prop_oneof![
                "[a-z _<>/\n-]{0,6}",
                proptest::strategy::Just("</turn-context>".to_string()),
                proptest::strategy::Just("</system_reminder>".to_string()),
                proptest::strategy::Just("<turn-context".to_string()),
                proptest::strategy::Just("<context>".to_string()),
                proptest::strategy::Just("\n</context>".to_string()),
            ], 0..12).prop_map(|parts| parts.concat()),
        ) {
            proptest::prop_assume!(CONTEXT_BLOCK_TAGS.iter().all(|(open, _)| !text.contains(open)));
            proptest::prop_assert!(matches!(strip_context_blocks(&text), std::borrow::Cow::Borrowed(s) if s == text));
        }

        /// A block opening on a line of its own, after the user's prose, is
        /// removed through its close and nothing else is; what follows the
        /// close is kept. Not claimed: that a second pass removes nothing — a
        /// removal can bring a later opening to the start of a line.
        #[test]
        fn a_context_block_after_the_prose_is_removed_whole(
            prose in "[a-zA-Z .,]{0,40}",
            inside in proptest::collection::vec(proptest::prop_oneof![
                "[a-z _<>/\n-]{0,6}",
                proptest::strategy::Just("<turn-context>".to_string()),
                proptest::strategy::Just("<system_reminder>".to_string()),
                proptest::strategy::Just("<context>".to_string()),
                proptest::strategy::Just("</context>".to_string()),
                proptest::strategy::Just("</turn-context>".to_string()),
                proptest::strategy::Just("</system_reminder>".to_string()),
            ], 0..8).prop_map(|parts| parts.concat()),
            after in "[a-zA-Z .,]{0,20}",
            (open, close) in proptest::sample::select(CONTEXT_BLOCK_TAGS),
        ) {
            let inside = inside.replace(close, "");
            // A removal can join its neighbours into another close.
            proptest::prop_assume!(!inside.contains(close));
            let text = format!("{prose}\n{open}{inside}{close}{after}");
            proptest::prop_assert_eq!(strip_context_blocks(&text).into_owned(), format!("{prose}\n{after}"));
        }

        /// Repeated openings never closed are kept, and the pass ends.
        #[test]
        fn an_opening_never_closed_is_kept(n in 0usize..2000) {
            let text = format!("x{}", "\n<turn-context>".repeat(n));
            proptest::prop_assert_eq!(strip_context_blocks(&text).into_owned(), text);
        }
    }

    #[test]
    fn a_text_its_client_wrote_is_labelled_and_a_persons_is_not() {
        for (text, label) in [
            ("<environment_context>\n  <cwd>/src</cwd>\n</environment_context>", VolatileLabel::Environment),
            ("# AGENTS.md instructions for /src\n\n<INSTRUCTIONS>\nrun the tests\n</INSTRUCTIONS>", VolatileLabel::ProjectInstructions),
            ("## Complete memory tree\n\nThis is the latest state.", VolatileLabel::Memory),
            ("You are performing a CONTEXT CHECKPOINT COMPACTION. Create a handoff summary", VolatileLabel::CompactionRequest),
            (&format!("{COMPACTION_HANDOFF} You also have access\nThe parser is done."), VolatileLabel::CompactionSummary),
        ] {
            assert_eq!(client_text_label(text), Some(label), "{text}");
        }
        for text in ["", "fix the parser", "What does <environment_context> hold?", "Why did it say: Another language model started to solve this problem?",
            "# AGENTS.md instructions are out of date, rewrite them",
            "<environment_context>\n  <cwd>/src</cwd>\n</environment_context>\n\nfix the parser",
            "[harness] tests fail on CI, fix them", "The person wrote:\nHi, my order is late.\n\nDraft a reply",
            "Current memory catalog (full snapshot; supersedes all earlier memory catalogs):\n<system-reminder>\nnone yet\n</system-reminder>",
            "# AGENTS.md instructions for /src\n\n<INSTRUCTIONS>\n<system-reminder>\nnow\n</system-reminder>\n</INSTRUCTIONS>"] {
            assert_eq!(client_text_label(text), None, "{text}");
        }
        // The summary is still what a continued conversation quotes by.
        assert!(own_prose(&format!("{COMPACTION_HANDOFF}\nThe parser is done.")).is_some());
    }

    /// Codex's history after a compaction: the person's messages again, then
    /// the summary. The thread keeps its name; the quote is read in the summary.
    #[test]
    fn a_codex_continuation_is_named_by_its_first_message_and_quotes_its_summary() {
        let user = |text: &str| serde_json::json!({"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]});
        let of = |input: Vec<serde_json::Value>| {
            let body = serde_json::json!({"model": "m", "input": input});
            let req: crate::api::responses::ResponsesRequest = serde_json::from_value(body).unwrap();
            extract_request_content(&ApiRequest::Responses(req), 0)
        };
        let handoff = format!("{COMPACTION_HANDOFF} Here is the summary:\nThe parser is done.");
        let messages = || vec![user("hello"), user("fix it"), user("and the tests"), user("again"), user("go on")];
        let plain = of(messages());
        assert_eq!(plain.opening, Some(0));
        let mut compacted = messages();
        compacted.push(user(&handoff));
        compacted.push(user("now the docs"));
        let compacted = of(compacted);
        assert_eq!((compacted.opening, compacted.thread_root), (Some(5), plain.thread_root));

        // Answered since, as in a fork of it: the hand-off is history, no quote.
        let mut forked = messages();
        forked.push(user(&handoff));
        forked.push(serde_json::json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "On it."}]}));
        forked.push(user("now the docs"));
        assert_eq!(of(forked).opening, Some(0));
    }

    /// The opening a quote is matched on leaves out a trailing context block,
    /// like the title.
    #[test]
    fn own_prose_leaves_out_a_context_block() {
        assert_eq!(own_prose("Do it.\n<turn-context>\nnow\n</turn-context>").as_deref(), Some("Do it.\n"));
    }

    #[test]
    fn truncate_prompt_short_no_marker() {
        let short = "hello world";
        assert_eq!(truncate_prompt(short), short);
        assert!(!truncate_prompt(short).ends_with('…'));
    }

    #[test]
    fn truncate_prompt_long_has_ellipsis() {
        let long = "a".repeat(MAX_PROMPT_PREVIEW_CHARS + 50);
        let result = truncate_prompt(&long);
        assert!(result.ends_with('…'));
        // 200 ASCII + 3-byte '…' = 203.
        assert_eq!(result.len(), MAX_PROMPT_PREVIEW_CHARS + '…'.len_utf8());
    }

    // ─── Volatile-stripping canonicalization ────────────────────────────────
    //
    // Framework-injected `<system-reminder>` text parts must not change the
    // message hash when they appear / disappear across turns, or one client
    // session (OpenCode switching plan ↔ build) fragments into several.

    /// Per-protocol helper: Chat Completions — same prose hashes
    /// identically whether or not a volatile-tag text part precedes it.
    #[test]
    fn hash_chat_message_ignores_system_reminder_part() {
        use crate::api::domain::ContentPart;
        let with_reminder = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Parts(vec![
                ContentPart::text("<system-reminder>plan mode</system-reminder>".to_string()),
                ContentPart::text("Look if we need update".to_string()),
            ])),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        let without_reminder = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Parts(vec![
                ContentPart::text("Look if we need update".to_string()),
            ])),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        assert_eq!(hash_message(&with_reminder), hash_message(&without_reminder));
    }

    #[test]
    fn hash_chat_message_strips_inline_reminder_from_string_content() {
        let with = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Text(
                "<system-reminder>x</system-reminder>hi".to_string(),
            )),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        let without = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Text("hi".to_string())),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        assert_eq!(hash_message(&with), hash_message(&without));
    }

    /// Per-protocol helper: Anthropic — cache_control strip and
    /// volatile-block strip compose in the expected order.
    #[test]
    fn hash_anthropic_message_ignores_system_reminder_block() {
        use crate::api::messages::{AnthropicMessage, AnthropicContent, ContentBlock};
        let with_reminder = AnthropicMessage {
            extra: Default::default(),
            role: "user".to_string(),
            content: AnthropicContent::Blocks(vec![
                ContentBlock::Text { extra: Default::default(),
                    text: "<system-reminder>injected</system-reminder>".to_string(),
                    cache_control: None,
                },
                ContentBlock::Text { extra: Default::default(),
                    text: "real prompt".to_string(),
                    cache_control: None,
                },
            ]),
        };
        let without_reminder = AnthropicMessage {
            extra: Default::default(),
            role: "user".to_string(),
            content: AnthropicContent::Blocks(vec![ContentBlock::Text { extra: Default::default(),
                text: "real prompt".to_string(),
                cache_control: None,
            }]),
        };
        assert_eq!(hash_anthropic_message(&with_reminder), hash_anthropic_message(&without_reminder));
    }

    /// Per-protocol helper: Responses API — same prefix hashes equally
    /// across the shared item, regardless of whether turn N carries a
    /// volatile part (Messages-parsed) and turn N+1 doesn't (Raw-parsed,
    /// because of accompanying function_call items).
    #[test]
    fn hash_raw_response_item_ignores_system_reminder_text_part() {
        let with_reminder = serde_json::json!({
            "role": "user",
            "content": [
                {"type": "text", "text": "<system-reminder>plan</system-reminder>"},
                {"type": "text", "text": "help me"}
            ]
        });
        let without_reminder = serde_json::json!({
            "role": "user",
            "content": [
                {"type": "text", "text": "help me"}
            ]
        });
        assert_eq!(
            hash_raw_response_item(&with_reminder),
            hash_raw_response_item(&without_reminder),
        );
    }

    /// Per-protocol helper: Gemini — the parts-array canonicalization
    /// uses the same helper as content-array canonicalization.
    #[test]
    fn hash_gemini_content_ignores_system_reminder_part() {
        use crate::api::gemini::{GeminiContent, GeminiPart};
        let with = GeminiContent {
            role: Some("user".to_string()),
            parts: vec![
                GeminiPart::Text { text: "<system-reminder>x</system-reminder>".to_string() },
                GeminiPart::Text { text: "real".to_string() },
            ],
        };
        let without = GeminiContent {
            role: Some("user".to_string()),
            parts: vec![GeminiPart::Text { text: "real".to_string() }],
        };
        assert_eq!(hash_gemini_content(&with), hash_gemini_content(&without));
    }

    /// `ContentPart::Unknown` (untagged catch-all) with a happens-to-have
    /// `text` field must NOT be treated as volatile. Only explicit
    /// `{type:"text", text:"<volatile>…"}` shapes are stripped.
    #[test]
    fn canonicalize_preserves_unknown_content_part() {
        // An object that's clearly NOT a text part (no `type:"text"`).
        let unknown = serde_json::json!({
            "role": "u",
            "text": "<system-reminder>happens-to-match</system-reminder>",
        });
        let input = serde_json::json!({
            "role": "user",
            "content": [unknown.clone()],
        });
        let mut canonical = input.clone();
        canonicalize_in_place(&mut canonical, "content");
        let arr = canonical.get("content").and_then(|v| v.as_array()).unwrap();
        assert_eq!(arr.len(), 1, "Unknown catch-all with text field must survive");
        assert_eq!(arr[0], unknown);
    }

    /// `#[serde(flatten)] extra` fields on ResponseInputMessage (and
    /// Message) must survive round-trip through canonicalization — they
    /// carry load-bearing data like `tool_calls`.
    #[test]
    fn canonicalize_preserves_extra_flattened_fields() {
        let input = serde_json::json!({
            "role": "assistant",
            "content": [
                {"type": "text", "text": "<system-reminder>drop me</system-reminder>"},
                {"type": "text", "text": "keep"},
            ],
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f"}},
            ],
        });
        let mut canonical = input.clone();
        canonicalize_in_place(&mut canonical, "content");
        // Content is collapsed to the single remaining text part.
        assert_eq!(canonical.get("content"), Some(&serde_json::json!("keep")));
        // tool_calls untouched
        assert_eq!(canonical.get("tool_calls"), input.get("tool_calls"));
    }

    /// After filtering volatile parts, an array with exactly one remaining
    /// `{type:"text", text:T}` part collapses to `Value::String(T)` so
    /// that `Parts([{text:"X"}])` and plain `"X"` hash identically. This
    /// is the load-bearing step for stitching sessions where one turn
    /// carries a transient reminder (Parts form) and the next sends the
    /// same prose as a plain string.
    #[test]
    fn canonicalize_collapses_sole_tagged_text_part_to_string() {
        let mut v = serde_json::json!([{"type": "text", "text": "hello"}]);
        canonicalize_content_value(&mut v);
        assert_eq!(v, serde_json::json!("hello"));
    }

    #[test]
    fn canonicalize_does_not_collapse_gemini_bare_text_part() {
        // Gemini's untagged-Text shape `{text:"..."}` must stay an array
        // after canonicalization. Collapsing it would create a
        // cross-protocol hash collision with Anthropic's Text("...")
        // content (both would reduce to `user|"..."`), which breaks
        // session view rendering via the conversation_messages
        // ON CONFLICT DO NOTHING storage path. See `sole_text_part`.
        let mut v = serde_json::json!([{"text": "hello"}]);
        canonicalize_content_value(&mut v);
        assert!(v.is_array(), "bare-text single-part must not collapse");
    }

    #[test]
    fn canonicalize_does_not_collapse_multi_text_parts() {
        // Two separate text parts must stay an array — we do not invent
        // a join separator.
        let mut v = serde_json::json!([
            {"type": "text", "text": "a"},
            {"type": "text", "text": "b"},
        ]);
        canonicalize_content_value(&mut v);
        assert!(v.is_array(), "multi-part arrays must not collapse");
        assert_eq!(v.as_array().unwrap().len(), 2);
    }

    #[test]
    fn canonicalize_does_not_collapse_when_non_text_parts_remain() {
        // image_url + single text → stay as array so the image isn't lost.
        let mut v = serde_json::json!([
            {"type": "image_url", "image_url": {"url": "http://example.com/x"}},
            {"type": "text", "text": "hello"},
        ]);
        canonicalize_content_value(&mut v);
        assert!(v.is_array());
        assert_eq!(v.as_array().unwrap().len(), 2);
    }

    /// `hash_message` must produce the same hash for the two wire shapes
    /// clients use interchangeably: plain string content vs single-text-part
    /// array. End-to-end behavior assertion of the collapse step.
    #[test]
    fn hash_chat_message_same_for_string_and_single_part_array() {
        use crate::api::domain::ContentPart;
        let as_string = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Text("hello".to_string())),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        let as_single_part = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Parts(vec![ContentPart::text("hello".to_string())])),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        assert_eq!(hash_message(&as_string), hash_message(&as_single_part));
    }

    /// Same invariant for Responses items: `{role:"user", content:"X"}`
    /// and `{role:"user", content:[{type:"text", text:"X"}]}` must hash
    /// identically, because OpenCode sends the second form on turns that
    /// carry a transient reminder (which strips away, leaving the
    /// single-part shape) and the first form on later turns.
    #[test]
    fn hash_raw_response_item_same_for_string_and_single_part_array() {
        let a = serde_json::json!({"role": "user", "content": "hello"});
        let b = serde_json::json!({"role": "user", "content": [{"type": "text", "text": "hello"}]});
        assert_eq!(hash_raw_response_item(&a), hash_raw_response_item(&b));
    }

    /// A user message whose content is ONLY a volatile block must still
    /// produce a hash distinct from an unrelated empty-content message
    /// of a different role (guards against degenerate cross-role hash
    /// collisions after stripping).
    #[test]
    fn reminder_only_user_message_does_not_degenerate_hash() {
        use crate::api::domain::ContentPart;
        let reminder_only_user = Message {
            role: "user".to_string(),
            content: Some(MessageContent::Parts(vec![ContentPart::text("<system-reminder>x</system-reminder>".to_string())])),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        let empty_assistant = Message {
            role: "assistant".to_string(),
            content: Some(MessageContent::Parts(vec![])),
            name: None,
            tool_calls: None,
            tool_call_id: None,
            extra: Default::default(),
        };
        assert_ne!(
            hash_message(&reminder_only_user),
            hash_message(&empty_assistant),
            "role must still distinguish otherwise-identical empty content",
        );
    }

    /// The thread root is the first message after the leading system run:
    /// two threads of one agent (a subagent keeps its parent's system message)
    /// open differently, and one thread whose system message changes opens
    /// alike. A history held elsewhere has none.
    #[test]
    fn the_thread_root_is_the_first_message_after_the_system_run() {
        let content = |version: ApiVersion, body: serde_json::Value| {
            let api = ApiRequest::parse(version, &bytes::Bytes::from(body.to_string())).unwrap();
            extract_request_content(&api, 0)
        };
        let chat = |system: &str, first: &str| {
            content(
                ApiVersion::ChatCompletions,
                serde_json::json!({"model": "m", "messages": [
                    {"role": "system", "content": system},
                    {"role": "developer", "content": "rules"},
                    {"role": "user", "content": first},
                    {"role": "assistant", "content": "ok"},
                ]}),
            )
        };
        let main = chat("agent", "fix the bug");
        assert_eq!(main.thread_root, Some(main.session_hashes[2]));
        assert_eq!(main.opening, Some(2));
        assert_eq!(chat("agent, another day", "fix the bug").thread_root, main.thread_root);
        assert_ne!(chat("agent", "explore the tests").thread_root, main.thread_root);
        let only_system = content(
            ApiVersion::ChatCompletions,
            serde_json::json!({"model": "m", "messages": [{"role": "system", "content": "agent"}]}),
        );
        assert_eq!((only_system.thread_root, only_system.opening), (None, None));

        let anthropic = content(
            ApiVersion::AnthropicMessages,
            serde_json::json!({"model": "m", "max_tokens": 1, "system": "agent", "messages": [{"role": "user", "content": "fix the bug"}]}),
        );
        assert_eq!(anthropic.thread_root, Some(anthropic.session_hashes[0]));
        assert_eq!(anthropic.opening, Some(0));

        let responses = |extra: serde_json::Value| {
            let mut body = serde_json::json!({"model": "m", "input": [
                {"role": "developer", "content": "rules"},
                {"role": "user", "content": "fix the bug"},
            ]});
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            content(ApiVersion::Responses, body)
        };
        let opened = responses(serde_json::json!({}));
        assert_eq!(opened.thread_root, Some(opened.session_hashes[1]));
        assert_eq!(opened.opening, Some(1));
        let held = responses(serde_json::json!({"previous_response_id": "resp_1"}));
        assert_eq!((held.thread_root, held.opening), (None, None));
        let text = content(ApiVersion::Responses, serde_json::json!({"model": "m", "input": "fix the bug"}));
        assert_eq!(text.thread_root, Some(text.session_hashes[0]));
        assert_eq!(text.opening, Some(0));
        // The opening's message is the one the ingest reads its quote from.
        assert!(text.messages_json[0].contains("fix the bug"));
    }

    /// A client's instructions or environment sent as a message of its own
    /// is the same in every conversation, so the thread opens with the first
    /// message of the user's own prose after it — on every protocol — and two
    /// conversations sharing that first message stay two threads.
    #[test]
    fn a_client_context_message_never_names_the_thread() {
        let content = |version: ApiVersion, body: serde_json::Value| {
            let api = ApiRequest::parse(version, &bytes::Bytes::from(body.to_string())).unwrap();
            extract_request_content(&api, 0)
        };
        let codex = |prompt: &str| {
            content(
                ApiVersion::ChatCompletions,
                serde_json::json!({"model": "m", "messages": [
                    {"role": "system", "content": "agent"},
                    {"role": "user", "content": "# AGENTS.md instructions\nAlways run the whole test suite before you answer"},
                    {"role": "user", "content": prompt},
                ]}),
            )
        };
        let one = codex("Rename the parser module and update every caller");
        let two = codex("Explain why the integration tests are flaky today");
        assert_eq!(one.opening, Some(2));
        assert_ne!(one.thread_root, two.thread_root);
        let gemini = |prompt: &str| {
            content(
                ApiVersion::GoogleGemini,
                serde_json::json!({"contents": [
                    {"role": "user", "parts": [{"text": "<session_context>\nThe working directory is /work and the date is today\n</session_context>"}]},
                    {"role": "user", "parts": [{"text": prompt}]},
                ]}),
            )
        };
        let one = gemini("Rename the parser module and update every caller");
        assert_eq!(one.opening, Some(1));
        assert_ne!(one.thread_root, gemini("Explain why the integration tests are flaky today").thread_root);
        // A short first message of the user's own opens the thread, never the
        // injected one before it.
        assert_eq!(codex("ok").opening, Some(2));
        assert_ne!(codex("ok").thread_root, codex("hi").thread_root);
    }

    /// Whole-message volatility filter for session_hashes continues to
    /// drop a standalone `<available-deferred-tools>` message (Claude
    /// Code pattern). Broadened to all `VOLATILE_TAG_PREFIXES`, but the
    /// original contract is preserved.
    #[test]
    fn session_hashes_still_drop_available_deferred_tools_only_message() {
        use crate::api::messages::{AnthropicMessage, AnthropicContent, ContentBlock};
        let msg = AnthropicMessage {
            extra: Default::default(),
            role: "user".to_string(),
            content: AnthropicContent::Blocks(vec![ContentBlock::Text { extra: Default::default(),
                text: "<available-deferred-tools>…</available-deferred-tools>".to_string(),
                cache_control: None,
            }]),
        };
        assert!(is_volatile_for_hashing(&msg));
    }

    #[test]
    fn strip_volatile_inline_drops_a_block_and_keeps_the_prose() {
        assert_eq!(
            strip_volatile_inline("prefix\n<system-reminder>X</system-reminder>\nsuffix"),
            "prefix\nsuffix",
        );
        assert_eq!(
            strip_volatile_inline("A\n<local-command-stdout>out</local-command-stdout>B"),
            "A\nB",
        );
        let input = "Just a normal sentence without tags.";
        assert_eq!(strip_volatile_inline(input), input);
    }

    #[test]
    fn split_volatile_blocks_empty_input() {
        assert!(split_volatile_blocks("").is_empty());
    }

    #[test]
    fn split_volatile_blocks_no_tag() {
        assert_eq!(
            split_volatile_blocks("just prose"),
            vec![VolatileSegment::Prose("just prose".to_string())],
        );
    }

    #[test]
    fn split_volatile_blocks_tag_only() {
        let input = "<system-reminder>R</system-reminder>";
        assert_eq!(
            split_volatile_blocks(input),
            vec![VolatileSegment::Volatile {
                label: VolatileLabel::SystemReminder,
                raw: input.to_string(),
            }],
        );
    }

    /// A block on its own line between two prose lines: the prose keeps its
    /// line break, the whitespace after the close is trimmed.
    #[test]
    fn a_block_on_its_own_line_splits_the_prose_around_it() {
        let segs = split_volatile_blocks("hi\n<system-reminder>R</system-reminder>\n   bye");
        assert_eq!(
            segs,
            vec![
                VolatileSegment::Prose("hi\n".to_string()),
                VolatileSegment::Volatile {
                    label: VolatileLabel::SystemReminder,
                    raw: "<system-reminder>R</system-reminder>".to_string(),
                },
                VolatileSegment::Prose("bye".to_string()),
            ],
        );
    }

    /// Claude Code's slash-command echo: indented family tags, one per line,
    /// each its own block.
    #[test]
    fn indented_family_blocks_on_consecutive_lines_are_each_a_block() {
        let input = "<command-name>/model</command-name>\n            <command-message>model</command-message>\n            <command-args></command-args>";
        let labels: Vec<_> = split_volatile_blocks(input)
            .into_iter()
            .map(|seg| match seg {
                VolatileSegment::Volatile { label, .. } => label,
                VolatileSegment::Prose(p) => panic!("unexpected prose {p:?}"),
            })
            .collect();
        assert_eq!(labels, vec![VolatileLabel::Command; 3]);
    }

    /// CRLF text splits like LF text: the `\r\n` after a close is trimmed.
    #[test]
    fn a_block_in_crlf_text_leaves_no_line_break_behind() {
        assert_eq!(strip_volatile_inline("hi\r\n<system-reminder>R</system-reminder>\r\nbye"), "hi\r\nbye");
    }

    #[test]
    fn adjacent_blocks_of_two_families_are_two_blocks() {
        let segs = split_volatile_blocks(
            "<system-reminder>A</system-reminder><available-deferred-tools>B</available-deferred-tools>",
        );
        assert_eq!(segs.len(), 2);
        assert_matches!(
            &segs[0],
            VolatileSegment::Volatile { label: VolatileLabel::SystemReminder, .. }
        );
        assert_matches!(
            &segs[1],
            VolatileSegment::Volatile { label: VolatileLabel::DeferredTools, .. }
        );
    }

    /// The real shapes a system prompt mentions a tag in: mid-sentence, in
    /// backticks, never closed. Each is prose, whole — the text after the
    /// mention is the rest of the prompt.
    #[test]
    fn a_tag_the_text_mentions_is_prose() {
        for input in [
            "- Tool results and user messages may include <system-reminder> tags. <system-reminder> tags contain useful information.\n\n# Next section",
            "# Harness\n- Responses are rendered as GitHub-flavored Markdown.\n- `<system-reminder>` blocks are harness information.\n- More rules.",
            "Recalled memories appearing inside `<system-reminder>` blocks are background context.",
            "Wrap it as `<system-reminder>`…`</system-reminder>` when you quote one.",
            "<system-reminder> tags are injected by the harness; the rest of this text is prose.",
        ] {
            assert_eq!(
                split_volatile_blocks(input),
                vec![VolatileSegment::Prose(input.to_string())],
                "input={input:?}",
            );
            assert_eq!(strip_volatile_inline(input), input);
            assert!(volatile_byte_spans(input).is_empty());
            assert!(!starts_with_volatile_tag(input));
        }
    }

    /// A mention does not hide a real block after it: the scan goes on past
    /// the mention and still finds the block on its own line.
    #[test]
    fn a_block_after_a_mention_is_still_a_block() {
        let input = "Messages may include <system-reminder> tags.\n<system-reminder>Plan mode.</system-reminder>\nThe end.";
        assert_eq!(
            split_volatile_blocks(input),
            vec![
                VolatileSegment::Prose("Messages may include <system-reminder> tags.\n".to_string()),
                VolatileSegment::Volatile {
                    label: VolatileLabel::SystemReminder,
                    raw: "<system-reminder>Plan mode.</system-reminder>".to_string(),
                },
                VolatileSegment::Prose("The end.".to_string()),
            ],
        );
    }

    #[test]
    fn a_closed_tag_inside_a_line_is_prose() {
        let input = "hi <system-reminder>R</system-reminder>bye";
        assert_eq!(split_volatile_blocks(input), vec![VolatileSegment::Prose(input.to_string())]);
    }

    #[test]
    fn nested_tags_resolve_outermost_first() {
        let input = "<local-command-foo><command-bar>Z</command-bar></local-command-foo>";
        assert_eq!(
            split_volatile_blocks(input),
            vec![VolatileSegment::Volatile {
                label: VolatileLabel::LocalCommand,
                raw: input.to_string(),
            }],
        );
    }

    /// A text starts with a volatile block when its first line opens one the
    /// scanner reads as a block — indented or not — or with a bracket form;
    /// an opening tag never closed is not one.
    #[test]
    fn a_text_starts_with_a_volatile_block_only_when_the_block_is_whole() {
        assert!(starts_with_volatile_tag("<command-name>/clear</command-name>"));
        assert!(starts_with_volatile_tag(" \t<system-reminder>R</system-reminder>"));
        assert!(starts_with_volatile_tag("[SYSTEM x"));
        assert!(starts_with_volatile_tag("[SUGGESTION MODE: predict]"));
        assert!(!starts_with_volatile_tag("see [SYSTEM"));
        assert!(!starts_with_volatile_tag("<command-name> is the tag Claude Code echoes"));
        assert!(!starts_with_volatile_tag("hi\n<system-reminder>R</system-reminder>"));
    }

    /// Properties of the volatile-block scanner over texts built from tags,
    /// partial tags, mentions and whitespace. Not a property: that stripping
    /// is idempotent — a block can close another opener's text once removed.
    mod volatile_block_properties {
        use super::super::{split_volatile_blocks, VolatileSegment};
        use proptest::prelude::*;

        fn texts() -> impl Strategy<Value = String> {
            let piece = prop_oneof![
                Just("<system-reminder>"), Just("</system-reminder>"),
                Just("<command-name>"), Just("</command-name>"),
                Just("<local-command-stdout>"), Just("</local-command-stdout>"),
                Just("<command-"), Just("<"), Just(">"), Just("</"), Just("`"),
                Just("\n"), Just("\r\n"), Just("  "), Just("\t"), Just(" tags. "), Just("x"), Just("é"),
            ];
            prop::collection::vec(piece, 0..24).prop_map(|p| p.concat())
        }

        /// Where a block's text continues: past spaces, tabs and newlines.
        fn resume(text: &str, from: usize) -> usize {
            from + text[from..].bytes().take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')).count()
        }

        proptest! {
            /// Nothing is lost: the segments are the text, in order, save a
            /// block line's indent and the whitespace right after a block. No
            /// prose segment is empty.
            #[test]
            fn the_segments_are_the_text(text in texts()) {
                let mut pos = 0;
                for seg in split_volatile_blocks(&text) {
                    match seg {
                        VolatileSegment::Prose(p) => {
                            prop_assert!(!p.is_empty());
                            prop_assert!(text[pos..].starts_with(&p), "prose {p:?} not at {pos} of {text:?}");
                            pos += p.len();
                        }
                        VolatileSegment::Volatile { raw, .. } => {
                            pos += text[pos..].bytes().take_while(|b| matches!(b, b' ' | b'\t')).count();
                            prop_assert!(text[pos..].starts_with(&raw), "block {raw:?} not at {pos} of {text:?}");
                            pos = resume(&text, pos + raw.len());
                        }
                    }
                }
                prop_assert_eq!(pos, text.len());
            }

            /// A block begins a line (after its indent) or follows the previous
            /// block, and ends with the closing tag of its own opening tag.
            #[test]
            fn a_block_begins_a_line_and_ends_with_its_own_close(text in texts()) {
                let mut pos = 0;
                let mut after_block = false;
                for seg in split_volatile_blocks(&text) {
                    match seg {
                        VolatileSegment::Prose(p) => { pos += p.len(); after_block = false; }
                        VolatileSegment::Volatile { raw, .. } => {
                            prop_assert!(after_block || pos == 0 || text[..pos].ends_with('\n'), "block at {pos} of {text:?}");
                            pos += text[pos..].bytes().take_while(|b| matches!(b, b' ' | b'\t')).count();
                            let name = &raw[1..raw.find('>').unwrap()];
                            let close = format!("</{name}>");
                            prop_assert!(raw.ends_with(&close) && raw.len() >= name.len() * 2 + 5, "{raw:?}");
                            pos = resume(&text, pos + raw.len());
                            after_block = true;
                        }
                    }
                }
            }

            /// A text that closes no tag has no block: whatever tags it
            /// mentions, it is one prose segment, whole.
            #[test]
            fn a_text_without_a_close_is_all_prose(text in texts()) {
                let text = text.replace("</", "");
                let segs = split_volatile_blocks(&text);
                if text.is_empty() {
                    prop_assert!(segs.is_empty());
                } else {
                    prop_assert_eq!(segs, vec![VolatileSegment::Prose(text)]);
                }
            }
        }
    }

    /// A blob's bytes are stored under one hash whichever base64 spelling the
    /// client used, the spellings the protocol walks read: what reaches a model
    /// is what the row stores.
    #[test]
    fn a_blobs_spelling_does_not_decide_what_is_stored() {
        let hash = |b64: &str| extract_and_replace(b64, "image/png", BlobType::ChatImage, 1024, true).map(|e| e.summary.content_hash);
        let standard = hash("+/+/").expect("standard base64 decodes");
        assert_eq!(hash("-_-_").as_ref(), Some(&standard), "URL-safe");
        assert_eq!(hash("+/+/\r\n").as_ref(), Some(&standard), "line-wrapped");
        assert_eq!(hash("QUI"), hash("QUI="), "unpadded");
        assert_eq!(hash("!!!!"), None, "not base64");
    }
}
