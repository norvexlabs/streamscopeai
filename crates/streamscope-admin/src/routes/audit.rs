//! Audit log and session query endpoints.
//!
//! Provides paginated access to audit records and session summaries with
//! filtering by user, model, app, date range, and status. Detailed session
//! views with conversation turns, tool calls, and transform diffs. All
//! queries tenant-scoped via RLS.

use streamscope_core::audit::AskOutcome;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

// Pagination defaults
const AUDIT_DEFAULT_LIMIT: i64 = 100;

use super::{
    ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery, SpendTotal,
    BadgeFilter, WorkspaceIds, spend_total,
};
use crate::AdminState;
use crate::audit_store::AuditScope;
use crate::audit_store::detector_results::{DecisionAsker, DetectorResultIs};
use super::session_answers::ExpertResultIs;
use crate::audit_store::scope::TurnsView;
use crate::sql_pattern::search_text;
use crate::audit_store::asking;
use crate::audit_store::logs::{
    list_audit_logs_web, list_audit_rows,
};
use crate::audit_store::sessions::{
    self, SESSIONS_DEFAULT_LIMIT, linked_sessions_tenant_wide, list_sessions_impl,
};
use crate::audit_store::timeline::{
    self, A2aCallRowForSession, McpCallRowForSession, WebCallRowForSession,
};
use crate::audit_store::trace;
use crate::conversation::{build_events, ConversationEvent, ToolsChangeKind, TurnMetadata, TurnRow};
use crate::db::tenant::{Scoped, TenantConn};
use streamscope_core::audit::BlobType;


/// A timeline turn's metadata: its audit row's usage, latency, cost, badges
/// and error envelope — zeros and `None`s for a turn with no audit row.
fn turn_metadata(
    row: &timeline::TimelineTurn,
    transform_diff: Option<sqlx::types::Json<streamscope_core::proxy::content::TransformDiff>>,
) -> TurnMetadata {
    TurnMetadata {
        request_id: Some(row.request_id),
        tokens_in: row.prompt_tokens.unwrap_or(0),
        tokens_out: row.completion_tokens.unwrap_or(0),
        cache_creation_tokens: row.cache_creation_tokens,
        cache_read_tokens: row.cache_read_tokens,
        reasoning_tokens: row.reasoning_tokens,
        latency_ms: row.latency_total_ms.unwrap_or(0),
        ttft_ms: row.latency_ttft_ms.unwrap_or(0),
        spend: row
            .cost
            .and_then(|amount| spend_total(1, row.cost_currency.clone(), amount, Default::default())),
        finish_reason: row.finish_reason.clone().unwrap_or_else(|| "unknown".to_string()),
        badges: row.badges.decode("badges", row.request_id).unwrap_or_default(),
        transform_diff,
        error_category: row.error_category.clone(),
        status_code: row.status_code,
        error_detail: row.error_detail.clone(),
        model_used: row.model_used.clone(),
        model_requested: row.model_requested.clone(),
        provider: row.provider.clone(),
        upstream_server_name: row.upstream_server_name.clone(),
        workspace_name: row.workspace_name.clone(),
    }
}

/// The kinds of audit row. `llm` (the default) is a model request, `decision`
/// a text asked about by a decision model, `mcp`, `web` and `a2a` a call of
/// that protocol. `model` lists `llm` and `decision` together: the rows a
/// dashboard's figure over every model call counts. `all` merges every kind,
/// newest first. A row states its own kind, never `model` or `all`.
#[derive(Debug, Clone, Copy, PartialEq, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    #[default]
    Llm,
    Decision,
    Model,
    Mcp,
    Web,
    A2a,
    All,
}

impl AuditKind {
    /// The rows' `gateway_audit.kind`, `None` for every kind. A decision is
    /// stored as `llm` (the column's values are a closed list the previous
    /// release shares), so this does not tell the two apart:
    /// [`crate::audit_store::filters::DECISION_CALL_SQL`] does.
    pub(crate) const fn gateway_kind(self) -> Option<&'static str> {
        match self {
            Self::Llm | Self::Decision | Self::Model => Some("llm"),
            Self::Mcp => Some("mcp"),
            Self::Web => Some("web"),
            Self::A2a => Some("a2a"),
            Self::All => None,
        }
    }
}

#[derive(Deserialize, IntoParams, Default)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)] // Fields read via Deserialize + query builder
pub struct AuditQuery {
    // `user_id` and `workspace_ids` are private: they are the console's HTTP
    // input, read only by `console_scope`. Every other caller passes its own
    // `AuditScope`, and the store reads whose rows from that alone.
    user_id: Option<Uuid>,
    /// Comma-separated workspace ids to include (UUIDs). Applies to every `kind`
    /// (LLM / MCP / web) via the shared `gateway_audit.workspace_id`. Omit for
    /// all workspaces.
    #[param(value_type = Option<String>)]
    workspace_ids: Option<WorkspaceIds>,
    pub user_email: Option<String>,
    pub model: Option<String>,
    /// LLM-side: the model that served the request, exactly — a dashboard's
    /// per-model figure.
    pub model_used: Option<String>,
    /// LLM-side: the model the client asked for (an alias), exactly — a
    /// dashboard's per-alias figure.
    pub model_requested: Option<String>,
    /// A piece of the app's id or registry name, case ignored.
    pub app_id: Option<String>,
    /// One app id, exactly — a dashboard's per-app figure; `_none` for the
    /// requests no client was detected on (a client sending `X-App-Id: _none`
    /// named none: its referer, its user agent or its prompt decides).
    pub app: Option<String>,
    pub finish_reason: Option<String>,
    /// One category, `_any` (every failed request), `_final` (those that failed for
    /// good: not stopped by the client, and nothing served after), `_none` (every request
    /// that did not fail), or what became of a failed request: `_failed`,
    /// `_refused`, `_invalid`, `_tool`, `_retried`, `_stopped`.
    pub error_category: Option<String>,
    /// LLM-side media: `_any` (any media call or chat media), a category —
    /// `image`, `audio`, `video` (the endpoint's calls and the chat requests
    /// carrying that media), `embedding`, `document` — an endpoint
    /// (`embeddings`, `image_generation`, `image_edit`, `image_variation`,
    /// `audio_speech`, `audio_transcription`, `audio_translation`,
    /// `video_generation`), a chat request's media (`image_input`,
    /// `image_output`, `audio_input`, `video_input`, `document_input`) or
    /// `unknown` (a media call on an endpoint not listed). Another value
    /// matches nothing.
    pub media_type: Option<String>,
    /// Inclusive window start (RFC3339).
    pub start: Option<chrono::DateTime<chrono::Utc>>,
    /// Exclusive window end (RFC3339).
    pub end: Option<chrono::DateTime<chrono::Utc>>,
    pub search: Option<String>,
    /// Exact-match filter on `gateway_audit.request_id`. Used by deep-links
    /// from the tool-calls / mcp-tool-calls feeds (`/audit?request_id=…`) so
    /// a single row can be focused and auto-expanded. Applies to every `kind`.
    pub request_id: Option<Uuid>,
    /// Exact-match filter on `gateway_audit.key_id` interpreted as a spec-OAuth
    /// `jti`. The proxy stamps the JWT's `jti` straight into `key_id` for
    /// OAuth-authenticated MCP requests (see `proxy/mcp/spec_oauth.rs`), so an
    /// operator deep-linking from the Tokens view (`/audit?kind=mcp&jti=…`)
    /// lands on exactly that token's traffic. Only meaningful on `kind=mcp`.
    pub jti: Option<Uuid>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// Row family to return. Default `llm`; `mcp` returns MCP gateway rows;
    /// `all` interleaves both by timestamp.
    pub kind: Option<AuditKind>,
    /// MCP or A2A methods (comma-separated), each matched exactly against the
    /// row's recorded method (`tools/call`, `prompts/list`, `SendMessage`);
    /// values over 256 bytes are no method. Empty / unset means no filter.
    /// Excludes LLM and web rows.
    pub methods: Option<String>,
    /// MCP-side: filter to a single canonical `tool_id` (from the field-
    /// profile registry). Used by Top-Tools deep-links from the dashboards.
    pub tool_id: Option<String>,
    /// MCP-side: the calls made by the program this request ran, exactly.
    pub program_request_id: Option<Uuid>,
    /// MCP-side: filter to a single resource URI. Substring match.
    pub resource_uri: Option<String>,
    /// MCP-side: one resource URI, exactly — a dashboard's per-resource figure.
    pub resource: Option<String>,
    /// MCP-side: filter to a single prompt id. Exact match.
    pub prompt_id: Option<String>,
    /// MCP-side: filter to one virtual server (mount slug → UUID via
    /// `mcp_virtual_servers.id`). Used by Top-Endpoints deep-links.
    pub virtual_server_id: Option<Uuid>,
    /// One upstream server by id: on MCP rows an `mcp_upstream_servers.id`, on
    /// LLM rows an `upstream_servers.id` — a dashboard's per-server figure.
    pub upstream_server_id: Option<Uuid>,
    /// Web-side: a fetch's host, exactly — the Web dashboard's per-host figure.
    pub host: Option<String>,
    /// Web-side: a search's query, exactly but for case and surrounding
    /// spaces — the Web dashboard's per-query figure.
    pub web_query: Option<String>,
    /// LLM-side: a server's whole name, case ignored, that server alone;
    /// any other text, every server whose name contains it (joined via
    /// `upstream_servers.name`).
    pub upstream_server: Option<String>,
    /// LLM-side: filter to one wire protocol (`chat_completions` /
    /// `responses` / `anthropic_messages` / `google_gemini`). Bound on
    /// `llm_audit.api_version`. Used by Proxy dashboard per-protocol
    /// drill-downs.
    pub api_version: Option<String>,
    /// LLM-side: when true, restrict to rows whose `llm_audit.badges` carry a
    /// response-phase `tool_blocked` event — i.e. tool calls the policy engine
    /// suppressed. Powers the Dashboard Overview's "Blocked tools" attention
    /// tile click-through. Ignored on MCP / web kinds.
    pub has_blocked: Option<bool>,
    /// Requests whose most serious finding is of this level. Every kind. A row
    /// from before findings had a level matches none.
    pub level: Option<LevelFilter>,
    /// Requests whose most serious finding was stopped (`true`) or only recorded
    /// (`false`).
    pub blocked: Option<bool>,
    /// Web-side: filter to one dispatch surface. Whitelisted at the handler.
    pub surface: Option<String>,
    /// Web-side: filter to one operation kind. Whitelisted at the handler.
    pub operation: Option<String>,
    /// A2A-side: filter to one registered agent by its **slug** — the agent's
    /// public identifier everywhere else in the product (the `/a2a/<slug>` mount,
    /// the `a2a_agent_filter` policy pivot, the dashboard's by-agent key), so a
    /// deep-link from any of those surfaces lands here unchanged.
    pub agent_slug: Option<String>,
    /// A2A-side: filter to one `TASK_STATE_*`. Whitelisted at the handler, so an
    /// unknown value can't reach the inline SQL literal.
    pub task_state: Option<String>,
    /// Comma-separated badges: `code` for rows that carry it (of several, ANY),
    /// `!code` for rows that do not (of several, NONE). `sandbox` is what was sent
    /// from a sandboxed run. An unknown code is a 400, never read as no filter.
    /// Applies to every `kind`.
    #[param(value_type = Option<String>)]
    pub badges: Option<BadgeFilter>,
    /// The API key the request authenticated with. Applies to every `kind`.
    pub key_id: Option<Uuid>,
    /// The `ssai run` the request was sent from. Applies to every `kind`.
    pub run_id: Option<Uuid>,
    /// The requests in which this detector of the guardrail read something; with
    /// `kind=decision`, the calls it made to a decision model.
    pub detector_id: Option<Uuid>,
    /// The requests in which a detector (`detector_id`, or any) said this:
    /// `flagged`, `blocked` (flagged, and stopped), `clean`, `checked` (`flagged`
    /// or `clean`), or `not_checked`, what it could not check. With
    /// `kind=decision`, the calls to the model that gave it: a detector that asked
    /// nobody has none.
    pub detector_result: Option<DetectorResultIs>,
    /// LLM-side: what the response cache did — a dashboard's cache figure.
    pub cache: Option<AuditCacheFilter>,
    /// LLM-side: the cache mode the request ran under.
    pub cache_mode: Option<AuditCacheMode>,
    /// Order of the page. Default `newest`. `latency` needs one `kind` (not
    /// `all`), `cost` and `tokens` the `llm` kind (`sort_unsupported_for_kind`);
    /// none but `newest` takes a search term (`sort_unsupported_with_search`),
    /// and each needs a `start` within 31 days of its `end` (`sort_needs_window`).
    pub sort: Option<AuditSort>,
}

/// The audit list's response-cache filter (LLM rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditCacheFilter {
    /// Not served from the cache: a miss, an observed hit, a bypass, or a
    /// request on an alias with no cache.
    NotHit,
    /// Looked up in the cache: a request on a cached alias the client did not
    /// opt out of — the cache analytics' lookups.
    LookedUp,
}

impl AuditCacheFilter {
    /// The filter's predicate over `llm_audit` aliased `a`.
    pub fn predicate(self) -> &'static str {
        match self {
            AuditCacheFilter::NotHit => "a.cache_outcome IS DISTINCT FROM 'hit'",
            AuditCacheFilter::LookedUp => "a.cache_mode IS NOT NULL AND a.cache_outcome <> 'bypass'",
        }
    }
}

/// The audit list's cache-mode filter (LLM rows): the mode in force when the
/// request ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditCacheMode {
    Exact,
    Semantic,
    Observe,
}

impl AuditCacheMode {
    /// The filter's predicate over `llm_audit` aliased `a`.
    pub fn predicate(self) -> &'static str {
        match self {
            AuditCacheMode::Exact => "a.cache_mode = 'exact'",
            AuditCacheMode::Semantic => "a.cache_mode = 'semantic'",
            AuditCacheMode::Observe => "a.cache_mode = 'observe'",
        }
    }

    /// The mode a stored `cache_mode` names, if any.
    pub fn from_stored(s: &str) -> Option<Self> {
        match s {
            "exact" => Some(AuditCacheMode::Exact),
            "semantic" => Some(AuditCacheMode::Semantic),
            "observe" => Some(AuditCacheMode::Observe),
            _ => None,
        }
    }
}

/// The order of an audit page: newest first, or the largest figure first
/// (newest first among equals).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditSort {
    /// Most recent first.
    #[default]
    Newest,
    /// Most expensive first (an LLM request's cost, in its booked currency —
    /// the figure as stored, whatever the currency).
    Cost,
    /// Most tokens first (an LLM request's prompt plus completion tokens).
    Tokens,
    /// Slowest first (the request's total latency at the gateway).
    Latency,
}

impl AuditSort {
    /// Refuse an order the page cannot serve: a figure under a text search
    /// (the search walks its matches newest first), under `kind=all` (the
    /// kinds are interleaved by time), that the kind does not record, or over
    /// a window [`super::check_figure_window`] does not bound.
    pub fn check(
        sort: Option<Self>,
        kind: Option<AuditKind>,
        search: Option<&str>,
        window: (Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>),
    ) -> Result<(), ApiError> {
        let sort = sort.unwrap_or_default();
        if sort == Self::Newest {
            return Ok(());
        }
        if search_text(search).is_some() {
            return Err(ApiError::bad_request("a search cannot be sorted by latency, cost or tokens: remove the search text, or sort by newest")
                .code(super::ApiErrorCode::SortUnsupportedWithSearch));
        }
        let kind = kind.unwrap_or_default();
        let served = match sort {
            Self::Newest => true,
            Self::Latency => kind != AuditKind::All,
            Self::Cost | Self::Tokens => matches!(kind, AuditKind::Llm | AuditKind::Decision | AuditKind::Model),
        };
        if served {
            super::check_figure_window(window.0, window.1)
        } else {
            Err(ApiError::bad_request("choose a kind for this sort: any one kind to sort by latency; `llm`, `decision` or `model` to sort by cost or tokens")
                .code(super::ApiErrorCode::SortUnsupportedForKind))
        }
    }
}

impl AuditQuery {
    /// The console's scope: the `user_id` and `workspace_ids` it was sent, over
    /// the whole tenant otherwise.
    fn console_scope(&self) -> AuditScope {
        AuditScope::tenant(self.user_id, self.workspace_ids.clone())
    }
}

/// Resolve up to two tool-definition hashes to their full JSON blobs.
/// Returns `(available, effective)`. Either side is `None` when its hash is
/// `None` OR when the tenant holds no such set (defensive — the set is
/// written before the audit row). A tool-less turn issues no read.
async fn resolve_tool_definitions(
    conn: &mut Scoped,
    tenant_id: Uuid,
    available: Option<&str>,
    effective: Option<&str>,
) -> Result<(Option<serde_json::Value>, Option<serde_json::Value>), ApiError> {
    let mut hashes: Vec<String> = Vec::with_capacity(2);
    if let Some(h) = available {
        hashes.push(h.to_string());
    }
    if let Some(h) = effective
        && Some(h) != available
    {
        hashes.push(h.to_string());
    }
    if hashes.is_empty() {
        return Ok((None, None));
    }
    let map = crate::content_store::tool_definitions::get_many(conn, tenant_id, &hashes)
        .await
        .map_err(|e| {
            tracing::error!("resolve_tool_definitions: {e}");
            ApiError::internal("Failed to resolve tool definitions")
        })?;
    let avail = available.and_then(|h| map.get(h).cloned());
    // When effective == available, surface only on the `request_tools` side
    // (UI shows a single "tools" pane); leave `tools_effective` None.
    let eff = match (available, effective) {
        (Some(a), Some(e)) if a == e => None,
        (_, Some(e)) => map.get(e).cloned(),
        (_, None) => None,
    };
    Ok((avail, eff))
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct AuditLogEntry {
    pub request_id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub user_id: Uuid,
    pub tenant_id: Uuid,
    pub app_id: Option<String>,
    /// Raw client-facing session id from `gateway_audit.session_id` — the
    /// hashed X-Session-Id value used for cross-stream correlation in the
    /// session detection layer. This is NOT the conversation id used by
    /// the session-detail UI: that's the separate content-derived
    /// `conversation_session_id` below, populated only when there's an
    /// LLM turn linked via `conversation_turns.session_id`. UI callers
    /// building "View Session" links MUST use `conversation_session_id`,
    /// not this field — the two diverge for any session that didn't go
    /// through the LLM pipeline (MCP-only, web-only, etc).
    pub session_id: Option<Uuid>,
    /// Content-derived conversation id from `conversation_turns.session_id`.
    /// `None` when no `conversation_turns` row exists for this request
    /// (MCP/web audit rows, LLM rows captured before content
    /// logging was on). Use this — not `session_id` — for any UI link to
    /// `/sessions/{id}`.
    pub conversation_session_id: Option<Uuid>,
    pub user_agent: Option<String>,
    pub detection_method: Option<String>,
    /// Forwarded end-client identity, present only for Inline AI traffic where a
    /// trusted inline key relayed it (`X-Client-IP` / `X-Authenticated-User` /
    /// `X-Authenticated-Groups`). Absent/empty for direct clients.
    pub client_ip: Option<String>,
    pub end_user: Option<String>,
    /// Empty for a direct client.
    pub end_user_groups: Vec<String>,
    pub model_requested: String,
    pub model_used: String,
    pub provider: String,
    pub api_version: String,
    pub stream: bool,
    pub prompt_tokens: i32,
    pub completion_tokens: i32,
    pub reasoning_tokens: Option<i32>,
    pub cache_creation_tokens: Option<i32>,
    pub cache_read_tokens: Option<i32>,
    pub finish_reason: String,
    pub native_finish_reason: Option<String>,
    /// Human-readable label: "completed", "truncated", "tool_call", "filtered", "error", "paused"
    #[sqlx(skip)]
    pub finish_reason_display: String,
    /// The row's total, in `cost_currency` — the tenant's accounting currency
    /// as it was when the row was written, not as it is now. Stamped per row so
    /// changing the setting cannot restate spend that was already reported.
    pub cost: f64,
    #[sqlx(try_from = "String")]
    #[schema(value_type = String, example = "USD")]
    pub cost_currency: streamscope_core::pricing::Currency,
    /// What the provider charges, in the currency it quotes, and the multiplier
    /// that took one to the other. Equal to `cost` with an `fx_rate` of 1 when
    /// the model is priced in the accounting currency.
    pub source_cost: f64,
    #[sqlx(try_from = "String")]
    #[schema(value_type = String, example = "EUR")]
    pub source_currency: streamscope_core::pricing::Currency,
    pub fx_rate: f64,
    /// Per-unit decomposition of `cost`: what was charged for each thing the
    /// request consumed. Counts are what was CHARGED — a provider's reported
    /// count less anything that partitions out of it, each of which carries its
    /// own line — so the lines sum to `cost` less `embedding_cost`.
    #[sqlx(json)]
    #[serde(deserialize_with = "streamscope_core::pricing::deserialize_billed_units")]
    #[schema(value_type = std::collections::BTreeMap<String, streamscope_core::pricing::BilledUnit>)]
    pub billed_units: streamscope_core::pricing::BilledUnits,
    /// Portion of `cost` spent on the response cache's own embedding call,
    /// with the tokens it consumed. Non-zero only on a Semantic-cached alias.
    /// Present so the row's total still decomposes: without it `cost`
    /// exceeds the completion's own cost with nothing to explain the gap.
    pub embedding_cost: f64,
    pub embedding_tokens: i32,
    pub zero_completion: bool,
    /// Milliseconds from the moment the gateway started forwarding — after its
    /// own checks and transforms — to the first token: any hold for capacity
    /// (`queue_wait_ms`) and any earlier attempt it moved on from included.
    pub latency_ttft_ms: i64,
    /// Milliseconds from the moment the gateway started forwarding — after its
    /// own checks and transforms — to the end of the answer: any hold for
    /// capacity (`queue_wait_ms`) and any earlier attempt it moved on from
    /// included.
    pub latency_total_ms: i64,
    /// Typed audit badges (`streamscope_core::audit::AuditBadge`, codes
    /// append-only), the row's own.
    #[schema(value_type = Vec<streamscope_core::audit::AuditBadge>)]
    pub badges: sqlx::types::Json<Vec<streamscope_core::audit::AuditBadge>>,
    /// The most serious thing the gateway's checks found in it, and whether it was
    /// stopped for it; `null`: nothing. What an expert found is left out for a member.
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<Found>,
    /// The same without what an expert only recorded: what a member is shown as `finding`.
    #[serde(skip)]
    pub rule_finding: Option<Found>,
    /// The `ssai run` the request was sent from.
    pub run_id: Option<Uuid>,
    /// The sandbox that run stated, or that the workspace asks for one and the
    /// request named none. Null where nothing was asked.
    #[schema(value_type = Option<streamscope_core::auth::provenance::RecordedAttestation>)]
    pub attestation: Option<sqlx::types::Json<streamscope_core::auth::provenance::RecordedAttestation>>,
    /// Internal pipeline-path tag (`fastpath` | `buffered`). Analytics-only,
    /// not user-facing.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    pub pipeline_path: Option<String>,
    /// Path/method of the catch-all hit (only populated when the request fell
    /// to the catch-all handler).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    pub catchall_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    pub catchall_method: Option<String>,
    pub status_code: Option<i16>,
    pub error_category: Option<String>,
    /// What became of the request; `null` when it did not fail.
    pub failure_class: Option<crate::audit_store::failures::FailureClass>,
    pub error_detail: Option<String>,
    /// On a limit refusal: which limit refused it — `organisation`,
    /// `workspace`, `member` or `key`. The UI explains a refusal from this.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    pub limit_bucket: Option<String>,
    /// Canonical media RPC shape — source of truth for embeddings / audio /
    /// images / video endpoint turns. `None` for chat/text routes.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<streamscope_core::api::domain_request::DomainMediaCall>)]
    pub media_call: Option<sqlx::types::Json<streamscope_core::api::domain_request::DomainMediaCall>>,
    /// Extracted media references for chat requests. Typed shape mirrors
    /// `streamscope_core::audit::ChatMediaSummaryEntry`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Vec<streamscope_core::audit::ChatMediaSummaryEntry>>)]
    pub chat_media_summary: Option<sqlx::types::Json<Vec<streamscope_core::audit::ChatMediaSummaryEntry>>>,
    /// Transform diff captured on `conversation_turns` — mirrors the shape in
    /// `GET /api/v1/admin/traces/{request_id}`. Present when the request had
    /// transforms applied with `capture_diffs` enabled. `None` otherwise (e.g.,
    /// media requests, non-text requests, or transforms without diff capture).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<streamscope_core::proxy::content::TransformDiff>)]
    pub transform_diff: Option<sqlx::types::Json<streamscope_core::proxy::content::TransformDiff>>,
    // Joined from users table
    pub user_email: Option<String>,
    // Joined from upstream_servers via api_keys
    pub upstream_server_name: Option<String>,
    /// The replica endpoint of the server that answered, as its URL was when
    /// it did. Null on a row with no upstream call, or from a release before
    /// endpoints.
    #[sqlx(default)]
    pub endpoint_url: Option<String>,
    /// Milliseconds the request waited for upstream capacity before it was
    /// dispatched. Part of `latency_ttft_ms` and `latency_total_ms`: the time
    /// the upstream that answered took is the latency less this and less any
    /// earlier attempt it moved on from.
    #[sqlx(default)]
    pub queue_wait_ms: Option<i32>,
    /// The QoS class the request ran as. The name is resolved by the reader
    /// against the tenant's class list — an audit row must not hold a class
    /// back from being renamed or deleted.
    #[sqlx(default)]
    pub qos_class_id: Option<uuid::Uuid>,
    // Joined from workspaces via gateway_audit
    pub workspace_name: Option<String>,
    // Joined from api_keys
    pub key_name: Option<String>,
    pub key_prefix: Option<String>,
}

/// Typed shape of `mcp_audit.transform_diff`. The MCP proxy stamps a finite
/// set of well-known keys — surfacing them as named optional fields keeps the
/// admin UI off untyped JSONB grovel and lets `openapi-typescript` generate
/// strict TS types. Adding a key here requires bumping the proxy and the UI
/// in lockstep; the keys are append-only.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct McpTransformDiff {
    /// Set when the unified policy engine fired a rule on this RPC. Mirrors
    /// `streamscope_core::config::tool_rules::RiskResult` — same shape used by the
    /// LLM tool-policy path so the UI banner is shared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_classification: Option<McpPolicyClassification>,
    /// Per-call multiplex summary for streaming `tools/call` / `prompts/get`.
    /// Counters are non-zero only when the upstream emitted SSE events of
    /// the corresponding kind during the call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_stream: Option<McpStreamSummary>,
    /// Stamped on rows that represent a server-initiated round-trip (the
    /// agent's reply to an upstream `sampling/createMessage` or
    /// `elicitation/create`). The `method` is the upstream's request method;
    /// `rpc_id` is opaque (JSON-RPC id can be string / number / null).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_server_initiated: Option<McpServerInitiated>,
    /// Stamped on rows that represent a `notifications/{tools,resources,prompts}/list_changed`
    /// passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_list_changed: Option<McpListChanged>,
    /// Stamped on rows that represent a `notifications/elicitation/complete`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_elicitation_complete: Option<McpElicitationComplete>,
    /// `"sse"` when the upstream still uses the legacy `text/event-stream`
    /// GET transport instead of Streamable HTTP. Operator-visible signal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// Stamped on `mcp_audit` rows for `sampling/createMessage` calls that
    /// were intercepted by the gateway. The matching `llm_audit` row is
    /// linked by shared `gateway_audit.session_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sampling_intercept: Option<McpSamplingInterceptOutcome>,
    /// What the guardrail found in the call's arguments, and which tools, prompts or
    /// resources of a listing answer it found, by their names. What it found in any
    /// other answer is a badge alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<streamscope_core::proxy::content::GuardrailStepDiff>)]
    pub guardrail_steps: Vec<streamscope_core::proxy::content::GuardrailStepDiff>,
}

/// Mirrors `streamscope_core::audit::mcp::SamplingInterceptOutcome` for wire
/// transport. Two shapes:
///
/// - `Served` — synthetic LLM call succeeded; the linked llm_audit row
///   carries the actual cost + token counts. Includes the resolved upstream
///   model and the loopback latency for at-a-glance triage.
/// - `Failed` — interception attempted but could not be served (auth
///   rejection, budget exceeded, capability mismatch). Reason is a stable
///   short string for UI dispatch.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum McpSamplingInterceptOutcome {
    Served {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        latency_ms: u64,
    },
    Failed {
        reason: String,
    },
}

/// Mirrors `streamscope_core::config::tool_rules::RiskResult` as the proxy's MCP
/// audit writer stamps it into `transform_diff.policy_classification`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpPolicyClassification {
    /// Id of the rule that fired. `None` when no rule fired but the action is
    /// non-allow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub risk: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `"allow"` | `"classify"` | `"block"` | `"ask"` | `"replace"`.
    pub action: String,
    /// How a rule that asks ended on this call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<AskOutcome>,
    /// The rule that rewrote the call the person was asked about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewritten_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// The `block` or `replace` was recorded, not applied: the workspace's
    /// tool policy observes, so the call went on as sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_applied: bool,
    /// An observed `replace`: the JSON-RPC `params` the rewrite would have sent
    /// upstream in place of the client's (the method's own params shape).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub would_rewrite: Option<serde_json::Value>,
    /// The observed rewrite's size when it was past the audit payload limit
    /// and `would_rewrite` was left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub would_rewrite_omitted_bytes: Option<u64>,
}

impl McpPolicyClassification {
    /// The policy, or the person it asked, stopped the call — or a block would
    /// have, observing.
    fn stopped(&self) -> bool {
        self.action == "block" || self.asked.is_some_and(AskOutcome::stopped)
    }
}

/// One place an observed agent-call rewrite would have changed: a message's
/// parts array, or one string (a metadata leaf).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct A2aRewritePreview {
    /// RFC 6901 pointer into the call's params (request) or the reply.
    pub pointer: String,
    /// The parts the array would have held — each A2A part as sent, its
    /// `text` rewritten.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Vec<Object>>)]
    pub parts: Option<Vec<serde_json::Value>>,
    /// The string the leaf would have held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// One policy rule that fired on an agent call, and where.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct A2aPolicyFinding {
    /// `request` (the message the caller sent) or `response` (the agent's reply).
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub risk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `classify` | `block` | `replace`.
    pub action: String,
    /// The `block` or `replace` was recorded, not applied: the workspace's
    /// tool policy observes, so the call or reply went on as sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_applied: bool,
    /// An observed `replace`: what it would have changed, place by place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub would_rewrite: Option<Vec<A2aRewritePreview>>,
    /// The observed rewrite's size when it was past the audit payload limit
    /// and `would_rewrite` was left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub would_rewrite_omitted_bytes: Option<u64>,
}

/// `a2a_audit.transform_diff` — what the gateway did to an agent call, and the
/// extensions the call asked for.
///
/// Both lists of findings, because both phases can fire on one call: a rule may rewrite the
/// outbound message *and* another rewrite the reply, and an operator looking at a
/// modified call has to see both.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct A2aTransformDiff {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_findings: Vec<A2aPolicyFinding>,
    /// Inline-guardrail findings on this call — the caller's message (request
    /// phase) and the agent's reply (response phase) each produce their own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<streamscope_core::proxy::content::GuardrailStepDiff>)]
    pub guardrail_steps: Vec<streamscope_core::proxy::content::GuardrailStepDiff>,
    /// The URIs of the extensions the client asked the agent for, in its
    /// `A2A-Extensions` header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_extensions: Vec<String>,
}

impl A2aTransformDiff {
    /// Whether nothing was found. An empty diff renders no banner rather than an
    /// empty one.
    fn is_empty(&self) -> bool {
        self.policy_findings.is_empty() && self.guardrail_steps.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpStreamSummary {
    pub sampling_requests: u32,
    pub elicitation_requests: u32,
    pub log_notifications: u32,
    pub list_changed_notifications: u32,
    pub elicitation_complete_notifications: u32,
    /// Total bytes streamed from upstream during the call. Wire shape is the
    /// proxy's `usize` → JSON number; we deserialize as `i64` to leave
    /// headroom past the current 8 MiB `MCP_STREAM_MAX_BYTES` cap.
    pub stream_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpServerInitiated {
    /// Opaque JSON-RPC id (string | number | null).
    #[schema(value_type = Object)]
    pub rpc_id: serde_json::Value,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpListChanged {
    /// `"tools"` | `"resources"` | `"prompts"`.
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpElicitationComplete {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elicitation_id: Option<String>,
}

/// MCP-side audit row exposed at `/audit?kind=mcp`. Per-call shape with the
/// joined virtual-server slug + user email + protocol_version so the audit
/// UI can render rows without an extra fan-out fetch. Operators correlate
/// across calls in the same JSON-RPC session by pasting `mcp_session_id`
/// into the audit list `search` box (substring match).
#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct McpAuditLogEntry {
    pub request_id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub user_id: Option<Uuid>,
    pub user_email: Option<String>,
    /// Three-tier app id resolved by `extract_attribution` from `X-App-Id` /
    /// `Referer` / `User-Agent` (mirrors LLM rows). `None` when no pattern
    /// matched. Stored on `gateway_audit.app_id`.
    pub app_id: Option<String>,
    /// Hashed session id from `gateway_audit.session_id` — same shape the
    /// LLM `AuditLogEntry` carries. Cross-protocol correlation pivots on
    /// this when an MCP `sampling/createMessage` was intercepted by the
    /// gateway and answered through the LLM pipeline (the synthetic
    /// `llm_audit` row shares this id).
    pub session_id: Option<Uuid>,
    /// Raw `Mcp-Session-Id` header from the call. Distinct from
    /// `session_id` above (which is hashed).
    pub mcp_session_id: Option<String>,
    pub virtual_server_id: Uuid,
    pub virtual_server_slug: Option<String>,
    pub upstream_server_id: Option<Uuid>,
    pub upstream_server_name: Option<String>,
    /// JSON-RPC method (`initialize`, `tools/list`, `tools/call`, …).
    pub method: String,
    pub tool_id: Option<String>,
    pub prompt_id: Option<String>,
    pub resource_uri: Option<String>,
    /// The request that ran the program this call was made by (its row is the
    /// `run_code` call). Null for a call a client made.
    pub program_request_id: Option<Uuid>,
    /// HTTP status from `gateway_audit.status_code` (SMALLINT → `i16`).
    pub status_code: Option<i16>,
    /// Why the call failed, from the one list every row uses.
    pub error_category: Option<String>,
    /// JSON-RPC `-32xxx` code from `mcp_audit.error_code` (INT → `i32`).
    pub error_code: Option<i32>,
    pub error_message: Option<String>,
    pub latency_total_ms: Option<i64>,
    pub upstream_latency_ms: i64,
    pub request_bytes: Option<i32>,
    pub response_bytes: Option<i32>,
    /// MCP protocol version negotiated at `initialize` and pinned for the
    /// remainder of the session. `None` for the rare row that lands before
    /// `initialize` completes (`mcp_sessions.protocol_version` defaults to
    /// `"unknown"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    pub protocol_version: Option<String>,
    /// Typed audit badges — same `AuditBadge` enum as LLM rows. Codes are
    /// append-only; UI consumer is the shared `BADGE_REGISTRY`. DB column
    /// is `NOT NULL DEFAULT '[]'` so this is always present.
    #[schema(value_type = Vec<streamscope_core::audit::AuditBadge>)]
    pub badges: sqlx::types::Json<Vec<streamscope_core::audit::AuditBadge>>,
    /// The most serious thing the gateway's checks found in it, and whether it was
    /// stopped for it; `null`: nothing. What an expert found is left out for a member.
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<Found>,
    /// The same without what an expert only recorded: what a member is shown as `finding`.
    #[serde(skip)]
    pub rule_finding: Option<Found>,
    /// The `ssai run` the request was sent from.
    pub run_id: Option<Uuid>,
    /// The sandbox that run stated, or that the workspace asks for one and the
    /// request named none. Null where nothing was asked.
    #[schema(value_type = Option<streamscope_core::auth::provenance::RecordedAttestation>)]
    pub attestation: Option<sqlx::types::Json<streamscope_core::auth::provenance::RecordedAttestation>>,
    /// Typed diff payload stamped by the MCP policy engine + multiplex pump.
    /// Each field corresponds to a key the proxy may stamp on a given row.
    /// Empty struct (`{}`) when nothing fired.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<McpTransformDiff>)]
    pub transform_diff: Option<sqlx::types::Json<McpTransformDiff>>,
    /// JSON-RPC `params` payload as the agent sent it (for `tools/call`
    /// this is the `{name, arguments}` envelope; for `resources/read` the
    /// `{uri}`; for `prompts/get` the `{name, arguments}`). Mirrors the
    /// LLM trace's `messages` field — surfaced so the audit drawer + the
    /// session-view MCP bubble can render the actual request body
    /// without an extra fetch.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub params: Option<sqlx::types::Json<serde_json::Value>>,
    /// JSON-RPC `result` payload returned by the upstream (success path
    /// only — error responses populate `error_code` / `error_message`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub result: Option<sqlx::types::Json<serde_json::Value>>,
}

/// Web audit row exposed at `/audit?kind=web`. One row per
/// dispatched call (both direct `/mcp/web` traffic with `surface='mcp'` and
/// substitution-loop children with `surface='substitution'`). `parent_request_id`
/// names the request the call was made for; the dedicated `GET /api/v1/admin/audit/{request_id}/web`
/// endpoint queries by it.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct WebAuditLogEntry {
    pub request_id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub user_id: Option<Uuid>,
    pub user_email: Option<String>,
    /// Three-tier app id (mirrors LLM rows).
    pub app_id: Option<String>,
    /// Hashed session id from `gateway_audit.session_id`.
    pub session_id: Option<Uuid>,
    /// Synthetic `mcp_upstream_servers` row id for `builtin-web`.
    pub upstream_server_id: Uuid,
    pub upstream_server_name: Option<String>,
    /// `"search"` or `"fetch"`.
    pub operation: String,
    /// Configured backend code (`"searxng"` | `"staan"`; a fetch: `"builtin"`).
    pub backend: String,
    /// search → query string; fetch → URL.
    pub query: Option<String>,
    /// search → hits returned to caller (post-filter); fetch → 1 on success.
    pub result_count: Option<i32>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub upstream_latency_ms: i64,
    pub upstream_status: Option<i32>,
    /// HTTP status from `gateway_audit.status_code`.
    pub status_code: Option<i16>,
    pub error_category: Option<String>,
    pub error_detail: Option<String>,
    /// `gateway_audit.latency_total_ms`.
    pub latency_total_ms: Option<i64>,
    /// `"mcp"` (direct `/mcp/web` traffic) | `"substitution"`
    /// (agent-loop dispatcher).
    pub surface: String,
    /// The request this call was made for: the model request whose loop ran it
    /// when `surface` is `"substitution"`, the MCP call when it is `"mcp"`.
    /// Absent for a call no request made.
    pub parent_request_id: Option<Uuid>,
    #[schema(value_type = Vec<streamscope_core::audit::AuditBadge>)]
    pub badges: sqlx::types::Json<Vec<streamscope_core::audit::AuditBadge>>,
    /// The most serious thing the gateway's checks found in it, and whether it was
    /// stopped for it; `null`: nothing. What an expert found is left out for a member.
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<Found>,
    /// The same without what an expert only recorded: what a member is shown as `finding`.
    #[serde(skip)]
    pub rule_finding: Option<Found>,
    /// The `ssai run` the request was sent from.
    pub run_id: Option<Uuid>,
    /// The sandbox that run stated, or that the workspace asks for one and the
    /// request named none. Null where nothing was asked.
    #[schema(value_type = Option<streamscope_core::auth::provenance::RecordedAttestation>)]
    pub attestation: Option<sqlx::types::Json<streamscope_core::auth::provenance::RecordedAttestation>>,
    /// Per-URL filter verdicts on every search hit / fetch target.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub url_results: Option<sqlx::types::Json<serde_json::Value>>,
    /// Ordered filter ids that ran in the chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub filter_chain: Option<sqlx::types::Json<serde_json::Value>>,
    /// Caller-supplied arguments verbatim.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub request_args: Option<sqlx::types::Json<serde_json::Value>>,
    /// Response shape returned to the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub response_summary: Option<sqlx::types::Json<serde_json::Value>>,
    /// Provider-side request URL+method (credentials redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub provider_request: Option<sqlx::types::Json<serde_json::Value>>,
    /// Provider's raw response, typed as the cap-aware
    /// [`streamscope_core::web::audit::WebProviderResponse`]
    /// enum. UI branches on the `Stripped` variant for the oversized
    /// callout.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<streamscope_core::web::audit::WebProviderResponse>)]
    pub provider_response:
        Option<sqlx::types::Json<streamscope_core::web::audit::WebProviderResponse>>,
    /// For fetch operations: blob hashes/MIMEs into audit_media_blobs.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub fetch_content_summary: Option<sqlx::types::Json<serde_json::Value>>,
    /// Per-rule diff payload (same shape the LLM/MCP rows carry).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<streamscope_core::proxy::content::TransformDiff>)]
    pub transform_diff: Option<sqlx::types::Json<streamscope_core::proxy::content::TransformDiff>>,
}

/// Row family discriminated by `kind`. UI consumers branch on `row.kind`
/// rather than sniffing fields. All variants are boxed because
/// `AuditLogEntry` is wide (~1.5 KB) and the size mismatch with the MCP /
/// web shapes would otherwise blow up the heap allocation per row.
#[derive(Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditLogRow {
    Llm {
        #[serde(flatten)]
        #[schema(inline)]
        entry: Box<AuditLogEntry>,
    },
    /// The same fields as an LLM row; `media_call` holds the text, the questions
    /// and the answers.
    Decision {
        #[serde(flatten)]
        #[schema(inline)]
        entry: Box<AuditLogEntry>,
        /// The detectors, or the expert, that asked, and what each found. Empty for
        /// a call that is of neither, and always for a portal member.
        askers: Vec<DecisionAsker>,
    },
    Mcp {
        #[serde(flatten)]
        #[schema(inline)]
        entry: Box<McpAuditLogEntry>,
    },
    Web {
        #[serde(flatten)]
        #[schema(inline)]
        entry: Box<WebAuditLogEntry>,
    },
    A2a {
        #[serde(flatten)]
        #[schema(inline)]
        entry: Box<A2aAuditLogEntry>,
    },
}

impl AuditLogRow {
    pub(crate) fn key(&self) -> (Uuid, chrono::DateTime<chrono::Utc>) {
        match self {
            Self::Llm { entry } | Self::Decision { entry, .. } => (entry.request_id, entry.timestamp),
            Self::Mcp { entry } => (entry.request_id, entry.timestamp),
            Self::Web { entry } => (entry.request_id, entry.timestamp),
            Self::A2a { entry } => (entry.request_id, entry.timestamp),
        }
    }

    /// A row of `llm_audit`, as the kind it is.
    pub(crate) fn of_model_call(entry: AuditLogEntry) -> Self {
        use streamscope_core::api::domain_request::DomainMediaEndpoint;
        let entry = Box::new(entry);
        match entry.media_call.as_ref().map(|c| &c.endpoint) {
            Some(DomainMediaEndpoint::Decision) => Self::Decision { entry, askers: Vec::new() },
            _ => Self::Llm { entry },
        }
    }
}

/// A2A-side audit row exposed at `/audit?kind=a2a`. Per-call shape with the
/// joined agent slug/name + user email so the audit UI renders rows without
/// a fan-out fetch. Operators correlate calls in the same A2A conversation
/// by the raw `a2a_context_id` (and one unit of remote work by `a2a_task_id`).
#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct A2aAuditLogEntry {
    pub request_id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub user_id: Option<Uuid>,
    pub user_email: Option<String>,
    pub app_id: Option<String>,
    /// Hashed session id from `gateway_audit.session_id` — cross-protocol
    /// correlation with LLM/MCP rows sharing the client's `X-Session-Id`.
    pub session_id: Option<Uuid>,
    pub agent_id: Uuid,
    pub agent_slug: Option<String>,
    pub agent_name: Option<String>,
    /// A2A operation (`SendMessage`, `GetTask`, …).
    pub method: String,
    /// Raw wire `contextId` — the per-protocol conversation correlator.
    pub a2a_context_id: Option<String>,
    /// Raw wire `taskId`.
    pub a2a_task_id: Option<String>,
    /// Last observed `TASK_STATE_*` for the call.
    pub task_state: Option<String>,
    /// HTTP status from `gateway_audit.status_code` (SMALLINT → `i16`).
    pub status_code: Option<i16>,
    /// Gateway-level error class shared with the LLM/MCP rows (`upstream`,
    /// `rpc_error`, `cancelled`, …) — what the error dashboards aggregate on.
    pub error_category: Option<String>,
    /// Why the call failed, in prose. On a streamed call this is where a
    /// mid-stream break, a malformed event, or the byte cap is recorded.
    pub error_detail: Option<String>,
    /// JSON-RPC `-32xxx` code from `a2a_audit.error_code` (INT → `i32`).
    pub error_code: Option<i32>,
    pub error_message: Option<String>,
    pub latency_total_ms: Option<i64>,
    pub upstream_latency_ms: i64,
    pub request_bytes: Option<i32>,
    pub response_bytes: Option<i32>,
    /// Negotiated A2A dialect (`"1.0"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    pub protocol_version: Option<String>,
    /// Typed audit badges — same `AuditBadge` enum as LLM/MCP rows.
    #[schema(value_type = Vec<streamscope_core::audit::AuditBadge>)]
    pub badges: sqlx::types::Json<Vec<streamscope_core::audit::AuditBadge>>,
    /// The most serious thing the gateway's checks found in it, and whether it was
    /// stopped for it; `null`: nothing. What an expert found is left out for a member.
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<Found>,
    /// The same without what an expert only recorded: what a member is shown as `finding`.
    #[serde(skip)]
    pub rule_finding: Option<Found>,
    /// The `ssai run` the request was sent from.
    pub run_id: Option<Uuid>,
    /// The sandbox that run stated, or that the workspace asks for one and the
    /// request named none. Null where nothing was asked.
    #[schema(value_type = Option<streamscope_core::auth::provenance::RecordedAttestation>)]
    pub attestation: Option<sqlx::types::Json<streamscope_core::auth::provenance::RecordedAttestation>>,
    /// What the policy engine and the inline guardrail did to this call.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<A2aTransformDiff>)]
    pub transform_diff: Option<sqlx::types::Json<A2aTransformDiff>>,
    /// JSON-RPC `params` payload as the client sent it (polymorphic per
    /// method — `SendMessage` carries the message envelope, task ops the id).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub params: Option<sqlx::types::Json<serde_json::Value>>,
    /// JSON-RPC `result` payload from the agent (Task | Message | card —
    /// polymorphic per method). NULL on error replies.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub result: Option<sqlx::types::Json<serde_json::Value>>,
    /// Streaming calls: accumulated `StreamResponse` envelopes. NULL for
    /// non-streaming methods.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    #[schema(value_type = Option<Object>)]
    pub stream_events: Option<sqlx::types::Json<serde_json::Value>>,
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/audit",
    tag = "Audit",
    params(AuditQuery),
    responses(
        (status = 200, description = "Paginated audit log entries (kind-discriminated)", body = OffsetPage<AuditLogRow>),
        (status = 400, description = "`start` is not before `end`, a search term under 3 characters, a `kind=all` page is too deep, an unknown or alert badge code, or a `sort` the kind, a search term or the window cannot serve", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_audit_logs(
    mut db: TenantConn,
    Query(query): Query<AuditQuery>,
) -> Result<Json<OffsetPage<AuditLogRow>>, ApiError> {
    super::check_bounds(query.start, query.end)?;
    super::check_search(query.search.as_deref())?;
    let limit = query.limit.unwrap_or(AUDIT_DEFAULT_LIMIT).clamp(1, crate::settings::admin_settings().audit_max_limit.max(1));
    let offset = crate::routes::resolve_offset(query.offset);
    let scope = query.console_scope();
    list_audit_rows(db.conn(), &query, &scope, limit, offset).await.map(Json)
}
// ---------------------------------------------------------------------------
// Trace + Session Endpoints
// ---------------------------------------------------------------------------

/// Response for a single turn trace.
#[derive(Serialize, ToSchema)]
pub struct TraceResponse {
    pub request_id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub session_id: Option<Uuid>,
    pub turn_number: i32,
    pub parent_request_id: Option<Uuid>,
    pub is_baseline: bool,
    pub message_count: i32,
    /// Client-sent tools array, resolved from `tool_definitions` via the
    /// `tools_available_hash` reference on the row. `None` when the request
    /// had no tools (hash is NULL).
    #[schema(value_type = Option<Object>)]
    pub request_tools: Option<serde_json::Value>,
    /// Post-policy effective tools array, resolved from `tool_definitions`
    /// via `tools_effective_hash`. Set only when policy modified the tools
    /// array (otherwise equals `request_tools` and is omitted to avoid noise).
    #[schema(value_type = Option<Object>)]
    pub tools_effective: Option<serde_json::Value>,
    /// The request's sampling and wire parameters as the client sent them, in its own protocol's names.
    #[schema(value_type = Option<Object>)]
    pub request_params: Option<serde_json::Value>,
    pub system_prompt: Option<String>,
    #[schema(value_type = Option<streamscope_core::proxy::content::TransformDiff>)]
    pub transform_diff: Option<sqlx::types::Json<streamscope_core::proxy::content::TransformDiff>>,
    pub response_content: Option<String>,
    /// The tool calls the answer carried, in the client protocol's shape; `null` when it carried none.
    #[schema(value_type = Option<Object>)]
    pub response_tool_calls: Option<serde_json::Value>,
    pub request_size_bytes: Option<i32>,
    pub response_size_bytes: Option<i32>,
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<ConversationEvent>>,
    /// Media metadata from llm_audit (only for media turns)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_meta: Option<TraceMediaMeta>,
    /// Canonical request-level parameter projection (sampling, tools catalog,
    /// response format, metadata). Rendered as the per-turn side panel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<streamscope_core::api::domain_request::DomainRequestMeta>,
    /// HTTP status code from `gateway_audit.status_code`. Surfaced on the trace
    /// so error rows that never produced a `conversation_turns` entry (pre-
    /// pipeline auth / capability / transform failures) still render a useful
    /// "View Content" panel instead of a blank "no data" message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i16>,
    /// Error category from `gateway_audit.error_category` (e.g. `auth`,
    /// `upstream`, `timeout`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_category: Option<String>,
    /// Full error detail string from `gateway_audit.error_detail` (truncated to
    /// 500 chars at capture).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    /// Effective model the request resolved to (echo of `llm_audit.model_used`).
    /// Populated on the error-only fallback path so the UI can identify the
    /// request without needing to re-read the row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_used: Option<String>,
    /// Provider name (`llm_audit.provider`). Same rationale as `model_used`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

/// Full media metadata for a trace (loaded from gateway_audit + llm_audit for media turns).
/// The canonical `DomainMediaCall` carries endpoint / model / input-output
/// blocks / params / job — plus envelope fields (provider, latency, cost) that
/// live on the audit row and aren't part of the call itself.
///
/// `media_call` is `Option` because a media audit row can have been written
/// without one — e.g., a pre-request error captured by `send_media_error_audit`
/// on a malformed path. Readers MUST handle `None` rather than assume the field
/// is populated.
#[derive(Serialize, ToSchema)]
pub struct TraceMediaMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<streamscope_core::api::domain_request::DomainMediaCall>)]
    pub media_call: Option<streamscope_core::api::domain_request::DomainMediaCall>,
    pub model_requested: Option<String>,
    pub model_used: Option<String>,
    pub provider: Option<String>,
    pub latency_ms: Option<i64>,
    /// What the call cost, and in which currency. A single audit row, so the
    /// currency is whatever the ledger said when it was written — never the
    /// tenant's current setting, which cannot restate it.
    pub spend: Option<SpendTotal>,
}

/// Get a single turn trace by request_id — resolves message hashes to full content.
/// List the web calls dispatched as children of a single
/// orchestrating LLM `gateway_audit` row. Returns rows where
/// `web_audit.parent_request_id = {request_id}` AND the tenant
/// matches via `TenantConn` (RLS-scoped). Empty `items` when the LLM row
/// didn't trigger any substitution dispatch.
#[utoipa::path(
    get,
    path = "/api/v1/admin/audit/{request_id}/web",
    tag = "Audit",
    params(
        ("request_id" = Uuid, Path, description = "Orchestrating LLM request_id"),
        PageQuery,
    ),
    responses(
        (status = 200, description = "Paginated web child calls", body = OffsetPage<WebAuditLogEntry>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_web_calls_for_request(
    mut db: TenantConn,
    Path(request_id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<WebAuditLogEntry>>, ApiError> {
    let limit = page
        .limit
        .unwrap_or(AUDIT_DEFAULT_LIMIT)
        .clamp(1, crate::settings::admin_settings().audit_max_limit.max(1));
    let offset = crate::routes::resolve_offset(page.offset);

    // Reuse the list helper with `parent_request_id_filter` set so we get
    // identical row shape + ordering. No filter of its own: the parent filter
    // narrows to a single LLM turn's children, tenant-wide.
    let query = AuditQuery::default();
    list_audit_logs_web(db.conn(), &query, &AuditScope::tenant(None, None), limit, offset, Some(request_id))
        .await
        .map(Json)
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/traces/{request_id}",
    tag = "Audit",
    params(
        ("request_id" = Uuid, Path, description = "Request ID of the turn to trace"),
        TraceQuery,
    ),
    responses(
        (status = 200, description = "Turn trace with resolved messages", body = TraceResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Turn not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_trace(
    mut db: TenantConn,
    Path(request_id): Path<Uuid>,
    Query(query): Query<TraceQuery>,
) -> Result<Json<TraceResponse>, ApiError> {
    let format = query.format.unwrap_or(ResponseFormat::Raw);
    let tenant_id = db.tenant_uuid();
    get_trace_impl(db.conn(), tenant_id, request_id, format, &AuditScope::tenant(None, None)).await
}

/// The turn answering the call turn (`trace::next_turn`) and the hashes of
/// the messages it added (`trace::answer_hashes`) — `None` when the session
/// has no turn after it, or none `view` admits.
async fn answering_turn(
    conn: &mut Scoped,
    request_id: Uuid,
    timestamp: chrono::DateTime<chrono::Utc>,
    session_id: Uuid,
    turn_number: i32,
    call_hashes: &[String],
    view: &TurnsView,
) -> Result<Option<(trace::NextTurn, Vec<String>)>, ApiError> {
    let next = trace::next_turn(conn, request_id, timestamp, session_id, turn_number, view)
        .await
        .map_err(|e| {
            tracing::error!("get_trace next turn query: {e}");
            ApiError::internal("Failed to query next turn")
        })?;
    Ok(next.map(|mut n| {
        let hashes = trace::answer_hashes(n.sliced, n.hashes.take(), call_hashes);
        (n, hashes)
    }))
}

/// Core trace builder. Tenant scoping is the connection's RLS, and every
/// content read binds `tenant_id` too — it must be the connection's own tenant,
/// or those reads find nothing; per-user ownership is the caller's
/// responsibility — the admin handler is
/// tenant-RLS-scoped, the portal handler pre-gates with `assert_request_owned`.
/// `scope` decides whether the turn that answered this one may be read for its
/// calls' results ([`AuditScope::turns_view`]): the session's next turn may be
/// another workspace's.
pub async fn get_trace_impl(
    conn: &mut Scoped,
    tenant_id: Uuid,
    request_id: Uuid,
    format: ResponseFormat,
    scope: &AuditScope,
) -> Result<Json<TraceResponse>, ApiError> {
    let include_raw = format == ResponseFormat::ParsedRaw;
    let view = scope.turns_view();

    // Media-turn details live on `llm_audit.media_call`; `conversation_turns`
    // only carries the event_type discriminator + shared chat/media envelope.
    let row = trace::turn(&mut *conn, request_id)
    .await
    .map_err(|e| {
        tracing::error!("get_trace query: {e}");
        ApiError::internal("Failed to query trace")
    })?;

    let Some(row) = row else {
        // No `conversation_turns` row. An A2A gateway call never writes one —
        // it lives in `a2a_audit`, not the chat-turn table — so before the
        // error fallback, project it through the SAME canonical `A2aCall` event
        // the session timeline renders. This is what lets the audit drawer reuse
        // one renderer for the call, on par with the LLM trace.
        if let Some(trace) = a2a_trace(&mut *conn, request_id, format_str_for(format)).await? {
            return Ok(trace);
        }
        // Otherwise this is normal for error audits that failed before the
        // request pipeline captured content (`error_record` path: auth /
        // capability / transform failures), or when
        // `content_logging_enabled = false`. Fall back to whatever
        // `gateway_audit + llm_audit` carries so the UI can still render a
        // useful "View Content" panel (error_category, error_detail, status,
        // model, etc.) instead of a blank "no data" message.
        return error_fallback_trace(&mut *conn, request_id, format_str_for(format)).await;
    };

    let trace::TraceTurn {
        request_id: t_request_id,
        timestamp: t_timestamp,
        session_id: t_session_id,
        turn_number: t_turn_number,
        parent_request_id: t_parent_request_id,
        is_baseline: t_is_baseline,
        message_hashes: t_message_hashes,
        message_count: t_message_count,
        tools_available_hash: t_tools_available_hash,
        tools_effective_hash: t_tools_effective_hash,
        request_params: t_request_params,
        system_prompt_hash: t_system_prompt_hash,
        transform_diff: t_transform_diff,
        response_content: t_response_content,
        response_tool_calls: t_response_tool_calls,
        response_citations: t_response_citations,
        request_size_bytes: t_request_size_bytes,
        response_size_bytes: t_response_size_bytes,
        event_type: t_event_type,
        api_version: t_api_version,
    } = row;
    let t_message_hashes = t_message_hashes.unwrap_or_default();
    let t_transform_diff = t_transform_diff.transform_diff(t_request_id);
    let t_system_prompt: Option<String> = match t_system_prompt_hash {
        Some(h) => crate::content_store::system_prompts::get_many(&mut *conn, tenant_id, std::slice::from_ref(&h))
            .await
            .map_err(|e| {
                tracing::error!("get_trace system prompt: {e}");
                ApiError::internal("Failed to query trace")
            })?
            .remove(&h),
        None => None,
    };
    // Resolve both tool-set hashes in one read.
    let (t_request_tools, t_tools_effective): (Option<serde_json::Value>, Option<serde_json::Value>) =
        resolve_tool_definitions(
            &mut *conn,
            tenant_id,
            t_tools_available_hash.as_deref(),
            t_tools_effective_hash.as_deref(),
        )
        .await?;

    let is_media = t_event_type == "media";
    let wants_events = format == ResponseFormat::Parsed || format == ResponseFormat::ParsedRaw;

    // The turn answering this one (where its calls' results arrive) is read
    // before any message when the turn's response carries a call and its own
    // protocol parses, so both turns' messages come back in one read.
    // Otherwise — or when that early read fails — it is read below, only when
    // the turn's answer renders a call, and only that later read fails the
    // trace.
    let response_calls = t_response_tool_calls
        .as_ref()
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    // The turn's protocol, parsed once: it gates the early read below and
    // drives the render.
    let t_protocol = crate::conversation::stored_protocol(&t_api_version, t_request_id);
    let mut answer: Option<Option<(trace::NextTurn, Vec<String>)>> = None;
    if wants_events
        && !is_media
        && response_calls
        && t_protocol.is_some()
        && let Some(session_id) = t_session_id
    {
        answer =
            answering_turn(&mut *conn, t_request_id, t_timestamp, session_id, t_turn_number, &t_message_hashes, &view)
                .await
                .ok();
    }
    let answer_read = answer.is_some();

    // The turn's history, in its own order — a hash it names twice renders
    // twice, one the tenant holds no message for renders nothing.
    let joined: Vec<String>;
    let wanted: &[String] = match &answer {
        Some(Some((_, answer_hashes))) => {
            joined = t_message_hashes.iter().chain(answer_hashes).cloned().collect();
            &joined
        }
        _ => &t_message_hashes,
    };
    let bodies = crate::content_store::messages::get_many(&mut *conn, tenant_id, wanted)
        .await
        .map_err(|e| {
            tracing::error!("get_trace resolve messages: {e}");
            ApiError::internal("Failed to resolve trace messages")
        })?;
    let messages: Vec<serde_json::Value> =
        t_message_hashes.iter().filter_map(|h| bodies.get(h).cloned()).collect();

    let format_str = format_str_for(format);

    // For media turns, load the canonical media_call + envelope metadata.
    // `media_call` is nullable (pre-request error records have no body to
    // capture into a canonical shape) so the column decodes as Option.
    let media_meta = if is_media {
        let arow: Option<trace::MediaRow> = trace::media_meta(&mut *conn, request_id, t_timestamp)
        .await
        .map_err(|e| {
            tracing::error!("get_trace media query: {e}");
            ApiError::internal("Failed to query trace media")
        })?;
        arow.map(|r| TraceMediaMeta {
            media_call: r.0.decode("media_call", request_id),
            model_requested: r.1,
            model_used: r.2,
            provider: r.3,
            latency_ms: r.4,
            // One row, so one currency — a straddle is impossible here and the
            // count is 1 whenever the row carries a code we can name.
            spend: spend_total(1, r.6, r.5.unwrap_or(0.0), Default::default()),
        })
    } else {
        None
    };

    // Build parsed events for parsed/parsed_raw modes
    let mut trace_params: Option<streamscope_core::api::domain_request::DomainRequestMeta> = None;
    let events = if wants_events {
        let mut evts: Vec<ConversationEvent> = Vec::new();

        // A chat turn's protocol is the one stamped on the turn, or why it
        // does not parse: the marker then says so, as the session view does.
        // Its models are the audit row's, absent with it.
        let (chat_protocol, model_requested, model_used, carried) = if is_media {
            (None, None, None, crate::conversation::CarriedMedia::default())
        } else {
            let meta = trace::llm_meta(&mut *conn, request_id, t_timestamp)
                .await
                .map_err(|e| {
                    tracing::error!("get_trace llm_audit meta: {e}");
                    ApiError::internal("Failed to read audit log")
                })?
                .unwrap_or_default();
            // The stored blobs this request carried itself: a blob its history
            // only names keeps no owner.
            let carried = crate::conversation::CarriedMedia::of(
                meta.chat_media_summary
                    .decode::<Vec<streamscope_core::audit::ChatMediaSummaryEntry>>("chat_media_summary", t_request_id)
                    .as_deref()
                    .unwrap_or_default(),
            );
            let protocol = t_protocol.ok_or_else(|| format!("unsupported protocol {t_api_version:?}"));
            (Some(protocol), meta.model_requested, meta.model_used, carried)
        };

        if is_media {
            if let Some(m) = media_meta.as_ref()
                && let Some(call) = m.media_call.as_ref()
            {
                evts.push(ConversationEvent::MediaApiCall {
                    media_call: Box::new(call.clone()),
                    turn: t_turn_number,
                    is_new: true,
                    metadata: Some(TurnMetadata {
                        request_id: Some(t_request_id),
                        tokens_in: 0,
                        tokens_out: 0,
                        cache_creation_tokens: None,
                        cache_read_tokens: None,
                        reasoning_tokens: None,
                        latency_ms: m.latency_ms.unwrap_or(0),
                        ttft_ms: m.latency_ms.unwrap_or(0),
                        spend: m.spend,
                        finish_reason: "stop".to_string(),
                        badges: Vec::new(),
                        transform_diff: None,
                        error_category: None,
                        status_code: None,
                        error_detail: None,
                        model_used: m.model_used.clone(),
                        model_requested: m.model_requested.clone(),
                        provider: m.provider.clone(),
                        upstream_server_name: None,
                        workspace_name: None,
                    }),
                });
            }
        } else if let Some(Ok(protocol)) = chat_protocol {
            // Chat turn — emit events via canonical domain normalization.
            let messages_arr = serde_json::Value::Array(messages.clone());
            let model_str: String = model_requested
                .or(model_used)
                .unwrap_or_default();
            let turn_row = TurnRow {
                turn_number: t_turn_number,
                protocol,
                system_prompt: t_system_prompt.as_deref(),
                messages_json: &messages_arr,
                request_tools: t_request_tools.as_ref(),
                tools_available_hash: t_tools_available_hash.as_deref(),
                tools_effective_hash: t_tools_effective_hash.as_deref(),
                request_params: t_request_params.as_ref(),
                response_content: t_response_content.as_deref(),
                response_tool_calls: t_response_tool_calls.as_ref(),
                response_citations: t_response_citations.as_ref(),
                thinking: None,
                model: &model_str,
                metadata: None,
                include_raw,
                // Trace view renders the full request history for operator
                // inspection, not a dedup-filtered "new-this-turn" slice —
                // history events must report is_new: false.
                dedup_filtered: false,
                transform_diff: t_transform_diff.as_ref().map(|j| &j.0),
            };
            match build_events(&turn_row) {
                Ok(mut built) => {
                    carried.stamp(&mut built.events, t_request_id);
                    evts.extend(built.events);
                    trace_params = Some(built.params);
                }
                Err(e) => evts.push(unrendered_turn_marker(
                    t_turn_number,
                    e.to_string(),
                    None,
                    include_raw.then(|| messages_arr.clone()),
                )),
            }

            // A call is emitted in this turn's assistant response; its
            // tool_result arrives in the messages the answering turn added
            // (`trace::answer_laterals`: this turn's child when it extends
            // it, else the session's next turn). Fetch the answering turn, run
            // it through the same canonical `build_events` pipeline, and
            // append the result of each call emitted here, paired as the
            // /tools activity feed pairs them (`pair_results`).
            let has_calls = evts.iter().any(crate::conversation::takes_a_result);
            if has_calls
                && let Some(session_id) = t_session_id
            {
                let next = match answer.take() {
                    Some(read) => read,
                    None => {
                        answering_turn(&mut *conn, t_request_id, t_timestamp, session_id, t_turn_number, &t_message_hashes, &view)
                            .await?
                    }
                };

                // An answering turn whose protocol does not parse pairs no
                // result.
                if let Some((
                    trace::NextTurn {
                        request_id: next_request_id,
                        turn_number: next_turn_number,
                        tools_available_hash: next_tools_available_hash,
                        request_params: next_request_params,
                        api_version: next_api_version,
                        model_requested: next_model_requested,
                        model_used: next_model_used,
                        ..
                    },
                    new_hashes,
                )) = next
                    && let Some(next_protocol) =
                        crate::conversation::stored_protocol(&next_api_version, next_request_id)
                {
                    // Hydrate the next turn's available-tools blob from the
                    // side table. Effective set is irrelevant for the
                    // next-turn tool_result reconciliation path.
                    let (next_request_tools, _next_tools_effective) = resolve_tool_definitions(
                        &mut *conn,
                        tenant_id,
                        next_tools_available_hash.as_deref(),
                        None,
                    )
                    .await?;
                    // `new_hashes`: the messages the client appended for the
                    // next turn (the tool_result blocks we want to pair).
                    // `dedup_filtered=true` then makes `build_events` mark
                    // them is_new=true. Read with this turn's history when the
                    // answering turn was read before it.
                    let late;
                    let next_bodies = if answer_read {
                        &bodies
                    } else {
                        late = crate::content_store::messages::get_many(&mut *conn, tenant_id, &new_hashes)
                            .await
                            .map_err(|e| {
                                tracing::error!("get_trace next turn messages: {e}");
                                ApiError::internal("Failed to resolve next turn messages")
                            })?;
                        &late
                    };
                    let next_messages_arr = serde_json::Value::Array(
                        new_hashes.iter().filter_map(|h| next_bodies.get(h).cloned()).collect(),
                    );
                    let next_model = next_model_requested
                        .or(next_model_used)
                        .unwrap_or_default();
                    let next_turn = TurnRow {
                        turn_number: next_turn_number,
                        protocol: next_protocol,
                        // Only its request is read: its ToolResult events and
                        // the calls it sends back.
                        system_prompt: None,
                        messages_json: &next_messages_arr,
                        request_tools: next_request_tools.as_ref(),
                        tools_available_hash: next_tools_available_hash.as_deref(),
                        // Effective hash on the next turn is irrelevant to
                        // the tool_result reconciliation path in this trace.
                        tools_effective_hash: None,
                        request_params: next_request_params.as_ref(),
                        response_content: None,
                        response_tool_calls: None,
                        response_citations: None,
                        thinking: None,
                        model: &next_model,
                        metadata: None,
                        include_raw,
                        dedup_filtered: true,
                        // Response-phase blocks on the next turn belong to
                        // its own tool calls, not this trace — skip.
                        transform_diff: None,
                    };
                    match build_events(&next_turn) {
                        Ok(b) => {
                            let paired = crate::conversation::pair_results(&evts, &b.events);
                            evts.extend(paired.into_iter().flatten());
                        }
                        Err(e) => {
                            tracing::warn!(
                                request_id = %request_id,
                                "get_trace: build_events failed for next turn: {e}"
                            );
                        }
                    }
                }
            }
        } else if let Some(Err(e)) = chat_protocol {
            evts.push(unrendered_turn_marker(
                t_turn_number,
                e,
                None,
                include_raw.then(|| serde_json::Value::Array(messages.clone())),
            ));
        }

        // Thread this request's server-side substitution web calls (joined by
        // `parent_request_id`) so the single-request trace renders the web
        // result + guardrail shield on the intercepted call, matching the
        // session view (the substitution loop persists no tool_result to anchor
        // to). Reuses the same placement + guardrail-correlation helpers.
        let web_rows = trace::substitution_web_calls(&mut *conn, request_id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("get_trace web fetch: {e}");
            Vec::new()
        });
        if !web_rows.is_empty() {
            let mut gmap: std::collections::HashMap<String, Vec<streamscope_core::proxy::content::GuardrailStepDiff>> =
                std::collections::HashMap::new();
            if let Some(j) = &t_transform_diff
                && let Some(steps) = &j.0.guardrail_steps
            {
                for s in steps {
                    gmap.entry(s.tool_use_id.clone()).or_default().push(s.clone());
                }
            }
            evts = place_substitution_web_calls(evts, web_rows, &gmap);
        }

        // The MCP calls that carried out this answer's tool calls, each under
        // its own. The ids come from the answer, not from the events: those hold
        // the history's calls too.
        let asked = given_ids(t_response_tool_calls.as_ref());
        if !asked.is_empty() {
            let calls = calls_of_answer(&mut *conn, (t_request_id, t_timestamp), &asked, scope).await.unwrap_or_else(|e| {
                tracing::warn!("get_trace mcp fetch: {e}");
                Vec::new()
            });
            let calls = calls.into_iter().map(|(id, c)| (Place { id: Some(id), turn: None }, c)).collect();
            evts = place_program_calls(place_by_tool_call(evts, calls, mcp_call_event).0);
        }
        Some(evts)
    } else {
        None
    };

    // Pull the row's error envelope so the trace view can show the error
    // banner even when a `conversation_turns` row exists (e.g. upstream 4xx /
    // 5xx that DID populate message_hashes).
    let (e_status, e_category, e_detail, e_model_used, e_provider) = trace::error_envelope(&mut *conn, request_id, t_timestamp)
    .await
    .map_err(|e| {
        tracing::error!("get_trace error envelope query: {e}");
        ApiError::internal("Failed to read the error of the audit record")
    })?
    .unwrap_or((None, None, None, None, None));

    Ok(Json(TraceResponse {
        request_id: t_request_id,
        timestamp: t_timestamp,
        session_id: t_session_id,
        turn_number: t_turn_number,
        parent_request_id: t_parent_request_id,
        is_baseline: t_is_baseline,
        message_count: t_message_count,
        request_tools: t_request_tools,
        tools_effective: t_tools_effective,
        request_params: t_request_params,
        system_prompt: t_system_prompt,
        transform_diff: t_transform_diff,
        response_content: t_response_content,
        response_tool_calls: t_response_tool_calls,
        request_size_bytes: t_request_size_bytes,
        response_size_bytes: t_response_size_bytes,
        format: format_str.to_string(),
        events,
        media_meta,
        params: trace_params,
        status_code: e_status,
        error_category: e_category,
        error_detail: e_detail,
        model_used: e_model_used,
        provider: e_provider,
    }))
}

fn format_str_for(format: ResponseFormat) -> &'static str {
    match format {
        ResponseFormat::Parsed => "parsed",
        ResponseFormat::Raw => "raw",
        ResponseFormat::ParsedRaw => "parsed_raw",
    }
}

/// Trace response for an A2A gateway call. A2A rows have no `conversation_turns`
/// entry, so the LLM trace path never reaches them; this projects the one
/// `a2a_audit` row through the same `a2a_call_event` the session timeline uses,
/// so the audit drawer renders identical structured content (message / reply /
/// artifacts) through the shared `A2aCallEvent`. Returns `None` when the
/// request_id is not an A2A row, letting the caller fall through to the error
/// fallback.
async fn a2a_trace(
    conn: &mut Scoped,
    request_id: Uuid,
    format_str: &'static str,
) -> Result<Option<Json<TraceResponse>>, ApiError> {
    let row = trace::a2a_call(&mut *conn, request_id)
    .await
    .map_err(|e| {
        tracing::error!("a2a_trace query: {e}");
        ApiError::internal("Failed to query A2A trace")
    })?;

    let Some(row) = row else {
        return Ok(None);
    };

    let timestamp = row.timestamp;
    let status_code = row.status_code;
    let event = a2a_call_event(row, 0);

    Ok(Some(Json(TraceResponse {
        request_id,
        timestamp,
        session_id: None,
        turn_number: 0,
        parent_request_id: None,
        is_baseline: false,
        message_count: 0,
        request_tools: None,
        tools_effective: None,
        request_params: None,
        system_prompt: None,
        transform_diff: None,
        response_content: None,
        response_tool_calls: None,
        request_size_bytes: None,
        response_size_bytes: None,
        format: format_str.to_string(),
        events: Some(vec![event]),
        media_meta: None,
        params: None,
        status_code,
        error_category: None,
        error_detail: None,
        model_used: None,
        provider: None,
    })))
}

/// Fallback trace response built solely from `gateway_audit + llm_audit` for
/// rows that have no `conversation_turns` entry (typically `error_record`
/// audits emitted by `send_error_audit` for pre-pipeline failures). Returns a
/// minimal `TraceResponse` carrying the captured error envelope so the UI can
/// render the failure context instead of "no content data available". 404s
/// only when the audit row itself is missing.
async fn error_fallback_trace(
    conn: &mut Scoped,
    request_id: Uuid,
    format_str: &'static str,
) -> Result<Json<TraceResponse>, ApiError> {
    // Gate on an actual error envelope (4xx/5xx OR explicit error_category)
    // so the fallback ONLY kicks in for failed requests. Successful requests
    // that haven't yet had their `conversation_turns` row written
    // (`insert_audit_jsonb` lands before `bulk_insert_chat_turns` in
    // `edge_v2::writers`) continue to 404, preserving the "poll until 200" semantic
    // used by sessions/audit/cross-protocol E2E tests.
    let row: Option<trace::FallbackRow> = trace::error_fallback(conn, request_id)
    .await
    .map_err(|e| {
        tracing::error!("error_fallback_trace query: {e}");
        ApiError::internal("Failed to read the error of the audit record")
    })?;

    let Some((timestamp, status_code, error_category, error_detail, model_used, provider)) = row else {
        return Err(ApiError::not_found("Audit trace not found", ApiErrorCode::AuditRecordNotFound));
    };

    Ok(Json(TraceResponse {
        request_id,
        timestamp,
        session_id: None,
        turn_number: 0,
        parent_request_id: None,
        // Pre-pipeline errors never produced a turn — `is_baseline` is the
        // "first turn in session" marker and has no meaning here. Default
        // `false` so consumers filtering on `is_baseline = true` don't pick
        // up error stubs.
        is_baseline: false,
        message_count: 0,
        request_tools: None,
        tools_effective: None,
        request_params: None,
        system_prompt: None,
        transform_diff: None,
        response_content: None,
        response_tool_calls: None,
        request_size_bytes: None,
        response_size_bytes: None,
        format: format_str.to_string(),
        events: Some(Vec::new()),
        media_meta: None,
        params: None,
        status_code,
        error_category,
        error_detail,
        model_used,
        provider,
    }))
}

/// Summary of a turn within a session timeline.
#[derive(Serialize, ToSchema)]
pub struct SessionTurnSummary {
    pub request_id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub turn_number: i32,
    pub parent_request_id: Option<Uuid>,
    pub is_baseline: bool,
    pub message_count: i32,
    pub response_content: Option<String>,
    /// The tool calls the turn's answer carried, in the client protocol's shape; `null` when none.
    #[schema(value_type = Option<Object>)]
    pub response_tool_calls: Option<serde_json::Value>,
    pub system_prompt: Option<String>,
    #[schema(value_type = Option<streamscope_core::proxy::content::TransformDiff>)]
    pub transform_diff: Option<sqlx::types::Json<streamscope_core::proxy::content::TransformDiff>>,
    pub request_size_bytes: Option<i32>,
    pub response_size_bytes: Option<i32>,
    // Joined from gateway_audit + llm_audit
    pub prompt_tokens: Option<i32>,
    pub completion_tokens: Option<i32>,
    pub cache_creation_tokens: Option<i32>,
    pub cache_read_tokens: Option<i32>,
    pub reasoning_tokens: Option<i32>,
    /// What the turn cost, and in which currency — one audit row, so the
    /// currency is the one the ledger stamped when the row was written.
    pub spend: Option<SpendTotal>,
    pub finish_reason: Option<String>,
    pub latency_ttft_ms: Option<i64>,
    pub latency_total_ms: Option<i64>,
    pub model_used: Option<String>,
}

/// Get all turns in a session, ordered by turn_number.
#[utoipa::path(
    get,
    path = "/api/v1/admin/sessions/{session_id}",
    tag = "Sessions",
    params(("session_id" = Uuid, Path, description = "Session ID"), PageQuery),
    responses(
        (status = 200, description = "Paginated session turns ordered by turn number", body = OffsetPage<SessionTurnSummary>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_session(
    mut db: TenantConn,
    Path(session_id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<SessionTurnSummary>>, ApiError> {
    let (limit, offset) = page.resolve();
    let tenant_id = db.tenant_uuid();
    let rows = timeline::session_turns(db.conn(), session_id, limit + 1, offset)
        .await
        .map_err(|e| {
            tracing::error!("get_session query: {e}");
            ApiError::internal("Failed to query session")
        })?;
    let prompt_hashes: Vec<String> =
        rows.iter().filter_map(|(h, _)| h.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let prompts = crate::content_store::system_prompts::get_many(db.conn(), tenant_id, &prompt_hashes)
        .await
        .map_err(|e| {
            tracing::error!("get_session system prompts: {e}");
            ApiError::internal("Failed to query session")
        })?;
    let summaries: Vec<SessionTurnSummary> = rows
        .into_iter()
        .map(|(hash, mut summary)| {
            summary.system_prompt = hash.and_then(|h| prompts.get(&h).cloned());
            summary
        })
        .collect();

    Ok(Json(OffsetPage::from_overfetched(summaries, limit, offset)))
}

/// Response for GET /sessions/{id}/linked — returns parent + children.
#[derive(Serialize, ToSchema)]
pub struct LinkedSessions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) parent: Option<SessionSummary>,
    pub(crate) children: Vec<SessionSummary>,
}

/// Which of a session's linked sessions a read returns beside its parent.
#[derive(Deserialize, IntoParams, Default, Clone, Copy)]
#[into_params(parameter_in = Query)]
pub struct LinkedSessionsQuery {
    /// Only the linked sessions of this kind (`sub_agent`: the children a
    /// session list expands). Absent = every kind.
    pub kind: Option<SessionLinkKind>,
    /// At most this many, oldest first (1–100). Absent = all of them.
    pub limit: Option<i64>,
}

/// The most linked sessions one read returns.
pub(crate) const LINKED_SESSIONS_MAX_LIMIT: i64 = 100;

/// Get linked sessions (parent + children) for a given session.
#[utoipa::path(
    get,
    path = "/api/v1/admin/sessions/{session_id}/linked",
    tag = "Sessions",
    params(("session_id" = Uuid, Path, description = "Session ID"), LinkedSessionsQuery),
    responses(
        (status = 200, description = "Parent and child sessions", body = LinkedSessions),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_session_linked(
    mut db: TenantConn,
    Path(session_id): Path<Uuid>,
    Query(q): Query<LinkedSessionsQuery>,
) -> Result<Json<LinkedSessions>, ApiError> {
    linked_sessions_tenant_wide(db.conn(), session_id, q).await.map(Json)
}

/// How a session sits in a cross-session relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionLinkage {
    HasChildren,
    HasParent,
    Unlinked,
    /// Every session but a sub-agent whose parent is a row of the same list
    /// (the same filters, the parent's row on record and visible to the
    /// caller): the list as a tree's top level. A continuation stays a row.
    /// The calls of an `ssai run` that name no conversation (a session with no
    /// turn) are a row only when the run has no conversation on the list, or
    /// when they carry an alert.
    TopLevel,
    /// `top_level`, with one row per `ssai run`: its newest conversation, whose
    /// `run_group` says what the run's sessions add up to. A run with one
    /// conversation is that conversation's row. `run_id` and `run_user_id` with
    /// `top_level` list what one run holds.
    ByRun,
}

impl SessionLinkage {
    /// Refuse `top_level` and `by_run` with a search term: whether another
    /// session is a row of the list would need that session's own match, which
    /// the search lookup does not state.
    pub fn check_with_search(linked: Option<Self>, search: Option<&str>) -> Result<(), ApiError> {
        if matches!(linked, Some(Self::TopLevel | Self::ByRun)) && search_text(search).is_some() {
            return Err(ApiError::bad_request("linked=top_level and linked=by_run cannot be used with a search text: remove one of the two")
                .code(super::ApiErrorCode::TopLevelUnsupportedWithSearch));
        }
        Ok(())
    }
}

/// The order of a session list. A text search pages through its matches by
/// `updated_at`, so under a search term only `newest` and `oldest` exist.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Default, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionSort {
    /// Most recently updated first.
    #[default]
    Newest,
    /// Least recently updated first.
    Oldest,
    /// Major alerts, then minor, then the rest; most recent first within each.
    Alerts,
    /// Most turns first; most recent first among equals.
    Turns,
    /// Most expensive first — the session's total as stored, in its own
    /// currency, whatever the currency; most recent first among equals.
    Cost,
    /// Most tokens first (prompt plus completion); most recent first among
    /// equals.
    Tokens,
}

impl SessionSort {
    /// Refuse an order a search cannot serve: a rank (alerts, a figure) would
    /// need every match read before the first row is known.
    pub fn check_with_search(sort: Option<Self>, search: Option<&str>) -> Result<(), ApiError> {
        let ranked = !matches!(sort.unwrap_or_default(), Self::Newest | Self::Oldest);
        if ranked && search_text(search).is_some() {
            return Err(ApiError::bad_request(
                "a search can be sorted only by newest or oldest: choose one of them, or use a filter",
            )
            .code(super::ApiErrorCode::SortUnsupportedWithSearch));
        }
        Ok(())
    }

    /// Refuse an order by figure over a window [`super::check_figure_window`]
    /// does not bound: it sorts every session of the window.
    pub fn check_window(
        sort: Option<Self>,
        start: Option<chrono::DateTime<chrono::Utc>>,
        end: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(), ApiError> {
        match sort.unwrap_or_default() {
            Self::Turns | Self::Cost | Self::Tokens => super::check_figure_window(start, end),
            Self::Newest | Self::Oldest | Self::Alerts => Ok(()),
        }
    }
}

/// The lists' filter by how serious what was found is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LevelFilter {
    Major,
    Minor,
    /// Either of the two.
    Any,
}

/// The condition that the stored finding `column` is of `level`, and was stopped
/// or not as `blocked` says; `None` when neither filters.
pub(crate) fn finding_sql(column: &'static str, level: Option<LevelFilter>, blocked: Option<bool>) -> Option<String> {
    use streamscope_core::audit::{FindingLevel, Signal};
    if level.is_none() && blocked.is_none() {
        return None;
    }
    let asked = |signal: &Signal| {
        blocked.is_none_or(|blocked| signal.blocked == blocked)
            && match level {
                Some(LevelFilter::Major) => signal.level == FindingLevel::Major,
                Some(LevelFilter::Minor) => signal.level == FindingLevel::Minor,
                Some(LevelFilter::Any) | None => true,
            }
    };
    let ranks: Vec<String> = Signal::ALL.iter().filter(|s| asked(s)).map(|s| s.rank().to_string()).collect();
    Some(format!("{column} IN ({})", ranks.join(", ")))
}

/// [`finding_sql`] of the request `g`, of the finding a reader of `scope` is shown:
/// a member's is `rule_finding`, set only where `finding`, which has the index, is.
pub(crate) fn request_finding_sql(scope: &AuditScope, level: Option<LevelFilter>, blocked: Option<bool>) -> Option<String> {
    if scope.confined() {
        finding_sql("g.rule_finding", level, blocked).map(|found| format!("g.finding IS NOT NULL AND {found}"))
    } else {
        finding_sql("g.finding", level, blocked)
    }
}

#[derive(Deserialize, IntoParams, Default)]
#[into_params(parameter_in = Query)]
pub struct SessionListQuery {
    // `user_id`, `workspace_ids` and `include_keyless` are private: they are the
    // console's HTTP input, read only by `console_scope`. Every other caller
    // passes its own `AuditScope`, and the store reads whose rows from that alone.
    user_id: Option<Uuid>,
    pub model: Option<String>,
    pub search: Option<String>,
    /// Inclusive window start (RFC3339).
    pub start: Option<chrono::DateTime<chrono::Utc>>,
    /// Exclusive window end (RFC3339).
    pub end: Option<chrono::DateTime<chrono::Utc>>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// Default `newest`. Every order but `newest` and `oldest` is refused with
    /// a `search` term (`sort_unsupported_with_search`): filter instead.
    /// `turns`, `cost` and `tokens` need a `start` within 31 days of its `end`
    /// (`sort_needs_window`).
    pub sort: Option<SessionSort>,
    /// Comma-separated badges: `code` for sessions whose LLM turns carried it (of several, ANY),
    /// `!code` for those that did not (of several, NONE). `sandbox` is what was sent
    /// from a sandboxed run. An unknown code is a 400, never read as no filter.
    #[param(value_type = Option<String>)]
    pub badges: Option<BadgeFilter>,
    /// Sessions whose most serious finding is of this level.
    pub level: Option<LevelFilter>,
    /// Sessions whose most serious finding was stopped (`true`) or only
    /// recorded (`false`).
    pub blocked: Option<bool>,
    /// Finished sessions an expert that asks a question read: with
    /// `expert_result`, those it said this of.
    pub expert_id: Option<Uuid>,
    /// Sessions such an expert (`expert_id`, else any) said this of. One that
    /// waits for its first answer is `not_checked`; one read only in part and not
    /// flagged is `clean`.
    pub expert_result: Option<ExpertResultIs>,
    /// Sessions in which experts found something of this level at the most, once
    /// they were finished: whatever else was found in them does not count.
    pub expert_found: Option<LevelFilter>,
    /// Filter sessions updated after this timestamp (RFC3339).
    pub updated_since: Option<chrono::DateTime<chrono::Utc>>,
    /// Filter sessions updated before this timestamp (RFC3339).
    pub updated_before: Option<chrono::DateTime<chrono::Utc>>,
    /// A piece of the session's app id or of its name in the app registry,
    /// case ignored ("code rev" finds `open-code-review`).
    pub app_id: Option<String>,
    /// Exclude sessions from this user email (exact match). Caller-supplied;
    /// no default exclusion is applied server-side.
    pub exclude_user: Option<String>,
    /// Filter by user email (ILIKE match).
    pub user_email: Option<String>,
    /// Filter by linkage.
    pub linked: Option<SessionLinkage>,
    /// Filter by parent_session_id (show children of a specific parent).
    pub parent_session_id: Option<Uuid>,
    /// Comma-separated workspace ids to include (UUIDs) — sessions whose own
    /// `workspace_id` is one of these, the same attribution shown by the row's
    /// workspace badge. Omit for all workspaces.
    #[param(value_type = Option<String>)]
    workspace_ids: Option<WorkspaceIds>,
    /// With `workspace_ids`: also include sessions carrying no workspace
    /// attribution at all. Ignored when `workspace_ids` is omitted.
    include_keyless: Option<bool>,
    /// The `ssai run` a session's latest turn was sent from.
    pub run_id: Option<Uuid>,
    /// Whose run, with `run_id`: two people's runs can have the same id.
    pub run_user_id: Option<Uuid>,
}

impl SessionListQuery {
    /// The console's scope: the `user_id`, `workspace_ids` and
    /// `include_keyless` it was sent, over the whole tenant otherwise.
    fn console_scope(&self) -> AuditScope {
        AuditScope::tenant(self.user_id, self.workspace_ids.clone())
            .including_keyless(self.include_keyless == Some(true))
    }
}

/// What a session is to the session it is linked to.
#[derive(Serialize, Deserialize, ToSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionLinkKind {
    /// A sub-agent it spawned.
    SubAgent,
    /// The same conversation, continued after a compaction.
    Continuation,
}

/// What a session link was read from.
#[derive(Serialize, ToSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionLinkEvidence {
    /// The linked session's opening quotes the other's content: a call's
    /// argument, or an answer.
    Quote,
    /// An expert's judgement, stated with high confidence.
    AgentHigh,
    /// An expert's judgement, stated with medium confidence.
    AgentMedium,
}

/// Where in its parent's conversation a sub-agent was spawned.
#[derive(Serialize, ToSchema, Clone, Debug, PartialEq, Eq)]
pub struct SpawnAnchor {
    /// The parent's turn, as the conversation's events number it.
    pub turn_number: i32,
    /// The spawning tool call in that turn; absent when only the turn is
    /// known (an expert's estimate).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

/// The session a session is linked to, and how.
#[derive(Serialize, ToSchema, Clone, Debug, PartialEq, Eq)]
pub struct SessionLink {
    /// The session it is linked to: the parent of a sub-agent, the
    /// conversation a continuation continues.
    pub session_id: Uuid,
    pub kind: SessionLinkKind,
    pub evidence: SessionLinkEvidence,
    /// A sub-agent's spawn point in `session_id`; absent for every other kind,
    /// and when it is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spawned_at: Option<SpawnAnchor>,
}

/// The sessions linked to a session, by kind.
#[derive(Serialize, ToSchema, Clone, Debug, PartialEq, Eq)]
pub struct LinkedCounts {
    /// Sub-agents it spawned.
    pub sub_agents: i64,
    /// The session that continues it after a compaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continued_in: Option<Uuid>,
    /// The most serious finding among its sub-agents the caller may see;
    /// absent when none has one. In the portal, a sub-agent's alert counts only
    /// where the profile of that sub-agent's own workspace shows alerts.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub sub_agent_finding: Option<Found>,
}

/// The `ssai run` a session belongs to: the one its latest turn was sent from.
#[derive(Serialize, ToSchema, Clone, Debug, PartialEq, Eq)]
pub struct SessionRun {
    /// The id the developer's `ssai` gave the run: unique for one person, so a
    /// run is named by this and the session's `user_id`.
    pub run_id: Uuid,
    /// The sandbox and the system, as the developer's `ssai` stated them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<streamscope_core::auth::provenance::RecordedAttestation>,
}

/// What the sessions of one run add up to, among those the list's filters keep
/// and the caller may see. Each session counts whole, with its sub-agents.
#[derive(Serialize, ToSchema, Clone, Debug)]
pub struct RunGroup {
    /// The rows the run opens into, at least 2: its conversations, and its calls
    /// where they are a row.
    pub session_count: i64,
    /// Those that are conversations; 0 for a run that only used tools.
    pub conversation_count: i64,
    pub turn_count: i64,
    pub total_tokens: i64,
    /// `null` when its turns were booked in more than one accounting currency.
    pub spend: Option<SpendTotal>,
    pub first_timestamp: chrono::DateTime<chrono::Utc>,
    pub last_timestamp: chrono::DateTime<chrono::Utc>,
    /// The apps its sessions came from; empty when none was detected.
    pub app_ids: Vec<String>,
    pub workspace_names: Vec<String>,
    /// The distinct badge codes of its sessions.
    pub badge_codes: Vec<streamscope_core::audit::AuditBadgeCode>,
    /// The most severe alert among its sessions the caller may see.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<Found>,
}

/// A stored finding (`gateway_audit.finding`, `sessions.finding`), as its
/// [`Signal`](streamscope_core::audit::Signal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Found(pub streamscope_core::audit::Signal);

impl sqlx::Type<sqlx::Postgres> for Found {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <i16 as sqlx::Type<sqlx::Postgres>>::type_info()
    }
}

impl<'r> sqlx::Decode<'r, sqlx::Postgres> for Found {
    fn decode(value: sqlx::postgres::PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        let rank = <i16 as sqlx::Decode<sqlx::Postgres>>::decode(value)?;
        streamscope_core::audit::Signal::ranked(rank).map(Self).ok_or_else(|| format!("no finding is stored as {rank}").into())
    }
}

/// Session summary for list view.
// Decoded only inside the session store's row type, which fills `spend`.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct SessionSummary {
    pub session_id: Uuid,
    pub turn_count: i64,
    pub total_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_cache_creation_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_cache_read_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_reasoning_tokens: Option<i64>,
    /// What the session's turns cost, in the accounting currency they were
    /// booked in. `null` when no single figure can be stated: the turns span
    /// a change of the accounting currency.
    #[sqlx(skip)]
    pub spend: Option<SpendTotal>,
    pub first_timestamp: chrono::DateTime<chrono::Utc>,
    pub last_timestamp: chrono::DateTime<chrono::Utc>,
    pub last_latency_ms: Option<i64>,
    pub model_requested: Option<String>,
    pub model_used: Option<String>,
    pub user_id: Option<Uuid>,
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// The most serious thing found in it, while it happened or afterwards;
    /// absent: nothing, or not for the caller to see.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<Found>,
    /// The request that is in; absent when it is of the whole session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_request_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_user_prompt: Option<String>,
    /// The distinct badge codes the session's LLM turns carried (the alert
    /// badges excepted: what an expert found is `finding`), sorted. Empty on
    /// a session no turn has landed on since the codes were recorded.
    #[sqlx(skip)]
    pub badge_codes: Vec<streamscope_core::audit::AuditBadgeCode>,
    /// The session this one is linked to, and how; absent when it is linked to
    /// none the caller may see.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<SessionLink>,
    /// The sessions linked to this one that the caller may see; absent when
    /// there are none.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<LinkedCounts>,
    /// The run it belongs to; absent when its latest turn was sent outside one.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<SessionRun>,
    /// With `linked=by_run`, on a row that stands for several sessions of its
    /// run: what they add up to.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_group: Option<RunGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_prefix: Option<String>,
}

/// List recent sessions from the materialized `sessions` table.
#[utoipa::path(
    get,
    path = "/api/v1/admin/sessions",
    tag = "Sessions",
    params(SessionListQuery),
    responses(
        (status = 200, description = "Paginated session summaries", body = OffsetPage<SessionSummary>),
        (status = 400, description = "`start` is not before `end`, a search term under 3 characters, `sort=alerts`, a sort by figure, `linked=top_level` or `linked=by_run` with a search term, a sort by figure without a `start` within 31 days of its `end`, or an unknown or alert badge code", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_sessions(
    mut db: TenantConn,
    Query(query): Query<SessionListQuery>,
) -> Result<Json<OffsetPage<SessionSummary>>, ApiError> {
    super::check_bounds(query.start, query.end)?;
    super::check_search(query.search.as_deref())?;
    SessionSort::check_with_search(query.sort, query.search.as_deref())?;
    // Either pair of bounds is the session window (`updated_since` /
    // `updated_before` are the console's older names for it).
    SessionSort::check_window(query.sort, query.start.or(query.updated_since), query.end.or(query.updated_before))?;
    SessionLinkage::check_with_search(query.linked, query.search.as_deref())?;
    let limit = query.limit.unwrap_or(SESSIONS_DEFAULT_LIMIT).clamp(1, crate::settings::admin_settings().sessions_max_limit().max(1));
    let offset = crate::routes::resolve_offset(query.offset);
    // Overfetch limit+1 so `has_more` is cheap (no COUNT on partitioned tables).
    // Pass the already-resolved limit+1 through — impl trusts the caller's limit
    // verbatim rather than re-clamping, which would strip the +1 at the
    // max_limit boundary and hide `has_more` for the last page.
    let mut overfetched = query;
    overfetched.limit = Some(limit + 1);
    overfetched.offset = Some(offset);
    let scope = overfetched.console_scope();

    let found = list_sessions_impl(db.conn(), overfetched, &scope).await
        .map_err(|e| {
            tracing::error!("list_sessions: {e}");
            ApiError::internal("Failed to list sessions")
        })?;

    Ok(Json(OffsetPage::from_overfetched(found.rows, limit, offset).with_scan_cut(found.scan_cut)))
}


// ---------------------------------------------------------------------------
// Normalized Conversation Endpoint
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default, Clone, Copy, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResponseFormat {
    #[default]
    Parsed,
    Raw,
    ParsedRaw,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ConversationQuery {
    pub format: Option<ResponseFormat>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TraceQuery {
    pub format: Option<ResponseFormat>,
}

#[derive(Serialize, ToSchema)]
pub struct ConversationSummary {
    pub total_turns: usize,
    pub total_tokens: i64,
    pub total_input_tokens: i64,
    pub total_output_tokens: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_cache_creation_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_cache_read_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_reasoning_tokens: Option<i64>,
    /// What the conversation cost, and in which currency. `null` when its
    /// turns straddle a change of the tenant's accounting currency — they are
    /// then stated in different denominations and no single figure states them.
    pub spend: Option<SpendTotal>,
    pub duration_ms: i64,
    /// When the first LLM turn was sent; `null` for a session with no LLM
    /// turn (MCP-only, A2A-only), like every other figure here.
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    /// When the last LLM turn's answer ended: `started_at` plus `duration_ms`.
    pub ended_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Serialize, ToSchema)]
pub struct RawTurn {
    /// The turn's request — what a later turn's `parent_request_id` names.
    pub request_id: Uuid,
    pub turn: i32,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// The messages this turn added, each in the client protocol's wire shape —
    /// its whole history when `whole_history`.
    #[schema(value_type = Vec<Object>)]
    pub messages: Vec<serde_json::Value>,
    /// `messages` is the turn's whole history: the session's first turn, a
    /// turn that starts a new baseline, or one whose parent is not a turn
    /// listed before it (unknown, not recorded, or expired).
    pub whole_history: bool,
    /// The turn this one continues — its parent, which need not be the turn
    /// just before it in the list. When `whole_history` is false, the turn's whole
    /// history is the parent's first `added_from` messages followed by
    /// `messages`, up to what the client injects and withdraws between turns: a
    /// repeated message may differ from the parent's copy in a
    /// `<system-reminder>` or a cache breakpoint. The turn's trace holds its
    /// history exactly as sent.
    pub parent_request_id: Option<Uuid>,
    /// How many leading messages of this turn's history its parent carried.
    pub added_from: i32,
    pub response_content: Option<String>,
    /// The tool calls the answer carried, in the client protocol's shape; `null` when none.
    #[schema(value_type = Option<Object>)]
    pub response_tool_calls: Option<serde_json::Value>,
    pub system_prompt: Option<String>,
    #[schema(value_type = Option<streamscope_core::proxy::content::TransformDiff>)]
    pub transform_diff: Option<sqlx::types::Json<streamscope_core::proxy::content::TransformDiff>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<TurnMetadata>,
}

#[derive(Serialize, ToSchema)]
pub struct ConversationResponse {
    /// What `events` lacks: the turns that did not build, which a marker stands
    /// for, and the messages whose body is not stored. For a reader in this
    /// process.
    #[serde(skip)]
    pub gaps: usize,
    pub session_id: Uuid,
    pub model: String,
    /// Whose session it is.
    pub user_id: Option<Uuid>,
    pub user_email: Option<String>,
    pub summary: ConversationSummary,
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<ConversationEvent>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_turns: Option<Vec<RawTurn>>,
    /// The most serious thing found in it, while it happened or afterwards;
    /// absent: nothing, or not for the caller to see.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<Found>,
    /// The request that is in; absent when it is of the whole session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_request_id: Option<Uuid>,
    /// What an administrator flagged it as.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flag: Option<super::session_flag::SessionFlag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_expert_axis: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_note: Option<String>,
    /// The session this one is linked to, and how; absent when it is linked to
    /// none the caller may see.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<SessionLink>,
    /// The sessions linked to this one that the caller may see; absent when
    /// there are none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<LinkedCounts>,
    /// The session of the client session id this conversation's turns came
    /// under — the MCP and A2A calls the client made under it, which the
    /// Sessions list shows under this conversation; absent when there is none
    /// the caller may see.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_session_id: Option<Uuid>,
    /// The run it belongs to; absent when its latest turn was sent outside one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<SessionRun>,
    /// The distinct badge codes its LLM turns carried, as in the Sessions list.
    pub badge_codes: Vec<streamscope_core::audit::AuditBadgeCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_name: Option<String>,
    /// Forwarded end-client identity for the whole session, present only for Inline AI
    /// traffic where a trusted inline key relayed it (`X-Client-IP` /
    /// `X-Authenticated-User` / `X-Authenticated-Groups`) — gateway-asserted, NOT
    /// authenticated here (distinct from `user_email`, the internal account).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub end_user_groups: Vec<String>,
    /// Canonical request-level parameters per turn. Keyed by turn number.
    pub turn_params: Vec<TurnParams>,
}

/// `DomainRequestMeta` tagged with its turn number so the UI can attach the
/// "Request parameters" / "Tools available" side panel to the matching turn.
///
/// The session view leaves the tool catalog out of `params`: it names it by
/// `tools_hash`, and the panel reads it on demand from
/// `/audit/tool-definitions/{hash}?protocol=<protocol>`. Keep it out — a
/// session whose tool set changes on every turn would otherwise carry, and
/// build in memory at once, one whole catalog per turn.
#[derive(Serialize, ToSchema)]
pub struct TurnParams {
    pub turn: i32,
    pub params: streamscope_core::api::domain_request::DomainRequestMeta,
    /// The tool catalog the client declared on this turn, by its content hash;
    /// null when it declared none.
    pub tools_hash: Option<String>,
    /// The turn's inbound protocol — the shape its tool catalog is stored in.
    pub protocol: streamscope_core::api::sse::ApiVersion,
}

/// Extract `<think>...</think>` blocks from model output.
/// Returns (thinking_content, clean_text).
pub(crate) fn extract_thinking(text: &str) -> (Option<String>, String) {
    if text.is_empty() {
        return (None, String::new());
    }

    let mut thinking: Option<String> = None;
    let mut remaining = text.to_string();

    // Try both tag variants: <thinking>...</thinking> (proxy format) and <think>...</think> (model native)
    for (open_tag, close_tag) in [("<thinking>", "</thinking>"), ("<think>", "</think>")] {
        // Case 1: <tag>content</tag>answer
        // Use rfind for the close tag to capture ALL reasoning including leaked
        // content between multiple close tags (e.g. <think>A</think>B</think>C)
        if let Some(start) = remaining.find(open_tag)
            && let Some(end) = remaining.rfind(close_tag)
        {
            let think_start = start + open_tag.len();
            if end >= think_start {
                let thought = remaining[think_start..end].trim().to_string();
                let before = remaining[..start].trim().to_string();
                let after = remaining[end + close_tag.len()..].trim().to_string();
                remaining = if before.is_empty() {
                    after
                } else {
                    format!("{before} {after}")
                };
                if !thought.is_empty() {
                    thinking = Some(thought);
                }
                break;
            }
        }

        // Case 2: </tag> without opening tag (LFM 2.5 pattern)
        if let Some(end_idx) = remaining.rfind(close_tag) {
            let thought = remaining[..end_idx].trim().to_string();
            let after = remaining[end_idx + close_tag.len()..].trim().to_string();
            if !after.is_empty() {
                if !thought.is_empty() {
                    thinking = Some(thought);
                }
                remaining = after;
                break;
            }
            // Nothing after close tag — treat the whole thing as content
            if !thought.is_empty() {
                remaining = thought;
                break;
            }
        }
    }

    // Clean any remaining stray close tags from model output in the content
    for tag in ["</thinking>", "</think>", "<thinking>", "<think>"] {
        remaining = remaining.replace(tag, "");
    }
    let remaining = remaining.trim().to_string();

    (thinking, remaining)
}

/// Extract `<summary>...</summary>` block from model output (compaction marker).
fn extract_summary(text: &str) -> Option<String> {
    let start = text.find("<summary>")?;
    let end = text.rfind("</summary>")?;
    let inner = start + "<summary>".len();
    if end > inner {
        let s = text[inner..end].trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    None
}

/// No session carries this id, on any of the three sources that can know one.
///
/// Carried through `anyhow` so every caller of
/// [`get_session_conversation_impl`] — both HTTP planes and the agent — can
/// tell a genuine miss apart from a failure and answer 404 rather than 500.
/// Downcast it; never match on the message.
#[derive(Debug)]
pub struct SessionNotFound(pub Uuid);

impl std::fmt::Display for SessionNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "session not found: {}", self.0)
    }
}

impl std::error::Error for SessionNotFound {}

impl SessionNotFound {
    /// Map a conversation-load failure onto its HTTP answer: 404 for a session
    /// that does not exist, 500 (logged) for anything that actually broke.
    pub(crate) fn into_api_error(err: anyhow::Error, context: &str) -> ApiError {
        if let Some(missing) = err.downcast_ref::<Self>() {
            return ApiError::not_found(missing.to_string(), ApiErrorCode::SessionNotFound);
        }
        tracing::error!("{context}: {err}");
        ApiError::internal("Failed to get session conversation")
    }
}

/// Get normalized conversation for a session — single endpoint, no N+1.
#[utoipa::path(
    get,
    path = "/api/v1/admin/sessions/{session_id}/conversation",
    tag = "Sessions",
    params(
        ("session_id" = Uuid, Path, description = "Session ID"),
        ConversationQuery,
    ),
    responses(
        (status = 200, description = "Parsed conversation with events, summary, and metadata", body = ConversationResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "No session carries this id", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_session_conversation(
    State(_state): State<Arc<AdminState>>,
    mut db: TenantConn,
    Path(session_id): Path<Uuid>,
    Query(query): Query<ConversationQuery>,
) -> Result<Json<ConversationResponse>, ApiError> {
    let format = query.format.unwrap_or(ResponseFormat::Parsed);
    let tenant_id = db.tenant_uuid();
    get_session_conversation_impl(db.conn(), tenant_id, session_id, format, &AuditScope::tenant(None, None)).await
        .map(Json)
        .map_err(|e| SessionNotFound::into_api_error(e, "get_session_conversation"))
}

/// The marker a chat turn renders as when its events cannot be built — its
/// stored payload or protocol did not parse (`error` says which) — in the
/// session view and the trace alike, carrying the raw history when asked for:
/// one such turn never fails either view.
fn unrendered_turn_marker(
    turn: i32,
    error: String,
    metadata: Option<TurnMetadata>,
    raw: Option<serde_json::Value>,
) -> ConversationEvent {
    tracing::warn!(turn, "turn not rendered: {error}");
    let content = format!("{}{turn}: {error}]", crate::conversation::UNRENDERED_TURN);
    ConversationEvent::Message {
        citations: Vec::new(),
        role: "assistant".to_string(),
        content,
        client_text: None,
        thinking: None,
        turn,
        is_new: true,
        is_from_history: false,
        metadata,
        raw,
        guardrails: Vec::new(),
    }
}

/// Core conversation logic — callable from both HTTP handler and agent code.
/// `scope` decides which turns and calls of the session it holds
/// ([`AuditScope::turns_view`], [`AuditScope::calls_view`]) and which linked
/// parent it may name ([`AuditScope::linked_view`]): the caller's own scope on
/// the portal, the whole tenant otherwise. Everything it states — its figures,
/// its identity, its span — is of the turns it holds. Every content read binds `tenant_id`, which must be
/// the connection's own tenant, or those reads find nothing.
pub async fn get_session_conversation_impl(
    conn: &mut Scoped,
    tenant_id: Uuid,
    session_id: Uuid,
    format: ResponseFormat,
    scope: &AuditScope,
) -> anyhow::Result<ConversationResponse> {
    let include_raw = format == ResponseFormat::ParsedRaw;

    // 1. Load all turns with audit data in a single query — each turn's
    //    history whole where it `reads_whole` (the first turn, a baseline, a
    //    turn whose parent is not a row before it), the added slice on every
    //    other.
    //    The raw format returns every turn's system prompt; the parsed ones
    //    read it only where the turn opens the view (`timeline::turns`), the
    //    only place it may render.
    let rows =
        timeline::turns(&mut *conn, session_id, format == ResponseFormat::Raw, &scope.turns_view()).await?;
    // The client session ids the session's turns came under, and its own id
    // (an MCP-only session's, or one named by its client session id): what its
    // MCP, web and A2A calls are correlated by.
    let mut correlation: Vec<Uuid> = rows.iter().filter_map(|r| r.gateway_session_id).chain([session_id]).collect();
    correlation.sort_unstable();
    correlation.dedup();
    // While the conversation was under way, give or take half an hour (MCP
    // set-up before the first prompt, a long tool call after the last answer):
    // a client session id outlives one conversation, so its calls outside that
    // span are another's. A session with no turn (MCP-only) is its calls,
    // whenever they were made. Only what the reader's view admits: one user's
    // calls under one header may go through keys of several workspaces.
    let span = {
        const MARGIN: chrono::Duration = chrono::Duration::minutes(30);
        let started = rows.iter().map(|r| asking::began(r.timestamp, r.latency_total_ms.unwrap_or(0))).min();
        let ended = rows.iter().map(|r| r.timestamp).max();
        let (since, until) = match (started, ended) {
            (Some(started), Some(ended)) => (started - MARGIN, ended + MARGIN),
            _ => (chrono::DateTime::UNIX_EPOCH, chrono::Utc::now() + chrono::Duration::days(1)),
        };
        let (user, workspaces) = scope.calls_view();
        timeline::CallScope { since, until, user, workspaces }
    };

    // Fetch session-level alert + linkage info + app_id (the latter feeds
    // post-process re-classification so rules with `app_filter` evaluate
    // identically to the proxy-time path).
    let session_row = sessions::conversation_session(&mut *conn, session_id, scope)
    // Propagated, not swallowed: absence of this row is one of the two signals
    // that decides 404 below, so a failed read must surface as the failure it is
    // rather than as a session that does not exist.
    .await?;

    // Having no LLM turn is NOT the same as not existing: an MCP-only or
    // A2A-only client that stamps a session id produces gateway audit rows and
    // no `conversation_turns` row at all. Those rows are collected further down
    // and render as a timeline of their own, so the emptiness of `rows` decides
    // nothing on its own — the materialized row does, and MCP/A2A ingest writes
    // one for exactly this case.
    //
    // Deliberately NOT a probe of `gateway_audit` by session id: that column
    // carries no index, so a miss would seq-scan every partition on an
    // attacker-supplied uuid. Nothing is lost by leaving it out — a session with
    // no materialized row appears in no listing, so it is unreachable except by
    // hand-typing its id.
    if rows.is_empty() && session_row.is_none() {
        return Err(SessionNotFound(session_id).into());
    }

    let sessions::ConversationSessionRow {
        finding,
        finding_request_id,
        flag,
        alert_level,
        alert_expert_axis,
        alert_note,
        link,
        links,
        app_id: session_app_id,
        identity: session_identity,
        client_session: client_session_id,
        run,
        badge_codes,
    } = session_row.unwrap_or_default();

    // 2. Collect all unique message hashes across all turns
    //    message_hashes is nullable (media turns have NULL). A baseline turn
    //    repeats history an earlier turn read, so the dedupe is a set.
    let mut seen: HashSet<&str> = HashSet::new();
    let turn_hashes_list: Vec<&[String]> =
        rows.iter().map(|row| row.message_hashes.as_deref().unwrap_or_default()).collect();
    let all_hashes: Vec<String> = turn_hashes_list
        .iter()
        .flat_map(|hashes| hashes.iter())
        .filter(|h| seen.insert(h.as_str()))
        .cloned()
        .collect();

    // 3. Batch-load all messages in ONE read
    let msg_map: HashMap<String, serde_json::Value> =
        crate::content_store::messages::get_many(&mut *conn, tenant_id, &all_hashes).await?;

    // No tool catalog is loaded here: a turn names its catalog by hash
    // (`TurnParams.tools_hash`, `ToolsChanged`), and the UI reads one through
    // `/audit/tool-definitions/{hash}` when it is opened. Loading them would
    // hold every distinct catalog of the session in memory at once.

    // 3c. The system prompts `turns` named — where a turn opens the view, or
    // on every turn in the raw format — in ONE read.
    let prompt_hashes: Vec<String> = rows
        .iter()
        .filter_map(|row| row.system_prompt_hash.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let prompt_map: HashMap<String, String> =
        crate::content_store::system_prompts::get_many(&mut *conn, tenant_id, &prompt_hashes).await?;
    let system_prompt_of =
        |row: &timeline::TimelineTurn| row.system_prompt_hash.as_ref().and_then(|h| prompt_map.get(h));

    // Media blobs are always served via the blob endpoint URL — no inline loading needed.

    // Compute summary data for all format modes
    let mut total_tokens: i64 = 0;
    let mut total_input_tokens: i64 = 0;
    let mut total_output_tokens: i64 = 0;
    let mut total_cache_creation_tokens: i64 = 0;
    let mut total_cache_read_tokens: i64 = 0;
    let mut total_reasoning_tokens: i64 = 0;
    let mut total_cost: f64 = 0.0;
    // Every distinct currency the turns were written in. More than one means
    // the conversation outlived a change of the tenant's accounting currency,
    // and its total states nothing.
    let mut cost_currencies: std::collections::BTreeSet<streamscope_core::pricing::Currency> =
        Default::default();
    // A turn that charged something under a currency this build cannot name is
    // the same case as two currencies: the total covers money it cannot label.
    // Tracked separately because such a turn adds to `total_cost` while adding
    // nothing to the set above, and the two must not be able to disagree.
    let mut cost_unstatable = false;
    let mut model = String::new();
    let mut user_email: Option<String> = None;
    let mut key_name: Option<String> = None;
    let mut key_prefix: Option<String> = None;
    let mut workspace_name: Option<String> = None;
    // Forwarded end-client identity — session-level (every turn on one inline key
    // shares it); take the first non-empty across turns.
    let mut client_ip: Option<String> = None;
    let mut end_user: Option<String> = None;
    let mut end_user_groups: Vec<String> = Vec::new();

    for row in &rows {
        let pt = row.prompt_tokens.unwrap_or(0) as i64;
        let ct = row.completion_tokens.unwrap_or(0) as i64;
        total_tokens += pt + ct;
        total_input_tokens += pt;
        total_output_tokens += ct;
        total_cache_creation_tokens += row.cache_creation_tokens.unwrap_or(0) as i64;
        total_cache_read_tokens += row.cache_read_tokens.unwrap_or(0) as i64;
        total_reasoning_tokens += row.reasoning_tokens.unwrap_or(0) as i64;
        let charge = row.cost.unwrap_or(0.0);
        total_cost += charge;
        match row
            .cost_currency
            .as_deref()
            .and_then(streamscope_core::pricing::Currency::parse)
        {
            Some(c) => {
                cost_currencies.insert(c);
            }
            // A turn with no audit row at all charged nothing and is simply
            // absent from the total; one that charged and cannot be labelled
            // is what makes the total unstatable.
            None if charge != 0.0 => cost_unstatable = true,
            None => {}
        }
        if model.is_empty()
            && let Some(m) = &row.model_used {
                model.clone_from(m);
            }
        if user_email.is_none() {
            user_email.clone_from(&row.user_email);
        }
        if key_name.is_none() {
            key_name.clone_from(&row.key_name);
            key_prefix.clone_from(&row.key_prefix);
        }
        if workspace_name.is_none() {
            workspace_name.clone_from(&row.workspace_name);
        }
        if client_ip.is_none() {
            client_ip.clone_from(&row.client_ip);
        }
        if end_user.is_none() {
            end_user.clone_from(&row.end_user);
        }
        if end_user_groups.is_empty() {
            end_user_groups = row.end_user_groups.clone().unwrap_or_default();
        }
    }
    // A session with no turn (MCP-only, A2A-only) is named by its own row.
    let user_email = user_email.or(session_identity.user_email);
    let key_name = key_name.or(session_identity.key_name);
    let key_prefix = key_prefix.or(session_identity.key_prefix);
    let workspace_name = workspace_name.or(session_identity.workspace_name);

    // Zero (and no start or end) for a session with no LLM turns — every field
    // of the summary is LLM-denominated, so an MCP/A2A-only timeline reports
    // zeros throughout rather than borrowing figures from a different
    // measurement.
    let started_at = rows.first().map(|r| asking::began(r.timestamp, r.latency_total_ms.unwrap_or(0)));
    let ended_at = rows.last().map(|r| r.timestamp);
    let duration_ms = started_at
        .zip(ended_at)
        .map(|(start, end)| (end - start).num_milliseconds())
        .unwrap_or(0);

    // Only needed to denominate a zero — a conversation whose turns carry no
    // audit row to take a currency from.
    let accounting_currency = if cost_currencies.is_empty() {
        super::pricing::accounting_currency(&mut *conn).await
    } else {
        streamscope_core::pricing::Currency::USD
    };

    let summary = ConversationSummary {
        total_turns: rows.len(),
        total_tokens,
        total_input_tokens,
        total_output_tokens,
        total_cache_creation_tokens: if total_cache_creation_tokens > 0 { Some(total_cache_creation_tokens) } else { None },
        total_cache_read_tokens: if total_cache_read_tokens > 0 { Some(total_cache_read_tokens) } else { None },
        total_reasoning_tokens: if total_reasoning_tokens > 0 { Some(total_reasoning_tokens) } else { None },
        spend: if cost_unstatable {
            None
        } else {
            spend_total(
                cost_currencies.len() as i64,
                cost_currencies.iter().next().map(|c| c.to_string()),
                total_cost,
                accounting_currency,
            )
        },
        duration_ms,
        started_at,
        ended_at,
    };

    let format_str = match format {
        ResponseFormat::Parsed => "parsed",
        ResponseFormat::Raw => "raw",
        ResponseFormat::ParsedRaw => "parsed_raw",
    };

    // Raw format: return raw turns, no event parsing. Each turn carries the
    // messages it read — its whole history where `reads_whole`, the slice it
    // added on every other — and says which.
    if format == ResponseFormat::Raw {
        let mut raw_turns = Vec::new();
        for (turn_idx, row) in rows.iter().enumerate() {
            let hashes = turn_hashes_list[turn_idx];
            let transform_diff = row.transform_diff.transform_diff(row.request_id);

            let messages: Vec<serde_json::Value> = hashes
                .iter()
                .filter_map(|h| msg_map.get(h).cloned())
                .collect();

            let meta = if row.prompt_tokens.is_some() || row.completion_tokens.is_some() {
                Some(turn_metadata(row, transform_diff.clone()))
            } else {
                None
            };

            raw_turns.push(RawTurn {
                request_id: row.request_id,
                turn: row.turn_number,
                timestamp: row.timestamp,
                messages,
                whole_history: row.reads_whole,
                parent_request_id: row.parent_request_id,
                added_from: row.added_from,
                response_content: row.response_content.clone(),
                response_tool_calls: row.response_tool_calls.clone(),
                system_prompt: system_prompt_of(row).cloned(),
                transform_diff,
                metadata: meta,
            });
        }

        return Ok(ConversationResponse {
            gaps: 0,
            session_id,
            model,
            user_id: session_identity.user_id,
            user_email,
            summary,
            format: format_str.to_string(),
            events: None,
            raw_turns: Some(raw_turns),
            finding,
            finding_request_id,
            flag: flag.clone(),
            alert_level: alert_level.clone(),
            alert_expert_axis: alert_expert_axis.clone(),
            alert_note: alert_note.clone(),
            link: link.clone(),
            links: links.clone(),
            client_session_id,
            run,
            badge_codes,
            key_name: key_name.clone(),
            key_prefix: key_prefix.clone(),
            workspace_name: workspace_name.clone(),
            client_ip: client_ip.clone(),
            end_user: end_user.clone(),
            end_user_groups: end_user_groups.clone(),
            turn_params: Vec::new(),
        });
    }

    // Parsed / ParsedRaw: walk turns chronologically, emitting events
    let mut events: Vec<ConversationEvent> = Vec::new();
    let mut gaps = 0;
    let mut turn_params: Vec<TurnParams> = Vec::new();
    // Request ids of this session's LLM turns — the parent key for threading
    // substitution-loop web rows (their own `gateway_audit.session_id` isn't the
    // session's, so they join only by `parent_request_id`).
    let mut turn_request_ids: Vec<Uuid> = Vec::new();
    // tool_use_id → guardrail findings across all turns (response/web surface),
    // so a threaded substitution `web_call` can carry every shield server-side —
    // one fetch can trip several detectors, so this holds all of them, not one.
    let mut guardrail_by_tool_use: std::collections::HashMap<String, Vec<streamscope_core::proxy::content::GuardrailStepDiff>> =
        std::collections::HashMap::new();
    // Tracks the last-emitted RequestParams signature so we only push a new
    // `TurnParams` entry when the sampling params, the tool catalog's hash, its
    // protocol or the model actually change. Matches what the RequestParamsPanel
    // component renders, so `system_prompt` is excluded (the System Prompt
    // event surfaces it). Stored as a `serde_json::Value`, whose object
    // equality ignores key order.
    let mut last_params_signature: Option<serde_json::Value> = None;
    // Tracks the previous turn's `tools_available_hash` so we emit a
    // `ToolsChanged{BetweenTurns}` event when the client swaps the tool set.
    let mut last_tools_available_hash: Option<String> = None;
    // The system prompts the view has shown: a turn that opens the view shows
    // its prompt only the first time, so a session of many baselines —
    // side-by-side agents alternating their prompts included — never repeats
    // one per baseline.
    let mut shown_prompts: HashSet<String> = HashSet::new();
    let mut seen_hashes: HashSet<String> = HashSet::new();
    // The answers prior turns recorded. A history message that repeats one is
    // skipped; an assistant's that does not is the client's own making and
    // surfaces with `is_from_history`.
    let mut captured_answers = crate::conversation::echo::CapturedAnswers::default();
    let mut prev_answered: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut prev_message_count: usize = 0;

    for (turn_idx, row) in rows.iter().enumerate() {
        let turn_number = row.turn_number;
        let timestamp = row.timestamp;
        let chat_summary: Option<Vec<streamscope_core::audit::ChatMediaSummaryEntry>> =
            row.chat_media_summary.decode("chat_media_summary", row.request_id);
        // The stored blobs this turn's request carried itself.
        let carried = crate::conversation::CarriedMedia::of(chat_summary.as_deref().unwrap_or_default());
        let is_baseline = row.is_baseline;
        let hashes = turn_hashes_list[turn_idx];
        let latency_total_ms = row.latency_total_ms;
        let response_content = &row.response_content;
        let transform_diff = row.transform_diff.transform_diff(row.request_id);
        let event_type = row.event_type.as_str();

        // Time gap between turns
        if let Some(answered) = prev_answered {
            let gap_ms = (asking::began(timestamp, latency_total_ms.unwrap_or(0)) - answered).num_milliseconds();
            if gap_ms >= 1000 {
                events.push(ConversationEvent::TimeGap {
                    gap_ms,
                    before_turn: turn_number,
                });
            }
        }

        // Compaction / context-reset marker on a baseline. What the view has
        // already shown stays seen: a baseline renders only the messages the
        // session has not rendered yet, never its whole history again — a
        // session whose turns are mostly baselines would otherwise render
        // turns × history. Skip for media turns which have no message hashes.
        let mut compaction_emitted = false;
        if event_type != "media" && is_baseline && turn_idx > 0 {
            // Client-fabricated history is judged against this context's
            // captured answers only; an echo already shown is dropped by its
            // hash before it is compared.
            captured_answers.clear();
            let current_msg_count = usize::try_from(row.message_count).unwrap_or(0);

            // Try to extract summary from previous turn's response
            let prev_summary = if turn_idx > 0 {
                rows[turn_idx - 1].response_content.as_deref().and_then(extract_summary)
            } else {
                None
            };

            if prev_message_count > 0 && current_msg_count < prev_message_count {
                let (messages_before, messages_after) =
                    if let Some(diff) = &transform_diff {
                        let before = Some(diff.messages_original_count);
                        let after = Some(diff.messages_after_count);
                        if before == after {
                            (Some(prev_message_count), Some(current_msg_count))
                        } else {
                            (before, after)
                        }
                    } else {
                        (Some(prev_message_count), Some(current_msg_count))
                    };
                events.push(ConversationEvent::Compaction {
                    turn: turn_number,
                    messages_before,
                    messages_after,
                    summary: prev_summary,
                    requested: false,
                });
                compaction_emitted = true;
            } else {
                events.push(ConversationEvent::ContextReset {
                    turn: turn_number,
                    message_count: current_msg_count,
                });
            }
        }

        // Turn boundary
        let boundary_at = events.len();
        events.push(ConversationEvent::TurnBoundary {
            turn: turn_number,
            timestamp: Some(timestamp.to_rfc3339()),
            metadata: None,
        });

        let meta = turn_metadata(row, transform_diff.clone());
        let protocol = if event_type == "media" {
            None
        } else {
            crate::conversation::stored_protocol(&row.api_version, row.request_id)
        };

        if event_type == "media" {
            // Standalone media API call — emit a MediaApiCall event carrying the
            // canonical media_call payload from llm_audit (source of truth).
            let media_call: Option<streamscope_core::api::domain_request::DomainMediaCall> =
                row.media_call.decode("media_call", row.request_id);
            if let Some(call) = media_call {
                events.push(ConversationEvent::MediaApiCall {
                    media_call: Box::new(call),
                    turn: turn_number,
                    is_new: true,
                    metadata: Some(meta),
                });
            }
        } else {
            // Chat turn — emit events via canonical domain normalization.
            //
            // Dedup filter: keep a message only when its hash was first seen in
            // this turn — on every turn, a baseline's included — and it does
            // not repeat an answer the view already shows (`echo`). An
            // assistant's message that repeats none was made up by the client:
            // it stays, and `build_events` tags it `is_from_history: true` so
            // the UI can flag it.
            let unseen: Vec<&serde_json::Value> = hashes
                .iter()
                .filter(|h| !seen_hashes.contains(*h))
                .filter_map(|h| msg_map.get(h))
                .collect();
            gaps += hashes.iter().filter(|h| !seen_hashes.contains(*h) && !msg_map.contains_key(*h)).count();
            let echoes = match protocol {
                Some(p) => captured_answers.echoes(p, &unseen),
                None => vec![false; unseen.len()],
            };
            let left_out = echoes.contains(&true);
            let messages_arr = serde_json::Value::Array(
                unseen.iter().zip(echoes).filter(|(_, echo)| !echo).map(|(msg, _)| (*msg).clone()).collect(),
            );
            // The turn's findings, placed among the messages it shows.
            let placed_diff = match (protocol, &transform_diff) {
                (Some(p), Some(diff)) if left_out && diff.0.inbound_guardrail_steps.is_some() => {
                    let mut diff = diff.0.clone();
                    let sent = serde_json::Value::Array(unseen.iter().map(|msg| (*msg).clone()).collect());
                    let steps = diff.inbound_guardrail_steps.as_deref_mut().unwrap_or_default();
                    crate::conversation::echo::reanchor(p, &sent, &messages_arr, steps);
                    Some(diff)
                }
                _ => None,
            };

            let row_tools_available_hash = &row.tools_available_hash;
            let row_tools_effective_hash = &row.tools_effective_hash;
            let row_request_params = &row.request_params;

            // Emit BetweenTurns when the available tool set differs from the
            // previous turn. We compare the `Option<&str>` directly so that
            // 0-tools ↔ N-tools transitions also surface (operators want to
            // see when a tool is added or fully removed mid-session, not
            // just when the set is swapped for another non-empty set).
            // Skipped on the very first turn (no baseline yet).
            if turn_idx > 0 {
                let prev = last_tools_available_hash.as_deref();
                let curr = row_tools_available_hash.as_deref();
                if prev != curr {
                    events.push(ConversationEvent::ToolsChanged {
                        turn: turn_number,
                        kind: ToolsChangeKind::BetweenTurns,
                        previous_hash: prev.map(str::to_owned),
                        current_hash: curr.map(str::to_owned),
                    });
                }
            }
            last_tools_available_hash = row_tools_available_hash.clone();

            // A turn whose protocol this build cannot parse renders as a
            // marker below, like any turn that fails to build — one such turn
            // must not fail the whole session view.
            let protocol: Result<streamscope_core::api::sse::ApiVersion, String> =
                protocol.ok_or_else(|| format!("unsupported protocol {:?}", row.api_version));

            let model_ref: String = row
                .model_used
                .clone()
                .or_else(|| row.model_requested.clone())
                .unwrap_or_default();

            // Read only where the turn opens the view (`turns`); shown only the
            // first time the view meets it.
            let turn_prompt = system_prompt_of(row).filter(|_| {
                row.system_prompt_hash.as_ref().is_some_and(|h| !shown_prompts.contains(h))
            });
            let turn_row = |protocol| TurnRow {
                turn_number,
                protocol,
                system_prompt: turn_prompt.map(String::as_str),
                messages_json: &messages_arr,
                // Named by `TurnParams.tools_hash`, read on demand.
                request_tools: None,
                tools_available_hash: row_tools_available_hash.as_deref(),
                tools_effective_hash: row_tools_effective_hash.as_deref(),
                request_params: row_request_params.as_ref(),
                response_content: response_content.as_deref(),
                response_tool_calls: row.response_tool_calls.as_ref(),
                response_citations: row.response_citations.as_ref(),
                thinking: None,
                model: &model_ref,
                metadata: Some(meta.clone()),
                include_raw,
                // Session view pre-filters messages_json above (new_messages)
                // so every surviving history entry is genuinely first-seen in
                // this turn.
                dedup_filtered: true,
                transform_diff: placed_diff.as_ref().or(transform_diff.as_ref().map(|j| &j.0)),
            };
            // Build canonical events for this turn — one corrupt turn must not
            // blow up the whole session view. On error, emit a marker message
            // carrying the raw payload so the UI still shows something.
            match protocol.and_then(|p| {
                build_events(&turn_row(p)).map(|built| (p, built)).map_err(|e| e.to_string())
            }) {
                Ok((turn_protocol, mut built)) => {
                    // Shown only once the turn rendered: a turn that fails to
                    // build shows no prompt, so a later one still does.
                    if turn_prompt.is_some()
                        && let Some(h) = &row.system_prompt_hash
                    {
                        shown_prompts.insert(h.clone());
                    }
                    carried.stamp(&mut built.events, row.request_id);
                    events.extend(built.events);
                    // Dedupe identical per-turn request params: the client
                    // typically sends the same sampling params and tool
                    // catalog on every turn, so an entry is pushed only where
                    // they change. The catalog is compared by its hash and the
                    // protocol it is read in; the params on everything *except*
                    // `system_prompt` (the panel doesn't render it; the System
                    // Prompt event does), as a `serde_json::Value`, whose object
                    // equality ignores key order.
                    let signature = {
                        let mut sig = built.params.clone();
                        sig.system_prompt = None;
                        serde_json::to_value(&sig)
                            .ok()
                            .map(|params| serde_json::json!([params, row_tools_available_hash, turn_protocol]))
                    };
                    let changed = match (&last_params_signature, &signature) {
                        (Some(a), Some(b)) => a != b,
                        _ => true,
                    };
                    if changed {
                        turn_params.push(TurnParams {
                            turn: turn_number,
                            params: built.params,
                            tools_hash: row_tools_available_hash.clone(),
                            protocol: turn_protocol,
                        });
                        last_params_signature = signature;
                    }
                }
                Err(why) => {
                    gaps += 1;
                    events.push(unrendered_turn_marker(
                        turn_number,
                        why,
                        Some(meta),
                        include_raw.then(|| messages_arr.clone()),
                    ));
                }
            }

            // Track this turn's request id + its web-surface guardrail findings
            // so substitution `web_call` rows (threaded below by
            // `parent_request_id`) can be placed after their intercepted
            // `ToolCall` and carry the guardrail shield, both keyed on
            // `tool_use_id`.
            turn_request_ids.push(row.request_id);
            if let Some(j) = &transform_diff
                && let Some(steps) = &j.0.guardrail_steps
            {
                for s in steps {
                    guardrail_by_tool_use
                        .entry(s.tool_use_id.clone())
                        .or_default()
                        .push(s.clone());
                }
            }

            // image_generation tool outputs — Responses API built-in tool that
            // produces images on a chat turn. These ride on
            // `chat_media_summary` with blob_type = "image_generation_output".
            if let Some(entries) = &chat_summary {
                for entry in entries
                    .iter()
                    .filter(|e| e.blob_type == BlobType::ImageGenerationOutput)
                {
                    events.push(ConversationEvent::Media {
                        role: "assistant".to_string(),
                        media_type: entry.media_type.clone(),
                        content_type: "image".to_string(),
                        data: None,
                        url: None,
                        title: Some("Generated Image".to_string()),
                        context: None,
                        detail: None,
                        size_bytes: Some(entry.size_bytes),
                        turn: turn_number,
                        is_new: true,
                        content_hash: Some(entry.content_hash.clone()),
                        blob_type: Some(entry.blob_type),
                        request_id: Some(row.request_id),
                    });
                }
            }

            // Content-based compaction detection: response contains <summary> block
            if !compaction_emitted
                && let Some(resp) = &response_content
                    && let Some(summary) = extract_summary(resp) {
                        events.push(ConversationEvent::Compaction {
                            turn: turn_number,
                            messages_before: None,
                            messages_after: None,
                            summary: Some(summary),
                            requested: false,
                        });
                    }
        }

        // No answer, so no event holds the turn's metadata: the boundary does.
        let stated = events[boundary_at + 1..].iter().any(|e| {
            matches!(
                e,
                ConversationEvent::Message { metadata: Some(_), .. }
                    | ConversationEvent::ToolCall { metadata: Some(_), .. }
                    | ConversationEvent::MediaApiCall { metadata: Some(_), .. }
            )
        });
        if !stated && let Some(ConversationEvent::TurnBoundary { metadata, .. }) = events.get_mut(boundary_at) {
            *metadata = Some(Box::new(turn_metadata(row, transform_diff.clone())));
        }

        // Update state for next iteration — cumulative seen hashes plus the
        // recorded answer so subsequent turns can recognise their own history
        // echoes. A turn that read only its added slice has its
        // prefix from its parent, inserted when the parent was walked; every
        // turn that read its whole history — a baseline included — went
        // through the `seen_hashes` filter above, so only what it really
        // added was rendered.
        for h in hashes {
            seen_hashes.insert(h.clone());
        }
        if let Some(protocol) = protocol {
            captured_answers.record(protocol, response_content.as_deref(), row.response_tool_calls.as_ref());
        }
        prev_message_count = usize::try_from(row.message_count).unwrap_or(0);
        prev_answered = Some(timestamp);
    }

    // Post-process: classify tool calls against risk rules.
    let risk_rules = crate::routes::analytics::load_risk_rules(&mut *conn).await;
    let field_profiles = crate::routes::analytics::load_field_profiles(&mut *conn).await;
    let mcp_names = crate::routes::analytics::load_mcp_tool_names(&mut *conn).await;
    if !risk_rules.is_empty() {
        for event in &mut events {
            if let ConversationEvent::ToolCall {
                name,
                arguments,
                risk_level,
                risk_description,
                ..
            } = event
            {
                let result = streamscope_core::config::tool_rules::classify_tool_call(
                    &risk_rules,
                    None,
                    // Pass the session's app_id so rules with `app_filter`
                    // evaluate identically to the proxy-time path.
                    session_app_id.as_deref(),
                    Some(&field_profiles), Some(&mcp_names),
                    name,
                    Some(arguments),
                );
                *risk_level = Some(result.risk);
                *risk_description = result.description;
            }
        }
    }

    // ---- Phase 3b: interleave MCP gateway calls into the timeline. ----
    //
    // Correlation: `gateway_audit.session_id` is hashed by
    // `session_id_from_client(raw_header, tenant_id, user_id)` on both
    // the LLM and MCP paths — keyed on `user_id`, NOT `key_id`. So when
    // the agent stamps the same logical session id on `X-Session-Id`
    // (LLM) and `Mcp-Session-Id` (MCP), the two streams hash to the
    // same UUID, and the MCP calls join on the `g.session_id` of the
    // session's turns (`correlation`) — never on `m.mcp_session_id`,
    // which is the MCP transport's own session, not the client's. A
    // conversation's own id is its thread's, apart from that header.
    //
    // We collect MCP calls ordered by timestamp ASC, then merge them
    // into the LLM event stream by walking the existing `TurnBoundary`
    // markers — each MCP call lands just before the first turn
    // boundary whose timestamp exceeds the call's, matching the
    // agentic workflow (LLM proposes a tool → MCP dispatch happens
    // between turns → result → next turn picks up).
    let mcp_rows = timeline::mcp_calls(&mut *conn, &correlation, &span)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!("session conversation mcp fetch: {e}");
        Vec::new()
    });

    // A client session id can hold several conversations (a sub-agent's under
    // its parent's), and a client may name none at all. So a call goes by the
    // answer that asked for it (`asking::answers_of`): with this conversation's,
    // whatever client session it came under, and never with another's. A session
    // with no turn is every call under its id, whoever asked for them.
    let turn_of: std::collections::HashMap<Uuid, chrono::DateTime<chrono::Utc>> =
        rows.iter().map(|r| (r.request_id, r.timestamp)).collect();
    let mut mcp_rows: Vec<(Place, McpCallRowForSession)> = match session_identity.user_id.filter(|_| !rows.is_empty()) {
        None => mcp_rows.into_iter().map(|m| (Place::default(), m)).collect(),
        Some(user) => {
            let correlated: HashSet<Uuid> = mcp_rows.iter().map(|m| m.request_id).collect();
            let ids: Vec<String> = rows.iter().flat_map(|r| given_ids(r.response_tool_calls.as_ref())).collect();
            let answering: Vec<_> = rows.iter().filter(|r| r.response_tool_calls.is_some()).map(|r| (r.request_id, r.timestamp)).collect();
            let arguments = asking::asked_calls(&mut *conn, &answering).await.map(argument_hashes).unwrap_or_else(|e| {
                tracing::warn!("session conversation arguments asked for: {e}");
                Vec::new()
            });
            let mut calls = mcp_rows;
            let asked = asking::calls_asked(&mut *conn, user, &ids, &arguments, &span).await.unwrap_or_else(|e| {
                tracing::warn!("session conversation calls asked for: {e}");
                Vec::new()
            });
            calls.extend(asked.into_iter().filter(|m| !correlated.contains(&m.request_id)));
            let answers = asking::answers_of(&mut *conn, user, &calls, rows.iter().flat_map(asking::answers_in).collect()).await.unwrap_or_else(|e| {
                tracing::warn!("session conversation answers of calls: {e}");
                Default::default()
            });
            let mut calls: Vec<(Place, McpCallRowForSession)> = calls
                .into_iter()
                .filter_map(|m| match answers.get(&m.request_id) {
                    Some(answer) => {
                        let turn = turn_of.get(&answer.request_id)?;
                        Some((Place { id: Some(answer.id.clone()).filter(|id| !id.is_empty()), turn: Some(*turn) }, m))
                    }
                    None => correlated.contains(&m.request_id).then(|| (Place::default(), m)),
                })
                .collect();
            // `place_program_calls` puts them inside their program.
            let made = asking::calls_of_programs(&mut *conn, user, calls.iter().map(|(_, m)| m), &span).await.unwrap_or_else(|e| {
                tracing::warn!("session conversation calls of programs: {e}");
                Vec::new()
            });
            calls.extend(made.into_iter().filter(|m| !correlated.contains(&m.request_id)).map(|m| (Place::default(), m)));
            calls
        }
    };
    mcp_rows.sort_by_key(|(_, m)| (m.timestamp, m.request_id));

    // Web (search + fetch) calls. A substitution row names the turn whose answer
    // the loop ran (`w.parent_request_id`; its own gateway row carries no
    // session), and `w.tool_use_id` joins it to the intercepted `ToolCall` and its
    // `guardrail_steps`. A call to the built-in web server is its MCP row, which
    // holds the result and what the guardrail found: its web record is not read.
    let web_rows = timeline::web_calls(&mut *conn, &correlation, &turn_request_ids, &span)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!("session conversation web fetch: {e}");
        Vec::new()
    });

    // A2A gateway calls — the third protocol in the timeline. Correlated the
    // same way: `gateway_audit.session_id` is hashed from the client's
    // `X-Session-Id` on every path, so an agent's LLM turns, its MCP tool calls,
    // and the agent-to-agent exchanges they triggered all join on one id.
    let a2a_rows = timeline::a2a_calls(&mut *conn, &correlation, &span)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!("session conversation a2a fetch: {e}");
        Vec::new()
    });

    // Media calls made under the same client session ids: a media call is a
    // turn of the session its client session id names, so the conversations
    // under that id show it where it was made, as they show its MCP calls.
    let media_rows = timeline::correlated_media(&mut *conn, session_id, &correlation, &span)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!("session conversation media fetch: {e}");
        Vec::new()
    });
    let events = interleave_media_calls(events, media_rows);

    if !mcp_rows.is_empty() || !web_rows.is_empty() || !a2a_rows.is_empty() {
        // A row whose tool call is known goes under it: a substitution web row
        // under its intercepted one, an MCP row under the one that asked for it.
        // The others interleave by timestamp.
        let (sub_web, direct_web): (Vec<_>, Vec<_>) = web_rows
            .into_iter()
            .partition(|w| w.surface == "substitution");
        let (events, mcp_rows) = place_by_tool_call(events, mcp_rows, mcp_call_event);
        let mut merged = interleave_mcp_calls(events, mcp_rows);
        merged = place_substitution_web_calls(merged, sub_web, &guardrail_by_tool_use);
        if !direct_web.is_empty() {
            merged = interleave_web_calls(merged, direct_web);
        }
        if !a2a_rows.is_empty() {
            merged = interleave_a2a_calls(merged, a2a_rows);
        }
        let merged = place_program_calls(merged);
        return Ok(ConversationResponse {
            gaps,
            session_id,
            model,
            user_id: session_identity.user_id,
            user_email,
            summary,
            format: format_str.to_string(),
            events: Some(merged),
            raw_turns: None,
            finding,
            finding_request_id,
            flag,
            alert_level,
            alert_expert_axis,
            alert_note,
            link,
            links,
            client_session_id,
            run,
            badge_codes,
            key_name,
            key_prefix,
            workspace_name,
            client_ip,
            end_user,
            end_user_groups,
            turn_params,
        });
    }

    Ok(ConversationResponse {
        gaps,
        session_id,
        model,
        user_id: session_identity.user_id,
        user_email,
        summary,
        format: format_str.to_string(),
        events: Some(events),
        raw_turns: None,
        finding,
        finding_request_id,
        flag,
        alert_level,
        alert_expert_axis,
        alert_note,
        link,
        links,
        client_session_id,
        run,
        badge_codes,
        key_name,
        key_prefix,
        workspace_name,
        client_ip,
        end_user,
        end_user_groups,
        turn_params,
    })
}


/// Walk through the existing event list and splice in MCP calls in
/// chronological order. The LLM event list already carries
/// `TurnBoundary { timestamp }` markers; for each MCP row we find the
/// first boundary whose timestamp is strictly greater and insert
/// immediately before it. MCP rows that arrive after the final turn are
/// appended at the end. The `turn` field on the `McpCall` is the
/// preceding turn (`0` when the call lands before any boundary).
fn interleave_mcp_calls(
    events: Vec<ConversationEvent>,
    mcp_rows: Vec<McpCallRowForSession>,
) -> Vec<ConversationEvent> {
    // Build the list of (turn, timestamp_ms) for each TurnBoundary in
    // event order — used to assign `turn` to each MCP call.
    let boundaries: Vec<(usize, i32, i64)> = events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| {
            if let ConversationEvent::TurnBoundary { turn, timestamp: Some(ts), .. } = ev {
                let ms = chrono::DateTime::parse_from_rfc3339(ts)
                    .ok()?
                    .timestamp_millis();
                Some((idx, *turn, ms))
            } else {
                None
            }
        })
        .collect();

    // Walk events in original order; for each TurnBoundary, drain any
    // MCP rows whose timestamp falls before that boundary.
    let mut merged: Vec<ConversationEvent> = Vec::with_capacity(events.len() + mcp_rows.len());
    let mut mcp_iter = mcp_rows.into_iter().peekable();
    let mut current_turn: i32 = 0;
    let mut boundary_iter = boundaries.into_iter().peekable();

    for (idx, ev) in events.into_iter().enumerate() {
        if let Some((bidx, _, ms)) = boundary_iter.peek().copied()
            && bidx == idx
        {
            // Drain MCP rows that fired before this turn boundary.
            while let Some(row) = mcp_iter.peek() {
                if row.timestamp.timestamp_millis() <= ms {
                    let row = mcp_iter.next().unwrap();
                    merged.push(mcp_call_event(row, current_turn));
                } else {
                    break;
                }
            }
            // Advance the running turn pointer at every boundary.
            if let ConversationEvent::TurnBoundary { turn, .. } = &ev {
                current_turn = *turn;
            }
            boundary_iter.next();
        }
        merged.push(ev);
    }

    // Any remaining MCP rows fired after the last LLM turn — append them
    // tagged with the last seen turn number.
    for row in mcp_iter {
        merged.push(mcp_call_event(row, current_turn));
    }

    merged
}


/// Splice the media calls made under the conversation's client session ids
/// (`rows`, oldest first) into its events, each as a `MediaApiCall` just
/// before the first turn boundary later than it — after the last one when
/// none is — numbered as the turn before it (`0` before any).
fn interleave_media_calls(events: Vec<ConversationEvent>, rows: Vec<timeline::TimelineTurn>) -> Vec<ConversationEvent> {
    if rows.is_empty() {
        return events;
    }
    let event_of = |row: &timeline::TimelineTurn, turn: i32| -> Option<ConversationEvent> {
        let call: streamscope_core::api::domain_request::DomainMediaCall = row.media_call.decode("media_call", row.request_id)?;
        let transform_diff = row.transform_diff.transform_diff(row.request_id);
        Some(ConversationEvent::MediaApiCall {
            media_call: Box::new(call),
            turn,
            is_new: true,
            metadata: Some(turn_metadata(row, transform_diff)),
        })
    };
    let mut merged: Vec<ConversationEvent> = Vec::with_capacity(events.len() + rows.len());
    let mut rows = rows.into_iter().peekable();
    let mut current_turn: i32 = 0;
    for ev in events {
        if let ConversationEvent::TurnBoundary { turn, timestamp: Some(ts), .. } = &ev
            && let Ok(at) = chrono::DateTime::parse_from_rfc3339(ts)
        {
            while let Some(row) = rows.next_if(|r| r.timestamp <= at) {
                merged.extend(event_of(&row, current_turn));
            }
            current_turn = *turn;
        }
        merged.push(ev);
    }
    for row in rows {
        merged.extend(event_of(&row, current_turn));
    }
    merged
}

/// Sibling of `interleave_mcp_calls` — splices web rows into an already-merged
/// (LLM + MCP) event stream by timestamp. Web rows that fire after the final
/// turn are appended at the end. Two-pass approach (rather than generalising
/// `interleave_mcp_calls` into a polymorphic merge) keeps the canonical
/// turn-boundary logic in one place — both passes walk the same
/// `TurnBoundary` markers.
fn interleave_web_calls(
    events: Vec<ConversationEvent>,
    web_rows: Vec<WebCallRowForSession>,
) -> Vec<ConversationEvent> {
    // Mirror `interleave_mcp_calls`: build the boundary index, then walk
    // events and drain web rows that landed before each boundary.
    let boundaries: Vec<(usize, i32, i64)> = events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| {
            if let ConversationEvent::TurnBoundary { turn, timestamp: Some(ts), .. } = ev {
                let ms = chrono::DateTime::parse_from_rfc3339(ts)
                    .ok()?
                    .timestamp_millis();
                Some((idx, *turn, ms))
            } else {
                None
            }
        })
        .collect();

    let mut merged: Vec<ConversationEvent> = Vec::with_capacity(events.len() + web_rows.len());
    let mut web_iter = web_rows.into_iter().peekable();
    let mut current_turn: i32 = 0;
    let mut boundary_iter = boundaries.into_iter().peekable();

    for (idx, ev) in events.into_iter().enumerate() {
        if let Some((bidx, _, ms)) = boundary_iter.peek().copied()
            && bidx == idx
        {
            while let Some(row) = web_iter.peek() {
                if row.timestamp.timestamp_millis() <= ms {
                    let row = web_iter.next().unwrap();
                    merged.push(direct_web_event(row, current_turn));
                } else {
                    break;
                }
            }
            if let ConversationEvent::TurnBoundary { turn, .. } = &ev {
                current_turn = *turn;
            }
            boundary_iter.next();
        }
        merged.push(ev);
    }

    for row in web_iter {
        merged.push(direct_web_event(row, current_turn));
    }

    merged
}

fn web_event(
    row: WebCallRowForSession,
    turn: i32,
    guardrails: Vec<streamscope_core::proxy::content::GuardrailStepDiff>,
) -> ConversationEvent {
    ConversationEvent::Web {
        request_id: row.request_id,
        timestamp: row.timestamp.to_rfc3339(),
        operation: row.operation,
        surface: row.surface,
        backend: row.backend,
        query: row.query,
        result_count: row.result_count,
        status_code: row.status_code,
        error_category: row.error_category,
        error_detail: row.error_detail,
        latency_ms: row.latency_total_ms,
        parent_request_id: row.parent_request_id,
        guardrails,
        badges: row.badges.0,
        turn,
    }
}

/// The name of a personal-information step.
const PII_STEP: &str = "guardrail:pii";

/// Normalize an MCP, web or agent call's guardrail badges into `GuardrailStepDiff`s
/// so its card renders the same shields as a model request's finding. A row can
/// carry more than one guardrail badge (e.g. a detection plus a detector error),
/// so every match is returned; empty when the row carries none.
fn badge_guardrail(
    badges: &[streamscope_core::audit::AuditBadge],
    query: &Option<String>,
) -> Vec<streamscope_core::proxy::content::GuardrailStepDiff> {
    use streamscope_core::audit::badge::{AuditBadge, GuardrailAction};
    use streamscope_core::guardrail::GuardrailCategory::Pii;
    use streamscope_core::proxy::content::{GuardrailStepDiff, GuardrailStepOutcome};
    let name = |pii: bool| if pii { PII_STEP } else { "guardrail:classifier" }.to_string();
    badges.iter().filter_map(|b| match b {
        AuditBadge::Guardrail { categories, max_confidence, action, level } => Some(GuardrailStepDiff {
            level: *level,
            call_id: None,
            detector: None,
            expert: None,
            tool_use_id: String::new(),
            name: name(matches!(&categories[..], [Pii])),
            phase: streamscope_core::audit::Phase::Response,
            target: query.clone().unwrap_or_default(),
            category: Some(categories.first().copied().unwrap_or(
                streamscope_core::guardrail::GuardrailCategory::PromptInjection,
            )),
            confidence: Some(*max_confidence),
            outcome: match action {
                GuardrailAction::Block => GuardrailStepOutcome::Blocked,
                GuardrailAction::Flag => GuardrailStepOutcome::Flagged,
            },
            error: None,
            repeat: false,
            found_at: None,
            entities: None,
        }),
        AuditBadge::GuardrailError { reason, withheld } => Some(GuardrailStepDiff {
            level: None,
            call_id: None,
            detector: None,
            expert: None,
            tool_use_id: String::new(),
            name: name(reason.starts_with("pii_")),
            phase: streamscope_core::audit::Phase::Response,
            target: query.clone().unwrap_or_default(),
            // No verdict on a detector-error step — category/confidence are None.
            category: None,
            confidence: None,
            outcome: if *withheld { GuardrailStepOutcome::Blocked } else { GuardrailStepOutcome::Error },
            error: Some(reason.clone()),
            repeat: false,
            found_at: None,
            entities: None,
        }),
        _ => None,
    }).collect()
}

/// The ids of the tool calls an answer gave.
fn given_ids(calls: Option<&serde_json::Value>) -> Vec<String> {
    let calls = calls.and_then(|calls| calls.as_array()).into_iter().flatten();
    calls.filter_map(|call| call.get("id")?.as_str()).filter(|id| !id.is_empty()).map(str::to_string).collect()
}

/// The hashes of the arguments of every call in `asked`.
fn argument_hashes(asked: std::collections::HashMap<Uuid, Vec<asking::AskedCall>>) -> Vec<String> {
    asked.into_values().flatten().map(|call| call.arguments).collect()
}

/// The MCP calls that carried out the tool calls `answer` (its request id and
/// time) gave under `ids`, oldest first, each with the id of its own: every one
/// of an id, a retry included.
async fn calls_of_answer(
    conn: &mut Scoped,
    answer: (Uuid, chrono::DateTime<chrono::Utc>),
    ids: &[String],
    scope: &AuditScope,
) -> sqlx::Result<Vec<(String, McpCallRowForSession)>> {
    let Some((maker, latency_ms)) = asking::maker_of(&mut *conn, answer.0, answer.1).await? else {
        return Ok(Vec::new());
    };
    let (user, workspaces) = scope.calls_view();
    let since = asking::began(answer.1, latency_ms) - asking::CLOCK_MARGIN;
    let span = timeline::CallScope { since, until: answer.1 + asking::TOOL_RUNS, user, workspaces };
    let arguments = argument_hashes(asking::asked_calls(&mut *conn, &[answer]).await?);
    let calls = asking::calls_asked(&mut *conn, maker, ids, &arguments, &span).await?;
    let mut answers = asking::answers_of(&mut *conn, maker, &calls, Vec::new()).await?;
    let mut calls: Vec<(String, McpCallRowForSession)> = calls
        .into_iter()
        .filter_map(|c| {
            let asked = answers.remove(&c.request_id).filter(|a| a.request_id == answer.0)?;
            Some((asked.id, c))
        })
        .collect();
    let made = asking::calls_of_programs(&mut *conn, maker, calls.iter().map(|(_, c)| c), &span).await?;
    for c in made {
        let program = calls.iter().find(|(_, p)| Some(p.request_id) == c.program_request_id);
        let Some(id) = program.map(|(id, _)| id.clone()) else { continue };
        calls.push((id, c));
    }
    Ok(calls)
}

/// The tool call an MCP row carries out.
#[derive(Debug, Clone, Default)]
struct Place {
    /// Its id; `None` for a row no answer is known to have asked for.
    id: Option<String>,
    /// The timestamp of the turn whose answer gave the id, where the events hold
    /// several turns.
    turn: Option<chrono::DateTime<chrono::Utc>>,
}

/// Place each of `rows` directly under the tool call of `events` it carries out,
/// in its turn, and hand back the rows without one. A turn's history can repeat
/// an id its answer gives: the answer's comes last. Rows of one call keep their
/// order.
fn place_by_tool_call<R>(
    events: Vec<ConversationEvent>,
    rows: Vec<(Place, R)>,
    event: impl Fn(R, i32) -> ConversationEvent,
) -> (Vec<ConversationEvent>, Vec<R>) {
    let mut last: std::collections::HashMap<&str, (usize, i32)> = std::collections::HashMap::new();
    let mut in_turn: std::collections::HashMap<(chrono::DateTime<chrono::Utc>, &str), (usize, i32)> = std::collections::HashMap::new();
    let mut of_turn = None;
    for (n, ev) in events.iter().enumerate() {
        match ev {
            ConversationEvent::TurnBoundary { timestamp, .. } => {
                of_turn = timestamp
                    .as_deref()
                    .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
                    .map(|at| at.with_timezone(&chrono::Utc));
            }
            ConversationEvent::ToolCall { id, turn, .. } if !id.is_empty() => {
                last.insert(id, (n, *turn));
                if let Some(at) = of_turn {
                    in_turn.insert((at, id), (n, *turn));
                }
            }
            _ => {}
        }
    }
    let mut under: std::collections::BTreeMap<usize, Vec<(R, i32)>> = std::collections::BTreeMap::new();
    let mut rest = Vec::new();
    for (place, row) in rows {
        let at = place.id.as_deref().and_then(|id| match place.turn {
            Some(turn) => in_turn.get(&(turn, id)).copied(),
            None => last.get(id).copied(),
        });
        match at {
            Some((n, turn)) => under.entry(n).or_default().push((row, turn)),
            None => rest.push(row),
        }
    }
    if under.is_empty() {
        return (events, rest);
    }
    let mut out = Vec::with_capacity(events.len() + under.len());
    for (n, ev) in events.into_iter().enumerate() {
        out.push(ev);
        out.extend(under.remove(&n).into_iter().flatten().map(|(row, turn)| event(row, turn)));
    }
    (out, rest)
}

/// A call of the built-in web server, with what its own badges say the
/// guardrail found.
fn direct_web_event(row: WebCallRowForSession, turn: i32) -> ConversationEvent {
    let found = badge_guardrail(&row.badges.0, &row.query);
    web_event(row, turn, found)
}

/// Place substitution-loop `web_call` rows directly after their intercepted
/// `ToolCall` event (matched by `tool_use_id`), carrying the turn's guardrail
/// finding so the screening shows server-side, where it happened. A row whose
/// intercepted call can't be found (shouldn't happen) is appended at the end so
/// it is never silently dropped.
fn place_substitution_web_calls(
    events: Vec<ConversationEvent>,
    web_rows: Vec<WebCallRowForSession>,
    guardrail_by_tool_use: &std::collections::HashMap<String, Vec<streamscope_core::proxy::content::GuardrailStepDiff>>,
) -> Vec<ConversationEvent> {
    if web_rows.is_empty() {
        return events;
    }
    // Index intercepted ToolCall events by id → position.
    let mut out: Vec<ConversationEvent> = Vec::with_capacity(events.len() + web_rows.len());
    // Group rows by the tool_use_id they fulfil.
    let mut by_tuid: std::collections::HashMap<String, Vec<WebCallRowForSession>> =
        std::collections::HashMap::new();
    let mut orphans: Vec<WebCallRowForSession> = Vec::new();
    for row in web_rows {
        match &row.tool_use_id {
            Some(tuid) if !tuid.is_empty() => {
                by_tuid.entry(tuid.clone()).or_default().push(row)
            }
            _ => orphans.push(row),
        }
    }
    for ev in events {
        let matched_id = match &ev {
            ConversationEvent::ToolCall { id, intercepted: Some(_), .. } => Some(id.clone()),
            _ => None,
        };
        let turn = event_turn(&ev);
        out.push(ev);
        if let Some(id) = matched_id
            && let Some(rows) = by_tuid.remove(&id)
        {
            for row in rows {
                let g = guardrail_by_tool_use.get(&id).cloned().unwrap_or_default();
                out.push(web_event(row, turn, g));
            }
        }
    }
    // Any unplaced rows (no matching intercepted ToolCall) — append, still
    // carrying their guardrail so the block is never dropped.
    for (tuid, rows) in by_tuid {
        for row in rows {
            let g = guardrail_by_tool_use.get(&tuid).cloned().unwrap_or_default();
            out.push(web_event(row, 0, g));
        }
    }
    for row in orphans {
        out.push(web_event(row, 0, Vec::new()));
    }
    out
}

/// The `turn` a rendered event belongs to, for tagging a trailing web_call.
fn event_turn(ev: &ConversationEvent) -> i32 {
    match ev {
        ConversationEvent::ToolCall { turn, .. }
        | ConversationEvent::Message { turn, .. }
        | ConversationEvent::ToolResult { turn, .. }
        | ConversationEvent::TurnBoundary { turn, .. } => *turn,
        _ => 0,
    }
}


/// Project one A2A audit row into the canonical event.
///
/// Content goes through `streamscope_core::a2a::domain` — the same projection
/// the proxy screened the call with — so what the operator reads is what the
/// policy engine and the guardrail read. A streamed call has no `result`; its
/// content is reassembled from the events the pump captured, so a streamed reply
/// renders exactly like a non-streamed one.
fn a2a_call_event(row: A2aCallRowForSession, turn: i32) -> ConversationEvent {
    use streamscope_core::a2a::domain;

    let request_blocks = row
        .params
        .as_ref()
        .map(|p| blocks_from_slots(&domain::request_slots(&p.0)))
        .unwrap_or_default();

    let (response_blocks, artifacts) = match (&row.result, &row.stream_events) {
        (Some(kept), _) => {
            let result = domain::stored_result(&kept.0);
            (blocks_from_slots(&reply_content_slots(result)), artifact_views(result))
        }
        (None, Some(events)) => {
            let slots: Vec<domain::PartsSlot> = events
                .0
                .as_array()
                .map(|evs| {
                    evs.iter()
                        .filter_map(|e| e.get("result"))
                        .flat_map(domain::stream_event_slots)
                        .collect()
                })
                .unwrap_or_default();
            (blocks_from_slots(&slots), Vec::new())
        }
        (None, None) => (Vec::new(), Vec::new()),
    };

    // The caller — a user email when the key resolves to one, else the client
    // app id. Feeds the "caller → agent" header the whole surface reads by.
    let (caller_label, caller_kind) = match (row.user_email, row.app_id) {
        (Some(email), _) => (Some(email), Some("user".to_string())),
        (None, Some(app)) => (Some(app), Some("app".to_string())),
        (None, None) => (None, None),
    };

    let diff = row.transform_diff.map(|j| j.0).filter(|d| !d.is_empty());
    let (blocked, guardrails) = match diff {
        Some(d) => {
            // A block ends the call, so at most one can have fired; the other
            // findings (classify / replace) surface through the badges and the
            // audit drawer.
            let blocked = d
                .policy_findings
                .iter()
                .find(|p| p.action == "block")
                .map(|p| {
                    Box::new(crate::conversation::ToolCallBlock {
                        rule_id: p.rule_id.clone(),
                        rule_title: p.title.clone(),
                        reason: p
                            .description
                            .clone()
                            .or_else(|| p.title.clone())
                            .unwrap_or_else(|| "blocked by tool policy".to_string()),
                        phase: p.phase.clone(),
                        // An observing policy's block: the call went through.
                        not_applied: p.not_applied,
                        record: None,
                    })
                });
            (blocked, d.guardrail_steps)
        }
        None => (None, Vec::new()),
    };

    ConversationEvent::A2aCall {
        request_id: row.request_id,
        timestamp: row.timestamp.to_rfc3339(),
        method: row.method,
        agent_slug: row.agent_slug,
        agent_name: row.agent_name,
        caller_label,
        caller_kind,
        context_id: row.a2a_context_id,
        task_id: row.a2a_task_id,
        task_state: row.task_state,
        request_blocks,
        response_blocks,
        artifacts,
        status_code: row.status_code,
        error_code: row.error_code,
        error_message: row.error_message,
        latency_ms: row.latency_total_ms,
        blocked,
        guardrails,
        badges: row.badges.0,
        turn,
    }
}

/// The reply's message content — the task's status message, or a bare message.
///
/// Screening reads more than this (see `reply_slots`): artifacts are rendered
/// separately below, and `history` is the agent's echo of the conversation, which
/// would duplicate the request bubble if it were folded in here. Both are still
/// screened; this is only about what the timeline shows as "the reply".
fn reply_content_slots(result: &serde_json::Value) -> Vec<streamscope_core::a2a::domain::PartsSlot> {
    streamscope_core::a2a::domain::reply_slots(result)
        .into_iter()
        .filter(|s| !s.pointer.contains("/artifacts/") && !s.pointer.contains("/history/"))
        .collect()
}

fn blocks_from_slots(
    slots: &[streamscope_core::a2a::domain::PartsSlot],
) -> Vec<streamscope_core::api::domain_request::DomainContentBlock> {
    slots
        .iter()
        .flat_map(|s| s.parts.iter())
        .map(streamscope_core::a2a::domain::part_to_block)
        .collect()
}

/// Every artifact in a reply, whatever shape the method answered with:
/// `SendMessage` wraps its Task in the `task` oneof member, `GetTask` answers
/// bare, and `ListTasks` answers `{tasks: […]}` — whose artifacts the proxy
/// screens, so leaving them out of the render would hide reviewed content from
/// the reviewer.
fn artifact_views(result: &serde_json::Value) -> Vec<crate::conversation::A2aArtifactView> {
    let payload = streamscope_core::a2a::domain::reply_payload(result);
    let tasks: Vec<&serde_json::Value> = match payload.get("tasks").and_then(serde_json::Value::as_array) {
        Some(list) => list.iter().collect(),
        None => vec![payload],
    };
    tasks
        .iter()
        .filter_map(|t| t.get("artifacts").and_then(serde_json::Value::as_array))
        .flatten()
        .filter_map(|a| {
            let artifact = streamscope_core::a2a::wire::v1_0::parse_artifact(a)?;
            Some(crate::conversation::A2aArtifactView {
                artifact_id: artifact.artifact_id.clone(),
                name: artifact.name.clone(),
                description: artifact.description.clone(),
                blocks: streamscope_core::a2a::domain::artifact_blocks(&artifact),
            })
        })
        .collect()
}

/// Sibling of `interleave_mcp_calls` / `interleave_web_calls` — splices A2A rows
/// into the merged event stream by timestamp, walking the same turn boundaries.
fn interleave_a2a_calls(
    events: Vec<ConversationEvent>,
    a2a_rows: Vec<A2aCallRowForSession>,
) -> Vec<ConversationEvent> {
    let boundaries: Vec<(usize, i64)> = events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| {
            if let ConversationEvent::TurnBoundary { timestamp: Some(ts), .. } = ev {
                let ms = chrono::DateTime::parse_from_rfc3339(ts)
                    .ok()?
                    .timestamp_millis();
                Some((idx, ms))
            } else {
                None
            }
        })
        .collect();

    let mut merged: Vec<ConversationEvent> = Vec::with_capacity(events.len() + a2a_rows.len());
    let mut rows = a2a_rows.into_iter().peekable();
    let mut current_turn: i32 = 0;
    let mut boundary_iter = boundaries.into_iter().peekable();

    for (idx, ev) in events.into_iter().enumerate() {
        if let Some((bidx, ms)) = boundary_iter.peek().copied()
            && bidx == idx
        {
            while let Some(row) = rows.peek() {
                if row.timestamp.timestamp_millis() <= ms {
                    let row = rows.next().unwrap();
                    merged.push(a2a_call_event(row, current_turn));
                } else {
                    break;
                }
            }
            if let ConversationEvent::TurnBoundary { turn, .. } = &ev {
                current_turn = *turn;
            }
            boundary_iter.next();
        }
        merged.push(ev);
    }

    for row in rows {
        merged.push(a2a_call_event(row, current_turn));
    }

    merged
}

/// Put the calls a program made directly after the program's own call, in its
/// turn and their own order: a program's row is recorded when it ends, after
/// theirs. A call whose program is not among `events` stays where it is.
fn place_program_calls(events: Vec<ConversationEvent>) -> Vec<ConversationEvent> {
    let programs: HashSet<Uuid> = events
        .iter()
        .filter_map(|ev| match ev {
            // A program calls no program: a row naming another stays in place.
            ConversationEvent::McpCall { request_id, program_request_id: None, .. } => Some(*request_id),
            _ => None,
        })
        .collect();
    let mut made: std::collections::HashMap<Uuid, Vec<ConversationEvent>> = std::collections::HashMap::new();
    let mut kept = Vec::with_capacity(events.len());
    for ev in events {
        match &ev {
            ConversationEvent::McpCall { program_request_id: Some(p), .. } if programs.contains(p) => {
                made.entry(*p).or_default().push(ev);
            }
            _ => kept.push(ev),
        }
    }
    if made.is_empty() {
        return kept;
    }
    let mut out = Vec::with_capacity(kept.len() + made.values().map(Vec::len).sum::<usize>());
    for ev in kept {
        let program = match &ev {
            ConversationEvent::McpCall { request_id, turn, program_request_id: None, .. } => Some((*request_id, *turn)),
            _ => None,
        };
        out.push(ev);
        let Some((request_id, of)) = program else { continue };
        for mut call in made.remove(&request_id).into_iter().flatten() {
            if let ConversationEvent::McpCall { turn, .. } = &mut call {
                *turn = of;
            }
            out.push(call);
        }
    }
    out
}

#[cfg(test)]
mod program_call_tests {
    use super::*;

    fn mcp(id: u128, program: Option<u128>, turn: i32) -> ConversationEvent {
        ConversationEvent::McpCall {
            request_id: Uuid::from_u128(id),
            timestamp: "2026-12-01T00:00:00Z".into(),
            method: "tools/call".into(),
            tool_id: None,
            prompt_id: None,
            resource_uri: None,
            program_request_id: program.map(Uuid::from_u128),
            virtual_server_slug: None,
            upstream_server_name: None,
            status_code: None,
            error_code: None,
            error_message: None,
            latency_ms: None,
            transform_diff: None,
            params: None,
            result: None,
            blocked: None,
            guardrails: Vec::new(),
            turn,
        }
    }

    /// Each event as (id, turn), a boundary as (0, turn).
    fn placed(events: Vec<ConversationEvent>) -> Vec<(u128, i32)> {
        place_program_calls(events)
            .iter()
            .map(|ev| match ev {
                ConversationEvent::McpCall { request_id, turn, .. } => (request_id.as_u128(), *turn),
                other => (0, event_turn(other)),
            })
            .collect()
    }

    #[test]
    fn a_program_is_followed_by_the_calls_it_made_in_its_turn() {
        let boundary = ConversationEvent::TurnBoundary { turn: 2, timestamp: None, metadata: None };
        let events = vec![mcp(10, Some(1), 1), mcp(5, None, 1), mcp(11, Some(1), 1), mcp(20, Some(2), 1), boundary, mcp(1, None, 2), mcp(2, None, 2), mcp(12, Some(1), 2)];
        assert_eq!(placed(events), [(5, 1), (0, 2), (1, 2), (10, 2), (11, 2), (12, 2), (2, 2), (20, 2)]);
    }

    #[test]
    fn a_call_whose_program_is_not_there_stays_in_place() {
        let events = vec![mcp(10, Some(9), 1), mcp(11, Some(9), 1), mcp(5, None, 1)];
        assert_eq!(placed(events), [(10, 1), (11, 1), (5, 1)]);
        // Nor is one lost that names itself, or a call a program made.
        let events = vec![mcp(1, Some(1), 1), mcp(2, Some(1), 1), mcp(3, None, 1), mcp(4, Some(3), 1), mcp(6, Some(4), 1)];
        assert_eq!(placed(events), [(1, 1), (2, 1), (3, 1), (4, 1), (6, 1)]);
    }
}

/// An MCP call's findings: the row's own steps, then those its badges alone
/// tell. A step says more than the badge of the same finding, which is left out.
fn mcp_call_guardrails(
    steps: &[streamscope_core::proxy::content::GuardrailStepDiff],
    badges: &[streamscope_core::audit::AuditBadge],
    tool_id: &Option<String>,
) -> Vec<streamscope_core::proxy::content::GuardrailStepDiff> {
    use streamscope_core::audit::AuditBadge;
    let told = |badge: &AuditBadge| match badge {
        AuditBadge::Guardrail { categories, .. } => {
            !categories.is_empty() && categories.iter().all(|c| steps.iter().any(|s| s.category.as_ref() == Some(c)))
        }
        AuditBadge::GuardrailError { reason, .. } => steps.iter().any(|s| s.error.as_ref() == Some(reason)),
        _ => false,
    };
    let rest: Vec<AuditBadge> = badges.iter().filter(|b| !told(b)).cloned().collect();
    let mut rest = badge_guardrail(&rest, tool_id);
    // Personal information is looked for in a call's arguments alone.
    rest.iter_mut().filter(|s| s.name == PII_STEP).for_each(|s| s.phase = streamscope_core::audit::Phase::Request);
    steps.iter().cloned().chain(rest).collect()
}

fn mcp_call_event(row: McpCallRowForSession, turn: i32) -> ConversationEvent {
    let steps = row.transform_diff.as_ref().map(|d| d.0.guardrail_steps.as_slice()).unwrap_or_default();
    let guardrails = mcp_call_guardrails(steps, &row.badges.0, &row.tool_id);
    let policy = row.transform_diff.as_ref().and_then(|d| d.0.policy_classification.as_ref()).filter(|p| p.stopped());
    let blocked = policy.map(|p| {
        Box::new(crate::conversation::ToolCallBlock {
            rule_id: p.rule_id.clone(),
            rule_title: p.title.clone(),
            reason: match p.asked {
                Some(AskOutcome::Refused) => "The user did not approve this call.".to_string(),
                Some(AskOutcome::Cancelled) => "The user closed the approval question without an answer.".to_string(),
                Some(AskOutcome::CannotAsk) => "The rule asks for the user's approval, and this client cannot ask.".to_string(),
                _ => p.description.clone().or_else(|| p.title.clone()).unwrap_or_else(|| "blocked by tool policy".to_string()),
            },
            phase: "request".to_string(),
            not_applied: p.not_applied,
            record: None,
        })
    });
    ConversationEvent::McpCall {
        request_id: row.request_id,
        timestamp: row.timestamp.to_rfc3339(),
        method: row.method,
        tool_id: row.tool_id,
        prompt_id: row.prompt_id,
        resource_uri: row.resource_uri,
        program_request_id: row.program_request_id,
        virtual_server_slug: row.virtual_server_slug,
        upstream_server_name: row.upstream_server_name,
        status_code: row.status_code,
        error_code: row.error_code,
        error_message: row.error_message,
        latency_ms: row.latency_total_ms,
        transform_diff: row.transform_diff.map(|j| j.0).filter(|d| {
            // Suppress empty passthroughs so the UI doesn't render a
            // meaningless "no diff" row.
            d.policy_classification.is_some()
                || d.mcp_stream.is_some()
                || d.mcp_server_initiated.is_some()
                || d.mcp_list_changed.is_some()
                || d.mcp_elicitation_complete.is_some()
                || d.transport.is_some()
                || !d.guardrail_steps.is_empty()
        }),
        params: row.params.map(|j| j.0).filter(|v| !v.is_null()),
        result: row.result.map(|j| j.0).filter(|v| !v.is_null()),
        blocked,
        guardrails,
        turn,
    }
}

// ---------------------------------------------------------------------------
// Media Blob Viewer
// ---------------------------------------------------------------------------

#[derive(Deserialize, IntoParams, ToSchema)]
#[into_params(parameter_in = Query)]
pub struct BlobQuery {
    /// Blob-type discriminator — one of the canonical `BlobType` wire values
    /// (`request_upload`, `response_body`, `chat_image`, `chat_audio`,
    /// `chat_document`, `chat_file`, `chat_video`, `image_generation_output`). Defaults to
    /// `response_body`. An unrecognized value is rejected with `400`.
    pub blob_type: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/audit/media/{hash}",
    tag = "Audit",
    params(
        ("hash" = String, Path, description = "SHA-256 content hash"),
        BlobQuery,
    ),
    responses(
        (status = 200, description = "Binary blob data", content_type = "application/octet-stream"),
        (status = 206, description = "The single byte range the `Range` header asked for", content_type = "application/octet-stream"),
        (status = 404, description = "Blob not found", body = ApiErrorResponse),
        (status = 416, description = "The range starts past the blob's end (`media_range_not_satisfiable`)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_media_blob(
    mut db: TenantConn,
    Path(hash): Path<String>,
    Query(params): Query<BlobQuery>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    // The blob_type discriminator is the closed `BlobType` set — an
    // unrecognized value cannot key any row, so reject it up front with a
    // typed error rather than returning a misleading 404.
    let blob_type = match params.blob_type.as_deref() {
        Some(s) => s.parse::<BlobType>().map_err(|_| {
            ApiError::bad_request("invalid blob_type").code(ApiErrorCode::MediaBlobTypeInvalid)
        })?,
        None => BlobType::ResponseBody,
    };

    let tenant_id = db.tenant_uuid();
    serve_media_blob(db.conn(), tenant_id, &hash, blob_type, headers.get(axum::http::header::RANGE)).await
}

/// Serve one stored blob, both media routes' answer once the caller may read
/// it: the whole blob, or the one byte range `range` asks for ([`byte_range`]),
/// read in SQL so a range moves only its slice. 404 when the tenant holds no
/// such blob, whichever read finds it gone.
pub(crate) async fn serve_media_blob(
    conn: &mut crate::db::tenant::Scoped,
    tenant_id: Uuid,
    hash: &str,
    blob_type: BlobType,
    range: Option<&axum::http::HeaderValue>,
) -> Result<axum::response::Response, ApiError> {
    use crate::content_store::media_blobs;
    let failed = |e: sqlx::Error| {
        tracing::error!("media blob query: {e}");
        ApiError::internal("Failed to query media blob")
    };
    let missing = || ApiError::not_found("Media blob not found", ApiErrorCode::MediaBlobNotFound);
    let Some(range) = range.and_then(|r| r.to_str().ok()) else {
        let (media_type, data) = media_blobs::get(conn, tenant_id, hash, blob_type).await.map_err(failed)?.ok_or_else(missing)?;
        return Ok(media_blob_response(media_type, data));
    };
    let (media_type, len) = media_blobs::meta(conn, tenant_id, hash, blob_type).await.map_err(failed)?.ok_or_else(missing)?;
    let len = u64::try_from(len).unwrap_or(0);
    // `start <= end < len`, the length of a `bytea` (at most 1 GB): both fit
    // an i32, and a range that somehow does not is answered whole.
    let slice = match byte_range(range, len) {
        RangeAnswer::Slice(start, end) => match (i32::try_from(start), i32::try_from(end - start + 1)) {
            (Ok(from), Ok(count)) => Some((start, end, from, count)),
            _ => None,
        },
        RangeAnswer::Unsatisfiable => return Ok(range_not_satisfiable(len)),
        RangeAnswer::Whole => None,
    };
    match slice {
        None => {
            let (media_type, data) = media_blobs::get(conn, tenant_id, hash, blob_type).await.map_err(failed)?.ok_or_else(missing)?;
            Ok(media_blob_response(media_type, data))
        }
        Some((start, end, from, count)) => {
            let bytes = media_blobs::slice(conn, tenant_id, hash, blob_type, from, count).await.map_err(failed)?.ok_or_else(missing)?;
            Ok(media_part_response(media_type, bytes, start, end, len))
        }
    }
}

/// A stored blob as both media routes serve it. Its bytes are whatever a
/// client sent or an upstream returned, under the media type recorded with
/// them — an SVG or an HTML file among them — so nothing served here runs on
/// the console's origin with the viewer's session:
/// - a type a browser renders with no script surface (a raster image, audio,
///   video) is served inline — an `<img>` / `<audio>` / `<video>` load
///   ignores a sub-resource's CSP, so the views render it inline;
/// - any other type (an SVG, an HTML file, a PDF) is an attachment: opened in
///   a tab, the browser saves it rather than rendering it;
/// - `nosniff` holds the browser to the recorded type, and a sandboxing CSP
///   with no source covers whatever is rendered anyway.
///
/// Every answer says it takes byte ranges ([`serve_media_blob`]): WebKit plays
/// `<audio>` / `<video>` only from a server that does.
fn media_blob_headers(media_type: String) -> [(axum::http::HeaderName, axum::http::HeaderValue); 5] {
    use axum::http::HeaderValue;
    let essence = media_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    let inline = matches!(
        essence.as_str(),
        "image/png" | "image/jpeg" | "image/jpg" | "image/gif" | "image/webp" | "image/avif" | "image/bmp"
    ) || essence.starts_with("audio/")
        || essence.starts_with("video/");
    // The recorded type is a client's own text: sent as its bytes, and one no
    // header can carry never costs the viewer the file.
    let media_type = HeaderValue::from_bytes(media_type.as_bytes())
        .unwrap_or(HeaderValue::from_static("application/octet-stream"));
    [
        (axum::http::header::CONTENT_TYPE, media_type),
        (axum::http::header::CONTENT_DISPOSITION, HeaderValue::from_static(if inline { "inline" } else { "attachment" })),
        (axum::http::header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
        (axum::http::header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; sandbox")),
        (axum::http::header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
    ]
}

/// A whole stored blob (200).
pub(crate) fn media_blob_response(media_type: String, data: Vec<u8>) -> axum::response::Response {
    (media_blob_headers(media_type), data).into_response()
}

/// The bytes `start..=end` of a stored blob of `len` bytes (206).
fn media_part_response(media_type: String, bytes: Vec<u8>, start: u64, end: u64, len: u64) -> axum::response::Response {
    let content_range = [(axum::http::header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"))];
    (StatusCode::PARTIAL_CONTENT, media_blob_headers(media_type), content_range, bytes).into_response()
}

/// A range a blob of `len` bytes holds no byte of (416), its length named. It
/// is the route's answer like any other: it says it takes ranges, and holds
/// the browser to its JSON type.
fn range_not_satisfiable(len: u64) -> axum::response::Response {
    let content_range = [
        (axum::http::header::CONTENT_RANGE, format!("bytes */{len}")),
        (axum::http::header::ACCEPT_RANGES, "bytes".to_string()),
        (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
    ];
    let refused = ApiError {
        status: StatusCode::RANGE_NOT_SATISFIABLE,
        message: "The requested range starts past the end of the media".into(),
        error_type: "invalid_request",
        code: ApiErrorCode::MediaRangeNotSatisfiable,
    };
    (content_range, refused).into_response()
}

/// How a `Range` header value is answered for a blob of `len` bytes.
enum RangeAnswer {
    /// The bytes `start..=end`, both inside the blob.
    Slice(u64, u64),
    /// A range the blob holds no byte of (416).
    Unsatisfiable,
    /// The whole blob (200): a value this server does not answer with a part.
    Whole,
}

/// Read one `bytes=` range (RFC 9110 §14.1.2): `first-last` (a last past the
/// end is cut to it), `first-` (to the end) or `-suffix` (the last bytes; a
/// suffix longer than the blob is all of it). A first byte past the end, or an
/// empty suffix, is unsatisfiable. Several ranges, another unit, or anything
/// malformed (a last before the first, no digits) is answered whole.
fn byte_range(value: &str, len: u64) -> RangeAnswer {
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return RangeAnswer::Whole;
    };
    if spec.contains(',') {
        return RangeAnswer::Whole;
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return RangeAnswer::Whole;
    };
    let number = |s: &str| (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<u64>().ok()).flatten();
    match (first.trim(), last.trim()) {
        ("", suffix) => match number(suffix) {
            Some(0) => RangeAnswer::Unsatisfiable,
            Some(_) if len == 0 => RangeAnswer::Unsatisfiable,
            Some(n) => RangeAnswer::Slice(len.saturating_sub(n), len - 1),
            None => RangeAnswer::Whole,
        },
        (first, last) => {
            let Some(start) = number(first) else {
                return RangeAnswer::Whole;
            };
            let end = match last {
                "" => None,
                l => match number(l) {
                    Some(e) if e >= start => Some(e),
                    _ => return RangeAnswer::Whole,
                },
            };
            if start >= len {
                return RangeAnswer::Unsatisfiable;
            }
            RangeAnswer::Slice(start, end.map_or(len - 1, |e| e.min(len - 1)))
        }
    }
}

/// Lazy-fetch a single deduplicated tool-definition blob by hash. Mirrors
/// `get_media_blob` shape, but returns JSON (tool definitions are JSON, not
/// binary). The UI uses this when expanding a `tools_changed` event banner, and
/// a session turn's "Request parameters" panel (with `protocol`, for `tools`),
/// so a session never inlines one catalog per turn.
#[derive(Serialize, ToSchema)]
pub struct ToolDefinitionBlobResponse {
    pub hash: String,
    /// The tools array as the client declared it, in its own protocol's shape.
    #[schema(value_type = Object)]
    pub definition: serde_json::Value,
    pub size_bytes: i64,
    /// The catalog read in the protocol the request names (`protocol`); `None`
    /// without one, and where the blob holds no tool that protocol reads (an
    /// empty catalog, entries without a name, a blob of another protocol).
    pub tools: Option<Vec<streamscope_core::api::domain_request::DomainToolSummary>>,
}

/// The protocol a tool-definition blob is read in, for its `tools` summaries.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ToolDefinitionQuery {
    /// The inbound protocol of the turn that declared the catalog
    /// (`TurnParams.protocol`). Absent = the blob alone, no `tools`.
    pub protocol: Option<streamscope_core::api::sse::ApiVersion>,
}

/// The response for one stored catalog — the admin and portal endpoints alike.
pub(crate) fn tool_definition_response(
    hash: String,
    definition: serde_json::Value,
    size_bytes: i64,
    protocol: Option<streamscope_core::api::sse::ApiVersion>,
) -> ToolDefinitionBlobResponse {
    let tools = protocol
        .and_then(|p| streamscope_core::api::domain_request::parse_stored_tools(p, &definition));
    ToolDefinitionBlobResponse { hash, definition, size_bytes, tools }
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/audit/tool-definitions/{hash}",
    tag = "Audit",
    params(
        ("hash" = String, Path, description = "SHA-256 content hash of the tool-definition blob"),
        ToolDefinitionQuery,
    ),
    responses(
        (status = 200, description = "Tool-definition JSON blob", body = ToolDefinitionBlobResponse),
        (status = 400, description = "Unknown protocol", body = ApiErrorResponse),
        (status = 404, description = "Hash not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_tool_definition_blob(
    mut db: TenantConn,
    Path(hash): Path<String>,
    Query(q): Query<ToolDefinitionQuery>,
) -> Result<Json<ToolDefinitionBlobResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let row = crate::content_store::tool_definitions::get(db.conn(), tenant_id, &hash)
        .await
        .map_err(|e| {
            tracing::error!("tool definition blob query: {e}");
            ApiError::internal("Failed to query tool definition")
        })?;

    let Some((definition, size_bytes)) = row else {
        return Err(
            ApiError::not_found("Tool definition not found", ApiErrorCode::AuditRecordNotFound),
        );
    };

    Ok(Json(tool_definition_response(hash, definition, size_bytes as i64, q.protocol)))
}

#[cfg(test)]
mod tests {
    /// A row goes under the tool call it names, in that call's turn; where
    /// answers repeat an id, under the last before it; a row that names none
    /// here is handed back.
    #[test]
    fn a_call_is_placed_under_the_tool_call_it_names() {
        use super::{ConversationEvent, Place, place_by_tool_call};
        let at = |second: i64| chrono::DateTime::from_timestamp(1_700_000_000 + second, 0).unwrap();
        let boundary = |turn, second| ConversationEvent::TurnBoundary { turn, timestamp: Some(at(second).to_rfc3339()), metadata: None };
        let call = |id: &str, turn| ConversationEvent::ToolCall {
            name: "t".into(),
            arguments: serde_json::json!({}),
            id: id.into(),
            turn,
            is_new: true,
            metadata: None,
            raw: None,
            risk_level: None,
            risk_description: None,
            blocked: None,
            intercepted: None,
            modifications: None,
        };
        let events = || vec![boundary(1, 0), call("a", 1), call("b", 1), boundary(2, 100), call("a", 2)];
        // Each placed row becomes a boundary carrying its own number, to be read back.
        let place = |rows: Vec<(Option<&str>, Option<i64>, i64)>| {
            let rows = rows.into_iter().map(|(id, turn, n)| (Place { id: id.map(str::to_string), turn: turn.map(at) }, n)).collect();
            let (out, rest) = place_by_tool_call(events(), rows, |n, turn| ConversationEvent::TurnBoundary {
                turn,
                timestamp: Some(format!("row {n}")),
                metadata: None,
            });
            let read: Vec<String> = out
                .iter()
                .map(|ev| match ev {
                    ConversationEvent::ToolCall { id, turn, .. } => format!("{id}{turn}"),
                    ConversationEvent::TurnBoundary { timestamp: Some(t), turn, .. } if t.starts_with("row") => format!("{t} in {turn}"),
                    _ => "|".into(),
                })
                .collect();
            (read, rest)
        };
        let of_turns = vec![(Some("a"), Some(0), 1), (Some("a"), Some(0), 2), (Some("b"), Some(0), 3), (Some("a"), Some(100), 4)];
        assert_eq!(place(of_turns).0, ["|", "a1", "row 1 in 1", "row 2 in 1", "b1", "row 3 in 1", "|", "a2", "row 4 in 2"], "a retry follows");
        assert_eq!(place(vec![(Some("a"), None, 1)]).0, ["|", "a1", "b1", "|", "a2", "row 1 in 2"], "the last of the id");
        let (read, rest) = place(vec![(None, None, 1), (Some("x"), None, 2), (Some("b"), Some(100), 3)]);
        assert_eq!(read, ["|", "a1", "b1", "|", "a2"]);
        assert_eq!(rest, [1, 2, 3], "no id, an unknown one, another turn's");
    }

    use super::*;

    /// A finding with a step is told by it, once; one without by its badge.
    #[test]
    fn a_calls_findings_are_its_steps_and_the_badges_no_step_tells() {
        use streamscope_core::audit::badge::{AuditBadge, GuardrailAction};
        use streamscope_core::guardrail::GuardrailCategory::{Jailbreak, Pii, PromptInjection};
        let badge = |category, action| AuditBadge::Guardrail { categories: vec![category], max_confidence: 1.0, action, level: None };
        let error = |reason: &str| AuditBadge::GuardrailError { reason: reason.into(), withheld: false };
        let step = |rest: serde_json::Value| {
            let mut step = serde_json::json!({ "tool_use_id": "", "name": "guardrail:pii", "phase": "request", "target": "pay" });
            step.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
            step
        };
        let event = |steps: serde_json::Value, badges: Vec<AuditBadge>| {
            let row = McpCallRowForSession {
                request_id: Uuid::nil(),
                timestamp: chrono::DateTime::UNIX_EPOCH,
                client_session_id: None,
                method: "tools/call".into(),
                tool_id: Some("pay".into()),
                tool_use_id: None,
                arguments_hash: None,
                prompt_id: None,
                resource_uri: None,
                program_request_id: None,
                error_code: None,
                error_message: None,
                status_code: Some(200),
                latency_total_ms: None,
                transform_diff: Some(sqlx::types::Json(serde_json::from_value(steps).unwrap())),
                virtual_server_slug: None,
                upstream_server_name: None,
                params: None,
                result: None,
                badges: sqlx::types::Json(badges),
            };
            let ConversationEvent::McpCall { guardrails, transform_diff, .. } = mcp_call_event(row, 1) else { panic!("an MCP call") };
            let told: Vec<_> = guardrails
                .into_iter()
                .map(|g| (g.name, g.category, g.outcome == streamscope_core::proxy::content::GuardrailStepOutcome::Blocked, g.entities, g.error))
                .collect();
            (told, transform_diff.is_some())
        };

        let found = step(serde_json::json!({ "category": "pii", "confidence": 1.0, "outcome": "flagged", "entities": ["US_SSN"] }));
        let unread = step(serde_json::json!({ "outcome": "error", "error": "pii_incomplete" }));
        let (told, kept) = event(
            serde_json::json!({ "guardrail_steps": [found, unread] }),
            vec![
                badge(Pii, GuardrailAction::Flag), error("pii_incomplete"),
                badge(PromptInjection, GuardrailAction::Block), error("timeout"),
            ],
        );
        assert!(kept, "a diff that holds steps alone is not an empty one");
        // Name, category, whether it blocked, types, error.
        type Told = (String, Option<streamscope_core::guardrail::GuardrailCategory>, bool, Option<Vec<String>>, Option<String>);
        let expected: Vec<Told> = vec![
            ("guardrail:pii".into(), Some(Pii), false, Some(vec!["US_SSN".to_string()]), None),
            ("guardrail:pii".into(), None, false, None, Some("pii_incomplete".to_string())),
            ("guardrail:classifier".into(), Some(PromptInjection), true, None, None),
            ("guardrail:classifier".into(), None, false, None, Some("timeout".to_string())),
        ];
        assert_eq!(told, expected);

        // One badge may tell of several steps; it is left out only when each has its own.
        let step_of = |category: &str| -> streamscope_core::proxy::content::GuardrailStepDiff {
            serde_json::from_value(step(serde_json::json!({ "category": category, "outcome": "flagged" }))).unwrap()
        };
        let both = [AuditBadge::Guardrail {
            categories: vec![PromptInjection, Jailbreak],
            max_confidence: 0.9,
            action: GuardrailAction::Flag,
            level: None,
        }];
        assert_eq!(mcp_call_guardrails(&[step_of("prompt_injection"), step_of("jailbreak")], &both, &None).len(), 2);
        assert_eq!(mcp_call_guardrails(&[step_of("prompt_injection")], &both, &None).len(), 2, "the other is told by the badge");

        // With no step (withheld from this reader), a badge tells all there is.
        let (told, kept) = event(serde_json::json!({}), vec![badge(PromptInjection, GuardrailAction::Flag)]);
        assert!(!kept && told.len() == 1, "{told:?}");
        let alone = mcp_call_guardrails(&[], &[badge(Pii, GuardrailAction::Block), badge(PromptInjection, GuardrailAction::Block)], &None);
        assert_eq!(alone.iter().map(|g| (g.name.as_str(), g.phase)).collect::<Vec<_>>(), [
            ("guardrail:pii", streamscope_core::audit::Phase::Request),
            ("guardrail:classifier", streamscope_core::audit::Phase::Response),
        ]);
    }

    /// A stored blob is served so that nothing in it runs on the console's
    /// origin, whatever type it was recorded under: a type the views render
    /// inline stays inline, any other (an SVG or HTML file a client sent, a
    /// PDF) is an attachment, and all of them are sandboxed.
    #[test]
    fn a_served_blob_is_a_document_that_runs_nothing() {
        let served = |mt: &str| {
            let resp = media_blob_response(mt.into(), b"x".to_vec());
            let h = resp.headers();
            assert_eq!(h[axum::http::header::CONTENT_TYPE], mt);
            assert_eq!(h[axum::http::header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{mt}");
            let csp = h[axum::http::header::CONTENT_SECURITY_POLICY].to_str().unwrap().to_string();
            assert!(csp.contains("default-src 'none'") && !csp.contains("allow-scripts"), "{mt}: {csp}");
            (h[axum::http::header::CONTENT_DISPOSITION].to_str().unwrap().to_string(), csp.contains("sandbox"))
        };
        for mt in ["image/svg+xml", "text/html", "text/html; charset=utf-8", "application/xhtml+xml", "text/xml", "application/octet-stream", "application/pdf"] {
            assert_eq!(served(mt), ("attachment".into(), true), "{mt}");
        }
        for mt in ["image/png", "image/jpeg", "IMAGE/WEBP", "audio/mpeg", "video/mp4"] {
            assert_eq!(served(mt), ("inline".into(), true), "{mt}");
        }
    }

    /// The recorded type is a client's own text: a non-ASCII one is served as
    /// its bytes, one no header can carry under the generic type; both answer
    /// with the file.
    #[test]
    fn a_blob_is_served_whatever_text_its_type_is() {
        for (mt, sent) in [("image/pngé", "image/pngé"), ("image/png\r\nx: y", "application/octet-stream")] {
            let resp = media_blob_response(mt.into(), b"x".to_vec());
            assert_eq!(resp.status(), StatusCode::OK, "{mt:?}");
            assert_eq!(resp.headers()[axum::http::header::CONTENT_TYPE].as_bytes(), sent.as_bytes());
            assert_eq!(resp.headers()[axum::http::header::CONTENT_DISPOSITION], "attachment");
        }
    }

    /// One range of a blob is answered with its bytes (206), whichever of
    /// the three forms asks for it, its last byte cut to the blob's; a first
    /// byte at the end or past it, or an empty suffix, is refused (416, the
    /// length named); anything else is the whole blob (200). Each boundary
    /// is held on both sides.
    #[test]
    fn a_blob_answers_one_byte_range_and_refuses_one_past_its_end() {
        use RangeAnswer::*;
        // The answer as (kind, start, end), so cases compare without a derive.
        let shown = |a: RangeAnswer| match a {
            Slice(s, e) => ("slice", s, e),
            Unsatisfiable => ("unsatisfiable", 0, 0),
            Whole => ("whole", 0, 0),
        };
        let len = 10;
        for (value, answer) in [
            ("bytes=0-1", Slice(0, 1)),
            ("bytes=0-", Slice(0, 9)),
            ("bytes=9-9", Slice(9, 9)),
            ("bytes=9-", Slice(9, 9)),
            ("bytes=10-", Unsatisfiable),
            ("bytes=10-12", Unsatisfiable),
            ("bytes=2-99", Slice(2, 9)),
            ("bytes=2-9", Slice(2, 9)),
            ("bytes=-3", Slice(7, 9)),
            ("bytes=-10", Slice(0, 9)),
            ("bytes=-11", Slice(0, 9)),
            ("bytes=-0", Unsatisfiable),
            ("bytes=3-2", Whole),
            ("bytes=3-3", Slice(3, 3)),
            ("bytes=0-1,4-5", Whole),
            ("items=0-1", Whole),
            ("bytes=a-b", Whole),
            ("bytes=-", Whole),
            ("bytes=+1-2", Whole),
        ] {
            assert_eq!(shown(byte_range(value, len)), shown(answer), "{value}");
        }
        assert_eq!(shown(byte_range("bytes=0-", 0)), shown(Unsatisfiable));
        assert_eq!(shown(byte_range("bytes=-1", 0)), shown(Unsatisfiable));

        let part = media_part_response("audio/mpeg".into(), b"234".to_vec(), 2, 4, 10);
        assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(part.headers()[axum::http::header::CONTENT_RANGE], "bytes 2-4/10");
        assert_eq!(part.headers()[axum::http::header::ACCEPT_RANGES], "bytes");
        assert_eq!(part.headers()[axum::http::header::CONTENT_TYPE], "audio/mpeg");
        assert_eq!(part.headers()[axum::http::header::CONTENT_SECURITY_POLICY], "default-src 'none'; sandbox");
        let whole = media_blob_response("audio/mpeg".into(), b"0123456789".to_vec());
        assert_eq!(whole.status(), StatusCode::OK);
        assert_eq!(whole.headers()[axum::http::header::ACCEPT_RANGES], "bytes");
        let past = range_not_satisfiable(10);
        assert_eq!(past.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(past.headers()[axum::http::header::CONTENT_RANGE], "bytes */10");
        assert_eq!(past.headers()[axum::http::header::ACCEPT_RANGES], "bytes");
        assert_eq!(past.headers()[axum::http::header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    proptest::proptest! {
        /// `byte_range` reads a client's `Range` header: whatever the value,
        /// a slice it answers lies inside the blob (`start <= end < len`), and
        /// a refusal is given only
        /// when the blob holds no byte the value could select (its first byte
        /// at or past the end, or an empty suffix). Deliberately NOT claimed:
        /// that every well-formed multi-range or other unit is answered — the
        /// RFC lets a server answer those whole, and this one does.
        #[test]
        fn a_range_answer_never_leaves_the_blob(value in "(bytes=)?[0-9-, ]{0,12}|bytes=[0-9]{0,22}-[0-9]{0,22}", len in 0u64..64) {
            match byte_range(&value, len) {
                RangeAnswer::Slice(start, end) => proptest::prop_assert!(start <= end && end < len, "{value} {len}"),
                RangeAnswer::Unsatisfiable => {
                    let spec = value.trim().trim_start_matches("bytes=").trim();
                    let first = spec.split('-').next().unwrap_or("").trim();
                    let past_end = first.parse::<u64>().is_ok_and(|f| f >= len);
                    let empty_suffix = spec.trim_start_matches('-').trim().parse::<u64>() == Ok(0);
                    proptest::prop_assert!(past_end || len == 0 || empty_suffix, "{value} {len}");
                }
                RangeAnswer::Whole => {}
            }
        }
    }

    #[test]
    fn an_audit_sort_by_figure_needs_its_kind_no_term_and_a_bounded_window() {
        use AuditKind::*;
        let now = chrono::Utc::now();
        let week = (Some(now - chrono::Duration::days(7)), None);
        let ok = |sort, kind, search| AuditSort::check(Some(sort), kind, search, week).is_ok();
        // Newest is every listing's order, with or without a window.
        for kind in [None, Some(Llm), Some(Decision), Some(Model), Some(Mcp), Some(Web), Some(A2a), Some(All)] {
            assert!(ok(AuditSort::Newest, kind, Some("term")));
            assert!(AuditSort::check(Some(AuditSort::Newest), kind, None, (None, None)).is_ok());
        }
        // Latency: any one kind, never the interleaved `all`.
        for kind in [None, Some(Llm), Some(Decision), Some(Model), Some(Mcp), Some(Web), Some(A2a)] {
            assert!(ok(AuditSort::Latency, kind, None));
        }
        assert!(!ok(AuditSort::Latency, Some(All), None));
        // Cost and tokens: the kinds of a model call, `llm` being the default.
        for sort in [AuditSort::Cost, AuditSort::Tokens] {
            assert!(ok(sort, None, None) && ok(sort, Some(Decision), None) && ok(sort, Some(Model), None));
            assert!(ok(sort, Some(Llm), Some("  ")), "a blank term is no search");
            for kind in [Mcp, Web, A2a, All] {
                let err = AuditSort::check(Some(sort), Some(kind), None, week).unwrap_err();
                assert_eq!(err.code, ApiErrorCode::SortUnsupportedForKind);
            }
            let err = AuditSort::check(Some(sort), Some(Llm), Some("term"), week).unwrap_err();
            assert_eq!(err.code, ApiErrorCode::SortUnsupportedWithSearch);
        }
        // The window: a start is owed, and its span is capped on both sides of the bound.
        let days = |d| Some(now - chrono::Duration::days(d));
        let window = |w| AuditSort::check(Some(AuditSort::Latency), Some(Llm), None, w);
        assert_eq!(window((None, None)).unwrap_err().code, ApiErrorCode::SortNeedsWindow);
        assert_eq!(window((None, Some(now))).unwrap_err().code, ApiErrorCode::SortNeedsWindow);
        assert!(window((days(crate::routes::FIGURE_SORT_MAX_DAYS), Some(now))).is_ok());
        assert_eq!(
            window((days(crate::routes::FIGURE_SORT_MAX_DAYS + 1), Some(now))).unwrap_err().code,
            ApiErrorCode::SortNeedsWindow
        );
        // An absent end is now.
        assert!(window((days(crate::routes::FIGURE_SORT_MAX_DAYS - 1), None)).is_ok());
    }

    #[test]
    fn a_session_sort_by_figure_needs_a_bounded_window_and_the_others_do_not() {
        let now = chrono::Utc::now();
        for figure in [SessionSort::Turns, SessionSort::Cost, SessionSort::Tokens] {
            assert_eq!(SessionSort::check_window(Some(figure), None, None).unwrap_err().code, ApiErrorCode::SortNeedsWindow);
            assert!(SessionSort::check_window(Some(figure), Some(now - chrono::Duration::days(30)), None).is_ok());
            assert!(SessionSort::check_window(Some(figure), Some(now - chrono::Duration::days(40)), Some(now)).is_err());
        }
        for by_time in [None, Some(SessionSort::Newest), Some(SessionSort::Oldest), Some(SessionSort::Alerts)] {
            assert!(SessionSort::check_window(by_time, None, None).is_ok());
        }
    }

    #[test]
    fn only_a_rank_with_a_term_is_refused() {
        for ranked in [SessionSort::Alerts, SessionSort::Turns, SessionSort::Cost, SessionSort::Tokens] {
            assert!(SessionSort::check_with_search(Some(ranked), Some("x")).is_err());
            assert!(SessionSort::check_with_search(Some(ranked), Some("  ")).is_ok());
            assert!(SessionSort::check_with_search(Some(ranked), None).is_ok());
        }
        assert!(SessionSort::check_with_search(Some(SessionSort::Oldest), Some("x")).is_ok());
        assert!(SessionSort::check_with_search(None, Some("x")).is_ok());
        // `top_level` alone, or with a blank term, is a tree; with a term, refused.
        assert!(SessionLinkage::check_with_search(Some(SessionLinkage::TopLevel), Some("x")).is_err());
        assert!(SessionLinkage::check_with_search(Some(SessionLinkage::ByRun), Some("x")).is_err());
        assert!(SessionLinkage::check_with_search(Some(SessionLinkage::ByRun), None).is_ok());
        assert!(SessionLinkage::check_with_search(Some(SessionLinkage::TopLevel), Some("  ")).is_ok());
        assert!(SessionLinkage::check_with_search(Some(SessionLinkage::TopLevel), None).is_ok());
        assert!(SessionLinkage::check_with_search(Some(SessionLinkage::Unlinked), Some("x")).is_ok());
    }

    #[test]
    fn test_extract_thinking_with_tags() {
        let (thinking, text) = extract_thinking("<think>Let me consider this</think>The answer is 42");
        assert_eq!(thinking, Some("Let me consider this".to_string()));
        assert_eq!(text, "The answer is 42");
    }

    #[test]
    fn test_extract_thinking_no_opening_tag() {
        let (thinking, text) = extract_thinking("internal reasoning</think>The answer is 42");
        assert_eq!(thinking, Some("internal reasoning".to_string()));
        assert_eq!(text, "The answer is 42");
    }

    #[test]
    fn test_extract_thinking_no_tags() {
        let (thinking, text) = extract_thinking("Just a normal response");
        assert!(thinking.is_none());
        assert_eq!(text, "Just a normal response");
    }

    #[test]
    fn test_extract_thinking_empty_think() {
        let (thinking, text) = extract_thinking("<think></think>The answer");
        assert!(thinking.is_none());
        assert_eq!(text, "The answer");
    }

    #[test]
    fn test_extract_thinking_with_thinking_tags() {
        let (thinking, text) = extract_thinking("<thinking>\nLet me reason\n</thinking>\n\nThe answer is 42");
        assert_eq!(thinking, Some("Let me reason".to_string()));
        assert_eq!(text, "The answer is 42");
    }

    #[test]
    fn test_extract_thinking_no_opening_thinking_tag() {
        let (thinking, text) = extract_thinking("internal reasoning</thinking>\n\nThe answer is 42");
        assert_eq!(thinking, Some("internal reasoning".to_string()));
        assert_eq!(text, "The answer is 42");
    }

    /// Regression: `DomainRequestMeta.extra` is `HashMap<String, Value>`, whose
    /// iteration order is non-deterministic. The session-view dedup in
    /// `get_session_conversation_impl` must compare via `serde_json::Value`
    /// (which is order-insensitive for objects) rather than via
    /// `serde_json::to_string` (which is byte-sensitive to HashMap order).
    #[test]
    fn request_params_signature_ignores_hashmap_key_order() {
        use streamscope_core::api::domain_request::DomainRequestMeta;

        let mut a = DomainRequestMeta {
            model: "m".into(),
            ..Default::default()
        };
        a.extra.insert("context_management".into(), serde_json::json!({"enabled": true}));
        a.extra.insert("output_config".into(), serde_json::json!({"format": "json"}));

        let mut b = DomainRequestMeta {
            model: "m".into(),
            ..Default::default()
        };
        // Insert in the *opposite* order. HashMap internal state differs;
        // `serde_json::to_string` can (and on some inputs will) emit keys
        // in a different order — defeating a byte-equality dedup.
        b.extra.insert("output_config".into(), serde_json::json!({"format": "json"}));
        b.extra.insert("context_management".into(), serde_json::json!({"enabled": true}));

        let sig_a = serde_json::to_value(&a).expect("to_value a");
        let sig_b = serde_json::to_value(&b).expect("to_value b");
        assert_eq!(sig_a, sig_b, "identical content must compare equal regardless of HashMap insertion order");

        // Negative: flipping a real value must break equality.
        let mut c = b.clone();
        c.extra.insert("context_management".into(), serde_json::json!({"enabled": false}));
        let sig_c = serde_json::to_value(&c).expect("to_value c");
        assert_ne!(sig_a, sig_c, "different content must compare non-equal");
    }
}
