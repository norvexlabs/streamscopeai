//! Tool risk rule CRUD — first-class management of the per-tenant rule list.
//!
//! Storage is the `tool_policy_rules` table, **one row per rule**. Each mutation
//! is a single-row statement (insert / update-by-`rule_id` / soft-delete), so
//! concurrent edits to different rules touch different rows and never contend —
//! there is no whole-collection read-modify-write to lose an update on. A
//! user-deleted builtin is a `suppressed` row (seed-sync skips it), never a
//! tombstone side-list. `seq` carries the evaluation/display order (gap-spaced so
//! a reorder is a single-row update); the config snapshot ships the rules under
//! the `tool_rules` settings key built from this table, so the proxy wire is
//! unchanged.
//!
//! A mutation reaches the proxies through the config change triggers.

use futures::TryStreamExt;
use super::is_unique_violation;
use super::profiles::{DefaultChange, FromTo};

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use streamscope_core::config::tool_rules::{
    self, ActionKind, MatchCondition, Phase, RuleAction, Scope, ValidationError,
};

use streamscope_core::ids::ProfileId;

use super::analytics::ToolRule;
use super::analytics::DEFAULT_USAGE_DAYS;
use super::{
    ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage,
    PageQuery, SourceFilter, TimeWindow, WorkspaceIds, parse_workspace_ids,
};
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::middleware::AuditDiffSink;

/// Rule ids are embedded in URLs (`/tool-rules/{id}`) and in the UI's
/// `#rule-{id}` scroll anchor. Restrict to a safe charset so deep-links don't
/// need url-encoding beyond basic escaping and CSS selectors stay valid.
const MAX_RULE_ID_LEN: usize = 64;
pub(crate) fn is_valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RULE_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

// ---------------------------------------------------------------------------
// Query + request types
// ---------------------------------------------------------------------------

/// The risk a tool-rule list can ask for: a rule's `risk`, as a closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskFilter {
    Safe,
    Caution,
    Danger,
    Unknown,
}

impl RiskFilter {
    fn as_str(self) -> &'static str {
        match self {
            RiskFilter::Safe => "safe",
            RiskFilter::Caution => "caution",
            RiskFilter::Danger => "danger",
            RiskFilter::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ToolRuleListQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// Filter by risk level. Omit for all.
    pub risk: Option<RiskFilter>,
    /// Filter by action kind. Omit for all.
    pub action: Option<ActionKind>,
    /// Filter by phase. Omit for all.
    pub phase: Option<Phase>,
    /// Filter by scope. Omit for all.
    pub scope: Option<Scope>,
    /// Filter by origin. Omit for all.
    pub source: Option<SourceFilter>,
    /// Scope to one profile's **effective set**: for a Layered profile the
    /// Default's rules (minus any it forked) plus its own; for a Standalone/Default
    /// profile its own rules only. Omit for all rules across every profile.
    pub profile_id: Option<uuid::Uuid>,
    /// Filter by enabled state. Omit for all.
    pub enabled: Option<bool>,
    /// Case-insensitive substring match on title, description, id, or any condition.
    pub q: Option<String>,
    /// Activity-window: rolling lookback in days. Mutually exclusive with
    /// `start`/`end`. The window scopes `call_count_window` /
    /// `tool_count_window` / `last_seen` on each row — it does NOT filter
    /// rules out of the response.
    pub days: Option<i32>,
    /// Inclusive window start (RFC3339). Mutually exclusive with `days`.
    pub start: Option<DateTime<Utc>>,
    /// Exclusive window end (RFC3339).
    pub end: Option<DateTime<Utc>>,
    /// Optional app filter for the activity window — narrows the per-rule
    /// classification stream the same way `/analytics/tools` does.
    pub app_id: Option<String>,
    /// Comma-separated workspace ids to include (UUIDs) in the activity window.
    /// Omit for all workspaces.
    #[param(value_type = Option<String>)]
    pub workspace_ids: Option<WorkspaceIds>,
}

impl ToolRuleListQuery {
    fn time_window(&self) -> TimeWindow {
        TimeWindow {
            days: self.days,
            start: self.start,
            end: self.end,
        }
    }
}

/// Per-rule activity aggregated over the request's time window.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct RuleActivity {
    /// Calls that fired this rule (first-match-wins, per the unified evaluator).
    pub call_count_window: i64,
    /// Distinct wire tool names with at least one matching call.
    pub tool_count_window: i64,
    /// Most recent matching call timestamp; `None` when the rule never fired
    /// in the window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
}

/// List-row shape — flattens [`ToolRule`] and adds activity counters scoped to
/// the request's [`TimeWindow`]. Activity fields are read-only: they're never
/// deserialised on `PATCH`, never accepted on `POST`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ToolRuleListItem {
    #[serde(flatten)]
    #[schema(inline)]
    pub rule: ToolRule,
    #[serde(flatten)]
    #[schema(inline)]
    pub activity: RuleActivity,
}

/// Body of POST /tool-rules. Mirrors `tool_rules::Rule` minus server-managed
/// `is_builtin` (always false on user create — settable only via reset/seed).
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateToolRule {
    /// Optional stable identifier. When omitted, the server mints a UUID.
    pub id: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub risk: String,
    pub phase: Phase,
    pub scope: Scope,
    #[serde(default)]
    #[serde(rename = "match")]
    pub conditions: Vec<MatchCondition>,
    pub action: RuleAction,
    #[serde(default = "default_priority")]
    pub priority: i32,
    pub model_filter: Option<String>,
    /// Optional pipe-separated glob over the request `app_id`. Scopes the
    /// rule to specific clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_filter: Option<String>,
    /// Optional pipe-separated glob over the MCP server name (`-` and `_`
    /// match each other). Scopes the rule to the calls, results and
    /// definitions of matching servers: on the MCP gateway the upstream a
    /// request reaches; on a model's tool call the server its tool name
    /// resolves to — a gateway virtual server's upstream, or `<server>` in a
    /// client-run tool named `mcp__<server>__<tool>`; a call the gateway runs
    /// for a substitution rule also as `builtin-web`'s `web_search` /
    /// `web_fetch`. A tool of no MCP server never matches a rule that sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server_filter: Option<String>,
    /// Optional pipe-separated glob over the A2A upstream agent slug. Scopes the
    /// rule to specific agents; only meaningful on the `agent_calls` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2a_agent_filter: Option<String>,
    /// Act only on a request sent from outside the sandbox
    /// ([`ToolRule::outside_sandbox_only`]). Default `false`: any request.
    #[serde(default)]
    pub outside_sandbox_only: bool,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub framework_refs: Vec<String>,
    /// Profile scope. Omit (or `null`) → **shared** (applies to every profile —
    /// the baseline). A UUID scopes the rule to that one profile.
    #[serde(default)]
    pub profile_id: Option<uuid::Uuid>,
}

impl CreateToolRule {
    /// The rule this body describes, under `id`. A user-created rule is never
    /// builtin; a body naming no profile lands in `fallback_profile`.
    fn into_rule(self, id: String, fallback_profile: Option<ProfileId>) -> ToolRule {
        ToolRule {
            id,
            title: self.title,
            description: self.description,
            risk: self.risk,
            phase: self.phase,
            scope: self.scope,
            conditions: self.conditions,
            action: self.action,
            priority: self.priority,
            model_filter: self.model_filter,
            app_filter: self.app_filter,
            mcp_server_filter: self.mcp_server_filter,
            a2a_agent_filter: self.a2a_agent_filter,
            outside_sandbox_only: self.outside_sandbox_only,
            enabled: self.enabled.unwrap_or(true),
            framework_refs: self.framework_refs,
            is_builtin: false,
            profile_id: self.profile_id.or(fallback_profile.map(ProfileId::uuid)),
            forked_from: None,
            origin_id: None,
        }
    }
}

fn default_priority() -> i32 {
    100
}

/// Body of PATCH /tool-rules/{id}. Every field is optional — a missing
/// field means "leave as-is". `place` moves the rule in the order and does not
/// make a builtin custom. A rule stays in its profile: another one takes a copy.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateToolRule {
    /// Absent leaves it; `null` clears it.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<String>)]
    pub title: Option<Option<String>>,
    /// Absent leaves it; `null` clears it.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<String>)]
    pub description: Option<Option<String>>,
    pub risk: Option<String>,
    pub phase: Option<Phase>,
    pub scope: Option<Scope>,
    #[serde(rename = "match")]
    pub conditions: Option<Vec<MatchCondition>>,
    pub action: Option<RuleAction>,
    pub priority: Option<i32>,
    /// PATCH triple-state: absent = unchanged, `null` = clear, value = set.
    /// `double_option::deserialize` overrides serde's default outer-`Option`
    /// collapse so `null` lands as `Some(None)` instead of being read as
    /// "field absent".
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    pub model_filter: Option<Option<String>>,
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    pub app_filter: Option<Option<String>>,
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    pub mcp_server_filter: Option<Option<String>>,
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    pub a2a_agent_filter: Option<Option<String>>,
    pub outside_sandbox_only: Option<bool>,
    pub enabled: Option<bool>,
    pub framework_refs: Option<Vec<String>>,
    /// Move the rule beside another one. Rules of equal priority run in list
    /// order.
    pub place: Option<RulePlace>,
}

/// Where a rule goes: directly before or directly after the rule of this id.
/// It names a rule, not a number: a profile's list, a filtered list and the
/// whole order count differently, and only the rule is the same in all of them.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RulePlace {
    Before(String),
    After(String),
}

/// Body of POST /tool-rules/actions/test. Carries a draft rule (the create
/// body: its id may be omitted) and a list of sample tool names + optional
/// sample args; returns one match result per sample. The rule isn't persisted —
/// used by the modal sandbox to preview matching.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TestToolRule {
    pub rule: CreateToolRule,
    pub sample_tool_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The tool-call arguments to test the rule against, as a tool would send them.
    #[schema(value_type = Object, nullable)]
    pub sample_args: Option<serde_json::Value>,
    /// Optional sample tool_result content body — only relevant for
    /// `phase=request, scope=tool_results` rules. Ignored otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_content: Option<String>,
    /// Optional model name for `model_filter` evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_model: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TestMatch {
    pub tool_name: String,
    pub matched: bool,
    /// Human-readable reason when match/no-match is non-obvious
    /// (e.g. "name matched but arg_patterns did not").
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TestToolRuleResponse {
    pub matches: Vec<TestMatch>,
}

pub use super::ResetImpact;

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// The rules that run for a profile: its own, and with `inherits` (a Layered
/// profile's Default) the Default's too, minus those the profile has a copy of.
fn effective_set(rules: Vec<ToolRule>, profile: ProfileId, inherits: Option<ProfileId>) -> Vec<ToolRule> {
    let (profile, inherits) = (profile.uuid(), inherits.map(ProfileId::uuid));
    let replaced: std::collections::HashSet<String> = rules
        .iter()
        .filter(|r| r.profile_id == Some(profile))
        .filter_map(|r| r.forked_from.clone())
        .collect();
    rules
        .into_iter()
        .filter(|r| {
            r.profile_id == Some(profile)
                || (inherits.is_some() && r.profile_id == inherits && !replaced.contains(r.line()))
        })
        .collect()
}

/// How many rules of a profile block, ask the user or rewrite: what it records
/// while it observes and applies once it blocks. A rule that is off, one that
/// only classifies and one that substitutes a web tool are not counted: they do
/// the same in both modes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ActingRules {
    pub block: i64,
    pub ask: i64,
    pub rewrite: i64,
}

/// [`ActingRules`] of a profile's effective set.
pub(crate) fn acting_rules(rules: &[ToolRule], profile: ProfileId, inherits: Option<ProfileId>) -> ActingRules {
    let mut n = ActingRules::default();
    for r in effective_set(rules.to_vec(), profile, inherits).iter().filter(|r| r.enabled) {
        match r.action.kind() {
            ActionKind::Block => n.block += 1,
            ActionKind::Ask => n.ask += 1,
            ActionKind::Replace => n.rewrite += 1,
            ActionKind::Classify | ActionKind::Substitute | ActionKind::InterceptOnly => {}
        }
    }
    n
}

#[utoipa::path(
    get,
    path = "/tool-rules",
    tag = "Tool Rules",
    params(ToolRuleListQuery),
    responses(
        (status = 200, description = "Paginated rule list", body = OffsetPage<ToolRuleListItem>),
        (status = 400, description = "Invalid time window", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_tool_rules(
    mut db: TenantConn,
    Query(query): Query<ToolRuleListQuery>,
) -> Result<Json<OffsetPage<ToolRuleListItem>>, ApiError> {
    let (limit, offset) = PageQuery {
        limit: query.limit,
        offset: query.offset,
    }
    .resolve();

    let (start_ts, end_ts) = query.time_window().resolve(DEFAULT_USAGE_DAYS)?;

    let tenant_id = db.tenant_id();
    let rules = load_rules(db.conn(), tenant_id).await?;

    // Default-as-base scoping: `profile_id=P` → P's effective set. For a Layered P that is the
    // Default's rules (minus the ones P forked) ∪ P's own; for a Standalone/Default
    // P it is P's own rules only.
    let default_tool_id = super::profiles::default_profile_id(
        db.conn(),
        tenant_id,
        streamscope_core::config::ProfileKind::Tools,
    )
    .await?;
    let scoped = match query.profile_id.map(ProfileId::new) {
        Some(pid) => {
            let layered = match super::profiles::profile_mode(db.conn(), pid).await? {
                Some((is_default, standalone)) => !is_default && !standalone,
                None => true,
            };
            effective_set(rules, pid, default_tool_id.filter(|_| layered))
        }
        None => rules,
    };

    let mut filtered: Vec<ToolRule> = scoped
        .into_iter()
        .filter(|r| {
            if query.risk.is_some_and(|want| r.risk != want.as_str())
                || query.action.is_some_and(|want| r.action.kind() != want)
                || query.phase.is_some_and(|want| r.phase != want)
                || query.scope.is_some_and(|want| r.scope != want)
                || query.source.is_some_and(|want| !want.admits(r.is_builtin))
            {
                return false;
            }
            if let Some(enabled) = query.enabled
                && r.enabled != enabled
            {
                return false;
            }
            if let Some(q) = &query.q {
                let needle = q.to_lowercase();
                let hit_title = r
                    .title
                    .as_deref()
                    .map(|t| t.to_lowercase().contains(&needle))
                    .unwrap_or(false);
                let hit_description = r.description.as_deref().is_some_and(|d| d.to_lowercase().contains(&needle));
                let hit_id = r.id.to_lowercase().contains(&needle);
                let hit_condition = r.conditions.iter().any(|c| {
                    let v_str = c.value.to_string().to_lowercase();
                    v_str.contains(&needle) || c.target.to_lowercase().contains(&needle)
                });
                if !(hit_title || hit_description || hit_id || hit_condition) {
                    return false;
                }
            }
            true
        })
        .collect();
    // The order they run in: by priority, then as placed.
    filtered.sort_by_key(|r| r.priority);

    let total = filtered.len() as i64;
    let start = offset.min(total) as usize;
    let end = (offset + limit).min(total) as usize;
    let page_rules: Vec<ToolRule> = filtered[start..end].to_vec();
    let has_more = (offset + page_rules.len() as i64) < total;

    // Compute per-rule activity over the requested window, narrowed to the same
    // workspace selection the dashboard filter applies (the session's workspace,
    // stamped at ingestion) — agent traffic is just an unselected workspace by
    // default.
    let workspace_ids = parse_workspace_ids(&query.workspace_ids);
    // Reuse the unified classification path. We classify against the FULL set
    // of rules so first-match-wins is honoured exactly the way the proxy sees
    // it; the per-page filter below restricts only what we EMIT.
    let activity_map = compute_rule_activity(
        db.conn(),
        tenant_id,
        (start_ts, end_ts),
        query.app_id.clone(),
        workspace_ids,
    )
    .await
    .map_err(|e| {
        tracing::error!("rule activity: {e}");
        ApiError::internal("failed to compute rule activity")
    })?;

    let items: Vec<ToolRuleListItem> = page_rules
        .into_iter()
        .map(|rule| {
            let activity = activity_map.get(&rule.id).cloned().unwrap_or_default();
            ToolRuleListItem { rule, activity }
        })
        .collect();

    Ok(Json(OffsetPage {
        items,
        limit,
        offset,
        has_more,
        scan_cut: false,
    }))
}

#[utoipa::path(
    get,
    path = "/tool-rules/{id}",
    tag = "Tool Rules",
    params(("id" = String, Path, description = "Rule id (stable code or UUID)")),
    responses(
        (status = 200, description = "Rule", body = ToolRule),
        (status = 404, description = "Rule not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_tool_rule(
    mut db: TenantConn,
    Path(id): Path<String>,
) -> Result<Json<ToolRule>, ApiError> {
    let tenant_id = db.tenant_id();
    let rules = load_rules(db.conn(), tenant_id).await?;
    let rule = rules
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| {
            ApiError::not_found("rule not found", ApiErrorCode::ToolRiskRuleNotFound)
        })?;
    Ok(Json(rule))
}

#[utoipa::path(
    post,
    path = "/tool-rules",
    tag = "Tool Rules",
    request_body = CreateToolRule,
    responses(
        (status = 201, description = "Rule created", body = ToolRule),
        (status = 400, description = "Validation failed", body = ApiErrorResponse),
        (status = 409, description = "Rule id already exists", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_tool_rule(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<CreateToolRule>,
) -> Result<(StatusCode, Json<ToolRule>), ApiError> {
    let tenant_id = db.tenant_id();

    let id = body.id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if !is_valid_rule_id(&id) {
        return Err(ApiError::bad_request(format!(
            "rule id must be 1 to {MAX_RULE_ID_LEN} letters, digits, '.', '_' or '-'"
        ))
        .code(ApiErrorCode::ToolRiskRuleIdInvalid));
    }

    // A duplicate id is refused here with its reason; the unique constraint
    // `(tenant_id, rule_id)` decides between two requests at the same time.
    let conn = db.conn();
    let existing = load_rules(conn, tenant_id).await?;
    if existing.iter().any(|r| r.id == id) {
        return Err(ApiError::conflict(format!("rule id '{id}' already exists"), ApiErrorCode::ToolRiskRuleIdCollision));
    }
    // The copies of a removed rule still name it: a new rule of that id would be of their line.
    if existing.iter().any(|r| r.line() == id || r.forked_from.as_deref() == Some(&*id)) {
        return Err(ApiError::conflict(
            format!("the id '{id}' is taken: another profile has a copy of the rule that had it. Choose another id"),
            ApiErrorCode::ToolRiskRuleIdCollision,
        ));
    }
    // The kind's Default profile is the shared base — a rule with no explicit
    // profile lands there (profile_id is NOT NULL; there is no shared baseline).
    let default_tool_id = super::profiles::default_profile_id(
        conn,
        tenant_id,
        streamscope_core::config::ProfileKind::Tools,
    )
    .await?;
    if let Some(pid) = body.profile_id {
        super::profiles::ensure_profile_exists(conn, ProfileId::new(pid), streamscope_core::config::ProfileKind::Tools).await?;
    }
    // Stamp the chosen profile, or default to the kind's Default profile (the
    // shared base) — there is no shared-baseline NULL scope.
    let rule = body.into_rule(id.clone(), default_tool_id);
    map_validate(tool_rules::validate(&rule))?;
    let seq = next_rule_seq(conn, tenant_id).await?;
    let created = insert_rule(conn, tenant_id, &rule, seq).await?.ok_or_else(|| {
        ApiError::conflict(
            format!("the id '{id}' is taken: it is the id of a built-in rule that was removed. Choose another id, or reset the built-in rules to get it back"),
            ApiErrorCode::ToolRiskRuleIdCollision,
        )
    })?;

    audit_sink.record(None::<&ToolRule>, Some(&created));
    Ok((StatusCode::CREATED, Json(created)))
}

/// Body of POST /tool-rules/{id}/actions/customize.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CustomizeToolRule {
    /// The Layered profile that gets its own copy.
    pub profile_id: uuid::Uuid,
}

/// Gives a Layered profile its own copy of a Default rule, which then stands in
/// for the original in that profile alone. The copy is taken here, whole, and
/// runs where the original did. Deleting it brings the original back.
#[utoipa::path(
    post,
    path = "/tool-rules/{id}/actions/customize",
    tag = "Tool Rules",
    params(("id" = String, Path, description = "Id of a rule of the Default profile")),
    request_body = CustomizeToolRule,
    responses(
        (status = 201, description = "The profile's own copy", body = ToolRule),
        (status = 400, description = "Not a rule of the Default profile, or a profile that inherits no rules", body = ApiErrorResponse),
        (status = 404, description = "Rule or profile not found", body = ApiErrorResponse),
        (status = 409, description = "Already customized in this profile", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn customize_tool_rule(
    mut db: TenantConn,
    Path(id): Path<String>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<CustomizeToolRule>,
) -> Result<(StatusCode, Json<ToolRule>), ApiError> {
    let tenant_id = db.tenant_id();
    let kind = streamscope_core::config::ProfileKind::Tools;
    let profile = ProfileId::new(body.profile_id);
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("begin tool_rules tx: {e}");
        ApiError::internal("failed to begin the rule's copy")
    })?;
    super::profiles::ensure_profile_exists(&mut tx, profile, kind).await?;
    let default_id = super::profiles::default_profile_id(&mut tx, tenant_id, kind).await?;
    let layered = matches!(
        super::profiles::profile_mode(&mut tx, profile).await?,
        Some((is_default, standalone)) if !is_default && !standalone
    );
    if !layered {
        return Err(ApiError::bad_request("this profile inherits no rules: edit its own")
            .code(ApiErrorCode::ValidationFailed));
    }
    let rules = load_rules(&mut tx, tenant_id).await?;
    let origin = rules
        .iter()
        .find(|r| r.id == id)
        .ok_or_else(|| ApiError::not_found("rule not found", ApiErrorCode::ToolRiskRuleNotFound))?;
    if origin.profile_id != default_id.map(ProfileId::uuid) {
        return Err(ApiError::bad_request("only a rule of the Default profile can be customized")
            .code(ApiErrorCode::ValidationFailed));
    }
    let already = || {
        ApiError::conflict(
            "this rule is already customized in this profile",
            ApiErrorCode::ToolRiskRuleIdCollision,
        )
    };
    if rules
        .iter()
        .any(|r| r.profile_id == Some(body.profile_id) && r.forked_from.as_deref() == Some(origin.line()))
    {
        return Err(already());
    }
    let copy = ToolRule {
        id: uuid::Uuid::new_v4().to_string(),
        is_builtin: false,
        profile_id: Some(body.profile_id),
        forked_from: Some(origin.line().to_string()),
        origin_id: None,
        ..origin.clone()
    };
    let seq = next_rule_seq(&mut tx, tenant_id).await?;
    // The once-per-profile index decides between two requests at the same time
    // (`insert_rule` answers its 23505 as the same 409).
    let created = insert_rule(&mut tx, tenant_id, &copy, seq).await?.ok_or_else(already)?;
    reorder_rule(&mut tx, tenant_id, &created.id, &RulePlace::After(id)).await?;
    tx.commit().await.map_err(|e| {
        tracing::error!("commit tool_rules tx: {e}");
        ApiError::internal("failed to store the rule's copy")
    })?;
    audit_sink.record(None::<&ToolRule>, Some(&created));
    Ok((StatusCode::CREATED, Json(created)))
}

#[utoipa::path(
    patch,
    path = "/tool-rules/{id}",
    tag = "Tool Rules",
    params(("id" = String, Path, description = "Rule id")),
    request_body = UpdateToolRule,
    responses(
        (status = 200, description = "Rule updated", body = ToolRule),
        (status = 400, description = "Validation failed", body = ApiErrorResponse),
        (status = 404, description = "Rule not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_tool_rule(
    mut db: TenantConn,
    Path(id): Path<String>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<UpdateToolRule>,
) -> Result<Json<ToolRule>, ApiError> {
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("begin tool_rules tx: {e}");
        ApiError::internal("failed to begin tool risk rule update")
    })?;
    let mut rules = load_rules(&mut tx, tenant_id).await?;
    let pos = rules
        .iter()
        .position(|r| r.id == id)
        .ok_or_else(|| {
            ApiError::not_found("rule not found", ApiErrorCode::ToolRiskRuleNotFound)
        })?;

    let before_rule = rules[pos].clone();
    let rule = &mut rules[pos];
    let mut content_changed = false;

    if let Some(title) = body.title {
        if rule.title != title {
            content_changed = true;
        }
        rule.title = title;
    }
    if let Some(description) = body.description {
        if rule.description != description {
            content_changed = true;
        }
        rule.description = description;
    }
    if let Some(risk_val) = body.risk {
        if rule.risk != risk_val {
            content_changed = true;
        }
        rule.risk = risk_val;
    }
    if let Some(phase) = body.phase {
        if rule.phase != phase {
            content_changed = true;
        }
        rule.phase = phase;
    }
    if let Some(scope) = body.scope {
        if rule.scope != scope {
            content_changed = true;
        }
        rule.scope = scope;
    }
    if let Some(conditions) = body.conditions {
        content_changed = true;
        rule.conditions = conditions;
    }
    let writes_action = body.action.is_some();
    if let Some(action) = body.action {
        content_changed = true;
        rule.action = action;
    }
    if let Some(priority) = body.priority {
        if rule.priority != priority {
            content_changed = true;
        }
        rule.priority = priority;
    }
    if let Some(model_filter) = body.model_filter {
        // model_filter: Option<Option<String>> — outer Some means "field present
        // in payload", inner controls clear-vs-set semantics.
        if rule.model_filter != model_filter {
            content_changed = true;
        }
        rule.model_filter = model_filter;
    }
    if let Some(app_filter) = body.app_filter {
        if rule.app_filter != app_filter {
            content_changed = true;
        }
        rule.app_filter = app_filter;
    }
    if let Some(mcp_server_filter) = body.mcp_server_filter {
        if rule.mcp_server_filter != mcp_server_filter {
            content_changed = true;
        }
        rule.mcp_server_filter = mcp_server_filter;
    }
    if let Some(a2a_agent_filter) = body.a2a_agent_filter {
        if rule.a2a_agent_filter != a2a_agent_filter {
            content_changed = true;
        }
        rule.a2a_agent_filter = a2a_agent_filter;
    }
    if let Some(outside_sandbox_only) = body.outside_sandbox_only {
        if rule.outside_sandbox_only != outside_sandbox_only {
            content_changed = true;
        }
        rule.outside_sandbox_only = outside_sandbox_only;
    }
    if let Some(enabled) = body.enabled {
        // Toggling enabled alone does NOT promote a builtin to custom —
        // operators may want to disable a builtin without "owning" it.
        rule.enabled = enabled;
    }
    if let Some(framework_refs) = body.framework_refs {
        content_changed = true;
        rule.framework_refs = framework_refs;
    }
    // Any content change flips `is_builtin` so seed-sync doesn't overwrite
    // the operator's edits on restart.
    if content_changed && rule.is_builtin {
        rule.is_builtin = false;
    }

    map_validate(tool_rules::validate(rule))?;
    let updated = rule.clone();

    // Single-row content write, then (if requested) a single-row seq reorder —
    // both inside one tx so a mid-sequence failure rolls back together.
    write_rule(&mut tx, tenant_id, &updated, writes_action).await?;
    if let Some(place) = &body.place {
        reorder_rule(&mut tx, tenant_id, &id, place).await?;
    }
    tx.commit().await.map_err(|e| {
        tracing::error!("commit tool_rules tx: {e}");
        ApiError::internal("failed to commit tool risk rule update")
    })?;

    audit_sink.record(Some(&before_rule), Some(&updated));

    Ok(Json(updated))
}

#[utoipa::path(
    delete,
    path = "/tool-rules/{id}",
    tag = "Tool Rules",
    params(("id" = String, Path, description = "Rule id")),
    responses(
        (status = 200, description = "Rule deleted", body = ActionResponse),
        (status = 404, description = "Rule not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_tool_rule(
    mut db: TenantConn,
    Path(id): Path<String>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    let conn = db.conn();
    let removed = load_rules(conn, tenant_id)
        .await?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| {
            ApiError::not_found("rule not found", ApiErrorCode::ToolRiskRuleNotFound)
        })?;

    // A rule that came from the seed — edited or not — becomes a `suppressed`
    // row so seed-sync won't resurrect it on restart; a user rule is removed
    // outright. The row decides, in the one statement that acts on it — no
    // whole-collection rewrite, no tombstone side-list.
    let acted: i64 = sqlx::query_scalar(
        "WITH hidden AS ( \
           UPDATE tool_policy_rules SET suppressed = true, updated_at = now() \
           WHERE tenant_id = $1 AND rule_id = $2 AND NOT suppressed AND seeded \
           RETURNING 1), \
         removed AS ( \
           DELETE FROM tool_policy_rules \
           WHERE tenant_id = $1 AND rule_id = $2 AND NOT suppressed AND NOT seeded \
           RETURNING 1) \
         SELECT (SELECT count(*) FROM hidden) + (SELECT count(*) FROM removed)",
    )
    .bind(tenant_id.as_uuid())
    .bind(&id)
    .fetch_one(conn)
    .await
    .map_err(|e| {
        tracing::error!("delete tool rule: {e}");
        ApiError::internal("failed to delete tool risk rule")
    })?;
    // A concurrent delete got there first.
    if acted == 0 {
        return Err(ApiError::not_found("rule not found", ApiErrorCode::ToolRiskRuleNotFound));
    }

    audit_sink.record(Some(&removed), None::<&ToolRule>);
    Ok(Json(ActionResponse::ok()))
}

#[utoipa::path(
    post,
    path = "/tool-rules/actions/reset",
    tag = "Tool Rules",
    responses(
        (status = 200, description = "Builtins restored", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn reset_tool_rules(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    let loader = crate::seed_loader::SeedLoader::new();
    let seed_rules = loader.load_tool_rules();

    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("begin tool_rules tx: {e}");
        ApiError::internal("failed to begin tool risk rule reset")
    })?;

    // Builtins live on the Default tool profile (the shared base) — stamp it.
    let default_tool_id = super::profiles::default_profile_id(
        &mut tx,
        tenant_id,
        streamscope_core::config::ProfileKind::Tools,
    )
    .await?
    .ok_or_else(|| {
        tracing::error!(%tenant_id, "reset tool rules: no default tool profile");
        ApiError::internal("failed to reset tool risk rules")
    })?;

    // Deleted rules the seed still ships — un-suppressed by the restore below;
    // count them for the impact summary.
    let seed_ids: Vec<&String> = crate::seed_loader::builtin_tool_rule_ids().iter().collect();
    let cleared_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tool_policy_rules WHERE tenant_id = $1 AND suppressed AND rule_id = ANY($2)",
    )
    .bind(tenant_id.as_uuid())
    .bind(&seed_ids)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("count suppressed builtins: {e}");
        ApiError::internal("failed to reset tool risk rules")
    })?;

    leave_copies(&mut tx, tenant_id, default_tool_id, &seed_ids).await?;
    // The Default's own version of a shipped rule is an edit of it, and goes with the
    // others: with the shipped rule back, the Default would run both.
    sqlx::query("DELETE FROM tool_policy_rules WHERE tenant_id = $1 AND profile_id = $2 AND origin_id = ANY($3)")
        .bind(tenant_id.as_uuid())
        .bind(default_tool_id.uuid())
        .bind(&seed_ids)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("remove the edited copies of the shipped rules: {e}");
            ApiError::internal("failed to reset tool risk rules")
        })?;

    // Restore every builtin to pristine seed state — content, `enabled`, Default
    // profile scope (the shared base), `is_builtin`, and un-suppressed — forced
    // over any prior operator edit. This is the one path that reclaims a
    // user-edited builtin (unlike seed-sync, which leaves `is_builtin=false` rows alone).
    let mut restored_count = 0usize;
    let mut seq: i64 = 0;
    for seed in &seed_rules {
        let rule: ToolRule = match serde_json::from_value(seed.clone()) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(
                    seed_id = ?seed.get("id").and_then(|v| v.as_str()),
                    error = %e,
                    "failed to deserialize builtin seed rule during reset — skipping"
                );
                continue;
            }
        };
        sqlx::query(
            "INSERT INTO tool_policy_rules \
               (tenant_id, rule_id, profile_id, seq, title, description, risk, phase, scope, \
                conditions, action, priority, model_filter, app_filter, mcp_server_filter, \
                a2a_agent_filter, enabled, framework_refs, forked_from, is_builtin, suppressed, outside_sandbox_only) \
             VALUES ($1,$2,$16,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$17,true,$15,NULL,true,false,$18) \
             ON CONFLICT (tenant_id, rule_id) DO UPDATE SET \
                profile_id = $16, seq = EXCLUDED.seq, title = EXCLUDED.title, \
                description = EXCLUDED.description, risk = EXCLUDED.risk, phase = EXCLUDED.phase, \
                scope = EXCLUDED.scope, conditions = EXCLUDED.conditions, action = EXCLUDED.action, \
                priority = EXCLUDED.priority, model_filter = EXCLUDED.model_filter, \
                app_filter = EXCLUDED.app_filter, mcp_server_filter = EXCLUDED.mcp_server_filter, \
                a2a_agent_filter = EXCLUDED.a2a_agent_filter, outside_sandbox_only = EXCLUDED.outside_sandbox_only, \
                enabled = true, framework_refs = EXCLUDED.framework_refs, forked_from = NULL, \
                is_builtin = true, suppressed = false, updated_at = now()",
        )
        .bind(tenant_id.as_uuid())
        .bind(&rule.id)
        .bind(seq)
        .bind(rule.title.as_deref())
        .bind(rule.description.as_deref())
        .bind(&rule.risk)
        .bind(enum_str(&rule.phase))
        .bind(enum_str(&rule.scope))
        .bind(serde_json::to_value(&rule.conditions).unwrap_or_else(|_| serde_json::json!([])))
        .bind(serde_json::to_value(&rule.action).unwrap_or_default())
        .bind(rule.priority)
        .bind(rule.model_filter.as_deref())
        .bind(rule.app_filter.as_deref())
        .bind(rule.mcp_server_filter.as_deref())
        .bind(&rule.framework_refs)
        .bind(default_tool_id.uuid())
        .bind(rule.a2a_agent_filter.as_deref())
        .bind(rule.outside_sandbox_only)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("restore builtin tool rule '{}': {e}", rule.id);
            ApiError::internal("failed to reset tool risk rules")
        })?;
        seq += SEQ_STEP;
        restored_count += 1;
    }

    // Keep restored builtins ordered strictly before user rules (first-match-wins
    // is load-bearing — a reset must not let a user rule reordered to a low `seq`
    // interleave ahead of a builtin). Push every user rule's `seq` above the
    // highest builtin `seq` (`seq` here is one step past the last builtin),
    // preserving their relative order. A ready-made profile inherits nothing
    // from the Default: moving only its edited rules would put an edited block
    // after the classifications it must run before.
    sqlx::query(
        "UPDATE tool_policy_rules r SET seq = seq + $2 WHERE tenant_id = $1 AND NOT is_builtin \
           AND NOT EXISTS (SELECT 1 FROM seeded_profiles s \
                WHERE s.tenant_id = r.tenant_id AND s.profile_id = r.profile_id)",
    )
    .bind(tenant_id.as_uuid())
    .bind(seq)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("reorder user tool rules on reset: {e}");
        ApiError::internal("failed to reset tool risk rules")
    })?;

    // User rules (is_builtin = false) keep their content; count them for the impact.
    let preserved_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tool_policy_rules WHERE tenant_id = $1 AND NOT is_builtin AND NOT suppressed",
    )
    .bind(tenant_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("count preserved tool rules: {e}");
        ApiError::internal("failed to reset tool risk rules")
    })?;
    let preserved_count = preserved_count as usize;
    let cleared_count = cleared_count as usize;

    tx.commit().await.map_err(|e| {
        tracing::error!("commit tool_rules tx: {e}");
        ApiError::internal("failed to commit tool risk rule reset")
    })?;

    let impact = ResetImpact {
        builtins_restored: restored_count,
        custom_preserved: preserved_count,
        deleted_builtins_cleared: cleared_count,
    };
    // Bulk reset — record a summary rather than a per-rule diff.
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({
            "action": "reset_to_builtins",
            "builtins_restored": restored_count,
            "custom_preserved": preserved_count,
            "deleted_builtins_cleared": cleared_count,
        }),
    );
    Ok(Json(
        ActionResponse::ok()
            .with_message(format!(
                "restored {restored_count} builtins, preserved {preserved_count} custom"
            ))
            .with_impact(impact),
    ))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityFrameworksResponse {
    pub frameworks: Vec<crate::seed_loader::SecurityFramework>,
}

#[utoipa::path(
    get,
    path = "/security-frameworks",
    tag = "Tool Rules",
    responses(
        (status = 200, description = "Security framework knowledge pack", body = SecurityFrameworksResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_security_frameworks(
    _db: TenantConn,
) -> Result<Json<SecurityFrameworksResponse>, ApiError> {
    Ok(Json(SecurityFrameworksResponse {
        frameworks: crate::seed_loader::load_security_frameworks().to_vec(),
    }))
}

/// One entry of the detector registry, as the rule editor renders it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ToolRuleDetector {
    /// Wire value for a condition's `value` when `op` is `detector`.
    pub name: String,
    /// Operator-facing name for the option list.
    pub label: String,
    /// One line describing what the detector recognises.
    pub summary: String,
}

/// What a rule can be made of. Owned by the engine, so what is added to it
/// reaches the editor as it is.
#[derive(Debug, Serialize, ToSchema)]
pub struct ToolRuleChoices {
    /// Each phase and scope a rule can have, with its actions and targets.
    pub places: Vec<tool_rules::RuleChoices>,
    /// The values of a `detector` condition.
    pub detectors: Vec<ToolRuleDetector>,
}

#[utoipa::path(
    get,
    path = "/tool-rule-choices",
    tag = "Tool Rules",
    responses(
        (status = 200, description = "What a rule can be made of", body = ToolRuleChoices),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn tool_rule_choices(_db: TenantConn) -> Result<Json<ToolRuleChoices>, ApiError> {
    Ok(Json(ToolRuleChoices {
        places: tool_rules::rule_choices(),
        detectors: streamscope_core::config::tool_rules_detectors::DETECTORS
            .iter()
            .map(|d| ToolRuleDetector {
                name: d.name.to_string(),
                label: d.label.to_string(),
                summary: d.summary.to_string(),
            })
            .collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/tool-rules/actions/test",
    tag = "Tool Rules",
    request_body = TestToolRule,
    responses(
        (status = 200, description = "Match results", body = TestToolRuleResponse),
        (status = 400, description = "Invalid pattern or regex", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_tool_rule(
    mut db: TenantConn,
    Json(body): Json<TestToolRule>,
) -> Result<Json<TestToolRuleResponse>, ApiError> {
    let draft_id = body.rule.id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let rule = body.rule.into_rule(draft_id, None);
    map_validate(tool_rules::validate(&rule))?;
    let model = body.sample_model.as_deref();
    let sample_args = body.sample_args.as_ref();
    // Load the tenant's field profile registry so `any_arg` and
    // `arg.<field>` previews resolve through the same canonical-field path
    // they would in production. Without this the sandbox can't show any
    // matches for cross-field rules.
    let field_profiles =
        crate::routes::analytics::load_field_profiles(&mut *db.conn()).await;
    let mcp_names = crate::routes::analytics::load_mcp_tool_names(&mut *db.conn()).await;

    let mut matches = Vec::with_capacity(body.sample_tool_names.len());
    for name in &body.sample_tool_names {
        // The sandbox uses the wire-name as a direct stand-in for `tool_id`
        // so operators can test rules against named samples without having
        // to declare a profile first. Real evaluation always resolves
        // tool_id from the field-profile registry.
        let call = streamscope_core::config::tool_names::resolve_tool_call(
            name,
            sample_args,
            None,
            Some(&mcp_names),
            Some(&field_profiles),
        );
        let streamscope_core::config::tool_names::ToolName { local: effective_name, mcp_server, .. } = call.tool;
        let synthetic_tool_id = effective_name.to_string();
        let hit = match (rule.phase, rule.scope) {
            (Phase::Response, Scope::ToolCalls) => {
                let resolver = tool_rules::ToolCallResolver {
                    name: effective_name,
                    arguments: call.arguments.as_deref(),
                    field_profiles: Some(&field_profiles),
                    app_id: None,
                    mcp_server,
                    tool_id: Some(&synthetic_tool_id),
                };
                // A shell call that only applies a patch also meets a block
                // rule on the patch tool, as it does in enforcement.
                tool_rules::evaluate(&rule, &resolver)
                    || tool_rules::patch_block(&[&rule], &resolver).is_some()
            }
            (Phase::Request, Scope::ToolDefinitions) => {
                let resolver = tool_rules::ToolDefinitionResolver {
                    tool_id: Some(&synthetic_tool_id),
                };
                tool_rules::evaluate(&rule, &resolver)
            }
            (Phase::Request, Scope::ToolResults) => {
                let resolver = tool_rules::ToolResultResolver {
                    name: effective_name,
                    arguments: call.arguments.as_deref(),
                    content: body.sample_content.as_deref().unwrap_or(""),
                    field_profiles: Some(&field_profiles),
                    app_id: None,
                    mcp_server,
                    tool_id: Some(&synthetic_tool_id),
                };
                tool_rules::evaluate(&rule, &resolver)
            }
            // Other (phase, scope) combos are rejected by validate() above —
            // any survivor here is a future-shape we haven't taught the
            // sandbox about yet. Default to no match.
            _ => false,
        };
        // Honour model_filter — extract_for would otherwise filter the rule
        // out at scope-extraction time; the sandbox runs the rule directly
        // so we replicate the check here.
        let model_ok = match (&rule.model_filter, model) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(filter), Some(m)) => tool_rules::matches_glob(m, filter),
        };
        // The server filter, tested per tool as enforcement tests it.
        let server_ok = tool_rules::applies_to_server(&rule, mcp_server);
        let matched = hit && model_ok && server_ok;
        let reason = if matched {
            "all conditions matched".to_string()
        } else if !model_ok {
            "model_filter excluded the sample".to_string()
        } else if hit && !server_ok {
            "mcp_server_filter excluded the sample".to_string()
        } else {
            "one or more conditions did not match".to_string()
        };
        matches.push(TestMatch {
            tool_name: name.clone(),
            matched,
            reason,
        });
    }

    Ok(Json(TestToolRuleResponse { matches }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The name the API gives a unit variant: `ToolCalls` → `tool_calls`.
fn wire_name(variant: &impl std::fmt::Debug) -> String {
    let mut name = String::new();
    for c in format!("{variant:?}").chars() {
        if c.is_ascii_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(c.to_ascii_lowercase());
    }
    name
}

/// Map a `tool_rules::ValidationError` into a typed `ApiError` so the admin UI can
/// branch on `error.code` instead of parsing the message.
fn map_validate(result: Result<(), ValidationError>) -> Result<(), ApiError> {
    match result {
        Ok(()) => Ok(()),
        Err(ValidationError::ScopeForbidsAction { phase, scope, action }) => {
            Err(ApiError::bad_request(format!(
                "the action {} cannot be used in the phase {} with the scope {}",
                wire_name(&action),
                wire_name(&phase),
                wire_name(&scope)
            ))
            .code(ApiErrorCode::ToolRiskRuleScopeInvalid))
        }
        Err(ValidationError::InvalidTarget { target, scope }) => {
            Err(ApiError::bad_request(format!(
                "the target `{target}` cannot be used with the scope {}",
                wire_name(&scope)
            ))
            .code(ApiErrorCode::ToolRiskRuleTargetInvalid))
        }
        Err(ValidationError::InvalidRegex { which, error }) => Err(ApiError::bad_request(
            format!("the regex in {which} is not valid: {error}"),
        )
        .code(ApiErrorCode::ToolRiskRuleRegexInvalid)),
        Err(ValidationError::InvalidRiskLevel { value }) => {
            Err(ApiError::bad_request(format!(
                "risk must be safe, caution, danger or unknown, not {value:?}"
            ))
            .code(ApiErrorCode::ToolRiskRuleRiskInvalid))
        }
        Err(ValidationError::InvalidArrayValue) => Err(ApiError::bad_request(
            "the value of a condition with contains_any or in must be a list with at least one text",
        )
        .code(ApiErrorCode::ValidationFailed)),
        Err(ValidationError::InvalidScalarValue { target, op }) => Err(ApiError::bad_request(
            format!("the condition on `{target}` with {} needs a text as its value", wire_name(&op)),
        )
        .code(ApiErrorCode::ValidationFailed)),
        Err(ValidationError::InvalidOpForTarget { target, op }) => Err(ApiError::bad_request(
            format!(
                "{} cannot be used with the target `{target}`. `tool_id`, `resource_id` and \
                 `prompt_id` take only `equals` or `in`; no other target takes these two, except `argv`",
                wire_name(&op)
            ),
        )
        .code(ApiErrorCode::ToolRiskRuleTargetInvalid)),
        Err(ValidationError::InvalidModelFilter) => Err(ApiError::bad_request(
            "model_filter must be a glob or null: with an empty text, the rule would never match",
        )
        .code(ApiErrorCode::ValidationFailed)),
        Err(ValidationError::InvalidAppFilter) => Err(ApiError::bad_request(
            "app_filter must be a glob or null: with an empty text, the rule would never match",
        )
        .code(ApiErrorCode::ValidationFailed)),
        Err(ValidationError::InvalidMcpServerFilter) => Err(ApiError::bad_request(
            "mcp_server_filter must be a glob or null: with an empty text, the rule would never match",
        )
        .code(ApiErrorCode::ValidationFailed)),
        Err(ValidationError::InvalidA2aAgentFilter) => Err(ApiError::bad_request(
            "a2a_agent_filter must be a glob or null: with an empty text, the rule would never match",
        )
        .code(ApiErrorCode::ValidationFailed)),
        Err(ValidationError::NeedleCarriesFormSeparator { target }) => {
            Err(ApiError::bad_request(format!(
                "the value of the condition on `{target}` contains a NUL character, so the rule \
                 would never match: remove it"
            ))
            .code(ApiErrorCode::ValidationFailed))
        }
        Err(ValidationError::UnknownDetector { name }) => Err(ApiError::bad_request(format!(
            "no detector named {name:?} — pick one of: {}",
            streamscope_core::config::tool_rules_detectors::detector_names().join(", ")
        ))
        .code(ApiErrorCode::ValidationFailed)),
        Err(ValidationError::OutsideSandboxOnlyNeedsBlock { action }) => Err(ApiError::bad_request(format!(
            "outside_sandbox_only can be used only on a rule that blocks, not on one with the action {}",
            wire_name(&action)
        ))
        .code(ApiErrorCode::ToolRiskRuleActionInvalid)),
        Err(ValidationError::AskTakesNoFilter { filter }) => Err(ApiError::bad_request(format!(
            "a rule that asks cannot have {filter}: an MCP call does not say it, so the user would not be asked"
        ))
        .code(ApiErrorCode::ToolRiskRuleActionInvalid)),
        Err(ValidationError::AmbiguousReplaceAction) => Err(ApiError::bad_request(
            "a Replace action needs at least one of `regex`, `with` or `drop: true`",
        )
        .code(ApiErrorCode::ToolRiskRuleActionInvalid)),
    }
}

/// One stored tool-policy rule, as read from `tool_policy_rules`. `phase`/`scope`
/// are their snake_case serde strings; `conditions`/`action` are JSONB;
/// `framework_refs` is a `TEXT[]`; the rest are scalar columns.
#[derive(sqlx::FromRow)]
struct RuleRow {
    rule_id: String,
    profile_id: Option<uuid::Uuid>,
    title: Option<String>,
    description: Option<String>,
    risk: String,
    phase: String,
    scope: String,
    conditions: serde_json::Value,
    action: serde_json::Value,
    priority: i32,
    model_filter: Option<String>,
    app_filter: Option<String>,
    mcp_server_filter: Option<String>,
    a2a_agent_filter: Option<String>,
    outside_sandbox_only: bool,
    enabled: bool,
    framework_refs: Vec<String>,
    forked_from: Option<String>,
    origin_id: Option<String>,
    is_builtin: bool,
}

impl RuleRow {
    /// Reconstruct the wire [`ToolRule`]. A row whose `phase`/`scope`/`action`/
    /// `conditions` fails to parse is dropped by the caller — a single malformed
    /// row can't take the whole policy surface offline (mirrors the old
    /// per-entry blob decode).
    fn into_rule(self) -> Result<ToolRule, serde_json::Error> {
        Ok(ToolRule {
            id: self.rule_id,
            title: self.title,
            description: self.description,
            risk: self.risk,
            phase: serde_json::from_value(serde_json::Value::String(self.phase))?,
            scope: serde_json::from_value(serde_json::Value::String(self.scope))?,
            conditions: serde_json::from_value(self.conditions)?,
            action: streamscope_core::config::tool_rules::stored_action(self.action)?,
            priority: self.priority,
            model_filter: self.model_filter,
            app_filter: self.app_filter,
            mcp_server_filter: self.mcp_server_filter,
            a2a_agent_filter: self.a2a_agent_filter,
            outside_sandbox_only: self.outside_sandbox_only,
            enabled: self.enabled,
            framework_refs: self.framework_refs,
            is_builtin: self.is_builtin,
            profile_id: self.profile_id,
            forked_from: self.forked_from,
            origin_id: self.origin_id,
        })
    }
}

/// Column list shared by every `tool_policy_rules` read (kept in sync with
/// [`RuleRow`]).
const RULE_COLUMNS: &str = "rule_id, profile_id, title, description, risk, phase, scope, \
    conditions, action, priority, model_filter, app_filter, mcp_server_filter, \
    a2a_agent_filter, outside_sandbox_only, enabled, framework_refs, forked_from, origin_id, is_builtin";

/// Gap between adjacent `seq` values so a reorder usually lands at the midpoint
/// of two neighbours with a single-row update (no renumber). Seed-sync spaces
/// builtins by this step too (`seed_scripts`).
pub(crate) const SEQ_STEP: i64 = 1024;

/// Serialize a [`Phase`]/[`Scope`]/enum to its snake_case wire string for a TEXT
/// column.
fn enum_str<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Load this tenant's visible (non-suppressed) tool-policy rules in evaluation
/// order (`seq`, then `id` as a deterministic tiebreaker). A copy has the `seq` of its
/// original and comes after it: a reader of every profile's rules takes the first match. Rows that fail to
/// decode are logged and skipped.
pub(crate) async fn load_rules(
    conn: &mut Scoped,
    tenant_id: TenantId,
) -> Result<Vec<ToolRule>, ApiError> {
    let sql = format!(
        "SELECT {RULE_COLUMNS} FROM tool_policy_rules \
         WHERE tenant_id = $1 AND NOT suppressed ORDER BY seq, origin_id IS NOT NULL, id"
    );
    let rows = sqlx::query_as::<_, RuleRow>(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id.as_uuid())
        .fetch_all(conn)
        .await
        .map_err(|e| {
            tracing::error!("load tool_rules: {e}");
            ApiError::internal("failed to load tool risk rules")
        })?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let id = row.rule_id.clone();
            row.into_rule()
                .map_err(|e| {
                    tracing::warn!(rule_id = %id, error = %e, "dropping malformed tool risk rule");
                })
                .ok()
        })
        .collect())
}

/// Read this tenant's visible (non-suppressed) rules via an **RLS-scoped**
/// executor — the connection's `app.tenant_id` GUC confines the read, so no
/// explicit tenant bind (the classifier/inventory readers already hold such a
/// handle). Keep the column list in sync with [`RULE_COLUMNS`] / [`RuleRow`].
///
/// The shipped rules of a ready-made profile are left out. These readers match a call against every rule at once, whatever its
/// workspace: such a profile's classifications are copies of the Default's, and
/// its blocks would describe calls of workspaces that never chose it. A call it
/// did block carries its own record. A rule an administrator added there or
/// changed is read like one on any profile of theirs.
pub(crate) async fn load_rules_rls(executor: &mut Scoped) -> Result<Vec<ToolRule>, sqlx::Error> {
    let rows = sqlx::query_as::<_, RuleRow>(
        "SELECT rule_id, profile_id, title, description, risk, phase, scope, conditions, action, \
                priority, model_filter, app_filter, mcp_server_filter, a2a_agent_filter, \
                outside_sandbox_only, enabled, framework_refs, forked_from, origin_id, is_builtin \
         FROM tool_policy_rules r WHERE NOT suppressed \
           AND NOT (r.is_builtin AND EXISTS (SELECT 1 FROM seeded_profiles s \
                           WHERE s.tenant_id = r.tenant_id AND s.profile_id = r.profile_id)) \
         ORDER BY seq, origin_id IS NOT NULL, id",
    )
    .fetch_all(executor)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let id = r.rule_id.clone();
            r.into_rule()
                .inspect_err(|e| tracing::warn!(rule_id = %id, error = %e, "dropping malformed tool risk rule"))
                .ok()
        })
        .collect())
}

/// Next append `seq` for a new rule (highest existing + one gap step). A fresh
/// tenant starts at 0.
async fn next_rule_seq(
    conn: &mut Scoped,
    tenant_id: TenantId,
) -> Result<i64, ApiError> {
    let max: Option<i64> =
        sqlx::query_scalar("SELECT MAX(seq)::bigint FROM tool_policy_rules WHERE tenant_id = $1")
            .bind(tenant_id.as_uuid())
            .fetch_one(conn)
            .await
            .map_err(|e| {
                tracing::error!("next tool rule seq: {e}");
                ApiError::internal("failed to allocate tool rule order")
            })?;
    Ok(max.map(|m| m + SEQ_STEP).unwrap_or(0))
}

/// Insert a new rule. Returns the inserted row's effective `ToolRule`, or `None`
/// when the id is taken, by a removed built-in too: its row stays what it is, since
/// `forked_from` and `origin_id` name it and the seed finds it.
async fn insert_rule(
    conn: &mut Scoped,
    tenant_id: TenantId,
    rule: &ToolRule,
    seq: i64,
) -> Result<Option<ToolRule>, ApiError> {
    let sql = format!(
        "INSERT INTO tool_policy_rules \
           (tenant_id, rule_id, profile_id, seq, title, description, risk, phase, scope, \
            conditions, action, priority, model_filter, app_filter, mcp_server_filter, \
            a2a_agent_filter, enabled, framework_refs, forked_from, is_builtin, suppressed, outside_sandbox_only) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$19,$16,$17,$18,false,false,$20) \
         ON CONFLICT (tenant_id, rule_id) DO NOTHING \
         RETURNING {RULE_COLUMNS}"
    );
    let row = sqlx::query_as::<_, RuleRow>(sqlx::AssertSqlSafe(&*sql))
    .bind(tenant_id.as_uuid())
    .bind(&rule.id)
    .bind(rule.profile_id)
    .bind(seq)
    .bind(rule.title.as_deref())
    .bind(rule.description.as_deref())
    .bind(&rule.risk)
    .bind(enum_str(&rule.phase))
    .bind(enum_str(&rule.scope))
    .bind(serde_json::to_value(&rule.conditions).unwrap_or_else(|_| serde_json::json!([])))
    .bind(serde_json::to_value(&rule.action).unwrap_or_default())
    .bind(rule.priority)
    .bind(rule.model_filter.as_deref())
    .bind(rule.app_filter.as_deref())
    .bind(rule.mcp_server_filter.as_deref())
    .bind(rule.enabled)
    .bind(&rule.framework_refs)
    .bind(rule.forked_from.as_deref())
    .bind(rule.a2a_agent_filter.as_deref())
    .bind(rule.outside_sandbox_only)
    .fetch_optional(conn)
    .await
    .map_err(|e| {
        // The (tenant_id, rule_id) conflict is absorbed by ON CONFLICT; a 23505
        // here is the once-per-profile fork partial-unique index racing past the
        // Rust pre-check (no lock) — surface it as the typed 409.
        if is_unique_violation(&e) {
            ApiError::conflict("this shared rule is already customized in this profile", ApiErrorCode::ToolRiskRuleIdCollision)
        } else {
            tracing::error!("insert tool rule: {e}");
            ApiError::internal("failed to create tool risk rule")
        }
    })?;
    row.map(RuleRow::into_rule)
        .transpose()
        .map_err(|e| {
            tracing::error!("decode inserted tool rule: {e}");
            ApiError::internal("failed to create tool risk rule")
        })
}

/// The builtin upsert for `tool_policy_rules`: it rewrites only a builtin the
/// user has not edited or suppressed, and only when a seeded column differs —
/// the `IS DISTINCT FROM` tuples list exactly the columns `SET` writes (locked
/// by `every_builtin_upsert_compares_exactly_the_columns_it_sets`).
pub(crate) const TOOL_RULE_UPSERT: &str = "INSERT INTO tool_policy_rules \
           (tenant_id, rule_id, profile_id, seq, title, description, risk, phase, scope, \
            conditions, action, priority, model_filter, app_filter, mcp_server_filter, \
            a2a_agent_filter, enabled, framework_refs, forked_from, is_builtin, suppressed, outside_sandbox_only) \
         VALUES ($1,$2,$17,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$18,$15,$16,NULL,true,false,$19) \
         ON CONFLICT (tenant_id, rule_id) DO UPDATE SET \
            title = EXCLUDED.title, description = EXCLUDED.description, risk = EXCLUDED.risk, \
            phase = EXCLUDED.phase, scope = EXCLUDED.scope, conditions = EXCLUDED.conditions, \
            action = EXCLUDED.action, priority = EXCLUDED.priority, \
            model_filter = EXCLUDED.model_filter, app_filter = EXCLUDED.app_filter, \
            mcp_server_filter = EXCLUDED.mcp_server_filter, \
            a2a_agent_filter = EXCLUDED.a2a_agent_filter, outside_sandbox_only = EXCLUDED.outside_sandbox_only, framework_refs = EXCLUDED.framework_refs, \
            updated_at = now() \
         WHERE tool_policy_rules.is_builtin AND NOT tool_policy_rules.suppressed \
           AND (tool_policy_rules.title, tool_policy_rules.description, tool_policy_rules.risk, tool_policy_rules.phase, tool_policy_rules.scope, tool_policy_rules.conditions, tool_policy_rules.action, tool_policy_rules.priority, tool_policy_rules.model_filter, tool_policy_rules.app_filter, tool_policy_rules.mcp_server_filter, tool_policy_rules.a2a_agent_filter, tool_policy_rules.outside_sandbox_only, tool_policy_rules.framework_refs) \
               IS DISTINCT FROM (EXCLUDED.title, EXCLUDED.description, EXCLUDED.risk, EXCLUDED.phase, EXCLUDED.scope, EXCLUDED.conditions, EXCLUDED.action, EXCLUDED.priority, EXCLUDED.model_filter, EXCLUDED.app_filter, EXCLUDED.mcp_server_filter, EXCLUDED.a2a_agent_filter, EXCLUDED.outside_sandbox_only, EXCLUDED.framework_refs)";

/// Seed-sync UPSERT for one builtin rule: insert it on the **Default tool
/// profile** (`default_profile_id` — the shared base; `profile_id` is NOT NULL),
/// `is_builtin`, `enabled`/`seq` per seed, or refresh an existing **pristine**
/// builtin's content. The `WHERE is_builtin AND NOT suppressed` guard makes it a
/// no-op on a user-edited (`is_builtin=false`) or user-deleted (`suppressed`)
/// row — so re-sync never overwrites an edit nor resurrects a deleted builtin.
/// `enabled`, `seq`, and `profile_id` are preserved on refresh (operator-owned:
/// a builtin that another profile holds stays there). Errors propagate to
/// the seed caller (no ApiError in the seed path).
pub(crate) async fn upsert_builtin_rule(
    conn: &mut Scoped,
    tenant_id: TenantId,
    rule: &ToolRule,
    seq: i64,
    default_profile_id: ProfileId,
) -> Result<(), sqlx::Error> {
    sqlx::query(TOOL_RULE_UPSERT)
    .bind(tenant_id.as_uuid())
    .bind(&rule.id)
    .bind(seq)
    .bind(rule.title.as_deref())
    .bind(rule.description.as_deref())
    .bind(&rule.risk)
    .bind(enum_str(&rule.phase))
    .bind(enum_str(&rule.scope))
    .bind(serde_json::to_value(&rule.conditions).unwrap_or_else(|_| serde_json::json!([])))
    .bind(serde_json::to_value(&rule.action).unwrap_or_default())
    .bind(rule.priority)
    .bind(rule.model_filter.as_deref())
    .bind(rule.app_filter.as_deref())
    .bind(rule.mcp_server_filter.as_deref())
    .bind(rule.enabled)
    .bind(&rule.framework_refs)
    .bind(default_profile_id.uuid())
    .bind(rule.a2a_agent_filter.as_deref())
    .bind(rule.outside_sandbox_only)
    .execute(conn)
    .await?;
    Ok(())
}

/// [`upsert_builtin_rule`] for the rules of a ready-made profile, in their order.
pub(crate) async fn upsert_builtin_rules(
    conn: &mut Scoped,
    tenant_id: TenantId,
    rules: &[ToolRule],
    profile_id: ProfileId,
) -> Result<(), sqlx::Error> {
    for (seq, rule) in (0i64..).step_by(SEQ_STEP as usize).zip(rules) {
        upsert_builtin_rule(conn, tenant_id, rule, seq, profile_id).await?;
    }
    Ok(())
}

/// The shipped profile `profile_id` was delivered as, or `None` when it is not
/// one (or is no longer shipped). Unreadable seeds are an error: the caller would
/// take the profile for one an administrator made.
pub(crate) async fn seeded_profile(
    conn: &mut Scoped,
    tenant_id: TenantId,
    profile_id: ProfileId,
) -> Result<Option<streamscope_core::config::tool_profile_seed::ToolProfile>, ApiError> {
    let key: Option<String> =
        sqlx::query_scalar("SELECT seed_key FROM seeded_profiles WHERE tenant_id = $1 AND profile_id = $2")
            .bind(tenant_id.as_uuid())
            .bind(profile_id.uuid())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| {
                tracing::error!("read seeded tool profile: {e}");
                ApiError::internal("failed to read the shipped tool profiles")
            })?;
    let Some(key) = key else { return Ok(None) };
    let profiles = crate::seed_loader::SeedLoader::new()
        .load_tool_profiles()
        .ok_or_else(|| ApiError::internal("failed to read the shipped tool profiles"))?;
    Ok(profiles.into_iter().find(|p| p.key == key))
}

/// Give a ready-made profile its shipped rules back, whatever was edited,
/// deleted or added on it. Returns the count, or `None` when `profile_id` is not
/// one (or is no longer shipped): the caller resets it as any other profile.
pub(crate) async fn reset_seeded_profile(
    conn: &mut Scoped,
    tenant_id: TenantId,
    profile_id: ProfileId,
) -> Result<Option<i64>, ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("reset seeded tool profile: {e}");
        ApiError::internal("failed to seed tool rules")
    };
    let Some(profile) = seeded_profile(conn, tenant_id, profile_id).await? else { return Ok(None) };
    let ids: Vec<&str> = profile.rules.iter().map(|r| r.id.as_str()).collect();
    // By id too: a shipped rule an administrator moved elsewhere comes back. Only
    // a seeded row: a rule of theirs that has the id is not ours to remove.
    sqlx::query(
        "DELETE FROM tool_policy_rules \
         WHERE tenant_id = $1 AND ((rule_id = ANY($3) AND seeded) OR profile_id = $2)",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile_id.uuid())
    .bind(&ids)
    .execute(&mut *conn)
    .await
    .map_err(failed)?;
    upsert_builtin_rules(conn, tenant_id, &profile.rules, profile_id).await.map_err(failed)?;
    Ok(Some(profile.rules.len() as i64))
}

/// What a rule says, and nothing of whose it is or where it stands.
macro_rules! rule_content {
    ($r:literal) => {
        concat!(
            $r, ".title, ", $r, ".description, ", $r, ".risk, ", $r, ".phase, ", $r, ".scope, ", $r, ".conditions, ", $r, ".action, ",
            $r, ".priority, ", $r, ".model_filter, ", $r, ".app_filter, ", $r, ".mcp_server_filter, ", $r, ".a2a_agent_filter, ",
            $r, ".enabled, ", $r, ".framework_refs, ", $r, ".outside_sandbox_only"
        )
    };
}

/// The insert of rules that belong to a profile of the tenant's own: a new id, not
/// shipped. The `SELECT` that follows gives the id, the profile, the place,
/// `forked_from` and `origin_id`, then [`rule_content`].
macro_rules! insert_own_rules {
    () => {
        "INSERT INTO tool_policy_rules (tenant_id, rule_id, profile_id, seq, forked_from, origin_id, is_builtin, suppressed, \
            title, description, risk, phase, scope, conditions, action, priority, model_filter, app_filter, \
            mcp_server_filter, a2a_agent_filter, enabled, framework_refs, outside_sandbox_only) "
    };
}

/// Give a new profile rules of its own, equal to what [`super::profiles::CopiedFrom`]
/// names. A Layered source's own version of a Default's rule stands in for it: a
/// copy built on nothing takes that version alone, and a copy built on the Default
/// keeps it as its version. A rule equal to one the copy inherits is left out: it
/// would run twice. A Standalone copy names the line of each rule. Beside the
/// rules of the Default, an edited copy of one of them is the profile's version of it,
/// and any other rule is of no line. A rule that a Layered profile added is the first of
/// no line: the profile would hold it beside a version of its own copy.
pub(crate) async fn copy_rules(
    conn: &mut Scoped,
    tenant_id: TenantId,
    from: &super::profiles::CopiedFrom,
    dest: ProfileId,
) -> Result<i64, ApiError> {
    let done = sqlx::query(concat!(
        insert_own_rules!(),
        "SELECT r.tenant_id, gen_random_uuid()::text, $3, \
                r.seq, \
                CASE WHEN $4::uuid IS NOT NULL THEN COALESCE(r.forked_from, \
                    (SELECT line.id FROM tool_policy_rules d WHERE d.tenant_id = $1 AND d.profile_id = $4 AND NOT d.suppressed \
                        AND COALESCE(d.origin_id, d.rule_id) = line.id LIMIT 1)) END, \
                CASE WHEN $4::uuid IS NULL THEN COALESCE(r.forked_from, line.id) END, \
                false, false, ",
        rule_content!("r"),
        " FROM tool_policy_rules r \
         JOIN profiles p ON p.tenant_id = r.tenant_id AND p.id = r.profile_id \
         CROSS JOIN LATERAL (SELECT CASE WHEN p.standalone OR p.is_default THEN COALESCE(r.origin_id, r.rule_id) END AS id) line \
         WHERE r.tenant_id = $1 AND r.profile_id = ANY($2) AND NOT r.suppressed \
           AND NOT EXISTS (SELECT 1 FROM tool_policy_rules f \
                WHERE f.tenant_id = $1 AND f.profile_id = ANY($2) AND NOT f.suppressed \
                  AND f.profile_id <> r.profile_id AND f.forked_from = COALESCE(r.origin_id, r.rule_id)) \
           AND NOT EXISTS (SELECT 1 FROM tool_policy_rules d \
                WHERE d.tenant_id = $1 AND d.profile_id = $4 AND NOT d.suppressed AND r.forked_from IS NULL \
                  AND (",
        rule_content!("d"),
        ") IS NOT DISTINCT FROM (",
        rule_content!("r"),
        ") AND NOT EXISTS (SELECT 1 FROM tool_policy_rules f \
                WHERE f.tenant_id = $1 AND f.profile_id = ANY($2) AND NOT f.suppressed AND f.id <> r.id \
                  AND COALESCE(f.forked_from, CASE WHEN p.standalone THEN COALESCE(f.origin_id, f.rule_id) END) \
                    = COALESCE(d.origin_id, d.rule_id)))"
    ))
    .bind(tenant_id.as_uuid())
    .bind(&from.sources)
    .bind(dest.uuid())
    .bind(from.inherits)
    .execute(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("copy tool rules into new profile: {e}");
        ApiError::internal("failed to copy profile rules")
    })?;
    Ok(done.rows_affected() as i64)
}

/// Hand the outgoing Default's rules to the Layered profile taking its place, which
/// ran them: the rows move, so each keeps its id, its place and its link to the
/// seed. The outgoing Default gets copies in their place.
///
/// The promoted profile's own version of a rule becomes a rule of the base, of the
/// same line, so the other profiles' versions stand in for it too. The original goes:
/// one the seed shipped is hidden, never removed, or the next seed sync would put it
/// back beside that version.
pub(crate) async fn move_base(conn: &mut Scoped, tenant_id: TenantId, change: DefaultChange) -> Result<(), ApiError> {
    // Every part of the statement reads the rows as they were before it.
    sqlx::query(concat!(
        "WITH versions AS ( \
           SELECT forked_from AS line FROM tool_policy_rules \
           WHERE tenant_id = $1 AND profile_id = $3 AND forked_from IS NOT NULL AND NOT suppressed), \
         kept AS (",
        insert_own_rules!(),
        "SELECT r.tenant_id, gen_random_uuid()::text, $2, r.seq, NULL, COALESCE(r.origin_id, r.rule_id), false, false, ",
        rule_content!("r"),
        " FROM tool_policy_rules r WHERE r.tenant_id = $1 AND r.profile_id = $2 AND NOT r.suppressed), \
         removed AS ( \
           DELETE FROM tool_policy_rules WHERE tenant_id = $1 AND profile_id = $2 AND NOT seeded \
             AND COALESCE(origin_id, rule_id) IN (SELECT line FROM versions)) \
         UPDATE tool_policy_rules SET \
           profile_id = $3, \
           suppressed = suppressed OR (profile_id = $2 AND COALESCE(origin_id, rule_id) IN (SELECT line FROM versions)), \
           origin_id = COALESCE(forked_from, origin_id), \
           forked_from = NULL \
         WHERE tenant_id = $1 \
           AND ((profile_id = $2 AND (seeded OR COALESCE(origin_id, rule_id) NOT IN (SELECT line FROM versions))) \
             OR (profile_id = $3 AND forked_from IS NOT NULL))"
    ))
    .bind(tenant_id.as_uuid())
    .bind(change.old.uuid())
    .bind(change.new.uuid())
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(promotion_failed)
}

fn promotion_failed(e: sqlx::Error) -> ApiError {
    // The profile being promoted was deleted meanwhile.
    if super::is_foreign_key_violation(&e) {
        return ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound);
    }
    tracing::error!("move the base tool rules: {e}");
    ApiError::internal("failed to set default profile")
}

/// A Standalone profile takes the Default's place as it stands. Where it holds a copy
/// equal to a shipped rule of the outgoing Default, the two rows change places, each
/// taking the other's: both profiles run what they ran, and the shipped rule is on the
/// Default, where a release refreshes it. One that the outgoing Default had hidden
/// takes the place of the copy.
pub(crate) async fn swap_shipped(conn: &mut Scoped, tenant_id: TenantId, change: DefaultChange) -> Result<(), ApiError> {
    sqlx::query(concat!(
        "WITH pairs AS ( \
           SELECT DISTINCT ON (r.id) r.id AS shipped, r.seq AS shipped_seq, r.suppressed AS hidden, c.id AS copy, c.seq AS copy_seq \
           FROM tool_policy_rules r JOIN tool_policy_rules c \
             ON c.tenant_id = r.tenant_id AND c.profile_id = $3 AND c.origin_id = r.rule_id AND NOT c.suppressed AND (",
        rule_content!("c"),
        ") IS NOT DISTINCT FROM (",
        rule_content!("r"),
        ") WHERE r.tenant_id = $1 AND r.profile_id = $2 AND r.seeded AND r.rule_id = ANY($4) \
           ORDER BY r.id, c.seq, c.id), \
         removed AS ( \
           DELETE FROM tool_policy_rules WHERE tenant_id = $1 AND id IN (SELECT copy FROM pairs WHERE hidden)), \
         given AS ( \
           UPDATE tool_policy_rules t SET profile_id = $2, seq = p.shipped_seq FROM pairs p \
           WHERE t.tenant_id = $1 AND t.id = p.copy AND NOT p.hidden) \
         UPDATE tool_policy_rules t SET profile_id = $3, seq = p.copy_seq, suppressed = false FROM pairs p \
         WHERE t.tenant_id = $1 AND t.id = p.shipped"
    ))
    .bind(tenant_id.as_uuid())
    .bind(change.old.uuid())
    .bind(change.new.uuid())
    .bind(shipped_ids())
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(promotion_failed)
}

/// The ids of the rules shipped for the Default, not those of the ready-made profiles.
fn shipped_ids() -> Vec<&'static String> {
    crate::seed_loader::builtin_tool_rule_ids().iter().collect()
}

/// The rules shipped for the Default leave `back.from`, which is about to be emptied or to
/// go: they wait on the Default, `back.to`, hidden. **A shipped rule's row is never lost**, or the
/// next seed sync would put the rule back, running.
pub(crate) async fn return_shipped(conn: &mut Scoped, tenant_id: TenantId, back: FromTo) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE tool_policy_rules SET profile_id = $3, suppressed = true, updated_at = now() \
         WHERE tenant_id = $1 AND profile_id = $2 AND seeded AND rule_id = ANY($4)",
    )
    .bind(tenant_id.as_uuid())
    .bind(back.from.uuid())
    .bind(back.to.uuid())
    .bind(shipped_ids())
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(|e| {
        tracing::error!("return the shipped tool rules to the Default: {e}");
        ApiError::internal("failed to keep the shipped tool rules")
    })
}

/// The shipped rules are about to be written back on the Default: a profile that
/// holds one of them (a Standalone profile took the Default's place, or an
/// administrator moved it) keeps an equal rule of its own, and runs what it ran. A
/// Layered one keeps it as its version of the rule it now inherits. Where it has a rule
/// of that line already, the copy is a rule of its own, of no line.
async fn leave_copies(conn: &mut Scoped, tenant_id: TenantId, default: ProfileId, ids: &[&String]) -> Result<(), ApiError> {
    sqlx::query(concat!(
        insert_own_rules!(),
        "SELECT r.tenant_id, gen_random_uuid()::text, r.profile_id, r.seq, \
                CASE WHEN NOT p.standalone AND NOT line.held THEN r.rule_id END, \
                CASE WHEN p.standalone AND NOT line.held THEN r.rule_id END, false, false, ",
        rule_content!("r"),
        " FROM tool_policy_rules r JOIN profiles p ON p.tenant_id = r.tenant_id AND p.id = r.profile_id \
         CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM tool_policy_rules o \
             WHERE o.tenant_id = $1 AND o.profile_id = r.profile_id AND r.rule_id IN (o.forked_from, o.origin_id)) AS held) line \
         WHERE r.tenant_id = $1 AND r.profile_id <> $2 AND r.rule_id = ANY($3) AND NOT r.suppressed"
    ))
    .bind(tenant_id.as_uuid())
    .bind(default.uuid())
    .bind(ids)
    .execute(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("leave copies of the shipped rules: {e}");
        ApiError::internal("failed to reset the tool rules")
    })?;
    Ok(())
}

/// Replace a profile's own tool rules with a fresh copy of the builtin seed set
/// (the "seed" content adapter — used by reset-to-seed and create-from-seed).
/// `as_default = true` keeps the original `rule_id`s and `is_builtin = true` (the
/// pristine shared base, for resetting the Default profile); `false` mints fresh
/// `rule_id`s and `is_builtin = false` (independent copies, for a Standalone
/// profile — the `(tenant_id, rule_id)` uniqueness forbids reusing the Default's
/// ids). Returns the number of rules written.
pub(crate) async fn seed_rules_onto_profile(
    conn: &mut Scoped,
    tenant_id: TenantId,
    profile_id: ProfileId,
    as_default: bool,
) -> Result<i64, ApiError> {
    let loader = crate::seed_loader::SeedLoader::new();
    let seeds = loader.load_tool_rules();
    // On the Default the shipped rules come back under their own ids, wherever they are.
    let ids: Vec<&String> =
        if as_default { crate::seed_loader::builtin_tool_rule_ids().iter().collect() } else { Vec::new() };
    leave_copies(&mut *conn, tenant_id, profile_id, &ids).await?;
    sqlx::query("DELETE FROM tool_policy_rules WHERE tenant_id = $1 AND (profile_id = $2 OR (rule_id = ANY($3) AND seeded))")
        .bind(tenant_id.as_uuid())
        .bind(profile_id.uuid())
        .bind(&ids)
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("clear rules for seed: {e}");
            ApiError::internal("failed to seed tool rules")
        })?;
    let mut seq: i64 = 0;
    let mut count = 0i64;
    for seed in &seeds {
        let rule: ToolRule = match serde_json::from_value(seed.clone()) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let rule_id = if as_default {
            rule.id.clone()
        } else {
            uuid::Uuid::new_v4().to_string()
        };
        sqlx::query(
            "INSERT INTO tool_policy_rules \
               (tenant_id, rule_id, profile_id, seq, title, description, risk, phase, scope, \
                conditions, action, priority, model_filter, app_filter, mcp_server_filter, \
                a2a_agent_filter, enabled, framework_refs, forked_from, is_builtin, suppressed, outside_sandbox_only, origin_id) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$19,$16,$17,NULL,$18,false,$20,$21)",
        )
        .bind(tenant_id.as_uuid())
        .bind(&rule_id)
        .bind(profile_id.uuid())
        .bind(seq)
        .bind(rule.title.as_deref())
        .bind(rule.description.as_deref())
        .bind(&rule.risk)
        .bind(enum_str(&rule.phase))
        .bind(enum_str(&rule.scope))
        .bind(serde_json::to_value(&rule.conditions).unwrap_or_else(|_| serde_json::json!([])))
        .bind(serde_json::to_value(&rule.action).unwrap_or_default())
        .bind(rule.priority)
        .bind(rule.model_filter.as_deref())
        .bind(rule.app_filter.as_deref())
        .bind(rule.mcp_server_filter.as_deref())
        .bind(rule.enabled)
        .bind(&rule.framework_refs)
        .bind(as_default)
        .bind(rule.a2a_agent_filter.as_deref())
        .bind(rule.outside_sandbox_only)
        .bind((!as_default).then_some(rule.id.as_str()))
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("seed rule onto profile: {e}");
            ApiError::internal("failed to seed tool rules")
        })?;
        seq += SEQ_STEP;
        count += 1;
    }
    Ok(count)
}

/// Overwrite a live rule's content in place (single-row update, addressed by
/// `rule_id`). `is_builtin`/`suppressed`/`seq` are managed separately and not
/// touched here. The profile is not written: an edit read before a promotion
/// would take the rule back from the new Default.
async fn write_rule(
    conn: &mut Scoped,
    tenant_id: TenantId,
    rule: &ToolRule,
    writes_action: bool,
) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE tool_policy_rules SET \
            title = $4, description = $5, risk = $6, phase = $7, scope = $8, \
            conditions = $9, action = CASE WHEN $3 THEN $10 ELSE action END, priority = $11, model_filter = $12, app_filter = $13, \
            mcp_server_filter = $14, a2a_agent_filter = $18, outside_sandbox_only = $19, enabled = $15, \
            framework_refs = $16, is_builtin = $17, updated_at = now() \
         WHERE tenant_id = $1 AND rule_id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(&rule.id)
    .bind(writes_action)
    .bind(rule.title.as_deref())
    .bind(rule.description.as_deref())
    .bind(&rule.risk)
    .bind(enum_str(&rule.phase))
    .bind(enum_str(&rule.scope))
    .bind(serde_json::to_value(&rule.conditions).unwrap_or_else(|_| serde_json::json!([])))
    .bind(serde_json::to_value(&rule.action).unwrap_or_default())
    .bind(rule.priority)
    .bind(rule.model_filter.as_deref())
    .bind(rule.app_filter.as_deref())
    .bind(rule.mcp_server_filter.as_deref())
    .bind(rule.enabled)
    .bind(&rule.framework_refs)
    .bind(rule.is_builtin)
    .bind(rule.a2a_agent_filter.as_deref())
    .bind(rule.outside_sandbox_only)
    .execute(conn)
    .await
    .map_err(|e| {
        tracing::error!("update tool rule: {e}");
        ApiError::internal("failed to update tool risk rule")
    })?;
    Ok(())
}

/// Compute per-rule activity over a time window. Returns a map keyed by
/// `Rule.id`.
///
/// Activity is the union of three sources, each carrying the authoritative
/// `rule_id` written by the proxy at the time the rule fired:
///
/// 1. **Classify** rules — re-run `classify_tool_call` against
///    `response_tool_calls` so unblocked-but-classified calls are credited
///    to their rule (the proxy doesn't persist a per-classify diff).
/// 2. **Block** rules — read `transform_diff.blocked_tools[]` (request-phase)
///    and `transform_diff.response_blocked_tools[]` (response-phase). Blocked
///    response calls are stripped from `response_tool_calls`, so without this
///    source a block-only rule reads "no activity" while the inventory
///    dashboard's `summary.blocked_count` proudly counts the same calls.
/// 3. **Replace** rules on tool_results — read
///    `transform_diff.redacted_tool_results[]`. Same shape: `rule_id` is on
///    each entry, no re-classification needed.
///
/// One classification stream feeds the inventory dashboard; the proxy's
/// authoritative diffs feed block/replace numbers — together they reconcile
/// with `summary.{blocked_count, redacted_count}` by construction, beside the
/// entries of an out-of-band exchange that stopped nothing: a rule's activity
/// counts those as matches, and such a call, kept in its answer, is also read
/// by the classification, which may credit the same rule.
async fn compute_rule_activity(
    conn: &mut Scoped,
    tenant_id: TenantId,
    time: (DateTime<Utc>, DateTime<Utc>),
    app_id: Option<String>,
    workspace_ids: Option<Vec<uuid::Uuid>>,
) -> anyhow::Result<std::collections::HashMap<String, RuleActivity>> {
    let activity = crate::audit_store::tool_activity::rule_activity_rows(
        &mut *conn,
        tenant_id,
        time,
        app_id.as_deref(),
        workspace_ids.as_deref(),
    )
    .await?;

    struct Bucket {
        call_count: i64,
        tools: std::collections::HashSet<String>,
        last_seen: Option<DateTime<Utc>>,
    }
    let mut buckets: std::collections::HashMap<String, Bucket> = std::collections::HashMap::new();
    let bump = |buckets: &mut std::collections::HashMap<String, Bucket>,
                rule_id: String,
                tool_name: Option<String>,
                ts: chrono::DateTime<chrono::Utc>| {
        let bucket = buckets.entry(rule_id).or_insert_with(|| Bucket {
            call_count: 0,
            tools: std::collections::HashSet::new(),
            last_seen: None,
        });
        bucket.call_count += 1;
        if let Some(name) = tool_name
            && !name.is_empty()
        {
            bucket.tools.insert(name);
        }
        bucket.last_seen = Some(match bucket.last_seen {
            Some(prev) if prev >= ts => prev,
            _ => ts,
        });
    };

    // ── Source 1: classify rules via the same path the inventory uses ────
    let risk_rules = crate::routes::analytics::load_risk_rules(&mut *conn).await;
    let field_profiles = crate::routes::analytics::load_field_profiles(&mut *conn).await;
    let mcp_names = crate::routes::analytics::load_mcp_tool_names(&mut *conn).await;

    // Streamed: each turn is classified as it arrives, so what is held is one
    // turn plus the buckets, whatever the window.
    let mut rows = activity.turns.rows(&mut *conn);
    while let Some(row) = rows.try_next().await? {
        let row = &row;
        let Some(proto) = crate::conversation::stored_protocol(&row.api_version, row.request_id) else {
            continue;
        };
        let blocks = streamscope_core::api::domain_request::domain_assistant_content_from_stored(
            proto,
            None,
            row.response_tool_calls.as_ref(),
            None,
        );
        // A call carrying a response-phase block record is credited to the
        // record's rule by source 2, applied or not: its classification is not
        // credited to that same rule again (another rule it classifies under
        // still is). Records are assigned by the conversation view's own rule.
        let records: Vec<streamscope_core::proxy::content::BlockedToolInfo> = row
            .response_blocked_tools
            .clone()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let recorded = crate::conversation::build::stored_call_records(&blocks, &records);
        let mut call = 0usize;
        for block in blocks {
            let streamscope_core::api::domain_request::DomainContentBlock::ToolUse {
                name,
                input,
                input_raw,
                ..
            } = block
            else {
                continue;
            };
            let record = recorded.get(call).copied().flatten();
            call += 1;
            if name.is_empty() {
                continue;
            }
            let arguments = if input.is_null() {
                match input_raw {
                    Some(s) => serde_json::Value::String(s),
                    None => serde_json::Value::Object(serde_json::Map::new()),
                }
            } else {
                input
            };

            let result = tool_rules::classify_tool_call(
                &risk_rules,
                None,
                row.app_id.as_deref(),
                Some(&field_profiles), Some(&mcp_names),
                &name,
                Some(&arguments),
            );
            // Synthetic "unknown" fallbacks have no rule id.
            let Some(rule_id) = result.id else { continue };
            if record.is_some_and(|at| records[at].rule_id == rule_id) {
                continue;
            }
            bump(&mut buckets, rule_id, Some(name.clone()), row.timestamp);
        }
    }
    drop(rows);

    // ── Source 2: block actions — read transform_diff arrays directly ────
    // Bucketed by the `rule_id` every blocked entry persists.
    for row in activity.blocked {
        let Some(rule_id) = row.rule_id else { continue };
        bump(&mut buckets, rule_id, row.tool_name, row.timestamp);
    }

    // ── Source 3: replace actions on tool_results ───────────────────────
    for row in activity.redacted {
        let Some(rule_id) = row.rule_id else { continue };
        bump(&mut buckets, rule_id, row.tool_name, row.timestamp);
    }

    Ok(buckets
        .into_iter()
        .map(|(id, b)| {
            (
                id,
                RuleActivity {
                    call_count_window: b.call_count,
                    tool_count_window: b.tools.len() as i64,
                    last_seen: b.last_seen,
                },
            )
        })
        .collect())
}

/// What a move writes.
#[derive(Debug, PartialEq)]
enum Reorder {
    /// The moved rule alone takes this `seq`, inside its new neighbours' gap.
    Seq(i64),
    /// No room between them: every rule is numbered again, in this order.
    Renumber(Vec<String>),
}

/// The move of `moved` beside the rule `place` names, over the tenant's one
/// order (`rows`: rule id and `seq`, in run order for equal priorities). Every
/// profile's list is a part of that order, so beside a rule here is beside it
/// in each list that shows both. `None`: no such rule, or the rule itself.
fn reorder(rows: &[(String, i64)], moved: &str, place: &RulePlace) -> Option<Reorder> {
    let others: Vec<&(String, i64)> = rows.iter().filter(|(id, _)| id != moved).collect();
    let find = |id: &str| others.iter().position(|(other, _)| other == id);
    let at = match place {
        RulePlace::Before(id) => find(id)?,
        RulePlace::After(id) => find(id)? + 1,
    };
    let lower = at.checked_sub(1).map(|i| others[i].1);
    let upper = others.get(at).map(|(_, seq)| *seq);
    Some(match (lower, upper) {
        (None, None) => Reorder::Seq(0),
        (None, Some(u)) => Reorder::Seq(u - SEQ_STEP),
        (Some(l), None) => Reorder::Seq(l + SEQ_STEP),
        (Some(l), Some(u)) if u - l > 1 => Reorder::Seq(l + (u - l) / 2),
        (Some(_), Some(_)) => {
            let mut order: Vec<String> = others.iter().map(|(id, _)| id.clone()).collect();
            order.insert(at, moved.to_string());
            Reorder::Renumber(order)
        }
    })
}

/// Move a rule in the caller's transaction (see [`reorder`]).
async fn reorder_rule(
    conn: &mut Scoped,
    tenant_id: TenantId,
    moved_id: &str,
    place: &RulePlace,
) -> Result<(), ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("reorder tool rule: {e}");
        ApiError::internal("failed to reorder tool risk rule")
    };
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT rule_id, seq FROM tool_policy_rules WHERE tenant_id = $1 AND NOT suppressed ORDER BY seq, origin_id IS NOT NULL, id",
    )
    .bind(tenant_id.as_uuid())
    .fetch_all(&mut *conn)
    .await
    .map_err(failed)?;
    let (ids, seqs) = match reorder(&rows, moved_id, place) {
        Some(Reorder::Seq(seq)) => (vec![moved_id.to_string()], vec![seq]),
        Some(Reorder::Renumber(order)) => {
            let seqs = (0..order.len() as i64).map(|i| i * SEQ_STEP).collect();
            (order, seqs)
        }
        None => {
            return Err(ApiError::bad_request("place: there is no other rule with this id")
                .code(ApiErrorCode::ToolRiskRuleNotFound));
        }
    };
    sqlx::query(
        "UPDATE tool_policy_rules r SET seq = o.seq, updated_at = now() \
         FROM unnest($2::text[], $3::bigint[]) AS o(rule_id, seq) \
         WHERE r.tenant_id = $1 AND r.rule_id = o.rule_id",
    )
    .bind(tenant_id.as_uuid())
    .bind(&ids)
    .bind(&seqs)
    .execute(conn)
    .await
    .map_err(failed)?;
    Ok(())
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        // Tool Risk Rules — first-class CRUD over the per-tenant rule list.
        .routes(routes!(list_tool_rules, create_tool_rule))
        .routes(routes!(get_tool_rule, update_tool_rule, delete_tool_rule))
        .routes(routes!(customize_tool_rule))
        .routes(routes!(reset_tool_rules))
        .routes(routes!(test_tool_rule))
        .routes(routes!(list_security_frameworks))
        .routes(routes!(tool_rule_choices))
}

#[cfg(test)]
mod effective_set_tests {
    use super::{acting_rules, effective_set, ActingRules, ToolRule};
    use streamscope_core::ids::ProfileId;
    use uuid::Uuid;

    const DEFAULT: ProfileId = ProfileId::new(Uuid::from_u128(1));
    const TEAM: ProfileId = ProfileId::new(Uuid::from_u128(2));
    const OTHER: ProfileId = ProfileId::new(Uuid::from_u128(3));

    fn rule(id: &str, profile: ProfileId, action: &str, enabled: bool, forked_from: Option<&str>) -> ToolRule {
        let action = match action {
            "replace" => serde_json::json!({ "kind": "replace", "value": "x" }),
            kind => serde_json::json!({ "kind": kind }),
        };
        serde_json::from_value(serde_json::json!({
            "id": id, "risk": "danger", "phase": "request", "scope": "tool_definitions", "match": [],
            "action": action, "priority": 100, "enabled": enabled, "framework_refs": [],
            "is_builtin": false, "profile_id": profile, "forked_from": forked_from,
        }))
        .expect("a rule")
    }

    fn rules() -> Vec<ToolRule> {
        vec![
            rule("d-block", DEFAULT, "block", true, None),
            rule("d-ask", DEFAULT, "ask", true, None),
            rule("d-off", DEFAULT, "block", false, None),
            rule("t-copy", TEAM, "classify", true, Some("d-block")),
            rule("t-own", TEAM, "replace", true, None),
            rule("o-own", OTHER, "block", true, None),
        ]
    }

    fn ids(profile: ProfileId, inherits: Option<ProfileId>) -> Vec<String> {
        effective_set(rules(), profile, inherits).into_iter().map(|r| r.id).collect()
    }

    #[test]
    fn a_layered_profile_runs_the_default_with_its_copies_in_place_of_the_originals() {
        assert_eq!(ids(TEAM, Some(DEFAULT)), ["d-ask", "d-off", "t-copy", "t-own"]);
        // A Standalone profile, and the Default itself, run their own alone.
        assert_eq!(ids(TEAM, None), ["t-copy", "t-own"]);
        assert_eq!(ids(DEFAULT, None), ["d-block", "d-ask", "d-off"]);
        // The copy of one profile replaces nothing in another.
        assert_eq!(ids(OTHER, Some(DEFAULT)), ["d-block", "d-ask", "d-off", "o-own"]);
    }

    #[test]
    fn only_rules_that_are_on_and_stop_or_change_something_count_as_acting() {
        let count = |p, i| acting_rules(&rules(), p, i);
        assert_eq!(count(DEFAULT, None), ActingRules { block: 1, ask: 1, rewrite: 0 });
        assert_eq!(count(TEAM, Some(DEFAULT)), ActingRules { block: 0, ask: 1, rewrite: 1 });
    }
}

#[cfg(test)]
mod reorder_tests {
    use super::{reorder, Reorder, RulePlace, SEQ_STEP};

    /// The order after `moved` went to `place`.
    fn order(rows: &[(&str, i64)], moved: &str, place: RulePlace) -> Vec<String> {
        let mut rows: Vec<(String, i64)> = rows.iter().map(|(id, seq)| (id.to_string(), *seq)).collect();
        match reorder(&rows, moved, &place).expect("both rules exist") {
            Reorder::Renumber(order) => order,
            Reorder::Seq(seq) => {
                rows.iter_mut().find(|(id, _)| id == moved).expect("moved").1 = seq;
                assert_eq!(rows.iter().filter(|(_, s)| *s == seq).count(), 1, "a move never makes a tie");
                rows.sort_by_key(|(_, seq)| *seq);
                rows.into_iter().map(|(id, _)| id).collect()
            }
        }
    }

    #[test]
    fn a_rule_lands_directly_beside_the_one_named() {
        // Roomy, exactly one free place, none, and ties.
        for rows in [
            [("a", 0), ("b", SEQ_STEP), ("c", 2 * SEQ_STEP), ("d", 3 * SEQ_STEP)],
            [("a", 0), ("b", 2), ("c", 4), ("d", 6)],
            [("a", 0), ("b", 1), ("c", 2), ("d", 3)],
            [("a", 5), ("b", 5), ("c", 5), ("d", 5)],
        ] {
            let ids = ["a", "b", "c", "d"];
            for moved in ids {
                for beside in ids.into_iter().filter(|id| *id != moved) {
                    let before = order(&rows, moved, RulePlace::Before(beside.into()));
                    let at = before.iter().position(|id| id == moved).unwrap();
                    assert_eq!(before[at + 1], beside, "{moved} before {beside}: {before:?}");
                    let after = order(&rows, moved, RulePlace::After(beside.into()));
                    let at = after.iter().position(|id| id == moved).unwrap();
                    assert_eq!(after[at - 1], beside, "{moved} after {beside}: {after:?}");
                    for result in [before, after] {
                        let rest: Vec<_> = result.iter().filter(|id| *id != moved).collect();
                        let kept: Vec<_> = ids.iter().filter(|id| **id != moved).collect();
                        assert_eq!(rest, kept, "the others keep their order");
                    }
                }
            }
        }
    }

    #[test]
    fn an_unknown_rule_and_the_rule_itself_are_no_place() {
        let rows = [("a".to_string(), 0), ("b".to_string(), SEQ_STEP)];
        for place in ["a", "gone"] {
            assert_eq!(reorder(&rows, "a", &RulePlace::Before(place.into())), None);
            assert_eq!(reorder(&rows, "a", &RulePlace::After(place.into())), None);
        }
    }
}
