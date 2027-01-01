//! Approximate rate limiting on the fleet-convergent counter primitive.
//!
//! Dual-bucket RPM (requests per minute), TPM (tokens per minute), and budget
//! limits with minute-/day-/month-aligned windows, all carried on the same
//! [`UsageTracker`](crate::usage::UsageTracker). A cap therefore converges
//! across every proxy replica sharing one edge token: each edge reports its
//! monotonic cumulative, admin SUM-merges to a fleet total and echoes it back,
//! and enforcement reads `authoritative_total + this edge's unreported delta`.
//! That estimate has bounded overshoot and is never a hard ledger — see the
//! [`crate::usage`] module docs.
//!
//! Every request is checked against up to four buckets:
//!
//! - the **tenant** bucket — the org-total ceiling, present only when an
//!   operator has set one ([`UserContext::tenant_budget`]), keyed by
//!   `tenant_id`. Budget-only, and the widest bucket: it caps the organisation
//!   rather than any one team. A workspace the organisation does not fund is
//!   baked with no `tenant_budget` at all (`workspaces.counts_toward_tenant_budget`
//!   off), which drops it from this bucket for BOTH the check and the accrual —
//!   never one without the other, or its traffic would be blocked by a counter
//!   it cannot move.
//! - the **workspace** bucket — the workspace's pool, shared across all
//!   members, keyed by `workspace_id`: its own caps, with a budget it leaves
//!   unset inheriting the tenant default budget (the Agent workspace included —
//!   it is governed like any other). A pool that resolves to no cap at all
//!   carries [`RateLimitConfig::unlimited`] so its checks short-circuit.
//! - the **member** bucket — present only when the member's limit inside this
//!   workspace resolves to something ([`crate::auth::member_limits`]: the
//!   workspace's default member limit, replaced per metric by an exception),
//!   baked into [`UserContext::user_rate_override`]. Keyed by the MEMBERSHIP
//!   ([`member_scope_id`]), so a user's usage in one workspace never counts
//!   against their limit in another.
//! - the **per-key budget** bucket — present only when the key carries an
//!   explicit per-key cap ([`UserContext::key_budget`]), keyed by `key_id`.
//!   Budget-only: it has no RPM/TPM, just the daily/monthly budget.
//!
//! "Stricter wins": a request must pass every applicable bucket. A limit of 0
//! means unlimited; exempt buckets are skipped.
//!
//! Requests per minute are counted per [`RateSurface`] — LLM (chat, media,
//! `/v1/analyze`), MCP (the built-in Web server included) and A2A — each bucket
//! carrying one cap per surface and each surface checking and accruing only its
//! own counter, so a burst on one surface never throttles another. Tokens per
//! minute and the budgets are not split.

use crate::auth::member_limits::member_scope_id;
use crate::auth::{RateLimitConfig, UserContext};
use crate::config::TenantId;
use crate::error::AppError;
use crate::ids::{KeyId, UserId, WorkspaceId};
use crate::usage::{
    BUDGET_UNITS_PER_CURRENCY_UNIT, UsageMetric, UsageScope, UsageScopeKind, UsageTracker, UsageWindowKind,
};
use uuid::Uuid;

/// Which limit refused a request — the typed `bucket` of a 429 and of its
/// audit row. Clients and the UI branch on this, never on the message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LimitBucket {
    /// The organisation ceiling.
    Organisation,
    /// The workspace pool, shared by its members.
    Workspace,
    /// One member's limit inside the workspace.
    Member,
    /// One key's own budget.
    Key,
}

impl LimitBucket {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Organisation => "organisation",
            Self::Workspace => "workspace",
            Self::Member => "member",
            Self::Key => "key",
        }
    }

    fn of(kind: UsageScopeKind) -> Self {
        match kind {
            UsageScopeKind::Tenant => Self::Organisation,
            UsageScopeKind::Workspace => Self::Workspace,
            UsageScopeKind::User => Self::Member,
            UsageScopeKind::Key => Self::Key,
        }
    }

    /// The readable owner of a limit, for the refusal message.
    fn owner(self) -> &'static str {
        match self {
            Self::Organisation => "organisation",
            Self::Workspace => "workspace",
            Self::Member => "your member",
            Self::Key => "this key's",
        }
    }
}

/// Which surface a request is counted on for requests-per-minute: the typed
/// `surface` of a 429 beside its `bucket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RateSurface {
    /// Chat, media and `/v1/analyze`.
    Llm,
    /// MCP, the built-in Web server included.
    Mcp,
    /// A2A.
    A2a,
}

impl RateSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Llm => "llm",
            Self::Mcp => "mcp",
            Self::A2a => "a2a",
        }
    }

    /// The counter this surface's requests are accrued on.
    fn metric(self) -> UsageMetric {
        match self {
            Self::Llm => UsageMetric::RequestsPerMinute,
            Self::Mcp => UsageMetric::RequestsPerMinuteMcp,
            Self::A2a => UsageMetric::RequestsPerMinuteA2a,
        }
    }

    /// This surface's cap in a bucket (0 = unlimited).
    fn cap(self, cfg: &RateLimitConfig) -> u32 {
        match self {
            Self::Llm => cfg.requests_per_minute,
            Self::Mcp => cfg.requests_per_minute_mcp,
            Self::A2a => cfg.requests_per_minute_a2a,
        }
    }

    /// The limit's name in `ssai request limit`.
    fn asked_as(self) -> &'static str {
        match self {
            Self::Llm => "requests-per-minute",
            Self::Mcp => "requests-per-minute-mcp",
            Self::A2a => "requests-per-minute-a2a",
        }
    }

    /// How the refusal message names the surface's requests.
    fn label(self) -> &'static str {
        match self {
            Self::Llm => "LLM",
            Self::Mcp => "MCP",
            Self::A2a => "A2A",
        }
    }
}

/// How to ask for more of `limit`, said to a person at their own member limit:
/// the one a request can change.
fn ask_for_more(user: &UserContext, bucket: LimitBucket, limit: &'static str) -> String {
    if bucket == LimitBucket::Member && user.asks() { crate::auth::ask::limit(limit) } else { String::new() }
}

/// The rate-limit buckets that apply to this request, as fleet-counter scopes.
/// Tenant bucket only when the tenant carries an org-total ceiling; workspace
/// bucket always; member bucket only when a member limit was baked; per-key
/// budget bucket only when this key carries an explicit cap. Callers
/// enforce *every* returned bucket (stricter wins). The per-minute RPM / TPM
/// accrual also keys on this selection, so a never-enforced member counter is
/// never created (the per-key bucket is budget-only — RPM/TPM are 0 there).
fn buckets(user: &UserContext) -> Vec<(UsageScopeKind, Uuid, &RateLimitConfig)> {
    let mut out = Vec::with_capacity(4);
    // Widest first: the org-total ceiling, when the tenant has one AND this
    // workspace's spend belongs in it — a key in a workspace the organisation
    // does not fund is baked with `tenant_budget: None`, so the exclusion needs
    // no branch here. Budget only, so it is inert in the RPM/TPM checks that
    // share this list.
    if let Some(tb) = &user.tenant_budget {
        out.push((UsageScopeKind::Tenant, user.tenant_id, tb));
    }
    out.push((UsageScopeKind::Workspace, user.workspace_id, &user.rate_limit));
    if let Some(member) = &user.user_rate_override {
        out.push((UsageScopeKind::User, member_scope_id(user.workspace(), user.user()), member));
    }
    if let (Some(kb), Some(key_id)) = (&user.key_budget, user.key_id) {
        out.push((UsageScopeKind::Key, key_id, kb));
    }
    out
}

/// Approximate RPM check + increment on one surface. Rejects if *any*
/// applicable bucket is at its cap for `surface`; otherwise increments every
/// checked bucket's counter of that surface — never another surface's.
pub fn check_rate_limit(user: &UserContext, usage: &UsageTracker, surface: RateSurface) -> Result<(), AppError> {
    let now_ms = crate::usage::now_ms();
    for scope in rate_limited_scopes(user, usage, surface, now_ms)? {
        usage.accrue(scope, UsageWindowKind::Minute, now_ms, 1);
    }
    Ok(())
}

/// The rate limit a model request is over while its workspace uses spare
/// capacity ([`admit_llm`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverLimit {
    pub bucket: LimitBucket,
    surface: Option<RateSurface>,
    message: String,
    resets_at_ms: Option<u64>,
}

impl OverLimit {
    /// The refusal the limit gives when no spare capacity takes the request.
    pub fn refusal(&self) -> AppError {
        AppError::RateLimited {
            message: self.message.clone(),
            bucket: Some(self.bucket),
            surface: self.surface,
            resets_at_ms: self.resets_at_ms,
        }
    }
}

/// The LLM rate limits (requests, then tokens per minute) of a model request.
///
/// `Ok(None)`: within them, and counted. `Ok(Some(over))`: over one, in a
/// workspace that uses spare capacity (`spare`) — not refused yet, and NOT
/// counted: what a caller takes beyond a limit must not use up the pool its
/// colleagues share, nor delay its own return within the limit.
pub fn admit_llm(user: &UserContext, usage: &UsageTracker, spare: bool) -> Result<Option<OverLimit>, AppError> {
    // Tokens first where the request may go on: one over that limit alone must
    // leave the request counters as they were.
    let within = if spare {
        check_tpm_limit(user, usage).and_then(|()| check_rate_limit(user, usage, RateSurface::Llm))
    } else {
        check_rate_limit(user, usage, RateSurface::Llm).and_then(|()| check_tpm_limit(user, usage))
    };
    match within {
        Ok(()) => Ok(None),
        Err(AppError::RateLimited { message, bucket: Some(bucket), surface, resets_at_ms }) if spare => {
            Ok(Some(OverLimit { bucket, surface, message, resets_at_ms }))
        }
        Err(refused) => Err(refused),
    }
}

/// [`check_rate_limit`]'s refusal without its increment: a request the
/// surface does not count (a token count beside its model requests) is still
/// refused while the key is over its limit, so the gateway reads no body for
/// a caller it would refuse.
pub fn refuse_over_rate_limit(user: &UserContext, usage: &UsageTracker, surface: RateSurface) -> Result<(), AppError> {
    rate_limited_scopes(user, usage, surface, crate::usage::now_ms()).map(drop)
}

/// When the clock minute `now_ms` is in ends: the per-minute counters start
/// again then.
fn minute_ends_at(now_ms: u64) -> u64 {
    (now_ms / 60_000 + 1) * 60_000
}

/// The buckets a request on `surface` counts in, or the refusal of the first
/// one at its cap.
fn rate_limited_scopes(
    user: &UserContext,
    usage: &UsageTracker,
    surface: RateSurface,
    now_ms: u64,
) -> Result<Vec<UsageScope>, AppError> {
    // Check all buckets first so a rejected request doesn't inflate the
    // buckets that were under their limit.
    let mut pending = Vec::new();
    for (scope_kind, scope_id, cfg) in buckets(user) {
        let cap = surface.cap(cfg);
        if cfg.exempt || cap == 0 {
            continue;
        }
        let scope = UsageScope {
            tenant_id: user.tenant_id,
            scope_kind,
            scope_id,
            metric: surface.metric(),
        };
        if usage.estimate(scope, UsageWindowKind::Minute, now_ms) >= cap as u64 {
            let bucket = LimitBucket::of(scope_kind);
            return Err(AppError::RateLimited {
                message: format!(
                    "{} {} requests-per-minute limit reached{}",
                    bucket.owner(),
                    surface.label(),
                    ask_for_more(user, bucket, surface.asked_as())
                ),
                bucket: Some(bucket),
                surface: Some(surface),
                resets_at_ms: Some(minute_ends_at(now_ms)),
            });
        }
        pending.push(scope);
    }
    Ok(pending)
}

/// Whether a tokens-per-minute cap applies to `user`: only then is its counter
/// read, so only then is it worth keeping.
pub fn tpm_capped(user: &UserContext) -> bool {
    let caps = |cfg: &crate::auth::RateLimitConfig| !cfg.exempt && cfg.tokens_per_minute > 0;
    caps(&user.rate_limit) || user.user_rate_override.as_ref().is_some_and(caps)
}

/// Approximate TPM check (token accrual happens post-response in
/// [`update_token_usage`]). Rejects if any applicable bucket is over.
pub fn check_tpm_limit(user: &UserContext, usage: &UsageTracker) -> Result<(), AppError> {
    let now_ms = crate::usage::now_ms();

    for (scope_kind, scope_id, cfg) in buckets(user) {
        if cfg.exempt || cfg.tokens_per_minute == 0 {
            continue;
        }
        let scope = UsageScope {
            tenant_id: user.tenant_id,
            scope_kind,
            scope_id,
            metric: UsageMetric::TokensPerMinute,
        };
        if usage.estimate(scope, UsageWindowKind::Minute, now_ms) >= cfg.tokens_per_minute as u64 {
            let bucket = LimitBucket::of(scope_kind);
            return Err(AppError::RateLimited {
                message: format!(
                    "{} tokens-per-minute limit reached{}",
                    bucket.owner(),
                    ask_for_more(user, bucket, "tokens-per-minute")
                ),
                bucket: Some(bucket),
                surface: None,
                resets_at_ms: Some(minute_ends_at(now_ms)),
            });
        }
    }
    Ok(())
}

/// Pre-request budget check: reject if any applicable bucket has already
/// exceeded its daily or monthly budget.
///
/// Spend converges fleet-wide via [`UsageTracker`](crate::usage::UsageTracker):
/// the estimate is `authoritative_total (all edges, last heartbeat) + this
/// edge's unreported delta`, in integer micro-dollars. A budget of 0.0 means unlimited;
/// exempt buckets are skipped. Enforcement is intentionally an estimate (bounded
/// overshoot, never a hard ledger) — see the [`crate::usage`] module docs.
pub fn check_budget(
    user: &UserContext,
    usage: &UsageTracker,
    currency: crate::pricing::Currency,
) -> Result<(), AppError> {
    let now_ms = crate::usage::now_ms();

    for (scope_kind, scope_id, cfg) in buckets(user) {
        // Alert-only buckets never block — the crossing still accrues and the
        // proactive-alert producer still fires; enforcement is suppressed here.
        if cfg.exempt || cfg.budget_alert_only {
            continue;
        }
        let scope = UsageScope {
            tenant_id: user.tenant_id,
            scope_kind,
            scope_id,
            metric: UsageMetric::BudgetMicros,
        };

        // Convert the cap into the counter's own unit, which the counter accrues
        // in too. Both are in the tenant's accounting currency by the time they
        // meet here. A cap of 0 (or one below one millionth of a unit, which
        // rounds to 0) is no cap: `spent >= 0` would block every request.
        for (window, budget, label, per, asked_as) in [
            (UsageWindowKind::Daily, cfg.daily_budget, "daily", "day", "daily-budget"),
            (UsageWindowKind::Monthly, cfg.monthly_budget, "monthly", "month", "monthly-budget"),
        ] {
            let limit_units = to_budget_units(budget);
            if limit_units == 0 {
                continue;
            }
            // Report the counter even before this edge accrues to it, so the
            // edge learns a total it has not contributed to — the spend a
            // newly set limit was seeded with — on the next usage answer.
            usage.hold(scope, window, now_ms);
            if usage.estimate(scope, window, now_ms) >= limit_units {
                let bucket = LimitBucket::of(scope_kind);
                return Err(AppError::BudgetExceeded {
                    message: format!(
                        "{} {label} budget reached ({budget:.2} {currency}/{per}){}",
                        bucket.owner(),
                        ask_for_more(user, bucket, asked_as)
                    ),
                    bucket,
                });
            }
        }
    }

    Ok(())
}

/// An amount in the budget counter's unit (micro-units of the accounting
/// currency). A cap of 0, a negative one or one too small to count is 0 — no
/// cap: the float-to-integer cast saturates at 0 (and reads NaN as 0). An
/// infinite amount is 0 as well: the cast would saturate `+inf` to `u64::MAX`,
/// and one such cost would pin the counter above every cap for the window.
/// The one conversion: the edge's accrual, its checks and the admin's budget
/// seed all call it.
pub fn to_budget_units(amount: f64) -> u64 {
    if amount.is_infinite() {
        return 0;
    }
    (amount * BUDGET_UNITS_PER_CURRENCY_UNIT).round() as u64
}

/// Post-response budget accrual: add cost to the daily + monthly counters in the
/// edge's cumulative store. The workspace counter is always accrued (its bucket
/// is always enforced). The tenant, per-user and per-key counters are accrued
/// only when their bucket is actually enforced — `tenant_capped` (the tenant
/// carries an org-total ceiling), `user_override` (an override row was baked),
/// and `key_id` is `Some` (the key carries a budget) — because those counters
/// are read only when the matching cap exists. Gating keeps a `usage_counters`
/// row from being created for every uncapped tenant / user / key, and matches
/// the per-user TPM gating in [`update_token_usage`]. The cumulative is
/// reported up on the next heartbeat (see [`crate::usage`]).
// Four scope ids, each with whether its bucket is enforced. Each id is a type of
// its own, so none can take another's place; a struct would add only a name the
// two production call sites (a `RequestMeta`, a `UserContext`) have to build.
#[expect(clippy::too_many_arguments)]
pub fn update_budget_usage(
    tenant_id: TenantId,
    tenant_capped: bool,
    workspace_id: WorkspaceId,
    user_id: UserId,
    user_override: bool,
    key_id: Option<KeyId>,
    cost: f64,
    usage: &UsageTracker,
) {
    if cost <= 0.0 {
        return;
    }
    // Millionths, not hundredths: an ordinary request costs a fraction of a cent,
    // and a cent-resolution counter rounds every one of those to zero — a budget
    // that never advances no matter how much traffic runs against it.
    let units = to_budget_units(cost);
    let now_ms = crate::usage::now_ms();

    let mut scopes = Vec::with_capacity(4);
    if tenant_capped {
        scopes.push((UsageScopeKind::Tenant, tenant_id.uuid()));
    }
    scopes.push((UsageScopeKind::Workspace, workspace_id.uuid()));
    if user_override {
        scopes.push((UsageScopeKind::User, member_scope_id(workspace_id, user_id)));
    }
    if let Some(key_id) = key_id {
        scopes.push((UsageScopeKind::Key, key_id.uuid()));
    }
    for (scope_kind, scope_id) in scopes {
        let scope = UsageScope {
            tenant_id: tenant_id.uuid(),
            scope_kind,
            scope_id,
            metric: UsageMetric::BudgetMicros,
        };
        for window_kind in [UsageWindowKind::Daily, UsageWindowKind::Monthly] {
            usage.accrue(scope, window_kind, now_ms, units);
        }
    }
}

/// Post-response TPM accrual: add tokens to the per-minute counters for the
/// workspace bucket always, plus the member bucket only when a member limit was
/// baked (`rate_override`). Gating the member bucket on it keeps a
/// never-enforced member minute counter from being created. Callers invoke this
/// only when the tenant has rate limiting enabled (the workspace bucket itself is
/// always accrued, like the budget counter — the TPM check, not this accrual,
/// applies the exempt / cap-0 skip). The cumulative is reported up on the next
/// usage-sync tick (see [`crate::usage`]).
pub fn update_token_usage(
    tenant_id: TenantId,
    workspace_id: WorkspaceId,
    user_id: UserId,
    rate_override: bool,
    total_tokens: u32,
    usage: &UsageTracker,
) {
    if total_tokens == 0 {
        return;
    }
    let now_ms = crate::usage::now_ms();

    let mut scopes = vec![(UsageScopeKind::Workspace, workspace_id.uuid())];
    if rate_override {
        scopes.push((UsageScopeKind::User, member_scope_id(workspace_id, user_id)));
    }
    for (scope_kind, scope_id) in scopes {
        let scope = UsageScope {
            tenant_id: tenant_id.uuid(),
            scope_kind,
            scope_id,
            metric: UsageMetric::TokensPerMinute,
        };
        usage.accrue(scope, UsageWindowKind::Minute, now_ms, total_tokens as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use crate::auth::RateLimitConfig;

    fn a_workspace(n: u128) -> WorkspaceId {
        WorkspaceId::new(Uuid::from_u128(n))
    }

    fn a_user(n: u128) -> UserId {
        UserId::new(Uuid::from_u128(n))
    }

    fn a_key(n: u128) -> KeyId {
        KeyId::new(Uuid::from_u128(n))
    }

    fn ctx(workspace: WorkspaceId, user: UserId, ws: RateLimitConfig, ovr: Option<RateLimitConfig>) -> UserContext {
        UserContext {
            inline_ai: false,
            qos_class_id: None,
            qos_class_elevated: false,
            made_by_other: false,
            service_principal: false,
            provenance: Default::default(),
            user_id: user.uuid(),
            tenant_id: Uuid::nil(),
            email: None,
            display_name: None,
            real_api_key: String::new(),
            model_map: std::sync::Arc::default(),
            rate_limit: ws,
            user_rate_override: ovr,
            key_budget: None,
            tenant_budget: None,
            expires_at: None,
            key_id: None,
            app_id: None,
            session_id: None,
            workspace_id: workspace.uuid(),
            allowed_provider_ids: Vec::new(),
            allowed_virtual_server_ids: Vec::new(),
            allowed_a2a_agent_ids: Vec::new(),
            mcp_scope: None,
            forward_auth: false,
            byok_passthrough: Vec::new(),
        }
    }

    fn rpm(n: u32) -> RateLimitConfig {
        RateLimitConfig { requests_per_minute: n, ..RateLimitConfig::unlimited() }
    }

    /// Context with an uncapped workspace plus a per-key budget bucket.
    fn key_budget_ctx(key_id: KeyId, kb: RateLimitConfig) -> UserContext {
        let mut u = ctx(a_workspace(100), a_user(101), RateLimitConfig::unlimited(), None);
        u.key_id = Some(key_id.uuid());
        u.key_budget = Some(kb);
        u
    }

    #[test]
    fn a_refusal_without_increment_refuses_at_the_cap_and_counts_nothing() {
        let usage = UsageTracker::new();
        let u = ctx(a_workspace(1), a_user(2), rpm(2), None);
        // Under the cap it passes, any number of times, counting nothing.
        for _ in 0..5 {
            assert!(refuse_over_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        }
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        // At the cap it refuses, as the counting check does.
        assert_matches!(refuse_over_rate_limit(&u, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. }));
        assert_matches!(check_rate_limit(&u, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. }));
    }

    #[test]
    fn workspace_cap_enforced_then_rejects() {
        let usage = UsageTracker::new();
        let u = ctx(a_workspace(1), a_user(2), rpm(2), None);
        // Two requests within the window pass, the third is rejected.
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        assert_matches!(check_rate_limit(&u, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. }));
    }

    #[test]
    fn uncapped_workspace_never_rejects() {
        let usage = UsageTracker::new();
        // A workspace with no configured cap: unlimited() bucket → never rejects.
        let u = ctx(a_workspace(3), a_user(4), RateLimitConfig::unlimited(), None);
        for _ in 0..50 {
            assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        }
    }

    #[test]
    fn per_user_override_stricter_wins() {
        let usage = UsageTracker::new();
        // Workspace allows 10, but the member limit allows only 2 → the member
        // bucket binds first.
        let u = ctx(a_workspace(5), a_user(6), rpm(10), Some(rpm(2)));
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        assert_matches!(check_rate_limit(&u, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. }));
    }

    #[test]
    fn rejected_request_does_not_inflate_under_limit_bucket() {
        let usage = UsageTracker::new();
        // Workspace cap 1, member limit 5. The workspace bucket rejects the
        // 2nd request; the member bucket (under its limit) must NOT have been
        // incremented by the rejected request — so once the workspace cap is
        // lifted the same member still has exactly 4 left.
        let ws_id = a_workspace(7);
        let user_id = a_user(8);
        let u = ctx(ws_id, user_id, rpm(1), Some(rpm(5)));
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok()); // ws=1, member=1
        assert_matches!(check_rate_limit(&u, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. })); // ws over → reject
        let lifted = ctx(ws_id, user_id, RateLimitConfig::unlimited(), Some(rpm(5)));
        for _ in 0..4 {
            assert!(check_rate_limit(&lifted, &usage, RateSurface::Llm).is_ok());
        }
        assert_matches!(check_rate_limit(&lifted, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. }));
    }

    /// A member's limit is per MEMBERSHIP: exhausting it in one workspace
    /// leaves the same person's limit in another workspace untouched.
    #[test]
    fn a_members_usage_in_one_workspace_never_counts_in_another() {
        let usage = UsageTracker::new();
        let user_id = a_user(30);
        let in_a = ctx(a_workspace(31), user_id, RateLimitConfig::unlimited(), Some(rpm(2)));
        let in_b = ctx(a_workspace(32), user_id, RateLimitConfig::unlimited(), Some(rpm(2)));
        assert!(check_rate_limit(&in_a, &usage, RateSurface::Llm).is_ok());
        assert!(check_rate_limit(&in_a, &usage, RateSurface::Llm).is_ok());
        assert_matches!(check_rate_limit(&in_a, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. }));
        assert!(check_rate_limit(&in_b, &usage, RateSurface::Llm).is_ok());
        assert!(check_rate_limit(&in_b, &usage, RateSurface::Llm).is_ok());
        assert_matches!(check_rate_limit(&in_b, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. }));

        // Budget and tokens follow the same key.
        update_budget_usage(TenantId::from_config(Uuid::nil()), false, in_a.workspace(), user_id, true, None, 3.0, &usage);
        let mut budget_b = in_b.clone();
        budget_b.user_rate_override = Some(RateLimitConfig::budget_only(1.0, 0.0, false));
        assert!(check_budget(&budget_b, &usage, crate::pricing::Currency::USD).is_ok());
        let mut budget_a = in_a.clone();
        budget_a.user_rate_override = Some(RateLimitConfig::budget_only(1.0, 0.0, false));
        assert_matches!(check_budget(&budget_a, &usage, crate::pricing::Currency::USD), Err(AppError::BudgetExceeded { .. }));
    }

    /// A member limit RAISED above the workspace pool still stops at the pool:
    /// every bucket applies, the tightest wins.
    #[test]
    fn a_raised_member_limit_never_lifts_the_pool() {
        let usage = UsageTracker::new();
        let u = ctx(a_workspace(40), a_user(41), rpm(2), Some(rpm(100)));
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        assert_matches!(check_rate_limit(&u, &usage, RateSurface::Llm), Err(AppError::RateLimited { .. }));
    }

    /// Both sides of a member budget cap: one micro under passes, the cap
    /// itself blocks.
    #[test]
    fn a_member_budget_blocks_at_the_cap_and_not_before() {
        let usage = UsageTracker::new();
        let (ws, user) = (a_workspace(50), a_user(51));
        let u = ctx(ws, user, RateLimitConfig::unlimited(), Some(RateLimitConfig::budget_only(1.0, 0.0, false)));
        update_budget_usage(TenantId::from_config(Uuid::nil()), false, ws, user, true, None, 0.999_999, &usage);
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
        update_budget_usage(TenantId::from_config(Uuid::nil()), false, ws, user, true, None, 0.000_001, &usage);
        assert_matches!(check_budget(&u, &usage, crate::pricing::Currency::USD), Err(AppError::BudgetExceeded { .. }));
    }

    /// Only a person is told how to ask, and only at their own limit: a
    /// request changes no other.
    #[test]
    fn a_person_at_their_own_limit_is_told_how_to_ask() {
        let refusal = |pool, own, program| {
            let usage = UsageTracker::new();
            let mut u = ctx(a_workspace(60), a_user(61), pool, own);
            u.service_principal = program;
            assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
            check_rate_limit(&u, &usage, RateSurface::Llm).unwrap_err().to_string()
        };
        let own = refusal(RateLimitConfig::unlimited(), Some(rpm(1)), false);
        assert!(own.contains("`ssai request limit requests-per-minute <value>`"), "{own}");
        assert!(!refusal(RateLimitConfig::unlimited(), Some(rpm(1)), true).contains("ssai request"));
        assert!(!refusal(rpm(1), None, false).contains("ssai request"));
    }

    #[test]
    fn per_key_budget_blocks_when_over_cap() {
        let usage = UsageTracker::new();
        let key_id = a_key(20);
        // $1/day per-key cap; accrue $1.50 to the key scope → over cap → blocks.
        let u = key_budget_ctx(key_id, RateLimitConfig::budget_only(1.0, 0.0, false));
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, Some(key_id), 1.5, &usage);
        assert_matches!(check_budget(&u, &usage, crate::pricing::Currency::USD), Err(AppError::BudgetExceeded { .. }));
    }

    #[test]
    fn per_key_alert_only_never_blocks() {
        let usage = UsageTracker::new();
        let key_id = a_key(21);
        // Same $1/day cap, but alert-only → over-cap does not block.
        let u = key_budget_ctx(key_id, RateLimitConfig::budget_only(1.0, 0.0, true));
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, Some(key_id), 5.0, &usage);
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
    }

    #[test]
    fn uncapped_key_accrues_no_key_scope() {
        let usage = UsageTracker::new();
        let key_id = a_key(22);
        // No per-key budget configured → caller passes None → no key-scope counter.
        let mut u = ctx(a_workspace(102), a_user(103), RateLimitConfig::unlimited(), None);
        u.key_id = Some(key_id.uuid());
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, None, 9.0, &usage);
        let key_scope = UsageScope {
            tenant_id: u.tenant_id,
            scope_kind: UsageScopeKind::Key,
            scope_id: key_id.uuid(),
            metric: UsageMetric::BudgetMicros,
        };
        assert_eq!(usage.estimate(key_scope, UsageWindowKind::Daily, crate::usage::now_ms()), 0);
    }

    #[test]
    fn no_override_accrues_no_user_scope() {
        let usage = UsageTracker::new();
        let ws_id = a_workspace(110);
        let user_id = a_user(111);
        // No member limit → the member budget counter must not be created
        // (it would never be read — only the workspace bucket is enforced).
        let u = ctx(ws_id, user_id, RateLimitConfig::unlimited(), None);
        update_budget_usage(u.tenant(), false, ws_id, user_id, false, None, 9.0, &usage);
        let user_scope = UsageScope {
            tenant_id: u.tenant_id,
            scope_kind: UsageScopeKind::User,
            scope_id: member_scope_id(ws_id, user_id),
            metric: UsageMetric::BudgetMicros,
        };
        assert_eq!(usage.estimate(user_scope, UsageWindowKind::Daily, crate::usage::now_ms()), 0);
        // The workspace scope is always accrued.
        let ws_scope = UsageScope {
            tenant_id: u.tenant_id,
            scope_kind: UsageScopeKind::Workspace,
            scope_id: ws_id.uuid(),
            metric: UsageMetric::BudgetMicros,
        };
        assert_eq!(
            usage.estimate(ws_scope, UsageWindowKind::Daily, crate::usage::now_ms()),
            9_000_000
        );
    }

    /// The org ceiling is ONE counter for the whole tenant: spend booked
    /// against one workspace is what stops a request arriving on another.
    /// That cross-workspace reach is the entire point of the scope — the
    /// per-workspace cap already covers the single-team case.
    #[test]
    fn tenant_cap_is_shared_across_workspaces() {
        let usage = UsageTracker::new();
        let cap = RateLimitConfig::budget_only(1.0, 0.0, false);
        let mut spender = ctx(
            a_workspace(200),
            a_user(201),
            RateLimitConfig::unlimited(),
            None,
        );
        spender.tenant_budget = Some(cap.clone());
        let mut neighbour = ctx(
            a_workspace(202),
            a_user(203),
            RateLimitConfig::unlimited(),
            None,
        );
        neighbour.tenant_budget = Some(cap);
        assert_eq!(spender.tenant_id, neighbour.tenant_id);
        assert_ne!(spender.workspace_id, neighbour.workspace_id);

        assert!(check_budget(&neighbour, &usage, crate::pricing::Currency::USD).is_ok());
        update_budget_usage(
            spender.tenant(),
            true,
            spender.workspace(),
            spender.user(),
            false,
            None,
            1.5,
            &usage,
        );
        assert_matches!(
            check_budget(&neighbour, &usage, crate::pricing::Currency::USD),
            Err(AppError::BudgetExceeded { .. })
        );
    }

    /// An uncapped tenant creates no tenant-scope counter — the same gating the
    /// per-user and per-key buckets get, so the default case keeps zero extra
    /// rows in the fleet counter.
    #[test]
    fn uncapped_tenant_accrues_no_tenant_scope() {
        let usage = UsageTracker::new();
        let u = ctx(
            a_workspace(210),
            a_user(211),
            RateLimitConfig::unlimited(),
            None,
        );
        assert!(u.tenant_budget.is_none());
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, None, 9.0, &usage);
        let tenant_scope = UsageScope {
            tenant_id: u.tenant_id,
            scope_kind: UsageScopeKind::Tenant,
            scope_id: u.tenant_id,
            metric: UsageMetric::BudgetMicros,
        };
        assert_eq!(
            usage.estimate(tenant_scope, UsageWindowKind::Daily, crate::usage::now_ms()),
            0
        );
    }

    /// `alert_only` on the org ceiling records the crossing without blocking —
    /// the same warn-without-cutting-off contract the other buckets carry.
    #[test]
    fn tenant_cap_in_alert_only_mode_never_blocks() {
        let usage = UsageTracker::new();
        let mut u = ctx(
            a_workspace(220),
            a_user(221),
            RateLimitConfig::unlimited(),
            None,
        );
        u.tenant_budget = Some(RateLimitConfig::budget_only(1.0, 0.0, true));
        update_budget_usage(u.tenant(), true, u.workspace(), u.user(), false, None, 5.0, &usage);
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
    }

    #[test]
    fn cap_below_the_counter_resolution_is_treated_as_uncapped() {
        let usage = UsageTracker::new();
        let key_id = a_key(120);
        // A cap under one micro-dollar rounds to 0 units — must NOT block every
        // request, since `spent >= 0` is true before any spend at all.
        let u = key_budget_ctx(key_id, RateLimitConfig::budget_only(0.0000004, 0.0, false));
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, Some(key_id), 0.01, &usage);
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
    }

    /// A single ordinary request costs a small fraction of a cent. It must still
    /// move the counter — a cent-resolution counter rounded every such request to
    /// zero, so a budget could never be reached however much traffic ran against
    /// it.
    #[test]
    fn a_sub_cent_request_accrues() {
        let usage = UsageTracker::new();
        let ws_id = a_workspace(130);
        let user_id = a_user(131);
        let u = ctx(ws_id, user_id, RateLimitConfig::unlimited(), None);
        // 1k prompt tokens at $3/1M.
        update_budget_usage(u.tenant(), false, ws_id, user_id, false, None, 0.003, &usage);
        let ws_scope = UsageScope {
            tenant_id: u.tenant_id,
            scope_kind: UsageScopeKind::Workspace,
            scope_id: ws_id.uuid(),
            metric: UsageMetric::BudgetMicros,
        };
        assert_eq!(
            usage.estimate(ws_scope, UsageWindowKind::Daily, crate::usage::now_ms()),
            3_000
        );
    }

    /// The end of the same story: enough sub-cent requests reach a real cap and
    /// the budget actually stops them.
    #[test]
    fn sub_cent_requests_accumulate_until_the_cap_trips() {
        let usage = UsageTracker::new();
        let key_id = a_key(140);
        let u = key_budget_ctx(key_id, RateLimitConfig::budget_only(0.10, 0.0, false));
        for _ in 0..33 {
            assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
            update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, Some(key_id), 0.003, &usage);
        }
        // 33 × $0.003 = $0.099 — still under the $0.10 cap.
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, Some(key_id), 0.003, &usage);
        assert_matches!(check_budget(&u, &usage, crate::pricing::Currency::USD), Err(AppError::BudgetExceeded { .. }));
    }

    /// One use: the requests counted in the workspace and member buckets.
    fn requests_counted(usage: &UsageTracker, ws: WorkspaceId, user: UserId) -> (u64, u64) {
        let of = |scope_kind, scope_id| {
            let scope = UsageScope { tenant_id: Uuid::nil(), scope_kind, scope_id, metric: UsageMetric::RequestsPerMinute };
            usage.estimate(scope, UsageWindowKind::Minute, crate::usage::now_ms())
        };
        (of(UsageScopeKind::Workspace, ws.uuid()), of(UsageScopeKind::User, member_scope_id(ws, user)))
    }

    /// Over a limit, a workspace that uses spare capacity is told which limit
    /// and refused nothing yet — and what goes beyond counts in no bucket, so
    /// it takes nothing from the pool the others share.
    #[test]
    fn a_request_over_its_limit_is_named_and_not_counted_where_spare_capacity_is_used() {
        let usage = UsageTracker::new();
        let (ws, user) = (a_workspace(80), a_user(81));
        let rpm = |n| RateLimitConfig { requests_per_minute: n, ..RateLimitConfig::unlimited() };
        let u = ctx(ws, user, rpm(100), Some(rpm(2)));
        for _ in 0..2 {
            assert_eq!(admit_llm(&u, &usage, true).expect("within"), None);
        }
        assert_eq!(requests_counted(&usage, ws, user), (2, 2));
        for _ in 0..5 {
            let over = admit_llm(&u, &usage, true).expect("goes on").expect("over");
            assert_eq!(over.bucket, LimitBucket::Member);
            assert_matches!(
                over.refusal(),
                AppError::RateLimited { bucket: Some(LimitBucket::Member), surface: Some(RateSurface::Llm), .. }
            );
        }
        assert_eq!(requests_counted(&usage, ws, user), (2, 2), "what goes beyond is not counted");
        // The same caller in a workspace that does not is refused.
        assert_matches!(admit_llm(&u, &usage, false), Err(AppError::RateLimited { bucket: Some(LimitBucket::Member), .. }));
    }

    /// The limit keeps the minute it was reached in, however long the request
    /// waits for spare capacity before it is refused with it.
    #[test]
    fn a_limit_is_reached_until_the_minute_it_was_reached_in_ends() {
        for (now, ends) in [(0, 60_000), (59_999, 60_000), (60_000, 120_000)] {
            assert_eq!(minute_ends_at(now), ends);
        }
        let over = OverLimit { bucket: LimitBucket::Member, surface: None, message: "reached".into(), resets_at_ms: Some(60_000) };
        assert_matches!(over.refusal(), AppError::RateLimited { resets_at_ms: Some(60_000), .. });
    }

    /// Over the token limit alone, the request counters stay as they were too.
    #[test]
    fn a_request_over_its_token_limit_alone_is_not_counted_either() {
        let usage = UsageTracker::new();
        let (ws, user) = (a_workspace(82), a_user(83));
        let pool = RateLimitConfig { requests_per_minute: 10, tokens_per_minute: 50, ..RateLimitConfig::unlimited() };
        let u = ctx(ws, user, pool, None);
        update_token_usage(u.tenant(), ws, user, false, 49, &usage);
        assert_eq!(admit_llm(&u, &usage, true).expect("one token under"), None);
        assert_eq!(requests_counted(&usage, ws, user).0, 1);
        update_token_usage(u.tenant(), ws, user, false, 1, &usage);
        let over = admit_llm(&u, &usage, true).expect("goes on").expect("at the cap");
        assert_eq!(over.bucket, LimitBucket::Workspace);
        assert_matches!(over.refusal(), AppError::RateLimited { surface: None, .. });
        assert_eq!(requests_counted(&usage, ws, user).0, 1);
    }

    fn tpm(n: u32) -> RateLimitConfig {
        RateLimitConfig { tokens_per_minute: n, ..RateLimitConfig::unlimited() }
    }

    /// Both sides of a TPM cap, in the member bucket: one token under passes,
    /// the cap itself refuses — and names the member bucket.
    #[test]
    fn a_member_tpm_cap_refuses_at_the_cap_and_not_before() {
        let usage = UsageTracker::new();
        let (ws, user) = (a_workspace(60), a_user(61));
        let u = ctx(ws, user, RateLimitConfig::unlimited(), Some(tpm(100)));
        update_token_usage(u.tenant(), ws, user, true, 99, &usage);
        assert!(check_tpm_limit(&u, &usage).is_ok());
        update_token_usage(u.tenant(), ws, user, true, 1, &usage);
        assert_matches!(
            check_tpm_limit(&u, &usage),
            Err(AppError::RateLimited { bucket: Some(LimitBucket::Member), .. })
        );
    }

    /// A TPM cap of 0 is "no cap", an exempt bucket never refuses, and the
    /// workspace pool refuses under its own name.
    #[test]
    fn tpm_zero_and_exempt_never_refuse_and_the_pool_names_itself() {
        let usage = UsageTracker::new();
        let (ws, user) = (a_workspace(62), a_user(63));
        update_token_usage(TenantId::from_config(Uuid::nil()), ws, user, false, 1_000, &usage);
        assert!(check_tpm_limit(&ctx(ws, user, tpm(0), None), &usage).is_ok());
        let exempt = RateLimitConfig { exempt: true, ..tpm(10) };
        assert!(check_tpm_limit(&ctx(ws, user, exempt, None), &usage).is_ok());
        assert_matches!(
            check_tpm_limit(&ctx(ws, user, tpm(10), None), &usage),
            Err(AppError::RateLimited { bucket: Some(LimitBucket::Workspace), .. })
        );
    }

    /// Tokens accrue to the pool always, to the member bucket only when a
    /// member limit exists, and a zero-token response accrues nothing.
    #[test]
    fn token_usage_accrues_where_it_is_enforced() {
        let usage = UsageTracker::new();
        let (ws, user) = (a_workspace(64), a_user(65));
        let now = crate::usage::now_ms();
        let scope = |kind, id| UsageScope { tenant_id: Uuid::nil(), scope_kind: kind, scope_id: id, metric: UsageMetric::TokensPerMinute };
        let pool = scope(UsageScopeKind::Workspace, ws.uuid());
        let member = scope(UsageScopeKind::User, member_scope_id(ws, user));
        update_token_usage(TenantId::from_config(Uuid::nil()), ws, user, false, 0, &usage);
        assert_eq!(usage.estimate(pool, UsageWindowKind::Minute, now), 0);
        update_token_usage(TenantId::from_config(Uuid::nil()), ws, user, false, 7, &usage);
        assert_eq!(usage.estimate(pool, UsageWindowKind::Minute, now), 7);
        assert_eq!(usage.estimate(member, UsageWindowKind::Minute, now), 0);
        update_token_usage(TenantId::from_config(Uuid::nil()), ws, user, true, 5, &usage);
        assert_eq!(usage.estimate(pool, UsageWindowKind::Minute, now), 12);
        assert_eq!(usage.estimate(member, UsageWindowKind::Minute, now), 5);
    }

    /// Both sides of a MONTHLY cap (the daily path is covered above): the
    /// cap is converted to the counter's micro-units the same way.
    #[test]
    fn a_monthly_budget_blocks_at_the_cap_and_not_before() {
        let usage = UsageTracker::new();
        let key_id = a_key(70);
        let u = key_budget_ctx(key_id, RateLimitConfig::budget_only(0.0, 2.0, false));
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, Some(key_id), 1.999_999, &usage);
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, Some(key_id), 0.000_001, &usage);
        assert_matches!(
            check_budget(&u, &usage, crate::pricing::Currency::USD),
            Err(AppError::BudgetExceeded { bucket: LimitBucket::Key, .. })
        );
    }

    /// Every amount that is not a positive, countable cap converts to 0 —
    /// the "no cap" value `check_budget` skips — and a countable one to its
    /// micro-units, on both sides of the rounding boundary.
    #[test]
    fn only_a_countable_positive_amount_is_a_cap() {
        for none in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.000_000_4] {
            assert_eq!(to_budget_units(none), 0, "{none}");
        }
        assert_eq!(to_budget_units(0.000_000_6), 1);
        assert_eq!(to_budget_units(0.01), 10_000);
        assert_eq!(to_budget_units(2.0), 2_000_000);
        // The largest finite amount is a real (huge) number, not "no cap".
        assert_eq!(to_budget_units(f64::MAX), u64::MAX);
    }

    /// A budget of 0 is no cap: it never blocks, whatever was spent.
    #[test]
    fn a_zero_budget_never_blocks() {
        let usage = UsageTracker::new();
        let key_id = a_key(72);
        let u = key_budget_ctx(key_id, RateLimitConfig::budget_only(0.0, 0.0, false));
        update_budget_usage(u.tenant(), false, u.workspace(), u.user(), false, Some(key_id), 50.0, &usage);
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
    }

    /// A monthly cap below the counter's resolution rounds to no cap, exactly
    /// like a daily one.
    #[test]
    fn a_monthly_cap_below_the_resolution_is_no_cap() {
        let usage = UsageTracker::new();
        let key_id = a_key(71);
        let u = key_budget_ctx(key_id, RateLimitConfig::budget_only(0.0, 0.000_000_4, false));
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
    }

    /// The bucket names are a wire contract (the typed `bucket` of a 429 and of
    /// the audit row) and the refusal message names whose limit it was.
    #[test]
    fn each_bucket_has_its_wire_name_and_its_owner_in_the_message() {
        assert_eq!(LimitBucket::Organisation.as_str(), "organisation");
        assert_eq!(LimitBucket::Workspace.as_str(), "workspace");
        assert_eq!(LimitBucket::Member.as_str(), "member");
        assert_eq!(LimitBucket::Key.as_str(), "key");
        for (bucket, kind) in [
            (LimitBucket::Organisation, UsageScopeKind::Tenant),
            (LimitBucket::Workspace, UsageScopeKind::Workspace),
            (LimitBucket::Member, UsageScopeKind::User),
            (LimitBucket::Key, UsageScopeKind::Key),
        ] {
            assert_eq!(LimitBucket::of(kind), bucket);
            let json = serde_json::to_value(bucket).unwrap();
            assert_eq!(json, bucket.as_str());
        }
        let usage = UsageTracker::new();
        let u = ctx(a_workspace(72), a_user(73), RateLimitConfig::unlimited(), Some(rpm(1)));
        assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
        match check_rate_limit(&u, &usage, RateSurface::Llm) {
            Err(AppError::RateLimited { message, bucket, surface, .. }) => {
                assert_eq!(bucket, Some(LimitBucket::Member));
                assert_eq!(surface, Some(RateSurface::Llm));
                assert!(message.contains("your member LLM"), "{message}");
            }
            other => panic!("expected a member refusal, got {other:?}"),
        }
    }

    const SURFACES: [RateSurface; 3] = [RateSurface::Llm, RateSurface::Mcp, RateSurface::A2a];

    /// A bucket capping only `surface`, at `n` per minute.
    fn surface_rpm(surface: RateSurface, n: u32) -> RateLimitConfig {
        let mut c = RateLimitConfig::unlimited();
        match surface {
            RateSurface::Llm => c.requests_per_minute = n,
            RateSurface::Mcp => c.requests_per_minute_mcp = n,
            RateSurface::A2a => c.requests_per_minute_a2a = n,
        }
        c
    }

    /// Both sides of each surface's cap, on the workspace pool and the member
    /// bucket: `n` requests pass, the next is refused naming the bucket and
    /// the surface.
    #[test]
    fn each_surface_cap_passes_up_to_its_value_and_refuses_the_next() {
        for surface in SURFACES {
            for member in [false, true] {
                let usage = UsageTracker::new();
                let cap = surface_rpm(surface, 3);
                let u = if member {
                    ctx(a_workspace(80), a_user(81), RateLimitConfig::unlimited(), Some(cap))
                } else {
                    ctx(a_workspace(80), a_user(81), cap, None)
                };
                for i in 0..3 {
                    assert!(check_rate_limit(&u, &usage, surface).is_ok(), "{surface:?} member={member} #{i}");
                }
                let bucket = if member { LimitBucket::Member } else { LimitBucket::Workspace };
                assert_matches!(
                    check_rate_limit(&u, &usage, surface),
                    Err(AppError::RateLimited { bucket: Some(b), surface: Some(s), .. }) if b == bucket && s == surface
                );
            }
        }
    }

    /// A burst that exhausts one surface's cap leaves every other surface's
    /// requests served, in both directions, each still stopping at its own cap.
    #[test]
    fn a_burst_on_one_surface_never_throttles_another() {
        for exhausted in SURFACES {
            let usage = UsageTracker::new();
            let mut cfg = RateLimitConfig::unlimited();
            cfg.requests_per_minute = 2;
            cfg.requests_per_minute_mcp = 2;
            cfg.requests_per_minute_a2a = 2;
            let u = ctx(a_workspace(90), a_user(91), RateLimitConfig::unlimited(), Some(cfg));
            assert!(check_rate_limit(&u, &usage, exhausted).is_ok());
            assert!(check_rate_limit(&u, &usage, exhausted).is_ok());
            assert_matches!(check_rate_limit(&u, &usage, exhausted), Err(AppError::RateLimited { .. }));
            for other in SURFACES.into_iter().filter(|s| *s != exhausted) {
                assert!(check_rate_limit(&u, &usage, other).is_ok(), "{exhausted:?} throttled {other:?}");
                assert!(check_rate_limit(&u, &usage, other).is_ok(), "{exhausted:?} throttled {other:?}");
                assert_matches!(check_rate_limit(&u, &usage, other), Err(AppError::RateLimited { .. }));
            }
        }
    }

    /// A surface whose cap is unset is unlimited even while the bucket caps
    /// another surface.
    #[test]
    fn an_uncapped_surface_is_unlimited_beside_a_capped_one() {
        let usage = UsageTracker::new();
        let u = ctx(a_workspace(92), a_user(93), surface_rpm(RateSurface::Mcp, 1), None);
        for _ in 0..50 {
            assert!(check_rate_limit(&u, &usage, RateSurface::Llm).is_ok());
            assert!(check_rate_limit(&u, &usage, RateSurface::A2a).is_ok());
        }
        assert!(check_rate_limit(&u, &usage, RateSurface::Mcp).is_ok());
        assert_matches!(check_rate_limit(&u, &usage, RateSurface::Mcp), Err(AppError::RateLimited { .. }));
    }

    /// Each surface counts on its own stored metric.
    #[test]
    fn each_surface_has_its_own_counter_and_wire_name() {
        assert_eq!(RateSurface::Llm.metric().as_str(), "rpm");
        assert_eq!(RateSurface::Mcp.metric().as_str(), "rpm_mcp");
        assert_eq!(RateSurface::A2a.metric().as_str(), "rpm_a2a");
        for s in SURFACES {
            assert_eq!(serde_json::to_value(s).unwrap(), s.as_str());
        }
    }

    /// An enforced budget bucket is held at the check, so the edge reports it
    /// and learns the fleet total before it accrues anything to it — and a
    /// refusal follows once that total reaches the cap.
    #[test]
    fn a_budget_check_holds_its_counter_and_refuses_on_the_learned_total() {
        let usage = UsageTracker::new();
        let key_id = a_key(94);
        let u = key_budget_ctx(key_id, RateLimitConfig::budget_only(0.0, 2.0, false));
        assert!(check_budget(&u, &usage, crate::pricing::Currency::USD).is_ok());
        let report = usage.drain_report(crate::usage::now_ms());
        let held = report
            .iter()
            .find(|r| r.key.scope_kind == UsageScopeKind::Key && r.key.window_kind == UsageWindowKind::Monthly)
            .expect("the key's monthly counter is reported before any spend");
        assert_eq!(held.cumulative, 0);
        usage.answered(&held.key, 0, Some(2_000_000));
        assert_matches!(
            check_budget(&u, &usage, crate::pricing::Currency::USD),
            Err(AppError::BudgetExceeded { bucket: LimitBucket::Key, .. })
        );
    }
}
