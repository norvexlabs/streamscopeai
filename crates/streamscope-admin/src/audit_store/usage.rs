//! Usage totals over `gateway_audit ⋈ llm_audit`: per key, per user, the
//! portal's own-or-workspace view, a workspace's members, and the agent's own
//! traffic. Every read states its window on both tables
//! (`filters::AUDIT_LOG_WINDOW`).

use chrono::{DateTime, Utc};
use streamscope_core::ids::{KeyId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::db::tenant::{Scoped, TenantId};
use crate::routes::portal::PortalDataScope;
use super::filters::{AUDIT_LOG_JOIN, AUDIT_LOG_WINDOW, AnalyticsFilterBuilder, window_sql};
use crate::routes::{CURRENCIES_HELD, CURRENCY_HELD, SPEND_TOTAL_COLUMNS};

type Window = (DateTime<Utc>, DateTime<Utc>);

/// One key's totals over the window, before the spend is denominated: the
/// caller needs `currency_count` to decide whether a zero needs the tenant's
/// fallback currency.
#[derive(sqlx::FromRow)]
pub(crate) struct KeyUsageTotals {
    pub requests: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cache_creation_tokens: i64,
    pub cache_read_tokens: i64,
    pub reasoning_tokens: i64,
    pub amount: f64,
    pub currency_count: i64,
    pub currency: Option<String>,
    pub avg_latency_ms: f64,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// One key's totals over the window.
pub(crate) async fn key_usage(
    conn: &mut Scoped,
    key_id: Uuid,
    window: Window,
) -> sqlx::Result<KeyUsageTotals> {
    let mut filters = AnalyticsFilterBuilder::new(2);
    filters.push_time_window(AUDIT_LOG_WINDOW, window);
    let where_extra = filters.where_sql();

    let sql = format!(
        r#"SELECT
            COUNT(*)::bigint AS requests,
            COALESCE(SUM(prompt_tokens), 0)::bigint AS prompt_tokens,
            COALESCE(SUM(completion_tokens), 0)::bigint AS completion_tokens,
            COALESCE(SUM(cache_creation_tokens), 0)::bigint AS cache_creation_tokens,
            COALESCE(SUM(cache_read_tokens), 0)::bigint AS cache_read_tokens,
            COALESCE(SUM(reasoning_tokens), 0)::bigint AS reasoning_tokens,
            {SPEND_TOTAL_COLUMNS},
            COALESCE(AVG(latency_total_ms), 0.0)::double precision AS avg_latency_ms,
            MAX(timestamp) AS last_used_at
        FROM {AUDIT_LOG_JOIN}
        WHERE key_id = $1{where_extra}"#
    );

    // An aggregate with no GROUP BY answers exactly one row.
    filters
        .apply_query_as(sqlx::query_as::<_, KeyUsageTotals>(sqlx::AssertSqlSafe(&*sql)).bind(key_id))
        .fetch_one(&mut *conn)
        .await
}

/// What one key of a list did over a window.
#[derive(sqlx::FromRow)]
pub(crate) struct ListedKeyUsage {
    pub key_id: Uuid,
    pub requests: i64,
    pub amount: f64,
    pub currency_count: i64,
    pub currency: Option<String>,
}

/// The LLM traffic of each of `key_ids` over the window; a key without any has
/// no row. One descent of `(tenant_id, key_id, timestamp DESC)` for each key.
pub(crate) async fn keys_usage(conn: &mut Scoped, key_ids: &[Uuid], window: Window) -> sqlx::Result<Vec<ListedKeyUsage>> {
    let mut filters = AnalyticsFilterBuilder::new(2);
    filters.push_time_window(AUDIT_LOG_WINDOW, window);
    let sql = format!(
        "SELECT g.key_id, COUNT(*)::bigint AS requests, {SPEND_TOTAL_COLUMNS} \
         FROM {AUDIT_LOG_JOIN} WHERE g.key_id = ANY($1){} GROUP BY g.key_id",
        filters.where_sql(),
    );
    filters
        .apply_query_as(sqlx::query_as::<_, ListedKeyUsage>(sqlx::AssertSqlSafe(&*sql)).bind(key_ids))
        .fetch_all(&mut *conn)
        .await
}

/// A user's totals over the window, before the spend is denominated: the
/// caller needs `currency_count` to decide whether a zero needs the tenant's
/// fallback currency.
#[derive(sqlx::FromRow)]
pub(crate) struct UserUsageTotals {
    pub requests: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cache_creation_tokens: i64,
    pub cache_read_tokens: i64,
    pub reasoning_tokens: i64,
    pub amount: f64,
    pub currency_count: i64,
    pub currency: Option<String>,
    pub avg_latency_ms: f64,
}

/// One user's totals over the window, narrowed to `workspace_ids` when given.
pub(crate) async fn user_usage(
    conn: &mut Scoped,
    user_id: Uuid,
    window: Window,
    workspace_ids: Option<&[Uuid]>,
) -> sqlx::Result<UserUsageTotals> {
    let mut filters = AnalyticsFilterBuilder::new(2);
    filters.push_time_window(AUDIT_LOG_WINDOW, window);
    if let Some(ws) = workspace_ids {
        filters.push_workspaces("g.workspace_id", ws);
    }
    let where_extra = filters.where_sql();

    let sql = format!(
        r#"SELECT
            COUNT(*)::bigint AS requests,
            COALESCE(SUM(prompt_tokens), 0)::bigint AS prompt_tokens,
            COALESCE(SUM(completion_tokens), 0)::bigint AS completion_tokens,
            COALESCE(SUM(cache_creation_tokens), 0)::bigint AS cache_creation_tokens,
            COALESCE(SUM(cache_read_tokens), 0)::bigint AS cache_read_tokens,
            COALESCE(SUM(reasoning_tokens), 0)::bigint AS reasoning_tokens,
            {SPEND_TOTAL_COLUMNS},
            COALESCE(AVG(latency_total_ms), 0.0)::double precision AS avg_latency_ms
        FROM {AUDIT_LOG_JOIN}
        WHERE user_id = $1{where_extra}"#
    );

    // An aggregate with no GROUP BY answers exactly one row.
    filters
        .apply_query_as(sqlx::query_as::<_, UserUsageTotals>(sqlx::AssertSqlSafe(&*sql)).bind(user_id))
        .fetch_one(&mut *conn)
        .await
}

/// The portal's figures for one scope, for one of its keys, or for one member
/// of a workspace.
#[derive(sqlx::FromRow)]
pub(crate) struct PortalUsage {
    pub requests: i64,
    pub tokens: i64,
    pub amount: f64,
    pub currency_count: i64,
    pub currency: Option<String>,
}

/// The portal's totals for one scope. `gateway_audit.workspace_id` is the issuing key's
/// workspace, so it confines an `ak-` key's totals.
///
/// The portal's usage figures — these totals, [`portal_daily`],
/// [`portal_per_key`] and [`workspace_member_usage`] — count one population: LLM requests (the ones
/// that carry tokens and cost), attributed to the workspace stamped on the
/// row. Keep them in step: the per-key rows sum to the part of these totals
/// made with the scope's live keys.
pub(crate) async fn portal_totals(
    conn: &mut Scoped,
    scope: &PortalDataScope,
    (start_ts, end_ts): Window,
) -> sqlx::Result<PortalUsage> {
    let sql = format!(
        r#"SELECT COUNT(*)::bigint AS requests,
                  COALESCE(SUM(prompt_tokens + completion_tokens), 0)::bigint AS tokens,
                  COALESCE(SUM(cost), 0.0)::float8 AS amount,
                  {CURRENCIES_HELD}::bigint AS currency_count,
                  {CURRENCY_HELD} AS currency
           FROM {AUDIT_LOG_JOIN}
           WHERE ($1::uuid IS NULL OR g.user_id = $1){window}
             AND ($4::uuid IS NULL OR g.workspace_id = $4)"#,
        window = window_sql(AUDIT_LOG_WINDOW, 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
    .bind(scope.user_id())
    .bind(start_ts)
    .bind(end_ts)
    .bind(scope.workspace_id())
    .fetch_one(&mut *conn)
    .await
}

/// One UTC day of a scope's traffic, or (`day` = `None`) the whole window.
#[derive(sqlx::FromRow)]
pub(crate) struct PortalDayUsage {
    /// 00:00 UTC of the day; `None` on the window's total.
    pub day: Option<DateTime<Utc>>,
    pub requests: i64,
    pub amount: f64,
    pub currency_count: i64,
    pub currency: Option<String>,
}

/// The scope's LLM requests and spend per UTC day over the window, plus one
/// row (`day` = `None`) for the whole window — the same population as
/// [`portal_totals`], so the days sum to the total and the total's currency
/// count is exact (it is not derivable from the days' counts). Days without
/// traffic have no row.
///
/// Cost: the portal Home reads it with the caller's own scope over 7 days, so
/// it walks the caller's rows of that week on `gateway_audit (tenant_id,
/// user_id, timestamp)` and their `llm_audit` rows by key — one aggregate, no
/// other user's rows.
pub(crate) async fn portal_daily(
    conn: &mut Scoped,
    scope: &PortalDataScope,
    (start_ts, end_ts): Window,
) -> sqlx::Result<Vec<PortalDayUsage>> {
    let sql = format!(
        r#"SELECT date_trunc('day', g.timestamp, 'UTC') AS day,
                  COUNT(*)::bigint AS requests,
                  COALESCE(SUM(cost), 0.0)::float8 AS amount,
                  {CURRENCIES_HELD}::bigint AS currency_count,
                  {CURRENCY_HELD} AS currency
           FROM {AUDIT_LOG_JOIN}
           WHERE ($1::uuid IS NULL OR g.user_id = $1){window}
             AND ($4::uuid IS NULL OR g.workspace_id = $4)
           GROUP BY GROUPING SETS ((date_trunc('day', g.timestamp, 'UTC')), ())"#,
        window = window_sql(AUDIT_LOG_WINDOW, 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
    .bind(scope.user_id())
    .bind(start_ts)
    .bind(end_ts)
    .bind(scope.workspace_id())
    .fetch_all(&mut *conn)
    .await
}

/// One live key of the scope with its traffic over the window.
#[derive(sqlx::FromRow)]
pub(crate) struct PortalKeyUsageRow {
    pub id: Uuid,
    pub key_prefix: String,
    pub name: Option<String>,
    pub workspace: String,
    pub workspace_id: Uuid,
    #[sqlx(flatten)]
    pub usage: PortalUsage,
    pub last_used: Option<DateTime<Utc>>,
}

/// Every live key of the scope, busiest first — a key with no traffic in the
/// window is listed with zeros. `last_used` is the key's latest request of any
/// kind; the counts are its LLM requests, like the totals.
pub(crate) async fn portal_per_key(
    conn: &mut Scoped,
    scope: &PortalDataScope,
    (start_ts, end_ts): Window,
) -> sqlx::Result<Vec<PortalKeyUsageRow>> {
    let sql = format!(
        r#"SELECT k.id, k.key_prefix, k.name, w.name as workspace, k.workspace_id,
                  COUNT(a.request_id)::bigint as requests,
                  COALESCE(SUM(a.prompt_tokens + a.completion_tokens), 0)::bigint as tokens,
                  COALESCE(SUM(a.cost), 0.0)::float8 as amount,
                  {CURRENCIES_HELD}::bigint as currency_count,
                  {CURRENCY_HELD} as currency,
                  MAX(g.timestamp) as last_used
           FROM api_keys k
           LEFT JOIN gateway_audit g ON g.key_id = k.id{gateway_window}
           LEFT JOIN llm_audit a ON a.request_id = g.request_id AND a.timestamp = g.timestamp{llm_window}
           JOIN workspaces w ON w.id = k.workspace_id
           WHERE ($1::uuid IS NULL OR k.user_id = $1) AND k.revoked_at IS NULL
             AND ($4::uuid IS NULL OR k.workspace_id = $4)
           GROUP BY k.tenant_id, k.id, k.key_prefix, k.name, k.workspace_id, w.name
           ORDER BY requests DESC, k.id"#,
        gateway_window = window_sql(&["g.timestamp"], 2, 3),
        llm_window = window_sql(&["a.timestamp"], 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
    .bind(scope.user_id())
    .bind(start_ts)
    .bind(end_ts)
    .bind(scope.workspace_id())
    .fetch_all(&mut *conn)
    .await
}

/// One member of a workspace with their traffic in it.
#[derive(sqlx::FromRow)]
pub(crate) struct WorkspaceMemberUsageRow {
    pub user_id: Uuid,
    pub email: String,
    #[sqlx(flatten)]
    pub usage: PortalUsage,
}

/// Each member of `workspace_id` with their traffic **in this workspace**
/// only (the workspace stamped on the row), busiest first; `exclude_email`
/// (the internal agent account) is left out. The traffic is summed per user
/// before the members are joined: joined first, the workspace's requests are
/// read again for each member.
pub(crate) async fn workspace_member_usage(
    conn: &mut Scoped,
    workspace_id: Uuid,
    (start_ts, end_ts): Window,
    exclude_email: &str,
) -> sqlx::Result<Vec<WorkspaceMemberUsageRow>> {
    let sql = format!(
        r#"WITH used AS MATERIALIZED (
               SELECT g.user_id, COUNT(*)::bigint AS requests,
                      COALESCE(SUM(a.prompt_tokens + a.completion_tokens), 0)::bigint AS tokens,
                      {SPEND_TOTAL_COLUMNS}
               FROM {AUDIT_LOG_JOIN}
               WHERE g.workspace_id = $1{window}
               GROUP BY g.tenant_id, g.user_id
           )
           SELECT u.id AS user_id, u.email,
                  COALESCE(used.requests, 0) AS requests, COALESCE(used.tokens, 0) AS tokens,
                  COALESCE(used.amount, 0) AS amount, COALESCE(used.currency_count, 0) AS currency_count, used.currency
           FROM workspace_members m
           JOIN users u ON u.id = m.user_id
           LEFT JOIN used ON used.user_id = m.user_id
           WHERE m.workspace_id = $1 AND u.email <> $4
           ORDER BY requests DESC, u.id"#,
        window = window_sql(AUDIT_LOG_WINDOW, 2, 3),
    );
    sqlx::query_as::<_, WorkspaceMemberUsageRow>(sqlx::AssertSqlSafe(&*sql))
    .bind(workspace_id)
    .bind(start_ts)
    .bind(end_ts)
    .bind(exclude_email)
    .fetch_all(&mut *conn)
    .await
}

/// The agent's own traffic over the window, before the spend is denominated.
#[derive(sqlx::FromRow)]
pub(crate) struct AgentUsage {
    pub requests: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub amount: f64,
    pub currency_count: i64,
    pub currency: Option<String>,
    pub errors: i64,
}

/// The agent's own traffic over the window — rows stamped `source = 'agent'`
/// at ingestion.
pub(crate) async fn agent_usage(
    conn: &mut Scoped,
    tenant_id: TenantId,
    (start_ts, end_ts): Window,
) -> sqlx::Result<AgentUsage> {
    // An aggregate with no GROUP BY answers exactly one row.
    let sql = format!(
        "SELECT COUNT(*)::bigint AS requests, \
         COALESCE(SUM(prompt_tokens),0)::bigint AS prompt_tokens, \
         COALESCE(SUM(completion_tokens),0)::bigint AS completion_tokens, \
         {SPEND_TOTAL_COLUMNS}, \
         COUNT(*) FILTER (WHERE {final})::bigint AS errors \
         FROM {AUDIT_LOG_JOIN} \
         WHERE tenant_id = $1 AND source = 'agent'{window}",
        window = window_sql(AUDIT_LOG_WINDOW, 2, 3),
        final = super::failures::final_in((2, 3)),
    );
    let mut tx = super::begin_without_jit(conn).await?;
    let usage = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id.as_uuid())
        .bind(start_ts)
        .bind(end_ts)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(usage)
}

/// Whose spend [`budget_window_spend`] sums: the members of one workspace
/// (narrowed to one user when set), or one key.
#[derive(Debug, Clone, Copy)]
pub(crate) enum BudgetSpendOf {
    Members { workspace_id: WorkspaceId, user_id: Option<UserId> },
    Key(KeyId),
}

/// The budget windows of one instant, each `[start, end)`: the UTC day and the
/// 30-day block containing it. The block always contains the day (a block
/// boundary is a day boundary).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct BudgetWindows {
    pub daily: Window,
    pub monthly: Window,
}

/// Priced spend in `currency` per scope id — the user (members) or the key —
/// as `(scope_id, daily, monthly)` in whole units of the currency. A scope
/// with no priced row is absent.
///
/// The figure a budget counter is seeded from: the `cost` the gateway accrues
/// to a budget per request. Rows in another currency predate the tenant's
/// current one, whose change resets every budget counter, so they are not
/// summed. One aggregate over the monthly block, the day's share filtered from
/// it; the window is stated on both tables of the join. Cost: the read walks
/// that scope's rows of the block on its `(tenant_id, workspace_id | key_id,
/// timestamp)` index.
pub(crate) async fn budget_window_spend(
    conn: &mut Scoped,
    of: BudgetSpendOf,
    currency: &str,
    windows: BudgetWindows,
) -> sqlx::Result<Vec<(Uuid, f64, f64)>> {
    let (scope_col, filter): (&'static str, &'static str) = match of {
        BudgetSpendOf::Members { .. } => {
            ("g.user_id", " AND g.workspace_id = $6 AND ($7::uuid IS NULL OR g.user_id = $7)")
        }
        BudgetSpendOf::Key(_) => ("g.key_id", " AND g.key_id = $6"),
    };
    let sql = format!(
        "SELECT {scope_col} AS scope_id, \
                COALESCE(SUM(a.cost) FILTER (WHERE g.timestamp >= $3 AND g.timestamp < $4), 0.0)::float8 AS daily, \
                COALESCE(SUM(a.cost), 0.0)::float8 AS monthly \
           FROM {AUDIT_LOG_JOIN} \
          WHERE a.cost > 0 AND a.cost_currency = $5{window}{filter} \
          GROUP BY {scope_col}",
        window = window_sql(AUDIT_LOG_WINDOW, 1, 2),
    );
    let q = sqlx::query_as::<_, (Uuid, f64, f64)>(sqlx::AssertSqlSafe(sql))
        .bind(windows.monthly.0)
        .bind(windows.monthly.1)
        .bind(windows.daily.0)
        .bind(windows.daily.1)
        .bind(currency);
    let q = match of {
        BudgetSpendOf::Members { workspace_id, user_id } => q.bind(workspace_id.uuid()).bind(user_id.map(UserId::uuid)),
        BudgetSpendOf::Key(key_id) => q.bind(key_id.uuid()),
    };
    q.fetch_all(&mut *conn).await
}
