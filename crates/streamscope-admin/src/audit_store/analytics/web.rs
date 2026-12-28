//! The web (search / fetch) dashboard, over `web_audit` joined to its
//! `gateway_audit` row.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::audit_store::failures::FINAL_CALL;
use crate::audit_store::filters::{WEB_AUDIT_WINDOW, AnalyticsFilterBuilder, window_sql};
use crate::db::tenant::Scoped;
use crate::sql_pattern::contains_pattern;
use crate::routes::audit::AuditKind;
use crate::routes::drill::{AuditDrill, DrillDown, DrillScope};
use crate::routes::{ApiError, parse_workspace_ids};
use crate::routes::analytics::{
    WebDashboardItem, WebDashboardPanel, WebDashboardQuery, WebDashboardSummary,
};

/// The web dashboard's metric cards over the window.
pub(crate) async fn web_dashboard_summary(
    conn: &mut Scoped,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    query: &WebDashboardQuery,
) -> Result<WebDashboardSummary, ApiError> {
    let mut sql = format!(
        "SELECT \
            COUNT(*)::BIGINT AS requests, \
            COUNT(*) FILTER (WHERE w.operation = 'search')::BIGINT AS searches, \
            COUNT(*) FILTER (WHERE w.operation = 'fetch')::BIGINT AS fetches, \
            COUNT(DISTINCT g.user_id) FILTER (WHERE g.user_id IS NOT NULL)::BIGINT AS unique_users, \
            COUNT(DISTINCT split_part(split_part(w.query, '://', 2), '/', 1)) \
                FILTER ( \
                    WHERE w.operation = 'fetch' \
                      AND w.query IS NOT NULL \
                      AND split_part(split_part(w.query, '://', 2), '/', 1) != '' \
                )::BIGINT AS unique_hosts, \
            COUNT(*) FILTER ( \
                WHERE {final_call} \
            )::BIGINT AS errors, \
            COUNT(*) FILTER (WHERE {blocked_any})::BIGINT AS blocked, \
            COUNT(*) FILTER (WHERE {ssrf})::BIGINT AS ssrf_blocks, \
            COUNT(*) FILTER (WHERE {url_filtered})::BIGINT AS domain_filter_denies, \
            PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY g.latency_total_ms) AS p50_latency_ms, \
            PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY g.latency_total_ms) AS p95_latency_ms, \
            PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY g.latency_total_ms) AS p99_latency_ms, \
            COUNT(*) FILTER (WHERE g.latency_total_ms > 10000)::BIGINT AS slow_count \
         FROM {join} \
         LEFT JOIN users u ON u.id = g.user_id \
         WHERE TRUE{window}",
        join = crate::audit_store::filters::WEB_AUDIT_JOIN,
        final_call = *FINAL_CALL,
        window = window_sql(WEB_AUDIT_WINDOW, 1, 2),
        blocked_any = BADGE_BLOCKED_ANY,
        ssrf = BADGE_SSRF,
        url_filtered = BADGE_URL_FILTERED,
    );
    let filters = scope_filters(query, 3);
    sql.push_str(filters.where_sql());

    let q = sqlx::query_as::<_, WebSummaryRow>(sqlx::AssertSqlSafe(&*sql)).bind(start).bind(end);
    let q = filters.apply_query_as(q);
    let row = q.fetch_one(&mut *conn).await.map_err(|e| {
        tracing::error!("web dashboard summary: {e}");
        ApiError::internal("failed to query web dashboard summary")
    })?;

    let previous = super::previous_calls(&mut *conn, (start, end), "web", scope_filters(query, 3)).await.map_err(|e| {
        tracing::error!("web dashboard previous window: {e}");
        ApiError::internal("failed to query the previous window")
    })?;

    let (requests, errors, blocked) = (row.requests.unwrap_or(0), row.errors.unwrap_or(0), row.blocked.unwrap_or(0));
    Ok(WebDashboardSummary {
        requests,
        searches: row.searches.unwrap_or(0),
        fetches: row.fetches.unwrap_or(0),
        unique_users: row.unique_users.unwrap_or(0),
        unique_hosts: row.unique_hosts.unwrap_or(0),
        errors,
        errors_drill_down: DrillDown::audit(requests, web_drill(query, start, end)()).failed(errors),
        blocked,
        blocked_drill_down: (blocked > 0)
            .then(|| DrillDown::audit(blocked, AuditDrill { badges: Some(BLOCKED_CODES.join(",")), ..web_drill(query, start, end)() })),
        ssrf_blocks: row.ssrf_blocks.unwrap_or(0),
        domain_filter_denies: row.domain_filter_denies.unwrap_or(0),
        p50_latency_ms: row.p50_latency_ms.unwrap_or(0.0),
        p95_latency_ms: row.p95_latency_ms.unwrap_or(0.0),
        p99_latency_ms: row.p99_latency_ms.unwrap_or(0.0),
        slow_count: row.slow_count.unwrap_or(0),
        previous,
    })
}

/// The top fetched hosts of the window.
pub(crate) async fn web_dashboard_by_host(
    conn: &mut Scoped,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    query: &WebDashboardQuery,
) -> Result<WebDashboardPanel, ApiError> {
    let limit = query.resolved_limit();

    // by-host pivots fetch URLs to their host. The `operation = 'fetch'`
    // predicate is forced here even if the caller passed
    // `operation=search` — by-host on search rows is meaningless.
    let host_expr = crate::audit_store::filters::WEB_HOST_SQL;
    let mut sql = format!(
        "SELECT \
            {host_expr} AS key, \
            COUNT(*)::BIGINT AS requests, \
            COUNT(*) FILTER ( \
                WHERE {final_call} \
            )::BIGINT AS errors, \
            PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY g.latency_total_ms) AS p95_latency_ms, \
            MAX(timestamp) AS last_used, \
            COALESCE(SUM(w.bytes_out), 0)::BIGINT AS bytes_out, \
            (SUM(COUNT(*)) OVER ())::BIGINT AS panel_total \
         FROM {join} \
         LEFT JOIN users u ON u.id = g.user_id \
         WHERE TRUE{window} \
           AND w.operation = 'fetch' \
           AND w.query IS NOT NULL \
           AND {host_expr} != ''",
        join = crate::audit_store::filters::WEB_AUDIT_JOIN,
        final_call = *FINAL_CALL,
        window = window_sql(WEB_AUDIT_WINDOW, 1, 2),
    );
    let filters = scope_filters(query, 3);
    sql.push_str(filters.where_sql());
    let next_idx = filters.next_bind_idx();
    let order = query.sort_by.unwrap_or_default().order_sql();
    sql.push_str(&format!(
        " GROUP BY {host_expr} \
          ORDER BY {order}, key \
          LIMIT ${next_idx}"
    ));

    let q = sqlx::query_as::<_, WebHostRow>(sqlx::AssertSqlSafe(&*sql)).bind(start).bind(end);
    let q = filters.apply_query_as(q).bind(limit);

    let rows = q.fetch_all(&mut *conn).await.map_err(|e| {
        tracing::error!("web dashboard by-host: {e}");
        ApiError::internal("failed to query web by-host")
    })?;

    let web = web_drill(query, start, end);
    let total_requests = rows.first().map(|r| r.panel_total).unwrap_or(0);
    let items = rows
        .into_iter()
        .map(|r| {
            let calls = DrillDown::audit(
                r.requests,
                AuditDrill { operation: Some("fetch".to_owned()), host: Some(r.key.clone()), ..web() },
            );
            WebDashboardItem {
                errors_drill_down: calls.failed(r.errors),
                drill_down: Some(calls),
                key: r.key,
                requests: r.requests,
                errors: r.errors,
                p95_latency_ms: r.p95_latency_ms,
                last_used: r.last_used,
                bytes_out: Some(r.bytes_out),
                avg_result_count: None,
                user_email: None,
                user_id: None,
            }
        })
        .collect();
    Ok(WebDashboardPanel { items, total_requests })
}

/// The top search queries of the window.
pub(crate) async fn web_dashboard_by_query(
    conn: &mut Scoped,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    query: &WebDashboardQuery,
) -> Result<WebDashboardPanel, ApiError> {
    let limit = query.resolved_limit();

    let mut sql = format!(
        "SELECT \
            {query_key} AS key, \
            COUNT(*)::BIGINT AS requests, \
            COUNT(*) FILTER ( \
                WHERE {final_call} \
            )::BIGINT AS errors, \
            PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY g.latency_total_ms) AS p95_latency_ms, \
            MAX(timestamp) AS last_used, \
            AVG(w.result_count::DOUBLE PRECISION) AS avg_result_count, \
            (SUM(COUNT(*)) OVER ())::BIGINT AS panel_total \
         FROM {join} \
         LEFT JOIN users u ON u.id = g.user_id \
         WHERE TRUE{window} \
           AND w.operation = 'search' \
           AND w.query IS NOT NULL \
           AND trim(w.query) != ''",
        join = crate::audit_store::filters::WEB_AUDIT_JOIN,
        final_call = *FINAL_CALL,
        window = window_sql(WEB_AUDIT_WINDOW, 1, 2),
        query_key = crate::audit_store::filters::WEB_QUERY_KEY_SQL,
    );
    let filters = scope_filters(query, 3);
    sql.push_str(filters.where_sql());
    let next_idx = filters.next_bind_idx();
    let order = query.sort_by.unwrap_or_default().order_sql();
    let query_key = crate::audit_store::filters::WEB_QUERY_KEY_SQL;
    sql.push_str(&format!(
        " GROUP BY {query_key} \
          ORDER BY {order}, key \
          LIMIT ${next_idx}"
    ));

    let q = sqlx::query_as::<_, WebQueryRow>(sqlx::AssertSqlSafe(&*sql)).bind(start).bind(end);
    let q = filters.apply_query_as(q).bind(limit);

    let rows = q.fetch_all(&mut *conn).await.map_err(|e| {
        tracing::error!("web dashboard by-query: {e}");
        ApiError::internal("failed to query web by-query")
    })?;

    let web = web_drill(query, start, end);
    let total_requests = rows.first().map(|r| r.panel_total).unwrap_or(0);
    let items = rows
        .into_iter()
        .map(|r| {
            let calls = DrillDown::audit(
                r.requests,
                AuditDrill { operation: Some("search".to_owned()), web_query: Some(r.key.clone()), ..web() },
            );
            WebDashboardItem {
                errors_drill_down: calls.failed(r.errors),
                drill_down: Some(calls),
                key: r.key,
                requests: r.requests,
                errors: r.errors,
                p95_latency_ms: r.p95_latency_ms,
                last_used: r.last_used,
                bytes_out: None,
                avg_result_count: r.avg_result_count,
                user_email: None,
                user_id: None,
            }
        })
        .collect();
    Ok(WebDashboardPanel { items, total_requests })
}

/// The top web users of the window.
pub(crate) async fn web_dashboard_by_user(
    conn: &mut Scoped,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    query: &WebDashboardQuery,
) -> Result<WebDashboardPanel, ApiError> {
    let limit = query.resolved_limit();

    let mut sql = format!(
        "SELECT \
            COALESCE(u.display_name, u.email, g.user_id::TEXT) AS key, \
            u.email AS user_email, \
            g.user_id AS user_id, \
            COUNT(*)::BIGINT AS requests, \
            COUNT(*) FILTER ( \
                WHERE {final_call} \
            )::BIGINT AS errors, \
            PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY g.latency_total_ms) AS p95_latency_ms, \
            MAX(timestamp) AS last_used, \
            (SUM(COUNT(*)) OVER ())::BIGINT AS panel_total \
         FROM {join} \
         LEFT JOIN users u ON u.id = g.user_id \
         WHERE TRUE{window} \
           AND g.user_id IS NOT NULL",
        join = crate::audit_store::filters::WEB_AUDIT_JOIN,
        final_call = *FINAL_CALL,
        window = window_sql(WEB_AUDIT_WINDOW, 1, 2),
    );
    let filters = scope_filters(query, 3);
    sql.push_str(filters.where_sql());
    let next_idx = filters.next_bind_idx();
    let order = query.sort_by.unwrap_or_default().order_sql();
    sql.push_str(&format!(
        " GROUP BY u.display_name, u.email, g.user_id \
          ORDER BY {order}, key, g.user_id \
          LIMIT ${next_idx}"
    ));

    let q = sqlx::query_as::<_, WebUserRow>(sqlx::AssertSqlSafe(&*sql)).bind(start).bind(end);
    let q = filters.apply_query_as(q).bind(limit);

    let rows = q.fetch_all(&mut *conn).await.map_err(|e| {
        tracing::error!("web dashboard by-user: {e}");
        ApiError::internal("failed to query web by-user")
    })?;

    let web = web_drill(query, start, end);
    let total_requests = rows.first().map(|r| r.panel_total).unwrap_or(0);
    let items = rows
        .into_iter()
        .map(|r| {
            let calls = r.user_id.map(|id| DrillDown::audit(r.requests, AuditDrill { user_id: Some(id), ..web() }));
            WebDashboardItem {
                errors_drill_down: calls.as_ref().and_then(|d| d.failed(r.errors)),
                drill_down: calls,
                key: r.key,
                requests: r.requests,
                errors: r.errors,
                p95_latency_ms: r.p95_latency_ms,
                last_used: r.last_used,
                bytes_out: None,
                avg_result_count: None,
                user_email: r.user_email,
                user_id: r.user_id,
            }
        })
        .collect();
    Ok(WebDashboardPanel { items, total_requests })
}

/// The Audit list of the web rows a panel counts, before its own key.
fn web_drill(query: &WebDashboardQuery, start: DateTime<Utc>, end: DateTime<Utc>) -> impl Fn() -> AuditDrill {
    let scope = DrillScope {
        user_id: query.user_id,
        user_email: query.user_email.clone(),
        ..DrillScope::window(start, end)
    };
    move || AuditDrill { kind: Some(AuditKind::Web), ..scope.audit() }
}

/// The scope filters shared by all four web-dashboard reads — user,
/// workspaces, user email — bound from `first_bind_idx`. The email
/// filter reads `u.email`, so each read joins `users u`.
fn scope_filters(query: &WebDashboardQuery, first_bind_idx: u32) -> AnalyticsFilterBuilder {
    let mut f = AnalyticsFilterBuilder::new(first_bind_idx);
    let ws = parse_workspace_ids(&query.workspace_ids);
    f.push_scope(None, query.user_id, ws.as_deref());
    if let Some(email) = &query.user_email {
        f.push_ilike("COALESCE(u.email, '')", &contains_pattern(email));
    }
    f
}

// Postgres JSONB array containment predicates for the badge codes the
// summary KPI tile and breakdown panels care about. Each constant is an
// `EXISTS(...)`-style fragment that goes inside a `COUNT(*) FILTER (WHERE …)`.
const BADGE_URL_FILTERED: &str = "w.badges @> '[{\"code\":\"web_url_filtered\"}]'::jsonb";

const BADGE_SSRF: &str = "w.badges @> '[{\"code\":\"web_ssrf_refused\"}]'::jsonb";

const BADGE_BLOCKED_ANY: &str = "(\
    w.badges @> '[{\"code\":\"web_blocked\"}]'::jsonb \
 OR w.badges @> '[{\"code\":\"web_ssrf_refused\"}]'::jsonb \
 OR w.badges @> '[{\"code\":\"web_scheme_refused\"}]'::jsonb \
 OR w.badges @> '[{\"code\":\"web_url_filtered\"}]'::jsonb \
 OR w.badges @> '[{\"code\":\"web_all_results_filtered\"}]'::jsonb \
 OR w.badges @> '[{\"code\":\"web_rate_limited\"}]'::jsonb\
)";

/// The codes `BADGE_BLOCKED_ANY` looks for, as the list's `badges` filter names them.
const BLOCKED_CODES: [&str; 6] =
    ["web_blocked", "web_ssrf_refused", "web_scheme_refused", "web_url_filtered", "web_all_results_filtered", "web_rate_limited"];

#[cfg(test)]
mod tests {
    use super::*;

    /// The figure and the list it opens are of the same badges, each one the
    /// list accepts.
    #[test]
    fn the_blocked_figure_opens_the_list_it_counts() {
        assert_eq!(BADGE_BLOCKED_ANY.matches("\"code\"").count(), BLOCKED_CODES.len());
        for code in BLOCKED_CODES {
            assert!(BADGE_BLOCKED_ANY.contains(&format!("\"{code}\"")), "{code}");
        }
        let listed: crate::routes::BadgeFilter = BLOCKED_CODES.join(",").parse().unwrap();
        assert_eq!(listed.with.codes.len(), BLOCKED_CODES.len());
    }
}

#[derive(sqlx::FromRow)]
struct WebSummaryRow {
    requests: Option<i64>,
    searches: Option<i64>,
    fetches: Option<i64>,
    unique_users: Option<i64>,
    unique_hosts: Option<i64>,
    errors: Option<i64>,
    blocked: Option<i64>,
    ssrf_blocks: Option<i64>,
    domain_filter_denies: Option<i64>,
    p50_latency_ms: Option<f64>,
    p95_latency_ms: Option<f64>,
    p99_latency_ms: Option<f64>,
    slow_count: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct WebHostRow {
    key: String,
    requests: i64,
    errors: i64,
    p95_latency_ms: Option<f64>,
    last_used: chrono::DateTime<chrono::Utc>,
    bytes_out: i64,
    panel_total: i64,
}

#[derive(sqlx::FromRow)]
struct WebQueryRow {
    key: String,
    requests: i64,
    errors: i64,
    p95_latency_ms: Option<f64>,
    last_used: chrono::DateTime<chrono::Utc>,
    avg_result_count: Option<f64>,
    panel_total: i64,
}

#[derive(sqlx::FromRow)]
struct WebUserRow {
    key: String,
    requests: i64,
    errors: i64,
    p95_latency_ms: Option<f64>,
    last_used: chrono::DateTime<chrono::Utc>,
    user_email: Option<String>,
    user_id: Option<Uuid>,
    panel_total: i64,
}
