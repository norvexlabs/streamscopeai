//! The runs list: one row per `ssai run`, read from the requests it sent
//! (`gateway_audit.run_id`). Nothing records a run itself, so a run that sent
//! nothing in the window is not listed, and a run's figures are those of its
//! requests inside the window.
//!
//! **A run is a person and a run id**: the id is the developer's `ssai`'s own
//! choice, so two people's requests naming the same one are two runs. Every
//! read here groups or filters on both.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::filters::{AnalyticsFilterBuilder, FAILED, app_matches_sql, window_sql};
use super::scope::AuditScope;
use crate::db::tenant::Scoped;
use crate::routes::runs::RunSummary;
use crate::routes::{SPEND_TOTAL_COLUMNS, spend_total};
use crate::sql_pattern::contains_pattern;
use streamscope_core::auth::provenance::RecordedAttestation;
use streamscope_core::pricing::Currency;

/// What a runs list is narrowed to, beside whose rows ([`AuditScope`]).
pub(crate) struct RunFilter {
    /// Every read states it: it is what bounds the list's cost.
    pub window: (DateTime<Utc>, DateTime<Utc>),
    pub run_id: Option<Uuid>,
    /// A piece of the person's email.
    pub user_email: Option<String>,
    /// A piece of an app's id or name: the runs that used it at least once.
    pub app_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct PageRow {
    user_id: Uuid,
    run_id: Uuid,
    first_request_at: DateTime<Utc>,
    last_request_at: DateTime<Utc>,
    request_count: i64,
    failed_count: i64,
}

#[derive(sqlx::FromRow)]
struct DetailRow {
    user_id: Uuid,
    run_id: Uuid,
    user_email: Option<String>,
    app_ids: Vec<String>,
    workspace_names: Vec<String>,
    attestation: Option<sqlx::types::Json<RecordedAttestation>>,
    amount: f64,
    currency_count: i64,
    currency: Option<String>,
}

/// The page's statement: which runs, newest last request first. It reads
/// `gateway_audit` alone — every request of the window is grouped before the
/// first row is known, so what it reads per request is what the list costs.
/// The app filter keeps a whole run (`HAVING`), never only its requests from
/// that app.
fn page_sql(filters: &AnalyticsFilterBuilder, by_email: bool, by_app: bool) -> String {
    let mut next = filters.next_bind_idx();
    let mut bind = || {
        next += 1;
        next - 1
    };
    let email = if by_email {
        format!(" AND g.user_id IN (SELECT u.id FROM users u WHERE u.email ILIKE ${})", bind())
    } else {
        String::new()
    };
    let app = if by_app {
        format!(" HAVING BOOL_OR({})", app_matches_sql("g.app_id", bind()))
    } else {
        String::new()
    };
    let (limit, offset) = (bind(), bind());
    format!(
        "SELECT g.user_id, g.run_id, MIN(g.timestamp) AS first_request_at, MAX(g.timestamp) AS last_request_at, \
           COUNT(*) AS request_count, COUNT(*) FILTER (WHERE {FAILED}) AS failed_count \
         FROM gateway_audit g WHERE g.run_id IS NOT NULL{}{email} \
         GROUP BY g.user_id, g.run_id{app} \
         ORDER BY last_request_at DESC, g.run_id DESC, g.user_id DESC LIMIT ${limit} OFFSET ${offset}",
        filters.where_sql()
    )
}

/// What the page's runs used and cost, over the page's own span: the runs of a
/// page stand close in time, so this reads hours where the list reads weeks.
/// `$1` the run ids, the rest from `filters`.
fn detail_sql(filters: &AnalyticsFilterBuilder, (lo, hi): (u32, u32)) -> String {
    format!(
        "SELECT r.user_id, r.run_id, u.email AS user_email, r.app_ids, r.attestation, \
           r.amount, r.currency_count, r.currency, \
           ARRAY(SELECT w.name FROM workspaces w WHERE w.id = ANY(r.workspace_ids) ORDER BY w.name) AS workspace_names \
         FROM (SELECT g.user_id, g.run_id, \
                 COALESCE(ARRAY_AGG(DISTINCT g.app_id) FILTER (WHERE g.app_id IS NOT NULL), '{{}}') AS app_ids, \
                 ARRAY_AGG(DISTINCT g.workspace_id) AS workspace_ids, \
                 (ARRAY_AGG(g.attestation ORDER BY g.timestamp DESC))[1] AS attestation, \
                 {SPEND_TOTAL_COLUMNS} \
               FROM gateway_audit g \
               LEFT JOIN llm_audit a ON a.tenant_id = g.tenant_id AND a.request_id = g.request_id \
                 AND a.timestamp = g.timestamp{} \
               WHERE g.run_id = ANY($1){} \
               GROUP BY g.user_id, g.run_id) r \
         LEFT JOIN users u ON u.id = r.user_id",
        window_sql(&["a.timestamp"], lo, hi),
        filters.where_sql()
    )
}

/// One page of runs (`limit` as given: the caller overfetches for `has_more`).
pub(crate) async fn list_runs(
    conn: &mut Scoped,
    filter: &RunFilter,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<RunSummary>> {
    let mut filters = AnalyticsFilterBuilder::new(1);
    filters.push_time_window(&["g.timestamp"], filter.window);
    filters.push_scope(None, scope.user_id(), scope.workspace_ids());
    if let Some(run_id) = filter.run_id {
        filters.push_eq_uuid("g.run_id", run_id);
    }
    let sql = page_sql(&filters, filter.user_email.is_some(), filter.app_id.is_some());
    let mut q = filters.apply_query_as(sqlx::query_as::<_, PageRow>(sqlx::AssertSqlSafe(&*sql)));
    for text in [&filter.user_email, &filter.app_id].into_iter().flatten() {
        q = q.bind(contains_pattern(text));
    }
    let page = q.bind(limit).bind(offset).fetch_all(&mut *conn).await?;

    let (Some(first), Some(last)) =
        (page.iter().map(|r| r.first_request_at).min(), page.iter().map(|r| r.last_request_at).max())
    else {
        return Ok(Vec::new());
    };
    let mut filters = AnalyticsFilterBuilder::new(2);
    // The span's end is exclusive; Postgres keeps microseconds.
    let span = filters.push_time_window(&["g.timestamp"], (first, last + chrono::Duration::microseconds(1)));
    filters.push_scope(None, scope.user_id(), scope.workspace_ids());
    let sql = detail_sql(&filters, span);
    let ids: Vec<Uuid> = page.iter().map(|r| r.run_id).collect();
    let details: Vec<DetailRow> = filters
        .apply_query_as(sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(ids))
        .fetch_all(&mut *conn)
        .await?;

    // Read once, and only for a run that priced nothing.
    let fallback = if details.iter().any(|d| d.currency_count == 0) {
        crate::routes::pricing::accounting_currency(conn).await
    } else {
        Currency::USD
    };
    let mut details: HashMap<(Uuid, Uuid), DetailRow> =
        details.into_iter().map(|d| ((d.user_id, d.run_id), d)).collect();
    Ok(page
        .into_iter()
        .filter_map(|row| {
            // Absent only when the rows went (a purge) between the two reads.
            let d = details.remove(&(row.user_id, row.run_id))?;
            Some(RunSummary {
                run_id: row.run_id,
                user_id: row.user_id,
                user_email: d.user_email,
                app_ids: d.app_ids,
                workspace_names: d.workspace_names,
                attestation: d.attestation.map(|a| a.0),
                first_request_at: row.first_request_at,
                last_request_at: row.last_request_at,
                request_count: row.request_count,
                failed_count: row.failed_count,
                spend: spend_total(d.currency_count, d.currency, d.amount, fallback),
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::filters::AUDIT_LOG_WINDOW;
    use super::*;

    fn filters() -> AnalyticsFilterBuilder {
        let mut f = AnalyticsFilterBuilder::new(1);
        f.push_time_window(&["g.timestamp"], (Utc::now(), Utc::now()));
        f.push_scope(None, Some(Uuid::nil()), Some(&[Uuid::nil()]));
        f
    }

    #[test]
    fn a_run_is_a_person_and_a_run_id_in_both_reads() {
        for sql in [page_sql(&filters(), false, false), detail_sql(&filters(), (1, 2))] {
            assert!(sql.contains("GROUP BY g.user_id, g.run_id"), "{sql}");
            assert!(sql.contains("g.user_id = $3") && sql.contains("g.workspace_id = ANY($4)"), "{sql}");
        }
    }

    #[test]
    fn the_filters_bind_in_the_order_the_read_binds_them() {
        let sql = page_sql(&filters(), true, true);
        assert!(sql.contains("u.email ILIKE $5"), "{sql}");
        assert!(sql.contains("HAVING BOOL_OR((g.app_id ILIKE $6"), "{sql}");
        assert!(sql.ends_with("LIMIT $7 OFFSET $8"), "{sql}");
        // Positive control: without them, neither is named and the page follows.
        let sql = page_sql(&filters(), false, false);
        assert!(!sql.contains("ILIKE") && sql.ends_with("LIMIT $5 OFFSET $6"), "{sql}");
    }

    #[test]
    fn the_cost_read_states_the_window_on_both_facts() {
        let mut f = AnalyticsFilterBuilder::new(2);
        let span = f.push_time_window(&["g.timestamp"], (Utc::now(), Utc::now()));
        let sql = detail_sql(&f, span);
        for col in AUDIT_LOG_WINDOW {
            assert!(sql.contains(&format!("{col} >= $2")) && sql.contains(&format!("{col} < $3")), "{col}: {sql}");
        }
    }
}
