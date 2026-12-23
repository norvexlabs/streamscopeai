//! The analytics dashboards' fact reads, one module per dashboard family.

pub(crate) mod a2a;
pub(crate) mod mcp;
pub(crate) mod servers;
pub(crate) mod tools;
pub(crate) mod usage;
pub(crate) mod web;

use chrono::{DateTime, Duration, Utc};

use crate::audit_store::failures::FINAL_CALL;
use crate::audit_store::filters::{AnalyticsFilterBuilder, window_sql};
use crate::db::tenant::Scoped;
use crate::routes::analytics::PreviousCalls;

/// The window `window` is compared with: the one of the same length before it,
/// cut where `window` itself has not happened yet (`now`). A day that is six
/// hours old is compared with the first six hours of the day before, never with
/// all of it — that would read as a fall.
fn window_before(
    (start, end): (DateTime<Utc>, DateTime<Utc>),
    now: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let before = start - (end - start);
    (before, before + (end.min(now) - start).max(Duration::zero()))
}

/// [`window_before`], or `None` when the tenant's retention has removed part of
/// it: a change measured against a window whose rows are gone reads as growth
/// that never happened.
async fn previous_window(
    conn: &mut Scoped,
    window: (DateTime<Utc>, DateTime<Utc>),
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let retained = crate::retention::load_retention_days_conn(conn).await;
    let now = Utc::now();
    retained_previous(window_before(window, now), now - Duration::days(retained))
}

/// One protocol's calls in the window before `window`, under the dashboard's own
/// scope: `filters` bind from `$3` over `gateway_audit g` and `users u`.
async fn previous_calls(
    conn: &mut Scoped,
    window: (DateTime<Utc>, DateTime<Utc>),
    kind: &'static str,
    mut filters: AnalyticsFilterBuilder,
) -> sqlx::Result<Option<PreviousCalls>> {
    let Some((start, end)) = previous_window(&mut *conn, window).await else { return Ok(None) };
    filters.push_eq_str("g.kind", kind);
    let sql = format!(
        "SELECT COUNT(*)::bigint AS calls, COUNT(*) FILTER (WHERE {final_call})::bigint AS errors, \
            COUNT(DISTINCT g.user_id)::bigint AS unique_users \
         FROM gateway_audit g LEFT JOIN users u ON u.id = g.user_id \
         WHERE TRUE{}{}",
        window_sql(&["g.timestamp"], 1, 2),
        filters.where_sql(),
        final_call = *FINAL_CALL,
    );
    filters
        .apply_query_as(sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(start).bind(end))
        .fetch_one(&mut *conn)
        .await
        .map(Some)
}

/// The window and the retention cutoff are each measured from their own "now", a
/// request's work apart: without this slack a window of exactly half the
/// retention is never compared. The purge runs hours apart, so nothing it spans
/// is gone.
const CLOCK_SLACK: Duration = Duration::minutes(1);

/// A previous window, when the oldest instant still retained is not inside it.
fn retained_previous(
    previous: (DateTime<Utc>, DateTime<Utc>),
    oldest_kept: DateTime<Utc>,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    (previous.0 + CLOCK_SLACK >= oldest_kept).then_some(previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_previous_window_is_compared_only_while_all_of_it_is_retained() {
        let end = DateTime::parse_from_rfc3339("2026-12-18T00:00:00Z").unwrap().to_utc();
        let window = (end - Duration::days(7), end);
        let before = window.0 - Duration::days(7);
        let window = window_before(window, end);
        assert_eq!(window, (before, end - Duration::days(7)));
        assert_eq!(retained_previous(window, before), Some(window));
        // The cutoff read moments after the window was resolved: still whole.
        assert_eq!(retained_previous(window, before + Duration::seconds(5)), Some(window));
        assert_eq!(retained_previous(window, before + CLOCK_SLACK + Duration::seconds(1)), None);
    }

    #[test]
    fn a_period_that_is_not_over_is_compared_with_the_same_part_of_the_one_before() {
        let today = DateTime::parse_from_rfc3339("2026-12-18T00:00:00Z").unwrap().to_utc();
        let window = (today, today + Duration::days(1));
        let yesterday = today - Duration::days(1);
        let six = Duration::hours(6);
        assert_eq!(window_before(window, today + six), (yesterday, yesterday + six));
        // Over, or wholly ahead.
        assert_eq!(window_before(window, window.1), (yesterday, today));
        assert_eq!(window_before(window, yesterday), (yesterday, yesterday));
    }
}
