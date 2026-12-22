//! The guardrail predicates — the attention form (a finding or a scan that
//! could not complete) and the per-category finding form — and the detections
//! since a point in time, read from the `guardrail` badges of model requests
//! (`llm_audit`) and of calls to a tool or an agent (`mcp_audit`, `a2a_audit`,
//! `web_audit`).

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::db::tenant::Scoped;
use super::filters::{
    A2A_AUDIT_JOIN, A2A_AUDIT_WINDOW, AUDIT_LOG_JOIN, AUDIT_LOG_WINDOW, MCP_AUDIT_JOIN, MCP_AUDIT_WINDOW, WEB_AUDIT_JOIN,
    WEB_AUDIT_WINDOW, since_sql,
};

/// Badge containment predicate for `<col>.badges`: a `guardrail` badge whose
/// `categories` array includes one of `cats` (and, with `action`, is also of
/// that action). `@>` is key-order-independent and matches array membership.
/// Every input is `&'static str` because all of it is spliced into the SQL
/// text: `col` / `action` are literals written here, and `cats` are the
/// compile-time badge tokens of the guardrail categories — none can carry a
/// runtime string.
fn badge_pred(col: &'static str, action: Option<&'static str>, cats: &[&'static str]) -> String {
    let act = action.map(|a| format!(",\"action\":\"{a}\"")).unwrap_or_default();
    let parts: Vec<String> = cats
        .iter()
        .map(|c| {
            format!(
                "{col}.badges @> '[{{\"code\":\"guardrail\",\"categories\":[\"{c}\"]{act}}}]'::jsonb"
            )
        })
        .collect();
    format!("({})", parts.join(" OR "))
}

/// Predicate for "this row is one the guardrail wants an operator to look at":
/// a **finding** (`guardrail`) or a scan the gateway could not complete
/// (`guardrail_error` — a detector outage, or content past the scan window cap
/// that was therefore never classified). Both belong in the same bucket because
/// the operator's question is the same one — *did anything reach the model
/// unscreened?* — and a coverage gap answers it as loudly as a finding does.
///
/// The attention tile and every `has_guardrail` list filter go through this, on
/// every audit kind, so the tile and the list it links to can never disagree
/// about what they are counting. The per-category detection counts below are a
/// different question — findings of the categories an alarm watches — and read
/// `badge_pred`, which a scan that could not complete does not match.
///
/// `alias` is the row's table alias and is `&'static str` by contract: text
/// spliced into a query is a compile-time constant, so a request-derived string
/// cannot reach it.
pub(crate) fn guardrail_badge_predicate(alias: &'static str) -> String {
    format!(
        "({alias}.badges @> '[{{\"code\":\"guardrail\"}}]'::jsonb \
          OR {alias}.badges @> '[{{\"code\":\"guardrail_error\"}}]'::jsonb)"
    )
}

/// The rows a finding is on: the alias of its badges, the join and the window
/// columns, model requests first.
const ARMS: [(&str, &str, &[&str; 2]); 4] = [
    ("a", AUDIT_LOG_JOIN, AUDIT_LOG_WINDOW),
    ("m", MCP_AUDIT_JOIN, MCP_AUDIT_WINDOW),
    ("a2", A2A_AUDIT_JOIN, A2A_AUDIT_WINDOW),
    ("w", WEB_AUDIT_JOIN, WEB_AUDIT_WINDOW),
];

/// How many rows carry a detection.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Detections {
    /// Model requests.
    pub requests: i64,
    /// Calls to a tool or an agent.
    pub calls: i64,
    /// Of both, those whose content was withheld (observe withholds nothing).
    pub blocked: i64,
}

/// Detections of `cats` since `since`. No categories count nothing.
pub(crate) async fn detection_counts(
    conn: &mut Scoped,
    tenant_id: Uuid,
    since: DateTime<Utc>,
    cats: &[&'static str],
) -> sqlx::Result<Detections> {
    if cats.is_empty() {
        return Ok(Detections::default());
    }
    // One pass over each kind of row: a blocked detection is also a detection,
    // so `blocked` filters the rows `found` counts. `tenant_id` is bound on
    // every arm per the tenant-isolation invariant.
    let arms = ARMS.map(|(alias, join, window)| {
        format!(
            "SELECT COUNT(*)::bigint AS found, COUNT(*) FILTER (WHERE {blocked})::bigint AS blocked \
               FROM {join} WHERE g.tenant_id = $1{since} AND {found}",
            blocked = badge_pred(alias, Some("block"), cats),
            found = badge_pred(alias, None, cats),
            since = since_sql(window, 2),
        )
    });
    let mut out = Detections::default();
    for (at, sql) in arms.iter().enumerate() {
        let (found, blocked): (i64, i64) =
            sqlx::query_as(sqlx::AssertSqlSafe(&**sql)).bind(tenant_id).bind(since).fetch_one(&mut *conn).await?;
        *(if at == 0 { &mut out.requests } else { &mut out.calls }) += found;
        out.blocked += blocked;
    }
    Ok(out)
}

/// The most recent row carrying a detection of `cats` since `since`, of any
/// kind; `None` for no categories.
pub(crate) async fn latest_detection(
    conn: &mut Scoped,
    tenant_id: Uuid,
    since: DateTime<Utc>,
    cats: &[&'static str],
) -> sqlx::Result<Option<Uuid>> {
    if cats.is_empty() {
        return Ok(None);
    }
    let arms = ARMS.map(|(alias, join, window)| {
        format!(
            "SELECT {alias}.request_id AS request_id, {alias}.timestamp AS ts FROM {join} \
              WHERE g.tenant_id = $1{since} AND {found}",
            found = badge_pred(alias, None, cats),
            since = since_sql(window, 2),
        )
    });
    let sql = format!("SELECT request_id FROM ({}) u ORDER BY ts DESC LIMIT 1", arms.join(" UNION ALL "));
    sqlx::query_scalar(sqlx::AssertSqlSafe(&*sql)).bind(tenant_id).bind(since).fetch_optional(&mut *conn).await
}
