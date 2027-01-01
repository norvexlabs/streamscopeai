//! What became of a request that failed: the one split of [`FAILED`] behind the
//! dashboard's figures and the audit list each of them opens.
//!
//! A failed request is not always work lost. A coding agent sends a refused or
//! broken request again by itself (the providers' SDKs do, on 408, 409, 429 and
//! 5xx), and its user can stop an answer half way. So the first question is
//! whether the conversation was served after all, and only then whose doing the
//! failure was.

use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use serde::Serialize;
use streamscope_core::audit::{ErrorCategory, FailureKind};
use utoipa::ToSchema;

use super::filters::{AnalyticsFilterBuilder, FAILED};
use super::grain::Grain;
use crate::db::tenant::{Scoped, TenantId};
use crate::routes::AnalyticsScope;
use crate::routes::audit::AuditKind;
use crate::routes::drill::{AuditDrill, DrillDown, DrillScope};

/// What became of a failed request. Each is in exactly one class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum FailureClass {
    /// The client closed the connection: a user who stopped the answer, or a
    /// client that gave up waiting.
    Stopped,
    /// Its conversation was served within [`SERVED_WITHIN`] after it.
    Retried,
    /// The gateway refused it: a limit, a budget, no capacity, the credential
    /// or a policy.
    Refused,
    /// The request itself could not be served: malformed, or for a model that
    /// does not exist.
    Invalid,
    /// A tool or a remote agent answered that its own work failed.
    Tool,
    /// The provider, a server or the gateway failed it.
    Failed,
}

impl FailureClass {
    const ALL: [Self; 6] = [Self::Stopped, Self::Retried, Self::Refused, Self::Invalid, Self::Tool, Self::Failed];

    const fn name(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Retried => "retried",
            Self::Refused => "refused",
            Self::Invalid => "invalid",
            Self::Tool => "tool",
            Self::Failed => "failed",
        }
    }

    /// The class of a failure whose conversation was not served after.
    const fn of(kind: FailureKind) -> Self {
        match kind {
            FailureKind::Stopped => Self::Stopped,
            FailureKind::Refused => Self::Refused,
            FailureKind::Invalid => Self::Invalid,
            FailureKind::Tool => Self::Tool,
            FailureKind::Failed => Self::Failed,
        }
    }

    /// The class [`class_sql`] names, which names no other.
    fn from_name(name: &str) -> Self {
        Self::ALL.into_iter().find(|c| c.name() == name).unwrap_or(Self::Failed)
    }

    /// The class the audit list's `error_category` filter names (`_retried`).
    pub(crate) fn from_filter(value: &str) -> Option<Self> {
        let name = value.strip_prefix('_')?;
        Self::ALL.into_iter().find(|c| c.name() == name)
    }

    pub(crate) fn filter(self) -> String {
        format!("_{}", self.name())
    }

    /// Whether a failure of this class was final: the work was not done, and not
    /// because the client left.
    pub(crate) const fn is_final(self) -> bool {
        !matches!(self, Self::Retried | Self::Stopped)
    }

    /// Whether a row of `gateway_audit g` is in this class.
    pub(crate) fn predicate(self) -> String {
        format!("({FAILED} AND {} = '{}')", class_sql(), self.name())
    }
}

/// A request that failed for good, over `gateway_audit g`: [`FAILED`], in a class
/// that [`FailureClass::is_final`]. Every error figure counts by it and links to
/// the `_final` list. It probes other facts per failed row, so it is for a read
/// of the failures alone, under [`super::begin_without_jit`]; an aggregate over
/// every request counts with [`final_in`].
pub(crate) static FINAL: LazyLock<String> = LazyLock::new(|| {
    let passed: Vec<String> =
        FailureClass::ALL.into_iter().filter(|c| !c.is_final()).map(|c| format!("'{}'", c.name())).collect();
    format!("({FAILED} AND {} NOT IN ({}))", class_sql(), passed.join(", "))
});

/// [`FINAL`] for an aggregate over every request of the window bound at `$lo` and
/// `$hi`: the failures that were passed over are read once, as a set, and a
/// request is looked up in it. Probing from inside the aggregate reads the same
/// rows in the order of its groups, which costs four times as much.
pub(crate) fn final_in((lo, hi): (u32, u32)) -> String {
    format!(
        "({FAILED} AND g.request_id NOT IN (SELECT g.request_id FROM gateway_audit g WHERE {FAILED}{} AND NOT {}))",
        super::filters::window_sql(&["g.timestamp"], lo, hi),
        *FINAL,
    )
}

/// [`FINAL`] over the calls of a protocol other than the models': whether an
/// MCP, web or A2A call was made again is not known, so only the client can have
/// passed it over, and no other fact is read.
pub(crate) static FINAL_CALL: LazyLock<String> = LazyLock::new(|| {
    let left: Vec<String> = ErrorCategory::ALL
        .iter()
        .filter(|c| !FailureClass::of(c.kind()).is_final())
        .map(|c| format!("'{}'", c.as_str()))
        .collect();
    format!("({FAILED} AND g.error_category NOT IN ({}))", left.join(", "))
});

/// The select-list column of a row's class: null for a request that did not fail.
pub(crate) fn class_column() -> String {
    format!("CASE WHEN {FAILED} THEN {} END AS failure_class", class_sql())
}

/// The audit lists' `error_category` filter over `gateway_audit g`: `_any`
/// failure, `_final`, `_none`, one class (`_retried`), or one category, which takes the
/// bind [`bound_category`] gives.
pub(crate) fn push_failure_filter(sql: &mut String, filter: Option<&str>, bind_idx: &mut u32) {
    let Some(filter) = filter else { return };
    sql.push_str(" AND ");
    if let Some(class) = FailureClass::from_filter(filter) {
        sql.push_str(&class.predicate());
    } else if filter == ANY {
        sql.push_str(FAILED);
    } else if filter == FINAL_FILTER {
        sql.push_str(&FINAL);
    } else if filter == NONE {
        sql.push_str("g.error_category IS NULL");
    } else {
        sql.push_str(&format!("g.error_category = ${bind_idx}"));
        *bind_idx += 1;
    }
}

/// The text [`push_failure_filter`] binds for `filter`, if it binds one.
pub(crate) fn bound_category(filter: Option<&str>) -> Option<&str> {
    filter.filter(|f| *f != ANY && *f != NONE && *f != FINAL_FILTER && FailureClass::from_filter(f).is_none())
}

const ANY: &str = "_any";
/// The filter that lists the rows [`FINAL`] counts.
pub(crate) const FINAL_FILTER: &str = "_final";
const NONE: &str = "_none";

/// An `upstream` failure of the server's own doing: it did not answer, or
/// answered with its own error, 408 or 429. Any other 4xx says that the request
/// was wrong. The server dashboard counts a server's failures by the same rule
/// (`both_halves_agree_on_a_servers_failure`).
pub(crate) const SERVERS_OWN: &str = "(g.status_code >= 500 OR g.status_code IN (408, 429))";

/// The statuses a provider refuses the gateway's credential with: no key it
/// accepts, no credit, no permission. The request itself was right.
const CREDENTIAL_REFUSED: &str = "g.status_code IN (401, 402, 403)";

/// How long after a failed request its conversation can still be served for the
/// failure to count as passed over: past the backoff of a client that retries
/// by itself, and a person who sends the same message again.
const SERVED_WITHIN: &str = "INTERVAL '15 minutes'";

/// The SQL condition that a failed row of `gateway_audit g` was passed over: its
/// conversation was served within [`SERVED_WITHIN`] after it.
///
/// The conversation is the one the row is a turn of or, for a request refused
/// before it became a turn, the one it named (`llm_audit.conversation_id`). A
/// media call has none: those of one client session are unrelated, and one served
/// says nothing of another.
///
/// It runs once per failed row, so each step must be an index probe. Under row
/// security only a comparison with a plain value reaches an index: the
/// conversation and the deadline are computed first, behind `OFFSET 0`, and the
/// turns are found by session (compared with the expressions themselves, each
/// failure read every later turn of its week). Whether a turn was served is a
/// lookup of its own row for the same reason: as a join, the week is hashed anew
/// for each failure.
fn served_after() -> String {
    format!(
        "g.kind = 'llm' AND EXISTS ( \
            SELECT 1 FROM ( \
                SELECT g.timestamp AS after, g.timestamp + {SERVED_WITHIN} AS until, COALESCE( \
                    (SELECT t.session_id FROM conversation_turns t \
                      WHERE t.tenant_id = g.tenant_id AND t.request_id = g.request_id AND t.timestamp = g.timestamp AND t.event_type = 'chat'), \
                    (SELECT r.conversation_id FROM llm_audit r \
                      WHERE r.tenant_id = g.tenant_id AND r.request_id = g.request_id AND r.timestamp = g.timestamp AND r.media_call IS NULL) \
                ) AS session_id OFFSET 0) c \
            JOIN conversation_turns n ON n.session_id = c.session_id AND n.timestamp > c.after AND n.timestamp <= c.until \
            WHERE n.tenant_id = g.tenant_id AND n.event_type = 'chat' \
              AND (SELECT served.error_category IS NULL FROM gateway_audit served \
                    WHERE served.tenant_id = n.tenant_id AND served.request_id = n.request_id AND served.timestamp = n.timestamp))"
    )
}

/// The class of a failed row of `gateway_audit g`: stopped by its client, else
/// served after, else whose doing its category says it was, a provider's refusal
/// of a wrong request being an invalid one ([`SERVERS_OWN`], [`CREDENTIAL_REFUSED`]).
/// Generated from
/// [`ErrorCategory`], the list every writer names a category from; a row of a
/// newer gateway's category reads as failed.
fn class_sql() -> String {
    let of = |kind: FailureKind| {
        let names: Vec<String> =
            ErrorCategory::ALL.iter().filter(|c| c.kind() == kind).map(|c| format!("'{}'", c.as_str())).collect();
        format!("WHEN g.error_category IN ({}) THEN '{}' ", names.join(", "), FailureClass::of(kind).name())
    };
    format!(
        "CASE {stopped}WHEN {served} THEN '{retried}' {refused}{invalid}{tool}\
         WHEN g.error_category = '{upstream}' AND g.status_code BETWEEN 400 AND 499 AND NOT {SERVERS_OWN} AND NOT {CREDENTIAL_REFUSED} THEN '{wrong}' \
         ELSE '{failed}' END",
        upstream = ErrorCategory::Upstream.as_str(),
        wrong = FailureClass::Invalid.name(),
        stopped = of(FailureKind::Stopped),
        served = served_after(),
        retried = FailureClass::Retried.name(),
        refused = of(FailureKind::Refused),
        invalid = of(FailureKind::Invalid),
        tool = of(FailureKind::Tool),
        failed = FailureClass::Failed.name(),
    )
}

/// Failed requests by what became of them. The six add up to every request that
/// failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct FailureCounts {
    /// Failed by the provider, a server or the gateway, and not served after.
    pub failed: i64,
    /// Refused by the gateway: a limit, a budget, no capacity, the credential
    /// or a policy.
    pub refused: i64,
    /// Malformed, or for a model that does not exist.
    pub invalid: i64,
    /// A tool or a remote agent answered that its own work failed.
    pub tool: i64,
    /// A later request of the same conversation was served within 15 minutes.
    pub retried: i64,
    /// The client closed the connection before the end of the answer.
    pub stopped: i64,
}

impl FailureCounts {
    fn of(&mut self, class: FailureClass) -> &mut i64 {
        match class {
            FailureClass::Stopped => &mut self.stopped,
            FailureClass::Retried => &mut self.retried,
            FailureClass::Refused => &mut self.refused,
            FailureClass::Invalid => &mut self.invalid,
            FailureClass::Tool => &mut self.tool,
            FailureClass::Failed => &mut self.failed,
        }
    }
}

/// One class of the window's failed requests.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct FailureShare {
    pub class: FailureClass,
    pub count: i64,
    /// The requests `count` counts.
    pub drill_down: DrillDown,
}

/// The window's failed requests by what became of them.
pub(crate) async fn totals(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    scope: &AnalyticsScope,
    kind: AuditKind,
) -> sqlx::Result<FailureCounts> {
    let mut counts = FailureCounts::default();
    let grain = Grain::of(window.0, window.1);
    for (_, mut of_bucket) in by_bucket(conn, tenant_id, window, scope, Some(kind), grain).await? {
        for class in FailureClass::ALL {
            *counts.of(class) += *of_bucket.of(class);
        }
    }
    Ok(counts)
}

/// The window's failed requests, one entry per class, each with its rows.
pub(crate) async fn shares(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    scope: &AnalyticsScope,
    kind: AuditKind,
) -> sqlx::Result<Vec<FailureShare>> {
    let mut counts = totals(conn, tenant_id, window, scope, kind).await?;
    let drill = DrillScope { user_id: scope.user_id, ..DrillScope::window(window.0, window.1) };
    Ok(FailureClass::ALL
        .into_iter()
        .map(|class| {
            let count = *counts.of(class);
            let rows = AuditDrill { kind: Some(kind), error_category: Some(class.filter()), ..drill.audit() };
            FailureShare { class, count, drill_down: DrillDown::audit(count, rows) }
        })
        .collect())
}

/// The failed requests of the window by bucket, of one protocol or of all.
pub(crate) async fn by_bucket(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    scope: &AnalyticsScope,
    kind: Option<AuditKind>,
    grain: Grain,
) -> sqlx::Result<std::collections::HashMap<DateTime<Utc>, FailureCounts>> {
    let mut filters = AnalyticsFilterBuilder::new(2);
    filters.push_time_window(&["g.timestamp"], window);
    if let Some(user) = scope.user_id {
        filters.push_eq_uuid("g.user_id", user);
    }
    if let Some(workspaces) = &scope.workspace_ids {
        filters.push_workspaces("g.workspace_id", workspaces);
    }
    if let Some(kind) = kind.and_then(AuditKind::gateway_kind) {
        filters.push_eq_str("g.kind", kind);
    }
    let sql = format!(
        "SELECT {bucket} AS bucket, {class} AS class, COUNT(*)::bigint \
         FROM gateway_audit g WHERE g.tenant_id = $1 AND {FAILED}{} GROUP BY 1, 2",
        filters.where_sql(),
        bucket = grain.sql("g.timestamp"),
        class = class_sql(),
    );
    let mut tx = super::begin_without_jit(conn).await?;
    let rows: Vec<(DateTime<Utc>, String, i64)> = filters
        .apply_query_as(sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(tenant_id.as_uuid()))
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut counts: std::collections::HashMap<DateTime<Utc>, FailureCounts> = Default::default();
    for (bucket, class, n) in rows {
        *counts.entry(bucket).or_default().of(FailureClass::from_name(&class)) += n;
    }
    Ok(counts)
}

/// The model requests of the window that were answered after an attempt at
/// another server had failed or had been refused: failures nobody saw.
pub(crate) async fn saved_by_failover(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    scope: &AnalyticsScope,
) -> sqlx::Result<i64> {
    let mut filters = AnalyticsFilterBuilder::new(2);
    filters.push_time_window(super::filters::AUDIT_LOG_WINDOW, window);
    if let Some(user) = scope.user_id {
        filters.push_eq_uuid("g.user_id", user);
    }
    if let Some(workspaces) = &scope.workspace_ids {
        filters.push_workspaces("g.workspace_id", workspaces);
    }
    let sql = format!(
        "SELECT COUNT(*)::bigint FROM {} WHERE a.tenant_id = $1 AND a.moved_on_from IS NOT NULL \
         AND g.error_category IS NULL{}",
        super::filters::AUDIT_LOG_JOIN,
        filters.where_sql()
    );
    filters.apply_query_scalar(sqlx::query_scalar(sqlx::AssertSqlSafe(&*sql)).bind(tenant_id.as_uuid())).fetch_one(&mut *conn).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_class_is_named_by_its_own_filter() {
        for class in FailureClass::ALL {
            assert_eq!(FailureClass::from_filter(&class.filter()), Some(class));
            assert!(class_sql().contains(&format!("'{}'", class.name())), "{class:?} is never given");
        }
        for other in ["_any", "_final", "_none", "failed", "_", "upstream"] {
            assert_eq!(FailureClass::from_filter(other), None, "{other}");
        }
    }

    #[test]
    fn every_category_is_in_the_split_and_failed_is_what_is_left() {
        let sql = class_sql();
        for c in ErrorCategory::ALL {
            let quoted = format!("'{}'", c.as_str());
            // `upstream` is named for its 4xx alone.
            let named = c.kind() != FailureKind::Failed || *c == ErrorCategory::Upstream;
            assert_eq!(sql.contains(&quoted), named, "{c:?}");
        }
        let counts = serde_json::to_value(FailureCounts::default()).unwrap();
        for class in FailureClass::ALL {
            assert_eq!(serde_json::to_value(class).unwrap(), class.name());
            assert!(counts.get(class.name()).is_some(), "{class:?} has a figure");
            assert_eq!(FailureClass::from_name(class.name()), class);
        }
    }

    #[test]
    fn a_final_failure_is_none_the_client_left_and_none_served_after() {
        assert!(FINAL.ends_with("END NOT IN ('stopped', 'retried'))"), "{}", *FINAL);
        for c in ErrorCategory::ALL {
            let left = c.kind() == FailureKind::Stopped;
            assert_eq!(FINAL_CALL.contains(&format!("'{}'", c.as_str())), left, "{c:?}");
        }
        assert!(!FINAL_CALL.contains("conversation_turns"));
        assert!(final_in((2, 3)).contains("g.timestamp >= $2") && final_in((2, 3)).contains(FINAL.as_str()));
    }

    #[test]
    fn only_a_category_takes_a_bind() {
        for (filter, bound) in [(None, None), (Some("_any"), None), (Some("_none"), None), (Some("_retried"), None), (Some("_final"), None), (Some("auth"), Some("auth")), (Some("_x"), Some("_x"))] {
            let (mut sql, mut idx) = (String::new(), 4);
            push_failure_filter(&mut sql, filter, &mut idx);
            assert_eq!(bound_category(filter), bound);
            assert_eq!(idx - 4, u32::from(bound.is_some()), "{filter:?}");
            assert_eq!(sql.contains("$4"), bound.is_some(), "{sql}");
            assert_eq!(sql.is_empty(), filter.is_none());
        }
    }
}
