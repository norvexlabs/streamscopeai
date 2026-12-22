//! Which model answer asked for an MCP call: the one rule behind the activity
//! explorer, a session's page and a request's page.
//!
//! A fact's `timestamp` is when the request ENDED. A client runs a call as soon
//! as the answer names it, which a streamed answer does long before it ends, so
//! every comparison here is between starts ([`began`]).

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use uuid::Uuid;

use super::filters::{MCP_AUDIT_JOIN, MCP_AUDIT_WINDOW, window_sql};
use super::timeline::{CallScope, MCP_CALL_COLUMNS, MCP_CALL_JOINS, McpCallRowForSession, TimelineTurn, call_view_sql};
use crate::db::tenant::Scoped;

/// How far two gateways' clocks may put a call before the answer that asked for
/// it.
pub(crate) const CLOCK_MARGIN: TimeDelta = TimeDelta::seconds(5);

/// How long after its answer a call is looked for, and how long an answer may
/// still be streaming once its call began.
pub(crate) const TOOL_RUNS: TimeDelta = TimeDelta::hours(1);

/// The tool of a workspace's merged connection that runs another: the model
/// calls it with that tool's name and arguments inside, and the MCP record holds
/// the tool that ran.
pub(crate) const MERGED_CALL: &str = "call";

/// The name a stored tool call `c` was made by, whatever protocol it came from.
pub(crate) const CALLED_NAME: &str =
    "COALESCE(c ->> 'function_name', c ->> 'name', c #>> '{function,name}', c #>> '{functionCall,name}')";

/// When a request started, from when it ended.
pub(crate) fn began(ended: DateTime<Utc>, latency_ms: i64) -> DateTime<Utc> {
    TimeDelta::try_milliseconds(latency_ms.max(0)).and_then(|took| ended.checked_sub_signed(took)).unwrap_or(ended)
}

/// Whether `asked`, the name a model called, is `tool` as its client names it:
/// the tool's own name, alone or after the client's prefix for the server
/// (`mcp__github__create_issue`). A client writes `_` for what its provider
/// refuses in a name.
pub(crate) fn names_tool(asked: &str, tool: &str) -> bool {
    let plain = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect::<String>();
    let (asked, tool) = (plain(asked), plain(tool));
    !tool.is_empty() && asked.strip_suffix(&tool).is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('_'))
}

/// Whether a model that called `asked` can have made the call of `tool` recorded.
pub(crate) fn may_run(asked: &str, tool: &str) -> bool {
    names_tool(asked, tool) || names_tool(asked, MERGED_CALL)
}

/// What tells one answer that fits a call from another.
pub(crate) struct Fit {
    /// The answer asked for a tool the call can be of.
    pub(crate) names_it: bool,
    /// The two came under one client session id.
    pub(crate) same_client_session: bool,
    pub(crate) began: DateTime<Utc>,
}

/// The one of `answers` that asked for a call begun at `called`. Some models give
/// the same ids in every answer, so several can hold a call's id: the one that
/// names its tool, then the one of its client session, then the last begun
/// before it — else, within [`CLOCK_MARGIN`], the first begun after it.
pub(crate) fn asking<T>(called: DateTime<Utc>, answers: impl Iterator<Item = (T, Fit)>) -> Option<T> {
    answers
        .filter(|(_, fit)| fit.began <= called + CLOCK_MARGIN)
        .max_by_key(|(_, fit)| {
            (fit.names_it, fit.same_client_session, fit.began <= called, -(called - fit.began).abs())
        })
        .map(|(answer, _)| answer)
}

/// An answer that gave the id of a tool call.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Answer {
    id: String,
    name: Option<String>,
    pub(crate) request_id: Uuid,
    pub(crate) timestamp: DateTime<Utc>,
    latency_ms: i64,
    client_session_id: Option<Uuid>,
}

/// The name a stored tool call was made by: [`CALLED_NAME`], of a value in hand.
fn called_name(call: &Value) -> Option<&str> {
    ["/function_name", "/name", "/function/name", "/functionCall/name"].iter().find_map(|at| call.pointer(at)?.as_str())
}

/// The answers of a turn already read, one for each id it gave.
pub(crate) fn answers_in(turn: &TimelineTurn) -> impl Iterator<Item = Answer> {
    let calls = turn.response_tool_calls.as_ref().and_then(Value::as_array).into_iter().flatten();
    calls.filter_map(|call| {
        Some(Answer {
            id: call.get("id")?.as_str()?.to_string(),
            name: called_name(call).map(str::to_string),
            request_id: turn.request_id,
            timestamp: turn.timestamp,
            latency_ms: turn.latency_total_ms.unwrap_or(0),
            client_session_id: turn.gateway_session_id,
        })
    })
}

/// The answer that asked for each of `calls`, all of `user`'s, by the call's
/// request id. A call that states no id, or one no answer gave, has none.
/// `known` are answers in hand, which count however long before their call: a
/// call can wait for its approval.
///
/// Read outside the reader's view too: which answer asked for a call does not
/// depend on who looks. The caller shows none of it.
pub(crate) async fn answers_of(
    conn: &mut Scoped,
    user: Uuid,
    calls: &[McpCallRowForSession],
    known: Vec<Answer>,
) -> sqlx::Result<HashMap<Uuid, Answer>> {
    let stated = || calls.iter().filter_map(|c| Some((c, c.tool_use_id.as_deref()?, began(c.timestamp, c.latency_total_ms.unwrap_or(0)))));
    let (Some(first), Some(last)) = (stated().map(|s| s.2).min(), stated().map(|s| s.2).max()) else {
        return Ok(HashMap::new());
    };
    let mut ids: Vec<&str> = stated().map(|s| s.1).collect();
    ids.sort_unstable();
    ids.dedup();
    let mut answers: Vec<Answer> = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT c ->> 'id' AS id, {CALLED_NAME} AS name, g.request_id, g.timestamp, \
                COALESCE(g.latency_total_ms, 0)::bigint AS latency_ms, g.session_id AS client_session_id \
         FROM gateway_audit g \
         JOIN conversation_turns t ON t.request_id = g.request_id AND t.timestamp = g.timestamp \
         CROSS JOIN LATERAL jsonb_path_query(t.response_tool_calls, '$[*]') c \
         WHERE g.user_id = $1 AND g.kind = 'llm' AND c ->> 'id' = ANY($2) {window}",
        window = window_sql(&["g.timestamp", "t.timestamp"], 3, 4),
    )))
    .bind(user)
    .bind(&ids)
    .bind(first - TOOL_RUNS)
    .bind(last + TOOL_RUNS)
    .fetch_all(&mut *conn)
    .await?;
    let read: HashSet<Uuid> = answers.iter().map(|a| a.request_id).collect();
    answers.extend(known.into_iter().filter(|a| !read.contains(&a.request_id)));
    let mut by_id: HashMap<&str, Vec<&Answer>> = HashMap::new();
    for answer in &answers {
        by_id.entry(&answer.id).or_default().push(answer);
    }
    Ok(stated()
        .filter_map(|(call, id, called)| {
            let fitting = by_id.get(id)?.iter().map(|a| {
                let fit = Fit {
                    names_it: a.name.as_deref().zip(call.tool_id.as_deref()).is_some_and(|(asked, tool)| may_run(asked, tool)),
                    same_client_session: a.client_session_id.is_some() && a.client_session_id == call.client_session_id,
                    began: began(a.timestamp, a.latency_ms),
                };
                (*a, fit)
            });
            Some((call.request_id, asking(called, fitting)?.clone()))
        })
        .collect())
}

/// The MCP calls of `user` within `span` that state one of `ids`, oldest first,
/// whatever client session they came under.
pub(crate) async fn calls_stating(
    conn: &mut Scoped,
    user: Uuid,
    ids: &[String],
    span: &CallScope,
) -> sqlx::Result<Vec<McpCallRowForSession>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {MCP_CALL_COLUMNS} \
         FROM {MCP_AUDIT_JOIN} {MCP_CALL_JOINS} \
         WHERE g.user_id = $1 AND g.kind = 'mcp' AND m.tool_use_id = ANY($2) {window} {view} \
         ORDER BY timestamp, request_id",
        window = window_sql(MCP_AUDIT_WINDOW, 3, 4),
        view = call_view_sql(5, 6),
    )))
    .bind(user)
    .bind(ids)
    .bind(span.since)
    .bind(span.until)
    .bind(span.user)
    .bind(&span.workspaces)
    .fetch_all(&mut *conn)
    .await
}

/// Who made a request, and how long it took.
pub(crate) async fn maker_of(
    conn: &mut Scoped,
    request_id: Uuid,
    timestamp: DateTime<Utc>,
) -> sqlx::Result<Option<(Uuid, i64)>> {
    sqlx::query_as(
        "SELECT user_id, COALESCE(latency_total_ms, 0)::bigint FROM gateway_audit \
         WHERE request_id = $1 AND timestamp = $2 AND user_id IS NOT NULL",
    )
    .bind(request_id)
    .bind(timestamp)
    .fetch_optional(&mut *conn)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn at(ms: i64) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(1_700_000_000_000 + ms).unwrap()
    }

    fn of(called: i64, answers: &[(bool, bool, i64)]) -> Option<usize> {
        asking(
            at(called),
            answers.iter().enumerate().map(|(n, (names_it, same_client_session, began))| {
                (n, Fit { names_it: *names_it, same_client_session: *same_client_session, began: at(*began) })
            }),
        )
    }

    #[test]
    fn the_answer_that_names_the_tool_then_the_client_session_then_the_last_before() {
        assert_eq!(of(10_000, &[(true, false, 1_000), (false, true, 9_000)]), Some(0), "the tool");
        assert_eq!(of(10_000, &[(true, true, 1_000), (true, false, 9_000)]), Some(0), "the client session");
        assert_eq!(of(10_000, &[(true, true, 1_000), (true, true, 9_000), (true, true, 10_001)]), Some(1), "the last before");
        assert_eq!(of(10_000, &[(true, true, 9_000), (true, true, 10_000)]), Some(1), "begun together");
    }

    #[test]
    fn an_answer_begun_after_the_call_asked_for_it_only_within_the_clock_margin() {
        assert_eq!(of(0, &[(true, true, 5_000), (true, true, 4_000)]), Some(1), "the first after");
        assert_eq!(of(0, &[(true, true, 5_000)]), Some(0));
        assert_eq!(of(0, &[(true, true, 5_001)]), None);
        assert_eq!(of(0, &[]), None);
    }

    proptest! {
        /// Of answers alike in all but their time, the one chosen has none between
        /// it and the call.
        #[test]
        fn nothing_lies_between_a_call_and_its_answer(called in 0i64..60_000, times in proptest::collection::vec(0i64..60_000, 1..12)) {
            let answers: Vec<_> = times.iter().map(|t| (true, true, *t)).collect();
            match of(called, &answers) {
                None => prop_assert!(times.iter().all(|t| *t > called + 5_000)),
                Some(n) if times[n] <= called => prop_assert!(times.iter().all(|t| *t <= times[n] || *t > called)),
                Some(n) => prop_assert!(times.iter().all(|t| *t >= times[n])),
            }
        }
    }

    #[test]
    fn a_start_is_the_end_less_the_latency() {
        assert_eq!(began(at(5_000), 3_000), at(2_000));
        assert_eq!(began(at(5_000), -1), at(5_000));
        assert_eq!(began(at(5_000), i64::MAX), at(5_000), "no such duration");
    }

    #[test]
    fn a_stored_call_is_named_as_the_statement_names_it() {
        let named = |call: Value| called_name(&call).map(str::to_string);
        assert_eq!(named(serde_json::json!({"function_name": "a", "name": "b"})).as_deref(), Some("a"));
        assert_eq!(named(serde_json::json!({"name": "b"})).as_deref(), Some("b"));
        assert_eq!(named(serde_json::json!({"function": {"name": "c"}})).as_deref(), Some("c"));
        assert_eq!(named(serde_json::json!({"functionCall": {"name": "d"}})).as_deref(), Some("d"));
        assert_eq!(named(serde_json::json!({"id": "x"})), None);
    }

    #[test]
    fn a_tool_is_named_alone_or_after_its_servers_prefix() {
        for asked in ["create-issue", "mcp__gh__create-issue", "gh_create_issue", "gh.create-issue"] {
            assert!(names_tool(asked, "create-issue"), "{asked}");
        }
        for asked in ["recreate-issue", "create-issue-2", "issue", ""] {
            assert!(!names_tool(asked, "create-issue"), "{asked}");
        }
        assert!(!names_tool("read", ""));
        assert!(may_run("mcp__all__call", "read") && !may_run("Bash", "read"));
    }
}
