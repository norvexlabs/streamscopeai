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

/// The tool of it that runs a program: the calls the program makes state its id.
const PROGRAM_CALL: &str = "run_code";

/// How long after an answer a call can still be recognised by its arguments
/// alone: the same call is made again later for another reason.
pub(crate) const SAME_ARGUMENTS_WINDOW: TimeDelta = TimeDelta::minutes(15);

/// The stored size, in bytes, up to which a call's arguments or an answer's
/// tool calls are read to match one with the other.
pub(crate) const SMALL_VALUE: i32 = 16 * 1024;

/// The hash of the arguments of an MCP call `m`, NULL past [`SMALL_VALUE`]: over
/// the JSON value, as [`asked_calls`] makes the one of each call an answer asked
/// for, so two spellings of one value are equal. NULL too for the call of a program:
/// no answer asked for that one, whatever another asked for with equal arguments.
pub(crate) const ARGUMENTS_HASH: &str =
    "CASE WHEN m.program_request_id IS NULL AND pg_column_size(m.params) <= 16384 THEN md5((m.params -> 'arguments')::text) END";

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
    names_tool(asked, tool) || names_tool(asked, MERGED_CALL) || names_tool(asked, PROGRAM_CALL)
}

/// Whether an answer begun at `asked` can be the one a call begun at `called`,
/// recognised by its arguments, was made for.
pub(crate) fn asked_shortly_before(asked: DateTime<Utc>, called: DateTime<Utc>) -> bool {
    asked <= called + CLOCK_MARGIN && asked >= called - SAME_ARGUMENTS_WINDOW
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
/// before it — else, within [`CLOCK_MARGIN`], the first begun after it. The choice
/// reads no other call: which are at hand depends on the page and on who looks.
pub(crate) fn asking<T>(called: DateTime<Utc>, answers: impl Iterator<Item = (T, Fit)>) -> Option<T> {
    answers
        .filter(|(_, fit)| fit.began <= called + CLOCK_MARGIN)
        .max_by_key(|(_, fit)| {
            (fit.names_it, fit.same_client_session, fit.began <= called, -(called - fit.began).abs())
        })
        .map(|(answer, _)| answer)
}

/// An answer that asked for a tool call.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Answer {
    /// The id it gave the call; empty where it gave none.
    pub(crate) id: String,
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

/// One tool call an answer asked for, by what a request that states no id can be
/// recognised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AskedCall {
    /// The id the answer gave it; empty where it gave none.
    pub(crate) id: String,
    /// The tool, read inside a merged connection's `call`.
    pub(crate) name: String,
    /// The hash of the arguments ([`ARGUMENTS_HASH`]).
    pub(crate) arguments: String,
}

/// What each of `answers` (its request id and time) asked for, in its order. An
/// answer whose calls are stored in more than [`SMALL_VALUE`] is left out, and
/// so is a call without readable arguments.
pub(crate) async fn asked_calls(
    conn: &mut Scoped,
    answers: &[(Uuid, DateTime<Utc>)],
) -> sqlx::Result<HashMap<Uuid, Vec<AskedCall>>> {
    let (Some(first), Some(last)) = (answers.iter().map(|k| k.1).min(), answers.iter().map(|k| k.1).max()) else {
        return Ok(HashMap::new());
    };
    let sql = format!(
        "SELECT k.rid, COALESCE(c ->> 'id', ''), CASE WHEN wrapped THEN given ->> 'name' ELSE called END, \
                md5((CASE WHEN wrapped THEN given -> 'arguments' ELSE given END)::text) \
         FROM unnest($1::uuid[], $2::timestamptz[]) AS k(rid, ts) \
         JOIN conversation_turns t ON t.request_id = k.rid AND t.timestamp = k.ts AND t.timestamp >= $3 AND t.timestamp <= $4 \
         CROSS JOIN LATERAL jsonb_path_query( \
           CASE WHEN pg_column_size(t.response_tool_calls) <= {SMALL_VALUE} THEN t.response_tool_calls END, '$[*]') \
           WITH ORDINALITY AS asked(c, place) \
         CROSS JOIN LATERAL (SELECT \
           {CALLED_NAME} AS called, \
           CASE WHEN jsonb_typeof(c -> 'arguments') <> 'string' THEN c -> 'arguments' \
                WHEN pg_input_is_valid(c ->> 'arguments', 'jsonb') THEN (c ->> 'arguments')::jsonb END AS given) AS read \
         CROSS JOIN LATERAL (SELECT COALESCE(called ~ '(^|[^A-Za-z0-9]){MERGED_CALL}$' AND jsonb_typeof(given -> 'name') = 'string' \
           AND jsonb_typeof(given -> 'arguments') = 'object', false) AS wrapped) AS kind \
         WHERE called IS NOT NULL AND given IS NOT NULL \
         ORDER BY k.rid, place"
    );
    let found: Vec<(Uuid, String, String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(answers.iter().map(|k| k.0).collect::<Vec<_>>())
        .bind(answers.iter().map(|k| k.1).collect::<Vec<_>>())
        .bind(first)
        .bind(last)
        .fetch_all(&mut *conn)
        .await?;
    let mut asked: HashMap<Uuid, Vec<AskedCall>> = HashMap::new();
    for (request, id, name, arguments) in found {
        asked.entry(request).or_default().push(AskedCall { id, name, arguments });
    }
    Ok(asked)
}

/// The answer that asked for each of `calls`, all of `user`'s, by the call's
/// request id: the one that gave the id the call states, else the one that asked
/// for the same tool with the same arguments shortly before. A call neither finds
/// has none. A call a program made has its program's. `known` are answers in hand, which count however long before a call
/// that states their id: it can wait for its approval.
///
/// Read outside the reader's view too: which answer asked for a call does not
/// depend on who looks. The caller shows none of it.
pub(crate) async fn answers_of(
    conn: &mut Scoped,
    user: Uuid,
    calls: &[McpCallRowForSession],
    known: Vec<Answer>,
) -> sqlx::Result<HashMap<Uuid, Answer>> {
    let mut found = answers_by_id(conn, user, calls, known).await?;
    let unmatched: Vec<Called<'_>> =
        calls.iter().filter(|c| !found.contains_key(&c.request_id)).filter_map(Called::of).collect();
    let answers = answers_before(conn, user, &unmatched).await?;
    let stated = found.values().map(|a| (a.request_id, a.id.clone())).collect();
    found.extend(by_arguments(unmatched, &answers, &stated));
    follow_programs(&mut found, calls.iter().map(|c| (c.request_id, c.program_request_id)));
    Ok(found)
}

/// Gives each call of a program its program's answer, or none where that has none:
/// it carries the program's id, which a model may have given again by the time of
/// the call. `calls` are the calls at hand, each with the program that made it.
fn follow_programs(found: &mut HashMap<Uuid, Answer>, calls: impl Iterator<Item = (Uuid, Option<Uuid>)> + Clone) {
    let here: HashSet<Uuid> = calls.clone().map(|(call, _)| call).collect();
    for (call, program) in calls {
        let Some(program) = program.filter(|program| here.contains(program)) else { continue };
        match found.get(&program).cloned() {
            Some(answer) => found.insert(call, answer),
            None => found.remove(&call),
        };
    }
}

/// The answers of [`answers_of`] that gave the id a call states.
async fn answers_by_id(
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

/// An MCP call by what its answer can be recognised by.
#[derive(Debug, Clone)]
pub(crate) struct Called<'a> {
    pub(crate) request_id: Uuid,
    pub(crate) tool: &'a str,
    pub(crate) arguments: &'a str,
    pub(crate) client_session_id: Option<Uuid>,
    pub(crate) began: DateTime<Utc>,
}

impl<'a> Called<'a> {
    /// `None` for a request that calls no tool, or whose arguments are not read.
    fn of(call: &'a McpCallRowForSession) -> Option<Self> {
        Some(Called {
            request_id: call.request_id,
            tool: call.tool_id.as_deref()?,
            arguments: call.arguments_hash.as_deref()?,
            client_session_id: call.client_session_id,
            began: began(call.timestamp, call.latency_total_ms.unwrap_or(0)),
        })
    }
}

/// An answer with the calls it asked for.
#[derive(Debug, Clone)]
pub(crate) struct Asking {
    pub(crate) request_id: Uuid,
    pub(crate) timestamp: DateTime<Utc>,
    pub(crate) latency_ms: i64,
    pub(crate) client_session_id: Option<Uuid>,
    pub(crate) calls: Vec<AskedCall>,
}

/// The spans `user`'s answers that can have asked for one of `calls` ended in,
/// oldest first, those that meet joined.
fn spans_before(calls: &[Called<'_>]) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    let mut spans: Vec<_> =
        calls.iter().map(|c| (c.began - SAME_ARGUMENTS_WINDOW, c.began + CLOCK_MARGIN + TOOL_RUNS)).collect();
    spans.sort_unstable();
    spans.dedup_by(|next, kept| {
        let meet = next.0 <= kept.1;
        if meet {
            kept.1 = kept.1.max(next.1);
        }
        meet
    });
    spans
}

/// The most answers read to recognise calls that state no id. An agent makes a few
/// hundred an hour; past this many, the later calls keep their place in time.
const ANSWERS_READ: usize = 2_000;

/// `user`'s answers begun shortly before one of `calls`, with what each asked for:
/// the first [`ANSWERS_READ`] in time.
async fn answers_before(conn: &mut Scoped, user: Uuid, calls: &[Called<'_>]) -> sqlx::Result<Vec<Asking>> {
    let spans = spans_before(calls);
    let (Some(first), Some(last)) = (spans.first(), spans.last()) else {
        return Ok(Vec::new());
    };
    // The bounds are bound, never computed in the statement: under row-level
    // security an index condition takes only leakproof operators.
    let answers: Vec<(Uuid, DateTime<Utc>, i64, Option<Uuid>)> = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT g.request_id, g.timestamp, COALESCE(g.latency_total_ms, 0)::bigint, g.session_id \
         FROM unnest($2::timestamptz[], $3::timestamptz[]) AS s(since, until) \
         JOIN gateway_audit g ON g.user_id = $1 AND g.kind = 'llm' AND g.timestamp >= s.since AND g.timestamp <= s.until \
         WHERE true {window} ORDER BY g.timestamp LIMIT {ANSWERS_READ}",
        window = window_sql(&["g.timestamp"], 4, 5),
    )))
    .bind(user)
    .bind(spans.iter().map(|s| s.0).collect::<Vec<_>>())
    .bind(spans.iter().map(|s| s.1).collect::<Vec<_>>())
    .bind(first.0)
    .bind(last.1 + TimeDelta::microseconds(1))
    .fetch_all(&mut *conn)
    .await?;
    let mut answers: Vec<Asking> = answers
        .into_iter()
        .map(|(request_id, timestamp, latency_ms, client_session_id)| Asking {
            request_id,
            timestamp,
            latency_ms,
            client_session_id,
            calls: Vec::new(),
        })
        .filter(|a| calls.iter().any(|c| asked_shortly_before(began(a.timestamp, a.latency_ms), c.began)))
        .collect();
    let keys: Vec<_> = answers.iter().map(|a| (a.request_id, a.timestamp)).collect();
    let mut asked = asked_calls(conn, &keys).await?;
    for answer in &mut answers {
        answer.calls = asked.remove(&answer.request_id).unwrap_or_default();
    }
    answers.retain(|a| !a.calls.is_empty());
    Ok(answers)
}

/// The answer that asked for each of `calls` with its tool and its arguments, by
/// the call's request id. An answer can ask for one call several times: each is
/// given to one of `calls` in the order they began, those of `stated` (an answer
/// and an id it gave) to none, until all are; a call after that is a retry of the
/// last.
pub(crate) fn by_arguments(mut calls: Vec<Called<'_>>, answers: &[Asking], stated: &HashSet<(Uuid, String)>) -> HashMap<Uuid, Answer> {
    // By place in the answer: a model can give its calls no id.
    let mut taken: HashSet<(Uuid, usize)> = HashSet::new();
    for answer in answers {
        let of_a_request = |c: &AskedCall| !c.id.is_empty() && stated.contains(&(answer.request_id, c.id.clone()));
        taken.extend(answer.calls.iter().enumerate().filter(|(_, c)| of_a_request(c)).map(|(at, _)| (answer.request_id, at)));
    }
    calls.sort_by_key(|c| (c.began, c.request_id));
    let mut by_hash: HashMap<&str, Vec<&Asking>> = HashMap::new();
    for answer in answers {
        let hashes: HashSet<&str> = answer.calls.iter().map(|c| c.arguments.as_str()).collect();
        for hash in hashes {
            by_hash.entry(hash).or_default().push(answer);
        }
    }
    let mut found = HashMap::new();
    for call in calls {
        let same = |asked: &&AskedCall| asked.arguments == call.arguments && names_tool(&asked.name, call.tool);
        let fitting = by_hash.get(call.arguments).into_iter().flatten().filter_map(|answer| {
            let start = began(answer.timestamp, answer.latency_ms);
            let fits = asked_shortly_before(start, call.began) && answer.calls.iter().any(|c| same(&c));
            let same_client_session = answer.client_session_id.is_some() && answer.client_session_id == call.client_session_id;
            fits.then_some((*answer, Fit { names_it: true, same_client_session, began: start }))
        });
        let Some(answer) = asking(call.began, fitting) else { continue };
        let alike = || answer.calls.iter().enumerate().filter(|(_, c)| same(c));
        let free = alike().find(|(at, _)| !taken.contains(&(answer.request_id, *at)));
        let Some((at, asked)) = free.or_else(|| alike().next_back()) else { continue };
        taken.insert((answer.request_id, at));
        found.insert(
            call.request_id,
            Answer {
                id: asked.id.clone(),
                name: Some(asked.name.clone()),
                request_id: answer.request_id,
                timestamp: answer.timestamp,
                latency_ms: answer.latency_ms,
                client_session_id: answer.client_session_id,
            },
        );
    }
    found
}

/// The MCP calls of `user` within `span` that may carry out one of the tool calls
/// `ids` or `arguments` (their hashes) stand for, oldest first, whatever client
/// session they came under. Which of them do is [`answers_of`]'s to say.
pub(crate) async fn calls_asked(
    conn: &mut Scoped,
    user: Uuid,
    ids: &[String],
    arguments: &[String],
    span: &CallScope,
) -> sqlx::Result<Vec<McpCallRowForSession>> {
    if ids.is_empty() && arguments.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {columns} \
         FROM {MCP_AUDIT_JOIN} {MCP_CALL_JOINS} \
         WHERE g.user_id = $1 AND g.kind = 'mcp' \
           AND (m.tool_use_id = ANY($2) OR (m.tool_id IS NOT NULL AND {ARGUMENTS_HASH} = ANY($7))) {window} {view} \
         ORDER BY timestamp, request_id",
        columns = *MCP_CALL_COLUMNS,
        window = window_sql(MCP_AUDIT_WINDOW, 3, 4),
        view = call_view_sql(5, 6),
    )))
    .bind(user)
    .bind(ids)
    .bind(span.since)
    .bind(span.until)
    .bind(span.user)
    .bind(&span.workspaces)
    .bind(arguments)
    .fetch_all(&mut *conn)
    .await
}

/// The calls made by those of `calls` that are programs and state no id: calls of
/// one that states it carry it too, and are found by it ([`calls_asked`]).
pub(crate) async fn calls_of_programs(
    conn: &mut Scoped,
    user: Uuid,
    calls: impl Iterator<Item = &McpCallRowForSession>,
    span: &CallScope,
) -> sqlx::Result<Vec<McpCallRowForSession>> {
    let is_program = |c: &&McpCallRowForSession| {
        c.tool_id.as_deref() == Some(PROGRAM_CALL) && c.tool_use_id.is_none() && c.program_request_id.is_none()
    };
    let programs: Vec<Uuid> = calls.filter(is_program).map(|c| c.request_id).collect();
    made_by(conn, Some(user), &programs, span).await
}

/// The calls the program of request `call` made, oldest first: none when it ran no
/// program. A row is stamped near the start or the end of its call, by whichever
/// gateway served it, so the program's length counts on both sides.
pub(crate) async fn calls_of_program(
    conn: &mut Scoped,
    call: &McpCallRowForSession,
    (user, workspaces): (Option<Uuid>, Option<Vec<Uuid>>),
) -> sqlx::Result<Vec<McpCallRowForSession>> {
    if call.tool_id.as_deref() != Some(PROGRAM_CALL) || call.program_request_id.is_some() {
        return Ok(Vec::new());
    }
    let around = chrono::Duration::milliseconds(call.latency_total_ms.unwrap_or(0).max(0)) + chrono::Duration::minutes(1);
    let span = CallScope { since: call.timestamp - around, until: call.timestamp + around, user, workspaces };
    made_by(conn, None, &[call.request_id], &span).await
}

/// The calls made by `programs` within `span`, oldest first; `user`, whose
/// programs they are, where it is known.
async fn made_by(conn: &mut Scoped, user: Option<Uuid>, programs: &[Uuid], span: &CallScope) -> sqlx::Result<Vec<McpCallRowForSession>> {
    if programs.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {columns} \
         FROM {MCP_AUDIT_JOIN} {MCP_CALL_JOINS} \
         WHERE ($1::uuid IS NULL OR g.user_id = $1) AND g.kind = 'mcp' AND m.program_request_id = ANY($2) {window} {view} \
         ORDER BY timestamp, request_id",
        columns = *MCP_CALL_COLUMNS,
        window = window_sql(MCP_AUDIT_WINDOW, 3, 4),
        view = call_view_sql(5, 6),
    )))
    .bind(user)
    .bind(programs)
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

    fn answer(n: u128, began: i64, calls: &[(&str, &str, &str)]) -> Asking {
        Asking {
            request_id: Uuid::from_u128(n),
            timestamp: at(began + 1_000),
            latency_ms: 1_000,
            client_session_id: None,
            calls: calls.iter().map(|(id, name, arguments)| AskedCall { id: (*id).into(), name: (*name).into(), arguments: (*arguments).into() }).collect(),
        }
    }

    /// The answer and the id each of `calls` (its tool, its arguments, its start)
    /// goes to.
    fn given(calls: &[(&str, &str, i64)], answers: &[Asking], taken: &[(u128, &str)]) -> Vec<Option<(u128, String)>> {
        let called = calls.iter().enumerate().map(|(n, (tool, arguments, began))| Called {
            request_id: Uuid::from_u128(1_000 + n as u128),
            tool,
            arguments,
            client_session_id: None,
            began: at(*began),
        });
        let taken = taken.iter().map(|(n, id)| (Uuid::from_u128(*n), (*id).to_string())).collect();
        let found = by_arguments(called.collect(), answers, &taken);
        (0..calls.len())
            .map(|n| found.get(&Uuid::from_u128(1_000 + n as u128)).map(|a| (a.request_id.as_u128(), a.id.clone())))
            .collect()
    }

    #[test]
    fn a_call_without_an_id_goes_to_the_answer_with_its_tool_and_arguments() {
        let one = |id: &str| Some((1, id.to_string()));
        let asked = [answer(1, 0, &[("a", "mcp__gh__search", "h1"), ("b", "mcp__gh__search", "h2")])];
        assert_eq!(given(&[("search", "h2", 2_000)], &asked, &[]), [one("b")]);
        assert_eq!(given(&[("search", "h3", 2_000)], &asked, &[]), [None], "other arguments");
        assert_eq!(given(&[("read", "h1", 2_000)], &asked, &[]), [None], "another tool");
        assert_eq!(given(&[("search", "h1", 2_000)], &[answer(1, 0, &[("", "search", "h1")])], &[]), [one("")], "it gave no id");
    }

    #[test]
    fn a_call_is_recognised_by_its_arguments_for_a_quarter_of_an_hour() {
        let asked = [answer(1, 0, &[("a", "search", "h")])];
        let after = |ms| given(&[("search", "h", ms)], &asked, &[])[0].is_some();
        assert!(after(15 * 60_000));
        assert!(!after(15 * 60_000 + 1));
        assert!(after(-5_000), "another gateway's clock");
        assert!(!after(-5_001));
    }

    /// A model gives an id again in another conversation before the program's calls,
    /// which carry it: they stay with the program, tied to an answer or not.
    #[test]
    fn a_call_of_a_program_has_its_programs_answer() {
        let answer = |request: u128| Answer {
            id: "call_0".into(), name: None, request_id: Uuid::from_u128(request), timestamp: DateTime::UNIX_EPOCH, latency_ms: 0, client_session_id: None,
        };
        let [program, call, loose, alone, elsewhere, direct] = [1, 2, 3, 4, 5, 6].map(Uuid::from_u128);
        let mut found = HashMap::from([(program, answer(10)), (call, answer(20)), (alone, answer(20)), (elsewhere, answer(20)), (direct, answer(20))]);
        let calls = [
            (program, None), (call, Some(program)), (loose, Some(program)), (Uuid::nil(), None), (alone, Some(Uuid::nil())),
            // Its program is not at hand: what it carries is all there is.
            (elsewhere, Some(Uuid::from_u128(99))),
            (direct, None),
        ];
        follow_programs(&mut found, calls.into_iter());
        let of = |call: Uuid| found.get(&call).map(|a| a.request_id.as_u128());
        assert_eq!([program, call, loose, alone, elsewhere, direct].map(of), [Some(10), Some(10), Some(10), None, Some(20), Some(20)]);
    }

    /// Each of an answer's equal calls gets one, a call past them follows the last,
    /// and one whose id was stated is left to the request that stated it.
    #[test]
    fn equal_calls_of_one_answer_are_each_given_one() {
        let one = |id: &str| Some((1, id.to_string()));
        let asked = [answer(1, 0, &[("a", "search", "h"), ("b", "search", "h")])];
        let calls = [("search", "h", 3_000), ("search", "h", 2_000), ("search", "h", 4_000)];
        assert_eq!(given(&calls, &asked, &[]), [one("b"), one("a"), one("b")]);
        assert_eq!(given(&calls[..1], &asked, &[(1, "a")]), [one("b")]);
        let again = [answer(1, 0, &[("a", "search", "h")]), answer(2, 5_000, &[("c", "search", "h")])];
        assert_eq!(given(&[("search", "h", 3_000), ("search", "h", 6_000)], &again, &[]), [one("a"), Some((2, "c".into()))], "asked again");
    }

    /// Without ids, a call of an answer takes no other call of it.
    #[test]
    fn calls_without_an_id_are_told_apart_by_their_place() {
        let asked = [answer(1, 0, &[("", "read", "x"), ("a", "search", "h"), ("", "search", "h")])];
        let calls = [("read", "x", 1_500), ("search", "h", 2_000), ("search", "h", 3_000)];
        assert_eq!(given(&calls, &asked, &[]), [Some((1, String::new())), Some((1, "a".into())), Some((1, String::new()))]);
    }

    /// The answer of a call is the same whatever other calls are read beside it.
    #[test]
    fn the_answer_of_a_call_depends_on_no_other_call() {
        let asked = [answer(1, 0, &[("a", "search", "h")]), answer(2, 10_000, &[("b", "search", "h")])];
        let calls = [("search", "h", 3_000), ("search", "h", 12_000), ("search", "h", 13_000)];
        let two = Some((2, "b".to_string()));
        assert_eq!(given(&calls, &asked, &[]), [Some((1, "a".into())), two.clone(), two.clone()]);
        assert_eq!(given(&calls[1..], &asked, &[]), [two.clone(), two]);
    }

    #[test]
    fn the_spans_read_hold_each_answer_that_can_fit_and_meet_nowhere() {
        let called = |ms| Called { request_id: Uuid::nil(), tool: "t", arguments: "h", client_session_id: None, began: at(ms) };
        let day = 86_400_000;
        let spans = spans_before(&[called(day), called(0), called(60_000)]);
        let until = CLOCK_MARGIN + TOOL_RUNS;
        assert_eq!(spans, [(at(0) - SAME_ARGUMENTS_WINDOW, at(60_000) + until), (at(day) - SAME_ARGUMENTS_WINDOW, at(day) + until)]);
        assert!(spans_before(&[]).is_empty());
    }

    /// The statement spells the limit out: a constant cannot be formatted into one.
    #[test]
    fn both_hashes_are_read_up_to_one_size() {
        assert!(ARGUMENTS_HASH.contains(&format!("<= {SMALL_VALUE} ")));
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
        assert!(may_run("mcp__all__call", "read") && may_run("mcp__all__run_code", "read") && !may_run("Bash", "read"));
    }
}
