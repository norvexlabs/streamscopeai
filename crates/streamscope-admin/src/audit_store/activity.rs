//! The activity around one starting point: every request of a user, a client, a
//! key, a model, an MCP server, a tool or an agent in a window, each as one
//! light row ([`ActivityEvent`]).
//!
//! The cost is the rows returned, not the window's. The keys come first, from
//! the one table whose index holds the starting point in time order, cut at the
//! limit before anything is joined; each kept key is then a primary-key probe
//! per fact. Keep that order: a fact joined to `gateway_audit` before the LIMIT
//! is estimated at one row, and the planner then reads and sorts every request
//! of the window.
//!
//! No request's content is read: the arguments of a call and the tools an answer
//! asked for (their names, their ids and, to place a call that states no id, a
//! hash of their arguments) are read only from a stored value of at most
//! [`SMALL_VALUE`] bytes, so a long file written by a tool is never loaded.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::audit_store::AuditScope;
use crate::audit_store::asking::{self, ARGUMENTS_HASH, AskedCall, Asking, CALLED_NAME, Called, Fit, SMALL_VALUE, asked_shortly_before, may_run};
use crate::audit_store::failures::{FailureClass, class_column};
use crate::audit_store::filters::DECISION_CALL_SQL;
use crate::audit_store::sessions::{LINK_KINDS, OTHER_ROLE, UPWARD_ROLES, alerts_shown, shown_finding, stored_badge_codes};
use crate::audit_store::timeline::RawJson;
use crate::db::tenant::Scoped;
use crate::routes::audit::Found as StoredFinding;
use crate::edge_v2::writers::turn_badge_codes;
use crate::routes::activity::{ActivityEvent, ActivityKind, ActivitySession};

/// The longest argument text a row carries, in characters.
const WHAT_CHARS: usize = 240;

/// What an activity read starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Start {
    User(Uuid),
    Client(String),
    Key(Uuid),
    /// The model that served the request.
    Model(String),
    /// An MCP virtual server.
    Server(Uuid),
    /// An MCP tool, by name.
    Tool(String),
    /// An A2A agent.
    Agent(Uuid),
}

impl Start {
    /// The table that holds the starting point in time order, and its column.
    /// Each pair is a `(tenant_id, column, timestamp)` index.
    fn source(&self) -> (&'static str, &'static str) {
        match self {
            Start::User(_) => ("gateway_audit", "user_id"),
            Start::Client(_) => ("gateway_audit", "app_id"),
            Start::Key(_) => ("gateway_audit", "key_id"),
            Start::Model(_) => ("llm_audit", "model_used"),
            Start::Server(_) => ("mcp_audit", "virtual_server_id"),
            Start::Tool(_) => ("mcp_audit", "tool_id"),
            Start::Agent(_) => ("a2a_audit", "agent_id"),
        }
    }
}

/// The window of a read, and the moment it is centred on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Around {
    pub(crate) start: DateTime<Utc>,
    pub(crate) end: DateTime<Utc>,
    /// The rows nearest this moment are kept, on both sides of it; `None`: the
    /// newest of the window.
    pub(crate) at: Option<DateTime<Utc>>,
}

/// What a read found, oldest first.
#[derive(Debug, Default)]
pub(crate) struct Found {
    pub(crate) events: Vec<ActivityEvent>,
    pub(crate) sessions: Vec<ActivitySession>,
    /// The window holds older requests than the first event.
    pub(crate) more_before: bool,
    /// The window holds newer requests than the last event.
    pub(crate) more_after: bool,
}

type Key = (Uuid, DateTime<Utc>);

/// The activity of `start`, for a reader of the whole tenant.
pub(crate) async fn of_start(conn: &mut Scoped, start: &Start, around: Around, limit: usize) -> sqlx::Result<Found> {
    read(conn, start, None, around, limit).await
}

/// The activity of one `person`, for a reader confined to `scope`: a person
/// the scope does not admit has none. The one read the portal makes — a person's
/// rows are one index range, so what the scope leaves out bounds the cost too.
pub(crate) async fn of_person(
    conn: &mut Scoped,
    person: Uuid,
    scope: &AuditScope,
    around: Around,
    limit: usize,
) -> sqlx::Result<Found> {
    if scope.user_id().is_some_and(|own| own != person) {
        return Ok(Found::default());
    }
    read(conn, &Start::User(person), Some(scope), around, limit).await
}

async fn read(
    conn: &mut Scoped,
    start: &Start,
    scope: Option<&AuditScope>,
    around: Around,
    limit: usize,
) -> sqlx::Result<Found> {
    let workspaces = scope.and_then(AuditScope::workspace_ids);
    let at = around.at.map(|at| at.clamp(around.start, around.end));
    let before = keys(conn, start, workspaces, (around.start, at.unwrap_or(around.end)), Side::Before, limit).await?;
    let after = match at {
        Some(at) => keys(conn, start, workspaces, (at, around.end), Side::After, limit).await?,
        None => Vec::new(),
    };
    let (kept, more_before, more_after) = nearest(before, after, limit);
    let mut events = rows(conn, &kept, scope).await?;
    let shown = events.len();
    let programs = programs_of(conn, &events, workspaces).await?;
    events.extend(rows(conn, &programs, scope).await?);
    let held: HashSet<Uuid> = events.iter().map(|e| e.request_id).collect();
    let mut answers = answers_around(conn, &moments_to_read(start, &events), workspaces).await?;
    answers.retain(|(request, _)| !held.contains(request));
    events.extend(rows(conn, &answers, scope).await?);
    read_asked(conn, &mut events).await?;
    tie_calls(&mut events);
    events.truncate(shown);
    let sessions = titles(conn, &events, scope).await?;
    Ok(Found { events, sessions, more_before, more_after })
}

/// The programs that made calls of `events` and are not among them, oldest first,
/// to tie the calls by and not to show. A program's row is written when it ends,
/// after its calls': within [`asking::TOOL_RUNS`] of them.
async fn programs_of(conn: &mut Scoped, events: &[ActivityEvent], workspaces: Option<&[Uuid]>) -> sqlx::Result<Vec<Key>> {
    let held: HashSet<Uuid> = events.iter().map(|e| e.request_id).collect();
    let calls = || events.iter().filter(|e| e.program_request_id.is_some_and(|p| !held.contains(&p)));
    let (Some(first), Some(last)) = (calls().map(began).min(), calls().map(|e| e.timestamp).max()) else {
        return Ok(Vec::new());
    };
    let mut programs: Vec<Uuid> = calls().filter_map(|e| e.program_request_id).collect();
    programs.sort_unstable();
    programs.dedup();
    sqlx::query_as(
        "SELECT g.request_id, g.timestamp FROM gateway_audit g \
         WHERE g.request_id = ANY($1) AND g.timestamp >= $2 AND g.timestamp <= $3 \
           AND g.kind = 'mcp' AND ($4::uuid[] IS NULL OR g.workspace_id = ANY($4)) \
         ORDER BY g.timestamp, g.request_id",
    )
    .bind(programs)
    .bind(first)
    .bind(last + asking::TOOL_RUNS)
    .bind(workspaces)
    .fetch_all(&mut *conn)
    .await
}

/// Whose answers, around what moments, may have asked for a call of `events` and
/// are not among them. A person's rows hold every answer of theirs but those just
/// outside the rows kept; any other start's hold only the answers it names
/// itself (another key's are not a key's, a server has none).
fn moments_to_read(start: &Start, events: &[ActivityEvent]) -> Vec<(Uuid, DateTime<Utc>)> {
    let calls = || events.iter().filter(|e| matches!(e.kind, ActivityKind::Mcp | ActivityKind::A2a));
    let mut moments: Vec<(Uuid, DateTime<Utc>)> = match start {
        Start::User(person) if calls().next().is_some() => {
            events.first().into_iter().chain(events.last()).map(|e| (*person, e.timestamp)).collect()
        }
        _ => {
            let ids: HashSet<(Option<Uuid>, &str)> =
                events.iter().flat_map(|e| e.asked_ids.iter().map(move |(id, _)| (e.user_id, id.as_str()))).collect();
            let stated = |e: &ActivityEvent| e.tool_use_id.as_deref().is_some_and(|id| ids.contains(&(e.user_id, id)));
            calls().filter(|e| !stated(e)).filter_map(|e| Some((e.user_id?, began(e)))).collect()
        }
    };
    moments.sort_unstable();
    moments.dedup();
    moments
}

/// How many of a user's answers are read on each side of a moment to find the one
/// that asked for a call: those that ended last before it and first after it (an
/// answer still streams while its call runs). Enough for the sub-agents that work
/// side by side, few enough that the calls bound the cost.
const ANSWERS_EACH_SIDE: usize = 8;

/// The model answers around each of `moments` (a user, a time), oldest first,
/// to tie calls by and not to show, in the `workspaces` the reader is confined to.
///
/// The bounds are bound, never computed in the statement: under row-level
/// security an index condition takes only leakproof operators, and
/// `timestamptz - interval` is not one.
async fn answers_around(conn: &mut Scoped, moments: &[(Uuid, DateTime<Utc>)], workspaces: Option<&[Uuid]>) -> sqlx::Result<Vec<Key>> {
    if moments.is_empty() {
        return Ok(Vec::new());
    }
    let workspace = if workspaces.is_some() { " AND g.workspace_id = ANY($5)" } else { "" };
    let side = |window: &str, order: &str| {
        format!(
            "(SELECT g.request_id, g.timestamp FROM gateway_audit g \
              WHERE g.user_id = c.who AND g.kind = 'llm' AND {window}{workspace} \
              ORDER BY g.timestamp {order} LIMIT {ANSWERS_EACH_SIDE})"
        )
    };
    let sql = format!(
        "SELECT DISTINCT a.timestamp, a.request_id \
         FROM (SELECT DISTINCT * FROM unnest($1::uuid[], $2::timestamptz[], $3::timestamptz[], $4::timestamptz[]) AS c(who, at, since, until)) c \
         CROSS JOIN LATERAL ({} UNION ALL {}) a \
         ORDER BY a.timestamp, a.request_id",
        side("g.timestamp <= c.at AND g.timestamp > c.since", "DESC"),
        side("g.timestamp > c.at AND g.timestamp <= c.until", "ASC"),
    );
    let q = sqlx::query_as::<_, (DateTime<Utc>, Uuid)>(sqlx::AssertSqlSafe(&*sql))
        .bind(moments.iter().map(|m| m.0).collect::<Vec<_>>())
        .bind(moments.iter().map(|m| m.1).collect::<Vec<_>>())
        .bind(moments.iter().map(|m| m.1 - asking::TOOL_RUNS).collect::<Vec<_>>())
        .bind(moments.iter().map(|m| m.1 + asking::TOOL_RUNS).collect::<Vec<_>>());
    let found = match workspaces {
        Some(ids) => q.bind(ids).fetch_all(&mut *conn).await?,
        None => q.fetch_all(&mut *conn).await?,
    };
    Ok(found.into_iter().map(|(at, request)| (request, at)).collect())
}

/// Which end of a window its keys are read from.
#[derive(Clone, Copy)]
enum Side {
    /// The newest first.
    Before,
    /// The oldest first.
    After,
}

/// At most `limit + 1` keys of `start` in `window`, nearest its `side` first.
async fn keys(
    conn: &mut Scoped,
    start: &Start,
    workspaces: Option<&[Uuid]>,
    window: (DateTime<Utc>, DateTime<Utc>),
    side: Side,
    limit: usize,
) -> sqlx::Result<Vec<Key>> {
    let (table, column) = start.source();
    let order = match side {
        Side::Before => "DESC",
        Side::After => "ASC",
    };
    // Only a confined read filters a workspace, and it always starts from a
    // user: the column is `gateway_audit`'s.
    let workspace = if workspaces.is_some() { " AND f.workspace_id = ANY($5)" } else { "" };
    let sql = format!(
        "SELECT f.request_id, f.timestamp FROM {table} f \
         WHERE f.{column} = $1 AND f.timestamp >= $2 AND f.timestamp < $3{workspace} \
         ORDER BY f.timestamp {order}, f.request_id {order} LIMIT $4"
    );
    let q = sqlx::query_as::<_, Key>(sqlx::AssertSqlSafe(&*sql));
    let q = match start {
        Start::User(id) | Start::Key(id) | Start::Server(id) | Start::Agent(id) => q.bind(*id),
        Start::Client(text) | Start::Model(text) | Start::Tool(text) => {
            q.bind(streamscope_core::pg_text::storable_str(text).into_owned())
        }
    };
    let q = q.bind(window.0).bind(window.1).bind(i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX));
    match workspaces {
        Some(ids) => q.bind(ids).fetch_all(&mut *conn).await,
        None => q.fetch_all(&mut *conn).await,
    }
}

/// The `limit` keys nearest the moment that parts `before` (newest first) from
/// `after` (oldest first): half from each side, and what one side lacks from
/// the other. With whether either side has more than was kept.
fn nearest<T>(mut before: Vec<T>, mut after: Vec<T>, limit: usize) -> (Vec<T>, bool, bool) {
    let half = limit.div_ceil(2);
    // The moment's own request is the first after it: that side gets the odd one.
    let take_after = after.len().min(half.max(limit.saturating_sub(before.len())));
    let take_before = before.len().min(limit - take_after);
    let more = (before.len() > take_before, after.len() > take_after);
    before.truncate(take_before);
    after.truncate(take_after);
    before.reverse();
    before.append(&mut after);
    (before, more.0, more.1)
}

#[derive(sqlx::FromRow)]
struct Row {
    request_id: Uuid,
    timestamp: DateTime<Utc>,
    kind: String,
    latency_ms: i64,
    failure_class: Option<FailureClass>,
    error: Option<String>,
    user_id: Option<Uuid>,
    user_email: Option<String>,
    key_id: Option<Uuid>,
    key_name: Option<String>,
    app_id: Option<String>,
    user_agent: Option<String>,
    client_session_id: Option<Uuid>,
    turn_session_id: Option<Uuid>,
    /// The conversation of a request that failed before it was a turn.
    named_session_id: Option<Uuid>,
    parent_request_id: Option<Uuid>,
    program_request_id: Option<Uuid>,
    target_id: Option<String>,
    target: Option<String>,
    tool: Option<String>,
    operation: Option<String>,
    arguments: Option<Value>,
    /// The hash of an MCP call's arguments, made as the one of each call an
    /// answer asked for: over the JSON value, so two spellings of it are equal.
    arguments_hash: Option<String>,
    tool_use_id: Option<String>,
    query: Option<String>,
    /// The id and the name of each call the answer asked for.
    asked_calls: Option<sqlx::types::Json<Vec<(String, String)>>>,
    finish_reason: Option<String>,
    tokens: Option<i64>,
    cost: Option<f64>,
    cost_currency: Option<String>,
    badges: RawJson,
    finding: Option<StoredFinding>,
    rule_finding: Option<StoredFinding>,
}

/// The light rows of `keys`, oldest first.
async fn rows(conn: &mut Scoped, keys: &[Key], scope: Option<&AuditScope>) -> sqlx::Result<Vec<ActivityEvent>> {
    let (Some(first), Some(last)) = (keys.first(), keys.last()) else {
        return Ok(Vec::new());
    };
    // The keys' own span is the window every fact is read in.
    let class = class_column();
    let sql = format!(
        "SELECT g.request_id, g.timestamp, CASE WHEN a.decides THEN 'decision' ELSE g.kind END AS kind, COALESCE(g.latency_total_ms, 0)::bigint AS latency_ms, \
                {class}, \
                left(COALESCE(m.error_message, x.error_message, g.error_detail, w.error_detail, g.error_category), 300) AS error, \
                g.user_id, u.email AS user_email, g.key_id, COALESCE(ak.name, ic.name) AS key_name, \
                g.app_id, left(g.user_agent, 80) AS user_agent, \
                g.session_id AS client_session_id, ct.session_id AS turn_session_id, a.conversation_id AS named_session_id, w.parent_request_id, m.program_request_id, \
                COALESCE(NULLIF(a.model_used, ''), m.virtual_server_id::text, x.agent_id::text) AS target_id, \
                COALESCE(NULLIF(a.model_used, ''), NULLIF(a.model_requested, ''), vs.slug, ag.name) AS target, \
                m.tool_id AS tool, COALESCE(m.method, x.method, w.operation) AS operation, \
                COALESCE(m.arguments, w.arguments) AS arguments, m.arguments_hash, m.tool_use_id, COALESCE(w.query, m.subject) AS query, \
                ct.asked_calls, a.finish_reason, a.tokens, a.cost, a.cost_currency, \
                COALESCE(a.badges, m.badges, w.badges, x.badges) AS badges, g.finding, g.rule_finding \
         FROM unnest($1::uuid[], $2::timestamptz[]) AS k(rid, ts) \
         JOIN gateway_audit g ON g.request_id = k.rid AND g.timestamp = k.ts AND g.timestamp >= $3 AND g.timestamp <= $4 \
         LEFT JOIN LATERAL ( \
           SELECT {DECISION_CALL_SQL} AS decides, a.model_used, a.model_requested, a.conversation_id, a.finish_reason, a.cost, a.cost_currency, a.badges, \
                  (a.prompt_tokens + a.completion_tokens)::bigint AS tokens \
           FROM llm_audit a \
           WHERE g.kind = 'llm' AND a.request_id = k.rid AND a.timestamp = k.ts \
             AND a.timestamp >= $3 AND a.timestamp <= $4 LIMIT 1) a ON true \
         LEFT JOIN LATERAL ( \
           SELECT t.session_id, CASE WHEN pg_column_size(t.response_tool_calls) <= {SMALL_VALUE} THEN ( \
                    SELECT jsonb_agg(jsonb_build_array(COALESCE(c ->> 'id', ''), COALESCE({CALLED_NAME}, ''))) \
                    FROM jsonb_path_query(t.response_tool_calls, '$[*]') c) END AS asked_calls \
           FROM conversation_turns t \
           WHERE g.kind = 'llm' AND t.request_id = k.rid AND t.timestamp = k.ts \
             AND t.timestamp >= $3 AND t.timestamp <= $4 LIMIT 1) ct ON true \
         LEFT JOIN LATERAL ( \
           SELECT m.virtual_server_id, m.method, m.tool_id, m.tool_use_id, m.program_request_id, m.error_message, m.badges, COALESCE(m.resource_uri, m.prompt_id) AS subject, \
                  CASE WHEN pg_column_size(m.params) <= {SMALL_VALUE} THEN m.params -> 'arguments' END AS arguments, {ARGUMENTS_HASH} AS arguments_hash \
           FROM mcp_audit m \
           WHERE g.kind = 'mcp' AND m.request_id = k.rid AND m.timestamp = k.ts \
             AND m.timestamp >= $3 AND m.timestamp <= $4 LIMIT 1) m ON true \
         LEFT JOIN LATERAL ( \
           SELECT w.operation, w.query, w.error_detail, w.parent_request_id, w.badges, \
                  CASE WHEN w.query IS NULL AND pg_column_size(w.request_args) <= {SMALL_VALUE} THEN w.request_args END AS arguments \
           FROM web_audit w \
           WHERE g.kind = 'web' AND w.request_id = k.rid AND w.timestamp = k.ts \
             AND w.timestamp >= $3 AND w.timestamp <= $4 LIMIT 1) w ON true \
         LEFT JOIN LATERAL ( \
           SELECT x.agent_id, x.method, x.error_message, x.badges FROM a2a_audit x \
           WHERE g.kind = 'a2a' AND x.request_id = k.rid AND x.timestamp = k.ts \
             AND x.timestamp >= $3 AND x.timestamp <= $4 LIMIT 1) x ON true \
         LEFT JOIN users u ON u.id = g.user_id \
         LEFT JOIN api_keys ak ON ak.id = g.key_id \
         LEFT JOIN oidc_apps ic ON ic.id = g.key_id \
         LEFT JOIN mcp_virtual_servers vs ON vs.id = m.virtual_server_id \
         LEFT JOIN a2a_upstream_agents ag ON ag.id = x.agent_id \
         ORDER BY g.timestamp, g.request_id"
    );
    // The class probes other facts for each failure.
    let mut tx = super::begin_without_jit(conn).await?;
    let found = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(&*sql))
        .bind(keys.iter().map(|k| k.0).collect::<Vec<_>>())
        .bind(keys.iter().map(|k| k.1).collect::<Vec<_>>())
        .bind(first.1)
        .bind(last.1)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let member = scope.is_some_and(AuditScope::confined);
    Ok(found.into_iter().map(|row| event(row, member)).collect())
}

/// `member`: for a reader who is not told what the organisation's experts found.
fn event(r: Row, member: bool) -> ActivityEvent {
    let what = r.query.filter(|q| !q.trim().is_empty()).map(|q| one_line(&q, WHAT_CHARS)).or_else(|| r.arguments.as_ref().and_then(arguments_text));
    let asked_ids = r.asked_calls.map(|calls| calls.0).unwrap_or_default();
    let kind = ActivityKind::of(&r.kind);
    let badges: Vec<streamscope_core::audit::AuditBadge> = r.badges.decode("badges", r.request_id).unwrap_or_default();
    // A model request without a turn is one that failed, or one served while
    // content was not recorded.
    let is_turn = kind == ActivityKind::Llm && (r.turn_session_id.is_some() || r.failure_class.is_none());
    let mut requested_tools: Vec<String> = Vec::new();
    for name in asked_ids.iter().map(|(_, name)| one_line(name, 120)).filter(|name| !name.is_empty()) {
        if !requested_tools.contains(&name) {
            requested_tools.push(name);
        }
    }
    ActivityEvent {
        request_id: r.request_id,
        timestamp: r.timestamp,
        kind,
        is_turn,
        latency_ms: r.latency_ms,
        failed: r.failure_class.is_some_and(FailureClass::is_final),
        failure_class: r.failure_class,
        error: r.error,
        user_id: r.user_id,
        user_email: r.user_email,
        key_id: r.key_id,
        key_name: r.key_name,
        client_program: if r.app_id.is_none() { r.user_agent.as_deref().and_then(program) } else { None },
        app_id: r.app_id,
        session_id: r.turn_session_id.or(r.named_session_id).or(r.client_session_id),
        target_id: r.target_id,
        target: r.target,
        tool: r.tool,
        operation: r.operation,
        what,
        requested_tools,
        finish_reason: r.finish_reason.filter(|f| !f.is_empty()),
        tokens: r.tokens.unwrap_or(0),
        cost: r.cost.unwrap_or(0.0),
        cost_currency: r.cost_currency,
        finding: if member { r.rule_finding } else { r.finding },
        badge_codes: stored_badge_codes(turn_badge_codes(&badges)),
        client_session_id: r.client_session_id,
        parent_request_id: r.parent_request_id,
        program_request_id: r.program_request_id,
        tool_use_id: r.tool_use_id,
        arguments_hash: r.arguments_hash,
        asked_ids,
        asked: Vec::new(),
    }
}

/// `text` on one line: every run of white space one space, at most `max`
/// characters.
fn one_line(text: &str, max: usize) -> String {
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
        if line.len() > max * 4 {
            break;
        }
    }
    match line.char_indices().nth(max) {
        Some((cut, _)) => format!("{}…", &line[..cut]),
        None => line,
    }
}

/// A call's arguments on one line: the value alone where there is one, else
/// `name: value` for each. `None` for a call without any.
fn arguments_text(arguments: &Value) -> Option<String> {
    let text = |v: &Value| match v {
        Value::String(s) => one_line(s, WHAT_CHARS),
        other => one_line(&other.to_string(), WHAT_CHARS),
    };
    let given: Vec<(&String, &Value)> = arguments
        .as_object()?
        .iter()
        .filter(|(_, v)| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()))
        .collect();
    match given.as_slice() {
        [] => None,
        [(_, only)] => Some(text(only)),
        many => {
            let all: Vec<String> = many.iter().map(|(name, v)| format!("{name}: {}", text(v))).collect();
            Some(one_line(&all.join(" · "), WHAT_CHARS))
        }
    }
}

/// The program a user agent starts with (`aider/0.86 …` → `aider`).
fn program(user_agent: &str) -> Option<String> {
    let name: String = user_agent.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).collect();
    (name.len() >= 2).then_some(name)
}

/// The answers whose arguments must be read to place the calls that state no id
/// an answer here holds: those that asked for the tool, by the same user,
/// shortly before.
fn answers_to_compare(events: &[ActivityEvent]) -> Vec<Key> {
    let ids: HashSet<(Option<Uuid>, &str)> =
        events.iter().flat_map(|e| e.asked_ids.iter().map(move |(id, _)| (e.user_id, id.as_str()))).collect();
    let mut calls: HashMap<Option<Uuid>, HashMap<&str, Vec<DateTime<Utc>>>> = HashMap::new();
    for e in events {
        let stated = e.tool_use_id.as_deref().is_some_and(|id| ids.contains(&(e.user_id, id)));
        if let (Some(tool), Some(_), false) = (&e.tool, &e.arguments_hash, stated) {
            calls.entry(e.user_id).or_default().entry(tool).or_default().push(began(e));
        }
    }
    events
        .iter()
        .filter(|e| !e.requested_tools.is_empty())
        .filter(|e| {
            calls.get(&e.user_id).into_iter().flatten().any(|(tool, times)| {
                e.requested_tools.iter().any(|asked| may_run(asked, tool))
                    && times.iter().any(|at| asked_shortly_before(began(e), *at))
            })
        })
        .map(|e| (e.request_id, e.timestamp))
        .collect()
}

/// Read what the answers of [`answers_to_compare`] asked for into their events.
async fn read_asked(conn: &mut Scoped, events: &mut [ActivityEvent]) -> sqlx::Result<()> {
    let mut asked = asking::asked_calls(conn, &answers_to_compare(events)).await?;
    for e in events.iter_mut().filter(|e| e.kind == ActivityKind::Llm) {
        if let Some(calls) = asked.remove(&e.request_id) {
            e.asked = calls;
        }
    }
    Ok(())
}

/// When the request of `e` started.
fn began(e: &ActivityEvent) -> DateTime<Utc> {
    asking::began(e.timestamp, e.latency_ms)
}

/// Give each call without a turn of its own the conversation it was made from,
/// and that conversation's client where it names none.
///
/// The first of these that finds a turn of the same user decides:
/// 1. the request a web call was made for: a model's, or an MCP call, which goes
///    by the rest;
/// 2. the answer holding the call's own id, where the client states it;
/// 3. the answer that asked for the same tool with the same arguments, shortly
///    before;
/// 4. the turn under the same client session id that began last before the call,
///    else first after it. Several conversations can share that id (a sub-agent
///    under its parent's), so this one is the most likely, not a certain one.
///
/// A call a program made goes where its program goes, whatever these say of it.
/// Where several answers fit 2 or 3, [`asking::asking`] chooses. A call no turn
/// here answers for keeps the client's session id.
fn tie_calls(events: &mut [ActivityEvent]) {
    struct Turn {
        request: Uuid,
        ended: DateTime<Utc>,
        latency_ms: i64,
        began: DateTime<Utc>,
        user: Option<Uuid>,
        client_session: Option<Uuid>,
        session: Uuid,
        app: Option<String>,
        asked_ids: Vec<(String, String)>,
        asked: Vec<AskedCall>,
    }
    let mut turns: Vec<Turn> = Vec::new();
    let mut requests: HashMap<Uuid, usize> = HashMap::new();
    for e in events.iter_mut().filter(|e| e.is_turn) {
        let Some(session) = e.session_id else { continue };
        requests.insert(e.request_id, turns.len());
        turns.push(Turn {
            request: e.request_id,
            ended: e.timestamp,
            latency_ms: e.latency_ms,
            began: began(e),
            user: e.user_id,
            client_session: e.client_session_id,
            session,
            app: e.app_id.clone(),
            asked_ids: std::mem::take(&mut e.asked_ids),
            asked: std::mem::take(&mut e.asked),
        });
    }
    // Each session's turns in the order they began.
    let mut by_session: HashMap<(Option<Uuid>, Uuid), Vec<usize>> = HashMap::new();
    /// By user and text: a call's id, or its arguments' hash.
    type ByUser<'a, T> = HashMap<(Option<Uuid>, &'a str), Vec<T>>;
    let mut by_id: ByUser<'_, (usize, &str)> = HashMap::new();
    for (n, turn) in turns.iter().enumerate() {
        if let Some(client_session) = turn.client_session {
            by_session.entry((turn.user, client_session)).or_default().push(n);
        }
        for (id, name) in turn.asked_ids.iter().filter(|(id, _)| !id.is_empty()) {
            by_id.entry((turn.user, id)).or_default().push((n, name));
        }
    }
    for own in by_session.values_mut() {
        own.sort_by_key(|n| turns[*n].began);
    }
    let fit = |e: &ActivityEvent, n: usize, asked: &str| {
        let turn = &turns[n];
        let fit = Fit {
            names_it: e.tool.as_deref().is_some_and(|tool| may_run(asked, tool)),
            same_client_session: e.client_session_id.is_some() && turn.client_session == e.client_session_id,
            began: turn.began,
        };
        (n, fit)
    };
    // The turn a request states: the one it was made for, or the one that gave its id.
    let stated = |e: &ActivityEvent| -> Option<usize> {
        if let Some(turn) = e.parent_request_id.and_then(|parent| requests.get(&parent)) {
            return Some(*turn);
        }
        let holding = by_id.get(&(e.user_id, e.tool_use_id.as_deref()?))?;
        asking::asking(began(e), holding.iter().map(|(n, asked)| fit(e, *n, asked)))
    };
    let mut found: HashMap<Uuid, usize> = HashMap::new();
    let mut unmatched: HashMap<Option<Uuid>, Vec<Called<'_>>> = HashMap::new();
    let mut taken: HashSet<(Uuid, String)> = HashSet::new();
    for e in events.iter().filter(|e| e.kind != ActivityKind::Llm) {
        if let Some(n) = stated(e) {
            found.insert(e.request_id, n);
            taken.extend(e.tool_use_id.clone().map(|id| (turns[n].request, id)));
        } else if let (Some(tool), Some(arguments)) = (&e.tool, &e.arguments_hash) {
            unmatched.entry(e.user_id).or_default().push(Called {
                request_id: e.request_id,
                tool,
                arguments,
                client_session_id: e.client_session_id,
                began: began(e),
            });
        }
    }
    for (user, calls) in unmatched {
        let answers: Vec<Asking> = turns
            .iter()
            .filter(|t| t.user == user && !t.asked.is_empty())
            .map(|t| Asking {
                request_id: t.request,
                timestamp: t.ended,
                latency_ms: t.latency_ms,
                client_session_id: t.client_session,
                calls: t.asked.clone(),
            })
            .collect();
        let asked = asking::by_arguments(calls, &answers, &taken);
        found.extend(asked.into_iter().filter_map(|(call, answer)| Some((call, *requests.get(&answer.request_id)?))));
    }
    let find = |e: &ActivityEvent| -> Option<usize> {
        if let Some(turn) = found.get(&e.request_id) {
            return Some(*turn);
        }
        let own = by_session.get(&(e.user_id, e.client_session_id?))?;
        let after = own.partition_point(|n| turns[*n].began <= began(e));
        own.get(after.saturating_sub(1)).copied()
    };
    for e in events.iter_mut().filter(|e| e.kind != ActivityKind::Llm) {
        let Some(turn) = find(e).map(|n| &turns[n]) else { continue };
        e.session_id = Some(turn.session);
        if e.app_id.is_none() && turn.app.is_some() {
            e.app_id.clone_from(&turn.app);
            e.client_program = None;
        }
    }
    // A program's calls go with it, tied to a turn or not.
    let programs: HashSet<Uuid> = events.iter().filter_map(|e| e.program_request_id).collect();
    let programs = clients_of(events, &programs);
    for e in events.iter_mut() {
        if let Some(program) = e.program_request_id.and_then(|program| programs.get(&program)) {
            program.give(e);
        }
    }
    // The built-in web server's record names no session and no client: it has
    // those of the MCP call it was made for, tied to a turn or not.
    let made: HashSet<Uuid> = events.iter().filter(|e| e.kind == ActivityKind::Web).filter_map(|e| e.parent_request_id).collect();
    let calls = clients_of(events, &made);
    for e in events.iter_mut().filter(|e| e.kind == ActivityKind::Web) {
        if let Some(call) = e.parent_request_id.and_then(|parent| calls.get(&parent)) {
            call.give(e);
        }
    }
}

/// The conversation and the client of an MCP call, for what was done for it.
struct ClientOf {
    session: Option<Uuid>,
    app: Option<String>,
    program: Option<String>,
}

impl ClientOf {
    fn give(&self, e: &mut ActivityEvent) {
        e.session_id = self.session;
        e.app_id.clone_from(&self.app);
        e.client_program.clone_from(&self.program);
    }
}

/// Those of the MCP calls of `events` that are among `requests`.
fn clients_of(events: &[ActivityEvent], requests: &HashSet<Uuid>) -> HashMap<Uuid, ClientOf> {
    events
        .iter()
        .filter(|e| e.kind == ActivityKind::Mcp && requests.contains(&e.request_id))
        .map(|e| (e.request_id, ClientOf { session: e.session_id, app: e.app_id.clone(), program: e.client_program.clone() }))
        .collect()
}

/// Admits the session `s`: one of the person `$2`, or one of the user `$3` and the
/// workspaces `$4`, each `NULL` for any (`AuditScope::turns_view`).
const ADMITTED: &str = "(s.user_id = $2 \
     OR (($3::uuid IS NULL OR s.user_id = $3) AND ($4::uuid[] IS NULL OR s.workspace_id = ANY($4))))";

/// How many links up a session's ancestors are looked for.
const MAX_LINKS_UP: usize = 8;

/// For each of `among` that works for another session, as its sub-agent or as what its
/// sub-agent went on in after a compaction, the nearest session above it that is among them
/// too: one between the two can have no request in the answer. What a session that is no
/// sub-agent goes on in is a conversation of its own, as in the sessions list. The walk goes
/// through sessions the reader may see alone, so it never tells of another one.
///
/// Each step of the lookup is fenced (`OFFSET 0`) and given its key by the step before,
/// as the sessions list's folds are: a plain join is free to start at the links, and
/// on tables not analysed yet reads every one of the tenant's.
async fn parents_among(conn: &mut Scoped, among: &HashSet<Uuid>, scope: Option<&AuditScope>) -> sqlx::Result<HashMap<Uuid, Uuid>> {
    let view = scope.map(AuditScope::turns_view);
    let sql = format!(
        "SELECT c.id, pm.session_id, cm.role = 'child' FROM unnest($1::uuid[]) AS c(id) \
         CROSS JOIN LATERAL (SELECT cm.relation_id, cm.role FROM cross_session_relation_members cm \
           WHERE cm.session_id = c.id AND cm.role IN {UPWARD_ROLES} OFFSET 0) cm \
         CROSS JOIN LATERAL (SELECT 1 FROM cross_session_relations r \
           WHERE r.id = cm.relation_id AND r.kind IN {LINK_KINDS} OFFSET 0) r \
         CROSS JOIN LATERAL (SELECT pm.session_id FROM cross_session_relation_members pm \
           WHERE pm.relation_id = cm.relation_id AND pm.role = {OTHER_ROLE} OFFSET 0) pm \
         CROSS JOIN LATERAL (SELECT 1 FROM sessions s WHERE s.session_id = pm.session_id AND {ADMITTED} OFFSET 0) ps \
         ORDER BY cm.role = 'child'"
    );
    let mut parents = HashMap::new();
    // Each session still without one, and how far up its walk is.
    let mut walks: Vec<(Uuid, Uuid)> = among.iter().map(|id| (*id, *id)).collect();
    for _ in 0..MAX_LINKS_UP {
        if walks.is_empty() {
            break;
        }
        // Should a session have two links, that of a sub-agent comes last and is kept.
        let above: HashMap<Uuid, (Uuid, bool)> = sqlx::query_as::<_, (Uuid, Uuid, bool)>(sqlx::AssertSqlSafe(&*sql))
            .bind(walks.iter().map(|(_, at)| *at).collect::<Vec<_>>())
            .bind(view.as_ref().and_then(|v| v.person))
            .bind(view.as_ref().and_then(|v| v.user))
            .bind(view.as_ref().and_then(|v| v.workspaces.clone()))
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .map(|(id, parent, spawned)| (id, (parent, spawned)))
            .collect();
        walks = walks
            .into_iter()
            .filter_map(|(session, at)| {
                let (parent, spawned) = *above.get(&at)?;
                if !spawned || !among.contains(&parent) {
                    return Some((session, parent));
                }
                // A loop of links can lead back to the session itself.
                if parent != session {
                    parents.insert(session, parent);
                }
                None
            })
            .collect();
    }
    Ok(parents)
}

/// The first message of each session the events name. A confined reader gets
/// those of their own sessions and of the sessions its scope admits, as the
/// session list shows them.
async fn titles(conn: &mut Scoped, events: &[ActivityEvent], scope: Option<&AuditScope>) -> sqlx::Result<Vec<ActivitySession>> {
    let mut ids: Vec<Uuid> = events.iter().filter_map(|e| e.session_id).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let view = scope.map(AuditScope::turns_view);
    let sql = format!(
        "SELECT s.session_id, left(s.first_user_prompt, 600) AS first_user_prompt, \
                {finding} AS finding \
         FROM sessions s \
         WHERE s.session_id = ANY($1) AND {ADMITTED}",
        finding = shown_finding("s", alerts_shown(scope)),
    );
    let mut found: Vec<ActivitySession> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
    .bind(ids)
    .bind(view.as_ref().and_then(|v| v.person))
    .bind(view.as_ref().and_then(|v| v.user))
    .bind(view.and_then(|v| v.workspaces))
    .fetch_all(&mut *conn)
    .await?;
    let mut parents = parents_among(conn, &found.iter().map(|s| s.session_id).collect(), scope).await?;
    for session in &mut found {
        session.parent_session_id = parents.remove(&session.session_id);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn at(second: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000 + second, 0).unwrap()
    }

    fn made(kind: ActivityKind, second: i64, user: u128, client_session: Option<u128>, session: Option<u128>) -> ActivityEvent {
        ActivityEvent {
            request_id: Uuid::from_u128(1000 + second as u128),
            timestamp: at(second),
            kind,
            is_turn: kind == ActivityKind::Llm,
            user_id: Some(Uuid::from_u128(user)),
            client_session_id: client_session.map(Uuid::from_u128),
            session_id: session.or(client_session).map(Uuid::from_u128),
            ..ActivityEvent::for_test()
        }
    }

    proptest! {
        /// Never more than the limit, always the nearest of each side in time
        /// order, never fewer than there was room for, and `more` says exactly
        /// what was left out.
        #[test]
        fn the_nearest_keys_are_kept_on_both_sides(b in 0usize..40, a in 0usize..40, limit in 1usize..30) {
            let before: Vec<i64> = (1..=b as i64).map(|n| -n).collect();
            let after: Vec<i64> = (0..a as i64).collect();
            let (kept, more_before, more_after) = nearest(before, after, limit);
            prop_assert_eq!(kept.len(), limit.min(a + b));
            prop_assert!(kept.windows(2).all(|w| w[0] + 1 == w[1]), "a gap in {:?}", kept);
            let (first, last) = (kept.first().copied().unwrap_or(0).min(0), kept.last().copied().unwrap_or(-1));
            if a + b > 0 {
                prop_assert_eq!(more_before, (first.unsigned_abs() as usize) < b);
                prop_assert_eq!(more_after, ((last + 1).max(0) as usize) < a);
            }
            // The moment's own request is never the one left out.
            prop_assert!(a == 0 || kept.contains(&0));
        }

        #[test]
        fn a_line_has_no_break_and_a_bounded_length(text in ".{0,400}", max in 1usize..60) {
            let line = one_line(&text, max);
            prop_assert!(line.chars().count() <= max + 1);
            prop_assert!(!line.contains(['\n', '\r', '\t']));
        }
    }

    #[test]
    fn a_call_joins_the_turn_before_it_under_the_same_client_session() {
        // A parent (session 1) and its sub-agent (session 2) share client session 9.
        let mut events = vec![
            made(ActivityKind::Mcp, 0, 1, Some(9), None),
            ActivityEvent { app_id: Some("claude-code".into()), ..made(ActivityKind::Llm, 1, 1, Some(9), Some(1)) },
            made(ActivityKind::Mcp, 2, 1, Some(9), None),
            made(ActivityKind::Llm, 3, 1, Some(9), Some(2)),
            made(ActivityKind::A2a, 4, 1, Some(9), None),
            // Another user's call under the same id, and one under no id.
            made(ActivityKind::Mcp, 5, 2, Some(9), None),
            made(ActivityKind::Mcp, 6, 1, None, None),
        ];
        tie_calls(&mut events);
        let of: Vec<Option<u128>> = events.iter().map(|e| e.session_id.map(|s| s.as_u128())).collect();
        assert_eq!(of, [Some(1), Some(1), Some(1), Some(2), Some(2), Some(9), None]);
        assert_eq!(events[2].app_id.as_deref(), Some("claude-code"), "the conversation's client");
        assert_eq!(events[4].app_id, None, "the sub-agent's turn names none");
        assert_eq!(events[5].app_id, None, "another user's call takes nothing");
    }

    fn asks(name: &str, arguments: &str) -> AskedCall {
        AskedCall { id: String::new(), name: name.into(), arguments: arguments.into() }
    }

    /// The arguments are read of the answers that asked for the tool of a call no
    /// id places, and of no other.
    #[test]
    fn arguments_are_read_only_of_the_answers_a_call_can_be_for() {
        let answer = |second, user, tool: &str, id: &str| ActivityEvent {
            requested_tools: vec![tool.into()],
            asked_ids: vec![(id.into(), String::new())],
            ..made(ActivityKind::Llm, second, user, Some(9), Some(1))
        };
        let call = |second, id: Option<&str>| ActivityEvent {
            tool: Some("read".into()),
            arguments_hash: Some("h".into()),
            tool_use_id: id.map(str::to_string),
            ..made(ActivityKind::Mcp, second, 1, Some(9), None)
        };
        let answers = [
            answer(1, 1, "mcp__fs__read", "a"),
            answer(2, 1, "mcp__fs__write", "b"),
            answer(3, 2, "mcp__fs__read", "c"),
            answer(4, 1, "mcp__all__call", "d"),
            answer(1000, 1, "mcp__fs__read", "e"),
        ];
        let read = |call: ActivityEvent| -> Vec<i64> {
            let events: Vec<_> = answers.iter().cloned().chain([call]).collect();
            answers_to_compare(&events).iter().map(|k| (k.1 - at(0)).num_seconds()).collect()
        };
        assert_eq!(read(call(10, None)), [1, 4]);
        assert_eq!(read(call(10, Some("unknown"))), [1, 4], "an id no answer here holds");
        assert_eq!(read(call(10, Some("c"))), [1, 4], "another user's answer");
        assert_eq!(read(call(10, Some("a"))), [] as [i64; 0], "its id places it");
        assert_eq!(read(call(1001, None)), [1000]);
    }

    fn sessions(mut events: Vec<ActivityEvent>) -> Vec<Option<u128>> {
        tie_calls(&mut events);
        events.iter().map(|e| e.session_id.map(|s| s.as_u128())).collect()
    }

    /// Two conversations of one client at the same moment: the call goes to the
    /// one whose answer holds its id, whatever ran last.
    #[test]
    fn a_call_joins_the_answer_that_holds_its_id() {
        let turn = |second, session, id: &str| ActivityEvent {
            asked_ids: vec![(id.into(), String::new())],
            asked: vec![asks("mcp__gh__create_issue", "same")],
            ..made(ActivityKind::Llm, second, 1, Some(9), Some(session))
        };
        let call = |second, user, id: &str| ActivityEvent {
            tool_use_id: Some(id.into()),
            tool: Some("create_issue".into()),
            ..made(ActivityKind::Mcp, second, user, Some(9), None)
        };
        let of = sessions(vec![
            turn(1, 1, "toolu_a"),
            turn(2, 2, "toolu_b"),
            call(3, 1, "toolu_a"),
            call(4, 1, "toolu_b"),
            // An id no answer holds decides nothing; another user's holds none.
            call(5, 1, "toolu_x"),
            call(6, 2, "toolu_a"),
        ]);
        assert_eq!(of[2..], [Some(1), Some(2), Some(2), Some(9)]);
    }

    /// Ids some models repeat (`call_0` in every answer): the call's own client
    /// session first, then the last answer begun before it.
    #[test]
    fn a_repeated_id_is_the_nearest_answers() {
        let turn = |second, client, session| ActivityEvent {
            asked_ids: vec![("call_0".into(), String::new())],
            asked: vec![asks("read", "a")],
            ..made(ActivityKind::Llm, second, 1, Some(client), Some(session))
        };
        let call = |second| ActivityEvent { tool_use_id: Some("call_0".into()), ..made(ActivityKind::Mcp, second, 1, Some(9), None) };
        assert_eq!(sessions(vec![turn(1, 9, 1), turn(2, 9, 2), turn(3, 8, 3), call(4)])[3], Some(2));
        assert_eq!(sessions(vec![turn(1, 9, 1), call(2), turn(7, 9, 2)])[1], Some(1), "the last begun before the call");
        assert_eq!(sessions(vec![call(2), turn(7, 9, 2), turn(7, 8, 3)])[0], Some(2), "5 s later: the clock margin");
    }

    #[test]
    fn a_call_without_an_id_joins_the_answer_that_asked_for_it() {
        let turn = |second, session, name: &str, arguments: &str| ActivityEvent {
            asked_ids: vec![("x".into(), String::new())],
            asked: vec![asks(name, arguments)],
            ..made(ActivityKind::Llm, second, 1, Some(9), Some(session))
        };
        let call = |second| ActivityEvent {
            tool: Some("create_issue".into()),
            arguments_hash: Some("h1".into()),
            ..made(ActivityKind::Mcp, second, 1, Some(9), None)
        };
        let window = asking::SAME_ARGUMENTS_WINDOW.num_seconds();
        let fits = |first: ActivityEvent, second: i64| sessions(vec![first, turn(second - 1, 2, "read", "h2"), call(second)])[2];
        assert_eq!(fits(turn(0, 1, "gh_create_issue", "h1"), 10), Some(1));
        assert_eq!(fits(turn(0, 1, "gh_create_issue", "h1"), window), Some(1));
        assert_eq!(fits(turn(0, 1, "gh_create_issue", "h1"), window + 1), Some(2), "too long ago");
        assert_eq!(fits(turn(0, 1, "gh_create_issue", "h3"), 10), Some(2), "other arguments");
        assert_eq!(fits(turn(0, 1, "gh_close_issue", "h1"), 10), Some(2), "another tool");
    }

    /// A request refused before it was a turn asked for nothing: the calls after it
    /// stay with the conversation that made them.
    #[test]
    fn no_call_joins_a_request_that_was_no_turn() {
        let turn = made(ActivityKind::Llm, 1, 1, Some(9), Some(1));
        let refused = ActivityEvent { is_turn: false, ..made(ActivityKind::Llm, 2, 1, Some(9), Some(7)) };
        let call = made(ActivityKind::Mcp, 3, 1, Some(9), None);
        assert_eq!(sessions(vec![turn, refused, call])[1..], [Some(7), Some(1)]);
    }

    /// The built-in web server's record of a call goes where the MCP call it was
    /// made for goes: it names no client session of its own.
    #[test]
    fn the_web_record_of_an_mcp_call_joins_the_conversation_of_the_call() {
        let mcp = ActivityEvent { tool_use_id: Some("toolu_a".into()), ..made(ActivityKind::Mcp, 4, 1, Some(9), None) };
        let of = sessions(vec![
            ActivityEvent { asked_ids: vec![("toolu_a".into(), String::new())], ..made(ActivityKind::Llm, 1, 1, Some(9), Some(1)) },
            made(ActivityKind::Llm, 2, 1, Some(9), Some(2)),
            ActivityEvent { parent_request_id: Some(mcp.request_id), ..made(ActivityKind::Web, 3, 1, None, None) },
            mcp,
        ]);
        assert_eq!(of[2..], [Some(1), Some(1)]);
        // A call no answer here asked for keeps its client's session, and so does
        // its record, with the client.
        let mcp = ActivityEvent { app_id: Some("cli".into()), ..made(ActivityKind::Mcp, 4, 1, Some(9), None) };
        let web = ActivityEvent { parent_request_id: Some(mcp.request_id), ..made(ActivityKind::Web, 3, 1, None, None) };
        let mut events = vec![web, mcp];
        tie_calls(&mut events);
        assert_eq!((events[0].session_id, events[0].app_id.as_deref()), (Some(Uuid::from_u128(9)), Some("cli")));
    }

    /// A parent and its sub-agent share a client session: the program goes by its
    /// arguments to the one that asked, and its calls, which no one asked for, too.
    #[test]
    fn the_calls_of_a_program_go_where_it_goes() {
        let program = ActivityEvent { tool_use_id: Some("toolu_p".into()), app_id: Some("cli".into()), ..made(ActivityKind::Mcp, 9, 1, Some(9), None) };
        let call = |second, session| ActivityEvent { program_request_id: Some(program.request_id), ..made(ActivityKind::Mcp, second, 1, session, None) };
        let record = ActivityEvent { parent_request_id: Some(call(5, Some(9)).request_id), ..made(ActivityKind::Web, 6, 1, None, None) };
        let mut events = vec![
            ActivityEvent { asked_ids: vec![("toolu_p".into(), String::new())], ..made(ActivityKind::Llm, 1, 1, Some(9), Some(1)) },
            // The other's turn begins between the program's start and its calls.
            made(ActivityKind::Llm, 4, 1, Some(9), Some(2)),
            call(5, Some(9)),
            record,
            call(7, None),
            // A call whose program is not read goes by the rules of any call.
            ActivityEvent { program_request_id: Some(Uuid::nil()), ..made(ActivityKind::Mcp, 8, 1, Some(9), None) },
            program.clone(),
        ];
        tie_calls(&mut events);
        let of: Vec<_> = events[2..].iter().map(|e| (e.session_id.map(|s| s.as_u128()), e.app_id.as_deref())).collect();
        assert_eq!(of, [(Some(1), Some("cli")), (Some(1), Some("cli")), (Some(1), Some("cli")), (Some(2), None), (Some(1), Some("cli"))]);
    }

    #[test]
    fn answers_are_read_only_around_what_the_rows_do_not_hold() {
        let answer = |second, id: &str| ActivityEvent { asked_ids: vec![(id.into(), String::new())], ..made(ActivityKind::Llm, second, 1, Some(9), Some(1)) };
        let call = |second, id: &str| ActivityEvent { tool_use_id: Some(id.into()), latency_ms: 1000, ..made(ActivityKind::Mcp, second, 1, Some(9), None) };
        let events = [answer(1, "a"), call(5, "a"), call(9, "b"), call(9, "b"), answer(12, "c")];
        let user = Uuid::from_u128(1);
        let key = Start::Key(Uuid::from_u128(5));
        assert_eq!(moments_to_read(&key, &events), [(user, at(8))], "once, and not for the call its rows explain");
        assert_eq!(moments_to_read(&Start::User(user), &events), [(user, at(1)), (user, at(12))], "just outside the rows");
        assert_eq!(moments_to_read(&Start::User(user), &events[..1]), [], "no call to tie");
    }

    /// A client runs a call while the answer that asked for it still streams: the
    /// call ends first. What began last before the call is what it was made from.
    #[test]
    fn an_answer_still_streaming_has_its_calls() {
        let turn = |second, took: i64, session| ActivityEvent {
            latency_ms: took * 1000,
            ..made(ActivityKind::Llm, second, 1, Some(9), Some(session))
        };
        // Session 2's answer runs from second 10 to 60, the call from 20 to 25.
        let called = ActivityEvent { latency_ms: 5000, ..made(ActivityKind::Mcp, 25, 1, Some(9), None) };
        assert_eq!(sessions(vec![turn(5, 4, 1), called.clone(), turn(60, 50, 2)])[1], Some(2));
        let stated = ActivityEvent { tool_use_id: Some("a".into()), ..called };
        let asking = ActivityEvent { asked_ids: vec![("a".into(), String::new())], ..turn(60, 50, 2) };
        assert_eq!(sessions(vec![turn(24, 2, 1), stated, asking])[1], Some(2), "by its id, 35 s before the answer ends");
    }

    /// Of two answers that gave one id, the call is of the one that names its tool.
    #[test]
    fn a_repeated_id_is_of_the_answer_that_names_the_tool() {
        // The last answer asks for the tool too, under another id.
        let turn = |second, session, tool: &str| ActivityEvent {
            asked_ids: vec![("call_0".into(), tool.into()), ("call_1".into(), "mcp__fs__read".into())],
            ..made(ActivityKind::Llm, second, 1, Some(9), Some(session))
        };
        let call = ActivityEvent { tool_use_id: Some("call_0".into()), tool: Some("read".into()), ..made(ActivityKind::Mcp, 9, 1, Some(9), None) };
        assert_eq!(sessions(vec![turn(1, 1, "mcp__fs__read"), turn(5, 2, "Bash"), call])[2], Some(1));
    }

    #[test]
    fn a_web_call_made_for_a_model_request_joins_its_conversation() {
        let mut events = vec![
            made(ActivityKind::Llm, 1, 1, Some(9), Some(1)),
            made(ActivityKind::Llm, 2, 1, Some(9), Some(2)),
            ActivityEvent { parent_request_id: Some(Uuid::from_u128(1001)), ..made(ActivityKind::Web, 3, 1, Some(9), None) },
        ];
        tie_calls(&mut events);
        assert_eq!(events[2].session_id, Some(Uuid::from_u128(1)), "its request's, not the latest turn's");
    }

    #[test]
    fn arguments_read_as_one_line() {
        assert_eq!(arguments_text(&json!({"path": "src/\n main.rs", "limit": null})).as_deref(), Some("src/ main.rs"));
        assert_eq!(arguments_text(&json!({"owner": "acme", "page": 2})).as_deref(), Some("owner: acme · page: 2"));
        assert_eq!(arguments_text(&json!({"q": "", "x": null})), None);
        assert_eq!(arguments_text(&json!({})), None);
        assert_eq!(arguments_text(&json!(["a"])), None, "not a call's arguments");
    }

    #[test]
    fn a_program_is_the_first_word_of_its_user_agent() {
        assert_eq!(program("aider/0.86 (linux)").as_deref(), Some("aider"));
        assert_eq!(program("python-requests/2.32").as_deref(), Some("python-requests"));
        assert_eq!(program(""), None);
        assert_eq!(program("(unknown)"), None);
    }
}
