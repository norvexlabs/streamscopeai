//! The audit log lists: one per row family (`llm_audit`, `mcp_audit`,
//! `web_audit`, `a2a_audit`, each joined to its `gateway_audit` row) and their
//! `kind=all` merge. The user and the workspaces a list returns come from its
//! [`AuditScope`]; every other filter from its [`AuditQuery`].

use std::sync::LazyLock;

use utoipa::ToSchema;
use uuid::Uuid;

use super::filters::chat_media_of;
use super::filters::{
    A2A_AUDIT_WINDOW, AUDIT_LOG_JOIN, AUDIT_LOG_WINDOW, DECISION_CALL_SQL, MCP_AUDIT_WINDOW, MEDIA_CALL_SQL, WEB_AUDIT_WINDOW, since_sql, until_sql, window_sql, app_is_sql, app_matches_sql, upstream_matches_sql, text_match_binds, TEXT_MATCH_BINDS,
};
use super::detector_results::{self, DetectorResultIs, REMEMBERED_WITHIN};
use super::scope::AuditScope;
use crate::audit_store::failures::{bound_category, class_column, push_failure_filter};
use super::search::{SearchRows, SearchWalk};
use super::timeline::{SessionReach, session_reach, under_way};
use crate::sql_pattern::{contains_pattern, search_pattern};
use crate::db::tenant::Scoped;
use crate::routes::audit::{
    request_finding_sql,
    A2aAuditLogEntry, AuditKind, AuditLogEntry, AuditLogRow, AuditQuery, AuditSort, McpAuditLogEntry,
    WebAuditLogEntry,
};
use crate::routes::{ApiError, OffsetPage};

/// The longest `a2a_audit.task_state` / `a2a_audit.method` value a filter
/// names. Both are bound, never spliced, and stored as the agent or client
/// sent them — the 1.0 vocabulary, a newer state (`Other`) or method
/// (`Unknown`), `(rejected)` for a refused call — so a filter takes any value
/// the A2A dashboard can list a figure for, and a value no row carries simply
/// matches nothing.
const A2A_FILTER_VALUE_MAX: usize = 256;

/// Whitelist for `web_audit.surface`. Matches the literal `surface` values
/// the proxy emits — see `crates/streamscope-core/src/web/audit.rs`. Reject
/// anything else at the handler so unknown values can't sneak into the
/// inline SQL literal.
const ALLOWED_WEB_SURFACES: &[&str] = &["mcp", "substitution", "admin_test"];
const ALLOWED_WEB_OPERATIONS: &[&str] = &["search", "fetch"];

/// The `methods` filter of the MCP and A2A arms: every non-empty value, up to
/// [`A2A_FILTER_VALUE_MAX`] bytes, as recorded methods are open-ended (a
/// dashboard counts every method a client sent). Bound as an array, never
/// spliced. A filter none of whose values can be a method narrows its arm to
/// nothing (MCP) or is refused (A2A) — never read as no filter.
fn parse_method_filter(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= A2A_FILTER_VALUE_MAX)
        .map(|s| streamscope_core::pg_text::storable_str(s).into_owned())
        .collect()
}

/// Translate a media filter value into an inline SQL predicate: a coarse
/// category ("image" / "audio" / "embedding" / "video": the media endpoints'
/// calls of that kind AND the chat requests carrying such media, as the media
/// dashboard counts them), a canonical `DomainMediaEndpoint::as_str`
/// ("embeddings" / "audio_speech" / …: that endpoint's calls), a chat
/// request's media alone, by its recorded `blob_type` ("image_input" /
/// "image_output" — an image a chat model generated — / "audio_input" /
/// "video_input" / "document_input", also "document"), or
/// "unknown" (a media call on an endpoint no arm names). `_any` is every
/// request with media of either kind. Returns `None` for an unrecognized
/// value so the caller can reject it rather than silently match everything.
/// [`media_filter_for`] names the value each media dashboard figure links to.
///
/// **Injection safety:** `category` is untrusted (it arrives on the query
/// string), and it is used only as the *scrutinee* of the match — never as SQL.
/// Each arm returns a finished `&'static str` fragment, so the returned SQL is a
/// compile-time constant and no caller-supplied byte can reach it. Keep the
/// `&'static str` in the return type: build the fragment with `concat!` over
/// literals, never `format!`, or the guarantee decays back into a convention.
fn media_category_filter_sql(category: &str) -> Option<&'static str> {
    const EMBEDDINGS: &str = " AND (a.media_call->>'endpoint') IN ('embeddings')";
    const AUDIO_SPEECH: &str = " AND (a.media_call->>'endpoint') IN ('audio_speech')";
    const AUDIO_TRANSCRIPTION: &str = " AND (a.media_call->>'endpoint') IN ('audio_transcription')";
    const AUDIO_TRANSLATION: &str = " AND (a.media_call->>'endpoint') IN ('audio_translation')";
    const IMAGE_GENERATION: &str = " AND (a.media_call->>'endpoint') IN ('image_generation')";
    const IMAGE_EDIT: &str = " AND (a.media_call->>'endpoint') IN ('image_edit')";
    const IMAGE_VARIATION: &str = " AND (a.media_call->>'endpoint') IN ('image_variation')";
    const VIDEO_GENERATION: &str = " AND (a.media_call->>'endpoint') IN ('video_generation')";
    // A media call on an endpoint no arm names, or chat media of a kind the
    // dashboard's chat arm does not class (both its `unknown` figure).
    const UNKNOWN: &str = " AND ((a.media_call IS NOT NULL AND COALESCE(a.media_call->>'endpoint', '') NOT IN \
        ('embeddings','audio_speech','audio_transcription','audio_translation','image_generation','image_edit',\
         'image_variation','video_generation','decision')) \
        OR (a.media_call IS NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(a.chat_media_summary) e \
         WHERE COALESCE(e->>'blob_type', '') NOT IN \
         ('chat_image','image_generation_output','chat_audio','chat_video','chat_document','chat_file'))))";
    const AUDIO_ANY: &str = concat!(
        " AND ((a.media_call->>'endpoint') IN ('audio_speech','audio_transcription','audio_translation') OR ",
        chat_media_of!("'chat_audio'"),
        ")"
    );
    const IMAGE_ANY: &str = concat!(
        " AND ((a.media_call->>'endpoint') IN ('image_generation','image_edit','image_variation') OR ",
        chat_media_of!("'chat_image','image_generation_output'"),
        ")"
    );
    const VIDEO_ANY: &str = concat!(" AND ((a.media_call->>'endpoint') IN ('video_generation') OR ", chat_media_of!("'chat_video'"), ")");
    const IMAGE_INPUT: &str = concat!(" AND ", chat_media_of!("'chat_image'"));
    const IMAGE_OUTPUT: &str = concat!(" AND ", chat_media_of!("'image_generation_output'"));
    const AUDIO_INPUT: &str = concat!(" AND ", chat_media_of!("'chat_audio'"));
    const VIDEO_INPUT: &str = concat!(" AND ", chat_media_of!("'chat_video'"));
    const DOCUMENT_INPUT: &str = concat!(" AND ", chat_media_of!("'chat_document','chat_file'"));
    const ANY: &str = " AND ((a.media_call IS NOT NULL AND COALESCE(a.media_call->>'endpoint', '') <> 'decision') \
        OR a.chat_media_summary IS NOT NULL)";

    match category {
        "_any" => Some(ANY),
        "embedding" | "embeddings" => Some(EMBEDDINGS),
        "audio" => Some(AUDIO_ANY),
        "audio_speech" => Some(AUDIO_SPEECH),
        "audio_transcription" => Some(AUDIO_TRANSCRIPTION),
        "audio_translation" => Some(AUDIO_TRANSLATION),
        "audio_input" => Some(AUDIO_INPUT),
        "image" => Some(IMAGE_ANY),
        "image_generation" => Some(IMAGE_GENERATION),
        "image_edit" => Some(IMAGE_EDIT),
        "image_variation" => Some(IMAGE_VARIATION),
        "image_input" => Some(IMAGE_INPUT),
        "image_output" => Some(IMAGE_OUTPUT),
        "document" | "document_input" => Some(DOCUMENT_INPUT),
        "video" => Some(VIDEO_ANY),
        "video_generation" => Some(VIDEO_GENERATION),
        "video_input" => Some(VIDEO_INPUT),
        "unknown" => Some(UNKNOWN),
        _ => None,
    }
}

/// The audit media filter value that lists the rows a media dashboard figure
/// counts — the figure's `(category, direction)` as
/// `analytics::usage::media_analytics` classes it: an endpoint's calls, or a
/// chat request's media (`vision` / `input`). Keep both in step: a figure
/// whose link lists other rows than it counted is a figure that cannot be
/// checked (locked by `every_media_figure_links_to_a_filter_the_audit_applies`).
pub(crate) fn media_filter_for(category: &str, direction: &str) -> &'static str {
    match (category, direction) {
        ("embedding", _) => "embedding",
        ("image", "generation") => "image_generation",
        ("image", "edit") => "image_edit",
        ("image", "variation") => "image_variation",
        ("image", "vision") => "image_input",
        ("image", "output") => "image_output",
        ("document", _) => "document_input",
        ("audio", "speech") => "audio_speech",
        ("audio", "transcription") => "audio_transcription",
        ("audio", "translation") => "audio_translation",
        ("audio", "input") => "audio_input",
        ("video", "generation") => "video_generation",
        ("video", "vision") => "video_input",
        _ => "unknown",
    }
}

/// Human-readable label for finish_reason values.
fn finish_reason_display(raw: &str) -> &'static str {
    match raw {
        "stop" => "completed",
        "length" => "truncated",
        "tool_calls" => "tool_call",
        "content_filter" => "filtered",
        "error" => "error",
        "paused" => "paused",
        _ => "unknown",
    }
}

/// The whole row of a model request.
static ALL_COLUMNS: LazyLock<String> = LazyLock::new(|| format!("{STORED_COLUMNS}, {}", class_column()));

const STORED_COLUMNS: &str = "\
    g.request_id, g.timestamp, g.user_id, g.tenant_id, g.app_id, g.session_id, g.run_id, g.attestation, \
    ct.session_id AS conversation_session_id, \
    g.user_agent, g.detection_method, \
    g.client_ip, g.end_user, g.end_user_groups, \
    a.model_requested, a.model_used, a.provider, a.api_version, a.stream, \
    a.prompt_tokens, a.completion_tokens, a.reasoning_tokens, a.cache_creation_tokens, a.cache_read_tokens, \
    a.finish_reason, a.native_finish_reason, a.cost, \
    a.cost_currency, a.source_cost, a.source_currency, a.fx_rate, a.billed_units, \
    a.embedding_cost, a.embedding_tokens, a.zero_completion, \
    a.latency_ttft_ms, g.latency_total_ms, \
    a.badges, a.pipeline_path, a.catchall_path, a.catchall_method, \
    g.finding, g.rule_finding, g.status_code, g.error_category, g.error_detail, g.limit_bucket, \
    a.media_call, \
    a.chat_media_summary, \
    ct.transform_diff - 'effective_messages' AS transform_diff, \
    u.email as user_email, \
    us.name as upstream_server_name, \
    a.endpoint_url, \
    a.queue_wait_ms, a.qos_class_id, \
    ws.name as workspace_name, \
    COALESCE(ak.name, ic.name) as key_name, ak.key_prefix";

/// A FROM driven from a set of keys bound as `$1` (request ids) and `$2`
/// (timestamps): each key one primary-key probe into `join`. Keep a read of
/// known keys driven from them: as an IN filter after the joins, the planner
/// (which estimates one row for the gateway ⋈ fact join) joins the tenant's
/// whole audit first — minutes at 100k rows, for five hits. The keys are made
/// distinct first, so a key given twice is still one row.
fn keys_driven(join: &'static str) -> String {
    format!(
        "(SELECT DISTINCT rid, ts FROM unnest($1::uuid[], $2::timestamptz[]) AS u(rid, ts)) AS k \
         JOIN ({join}) ON g.request_id = k.rid AND g.timestamp = k.ts"
    )
}

/// The LLM search's FROM: the keys the walk found, driven as [`keys_driven`].
static SEARCH_KEYS_JOIN: LazyLock<String> = LazyLock::new(|| keys_driven(AUDIT_LOG_JOIN));

/// A row's place in its arm's order — `(timestamp, request_id)`, newest first —
/// read without the row. The `kind=all` merges order these, not rows.
#[derive(sqlx::FromRow, ToSchema, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ArmKey {
    pub request_id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// The select list of an [`ArmRead::Keys`] read: the key, no payload column.
const KEY_COLUMNS: &str = "g.request_id, g.timestamp";

/// What one arm's list statement reads.
#[derive(Clone, Copy)]
pub(crate) enum ArmRead<'k> {
    /// Each row's [`ArmKey`] alone — a list's first pass, which carries no
    /// payload and joins only what a filter reads (the planner drops the rest).
    Keys,
    /// These rows, whole, driven from their keys — a list's second pass,
    /// which reads only the page: no list reads whole rows before its LIMIT,
    /// where every join would run for every row of the window. Run under [`rows_of_query`]'s query, so the
    /// read is windowed on the keys' own span.
    RowsOf(&'k [ArmKey]),
}

impl ArmRead<'_> {
    /// The select list, the FROM and the first free bind of an arm whose whole
    /// row is `columns` over `join`.
    fn shape<'c>(self, columns: &'c str, join: &'static str) -> (&'c str, String, u32) {
        match self {
            ArmRead::Keys => (KEY_COLUMNS, join.to_string(), 1),
            ArmRead::RowsOf(_) => (columns, keys_driven(join), 3),
        }
    }

    /// Bind the keys of an [`ArmRead::RowsOf`] read as `$1` and `$2`.
    fn bind_keys<'q, T>(
        self,
        q: sqlx::query::QueryAs<'q, sqlx::Postgres, T, sqlx::postgres::PgArguments>,
    ) -> sqlx::query::QueryAs<'q, sqlx::Postgres, T, sqlx::postgres::PgArguments> {
        match self {
            ArmRead::RowsOf(keys) => q
                .bind(keys.iter().map(|k| k.request_id).collect::<Vec<_>>())
                .bind(keys.iter().map(|k| k.timestamp).collect::<Vec<_>>()),
            ArmRead::Keys => q,
        }
    }
}

/// The query an [`ArmRead::RowsOf`] read of `keys` runs under: their own span
/// as its window — `[oldest, newest]`, stated on every fact the read joins —
/// and no other filter, since the first pass already chose the rows. `None`
/// for no key: there is nothing to read.
pub(crate) fn rows_of_query(keys: &[ArmKey]) -> Option<AuditQuery> {
    let oldest = keys.iter().map(|k| k.timestamp).min()?;
    let newest = keys.iter().map(|k| k.timestamp).max()?;
    let mut query = AuditQuery::default();
    // The keys say which rows: no kind leaves any of them out.
    query.kind = Some(AuditKind::All);
    query.start = Some(oldest);
    // The window's end is exclusive; Postgres keeps microseconds.
    query.end = Some(newest + chrono::Duration::microseconds(1));
    Some(query)
}

/// Every row type an arm's list reads.
pub(crate) trait ArmRow: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin {}
impl<T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin> ArmRow for T {}

/// The LLM-side audit list, shared by the `kind=llm` and `kind=all` paths and
/// the portal. `limit` is the per-side cap the caller wants (the helper adds
/// the `+1` overfetch); `offset` is where the page starts.
///
/// A search walks `search_llm_audit` (001_init.sql) with [`SearchWalk`]: the
/// function answers the text match — the requested and used model, the user
/// agent, and the messages each request ADDED to its session — inside the
/// window, the user and the workspaces, and every other filter applies to the
/// keys it returns.
pub(crate) async fn list_audit_logs_llm(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
) -> Result<OffsetPage<AuditLogEntry>, ApiError> {
    let found = read_llm::<ArmKey>(conn, query, scope, ArmRead::Keys, limit, offset).await?;
    let keys = OffsetPage::from_overfetched(found.rows, limit, offset).with_scan_cut(found.scan_cut);
    let rows = match rows_of_query(&keys.items) {
        Some(q) => finish_rows(read_llm(conn, &q, scope, ArmRead::RowsOf(&keys.items), 0, 0).await?.rows),
        None => Vec::new(),
    };
    Ok(rows_of_page(keys, rows, |r| r.request_id))
}

/// The LLM arm's statement up to its ORDER BY: `columns` over `from`, the
/// filters of `query` and `scope` numbered from `first_bind`.
fn llm_list_sql(
    query: &AuditQuery,
    scope: &AuditScope,
    columns: &'static str,
    from: &str,
    first_bind: u32,
) -> (String, LlmFilters) {
    let filters = llm_filters(query, scope, first_bind);
    // The turn and the session give a whole row its columns, and no filter or
    // order reads them: a key pass names neither. The planner cannot drop them
    // itself (the fence below keeps both), and would probe a turn for every row
    // of the window.
    //
    // The turn is outer-joined, so its window rides the join's ON clause: a
    // WHERE bound would drop every row that has no turn.
    let turn = if columns == KEY_COLUMNS {
        String::new()
    } else {
        format!(
            "LEFT JOIN conversation_turns ct ON ct.request_id = a.request_id AND ct.timestamp = a.timestamp{} ",
            filters.turn_window,
        )
    };
    let sql = format!(
        "SELECT {columns} FROM {from} \
         LEFT JOIN users u ON g.user_id = u.id \
         LEFT JOIN upstream_servers us ON us.id = a.upstream_server_id \
         LEFT JOIN api_keys ak ON ak.id = g.key_id \
         LEFT JOIN oidc_apps ic ON ic.id = g.key_id \
         LEFT JOIN workspaces ws ON ws.id = g.workspace_id \
         {turn}WHERE 1=1{}",
        filters.sql
    );
    (sql, filters)
}

/// [`list_audit_logs_llm`] for any [`ArmRead`]; an [`AuditLogEntry`] row is
/// returned unfinished — the caller passes it through [`finish_rows`].
async fn read_llm<T: ArmRow>(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    read: ArmRead<'_>,
    limit: i64,
    offset: i64,
) -> Result<SearchRows<T>, ApiError> {
    let fail = |e: sqlx::Error| {
        tracing::error!("list audit logs (llm): {e}");
        ApiError::internal("Failed to query audit logs")
    };

    // A media category no endpoint belongs to matches nothing: answer that
    // without walking a search over keys that could never pass.
    if let Some(mt) = &query.media_type
        && media_category_filter_sql(mt).is_none()
    {
        return Ok(SearchRows { rows: Vec::new(), scan_cut: false });
    }

    let (columns, _, _) = read.shape(&ALL_COLUMNS, AUDIT_LOG_JOIN);

    if let ArmRead::RowsOf(keys) = read {
        let (mut sql, filters) = llm_list_sql(query, scope, columns, &SEARCH_KEYS_JOIN, 3);
        sql.push_str(&format!(" ORDER BY g.timestamp DESC, g.request_id DESC LIMIT ${}", filters.next_idx));
        let rows = bind_llm_filters(read.bind_keys(sqlx::query_as(sqlx::AssertSqlSafe(&*sql))), query, scope)
            .bind(i64::try_from(keys.len()).unwrap_or(i64::MAX))
            .fetch_all(&mut *conn)
            .await
            .map_err(fail)?;
        return Ok(SearchRows { rows, scan_cut: false });
    }

    let Some(pattern) = search_pattern(query.search.as_deref()) else {
        let (mut sql, filters) = llm_list_sql(query, scope, columns, AUDIT_LOG_JOIN, 1);
        let bind_idx = filters.next_idx;
        let figure = figure_order(query.sort, ArmFigures::LLM);
        sql.push_str(&format!(
            " ORDER BY {figure}g.timestamp DESC, g.request_id DESC LIMIT ${bind_idx} OFFSET ${}",
            bind_idx + 1
        ));
        // OffsetPage: overfetch limit+1 so `has_more` is cheap (no COUNT on partitioned table).
        let rows = bind_llm_filters(sqlx::query_as(sqlx::AssertSqlSafe(&*sql)), query, scope)
            .bind(limit + 1)
            .bind(offset)
            .fetch_all(&mut *conn)
            .await
            .map_err(fail)?;
        return Ok(SearchRows { rows, scan_cut: false });
    };

    // The walk's keys are bound as `$1` / `$2`.
    let (mut sql, filters) = llm_list_sql(query, scope, columns, &SEARCH_KEYS_JOIN, 3);
    let (limit_idx, post_filtered) = (filters.next_idx, filters.post_filtered);
    // The page keeps only the rows it still needs.
    sql.push_str(&format!(" ORDER BY g.timestamp DESC, g.request_id DESC LIMIT ${limit_idx}"));

    let workspaces = scope.workspace_ids();
    let mut walk = SearchWalk::new(offset.saturating_add(limit).saturating_add(1), post_filtered);
    let mut rows: Vec<T> = Vec::new();
    loop {
        let (cursor_ts, cursor_id) = walk.cursor().unzip();
        let keys = sqlx::query_as::<_, (Uuid, chrono::DateTime<chrono::Utc>)>(
            "SELECT request_id, \"timestamp\" FROM search_llm_audit($1, $2, $3, false, $4, $5, $6, $7, $8)",
        )
        .bind(&pattern)
        .bind(query.start)
        .bind(query.end)
        .bind(cursor_ts)
        .bind(cursor_id)
        .bind(walk.batch())
        .bind(scope.user_id())
        .bind(workspaces)
        .fetch_all(&mut *conn)
        .await
        .map_err(fail)?;
        if !keys.is_empty() {
            let ids: Vec<Uuid> = keys.iter().map(|k| k.0).collect();
            let stamps: Vec<chrono::DateTime<chrono::Utc>> = keys.iter().map(|k| k.1).collect();
            let found = bind_llm_filters(
                sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(ids).bind(stamps),
                query,
                scope,
            )
            .bind(i64::try_from(walk.needed().saturating_sub(rows.len())).unwrap_or(i64::MAX))
            .fetch_all(&mut *conn)
            .await
            .map_err(fail)?;
            rows.extend(found);
        }
        if !walk.advance(keys.len(), keys.last().map(|k| (k.1, k.0)), rows.len()) {
            break;
        }
    }
    let rows = rows
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(0))
        .take(usize::try_from(limit.saturating_add(1)).unwrap_or(usize::MAX))
        .collect();
    Ok(SearchRows { rows, scan_cut: walk.cut() })
}

/// Fill each row's computed field, the `finish_reason_display` label.
fn finish_rows(mut rows: Vec<AuditLogEntry>) -> Vec<AuditLogEntry> {
    for row in &mut rows {
        row.finish_reason_display = finish_reason_display(&row.finish_reason).to_string();
    }
    rows
}

/// The LLM audit list's filters, numbered from the caller's first free bind.
struct LlmFilters {
    /// The WHERE conditions, each leading with ` AND `.
    sql: String,
    /// The list's window on the outer-joined turn, for its ON clause, on the
    /// same binds as the window in `sql`.
    turn_window: String,
    next_idx: u32,
    /// Whether a filter the search lookup does not apply itself was added
    /// (it applies the user, the workspaces and the window).
    post_filtered: bool,
}

/// The filters every arm applies the same way, appended after its own and
/// bound by [`bind_shared_filters`] in the same order: the badges (on the arm's
/// `badges` column, and the sandbox on the request), the API key, the run, the
/// session, who the request was forwarded for and from which address, and what a
/// detector said.
fn push_shared_filters(sql: &mut String, query: &AuditQuery, arm: Arm, bind_idx: &mut u32) {
    let badges = arm.badges();
    // A bound `jsonb[]` of `[{"code": …}]` probes: containment matches the code
    // whatever the badge's other fields. Not an index condition under FORCE RLS
    // (`@>` is not leakproof): a filter on the window's rows.
    let has = |n| format!("{badges} @> ANY(${n}::jsonb[])");
    let sandboxed = "g.attestation->>'kind' IS NOT DISTINCT FROM 'sandbox'";
    if let Some(matches) = query.badges.as_ref().and_then(|b| b.sql(bind_idx, has, sandboxed)) {
        sql.push_str(&format!(" AND {matches}"));
    }
    if query.key_id.is_some() {
        sql.push_str(&format!(" AND g.key_id = ${}", *bind_idx));
        *bind_idx += 1;
    }
    if query.run_id.is_some() {
        sql.push_str(&format!(" AND g.run_id = ${}", *bind_idx));
        *bind_idx += 1;
    }
    if query.session_id.is_some() {
        sql.push_str(&format!(" AND {}", arm.of_session_sql(*bind_idx)));
        *bind_idx += SESSION_BINDS;
    }
    if query.client_ip.is_some() {
        // Stored as the inline gateway sent it: the same address in another
        // spelling matches, and a text that is no address matches none.
        sql.push_str(&format!(
            " AND (CASE WHEN pg_input_is_valid(g.client_ip, 'inet') THEN g.client_ip::inet = ${}::text::inet ELSE false END)",
            *bind_idx
        ));
        *bind_idx += 1;
    }
    if query.end_user.is_some() {
        sql.push_str(&format!(" AND g.end_user ILIKE ${}", *bind_idx));
        *bind_idx += 1;
    }
    push_detector_filter(sql, query, bind_idx);
}

/// The requests in which a detector (`detector_id`) said something, or said this
/// (`detector_result`); of the kind `decision`, the calls to the model it said it by.
fn push_detector_filter(sql: &mut String, query: &AuditQuery, bind_idx: &mut u32) {
    if query.detector_id.is_none() && query.detector_result.is_none() {
        return;
    }
    let mut bind = |on: bool, clause: &dyn Fn(u32) -> String| {
        let clause = if on { clause(*bind_idx) } else { String::new() };
        *bind_idx += u32::from(on);
        clause
    };
    let detector = bind(query.detector_id.is_some(), &|n| format!(" AND expert_id = ${n}"));
    let result = query.detector_result.map_or("", DetectorResultIs::predicate);
    if query.kind == Some(AuditKind::Decision) {
        let from = bind(query.start.is_some(), &|n| format!(" AND x.timestamp >= ${n}::timestamptz - {REMEMBERED_WITHIN}"));
        let until = bind(query.end.is_some(), &|n| format!(" AND x.timestamp < ${n}::timestamptz + {REMEMBERED_WITHIN}"));
        sql.push_str(&format!(
            " AND g.request_id IN (SELECT x.decision_request_id FROM expert_results x WHERE x.decision_request_id IS NOT NULL{detector}{from}{until}{result})"
        ));
    } else {
        let from = bind(query.start.is_some(), &|n| since_sql(&["x.timestamp"], n));
        let until = bind(query.end.is_some(), &|n| until_sql(&["x.timestamp"], n));
        sql.push_str(&format!(
            " AND g.request_id IN (SELECT x.request_id FROM expert_results x WHERE true{detector}{from}{until}{result})"
        ));
    }
}

/// Bind [`push_shared_filters`]' parameters, in its order.
fn bind_shared_filters<'q, T>(
    mut q: sqlx::query::QueryAs<'q, sqlx::Postgres, T, sqlx::postgres::PgArguments>,
    query: &AuditQuery,
) -> sqlx::query::QueryAs<'q, sqlx::Postgres, T, sqlx::postgres::PgArguments> {
    for codes in query.badges.iter().flat_map(|b| b.binds()) {
        q = q.bind(codes.into_iter().map(|c| serde_json::json!([{ "code": c }])).collect::<Vec<serde_json::Value>>());
    }
    if let Some(key_id) = query.key_id {
        q = q.bind(key_id);
    }
    if let Some(run_id) = query.run_id {
        q = q.bind(run_id);
    }
    if let Some(session_id) = query.session_id {
        // `list_audit_rows` reads the reach of the session it filters on. Without
        // it the calls under the session's own id are the list, never every row.
        let reach = query.session_reach.clone().unwrap_or_else(|| {
            let (since, until) = under_way(None);
            SessionReach { correlation: Vec::new(), since, until }
        });
        q = q.bind(session_id).bind(reach.correlation).bind(reach.since).bind(reach.until);
    }
    if let Some(ip) = &query.client_ip {
        q = q.bind(ip.to_string());
    }
    if let Some(end_user) = &query.end_user {
        q = q.bind(contains_pattern(end_user));
    }
    if query.detector_id.is_none() && query.detector_result.is_none() {
        return q;
    }
    if let Some(detector) = query.detector_id {
        q = q.bind(detector);
    }
    if let Some(start) = query.start {
        q = q.bind(start);
    }
    if let Some(end) = query.end {
        q = q.bind(end);
    }
    q
}

/// The figures an arm can be ordered by, each as the ORDER BY prefix that
/// puts its largest first; `None` where the arm records no such figure
/// ([`AuditSort::check`] refused that order before any arm runs).
struct ArmFigures {
    latency: &'static str,
    cost: Option<&'static str>,
    tokens: Option<&'static str>,
}

impl ArmFigures {
    /// The LLM arm: its own cost and tokens, the gateway's latency.
    const LLM: Self = Self {
        latency: "g.latency_total_ms DESC, ",
        cost: Some("a.cost DESC, "),
        tokens: Some("(a.prompt_tokens + a.completion_tokens) DESC, "),
    };
    /// The MCP, web and A2A arms: the gateway's latency only.
    const GATEWAY: Self = Self { latency: "g.latency_total_ms DESC, ", cost: None, tokens: None };
}

/// The head of an arm page's ORDER BY: the figure `sort` asks for, largest
/// first, or nothing for `newest`. The arm's newest-first key follows it, as a
/// literal at the splice, and breaks ties so a page boundary is stable. A
/// constant by type: the request names the order, never its text.
fn figure_order(sort: Option<AuditSort>, figures: ArmFigures) -> &'static str {
    match sort.unwrap_or_default() {
        AuditSort::Newest => "",
        AuditSort::Latency => figures.latency,
        AuditSort::Cost => figures.cost.unwrap_or(""),
        AuditSort::Tokens => figures.tokens.unwrap_or(""),
    }
}

/// The LLM audit list's filters, numbering binds from `bind_idx`;
/// [`bind_llm_filters`] binds them in the same order.
fn llm_filters(query: &AuditQuery, scope: &AuditScope, mut bind_idx: u32) -> LlmFilters {
    let mut sql = String::new();
    let mut turn_window = String::new();
    if scope.user_id().is_some() {
        sql.push_str(&format!(" AND g.user_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if scope.workspace_ids().is_some() {
        sql.push_str(&format!(" AND g.workspace_id = ANY(${bind_idx})"));
        bind_idx += 1;
    }
    if query.start.is_some() {
        sql.push_str(&since_sql(AUDIT_LOG_WINDOW, bind_idx));
        turn_window.push_str(&since_sql(&["ct.timestamp"], bind_idx));
        bind_idx += 1;
    }
    if query.end.is_some() {
        sql.push_str(&until_sql(AUDIT_LOG_WINDOW, bind_idx));
        turn_window.push_str(&until_sql(&["ct.timestamp"], bind_idx));
        bind_idx += 1;
    }
    // Everything above is applied by the search itself; every filter appended
    // below narrows its keys afterwards — keep each new one below this mark.
    let selective_end = sql.len();
    // One request is read whichever of the two it is: its row says so.
    if query.request_id.is_none() {
        match query.kind.unwrap_or_default() {
            AuditKind::Llm => sql.push_str(&format!(" AND NOT {DECISION_CALL_SQL}")),
            AuditKind::Decision => sql.push_str(&format!(" AND {DECISION_CALL_SQL}")),
            AuditKind::Model | AuditKind::All | AuditKind::Mcp | AuditKind::Web | AuditKind::A2a => {}
        }
    }
    if query.model.is_some() {
        sql.push_str(&format!(
            " AND (a.model_requested ILIKE ${bind_idx} OR a.model_used ILIKE ${bind_idx})"
        ));
        bind_idx += 1;
    }
    if query.model_used.is_some() {
        sql.push_str(&format!(" AND a.model_used = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.model_requested.is_some() {
        sql.push_str(&format!(" AND a.model_requested = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.finish_reason.is_some() {
        sql.push_str(&format!(" AND a.finish_reason = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.app_id.is_some() {
        sql.push_str(&format!(" AND {}", app_matches_sql("g.app_id", bind_idx)));
        bind_idx += 1;
    }
    if query.app.is_some() {
        sql.push_str(&format!(" AND {}", app_is_sql("g.app_id", bind_idx)));
        bind_idx += 1;
    }
    push_failure_filter(&mut sql, query.error_category.as_deref(), &mut bind_idx);
    if let Some(mt) = &query.media_type {
        if let Some(clause) = media_category_filter_sql(mt) {
            sql.push_str(clause);
        } else {
            // Unrecognized category string: match nothing rather than leaking
            // the SQL by binding arbitrary input. (`list_audit_logs_llm` answers
            // one empty before walking a search over it.)
            sql.push_str(" AND 1 = 0");
        }
    }
    if query.user_email.is_some() {
        sql.push_str(&format!(" AND u.email ILIKE ${bind_idx}"));
        bind_idx += 1;
    }
    if query.request_id.is_some() {
        sql.push_str(&format!(" AND g.request_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.upstream_server.is_some() {
        sql.push_str(&format!(" AND {}", upstream_matches_sql(bind_idx)));
        bind_idx += TEXT_MATCH_BINDS;
    }
    if query.api_version.is_some() {
        sql.push_str(&format!(" AND a.api_version = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.upstream_server_id.is_some() {
        sql.push_str(&format!(" AND a.upstream_server_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if let Some(cache) = query.cache {
        // Static clause — no bind: the predicate is the cache analytics' own.
        sql.push_str(" AND ");
        sql.push_str(cache.predicate());
    }
    if let Some(mode) = query.cache_mode {
        sql.push_str(" AND ");
        sql.push_str(mode.predicate());
    }
    if query.has_blocked == Some(true) {
        // Static clause — no bind. Same predicate as analytics/overview's
        // blocked-tool count and the Dashboard Overview's Blocked tile.
        sql.push_str(
            " AND a.badges @> '[{\"code\":\"tool_blocked\",\"phase\":\"response\"}]'::jsonb",
        );
    }
    if let Some(found) = request_finding_sql(scope, query.level, query.blocked) {
        sql.push_str(&format!(" AND {found}"));
    }
    push_shared_filters(&mut sql, query, Arm::Llm, &mut bind_idx);
    let post_filtered = sql.len() > selective_end;
    LlmFilters { sql, turn_window, next_idx: bind_idx, post_filtered }
}

/// Bind [`llm_filters`]' parameters, in its order.
fn bind_llm_filters<'q, T>(
    mut q: sqlx::query::QueryAs<'q, sqlx::Postgres, T, sqlx::postgres::PgArguments>,
    query: &AuditQuery,
    scope: &'q AuditScope,
) -> sqlx::query::QueryAs<'q, sqlx::Postgres, T, sqlx::postgres::PgArguments> {
    if let Some(user_id) = scope.user_id() {
        q = q.bind(user_id);
    }
    if let Some(workspace_ids) = scope.workspace_ids() {
        q = q.bind(workspace_ids);
    }
    if let Some(start_ts) = query.start {
        q = q.bind(start_ts);
    }
    if let Some(end_ts) = query.end {
        q = q.bind(end_ts);
    }
    if let Some(model) = &query.model {
        q = q.bind(contains_pattern(model));
    }
    if let Some(model) = &query.model_used {
        q = q.bind(streamscope_core::pg_text::storable_str(model).into_owned());
    }
    if let Some(model) = &query.model_requested {
        q = q.bind(streamscope_core::pg_text::storable_str(model).into_owned());
    }
    if let Some(finish_reason) = &query.finish_reason {
        q = q.bind(finish_reason.clone());
    }
    if let Some(app_id) = &query.app_id {
        q = q.bind(contains_pattern(app_id));
    }
    if let Some(app) = &query.app {
        q = q.bind(streamscope_core::pg_text::storable_str(app).into_owned());
    }
    if let Some(category) = bound_category(query.error_category.as_deref()) {
        q = q.bind(category.to_owned());
    }
    // `media_type` carries no bind: `media_category_filter_sql` renders it as an
    // inline IN clause over literal endpoint names.
    if let Some(user_email) = &query.user_email {
        q = q.bind(contains_pattern(user_email));
    }
    if let Some(rid) = query.request_id {
        q = q.bind(rid);
    }
    if let Some(server) = &query.upstream_server {
        let (pattern, text) = text_match_binds(server);
        q = q.bind(pattern).bind(text);
    }
    if let Some(av) = &query.api_version {
        q = q.bind(av.clone());
    }
    if let Some(us_id) = query.upstream_server_id {
        q = q.bind(us_id);
    }
    bind_shared_filters(q, query)
}

/// Build the MCP-side audit query. The user and the workspaces come from
/// `scope`; from `query` it applies the filters with an MCP analog — `app_id`,
/// the window, `user_email`, the search, `methods`, `request_id`, `jti`, the
/// tool / resource / prompt / server ids and the gateway-level
/// `error_category`. LLM-only filters (`model`, `finish_reason`, `media_type`)
/// do not apply — the audit page hides them from the toolbar when `kind=mcp`.
pub(crate) async fn list_audit_logs_mcp(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
) -> Result<OffsetPage<McpAuditLogEntry>, ApiError> {
    let keys = read_mcp::<ArmKey>(conn, query, scope, ArmRead::Keys, limit, offset).await?;
    let keys = OffsetPage::from_overfetched(keys, limit, offset);
    let rows = match rows_of_query(&keys.items) {
        Some(q) => read_mcp(conn, &q, scope, ArmRead::RowsOf(&keys.items), page_len(&keys.items), 0).await?,
        None => Vec::new(),
    };
    Ok(rows_of_page(keys, rows, |r: &McpAuditLogEntry| r.request_id))
}

/// An MCP list row, whole.
const MCP_COLUMNS: &str = "\
    request_id, timestamp, g.user_id, g.app_id, g.session_id, g.run_id, g.attestation, \
    m.mcp_session_id, m.virtual_server_id, vs.slug AS virtual_server_slug, \
    m.upstream_server_id, up.name AS upstream_server_name, \
    m.method, m.tool_id, m.prompt_id, m.resource_uri, m.program_request_id, \
    g.finding, g.rule_finding, g.status_code, g.error_category, m.error_code, m.error_message, \
    g.latency_total_ms, m.upstream_latency_ms, \
    m.request_bytes, m.response_bytes, \
    m.protocol_version, m.badges, m.transform_diff, \
    m.params, m.result, \
    u.email AS user_email";

/// The MCP arm's statement for `read`; [`read_mcp`] binds it in the same order.
fn mcp_list_sql(query: &AuditQuery, scope: &AuditScope, read: ArmRead<'_>) -> String {
    let has_search = search_pattern(query.search.as_deref()).is_some();
    let (columns, from, mut bind_idx) = read.shape(MCP_COLUMNS, crate::audit_store::filters::MCP_AUDIT_JOIN);
    let mut sql = format!(
        "SELECT {columns} \
         FROM {from} \
         LEFT JOIN mcp_virtual_servers vs ON vs.id = m.virtual_server_id \
         LEFT JOIN mcp_upstream_servers up ON up.id = m.upstream_server_id \
         LEFT JOIN users u ON u.id = g.user_id \
         WHERE g.kind = 'mcp'"
    );

    if scope.user_id().is_some() {
        sql.push_str(&format!(" AND g.user_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if scope.workspace_ids().is_some() {
        sql.push_str(&format!(" AND g.workspace_id = ANY(${bind_idx})"));
        bind_idx += 1;
    }
    if query.app_id.is_some() {
        sql.push_str(&format!(" AND {}", app_matches_sql("g.app_id", bind_idx)));
        bind_idx += 1;
    }
    if query.app.is_some() {
        sql.push_str(&format!(" AND {}", app_is_sql("g.app_id", bind_idx)));
        bind_idx += 1;
    }
    if query.start.is_some() {
        sql.push_str(&since_sql(MCP_AUDIT_WINDOW, bind_idx));
        bind_idx += 1;
    }
    if query.end.is_some() {
        sql.push_str(&until_sql(MCP_AUDIT_WINDOW, bind_idx));
        bind_idx += 1;
    }
    if query.user_email.is_some() {
        sql.push_str(&format!(" AND u.email ILIKE ${bind_idx}"));
        bind_idx += 1;
    }
    if has_search {
        // Substring across method / tool_id / mcp_session_id / VS slug.
        sql.push_str(&format!(
            " AND (m.method ILIKE ${bind_idx} \
                 OR m.tool_id ILIKE ${bind_idx} \
                 OR m.mcp_session_id ILIKE ${bind_idx} \
                 OR vs.slug ILIKE ${bind_idx})"
        ));
        bind_idx += 1;
    }
    let method_filter: Vec<String> = query
        .methods
        .as_deref()
        .map(parse_method_filter)
        .unwrap_or_default();
    let has_method_filter = !method_filter.is_empty();
    if has_method_filter {
        sql.push_str(&format!(" AND m.method = ANY(${bind_idx}::text[])"));
        bind_idx += 1;
    } else if query.methods.as_deref().is_some_and(|m| m.split(',').any(|s| !s.trim().is_empty())) {
        // Values none of which can be a method: no row, never every row.
        sql.push_str(" AND FALSE");
    }
    if query.request_id.is_some() {
        sql.push_str(&format!(" AND g.request_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.jti.is_some() {
        sql.push_str(&format!(" AND g.key_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.tool_id.is_some() {
        sql.push_str(&format!(" AND m.tool_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.program_request_id.is_some() {
        sql.push_str(&format!(" AND m.program_request_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.resource_uri.is_some() {
        sql.push_str(&format!(" AND m.resource_uri ILIKE ${bind_idx}"));
        bind_idx += 1;
    }
    if query.resource.is_some() {
        sql.push_str(&format!(" AND m.resource_uri = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.prompt_id.is_some() {
        sql.push_str(&format!(" AND m.prompt_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.virtual_server_id.is_some() {
        sql.push_str(&format!(" AND m.virtual_server_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.upstream_server_id.is_some() {
        sql.push_str(&format!(" AND m.upstream_server_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if let Some(found) = request_finding_sql(scope, query.level, query.blocked) {
        sql.push_str(&format!(" AND {found}"));
    }
    // `error_category` is a gateway-level filter shared across LLM and MCP, and
    // every arm of the `kind=all` merge must apply it: the Dashboard Overview's
    // "Errors" tile links to `?error_category=_any&kind=all`, so an arm that
    // left it off would list non-error rows beside the filtered ones. The MCP
    // filter toolbar hides it from the operator.
    push_failure_filter(&mut sql, query.error_category.as_deref(), &mut bind_idx);
    push_shared_filters(&mut sql, query, Arm::Mcp, &mut bind_idx);
    let figure = figure_order(query.sort, ArmFigures::GATEWAY);
    sql.push_str(&format!(
        " ORDER BY {figure}timestamp DESC, request_id DESC LIMIT ${bind_idx} OFFSET ${}",
        bind_idx + 1
    ));
    sql
}

/// [`list_audit_logs_mcp`] for any [`ArmRead`].
pub(crate) async fn read_mcp<T: ArmRow>(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    read: ArmRead<'_>,
    limit: i64,
    offset: i64,
) -> Result<Vec<T>, ApiError> {
    let sql = mcp_list_sql(query, scope, read);
    let search = search_pattern(query.search.as_deref());
    let method_filter: Vec<String> = query
        .methods
        .as_deref()
        .map(parse_method_filter)
        .unwrap_or_default();
    let has_method_filter = !method_filter.is_empty();

    let mut q = read.bind_keys(sqlx::query_as::<_, T>(sqlx::AssertSqlSafe(&*sql)));
    if let Some(user_id) = scope.user_id() {
        q = q.bind(user_id);
    }
    if let Some(workspace_ids) = scope.workspace_ids() {
        q = q.bind(workspace_ids);
    }
    if let Some(app_id) = &query.app_id {
        q = q.bind(contains_pattern(app_id));
    }
    if let Some(app) = &query.app {
        q = q.bind(streamscope_core::pg_text::storable_str(app).into_owned());
    }
    if let Some(start_ts) = query.start {
        q = q.bind(start_ts);
    }
    if let Some(end_ts) = query.end {
        q = q.bind(end_ts);
    }
    if let Some(user_email) = &query.user_email {
        q = q.bind(contains_pattern(user_email));
    }
    if let Some(pattern) = search {
        q = q.bind(pattern);
    }
    if has_method_filter {
        q = q.bind(method_filter);
    }
    if let Some(rid) = query.request_id {
        q = q.bind(rid);
    }
    if let Some(jti) = query.jti {
        q = q.bind(jti);
    }
    if let Some(tool_id) = &query.tool_id {
        q = q.bind(tool_id);
    }
    if let Some(program) = query.program_request_id {
        q = q.bind(program);
    }
    if let Some(resource_uri) = &query.resource_uri {
        q = q.bind(contains_pattern(resource_uri));
    }
    if let Some(resource) = &query.resource {
        q = q.bind(streamscope_core::pg_text::storable_str(resource).into_owned());
    }
    if let Some(prompt_id) = &query.prompt_id {
        q = q.bind(prompt_id);
    }
    if let Some(vs_id) = query.virtual_server_id {
        q = q.bind(vs_id);
    }
    if let Some(us_id) = query.upstream_server_id {
        q = q.bind(us_id);
    }
    if let Some(category) = bound_category(query.error_category.as_deref()) {
        q = q.bind(category.to_owned());
    }
    q = bind_shared_filters(q, query);
    q = q.bind(limit + 1).bind(offset);

    q.fetch_all(&mut *conn).await.map_err(|e| {
        tracing::error!("list audit logs (mcp): {e}");
        ApiError::internal("Failed to query MCP audit logs")
    })
}

/// Build the web-side audit query. The user and the workspaces come from
/// `scope`; from `query` it applies the filters with a web analog — `app_id`,
/// the window, `user_email`, the search, `error_category`, `request_id`,
/// `surface`, `operation`. LLM/MCP-only filters do not apply.
///
/// `parent_request_id_filter` scopes the result to substitution children of
/// a single orchestrating LLM row — used by the
/// `GET /audit/{request_id}/web` child endpoint. `None` returns
/// every row in the window.
pub(crate) async fn list_audit_logs_web(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
    parent_request_id_filter: Option<Uuid>,
) -> Result<OffsetPage<WebAuditLogEntry>, ApiError> {
    let keys = read_web::<ArmKey>(conn, query, scope, ArmRead::Keys, limit, offset, parent_request_id_filter).await?;
    let keys = OffsetPage::from_overfetched(keys, limit, offset);
    let rows = match rows_of_query(&keys.items) {
        Some(q) => read_web(conn, &q, scope, ArmRead::RowsOf(&keys.items), page_len(&keys.items), 0, None).await?,
        None => Vec::new(),
    };
    Ok(rows_of_page(keys, rows, |r: &WebAuditLogEntry| r.request_id))
}

/// A web list row, whole.
const WEB_COLUMNS: &str = "\
    request_id, timestamp, g.user_id, u.email AS user_email, \
    g.app_id, g.session_id, g.run_id, g.attestation, \
    w.upstream_server_id, up.name AS upstream_server_name, \
    w.operation, w.backend, w.query, w.result_count, \
    w.bytes_in, w.bytes_out, \
    COALESCE(w.upstream_latency_ms, 0) AS upstream_latency_ms, \
    w.upstream_status, \
    g.finding, g.rule_finding, g.status_code, g.error_category, g.error_detail, \
    g.latency_total_ms, w.surface, w.parent_request_id, \
    w.badges, \
    w.url_results, w.filter_chain, \
    w.request_args, w.response_summary, \
    w.provider_request, w.provider_response, \
    w.fetch_content_summary, \
    w.transform_diff";

/// The web arm's statement for `read`; [`read_web`] binds it in the same
/// order. Refuses an unknown `surface` or `operation`.
fn web_list_sql(
    query: &AuditQuery,
    scope: &AuditScope,
    read: ArmRead<'_>,
    parent_request_id_filter: Option<Uuid>,
) -> Result<String, ApiError> {
    let has_search = search_pattern(query.search.as_deref()).is_some();
    // Reject unknown surface / operation values here rather than silently
    // dropping the filter. The handler doesn't see them otherwise — the
    // tool-calls dispatcher constructs `AuditQuery` directly.
    if let Some(s) = &query.surface
        && !s.is_empty()
        && !ALLOWED_WEB_SURFACES.contains(&s.as_str())
    {
        return Err(ApiError::bad_request(format!(
            "surface must be one of: {}",
            ALLOWED_WEB_SURFACES.join(", ")
        )));
    }
    if let Some(op) = &query.operation
        && !op.is_empty()
        && !ALLOWED_WEB_OPERATIONS.contains(&op.as_str())
    {
        return Err(ApiError::bad_request(format!(
            "operation must be one of: {}",
            ALLOWED_WEB_OPERATIONS.join(", ")
        )));
    }

    let (columns, from, mut bind_idx) = read.shape(WEB_COLUMNS, crate::audit_store::filters::WEB_AUDIT_JOIN);
    let mut sql = format!(
        "SELECT {columns} \
         FROM {from} \
         LEFT JOIN mcp_upstream_servers up ON up.id = w.upstream_server_id \
         LEFT JOIN users u ON u.id = g.user_id \
         WHERE g.kind = 'web'"
    );

    if scope.user_id().is_some() {
        sql.push_str(&format!(" AND g.user_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if scope.workspace_ids().is_some() {
        sql.push_str(&format!(" AND g.workspace_id = ANY(${bind_idx})"));
        bind_idx += 1;
    }
    if query.app_id.is_some() {
        sql.push_str(&format!(" AND {}", app_matches_sql("g.app_id", bind_idx)));
        bind_idx += 1;
    }
    if query.app.is_some() {
        sql.push_str(&format!(" AND {}", app_is_sql("g.app_id", bind_idx)));
        bind_idx += 1;
    }
    if query.start.is_some() {
        sql.push_str(&since_sql(WEB_AUDIT_WINDOW, bind_idx));
        bind_idx += 1;
    }
    if query.end.is_some() {
        sql.push_str(&until_sql(WEB_AUDIT_WINDOW, bind_idx));
        bind_idx += 1;
    }
    if query.user_email.is_some() {
        sql.push_str(&format!(" AND u.email ILIKE ${bind_idx}"));
        bind_idx += 1;
    }
    if has_search {
        // Substring across query / operation / backend / surface.
        sql.push_str(&format!(
            " AND (w.query ILIKE ${bind_idx} \
                 OR w.operation ILIKE ${bind_idx} \
                 OR w.backend ILIKE ${bind_idx} \
                 OR w.surface ILIKE ${bind_idx})"
        ));
        bind_idx += 1;
    }
    push_failure_filter(&mut sql, query.error_category.as_deref(), &mut bind_idx);
    if query.request_id.is_some() {
        sql.push_str(&format!(" AND g.request_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if parent_request_id_filter.is_some() {
        sql.push_str(&format!(" AND w.parent_request_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.surface.as_deref().is_some_and(|s| !s.is_empty()) {
        sql.push_str(&format!(" AND w.surface = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.operation.as_deref().is_some_and(|s| !s.is_empty()) {
        sql.push_str(&format!(" AND w.operation = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.host.is_some() {
        sql.push_str(&format!(" AND {} = ${bind_idx}", super::filters::WEB_HOST_SQL));
        bind_idx += 1;
    }
    if query.web_query.is_some() {
        sql.push_str(&format!(" AND {} = lower(trim(${bind_idx}::text))", super::filters::WEB_QUERY_KEY_SQL));
        bind_idx += 1;
    }
    if let Some(found) = request_finding_sql(scope, query.level, query.blocked) {
        sql.push_str(&format!(" AND {found}"));
    }
    push_shared_filters(&mut sql, query, Arm::Web, &mut bind_idx);
    let figure = figure_order(query.sort, ArmFigures::GATEWAY);
    sql.push_str(&format!(
        " ORDER BY {figure}timestamp DESC, request_id DESC LIMIT ${bind_idx} OFFSET ${}",
        bind_idx + 1
    ));
    Ok(sql)
}

/// [`list_audit_logs_web`] for any [`ArmRead`].
pub(crate) async fn read_web<T: ArmRow>(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    read: ArmRead<'_>,
    limit: i64,
    offset: i64,
    parent_request_id_filter: Option<Uuid>,
) -> Result<Vec<T>, ApiError> {
    let sql = web_list_sql(query, scope, read, parent_request_id_filter)?;
    let search = search_pattern(query.search.as_deref());

    let mut q = read.bind_keys(sqlx::query_as::<_, T>(sqlx::AssertSqlSafe(&*sql)));
    if let Some(user_id) = scope.user_id() {
        q = q.bind(user_id);
    }
    if let Some(workspace_ids) = scope.workspace_ids() {
        q = q.bind(workspace_ids);
    }
    if let Some(app_id) = &query.app_id {
        q = q.bind(contains_pattern(app_id));
    }
    if let Some(app) = &query.app {
        q = q.bind(streamscope_core::pg_text::storable_str(app).into_owned());
    }
    if let Some(start_ts) = query.start {
        q = q.bind(start_ts);
    }
    if let Some(end_ts) = query.end {
        q = q.bind(end_ts);
    }
    if let Some(user_email) = &query.user_email {
        q = q.bind(contains_pattern(user_email));
    }
    if let Some(pattern) = search {
        q = q.bind(pattern);
    }
    if let Some(category) = bound_category(query.error_category.as_deref()) {
        q = q.bind(category.to_owned());
    }
    if let Some(rid) = query.request_id {
        q = q.bind(rid);
    }
    if let Some(parent_id) = parent_request_id_filter {
        q = q.bind(parent_id);
    }
    if let Some(surface) = query.surface.as_deref()
        && !surface.is_empty()
    {
        q = q.bind(surface.to_string());
    }
    if let Some(operation) = query.operation.as_deref()
        && !operation.is_empty()
    {
        q = q.bind(operation.to_string());
    }
    if let Some(host) = &query.host {
        q = q.bind(streamscope_core::pg_text::storable_str(host).into_owned());
    }
    if let Some(text) = &query.web_query {
        q = q.bind(streamscope_core::pg_text::storable_str(text).into_owned());
    }
    q = bind_shared_filters(q, query);
    q = q.bind(limit + 1).bind(offset);

    q.fetch_all(&mut *conn).await.map_err(|e| {
        tracing::error!("list audit logs (web): {e}");
        ApiError::internal("Failed to query web audit logs")
    })
}

/// Build the A2A-side audit query. The user and the workspaces come from
/// `scope`; from `query` it applies the gateway-level filters (`app_id`, the
/// window, `user_email`, `error_category`, `request_id`), the search and the
/// A2A ones (`agent_slug`, `task_state`, `methods`, `has_blocked`).
/// LLM/MCP-only filters do not apply.
pub(crate) async fn list_audit_logs_a2a(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
) -> Result<OffsetPage<A2aAuditLogEntry>, ApiError> {
    let keys = read_a2a::<ArmKey>(conn, query, scope, ArmRead::Keys, limit, offset).await?;
    let keys = OffsetPage::from_overfetched(keys, limit, offset);
    let rows = match rows_of_query(&keys.items) {
        Some(q) => read_a2a(conn, &q, scope, ArmRead::RowsOf(&keys.items), page_len(&keys.items), 0).await?,
        None => Vec::new(),
    };
    Ok(rows_of_page(keys, rows, |r: &A2aAuditLogEntry| r.request_id))
}

/// An A2A list row, whole.
const A2A_COLUMNS: &str = "\
    request_id, timestamp, g.user_id, g.app_id, g.session_id, g.run_id, g.attestation, \
    a2.agent_id, ag.slug AS agent_slug, ag.name AS agent_name, \
    a2.method, a2.a2a_context_id, a2.a2a_task_id, a2.task_state, \
    g.finding, g.rule_finding, g.status_code, g.error_category, g.error_detail, \
    a2.error_code, a2.error_message, \
    g.latency_total_ms, a2.upstream_latency_ms, \
    a2.request_bytes, a2.response_bytes, \
    a2.protocol_version, a2.badges, a2.transform_diff, \
    a2.params, a2.result, a2.stream_events, \
    u.email AS user_email";

/// The A2A arm's statement for `read`; [`read_a2a`] binds it in the same
/// order. Refuses an unknown task state or method.
fn a2a_list_sql(query: &AuditQuery, scope: &AuditScope, read: ArmRead<'_>) -> Result<String, ApiError> {
    let has_search = search_pattern(query.search.as_deref()).is_some();
    let (columns, from, mut bind_idx) = read.shape(A2A_COLUMNS, crate::audit_store::filters::A2A_AUDIT_JOIN);
    let mut sql = format!(
        "SELECT {columns} \
         FROM {from} \
         LEFT JOIN a2a_upstream_agents ag ON ag.id = a2.agent_id \
         LEFT JOIN users u ON u.id = g.user_id \
         WHERE g.kind = 'a2a'"
    );

    if scope.user_id().is_some() {
        sql.push_str(&format!(" AND g.user_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if scope.workspace_ids().is_some() {
        sql.push_str(&format!(" AND g.workspace_id = ANY(${bind_idx})"));
        bind_idx += 1;
    }
    if query.app_id.is_some() {
        sql.push_str(&format!(" AND {}", app_matches_sql("g.app_id", bind_idx)));
        bind_idx += 1;
    }
    if query.app.is_some() {
        sql.push_str(&format!(" AND {}", app_is_sql("g.app_id", bind_idx)));
        bind_idx += 1;
    }
    if query.start.is_some() {
        sql.push_str(&since_sql(A2A_AUDIT_WINDOW, bind_idx));
        bind_idx += 1;
    }
    if query.end.is_some() {
        sql.push_str(&until_sql(A2A_AUDIT_WINDOW, bind_idx));
        bind_idx += 1;
    }
    if query.user_email.is_some() {
        sql.push_str(&format!(" AND u.email ILIKE ${bind_idx}"));
        bind_idx += 1;
    }
    if has_search {
        // Substring across method / context / task / agent slug.
        sql.push_str(&format!(
            " AND (a2.method ILIKE ${bind_idx} \
                 OR a2.a2a_context_id ILIKE ${bind_idx} \
                 OR a2.a2a_task_id ILIKE ${bind_idx} \
                 OR ag.slug ILIKE ${bind_idx})"
        ));
        bind_idx += 1;
    }
    if query.agent_slug.is_some() {
        sql.push_str(&format!(" AND ag.slug = ${bind_idx}"));
        bind_idx += 1;
    }
    // A value too long to be a state is REJECTED, never dropped: dropping it
    // would leave the predicate off and answer with every row.
    let task_state = query.task_state.as_deref().filter(|s| !s.is_empty());
    if let Some(state) = task_state
        && state.len() > A2A_FILTER_VALUE_MAX
    {
        return Err(ApiError::bad_request("A2A task state too long"));
    }
    if task_state.is_some() {
        sql.push_str(&format!(" AND a2.task_state = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.has_blocked == Some(true) {
        // Static clause — no bind. An A2A block fires on the REQUEST phase (the
        // call is refused before it reaches the agent), so this predicate must not
        // copy the LLM arm's `phase:"response"`-pinned literal.
        sql.push_str(" AND a2.badges @> '[{\"code\":\"tool_blocked\"}]'::jsonb");
    }
    if let Some(found) = request_finding_sql(scope, query.level, query.blocked) {
        sql.push_str(&format!(" AND {found}"));
    }
    // A `methods` filter whose every value is too long to be a method is a
    // client error, never an invitation to answer with everything.
    let method_filter: Vec<String> = query
        .methods
        .as_deref()
        .map(parse_method_filter)
        .unwrap_or_default();
    let has_method_filter = !method_filter.is_empty();
    if !has_method_filter
        && query
            .methods
            .as_deref()
            .is_some_and(|m| m.split(',').any(|s| !s.trim().is_empty()))
    {
        return Err(ApiError::bad_request("A2A method too long"));
    }
    if has_method_filter {
        sql.push_str(&format!(" AND a2.method = ANY(${bind_idx}::text[])"));
        bind_idx += 1;
    }
    if query.request_id.is_some() {
        sql.push_str(&format!(" AND g.request_id = ${bind_idx}"));
        bind_idx += 1;
    }
    // Gateway-level error filter — keeps the Dashboard "Errors" click-through
    // (`?error_category=_any&kind=all`) consistent across every arm.
    push_failure_filter(&mut sql, query.error_category.as_deref(), &mut bind_idx);
    push_shared_filters(&mut sql, query, Arm::A2a, &mut bind_idx);
    let figure = figure_order(query.sort, ArmFigures::GATEWAY);
    sql.push_str(&format!(
        " ORDER BY {figure}timestamp DESC, request_id DESC LIMIT ${bind_idx} OFFSET ${}",
        bind_idx + 1
    ));
    Ok(sql)
}

/// [`list_audit_logs_a2a`] for any [`ArmRead`].
pub(crate) async fn read_a2a<T: ArmRow>(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    read: ArmRead<'_>,
    limit: i64,
    offset: i64,
) -> Result<Vec<T>, ApiError> {
    let sql = a2a_list_sql(query, scope, read)?;
    let search = search_pattern(query.search.as_deref());
    let task_state = query.task_state.as_deref().filter(|s| !s.is_empty());
    let method_filter: Vec<String> = query
        .methods
        .as_deref()
        .map(parse_method_filter)
        .unwrap_or_default();
    let has_method_filter = !method_filter.is_empty();

    let mut q = read.bind_keys(sqlx::query_as::<_, T>(sqlx::AssertSqlSafe(&*sql)));
    if let Some(user_id) = scope.user_id() {
        q = q.bind(user_id);
    }
    if let Some(workspace_ids) = scope.workspace_ids() {
        q = q.bind(workspace_ids);
    }
    if let Some(app_id) = &query.app_id {
        q = q.bind(contains_pattern(app_id));
    }
    if let Some(app) = &query.app {
        q = q.bind(streamscope_core::pg_text::storable_str(app).into_owned());
    }
    if let Some(start_ts) = query.start {
        q = q.bind(start_ts);
    }
    if let Some(end_ts) = query.end {
        q = q.bind(end_ts);
    }
    if let Some(user_email) = &query.user_email {
        q = q.bind(contains_pattern(user_email));
    }
    if let Some(pattern) = search {
        q = q.bind(pattern);
    }
    // Bound in the order the predicates were appended: agent, then task state.
    if let Some(agent_slug) = &query.agent_slug {
        q = q.bind(agent_slug.clone());
    }
    if let Some(state) = task_state {
        q = q.bind(streamscope_core::pg_text::storable_str(state).into_owned());
    }
    if has_method_filter {
        q = q.bind(method_filter);
    }
    if let Some(rid) = query.request_id {
        q = q.bind(rid);
    }
    if let Some(category) = bound_category(query.error_category.as_deref()) {
        q = q.bind(category.to_owned());
    }
    q = bind_shared_filters(q, query);
    q = q.bind(limit + 1).bind(offset);

    q.fetch_all(&mut *conn).await.map_err(|e| {
        tracing::error!("list audit logs (a2a): {e}");
        ApiError::internal("Failed to query A2A audit logs")
    })
}

/// The audit log list for one `kind` (default `llm`), as the console and the
/// portal both serve it: the rows `scope` allows, filtered by `query`, one page
/// of `limit` from `offset`. Only the LLM arm (and the `all` merge through it)
/// walks a search lookup, so only they can report `scan_cut`.
pub(crate) async fn list_audit_rows(
    conn: &mut Scoped,
    mut query: AuditQuery,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
) -> Result<OffsetPage<AuditLogRow>, ApiError> {
    // Both planes reach the list here: the order is checked once, for both.
    AuditSort::check(query.sort, query.kind, query.search.as_deref(), (query.start, query.end))?;
    let failed = |e: sqlx::Error| {
        tracing::error!("audit list transaction: {e}");
        ApiError::internal("database query failed")
    };
    let mut tx = super::begin_without_jit(conn).await.map_err(failed)?;
    if let Some(session_id) = query.session_id {
        query.session_reach = Some(session_reach(&mut tx, session_id).await.map_err(failed)?);
    }
    let mut page = rows_of_kind(&mut tx, &query, scope, limit, offset).await?;
    let is_call = |row: &&AuditLogRow| matches!(row, AuditLogRow::Decision { .. });
    let calls: Vec<(Uuid, chrono::DateTime<chrono::Utc>)> = page.items.iter().filter(is_call).map(AuditLogRow::key).collect();
    let mut askers = detector_results::askers(&mut tx, &calls).await.map_err(failed)?;
    for row in &mut page.items {
        let id = row.key().0;
        if let AuditLogRow::Decision { askers: of_it, .. } = row {
            *of_it = askers.remove(&id).unwrap_or_default();
        }
    }
    tx.commit().await.map_err(failed)?;
    Ok(page)
}

async fn rows_of_kind(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
) -> Result<OffsetPage<AuditLogRow>, ApiError> {
    Ok(match query.kind.unwrap_or_default() {
        AuditKind::Llm | AuditKind::Decision | AuditKind::Model => {
            list_audit_logs_llm(conn, query, scope, limit, offset).await?.map(AuditLogRow::of_model_call)
        }
        AuditKind::Mcp => list_audit_logs_mcp(conn, query, scope, limit, offset)
            .await?
            .map(|entry| AuditLogRow::Mcp { entry: Box::new(entry) }),
        AuditKind::Web => list_audit_logs_web(conn, query, scope, limit, offset, None)
            .await?
            .map(|entry| AuditLogRow::Web { entry: Box::new(entry) }),
        AuditKind::A2a => list_audit_logs_a2a(conn, query, scope, limit, offset)
            .await?
            .map(|entry| AuditLogRow::A2a { entry: Box::new(entry) }),
        AuditKind::All => list_audit_logs_all(conn, query, scope, limit, offset).await?,
    })
}

/// The arms of the list: one for each fact beside `gateway_audit`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arm {
    Llm,
    Mcp,
    Web,
    A2a,
}

/// How many binds [`Arm::of_session_sql`] reads: the session, the client session
/// ids its turns came under, and since and until when their calls are its own.
const SESSION_BINDS: u32 = 4;

impl Arm {
    const fn badges(self) -> &'static str {
        match self {
            Self::Llm => "a.badges",
            Self::Mcp => "m.badges",
            Self::Web => "w.badges",
            Self::A2a => "a2.badges",
        }
    }

    /// Whether a row is of the session bound at `$first`: a turn, a model request
    /// that got no answer and names the session, a web call made for a turn, and,
    /// while the session was under way, a media, MCP, web or agent call under one
    /// of its client session ids. Every arm reads all [`SESSION_BINDS`].
    ///
    /// Not an index condition: it reads the list's own window, and the session's
    /// turns by their index.
    fn of_session_sql(self, first: u32) -> String {
        let (correlation, since, until) = (first + 1, first + 2, first + 3);
        let called = format!(
            "((g.session_id = ${first} OR g.session_id = ANY(${correlation})){})",
            window_sql(&["g.timestamp"], since, until)
        );
        let turns = format!(
            "(SELECT st.request_id FROM conversation_turns st WHERE st.session_id = ${first}{})",
            window_sql(&["st.timestamp"], since, until)
        );
        match self {
            Self::Llm => {
                format!("(g.request_id IN {turns} OR a.conversation_id = ${first} OR ({MEDIA_CALL_SQL} AND {called}))")
            }
            Self::Web => format!("({called} OR w.parent_request_id IN {turns})"),
            Self::Mcp | Self::A2a => called,
        }
    }
}

/// `kind=all` merge — the LLM, MCP, web, and A2A lists interleaved by
/// `(timestamp, request_id)` DESC, one page of `limit` from `offset`.
///
/// Only the merge knows where an arm's row N lands, so each arm contributes
/// its first `offset + limit + 1` rows — as KEYS ([`ArmRead::Keys`]), never
/// rows: the merge orders keys, and only the page's own keys are read back
/// whole ([`ArmRead::RowsOf`], one read per arm). What the merge holds is
/// therefore bounded by `4 × (offset + limit + 1)` keys plus `limit + 1` rows,
/// whatever an MCP or A2A row's payload weighs. The key pass still grows with
/// `offset` on every side, so a deeper offset than `MAX_MERGED_OFFSET` is
/// refused here (`routes::check_merged_offset`).
pub(crate) async fn list_audit_logs_all(
    conn: &mut Scoped,
    query: &AuditQuery,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
) -> Result<OffsetPage<AuditLogRow>, ApiError> {
    crate::routes::check_merged_offset(offset)?;
    let target = offset.saturating_add(limit).saturating_add(1);

    // `methods` names an MCP method (`tools/call`) or an A2A one
    // (`SendMessage`): each arm matches it against its own column, so both
    // run. The LLM and web arms have no `method` at all, so any methods filter
    // excludes them.
    let methods = query
        .methods
        .as_deref()
        .filter(|m| !m.split(',').all(|s| s.trim().is_empty()));
    // The cache filters read LLM rows only: the other arms have no cache.
    let cache_only = query.cache.is_some() || query.cache_mode.is_some();

    let llm = if methods.is_some() {
        SearchRows { rows: Vec::new(), scan_cut: false }
    } else {
        read_llm::<ArmKey>(conn, query, scope, ArmRead::Keys, target, 0).await?
    };
    let mcp_keys = if cache_only {
        Vec::new()
    } else {
        read_mcp::<ArmKey>(conn, query, scope, ArmRead::Keys, target, 0).await?
    };
    let web_keys = if methods.is_some() || cache_only {
        Vec::new()
    } else {
        read_web::<ArmKey>(conn, query, scope, ArmRead::Keys, target, 0, None).await?
    };
    // A2A rows DO carry guardrail badges (both hops screen), so the arm filters
    // on the badge rather than being excluded — a guardrail deep-link that hid
    // exactly the agent calls the guardrail flagged would be the one place an
    // operator cannot look.
    let a2a_keys = if cache_only {
        Vec::new()
    } else {
        read_a2a::<ArmKey>(conn, query, scope, ArmRead::Keys, target, 0).await?
    };

    let page = merge_page(
        vec![(Arm::Llm, llm.rows), (Arm::Mcp, mcp_keys), (Arm::Web, web_keys), (Arm::A2a, a2a_keys)],
        offset,
        limit,
    );
    let of = |arm: Arm| page.iter().filter(|(a, _)| *a == arm).map(|(_, k)| *k).collect::<Vec<ArmKey>>();

    // The page's rows, read whole: one read per arm, of its own keys alone.
    let mut rows: std::collections::HashMap<Uuid, AuditLogRow> = std::collections::HashMap::with_capacity(page.len());
    let keys = of(Arm::Llm);
    if let Some(q) = rows_of_query(&keys) {
        let found = read_llm::<AuditLogEntry>(conn, &q, scope, ArmRead::RowsOf(&keys), 0, 0).await?;
        rows.extend(
            finish_rows(found.rows)
                .into_iter()
                .map(|entry| (entry.request_id, AuditLogRow::of_model_call(entry))),
        );
    }
    let keys = of(Arm::Mcp);
    if let Some(q) = rows_of_query(&keys) {
        let found: Vec<McpAuditLogEntry> = read_mcp(conn, &q, scope, ArmRead::RowsOf(&keys), page_len(&keys), 0).await?;
        rows.extend(found.into_iter().map(|entry| (entry.request_id, AuditLogRow::Mcp { entry: Box::new(entry) })));
    }
    let keys = of(Arm::Web);
    if let Some(q) = rows_of_query(&keys) {
        let found: Vec<WebAuditLogEntry> =
            read_web(conn, &q, scope, ArmRead::RowsOf(&keys), page_len(&keys), 0, None).await?;
        rows.extend(found.into_iter().map(|entry| (entry.request_id, AuditLogRow::Web { entry: Box::new(entry) })));
    }
    let keys = of(Arm::A2a);
    if let Some(q) = rows_of_query(&keys) {
        let found: Vec<A2aAuditLogEntry> = read_a2a(conn, &q, scope, ArmRead::RowsOf(&keys), page_len(&keys), 0).await?;
        rows.extend(found.into_iter().map(|entry| (entry.request_id, AuditLogRow::A2a { entry: Box::new(entry) })));
    }

    // In the merge's order, the page's own `limit` keys alone: a row purged
    // between the two passes leaves the page one row short — never the
    // over-fetched row in its place, which the next page starts with —
    // and whether more follow is the key pass's answer.
    let more = page.len() as i64 > limit;
    let page_rows: Vec<AuditLogRow> = page
        .iter()
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .filter_map(|(_, k)| rows.remove(&k.request_id))
        .collect();
    let mut found = OffsetPage::from_overfetched(page_rows, limit, offset).with_scan_cut(llm.scan_cut);
    found.has_more = more;
    Ok(found)
}

/// The page of `keys` with its `rows`, read by those keys, in the keys' order:
/// the second pass knows nothing of the figure the first was sorted by. Whether
/// more follow is the key pass's answer: a row purged between the two leaves the
/// page one row short, never the last one.
fn rows_of_page<T: ToSchema>(keys: OffsetPage<ArmKey>, rows: Vec<T>, id: impl Fn(&T) -> Uuid) -> OffsetPage<T> {
    let mut by_id: std::collections::HashMap<Uuid, T> = rows.into_iter().map(|r| (id(&r), r)).collect();
    let OffsetPage { items, limit, offset, has_more, scan_cut } = keys;
    let items = items.iter().filter_map(|k| by_id.remove(&k.request_id)).collect();
    OffsetPage { items, limit, offset, has_more, scan_cut }
}

/// The `limit` of an [`ArmRead::RowsOf`] read of `keys`: all of them.
pub(crate) fn page_len(keys: &[ArmKey]) -> i64 {
    i64::try_from(keys.len()).unwrap_or(i64::MAX)
}

/// A merge's page: every arm's keys, each list newest first as its arm's query
/// orders it, interleaved by `(timestamp, request_id)` DESC — the order every
/// arm sorts by, so each arm's keys keep their order and a page boundary is
/// exact — then sliced to `[offset, offset + limit + 1)`, the trailing `+1`
/// being what `OffsetPage::from_overfetched` turns into `has_more`.
fn merge_page<A: Copy>(arms: Vec<(A, Vec<ArmKey>)>, offset: i64, limit: i64) -> Vec<(A, ArmKey)> {
    let mut all: Vec<(A, ArmKey)> =
        arms.into_iter().flat_map(|(arm, keys)| keys.into_iter().map(move |k| (arm, k))).collect();
    all.sort_by_key(|(_, k)| std::cmp::Reverse((k.timestamp, k.request_id)));
    all.into_iter()
        .skip(usize::try_from(offset).unwrap_or(0))
        .take(usize::try_from(limit.saturating_add(1)).unwrap_or(usize::MAX))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `(category, direction)` the media dashboard's direction query
    /// can produce (`analytics::usage`): its endpoint arm's CASEs, its chat
    /// arm's (image / audio / video × vision / input), and `unknown`.
    const MEDIA_FIGURES: &[(&str, &str, &str)] = &[
        ("embedding", "encode", "embedding"),
        ("audio", "speech", "audio_speech"),
        ("audio", "transcription", "audio_transcription"),
        ("audio", "translation", "audio_translation"),
        ("image", "generation", "image_generation"),
        ("image", "edit", "image_edit"),
        ("image", "variation", "image_variation"),
        ("video", "generation", "video_generation"),
        ("image", "vision", "image_input"),
        ("image", "output", "image_output"),
        ("audio", "input", "audio_input"),
        ("video", "vision", "video_input"),
        ("document", "input", "document_input"),
        ("unknown", "unknown", "unknown"),
    ];

    #[test]
    fn every_media_figure_links_to_a_filter_the_audit_applies() {
        for (category, direction, want) in MEDIA_FIGURES {
            let value = media_filter_for(category, direction);
            assert_eq!(value, *want, "{category}/{direction}");
            assert!(media_category_filter_sql(value).is_some(), "{value} is not a filter the audit applies");
        }
        // A figure counted from a chat request's media lists chat requests,
        // never media endpoint calls; an endpoint's figure, that endpoint.
        for (_, direction, want) in MEDIA_FIGURES {
            let sql = media_category_filter_sql(want).expect("a filter");
            let chat = matches!(*direction, "vision" | "input" | "output");
            // `unknown` reads both: an unnamed endpoint, unclassed chat media.
            if *want != "unknown" {
                assert_eq!(sql.contains("chat_media_summary"), chat, "{want}: {sql}");
                assert_eq!(sql.contains("a.media_call IS NULL"), chat, "{want}: {sql}");
            }
        }
    }

    #[test]
    fn a_media_category_is_its_endpoints_and_the_chat_media_of_its_kind() {
        for (category, blobs) in [
            ("image", &["'chat_image'", "'image_generation_output'"][..]),
            ("audio", &["'chat_audio'"][..]),
            ("video", &["'chat_video'"][..]),
        ] {
            let sql = media_category_filter_sql(category).expect("a filter");
            assert!(sql.contains("a.media_call->>'endpoint'"), "{sql}");
            for blob in blobs {
                assert!(sql.contains(blob), "{category} leaves out {blob}: {sql}");
            }
        }
        // A document or file is no image: its own bucket.
        let image = media_category_filter_sql("image").expect("a filter");
        assert!(!image.contains("chat_document") && !image.contains("chat_file"), "{image}");
        assert!(media_category_filter_sql("document").is_some_and(|s| s.contains("'chat_document','chat_file'")));
        assert!(media_category_filter_sql("embedding").is_some_and(|s| !s.contains("chat_media_summary")));
        assert!(media_category_filter_sql("_any").is_some_and(|s| s.contains("chat_media_summary")));
        assert!(media_category_filter_sql("image_inputs").is_none());
        assert!(media_category_filter_sql("").is_none());
    }

    #[test]
    fn a_decision_is_listed_as_its_own_kind_and_never_as_an_llm_row() {
        let scope = AuditScope::tenant(None, None);
        let where_of = |kind, request_id| {
            let mut query = AuditQuery::default();
            (query.kind, query.request_id) = (kind, request_id);
            llm_filters(&query, &scope, 1).sql
        };
        let (without, only) = (format!(" AND NOT {DECISION_CALL_SQL}"), format!(" AND {DECISION_CALL_SQL}"));
        // `llm` is what a listing naming no kind reads.
        for kind in [None, Some(AuditKind::Llm)] {
            assert!(where_of(kind, None).contains(&without), "{kind:?}");
        }
        assert!(where_of(Some(AuditKind::Decision), None).contains(&only));
        // A dashboard's figure over every model call, and the interleaved list.
        for kind in [AuditKind::Model, AuditKind::All] {
            assert!(!where_of(Some(kind), None).contains(DECISION_CALL_SQL), "{kind:?}");
        }
        // One request is found under either name; so is a page read by its keys.
        for kind in [AuditKind::Llm, AuditKind::Decision] {
            assert!(!where_of(Some(kind), Some(Uuid::nil())).contains(DECISION_CALL_SQL), "{kind:?}");
        }
        let by_keys = rows_of_query(&[key(1, 1)]).expect("keys");
        assert!(!llm_filters(&by_keys, &scope, 1).sql.contains(DECISION_CALL_SQL));
        // No media filter lists one either.
        for value in ["_any", "unknown"] {
            let sql = media_category_filter_sql(value).expect("a filter");
            assert!(sql.contains("'decision'"), "{value}: {sql}");
        }
    }

    fn key(secs: i64, id: u128) -> ArmKey {
        ArmKey {
            request_id: Uuid::from_u128(id),
            timestamp: chrono::DateTime::from_timestamp(secs, 0).expect("a valid instant"),
        }
    }

    /// The select list of a statement: what stands between its SELECT and its own
    /// FROM, which is outside every parenthesis (a column may be a sub-query).
    fn select_list(sql: &str) -> &str {
        let body = sql.strip_prefix("SELECT ").expect("a SELECT");
        let own = |at: usize| body[..at].matches('(').count() == body[..at].matches(')').count();
        let (end, _) = body.match_indices(" FROM ").find(|(at, _)| own(*at)).expect("a FROM");
        body[..end].trim()
    }

    /// Every arm's statement for `read`, as its read builds it, with the
    /// arm's whole row.
    fn arm_statements(read: ArmRead<'_>, query: &AuditQuery) -> Vec<(&'static str, String, &'static str)> {
        let scope = AuditScope::tenant(None, None);
        let (llm_columns, llm_from, llm_first) = read.shape(&ALL_COLUMNS, AUDIT_LOG_JOIN);
        let llm_from = match read {
            ArmRead::RowsOf(_) => SEARCH_KEYS_JOIN.clone(),
            ArmRead::Keys => llm_from,
        };
        vec![
            ("llm", llm_list_sql(query, &scope, llm_columns, &llm_from, llm_first).0, ALL_COLUMNS.as_str()),
            ("mcp", mcp_list_sql(query, &scope, read), MCP_COLUMNS),
            ("web", web_list_sql(query, &scope, read, None).expect("a web statement"), WEB_COLUMNS),
            ("a2a", a2a_list_sql(query, &scope, read).expect("an A2A statement"), A2A_COLUMNS),
        ]
    }

    #[test]
    fn the_key_pass_reads_no_payload_column() {
        let query = AuditQuery::default();
        for (arm, sql, _) in arm_statements(ArmRead::Keys, &query) {
            assert_eq!(select_list(&sql), KEY_COLUMNS, "{arm}: the key pass selects the key alone");
            assert!(!sql.contains("conversation_turns") && !sql.contains("sessions sa"), "{arm}: no turn is probed: {sql}");
        }
        // Positive control: the row pass reads the whole row, payload included.
        for (arm, sql, whole) in arm_statements(ArmRead::RowsOf(&[key(100, 1)]), &query) {
            assert_eq!(select_list(&sql), whole.trim(), "{arm}: a page reads its rows whole");
            assert_eq!(sql.contains("conversation_turns"), arm == "llm", "{arm}: {sql}");
        }
        assert!(MCP_COLUMNS.contains("m.params") && A2A_COLUMNS.contains("a2.stream_events"));
    }


    /// The placeholders a statement names, ascending, once each.
    fn placeholders(sql: &str) -> Vec<u32> {
        let mut found: Vec<u32> = sql
            .split('$')
            .skip(1)
            .filter_map(|rest| rest.chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok())
            .collect();
        found.sort_unstable();
        found.dedup();
        found
    }

    #[test]
    fn every_arm_applies_the_badge_key_and_run_filters_on_its_own_columns_and_its_order() {
        let mut query = AuditQuery::default();
        query.badges = Some("tool_blocked,guardrail,!cache_hit,!sandbox".parse().expect("codes"));
        query.key_id = Some(Uuid::nil());
        query.run_id = Some(Uuid::nil());
        query.sort = Some(AuditSort::Latency);
        for (arm, sql, _) in arm_statements(ArmRead::Keys, &query) {
            let alias = match arm {
                "llm" => "a",
                "mcp" => "m",
                "web" => "w",
                _ => "a2",
            };
            assert!(sql.contains(&format!(" AND ({alias}.badges @> ANY($")), "{arm}: {sql}");
            assert!(sql.contains(&format!(" AND NOT ({alias}.badges @> ANY($")), "{arm}: {sql}");
            assert!(sql.contains(" AND g.key_id = $"), "{arm}: {sql}");
            assert!(sql.contains(" AND g.run_id = $"), "{arm}: {sql}");
            assert!(sql.contains(" OR g.attestation->>'kind' IS NOT DISTINCT FROM 'sandbox')"), "{arm}: {sql}");
            // The LLM statement stops before its ORDER BY: its read appends
            // `figure_order`, held by `an_arm_orders_by_the_figure_asked_then_newest_first`.
            if arm != "llm" {
                assert!(sql.contains(" ORDER BY g.latency_total_ms DESC, "), "{arm}: {sql}");
            }
            // Every placeholder from $1 up is named: none skipped, so the binds line up.
            let named = placeholders(&sql);
            assert_eq!(named, (1..=named.len() as u32).collect::<Vec<_>>(), "{arm}: {sql}");
        }
        // Positive control: without them, no arm names either filter, and the
        // order is by time alone.
        for (arm, sql, _) in arm_statements(ArmRead::Keys, &AuditQuery::default()) {
            assert!(!sql.contains(".badges @> ANY(") && !sql.contains("g.key_id = $"), "{arm}: {sql}");
            assert!(!sql.contains("g.run_id = $"), "{arm}: {sql}");
            assert!(!sql.contains("g.attestation->>"), "{arm}: {sql}");
            assert!(!sql.contains("latency_total_ms DESC"), "{arm}: {sql}");
        }
    }

    /// A row is of a session by what its arm records of it, and every arm reads the
    /// same binds: they line up whichever arm runs.
    #[test]
    fn every_arm_applies_the_session_the_address_and_the_end_user() {
        let mut query = AuditQuery::default();
        query.run_id = Some(Uuid::nil());
        query.session_id = Some(Uuid::nil());
        query.client_ip = Some("2001:db8::1".parse().expect("an address"));
        query.end_user = Some("dana".into());
        query.detector_id = Some(Uuid::nil());
        let called = "((g.session_id = $2 OR g.session_id = ANY($3)) AND g.timestamp >= $4 AND g.timestamp < $5)";
        let turns = "(SELECT st.request_id FROM conversation_turns st WHERE st.session_id = $2 AND st.timestamp >= $4 AND st.timestamp < $5)";
        for (arm, sql, _) in arm_statements(ArmRead::Keys, &query) {
            let session = match arm {
                "llm" => format!(" AND (g.request_id IN {turns} OR a.conversation_id = $2 OR ({MEDIA_CALL_SQL} AND {called}))"),
                "web" => format!(" AND ({called} OR w.parent_request_id IN {turns})"),
                _ => format!(" AND {called}"),
            };
            assert!(sql.contains(&session), "{arm}: {sql}");
            assert!(sql.contains("g.client_ip::inet = $6::text::inet"), "{arm}: {sql}");
            assert!(sql.contains(" AND g.end_user ILIKE $7"), "{arm}: {sql}");
            assert!(sql.contains(" AND expert_id = $8"), "{arm}: {sql}");
            let named = placeholders(&sql);
            assert_eq!(named, (1..=named.len() as u32).collect::<Vec<_>>(), "{arm}: {sql}");
        }
        // Positive control: without them, no arm names any.
        for (arm, sql, _) in arm_statements(ArmRead::Keys, &AuditQuery::default()) {
            for column in ["g.session_id =", "conversation_id", "g.client_ip", "g.end_user"] {
                assert!(!sql.contains(column), "{arm}: {sql}");
            }
        }
    }

    /// A search returns keys the lookup matched: a session narrows them after.
    #[test]
    fn a_session_filter_narrows_a_search_after_the_lookup() {
        let scope = AuditScope::tenant(None, None);
        let mut query = AuditQuery::default();
        query.kind = Some(AuditKind::All);
        assert!(!llm_filters(&query, &scope, 1).post_filtered);
        query.session_id = Some(Uuid::nil());
        assert!(llm_filters(&query, &scope, 1).post_filtered);
    }

    /// The calls of one program are MCP rows: the MCP arm alone reads the filter.
    #[test]
    fn a_program_s_calls_are_filtered_on_the_mcp_arm() {
        let mut query = AuditQuery::default();
        query.tool_id = Some("t".into());
        query.program_request_id = Some(Uuid::nil());
        query.resource_uri = Some("r".into());
        for (arm, sql, _) in arm_statements(ArmRead::Keys, &query) {
            assert_eq!(sql.contains(" AND m.tool_id = $1 AND m.program_request_id = $2 AND m.resource_uri ILIKE $3"), arm == "mcp", "{arm}: {sql}");
        }
        for (arm, sql, _) in arm_statements(ArmRead::Keys, &AuditQuery::default()) {
            assert!(!sql.contains("program_request_id"), "{arm}: {sql}");
        }
    }

    #[test]
    fn an_arm_orders_by_the_figure_asked_then_newest_first() {
        assert_eq!(figure_order(None, ArmFigures::LLM), "");
        assert_eq!(figure_order(Some(AuditSort::Newest), ArmFigures::LLM), "");
        assert_eq!(figure_order(Some(AuditSort::Cost), ArmFigures::LLM), "a.cost DESC, ");
        assert_eq!(figure_order(Some(AuditSort::Tokens), ArmFigures::LLM), "(a.prompt_tokens + a.completion_tokens) DESC, ");
        assert_eq!(figure_order(Some(AuditSort::Latency), ArmFigures::LLM), "g.latency_total_ms DESC, ");
        assert_eq!(figure_order(Some(AuditSort::Latency), ArmFigures::GATEWAY), "g.latency_total_ms DESC, ");
    }

    #[test]
    fn the_row_pass_reads_only_its_keys_inside_their_window() {
        let keys = [key(100, 1), key(300, 2), key(200, 3)];
        let query = rows_of_query(&keys).expect("keys to read");
        let end = query.end.expect("an end");
        assert!(query.start == Some(keys[0].timestamp), "the window starts at the oldest key");
        assert!(end > keys[1].timestamp && end <= keys[1].timestamp + chrono::Duration::milliseconds(1));
        assert!(rows_of_query(&[]).is_none());
        for (arm, sql, whole) in arm_statements(ArmRead::RowsOf(&keys), &query) {
            assert_eq!(select_list(&sql), whole.trim(), "{arm}: the page's rows are read whole");
            assert!(
                sql.contains(
                    "FROM (SELECT DISTINCT rid, ts FROM unnest($1::uuid[], $2::timestamptz[]) AS u(rid, ts)) AS k JOIN ("
                ),
                "{arm}: the read is driven from the page's keys: {sql}"
            );
            assert!(
                sql.contains(" AND g.timestamp >= $3") && sql.contains(" AND g.timestamp < $4"),
                "{arm}: the read is windowed: {sql}"
            );
        }
        // Positive control: the key pass is not driven from keys.
        for (arm, sql, _) in arm_statements(ArmRead::Keys, &AuditQuery::default()) {
            assert!(!sql.contains("unnest($1"), "{arm}: {sql}");
        }
    }

    #[test]
    fn a_page_keeps_the_order_of_its_keys() {
        #[derive(ToSchema)]
        struct Row(Uuid);
        let rows = |ids: &[u128]| ids.iter().map(|id| Row(Uuid::from_u128(*id))).collect::<Vec<_>>();
        let page = |read: Vec<Row>| {
            // Sorted by a figure: the newest is not first. The fourth says more follow.
            let keys = OffsetPage::from_overfetched(vec![key(100, 1), key(300, 2), key(200, 3), key(50, 4)], 3, 0);
            let page = rows_of_page(keys, read, |r| r.0);
            (page.items.iter().map(|r| r.0.as_u128()).collect::<Vec<_>>(), page.has_more)
        };
        assert_eq!(page(rows(&[2, 3, 1])), (vec![1, 2, 3], true));
        // One purged between the two passes is left out, never another in its place, and more still follow.
        assert_eq!(page(rows(&[3, 1])), (vec![1, 3], true));
    }

    #[test]
    fn a_merged_page_interleaves_every_arm_newest_first_and_holds_one_page() {
        // Two arms interleaved in time, with a tie on the timestamp broken by the id.
        let a = vec![key(500, 9), key(300, 6), key(100, 5)];
        let b = vec![key(400, 8), key(300, 7), key(200, 4)];
        let order = |page: &[(char, ArmKey)]| {
            page.iter().map(|(arm, k)| (*arm, k.request_id.as_u128())).collect::<Vec<_>>()
        };
        let all = merge_page(vec![('a', a.clone()), ('b', b.clone())], 0, 10);
        assert_eq!(order(&all), vec![('a', 9), ('b', 8), ('b', 7), ('a', 6), ('b', 4), ('a', 5)]);
        // A deep page is the same slice of that order, `limit + 1` long at most.
        let page = merge_page(vec![('a', a.clone()), ('b', b.clone())], 2, 2);
        assert_eq!(order(&page), vec![('b', 7), ('a', 6), ('b', 4)]);
        let last = merge_page(vec![('a', a), ('b', b)], 5, 2);
        assert_eq!(order(&last), vec![('a', 5)]);
    }
}
