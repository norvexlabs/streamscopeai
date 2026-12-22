//! The session list over the materialized `sessions` table, with the latest
//! turn's requested model and provider read from `conversation_turns ⋈
//! llm_audit`. The user and the workspaces it returns come from its
//! [`AuditScope`]; every other filter from its [`SessionListQuery`]. Beside it,
//! the reads of one session's own row: its linked parent and children, and the
//! alert and linkage its conversation shows.

use std::collections::HashSet;

use uuid::Uuid;

use super::filters::{app_matches_sql, window_sql};
use super::scope::AuditScope;
use super::search::{SearchRows, SearchWalk};
use crate::sql_pattern::{contains_pattern, search_pattern};
use crate::db::tenant::Scoped;
use crate::routes::{ApiError, SpendTotal, spend_total};
use streamscope_core::pricing::Currency;
use crate::routes::audit::{
    LINKED_SESSIONS_MAX_LIMIT, LinkedCounts, LinkedSessions, LinkedSessionsQuery, SessionLink, SessionLinkEvidence, SessionLinkKind, SessionLinkage,
    SessionListQuery, SessionSort, SessionSummary, SpawnAnchor,
};
use crate::routes::client_access_profiles::{CHILD_ALERTS_SHOWN, PARENT_ALERTS_SHOWN, SESSION_ALERTS_SHOWN};
use crate::routes::portal::PortalDataScope;
use streamscope_core::audit::AlertLevel;

/// The page size of a session list that names none.
pub(crate) const SESSIONS_DEFAULT_LIMIT: i64 = 50;

/// Which linked sessions a read names beside its own rows: the bind indices of
/// its view's user (`uuid`) and workspaces (`uuid[]`), bound from
/// [`AuditScope::linked_view`] — both NULL for a tenant-wide reader. A linked
/// session outside the view is not named: a child's parent id and its link's
/// confidence, spawn turn and anchor read NULL, and a parent's hidden children
/// are not counted. Session links are written per tenant (the ingest's quote
/// links, the agent's expert path), so without this a portal row would say
/// that another member's session exists and how it is linked.
///
/// A confined (portal) view also masks the experts' findings: a session's
/// alert, and a sub-agent's alert on its parent, are read only where the
/// profile of THAT session's workspace shows them
/// ([`SESSION_ALERTS_SHOWN`], [`CHILD_ALERTS_SHOWN`]).
#[derive(Clone, Copy)]
struct LinkedView {
    user: u32,
    workspaces: u32,
    confined: bool,
}

impl LinkedView {
    /// The view of `scope`, its user and workspaces bound at `user` /
    /// `workspaces` from [`AuditScope::linked_view`].
    fn at(user: u32, workspaces: u32, scope: &AuditScope) -> Self {
        Self { user, workspaces, confined: scope.confined() }
    }

    /// Admits the `sessions` row aliased `alias`.
    fn admits_row(self, alias: &'static str) -> String {
        let Self { user: u, workspaces: w, .. } = self;
        format!(
            "(${u}::uuid IS NULL OR {alias}.user_id = ${u}) \
             AND (${w}::uuid[] IS NULL OR {alias}.workspace_id = ANY(${w}))"
        )
    }

    /// Admits the linked session whose id is `id` (a column of the linkage
    /// subquery). A tenant-wide view names it without reading its row.
    fn admits(self, id: &'static str) -> String {
        let Self { user: u, workspaces: w, .. } = self;
        format!(
            "((${u}::uuid IS NULL AND ${w}::uuid[] IS NULL) \
              OR EXISTS (SELECT 1 FROM sessions ls WHERE ls.session_id = {id} AND {row}))",
            row = self.admits_row("ls"),
        )
    }

    /// The relation that links the session whose id is `linked` to the one it
    /// came from — as a `child` of its parent or the `successor` of the
    /// conversation it continues — joined to that other member `pm`, kept only
    /// when the view admits it.
    /// Every writer links a session at most once, so it is single-valued; a
    /// read that needs one row takes [`UPWARD_ORDER`]'s first.
    fn as_linked(self, linked: &'static str) -> String {
        format!(
            "FROM cross_session_relation_members cm \
               JOIN cross_session_relation_members pm ON pm.relation_id = cm.relation_id AND pm.role = {OTHER_ROLE} \
               JOIN cross_session_relations r ON r.id = cm.relation_id AND r.kind IN {LINK_KINDS} \
               WHERE cm.session_id = {linked} AND cm.role IN {UPWARD_ROLES} AND {admits}",
            admits = self.admits("pm.session_id"),
        )
    }

    /// Whether `s`'s own alert is shown to this view, as a SQL condition:
    /// always to a tenant-wide view, to a confined one where `s`'s workspace
    /// shows it.
    fn alerts_shown(self) -> &'static str {
        if self.confined { SESSION_ALERTS_SHOWN } else { "true" }
    }

    /// The lateral joins carrying session `s`'s links, read once per row:
    /// - `lk`, its own link ([`Self::as_linked`]): the session it is linked
    ///   to, the link's kind, its confidence as stored (`'content'` for a link
    ///   the ingest read from a quote, `'high'`/`'medium'` for an agent link),
    ///   spawn turn, and spawn anchor —
    ///   the tool-call id of the call in the parent a child was spawned from
    ///   (NULL for every other link);
    /// - `lf`, the sessions linked to it ([`Self::linked_from`]): how many
    ///   children, and the first continuation;
    /// - `la`, the most severe alert among its sub-agents the view admits,
    ///   each only where its own workspace shows it (a confined view);
    /// - `av`, whether `s`'s own alert is shown: always to a tenant-wide view,
    ///   to a confined one where `s`'s workspace shows it.
    ///
    /// Every read of [`LINKAGE_COLUMNS`] or [`ALERT_COLUMNS`] joins it after
    /// `sessions s`.
    fn join(self) -> String {
        let (shown, child_shown) = (self.alerts_shown(), if self.confined { CHILD_ALERTS_SHOWN } else { "true" });
        format!(
            "LEFT JOIN LATERAL (SELECT pm.session_id AS parent_session_id, r.kind AS linkage_kind, \
               r.confidence AS linkage_confidence, r.spawn_turn AS linkage_spawn_turn, \
               r.spawn_tool_call_id AS linkage_spawn_tool_call_id \
               {linked} ORDER BY {UPWARD_ORDER} LIMIT 1) lk ON true \
             LEFT JOIN LATERAL (SELECT COUNT(*) FILTER (WHERE r.kind = 'linkage')::bigint AS sub_agents, \
               (array_agg(cm.session_id ORDER BY r.created_at, r.id) \
                  FILTER (WHERE r.kind = 'continuation'))[1] AS continued_in \
               {linked_from}) lf ON true \
             LEFT JOIN LATERAL (SELECT (array_agg(cs.alert_level ORDER BY {ALERT_RANK_CS}))[1] AS sub_agent_alert \
               FROM cross_session_relation_members m \
               JOIN cross_session_relation_members cm ON cm.relation_id = m.relation_id AND cm.role = 'child' \
               JOIN cross_session_relations r ON r.id = m.relation_id AND r.kind = 'linkage' \
               JOIN sessions cs ON cs.session_id = cm.session_id AND cs.alert_level IN {ALERT_LEVELS} \
               WHERE m.session_id = s.session_id AND m.role = 'parent' AND {admits} AND {child_shown}) la ON true \
             CROSS JOIN LATERAL (SELECT {shown} AS alerts_shown) av",
            linked = self.as_linked("s.session_id"),
            linked_from = self.linked_from(),
            admits = self.admits_row("cs"),
        )
    }

    /// The sessions linked to session `s` — its children, its continuation —
    /// that the view admits: `s` is the other member `m` of each
    /// relation, whose linked member is `cm`.
    fn linked_from(self) -> String {
        format!(
            "FROM cross_session_relation_members m \
               JOIN cross_session_relation_members cm ON cm.relation_id = m.relation_id AND cm.role IN {UPWARD_ROLES} \
               JOIN cross_session_relations r ON r.id = m.relation_id AND r.kind IN {LINK_KINDS} \
               WHERE m.session_id = s.session_id AND m.role = {OTHER_ROLE} AND {admits}",
            admits = self.admits("cm.session_id"),
        )
    }
}

/// The alert levels a session stores, and their order, most severe first, for
/// the sub-agent `cs`.
const ALERT_LEVELS: &str = "('major', 'minor', 'info')";
const ALERT_RANK_CS: &str = "CASE cs.alert_level WHEN 'major' THEN 0 WHEN 'minor' THEN 1 ELSE 2 END";

/// A session's own alert as [`LinkedView::join`]'s `av` admits it, named as
/// [`SessionSummary`]'s fields.
const ALERT_COLUMNS: &str = "CASE WHEN av.alerts_shown THEN s.alert_level END AS alert_level, \
     CASE WHEN av.alerts_shown THEN s.alert_expert_axis END AS alert_expert_axis, \
     CASE WHEN av.alerts_shown THEN s.alert_note END AS alert_note";

/// The relation kinds that link one session to another; `issue` groups.
const LINK_KINDS: &str = "('linkage', 'continuation')";
/// The role of the session a link starts from, in each kind.
const UPWARD_ROLES: &str = "('child', 'successor')";
/// The role of the session the linked member `cm` is linked to.
const OTHER_ROLE: &str = "(CASE cm.role WHEN 'child' THEN 'parent' ELSE 'predecessor' END)";
/// Which of a session's links a one-row read names, should two writers have
/// raced past each other's guard: a child link first, then the oldest.
const UPWARD_ORDER: &str = "(cm.role <> 'child'), r.created_at, r.id";

/// A session's links as [`LinkColumns`] decodes them, read from
/// [`LinkedView::join`]'s `lk` and `lf`.
const LINKAGE_COLUMNS: &str = "lk.parent_session_id AS link_session_id, lk.linkage_kind AS link_kind, \
     lk.linkage_confidence AS link_confidence, lk.linkage_spawn_turn AS link_spawn_turn, \
     lk.linkage_spawn_tool_call_id AS link_spawn_tool_call_id, \
     lf.sub_agents AS links_sub_agents, \
     lf.continued_in AS links_continued_in, la.sub_agent_alert AS links_sub_agent_alert";

/// A session's links as [`LINKAGE_COLUMNS`] reads them: its own link and the
/// sessions linked to it, in the store's vocabulary until [`Self::link`] and
/// [`Self::links`] state them in the API's.
#[derive(sqlx::FromRow, Default)]
pub(crate) struct LinkColumns {
    link_session_id: Option<Uuid>,
    link_kind: Option<String>,
    link_confidence: Option<String>,
    link_spawn_turn: Option<i32>,
    link_spawn_tool_call_id: Option<String>,
    links_sub_agents: Option<i64>,
    links_continued_in: Option<Uuid>,
    links_sub_agent_alert: Option<String>,
}

impl LinkColumns {
    /// The session this one is linked to, and how. A spawn point is stated for
    /// a sub-agent only, and only when its turn is known.
    fn link(&self) -> Option<SessionLink> {
        let kind = link_kind(self.link_kind.as_deref()?)?;
        let spawned_at = (kind == SessionLinkKind::SubAgent)
            .then_some(self.link_spawn_turn)
            .flatten()
            .map(|turn_number| SpawnAnchor {
                turn_number,
                tool_call_id: self.link_spawn_tool_call_id.clone(),
            });
        Some(SessionLink {
            session_id: self.link_session_id?,
            kind,
            evidence: link_evidence(self.link_confidence.as_deref()),
            spawned_at,
        })
    }

    /// The sessions linked to this one; `None` when there are none.
    fn links(&self) -> Option<LinkedCounts> {
        let counts = LinkedCounts {
            sub_agents: self.links_sub_agents.unwrap_or(0),
            continued_in: self.links_continued_in,
            sub_agent_alert: self.links_sub_agent_alert.as_deref().and_then(AlertLevel::parse),
        };
        (counts.sub_agents > 0 || counts.continued_in.is_some()).then_some(counts)
    }
}

/// A link kind as stored, in the API's vocabulary. [`LINK_KINDS`] is the set
/// a read admits, so any other value is no link.
fn link_kind(stored: &str) -> Option<SessionLinkKind> {
    match stored {
        "linkage" => Some(SessionLinkKind::SubAgent),
        "continuation" => Some(SessionLinkKind::Continuation),
        _ => None,
    }
}

/// A link's stored confidence as the evidence it names. The ingest writes
/// `content`; every other value is an expert's, whose parser reads anything
/// but `high` as `medium`.
fn link_evidence(stored: Option<&str>) -> SessionLinkEvidence {
    match stored {
        Some("content") => SessionLinkEvidence::Quote,
        Some("high") => SessionLinkEvidence::AgentHigh,
        _ => SessionLinkEvidence::AgentMedium,
    }
}

/// A [`SessionSummary`] as the row states it: the summary's own columns, and
/// the session's spend still as its running total and the classification of
/// the currencies behind it, which [`SessionSummaryRow::into_summary`] turns
/// into one figure or none. Every session read decodes this, never a bare
/// `SessionSummary` (whose `spend` the row does not carry).
#[derive(sqlx::FromRow)]
struct SessionSummaryRow {
    #[sqlx(flatten)]
    summary: SessionSummary,
    #[sqlx(flatten)]
    links: LinkColumns,
    total_cost: f64,
    cost_currency: Option<String>,
    cost_currency_count: i16,
    badge_codes: Vec<String>,
}

/// A session's spend from its row's running total and classification
/// (`cost_currency_count`, written per turn by the edge ingest; a charge is
/// never unclassified — `sessions_charge_is_classified`). `None` means no
/// single figure can be stated:
/// - nothing charged — zero in `fallback`, the tenant's accounting currency,
///   whatever the state: a zero is the same in every currency;
/// - **1** — the total, in `cost_currency`;
/// - **0** holding a charge — refused by the schema, and `None` here all the
///   same: never a confident zero;
/// - **2** — turns booked in more than one currency: `None`.
fn session_spend(
    count: i16,
    currency: Option<String>,
    total_cost: f64,
    fallback: Currency,
) -> Option<SpendTotal> {
    if total_cost == 0.0 {
        return Some(SpendTotal { currency: fallback, amount: 0.0 });
    }
    match count {
        0 => None,
        n => spend_total(i64::from(n), currency, total_cost, fallback),
    }
}

impl SessionSummaryRow {
    fn into_summary(self, fallback: Currency) -> SessionSummary {
        SessionSummary {
            spend: session_spend(self.cost_currency_count, self.cost_currency, self.total_cost, fallback),
            link: self.links.link(),
            links: self.links.links(),
            badge_codes: stored_badge_codes(self.badge_codes),
            ..self.summary
        }
    }
}

/// A session's stored badge codes, typed. A code this release does not know
/// (written by a newer one, read after a rollback) is not shown: the row says
/// what this release can name.
fn stored_badge_codes(stored: Vec<String>) -> Vec<streamscope_core::audit::AuditBadgeCode> {
    stored.iter().filter_map(|c| c.parse().ok()).collect()
}

/// The summaries of `rows`. The tenant's accounting currency is read once, and
/// only when a row that charged nothing needs it to denominate its zero.
async fn into_summaries(conn: &mut Scoped, rows: Vec<SessionSummaryRow>) -> Vec<SessionSummary> {
    let fallback = if rows.iter().any(|r| r.total_cost == 0.0) {
        crate::routes::pricing::accounting_currency(conn).await
    } else {
        Currency::USD
    };
    rows.into_iter().map(|r| r.into_summary(fallback)).collect()
}

/// The columns of a [`SessionSummary`] every read takes from `sessions s` and
/// its linkage, named as the [`SessionSummaryRow`]'s fields. Each read adds the rest by name
/// — `model_requested`, `workspace_name`, `provider`, `key_name`,
/// `key_prefix` — as a typed NULL
/// where it has none, so the summary decodes by name, never by position. A read
/// of them joins its view's [`LinkedView::join`].
fn summary_columns() -> &'static str {
    static COLUMNS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "s.session_id, s.turn_count::bigint AS turn_count, \
             (s.total_prompt_tokens + s.total_completion_tokens)::bigint AS total_tokens, \
             s.total_cache_creation_tokens, s.total_cache_read_tokens, s.total_reasoning_tokens, \
             s.total_cost, s.cost_currency, s.cost_currency_count, s.badge_codes, s.created_at AS first_timestamp, s.updated_at AS last_timestamp, \
             s.last_latency_ms, s.model_used, s.user_id, s.user_email, s.key_id, s.app_id, \
             {ALERT_COLUMNS}, s.first_user_prompt, \
             {LINKAGE_COLUMNS}"
        )
    });
    &COLUMNS
}

/// A session's linked parent and children inside a portal caller's
/// [`PortalDataScope`]: only those the scope admits — the member's own, or a
/// shared workspace's.
pub(crate) async fn linked_sessions_in_portal_scope(
    conn: &mut Scoped,
    session_id: Uuid,
    scope: &PortalDataScope,
    which: LinkedSessionsQuery,
) -> Result<LinkedSessions, ApiError> {
    linked_sessions(conn, session_id, &AuditScope::portal(scope), which).await
}

/// A session's linked parent and children across the whole tenant — the
/// console's view, which RLS alone confines.
pub(crate) async fn linked_sessions_tenant_wide(
    conn: &mut Scoped,
    session_id: Uuid,
    which: LinkedSessionsQuery,
) -> Result<LinkedSessions, ApiError> {
    linked_sessions(conn, session_id, &AuditScope::tenant(None, None), which).await
}

/// The linked-session reads, confined by `scope`'s [`AuditScope::linked_view`]:
/// the parent, the children, and the linkage each of their summaries names in
/// turn. Reached only through the two entry points above.
async fn linked_sessions(
    conn: &mut Scoped,
    session_id: Uuid,
    scope: &AuditScope,
    which: LinkedSessionsQuery,
) -> Result<LinkedSessions, ApiError> {
    let (view_user, view_workspaces) = scope.linked_view();
    // The kind as its link is stored, a literal; the limit clamped, NULL = all.
    let kind = match which.kind {
        Some(SessionLinkKind::SubAgent) => " AND lk.linkage_kind = 'linkage'",
        Some(SessionLinkKind::Continuation) => " AND lk.linkage_kind = 'continuation'",
        None => "",
    };
    let limit = which.limit.map(|l| l.clamp(1, LINKED_SESSIONS_MAX_LIMIT));
    // The view at `$2` / `$3`, after the session at `$1`.
    let linked = LinkedView::at(2, 3, scope);

    // The session it is linked to (its parent, the conversation it
    // continues), only when the view admits it. A read narrowed to one kind
    // (a list row's expand) wants the linked sessions alone.
    let parent = if which.kind.is_some() { None } else { sqlx::query_as::<_, SessionSummaryRow>(sqlx::AssertSqlSafe(&*format!(
        "SELECT {summary}, \
         NULL::text AS model_requested, \
         NULL::text AS workspace_name, NULL::text AS provider, \
         NULL::text AS key_name, NULL::text AS key_prefix \
         FROM sessions s {join} \
         WHERE s.session_id = (SELECT pm.session_id {linked} ORDER BY {UPWARD_ORDER} LIMIT 1)",
        summary = summary_columns(),
        join = linked.join(),
        linked = linked.as_linked("$1"),
    )))
    .bind(session_id)
    .bind(view_user)
    .bind(view_workspaces.clone())
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("get_session_linked parent query: {e}");
        ApiError::internal("Failed to query linked parent session")
    })? };

    // The sessions linked to this one (its children, its continuation) the
    // view admits, each naming its link. Only a sub-agent anchors
    // to a spawn point. Each carries the columns of a list row, as a list
    // shows it nested under its parent. The keys are chosen first — each
    // linked session's own link (`lk`), the view, the kind, the order and the
    // limit — so the per-session joins run for the rows returned alone.
    let children = sqlx::query_as::<_, SessionSummaryRow>(sqlx::AssertSqlSafe(&*format!(
        "WITH page AS MATERIALIZED (SELECT s.session_id, s.created_at FROM sessions s \
           LEFT JOIN LATERAL (SELECT pm.session_id AS parent_session_id, r.kind AS linkage_kind \
             {own_link} ORDER BY {UPWARD_ORDER} LIMIT 1) lk ON true \
           WHERE s.session_id IN (SELECT cm.session_id FROM cross_session_relation_members pm \
                  JOIN cross_session_relation_members cm ON cm.relation_id = pm.relation_id \
                    AND cm.role IN {UPWARD_ROLES} AND pm.role = {OTHER_ROLE} \
                  WHERE pm.session_id = $1) \
           AND lk.parent_session_id = $1 AND {admits}{kind} \
           ORDER BY s.created_at, s.session_id LIMIT $4) \
         SELECT {cols} FROM page p JOIN sessions s ON s.session_id = p.session_id \
         {join} {MODEL_REQUESTED_JOIN} {WORKSPACE_JOIN} ORDER BY p.created_at, p.session_id",
        own_link = linked.as_linked("s.session_id"),
        cols = session_cols(),
        join = linked.join(),
        admits = linked.admits_row("s"),
    )))
    .bind(session_id)
    .bind(view_user)
    .bind(view_workspaces)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("get_session_linked children query: {e}");
        ApiError::internal("Failed to query linked child sessions")
    })?;

    // One pass, so the accounting currency is read at most once.
    let has_parent = parent.is_some();
    let mut summaries = into_summaries(conn, parent.into_iter().chain(children).collect()).await;
    let parent = has_parent.then(|| summaries.remove(0));
    Ok(LinkedSessions { parent, children: summaries })
}

/// One run's sessions, as [`sessions_of_run`] reads them. A run is a person
/// and a run id (`audit_store::runs`).
pub(crate) struct RunSessions {
    pub run_id: Uuid,
    pub user_id: Uuid,
    /// The window of the run's requests, not of its sessions: one continued
    /// after the run still lists.
    pub window: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
}

/// [`sessions_of_run`]'s statement: the run at `$1` / `$2`, the window at `$3` /
/// `$4`, `scope`'s view at `$5` / `$6`, the page at `$7` / `$8`, the workspaces
/// the run's requests are read in at `$9` (NULL: all).
///
/// A request's session is its turn's, else the one it was sent under. A
/// session with no turn, whose id is the client's name for a conversation of
/// the same run, folds into it as on the session list.
fn run_sessions_sql(scope: &AuditScope) -> String {
    let view = LinkedView::at(5, 6, scope);
    format!(
        "WITH sent AS MATERIALIZED (SELECT DISTINCT COALESCE(ct.session_id, g.session_id) AS session_id \
           FROM gateway_audit g \
           LEFT JOIN conversation_turns ct ON ct.request_id = g.request_id AND ct.timestamp = g.timestamp{turn_window} \
           WHERE g.run_id = $1 AND g.user_id = $2 AND ($9::uuid[] IS NULL OR g.workspace_id = ANY($9)){window}), \
         page AS MATERIALIZED (SELECT s.session_id, s.created_at FROM sent JOIN sessions s ON s.session_id = sent.session_id \
           WHERE {admits} AND NOT (s.turn_count = 0 AND (s.alert_level IS NULL OR NOT ({shown})) \
             AND EXISTS (SELECT 1 FROM sent other \
             JOIN sessions ps ON ps.session_id = other.session_id \
             WHERE ps.correlation_id = s.session_id AND {parent_admits})) \
           ORDER BY s.created_at, s.session_id LIMIT $7 OFFSET $8) \
         SELECT {cols} FROM page p JOIN sessions s ON s.session_id = p.session_id \
         {join} {MODEL_REQUESTED_JOIN} {WORKSPACE_JOIN} ORDER BY p.created_at, p.session_id",
        turn_window = window_sql(&["ct.timestamp"], 3, 4),
        window = window_sql(&["g.timestamp"], 3, 4),
        admits = view.admits_row("s"),
        shown = view.alerts_shown(),
        parent_admits = view.admits_row("ps"),
        cols = session_cols(),
        join = view.join(),
    )
}

/// The sessions a run's requests went to, the oldest first. A portal scope
/// confines them by the session's own user and workspace, as it does a linked
/// session; `limit` as given (the caller overfetches for `has_more`).
pub(crate) async fn sessions_of_run(
    conn: &mut Scoped,
    run: &RunSessions,
    scope: &AuditScope,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<SessionSummary>> {
    let (view_user, view_workspaces) = scope.linked_view();
    let rows: Vec<SessionSummaryRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*run_sessions_sql(scope)))
        .bind(run.run_id)
        .bind(run.user_id)
        .bind(run.window.0)
        .bind(run.window.1)
        .bind(view_user)
        .bind(view_workspaces)
        .bind(limit)
        .bind(offset)
        .bind(scope.workspace_ids())
        .fetch_all(&mut *conn)
        .await?;
    Ok(into_summaries(conn, rows).await)
}

/// A session's alert, links and `app_id`, for its conversation.
#[derive(Default)]
pub(crate) struct ConversationSessionRow {
    pub alert_level: Option<String>,
    pub alert_expert_axis: Option<String>,
    pub alert_note: Option<String>,
    pub link: Option<SessionLink>,
    pub links: Option<LinkedCounts>,
    pub app_id: Option<String>,
    /// Who the session is, as its own row names it: what a conversation with
    /// no turn to read it from shows.
    pub identity: SessionIdentity,
    /// The session of the client session id the conversation's turns came
    /// under (`correlation_id`), when it has no turn (its MCP and A2A calls —
    /// the session the Sessions list folds here) and the view admits it.
    pub client_session: Option<Uuid>,
}

/// A session's user, key and workspace, as its row names them.
#[derive(Default, sqlx::FromRow)]
pub(crate) struct SessionIdentity {
    pub user_email: Option<String>,
    pub key_name: Option<String>,
    pub key_prefix: Option<String>,
    pub workspace_name: Option<String>,
}

/// [`ConversationSessionRow`] as the row states it.
#[derive(sqlx::FromRow)]
struct ConversationSessionColumns {
    alert_level: Option<String>,
    alert_expert_axis: Option<String>,
    alert_note: Option<String>,
    app_id: Option<String>,
    #[sqlx(flatten)]
    links: LinkColumns,
    #[sqlx(flatten)]
    identity: SessionIdentity,
    client_session: Option<Uuid>,
}

/// The conversation's session row; its links name a session only when
/// `scope`'s [`AuditScope::linked_view`] admits it.
pub(crate) async fn conversation_session(
    conn: &mut Scoped,
    session_id: Uuid,
    scope: &AuditScope,
) -> sqlx::Result<Option<ConversationSessionRow>> {
    let (view_user, view_workspaces) = scope.linked_view();
    let linked = LinkedView::at(2, 3, scope);
    // The key and the workspace the row names are those of its first call: for a
    // reader of another workspace's calls ($4), that workspace names itself.
    let (_, workspaces) = scope.calls_view();
    let row = sqlx::query_as::<_, ConversationSessionColumns>(sqlx::AssertSqlSafe(&*format!(
        "SELECT {ALERT_COLUMNS}, {LINKAGE_COLUMNS}, s.app_id, \
                s.user_email, \
                CASE WHEN $4::uuid[] IS NULL OR s.workspace_id = ANY($4) THEN COALESCE(ak.name, ic.name) END AS key_name, \
                CASE WHEN $4::uuid[] IS NULL OR s.workspace_id = ANY($4) THEN ak.key_prefix END AS key_prefix, \
                CASE WHEN $4::uuid[] IS NULL OR s.workspace_id = ANY($4) THEN ws.name \
                     ELSE (SELECT w4.name FROM workspaces w4 WHERE w4.id = ($4::uuid[])[1] AND cardinality($4::uuid[]) = 1) \
                END AS workspace_name, \
                (SELECT cs.session_id FROM sessions cs \
                  WHERE cs.tenant_id = s.tenant_id AND cs.session_id = s.correlation_id \
                    AND cs.turn_count = 0 AND {admits}) \
                  AS client_session \
         FROM sessions s {join} {WORKSPACE_JOIN} WHERE s.session_id = $1",
        join = linked.join(),
        admits = linked.admits_row("cs"),
    )))
    .bind(session_id)
    .bind(view_user)
    .bind(view_workspaces)
    .bind(workspaces)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.map(|r| ConversationSessionRow {
        link: r.links.link(),
        links: r.links.links(),
        alert_level: r.alert_level,
        alert_expert_axis: r.alert_expert_axis,
        alert_note: r.alert_note,
        app_id: r.app_id,
        identity: r.identity,
        client_session: r.client_session,
    }))
}

/// A list row's columns: the summary's, and those [`MODEL_REQUESTED_JOIN`] and
/// [`WORKSPACE_JOIN`] supply. The linked sessions a row names are confined by
/// the view its [`LinkedView::join`] reads, bound ahead of the read's own
/// filters.
fn session_cols() -> String {
    format!(
        "{summary}, \
         mr.model_requested, \
         ws.name AS workspace_name, mr.provider AS provider, \
         COALESCE(ak.name, ic.name) AS key_name, ak.key_prefix",
        summary = summary_columns(),
    )
}

/// Lateral subquery to get model_requested + provider from the most recent
/// llm_audit entry via conversation_turns (LLM-only cols → no need to JOIN
/// gateway_audit on this hot path).
const MODEL_REQUESTED_JOIN: &str = "LEFT JOIN LATERAL ( \
     SELECT a.model_requested, a.provider FROM conversation_turns ct2 \
     JOIN llm_audit a ON a.request_id = ct2.request_id AND a.timestamp = ct2.timestamp \
     WHERE ct2.session_id = s.session_id \
     ORDER BY ct2.timestamp DESC LIMIT 1 \
 ) mr ON true";

/// `ak` supplies the issuing key's name/prefix, which only a key-authenticated
/// session has; `ic` the app's name, a session's `key_id` being the
/// connection there. The workspace badge comes from the session's own column,
/// so it still resolves for a session whose `key_id` is a spec-OAuth token's jti.
const WORKSPACE_JOIN: &str = "LEFT JOIN api_keys ak ON ak.id = s.key_id \
     LEFT JOIN oidc_apps ic ON ic.id = s.key_id \
     LEFT JOIN workspaces ws ON ws.id = s.workspace_id";

/// Where a session stands in the order its turns landed: the id of the ingest
/// transaction that last added a turn to it (`sessions.landed_xid`), then the
/// session id. A session landed later stands after every position a scan has
/// passed, whatever time a gateway stamped on its turns.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) struct LandedKey {
    pub xid: i64,
    pub session_id: Uuid,
}

impl LandedKey {
    /// A position as its two columns store it: set only when both are.
    pub(crate) fn from_columns(xid: Option<i64>, session_id: Option<Uuid>) -> Option<Self> {
        Some(Self { xid: xid?, session_id: session_id? })
    }

    /// Before every session landed by transaction `xid` or a later one, after
    /// every session landed by an earlier one.
    pub(crate) fn before(xid: i64) -> Self {
        Self { xid, session_id: Uuid::nil() }
    }
}

/// `<xid>.<session id>`: the one spelling of a position, in a log line, a
/// notification key or an audit row.
impl std::fmt::Display for LandedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.xid, self.session_id)
    }
}

/// One page of [`list_sessions_landed`].
pub(crate) struct LandedPage {
    /// The page, in landing order, each session with its key.
    pub rows: Vec<(SessionSummary, LandedKey)>,
    /// The scan listed `limit` keys: more may follow the last one. (A session
    /// deleted between the scan's two reads is not in `rows`.)
    pub full: bool,
    /// Every transaction with a smaller id had ended when the page was read, so
    /// no session lands before `LandedKey::before(bound)` after it.
    pub bound: i64,
}

/// The oldest transaction id still running on the server. Every turn landed by
/// a smaller one is committed (or rolled back); every stamp still to commit is
/// at least this. Within one database cluster it never moves back, so a stored
/// position past it was taken in another cluster (a backup restored into a new
/// one, whose ids start over).
pub(crate) async fn landing_bound(conn: &mut Scoped) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar("SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint")
        .fetch_one(&mut *conn)
        .await?)
}

/// The position from which every session active after `active_after` (and up
/// to `active_until`, when given) is read: before each such session's stamp, and
/// before every transaction still running. Sessions active at or before it may
/// stand after it too; a reader that must skip them filters on their activity.
pub(crate) async fn landing_start(
    conn: &mut Scoped,
    active_after: chrono::DateTime<chrono::Utc>,
    active_until: Option<chrono::DateTime<chrono::Utc>>,
) -> anyhow::Result<LandedKey> {
    let bound = landing_bound(conn).await?;
    let first: Option<i64> = sqlx::query_scalar(
        "SELECT MIN(landed_xid) FROM sessions \
         WHERE updated_at > $1 AND ($2::timestamptz IS NULL OR updated_at <= $2)",
    )
    .bind(active_after)
    .bind(active_until)
    .fetch_one(&mut *conn)
    .await?;
    Ok(LandedKey::before(first.map_or(bound, |f| f.min(bound))))
}

/// Clear every stamp at or past the next transaction id: no transaction of this
/// cluster has written one, so the cluster restored them from another (a backup
/// restored into a new one, whose ids start over). A session that loses its
/// stamp is read again once a turn reaches it. Returns how many were cleared.
///
/// Two statements, so an ingest committing in between is never mistaken for one:
/// the read sees only committed stamps, each below its snapshot's next id, and the
/// clear applies only where the stamp is still the one read — an ingest's new
/// stamp makes the re-checked row differ.
pub(crate) async fn forget_foreign_stamps(conn: &mut Scoped) -> anyhow::Result<u64> {
    let foreign: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT session_id, landed_xid FROM sessions \
         WHERE landed_xid >= pg_snapshot_xmax(pg_current_snapshot())::text::bigint",
    )
    .fetch_all(&mut *conn)
    .await?;
    if foreign.is_empty() {
        return Ok(0);
    }
    let (ids, stamps): (Vec<Uuid>, Vec<i64>) = foreign.into_iter().unzip();
    Ok(sqlx::query(
        "UPDATE sessions s SET landed_xid = NULL \
         FROM unnest($1::uuid[], $2::bigint[]) AS f(sid, xid) \
         WHERE s.session_id = f.sid AND s.landed_xid = f.xid",
    )
    .bind(ids)
    .bind(stamps)
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

/// The keys of one page of the landing-order scan.
pub(crate) struct LandedKeys {
    pub keys: Vec<LandedKey>,
    /// As [`LandedPage::full`].
    pub full: bool,
    /// As [`LandedPage::bound`].
    pub bound: i64,
}

/// The one scan in landing order, shared by the expert agent and the session
/// export: up to `limit` sessions of the scope in the order their turns
/// landed, after `after` (from the first stamped session when `None`), each
/// active after `active_after` when one is given and not the user
/// `exclude_email`'s. Only sessions landed by a transaction that had ended when
/// the scan began are listed ([`LandedPage::bound`]). A session no turn has
/// landed on since landing order was recorded (`landed_xid` NULL) is never listed.
pub(crate) async fn landed_keys(
    conn: &mut Scoped,
    after: Option<LandedKey>,
    active_after: Option<chrono::DateTime<chrono::Utc>>,
    exclude_email: &str,
    limit: i64,
    scope: &AuditScope,
) -> anyhow::Result<LandedKeys> {
    let bound = landing_bound(conn).await?;
    // The list's own filters: `updated_since` is exclusive.
    let mut query = SessionListQuery::default();
    query.updated_since = active_after;
    query.exclude_user = Some(exclude_email.to_string());

    // The bound at `$1`, the position (when there is one) at `$2` / `$3`, the
    // filters after it. The position is a condition only when it is set, so the
    // index range starts there under a generic plan too. No linkage filter is
    // set, so the view the filters are handed binds nothing.
    let linked = LinkedView::at(2, 3, scope);
    let mut sql = "SELECT s.session_id, s.landed_xid FROM sessions s WHERE s.landed_xid < $1".to_string();
    let first_filter = if after.is_some() {
        sql.push_str(" AND (s.landed_xid, s.session_id) > ($2, $3)");
        4
    } else {
        2
    };
    let (limit_idx, _) = push_session_filters(&mut sql, &query, scope, linked, first_filter);
    sql.push_str(&format!(" ORDER BY s.landed_xid, s.session_id LIMIT ${limit_idx}"));
    let mut first = sqlx::query_as::<_, (Uuid, i64)>(sqlx::AssertSqlSafe(&*sql)).bind(bound);
    if let Some(after) = after {
        first = first.bind(after.xid).bind(after.session_id);
    }
    let keys: Vec<(Uuid, i64)> = bind_session_filters(first, &query, scope)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?;
    let full = i64::try_from(keys.len()).unwrap_or(i64::MAX) >= limit;
    let keys = keys.into_iter().map(|(session_id, xid)| LandedKey { xid, session_id }).collect();
    Ok(LandedKeys { keys, full, bound })
}

/// The expert agent's read: a page of [`landed_keys`], each with its summary.
pub(crate) async fn list_sessions_landed(
    conn: &mut Scoped,
    after: Option<LandedKey>,
    active_after: Option<chrono::DateTime<chrono::Utc>>,
    exclude_email: &str,
    limit: i64,
    scope: &AuditScope,
) -> anyhow::Result<LandedPage> {
    let LandedKeys { keys, full, bound } = landed_keys(conn, after, active_after, exclude_email, limit, scope).await?;
    if keys.is_empty() {
        return Ok(LandedPage { rows: Vec::new(), full, bound });
    }

    // The rows of those keys, through a tenant-wide view: the scope chose them.
    let linked = LinkedView::at(2, 3, scope);
    let sql = format!(
        "SELECT {cols} FROM unnest($1::uuid[]) AS k(sid) \
         JOIN sessions s ON s.session_id = k.sid {join} {MODEL_REQUESTED_JOIN} {WORKSPACE_JOIN}",
        cols = session_cols(),
        join = linked.join(),
    );
    let ids: Vec<Uuid> = keys.iter().map(|k| k.session_id).collect();
    let rows: Vec<SessionSummaryRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(ids)
        .bind(None::<Uuid>)
        .bind(None::<Vec<Uuid>>)
        .fetch_all(&mut *conn)
        .await?;
    let mut by_id: std::collections::HashMap<Uuid, SessionSummary> =
        into_summaries(conn, rows).await.into_iter().map(|s| (s.session_id, s)).collect();
    // A session deleted between the two reads is left out.
    let rows = keys
        .into_iter()
        .filter_map(|key| by_id.remove(&key.session_id).map(|s| (s, key)))
        .collect();
    Ok(LandedPage { rows, full, bound })
}

/// Core session list logic — the console's and the portal's.
/// Callers are responsible for clamping `query.limit` to an acceptable maximum
/// before invoking — this function trusts the passed-through value so handlers
/// can overfetch by +1 without the clamp silently stripping it — and for
/// refusing `sort=alerts` ([`SessionSort::check_with_search`], read here as
/// `newest`) and `linked=top_level` ([`SessionLinkage::check_with_search`],
/// whose fold here would not know whether a parent matches the search) with a
/// search term.
///
/// A search walks `search_sessions` (001_init.sql) with [`SearchWalk`]: the
/// function answers the text match — the session's model and first prompt, a
/// turn's requested model or response, a message it carried, a system prompt
/// it used — inside the window, the user and the workspaces, and every other
/// filter applies to the keys it returns.
pub(crate) async fn list_sessions_impl(
    conn: &mut Scoped,
    query: SessionListQuery,
    scope: &AuditScope,
) -> anyhow::Result<SearchRows<SessionSummary>> {
    // `parent_session_id` names a session whatever the view: a confined
    // (portal) scope may not use it, or it would tell a member that a session
    // it may not see has children. The `linked` filter reads links through the
    // view (`LinkedView`), as the row's own linkage columns do.
    if scope.linked_view() != (None, None) && query.parent_session_id.is_some() {
        anyhow::bail!("the parent-session filter is not available to a confined scope");
    }
    let limit = query.limit.unwrap_or(SESSIONS_DEFAULT_LIMIT);
    let offset = crate::routes::resolve_offset(query.offset);
    let search = search_pattern(query.search.as_deref());
    let sort = query.sort.unwrap_or_default();

    let (view_user, view_workspaces) = scope.linked_view();
    let model_req_join = MODEL_REQUESTED_JOIN;
    let workspace_join = WORKSPACE_JOIN;

    let Some(pattern) = search else {
        // The view at `$1` / `$2`, the filters after it. The page's keys are
        // chosen on the bare session rows — filters, order, offset and limit —
        // so the per-session joins run for the page's rows alone, never for
        // the rows an offset skips or a filter drops.
        let linked = LinkedView::at(1, 2, scope);
        // The page's rank, ascending, then the newest first among equals: the
        // alert as the reader is shown it, so a confined view ranks no hidden
        // one; a figure negated, so the largest comes first; 0 under the
        // orders by time.
        let rank = match sort {
            SessionSort::Alerts => format!(
                "CASE WHEN s.alert_level IS NULL OR NOT ({shown}) THEN 2 WHEN s.alert_level = 'major' THEN 0 \
                 WHEN s.alert_level = 'minor' THEN 1 ELSE 2 END",
                shown = linked.alerts_shown(),
            ),
            SessionSort::Turns => "-s.turn_count::float8".to_string(),
            SessionSort::Cost => "-s.total_cost".to_string(),
            SessionSort::Tokens => "-(s.total_prompt_tokens + s.total_completion_tokens)::float8".to_string(),
            SessionSort::Oldest | SessionSort::Newest => "0".to_string(),
        };
        let mut sql = format!(
            "WITH page AS MATERIALIZED (SELECT s.session_id, s.updated_at, {rank} AS rank FROM sessions s WHERE 1=1"
        );
        let (bind_idx, _) = push_session_filters(&mut sql, &query, scope, linked, 3);
        let (inner_order, outer_order) = match sort {
            SessionSort::Alerts | SessionSort::Turns | SessionSort::Cost | SessionSort::Tokens => (
                "ORDER BY rank, s.updated_at DESC, s.session_id DESC".to_string(),
                "ORDER BY p.rank, p.updated_at DESC, p.session_id DESC",
            ),
            SessionSort::Oldest => ("ORDER BY s.updated_at ASC, s.session_id ASC".to_string(), "ORDER BY p.updated_at ASC, p.session_id ASC"),
            SessionSort::Newest => ("ORDER BY s.updated_at DESC, s.session_id DESC".to_string(), "ORDER BY p.updated_at DESC, p.session_id DESC"),
        };
        sql.push_str(&format!(
            " {inner_order} LIMIT ${bind_idx} OFFSET ${off}) \
             SELECT {cols} FROM page p JOIN sessions s ON s.session_id = p.session_id \
             {join} {model_req_join} {workspace_join} {outer_order}",
            off = bind_idx + 1,
            cols = session_cols(),
            join = linked.join(),
        ));
        let first = sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(view_user).bind(view_workspaces);
        let rows: Vec<SessionSummaryRow> = bind_session_filters(first, &query, scope)
            .bind(limit)
            .bind(offset)
            .fetch_all(&mut *conn)
            .await?;
        let rows = into_summaries(conn, rows).await;
        return Ok(SearchRows { rows, scan_cut: false });
    };

    // The keys come back in the walk's order; the page keeps it. The filters
    // and the limit run on the bare session rows first, so only the rows the
    // page still needs reach the per-session joins (the latest turn's model is
    // a probe across every turn partition).
    let mut sql = "WITH page AS MATERIALIZED ( \
         SELECT s.session_id, k.ord FROM unnest($1::uuid[]) WITH ORDINALITY AS k(sid, ord) \
         JOIN sessions s ON s.session_id = k.sid WHERE 1=1"
        .to_string();
    // The keys at `$1`, the view at `$2` / `$3`, the filters after it.
    let linked = LinkedView::at(2, 3, scope);
    let (limit_idx, post_filtered) = push_session_filters(&mut sql, &query, scope, linked, 4);
    sql.push_str(&format!(
        " ORDER BY k.ord LIMIT ${limit_idx}) \
         SELECT {cols} FROM page p JOIN sessions s ON s.session_id = p.session_id \
         {join} {model_req_join} {workspace_join} ORDER BY p.ord",
        cols = session_cols(),
        join = linked.join(),
    ));

    // The search's own window: the tightest of the two bounds each side.
    let from = query.start.into_iter().chain(query.updated_since).max();
    let to = query.end.into_iter().chain(query.updated_before).min();
    // The workspace filter as the search applies it: an unattributed session
    // (`include_keyless`) is the one in the nil workspace, as below.
    let search_workspaces = scope.workspace_ids().map(|ids| {
        let mut ids = ids.to_vec();
        if scope.include_keyless() {
            ids.push(Uuid::nil());
        }
        ids
    });
    let oldest_first = sort == SessionSort::Oldest;
    let mut walk = SearchWalk::new(offset.saturating_add(limit), post_filtered);
    let mut seen: HashSet<Uuid> = HashSet::new();
    let mut rows: Vec<SessionSummaryRow> = Vec::new();
    loop {
        let (cursor_ts, cursor_id) = walk.cursor().unzip();
        let keys = sqlx::query_as::<_, (Uuid, chrono::DateTime<chrono::Utc>)>(
            "SELECT session_id, updated_at FROM search_sessions($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&pattern)
        .bind(from)
        .bind(to)
        .bind(oldest_first)
        .bind(cursor_ts)
        .bind(cursor_id)
        .bind(walk.batch())
        .bind(scope.user_id())
        .bind(search_workspaces.clone())
        .fetch_all(&mut *conn)
        .await?;
        // `updated_at` moves with every ingest, so a session updated between two
        // calls moves past the cursor: oldest first it can come back from the
        // second (it is listed where first seen); newest first it jumps above
        // the cursor and this walk does not list it — the next load lists it
        // first, which is what a newest-first list means.
        let fresh: Vec<Uuid> = keys.iter().map(|k| k.0).filter(|id| seen.insert(*id)).collect();
        if !fresh.is_empty() {
            let first = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(fresh)
                .bind(view_user)
                .bind(view_workspaces.clone());
            let found: Vec<SessionSummaryRow> = bind_session_filters(first, &query, scope)
                .bind(i64::try_from(walk.needed().saturating_sub(rows.len())).unwrap_or(i64::MAX))
                .fetch_all(&mut *conn)
                .await?;
            rows.extend(found);
        }
        if !walk.advance(keys.len(), keys.last().map(|k| (k.1, k.0)), rows.len()) {
            break;
        }
    }
    let rows: Vec<SessionSummaryRow> = rows
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(0))
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .collect();
    let rows = into_summaries(conn, rows).await;
    Ok(SearchRows { rows, scan_cut: walk.cut() })
}

/// The `badges` filter's codes as the stored set spells them, or `None` when
/// it names none.
fn badge_codes(query: &SessionListQuery) -> Option<Vec<&'static str>> {
    crate::routes::BadgeCodes::codes(&query.badges).map(|c| c.iter().map(|c| c.as_str()).collect())
}

/// Append the session list's filters to `sql`, numbering binds from
/// `bind_idx`; [`bind_session_filters`] binds them in the same order. Returns
/// the next bind index, and whether a filter the search lookup does not apply
/// itself was added (it applies the user, the workspaces and the window's
/// inclusive bounds).
fn push_session_filters(
    sql: &mut String,
    query: &SessionListQuery,
    scope: &AuditScope,
    view: LinkedView,
    mut bind_idx: u32,
) -> (u32, bool) {
    let mut post_filtered = false;
    // Every row filter, stated for the row `s` and again, on the same bind,
    // for a parent `ps`: `top_level` hides a sub-agent only when its parent is
    // a row of this same list.
    let mut parent = String::new();
    let mut both = |sql: &mut String, cond: &dyn Fn(&'static str) -> String| {
        sql.push_str(&format!(" AND {}", cond("s")));
        parent.push_str(&format!(" AND {}", cond("ps")));
    };
    if scope.user_id().is_some() {
        both(sql, &|a| format!("{a}.user_id = ${bind_idx}"));
        bind_idx += 1;
    }
    if query.model.is_some() {
        both(sql, &|a| format!("{a}.model_used ILIKE ${bind_idx}"));
        bind_idx += 1;
        post_filtered = true;
    }
    if query.start.is_some() {
        both(sql, &|a| format!("{a}.updated_at >= ${bind_idx}"));
        bind_idx += 1;
    }
    if query.end.is_some() {
        both(sql, &|a| format!("{a}.updated_at < ${bind_idx}"));
        bind_idx += 1;
    }
    if query.alert_level.is_some() {
        // A confined view matches only an alert it is shown, as its rows read it.
        let (own, parents) = if view.confined {
            (format!(" AND {SESSION_ALERTS_SHOWN}"), format!(" AND {PARENT_ALERTS_SHOWN}"))
        } else {
            (String::new(), String::new())
        };
        both(sql, &|a| format!("{a}.alert_level = ANY(${bind_idx}::text[]){}", if a == "s" { &own } else { &parents }));
        bind_idx += 1;
        post_filtered = true;
    }
    if query.updated_since.is_some() {
        // Exclusive, where the search's lower bound is inclusive: it narrows
        // the search's keys afterwards.
        both(sql, &|a| format!("{a}.updated_at > ${bind_idx}"));
        bind_idx += 1;
        post_filtered = true;
    }
    if query.updated_before.is_some() {
        both(sql, &|a| format!("{a}.updated_at < ${bind_idx}"));
        bind_idx += 1;
    }
    if query.app_id.is_some() {
        both(sql, &|a| match a {
            "s" => app_matches_sql("s.app_id", bind_idx),
            _ => app_matches_sql("ps.app_id", bind_idx),
        });
        bind_idx += 1;
        post_filtered = true;
    }
    if badge_codes(query).is_some() {
        // Any of the codes: `&&` over the session's own set, a filter on the
        // window's rows (no index: see the column's migration).
        both(sql, &|a| format!("{a}.badge_codes && ${bind_idx}::text[]"));
        bind_idx += 1;
        post_filtered = true;
    }
    if query.exclude_user.is_some() {
        both(sql, &|a| format!("({a}.user_email IS NULL OR {a}.user_email != ${bind_idx})"));
        bind_idx += 1;
        post_filtered = true;
    }
    if query.user_email.is_some() {
        both(sql, &|a| format!("{a}.user_email ILIKE ${bind_idx}"));
        bind_idx += 1;
        post_filtered = true;
    }
    // `parent_session_id` asks about links whatever the view:
    // `list_sessions_impl` refuses it to a confined scope.
    if query.parent_session_id.is_some() {
        // The sessions linked to the given one: each is the linked member of a
        // relation whose other member is the queried session.
        both(sql, &|a| format!(
            "EXISTS (SELECT 1 FROM cross_session_relation_members cm \
                JOIN cross_session_relation_members pm ON pm.relation_id = cm.relation_id AND pm.role = {OTHER_ROLE} \
                JOIN cross_session_relations r ON r.id = cm.relation_id AND r.kind IN {LINK_KINDS} \
                WHERE cm.session_id = {a}.session_id AND cm.role IN {UPWARD_ROLES} AND pm.session_id = ${bind_idx})"
        ));
        bind_idx += 1;
        post_filtered = true;
    }
    if scope.workspace_ids().is_some() {
        // The session's OWN workspace, never its issuing key's: an MCP session
        // authenticated by a spec-OAuth token carries that token's jti in
        // `key_id` rather than an `api_keys` id, and the console always sends
        // an explicit workspace set.
        let keyless = scope.include_keyless();
        both(sql, &|a| {
            let unattributed = if keyless {
                format!("{a}.workspace_id = '00000000-0000-0000-0000-000000000000'::uuid OR ")
            } else {
                String::new()
            };
            format!("({unattributed}{a}.workspace_id = ANY(${bind_idx}))")
        });
        bind_idx += 1;
    }
    // Linkage as the row states it through the view: a linked session the
    // view admits (what `links` counts), a session it is linked to that the
    // view admits (what `link` names). A link to a session outside the view is no
    // link here, so the filter never says one exists.
    let has_children = format!("EXISTS (SELECT 1 {linked})", linked = view.linked_from());
    let has_parent = format!("EXISTS (SELECT 1 {linked})", linked = view.as_linked("s.session_id"));
    // Two sessions can each be the other's parent (the ingest and the expert
    // link independently): folding both would drop them from the list, so
    // the one with the smallest id stays a row. Only `s` and its parent `ps`
    // — a row of this list — are read, so the check says nothing of a session
    // outside the view. A longer cycle (it needs an expert link: ingest links
    // run older to newer) folds whole.
    let cycle_root = "EXISTS (SELECT 1 FROM cross_session_relation_members c2 \
           JOIN cross_session_relation_members p2 ON p2.relation_id = c2.relation_id AND p2.role = 'parent' \
           WHERE c2.session_id = ps.session_id AND c2.role = 'child' AND p2.session_id = s.session_id \
             AND ps.session_id > s.session_id)";
    // A sub-agent whose parent is a row of this list — its `sessions` row
    // exists (a link names a session by value, so a purged or never-landed
    // parent leaves an orphan), the view admits it, and it passes every
    // filter above. Continuations are not folded: a successor is the live
    // part of its conversation. The role and kind are literals, so the
    // one-parent index serves the probe. `OFFSET 0` fences the subquery so it
    // stays a probe per listed row under any plan: unfenced, a generic plan (a
    // prepared statement's, from its sixth run) drove a bare `NOT EXISTS` of it
    // from every parent the filters admit.
    let folded = format!(
        "(EXISTS (SELECT 1 FROM cross_session_relation_members cm \
           JOIN cross_session_relations r ON r.id = cm.relation_id AND r.kind = 'linkage' \
           JOIN cross_session_relation_members pm ON pm.relation_id = cm.relation_id AND pm.role = 'parent' \
           JOIN sessions ps ON ps.session_id = pm.session_id \
           WHERE cm.session_id = s.session_id AND cm.role = 'child' AND {admits}{parent} \
             AND NOT {cycle_root} OFFSET 0))",
        admits = view.admits_row("ps"),
    );
    // A session with no turn keyed by a client session id (the MCP and A2A
    // calls a client made under it) whose id a conversation of this same list
    // names (`correlation_id`): the calls replay in that conversation, which
    // links to this session (`ConversationSessionRow::client_session`), so it
    // folds there rather than list the conversation twice. Never one carrying
    // an alert the view is shown: that stays a row (a hidden alert folds like
    // none, so the fold says nothing of it). The conversation passes every
    // filter above and the view admits it, so nothing is folded under a
    // session outside the list — though a conversation that is itself a
    // sub-agent folds under its parent, its client session one level further.
    // Only a turn's upsert writes `correlation_id`, so the conversation has a
    // turn. `OFFSET 0` fences the probe as above.
    let correlated = format!(
        "(s.turn_count = 0 AND (s.alert_level IS NULL OR NOT ({shown})) \
           AND EXISTS (SELECT 1 FROM sessions ps \
             WHERE ps.tenant_id = s.tenant_id AND ps.correlation_id = s.session_id \
               AND {admits}{parent} OFFSET 0))",
        shown = view.alerts_shown(),
        admits = view.admits_row("ps"),
    );
    match query.linked {
        Some(SessionLinkage::HasChildren) => sql.push_str(&format!(" AND {has_children}")),
        Some(SessionLinkage::HasParent) => sql.push_str(&format!(" AND {has_parent}")),
        Some(SessionLinkage::Unlinked) => sql.push_str(&format!(" AND NOT {has_children} AND NOT {has_parent}")),
        Some(SessionLinkage::TopLevel) => sql.push_str(&format!(" AND NOT {folded} AND NOT {correlated}")),
        None => {}
    }
    (bind_idx, post_filtered || query.linked.is_some())
}

/// Bind [`push_session_filters`]' parameters, in its order.
fn bind_session_filters<'q, O>(
    mut q: sqlx::query::QueryAs<'q, sqlx::Postgres, O, sqlx::postgres::PgArguments>,
    query: &SessionListQuery,
    scope: &'q AuditScope,
) -> sqlx::query::QueryAs<'q, sqlx::Postgres, O, sqlx::postgres::PgArguments> {
    if let Some(user_id) = scope.user_id() {
        q = q.bind(user_id);
    }
    if let Some(model) = &query.model {
        q = q.bind(contains_pattern(model));
    }
    if let Some(start_ts) = query.start {
        q = q.bind(start_ts);
    }
    if let Some(end_ts) = query.end {
        q = q.bind(end_ts);
    }
    if let Some(alert_level) = query.alert_level {
        q = q.bind(alert_level.levels());
    }
    if let Some(updated_since) = query.updated_since {
        q = q.bind(updated_since);
    }
    if let Some(updated_before) = query.updated_before {
        q = q.bind(updated_before);
    }
    if let Some(app_id) = &query.app_id {
        q = q.bind(contains_pattern(app_id));
    }
    if let Some(codes) = badge_codes(query) {
        q = q.bind(codes);
    }
    if let Some(exclude_user) = &query.exclude_user {
        q = q.bind(exclude_user.clone());
    }
    if let Some(user_email) = &query.user_email {
        q = q.bind(contains_pattern(user_email));
    }
    if let Some(parent_session_id) = query.parent_session_id {
        q = q.bind(parent_session_id);
    }
    if let Some(workspace_ids) = scope.workspace_ids() {
        q = q.bind(workspace_ids);
    }
    q
}

#[cfg(test)]
mod spend_tests {
    use super::*;

    fn eur() -> Currency {
        Currency::parse("EUR").unwrap()
    }

    /// One case per state of the row's classification, charged and not: a
    /// session that charged nothing states zero in the accounting currency
    /// whatever its state; otherwise only a row in one currency states its
    /// total.
    #[test]
    fn a_session_states_its_spend_only_in_one_currency() {
        let usd = |amount| Some((Currency::USD, amount));
        for (count, currency, total, expect) in [
            (0, None, 0.0, Some((eur(), 0.0))),
            (0, None, 1.5, None),
            (1, Some("USD"), 1.5, usd(1.5)),
            (1, Some("USD"), 0.0, Some((eur(), 0.0))),
            (1, None, 1.5, None),
            (1, Some("dollars"), 1.5, None),
            (2, None, 1.5, None),
            (2, None, 0.0, Some((eur(), 0.0))),
        ] {
            let got = session_spend(count, currency.map(str::to_string), total, eur());
            assert_eq!(got.map(|s| (s.currency, s.amount)), expect, "count {count:?} currency {currency:?}");
        }
    }
}

#[cfg(test)]
mod link_tests {

    use super::*;

    fn columns(kind: &str, confidence: &str) -> LinkColumns {
        LinkColumns {
            link_session_id: Some(Uuid::nil()),
            link_kind: Some(kind.to_string()),
            link_confidence: Some(confidence.to_string()),
            link_spawn_turn: Some(3),
            link_spawn_tool_call_id: Some("call_1".to_string()),
            ..LinkColumns::default()
        }
    }

    /// One case per stored kind and confidence, and the values no writer
    /// stores: an unknown kind is no link, an unknown confidence an expert's
    /// medium, as the expert's own parser reads it.
    #[test]
    fn every_stored_link_is_stated_in_the_api_vocabulary() {
        for (kind, expect) in [
            ("linkage", Some(SessionLinkKind::SubAgent)),
            ("continuation", Some(SessionLinkKind::Continuation)),
            ("auxiliary", None),
            ("issue", None),
        ] {
            assert_eq!(columns(kind, "content").link().map(|l| l.kind), expect, "{kind}");
        }
        for (confidence, expect) in [
            ("content", SessionLinkEvidence::Quote),
            ("high", SessionLinkEvidence::AgentHigh),
            ("medium", SessionLinkEvidence::AgentMedium),
            ("certain", SessionLinkEvidence::AgentMedium),
        ] {
            assert_eq!(columns("linkage", confidence).link().map(|l| l.evidence), Some(expect), "{confidence}");
        }
    }

    /// A spawn point is a sub-agent's alone, and needs its turn; the call is
    /// stated only when stored.
    #[test]
    fn only_a_sub_agent_names_where_it_was_spawned() {
        let anchor = SpawnAnchor { turn_number: 3, tool_call_id: Some("call_1".to_string()) };
        assert_eq!(columns("linkage", "content").link().and_then(|l| l.spawned_at), Some(anchor));
        assert_eq!(columns("continuation", "content").link().and_then(|l| l.spawned_at), None);
        let turn_only = LinkColumns { link_spawn_tool_call_id: None, ..columns("linkage", "high") };
        assert_eq!(
            turn_only.link().and_then(|l| l.spawned_at),
            Some(SpawnAnchor { turn_number: 3, tool_call_id: None })
        );
        let no_turn = LinkColumns { link_spawn_turn: None, ..columns("linkage", "high") };
        assert_eq!(no_turn.link().and_then(|l| l.spawned_at), None);
        let unnamed = LinkColumns { link_session_id: None, ..columns("linkage", "high") };
        assert!(unnamed.link().is_none());
    }

    /// Counts are stated when anything is linked, a continuation alone included.
    #[test]
    fn linked_counts_are_absent_only_when_nothing_is_linked() {
        assert_eq!(LinkColumns::default().links(), None);
        let zero = LinkColumns { links_sub_agents: Some(0), ..LinkColumns::default() };
        assert_eq!(zero.links(), None);
        let continued = LinkColumns { links_continued_in: Some(Uuid::nil()), ..zero };
        assert_eq!(
            continued.links(),
            Some(LinkedCounts { sub_agents: 0, continued_in: Some(Uuid::nil()), sub_agent_alert: None })
        );
        let sub = LinkColumns { links_sub_agents: Some(2), ..LinkColumns::default() };
        assert_eq!(sub.links().map(|c| c.sub_agents), Some(2));
        // A sub-agent's alert as stored; a value no writer stores is none.
        for (stored, expect) in [("major", Some(AlertLevel::Major)), ("info", Some(AlertLevel::Info)), ("bogus", None)] {
            let alerted = LinkColumns { links_sub_agents: Some(1), links_sub_agent_alert: Some(stored.to_string()), ..LinkColumns::default() };
            assert_eq!(alerted.links().and_then(|c| c.sub_agent_alert), expect, "{stored}");
        }
    }
}
