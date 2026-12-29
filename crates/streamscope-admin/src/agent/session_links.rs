//! Store the session links that experts find.

use crate::db::tenant::Scoped;
use crate::leader::LOCK_SESSION_LINKS;
use crate::link_ring::closes_a_ring;

/// A session label proposed by a cluster expert.
pub struct SessionLabel {
    pub session_id: String,
    pub label_type: String,
    pub label_value: String,
    pub confidence: String,
    pub note: String,
    /// Parent turn the child was spawned from — the code-detected turn when the
    /// judge confirmed a spawn point, else the judge's estimate.
    pub spawn_turn: Option<i32>,
    /// Tool-call id of the confirmed spawn call in the parent (None when no
    /// detected spawn point matched). Anchors the child card precisely.
    pub spawn_tool_call_id: Option<String>,
}

/// Apply session labels (e.g. parent_session_id links) from expert analysis.
/// Returns the count of labels successfully applied.
pub async fn store_session_labels(
    conn: &mut Scoped,
    tenant_id: uuid::Uuid,
    labels: &[SessionLabel],
) -> usize {
    let mut applied = 0;
    for label in labels {
        let Ok(child_id) = uuid::Uuid::parse_str(&label.session_id) else {
            tracing::warn!(session_id = %label.session_id, "invalid session UUID in label");
            continue;
        };
        if label.label_type.as_str() != "parent_session_id" {
            tracing::warn!(label_type = %label.label_type, "unsupported session label type");
            continue;
        }
        let Ok(parent_id) = uuid::Uuid::parse_str(&label.label_value) else {
            tracing::warn!(label_value = %label.label_value, "invalid parent session UUID");
            continue;
        };
        match write_linkage_relation(
            conn, tenant_id, child_id, parent_id, "agent", &label.confidence, label.spawn_turn,
            label.spawn_tool_call_id.as_deref(),
        )
        .await
        {
            Ok(LinkOutcome::Landed) => {
                tracing::info!(
                    child = %child_id, parent = %parent_id,
                    confidence = %label.confidence, note = %label.note,
                    "linked child to parent session"
                );
                applied += 1;
            }
            Ok(LinkOutcome::AlreadyLinked) => tracing::debug!(child = %child_id, "session already linked, skipping"),
            Ok(LinkOutcome::ClosesARing) => tracing::info!(
                child = %child_id, parent = %parent_id,
                "an expert's link refused: the parent is itself linked under the child"
            ),
            Err(e) => tracing::error!(child = %child_id, parent = %parent_id, "failed to apply session label: {e}"),
        }
    }
    applied
}

/// What became of an expert's link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkOutcome {
    Landed,
    /// The child has a link of its own, which stays.
    AlreadyLinked,
    /// The parent's own links up lead to the child ([`closes_a_ring`]).
    ClosesARing,
}

/// Insert a `kind='linkage'` cross-session relation (parent→child) with
/// FIRST-WRITE-WINS semantics: the one-parent-per-child partial unique index
/// (`role='child'`) turns a second link on an already-linked child into a no-op
/// via `ON CONFLICT DO NOTHING`, so a link already written — the ingest's
/// content link (`origin='content'`) among them — is never overridden. The
/// agent's (`origin='agent'`) writer.
///
/// INVARIANT: a session's links up never lead back to it. The writers of a link:
/// - this function, for each expert's answer. Two at once (a leader that has
///   just lost its lock and its successor) could each find no ring and close one
///   together, so the tenant's [`LOCK_SESSION_LINKS`] is taken before the check
///   and held to the commit;
/// - the ingest (`edge_v2::content_links`), which makes the same check without
///   the lock and says what that leaves open.
///
/// The retention purge only takes links away, which closes nothing.
///
/// The lock is the transaction's first statement: no row lock is held while it
/// is waited for, and no writer that holds one ever asks for it, so nothing
/// waits in a circle. The check is a statement of its own after it, so it reads
/// what the writer before committed.
#[expect(clippy::too_many_arguments)] // one relation row's columns, kept flat
pub async fn write_linkage_relation(
    conn: &mut Scoped,
    tenant_id: uuid::Uuid,
    child_id: uuid::Uuid,
    parent_id: uuid::Uuid,
    origin: &str,
    confidence: &str,
    spawn_turn: Option<i32>,
    spawn_tool_call_id: Option<&str>,
) -> Result<LinkOutcome, sqlx::Error> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2::text))")
        .bind(LOCK_SESSION_LINKS)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    // A self-link (an index the agent repeated) is the shortest ring.
    if closes_a_ring(tenant_id, child_id, parent_id).fetch_one(&mut *tx).await? {
        tx.rollback().await?;
        return Ok(LinkOutcome::ClosesARing);
    }
    let relation_id: uuid::Uuid = sqlx::query_scalar(LINKAGE_RELATION_SQL)
        .bind(tenant_id)
        .bind(confidence)
        .bind(spawn_turn)
        .bind(spawn_tool_call_id)
        .bind(origin)
        .fetch_one(&mut *tx)
        .await?;
    // Child member carries the one-parent guard; a conflict (child already has a
    // parent) returns no row → the whole relation is rolled back.
    let landed: Option<uuid::Uuid> = sqlx::query_scalar(LINKAGE_CHILD_SQL)
        .bind(relation_id)
        .bind(tenant_id)
        .bind(child_id)
        .fetch_optional(&mut *tx)
        .await?;
    if landed.is_none() {
        tx.rollback().await?;
        return Ok(LinkOutcome::AlreadyLinked);
    }
    sqlx::query(LINKAGE_PARENT_SQL)
        .bind(relation_id)
        .bind(tenant_id)
        .bind(parent_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(LinkOutcome::Landed)
}

/// The linkage relation row: `$1` tenant, `$2` confidence, `$3` spawn turn,
/// `$4` spawn tool-call id, `$5` origin.
const LINKAGE_RELATION_SQL: &str =
    "INSERT INTO cross_session_relations (tenant_id, kind, confidence, spawn_turn, spawn_tool_call_id, origin) \
     VALUES ($1, 'linkage', $2, $3, $4, $5) RETURNING id";

/// The child member (`$1` relation, `$2` tenant, `$3` session): no row when the
/// session is already linked — as a child, or by the ingest as a continuation
/// (the one-link index: a session is linked to at most one other).
const LINKAGE_CHILD_SQL: &str =
    "INSERT INTO cross_session_relation_members (relation_id, tenant_id, session_id, role, seq) \
     VALUES ($1, $2, $3, 'child', 0) ON CONFLICT DO NOTHING RETURNING relation_id";

/// The parent member (`$1` relation, `$2` tenant, `$3` session).
const LINKAGE_PARENT_SQL: &str =
    "INSERT INTO cross_session_relation_members (relation_id, tenant_id, session_id, role, seq) \
     VALUES ($1, $2, $3, 'parent', 0)";
