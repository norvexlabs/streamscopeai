//! An administrator's own flag on a session: one more finding of it, beside what
//! the gateway's checks found, and never in place of it (`sessions.signal` is the
//! worse of the two).

use axum::extract::{Path, Query};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use streamscope_core::audit::{AlertLevel, FindingLevel, Signal};
use streamscope_core::mcp::local_server::is_display_text;

use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::audit_store::findings::{self, Finding};
use crate::audit_store::AuditScope;
use crate::db::tenant::{AdminTenantCtx, Scoped, TenantConn, TenantId};
use crate::middleware::AuditDiffSink;

/// The longest note, in characters.
const MAX_NOTE_CHARS: usize = 500;

/// What an administrator says of a session.
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionFlagSettings {
    pub level: FindingLevel,
    /// Why, in at most 500 characters.
    #[serde(default)]
    pub note: Option<String>,
}

/// A change of a session. A field that is absent stays as it is.
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSessionRequest {
    /// The flag, replaced whole; `null` removes it, and what the checks found
    /// stays.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    pub flag: Option<Option<SessionFlagSettings>>,
}

/// An administrator's flag on a session.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct SessionFlag {
    pub level: FindingLevel,
    /// `null`: they wrote none, or the caller is a member, who is not shown it.
    #[schema(required)]
    pub note: Option<String>,
    /// The administrator's email; `null` for a member.
    #[schema(required)]
    pub by: Option<String>,
    pub at: chrono::DateTime<chrono::Utc>,
}

/// A flag of `level` as `sessions.flag` stores it: the rank of a finding that
/// was only recorded, which is all a flag is.
fn stored(level: FindingLevel) -> i16 {
    Signal { level, blocked: false }.rank()
}

/// The level stored as `rank`; `None` for a number no flag has.
pub(crate) fn flag_level(rank: i16) -> Option<FindingLevel> {
    Signal::ranked(rank).filter(|s| !s.blocked).map(|s| s.level)
}

/// `note` as it is stored; `None` when it is blank.
fn settled_note(note: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(note) = note.map(str::trim).filter(|n| !n.is_empty()) else { return Ok(None) };
    if note.chars().count() > MAX_NOTE_CHARS || !is_display_text(note) {
        return Err(ApiError::bad_request("the note must be one line of at most 500 characters"));
    }
    Ok(Some(note.to_string()))
}

#[utoipa::path(
    patch,
    path = "/sessions/{session_id}",
    tag = "Sessions",
    params(("session_id" = Uuid, Path, description = "Session ID")),
    request_body = UpdateSessionRequest,
    responses(
        (status = 200, description = "The session is changed", body = ActionResponse),
        (status = 400, description = "The note is too long, or not one line of text", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "The role may not change anything", body = ApiErrorResponse),
        (status = 404, description = "Session not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_session(
    mut db: TenantConn,
    Extension(ctx): Extension<AdminTenantCtx>,
    Extension(audit_sink): Extension<AuditDiffSink>,
    Path(session_id): Path<Uuid>,
    Json(req): Json<UpdateSessionRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!(%session_id, "update session: {e}");
        ApiError::internal("Failed to change the session")
    };
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    let before = audited(&mut tx, tenant_id, session_id)
        .await
        .map_err(failed)?
        .ok_or_else(|| ApiError::not_found("Session not found", ApiErrorCode::SessionNotFound))?;
    let mut after = None;
    if let Some(flag) = &req.flag {
        let by = super::workspaces::actor_email(&mut tx, &ctx).await?.ok_or_else(|| ApiError::internal("Failed to change the session"))?;
        let note = settled_note(flag.as_ref().and_then(|f| f.note.as_deref()))?;
        store(&mut tx, tenant_id, session_id, flag.as_ref().map(|f| (f.level, note.as_deref())), &by).await.map_err(failed)?;
        after = audited(&mut tx, tenant_id, session_id).await.map_err(failed)?;
    }
    if let Some(Some(flag)) = &req.flag {
        // A flag is what the workspace's export rules send on, as any alert is.
        crate::export::triggers::on_alert(&mut tx, tenant_id, session_id, None, AlertLevel::from(flag.level)).await.map_err(failed)?;
    }
    tx.commit().await.map_err(failed)?;
    if let Some(after) = after {
        audit_sink.record(Some(&before), Some(&after));
    }
    Ok(Json(ActionResponse::ok()))
}

/// A session's findings, one page: the worst first, then the latest.
#[utoipa::path(
    get,
    path = "/sessions/{session_id}/findings",
    tag = "Sessions",
    params(("session_id" = Uuid, Path, description = "Session ID"), PageQuery),
    responses(
        (status = 200, description = "What was found in the session, while it happened and afterwards, the worst first", body = OffsetPage<Finding>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Session not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_session_findings(
    mut db: TenantConn,
    Path(session_id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<Finding>>, ApiError> {
    let found = findings::of_session(db.conn(), session_id, &AuditScope::tenant(None, None)).await.map_err(|e| {
        tracing::error!(%session_id, "session findings: {e}");
        ApiError::internal("Failed to read what was found in the session")
    })?;
    let found = found.ok_or_else(|| ApiError::not_found("Session not found", ApiErrorCode::SessionNotFound))?;
    Ok(Json(paged(found, &page)))
}

/// A request's findings, one page: the worst first.
#[utoipa::path(
    get,
    path = "/audit/{request_id}/findings",
    tag = "Audit",
    params(("request_id" = Uuid, Path, description = "Request ID"), PageQuery),
    responses(
        (status = 200, description = "What was found in the request, the worst first", body = OffsetPage<Finding>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Request not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_request_findings(
    mut db: TenantConn,
    Path(request_id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<Finding>>, ApiError> {
    let found = findings::of_request(db.conn(), request_id, &AuditScope::tenant(None, None)).await.map_err(|e| {
        tracing::error!(%request_id, "request findings: {e}");
        ApiError::internal("Failed to read what was found in the request")
    })?;
    let found = found.ok_or_else(|| ApiError::not_found("Request not found", ApiErrorCode::AuditRecordNotFound))?;
    Ok(Json(paged(found, &page)))
}

pub(super) fn paged(found: Vec<Finding>, page: &PageQuery) -> OffsetPage<Finding> {
    let (limit, offset) = page.resolve();
    let skipped = usize::try_from(offset).unwrap_or(usize::MAX);
    let held = usize::try_from(limit + 1).unwrap_or(usize::MAX);
    OffsetPage::from_overfetched(found.into_iter().skip(skipped).take(held).collect(), limit, offset)
}

/// The flag as the audit log records a change of it: the flag alone, since a
/// session's row holds its first message. `None`: no such session.
async fn audited(conn: &mut Scoped, tenant_id: TenantId, session_id: Uuid) -> sqlx::Result<Option<serde_json::Value>> {
    let row: Option<(Option<i16>, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT flag, flag_note, flagged_by FROM sessions WHERE tenant_id = $1 AND session_id = $2 FOR UPDATE")
            .bind(tenant_id.as_uuid())
            .bind(session_id)
            .fetch_optional(&mut *conn)
            .await?;
    Ok(row.map(|(flag, note, by)| serde_json::json!({ "flag": flag.and_then(flag_level), "note": note, "by": by })))
}

/// Store or remove the flag.
async fn store(
    conn: &mut Scoped,
    tenant_id: TenantId,
    session_id: Uuid,
    flag: Option<(FindingLevel, Option<&str>)>,
    by: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sessions SET flag = $3, flag_note = $4, \
                flagged_by = CASE WHEN $3::smallint IS NOT NULL THEN $5 END, \
                flagged_at = CASE WHEN $3::smallint IS NOT NULL THEN now() END \
          WHERE tenant_id = $1 AND session_id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(session_id)
    .bind(flag.map(|(level, _)| stored(level)))
    .bind(flag.and_then(|(_, note)| note))
    .bind(by)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_session_findings))
        .routes(routes!(list_request_findings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flag_is_set_removed_or_left() {
        let read = |body: &str| serde_json::from_str::<UpdateSessionRequest>(body);
        assert_eq!(read("{}").unwrap().flag, None);
        assert_eq!(read(r#"{"flag":null}"#).unwrap().flag, Some(None));
        let set = read(r#"{"flag":{"level":"major"}}"#).unwrap().flag;
        assert_eq!(set, Some(Some(SessionFlagSettings { level: FindingLevel::Major, note: None })));
        assert!(read(r#"{"flag":{"level":"info"}}"#).is_err() && read(r#"{"flags":null}"#).is_err());
    }

    #[test]
    fn a_flag_is_stored_as_a_finding_that_was_only_recorded() {
        for level in [FindingLevel::Minor, FindingLevel::Major] {
            assert_eq!(flag_level(stored(level)), Some(level));
        }
        for blocked in [2, 4, 0, 5] {
            assert_eq!(flag_level(blocked), None, "{blocked}");
        }
    }

    #[test]
    fn a_note_is_one_line_within_its_limit() {
        assert_eq!(settled_note(Some("  ")).unwrap(), None);
        assert_eq!(settled_note(Some(" to look at ")).unwrap().as_deref(), Some("to look at"));
        for (length, good) in [(MAX_NOTE_CHARS, true), (MAX_NOTE_CHARS + 1, false)] {
            assert_eq!(settled_note(Some(&"é".repeat(length))).is_ok(), good, "{length}");
        }
        assert!(settled_note(Some("a\nb")).is_err());
    }
}
