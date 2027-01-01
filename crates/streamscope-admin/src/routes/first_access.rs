//! What a new person and a new server can reach from the start: the workspaces the
//! request that makes them names, in its own transaction. One that names none gives
//! nothing: no one joins a workspace, and no workspace gets a provider, unasked.

use uuid::Uuid;

use super::workspaces::{grant_provider, MemberRole};
use super::{ApiError, ApiErrorCode};
use crate::db::tenant::{Scoped, TenantId};
use streamscope_core::ids::{UserId, WorkspaceId};

/// Refuse a request naming a workspace this tenant does not have. The foreign keys
/// say nothing of the kind: they are checked without row security.
pub(super) async fn require_workspaces(conn: &mut Scoped, tenant_id: TenantId, ids: &[Uuid]) -> Result<(), ApiError> {
    let unknown: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM unnest($2::uuid[]) AS asked(id) \
          WHERE NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.tenant_id = $1 AND w.id = asked.id))",
    )
    .bind(tenant_id.as_uuid())
    .bind(ids)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("check workspaces: {e}");
        ApiError::internal("failed to load workspace")
    })?;
    if unknown {
        return Err(ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound));
    }
    Ok(())
}

/// Make a user a member of a workspace, or give a member another role. The caller
/// has checked that both are this tenant's.
pub(super) async fn join_workspace(
    conn: &mut Scoped,
    tenant_id: TenantId,
    id: WorkspaceId,
    user: UserId,
    role: MemberRole,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, tenant_id, role) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, workspace_id, user_id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(id.uuid())
    .bind(user.uuid())
    .bind(tenant_id.as_uuid())
    .bind(role)
    .execute(conn)
    .await
    .map_err(|e| {
        // `workspace_members` carries THREE foreign keys — workspace, user and
        // tenant — and all three raise 23503, so the SQLSTATE says a referenced
        // row is gone without saying which. The workspace and the user are both
        // pre-checked above, leaving only a race (a concurrent delete of either)
        // to reach here, which is why the message names both rather than
        // asserting the user: answering "user not found" for a workspace deleted
        // mid-request sends the caller after the wrong thing.
        if super::is_foreign_key_violation(&e) {
            return ApiError::not_found("user or workspace no longer exists", ApiErrorCode::UserNotFound);
        }
        tracing::error!("add member: {e}");
        ApiError::internal("failed to add member")
    })?;
    Ok(())
}

/// Access is given to a provider, and a server whose models are added by name gets
/// none by itself.
pub(super) fn refuse_no_provider(workspaces: &[Uuid], has_provider: bool) -> Result<(), ApiError> {
    if workspaces.is_empty() || has_provider {
        return Ok(());
    }
    Err(ApiError::bad_request(
        "this server's models are added by name: create a provider for them first, then give it to workspaces",
    )
    .code(ApiErrorCode::ValidationFailed))
}

/// A server just stored.
pub(super) struct NewServer<'a> {
    pub id: Uuid,
    pub name: &'a str,
    /// The vendor, whose icon a pass-through shows.
    pub provider: &'a str,
    pub byok: bool,
}

/// Make the provider of a new server where it has one by now, and let `workspaces`
/// use it. The caller has checked them ([`require_workspaces`], [`refuse_no_provider`]).
pub(super) async fn open_server(
    tx: &mut Scoped,
    tenant_id: TenantId,
    server: NewServer<'_>,
    workspaces: &[Uuid],
) -> Result<(), ApiError> {
    let mut provider: Option<Uuid> = None;
    if server.byok {
        // Create the empty BYOK downstream (pure pass-through) linked to this
        // keyless upstream. No discovery/mirror — routes added later override
        // individual models; everything else passes through.
        let made: Uuid = sqlx::query_scalar(
            "INSERT INTO downstream_providers (tenant_id, name, description, icon, upstream_server_id, is_builtin, byok) \
             VALUES ($1, $2, $3, $4, $5, false, true) RETURNING id",
        )
        .bind(tenant_id.as_uuid())
        .bind(server.name)
        .bind("Bring-your-own-key pass-through. Empty by default: every model passes through to the provider with the client's own credential. Add a route to override a specific model.")
        .bind(server.provider)
        .bind(server.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("create BYOK downstream: {e}");
            ApiError::internal("failed to create BYOK downstream")
        })?;
        provider = Some(made);
    } else if !workspaces.is_empty() {
        // The provider the first sync fills. Made now, so that the access asked for
        // is there even when the provider does not answer yet.
        let mirror = super::downstream::mirror_sync_downstream(tx, server.id, server.name, tenant_id)
            .await
            .map_err(super::model_sync::sync_error_to_api)?;
        provider = Some(mirror.provider_id);
    }
    if let Some(provider) = provider {
        for workspace in workspaces {
            grant_provider(tx, tenant_id, WorkspaceId::new(*workspace), provider).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_with_no_provider_opens_to_nobody() {
        let one = [Uuid::from_u128(1)];
        assert!(refuse_no_provider(&one, false).is_err());
        assert!(refuse_no_provider(&one, true).is_ok());
        assert!(refuse_no_provider(&[], false).is_ok(), "asking for nothing is refused nowhere");
    }
}
