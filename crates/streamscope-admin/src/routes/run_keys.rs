//! `POST /api/v1/portal/run-keys/actions/issue` — the short-lived key of one `ssai run`.
//!
//! The answer is a signed token and nothing is stored: an edge verifies it
//! against the public keys it already holds
//! ([`streamscope_mcp_auth::run_key`]), so a new key works everywhere at once.
//! Its audit record, which names the run, is the list of runs started.
//!
//! The caller states the sandbox it starts; nothing here checks it, so the key
//! says `asserted`. What IS checked is the person: a live CLI login, signed in
//! recently enough, still a member of the workspace, asking for their own key.

use axum::{Extension, Json};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use streamscope_mcp_auth::run_key::{self, Assurance, Attestation, RunKeyClaims, RunOs, SandboxTier};
use utoipa::ToSchema;
use uuid::Uuid;

use super::portal_auth::PortalUser;
use super::portal_manager::require_workspace_member;
use super::{ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::TenantConn;
use streamscope_core::ids::KeyId;

/// How long a key lives for a client that asks for a new one by itself.
const REFRESHED_LIFETIME_HOURS: i64 = 1;

/// The sandbox a run is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunSandbox {
    /// The operating system's own confinement.
    Native,
    /// A container.
    Docker,
}

/// The operating system of the developer's machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunSystem {
    Linux,
    Macos,
    Windows,
    Freebsd,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRunKeyRequest {
    /// The workspace of the key the run uses.
    pub workspace_id: Uuid,
    /// The caller's own gateway key this run stands in for.
    pub key_id: Uuid,
    /// The run. Keys asked for during one run name the same.
    pub run_id: Uuid,
    pub sandbox: RunSandbox,
    pub os: RunSystem,
    /// Whether the client asks for a new key by itself before this one ends.
    /// Such a key lives 1 hour; another lives as long as the workspace's
    /// `run_key_hours`.
    pub refreshed: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreateRunKeyResponse {
    /// The key (`rk-…`), shown once.
    pub key: String,
    /// How many seconds it lives from now.
    pub expires_in: i64,
}

#[utoipa::path(
    post,
    path = "/api/v1/portal/run-keys/actions/issue",
    tag = "Portal",
    request_body = CreateRunKeyRequest,
    responses(
        (status = 200, description = "The run's key", body = CreateRunKeyResponse),
        (status = 400, description = "Malformed request", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "The sign-in is too old, the workspace does not accept this sandbox, the key cannot have a run key, the caller is not a member of the workspace, or the caller is not `ssai`", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_run_key(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Json(body): Json<CreateRunKeyRequest>,
) -> Result<Json<CreateRunKeyResponse>, ApiError> {
    // Only a CLI login has a sign-in date to hold the caller to.
    let Some(login) = user.cli_login.clone() else {
        return Err(ApiError::forbidden("only a signed-in ssai asks for a run key")
            .code(ApiErrorCode::ProvisionScopeForbidden));
    };
    let tenant_id = db.tenant_id();
    let member = require_workspace_member(db.conn(), &user, body.workspace_id).await?;
    let settings = super::client_access_profiles::effective_sandbox_settings(db.conn(), member).await?;
    if body.sandbox == RunSandbox::Docker && !settings.docker_tier {
        return Err(ApiError::forbidden("this workspace does not accept the docker sandbox")
            .code(ApiErrorCode::RunKeySandboxRefused));
    }

    let now = Utc::now();
    let signed_in_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT MIN(COALESCE(signed_in_at, issued_at)) FROM oauth_issued_tokens \
          WHERE login_chain = $1 AND surface = 'cli' AND user_id = $2",
    )
    .bind(login.chain)
    .bind(user.user_id)
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("run key: sign-in date: {e}");
        ApiError::internal("failed to read the sign-in")
    })?;
    if !recent_enough(signed_in_at, settings.sign_in_hours, now) {
        return Err(ApiError::forbidden(format!(
            "this workspace asks for a sign-in every {} hours: run `ssai login`",
            settings.sign_in_hours
        ))
        .code(ApiErrorCode::SignInTooOld));
    }

    let parent: Option<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT key_hash, expires_at FROM api_keys \
          WHERE id = $1 AND user_id = $2 AND workspace_id = $3 AND NOT forward_auth \
            AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $4)",
    )
    .bind(body.key_id)
    .bind(user.user_id)
    .bind(body.workspace_id)
    .bind(now)
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("run key: parent key: {e}");
        ApiError::internal("failed to read the key")
    })?;
    let Some((parent, parent_ends)) = parent else {
        return Err(ApiError::forbidden("this key cannot be used for a run: run `ssai provision` again")
            .code(ApiErrorCode::RunKeyParentRefused));
    };

    // The run's sign-in may be newer than the one the key was made under (`ssai
    // run` asks for one a day): revoking the device must still reach the key.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("run key: begin: {e}");
        ApiError::internal("failed to issue the run key")
    })?;
    tx.lock(super::cli_oauth::LiveLogin(&login)).await?.adopt_key(tenant_id, KeyId::new(body.key_id)).await?;
    tx.commit().await.map_err(|e| {
        tracing::error!("run key: commit: {e}");
        ApiError::internal("failed to issue the run key")
    })?;

    let exp = ends_at(body.refreshed, settings.run_key_hours, parent_ends, now);
    if exp.timestamp() <= now.timestamp() {
        return Err(ApiError::forbidden("this key ends now: run `ssai sync`").code(ApiErrorCode::RunKeyParentRefused));
    }
    let ring = super::admin_auth::keyring().ok_or_else(super::no_signing_key)?;
    let claims = RunKeyClaims {
        iss: streamscope_mcp_auth::TOKEN_ISSUER.to_string(),
        typ: run_key::RUN_KEY_TYP.to_string(),
        surface: run_key::RUN_KEY_TYP.to_string(),
        sub: user.user_id,
        tenant_id: tenant_id.as_uuid(),
        workspace_id: body.workspace_id,
        parent,
        run: body.run_id,
        jti: Uuid::new_v4(),
        attestation: Attestation::Sandbox { tier: body.sandbox.into(), os: body.os.into() },
        assurance: Assurance::Asserted,
        iat: now.timestamp(),
        exp: exp.timestamp(),
    };
    let key = run_key::mint(&claims, &ring).map_err(|e| {
        tracing::error!("run key: mint: {e}");
        ApiError::internal("failed to issue the run key")
    })?;
    Ok(Json(CreateRunKeyResponse { key, expires_in: claims.exp - claims.iat }))
}

/// Whether the sign-in is under `hours` old. No known date is too old.
fn recent_enough(signed_in_at: Option<DateTime<Utc>>, hours: i32, now: DateTime<Utc>) -> bool {
    signed_in_at.is_some_and(|at| now - at < Duration::hours(i64::from(hours)))
}

/// When the key ends: after its lifetime, and never after its parent.
fn ends_at(
    refreshed: bool,
    run_key_hours: i32,
    parent_ends: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    let hours = if refreshed { REFRESHED_LIFETIME_HOURS } else { i64::from(run_key_hours) };
    let end = now + Duration::hours(hours);
    parent_ends.map_or(end, |p| p.min(end))
}

impl From<RunSandbox> for SandboxTier {
    fn from(s: RunSandbox) -> Self {
        match s {
            RunSandbox::Native => Self::Native,
            RunSandbox::Docker => Self::Docker,
        }
    }
}

impl From<RunSystem> for RunOs {
    fn from(s: RunSystem) -> Self {
        match s {
            RunSystem::Linux => Self::Linux,
            RunSystem::Macos => Self::Macos,
            RunSystem::Windows => Self::Windows,
            RunSystem::Freebsd => Self::Freebsd,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    #[test]
    fn a_sign_in_is_recent_until_its_hours_are_up() {
        let ago = |secs| Some(now() - Duration::seconds(secs));
        assert!(recent_enough(ago(24 * 3600 - 1), 24, now()));
        assert!(!recent_enough(ago(24 * 3600), 24, now()));
        assert!(!recent_enough(None, 720, now()), "a login with no date is not recent");
    }

    #[test]
    fn a_key_lives_its_hours_and_never_outlives_its_parent() {
        assert_eq!(ends_at(true, 12, None, now()), now() + Duration::hours(1));
        assert_eq!(ends_at(false, 12, None, now()), now() + Duration::hours(12));
        assert_eq!(ends_at(false, 3, None, now()), now() + Duration::hours(3));
        let parent = now() + Duration::minutes(10);
        assert_eq!(ends_at(false, 12, Some(parent), now()), parent);
        let later = now() + Duration::days(30);
        assert_eq!(ends_at(false, 12, Some(later), now()), now() + Duration::hours(12));
    }
}
