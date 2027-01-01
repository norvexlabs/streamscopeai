//! "No personal keys": in a workspace whose Portal & clients profile sets it,
//! a person makes no gateway key, in the portal or through a manager. `ssai`
//! still makes one for each tool it sets up, which passes only from a run
//! (`requirement` is `enforce` wherever the rule holds).
//!
//! A key made before the rule keeps working until it is revoked; the profile
//! lists those, and revokes them in one action.
//!
//! INVARIANT: a key and the rule never pass each other. [`refuse_personal_key`]
//! holds the workspace and its profile until the key is committed, and a save
//! of the rule waits for that hold: so a key is in the list read after the
//! save, or it is refused.

use axum::extract::{Path, Query};
use axum::{Extension, Json};
use serde::Serialize;
use streamscope_core::config::ProfileKind;
use streamscope_core::ids::{ProfileId, WorkspaceId};
use utoipa::ToSchema;
use uuid::Uuid;

use super::client_access_profiles as client_access;
use super::portal_auth::PortalUser;
use super::workspaces::WorkspaceRole;
use super::{ActionImpact, ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::AuditDiffSink;

/// Who asks for a person's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyMaker {
    /// The person, in the portal.
    Person,
    /// The person's `ssai`, signed in on their machine.
    Ssai,
    /// A manager, for a member.
    Manager,
}

impl KeyMaker {
    /// Who `user` is for a key of their own; `None` for an automation key, whose
    /// account is a service, not a person.
    pub(super) fn of(user: &PortalUser) -> Option<Self> {
        match (user.key_id, &user.cli_login) {
            (Some(_), _) => None,
            (None, Some(_)) => Some(Self::Ssai),
            (None, None) => Some(Self::Person),
        }
    }

    /// Why this key is not given where no personal key is; `None` when it is.
    fn refusal(self, forward_auth: bool) -> Option<&'static str> {
        match (self, forward_auth) {
            (Self::Ssai, false) => None,
            // `vk-` passes the gateway outside a run as well.
            (Self::Ssai, true) => Some(
                "this workspace has no personal API keys, so a provider key of your own cannot be used in it: choose a provider the workspace offers",
            ),
            (Self::Person, _) => Some(
                "this workspace has no personal API keys: run `ssai provision` on your machine, and `ssai` obtains the keys your tools need",
            ),
            (Self::Manager, _) => Some(
                "this workspace has no personal API keys: its members run `ssai provision`, and `ssai` obtains the keys their tools need",
            ),
        }
    }
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("personal keys: {what}: {e}");
        ApiError::internal(what)
    }
}

const CHECK: &str = "failed to check whether the workspace has personal keys";
const LIST: &str = "failed to list the personal keys";
const REVOKE: &str = "failed to revoke the personal keys";

/// Refuse `maker` a key in a workspace with no personal keys. `tx` is the
/// transaction the key is written in, after the CLI sign-in lock and before the
/// key: what this read holds until it ends.
pub(super) async fn refuse_personal_key(
    tx: &mut Scoped,
    workspace_id: Uuid,
    maker: KeyMaker,
    forward_auth: bool,
) -> Result<(), ApiError> {
    // Held, the workspace is given no other profile.
    let role: Option<WorkspaceRole> = sqlx::query_scalar("SELECT role FROM workspaces WHERE id = $1 FOR SHARE")
        .bind(workspace_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed(CHECK))?;
    match role {
        None => return Err(ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound)),
        // The gateway's own, whatever the Default says.
        Some(WorkspaceRole::Agent | WorkspaceRole::Inline) => return Ok(()),
        Some(WorkspaceRole::Default | WorkspaceRole::Standard) => {}
    }
    let Some(profile) = hold_profile(tx, WorkspaceId::new(workspace_id)).await? else {
        return Err(ApiError::conflict(
            "this workspace's profile is being changed: try again",
            ApiErrorCode::ProfileChanged,
        ));
    };
    // A statement of its own: it sees what the lock waited for.
    if !client_access::load_settings(tx, profile).await?.no_personal_keys {
        return Ok(());
    }
    match maker.refusal(forward_auth) {
        None => Ok(()),
        Some(why) => Err(ApiError::forbidden(why).code(ApiErrorCode::NoPersonalKeys)),
    }
}

/// Hold the profile the held workspace is on. Another can be made the Default
/// while this waits, so it is resolved again under the lock, and once more from
/// the start; `None` when it changed both times.
async fn hold_profile(tx: &mut Scoped, workspace_id: WorkspaceId) -> Result<Option<ProfileId>, ApiError> {
    for _ in 0..2 {
        let profile = client_access::profile_of_workspace(tx, workspace_id, ProfileKind::ClientAccess).await?;
        sqlx::query("SELECT 1 FROM profiles WHERE id = $1 FOR SHARE")
            .bind(profile.uuid())
            .execute(&mut *tx)
            .await
            .map_err(failed(CHECK))?;
        if client_access::profile_of_workspace(tx, workspace_id, ProfileKind::ClientAccess).await? == profile {
            return Ok(Some(profile));
        }
    }
    Ok(None)
}

/// A person's key that works outside `ssai`.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct PersonalKey {
    pub id: Uuid,
    pub name: Option<String>,
    pub key_prefix: String,
    pub user_id: Uuid,
    pub email: String,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    /// A `vk-` key, which passes the person's own provider key through. It
    /// works outside the sandbox even at `enforce`.
    pub forward_auth: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The live keys of people (`$1` their workspaces) that `ssai` does not hold:
/// it marks a key with its sign-in when it makes or reuses it, and at each run.
/// A `vk-` key is one whoever made it. A service account's never is.
macro_rules! personal_keys_sql {
    () => {
        "FROM api_keys k \
           JOIN users u ON u.id = k.user_id AND u.auth_source IS DISTINCT FROM 'service' \
           JOIN workspaces w ON w.id = k.workspace_id \
          WHERE k.workspace_id = ANY($1) AND (k.forward_auth OR k.cli_login_chain IS NULL) \
            AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW())"
    };
}

async fn workspace_ids(conn: &mut Scoped, profile_id: ProfileId) -> Result<Vec<Uuid>, ApiError> {
    // `nil` leaves none out.
    let on = client_access::workspaces_on(conn, profile_id, ProfileKind::ClientAccess, WorkspaceId::new(Uuid::nil())).await?;
    Ok(on.into_iter().map(|w| w.id).collect())
}

#[utoipa::path(
    get,
    operation_id = "list_profile_personal_keys",
    path = "/{id}/client-access/personal-keys",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Client-access profile id"), PageQuery),
    responses(
        (status = 200, description = "The keys people hold themselves in the workspaces on this profile, by person", body = OffsetPage<PersonalKey>),
        (status = 404, description = "Profile not found / not a client-access profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// The keys "No personal keys" leaves working until they are revoked: every
/// live `vk-` key of a person, and every other one `ssai` does not hold.
pub async fn list(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<PersonalKey>>, ApiError> {
    let id = ProfileId::new(id);
    let (limit, offset) = page.resolve();
    client_access::ensure_client_access_profile(db.conn(), id).await?;
    let workspaces = workspace_ids(db.conn(), id).await?;
    let rows = sqlx::query_as(concat!(
        "SELECT k.id, k.name, COALESCE(k.key_prefix, LEFT(k.key_hash, 8)) AS key_prefix, k.user_id, u.email, \
                k.workspace_id, w.name AS workspace_name, k.forward_auth, k.created_at, k.last_used_at ",
        personal_keys_sql!(),
        " ORDER BY lower(u.email), k.created_at, k.id LIMIT $2 OFFSET $3"
    ))
    .bind(&workspaces)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed(LIST))?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[utoipa::path(
    post,
    operation_id = "revoke_profile_personal_keys",
    path = "/{id}/client-access/actions/revoke-personal-keys",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Client-access profile id")),
    responses(
        (status = 200, description = "Revoked; `impact.keys_revoked` says how many", body = ActionResponse),
        (status = 404, description = "Profile not found / not a client-access profile", body = ApiErrorResponse),
        (status = 409, description = "The profile lets people make personal keys: a new one could follow at once (`personal_keys_allowed`). Nothing is revoked", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Revoke every key the list names, in every workspace on the profile. Only
/// while "No personal keys" is on, so that none is made meanwhile.
pub async fn revoke_all(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Extension(audit_sink): Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    let id = ProfileId::new(id);
    let mut tx = db.conn().begin().await.map_err(failed(REVOKE))?;
    client_access::lock_for_write(&mut tx, id).await?;
    client_access::ensure_client_access_profile(&mut tx, id).await?;
    if !client_access::load_settings(&mut tx, id).await?.no_personal_keys {
        return Err(ApiError::conflict(
            "people can make personal keys in these workspaces: turn on \"No personal keys\" first",
            ApiErrorCode::PersonalKeysAllowed,
        ));
    }
    let workspaces = workspace_ids(&mut tx, id).await?;
    let revoked: Vec<Uuid> = sqlx::query_scalar(concat!(
        "UPDATE api_keys SET revoked_at = NOW() WHERE id IN (SELECT k.id ",
        personal_keys_sql!(),
        " ORDER BY k.id FOR NO KEY UPDATE OF k) RETURNING id"
    ))
    .bind(&workspaces)
    .fetch_all(&mut *tx)
    .await
    .map_err(failed(REVOKE))?;
    tx.commit().await.map_err(failed(REVOKE))?;
    let count = revoked.len();
    audit_sink.set(serde_json::Value::Null, serde_json::json!({ "revoked_key_ids": revoked }));
    Ok(Json(
        ActionResponse::ok()
            .with_message(if count == 1 { "1 key revoked.".into() } else { format!("{count} keys revoked.") })
            .with_impact(ActionImpact { keys_revoked: Some(count as u64), ..Default::default() }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ssai` obtains a key the gateway takes only from a run, and nobody
    /// anything else.
    #[test]
    fn only_ssai_is_given_a_key_and_never_one_that_passes_outside_a_run() {
        for (maker, forward_auth, given) in [
            (KeyMaker::Ssai, false, true),
            (KeyMaker::Ssai, true, false),
            (KeyMaker::Person, false, false),
            (KeyMaker::Person, true, false),
            (KeyMaker::Manager, false, false),
            (KeyMaker::Manager, true, false),
        ] {
            assert_eq!(maker.refusal(forward_auth).is_none(), given, "{maker:?} forward_auth={forward_auth}");
        }
    }

    /// Every file that writes a gateway key, with how many times it does, and
    /// whether that key can be a person's: one that can calls
    /// [`refuse_personal_key`] in the same file. A new writer is classified here.
    /// One that names the CLI sign-in it was made under takes the lock of that sign-in.
    #[test]
    fn every_writer_of_a_key_is_known_and_a_persons_is_checked() {
        // An administrator's own act (`keys.rs`) is not refused; the console
        // warns there.
        let known = [
            ("agent/mod.rs", 1, false),
            ("inline_ai.rs", 1, false),
            ("routes/keys.rs", 1, false),
            ("routes/portal.rs", 1, true),
            ("routes/portal_manager.rs", 1, true),
            ("routes/quickstart.rs", 1, true),
            ("routes/service_accounts.rs", 2, false),
        ];
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        let mut dirs = vec![src.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).expect("the source tree") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("routes/personal_keys.rs") {
                    let text = std::fs::read_to_string(&path).expect("a source file");
                    let writes = text.matches("INSERT INTO api_keys").count();
                    if writes > 0 {
                        assert_eq!(
                            text.contains("minted_by, cli_login_chain"),
                            text.contains(".lock(super::cli_oauth::LiveLogin("),
                            "{path:?}: a key that names its CLI sign-in is written under LiveLogin"
                        );
                        let name = path.strip_prefix(&src).expect("under src").to_string_lossy().replace('\\', "/");
                        found.push((name, writes, text.contains("refuse_personal_key(")));
                    }
                }
            }
        }
        found.sort();
        let found: Vec<_> = found.iter().map(|(n, w, c)| (n.as_str(), *w, *c)).collect();
        assert_eq!(found, known);
    }
}
