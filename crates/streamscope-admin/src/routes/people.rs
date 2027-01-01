//! People: one row for each address, with the two accounts it can have — a
//! console account (`admin_accounts`) and a gateway user (`users`).
//!
//! A save is one transaction over both: what is refused leaves the person as
//! they were. Each account is changed by the function its own route uses
//! ([`super::users`], [`super::admin_auth`]), so a rule holds whichever way a
//! change comes in. Service accounts are no people: they are neither listed nor
//! found here.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::admin_auth::{self, admin_account_columns, AdminAccountChange, AdminAccountResponse};
use super::users::{self, sso_linked_sql, UserChange, UserResponse, WorkspaceMembershipInfo};
use super::first_access;
use super::workspaces::MemberRole;
use super::{ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::authz::AdminRole;
use crate::db::tenant::{AdminTenantCtx, Scoped, TenantConn, TenantId};
use crate::middleware::{AuditDiffSink, DryRun};
use crate::AdminState;
use streamscope_core::ids::{UserId, WorkspaceId};

/// A person's console account.
#[derive(Serialize, ToSchema)]
pub struct PersonConsole {
    pub id: Uuid,
    pub role: ConsoleRole,
    pub is_active: bool,
    /// Whether single sign-on has linked the account to one person.
    pub sso_linked: bool,
}

/// A person's gateway account: the portal, keys and workspaces.
#[derive(Serialize, ToSchema)]
pub struct PersonGateway {
    pub id: Uuid,
    pub is_active: bool,
    /// Whether single sign-on has linked the account to one person.
    pub sso_linked: bool,
    pub workspaces: Vec<WorkspaceMembershipInfo>,
}

/// One person, and the accounts they have: at least one.
#[derive(Serialize, ToSchema)]
pub struct Person {
    pub email: String,
    pub display_name: Option<String>,
    pub console: Option<PersonConsole>,
    pub gateway: Option<PersonGateway>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleRole {
    Admin,
    ReadOnly,
}

impl From<ConsoleRole> for AdminRole {
    fn from(role: ConsoleRole) -> Self {
        match role {
            ConsoleRole::Admin => AdminRole::Admin,
            ConsoleRole::ReadOnly => AdminRole::ReadOnly,
        }
    }
}

impl From<AdminRole> for ConsoleRole {
    fn from(role: AdminRole) -> Self {
        match role {
            AdminRole::Admin => ConsoleRole::Admin,
            AdminRole::ReadOnly => ConsoleRole::ReadOnly,
        }
    }
}

/// The console account wanted. A field left out is unchanged, or the default of
/// a new account.
#[derive(Debug, Clone, Copy, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsoleAccess {
    /// `admin` for a new account. Not used on the platform tenant, where every
    /// account is a super-admin.
    pub role: Option<ConsoleRole>,
    pub is_active: Option<bool>,
}

/// The gateway account wanted. A field left out is unchanged.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GatewayAccess {
    pub is_active: Option<bool>,
    /// The workspaces a new account joins, as a member. Left out: none, and the
    /// person can use no model until a workspace has them. Refused for an account
    /// the person already has: its workspaces are changed in each workspace.
    #[serde(default)]
    pub workspace_ids: Vec<Uuid>,
}

/// `POST /api/v1/admin/people`: at least one of the two accounts.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreatePersonRequest {
    pub email: String,
    pub display_name: Option<String>,
    /// One password for both accounts.
    pub password: Option<String>,
    pub console: Option<ConsoleAccess>,
    pub gateway: Option<GatewayAccess>,
}

/// `PATCH /api/v1/admin/people/{id}`: an absent field is unchanged.
#[derive(Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdatePersonRequest {
    pub email: Option<String>,
    /// `null` clears it.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<String>)]
    pub display_name: Option<Option<String>>,
    /// A new password for both accounts; it ends every sign-in of the person.
    pub password: Option<String>,
    /// Gives the account or changes it; `null` deletes it.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<ConsoleAccess>)]
    pub console: Option<Option<ConsoleAccess>>,
    /// Gives the account or changes it; `null` deletes it, and revokes its keys.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<GatewayAccess>)]
    pub gateway: Option<Option<GatewayAccess>>,
    /// End every sign-in of the person, before the rest is saved. Keys stay.
    #[serde(default)]
    pub sign_out: bool,
}

/// What a save takes away.
#[derive(Default, Serialize, ToSchema)]
pub struct PersonRemoval {
    pub console: bool,
    pub gateway: bool,
    /// The keys it revokes.
    pub keys: i64,
    /// The MCP and CLI sign-ins it ends.
    pub sign_ins: i64,
    /// The connected apps that bring a deleted person back with a new account.
    pub returned_by_apps: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct PersonResponse {
    /// Nothing was changed: `person` is as they are, `removed` what a save would do.
    pub dry_run: bool,
    /// `null` once neither account is left.
    pub person: Option<Person>,
    pub removed: PersonRemoval,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PeopleQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// Only those whose address or name holds this text.
    pub q: Option<String>,
}

fn failed(e: sqlx::Error) -> ApiError {
    tracing::error!("people: {e}");
    super::db_read_error(&e, "person could not be read or saved")
}

#[utoipa::path(
    get,
    path = "/people",
    tag = "People",
    params(PeopleQuery),
    responses(
        (status = 200, description = "People by address, each with both accounts", body = OffsetPage<Person>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 503, description = "The database could not be reached", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_people(
    mut db: TenantConn,
    Query(query): Query<PeopleQuery>,
) -> Result<Json<OffsetPage<Person>>, ApiError> {
    let (limit, offset) = PageQuery { limit: query.limit, offset: query.offset }.resolve();
    let tenant_id = db.tenant_id();
    let found: Vec<Accounts> = sqlx::query_as(
        "SELECT a.id AS console_id, u.id AS gateway_id \
         FROM (SELECT id, email, display_name FROM admin_accounts WHERE tenant_id = $1) a \
         FULL OUTER JOIN (SELECT id, email, display_name FROM users \
                          WHERE tenant_id = $1 AND auth_source IS DISTINCT FROM 'service') u ON u.email = a.email \
         WHERE $2::text IS NULL OR COALESCE(a.email, u.email) ILIKE $2 OR u.display_name ILIKE $2 OR a.display_name ILIKE $2 \
         ORDER BY COALESCE(a.email, u.email) LIMIT $3 OFFSET $4",
    )
    .bind(tenant_id.as_uuid())
    .bind(crate::sql_pattern::search_pattern(query.q.as_deref()))
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed)?;
    let people = read_people(db.conn(), tenant_id, &found).await?;
    Ok(Json(OffsetPage::from_overfetched(people, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/people",
    tag = "People",
    request_body = CreatePersonRequest,
    responses(
        (status = 201, description = "The person, with the accounts asked for", body = PersonResponse),
        (status = 400, description = "No account asked for, or not an address", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "A gateway account on the platform tenant", body = ApiErrorResponse),
        (status = 404, description = "A workspace to join is not there (`workspace_not_found`)", body = ApiErrorResponse),
        (status = 409, description = "The address already has an account asked for: `account_email_taken` (console) or `user_email_taken` (gateway)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Add a person. One who has the other account already keeps it, with its
/// password unless a new one is given.
pub async fn create_person(
    State(state): State<Arc<AdminState>>,
    axum::Extension(ctx): axum::Extension<AdminTenantCtx>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    mut db: TenantConn,
    Json(body): Json<CreatePersonRequest>,
) -> Result<(StatusCode, Json<PersonResponse>), ApiError> {
    if body.console.is_none() && body.gateway.is_none() {
        return Err(ApiError::bad_request("ask for a console account, a gateway account, or both").code(ApiErrorCode::ValidationFailed));
    }
    let email = super::normalize_email(&body.email);
    super::require_address(&email)?;
    let hash = match password_of(body.password.as_deref()) {
        Some(password) => {
            let (again, hash) = db.released_for(&state.db, admin_auth::hash_password(password)).await?;
            db = again;
            Some(hash?)
        }
        None => None,
    };
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    admin_auth::lock_tenant_admins(&mut tx, tenant_id).await?;
    let before = by_address(&mut tx, tenant_id, &email).await?;
    if let Some(person) = &before {
        if body.console.is_some() && person.console.is_some() {
            return Err(ApiError::conflict("this address already has a console account", ApiErrorCode::AccountEmailTaken));
        }
        if body.gateway.is_some() && person.gateway.is_some() {
            return Err(ApiError::conflict("this address already has a gateway account", ApiErrorCode::UserEmailTaken));
        }
    }
    let name = name_of(body.display_name);
    let wanted = Wanted {
        email: None,
        display_name: name.is_some().then_some(name),
        hash,
        console: body.console.map(Some),
        gateway: body.gateway.map(Some),
        sign_out: false,
    };
    let (accounts, removed) = save(&mut tx, &ctx, tenant_id, &email, before.as_ref(), wanted).await?;
    let person = read_people(&mut tx, tenant_id, &[accounts]).await?.pop();
    tx.commit().await.map_err(failed)?;
    audit_sink.record(before.as_ref(), person.as_ref());
    Ok((StatusCode::CREATED, Json(PersonResponse { dry_run: false, person, removed })))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[expect(dead_code, reason = "read by the DryRun extractor; declared for the API description")]
pub struct UpdatePersonQuery {
    /// Say what the save would take away, and change nothing.
    pub dry_run: Option<bool>,
}

#[utoipa::path(
    patch,
    path = "/people/{id}",
    tag = "People",
    params(("id" = Uuid, Path, description = "The id of either account of the person"), UpdatePersonQuery),
    request_body = UpdatePersonRequest,
    responses(
        (status = 200, description = "The person as they are now, or what a dry run would remove", body = PersonResponse),
        (status = 400, description = "Not an address, your own console account deleted, the last active admin, or workspaces for a gateway account the person already has", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "A gateway account on the platform tenant", body = ApiErrorResponse),
        (status = 404, description = "No person has this account, or a workspace to join is not there (`workspace_not_found`)", body = ApiErrorResponse),
        (status = 409, description = "The address is another person's: `account_email_taken` or `user_email_taken`", body = ApiErrorResponse),
        (status = 503, description = "The database could not be reached", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Save a person: address, name, password and both accounts, all or nothing.
pub async fn update_person(
    // First: a preview is marked before any other extractor can refuse it.
    DryRun(dry_run): DryRun,
    State(state): State<Arc<AdminState>>,
    axum::Extension(ctx): axum::Extension<AdminTenantCtx>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdatePersonRequest>,
) -> Result<Json<PersonResponse>, ApiError> {
    let email = body.email.as_deref().map(super::normalize_email);
    if let Some(email) = &email {
        super::require_address(email)?;
    }
    let hash = match password_of(body.password.as_deref()).filter(|_| !dry_run) {
        Some(password) => {
            let (again, hash) = db.released_for(&state.db, admin_auth::hash_password(password)).await?;
            db = again;
            Some(hash?)
        }
        None => None,
    };
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    // Before the person is read: an address changes only under it, so both
    // accounts found below are one person's until the end.
    admin_auth::lock_tenant_admins(&mut tx, tenant_id).await?;
    let address: Option<String> = sqlx::query_scalar(
        "SELECT email FROM admin_accounts WHERE tenant_id = $1 AND id = $2 \
         UNION ALL SELECT email FROM users WHERE tenant_id = $1 AND id = $2 AND auth_source IS DISTINCT FROM 'service'",
    )
    .bind(tenant_id.as_uuid())
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?;
    let not_found = || ApiError::not_found("person not found", ApiErrorCode::AccountNotFound);
    let address = address.ok_or_else(not_found)?;
    let before = by_address(&mut tx, tenant_id, &address).await?.ok_or_else(not_found)?;
    let wanted = Wanted {
        email: email.filter(|email| *email != address),
        display_name: body.display_name.map(name_of),
        hash,
        console: body.console,
        gateway: body.gateway,
        sign_out: body.sign_out,
    };
    if dry_run {
        let removed = removal(&mut tx, tenant_id, Some(&before), &wanted).await?;
        return Ok(Json(PersonResponse { dry_run, person: Some(before), removed }));
    }
    let (accounts, removed) = save(&mut tx, &ctx, tenant_id, &address, Some(&before), wanted).await?;
    let person = read_people(&mut tx, tenant_id, &[accounts]).await?.pop();
    tx.commit().await.map_err(failed)?;
    audit_sink.record(Some(&before), person.as_ref());
    Ok(Json(PersonResponse { dry_run, person, removed }))
}

/// The two accounts of one person, by id.
#[derive(Clone, Copy, sqlx::FromRow)]
struct Accounts {
    console_id: Option<Uuid>,
    gateway_id: Option<Uuid>,
}

/// A save, read and checked.
struct Wanted {
    /// Another address than the one they have.
    email: Option<String>,
    display_name: Option<Option<String>>,
    hash: Option<String>,
    console: Option<Option<ConsoleAccess>>,
    gateway: Option<Option<GatewayAccess>>,
    sign_out: bool,
}

/// Makes the person at `address` what is `wanted`. The caller holds the tenant's
/// admin rows ([`admin_auth::lock_tenant_admins`]) and commits.
///
/// The order is the invariant: sign-ins end first, so that none opened before
/// works beside a re-enabled account; an account is given at the address the
/// other one has, and takes its password; name and address are written while both
/// accounts exist, as each write moves the pair; accounts are deleted after that;
/// the new password comes last, on whatever is left.
async fn save(
    tx: &mut Scoped,
    ctx: &AdminTenantCtx,
    tenant_id: TenantId,
    address: &str,
    before: Option<&Person>,
    wanted: Wanted,
) -> Result<(Accounts, PersonRemoval), ApiError> {
    if matches!(wanted.gateway, Some(Some(_))) && tenant_id == TenantId::SYSTEM {
        return Err(ApiError::forbidden("the platform (SYSTEM) tenant has no gateway users").code(ApiErrorCode::SystemTenantForbidden));
    }
    let joins = match &wanted.gateway {
        Some(Some(access)) => joined(access, before)?,
        _ => Vec::new(),
    };
    let mut removed = removal(tx, tenant_id, before, &wanted).await?;
    let mut accounts = Accounts {
        console_id: before.and_then(|p| p.console.as_ref()).map(|c| c.id),
        gateway_id: before.and_then(|p| p.gateway.as_ref()).map(|g| g.id),
    };
    if wanted.sign_out {
        admin_auth::end_sign_ins(tx, tenant_id, address).await?;
    }

    let inherited = admin_auth::existing_password_hash_for_email(tx, tenant_id, address).await?;
    let name = match &wanted.display_name {
        Some(name) => name.clone(),
        None => before.and_then(|p| p.display_name.clone()),
    };
    if let (None, Some(Some(access))) = (accounts.console_id, wanted.console) {
        let role = access.role.map_or(AdminRole::Admin, AdminRole::from);
        let made = admin_auth::insert_admin_account(tx, tenant_id, address, name.as_deref(), inherited.as_deref(), role).await?;
        accounts.console_id = Some(made.id);
    }
    if let (None, Some(Some(_))) = (accounts.gateway_id, &wanted.gateway) {
        let made = users::insert_user(tx, tenant_id, address, name.as_deref(), inherited.as_deref()).await?;
        accounts.gateway_id = Some(made.id);
        first_access::require_workspaces(tx, tenant_id, &joins).await?;
        for workspace in joins {
            first_access::join_workspace(tx, tenant_id, WorkspaceId::new(workspace), UserId::new(made.id), MemberRole::Member).await?;
        }
    }

    let mut user = UserChange { is_active: wanted.gateway.flatten().and_then(|g| g.is_active), ..Default::default() };
    let console = wanted.console.flatten().unwrap_or_default();
    let mut admin = AdminAccountChange { is_active: console.is_active, role: console.role.map(AdminRole::from), ..Default::default() };
    // One account carries the address and the name: its write moves the other's.
    let (email, display_name) = (wanted.email.clone(), wanted.display_name);
    if accounts.gateway_id.is_some() {
        (user.email, user.display_name) = (email, display_name);
    } else {
        (admin.email, admin.display_name) = (email, display_name);
    }
    if let Some(id) = accounts.gateway_id
        && (user.email.is_some() || user.display_name.is_some() || user.is_active.is_some())
    {
        users::change_user(tx, tenant_id, id, &user).await?;
    }
    if let Some(id) = accounts.console_id
        && (admin.email.is_some() || admin.display_name.is_some() || admin.is_active.is_some() || admin.role.is_some())
    {
        admin_auth::change_admin_account(tx, tenant_id, id, &admin).await?;
    }

    if removed.console && let Some(id) = accounts.console_id.take() {
        admin_auth::remove_admin_account(tx, tenant_id, id, ctx).await?;
    }
    if removed.gateway && let Some(id) = accounts.gateway_id.take() {
        removed.keys = users::remove_user(tx, id).await?;
    }
    if let Some(hash) = &wanted.hash {
        admin_auth::sync_password_for_email(tx, tenant_id, wanted.email.as_deref().unwrap_or(address), hash).await?;
    }
    Ok((accounts, removed))
}

/// What `wanted` takes away from the person.
async fn removal(tx: &mut Scoped, tenant_id: TenantId, before: Option<&Person>, wanted: &Wanted) -> Result<PersonRemoval, ApiError> {
    let gateway = before.and_then(|p| p.gateway.as_ref()).filter(|_| matches!(wanted.gateway, Some(None)));
    let mut removed = PersonRemoval {
        console: matches!(wanted.console, Some(None)) && before.is_some_and(|p| p.console.is_some()),
        gateway: gateway.is_some(),
        ..Default::default()
    };
    if let Some(gateway) = gateway {
        removed.keys = super::key_lifecycle::count_keys_for_user(tx, gateway.id).await.map_err(failed)?.affected_keys;
        removed.sign_ins = users::count_sign_ins(tx, gateway.id).await?;
        removed.returned_by_apps = sqlx::query_scalar(
            "SELECT name FROM oidc_apps WHERE tenant_id = $1 AND enabled AND mode = 'each_user' AND add_people ORDER BY name",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(failed)?;
    }
    Ok(removed)
}

/// The workspaces a new gateway account joins, each once.
fn joined(access: &GatewayAccess, before: Option<&Person>) -> Result<Vec<Uuid>, ApiError> {
    if !access.workspace_ids.is_empty() && before.is_some_and(|p| p.gateway.is_some()) {
        return Err(ApiError::bad_request("this person already has a gateway account: change their workspaces in each workspace")
            .code(ApiErrorCode::ValidationFailed));
    }
    let mut ids = access.workspace_ids.clone();
    ids.sort();
    ids.dedup();
    Ok(ids)
}

fn password_of(password: Option<&str>) -> Option<&str> {
    password.filter(|p| !p.is_empty())
}

/// A name of spaces is none.
fn name_of(name: Option<String>) -> Option<String> {
    name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty())
}

/// The person at `address`, if it has an account.
async fn by_address(tx: &mut Scoped, tenant_id: TenantId, address: &str) -> Result<Option<Person>, ApiError> {
    let accounts: Accounts = sqlx::query_as(
        "SELECT (SELECT id FROM admin_accounts WHERE tenant_id = $1 AND email = $2) AS console_id, \
                (SELECT id FROM users WHERE tenant_id = $1 AND email = $2 AND auth_source IS DISTINCT FROM 'service') AS gateway_id",
    )
    .bind(tenant_id.as_uuid())
    .bind(address)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed)?;
    Ok(read_people(tx, tenant_id, &[accounts]).await?.pop())
}

/// The people whose accounts these are, in the same order; one with no account
/// left is left out.
async fn read_people(conn: &mut Scoped, tenant_id: TenantId, of: &[Accounts]) -> Result<Vec<Person>, ApiError> {
    let consoles: Vec<Uuid> = of.iter().filter_map(|a| a.console_id).collect();
    let gateways: Vec<Uuid> = of.iter().filter_map(|a| a.gateway_id).collect();
    let mut admins: Vec<AdminAccountResponse> = sqlx::query_as(concat!(
        "SELECT ", admin_account_columns!(), " FROM admin_accounts WHERE tenant_id = $1 AND id = ANY($2)"
    ))
    .bind(tenant_id.as_uuid())
    .bind(&consoles)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed)?;
    let mut rows: Vec<UserResponse> = sqlx::query_as(concat!(
        "SELECT id, email, display_name, tenant_id, is_active, created_at, ", sso_linked_sql!(),
        " FROM users WHERE tenant_id = $1 AND id = ANY($2)"
    ))
    .bind(tenant_id.as_uuid())
    .bind(&gateways)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed)?;
    users::with_memberships(conn, tenant_id, &mut rows).await?;

    let people = of.iter().filter_map(|accounts| {
        let admin = admins.iter().position(|a| Some(a.id) == accounts.console_id).map(|i| admins.swap_remove(i));
        let user = rows.iter().position(|u| Some(u.id) == accounts.gateway_id).map(|i| rows.swap_remove(i));
        let email = user.as_ref().map(|u| &u.email).or(admin.as_ref().map(|a| &a.email))?.clone();
        let named = |name: Option<&String>| name.filter(|n| !n.is_empty()).cloned();
        Some(Person {
            email,
            display_name: named(user.as_ref().and_then(|u| u.display_name.as_ref()))
                .or_else(|| named(admin.as_ref().and_then(|a| a.display_name.as_ref()))),
            console: admin.map(|a| PersonConsole {
                id: a.id,
                role: AdminRole::parse(&a.role).into(),
                is_active: a.is_active,
                sso_linked: a.sso_linked,
            }),
            gateway: user.map(|u| PersonGateway { id: u.id, is_active: u.is_active, sso_linked: u.sso_linked, workspaces: u.workspaces }),
        })
    });
    Ok(people.collect())
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_people, create_person))
        .routes(routes!(update_person))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(gateway: bool) -> Person {
        Person {
            email: "dana@example.com".into(),
            display_name: None,
            console: None,
            gateway: gateway.then(|| PersonGateway { id: Uuid::from_u128(9), is_active: true, sso_linked: false, workspaces: Vec::new() }),
        }
    }

    fn joining(ids: &[u128]) -> GatewayAccess {
        GatewayAccess { is_active: None, workspace_ids: ids.iter().copied().map(Uuid::from_u128).collect() }
    }

    #[test]
    fn a_new_account_joins_what_was_asked_and_nothing_else() {
        assert_eq!(joined(&joining(&[2, 1, 2]), None).unwrap(), [1, 2].map(Uuid::from_u128));
        assert_eq!(joined(&joining(&[1]), Some(&person(false))).unwrap(), [Uuid::from_u128(1)]);
        let silent: GatewayAccess = serde_json::from_str("{}").unwrap();
        assert!(joined(&silent, None).unwrap().is_empty(), "nobody joins a workspace unasked");
    }

    #[test]
    fn an_account_they_have_joins_nothing_here() {
        assert!(joined(&joining(&[1]), Some(&person(true))).is_err());
        assert!(joined(&joining(&[]), Some(&person(true))).unwrap().is_empty(), "a save that names none goes on");
    }
}
