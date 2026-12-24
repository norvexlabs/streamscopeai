//! Access requests: what a developer asks their administrator for from the
//! terminal (`ssai request`), and the administrator's answer.
//!
//! A request changes nothing by itself. An approval writes what was asked
//! through the paths the console writes it by — a destination list, a preset
//! of the workspace's Portal & clients profile — in the transaction that
//! closes the request, so the two never differ.
//!
//! A request is a person's: an automation key asks for nothing and reads none.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use streamscope_client_templates::destination::{Destination, DestinationSet, Mode, Reach};
use streamscope_client_templates::trust::behind_cmd;
use streamscope_core::config::ProfileKind;
use streamscope_core::mcp::local_server::{LocalLaunch, is_display_text};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::portal_auth::PortalUser;
use super::skills_mcp_profiles::{Approval, OfOneName, approve_in};
use super::portal_manager::{MemberOf, require_workspace_member};
use super::{client_access_profiles, destination_lists};
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage};
use crate::AdminState;
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::AuditDiffSink;
use crate::notifications::{notify_rollup, NewNotification, NotificationKind};

/// The most requests one person has waiting.
const MAX_OPEN: i64 = 20;
/// The most requests one person makes in 24 hours, withdrawn ones included.
const MAX_PER_DAY: i64 = 50;
/// The most destinations one request names.
const MAX_ENTRIES: usize = 50;
/// The most answers told at once, the rest the next time; and the most marked
/// as seen in one call, a page of the list at least.
const MAX_TOLD: i64 = 20;
const MAX_MARKED: usize = 200;
/// The longest reason, and the longest answer.
const MAX_TEXT_CHARS: usize = 500;

/// Where a request stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestStatus {
    Open,
    Approved,
    Declined,
    /// Taken back by the person who asked.
    Withdrawn,
}

impl AccessRequestStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Approved => "approved",
            Self::Declined => "declined",
            Self::Withdrawn => "withdrawn",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::Open, Self::Approved, Self::Declined, Self::Withdrawn].into_iter().find(|v| v.as_str() == s)
    }
}

/// What is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccessRequestContent {
    /// Destinations the sandbox does not reach.
    Network {
        /// In the destination-list syntax (`git.corp.example:443`).
        entries: Vec<String>,
        /// The network profile of the run they were refused in, where the
        /// developer's CLI knows it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_profile: Option<String>,
    },
    /// A skill found on the developer's machine. Its files came with the
    /// request, and are what an administrator reviews.
    Skill {
        name: String,
        /// Names its exact content.
        hash: String,
        description: String,
        file_count: i32,
        has_scripts: bool,
    },
    /// A local MCP server: how it starts, never the value of a variable.
    LocalServer { name: String, launch: LocalLaunch },
    /// A kind this version does not know: a later one stored it, before a
    /// return to this one. Listed like any other,
    /// never stored by this version.
    #[serde(other)]
    Other,
}

/// What is asked for, as it is sent. A skill is sent as a file, to its own
/// route ([`request_skill`]).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AskedFor {
    Network {
        /// In the destination-list syntax (`git.corp.example:443`).
        entries: Vec<String>,
        /// The network profile of the run they were refused in, where the
        /// developer's CLI knows it.
        #[serde(default)]
        network_profile: Option<String>,
    },
    LocalServer {
        /// What the developer's configuration calls it.
        name: String,
        /// The command and its arguments, and the names of its variables: a
        /// value is refused.
        launch: LocalLaunch,
    },
}

/// What is asked for, checked: its stored form, and the key that says two
/// requests ask the same.
#[derive(Debug)]
struct Asked {
    content: AccessRequestContent,
    key: String,
    /// A skill's files, to store with the request.
    skill: Option<super::skills::Checked>,
}

impl AccessRequestContent {
    fn kind(&self) -> &'static str {
        match self {
            Self::Network { .. } => "network",
            Self::Skill { .. } => "skill",
            Self::LocalServer { .. } => "local_server",
            Self::Other => "other",
        }
    }
}

impl AccessRequestContent {
    /// The kind of profile an answer changes.
    fn profile_kind(&self) -> Result<ProfileKind, ApiError> {
        match self {
            Self::Network { .. } => Ok(ProfileKind::ClientAccess),
            Self::Skill { .. } | Self::LocalServer { .. } => Ok(ProfileKind::SkillsMcp),
            Self::Other => Err(unknown_kind()),
        }
    }
}

fn unknown_kind() -> ApiError {
    ApiError::bad_request("this request was made with a newer version of the gateway: update the gateway to review it")
        .code(ApiErrorCode::AccessRequestInvalid)
}

impl From<super::skills::Checked> for Asked {
    fn from(skill: super::skills::Checked) -> Self {
        let content = AccessRequestContent::Skill {
            name: skill.header.name.clone(),
            hash: skill.hash.clone(),
            description: super::mcp_local::one_line(&skill.header.description, 1024),
            file_count: skill.file_count,
            has_scripts: skill.has_scripts,
        };
        Asked { content, key: format!("{}\n{}", skill.header.name, skill.hash), skill: Some(skill) }
    }
}

impl AskedFor {
    /// The content checked and in its stored form, with the key that says two
    /// requests ask the same: the same destinations in any order, whatever run
    /// they come from.
    fn checked(self) -> Result<Asked, ApiError> {
        let invalid = |m: String| ApiError::bad_request(m).code(ApiErrorCode::AccessRequestInvalid);
        match self {
            Self::Network { entries, network_profile } => {
                if entries.is_empty() || entries.len() > MAX_ENTRIES {
                    return Err(invalid(format!("name 1 to {MAX_ENTRIES} destinations")));
                }
                let entries = destination_lists::canonical_entries(&entries)?;
                for entry in &entries {
                    if Destination::parse(entry).is_ok_and(|d| d.reach() == Reach::Metadata) {
                        return Err(invalid(format!("'{entry}' is the cloud metadata address: no sandbox ever reaches it")));
                    }
                }
                if network_profile.as_deref().is_some_and(|p| p.chars().count() > 100 || !is_display_text(p)) {
                    return Err(invalid("network_profile is not a profile's name".into()));
                }
                let mut sorted = entries.clone();
                sorted.sort_unstable();
                let content = AccessRequestContent::Network { entries, network_profile };
                Ok(Asked { content, key: sorted.join("\n"), skill: None })
            }
            Self::LocalServer { name, launch } => {
                let name = name.trim().to_string();
                if name.is_empty() || name.chars().count() > 100 || !is_display_text(&name) {
                    return Err(invalid("the server's name is one line of 1 to 100 characters".into()));
                }
                launch.validate().map_err(|e| invalid(e.to_string()))?;
                if let Some(env) = launch.env.iter().find(|e| e.value.is_some()) {
                    return Err(invalid(format!("send the name of {} without its value", env.name)));
                }
                let key = serde_json::json!([launch.command, launch.args, variable_names(&launch)]).to_string();
                Ok(Asked { content: AccessRequestContent::LocalServer { name, launch }, key, skill: None })
            }
        }
    }
}

/// A request, as the person who made it sees it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AccessRequest {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub content: AccessRequestContent,
    pub reason: String,
    pub status: AccessRequestStatus,
    /// The administrator's line, with their decision. Empty when there is none.
    pub answer: String,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    /// It is answered, and the person who asked was not shown the answer yet.
    pub unseen: bool,
}

/// What `ssai run` and `ssai sync` tell the caller about their own requests
/// for one workspace.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OwnRequests {
    /// The answers the caller was not shown yet, the first one given first.
    pub answers: Vec<AccessRequest>,
}

/// The answers the caller was shown.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct MarkAnswersSeen {
    /// Requests of the caller's own; any other id is passed over.
    pub ids: Vec<Uuid>,
}

/// A request in the administrator's list.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AdminAccessRequest {
    #[serde(flatten)]
    pub request: AccessRequest,
    pub user_id: Uuid,
    pub user_email: String,
    /// How many other people have the same request open, in any workspace.
    pub also_asked: i64,
}

/// One destination asked for, and what the workspace does with it today.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RequestedDestination {
    pub entry: String,
    pub reach: Reach,
    /// The workspace's profile allows it already: the run used another network
    /// profile, or a developer asks for what they have.
    pub already_allowed: bool,
    /// The attached lists that block it. Allowing it does not undo a block:
    /// the entry has to leave these.
    pub blocked_by: Vec<String>,
}

/// A workspace an answer reaches.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct ReachedWorkspace {
    pub id: Uuid,
    pub name: String,
}

/// What an administrator needs to decide on, by what is asked for.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccessRequestReview {
    Network { destinations: Vec<RequestedDestination> },
    Skill {
        /// The version to review. Absent once its files are gone.
        version_id: Option<Uuid>,
        /// The version of this name the profile approves now.
        approved_version_id: Option<Uuid>,
        /// The skill of this name the profile approves now comes from there,
        /// another place: approving this one takes its place.
        replaces_source: Option<String>,
        /// The profile installs the skill of this name for everyone now.
        installed: bool,
        /// A block names it: approving it does not undo that.
        blocked: bool,
    },
    LocalServer {
        command_line: String,
        /// The local MCP server that already starts this way.
        server_id: Option<Uuid>,
        /// That server is switched off for the whole organisation: approving
        /// it does not switch it on.
        switched_off: bool,
        /// The profile installs that server for everyone now.
        installed: bool,
        /// A block names it: approving it does not undo that.
        blocked: bool,
        /// The name it gets in the client's configuration, when it is new.
        slug: String,
    },
}

/// One request, with what is needed to decide on it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AccessRequestDetail {
    #[serde(flatten)]
    pub request: AdminAccessRequest,
    /// The profile an answer changes.
    pub profile_id: Uuid,
    pub profile_name: String,
    /// The other workspaces on that profile: an answer reaches them too.
    pub other_workspaces: Vec<ReachedWorkspace>,
    pub review: AccessRequestReview,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateAccessRequest {
    /// The workspace it is for: the caller is a member of it.
    pub workspace_id: Uuid,
    pub content: AskedFor,
    /// Why, in one line. Required for the network.
    #[serde(default)]
    pub reason: String,
}

/// What an approval of a network request does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NetworkApproval {
    /// Allowed for every developer of the workspace's Portal & clients
    /// profile, in a list of that profile's own.
    Workspace {},
    /// A network profile the developers may choose, on top of the workspace's.
    Preset { name: String },
    /// Added to an existing destination list, for everything that uses it.
    List { list_id: Uuid },
}

/// What an approval does, by what was asked for: one of another kind is refused.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccessApproval {
    Network { how: NetworkApproval },
    /// That exact version, in the workspace's skills and local MCP profile.
    Skill {
        /// Written on every developer's machine; otherwise each chooses it.
        /// Left out: as the profile has it now, and not installed when it is new.
        #[serde(default)]
        installed: Option<bool>,
    },
    /// The server is added to the organisation's local MCP servers when none
    /// starts this way, and approved in the profile.
    LocalServer {
        /// As for a skill.
        #[serde(default)]
        installed: Option<bool>,
    },
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ApproveAccessRequest {
    pub approval: AccessApproval,
    /// The profile the review showed (`profile_id` of the request). When the
    /// workspace is on another one by now, nothing is written: the approval
    /// would reach workspaces nobody reviewed.
    pub profile_id: Uuid,
    /// A line the developer reads.
    #[serde(default)]
    pub answer: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct DeclineAccessRequest {
    /// A line the developer reads.
    #[serde(default)]
    pub answer: String,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AccessRequestQuery {
    /// Only the requests in this state.
    pub status: Option<AccessRequestStatus>,
    /// Maximum number of items to return. Default 50.
    pub limit: Option<i64>,
    /// Number of items to skip from the beginning. Default 0.
    pub offset: Option<i64>,
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("access requests: {what}: {e}");
        ApiError::internal(what)
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("access request not found", ApiErrorCode::AccessRequestNotFound)
}

fn already_decided() -> ApiError {
    ApiError::conflict("this request is not open any more", ApiErrorCode::AccessRequestDecided)
}

/// A person's line of text: shown as it is stored, never empty when `required`.
fn line(text: &str, what: &'static str, required: bool) -> Result<String, ApiError> {
    let text = text.trim();
    if (required && text.is_empty()) || text.chars().count() > MAX_TEXT_CHARS || !is_display_text(text) {
        let least = if required { "1" } else { "0" };
        return Err(ApiError::bad_request(format!("{what} is one line of {least} to {MAX_TEXT_CHARS} characters"))
            .code(ApiErrorCode::AccessRequestInvalid));
    }
    Ok(text.to_string())
}

/// Refuse an automation key: a request is a person's, and a run's key would
/// let the agent ask for itself.
fn person(user: &PortalUser) -> Result<(), ApiError> {
    if user.key_id.is_some() {
        return Err(ApiError::forbidden("an automation key cannot ask for access: sign in as a person")
            .code(ApiErrorCode::AccessRequestNeedsPerson));
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    workspace_id: Uuid,
    workspace_name: String,
    user_id: Uuid,
    user_email: String,
    content: sqlx::types::Json<AccessRequestContent>,
    reason: String,
    status: String,
    answer: String,
    created_at: DateTime<Utc>,
    decided_at: Option<DateTime<Utc>>,
    unseen: bool,
    also_asked: i64,
}

impl Row {
    fn into_admin(self) -> Result<AdminAccessRequest, ApiError> {
        let status = AccessRequestStatus::parse(&self.status).ok_or_else(|| {
            tracing::error!(id = %self.id, status = self.status, "access requests: a stored status does not read");
            ApiError::internal("failed to load the access requests")
        })?;
        Ok(AdminAccessRequest {
            request: AccessRequest {
                id: self.id,
                workspace_id: self.workspace_id,
                workspace_name: self.workspace_name,
                content: self.content.0,
                reason: self.reason,
                status,
                answer: self.answer,
                created_at: self.created_at,
                decided_at: self.decided_at,
                unseen: self.unseen,
            },
            user_id: self.user_id,
            user_email: self.user_email,
            also_asked: self.also_asked,
        })
    }
}

/// Whether the answer of the request `r` is still to be shown to the person
/// who asked. A withdrawn request has none.
macro_rules! unseen {
    () => {
        "(r.status IN ('approved', 'declined') AND r.answer_seen_at IS NULL)"
    };
}

/// The requests, newest first: `$1` one person's or NULL for everyone's, `$2` a
/// status or NULL, `$3` one id or NULL.
const SELECT_REQUESTS: &str = concat!(
    "SELECT r.id, r.workspace_id, w.name AS workspace_name, r.user_id, u.email AS user_email, \
       r.content, r.reason, r.status, r.answer, r.created_at, r.decided_at, ",
    unseen!(),
    " AS unseen, \
       (SELECT count(DISTINCT o.user_id) FROM access_requests o \
         WHERE o.status = 'open' AND o.kind = r.kind AND o.content_key = r.content_key AND o.user_id <> r.user_id) AS also_asked \
  FROM access_requests r \
  JOIN workspaces w ON w.id = r.workspace_id \
  JOIN users u ON u.id = r.user_id \
 WHERE ($1::uuid IS NULL OR r.user_id = $1) AND ($2::text IS NULL OR r.status = $2) AND ($3::uuid IS NULL OR r.id = $3) \
 ORDER BY r.created_at DESC, r.id LIMIT $4 OFFSET $5"
);

/// `user`'s own requests for `workspace`, as their `ssai` tells of them.
pub(super) async fn own_requests(conn: &mut Scoped, user: Uuid, workspace: Uuid) -> Result<OwnRequests, ApiError> {
    let what = "failed to load the access requests";
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT r.id, r.workspace_id, w.name AS workspace_name, r.user_id, u.email AS user_email, \
           r.content, r.reason, r.status, r.answer, r.created_at, r.decided_at, true AS unseen, 0::bigint AS also_asked \
      FROM access_requests r \
      JOIN workspaces w ON w.id = r.workspace_id \
      JOIN users u ON u.id = r.user_id \
     WHERE r.user_id = $1 AND r.workspace_id = $2 AND ",
        unseen!(),
        " ORDER BY r.decided_at, r.id LIMIT $3"
    ))
    .bind(user)
    .bind(workspace)
    .bind(MAX_TOLD)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    let answers = rows.into_iter().map(|r| r.into_admin().map(|a| a.request)).collect::<Result<Vec<_>, _>>()?;
    Ok(OwnRequests { answers })
}

/// How many answers `user` was not shown yet, in every workspace.
pub(super) async fn unseen_answers(conn: &mut Scoped, user: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(concat!("SELECT count(*) FROM access_requests r WHERE r.user_id = $1 AND ", unseen!()))
        .bind(user)
        .fetch_one(&mut *conn)
        .await
}

async fn load(
    conn: &mut Scoped,
    user: Option<Uuid>,
    q: &AccessRequestQuery,
) -> Result<OffsetPage<AdminAccessRequest>, ApiError> {
    let (limit, offset) = super::PageQuery { limit: q.limit, offset: q.offset }.resolve();
    let rows: Vec<Row> = sqlx::query_as(SELECT_REQUESTS)
        .bind(user)
        .bind(q.status.map(AccessRequestStatus::as_str))
        .bind(None::<Uuid>)
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&mut *conn)
        .await
        .map_err(failed("failed to load the access requests"))?;
    let rows = rows.into_iter().map(Row::into_admin).collect::<Result<Vec<_>, _>>()?;
    Ok(OffsetPage::from_overfetched(rows, limit, offset))
}

async fn load_one(conn: &mut Scoped, id: Uuid) -> Result<AdminAccessRequest, ApiError> {
    let row: Option<Row> = sqlx::query_as(SELECT_REQUESTS)
        .bind(None::<Uuid>)
        .bind(None::<&str>)
        .bind(id)
        .bind(1i64)
        .bind(0i64)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("failed to load the access request"))?;
    row.ok_or_else(not_found)?.into_admin()
}

// ---------------------------------------------------------------------------
// The developer
// ---------------------------------------------------------------------------

#[utoipa::path(
    post,
    path = "/api/v1/portal/access-requests",
    tag = "Portal Access Requests",
    operation_id = "portal_create_access_request",
    request_body = CreateAccessRequest,
    responses(
        (status = 201, description = "Sent to the administrators", body = AccessRequest),
        (status = 400, description = "The content or the reason cannot be sent (`access_request_invalid`, `destination_entry_invalid`)", body = ApiErrorResponse),
        (status = 403, description = "Not a member of the workspace, or an automation key", body = ApiErrorResponse),
        (status = 409, description = "The caller has the same request open (`access_request_exists`)", body = ApiErrorResponse),
        (status = 429, description = "Too many open requests, or too many today (`access_request_limit`)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Ask the administrators for something the workspace does not give.
pub async fn create(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Json(req): Json<CreateAccessRequest>,
) -> Result<(StatusCode, Json<AccessRequest>), ApiError> {
    person(&user)?;
    let member = require_workspace_member(db.conn(), &user, req.workspace_id).await?;
    send(&mut db, &user, member, req.content.checked()?, &req.reason).await
}

/// Where a skill's request goes, and why.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RequestSkillQuery {
    pub workspace_id: Uuid,
    /// Why, in one line.
    #[serde(default)]
    pub reason: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/portal/access-requests/actions/request-skill",
    tag = "Portal",
    params(RequestSkillQuery),
    request_body(content = Vec<u8>, content_type = "application/zip", description = "The skill's folder, as a ZIP of at most 2 MiB"),
    responses(
        (status = 201, description = "Asked; the files wait with the request", body = AccessRequest),
        (status = 400, description = "Not a skill (`skill_invalid`), or the reason is too long", body = ApiErrorResponse),
        (status = 403, description = "Not a person (`access_request_needs_person`), or not a member of the workspace", body = ApiErrorResponse),
        (status = 409, description = "Asked already (`access_request_exists`)", body = ApiErrorResponse),
        (status = 429, description = "Too many requests waiting, or made today (`access_request_limit`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Ask the administrators to approve a skill, at the version sent.
pub async fn request_skill(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Query(q): Query<RequestSkillQuery>,
    zip: axum::body::Bytes,
) -> Result<(StatusCode, Json<AccessRequest>), ApiError> {
    person(&user)?;
    let member = require_workspace_member(db.conn(), &user, q.workspace_id).await?;
    let (mut db, checked) = db.released_for(&state.db, super::skills::check_archive(zip)).await?;
    send(&mut db, &user, member, checked?.into(), &q.reason).await
}

async fn send(
    db: &mut TenantConn,
    user: &PortalUser,
    member: MemberOf,
    asked: Asked,
    reason: &str,
) -> Result<(StatusCode, Json<AccessRequest>), ApiError> {
    let what = "failed to send the access request";
    let Asked { content, key, skill } = asked;
    let reason = line(reason, "the reason", matches!(content, AccessRequestContent::Network { .. }))?;
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    // One person's requests are counted and written one after the other.
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(failed(what))?;
    let (open, today): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status = 'open'), \
                count(*) FILTER (WHERE created_at > now() - interval '24 hours') \
           FROM access_requests WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed(what))?;
    let over = if open >= MAX_OPEN {
        Some(format!("you have {MAX_OPEN} requests waiting: withdraw one, or wait for an answer"))
    } else if today >= MAX_PER_DAY {
        Some(format!("you made {MAX_PER_DAY} requests in the last 24 hours: try again later"))
    } else {
        None
    };
    if let Some(message) = over {
        return Err(ApiError::too_many_requests(message).code(ApiErrorCode::AccessRequestLimit));
    }
    // The workspace before the skill, as its deletion takes them.
    let there: Option<i32> = sqlx::query_scalar("SELECT 1 FROM workspaces WHERE id = $1 FOR KEY SHARE")
        .bind(member.workspace_id())
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed(what))?;
    if there.is_none() {
        return Err(super::portal_manager::not_a_member());
    }
    let version = match &skill {
        Some(skill) => Some(super::skills::store(&mut tx, tenant_id, skill, None, true).await?.1),
        None => None,
    };
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO access_requests (tenant_id, workspace_id, user_id, kind, content, content_key, reason, skill_version_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(tenant_id)
    .bind(member.workspace_id())
    .bind(user.user_id)
    .bind(content.kind())
    .bind(sqlx::types::Json(&content))
    // Hashed: an index entry has a size, and what is asked can be longer.
    .bind(hex::encode(Sha256::digest(key.as_bytes())))
    .bind(&reason)
    .bind(version)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if super::is_unique_violation(&e) {
            return ApiError::conflict("you already asked for this: the request is open", ApiErrorCode::AccessRequestExists);
        }
        failed(what)(e)
    })?;
    let created = load_one(&mut tx, id).await?.request;
    tx.commit().await.map_err(failed(what))?;
    tell_administrators(db.conn(), tenant_id).await;
    Ok((StatusCode::CREATED, Json(created)))
}

/// One notification a day for the whole organisation, whose count grows. The
/// request is stored already: a failure here is logged, never the caller's.
async fn tell_administrators(conn: &mut Scoped, tenant_id: Uuid) {
    let sent = async {
        let (today, count): (chrono::NaiveDate, i64) = sqlx::query_as(
            "SELECT (now() AT TIME ZONE 'UTC')::date, count(*) FROM access_requests \
              WHERE created_at >= date_trunc('day', now(), 'UTC')",
        )
        .fetch_one(&mut *conn)
        .await?;
        let title = match count {
            1 => "A developer asked for access".to_string(),
            n => format!("Developers asked for access {n} times today"),
        };
        let n = NewNotification {
            workspace_id: None,
            kind: NotificationKind::AccessRequested,
            dedup_key: format!("access_requested:{today}"),
            title,
            summary: "Answer in Governance → Access requests.".to_string(),
            target_kind: None,
            target_id: None,
            payload: serde_json::json!({ "count": count }),
        };
        notify_rollup(conn, tenant_id, n).await
    };
    if let Err(e) = sent.await {
        tracing::warn!("access requests: notify the administrators: {e}");
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/portal/access-requests",
    tag = "Portal Access Requests",
    operation_id = "portal_list_access_requests",
    params(AccessRequestQuery),
    responses(
        (status = 200, description = "The caller's own requests, newest first", body = OffsetPage<AccessRequest>),
        (status = 403, description = "An automation key", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// What the caller asked for, and the answers.
pub async fn list_mine(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Query(q): Query<AccessRequestQuery>,
) -> Result<Json<OffsetPage<AccessRequest>>, ApiError> {
    person(&user)?;
    Ok(Json(load(db.conn(), Some(user.user_id), &q).await?.map(|r| r.request)))
}

#[utoipa::path(
    post,
    path = "/api/v1/portal/access-requests/{id}/actions/withdraw",
    tag = "Portal Access Requests",
    operation_id = "portal_withdraw_access_request",
    params(("id" = Uuid, Path, description = "The request")),
    responses(
        (status = 200, description = "Withdrawn", body = ActionResponse),
        (status = 403, description = "An automation key", body = ApiErrorResponse),
        (status = 404, description = "No such request of the caller's", body = ApiErrorResponse),
        (status = 409, description = "It was answered already (`access_request_decided`)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Take back an open request of the caller's own.
pub async fn withdraw(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let what = "failed to withdraw the access request";
    person(&user)?;
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let done = sqlx::query("UPDATE access_requests SET status = 'withdrawn' WHERE id = $1 AND user_id = $2 AND status = 'open'")
        .bind(id)
        .bind(user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(failed(what))?
        .rows_affected();
    forget_skills(&mut tx, &[id]).await?;
    tx.commit().await.map_err(failed(what))?;
    if done == 0 {
        let mine: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM access_requests WHERE id = $1 AND user_id = $2)")
            .bind(id)
            .bind(user.user_id)
            .fetch_one(db.conn())
            .await
            .map_err(failed(what))?;
        return Err(if mine { already_decided() } else { not_found() });
    }
    Ok(Json(ActionResponse::ok().with_message("the request is withdrawn")))
}

#[utoipa::path(
    post,
    path = "/api/v1/portal/access-requests/actions/mark-seen",
    tag = "Portal Access Requests",
    operation_id = "portal_mark_access_answers_seen",
    request_body = MarkAnswersSeen,
    responses(
        (status = 200, description = "Those of the ids that are answered requests of the caller's are not told again", body = ActionResponse),
        (status = 400, description = "Too many ids (`access_request_invalid`)", body = ApiErrorResponse),
        (status = 403, description = "An automation key", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Say which answers the caller was shown. An id that is not an answered
/// request of theirs changes nothing, and the answer does not tell.
pub async fn mark_seen(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Json(req): Json<MarkAnswersSeen>,
) -> Result<Json<ActionResponse>, ApiError> {
    person(&user)?;
    if req.ids.len() > MAX_MARKED {
        return Err(ApiError::bad_request(format!("name at most {MAX_MARKED} requests")).code(ApiErrorCode::AccessRequestInvalid));
    }
    sqlx::query(concat!(
        "UPDATE access_requests r SET answer_seen_at = now() WHERE r.user_id = $1 AND r.id = ANY($2) AND ",
        unseen!()
    ))
    .bind(user.user_id)
    .bind(&req.ids)
    .execute(db.conn())
    .await
    .map_err(failed("failed to mark the answers as seen"))?;
    Ok(Json(ActionResponse::ok()))
}

// ---------------------------------------------------------------------------
// The administrator
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    operation_id = "list_access_requests",
    path = "/api/v1/admin/access-requests",
    tag = "Access Requests",
    params(AccessRequestQuery),
    responses(
        (status = 200, description = "Every developer's requests, newest first", body = OffsetPage<AdminAccessRequest>),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// What developers asked for.
pub async fn list(
    mut db: TenantConn,
    Query(q): Query<AccessRequestQuery>,
) -> Result<Json<OffsetPage<AdminAccessRequest>>, ApiError> {
    Ok(Json(load(db.conn(), None, &q).await?))
}

#[utoipa::path(
    get,
    operation_id = "get_access_request",
    path = "/api/v1/admin/access-requests/{id}",
    tag = "Access Requests",
    params(("id" = Uuid, Path, description = "The request")),
    responses(
        (status = 200, description = "The request, and what an answer to it changes", body = AccessRequestDetail),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// One request, with what is needed to decide on it.
pub async fn get_one(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<AccessRequestDetail>, ApiError> {
    let request = load_one(db.conn(), id).await?;
    let what = "failed to load the access request";
    let conn = db.conn();
    let (workspace_id, content) = (request.request.workspace_id, &request.request.content);
    let kind = content.profile_kind()?;
    let profile_id = client_access_profiles::profile_of_workspace(conn, workspace_id, kind).await?;
    let profile_name: String = sqlx::query_scalar("SELECT name FROM profiles WHERE id = $1")
        .bind(profile_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(failed(what))?;
    let other_workspaces = client_access_profiles::workspaces_on(conn, profile_id, kind, workspace_id).await?;
    let review = match content {
        AccessRequestContent::Other => return Err(unknown_kind()),
        AccessRequestContent::Network { entries, .. } => {
            AccessRequestReview::Network { destinations: review_network(conn, profile_id, entries).await? }
        }
        AccessRequestContent::Skill { name, hash, .. } => {
            let (version_id, blocked) = sqlx::query_as(
                "SELECT (SELECT skill_version_id FROM access_requests WHERE id = $1), \
                        EXISTS (SELECT 1 FROM skill_blocks WHERE lower(name) = lower($2) OR hash = $3)",
            )
            .bind(id)
            .bind(name)
            .bind(hash)
            .fetch_one(&mut *conn)
            .await
            .map_err(failed(what))?;
            let approved: Option<(Uuid, String, bool)> = sqlx::query_as(
                "SELECT m.version_id, l.source, m.installed FROM skills_mcp_skills m \
                   JOIN skill_library l ON l.id = m.skill_id AND NOT l.suppressed WHERE m.profile_id = $1 AND l.name = $2",
            )
            .bind(profile_id)
            .bind(name)
            .fetch_optional(&mut *conn)
            .await
            .map_err(failed(what))?;
            AccessRequestReview::Skill {
                version_id,
                approved_version_id: approved.as_ref().map(|a| a.0),
                installed: approved.as_ref().is_some_and(|a| a.2),
                // What a developer sends comes from no source.
                replaces_source: approved.map(|a| a.1).filter(|source| !source.is_empty()),
                blocked,
            }
        }
        AccessRequestContent::LocalServer { name, launch } => {
            let same = same_server(conn, launch).await?;
            let installed = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM skills_mcp_servers WHERE profile_id = $1 AND server_id = $2 AND installed)",
            )
            .bind(profile_id)
            .bind(same.map(|(id, _)| id))
            .fetch_one(&mut *conn)
            .await
            .map_err(failed(what))?;
            AccessRequestReview::LocalServer {
                command_line: launch.command_line(),
                server_id: same.map(|(id, _)| id),
                installed,
                switched_off: same.is_some_and(|(_, enabled)| !enabled),
                blocked: super::skills_mcp_profiles::is_blocked(conn, launch).await?,
                slug: super::mcp_catalog::free_slug(conn, name).await?,
            }
        }
    };
    Ok(Json(AccessRequestDetail { request, profile_id, profile_name, other_workspaces, review }))
}

/// The names of its variables, sorted.
fn variable_names(launch: &LocalLaunch) -> Vec<&str> {
    let mut names: Vec<&str> = launch.env.iter().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    names
}

/// The local MCP server whose approval lets `launch` run, as `ssai run`
/// compares them: the same command, arguments and variables. One with a value
/// the administrator set is not it: the request does not say the developer's
/// value, and another one is refused. And whether it is switched on.
async fn same_server(conn: &mut Scoped, launch: &LocalLaunch) -> Result<Option<(Uuid, bool)>, ApiError> {
    let servers: Vec<(Uuid, bool, sqlx::types::Json<LocalLaunch>)> =
        sqlx::query_as("SELECT id, enabled, launch FROM mcp_local_servers ORDER BY enabled DESC, created_at, id")
            .fetch_all(&mut *conn)
            .await
            .map_err(failed("failed to load the local MCP servers"))?;
    Ok(servers.into_iter().find(|(.., stored)| lets_run(&stored.0, launch)).map(|(id, enabled, _)| (id, enabled)))
}

fn lets_run(stored: &LocalLaunch, asked: &LocalLaunch) -> bool {
    let line = |l: &LocalLaunch| behind_cmd(l.command.clone(), l.args.clone());
    line(stored) == line(asked)
        && variable_names(stored) == variable_names(asked)
        && stored.env.iter().all(|e| e.secret || e.value.is_none())
}

async fn review_network(conn: &mut Scoped, profile_id: Uuid, entries: &[String]) -> Result<Vec<RequestedDestination>, ApiError> {
    let what = "failed to load the access request";
    let attached: Vec<(String, String, sqlx::types::Json<Vec<String>>)> = sqlx::query_as(
        "SELECT l.name, d.mode, l.entries FROM client_access_destinations d \
           JOIN destination_lists l ON l.id = d.list_id AND NOT l.suppressed \
          WHERE d.profile_id = $1 ORDER BY l.name",
    )
    .bind(profile_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    let lists: Vec<(String, bool, DestinationSet)> = attached
        .into_iter()
        // An entry this build cannot read says nothing here; the run decides.
        .map(|(name, mode, entries)| (name, mode == "block", DestinationSet::parse_allowed(&entries.0).0))
        .collect();
    Ok(entries.iter().map(|entry| judge(entry, &lists)).collect())
}

/// What the attached `lists` (name, blocks, entries) say of `entry`. A wide
/// entry (every subdomain, a prefix, the Internet) is judged by no list: part
/// of it can be allowed and part not.
fn judge(entry: &str, lists: &[(String, bool, DestinationSet)]) -> RequestedDestination {
    let parsed = Destination::parse(entry).ok();
    let one = parsed.as_ref().and_then(Destination::single);
    let hit = |set: &DestinationSet, mode| one.as_ref().is_some_and(|(host, port)| set.matches(host, *port, mode));
    let blocked_by: Vec<String> =
        lists.iter().filter(|(_, blocks, set)| *blocks && hit(set, Mode::Block)).map(|(name, ..)| name.clone()).collect();
    let allowed = lists.iter().any(|(_, blocks, set)| !*blocks && hit(set, Mode::Allow));
    RequestedDestination {
        entry: entry.to_string(),
        reach: parsed.map_or(Reach::Internet, |d| d.reach()),
        already_allowed: allowed && blocked_by.is_empty(),
        blocked_by,
    }
}

/// Lock the open request `id` and every open one asking the same for the same
/// workspace: one answer closes them all. In one order, so that two
/// administrators answering two of them at once wait instead of deadlocking.
async fn lock_same(conn: &mut Scoped, id: Uuid) -> Result<(AdminAccessRequest, Vec<Uuid>), ApiError> {
    let locked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT o.id FROM access_requests o JOIN access_requests r ON r.id = $1 \
          WHERE o.status = 'open' AND o.workspace_id = r.workspace_id AND o.kind = r.kind AND o.content_key = r.content_key \
          ORDER BY o.id FOR UPDATE OF o",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to answer the access request"))?;
    let request = load_one(conn, id).await?;
    if !locked.contains(&id) {
        return Err(already_decided());
    }
    Ok((request, locked))
}

async fn close(
    conn: &mut Scoped,
    ids: &[Uuid],
    status: AccessRequestStatus,
    answer: &str,
    list_id: Option<Uuid>,
) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE access_requests SET status = $2, answer = $3, list_id = $4, decided_at = now() WHERE id = ANY($1)",
    )
    .bind(ids)
    .bind(status.as_str())
    .bind(answer)
    .bind(list_id)
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(failed("failed to answer the access request"))
}

/// Delete the files that came with the requests `ids` and that nothing else
/// needs: not brought in or approved, and in no other request that waits.
async fn forget_skills(conn: &mut Scoped, ids: &[Uuid]) -> Result<(), ApiError> {
    let what = "failed to remove the skill's files";
    // Locked first: a request being made for the same files is seen by the
    // delete, or waits for it and stores them again.
    // The skill before its version, as `skills::store` takes them.
    sqlx::query(
        "SELECT 1 FROM skill_library l WHERE l.id IN (SELECT v.skill_id FROM skill_versions v \
            JOIN access_requests r ON r.skill_version_id = v.id WHERE r.id = ANY($1) AND v.requested) ORDER BY l.id FOR UPDATE",
    )
    .bind(ids)
    .execute(&mut *conn)
    .await
    .map_err(failed(what))?;
    let versions: Vec<Uuid> = sqlx::query_scalar(
        "SELECT v.id FROM skill_versions v WHERE v.requested \
            AND v.id IN (SELECT skill_version_id FROM access_requests WHERE id = ANY($1)) ORDER BY v.id FOR UPDATE",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    if versions.is_empty() {
        return Ok(());
    }
    let skills: Vec<Uuid> = sqlx::query_scalar(
        "DELETE FROM skill_versions v WHERE v.id = ANY($1) \
            AND NOT EXISTS (SELECT 1 FROM access_requests r WHERE r.skill_version_id = v.id AND r.status = 'open') \
         RETURNING v.skill_id",
    )
    .bind(&versions)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    sqlx::query(
        "DELETE FROM skill_library l WHERE l.id = ANY($1) AND NOT l.seeded \
            AND NOT EXISTS (SELECT 1 FROM skill_versions v WHERE v.skill_id = l.id)",
    )
    .bind(&skills)
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(failed(what))
}

/// Take back the open requests of the account `user` or for the `workspace`
/// that is being deleted, and the files that came with them: the rows go with
/// it, and nothing else would name those files. The caller holds the row it
/// deletes, so no request joins these meanwhile.
pub(super) async fn forget_requests(conn: &mut Scoped, user: Option<Uuid>, workspace: Option<Uuid>) -> Result<(), ApiError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE access_requests SET status = 'withdrawn' WHERE status = 'open' AND (user_id = $1 OR workspace_id = $2) RETURNING id",
    )
    .bind(user)
    .bind(workspace)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to take back the access requests"))?;
    if ids.is_empty() { Ok(()) } else { forget_skills(conn, &ids).await }
}

/// What an approval changed, both sides for the audit.
struct Changed {
    list_id: Option<Uuid>,
    before: serde_json::Value,
    after: serde_json::Value,
}

/// Approve the skill that came with `request`, at that version.
async fn approve_skill(
    conn: &mut Scoped,
    tenant_id: Uuid,
    profile: Uuid,
    request: Uuid,
    installed: Option<bool>,
) -> Result<Changed, ApiError> {
    // The skill before its version, as its removal from the library takes them.
    sqlx::query(
        "SELECT 1 FROM skill_library l WHERE l.id = (SELECT v.skill_id FROM skill_versions v \
            JOIN access_requests r ON r.skill_version_id = v.id WHERE r.id = $1) FOR UPDATE",
    )
    .bind(request)
    .execute(&mut *conn)
    .await
    .map_err(failed("failed to answer the access request"))?;
    let version: Option<Uuid> = sqlx::query_scalar(
        "UPDATE skill_versions SET requested = false WHERE id = (SELECT skill_version_id FROM access_requests WHERE id = $1) RETURNING id",
    )
    .bind(request)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to answer the access request"))?;
    let version_id = version.ok_or_else(super::skills::not_fetched)?;
    let approval = Approval::Skill { version_id, installed };
    let (before, after) = approve_in(conn, tenant_id, profile, approval, OfOneName::Replace).await?;
    Ok(Changed { list_id: None, before: serde_json::json!(before), after: serde_json::json!(after) })
}

/// Approve the server asked for: the one that starts this way, or a new one.
async fn approve_server(
    conn: &mut Scoped,
    tenant_id: Uuid,
    profile: Uuid,
    name: &str,
    launch: &LocalLaunch,
    installed: Option<bool>,
) -> Result<Changed, ApiError> {
    let server_id = match same_server(conn, launch).await? {
        Some((id, _)) => id,
        None => {
            let slug = super::mcp_catalog::free_slug(conn, name).await?;
            let new = super::mcp_local::NewLocalServer {
                slug: &slug,
                name,
                description: None,
                launch,
                catalog_entry_id: None,
                enabled: true,
            };
            super::mcp_local::insert_local_server(conn, tenant_id, new).await?.id
        }
    };
    let approval = Approval::LocalServer { server_id, installed };
    let (before, after) = approve_in(conn, tenant_id, profile, approval, OfOneName::Replace).await?;
    Ok(Changed { list_id: None, before: serde_json::json!(before), after: serde_json::json!(after) })
}

#[utoipa::path(
    post,
    operation_id = "approve_access_request",
    path = "/api/v1/admin/access-requests/{id}/actions/approve",
    tag = "Access Requests",
    params(("id" = Uuid, Path, description = "The request")),
    request_body = ApproveAccessRequest,
    responses(
        (status = 200, description = "Approved: what was asked is written, and every open request for the same in this workspace is closed", body = AdminAccessRequest),
        (status = 400, description = "The answer or the choice cannot be applied; nothing is written", body = ApiErrorResponse),
        (status = 404, description = "No such request, or no such list", body = ApiErrorResponse),
        (status = 409, description = "Answered already (`access_request_decided`), a preset's name taken, a list this profile blocks (`access_request_list_blocks`), or the workspace is on another profile than the one reviewed (`profile_changed`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Give what was asked, in the way chosen.
pub async fn approve(
    mut db: TenantConn,
    Extension(audit_sink): Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(req): Json<ApproveAccessRequest>,
) -> Result<Json<AdminAccessRequest>, ApiError> {
    let what = "failed to answer the access request";
    let answer = line(&req.answer, "the answer", false)?;
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let (before, same) = lock_same(&mut tx, id).await?;
    let content = &before.request.content;
    let profile =
        client_access_profiles::profile_of_workspace(&mut tx, before.request.workspace_id, content.profile_kind()?).await?;
    if profile != req.profile_id {
        return Err(ApiError::conflict(
            "this workspace is on another profile now: open the request again to see what an approval changes",
            ApiErrorCode::ProfileChanged,
        ));
    }
    let effect = match (content, &req.approval) {
        (AccessRequestContent::Network { entries, .. }, AccessApproval::Network { how }) => {
            let applied = match how {
                NetworkApproval::Workspace {} => {
                    client_access_profiles::allow_requested(&mut tx, tenant_id, profile, entries).await?
                }
                NetworkApproval::Preset { name } => {
                    client_access_profiles::offer_preset(&mut tx, tenant_id, profile, name, entries).await?
                }
                NetworkApproval::List { list_id } => {
                    client_access_profiles::allow_in_list(&mut tx, tenant_id, profile, *list_id, entries).await?
                }
            };
            Changed { list_id: applied.list_id, before: applied.before, after: applied.after }
        }
        (AccessRequestContent::Skill { .. }, AccessApproval::Skill { installed }) => {
            approve_skill(&mut tx, tenant_id, profile, id, *installed).await?
        }
        (AccessRequestContent::LocalServer { name, launch }, AccessApproval::LocalServer { installed }) => {
            approve_server(&mut tx, tenant_id, profile, name, launch, *installed).await?
        }
        _ => {
            return Err(ApiError::bad_request("the approval is for another kind of request")
                .code(ApiErrorCode::AccessRequestInvalid));
        }
    };
    close(&mut tx, &same, AccessRequestStatus::Approved, &answer, effect.list_id).await?;
    let after = load_one(&mut tx, id).await?;
    tx.commit().await.map_err(failed(what))?;
    // The one audit row of this call says both: the request, and what the
    // approval changed.
    audit_sink.record(
        Some(&serde_json::json!({ "request": before, "changed": effect.before })),
        Some(&serde_json::json!({ "request": after, "changed": effect.after, "answered": same })),
    );
    Ok(Json(after))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/access-requests/{id}/actions/decline",
    tag = "Access Requests",
    params(("id" = Uuid, Path, description = "The request")),
    request_body = DeclineAccessRequest,
    responses(
        (status = 200, description = "Declined, with every open request for the same in this workspace", body = AdminAccessRequest),
        (status = 400, description = "The answer is too long", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "Answered already (`access_request_decided`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Refuse what was asked.
pub async fn decline(
    mut db: TenantConn,
    Extension(audit_sink): Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(req): Json<DeclineAccessRequest>,
) -> Result<Json<AdminAccessRequest>, ApiError> {
    let what = "failed to answer the access request";
    let answer = line(&req.answer, "the answer", false)?;
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let (before, same) = lock_same(&mut tx, id).await?;
    close(&mut tx, &same, AccessRequestStatus::Declined, &answer, None).await?;
    forget_skills(&mut tx, &same).await?;
    let after = load_one(&mut tx, id).await?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(
        Some(&serde_json::json!({ "request": before })),
        Some(&serde_json::json!({ "request": after, "answered": same })),
    );
    Ok(Json(after))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(entries: &[&str]) -> AskedFor {
        AskedFor::Network { entries: entries.iter().map(|e| e.to_string()).collect(), network_profile: None }
    }

    #[test]
    fn a_stored_server_is_the_one_asked_for_only_when_its_approval_lets_it_run() {
        let of = |v: serde_json::Value| serde_json::from_value::<LocalLaunch>(v).unwrap();
        let asked = of(serde_json::json!({"command": "npx", "args": ["-y", "p@1"], "env": [{"name": "REGION"}]}));
        let same = |command: &str, args: serde_json::Value, env: serde_json::Value| {
            lets_run(&of(serde_json::json!({"command": command, "args": args, "env": env})), &asked)
        };
        let (args, region) = (serde_json::json!(["-y", "p@1"]), serde_json::json!([{"name": "REGION"}]));
        assert!(same("npx", args.clone(), region.clone()));
        assert!(same("cmd", serde_json::json!(["/c", "npx", "-y", "p@1"]), region.clone()));
        assert!(same("npx", args.clone(), serde_json::json!([{"name": "REGION", "secret": true}])));
        assert!(!same("npx", args.clone(), serde_json::json!([{"name": "REGION", "value": "eu"}])));
        assert!(!same("./cmd", serde_json::json!(["/c", "npx", "-y", "p@1"]), region.clone()), "a program of the project");
        assert!(!same("npx", args, serde_json::json!([])));
        assert!(!same("npx", serde_json::json!(["-y", "p@2"]), region));
    }

    #[test]
    fn the_same_destinations_in_another_order_are_the_same_request() {
        let key = |e: &[&str]| network(e).checked().map(|a| a.key).ok();
        assert_eq!(key(&["b.example", "A.example."]), key(&["a.example", "b.example", "b.example"]));
        assert_ne!(key(&["a.example"]), key(&["a.example:22"]));
        let named = AskedFor::Network { entries: vec!["a.example".into()], network_profile: Some("gateway".into()) };
        assert_eq!(named.checked().map(|a| a.key).ok(), key(&["a.example"]), "the run it comes from is not part of it");
    }

    #[test]
    fn what_no_sandbox_reaches_cannot_be_asked_for() {
        for bad in ["169.254.169.254", "169.254.169.254:80", "[fd00:ec2::254]", "[::ffff:169.254.169.254]"] {
            assert_eq!(network(&["ok.example", bad]).checked().err().map(|e| e.code), Some(ApiErrorCode::AccessRequestInvalid), "{bad}");
        }
        assert!(network(&["169.254.169.253"]).checked().is_ok());
        assert_eq!(network(&["*"]).checked().err().map(|e| e.code), Some(ApiErrorCode::DestinationEntryInvalid));
    }

    #[test]
    fn a_request_names_one_to_fifty_destinations() {
        let many = |n: usize| {
            let hosts: Vec<String> = (0..n).map(|i| format!("h{i}.example")).collect();
            AskedFor::Network { entries: hosts, network_profile: None }.checked().is_ok()
        };
        assert!(!many(0) && many(1) && many(MAX_ENTRIES) && !many(MAX_ENTRIES + 1));
    }

    #[test]
    fn a_server_is_its_command_and_a_value_is_never_sent() {
        let of = |name: &str, env: serde_json::Value| {
            let asked: AskedFor = serde_json::from_value(serde_json::json!({
                "kind": "local_server", "name": name, "launch": {"command": "npx", "args": ["-y", "x@1"], "env": env},
            }))
            .unwrap();
            asked.checked()
        };
        let plain = of("one", serde_json::json!([{"name": "TOKEN"}])).unwrap();
        assert_eq!(plain.key, of("two", serde_json::json!([{"name": "TOKEN"}])).unwrap().key, "its name is not part of it");
        assert_ne!(plain.key, of("one", serde_json::json!([])).unwrap().key, "its variables are");
        for (name, env) in [("one", serde_json::json!([{"name": "TOKEN", "value": "s3cret"}])), (" ", serde_json::json!([]))] {
            let refused = of(name, env).err();
            assert_eq!(refused.as_ref().map(|e| e.code), Some(ApiErrorCode::AccessRequestInvalid));
            assert!(!format!("{refused:?}").contains("s3cret"), "the value is not repeated");
        }
    }

    #[test]
    fn a_line_is_bounded_and_shows_as_it_is_stored() {
        assert_eq!(line("  why  ", "it", true).ok().as_deref(), Some("why"));
        assert!(line(" ", "it", true).is_err() && line(" ", "it", false).is_ok());
        assert!(line(&"x".repeat(MAX_TEXT_CHARS), "it", true).is_ok());
        for bad in ["x".repeat(MAX_TEXT_CHARS + 1), "two\nlines".into(), "a\u{202e}b".into()] {
            assert!(line(&bad, "it", true).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_block_is_named_and_undoes_what_is_allowed() {
        let set = |e: &[&str]| DestinationSet::parse(e).unwrap_or_default();
        let lists = [
            ("Internet".to_string(), false, set(&["*.example.com", "10.0.0.0/8:22"])),
            ("Paste".to_string(), true, set(&["bad.example.com"])),
        ];
        let seen = |entry: &str| {
            let d = judge(entry, &lists);
            (d.already_allowed, d.blocked_by.len())
        };
        assert_eq!(seen("a.example.com"), (true, 0));
        assert_eq!(seen("a.example.com:22"), (false, 0), "allowed on 443 alone");
        assert_eq!(seen("bad.example.com"), (false, 1));
        assert_eq!(seen("10.1.2.3:22"), (true, 0));
        assert_eq!(seen("other.example"), (false, 0));
        assert_eq!(seen("*.example.com"), (false, 0), "a wide entry is judged by no list");
    }

    #[test]
    fn a_kind_of_a_later_version_is_read_and_never_approved() {
        let content: AccessRequestContent = serde_json::from_value(serde_json::json!({"kind": "later", "name": "x"})).unwrap();
        assert_eq!(content, AccessRequestContent::Other);
        assert_eq!(content.profile_kind().err().map(|e| e.code), Some(ApiErrorCode::AccessRequestInvalid));
        assert!(serde_json::from_value::<AskedFor>(serde_json::json!({"kind": "later"})).is_err(), "it cannot be asked for");
    }

    #[test]
    fn every_status_reads_back() {
        for s in ["open", "approved", "declined", "withdrawn"] {
            assert_eq!(AccessRequestStatus::parse(s).map(AccessRequestStatus::as_str), Some(s));
        }
        assert_eq!(AccessRequestStatus::parse("Open"), None);
    }
}
