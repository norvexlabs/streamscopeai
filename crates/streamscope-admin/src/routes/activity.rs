//! The activity around one starting point, for the activity explorer:
//! `GET …/activity` answers every request of a user, a client, a key, a model,
//! an MCP server, a tool or an agent in a window, as light rows without
//! content. The explorer draws them as a graph and a timeline and filters them
//! in the browser: it reads the server once per starting point.
//!
//! The read costs the rows it returns ([`crate::audit_store::activity`]), so
//! the two caps below are what bounds it. A portal member's is lower, and the
//! window shorter: every member of an organisation may have the page open.

use axum::extract::Query;
use axum::{Extension, Json};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::portal::PortalDataScope;
use super::portal_auth::PortalUser;
use super::{ApiError, ApiErrorCode, ApiErrorResponse, check_bounds};
use crate::audit_store::AuditScope;
use crate::audit_store::activity::{self, Around, Found, Start};
use crate::db::tenant::TenantConn;

/// The most requests one console read returns.
const MAX_EVENTS: i64 = 2000;
/// The most requests one portal read returns.
const PORTAL_MAX_EVENTS: i64 = 500;
/// The longest window a console read covers, in hours.
const MAX_HOURS: i64 = 31 * 24;
/// The longest window a portal read covers, in hours.
const PORTAL_MAX_HOURS: i64 = 24;

/// What an activity read starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityStart {
    /// A user, by id.
    User,
    /// A client application, by its id in the app registry.
    Client,
    /// An API key, by id.
    Key,
    /// A model, by the name that served the requests.
    Model,
    /// An MCP server, by the id of its connection.
    Server,
    /// An MCP tool, by name.
    Tool,
    /// An A2A agent, by id.
    Agent,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ActivityQuery {
    /// What `id` names.
    #[param(inline)]
    pub by: ActivityStart,
    /// The starting point: a UUID for a user, a key, a server or an agent; an
    /// exact name otherwise.
    pub id: String,
    /// Inclusive window start (RFC3339).
    pub start: DateTime<Utc>,
    /// Exclusive window end (RFC3339), at most 31 days after `start`.
    pub end: DateTime<Utc>,
    /// Keep the requests nearest this moment, on both sides of it, when the
    /// window holds more than `limit`. Absent: the newest.
    pub at: Option<DateTime<Utc>>,
    /// Default and maximum: 2,000.
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PortalActivityQuery {
    /// Read the person's requests in this workspace. Another member's are
    /// answered only when the workspace shares with its members.
    pub workspace_id: Option<Uuid>,
    /// Whose activity. Absent: your own. It narrows what you may read, and
    /// never widens it.
    pub user_id: Option<Uuid>,
    /// Inclusive window start (RFC3339).
    pub start: DateTime<Utc>,
    /// Exclusive window end (RFC3339), at most 24 hours after `start`.
    pub end: DateTime<Utc>,
    /// Keep the requests nearest this moment, on both sides of it, when the
    /// window holds more than `limit`. Absent: the newest.
    pub at: Option<DateTime<Utc>>,
    /// Default and maximum: 500.
    pub limit: Option<i64>,
}

/// The kind of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    /// A model request.
    Llm,
    /// A text asked about by a decision model.
    Decision,
    Mcp,
    /// A web search or fetch.
    Web,
    /// A call to an A2A agent.
    A2a,
    /// A request of a kind this release records nothing more about.
    Other,
}

impl ActivityKind {
    /// The kind stored on the request.
    pub(crate) fn of(stored: &str) -> Self {
        match stored {
            "llm" => Self::Llm,
            "decision" => Self::Decision,
            "mcp" => Self::Mcp,
            "web" => Self::Web,
            "a2a" => Self::A2a,
            _ => Self::Other,
        }
    }
}

/// One request, without its content.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ActivityEvent {
    pub request_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub kind: ActivityKind,
    /// From the request's start to its end.
    pub latency_ms: i64,
    /// It failed for good, as the dashboards count an error.
    pub failed: bool,
    /// What became of the request; `null` when it did not fail.
    pub failure_class: Option<crate::audit_store::failures::FailureClass>,
    pub error: Option<String>,
    pub user_id: Option<Uuid>,
    pub user_email: Option<String>,
    pub key_id: Option<Uuid>,
    pub key_name: Option<String>,
    /// The client application: its own, or that of the conversation a call was
    /// made from.
    pub app_id: Option<String>,
    /// The program that sent the request, where the registry knows no client.
    pub client_program: Option<String>,
    /// The conversation the request belongs to. A call that no conversation of
    /// this answer explains carries the session id its client sent.
    pub session_id: Option<Uuid>,
    /// What a read by `model`, `server` or `agent` takes as its `id`.
    pub target_id: Option<String>,
    /// The model, the MCP server or the agent; none for a web call.
    pub target: Option<String>,
    /// The MCP tool.
    pub tool: Option<String>,
    /// The MCP or A2A method, or the web operation.
    pub operation: Option<String>,
    /// What the call was asked: a search, an address, its arguments. Shortened,
    /// and absent where the arguments are long.
    pub what: Option<String>,
    /// The tools a model's answer asked for.
    pub requested_tools: Vec<String>,
    pub finish_reason: Option<String>,
    pub tokens: i64,
    pub cost: f64,
    pub cost_currency: Option<String>,
    /// The most serious thing found in it; absent: nothing. Its session's is
    /// `sessions[].finding`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<super::audit::Found>,
    /// The distinct codes of its audit badges, sorted.
    pub badge_codes: Vec<streamscope_core::audit::AuditBadgeCode>,
    /// The session id the client sent, which ties a call to its conversation.
    #[serde(skip)]
    pub(crate) client_session_id: Option<Uuid>,
    /// The model request a web call was made for.
    #[serde(skip)]
    pub(crate) parent_request_id: Option<Uuid>,
    /// The request whose program made this MCP call.
    #[serde(skip)]
    pub(crate) program_request_id: Option<Uuid>,
    /// The model's id for the tool call an MCP request carries out, where its
    /// client states it.
    #[serde(skip)]
    pub(crate) tool_use_id: Option<String>,
    /// A model request that is a turn of its session: calls are tied to those alone,
    /// never to a request that failed before it was one.
    #[serde(skip)]
    pub(crate) is_turn: bool,
    /// The hash of an MCP call's arguments.
    #[serde(skip)]
    pub(crate) arguments_hash: Option<String>,
    /// The tool calls a model's answer asked for, each by its id and name.
    #[serde(skip)]
    pub(crate) asked_ids: Vec<(String, String)>,
    /// The tool calls a model's answer asked for, where a call is compared with
    /// them.
    #[serde(skip)]
    pub(crate) asked: Vec<crate::audit_store::asking::AskedCall>,
}

#[cfg(test)]
impl ActivityEvent {
    pub(crate) fn for_test() -> Self {
        Self {
            request_id: Uuid::nil(),
            timestamp: DateTime::UNIX_EPOCH,
            kind: ActivityKind::Llm,
            latency_ms: 0,
            failed: false,
            failure_class: None,
            error: None,
            user_id: None,
            user_email: None,
            key_id: None,
            key_name: None,
            app_id: None,
            client_program: None,
            session_id: None,
            target_id: None,
            target: None,
            tool: None,
            operation: None,
            what: None,
            requested_tools: Vec::new(),
            finish_reason: None,
            tokens: 0,
            cost: 0.0,
            cost_currency: None,
            finding: None,
            badge_codes: Vec::new(),
            client_session_id: None,
            parent_request_id: None,
            program_request_id: None,
            tool_use_id: None,
            is_turn: false,
            arguments_hash: None,
            asked_ids: Vec::new(),
            asked: Vec::new(),
        }
    }
}

/// A session the events name.
#[derive(sqlx::FromRow, Debug, Serialize, ToSchema)]
pub struct ActivitySession {
    pub session_id: Uuid,
    /// The beginning of its first message; none for a session of calls alone.
    pub first_user_prompt: Option<String>,
    /// The nearest session above it that is among these too: one it works for, as a
    /// sub-agent or as what a sub-agent went on in after a compaction.
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<Uuid>,
    /// The most serious thing found in it, where the caller may see it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<streamscope_core::audit::Signal>)]
    pub finding: Option<super::audit::Found>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ActivityResponse {
    /// Oldest first.
    pub events: Vec<ActivityEvent>,
    /// The sessions of `events` the caller may read.
    pub sessions: Vec<ActivitySession>,
    /// The window holds older requests than these.
    pub more_before: bool,
    /// The window holds newer requests than these.
    pub more_after: bool,
}

impl From<Found> for ActivityResponse {
    fn from(f: Found) -> Self {
        Self { events: f.events, sessions: f.sessions, more_before: f.more_before, more_after: f.more_after }
    }
}

/// The starting point `by` and `id` name; a UUID that is none is a 400.
fn start_of(by: ActivityStart, id: &str) -> Result<Start, ApiError> {
    let uuid = || {
        Uuid::parse_str(id)
            .map_err(|_| ApiError::bad_request("`id` must be a UUID for this `by`").code(ApiErrorCode::ValidationFailed))
    };
    if id.is_empty() {
        return Err(ApiError::bad_request("`id` must not be empty").code(ApiErrorCode::ValidationFailed));
    }
    Ok(match by {
        ActivityStart::User => Start::User(uuid()?),
        ActivityStart::Key => Start::Key(uuid()?),
        ActivityStart::Server => Start::Server(uuid()?),
        ActivityStart::Agent => Start::Agent(uuid()?),
        ActivityStart::Client => Start::Client(id.to_string()),
        ActivityStart::Model => Start::Model(id.to_string()),
        ActivityStart::Tool => Start::Tool(id.to_string()),
    })
}

/// The window of a read, refused when empty or longer than `max_hours`.
fn around(start: DateTime<Utc>, end: DateTime<Utc>, at: Option<DateTime<Utc>>, max_hours: i64) -> Result<Around, ApiError> {
    check_bounds(Some(start), Some(end))?;
    if end - start > Duration::hours(max_hours) {
        return Err(ApiError::bad_request(format!("the window must be at most {max_hours} hours"))
            .code(ApiErrorCode::TimeWindowInvalid));
    }
    Ok(Around { start, end, at })
}

fn limit_of(asked: Option<i64>, max: i64) -> usize {
    usize::try_from(asked.unwrap_or(max).clamp(1, max)).unwrap_or(1)
}

fn failed(e: sqlx::Error) -> ApiError {
    tracing::error!("activity: {e}");
    ApiError::internal("Failed to read the activity")
}

#[utoipa::path(
    get,
    path = "/activity",
    tag = "Audit",
    params(ActivityQuery),
    responses(
        (status = 200, description = "The requests of the starting point, oldest first, without content", body = ActivityResponse),
        (status = 400, description = "`start` is not before `end`, the window is longer than 31 days, or `id` does not fit `by`", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn activity(mut db: TenantConn, Query(q): Query<ActivityQuery>) -> Result<Json<ActivityResponse>, ApiError> {
    let start = start_of(q.by, &q.id)?;
    let around = around(q.start, q.end, q.at, MAX_HOURS)?;
    let found = activity::of_start(db.conn(), &start, around, limit_of(q.limit, MAX_EVENTS)).await.map_err(failed)?;
    Ok(Json(found.into()))
}

#[utoipa::path(
    get,
    path = "/api/v1/portal/activity",
    tag = "Portal",
    params(PortalActivityQuery),
    responses(
        (status = 200, description = "The person's requests the caller may read, oldest first, without content", body = ActivityResponse),
        (status = 400, description = "`start` is not before `end`, or the window is longer than 24 hours", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "The activity explorer, the Sessions page or the Requests page is hidden for the caller's workspaces (`portal_page_hidden`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn my_activity(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Query(q): Query<PortalActivityQuery>,
) -> Result<Json<ActivityResponse>, ApiError> {
    let around = around(q.start, q.end, q.at, PORTAL_MAX_HOURS)?;
    let scope = PortalDataScope::resolve(db.conn(), &user, q.workspace_id).await?;
    let person = q.user_id.unwrap_or(user.user_id);
    let found = activity::of_person(db.conn(), person, &AuditScope::portal(&scope), around, limit_of(q.limit, PORTAL_MAX_EVENTS))
        .await
        .map_err(failed)?;
    Ok(Json(found.into()))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(activity))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(hour: i64) -> DateTime<Utc> {
        DateTime::UNIX_EPOCH + Duration::hours(hour)
    }

    #[test]
    fn a_window_is_refused_past_its_maximum_and_when_empty() {
        assert!(around(at(0), at(24), None, 24).is_ok(), "the maximum itself");
        let long = around(at(0), at(24) + Duration::milliseconds(1), None, 24).expect_err("past it");
        assert_eq!(long.code, ApiErrorCode::TimeWindowInvalid);
        assert_eq!(around(at(1), at(1), None, 24).expect_err("empty").code, ApiErrorCode::TimeWindowInvalid);
    }

    #[test]
    fn a_limit_stays_within_one_and_the_maximum() {
        assert_eq!([None, Some(-5), Some(0), Some(1), Some(500), Some(501)].map(|l| limit_of(l, 500)), [500, 1, 1, 1, 500, 500]);
    }

    #[test]
    fn a_start_named_by_id_must_be_one() {
        let id = Uuid::from_u128(7);
        for by in [ActivityStart::User, ActivityStart::Key, ActivityStart::Server, ActivityStart::Agent] {
            assert!(start_of(by, "dana@example.com").is_err(), "{by:?}");
            assert!(start_of(by, &id.to_string()).is_ok(), "{by:?}");
        }
        assert_eq!(start_of(ActivityStart::Tool, "read_file").expect("a name"), Start::Tool("read_file".into()));
        assert!(start_of(ActivityStart::Client, "").is_err(), "nothing to start from");
    }
}
