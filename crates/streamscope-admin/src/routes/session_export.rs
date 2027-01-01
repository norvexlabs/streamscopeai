//! Session export — `GET …/sessions/{id}/export` on the console and the
//! portal: one session and the sessions linked to it, redacted
//! ([`crate::conversation::export`]) and written as an OpenTelemetry traces
//! document in OTLP's JSON encoding ([`crate::conversation::otlp`]).
//!
//! Both build the document from the reader's own replay: the conversation
//! endpoint's [`get_session_conversation_impl`] and the `/linked` reads, under
//! the same scope those routes read with — the whole tenant on the console,
//! the caller's [`PortalDataScope`] on the portal, its linked sessions passed
//! through `for_member` like the portal's `/linked`. Each export is audited
//! like a mutation (`AUDITED_READS`), the level it ran at in the recorded
//! query.
//!
//! The work is bounded three ways: each session is trimmed to the level as
//! it is read and measured, so a document over [`SESSION_EXPORT_MAX_BYTES`]
//! at that level is refused before the next is read; each session's
//! redaction runs on the blocking pool (the database connection still held),
//! and the final assembly and serialisation run there once it is released;
//! and a replica builds at most [`SESSION_EXPORT_MAX_CONCURRENT`]
//! exports at once, one of them for each organisation ([`Slots`]).

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use axum::extract::{Path, Query};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, MethodRouter};
use axum::Extension;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use streamscope_core::ids::WorkspaceId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::audit::{
    get_session_conversation_impl, LinkedSessionsQuery, ResponseFormat, SessionLinkKind, SessionNotFound,
    LINKED_SESSIONS_MAX_LIMIT,
};
use super::portal::{PortalDataScope, PortalScopeQuery};
use super::portal_auth::PortalUser;
use super::portal_pages::HiddenPages;
use super::portal_view::MemberView;
use super::{ApiError, ApiErrorCode, ApiErrorResponse};
use crate::audit_store::ownership::assert_session_owned;
use crate::audit_store::sessions::{linked_sessions_in_portal_scope, linked_sessions_tenant_wide};
use crate::audit_store::AuditScope;
use crate::conversation::export::{
    ExportLevel, ExportRedactor, RedactedLinked, RedactedSession, SessionExportHeader,
    SessionExportQuery, SESSION_EXPORT_MAX_BYTES, SESSION_EXPORT_MAX_LINKED, SESSION_EXPORT_MAX_LINK_DEPTH,
};
use crate::conversation::otlp::{self, SessionTraces};
use crate::conversation::ConversationEvent;
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::middleware::audit_common::AuditedQuery;
use crate::AdminState;

/// How many exports one replica builds at once. Each holds up to a document
/// of [`SESSION_EXPORT_MAX_BYTES`] several times over while it is redacted and
/// serialised; past this, an export is refused (503 `session_export_busy`),
/// never queued. A slot is held until the last blocking task the export
/// started ends — each holds a share of it — not by the request, which a
/// client that hangs up drops while that work goes on.
pub const SESSION_EXPORT_MAX_CONCURRENT: usize = 2;

static EXPORTS_IN_FLIGHT: LazyLock<Slots> = LazyLock::new(|| Slots::new(SESSION_EXPORT_MAX_CONCURRENT));

/// The exports a replica builds at once, and whose they are: each
/// organisation has at most one, so no organisation can hold every slot and
/// have the others refused.
struct Slots {
    all: Arc<Semaphore>,
    tenants: Arc<Mutex<HashSet<TenantId>>>,
}

/// One export's place in [`Slots`], given back when the last share of it drops.
pub(crate) struct Slot {
    tenant: TenantId,
    tenants: Arc<Mutex<HashSet<TenantId>>>,
    _permit: OwnedSemaphorePermit,
}

impl Slots {
    fn new(max: usize) -> Self {
        Self { all: Arc::new(Semaphore::new(max)), tenants: Arc::default() }
    }

    /// A slot for `tenant`, or the refusal that says which limit is reached.
    fn take(&self, tenant: TenantId) -> Result<Slot, ApiError> {
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        if tenants.contains(&tenant) {
            return Err(busy("another session export of your organization is running: try again when it ends"));
        }
        let permit = self
            .all
            .clone()
            .try_acquire_owned()
            .map_err(|_| busy("too many session exports are running now: try again in a moment"))?;
        tenants.insert(tenant);
        Ok(Slot { tenant, tenants: self.tenants.clone(), _permit: permit })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.tenant);
    }
}

/// The portal export route, `GET` only like the console's.
pub fn portal_export_route() -> MethodRouter<Arc<AdminState>> {
    get(my_session_export).head(refuse_head)
}

/// 405 for a `HEAD` on an export route, naming the one method it serves.
async fn refuse_head() -> Response {
    let mut response = ApiError {
        status: StatusCode::METHOD_NOT_ALLOWED,
        message: "an export is read with GET".into(),
        error_type: "invalid_request",
        code: ApiErrorCode::MethodNotAllowed,
    }
    .into_response();
    response.headers_mut().insert(header::ALLOW, header::HeaderValue::from_static("GET"));
    response
}

/// `result` as the answer, success or refusal alike, stating the query the
/// export ran at for its audit row.
fn stamped(result: Result<Response, ApiError>, stated: String) -> Response {
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    response.extensions_mut().insert(AuditedQuery(stated));
    response
}

/// Export a session — the conversation as replay shows it, with its linked
/// sessions — at a redaction level.
#[utoipa::path(
    get,
    path = "/sessions/{session_id}/export",
    tag = "Sessions",
    params(("session_id" = Uuid, Path, description = "Session ID"), SessionExportQuery),
    responses(
        (status = 200, description = "The session as OpenTelemetry traces (an OTLP/JSON `ExportTraceServiceRequest`, GenAI semantic conventions), sent as an attachment", body = SessionTraces),
        (status = 400, description = "An unknown `level`", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "No session carries this id (`session_not_found`)", body = ApiErrorResponse),
        (status = 413, description = "The document at this level, linked sessions included, is over the export limit (`session_export_too_large`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
        (status = 503, description = "An export of the same organisation is running, or as many exports as this replica builds at once are; retry shortly (`session_export_busy`)", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn export_session(
    db: TenantConn,
    Path(session_id): Path<Uuid>,
    Query(q): Query<SessionExportQuery>,
) -> Response {
    let level = q.level.unwrap_or_default();
    stamped(export_console(db, session_id, level).await, format!("level={}", level.as_str()))
}

async fn export_console(mut db: TenantConn, session_id: Uuid, level: ExportLevel) -> Result<Response, ApiError> {
    let tenant_id = db.tenant_id();
    let permit = Arc::new(EXPORTS_IN_FLIGHT.take(tenant_id)?);
    let doc = {
        let mut source = DbSource { conn: db.conn(), tenant_id, level, reader: Reader::Console };
        collect(&mut source, session_id, level, Limits::DEFAULT, &permit).await?
    };
    // The reads are done: the connection goes back to the pool before the
    // redaction's CPU work.
    drop(db);
    respond(doc, session_id, level, permit).await
}

/// Export one of the caller's sessions, as `/sessions/{id}/conversation`
/// shows it, at a redaction level — where every workspace they act in allows
/// it.
#[utoipa::path(
    get,
    path = "/api/v1/portal/sessions/{id}/export",
    tag = "Portal",
    params(("id" = Uuid, Path, description = "Session id"), PortalScopeQuery, SessionExportQuery),
    responses(
        (status = 200, description = "The session as OpenTelemetry traces (an OTLP/JSON `ExportTraceServiceRequest`, GenAI semantic conventions), sent as an attachment; never the raw wire view", body = SessionTraces),
        (status = 400, description = "An unknown `level`", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "The Sessions page is hidden for the caller's workspaces (`portal_page_hidden`), or a workspace they act in does not allow session export (`portal_export_disabled`)", body = ApiErrorResponse),
        (status = 404, description = "Session not found or not the caller's to read (`session_not_found`)", body = ApiErrorResponse),
        (status = 413, description = "The document at this level, linked sessions included, is over the export limit (`session_export_too_large`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
        (status = 503, description = "An export of the same organisation is running, or as many exports as this replica builds at once are; retry shortly (`session_export_busy`)", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn my_session_export(
    db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Extension(hidden): Extension<HiddenPages>,
    Path(session_id): Path<Uuid>,
    Query(scope_q): Query<PortalScopeQuery>,
    Query(q): Query<SessionExportQuery>,
) -> Response {
    let level = q.level.unwrap_or_default();
    let mut stated = format!("level={}", level.as_str());
    if let Some(ws) = scope_q.workspace_id {
        stated.push_str(&format!("&workspace_id={ws}"));
    }
    let result = match export_allowed(hidden) {
        Ok(()) => export_portal(db, &user, session_id, scope_q.workspace_id.map(WorkspaceId::new), level).await,
        Err(refused) => Err(refused),
    };
    stamped(result, stated)
}

/// The portal's gate: an export only where every workspace the caller acts
/// in allows it, as `portal_auth` resolved it.
fn export_allowed(hidden: HiddenPages) -> Result<(), ApiError> {
    if hidden.export_allowed() {
        Ok(())
    } else {
        Err(ApiError::forbidden("session export is not allowed for your workspaces").code(ApiErrorCode::PortalExportDisabled))
    }
}

async fn export_portal(
    mut db: TenantConn,
    user: &PortalUser,
    session_id: Uuid,
    workspace_id: Option<WorkspaceId>,
    level: ExportLevel,
) -> Result<Response, ApiError> {
    let tenant_id = db.tenant_id();
    let permit = Arc::new(EXPORTS_IN_FLIGHT.take(tenant_id)?);
    let scope = PortalDataScope::resolve(db.conn(), user, workspace_id.map(WorkspaceId::uuid)).await?;
    assert_session_owned(db.conn(), session_id, &scope).await?;
    let doc = {
        let mut source = DbSource { conn: db.conn(), tenant_id, level, reader: Reader::Portal(&scope) };
        collect(&mut source, session_id, level, Limits::DEFAULT, &permit).await?
    };
    drop(db);
    respond(doc, session_id, level, permit).await
}

/// The refusal of an export there is no slot for.
fn busy(why: &str) -> ApiError {
    ApiError::service_unavailable(why).code(ApiErrorCode::SessionExportBusy)
}

/// The refusal of a document over the limit at `level`. A lower level is
/// named only where one can help: `metadata` carries no content.
fn too_large(level: ExportLevel, max_bytes: usize) -> ApiError {
    let mut msg = format!(
        "the export of this session and its linked sessions, at the {} level, is larger than the limit of {} MiB",
        level.as_str(),
        max_bytes / (1024 * 1024)
    );
    if level != ExportLevel::Metadata {
        msg.push_str("; the metadata level, which has no content, may fit");
    }
    ApiError::payload_too_large(msg).code(ApiErrorCode::SessionExportTooLarge)
}

/// The answer to a document that does not serialise — a bug, logged.
fn serialise_failed(e: serde_json::Error) -> ApiError {
    tracing::error!("export_session serialise: {e}");
    ApiError::internal("Failed to export session")
}

/// What an export may hold.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    max_bytes: usize,
    max_depth: usize,
    max_linked: usize,
}

impl Limits {
    pub(crate) const DEFAULT: Self = Self {
        max_bytes: SESSION_EXPORT_MAX_BYTES,
        max_depth: SESSION_EXPORT_MAX_LINK_DEPTH,
        max_linked: SESSION_EXPORT_MAX_LINKED,
    };
}

/// Where an export reads its sessions from.
pub(crate) trait ExportSource {
    /// A session's header and events, as its reader's conversation endpoint
    /// answers them; `None` when there is no such session for this reader.
    async fn read(&mut self, id: Uuid) -> Result<Option<(SessionExportHeader, Vec<ConversationEvent>)>, ApiError>;
    /// The sessions linked to `id` its reader's `/linked` route returns (its
    /// parent excepted, at most [`LINKED_SESSIONS_MAX_LIMIT`]), each with what
    /// it is to `id`.
    async fn children(&mut self, id: Uuid) -> Result<Vec<(Uuid, SessionLinkKind)>, ApiError>;
    /// How a session linked to the exported one travels with it, or `None`
    /// when this reader is not given it. A file holds every one its reader
    /// may read, at the file's own level.
    async fn admit(&mut self, _id: Uuid, level: ExportLevel) -> Result<Option<Admitted>, ApiError> {
        Ok(Some(Admitted { level, about: Vec::new() }))
    }
    /// What makes the redactor of `level`.
    fn redactor(&self, level: ExportLevel) -> ExportRedactor {
        ExportRedactor::new(level)
    }
}

/// How a linked session travels.
pub(crate) struct Admitted {
    /// Never above the exported session's.
    pub level: ExportLevel,
    /// What every span of it also says.
    pub about: Vec<(&'static str, String)>,
}

/// Who an export is read for: what it may contain follows.
#[derive(Clone, Copy)]
pub(crate) enum Reader<'a> {
    /// The console: the whole tenant, the raw wire view at `full`.
    Console,
    /// A portal member: their scope, never the raw view.
    Portal(&'a PortalDataScope),
    /// A destination: what the console reads, with the turns and the calls of
    /// one workspace alone.
    Workspace(Uuid),
}

/// The database, as `reader` reads it.
pub(crate) struct DbSource<'a> {
    pub(crate) conn: &'a mut Scoped,
    pub(crate) tenant_id: TenantId,
    pub(crate) level: ExportLevel,
    pub(crate) reader: Reader<'a>,
}

impl ExportSource for DbSource<'_> {
    async fn read(&mut self, id: Uuid) -> Result<Option<(SessionExportHeader, Vec<ConversationEvent>)>, ApiError> {
        let format = match (self.reader, self.level) {
            (Reader::Console | Reader::Workspace(_), ExportLevel::Full) => ResponseFormat::ParsedRaw,
            _ => ResponseFormat::Parsed,
        };
        let scope = match self.reader {
            Reader::Console => AuditScope::tenant(None, None),
            Reader::Workspace(workspace) => AuditScope::tenant(None, None).only_of(workspace),
            Reader::Portal(scope) => {
                // A session the member could not open themselves is not
                // theirs to export — the same gate as the conversation's.
                match assert_session_owned(self.conn, id, scope).await {
                    Ok(()) => {}
                    Err(e) if e.status == axum::http::StatusCode::NOT_FOUND => return Ok(None),
                    Err(e) => return Err(e),
                }
                AuditScope::portal(scope)
            }
        };
        let conv = match get_session_conversation_impl(self.conn, self.tenant_id, id, format, &scope).await {
            Ok(conv) => conv,
            Err(e) if e.downcast_ref::<SessionNotFound>().is_some() => return Ok(None),
            Err(e) => return Err(SessionNotFound::into_api_error(e, "export_session")),
        };
        let conv = match self.reader {
            Reader::Console | Reader::Workspace(_) => conv,
            Reader::Portal(_) => conv.for_member(),
        };
        let mut header = SessionExportHeader::from_conversation(conv);
        // A sub-agent of another workspace is not this one's to tell about; one
        // that travels states its own alert.
        if let (Reader::Workspace(_), Some(links)) = (self.reader, &mut header.0.links) {
            links.sub_agent_finding = None;
        }
        Ok(Some(header))
    }

    async fn children(&mut self, id: Uuid) -> Result<Vec<(Uuid, SessionLinkKind)>, ApiError> {
        let which = LinkedSessionsQuery { kind: None, limit: Some(LINKED_SESSIONS_MAX_LIMIT) };
        let linked = match self.reader {
            Reader::Console | Reader::Workspace(_) => linked_sessions_tenant_wide(self.conn, id, which).await?,
            Reader::Portal(scope) => linked_sessions_in_portal_scope(self.conn, id, scope, which).await?.for_member(),
        };
        Ok(linked
            .children
            .into_iter()
            .map(|c| (c.session_id, c.link.map_or(SessionLinkKind::SubAgent, |l| l.kind)))
            .collect())
    }
}

/// How many sessions `header`'s session has linked to it, as its own
/// conversation counts them for the reader.
fn linked_count(header: &SessionExportHeader) -> usize {
    header.links.as_ref().map_or(0, |l| {
        usize::try_from(l.sub_agents).unwrap_or(0) + usize::from(l.continued_in.is_some())
    })
}

/// An export as it is read: each session already in the form the document
/// carries it, the redactor that made them, and what they weigh.
pub(crate) struct Staged {
    level: ExportLevel,
    exported_at: chrono::DateTime<chrono::Utc>,
    redactor: ExportRedactor,
    root: RedactedSession,
    linked: Vec<RedactedLinked>,
    linked_truncated: bool,
}

/// `header` and `events` redacted by `redactor` on the blocking pool: the
/// redactor back, the session as the document carries it and its weight.
async fn redact_off_the_runtime<P: Send + Sync + 'static>(
    permit: &Arc<P>,
    redactor: ExportRedactor,
    header: SessionExportHeader,
    events: Vec<ConversationEvent>,
) -> Result<(ExportRedactor, RedactedSession, usize), ApiError> {
    off_the_runtime(permit.clone(), move || {
        let mut redactor = redactor;
        let session = redactor.session(header, events)?;
        let bytes = session.json_bytes();
        Ok::<_, serde_json::Error>((redactor, session, bytes))
    })
    .await?
    .map_err(serialise_failed)
}

/// The export of `root` at `level`: each session read, redacted at once on
/// the blocking pool — so only the redacted form is held, its media bytes
/// already named — and measured, refused once over `limits.max_bytes`, never
/// cut; the linked graph walked breadth first, each session once, within
/// `limits`' depth and count; `linked_truncated` when a bound cut it.
pub(crate) async fn collect<S: ExportSource, P: Send + Sync + 'static>(
    source: &mut S,
    root: Uuid,
    level: ExportLevel,
    limits: Limits,
    permit: &Arc<P>,
) -> Result<Staged, ApiError> {
    let Some((header, events)) = source.read(root).await? else {
        return Err(ApiError::not_found(SessionNotFound(root).to_string(), ApiErrorCode::SessionNotFound));
    };
    let root_links = linked_count(&header);
    let (redactor, root_session, mut size) = redact_off_the_runtime(permit, source.redactor(level), header, events).await?;
    if size > limits.max_bytes {
        return Err(too_large(level, limits.max_bytes));
    }
    let mut staged = Staged {
        level,
        exported_at: chrono::Utc::now(),
        redactor,
        root: root_session,
        linked: Vec::new(),
        linked_truncated: false,
    };

    let mut seen: HashSet<Uuid> = HashSet::from([root]);
    let mut queue: VecDeque<(Uuid, usize, usize)> = VecDeque::from([(root, 0, root_links)]);
    'walk: while let Some((parent, depth, counted)) = queue.pop_front() {
        let children = source.children(parent).await?;
        // A read is one page: a full page short of what the session counts
        // was cut by it.
        if children.len() >= LINKED_SESSIONS_MAX_LIMIT as usize && counted > children.len() {
            staged.linked_truncated = true;
        }
        for (child, kind) in children {
            if !seen.insert(child) {
                continue;
            }
            if depth + 1 > limits.max_depth || staged.linked.len() >= limits.max_linked {
                staged.linked_truncated = true;
                break 'walk;
            }
            let Some(Admitted { level: own, about }) = source.admit(child, level).await? else {
                staged.linked_truncated = true;
                continue;
            };
            // Linked a moment ago, gone now (a purge): not part of it.
            let Some((header, events)) = source.read(child).await? else { continue };
            let counted = linked_count(&header);
            // One pseudonym map runs across a level's sessions.
            let same = own == level;
            let redactor = if same { std::mem::replace(&mut staged.redactor, source.redactor(level)) } else { source.redactor(own) };
            let (redactor, session, bytes) = redact_off_the_runtime(permit, redactor, header, events).await?;
            if same {
                staged.redactor = redactor;
            }
            size += bytes;
            if size > limits.max_bytes {
                return Err(too_large(level, limits.max_bytes));
            }
            staged.linked.push(RedactedLinked { kind, parent_session_id: parent, level: own, about, session });
            queue.push_back((child, depth + 1, counted));
        }
    }
    Ok(staged)
}

/// The staged export assembled and serialised, refused when the bytes are
/// over `max_bytes` — the limit itself, whatever the measure before it said.
fn finish(staged: Staged, max_bytes: usize) -> Result<Vec<u8>, ApiError> {
    let level = staged.level;
    let (document, _) = document(staged, Told::default())?;
    let body = serde_json::to_vec(&document).map_err(serialise_failed)?;
    if body.len() > max_bytes {
        return Err(too_large(level, max_bytes));
    }
    Ok(body)
}

/// What a document says beside its sessions. A file says nothing more.
#[derive(Default)]
pub(crate) struct Told {
    /// What every span of the exported session also says.
    pub about: Vec<(&'static str, String)>,
    pub reasons: Vec<String>,
    pub project: Option<String>,
    /// See [`otlp::Document::hold`].
    pub hold: bool,
}

/// The staged export as its OpenTelemetry document, and when to write it again
/// ([`otlp::document`]).
pub(crate) fn document(staged: Staged, told: Told) -> Result<(ExportTraceServiceRequest, Option<chrono::DateTime<chrono::Utc>>), ApiError> {
    let Staged { level, exported_at, redactor: _, root, linked, linked_truncated } = staged;
    let mut sessions = vec![otlp::SessionPart {
        session: root.session,
        events: root.events,
        link: None,
        level,
        about: told.about,
    }];
    for RedactedLinked { kind, parent_session_id, level, about, session } in linked {
        sessions.push(otlp::SessionPart {
            session: session.session,
            events: session.events,
            link: Some((serde_json::to_value(kind).map_err(serialise_failed)?, parent_session_id.to_string())),
            level,
            about,
        });
    }
    let about = otlp::Document { exported_at, redaction: level.as_str(), linked_truncated, reasons: told.reasons, project: told.project, hold: told.hold };
    Ok(otlp::document(&about, sessions))
}

/// `work` on the blocking pool, holding a share of the export's `permit` until
/// it ends — whatever becomes of the request awaiting it.
pub(crate) async fn off_the_runtime<T: Send + 'static, P: Send + Sync + 'static>(
    permit: Arc<P>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(move || {
        let _held = permit;
        work()
    })
    .await
    .map_err(|e| {
        tracing::error!("export_session task: {e}");
        ApiError::internal("Failed to export session")
    })
}

/// The export's answer: [`finish`] on the blocking pool under `permit`, sent
/// as an attachment.
async fn respond<P: Send + Sync + 'static>(
    staged: Staged,
    session_id: Uuid,
    level: ExportLevel,
    permit: Arc<P>,
) -> Result<Response, ApiError> {
    let body = off_the_runtime(permit, move || finish(staged, SESSION_EXPORT_MAX_BYTES)).await??;
    let disposition = format!("attachment; filename=\"session-{session_id}-{}.json\"", level.as_str());
    Ok((
        [(header::CONTENT_TYPE, "application/json".to_string()), (header::CONTENT_DISPOSITION, disposition)],
        body,
    )
        .into_response())
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    // `GET` only. A `HEAD` would run the whole export to send no body,
    // unaudited (only the `GET` is an audited read): refused.
    let (schemas, paths, export) = routes!(export_session);
    OpenApiRouter::new().routes((schemas, paths, export.head(refuse_head)))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::routes::audit::{ConversationSummary, LinkedCounts};

    /// A message of `len` bytes of text.
    fn message(len: usize) -> ConversationEvent {
        ConversationEvent::Message {
            role: "user".into(),
            content: "x".repeat(len),
            client_text: None,
            thinking: None,
            turn: 1,
            is_new: true,
            is_from_history: false,
            metadata: None,
            raw: None,
            guardrails: Vec::new(),
            citations: Vec::new(),
        }
    }

    fn header(id: Uuid, sub_agents: usize) -> SessionExportHeader {
        SessionExportHeader {
            session_id: id,
            model: "m".into(),
            user_email: None,
            workspace_name: None,
            key_name: None,
            client_ip: None,
            end_user: None,
            end_user_groups: Vec::new(),
            summary: ConversationSummary {
                total_turns: 1,
                total_tokens: 1,
                total_input_tokens: 1,
                total_output_tokens: 0,
                total_cache_creation_tokens: None,
                total_cache_read_tokens: None,
                total_reasoning_tokens: None,
                spend: None,
                duration_ms: 1,
                started_at: None,
                ended_at: None,
            },
            finding: None,
            flag: None,
            alert_level: None,
            alert_expert_axis: None,
            alert_note: None,
            link: None,
            links: (sub_agents > 0).then(|| LinkedCounts {
                sub_agents: i64::try_from(sub_agents).unwrap_or(i64::MAX),
                continued_in: None,
                sub_agent_finding: None,
            }),
            client_session_id: None,
            turn_params: Vec::new(),
        }
    }

    /// Sessions in memory: each one's message size, the sub-agents it counts
    /// and the ones a read returns (a page of at most the store's limit).
    #[derive(Default, Clone)]
    struct Fake {
        sessions: HashMap<Uuid, (usize, usize, Vec<Uuid>)>,
    }

    impl Fake {
        fn add(&mut self, id: Uuid, len: usize, counted: usize, children: Vec<Uuid>) {
            self.sessions.insert(id, (len, counted, children));
        }

        /// A root and a chain `n` deep below it.
        fn chain(n: usize) -> (Self, Uuid) {
            let ids: Vec<Uuid> = (0..=n).map(|_| Uuid::new_v4()).collect();
            let mut f = Self::default();
            for (i, id) in ids.iter().enumerate() {
                let next: Vec<Uuid> = ids.get(i + 1).copied().into_iter().collect();
                f.add(*id, 10, next.len(), next);
            }
            (f, ids[0])
        }

        /// A root with `n` sub-agents, which it counts as `counted`; a read
        /// returns at most the store's page of them.
        fn fan(n: usize, counted: usize) -> (Self, Uuid) {
            let root = Uuid::new_v4();
            let kids: Vec<Uuid> = (0..n).map(|_| Uuid::new_v4()).collect();
            let mut f = Self::default();
            for k in &kids {
                f.add(*k, 10, 0, Vec::new());
            }
            let page = kids.into_iter().take(LINKED_SESSIONS_MAX_LIMIT as usize).collect();
            f.add(root, 10, counted, page);
            (f, root)
        }
    }

    impl ExportSource for Fake {
        async fn read(&mut self, id: Uuid) -> Result<Option<(SessionExportHeader, Vec<ConversationEvent>)>, ApiError> {
            Ok(self.sessions.get(&id).map(|(len, counted, _)| (header(id, *counted), vec![message(*len)])))
        }

        async fn children(&mut self, id: Uuid) -> Result<Vec<(Uuid, SessionLinkKind)>, ApiError> {
            Ok(self
                .sessions
                .get(&id)
                .map(|(_, _, kids)| kids.iter().map(|k| (*k, SessionLinkKind::SubAgent)).collect())
                .unwrap_or_default())
        }
    }

    /// A share of a fresh export permit.
    fn permit() -> Arc<OwnedSemaphorePermit> {
        Arc::new(Arc::new(Semaphore::new(1)).try_acquire_owned().expect("a permit"))
    }

    fn limits(max_bytes: usize) -> Limits {
        Limits { max_bytes, ..Limits::DEFAULT }
    }

    /// The limit is the level's: a session too big at `full` still exports
    /// at `metadata`, which carries none of its text.
    #[tokio::test]
    async fn a_session_too_big_to_export_whole_still_exports_as_metadata() {
        let root = Uuid::new_v4();
        let mut f = Fake::default();
        f.add(root, 4000, 0, Vec::new());
        let refused = collect(&mut f, root, ExportLevel::Full, limits(2000), &permit()).await.err().expect("full is over the limit");
        assert_eq!(refused.code, ApiErrorCode::SessionExportTooLarge);
        assert!(refused.message.contains("metadata level"), "{}", refused.message);
        let meta = collect(&mut f, root, ExportLevel::Metadata, limits(2000), &permit()).await;
        assert!(meta.is_ok(), "metadata carries no content and fits");
    }

    #[tokio::test]
    async fn a_metadata_refusal_names_no_lower_level() {
        let root = Uuid::new_v4();
        let mut f = Fake::default();
        f.add(root, 10, 0, Vec::new());
        let refused = collect(&mut f, root, ExportLevel::Metadata, limits(10), &permit()).await.err().expect("over");
        assert_eq!(refused.code, ApiErrorCode::SessionExportTooLarge);
        assert!(!refused.message.contains("may fit"), "{}", refused.message);
    }

    /// The final bytes are the limit, on both sides of it.
    #[tokio::test]
    async fn the_final_limit_holds_on_both_sides() {
        let root = Uuid::new_v4();
        let mut f = Fake::default();
        f.add(root, 500, 0, Vec::new());
        // One export time for all three: its text is shorter when its nanoseconds
        // end in zeros.
        let doc = async || {
            let mut doc = collect(&mut f.clone(), root, ExportLevel::Full, Limits::DEFAULT, &permit()).await.expect("collects");
            doc.exported_at = chrono::DateTime::UNIX_EPOCH;
            doc
        };
        let len = finish(doc().await, usize::MAX).expect("finishes").len();
        assert!(finish(doc().await, len).is_ok(), "exactly the limit is allowed");
        let over = finish(doc().await, len - 1).expect_err("one byte over is refused");
        assert_eq!(over.code, ApiErrorCode::SessionExportTooLarge);
    }

    #[tokio::test]
    async fn an_unknown_session_is_not_found() {
        let err = collect(&mut Fake::default(), Uuid::new_v4(), ExportLevel::Full, Limits::DEFAULT, &permit())
            .await
            .err()
            .expect("404");
        assert_eq!(err.code, ApiErrorCode::SessionNotFound);
    }

    #[tokio::test]
    async fn the_walk_stops_at_its_depth_and_says_so() {
        let depth = SESSION_EXPORT_MAX_LINK_DEPTH;
        let (mut f, root) = Fake::chain(depth);
        let doc = collect(&mut f, root, ExportLevel::Metadata, Limits::DEFAULT, &permit()).await.expect("collects");
        assert_eq!(doc.linked.len(), depth);
        assert!(!doc.linked_truncated, "a chain exactly as deep as the bound is whole");

        let (mut f, root) = Fake::chain(depth + 2);
        let doc = collect(&mut f, root, ExportLevel::Metadata, Limits::DEFAULT, &permit()).await.expect("collects");
        assert_eq!(doc.linked.len(), depth);
        assert!(doc.linked_truncated);
        // Each links to the one before it.
        assert_eq!(doc.linked[0].parent_session_id, root);
        assert_eq!(doc.linked[1].parent_session_id.to_string(), doc.linked[0].session.session["session_id"]);
    }

    #[tokio::test]
    async fn the_walk_stops_at_its_count_and_says_so() {
        let max = 3;
        let (mut f, root) = Fake::fan(max, max);
        let doc = collect(&mut f, root, ExportLevel::Metadata, Limits { max_linked: max, ..Limits::DEFAULT }, &permit())
            .await
            .expect("collects");
        assert_eq!(doc.linked.len(), max);
        assert!(!doc.linked_truncated, "exactly as many as the bound is whole");

        let (mut f, root) = Fake::fan(max + 1, max + 1);
        let doc = collect(&mut f, root, ExportLevel::Metadata, Limits { max_linked: max, ..Limits::DEFAULT }, &permit())
            .await
            .expect("collects");
        assert_eq!(doc.linked.len(), max);
        assert!(doc.linked_truncated);
    }

    /// An organisation holds one slot at most, so the next one still finds
    /// one; the replica's own limit holds after that, and a slot given back
    /// serves both again.
    #[test]
    fn an_organisation_never_holds_every_slot() {
        let slots = Slots::new(2);
        let [a, b, c] = [Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3)].map(TenantId::from_row);
        let refused = |tenant| {
            let e = slots.take(tenant).err().expect("refused");
            assert_eq!((e.status, e.code), (StatusCode::SERVICE_UNAVAILABLE, ApiErrorCode::SessionExportBusy));
            e.message
        };
        let first = Arc::new(slots.take(a).expect("a slot"));
        assert!(refused(a).contains("your organization"));
        let second = slots.take(b).expect("another organisation is served");
        assert!(refused(c).contains("too many"), "the replica is full");
        // A share still held keeps the slot.
        let share = first.clone();
        drop(first);
        assert!(refused(a).contains("your organization"));
        drop(share);
        let again = slots.take(a).expect("given back");
        drop((second, again));
        // A refusal took nothing.
        let _c = slots.take(c).expect("a slot");
        let _b = slots.take(b).expect("both are free");
    }

    /// The permit outlives a request that is dropped while its work runs:
    /// the replica's cap counts the work, not the connection.
    #[tokio::test]
    async fn the_permit_is_held_until_the_blocking_work_ends() {
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::new(sem.clone().try_acquire_owned().expect("a permit"));
        // A per-session redaction and the final assembly, each holding a
        // share; each runs until the test lets it end.
        let (release_session, session_waits) = std::sync::mpsc::channel::<()>();
        let (release_finish, finish_waits) = std::sync::mpsc::channel::<()>();
        let (session_started, on_session) = tokio::sync::oneshot::channel::<()>();
        let (finish_started, on_finish) = tokio::sync::oneshot::channel::<()>();
        let request = {
            let permit = permit.clone();
            tokio::spawn(async move {
                let session = off_the_runtime(permit.clone(), move || {
                    let _ = session_started.send(());
                    let _ = session_waits.recv();
                });
                let finish = off_the_runtime(permit, move || {
                    let _ = finish_started.send(());
                    let _ = finish_waits.recv();
                });
                let _ = tokio::join!(session, finish);
            })
        };
        drop(permit);
        on_session.await.expect("the redaction starts");
        on_finish.await.expect("the assembly starts");
        // The client hangs up: the request awaiting both is dropped.
        request.abort();
        let _ = request.await;
        assert_eq!(sem.available_permits(), 0, "both still run and hold the permit");
        release_session.send(()).expect("the redaction is waiting");
        tokio::task::yield_now().await;
        assert_eq!(sem.available_permits(), 0, "the assembly still runs and still holds it");
        release_finish.send(()).expect("the assembly is waiting");
        let freed = tokio::time::timeout(std::time::Duration::from_secs(10), sem.acquire()).await;
        assert!(freed.is_ok(), "released when the last task ends");
    }

    /// A refusal names the level the export ran at, like a success does.
    #[test]
    fn every_answer_states_its_query_for_the_audit_row() {
        for result in [Ok(().into_response()), Err(too_large(ExportLevel::Full, 1)), Err(busy("full"))] {
            let response = stamped(result, "level=redacted".into());
            let stated = response.extensions().get::<AuditedQuery>().map(|q| q.0.clone());
            assert_eq!(stated.as_deref(), Some("level=redacted"));
        }
    }

    #[test]
    fn the_portal_exports_only_where_it_is_allowed() {
        let refused = export_allowed(HiddenPages::default()).expect_err("off by default");
        assert_eq!(refused.code, ApiErrorCode::PortalExportDisabled);
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(export_allowed(HiddenPages::new(false, false).with_export_allowed(true)).is_ok());
    }

    #[test]
    fn a_session_counts_its_sub_agents_and_its_continuation() {
        let mut h = header(Uuid::new_v4(), 2);
        assert_eq!(linked_count(&h), 2);
        if let Some(l) = &mut h.links {
            l.continued_in = Some(Uuid::new_v4());
        }
        assert_eq!(linked_count(&h), 3);
        assert_eq!(linked_count(&header(Uuid::new_v4(), 0)), 0);
    }

    /// What `level` sends of a session of `len` bytes of text, measured as the
    /// walk measures it.
    fn measured(id: Uuid, len: usize, counted: usize, level: ExportLevel) -> usize {
        ExportRedactor::new(level).session(header(id, counted), vec![message(len)]).expect("redacts").json_bytes()
    }

    /// The root alone, and the root with a linked session, on both sides of
    /// the limit: the walk adds each session to what it has read.
    #[tokio::test]
    async fn the_walk_measures_every_session_it_reads_on_both_sides_of_the_limit() {
        let (root, child) = (Uuid::new_v4(), Uuid::new_v4());
        let mut f = Fake::default();
        f.add(root, 300, 1, vec![child]);
        f.add(child, 500, 0, Vec::new());
        let level = ExportLevel::Full;
        let (r, c) = (measured(root, 300, 1, level), measured(child, 500, 0, level));
        let at = |max_bytes| {
            let mut f = f.clone();
            async move { collect(&mut f, root, level, limits(max_bytes), &permit()).await }
        };
        assert!(at(r + c).await.is_ok(), "exactly the limit, root and child");
        assert_eq!(at(r + c - 1).await.err().map(|e| e.code), Some(ApiErrorCode::SessionExportTooLarge));
        assert_eq!(at(r + c / 2).await.err().map(|e| e.code), Some(ApiErrorCode::SessionExportTooLarge));
        let mut alone = Fake::default();
        alone.add(root, 300, 0, Vec::new());
        let r0 = measured(root, 300, 0, level);
        assert!(collect(&mut alone.clone(), root, level, limits(r0), &permit()).await.is_ok(), "exactly the limit, root alone");
        assert!(collect(&mut alone, root, level, limits(r0 - 1), &permit()).await.is_err());
    }

    /// The answer: the document as an attachment named for the session and
    /// the level.
    #[tokio::test]
    async fn an_export_is_answered_as_a_named_json_attachment() {
        let root = Uuid::new_v4();
        let mut f = Fake::default();
        f.add(root, 10, 0, Vec::new());
        let doc = collect(&mut f, root, ExportLevel::Metadata, Limits::DEFAULT, &permit()).await.expect("collects");
        let response = respond(doc, root, ExportLevel::Metadata, permit()).await.expect("answers");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let disposition = response.headers()[header::CONTENT_DISPOSITION].to_str().expect("ascii").to_string();
        assert_eq!(disposition, format!("attachment; filename=\"session-{root}-metadata.json\""));
        let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.expect("a body");
        let doc: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let attribute = |of: &serde_json::Value, key: &str| {
            of["attributes"].as_array().and_then(|all| all.iter().find(|a| a["key"] == key)).map(|a| a["value"]["stringValue"].clone())
        };
        let resource = &doc["resourceSpans"][0];
        assert_eq!(attribute(&resource["resource"], "streamscope.redaction"), Some("metadata".into()));
        let turn = &resource["scopeSpans"][0]["spans"][0];
        assert_eq!(attribute(turn, "gen_ai.conversation.id"), Some(root.to_string().into()));
    }

    /// A read returns one page of the store's limit: exactly that many is
    /// whole; a session counting more than the page was cut by it.
    #[tokio::test]
    async fn a_full_page_is_cut_only_when_the_session_counts_more() {
        let page = LINKED_SESSIONS_MAX_LIMIT as usize;
        let (mut f, root) = Fake::fan(page, page);
        let doc = collect(&mut f, root, ExportLevel::Metadata, Limits::DEFAULT, &permit()).await.expect("collects");
        assert_eq!(doc.linked.len(), page);
        assert!(!doc.linked_truncated, "exactly one page is the whole graph");

        let (mut f, root) = Fake::fan(page + 1, page + 1);
        let doc = collect(&mut f, root, ExportLevel::Metadata, Limits { max_linked: page + 10, ..Limits::DEFAULT }, &permit())
            .await
            .expect("collects");
        assert_eq!(doc.linked.len(), page, "the read returns one page");
        assert!(doc.linked_truncated, "the session counts one more than the page");
    }
}
