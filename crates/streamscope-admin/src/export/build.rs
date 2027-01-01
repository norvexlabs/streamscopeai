//! A session as a destination may hold it: the document a download gives, read
//! confined to the session's workspace and redacted for the destination.

use std::sync::{Arc, LazyLock};

use chrono::{DateTime, Utc};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use streamscope_core::ids::WorkspaceId;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::rules::TenantRules;
use crate::conversation::export::{hmac_sha256, ExportLevel, ExportRedactor, SessionExportHeader};
use crate::conversation::ConversationEvent;
use crate::db::tenant::{Scoped, TenantId};
use crate::db::Db;
use crate::routes::audit::SessionLinkKind;
use crate::routes::session_export::{collect, document, off_the_runtime, Admitted, DbSource, ExportSource, Limits, Reader, Told};
use crate::routes::ApiError;

/// One session is built for a destination at a time, apart from the downloads'
/// own bound: a send never makes a download wait or be refused.
static BUILDING: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1)));

/// The key a destination's pseudonyms are made with, derived from the
/// deployment's encryption key: it is stored nowhere, and differs between two
/// destinations.
pub fn pseudonym_key(destination: Uuid) -> Option<[u8; 32]> {
    let secret = streamscope_core::crypto::get_encryption_key()?;
    Some(hmac_sha256(&secret, &[b"streamscope export pseudonyms", destination.as_bytes()]))
}

/// Where a session is shown in the console, when the console's address is
/// known: `<address>/t/<slug>`.
#[derive(Debug, Clone, Default)]
pub struct Console(pub Option<String>);

impl Console {
    pub fn session(&self, id: Uuid) -> Option<String> {
        self.0.as_ref().map(|base| format!("{base}/sessions/{id}"))
    }
}

/// What to build.
pub struct Wanted<'a> {
    pub tenant_id: TenantId,
    pub session_id: Uuid,
    pub workspace_id: Uuid,
    pub destination_id: Uuid,
    pub level: ExportLevel,
    pub reasons: Vec<String>,
    pub rules: &'a TenantRules,
    pub console: &'a Console,
    /// See [`crate::conversation::otlp::Document::hold`].
    pub hold: bool,
}

/// What every span of a session says of where it comes from. Its ids stay in
/// clear at every level: the session can be found again in the console, by
/// who may open it.
fn about(console: &Console, session: Uuid, workspace: WorkspaceId) -> Vec<(&'static str, String)> {
    let mut about = vec![("streamscope.workspace_id", workspace.to_string())];
    if let Some(url) = console.session(session) {
        about.push(("streamscope.session_url", url));
    }
    about
}

struct Source<'a> {
    conn: &'a mut Scoped,
    wanted: &'a Wanted<'a>,
    key: [u8; 32],
    /// Every session read so far: its workspace and its level.
    reading: std::collections::HashMap<Uuid, (Uuid, ExportLevel)>,
}

impl Source<'_> {
    fn of(&mut self, id: Uuid) -> DbSource<'_> {
        let (workspace, level) =
            self.reading.get(&id).copied().unwrap_or((self.wanted.workspace_id, ExportLevel::Metadata));
        DbSource { conn: &mut *self.conn, tenant_id: self.wanted.tenant_id, level, reader: Reader::Workspace(workspace) }
    }
}

impl ExportSource for Source<'_> {
    async fn read(&mut self, id: Uuid) -> Result<Option<(SessionExportHeader, Vec<ConversationEvent>)>, ApiError> {
        self.of(id).read(id).await
    }

    async fn children(&mut self, id: Uuid) -> Result<Vec<(Uuid, SessionLinkKind)>, ApiError> {
        self.of(id).children(id).await
    }

    /// Only where the linked session's own workspace sends to this
    /// destination too, and never above its level there.
    async fn admit(&mut self, id: Uuid, level: ExportLevel) -> Result<Option<Admitted>, ApiError> {
        let facts = crate::audit_store::exports::session(&mut *self.conn, id).await.map_err(|e| {
            tracing::error!("export: read a linked session: {e}");
            ApiError::internal("Failed to export session")
        })?;
        let Some(facts) = facts.filter(|f| !f.by_agent) else { return Ok(None) };
        let workspace = WorkspaceId::new(facts.workspace_id);
        let Some(level) = self.wanted.rules.linked_level(workspace, self.wanted.destination_id, level) else {
            return Ok(None);
        };
        self.reading.insert(id, (facts.workspace_id, level));
        Ok(Some(Admitted { level, about: about(self.wanted.console, id, workspace) }))
    }

    fn redactor(&self, level: ExportLevel) -> ExportRedactor {
        ExportRedactor::for_destination(level, self.key)
    }
}

/// The document of `wanted`, and when to send it again: its last question was
/// still running. Takes a connection only for its reads: a build waits its turn
/// behind the others, and none is held meanwhile, nor while the document is made.
pub async fn build(pool: &Db, wanted: Wanted<'_>) -> Result<(ExportTraceServiceRequest, Option<DateTime<Utc>>), ApiError> {
    let key = pseudonym_key(wanted.destination_id)
        .ok_or_else(|| ApiError::server_misconfigured("ENCRYPTION_KEY not configured"))?;
    let permit = BUILDING.clone().acquire_owned().await.map_err(|_| ApiError::internal("Failed to export session"))?;
    let permit = Arc::new(permit);
    let mut db = pool.tenant(wanted.tenant_id).await.map_err(|e| {
        tracing::error!("export: a connection: {e}");
        crate::routes::db_read_error(&e, "Failed to export session")
    })?;
    // A destination files a session under its workspace.
    let project: String = sqlx::query_scalar("SELECT name FROM workspaces WHERE id = $1")
        .bind(wanted.workspace_id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("export: read the workspace: {e}");
            ApiError::internal("Failed to export session")
        })?
        .unwrap_or_else(|| "streamscope".to_string());
    let reading = [(wanted.session_id, (wanted.workspace_id, wanted.level))].into();
    let staged = {
        let mut source = Source { conn: db.conn(), wanted: &wanted, key, reading };
        collect(&mut source, wanted.session_id, wanted.level, Limits::DEFAULT, &permit).await?
    };
    drop(db);
    let told = Told {
        about: about(wanted.console, wanted.session_id, WorkspaceId::new(wanted.workspace_id)),
        reasons: wanted.reasons,
        project: Some(project),
        hold: wanted.hold,
    };
    off_the_runtime(permit, move || document(staged, told)).await?
}
