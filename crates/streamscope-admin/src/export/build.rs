//! A session as a destination may hold it: the document a download gives, read
//! confined to the session's workspace and redacted for the destination.

use std::sync::{Arc, LazyLock};

use chrono::{DateTime, Utc};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use streamscope_core::crypto::{ring, Ring};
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

/// A new key for a destination's pseudonyms, as its row holds it. It is random: who
/// learns the deployment's encryption key cannot work it out.
pub fn new_pseudonym_key(ring: &Ring) -> Result<String, String> {
    ring.seal(&hex::encode(rand::random::<[u8; 32]>()))
}

/// The key of a destination from before each had one of its own: derived from the
/// deployment's encryption key, the one before a change under way.
fn first_pseudonym_key(ring: &Ring, destination: Uuid) -> [u8; 32] {
    hmac_sha256(ring.before_change(), &[b"streamscope export pseudonyms", destination.as_bytes()])
}

/// [`first_pseudonym_key`], as the destination's row holds it.
pub fn sealed_first_pseudonym_key(ring: &Ring, destination: Uuid) -> Result<String, String> {
    ring.seal(&hex::encode(first_pseudonym_key(ring, destination)))
}

/// The key a destination's pseudonyms are made with. A row from before the column
/// has none until the admin API fills it ([`crate::reseal`]).
pub async fn pseudonym_key(conn: &mut Scoped, destination: Uuid) -> Result<[u8; 32], ApiError> {
    let ring = ring().ok_or_else(|| ApiError::server_misconfigured("ENCRYPTION_KEY not configured"))?;
    let stored: Option<String> = sqlx::query_scalar("SELECT encrypted_pseudonym_key FROM export_destinations WHERE id = $1")
        .bind(destination)
        .fetch_optional(conn)
        .await
        .map_err(|e| {
            tracing::error!("export: read the pseudonym key: {e}");
            ApiError::internal("Failed to export session")
        })?
        .flatten();
    let Some(stored) = stored else { return Ok(first_pseudonym_key(ring, destination)) };
    opened_pseudonym_key(ring, &stored).ok_or_else(|| {
        tracing::error!(%destination, "export: the pseudonym key does not open");
        ApiError::internal("Failed to export session")
    })
}

pub fn opened_pseudonym_key(ring: &Ring, stored: &str) -> Option<[u8; 32]> {
    let mut key = [0u8; 32];
    hex::decode_to_slice(ring.open(stored).ok()?, &mut key).ok()?;
    Some(key)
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
    let permit = BUILDING.clone().acquire_owned().await.map_err(|_| ApiError::internal("Failed to export session"))?;
    let permit = Arc::new(permit);
    let mut db = pool.tenant(wanted.tenant_id).await.map_err(|e| {
        tracing::error!("export: a connection: {e}");
        crate::routes::db_read_error(&e, "Failed to export session")
    })?;
    let key = pseudonym_key(db.conn(), wanted.destination_id).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The key an older row gets is the one that was derived at each send before it
    /// was stored, at each step of a change of the encryption key, and it stays.
    #[test]
    fn a_pseudonym_key_outlives_the_encryption_key() {
        let id = Uuid::from_u128(7);
        let before = Ring::for_test([1; 32]);
        let stored = sealed_first_pseudonym_key(&before, id).unwrap();
        let key = first_pseudonym_key(&before, id);
        assert_eq!(opened_pseudonym_key(&before, &stored), Some(key));
        let swapped = Ring::for_test_swapped([2; 32], [1; 32]);
        assert_eq!(opened_pseudonym_key(&swapped, &stored), Some(key));
        for ring in [&Ring::for_test_staged([1; 32], [2; 32]), &swapped] {
            assert_eq!(first_pseudonym_key(ring, id), key);
        }
        assert_ne!(first_pseudonym_key(&Ring::for_test([2; 32]), id), key);
        assert_eq!(opened_pseudonym_key(&Ring::for_test([2; 32]), &stored), None);
    }

    #[test]
    fn a_new_pseudonym_key_does_not_follow_from_the_encryption_key() {
        let ring = Ring::for_test([1; 32]);
        let [one, other] = [(); 2].map(|()| opened_pseudonym_key(&ring, &new_pseudonym_key(&ring).unwrap()).unwrap());
        assert_ne!(one, other);
    }
}
