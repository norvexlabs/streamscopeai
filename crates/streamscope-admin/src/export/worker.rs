//! The worker that does the sending: one per deployment, on
//! [`WorkerLock::Export`].
//!
//! A cycle first reads what landed in every organisation, then sends what is
//! due, a few destinations at a time. A destination that fails is left alone
//! for a while, its rows with it; nobody else's wait for it.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt as _;
use streamscope_core::secret_store::credential::{Credential, Grants};
use streamscope_core::secret_store::reference::Stored;
use streamscope_core::ids::WorkspaceId;
use uuid::Uuid;

use super::build::{build, pseudonym_key, Console, Wanted};
use super::queue::{self, Delivery};
use super::rules::{parse_level, TenantRules};
use super::send::{self, EventContext, SendError, Target, MAX_REQUEST_BYTES};
use super::triggers;
use crate::audit_store::exports;
use crate::conversation::export::{keyed_pseudonym, ExportLevel};
use crate::db::tenant::{TenantConn, TenantId};
use crate::db::Db;
use crate::leader::{self, WorkerLock};

/// How many destinations are sent to at once.
const DESTINATIONS_AT_ONCE: usize = 4;
/// How long one destination is sent to in one cycle, and how long a cycle goes
/// on starting sends at all. The destinations it did not reach are first in the
/// next one.
const DESTINATION_BUDGET: Duration = Duration::from_secs(20);
const CYCLE_BUDGET: Duration = Duration::from_secs(60);
/// How many rows of a destination one cycle takes.
const ROWS: i64 = 100;
/// How many pages of landed sessions one cycle reads per organisation.
const PAGES: usize = 10;
const FIRST_RETRY_SECS: i64 = 30;
const LONGEST_RETRY_SECS: i64 = 3600;

/// What became of each delivery, in [`RESULTS`] order. Cumulative.
pub static DELIVERIES: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
/// The `result` label values.
pub const RESULTS: [&str; 3] = streamscope_core::metrics::catalog::EXPORT_RESULTS;
const SENT: usize = 0;
const RETRIED: usize = 1;
const GIVEN_UP: usize = 2;

fn count(result: usize) {
    DELIVERIES[result].fetch_add(1, Ordering::Relaxed);
}

/// The worker's loop.
pub async fn run(pool: Db, token: tokio_util::sync::CancellationToken) {
    loop {
        let interval = Duration::from_secs(crate::settings::admin_settings().export_interval_secs.max(1));
        // A busy cycle takes its budget: without it in the figure, one would read
        // as a stalled worker.
        leader::WORKER_METRICS.set_interval(WorkerLock::Export, interval + CYCLE_BUDGET);
        tokio::select! {
            _ = token.cancelled() => {
                tracing::info!("session export worker: shutdown signalled, exiting");
                return;
            }
            _ = tokio::time::sleep(interval) => {}
        }
        let Some(lock) = leader::try_acquire_leader(&pool, WorkerLock::Export).await else { continue };
        // A send in flight at shutdown is sent again: its spans keep their ids.
        let succeeded = tokio::select! {
            _ = token.cancelled() => false,
            read = cycle(&pool) => read,
        };
        leader::release_leader(lock, succeeded).await;
    }
}

type Due = BTreeMap<(TenantId, Uuid), Vec<Delivery>>;

/// One pass over every organisation. Whether the worker's own steps all worked:
/// what a destination refused is counted in [`DELIVERIES`].
async fn cycle(pool: &Db) -> bool {
    let due: Arc<Mutex<Due>> = Arc::default();
    let failed = AtomicBool::new(false);
    let failed = &failed;
    let read = crate::db::tenant::for_each_tenant(pool, |mut db| {
        let due = due.clone();
        async move {
            let tenant = db.tenant_id();
            if tenant == TenantId::SYSTEM {
                return Ok(());
            }
            // Most organisations have no destination, and then nothing at all.
            let (used, read_before): (bool, bool) = sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM export_destinations WHERE tenant_id = $1), \
                        EXISTS (SELECT 1 FROM export_cursors WHERE tenant_id = $1)",
            )
            .bind(tenant.as_uuid())
            .fetch_one(db.conn())
            .await?;
            if !used && !read_before {
                return Ok(());
            }
            // With the last destination its rules are gone too: the pass below
            // then drops the position, so a later rule starts from its own time.
            // What is already waiting is sent though reading on failed.
            if let Err(e) = discover(&mut db, tenant).await {
                tracing::error!(tenant_id = %tenant, "session export: reading what landed failed: {e:#}");
                failed.store(true, Ordering::Relaxed);
            }
            queue::forget_old_events(db.conn()).await?;
            let (rows, given_up) = queue::due(db.conn(), ROWS).await?;
            DELIVERIES[GIVEN_UP].fetch_add(given_up, Ordering::Relaxed);
            let mut due = due.lock().unwrap_or_else(|e| e.into_inner());
            for row in rows {
                due.entry((tenant, row.destination_id)).or_default().push(row);
            }
            Ok(())
        }
    })
    .await;
    if let Err(e) = &read {
        tracing::error!("session export: iterate organisations: {e}");
    }
    failed.fetch_or(!matches!(read, Ok(0)), Ordering::Relaxed);
    let due = std::mem::take(&mut *due.lock().unwrap_or_else(|e| e.into_inner()));
    let mut consoles: HashMap<TenantId, Console> = HashMap::new();
    for (tenant, _) in due.keys() {
        if !consoles.contains_key(tenant) {
            consoles.insert(*tenant, console_of(pool, *tenant).await);
        }
    }
    let consoles = &consoles;
    // Each cycle starts after the last destination the one before it reached.
    static NEXT: Mutex<Option<(TenantId, Uuid)>> = Mutex::new(None);
    let from = *NEXT.lock().unwrap_or_else(|e| e.into_inner());
    let mut due: Vec<_> = due.into_iter().collect();
    let first = due.iter().position(|(at, _)| Some(*at) > from).unwrap_or(0);
    due.rotate_left(first);
    let end = Instant::now() + CYCLE_BUDGET;
    futures::stream::iter(due)
        .map(|((tenant, destination), rows)| async move {
            if Instant::now() >= end {
                return;
            }
            *NEXT.lock().unwrap_or_else(|e| e.into_inner()) = Some((tenant, destination));
            let console = consoles.get(&tenant).cloned().unwrap_or_default();
            let until = end.min(Instant::now() + DESTINATION_BUDGET);
            let round = Uuid::new_v4();
            for row in rows {
                if Instant::now() >= until {
                    break;
                }
                match deliver(pool, tenant, &console, &row, round).await {
                    Ok(true) => {}
                    // The destination cannot be used: its other rows wait with it.
                    Ok(false) => break,
                    Err(e) => {
                        tracing::error!(tenant_id = %tenant, %destination, session_id = %row.session_id, "session export: {e}");
                        failed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        })
        .buffer_unordered(DESTINATIONS_AT_ONCE)
        .collect::<()>()
        .await;
    !failed.load(Ordering::Relaxed)
}

async fn discover(db: &mut TenantConn, tenant: TenantId) -> anyhow::Result<()> {
    let rules = TenantRules::load(db.conn()).await?;
    for _ in 0..PAGES {
        let mut tx = db.conn().begin().await?;
        let more = triggers::discover(&mut tx, tenant, &rules).await?;
        tx.commit().await?;
        if !more {
            break;
        }
    }
    Ok(())
}

/// The console's address for an organisation's pages, when one is set.
pub async fn console_of(pool: &Db, tenant: TenantId) -> Console {
    let base = crate::tenant_public_url::try_resolve_public_url(pool, tenant, crate::tenant_public_url::PublicUrlKey::Admin).await;
    let slug: sqlx::Result<Option<String>> =
        sqlx::query_scalar("SELECT slug FROM tenants WHERE id = $1").bind(tenant.as_uuid()).fetch_optional(pool.global(crate::db::Global::TenantRegistry)).await;
    match (base, slug) {
        (Ok(Some(base)), Ok(Some(slug))) => Console(Some(format!("{base}/t/{slug}"))),
        _ => Console(None),
    }
}

#[derive(sqlx::FromRow)]
struct DestinationRow {
    name: String,
    url: String,
    encrypted_headers: Option<String>,
    accepts_events: bool,
    failures: i32,
}

/// A destination's address and headers. A header whose value stays in a secret store is
/// read by [`Addressed::open`], once no database connection is held.
pub struct Addressed {
    url: String,
    headers: BTreeMap<String, Credential>,
}

impl Addressed {
    pub async fn open(self) -> Result<Target, SendError> {
        Target::open(self.url, self.headers).await
    }
}

/// `encrypted_headers`: the whole map, sealed. A value in it is itself, or a reference.
pub fn target(url: String, encrypted_headers: Option<&str>, grants: &Grants) -> Result<Addressed, SendError> {
    let given: BTreeMap<String, String> = match encrypted_headers {
        None => BTreeMap::new(),
        Some(stored) => {
            let key = streamscope_core::crypto::ring().ok_or(SendError::Headers)?;
            let text = key.open(stored).map_err(|_| SendError::Headers)?;
            serde_json::from_str(&text).map_err(|_| SendError::Headers)?
        }
    };
    let value = |text: String| match Stored::parse(&text) {
        Ok(Stored::Value(_)) => Credential::Text(text.into()),
        _ => crate::secret_refs::held(Credential::of(&text, grants)),
    };
    Ok(Addressed { url, headers: given.into_iter().map(|(name, text)| (name, value(text))).collect() })
}

/// What there is to send for a row.
enum Parcel {
    Event(Box<opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest>),
    Session {
        requests: Vec<send::Batch>,
        level: ExportLevel,
        /// When to send it again: its last question was still running.
        again: Option<chrono::DateTime<chrono::Utc>>,
    },
}

/// Send one row, in the `round` its audit entry is of. Whether the destination takes more: `false` once it cannot be
/// used.
async fn deliver(pool: &Db, tenant: TenantId, console: &Console, row: &Delivery, round: Uuid) -> anyhow::Result<bool> {
    let mut db = pool.tenant(tenant).await?;
    let found: Option<DestinationRow> =
        sqlx::query_as("SELECT name, url, encrypted_headers, accepts_events, failures FROM export_destinations WHERE id = $1 AND enabled")
            .bind(row.destination_id)
            .fetch_optional(db.conn())
            .await?;
    // Deleted (its rows with it) or turned off since: the next cycle says so.
    let Some(destination) = found else { return Ok(false) };
    // Read now, not when the row was queued: what it leaves with is what the
    // rules say now.
    let rules = TenantRules::load(db.conn()).await?;
    let grants = crate::secret_refs::grants(db.conn()).await.map_err(|e| anyhow::anyhow!(e.message))?;
    let Some(parcel) = prepare(pool, db, &rules, &destination, console, row).await? else { return Ok(true) };

    let url = destination.url.clone();
    let target = match target(destination.url, destination.encrypted_headers.as_deref(), &grants) {
        Ok(target) => target.open().await,
        Err(e) => Err(e),
    };
    let outcome = match target {
        Ok(target) => hand_over(pool, tenant, &target, &parcel, row, (round, &destination.name)).await?,
        Err(e) => Err(e),
    };
    let mut db = pool.tenant(tenant).await?;
    match outcome {
        Ok(refused) => {
            let (level, again) = match &parcel {
                Parcel::Session { level, again, .. } => {
                    let before = row.sent_level.as_deref().and_then(parse_level);
                    (Some(before.filter(|b| b.rank() > level.rank()).unwrap_or(*level)), *again)
                }
                Parcel::Event(_) => (None, None),
            };
            queue::sent(db.conn(), row, &url, level, again).await?;
            if matches!(&parcel, Parcel::Session { requests, .. } if requests.is_empty()) {
                // It holds all of it: nothing was sent, so nothing was answered.
                return Ok(true);
            }
            let warning = (refused > 0).then(|| format!("the product refused {refused} spans of a session"));
            succeeded(&mut db, row.destination_id, &url, warning.as_deref()).await?;
            count(SENT);
            Ok(true)
        }
        Err(e) => {
            let given_up = queue::failed(db.conn(), row, &url, &e.to_string(), e.for_good()).await?;
            count(if given_up { GIVEN_UP } else { RETRIED });
            note_failure(&mut db, row.destination_id, &url, destination.failures, &e).await?;
            Ok(!e.of_destination())
        }
    }
}

/// What the row sends, or `None` when there is nothing to: no rule asks for
/// it any more, or it cannot be built (said on the row).
async fn prepare(
    pool: &Db,
    mut db: TenantConn,
    rules: &TenantRules,
    destination: &DestinationRow,
    console: &Console,
    row: &Delivery,
) -> anyhow::Result<Option<Parcel>> {
    let tenant = db.tenant_id();
    // Its row goes with it.
    let Some(session) = exports::session(db.conn(), row.session_id).await? else { return Ok(None) };
    if session.by_agent {
        queue::unasked(db.conn(), row).await?;
        return Ok(None);
    }
    if let Some(event) = &row.event {
        // The rules of the workspace it is about, which queued it.
        let workspace_id = event.0.workspace_id;
        let own = rules.of(workspace_id);
        let asked = own.iter().any(|r| row.rule_ids.contains(&r.id) && r.destination_id == row.destination_id && r.sends.event());
        if !asked || !destination.accepts_events {
            queue::unasked(db.conn(), row).await?;
            return Ok(None);
        }
        // Who it is about, as the sessions sent there say it.
        let clear = own.iter().any(|r| r.destination_id == row.destination_id && r.sends.session() && r.level == ExportLevel::Full);
        let workspace: Option<String> =
            sqlx::query_scalar("SELECT name FROM workspaces WHERE id = $1").bind(workspace_id).fetch_optional(db.conn()).await?;
        let user = match session.user_email {
            Some(user) if !clear => match pseudonym_key(db.conn(), row.destination_id).await {
                Ok(key) => Some(keyed_pseudonym(&key, "USER", &user)),
                // Never sent without its person: it waits, as a session does.
                Err(e) => {
                    let given_up = queue::failed(db.conn(), row, &destination.url, &e.message, false).await?;
                    count(if given_up { GIVEN_UP } else { RETRIED });
                    return Ok(None);
                }
            },
            user => user,
        };
        let about = EventContext {
            session_id: session.session_id,
            workspace_id,
            workspace,
            user,
            url: console.session(session.session_id),
        };
        return Ok(Some(Parcel::Event(Box::new(send::event_log(&event.0, about, chrono::Utc::now())))));
    }
    let Some((level, reasons)) = rules.level(WorkspaceId::new(session.workspace_id), row.destination_id, &row.rule_ids, row.manual) else {
        queue::unasked(db.conn(), row).await?;
        return Ok(None);
    };
    let wanted = Wanted {
        tenant_id: tenant,
        session_id: row.session_id,
        workspace_id: session.workspace_id,
        destination_id: row.destination_id,
        level,
        reasons,
        rules,
        console,
        // By hand it goes once, as it stands: nothing would bring the rest.
        hold: !row.manual,
    };
    drop(db);
    match build(pool, wanted).await {
        Ok((document, again)) => {
            Ok(Some(Parcel::Session { requests: send::requests(document, &row.sent_spans, MAX_REQUEST_BYTES), level, again }))
        }
        Err(e) => {
            // Too large stays so; anything else may pass.
            let for_good = e.status == axum::http::StatusCode::PAYLOAD_TOO_LARGE;
            let given_up = queue::failed(pool.tenant(tenant).await?.conn(), row, &destination.url, &e.message, for_good).await?;
            count(if given_up { GIVEN_UP } else { RETRIED });
            Ok(None)
        }
    }
}

/// Send the parcel, recording each request once it was taken: its spans, and,
/// in the audit entry of the `(round, destination's name)`, that it left — also
/// when the next one is refused. How many spans the destination refused.
async fn hand_over(
    pool: &Db,
    tenant: TenantId,
    target: &Target,
    parcel: &Parcel,
    row: &Delivery,
    (round, name): (Uuid, &str),
) -> anyhow::Result<Result<i64, SendError>> {
    let mut refused = 0;
    match parcel {
        Parcel::Event(request) => {
            if let Err(e) = send::event(target, request).await {
                return Ok(Err(e));
            }
            let sent = serde_json::json!([{ "session_id": row.session_id, "event": row.event.as_ref().map(|e| &e.0.trigger) }]);
            queue::audit(pool.tenant(tenant).await?.conn(), tenant, round, row, name, sent).await?;
        }
        Parcel::Session { requests, .. } => {
            for batch in requests {
                match send::traces(target, &batch.request).await {
                    Ok(n) => refused += n,
                    Err(e) => return Ok(Err(e)),
                }
                let mut db = pool.tenant(tenant).await?;
                let mut tx = db.conn().begin().await?;
                queue::holds(&mut tx, row.id, &target.url, &batch.ids).await?;
                // A send by hand has the entry of who asked for it.
                if !row.manual {
                    queue::audit(&mut tx, tenant, round, row, name, batch.sessions()).await?;
                }
                tx.commit().await?;
            }
        }
    }
    Ok(Ok(refused))
}

/// The destination, at `url`, answered.
pub async fn succeeded(db: &mut TenantConn, id: Uuid, url: &str, warning: Option<&str>) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE export_destinations SET last_success_at = now(), last_error = $2, \
             last_error_at = CASE WHEN $2::text IS NULL THEN NULL ELSE now() END, retry_at = NULL, failures = 0 WHERE id = $1 AND url = $3",
    )
    .bind(id)
    .bind(warning)
    .bind(url)
    .execute(db.conn())
    .await?;
    Ok(())
}

/// How long a destination is left alone after its `failures`-th failure in a
/// row.
fn wait_secs(failures: i32) -> i64 {
    let doubled = u32::try_from(failures.saturating_sub(1)).unwrap_or(0).min(16);
    (FIRST_RETRY_SECS << doubled).min(LONGEST_RETRY_SECS)
}

/// The destination failed. It is left alone for a while only when it cannot be
/// used at all ([`SendError::of_destination`]).
async fn note_failure(db: &mut TenantConn, id: Uuid, url: &str, before: i32, e: &SendError) -> sqlx::Result<()> {
    let wait = e.of_destination().then(|| wait_secs(before.saturating_add(1)));
    sqlx::query(
        "UPDATE export_destinations SET last_error = $2, last_error_at = now(), \
             failures = failures + CASE WHEN $3::bigint IS NULL THEN 0 ELSE 1 END, \
             retry_at = CASE WHEN $3::bigint IS NULL THEN retry_at ELSE now() + make_interval(secs => $3::double precision) END \
         WHERE id = $1 AND url = $4",
    )
    .bind(id)
    .bind(e.to_string())
    .bind(wait)
    .bind(url)
    .execute(db.conn())
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_destination_is_asked_less_and_less_up_to_an_hour() {
        assert_eq!([1, 2, 3, 7, 8, 9, i32::MAX].map(wait_secs), [30, 60, 120, 1920, 3600, 3600, 3600]);
        assert_eq!(wait_secs(0), 30);
    }

    #[test]
    fn headers_that_do_not_read_are_said_and_not_sent_without() {
        assert!(target("http://x".into(), None, &Grants::default()).is_ok());
        assert_eq!(target("http://x".into(), Some("not a ciphertext"), &Grants::default()).err(), Some(SendError::Headers));
    }
}
