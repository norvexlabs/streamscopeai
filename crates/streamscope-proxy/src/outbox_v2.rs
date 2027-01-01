//! The edge's durable outbox for `POST /api/v2/edge/ingest`.
//!
//! Every record the proxy produces is written here first and leaves only when
//! admin-api has answered the share that carried it. The schema is built for
//! share assembly: one `records` table for every kind (one row per record,
//! unique on its natural key), the content-addressed `content` the records
//! point at, and `refs` naming, per record, the content it needs.
//!
//! Invariants to preserve:
//! - **Content never leaves before its last referencing record has
//!   committed, and leaves with it**: a share carries its records' content
//!   with them, content is deleted only when no remaining `refs` row names it,
//!   and deleting records deletes, in the same transaction, the content only
//!   they named ([`delete_records`]) — no body is left that no share would
//!   name again.
//! - **Every write goes through the one writer, every read through a
//!   read-only connection** (WAL): no write waits on another connection's
//!   lock — where SQLite's busy timeout would lose it — and none waits for a
//!   read. A write waits its turn in-process; a write transaction takes
//!   records up to a budget ([`TX_MAX_BYTES`]), so none spans a whole batch
//!   or backlog, and a
//!   share reads the bodies of the records it takes, never the backlog's.
//! - **A record's `refs` are every body it needs, whether or not a content
//!   row holds it**: for an LLM turn, exactly what its stored body names
//!   ([`Record::content_keys`] — so a turn stripped to fit names, and needs,
//!   less). A share accounts for each: carried, left out (admin-api acked
//!   it), or named in `unavailable` (neither acked nor held in a content
//!   row) — admin-api checks every key a record names, asks again for any it
//!   does not hold and the share does not name unavailable, and writes nothing
//!   until then.
//! - **Only a share admin-api committed is an ack**, and an ack is forgotten
//!   the moment admin-api names its body missing: an acked body admin-api
//!   lacks is always asked for, and carried again if a row holds it.
//! - **A share is deleted only on an outcome that says it can never be
//!   stored again differently** (`Committed`, `Rejected`, `TenantDeleted`);
//!   `Retry` and a transport failure keep everything.
//! - The persisted `process_epoch` counter only grows: every process start
//!   takes the next value.


use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use streamscope_core::audit::BlobType;
use streamscope_core::config::TenantId;
use streamscope_core::proxy::known_bodies;
use streamscope_edge_api::ingest::{
    BlobContent, BlobRef, Content, ContentKey, MessageContent, Record, RecordKind, SHARE_BUDGET_BYTES, ShareOutcome,
    TenantShare,
};
use streamscope_edge_api::sync::Epoch;

/// The shape of what the store holds, in its file's name: two builds of
/// different shapes never share a store, whichever order they run in. Bump it
/// whenever a buffered row would not read, or would not ship, the way this
/// build reads and ships it.
const STORE_VERSION: u32 = 2;
/// Every outbox file's name starts with this; this build's is
/// [`store_file`].
const STORE_PREFIX: &str = "outbox_v2";
/// Held for the life of the process, whatever the store's version: one
/// process per data directory.
const LOCK_FILE: &str = "outbox_v2.db.lock";

/// This build's outbox file, beside the persisted config.
pub(crate) fn store_file() -> String {
    format!("{STORE_PREFIX}.s{STORE_VERSION}.db")
}

/// The store version an outbox file named `name` holds:
/// `outbox_v2.s<version>.db` holds its version. Nothing else in the data
/// directory is a store — a copy an operator left beside it
/// (`outbox_v2.s1.bak.db`) included.
fn store_version(name: &str) -> Option<u32> {
    let v = name.strip_prefix(STORE_PREFIX)?.strip_prefix(".s")?.strip_suffix(".db")?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// Name every other build's outbox file in `data_dir`, which this build
/// never serves from: its records reach admin-api only if the build that wrote
/// it runs here again (a rollback), so a store holding any is left for that and
/// named, with its count, on every start. One that holds none is removed — it
/// has nothing to deliver. A store that cannot be read is left and named.
async fn note_other_stores(data_dir: &str) {
    let Ok(entries) = std::fs::read_dir(data_dir) else { return };
    let current = store_file();
    let names: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| store_version(name).is_some() && *name != current)
        .collect();
    for name in names {
        let path = format!("{data_dir}/{name}");
        match count_records(&path).await {
            Ok(0) => {
                // The database file last: a journal left beside a missing
                // database would be recovered into one created under its name.
                for suffix in ["-wal", "-shm", "-journal", ""] {
                    match std::fs::remove_file(format!("{path}{suffix}")) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            tracing::warn!(file = %name, "another build's empty edge outbox could not be removed: {e}");
                            break;
                        }
                    }
                }
            }
            Ok(records) => tracing::warn!(
                file = %name, records,
                "another build's edge outbox holds undelivered records — they reach admin-api only if that build runs here again"
            ),
            Err(e) => tracing::warn!(file = %name, "another build's edge outbox could not be read, left in place: {e}"),
        }
    }
}

/// How many records the outbox store at `path` holds, its journal included.
async fn count_records(path: &str) -> Result<i64, anyhow::Error> {
    use sqlx::Connection;
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(path).create_if_missing(false);
    let mut conn = sqlx::sqlite::SqliteConnection::connect_with(&options).await?;
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM records").fetch_one(&mut conn).await?;
    conn.close().await?;
    Ok(n)
}

/// The most records one eviction transaction takes while over the size cap
/// (fewer once they weigh [`TX_MAX_BYTES`]).
const EVICT_CHUNK: i64 = 64;
/// The budget of one write transaction: an enqueue's records and the bodies
/// they bring that the call has not written yet, or the bodies of the records
/// an eviction takes — at least one record, whatever it weighs, and a body an
/// earlier transaction wrote and lost since is written again beyond it. Writes
/// take their turn on one connection ([`OutboxV2::writer`]): a transaction
/// never spans a whole batch or backlog.
const TX_MAX_BYTES: usize = 8 * 1024 * 1024;
/// The write-ahead log is cut back to this once checkpointed: a large
/// transaction does not leave its size on disk.
const WAL_SIZE_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
/// How long a write may wait for the writer: past any wait the store makes —
/// a write is never given up while the ones before it run.
const WRITER_WAIT: std::time::Duration = std::time::Duration::from_secs(365 * 24 * 3600);
/// An ack no share named for this long is forgotten: a body named again
/// after it is carried once more. It bounds the acks to the bodies of
/// sessions active within it.
const ACK_TTL_MS: i64 = 24 * 3600 * 1000;
/// Acks deleted per statement.
const ACK_SWEEP_CHUNK: i64 = 5000;
/// An ack is renewed at most once per this, so a session's history is not
/// rewritten into the table on every turn.
const ACK_RENEW_MS: i64 = 3600 * 1000;
/// The most one share may weigh when it is a request's only share: what the
/// request may carry, less room for its envelope. Content past it is shed for
/// good, so the bound is fixed — a caller whose request is otherwise full
/// leaves its own parts out for that request rather than lowering it.
const LONE_SHARE_MAX_BYTES: usize = streamscope_edge_api::ingest::INGEST_REQUEST_MAX_BYTES - 2 * 1024 * 1024;

/// The outbox file's options, shared by its writer and its readers.
fn connect_options(path: &str) -> sqlx::sqlite::SqliteConnectOptions {
    sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        // `refs` rows cascade from their record.
        .foreign_keys(true)
}

/// The one connection every write goes through, on the outbox file, created
/// if missing: a pool of one, so a connection that dies is replaced, whose
/// acquire is fair and never gives up — a write waits its turn however long
/// the one before it takes. WAL: a reader neither waits for the writer nor
/// holds it back. `FULL`: a committed write is the record's only copy, so it
/// is on disk before the commit returns.
async fn connect_writer(path: &str) -> Result<sqlx::SqlitePool, anyhow::Error> {
    let options = connect_options(path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Full)
        .pragma("journal_size_limit", WAL_SIZE_LIMIT_BYTES.to_string());
    Ok(sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .acquire_timeout(WRITER_WAIT)
        // Waiting for the writer is how writes take their turn, not a symptom.
        .acquire_slow_threshold(WRITER_WAIT)
        .connect_with(options)
        .await?)
}

/// The read-only connections every read goes through: none can write, so
/// none can contend with the writer.
async fn connect_readers(path: &str) -> Result<sqlx::SqlitePool, anyhow::Error> {
    Ok(sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(crate::settings::proxy_settings().sqlite_pool_size)
        .connect_with(connect_options(path).read_only(true))
        .await?)
}

/// Read back a stored row under the bound it was admitted with
/// ([`EDGE_ENVELOPE_MAX_DEPTH`](streamscope_core::edge_wire::EDGE_ENVELOPE_MAX_DEPTH)),
/// not serde_json's default of 128 — a record the outbox accepted must read.
fn read_stored<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    let text = std::str::from_utf8(body).map_err(|e| e.to_string())?;
    streamscope_core::edge_wire::from_str_bounded(text).map_err(|e| e.to_string())
}

/// One piece of content a record needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentRef {
    Message(String),
    ToolDefinition(String),
    SystemPrompt(String),
    Blob(BlobRef),
}

impl ContentRef {
    /// `(kind, hash)` as stored in `content` / `refs`.
    fn key(&self) -> (String, String) {
        match self {
            ContentRef::Message(h) => ("message".into(), h.clone()),
            ContentRef::ToolDefinition(h) => ("tool_definition".into(), h.clone()),
            ContentRef::SystemPrompt(h) => ("system_prompt".into(), h.clone()),
            ContentRef::Blob(b) => (format!("blob:{}", b.blob_type.as_str()), b.content_hash.clone()),
        }
    }

    fn from_key(kind: &str, hash: String) -> Option<Self> {
        match kind {
            "message" => Some(ContentRef::Message(hash)),
            "tool_definition" => Some(ContentRef::ToolDefinition(hash)),
            "system_prompt" => Some(ContentRef::SystemPrompt(hash)),
            _ => {
                let blob_type = BlobType::from_str(kind.strip_prefix("blob:")?).ok()?;
                Some(ContentRef::Blob(BlobRef { content_hash: hash, blob_type }))
            }
        }
    }

    /// As the wire names it.
    fn content_key(self) -> ContentKey {
        match self {
            ContentRef::Message(hash) => ContentKey::Message { hash },
            ContentRef::ToolDefinition(hash) => ContentKey::ToolDefinition { hash },
            ContentRef::SystemPrompt(hash) => ContentKey::SystemPrompt { hash },
            ContentRef::Blob(b) => ContentKey::from(b),
        }
    }

    fn from_content_key(key: &ContentKey) -> Self {
        match key {
            ContentKey::Message { hash } => ContentRef::Message(hash.clone()),
            ContentKey::ToolDefinition { hash } => ContentRef::ToolDefinition(hash.clone()),
            ContentKey::SystemPrompt { hash } => ContentRef::SystemPrompt(hash.clone()),
            ContentKey::Blob { content_hash, blob_type } => {
                ContentRef::Blob(BlobRef { content_hash: content_hash.clone(), blob_type: *blob_type })
            }
        }
    }
}

/// `(kind, hash)` of the content row and `refs` rows a wire key names.
fn row_key(key: &ContentKey) -> (String, String) {
    ContentRef::from_content_key(key).key()
}

/// What a record's keys add to a share at most: every body it names named as a
/// key, none carried. A record is stored only when it and this fit
/// [`CONTENT_MAX_BYTES`](streamscope_edge_api::ingest::CONTENT_MAX_BYTES), so
/// once its content is shed it fits a request on its own.
fn key_cost(record: &Record) -> usize {
    record.content_keys().iter().map(|k| { let (kind, hash) = row_key(k); key_bytes(&kind, &hash) }).sum()
}

/// What naming the content row `(kind, hash)` in `unavailable` adds
/// to a share: its key on the wire (`{"kind":"<kind>","hash":"<hash>"}`, or
/// `{"kind":"blob","content_hash":"<hash>","blob_type":"<type>"}`), and the
/// comma before it. Counted, not serialized: a hash is hex, which JSON writes
/// as it is (locked by `key_bytes_is_the_keys_length_on_the_wire`).
fn key_bytes(kind: &str, hash: &str) -> usize {
    let key = match kind.strip_prefix("blob:") {
        Some(blob_type) => r#"{"kind":"blob","content_hash":"","blob_type":""}"#.len() + blob_type.len(),
        None => r#"{"kind":"","hash":""}"#.len() + kind.len(),
    };
    key + hash.len() + 1
}

/// A record to enqueue. The content it needs is read off it as stored
/// ([`Record::content_keys`]).
pub struct Enqueued {
    pub record: Record,
}

/// A share assembled from the outbox, with what its outcome applies to.
#[derive(Debug)]
pub struct PendingShare {
    pub share: TenantShare,
    /// The outbox rows of its records.
    record_ids: Vec<i64>,
    /// The content it carries, holds or names unavailable, as `(kind, hash)`.
    content_keys: Vec<(String, String)>,
    /// Set for a content-only share: the blob it ships ahead of its records.
    ships: Option<BlobRef>,
    /// The bytes of the content it carries, as stored — the JSON it travels as.
    content_bytes: usize,
}

impl PendingShare {
    /// The audit records it carries.
    pub fn record_count(&self) -> u64 {
        self.record_ids.len() as u64
    }

    /// The blob this share goes up alone, ahead of its records: sent raw by
    /// itself rather than inside an ingest request.
    pub fn upload(&self) -> Option<&BlobContent> {
        self.ships.as_ref().and(self.share.content.blobs.first())
    }

    /// The blob this share goes up alone, as [`assemble`](OutboxV2::assemble)
    /// names one on its way up.
    pub fn upload_key(&self) -> Option<UploadKey> {
        self.ships.as_ref().map(|b| {
            let (kind, hash) = ContentRef::Blob(b.clone()).key();
            (self.share.tenant, kind, hash)
        })
    }

    /// The bytes of the bodies it carries, as they travel in an ingest request.
    pub fn content_weight(&self) -> u64 {
        self.content_bytes as u64
    }

    /// What admin-api holds once it commits the share: every key its records
    /// name — carried or acked earlier — but the ones it names unavailable.
    fn acks(&self) -> Vec<(String, String)> {
        let unavailable: BTreeSet<(String, String)> = self.share.unavailable.iter().map(row_key).collect();
        self.content_keys
            .iter()
            .filter(|(kind, hash)| !unavailable.contains(&(kind.clone(), hash.clone())) && ContentRef::from_key(kind, hash.clone()).is_some())
            .cloned()
            .collect()
    }

    /// Take the blob out of an upload share, leaving what [`OutboxV2::apply`]
    /// reads: the blob need not be held twice while it goes up.
    pub fn take_upload(&mut self) -> Option<BlobContent> {
        self.ships.as_ref()?;
        self.share.content.blobs.pop()
    }
}

/// A blob going up by itself: `(tenant, kind, hash)` of its content row.
pub type UploadKey = (uuid::Uuid, String, String);

/// The blobs going up by themselves, as [`OutboxV2::assemble`] reads them.
pub struct Uploads {
    /// On their way up, or waiting to be sent again: a record that needs one
    /// is passed over, and the records after it still go.
    pub held: Vec<UploadKey>,
    /// Whether another blob may start going up now.
    pub may_start: bool,
}

impl Uploads {
    /// None going up, and one may start.
    #[cfg(test)]
    pub fn idle() -> Self {
        Self { held: Vec::new(), may_start: true }
    }
}

/// An [`OutboxV2::enqueue`] some of whose transactions failed.
#[derive(Debug)]
pub struct EnqueueError {
    /// The indexes of the records the other transactions buffered.
    pub held: Vec<usize>,
    /// How many records the failed transactions held — lost.
    pub lost: usize,
    /// The first failure.
    pub error: anyhow::Error,
}

impl std::fmt::Display for EnqueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for EnqueueError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

/// What [`OutboxV2::apply`] did with a share, for the caller's log.
#[derive(Debug, PartialEq, Eq)]
pub enum Applied {
    /// Its records (and content no other record needs) are gone.
    Deleted,
    /// Its blob is now on admin-api; the records that need it travel without it.
    Shipped,
    /// Kept for another attempt.
    Kept,
    /// Kept, with the acks of bodies admin-api named missing forgotten: the
    /// next share carries them (or names them unavailable), so it can be
    /// answered differently.
    Asked,
}

pub struct OutboxV2 {
    /// Every write, on one connection ([`connect_writer`]). SQLite lets one
    /// writer in at a time: writers on several connections would contend
    /// through its busy timeout, and a write that outwaits it is lost. Here a
    /// write waits its turn in-process instead; the audit writer behind it
    /// stops draining its channel, and a producer meets that channel's own
    /// rule for a full channel.
    writer: sqlx::SqlitePool,
    /// Every read, on read-only connections.
    reads: sqlx::SqlitePool,
    page_size: u64,
    /// Records evicted at the size cap since the process opened the store,
    /// cumulative ([`Self::enforce_cap`]).
    evicted: std::sync::atomic::AtomicU64,
    /// Held for the life of the store: one process per data directory.
    _lock: std::fs::File,
}

impl OutboxV2 {
    /// Open (or create) this build's store in `data_dir` ([`store_file`]);
    /// another build's is never served from ([`note_other_stores`]). A store created
    /// here is a new instance.
    pub async fn open(data_dir: &str) -> Result<Self, anyhow::Error> {
        // The store carries the instance id: two processes on one data
        // directory would be one instance with two process epochs, the older
        // one refused for good. The second is refused at start instead.
        let lock_path = format!("{data_dir}/{LOCK_FILE}");
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
                "another proxy process holds the data directory {data_dir} — each replica needs its own"
            ),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        note_other_stores(data_dir).await;
        let path = format!("{data_dir}/{}", store_file());
        let writer = connect_writer(&path).await?;
        for ddl in [
            // AUTOINCREMENT: an id is never reused, so a share in flight that
            // deletes its rows by id on commit cannot take a later row with it.
            "CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, kind TEXT NOT NULL,
                natural_key TEXT NOT NULL, body BLOB NOT NULL, created_at INTEGER NOT NULL,
                UNIQUE (tenant_id, kind, natural_key))",
            "CREATE TABLE IF NOT EXISTS content (
                tenant_id TEXT NOT NULL, kind TEXT NOT NULL, hash TEXT NOT NULL,
                body BLOB NOT NULL, PRIMARY KEY (tenant_id, kind, hash))",
            // A body admin-api answered for: named by a share it committed,
            // or a blob it stored by itself. A share leaves it out instead
            // of carrying it, until admin-api names it
            // missing (its copy purged or restored away) or the tenant is
            // deleted. Kept apart from `content`: an ack outlives the records
            // that needed the body.
            "CREATE TABLE IF NOT EXISTS acked (
                tenant_id TEXT NOT NULL, kind TEXT NOT NULL, hash TEXT NOT NULL,
                acked_at INTEGER NOT NULL, PRIMARY KEY (tenant_id, kind, hash))",
            "CREATE INDEX IF NOT EXISTS acked_by_age ON acked (acked_at)",
            "CREATE TABLE IF NOT EXISTS refs (
                record_id INTEGER NOT NULL REFERENCES records(id) ON DELETE CASCADE,
                tenant_id TEXT NOT NULL, kind TEXT NOT NULL, hash TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS refs_by_content ON refs (tenant_id, kind, hash)",
            "CREATE INDEX IF NOT EXISTS refs_by_record ON refs (record_id)",
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)",
            // The instance id this store belongs to, created with it: a lost
            // store is a new instance, so admin-api orders epochs only within
            // one store.
            "CREATE TABLE IF NOT EXISTS identity (one INTEGER PRIMARY KEY CHECK (one = 1), instance TEXT NOT NULL)",
        ] {
            sqlx::query(ddl).execute(&writer).await?;
        }
        // A body no record names is never named again, so no share would take
        // it away. Every deletion takes such a body with its record
        // ([`delete_records`]); a store is swept for any it holds once, in
        // chunks, and marked (`meta.orphans_swept`).
        let swept: Option<(i64,)> =
            sqlx::query_as("SELECT value FROM meta WHERE key = 'orphans_swept'").fetch_optional(&writer).await?;
        if swept.is_none() {
            // One pass in rowid order, a chunk of rows at a time.
            let mut orphans = 0;
            let mut after = 0i64;
            loop {
                let last: Option<i64> =
                    sqlx::query_scalar("SELECT MAX(rowid) FROM (SELECT rowid FROM content WHERE rowid > ? ORDER BY rowid LIMIT ?)")
                        .bind(after)
                        .bind(ACK_SWEEP_CHUNK)
                        .fetch_one(&writer)
                        .await?;
                let Some(last) = last else { break };
                orphans += sqlx::query(
                    "DELETE FROM content WHERE rowid > ?1 AND rowid <= ?2 AND NOT EXISTS (SELECT 1 FROM refs r \
                       WHERE r.tenant_id = content.tenant_id AND r.kind = content.kind AND r.hash = content.hash)",
                )
                .bind(after)
                .bind(last)
                .execute(&writer)
                .await?
                .rows_affected();
                after = last;
            }
            sqlx::query("INSERT INTO meta (key, value) VALUES ('orphans_swept', 1) ON CONFLICT DO NOTHING").execute(&writer).await?;
            if orphans > 0 {
                tracing::info!(orphans, "edge outbox: content no record named was removed");
            }
        }
        let (page_size,): (i64,) = sqlx::query_as("PRAGMA page_size").fetch_one(&writer).await?;
        // After the writer: it creates the file and puts it in WAL mode.
        let reads = connect_readers(&path).await?;
        Ok(Self {
            writer,
            reads,
            page_size: page_size.max(0) as u64,
            evicted: std::sync::atomic::AtomicU64::new(0),
            _lock: lock,
        })
    }

    /// Close the readers, then the writer: the last connection to close
    /// checkpoints the write-ahead log into the file, which a read-only one
    /// cannot do.
    #[cfg(test)]
    async fn close(self) {
        self.reads.close().await;
        self.writer.close().await;
    }

    /// The instance id this store belongs to, created on first use.
    pub async fn instance(&self) -> Result<uuid::Uuid, anyhow::Error> {
        let mut w = self.writer.acquire().await?;
        sqlx::query("INSERT INTO identity (one, instance) VALUES (1, ?) ON CONFLICT DO NOTHING")
            .bind(uuid::Uuid::new_v4().to_string())
            .execute(&mut *w)
            .await?;
        let (id,): (String,) = sqlx::query_as("SELECT instance FROM identity WHERE one = 1").fetch_one(&mut *w).await?;
        Ok(uuid::Uuid::parse_str(&id)?)
    }

    /// Take this process's epoch: the persisted counter, incremented. Called
    /// once per process start.
    pub async fn start_process(&self) -> Result<Epoch, anyhow::Error> {
        // At least the wall clock in seconds: a store restored from an older
        // backup keeps its instance id with a lower counter, and admin-api
        // refuses an epoch below the one it last saw — the clock has moved
        // past it, unless this store's processes started faster than once a
        // second on average. Still one more than the last, should the clock
        // step back.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let (epoch,): (i64,) = sqlx::query_as(
            "INSERT INTO meta (key, value) VALUES ('process_epoch', MAX(1, ?1)) \
             ON CONFLICT (key) DO UPDATE SET value = MAX(value + 1, ?1) RETURNING value",
        )
        .bind(now)
        .fetch_one(&self.writer)
        .await?;
        Ok(epoch as Epoch)
    }

    /// Buffer one tenant's records and the content they reference: records in
    /// order, in transactions of at most [`TX_MAX_BYTES`] (at least one
    /// record), each writing its records with the bodies they bring — a body is
    /// never committed without a record that names it. A record already
    /// buffered under its natural key is kept as it is — except a credential
    /// rotation, replaced by one with a later `expires_at`. Content already
    /// buffered is kept. Returns the indexes in `records` of those the outbox
    /// holds: one dropped here (logged) is not among them. A transaction that
    /// fails loses its records only: the error carries the ones the others hold.
    /// The content comes as its stored rows ([`content_row`]): a caller
    /// holding many records' content makes each one's rows as it goes, never
    /// every body's tree at once.
    pub async fn enqueue(&self, tenant: TenantId, records: &[Enqueued], rows: Vec<ContentRow>) -> Result<Vec<usize>, EnqueueError> {
        let tenant_id = tenant;
        let tenant = tenant.to_string();
        let now = chrono::Utc::now().timestamp_millis();
        // Everything is fitted before any transaction: the writer is held for
        // the inserts alone, not for the serializing and shrinking every other
        // write would wait behind.
        let mut bodies: Vec<(String, String, Vec<u8>)> = Vec::new();
        for (r, body) in rows {
            let (kind, hash) = r.key();
            let Some(body) = fit_content(&r, body) else {
                tracing::error!(
                    %tenant, %kind, %hash,
                    "content too large or too deeply nested for any ingest request — not buffered; its records ship without it"
                );
                continue;
            };
            bodies.push((kind, hash, body));
        }
        let mut fitted_records: Vec<ToStore<'_>> = Vec::new();
        for (index, Enqueued { record }) in records.iter().enumerate() {
            let kind = record.kind();
            let natural_key = record.natural_key();
            let fitted = match fit_record(record) {
                Ok(fitted) => fitted,
                Err(e) => {
                    tracing::error!(%tenant, kind = kind.as_str(), %natural_key, "record does not serialize — dropped: {e}");
                    continue;
                }
            };
            let Some(Fitted { body, whole }) = fitted else {
                tracing::error!(
                    %tenant, kind = kind.as_str(), %natural_key,
                    "record too large to shrink or too deeply nested for any ingest request — dropped"
                );
                continue;
            };
            // A record needs exactly what it names as stored: one shrunk or
            // stripped to fit is read back, and names what it kept.
            let stored = if whole {
                None
            } else {
                match read_stored::<Record>(&body) {
                    Ok(stored) => Some(stored),
                    Err(e) => {
                        tracing::error!(
                            %tenant, kind = kind.as_str(), %natural_key,
                            "record fitted to travel does not read back — dropped: {e}"
                        );
                        continue;
                    }
                }
            };
            let refs: Vec<(String, String)> = stored.as_ref().unwrap_or(record).content_keys().iter().map(row_key).collect();
            fitted_records.push(ToStore { index, record, natural_key, body, refs });
        }

        if fitted_records.is_empty() {
            // Nothing needs the content: a body only a dropped record named is
            // not kept.
            return Ok(Vec::new());
        }
        let mut bodies: BTreeMap<(String, String), Vec<u8>> = bodies.into_iter().map(|(kind, hash, body)| ((kind, hash), body)).collect();
        // A body none of these records needs (its turn stripped to fit) is
        // kept only for an earlier record that names it.
        let unneeded: Vec<((String, String), Vec<u8>)> = {
            let needed: BTreeSet<&(String, String)> = fitted_records.iter().flat_map(|r| r.refs.iter()).collect();
            let keys: Vec<(String, String)> = bodies.keys().filter(|k| !needed.contains(k)).cloned().collect();
            keys.into_iter().filter_map(|k| bodies.remove(&k).map(|b| (k, b))).collect()
        };
        // Bodies a committed transaction of this call wrote or found held: a
        // later one checks such a body is still there (an eviction or an
        // answered share may have taken it since) rather than write it again,
        // and counts it in no transaction's weight.
        let mut written_bodies: BTreeSet<(String, String)> = BTreeSet::new();
        let mut held: Vec<usize> = Vec::new();
        let mut failed: Option<EnqueueError> = None;
        let mut rest = fitted_records.into_iter().peekable();
        while rest.peek().is_some() {
            let mut chunk: Vec<ToStore<'_>> = Vec::new();
            // The bodies the chunk's records name that this call holds.
            let mut names: BTreeSet<&(String, String)> = BTreeSet::new();
            let mut weight = 0usize;
            while let Some(next) = rest.peek() {
                // Keys borrowed from `bodies`, which outlives the chunk.
                let brings: Vec<(&(String, String), usize)> = next
                    .refs
                    .iter()
                    .filter_map(|k| bodies.get_key_value(k))
                    .filter(|(k, _)| !names.contains(k))
                    .map(|(k, body)| (k, if written_bodies.contains(k) { 0 } else { body.len() }))
                    .collect();
                let w = next.body.len() + brings.iter().map(|(_, len)| len).sum::<usize>();
                if !chunk.is_empty() && weight + w > TX_MAX_BYTES {
                    break;
                }
                weight += w;
                names.extend(brings.into_iter().map(|(k, _)| k));
                chunk.extend(rest.next());
            }
            let indexes: Vec<usize> = chunk.iter().map(|r| r.index).collect();
            // The chunk's records with the bodies they bring, in one transaction.
            let written: Result<(), anyhow::Error> = async {
                let mut w = self.writer.acquire().await?;
                let mut tx = sqlx::Connection::begin(&mut *w).await?;
                // The content rows this transaction adds, and those of them
                // no ref named, deleted again.
                let mut added: Vec<&(String, String)> = Vec::new();
                let mut unkept: BTreeSet<&(String, String)> = BTreeSet::new();
                for &key in &names {
                    let Some(body) = bodies.get(key) else { continue };
                    if written_bodies.contains(key) {
                        let (held,): (bool,) =
                            sqlx::query_as("SELECT EXISTS (SELECT 1 FROM content WHERE tenant_id = ? AND kind = ? AND hash = ?)")
                                .bind(&tenant)
                                .bind(&key.0)
                                .bind(&key.1)
                                .fetch_one(&mut *tx)
                                .await?;
                        if held {
                            continue;
                        }
                    }
                    let inserted = sqlx::query("INSERT INTO content (tenant_id, kind, hash, body) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING")
                        .bind(&tenant)
                        .bind(&key.0)
                        .bind(&key.1)
                        .bind(body)
                        .execute(&mut *tx)
                        .await?;
                    if inserted.rows_affected() > 0 {
                        added.push(key);
                    }
                }
                for ToStore { record, natural_key, body, refs, .. } in &chunk {
                    let inserted: Option<(i64,)> = sqlx::query_as(
                        "INSERT INTO records (tenant_id, kind, natural_key, body, created_at) VALUES (?, ?, ?, ?, ?) \
                         ON CONFLICT DO NOTHING RETURNING id",
                    )
                    .bind(&tenant)
                    .bind(record.kind().as_str())
                    .bind(natural_key)
                    .bind(body)
                    .bind(now)
                    .fetch_optional(&mut *tx)
                    .await?;
                    let Some((id,)) = inserted else {
                        if let Record::CredentialRotation(newer) = record {
                            replace_if_newer(&mut tx, &tenant, natural_key, (newer.connected_at, newer.expires_at), body).await?;
                        }
                        continue;
                    };
                    // Kept whether or not a content row holds the body: one
                    // refused above is still needed, and named unavailable
                    // when the record goes.
                    for (rkind, hash) in refs {
                        sqlx::query("INSERT INTO refs (record_id, tenant_id, kind, hash) VALUES (?, ?, ?, ?)")
                            .bind(id)
                            .bind(&tenant)
                            .bind(rkind)
                            .bind(hash)
                            .execute(&mut *tx)
                            .await?;
                    }
                }
                // A body added for a record that was already buffered (kept as
                // it was) is named by no ref: not kept.
                for key in added {
                    let gone = sqlx::query(
                        "DELETE FROM content WHERE tenant_id = ?1 AND kind = ?2 AND hash = ?3 \
                           AND NOT EXISTS (SELECT 1 FROM refs r WHERE r.tenant_id = ?1 AND r.kind = ?2 AND r.hash = ?3)",
                    )
                    .bind(&tenant)
                    .bind(&key.0)
                    .bind(&key.1)
                    .execute(&mut *tx)
                    .await?;
                    if gone.rows_affected() > 0 {
                        unkept.insert(key);
                    }
                }
                tx.commit().await?;
                // Every body the transaction left in a content row is held by
                // a record naming it (a row exists only while a ref names it):
                // the capture may name it by key. Added while this task still
                // holds the one writer connection (`w`), so no eviction or
                // refused share — each deletes through the writer, then
                // forgets what it deleted — can run between the commit and the
                // add and be undone by it.
                known_bodies::add(
                    tenant_id,
                    names
                        .iter()
                        .filter(|k| !unkept.contains(*k))
                        .filter_map(|k| Some((known_bodies::Kind::of_outbox_kind(&k.0)?, k.1.as_str()))),
                );
                drop(w);
                Ok(())
            }
            .await;
            match written {
                Ok(()) => {
                    held.extend(indexes);
                    written_bodies.extend(names.into_iter().cloned());
                }
                Err(error) => match &mut failed {
                    Some(f) => f.lost += indexes.len(),
                    None => failed = Some(EnqueueError { held: Vec::new(), lost: indexes.len(), error }),
                },
            }
        }
        let mut rest = unneeded.iter().peekable();
        while rest.peek().is_some() {
            let mut part = Vec::new();
            let mut weight = 0usize;
            while let Some(((_, _), body)) = rest.peek() {
                if !part.is_empty() && weight + body.len() > TX_MAX_BYTES {
                    break;
                }
                weight += body.len();
                part.extend(rest.next());
            }
            let written: Result<(), anyhow::Error> = async {
                let mut w = self.writer.acquire().await?;
                let mut tx = sqlx::Connection::begin(&mut *w).await?;
                for ((kind, hash), body) in &part {
                    sqlx::query(
                        "INSERT INTO content (tenant_id, kind, hash, body) SELECT ?1, ?2, ?3, ?4 \
                         WHERE EXISTS (SELECT 1 FROM refs r WHERE r.tenant_id = ?1 AND r.kind = ?2 AND r.hash = ?3) \
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(&tenant)
                    .bind(kind)
                    .bind(hash)
                    .bind(body)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
                Ok(())
            }
            .await;
            // No record of this call is lost: the earlier one that names the
            // body still names it unavailable when it goes.
            if let Err(e) = written {
                tracing::warn!(%tenant, bodies = part.len(), "bodies an earlier record lacks could not be buffered — it ships without them: {e}");
            }
        }
        match failed {
            None => Ok(held),
            Some(f) => Err(EnqueueError { held, ..f }),
        }
    }

    /// Records still buffered.
    pub async fn pending(&self) -> Result<u64, anyhow::Error> {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM records").fetch_one(&self.reads).await?;
        Ok(n.max(0) as u64)
    }

    /// How long the oldest buffered record has waited, in seconds; 0 when none
    /// waits. Records are numbered as they are stored, so it is the first row.
    pub async fn oldest_age_secs(&self) -> Result<u64, anyhow::Error> {
        let at: Option<(i64,)> =
            sqlx::query_as("SELECT created_at FROM records ORDER BY id LIMIT 1").fetch_optional(&self.reads).await?;
        Ok(at.map_or(0, |(at,)| ((chrono::Utc::now().timestamp_millis() - at) / 1000).max(0) as u64))
    }

    /// Assemble shares for one request, oldest records first, up to
    /// `request_budget` bytes in all: per tenant, its oldest records up to
    /// [`SHARE_BUDGET_BYTES`] with every content row they reference that
    /// admin-api has not acked — one it has is left out, and a body a
    /// record names that is neither acked nor held in a row in `unavailable`. A blob too
    /// large to travel with records goes first,
    /// alone, as a content-only share sent up by itself ([`PendingShare::upload`]). The request's first share always
    /// carries at least one record (or that blob) however large, so nothing
    /// waits forever behind a budget; a record whose content would not fit
    /// even a request of its own sheds its largest content (logged), and a
    /// record whose body cannot be read is dropped with an error.
    ///
    /// A record whose blob cannot go up now (`uploads`) is passed over; the
    /// records after it still go.
    pub async fn assemble(&self, request_budget: usize, uploads: &Uploads) -> Result<Vec<PendingShare>, anyhow::Error> {
        self.assemble_with(request_budget, SHARE_BUDGET_BYTES, uploads).await
    }

    async fn assemble_with(
        &self,
        request_budget: usize,
        share_budget: usize,
        uploads: &Uploads,
    ) -> Result<Vec<PendingShare>, anyhow::Error> {
        let tenants: Vec<(String,)> =
            sqlx::query_as("SELECT tenant_id FROM records GROUP BY tenant_id ORDER BY MIN(id)").fetch_all(&self.reads).await?;
        let mut shares = Vec::new();
        let mut total = 0usize;
        // One blob starts going up per request at most: another read now
        // would only be read again once it may go.
        let mut may_start = uploads.may_start;
        for (tenant,) in tenants {
            if total >= request_budget {
                break;
            }
            let Ok(tenant_id) = uuid::Uuid::parse_str(&tenant).map(TenantId::from_credential) else {
                tracing::error!(tenant = %tenant, "outbox records under an unreadable tenant id — dropped");
                self.drop_tenant(&tenant).await?;
                continue;
            };
            let budget = share_budget.min(request_budget - total);
            // The first share of records — a blob going up by itself is no
            // part of the request.
            let first = shares.iter().all(|s: &PendingShare| s.ships.is_some());
            let lone_max = first.then_some(LONE_SHARE_MAX_BYTES);
            let assembled = self.assemble_tenant(&tenant, tenant_id, budget, lone_max, &uploads.held, may_start).await?;
            if let Some(share) = assembled {
                // A blob going up by itself is no part of the request.
                if share.ships.is_none() {
                    total += share_size(&share.share);
                } else {
                    may_start = false;
                }
                shares.push(share);
            }
        }
        Ok(shares)
    }

    /// `lone_max`: set when this is the request's first share, which carries
    /// its first record (or blob) whatever the budget, up to this many bytes.
    async fn assemble_tenant(
        &self,
        tenant: &str,
        tenant_id: TenantId,
        budget: usize,
        lone_max: Option<usize>,
        held: &[UploadKey],
        may_start: bool,
    ) -> Result<Option<PendingShare>, anyhow::Error> {
        let alone = lone_max.is_some();
        let lone_max = lone_max.unwrap_or(LONE_SHARE_MAX_BYTES);
        // More rows than the budget can carry is never needed: every record
        // costs at least its own body. A record that cannot go in this request
        // because of a blob — one on its way up, or one too large for a share
        // when no blob may start going up — is left out of the read, so
        // however many wait, the records after them are still reached.
        let held_here: Vec<&UploadKey> = held.iter().filter(|(t, _, _)| *t == tenant_id.uuid()).collect();
        // A blob going up is no part of the request: any tenant may start
        // one, not only the request's first.
        let starts_here = may_start;
        let mut sql = String::from("SELECT r.id, length(r.body) FROM records r WHERE r.tenant_id = ?");
        if !held_here.is_empty() || !starts_here {
            sql.push_str(
                " AND NOT EXISTS (SELECT 1 FROM refs f JOIN content c \
                   ON c.tenant_id = f.tenant_id AND c.kind = f.kind AND c.hash = f.hash \
                   WHERE f.record_id = r.id AND NOT EXISTS (SELECT 1 FROM acked a \
                     WHERE a.tenant_id = c.tenant_id AND a.kind = c.kind AND a.hash = c.hash) AND (",
            );
            sql.push_str(if starts_here { "0" } else { "(c.kind LIKE 'blob:%' AND length(c.body) > ?)" });
            for _ in &held_here {
                sql.push_str(" OR (c.kind = ? AND c.hash = ?)");
            }
            sql.push_str("))");
        }
        if !starts_here {
            // Nor one whose blobs only together pass what a request carries:
            // its largest goes up first.
            sql.push_str(
                " AND (SELECT COALESCE(SUM(length(c.body)), 0) FROM refs f JOIN content c \
                   ON c.tenant_id = f.tenant_id AND c.kind = f.kind AND c.hash = f.hash \
                   WHERE f.record_id = r.id AND c.kind LIKE 'blob:%' AND NOT EXISTS (SELECT 1 FROM acked a \
                     WHERE a.tenant_id = c.tenant_id AND a.kind = c.kind AND a.hash = c.hash)) <= ?",
            );
        }
        sql.push_str(" ORDER BY r.id LIMIT 1000");
        let mut query = sqlx::query_as(sqlx::AssertSqlSafe(sql)).bind(tenant);
        if !held_here.is_empty() || !starts_here {
            if !starts_here {
                query = query.bind(i64::try_from(budget).unwrap_or(i64::MAX));
            }
            for (_, kind, hash) in &held_here {
                query = query.bind(kind).bind(hash);
            }
            if !starts_here {
                query = query.bind(i64::try_from(lone_max).unwrap_or(i64::MAX));
            }
        }
        // Each record's size, not its body: a body is read only once its
        // record goes into the share, so a read costs what ships, never the
        // backlog.
        let rows: Vec<(i64, i64)> = query.fetch_all(&self.reads).await?;
        let mut share = TenantShare { tenant: tenant_id.uuid(), ..Default::default() };
        let mut record_ids = Vec::new();
        let mut content_keys: BTreeSet<(String, String)> = BTreeSet::new();
        // Bodies the share's records name that are neither acked nor held in a row.
        let mut unavailable: BTreeSet<(String, String)> = BTreeSet::new();
        let mut size = 0usize;
        let mut unreadable = Vec::new();
        let mut content_bytes = 0usize;
        for (id, body_len) in rows {
            let body_len = body_len.max(0) as usize;
            // Every body the record names — whether a row holds it, its size,
            // whether admin-api acked it — in one read, however long the
            // history.
            let refs: Vec<(String, String, Option<i64>, bool)> = sqlx::query_as(
                "SELECT f.kind, f.hash, \
                        (SELECT length(c.body) FROM content c \
                          WHERE c.tenant_id = f.tenant_id AND c.kind = f.kind AND c.hash = f.hash), \
                        EXISTS (SELECT 1 FROM acked a WHERE a.tenant_id = f.tenant_id AND a.kind = f.kind AND a.hash = f.hash) \
                 FROM refs f WHERE f.record_id = ?",
            )
            .bind(id)
            .fetch_all(&self.reads)
            .await?;
            // `(kind, hash, size, acked)`; a body is read only once it goes,
            // and one admin-api acked is left out.
            let mut needed: Vec<(String, String, usize, bool)> = Vec::new();
            // Needed, neither acked nor held in a content row.
            let mut lost: Vec<(String, String)> = Vec::new();
            let mut waits = false;
            for (kind, hash, len, acked) in refs {
                if content_keys.contains(&(kind.clone(), hash.clone())) || unavailable.contains(&(kind.clone(), hash.clone())) {
                    continue;
                }
                if held.iter().any(|(t, k, h)| *t == tenant_id.uuid() && *k == kind && *h == hash) {
                    waits = true; // its blob is on its way up, or waits to be sent again
                    break;
                }
                match (len, acked) {
                    (_, true) => needed.push((kind, hash, 0, true)),
                    (Some(len), false) => needed.push((kind, hash, len.max(0) as usize, false)),
                    (None, false) => lost.push((kind, hash)),
                }
            }
            if waits {
                // Only this record waits: admin writes every record on its
                // own (records of one tenant reach it from many instances,
                // in any order), so the ones after it go now.
                continue;
            }
            // What the record adds to the share: its body, the content it
            // carries, and the keys it names `unavailable`.
            let cost_of = |needed: &[(String, String, usize, bool)], lost: &[(String, String)]| {
                let carried: usize = needed.iter().filter(|n| !n.3).map(|n| n.2).sum();
                body_len + carried + lost.iter().map(|(k, h)| key_bytes(k, h)).sum::<usize>()
            };
            let mut cost = cost_of(&needed, &lost);
            // A blob that cannot travel with records goes up first, by itself:
            // one larger than a share, or the largest of a record whose
            // content no request could carry with it.
            let blobs = || needed.iter().filter(|n| !n.3 && n.0.starts_with("blob:"));
            let goes_alone = blobs()
                .find(|n| n.2 > budget)
                .or_else(|| if record_ids.is_empty() && cost > lone_max { blobs().max_by_key(|n| n.2) } else { None });
            if let Some((kind, hash, _, _)) = goes_alone {
                if !record_ids.is_empty() || !may_start {
                    continue; // its blob goes up first, in a later request; the rest go now
                }
                // Its blob goes up for it only if the record itself reads.
                let body: Option<Vec<u8>> =
                    sqlx::query_scalar("SELECT body FROM records WHERE id = ?").bind(id).fetch_optional(&self.reads).await?;
                match body.map(|b| read_stored::<Record>(&b)) {
                    None => continue,
                    Some(Err(e)) => {
                        tracing::error!(id, "outbox record cannot be read — dropped: {e}");
                        unreadable.push(id);
                        continue;
                    }
                    Some(Ok(_)) => {}
                }
                self.delete_ids(&unreadable, false).await?;
                let stored = self.content_body(tenant, kind, hash).await?;
                let blob: Result<BlobContent, String> = match stored {
                    Some(cbody) => read_stored(&cbody),
                    None => Err("gone".to_string()),
                };
                let blob = match blob {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::error!(%hash, "outbox blob cannot be read — dropped; its records ship without it: {e}");
                        self.drop_content(tenant, kind, hash).await?;
                        return Ok(None);
                    }
                };
                let ships = blob.blob_ref();
                let share = TenantShare {
                    tenant: tenant_id.uuid(),
                    content: Content { blobs: vec![blob], ..Default::default() },
                    ..Default::default()
                };
                return Ok(Some(PendingShare {
                    share,
                    record_ids: Vec::new(),
                    content_keys: vec![(kind.clone(), hash.clone())],
                    ships: Some(ships),
                    content_bytes: 0,
                }));
            }
            if (!record_ids.is_empty() || !alone) && size + cost > budget {
                break;
            }
            // The record goes: its body is read now. One that does not read
            // is dropped, and the records after it are still reached.
            let body: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT body FROM records WHERE id = ?").bind(id).fetch_optional(&self.reads).await?;
            let Some(body) = body else {
                continue; // replaced meanwhile (a newer credential rotation): its successor comes later
            };
            let record: Record = match read_stored(&body) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(id, "outbox record cannot be read — dropped: {e}");
                    unreadable.push(id);
                    continue;
                }
            };
            // Alone and still past what a request carries once its blobs are
            // up: its largest content can never travel with it, and would hold
            // back every record behind it. It is dropped; the record ships
            // without it.
            while record_ids.is_empty() && cost > lone_max {
                let Some(largest) = needed
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| !n.3)
                    .max_by_key(|(_, n)| n.2)
                    .map(|(i, _)| i)
                else {
                    break;
                };
                let (kind, hash, bytes, _) = needed.remove(largest);
                tracing::error!(
                    %tenant, %kind, %hash, bytes,
                    "a record's content cannot fit any ingest request with it — dropped; the record ships without it"
                );
                self.drop_content(tenant, &kind, &hash).await?;
                lost.push((kind, hash));
                cost = cost_of(&needed, &lost);
            }
            size += cost;
            record_ids.push(id);
            share.records.push(record);
            unavailable.extend(lost);
            for (kind, hash, _, acked) in needed {
                // A kind this build cannot read is named nowhere, and never
                // acked ([`PendingShare::acks`]); its row is collected.
                content_keys.insert((kind.clone(), hash.clone()));
                if acked {
                    continue; // left out: admin-api holds it
                }
                let Some(r) = ContentRef::from_key(&kind, hash.clone()) else {
                    tracing::error!(%kind, %hash, "outbox content of an unknown kind — not sent");
                    continue;
                };
                // A content row that cannot be read back is dropped (logged);
                // its records ship without it, as with one admin refused.
                let stored = self.content_body(tenant, &kind, &hash).await?;
                let read: Result<(), String> = match stored {
                    None => Err("gone".to_string()),
                    Some(cbody) => {
                        let read = match r {
                            ContentRef::Blob(_) => read_stored(&cbody).map(|c| share.content.blobs.push(c)),
                            ContentRef::Message(_) => read_stored(&cbody).map(|c| share.content.messages.push(c)),
                            ContentRef::ToolDefinition(_) => read_stored(&cbody).map(|c| share.content.tool_definitions.push(c)),
                            ContentRef::SystemPrompt(_) => read_stored(&cbody).map(|c| share.content.system_prompts.push(c)),
                        };
                        if read.is_ok() {
                            content_bytes += cbody.len();
                        }
                        read
                    }
                };
                if let Err(e) = read {
                    tracing::error!(%hash, %kind, "outbox content cannot be read — dropped; its records ship without it: {e}");
                    content_keys.remove(&(kind.clone(), hash.clone()));
                    self.drop_content(tenant, &kind, &hash).await?;
                    unavailable.insert((kind, hash));
                }
            }
        }
        self.delete_ids(&unreadable, false).await?;
        if record_ids.is_empty() {
            return Ok(None);
        }
        // A body named unavailable is held nowhere this edge knows of: the
        // capture names it by key no longer.
        known_bodies::remove(
            tenant_id,
            unavailable.iter().filter_map(|(kind, hash)| Some((known_bodies::Kind::of_outbox_kind(kind)?, hash.as_str()))),
        );
        share.unavailable = unavailable
            .into_iter()
            .filter_map(|(kind, hash)| ContentRef::from_key(&kind, hash).map(ContentRef::content_key))
            .collect();
        Ok(Some(PendingShare { share, record_ids, content_keys: content_keys.into_iter().collect(), ships: None, content_bytes }))
    }

    /// Apply admin-api's outcome for a share.
    pub async fn apply(&self, pending: &PendingShare, outcome: &ShareOutcome) -> Result<Applied, anyhow::Error> {
        let tenant = pending.share.tenant.to_string();
        match outcome {
            ShareOutcome::Rejected { reason, .. } if pending.ships.is_some() => {
                // The blob itself was refused: it is not on admin-api, and
                // every resend would be refused the same way. The records that
                // reference it ship without it.
                tracing::error!(%tenant, %reason, "admin-api refused a blob for its data — dropped from the outbox");
                for (kind, hash) in &pending.content_keys {
                    self.drop_content(&tenant, kind, hash).await?;
                }
                Ok(Applied::Deleted)
            }
            ShareOutcome::Committed | ShareOutcome::Rejected { .. } => {
                match outcome {
                    ShareOutcome::Rejected { rows, reason } if rows.is_empty() => tracing::error!(
                        %tenant, %reason,
                        "admin-api refused a body the share carried for its data"
                    ),
                    ShareOutcome::Rejected { rows, reason } => tracing::error!(
                        %tenant, rows = rows.len(), %reason,
                        "admin-api refused records for their data — dropped from the outbox"
                    ),
                    _ => {}
                }
                self.delete_ids(&pending.record_ids, matches!(outcome, ShareOutcome::Committed)).await?;
                // Only a share admin-api stored whole is an ack: one it
                // refused part of may not hold what the share carried. An ack
                // only saves a resend, so failing to write one is no reason
                // to send the share again.
                if matches!(outcome, ShareOutcome::Committed)
                    && let Err(e) = self.ack(&tenant, &pending.acks()).await
                {
                    // A blob that went up by itself is let go by its ack
                    // alone: without one it would go up again at once, so
                    // the upload backs off instead.
                    if pending.ships.is_some() {
                        return Err(e);
                    }
                    tracing::warn!(%tenant, "recording what admin-api holds failed — those bodies are carried again by the records still holding them: {e}");
                }
                // Their content went with them (`delete_ids`); a blob that went
                // up by itself stays while a record still names it.
                Ok(if pending.ships.is_some() { Applied::Shipped } else { Applied::Deleted })
            }
            ShareOutcome::TenantDeleted => {
                tracing::info!(%tenant, "tenant deleted on admin-api — its buffered records are dropped");
                self.drop_tenant(&tenant).await?;
                // After its rows are gone: an enqueue that raced the drop
                // added keys for rows the drop then took.
                known_bodies::remove_tenant(TenantId::from_credential(pending.share.tenant));
                Ok(Applied::Deleted)
            }
            ShareOutcome::Retry { missing } => {
                // Admin-api no longer holds these: they are carried again with
                // the records, and one whose row is gone is named unavailable
                // next (every key a record names has a ref).
                if missing.is_empty() {
                    return Ok(Applied::Kept);
                }
                let mut w = self.writer.acquire().await?;
                let mut tx = sqlx::Connection::begin(&mut *w).await?;
                let mut forgotten = 0;
                // Admin-api holds none of these: the capture names them by key no longer.
                let missing_keys: Vec<(String, String)> = missing.iter().map(row_key).collect();
                known_bodies::remove(
                    TenantId::from_credential(pending.share.tenant),
                    missing_keys.iter().filter_map(|(kind, hash)| Some((known_bodies::Kind::of_outbox_kind(kind)?, hash.as_str()))),
                );
                for key in missing {
                    let (kind, hash) = row_key(key);
                    forgotten += sqlx::query("DELETE FROM acked WHERE tenant_id = ? AND kind = ? AND hash = ?")
                        .bind(&tenant)
                        .bind(kind)
                        .bind(hash)
                        .execute(&mut *tx)
                        .await?
                        .rows_affected();
                }
                tx.commit().await?;
                // Asked for a body that was not acked: the same share
                // would be asked the same again.
                Ok(if forgotten > 0 { Applied::Asked } else { Applied::Kept })
            }
        }
    }

    /// Bound the outbox file to `cap_bytes` of live pages, down to 90% of the
    /// cap: first forget every ack — an ack only saves a resend, so the cap
    /// never costs an audit row for one, and acks of random hashes free their
    /// pages only all together — then evict the oldest records (and the
    /// content only they referenced). Returns how many records were evicted —
    /// each an audit row admin-api will never receive, named in an `error`.
    pub async fn enforce_cap(&self, cap_bytes: u64) -> Result<u64, anyhow::Error> {
        if self.logical_size().await? <= cap_bytes {
            return Ok(0);
        }
        let low_water = cap_bytes / 10 * 9;
        // In chunks, the writer taken for each: one statement over every ack
        // would hold up every other write.
        let mut forgotten = 0;
        let swept: Result<(), anyhow::Error> = async {
            loop {
                let gone = sqlx::query("DELETE FROM acked WHERE rowid IN (SELECT rowid FROM acked LIMIT ?)")
                    .bind(ACK_SWEEP_CHUNK)
                    .execute(&self.writer)
                    .await?
                    .rows_affected();
                forgotten += gone;
                if gone < ACK_SWEEP_CHUNK as u64 {
                    return Ok(());
                }
            }
        }
        .await;
        if forgotten > 0 {
            tracing::warn!(forgotten, cap_bytes, "edge outbox over its size cap — every ack forgotten; a body a buffered record still holds is carried again once");
        }
        swept?;
        // Counted as each eviction commits, and named whatever ends the loop:
        // no evicted record goes unsaid.
        let mut evicted = 0u64;
        let result: Result<(), anyhow::Error> = async {
            while self.logical_size().await? > low_water {
                let gone = self.evict_oldest().await?;
                if gone == 0 {
                    break;
                }
                evicted += gone;
                self.evicted.fetch_add(gone, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(())
        }
        .await;
        if evicted > 0 {
            tracing::error!(evicted, cap_bytes, "edge outbox over its size cap — the oldest records were evicted and will not reach admin-api");
        }
        result.map(|()| evicted)
    }

    /// Evict the oldest records — up to [`EVICT_CHUNK`], fewer once their
    /// bodies weigh [`TX_MAX_BYTES`], at least one — with the content only
    /// they named (not counted in that weight), in one transaction. Returns
    /// how many.
    async fn evict_oldest(&self) -> Result<u64, anyhow::Error> {
        let mut w = self.writer.acquire().await?;
        let mut tx = sqlx::Connection::begin(&mut *w).await?;
        let oldest: Vec<(i64, i64)> = sqlx::query_as("SELECT id, length(body) FROM records ORDER BY id LIMIT ?")
            .bind(EVICT_CHUNK)
            .fetch_all(&mut *tx)
            .await?;
        let mut ids: Vec<i64> = Vec::new();
        let mut weight = 0usize;
        for (id, len) in oldest {
            let len = len.max(0) as usize;
            if !ids.is_empty() && weight + len > TX_MAX_BYTES {
                break;
            }
            weight += len;
            ids.push(id);
        }
        if ids.is_empty() {
            return Ok(0);
        }
        let deleted = delete_records(&mut tx, &ids).await?;
        tx.commit().await?;
        forget_known(&deleted);
        Ok(ids.len() as u64)
    }

    /// Forget the acks no share named for [`ACK_TTL_MS`].
    /// Deleted in chunks, the writer taken for each, so no one statement
    /// holds up every other write for long.
    pub async fn forget_stale_acks(&self) -> Result<u64, anyhow::Error> {
        let cutoff = chrono::Utc::now().timestamp_millis() - ACK_TTL_MS;
        let mut forgotten = 0;
        loop {
            let gone = sqlx::query("DELETE FROM acked WHERE rowid IN (SELECT rowid FROM acked WHERE acked_at < ? LIMIT ?)")
                .bind(cutoff)
                .bind(ACK_SWEEP_CHUNK)
                .execute(&self.writer)
                .await?
                .rows_affected();
            forgotten += gone;
            if gone < ACK_SWEEP_CHUNK as u64 {
                return Ok(forgotten);
            }
            tokio::task::yield_now().await;
        }
    }

    /// Records evicted at the size cap since the store was opened.
    pub fn evicted_total(&self) -> u64 {
        self.evicted.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The bytes the store's live pages hold: what [`Self::enforce_cap`]
    /// measures against its cap.
    pub async fn size_bytes(&self) -> Result<u64, anyhow::Error> {
        self.logical_size().await
    }

    async fn logical_size(&self) -> Result<u64, anyhow::Error> {
        let (pages,): (i64,) = sqlx::query_as("PRAGMA page_count").fetch_one(&self.reads).await?;
        let (free,): (i64,) = sqlx::query_as("PRAGMA freelist_count").fetch_one(&self.reads).await?;
        Ok((pages - free).max(0) as u64 * self.page_size)
    }

    /// Delete records by id with the content only they named, in one
    /// transaction ([`delete_records`]). `admin_holds`: admin-api stored what
    /// they carried (a committed share); otherwise the deleted bodies leave
    /// the known set ([`forget_known`]).
    async fn delete_ids(&self, ids: &[i64], admin_holds: bool) -> Result<(), anyhow::Error> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut w = self.writer.acquire().await?;
        let mut tx = sqlx::Connection::begin(&mut *w).await?;
        let deleted = delete_records(&mut tx, ids).await?;
        tx.commit().await?;
        if !admin_holds {
            forget_known(&deleted);
        }
        Ok(())
    }

    /// Record that admin-api holds `keys`, now: a later share leaves them
    /// out. A key acked more than [`ACK_RENEW_MS`] ago is renewed, so an
    /// ack lives while shares keep naming it ([`forget_stale_acks`](Self::forget_stale_acks)).
    async fn ack(&self, tenant: &str, keys: &[(String, String)]) -> Result<(), anyhow::Error> {
        if keys.is_empty() {
            return Ok(());
        }
        let now = chrono::Utc::now().timestamp_millis();
        // One statement for a share's keys, however long the history.
        sqlx::query(
            "INSERT INTO acked (tenant_id, kind, hash, acked_at) \
             SELECT ?1, json_extract(value, '$[0]'), json_extract(value, '$[1]'), ?2 FROM json_each(?3) WHERE true \
             ON CONFLICT (tenant_id, kind, hash) DO UPDATE SET acked_at = excluded.acked_at \
             WHERE acked.acked_at <= excluded.acked_at - ?4",
        )
        .bind(tenant)
        .bind(now)
        .bind(serde_json::to_string(keys)?)
        .bind(ACK_RENEW_MS)
        .execute(&self.writer)
        .await?;
        Ok(())
    }

    async fn content_body(&self, tenant: &str, kind: &str, hash: &str) -> Result<Option<Vec<u8>>, anyhow::Error> {
        Ok(sqlx::query_scalar("SELECT body FROM content WHERE tenant_id = ? AND kind = ? AND hash = ?")
            .bind(tenant)
            .bind(kind)
            .bind(hash)
            .fetch_optional(&self.reads)
            .await?)
    }

    /// Drop one content row. The records that need it keep their `refs`, and
    /// travel naming it unavailable.
    async fn drop_content(&self, tenant: &str, kind: &str, hash: &str) -> Result<(), anyhow::Error> {
        sqlx::query("DELETE FROM content WHERE tenant_id = ? AND kind = ? AND hash = ?")
            .bind(tenant)
            .bind(kind)
            .bind(hash)
            .execute(&self.writer)
            .await?;
        Ok(())
    }

    /// Drop everything a tenant holds, in one transaction: only a deleted
    /// tenant (or one whose id does not read) is dropped, so no enqueue of its
    /// races it, and its rows go together.
    async fn drop_tenant(&self, tenant: &str) -> Result<(), anyhow::Error> {
        let mut w = self.writer.acquire().await?;
        let mut tx = sqlx::Connection::begin(&mut *w).await?;
        sqlx::query("DELETE FROM records WHERE tenant_id = ?").bind(tenant).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM content WHERE tenant_id = ?").bind(tenant).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM acked WHERE tenant_id = ?").bind(tenant).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Delete the records `ids` and the content only they named: their `refs`
/// cascade, and a body no remaining ref names goes in the same transaction
/// (`tx`) — content leaves with its last record, never before it and never
/// after (an orphan no share would name again).
/// Returns the `(tenant, kind, hash)` of each content row deleted.
async fn delete_records(tx: &mut sqlx::SqliteConnection, ids: &[i64]) -> Result<Vec<(String, String, String)>, anyhow::Error> {
    let ids = serde_json::to_string(ids)?;
    // The bodies these records name that no other record names, before their
    // refs cascade away.
    let deleted: Vec<(String, String, String)> = sqlx::query_as(
        "DELETE FROM content WHERE (tenant_id, kind, hash) IN \
           (SELECT f.tenant_id, f.kind, f.hash FROM refs f WHERE f.record_id IN (SELECT value FROM json_each(?1))) \
         AND NOT EXISTS (SELECT 1 FROM refs r WHERE r.tenant_id = content.tenant_id AND r.kind = content.kind \
           AND r.hash = content.hash AND r.record_id NOT IN (SELECT value FROM json_each(?1))) \
         RETURNING tenant_id, kind, hash",
    )
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM records WHERE id IN (SELECT value FROM json_each(?))").bind(&ids).execute(&mut *tx).await?;
    Ok(deleted)
}

/// These content rows are gone and admin-api may not hold them (their records
/// were evicted, refused or unreadable): the capture names them by key no
/// longer, or a later turn would name a body held nowhere.
fn forget_known(deleted: &[(String, String, String)]) {
    for (tenant, kind, hash) in deleted {
        if let (Ok(tenant), Some(kind)) = (uuid::Uuid::parse_str(tenant).map(TenantId::from_credential), known_bodies::Kind::of_outbox_kind(kind)) {
            known_bodies::remove(tenant, [(kind, hash.as_str())]);
        }
    }
}

/// Replace a buffered credential rotation with `body` when it renews a later
/// connection or, within one, its `expires_at` is later than the buffered one's
/// (or the buffered one has none).
async fn replace_if_newer(
    tx: &mut sqlx::SqliteConnection,
    tenant: &str,
    natural_key: &str,
    (connected_at, expires_at): (Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>),
    body: &[u8],
) -> Result<(), anyhow::Error> {
    let kind = RecordKind::CredentialRotation.as_str();
    let held: Option<(Vec<u8>,)> =
        sqlx::query_as("SELECT body FROM records WHERE tenant_id = ? AND kind = ? AND natural_key = ?")
            .bind(tenant)
            .bind(kind)
            .bind(natural_key)
            .fetch_optional(&mut *tx)
            .await?;
    let held = held
        .and_then(|(b,)| read_stored::<Record>(&b).ok())
        .and_then(|r| match r {
            Record::CredentialRotation(c) => Some((c.connected_at, c.expires_at)),
            _ => None,
        });
    // Where either side has no expiry the two cannot be ordered, and the later
    // rotation is taken — admin-api's rule for the same pair.
    let newer = match held {
        Some((held_connection, _)) if held_connection != connected_at => connected_at > held_connection,
        Some((_, Some(held_expires))) => expires_at.is_none_or(|new| new > held_expires),
        _ => true,
    };
    if newer {
        // A new row, never an update in place: the older one may be in a share
        // already on its way, whose commit deletes its row by id — that must
        // not take the newer rotation with it.
        sqlx::query("DELETE FROM records WHERE tenant_id = ? AND kind = ? AND natural_key = ?")
            .bind(tenant)
            .bind(kind)
            .bind(natural_key)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO records (tenant_id, kind, natural_key, body, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(tenant)
            .bind(kind)
            .bind(natural_key)
            .bind(body)
            .bind(chrono::Utc::now().timestamp_millis())
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

/// The most JSON levels admin-api parses in one ingest request.
const MAX_DEPTH: usize = streamscope_core::edge_wire::EDGE_ENVELOPE_MAX_DEPTH;

/// A record as stored: its JSON, shrunk to [`CONTENT_MAX_BYTES`] when larger —
/// counting, beside it, every body it names as a key ([`key_cost`]) —
/// ([`shrink_json_to_fit`]); kept to its identity ([`stripped_record`]) when
/// it cannot shrink that far or nests deeper than admin-api parses inside a
/// request — either would refuse every request carrying it, and hold back
/// every record behind it. `None` when even that cannot travel, and for an
/// SSE event or a credential rotation that does not fit whole.
///
/// [`CONTENT_MAX_BYTES`]: streamscope_edge_api::ingest::CONTENT_MAX_BYTES
fn fit_record(record: &Record) -> Result<Option<Fitted>, serde_json::Error> {
    let json = serde_json::to_string(record)?;
    let depth = MAX_DEPTH - streamscope_edge_api::ingest::RECORD_ENCLOSING_DEPTH;
    let max = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    let too_deep = !streamscope_core::edge_wire::nesting_within(&json, depth);
    if !too_deep && json.len() + key_cost(record) <= max {
        return Ok(Some(Fitted { body: json.into_bytes(), whole: true }));
    }
    // An SSE event or a credential is only worth delivering whole: a noted or
    // emptied event would be replayed under a made-up id or as nothing, a noted
    // token would replace a working credential.
    if matches!(record, Record::McpSseEvent(_) | Record::CredentialRotation(_)) {
        return Ok(None);
    }
    let reason = if too_deep { "too_deep" } else { "oversized" };
    tracing::error!(kind = record.kind().as_str(), bytes = json.len(), max, reason, "record cannot travel whole in an ingest request — its largest strings are replaced by notes, or its payload is left out");
    // The shrunk record must still read back as a record of its kind.
    let shrunk = (!too_deep)
        .then(|| shrink_json_to_fit(&json, max.saturating_sub(key_cost(record))))
        .flatten()
        .filter(|small| serde_json::from_str::<Record>(small).is_ok_and(|r| small.len() + key_cost(&r) <= max));
    Ok(shrunk
        .or_else(|| stripped_record(record, reason, max, depth))
        .map(|json| Fitted { body: json.into_bytes(), whole: false }))
}

/// A record fitted to travel, ready for [`OutboxV2::enqueue`]'s transaction:
/// its stored body and the content keys that body names.
struct ToStore<'a> {
    /// Its place in the records handed to `enqueue`.
    index: usize,
    record: &'a Record,
    natural_key: String,
    body: Vec<u8>,
    refs: Vec<(String, String)>,
}

/// A record as stored, and whether it is the record whole.
struct Fitted {
    body: Vec<u8>,
    whole: bool,
}

/// A record kept to its identity: every field holding an object or an array
/// is left out (each reads back as its default) except its badges and the
/// small ones its row is read through ([`KEPT_STRUCTURE`]), and an audit
/// record is badged [`AuditBadge::RecordStripped`] beside the badges it had,
/// so its row still appears — ids, status, counters, cost — and says what it
/// lost. Where that is still too large, it gives up more, in order, until it
/// fits: its long strings become notes (empty where a note is not a value of
/// the field), then the kept fields but the bill go (and with them the keys
/// only its turn reads, [`TURN_ONLY`]), then all but one badge of each code,
/// then every badge but this one. `None` when even that does not read back as a record
/// of its kind or does not fit.
///
/// [`AuditBadge::RecordStripped`]: streamscope_core::audit::AuditBadge::RecordStripped
fn stripped_record(record: &Record, reason: &str, max: usize, depth: usize) -> Option<String> {
    let fits = |framed: &serde_json::Value| -> Option<String> {
        let json = serde_json::to_string(framed).ok()?;
        (streamscope_core::edge_wire::nesting_within(&json, depth)
            && serde_json::from_str::<Record>(&json).is_ok_and(|r| json.len() + key_cost(&r) <= max))
        .then_some(json)
    };
    let badge = serde_json::to_value(streamscope_core::audit::AuditBadge::RecordStripped { reason: reason.into() }).ok()?;
    // A stripped record keeps no payload: an MCP record's are JSON text
    // (`JsonText`), which `to_value` would parse again — at any depth they
    // have — only for `retain` below to drop them.
    let mut framed = match record {
        Record::McpAudit(r) => {
            let mut bare = r.as_ref().clone();
            (bare.params, bare.result) = (None, None);
            serde_json::to_value(Record::McpAudit(Box::new(bare))).ok()?
        }
        _ => serde_json::to_value(record).ok()?,
    };
    let body = framed.get_mut("body")?.as_object_mut()?;
    body.retain(|key, v| key == "badges" || KEPT_STRUCTURE.contains(&key.as_str()) || !(v.is_array() || v.is_object()));
    let badged = match body.get_mut("badges") {
        Some(serde_json::Value::Array(badges)) => {
            badges.push(badge.clone());
            true
        }
        _ => false,
    };
    if let Some(json) = fits(&framed) {
        return Some(json);
    }
    // A long string becomes a note — or, where a note is not a value of its
    // field (bytes carried as base64), empty.
    let long: Vec<String> = framed
        .get("body")?
        .as_object()?
        .iter()
        .filter(|(_, v)| v.as_str().is_some_and(|s| s.len() > NOTE_ROOM))
        .map(|(k, _)| k.clone())
        .collect();
    for key in long {
        let slot = framed.get_mut("body")?.as_object_mut()?.get_mut(&key)?;
        let len = slot.as_str().map_or(0, str::len);
        *slot = serde_json::Value::String(format!("[not stored: {len} bytes]"));
        if serde_json::from_value::<Record>(framed.clone()).is_err() {
            *framed.get_mut("body")?.as_object_mut()?.get_mut(&key)? = serde_json::Value::String(String::new());
        }
    }
    if let Some(json) = fits(&framed) {
        return Some(json);
    }
    // The per-unit bill stays: the row's `cost` is its sum. With its message
    // hashes the record has no turn, so the bodies only a turn names go too —
    // it then names, and needs, no content.
    let body = framed.get_mut("body")?.as_object_mut()?;
    body.retain(|key, _| {
        key == "billed_units" || !(KEPT_STRUCTURE.contains(&key.as_str()) || TURN_ONLY.contains(&key.as_str()))
    });
    if let Some(json) = fits(&framed) {
        return Some(json);
    }
    if !badged {
        return None;
    }
    // One badge of each code it had (the first), so the row keeps every signal
    // it raised; then this one alone.
    let badges = framed.get_mut("body")?.as_object_mut()?.get_mut("badges")?;
    let mut codes = std::collections::BTreeSet::new();
    if let serde_json::Value::Array(all) = badges {
        all.retain(|b| codes.insert(b.get("code").and_then(serde_json::Value::as_str).unwrap_or_default().to_string()));
    }
    if let Some(json) = fits(&framed) {
        return Some(json);
    }
    framed.get_mut("body")?.as_object_mut()?.insert("badges".into(), serde_json::Value::Array(vec![badge]));
    fits(&framed)
}

/// The structured fields a stripped record keeps, each small: those its row is
/// read through — an LLM call's per-unit bill (its `cost` is their sum), the
/// links from its turn to its messages, the attempts it moved on from (counted
/// on their servers), its media call and its end user's groups — and the
/// blobs it names (`buffered_blobs`), which no row stores but which name what
/// the turn's messages embed, so its images still reach admin-api with it.
const KEPT_STRUCTURE: &[&str] =
    &["billed_units", "message_hashes", "link_hashes", "moved_on_from", "media_call", "end_user_groups", "buffered_blobs"];

/// The keys only a record's turn reads: once its message hashes go, so do they.
const TURN_ONLY: &[&str] = &["tools_available_hash", "tools_effective_hash", "system_prompt_hash"];

/// The largest blob content row for a blob of at most `blob_max` bytes:
/// base64 takes 4 bytes per 3, and the row's own fields get 4 KiB.
fn blob_row_max_bytes(blob_max: usize) -> usize {
    blob_max.div_ceil(3).saturating_mul(4).saturating_add(4096)
}

/// A content row as stored: a message too large or too deep becomes the
/// marker the conversation view renders ([`oversized_message_marker`]), a
/// tool-definition set or system prompt too large is shrunk, a blob is held to the platform's
/// blob cap (the proxy captures none larger; one too large for a share goes
/// up by itself); `None` when it still cannot travel.
fn fit_content(r: &ContentRef, body: Vec<u8>) -> Option<Vec<u8>> {
    fit_content_under(r, body, streamscope_core::settings::core_settings().edge_blob_max_bytes())
}

fn fit_content_under(r: &ContentRef, body: Vec<u8>, blob_max: usize) -> Option<Vec<u8>> {
    if let ContentRef::Blob(_) = r {
        return (body.len() <= blob_row_max_bytes(blob_max)).then_some(body);
    }
    let max = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    let depth = MAX_DEPTH - streamscope_edge_api::ingest::CONTENT_ENCLOSING_DEPTH;
    let fits = |b: &[u8]| {
        b.len() <= max && std::str::from_utf8(b).is_ok_and(|s| streamscope_core::edge_wire::nesting_within(s, depth))
    };
    if fits(&body) {
        return Some(body);
    }
    let fitted = match r {
        ContentRef::Message(_) => {
            let m: MessageContent = read_stored(&body).ok()?;
            // Room for the item's own fields around the message.
            let marker = oversized_message_marker(&m.message, body.len(), max - 1024);
            let content_size = serde_json::to_string(&marker).map_or(0, |s| s.len() as i32);
            serde_json::to_vec(&MessageContent { hash: m.hash, message: marker, content_size }).ok()?
        }
        ContentRef::ToolDefinition(_) | ContentRef::SystemPrompt(_) => {
            shrink_json_to_fit(std::str::from_utf8(&body).ok()?, max)?.into_bytes()
        }
        ContentRef::Blob(_) => return None,
    };
    tracing::error!(bytes = body.len(), max, "content too large for an ingest request — stored with its largest content replaced by notes");
    fits(&fitted).then_some(fitted)
}

/// A conversation message too large to deliver, replaced by a marker the
/// conversation view renders. A stored message is in its client's wire format,
/// so the marker keeps the message's shape: only its content channel —
/// `content` (Chat Completions, Anthropic, a Responses message) or `parts`
/// (Gemini) — is replaced, by the parts that pair a tool call with its result
/// ([`pairing_part`]), a text note and the canonical stripped part
/// (`DomainContentBlock::Stripped`, reason `oversized`). Every other field is
/// kept, so a call and its result still pair up in replay whether the id sits
/// on the message (Chat Completions `tool_call_id`, a Responses item's
/// `call_id`) or on a part. Both the note and the stripped part, because not
/// every walk keeps a non-text part: Chat Completions reads only the text of
/// an assistant or tool message. Where the bulk is elsewhere (a Responses
/// `output`), the marker is then shrunk like any record
/// ([`shrink_json_to_fit`]) to `max_bytes`.
fn oversized_message_marker(message: &serde_json::Value, bytes: usize, max_bytes: usize) -> serde_json::Value {
    let note = format!(
        "[message not stored: {bytes} bytes exceeds the edge sync limit of {} bytes]",
        streamscope_edge_api::ingest::CONTENT_MAX_BYTES
    );
    let stripped = serde_json::json!({ "type": "stripped", "size_bytes": bytes, "reason": "oversized" });
    let channel = |parts: Option<&serde_json::Value>, text: serde_json::Value| {
        let pairing = parts.and_then(serde_json::Value::as_array).into_iter().flatten();
        serde_json::Value::Array(pairing.filter_map(|p| pairing_part(p, &note)).chain([text, stripped.clone()]).collect())
    };
    let anthropic_text = || serde_json::json!({ "type": "text", "text": note });
    let minimal = || {
        serde_json::json!({
            "role": message.get("role").cloned().unwrap_or(serde_json::Value::Null),
            "content": channel(None, anthropic_text()),
        })
    };
    let Some(fields) = message.as_object() else {
        return minimal();
    };
    let mut marker = serde_json::Map::new();
    for (key, value) in fields {
        let replacement = match key.as_str() {
            "parts" => channel(Some(value), serde_json::json!({ "text": note })),
            "content" => channel(Some(value), anthropic_text()),
            _ => value.clone(),
        };
        marker.insert(key.clone(), replacement);
    }
    let marker = serde_json::Value::Object(marker);
    let Ok(json) = serde_json::to_string(&marker) else {
        return minimal();
    };
    if json.len() <= max_bytes {
        return marker;
    }
    shrink_json_to_fit(&json, max_bytes)
        .and_then(|small| streamscope_core::edge_wire::from_str_bounded(&small).ok())
        .unwrap_or_else(minimal)
}

/// The part of a replaced message that pairs a tool call with its result,
/// kept to its scalar fields (ids, name, flags) with its payload replaced: an
/// Anthropic `tool_use` / `server_tool_use` / `mcp_tool_use` (`input` emptied) or a
/// `tool_result` / `*_tool_result` (`content` becomes the note), a Gemini
/// `functionCall` (`args` emptied) or `functionResponse` (`response` holds the
/// note). `None` for any other part.
fn pairing_part(part: &serde_json::Value, note: &str) -> Option<serde_json::Value> {
    type Fields = serde_json::Map<String, serde_json::Value>;
    fn scalars(fields: &Fields) -> Fields {
        fields.iter().filter(|(_, v)| !(v.is_array() || v.is_object())).map(|(k, v)| (k.clone(), v.clone())).collect()
    }
    let fields = part.as_object()?;
    let mut kept = scalars(fields);
    match fields.get("type").and_then(serde_json::Value::as_str) {
        Some("tool_use" | "server_tool_use" | "mcp_tool_use") => {
            kept.insert("input".into(), serde_json::json!({}));
            return Some(kept.into());
        }
        Some(t) if t == "tool_result" || t.ends_with("_tool_result") => {
            kept.insert("content".into(), serde_json::json!(note));
            return Some(kept.into());
        }
        _ => {}
    }
    for (wrapper, payload, value) in [
        ("functionCall", "args", serde_json::json!({})),
        ("functionResponse", "response", serde_json::json!({ "note": note })),
    ] {
        if let Some(serde_json::Value::Object(inner)) = fields.get(wrapper) {
            let mut inner = scalars(inner);
            inner.insert(payload.into(), value);
            kept.insert(wrapper.into(), inner.into());
            return Some(kept.into());
        }
    }
    None
}

/// A string this short is not worth replacing — the note is about as long.
const NOTE_ROOM: usize = 256;

/// Shrink one JSON value until it serializes within `max_bytes`, by replacing
/// its largest string values — wherever they sit — with a note naming their
/// size, largest first. The value keeps its shape and every other field, so
/// it still lands and shows what was not stored. One pass: the strings are
/// ranked once and the size is tracked as they are replaced, then the value
/// is serialized once. `None` when replacing every string large enough to make
/// a difference is still not enough.
fn shrink_json_to_fit(raw: &str, max_bytes: usize) -> Option<String> {
    fn large_strings(v: &serde_json::Value, path: &mut String, out: &mut Vec<(usize, String)>) {
        match v {
            serde_json::Value::String(s) if s.len() > NOTE_ROOM => out.push((s.len(), path.clone())),
            serde_json::Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    let len = path.len();
                    path.push_str(&format!("/{i}"));
                    large_strings(item, path, out);
                    path.truncate(len);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, item) in map {
                    let len = path.len();
                    path.push('/');
                    path.push_str(&k.replace('~', "~0").replace('/', "~1"));
                    large_strings(item, path, out);
                    path.truncate(len);
                }
            }
            _ => {}
        }
    }
    fn serialized_len(v: &serde_json::Value) -> usize {
        serde_json::to_string(v).map_or(0, |s| s.len())
    }
    if raw.len() <= max_bytes {
        return Some(raw.to_string());
    }
    let mut value: serde_json::Value = streamscope_core::edge_wire::from_str_bounded(raw).ok()?;
    let mut strings = Vec::new();
    large_strings(&value, &mut String::new(), &mut strings);
    strings.sort_unstable_by_key(|(len, _)| std::cmp::Reverse(*len));
    let mut size = raw.len();
    for (len, pointer) in strings {
        if size <= max_bytes {
            break;
        }
        let slot = value.pointer_mut(&pointer)?;
        let note = serde_json::Value::String(format!(
            "[not stored: {len} bytes — the record exceeds the edge sync limit of {} bytes]",
            streamscope_edge_api::ingest::CONTENT_MAX_BYTES
        ));
        size = size - serialized_len(slot) + serialized_len(&note);
        *slot = note;
    }
    let json = serde_json::to_string(&value).ok()?;
    (json.len() <= max_bytes).then_some(json)
}

/// A content body as the outbox stores it: its key and its bytes.
pub(crate) type ContentRow = (ContentRef, Vec<u8>);

/// `body` as the row the outbox stores under `key`, in an allocation of its
/// own length. A body that does not serialize is left out (logged): its records
/// name it unavailable, as they do one too large to buffer.
pub(crate) fn content_row<T: serde::Serialize>(key: ContentRef, body: &T) -> Option<ContentRow> {
    match serde_json::to_vec(body) {
        Ok(bytes) => Some((key, streamscope_core::memory_budget::exact_bytes(bytes))),
        Err(e) => {
            let (kind, hash) = key.key();
            tracing::error!(%kind, %hash, "content does not serialize — not buffered; its records ship without it: {e}");
            None
        }
    }
}

/// A share's size on the wire, as the request budget counts it.
fn share_size(share: &TenantShare) -> usize {
    serde_json::to_vec(share).map(|v| v.len()).unwrap_or(0)
}

#[cfg(test)]
#[path = "outbox_v2_tests.rs"]
mod tests;
