//! `notification_deliveries`: what is to be sent, and what was.
//!
//! One writer sends: the leader of [`crate::leader::WorkerLock::Alerts`]. A
//! producer may move a row at any time ([`grew`]), so a send marks a row only
//! at the `revision` it read.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::message::Notice;
use crate::db::tenant::{Scoped, TenantId};

/// How long a delivery is tried before it is given up.
pub const GIVE_UP_HOURS: i32 = 24;
/// A notification that grows is sent again at most this often.
pub const GROWTH_HOURS: i32 = 4;
/// The most deliveries one message covers.
const ROWS: i64 = 500;
const FIRST_RETRY_SECS: i64 = 30;
const LONGEST_RETRY_SECS: i64 = 3600;
/// How long what is over is kept.
const KEPT_DAYS: i32 = 30;

/// Hand `notification` to every channel that takes it. A channel made later is
/// never sent it: this runs once, when the notification is dispatched.
pub async fn enqueue(conn: &mut Scoped, tenant_id: TenantId, notification: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO notification_deliveries (tenant_id, channel_id, notification_id) \
         SELECT c.tenant_id, c.id, n.id FROM notifications n JOIN notification_channels c ON c.tenant_id = n.tenant_id \
         WHERE n.tenant_id = $1 AND n.id = $2 AND c.enabled AND n.severity >= c.min_severity \
           AND (c.notification_kinds IS NULL OR n.kind = ANY (c.notification_kinds)) \
           AND CASE WHEN n.workspace_id IS NULL THEN c.organisation_wide \
                    ELSE c.workspace_ids IS NULL OR n.workspace_id = ANY (c.workspace_ids) END \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id.as_uuid())
    .bind(notification)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The notification grew: what was sent is sent again, [`GROWTH_HOURS`] after
/// the last time at the earliest. One that waits keeps its wait, and one that
/// was given up stays so.
pub async fn grew(conn: &mut Scoped, tenant_id: TenantId, notification: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE notification_deliveries SET revision = revision + 1, \
             due_at = CASE WHEN state = 'sent' THEN GREATEST(now(), sent_at + make_interval(hours => $3)) ELSE due_at END, \
             waiting_since = CASE WHEN state = 'sent' THEN GREATEST(now(), sent_at + make_interval(hours => $3)) ELSE waiting_since END, \
             state = 'waiting' \
         WHERE tenant_id = $1 AND notification_id = $2 AND state <> 'failed'",
    )
    .bind(tenant_id.as_uuid())
    .bind(notification)
    .bind(GROWTH_HOURS)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A notification that waits for a channel, at the revision it was read.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Waiting {
    #[sqlx(flatten)]
    pub notice: Notice,
    pub revision: i64,
}

/// The channels something is due at now. Before that, what is not to be tried
/// any more is failed: all that waits at a channel that is off, and all that
/// waited [`GIVE_UP_HOURS`] at one that fails. How many of the latter, too.
pub async fn due(conn: &mut Scoped, tenant_id: TenantId) -> sqlx::Result<(Vec<Uuid>, usize)> {
    let ended: Vec<bool> = sqlx::query_scalar(
        "UPDATE notification_deliveries d SET state = 'failed', \
             last_error = CASE WHEN c.enabled THEN c.last_error ELSE 'the channel is turned off' END \
         FROM notification_channels c WHERE c.tenant_id = $1 AND d.tenant_id = c.tenant_id AND c.id = d.channel_id AND d.state = 'waiting' \
           AND (NOT c.enabled OR (c.failures > 0 AND d.waiting_since < now() - make_interval(hours => $2))) \
         RETURNING c.enabled",
    )
    .bind(tenant_id.as_uuid())
    .bind(GIVE_UP_HOURS)
    .fetch_all(&mut *conn)
    .await?;
    let channels = sqlx::query_scalar(
        "SELECT c.id FROM notification_channels c WHERE c.tenant_id = $1 AND c.enabled AND (c.retry_at IS NULL OR c.retry_at <= now()) \
           AND EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.tenant_id = c.tenant_id AND d.channel_id = c.id \
                       AND d.state = 'waiting' AND d.due_at <= now()) ORDER BY c.id",
    )
    .bind(tenant_id.as_uuid())
    .fetch_all(&mut *conn)
    .await?;
    Ok((channels, ended.into_iter().filter(|enabled| *enabled).count()))
}

/// When something is due next in this organisation.
pub async fn next_due(conn: &mut Scoped, tenant_id: TenantId) -> sqlx::Result<Option<DateTime<Utc>>> {
    sqlx::query_scalar(
        "SELECT min(GREATEST(d.due_at, c.retry_at)) FROM notification_deliveries d \
         JOIN notification_channels c ON c.tenant_id = d.tenant_id AND c.id = d.channel_id \
         WHERE d.tenant_id = $1 AND d.state = 'waiting' AND c.enabled",
    )
    .bind(tenant_id.as_uuid())
    .fetch_one(&mut *conn)
    .await
}

/// What waits for a channel, the oldest first.
pub async fn waiting(conn: &mut Scoped, tenant_id: TenantId, channel: Uuid) -> sqlx::Result<Vec<Waiting>> {
    sqlx::query_as(
        "SELECT n.id, n.kind, n.severity, n.title, n.summary, n.workspace_id, n.target_kind, n.target_id, n.created_at, d.revision \
         FROM notification_deliveries d JOIN notifications n ON n.tenant_id = d.tenant_id AND n.id = d.notification_id \
         WHERE d.tenant_id = $1 AND d.channel_id = $2 AND d.state = 'waiting' AND d.due_at <= now() \
         ORDER BY n.created_at, n.id LIMIT $3",
    )
    .bind(tenant_id.as_uuid())
    .bind(channel)
    .bind(ROWS)
    .fetch_all(&mut *conn)
    .await
}

/// The channel took `rows`. One that grew during the send waits again.
pub async fn sent(conn: &mut Scoped, tenant_id: TenantId, channel: Uuid, rows: &[Waiting]) -> sqlx::Result<()> {
    let (ids, revisions): (Vec<Uuid>, Vec<i64>) = rows.iter().map(|r| (r.notice.id, r.revision)).unzip();
    let mut tx = conn.begin().await?;
    sqlx::query(
        "UPDATE notification_deliveries d SET sent_at = now(), last_error = NULL, \
             state = CASE WHEN d.revision = r.revision THEN 'sent' ELSE 'waiting' END, \
             due_at = CASE WHEN d.revision = r.revision THEN d.due_at ELSE now() + make_interval(hours => $5) END, \
             waiting_since = CASE WHEN d.revision = r.revision THEN d.waiting_since ELSE now() + make_interval(hours => $5) END \
         FROM unnest($3::uuid[], $4::bigint[]) AS r(id, revision) \
         WHERE d.tenant_id = $1 AND d.channel_id = $2 AND d.notification_id = r.id AND d.state = 'waiting'",
    )
    .bind(tenant_id.as_uuid())
    .bind(channel)
    .bind(ids)
    .bind(revisions)
    .bind(GROWTH_HOURS)
    .execute(&mut *tx)
    .await?;
    succeeded(&mut tx, tenant_id, channel).await?;
    tx.commit().await
}

/// The channel answered well: nothing it has waits for an earlier failure.
pub async fn succeeded(conn: &mut Scoped, tenant_id: TenantId, channel: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE notification_channels SET last_success_at = now(), last_error = NULL, last_error_at = NULL, retry_at = NULL, failures = 0 \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(channel)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The send failed: the whole channel waits, twice as long each time, at least
/// as long as it `asked` for.
pub async fn failed(conn: &mut Scoped, tenant_id: TenantId, channel: Uuid, why: &str, asked: Option<u64>) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE notification_channels SET failures = failures + 1, last_error = $3, last_error_at = now(), \
             retry_at = now() + make_interval(secs => GREATEST($4, LEAST($5 * 2 ^ LEAST(failures, 10), $6))::double precision) \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(channel)
    .bind(why)
    .bind(i64::try_from(asked.unwrap_or(0)).unwrap_or(0))
    .bind(FIRST_RETRY_SECS)
    .bind(LONGEST_RETRY_SECS)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// What was sent or given up long ago is forgotten.
pub async fn forget_old(conn: &mut Scoped, tenant_id: TenantId) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM notification_deliveries WHERE tenant_id = $1 AND state <> 'waiting' \
           AND GREATEST(created_at, sent_at) < now() - make_interval(days => $2)",
    )
    .bind(tenant_id.as_uuid())
    .bind(KEPT_DAYS)
    .execute(&mut *conn)
    .await?;
    Ok(())
}
