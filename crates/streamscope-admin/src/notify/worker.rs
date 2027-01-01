//! Sends what waits, on the alert dispatcher's leader: one message a channel
//! at a time, a few channels at once. A channel that fails waits alone.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures::StreamExt as _;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::message::{self, ChannelKind};
use super::queue::{self, Waiting};
use super::send::{self, SendError, Target};
use crate::db::Db;
use crate::db::tenant::TenantId;

const CHANNELS_AT_ONCE: usize = 4;
/// How long one pass goes on starting sends. The channels it did not reach are
/// due in the next one.
pub const PASS_BUDGET: Duration = Duration::from_secs(60);
/// Slack takes about one message a second in a channel.
const BETWEEN_MESSAGES: Duration = Duration::from_secs(1);

/// A channel's stored columns, as a send needs them.
#[derive(sqlx::FromRow)]
pub struct Stored {
    pub kind: String,
    pub encrypted_url: String,
    pub encrypted_signing_secret: Option<String>,
}

impl Stored {
    pub fn target(&self) -> Result<Target, SendError> {
        let key = streamscope_core::crypto::get_encryption_key().ok_or(SendError::Unreadable)?;
        let read = |stored: &str| streamscope_core::crypto::decrypt(stored, &key).map_err(|_| SendError::Unreadable);
        Ok(Target {
            kind: ChannelKind::parse(&self.kind).ok_or(SendError::Unreadable)?,
            url: read(&self.encrypted_url)?,
            signing_secret: self.encrypted_signing_secret.as_deref().map(read).transpose()?,
        })
    }
}

/// The message's name: the same while it covers the same notifications as they
/// stand, so a webhook that took it and could not say so recognises the next try.
fn message_id(channel: Uuid, rows: &[Waiting]) -> String {
    let mut hash = Sha256::new();
    hash.update(channel.as_bytes());
    for row in rows {
        hash.update(row.notice.id.as_bytes());
        hash.update(row.revision.to_be_bytes());
    }
    let digest = hash.finalize();
    format!("msg_{}", digest.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>())
}

/// Send what is due at `channels`. Whether the steps of ours all worked: what a
/// channel answered is on its own row.
pub async fn pass(pool: &Db, mut channels: Vec<(TenantId, Uuid)>) -> bool {
    // Each pass starts after the last channel the one before it reached.
    static NEXT: std::sync::Mutex<Option<(TenantId, Uuid)>> = std::sync::Mutex::new(None);
    channels.sort_unstable();
    let from = *NEXT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let first = channels.iter().position(|at| Some(*at) > from).unwrap_or(0);
    channels.rotate_left(first);
    let end = Instant::now() + PASS_BUDGET;
    futures::stream::iter(channels)
        .map(|(tenant, channel)| async move {
            if Instant::now() >= end {
                return true;
            }
            *NEXT.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((tenant, channel));
            let done = deliver(pool, tenant, channel).await;
            if let Err(e) = &done {
                tracing::error!(tenant_id = %tenant, %channel, "notifications: {e:#}");
            }
            tokio::time::sleep(BETWEEN_MESSAGES).await;
            done.is_ok()
        })
        .buffer_unordered(CHANNELS_AT_ONCE)
        .fold(true, |all, one| async move { all && one })
        .await
}

async fn deliver(pool: &Db, tenant: TenantId, channel: Uuid) -> anyhow::Result<()> {
    let mut db = pool.tenant(tenant).await?;
    let stored: Option<Stored> = sqlx::query_as(
        "SELECT kind, encrypted_url, encrypted_signing_secret FROM notification_channels WHERE tenant_id = $1 AND id = $2 AND enabled",
    )
    .bind(tenant.as_uuid())
    .bind(channel)
    .fetch_optional(db.conn())
    .await?;
    // Deleted or turned off since.
    let Some(stored) = stored else { return Ok(()) };
    let rows = queue::waiting(db.conn(), tenant, channel).await?;
    drop(db);
    if rows.is_empty() {
        return Ok(());
    }
    let console = crate::export::worker::console_of(pool, tenant).await;
    let now: DateTime<Utc> = Utc::now();
    let notices: Vec<_> = rows.iter().map(|r| r.notice.clone()).collect();
    let outcome = match stored.target() {
        Ok(target) => {
            let body = message::body(target.kind, &notices, console.0.as_deref(), now);
            send::post(&target, &message_id(channel, &rows), now, &body).await
        }
        Err(e) => Err(e),
    };
    let mut db = pool.tenant(tenant).await?;
    match outcome {
        Ok(()) => queue::sent(db.conn(), tenant, channel, &rows).await?,
        Err(e) => queue::failed(db.conn(), tenant, channel, &e.to_string(), e.retry_after()).await?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_keeps_its_name_until_what_it_covers_changes() {
        let row = |id: u128, revision| Waiting {
            notice: message::Notice { id: Uuid::from_u128(id), ..message::test_notice(DateTime::UNIX_EPOCH) },
            revision,
        };
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let name = message_id(a, &[row(1, 1)]);
        assert_eq!(name, message_id(a, &[row(1, 1)]));
        for other in [message_id(b, &[row(1, 1)]), message_id(a, &[row(1, 2)]), message_id(a, &[row(1, 1), row(2, 1)])] {
            assert_ne!(name, other);
        }
    }
}
