//! `export_deliveries`: what is to be sent, and what was.
//!
//! A row is requested, sent, requested again. `request_number` moves with
//! every request, and a send marks the row sent only while the number is the
//! one it read: a request that came during the send is sent next.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use streamscope_core::audit::AlertLevel;
use streamscope_core::guardrail::GuardrailCategory;
use uuid::Uuid;

use crate::conversation::export::ExportLevel;
use crate::db::tenant::{Scoped, TenantId};

/// A busy session is sent at the latest this many quiet periods after it was
/// first asked for.
const LONGEST_WAIT: i64 = 6;

/// How long a delivery is tried before it is given up.
pub const GIVE_UP_HOURS: i32 = 24;

/// A request for a session.
pub struct Request<'a> {
    pub tenant_id: TenantId,
    pub destination_id: Uuid,
    pub session_id: Uuid,
    pub rules: &'a [Uuid],
    /// An administrator's: sent now, and once.
    pub manual: bool,
    /// The session's first send does not wait for it to go quiet.
    pub at_once: bool,
}

/// Ask for a session to be sent. A failed one stays failed until an
/// administrator asks (Retry, or a send by hand), and one that is being tried
/// again keeps its wait, however busy the session is.
pub async fn request(conn: &mut Scoped, quiet_secs: u64, r: Request<'_>) -> sqlx::Result<()> {
    let quiet = f64::from(u32::try_from(quiet_secs).unwrap_or(u32::MAX));
    sqlx::query(
        "INSERT INTO export_deliveries AS d (tenant_id, destination_id, session_id, rule_ids, manual, manual_number, at_once, due_at) \
         VALUES ($1, $2, $3, $4, $5, CASE WHEN $5 THEN 1 ELSE 0 END, $6, CASE WHEN $5 OR $6 THEN now() ELSE now() + make_interval(secs => $7) END) \
         ON CONFLICT (tenant_id, destination_id, session_id, event_key) DO UPDATE SET \
             rule_ids = ARRAY(SELECT DISTINCT r FROM unnest(d.rule_ids || EXCLUDED.rule_ids) AS r ORDER BY r), \
             manual = d.manual OR EXCLUDED.manual, \
             manual_number = CASE WHEN EXCLUDED.manual THEN d.request_number + 1 ELSE d.manual_number END, \
             at_once = d.at_once OR EXCLUDED.at_once, \
             request_number = d.request_number + 1, \
             state = CASE WHEN d.state = 'failed' AND NOT EXCLUDED.manual THEN 'failed' ELSE 'waiting' END, \
             first_requested_at = CASE WHEN d.state = 'waiting' THEN d.first_requested_at ELSE now() END, \
             attempts = CASE WHEN d.state = 'waiting' THEN d.attempts ELSE 0 END, \
             due_at = CASE \
                 WHEN d.state = 'waiting' AND d.attempts > 0 AND NOT EXCLUDED.manual THEN d.due_at \
                 WHEN d.manual OR EXCLUDED.manual OR ((d.at_once OR EXCLUDED.at_once) AND d.sent_at IS NULL) THEN now() \
                 ELSE LEAST(now() + make_interval(secs => $7), \
                            CASE WHEN d.state = 'waiting' THEN d.first_requested_at ELSE now() END + make_interval(secs => $7 * $8)) END",
    )
    .bind(r.tenant_id.as_uuid())
    .bind(r.destination_id)
    .bind(r.session_id)
    .bind(r.rules)
    .bind(r.manual)
    .bind(r.at_once)
    .bind(quiet)
    .bind(LONGEST_WAIT)
    .execute(&mut *conn)
    .await?;
    if r.manual {
        try_again_now(conn, r.destination_id).await?;
    }
    Ok(())
}

/// An administrator asked: what a failing destination still had to wait is
/// over.
async fn try_again_now(conn: &mut Scoped, destination: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE export_destinations SET retry_at = NULL WHERE id = $1").bind(destination).execute(&mut *conn).await?;
    Ok(())
}

/// One detection, as its event is stored until it is sent: what fired, and
/// nothing that was said.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// The trigger's name.
    pub trigger: String,
    /// The workspace it is about: the one whose key made the request, and
    /// whose rules it answers to; an alert's is its session's.
    pub workspace_id: Uuid,
    pub at: DateTime<Utc>,
    pub severity: AlertLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
    /// The expert that raised the alert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub axis: Option<String>,
    /// What the guardrail found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<GuardrailCategory>,
    /// Whether the gateway stopped it, or only recorded it.
    pub blocked: bool,
}

impl SecurityEvent {
    /// What makes it one event however often it is found: the request it is
    /// on and the category, or the expert that found it there; else the expert and
    /// the level of an alert (whose words an expert changes from one reading to
    /// the next).
    pub fn key(&self) -> String {
        match (&self.request_id, &self.axis) {
            (Some(request), Some(expert)) => format!("{}:{request}::{expert}", self.trigger),
            (Some(request), None) => {
                format!("{}:{request}:{}", self.trigger, self.category.map(GuardrailCategory::badge_str).unwrap_or_default())
            }
            (None, axis) => format!("{}:{}:{}", self.trigger, axis.as_deref().unwrap_or_default(), self.severity.as_str()),
        }
    }
}

/// An event to send to a destination, and the rule that asks for it.
#[derive(Debug, Clone, Copy)]
pub struct EventRequest<'a> {
    pub tenant_id: TenantId,
    pub destination_id: Uuid,
    pub session_id: Uuid,
    pub rule: Uuid,
    pub event: &'a SecurityEvent,
}

/// Ask for an event to be sent, once, whichever rules ask for it.
pub async fn request_event(conn: &mut Scoped, r: EventRequest<'_>) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO export_deliveries AS d (tenant_id, destination_id, session_id, event_key, event, rule_ids) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, destination_id, session_id, event_key) DO UPDATE SET \
             rule_ids = d.rule_ids || EXCLUDED.rule_ids WHERE NOT d.rule_ids @> EXCLUDED.rule_ids",
    )
    .bind(r.tenant_id.as_uuid())
    .bind(r.destination_id)
    .bind(r.session_id)
    .bind(r.event.key())
    .bind(sqlx::types::Json(r.event))
    .bind([r.rule])
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A row to send.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Delivery {
    pub id: Uuid,
    pub destination_id: Uuid,
    pub session_id: Uuid,
    pub event: Option<sqlx::types::Json<SecurityEvent>>,
    pub rule_ids: Vec<Uuid>,
    pub manual: bool,
    pub request_number: i64,
    pub sent_spans: Vec<u8>,
    pub sent_level: Option<String>,
}

/// The rows due now at destinations that take them: of each destination up to
/// `each`, those asked for by hand and the events first, and one that already
/// failed after all that have not — what keeps failing is tried last. Before that, what is
/// not to be tried any more is failed, saying why: every row of a disabled
/// destination, and every one that waited [`GIVE_UP_HOURS`] on a failing
/// destination or on its own failures — how many of those is returned.
pub async fn due(conn: &mut Scoped, each: i64) -> sqlx::Result<(Vec<Delivery>, u64)> {
    sqlx::query(
        "UPDATE export_deliveries d SET state = 'failed', last_error = 'the product is turned off' \
         FROM export_destinations t WHERE t.tenant_id = d.tenant_id AND t.id = d.destination_id \
           AND NOT t.enabled AND d.state = 'waiting'",
    )
    .execute(&mut *conn)
    .await?;
    let given_up = sqlx::query(
        "UPDATE export_deliveries d SET state = 'failed', last_error = COALESCE(d.last_error, t.last_error) \
         FROM export_destinations t WHERE t.tenant_id = d.tenant_id AND t.id = d.destination_id AND d.state = 'waiting' \
           AND d.first_requested_at < now() - make_interval(hours => $1) AND (t.failures > 0 OR d.attempts > 0)",
    )
    .bind(GIVE_UP_HOURS)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let rows = sqlx::query_as(
        "SELECT id, destination_id, session_id, event, rule_ids, manual, request_number, sent_spans, sent_level FROM ( \
             SELECT d.*, row_number() OVER (PARTITION BY d.destination_id ORDER BY (d.attempts > 0), (d.event IS NULL AND NOT d.manual), d.due_at, d.id) AS place \
             FROM export_deliveries d JOIN export_destinations t ON t.tenant_id = d.tenant_id AND t.id = d.destination_id \
             WHERE d.state = 'waiting' AND d.due_at <= now() AND (t.retry_at IS NULL OR t.retry_at <= now())) due \
         WHERE place <= $1 ORDER BY destination_id, place",
    )
    .bind(each)
    .fetch_all(&mut *conn)
    .await?;
    Ok((rows, given_up))
}

/// The row's destination is still at the address the send read (`$2`): what
/// another address took is not recorded as held by this one.
const SAME_ADDRESS: &str = " AND EXISTS (SELECT 1 FROM export_destinations t \
     WHERE t.tenant_id = d.tenant_id AND t.id = d.destination_id AND t.url = $2)";

/// The destination, at `url`, holds `spans` too. Only ever added to: what
/// another send recorded meanwhile stays.
pub async fn holds(conn: &mut Scoped, id: Uuid, url: &str, spans: &[u8]) -> sqlx::Result<()> {
    let sql = format!("UPDATE export_deliveries d SET sent_spans = sent_spans || $3 WHERE id = $1{SAME_ADDRESS}");
    sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .bind(url)
        .bind(spans)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The row as it was read was sent to `url`, at `level`. It waits on when
/// something asked for it since; else until `again`, when its last question was
/// still running.
pub async fn sent(conn: &mut Scoped, row: &Delivery, url: &str, level: Option<ExportLevel>, again: Option<DateTime<Utc>>) -> sqlx::Result<()> {
    let sql = format!(
        "UPDATE export_deliveries d SET \
             state = CASE WHEN request_number = $3 AND $5::timestamptz IS NULL THEN 'sent' ELSE 'waiting' END, \
             manual = manual AND manual_number > $3, \
             due_at = CASE WHEN request_number = $3 THEN COALESCE($5, due_at) ELSE due_at END, \
             first_requested_at = CASE WHEN request_number = $3 AND $5 IS NULL THEN first_requested_at ELSE now() END, \
             sent_at = now(), attempts = 0, last_error = NULL, sent_level = COALESCE($4, sent_level) \
         WHERE id = $1 AND state = 'waiting'{SAME_ADDRESS}"
    );
    sqlx::query(sqlx::AssertSqlSafe(&*sql))
    .bind(row.id)
    .bind(url)
    .bind(row.request_number)
    .bind(level.map(ExportLevel::as_str))
    .bind(again)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The audit entry of what left by itself: one for each destination and `round`
/// of the worker, listing what it `sent` (an array) once each, so a busy rule does not bury what people
/// did. It outlives the session, whose delivery row does not.
pub async fn audit(conn: &mut Scoped, tenant: TenantId, round: Uuid, row: &Delivery, destination: &str, sent: serde_json::Value) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO admin_audit AS a (tenant_id, id, request_id, actor_kind, method, path, action, resource_kind, resource_id, status_code, request_body) \
         VALUES ($1, $2, $2, 'system', 'SEND', '/export', 'export.send_automatic', 'export_destination', $3, 200, \
                 jsonb_build_object('destination', $4::text, 'sent', $5::jsonb)) \
         ON CONFLICT (tenant_id, id) DO UPDATE SET \
             request_body = jsonb_set(a.request_body, '{sent}', (a.request_body -> 'sent') || COALESCE( \
                 (SELECT jsonb_agg(new) FROM jsonb_array_elements(EXCLUDED.request_body -> 'sent') AS new \
                  WHERE NOT (a.request_body -> 'sent') @> jsonb_build_array(new)), '[]'))",
    )
    .bind(tenant.as_uuid())
    .bind(round)
    .bind(row.destination_id.to_string())
    .bind(destination)
    .bind(sent)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// No rule asks for the row any more: it is gone, or, once sent, as it was.
pub async fn unasked(conn: &mut Scoped, row: &Delivery) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM export_deliveries WHERE id = $1 AND request_number = $2 AND sent_at IS NULL")
        .bind(row.id)
        .bind(row.request_number)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE export_deliveries SET state = 'sent', manual = false WHERE id = $1 AND request_number = $2")
        .bind(row.id)
        .bind(row.request_number)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The send failed: for good, or to try again until it is given up — after a
/// wait of its own that doubles up to an hour, so the rows behind it go first.
/// Whether it is given up now.
///
/// The failure is of the row as it was read, at `url`: the destination moved
/// since, it says nothing; somebody asked again since, the row is tried again.
pub async fn failed(conn: &mut Scoped, row: &Delivery, url: &str, why: &str, for_good: bool) -> sqlx::Result<bool> {
    let sql = format!(
        "UPDATE export_deliveries d SET attempts = attempts + 1, last_error = $3, \
             due_at = CASE WHEN manual AND manual_number > $4 THEN now() \
                           ELSE now() + make_interval(secs => LEAST(30 * 2 ^ LEAST(attempts, 10), 3600)) END, \
             state = CASE WHEN request_number = $4 AND ($5 OR first_requested_at < now() - make_interval(hours => $6)) \
                          THEN 'failed' ELSE 'waiting' END \
         WHERE id = $1 AND state = 'waiting'{SAME_ADDRESS} RETURNING state"
    );
    let state: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(&*sql))
    .bind(row.id)
    .bind(url)
    .bind(why)
    .bind(row.request_number)
    .bind(for_good)
    .bind(GIVE_UP_HOURS)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(state.as_deref() == Some("failed"))
}

/// Which failed rows to try again.
#[derive(Clone, Copy)]
pub enum Retry {
    One(Uuid),
    Destination(Uuid),
}

/// Failed rows, waiting again from now. How many.
pub async fn retry(conn: &mut Scoped, which: Retry) -> sqlx::Result<u64> {
    sqlx::query(
        "UPDATE export_destinations t SET retry_at = NULL WHERE id = $2 \
            OR EXISTS (SELECT 1 FROM export_deliveries d WHERE d.tenant_id = t.tenant_id AND d.destination_id = t.id AND d.id = $1)",
    )
    .bind(match which { Retry::One(id) => Some(id), Retry::Destination(_) => None })
    .bind(match which { Retry::One(_) => None, Retry::Destination(id) => Some(id) })
    .execute(&mut *conn)
    .await?;
    let (id, destination) = match which {
        Retry::One(id) => (Some(id), None),
        Retry::Destination(id) => (None, Some(id)),
    };
    Ok(sqlx::query(
        "UPDATE export_deliveries SET state = 'waiting', request_number = request_number + 1, attempts = 0, \
             first_requested_at = now(), due_at = now() \
         WHERE state = 'failed' AND ($1::uuid IS NULL OR id = $1) AND ($2::uuid IS NULL OR destination_id = $2)",
    )
    .bind(id)
    .bind(destination)
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

/// Events are kept this long after they were sent; a session's row goes with
/// its session.
const EVENT_DAYS: i32 = 30;

pub async fn forget_old_events(conn: &mut Scoped) -> sqlx::Result<u64> {
    Ok(sqlx::query("DELETE FROM export_deliveries WHERE event IS NOT NULL AND sent_at < now() - make_interval(days => $1)")
        .bind(EVENT_DAYS)
        .execute(&mut *conn)
        .await?
        .rows_affected())
}

#[cfg(test)]
mod key_tests {
    use super::*;

    /// One event for each finding of a request, and the same one when the
    /// request is read again.
    #[test]
    fn a_request_has_one_event_for_each_expert_and_each_category() {
        let request = Uuid::new_v4();
        let event = |axis: Option<&str>, category, severity| SecurityEvent {
            trigger: "guardrail".into(),
            workspace_id: Uuid::nil(),
            at: Utc::now(),
            severity,
            request_id: Some(request),
            axis: axis.map(str::to_string),
            category,
            blocked: false,
        };
        let one = event(Some("Billing"), None, AlertLevel::Minor).key();
        let all = [
            one.clone(),
            event(Some("Tone"), None, AlertLevel::Minor).key(),
            event(Some("pii"), None, AlertLevel::Minor).key(),
            event(None, Some(GuardrailCategory::Pii), AlertLevel::Minor).key(),
            event(None, None, AlertLevel::Minor).key(),
        ];
        assert_eq!(all.iter().collect::<std::collections::BTreeSet<_>>().len(), all.len(), "{all:?}");
        assert_eq!(event(Some("Billing"), None, AlertLevel::Major).key(), one);
        // An event stored by the previous release is not sent again.
        assert_eq!(all[3], format!("guardrail:{request}:pii"));
    }
}
