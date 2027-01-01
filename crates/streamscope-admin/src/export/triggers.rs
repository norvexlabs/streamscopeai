//! What puts a session in the queue by itself.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use streamscope_core::audit::{AlertLevel, FindingLevel, Signal};
use streamscope_core::ids::WorkspaceId;
use uuid::Uuid;

use super::queue::{self, EventRequest, Request, SecurityEvent};
use super::rules::{Rule, TenantRules};
use crate::audit_store::exports::{self, Detection, ExportSession, Finding};
use crate::audit_store::sessions::{forget_foreign_stamps, landed_keys, landing_bound, LandedKey};
use crate::audit_store::AuditScope;
use crate::db::tenant::{Scoped, TenantId, TenantTx};

/// How many landed sessions one pass reads per organisation.
const PAGE: i64 = 200;
/// How many sessions up a link is followed (`SESSION_EXPORT_MAX_LINK_DEPTH`).
const ANCESTORS: usize = crate::conversation::export::SESSION_EXPORT_MAX_LINK_DEPTH;
/// How late a record may reach the database and its findings still be read: a
/// pass reads the records of the time since the last one, and of this long
/// before it.
const LATE: chrono::Duration = chrono::Duration::hours(1);

fn quiet() -> u64 {
    crate::settings::admin_settings().export_quiet_secs
}

/// The rules that matched a session, by destination.
#[derive(Default)]
struct Matched(BTreeMap<Uuid, (BTreeSet<Uuid>, bool)>);

impl Matched {
    fn add(&mut self, rule: &Rule) {
        if rule.sends.session() {
            let (rules, at_once) = self.0.entry(rule.destination_id).or_default();
            rules.insert(rule.id);
            *at_once |= rule.at_once;
        }
    }

    async fn request(self, conn: &mut Scoped, tenant_id: TenantId, session_id: Uuid) -> sqlx::Result<()> {
        for (destination_id, (rules, at_once)) in self.0 {
            let rules: Vec<Uuid> = rules.into_iter().collect();
            queue::request(conn, quiet(), Request { tenant_id, destination_id, session_id, rules: &rules, manual: false, at_once }).await?;
        }
        Ok(())
    }
}

/// An alert was raised on `session`, by the expert of `axis` or, with none, by an
/// administrator. Called in the transaction that stores it.
pub async fn on_alert(conn: &mut Scoped, tenant_id: TenantId, session: Uuid, axis: Option<&str>, level: AlertLevel) -> sqlx::Result<()> {
    let rules = TenantRules::load(&mut *conn).await?;
    if !rules.automatic() {
        return Ok(());
    }
    let Some(session) = exports::session(&mut *conn, session).await?.filter(|s| !s.by_agent) else { return Ok(()) };
    // An axis is one expert's, for good.
    let raiser: Option<Uuid> = match axis {
        Some(axis) => sqlx::query_scalar("SELECT id FROM agent_experts WHERE axis = $1").bind(axis).fetch_optional(&mut *conn).await?,
        None => None,
    };
    let mut matched = Matched::default();
    for rule in rules.of(session.workspace_id).into_iter().filter(|r| r.trigger.on_alert(raiser, level)) {
        matched.add(rule);
        if rule.sends.event() {
            let event = SecurityEvent {
                trigger: rule.trigger.name().into(),
                workspace_id: session.workspace_id,
                at: Utc::now(),
                severity: level,
                request_id: None,
                axis: axis.map(str::to_string),
                category: None,
                blocked: false,
            };
            let asked = EventRequest { tenant_id, destination_id: rule.destination_id, session_id: session.session_id, rule: rule.id, event: &event };
            queue::request_event(&mut *conn, asked).await?;
        }
    }
    matched.request(conn, tenant_id, session.session_id).await
}

/// Queue what one landed session calls for. `found` is what the pass read on
/// it.
async fn on_landing(conn: &mut Scoped, tenant_id: TenantId, rules: &TenantRules, session: &ExportSession, found: &[Detection]) -> sqlx::Result<()> {
    if session.by_agent {
        return Ok(());
    }
    let own = rules.of(session.workspace_id);
    // The sessions it is linked to, nearest first: they carry it.
    let mut carriers = Vec::new();
    while carriers.len() < ANCESTORS {
        let last = carriers.last().copied().unwrap_or(session.session_id);
        match exports::linked_to(&mut *conn, last).await? {
            Some(up) if up != session.session_id && !carriers.contains(&up) => carriers.push(up),
            _ => break,
        }
    }

    let mut matched = Matched::default();
    // A session started from another is in that one's draw, not in its own; a
    // client session with no turn is shown in its conversation.
    if carriers.is_empty() && session.turn_count > 0 {
        own.iter().filter(|r| r.trigger.samples(r.id, session.session_id)).for_each(|r| matched.add(r));
    }

    for found in found {
        // The rules of the workspace whose key made the request.
        let hits: Vec<(&Rule, Finding)> = rules
            .of(found.workspace_id)
            .into_iter()
            .filter(|r| r.created_at <= found.timestamp)
            .flat_map(|r| found.findings.iter().filter(|f| r.trigger.on_finding(f)).map(move |f| (r, f.clone())))
            .collect();
        if hits.is_empty() {
            continue;
        }
        for (rule, finding) in hits.iter().filter(|(r, _)| r.sends.event()) {
            let event = event_of(rule.trigger.name(), found, finding.clone());
            let asked = EventRequest { tenant_id, destination_id: rule.destination_id, session_id: session.session_id, rule: rule.id, event: &event };
            queue::request_event(&mut *conn, asked).await?;
        }
        // A call is shown in the conversation under way when it was made, not
        // in the client session that only holds calls.
        let shown_in = if found.call { exports::conversation_at(&mut *conn, session.session_id, found.timestamp, WorkspaceId::new(found.workspace_id)).await? } else { None };
        // A session is sent with its own workspace's requests alone, so a call is sent
        // with the conversation only where both are of one workspace. A request in a
        // session of another workspace is sent as its event, above, alone.
        let target = shown_in.as_ref().unwrap_or(session);
        if target.workspace_id != found.workspace_id {
            continue;
        }
        let of_target = rules.of(target.workspace_id);
        let asking = hits.iter().map(|(r, _)| *r).filter(|r| of_target.iter().any(|t| t.id == r.id));
        if target.session_id == session.session_id {
            asking.for_each(|r| matched.add(r));
        } else {
            let mut elsewhere = Matched::default();
            asking.for_each(|r| elsewhere.add(r));
            if !elsewhere.0.is_empty() && !asked_since(&mut *conn, target.session_id, &elsewhere, found.timestamp).await? {
                elsewhere.request(&mut *conn, tenant_id, target.session_id).await?;
            }
        }
    }
    matched.request(&mut *conn, tenant_id, session.session_id).await?;

    // Its later turns follow, to where it or a session that carries it was
    // already sent — while a rule still asks for it there.
    for id in std::iter::once(session.session_id).chain(carriers) {
        let Some(carrier) = exports::session(&mut *conn, id).await? else { continue };
        let before: Vec<(Uuid, Vec<Uuid>)> =
            sqlx::query_as("SELECT destination_id, rule_ids FROM export_deliveries WHERE session_id = $1 AND event IS NULL")
                .bind(id)
                .fetch_all(&mut *conn)
                .await?;
        for (destination_id, asked) in before {
            if rules.level(WorkspaceId::new(carrier.workspace_id), destination_id, &asked, false).is_some() {
                queue::request(&mut *conn, quiet(), Request { tenant_id, destination_id, session_id: id, rules: &[], manual: false, at_once: false }).await?;
            }
        }
    }
    Ok(())
}

/// One event per finding.
fn event_of(trigger: &str, found: &Detection, finding: Finding) -> SecurityEvent {
    let (axis, category, signal) = match finding {
        Finding::Guardrail { category, signal } => (None, Some(category), signal),
        Finding::ToolBlocked => (None, None, Signal { level: FindingLevel::Major, blocked: true }),
        Finding::Question { name, signal, .. } => (Some(name), None, signal),
    };
    SecurityEvent {
        trigger: trigger.into(),
        workspace_id: found.workspace_id,
        at: found.timestamp,
        severity: signal.level.into(),
        request_id: Some(found.request_id),
        axis,
        category,
        blocked: signal.blocked,
    }
}

/// Whether every rule of `matched` already asked for `session` after `at`: a
/// marked call is found again by a pass that overlaps the last one.
async fn asked_since(conn: &mut Scoped, session: Uuid, matched: &Matched, at: DateTime<Utc>) -> sqlx::Result<bool> {
    let asked: Vec<(Uuid, Vec<Uuid>)> = sqlx::query_as(
        "SELECT destination_id, rule_ids FROM export_deliveries \
         WHERE session_id = $1 AND event IS NULL AND (sent_at > $2 OR state <> 'sent')",
    )
    .bind(session)
    .bind(at)
    .fetch_all(&mut *conn)
    .await?;
    Ok(matched.0.iter().all(|(destination, (rules, _))| {
        asked.iter().any(|(d, ids)| d == destination && rules.iter().all(|r| ids.contains(r)))
    }))
}

/// Start reading what lands from now on, unless the organisation's landings are
/// read already. With the rule that needs it, in its transaction: what lands
/// between the save and the worker's next pass is then read.
pub async fn start_reading(conn: &mut Scoped, tenant_id: TenantId) -> anyhow::Result<()> {
    let start = LandedKey::before(landing_bound(&mut *conn).await?);
    sqlx::query("INSERT INTO export_cursors (tenant_id, landed_xid, session_id, read_at) VALUES ($1, $2, $3, now()) ON CONFLICT DO NOTHING")
        .bind(tenant_id.as_uuid())
        .bind(start.xid)
        .bind(start.session_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Read what landed since the last pass and queue what it calls for, in one
/// transaction with the position: what is read is queued, and is read once.
/// Whether more is waiting to be read.
///
/// The reading is the expert agent's ([`landed_keys`]), with its care for a
/// database restored from another one ([`forget_foreign_stamps`]). Two things
/// differ, on purpose: there is one position for the organisation, not one per
/// expert and profile, as the rules of every workspace are applied to each
/// session read; and it starts from now, where the agent starts over, as what
/// was read before must not be sent again.
pub async fn discover(tx: &mut TenantTx<'_>, tenant_id: TenantId, rules: &TenantRules) -> anyhow::Result<bool> {
    if !rules.automatic() {
        // As the rules stand now: one may have been saved since they were read.
        sqlx::query(
            "DELETE FROM export_cursors WHERE tenant_id = $1 \
               AND NOT EXISTS (SELECT 1 FROM export_rules WHERE tenant_id = $1 AND trigger->>'type' <> 'manual')",
        )
        .bind(tenant_id.as_uuid())
        .execute(&mut **tx)
        .await?;
        return Ok(false);
    }
    forget_foreign_stamps(&mut *tx).await?;
    start_reading(&mut *tx, tenant_id).await?;
    // Locked to the end of the pass: a second leader waits, then reads on from
    // where this one ended.
    let (xid, session_id, read_at): (i64, Uuid, DateTime<Utc>) =
        sqlx::query_as("SELECT landed_xid, session_id, read_at FROM export_cursors WHERE tenant_id = $1 FOR UPDATE")
            .bind(tenant_id.as_uuid())
            .fetch_one(&mut **tx)
            .await?;
    let mut after = LandedKey { xid, session_id };
    // The second leader waited on the lock: the bound it read may be older than
    // the position the first one left.
    let bound = landing_bound(&mut *tx).await?;
    if after.xid > bound {
        tracing::warn!(%tenant_id, bound, "session export: the position is past the database's transaction ids (restored from another database?) — it reads on from now");
        after = LandedKey::before(bound);
    }
    let page = landed_keys(&mut *tx, Some(after), None, crate::agent::AGENT_EMAIL, PAGE, &AuditScope::tenant(None, None)).await?;
    let ids: Vec<Uuid> = page.keys.iter().map(|k| k.session_id).collect();
    let sessions = exports::sessions(&mut *tx, &ids).await?;
    let mut found: HashMap<Uuid, Vec<Detection>> = HashMap::new();
    if let Some(since) = rules.looking_since() {
        // The session says whether there is anything to read on it.
        let marked: Vec<Uuid> = sessions
            .iter()
            .filter(|s| !s.by_agent && (s.found || s.badge_codes.iter().any(|c| exports::MARKS.contains(&c.as_str()))))
            .map(|s| s.session_id)
            .collect();
        for d in exports::detections(&mut *tx, &marked, since.max(read_at - LATE)).await? {
            found.entry(d.session_id).or_default().push(d);
        }
    }
    for session in &sessions {
        let found = found.get(&session.session_id).map(Vec::as_slice).unwrap_or_default();
        on_landing(&mut *tx, tenant_id, rules, session, found).await?;
    }
    // With nothing left below it, the bound itself: the next pass starts there.
    let next = if page.full { page.keys.last().copied().unwrap_or(after) } else { after.max(LandedKey::before(page.bound)) };
    // The reading is up to date once nothing is left: until then its records
    // are read from where it last was.
    sqlx::query("UPDATE export_cursors SET landed_xid = $2, session_id = $3, read_at = CASE WHEN $4 THEN read_at ELSE now() END WHERE tenant_id = $1")
        .bind(tenant_id.as_uuid())
        .bind(next.xid)
        .bind(next.session_id)
        .bind(page.full)
        .execute(&mut **tx)
        .await?;
    Ok(page.full)
}
