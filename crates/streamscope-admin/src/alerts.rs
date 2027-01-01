//! Leader-elected alert dispatcher.
//!
//! One cycle does two things per tenant (a single tenant pass, because
//! `notifications` is FORCE-RLS so reads must be tenant-scoped):
//!
//! 1. **Produce** — evaluate every capped budget scope's spend against its cap
//!    and `notify()` on each crossing. The `UNIQUE (tenant_id, dedup_key)`
//!    constraint makes re-evaluation idempotent (fire once per crossing).
//! 2. **Dispatch** — deliver this tenant's `pending` notifications (budget
//!    crossings plus event-driven ones like agent major-session alerts) to the
//!    configured channels and mark them.
//!
//! Single-runner via [`leader::WorkerLock::Alerts`] so an alarm fires once fleet-wide;
//! the unique constraint is the correctness backstop for the brief two-leaders
//! window during a lock handoff. Woken on demand by `pg_notify('notify_pending')`
//! (a producer inserted a row) with a periodic fallback.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::AdminState;
use crate::db::tenant::{TenantConn, TenantId};
use crate::leader;
use crate::notifications::{NewNotification, NotificationKind, NOTIFY_PENDING_CHANNEL};
use crate::routes::analytics::evaluate_budget_scopes;

/// A pending notification row, read tenant-scoped for delivery.
#[derive(sqlx::FromRow)]
struct PendingNotification {
    id: Uuid,
    kind: String,
    severity: i16,
    title: String,
    summary: String,
    target_kind: Option<String>,
    target_id: Option<Uuid>,
}

/// Background dispatcher task. Mirrors the config-sweeper shape: a PG listener
/// for immediate wake plus a periodic fallback, with leader election gating the
/// actual work.
pub async fn alert_dispatcher(state: Arc<AdminState>, token: tokio_util::sync::CancellationToken) {
    // Brief startup stagger so the heavier leader workers settle first.
    tokio::select! {
        _ = token.cancelled() => return,
        _ = tokio::time::sleep(Duration::from_secs(15)) => {}
    }

    // The periodic tick keeps its own time: neither wakes that follow each other
    // closely nor a lost listener put it off.
    let mut ticked = tokio::time::Instant::now();
    // When a channel is next due something: a retry, or a notification that grew.
    let mut due_next: Option<tokio::time::Instant> = None;

    // Outer loop: (re)connect the PG listener on failure.
    loop {
        if token.is_cancelled() {
            tracing::info!("alert dispatcher: shutdown signalled, exiting");
            return;
        }
        let mut listener = match crate::db::listener().await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("alert dispatcher PG LISTEN connect failed: {e}");
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                continue;
            }
        };
        if let Err(e) = listener.listen(NOTIFY_PENDING_CHANNEL).await {
            tracing::error!("alert dispatcher PG LISTEN subscribe failed: {e}");
            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            continue;
        }
        tracing::info!("alert dispatcher started (leader-elected, event-driven)");

        // Inner loop: wait for a wake signal (or the periodic fallback), then run.
        loop {
            let interval =
                Duration::from_secs(crate::settings::admin_settings().alert_dispatch_interval_secs);
            // A pass that sends takes its budget: without it in the figure, one
            // would read as a stalled worker.
            leader::WORKER_METRICS.set_interval(leader::WorkerLock::Alerts, interval + crate::notify::worker::PASS_BUDGET);
            // Producers (e.g. agent major-session alerts) fire
            // `pg_notify('notify_pending')` when they insert a row. An
            // event-driven wake only needs to DELIVER pending rows — it must not
            // re-run the budget producer (whose own inserts emit the same notify,
            // which would re-wake us into an unnecessary full tenant scan). The
            // budget producer is window-polled, so it runs on the periodic tick.
            let produce = tokio::select! {
                _ = token.cancelled() => {
                    tracing::info!("alert dispatcher: shutdown signalled, exiting");
                    return;
                }
                result = listener.recv() => {
                    if let Err(e) = result {
                        tracing::warn!("alert dispatcher PG LISTEN error: {e} — reconnecting");
                        break; // Reconnect via outer loop.
                    }
                    false // event-driven wake: dispatch only
                }
                _ = tokio::time::sleep_until(ticked + interval) => {
                    ticked = tokio::time::Instant::now();
                    true
                } // periodic tick: produce + dispatch
                _ = async { match due_next { Some(at) => tokio::time::sleep_until(at).await, None => std::future::pending().await } } => false,
            };

            // Try to acquire leader lock. Non-leaders skip.
            let Some(leader_conn) =
                leader::try_acquire_leader(&state.db, leader::WorkerLock::Alerts).await
            else {
                // Another replica sends: this one waits for its own next tick.
                due_next = None;
                continue;
            };
            let (succeeded, next) = tokio::select! {
                // A message in flight at shutdown is sent again.
                _ = token.cancelled() => (false, None),
                done = run_cycle(&state.db, produce) => done,
            };
            due_next = next.map(|wait| tokio::time::Instant::now() + wait);
            leader::release_leader(leader_conn, succeeded).await;
        }
    }
}

/// One dispatch cycle per tenant: optionally produce budget crossings (periodic
/// tick only), then deliver pending rows. Errors in one tenant are logged and
/// never abort the others. The SYSTEM tenant carries no workloads/budgets, so
/// its one producer is the Operator keys whose maker left.
///
/// Whether the job is done: every step of every tenant worked. A wake that only
/// delivers proves nothing of the steps that produce, so it never says so.
///
/// What the channels are sent leaves after every tenant was read, with no
/// connection held: see [`crate::notify::worker`]. Also how long until a
/// channel is due something next.
async fn run_cycle(pool: &crate::db::Db, produce: bool) -> (bool, Option<Duration>) {
    let channels: std::sync::Mutex<ChannelsDue> = std::sync::Mutex::default();
    let channels = &channels;
    let res = crate::db::tenant::for_each_tenant(pool, |mut db| async move {
        let tenant_id = db.tenant_id();
        // One step that fails keeps no other from its work.
        let mut failed = Vec::new();
        let mut step = |done: anyhow::Result<()>| failed.extend(done.err().map(|e| format!("{e:#}")));
        if produce {
            step(produce_left_key_makers(&mut db, tenant_id).await);
        }
        if produce && tenant_id != TenantId::SYSTEM {
            step(produce_budget_crossings(&mut db, tenant_id).await);
            step(produce_expiring_credentials(&mut db, tenant_id).await);
            step(produce_guardrail_detections(&mut db, tenant_id).await);
            step(produce_unusable_mcp_upstreams(&mut db, tenant_id).await);
        }
        step(dispatch_pending(&mut db, tenant_id).await);
        step(channels_due(&mut db, tenant_id, produce, channels).await);
        anyhow::ensure!(failed.is_empty(), "alerts: {}", failed.join("; "));
        Ok(())
    })
    .await;
    if let Err(e) = &res {
        tracing::warn!("alert dispatcher: iterate tenants failed: {e}");
    }
    let ChannelsDue { now, next } = std::mem::take(&mut *channels.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    // What was sent, and what a channel refused, moved when each is due: read
    // again at once. A step of ours that failed moved nothing, and the same
    // messages would leave again each second: that waits.
    let any = !now.is_empty();
    let sent = !any || crate::notify::worker::pass(pool, now).await;
    let next = match (any, sent) {
        (true, true) => Some(Duration::from_secs(1)),
        (true, false) => Some(crate::notify::worker::PASS_BUDGET),
        (false, _) => next.map(|at| (at - Utc::now()).to_std().unwrap_or_default().max(Duration::from_secs(1))),
    };
    (produce && sent && matches!(res, Ok(0)), next)
}

/// The channels to send to, as (tenant, channel).
#[derive(Default)]
struct ChannelsDue {
    now: Vec<(TenantId, Uuid)>,
    /// When something is due next at one that is not.
    next: Option<DateTime<Utc>>,
}

/// Add the tenant's channels to `channels`.
async fn channels_due(
    db: &mut TenantConn,
    tenant_id: TenantId,
    produce: bool,
    channels: &std::sync::Mutex<ChannelsDue>,
) -> anyhow::Result<()> {
    use crate::notify::queue;
    if produce {
        queue::forget_old(db.conn(), tenant_id).await.context("forgetting old deliveries")?;
    }
    let (due, given_up) = queue::due(db.conn(), tenant_id).await.context("reading what a channel is due")?;
    let next = queue::next_due(db.conn(), tenant_id).await.context("reading when a channel is due next")?;
    for _ in 0..given_up {
        NOTIFICATIONS_DISPATCHED.record(false);
    }
    let mut held = channels.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    held.now.extend(due.into_iter().map(|channel| (tenant_id, channel)));
    held.next = [held.next, next].into_iter().flatten().min();
    Ok(())
}

/// Evaluate budget scopes for one tenant and emit a notification for each scope
/// that has reached the approaching (the organisation's level) or breached (≥100%) band.
///
/// Member scopes are ROLLED UP per workspace: a default member limit applies to
/// every member, so one notification per member could flood the feed (and the
/// dispatcher's per-cycle batch) the day a team hits its default. One
/// notification per (workspace, window, band) names how many members crossed.
async fn produce_budget_crossings(db: &mut TenantConn, tenant_id: TenantId) -> anyhow::Result<()> {
    let mut failed = None;
    let scopes = evaluate_budget_scopes(db.conn(), tenant_id, None).await.context("budget evaluation")?;

    // Read once per tenant per cycle: every scope below is denominated in it.
    let currency = crate::routes::pricing::accounting_currency(db.conn()).await;

    // What a crossing is about, named: its text is read outside the console too.
    let crossing: Vec<Uuid> =
        scopes.iter().filter(|s| s.band() > 0).flat_map(|s| [s.workspace_id, s.scope_id]).filter(|id| !id.is_nil()).collect();
    let names: std::collections::HashMap<Uuid, String> = if crossing.is_empty() {
        std::collections::HashMap::new()
    } else {
        sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, name FROM workspaces WHERE id = ANY ($1) \
             UNION ALL SELECT id, COALESCE(NULLIF(btrim(name), ''), key_prefix, id::text) FROM api_keys WHERE id = ANY ($1)",
        )
        .bind(&crossing)
        .fetch_all(db.conn())
        .await
        .context("naming what crossed its budget")?
        .into_iter()
        .collect()
    };
    let name_of = |id: Uuid| names.get(&id).cloned().unwrap_or_else(|| id.to_string());

    // (workspace, window_kind, window_start, band) → the members at that band.
    type MemberGroupKey = (Uuid, String, DateTime<Utc>, i16);
    let mut member_groups: std::collections::BTreeMap<MemberGroupKey, Vec<&crate::routes::analytics::BudgetScopeStatus>> =
        std::collections::BTreeMap::new();

    for s in &scopes {
        let band = s.band();
        if band < 1 {
            continue;
        }
        if s.scope_kind == "user" {
            member_groups
                .entry((s.workspace_id, s.window_kind.clone(), s.window_start, band))
                .or_default()
                .push(s);
            continue;
        }
        let kind = if band == 2 {
            NotificationKind::BudgetBreach
        } else {
            NotificationKind::BudgetApproaching
        };
        // `band` is part of the key so approaching → breached in the same window
        // is a distinct notification, while re-evaluation at the same band is a
        // no-op. `window_start` rolls the key to a fresh row each new window.
        // These scopes (organisation, workspace, key) are each unique on their
        // own id; only a member is one person in one workspace, and members
        // roll up under their workspace below.
        let dedup_key = format!(
            "budget:{}:{}:{}:{}:{}",
            s.scope_kind,
            s.scope_id,
            s.window_kind,
            s.window_start.timestamp(),
            band,
        );
        let pct = (s.ratio() * 100.0).round() as i64;
        let verb = if band == 2 { "reached" } else { "approaching" };
        let whose = match s.scope_kind.as_str() {
            "tenant" => "the organisation".to_string(),
            "workspace" => format!("the workspace {}", name_of(s.scope_id)),
            _ => format!("the key {} of {}", name_of(s.scope_id), name_of(s.workspace_id)),
        };
        let title = format!("Budget {verb}: {} budget of {whose}", s.window_kind);
        let summary = format!("{pct}% of the {} budget is spent ({:.2} of {:.2} {currency}).", s.window_kind, s.spent, s.cap);
        // scope_kind is one of 'tenant' | 'workspace' | 'key' here — mapped to
        // the notification's deep-link target kind. `tenant` has no per-row
        // detail page; it links to the settings page that owns the cap.
        let target_kind = match s.scope_kind.as_str() {
            "tenant" => "tenant",
            "workspace" => "workspace",
            _ => "api_key",
        };
        let n = NewNotification {
            // The organisation's own budget is of no workspace.
            workspace_id: (!s.workspace_id.is_nil()).then_some(s.workspace_id),
            kind,
            dedup_key,
            title,
            summary,
            target_kind: Some(target_kind),
            target_id: Some(s.scope_id),
            payload: serde_json::json!({
                "scope_kind": s.scope_kind,
                "window_kind": s.window_kind,
                "spent": s.spent,
                "cap": s.cap,
                "ratio": s.ratio(),
            }),
        };
        failed = crate::notifications::notify(db.conn(), tenant_id, n).await.err().or(failed);
    }

    if member_groups.is_empty() {
        return failed.map_or(Ok(()), |e| Err(anyhow::Error::new(e).context("storing a notification")));
    }
    for ((ws, window_kind, window_start, band), members) in member_groups {
        let kind = if band == 2 {
            NotificationKind::BudgetBreach
        } else {
            NotificationKind::BudgetApproaching
        };
        let ws_name = name_of(ws);
        let count = members.len();
        let worst = members
            .iter()
            .max_by(|a, b| a.ratio().partial_cmp(&b.ratio()).unwrap_or(std::cmp::Ordering::Equal));
        let what = if band == 2 { "reached".to_string() } else { format!("passed {}% of", members.first().map_or(0, |m| m.alert_percent)) };
        let noun = if count == 1 { "member" } else { "members" };
        let title = format!("Budget {}: {count} {noun} of {ws_name}", if band == 2 { "reached" } else { "approaching" });
        let summary = match worst {
            Some(w) => format!(
                "{count} {noun} of {ws_name} {what} their {window_kind} member budget (highest: {}% — {:.2} of {:.2} {currency}).",
                (w.ratio() * 100.0).round() as i64,
                w.spent,
                w.cap,
            ),
            None => format!("{count} {noun} of {ws_name} {what} their {window_kind} member budget."),
        };
        let n = NewNotification {
            workspace_id: Some(ws),
            kind,
            dedup_key: format!("budget:member:{ws}:{window_kind}:{}:{band}", window_start.timestamp()),
            title,
            summary,
            target_kind: Some("workspace"),
            target_id: Some(ws),
            payload: serde_json::json!({
                "scope_kind": "member",
                "window_kind": window_kind,
                "members": members.iter().take(50).map(|m| m.scope_id).collect::<Vec<_>>(),
                "count": count,
            }),
        };
        // The count grows as more members cross in the window: the row is
        // refreshed in place.
        failed = crate::notifications::notify_rollup(db.conn(), tenant_id, n).await.err().or(failed);
    }
    failed.map_or(Ok(()), |e| Err(anyhow::Error::new(e).context("storing a notification")))
}

/// The providers' credentials with a stated end, shaped as a table of keys.
const UPSTREAM_CREDENTIALS: &str = "(SELECT tenant_id, id, name, credential_expires_at AS expires_at \
      FROM upstream_servers WHERE enabled AND encrypted_key IS NOT NULL AND credential_expires_at IS NOT NULL) c";

/// Emit a notification for each long-lived key within the expiry window (or
/// already past expiry but unrevoked) — gateway (`api_keys`) and automation
/// (`automation_keys`, an `ak-` of a service account) alike, the keys the
/// Dashboard's "Expiring keys" tile counts. Deduped per key per expiry date,
/// so rotating/extending a key re-alerts when its new expiry approaches. MCP
/// OAuth credentials are excluded — they auto-refresh. Keys *born* inside the
/// warning window (lifetime ≤ 7 days — the CLI's per-run CI keys) never alert:
/// expiring is their design, not an operator-attention event.
///
/// A provider's credential too, from the date an administrator stated for it.
async fn produce_expiring_credentials(db: &mut TenantConn, tenant_id: TenantId) -> anyhow::Result<()> {
    let mut failed = None;
    // (table, its workspace, when to tell, target kind, what the notification calls it)
    let sources = [
        ("api_keys", "workspace_id", crate::routes::keys::KEY_EXPIRY_NOTICE, "api_key", "API key"),
        ("automation_keys", "workspace_id", crate::routes::keys::KEY_EXPIRY_NOTICE, "automation_key", "Automation key"),
        (UPSTREAM_CREDENTIALS, "NULL::uuid", "expires_at < NOW() + INTERVAL '7 days'", "upstream_server", "Provider credential"),
    ];
    for (table, workspace, coming_due, target, noun) in sources {
        // (id, workspace_id, name, expires_at, days_left)
        type ExpiringRow = (Uuid, Option<Uuid>, Option<String>, DateTime<Utc>, i64);
        let rows: Result<Vec<ExpiringRow>, _> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT id, {workspace}, name, expires_at, \
                    FLOOR(EXTRACT(EPOCH FROM (expires_at - NOW())) / 86400)::int8 AS days_left \
               FROM {table} \
              WHERE tenant_id = $1 AND {coming_due}",
        )))
        .bind(tenant_id.as_uuid())
        .fetch_all(db.conn())
        .await;
        let rows = rows.unwrap_or_else(|e| {
            failed = Some(anyhow::Error::new(e).context(format!("expiring credentials ({table})")));
            Vec::new()
        });

        for (id, workspace_id, name, expires_at, days_left) in rows {
            // Expiry day as the dedup discriminator — a rotated/extended key carries
            // a new expires_at and so re-alerts; the same key/date is a no-op.
            let dedup_key = format!("cred_expiring:{target}:{id}:{}", expires_at.timestamp() / 86400);
            let label = name.unwrap_or_else(|| "Unnamed".to_string());
            let what = if target == "upstream_server" { format!("{noun} of \"{label}\"") } else { format!("{noun} \"{label}\"") };
            let summary = match days_left {
                i64::MIN..0 if target == "upstream_server" => format!("{what} has expired."),
                i64::MIN..0 => format!("{what} has expired and is not yet revoked."),
                0 => format!("{what} expires within a day."),
                days => format!("{what} expires in {days} day(s)."),
            };
            let n = NewNotification {
                workspace_id,
                kind: NotificationKind::CredentialExpiring,
                dedup_key,
                title: format!("{noun} expiring: {label}"),
                summary,
                target_kind: Some(target),
                target_id: Some(id),
                payload: serde_json::json!({
                    "expires_at": expires_at.to_rfc3339(),
                    "days_left": days_left,
                }),
            };
            failed = crate::notifications::notify(db.conn(), tenant_id, n).await.err().map(Into::into).or(failed);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// The dedup key of an open [`NotificationKind::KeyMakerLeft`], before the maker.
const LEFT_MAKER: &str = "key_maker_left:";

/// Notify once per person who made keys that still work and who is no longer a
/// manager or an administrator ([`crate::key_maker`]), however they lost it: a
/// group sync has nobody at the screen. The count follows a growing list. Once a
/// person has no such key any more, their notification is closed (its dedup key
/// retired), so losing a role again later tells again.
async fn produce_left_key_makers(db: &mut TenantConn, tenant_id: TenantId) -> anyhow::Result<()> {
    let rows: Vec<(Uuid, Option<String>, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT maker_id, MAX(maker_email), COUNT(*)::bigint FROM ({}) left_keys GROUP BY maker_id",
        crate::key_maker::keys_of_left_makers()
    )))
    .bind(tenant_id.as_uuid())
    .fetch_all(db.conn())
    .await
    .context("left key makers")?;
    let key_of = |maker: Uuid| format!("{LEFT_MAKER}{maker}");
    let open: Vec<String> = rows.iter().map(|(maker, ..)| key_of(*maker)).collect();
    // A range of the unique (tenant_id, dedup_key) index: `;` follows `:`.
    // Those to tell of are told though closing the others failed.
    let closed = sqlx::query(
        "UPDATE notifications SET dedup_key = 'closed:' || dedup_key || ':' || id \
          WHERE tenant_id = $1 AND dedup_key >= 'key_maker_left:' AND dedup_key < 'key_maker_left;' \
            AND NOT dedup_key = ANY($2)",
    )
    .bind(tenant_id.as_uuid())
    .bind(&open)
    .execute(db.conn())
    .await;
    let mut failed = closed.err();
    for (maker_id, email, count) in rows {
        let who = email.unwrap_or_else(|| "a former manager or administrator".to_string());
        let (noun, verb) = if count == 1 { ("key", "works") } else { ("keys", "work") };
        let n = NewNotification {
            workspace_id: None,
            kind: NotificationKind::KeyMakerLeft,
            dedup_key: key_of(maker_id),
            title: format!("Keys made by {who} still work"),
            summary: format!(
                "{count} {noun} made by {who} still {verb}, and that person no longer has the role to make them. \
                 They saw the value of each: rotate or revoke them on the Keys page."
            ),
            target_kind: Some("api_key"),
            target_id: None,
            payload: serde_json::json!({ "count": count }),
        };
        failed = crate::notifications::notify_rollup(db.conn(), tenant_id, n).await.err().or(failed);
    }
    failed.map_or(Ok(()), |e| Err(anyhow::Error::new(e).context("closing or storing a notification")))
}

/// How long an edited MCP upstream is left to its administrator before the
/// alert scan reports it unusable.
const MCP_UNUSABLE_GRACE_MINUTES: i32 = 10;

/// Notify once per enabled MCP upstream that every call fails on, whoever
/// makes it ([`crate::routes::mcp::upstream_unusable`]: an administrator value
/// missing or unreadable, an incomplete OAuth client). The dedup key carries
/// the administrator-value version (`cred_version`, moved by every change of
/// the declaration, an administrator value, the URL or the OAuth secret), so a
/// change that leaves it unusable notifies again; an OAuth token URL or client
/// ID is only ever set, never cleared, so filling one cannot break it again.
/// An upstream edited in the last [`MCP_UNUSABLE_GRACE_MINUTES`] is not
/// reported yet: an administrator who just adopted it is still filling it in.
/// A built-in upstream carries no declared inputs and is skipped.
async fn produce_unusable_mcp_upstreams(db: &mut TenantConn, tenant_id: TenantId) -> anyhow::Result<()> {
    let mut failed = None;
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        name: String,
        auth_mode: String,
        cred_version: i64,
        remote: sqlx::types::Json<streamscope_core::mcp::header_inputs::Remote>,
        encrypted_admin_inputs: sqlx::types::Json<std::collections::HashMap<String, String>>,
        oauth_token_url: Option<String>,
        oauth_client_id: Option<String>,
    }
    let rows = sqlx::query_as::<_, Row>(
        "SELECT id, name, auth_mode, cred_version, remote, encrypted_admin_inputs, \
                oauth_token_url, oauth_client_id \
           FROM mcp_upstream_servers \
          WHERE tenant_id = $1 AND enabled AND NOT built_in \
            AND updated_at < NOW() - make_interval(mins => $2) \
            AND NOT EXISTS (SELECT 1 FROM notifications n \
                             WHERE n.tenant_id = mcp_upstream_servers.tenant_id \
                               AND n.dedup_key = 'mcp_upstream_unusable:' || mcp_upstream_servers.id::text \
                                                 || ':' || mcp_upstream_servers.cred_version::text)",
    )
    .bind(tenant_id.as_uuid())
    .bind(MCP_UNUSABLE_GRACE_MINUTES)
    .fetch_all(db.conn())
    .await
    .context("mcp upstream scan")?;
    for r in rows {
        let Err(reason) = crate::routes::mcp::upstream_unusable(
            &r.remote.0,
            &r.auth_mode,
            &r.encrypted_admin_inputs.0,
            r.oauth_token_url.as_deref(),
            r.oauth_client_id.as_deref(),
            crate::routes::mcp::Log::Quiet,
        ) else {
            continue;
        };
        let n = NewNotification {
            workspace_id: None,
            kind: NotificationKind::McpUpstreamUnusable,
            dedup_key: format!("mcp_upstream_unusable:{}:{}", r.id, r.cred_version),
            title: format!("MCP server cannot be called: {}", r.name),
            summary: format!(
                "Every call to the MCP server \"{}\" fails until an administrator fixes it: {reason}.",
                r.name
            ),
            target_kind: Some("mcp_upstream_server"),
            target_id: Some(r.id),
            payload: serde_json::json!({ "reason": reason }),
        };
        failed = crate::notifications::notify(db.conn(), tenant_id, n).await.err().or(failed);
    }
    failed.map_or(Ok(()), |e| Err(anyhow::Error::new(e).context("storing a notification")))
}

/// Tell the administrators what a detector with Notify on found: at most one
/// notification a day (UTC) for each detector, which opens the latest request it
/// found something in. The agent's own traffic counts: a detection in content it
/// fetched by itself is a security signal.
async fn produce_guardrail_detections(db: &mut TenantConn, tenant_id: TenantId) -> anyhow::Result<()> {
    let mut failed = None;
    // The same midnight as the budget windows.
    let now_ms = streamscope_core::usage::now_ms();
    let Some(day_start) = DateTime::<Utc>::from_timestamp_millis(
        streamscope_core::usage::UsageWindowKind::Daily.window_start_ms(now_ms) as i64,
    ) else {
        return Ok(());
    };
    let found =
        crate::audit_store::detector_results::to_notify(db.conn(), tenant_id, day_start).await.context("detector findings")?;
    for of in found {
        failed = crate::notifications::notify(db.conn(), tenant_id, detection_notice(of, day_start)).await.err().or(failed);
    }
    failed.map_or(Ok(()), |e| Err(anyhow::Error::new(e).context("storing a notification")))
}

fn detection_notice(of: crate::audit_store::detector_results::Notified, day_start: DateTime<Utc>) -> NewNotification {
    let requests = if of.found == 1 { "1 request".to_string() } else { format!("{} requests", of.found) };
    let stopped = if of.blocked > 0 { format!(", and stopped {}", of.blocked) } else { String::new() };
    NewNotification {
        workspace_id: None,
        kind: NotificationKind::GuardrailDetection,
        dedup_key: format!("detector:{}:{}", of.detector_id, day_start.timestamp()),
        title: format!("Guardrail: {}", of.detector),
        summary: format!("The detector \"{}\" found something in {requests} today{stopped}.", of.detector),
        target_kind: Some("guardrail"),
        target_id: Some(of.request_id),
        payload: serde_json::json!({
            "detector_id": of.detector_id,
            "requests": of.found,
            "blocked": of.blocked,
            "window": "daily",
            "window_start": day_start.to_rfc3339(),
        }),
    }
}

/// Deliver one tenant's pending notifications and mark each delivered/failed.
async fn dispatch_pending(db: &mut TenantConn, tenant_id: TenantId) -> anyhow::Result<()> {
    let pending: Vec<PendingNotification> = sqlx::query_as(
        "SELECT id, kind, severity, title, summary, target_kind, target_id \
         FROM notifications \
         WHERE tenant_id = $1 AND delivery_state = 'pending' \
         ORDER BY created_at LIMIT 500",
    )
    .bind(tenant_id.as_uuid())
    .fetch_all(db.conn())
    .await
    .context("reading what waits")?;
    let mut unrecorded = None;

    for n in pending {
        let delivered = deliver(tenant_id, &n);
        let new_state = if delivered { "delivered" } else { "failed" };
        // With its mark or not at all: a notification is handed to the channels once.
        let recorded = async {
            let mut tx = db.conn().begin().await?;
            crate::notify::queue::enqueue(&mut tx, tenant_id, n.id).await?;
            sqlx::query(
                "UPDATE notifications \
                    SET delivery_state = $2, attempts = attempts + 1, \
                    delivered_at = CASE WHEN $2 = 'delivered' THEN now() ELSE delivered_at END \
                 WHERE id = $1 AND tenant_id = $3",
            )
            .bind(n.id)
            .bind(new_state)
            .bind(tenant_id.as_uuid())
            .execute(&mut *tx)
            .await?;
            tx.commit().await
        }
        .await;
        match recorded {
            // Left pending: the next cycle hands it over again and counts it then.
            Err(e) => unrecorded = Some(e),
            Ok(_) => NOTIFICATIONS_DISPATCHED.record(delivered),
        }
    }
    unrecorded.map_or(Ok(()), |e| Err(anyhow::Error::new(e).context("recording a delivery")))
}

/// The notifications this process handed to their channel, by result
/// (`NOTIFICATION_RESULTS` order: delivered, failed) — counted once per
/// [`deliver`] call whose result was recorded on its row (its one caller being
/// the dispatch loop): a row left pending is handed over again and counted then.
pub struct DispatchCounts {
    counts: [std::sync::atomic::AtomicU64; 2],
}

impl DispatchCounts {
    const fn new() -> Self {
        Self { counts: [const { std::sync::atomic::AtomicU64::new(0) }; 2] }
    }

    fn record(&self, delivered: bool) {
        self.counts[usize::from(!delivered)].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// `[delivered, failed]`.
    pub fn counts(&self) -> [u64; 2] {
        std::array::from_fn(|i| self.counts[i].load(std::sync::atomic::Ordering::Relaxed))
    }
}

/// This process's dispatch counts (`streamscope_admin_notifications_dispatched_total`).
pub static NOTIFICATIONS_DISPATCHED: DispatchCounts = DispatchCounts::new();

/// Write one notification to the operator log. The channels an organisation
/// set are sent it by [`crate::notify`]. Returns whether delivery succeeded.
fn deliver(tenant_id: TenantId, n: &PendingNotification) -> bool {
    tracing::warn!(
        tenant_id = %tenant_id,
        kind = %n.kind,
        severity = n.severity,
        target_kind = n.target_kind.as_deref().unwrap_or(""),
        target_id = ?n.target_id,
        summary = %n.summary,
        "operator notification: {}",
        n.title,
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A delivery is counted under delivered and a failure under failed, in
    /// the catalog's order.
    #[test]
    fn a_dispatch_is_counted_under_its_result() {
        use streamscope_core::metrics::catalog::{ADMIN_NOTIFICATIONS_DISPATCHED_TOTAL, NOTIFICATION_RESULTS};
        assert_eq!(NOTIFICATION_RESULTS, ["delivered", "failed"]);
        assert_eq!(ADMIN_NOTIFICATIONS_DISPATCHED_TOTAL.label_values("result"), Some(&NOTIFICATION_RESULTS[..]));
        let c = DispatchCounts::new();
        c.record(true);
        c.record(false);
        c.record(true);
        assert_eq!(c.counts(), [2, 1]);
    }
}
