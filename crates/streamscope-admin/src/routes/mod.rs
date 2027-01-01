//! Route registration — four router tiers with distinct auth requirements.
//!
//! - **admin**: tenant-scoped management (users, keys, upstreams, transforms, etc.)
//! - **super-admin**: cross-tenant operations (tenant CRUD, edge node management)
//! - **portal**: end-user self-service (own keys, own usage stats)
//! - **edge nodes**: the edge node registry (the edge protocol itself is `edge_v2`)

pub mod a2a;
pub mod access_requests;
pub mod activity;
pub mod admin_audit;
pub mod admin_auth;
pub mod analytics;
mod api_error;
pub mod apps;
pub mod appliance;
pub mod cli_oauth;
pub mod cli_sessions;
pub mod client_access_profiles;
pub mod client_profiles_admin;
pub mod audit;
pub mod auth_config;
pub mod double_option;
pub mod drill;
pub mod changelog;
pub mod destination_lists;
pub mod downstream;
pub mod expert_findings;
pub mod expert_profiles;
pub(crate) mod decision_questions;
pub mod detectors;
pub mod gateways;
pub mod setup;
pub mod guardrail;
pub mod internal_platform;
pub mod key_lifecycle;
pub mod keys;
pub mod mcp;
pub mod mcp_catalog;
pub mod mcp_discovery;
pub mod mcp_inputs;
pub mod mcp_local;
pub mod mcp_merged;
pub mod mcp_oauth;
pub mod mcp_tokens;
pub mod model_bulk_update;
pub mod model_presets;
pub mod model_fusion;
pub mod model_sync;
pub mod oauth_common;
pub mod oauth_error;
pub mod oidc_rp;
pub mod notification_channels;
pub mod secret_stores;
pub mod people;
pub mod notifications_feed;
pub mod personal_keys;
pub mod portal;
pub mod portal_access;
pub mod portal_auth;
pub mod portal_home;
pub mod portal_view;
pub mod portal_automation;
pub mod portal_manager;
pub mod portal_mcp;
pub mod portal_mcp_connections;
pub mod portal_mcp_test;
pub mod portal_pages;
pub mod run_keys;
pub mod export;
mod first_access;
pub mod session_export;
pub mod session_flag;
pub mod cli_dist;
pub mod cli_floor;
pub mod provision;
pub mod quickstart;
pub mod cache_presets;
pub mod oidc_apps;
pub mod cache_settings;
pub mod route_policies;
pub mod runtime_config;
pub mod egress;
pub mod encryption_key;
pub mod catalog;
pub(crate) mod stored_secret;
pub mod service_accounts;
pub mod settings;
pub mod skills;
pub mod skills_mcp_profiles;
pub mod tenants;
pub mod tool_field_profiles;
pub mod profile_catalog;
pub mod profiles;
pub mod qos_classes;
pub mod expert_questions;
pub mod detector_results;
pub mod session_answers;
pub mod tool_rules;
pub mod transform_profiles;
pub mod transforms;
pub mod server_analytics;
pub mod upstream_endpoints;
pub mod upstreams;
pub mod users;
pub mod pricing;
pub mod web;
pub mod workspaces;

use std::sync::Arc;

use axum::routing::{get, patch, post};
use axum::Router;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::db::tenant::{Scoped, TenantId};
use streamscope_core::ids::WorkspaceId;
use crate::AdminState;

pub use api_error::{ApiError, ApiErrorCode, ApiErrorResponse};

// ---------------------------------------------------------------------------
// Credential refusals — one answer per cause, shared by every plane
// ---------------------------------------------------------------------------

/// 401 `missing_auth_header`: the request carries no `Authorization` header.
pub(crate) fn missing_bearer() -> ApiError {
    ApiError::unauthorized("missing bearer credential").code(ApiErrorCode::MissingAuthHeader)
}

/// 401 `invalid_credentials`: an `Authorization` header that authenticates
/// nothing — another scheme, a bad signature, an unknown or revoked key, an
/// expired or signed-out session. One answer for every reason, so the body is
/// not an oracle for which check failed.
pub(crate) fn rejected_credential() -> ApiError {
    ApiError::unauthorized("invalid or expired credential")
}

/// The bearer token, or the refusal that fits its absence: [`missing_bearer`]
/// with no header, [`rejected_credential`] with a header that is not `Bearer`.
pub(crate) fn bearer_token(headers: &axum::http::HeaderMap) -> Result<&str, ApiError> {
    let Some(value) = headers.get(axum::http::header::AUTHORIZATION) else {
        return Err(missing_bearer());
    };
    value
        .to_str()
        .ok()
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| !t.is_empty())
        .ok_or_else(rejected_credential)
}

/// 503 `server_misconfigured` for a replica with no session-signing key: a
/// valid credential cannot be verified, and a 401 would sign the caller out.
pub(crate) fn no_signing_key() -> ApiError {
    ApiError::server_misconfigured("authentication not configured")
}

/// True when a `sqlx::Error` is a Postgres unique-constraint violation
/// (SQLSTATE `23505`).
///
/// **This is the only way to ask that question.** A duplicate is an ordinary,
/// caller-resolvable conflict — a taken name, slug or email — so a handler that
/// writes a caller-supplied value into a UNIQUE column owes a typed 409
/// ([`ApiError::conflict`]) rather than a 500 the client cannot act on and the
/// UI cannot branch on.
///
/// **Never re-derive this from the error's TEXT.** Two earlier sites matched
/// `e.to_string()` — one against the driver's English message, one against an
/// INDEX NAME — and both fail in the direction nothing notices: rename the index
/// in a migration, or change driver/locale, and the 409 silently becomes a 500
/// on the one path no happy-path test covers.
///
/// It deliberately does NOT say *which* constraint fired. Where a table has
/// several unique indexes the caller must either phrase its message so it holds
/// for any of them, or check the specific constraint another way — a message
/// naming the wrong column is worse than a generic one.
pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    e.as_database_error().is_some_and(|d| d.is_unique_violation())
}

/// True when a `sqlx::Error` means the database could not be asked — the pool
/// timed out or closed, the connection failed, or Postgres refused the session
/// (SQLSTATE class `08`, `57P01`–`57P03` shutdown / starting up, `53300` too
/// many connections), or a statement it cancelled on timeout (`57014` — on these
/// key lookups, an overloaded database). Such a failure says nothing about what was being looked
/// up, so a caller answers it 503 `maintenance_in_progress`; any other error —
/// a schema the code does not match after a rollback, a revoked grant, a row
/// that does not decode — is a server fault and stays a 500, or every client
/// built to retry a 503 would retry it forever.
pub fn db_unavailable(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) | sqlx::Error::Tls(_) => true,
        sqlx::Error::Database(d) => d
            .code()
            .is_some_and(|c| c.starts_with("08") || matches!(c.as_ref(), "57014" | "57P01" | "57P02" | "57P03" | "53300")),
        _ => false,
    }
}

/// [`ApiError`] for a failed read whose cause decides the answer: 503
/// `maintenance_in_progress` when the database could not be asked
/// ([`db_unavailable`]), 500 otherwise.
pub fn db_read_error(e: &sqlx::Error, unavailable: &str) -> ApiError {
    if db_unavailable(e) {
        ApiError::service_unavailable(unavailable)
    } else {
        ApiError::internal("internal error")
    }
}

/// True when a `sqlx::Error` is a Postgres CHECK violation (SQLSTATE `23514`),
/// asked by the driver's typed kind for the same reason as
/// [`is_unique_violation`].
pub fn is_check_violation(e: &sqlx::Error) -> bool {
    e.as_database_error().is_some_and(|d| d.is_check_violation())
}

/// True when a `sqlx::Error` is a Postgres foreign-key violation (SQLSTATE
/// `23503`) — the row a write referenced does not exist.
///
/// The companion to [`is_unique_violation`], and banned from being re-derived
/// from the error text for the same reason: matching `"foreign key"` in the
/// driver's English message decides a status from prose that no contract holds
/// stable.
pub fn is_foreign_key_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == "23503")
}

/// True when Postgres refused a regular expression it was asked to compile
/// (SQLSTATE `2201B`, `invalid_regular_expression`) — read from the code, never
/// the message, for the same reason as [`is_foreign_key_violation`].
pub fn is_invalid_regular_expression(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == "2201B")
}

/// True when a delete (or a key update) was refused because another row still
/// references the row: SQLSTATE `23503` under a `NO ACTION` foreign key, and
/// `23001` (`restrict_violation`) under `ON DELETE RESTRICT` — PostgreSQL 18
/// raises the SQL standard's own code for RESTRICT, where earlier releases
/// raised `23503`. A delete handler mapping "still in use" to a 409 asks this,
/// never the foreign-key code alone.
pub fn is_still_referenced(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == "23503" || c == "23001")
}

// ---------------------------------------------------------------------------
// Per-tenant settings-blob writes
// ---------------------------------------------------------------------------

/// Atomically merge a partial JSON `patch` into a single-struct settings blob in
/// one statement and return its `(before, after)` values for the audit diff.
///
/// `INSERT … ON CONFLICT … DO UPDATE SET value = value || patch` composes per
/// top-level key, so two PUTs touching *different* fields both land — no
/// load→edit→save window, hence no lost update and no advisory lock. The
/// `ON CONFLICT` row lock serializes concurrent writers of the *same*
/// `(key, tenant_id)` row (including the fresh-tenant first-write: the second
/// INSERT conflicts and its DO-UPDATE waits on the lock, then merges onto the
/// committed value). `base` is the full value written when the row doesn't yet
/// exist (the struct's defaults already merged with the patch); `patch` is the
/// partial object merged on conflict. Both structs are flat, so the shallow
/// `||` semantics match a wholesale field set.
///
/// **Invariant — `patch` keys must be exact serde field names of the target
/// struct.** A typo'd key is silently ignored; the per-struct round-trip unit
/// test guards against drift.
pub(crate) async fn merge_settings_blob(
    conn: &mut Scoped,
    key: &str,
    tenant_id: TenantId,
    base: &serde_json::Value,
    patch: &serde_json::Value,
) -> Result<(Option<serde_json::Value>, serde_json::Value), ApiError> {
    sqlx::query_as::<_, (Option<serde_json::Value>, serde_json::Value)>(
        "WITH old AS (
             SELECT value FROM system_settings WHERE key = $1 AND tenant_id = $2
         ),
         up AS (
             INSERT INTO system_settings (key, tenant_id, value, updated_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (tenant_id, key)
             DO UPDATE SET value = system_settings.value || $4, updated_at = now()
             RETURNING value
         )
         SELECT (SELECT value FROM old), up.value FROM up",
    )
    .bind(key)
    .bind(tenant_id.as_uuid())
    .bind(base)
    .bind(patch)
    .fetch_one(conn)
    .await
    .map_err(|e| {
        tracing::error!("merge settings blob '{key}': {e}");
        ApiError::internal("failed to update settings")
    })
}

/// The full value to write when a single-struct settings blob has no row yet:
/// the struct's defaults with `patch` merged on top (shallow, matching the SQL
/// `||` semantics `merge_settings_blob` applies on conflict).
pub(crate) fn default_merged<T: Default + Serialize>(patch: &serde_json::Value) -> serde_json::Value {
    let mut base = serde_json::to_value(T::default()).unwrap_or_else(|_| serde_json::json!({}));
    if let (Some(b), Some(p)) = (base.as_object_mut(), patch.as_object()) {
        for (k, v) in p {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

// ---------------------------------------------------------------------------
// Response envelopes — lists are pages, side effects an `ActionResponse` (200)
// ---------------------------------------------------------------------------

/// Default pagination shape — no `total`, cheap on partitioned/hot tables.
/// Handlers select `limit + 1` rows; `has_more` is `true` when the extra row existed.
#[allow(dead_code)]
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct OffsetPage<T: ToSchema> {
    pub items: Vec<T>,
    pub limit: i64,
    pub offset: i64,
    pub has_more: bool,
    /// `true` when a text search stopped at its scan budget before it could
    /// fill the page: more matches may exist past what was scanned, and
    /// `has_more` says nothing about them — narrow the window or the term.
    /// Always `false` for a list without a search.
    pub scan_cut: bool,
}

#[allow(dead_code)]
impl<T: ToSchema> OffsetPage<T> {
    /// Build from a vector that may contain `limit + 1` rows — the extra row signals `has_more`.
    pub fn from_overfetched(mut rows: Vec<T>, limit: i64, offset: i64) -> Self {
        let has_more = rows.len() as i64 > limit;
        if has_more {
            rows.truncate(limit as usize);
        }
        Self { items: rows, limit, offset, has_more, scan_cut: false }
    }

    /// The same page of other items.
    pub fn map<U: ToSchema>(self, f: impl FnMut(T) -> U) -> OffsetPage<U> {
        let Self { items, limit, offset, has_more, scan_cut } = self;
        OffsetPage { items: items.into_iter().map(f).collect(), limit, offset, has_more, scan_cut }
    }

    /// The same page, saying whether its search stopped at the scan budget.
    pub fn with_scan_cut(mut self, scan_cut: bool) -> Self {
        self.scan_cut = scan_cut;
        self
    }
}

/// Pagination with `total` — opt-in for lists where `COUNT(*)` is index-only
/// and under 50 ms at p99.
#[allow(dead_code)]
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TotalPage<T: ToSchema> {
    pub items: Vec<T>,
    pub limit: i64,
    pub offset: i64,
    pub has_more: bool,
    pub total: i64,
}

#[allow(dead_code)]
impl<T: ToSchema> TotalPage<T> {
    pub fn new(items: Vec<T>, limit: i64, offset: i64, total: i64) -> Self {
        let has_more = offset + (items.len() as i64) < total;
        Self { items, limit, offset, has_more, total }
    }
}

// ---------------------------------------------------------------------------
// Spend — an aggregate money figure, with the currency it is stated in
// ---------------------------------------------------------------------------

/// One pricing unit's contribution to an aggregate.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SpendUnit {
    /// Pricing-unit wire name — `input_token`, `audio_second`, …
    #[schema(value_type = String, example = "input_token")]
    pub unit: streamscope_core::pricing::Unit,
    /// Units charged, summed over the aggregate. The provider's reported count
    /// less anything charged on a line of its own, so the lines never double
    /// count.
    pub count: i64,
    /// What that count cost, in the enclosing figure's currency.
    pub cost: f64,
}

/// A spend total and the accounting currency it is stated in.
///
/// Every audit row stamps the currency in force when it was written, because
/// changing the tenant's accounting currency must not restate spend already
/// reported. An aggregate is therefore only a figure when every row behind it
/// shares one currency — wherever this type appears as an `Option`, `None`
/// means the rows straddle a change of that setting, and adding their amounts
/// would state a total in no currency at all.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
pub struct SpendTotal {
    #[schema(value_type = String, example = "USD")]
    pub currency: streamscope_core::pricing::Currency,
    pub amount: f64,
}

/// A spend total decomposed per pricing unit.
///
/// Carries the same currency contract as [`SpendTotal`], and names its figure
/// `amount` for the same reason — one accessor renders either. `amount` is the
/// whole charge: the `units` costs summed, plus `embedding`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SpendBreakdown {
    #[schema(value_type = String, example = "USD")]
    pub currency: streamscope_core::pricing::Currency,
    pub amount: f64,
    /// The part of `amount` the media endpoints accounted for. Cuts across the
    /// units rather than adding to them — a transcription's `audio_second`
    /// line is media, an ordinary completion's `input_token` line is not.
    pub media: f64,
    /// Response-cache embedding calls, charged to the requests that triggered
    /// them. Outside `units` because they price a different model.
    pub embedding: f64,
    /// Per-pricing-unit decomposition of `amount`, in unit declaration order.
    /// A unit nothing consumed is omitted rather than reported as a zero line.
    pub units: Vec<SpendUnit>,
}

/// Per-pricing-unit aggregate columns over `llm_audit.billed_units`, for
/// splicing into an aggregate's select list (`a` must be the `llm_audit` alias,
/// as in [`crate::audit_store::filters::AUDIT_LOG_JOIN`]).
///
/// The unit vocabulary is closed, so naming every unit explicitly keeps the
/// decomposition inside the SAME scan as the rest of the aggregate. The
/// alternative shapes are both worse: a `jsonb_each` lateral multiplies every
/// audit row by its unit count before grouping, and a second query doubles the
/// scan of a partitioned table. A new `Unit` variant joins here with no SQL
/// edit — and is read back by [`read_spend_units`], which walks the same list.
///
/// Every fragment is built from `Unit::wire()`, a compile-time constant, so
/// nothing request-derived reaches the SQL text.
pub fn billed_unit_columns() -> &'static str {
    static COLUMNS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        streamscope_core::pricing::Unit::ALL
            .iter()
            .map(|u| {
                let w = u.wire();
                format!(
                    ", COALESCE(SUM((a.billed_units->'{w}'->>'count')::bigint), 0)::bigint AS u_{w}_count\
                     , COALESCE(SUM((a.billed_units->'{w}'->>'cost')::double precision), 0.0)::double precision AS u_{w}_cost"
                )
            })
            .collect()
    });
    &COLUMNS
}

/// The same columns projected from an already-aggregated subquery aliased
/// `agg` — the shape `usage_breakdown` uses, where the aggregate runs inside a
/// LIMITed subquery and the outer select only forwards it.
pub fn billed_unit_columns_forwarded() -> &'static str {
    static COLUMNS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        streamscope_core::pricing::Unit::ALL
            .iter()
            .map(|u| {
                let w = u.wire();
                format!(", agg.u_{w}_count, agg.u_{w}_cost")
            })
            .collect()
    });
    &COLUMNS
}

/// How many currencies the spend of a group of `llm_audit a` rows is in: 0 (no
/// row), 1, or 2 for "several" — all a reader asks, since no figure is stated
/// for more than one. A row that cost nothing is zero in any currency, so it
/// never makes a group "several": a refused request recorded in US dollars says
/// nothing about a spend in euros.
/// Not `COUNT(DISTINCT …)`, which sorts every row of the group and keeps the
/// whole aggregate out of a parallel plan.
macro_rules! currencies_held {
    () => {
        "(CASE WHEN COUNT(a.cost_currency) = 0 THEN 0 \
         WHEN MIN(a.cost_currency) FILTER (WHERE a.cost <> 0) \
         < MAX(a.cost_currency) FILTER (WHERE a.cost <> 0) THEN 2 ELSE 1 END)"
    };
}

/// The one currency such a group's spend is in, meaningful when
/// [`currencies_held!`] is 1: that of the rows that cost something, else of any.
macro_rules! currency_held {
    () => {
        "COALESCE(MIN(a.cost_currency) FILTER (WHERE a.cost <> 0), MIN(a.cost_currency))"
    };
}

/// [`currency_held!`] for an aggregate that names its own columns.
pub(crate) const CURRENCY_HELD: &str = currency_held!();

/// [`currencies_held!`] for an aggregate that names its own columns.
pub(crate) const CURRENCIES_HELD: &str = currencies_held!();

/// Aggregate columns that state a spend total together with the currency it is
/// in: the amount, how many currencies the group holds (`currencies_held!`), and
/// which one (meaningful only when that count is 1). `a` must be the `llm_audit` alias.
///
/// Pair with [`spend_total`], which turns the three back into a figure.
pub const SPEND_TOTAL_COLUMNS: &str = concat!(
    "COALESCE(SUM(a.cost), 0.0)::double precision AS amount, ",
    currencies_held!(),
    "::bigint AS currency_count, ",
    currency_held!(),
    " AS currency"
);

/// Turn a [`SPEND_TOTAL_COLUMNS`] aggregate into a figure.
///
/// - **No priced rows** → zero in `fallback`, the tenant's current accounting
///   currency. "Spent nothing" must not read the same as "spent something in a
///   denomination we cannot name".
/// - **One currency** → that figure.
/// - **More than one** → `None`. The rows straddle a change of the tenant's
///   accounting currency, so they are stated in different denominations and
///   adding them would give a total in neither.
pub fn spend_total(
    currency_count: i64,
    currency: Option<String>,
    amount: f64,
    fallback: streamscope_core::pricing::Currency,
) -> Option<SpendTotal> {
    match currency_count {
        0 => Some(SpendTotal { currency: fallback, amount: 0.0 }),
        1 => currency
            .as_deref()
            .and_then(|code| stored_currency(code, None))
            .map(|currency| SpendTotal { currency, amount }),
        _ => None,
    }
}

/// The currency a stored spend row names, or `None` when its code does not
/// parse — and then the amount it labels is not stated anywhere: a single
/// figure reads as having none, and a per-currency list leaves that group out.
/// One behaviour for every reader, so no total silently differs from another.
///
/// It cannot happen to a row the ingest wrote: `cost_currency` is written from
/// a typed `Currency` (the column defaults to `USD`), so a code that does not
/// parse was written by something else. That is logged once per
/// `(tenant, code)` per process — not on every request that reads it.
pub(crate) fn stored_currency(
    code: &str,
    tenant: Option<TenantId>,
) -> Option<streamscope_core::pricing::Currency> {
    let parsed = streamscope_core::pricing::Currency::parse(code);
    if parsed.is_none() {
        /// Every `(tenant, code)` already logged.
        type Seen = std::sync::Mutex<std::collections::HashSet<(Option<TenantId>, String)>>;
        static SEEN: std::sync::OnceLock<Seen> = std::sync::OnceLock::new();
        let first = SEEN
            .get_or_init(Default::default)
            .lock()
            .map(|mut seen| seen.insert((tenant, code.to_owned())))
            .unwrap_or(true);
        if first {
            tracing::error!(
                tenant = ?tenant.map(TenantId::as_uuid),
                code,
                "a stored spend currency does not parse; the amount it labels is not stated"
            );
        }
    }
    parsed
}

/// [`spend_total`] of one [`SPEND_TOTAL_COLUMNS`] aggregate, denominating a
/// zero in the tenant's accounting currency — read only when the aggregate
/// priced nothing, the one case that needs it.
pub(crate) async fn denominated_spend(
    conn: &mut Scoped,
    currency_count: i64,
    currency: Option<String>,
    amount: f64,
) -> Option<SpendTotal> {
    let fallback = if currency_count == 0 {
        pricing::accounting_currency(conn).await
    } else {
        streamscope_core::pricing::Currency::USD
    };
    spend_total(currency_count, currency, amount, fallback)
}

/// What a ranking by spend reads of one group: the part of its spend booked
/// in the tenant's accounting currency today, the lowest currency code it
/// holds, and its whole amount when it holds one currency only.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct SpendRank {
    /// The group's spend in today's accounting currency; `None` when none of
    /// its rows is in it.
    pub in_current: Option<f64>,
    /// The lowest currency code among the group's rows; `None` for a group
    /// with no row to rank by.
    pub lowest_currency: Option<streamscope_core::pricing::Currency>,
    /// The group's whole amount, only when all its rows share one currency.
    pub single: Option<f64>,
}

impl SpendRank {
    /// The one rule every list ordered by spend follows, so it never compares
    /// two amounts in different denominations, and a group whose window
    /// straddles a change of the accounting currency keeps its place:
    ///
    /// 1. groups that spent in today's accounting currency first, by that
    ///    amount, largest first — a straddling group (`spend: null`, "mixed")
    ///    ranks by the part it spent in today's currency, so a top-N list
    ///    across a currency change still holds its top spenders;
    /// 2. then groups with nothing in today's currency, by their lowest
    ///    currency code, and within one currency by amount, largest first
    ///    (a straddling one of these is not ordered by any amount).
    ///
    /// The caller breaks the remaining ties deterministically (request count,
    /// then id). In a window that holds one currency — the ordinary case —
    /// this is simply "largest spend first". [`spend_rank_order_sql`] states
    /// the same keys as SQL; keep the two in step.
    pub(crate) fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        // DESC NULLS LAST on an amount; ASC NULLS LAST on a code.
        fn amount_desc(a: Option<f64>, b: Option<f64>) -> Ordering {
            match (a, b) {
                (Some(a), Some(b)) => b.total_cmp(&a),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            }
        }
        let code = match (self.lowest_currency, other.lowest_currency) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        amount_desc(self.in_current, other.in_current)
            .then(code)
            .then_with(|| amount_desc(self.single, other.single))
    }
}

/// [`SpendRank::cmp`] as the leading `ORDER BY` keys of a query grouped by
/// the ranked entity over `llm_audit a`, with the current accounting
/// currency's code bound at `$current_bind`. Follow it with the caller's
/// tiebreaks.
///
/// A row that cost nothing is in no currency, so a group of free rows alone has
/// no key and comes after every group that spent, whichever currency it spent in.
/// Only same-currency amounts are compared: the first key sums one currency,
/// and the last is NULL for a group of more than one. Only an integer is
/// spliced; the rest is a constant.
pub(crate) fn spend_rank_order_sql(current_bind: u32) -> String {
    format!(
        "SUM(a.cost) FILTER (WHERE a.cost_currency = ${current_bind} AND a.cost <> 0) DESC NULLS LAST, \
         MIN(a.cost_currency) FILTER (WHERE a.cost <> 0), \
         CASE WHEN {CURRENCIES_HELD} = 1 THEN SUM(a.cost) END DESC NULLS LAST"
    )
}

/// The decomposition half of a spend aggregate: the media share, the
/// response-cache embedding share, and the per-unit lines. Shared by the
/// grouped and ungrouped select lists below so the two cannot drift.
fn spend_decomposition_columns() -> &'static str {
    use crate::audit_store::filters::MEDIA_CALL_SQL;
    static COLUMNS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            ", COALESCE(SUM(CASE WHEN {MEDIA_CALL_SQL} THEN a.cost ELSE 0 END), 0.0)::double precision AS media\
             , COALESCE(SUM(a.embedding_cost), 0.0)::double precision AS embedding{}",
            billed_unit_columns()
        )
    });
    &COLUMNS
}

/// Select list of a spend aggregate over the WHOLE window, plus the count of
/// distinct currencies in it.
///
/// This is the shape to reach for first: it rides an aggregate the caller is
/// already running (measured at ~1.1x that query, against ~2x for a second
/// scan of a partitioned table), and it answers the ordinary single-currency
/// window outright. Only when `currency_count` comes back above 1 does the
/// caller need [`spend_breakdown_columns`] — a second, grouped pass, paid for
/// exactly by the windows that genuinely straddle a currency change.
pub fn spend_breakdown_columns_ungrouped() -> &'static str {
    static COLUMNS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!("{SPEND_TOTAL_COLUMNS}{}", spend_decomposition_columns())
    });
    &COLUMNS
}

/// Select list of a **per-currency** spend aggregate over `llm_audit`. Group
/// the query by `a.cost_currency`.
pub fn spend_breakdown_columns() -> &'static str {
    static COLUMNS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "a.cost_currency AS currency\
             , COALESCE(SUM(a.cost), 0.0)::double precision AS amount{}",
            spend_decomposition_columns()
        )
    });
    &COLUMNS
}

/// Read one group of a [`spend_breakdown_columns`] aggregate.
///
/// A row whose currency the build cannot parse yields `None` rather than a
/// figure under a guessed code — an amount labelled with the wrong
/// denomination is worse than one the console declines to state.
pub fn read_spend_breakdown(row: &sqlx::postgres::PgRow, tenant: TenantId) -> Option<SpendBreakdown> {
    use sqlx::Row;
    let code: String = row.try_get("currency").ok()?;
    let currency = stored_currency(&code, Some(tenant))?;
    Some(SpendBreakdown {
        currency,
        amount: row.try_get("amount").unwrap_or(0.0),
        media: row.try_get("media").unwrap_or(0.0),
        embedding: row.try_get("embedding").unwrap_or(0.0),
        units: read_spend_units(row),
    })
}

/// Fold the rows of `tenant`'s [`spend_breakdown_columns`] aggregate,
/// largest first. A group whose currency does not parse is left out — see
/// [`stored_currency`], which logs it.
pub fn read_spend_breakdowns(rows: &[sqlx::postgres::PgRow], tenant: TenantId) -> Vec<SpendBreakdown> {
    let mut out: Vec<SpendBreakdown> =
        rows.iter().filter_map(|row| read_spend_breakdown(row, tenant)).collect();
    // A currency in which nothing was spent is no part of a spend in others.
    if out.iter().any(|s| s.amount != 0.0) {
        out.retain(|s| s.amount != 0.0);
    }
    out.sort_by(|a, b| b.amount.total_cmp(&a.amount));
    out
}

/// Read the per-unit lines a [`billed_unit_columns`] aggregate produced.
///
/// A unit with no count and no cost is dropped: it is a unit the window never
/// consumed, not a line worth reporting as zero.
pub fn read_spend_units(row: &sqlx::postgres::PgRow) -> Vec<SpendUnit> {
    use sqlx::Row;
    streamscope_core::pricing::Unit::ALL
        .iter()
        .filter_map(|u| {
            let count: i64 = row.try_get(format!("u_{}_count", u.wire()).as_str()).unwrap_or(0);
            let cost: f64 = row.try_get(format!("u_{}_cost", u.wire()).as_str()).unwrap_or(0.0);
            (count != 0 || cost != 0.0).then_some(SpendUnit { unit: *u, count, cost })
        })
        .collect()
}

/// Envelope for side-effect / action endpoints (`POST /.../actions/{verb}`,
/// `POST /admin/maintenance/{verb}`).
#[allow(dead_code)]
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ActionResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// What the action did, as counts. Each action sets only the fields it reports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<ActionImpact>,
}

#[allow(dead_code)]
impl ActionResponse {
    pub fn ok() -> Self {
        Self { ok: true, message: None, impact: None }
    }
    pub fn with_message(mut self, msg: impl Into<String>) -> Self {
        self.message = Some(msg.into());
        self
    }
    pub fn with_impact(mut self, impact: impl Into<ActionImpact>) -> Self {
        self.impact = Some(impact.into());
        self
    }
}

/// What a side-effecting action did, reported in [`ActionResponse::impact`].
/// One type for every action, so the spec states the shape; an action sets
/// only the fields it reports and the rest are absent from the body.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct ActionImpact {
    /// Reset to seed: builtins written back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub builtins_restored: Option<usize>,
    /// Reset to seed: custom rows kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_preserved: Option<usize>,
    /// Reset to seed: deleted builtins brought back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_builtins_cleared: Option<usize>,
    /// Profile reset: content items the profile holds again. MCP catalog reset:
    /// the shipped entries written back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items_restored: Option<i64>,
    /// Analysis restart: the experts whose position moved; 0 when the profile
    /// has nothing to restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub experts_restarted: Option<usize>,
    /// Retry of failed deliveries: how many wait again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deliveries_retried: Option<u64>,
    /// Refresh of the identity provider's keys: the signing keys it publishes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_keys: Option<usize>,
    /// Model or server delete: curated downstream routes left without a model.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphaned_routes: Option<u32>,
    /// Model or server delete: the downstream providers that lost a route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downstreams: Option<Vec<String>>,
    /// Catalog delete: upstream models whose explicit link named the entry,
    /// unlinked so they auto-match again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub models_unlinked: Option<u64>,
    /// Cache preset delete: routes that now serve uncached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routes_uncached: Option<i64>,
    /// Default transform or expert profile set: what starts for the workspaces
    /// that follow the Default, by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<Vec<String>>,
    /// Default transform or expert profile set: what stops for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<Vec<String>>,
    /// Member removal: the member's keys in the workspace that were revoked.
    /// Server delete: the keys bound to its pass-through, revoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys_revoked: Option<u64>,
    /// Server delete: the model overrides of its pass-through, deleted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overrides_removed: Option<i64>,
    /// Server delete: the workspace grants of its pass-through, removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspaces_ungranted: Option<i64>,
    /// QoS class delete: workspaces moved to the replacement class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspaces_moved: Option<i64>,
    /// QoS class delete: keys moved to the replacement class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys_moved: Option<i64>,
    /// QoS class delete: route targets moved to the replacement class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_targets_moved: Option<i64>,
    /// Set a tool profile as default: the mode the promoted profile now runs
    /// in — the old Default's — when it is not the one its workspaces ran in
    /// before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_enforcement: Option<streamscope_core::config::tool_enforcement::ToolEnforcement>,
}

impl From<ResetImpact> for ActionImpact {
    fn from(r: ResetImpact) -> Self {
        Self {
            builtins_restored: Some(r.builtins_restored),
            custom_preserved: Some(r.custom_preserved),
            deleted_builtins_cleared: Some(r.deleted_builtins_cleared),
            ..Self::default()
        }
    }
}

/// What a "reset builtins to seed" action did: recorded on the audit row and
/// reported through [`ActionImpact`]. Shared by every seeded collection's reset
/// — the three counts are the same question in each case ("what came back, what
/// did I keep, what deletion did I undo").
#[derive(Debug, Serialize)]
pub struct ResetImpact {
    pub builtins_restored: usize,
    pub custom_preserved: usize,
    pub deleted_builtins_cleared: usize,
}

// ---------------------------------------------------------------------------
// Shared query parameter structs — an endpoint declares only the filters it applies
// ---------------------------------------------------------------------------

/// Pagination query parameters shared across every list endpoint. Compose via
/// `#[serde(flatten)]` alongside endpoint-specific filters.
#[allow(dead_code)]
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PageQuery {
    /// Maximum number of items to return. Default 50, capped at `MAX_LIMIT`.
    pub limit: Option<i64>,
    /// Number of items to skip from the beginning. Default 0.
    pub offset: Option<i64>,
}

#[allow(dead_code)]
impl PageQuery {
    pub fn resolve(&self) -> (i64, i64) {
        let limit = self.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
        (limit, resolve_offset(self.offset))
    }
}

/// Deepest offset any list resolves. It lies past every row count a list can
/// hold, so the clamp never changes a page; it keeps `offset + limit + 1`
/// (every overfetch) far from `i64` overflow.
pub const MAX_OFFSET: i64 = 1_000_000_000_000_000;

/// A list's offset: absent is 0, a negative one is 0, and it never exceeds
/// [`MAX_OFFSET`]. Every list resolves its offset here.
pub fn resolve_offset(offset: Option<i64>) -> i64 {
    offset.unwrap_or(0).clamp(0, MAX_OFFSET)
}

/// Deepest offset a merged list answers. Such a list holds the first
/// `offset + limit + 1` rows of each of its sources in memory to find the
/// page, so its cost grows with the offset.
pub const MAX_MERGED_OFFSET: i64 = 10_000;

/// Refuses an offset past [`MAX_MERGED_OFFSET`] with a 400 `PageTooDeep`,
/// never a shallower page than the one asked for.
pub fn check_merged_offset(offset: i64) -> Result<(), ApiError> {
    if offset > MAX_MERGED_OFFSET {
        return Err(ApiError::bad_request(format!(
            "this page is too far in the list (offset {offset}, at most {MAX_MERGED_OFFSET}): choose a shorter period or more filters"
        ))
        .code(ApiErrorCode::PageTooDeep));
    }
    Ok(())
}

/// List filter on a row's origin: shipped with the product (`builtin`) or
/// written by the tenant (`custom`).
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceFilter {
    Builtin,
    Custom,
}

impl SourceFilter {
    pub fn admits(self, is_builtin: bool) -> bool {
        match self {
            Self::Builtin => is_builtin,
            Self::Custom => !is_builtin,
        }
    }
}

/// Default page size when the client omits `limit`.
#[allow(dead_code)]
pub const DEFAULT_LIMIT: i64 = 50;
/// Hard cap on page size — prevents clients from requesting unbounded pages.
#[allow(dead_code)]
pub const MAX_LIMIT: i64 = 500;

// ---------------------------------------------------------------------------
// Analytics filter primitives
//
// One canonical pair — `TimeWindow` (rolling `days` OR absolute `start`/`end`)
// and `AnalyticsScope` (cross-cutting dimensions) — driving every
// analytics-shaped endpoint. Wire fields are duplicated explicitly on each
// endpoint's `IntoParams` query struct because utoipa does not flatten in
// `IntoParams` derivation; handlers construct typed primitives via
// `query.time_window()` / `query.scope()` helpers and hand them to the audit
// store, whose `AnalyticsFilterBuilder` composes the SQL.
// ---------------------------------------------------------------------------

/// The longest rolling window `days` may ask for.
pub const MAX_WINDOW_DAYS: i32 = 36_500;

/// Rolling-or-absolute time window. Either `days` (rolling lookback ending
/// "now") OR `start`/`end` (RFC3339). Mixing the two is rejected at resolve
/// time; that's the explicit policy choice — no precedence ambiguity.
#[allow(dead_code)]
#[derive(Debug, Default, Clone, Deserialize)]
pub struct TimeWindow {
    pub days: Option<i32>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
}

#[allow(dead_code)]
impl TimeWindow {
    /// Resolves into `(start, end)`. Falls back to `default_days` rolling when
    /// nothing is provided.
    ///
    /// Errors with `TimeWindowConflict` (400) if `days` and `start`/`end` are
    /// both set; with `TimeWindowInvalid` (400) if `days` ≤ 0 or `start ≥ end`.
    pub fn resolve(&self, default_days: i32) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
        let has_days = self.days.is_some();
        let has_abs = self.start.is_some() || self.end.is_some();
        if has_days && has_abs {
            return Err(ApiError::bad_request(
                "cannot mix `days` with `start`/`end`; use one or the other",
            )
            .code(ApiErrorCode::TimeWindowConflict));
        }
        let now = Utc::now();
        let (start, end) = if has_abs {
            let s = self
                .start
                .unwrap_or(now - chrono::Duration::days(default_days as i64));
            let e = self.end.unwrap_or(now);
            (s, e)
        } else {
            let d = self.days.unwrap_or(default_days);
            // Past the bound `now - days` leaves the range a timestamp holds
            // (and panics): a century is far beyond any period a reader asks.
            if !(1..=MAX_WINDOW_DAYS).contains(&d) {
                return Err(ApiError::bad_request(format!("`days` must be an integer from 1 to {MAX_WINDOW_DAYS}"))
                    .code(ApiErrorCode::TimeWindowInvalid));
            }
            (now - chrono::Duration::days(d as i64), now)
        };
        check_bounds(Some(start), Some(end))?;
        Ok((start, end))
    }
}

/// An open-ended window (a list over everything when neither bound is set)
/// still refuses bounds that select nothing: `start` must be strictly before
/// `end` when both are given.
pub fn check_bounds(start: Option<DateTime<Utc>>, end: Option<DateTime<Utc>>) -> Result<(), ApiError> {
    match (start, end) {
        (Some(s), Some(e)) if s >= e => Err(ApiError::bad_request(
            "time window: `start` must be strictly before `end`",
        )
        .code(ApiErrorCode::TimeWindowInvalid)),
        _ => Ok(()),
    }
}

/// The longest window an order by figure may sort: the console's longest
/// period preset (30 days) and a day of slack for an absolute range.
pub const FIGURE_SORT_MAX_DAYS: i64 = 31;

/// Refuses an order by figure without a bounded window (400 `SortNeedsWindow`):
/// it sorts every row of the window before the first page is known, so the
/// window — a `start`, and at most [`FIGURE_SORT_MAX_DAYS`] to its `end` (now
/// when absent) — is what bounds its cost.
pub fn check_figure_window(start: Option<DateTime<Utc>>, end: Option<DateTime<Utc>>) -> Result<(), ApiError> {
    let refused = || {
        ApiError::bad_request(format!(
            "to sort by latency, cost or tokens, choose a period of at most {FIGURE_SORT_MAX_DAYS} days"
        ))
        .code(ApiErrorCode::SortNeedsWindow)
    };
    let start = start.ok_or_else(refused)?;
    let end = end.unwrap_or_else(Utc::now);
    if end - start > chrono::Duration::days(FIGURE_SORT_MAX_DAYS) {
        return Err(refused());
    }
    Ok(())
}

/// Refuses a traffic-log `search` term shorter than
/// [`crate::sql_pattern::MIN_SEARCH_CHARS`] characters once trimmed (400
/// `SearchTermTooShort`). An absent or blank term is no search and passes.
pub fn check_search(search: Option<&str>) -> Result<(), ApiError> {
    if crate::sql_pattern::search_too_short(search) {
        return Err(ApiError::bad_request(format!(
            "a search term needs at least {} characters",
            crate::sql_pattern::MIN_SEARCH_CHARS
        ))
        .code(ApiErrorCode::SearchTermTooShort));
    }
    Ok(())
}

/// Cross-cutting analytics dimensions. Each endpoint declares the subset of
/// fields its target table actually has on its `IntoParams` query struct, then
/// builds an `AnalyticsScope` via `query.scope()` to feed the SQL builder.
#[allow(dead_code)]
#[derive(Debug, Default, Clone, Deserialize)]
pub struct AnalyticsScope {
    pub user_id: Option<Uuid>,
    pub key_id: Option<Uuid>,
    pub app_id: Option<String>,
    pub model: Option<String>,
    pub downstream_id: Option<Uuid>,
    /// Workspace scope — narrows every analytics aggregate to traffic attributed
    /// to one of the given workspaces (`gateway_audit.workspace_id`, also
    /// denormalised onto `llm_audit` / `mcp_audit` / `web_audit`; bridged through
    /// the issuing key for `sessions` / `conversation_turns`). `None` = no
    /// workspace filter (every workspace, including the Agent workspace). The UI
    /// supplies the explicit set it wants to see — the default view ships all
    /// workspaces except the Agent one, so agent traffic is just another
    /// (deselected-by-default) workspace, not a special case.
    pub workspace_ids: Option<Vec<Uuid>>,
}

/// The `badges` query parameter: comma-separated tokens, each a badge code, or
/// [`BadgeFilter::SANDBOX`] for what was sent from a sandboxed run. A plain token
/// is a badge the row has (of several, ANY); one after `!` is a badge it has not
/// (of several, NONE). A token that is not one of these refuses the request:
/// dropping it would widen the filter, to every row when no token is left. Empty
/// tokens are no filter of their own; an empty value is none. The alert codes are
/// refused too: no stored badge can match them (a session's own finding is masked
/// per profile), and the filter for them is `level`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BadgeFilter {
    pub with: BadgeSet,
    pub without: BadgeSet,
}

/// One side of a [`BadgeFilter`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BadgeSet {
    /// Sorted, once each.
    pub codes: Vec<streamscope_core::audit::AuditBadgeCode>,
    pub sandbox: bool,
}

impl BadgeSet {
    /// The codes as they are stored; `None` when there is none.
    pub fn stored(&self) -> Option<Vec<&'static str>> {
        (!self.codes.is_empty()).then(|| self.codes.iter().map(|c| c.as_str()).collect())
    }

    fn add(&mut self, token: &str) -> Result<(), String> {
        use streamscope_core::audit::AuditBadgeCode;
        if token == BadgeFilter::SANDBOX {
            self.sandbox = true;
            return Ok(());
        }
        match token.parse().map_err(|e| format!("`badges`: {e}"))? {
            AuditBadgeCode::SessionAlert | AuditBadgeCode::AgentAlert => {
                Err(format!("`badges`: `{token}` is an alert; filter by `level` instead"))
            }
            code => {
                if let Err(at) = self.codes.binary_search_by_key(&code.as_str(), |c| c.as_str()) {
                    self.codes.insert(at, code);
                }
                Ok(())
            }
        }
    }
}

impl BadgeFilter {
    /// Not a recorded badge: it is read from the sandbox that the run stated.
    pub const SANDBOX: &str = "sandbox";

    /// The condition that a row matches, `None` when nothing is asked. `has` says
    /// that the row carries one of the codes bound at an index, `sandboxed` that it
    /// was sent from a sandbox; neither may be NULL. Binds the codes of `with`,
    /// then those of `without`, each only where there are some, from `next` on.
    pub fn sql(&self, next: &mut u32, has: impl Fn(u32) -> String, sandboxed: &'static str) -> Option<String> {
        let mut side = |set: &BadgeSet| {
            let mut any = Vec::new();
            if !set.codes.is_empty() {
                any.push(has(*next));
                *next += 1;
            }
            if set.sandbox {
                any.push(sandboxed.to_owned());
            }
            (!any.is_empty()).then(|| format!("({})", any.join(" OR ")))
        };
        let (with, without) = (side(&self.with), side(&self.without).map(|any| format!("NOT {any}")));
        let both: Vec<String> = with.into_iter().chain(without).collect();
        (!both.is_empty()).then(|| both.join(" AND "))
    }

    /// The codes [`Self::sql`] binds, in its order.
    pub fn binds(&self) -> impl Iterator<Item = Vec<&'static str>> {
        [self.with.stored(), self.without.stored()].into_iter().flatten()
    }
}

impl std::str::FromStr for BadgeFilter {
    type Err = String;
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let mut filter = Self::default();
        for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            match token.strip_prefix('!') {
                Some(token) => filter.without.add(token)?,
                None => filter.with.add(token)?,
            }
        }
        if (filter.with.sandbox && filter.without.sandbox) || filter.with.codes.iter().any(|c| filter.without.codes.contains(c)) {
            return Err("`badges`: the same badge is both included and excluded".to_owned());
        }
        Ok(filter)
    }
}

impl<'de> Deserialize<'de> for BadgeFilter {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// The `workspace_ids` query param as the typed scope set; an empty list is
/// `None` (no filter). Shared by every analytics/audit query struct's `scope()`
/// builder so the wire shape is identical across endpoints.
pub fn parse_workspace_ids(raw: &Option<WorkspaceIds>) -> Option<Vec<Uuid>> {
    let ids = &raw.as_ref()?.0;
    (!ids.is_empty()).then(|| ids.clone())
}

/// The `workspace_ids` query parameter: comma-separated workspace UUIDs. A
/// token that is not a UUID refuses the request — dropping it would widen the
/// filter, to every workspace when no token is left. Empty tokens (`a,,b`, a
/// trailing comma, an empty value) are no filter of their own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceIds(pub Vec<Uuid>);

impl std::str::FromStr for WorkspaceIds {
    type Err = String;
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        raw.split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| Uuid::parse_str(t).map_err(|_| format!("`workspace_ids`: `{t}` is not a workspace id")))
            .collect::<Result<Vec<_>, _>>()
            .map(WorkspaceIds)
    }
}

impl<'de> Deserialize<'de> for WorkspaceIds {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod workspace_ids_tests {
    use super::*;

    const A: &str = "6f1c0a3e-0000-4000-8000-000000000001";
    const B: &str = "6f1c0a3e-0000-4000-8000-000000000002";

    #[test]
    fn a_list_of_ids_parses_and_empty_tokens_add_nothing() {
        let ids: WorkspaceIds = format!(" {A},,{B}, ").parse().unwrap();
        assert_eq!(ids.0, vec![Uuid::parse_str(A).unwrap(), Uuid::parse_str(B).unwrap()]);
        assert_eq!(parse_workspace_ids(&Some("".parse().unwrap())), None, "an empty value is no filter");
    }

    #[test]
    fn one_token_that_is_not_an_id_refuses_the_whole_value() {
        assert!(format!("{A},not-a-uuid").parse::<WorkspaceIds>().is_err());
        assert!("not-a-uuid".parse::<WorkspaceIds>().is_err(), "never widened to every workspace");
    }

    #[test]
    fn a_query_with_a_bad_id_is_refused_at_extraction() {
        let parse = |q: &str| {
            let uri: axum::http::Uri = format!("/x?{q}").parse().unwrap();
            axum::extract::Query::<WindowWorkspacesQuery>::try_from_uri(&uri)
        };
        assert!(parse(&format!("workspace_ids={A}")).is_ok());
        assert!(parse("workspace_ids=nope").is_err());
    }
}


#[cfg(test)]
mod badge_filter_tests {
    use super::*;
    use streamscope_core::audit::AuditBadgeCode::{CacheHit, Guardrail, ToolBlocked};

    fn parsed(raw: &str) -> BadgeFilter {
        raw.parse().unwrap()
    }

    fn sql(raw: &str) -> (Option<String>, u32, usize) {
        let (filter, mut next) = (parsed(raw), 4);
        let sql = filter.sql(&mut next, |n| format!("b && ${n}"), "inside");
        (sql, next, filter.binds().count())
    }

    #[test]
    fn a_list_of_tokens_parses_once_each_and_empty_ones_add_nothing() {
        let filter = parsed(" tool_blocked,,guardrail,tool_blocked, !cache_hit,sandbox");
        assert_eq!(filter.with, BadgeSet { codes: vec![Guardrail, ToolBlocked], sandbox: true });
        assert_eq!(filter.without, BadgeSet { codes: vec![CacheHit], sandbox: false });
        assert_eq!(parsed(" , "), BadgeFilter::default());
        assert!(parsed("").with == BadgeSet::default() && parsed("").without == BadgeSet::default());
    }

    #[test]
    fn a_row_has_any_of_the_first_and_none_of_the_others() {
        assert_eq!(sql(""), (None, 4, 0));
        assert_eq!(sql("guardrail,tool_blocked"), (Some("(b && $4)".into()), 5, 1));
        assert_eq!(sql("!guardrail"), (Some("NOT (b && $4)".into()), 5, 1));
        assert_eq!(sql("sandbox"), (Some("(inside)".into()), 4, 0));
        assert_eq!(sql("!sandbox"), (Some("NOT (inside)".into()), 4, 0));
        assert_eq!(sql("guardrail,!cache_hit,!sandbox"), (Some("(b && $4) AND NOT (b && $5 OR inside)".into()), 6, 2));
        assert_eq!(sql("guardrail,sandbox,!cache_hit"), (Some("(b && $4 OR inside) AND NOT (b && $5)".into()), 6, 2));
    }

    #[test]
    fn one_token_that_is_not_a_code_refuses_the_whole_value() {
        for raw in ["tool_blocked,not_a_badge", "not_a_badge", "!not_a_badge", "Tool_Blocked", "!", "!!sandbox", "! sandbox", "Sandbox"] {
            assert!(raw.parse::<BadgeFilter>().is_err(), "{raw}: never widened");
        }
        for raw in ["sandbox,!sandbox", "guardrail,!tool_blocked,!guardrail"] {
            assert!(raw.parse::<BadgeFilter>().is_err(), "{raw}: no row can match");
        }
    }

    #[test]
    fn an_alert_code_is_refused_for_the_alert_filter() {
        for alert in ["session_alert", "agent_alert", "!agent_alert", "tool_blocked,session_alert"] {
            let err = alert.parse::<BadgeFilter>().unwrap_err();
            assert!(err.contains("`level`"), "{alert}: {err}");
        }
        // Positive control: the code beside it alone is accepted.
        assert!("tool_blocked".parse::<BadgeFilter>().is_ok());
    }
}

/// A time window and nothing else — for an aggregate no other dimension
/// narrows.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct WindowQuery {
    /// Rolling lookback in days. Mutually exclusive with `start`/`end`.
    pub days: Option<i32>,
    /// Inclusive window start (RFC3339). Mutually exclusive with `days`.
    pub start: Option<DateTime<Utc>>,
    /// Exclusive window end (RFC3339). Defaults to now when only `start` is set.
    pub end: Option<DateTime<Utc>>,
}

impl WindowQuery {
    pub fn time_window(&self) -> TimeWindow {
        TimeWindow { days: self.days, start: self.start, end: self.end }
    }
}

/// A time window narrowed to some workspaces — the shape of an aggregate over
/// traffic, which every such endpoint owes (`workspace_ids`).
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct WindowWorkspacesQuery {
    /// Rolling lookback in days. Mutually exclusive with `start`/`end`.
    pub days: Option<i32>,
    /// Inclusive window start (RFC3339). Mutually exclusive with `days`.
    pub start: Option<DateTime<Utc>>,
    /// Exclusive window end (RFC3339). Defaults to now when only `start` is set.
    pub end: Option<DateTime<Utc>>,
    /// Comma-separated workspace ids to include (UUIDs). Omit for all workspaces.
    #[param(value_type = Option<String>)]
    pub workspace_ids: Option<WorkspaceIds>,
}

impl WindowWorkspacesQuery {
    pub fn time_window(&self) -> TimeWindow {
        TimeWindow { days: self.days, start: self.start, end: self.end }
    }
    pub fn workspace_ids(&self) -> Option<Vec<Uuid>> {
        parse_workspace_ids(&self.workspace_ids)
    }
}

/// The single catalog-resolution join: how an `upstream_models` row inherits from
/// `model_catalog`. Every site that resolves a model against the catalog uses this
/// — there is no second matcher.
///
/// **Capabilities and pricing resolve on DIFFERENT ladders**, so this emits TWO
/// laterals: `c` for capabilities, `catp` for pricing. They are properties of
/// different things. A model's context window, modalities and tool support belong
/// to the *weights*, so a self-hosted gemma-4 legitimately inherits what a hosted
/// one publishes and `c` falls back across providers. A model's **price belongs to
/// whoever serves it** — a self-hosted deployment's cost is compute, not another
/// vendor's per-token rate — so `catp` matches ONLY a row whose provider matches the
/// server's, and yields NULL (unknown, badged) rather than borrowing. Without that
/// split, a vLLM or Cerebras server whose model name matched three other vendors' rows
/// would take whichever sorted first and present it as real cost.
///
/// An explicit `catalog_model_id` link wins on both ladders regardless of provider
/// AND regardless of scope: an operator who links a row is stating intent, and a
/// link that silently resolved to nothing — capabilities falling to defaults,
/// price to unknown, with no marker anywhere — is worse than honouring it.
///
/// **A row scoped to this server outranks the global row on both ladders.** A
/// catalog row is global (`server_id IS NULL`) or scoped to one server, and the
/// scoped one is the narrower statement about the same model: a self-hosted
/// deployment's real compute cost, or an AWS Bedrock region's price, which the
/// global row cannot express because `canonical_catalog_key` deliberately folds
/// every region of a model onto one key. A row scoped to a DIFFERENT server is
/// not a candidate at all — that is what keeps the two from borrowing from each
/// other. On the pricing ladder such a row also qualifies WITHOUT the provider
/// match: naming the server states who serves the model outright, and a server
/// carries exactly one provider, so the row can mean nothing else. Only the
/// global row must still prove provider agreement before it may price anything.
///
/// **The pricing ladder considers only rows that carry a price.** A row with an
/// empty rate map answers "what does this cost" no better than no row at all —
/// both yield the same empty map — so it is excluded rather than ranked last.
/// Without that, a server-scoped capabilities-only row would outrank a priced
/// global one and silently unprice the model, which stops its budget accruing.
///
/// `model` and `server` are the outer aliases for `upstream_models` and
/// `upstream_servers`. Both are `&'static str` because they are spliced into SQL —
/// a caller cannot pass request-derived text.
/// Marker a SQL literal carries on its own line where [`catalog_join`] belongs.
///
/// Deliberately a marker-and-replace rather than a `format!` placeholder: these
/// queries contain their own braces (jsonb and array literals), which `format!`
/// would try to interpret, so templating them means escaping every one — a silent
/// hazard on a query nobody re-reads. Shaped as a SQL comment so the literal stays
/// readable as SQL.
pub const CATALOG_JOIN_MARKER: &str = "--{catalog_join}";

/// Splice [`catalog_join`] into a SQL literal at its [`CATALOG_JOIN_MARKER`].
/// Both aliases are `&'static str`, so no request-derived text can reach the SQL.
pub fn with_catalog_join(sql: &'static str, model: &'static str, server: &'static str) -> String {
    sql.replace(CATALOG_JOIN_MARKER, &catalog_join(model, server))
}

/// The provider grants the gateway honours, as `(workspace_id,
/// downstream_provider_id)` rows: every `workspace_downstream_access` grant,
/// except a pass-through's while its server is off. Off, the provider does not
/// exist for the gateway, so neither its pass-through nor its override routes
/// nor its forwarded paths reach any key kind. The edge snapshot builds from it
/// and the agent's granted-model warning reads it; a check that reads the raw
/// table instead reports a grant the proxy refuses.
pub const LIVE_PROVIDER_GRANTS: &str = concat!(
    "SELECT a.workspace_id, a.downstream_provider_id \
       FROM workspace_downstream_access a \
       JOIN downstream_providers dp ON dp.id = a.downstream_provider_id \
       LEFT JOIN upstream_servers s ON s.id = dp.upstream_server_id \
      WHERE ",
    live_passthrough_sql!("dp.byok", "s.enabled"),
);

/// Marker a SQL literal carries on its own line where [`LIVE_PROVIDER_GRANTS`]
/// belongs as a subquery; shaped like [`CATALOG_JOIN_MARKER`] for the same
/// reason.
pub const LIVE_PROVIDER_GRANTS_MARKER: &str = "--{live_provider_grants}";

/// Splice [`LIVE_PROVIDER_GRANTS`] into a SQL literal at its marker. A read
/// that offers a provider to a member, or checks a grant before binding or
/// rendering, reads `(--{live_provider_grants}) wda` in place of the table —
/// same two columns — so a pass-through whose server is off is neither offered
/// nor accepted, exactly as the gateway treats it. Only constants are spliced.
pub fn with_live_provider_grants(sql: &'static str) -> String {
    sql.replace(LIVE_PROVIDER_GRANTS_MARKER, LIVE_PROVIDER_GRANTS)
}

/// Whether a `vk-` key in workspace `workspace_id` may bind to downstream
/// `provider_id`: a BYOK downstream holding a live grant on that workspace.
/// Every key-minting path (console, portal, workspace manager, quickstart)
/// asks this one question; each answers a refusal with its own error.
pub async fn byok_downstream_bindable(
    conn: &mut Scoped,
    provider_id: Uuid,
    workspace_id: WorkspaceId,
) -> Result<bool, sqlx::Error> {
    static SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        with_live_provider_grants(
            "SELECT EXISTS(SELECT 1 FROM downstream_providers dp \
             JOIN (\n--{live_provider_grants}\n) wda ON wda.downstream_provider_id = dp.id \
             WHERE dp.id = $1 AND dp.byok AND wda.workspace_id = $2)",
        )
    });
    sqlx::query_scalar(sqlx::AssertSqlSafe(SQL.as_str()))
        .bind(provider_id)
        .bind(workspace_id.uuid())
        .fetch_one(&mut *conn)
        .await
}

/// The refusal of a `vk-` key's pass-through binding — not a BYOK downstream
/// live-granted to the key's workspace, or deleted while the key was minted.
/// One answer for the console, portal and workspace-manager mints, whichever
/// of the two checks refuses.
pub fn byok_binding_refused() -> ApiError {
    ApiError::bad_request("BYOK downstream not found or not granted to the workspace")
        .code(ApiErrorCode::ValidationFailed)
}

/// The foreign key binding a key to its pass-through (`api_keys`, 001).
const API_KEYS_PASSTHROUGH_FK: &str = "api_keys_tenant_id_downstream_provider_id_fkey";

/// Whether a key INSERT was refused because the pass-through it binds was
/// deleted after [`byok_downstream_bindable`] said yes: the delete holds the
/// provider row, so the INSERT's foreign-key check waits on it and then fails
/// (`23503`). Every key-minting path answers it with its own binding refusal —
/// a client error, never a 500.
pub fn bound_passthrough_gone(e: &sqlx::Error) -> bool {
    is_foreign_key_violation(e)
        && e.as_database_error().and_then(|d| d.constraint()) == Some(API_KEYS_PASSTHROUGH_FK)
}

/// Marker a SQL literal carries on its own line where [`AGENT_GRANTED`] belongs.
const AGENT_GRANTED_MARKER: &str = "--{agent_granted}";

/// `EXISTS(…)`: the Agent workspace holds a live grant on route `r`'s provider,
/// so the gateway lets the analysis agent's key use the route.
const AGENT_GRANTED: &str = "EXISTS(
    SELECT 1 FROM (
--{live_provider_grants}
    ) g
    JOIN workspaces w ON w.id = g.workspace_id
    WHERE w.role = 'agent' AND g.downstream_provider_id = r.provider_id
)";

/// One query behind [`refuse_unusable_judge_model`]: a live, judge-capable route
/// under exactly this alias, on a provider the Agent workspace holds a live grant
/// on. The same parts as the judge-model list, so what it offers is what is saved.
static USABLE_JUDGE_MODEL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    with_agent_route_parts(concat!(
        r#"SELECT EXISTS(
            SELECT 1
              FROM downstream_routes r
              JOIN upstream_models m ON m.id = r.model_id
              JOIN upstream_servers s ON s.id = m.server_id
             WHERE "#,
        live_route_sql!(),
        r#"
               AND r.alias = $1
               AND
--{agent_granted}
               AND
--{judge_capable}
        )"#
    ))
});

/// Whether the analysis agent can call this model under this alias.
pub(crate) async fn usable_judge_model(conn: &mut Scoped, model: &str) -> Result<bool, ApiError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(USABLE_JUDGE_MODEL.as_str()))
        .bind(model)
        .fetch_one(conn)
        .await
        .map_err(|e| {
            tracing::error!("judge model check: {e}");
            ApiError::internal("failed to check the LLM of the experts")
        })
}

/// Whether the agent can call what is stored as `model`: it reads one that is no
/// alias as the name of an upstream model.
pub(crate) async fn callable_judge_model(conn: &mut Scoped, model: &str) -> Result<bool, ApiError> {
    static CALLABLE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| USABLE_JUDGE_MODEL.replace("r.alias = $1", "(r.alias = $1 OR m.upstream_model = $1)"));
    sqlx::query_scalar(sqlx::AssertSqlSafe(CALLABLE.as_str())).bind(model).fetch_one(conn).await.map_err(|e| {
        tracing::error!("judge model check: {e}");
        ApiError::internal("failed to check the LLM of the experts")
    })
}

/// Refuse a judge model the analysis agent could not call. A write path checks
/// this only when the value changes: a grant revoked later leaves a stored model
/// that analysis holds on, and that model's row must stay editable.
pub(crate) async fn refuse_unusable_judge_model(
    conn: &mut Scoped,
    model: &str,
) -> Result<(), ApiError> {
    if usable_judge_model(conn, model).await? {
        return Ok(());
    }
    Err(ApiError::bad_request(format!(
        "{model} cannot be the LLM of the experts: no enabled text route serves it on a provider granted to \
         the Agent workspace. Grant one on that workspace's Access tab, or pick another model."
    ))
    .code(ApiErrorCode::JudgeModelNotGranted))
}

/// Marker a SQL literal carries on its own line where [`JUDGE_CAPABLE`] belongs.
pub(crate) const JUDGE_CAPABLE_MARKER: &str = "--{judge_capable}";

/// Model `m` can answer the judge — or serve as a client's chat model slot:
/// its type is not one that produces no text reply (`model_type` is free
/// text, so the known non-chat kinds are excluded rather than one spelling of
/// "chat" required), and it is no decision model
/// ([`streamscope_core::config::model_map::DECISION_FORMAT`]). The query joins
/// its server as `s`.
pub(crate) const JUDGE_CAPABLE: &str =
    "COALESCE(m.model_type, 'text') NOT IN ('image', 'audio', 'video', 'embedding', 'rerank') \
     AND COALESCE(m.upstream_api_format, s.upstream_api_format) IS DISTINCT FROM 'systemone'";

/// Marker a SQL literal carries on its own line where [`DECISION_CAPABLE`] belongs.
pub(crate) const DECISION_CAPABLE_MARKER: &str = "--{decision_capable}";

/// Model `m` is a decision model
/// ([`streamscope_core::config::model_map::DECISION_FORMAT`]), what an expert
/// that asks a question needs. The query joins its server as `s`.
pub(crate) const DECISION_CAPABLE: &str = "COALESCE(m.upstream_api_format, s.upstream_api_format) = 'systemone'";

/// The aliases an expert's question can be sent to: a live route to a decision
/// model, on a provider the Agent workspace holds a live grant on.
static USABLE_DECISION_MODELS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    with_agent_route_parts(concat!(
        r#"SELECT DISTINCT r.alias
             FROM downstream_routes r
             JOIN upstream_models m ON m.id = r.model_id
             JOIN upstream_servers s ON s.id = m.server_id
            WHERE "#,
        live_route_sql!(),
        r#"
              AND
--{agent_granted}
              AND
--{decision_capable}"#
    ))
});

pub(crate) async fn usable_decision_models(conn: &mut Scoped) -> Result<std::collections::HashSet<String>, ApiError> {
    let aliases: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(USABLE_DECISION_MODELS.as_str()))
        .fetch_all(conn)
        .await
        .map_err(|e| {
            tracing::error!("decision models: {e}");
            ApiError::internal("failed to load the decision models")
        })?;
    Ok(aliases.into_iter().collect())
}

/// Splice the agent-route fragments into a query over route `r` and its model
/// `m`: [`AGENT_GRANTED`], [`JUDGE_CAPABLE`] and [`DECISION_CAPABLE`]. Only constants are spliced,
/// and the base query is `&'static str`, so no request-derived text can reach
/// the SQL.
pub fn with_agent_route_parts(sql: &'static str) -> String {
    sql.replace(
        AGENT_GRANTED_MARKER,
        &with_live_provider_grants(AGENT_GRANTED),
    )
    .replace(JUDGE_CAPABLE_MARKER, JUDGE_CAPABLE)
    .replace(DECISION_CAPABLE_MARKER, DECISION_CAPABLE)
}

pub fn catalog_join(model: &'static str, server: &'static str) -> String {
    // Provider agreement between the catalog row and the server. COALESCE to false
    // because a LEFT-JOINed server (an orphan route) makes this NULL, and a NULL
    // sorts FIRST under DESC — which would rank "provider unknown" above "provider
    // matches" and quietly invert the ladder.
    let provider_match_of =
        |a: &str| format!("COALESCE({a}.provider_key = canonical_provider_key({server}.provider), false)");
    let provider_match = provider_match_of("mc");
    // A catalog row is either global (`server_id IS NULL`) or scoped to one
    // server. Both are candidates for a model on that server; a row scoped to a
    // DIFFERENT server is not, which is what makes per-region and per-deployment
    // prices safe to store side by side.
    let scope_visible_of = |a: &str| format!("({a}.server_id IS NULL OR {a}.server_id = {server}.id)");
    let scope_visible = scope_visible_of("mc");
    // COALESCE for the same reason `provider_match` does: on a global row this
    // comparison is NULL, and NULL sorts FIRST under DESC — which would rank the
    // global row above the server's own and invert the tier.
    let scope_match_of = |a: &str| format!("COALESCE({a}.server_id = {server}.id, false)");
    let scope_match = scope_match_of("mc");
    // The capability candidates. The scope filter guards the AUTO-MATCH arm only.
    // An operator who links a row has stated intent, and a link that silently
    // resolved to nothing — capabilities falling to defaults, price to unknown,
    // with no marker anywhere — is the one outcome worse than either honouring
    // it or rejecting it outright.
    let candidates_of = |a: &str| {
        format!(
            "{a}.tenant_id = {model}.tenant_id AND NOT {a}.suppressed \
             AND ( {a}.id = {model}.catalog_model_id \
                   OR ({model}.catalog_model_id IS NULL \
                       AND {} \
                       AND {a}.model_key = catalog_key.model_key) )",
            scope_visible_of(a)
        )
    };
    // The capability ladder, best first.
    let tiers_of = |a: &str| {
        let pm = provider_match_of(a);
        format!(
            "({a}.id = {model}.catalog_model_id) DESC, {} DESC, ({pm} AND {a}.model = {model}.upstream_model) DESC, \
             {pm} DESC, ({a}.model = {model}.upstream_model) DESC",
            scope_match_of(a)
        )
    };
    let (candidates, tiers) = (candidates_of("mc"), tiers_of("mc"));
    // The reasoning flag alone is read over the rows tied at the top of the
    // same ladder, a stated one before a silent one: the feed states the flag
    // only when true, so one reseller's silence beside another's "true" for
    // the same weights is a gap in that feed, not a "no". A stated "false"
    // comes only from an operator and wins over both. Silence decides only
    // when every tied row is silent (`edge_reasoning_flag`). The other
    // capabilities stay those of the row the ladder's tie-break picks.
    let reasoning = format!(
        "(SELECT r.supports_reasoning FROM model_catalog r WHERE {} \
          ORDER BY {}, CASE r.supports_reasoning WHEN false THEN 0 WHEN true THEN 1 ELSE 2 END \
          LIMIT 1)",
        candidates_of("r"),
        tiers_of("r")
    );
    // The model's catalog key, computed once per model and read by every
    // lookup below as a plain column. Keep the `OFFSET 0`: matched inline
    // against a function of the outer row, `model_key` is not an index
    // condition on PostgreSQL 18.7, so each lookup scans the tenant's whole
    // catalog; a column of a fenced subquery stays one whatever the planner
    // flattens.
    format!(
        r#"
    LEFT JOIN LATERAL (
        SELECT canonical_catalog_key({model}.upstream_model) AS model_key OFFSET 0
    ) catalog_key ON true
    LEFT JOIN LATERAL (
        SELECT mc.id as catalog_match_id, mc.context_window, mc.max_output_tokens,
               mc.supports_vision, {reasoning} AS supports_reasoning, mc.supports_function_calling,
               mc.supports_caching, mc.supports_audio_input, mc.supports_audio_output,
               mc.supports_video_input, mc.supports_pdf_input, mc.supports_response_schema,
               mc.supports_system_messages, mc.model_type, mc.output_vector_size,
               mc.deprecation_date
        FROM model_catalog mc
        WHERE {candidates}
        ORDER BY {tiers}, mc.model, mc.provider_key
        LIMIT 1
    ) c ON true
    LEFT JOIN LATERAL (
        SELECT mc.rates
        FROM model_catalog mc
        WHERE mc.tenant_id = {model}.tenant_id AND NOT mc.suppressed
              -- Scope guards the auto-match arm only; an explicit link is intent.
              AND ( mc.id = {model}.catalog_model_id
                    OR ({model}.catalog_model_id IS NULL
                        AND {scope_visible}
                        -- A row scoped to THIS server names who serves the model
                        -- outright, which is the very thing the provider match
                        -- approximates — so it qualifies on its own. A server has
                        -- exactly one provider, so such a row can only ever mean
                        -- "what this model costs here". Only the global row has to
                        -- prove provider agreement before it may price anything.
                        AND ({scope_match} OR {provider_match})
                        -- A row carrying NO prices is never an answer to "what does
                        -- this cost" — it is only ever a worse one than a row that
                        -- has them, and matching it yields the same empty map as
                        -- matching nothing. Excluding it here rather than ranking it
                        -- last is what stops a catalog entry added for its context
                        -- window from shadowing the entry that knows what the model
                        -- costs, at ANY tier: a server-scoped capabilities-only row
                        -- would otherwise outrank a priced global one and silently
                        -- unprice the model, which stops its budget accruing.
                        AND mc.rates -> 'units' <> '{{}}'::jsonb
                        AND mc.model_key = catalog_key.model_key) )
        ORDER BY (mc.id = {model}.catalog_model_id) DESC,
                 {scope_match} DESC,
                 (mc.model = {model}.upstream_model) DESC,
                 mc.model
        LIMIT 1
    ) catp ON true
"#
    )
}

// ---------------------------------------------------------------------------
// Shared auth helpers
// ---------------------------------------------------------------------------

pub(crate) use streamscope_core::auth::email_assurance::{address_domain, domain_allowed, normalize_email};

/// Refuse anything but one plain address as a login identifier — applied, after
/// [`normalize_email`], at every place an address is stored: a blank or
/// malformed one must not become an account, and every door must accept the
/// same identifiers (an address one door stores and another refuses can never be
/// signed in to through the second).
pub(crate) fn require_address(email: &str) -> Result<(), ApiError> {
    if address_domain(email).is_none() {
        return Err(ApiError::bad_request("a valid email address is required")
            .code(ApiErrorCode::ValidationFailed));
    }
    Ok(())
}

/// Check email against tenant's `allowed_domains` whitelist.
/// Returns `Ok(())` if no restriction is configured or the domain matches.
/// A name a person gives, as it is stored: trimmed, and never blank.
pub(crate) fn given_name(name: &str) -> Result<&str, ApiError> {
    match name.trim() {
        "" => Err(ApiError::bad_request("name is required").code(ApiErrorCode::ValidationFailed)),
        name => Ok(name),
    }
}

pub(crate) fn check_allowed_domains(email: &str, allowed_domains: &Option<Vec<String>>) -> Result<(), ApiError> {
    if allowed_domains.as_ref().is_some_and(|d| !d.is_empty()) && address_domain(email).is_none() {
        return Err(ApiError::forbidden("invalid email address").code(ApiErrorCode::ValidationFailed));
    }
    if domain_allowed(email, allowed_domains.as_deref()) {
        Ok(())
    } else {
        tracing::warn!(email = %email, "access denied — email domain not in allowed_domains");
        Err(ApiError::forbidden("email domain not allowed for this tenant")
            .code(ApiErrorCode::DomainNotAllowed))
    }
}

/// Admin management API routes.
///
/// A feature moved to `OpenApiRouter` brings its part of the API document with its routes (`routes!`), so
/// it is not listed in `ApiDoc`; the paths of its handlers are relative to where it is nested. A feature
/// that still lists its handlers there is a plain `Router`, taken in with `.into()`.
pub fn admin_router() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .merge(people::admin_api())
        .merge(users::admin_api())
        .merge(keys::admin_api())
        .merge(service_accounts::admin_api())
        .merge(upstreams::admin_api())
        .merge(model_bulk_update::admin_api())
        .merge(upstream_endpoints::admin_api())
        .merge(model_presets::admin_api())
        .merge(catalog::admin_api())
        .merge(admin_audit::admin_api())
        .merge(audit::admin_api())
        .merge(session_flag::admin_api())
        .merge(activity::admin_api())
        .merge(session_export::admin_api())
        .merge(export::admin_api())
        .merge(settings::admin_api())
        .merge(pricing::admin_api())
        .merge(web::admin_api())
        .merge(guardrail::admin_api())
        .merge(cache_settings::admin_api())
        .merge(downstream::admin_api())
        .merge(analytics::admin_api())
        .merge(apps::admin_api())
        .merge(server_analytics::admin_api())
        .merge(notifications_feed::admin_api())
        .merge(admin_auth::admin_api())
        .merge(route_policies::admin_api())
        .merge(mcp::admin_api())
        .merge(gateways::admin_api())
        .merge(setup::admin_api())
        .merge(transforms::admin_api())
        .merge(a2a::admin_api())
        .merge(mcp_discovery::admin_api())
        .merge(mcp_oauth::admin_api())
        .merge(mcp_tokens::admin_api())
        .merge(cli_sessions::admin_api())
        .merge(mcp_catalog::admin_api())
        .merge(mcp_local::admin_api())
        .merge(tool_rules::admin_api())
        .merge(skills::admin_api())
        .merge(skills_mcp_profiles::admin_api())
        .merge(access_requests::admin_api())
        .merge(destination_lists::admin_api())
        .merge(client_profiles_admin::admin_api())
        .merge(tool_field_profiles::admin_api())
        // Transforms & Experts
        .nest("/transforms", transforms::transforms_router())
        .nest("/experts", transforms::experts_router())
        // Workspaces (scope: members, allowlists, rate ceilings, tool profile)
        .nest("/workspaces", workspaces::workspaces_router())
        // Profiles (generic per-kind policy bundles a workspace points at:
        // tool rules, guardrail policy, …) + per-profile guardrail sub-resource.
        .nest("/profiles", profiles::profiles_router())
        // QoS classes (the tenant's priority bands under load).
        .nest("/qos-classes", qos_classes::qos_classes_router())
        // Response-cache presets: named policies a route's `cache_preset_id`
        // points at (mode, TTL, threshold, sharing scope).
        .nest("/cache-presets", cache_presets::cache_presets_router())
        // Apps: applications that forward the company identity provider's access
        // token as their credential.
        .nest("/oidc-apps", oidc_apps::oidc_apps_router())
        // Session export: destinations and deliveries.
        .nest("/export", export::export_router())
        // Where notifications are sent.
        .nest("/notification-channels", notification_channels::notification_channels_router())
        .nest("/detectors", detectors::detectors_router())
        .nest("/session-answers", session_answers::session_answers_router())
        .nest("/detector-results", detector_results::detector_results_router())
        .merge(crate::edge_v2::status::admin_api())
        .merge(changelog::admin_api())
        .merge(secret_stores::admin_api())
}

/// Edge node management routes (super-admin only — guard applied at route layer).
/// Edge nodes are global infrastructure, not tenant-scoped.
pub fn edge_admin_router() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(crate::edge_nodes::create_edge_node, crate::edge_nodes::list_edge_nodes))
        .routes(routes!(crate::edge_nodes::update_edge_node, crate::edge_nodes::delete_edge_node))
}

/// Super-admin global routes — cross-tenant queries mounted at
/// `/api/v1/admin/global/*` behind the super-admin middleware. One authz fence.
/// Do NOT re-mount these handlers anywhere under `/admin/tenants/*`.
pub fn super_admin_global_router() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(analytics::global_usage_summary))
        .routes(routes!(analytics::global_edge_stats))
        .routes(routes!(crate::edge_v2::status::edge_sync_status))
        .routes(routes!(runtime_config::get_runtime_config, runtime_config::patch_runtime_config))
        .routes(routes!(egress::get_egress, egress::patch_egress))
        .routes(routes!(encryption_key::encryption_key_status))
        // Secret stores: what the deployment declares, and each organisation's grants.
        .merge(secret_stores::global_api())
        // Cross-tenant audit feeds — merge every non-SYSTEM tenant's rows in
        // one chronological feed; carry `tenant_slug` per row so the UI can
        // render a tenant column. The security feed additionally surfaces
        // platform-level events with no resolvable tenant (failed login to an
        // unknown slug, portal-login attempts) that the tenant-scoped read
        // cannot show.
        .routes(routes!(admin_audit::list_global_admin_audit))
        .routes(routes!(admin_audit::list_global_portal_audit))
        .routes(routes!(admin_audit::list_global_security_audit))
        // Web Appliance surface (Kairos VM only — gated by STOWAGE_HOST_SOCKET).
        .nest("/appliance", appliance::router())
}

/// Auth routes (login/logout/setup — NOT behind admin_auth middleware).
pub fn auth_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/login", post(admin_auth::login))
        .route("/logout", post(admin_auth::logout))
        .route("/setup", post(admin_auth::setup))
        .route("/setup/status", get(admin_auth::setup_status))
}

/// The claim exchange (`ALLOW_OIDC_CLAIM_EXCHANGE`), mounted under `/api/v1/auth`
/// by `build_app` only when a deployment turns it on — unmounted, every
/// request, whatever its method, content type or body, gets the router's own
/// 404, so a disabled surface cannot be told from an absent one. Mounted, its
/// outermost layer is the service-secret check, so an anonymous body is refused
/// before it is parsed or audited.
pub fn claim_exchange_router() -> Router<Arc<AdminState>> {
    Router::new().route("/oidc-exchange", post(admin_auth::oidc_exchange))
}

/// Portal API routes (user self-service — behind portal_auth middleware).
///
/// None of these is fenced by what a profile hides in the portal: each is on
/// `portal_pages::NOT_FENCED_ROUTES`, read and judged not to answer with a
/// session, a request or its content — `/stats`, `/workspaces/{id}/stats` and
/// `/workspaces/{id}/my-limits` are aggregates, and `/home` leaves its recent
/// sessions out itself. The activity routes are the four routers below, each
/// carrying its fence. A route added here must be added to that list (locked
/// by `every_portal_route_is_in_a_page_group_or_on_the_not_fenced_list`); one
/// that returns per-session or per-request rows, or content, goes in the
/// router of its group instead. Routes only: no router is nested or merged
/// here (locked by
/// `each_fenced_router_is_mounted_once_behind_its_own_fence_and_nothing_else_is_under_the_portal`).
pub fn portal_router() -> Router<Arc<AdminState>> {
    Router::new()
        // Auth (me is behind middleware, login is handled separately)
        .route("/auth/me", get(portal::me))
        // Keys — revoke is an action on the retained row, not a destroy
        .route("/keys", get(portal::list_keys).post(portal::create_key))
        .route("/keys/{id}/actions/revoke", post(portal::revoke_key))
        // Home — the landing page's one read
        .route("/home", get(portal_home::home))
        // Stats
        .route("/stats", get(portal::my_stats))
        // --- MCP self-service ---
        .route("/mcp/virtual-servers", get(portal_mcp::list_virtual_servers))
        .route("/local-mcp-servers", get(portal_mcp::list_local_servers))
        // --- MCP per-user OAuth connections ---
        .route("/mcp/connections", get(portal_mcp_connections::list_connections))
        .route(
            "/mcp/connections/{upstream_id}/actions/connect",
            post(portal_mcp_connections::connect_init),
        )
        .route("/mcp/connections/actions/complete", post(portal_mcp_connections::complete_connection))
        .route(
            "/mcp/connections/{upstream_id}/actions/revoke",
            post(portal_mcp_connections::revoke_connection),
        )
        .route(
            "/mcp/connections/{upstream_id}/inputs",
            patch(portal_mcp_connections::update_inputs),
        )
        // --- MCP catalog smoke test ---
        .route(
            "/mcp/virtual-servers/{virtual_server_id}/actions/test",
            post(portal_mcp_test::test_virtual_server),
        )
        // --- Quickstart (client config snippets) ---
        .route("/quickstart/clients", get(quickstart::list_clients))
        .route("/quickstart/clients/{id}", get(quickstart::get_client))
        .route("/quickstart/routes", get(quickstart::list_routes))
        .route("/quickstart/keys", get(quickstart::list_keys))
        .route("/quickstart/actions/render", post(quickstart::render_endpoint))
        // --- CLI client provisioning (bundle = raw templates + typed placeholders) ---
        .route("/provision/actions/bundle", post(provision::bundle))
        .route("/client-access", get(provision::client_access))
        .route("/access", get(portal_access::my_access))
        .route("/access/actions/report-network-profile", post(portal_access::report_network_profile))
        .route("/run-keys/actions/issue", post(run_keys::create_run_key))
        .route("/skills/approved-files", get(skills_mcp_profiles::approved_files))
        // --- What the caller asks their administrators for ---
        .route("/access-requests", get(access_requests::list_mine).post(access_requests::create))
        .route("/access-requests/actions/request-skill", post(access_requests::request_skill))
        .route("/access-requests/actions/mark-seen", post(access_requests::mark_seen))
        .route("/access-requests/{id}/actions/withdraw", post(access_requests::withdraw))
        .route("/access-requests/{id}/actions/collect-key", post(access_requests::collect_key))
        // --- Workspace manager (elevated workspace role) ---
        .route(
            "/workspaces/{id}/members",
            get(portal_manager::list_members),
        )
        .route("/workspaces/{id}/stats", get(portal_manager::member_stats))
        .route(
            "/workspaces/{id}/members/{uid}/keys",
            get(portal_manager::list_member_keys).post(portal_manager::mint_member_key),
        )
        .route(
            "/workspaces/{id}/members/{uid}/keys/{key_id}/actions/revoke",
            post(portal_manager::revoke_member_key),
        )
        .route(
            "/workspaces/{id}/members/{uid}/keys/{key_id}",
            patch(portal_manager::update_member_key),
        )
        .route("/workspaces/{id}/limits", get(portal_manager::limits_overview))
        .route("/workspaces/{id}/member-exceptions", get(portal_manager::list_member_exceptions))
        .route(
            "/workspaces/{id}/members/{uid}/limits",
            get(portal_manager::member_limits)
                .put(portal_manager::set_member_exception)
                .delete(portal_manager::remove_member_exception),
        )
        .route("/workspaces/{id}/my-limits", get(portal::my_limits))
        .route("/workspaces/{id}/access-requests", get(access_requests::list_for_manager))
        .route("/workspaces/{id}/access-requests/{rid}/actions/approve", post(access_requests::approve_as_manager))
        .route("/workspaces/{id}/access-requests/{rid}/actions/decline", post(access_requests::decline_as_manager))
        // --- Workspace service accounts + portal `ak-` keys (manager only) ---
        .route(
            "/workspaces/{id}/service-accounts",
            get(portal_automation::list_service_accounts)
                .post(portal_automation::create_service_account),
        )
        .route(
            "/workspaces/{id}/service-accounts/{said}/keys",
            get(portal_automation::list_automation_keys)
                .post(portal_automation::mint_automation_key),
        )
        .route(
            "/workspaces/{id}/service-accounts/{said}/keys/{key_id}/actions/revoke",
            post(portal_automation::revoke_automation_key),
        )
        .route(
            "/workspaces/{id}/service-accounts/{said}/actions/revoke",
            post(portal_automation::revoke_service_account),
        )
}

/// The Sessions page's own reads — refused while `sessions` is hidden for the
/// caller. Like the four routers below, it carries its fence itself, as its
/// last call, so it cannot be mounted without it; the fence reads what
/// `portal_auth` resolved, so the router is mounted inside it.
pub fn portal_sessions_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/sessions", get(portal::my_sessions))
        .route("/sessions/{id}/conversation", get(portal::my_session_conversation))
        .route("/sessions/{id}/findings", get(portal::my_session_findings))
        .route("/sessions/{id}/linked", get(portal::my_session_linked))
        .route("/sessions/{id}/export", session_export::portal_export_route())
        .route_layer(axum::middleware::from_fn(portal_pages::sessions_fence))
}

/// Conversation content, wherever it is opened from — a request's detail, its
/// web calls, its media and its tool definitions: refused while `sessions` is
/// hidden for the caller, whatever `requests` is. The browser's own loads (an
/// `<img>`, a download link) reach these same routes through the console's
/// proxy, so they are fenced with them.
pub fn portal_content_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/audit/media/{hash}", get(portal::my_media))
        .route("/audit/tool-definitions/{hash}", get(portal::my_tool_definition_blob))
        .route("/audit/{request_id}", get(portal::my_trace))
        .route("/audit/{request_id}/findings", get(portal::my_request_findings))
        .route("/audit/{request_id}/web", get(portal::my_web_calls_for_request))
        .route_layer(axum::middleware::from_fn(portal_pages::content_fence))
}

/// The Requests page's list — refused while `requests` is hidden for the
/// caller, and answered without content while `sessions` is.
pub fn portal_requests_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/audit", get(portal::my_audit))
        .route_layer(axum::middleware::from_fn(portal_pages::requests_fence))
}

/// The activity explorer: refused while it, `sessions` or `requests` is hidden
/// for the caller, since it lists requests and names their conversations.
pub fn portal_activity_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/activity", get(activity::my_activity))
        .route_layer(axum::middleware::from_fn(portal_pages::activity_fence))
}

/// The filter options both activity pages read (configuration, no content) —
/// refused only while both are hidden.
pub fn portal_activity_options_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/audit/filter-options", get(portal::my_audit_filter_options))
        .route_layer(axum::middleware::from_fn(portal_pages::options_fence))
}

/// The admin plane's per-request session check. The browser tier calls it once
/// for EVERY console request (page loads and each proxied API call), so it must
/// stay out of `auth_router`: that router carries the pre-auth per-IP flood cap,
/// sized for anonymous sign-in traffic, which a busy dashboard exhausts.
pub fn auth_session_router() -> Router<Arc<AdminState>> {
    Router::new().route("/me", get(admin_auth::me))
}

/// The portal plane's per-request session check under header auth — the same
/// role, and the same reason to stay off the pre-auth flood cap, as
/// [`auth_session_router`]. Under standard auth the same route is the
/// secret-gated claim exchange, and `build_app` keeps the cap on it there
/// (`claim_exchange_ip_rate_limit_mw`).
pub fn portal_header_session_router() -> Router<Arc<AdminState>> {
    Router::new().route("/auth/header-me", get(portal_auth::portal_header_me))
}

/// Whether `/portal/auth/header-me` exists at all: under header auth it is the
/// per-request session check, and under standard auth it is the claim
/// exchange, which exists only when a deployment turns it on. Absent, it
/// answers the router's own 404 to every method and every burst, exactly like
/// a path that was never there.
pub fn header_me_is_mounted(header_auth: bool, claim_exchange: bool) -> bool {
    header_auth || claim_exchange
}

/// Portal auth routes (login — NOT behind portal_auth middleware).
pub fn portal_auth_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/auth/login", post(portal_auth::portal_login))
        .route("/auth/logout", post(portal_auth::portal_logout))
        // OAuth callback — reachable WITHOUT a portal session, because the
        // browser arrives from the provider. It only forwards the answer to the
        // portal page; `actions/complete` finishes as the signed-in user.
        .route(
            "/mcp/connections/oauth/callback",
            get(portal_mcp_connections::oauth_callback),
        )
}

/// Public MCP OAuth flow routes. Mounted under
/// `/api/v1/mcp/oauth/{tenant_slug}/...`. None of these are gated by the
/// admin or portal middlewares: `.well-known/...` and `/token` are
/// unauthenticated by spec; `/authorize/preview` and `/authorize/approve`
/// authenticate inline against the portal session JWT carried in the
/// `Authorization` header (the SvelteKit consent page reads it from
/// localStorage).
pub fn mcp_oauth_public_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route(
            "/{tenant_slug}/.well-known/oauth-authorization-server",
            get(mcp_oauth::authorization_server_metadata),
        )
        // Public key set (RFC 7517) for the access tokens this surface issues (ES384).
        // Unauthenticated, like the discovery document that points at it.
        .route(
            "/{tenant_slug}/jwks.json",
            get(mcp_oauth::jwks_document),
        )
        // (cli_oauth_public_router below carries the CLI-provisioning twin
        // of this surface under /api/v1/cli/oauth.)
        .route(
            "/{tenant_slug}/authorize/preview",
            post(mcp_oauth::authorize_preview),
        )
        .route(
            "/{tenant_slug}/authorize/approve",
            post(mcp_oauth::authorize_approve),
        )
        .route(
            "/{tenant_slug}/authorize/deny",
            post(mcp_oauth::authorize_deny),
        )
        .route(
            "/{tenant_slug}/token",
            post(mcp_oauth::token_endpoint),
        )
        .route(
            "/{tenant_slug}/register",
            post(mcp_oauth::register_dynamic_client),
        )
        .route(
            "/{tenant_slug}/revoke",
            post(mcp_oauth::revoke_endpoint),
        )
}

/// Public CLI-provisioning OAuth flow routes. Mounted under
/// `/api/v1/cli/oauth/{tenant_slug}/...` — same gating model as
/// [`mcp_oauth_public_router`]: metadata and `/token`/`/revoke` are
/// unauthenticated by spec; `/authorize/{preview,approve}` authenticate
/// inline against the portal session JWT carried by the SvelteKit consent
/// page at `/portal/t/<slug>/cli/authorize`.
pub fn cli_oauth_public_router() -> Router<Arc<AdminState>> {
    Router::new()
        .route(
            "/{tenant_slug}/.well-known/oauth-authorization-server",
            get(cli_oauth::cli_authorization_server_metadata),
        )
        .route(
            "/{tenant_slug}/authorize/preview",
            post(cli_oauth::cli_authorize_preview),
        )
        .route(
            "/{tenant_slug}/authorize/approve",
            post(cli_oauth::cli_authorize_approve),
        )
        .route(
            "/{tenant_slug}/authorize/deny",
            post(cli_oauth::cli_authorize_deny),
        )
        .route(
            "/{tenant_slug}/device_authorization",
            post(cli_oauth::cli_device_authorization),
        )
        .route(
            "/{tenant_slug}/device/preview",
            post(cli_oauth::cli_device_preview),
        )
        .route(
            "/{tenant_slug}/device/approve",
            post(cli_oauth::cli_device_approve),
        )
        .route(
            "/{tenant_slug}/device/deny",
            post(cli_oauth::cli_device_deny),
        )
        .route("/{tenant_slug}/token", post(cli_oauth::cli_token_endpoint))
        .route("/{tenant_slug}/revoke", post(cli_oauth::cli_revoke_endpoint))
}

#[cfg(test)]
mod spend_tests {
    use super::*;
    use streamscope_core::pricing::{Currency, Unit};

    fn eur() -> Currency {
        Currency::parse("EUR").expect("EUR is a currency")
    }

    #[test]
    fn nothing_spent_is_a_zero_in_the_tenants_own_currency() {
        // Not `None`: a window that priced nothing is a fact the console can
        // state, and reporting it the same way as "we cannot name the
        // denomination" would make an idle month look like a broken ledger.
        let spend = spend_total(0, None, 0.0, eur()).expect("a zero is still a figure");
        assert_eq!(spend.amount, 0.0);
        assert_eq!(spend.currency, eur());
    }

    #[test]
    fn one_currency_is_the_figure_and_the_fallback_is_ignored() {
        let spend = spend_total(1, Some("USD".to_string()), 4.25, eur())
            .expect("one currency states one figure");
        assert_eq!(spend.amount, 4.25);
        assert_eq!(spend.currency, Currency::USD, "the rows' currency, not the tenant's current one");
    }

    #[test]
    fn more_than_one_currency_states_no_figure() {
        // The amount is a real sum of two denominations — which is exactly why
        // it must not be reported. Passing it in proves the guard keys on the
        // count and not on the amount being absent or zero.
        assert!(spend_total(2, Some("USD".to_string()), 9.99, eur()).is_none());
    }

    #[test]
    fn a_currency_the_build_cannot_name_states_no_figure() {
        // Labelling an amount with a guessed denomination is worse than
        // declining to state it.
        assert!(spend_total(1, Some("dollars".to_string()), 1.0, eur()).is_none());
        assert!(spend_total(1, None, 1.0, eur()).is_none());
    }

    /// A group's rank key from its per-currency amounts.
    fn group(parts: &[(&str, f64)], current: &str) -> SpendRank {
        let codes: std::collections::BTreeSet<&str> = parts.iter().map(|(c, _)| *c).collect();
        let in_current: Vec<f64> =
            parts.iter().filter(|(c, _)| *c == current).map(|(_, a)| *a).collect();
        SpendRank {
            in_current: (!in_current.is_empty()).then(|| in_current.iter().sum()),
            lowest_currency: codes.iter().next().and_then(|c| Currency::parse(c)),
            single: (codes.len() == 1).then(|| parts.iter().map(|(_, a)| a).sum()),
        }
    }

    /// Sort named groups with the rule and return their names in rank order.
    fn ranked(mut groups: Vec<(&'static str, SpendRank)>) -> Vec<&'static str> {
        groups.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
        groups.into_iter().map(|(name, _)| name).collect()
    }

    #[test]
    fn spend_ranks_by_amount_within_one_denomination() {
        // The ordinary window: one currency, largest first, a zero last.
        let out = ranked(vec![
            ("one", group(&[("USD", 1.0)], "USD")),
            ("zero", group(&[("USD", 0.0)], "USD")),
            ("three", group(&[("USD", 3.0)], "USD")),
        ]);
        assert_eq!(out, vec!["three", "one", "zero"]);
    }

    #[test]
    fn spend_never_ranks_amounts_in_two_denominations_against_each_other() {
        // A large amount in another currency does not outrank a small one in
        // today's; the other denominations follow by code, each by amount.
        let out = ranked(vec![
            ("usd-900", group(&[("USD", 900.0)], "EUR")),
            ("eur-1", group(&[("EUR", 1.0)], "EUR")),
            ("gbp-5", group(&[("GBP", 5.0)], "EUR")),
            ("usd-2", group(&[("USD", 2.0)], "EUR")),
            ("eur-4", group(&[("EUR", 4.0)], "EUR")),
        ]);
        assert_eq!(out, vec!["eur-4", "eur-1", "gbp-5", "usd-900", "usd-2"]);
    }

    #[test]
    fn a_straddling_big_spender_keeps_its_place_by_what_it_spent_today() {
        // A top-N list cut by LIMIT across a currency change keeps its biggest
        // spender, who spent on both sides: it ranks by its spend in today's
        // currency alone.
        let out = ranked(vec![
            ("small", group(&[("EUR", 1.0)], "EUR")),
            ("big-straddler", group(&[("USD", 500.0), ("EUR", 40.0)], "EUR")),
            ("mid", group(&[("EUR", 10.0)], "EUR")),
        ]);
        assert_eq!(out, vec!["big-straddler", "mid", "small"]);
        // Positive control: what it spent in the other currency is never what
        // places it — the same straddler with less today ranks below `mid`.
        let out = ranked(vec![
            ("straddler", group(&[("USD", 500.0), ("EUR", 5.0)], "EUR")),
            ("mid", group(&[("EUR", 10.0)], "EUR")),
        ]);
        assert_eq!(out, vec!["mid", "straddler"]);
        // Two groups with nothing today, one of them straddling: ordered by
        // their lowest code, and never by adding their currencies' amounts.
        let a = group(&[("GBP", 1.0), ("USD", 900.0)], "EUR");
        let b = group(&[("GBP", 2.0)], "EUR");
        assert_eq!(a.single, None);
        assert_eq!(a.cmp(&b), std::cmp::Ordering::Greater, "a mixed group's amount is no key");
    }

    #[test]
    fn the_sql_ranking_states_the_same_keys() {
        let sql = spend_rank_order_sql(7);
        assert_eq!(
            sql,
            [
                "SUM(a.cost) FILTER (WHERE a.cost_currency = $7 AND a.cost <> 0) DESC NULLS LAST".to_owned(),
                "MIN(a.cost_currency) FILTER (WHERE a.cost <> 0)".to_owned(),
                format!("CASE WHEN {CURRENCIES_HELD} = 1 THEN SUM(a.cost) END DESC NULLS LAST"),
            ]
            .join(", ")
        );
    }

    #[test]
    fn per_unit_columns_name_every_unit_in_the_vocabulary() {
        // The aggregate and its reader walk the same list, so a `Unit` variant
        // added later joins both at once. A column list that fell behind would
        // silently drop that unit's spend out of every decomposition while the
        // total kept including it.
        let sql = billed_unit_columns();
        let forwarded = billed_unit_columns_forwarded();
        for unit in Unit::ALL {
            let w = unit.wire();
            assert!(sql.contains(&format!("AS u_{w}_count")), "{w} count missing from {sql}");
            assert!(sql.contains(&format!("AS u_{w}_cost")), "{w} cost missing from {sql}");
            assert!(forwarded.contains(&format!("agg.u_{w}_count")), "{w} count not forwarded");
            assert!(forwarded.contains(&format!("agg.u_{w}_cost")), "{w} cost not forwarded");
        }
    }
}

#[cfg(test)]
mod time_window_tests {
    use super::*;
    use std::assert_matches;

    fn approx_eq(a: chrono::Duration, b: chrono::Duration, tol: chrono::Duration) -> bool {
        let diff = if a > b { a - b } else { b - a };
        diff <= tol
    }

    #[test]
    fn default_falls_back_to_default_days() {
        let w = TimeWindow::default();
        let (s, e) = w.resolve(7).expect("default rolling resolves");
        assert!(e > s);
        assert!(approx_eq(e - s, chrono::Duration::days(7), chrono::Duration::seconds(2)));
    }

    #[test]
    fn rolling_only_uses_days() {
        let w = TimeWindow { days: Some(3), ..Default::default() };
        let (s, e) = w.resolve(7).expect("rolling-only resolves");
        assert!(approx_eq(e - s, chrono::Duration::days(3), chrono::Duration::seconds(2)));
    }

    #[test]
    fn absolute_only_uses_inputs() {
        let s_in = Utc::now() - chrono::Duration::days(10);
        let e_in = Utc::now() - chrono::Duration::days(5);
        let w = TimeWindow { start: Some(s_in), end: Some(e_in), ..Default::default() };
        let (s, e) = w.resolve(7).expect("absolute resolves");
        assert_eq!(s, s_in);
        assert_eq!(e, e_in);
    }

    #[test]
    fn absolute_partial_defaults_end_to_now() {
        let s_in = Utc::now() - chrono::Duration::days(10);
        let w = TimeWindow { start: Some(s_in), ..Default::default() };
        let (s, e) = w.resolve(7).expect("partial absolute resolves");
        assert_eq!(s, s_in);
        assert!(e > s);
    }

    #[test]
    fn mix_modes_rejected() {
        let w = TimeWindow {
            days: Some(7),
            start: Some(Utc::now() - chrono::Duration::days(1)),
            end: None,
        };
        let err = w.resolve(7).expect_err("mixed mode rejected");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_matches!(err.code, ApiErrorCode::TimeWindowConflict);
    }

    #[test]
    fn days_outside_one_to_a_century_rejected() {
        for d in [0, -1, -100, MAX_WINDOW_DAYS + 1, i32::MAX] {
            let w = TimeWindow { days: Some(d), ..Default::default() };
            let err = w.resolve(7).expect_err("days out of range rejected");
            assert_matches!(err.code, ApiErrorCode::TimeWindowInvalid);
        }
        // Both bounds themselves resolve.
        for d in [1, MAX_WINDOW_DAYS] {
            assert!(TimeWindow { days: Some(d), ..Default::default() }.resolve(7).is_ok(), "{d}");
        }
    }

    #[test]
    fn inverted_range_rejected() {
        let s_in = Utc::now() - chrono::Duration::days(1);
        let e_in = Utc::now() - chrono::Duration::days(10);
        let w = TimeWindow { start: Some(s_in), end: Some(e_in), ..Default::default() };
        let err = w.resolve(7).expect_err("start>=end rejected");
        assert_matches!(err.code, ApiErrorCode::TimeWindowInvalid);
    }

    #[test]
    fn equal_start_end_rejected() {
        let t = Utc::now();
        let w = TimeWindow { start: Some(t), end: Some(t), ..Default::default() };
        let err = w.resolve(7).expect_err("start==end rejected");
        assert_matches!(err.code, ApiErrorCode::TimeWindowInvalid);
    }

    #[test]
    fn an_offset_resolves_between_zero_and_its_ceiling() {
        assert_eq!(resolve_offset(None), 0);
        assert_eq!(resolve_offset(Some(-1)), 0);
        assert_eq!(resolve_offset(Some(i64::MIN)), 0);
        assert_eq!(resolve_offset(Some(MAX_OFFSET)), MAX_OFFSET);
        assert_eq!(resolve_offset(Some(MAX_OFFSET + 1)), MAX_OFFSET);
        assert_eq!(resolve_offset(Some(i64::MAX)), MAX_OFFSET);
        // Every overfetch `offset + limit + 1` stays in range at the ceiling.
        let (limit, offset) = PageQuery { limit: Some(i64::MAX), offset: Some(i64::MAX) }.resolve();
        assert!(offset.checked_add(limit).and_then(|n| n.checked_add(1)).is_some());
    }

    #[test]
    fn a_merged_list_answers_down_to_its_deepest_page_and_no_further() {
        assert!(check_merged_offset(0).is_ok());
        assert!(check_merged_offset(MAX_MERGED_OFFSET).is_ok());
        let err = check_merged_offset(MAX_MERGED_OFFSET + 1).expect_err("one past the deepest page");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_matches!(err.code, ApiErrorCode::PageTooDeep);
        assert_matches!(check_merged_offset(MAX_OFFSET).map_err(|e| e.code), Err(ApiErrorCode::PageTooDeep));
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[test]
    fn an_address_is_stored_trimmed_and_ascii_lower_cased() {
        assert_eq!(normalize_email("  Ada.Lovelace@Contoso.COM "), "ada.lovelace@contoso.com");
        assert_eq!(normalize_email("ada@corp.test"), "ada@corp.test");
    }

    /// A non-ASCII look-alike is a different address, never folded onto one.
    #[test]
    fn only_ascii_letters_fold() {
        assert_eq!(normalize_email("\u{212A}ate@corp.test"), "\u{212A}ate@corp.test");
        assert_ne!(normalize_email("\u{212A}ate@corp.test"), normalize_email("Kate@corp.test"));
    }

    #[test]
    fn a_plain_address_yields_its_domain() {
        assert_eq!(address_domain("ada@corp.test"), Some("corp.test"));
        assert_eq!(address_domain("Ada.Lovelace+x@Corp.Test"), Some("Corp.Test"));
    }

    /// Anything a last-`@` split would read one way and a mail system another.
    #[test]
    fn an_ambiguous_or_malformed_address_has_no_domain() {
        for bad in [
            "mallory@evil.test@corp.test",
            "ada",
            "@corp.test",
            "ada@",
            "ada @corp.test",
            "ada@corp.test\n",
            "",
        ] {
            assert_eq!(address_domain(bad), None, "{bad:?}");
        }
    }

    /// The allowlist judges the one domain the address has, and refuses an
    /// address with two — the positive control is the same allowlist admitting
    /// a plain address in that domain.
    #[test]
    fn the_domain_allowlist_cannot_be_reached_through_a_second_at() {
        let allowed = Some(vec!["corp.test".to_string()]);
        assert!(check_allowed_domains("ada@corp.test", &allowed).is_ok());
        assert!(check_allowed_domains("ada@CORP.test", &allowed).is_ok());
        assert!(check_allowed_domains("mallory@evil.test@corp.test", &allowed).is_err());
        assert!(check_allowed_domains("mallory@evil.test", &allowed).is_err());
    }
}

#[cfg(test)]
pub(crate) mod db_unavailable_tests {
    use super::db_unavailable;

    /// A Postgres error carrying `code`, as the driver would surface it.
    #[derive(Debug)]
    struct Pg(&'static str);
    impl std::fmt::Display for Pg {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "sqlstate {}", self.0)
        }
    }
    impl std::error::Error for Pg {}
    impl sqlx::error::DatabaseError for Pg {
        fn message(&self) -> &str {
            self.0
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(self.0.into())
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }
    pub(crate) fn pg(code: &'static str) -> sqlx::Error {
        sqlx::Error::Database(Box::new(Pg(code)))
    }

    /// The database could not be asked → an outage; everything else — a schema
    /// mismatch after a rollback, a revoked grant, a row that does not decode —
    /// is a fault, or a client retrying 503s would retry it forever. Each
    /// outage class sits beside a neighbour that is not one.
    #[test]
    fn only_a_database_that_could_not_be_asked_is_an_outage() {
        for outage in [
            sqlx::Error::PoolTimedOut,
            sqlx::Error::PoolClosed,
            sqlx::Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
            pg("08006"), // connection failure
            pg("08000"),
            pg("57P01"), // admin shutdown
            pg("57P02"),
            pg("57P03"), // cannot connect now
            pg("53300"), // too many connections
            pg("57014"), // statement timeout — an overloaded database
        ] {
            assert!(db_unavailable(&outage), "{outage} is an outage");
        }
        for fault in [
            sqlx::Error::RowNotFound,
            sqlx::Error::ColumnNotFound("last_seen_version".into()),
            pg("42703"), // undefined column — a rollback across a schema change
            pg("42501"), // insufficient privilege — a revoked grant
            pg("57P04"), // beside 57P01–57P03
            pg("53200"), // out of memory — beside 53300
            pg("09000"), // beside class 08
        ] {
            assert!(!db_unavailable(&fault), "{fault} is not an outage");
        }
    }
}

#[cfg(test)]
mod catalog_join_tests {
    use super::catalog_join;

    /// Every catalog lookup matches the model's key as a column of the fenced
    /// `catalog_key` lateral, never as `canonical_catalog_key(<outer row>)`
    /// inline: PostgreSQL 18.7 does not use the inline form as an index
    /// condition, and each lookup then reads the tenant's whole catalog.
    #[test]
    fn every_catalog_lookup_reads_the_key_from_the_fenced_lateral() {
        let sql = catalog_join("m", "s").split_whitespace().collect::<Vec<_>>().join(" ");
        let fence = "SELECT canonical_catalog_key(m.upstream_model) AS model_key OFFSET 0 ) catalog_key ON true";
        assert!(sql.contains(fence), "the key's fenced lateral is missing:\n{sql}");
        assert_eq!(
            sql.matches("canonical_catalog_key(").count(),
            1,
            "a lookup computes the key inline instead of reading `catalog_key.model_key`:\n{sql}"
        );
        // One read per lookup: the capability row, its reasoning flag, the price.
        assert_eq!(sql.matches("model_key = catalog_key.model_key").count(), 3, "{sql}");
        // The fence comes before every lookup that reads it.
        let (fenced, lookups) = (sql.find(fence).unwrap_or(usize::MAX), sql.find("FROM model_catalog").unwrap_or(0));
        assert!(fenced < lookups, "the key is computed after a lookup reads it:\n{sql}");
    }
}
