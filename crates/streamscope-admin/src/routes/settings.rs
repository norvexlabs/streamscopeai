//! System settings — feature flags, retention, agent config, and DB statistics.
//!
//! Key-value settings stored in `system_settings` (tenant-scoped, PK is
//! `(key, tenant_id)`). Includes agent configuration, retention days, app
//! registry, tool risk rules, and custom feature flags. Sensitive keys like
//! `agent_api_key` are encrypted at rest and filtered from list responses.

use crate::db::Global;
use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::{ApiError, ApiErrorResponse};
use crate::AdminState;
use crate::db::tenant::{Scoped, TenantConn, TenantId};

// The internal proxy↔admin config-sync channel uses an untyped HashMap in
// `ConfigResponse.settings` — that's a separate WS protocol.

// ---------------------------------------------------------------------------
// TenantSettings — typed wire shape for GET/PATCH /api/v1/admin/settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

/// What a failing transform script does to the request it runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScriptFailMode {
    /// The request goes on without the script's change.
    Open,
    /// The request is refused.
    Closed,
}

/// The tenant's settings as they apply: what it stored, over the built-in
/// defaults. The wire shape of `GET /api/v1/admin/settings`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TenantSettings {
    // --- Core feature flags ---
    pub healing_enabled: bool,
    pub debug_mode: bool,
    pub audit_enabled: bool,
    pub content_logging_enabled: bool,
    pub sanitize_tool_names: bool,

    // --- Runtime tuning ---
    pub log_level: LogLevel,
    pub script_fail_mode: ScriptFailMode,
    pub stream_idle_timeout_secs: u64,
    pub retention_days: i64,

    // --- Agent configuration ---
    pub agent_enabled: bool,
    pub agent_interval_secs: u64,
    pub agent_session_cooldown_mins: i64,
    /// When true, the agent only runs analysis cycles whose current UTC
    /// hour falls inside `[agent_run_window_start_hour_utc,
    /// agent_run_window_end_hour_utc)`. Outside the window, cycles are
    /// skipped with a log line. Lets operators reserve agent load for
    /// off-hours on shared on-premise LLMs.
    pub agent_run_window_enabled: bool,
    /// Window start hour in UTC (0..=23 inclusive). When `start < end` the
    /// window is `[start, end)`; when `start > end` it wraps past midnight
    /// (`[start, 24) ∪ [0, end)`). `start == end` disables the window
    /// (treated as empty).
    pub agent_run_window_start_hour_utc: i32,
    /// Window end hour in UTC (0..=23 inclusive, exclusive bound). See
    /// `agent_run_window_start_hour_utc` for wrap-around semantics.
    pub agent_run_window_end_hour_utc: i32,

    // --- Default per-key budgets (RPM/TPM have no tenant default — unset = unlimited) ---
    pub default_daily_budget: f64,
    pub default_monthly_budget: f64,

    // --- Org-total ceiling (the tenant's OWN cap, not a workspace default) ---
    /// Daily ceiling across every workspace in the tenant, in the tenant's
    /// accounting currency. `0` = uncapped.
    /// Distinct from `default_daily_budget`, which is only the value a
    /// workspace inherits when it sets none: this one caps the organisation.
    pub tenant_daily_budget: f64,
    /// Monthly ceiling across every workspace in the tenant, in the tenant's
    /// accounting currency. `0` = uncapped.
    pub tenant_monthly_budget: f64,
    /// `"enforce"` (default) rejects a request once the org total is over cap;
    /// `"alert_only"` keeps accruing and still fires the crossing notification,
    /// without blocking.
    pub tenant_budget_mode: crate::limits::BudgetMode,
    /// The percent of a budget (the organisation's, a workspace's, a member's,
    /// a key's) from which it is "approaching": the notification, the
    /// Dashboard's tile and the meters.
    pub budget_alert_percent: u32,

    // --- Agent loop guard (the tenant default; a workspace may set its own) ---
    /// What the gateway does when a request's history repeats a tool-call
    /// cycle: `off`, `observe` (badge only), `nudge` (add a note to the
    /// request), `stop` (nudge, then refuse tool calls at
    /// `loop_guard_stop_at`).
    pub loop_guard_mode: streamscope_core::config::loop_guard::LoopGuardMode,
    /// Repetitions of the cycle at which the note is added (≥ 2).
    pub loop_guard_nudge_at: u32,
    /// Repetitions at which tool calls are refused (≥ `loop_guard_nudge_at` +
    /// 2, ≤ 50).
    pub loop_guard_stop_at: u32,

    // --- Media blob storage ---
    pub media_blob_storage_enabled: bool,
    pub media_blob_max_size_mb: u64,

    // --- Access ---
    pub admin_group: String,

    // --- Public URLs (per-tenant override; SYSTEM-tenant row is the default) ---
    /// Public URL of the proxy gateway (scheme + host[:port], no trailing
    /// slash, no path). Used by Quickstart snippets, MCP OAuth audience,
    /// and MCP CORS allowlist. Empty/unset on a non-SYSTEM tenant means
    /// "inherit the SYSTEM default"; unset on SYSTEM means dependent
    /// surfaces fail closed for every tenant that doesn't override.
    pub proxy_public_url: Option<String>,
    /// Public URL of the admin/portal UI for this tenant. Used by login
    /// links, invite/email URLs, OIDC RP-initiated-logout post-redirect,
    /// MCP OAuth admin redirect, admin/portal CORS allow-list. Same layering
    /// rules as `proxy_public_url`.
    pub admin_public_url: Option<String>,
    /// Public URL of the admin-API for external scripting / CLI access.
    /// Caddy serves the admin-API at this FQDN; operators set this value
    /// so the UI can display the canonical script-callable URL (copy-out
    /// for `curl` / SDKs). Not in any CORS allowlist — scripts aren't
    /// browsers, and the UI calls the admin-API same-origin through the
    /// SvelteKit proxy at `admin_public_url`. Same layering rules as
    /// `proxy_public_url` (per-tenant override over SYSTEM default).
    pub api_public_url: Option<String>,
}

/// Body of `PATCH /api/v1/admin/settings`: each setting to change, under the
/// name [`TenantSettings`] gives it. An absent one stays as it is; an explicit
/// `null` clears the tenant's own value, back to the default.
#[derive(Debug, Default, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateTenantSettings {
    // --- Core feature flags ---
    pub healing_enabled: Option<bool>,
    pub debug_mode: Option<bool>,
    pub audit_enabled: Option<bool>,
    pub content_logging_enabled: Option<bool>,
    pub sanitize_tool_names: Option<bool>,

    // --- Runtime tuning ---
    pub log_level: Option<LogLevel>,
    pub script_fail_mode: Option<ScriptFailMode>,
    pub stream_idle_timeout_secs: Option<u64>,
    pub retention_days: Option<i64>,

    // --- Agent configuration ---
    pub agent_enabled: Option<bool>,
    pub agent_interval_secs: Option<u64>,
    pub agent_session_cooldown_mins: Option<i64>,
    pub agent_run_window_enabled: Option<bool>,
    pub agent_run_window_start_hour_utc: Option<i32>,
    pub agent_run_window_end_hour_utc: Option<i32>,

    // --- Default per-key budgets (RPM/TPM have no tenant default — unset = unlimited) ---
    pub default_daily_budget: Option<f64>,
    pub default_monthly_budget: Option<f64>,

    // --- Org-total ceiling (the tenant's OWN cap, not a workspace default) ---
    pub tenant_daily_budget: Option<f64>,
    pub tenant_monthly_budget: Option<f64>,
    pub tenant_budget_mode: Option<crate::limits::BudgetMode>,
    pub budget_alert_percent: Option<u32>,

    // --- Agent loop guard (the tenant default; a workspace may set its own) ---
    pub loop_guard_mode: Option<streamscope_core::config::loop_guard::LoopGuardMode>,
    pub loop_guard_nudge_at: Option<u32>,
    pub loop_guard_stop_at: Option<u32>,

    // --- Media blob storage ---
    pub media_blob_storage_enabled: Option<bool>,
    pub media_blob_max_size_mb: Option<u64>,

    // --- Access ---
    pub admin_group: Option<String>,

    // --- Public URLs (per-tenant override; SYSTEM-tenant row is the default) ---
    pub proxy_public_url: Option<String>,
    pub admin_public_url: Option<String>,
    pub api_public_url: Option<String>,
}

/// The numbers a setting accepts, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NumberRange {
    pub min: i64,
    pub max: i64,
}

impl NumberRange {
    const fn new(min: i64, max: i64) -> Self {
        Self { min, max }
    }
}

macro_rules! setting_ranges {
    ($($key:ident: $min:expr, $max:expr;)+) => {
        /// What each bounded setting accepts, as the save checks it.
        #[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
        pub struct SettingRanges {
            $(pub $key: NumberRange,)+
        }

        /// The one table of the bounds: the save refuses by it, the answer states it.
        pub const SETTING_RANGES: SettingRanges = SettingRanges {
            $($key: NumberRange::new($min, $max),)+
        };

        /// The first setting of a save outside its bounds.
        fn out_of_range(payload: &UpdateTenantSettings) -> Option<String> {
            $(
                if let Some(value) = payload.$key {
                    let range = SETTING_RANGES.$key;
                    if !i64::try_from(value).is_ok_and(|v| (range.min..=range.max).contains(&v)) {
                        return Some(format!(
                            "{} must be between {} and {} (got {value})",
                            stringify!($key), range.min, range.max
                        ));
                    }
                }
            )+
            None
        }
    };
}

setting_ranges! {
    // A gateway takes the stored value as it is, and 0 would cut every stream.
    stream_idle_timeout_secs: 1, 86_400;
    // Fewer days than one would purge everything; more overflow the purge's cutoff.
    retention_days: 1, crate::retention::RETENTION_DAYS_MAX;
    agent_interval_secs: 60, 2_592_000;
    agent_session_cooldown_mins: 0, 525_600;
    agent_run_window_start_hour_utc: 0, 23;
    agent_run_window_end_hour_utc: 0, 23;
    media_blob_max_size_mb: 1, 10_240;
    budget_alert_percent: *crate::limits::BUDGET_ALERT_PERCENTS.start() as i64, *crate::limits::BUDGET_ALERT_PERCENTS.end() as i64;
}

/// Read-only effective values after layering tenant override over the SYSTEM
/// default. The keys mirror SYSTEM-defaulted entries on `TenantSettings`. A
/// `None` entry means *neither* layer is configured — the dependent surface
/// fails closed for this tenant. Generic carrier: any future
/// SYSTEM-defaulted setting lands here too.
#[derive(Debug, Default, Clone, Serialize, Deserialize, ToSchema)]
pub struct InheritedDefaults {
    pub proxy_public_url: Option<String>,
    pub admin_public_url: Option<String>,
    pub api_public_url: Option<String>,
}

impl InheritedDefaults {
    /// Derived read-only value: the exact redirect URI to register at an
    /// external IdP for per-user upstream MCP OAuth. Rides the resolved API
    /// origin (`api_public_url`, falling back to `admin_public_url` — the
    /// shared OAuth discovery-origin rule). `None` when neither origin is
    /// configured; the UI shows a configuration hint instead.
    pub(crate) fn mcp_oauth_redirect_uri(&self) -> Option<String> {
        crate::tenant_public_url::OauthDiscoveryOrigins::from_layered(
            self.admin_public_url.clone(),
            self.api_public_url.clone(),
        )
        .map(|o| super::portal_mcp_connections::oauth_callback_uri(&o.api))
    }
}

/// Wire shape for `GET /api/v1/admin/settings`. Bundles the writable per-tenant
/// `TenantSettings` with the read-only `inherited` block so the UI can show
/// "Currently inheriting `<X>`" chips without a follow-up call.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GetSettingsResponse {
    #[serde(flatten)]
    pub settings: TenantSettings,
    /// What each bounded number may be.
    pub ranges: SettingRanges,
    pub inherited: InheritedDefaults,
    /// Read-only derived value — see [`InheritedDefaults::mcp_oauth_redirect_uri`].
    pub mcp_oauth_redirect_uri: Option<String>,
}

impl TenantSettings {
    /// Derive the defaulted settings from a `TenantConfig`. Used as the base in
    /// `get_settings` so empty DB rows still yield a complete response.
    pub fn from_tenant_config(cfg: &streamscope_core::config::TenantConfig) -> Self {
        Self {
            healing_enabled: cfg.healing_enabled,
            debug_mode: cfg.debug_mode,
            audit_enabled: cfg.audit_enabled,
            content_logging_enabled: cfg.content_logging_enabled,
            sanitize_tool_names: cfg.sanitize_tool_names,
            log_level: LogLevel::Info,
            script_fail_mode: match cfg.script_fail_mode() {
                streamscope_core::scripting::ScriptFailMode::Open => ScriptFailMode::Open,
                streamscope_core::scripting::ScriptFailMode::Closed => ScriptFailMode::Closed,
            },
            stream_idle_timeout_secs: cfg.stream_idle_timeout_secs,
            retention_days: crate::retention::DEFAULT_RETENTION_DAYS,
            agent_enabled: false,
            agent_interval_secs: crate::agent::DEFAULT_AGENT_INTERVAL_SECS,
            agent_session_cooldown_mins: crate::agent::DEFAULT_AGENT_SESSION_COOLDOWN_MINS,
            agent_run_window_enabled: false,
            agent_run_window_start_hour_utc: 22,
            agent_run_window_end_hour_utc: 6,
            default_daily_budget: 0.0,
            default_monthly_budget: 0.0,
            tenant_daily_budget: 0.0,
            tenant_monthly_budget: 0.0,
            tenant_budget_mode: crate::limits::BudgetMode::Enforce,
            budget_alert_percent: crate::limits::DEFAULT_BUDGET_ALERT_PERCENT,
            loop_guard_mode: cfg.loop_guard.mode,
            loop_guard_nudge_at: cfg.loop_guard.nudge_at,
            loop_guard_stop_at: cfg.loop_guard.stop_at,
            media_blob_storage_enabled: cfg.media_blob_storage_enabled,
            media_blob_max_size_mb: cfg.media_blob_max_size_mb,
            admin_group: String::new(),
            proxy_public_url: None,
            admin_public_url: None,
            api_public_url: None,
        }
    }
}

/// The settings keys an explicit `null` clears: every field of
/// [`UpdateTenantSettings`], read from its serialized form (every field
/// serializes, `null` included).
static CLEARABLE_SETTING_KEYS: std::sync::LazyLock<std::collections::HashSet<String>> =
    std::sync::LazyLock::new(|| match serde_json::to_value(UpdateTenantSettings::default()) {
        Ok(serde_json::Value::Object(m)) => m.into_iter().map(|(k, _)| k).collect(),
        _ => std::collections::HashSet::new(),
    });

/// Whether a settings save may write the tenant's agent loop guard: it names
/// none of its keys, or all three — set and valid together, or all `null`.
fn loop_guard_save(
    raw: &serde_json::Map<String, serde_json::Value>,
    payload: &UpdateTenantSettings,
) -> Result<(), &'static str> {
    let named = crate::limits::LOOP_GUARD_KEYS.iter().filter(|k| raw.contains_key(**k)).count();
    if named == 0 {
        return Ok(());
    }
    if named != crate::limits::LOOP_GUARD_KEYS.len() {
        return Err("its mode and two thresholds are saved together");
    }
    match (payload.loop_guard_mode, payload.loop_guard_nudge_at, payload.loop_guard_stop_at) {
        (None, None, None) => Ok(()),
        (Some(mode), Some(nudge_at), Some(stop_at)) => {
            streamscope_core::config::loop_guard::LoopGuardSettings { mode, nudge_at, stop_at }.validate()
        }
        _ => Err("its mode and two thresholds are all set, or all null"),
    }
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(get_settings, update_settings))
        .routes(routes!(get_db_stats))
        // Maintenance — housekeeping verbs
        .routes(routes!(trigger_purge))
        .routes(routes!(wipe_audit_sessions))
}

#[cfg(test)]
mod db_stats_tests {
    use super::*;
    use crate::db::tenant::TenantId;

    /// The whole database's storage is the platform's to see; an organisation
    /// sharing it is not shown it. The SYSTEM side is the positive control.
    #[test]
    fn only_the_platform_sees_the_whole_databases_storage() {
        assert!(sees_platform_storage(TenantId::SYSTEM));
        assert!(!sees_platform_storage(TenantId::from_credential(uuid::Uuid::from_u128(0xacde))));
    }
}

#[cfg(test)]
mod tenant_settings_tests {
    use super::*;

    /// The write names every setting the answer has, and each can be cleared. A
    /// field hidden from the serialized form (a `skip_serializing_if`) would
    /// otherwise make its `null` a silent no-op.
    #[test]
    fn every_setting_answered_can_be_written_and_cleared() {
        use utoipa::PartialSchema;
        let names = |schema: serde_json::Value| {
            let mut names: Vec<String> = schema["properties"].as_object().expect("properties").keys().cloned().collect();
            names.sort();
            names
        };
        let answered = names(serde_json::to_value(TenantSettings::schema()).expect("schema serialises"));
        let mut clearable: Vec<String> = CLEARABLE_SETTING_KEYS.iter().cloned().collect();
        clearable.sort();
        assert!(clearable.len() > 20, "only {} clearable keys", clearable.len());
        assert_eq!(answered, clearable);
    }

    /// Both ends of every bound, and one past each.
    #[test]
    fn a_number_outside_its_bounds_is_refused() {
        let ranges = serde_json::to_value(SETTING_RANGES).expect("serialises");
        for (key, range) in ranges.as_object().expect("an object") {
            let (min, max) = (range["min"].as_i64().expect("min"), range["max"].as_i64().expect("max"));
            let refused = |v: i64| match serde_json::from_value::<UpdateTenantSettings>(serde_json::json!({ key: v })) {
                Ok(payload) => out_of_range(&payload),
                // An unsigned setting does not even read a negative number.
                Err(e) => Some(e.to_string()),
            };
            assert_eq!(refused(min), None, "{key}");
            assert_eq!(refused(max), None, "{key}");
            assert!(refused(min - 1).is_some(), "{key} accepts {}", min - 1);
            assert!(refused(max + 1).is_some_and(|m| m.contains(key.as_str())), "{key} accepts {}", max + 1);
        }
        assert_eq!(out_of_range(&UpdateTenantSettings::default()), None);
    }

    /// The defaults a tenant starts with are values it could save.
    #[test]
    fn the_defaults_are_inside_their_bounds() {
        let defaults = TenantSettings::from_tenant_config(&streamscope_core::config::TenantConfig::default());
        let save: UpdateTenantSettings =
            serde_json::from_value(serde_json::to_value(defaults).expect("serialises")).expect("a save");
        assert_eq!(out_of_range(&save), None);
    }

    /// A name that is no setting is refused, never dropped without a word.
    #[test]
    fn an_unknown_setting_is_refused() {
        for body in [serde_json::json!({ "app_registry": [] }), serde_json::json!({ "log_level": "spam" })] {
            assert!(serde_json::from_value::<UpdateTenantSettings>(body.clone()).is_err(), "{body}");
        }
    }

    /// Ensure TenantSettings round-trips: default TenantConfig → TenantSettings →
    /// JSON → TenantSettings. Fails loudly if a field is added to TenantConfig but
    /// not surfaced, or vice versa.
    #[test]
    fn round_trip_from_default_tenant_config() {
        let cfg = streamscope_core::config::TenantConfig::default();
        let settings = TenantSettings::from_tenant_config(&cfg);
        let json = serde_json::to_value(&settings).expect("serialize");
        let back: TenantSettings = serde_json::from_value(json.clone()).expect("deserialize");
        // Re-serializing must yield identical JSON — no silent field drops.
        let json_again = serde_json::to_value(&back).expect("reserialize");
        assert_eq!(json, json_again, "round-trip drift detected in TenantSettings");
    }

    /// A save names only what it changes: an empty one is valid.
    #[test]
    fn partial_update_deserializes() {
        let empty = serde_json::json!({});
        let partial: UpdateTenantSettings = serde_json::from_value(empty).expect("empty payload ok");
        assert!(partial.healing_enabled.is_none());
        let some = serde_json::json!({ "healing_enabled": true, "log_level": "debug" });
        let partial: UpdateTenantSettings = serde_json::from_value(some).expect("partial payload ok");
        assert_eq!(partial.healing_enabled, Some(true));
        assert_eq!(partial.log_level, Some(LogLevel::Debug));
        assert!(partial.debug_mode.is_none());
    }

    /// A loop-guard save names all three keys or none.
    #[test]
    fn a_loop_guard_save_names_all_three_keys_or_none() {
        let save = |body: serde_json::Value| {
            let payload: UpdateTenantSettings = serde_json::from_value(body.clone()).expect("body");
            loop_guard_save(body.as_object().expect("object"), &payload)
        };
        assert_eq!(save(serde_json::json!({})), Ok(()));
        assert_eq!(save(serde_json::json!({ "loop_guard_mode": "stop", "loop_guard_nudge_at": 3, "loop_guard_stop_at": 8 })), Ok(()));
        assert_eq!(save(serde_json::json!({ "loop_guard_mode": null, "loop_guard_nudge_at": null, "loop_guard_stop_at": null })), Ok(()));
        // A part of it, or a mix of values and nulls: refused.
        assert!(save(serde_json::json!({ "loop_guard_stop_at": 30 })).is_err());
        assert!(save(serde_json::json!({ "loop_guard_mode": null, "loop_guard_nudge_at": 3, "loop_guard_stop_at": 8 })).is_err());
        // Whole but out of bounds: refused, and its boundary accepted.
        assert!(save(serde_json::json!({ "loop_guard_mode": "stop", "loop_guard_nudge_at": 3, "loop_guard_stop_at": 4 })).is_err());
        assert_eq!(save(serde_json::json!({ "loop_guard_mode": "stop", "loop_guard_nudge_at": 3, "loop_guard_stop_at": 5 })), Ok(()));
    }

    #[test]
    fn the_space_saved_is_the_part_of_the_copies_not_stored() {
        assert_eq!(savings_pct(25, 100), 75.0);
        assert_eq!(savings_pct(100, 100), 0.0);
        assert_eq!(savings_pct(0, 0), 0.0);
        // A store that still holds bodies nothing names saves nothing, not less.
        assert_eq!(savings_pct(120, 100), 0.0);
    }

    /// `api_public_url` round-trips through the typed shape alongside the
    /// other two public URLs. Regression guard for the field being silently
    /// dropped on serialize/deserialize.
    #[test]
    fn api_public_url_round_trips() {
        let payload = serde_json::json!({
            "proxy_public_url": "https://gw.example.com",
            "admin_public_url": "https://admin.example.com",
            "api_public_url": "https://api.example.com",
        });
        let parsed: UpdateTenantSettings = serde_json::from_value(payload).expect("deserialize");
        assert_eq!(parsed.proxy_public_url.as_deref(), Some("https://gw.example.com"));
        assert_eq!(parsed.admin_public_url.as_deref(), Some("https://admin.example.com"));
        assert_eq!(parsed.api_public_url.as_deref(), Some("https://api.example.com"));
        let back = serde_json::to_value(&parsed).expect("serialize");
        assert_eq!(back.get("api_public_url").and_then(|v| v.as_str()), Some("https://api.example.com"));
    }
}

#[derive(Serialize, ToSchema)]
pub struct TableStats {
    pub name: String,
    /// The planner's estimate, over every organisation's rows.
    pub rows: i64,
    pub size_bytes: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partitions: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub struct ContentDedupStats {
    pub unique_messages: i64,
    pub total_message_refs: i64,
    pub stored_bytes: i64,
    pub projected_bytes: i64,
    pub savings_pct: f64,
}

/// Media dedup stats, the same shape as [`ContentDedupStats`]: `savings_pct` is
/// what `stored_bytes` saves of `projected_bytes`.
#[derive(Serialize, ToSchema)]
pub struct MediaDedupStats {
    /// Stored blobs, each once however many requests carry it.
    pub total_blobs: i64,
    /// Distinct contents among them: one content kept under two blob types is
    /// two blobs.
    pub unique_hashes: i64,
    /// References to stored blobs from live audit rows.
    pub total_refs: i64,
    pub stored_bytes: i64,
    /// What a copy per reference would take.
    pub projected_bytes: i64,
    pub savings_pct: f64,
}

/// Tool-definition dedup stats. Mirrors `ContentDedupStats` shape.
/// `total_tool_set_refs` is the sum of hash references from both
/// `conversation_turns.tools_available_hash` and `tools_effective_hash`.
/// `stored_bytes` is the deduplicated side-table payload size;
/// `projected_bytes` is what the in-row JSONB shape would have cost.
#[derive(Serialize, ToSchema)]
pub struct ToolsDedupStats {
    pub unique_tool_sets: i64,
    pub total_tool_set_refs: i64,
    pub stored_bytes: i64,
    pub projected_bytes: i64,
    pub savings_pct: f64,
}

/// How much of `projected` bytes storing `stored` saves, as a percentage: never
/// negative, and 0 of nothing.
fn savings_pct(stored: i64, projected: i64) -> f64 {
    if projected <= 0 {
        return 0.0;
    }
    ((1.0 - stored as f64 / projected as f64) * 100.0).max(0.0)
}

/// The whole database's storage, every organisation's rows together.
#[derive(Serialize, ToSchema)]
pub struct PlatformStorage {
    pub tables: Vec<TableStats>,
    pub total_db_size_bytes: i64,
}

#[derive(Serialize, ToSchema)]
pub struct DbStatsResponse {
    /// The whole database's size and its largest tables: present for the
    /// platform (the SYSTEM organisation) only. An organisation's own share of
    /// a table is not measured, and the whole is not an organisation's to see.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformStorage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_dedup: Option<ContentDedupStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_dedup: Option<MediaDedupStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools_dedup: Option<ToolsDedupStats>,
}

#[utoipa::path(
    get,
    path = "/settings",
    tag = "Settings",
    responses(
        (status = 200, description = "Current tenant settings", body = GetSettingsResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_settings(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
) -> Result<Json<GetSettingsResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    let settings = load_merged_settings(db.conn(), tenant_id).await?;
    drop(db);
    let inherited = load_inherited_defaults(&state.db, tenant_id).await?;
    let mcp_oauth_redirect_uri = inherited.mcp_oauth_redirect_uri();
    Ok(Json(GetSettingsResponse { settings, ranges: SETTING_RANGES, inherited, mcp_oauth_redirect_uri }))
}

/// Build the read-only `inherited` block on the settings GET. Each field is
/// the layered effective value (override ?? SYSTEM default) for the matching
/// `system_settings` key. `None` means *neither* layer is configured.
pub(crate) async fn load_inherited_defaults(
    pool: &crate::db::Db,
    tenant_id: TenantId,
) -> Result<InheritedDefaults, ApiError> {
    use crate::tenant_public_url::{try_resolve_public_url, PublicUrlKey};
    Ok(InheritedDefaults {
        proxy_public_url: try_resolve_public_url(pool, tenant_id, PublicUrlKey::Proxy).await?,
        admin_public_url: try_resolve_public_url(pool, tenant_id, PublicUrlKey::Admin).await?,
        api_public_url: try_resolve_public_url(pool, tenant_id, PublicUrlKey::Api).await?,
    })
}

/// Read system_settings rows for the tenant, layer them over `TenantConfig`
/// defaults, and project into the typed `TenantSettings` wire shape. Shared
/// by `get_settings` and `update_settings` so the PATCH response reflects the
/// full merged state after upsert rather than just the partial payload.
///
/// Stale DB rows written under pre-rework free-form JSON shapes (e.g. an old
/// `tool_rules` structure) would otherwise crash the whole handler.
/// Each override is applied and validated individually; any row that fails
/// to project is logged and dropped, so a single bad field can't take the
/// settings page offline.
async fn load_merged_settings(
    conn: &mut Scoped,
    tenant_id: TenantId,
) -> Result<TenantSettings, ApiError> {
    let rows = sqlx::query_as::<_, (String, serde_json::Value)>(
        // Admin-only keys (internal bookkeeping, secrets) never round-trip
        // through the public API.
        "SELECT key, value FROM system_settings \
          WHERE tenant_id = $1 AND NOT config_admin_only_setting(key) ORDER BY key",
    )
    .bind(tenant_id.as_uuid())
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("failed to load settings: {e}");
        ApiError::internal("internal error")
    })?;

    let defaults = streamscope_core::config::TenantConfig::default();
    let base_value = serde_json::to_value(TenantSettings::from_tenant_config(&defaults))
        .unwrap_or(serde_json::Value::Null);
    let mut base_map = match base_value {
        serde_json::Value::Object(m) => m,
        _ => {
            tracing::error!("TenantSettings defaults did not serialize to a JSON object");
            return Err(ApiError::internal("internal error"));
        }
    };

    for (key, value) in rows {
        let mut candidate = base_map.clone();
        candidate.insert(key.clone(), value);
        match serde_json::from_value::<TenantSettings>(serde_json::Value::Object(candidate.clone())) {
            Ok(_) => {
                base_map = candidate;
            }
            Err(e) => {
                tracing::warn!("dropping stale/invalid setting '{key}' for tenant {tenant_id}: {e}");
            }
        }
    }

    let mut settings: TenantSettings =
        serde_json::from_value(serde_json::Value::Object(base_map)).map_err(|e| {
            tracing::error!("failed to project TenantSettings from defaults: {e}");
            ApiError::internal("internal error")
        })?;
    // The agent loop guard as the gateways run it: a stored combination that
    // fails validation runs the built-in default whole, and is shown so.
    let guard = crate::limits::load_tenant_loop_guard(conn).await.map_err(|e| {
        tracing::error!("failed to load the agent loop guard: {e}");
        ApiError::internal("internal error")
    })?;
    settings.loop_guard_mode = guard.mode;
    settings.loop_guard_nudge_at = guard.nudge_at;
    settings.loop_guard_stop_at = guard.stop_at;
    Ok(settings)
}

#[utoipa::path(
    patch,
    path = "/settings",
    tag = "Settings",
    request_body = UpdateTenantSettings,
    responses(
        (status = 200, description = "Settings updated", body = GetSettingsResponse),
        (status = 400, description = "An unknown setting, or a value it does not accept", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_settings(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Json(raw): Json<serde_json::Value>,
) -> Result<Json<GetSettingsResponse>, ApiError> {
    let tenant_id = db.tenant_id();

    // Effective settings before the write, for the audit before/after diff
    // (secret-shaped fields are scrubbed centrally by the audit middleware).
    let before_settings = load_merged_settings(db.conn(), tenant_id).await.ok();

    // The raw JSON map is kept beside the typed body: it tells "key absent"
    // (no-op) from "key explicitly null" (the stored value is deleted, and the
    // default applies again). `Option<T>` reads both as `None`.
    let raw_map: &serde_json::Map<String, serde_json::Value> = match &raw {
        serde_json::Value::Object(m) => m,
        _ => return Err(ApiError::bad_request("settings body must be a JSON object")),
    };
    // The rules are a collection of their own, not a setting: two write paths
    // over the same rows would each miss what the other wrote.
    if raw_map.contains_key("tool_rules") {
        return Err(ApiError::bad_request(
            "tool_rules is managed at /api/v1/admin/tool-rules — per-rule CRUD only",
        )
        .code(super::ApiErrorCode::ToolRiskConfigReadOnly));
    }
    let payload: UpdateTenantSettings = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::bad_request(format!("invalid settings body: {e}")).code(super::ApiErrorCode::SettingInvalid)
    })?;
    if let Some(reason) = out_of_range(&payload) {
        return Err(ApiError::bad_request(reason).code(super::ApiErrorCode::SettingInvalid));
    }
    // A negative budget would read as "uncapped" (enforcement gates on
    // `> 0`), which is not what an operator typing one means.
    for (key, budget) in [
        ("tenant_daily_budget", payload.tenant_daily_budget),
        ("tenant_monthly_budget", payload.tenant_monthly_budget),
        ("default_daily_budget", payload.default_daily_budget),
        ("default_monthly_budget", payload.default_monthly_budget),
    ] {
        if budget.is_some_and(|n| n < 0.0) {
            return Err(ApiError::bad_request(format!(
                "{key} must not be negative (0 = uncapped)"
            ))
            .code(super::ApiErrorCode::SettingInvalid));
        }
    }
    // The agent loop guard's three keys are one setting, saved whole: all
    // three set (validated together) or all three `null` (cleared together,
    // back to the built-in default). A save never merges over what is stored,
    // so no read stands between two saves.
    loop_guard_save(raw_map, &payload).map_err(|e| {
        ApiError::bad_request(format!("agent loop guard: {e}")).code(super::ApiErrorCode::InvalidLoopGuard)
    })?;

    // SYSTEM-tenant write guard: SYSTEM never proxies traffic, so most
    // per-tenant settings are no-ops there. Reject any key outside the
    // SYSTEM-meaningful allowlist (platform-default URLs + log_level).
    // Runs after the value checks, so a malformed value gets its own code.
    if tenant_id == TenantId::SYSTEM {
        const SYSTEM_ALLOWED: &[&str] = &[
            "proxy_public_url",
            "admin_public_url",
            "api_public_url",
            "log_level",
        ];
        for key in raw_map.keys() {
            if !SYSTEM_ALLOWED.contains(&key.as_str()) {
                return Err(ApiError::bad_request(format!(
                    "setting '{key}' is not meaningful on the SYSTEM tenant — \
                     only platform-default keys are accepted here"
                ))
                .code(super::ApiErrorCode::SettingNotMeaningfulForSystem));
            }
        }
    }

    // Explicit `null` on a scalar key clears the tenant's override (deletes the
    // row), so the setting reads its built-in default again — the public URLs
    // inherit the SYSTEM tenant's.
    let clears: Vec<&String> = raw_map
        .iter()
        .filter(|(k, v)| v.is_null() && CLEARABLE_SETTING_KEYS.contains(k.as_str()))
        .map(|(k, _)| k)
        .collect();

    // Public URL keys: a non-empty string upserts; empty string is rejected
    // (`null` clears, above). Validate any non-empty incoming URL before it
    // hits the DB.
    for label in ["proxy_public_url", "admin_public_url", "api_public_url"] {
        let Some(v) = raw_map.get(label) else { continue };
        if v.is_null() {
            continue;
        }
        let Some(s) = v.as_str() else {
            return Err(ApiError::bad_request(format!("{label} must be a string or null"))
                .code(super::ApiErrorCode::PublicUrlInvalid));
        };
        if s.is_empty() {
            return Err(ApiError::bad_request(format!(
                "{label}: empty string is not allowed; send null to clear the override"
            ))
            .code(super::ApiErrorCode::PublicUrlInvalid));
        }
        crate::tenant_public_url::validate_public_url(s).map_err(|mut e| {
            e.message = format!("{label}: {}", e.message);
            e
        })?;
    }

    // Project the partial struct to a flat key → value map. Skip None — that's
    // how PATCH-style partial updates thread through. (Clears are handled
    // separately via DELETE below.)
    let payload_map: serde_json::Map<String, serde_json::Value> = match serde_json::to_value(&payload) {
        Ok(serde_json::Value::Object(map)) => map.into_iter()
            .filter(|(_, v)| !v.is_null())
            .collect(),
        _ => serde_json::Map::new(),
    };

    // Apply the writes in one transaction. Each key is replaced wholesale from
    // the typed payload (last-write-wins is correct PATCH semantics) into its
    // `system_settings` row.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("begin settings tx: {e}");
        ApiError::internal("failed to update settings")
    })?;
    // An organisation ceiling that newly caps a window counts the spend already
    // made in it (crate::budget_seed). EVERY save writing a ceiling field takes
    // the tenant's ceiling lock — one that clears it as much as one that sets
    // it — so ceiling saves take turns and a save setting a cap reads the
    // committed ceiling of any save before it as its before: none can miss a
    // window another left uncapped. The lock orders the save, so failing to
    // take it fails the save. Only a save setting a positive cap can newly cap
    // a window: it alone reads the before (best-effort) and seeds.
    let writes_ceiling = payload.tenant_daily_budget.is_some() || payload.tenant_monthly_budget.is_some();
    if writes_ceiling {
        crate::budget_seed::lock_ceiling(&mut tx, tenant_id).await.map_err(|e| {
            tracing::error!("settings (ceiling lock): {e}");
            ApiError::internal("failed to update settings")
        })?;
    }
    let ceiling_before = if crate::budget_seed::sets_a_cap(payload.tenant_daily_budget, payload.tenant_monthly_budget) {
        crate::budget_seed::read_ceiling(&mut tx, tenant_id).await
    } else {
        None
    };

    // Clears: delete the override row, so the next read falls back to the
    // default.
    for key in &clears {
        sqlx::query(
            "DELETE FROM system_settings WHERE key = $1 AND tenant_id = $2",
        )
        .bind(key)
        .bind(tenant_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("failed to clear setting {key}: {e}");
            ApiError::internal("failed to update settings")
        })?;
    }

    // settings-blob-ok: every remaining key here is a SCALAR setting
    // (log_level, *_budget, *_public_url, feature flags, …) replaced wholesale
    // from the typed payload — last-write-wins PATCH semantics, never a
    // read-modify-write of a shared document, so a full replace cannot lose an
    // update. A collection is a table of its own, with its own routes.
    for (key, value) in &payload_map {
        sqlx::query(
            "INSERT INTO system_settings (key, tenant_id, value, updated_at) VALUES ($1, $2, $3, now())
             ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(key)
        .bind(tenant_id.as_uuid())
        .bind(value)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("failed to update setting {key}: {e}");
            ApiError::internal("failed to update settings")
        })?;
    }

    // An unchanged ceiling newly caps nothing: the seed reads the ceiling after
    // the write and stops there, before any spend is read.
    if let Some(before) = ceiling_before {
        crate::budget_seed::seed_organisation(&mut tx, tenant_id, before).await;
    }

    tx.commit().await.map_err(|e| {
        tracing::error!("commit settings tx: {e}");
        ApiError::internal("failed to update settings")
    })?;

    // Re-read the merged settings + inherited block so the caller doesn't
    // need a follow-up GET. Inherited values resolve through the layered public-URL reader; merged
    // settings use the RLS-scoped tenant connection.
    let settings = load_merged_settings(db.conn(), tenant_id).await?;
    drop(db);
    let inherited = load_inherited_defaults(&state.db, tenant_id).await?;

    audit_sink.record(before_settings.as_ref(), Some(&settings));

    let mcp_oauth_redirect_uri = inherited.mcp_oauth_redirect_uri();
    Ok(Json(GetSettingsResponse { settings, ranges: SETTING_RANGES, inherited, mcp_oauth_redirect_uri }))
}

#[utoipa::path(
    post,
    path = "/maintenance/purge-audit",
    tag = "Settings",
    responses(
        (status = 200, description = "Purge completed", body = PurgeResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn trigger_purge(
    mut db: TenantConn,
) -> Result<Json<PurgeResponse>, ApiError> {
    match crate::retention::run_purge_tenant(db.conn()).await {
        Ok(summary) => Ok(Json(PurgeResponse {
            status: "ok".into(),
            summary,
        })),
        Err(e) => {
            tracing::error!("manual purge failed: {e}");
            Err(ApiError::internal("purge failed"))
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct PurgeResponse {
    pub status: String,
    pub summary: crate::retention::PurgeSummary,
}

#[utoipa::path(
    get,
    path = "/settings/db-stats",
    tag = "Settings",
    responses(
        (status = 200, description = "Database statistics: this organisation's deduplication, and for the platform (the SYSTEM organisation) the whole database's storage", body = DbStatsResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_db_stats(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
) -> Result<Json<DbStatsResponse>, ApiError> {
    let sees_platform = sees_platform_storage(db.tenant_id());
    let (mut db, platform) = db
        .released_for(&state.db, async {
            if sees_platform { platform_storage(&state).await.map(Some) } else { Ok(None) }
        })
        .await?;
    let platform = platform?;

    // Content dedup stats: queries tenant-scoped tables — use RLS connection.
    // Every turn records its history's length and stored size, so the logical
    // volume is a sum over turns, never a walk of their histories.
    let content_dedup = crate::audit_store::stats::message_dedup(db.conn())
    .await
    .ok()
    .and_then(|(unique, refs, stored, projected)| {
        if unique == 0 {
            None
        } else {
            Some(ContentDedupStats {
                unique_messages: unique,
                total_message_refs: refs,
                stored_bytes: stored,
                projected_bytes: projected,
                savings_pct: savings_pct(stored, projected),
            })
        }
    });

    // Media blob dedup stats — tenant-scoped via RLS. References are counted
    // where the purge looks for them: the blob_ref blocks of a media call and
    // the entries of a chat's media summary.
    let media_dedup = crate::audit_store::stats::media_dedup(db.conn())
    .await
    .ok()
    .and_then(|(total, unique, refs, stored, projected)| {
        (total > 0).then(|| MediaDedupStats {
            total_blobs: total,
            unique_hashes: unique,
            total_refs: refs,
            stored_bytes: stored,
            projected_bytes: projected,
            savings_pct: savings_pct(stored, projected),
        })
    });

    // Tool-definition dedup stats — unions ref counts across both
    // `tools_available_hash` and `tools_effective_hash`, so a turn with a
    // policy-modified effective set contributes two refs (and we get the
    // savings_pct that reflects both sides).
    let tools_dedup = crate::audit_store::stats::tool_definition_dedup(db.conn())
    .await
    .ok()
    .and_then(|(unique, refs, stored, projected)| {
        if unique == 0 {
            None
        } else {
            Some(ToolsDedupStats {
                unique_tool_sets: unique,
                total_tool_set_refs: refs,
                stored_bytes: stored,
                projected_bytes: projected,
                savings_pct: savings_pct(stored, projected),
            })
        }
    });

    Ok(Json(DbStatsResponse {
        platform,
        content_dedup,
        media_dedup,
        tools_dedup,
    }))
}

/// Whether the caller's organisation is shown the whole database's storage:
/// the platform alone. Every other organisation shares that database, so its
/// size and its tables' sizes say how much every other organisation uses.
fn sees_platform_storage(tenant: crate::db::tenant::TenantId) -> bool {
    tenant == crate::db::tenant::TenantId::SYSTEM
}

/// The whole database's size and its largest tables, read from the catalog.
async fn platform_storage(state: &AdminState) -> Result<PlatformStorage, ApiError> {
    let db_err = |e: sqlx::Error| {
        tracing::error!("db stats query failed: {e}");
        ApiError::internal("internal error")
    };

    let tables_of_interest = [
        "gateway_audit",
        "llm_audit",
        "mcp_audit",
        "a2a_audit",
        "web_audit",
        "conversation_turns",
        "expert_results",
        "conversation_messages",
        "turn_history_chunks",
        "system_prompts",
        "conversation_session_messages",
        "tool_definitions",
        "sessions",
        "audit_media_blobs",
    ];
    let partitioned_tables = [
        "gateway_audit",
        "llm_audit",
        "mcp_audit",
        "a2a_audit",
        "web_audit",
        "conversation_turns",
        "expert_results",
    ];

    let mut tables = Vec::new();

    for table in &tables_of_interest {
        // Approximate row count from pg_class (fast, no seq scan)
        let rows: i64 = sqlx::query_scalar::<_, f32>(
            "SELECT COALESCE(SUM(c2.reltuples), 0) \
             FROM pg_class c \
             LEFT JOIN pg_inherits i ON i.inhparent = c.oid \
             LEFT JOIN pg_class c2 ON c2.oid = COALESCE(i.inhrelid, c.oid) \
             WHERE c.relname = $1 AND c.relkind IN ('r', 'p')",
        )
        .bind(table)
        .fetch_one(state.db.global(Global::CatalogStats))
        .await
        .map(|v| v.max(0.0) as i64)
        .map_err(db_err)?;

        // Total size including indexes and partitions
        let size_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(pg_total_relation_size(c2.oid)), 0)::bigint \
             FROM pg_class c \
             LEFT JOIN pg_inherits i ON i.inhparent = c.oid \
             LEFT JOIN pg_class c2 ON c2.oid = COALESCE(i.inhrelid, c.oid) \
             WHERE c.relname = $1 AND c.relkind IN ('r', 'p')",
        )
        .bind(table)
        .fetch_one(state.db.global(Global::CatalogStats))
        .await
        .map_err(db_err)?;

        let partitions = if partitioned_tables.contains(table) {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_inherits i \
                 JOIN pg_class c ON i.inhrelid = c.oid \
                 JOIN pg_class p ON i.inhparent = p.oid \
                 WHERE p.relname = $1",
            )
            .bind(table)
            .fetch_one(state.db.global(Global::CatalogStats))
            .await
            .map_err(db_err)?;
            Some(count)
        } else {
            None
        };

        tables.push(TableStats {
            name: table.to_string(),
            rows,
            size_bytes,
            partitions,
        });
    }

    let total_db_size_bytes: i64 = sqlx::query_scalar(
        "SELECT pg_database_size(current_database())",
    )
    .fetch_one(state.db.global(Global::CatalogStats))
    .await
    .map_err(db_err)?;

    Ok(PlatformStorage { tables, total_db_size_bytes })
}

#[utoipa::path(
    post,
    path = "/maintenance/wipe-sessions",
    tag = "Settings",
    responses(
        (status = 200, description = "Audit and session data wiped", body = WipeResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn wipe_audit_sessions(
    mut db: TenantConn,
) -> Result<Json<WipeResponse>, ApiError> {
    let db_err = |e: sqlx::Error| {
        tracing::error!("wipe failed: {e}");
        ApiError::internal("wipe failed")
    };

    // One transaction: a statement failing part-way (a timeout on a large
    // tenant) leaves the tenant as it was, never half-wiped. DELETE, not
    // TRUNCATE, so RLS confines every statement to this tenant. Order: turns
    // first (they reference sessions), then audit, content, sessions.
    let mut tx = db.conn().begin().await.map_err(db_err)?;
    crate::audit_store::purge::wipe_facts(&mut tx).await.map_err(db_err)?;
    // Every content store (messages, tool sets, system prompts, history chunks,
    // media blobs), then the notifications, which quote what was found in a
    // session, and the sessions — a session's message membership goes with its
    // session. Whose each A2A task and context is stays (`a2a_owned_ids`): it holds no
    // content, and without it what an agent still keeps would be free to take.
    crate::content_store::purge::wipe(&mut tx).await.map_err(db_err)?;
    for sql in [
        "DELETE FROM notifications",
        "DELETE FROM turn_fingerprints",
        "DELETE FROM sessions",
    ] {
        sqlx::query(sql)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;

    tracing::info!("wiped audit logs, sessions, conversation data, media blobs and notifications for tenant");

    Ok(Json(WipeResponse { status: "ok".into() }))
}

#[derive(Serialize, ToSchema)]
pub struct WipeResponse {
    pub status: String,
}

