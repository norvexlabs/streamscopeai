//! Applies tenant config bodies to proxy state — the snapshot restored from disk
//! at boot, then each change a sync answer brings (`sync_v2`). A body carries
//! model mappings, API keys, transform programs, and tenant settings.
//! Each is unpacked into one [`TenantConfig`](streamscope_core::config::TenantConfig)
//! — keys and opened credentials included — published in the [`TenantRegistry`]
//! the proxy reads on every request. Pricing is carried on each model mapping entry.

use streamscope_core::secret_store::credential::{Credential, Grants};
use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use streamscope_core::config::model_map::{ModelMap, UpstreamModel};
use streamscope_core::config::{TenantId, TenantRegistry};
use streamscope_core::ids::{UserId, WorkspaceId};

pub use streamscope_edge_api::config::{ConfigResponse, EdgeTransformProgram, MultiTenantConfigResponse};
#[cfg(test)]
use streamscope_edge_api::config::{EdgeApiKey, EdgeModelMapping};

/// Convert edge transform programs to core TransformProgram structs.
pub fn convert_transform_programs(
    programs: &[EdgeTransformProgram],
) -> Vec<streamscope_core::scripting::TransformProgram> {
    programs
        .iter()
        .map(|p| streamscope_core::scripting::TransformProgram {
            id: p.id.clone(),
            name: p.name.clone(),
            source: p.source.clone(),
            phase: p.phase.clone(),
            scope: p.scope.clone(),
            priority: p.priority,
            // The source itself: an upgrade rewrites a builtin without moving its version.
            version_hash: streamscope_core::scripting::source_hash(&p.source),
            model_filter: p.model_filter.clone(),
            app_filter: p.app_filter.clone(),
            trigger_regex: p.trigger_regex.clone(),
            match_mode: p.match_mode.clone(),
        })
        .collect()
}

/// Every stored upstream credential one tenant's snapshot carries, as (server
/// id, ciphertext): each routed model's server credential, and each read
/// server's from the endpoint table — which reaches a server none of whose
/// models is routed. Both name a server's credential by its id, so a server
/// carried by several models, or by both, lands once — and is decrypted once.
fn snapshot_credentials(resp: &ConfigResponse) -> HashMap<String, &str> {
    let routed = resp.model_mappings.iter().filter_map(|m| {
        Some((m.upstream_server_id.clone()?, m.encrypted_credential.as_deref()?))
    });
    let read = resp
        .upstream_endpoints
        .read_credentials
        .iter()
        .map(|(server, c)| (server.to_string(), c.encrypted.as_str()));
    routed.chain(read).collect()
}

/// The largest media blob cap a tenant may set, in MiB: the platform's
/// (`EDGE_BLOB_MAX_MB`). A blob the edge could capture but admin-api would
/// refuse would vanish from the audit trail, so a higher setting is held here
/// and a larger blob is recorded as stripped.
pub(crate) fn blob_max_mb() -> u64 {
    streamscope_core::settings::core_settings().edge_blob_max_mb
}

/// Parsed settings values held once for every tenant whose body carries the
/// same bytes: every tenant carries the same seeded builtins, and parsing them
/// per tenant would hold a thousand copies. Keyed by the value's digest; an
/// entry no tenant holds any more is dropped as the map grows.
struct Interned<T: ?Sized> {
    by_digest: std::sync::Mutex<std::collections::BTreeMap<streamscope_edge_api::digest::Digest, std::sync::Weak<T>>>,
}

impl<T: ?Sized> Interned<T> {
    const fn new() -> Self {
        Self { by_digest: std::sync::Mutex::new(std::collections::BTreeMap::new()) }
    }

    fn get_or_parse<P: Into<std::sync::Arc<T>>>(&self, value: &serde_json::Value, parse: impl FnOnce() -> P) -> std::sync::Arc<T> {
        let Ok(digest) = streamscope_edge_api::digest::digest_of(value) else {
            return parse().into();
        };
        let lock = || self.by_digest.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = lock().get(&digest).and_then(std::sync::Weak::upgrade);
        if let Some(held) = held {
            return held;
        }
        // Parsed outside the lock; two tenants parsing one value at once keep
        // whichever lands last, and the other copy goes with its tenant.
        let parsed: std::sync::Arc<T> = parse().into();
        let mut map = lock();
        // A value no tenant holds any more is let go with each new one: a
        // dead entry keeps its allocation. Few values are distinct, so this
        // stays cheap.
        map.retain(|_, w| w.strong_count() > 0);
        map.insert(digest, std::sync::Arc::downgrade(&parsed));
        parsed
    }
}

static FIELD_PROFILES: Interned<streamscope_core::config::tool_rules::FieldProfileSet> = Interned::new();
static APP_PATTERNS: Interned<[streamscope_core::config::AppPattern]> = Interned::new();

/// Build a `TenantConfig` from a per-tenant `ConfigResponse`.
fn build_tenant_config(resp: &ConfigResponse) -> streamscope_core::config::TenantConfig {
    let grants = Grants::from_rows(resp.secret_store_grants.iter().map(|g| (g.store.as_str(), g.prefix.as_str())));
    // Build model map from ALL mappings (no tenant_id filtering — each ConfigResponse
    // is already scoped to one tenant in the multi-tenant format).
    let mut mappings: HashMap<String, Vec<UpstreamModel>> = HashMap::new();
    for m in &resp.model_mappings {
        let model = if m.upstream_model.is_empty() {
            m.alias.clone()
        } else {
            m.upstream_model.clone()
        };
        let server_id = m.upstream_server_id.clone();
        mappings
            .entry(m.alias.clone())
            .or_default()
            .push(UpstreamModel {
                provider: m.provider.clone(),
                model,
                zdr: false,
                has_credential: m.encrypted_credential.is_some(),
                context_window: m.context_window,
                max_output_tokens: m.max_output_tokens,
                client_context_window: m.client_context_window,
                upstream_api_format: m.upstream_api_format.clone(),
                chat_endpoint_path: m.chat_endpoint_path.clone(),
                transport: m.transport,
                scheduling_dialect: m.scheduling_dialect,
                upstream_server_id: server_id,
                downstream_provider_id: m.downstream_provider_id.clone(),
                upstream_model_id: m.upstream_model_id.clone(),
                priority: m.priority,
                weight: m.weight,
                supports_vision: m.supports_vision,
                supports_reasoning: m.supports_reasoning,
                supports_function_calling: m.supports_function_calling,
                supports_caching: m.supports_caching,
                supports_audio_input: m.supports_audio_input,
                supports_audio_output: m.supports_audio_output,
                supports_video_input: m.supports_video_input,
                supports_pdf_input: m.supports_pdf_input,
                supports_response_schema: m.supports_response_schema,
                supports_system_messages: m.supports_system_messages,
                healing_enabled: m.healing_enabled,
                preset: streamscope_core::proxy::preset::Preset::from_parts(
                    m.preset_name.as_deref(),
                    m.preset_settings.clone(),
                    m.preset_posture.as_deref(),
                    &m.preset_client_params,
                ),
                route_id: Some(m.id.clone()),
                cache: streamscope_core::proxy::response_cache::CachePolicy::from_parts(
                    m.cache_mode.as_deref(),
                    m.cache_ttl_seconds,
                    m.cache_threshold,
                    m.cache_share_scope.as_deref(),
                ),
                pricing: m.rates.clone(),
            });
    }
    // Sort each alias's targets by priority DESC (highest first).
    for targets in mappings.values_mut() {
        targets.sort_by_key(|t| std::cmp::Reverse(t.priority));
    }
    let model_map = ModelMap { mappings };

    let s = &resp.settings;

    // Snapshot semantics: every `system_settings` row is shipped as a key in
    // `resp.settings`. A row that has been deleted is simply *absent*. The
    // proxy must treat absent keys as "reset to struct default" — falling
    // back to the previous `TenantConfig` would silently pin a deleted setting
    // to its last-pushed value forever. `defaults` is the single source of
    // truth for setting-driven fields.
    let defaults = streamscope_core::config::TenantConfig::default();

    // Build transform programs for this tenant.
    let transform_programs = convert_transform_programs(&resp.transform_programs);

    // Parse catch-all route policies from settings.
    // Stored as JSON: {"<downstream_provider_id>": [{"path_pattern": "...", ...}, ...]}
    let route_policies: HashMap<uuid::Uuid, Vec<streamscope_core::config::RoutePolicy>> = s
        .get("route_policies")
        .and_then(|v| {
            // Value might be a JSON string or already an object.
            let obj = if v.is_string() {
                serde_json::from_str(v.as_str()?).ok()
            } else {
                serde_json::from_value::<HashMap<String, Vec<streamscope_core::config::RoutePolicy>>>(v.clone()).ok()
            };
            obj.map(|map| {
                map.into_iter()
                    .filter_map(|(k, v)| {
                        uuid::Uuid::parse_str(&k).ok().map(|id| (id, v))
                    })
                    .collect()
            })
        })
        .unwrap_or_default();

    // Parse the tenant rule pool once so we can both store it and pre-bucket it
    // by profile for the per-request hot path.
    let tool_rules: Vec<streamscope_core::config::tool_rules::Rule> = s
        .get("tool_rules")
        .and_then(|v| v.get("rules"))
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| match streamscope_core::config::tool_rules::stored_rule(v.clone()) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        tracing::warn!(error = %e, raw = %v, "skipping tool_rules rule that failed to deserialize");
                        None
                    }
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| defaults.tool_rules.clone());
    use streamscope_core::config::{ProfileKind, WorkspaceProfile};
    // Generic (workspace, kind) → choice and kind → default maps. A wire
    // `None` profile_id is an explicit Off; `Some` selects a profile.
    let workspace_profiles: std::collections::HashMap<(uuid::Uuid, ProfileKind), WorkspaceProfile> = resp
        .workspace_profiles
        .iter()
        .map(|(ws, kind, pid)| {
            let choice = match pid {
                Some(id) => WorkspaceProfile::Use(*id),
                None => WorkspaceProfile::Off,
            };
            ((*ws, *kind), choice)
        })
        .collect();
    let default_profiles: std::collections::HashMap<ProfileKind, uuid::Uuid> =
        resp.default_profiles.iter().map(|(kind, pid)| (*kind, *pid)).collect();

    // Profiles flagged Standalone (own content only; ignore the Default). Profile
    // ids are globally unique, so one set across kinds suffices for bucketing.
    // The Default profile is itself standalone (it is the base).
    let standalone_ids: std::collections::HashSet<uuid::Uuid> = resp
        .profile_modes
        .iter()
        .filter(|(_, _, standalone)| *standalone)
        .map(|(id, _, _)| *id)
        .collect();

    // Profiles of a given kind any workspace can resolve to: the ones explicitly
    // selected for that kind (Off contributes none) ∪ the kind's tenant default.
    let reachable_of_kind = |kind: ProfileKind| -> Vec<uuid::Uuid> {
        let mut ids: std::collections::HashSet<uuid::Uuid> = workspace_profiles
            .iter()
            .filter(|((_, k), _)| *k == kind)
            .filter_map(|(_, choice)| match choice {
                WorkspaceProfile::Use(p) => Some(*p),
                WorkspaceProfile::Off => None,
            })
            .collect();
        if let Some(d) = default_profiles.get(&kind) {
            ids.insert(*d);
        }
        ids.into_iter().collect()
    };

    // Tools: each reachable tool profile is bucketed Default-as-base — a Layered
    // profile gets the Default's rules ⊕ its own; a Standalone gets its own.
    let tool_rules_by_profile = streamscope_core::config::TenantConfig::build_profile_buckets(
        &tool_rules,
        &reachable_of_kind(ProfileKind::Tools),
        default_profiles.get(&ProfileKind::Tools).copied(),
        &standalone_ids,
    );

    // Tools: which reachable profiles observe — a profile's own value, a
    // Layered one with none following the Default's.
    let tool_observing_profiles: std::collections::HashSet<uuid::Uuid> = {
        let own: std::collections::HashMap<uuid::Uuid, streamscope_core::config::tool_enforcement::ToolEnforcement> =
            resp.tool_profile_enforcement.iter().copied().collect();
        let default_tools = default_profiles.get(&ProfileKind::Tools).copied();
        let default_mode = default_tools.and_then(|d| own.get(&d).copied());
        reachable_of_kind(ProfileKind::Tools)
            .into_iter()
            .filter(|pid| {
                let layered = Some(*pid) != default_tools && !standalone_ids.contains(pid);
                streamscope_core::config::tool_enforcement::resolve(own.get(pid).copied(), layered, default_mode).observes()
            })
            .collect()
    };

    // Transforms: what each profile runs is settled in the body; the flat list stays
    // on `transform_programs` for the script-engine warm-up.
    let transform_programs_by_profile = streamscope_core::config::TenantConfig::build_transform_buckets(
        &transform_programs,
        resp.transform_profiles.iter().map(|p| (p.profile_id, p.program_ids.as_slice())),
    );

    // Guardrail: the tenant's detectors with each reachable profile's values,
    // the Default's locks applied to every one of them and to a workspace set to Off. Settled here once: a request reads the
    // values and never whose they are.
    let (guardrail_by_profile, guardrail_default, guardrail_off) = {
        use streamscope_core::guardrail::checks::{GuardrailProfileOwn, Place, settle};
        use streamscope_core::guardrail::{Detectors, GuardrailSettings};
        // Each credential is opened once, whichever checks ask its detector.
        let detectors = Detectors::open(&resp.classifiers, &resp.questions, streamscope_core::crypto::ring(), &grants);
        let unknown = unknown_guardrail_checks(&resp.guardrail_profiles);
        if !unknown.is_empty() {
            tracing::error!(
                checks = %unknown.join(", "),
                "the configuration holds guardrail checks this build does not know: they do not run"
            );
        }
        let own_of = |pid: uuid::Uuid| -> Option<&GuardrailProfileOwn> {
            resp.guardrail_profiles.iter().find(|own| own.profile_id == pid)
        };
        let default_id = default_profiles.get(&ProfileKind::Guardrail).copied();
        let default_own = default_id.and_then(own_of);
        let settled = |own: Option<&GuardrailProfileOwn>, place: Place| {
            GuardrailSettings::resolve(&settle(own, default_own, place), &detectors)
        };
        // Every reachable guardrail profile (default ∪ assigned), one that owns
        // nothing included: a Layered one follows the Default, any other runs
        // the built-in checks.
        let by_profile: std::collections::HashMap<uuid::Uuid, GuardrailSettings> = reachable_of_kind(ProfileKind::Guardrail)
            .into_iter()
            .map(|pid| {
                let place = if Some(pid) == default_id {
                    Place::Default
                } else if standalone_ids.contains(&pid) {
                    Place::Standalone
                } else {
                    Place::Layered
                };
                (pid, settled(own_of(pid), place))
            })
            .collect();
        (by_profile, settled(default_own, Place::Default), settled(None, Place::OffUnderLocks))
    };

    streamscope_core::config::TenantConfig {
        model_map,
        audit_enabled: setting_bool(s, "audit_enabled")
            .unwrap_or(defaults.audit_enabled),
        debug_mode: setting_bool(s, "debug_mode")
            .unwrap_or(defaults.debug_mode),
        healing_enabled: setting_bool(s, "healing_enabled")
            .unwrap_or(defaults.healing_enabled),
        stream_idle_timeout_secs: setting_u64(s, "stream_idle_timeout_secs")
            .unwrap_or(defaults.stream_idle_timeout_secs),
        content_logging_enabled: setting_bool(s, "content_logging_enabled")
            .unwrap_or(defaults.content_logging_enabled),
        sanitize_tool_names: setting_bool(s, "sanitize_tool_names")
            .unwrap_or(defaults.sanitize_tool_names),
        script_fail_mode: setting_str(s, "script_fail_mode")
            .unwrap_or_else(|| defaults.script_fail_mode.clone()),
        log_level: setting_str(s, "log_level")
            .unwrap_or_else(|| defaults.log_level.clone()),
        tool_rules,
        // `tool_field_profiles` ships as a flat JSON array (whatever the
        // admin shoves in `system_settings`). Same drop-bad-entries discipline
        // as rules — one malformed profile shouldn't break the whole tenant.
        tool_field_profiles: match s.get("tool_field_profiles").filter(|v| v.is_array()) {
            Some(v) => FIELD_PROFILES.get_or_parse(v, || {
                let parsed: Vec<streamscope_core::config::tool_rules::FieldProfile> = v
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| match serde_json::from_value::<streamscope_core::config::tool_rules::FieldProfile>(v.clone()) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            tracing::warn!(error = %e, raw = %v, "skipping tool_field_profile that failed to deserialize");
                            None
                        }
                    })
                    .collect();
                streamscope_core::config::tool_rules::FieldProfileSet::new(parsed)
            }),
            None => defaults.tool_field_profiles.clone(),
        },
        workspace_profiles,
        default_profiles,
        tool_rules_by_profile,
        tool_observing_profiles,
        app_patterns: match s.get("app_registry") {
            Some(v) => APP_PATTERNS.get_or_parse(v, || parse_app_patterns(v)),
            None => defaults.app_patterns.clone(),
        },
        transform_programs,
        transform_programs_by_profile,
        route_policies,
        media_blob_storage_enabled: setting_bool(s, "media_blob_storage_enabled")
            .unwrap_or(defaults.media_blob_storage_enabled),
        media_blob_max_size_mb: setting_u64(s, "media_blob_max_size_mb")
            .unwrap_or(defaults.media_blob_max_size_mb)
            .min(blob_max_mb()),
        mcp: build_mcp_config(resp, &grants),
        a2a: build_a2a_config(resp, &grants),
        tenant_slug: resp.tenant_slug.clone(),
        workspace_rate_limits: resp.workspace_rate_limits.clone(),
        tenant_budget: resp.tenant_budget.clone(),
        workspaces_outside_tenant_budget: resp.workspaces_outside_tenant_budget.iter().copied().collect(),
        member_limit_defaults: resp.member_limit_defaults.clone(),
        member_limit_exceptions: resp
            .member_limit_exceptions
            .iter()
            .map(|e| ((WorkspaceId::new(e.workspace_id), UserId::new(e.user_id)), e.limits.clone()))
            .collect(),
        endpoints: resp.upstream_endpoints.clone(),
        qos: resp.qos.clone(),
        // `web` ships as one nested JSON object under the
        // `system_settings.web` key (same pattern as `tool_rules` /
        // `tool_field_profiles`). Single deserialize; bad / absent settings
        // fall back to the struct default so a malformed entry can't break
        // tenant routing and a deleted row doesn't pin the last-pushed value
        // forever.
        web: s
            .get("web")
            .and_then(|v| {
                match serde_json::from_value::<
                    streamscope_core::web::WebSettings,
                >(v.clone())
                {
                    Ok(ws) => Some(ws),
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            raw = %v,
                            "skipping invalid web settings"
                        );
                        None
                    }
                }
            })
            .map(|mut ws| {
                // The attached destination lists ride beside the settings.
                ws.destinations = streamscope_core::web::WebDestinations::from_lists(&resp.web_destinations);
                ws
            })
            .unwrap_or_else(|| streamscope_core::web::WebSettings {
                destinations: streamscope_core::web::WebDestinations::from_lists(&resp.web_destinations),
                ..defaults.web.clone()
            }),
        // Tenant-wide response-cache settings, one nested JSON object under the
        // `system_settings.cache` key — same single-deserialize shape as `web`.
        // A malformed or absent entry falls back to the struct default rather
        // than breaking routing.
        cache: s
            .get("cache")
            .and_then(|v| {
                match serde_json::from_value::<
                    streamscope_core::proxy::response_cache::CacheSettings,
                >(v.clone())
                {
                    Ok(cs) => Some(cs),
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            raw = %v,
                            "skipping invalid response-cache settings"
                        );
                        None
                    }
                }
            })
            .unwrap_or_else(|| defaults.cache.clone()),
        // Tenant accounting currency + the operator's conversion table, one
        // nested JSON object under the `system_settings.pricing` key — same
        // single-deserialize shape as `web` and `cache`. A malformed entry falls
        // back to the default (dollars, no conversions) rather than breaking
        // routing; a model quoted in a currency that then has no rate is billed
        // as unstated and badged, which is visible, where a broken fold that
        // guessed dollars would not be.
        pricing: s
            .get("pricing")
            .and_then(|v| {
                match serde_json::from_value::<streamscope_core::pricing::PricingSettings>(
                    v.clone(),
                ) {
                    Ok(ps) => Some(ps),
                    Err(e) => {
                        tracing::warn!(error = %e, raw = %v, "skipping invalid pricing settings");
                        None
                    }
                }
            })
            .unwrap_or_else(|| defaults.pricing.clone()),
        // Resolved per-guardrail-profile settings, pre-bucketed at fold-in
        // (computed above with the rest of the guardrail folding).
        guardrail_by_profile,
        guardrail_default,
        guardrail_off,
        // The two public URLs ship as **resolved** values on `ConfigResponse`
        // — admin-api collapses the SYSTEM-default-with-tenant-override
        // layering at snapshot time so the proxy never has to think about
        // the split. `None` here = neither layer configured; dependent
        // surfaces (MCP CORS, spec-OAuth metadata) fail closed.
        proxy_public_url: resp.proxy_public_url.clone(),
        admin_public_url: resp.admin_public_url.clone(),
        api_public_url: resp.api_public_url.clone(),
        default_workspace_id: resp.default_workspace_id,
        agent_workspace_id: resp.agent_workspace_id,
        loop_guard: resp.loop_guard,
        workspace_sandbox: resp.workspace_sandbox.clone(),
        workspace_loop_guard: resp.workspace_loop_guard.clone(),
        keys: tenant_keys(resp),
        apps: resp
            .apps
            .as_ref()
            .map(|apps| Arc::new(streamscope_core::auth::apps::TenantApps::compile(apps.clone()))),
        credentials: {
            let stored = snapshot_credentials(resp);
            if stored.is_empty() {
                streamscope_core::config::credentials::ServerCredentials::default()
            } else {
                streamscope_core::config::credentials::ServerCredentials::open(
                    stored,
                    streamscope_core::crypto::ring(),
                    &grants,
                )
            }
        },
    }
}

/// The stored checks this build does not run, each with its profile: a later
/// release's, or a hand edit.
fn unknown_guardrail_checks(profiles: &[streamscope_core::guardrail::checks::GuardrailProfileOwn]) -> Vec<String> {
    profiles
        .iter()
        .flat_map(|own| own.checks.iter().filter(|c| !c.is_known()).map(|c| format!("{} {}/{}", own.profile_id, c.kind, c.check)))
        .collect()
}

/// A tenant's live keys, by the raw SHA-256 of the key; a body naming one by
/// anything but a hex SHA-256 is reported and the key left out. A body bakes
/// each key's routes into its own context, and every key of a workspace
/// carries the same ones: the maps are interned here by digest, so the tenant
/// holds each distinct route set once however many keys it has.
fn tenant_keys(resp: &ConfigResponse) -> HashMap<[u8; 32], Arc<streamscope_core::auth::UserContext>> {
    let mut route_sets: std::collections::BTreeMap<
        streamscope_edge_api::digest::Digest,
        Arc<streamscope_core::config::model_map::ModelMap>,
    > = std::collections::BTreeMap::new();
    resp.api_keys
        .iter()
        .filter_map(|k| {
            let mut id = [0u8; 32];
            if hex::decode_to_slice(&k.key_hash, &mut id).is_err() {
                tracing::error!(key_hash = %k.key_hash, "a configuration names an API key by something other than its SHA-256 — leaving it out");
                return None;
            }
            let mut user = k.user_context.clone();
            if let Ok(digest) = serde_json::to_value(&*user.model_map)
                .and_then(|v| streamscope_edge_api::digest::digest_of(&v))
            {
                user.model_map = route_sets.entry(digest).or_insert_with(|| user.model_map.clone()).clone();
            }
            Some((id, Arc::new(user)))
        })
        .collect()
}

/// Translate the per-tenant MCP rows from a `ConfigResponse` into the
/// proxy's hot-path `McpConfig` (slug index + ordered routes per virtual
/// server). Disabled rows and routes whose dependencies are missing are
/// dropped at this layer so the proxy never has to think about them.
fn build_mcp_config(resp: &ConfigResponse, grants: &Grants) -> streamscope_core::config::mcp::McpConfig {
    use streamscope_core::config::mcp::{
        McpAuthMode, McpRouteFilter, McpTransport, McpUpstreamServer, McpUserCredential,
        McpUserInputs, McpVirtualRoute, McpVirtualServer, SamplingInterceptConfig,
    };

    /// Project the three sampling-intercept columns into a typed
    /// [`SamplingInterceptConfig`]. Returns `None` if the master toggle is
    /// off, or either credential or alias is missing — the admin handler
    /// validates this combination at write time, but the proxy is defensive.
    fn build_sampling_intercept(
        enabled: bool,
        credential: Option<&str>,
        alias: Option<&str>,
    ) -> Option<SamplingInterceptConfig> {
        if !enabled { return None; }
        let credential = credential?.to_string();
        let alias = alias?.to_string();
        if credential.is_empty() || alias.is_empty() { return None; }
        Some(SamplingInterceptConfig { encrypted_credential: credential, model_alias: alias })
    }

    fn parse_transport(s: &str) -> McpTransport {
        match s {
            "sse" => McpTransport::Sse,
            _ => McpTransport::StreamableHttp,
        }
    }
    fn parse_filter(v: Option<&serde_json::Value>) -> Option<McpRouteFilter> {
        match v {
            Some(value) if !value.is_null() => serde_json::from_value(value.clone()).ok(),
            _ => None,
        }
    }

    let credential = |stored: &str| Credential::of(stored, grants);
    let upstreams = resp
        .mcp_upstream_servers
        .iter()
        .filter_map(|u| {
            // Fail closed: an upstream whose auth mode or declaration this
            // build cannot read is left out of the snapshot (unreachable),
            // never served with a guessed credential.
            let Some(auth_mode) = McpAuthMode::parse(&u.auth_mode) else {
                tracing::warn!(upstream = %u.id, auth_mode = %u.auth_mode, "MCP upstream skipped: unknown auth mode");
                return None;
            };
            let remote = match serde_json::from_value(u.remote.clone()) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(upstream = %u.id, error = %e, "MCP upstream skipped: unreadable remote");
                    return None;
                }
            };
            let admin_inputs: HashMap<String, String> = match serde_json::from_value(u.encrypted_admin_inputs.clone()) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(upstream = %u.id, error = %e, "MCP upstream skipped: unreadable admin inputs");
                    return None;
                }
            };
            Some(McpUpstreamServer {
                id: u.id,
                tenant_id: u.tenant_id,
                name: u.name.clone(),
                description: u.description.clone(),
                upstream_url: u.upstream_url.clone(),
                transport: parse_transport(&u.transport),
                auth_mode,
                cred_version: u.cred_version,
                credential: u.encrypted_credential.as_deref().map(credential),
                remote,
                admin_inputs: admin_inputs.into_iter().map(|(id, stored)| (id, credential(&stored))).collect(),
                oauth_issuer_url: u.oauth_issuer_url.clone(),
                oauth_authorization_url: u.oauth_authorization_url.clone(),
                oauth_token_url: u.oauth_token_url.clone(),
                oauth_revocation_url: u.oauth_revocation_url.clone(),
                oauth_client_id: u.oauth_client_id.clone(),
                oauth_client_secret: u.encrypted_oauth_client_secret.as_deref().map(credential),
                oauth_default_scopes: u.oauth_default_scopes.clone(),
                enabled: u.enabled,
                connect_timeout_ms: u.connect_timeout_ms,
                request_timeout_ms: u.request_timeout_ms,
                input_specs_cache: Default::default(),
            })
        })
        .collect();

    let user_credentials = resp
        .mcp_user_credentials
        .iter()
        .map(|c| McpUserCredential {
            tenant_id: c.tenant_id,
            user_id: c.user_id,
            upstream_server_id: c.upstream_server_id,
            encrypted_access_token: c.encrypted_access_token.clone(),
            encrypted_refresh_token: c.encrypted_refresh_token.clone(),
            expires_at: c.expires_at,
            scope: c.scope.clone(),
            connected_at: c.connected_at,
        })
        .collect();

    let virtual_servers = resp
        .mcp_virtual_servers
        .iter()
        .map(|v| McpVirtualServer {
            id: v.id,
            tenant_id: v.tenant_id,
            slug: v.slug.clone(),
            name: v.name.clone(),
            description: v.description.clone(),
            display_title: v.display_title.clone(),
            website_url: v.website_url.clone(),
            enabled: v.enabled,
            oauth_enabled: v.oauth_enabled,
            sampling_intercept: build_sampling_intercept(
                v.sampling_intercept_enabled,
                v.sampling_credential.as_deref(),
                v.sampling_model_alias.as_deref(),
            ),
            merged: v.merged.clone(),
        })
        .collect();

    let routes = resp
        .mcp_virtual_routes
        .iter()
        .map(|r| McpVirtualRoute {
            id: r.id,
            tenant_id: r.tenant_id,
            virtual_server_id: r.virtual_server_id,
            upstream_server_id: r.upstream_server_id,
            prefix: r.prefix.clone(),
            tools_filter: parse_filter(r.tools_filter.as_ref()),
            resources_filter: parse_filter(r.resources_filter.as_ref()),
            prompts_filter: parse_filter(r.prompts_filter.as_ref()),
            enabled: r.enabled,
            position: r.position,
        })
        .collect();

    let mut cfg = streamscope_core::config::mcp::McpConfig::from_rows_with_credentials(
        upstreams,
        virtual_servers,
        routes,
        user_credentials,
    );
    // A row whose values this build cannot read is left out: its user then
    // reads as not connected, never as connected with guessed values.
    cfg.set_user_inputs(
        resp.mcp_user_inputs
            .iter()
            .filter_map(|r| match serde_json::from_value(r.encrypted_values.clone()) {
                Ok(encrypted_values) => Some(McpUserInputs {
                    tenant_id: r.tenant_id,
                    user_id: r.user_id,
                    upstream_server_id: r.upstream_server_id,
                    encrypted_values,
                }),
                Err(e) => {
                    tracing::warn!(upstream = %r.upstream_server_id, error = %e, "MCP user inputs skipped: unreadable values");
                    None
                }
            })
            .collect(),
    );
    cfg.revoked_jtis = resp.mcp_revoked_jtis.iter().copied().collect();
    cfg.active_users = resp.active_user_ids.as_ref().map(|ids| ids.iter().copied().collect());
    cfg.jwks = resp.mcp_jwks.clone();
    // The generations this replica will accept MCP tokens from. Retiring a key
    // reaches the edge in a config body, not a restart, so without this line a
    // replica's key set is unobservable and an operator has no way to confirm a
    // rotation reached the data plane. Debug because it fires per tenant per
    // apply; the set is small and changes rarely.
    tracing::debug!(
        kids = ?cfg.jwks.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(),
        "applied MCP verification keys"
    );
    cfg
}

/// Translate the per-tenant A2A rows from a `ConfigResponse` into the
/// proxy's hot-path `A2aConfig` (slug index + workspace allowlist). Disabled
/// agents and grants referencing them are dropped at this layer.
fn build_a2a_config(resp: &ConfigResponse, grants: &Grants) -> streamscope_core::config::a2a::A2aConfig {
    use streamscope_core::config::a2a::{A2aAuthMode, A2aConfig, A2aUpstreamAgent};

    fn parse_auth_mode(s: &str) -> A2aAuthMode {
        match s {
            "service_account" => A2aAuthMode::ServiceAccount,
            _ => A2aAuthMode::NoAuth,
        }
    }

    let agents = resp
        .a2a_agents
        .iter()
        .map(|a| A2aUpstreamAgent {
            id: a.id,
            tenant_id: a.tenant_id,
            name: a.name.clone(),
            description: a.description.clone(),
            slug: a.slug.clone(),
            agent_url: a.agent_url.clone(),
            agent_card: a.agent_card.clone(),
            card_fetched_at: a.card_fetched_at,
            auth_mode: parse_auth_mode(&a.auth_mode),
            credential: a.encrypted_credential.as_deref().map(|stored| Credential::of(stored, grants)),
            credential_header: a.credential_header.clone(),
            enabled: a.enabled,
        })
        .collect();

    A2aConfig::from_rows(agents)
}

/// Apply a multi-tenant config snapshot to the tenant registry.
///
/// Replaces the entire registry with configs for all active tenants from the snapshot.
/// Tenants not in the snapshot are removed (deactivated or deleted).
/// SYSTEM tenant is always preserved as a fallback entry.
pub fn apply_multi_tenant_snapshot(registry: &TenantRegistry, resp: &MultiTenantConfigResponse) {
    let default_config = streamscope_core::config::TenantConfig::default();
    let current_map = registry.load();

    let mut new_map: HashMap<TenantId, Arc<streamscope_core::config::TenantConfig>> = HashMap::new();

    for (tenant_uuid_str, config_response) in &resp.tenants {
        let tenant_id = match uuid::Uuid::parse_str(tenant_uuid_str) {
            Ok(uuid) => TenantId::from_config(uuid),
            Err(e) => {
                tracing::warn!(tenant = %tenant_uuid_str, "skipping tenant with invalid UUID: {e}");
                continue;
            }
        };

        let tenant_config = build_tenant_config(config_response);
        new_map.insert(tenant_id, Arc::new(tenant_config));
    }

    // Ensure SYSTEM tenant is always present (even if not in snapshot).
    new_map.entry(TenantId::SYSTEM).or_insert_with(|| {
        current_map
            .get(&TenantId::SYSTEM)
            .cloned()
            .unwrap_or_else(|| Arc::new(default_config))
    });

    install_egress(&resp.egress);

    // Apply global log level if provided.
    if let Some(log_level) = &resp.log_level {
        let current_log_level = crate::log_level::current();
        if log_level != current_log_level {
            tracing::info!(old = %current_log_level, new = %log_level, "changing log level (global)");
            crate::log_level::apply(log_level);
        }
    }

    let tenant_count = new_map.len();
    streamscope_core::config::publish(registry, streamscope_core::config::Registry::new(new_map));
    tracing::info!(tenants = tenant_count, "applied multi-tenant config snapshot");
}

/// Parse app registry entries from settings into AppPattern structs for attribution.
///
/// Every pattern is lowercased, trimmed and dropped when empty — the matchers
/// compare against a lowercased header or prompt, so a pattern typed as
/// `Mistral-Vibe/` would otherwise never match, and an empty one would match
/// every request. A prompt pattern shorter than
/// [`MIN_PROMPT_PATTERN_CHARS`](streamscope_core::middleware::attribution::MIN_PROMPT_PATTERN_CHARS)
/// is dropped as well: the registry refuses one, and this fold is the last
/// place that can keep a registry written some other way from claiming every
/// unclassified request.
fn parse_app_patterns(registry: &serde_json::Value) -> Vec<streamscope_core::config::AppPattern> {
    use streamscope_core::middleware::attribution::{MIN_PROMPT_PATTERN_CHARS, normalize_patterns};

    /// Minimal struct matching the AppInfo fields we need from the app_registry setting.
    #[derive(serde::Deserialize)]
    struct AppRegistryEntry {
        id: String,
        #[serde(default)]
        ua_patterns: Vec<String>,
        #[serde(default)]
        referer_patterns: Vec<String>,
        #[serde(default)]
        prompt_patterns: Vec<String>,
    }

    let entries: Vec<AppRegistryEntry> = serde_json::from_value(registry.clone()).unwrap_or_else(|e| {
        tracing::warn!("failed to deserialize app_registry for attribution: {e}");
        vec![]
    });

    entries
        .into_iter()
        .map(|e| streamscope_core::config::AppPattern {
            app_id: e.id,
            ua_patterns: normalize_patterns(&e.ua_patterns, 1),
            referer_patterns: normalize_patterns(&e.referer_patterns, 1),
            prompt_patterns: normalize_patterns(&e.prompt_patterns, MIN_PROMPT_PATTERN_CHARS),
        })
        .filter(|a| {
            !a.ua_patterns.is_empty() || !a.referer_patterns.is_empty() || !a.prompt_patterns.is_empty()
        })
        .collect()
}

/// Extract a boolean value from the settings map.
fn setting_bool(s: &HashMap<String, serde_json::Value>, key: &str) -> Option<bool> {
    s.get(key).and_then(|v| v.as_bool())
}

/// Extract a u64 value from the settings map.
fn setting_u64(s: &HashMap<String, serde_json::Value>, key: &str) -> Option<u64> {
    s.get(key).and_then(|v| v.as_u64())
}

/// Extract a string value from the settings map.
fn setting_str(s: &HashMap<String, serde_json::Value>, key: &str) -> Option<String> {
    s.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// Collect all transform programs across all tenants in a multi-tenant response.
///
/// Returns a merged list of the programs that run for any tenant.
pub fn collect_multi_tenant_programs(
    resp: &MultiTenantConfigResponse,
) -> Vec<streamscope_core::scripting::TransformProgram> {
    let mut all_programs = Vec::new();
    for config_response in resp.tenants.values() {
        all_programs.extend(convert_transform_programs(&config_response.transform_programs));
    }
    all_programs
}

/// Incremental config update — only changed/removed tenants, built from a
/// sync answer. Merged into the existing registry (does not replace it).
#[derive(Deserialize, Serialize, Clone)]
pub struct IncrementalConfigUpdate {
    pub updates: HashMap<String, ConfigResponse>,
    pub removed_tenants: Vec<String>,
    #[serde(default)]
    pub log_level: Option<String>,
    /// Global platform setting overrides — `None` = unchanged by this update,
    /// `Some` = the full replacement override set.
    #[serde(default)]
    pub runtime_overrides: Option<HashMap<String, String>>,
    /// The internal-egress allowlists — `None` = unchanged by this update,
    /// `Some` = the full replacement set.
    #[serde(default)]
    pub egress: Option<std::collections::BTreeMap<String, Vec<String>>>,
}

/// Make `lists` this process's internal-egress allowlists: the next outbound
/// connection on every surface reads them. A set that does not parse (never
/// written by a current admin-api, which validates every entry) leaves the
/// lists in force as they were, and says so.
pub fn install_egress(lists: &std::collections::BTreeMap<String, Vec<String>>) {
    match streamscope_mcp_auth::egress::Lists::from_entries(lists) {
        Ok(parsed) => {
            if *streamscope_mcp_auth::egress::current() != parsed {
                tracing::info!(surfaces = lists.len(), "applying the internal-egress allowlists");
            }
            streamscope_mcp_auth::egress::install(parsed);
            streamscope_core::secret_store::cells::cells().open();
        }
        Err((surface, e)) => tracing::error!(
            surface = surface.as_str(),
            "refusing the internal-egress allowlists: {e} — the previous lists stay in force"
        ),
    }
}

/// Everything an applied config change reaches in this process.
#[derive(Clone)]
pub struct ConfigTargets {
    pub tenant_registry: TenantRegistry,
    pub active_programs: Arc<arc_swap::ArcSwap<Vec<streamscope_core::scripting::TransformProgram>>>,
    pub config_ready: Arc<std::sync::atomic::AtomicBool>,
    pub response_cache: Arc<streamscope_core::proxy::response_cache::ResponseCache>,
}

/// Apply a config change: one registry publish carries every changed tenant
/// whole — its keys, routes, endpoints and credentials together, so no request
/// meets a key of one version and the config it routes on of another — then
/// the merged transform programs. Readiness is the caller's to decide: one
/// change may be only part of the config.
pub fn publish_built(targets: &ConfigTargets, update: &IncrementalConfigUpdate, built: BuiltTenants) {
    if !publish_update(&targets.tenant_registry, update, built) {
        return;
    }

    let programs = collect_programs_from_registry(&targets.tenant_registry);
    tracing::info!(count = programs.len(), "applying transform programs (incremental)");
    targets.active_programs.store(Arc::new(programs));
}

/// The changed tenants of an update, ready to be published.
pub type BuiltTenants = Vec<(TenantId, Arc<streamscope_core::config::TenantConfig>)>;

/// Build the changed tenants. From here the secrets that they name in the stores are
/// held, and read.
pub fn build_tenants(update: &IncrementalConfigUpdate) -> BuiltTenants {
    update
        .updates
        .iter()
        .filter_map(|(tenant, body)| match uuid::Uuid::parse_str(tenant) {
            Ok(uuid) => Some((TenantId::from_config(uuid), Arc::new(build_tenant_config(body)))),
            Err(e) => {
                tracing::warn!(%tenant, "skipping tenant with invalid UUID: {e}");
                None
            }
        })
        .collect()
}

/// Apply an incremental config update — only modify affected tenants.
///
/// Unlike `apply_multi_tenant_snapshot` which replaces the entire registry,
/// this merges changed tenants into the existing map and removes deleted ones —
/// the merge itself is O(changed tenants).
///
/// Publishing the result then rebuilds the registry's MCP slug and key-hash
/// indexes over every tenant, because each must be derived from the very map it
/// is swapped in with. That is deliberate: the rebuild is a per-swap cost on the
/// config path — O(slugs + keys of every tenant) — paid so the pre-auth MCP
/// lookups and authentication are O(1) on the request path. An update that
/// changes no tenant (the global resource alone) publishes nothing. Returns
/// whether it published.
fn publish_update(
    registry: &TenantRegistry,
    update: &IncrementalConfigUpdate,
    built: BuiltTenants,
) -> bool {
    let default_config = streamscope_core::config::TenantConfig::default();
    let current_map = registry.load();
    let mut new_map = (**current_map).clone();
    new_map.extend(built);

    for tenant_uuid_str in &update.removed_tenants {
        if let Ok(uuid) = uuid::Uuid::parse_str(tenant_uuid_str) {
            new_map.remove(&TenantId::from_config(uuid));
        }
    }

    if let Some(lists) = &update.egress {
        install_egress(lists);
    }

    // Apply global log level if changed.
    if let Some(log_level) = &update.log_level {
        // Against the level applied, not a registry entry: the global level
        // is not a tenant setting.
        let current_log_level = crate::log_level::current();
        if log_level != current_log_level {
            tracing::info!(old = %current_log_level, new = %log_level, "changing log level (incremental)");
            crate::log_level::apply(log_level);
        }
    }

    if update.updates.is_empty() && update.removed_tenants.is_empty() {
        return false;
    }

    // SYSTEM tenant always preserved.
    new_map.entry(TenantId::SYSTEM).or_insert_with(|| {
        current_map
            .get(&TenantId::SYSTEM)
            .cloned()
            .unwrap_or_else(|| Arc::new(default_config))
    });

    let total = new_map.len();
    streamscope_core::config::publish(registry, streamscope_core::config::Registry::new(new_map));
    tracing::info!(
        updated = update.updates.len(),
        removed = update.removed_tenants.len(),
        total,
        "applied incremental config update"
    );
    true
}

/// Collect all transform programs from the current tenant registry.
///
/// Used after incremental updates to rebuild the merged program list.
pub fn collect_programs_from_registry(
    registry: &TenantRegistry,
) -> Vec<streamscope_core::scripting::TransformProgram> {
    let map = registry.load();
    let mut all_programs = Vec::new();
    for config in map.values() {
        all_programs.extend(config.transform_programs.clone());
    }
    all_programs
}

#[cfg(test)]
#[path = "config_sync_tests.rs"]
pub(crate) mod tests;
