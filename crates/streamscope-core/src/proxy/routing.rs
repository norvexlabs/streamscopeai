//! Upstream target resolution — maps a request to a concrete provider endpoint.
//!
//! Consults the user's per-key [`ModelMap`](crate::config::model_map::ModelMap)
//! (scoped to the key's downstream routes, no global fallback). A target presents
//! its server's stored credential, opened in the key's own tenant configuration
//! ([`ServerCredentials`]). For BYOK (`vk-*` keys), the client's own auth header
//! is forwarded instead.

use std::sync::atomic::AtomicUsize;

use crate::api::sse::ApiVersion;
use crate::api::ApiRequest;
use crate::auth::UserContext;
use crate::config::model_map::{ModelKind, Provider, UpstreamModel};
use crate::error::AppError;
use crate::config::credentials::{CredentialMiss, ServerCredentials};
use crate::secret_store::credential::Secret;

/// Resolved capability flags for an upstream model.
#[derive(Clone, Debug, Default)]
pub struct ModelCapabilities {
    pub vision: bool,
    pub reasoning: bool,
    pub function_calling: bool,
    pub caching: bool,
    pub audio_input: bool,
    pub audio_output: bool,
    pub video_input: bool,
    pub pdf_input: bool,
    pub response_schema: bool,
    pub system_messages: bool,
}

impl ModelCapabilities {
    // The single source of truth for what a capability resolves to when NO
    // level (route / upstream_model / catalog) declares a value — i.e. an
    // undiscovered, uncataloged model. A standard text-LLM baseline: chat with
    // tools, system prompts, and structured output are near-universal; every
    // modality (vision/audio/video/pdf), reasoning, and prompt caching are
    // opt-in and stay off until discovered or explicitly set. The admin
    // `resolved_*` materialization and the edge config snapshot derive their
    // defaults from these same constants — keep them the only definition.
    pub const DEFAULT_VISION: bool = false;
    pub const DEFAULT_REASONING: bool = false;
    pub const DEFAULT_FUNCTION_CALLING: bool = true;
    pub const DEFAULT_CACHING: bool = false;
    pub const DEFAULT_AUDIO_INPUT: bool = false;
    pub const DEFAULT_AUDIO_OUTPUT: bool = false;
    pub const DEFAULT_VIDEO_INPUT: bool = false;
    pub const DEFAULT_PDF_INPUT: bool = false;
    pub const DEFAULT_RESPONSE_SCHEMA: bool = true;
    pub const DEFAULT_SYSTEM_MESSAGES: bool = true;

    /// The standard capability set assumed when nothing declares a value.
    pub const fn default_when_unknown() -> ModelCapabilities {
        ModelCapabilities {
            vision: Self::DEFAULT_VISION,
            reasoning: Self::DEFAULT_REASONING,
            function_calling: Self::DEFAULT_FUNCTION_CALLING,
            caching: Self::DEFAULT_CACHING,
            audio_input: Self::DEFAULT_AUDIO_INPUT,
            audio_output: Self::DEFAULT_AUDIO_OUTPUT,
            video_input: Self::DEFAULT_VIDEO_INPUT,
            pdf_input: Self::DEFAULT_PDF_INPUT,
            response_schema: Self::DEFAULT_RESPONSE_SCHEMA,
            system_messages: Self::DEFAULT_SYSTEM_MESSAGES,
        }
    }

    /// Resolve an [`UpstreamModel`]'s already-COALESCE'd (route → model →
    /// catalog) `Option<bool>` flags into concrete capabilities: a NULL flag
    /// (no level declared a value) falls back to `default_when_unknown()`, an
    /// explicit value always wins. A decision model answers no conversation, so
    /// nothing of the baseline is assumed of it. The single authoritative resolution point —
    /// shared by `build_target` (enforcement) and the `/v1/models` contract
    /// (advertisement) so the two never drift.
    pub fn resolve(model: &UpstreamModel) -> ModelCapabilities {
        let talks = model.kind() == ModelKind::General;
        ModelCapabilities {
            vision: model.supports_vision.unwrap_or(Self::DEFAULT_VISION),
            reasoning: model.supports_reasoning.unwrap_or(Self::DEFAULT_REASONING),
            function_calling: model.supports_function_calling.unwrap_or(talks && Self::DEFAULT_FUNCTION_CALLING),
            caching: model.supports_caching.unwrap_or(Self::DEFAULT_CACHING),
            audio_input: model.supports_audio_input.unwrap_or(Self::DEFAULT_AUDIO_INPUT),
            audio_output: model.supports_audio_output.unwrap_or(Self::DEFAULT_AUDIO_OUTPUT),
            video_input: model.supports_video_input.unwrap_or(Self::DEFAULT_VIDEO_INPUT),
            pdf_input: model.supports_pdf_input.unwrap_or(Self::DEFAULT_PDF_INPUT),
            response_schema: model.supports_response_schema.unwrap_or(talks && Self::DEFAULT_RESPONSE_SCHEMA),
            system_messages: model.supports_system_messages.unwrap_or(talks && Self::DEFAULT_SYSTEM_MESSAGES),
        }
    }

    /// Whether a TRANSLATED request carries the client's reasoning to this
    /// model: unless the model is KNOWN not to reason. Distinct from the
    /// advertised `reasoning` flag, which defaults off: a model nobody has
    /// described (a self-hosted server that publishes no flag) gets the
    /// client's request, while one explicitly off — or carried by the catalog
    /// without the flag, which admin bakes as off — does not, since it refuses
    /// the parameter outright.
    pub fn accepts_reasoning(model: &UpstreamModel) -> bool {
        model.supports_reasoning.unwrap_or(true)
    }

    /// The reasoning flag admin bakes for an edge, from the COALESCE'd
    /// model → catalog value and whether a catalog row matched. The catalog's
    /// feed states `supports_reasoning` only when it is true, so its silence
    /// on a row it carries is a "no" (gpt-4o refuses `reasoning_effort`); a
    /// model no row matched stays undeclared.
    pub fn edge_reasoning_flag(declared: Option<bool>, catalog_matched: bool) -> Option<bool> {
        declared.or(catalog_matched.then_some(false))
    }

}

/// Resolved upstream target for a request.
#[derive(Clone)]
pub struct UpstreamTarget {
    pub url: String,
    pub api_key: String,
    /// The secret of a store that `api_key` was read from: read again when the
    /// provider refuses it.
    pub secret: Option<Secret>,
    pub model: String,
    pub provider: String,
    pub context_window: Option<i32>,
    /// Maximum output tokens the upstream model supports.
    pub max_output_tokens: Option<i32>,
    /// Client-perceived context window (from alias config). Used for token scaling.
    pub client_context_window: Option<i32>,
    /// The API version to use when talking to this upstream.
    pub upstream_api_version: ApiVersion,
    /// Override for the appended chat-completions endpoint path (None = the
    /// default `/v1/chat/completions`). Applies only when
    /// `upstream_api_version` is `ChatCompletions`.
    pub chat_endpoint_path: Option<String>,
    /// How this target is addressed and authenticated. Orthogonal to
    /// `upstream_api_version`: the transport decides the URL prefix and the
    /// credential header, the protocol decides the body.
    pub transport: crate::config::upstream_transport::UpstreamTransport,
    /// How this target's server expresses a request's QoS class. Applied after
    /// the preset merge, per ACTUAL target — so a vLLM replica is told the class
    /// and a hosted fallback in the same alias is told nothing.
    pub scheduling_dialect: crate::config::qos::SchedulingDialect,
    /// UUID of the upstream_servers row (for audit tracking).
    pub upstream_server_id: Option<String>,
    /// UUID of the upstream_models row (for audit tracking).
    pub upstream_model_id: Option<String>,
    /// Capability flags for the upstream model.
    pub capabilities: ModelCapabilities,
    /// Whether a translated request carries reasoning to this model — see
    /// [`ModelCapabilities::accepts_reasoning`].
    pub accepts_reasoning: bool,
    /// Pricing rates for this upstream model.
    pub pricing: crate::pricing::Rates,
    /// Per-model JSON healing override (None = inherit tenant `healing_enabled`).
    pub healing_enabled: Option<bool>,
    /// Resolved invocation preset for this target (the route's, else the
    /// model's default), applied to the translated upstream body by
    /// [`crate::proxy::preset::Preset::apply`]. BYOK = passthrough.
    pub preset: crate::proxy::preset::Preset,
    /// UUID of the alias binding (`downstream_routes` row) this target came from.
    /// The response-cache partition + flush grain; `None` for a BYOK
    /// pass-through target, which is never cached.
    pub route_id: Option<uuid::Uuid>,
    /// Resolved response-cache policy for the alias. `None` = uncached — the
    /// zero-cost path, where no cache key is ever built.
    pub cache: Option<crate::proxy::response_cache::CachePolicy>,
    /// Whether this target carries its own stored upstream credential (`api_key`
    /// resolved from an encrypted credential). When false, a BYOK (`vk-*`) request
    /// forwards the client's own credential instead; when true, the stored
    /// credential is used and the client's is NOT forwarded — so an override route
    /// to an on-prem upstream with a stored key never receives the client's key.
    pub has_stored_credential: bool,
    /// A BYOK pass-through target: the client's request goes to the client's
    /// own provider as it was sent — no route, no alias to translate.
    pub passthrough: bool,
    /// The replica endpoint `url` addresses; `None` only for a pass-through
    /// target, which is sent to its binding's URL.
    pub endpoint_id: Option<uuid::Uuid>,
    /// Which selected route target this is a replica of. Consecutive entries
    /// of one slot are the same model on different endpoints: moving between
    /// them is a spill, not a failover.
    pub route_slot: usize,
    /// How many requests this gateway may have in flight at this endpoint, and
    /// how long the engine's own queue may grow before it stops being sent
    /// more. Both `None` — every server without capacity knobs — means the
    /// dispatch gate does not apply to this target at all.
    pub gate_max_in_flight: Option<u32>,
    pub gate_waiting_threshold: Option<u32>,
    /// Whether the in-flight limit here is learned from the engine's readings,
    /// `gate_max_in_flight` being its ceiling.
    pub gate_adaptive: bool,
}

/// `api_key` holds the resolved upstream credential — on the Entra transport the
/// whole client-credentials document — so `Debug` is redacted by hand rather than
/// derived, matching `ForwardAuthContext` and `UpstreamEndpoint`.
impl std::fmt::Debug for UpstreamTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamTarget")
            .field("url", &self.url)
            .field("api_key", &"<redacted>")
            .field("model", &self.model)
            .field("provider", &self.provider)
            .field("upstream_api_version", &self.upstream_api_version)
            .field("transport", &self.transport)
            .field("upstream_server_id", &self.upstream_server_id)
            .field("upstream_model_id", &self.upstream_model_id)
            .field("endpoint_id", &self.endpoint_id)
            .finish_non_exhaustive()
    }
}

impl UpstreamTarget {
    /// This target's replica as the dispatch gate is told of it, bounded or
    /// not; `None` for a pass-through, which has no replica to name.
    pub fn endpoint_bounds(&self) -> Option<super::dispatch_gate::GateEndpoint> {
        self.endpoint_id.map(|id| super::dispatch_gate::GateEndpoint {
            id,
            max_in_flight: self.gate_max_in_flight,
            waiting_threshold: self.gate_waiting_threshold,
            adaptive: self.gate_adaptive,
        })
    }

    /// The same, only where the gate bounds it: where the gateway decides who
    /// is sent, and when.
    pub fn gate_endpoint(&self) -> Option<super::dispatch_gate::GateEndpoint> {
        self.endpoint_bounds().filter(|e| e.gated())
    }

    /// The output-cap spelling this target reads, if it speaks Chat Completions.
    pub fn chat_cap_field(&self) -> crate::api::domain_request::ChatCapField {
        crate::api::domain_request::ChatCapField::for_upstream(&self.provider, self.transport, &self.url)
    }

    /// Where this target's Chat Completions wire differs from OpenAI's.
    pub fn chat_dialect(&self) -> crate::api::mistral::ChatDialect {
        crate::api::mistral::ChatDialect::for_upstream(&self.provider, &self.url)
    }

    /// The body forwarded to this target, conformed to its API — its Chat
    /// dialect, or what Anthropic verifies ([`conform_for`]) — and what that
    /// changed (`None` when nothing is conformed). `translated`: the
    /// client spoke another protocol than the target. Every forward to a
    /// target — each attempt, each substitution round — goes through here.
    pub fn conform_body(
        &self,
        body: bytes::Bytes,
        forward_version: crate::api::sse::ApiVersion,
        translated: bool,
    ) -> (bytes::Bytes, Option<crate::api::mistral::Conformed>) {
        conform_for(self.chat_dialect(), self.model_reasoning(), translated, body, forward_version)
    }

    /// What the model is known to do with reasoning, for a dialect pass.
    pub fn model_reasoning(&self) -> crate::api::mistral::ModelReasoning {
        crate::api::mistral::ModelReasoning {
            accepts: self.accepts_reasoning,
            declared: self.capabilities.reasoning,
        }
    }

    /// What a translation to this target needs to know about it — see
    /// [`crate::api::domain_request::UpstreamFacts`].
    pub fn translation_facts(&self) -> crate::api::domain_request::UpstreamFacts {
        use crate::api::domain_request::{
            anthropic_model_deep_efforts, is_openai_platform, openai_model_deep_efforts, openai_model_takes_effort_none,
            openai_model_takes_prompt_cache_options,
        };
        let openai_platform = is_openai_platform(&self.provider, self.transport, &self.url);
        let openai_own_api = crate::api::domain_request::is_openai_own_api(&self.provider, self.transport, &self.url);
        crate::api::domain_request::UpstreamFacts {
            output_limit: self.max_output_tokens.and_then(|limit| u32::try_from(limit).ok()).filter(|&l| l > 0),
            // Mistral takes `none` only on a model that reasons (live: a model
            // that does not refuses it), so only where reasoning is declared.
            takes_effort_none: (openai_platform && openai_model_takes_effort_none(&self.model))
                || (self.chat_dialect() == crate::api::mistral::ChatDialect::Mistral && self.capabilities.reasoning),
            chat_dialect: self.chat_dialect(),
            rerenders_client_request: false,
            // A Claude model's levels are its own wherever it is served; an
            // OpenAI model's are known on OpenAI's own API.
            deep_efforts: if self.upstream_api_version == crate::api::sse::ApiVersion::AnthropicMessages {
                anthropic_model_deep_efforts(&self.model)
            } else if openai_own_api {
                openai_model_deep_efforts(&self.model)
            } else {
                Default::default()
            },
            takes_prompt_cache_options: openai_own_api && openai_model_takes_prompt_cache_options(&self.model),
        }
    }

    /// The domain a translated request is rendered from for this target, and
    /// what that translation has no channel for. The list is read BEFORE the
    /// reasoning gate drops anything, so the drop is on it — every translation
    /// site goes through here so that order cannot be got wrong at one of them.
    /// The domain carries this target's output limit, which the walks and the
    /// list both read.
    pub fn prepare_translation(
        &self,
        request: &crate::api::ApiRequest,
    ) -> (crate::api::domain_request::DomainRequest, Vec<String>) {
        let mut domain = crate::api::domain_request::DomainRequest::from_api_request(request);
        domain.upstream = self.translation_facts();
        let not_carried = domain.not_carried_to(self.upstream_api_version, &self.model, self.accepts_reasoning);
        domain.drop_reasoning_unless(self.accepts_reasoning);
        (domain, not_carried)
    }

    /// Where this target's requests go and how they are carried there.
    ///
    /// The only supported way to address a target: it binds the URL, the
    /// credential and the transport together, so no forward path can pair one
    /// server's URL with another's auth scheme.
    pub fn endpoint(&self) -> crate::proxy::client::UpstreamEndpoint<'_> {
        crate::proxy::client::UpstreamEndpoint {
            url: &self.url,
            api_key: &self.api_key,
            secret: self.secret.as_ref(),
            transport: self.transport,
        }
    }

    /// The model a raw-bytes forward names in the body: the routed target's
    /// upstream model, or `None` for a pass-through — whose body goes out with
    /// the client's own `model` (or none), never a name the gateway filled in.
    pub fn forward_model(&self) -> Option<&str> {
        (!self.passthrough).then_some(self.model.as_str())
    }

    /// The circuit-breaker key: the endpoint when known — each replica trips on
    /// its own — else the server (or, keyless, the URL host). Not the URL: an
    /// endpoint pointed at another host keeps its breaker, so an outage the
    /// operator fixed that way closes with a recovery (whose report names the
    /// new URL) rather than staying open for ever under the old key.
    pub fn breaker_key(&self) -> String {
        match self.endpoint_id {
            Some(id) => id.to_string(),
            None => crate::proxy::health::target_key(self.upstream_server_id.as_deref(), &self.url),
        }
    }

    /// Whether `other` is this target on another endpoint (same route, same
    /// model) — trying it is a spill between replicas, not a failover.
    pub fn same_route_as(&self, other: &UpstreamTarget) -> bool {
        self.route_slot == other.route_slot
    }
}

/// Resolve the upstream target for a given request and user context.
///
/// Uses weighted round-robin for same-priority targets and failover
/// ordering (highest priority first) when priorities differ.
///
/// Only the user's per-key model_map (scoped to the key's downstream provider)
/// is consulted. No global fallback — returns `ModelNotFound` if the model
/// is not in the key's downstream routes.
///
/// The single-target form of [`resolve_all_upstreams`], kept for the tests
/// that assert one pick at a time; production resolves the failover list.
#[cfg(test)]
#[expect(clippy::too_many_arguments)]
pub fn resolve_upstream(
    request: &ApiRequest,
    user: &UserContext,
    credentials: &ServerCredentials,
    lb_counters: &dashmap::DashMap<String, AtomicUsize>,
    affinity: Option<&str>,
    protocol: ApiVersion,
    origin_host: Option<&str>,
    endpoints: &crate::config::endpoints::EndpointTable,
) -> Result<UpstreamTarget, AppError> {
    resolve_all_upstreams(request, user, credentials, lb_counters, affinity, protocol, origin_host, endpoints)
        .map(|targets| targets.into_iter().next().expect("a resolved target list is never empty"))
}

/// The refusal for a pass-through request to a provider with no enabled route
/// target to forward to (and no pass-through entry) — a routing state, not a
/// server without a URL, so it names the provider.
pub(crate) fn no_route_target(downstream_provider_id: &str) -> AppError {
    if crate::log_throttle::due(&format!("no-route:{downstream_provider_id}"), std::time::Instant::now()) {
        tracing::warn!(
            downstream_provider_id,
            "pass-through request to a provider with no enabled route target — not forwarded (logged once per provider every {} s)",
            crate::log_throttle::EVERY.as_secs()
        );
    }
    AppError::Unroutable {
        reason: "this provider has no enabled model to forward the request to",
        model: None,
    }
}

/// The credential a route target presents, and the secret of a store behind it.
#[derive(Clone)]
pub(crate) struct RouteCredential {
    pub text: String,
    pub secret: Option<Secret>,
}

/// The credential a route target presents: its server's stored one, else —
/// keyless — the caller's own. A stored credential this configuration cannot
/// open is reported, and the target goes out with none; one that its secret
/// store does not give is an error, so nothing is sent.
pub(crate) fn route_credential(
    upstream_model: &UpstreamModel,
    user: &UserContext,
    credentials: &ServerCredentials,
) -> Result<RouteCredential, AppError> {
    let text = |text: String| Ok(RouteCredential { text, secret: None });
    if !upstream_model.has_credential {
        return text(user.real_api_key.clone());
    }
    // A target is only built for a server with endpoints, so it has an id.
    let Some(server) = upstream_model.upstream_server_id.as_deref() else {
        return text(String::new());
    };
    let miss = match credentials.get(server) {
        Ok(credential) => {
            return Ok(RouteCredential { text: credential.to_string(), secret: credentials.secret(server).cloned() });
        }
        Err(miss) => miss,
    };
    let of_a_store = matches!(miss, CredentialMiss::Store(_));
    if crate::log_throttle::due(&format!("credential:{server}"), std::time::Instant::now()) {
        tracing::warn!(
            server,
            "upstream credential {miss} — {} (logged once per server every {} s)",
            if of_a_store { "nothing is sent" } else { "sent without one" },
            crate::log_throttle::EVERY.as_secs()
        );
    }
    if of_a_store {
        return Err(AppError::Unroutable {
            reason: "the secret store does not give the provider's key now: an administrator sees why on the provider's page",
            model: None,
        });
    }
    text(String::new())
}

/// The target for a route target on one endpoint of its server.
fn build_target(
    upstream_model: &UpstreamModel,
    credential: RouteCredential,
    ep: &crate::config::endpoints::EndpointConfig,
    route_slot: usize,
) -> UpstreamTarget {
    let upstream_api_version = upstream_api_version_for_provider(
        &upstream_model.provider,
        upstream_model.upstream_api_format.as_deref(),
    );

    // Single authoritative capability resolution — NULL flags fall back to the
    // standard text-LLM baseline, explicit values win. Shared with `/v1/models`.
    let capabilities = ModelCapabilities::resolve(upstream_model);

    UpstreamTarget {
        url: ep.url.clone(),
        api_key: credential.text,
        secret: credential.secret,
        model: upstream_model.model.clone(),
        provider: upstream_model.provider.to_string(),
        context_window: upstream_model.context_window,
        max_output_tokens: upstream_model.max_output_tokens,
        client_context_window: upstream_model.client_context_window,
        upstream_api_version,
        chat_endpoint_path: upstream_model.chat_endpoint_path.clone(),
        transport: upstream_model.transport,
        scheduling_dialect: upstream_model.scheduling_dialect,
        gate_max_in_flight: ep.max_in_flight,
        gate_waiting_threshold: ep.waiting_threshold,
        gate_adaptive: ep.adaptive_concurrency,
        upstream_server_id: upstream_model.upstream_server_id.clone(),
        upstream_model_id: upstream_model.upstream_model_id.clone(),
        capabilities,
        accepts_reasoning: ModelCapabilities::accepts_reasoning(upstream_model),
        pricing: upstream_model.pricing.clone(),
        healing_enabled: upstream_model.healing_enabled,
        preset: upstream_model.preset.clone(),
        route_id: upstream_model
            .route_id
            .as_deref()
            .and_then(|s| uuid::Uuid::parse_str(s).ok()),
        cache: upstream_model.cache,
        has_stored_credential: upstream_model.has_credential,
        passthrough: false,
        endpoint_id: Some(ep.id),
        route_slot,
    }
}

/// A target on one replica of a server, for tests that need a real
/// [`UpstreamTarget`] without resolving one through a key.
#[cfg(test)]
pub(crate) fn test_replica_target(server_id: crate::ids::ServerId, endpoint_id: uuid::Uuid, url: &str) -> UpstreamTarget {
    let mut target = build_passthrough_target(
        &crate::config::model_map::ByokPassthrough {
            provider: "openai".to_string(),
            upstream_url: url.to_string(),
            upstream_api_format: None,
            chat_endpoint_path: None,
            transport: Default::default(),
            downstream_provider_id: String::new(),
        },
        "m",
    );
    target.upstream_server_id = Some(server_id.to_string());
    target.endpoint_id = Some(endpoint_id);
    target
}

/// Build a synthetic pass-through target for a BYOK forward-auth key on a
/// `model_map` miss. The request is forwarded verbatim (model name unchanged) to
/// the bound BYOK downstream's keyless upstream endpoint; the client's own
/// credential is forwarded (the synthesized model is keyless, so the credential
/// rule in `proxy_handler_inner` forwards it). Capabilities fall back to the
/// standard text-LLM baseline; pricing is zero (a BYOK request is funded by the
/// user's own provider account, so the gateway does not meter its cost).
fn build_passthrough_target(
    pt: &crate::config::model_map::ByokPassthrough,
    model: &str,
) -> UpstreamTarget {
    let upstream_api_version =
        upstream_api_version_for_provider(&pt.provider, pt.upstream_api_format.as_deref());
    UpstreamTarget {
        url: pt.upstream_url.clone(),
        api_key: String::new(),
        secret: None,
        model: model.to_string(),
        provider: pt.provider.to_string(),
        context_window: None,
        max_output_tokens: None,
        client_context_window: None,
        upstream_api_version,
        chat_endpoint_path: pt.chat_endpoint_path.clone(),
        // A pass-through goes to the customer's own provider; the gateway
        // states no class on someone else's engine.
        scheduling_dialect: crate::config::qos::SchedulingDialect::None,
        gate_max_in_flight: None,
        gate_waiting_threshold: None,
        gate_adaptive: false,
        transport: pt.transport,
        upstream_server_id: None,
        upstream_model_id: None,
        // A pass-through has no alias binding of its own, so it can carry no
        // cache policy — BYOK traffic is never served from the response cache.
        route_id: None,
        cache: None,
        // Pass-through forwards the request verbatim to the customer's own
        // provider, which is the authority on what it supports — the gateway must
        // NOT gate modality here (the text-only baseline would 400 a Claude Code /
        // Gemini image request). Permit every capability; an unsupported modality
        // is rejected by the upstream itself.
        capabilities: ModelCapabilities {
            vision: true,
            reasoning: true,
            function_calling: true,
            caching: true,
            audio_input: true,
            audio_output: true,
            video_input: true,
            pdf_input: true,
            response_schema: true,
            system_messages: true,
        },
        accepts_reasoning: true,
        pricing: crate::pricing::Rates::free(),
        healing_enabled: None,
        // BYOK forwards verbatim — never preset-overridden.
        preset: crate::proxy::preset::Preset::passthrough(),
        // Keyless by construction → the client's forwarded credential is used.
        has_stored_credential: false,
        passthrough: true,
        endpoint_id: None,
        route_slot: 0,
    }
}

/// The provider host a request names (`X-Origin-Host`): the one reader of the
/// header, so every path routes, scopes credentials and lists models from the
/// same answer.
///
/// An Inline AI key MUST name it. The inline gateway sends every provider's
/// traffic to the one key, so the host is the only fact saying which provider
/// the client's credential belongs to; without it the key's pass-through count
/// or the request's protocol would infer one, and a wrong inference hands the
/// credential to another provider. Any other forward key names its provider by
/// what it was granted, and may omit the header.
pub(crate) fn origin_host<'h>(headers: &'h axum::http::HeaderMap, user: &UserContext) -> Result<Option<&'h str>, AppError> {
    match headers.get("x-origin-host").and_then(|v| v.to_str().ok()) {
        None if user.inline_ai => Err(AppError::BadRequest(
            "an Inline AI key's request must name the provider host it was sent to (X-Origin-Host)".to_string(),
        )),
        host => Ok(host),
    }
}

/// Select the BYOK pass-through entry for a request from the key's set.
///
/// The gateway-supplied intercepted origin host (X-Origin-Host) is the
/// authoritative answer when present: it names the provider the client was
/// talking to, so an entry for that host is chosen and, when the key holds none,
/// the request is REFUSED — whatever the set's size or protocols. Forwarding it
/// anywhere else would hand the client's credential for one provider to another
/// (an Inline AI key granted only OpenAI still receives every host the inline gateway
/// redirects). Without a host, a single-entry key resolves to its one target, and
/// a larger set only to the one entry speaking the request's protocol. A client
/// request on an Inline AI key always carries a host — [`origin_host`] refuses
/// it otherwise; only the gateway's own calls, which forward no client
/// credential, resolve without one.
///
/// Only an entry of the request's `kind` is ever chosen: a provider of
/// decision models takes no other request, and no other provider takes those.
/// A decision request is made in one protocol, so `protocol` is read for the
/// other kind alone.
pub(crate) fn select_byok_passthrough<'a>(
    set: &'a [crate::config::model_map::ByokPassthrough],
    kind: ModelKind,
    protocol: ApiVersion,
    origin_host: Option<&str>,
) -> Option<&'a crate::config::model_map::ByokPassthrough> {
    if let Some(host) = origin_host {
        return passthroughs_for_host(set, host).find(|pt| pt.kind() == kind);
    }
    let mut of_kind = set.iter().filter(|pt| pt.kind() == kind);
    match (of_kind.next(), of_kind.next()) {
        (only, None) => only,
        _ if kind == ModelKind::Decision => None,
        _ => {
            // Several same-protocol pass-throughs (the seeded fan-out is mostly
            // `chat_completions`): picking one would forward the client's
            // credential to an arbitrary provider. Refuse (→ ModelNotFound)
            // unless exactly one entry speaks the protocol.
            let mut matching = set.iter().filter(|pt| pt.kind() == kind).filter(|pt| {
                upstream_api_version_for_provider(&pt.provider, pt.upstream_api_format.as_deref())
                    == protocol
            });
            match (matching.next(), matching.next()) {
                (Some(only), None) => Some(only),
                _ => None,
            }
        }
    }
}

/// Extract the host (authority, no scheme/port/path) from an upstream URL, for
/// matching the gateway-supplied origin host.
fn byok_host(url: &str) -> Option<&str> {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    let authority = after_scheme.split('/').next()?;
    Some(authority.split(':').next().unwrap_or(authority))
}

/// A host in the one spelling both sides of the origin-host match use: DNS
/// names are case-insensitive, and a port or a trailing root dot names the same
/// host. Applied to the header AND the configured URL's host.
fn same_host(host: &str) -> String {
    let host = host.split(':').next().unwrap_or(host);
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// The pass-throughs whose endpoint is `origin_host`, in any spelling of it —
/// the one host match every credential decision reads.
pub(crate) fn passthroughs_for_host<'a>(
    set: &'a [crate::config::model_map::ByokPassthrough],
    origin_host: &str,
) -> impl Iterator<Item = &'a crate::config::model_map::ByokPassthrough> {
    let host = same_host(origin_host);
    set.iter().filter(move |pt| byok_host(&pt.upstream_url).is_some_and(|h| same_host(h) == host))
}

/// Which keyless destinations may receive the credential a request forwards.
///
/// A forward-auth key (`vk-`, Inline AI) sends the client's own credential to
/// any target holding no stored credential of its own. That credential was
/// issued by ONE provider, so a keyless target on a DIFFERENT pass-through
/// provider — that provider's override route — must not receive it. Who issued
/// it is read from the request: the origin host names the provider outright;
/// with no host, a key holding one pass-through leaves no doubt, and a key
/// holding several is singled out by the client's `protocol` the way the
/// pass-through fallback itself picks ([`select_byok_passthrough`]) — a request
/// naming no protocol (a forwarded path) singles out none.
///
/// Keyless targets on providers that are NOT pass-throughs of this key (the
/// operator's own servers on curated routes) are outside the question: they
/// receive the forwarded credential. A stored-credential target never sees the
/// client's, and an `sk-` key — or a call the gateway makes on its own account,
/// like a cache embedding — forwards none. Built once per request, before any lock is taken; every
/// resolution path judges targets through it — model routes, the media path
/// and forwarded paths alike.
pub(crate) struct CredentialScope<'a> {
    user: &'a UserContext,
    /// The pass-through downstreams the forwarded credential may belong to.
    /// `None`: no constraint (the key forwards no client credential).
    owners: Option<Vec<&'a str>>,
}

impl<'a> CredentialScope<'a> {
    /// A call that forwards no client credential at all: every target qualifies.
    pub(crate) fn unconstrained(user: &'a UserContext) -> Self {
        Self { user, owners: None }
    }

    pub(crate) fn of(user: &'a UserContext, kind: ModelKind, protocol: Option<ApiVersion>, origin_host: Option<&str>) -> Self {
        let set = &user.byok_passthrough;
        let owners = user.forward_auth.then(|| match origin_host {
            Some(host) => passthroughs_for_host(set, host).map(|pt| pt.downstream_provider_id.as_str()).collect(),
            None if set.len() <= 1 => set.iter().map(|pt| pt.downstream_provider_id.as_str()).collect(),
            None => protocol
                .and_then(|p| select_byok_passthrough(set, kind, p, None))
                .map(|pt| pt.downstream_provider_id.as_str())
                .into_iter()
                .collect(),
        });
        Self { user, owners }
    }

    /// May a keyless target on `downstream_provider_id`, carried by
    /// `transport`, receive the credential?
    ///
    /// A credential issued by a sign-in pass-through (an owner whose transport
    /// carries a sign-in backend) is one person's vendor sign-in: it reaches
    /// ONLY a target carried by that same backend — never a keyless override
    /// route on that provider pointing at an operator's server, and never a
    /// keyless target on any other provider.
    pub(crate) fn admits_keyless(
        &self,
        downstream_provider_id: Option<&str>,
        transport: crate::config::upstream_transport::UpstreamTransport,
    ) -> bool {
        let Some(owners) = &self.owners else { return true };
        // One backend per sign-in transport, so "the same backend" is the
        // same transport.
        let mut issuers = self
            .user
            .byok_passthrough
            .iter()
            .filter(|pt| owners.contains(&pt.downstream_provider_id.as_str()) && pt.transport.sign_in().is_some())
            .map(|pt| pt.transport)
            .peekable();
        if issuers.peek().is_some() {
            return issuers.any(|issuer| issuer == transport);
        }
        // The credential's owner is not singled out (several pass-throughs, no
        // host named, the protocol ambiguous) and the key holds a sign-in one:
        // the credential may be that sign-in, so no keyless target receives it.
        if owners.is_empty() && self.user.byok_passthrough.iter().any(|pt| pt.transport.sign_in().is_some()) {
            return false;
        }
        let Some(d) = downstream_provider_id else { return true };
        let is_passthrough = self.user.byok_passthrough.iter().any(|pt| pt.downstream_provider_id == d);
        !is_passthrough || owners.contains(&d)
    }

    /// May `m` serve this request?
    pub(crate) fn admits(&self, m: &UpstreamModel) -> bool {
        m.has_credential || self.admits_keyless(m.downstream_provider_id.as_deref(), m.transport)
    }

    /// May a forwarded path addressed to the provider `downstream_provider_id`
    /// be served? Only a pass-through can be refused, and a pass-through's
    /// forwarded paths always reach its own keyless endpoint
    /// ([`forwarded_path_target`]), so this is the keyless question itself,
    /// asked for that endpoint's transport.
    pub(crate) fn admits_forwarded_path(&self, downstream_provider_id: &str) -> bool {
        let transport = self
            .user
            .byok_passthrough
            .iter()
            .find(|pt| pt.downstream_provider_id == downstream_provider_id)
            .map_or_else(Default::default, |pt| pt.transport);
        self.admits_keyless(Some(downstream_provider_id), transport)
    }
}

/// Whether `downstream_provider_id` is the pass-through for the request's
/// origin host — the provider the client addressed. A forwarded path carrying
/// an origin host is served by that provider or by none.
pub(crate) fn names_origin_host(user: &UserContext, origin_host: Option<&str>, downstream_provider_id: &str) -> bool {
    origin_host.is_some_and(|host| {
        passthroughs_for_host(&user.byok_passthrough, host).any(|pt| pt.downstream_provider_id == downstream_provider_id)
    })
}

/// Why no provider serves a forwarded path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardedPathRefusal {
    /// No allowed provider's route policy matches the path.
    NoPolicy,
    /// The path carries an origin host, and the provider it names does not
    /// forward the path: another provider's would receive the client's data.
    NotTheAddressedProvider,
    /// No origin host, and every provider forwarding the path would hand the
    /// client's credential to a pass-through it may not belong to.
    CredentialUnattributed,
}

/// The provider a forwarded (catch-all) path is served by, among `matches` —
/// the allowed providers whose route policy matches it, in grant order.
///
/// For a forward-auth key with an origin host: the provider that host names,
/// or none — the client addressed that provider, and its data must not reach
/// another. (Stricter than a model route, deliberately: a model route is an
/// alias the operator mapped, so a stored-credential override still serves it;
/// a forwarded path names no model for anyone to have mapped.) Otherwise:
/// the first match whose target [`CredentialScope`] admits (a forwarded path
/// names no protocol).
pub(crate) fn forwarded_path_provider<'m, P>(
    user: &UserContext,
    origin_host: Option<&str>,
    matches: &'m [(uuid::Uuid, P)],
) -> Result<&'m (uuid::Uuid, P), ForwardedPathRefusal> {
    if matches.is_empty() {
        return Err(ForwardedPathRefusal::NoPolicy);
    }
    // The host binds only a key that forwards the client's own credential: an
    // `sk-` key holds no pass-through for a host to name, and sends the client
    // nowhere but where the operator routed it.
    match origin_host.filter(|_| user.forward_auth) {
        Some(_) => matches
            .iter()
            .find(|(pid, _)| names_origin_host(user, origin_host, &pid.to_string()))
            .ok_or(ForwardedPathRefusal::NotTheAddressedProvider),
        None => {
            let scope = CredentialScope::of(user, ModelKind::General, None, None);
            matches
                .iter()
                .find(|(pid, _)| scope.admits_forwarded_path(&pid.to_string()))
                .ok_or(ForwardedPathRefusal::CredentialUnattributed)
        }
    }
}

/// The route target a forwarded (catch-all) path is sent to for the provider
/// `downstream_provider_id`: its highest-priority `model_map` entry, ties
/// broken by server id so every replica and every snapshot picks the same one.
///
/// `None` means the path goes to the key's pass-through endpoint for that
/// provider. A pass-through ALWAYS answers that way, override routes or not: an
/// override replaces one model, and a forwarded path names none — sending it
/// to an override's server would divert the provider's whole file/batch
/// surface, and the member's own key with it, to wherever one model was
/// pointed.
pub(crate) fn forwarded_path_target<'a>(
    user: &'a UserContext,
    downstream_provider_id: &str,
) -> Option<&'a UpstreamModel> {
    if user.byok_passthrough.iter().any(|pt| pt.downstream_provider_id == downstream_provider_id) {
        return None;
    }
    user.model_map
        .mappings
        .values()
        .flatten()
        .filter(|t| t.downstream_provider_id.as_deref() == Some(downstream_provider_id))
        .max_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| b.upstream_server_id.cmp(&a.upstream_server_id))
                .then_with(|| b.model.cmp(&a.model))
        })
}

/// Resolve ALL upstream targets for failover retry.
///
/// Returns the primary target (session-pinned when `affinity` is present, else
/// weighted RR) followed by remaining targets in descending priority order. If
/// only one target exists, returns a single-element vec.
///
/// Only the user's per-key model_map (scoped to the key's downstream provider)
/// is consulted. Returns `ModelNotFound` if the model is not in the key's
/// downstream routes.
#[expect(clippy::too_many_arguments)]
pub fn resolve_all_upstreams(
    request: &ApiRequest,
    user: &UserContext,
    credentials: &ServerCredentials,
    lb_counters: &dashmap::DashMap<String, AtomicUsize>,
    affinity: Option<&str>,
    protocol: ApiVersion,
    origin_host: Option<&str>,
    endpoints: &crate::config::endpoints::EndpointTable,
) -> Result<Vec<UpstreamTarget>, AppError> {
    let model = request.model();

    let kind = ModelKind::General;
    let scope = CredentialScope::of(user, kind, Some(protocol), origin_host);
    let models = admitted_route_targets(user, model, kind, affinity, lb_counters, &scope);

    if models.is_empty() {
        return settle_sign_in(vec![passthrough_or_refusal(model, user, kind, protocol, origin_host, &scope)?], Some(protocol));
    }

    settle_sign_in(collect_targets(models, user, credentials, endpoints, lb_counters, affinity)?, Some(protocol))
}

/// Settle a resolved target list against the sign-in backends in it
/// ([`UpstreamTransport::sign_in`]), reading each backend's row.
///
/// A sign-in target serves only a request in its backend's own protocol and is
/// never a translation target — `protocol` `None` (the media path) is served
/// by none — so a target that cannot serve the request is removed, and when
/// that leaves nothing the request is refused naming the provider and the
/// protocol it takes. A sign-in target is reached alone: nothing fails over or
/// spills to it from another target, and it fails over or spills to nothing —
/// the client's sign-in names one account at one vendor.
///
/// [`UpstreamTransport::sign_in`]: crate::config::upstream_transport::UpstreamTransport::sign_in
pub(crate) fn settle_sign_in(
    mut targets: Vec<UpstreamTarget>,
    protocol: Option<ApiVersion>,
) -> Result<Vec<UpstreamTarget>, AppError> {
    let refused = targets.iter().find(|t| !sign_in_serves(t, protocol)).map(|t| sign_in_protocol_refusal(t, protocol));
    targets.retain(|t| sign_in_serves(t, protocol));
    let Some(first) = targets.first() else {
        return match refused {
            Some(e) => Err(e),
            None => Ok(targets),
        };
    };
    if first.transport.sign_in().is_some() {
        targets.truncate(1);
    } else {
        targets.retain(|t| t.transport.sign_in().is_none());
    }
    Ok(targets)
}

/// Whether `target` may serve a request in `protocol`: always for a target
/// that is not a sign-in backend, only in the backend's own protocol for one.
fn sign_in_serves(target: &UpstreamTarget, protocol: Option<ApiVersion>) -> bool {
    target
        .transport
        .sign_in()
        .is_none_or(|backend| protocol.is_some_and(|p| p.as_str() == backend.protocol))
}

/// The refusal for a request a sign-in target cannot serve in its protocol.
fn sign_in_protocol_refusal(target: &UpstreamTarget, protocol: Option<ApiVersion>) -> AppError {
    let accepts = target.transport.sign_in().map_or("", |backend| backend.protocol);
    let asked = protocol.map_or("media", |p| p.as_str());
    AppError::BadRequest(format!(
        "the provider {provider} is reached with the client's own sign-in and accepts only {accepts} requests; \
         a {asked} request is never translated onto it",
        provider = target.provider
    ))
}

/// Where a request goes when no route of its kind serves its model: the key's
/// pass-through (curated routes always win), or the refusal that says why there
/// is none. A model the key does have, of the other kind, is named as such and
/// never tried on a pass-through: the organisation mapped that name.
fn passthrough_or_refusal(
    model: &str,
    user: &UserContext,
    kind: ModelKind,
    protocol: ApiVersion,
    origin_host: Option<&str>,
    scope: &CredentialScope<'_>,
) -> Result<UpstreamTarget, AppError> {
    let mapped = user.model_map.mappings.get(model).is_some_and(|targets| targets.iter().any(|m| scope.admits(m)));
    if !mapped && let Some(pt) = select_byok_passthrough(&user.byok_passthrough, kind, protocol, origin_host) {
        return Ok(build_passthrough_target(pt, model));
    }
    // Every provider the request could be meant for takes only the other kind.
    let set = &user.byok_passthrough;
    let addressed: Vec<_> = match origin_host {
        Some(host) => passthroughs_for_host(set, host).collect(),
        None => set.iter().collect(),
    };
    let other_kind_only = !addressed.is_empty() && addressed.iter().all(|pt| pt.kind() != kind);
    if mapped || other_kind_only {
        return Err(AppError::ModelKind { model: model.to_string(), asked: kind });
    }
    Err(AppError::ModelNotFound { model: model.to_string(), ask: user.asks() })
}

/// The alias's route targets of the request's `kind` that `scope` admits, in
/// retry order. When none is left the caller falls back to the pass-through,
/// never to a target on another pass-through provider
/// ([`passthrough_or_refusal`]).
fn admitted_route_targets<'a>(
    user: &'a UserContext,
    alias: &str,
    kind: ModelKind,
    affinity: Option<&str>,
    lb_counters: &dashmap::DashMap<String, AtomicUsize>,
    scope: &CredentialScope<'_>,
) -> Vec<&'a UpstreamModel> {
    let serves = |m: &UpstreamModel| m.kind() == kind && scope.admits(m);
    // Judged before the counter's entry is taken: the entry holds its shard's
    // write lock until it drops. A request withheld some of the alias's
    // targets rotates its own counter: sharing the alias's with requests that
    // see a different set would let the two interleave into a fixed pick.
    let targets = user.model_map.mappings.get(alias).map_or(&[][..], Vec::as_slice);
    let admitted: Vec<usize> =
        targets.iter().enumerate().filter(|(_, m)| serves(m)).map(|(i, _)| i).collect();
    if admitted.is_empty() {
        return Vec::new();
    }
    let counter_key = if admitted.len() == targets.len() {
        alias.to_string()
    } else {
        let set: Vec<String> = admitted.iter().map(usize::to_string).collect();
        format!("{alias}\u{0}{}", set.join(","))
    };
    // The entry guard MUST drop before this returns — the caller builds targets
    // with another `lb_counters.entry()`, which on the same shard would block
    // forever. Keep nothing but the pick inside it.
    let counter = lb_counters.entry(counter_key).or_insert_with(|| AtomicUsize::new(0));
    user.model_map.select_targets_for_retry_where(alias, affinity, counter.value(), serves)
}

/// Build every selected target, skipping one that cannot be forwarded to, and
/// expand each into one target per replica endpoint of its model.
///
/// A route target's replicas come out consecutively, in the order
/// [`order_endpoints`](crate::config::endpoints::order_endpoints) gives this
/// request (`affinity` pins a session to one replica), sharing a
/// [`UpstreamTarget::route_slot`]. The endpoint table is the only place a
/// target's URLs come from: a target no enabled endpoint of its server serves
/// is dropped so the alias's remaining failover targets still serve; only when
/// none is left does the request fail.
fn collect_targets(
    models: Vec<&UpstreamModel>,
    user: &UserContext,
    credentials: &ServerCredentials,
    endpoints: &crate::config::endpoints::EndpointTable,
    lb_counters: &dashmap::DashMap<String, AtomicUsize>,
    affinity: Option<&str>,
) -> Result<Vec<UpstreamTarget>, AppError> {
    let mut targets = Vec::with_capacity(models.len());
    let mut refused = None;
    for (slot, m) in models.into_iter().enumerate() {
        let server = m.upstream_server_id.as_deref().and_then(|s| uuid::Uuid::parse_str(s).ok()).map(crate::ids::ServerId::new);
        let model_id = m.upstream_model_id.as_deref().and_then(|s| uuid::Uuid::parse_str(s).ok());
        let members = server.and_then(|server| endpoints.members(server, model_id)).unwrap_or_default();
        if members.is_empty() {
            refused = Some(no_serving_endpoint(m.upstream_model_id.as_deref()));
            continue;
        }
        let credential = match route_credential(m, user, credentials) {
            Ok(credential) => credential,
            Err(e) => {
                refused = Some(e);
                continue;
            }
        };
        let salt = m.upstream_model_id.as_deref().unwrap_or(&m.model);
        // The guard is dropped at the end of this statement: no other counter
        // of the map is taken while it is held.
        let ordered = crate::config::endpoints::order_endpoints(
            members,
            affinity,
            salt,
            lb_counters.entry(format!("endpoint:{salt}")).or_insert_with(|| AtomicUsize::new(0)).value(),
        );
        for ep in ordered {
            targets.push(build_target(m, credential.clone(), ep, slot));
        }
    }
    match refused {
        Some(e) if targets.is_empty() => Err(e),
        _ => Ok(targets),
    }
}

/// Whether an upstream refusal says the endpoint does not serve the model it
/// was sent: vLLM answers an unknown model with HTTP 404 and
/// `{"error":{"type":"NotFoundError","param":"model",…}}` (vLLM main,
/// 2026-09). Anything else — another status, another type or parameter, a
/// body that is not that JSON — is not this claim.
pub fn is_model_not_served(e: &AppError) -> bool {
    let AppError::Upstream { status: 404, body, .. } = e else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let err = &v["error"];
    err["type"] == "NotFoundError" && err["param"] == "model"
}

/// Whether another replica of the same model could answer a request this one
/// failed: no HTTP answer at all (connection, TLS, timeout), an overload or
/// server fault (408, 429, 5xx), or a 404 — a replica may lack a model its
/// siblings serve, and engines word that refusal differently (only vLLM's is
/// recognised as a mismatch to report, [`is_model_not_served`]). Any other
/// client error — a malformed body, a rejected credential, a prompt over the
/// context window — is the same on every replica, so it is not sent to the
/// others.
pub fn another_replica_may_answer(e: &AppError) -> bool {
    match e {
        AppError::Upstream { status, .. } => matches!(*status, 404 | 408 | 429) || *status >= 500,
        // A request that could not be built fails the same way on every
        // replica of the server: they share its credential and its protocol.
        // A fallback to ANOTHER server may still answer.
        AppError::UpstreamUnbuildable(_) => false,
        _ => true,
    }
}

/// Whether a "model not found" from this endpoint for this model is due to be
/// reported, recording it if so (the same once-per-interval gate as the
/// configuration-error log).
pub(crate) fn model_missing_due(endpoint_id: uuid::Uuid, model: &str) -> bool {
    crate::log_throttle::due(&format!("model-missing:{endpoint_id}:{model}"), std::time::Instant::now())
}

/// The refusal for a route target whose model no enabled endpoint serves.
pub(crate) fn no_serving_endpoint(model_id: Option<&str>) -> AppError {
    let model_id = model_id.unwrap_or("-");
    if crate::log_throttle::due(&format!("no-endpoint:{model_id}"), std::time::Instant::now()) {
        tracing::warn!(
            upstream_model_id = model_id,
            "no enabled endpoint serves this model — not forwarded (logged once per model every {} s)",
            crate::log_throttle::EVERY.as_secs()
        );
    }
    AppError::Unroutable {
        reason: "no enabled endpoint of the gateway's upstream server serves this model",
        model: None,
    }
}

/// Resolve upstream target(s) of `kind` by model name (for media and decision
/// endpoints that don't use `ApiRequest`).
///
/// Same logic as [`resolve_all_upstreams`] but accepts a raw model string instead of `ApiRequest`.
#[expect(clippy::too_many_arguments)]
pub fn resolve_all_upstreams_by_model(
    model: &str,
    kind: ModelKind,
    user: &UserContext,
    credentials: &ServerCredentials,
    lb_counters: &dashmap::DashMap<String, AtomicUsize>,
    affinity: Option<&str>,
    protocol: ApiVersion,
    origin_host: Option<&str>,
    endpoints: &crate::config::endpoints::EndpointTable,
    forwards_client_credential: bool,
) -> Result<Vec<UpstreamTarget>, AppError> {
    let scope = if forwards_client_credential {
        CredentialScope::of(user, kind, Some(protocol), origin_host)
    } else {
        CredentialScope::unconstrained(user)
    };
    let models = admitted_route_targets(user, model, kind, affinity, lb_counters, &scope);

    // Every caller here is a media, embedding or decision call, which no
    // sign-in backend serves.
    if models.is_empty() {
        return settle_sign_in(vec![passthrough_or_refusal(model, user, kind, protocol, origin_host, &scope)?], None);
    }

    settle_sign_in(collect_targets(models, user, credentials, endpoints, lb_counters, affinity)?, None)
}

/// Pick the API version the proxy will speak to the upstream, given the
/// provider and an optional explicit `upstream_api_format` override
/// (`COALESCE(route → model → server)`). This is the sole legitimate
/// downstream-side consumer of `upstream_api_format`.
/// The protocol an upstream speaks: its pinned `upstream_api_format`, else
/// derived from the provider brand.
///
/// **The single derivation, and it must stay single.** `upstream_servers.provider`
/// is free text — no vocabulary check on write, which is why this file also
/// carries `canonical_provider_key` — so a brand arrives spelled any number of
/// ways and `Provider::from_str_relaxed` is what absorbs that. A second
/// derivation matching literals by hand agrees only for the spellings whoever
/// wrote it thought of: `"Anthropic"` or `"google_gemini"` then resolve to one
/// protocol on the path that forwards the request and another on the path that
/// describes it to a client, and the two surfaces disagree about a live route
/// with nothing to report it. `pub` for exactly that reason — the admin crate
/// derives the same answer through here rather than re-deriving it.
pub fn upstream_api_version_for_provider(
    provider: &str,
    upstream_api_format: Option<&str>,
) -> ApiVersion {
    if let Some(fmt) = upstream_api_format {
        return crate::config::model_map::UpstreamFormat::parse(fmt).protocol();
    }
    // No explicit format — derive the protocol from the provider brand.
    match Provider::from_str_relaxed(provider) {
        Provider::Anthropic => ApiVersion::AnthropicMessages,
        Provider::GoogleGemini => ApiVersion::GoogleGemini,
        _ => ApiVersion::ChatCompletions,
    }
}

/// [`UpstreamTarget::conform_body`] for a target known by its dialect and
/// reasoning gate (a substitution round holds those, not the target).
pub fn conform_for(
    dialect: crate::api::mistral::ChatDialect,
    model: crate::api::mistral::ModelReasoning,
    translated: bool,
    body: bytes::Bytes,
    forward_version: crate::api::sse::ApiVersion,
) -> (bytes::Bytes, Option<crate::api::mistral::Conformed>) {
    let (body, conformed) = match (dialect, forward_version) {
        (crate::api::mistral::ChatDialect::Mistral, crate::api::sse::ApiVersion::ChatCompletions) => {
            let (body, conformed) = crate::api::mistral::conform_chat_body(body, model, translated);
            (body, Some(conformed))
        }
        (crate::api::mistral::ChatDialect::Compatible, crate::api::sse::ApiVersion::ChatCompletions) => {
            crate::api::mistral::conform_compatible_body(body)
        }
        // A translated request is rendered by the Anthropic walk, which
        // already sends only thinking Anthropic verifies.
        (_, crate::api::sse::ApiVersion::AnthropicMessages) if !translated => {
            return crate::api::messages::conform_anthropic_body(body);
        }
        _ => return (body, None),
    };
    (body, conformed.map(|c| crate::api::mistral::Conformed { dialect: dialect.label(), ..c }))
}

#[cfg(test)]
#[path = "routing_tests.rs"]
mod tests;
