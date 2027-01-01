//! `/a2a/<slug>` request handling: the pre-auth rewritten agent card and the
//! authenticated JSON-RPC dispatcher.
//!
//! Dispatch policy: `SendMessage`, `GetTask`, `ListTasks`, `CancelTask`, and
//! `GetExtendedAgentCard` forward to the upstream agent with full audit
//! capture; `SendStreamingMessage` / `SubscribeToTask` open an SSE stream
//! piped through to the client (see [`stream_response`]); the four
//! `*TaskPushNotificationConfig` methods are refused with `-32003` (the
//! rewritten card advertises `pushNotifications: false`); unknown methods get
//! `-32601`. Clients MUST send `A2A-Version: 1.0` — an absent header means
//! a 0.3-dialect client per spec, refused with `-32009`.
//!
//! A message-bearing call ([`A2aMethod::is_message`]) additionally runs the
//! [`policy`] and [`guardrail`] hops — the same rule engine and the same
//! classifier that gate the LLM and MCP paths, screening what the caller sends
//! (before it leaves) and what the agent replies (before it is handed back).
//! Enforcement rewrites the payload; the audit row keeps the original prose plus
//! a diff of what fired, so an operator always sees what was really said.

use streamscope_core::audit::ErrorCategory;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Response, StatusCode};
use serde_json::Value;
use uuid::Uuid;

use streamscope_core::a2a::extensions;
use streamscope_core::a2a::errors::{jsonrpc_error, A2aErrorCode};
use streamscope_core::a2a::model::{A2aMethod, A2aRequest, A2aStreamEvent};
use streamscope_core::a2a::ownership as named;
use streamscope_core::a2a::wire::v1_0;
use streamscope_core::audit::a2a::A2aAuditRecord;
use streamscope_core::config::TenantId;
use streamscope_core::config::a2a::A2aUpstreamAgent;
use streamscope_core::error::{AppError, AuthError};
use streamscope_core::guardrail::{Checkpoint, Unchecked};
use streamscope_core::ids::{CredentialId, UserId, WorkspaceId};
use streamscope_core::proxy::AppState;
use streamscope_core::proxy::outcome::{self, OutcomeCell, Reason};

use super::ownership::{Denied, Ownership};
use super::{guardrail, ownership, policy, upstream};
use crate::mcp::handler::extract_bearer;

/// Router state: the proxy's shared `AppState` plus the A2A audit channel.
#[derive(Clone)]
pub struct A2aRouterState {
    pub app: Arc<AppState>,
    pub a2a_audit_tx: streamscope_core::audit::AuditSender<A2aAuditRecord>,
    /// Who says whose a task is ([`super::ownership`]).
    pub owners: Arc<dyn ownership::KnowsOwners>,
}

/// The dialect this gateway speaks. Patch levels never participate in
/// negotiation (spec § 3.6).
const SUPPORTED_VERSION: &str = "1.0";

/// Whether this gateway serves the streaming methods. The rewritten card ANDs
/// this with the upstream's own `capabilities.streaming`, so an agent that
/// doesn't stream still advertises `false` — the card never promises what
/// either side can't deliver.
const GATEWAY_SERVES_STREAMING: bool = true;

/// The largest JSON-RPC request body read.
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

// ─── Agent card (pre-auth) ───────────────────────────────────────────────────

/// `GET /a2a/{slug}/.well-known/agent-card.json` (and the legacy
/// `agent.json` alias — the ecosystem still splits on the filename).
///
/// Unauthenticated by design — card discovery happens before a client has
/// credentials (the rewritten card is what TELLS it which credential scheme
/// to use). Tenant resolution is by the globally-unique agent slug, the
/// `protected_resource_metadata_handler` precedent. The card is rewritten
/// per request: interface pinned to this gateway mount, gateway key scheme,
/// push notifications off, streaming advertised only when both the gateway and
/// the upstream agent serve it, signatures stripped.
pub async fn agent_card_handler(
    State(state): State<A2aRouterState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let registry = state.app.tenant_registry.load();
    let mut found: Option<(A2aUpstreamAgent, Option<String>)> = None;
    for cfg in registry.values() {
        if let Some(agent) = cfg.a2a.lookup_by_slug(&slug) {
            found = Some((agent.clone(), cfg.proxy_public_url.clone()));
            break;
        }
    }
    let Some((agent, proxy_url)) = found else {
        return json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({"error": "no A2A agent matches this slug"}),
        );
    };
    // Fail closed: without the tenant's public proxy URL the rewritten
    // interface would advertise an unreachable endpoint.
    let Some(proxy_url) = proxy_url else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"error": "proxy public URL not configured for this tenant — set it under Settings → Defaults"}),
        );
    };
    let mount_url = format!("{}/a2a/{}", proxy_url.trim_end_matches('/'), agent.slug);
    let card = streamscope_core::a2a::card::rewrite_card(&agent.agent_card, &mount_url, named::card_tenant(&agent.agent_card).as_deref(), GATEWAY_SERVES_STREAMING);
    let body = serde_json::to_vec(&card).unwrap_or_else(|_| b"{}".to_vec());

    // HTTP caching contract (spec § 8.6.1 server requirements): a strong
    // content-derived ETag — the served body is a pure function of the cached
    // card and the mount URL — plus Last-Modified from the card's last
    // upstream fetch. A matching If-None-Match answers 304 with no body.
    let etag = {
        use sha2::{Digest, Sha256};
        format!("\"{}\"", hex::encode(Sha256::digest(&body)))
    };
    let last_modified = agent
        .card_fetched_at
        .map(|t| t.format("%a, %d %b %Y %H:%M:%S GMT").to_string());
    // Short TTL: cheap to re-serve, and a card refresh / credential-scheme
    // change should propagate quickly.
    const CACHE_CONTROL: &str = "public, max-age=300";

    // RFC 9110 § 13.1.2: If-None-Match uses WEAK comparison — a `W/` prefix
    // on the client's validator must still match our strong ETag.
    let revalidated = headers
        .get("if-none-match")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| {
            inm.split(',').any(|t| {
                let t = t.trim();
                t == "*" || t.trim_prefix("W/") == etag
            })
        });

    let mut builder = Response::builder()
        .status(if revalidated { StatusCode::NOT_MODIFIED } else { StatusCode::OK })
        .header("cache-control", CACHE_CONTROL)
        .header("etag", &etag);
    if let Some(lm) = &last_modified {
        builder = builder.header("last-modified", lm);
    }
    if revalidated {
        return builder
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    builder
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

// ─── JSON-RPC dispatcher ─────────────────────────────────────────────────────

/// Resolved per-request identity + agent, produced by the auth gauntlet.
struct A2aIdentity {
    tenant_id: TenantId,
    workspace_id: WorkspaceId,
    user_id: UserId,
    credential: Option<CredentialId>,
    user: streamscope_core::auth::UserContext,
    /// The configuration of the caller's tenant, from the same registry load
    /// that authenticated it: every config read of the call goes through it.
    config: Arc<streamscope_core::config::TenantConfig>,
    agent: A2aUpstreamAgent,
    /// Which client made this call, resolved by the same three-tier detection
    /// (`X-App-Id` header → referer → user-agent) the LLM and MCP paths use. It
    /// is both an audit column and a policy axis: an `app_filter` on an
    /// `agent_calls` rule has nothing to match without it.
    app_id: Option<String>,
    detection_method: Option<String>,
}

/// Resolve the calling key and the addressed agent, enforcing the workspace
/// allowlist. Unknown slug / missing tenant config renders the same generic
/// invalid-key error as a bad credential — a probing client learns nothing
/// about which slugs exist inside other tenants.
async fn resolve_identity(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
) -> Result<A2aIdentity, AppError> {
    let bearer = extract_bearer(headers).ok_or(AppError::Auth(AuthError::MissingHeader))?;
    let streamscope_core::auth::TenantRequestCtx { user: ctx, config: cfg } =
        streamscope_core::auth::authenticate_proxy(&bearer, &state.tenant_registry.load())?;
    let invalid = || {
        AppError::Auth(AuthError::UnrecognizedFormat(
            streamscope_core::auth::credential_prefix(&bearer, 12),
        ))
    };
    // Resolve the slug against the CALLER's tenant config only — never a
    // cross-tenant scan (that is reserved for the unauthenticated card GET,
    // which discloses only what the card itself publishes).
    let agent = cfg.a2a.lookup_by_slug(slug).ok_or_else(invalid)?.clone();
    if !ctx.allows_a2a_agent(agent.id) {
        return Err(AppError::Auth(AuthError::WorkspaceA2aAccessDenied {
            workspace_id: ctx.workspace_id,
            agent_id: agent.id,
        }));
    }
    let attribution = streamscope_core::middleware::attribution::extract_attribution(
        headers,
        ctx.user_id,
        &cfg.app_patterns,
        false,
    );
    Ok(A2aIdentity {
        tenant_id: ctx.tenant(),
        workspace_id: ctx.workspace(),
        user_id: ctx.user(),
        credential: ctx.credential(),
        user: ctx,
        config: cfg,
        agent,
        app_id: attribution.app_id,
        detection_method: attribution.detection_method,
    })
}

/// `POST /a2a/{slug}` — the JSON-RPC 2.0 binding endpoint.
pub async fn a2a_handler(
    State(state): State<A2aRouterState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let started = std::time::Instant::now();
    let request_id = streamscope_core::ids::mint_request_id();

    // ── Auth + allowlist (HTTP-level errors — no JSON-RPC envelope yet) ──
    let identity = match resolve_identity(&state.app, &headers, &slug).await {
        Ok(identity) => identity,
        Err(e) => return app_error_response(e),
    };

    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let session_id = headers
        .get("x-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| identity.user.provenance.run_session())
        .map(|raw| {
            streamscope_core::proxy::content::session_id_from_client(
                &raw,
                identity.tenant_id,
                identity.user_id,
            )
        });

    // Everything from here on is auditable — one record per request, emitted
    // on every outcome, through `reply` as the single exit point.
    let mut audit = AuditDraft {
        state: &state,
        identity: &identity,
        request_id,
        started,
        user_agent,
        session_id,
        request_bytes: 0,
        extensions: Vec::new(),
        screening: Screening::default(),
    };

    // Read once the caller is known. Over the size cap, or not received
    // within the body deadline, the error names which.
    let body = match axum::body::to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(body) => body,
        Err(e) => {
            let e = AppError::BadRequest(format!(
                "could not read the request body (at most {MAX_REQUEST_BODY_BYTES} bytes): {e}"
            ));
            audit.record_rejection(&e).await;
            return app_error_response(e);
        }
    };
    audit.request_bytes = body.len() as i32;

    // ── RPM + budget (fleet-convergent counters, same checks as MCP; TPM is
    // token-denominated and nothing on the A2A wire carries tokens). A denial
    // is audited like any other outcome — an operator investigating a capped
    // key must see the refused calls, not a silent gap — but the client gets
    // the honest HTTP 429 rather than a JSON-RPC error (the JSON-RPC error
    // space has no rate-limit code, and 429 is what a client can act on).
    for check in [
        streamscope_core::middleware::rate_limit::check_rate_limit(
            &identity.user,
            &state.app.usage,
            streamscope_core::middleware::rate_limit::RateSurface::A2a,
        ),
        streamscope_core::middleware::rate_limit::check_budget(
            &identity.user,
            &state.app.usage,
            identity.config.pricing.accounting_currency,
        ),
    ] {
        if let Err(e) = check {
            audit.record_rejection(&e).await;
            return app_error_response(e);
        }
    }

    // ── Version negotiation (spec § 3.6: absent ⇒ 0.3) ──
    let version = headers
        .get("a2a-version")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if version != SUPPORTED_VERSION {
        let detail = if version.is_empty() {
            "A2A-Version header missing (0.3-dialect clients are not supported); send A2A-Version: 1.0"
                .to_string()
        } else {
            format!("A2A protocol version {version} is not supported; send A2A-Version: 1.0")
        };
        let envelope = jsonrpc_error(&Value::Null, A2aErrorCode::VersionNotSupported, &detail);
        return audit
            .reply(Reason::BadRequest, None, StatusCode::BAD_REQUEST, envelope, None, 0)
            .await;
    }

    // ── Content-Type gate (spec error table: ContentTypeNotSupportedError).
    // Only a PRESENT non-JSON media type is refused; an absent header falls
    // through to the JSON parse, which stays the authoritative check. ──
    let media_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !media_type.is_empty()
        && media_type != "application/json"
        && !media_type.ends_with("+json")
    {
        let envelope = jsonrpc_error(
            &Value::Null,
            A2aErrorCode::ContentTypeNotSupported,
            &format!("unsupported Content-Type {media_type}; send application/json"),
        );
        return audit
            .reply(Reason::BadRequest, None, StatusCode::BAD_REQUEST, envelope, None, 0)
            .await;
    }

    // ── JSON-RPC envelope parse ──
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            let envelope = jsonrpc_error(
                &Value::Null,
                A2aErrorCode::ParseError,
                &format!("request body is not valid JSON: {e}"),
            );
            return audit
                .reply(Reason::BadRequest, None, StatusCode::BAD_REQUEST, envelope, None, 0)
                .await;
        }
    };
    if !parsed.is_object() || parsed.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        let envelope = jsonrpc_error(
            &Value::Null,
            A2aErrorCode::InvalidRequest,
            "expected a single JSON-RPC 2.0 request object",
        );
        return audit
            .reply(Reason::BadRequest, None, StatusCode::BAD_REQUEST, envelope, None, 0)
            .await;
    }
    let rpc_id = parsed.get("id").cloned().unwrap_or(Value::Null);
    // What is read here is what the agent reads: the envelope's own members, each
    // once, and an id as JSON-RPC 2.0 has one. The caller's bytes then travel as
    // they came, numbers included.
    let whole = |n: &serde_json::Number| n.is_i64() || n.is_u64();
    let refusal = if !matches!(&rpc_id, Value::String(_) | Value::Null) && !rpc_id.as_number().is_some_and(whole) {
        // A fraction, or a number too large to keep exact, would come back to the
        // caller changed.
        Some("the request's id is not a string, a whole number or null")
    } else if parsed.as_object().is_some_and(|m| m.keys().any(|k| !["jsonrpc", "id", "method", "params"].contains(&k.as_str()))) {
        Some("the request has a member JSON-RPC 2.0 does not define")
    } else if !streamscope_core::a2a::domain::members_distinct(&body) {
        Some("the request names a member twice")
    } else {
        None
    };
    if let Some(why) = refusal {
        let id = if matches!(rpc_id, Value::String(_)) || rpc_id.as_number().is_some_and(whole) { rpc_id } else { Value::Null };
        let envelope = jsonrpc_error(&id, A2aErrorCode::InvalidRequest, why);
        return audit
            .reply(Reason::BadRequest, None, StatusCode::BAD_REQUEST, envelope, None, 0)
            .await;
    }
    if let Err(refusal) = named::envelope_reads_once(&parsed) {
        let envelope = jsonrpc_error(&rpc_id, A2aErrorCode::InvalidRequest, Denied::from(refusal).message());
        return audit
            .reply(Reason::BadRequest, None, StatusCode::BAD_REQUEST, envelope, None, 0)
            .await;
    }
    let Some(method_str) = parsed.get("method").and_then(Value::as_str) else {
        let envelope = jsonrpc_error(
            &rpc_id,
            A2aErrorCode::InvalidRequest,
            "request has no method",
        );
        return audit
            .reply(Reason::BadRequest, None, StatusCode::BAD_REQUEST, envelope, None, 0)
            .await;
    };
    let request = A2aRequest {
        rpc_id: rpc_id.clone(),
        method: A2aMethod::parse(method_str),
        params: parsed.get("params").cloned().unwrap_or(Value::Null),
    };

    // The header goes to the agent and no rule reads it, so it holds what the
    // protocol puts there and no text.
    match extensions::requested(&headers) {
        Ok(uris) => audit.extensions = uris,
        Err(extensions::NotExtensions) => {
            let envelope = jsonrpc_error(&rpc_id, A2aErrorCode::InvalidRequest, extensions::REFUSAL);
            return audit
                .reply(Reason::BadRequest, Some(&request), StatusCode::BAD_REQUEST, envelope, None, 0)
                .await;
        }
    }

    // ── Method gate ──
    if request.method.is_push_notification_config() {
        let envelope = jsonrpc_error(
            &rpc_id,
            A2aErrorCode::PushNotificationNotSupported,
            "push notifications are not supported through this gateway",
        );
        return audit
            .reply(Reason::BadRequest, Some(&request), StatusCode::OK, envelope, None, 0)
            .await;
    }
    if matches!(request.method, A2aMethod::Unknown(_)) {
        let envelope = jsonrpc_error(
            &rpc_id,
            A2aErrorCode::MethodNotFound,
            &format!("method not found: {method_str}"),
        );
        return audit
            .reply(Reason::BadRequest, Some(&request), StatusCode::OK, envelope, None, 0)
            .await;
    }

    // ── Request-phase screening (every call: a text can be in any of its parameters) ──
    //
    // A refusal ends the call here — the agent is never contacted. An enforced
    // rewrite re-serializes the envelope so the agent sees the screened message;
    // the audit row keeps the original (`request.params`) plus the diff of what
    // fired, so the operator sees what was really sent AND what was withheld.
    let mut body = body;
    // The params as they are sent: the caller's, or what the screen made of them.
    let mut sent_params = request.params.clone();
    if streamscope_core::a2a::domain::costly_to_read(&parsed) {
        let envelope = jsonrpc_error(&rpc_id, A2aErrorCode::InvalidParams, "the names of the request's members are too long");
        return audit
            .reply(Reason::BadRequest, None, StatusCode::OK, envelope, None, 0)
            .await;
    }
    {
        match screen_request(&state.app, &identity, &mut sent_params, &mut audit.screening).await {
            RequestScreen::Blocked { message } => {
                let envelope = jsonrpc_error(&rpc_id, A2aErrorCode::BlockedByPolicy, &message);
                return audit
                    .reply(Reason::PolicyBlock, Some(&request), StatusCode::OK, envelope, None, 0)
                    .await;
            }
            RequestScreen::Rewritten => {
                let mut envelope = parsed.clone();
                envelope["params"] = sent_params.clone();
                match serde_json::to_vec(&envelope) {
                    Ok(bytes) => body = bytes::Bytes::from(bytes),
                    Err(e) => {
                        // Never forward the un-screened body as a fallback — that
                        // would hand the agent exactly the content the guardrail
                        // just withheld. Fail the call instead.
                        tracing::error!("a2a screened body re-serialization failed: {e}");
                        let envelope = jsonrpc_error(
                            &rpc_id,
                            A2aErrorCode::InternalError,
                            "the gateway could not apply its policy to this message",
                        );
                        return audit
                            .reply(
                                Reason::Internal,
                                Some(&request),
                                StatusCode::INTERNAL_SERVER_ERROR,
                                envelope,
                                None,
                                0,
                            )
                            .await;
                    }
                }
            }
            RequestScreen::Clean => {}
        }
    }

    // ── Whose task it is ──
    //
    // Read from what is sent, last before it is: a call refused above takes no
    // conversation for its caller.
    let mut ownership = Ownership::new(state.owners.clone(), &identity.user, &identity.agent);
    let tenant = named::card_tenant(&identity.agent.agent_card);
    let mut sent = A2aRequest { rpc_id: rpc_id.clone(), method: request.method.clone(), params: sent_params };
    let entered = match named::named_by(&sent, tenant.as_deref()) {
        Ok(names) => {
            let starts = matches!(request.method, A2aMethod::SendMessage | A2aMethod::SendStreamingMessage);
            ownership.enter(&names, starts).await
        }
        Err(refusal) => Err(refusal.into()),
    };
    // Left out by the client, the agent would choose among those behind its address, and
    // the owners asked about would be another's.
    if let Some(tenant) = &tenant
        && entered.is_ok()
        && sent.params.get("tenant").and_then(Value::as_str) != Some(tenant.as_str())
    {
        if sent.params.is_null() {
            sent.params = serde_json::json!({});
        }
        let Some(named) = with_tenant(&body, tenant) else {
            let envelope = jsonrpc_error(&rpc_id, A2aErrorCode::InternalError, "the gateway could not address this message to the agent");
            return audit
                .reply(Reason::Internal, Some(&request), StatusCode::INTERNAL_SERVER_ERROR, envelope, None, 0)
                .await;
        };
        body = named;
        sent.params["tenant"] = Value::String(tenant.clone());
    }
    if request.method == A2aMethod::ListTasks {
        // A conversation that is not the caller's holds no task of theirs.
        let answered = match entered {
            Ok(()) => list_tasks(&identity, &mut ownership, &sent, &service_headers(&audit.extensions)).await,
            Err(Denied::Context) => Ok((StatusCode::OK, no_tasks(&rpc_id), None, 0)),
            Err(denied) => Err(denied.into()),
        };
        return answer_list(&state, audit, &request, answered).await;
    }
    if let Err(denied) = entered {
        return audit.deny(&request, denied, 0).await;
    }
    // The one task the call is about, for a method whose answer is that task.
    let asked = match request.method {
        A2aMethod::GetTask | A2aMethod::CancelTask => sent.params["id"].as_str().map(str::to_string),
        _ => None,
    };

    if request.method == A2aMethod::SubscribeToTask {
        ownership.follows = sent.params["id"].as_str().map(str::to_string);
    }
    if request.method.is_streaming() {
        return stream_response(state.clone(), audit, request, body, ownership).await;
    }

    // ── Forward ──
    let service_headers = service_headers(&audit.extensions);
    let reply = match upstream::forward_call(&identity.agent, body.clone(), &service_headers).await
    {
        Ok(reply) => reply,
        Err(e) => {
            // Transport-level failure: sanitized JSON-RPC internal error —
            // never the raw transport detail.
            let envelope = jsonrpc_error(&rpc_id, A2aErrorCode::InternalError, &e.to_string());
            return audit
                .reply(Reason::of_error(&e), Some(&request), StatusCode::BAD_GATEWAY, envelope, None, 0)
                .await;
        }
    };

    let upstream_ms = reply.latency_ms;
    let response_json: Value = match serde_json::from_slice(&reply.body) {
        Ok(mut v) => {
            named::without_task_in_error(&mut v);
            v
        }
        Err(_) => {
            // Upstream broke the JSON-RPC contract — sanitized internal
            // error toward the client; the audit row records the failure.
            let envelope = jsonrpc_error(
                &rpc_id,
                A2aErrorCode::InvalidAgentResponse,
                "upstream agent returned a non-JSON response",
            );
            return audit
                .reply(Reason::UpstreamError, Some(&request), StatusCode::BAD_GATEWAY, envelope, None, upstream_ms)
                .await;
        }
    };

    // What the agent says of someone else's task goes no further, the caller's own
    // audit row included: judged as it was sent, before anything is left out.
    if request.method != A2aMethod::GetExtendedAgentCard
        && !(reply.status >= 400 && named::refuses_the_call(&response_json))
        && let Err(denied) = receive_to_the_end(&state, ownership, &response_json, asked).await
    {
        return audit.deny(&request, denied, upstream_ms).await;
    }

    // The answer is served as it was read into the protocol's shape: what the
    // screen below does not know of is not in it.
    let (status, mut response_json, mut original_envelope) =
        read_answer(&request.method, &rpc_id, reply.status, response_json);

    // GetExtendedAgentCard returns a card whose interfaces/auth point at the
    // upstream — rewrite it exactly like the public card so clients never
    // learn (or try to use) the upstream endpoint. Fail CLOSED: without the
    // tenant's public URL there is no mount to rewrite to, and passing the
    // upstream card through would hand the client the real endpoint and its
    // credential scheme.
    //
    // The audit keeps the card the AGENT served, snapshotted before the rewrite:
    // its `supportedInterfaces`, its `securitySchemes`, its `signatures` are
    // exactly the fields an investigator goes looking for after suspecting a peer
    // was compromised (did it start advertising a new endpoint? did its signature
    // stop verifying?), and the rewritten copy would show them all as ours.
    if original_envelope.is_none()
        && request.method == A2aMethod::GetExtendedAgentCard
        && response_json.get("result").is_some()
    {
        original_envelope = Some(response_json.clone());
    }
    if request.method == A2aMethod::GetExtendedAgentCard
        && let Some(result) = response_json.get_mut("result")
    {
        let Some(proxy_url) = identity.config.proxy_public_url.clone() else {
            let envelope = jsonrpc_error(
                &rpc_id,
                A2aErrorCode::InternalError,
                "gateway public URL is not configured for this tenant",
            );
            return audit
                .reply(
                    Reason::Internal,
                    Some(&request),
                    StatusCode::SERVICE_UNAVAILABLE,
                    envelope,
                    None,
                    upstream_ms,
                )
                .await;
        };
        let mount_url = format!(
            "{}/a2a/{}",
            proxy_url.trim_end_matches('/'),
            identity.agent.slug
        );
        *result = streamscope_core::a2a::card::rewrite_card(result, &mount_url, tenant.as_deref(), GATEWAY_SERVES_STREAMING);
    }

    // ── Response-phase screening ──
    //
    // The agent's reply is third-party content the caller will fold into its own
    // model's context, so it is screened like fetched web content. The audit row
    // records the ORIGINAL reply (`original_envelope`); the client gets the
    // screened one. Non-streamed only — a streamed reply is already on the wire
    // (see `stream_response`).
    if request.method.reply_carries_content() {
        let before = original_envelope
            .clone()
            .unwrap_or_else(|| response_json.clone());
        if screen_reply(
            &state.app,
            &identity,
            &request.method,
            &mut response_json,
            &mut audit.screening,
        )
        .await
        {
            original_envelope = Some(before);
        }
    }

    audit
        .reply(
            agent_reply_reason(status, &response_json),
            Some(&request),
            status,
            response_json,
            original_envelope,
            upstream_ms,
        )
        .await
}

// ─── ListTasks ───────────────────────────────────────────────────────────────

/// How many of the agent's pages one call reads while they hold no task of the
/// caller's. Past it the caller gets an empty page and a token to go on.
const LIST_MAX_PAGES: usize = 10;

/// How long one call goes on to a further page: an agent slow to list must not keep
/// the caller past its own patience, without the token it would go on from.
const LIST_MAX_TIME: std::time::Duration = std::time::Duration::from_secs(10);

/// Why a list has no answer of the agent's.
enum NoList {
    Denied(Denied),
    Unreached(AppError),
}

impl From<Denied> for NoList {
    fn from(denied: Denied) -> Self {
        Self::Denied(denied)
    }
}

/// A list's status and envelope, what the agent sent where it could not be read as one,
/// and how long the agent took.
type Listed = Result<(StatusCode, Value, Option<Value>, u64), NoList>;

/// The result of a list with these tasks. `totalSize` counts them alone: how many
/// tasks others have is not the caller's to know.
fn list_envelope(rpc_id: &Value, tasks: Vec<Value>, next: Option<String>, page_size: Option<Value>) -> Value {
    let count = tasks.len();
    serde_json::json!({ "jsonrpc": "2.0", "id": rpc_id, "result": {
        "tasks": tasks,
        "nextPageToken": next.unwrap_or_default(),
        "pageSize": page_size.unwrap_or_else(|| count.into()),
        "totalSize": count,
    }})
}

fn no_tasks(rpc_id: &Value) -> Value {
    list_envelope(rpc_id, Vec::new(), None, None)
}

/// The call with the `tenant` of the agent's card in its params, the rest as it came:
/// read into values, a long number would be sent changed.
fn with_tenant(body: &[u8], tenant: &str) -> Option<bytes::Bytes> {
    use serde_json::value::{RawValue, to_raw_value};
    type Members = std::collections::BTreeMap<String, Box<RawValue>>;
    let mut envelope: Members = serde_json::from_slice(body).ok()?;
    let mut params: Members = match envelope.get("params") {
        Some(params) => serde_json::from_str::<Option<Members>>(params.get()).ok()?.unwrap_or_default(),
        None => Members::new(),
    };
    params.insert("tenant".to_string(), to_raw_value(tenant).ok()?);
    envelope.insert("params".to_string(), to_raw_value(&params).ok()?);
    serde_json::to_vec(&envelope).ok().map(bytes::Bytes::from)
}

/// Take `token` out of every text in `v`.
fn withhold(v: &mut Value, token: &str) {
    match v {
        Value::String(text) if text.contains(token) => *text = text.replace(token, "(withheld)"),
        Value::Array(items) => items.iter_mut().for_each(|v| withhold(v, token)),
        Value::Object(members) => members.values_mut().for_each(|v| withhold(v, token)),
        _ => {}
    }
}

/// Take what a received answer is about as the caller's ([`Ownership::receive`]), also when
/// the client leaves meanwhile: only its owner reaches it. A client that leaves before the
/// agent answered drops the call, and what the agent makes of it is no one's.
async fn receive_to_the_end(
    state: &A2aRouterState,
    mut ownership: Ownership,
    envelope: &Value,
    asked: Option<String>,
) -> Result<(), Denied> {
    let envelope = envelope.clone();
    let received = async move { ownership.receive(&envelope, asked.as_deref()).await };
    state.app.audit_task_tracker.spawn(received).await.unwrap_or(Err(Denied::Unrecorded))
}

/// The caller's own tasks among the agent's, which lists everyone's: one of its
/// pages at a time, each kept to the caller's, until one holds some.
async fn list_tasks(
    identity: &A2aIdentity,
    ownership: &mut Ownership,
    request: &A2aRequest,
    headers: &[(&'static str, String)],
) -> Listed {
    let invalid_token = Denied::Unreadable("the page token is not valid");
    let key = streamscope_core::crypto::get_encryption_key().ok_or(Denied::Unknown)?;
    let mut params = match &request.params {
        Value::Null => serde_json::json!({}),
        params => params.clone(),
    };
    let mut page = match named::take_page_token(&mut params).map_err(Denied::from)? {
        None => None,
        Some(sealed) => Some(named::open_page_token(&sealed, &ownership.owner(), &key).ok_or(invalid_token)?),
    };
    let mut upstream_ms = 0;
    let mut pages = 0;
    let began = std::time::Instant::now();
    loop {
        pages += 1;
        if let Some(token) = &page {
            params["pageToken"] = Value::String(token.clone());
        }
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": request.rpc_id, "method": request.method.as_str(), "params": params,
        });
        let reply = upstream::forward_call(&identity.agent, bytes::Bytes::from(body.to_string()), headers)
            .await
            .map_err(NoList::Unreached)?;
        upstream_ms += reply.latency_ms;
        let mut received: Value = serde_json::from_slice(&reply.body).map_err(|_| Denied::Unlisted)?;
        named::without_task_in_error(&mut received);
        // An agent may quote the token it was sent, which is sealed to the client.
        if let (Some(token), Some(error)) = (&page, received.get_mut("error")) {
            withhold(error, token);
        }
        let listed = received.get("result").is_some_and(|r| !r.is_null());
        // Others' tasks are left out of what the agent sent, before it is read.
        if let Some(result) = received.get_mut("result").filter(|r| !r.is_null()) {
            let own = ownership.own_tasks(&named::listed(result).map_err(|_| Denied::Unlisted)?).await?;
            if let Some(tasks) = result.get_mut("tasks").and_then(Value::as_array_mut) {
                let mut own = own.into_iter();
                tasks.retain(|_| own.next() == Some(true));
            }
        } else if named::given_in(&received) != Ok(None) && !(reply.status >= 400 && named::refuses_the_call(&received)) {
            // Tasks where no list is: whose, no one looked.
            return Err(Denied::Unlisted.into());
        }
        let (status, mut envelope, sent) = read_answer(&request.method, &request.rpc_id, reply.status, received);
        let Some(result) = envelope.get_mut("result") else {
            // What is around the tasks speaks of everyone's: their number, where a page ends.
            let sent = if listed { Some(serde_json::json!({})) } else { sent };
            return Ok((status, envelope, sent, upstream_ms));
        };
        let tasks = result.get_mut("tasks").and_then(Value::as_array_mut).map(std::mem::take).unwrap_or_default();
        let next = result.get("nextPageToken").and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string);
        // The page just read is no next one: sealed, the client could not see that it is the same.
        let next = next.filter(|n| Some(n) != page.as_ref());
        if tasks.is_empty() && next.is_some() && pages < LIST_MAX_PAGES && began.elapsed() < LIST_MAX_TIME {
            page = next;
            continue;
        }
        let next = match next {
            Some(token) => Some(named::seal_page_token(&token, &ownership.owner(), &key).ok_or(Denied::Unlisted)?),
            None => None,
        };
        let page_size = result.get("pageSize").cloned();
        return Ok((status, list_envelope(&request.rpc_id, tasks, next, page_size), None, upstream_ms));
    }
}

/// Screen a list and give it. The row holds what the caller was given: what others'
/// tasks said is not theirs to read there either.
async fn answer_list(
    state: &A2aRouterState,
    mut audit: AuditDraft<'_>,
    request: &A2aRequest,
    listed: Listed,
) -> Response<Body> {
    let (status, mut envelope, sent, upstream_ms) = match listed {
        Ok(listed) => listed,
        Err(NoList::Denied(denied)) => return audit.deny(request, denied, 0).await,
        Err(NoList::Unreached(e)) => {
            let envelope = jsonrpc_error(&request.rpc_id, A2aErrorCode::InternalError, &e.to_string());
            return audit
                .reply(Reason::of_error(&e), Some(request), StatusCode::BAD_GATEWAY, envelope, None, 0)
                .await;
        }
    };
    let before = envelope.clone();
    let identity = audit.identity;
    let screened =
        screen_reply(&state.app, identity, &request.method, &mut envelope, &mut audit.screening).await;
    audit
        .reply(
            agent_reply_reason(status, &envelope),
            Some(request),
            status,
            envelope,
            sent.or(screened.then_some(before)),
            upstream_ms,
        )
        .await
}

/// What the agent answered as it may be served
/// ([`streamscope_core::a2a::answer::answer`]), with its status, and the answer
/// as it came where the two differ, for the audit row. An answer in no known
/// shape becomes the gateway's own error, which says what is wrong with it and
/// quotes nothing; the agent's refusal status stays.
fn read_answer(
    method: &A2aMethod,
    rpc_id: &Value,
    status: u16,
    received: Value,
) -> (StatusCode, Value, Option<Value>) {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    match streamscope_core::a2a::answer::answer(method, rpc_id, &received) {
        Ok(served) => {
            let original = (served != received).then_some(received);
            (status, served, original)
        }
        Err(why) => {
            let envelope = jsonrpc_error(
                rpc_id,
                A2aErrorCode::InvalidAgentResponse,
                &format!("the agent's answer could not be read: {why}"),
            );
            let status = if status.is_success() { StatusCode::BAD_GATEWAY } else { status };
            // The whole of it, as the row's result.
            let kept = streamscope_core::a2a::domain::keep_whole(&received);
            (status, envelope, Some(serde_json::json!({ "result": kept })))
        }
    }
}

// ─── Policy + guardrail hops ─────────────────────────────────────────────────

/// The phase a policy finding fired in, as stamped on the audit row.
const PHASE_REQUEST: &str = "request";
const PHASE_RESPONSE: &str = "response";

/// What the request-phase hops decided.
enum RequestScreen {
    /// Nothing fired — forward the body verbatim.
    Clean,
    /// A rule or a verdict rewrote the message; `params` now holds the screened
    /// version and must be forwarded in place of the original.
    Rewritten,
    /// A `Block` rule matched. The agent is never contacted.
    Blocked { message: String },
}

/// Everything the policy + guardrail hops produced for one call — the audit
/// row's badges and its `transform_diff`. Carried on the [`AuditDraft`] so every
/// exit path stamps it without a per-call-site argument.
#[derive(Default)]
pub struct Screening {
    badges: Vec<streamscope_core::audit::AuditBadge>,
    /// Every rule that fired, with the phase it fired in. A Vec, not a slot: a
    /// request-phase rule can rewrite the outbound message AND a response-phase
    /// rule the reply, and an operator looking at a modified call must see both —
    /// keeping one would let the later finding erase the earlier one's record.
    policy: Vec<(&'static str, streamscope_core::config::tool_rules::RiskResult)>,
    guardrail_steps: Vec<streamscope_core::proxy::content::GuardrailStepDiff>,
    /// What each detector said of each text it read, on either phase.
    results: streamscope_core::guardrail::DetectorResults,
}

impl Screening {
    /// Record a rule that fired. A bare `allow` with no rule id carries nothing
    /// an operator can act on, so it is dropped rather than stored as noise.
    fn add_policy(
        &mut self,
        phase: &'static str,
        result: streamscope_core::config::tool_rules::RiskResult,
    ) {
        if result.id.is_some() || result.action != "allow" {
            self.policy.push((phase, result));
        }
    }

    /// The typed `transform_diff` payload: every rule that fired plus every
    /// guardrail finding. `{}` when nothing fired — an empty diff renders as no
    /// banner rather than an empty one.
    fn transform_diff(&self) -> Value {
        let mut diff = serde_json::Map::new();
        if !self.policy.is_empty() {
            let findings: Vec<Value> = self
                .policy
                .iter()
                .map(|(phase, r)| {
                    let mut finding = serde_json::json!({
                        "phase": phase,
                        "rule_id": r.id,
                        "risk": r.risk,
                        "title": r.title,
                        "description": r.description,
                        "action": r.action,
                    });
                    if r.not_applied {
                        finding["not_applied"] = Value::Bool(true);
                    }
                    crate::mcp::handler::put_would_rewrite(
                        &mut finding,
                        r.would_rewrite.as_ref(),
                        crate::settings::proxy_settings().a2a_audit_stream_max_bytes,
                    );
                    finding
                })
                .collect();
            diff.insert("policy_findings".to_string(), Value::Array(findings));
        }
        if !self.guardrail_steps.is_empty()
            && let Ok(steps) = serde_json::to_value(&self.guardrail_steps)
        {
            diff.insert("guardrail_steps".to_string(), steps);
        }
        Value::Object(diff)
    }
}

/// The row's diff with the extensions the client asked for, when it named any.
fn with_extensions(mut diff: Value, requested: &[String]) -> Value {
    if !requested.is_empty() {
        diff["requested_extensions"] = serde_json::json!(requested);
    }
    diff
}

/// Whose texts the guardrail reads, and who asks the questions about them.
fn reader(app: &Arc<AppState>, identity: &A2aIdentity) -> streamscope_core::guardrail::Reader {
    streamscope_core::proxy::decide::reader(app, &identity.config, identity.workspace_id, identity.tenant_id, identity.user_id)
}

/// Resolve the workspace's effective tool rules + guardrail. Both go through the
/// canonical per-workspace resolvers — never the tenant defaults directly — so an
/// Off profile really means off.
fn effective_policy(
    identity: &A2aIdentity,
) -> (
    ToolPolicy,
    streamscope_core::guardrail::GuardrailSettings,
) {
    let ws = identity.user.workspace_id;
    (
        ToolPolicy {
            rules: identity.config.effective_tool_rules(ws, identity.user.provenance).into_owned(),
            observe: identity.config.effective_tool_enforcement(ws).observes(),
        },
        identity.config.effective_guardrail(ws).clone(),
    )
}

/// The workspace's tool rules, and whether its policy observes: a block or a
/// rewrite is then recorded on the row and the call or reply goes on as sent.
struct ToolPolicy {
    rules: Vec<streamscope_core::config::tool_rules::Rule>,
    observe: bool,
}

/// Screen the caller's message: policy first (a refusal costs no classifier
/// call), then the guardrail. `params` is rewritten in place when either
/// enforces.
async fn screen_request(
    app: &Arc<AppState>,
    identity: &A2aIdentity,
    params: &mut Value,
    screening: &mut Screening,
) -> RequestScreen {
    let (rules, guardrail) = effective_policy(identity);
    use streamscope_core::a2a::domain;

    let mut slots = domain::request_slots(params);
    // The message's free-form `metadata` map is screened alongside its parts —
    // otherwise a caller routes around a rule by moving the content one field over.
    let mut texts = domain::request_text_slots(params);
    if slots.is_empty() && texts.is_empty() {
        return RequestScreen::Clean;
    }

    let ctx = policy::PolicyContext {
        rules: &rules.rules,
        agent_slug: &identity.agent.slug,
        app_id: identity.app_id.as_deref(),
    };
    let mut rewritten = false;
    match policy::evaluate(
        &ctx,
        streamscope_core::config::tool_rules::Phase::Request,
        &slots,
        &texts,
    ) {
        // Observing: recorded by what enforcing would have done, the call sent as it came.
        policy::PolicyDecision::Block { result, .. } if rules.observe => {
            let mut bb = streamscope_core::audit::BadgeBuilder::new();
            bb.add_tool_block_not_applied(streamscope_core::audit::Phase::Request, identity.agent.slug.clone());
            screening.badges.extend(bb.finish());
            screening.add_policy(
                PHASE_REQUEST,
                streamscope_core::config::tool_rules::RiskResult { not_applied: true, action: "block".to_string(), ..result },
            );
        }
        policy::PolicyDecision::Replace { result, slots: new_slots, texts: new_texts } if rules.observe => {
            screening.badges.push(streamscope_core::audit::AuditBadge::ModifiedNotApplied);
            screening.add_policy(
                PHASE_REQUEST,
                streamscope_core::config::tool_rules::RiskResult {
                    not_applied: true,
                    would_rewrite: Some(domain::rewrite_preview(&new_slots, &texts, &new_texts)),
                    ..result
                },
            );
        }
        policy::PolicyDecision::Block { result, message } => {
            let mut bb = streamscope_core::audit::BadgeBuilder::new();
            bb.add_tool_blocked(
                streamscope_core::audit::Phase::Request,
                identity.agent.slug.clone(),
            );
            screening.badges.extend(bb.finish());
            screening.add_policy(PHASE_REQUEST, result);
            return RequestScreen::Blocked { message };
        }
        policy::PolicyDecision::Replace {
            result,
            slots: new_slots,
            texts: new_texts,
        } => {
            slots = new_slots;
            texts = new_texts;
            screening.add_policy(PHASE_REQUEST, result);
            rewritten = true;
        }
        policy::PolicyDecision::Allow(Some(result)) => screening.add_policy(PHASE_REQUEST, result),
        policy::PolicyDecision::Allow(None) => {}
    }

    let reader = reader(app, identity);
    let outcome =
        guardrail::screen_request(&guardrail, &reader, &mut slots, &mut texts, &identity.agent.slug).await;
    rewritten |= outcome.modified;
    screening.badges.extend(outcome.badges);
    screening.guardrail_steps.extend(outcome.steps);
    screening.results.join(reader.results());

    if rewritten {
        for slot in &slots {
            domain::write_back(params, slot);
        }
        for slot in &texts {
            domain::write_text(params, slot);
        }
        return RequestScreen::Rewritten;
    }
    RequestScreen::Clean
}

/// Screen the parts of an agent reply — the ONE place the response phase runs.
///
/// Both reply paths call it (a buffered `result`, or the events a stream
/// captured), because the two of them drifting apart is exactly how a screening
/// hole gets built: one path grows a check, the other doesn't. `truncated` says
/// the caller could only hand over a prefix of the reply.
///
/// Returns the rewritten slots when enforcement changed something — the caller
/// writes them back where they came from. A stream passes `Enforcement::Observe`:
/// those bytes are already on the wire, so a finding can only be recorded.
#[expect(clippy::too_many_arguments)]
async fn screen_reply_slots(
    tool_policy: &ToolPolicy,
    guardrail: &streamscope_core::guardrail::GuardrailSettings,
    reader: &streamscope_core::guardrail::Reader,
    agent_slug: &str,
    app_id: Option<&str>,
    mut slots: Vec<streamscope_core::a2a::domain::PartsSlot>,
    mut texts: Vec<streamscope_core::a2a::domain::TextSlot>,
    enforce: bool,
    truncated: bool,
    screening: &mut Screening,
) -> Option<ScreenedReply> {
    let ctx = policy::PolicyContext {
        rules: &tool_policy.rules,
        agent_slug,
        app_id,
    };
    let response_rules_apply = policy::has_rules(
        &ctx,
        streamscope_core::config::tool_rules::Phase::Response,
    );

    // The incomplete marker is raised BEFORE the empty check, not after: a reply
    // the pump could not read at all yields no slots, and an early return would
    // report the emptiest possible scan as the cleanest one.
    if truncated && (response_rules_apply || guardrail::screens_reply(guardrail)) {
        let checks = guardrail.reads(Checkpoint::AgentContent);
        // The marker is the tool policy's and a classifier's; a question's own result
        // says the same of it.
        let pii = guardrail.pii(Checkpoint::AgentContent);
        let detects = checks.iter().any(|check| check.question().is_none()) || pii.is_some();
        if response_rules_apply || detects {
            let outcome = guardrail::incomplete_capture(agent_slug);
            screening.badges.extend(outcome.badges);
            screening.guardrail_steps.extend(outcome.steps);
        }
        checks.iter().for_each(|check| screening.results.add(check.observed().unread(Unchecked::Incomplete)));
        pii.iter().for_each(|check| screening.results.add(check.unread(Unchecked::Incomplete)));
    }
    if slots.is_empty() && texts.is_empty() {
        return None;
    }

    let mut rewritten = false;
    match policy::evaluate(
        &ctx,
        streamscope_core::config::tool_rules::Phase::Response,
        &slots,
        &texts,
    ) {
        policy::PolicyDecision::Replace {
            result: risk,
            slots: new_slots,
            texts: new_texts,
        } => {
            if enforce && !tool_policy.observe {
                slots = new_slots;
                texts = new_texts;
                rewritten = true;
                screening.add_policy(PHASE_RESPONSE, risk);
            } else {
                // Recorded, not applied: the policy observes, or the reply
                // already went out as a stream.
                if !screening.badges.contains(&streamscope_core::audit::AuditBadge::ModifiedNotApplied) {
                    screening.badges.push(streamscope_core::audit::AuditBadge::ModifiedNotApplied);
                }
                screening.add_policy(
                    PHASE_RESPONSE,
                    streamscope_core::config::tool_rules::RiskResult {
                        not_applied: true,
                        would_rewrite: Some(streamscope_core::a2a::domain::rewrite_preview(&new_slots, &texts, &new_texts)),
                        ..risk
                    },
                );
            }
        }
        policy::PolicyDecision::Allow(Some(risk)) => screening.add_policy(PHASE_RESPONSE, risk),
        policy::PolicyDecision::Allow(None) => {}
        // `validate()` forbids Block on the response phase — the work is already
        // done and the reply exists; there is nothing to refuse.
        policy::PolicyDecision::Block { result: risk, .. } => {
            screening.add_policy(PHASE_RESPONSE, risk)
        }
    }

    let outcome =
        guardrail::screen_reply(guardrail, reader, &mut slots, &mut texts, agent_slug, enforce).await;
    rewritten |= outcome.modified;
    screening.badges.extend(outcome.badges);
    screening.guardrail_steps.extend(outcome.steps);
    screening.results.join(reader.results());

    rewritten.then_some(ScreenedReply { slots, texts })
}

/// What enforcement changed in a reply — written back where each piece came from.
struct ScreenedReply {
    slots: Vec<streamscope_core::a2a::domain::PartsSlot>,
    texts: Vec<streamscope_core::a2a::domain::TextSlot>,
}

/// Screen a buffered reply (`result`) and rewrite it in place. Returns whether it
/// was rewritten — the caller then keeps the original for the audit row.
///
/// `GetExtendedAgentCard` answers with a card, not a task: its content is the
/// agent's own prose (its description, its skills'), which the caller's model
/// reads as documentation. `card::rewrite_card` fixes the card's endpoint and auth
/// scheme, but a rewrite is not a screen — so the prose is classified like any
/// other reply.
async fn screen_reply(
    app: &Arc<AppState>,
    identity: &A2aIdentity,
    method: &A2aMethod,
    envelope: &mut Value,
    screening: &mut Screening,
) -> bool {
    use streamscope_core::a2a::domain;

    let (rules, guardrail) = effective_policy(identity);
    let screen = async |slots, texts, screening: &mut Screening| {
        screen_reply_slots(
            &rules,
            &guardrail,
            &reader(app, identity),
            &identity.agent.slug,
            identity.app_id.as_deref(),
            slots,
            texts,
            true,
            false,
            screening,
        )
        .await
    };

    // A JSON-RPC reply is a oneof: `result` or `error`. Both carry
    // agent-authored text, so both are screened — an agent whose *failure*
    // message reaches the caller's model unscreened is the same injection
    // channel as one whose answer does, just on the sad path.
    //
    // Both members are screened when both are sent: the caller receives both, so
    // neither may hide the other.
    let mut changed = false;
    if let Some(result) = envelope.get_mut("result") {
        let (slots, texts) = if *method == A2aMethod::GetExtendedAgentCard {
            (Vec::new(), domain::card_text_slots(result))
        } else {
            (domain::stream_event_slots(result), domain::stream_event_text_slots(result))
        };
        if let Some(rewritten) = screen(slots, texts, screening).await {
            for slot in &rewritten.slots {
                domain::write_back(result, slot);
            }
            for slot in &rewritten.texts {
                domain::write_text(result, slot);
            }
            changed = true;
        }
    }

    let texts = domain::error_text_slots(envelope);
    if !texts.is_empty()
        && let Some(rewritten) = screen(Vec::new(), texts, screening).await
    {
        for slot in &rewritten.texts {
            domain::write_text(envelope, slot);
        }
        changed = true;
    }

    changed
}

/// The A2A service parameters sent to the agent (spec § 3.2.6): the version this
/// gateway speaks, which is the one the client named, and the extensions it asked
/// for. Everything else the client sent is the gateway's business, not the agent's.
fn service_headers(requested: &[String]) -> Vec<(&'static str, String)> {
    let mut sent = vec![("a2a-version", SUPPORTED_VERSION.to_string())];
    sent.extend(extensions::joined(requested).map(|list| (extensions::HEADER, list)));
    sent
}

// ─── Streaming (SendStreamingMessage / SubscribeToTask) ──────────────────────

/// Open the upstream SSE stream and pipe it to the client, tee-ing decoded
/// events into the audit accumulator.
///
/// The response returns to the client as soon as the upstream stream opens; a
/// spawned pump drives it. **The pipe is never blocked on audit work**: an
/// event that fails to parse is kept verbatim, and once the audit accumulator
/// hits its cap it stops retaining events (leaving a truncation marker) while
/// the wire stream continues untouched. Exactly one audit record is emitted
/// when the pump ends — on upstream EOF, client disconnect, transport error,
/// or the byte cap.
///
/// `gateway_audit.error_category` values the pump writes. The dashboards
/// aggregate on these, so a client hanging up must not land in the
/// upstream bucket — that would blame the agent for a well-behaved client.
const UPSTREAM_ERROR: ErrorCategory = ErrorCategory::Upstream;
const CANCELLED: ErrorCategory = ErrorCategory::Cancelled;

/// How the error of a stream that could not be decoded begins.
const MALFORMED_SSE: &str = "malformed upstream SSE";

/// The category of an answered call, `None` for one that succeeded: a JSON-RPC
/// error (`rpc_error`, with a code or without), else an HTTP refusal the agent
/// gave without one (an expired token's bare 401). Every failing row names a
/// category: the dashboards count failures by it alone.
fn failure_category(status: u16, rpc_error: bool) -> Option<ErrorCategory> {
    if rpc_error {
        return Some(ErrorCategory::RpcError);
    }
    (status >= 400).then_some(UPSTREAM_ERROR)
}

/// The failure a stream ended by [`Ownership`] is recorded as.
fn stream_category(denied: Denied) -> ErrorCategory {
    match denied {
        Denied::Unknown | Denied::Unrecorded => ErrorCategory::Internal,
        _ => UPSTREAM_ERROR,
    }
}

/// How a stream that ended so is counted.
fn stream_reason(failure: Option<&ErrorCategory>) -> Reason {
    match failure {
        None => Reason::Ok,
        Some(category) if *category == CANCELLED => Reason::ClientCancelled,
        Some(ErrorCategory::Internal) => Reason::Internal,
        Some(_) => Reason::UpstreamError,
    }
}

/// One frame of a stream: its bytes as they came, and its event's data. Keep-alives
/// before an event travel with it, or alone without one.
struct Frame {
    bytes: bytes::Bytes,
    data: Option<String>,
}

/// An SSE stream cut at the end of each event, byte for byte: what a client is given
/// is what was read, and nothing is given before it was.
struct Frames {
    decoder: streamscope_core::api::sse::SseDecoder,
    /// What the decoder has not consumed, and the same bytes for the client.
    unread: bytes::BytesMut,
    held: bytes::BytesMut,
    /// How far into the comment `unread` begins with no end of it was found.
    looked: usize,
}

impl Frames {
    fn new() -> Self {
        Self {
            decoder: streamscope_core::api::sse::SseDecoder::new(),
            unread: bytes::BytesMut::with_capacity(8 * 1024),
            held: bytes::BytesMut::with_capacity(8 * 1024),
            looked: 0,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        self.unread.extend_from_slice(chunk);
        self.held.extend_from_slice(chunk);
    }

    /// The next whole frame that has arrived.
    fn next(&mut self) -> Result<Option<Frame>, streamscope_core::api::sse::SseCodecError> {
        use tokio_util::codec::Decoder;
        if let Some(idle) = self.idle() {
            return Ok(Some(idle));
        }
        if self.unread.first() == Some(&b':') {
            return Ok(None); // a comment not whole yet
        }
        let event = self.decoder.decode(&mut self.unread)?;
        Ok(self.cut(event))
    }

    /// The comments and blank lines before the next event: keep-alives, which reach the
    /// client at once. Taken before the decoder sees them, as it remembers how far into
    /// `unread` it looked.
    fn idle(&mut self) -> Option<Frame> {
        let mut end = 0;
        let mut looked = std::mem::take(&mut self.looked);
        while let Some(first) = self.unread.get(end) {
            let line_end = match first {
                b'\r' | b'\n' => end,
                b':' => match self.unread[end + looked..].iter().position(|b| matches!(b, b'\r' | b'\n')) {
                    Some(at) => end + looked + at,
                    None => {
                        self.looked = self.unread.len() - end;
                        break;
                    }
                },
                _ => break,
            };
            end = line_end + 1;
            looked = 0;
        }
        if end > 0 {
            let _ = self.unread.split_to(end);
            self.decoder.rescan();
        }
        self.cut(None)
    }

    /// [`Self::next`] where nothing more arrives: what is left is a frame too.
    fn last(&mut self) -> Result<Option<Frame>, streamscope_core::api::sse::SseCodecError> {
        use tokio_util::codec::Decoder;
        let event = self.decoder.decode_eof(&mut self.unread)?;
        Ok(self.cut(event))
    }

    fn cut(&mut self, event: Option<streamscope_core::api::sse::SseEvent>) -> Option<Frame> {
        let bytes = self.held.split_to(self.held.len() - self.unread.len()).freeze();
        (event.is_some() || !bytes.is_empty()).then(|| Frame { bytes, data: event.map(|e| e.data) })
    }
}

/// The events of `rx`. A failure waits one turn: the HTTP server drops what it has not
/// written when a body fails, and writes it when a body has nothing ready.
fn sent_before_a_failure(
    rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>,
) -> impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> {
    futures::StreamExt::then(tokio_stream::wrappers::ReceiverStream::new(rx), |item| async move {
        if item.is_err() {
            tokio::task::yield_now().await;
        }
        item
    })
}

fn sse_event(envelope: &Value) -> bytes::Bytes {
    bytes::Bytes::from(format!("data: {envelope}\n\n"))
}

/// Audit-side accumulation for one streamed call. It never stalls the stream: past
/// its cap it retains nothing more.
struct StreamCapture {
    events: Vec<Value>,
    audit_bytes: usize,
    audit_byte_cap: usize,
    truncated: bool,
    context_id: Option<String>,
    task_id: Option<String>,
    task_state: Option<String>,
    /// Whether the last observed state is terminal — the signal that the task
    /// finished, whatever the client did with the connection afterwards.
    task_terminal: bool,
}

impl StreamCapture {
    fn new(audit_byte_cap: usize) -> Self {
        Self {
            events: Vec::new(),
            audit_bytes: 0,
            audit_byte_cap,
            truncated: false,
            context_id: None,
            task_id: None,
            task_state: None,
            task_terminal: false,
        }
    }

    /// Settle whose one frame's event is about, then retain it. The frame is given to
    /// the client only after this: an id the agent just made is the caller's by then.
    /// Text that is no JSON names no task. What looks like JSON and is not read here, or
    /// has a member twice, may still be read by the client: it is not given.
    async fn take(&mut self, frame: &mut Frame, ownership: &mut Ownership) -> Result<(), Denied> {
        let Some(data) = &mut frame.data else { return Ok(()) };
        let text = data.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace() || c.is_control());
        match serde_json::from_str::<Value>(text) {
            Ok(mut event) if streamscope_core::a2a::domain::members_distinct(text.as_bytes()) => {
                let changed = named::without_task_in_error(&mut event);
                ownership.receive(&event, None).await?;
                if changed {
                    frame.bytes = sse_event(&event);
                    *data = event.to_string();
                }
            }
            Err(_) if !text.starts_with(['{', '[']) || text.trim_end() == "[DONE]" => {}
            _ => return Err(Denied::Garbled),
        }
        self.retain(data);
        Ok(())
    }

    /// Retain one decoded SSE event. A payload that fails to parse is kept as
    /// raw text (nothing is silently discarded); overflowing the cap leaves a
    /// truncation marker and stops retaining — it never stops the wire.
    fn retain(&mut self, data: &str) {
        let parsed: Value = serde_json::from_str(data)
            .unwrap_or_else(|_| serde_json::json!({ "unparsed": data }));

        // Correlators ride the JSON-RPC envelope's `result` (the StreamResponse
        // payload). Tracked even once retention is capped: the audit row's task
        // state must stay accurate on a long stream.
        if let Some(result) = parsed.get("result") {
            let event = v1_0::parse_stream_response(result);
            let (ctx, task, state) = event.correlators();
            if let Some(c) = ctx {
                self.context_id = Some(c.to_string());
            }
            if let Some(t) = task {
                self.task_id = Some(t.to_string());
            }
            if let Some(s) = state {
                self.task_state = Some(v1_0::emit_task_state(s));
                self.task_terminal = s.is_terminal();
            }
        }

        if self.truncated {
            return;
        }
        self.audit_bytes += data.len();
        if self.audit_bytes > self.audit_byte_cap {
            self.truncated = true;
            self.events.push(serde_json::json!({
                "truncated": true,
                "reason": "audit stream capture cap reached",
            }));
            return;
        }
        self.events.push(parsed);
    }
}

async fn stream_response(
    state: A2aRouterState,
    mut audit: AuditDraft<'_>,
    request: A2aRequest,
    body: bytes::Bytes,
    mut ownership: Ownership,
) -> Response<Body> {
    use bytes::Bytes;
    use futures::StreamExt;

    let upstream_resp =
        match upstream::open_stream(&audit.identity.agent, body, &service_headers(&audit.extensions)).await {
            Ok(upstream::StreamOpen::Sse(resp)) => resp,
            // The upstream declined to stream and answered an envelope
            // instead — e.g. `SubscribeToTask` on an already-terminal task,
            // which the spec answers with `-32004`. Forward its verdict
            // verbatim; inventing a gateway error here would hide the real
            // reason from the client.
            Ok(upstream::StreamOpen::Json(reply)) => {
                let mut envelope: Value =
                    serde_json::from_slice(&reply.body).unwrap_or_else(|_| {
                        jsonrpc_error(
                            &request.rpc_id,
                            A2aErrorCode::InvalidAgentResponse,
                            "upstream agent returned a non-JSON response",
                        )
                    });
                named::without_task_in_error(&mut envelope);
                if !(reply.status >= 400 && named::refuses_the_call(&envelope))
                    && let Err(denied) = receive_to_the_end(&state, ownership, &envelope, None).await
                {
                    return audit.deny(&request, denied, reply.latency_ms).await;
                }
                let (status, mut envelope, mut original_envelope) =
                    read_answer(&request.method, &request.rpc_id, reply.status, envelope);
                // This reply is fully buffered, so it is screened and enforced like
                // any other — the streaming *method* does not make it a stream. An
                // agent that answers `SendStreamingMessage` with plain JSON (a
                // short answer, or a task that is already done) would otherwise
                // reach the caller through the one branch the response hop skipped.
                let identity = audit.identity;
                if request.method.reply_carries_content() {
                    let before = original_envelope.clone().unwrap_or_else(|| envelope.clone());
                    if screen_reply(
                        &state.app,
                        identity,
                        &request.method,
                        &mut envelope,
                        &mut audit.screening,
                    )
                    .await
                    {
                        original_envelope = Some(before);
                    }
                }
                return audit
                    .reply(
                        agent_reply_reason(status, &envelope),
                        Some(&request),
                        status,
                        envelope,
                        original_envelope,
                        reply.latency_ms,
                    )
                    .await;
            }
            Err(e) => {
                let envelope =
                    jsonrpc_error(&request.rpc_id, A2aErrorCode::InternalError, &e.to_string());
                return audit
                    .reply(Reason::of_error(&e), Some(&request), StatusCode::BAD_GATEWAY, envelope, None, 0)
                    .await;
            }
        };

    // Bounded channel: the pump's `send().await` blocks when the client
    // hasn't drained, propagating backpressure up the upstream stream instead
    // of queueing events in proxy memory.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(64);
    let rpc_id = request.rpc_id.clone();

    let settings = crate::settings::proxy_settings();
    let stream_byte_cap = settings.a2a_stream_max_bytes;
    let audit_byte_cap = settings.a2a_audit_stream_max_bytes;

    // The draft borrows the identity; the pump owns its own copy of what it
    // needs to emit the record after the response future has resolved.
    let record_base = audit.base_record(StatusCode::OK.as_u16());
    let audit_tx = state.a2a_audit_tx.clone();
    let method = request.method.as_str().to_string();
    let params = request.params.clone();
    let request_bytes = audit.request_bytes;
    let started = audit.started;
    // Reply-phase screening for a stream is observe-only and runs once, at the
    // end, over the events the pump captured — the bytes went out as they came
    // in, so a finding here is a record, never a rewrite.
    let reply_screen = request
        .method
        .reply_carries_content()
        .then(|| effective_policy(audit.identity))
        .map(|(rules, guardrail)| {
            (
                rules,
                guardrail,
                audit.identity.agent.slug.clone(),
                audit.identity.app_id.clone(),
            )
        });
    let read_for = reader(&state.app, audit.identity);
    let mut screening = std::mem::take(&mut audit.screening);
    let extensions = std::mem::take(&mut audit.extensions);

    // Tracked, not a bare spawn: graceful shutdown waits on the tracker before
    // draining the audit writers, so a stream in flight still lands its row.
    // The request ends when the pump has reported how: it holds the outcome
    // until its audit row is written.
    let request_end = OutcomeCell::current();
    state.app.audit_task_tracker.clone().spawn(async move {
        let mut byte_stream = upstream_resp.bytes_stream();
        let mut frames = Frames::new();

        let mut total_bytes: usize = 0;
        let mut capture = StreamCapture::new(audit_byte_cap);
        let mut failure: Option<(ErrorCategory, String)> = None;
        let mut withheld: Option<Denied> = None;
        let mut client_connected = true;

        'pump: loop {
            let next = tokio::select! {
                // Biased, upstream first: at the end of a stream both arms can
                // be ready at once (the client hangs up on the terminal event
                // just as the upstream closes). A random pick would report a
                // completed task as a cancelled one.
                biased;
                next = byte_stream.next() => next,
                // A client that goes away mid-stream is noticed immediately,
                // not on the next upstream chunk — a silent upstream would
                // otherwise hold this task (and the shutdown drain) open.
                () = tx.closed() => {
                    client_connected = false;
                    break 'pump;
                }
            };
            let chunk = match next {
                Some(Ok(chunk)) => chunk,
                Some(Err(e)) => {
                    failure = Some((UPSTREAM_ERROR, format!("upstream stream error: {e}")));
                    break 'pump;
                }
                None => break 'pump, // upstream EOF — the terminal state per spec
            };

            total_bytes += chunk.len();
            if total_bytes > stream_byte_cap {
                failure = Some((UPSTREAM_ERROR, "upstream stream exceeded the byte cap".to_string()));
                break 'pump;
            }

            frames.push(&chunk);
            loop {
                let mut frame = match frames.next() {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break,
                    Err(e) => {
                        failure = Some((UPSTREAM_ERROR, format!("{MALFORMED_SSE}: {e}")));
                        break 'pump;
                    }
                };
                if let Err(denied) = capture.take(&mut frame, &mut ownership).await {
                    failure = Some((stream_category(denied), denied.message().to_string()));
                    withheld = Some(denied);
                    break 'pump;
                }
                if tx.send(Ok(frame.bytes)).await.is_err() {
                    client_connected = false;
                    break 'pump;
                }
            }
        }

        // What arrived and was not sent: on a client that left, the events still
        // held; at the end of the stream, a last one without its blank line. An
        // upstream may close so, and in A2A 1.0 the terminal `statusUpdate` is the
        // last event: without this it would vanish from the client and the row.
        while failure.is_none() {
            // Half an event says nothing of the agent when it is the client that left.
            let left = if client_connected { frames.last() } else { frames.next() };
            let mut frame = match left {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                // A tail truncated mid-character. Same contract as a malformed
                // event mid-stream: never let it read as a clean close, which is
                // exactly what a completed task looks like.
                Err(e) => {
                    failure = Some((UPSTREAM_ERROR, format!("{MALFORMED_SSE} at EOF: {e}")));
                    break;
                }
            };
            match capture.take(&mut frame, &mut ownership).await {
                Ok(()) => client_connected = client_connected && tx.send(Ok(frame.bytes)).await.is_ok(),
                Err(denied) => {
                    failure = Some((stream_category(denied), denied.message().to_string()));
                    withheld = Some(denied);
                }
            }
        }
        // Why, for a client to tell a refusal from a lost connection: the agent may have
        // done the work.
        if let Some(denied) = withheld {
            let _ = tx.send(Ok(sse_event(&jsonrpc_error(&rpc_id, denied.code(), denied.message())))).await;
        }
        // Poison the client's stream. A bare end would close the body cleanly, and
        // EOF is A2A 1.0's terminal signal: the client would read a failed transfer
        // as a completed task.
        if let Some((_, why)) = &failure {
            let _ = tx.send(Err(std::io::Error::other(why.clone()))).await;
        }
        // A client hanging up once the task reached a terminal state is the
        // normal end of a stream, not a fault — recording it as one would
        // inflate the agent's error rate on every well-behaved client.
        if !client_connected && failure.is_none() && !capture.task_terminal {
            failure = Some((CANCELLED, "client disconnected mid-stream".to_string()));
        }

        // Screen what the agent streamed — through the same core the buffered
        // path uses, in observe mode: the client already holds these bytes, so a
        // finding lands on the audit row and nowhere else. Skipping this would
        // leave the streamed path — the one an agent framework actually uses —
        // entirely unscreened.
        if let Some((rules, guardrail, agent_slug, app_id)) = reply_screen
            && !capture.events.is_empty()
        {
            let slots = guardrail::slots_from_stream_events(&capture.events);
            let texts = guardrail::text_slots_from_stream_events(&capture.events);
            // "Incomplete" covers both ways the screen can be handed less than the
            // agent sent: the capture stopped at the byte cap, or it retained an
            // event nothing could read (a non-JSON `data:` line, an envelope in no
            // shape we know). Both were forwarded to the client; neither may be
            // scanned around and then reported clean.
            let incomplete = capture.truncated || guardrail::capture_has_unreadable_event(&capture.events);
            screen_reply_slots(
                &rules,
                &guardrail,
                &read_for,
                &agent_slug,
                app_id.as_deref(),
                slots,
                texts,
                false,
                incomplete,
                &mut screening,
            )
            .await;
        }

        if let Some(cell) = &request_end {
            cell.report(stream_reason(failure.as_ref().map(|(category, _)| category)));
        }
        let mut record = record_base;
        record.method = method;
        record.params = Some(params);
        record.badges = screening.badges.clone();
        record.transform_diff = with_extensions(screening.transform_diff(), &extensions);
        record.detector_results = screening.results.clone();
        record.a2a_context_id = capture.context_id;
        record.a2a_task_id = capture.task_id;
        record.task_state = capture.task_state;
        record.stream_events = (!capture.events.is_empty()).then_some(Value::Array(capture.events));
        record.response_bytes = Some(i32::try_from(total_bytes).unwrap_or(i32::MAX));
        record.request_bytes = Some(request_bytes);
        record.latency_total_ms = started.elapsed().as_millis() as u64;
        record.upstream_latency_ms = record.latency_total_ms;
        if let Some((category, detail)) = failure {
            record.error_category = Some(category);
            record.error_detail = Some(detail.clone());
            record.error_message = Some(detail);
        }
        if let Err(e) = audit_tx.deliver(record).await {
            tracing::warn!("a2a streaming audit channel send failed: {e}");
        }
    });

    let body = Body::from_stream(sent_before_a_failure(rx));
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .header("a2a-version", SUPPORTED_VERSION)
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

// ─── Audit + response rendering ──────────────────────────────────────────────

/// Per-request audit context. `reply` is the single exit point for every
/// post-auth outcome: it emits exactly one `A2aAuditRecord` and renders the
/// JSON-RPC envelope with the negotiated version header.
struct AuditDraft<'a> {
    state: &'a A2aRouterState,
    identity: &'a A2aIdentity,
    request_id: Uuid,
    started: std::time::Instant,
    user_agent: Option<String>,
    session_id: Option<Uuid>,
    request_bytes: i32,
    /// The extensions the client asked for, on the record of every outcome from
    /// the moment they are read.
    extensions: Vec<String>,
    /// What the policy + guardrail hops produced. Filled in as the call moves
    /// through them; stamped on the record by `base_record`, so no exit path can
    /// emit a row that forgets a rule fired.
    screening: Screening,
}

impl AuditDraft<'_> {
    /// Answer a call that is about no task of its caller's.
    async fn deny(&self, request: &A2aRequest, denied: Denied, upstream_ms: u64) -> Response<Body> {
        let envelope = jsonrpc_error(&request.rpc_id, denied.code(), denied.message());
        let status = match denied {
            Denied::Answer | Denied::Garbled | Denied::Unlisted => StatusCode::BAD_GATEWAY,
            Denied::Unknown => StatusCode::SERVICE_UNAVAILABLE,
            // Never 503: a client may send again by itself what the agent did already.
            Denied::Unrecorded => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::OK,
        };
        // Of an answer that is not given the row says only that: it is the agent's failure,
        // and its content may be someone else's.
        let answered = (status == StatusCode::BAD_GATEWAY).then(|| serde_json::json!({}));
        self.reply(denied.reason(), Some(request), status, envelope, answered, upstream_ms).await
    }

    /// Base record with the request-scoped fields every outcome shares.
    /// `stream_events` is left NULL here and filled only by the streaming pump,
    /// which owns the record from the moment the SSE body starts.
    /// Every exit path (`reply`, `record_rejection`, the pump) builds on this,
    /// so a column is never populated on one and forgotten on another.
    fn base_record(&self, status: u16) -> A2aAuditRecord {
        A2aAuditRecord {
            request_id: self.request_id,
            timestamp: chrono::Utc::now(),
            tenant_id: self.identity.tenant_id.uuid(),
            workspace_id: self.identity.workspace_id.uuid(),
            user_id: self.identity.user_id.uuid(),
            key_id: self.identity.credential.map(CredentialId::uuid),
            provenance: self.identity.user.provenance.record(),
            app_id: self.identity.app_id.clone(),
            session_id: self.session_id,
            user_agent: self.user_agent.clone(),
            ip: None,
            detection_method: self.identity.detection_method.clone(),
            latency_total_ms: self.started.elapsed().as_millis() as u64,
            status_code: Some(status),
            error_category: failure_category(status, false),
            error_detail: None,
            limit_bucket: None,
            agent_id: self.identity.agent.id,
            method: "(rejected)".to_string(),
            a2a_context_id: None,
            a2a_task_id: None,
            task_state: None,
            params: None,
            result: None,
            stream_events: None,
            error_code: None,
            error_message: None,
            upstream_latency_ms: 0,
            request_bytes: Some(self.request_bytes),
            response_bytes: None,
            protocol_version: Some(SUPPORTED_VERSION.to_string()),
            badges: self.screening.badges.clone(),
            transform_diff: self.transform_diff(),
            detector_results: self.screening.results.clone(),
        }
    }

    fn transform_diff(&self) -> Value {
        with_extensions(self.screening.transform_diff(), &self.extensions)
    }

    async fn emit(&self, record: A2aAuditRecord) {
        if let Err(e) = self.state.a2a_audit_tx.deliver(record).await {
            tracing::warn!(request_id = %self.request_id, "a2a audit channel send failed: {e}");
        }
    }

    /// Audit a gateway-level rejection (an unreadable body, rate limit, budget)
    /// that never reaches the JSON-RPC layer. The client is answered with the proxy's
    /// standard error response, but the refusal is still on the record.
    async fn record_rejection(&self, err: &AppError) {
        let (status, category, detail) = err.audit_error_info();
        let mut record = self.base_record(status);
        record.error_category = Some(category);
        record.error_detail = Some(detail);
        record.limit_bucket = err.limit_bucket().map(|b| b.as_str().to_string());
        self.emit(record).await;
    }

    /// `original_envelope` is the agent's reply as it arrived, when the
    /// response-phase hops rewrote what the client gets. Every audited field —
    /// the result, the error message, the correlators — is read from it, because
    /// the audit row stores **what the agent actually said**: an investigator
    /// needs the real prose, not the placeholder that replaced it. The wire
    /// carries the screened `envelope`. `None` when nothing was rewritten.
    /// `reason` is what the request ended on, decided by the caller.
    async fn reply(
        &self,
        reason: Reason,
        request: Option<&A2aRequest>,
        status: StatusCode,
        envelope: Value,
        original_envelope: Option<Value>,
        upstream_ms: u64,
    ) -> Response<Body> {
        let (method, params, ids) = match request {
            Some(req) => (
                req.method.as_str().to_string(),
                Some(req.params.clone()),
                req.param_ids(),
            ),
            // Pre-dispatch failures (version, parse): no method resolved.
            None => ("(invalid)".to_string(), None, Default::default()),
        };

        // Everything audited is read from the reply as the AGENT sent it; only
        // the bytes on the wire are the screened ones.
        let audited = original_envelope.as_ref().unwrap_or(&envelope);

        // Correlators: prefer what the RESPONSE carries (the server mints
        // task ids), fall back to the request params.
        let (mut context_id, mut task_id, mut task_state) =
            (ids.context_id.clone(), ids.task_id.clone(), None);
        // The agent's own error, else the gateway's refusal of its answer.
        let agent_error = rpc_error(audited);
        let error = agent_error.or_else(|| rpc_error(&envelope));
        if error.is_none()
            && let Some(result) = audited.get("result")
        {
            // SendMessage results wrap `task`/`message`; GetTask returns a
            // bare Task — probe both shapes.
            let event = match v1_0::parse_stream_response(result) {
                A2aStreamEvent::Unknown(_) => v1_0::parse_task(result)
                    .map(A2aStreamEvent::Task)
                    .unwrap_or(A2aStreamEvent::Unknown(Value::Null)),
                ev => ev,
            };
            let (ctx, task, state_ref) = event.correlators();
            if let Some(c) = ctx {
                context_id = Some(c.to_string());
            }
            if let Some(t) = task {
                task_id = Some(t.to_string());
            }
            task_state = state_ref.map(v1_0::emit_task_state);
        }
        let (error_code, error_message) = match error {
            Some(err) => (
                err.get("code").and_then(Value::as_i64).map(|c| c as i32),
                err.get("message")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            ),
            None => (None, None),
        };

        let body = serde_json::to_vec(&envelope).unwrap_or_else(|_| b"{}".to_vec());
        let mut record = self.base_record(status.as_u16());
        record.method = method;
        record.a2a_context_id = context_id;
        record.a2a_task_id = task_id;
        record.task_state = task_state;
        record.params = params;
        // Only an answer of the agent's: the gateway's own error is in the fields.
        record.result = if original_envelope.as_ref().is_some_and(holds_more_than_its_fields) {
            Some(streamscope_core::a2a::domain::keep_whole(audited))
        } else {
            agent_error.is_none().then(|| audited.get("result").cloned().unwrap_or(Value::Null))
        };
        record.error_code = error_code;
        record.error_message = error_message.clone();
        // `rpc_error` is the shared category for a JSON-RPC-level failure —
        // same value the MCP path stamps, so the dashboard's error breakdown
        // buckets both protocols together instead of growing a per-protocol
        // bucket the UI has no arm for.
        record.error_category = match reason {
            // A 502 is an agent that could not be reached or read.
            Reason::Internal if status != StatusCode::BAD_GATEWAY => Some(ErrorCategory::Internal),
            _ => failure_category(status.as_u16(), agent_error.is_some()),
        };
        record.error_detail = error_message;
        record.upstream_latency_ms = upstream_ms;
        record.response_bytes = Some(body.len() as i32);
        self.emit(record).await;
        outcome::report(reason);

        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .header("a2a-version", SUPPORTED_VERSION)
            .body(Body::from(body))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

/// The JSON-RPC error of an envelope. A member present as `null` is an absent
/// one: some JSON-RPC libraries write both members of a success.
/// Whether an answer holds something the audit row has no field for: a member
/// beside the envelope's own, or an error with more than a code and a message.
/// The row then keeps the whole answer as its result.
fn holds_more_than_its_fields(envelope: &Value) -> bool {
    let beyond = |v: &Value, known: &[&str]| {
        v.as_object().is_some_and(|m| m.iter().any(|(k, v)| !v.is_null() && !known.contains(&k.as_str())))
    };
    beyond(envelope, &["jsonrpc", "id", "result", "error"])
        || rpc_error(envelope).is_some_and(|e| beyond(e, &["code", "message"]))
}

fn rpc_error(envelope: &Value) -> Option<&Value> {
    envelope.get("error").filter(|e| !e.is_null())
}

/// What a request the agent answered ended on: an error in its envelope, or
/// an error status, is the agent's; anything else is served.
fn agent_reply_reason(status: StatusCode, envelope: &Value) -> Reason {
    if rpc_error(envelope).is_some() || status.as_u16() >= 400 { Reason::UpstreamError } else { Reason::Ok }
}

/// HTTP-level error (auth / body read / rate limit / budget) — pre-envelope, so the
/// response is the proxy's standard JSON error shape (`AppError`'s
/// `IntoResponse`), not JSON-RPC.
fn app_error_response(e: AppError) -> Response<Body> {
    use axum::response::IntoResponse;
    e.into_response()
}

fn json_response(status: StatusCode, body: Value) -> Response<Body> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod stream_tests {
    use super::super::ownership::tests::{Table, caller};
    use super::*;
    use serde_json::json;

    fn event(result: Value) -> String {
        format!("data: {}\n\n", json!({"jsonrpc": "2.0", "id": 1, "result": result}))
    }

    /// Every way the bytes can be cut gives the same bytes and the same events, each
    /// frame whole: what an incomplete one holds has not been read, and is not given.
    #[test]
    fn a_stream_is_given_as_it_came_one_read_event_at_a_time() {
        let wire = "\u{feff}: hello\n\ndata: {\"a\":1}\n\n: ping\r\n\r\nevent: x\r\ndata: {\"b\":\ndata: 2}\r\n\r\n\n\ndata: last";
        for size in 1..=wire.len() {
            let mut frames = Frames::new();
            let (mut given, mut events) = (Vec::new(), Vec::new());
            let mut take = |frame: Frame| {
                given.extend_from_slice(&frame.bytes);
                events.extend(frame.data.clone());
                assert!(frame.data.is_none_or(|d| frame.bytes.windows(4).any(|w| w == b"data") && !d.is_empty()));
            };
            for chunk in wire.as_bytes().chunks(size) {
                frames.push(chunk);
                while let Some(frame) = frames.next().unwrap() {
                    take(frame);
                }
            }
            while let Some(frame) = frames.last().unwrap() {
                take(frame);
            }
            assert_eq!(String::from_utf8(given).unwrap(), wire, "{size}");
            assert_eq!(events, ["{\"a\":1}", "{\"b\":\n2}", "last"], "{size}");
        }
    }

    #[test]
    fn what_an_unfinished_event_holds_is_not_given() {
        let mut frames = Frames::new();
        frames.push(b"data: {\"a\":1}\n\ndata: {\"task");
        assert_eq!(frames.next().unwrap().unwrap().bytes, "data: {\"a\":1}\n\n");
        assert!(frames.next().unwrap().is_none());
        // The decoder, past a frame that holds no event, looked into the comment after it.
        let mut frames = Frames::new();
        frames.push(format!("retry: 1\n\n:{}", "-".repeat(200)).as_bytes());
        while frames.next().unwrap().is_some() {}
        frames.push(b"\ndata: 1\n\ndata: 2\n\n");
        let read = std::iter::from_fn(|| frames.next().unwrap()).filter_map(|f| f.data).collect::<Vec<_>>();
        assert_eq!(read, ["1", "2"]);
        // A comment in many pieces is looked through once.
        let mut frames = Frames::new();
        for piece in [&b": a"[..], b"b", b"c"] {
            frames.push(piece);
            assert!(frames.next().unwrap().is_none());
            assert_eq!(frames.looked, frames.unread.len());
        }
        frames.push(b"\n: d");
        assert_eq!(frames.next().unwrap().unwrap().bytes, &b": abc\n"[..]);
        assert_eq!(frames.looked, 3);
        frames.push(b"\n\ndata: 1\n\n");
        assert_eq!(frames.next().unwrap().unwrap().bytes, &b": d\n\n"[..]);
        assert_eq!(frames.next().unwrap().unwrap().data.as_deref(), Some("1"));
        // A keep-alive is, one comment line at a time, and what follows it is read whole.
        let mut frames = Frames::new();
        for (sent, given) in [(": pi", None), ("ng\n", Some(": ping\n")), (":\r\n", Some(":\r\n")), ("data: 1\n: x\n", None), ("\n", Some("data: 1\n: x\n\n"))] {
            frames.push(sent.as_bytes());
            let frame = frames.next().unwrap();
            assert_eq!(frame.as_ref().map(|f| &f.bytes[..]), given.map(str::as_bytes), "{sent}");
        }
    }

    /// The first event with a new id asks once and is recorded before it is given;
    /// one about someone else's task is neither given nor kept.
    #[tokio::test(start_paused = true)]
    async fn an_event_about_someone_elses_task_is_not_kept() {
        let table = Arc::new(Table::default());
        let read = async |account, wire: String| {
            let (mut frames, mut capture, mut own) = (Frames::new(), StreamCapture::new(1 << 20), caller(&table, account));
            frames.push(wire.as_bytes());
            let mut outcome = Ok(());
            while let Some(mut frame) = frames.next().unwrap() {
                outcome = capture.take(&mut frame, &mut own).await;
                if outcome.is_err() {
                    break;
                }
            }
            (outcome, capture.events.len(), capture.task_id)
        };
        let update = |task: &str| event(json!({"statusUpdate": {"taskId": task, "contextId": format!("c-{task}"), "status": {"state": "TASK_STATE_WORKING"}}}));
        assert_eq!(read(10, update("t") + &update("t") + "data: not json\n\n").await, (Ok(()), 3, Some("t".into())));
        assert_eq!(table.asked.lock().unwrap().len(), 1);
        assert_eq!(read(11, update("u") + &update("t")).await, (Err(Denied::Answer), 1, Some("u".into())));
        table.down.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(read(10, update("t")).await, (Err(Denied::Unrecorded), 0, None));
        let error = format!("data: {}\n\n", json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "m"}}));
        assert_eq!(read(10, error).await, (Ok(()), 1, None), "names nothing, asks nothing");
    }

    #[tokio::test]
    async fn the_last_event_is_written_before_the_stream_fails() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(Ok(bytes::Bytes::from_static(b"why"))).await.unwrap();
        tx.send(Err(std::io::Error::other("cut"))).await.unwrap();
        let mut body = Box::pin(super::sent_before_a_failure(rx));
        assert!(matches!(futures::poll!(futures::StreamExt::next(&mut body)), std::task::Poll::Ready(Some(Ok(_)))));
        assert!(futures::poll!(futures::StreamExt::next(&mut body)).is_pending(), "the server's turn to write");
        assert!(futures::StreamExt::next(&mut body).await.unwrap().is_err());
    }

    /// An error reaches the client as a whole answer's does: with its reason.
    #[tokio::test]
    async fn a_streamed_error_is_given_without_a_task_in_its_details() {
        let mut frames = Frames::new();
        frames.push(&super::sse_event(&json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "Invalid", "data": {"input": {"parts": []}}}})));
        let (mut frame, mut capture) = (frames.next().unwrap().unwrap(), StreamCapture::new(1 << 20));
        assert_eq!(capture.take(&mut frame, &mut caller(&Arc::new(Table::default()), 10)).await, Ok(()));
        let sent = std::str::from_utf8(&frame.bytes).unwrap();
        assert!(sent.starts_with("data: {") && sent.ends_with("}\n\n") && sent.contains("Invalid") && !sent.contains("parts"), "{sent}");
        assert_eq!(capture.events[0]["error"]["code"], -32602);
        assert!(capture.events[0]["error"]["data"][0]["withheld"].is_string());
    }

    /// A client's own reader may take what this one does not.
    #[tokio::test]
    async fn an_event_read_otherwise_by_a_client_is_not_given() {
        let table = Arc::new(Table::default());
        for (data, given) in [
            (r#"{"result": {"task": {"id": "t", "metadata": {"score": NaN}}}}"#, false),
            (r#"{"result": {"task": {"id": "t", "metadata": "\ud800"}}}"#, false),
            (r#"{"result": {"task": {"id": "t"}}, "result": {}}"#, false),
            ("\u{feff} {\"result\": {\"task\": ", false),
            (r#"[{"result": {"task": {"id": "t"}}}]"#, false),
            (r#"{"result": {"task": {"id": "t"}}}"#, true),
            ("\u{a0}{\"result\": {\"task\": {\"id\": \"t\"}}}", true),
            ("\u{a0}{\"result\": {\"task\": ", false),
            ("step [1/3] done", true),
            ("[DONE", false),
            ("[DONE] {\"id\": \"t\"}", false),
            ("[DONE]", true),
            ("keep-alive", true),
            ("7", true),
        ] {
            let mut frame = Frame { bytes: bytes::Bytes::new(), data: Some(data.to_string()) };
            let outcome = StreamCapture::new(1 << 20).take(&mut frame, &mut caller(&table, 10)).await;
            assert_eq!(outcome, if given { Ok(()) } else { Err(Denied::Garbled) }, "{data}");
        }
    }

    #[test]
    fn a_stream_cut_by_the_gateway_is_not_the_agents_failure() {
        for (denied, reason) in [(Denied::Unrecorded, Reason::Internal), (Denied::Unknown, Reason::Internal), (Denied::Answer, Reason::UpstreamError)] {
            assert_eq!(stream_reason(Some(&stream_category(denied))), reason, "{denied:?}");
            assert_eq!(denied.reason(), reason);
        }
        assert_eq!(stream_reason(Some(&CANCELLED)), Reason::ClientCancelled);
        assert_eq!(stream_reason(None), Reason::Ok);
    }

    #[test]
    fn a_list_counts_the_callers_tasks_alone() {
        let list = list_envelope(&json!(7), vec![json!({"id": "t"})], Some("next".into()), Some(json!(50)));
        assert_eq!(list, json!({"jsonrpc": "2.0", "id": 7, "result": {"tasks": [{"id": "t"}], "nextPageToken": "next", "pageSize": 50, "totalSize": 1}}));
        assert_eq!(no_tasks(&json!(7))["result"], json!({"tasks": [], "nextPageToken": "", "pageSize": 0, "totalSize": 0}));
    }
}

#[cfg(test)]
mod tests {
    use super::{ErrorCategory, UPSTREAM_ERROR, failure_category, rpc_error, service_headers};

    /// Several extensions go in one field, and none is no field: an empty one
    /// would be a list of nothing.
    #[test]
    fn the_agent_is_sent_the_version_and_the_extensions_in_one_field() {
        let version = ("a2a-version", "1.0".to_string());
        assert_eq!(service_headers(&[]), std::slice::from_ref(&version));
        let two = ["https://example.com/ext/v1".to_string(), "urn:example:b".to_string()];
        assert_eq!(service_headers(&two), [version, ("a2a-extensions", "https://example.com/ext/v1,urn:example:b".to_string())]);
    }

    #[test]
    fn a_null_error_member_is_no_error() {
        assert_eq!(rpc_error(&serde_json::json!({ "result": {}, "error": null })), None);
        assert_eq!(rpc_error(&serde_json::json!({ "result": {} })), None);
        assert!(rpc_error(&serde_json::json!({ "error": { "message": "no code" } })).is_some());
    }

    #[test]
    fn the_tenant_is_added_and_nothing_else_changes() {
        let long = "123456789012345678901234567890";
        let sent = super::with_tenant(format!(r#"{{"id":1,"params":{{"tenant":"","message":{{"n":{long},"f":1.10}}}}}}"#).as_bytes(), "kitchen").unwrap();
        let sent = std::str::from_utf8(&sent).unwrap();
        assert!(sent.contains(&format!(r#""message":{{"n":{long},"f":1.10}}"#)) && sent.contains(r#""tenant":"kitchen""#), "{sent}");
        for bare in [&br#"{"id":1}"#[..], br#"{"id":1,"params":null}"#] {
            assert_eq!(&super::with_tenant(bare, "k").unwrap()[..], br#"{"id":1,"params":{"tenant":"k"}}"#);
        }
        assert!(super::with_tenant(br#"{"params":[]}"#, "k").is_none());
    }

    #[test]
    fn a_refusal_over_http_is_a_failure_with_or_without_a_json_rpc_error() {
        assert_eq!(failure_category(200, false), None);
        assert_eq!(failure_category(399, false), None);
        assert_eq!(failure_category(400, false), Some(UPSTREAM_ERROR));
        assert_eq!(failure_category(401, false), Some(UPSTREAM_ERROR));
        assert_eq!(failure_category(200, true), Some(ErrorCategory::RpcError));
        assert_eq!(failure_category(502, true), Some(ErrorCategory::RpcError));
    }
}
