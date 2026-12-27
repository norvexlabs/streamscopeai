//! Vendor side channels: `/fwd/{key}/vendor/{channel}/{*path}`.
//!
//! A client that signs in to its own vendor (a subscription login rather than
//! an API key) also talks to that vendor beside its model calls — quota polls,
//! account checks, plugin catalogues, the vendor's own tool servers. Pointed at
//! this route, those calls meet a closed allowlist instead of leaving the
//! gateway's sight. Each channel is a [`VendorChannel`] row: the sign-in
//! backend it belongs to (its host set is the channel's origin set), the base
//! path the client's base URL carries, and closed rules
//! `(method, path) → Forward | Stub | Refuse`. A path no rule lists is refused.
//!
//! Invariants to preserve:
//! - **No gateway refusal on this route is a 401.** The client sends its vendor
//!   credential in `Authorization`, so a 401 reads as "your sign-in expired"
//!   and makes it re-run its sign-in renewal. Every refusal is a 403 (400 for a
//!   malformed path); only the vendor's own 401 is relayed as such.
//! - **The upstream URL is built from the descriptor and the key's pass-through
//!   host only.** The client contributes nothing to it but a path that equals,
//!   byte for byte, a path a Forward rule lists, and its query string.
//! - **The gateway key rides the path**, so the path is logged only through
//!   [`redact_fwd_path`].

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::Response;

use crate::api::sse::ApiVersion;
use crate::config::model_map::ByokPassthrough;
use crate::config::upstream_transport::{SignInBackend, UpstreamTransport};
use crate::error::envelope::ClientError;
use crate::error::AppError;
use crate::metrics::{catalog, PromBuf};

use super::AppState;

/// The most a forwarded answer may hold. The answers the rules forward are
/// small account and quota documents; anything larger is refused, never cut.
pub const FORWARD_BODY_CAP: u64 = 1024 * 1024;

/// How long a forwarded call may take, end to end. The client's own timeout on
/// these calls is of the same order.
pub const FORWARD_TIMEOUT: Duration = Duration::from_secs(15);

/// The longest path (after the channel id) the route reads. Every path a rule
/// lists is far shorter.
const MAX_PATH_BYTES: usize = 512;

/// Which request methods a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Methods {
    Get,
    /// Every method — for refusals, so a call is refused whatever its verb.
    Any,
}

/// A rule's path, relative to the channel's base path, in literal `/`-joined
/// segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pattern {
    /// Exactly this path.
    Exact(&'static str),
    /// This path or any path below it.
    Under(&'static str),
}

/// What a matched rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Relay to the vendor with the client's credential and the backend's
    /// account headers. Only on an [`Pattern::Exact`] path: the upstream path
    /// is the rule's own literal.
    Forward,
    /// Answer locally with a fixed status and JSON body.
    Stub { status: u16, body: &'static str },
    /// Refuse with 403, as a listed refusal.
    Refuse,
}

#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub methods: Methods,
    pub pattern: Pattern,
    pub action: Action,
}

/// One vendor side channel. Reviewed code, never data an administrator edits.
#[derive(Debug)]
pub struct VendorChannel {
    /// The route's `{channel}` segment, and the metric's `channel` label.
    pub id: &'static str,
    /// The transport whose sign-in backend the channel belongs to. Only a
    /// forward key holding an enabled, granted pass-through on this transport
    /// uses the channel, and reaches the vendor at that pass-through's host —
    /// the organisation's own choice of host (a regional or government one
    /// included). Any other key is refused: no organisation's members reach a
    /// vendor through the gateway unless it switched that pass-through on.
    pub transport: UpstreamTransport,
    /// The first path segment the client's base URL carries, and the path the
    /// vendor serves the channel under.
    pub base: &'static str,
    /// First match wins; no match is an unmatched path (403).
    pub rules: &'static [Rule],
}

impl VendorChannel {
    /// The sign-in backend this channel belongs to.
    pub fn backend(&self) -> Option<&'static SignInBackend> {
        self.transport.sign_in()
    }
}

/// An empty plugin inventory, in the shape Codex reads from
/// `ps/plugins/installed` (`plugins` + `pagination.next_page_token`; Codex
/// source at `rust-v0.177.4`, `core-plugins/src/remote.rs`).
const EMPTY_INSTALLED_PLUGINS: &str = r#"{"plugins":[],"pagination":{"next_page_token":null}}"#;
/// No suggested plugins, in the shape Codex reads from
/// `ps/plugins/suggested/codex` (`enabled` + `plugins`; same source).
const NO_SUGGESTED_PLUGINS: &str = r#"{"enabled":false,"plugins":[]}"#;

/// Codex's `chatgpt_base_url` traffic with a ChatGPT sign-in. Codex picks its
/// ChatGPT path style only when the base URL contains `/backend-api`, so the
/// client's base URL ends in it and every path arrives under it.
pub const CHATGPT: VendorChannel = VendorChannel {
    id: "chatgpt",
    transport: UpstreamTransport::ChatgptCodex,
    base: "backend-api",
    rules: &[
        // Workspace routing discovery, the account's settings, and its quota:
        // the client needs them to work and to tell the user their limits.
        // The discovery answer may name a regional backend origin; Codex moves
        // its model calls there only for a provider named "OpenAI" on
        // `/backend-api/codex` (`supports_codex_backend_routes`, Codex source
        // at `rust-v0.177.4`), so the template's provider is never named so
        // (held by the client-templates tests) and the answer is relayed as is.
        Rule { methods: Methods::Get, pattern: Pattern::Exact("wham/accounts/check"), action: Action::Forward },
        Rule { methods: Methods::Get, pattern: Pattern::Exact("wham/usage"), action: Action::Forward },
        Rule { methods: Methods::Get, pattern: Pattern::Exact("wham/settings/user"), action: Action::Forward },
        // Plugin catalogues: answered empty, so no vendor plugin is offered.
        Rule {
            methods: Methods::Get,
            pattern: Pattern::Exact("ps/plugins/installed"),
            action: Action::Stub { status: 200, body: EMPTY_INSTALLED_PLUGINS },
        },
        Rule {
            methods: Methods::Get,
            pattern: Pattern::Exact("ps/plugins/suggested/codex"),
            action: Action::Stub { status: 200, body: NO_SUGGESTED_PLUGINS },
        },
        // The vendor's apps MCP server: tool calls there would bypass the
        // gateway's tool policy and audit.
        Rule { methods: Methods::Any, pattern: Pattern::Under("ps/mcp"), action: Action::Refuse },
        // File uploads carry content.
        Rule { methods: Methods::Any, pattern: Pattern::Under("files"), action: Action::Refuse },
        // A workspace-managed configuration bundle outranks the client's own
        // configuration, its destinations included.
        Rule { methods: Methods::Any, pattern: Pattern::Under("wham/config/bundle"), action: Action::Refuse },
        // Telemetry.
        Rule { methods: Methods::Any, pattern: Pattern::Under("codex/analytics-events"), action: Action::Refuse },
    ],
};

/// Every channel, in the catalog's `channel` label order
/// ([`catalog::VENDOR_CHANNELS`]).
pub const CHANNELS: [&VendorChannel; 1] = [&CHATGPT];

/// The channel named `id`, with its index in [`CHANNELS`].
pub fn channel(id: &str) -> Option<(usize, &'static VendorChannel)> {
    CHANNELS.iter().copied().enumerate().find(|(_, c)| c.id == id)
}

/// What the route decided for a path, before any credential is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Relay to `{base}/{path}` on the pass-through's host.
    Forward { path: &'static str },
    Stub { status: u16, body: &'static str },
    /// A rule lists the path as refused.
    Refuse,
    /// No rule lists the path.
    Unmatched,
    /// Not a path the route reads: empty or `.` segments, a percent escape,
    /// a character outside the unreserved set, or too long.
    Malformed,
}

/// Whether every segment of `path` is a plain, non-empty name made of
/// unreserved characters (RFC 3986), none of them `.` or `..`. A percent
/// escape is refused outright, so an encoded slash or dot can never be read as
/// one, and nothing is decoded: what is matched is what was sent.
fn well_formed(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        })
}

/// The decision for `method` on `path` — the raw request path after
/// `/fwd/{key}/vendor/{channel}/`. Pure: the rules are matched on the literal
/// path, never on a decoded or normalised spelling of it.
pub fn decide(channel: &VendorChannel, method: &Method, path: &str) -> Decision {
    if !well_formed(path) {
        return Decision::Malformed;
    }
    let Some(relative) = path.strip_prefix(channel.base).and_then(|rest| rest.strip_prefix('/')) else {
        return Decision::Unmatched;
    };
    for rule in channel.rules {
        let method_matches = match rule.methods {
            Methods::Get => *method == Method::GET,
            Methods::Any => true,
        };
        let path_matches = match rule.pattern {
            Pattern::Exact(p) => relative == p,
            Pattern::Under(p) => {
                relative == p || relative.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
            }
        };
        if !(method_matches && path_matches) {
            continue;
        }
        return match (rule.action, rule.pattern) {
            (Action::Forward, Pattern::Exact(p)) => Decision::Forward { path: p },
            // A Forward under a prefix would build the upstream path from the
            // client's input: never forwarded (the table test keeps it absent).
            (Action::Forward, Pattern::Under(_)) => Decision::Refuse,
            (Action::Stub { status, body }, _) => Decision::Stub { status, body },
            (Action::Refuse, _) => Decision::Refuse,
        };
    }
    Decision::Unmatched
}

/// How a request on the route ended, in the catalog's `outcome` label order
/// ([`catalog::VENDOR_CHANNEL_OUTCOMES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Forwarded = 0,
    Stubbed = 1,
    Refused = 2,
    Unmatched = 3,
    UpstreamError = 4,
}

impl Outcome {
    pub const ALL: [Outcome; 5] =
        [Self::Forwarded, Self::Stubbed, Self::Refused, Self::Unmatched, Self::UpstreamError];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forwarded => "forwarded",
            Self::Stubbed => "stubbed",
            Self::Refused => "refused",
            Self::Unmatched => "unmatched",
            Self::UpstreamError => "upstream_error",
        }
    }
}

/// CUMULATIVE requests per channel and outcome, never reset.
static COUNTS: [[AtomicU64; Outcome::ALL.len()]; CHANNELS.len()] =
    [const { [const { AtomicU64::new(0) }; Outcome::ALL.len()] }; CHANNELS.len()];

fn count(channel: usize, outcome: Outcome) {
    if let Some(n) = COUNTS.get(channel).and_then(|row| row.get(outcome as usize)) {
        n.fetch_add(1, Ordering::Relaxed);
    }
}

/// Append the vendor channels' series: every channel and outcome, 0 included.
pub fn render_prometheus(buf: &mut PromBuf) {
    let family = &catalog::PROXY_VENDOR_CHANNEL_REQUESTS_TOTAL;
    buf.family(family);
    for (channel, row) in catalog::VENDOR_CHANNELS.iter().zip(COUNTS.iter()) {
        for (outcome, n) in catalog::VENDOR_CHANNEL_OUTCOMES.iter().zip(row.iter()) {
            buf.sample_u64(family.name, &[("channel", channel), ("outcome", outcome)], n.load(Ordering::Relaxed));
        }
    }
}

/// A `/fwd/{key}/…` path with the key replaced by `[redacted]`; any other path
/// unchanged. The one spelling of a forward path a log line may carry.
pub fn redact_fwd_path(path: &str) -> Cow<'_, str> {
    match path.strip_prefix("/fwd/") {
        None => Cow::Borrowed(path),
        Some(after) => match after.split_once('/') {
            Some((_, rest)) => Cow::Owned(format!("/fwd/[redacted]/{rest}")),
            None => Cow::Borrowed("/fwd/[redacted]"),
        },
    }
}

/// Why the gateway refused a request on the route. Each maps to a 403, or a
/// 400 for a request it cannot read — never a 401 ([`Refusal::status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No channel has this id.
    UnknownChannel,
    /// The path key is unknown, revoked or expired.
    Key,
    /// The key holds no pass-through on the channel's backend, or several and
    /// the request does not single one out (or names a host the key holds none
    /// for, or the one chosen is not on the backend).
    NoPassThrough,
    /// A forwarded call carries no vendor credential.
    MissingCredential,
    /// A rule lists the path as refused.
    Listed,
    /// No rule lists the path.
    Unlisted,
    /// The path or a header is not one the route reads.
    Malformed,
}

impl Refusal {
    pub const ALL: [Refusal; 7] = [
        Self::UnknownChannel,
        Self::Key,
        Self::NoPassThrough,
        Self::MissingCredential,
        Self::Listed,
        Self::Unlisted,
        Self::Malformed,
    ];

    pub fn status(self) -> StatusCode {
        match self {
            Self::Malformed => StatusCode::BAD_REQUEST,
            Self::UnknownChannel
            | Self::Key
            | Self::NoPassThrough
            | Self::MissingCredential
            | Self::Listed
            | Self::Unlisted => StatusCode::FORBIDDEN,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::UnknownChannel => "no vendor channel has this name",
            Self::Key => "this gateway key cannot use the vendor channel",
            Self::NoPassThrough => "no pass-through of this key for this vendor serves the request",
            Self::MissingCredential => "the request carries no vendor credential",
            Self::Listed => "the gateway does not relay this vendor call",
            Self::Unlisted => "the gateway does not list this vendor call",
            Self::Malformed => "the request path or a header is not one the vendor channel reads",
        }
    }

    fn outcome(self) -> Outcome {
        match self {
            Self::Unlisted => Outcome::Unmatched,
            _ => Outcome::Refused,
        }
    }

    /// The JSON error answer, in the gateway's own error envelope.
    pub fn response(self) -> Response {
        let status = self.status();
        ClientError {
            status,
            kind: if status == StatusCode::BAD_REQUEST { "bad_request" } else { "permission_error" },
            message: self.message().to_string(),
            bucket: None,
            surface: None,
        }
        .into_response(ApiVersion::ChatCompletions)
    }
}

/// The raw `(key, channel, path)` of a `/fwd/{key}/vendor/{channel}/{path}`
/// request path — not decoded, so the path matched is the path sent.
fn split_route_path(raw: &str) -> Option<(&str, &str, &str)> {
    let (key, rest) = raw.strip_prefix("/fwd/")?.split_once('/')?;
    let (channel, path) = rest.strip_prefix("vendor/")?.split_once('/')?;
    Some((key, channel, path))
}

/// The vendor origin (`https://host[:port]`) a forwarded call on `channel`
/// goes to: the host of the key's pass-through on the channel's transport —
/// the one the request names when the key holds several, by the proxy's one
/// selection rule (`X-Origin-Host` when sent, else the only candidate). `None`
/// when the key holds none, or several and the request singles none out: the
/// call is refused, never sent to a host the organisation did not choose. The
/// port is kept: a pass-through's address may name one on its vendor's host.
fn vendor_origin(channel: &VendorChannel, set: &[ByokPassthrough], origin_host: Option<&str>) -> Option<String> {
    let backend = channel.backend()?;
    let on_backend: Vec<ByokPassthrough> = set.iter().filter(|pt| pt.transport == channel.transport).cloned().collect();
    if on_backend.is_empty() {
        return None;
    }
    let protocol: ApiVersion = backend.protocol.parse().ok()?;
    let url = super::routing::select_byok_passthrough(&on_backend, crate::config::model_map::ModelKind::General, protocol, origin_host)?.upstream_url.clone();
    if !backend.admits_url(&url) {
        return None;
    }
    let origin = url::Url::parse(&url).ok()?.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// The upstream URL for a forwarded `path` (a rule's own literal) at `origin`
/// (`https://host[:port]`, from [`vendor_origin`]), with the client's query
/// string.
fn upstream_url(channel: &VendorChannel, origin: &str, path: &str, query: Option<&str>) -> Option<String> {
    let backend = channel.backend()?;
    if !backend.admits_url(origin) {
        return None;
    }
    let base = url::Url::parse(origin).ok()?;
    let mut url = format!("{}/{}/{path}", base.origin().ascii_serialization(), channel.base);
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        url.push('?');
        url.push_str(q);
    }
    // The result must still name the same origin: nothing in the query can move it.
    url::Url::parse(&url).ok().filter(|u| u.origin() == base.origin())?;
    Some(url)
}

/// The pooled client for forwarded calls: the provider egress guard (the
/// platform's `llm` egress list, the metadata endpoint never), no redirects —
/// a vendor answer that redirects is relayed as its status, never followed
/// with the client's credential.
fn client() -> Result<reqwest::Client, AppError> {
    static CLIENTS: streamscope_mcp_auth::egress::Cached<reqwest::Client> =
        streamscope_mcp_auth::egress::Cached::new();
    CLIENTS.get_or_try_build(super::client::LLM_EGRESS, || {
        let s = crate::settings::core_settings();
        super::client::provider_client_builder(s.custom_ca_bundle.as_deref())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(s.upstream_connect_timeout)
            .build()
            .map_err(|e| AppError::Internal(format!("failed to build the vendor channel client: {e}")))
    })
}

/// The request headers a forwarded call carries: the client's credential and
/// the backend's account headers, nothing else.
fn forwarded_headers(backend: &SignInBackend, client: &HeaderMap) -> Option<HeaderMap> {
    let mut out = HeaderMap::new();
    out.insert(header::AUTHORIZATION, client.get(header::AUTHORIZATION)?.clone());
    for name in backend.account_headers {
        if let Some(value) = client.get(*name)
            && let Ok(name) = header::HeaderName::from_bytes(name.as_bytes())
        {
            out.insert(name, value.clone());
        }
    }
    out.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    Some(out)
}

/// Relay a vendor answer: its status and body, with `content-type` the only
/// header kept.
async fn relay(resp: reqwest::Response) -> Result<Response, AppError> {
    let status = resp.status().as_u16();
    let content_type = resp.headers().get(header::CONTENT_TYPE).cloned();
    let body = crate::http_body::read_body_capped(resp, FORWARD_BODY_CAP).await.map_err(|e| match e {
        // Refused whole, never relayed cut.
        crate::http_body::CappedReadError::Oversized { .. } => AppError::upstream_unreadable(status, b""),
        crate::http_body::CappedReadError::Transport(t) => AppError::upstream_send_error(&t),
    })?;
    if !(200..300).contains(&status) {
        // Sanitised like every upstream refusal: the status and the vendor's
        // own `error.message`, never the rest of its body.
        return Err(AppError::upstream(status, String::from_utf8_lossy(&body).into_owned()));
    }
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    if let Some(value) = content_type {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    Ok(response)
}

/// One forwarded GET, through the guarded client, under [`FORWARD_TIMEOUT`].
async fn forward(url: &str, headers: HeaderMap) -> Result<Response, AppError> {
    super::client::check_provider_url(url).map_err(|e| AppError::EgressRefused(e.to_string()))?;
    let resp = client()?
        .get(url)
        .headers(headers)
        .timeout(FORWARD_TIMEOUT)
        .send()
        .await
        .map_err(|e| AppError::upstream_send_error(&e))?;
    relay(resp).await
}

/// `/fwd/{key}/vendor/{channel}/{*path}` — any method; the rules decide.
pub async fn vendor_channel_handler(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let raw_path = req.uri().path().to_string();
    let log_path = redact_fwd_path(&raw_path).into_owned();
    let Some((key, channel_id, path)) = split_route_path(&raw_path) else {
        return Refusal::Malformed.response();
    };
    let Some((index, channel)) = channel(channel_id) else {
        // Not counted: the metric's `channel` label is closed to known ids.
        tracing::info!(path = %log_path, "vendor channel: unknown channel");
        return Refusal::UnknownChannel.response();
    };
    let refuse = |refusal: Refusal| {
        count(index, refusal.outcome());
        refusal.response()
    };

    // The key first: nothing on the route answers an unkeyed request, and an
    // unkeyed probe never reaches the unmatched-path counter. Only a forward
    // key (`vk-`, the BYOK key already carried in its config's URL), and only
    // one holding an enabled, granted pass-through on the channel's backend:
    // the organisation switched that pass-through on for it. Every other key
    // is refused whatever the path.
    let ctx = match crate::auth::authenticate_forward(key, &state.tenant_registry.load()) {
        Ok(ctx) => ctx,
        Err(_) => {
            tracing::info!(path = %log_path, channel = channel.id, "vendor channel: key refused");
            return refuse(Refusal::Key);
        }
    };
    if !ctx.user.byok_passthrough.iter().any(|pt| pt.transport == channel.transport) {
        tracing::info!(path = %log_path, channel = channel.id, "vendor channel: key holds no pass-through on the channel's backend");
        return refuse(Refusal::NoPassThrough);
    }

    let decision = decide(channel, req.method(), path);
    let tenant_id = ctx.user.tenant_id;
    let user_id = ctx.user.user_id;
    match decision {
        Decision::Malformed => refuse(Refusal::Malformed),
        Decision::Unmatched => {
            tracing::warn!(
                path = %log_path, channel = channel.id, method = %req.method(), %tenant_id, %user_id,
                "vendor channel: a call no rule lists was refused"
            );
            refuse(Refusal::Unlisted)
        }
        Decision::Refuse => {
            tracing::warn!(
                path = %log_path, channel = channel.id, method = %req.method(), %tenant_id, %user_id,
                "vendor channel: a listed refusal"
            );
            refuse(Refusal::Listed)
        }
        Decision::Stub { status, body } => {
            count(index, Outcome::Stubbed);
            let mut response = Response::new(Body::from(body));
            *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
            response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            response
        }
        Decision::Forward { path: rule_path } => {
            let Some(backend) = channel.backend() else {
                return refuse(Refusal::NoPassThrough);
            };
            // A forwarded call counts in the key's request rate like a model
            // call, and one over it is refused (a 429, never a 401): it leaves
            // from the gateway.
            if let Err(e) = crate::middleware::rate_limit::check_rate_limit(
                &ctx.user,
                &state.usage,
                crate::middleware::rate_limit::RateSurface::Llm,
            ) {
                count(index, Outcome::Refused);
                return axum::response::IntoResponse::into_response(e);
            }
            let origin_host = match super::routing::origin_host(req.headers(), &ctx.user) {
                Ok(host) => host,
                Err(_) => return refuse(Refusal::Malformed),
            };
            let Some(origin) = vendor_origin(channel, &ctx.user.byok_passthrough, origin_host) else {
                return refuse(Refusal::NoPassThrough);
            };
            let Some(headers) = forwarded_headers(backend, req.headers()) else {
                return refuse(Refusal::MissingCredential);
            };
            let Some(url) = upstream_url(channel, &origin, rule_path, req.uri().query()) else {
                return refuse(Refusal::NoPassThrough);
            };
            match forward(&url, headers).await {
                Ok(response) => {
                    count(index, Outcome::Forwarded);
                    tracing::info!(path = %log_path, channel = channel.id, %tenant_id, %user_id, "vendor channel: forwarded GET");
                    response
                }
                Err(e) => {
                    count(index, Outcome::UpstreamError);
                    tracing::info!(path = %log_path, channel = channel.id, %tenant_id, %user_id, "vendor channel: upstream error");
                    axum::response::IntoResponse::into_response(e)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::assert_matches;

    const BASE: &str = "backend-api";

    fn get(path: &str) -> Decision {
        decide(&CHATGPT, &Method::GET, path)
    }

    fn pt(url: &str, transport: UpstreamTransport, id: &str) -> ByokPassthrough {
        ByokPassthrough {
            provider: "openai".to_string(),
            upstream_url: url.to_string(),
            upstream_api_format: Some("responses".to_string()),
            chat_endpoint_path: None,
            transport,
            downstream_provider_id: id.to_string(),
        }
    }

    /// The paths a Forward rule lists, under the base.
    fn forwarded_paths(channel: &VendorChannel) -> Vec<String> {
        channel
            .rules
            .iter()
            .filter_map(|r| match (r.action, r.pattern) {
                (Action::Forward, Pattern::Exact(p)) => Some(format!("{}/{p}", channel.base)),
                _ => None,
            })
            .collect()
    }

    /// The channel table agrees with the catalog's closed `channel` label, and
    /// the outcomes with its `outcome` label, in order: the counters are
    /// indexed by position.
    #[test]
    fn the_table_is_the_catalogs_label_sets() {
        let ids: Vec<&str> = CHANNELS.iter().map(|c| c.id).collect();
        assert_eq!(ids, catalog::VENDOR_CHANNELS);
        let outcomes: Vec<&str> = Outcome::ALL.iter().map(|o| o.as_str()).collect();
        assert_eq!(outcomes, catalog::VENDOR_CHANNEL_OUTCOMES);
        for (i, o) in Outcome::ALL.iter().enumerate() {
            assert_eq!(*o as usize, i);
        }
    }

    /// Every channel belongs to a sign-in backend, every Forward rule is an
    /// exact GET path (the upstream path is the rule's own literal), and every
    /// rule path is one `decide` can match (well formed).
    #[test]
    fn every_rule_is_well_formed() {
        for channel in CHANNELS {
            assert!(channel.backend().is_some(), "{} has no sign-in backend", channel.id);
            for rule in channel.rules {
                let p = match rule.pattern {
                    Pattern::Exact(p) | Pattern::Under(p) => p,
                };
                assert!(well_formed(&format!("{}/{p}", channel.base)), "{p}");
                if rule.action == Action::Forward {
                    assert_matches!(rule.pattern, Pattern::Exact(_), "{p}");
                    assert_eq!(rule.methods, Methods::Get, "{p}");
                }
            }
        }
    }

    /// Each Forward rule: its exact path is forwarded; a neighbour on either
    /// side (a child path, a parent, a sibling spelling, another method) is not.
    #[test]
    fn forwarded_paths_match_exactly() {
        for p in ["wham/accounts/check", "wham/usage", "wham/settings/user"] {
            assert_eq!(get(&format!("{BASE}/{p}")), Decision::Forward { path: p }, "{p}");
            assert_eq!(get(&format!("{BASE}/{p}/x")), Decision::Unmatched, "{p}/x");
            assert_eq!(get(&format!("{BASE}/{p}x")), Decision::Unmatched, "{p}x");
            assert_eq!(get(&format!("{BASE}/{p}/")), Decision::Malformed, "{p}/");
            assert_eq!(get(p), Decision::Unmatched, "{p} without the base");
            assert_eq!(decide(&CHATGPT, &Method::POST, &format!("{BASE}/{p}")), Decision::Unmatched, "POST {p}");
            assert_eq!(decide(&CHATGPT, &Method::HEAD, &format!("{BASE}/{p}")), Decision::Unmatched, "HEAD {p}");
        }
        assert_eq!(get(&format!("{BASE}/wham")), Decision::Unmatched);
        assert_eq!(get(&format!("{BASE}/wham/usage/daily-token-usage-breakdown")), Decision::Unmatched);
    }

    /// The plugin catalogues are answered locally, empty, on GET only; their
    /// bodies are the shapes the client reads.
    #[test]
    fn plugin_catalogues_are_stubbed_empty() {
        assert_eq!(
            get(&format!("{BASE}/ps/plugins/installed")),
            Decision::Stub { status: 200, body: EMPTY_INSTALLED_PLUGINS }
        );
        assert_eq!(
            get(&format!("{BASE}/ps/plugins/suggested/codex")),
            Decision::Stub { status: 200, body: NO_SUGGESTED_PLUGINS }
        );
        assert_eq!(decide(&CHATGPT, &Method::POST, &format!("{BASE}/ps/plugins/installed")), Decision::Unmatched);
        assert_eq!(get(&format!("{BASE}/ps/plugins/suggested")), Decision::Unmatched);
        assert_eq!(get(&format!("{BASE}/ps/plugins/list")), Decision::Unmatched);
        let installed: serde_json::Value = serde_json::from_str(EMPTY_INSTALLED_PLUGINS).unwrap();
        assert_eq!(installed["plugins"], serde_json::json!([]));
        assert!(installed["pagination"]["next_page_token"].is_null());
        let suggested: serde_json::Value = serde_json::from_str(NO_SUGGESTED_PLUGINS).unwrap();
        assert_eq!(suggested["enabled"], serde_json::json!(false));
        assert_eq!(suggested["plugins"], serde_json::json!([]));
    }

    /// The listed refusals hold for every method and every path below them;
    /// a lookalike beside them is unmatched, not refused-as-listed.
    #[test]
    fn listed_refusals_cover_their_subtree() {
        for p in ["ps/mcp", "files", "wham/config/bundle", "codex/analytics-events"] {
            for m in [Method::GET, Method::POST, Method::DELETE, Method::HEAD] {
                assert_eq!(decide(&CHATGPT, &m, &format!("{BASE}/{p}")), Decision::Refuse, "{m} {p}");
                assert_eq!(decide(&CHATGPT, &m, &format!("{BASE}/{p}/a/b")), Decision::Refuse, "{m} {p}/a/b");
            }
            assert_eq!(get(&format!("{BASE}/{p}x")), Decision::Unmatched, "{p}x");
        }
        assert_eq!(get(&format!("{BASE}/codex/analytics-events/events")), Decision::Refuse);
    }

    /// A path no rule lists is unmatched, whatever its method.
    #[test]
    fn unlisted_paths_are_unmatched() {
        for p in ["ps/apps/batch", "wham/remote/control/server", "codex/responses", "models", "x"] {
            assert_eq!(get(&format!("{BASE}/{p}")), Decision::Unmatched, "{p}");
        }
        assert_eq!(get(BASE), Decision::Unmatched);
        assert_eq!(get("other-base/wham/usage"), Decision::Unmatched);
    }

    /// Dot segments, escapes, empty segments and odd characters are never
    /// read: in particular none of them reaches a forwarded path.
    #[test]
    fn malformed_paths_are_refused_before_matching() {
        for p in [
            "",
            "backend-api/wham/../wham/usage",
            "backend-api/./wham/usage",
            "backend-api/wham/%2e%2e/usage",
            "backend-api/wham%2Fusage",
            "backend-api/wham/usage%00",
            "backend-api//wham/usage",
            "/backend-api/wham/usage",
            "backend-api/wham/usage;x",
            "backend-api/wham/us age",
            "backend-api/wham/usage\\",
            "backend-api/wham/üsage",
        ] {
            assert_eq!(get(p), Decision::Malformed, "{p:?}");
        }
        let long = format!("{BASE}/{}", "a".repeat(MAX_PATH_BYTES));
        assert_eq!(get(&long), Decision::Malformed);
        // The boundary's other side: a long but admissible path is read.
        let at_cap = format!("{BASE}/{}", "a".repeat(MAX_PATH_BYTES - BASE.len() - 1));
        assert_eq!(at_cap.len(), MAX_PATH_BYTES);
        assert_eq!(get(&at_cap), Decision::Unmatched);
    }

    fn segment() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("backend-api".to_string()),
            Just("wham".to_string()),
            Just("usage".to_string()),
            Just("accounts".to_string()),
            Just("check".to_string()),
            Just("settings".to_string()),
            Just("user".to_string()),
            Just("ps".to_string()),
            Just("mcp".to_string()),
            Just(".".to_string()),
            Just("..".to_string()),
            Just("%2e%2e".to_string()),
            Just("%2f".to_string()),
            Just("%2F".to_string()),
            Just(String::new()),
            "[a-zA-Z0-9._~%/-]{0,6}",
        ]
    }

    proptest! {
        /// Property: no path is forwarded unless it is, byte for byte, a path a
        /// Forward rule lists — and then the upstream path is that rule's own
        /// literal. (The claim it deliberately does not make: that every such
        /// literal path is forwarded for every method — only GET is.)
        #[test]
        fn only_a_listed_path_is_ever_forwarded(
            parts in proptest::collection::vec(segment(), 0..8),
            any_text in ".{0,40}",
            use_parts in any::<bool>(),
        ) {
            let path = if use_parts { parts.join("/") } else { any_text };
            let listed = forwarded_paths(&CHATGPT);
            for method in [Method::GET, Method::POST, Method::HEAD] {
                if let Decision::Forward { path: rule_path } = decide(&CHATGPT, &method, &path) {
                    prop_assert!(listed.contains(&path), "{path:?} forwarded but not listed");
                    prop_assert_eq!(format!("{BASE}/{rule_path}"), path.clone());
                    prop_assert_eq!(method, Method::GET);
                }
            }
        }
    }

    /// No gateway refusal on the route is a 401: each class answers 403, or
    /// 400 for what it cannot read, with a JSON body.
    #[test]
    fn no_refusal_is_a_401() {
        for refusal in Refusal::ALL {
            // Exhaustive: a new refusal class must be placed here.
            let expected = match refusal {
                Refusal::Malformed => StatusCode::BAD_REQUEST,
                Refusal::UnknownChannel
                | Refusal::Key
                | Refusal::NoPassThrough
                | Refusal::MissingCredential
                | Refusal::Listed
                | Refusal::Unlisted => StatusCode::FORBIDDEN,
            };
            let response = refusal.response();
            assert_eq!(response.status(), expected, "{refusal:?}");
            assert_ne!(response.status(), StatusCode::UNAUTHORIZED, "{refusal:?}");
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
                Some("application/json"),
                "{refusal:?}"
            );
        }
        // Only an unlisted path counts as unmatched; every other class is a refusal.
        for refusal in Refusal::ALL {
            let expected = if refusal == Refusal::Unlisted { Outcome::Unmatched } else { Outcome::Refused };
            assert_eq!(refusal.outcome(), expected, "{refusal:?}");
        }
    }

    /// The key never survives redaction, on this route or any other `/fwd/`
    /// path; a path that is not a forward path is left as it is.
    #[test]
    fn the_logged_path_never_carries_the_key() {
        let key = "vk-0123456789abcdef";
        for (raw, expected) in [
            (
                format!("/fwd/{key}/vendor/chatgpt/backend-api/wham/usage"),
                "/fwd/[redacted]/vendor/chatgpt/backend-api/wham/usage",
            ),
            (format!("/fwd/{key}/v1/responses"), "/fwd/[redacted]/v1/responses"),
            (format!("/fwd/{key}"), "/fwd/[redacted]"),
        ] {
            let logged = redact_fwd_path(&raw);
            assert_eq!(logged, expected);
            assert!(!logged.contains(key), "{logged}");
        }
        // Control: the input did carry the key, and a non-forward path is kept.
        assert!(format!("/fwd/{key}/v1/responses").contains(key));
        assert_eq!(redact_fwd_path("/v1/responses"), "/v1/responses");
    }

    /// The route's raw path splits into key, channel and the undecoded rest.
    #[test]
    fn the_route_path_splits_without_decoding() {
        assert_eq!(
            split_route_path("/fwd/vk-x/vendor/chatgpt/backend-api/wham%2Fusage"),
            Some(("vk-x", "chatgpt", "backend-api/wham%2Fusage"))
        );
        assert_eq!(split_route_path("/fwd/vk-x/v1/responses"), None);
        assert_eq!(split_route_path("/fwd/vk-x/vendor/chatgpt"), None);
        assert_matches!(channel("chatgpt"), Some((0, c)) if c.id == "chatgpt");
        assert!(channel("ChatGPT").is_none());
        assert!(channel("openai").is_none());
    }

    fn host(set: &[ByokPassthrough], origin_host: Option<&str>) -> Option<String> {
        vendor_origin(&CHATGPT, set, origin_host)
    }

    /// A key holding no pass-through on the backend (a forward key bound to
    /// other providers) reaches no vendor host; a key holding one goes to that
    /// pass-through's host — the organisation's choice, a regional one
    /// included; one holding several goes to the one the request names and is
    /// refused when it names none or a host it holds none for.
    #[test]
    fn the_vendor_host_follows_the_keys_pass_through() {
        let codex = pt("https://chatgpt.com/backend-api/codex", UpstreamTransport::ChatgptCodex, "a");
        let openai = pt("https://api.openai.com", UpstreamTransport::Default, "b");
        let regional = pt("https://eu.chatgpt.com/backend-api/codex", UpstreamTransport::ChatgptCodex, "c");

        // No pass-through on the backend: refused, never a default host.
        assert!(host(&[], None).is_none());
        assert!(host(std::slice::from_ref(&openai), None).is_none());
        // One: its host, also when the request names it.
        assert_eq!(host(&[openai.clone(), regional.clone()], None).as_deref(), Some("https://eu.chatgpt.com"));
        assert_eq!(host(std::slice::from_ref(&regional), Some("EU.chatgpt.com")).as_deref(), Some("https://eu.chatgpt.com"));
        // A named host the key holds no sign-in pass-through for: refused.
        assert!(host(&[openai.clone(), regional.clone()], Some("api.openai.com")).is_none());
        // Several, none named: refused; the named one otherwise.
        let two = [codex.clone(), regional.clone()];
        assert!(host(&two, None).is_none());
        assert_eq!(host(&two, Some("eu.chatgpt.com")).as_deref(), Some("https://eu.chatgpt.com"));
        assert_eq!(host(&two, Some("chatgpt.com")).as_deref(), Some("https://chatgpt.com"));
        // A pass-through whose URL is not on the backend is never used.
        let off_backend = pt("https://chatgpt.com.example/backend-api", UpstreamTransport::ChatgptCodex, "d");
        assert!(host(&[off_backend], None).is_none());
        // A port on the pass-through's vendor host is kept.
        let ported = pt("https://chatgpt.com:3446/backend-api/codex", UpstreamTransport::ChatgptCodex, "e");
        assert_eq!(host(&[ported], None).as_deref(), Some("https://chatgpt.com:3446"));
    }

    /// The upstream URL is the chosen host, the channel's base and the rule's
    /// path, with the query kept; nothing in the query moves the host, and a
    /// host off the backend gives none.
    #[test]
    fn the_upstream_url_is_built_from_the_descriptor() {
        assert_eq!(
            upstream_url(&CHATGPT, "https://chatgpt.com", "wham/usage", None).as_deref(),
            Some("https://chatgpt.com/backend-api/wham/usage")
        );
        assert_eq!(
            upstream_url(&CHATGPT, "https://eu.chatgpt.com", "wham/accounts/check", Some("a=1&b=2")).as_deref(),
            Some("https://eu.chatgpt.com/backend-api/wham/accounts/check?a=1&b=2")
        );
        assert_eq!(
            upstream_url(&CHATGPT, "https://chatgpt.com", "wham/usage", Some("x=@evil.example/")).as_deref(),
            Some("https://chatgpt.com/backend-api/wham/usage?x=@evil.example/")
        );
        assert_eq!(
            upstream_url(&CHATGPT, "https://chatgpt.com:3446", "wham/usage", None).as_deref(),
            Some("https://chatgpt.com:3446/backend-api/wham/usage")
        );
        assert!(upstream_url(&CHATGPT, "https://evil.example", "wham/usage", None).is_none());
        assert!(upstream_url(&CHATGPT, "http://chatgpt.com", "wham/usage", None).is_none());
    }

    /// Only the credential and the account headers travel; with no credential
    /// nothing is forwarded.
    #[test]
    fn only_the_credential_and_account_headers_travel() {
        let backend = CHATGPT.backend().unwrap();
        let mut client = HeaderMap::new();
        client.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer jwt"));
        client.insert("chatgpt-account-id", HeaderValue::from_static("acct"));
        client.insert(header::COOKIE, HeaderValue::from_static("c=1"));
        client.insert("x-api-key", HeaderValue::from_static("vk-secret"));
        let sent = forwarded_headers(backend, &client).unwrap();
        assert_eq!(sent.get(header::AUTHORIZATION).unwrap(), "Bearer jwt");
        assert_eq!(sent.get("chatgpt-account-id").unwrap(), "acct");
        assert!(sent.get(header::COOKIE).is_none());
        assert!(sent.get("x-api-key").is_none());

        client.remove(header::AUTHORIZATION);
        assert!(forwarded_headers(backend, &client).is_none());
    }

    /// The exposition carries every channel and outcome, 0 included.
    #[test]
    fn every_series_is_rendered() {
        let mut buf = PromBuf::new();
        render_prometheus(&mut buf);
        let text = buf.finish();
        for channel in catalog::VENDOR_CHANNELS {
            for outcome in catalog::VENDOR_CHANNEL_OUTCOMES {
                let series = format!(
                    "{}{{channel=\"{channel}\",outcome=\"{outcome}\"}}",
                    catalog::PROXY_VENDOR_CHANNEL_REQUESTS_TOTAL.name
                );
                assert!(text.contains(&series), "{series} missing from:\n{text}");
            }
        }
    }
}
