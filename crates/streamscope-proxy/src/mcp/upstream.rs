//! Outbound JSON-RPC client to upstream MCP servers.
//!
//! Two transports are supported:
//! - **Streamable HTTP** (`transport='streamable_http'`) — the modern MCP
//!   spec. POST to a single endpoint; responses arrive as either
//!   `application/json` (one-shot) or `text/event-stream` (multiplexed
//!   server-initiated events + final result). Implemented inline below.
//! - **Legacy SSE** (`transport='sse'`) — the pre-Streamable-HTTP
//!   protocol. Long-lived `GET /sse` channel + `POST /messages` correlated
//!   by JSON-RPC `id`. Implemented in [`super::legacy_sse`]; the entry
//!   functions below dispatch on `upstream.transport` and call into the
//!   per-(tenant, upstream, agent_session) `LegacySseSession`.
//!
//! Every request carries the upstream's resolved headers — an
//! [`UpstreamAuth`] built by [`super::upstream_auth::InputsMemo::resolve`] (plus
//! the user's OAuth token on a `per_user_oauth` upstream) in
//! [`super::handler::call_cached`] — stamped with [`UpstreamAuth::apply`].
//!
//! The MCP Streamable HTTP spec supports two response shapes:
//! - `Content-Type: application/json` — single-shot JSON body.
//! - `Content-Type: text/event-stream` — SSE stream (used for tools that
//!   stream progress or for server-initiated requests).
//!
//! Non-streaming methods only forward `application/json` responses. SSE streams
//! from upstream are converted to a single combined response using the final
//! `data:` event before the `[DONE]` marker. Streaming pass-through for
//! `tools/call` lives in the multiplex bridge.

use streamscope_mcp_auth::egress::{Cached, Surface, egress_slot};
use streamscope_mcp_auth::ssrf::Egress;
use std::time::Duration;

use streamscope_core::config::mcp::McpUpstreamServer;
use streamscope_core::mcp::header_inputs::UpstreamAuth;

use super::jsonrpc::{JsonRpcRequest, JsonRpcResponse};

/// Outcome of a `tools/call`-style upstream invocation that may stream.
/// The proxy decides between the two variants based on the upstream
/// response's `Content-Type`:
///
/// - `application/json` → [`UpstreamReply::Single`] — single JSON-RPC body,
///   identical to today's flow. Forwarded as a one-shot HTTP response.
/// - `text/event-stream` → [`UpstreamReply::Streaming`] — SSE body. The proxy
///   forwards the body to the client as `text/event-stream` and pipes events
///   through the multiplex bridge for per-event audit/log classification.
pub enum UpstreamReply {
    Single(JsonRpcResponse, Option<String>),
    Streaming(reqwest::Response, Option<String>),
}

/// Without the server's URL, which may hold a credential: the text of the error
/// goes to the log.
impl From<reqwest::Error> for UpstreamError {
    fn from(e: reqwest::Error) -> Self {
        Self::Transport(e.without_url())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("transport not supported: {0}")]
    TransportUnsupported(&'static str),
    #[error("upstream HTTP error: {status} body={body}")]
    Http {
        status: u16,
        body: String,
        /// The JSON-RPC `error.code` the upstream put inside that non-2xx
        /// body, when it put one there at all.
        ///
        /// Captured from the raw bytes **before** [`redact_upstream_body`]
        /// caps them, because the era probe classifies an upstream by exactly
        /// this code and the redacted text is a log line, not a data channel:
        /// it truncates at 200 characters on whatever boundary falls there,
        /// so re-parsing it would work until an upstream's `data` grew.
        jsonrpc_code: Option<i32>,
        /// The `error.data.requiredCapabilities` object the upstream named,
        /// when it named one — captured from the same pre-redaction bytes and
        /// for the same reason.
        ///
        /// This is the ONLY part of an upstream's `data` the gateway keeps.
        /// The rest is the upstream's own prose, which is never forwarded to a
        /// client; this field is not prose but the client's own missing
        /// capability declaration handed back, and § Client Capability
        /// Constraints makes it the thing a `-32021` exists to say.
        required_capabilities: Option<serde_json::Value>,
    },
    #[error("transport: {0}")]
    Transport(reqwest::Error),
    #[error("decode: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("upstream returned an empty body")]
    EmptyBody,
    /// Upstream response body crossed the gateway size cap mid-stream.
    /// Surfaces as JSON-RPC `-32003`; protects the proxy from a malicious or
    /// compromised upstream returning an oversized body.
    #[error("upstream response exceeded {limit}-byte cap")]
    ResponseTooLarge { limit: u64 },
    /// The answer is a program's, and programs hold all the memory they may.
    #[error("no memory free for a program's answer")]
    NoMemoryForPrograms,
    #[error("upstream returned a malformed SSE stream")]
    BadSse,
    /// The upstream answered a one-shot request by asking the *client* for
    /// input (`sampling/createMessage`, `elicitation/create`, `roots/list`)
    /// rather than returning a result.
    ///
    /// It is a distinct variant rather than a `BadSse` because it is not a
    /// broken upstream: it is an upstream politely waiting on a reply this
    /// code path has no stream left to send. The caller decides what that
    /// means — a modern client can be handed the question as an
    /// `InputRequiredResult`; a legacy one gets an honest error instead of an
    /// empty response body.
    #[error("upstream asked the client for input instead of answering")]
    ServerInitiatedRequest(serde_json::Value),
    /// The upstream's admin inputs are unfilled or undecryptable, its header
    /// declaration is invalid, or a value cannot be carried in its header.
    /// Surfaces as JSON-RPC `-32500` to the client; the admin must fix the
    /// upstream.
    #[error("upstream credential missing or undecryptable")]
    CredentialUnavailable,
    /// The calling user has not filled an input the upstream requires.
    /// Surfaces as JSON-RPC `-32501`, like a missing OAuth connection: the
    /// user fills it in the portal.
    #[error("user has not filled the inputs this upstream requires")]
    UserInputsMissing,
    /// The client did not send a header the upstream declares as
    /// client-filled (the header names, comma-separated). Surfaces as
    /// JSON-RPC `-32401`.
    #[error("client did not send the header(s) {0}")]
    ClientHeaderMissing(String),
    /// Per-user OAuth upstream — the calling user has not yet connected.
    /// Surfaces as JSON-RPC `-32501`; the agent should direct the user to
    /// the portal connections page.
    #[error("per-user oauth: user has not authorized this upstream")]
    UserCredentialMissing,
    /// The upstream uses the member's own account and someone else made the
    /// key, so it reaches none. Surfaces as JSON-RPC `-32501`.
    #[error("the key was made by someone other than its user, so it uses no connected account")]
    KeyMadeByOther,
    /// Per-user OAuth — stored credential expired and refresh failed
    /// (refresh_token revoked, IdP rejected `invalid_grant`, etc.).
    /// Surfaces as JSON-RPC `-32502`; the user must reconnect.
    #[error("per-user oauth: stored credential expired and refresh failed")]
    UserCredentialExpired,
    /// Per-user OAuth — refresh attempt failed for a transient reason
    /// (network, IdP 5xx). Surfaces as JSON-RPC `-32503`; agent may
    /// retry. The stored credential remains usable.
    #[error("per-user oauth: refresh attempt failed: {0}")]
    UserOauthRefreshFailed(String),
    /// Admin hasn't finished configuring the OAuth client (issuer URL,
    /// client_id, token URL or client_secret missing). Surfaces as
    /// JSON-RPC `-32504`; operator must finish configuration.
    #[error("oauth client not fully configured: {0}")]
    OauthClientNotConfigured(&'static str),
    /// Outbound URL points at an internal/loopback range. Defense-in-depth
    /// — admin write-time validation is the load-bearing guard. Surfaces
    /// as JSON-RPC `-32505`; operator must fix the URL.
    #[error("outbound URL refused by SSRF guard: {0}")]
    SsrfRefused(String),
    /// Legacy SSE upstream — the long-lived `GET /sse` channel terminated
    /// while a request was in flight, or the upstream never emitted a
    /// matching JSON-RPC response within the per-call timeout. Surfaces
    /// as JSON-RPC `-32507`; the agent should retry.
    #[error("legacy SSE upstream session lost: {0}")]
    SessionLost(String),
}

/// Cap an upstream error body before stuffing it into `UpstreamError::Http`.
///   1. Strip every secret the request carried ([`UpstreamAuth::secrets`]),
///      however short — an upstream may echo a credential back ("invalid
///      token <pat>"), and a body that loses a few innocent characters to an
///      over-eager match is cheaper than one that shows a credential.
///   2. Strip generic `Bearer <token>` patterns the upstream may quote at us
///      (4xx echo of the request's own auth header is common).
///   3. Cap at 200 chars on a UTF-8 boundary so operator logs don't carry
///      kilobytes of upstream HTML / stack traces.
///
/// Operators still see status code, fragment of body, and method on the
/// `tracing::warn!` line — enough to triage without leaking the secret.
const UPSTREAM_BODY_CAP: usize = 200;

pub(crate) use streamscope_core::mcp::MCP_MAX_RESPONSE_BYTES;

/// Read an upstream response body, aborting with
/// [`UpstreamError::ResponseTooLarge`] the moment the cumulative length
/// crosses `cap` — the gateway never buffers more than `cap` bytes regardless
/// of what the upstream advertises in `Content-Length`.
///
/// Thin adapter over the shared [`read_body_capped`](streamscope_core::http_body::read_body_capped)
/// so the MCP surface's errors stay in [`UpstreamError`]; the bounding itself
/// is the one implementation every egress path uses. A program's answer is
/// counted in the programs' memory as it is read.
pub(crate) async fn read_capped_response(
    resp: reqwest::Response,
    cap: u64,
) -> Result<bytes::Bytes, UpstreamError> {
    use streamscope_core::http_body::{CappedReadError, MeteredReadError, read_body_capped_admitted};
    let share = super::run_code::answers_share();
    // Reserves nothing for a program's: only what is counted is kept.
    let first = if share.is_some() { 0 } else { u64::MAX };
    read_body_capped_admitted(resp, cap, first, |read| share.as_ref().map_or(Ok(()), |s| s.reading(read)))
        .await
        .map_err(|e| match e {
            MeteredReadError::Capped(CappedReadError::Oversized { limit_bytes }) => {
                UpstreamError::ResponseTooLarge { limit: limit_bytes }
            }
            MeteredReadError::Capped(CappedReadError::Transport(e)) => e.into(),
            MeteredReadError::Refused(_) => {
                super::left_row::Stop::current().because(super::run_code::NO_ROOM);
                UpstreamError::NoMemoryForPrograms
            }
        })
}

/// The JSON-RPC `error.code` inside an upstream's response bytes, if the body
/// is a JSON-RPC error at all.
///
/// Used on the non-2xx path, where the *protocol* answer often rides an HTTP
/// failure status: a modern server refusing a legacy `MCP-Protocol-Version`
/// answers `400` with `-32022` in the body, and that code is the only thing
/// that distinguishes it from a server which simply does not route the URL.
pub(crate) fn jsonrpc_error_code(bytes: &[u8]) -> Option<i32> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()?
        .get("error")?
        .get("code")?
        .as_i64()
        .map(|c| c as i32)
}

/// The `error.data.requiredCapabilities` object inside an upstream's response
/// bytes, if it named one.
///
/// Read from the raw bytes for the same reason as [`jsonrpc_error_code`]: the
/// redacted body is truncated and is a log line, not a data channel.
///
/// Only a JSON **object** is accepted. § Client Capability Constraints defines
/// the field as a `ClientCapabilities` — an object keyed by the missing
/// capability, e.g. `{"sampling": {}}` — so an upstream answering with an
/// array of names is not producing the shape a client can read, and relaying
/// it would put our name on that mistake.
pub(crate) fn jsonrpc_required_capabilities(bytes: &[u8]) -> Option<serde_json::Value> {
    let value = serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()?
        .get("error")?
        .get("data")?
        .get("requiredCapabilities")?
        .clone();
    value.is_object().then_some(value)
}

/// A secret at least this many characters long is redacted wherever it
/// appears in an upstream body; a shorter one only where it stands as a
/// whole token ([`redact_secret`]), so a one-character value does not blank
/// every such character of the body.
const SECRET_REDACTED_ANYWHERE_CHARS: usize = 8;

/// The bytes of its input [`redact_upstream_body`] reads: nothing past them
/// changes its output, so a caller assembling that input may stop there.
pub(crate) const REDACT_INPUT_BOUND: usize = 16 * 1024;

/// An upstream body made fit for a log line and an error message: truncated,
/// every secret the request carried ([`UpstreamAuth::secrets`]) replaced by
/// `<REDACTED>` (by [`redact_secret`]'s rule), and any `Bearer <token>`
/// stripped.
pub(crate) fn redact_upstream_body(raw: &str, upstream_auth: &UpstreamAuth) -> String {
    redact_with(raw, upstream_auth.secrets())
}

/// Upstream text recorded where the request's own credentials are not in
/// hand (the dispatch arms: `resources/read`, `completion/complete`,
/// `resources/subscribe`, `logging/setLevel` and the rest): truncated, and
/// any `Bearer <token>` stripped — the generic patterns only. Unlike
/// [`redact_upstream_body`] it strips no upstream credential: it takes none,
/// so recording an upstream's error never resolves one.
pub(crate) fn redact_upstream_text(raw: &str) -> String {
    redact_with(raw, std::iter::empty())
}

/// The one redaction both entry points share: bounded, each of `secrets`
/// replaced by [`redact_secret`]'s rule, any `Bearer <token>` stripped.
fn redact_with<'a>(raw: &str, secrets: impl Iterator<Item = &'a str>) -> String {
    // Pre-truncate the input to a generous bound BEFORE we allocate. Operator
    // logs don't need a 5 MB upstream HTML page, and `String::replace` would
    // otherwise copy the full body once per redaction pass.
    const PRE_TRUNCATE: usize = REDACT_INPUT_BOUND;
    let pre_cut = raw
        .floor_char_boundary(raw.len().min(PRE_TRUNCATE))
        .min(raw.len());
    let mut s = raw[..pre_cut].to_string();
    // The longest first: one that is a part of another would leave the rest of it.
    let mut secrets: Vec<&str> = secrets.collect();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    for secret in secrets {
        s = redact_secret(&s, secret);
    }
    // Strip `Bearer <opaque>` (and the case-flipped sibling). The pattern is
    // simple enough that a regex would be overkill; we walk the string once.
    s = strip_bearer_pattern(&s);
    if s.len() > UPSTREAM_BODY_CAP {
        let cut = s
            .as_str()
            .floor_char_boundary(UPSTREAM_BODY_CAP)
            .min(s.len());
        s.truncate(cut);
        s.push_str("…[truncated]");
    }
    s
}

/// Replace `secret` in `s` by `<REDACTED>`: everywhere when it is at least
/// [`SECRET_REDACTED_ANYWHERE_CHARS`] characters long, otherwise only where it
/// stands as a whole token — neither preceded nor followed by an ASCII
/// alphanumeric (punctuation ends a word: a secret after `pin-` or before a
/// full stop is still redacted). The match is literal (no character in the
/// secret is a pattern). An empty secret replaces nothing.
fn redact_secret(s: &str, secret: &str) -> String {
    const REDACTED: &str = "<REDACTED>";
    if secret.is_empty() {
        return s.to_string();
    }
    if secret.chars().count() >= SECRET_REDACTED_ANYWHERE_CHARS {
        return s.replace(secret, REDACTED);
    }
    let in_word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    let mut out = String::with_capacity(s.len());
    let mut copied = 0;
    let mut from = 0;
    while let Some(rel) = s[from..].find(secret) {
        let at = from + rel;
        let end = at + secret.len();
        if !in_word(s[..at].chars().next_back()) && !in_word(s[end..].chars().next()) {
            out.push_str(&s[copied..at]);
            out.push_str(REDACTED);
            copied = end;
            from = end;
        } else {
            // Inside a word: look again from the next character, so an
            // overlapping occurrence that does stand alone is still found.
            from = at + s[at..].chars().next().map_or(1, char::len_utf8);
        }
    }
    out.push_str(&s[copied..]);
    out
}

fn strip_bearer_pattern(input: &str) -> String {
    // We look for the literal "Bearer " (case-insensitive) followed by one or
    // more non-whitespace chars and replace the token with `<REDACTED>`.
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 7 <= bytes.len() && bytes[i..i + 7].eq_ignore_ascii_case(b"Bearer ") {
            out.push_str(&input[i..i + 7]);
            i += 7;
            // Consume the token (non-whitespace, non-quote run).
            let mut j = i;
            while j < bytes.len() {
                let c = bytes[j];
                if c == b' '
                    || c == b'\n'
                    || c == b'\r'
                    || c == b'\t'
                    || c == b'"'
                    || c == b'\''
                {
                    break;
                }
                j += 1;
            }
            if j > i {
                out.push_str("<REDACTED>");
                i = j;
                continue;
            }
        }
        // SAFETY: We only step by char boundaries below; the bearer match is
        // ASCII so byte-stepping is safe through it.
        let ch = input[i..]
            .chars()
            .next()
            .expect("non-empty remaining slice");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Max redirect hops tolerated on an external MCP egress call. MCP transports
/// answer directly, so this absorbs an incidental 3xx within the server's own
/// origin rather than enabling a feature (a hop to another origin is refused:
/// the declared headers would ride it); each hop is re-vetted by [`GuardedResolver`](streamscope_mcp_auth::ssrf::GuardedResolver)
/// (hostname targets) and the redirect policy below (IP-literal targets).
const MCP_MAX_REDIRECTS: usize = 3;

/// A reqwest client builder that enforces the SSRF guard on **every** connection:
/// the resolved IP is validated at DNS time (closing the DNS-rebinding window
/// the hostname-only [`check_url_for`](streamscope_mcp_auth::ssrf::check_url_for)
/// pre-check leaves open), IP-literal redirect targets are re-vetted, and IMDS
/// is refused whatever the egress list says. Used for all *external* MCP egress
/// (upstream calls and legacy-SSE POST, pooled; per-user OAuth token refresh, via
/// [`guarded_token_client`], unpooled) and, via [`guarded_stream_client`], for
/// its long-lived streams. The loopback sampling path keeps
/// the unguarded shared client.
///
/// `streaming` selects the deadline shape: a request/response client gets one
/// total timeout, while a client that carries long-lived SSE gets a generous
/// wall-clock ceiling plus an idle read bound — a single short total deadline
/// would kill a legitimately long stream mid-flight.
fn guarded_builder(egress: Egress, streaming: bool) -> reqwest::ClientBuilder {
    with_deadlines(guard_only(egress), streaming)
}

/// The guard itself (resolver + redirect re-vetting + trusted roots), shared
/// with admin-api's upstream OAuth hop, so there is one definition of what
/// "guarded MCP egress" means. Only the deadline shape and pool sizing are local.
fn guard_only(egress: Egress) -> reqwest::ClientBuilder {
    streamscope_core::mcp::oauth_http::guarded_client_builder(
        egress,
        streamscope_core::mcp::oauth_http::Redirects::SameOrigin(MCP_MAX_REDIRECTS),
        streamscope_core::settings::core_settings().custom_ca_bundle.as_deref(),
    )
}

fn build_guarded_client(egress: Egress, streaming: bool) -> reqwest::Client {
    guarded_builder(egress, streaming).build().expect("build guarded mcp http client")
}

/// The pooled client for an https A2A agent: the `a2a` guard's resolver, and
/// no redirect followed — a hop to another host would carry the agent's
/// credential header with it (reqwest strips only its own auth headers across
/// hosts); a 3xx reaches the caller as the agent's answer. Rebuilt when the
/// `a2a` list changes. `streaming` picks the deadline shape.
pub(crate) fn guarded_agent_client(streaming: bool) -> Result<reqwest::Client, reqwest::Error> {
    static SLOTS: [Cached<reqwest::Client>; 2] = [const { Cached::new() }; 2];
    let egress = crate::a2a::upstream::A2A_EGRESS;
    SLOTS[usize::from(streaming)].get_or_try_build(egress, || {
        with_deadlines(
            streamscope_core::mcp::oauth_http::guarded_client_builder(
                egress,
                streamscope_core::mcp::oauth_http::Redirects::Refuse,
                streamscope_core::settings::core_settings().custom_ca_bundle.as_deref(),
            ),
            streaming,
        )
        .build()
    })
}

/// A one-call client for a plain-http destination, connecting only to the
/// `addrs` the guard vetted for `host` (no lookup of its own, so the name
/// cannot be rebound between the check and the connection) and following no
/// redirect. Built per call; a plain-http destination has no TLS session to
/// pool.
pub(crate) fn pinned_plain_http_client(
    host: &str,
    addrs: &[std::net::SocketAddr],
    streaming: bool,
) -> Result<reqwest::Client, reqwest::Error> {
    with_deadlines(
        // No environment proxy: one would resolve the name itself and undo the pin.
        reqwest::Client::builder()
            .no_proxy()
            .resolve_to_addrs(host, addrs)
            .redirect(reqwest::redirect::Policy::none()),
        streaming,
    )
    .build()
}

/// The deadline shape and pool sizing of a guarded client.
fn with_deadlines(builder: reqwest::ClientBuilder, streaming: bool) -> reqwest::ClientBuilder {
    let s = crate::settings::proxy_settings();
    // Fewer than the calls in flight to one server closes a connection at the end
    // of most of them: at a high rate the ports for new ones run out.
    let mut builder = builder.pool_max_idle_per_host(streamscope_core::settings::core_settings().upstream_pool_max_idle);
    if streaming {
        // 0 means "no bound" on either knob. reqwest reads a zero Duration as
        // an immediate deadline, so an operator asking for unlimited would
        // otherwise kill every stream on contact.
        if s.a2a_stream_timeout_secs > 0 {
            builder = builder.timeout(Duration::from_secs(s.a2a_stream_timeout_secs));
        }
        if s.a2a_stream_idle_timeout_secs > 0 {
            builder = builder.read_timeout(Duration::from_secs(s.a2a_stream_idle_timeout_secs));
        }
        builder
    } else {
        builder.timeout(Duration::from_secs(s.mcp_http_client_timeout_secs))
    }
}

/// What MCP egress (upstream calls, per-user OAuth token refresh, legacy-SSE
/// POST, notification listeners) may reach: an internal address only when the
/// platform's `mcp` egress list lists it — a deployment-level decision, never
/// a per-tenant one. IMDS stays refused whatever the list says.
pub(crate) const MCP_EGRESS: Egress = Egress::Surface(Surface::Mcp);

/// One process-cached client per egress (each surface, and public-only), so
/// egress reuses pooled connections instead of rebuilding a client per call.
/// The list is read at resolve time, and a list change rebuilds the client —
/// its pooled connections were opened under the old lists.
type ClientSlots = [Cached<reqwest::Client>; Surface::ALL.len() + 1];

fn cached(slots: &'static ClientSlots, egress: Egress, streaming: bool) -> reqwest::Client {
    slots[egress_slot(egress)].get_or_build(egress, || build_guarded_client(egress, streaming))
}

/// The guarded request/response client for `egress`.
pub(crate) fn guarded_upstream_client(egress: Egress) -> reqwest::Client {
    static SLOTS: ClientSlots = [const { Cached::new() }; Surface::ALL.len() + 1];
    cached(&SLOTS, egress, false)
}

/// The guarded request/response client for a token endpoint (a per-user
/// OAuth refresh): the same guard and deadline, and no idle connection kept.
/// A refresh is about an hour apart per user, so a pooled connection to the
/// identity provider is one it has usually closed, and a POST sent on it as
/// the close lands fails and is not retried, since a POST is not idempotent.
pub(crate) fn guarded_token_client(egress: Egress) -> Result<reqwest::Client, reqwest::Error> {
    static SLOTS: ClientSlots = [const { Cached::new() }; Surface::ALL.len() + 1];
    SLOTS[egress_slot(egress)].get_or_try_build(egress, || token_client_builder(guard_only(egress)).build())
}

/// A token endpoint's client over `guard`: the request/response deadline, and a
/// connection per request, none kept idle. The pool setting comes last, so no
/// deadline helper can set it back.
fn token_client_builder(guard: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    with_deadlines(guard, false).pool_max_idle_per_host(0)
}

/// The same SSRF-guarded egress, with the deadline shape a long-lived SSE
/// stream needs (ceiling + idle bound instead of one short total timeout).
/// Used by the MCP notification listener and the legacy-SSE drain; a
/// request/response call MUST keep using [`guarded_upstream_client`] (or, for a
/// token endpoint, [`guarded_token_client`]), whose total timeout is the
/// correct bound there.
pub(crate) fn guarded_stream_client(egress: Egress) -> reqwest::Client {
    static SLOTS: ClientSlots = [const { Cached::new() }; Surface::ALL.len() + 1];
    cached(&SLOTS, egress, true)
}

/// Stamp the MCP transport headers on an outbound upstream request.
///
/// Three headers, each a client-side obligation this gateway owes as the MCP
/// *client* of its upstreams:
///
/// - `MCP-Protocol-Version` — REQUIRED of clients from `2025-06-18` onwards on
///   every request after `initialize`. `None` is passed only for the
///   `initialize` call itself, which by definition precedes negotiation.
/// - `Mcp-Method` / `Mcp-Name` — REQUIRED by `2026-07-28`, and inert to an
///   older upstream, which ignores unrecognised field names per RFC 9110.
///   They are rebuilt from the request we are actually sending, never relayed
///   from the client: virtualization has by now stripped the namespace prefix
///   off `params.name` and decoded `stsmcp://` URIs, so the caller's own
///   header would name something this body does not contain — which a modern
///   upstream MUST reject with `-32020`.
///
/// Sending the mirrored headers cannot be mistaken for speaking the modern
/// era: a dual-era server selects its era from the version header and the
/// modern `_meta` envelope, and this request carries a legacy version and no
/// such envelope.
fn stamp_outbound_mcp_headers(
    mut builder: reqwest::RequestBuilder,
    request: &JsonRpcRequest,
    protocol_version: Option<&str>,
) -> reqwest::RequestBuilder {
    if let Some(version) = protocol_version.filter(|v| !v.is_empty()) {
        builder = builder.header("MCP-Protocol-Version", version);
    }
    for (name, value) in crate::mcp::modern::outbound_transport_headers(request) {
        builder = builder.header(name, value);
    }
    builder
}

/// One round-trip JSON-RPC call carrying the upstream's resolved headers.
///
/// The caller resolves `upstream_auth` (declared inputs, and a per-user
/// OAuth token refreshed if needed); this function only stamps the headers
/// and forwards the body.
///
/// Streamable HTTP only. Legacy SSE upstreams are dispatched through
/// `legacy_sse::LegacySseSessionMap` in [`super::handler::call_cached`];
/// this entry remains transport-checked so an accidental config-drift call
/// fails loudly rather than silently going wrong.
pub async fn call_with_auth(
    upstream: &McpUpstreamServer,
    upstream_auth: &UpstreamAuth,
    request: &JsonRpcRequest,
    mcp_session_id: Option<&str>,
    protocol_version: Option<&str>,
) -> Result<(JsonRpcResponse, Option<String>), UpstreamError> {
    if !matches!(
        upstream.transport,
        streamscope_core::config::mcp::McpTransport::StreamableHttp
    ) {
        return Err(UpstreamError::TransportUnsupported(
            "legacy SSE must be dispatched through LegacySseSessionMap",
        ));
    }

    // Fast-fail on an IP-literal internal `upstream_url`; the guarded client
    // additionally pins the resolved IP at DNS time (closing DNS-rebinding) and
    // re-vets redirect hops, so a hostname that resolves internal is refused at
    // connect rather than receiving the (operator- or user-owned) credentials.
    if let Err(e) = streamscope_mcp_auth::ssrf::check_url_for(
        &upstream.upstream_url,
        MCP_EGRESS,
    ) {
        return Err(UpstreamError::SsrfRefused(e.to_string()));
    }
    let client = guarded_upstream_client(MCP_EGRESS);

    let body = serde_json::to_vec(request)?;
    let mut builder = client
        .post(&upstream.upstream_url)
        .header("Content-Type", "application/json")
        // The MCP Streamable HTTP spec mandates Accept: application/json,
        // text/event-stream so the server can choose either shape.
        .header("Accept", "application/json, text/event-stream")
        .timeout(Duration::from_millis(upstream.request_timeout_ms.max(1) as u64))
        .body(body);
    builder = stamp_outbound_mcp_headers(builder, request, protocol_version);
    if let Some(sid) = mcp_session_id {
        builder = builder.header("Mcp-Session-Id", sid);
    }
    builder = upstream_auth.apply(builder);

    let resp = builder.send().await?;
    let status = resp.status();
    let response_session_id = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if !status.is_success() {
        let raw_bytes = read_capped_response(resp, MCP_MAX_RESPONSE_BYTES)
            .await
            .unwrap_or_default();
        let raw = String::from_utf8_lossy(&raw_bytes);
        let redacted = redact_upstream_body(&raw, upstream_auth);
        return Err(UpstreamError::Http {
            status: status.as_u16(),
            body: redacted,
            jsonrpc_code: jsonrpc_error_code(&raw_bytes),
            required_capabilities: jsonrpc_required_capabilities(&raw_bytes),
        });
    }

    let bytes = read_capped_response(resp, MCP_MAX_RESPONSE_BYTES).await?;
    if bytes.is_empty() {
        return Err(UpstreamError::EmptyBody);
    }

    let parsed = if content_type.starts_with("text/event-stream") {
        match parse_sse_outcome(&bytes) {
            SseOutcome::Response(payload) => serde_json::from_str::<JsonRpcResponse>(&payload)?,
            SseOutcome::ServerRequest(v) => {
                return Err(UpstreamError::ServerInitiatedRequest(v));
            }
            SseOutcome::Nothing => return Err(UpstreamError::BadSse),
        }
    } else {
        serde_json::from_slice::<JsonRpcResponse>(&bytes)?
    };

    Ok((parsed, response_session_id))
}

/// Like [`call_with_auth`] but defers the body read so an
/// `text/event-stream` response can be streamed verbatim to the downstream
/// client without buffering the whole stream in memory.
///
/// Returns either:
/// - [`UpstreamReply::Single`] when the upstream replied with a one-shot
///   JSON body (the non-streaming flow — every method other than `tools/call`).
/// - [`UpstreamReply::Streaming`] when the upstream replied with SSE — the
///   handler attaches the [`reqwest::Response`] to an Axum streaming body,
///   wires the multiplex bridge, and returns it to the client.
pub async fn call_with_auth_for_streaming(
    upstream: &McpUpstreamServer,
    upstream_auth: &UpstreamAuth,
    request: &JsonRpcRequest,
    mcp_session_id: Option<&str>,
    protocol_version: Option<&str>,
) -> Result<UpstreamReply, UpstreamError> {
    if !matches!(
        upstream.transport,
        streamscope_core::config::mcp::McpTransport::StreamableHttp
    ) {
        return Err(UpstreamError::TransportUnsupported(
            "legacy SSE must be dispatched through LegacySseSessionMap",
        ));
    }
    if let Err(e) = streamscope_mcp_auth::ssrf::check_url_for(
        &upstream.upstream_url,
        MCP_EGRESS,
    ) {
        return Err(UpstreamError::SsrfRefused(e.to_string()));
    }
    let client = guarded_upstream_client(MCP_EGRESS);

    let body = serde_json::to_vec(request)?;
    let mut builder = client
        .post(&upstream.upstream_url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .timeout(Duration::from_millis(upstream.request_timeout_ms.max(1) as u64))
        .body(body);
    builder = stamp_outbound_mcp_headers(builder, request, protocol_version);
    if let Some(sid) = mcp_session_id {
        builder = builder.header("Mcp-Session-Id", sid);
    }
    builder = upstream_auth.apply(builder);

    let resp = builder.send().await?;
    let status = resp.status();
    let response_session_id = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if !status.is_success() {
        let raw_bytes = read_capped_response(resp, MCP_MAX_RESPONSE_BYTES)
            .await
            .unwrap_or_default();
        let raw = String::from_utf8_lossy(&raw_bytes);
        let redacted = redact_upstream_body(&raw, upstream_auth);
        return Err(UpstreamError::Http {
            status: status.as_u16(),
            body: redacted,
            jsonrpc_code: jsonrpc_error_code(&raw_bytes),
            required_capabilities: jsonrpc_required_capabilities(&raw_bytes),
        });
    }

    if content_type.starts_with("text/event-stream") {
        return Ok(UpstreamReply::Streaming(resp, response_session_id));
    }

    let bytes = read_capped_response(resp, MCP_MAX_RESPONSE_BYTES).await?;
    if bytes.is_empty() {
        return Err(UpstreamError::EmptyBody);
    }
    let parsed: JsonRpcResponse = serde_json::from_slice(&bytes)?;
    Ok(UpstreamReply::Single(parsed, response_session_id))
}

/// Fire-and-forget POST used to forward a client's JSON-RPC
/// **response** (the agent's reply to a server-initiated `sampling` /
/// `elicitation`) back to the upstream that originated the request. Returns
/// the upstream's HTTP status code so the audit row records what happened.
///
/// The body is the raw `JsonRpcResponse` shape the client already sent on
/// the wire — the proxy is a transparent forwarder for the response payload.
pub async fn forward_client_response(
    upstream_url: &str,
    upstream_auth: &UpstreamAuth,
    body: &serde_json::Value,
    mcp_session_id: &str,
    protocol_version: Option<&str>,
    request_timeout_ms: i32,
) -> Result<u16, UpstreamError> {
    if let Err(e) =
        streamscope_mcp_auth::ssrf::check_url_for(upstream_url, MCP_EGRESS)
    {
        return Err(UpstreamError::SsrfRefused(e.to_string()));
    }
    let client = guarded_upstream_client(MCP_EGRESS);
    let serialized = serde_json::to_vec(body)?;
    let mut builder = client
        .post(upstream_url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .timeout(Duration::from_millis(request_timeout_ms.max(1) as u64))
        .body(serialized);
    // A server that opened no session is named none, not an empty one.
    if !mcp_session_id.is_empty() {
        builder = builder.header("Mcp-Session-Id", mcp_session_id);
    }
    // Due on every message after `initialize`, not on requests alone.
    if let Some(version) = protocol_version.filter(|v| !v.is_empty()) {
        builder = builder.header("MCP-Protocol-Version", version);
    }
    builder = upstream_auth.apply(builder);
    let resp = builder.send().await?;
    let status = resp.status();
    if !status.is_success() && status.as_u16() != 202 {
        // The upstream MAY return 4xx if the original request id is unknown
        // or already answered; capture the body so the audit row preserves it.
        let raw_bytes = read_capped_response(resp, MCP_MAX_RESPONSE_BYTES)
            .await
            .unwrap_or_default();
        let raw = String::from_utf8_lossy(&raw_bytes);
        let redacted = redact_upstream_body(&raw, upstream_auth);
        return Err(UpstreamError::Http {
            status: status.as_u16(),
            body: redacted,
            jsonrpc_code: jsonrpc_error_code(&raw_bytes),
            required_capabilities: jsonrpc_required_capabilities(&raw_bytes),
        });
    }
    Ok(status.as_u16())
}

/// What a one-shot read of a Streamable-HTTP SSE body actually found.
pub enum SseOutcome {
    /// The JSON-RPC response to the request we sent.
    Response(String),
    /// The upstream asked the *client* something instead of answering — a
    /// `sampling/createMessage`, `elicitation/create` or `roots/list`. It is
    /// now waiting on a reply that this one-shot code path cannot give it.
    ServerRequest(serde_json::Value),
    /// Nothing usable: no `data:` payload, or only notifications.
    Nothing,
}

/// Pull the JSON-RPC response out of a Streamable-HTTP SSE body.
///
/// **The response is not simply the last event.** An MCP server may interleave
/// `notifications/progress` and `notifications/message` with the result, and
/// nothing requires the result to come last — an upstream that emits its
/// result and then one more log line would otherwise have that log line
/// returned to the caller as the response, silently, with the real answer
/// discarded. So the scan selects the last payload that is *shaped* like a
/// JSON-RPC response: an `id`, and no `method`.
///
/// A server-initiated request is reported separately rather than folded into
/// `Nothing`, because the two need different answers: one is a broken
/// upstream, the other is an upstream politely waiting for input on a stream
/// this code path has already consumed.
fn parse_sse_outcome(bytes: &[u8]) -> SseOutcome {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return SseOutcome::Nothing;
    };
    let mut payloads: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    for raw_line in text.lines() {
        if raw_line.is_empty() {
            if let Some(payload) = current.take() {
                payloads.push(payload);
            }
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("data:") {
            let trimmed = rest.trim_start_matches(' ');
            if trimmed.starts_with('[') && trimmed.contains("DONE") {
                continue;
            }
            current = Some(trimmed.to_string());
        }
    }
    if let Some(payload) = current {
        payloads.push(payload);
    }

    let mut server_request: Option<serde_json::Value> = None;
    for payload in payloads.iter().rev() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(payload) else {
            continue;
        };
        let has_method = value.get("method").is_some();
        let has_id = value.get("id").is_some();
        if !has_method && has_id {
            return SseOutcome::Response(payload.clone());
        }
        // A server-initiated *request* (method + id). A notification has a
        // method and no id and is simply skipped.
        if has_method && has_id && server_request.is_none() {
            server_request = Some(value);
        }
    }
    match server_request {
        Some(v) => SseOutcome::ServerRequest(v),
        None => SseOutcome::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_failed_connection_is_told_without_the_servers_url() {
        // Port 9 of this machine: nothing listens there.
        let failed = reqwest::Client::new().get("http://127.0.0.1:9/mcp?api_key=s3cret").send().await.unwrap_err();
        assert!(failed.to_string().contains("s3cret"), "the control: {failed}");
        let told = UpstreamError::from(failed);
        assert!(!format!("{told} {told:?}").contains("s3cret"), "{told:?}");
        assert!(matches!(told, UpstreamError::Transport(e) if e.is_connect()));
    }

    /// Counted as it is read, at four times its size: a server cannot make the
    /// gateway keep an answer programs have no memory for.
    #[tokio::test]
    async fn a_program_s_answer_is_read_only_into_memory_programs_have() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n").await;
                let _ = sock.write_all(&[b'x'; 65536]).await;
            }
        });
        let read = || async {
            let resp = reqwest::Client::new().get(&url).send().await.unwrap();
            read_capped_response(resp, MCP_MAX_RESPONSE_BYTES).await.map(|b| b.len())
        };
        use super::super::run_code::with_room;
        assert!(matches!(with_room(4 * 65536, read()).await, Ok(65536)));
        assert!(matches!(with_room(4 * 65536 - 1024, read()).await, Err(UpstreamError::NoMemoryForPrograms)));
        assert!(matches!(read().await, Ok(65536)), "a direct call's is not counted");
        server.abort();
    }

    /// A server that answers one request per connection and closes the
    /// connection when a second request arrives on it: an idle keep-alive the
    /// server closes just as the client reuses it.
    async fn one_request_per_connection() -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if sock.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{}";
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.flush().await;
                    let _ = sock.read(&mut buf).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}/token"), task)
    }

    /// A refresh never rides a pooled connection the identity provider may
    /// have closed. The pooled request/response shape on the same server is
    /// the positive control: it does reuse the connection, and its second POST
    /// fails. Built without the egress guard, whose lists are process-wide
    /// and replaced by other tests' config snapshots.
    #[tokio::test]
    async fn a_token_refresh_never_reuses_a_connection_the_endpoint_may_have_closed() {
        let (url, server) = one_request_per_connection().await;

        let token = token_client_builder(reqwest::Client::builder().no_proxy()).build().unwrap();
        for attempt in 1..=3 {
            let resp = token.post(&url).body("grant_type=refresh_token").send().await;
            assert_eq!(resp.map(|r| r.status().as_u16()).ok(), Some(200), "refresh {attempt}");
        }

        let pooled = with_deadlines(reqwest::Client::builder().no_proxy(), false).build().unwrap();
        assert!(pooled.post(&url).send().await.is_ok());
        assert!(pooled.post(&url).send().await.is_err(), "the pooled client reuses the connection the server closes");
        server.abort();
    }

    /// Calls made at once keep their connections for the next ones.
    #[tokio::test]
    async fn calls_at_once_reuse_their_connections() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const AT_ONCE: usize = 40;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // Answers a round only once all its calls are in, so each has a connection of its own.
        let round = std::sync::Arc::new(tokio::sync::Barrier::new(AT_ONCE));
        let server = tokio::spawn({
            let opened = opened.clone();
            async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    opened.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let round = round.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while socket.read(&mut buf).await.is_ok_and(|n| n > 0) {
                            round.wait().await;
                            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
                        }
                    });
                }
            }
        });
        let client = with_deadlines(reqwest::Client::builder().no_proxy(), false).build().unwrap();
        for _ in 0..2 {
            let calls = (0..AT_ONCE).map(|_| async {
                let answer = client.get(&url).send().await.unwrap();
                streamscope_core::http_body::read_body_capped(answer, 64).await.unwrap()
            });
            assert!(futures::future::join_all(calls).await.iter().all(|body| body[..] == *b"ok"));
            // A connection goes back to the pool just after its answer is read.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        let opened = opened.load(std::sync::atomic::Ordering::Relaxed);
        assert!((AT_ONCE..AT_ONCE + 10).contains(&opened), "{opened} connections for two rounds of {AT_ONCE} calls");
        server.abort();
    }

    fn response_of(bytes: &[u8]) -> Option<String> {
        match parse_sse_outcome(bytes) {
            SseOutcome::Response(p) => Some(p),
            _ => None,
        }
    }

    #[test]
    fn parse_sse_returns_the_response_event() {
        let raw = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        assert_eq!(
            response_of(raw).unwrap(),
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#
        );
    }

    #[test]
    fn parse_sse_skips_done_marker() {
        let raw = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1}\n\ndata: [DONE]\n\n";
        assert!(response_of(raw).unwrap().contains("\"id\":1"));
    }

    #[test]
    fn parse_sse_returns_nothing_when_empty() {
        assert!(response_of(b"").is_none());
    }

    /// Nothing requires the result to be the LAST event: an upstream may emit
    /// its response and then one more log line. Taking the last payload would
    /// hand that notification back as the response and discard the real
    /// answer — silently, since a notification deserializes into
    /// `JsonRpcResponse` with both `result` and `error` absent.
    #[test]
    fn parse_sse_ignores_notifications_that_trail_the_response() {
        let raw = concat!(
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[]}}\n\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"info\"}}\n\n"
        )
        .as_bytes();
        let payload = response_of(raw).expect("the response must survive a trailing notification");
        assert!(payload.contains("\"id\":7"));
        assert!(payload.contains("content"));
    }

    /// A stream carrying only notifications has no response in it. Reporting
    /// `Nothing` is what turns that into a real error rather than a
    /// successful-looking reply with no result and no error.
    #[test]
    fn parse_sse_reports_nothing_when_only_notifications_arrived() {
        let raw = b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n\n";
        assert!(matches!(parse_sse_outcome(raw), SseOutcome::Nothing));
    }

    /// An upstream that asks the client for input is not a broken upstream,
    /// and must be distinguishable from one: a modern client can be handed
    /// the question, a legacy one gets an honest error.
    #[test]
    fn parse_sse_separates_a_server_initiated_request_from_a_broken_stream() {
        let raw = concat!(
            "data: {\"jsonrpc\":\"2.0\",\"id\":\"e1\",\"method\":\"elicitation/create\",",
            "\"params\":{\"mode\":\"form\",\"message\":\"who?\"}}\n\n"
        )
        .as_bytes();
        match parse_sse_outcome(raw) {
            SseOutcome::ServerRequest(v) => {
                assert_eq!(v["method"], "elicitation/create");
                assert_eq!(v["id"], "e1");
            }
            _ => panic!("a server-initiated request must not read as a broken stream"),
        }
    }

    /// ...but a response present alongside one still wins: the upstream
    /// answered, and the question was incidental.
    #[test]
    fn parse_sse_prefers_a_response_over_a_server_request() {
        let raw = concat!(
            "data: {\"jsonrpc\":\"2.0\",\"id\":\"e1\",\"method\":\"elicitation/create\",\"params\":{}}\n\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{}}\n\n"
        )
        .as_bytes();
        assert!(response_of(raw).unwrap().contains("\"id\":9"));
    }

    #[test]
    fn redact_strips_known_bearer() {
        let body = r#"{"error":"invalid_token","detail":"saw Bearer ghp_secrettoken123 reject"}"#;
        let auth = UpstreamAuth::bearer("ghp_secrettoken123").unwrap();
        let out = redact_upstream_body(body, &auth);
        assert!(!out.contains("ghp_secrettoken123"));
        assert!(out.contains("<REDACTED>"));
    }

    /// Every secret the request carried is stripped where the body echoes it
    /// as a token, not only after `Bearer ` — a short one included.
    #[test]
    fn redact_strips_every_secret_however_short() {
        for secret in ["k1", "pin-123", "a-much-longer-shared-token"] {
            let auth = UpstreamAuth::bearer(secret).unwrap();
            let out = redact_upstream_body(&format!("token={secret} refused"), &auth);
            assert_eq!(out, "token=<REDACTED> refused", "{secret}");
        }
    }

    /// A key replaced while a call runs: the upstream saw both.
    #[test]
    fn redact_strips_the_secret_sent_before_too() {
        let [before, now] = ["key-before", "key-now-it-is"].map(|key| UpstreamAuth::bearer(key).unwrap());
        let now = now.redacting_also(&before);
        let out = redact_upstream_body("key-before expired, key-now-it-is has no access", &now);
        assert_eq!(out, "<REDACTED> expired, <REDACTED> has no access");
        assert_eq!(now.headers().len(), 1, "the one before is sent no more");
        let [before, now] = ["service-key-2026", "service-key"].map(|key| UpstreamAuth::bearer(key).unwrap());
        assert_eq!(redact_upstream_body("service-key-2026 expired", &now.redacting_also(&before)), "<REDACTED> expired");
    }

    /// From eight characters a secret is redacted wherever it appears, inside
    /// a word too; at seven, only where it stands alone.
    #[test]
    fn a_secret_is_redacted_inside_a_word_from_eight_characters() {
        assert_eq!(SECRET_REDACTED_ANYWHERE_CHARS, 8);
        assert_eq!(redact_secret("xabcdefghx", "abcdefgh"), "x<REDACTED>x");
        assert_eq!(redact_secret("xabcdefgx", "abcdefg"), "xabcdefgx");
        assert_eq!(redact_secret("x abcdefg x", "abcdefg"), "x <REDACTED> x");
        // Characters, not bytes: seven two-byte characters are short.
        assert_eq!(redact_secret("xéééééééx", "ééééééé"), "xéééééééx");
        assert_eq!(redact_secret("xééééééééx", "éééééééé"), "x<REDACTED>x");
    }

    /// A short secret inside a word is kept — every neighbour that continues
    /// a word on either side — and redacted where it stands as a token: a
    /// JSON string value, after `=`, at either end of the body.
    #[test]
    fn a_short_secret_is_redacted_only_as_a_whole_token() {
        for kept in ["true1", "1true", "xtruex"] {
            assert_eq!(redact_secret(kept, "true"), kept, "{kept}");
        }
        assert_eq!(redact_secret("xKx", "K"), "xKx");
        // A `.` is not part of a word: a secret ending a sentence is redacted.
        assert_eq!(redact_secret("invalid key pin-123.", "pin-123"), "invalid key <REDACTED>.");
        assert_eq!(redact_secret("v.true", "true"), "v.<REDACTED>");
        // Punctuation is not part of a word either.
        assert_eq!(redact_secret("pin-482913 rejected", "482913"), "pin-<REDACTED> rejected");
        assert_eq!(redact_secret("code_482913", "482913"), "code_<REDACTED>");
        assert_eq!(redact_secret(r#"{"flag":"true"}"#, "true"), r#"{"flag":"<REDACTED>"}"#);
        assert_eq!(redact_secret("key=k1&b=2", "k1"), "key=<REDACTED>&b=2");
        assert_eq!(redact_secret("k1", "k1"), "<REDACTED>");
        assert_eq!(redact_secret("k1 refused", "k1"), "<REDACTED> refused");
        assert_eq!(redact_secret("refused k1", "k1"), "refused <REDACTED>");
        assert_eq!(redact_secret("k1k1 k1", "k1"), "k1k1 <REDACTED>");
        assert_eq!(redact_secret("nothing here", ""), "nothing here");
    }

    /// The match is literal: a secret holding characters a pattern language
    /// would read is found as written and nowhere else.
    #[test]
    fn a_secret_with_special_characters_is_matched_literally() {
        assert_eq!(redact_secret("a=a.b* x", "a.b*"), "a=<REDACTED> x");
        assert_eq!(redact_secret("aXbb x", "a.b*"), "aXbb x");
        let long = r"p@ss.w*rd(+)?[x]$^\1";
        assert_eq!(redact_secret(&format!("pw:{long}!"), long), "pw:<REDACTED>!");
        // A short secret ending in a separator still stands alone after `=`.
        assert_eq!(redact_secret("t=x=x y", "x=x"), "t=<REDACTED> y");
    }

    /// Through the body redaction: a one-character secret is redacted where it
    /// stands alone and nowhere else in the body.
    #[test]
    fn a_one_character_secret_does_not_blank_the_body() {
        let auth = UpstreamAuth::bearer("e").unwrap();
        let out = redact_upstream_body(r#"{"error":"invalid key","key":"e"}"#, &auth);
        assert_eq!(out, r#"{"error":"invalid key","key":"<REDACTED>"}"#);
    }

    #[test]
    fn redact_strips_generic_bearer_pattern() {
        let body = "401: bearer xyz123abc rejected by IdP";
        let out = redact_upstream_body(body, &UpstreamAuth::none());
        assert!(!out.contains("xyz123abc"));
        assert!(out.contains("<REDACTED>"));
    }

    #[test]
    fn redact_caps_long_bodies() {
        let body = "x".repeat(5000);
        let out = redact_upstream_body(&body, &UpstreamAuth::none());
        // Bound includes the truncation marker; the prefix is the cap.
        assert!(out.starts_with(&"x".repeat(UPSTREAM_BODY_CAP)));
        assert!(out.ends_with("…[truncated]"));
    }

    #[test]
    fn redact_short_body_passes_through() {
        let out = redact_upstream_body("not found", &UpstreamAuth::none());
        assert_eq!(out, "not found");
    }

    #[test]
    fn redact_handles_utf8_boundary_at_cap() {
        let mut body = "a".repeat(UPSTREAM_BODY_CAP - 1);
        body.push('é'); // 2-byte char straddling the cap when truncating
        body.push_str("xxxx");
        let out = redact_upstream_body(&body, &UpstreamAuth::none());
        // Should not panic; truncation must respect char boundaries.
        assert!(out.ends_with("…[truncated]"));
    }

    /// § Client Capability Constraints defines `requiredCapabilities` as a
    /// `ClientCapabilities` — an object keyed by the missing capability. An
    /// upstream answering with an array of names is not producing the shape a
    /// client reads, and relaying it would put the gateway's name on that
    /// mistake, so only an object is captured.
    #[test]
    fn only_an_object_is_taken_as_required_capabilities() {
        let object = br#"{"error":{"code":-32021,"data":{"requiredCapabilities":{"sampling":{}}}}}"#;
        assert_eq!(
            jsonrpc_required_capabilities(object),
            Some(serde_json::json!({ "sampling": {} }))
        );

        for rejected in [
            // The array the spec text explicitly calls out as wrong.
            &br#"{"error":{"code":-32021,"data":{"requiredCapabilities":["sampling"]}}}"#[..],
            // Named nothing at all.
            &br#"{"error":{"code":-32021,"data":{"detail":"nope"}}}"#[..],
            // No `data`, no `error`, not JSON.
            &br#"{"error":{"code":-32021}}"#[..],
            &br#"{"result":{}}"#[..],
            &b"<html>gateway timeout</html>"[..],
        ] {
            assert_eq!(
                jsonrpc_required_capabilities(rejected),
                None,
                "{}",
                String::from_utf8_lossy(rejected)
            );
        }
    }
}
