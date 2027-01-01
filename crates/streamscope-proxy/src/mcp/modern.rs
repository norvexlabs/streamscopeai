//! MCP 2026-07-28 — the stateless, per-request-metadata ("modern") era.
//!
//! Revisions `2025-03-26` … `2025-11-25` (the *legacy* era) open with an
//! `initialize` handshake and carry the negotiated version, the client's
//! identity, and its capabilities as connection state. `2026-07-28` deletes
//! all of that: there is no handshake, no `Mcp-Session-Id`, no GET stream, and
//! every request restates its own version, identity and capabilities in
//! `params._meta`.
//!
//! This module is the era's pure logic — validation, translation, and result
//! shaping. It holds no I/O and no gateway state so every rule below is
//! unit-testable on its own; [`super::handler`] wires it into the transport.
//!
//! Three invariants to preserve when editing:
//!
//! 1. **The era is decided once, from the version, and never re-derived.**
//!    A request is modern iff its resolved protocol version is in
//!    [`MODERN_PROTOCOL_VERSIONS`]. Sniffing for the *shape* of a request
//!    (does it carry `_meta`? does it look stateless?) reintroduces exactly
//!    the ambiguity the version field exists to remove.
//! 2. **Header and body must agree before either is trusted.** The transport
//!    mirrors body fields into headers so intermediaries can route without
//!    parsing; an intermediary routing on the header while we execute on the
//!    body is the vulnerability [`validate_transport_headers`] closes.
//! 3. **Nothing crosses the era boundary unconverted.** A legacy upstream's
//!    result is not a modern result until [`stamp_result`] has run, and a
//!    modern client's request is not a legacy request until
//!    [`downgrade_request_params`] has run.

use std::collections::BTreeMap;

use axum::http::HeaderMap;
use base64::Engine;
use serde_json::{Map, Value, json};
use streamscope_core::ids::UpstreamId;

use super::jsonrpc::{INVALID_PARAMS, JsonRpcRequest, METHOD_NOT_FOUND};

// ── Protocol versions ────────────────────────────────────────────────────

/// The modern revision this gateway implements.
pub const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";

/// Every modern revision we serve. A future modern revision is added here
/// *and* to `MCP_SUPPORTED_PROTOCOL_VERSIONS`; membership of this set is the
/// only thing that decides a request's era.
pub const MODERN_PROTOCOL_VERSIONS: &[&str] = &[MODERN_PROTOCOL_VERSION];

/// True when `version` names a modern (stateless, per-request-`_meta`)
/// revision.
pub fn is_modern(version: &str) -> bool {
    MODERN_PROTOCOL_VERSIONS.contains(&version)
}

// ── Reserved `_meta` keys (MCP 2026-07-28 § General fields / `_meta`) ────

pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
pub const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
pub const META_SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";

/// The `_meta` keys the modern era defines for *requests*. These are the
/// gateway's own protocol envelope and are stripped before a request is
/// forwarded to a legacy upstream, which would not understand them.
///
/// `progressToken` and the OpenTelemetry trio (`traceparent`, `tracestate`,
/// `baggage`) are deliberately NOT in this list: both predate the era split
/// and mean the same thing to a legacy upstream, so stripping them would lose
/// progress reporting and break distributed traces across the gateway.
const MODERN_REQUEST_META_KEYS: &[&str] = &[
    META_PROTOCOL_VERSION,
    META_CLIENT_INFO,
    META_CLIENT_CAPABILITIES,
    META_LOG_LEVEL,
];

// ── Error codes (MCP 2026-07-28 § Error Codes) ───────────────────────────
//
// `-32020`..=`-32099` is reserved for the specification. We MUST NOT emit a
// code from that sub-range the spec has not defined, so these three are the
// only members of it this gateway may ever send.

/// HTTP headers disagree with the request body, or a required header is
/// missing or malformed. Always paired with HTTP 400.
pub const HEADER_MISMATCH: i32 = -32020;

/// Processing the request needs a client capability the request did not
/// declare. `data.requiredCapabilities` names it. Always paired with HTTP 400.
pub const MISSING_REQUIRED_CLIENT_CAPABILITY: i32 = -32021;

/// The requested protocol version is one we do not serve.
/// `data.supported` lists what we do. Always paired with HTTP 400.
pub const UNSUPPORTED_PROTOCOL_VERSION: i32 = -32022;

/// Resource-not-found as spelled by revisions up to `2025-11-25`. A modern
/// response MUST NOT carry it (the spec reassigned the condition to
/// `-32602`), but a legacy *upstream* still emits it, so
/// [`modernize_error_code`] translates it on the way out.
pub const LEGACY_RESOURCE_NOT_FOUND: i32 = -32002;

// ── Era ──────────────────────────────────────────────────────────────────

/// Which protocol era a single request belongs to.
///
/// The gateway is dual-era: it serves legacy clients on the `initialize`
/// handshake and modern clients statelessly, on the same mount, and decides
/// per request rather than per connection — which is the only thing that can
/// work once connections stop being sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolEra {
    /// `2025-03-26` … `2025-11-25`. Sessions, `initialize`, GET stream.
    Legacy(String),
    /// `2026-07-28` and later. Stateless, per-request `_meta`.
    Modern(String),
}

impl ProtocolEra {
    pub fn version(&self) -> &str {
        match self {
            ProtocolEra::Legacy(v) | ProtocolEra::Modern(v) => v,
        }
    }

    pub fn is_modern(&self) -> bool {
        matches!(self, ProtocolEra::Modern(_))
    }
}

// ── Errors ───────────────────────────────────────────────────────────────

/// A modern-era protocol rejection, carrying everything the transport needs
/// to render it: the HTTP status the spec mandates, the JSON-RPC code, a
/// human-readable message, and the typed `data` payload the client reads.
#[derive(Debug, Clone)]
pub struct ModernError {
    pub status: axum::http::StatusCode,
    pub code: i32,
    pub message: String,
    pub data: Option<Value>,
}

/// The JSON-RPC error a modern refusal is rendered as — code, message and
/// `data`. The one conversion every site uses, so a typed payload (a
/// `-32021`'s `requiredCapabilities`) cannot be dropped by a site building the
/// error from its code and message alone. The HTTP status is not part of it:
/// the site sending the error decides that.
impl From<ModernError> for super::jsonrpc::JsonRpcError {
    fn from(err: ModernError) -> Self {
        Self { code: err.code, message: err.message, data: err.data }
    }
}

impl ModernError {
    /// `-32020`. Every header-validation failure is a 400 per
    /// § Server Validation.
    pub fn header_mismatch(message: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: HEADER_MISMATCH,
            message: message.into(),
            data: None,
        }
    }

    /// `-32022` with the `supported` / `requested` pair the client needs in
    /// order to retry at a version we both speak.
    pub fn unsupported_version(requested: &str, supported: &[&str]) -> Self {
        Self {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: UNSUPPORTED_PROTOCOL_VERSION,
            message: "Unsupported protocol version".to_string(),
            data: Some(json!({ "supported": supported, "requested": requested })),
        }
    }

    /// `-32021`. `required` is a `ClientCapabilities` object naming what the
    /// request would have needed, e.g. `{"elicitation": {}}`.
    pub fn missing_client_capability(required: Value, message: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: MISSING_REQUIRED_CLIENT_CAPABILITY,
            message: message.into(),
            data: Some(json!({ "requiredCapabilities": required })),
        }
    }

    /// `-32602`. A required `_meta` field is absent or the wrong shape.
    /// § `_meta` mandates 400 for this, not the JSON-RPC-conventional 200.
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: INVALID_PARAMS,
            message: message.into(),
            data: None,
        }
    }

    /// `-32600` + HTTP 400. The message is a well-formed JSON-RPC envelope
    /// carrying something this era does not admit on the wire at all.
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: super::jsonrpc::INVALID_REQUEST,
            message: message.into(),
            data: None,
        }
    }

    /// `-32601` + HTTP 404. § Protocol Version Header is explicit that an
    /// unimplemented RPC is a 404 whose *body* distinguishes it from a legacy
    /// HTTP+SSE server's 404 — which is what a dual-era client probes for.
    pub fn method_not_found(message: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::NOT_FOUND,
            code: METHOD_NOT_FOUND,
            message: message.into(),
            data: None,
        }
    }
}

// ── Header value codec (§ Value Encoding) ────────────────────────────────

const B64_SENTINEL_PREFIX: &str = "=?base64?";
const B64_SENTINEL_SUFFIX: &str = "?=";
const B64_STD: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// True when `raw` may travel as a plain HTTP header value.
///
/// RFC 9110 admits visible ASCII (0x21-0x7E), space, and horizontal tab; the
/// MCP transport additionally excludes leading/trailing whitespace (a proxy
/// may strip it, silently changing the value) and any string shaped like the
/// Base64 sentinel (which would decode to something else on the far side).
fn is_plain_header_safe(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    if raw
        .chars()
        .any(|c| !(c == '\t' || c == ' ' || ('\u{21}'..='\u{7e}').contains(&c)))
    {
        return false;
    }
    let first = raw.as_bytes()[0];
    let last = raw.as_bytes()[raw.len() - 1];
    if matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t') {
        return false;
    }
    !looks_like_sentinel(raw)
}

/// True when `raw` has the exact `=?base64?…?=` shape. The markers are
/// case-sensitive and MUST appear literally, so this is a byte comparison and
/// never a case-insensitive one.
fn looks_like_sentinel(raw: &str) -> bool {
    raw.len() >= B64_SENTINEL_PREFIX.len() + B64_SENTINEL_SUFFIX.len()
        && raw.starts_with(B64_SENTINEL_PREFIX)
        && raw.ends_with(B64_SENTINEL_SUFFIX)
}

/// Render `raw` as an `Mcp-Name` / `Mcp-Param-*` header value.
///
/// Plain-safe values pass through untouched; everything else — non-ASCII,
/// control characters, padded whitespace, or a value that merely *looks* like
/// the sentinel — is wrapped as `=?base64?<base64(utf8)>?=`.
pub fn encode_header_value(raw: &str) -> String {
    if is_plain_header_safe(raw) {
        return raw.to_string();
    }
    format!(
        "{B64_SENTINEL_PREFIX}{}{B64_SENTINEL_SUFFIX}",
        B64_STD.encode(raw.as_bytes())
    )
}

/// Recover the logical value behind an `Mcp-Name` / `Mcp-Param-*` header.
///
/// The claim this makes, and the only one: a value produced by
/// [`encode_header_value`] decodes back to the identical string. It makes
/// **no** injectivity claim in the other direction — `abc` and
/// `=?base64?YWJj?=` are distinct wire forms of the same logical value, by
/// the transport's design — and it is deliberately **single-pass**: a decoded
/// value that happens to look like a sentinel again is the caller's data, not
/// another layer, so idempotence must never be asserted here.
pub fn decode_header_value(raw: &str) -> Result<String, ModernError> {
    if !looks_like_sentinel(raw) {
        return Ok(raw.to_string());
    }
    let inner = &raw[B64_SENTINEL_PREFIX.len()..raw.len() - B64_SENTINEL_SUFFIX.len()];
    let bytes = B64_STD.decode(inner).map_err(|_| {
        ModernError::header_mismatch("header value is not valid Base64 inside the =?base64?…?= sentinel")
    })?;
    String::from_utf8(bytes).map_err(|_| {
        ModernError::header_mismatch("header value did not Base64-decode to valid UTF-8")
    })
}

// ── Per-request metadata (§ `_meta`) ─────────────────────────────────────

/// The modern protocol envelope carried in `params._meta` on every request.
#[derive(Debug, Clone)]
pub struct RequestMeta {
    pub protocol_version: String,
    /// Self-reported and unverified. Display, logging and audit only — never
    /// a behavioural or security input, per § `_meta`.
    pub client_info: Option<Value>,
    /// Required, and possibly empty (`{}` = no optional capabilities). The
    /// gateway MUST NOT infer a capability from a previous request.
    pub client_capabilities: Value,
    /// When absent, the server MUST NOT emit `notifications/message` for this
    /// request. This replaced the `logging/setLevel` RPC.
    pub log_level: Option<String>,
}

impl RequestMeta {
    /// True when the client declared support for elicitation. Gates whether
    /// an `elicitation/create` may appear in an `InputRequiredResult`.
    pub fn supports_elicitation(&self) -> bool {
        self.client_capabilities.get("elicitation").is_some()
    }

    /// True when the client declared support for sampling.
    pub fn supports_sampling(&self) -> bool {
        self.client_capabilities.get("sampling").is_some()
    }

    /// True when the client declared support for listing roots.
    pub fn supports_roots(&self) -> bool {
        self.client_capabilities.get("roots").is_some()
    }

    /// A display label for the client, from the identity it self-reported.
    ///
    /// A modern client declares itself in `clientInfo`; `User-Agent` is a
    /// transport nicety an SDK need not send at all. Without this fallback an
    /// audit row for a modern caller would identify nobody.
    ///
    /// Self-reported and unverified, exactly like a `User-Agent` — for
    /// display and diagnosis, never for a security or routing decision.
    pub fn client_info_label(&self) -> Option<String> {
        let info = self.client_info.as_ref()?;
        let name = info.get("name").and_then(Value::as_str)?;
        Some(match info.get("version").and_then(Value::as_str) {
            Some(version) => format!("{name}/{version}"),
            None => name.to_string(),
        })
    }

    /// Whether the server may emit `notifications/message` for this request.
    ///
    /// § Logging: "If absent, the server MUST NOT send any
    /// `notifications/message` notifications for this request." The client
    /// opts in by naming a level; there is no `logging/setLevel` any more and
    /// therefore no connection-scoped default to inherit.
    pub fn wants_log_notifications(&self) -> bool {
        self.log_level.is_some()
    }

    /// Whether the capability an `InputRequest` of `method` would consume was
    /// declared. § MRTR server requirement 7 forbids asking for input the
    /// client cannot produce.
    pub fn supports_input_request(&self, method: &str) -> bool {
        match method {
            "elicitation/create" => self.supports_elicitation(),
            "sampling/createMessage" => self.supports_sampling(),
            "roots/list" => self.supports_roots(),
            // An input request we do not recognise is one we cannot promise
            // the client understands either. Fail closed.
            _ => false,
        }
    }
}

/// The `ClientCapabilities` object naming the capability an input request of
/// `method` consumes — one member of the `data.requiredCapabilities` payload
/// of a `-32021`. `None` for a method this gateway does not know: it names no
/// capability, so it is never answered with a `-32021`.
pub fn required_capability_for(method: &str) -> Option<Value> {
    match method {
        "elicitation/create" => Some(json!({ "elicitation": {} })),
        "sampling/createMessage" => Some(json!({ "sampling": {} })),
        "roots/list" => Some(json!({ "roots": {} })),
        _ => None,
    }
}

/// Whether the client can be asked every input request an upstream asked.
#[derive(Debug, Clone)]
pub enum InputCapabilityCheck {
    /// Every method asked names a capability the client declared.
    Declared,
    /// A method this gateway does not know. Checked before any capability:
    /// it is no capability refusal, and a `-32021` naming nothing would tell
    /// the client nothing it could add.
    Unknown(String),
    /// The `-32021` to answer: every KNOWN method asked whose capability the
    /// client did not declare, their capabilities merged into ONE
    /// `requiredCapabilities` (§ `_meta`: the data "lists the missing
    /// capabilities").
    Missing(ModernError),
}

/// Check the input requests an upstream asked against what the client
/// declared in `meta` (§ MRTR server requirement 7: never ask for input the
/// client cannot produce).
pub fn check_input_capabilities(meta: &RequestMeta, methods: &[String]) -> InputCapabilityCheck {
    if let Some(unknown) = methods.iter().find(|m| required_capability_for(m).is_none()) {
        return InputCapabilityCheck::Unknown(unknown.clone());
    }
    let missing: Vec<&str> = methods
        .iter()
        .map(String::as_str)
        .filter(|m| !meta.supports_input_request(m))
        .collect();
    if missing.is_empty() {
        return InputCapabilityCheck::Declared;
    }
    let mut required = Map::new();
    for method in &missing {
        if let Some(Value::Object(cap)) = required_capability_for(method) {
            required.extend(cap);
        }
    }
    InputCapabilityCheck::Missing(ModernError::missing_client_capability(
        Value::Object(required),
        format!(
            "the upstream requires {}, which this request did not declare support for",
            missing.join(", ")
        ),
    ))
}

/// Extract and validate the modern `_meta` envelope from a request's params.
///
/// Every field the spec marks required is checked here, because a server that
/// accepts a request missing one has no other moment to notice: there is no
/// handshake in which the omission would have surfaced.
pub fn extract_request_meta(params: Option<&Value>) -> Result<RequestMeta, ModernError> {
    let meta = params.and_then(|p| p.get("_meta")).ok_or_else(|| {
        ModernError::invalid_params(
            "params._meta is required on every request in protocol version 2026-07-28",
        )
    })?;
    let meta = meta.as_object().ok_or_else(|| {
        ModernError::invalid_params("params._meta must be an object")
    })?;

    let protocol_version = meta
        .get(META_PROTOCOL_VERSION)
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ModernError::invalid_params(format!(
                "params._meta['{META_PROTOCOL_VERSION}'] is required and must be a string"
            ))
        })?
        .to_string();

    // Required, and an object. An absent value is a malformed request rather
    // than "no capabilities": the distinction matters because the server MUST
    // NOT infer capabilities, so silently reading a missing field as `{}`
    // would turn a client bug into a capability the client never claimed.
    let client_capabilities = meta.get(META_CLIENT_CAPABILITIES).ok_or_else(|| {
        ModernError::invalid_params(format!(
            "params._meta['{META_CLIENT_CAPABILITIES}'] is required"
        ))
    })?;
    if !client_capabilities.is_object() {
        return Err(ModernError::invalid_params(format!(
            "params._meta['{META_CLIENT_CAPABILITIES}'] must be an object"
        )));
    }

    Ok(RequestMeta {
        protocol_version,
        client_info: meta.get(META_CLIENT_INFO).cloned(),
        client_capabilities: client_capabilities.clone(),
        log_level: meta
            .get(META_LOG_LEVEL)
            .and_then(|v| v.as_str())
            .map(str::to_string),
    })
}

// ── Transport header validation (§ Server Validation) ────────────────────

/// The value `Mcp-Name` mirrors for `method`, read out of the request body.
///
/// `None` means the method does not carry the header at all — the three
/// methods listed in § Standard Request Headers are the closed set that does.
pub fn mcp_name_source(method: &str, params: Option<&Value>) -> Option<String> {
    let field = match method {
        "tools/call" | "prompts/get" => "name",
        "resources/read" => "uri",
        _ => return None,
    };
    params
        .and_then(|p| p.get(field))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Validate that the mirrored HTTP headers agree with the request body.
///
/// This exists because the transport lets an intermediary route on the header
/// without parsing the body. If a load balancer can be made to read one tool
/// name while we execute another, the mirroring is a vulnerability rather
/// than an optimisation — so disagreement is a hard `400`, never a warning.
///
/// `Mcp-Param-*` headers are **not** validated here, deliberately. Binding one
/// to a body value requires the owning tool's `inputSchema` (`x-mcp-header`
/// annotations), which belongs to the upstream that defines the tool, not to
/// this gateway. § Server Behavior for Custom Headers gives intermediaries
/// exactly this carve-out: forward what you do not recognise. We still refuse
/// a structurally invalid one via [`validate_param_header_syntax`], because
/// forwarding a header with a smuggled control character is never correct.
pub fn validate_transport_headers(
    headers: &HeaderMap,
    request: &JsonRpcRequest,
) -> Result<(), ModernError> {
    let method_header = headers
        .get("mcp-method")
        .ok_or_else(|| ModernError::header_mismatch("Mcp-Method header is required"))?
        .to_str()
        .map_err(|_| ModernError::header_mismatch("Mcp-Method header is not valid ASCII"))?;
    if method_header != request.method {
        return Err(ModernError::header_mismatch(format!(
            "Mcp-Method header value '{method_header}' does not match body method '{}'",
            request.method
        )));
    }

    match mcp_name_source(&request.method, request.params.as_ref()) {
        Some(body_name) => {
            let raw = headers
                .get("mcp-name")
                .ok_or_else(|| {
                    ModernError::header_mismatch(format!(
                        "Mcp-Name header is required for {}",
                        request.method
                    ))
                })?
                .to_str()
                .map_err(|_| {
                    ModernError::header_mismatch("Mcp-Name header is not valid ASCII")
                })?;
            let decoded = decode_header_value(raw)?;
            if decoded != body_name {
                return Err(ModernError::header_mismatch(
                    "Mcp-Name header value does not match the corresponding body value",
                ));
            }
        }
        None => {
            // The method mirrors no name, so a header present anyway has
            // nothing in the body to be checked against. It is *ignored*
            // rather than refused: the spec defines a failure as a header
            // that disagrees with its body value, and a method with no such
            // value cannot produce one — refusing would reject a client the
            // spec permits. It is never relayed either, because the outbound
            // headers are rebuilt from the request we actually send (see
            // [`outbound_transport_headers`]), so an unvalidatable value
            // cannot reach the next hop through us.
            if headers.contains_key("mcp-name") {
                tracing::debug!(
                    method = %request.method,
                    "MCP: ignoring an Mcp-Name header on a method that mirrors no name"
                );
            }
        }
    }

    validate_param_header_syntax(headers)
}

/// Refuse an `Mcp-Param-*` header we cannot forward safely.
///
/// A header value that is neither plain-safe nor a well-formed sentinel
/// cannot have come from a conforming client, and forwarding it verbatim
/// would hand the next hop bytes we never validated.
fn validate_param_header_syntax(headers: &HeaderMap) -> Result<(), ModernError> {
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if !lower.starts_with("mcp-param-") {
            continue;
        }
        if lower.len() == "mcp-param-".len() {
            return Err(ModernError::header_mismatch(
                "Mcp-Param- header has an empty parameter name",
            ));
        }
        let raw = value.to_str().map_err(|_| {
            ModernError::header_mismatch(format!("{name} header is not valid ASCII"))
        })?;
        // A sentinel value must actually decode; a plain value must be
        // representable as one. Anything else is malformed.
        if looks_like_sentinel(raw) {
            decode_header_value(raw)?;
        } else if !is_plain_header_safe(raw) {
            return Err(ModernError::header_mismatch(format!(
                "{name} header value contains characters that are not valid in an HTTP field value"
            )));
        }
    }
    Ok(())
}

/// Restamp the mirrored headers for a request the gateway is forwarding to a
/// *modern* upstream, after virtualization has rewritten the body.
///
/// This is required rather than cosmetic: the gateway strips the namespace
/// prefix off `params.name` and decodes `stsmcp://` URIs before forwarding,
/// so relaying the client's original `Mcp-Name` would present the upstream
/// with a header that disagrees with the body we just sent it — which that
/// upstream MUST reject with `-32020`.
pub fn outbound_transport_headers(request: &JsonRpcRequest) -> Vec<(&'static str, String)> {
    let mut out = vec![("Mcp-Method", request.method.clone())];
    if let Some(name) = mcp_name_source(&request.method, request.params.as_ref()) {
        out.push(("Mcp-Name", encode_header_value(&name)));
    }
    out
}

// ── Method surface (§ changelog, major changes 2, 4, 5) ──────────────────

/// Methods the modern era deleted. Reaching one is a `404` + `-32601`, not a
/// silent pass-through to an upstream that might still answer it — answering
/// would let a client believe the gateway is legacy and resume building
/// connection state we do not keep.
pub fn is_removed_in_modern(method: &str) -> bool {
    matches!(
        method,
        "initialize"
            | "ping"
            | "logging/setLevel"
            | "resources/subscribe"
            | "resources/unsubscribe"
    )
}

/// Client-to-server notifications the modern era deleted. A notification POST
/// is answered with a status code and no body, so a removed one is a `400`
/// rather than a JSON-RPC error the client would never read.
pub fn is_removed_notification_in_modern(method: &str) -> bool {
    matches!(
        method,
        "notifications/initialized" | "notifications/roots/list_changed"
    )
}

/// Server-to-client notifications the modern era deleted, which a *legacy
/// upstream* may still emit onto a stream a modern client is reading.
///
/// `notifications/elicitation/complete` signalled that an out-of-band URL-mode
/// elicitation had finished. `2026-07-28` removed it along with the
/// `elicitationId` it carried, because under MRTR the client learns the
/// outcome by retrying the original request — there is nothing for a
/// server-initiated completion signal to correlate against. Forwarding one to
/// a modern client hands it a method its revision does not define, on a stream
/// where the spec is explicit about what may appear.
pub fn is_removed_server_notification_in_modern(method: &str) -> bool {
    matches!(method, "notifications/elicitation/complete")
}

/// `server/discover` — the one RPC every modern server MUST implement.
pub const METHOD_DISCOVER: &str = "server/discover";

/// `subscriptions/listen` — the long-lived notification stream that replaced
/// the GET endpoint and `resources/subscribe`.
pub const METHOD_SUBSCRIPTIONS_LISTEN: &str = "subscriptions/listen";

/// The notification that MUST open every `subscriptions/listen` stream.
pub const METHOD_SUBSCRIPTIONS_ACKNOWLEDGED: &str = "notifications/subscriptions/acknowledged";

// ── Result shaping (§ Responses, § CacheableResult) ──────────────────────

/// How long a client may treat a result as fresh, and who may share it.
#[derive(Debug, Clone, Copy)]
pub struct CacheHint {
    pub ttl_ms: u64,
    /// Always `"private"` for this gateway. A tool list is rendered per
    /// caller — workspace grants, route filters and per-user upstream OAuth
    /// all shape it — so a shared intermediary that reused one caller's copy
    /// for another would be serving them someone else's catalog. Never widen
    /// this to `"public"` without a mechanism that proves the response is
    /// caller-independent.
    pub scope: &'static str,
}

impl CacheHint {
    /// A result the client should re-fetch every time.
    pub fn stale() -> Self {
        Self { ttl_ms: 0, scope: "private" }
    }

    /// A result we would ourselves serve from cache for `ttl_ms`.
    pub fn fresh_for(ttl_ms: u64) -> Self {
        Self { ttl_ms, scope: "private" }
    }
}

/// Methods whose result is a `CacheableResult` and therefore MUST carry
/// `ttlMs` and `cacheScope`.
pub fn is_cacheable_result(method: &str) -> bool {
    matches!(
        method,
        "tools/list"
            | "prompts/list"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | METHOD_DISCOVER
    )
}

/// Bring a result produced for (or by) an upstream up to modern shape.
///
/// Adds the three things a modern result MUST or SHOULD carry and a legacy
/// one never does: `resultType`, the server identity in `_meta`, and — for a
/// cacheable method — the freshness hint.
///
/// **`resultType` is the one field an upstream's own answer keeps.** A modern
/// upstream saying `input_required` is making a statement about its own call
/// that the gateway must not overwrite with `complete`. Everything else is
/// the gateway's to state, and is overwritten even when the upstream supplied
/// it, because the client is not talking to that upstream:
///
/// - `_meta.serverInfo` must name the gateway. Relaying an upstream's
///   identity tells the client it reached a server it never addressed — and
///   on a multi-route virtual server, one arbitrary member of several.
/// - `ttlMs` / `cacheScope` govern the caching of *our* answer, which is
///   assembled from every route and narrowed by this caller's grants and tool
///   policy. An upstream's freshness claim is about its own unfiltered
///   catalog and cannot be inherited by ours.
pub fn stamp_result(
    result: &mut Value,
    method: &str,
    server_info: &Value,
    cache_hint: Option<CacheHint>,
) {
    let Some(obj) = result.as_object_mut() else {
        // MCP results are objects by construction. A non-object here is an
        // upstream that is not speaking MCP; leave it alone rather than
        // fabricate a shape around it, and let the caller's audit row carry
        // the anomaly.
        tracing::warn!(
            method = %method,
            "MCP modern: upstream result is not a JSON object; cannot stamp resultType"
        );
        return;
    };

    obj.entry("resultType")
        .or_insert_with(|| Value::String("complete".to_string()));

    if let Some(hint) = cache_hint {
        obj.insert("ttlMs".to_string(), json!(hint.ttl_ms));
        obj.insert(
            "cacheScope".to_string(),
            Value::String(hint.scope.to_string()),
        );
    }

    let meta = obj
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(meta_obj) = meta.as_object_mut() {
        meta_obj.insert(META_SERVER_INFO.to_string(), server_info.clone());
    }
}

/// Translate an error code produced under legacy rules into one a modern
/// client is allowed to receive.
///
/// Two distinct obligations meet here:
///
/// - `-32002` MUST NOT be emitted at all in this revision; the spec moved
///   resource-not-found onto `-32602`.
/// - `-32000`..=`-32019` is frozen, and a receiver "MUST NOT assume any
///   specific meaning" for a code in it. Our two gateway codes live there,
///   so to a modern client they are indistinguishable noise. Mapping them
///   onto the standard JSON-RPC code that carries the same meaning is
///   strictly more informative than passing them through.
///
/// The original code is preserved in `data` so the meaning is not lost for
/// operators reading an audit row or a client that wants the detail.
pub fn modernize_error_code(code: i32) -> Option<i32> {
    match code {
        LEGACY_RESOURCE_NOT_FOUND => Some(INVALID_PARAMS),
        super::jsonrpc::ROUTE_NOT_FOUND => Some(METHOD_NOT_FOUND),
        super::jsonrpc::UPSTREAM_ERROR => Some(super::jsonrpc::INTERNAL_ERROR),
        _ => None,
    }
}

/// [`modernize_error_code`], refined by what the error carries.
///
/// `ROUTE_NOT_FOUND` is **overloaded**: it answers both "this mount names no
/// route" (no such tenant / virtual server / upstream) and "the URI you asked
/// for does not resolve". Those renumber to opposite things — the first really
/// is a missing endpoint (`-32601`, HTTP 404), the second is a bad parameter
/// (`-32602`, HTTP 200, per SEP-2164). A map keyed on the value alone cannot
/// separate them, which is why fixing one of the two by changing the emitted
/// code necessarily breaks the other era's wire.
///
/// `data.uri` is the discriminator. It works because it keys on the GATEWAY'S
/// OWN emissions: `resource_not_found` attaches a `uri` every time, and the
/// only other site that does, an unknown completion reference, already
/// answers `-32602` in both eras; so within our own `ROUTE_NOT_FOUND`s the field is
/// present exactly when the error is about a resource rather than a route.
/// (SEP-2164 only says the `data` SHOULD carry the uri — it is not a guarantee
/// about anyone else's errors, so do not extend this discriminator to
/// upstream-relayed codes on the assumption that it is.) Emitting it at the
/// site lets the era gate — the one place that knows which wire is in front of
/// it — answer both meanings without `dispatch` having to know the era.
fn modernize_error_code_with_data(code: i32, data: Option<&Value>) -> Option<i32> {
    if code == super::jsonrpc::ROUTE_NOT_FOUND
        && data.and_then(|d| d.get("uri")).is_some()
    {
        return Some(INVALID_PARAMS);
    }
    modernize_error_code(code)
}

/// Rewrite an outbound JSON-RPC error in place so it is legal for a modern
/// client, recording what it used to be under `data.streamscopeCode`.
pub fn modernize_error(err: &mut super::jsonrpc::JsonRpcError) {
    let Some(modern) = modernize_error_code_with_data(err.code, err.data.as_ref()) else {
        return;
    };
    let original = err.code;
    err.code = modern;
    let data = err.data.get_or_insert_with(|| Value::Object(Map::new()));
    if let Some(obj) = data.as_object_mut() {
        obj.entry("streamscopeCode").or_insert_with(|| json!(original));
    }
}

/// The HTTP status a modern client must receive alongside `code`.
///
/// This revision makes the status part of an error's meaning rather than a
/// transport detail, because a dual-era client reads it to decide whether to
/// fall back: § Backward Compatibility instructs a client that a `400`
/// carrying a *recognized* modern error means "this server is modern, correct
/// the request and retry", while an unrecognized body means "fall back to
/// `initialize`". Answering `200` for these makes the gateway look like a
/// server that implemented the method and then broke, so the client neither
/// falls back nor reports the failure.
///
/// Only the statuses the specification actually mandates appear here;
/// everything else keeps the JSON-RPC convention of a `200` carrying an error
/// body. `-32602` is deliberately NOT mapped: it is mandated as `400` only
/// for a malformed `_meta` envelope — which is rendered from
/// [`ModernError::invalid_params`] and carries its own status — while the
/// same code answers a `resources/read` for a URI that does not exist, a
/// request that was understood and refused rather than malformed.
pub fn http_status_for_error(code: i32) -> axum::http::StatusCode {
    match code {
        // § Protocol Version Header: an unimplemented RPC is a 404 whose
        // JSON-RPC body is what distinguishes it from the 404 of a legacy
        // HTTP+SSE server that does not host the modern endpoint at all.
        METHOD_NOT_FOUND => axum::http::StatusCode::NOT_FOUND,
        // Each of the three codes the specification reserves for itself is
        // mandated as a 400: § Server Validation (`-32020`), § `_meta`
        // (`-32021`), § Protocol Version Header (`-32022`).
        HEADER_MISMATCH | MISSING_REQUIRED_CLIENT_CAPABILITY | UNSUPPORTED_PROTOCOL_VERSION => {
            axum::http::StatusCode::BAD_REQUEST
        }
        _ => axum::http::StatusCode::OK,
    }
}

// ── Era translation ──────────────────────────────────────────────────────

/// Strip the modern `_meta` envelope from a request bound for a legacy
/// upstream.
///
/// A legacy server has no notion of these keys. Most would ignore them, but
/// `_meta` is explicitly a place where reserved keys carry protocol meaning,
/// and shipping a *newer* revision's envelope to a server negotiated at an
/// older one is exactly the ambiguity the era split exists to prevent. What
/// survives is what means the same thing in both eras: `progressToken` and
/// W3C trace context.
///
/// An emptied `_meta` is removed entirely rather than left as `{}` — an empty
/// object is a value some upstreams validate against a schema.
pub fn downgrade_request_params(params: Option<&Value>) -> Option<Value> {
    let params = params?;
    let Some(obj) = params.as_object() else {
        return Some(params.clone());
    };
    let mut out = obj.clone();
    // `inputResponses` / `requestState` are the modern MRTR retry channel and
    // are consumed by the gateway, never forwarded: a legacy upstream would
    // reject the unknown fields, and the whole point of the retry is that we
    // answer the upstream's own server-initiated request from them.
    out.remove("inputResponses");
    out.remove("requestState");
    if let Some(Value::Object(meta)) = out.get_mut("_meta") {
        for key in MODERN_REQUEST_META_KEYS {
            meta.remove(*key);
        }
        if meta.is_empty() {
            out.remove("_meta");
        }
    }
    Some(Value::Object(out))
}

// ── Speaking the era to an UPSTREAM ──────────────────────────────────────
//
// Everything above serves a modern client. What follows is the other face:
// the gateway as a *client* of an upstream that may itself speak either era.
// The two are deliberately independent — a legacy client's request may reach
// a modern upstream and vice versa — so nothing here reads the downstream
// era, and nothing above reads the upstream's.

/// Which era an upstream MCP server speaks, as the gateway resolved it.
///
/// A property of the **server**, not of a request: the spec has a client
/// resolve it once and cache it for the lifetime of the origin, re-probing
/// only when the cached assumption fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamEra {
    /// `initialize` + `notifications/initialized`, a session id, and a live
    /// stream the server may ask questions on.
    Legacy,
    /// `server/discover`, no handshake, no session, and questions returned as
    /// `InputRequiredResult` data.
    Modern,
}

impl UpstreamEra {
    pub fn is_modern(&self) -> bool {
        matches!(self, Self::Modern)
    }
}

/// Which eras an upstream server actually implements — both independent
/// facts, learned by one probe and cached together.
///
/// This is deliberately not a single "the era of this upstream". A server may
/// implement both, and the gateway is a *server* to clients of both
/// generations at once; collapsing the pair into one choice at probe time
/// forces that choice to serve the weakest client, which costs the others
/// something for nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamEraSupport {
    pub modern: bool,
    pub legacy: bool,
}

impl UpstreamEraSupport {
    pub const LEGACY_ONLY: Self = Self {
        modern: false,
        legacy: true,
    };
    pub const MODERN_ONLY: Self = Self {
        modern: true,
        legacy: false,
    };
    pub const BOTH: Self = Self {
        modern: true,
        legacy: true,
    };
}

/// The era to address an upstream in **for one request**.
///
/// Where the server implements both, this **matches the client**, and that is
/// the whole reason the pair above is kept rather than collapsed:
///
/// - A modern client reaching a dual-era server natively means its mid-call
///   questions relay as data instead of going through the re-issue bridge —
///   so the upstream stops re-running whatever it did before it asked.
/// - A legacy client reaching the same server natively keeps the live stream
///   its revision needs to be asked a question on at all.
///
/// Neither costs the other anything: the modern era holds no session, so the
/// two legs are not a shared resource to be rationed. Where the server
/// implements only one era, there is nothing to choose and the client's own
/// era is irrelevant — the translation on the request path is what makes that
/// work.
///
/// A server that implements neither is answered as legacy: the call then
/// fails against the era the overwhelming majority of servers speak, which is
/// the more useful error to read.
pub fn era_for_request(downstream_is_modern: bool, support: UpstreamEraSupport) -> UpstreamEra {
    match (support.modern, support.legacy) {
        (true, true) => {
            if downstream_is_modern {
                UpstreamEra::Modern
            } else {
                UpstreamEra::Legacy
            }
        }
        (true, false) => UpstreamEra::Modern,
        _ => UpstreamEra::Legacy,
    }
}

/// True for the three error codes only a modern server can emit.
///
/// The era probe reads this off a *refusal*: a server that objects to our
/// modern envelope in the modern vocabulary has understood it, which is the
/// one thing a legacy server cannot do. Its complaint is then a real error to
/// surface, but it has already answered the question the probe asked.
pub fn identifies_modern_server(code: i32) -> bool {
    matches!(
        code,
        HEADER_MISMATCH | MISSING_REQUIRED_CLIENT_CAPABILITY | UNSUPPORTED_PROTOCOL_VERSION
    )
}

/// Whether a `server/discover` result is positive evidence of a modern server
/// this gateway can actually speak to: it names at least one modern revision
/// we also serve.
///
/// This is the rule the reference clients apply — a server that answers
/// `server/discover` but advertises no modern version is making a legacy
/// advertisement, not stating an incompatibility, and they all fall back to
/// the handshake. A result with no readable `supportedVersions` is not
/// evidence of anything, so it falls back too.
///
/// It is deliberately **not** the whole era decision: it says what the
/// upstream *offers*, and the gateway additionally prefers the era that keeps
/// it a reverse channel. See `resolve_upstream_era` in the handler.
pub fn offers_modern_era(discover_result: &Value) -> bool {
    discover_result
        .get("supportedVersions")
        .and_then(Value::as_array)
        .is_some_and(|versions| versions.iter().filter_map(Value::as_str).any(is_modern))
}

/// Add the modern `_meta` envelope to a request bound for a modern upstream —
/// the exact inverse of [`downgrade_request_params`].
///
/// Every field is **overwritten**, never merged, because this envelope
/// describes the gateway's own connection to the upstream and not the
/// client's connection to the gateway. A modern client's request arrives with
/// its own `clientInfo` already in `_meta`; forwarding that verbatim would
/// introduce the gateway's caller to the upstream as though it were the
/// gateway, and an upstream that adapts its behaviour to a client name would
/// then adapt it to the wrong one.
///
/// `client_capabilities` is the caller's decision and the one honest degree
/// of freedom here: the modern era declares capabilities per request, so
/// unlike the legacy handshake this *can* state what the client on this
/// particular request can actually do.
pub fn upgrade_request_params(
    params: Option<&Value>,
    client_capabilities: &Value,
    client_info: &Value,
    log_level: Option<&str>,
) -> Value {
    let mut out = match params {
        Some(Value::Object(o)) => o.clone(),
        // JSON-RPC permits positional params; MCP never uses them, and a
        // non-object cannot carry `_meta`. Forward it untouched rather than
        // reshape a body we do not understand.
        Some(other) => return other.clone(),
        None => Map::new(),
    };
    let meta = out
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(meta_obj) = meta.as_object_mut() else {
        // `_meta` arrived as a non-object. Replace it: a modern upstream MUST
        // reject the request otherwise, and the client's malformed value has
        // no meaning we could preserve.
        out.insert(
            "_meta".to_string(),
            json!({
                META_PROTOCOL_VERSION: MODERN_PROTOCOL_VERSION,
                META_CLIENT_CAPABILITIES: client_capabilities.clone(),
                META_CLIENT_INFO: client_info.clone(),
            }),
        );
        return Value::Object(out);
    };
    meta_obj.insert(
        META_PROTOCOL_VERSION.to_string(),
        json!(MODERN_PROTOCOL_VERSION),
    );
    meta_obj.insert(
        META_CLIENT_CAPABILITIES.to_string(),
        client_capabilities.clone(),
    );
    meta_obj.insert(META_CLIENT_INFO.to_string(), client_info.clone());
    match log_level {
        Some(level) => {
            meta_obj.insert(META_LOG_LEVEL.to_string(), json!(level));
        }
        // § Logging: with no `logLevel` on the request the server MUST NOT
        // emit log notifications for it. Removing rather than leaving the
        // client's own key is what makes the opt-in *ours* to grant — the
        // gateway forwards the upstream's log lines onto a downstream stream,
        // so it must not ask for lines it has nowhere to put.
        None => {
            meta_obj.remove(META_LOG_LEVEL);
        }
    }
    Value::Object(out)
}

/// What the gateway does with a downstream method when the upstream that
/// would serve it speaks the modern era.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModernUpstreamAction {
    /// Forward it, wrapped in the modern envelope.
    Forward,
    /// Answer it from what `server/discover` already told us. No second call:
    /// discovery is the whole of what this upstream knows about itself.
    FromDiscovery,
    /// Answer it here with an empty result. The method exists in the legacy
    /// era only, and its modern equivalent is either nothing at all (`ping`
    /// has no session to keep alive) or a per-request field (`logging/setLevel`
    /// became `_meta.logLevel`), so there is nothing upstream to ask and
    /// nothing for the caller to learn from asking.
    EmptyResult,
    /// The era deleted it and the gateway cannot emulate it against a
    /// stateless upstream. The string is the operator-facing reason.
    Unsupported(&'static str),
    /// A notification the era deleted. Dropped, never forwarded: a
    /// notification draws no reply, so forwarding an unknown one would leave
    /// the upstream to decide whether to fail the connection over it.
    ///
    /// **Unreachable today** — the handler answers every inbound notification
    /// with `202` and forwards none upstream. It exists so this function is
    /// total over the notification namespace: the arm that would otherwise
    /// cover these is `Forward`, so the day a forwarding path is added, the
    /// default would be to send a deleted notification rather than to drop it.
    DropNotification,
}

/// The gateway's disposition for `method` against a modern upstream.
///
/// The removed-method list is [`is_removed_in_modern`] and this function is
/// the other half of it: that one refuses a *modern client* the methods its
/// own revision deleted, this one decides what to do when a *legacy client*
/// asks for one and the upstream that would serve it has deleted it too.
pub fn modern_upstream_action(method: &str) -> ModernUpstreamAction {
    match method {
        "initialize" | METHOD_DISCOVER => ModernUpstreamAction::FromDiscovery,
        "ping" | "logging/setLevel" => ModernUpstreamAction::EmptyResult,
        "resources/subscribe" | "resources/unsubscribe" => ModernUpstreamAction::Unsupported(
            "this upstream serves resource subscriptions only through a subscriptions/listen stream",
        ),
        m if is_removed_notification_in_modern(m) => ModernUpstreamAction::DropNotification,
        _ => ModernUpstreamAction::Forward,
    }
}

/// Negotiate the `protocolVersion` to answer a legacy `initialize` with, when
/// the gateway is answering it itself because the upstream is modern.
///
/// **The version comes from the request BODY, not from the era.** The era is
/// resolved from `MCP-Protocol-Version`, which the legacy revisions do not
/// require on the `initialize` request itself — it is the *response* that
/// tells the client which version to send from then on. Reading the era here
/// would answer every handshake with the header's default (`2025-03-26`)
/// however new a revision the client actually asked for, and the client would
/// then downgrade itself.
///
/// The rule is the legacy handshake's own: echo the requested version when we
/// serve it, otherwise answer with one we do serve and let the client decide
/// whether it can continue.
pub fn negotiated_initialize_version<'a>(
    params: Option<&Value>,
    we_serve: &[&'a str],
    fallback: &'a str,
) -> String {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    match requested {
        Some(v) if we_serve.contains(&v) => v.to_string(),
        _ => fallback.to_string(),
    }
}

/// Shape a modern upstream's `server/discover` answer like the `initialize`
/// result the legacy fan-out expects from every route.
///
/// `protocol_version` is what [`negotiated_initialize_version`] settled on,
/// not anything the upstream said. The fan-out relays the first route's
/// `protocolVersion` to the client verbatim, and telling a legacy client
/// `2026-07-28` because the first upstream happened to be modern would
/// announce a revision the gateway is not speaking to it.
pub fn discovery_as_initialize_result(
    capabilities: &Value,
    instructions: Option<&str>,
    protocol_version: &str,
) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "protocolVersion".to_string(),
        Value::String(protocol_version.to_string()),
    );
    // `resources.subscribe` is dropped, because against a modern upstream the
    // gateway refuses `resources/subscribe`: that revision replaced it with a
    // `subscriptions/listen` stream the gateway does not yet hold open. The
    // upstream can genuinely do it and says so; the *gateway* cannot deliver
    // it, and `initialize` is where a legacy client decides what to attempt.
    // Advertising it and then refusing every call is the same lie the listen
    // acknowledgement is narrowed to avoid, one method earlier.
    let mut capabilities = capabilities.clone();
    if let Some(resources) = capabilities
        .get_mut("resources")
        .and_then(Value::as_object_mut)
    {
        resources.remove("subscribe");
    }
    obj.insert("capabilities".to_string(), capabilities);
    if let Some(text) = instructions.filter(|s| !s.is_empty()) {
        obj.insert(
            "instructions".to_string(),
            Value::String(text.to_string()),
        );
    }
    Value::Object(obj)
}

/// Strip a modern upstream's result down to what a legacy client's revision
/// defines — the result-side mirror of [`downgrade_request_params`].
///
/// Returns whether anything changed, so a caller holding raw wire bytes can
/// leave them alone when there was nothing to do.
///
/// Three of the four fields are simply not in that revision's vocabulary:
/// `resultType` names a shape it has one of, and `ttlMs`/`cacheScope` are a
/// freshness claim about the **upstream's own unfiltered catalog** — not
/// about the answer the client is holding, which this gateway assembled
/// across routes and narrowed by that caller's grants and tool policy.
/// Passing an upstream's `cacheScope: "public"` through to a client that acts
/// on it would have it share a per-caller answer.
///
/// The fourth is the one that matters. `_meta.serverInfo` names the upstream,
/// and every other surface a legacy client sees says `streamscope-mcp`: its
/// own `initialize` reply is rewritten to the gateway's identity, and
/// [`stamp_result`] overwrites the field for a *modern* client for exactly
/// this reason. Leaving it here would tell one client generation the name of
/// the server behind the virtual server while telling the other the gateway's
/// — two different answers to "what am I talking to", of which only one is
/// true of the connection.
pub fn downgrade_result(result: &mut Value) -> bool {
    let Some(obj) = result.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    for key in ["resultType", "ttlMs", "cacheScope"] {
        changed |= obj.remove(key).is_some();
    }
    if let Some(Value::Object(meta)) = obj.get_mut("_meta") {
        changed |= meta.remove(META_SERVER_INFO).is_some();
        if meta.is_empty() {
            obj.remove("_meta");
        }
    }
    changed
}

/// Translate a modern upstream's error code into one a legacy client's
/// revision defines — the mirror of [`modernize_error_code`].
///
/// The three modern codes all say the same thing to a revision that predates
/// them: the request, as framed, cannot be served. `-32600` is the JSON-RPC
/// code for exactly that, and a legacy client can act on it. Passing the
/// original through would hand it a number from a band its own spec revision
/// reserves, which it is entitled to treat as meaningless.
pub fn legacyize_error_code(code: i32) -> Option<i32> {
    identifies_modern_server(code).then_some(super::jsonrpc::INVALID_REQUEST)
}

/// Rewrite an upstream error in place so a legacy client can read it, keeping
/// what it was under `data.upstreamCode`.
///
/// The key is `upstreamCode`, not the `streamscopeCode` [`modernize_error`]
/// writes, because the two record different facts: that one preserves a code
/// the *gateway* minted, this one a code the *upstream* did. An operator
/// reading an audit row needs to know which.
pub fn legacyize_error(err: &mut super::jsonrpc::JsonRpcError) {
    let Some(legacy) = legacyize_error_code(err.code) else {
        return;
    };
    let original = err.code;
    err.code = legacy;
    let data = err.data.get_or_insert_with(|| Value::Object(Map::new()));
    if let Some(obj) = data.as_object_mut() {
        obj.entry("upstreamCode").or_insert_with(|| json!(original));
    }
}

// ── An upstream's own `InputRequiredResult` (§ MRTR, client side) ─────────

/// A well-formed `InputRequiredResult` from an upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamInputRequired {
    /// The questions, keyed exactly as the upstream keyed them. The keys are
    /// relayed to the client untouched so its answers come back under the
    /// same names the upstream will look them up by — remapping them would
    /// require a second, perfectly-inverse mapping on the retry.
    ///
    /// Empty when the upstream asked nothing and only handed back state —
    /// § MRTR's load-shedding case, where the client may retry immediately.
    pub input_requests: Map<String, Value>,
    /// The upstream's own opaque state, when it kept any. Never handed to a
    /// client: the client would quote it back and the gateway would have no
    /// idea which upstream it belonged to.
    ///
    /// `None` is a conforming answer, not a broken one: § MRTR requires only
    /// that *at least one* of the two fields be present, and a server that
    /// encodes its continuation in the question itself keeps no state.
    pub request_state: Option<String>,
}

/// What an upstream result says about needing more input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputRequiredShape {
    /// An ordinary result.
    No,
    /// A question the client can be asked.
    Yes(Box<UpstreamInputRequired>),
    /// `resultType` claims `input_required` but the result cannot be relayed:
    /// a present field is the wrong type, or neither field carries anything
    /// (which § MRTR server requirement 6 forbids outright).
    ///
    /// A distinct variant rather than folded into [`Self::No`]: relaying such
    /// a result verbatim would hand the client a question with no key to
    /// answer under and no state to quote back, which it can only hang or
    /// error on — and the gateway would have forwarded a shape it knew was
    /// broken.
    Malformed,
}

/// Read an upstream result as an `InputRequiredResult`, if that is what it is.
///
/// § MRTR server requirement 6 is the whole rule: *at least one* of
/// `inputRequests` and `requestState` must be present. Both are individually
/// optional, so demanding both refuses two shapes the protocol defines — a
/// server that asks a question and keeps no state, and a server that keeps
/// state and asks nothing (load shedding).
///
/// Only two things are refused: a field of the WRONG TYPE, which is a claim
/// the upstream made and got wrong, and a result carrying nothing usable —
/// the one shape requirement 6 rules out. An empty `inputRequests` map
/// *beside a state* is well-typed and simply asks nothing, and an empty
/// `requestState` *beside a question* is a value client requirement 2 says to
/// echo back exactly; refusing either would repeat, one notch narrower, the
/// mistake of demanding both. A result whose only content is an empty map is
/// still refused — it leaves the client nothing to do and nothing to quote.
pub fn parse_input_required(result: &Value) -> InputRequiredShape {
    let Some(obj) = result.as_object() else {
        return InputRequiredShape::No;
    };
    if obj.get("resultType").and_then(Value::as_str) != Some("input_required") {
        return InputRequiredShape::No;
    }
    let input_requests = match obj.get("inputRequests") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return InputRequiredShape::Malformed,
    };
    let request_state = match obj.get("requestState") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return InputRequiredShape::Malformed,
    };
    if input_requests.is_empty() && request_state.is_none() {
        return InputRequiredShape::Malformed;
    }
    InputRequiredShape::Yes(Box::new(UpstreamInputRequired {
        input_requests,
        request_state,
    }))
}

/// Structural check on a retry's `inputResponses`, before any upstream work.
///
/// § MRTR Error Handling names three dispositions and the gateway must not
/// conflate them: information the client did not send is answered by ASKING
/// AGAIN (not an error), extra keys it was never asked for are IGNORED, and
/// data that cannot be parsed is a protocol error. This is the third.
/// `InputResponses` is a map of results — an `ElicitResult`,
/// `CreateMessageResult` or `ListRootsResult` — so a member that is not an
/// object is not an answer in any revision, and relaying it asks an upstream
/// to interpret a shape the protocol does not define. The gateway is the
/// server this client is talking to, so the validation is ours to do.
///
/// Only the SHAPE is checked, deliberately. What a given answer must
/// *contain* is the requested schema of the question that asked for it, which
/// only the upstream that asked knows — validating that here would be the
/// gateway second-guessing an upstream about its own tool.
pub fn validate_input_responses(params: Option<&Value>) -> Result<(), ModernError> {
    let Some(responses) = params.and_then(|p| p.get("inputResponses")) else {
        return Ok(());
    };
    if responses.is_null() {
        return Ok(());
    }
    let Some(map) = responses.as_object() else {
        return Err(ModernError::invalid_params(
            "inputResponses must be an object keyed by the identifiers the server asked under",
        ));
    };
    match map.iter().find(|(_, value)| !value.is_object()) {
        Some((key, _)) => Err(ModernError::invalid_params(format!(
            "inputResponses[{key}] is not a result object"
        ))),
        None => Ok(()),
    }
}

/// The distinct input-request methods an upstream asked for.
///
/// Used to check them against what the downstream client declared before the
/// question is relayed: § MRTR forbids asking for input a client has not said
/// it can produce, and the gateway is the party asking as far as that client
/// is concerned.
pub fn input_required_methods(requests: &Map<String, Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in requests.values() {
        let Some(method) = value.get("method").and_then(Value::as_str) else {
            continue;
        };
        if !out.iter().any(|m| m == method) {
            out.push(method.to_string());
        }
    }
    out
}

/// What an MRTR retry may carry to the upstream it is being sent to.
///
/// Three cases, not two, because two of them look alike and behave in
/// opposite ways: a retry aimed at *this* upstream forwards the client's
/// answers whether or not there is any state to quote back, while a retry
/// aimed anywhere else must carry neither. Collapsing them costs the answers
/// on every question a stateless upstream asks, and the upstream then asks
/// again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrtrRetry<'a> {
    /// Aimed here, and the upstream minted state to be quoted back.
    Quoting(&'a str),
    /// The answers travel and nothing is quoted. Two ways to arrive here, and
    /// they are the same wire outcome: this upstream asked without minting
    /// state, or the client presented no wrapper at all — which is precisely
    /// the retry a conforming client sends after a stateless question, since
    /// client requirement 2 forbids quoting back a `requestState` the server
    /// never issued. A first attempt lands here too and is unaffected: it
    /// carries neither field, and stray `inputResponses` on one are the
    /// upstream's to ignore (§ MRTR Error Handling says it SHOULD).
    AnswersOnly,
    /// A wrapper this gateway minted, naming a DIFFERENT upstream of a
    /// fanned-out virtual server. Neither field travels: we know these
    /// answers were not asked for here.
    NotAimedHere,
}

impl<'a> MrtrRetry<'a> {
    /// Resolve what a retry may carry to `upstream_id`, from the wrapper the
    /// client quoted back — `None` when it quoted none.
    ///
    /// The id is checked rather than the field's mere presence: a virtual
    /// server fans out across several upstreams, and handing upstream B a
    /// blob minted by upstream A, or the answers meant for A, would at best
    /// be rejected and at worst be acted on.
    pub fn resolve(wrapper: Option<&'a (UpstreamId, Option<String>)>, upstream_id: UpstreamId) -> Self {
        match wrapper {
            Some((id, state)) if *id == upstream_id => match state.as_deref() {
                Some(state) => Self::Quoting(state),
                None => Self::AnswersOnly,
            },
            // A wrapper that names somewhere else. This is the only case that
            // withholds the answers, and it is the only one where withholding
            // is justified: we minted the wrapper, so we know which upstream
            // asked, and it is not this one.
            Some(_) => Self::NotAimedHere,
            // No wrapper at all. Withholding here would break the conforming
            // retry against a stateless upstream, which by construction has
            // no state to quote — the answers are all it sends.
            None => Self::AnswersOnly,
        }
    }
}

/// Point an MRTR retry at the upstream that asked the question.
///
/// The client's `inputResponses` are keyed as the upstream keyed them (see
/// [`UpstreamInputRequired::input_requests`]) and are forwarded untouched;
/// only `requestState` is rewritten, from the gateway's wrapper to whatever
/// the upstream is owed — its own blob, or nothing.
///
/// Every arm removes the gateway's own wrapper — forwarding it would offer an
/// upstream a blob only we can verify. Only [`MrtrRetry::NotAimedHere`]
/// removes `inputResponses` too, and only because the wrapper named a
/// different upstream: answers asked for by one server are not answers for
/// another.
pub fn retarget_request_state(params: Option<&Value>, retry: MrtrRetry<'_>) -> Option<Value> {
    let params = params?;
    let Some(obj) = params.as_object() else {
        return Some(params.clone());
    };
    let mut out = obj.clone();
    match retry {
        MrtrRetry::Quoting(state) => {
            out.insert("requestState".to_string(), Value::String(state.to_string()));
        }
        MrtrRetry::AnswersOnly => {
            out.remove("requestState");
        }
        MrtrRetry::NotAimedHere => {
            out.remove("requestState");
            out.remove("inputResponses");
        }
    }
    Some(Value::Object(out))
}

// ── Subscriptions (§ Subscribe and Notify) ───────────────────────────────

/// The notification types a `subscriptions/listen` stream opted in to.
///
/// Every field defaults to "not subscribed". The server MUST NOT deliver a
/// type the client did not name, so an unparseable or absent filter yields an
/// empty subscription rather than a permissive one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionFilter {
    pub tools_list_changed: bool,
    pub prompts_list_changed: bool,
    pub resources_list_changed: bool,
    /// Resource URIs, as the client addressed them — i.e. still in the
    /// gateway's `stsmcp://` envelope. Routing decodes them per URI.
    pub resource_subscriptions: Vec<String>,
}

impl SubscriptionFilter {
    /// Parse `params.notifications`. Absent or malformed fields subscribe to
    /// nothing; there is no shape of input that widens the subscription.
    pub fn parse(params: Option<&Value>) -> Self {
        let Some(n) = params.and_then(|p| p.get("notifications")) else {
            return Self::default();
        };
        let flag = |k: &str| n.get(k).and_then(Value::as_bool).unwrap_or(false);
        Self {
            tools_list_changed: flag("toolsListChanged"),
            prompts_list_changed: flag("promptsListChanged"),
            resources_list_changed: flag("resourcesListChanged"),
            resource_subscriptions: n
                .get("resourceSubscriptions")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    /// Nothing was subscribed to. The stream is still legal — the client gets
    /// its acknowledgement and a channel that stays quiet — but it is worth
    /// a debug log, because it usually means a filter the client got wrong.
    pub fn is_empty(&self) -> bool {
        !self.tools_list_changed
            && !self.prompts_list_changed
            && !self.resources_list_changed
            && self.resource_subscriptions.is_empty()
    }

    /// What both filters name: a type each carries, a resource URI in both.
    /// How a request is narrowed by an acknowledgement — the subset its
    /// server agreed to honor (§ Acknowledgment).
    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            tools_list_changed: self.tools_list_changed && other.tools_list_changed,
            prompts_list_changed: self.prompts_list_changed && other.prompts_list_changed,
            resources_list_changed: self.resources_list_changed && other.resources_list_changed,
            resource_subscriptions: self
                .resource_subscriptions
                .iter()
                .filter(|uri| other.resource_subscriptions.contains(uri))
                .cloned()
                .collect(),
        }
    }

    /// Narrow this filter to what the merged upstream capabilities can
    /// actually deliver — the subset the acknowledgement reports.
    ///
    /// Reporting a type we cannot source would leave the client waiting on a
    /// notification that is never coming, with no way to tell that from a
    /// quiet server.
    pub fn honored(&self, caps: &Value) -> Self {
        let list_changed = |section: &str| {
            caps.get(section)
                .and_then(|s| s.get("listChanged"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        };
        let subscribe_supported = caps
            .get("resources")
            .and_then(|r| r.get("subscribe"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Self {
            tools_list_changed: self.tools_list_changed && list_changed("tools"),
            prompts_list_changed: self.prompts_list_changed && list_changed("prompts"),
            resources_list_changed: self.resources_list_changed && list_changed("resources"),
            resource_subscriptions: if subscribe_supported {
                self.resource_subscriptions.clone()
            } else {
                Vec::new()
            },
        }
    }

    /// Render as the `notifications` object of an acknowledgement. Only the
    /// honored types appear; § Acknowledgment specifies omission, not
    /// `false`, for a type the server declined.
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        if self.tools_list_changed {
            obj.insert("toolsListChanged".into(), json!(true));
        }
        if self.prompts_list_changed {
            obj.insert("promptsListChanged".into(), json!(true));
        }
        if self.resources_list_changed {
            obj.insert("resourcesListChanged".into(), json!(true));
        }
        if !self.resource_subscriptions.is_empty() {
            obj.insert(
                "resourceSubscriptions".into(),
                json!(self.resource_subscriptions),
            );
        }
        Value::Object(obj)
    }

    /// Whether a notification method is one this subscription asked for.
    /// `notifications/resources/updated` is matched by URI, not by method
    /// alone, so it is checked against the subscribed set.
    pub fn accepts(&self, method: &str, uri: Option<&str>) -> bool {
        match method {
            "notifications/tools/list_changed" => self.tools_list_changed,
            "notifications/prompts/list_changed" => self.prompts_list_changed,
            "notifications/resources/list_changed" => self.resources_list_changed,
            "notifications/resources/updated" => match uri {
                Some(u) => self.resource_subscriptions.iter().any(|s| s == u),
                // A resource update with no URI names no resource, so it
                // cannot be shown to match anything the client subscribed to.
                None => false,
            },
            _ => false,
        }
    }
}

/// Stamp `io.modelcontextprotocol/subscriptionId` into a notification's
/// `params._meta`. The server MUST do this on every message delivered on a
/// listen stream so the client can demultiplex concurrent subscriptions.
pub fn stamp_subscription_id(message: &mut Value, subscription_id: &Value) {
    let Some(obj) = message.as_object_mut() else {
        return;
    };
    let params = obj
        .entry("params")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(params_obj) = params.as_object_mut() else {
        return;
    };
    let meta = params_obj
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(meta_obj) = meta.as_object_mut() {
        meta_obj.insert(META_SUBSCRIPTION_ID.to_string(), subscription_id.clone());
    }
}

/// The acknowledgement that MUST precede any notification on a listen stream.
pub fn subscription_ack(subscription_id: &Value, honored: &SubscriptionFilter) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": METHOD_SUBSCRIPTIONS_ACKNOWLEDGED,
        "params": {
            "_meta": { META_SUBSCRIPTION_ID: subscription_id },
            "notifications": honored.to_json(),
        }
    })
}

/// The graceful-closure response: the JSON-RPC result for the long-lived
/// `subscriptions/listen` request itself, sent when *we* end the subscription
/// (drain, shutdown) rather than when the client walks away. Its presence is
/// how a client tells a clean close from a dropped connection.
pub fn subscription_close(subscription_id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": subscription_id,
        "result": {
            "resultType": "complete",
            "_meta": { META_SUBSCRIPTION_ID: subscription_id },
        }
    })
}

// ── Multi Round-Trip Requests (§ MRTR) ───────────────────────────────────

/// The client requests the modern era admits inside an `InputRequiredResult`.
pub const INPUT_REQUEST_METHODS: &[&str] =
    &["elicitation/create", "sampling/createMessage", "roots/list"];

/// Only three RPCs may answer with an `InputRequiredResult`. Returning one
/// anywhere else is a protocol violation on our side, so this is checked
/// rather than assumed.
pub fn supports_input_required(method: &str) -> bool {
    matches!(method, "tools/call" | "prompts/get" | "resources/read")
}

/// The `inputResponses` a client supplied on a retry, keyed exactly as the
/// `inputRequests` we sent.
#[derive(Debug, Clone, Default)]
pub struct InputResponses(pub BTreeMap<String, Value>);

impl InputResponses {
    /// Read `params.inputResponses`.
    ///
    /// A non-object is treated as absent, so the retry looks like a first
    /// attempt and the question is asked again. That is defence in depth
    /// rather than the disposition: [`validate_input_responses`] refuses the
    /// shape at the retry gate, before any of this runs. Re-asking is what
    /// § MRTR Error Handling prescribes for information the client did not
    /// SEND, which is what an absent map is; unparseable data is an error, and
    /// the gate is where that distinction is made.
    pub fn parse(params: Option<&Value>) -> Self {
        let Some(obj) = params
            .and_then(|p| p.get("inputResponses"))
            .and_then(Value::as_object)
        else {
            return Self::default();
        };
        Self(
            obj.iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many answers the client supplied.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

/// Build the `InputRequiredResult` that carries a server-initiated request
/// back to a modern client as data.
///
/// `input_requests` maps a gateway-assigned key to the upstream's own request
/// object, stripped of its JSON-RPC envelope: the client answers by key, not
/// by id, because the id belonged to a stream that no longer exists.
pub fn input_required_result(
    input_requests: &Map<String, Value>,
    request_state: &str,
    server_info: &Value,
) -> Value {
    let mut out = Map::new();
    out.insert("resultType".to_string(), json!("input_required"));
    // § MRTR client requirement 1: an ABSENT `inputRequests` is what tells a
    // client it may retry immediately. An empty map would instead ask it to
    // fulfil a set of questions before retrying — a different instruction,
    // and one it can never finish.
    if !input_requests.is_empty() {
        out.insert(
            "inputRequests".to_string(),
            Value::Object(input_requests.clone()),
        );
    }
    out.insert("requestState".to_string(), json!(request_state));
    out.insert("_meta".to_string(), json!({ META_SERVER_INFO: server_info }));
    Value::Object(out)
}

/// Reduce an upstream server-initiated request to the `{method, params}` pair
/// an `InputRequests` entry holds.
pub fn input_request_entry(upstream_message: &Value) -> Option<(String, Value)> {
    let method = upstream_message.get("method")?.as_str()?.to_string();
    if !INPUT_REQUEST_METHODS.contains(&method.as_str()) {
        return None;
    }
    let params = upstream_message
        .get("params")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    Some((method, params))
}

/// The stable key an input request is filed under.
///
/// Derived from the method rather than minted at random so a retry that the
/// gateway had to re-issue upstream — which is how this gateway bridges MRTR
/// onto a legacy upstream that asks its question again — matches the answer
/// the client already gave to the *same* question. A random key would make
/// every re-ask unanswerable and the retry would loop.
pub fn input_request_key(method: &str, ordinal: usize) -> String {
    let base = method.replace('/', "_");
    if ordinal == 0 {
        base
    } else {
        format!("{base}_{ordinal}")
    }
}

#[cfg(test)]
#[path = "modern_tests.rs"]
mod tests;

/// Properties over the `Mcp-Name` / `Mcp-Param-*` value codec.
///
/// The codec reads attacker-chosen bytes — a tool name, a resource URI, a
/// tool argument — and both halves of the header/body comparison that gates
/// the request pass through it. A canonicaliser that is wrong here is not a
/// wrong answer but a silent header/body divergence, and the input that
/// breaks it is never the one someone wrote a case for. So the module's
/// claims are stated as properties and `proptest` hunts the counterexample.
///
/// Two things are deliberately **not** claimed:
///
/// - **Not idempotent.** Decoding is single-pass by design: a decoded value
///   that happens to look like a sentinel is the caller's data, not another
///   layer. `decode(decode(x)) == decode(x)` is false, and asserting it would
///   be asserting a bug.
/// - **Not injective from the wire.** `abc` and `=?base64?YWJj?=` are two
///   legal wire spellings of one logical value; the transport permits both,
///   so no property may require the wire form to be recoverable.
#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    /// Every byte an HTTP field value may carry, per RFC 9110 § 5.5 and
    /// § Value Encoding: visible ASCII, space, horizontal tab.
    fn is_wire_legal(s: &str) -> bool {
        s.chars()
            .all(|c| c == '\t' || c == ' ' || ('\u{21}'..='\u{7e}').contains(&c))
    }

    /// Strings drawn from the WHOLE of Unicode, control characters included.
    ///
    /// A `".*"` regex strategy generates almost nothing the encoder has to
    /// act on — no newlines, no C0 controls, little above ASCII — so a
    /// round-trip property over it would exercise the pass-through branch and
    /// call that a proof. The inputs that matter here are exactly the ones a
    /// well-behaved generator avoids: a tab, a NUL, a lone surrogate-adjacent
    /// scalar, a leading space a proxy will strip.
    fn hostile_text() -> impl Strategy<Value = String> {
        proptest::collection::vec(any::<char>(), 0..24)
            .prop_map(|cs| cs.into_iter().collect::<String>())
    }

    /// Arbitrary MCP-shaped request params: an object of small values, with
    /// an optional `_meta` that may already carry the keys both directions
    /// act on.
    ///
    /// The generator deliberately emits the reserved `_meta` keys and the two
    /// MRTR fields, because those are the only inputs where the two
    /// directions can disagree — a generator of innocent objects would
    /// exercise the copy branch and call it a proof.
    fn request_params() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i32>().prop_map(|n| json!(n)),
            "[a-z ]{0,8}".prop_map(Value::String),
        ];
        let meta_key = prop_oneof![
            Just(META_PROTOCOL_VERSION.to_string()),
            Just(META_CLIENT_INFO.to_string()),
            Just(META_CLIENT_CAPABILITIES.to_string()),
            Just(META_LOG_LEVEL.to_string()),
            Just("progressToken".to_string()),
            Just("traceparent".to_string()),
            "[a-z]{1,6}".prop_map(|s| s),
        ];
        let top_key = prop_oneof![
            Just("name".to_string()),
            Just("uri".to_string()),
            Just("inputResponses".to_string()),
            Just("requestState".to_string()),
            "[a-z]{1,6}".prop_map(|s| s),
        ];
        (
            proptest::collection::hash_map(top_key, leaf.clone(), 0..5),
            proptest::option::of(proptest::collection::hash_map(meta_key, leaf, 0..5)),
        )
            .prop_map(|(top, meta)| {
                let mut obj = Map::new();
                for (k, v) in top {
                    obj.insert(k, v);
                }
                if let Some(m) = meta {
                    let mut mo = Map::new();
                    for (k, v) in m {
                        mo.insert(k, v);
                    }
                    obj.insert("_meta".to_string(), Value::Object(mo));
                }
                Value::Object(obj)
            })
    }

    /// What survives a round trip through both era conversions: everything
    /// except the fields each direction owns.
    fn residue_free(original: &Value) -> Value {
        let mut obj = original.as_object().cloned().unwrap_or_default();
        obj.remove("inputResponses");
        obj.remove("requestState");
        if let Some(Value::Object(meta)) = obj.get_mut("_meta") {
            for key in MODERN_REQUEST_META_KEYS {
                meta.remove(*key);
            }
            if meta.is_empty() {
                obj.remove("_meta");
            }
        }
        Value::Object(obj)
    }

    proptest! {
        /// The module's third invariant, stated as a claim that can fail:
        /// **nothing crosses the era boundary unconverted**.
        ///
        /// Upgrading a body for a modern upstream and downgrading it back
        /// must leave no trace of the envelope. If it did, the residue would
        /// be a newer revision's reserved `_meta` key sitting in a request
        /// sent to a server that negotiated an older one — which is the exact
        /// ambiguity the era split exists to remove, and it would be
        /// invisible: the upstream would ignore the key and answer normally.
        ///
        /// The claim it deliberately does NOT make is idempotence in the
        /// other order. `downgrade` is lossy by design — it drops the MRTR
        /// retry channel, which the gateway consumes and never forwards — so
        /// `upgrade(downgrade(p))` cannot equal `p` and asserting it would be
        /// asserting a bug.
        #[test]
        fn the_envelope_leaves_no_residue(p in request_params()) {
            let upgraded = upgrade_request_params(
                Some(&p),
                &json!({"elicitation": {}}),
                &json!({"name": "gw"}),
                Some("info"),
            );
            let back = downgrade_request_params(Some(&upgraded)).unwrap();
            prop_assert_eq!(back, residue_free(&p));
        }

        /// A body bound for a modern upstream always states the three things
        /// that era requires of it, whatever the client sent.
        #[test]
        fn the_envelope_is_always_complete(p in request_params()) {
            let upgraded = upgrade_request_params(
                Some(&p),
                &json!({"sampling": {}}),
                &json!({"name": "gw"}),
                None,
            );
            let meta = &upgraded["_meta"];
            prop_assert_eq!(&meta[META_PROTOCOL_VERSION], &json!(MODERN_PROTOCOL_VERSION));
            prop_assert_eq!(&meta[META_CLIENT_CAPABILITIES], &json!({"sampling": {}}));
            prop_assert_eq!(&meta[META_CLIENT_INFO], &json!({"name": "gw"}));
            // No opt-in was granted, so the key must be absent — not present
            // and empty, and not inherited from whatever the client sent.
            prop_assert!(meta.get(META_LOG_LEVEL).is_none());
        }

        /// The same claims as below, but over input that actually reaches the
        /// encoding branch. Kept separate rather than replacing the `.*` runs:
        /// ordinary text is the common case and must not regress either.
        #[test]
        fn hostile_text_survives_the_round_trip(s in hostile_text()) {
            let wire = encode_header_value(&s);
            prop_assert!(is_wire_legal(&wire), "not a legal field value: {:?}", wire);
            prop_assert!(!wire.contains('\r') && !wire.contains('\n'));
            prop_assert_eq!(wire.trim_matches([' ', '\t']), wire.as_str());
            prop_assert_eq!(decode_header_value(&wire).unwrap(), s);
        }

        /// The claim [`decode_header_value`] makes: a value this codec
        /// produced decodes back to the identical string. Nothing else in
        /// the module is allowed to be true if this is false — the header
        /// would agree with a body value the client never sent.
        #[test]
        fn a_value_survives_the_header_round_trip(s in ".*") {
            let wire = encode_header_value(&s);
            prop_assert_eq!(decode_header_value(&wire).unwrap(), s);
        }

        /// The encoder never emits bytes a header cannot carry. This is the
        /// security half: a CR or LF reaching the wire is header injection,
        /// and leading or trailing whitespace is silently stripped by
        /// intermediaries — which would turn a matching name into a
        /// mismatching one somewhere downstream of us.
        #[test]
        fn an_encoded_value_is_always_transmissible(s in ".*") {
            let wire = encode_header_value(&s);
            prop_assert!(is_wire_legal(&wire), "not a legal field value: {:?}", wire);
            prop_assert!(!wire.contains('\r') && !wire.contains('\n'));
            prop_assert_eq!(wire.trim_matches([' ', '\t']), wire.as_str());
        }

        /// Decoding arbitrary bytes off the wire either yields a value or a
        /// `HeaderMismatch` — never a panic, and never a code that would let
        /// the request through. The input here is unfiltered attacker text,
        /// including strings that imitate the sentinel.
        #[test]
        fn decoding_hostile_input_fails_closed(s in ".*") {
            match decode_header_value(&s) {
                Ok(v) => {
                    // A successful decode of a non-sentinel is the identity;
                    // anything else would mean the codec silently rewrote a
                    // value the body must match.
                    if !looks_like_sentinel(&s) {
                        prop_assert_eq!(v, s);
                    }
                }
                Err(e) => prop_assert_eq!(e.code, HEADER_MISMATCH),
            }
        }

        /// A value that merely *looks* like the sentinel is escaped rather
        /// than passed through. Without this the far side would peel a layer
        /// the client never applied and compare the wrong string.
        #[test]
        fn a_sentinel_shaped_value_is_never_passed_through_verbatim(
            inner in "[A-Za-z0-9+/=]*"
        ) {
            let raw = format!("{B64_SENTINEL_PREFIX}{inner}{B64_SENTINEL_SUFFIX}");
            let wire = encode_header_value(&raw);
            prop_assert_ne!(&wire, &raw);
            prop_assert_eq!(decode_header_value(&wire).unwrap(), raw);
        }

        /// Header validation is decided by the decoded value, not the wire
        /// spelling: whichever of the two legal encodings a client picks for
        /// the same name, the request is accepted identically.
        #[test]
        fn either_wire_spelling_of_a_name_validates_the_same(
            name in "[a-zA-Z0-9_]{1,32}"
        ) {
            let r = JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(super::super::jsonrpc::RpcId::Number(1.into())),
                method: "tools/call".into(),
                params: Some(serde_json::json!({ "name": name })),
            };
            let forced = format!(
                "{B64_SENTINEL_PREFIX}{}{B64_SENTINEL_SUFFIX}",
                B64_STD.encode(name.as_bytes())
            );
            for spelling in [name.clone(), forced] {
                let mut h = HeaderMap::new();
                h.insert("mcp-method", axum::http::HeaderValue::from_static("tools/call"));
                h.insert(
                    "mcp-name",
                    axum::http::HeaderValue::from_str(&spelling).unwrap(),
                );
                prop_assert!(
                    validate_transport_headers(&h, &r).is_ok(),
                    "spelling {:?} of {:?} was rejected",
                    spelling,
                    name
                );
            }
        }

        /// A name that disagrees with the body is refused however it is
        /// spelled. The positive control above is what keeps this from
        /// passing with validation deleted.
        #[test]
        fn a_disagreeing_name_is_refused_in_either_spelling(
            body in "[a-z]{1,16}",
            header in "[A-Z]{1,16}",
        ) {
            let r = JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(super::super::jsonrpc::RpcId::Number(1.into())),
                method: "tools/call".into(),
                params: Some(serde_json::json!({ "name": body })),
            };
            let forced = format!(
                "{B64_SENTINEL_PREFIX}{}{B64_SENTINEL_SUFFIX}",
                B64_STD.encode(header.as_bytes())
            );
            for spelling in [header.clone(), forced] {
                let mut h = HeaderMap::new();
                h.insert("mcp-method", axum::http::HeaderValue::from_static("tools/call"));
                h.insert(
                    "mcp-name",
                    axum::http::HeaderValue::from_str(&spelling).unwrap(),
                );
                let err = validate_transport_headers(&h, &r).unwrap_err();
                prop_assert_eq!(err.code, HEADER_MISMATCH);
            }
        }
    }
}
