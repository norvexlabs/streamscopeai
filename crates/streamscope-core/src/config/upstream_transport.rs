//! How a request is *carried* to an upstream server.
//!
//! The transport is orthogonal to the protocol. `upstream_api_format` says which
//! wire language the gateway speaks to a server ([`ApiVersion`]); the transport
//! says how that request is addressed and authenticated. It owns exactly two
//! decisions — the URL, and the header the credential rides in — so every other
//! stage (translation, presets, guardrail, transforms, audit, session detection,
//! response cache, pricing) is reached by a cloud-hosted model on precisely the
//! same path as any other upstream.
//!
//! Invariant to preserve: a transport must never look at the request *body*. The
//! moment it does, it stops being orthogonal to the protocol and the translation
//! matrix has to grow a per-transport dimension. It may consult the *addressing*
//! facts routing has already resolved — the canonical path, the upstream model
//! name, whether the caller asked to stream — because those are what an address
//! is made of; Gemini and Vertex both put the model in the URL.
//!
//! [`ApiVersion`]: crate::api::sse::ApiVersion

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

/// The Azure Foundry v1 surface lives under this prefix on the resource host.
/// Every canonical upstream path already begins `/v1/`, so the Azure transports
/// are a pure prefix and cover chat, responses and every media endpoint alike.
const AZURE_PREFIX: &str = "/openai";

/// The path suffix Microsoft's own samples use as `base_url`, which an operator
/// is therefore likely to paste into the server URL. Stripped before the prefix
/// is applied so all three documented spellings resolve to one endpoint.
const AZURE_BASE_SUFFIXES: [&str; 2] = ["/openai/v1", "/openai"];

/// Amazon Bedrock serves the OpenAI-compatible APIs under this prefix on the
/// `bedrock-runtime` host. It coincides with Azure's prefix but is an
/// independent fact about a different vendor, so the two are named separately.
const BEDROCK_PREFIX: &str = "/openai";

/// Base spellings AWS's own documentation gives for the same endpoint — the
/// Responses reference uses `.../openai/v1`, the Chat Completions reference
/// `.../v1`, and the endpoint table the bare host. All must resolve to one URL.
const BEDROCK_BASE_SUFFIXES: [&str; 3] = ["/openai/v1", "/openai", "/v1"];

/// Vertex AI mounts the OpenAI-compatible surface under this segment of a
/// project/location base, and the native Gemini surface under `publishers`.
const VERTEX_OPENAI_SEGMENT: &str = "/endpoints/openapi";

/// The publisher whose models the native Gemini surface serves. Vertex also
/// hosts other publishers, but they are addressed with `:rawPredict` and a body
/// dialect of their own — a protocol concern, not a carrier one.
const VERTEX_GEMINI_PUBLISHER: &str = "google";

/// A vendor backend a client reaches with its OWN sign-in (a subscription or
/// account login, not an API key), carried by the gateway as a pass-through.
///
/// One row per backend; the proxy reads the row at the few points where such a
/// backend differs from an API endpoint (the URL, the headers relayed each way,
/// the model list, the write-time refusal of a stored credential), so a second
/// vendor is a second row, not a second code path. What a row can express is
/// "the same wire at a different address, with account headers": a backend that
/// wraps the body in an envelope of its own is outside it.
///
/// Invariants to preserve: a sign-in backend is a pass-through ONLY — a stored
/// credential on it would share one person's subscription with every caller —
/// and it is reached natively, never as a translation target, so another
/// client's request is never billed to someone's subscription.
#[derive(Debug)]
pub struct SignInBackend {
    /// The protocol a client speaks to it ([`ApiVersion::as_str`] spelling); a
    /// request in any other protocol is refused, never translated onto it.
    ///
    /// [`ApiVersion::as_str`]: crate::api::sse::ApiVersion::as_str
    pub protocol: &'static str,
    /// The canonical paths it serves, each with the vendor path it maps to
    /// under the provider's base URL. Every other canonical path is refused.
    pub paths: &'static [(&'static str, &'static str)],
    /// The hosts its base URL may name, exactly …
    pub exact_hosts: &'static [&'static str],
    /// … or by a dot-anchored suffix (regional and government hosts).
    pub host_suffixes: &'static [&'static str],
    /// Client request headers naming WHOSE account is used, forwarded beside
    /// the client's own credential and never otherwise.
    pub account_headers: &'static [&'static str],
    /// Client request headers the backend reads beside the body — the
    /// client's identity, its session and the conversation's continuity —
    /// forwarded beside the client's own credential and never otherwise. A
    /// header that changes the SHAPE of the answer (fields left out of the
    /// stream) is never one: the gateway parses the answer.
    pub continuity_headers: &'static [&'static str],
    /// Upstream response headers relayed to the client, by exact name …
    pub response_headers: &'static [&'static str],
    /// … or by prefix (a header family the client discovers by name).
    pub response_header_prefixes: &'static [&'static str],
    /// Whether `GET /models` is relayed from the backend (its own catalogue
    /// shape, which the client reads) instead of answered from the gateway's
    /// list.
    pub relays_model_list: bool,
}

impl SignInBackend {
    /// Whether the upstream response header `name` (lowercase) is relayed to
    /// the client.
    pub fn relays_response_header(&self, name: &str) -> bool {
        self.response_headers.contains(&name) || self.response_header_prefixes.iter().any(|p| name.starts_with(p))
    }

    /// The vendor path a canonical path maps to, or `None` when the backend
    /// does not serve it.
    pub fn vendor_path(&self, canonical: &str) -> Option<&'static str> {
        self.paths.iter().find(|(c, _)| *c == canonical).map(|(_, v)| *v)
    }

    /// Whether `host` is one of the backend's hosts. Exact or dot-anchored
    /// suffix match on the lowercased host, so `chatgpt.com.example` and
    /// `evilchatgpt.com` are not.
    pub fn admits_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.exact_hosts.contains(&host.as_str())
            || self.host_suffixes.iter().any(|suffix| host.ends_with(suffix) && host.len() > suffix.len())
    }

    /// Whether `url` is an https URL on one of the backend's hosts, with no
    /// credentials in it — the only base URL a provider on this backend may
    /// hold. The host is what keeps a sign-in on its vendor; a port on that
    /// host reaches the same vendor, so it is not restricted.
    pub fn admits_url(&self, url: &str) -> bool {
        url::Url::parse(url).is_ok_and(|u| {
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.host_str().is_some_and(|h| self.admits_host(h))
        })
    }
}

/// The ChatGPT backend Codex reaches with a ChatGPT sign-in. Its shape is
/// read from the Codex source (no public reference exists): Responses at
/// `{base}/responses`, Codex's model catalogue at `{base}/models`; the sign-in
/// names its workspace in `chatgpt-account-id` (and FedRAMP accounts add
/// `x-openai-fedramp`); `x-codex-turn-state` is set by the backend on a
/// response and echoed by the client on its next request; the client's
/// identity and session (`originator`, `session-id`, `thread-id`,
/// `x-openai-subagent`) travel as Codex sends them (`core/src/client.rs`,
/// `codex-api/src/endpoint/responses.rs`), but not the headers that make the
/// backend leave fields out of its stream (`x-codex-exclude*`,
/// `x-openai-internal-codex-responses-lite`), since the gateway parses it. The
/// backend's rate-limit state comes back in the `x-codex-` header families
/// (`codex-api/src/rate_limits.rs`), its model and reasoning flags in
/// `openai-model` / `x-reasoning-included` (`codex-api/src/sse/responses.rs`).
/// Hosts: the set the client itself treats as ChatGPT's, minus staging.
pub const CHATGPT_CODEX: SignInBackend = SignInBackend {
    protocol: "responses",
    paths: &[("/v1/responses", "/responses"), ("/v1/models", "/models")],
    exact_hosts: &["chatgpt.com", "chat.openai.com"],
    host_suffixes: &[".chatgpt.com"],
    account_headers: &["chatgpt-account-id", "x-openai-fedramp"],
    continuity_headers: &["x-codex-turn-state", "originator", "session-id", "thread-id", "x-openai-subagent"],
    response_headers: &["x-reasoning-included", "openai-model"],
    response_header_prefixes: &["x-codex-"],
    relays_model_list: true,
};

/// How the gateway carries a request to one upstream server.
///
/// The serde spellings are pinned explicitly rather than derived: the same
/// strings are the DB `CHECK` values and the config-sync wire values, and
/// `rename_all = "snake_case"` would render `AzureOpenAi` as `azure_open_ai` —
/// a spelling nothing else in the system uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpstreamTransport {
    /// Canonical `/v1/...` paths, protocol-decided auth header. Every ordinary
    /// OpenAI-, Anthropic- and Gemini-compatible endpoint.
    #[default]
    #[serde(rename = "default")]
    Default,
    /// Azure OpenAI in Microsoft Foundry, v1 API: `{endpoint}/openai/v1/...`
    /// with the key in an `api-key` header. The deployment name travels in the
    /// body's `model` field exactly as OpenAI's does, so routing is unchanged.
    #[serde(rename = "azure_openai")]
    AzureOpenAi,
    /// The same surface authenticated with a Microsoft Entra ID access token
    /// minted from a stored client-credentials document.
    #[serde(rename = "azure_openai_entra")]
    AzureOpenAiEntra,
    /// Amazon Bedrock's OpenAI-compatible surface on the `bedrock-runtime`
    /// host: `{endpoint}/openai/v1/...`, authenticated with a Bedrock API key
    /// in the ordinary `Authorization: Bearer` header. The model id — usually a
    /// cross-Region inference profile such as `us.openai.gpt-5.6-sol` — travels
    /// in the body's `model` field, so routing is unchanged.
    #[serde(rename = "aws_bedrock")]
    AwsBedrock,
    /// Google Vertex AI, addressed from a project/location base. The native
    /// Gemini surface names the model in the path; the OpenAI-compatible
    /// surface hangs off `endpoints/openapi`. Authenticated with an OAuth
    /// access token minted from a stored service-account key.
    #[serde(rename = "google_vertex")]
    GoogleVertex,
    /// The ChatGPT backend Codex signs in to ([`CHATGPT_CODEX`]): a
    /// pass-through only, reached with the client's own ChatGPT sign-in.
    #[serde(rename = "chatgpt_codex")]
    ChatgptCodex,
}

impl UpstreamTransport {
    /// Parse a stored/wire transport string. An unrecognised value falls back to
    /// [`Self::Default`] with a warning: the alternative — guessing at a
    /// transport we don't implement — would address the wrong URL with the wrong
    /// credential header, and a `default` attempt fails loudly at the upstream
    /// instead of silently reaching something unintended.
    pub fn from_str_relaxed(s: &str) -> Self {
        match s.trim() {
            "" | "default" => Self::Default,
            "azure_openai" => Self::AzureOpenAi,
            "azure_openai_entra" => Self::AzureOpenAiEntra,
            "aws_bedrock" => Self::AwsBedrock,
            "google_vertex" => Self::GoogleVertex,
            "chatgpt_codex" => Self::ChatgptCodex,
            other => {
                tracing::warn!(
                    transport = other,
                    "unrecognised upstream transport — falling back to `default`"
                );
                Self::Default
            }
        }
    }

    /// The stored/wire spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::AzureOpenAi => "azure_openai",
            Self::AzureOpenAiEntra => "azure_openai_entra",
            Self::AwsBedrock => "aws_bedrock",
            Self::GoogleVertex => "google_vertex",
            Self::ChatgptCodex => "chatgpt_codex",
        }
    }

    /// Every transport an operator may choose, in menu order.
    pub const ALL: [Self; 6] = [
        Self::Default,
        Self::AzureOpenAi,
        Self::AzureOpenAiEntra,
        Self::AwsBedrock,
        Self::GoogleVertex,
        Self::ChatgptCodex,
    ];

    /// The sign-in backend this transport carries, for the transports that
    /// carry one. Every behaviour such a backend has that an API endpoint does
    /// not is read from the returned row.
    pub fn sign_in(&self) -> Option<&'static SignInBackend> {
        match self {
            Self::ChatgptCodex => Some(&CHATGPT_CODEX),
            Self::Default | Self::AzureOpenAi | Self::AzureOpenAiEntra | Self::AwsBedrock | Self::GoogleVertex => {
                None
            }
        }
    }

    /// Whether a server on this transport may only be a pass-through: it holds
    /// no stored credential and carries the client's own.
    pub fn pass_through_only(&self) -> bool {
        self.sign_in().is_some()
    }

    /// Whether this transport addresses the Azure Foundry v1 surface.
    pub fn is_azure(&self) -> bool {
        matches!(self, Self::AzureOpenAi | Self::AzureOpenAiEntra)
    }

    /// Whether this transport dictates the whole upstream URL rather than
    /// leaving it to the operator's base URL plus the canonical path.
    ///
    /// Every caller that builds a URL outside the request path — the liveness
    /// probe, model discovery, the cache-embedding probe — asks this rather than
    /// naming individual transports, so a transport added later is covered by
    /// construction instead of by remembering to update each site.
    pub fn owns_url(&self) -> bool {
        !matches!(self, Self::Default)
    }

    /// Whether this transport's endpoint publishes an OpenAI-shaped model list
    /// the gateway can discover models from.
    ///
    /// Vertex AI does not: its catalogue is a Model Garden resource addressed
    /// outside the project/location base a server is configured with. A server
    /// that cannot be discovered is also one the model-list liveness probe
    /// cannot check and one auto-sync must not run against, so this single
    /// answer gates all three rather than each site guessing.
    pub fn publishes_model_list(&self) -> bool {
        // A sign-in backend's catalogue is the client's own shape, relayed to
        // the client ([`SignInBackend::relays_model_list`]), never discovered.
        !matches!(self, Self::GoogleVertex | Self::ChatgptCodex)
    }

    /// Whether the stored credential is a JSON document the gateway mints
    /// tokens from, rather than a key sent verbatim in a header.
    pub fn credential_is_document(&self) -> bool {
        matches!(self, Self::AzureOpenAiEntra | Self::GoogleVertex)
    }

    /// Whether the gateway mints a short-lived bearer token for this transport
    /// instead of presenting the stored credential.
    pub fn mints_token(&self) -> bool {
        self.credential_is_document()
    }

    /// Whether a request in this protocol can be carried by this transport.
    ///
    /// The rule lives here because a protocol reaches a server by TWO doors: the
    /// server's own `upstream_api_format`, and the per-model override that wins
    /// over it. Both must ask, and a third door — switching an existing server
    /// onto a transport — must ask on behalf of every model already attached.
    ///
    /// The values are [`ApiVersion::as_str`] spellings.
    ///
    /// [`ApiVersion::as_str`]: crate::api::sse::ApiVersion::as_str
    pub fn allows_format(&self, upstream_api_format: &str) -> bool {
        use crate::api::sse::ApiVersion::{ChatCompletions, GoogleGemini, Responses};
        use super::model_map::UpstreamFormat::{self, Protocol};
        let format = UpstreamFormat::parse(upstream_api_format);
        match self {
            Self::Default => true,
            // Azure Foundry serves every model it hosts — DeepSeek and Grok
            // included — through the OpenAI v1 syntax.
            Self::AzureOpenAi | Self::AzureOpenAiEntra => {
                matches!(format, Protocol(ChatCompletions | Responses))
            }
            // Bedrock's `bedrock-runtime` host serves Chat Completions and
            // Responses on `/openai/v1`. Its Anthropic Messages surface lives on
            // a *different* host (`bedrock-mantle`) whose paths need no rewrite
            // at all, so it is reached with the default transport rather than
            // this one; and Converse/InvokeModel are body dialects of their own,
            // which a carrier may not translate.
            Self::AwsBedrock => matches!(format, Protocol(ChatCompletions | Responses)),
            // Vertex serves Gemini natively and an OpenAI-compatible Chat
            // Completions surface. Claude on Vertex needs `anthropic_version` in
            // the body and `model` taken out of it — a protocol concern, not a
            // carrier one — so it is not offered here.
            Self::GoogleVertex => matches!(format, Protocol(ChatCompletions | GoogleGemini)),
            Self::ChatgptCodex => format == UpstreamFormat::parse(CHATGPT_CODEX.protocol),
        }
    }

    /// Rewrite a canonical upstream path (`/v1/chat/completions`,
    /// `/v1/embeddings`, …) for this transport, for the transports whose rule is
    /// expressible as a path rewrite alone.
    pub fn upstream_path<'a>(&self, canonical: &'a str) -> Cow<'a, str> {
        match self {
            Self::Default => Cow::Borrowed(canonical),
            Self::AzureOpenAi | Self::AzureOpenAiEntra => {
                Cow::Owned(format!("{AZURE_PREFIX}{canonical}"))
            }
            Self::AwsBedrock => Cow::Owned(format!("{BEDROCK_PREFIX}{canonical}")),
            // Vertex's base already carries the API version, so the canonical
            // `/v1` is replaced rather than prefixed.
            Self::GoogleVertex => match canonical.strip_prefix("/v1/") {
                Some(rest) => Cow::Owned(format!("{VERTEX_OPENAI_SEGMENT}/{rest}")),
                None => Cow::Owned(format!("{VERTEX_OPENAI_SEGMENT}{canonical}")),
            },
            // A path the backend does not serve keeps its canonical spelling;
            // the forward refuses it before a URL is built
            // ([`SignInBackend::vendor_path`]).
            Self::ChatgptCodex => match CHATGPT_CODEX.vendor_path(canonical) {
                Some(vendor) => Cow::Borrowed(vendor),
                None => Cow::Borrowed(canonical),
            },
        }
    }

    /// Build the full upstream URL for a canonical path.
    ///
    /// The `default` transport concatenates verbatim — that is long-standing
    /// behaviour operators have configured around, and trimming it now would
    /// change where existing servers are called. Every other transport
    /// normalises the base first, because each vendor documents its own endpoint
    /// under more than one spelling and all of them must land on one URL rather
    /// than on a doubled prefix that 404s with nothing to point at.
    pub fn upstream_url(&self, base: &str, canonical_path: &str) -> String {
        match self {
            Self::Default => format!("{base}{canonical_path}"),
            Self::AzureOpenAi | Self::AzureOpenAiEntra => {
                let base = trim_base(base, &AZURE_BASE_SUFFIXES);
                format!("{base}{AZURE_PREFIX}{canonical_path}")
            }
            Self::AwsBedrock => {
                let base = trim_base(base, &BEDROCK_BASE_SUFFIXES);
                format!("{base}{BEDROCK_PREFIX}{canonical_path}")
            }
            Self::GoogleVertex | Self::ChatgptCodex => {
                let base = base.trim_end_matches('/');
                format!("{base}{}", self.upstream_path(canonical_path))
            }
        }
    }

    /// Build the model-addressed Gemini URL.
    ///
    /// `model` must already be percent-encoded as a single path segment — in
    /// BYOK pass-through it is client-controlled, and `proxy::client` owns that
    /// encoding so there is exactly one place it can be forgotten.
    ///
    /// Gemini is the one protocol whose address names the model, which is why
    /// this is a method of its own rather than a canonical path: there is no
    /// `/v1/...` spelling to rewrite.
    pub fn gemini_url(&self, base: &str, encoded_model: &str, is_streaming: bool) -> String {
        let action = if is_streaming { "streamGenerateContent" } else { "generateContent" };
        let query = if is_streaming { "?alt=sse" } else { "" };
        match self {
            Self::GoogleVertex => {
                let base = base.trim_end_matches('/');
                format!(
                    "{base}/publishers/{VERTEX_GEMINI_PUBLISHER}/models/{encoded_model}:{action}{query}"
                )
            }
            // The Gemini Developer API's own shape. The Azure and Bedrock
            // transports refuse this protocol where it is set, so they never
            // reach here; concatenating verbatim keeps the default path's
            // long-standing behaviour byte-identical.
            Self::Default | Self::AzureOpenAi | Self::AzureOpenAiEntra | Self::AwsBedrock | Self::ChatgptCodex => {
                format!("{base}/v1beta/models/{encoded_model}:{action}{query}")
            }
        }
    }

    /// The header name this transport carries a raw credential in, for the
    /// transports that decide it themselves. `None` means the header is
    /// protocol-decided (see `UpstreamClient::forward`).
    ///
    /// Both Azure variants answer `api-key`: it is the credential header the
    /// Foundry v1 reference documents, and it is also the right destination for
    /// a BYOK client's own Azure key. Bedrock answers `None` — its API key is an
    /// ordinary bearer token on an OpenAI-shaped surface, which is exactly what
    /// the protocol default already sends. A minted *token* is a bearer
    /// credential and is applied separately, since minting is fallible and async.
    pub fn raw_credential_header(&self) -> Option<&'static str> {
        match self {
            Self::Default | Self::AwsBedrock => None,
            Self::AzureOpenAi | Self::AzureOpenAiEntra => Some("api-key"),
            // Vertex accepts only OAuth bearer tokens. Naming the header keeps
            // the credential on the transport's own branch rather than the
            // protocol-decided one, which would otherwise send the whole
            // service-account document in an `x-goog-api-key` header.
            Self::GoogleVertex => Some("authorization"),
            // A sign-in is a bearer token; the client's own value is carried as
            // sent.
            Self::ChatgptCodex => Some("authorization"),
        }
    }
}

/// Strip a trailing slash and any one of `suffixes` an operator pasted in.
fn trim_base<'a>(base: &'a str, suffixes: &[&str]) -> &'a str {
    let mut base = base.trim_end_matches('/');
    for suffix in suffixes {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped.trim_end_matches('/');
            break;
        }
    }
    base
}

/// Decoding from the DB's `TEXT` column. Infallible by design — an unrecognised
/// value degrades to `default` with a warning rather than failing a config build
/// and stalling the whole tenant's sync (`From` also gives us the `TryFrom`
/// sqlx's `try_from` attribute needs).
impl From<String> for UpstreamTransport {
    fn from(s: String) -> Self {
        Self::from_str_relaxed(&s)
    }
}

impl std::fmt::Display for UpstreamTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_transport_leaves_every_canonical_path_alone() {
        let t = UpstreamTransport::Default;
        for path in [
            "/v1/chat/completions",
            "/v1/responses",
            "/v1/messages",
            "/v1/embeddings",
            "/v1/audio/speech",
            "/v1/images/generations",
        ] {
            assert_eq!(t.upstream_path(path), path);
            assert_eq!(t.upstream_url("https://api.openai.com", path), format!("https://api.openai.com{path}"));
        }
    }

    #[test]
    fn azure_prefixes_every_canonical_path_including_media() {
        for t in [UpstreamTransport::AzureOpenAi, UpstreamTransport::AzureOpenAiEntra] {
            assert_eq!(t.upstream_path("/v1/chat/completions"), "/openai/v1/chat/completions");
            assert_eq!(t.upstream_path("/v1/responses"), "/openai/v1/responses");
            assert_eq!(t.upstream_path("/v1/embeddings"), "/openai/v1/embeddings");
            assert_eq!(t.upstream_path("/v1/audio/transcriptions"), "/openai/v1/audio/transcriptions");
            assert_eq!(t.upstream_path("/v1/images/generations"), "/openai/v1/images/generations");
            assert_eq!(t.upstream_path("/v1/models"), "/openai/v1/models");
        }
    }

    /// Microsoft documents the endpoint both as the bare resource host and as
    /// `.../openai/v1/` (the `base_url` their OpenAI-client samples use), so an
    /// operator can legitimately paste either. All spellings must land on one
    /// URL — a doubled prefix would 404 with nothing to point at.
    #[test]
    fn azure_normalises_every_documented_base_spelling() {
        let t = UpstreamTransport::AzureOpenAi;
        let expected = "https://res.openai.azure.com/openai/v1/chat/completions";
        for base in [
            "https://res.openai.azure.com",
            "https://res.openai.azure.com/",
            "https://res.openai.azure.com/openai",
            "https://res.openai.azure.com/openai/",
            "https://res.openai.azure.com/openai/v1",
            "https://res.openai.azure.com/openai/v1/",
        ] {
            assert_eq!(t.upstream_url(base, "/v1/chat/completions"), expected, "base: {base}");
        }
        // A Foundry-flavoured host is the same shape.
        assert_eq!(
            t.upstream_url("https://res.services.ai.azure.com/openai/v1/", "/v1/responses"),
            "https://res.services.ai.azure.com/openai/v1/responses"
        );
    }

    /// A host that merely *contains* the suffix text elsewhere must not be
    /// trimmed — only a genuine trailing path segment is stripped.
    #[test]
    fn base_normalisation_only_strips_a_trailing_segment() {
        let t = UpstreamTransport::AzureOpenAi;
        assert_eq!(
            t.upstream_url("https://openai.internal.example/gw", "/v1/chat/completions"),
            "https://openai.internal.example/gw/openai/v1/chat/completions"
        );
    }

    #[test]
    fn bedrock_prefixes_every_canonical_path() {
        let t = UpstreamTransport::AwsBedrock;
        assert_eq!(t.upstream_path("/v1/chat/completions"), "/openai/v1/chat/completions");
        assert_eq!(t.upstream_path("/v1/responses"), "/openai/v1/responses");
        assert_eq!(t.upstream_path("/v1/models"), "/openai/v1/models");
        assert_eq!(
            t.upstream_url("https://bedrock-runtime.us-east-1.amazonaws.com", "/v1/chat/completions"),
            "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions"
        );
    }

    /// AWS documents the same endpoint three ways — the Responses reference as
    /// `.../openai/v1`, the Chat Completions reference as `.../v1`, and the
    /// endpoint table as the bare host. An operator may paste any of them.
    #[test]
    fn bedrock_normalises_every_documented_base_spelling() {
        let t = UpstreamTransport::AwsBedrock;
        let expected = "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions";
        for base in [
            "https://bedrock-runtime.us-east-1.amazonaws.com",
            "https://bedrock-runtime.us-east-1.amazonaws.com/",
            "https://bedrock-runtime.us-east-1.amazonaws.com/v1",
            "https://bedrock-runtime.us-east-1.amazonaws.com/v1/",
            "https://bedrock-runtime.us-east-1.amazonaws.com/openai",
            "https://bedrock-runtime.us-east-1.amazonaws.com/openai/",
            "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1",
            "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/",
        ] {
            assert_eq!(t.upstream_url(base, "/v1/chat/completions"), expected, "base: {base}");
        }
    }

    /// Vertex's base already names the API version, the project and the
    /// location, so the canonical `/v1` is replaced by the openapi mount rather
    /// than prefixed — `/v1/v1/chat/completions` would 404.
    #[test]
    fn vertex_mounts_openai_paths_under_the_openapi_endpoint() {
        let t = UpstreamTransport::GoogleVertex;
        let base = "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1";
        assert_eq!(
            t.upstream_url(base, "/v1/chat/completions"),
            format!("{base}/endpoints/openapi/chat/completions")
        );
        assert_eq!(
            t.upstream_url(&format!("{base}/"), "/v1/chat/completions"),
            format!("{base}/endpoints/openapi/chat/completions")
        );
        assert_eq!(
            t.upstream_url(base, "/v1/embeddings"),
            format!("{base}/endpoints/openapi/embeddings")
        );
    }

    #[test]
    fn vertex_addresses_gemini_by_publisher_and_model() {
        let t = UpstreamTransport::GoogleVertex;
        let base = "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1";
        assert_eq!(
            t.gemini_url(base, "gemini-2.5-flash", false),
            format!("{base}/publishers/google/models/gemini-2.5-flash:generateContent")
        );
        assert_eq!(
            t.gemini_url(&format!("{base}/"), "gemini-2.5-flash", true),
            format!("{base}/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse")
        );
    }

    /// The Gemini Developer API's own URL must not move when a Vertex arm is
    /// added beside it — this is the shape every existing Gemini server uses.
    #[test]
    fn default_gemini_url_is_the_developer_api_shape() {
        let t = UpstreamTransport::Default;
        assert_eq!(
            t.gemini_url("https://x.test", "gemini-2.5-flash", false),
            "https://x.test/v1beta/models/gemini-2.5-flash:generateContent"
        );
        assert_eq!(
            t.gemini_url("https://x.test", "gemini-2.5-flash", true),
            "https://x.test/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );
    }

    /// The ChatGPT backend serves Responses and the model catalogue under its
    /// base, without the canonical `/v1`; nothing else is mapped, so a path it
    /// does not serve is caught by `vendor_path` before any URL is built.
    #[test]
    fn chatgpt_codex_maps_its_two_paths_and_no_other() {
        let t = UpstreamTransport::ChatgptCodex;
        let base = "https://chatgpt.com/backend-api/codex";
        assert_eq!(t.upstream_url(base, "/v1/responses"), format!("{base}/responses"));
        assert_eq!(t.upstream_url(&format!("{base}/"), "/v1/responses"), format!("{base}/responses"));
        assert_eq!(t.upstream_url(base, "/v1/models"), format!("{base}/models"));
        for unserved in ["/v1/chat/completions", "/v1/messages", "/v1/embeddings", "/v1/files", "/v1/responses/compact"] {
            assert_eq!(CHATGPT_CODEX.vendor_path(unserved), None, "{unserved}");
        }
        assert_eq!(CHATGPT_CODEX.vendor_path("/v1/responses"), Some("/responses"));
    }

    /// The host set admits the backend's own hosts in any case and with a
    /// trailing dot, and a dot-anchored subdomain — and nothing that merely
    /// contains or extends one of them.
    #[test]
    fn chatgpt_codex_admits_its_hosts_and_no_lookalike() {
        let b = &CHATGPT_CODEX;
        for host in ["chatgpt.com", "ChatGPT.com", "chatgpt.com.", "gov.chatgpt.com", "eu.chatgpt.com", "chat.openai.com"] {
            assert!(b.admits_host(host), "{host}");
        }
        for host in [
            "chatgpt.com.example",
            "evilchatgpt.com",
            ".chatgpt.com",
            "chatgpt-staging.com",
            "openai.com",
            "api.openai.com",
            "chat.openai.com.example",
            "",
        ] {
            assert!(!b.admits_host(host), "{host}");
        }
        assert!(b.admits_url("https://chatgpt.com/backend-api/codex"));
        assert!(b.admits_url("https://gov.chatgpt.com/backend-api/codex"));
        assert!(b.admits_url("https://chatgpt.com:8443/backend-api/codex"));
        for url in [
            "http://chatgpt.com/backend-api/codex",
            "https://user:pw@chatgpt.com/backend-api/codex",
            "https://chatgpt.com.example/backend-api/codex",
            "https://api.openai.com/v1",
            "not a url",
        ] {
            assert!(!b.admits_url(url), "{url}");
        }
    }

    #[test]
    fn wire_spellings_round_trip() {
        for t in UpstreamTransport::ALL {
            assert_eq!(UpstreamTransport::from_str_relaxed(t.as_str()), t);
            assert_eq!(
                serde_json::to_value(t).unwrap(),
                serde_json::Value::String(t.as_str().to_string())
            );
        }
    }

    #[test]
    fn unknown_and_empty_transports_fall_back_to_default() {
        assert_eq!(UpstreamTransport::from_str_relaxed(""), UpstreamTransport::Default);
        assert_eq!(UpstreamTransport::from_str_relaxed("  "), UpstreamTransport::Default);
        assert_eq!(UpstreamTransport::from_str_relaxed("nonsense"), UpstreamTransport::Default);
    }

    #[test]
    fn each_transport_names_its_own_credential_carrier() {
        assert_eq!(UpstreamTransport::Default.raw_credential_header(), None);
        assert_eq!(UpstreamTransport::AzureOpenAi.raw_credential_header(), Some("api-key"));
        assert_eq!(UpstreamTransport::AzureOpenAiEntra.raw_credential_header(), Some("api-key"));
        // A Bedrock API key is an ordinary bearer token on an OpenAI-shaped
        // surface, which is precisely what the protocol default already sends.
        assert_eq!(UpstreamTransport::AwsBedrock.raw_credential_header(), None);
        assert_eq!(UpstreamTransport::GoogleVertex.raw_credential_header(), Some("authorization"));
        assert_eq!(UpstreamTransport::ChatgptCodex.raw_credential_header(), Some("authorization"));

        assert!(!UpstreamTransport::Default.owns_url());
        for t in UpstreamTransport::ALL.into_iter().filter(|t| *t != UpstreamTransport::Default) {
            assert!(t.owns_url(), "{t} must own its URL");
        }

        for t in UpstreamTransport::ALL {
            assert_eq!(
                t.publishes_model_list(),
                !matches!(t, UpstreamTransport::GoogleVertex | UpstreamTransport::ChatgptCodex),
                "{t}"
            );
            assert_eq!(t.pass_through_only(), t == UpstreamTransport::ChatgptCodex, "{t}");
            assert_eq!(
                t.credential_is_document(),
                matches!(t, UpstreamTransport::AzureOpenAiEntra | UpstreamTransport::GoogleVertex),
                "{t}"
            );
            assert_eq!(t.mints_token(), t.credential_is_document(), "{t}");
        }
    }

    /// The protocol each transport can carry, stated as the whole matrix so a
    /// widened rule has to be written down rather than fall out of a `_` arm.
    #[test]
    fn protocol_matrix_is_exhaustive() {
        const PROTOCOLS: [&str; 5] =
            ["chat_completions", "responses", "anthropic_messages", "google_gemini", "systemone"];
        let allowed = |t: UpstreamTransport| {
            PROTOCOLS.into_iter().filter(|p| t.allows_format(p)).collect::<Vec<_>>()
        };
        assert_eq!(allowed(UpstreamTransport::Default), PROTOCOLS);
        assert_eq!(
            allowed(UpstreamTransport::AzureOpenAi),
            ["chat_completions", "responses"]
        );
        assert_eq!(
            allowed(UpstreamTransport::AzureOpenAiEntra),
            ["chat_completions", "responses"]
        );
        assert_eq!(allowed(UpstreamTransport::AwsBedrock), ["chat_completions", "responses"]);
        assert_eq!(
            allowed(UpstreamTransport::GoogleVertex),
            ["chat_completions", "google_gemini"]
        );
        assert_eq!(allowed(UpstreamTransport::ChatgptCodex), ["responses"]);
        // An unknown protocol is never carried by a transport that names its set.
        for t in UpstreamTransport::ALL.into_iter().filter(|t| *t != UpstreamTransport::Default) {
            assert!(!t.allows_format("converse"), "{t}");
        }
    }
}
