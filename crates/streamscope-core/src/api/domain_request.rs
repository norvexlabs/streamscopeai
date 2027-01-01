//! Protocol-agnostic domain request — canonical form for hub-and-spoke translation.
//!
//! Each of the 4 API protocols (Anthropic Messages, OpenAI ChatCompletions, OpenAI Responses,
//! Google Gemini) converts to/from this single canonical form. O(n) conversions instead of O(n²).

use std::collections::{BTreeMap, HashMap};

use bytes::Bytes;
use serde_json::Value;

use crate::api::chat::{ChatCompletionsRequest, ResponseFormat, StopCondition};
use crate::api::domain::{
    ContentPart, CustomToolCall, FunctionDef, ImageUrl, InputAudioData, Message, MessageContent,
    ResponseInput, Tool, ToolCall,
};
use crate::api::messages::{
    AnthropicContent, AnthropicMessage, AnthropicTool, CacheControl, ContentBlock, ImageSource,
    MessagesRequest, SystemBlock, SystemPrompt, ThinkingConfig, ToolResultBlock, ToolResultContent, block_citations,
    citations_extra,
};
use crate::api::gemini::{
    GeminiContent, GeminiFunctionCallData, GeminiFunctionDecl,
    GeminiFunctionResponseData, GeminiGenerationConfig, GeminiPart,
    GeminiRequest, GeminiThinkingConfig, GeminiTool,
};
use crate::api::responses::ResponsesRequest;
use crate::api::tool_choice::DomainToolChoice;
use crate::audit::BlobType;
use crate::api::sse::ApiVersion;
use crate::api::ApiRequest;
use crate::error::AppError;

// ─── Types ───

/// Carry a protocol-native request parameter the domain does not model into
/// [`DomainRequest::extra`], under a protocol-prefixed key.
///
/// Invariant to preserve: `extra` is a `#[serde(flatten)]` catch-all, so it
/// holds only fields the wire struct did **not** name. Every *typed* field that
/// can change the model's answer must be lifted here explicitly, or it becomes
/// invisible to everything reading the domain view — most sharply
/// `not_carried_to`, which names a lifted knob a translation drops. `None` is
/// not inserted: an absent parameter must read as one that was never sent.
///
/// The prefix keeps these out of the way of genuine unknown-field passthrough
/// and marks provenance. Nothing reads any of them back on the Chat Completions,
/// Anthropic or Responses translation paths — a same-protocol forward
/// re-serializes the wire struct itself, and a substitution round re-translated
/// from the domain restores the client's parameters from that wire struct
/// (`ApiRequest::carry_knobs_onto`), so they need no restoration here. Four
/// `gemini_*` keys predate this helper and *are* restored by `translate_to`
/// (`gemini_top_k`, `gemini_presence_penalty`, `gemini_frequency_penalty`,
/// `gemini_seed`); the rest, including the newer `gemini_*` ones, exist so a
/// translation that drops them names them.
fn push_wire_param<T: Into<Value>>(
    extra: &mut BTreeMap<String, Value>,
    key: &str,
    value: Option<T>,
) {
    if let Some(v) = value {
        extra.insert(key.to_string(), v.into());
    }
}

#[derive(Debug, Clone)]
pub struct DomainRequest {
    pub model: String,
    pub system_prompt: Option<DomainSystemPrompt>,
    pub messages: Vec<DomainMessage>,
    pub tools: Option<Vec<DomainTool>>,
    /// Settled at the parser — see [`DomainToolChoice`].
    pub tool_choice: Option<DomainToolChoice>,
    /// Whether the model may issue several tool calls in one turn. Chat and
    /// Responses carry it top-level (`parallel_tool_calls`), Anthropic inside
    /// its choice (`disable_parallel_tool_use`); Gemini has no switch.
    pub parallel_tool_calls: Option<bool>,
    pub stream: Option<bool>,
    pub max_output_tokens: Option<u32>,
    pub temperature: Option<f64>,
    pub top_p: Option<f64>,
    /// What the client asked of the model's reasoning; `None` when it asked
    /// nothing, and the target's own default applies.
    pub reasoning: Option<ReasoningRequest>,
    /// What the walks need to know about the upstream they render for, set by
    /// the translation site for that target — never by a parser, which knows
    /// no target. See [`UpstreamFacts`].
    pub upstream: UpstreamFacts,
    /// What a Chat message carried that the domain does not model (its `name`,
    /// what a system, assistant or tool message carried beside its text), the
    /// members of an Anthropic or Gemini block, which the domain does not
    /// model (`chat_history_parts`, `anthropic_history_parts`,
    /// `gemini_history_parts`), and a Gemini system instruction's parts other
    /// than its text (`gemini_system_parts`): named by `not_carried_to` on a
    /// translation.
    /// Its own field, never a key in `extra`, which holds the
    /// client's own unknown fields — a client cannot write here.
    pub history_parts: Vec<Value>,
    pub stop_sequences: Option<Vec<String>>,
    /// Response format constraint (json_object, json_schema, text).
    /// Translated to `response_format` (ChatCompletions) or `text.format` (Responses API).
    pub response_format: Option<Value>,
    pub metadata: Option<Value>,
    pub store: Option<bool>,
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
pub enum DomainSystemPrompt {
    Text(String),
    Blocks(Vec<DomainSystemBlock>),
}

#[derive(Debug, Clone)]
pub struct DomainSystemBlock {
    pub text: String,
    pub cache_control: Option<CacheControl>,
    /// In-band client telemetry lifted from the block's text at inbound
    /// (see `lift_leading_telemetry`). Re-emitted or dropped per-target by
    /// `render_system_block`. Empty for protocols that have no recognizers yet.
    pub client_metadata: Vec<ClientMetadata>,
    /// The sources the block's text cites, as the client sent them (an
    /// Anthropic system block's `citations`): Anthropic's walk sends them
    /// back, any other names them (`anthropic_system_parts`).
    pub citations: Vec<Value>,
}

/// Outbound target for `DomainRequest::to_*`. Drives per-variant telemetry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConversionTarget {
    Anthropic,
    OpenAiChat,
    OpenAiResponses,
    Gemini,
}

impl ConversionTarget {
    /// Stable identifier used in `DroppedTelemetry.target`. Append-only.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAiChat => "openai_chat",
            Self::OpenAiResponses => "openai_responses",
            Self::Gemini => "gemini",
        }
    }

    pub fn from_api_version(v: ApiVersion) -> Self {
        match v {
            ApiVersion::AnthropicMessages => Self::Anthropic,
            ApiVersion::ChatCompletions => Self::OpenAiChat,
            ApiVersion::Responses => Self::OpenAiResponses,
            ApiVersion::GoogleGemini => Self::Gemini,
        }
    }
}

/// Inbound protocol a domain field was lifted from. Consumed by outbound
/// emitters to gate restoration of source-specific shapes (e.g. Responses-only
/// `original_type` on `DomainTool`, or `ClientMetadata::AnthropicBillingHeader`
/// on `DomainSystemBlock`) so a stray field on a tool/block whose source was
/// a different protocol can never leak onto a non-matching wire target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceProtocol {
    Anthropic,
    OpenAiChat,
    OpenAiResponses,
    Gemini,
}

impl SourceProtocol {
    /// True iff this source protocol is the same wire-format as `target`.
    /// Drives the first-gate drop: metadata recognized from source X only
    /// ever re-emits when the outbound target is also X — we never leak
    /// protocol-specific in-band markers across protocol boundaries.
    fn matches(self, target: ConversionTarget) -> bool {
        matches!(
            (self, target),
            (Self::Anthropic, ConversionTarget::Anthropic)
                | (Self::OpenAiChat, ConversionTarget::OpenAiChat)
                | (Self::OpenAiResponses, ConversionTarget::OpenAiResponses)
                | (Self::Gemini, ConversionTarget::Gemini)
        )
    }
}

/// Typed in-band client telemetry recognized at inbound. Lives on
/// `DomainSystemBlock.client_metadata`. The purpose of lifting it into typed
/// form is twofold: (1) keep the textual system prompt clean so it caches on
/// non-native upstreams, and (2) preserve the information for lossless
/// round-trip to the originating protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMetadata {
    /// Claude Code billing channel — `value` is the raw payload after
    /// `x-anthropic-billing-header: ` through end-of-line (without the
    /// trailing newline). The `source` field pins the origin protocol so
    /// a variant recognized from Anthropic never accidentally re-emits on
    /// an OpenAI/Gemini target (defensive: prevents future recognizer-table
    /// misconfigurations from leaking across protocols).
    AnthropicBillingHeader {
        source: SourceProtocol,
        value: String,
    },

    /// Header-shaped line we didn't recognize. Preserved so that
    /// `from_X → domain → to_X` stays byte-identical. Dropped on any
    /// non-matching target.
    Unknown {
        source: SourceProtocol,
        raw_line: String,
    },
}

/// Outbound action selected by `ClientMetadata::emit_for`.
pub enum Emission {
    /// Re-emit this line (with trailing newline) at the start of the block.
    Prepend(String),
    /// No equivalent on the target; caller records a `DroppedTelemetry`.
    Drop,
    // `Convert(String)` reserved for future per-target mapping.
}

impl ClientMetadata {
    /// Decide how this metadata is rendered for `target`.
    ///
    /// Two layered checks:
    /// 1. **Source gate** — metadata lifted from source X only ever re-emits
    ///    on outbound target X. Cross-protocol emission is always dropped.
    /// 2. **Variant gate** — named protocol-specific variants
    ///    (e.g. `AnthropicBillingHeader`) additionally require that their
    ///    source is the protocol they are named for. This is defensive:
    ///    if a future recognizer-table misconfiguration ever lifted this
    ///    variant from the wrong source, we still refuse to emit it.
    pub fn emit_for(&self, target: ConversionTarget) -> Emission {
        if !self.source().matches(target) {
            return Emission::Drop;
        }
        match self {
            Self::AnthropicBillingHeader { source, value } => {
                if *source != SourceProtocol::Anthropic {
                    return Emission::Drop;
                }
                Emission::Prepend(format!("x-anthropic-billing-header: {value}\n"))
            }
            Self::Unknown { raw_line, .. } => Emission::Prepend(format!("{raw_line}\n")),
        }
    }

    /// Source protocol the metadata was lifted from.
    pub fn source(&self) -> SourceProtocol {
        match self {
            Self::AnthropicBillingHeader { source, .. } => *source,
            Self::Unknown { source, .. } => *source,
        }
    }

    /// Short, stable identifier for audit/UI chips. Append-only — add new
    /// variants' kinds here, never rename.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::AnthropicBillingHeader { .. } => "anthropic_billing_header",
            Self::Unknown { .. } => "unknown_header_line",
        }
    }
}

/// One audit entry per piece of client telemetry that had no equivalent on
/// the outbound target. Surfaced on `TransformDiff.telemetry_dropped` and
/// rendered as a chip in the session UI.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema, PartialEq, Eq)]
pub struct DroppedTelemetry {
    /// Stable kind identifier from `ClientMetadata::kind`.
    pub kind: String,
    /// Outbound target identifier from `ConversionTarget::as_str`.
    pub target: String,
}

// ─── Client telemetry recognizers (per source protocol) ───

/// Recognizer callback signature. Receives the payload after the prefix and
/// the source protocol (injected by `lift_leading_telemetry` from the
/// recognizer-table's origin), and returns the typed variant.
type Recognizer = fn(&str, SourceProtocol) -> ClientMetadata;

/// Per-source recognizer tables. Anchored to column 0 — `lift_leading_telemetry`
/// strips matches from the start of a system-block text, consuming each
/// matched line through its trailing `\n`. Adding a new pattern is one line
/// here; no converter body touches required.
static ANTHROPIC_RECOGNIZERS: &[(&str, Recognizer)] = &[
    ("x-anthropic-billing-header: ", |rest, source| {
        ClientMetadata::AnthropicBillingHeader {
            source,
            value: rest.to_string(),
        }
    }),
    // Future: ("anthropic-beta: ", ...), ("x-stainless-...: ", ...), etc.
];

// Future tables (kept empty for symmetry — populate as we observe real cases):
// static OPENAI_CHAT_RECOGNIZERS:      &[(&str, Recognizer)] = &[];
// static OPENAI_RESPONSES_RECOGNIZERS: &[(&str, Recognizer)] = &[];
// static GEMINI_RECOGNIZERS:           &[(&str, Recognizer)] = &[];

/// Split at the first `\n`. Returns `(line_without_newline, tail_starting_after_newline)`.
/// If there is no newline, returns `(input, "")`.
fn split_line(s: &str) -> (&str, &str) {
    match s.find('\n') {
        None => (s, ""),
        Some(idx) => (&s[..idx], &s[idx + 1..]),
    }
}

/// `^[a-z][a-z0-9-]*: ...` — a conservative match for pseudo-HTTP-header lines.
/// Narrow enough not to swallow real prompt content (which normally starts
/// with capitals, `#`, bullets, etc.) while being broad enough to capture
/// Unknown variants for lossless round-trip on the originating protocol.
fn looks_like_header_line(s: &str) -> bool {
    let Some(end) = s.find(':') else {
        return false;
    };
    let head = &s[..end];
    if head.is_empty() {
        return false;
    }
    if !head.starts_with(|c: char| c.is_ascii_lowercase()) {
        return false;
    }
    if !head
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return false;
    }
    s.as_bytes().get(end + 1) == Some(&b' ')
}

/// Lift any leading telemetry lines from `text` into typed `ClientMetadata`.
///
/// Recognized prefixes (from `recognizers`) produce their dedicated variant.
/// Unrecognized-but-header-shaped leading lines are preserved as
/// `ClientMetadata::Unknown { source, raw_line }` so that `from_X → domain →
/// to_X` is byte-identical.
///
/// Processing is strictly prefix-only: the first line that is neither a
/// recognized prefix nor header-shaped terminates the scan, and everything
/// from that line onward becomes the returned `text`. We never strip from
/// the middle of a block.
pub fn lift_leading_telemetry(
    text: &str,
    recognizers: &[(&str, Recognizer)],
    source: SourceProtocol,
) -> (String, Vec<ClientMetadata>) {
    let mut lifted = Vec::new();
    let mut cursor = text;
    loop {
        // Known recognizer?
        let matched = recognizers.iter().find_map(|(prefix, ctor)| {
            cursor.strip_prefix(prefix).map(|rest| {
                let (line, tail) = split_line(rest);
                (ctor(line, source), tail)
            })
        });
        if let Some((md, tail)) = matched {
            lifted.push(md);
            cursor = tail.trim_start_matches('\n');
            continue;
        }
        // Unknown but header-shaped — preserve for lossless round-trip.
        if looks_like_header_line(cursor) {
            let (line, tail) = split_line(cursor);
            lifted.push(ClientMetadata::Unknown {
                source,
                raw_line: line.to_string(),
            });
            cursor = tail.trim_start_matches('\n');
            continue;
        }
        break;
    }
    (cursor.to_string(), lifted)
}

/// Render a `DomainSystemBlock` for `target`: prepend any keepable
/// `ClientMetadata`, and record a `DroppedTelemetry` for each variant that
/// has no equivalent on `target`.
pub fn render_system_block(
    block: &DomainSystemBlock,
    target: ConversionTarget,
) -> (String, Vec<DroppedTelemetry>) {
    let mut prefix = String::new();
    let mut dropped = Vec::new();
    for md in &block.client_metadata {
        match md.emit_for(target) {
            Emission::Prepend(s) => prefix.push_str(&s),
            Emission::Drop => dropped.push(DroppedTelemetry {
                kind: md.kind().to_string(),
                target: target.as_str().to_string(),
            }),
        }
    }
    (format!("{prefix}{}", block.text), dropped)
}

/// Compute the set of `DroppedTelemetry` entries that will be produced when
/// rendering `domain`'s system prompt for `target`. Pure function of the
/// `client_metadata` and target — kept in sync with `render_system_block`
/// by virtue of calling `ClientMetadata::emit_for`.
///
/// Called from the proxy pipeline to populate `TransformDiff.telemetry_dropped`
/// without re-running translation.
pub fn compute_telemetry_drops(
    domain: &DomainRequest,
    target: ConversionTarget,
) -> Vec<DroppedTelemetry> {
    let Some(DomainSystemPrompt::Blocks(blocks)) = &domain.system_prompt else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for b in blocks {
        for md in &b.client_metadata {
            if matches!(md.emit_for(target), Emission::Drop) {
                out.push(DroppedTelemetry {
                    kind: md.kind().to_string(),
                    target: target.as_str().to_string(),
                });
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct DomainMessage {
    pub role: DomainRole,
    pub content: Vec<DomainContentBlock>,
}

#[derive(Debug, Clone)]
pub enum DomainRole {
    User,
    Assistant,
    /// A `system`-role message that lives *inside* the `messages` array — as
    /// opposed to the request's dedicated system channel (`DomainRequest.
    /// system_prompt`). Anthropic clients (e.g. Claude Code's Skill catalog)
    /// and the OpenAI Responses API both place such messages in-array; OpenAI's
    /// `developer` role collapses here too. Targets without an in-array system
    /// role (Anthropic, Gemini) fold this text into their system field.
    System {
        /// The message's own members beside its role and content, as the
        /// client wrote them — an Anthropic system message's `output_config`
        /// (per-message effort) and `clear_at`. The domain does not model
        /// them: the Anthropic walk re-rendering the client's own request
        /// renders the message in place with them
        /// ([`UpstreamFacts::rerenders_client_request`]); every other walk
        /// folds its text into the system channel, and a translation names
        /// each member as not carried (`anthropic_history_parts`).
        members: BTreeMap<String, Value>,
    },
    Tool {
        tool_call_id: String,
        is_error: Option<bool>,
        /// The result's own prompt-cache breakpoint (Anthropic's
        /// `tool_result.cache_control`); its inner blocks carry theirs.
        cache_control: Option<CacheControl>,
    },
}

impl DomainRole {
    /// An in-array system message with no member beyond its content.
    pub fn system() -> Self {
        Self::System { members: BTreeMap::new() }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DomainContentBlock {
    Text {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
        /// The sources the text cites, each as the client sent it (an Anthropic
        /// `TextCitationParam`: a quote, `cited_text`, and where it is from).
        /// Only Anthropic has a channel for them: its walk sends them back, any
        /// other names them. An edit of the text drops them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schema(value_type = Vec<Object>)]
        citations: Vec<Value>,
    },
    Image {
        data: String,
        media_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
        /// The detail the model is to see the image at, as the client set it
        /// (Chat `image_url.detail`, Responses `input_image.detail`). Chat and
        /// Responses have a place for it: their walks send it, any other names it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    ToolUse {
        id: String,
        name: String,
        /// Parsed tool-call arguments. `Value::Null` when the wire string failed JSON parse —
        /// consult `input_raw` for what the model actually emitted in that case.
        #[schema(value_type = Object)]
        input: Value,
        /// Raw argument string as emitted on the wire (OpenAI `function.arguments`).
        /// Populated by `from_chat_completions` / `from_responses` to preserve the original
        /// bytes for malformed-JSON diagnostics. `None` after `from_anthropic` / `from_gemini`
        /// (their wire formats carry arguments as an object, not a string).
        ///
        /// On **cross-protocol outbound** (e.g. Anthropic-shaped `DomainRequest` →
        /// `to_chat_completions`), `input_raw` is regenerated from `input` via
        /// `serde_json::to_string`; the result is semantically equivalent but loses any
        /// client-supplied formatting quirks (whitespace, key order). Same-protocol
        /// round-trips for OpenAI Chat / Responses preserve the original bytes verbatim.
        #[serde(skip_serializing_if = "Option::is_none")]
        input_raw: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
        /// The opaque `thoughtSignature` Gemini put on the call's part. Only
        /// Gemini signs a call, so only a Gemini target is sent it back; every
        /// other target leaves it behind, as it does another provider's
        /// thinking signature.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    ToolResult {
        tool_use_id: String,
        /// Nested blocks — a tool result carries content of its own. The schema
        /// stops here rather than unfolding the union into itself forever.
        #[schema(no_recursion)]
        content: Vec<DomainContentBlock>,
        #[serde(skip_serializing_if = "Option::is_none")]
        is_error: Option<bool>,
    },
    Document {
        data: String,
        media_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        /// The document's citation settings as the client sent them, in its protocol's shape.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[schema(value_type = Option<Object>)]
        citations: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
        /// Nested content blocks — for Anthropic `source.type = "content"`.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[schema(value_type = Option<Object>)]
        nested_content: Option<Value>,
        /// The detail the model is to read the file at, as the client set it
        /// (a Responses `input_file`'s `detail`). Only Responses has a place
        /// for it: its walk sends it, any other names it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    Thinking {
        thinking: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        /// The protocol whose upstream produced `signature`: a signature is
        /// opaque to every other provider, which refuses it, so a walk sends
        /// it only to that protocol ([`DomainContentBlock::signed_for`]).
        /// `None` with no signature.
        #[serde(skip)]
        signed_by: Option<ApiVersion>,
    },
    /// Base64 audio input (OpenAI `input_audio` content part).
    Audio {
        data: String,
        format: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
    },
    /// A video clip: its bytes (`data`, base64, under `media_type`) or, with
    /// `data` empty, its URL (`url`, `media_type` the type the client stated,
    /// if any). Read from a Chat `video_url` part (the llama.cpp / vLLM
    /// extension — OpenAI's Chat spec has no video part) and a Gemini
    /// `inlineData` / `fileData` part of a `video/*` type. Chat and Gemini
    /// walks send it; Responses and Anthropic have no video input, so their
    /// walks name it.
    Video {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        data: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        media_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
        /// The Gemini part's members beside the clip, as the client wrote them
        /// (`videoMetadata` — its interval and frame rate — `mediaProcessing`,
        /// …): only Gemini has a place for them, so its walk sends them and
        /// [`DomainRequest::not_carried_to`] names them on any other target.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[schema(value_type = Object)]
        members: BTreeMap<String, Value>,
    },
    /// Opaque file reference — provider file IDs or URLs that can't be inlined.
    File {
        #[serde(skip_serializing_if = "Option::is_none")]
        file_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        filename: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
        /// The detail the model is to read the file at — see
        /// [`DomainContentBlock::Document`]'s.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// Streamscope-synthesized reference to a stored media blob.
    ///
    /// Produced post-capture by `strip_media_from_messages` when inline media
    /// (image, audio, document, file) is extracted to `audit_media_blobs` and
    /// replaced with `{type: "blob_ref", content_hash, media_type, size_bytes, blob_type}`
    /// in stored message JSON, and built by the media capture for a media call's
    /// uploaded and generated files. A `BlobRef` reaching `to_*` (a client that
    /// sent such a part itself) is forwarded as its raw JSON, never resolved to
    /// stored bytes. Parsed from a message only when `content_hash` is a SHA-256.
    BlobRef {
        content_hash: String,
        media_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        size_bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        blob_type: Option<BlobType>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
    },
    /// Streamscope-synthesized placeholder for media that was stripped without storing.
    ///
    /// Produced post-capture by `strip_media_from_messages` when blob storage is disabled
    /// or the payload exceeds `media_blob_max_size_mb`. Read-path-only; forward pipeline
    /// should never encounter this block.
    Stripped {
        #[serde(skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        size_bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Unrecognized content block — preserved as raw JSON for lossless pass-through.
    ///
    /// Invariant: parsers must produce `Unknown { value: raw_value }` for any unrecognized
    /// `type` field. Never silently dropped. UI renders via the shared `<RawJsonBlock>`
    /// component. `to_*` serializes back to the original JSON verbatim.
    Unknown {
        /// The unrecognised block exactly as it arrived.
        #[schema(value_type = Object)]
        value: Value,
    },
}

impl DomainContentBlock {
    /// Construct an Unknown block. Preferred over direct struct-literal construction
    /// so future changes to the variant's fields only touch this helper.
    pub fn unknown(v: Value) -> Self {
        Self::Unknown { value: v }
    }

    /// The block's prompt-cache breakpoint field, on a kind that has one.
    fn breakpoint_mut(&mut self) -> Option<&mut Option<CacheControl>> {
        match self {
            Self::Text { cache_control, .. }
            | Self::Image { cache_control, .. }
            | Self::ToolUse { cache_control, .. }
            | Self::Document { cache_control, .. }
            | Self::Audio { cache_control, .. }
            | Self::Video { cache_control, .. }
            | Self::File { cache_control, .. }
            | Self::BlobRef { cache_control, .. } => Some(cache_control),
            _ => None,
        }
    }

    /// The block's own prompt-cache breakpoint, if it marks one.
    fn breakpoint(&self) -> Option<&CacheControl> {
        match self {
            Self::Text { cache_control, .. }
            | Self::Image { cache_control, .. }
            | Self::ToolUse { cache_control, .. }
            | Self::Document { cache_control, .. }
            | Self::Audio { cache_control, .. }
            | Self::Video { cache_control, .. }
            | Self::File { cache_control, .. }
            | Self::BlobRef { cache_control, .. } => cache_control.as_ref(),
            _ => None,
        }
    }

    /// The breakpoint a marker sent in the block's place keeps: its own, or —
    /// for a part the parser kept as the client's — its `cache_control` (a
    /// Responses part's `prompt_cache_breakpoint` goes with the part, which is
    /// named).
    fn marker_breakpoint(&self) -> Option<CacheControl> {
        match self {
            Self::Unknown { value } => value.get("cache_control").and_then(|c| serde_json::from_value(c.clone()).ok()),
            b => b.breakpoint().cloned(),
        }
    }

    /// How many prompt-cache breakpoints the block marks: its own, those of
    /// the blocks it holds, or — for a part the parser kept as the client's —
    /// the one that part marks.
    fn breakpoints(&self) -> usize {
        match self {
            Self::ToolResult { content, .. } => content.iter().map(Self::breakpoints).sum(),
            b => usize::from(b.marker_breakpoint().is_some()),
        }
    }

    /// Whether the Anthropic walk leaves the block out, its breakpoint with
    /// it — what [`DomainRequest::anthropic_tool_result`] skips in a tool
    /// result: an empty text, which Anthropic refuses, and an empty text
    /// document — the predicate that walk skips by. (Anything else it does
    /// not carry goes as a marker keeping the breakpoint, in a tool result and
    /// a message alike.)
    fn anthropic_leaves_out(&self, in_tool_result: bool) -> bool {
        match self {
            Self::Text { text, .. } => in_tool_result && text.is_empty(),
            Self::Document { data, media_type, .. } => in_tool_result && data.is_empty() && media_type.starts_with("text/"),
            _ => false,
        }
    }

    /// A thinking block's signature where `target` can verify it — only the
    /// protocol that produced it. The one predicate the walks and
    /// [`DomainRequest::not_carried_to`] read.
    pub fn signed_for(&self, target: ApiVersion) -> Option<&str> {
        match self {
            Self::Thinking { signature: Some(s), signed_by: Some(by), .. } if *by == target && !s.is_empty() => {
                Some(s)
            }
            _ => None,
        }
    }
}

// ─── Media (non-chat RPC endpoints) ───

/// Canonical representation of a media API call (embeddings / speech / transcription /
/// translation / image generation / image edit / image variation / video generation).
///
/// Media endpoints are single-shot RPC: one input → one output (or async job). Parallel
/// to `DomainRequest` for multi-turn chat. Input/output reuse `DomainContentBlock`
/// primitives so the rendering path shares block-level rendering with chat turns.
///
/// Persisted as the single `audit_log.media_call` JSONB column — source of truth for
/// every media RPC turn. Serde shape is the public wire format exposed to the UI.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct DomainMediaCall {
    pub endpoint: DomainMediaEndpoint,
    pub model: String,
    /// Request-side blocks: `Text` (prompt), `Image` / `BlobRef` (source image for edits),
    /// `Audio` / `BlobRef` (uploaded audio for transcription).
    #[schema(value_type = Vec<Object>)]
    pub input: Vec<DomainContentBlock>,
    /// Response-side blocks: `Text` (transcripts, embedding summaries), `Image` / `Audio` /
    /// `BlobRef` (generated media).
    #[schema(value_type = Vec<Object>)]
    pub output: Vec<DomainContentBlock>,
    /// Structured output for endpoints returning shapes that don't fit the block model —
    /// e.g. transcription verbose_json `{language, duration, segments[]}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub output_structured: Option<Value>,
    /// Async job metadata — populated for endpoints with queued-then-poll semantics (video).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<DomainMediaJob>,
    #[serde(default)]
    pub params: DomainMediaParams,
    /// Unit count for cost / analytics aggregation — number of embedding vectors,
    /// generated images, audio clips, video clips. One per request by default;
    /// populated at capture time. Kept as a typed field because the unit semantics
    /// differ per endpoint and can't always be derived from `output.len()` (e.g.
    /// embeddings summarize N vectors in a single Text block).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_units: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainMediaEndpoint {
    Embeddings,
    Speech,
    Transcription,
    Translation,
    ImageGeneration,
    ImageEdit,
    ImageVariation,
    VideoGeneration,
    /// Questions about one text, answered with probabilities.
    Decision,
    /// Future / unrecognized endpoint. The read path preserves the original event_type
    /// string verbatim. The proxy forward path is fail-closed for `Unknown` — a media
    /// call with this endpoint is never constructed at capture time.
    Unknown(String),
}

impl DomainMediaEndpoint {
    /// Parse a stored `audit_log.event_type` / `conversation_turns.event_type` discriminator
    /// or a serialized `media_call.endpoint` string. Accepts both the canonical form
    /// (`as_str`) and a handful of legacy aliases.
    pub fn from_event_type(s: &str) -> Self {
        match s {
            "embedding" | "embeddings" => Self::Embeddings,
            "audio_speech" | "speech" => Self::Speech,
            "audio_transcription" | "transcription" => Self::Transcription,
            "audio_translation" | "translation" => Self::Translation,
            "image_generation" | "images_generation" => Self::ImageGeneration,
            "image_edit" | "images_edit" => Self::ImageEdit,
            "image_variation" | "images_variation" => Self::ImageVariation,
            "video_generation" | "videos_generation" => Self::VideoGeneration,
            "decision" => Self::Decision,
            other => {
                warn_unknown_endpoint_once(other);
                Self::Unknown(other.to_string())
            }
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Embeddings => "embeddings",
            Self::Speech => "audio_speech",
            Self::Transcription => "audio_transcription",
            Self::Translation => "audio_translation",
            Self::ImageGeneration => "image_generation",
            Self::ImageEdit => "image_edit",
            Self::ImageVariation => "image_variation",
            Self::VideoGeneration => "video_generation",
            Self::Decision => "decision",
            Self::Unknown(s) => s.as_str(),
        }
    }
}

impl serde::Serialize for DomainMediaEndpoint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for DomainMediaEndpoint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::from_event_type(&s))
    }
}

impl utoipa::PartialSchema for DomainMediaEndpoint {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::schema::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::SchemaType::new(utoipa::openapi::schema::Type::String))
            .enum_values(Some([
                "embeddings",
                "audio_speech",
                "audio_transcription",
                "audio_translation",
                "image_generation",
                "image_edit",
                "image_variation",
                "video_generation",
                "decision",
            ]))
            .into()
    }
}

impl utoipa::ToSchema for DomainMediaEndpoint {}

/// Emit a `tracing::warn!` the first time a given unrecognized endpoint string is parsed.
/// Subsequent occurrences of the same string are silent. Dedup lives for the process
/// lifetime — restart clears it. Prevents dashboards from silently missing a new media
/// endpoint family that ships upstream before we add a variant.
fn warn_unknown_endpoint_once(raw: &str) {
    use std::sync::OnceLock;
    static SEEN: OnceLock<dashmap::DashSet<String>> = OnceLock::new();
    let seen = SEEN.get_or_init(dashmap::DashSet::new);
    if seen.insert(raw.to_string()) {
        tracing::warn!(
            endpoint = raw,
            "unrecognized media endpoint — capture/analytics will bucket as Unknown; \
             add a DomainMediaEndpoint variant and update analytics when ready"
        );
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct DomainMediaJob {
    pub job_id: String,
    /// "queued" | "in_progress" | "succeeded" | "failed" | provider-specific.
    pub status: String,
    /// 0.0..=1.0
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eta: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct DomainMediaParams {
    /// Speech voice id (e.g. "alloy", "nova").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice: Option<String>,
    /// Response format (speech: "mp3"|"wav"; images: "url"|"b64_json").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Image endpoints: "1024x1024" / "512x512" / ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /// Image endpoints: number of images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<u32>,
    /// Transcription / translation language code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Transcription / translation sampling temperature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    /// Any remaining provider-specific params we haven't modeled yet.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schema(value_type = Object)]
    pub extra: BTreeMap<String, Value>,
}

// ─── Read-side projection for UI rendering ───

/// Read-only projection of request-level parameters (model, sampling, tool catalog,
/// request metadata). Built from stored `conversation_turns.request_params` plus the
/// JOIN-resolved tool blob from `tool_definitions` (referenced by
/// `conversation_turns.tools_available_hash`) by `domain_request_meta_from_stored`,
/// surfaced per-turn to admin-ui for the "Request parameters" and "Tools available"
/// side panels.
///
/// Not a wire shape — no `to_*` serialization. Forward serialization uses
/// `DomainRequest::to_*` directly.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct DomainRequestMeta {
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_sequences: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_budget_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The request's response-format object as the client sent it, in its own protocol's shape.
    #[schema(value_type = Object)]
    pub response_format: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The request's tool choice as the client sent it (a string or an object, by protocol).
    #[schema(value_type = Object)]
    pub tool_choice: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The request's `metadata` object as the client sent it; free-form by every protocol's spec.
    #[schema(value_type = Object)]
    pub metadata: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<DomainToolSummary>>,
    /// System prompt text (pre-transform).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    /// Unmodeled per-provider fields (forward compat).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    #[schema(value_type = Object)]
    pub extra: BTreeMap<String, Value>,
}

/// Thin projection of `DomainTool` for the UI side panel.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct DomainToolSummary {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Provider-native tool type when non-function (e.g. "mcp", "web_search").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_type: Option<String>,
    /// JSON Schema for the tool's arguments (protocol-normalized).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub parameters: Option<Value>,
}

impl From<&DomainTool> for DomainToolSummary {
    fn from(t: &DomainTool) -> Self {
        // Same source-protocol gate as the wire emitter in `to_responses`:
        // a stray `original_type` on a tool from any other protocol must not
        // leak into the UI side-panel as a fake "server_type" badge.
        let original_type = if t.source_protocol == Some(SourceProtocol::OpenAiResponses) {
            t.original_type.clone()
        } else {
            None
        };
        Self {
            name: t.name.clone(),
            description: t.description.clone(),
            server_type: t.server_type.clone().or(original_type),
            parameters: t.parameters.clone(),
        }
    }
}

/// Build a `DomainRequestMeta` from stored audit columns. Normalizes across protocols
/// (OpenAI Chat Completions uses `max_tokens`, Responses uses `max_output_tokens`, etc.).
///
/// `request_params` is `conversation_turns.request_params` (raw protocol-keyed JSON).
/// `request_tools` is the JOIN-resolved blob from `tool_definitions` (referenced by
/// `conversation_turns.tools_available_hash`) — raw per-protocol tool catalog JSON.
/// `system_prompt` is `conversation_turns.system_prompt`. `model` is the effective model.
pub fn domain_request_meta_from_stored(
    protocol: ApiVersion,
    request_params: Option<&Value>,
    request_tools: Option<&Value>,
    system_prompt: Option<&str>,
    model: &str,
) -> DomainRequestMeta {
    let mut meta = DomainRequestMeta {
        model: model.to_string(),
        system_prompt: system_prompt.map(|s| s.to_string()),
        ..Default::default()
    };

    if let Some(Value::Object(params)) = request_params {
        // Fields common to multiple protocols — claim the canonical name.
        meta.temperature = params.get("temperature").and_then(|v| v.as_f64());
        meta.top_p = params.get("top_p").and_then(|v| v.as_f64());
        meta.stream = params.get("stream").and_then(|v| v.as_bool());
        meta.store = params.get("store").and_then(|v| v.as_bool());
        meta.response_format = params.get("response_format").cloned();
        meta.tool_choice = params.get("tool_choice").cloned();
        meta.metadata = params.get("metadata").cloned();

        // Per-protocol token-limit field names.
        meta.max_output_tokens = match protocol {
            ApiVersion::Responses | ApiVersion::GoogleGemini => params
                .get("max_output_tokens")
                .and_then(|v| v.as_u64())
                .map(|u| u as u32),
            ApiVersion::ChatCompletions => params
                .get("max_completion_tokens")
                .or_else(|| params.get("max_tokens"))
                .and_then(|v| v.as_u64())
                .map(|u| u as u32),
            ApiVersion::AnthropicMessages => params
                .get("max_tokens")
                .and_then(|v| v.as_u64())
                .map(|u| u as u32),
        };

        // Stop sequences — `stop` (CC) can be string or array; `stop_sequences` (Anthropic) is array.
        meta.stop_sequences = params
            .get("stop_sequences")
            .or_else(|| params.get("stop"))
            .and_then(|v| match v {
                Value::String(s) => Some(vec![s.clone()]),
                Value::Array(arr) => Some(
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect(),
                ),
                _ => None,
            });

        // Reasoning — Responses API: `reasoning.effort`. Anthropic: `thinking.budget_tokens`.
        if let Some(r) = params.get("reasoning") {
            meta.reasoning_effort = r
                .get("effort")
                .and_then(|e| e.as_str())
                .map(String::from);
            meta.reasoning_budget_tokens = r
                .get("budget_tokens")
                .and_then(|v| v.as_u64())
                .map(|u| u as u32);
        } else if let Some(th) = params.get("thinking") {
            meta.reasoning_budget_tokens = th
                .get("budget_tokens")
                .and_then(|v| v.as_u64())
                .map(|u| u as u32);
        }

        // Any field we didn't claim lands in `extra` for forward-compat visibility.
        let claimed: &[&str] = &[
            "temperature",
            "top_p",
            "stream",
            "store",
            "response_format",
            "tool_choice",
            "metadata",
            "max_output_tokens",
            "max_completion_tokens",
            "max_tokens",
            "stop",
            "stop_sequences",
            "reasoning",
            "thinking",
        ];
        for (k, v) in params {
            if !claimed.contains(&k.as_str()) {
                meta.extra.insert(k.clone(), v.clone());
            }
        }
    }

    // Tool catalog — parse per-protocol wire shape into a uniform summary list.
    if let Some(tools_json) = request_tools {
        meta.tools = parse_stored_tools(protocol, tools_json);
    }

    meta
}

pub fn parse_stored_tools(protocol: ApiVersion, tools: &Value) -> Option<Vec<DomainToolSummary>> {
    let arr = tools.as_array()?;
    let list: Vec<DomainToolSummary> = arr
        .iter()
        .flat_map(|t| -> Vec<DomainToolSummary> {
            match protocol {
                ApiVersion::ChatCompletions | ApiVersion::Responses => {
                    // A function or custom (freeform) tool nests its definition on
                    // Chat (`{type:"function", function:{…}}`, `{type:"custom",
                    // custom:{…}}`) and declares it flat on Responses; any other
                    // type is a Responses hosted tool (`{type:"mcp", …}`).
                    let ty = t.get("type").and_then(|s| s.as_str()).unwrap_or("function");
                    if matches!(ty, "function" | "custom") {
                        let def = t.get(ty).unwrap_or(t);
                        def.get("name")
                            .and_then(|s| s.as_str())
                            .map(|name| DomainToolSummary {
                                name: name.to_string(),
                                description: def.get("description").and_then(|s| s.as_str()).map(String::from),
                                server_type: (ty == "custom").then(|| ty.to_string()),
                                parameters: def.get("parameters").cloned(),
                            })
                            .into_iter()
                            .collect()
                    } else {
                        // Non-function Responses tool — use `type` as display name.
                        let name = t.get("name").and_then(|s| s.as_str()).unwrap_or(ty).to_string();
                        vec![DomainToolSummary {
                            name,
                            description: t.get("description").and_then(|s| s.as_str()).map(String::from),
                            server_type: Some(ty.to_string()),
                            parameters: None,
                        }]
                    }
                }
                ApiVersion::AnthropicMessages => {
                    // Anthropic: `{name, description, input_schema}` or server-defined `{type, name, ...}`.
                    // `type: "custom"` is the spec's spelling of an ordinary client tool.
                    let ty = t.get("type").and_then(|s| s.as_str()).filter(|t| *t != "custom");
                    t.get("name")
                        .and_then(|s| s.as_str())
                        .map(|name| DomainToolSummary {
                            name: name.to_string(),
                            description: t.get("description").and_then(|s| s.as_str()).map(String::from),
                            server_type: ty.map(String::from),
                            parameters: t.get("input_schema").cloned(),
                        })
                        .into_iter()
                        .collect()
                }
                ApiVersion::GoogleGemini => {
                    // Gemini: a `Tool` object holds its functions in
                    // `functionDeclarations`, each one tool; any other member is a
                    // hosted tool, listed by the member's name. An element that IS
                    // a declaration (`{name, …}`) is accepted directly.
                    if t.get("name").is_some() {
                        return gemini_declaration(t).into_iter().collect();
                    }
                    let Some(obj) = t.as_object() else { return Vec::new() };
                    obj.iter()
                        .flat_map(|(member, value)| -> Vec<DomainToolSummary> {
                            if member == "functionDeclarations" {
                                value.as_array().into_iter().flatten().filter_map(gemini_declaration).collect()
                            } else {
                                vec![DomainToolSummary {
                                    name: member.clone(),
                                    description: None,
                                    server_type: Some(member.clone()),
                                    parameters: None,
                                }]
                            }
                        })
                        .collect()
                }
            }
        })
        .collect();
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

/// One Gemini `FunctionDeclaration` as a tool summary; `None` without a name.
fn gemini_declaration(d: &Value) -> Option<DomainToolSummary> {
    Some(DomainToolSummary {
        name: d.get("name").and_then(|s| s.as_str())?.to_string(),
        description: d.get("description").and_then(|s| s.as_str()).map(String::from),
        server_type: None,
        parameters: d.get("parameters").or_else(|| d.get(PARAMETERS_JSON_SCHEMA)).cloned(),
    })
}

#[derive(Debug, Clone)]
pub struct DomainTool {
    pub name: String,
    pub description: Option<String>,
    pub parameters: Option<Value>,
    pub cache_control: Option<CacheControl>,
    pub server_type: Option<String>,
    /// Original wire type for non-function Responses API tools (e.g. "mcp").
    /// Only meaningful when `source_protocol == Some(OpenAiResponses)` — the
    /// `to_responses` emitter checks both before restoring the non-function
    /// shape, so a stray value here on a tool from another protocol can never
    /// leak Responses-only fields onto a different target.
    pub original_type: Option<String>,
    /// Original extra fields for non-function Responses API tools, with the
    /// same `source_protocol` gate as `original_type`; and a Gemini function's
    /// other members ([`gemini_members`]), read through
    /// [`Self::gemini_members`].
    pub original_extra: Option<BTreeMap<String, Value>>,
    /// Protocol the tool was lifted from. `None` for tools synthesized in
    /// tests, transforms, or other non-translator code paths. Mirrors the
    /// `ClientMetadata.source` defense-in-depth pattern: outbound emitters
    /// that want to restore source-specific fields must check this before
    /// trusting `original_*` — otherwise cross-protocol round-trips could
    /// silently leak Responses-only `type: "mcp"` etc. onto Anthropic, Chat
    /// Completions, or Gemini wire formats.
    pub source_protocol: Option<SourceProtocol>,
    /// Set for a Chat Completions custom (freeform) tool, which the model
    /// answers with free text rather than JSON arguments. Only the Chat walk
    /// declares it (see [`Self::declared_on`]).
    pub freeform: Option<FreeformTool>,
    /// The client's `strict` (schema adherence for the call's arguments) as it
    /// stated it — Chat `function.strict`, Responses flat `strict`, Anthropic
    /// `strict`. `None` when it stated nothing.
    pub strict: Option<bool>,
}

/// What the response side needs to know about the client's own tools, read
/// from the client's request before any translation — a translated leg's
/// pipeline need not hold that request.
#[derive(Debug, Clone, Default)]
pub struct ClientToolFacts {
    /// Every function name the request sends a Gemini upstream encoded, by the
    /// name sent (`gemini::encoded_function_names`): only these are restored
    /// on the way back.
    pub gemini_encoded: HashMap<String, String>,
    /// The client's Chat Completions custom (freeform) tools, by its own name: a call
    /// to one reaches a Chat client as the custom call it declared.
    pub freeform: std::collections::HashSet<String>,
    /// A Responses client's `namespace` tools, read flat at ingress: a call to
    /// a member reaches the client named as the member of its namespace
    /// ([`crate::api::namespaces::NamespacedTools::split_item`]).
    pub namespaced: std::sync::Arc<crate::api::namespaces::NamespacedTools>,
}

impl ClientToolFacts {
    /// The facts of `req`'s declared tools, `sent_names` being those it
    /// declares under another name than the client's.
    pub fn of(req: &ApiRequest, sent_names: &crate::pipeline::sanitize::SentNames) -> Self {
        let mut freeform = std::collections::HashSet::new();
        let names: Vec<String> = match req {
            ApiRequest::ChatCompletions(r) => r
                .tools
                .iter()
                .flatten()
                .filter_map(|t| {
                    let name = t.function_name()?.to_string();
                    if t.r#type == "custom" {
                        freeform.insert(sent_names.read(&name).to_string());
                    }
                    Some(name)
                })
                .collect(),
            ApiRequest::Responses(r) => {
                r.tools.iter().flatten().filter_map(|t| t.function_name().map(str::to_string)).collect()
            }
            ApiRequest::AnthropicMessages(r) => r
                .tools
                .iter()
                .flatten()
                .filter(|t| t.server_type().is_none())
                .map(|t| t.name.clone())
                .collect(),
            // A Gemini client's names are Gemini's own.
            ApiRequest::GoogleGemini(_) => Vec::new(),
        };
        let namespaced = match req {
            ApiRequest::Responses(r) => std::sync::Arc::new(r.namespaced.clone()),
            _ => Default::default(),
        };
        Self {
            gemini_encoded: crate::api::gemini::encoded_function_names(names.iter().map(String::as_str)),
            freeform,
            namespaced,
        }
    }
}

/// A Chat Completions custom tool's input rule: the client's `format` object
/// (`{type: "text"}` or `{type: "grammar", grammar: {syntax, definition}}`) as
/// it sent it, `None` when it sent none — unconstrained text, the spec's
/// default.
#[derive(Debug, Clone, PartialEq)]
pub struct FreeformTool {
    pub format: Option<Value>,
}

/// A Chat custom tool's `format` in the Responses shape. The text format is
/// the same (`{type: "text"}`); Chat nests a grammar's `syntax` and
/// `definition` under `grammar` where Responses states them beside `type`
/// (both specs fetched 2026-09-28). Any other format goes as it is.
fn responses_custom_format(format: &Value) -> Value {
    match (format.get("type").and_then(Value::as_str), format.get("grammar")) {
        (Some("grammar"), Some(Value::Object(grammar))) => {
            let mut flat = serde_json::Map::from_iter([("type".to_string(), Value::from("grammar"))]);
            flat.extend(grammar.clone());
            Value::Object(flat)
        }
        _ => format.clone(),
    }
}

/// A freeform call's input — free text — as a tool-use input: an object, the
/// one input shape every protocol's history accepts. Read back by
/// [`freeform_call_text`].
pub(crate) fn freeform_call_input(text: &str) -> Value {
    serde_json::json!({ "input": text })
}

/// The free text of a call made to a freeform tool, from its tool-use input.
pub(crate) fn freeform_call_text(input: &Value) -> Option<&str> {
    input.get("input").and_then(Value::as_str)
}

/// A streamed freeform call's arguments, built in pieces from its free text as
/// it arrives: [`FREEFORM_ARGS_OPEN`], then [`freeform_args_piece`] of each
/// piece of the text, then [`FREEFORM_ARGS_CLOSE`]. Together they are exactly
/// `freeform_call_input(text)` serialized, so the streamed call reads like a
/// whole one (locked by `streamed_freeform_arguments_are_the_whole_calls`).
pub(crate) const FREEFORM_ARGS_OPEN: &str = "{\"input\":\"";
/// See [`FREEFORM_ARGS_OPEN`].
pub(crate) const FREEFORM_ARGS_CLOSE: &str = "\"}";

/// The free text of a freeform call's arguments written whole by the gateway
/// (a policy rewrite, a script): the domain's `{"input": <text>}`, or — a
/// script that set the call's text itself — the arguments as written.
pub(crate) fn freeform_whole_text(arguments: &str) -> String {
    serde_json::from_str::<Value>(arguments)
        .ok()
        .and_then(|v| freeform_call_text(&v).map(str::to_string))
        .unwrap_or_else(|| arguments.to_string())
}

/// One piece of a streamed freeform call's text, escaped as it sits inside the
/// JSON string (see [`FREEFORM_ARGS_OPEN`]). Escaping is per character, so the
/// pieces' escapes join into the whole text's.
pub(crate) fn freeform_args_piece(text: &str) -> String {
    let quoted = serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_string());
    quoted[1..quoted.len() - 1].to_string()
}

impl DomainTool {
    /// Whether this tool can be declared as an ordinary function on a protocol
    /// other than the one that defined it. Two kinds cannot:
    /// - an Anthropic server tool (`server_type`), which Anthropic runs;
    /// - a Responses hosted tool (`original_type` other than `function` /
    ///   `custom` — `web_search`, `file_search`, `code_interpreter`, `mcp`, …),
    ///   which OpenAI runs and which names no function at all.
    ///
    /// Declared elsewhere, the first is a function nothing executes and the
    /// second a function with an EMPTY name — refused by every other protocol's
    /// name rule (Chat `[a-zA-Z0-9_-]` up to 64, Anthropic
    /// `^[a-zA-Z0-9_-]{1,128}$`, Gemini `a-z A-Z 0-9 _ : . -` up to 128), which
    /// fails the whole request. Its own protocol's walk restores it; every
    /// other walk omits it.
    pub fn is_declarable_function(&self) -> bool {
        self.server_type.is_none()
            && self.freeform.is_none()
            && !self.name.is_empty()
            && matches!(self.original_type.as_deref(), None | Some("function" | "custom"))
    }

    /// Whether the walk for `target` declares this tool. Every walk filters
    /// through this one predicate, and so does
    /// [`DomainRequest::not_carried_to`], so the audit row's list of what a
    /// translation dropped is exactly what the walk dropped.
    ///
    /// A Chat custom (freeform) tool is declared on the two protocols that
    /// have a tool answered with free text: as written on Chat, and as a
    /// Responses custom tool. Its calls come back from both (a Chat
    /// upstream's `custom` call, streamed or not; a Responses
    /// `custom_tool_call`) and reach the Chat client as the custom call it
    /// declared. Anthropic and Gemini have no freeform tool.
    pub fn declared_on(&self, target: ApiVersion) -> bool {
        if self.freeform.is_some() {
            return matches!(target, ApiVersion::ChatCompletions | ApiVersion::Responses);
        }
        match target {
            ApiVersion::ChatCompletions | ApiVersion::GoogleGemini => self.is_declarable_function(),
            // The Responses walk restores its own hosted tools.
            ApiVersion::Responses => self.server_type.is_none(),
            // An Anthropic server tool is Anthropic's own.
            ApiVersion::AnthropicMessages => self.server_type.is_some() || self.is_declarable_function(),
        }
    }

    /// The `strict` the Responses walk states. An omitted Responses `strict`
    /// is not "not strict": Responses "attempts to use strict validation when
    /// the schema is compatible" (fetched 2026-09-28), while Chat's defaults to
    /// false and Anthropic's is opt-in. So a tool whose client stated nothing
    /// is sent `false` unless that client spoke Responses — whose own default
    /// then stands — and a stated value goes as stated. Locked by
    /// `a_tool_reaches_a_responses_upstream_as_strict_as_its_client_meant`.
    fn strict_on_responses(&self) -> Option<bool> {
        match (self.strict, self.source_protocol) {
            (Some(stated), _) => Some(stated),
            (None, Some(SourceProtocol::OpenAiResponses)) => None,
            (None, _) => Some(false),
        }
    }

    /// What a Gemini client declared of this function that the domain does not
    /// model ([`gemini_members`]).
    fn gemini_members(&self) -> Option<&BTreeMap<String, Value>> {
        self.original_extra.as_ref().filter(|_| self.source_protocol == Some(SourceProtocol::Gemini))
    }

    /// How the audit row names this tool when a target cannot declare it.
    fn undeclared_label(&self) -> String {
        if self.freeform.is_some() {
            return format!("freeform tool {}", self.name);
        }
        match (&self.server_type, &self.original_type) {
            (Some(kind), _) => format!("server tool {kind}"),
            (None, Some(kind)) => format!("hosted tool {kind}"),
            (None, None) => "a tool with no name".to_string(),
        }
    }
}

/// What a client asked of the model's reasoning, when it asked anything.
#[derive(Debug, Clone, PartialEq)]
pub enum ReasoningRequest {
    /// Reason, as described.
    On(DomainReasoning),
    /// Do not reason — Chat `reasoning_effort: "none"`, Responses
    /// `reasoning.effort: "none"`, Anthropic `thinking: {type: "disabled"}`.
    /// A request of its own, not the absence of one: a target that reasons by
    /// default is told to stop where it has a switch, and named on the audit
    /// row where it has none ([`DomainRequest::not_carried_to`]).
    Off,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DomainReasoning {
    /// The depth the client stated, or `None` when it asked to reason without
    /// stating one (Gemini `includeThoughts` alone, Anthropic `adaptive` without
    /// `output_config.effort`, a Responses `summary` alone) — the target model's
    /// own default then applies, and no walk invents a level the client never
    /// asked for.
    pub effort: Option<ReasoningEffort>,
    pub budget_tokens: Option<u32>,
    /// Whether the client asked to SEE the reasoning, not only for it to
    /// happen: `Some(true)` for Responses `reasoning.summary`, Gemini
    /// `includeThoughts: true`, Anthropic `display: "summarized"`; `Some(false)`
    /// for Gemini `includeThoughts: false` and Anthropic `display: "omitted"`;
    /// `None` when it said nothing (every Chat client, which has no knob), and
    /// each walk keeps its own rule: Gemini includes thoughts, Responses asks
    /// no summary, Claude keeps its model's default `display`.
    pub show: Option<bool>,
}

/// Which spelling of the output cap a Chat Completions upstream reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChatCapField {
    /// `max_tokens` — deprecated by OpenAI, and the one spelling every
    /// OpenAI-compatible server reads (Ollama's shim reads nothing else).
    #[default]
    MaxTokens,
    /// `max_completion_tokens` — what OpenAI's own API reads; its reasoning
    /// models refuse `max_tokens` outright ("Use 'max_completion_tokens'
    /// instead"), and every current OpenAI chat model accepts it.
    MaxCompletionTokens,
}

impl ChatCapField {
    /// OpenAI's own API ([`is_openai_platform`]) reads `max_completion_tokens`;
    /// every other server speaking the protocol is a compatible server.
    pub fn for_upstream(
        provider: &str,
        transport: crate::config::upstream_transport::UpstreamTransport,
        url: &str,
    ) -> Self {
        if is_openai_platform(provider, transport, url) { Self::MaxCompletionTokens } else { Self::MaxTokens }
    }
}

/// Whether an upstream is OpenAI's own API: the `openai` provider AT
/// `api.openai.com` or one of its data-residency hosts (`eu.api.openai.com`),
/// since an operator may file a compatible server under that provider with its
/// own URL — and Azure OpenAI, by provider or by transport.
pub fn is_openai_platform(
    provider: &str,
    transport: crate::config::upstream_transport::UpstreamTransport,
    url: &str,
) -> bool {
    use crate::config::model_map::Provider;
    use crate::config::upstream_transport::UpstreamTransport;
    let on_openai_host = || {
        url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .is_some_and(|h| h == "api.openai.com" || h.ends_with(".api.openai.com"))
    };
    (match Provider::from_str_relaxed(provider) {
        Provider::OpenAi => on_openai_host(),
        Provider::AzureOpenAi => true,
        _ => false,
    }) || matches!(transport, UpstreamTransport::AzureOpenAi | UpstreamTransport::AzureOpenAiEntra)
}

/// Whether an upstream is OpenAI's own API — the `openai` provider at an
/// `api.openai.com` host, never Azure OpenAI — where a model is named as
/// OpenAI's model pages name it; an Azure deployment is named by its
/// operator.
pub fn is_openai_own_api(
    provider: &str,
    transport: crate::config::upstream_transport::UpstreamTransport,
    url: &str,
) -> bool {
    use crate::config::model_map::Provider;
    use crate::config::upstream_transport::UpstreamTransport;
    Provider::from_str_relaxed(provider) == Provider::OpenAi
        && !matches!(transport, UpstreamTransport::AzureOpenAi | UpstreamTransport::AzureOpenAiEntra)
        && is_openai_platform(provider, transport, url)
}

/// Whether an OpenAI model takes `reasoning_effort` / `reasoning.effort`
/// `"none"`, which OpenAI's model pages state per model: GPT-5.1, 5.2, 5.4,
/// 5.4 mini, 5.5 and 5.6 ("Reasoning.effort supports: none, …", the `gpt-5.6` alias routing to
/// GPT-5.6 Sol) and GPT-6 Sol and Luna do; GPT-5 ("minimal, low, medium, and
/// high") and GPT-6 Astra (`none` "returns HTTP 400") do not, and o3, o4-mini
/// and the `-codex` / `-pro` variants document no `none`; of the `-mini`
/// variants only GPT-5.4 mini does. So only the
/// names the pages list, with an optional date stamp: a model they do not list
/// is sent nothing rather than a value it may refuse.
pub fn openai_model_takes_effort_none(model: &str) -> bool {
    matches!(openai_model_base(model).as_str(), "gpt-5.1" | "gpt-5.2" | "gpt-5.4" | "gpt-5.4-mini" | "gpt-5.5" | "gpt-5.6" | "gpt-5.6-sol" | "gpt-6-sol" | "gpt-6-luna")
}

/// An OpenAI model's name, lowercase, without the date stamp that names a
/// snapshot of it (`gpt-5.2-2025-12-11`).
fn openai_model_base(model: &str) -> String {
    let lower = model.to_ascii_lowercase();
    let is_date = |s: &str| {
        s.len() == 11
            && s.char_indices().all(|(i, c)| if matches!(i, 0 | 5 | 8) { c == '-' } else { c.is_ascii_digit() })
    };
    match lower.len().checked_sub(11) {
        Some(at) if lower.is_char_boundary(at) && is_date(&lower[at..]) => lower[..at].to_string(),
        _ => lower,
    }
}

/// The efforts above `high` an OpenAI model takes, as its model page states
/// ("Reasoning.effort supports: …"): `xhigh` on GPT-5.2, 5.2-Codex,
/// 5.3-Codex, 5.4, 5.4 mini, 5.5 and 5.5 pro; `xhigh` and `max` on GPT-5.6,
/// 5.6 Sol, GPT-6 Sol, Luna and Astra. GPT-5 and 5.1 stop at `high`, and so
/// is a model the pages do not list taken to.
pub fn openai_model_deep_efforts(model: &str) -> DeepEfforts {
    match openai_model_base(model).as_str() {
        "gpt-5.6" | "gpt-5.6-sol" | "gpt-6-sol" | "gpt-6-luna" | "gpt-6-astra" => DeepEfforts::ALL,
        "gpt-5.2" | "gpt-5.2-codex" | "gpt-5.3-codex" | "gpt-5.4" | "gpt-5.4-mini" | "gpt-5.5" | "gpt-5.5-pro" => {
            DeepEfforts { xhigh: true, max: false }
        }
        _ => DeepEfforts::default(),
    }
}

/// Whether an OpenAI model takes `prompt_cache_options` — "Supported for
/// `gpt-5.6` and later models": the models from GPT-5.6 on whose pages are
/// read here (GPT-5.6, 5.6 Sol, GPT-6 Sol, Luna and Astra), with an optional
/// date stamp; a variant the pages do not list is sent none and it is named.
pub fn openai_model_takes_prompt_cache_options(model: &str) -> bool {
    matches!(openai_model_base(model).as_str(), "gpt-5.6" | "gpt-5.6-sol" | "gpt-6-sol" | "gpt-6-luna" | "gpt-6-astra")
}

/// The efforts above `high` a Claude model takes, per Anthropic's effort
/// guide: `max` "on Claude Fable 5.2, Claude Mythos 5.2, Claude Fable 5.1,
/// Claude Mythos 5.1, Claude Fable 5, Claude Mythos 5, Claude Mythos Preview,
/// Claude Opus 5.5, Claude Opus 5, Claude Opus 4.8, Claude Opus 4.7, Claude
/// Opus 4.6, Claude Sonnet 5.5, Claude Sonnet 5, Claude Sonnet 4.6, and Claude
/// Haiku 5.5", and `xhigh` on the same models but Mythos Preview, Opus 4.6
/// and Sonnet 4.6 ("Not every model that supports `max` supports `xhigh`"). A
/// Claude numbered past the ones it names is taken to take both, as the other
/// model facts read it.
pub fn anthropic_model_deep_efforts(model: &str) -> DeepEfforts {
    let lower = model.to_ascii_lowercase();
    let version = claude_version(model);
    let family_from = |family: &str, from: (u32, u32)| lower.contains(family) && version.is_some_and(|v| v >= from);
    DeepEfforts {
        xhigh: (is_fable_or_mythos(model) && version.is_some())
            || family_from("opus", (4, 7))
            || family_from("sonnet", (5, 0))
            || family_from("haiku", (5, 5)),
        max: is_fable_or_mythos(model)
            || family_from("opus", (4, 6))
            || family_from("sonnet", (4, 6))
            || family_from("haiku", (5, 5)),
    }
}

/// The effort levels above `high` a model is known to take. Every protocol
/// spells `xhigh` and `max`, but each model takes its own subset, and one it
/// does not take is a 400: a level the model does not take is sent as the
/// deepest one below it that it does ([`Self::spell`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeepEfforts {
    pub xhigh: bool,
    pub max: bool,
}

impl DeepEfforts {
    /// Both levels: what a client's own request re-rendered in its own
    /// protocol is sent, as it asked.
    pub const ALL: Self = Self { xhigh: true, max: true };

    /// `effort` as a model taking these levels is sent it.
    fn spell(self, effort: &ReasoningEffort) -> &'static str {
        match effort {
            ReasoningEffort::Low => "low",
            ReasoningEffort::Medium => "medium",
            ReasoningEffort::Max if self.max => "max",
            ReasoningEffort::Max | ReasoningEffort::XHigh if self.xhigh => "xhigh",
            ReasoningEffort::High | ReasoningEffort::XHigh | ReasoningEffort::Max => "high",
        }
    }
}

/// What a translation needs to know about the upstream it renders for, which
/// no parser can know. The translation site sets it for its target
/// (`UpstreamTarget::translation_facts`, and a substitution round from the
/// target that served its first), and the walks and
/// [`DomainRequest::not_carried_to`] read the same values, so what the row
/// says was left out is what the walk left out. The default states nothing:
/// no known output limit, no known `none` effort.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpstreamFacts {
    /// The serving model's own output limit (its catalog `max_output_tokens`).
    /// The Anthropic walk sizes the cap of a request that thinks from it (see
    /// [`DomainRequest::anthropic_max_tokens`]).
    pub output_limit: Option<u32>,
    /// Whether the upstream takes the effort `"none"` — OpenAI's own API
    /// serving a model documented to ([`openai_model_takes_effort_none`]), or
    /// Mistral's API serving a model declared to reason (Mistral refuses even
    /// `none` on one that does not). Elsewhere "do not reason" is sent as
    /// nothing and named.
    pub takes_effort_none: bool,
    /// The Chat Completions server's dialect: Mistral's has a document-by-URL
    /// chunk (`document_url`) where OpenAI's has no URL channel for a file.
    pub chat_dialect: crate::api::mistral::ChatDialect,
    /// The walk renders the client's own request back in its own protocol (a
    /// same-protocol re-render: a substitution round, the mixed-pending
    /// splice), so the client's thinking goes as it sent it and the forward's
    /// conform pass settles what the upstream is sent, and a user message's
    /// part the parser did not recognise goes as sent
    /// ([`DomainRequest::user_content`]). Otherwise only thinking the target
    /// verifies is rendered ([`DomainContentBlock::signed_for`]), and such a
    /// part is left out and named.
    pub rerenders_client_request: bool,
    /// The efforts above `high` the serving model takes
    /// ([`openai_model_deep_efforts`], [`anthropic_model_deep_efforts`]);
    /// none where it is not known.
    pub deep_efforts: DeepEfforts,
    /// Whether the upstream takes `prompt_cache_options` — OpenAI's own API
    /// serving a model documented to ([`openai_model_takes_prompt_cache_options`]).
    /// Elsewhere it is named.
    pub takes_prompt_cache_options: bool,
}

impl UpstreamFacts {
    /// `effort` as the walk sends it: as asked on a same-protocol re-render
    /// (the client's own request), else as the model takes it
    /// ([`DeepEfforts::spell`]).
    fn effort_sent(&self, effort: &ReasoningEffort) -> &'static str {
        let deep = if self.rerenders_client_request { DeepEfforts::ALL } else { self.deep_efforts };
        deep.spell(effort)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReasoningEffort {
    Low,
    Medium,
    High,
    /// Above `high` (`xhigh` / `XHIGH`): kept as asked, sent as the model
    /// takes it ([`UpstreamFacts::effort_sent`]).
    XHigh,
    /// The deepest (`max`): kept as asked, sent as the model takes it
    /// ([`UpstreamFacts::effort_sent`]).
    Max,
}

// ─── Helpers ───

/// A manual thinking budget for an effort level; the walk holds it inside
/// what the request's cap allows.
fn effort_to_budget(effort: &ReasoningEffort) -> u32 {
    match effort {
        ReasoningEffort::Low => 4000,
        ReasoningEffort::Medium => 10000,
        ReasoningEffort::High => 32000,
        ReasoningEffort::XHigh => 64000,
        ReasoningEffort::Max => 128000,
    }
}

/// An effort level as any of the four protocols spells it — Chat's
/// `reasoning_effort` and Responses' `reasoning.effort` (`none | minimal | low
/// | medium | high | xhigh | max`), Anthropic's `output_config.effort` (`low |
/// medium | high | xhigh | max`), Gemini's `thinkingLevel` (`MINIMAL | LOW |
/// MEDIUM | HIGH | XHIGH`, written lowercase in its REST examples) — or `None`
/// for `none`, a request NOT to reason. `minimal` is the lowest level, `xhigh`
/// and `max` keep their own, and a spelling none of the specs names reads as
/// `High`. Every parser reads effort through here, so one spelling means one
/// thing on every inbound path.
fn effort_level(s: &str) -> Option<ReasoningEffort> {
    match s.to_ascii_lowercase().as_str() {
        "none" => None,
        "minimal" | "low" => Some(ReasoningEffort::Low),
        "medium" => Some(ReasoningEffort::Medium),
        "xhigh" => Some(ReasoningEffort::XHigh),
        "max" => Some(ReasoningEffort::Max),
        _ => Some(ReasoningEffort::High),
    }
}

/// [`effort_level`] where the protocol has no "none" spelling to honour.
fn effort_from_str(s: &str) -> ReasoningEffort {
    effort_level(s).unwrap_or(ReasoningEffort::Low)
}


fn budget_to_effort(budget: u32) -> ReasoningEffort {
    if budget < 5000 {
        ReasoningEffort::Low
    } else if budget < 15000 {
        ReasoningEffort::Medium
    } else {
        ReasoningEffort::High
    }
}

/// Whether `model` reads Anthropic's ADAPTIVE thinking grammar. Per Anthropic's
/// extended-thinking guide: "Claude 4.7 and later models do not support
/// [`type: "enabled"`] and reject requests that use it, returning a 400
/// error"; Claude 4.6 still accepts it but deprecated, with adaptive the
/// recommended mode; and on "Claude Sonnet 4.5, Claude Opus 4.5, Claude Haiku
/// 4.5, and earlier Claude 4 models … `type: "adaptive"` returns a 400 error".
///
/// So a name that parses as Claude 4.6 or later is adaptive, and anything else —
/// an older Claude, or a non-Claude server speaking the Anthropic protocol,
/// whose clones implement the older, widely-copied grammar — is manual. The
/// version is the first two short numbers after `claude` (`claude-opus-4-5-
/// 20251101` → 4.5, `claude-3-7-sonnet` → 3.7, `anthropic.claude-sonnet-4-5-
/// …-v1:0` → 4.5); a date stamp is never mistaken for a minor version.
fn anthropic_model_is_adaptive(model: &str) -> bool {
    // Every Fable and Mythos takes adaptive thinking — Mythos Preview, which
    // carries no version, "supports both modes".
    is_fable_or_mythos(model) || claude_version(model).is_some_and(|v| v >= (4, 6))
}

/// A Claude model's `(major, minor)` version, read from its name as
/// [`anthropic_model_is_adaptive`] describes; `None` for a name with no
/// version after `claude` (`claude-mythos-preview`) or no `claude` at all.
fn claude_version(model: &str) -> Option<(u32, u32)> {
    let lower = model.to_ascii_lowercase();
    let at = lower.find("claude")?;
    let mut version = lower[at..]
        .split(['-', '@', '.', ':', '/', '_'])
        .filter(|t| !t.is_empty() && t.len() <= 2)
        .filter_map(|t| t.parse::<u32>().ok());
    let major = version.next()?;
    Some((major, version.next().unwrap_or(0)))
}

/// Whether `model` is one of Anthropic's own Claude models, which read the
/// Claude-only `display` knob; a server speaking the protocol for another
/// model is sent none.
fn is_claude_model(model: &str) -> bool {
    model.to_ascii_lowercase().contains("claude")
}

/// Whether a Fable or Mythos model — named by family, since Mythos Preview
/// carries no version.
fn is_fable_or_mythos(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    lower.contains("claude") && (lower.contains("fable") || lower.contains("mythos"))
}

/// Whether `model` reasons when not asked to. Per Anthropic's thinking guide:
/// "On Claude Opus 5.5, Claude Opus 5, Claude Sonnet 5, Claude Fable 5.1,
/// Claude Mythos 5.1, Claude Fable 5, Claude Mythos 5, and Claude Mythos
/// Preview, thinking is already on and needs no configuration" — every Claude
/// numbered 5 or later, and every Fable or Mythos.
fn anthropic_model_thinks_unasked(model: &str) -> bool {
    is_fable_or_mythos(model) || claude_version(model).is_some_and(|v| v >= (5, 0))
}

/// Whether `model` refuses `thinking: {type: "disabled"}`. Per the thinking
/// guide: "Claude Fable 5.1, Claude Mythos 5.1, Claude Fable 5, Claude Mythos 5,
/// Claude Opus 5.5, and Claude Mythos Preview reject `thinking: {type:
/// "disabled"}`. Thinking can't be turned off on these models", while Sonnet 5
/// and Opus 5 accept it (Opus 5 only at effort `high` or below; the walk sends
/// no effort beside it). A Claude numbered 5 or later that the guide does not
/// name is taken to refuse it, like the newest models it does: `disabled` sent
/// where it is refused fails the whole request, while one withheld where it
/// would have been taken leaves the model reasoning, which the audit row names.
/// Every model that refuses it therefore reasons unasked.
fn anthropic_model_refuses_disabled(model: &str) -> bool {
    if is_fable_or_mythos(model) {
        return true;
    }
    let lower = model.to_ascii_lowercase();
    match claude_version(model) {
        Some((5, 0)) => !(lower.contains("sonnet") || lower.contains("opus")),
        Some(v) => v >= (5, 0),
        None => false,
    }
}

/// Whether `model` refuses a forced tool choice on EVERY request, thinking or
/// not. Per the thinking guide: forced tool use "works with adaptive thinking.
/// The exceptions are Claude Opus 5.5, Claude Fable 5.1, and Claude Mythos 5.1,
/// which reject forced tool use on every request with a 400 error" — so a
/// Claude from 5.5, and a Fable or Mythos from 5.1. A Claude numbered past the
/// ones it names is taken to refuse it too, as with `disabled`: a forced choice
/// sent where it is refused fails the whole request, while one relaxed where it
/// would have been taken is named on the audit row.
fn anthropic_model_refuses_forced_choice(model: &str) -> bool {
    claude_version(model).is_some_and(|v| v >= (5, 5) || (is_fable_or_mythos(model) && v >= (5, 1)))
}

/// Whether `model` takes only the default `temperature` and `top_p` on every
/// request, thinking or not. Per the thinking guide: "On Claude Fable 5.1,
/// Claude Mythos 5.1, Claude Fable 5, Claude Mythos 5, Claude Mythos Preview,
/// Claude Opus 5.5, Claude Opus 5, Claude Opus 4.8, Claude Opus 4.7, and Claude
/// Sonnet 5, non-default `temperature`, `top_p`, or `top_k` values return a 400
/// error on every request, regardless of whether thinking is used" — every
/// Fable and Mythos, every Claude numbered 5 or later, and Opus from 4.7. On
/// older models the restriction holds only while thinking is on.
fn anthropic_model_takes_only_default_sampling(model: &str) -> bool {
    is_fable_or_mythos(model)
        || claude_version(model).is_some_and(|v| {
            v >= (5, 0) || (v >= (4, 7) && model.to_ascii_lowercase().contains("opus"))
        })
}

/// The largest `max_tokens` the gateway gives a NON-streaming Anthropic
/// request of its own accord. Anthropic's SDKs refuse a non-streaming request
/// "expected to exceed a 10-minute timeout", reckoning an hour per 128 000
/// tokens of `max_tokens` (`_calculate_nonstreaming_timeout`) — so 21 333 —
/// and hold Claude Opus 4 and 4.1 to 8 192 (`MODEL_NONSTREAMING_TOKENS`). Both
/// sit above the 4096 default a request is given where it does not think.
fn anthropic_non_streaming_max_tokens(model: &str) -> u32 {
    const TEN_MINUTES_OF_TOKENS: u32 = 21_333;
    const OPUS_4_NON_STREAMING: u32 = 8_192;
    let opus_4 = model.to_ascii_lowercase().contains("opus")
        && claude_version(model).is_some_and(|v| v == (4, 0) || v == (4, 1));
    if opus_4 { OPUS_4_NON_STREAMING } else { TEN_MINUTES_OF_TOKENS }
}

/// Anthropic's `display` for a client's ask to see the reasoning, in the
/// grammar's own words, or `None` to leave the model's default.
fn anthropic_display(show: Option<bool>) -> Option<String> {
    show.map(|show| if show { "summarized" } else { "omitted" }.to_string())
}

/// See [`DomainRequest::anthropic_reasoning_plan`].
struct AnthropicReasoningPlan {
    thinking: Option<ThinkingConfig>,
    effort: Option<&'static str>,
    temperature: Option<f64>,
    top_p: Option<f64>,
    tool_choice: Option<Value>,
    dropped: Vec<String>,
}

/// Anthropic's thinking for a request that asks to reason, and the
/// `output_config.effort` that goes with it.
///
/// - **Adaptive models** get `{type: "adaptive"}` with the depth on
///   `output_config.effort` — "where adaptive thinking is available, effort is
///   the recommended way to control thinking depth".
/// - **Manual models** get `{type: "enabled", budget_tokens}`, the budget held
///   inside the spec's bound — "Must be ≥1024 and less than `max_tokens`" —
///   and at most HALF of `max_tokens`, the hard cap on thinking and answer
///   together: a budget just under the cap would leave the answer a token or
///   two. When half the cap is below the 1024-token minimum there is no
///   thinking at all (an out-of-bounds budget is a 400, not a smaller answer).
fn anthropic_thinking(
    upstream_model: &str,
    reasoning: &DomainReasoning,
    max_tokens: u32,
    facts: &UpstreamFacts,
) -> (Option<ThinkingConfig>, Option<&'static str>) {
    const MIN_BUDGET: u32 = 1024;
    let config = |r#type: &str, budget_tokens| ThinkingConfig {
        r#type: r#type.to_string(),
        budget_tokens,
        display: None,
        extra: BTreeMap::new(),
    };
    if anthropic_model_is_adaptive(upstream_model) {
        let mut adaptive = config("adaptive", None);
        // Claude 4.7 and later default `display` to "omitted" — empty thinking
        // text — and 4.6 to "summarized", so a client's explicit ask either way
        // is stated; an unstated one leaves the model's default.
        adaptive.display = anthropic_display(reasoning.show);
        return (Some(adaptive), reasoning.effort.as_ref().map(|e| facts.effort_sent(e)));
    }
    let ceiling = max_tokens / 2;
    if ceiling < MIN_BUDGET {
        return (None, None);
    }
    // A manual budget is required; an unstated depth takes the one Anthropic
    // itself defaults adaptive thinking to.
    let budget = reasoning
        .budget_tokens
        .unwrap_or_else(|| effort_to_budget(reasoning.effort.as_ref().unwrap_or(&ReasoningEffort::High)))
        .clamp(MIN_BUDGET, ceiling);
    let mut manual = config("enabled", Some(budget));
    // A manual-budget Claude returns its thinking summarized unless told to
    // omit it, so only the ask to hide it is stated.
    if reasoning.show == Some(false) && is_claude_model(upstream_model) {
        manual.display = anthropic_display(Some(false));
    }
    (Some(manual), None)
}

/// A value that asks for nothing — `null`, `false`, an empty string or list
/// (an OpenAI SDK replays an assistant turn with `refusal: null`,
/// `annotations: []`): not a part a translation can lose.
pub(crate) fn asks_nothing(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        // An empty object can be a request of its own (`web_search_options: {}`
        // turns search on with its defaults).
        _ => false,
    }
}

/// One [`DomainRequest::history_parts`] entry: a member or part the domain
/// does not model, by its kind and the role of the message it sits on — what
/// naming it needs. The response cache keys the client's own request, so it reads none.
fn history_entry(role: &str, kind: &str) -> Value {
    serde_json::json!({"role": role, "kind": kind})
}

/// What a Chat message carries that the domain does not model: the `name` of
/// a message other than a tool result (whose name its call holds) and a text,
/// image or audio part's members beside its data on any role, and on a non-user message a
/// content part other than text, an assistant's reasoning (a
/// `reasoning_content` / `reasoning` key, a Mistral `thinking` chunk — another
/// provider's reasoning, which no target verifies) and a message key with no
/// domain field — Mistral's `prefix` among them: its answer repeats the
/// prefix, every other protocol's prefill is answered with the continuation
/// alone.
fn chat_history_parts(msg: &Message) -> Vec<Value> {
    let role = msg.role.as_str();
    let user = role == "user";
    let mut out = Vec::new();
    if msg.name.is_some() && !matches!(role, "tool" | "function") {
        out.push(history_entry(role, "name"));
    }
    if let Some(MessageContent::Parts(parts)) = &msg.content {
        for part in parts {
            // A part's members beside its data, on any role.
            if let ContentPart::Text { extra, .. } | ContentPart::ImageUrl { extra, .. } | ContentPart::InputAudio { extra, .. } = part {
                out.extend(extra.iter().filter(|(_, v)| !asks_nothing(v)).map(|(k, _)| history_entry(role, k)));
            }
            let kind = match part {
                ContentPart::Text { .. } => continue,
                _ if user => continue,
                ContentPart::ImageUrl { .. } => "image_url",
                ContentPart::InputAudio { .. } => "input_audio",
                ContentPart::Unknown(v) => v.get("type").and_then(Value::as_str).unwrap_or("untyped"),
            };
            out.push(history_entry(role, kind));
        }
    }
    if !user {
        out.extend(msg.extra.iter().filter(|(_, v)| !asks_nothing(v)).map(|(k, _)| history_entry(role, k)));
    }
    out
}

/// A value's SHA-256 over its JSON serialization, written straight into the
/// hasher.
pub(crate) mod json_digest {
    use sha2::Digest;

    /// Feeds the bytes it is written straight to the hasher.
    struct Feed(sha2::Sha256);

    impl std::io::Write for Feed {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.update(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub trait Hashable {
        fn sha256_hex(&self) -> String;
    }

    impl<T: serde::Serialize> Hashable for T {
        fn sha256_hex(&self) -> String {
            let mut feed = Feed(sha2::Sha256::new());
            let _ = serde_json::to_writer(&mut feed, self);
            hex::encode(feed.0.finalize())
        }
    }
}

/// The prefix of the signature the gateway writes on a thinking block it
/// builds for an Anthropic client from another upstream's reasoning.
pub const SYNTHETIC_SIGNATURE_PREFIX: &str = "synth_";

/// A signature the gateway wrote itself: it seals nothing Anthropic verifies,
/// so a block carrying one is read as unsigned.
pub fn is_synthetic_signature(signature: &str) -> bool {
    signature.starts_with(SYNTHETIC_SIGNATURE_PREFIX)
}

/// How the audit row names `n` thinking blocks a request to Anthropic left
/// out for want of a signature Anthropic verifies.
pub(crate) fn unsigned_thinking_label(n: usize) -> String {
    match n {
        1 => "thinking without an Anthropic signature".to_string(),
        n => format!("thinking without an Anthropic signature (×{n})"),
    }
}

/// How the audit row names `n` thinking blocks a same-protocol forward to
/// Anthropic left out because the gateway built them, with its placeholder
/// signature, from another provider's reasoning.
pub(crate) fn placeholder_thinking_label(n: usize) -> String {
    match n {
        1 => "thinking the gateway built from another provider".to_string(),
        n => format!("thinking the gateway built from another provider (×{n})"),
    }
}

/// How the audit row names a manual thinking budget dropped because the turn
/// the request continues opens with no signed thinking block.
pub(crate) const UNSEALED_TURN_REASONING: &str = "reasoning (the turn it continues opens with no signed thinking)";

/// The `extra` keys the domain carries in a field of its own (the cap, the
/// reasoning request, the built-in tools named by their own entry, the history
/// parts): never named as a parameter a translation dropped.
const EXTRA_MODELLED: &[&str] = &[
    "reasoning_effort",
    "openai_max_tokens",
    "openai_max_completion_tokens",
    "anthropic_thinking",
    "responses_reasoning",
    "gemini_include_thoughts",
    "gemini_thinking_level",
    "gemini_builtin_tools",
];

/// A lifted knob at the value its protocol takes when it is absent — what an
/// SDK sends by default (`n: 1`, a zero penalty, `truncation: "disabled"`):
/// leaving it out asks the target for the same thing, so it is not named.
fn is_wire_default(key: &str, value: &Value) -> bool {
    match key {
        "openai_n" | "gemini_candidate_count" => value.as_f64() == Some(1.0),
        "openai_frequency_penalty" | "openai_presence_penalty" | "gemini_frequency_penalty"
        | "gemini_presence_penalty" => value.as_f64() == Some(0.0),
        "openai_service_tier" => matches!(value.as_str(), Some("auto" | "default")),
        "responses_truncation" => value.as_str() == Some("disabled"),
        "gemini_response_mime_type" => value.as_str() == Some("text/plain"),
        _ => false,
    }
}

/// Client fields kept verbatim in `extra` that the parsers read PART of: the
/// members the domain models (Anthropic `output_config.effort` is the
/// reasoning depth, a Responses `text.format` the response format). Their other
/// members (`output_config.format`, `text.verbosity`) are named on their own.
const EXTRA_PARTLY_MODELLED: &[(&str, &[&str])] = &[("output_config", &["effort"]), ("text", &["format"])];

/// The `not_carried` entries for one `extra` key on a translation: the
/// client's own parameter (a lifted knob, `openai_seed` → `seed`, or an
/// unknown field kept verbatim), which no walk to another protocol renders.
/// None for a key the domain models elsewhere and for a value that asks
/// nothing; a partly modelled key is named by its other members.
fn extra_not_carried(key: &str, value: &Value) -> Vec<String> {
    if key == "anthropic_thinking" {
        return anthropic_thinking_not_carried(value);
    }
    if EXTRA_MODELLED.contains(&key) || asks_nothing(value) || is_wire_default(key, value) {
        return Vec::new();
    }
    if let Some((_, modelled)) = EXTRA_PARTLY_MODELLED.iter().find(|(k, _)| *k == key) {
        return match value.as_object() {
            Some(members) => members
                .iter()
                .filter(|(m, v)| !modelled.contains(&m.as_str()) && !asks_nothing(v))
                .map(|(m, _)| format!("parameter {key}.{m}"))
                .collect(),
            None => vec![format!("parameter {key}")],
        };
    }
    // Gemini's JSON output is the domain's `response_format`; another mime type
    // (enum output, XML) is not.
    if key == "gemini_response_mime_type" && value.as_str() == Some("application/json") {
        return Vec::new();
    }
    let name = ["openai_", "anthropic_", "responses_", "gemini_"]
        .iter()
        .find_map(|p| key.strip_prefix(p))
        .unwrap_or(key);
    vec![format!("parameter {name}")]
}

/// Whether the Responses walk sends `block` as an `input_file`, the one part
/// with a place for a file's `detail` — the one reading the walk
/// ([`domain_to_responses_input_parts`]) and the naming of a lost `detail`
/// ([`DomainRequest::not_carried_to`]) share. A text document goes as its
/// text, a document with no bytes as its name, a file by an image URL as an
/// image, a file with no locator as its name.
fn responses_sends_input_file(block: &DomainContentBlock) -> bool {
    match block {
        DomainContentBlock::Document { data, media_type, .. } => {
            !media_type.starts_with("text/") && (media_type == "document/url" || !data.is_empty())
        }
        DomainContentBlock::File { file_id, url, media_type, .. } => {
            file_id.is_some() || (url.is_some() && !media_type.as_deref().is_some_and(|m| m.starts_with("image/")))
        }
        _ => false,
    }
}

/// The objects of a list a client or an upstream wrote — none where it is no
/// list.
fn object_list(value: Option<&Value>) -> Vec<Value> {
    value.and_then(Value::as_array).into_iter().flatten().filter(|v| v.is_object()).cloned().collect()
}

/// What of an Anthropic `thinking` the domain does not model, named on a
/// translation: a type other than `enabled` / `adaptive` / `disabled` (the
/// parser reads `between_tools` as no reasoning request), a `display` other
/// than `summarized` / `omitted` (`updates`), and any other member
/// (`block_binding`). The type's depth and `budget_tokens` are modelled.
fn anthropic_thinking_not_carried(thinking: &Value) -> Vec<String> {
    let Some(members) = thinking.as_object() else { return Vec::new() };
    members
        .iter()
        .filter(|(k, v)| !asks_nothing(v) && k.as_str() != "budget_tokens")
        .filter(|(k, v)| match k.as_str() {
            "type" => !matches!(v.as_str(), Some("enabled" | "adaptive" | "disabled")),
            "display" => !matches!(v.as_str(), Some("summarized" | "omitted")),
            _ => true,
        })
        .map(|(k, v)| match v.as_str() {
            Some(word) if matches!(k.as_str(), "type" | "display") => format!("parameter thinking.{k} {word}"),
            _ => format!("parameter thinking.{k}"),
        })
        .collect()
}

fn extract_text_content(content: &MessageContent) -> String {
    match content {
        MessageContent::Text(t) => t.clone(),
        MessageContent::Parts(parts) => parts
            .iter()
            .filter_map(|p| match p {
                ContentPart::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(""),
    }
}

/// An Anthropic image as a domain block — the one reading of a user
/// message's image and a tool result's.
fn anthropic_image(source: &ImageSource, cache_control: &Option<CacheControl>) -> DomainContentBlock {
    if source.r#type == "file" {
        // A file source states no media type; the block says it is an image,
        // which is what every walk renders a file as.
        return DomainContentBlock::File { detail: None,
            file_id: source.file_id.clone(),
            url: None,
            media_type: Some(source.media_type.clone()).filter(|s| !s.is_empty()).or_else(|| Some("image/*".to_string())),
            filename: None,
            cache_control: cache_control.clone(),
        };
    }
    let (data, media_type) = if source.r#type == "url" {
        (source.url.clone().unwrap_or_default(), "image/url".to_string())
    } else {
        (source.data.clone(), source.media_type.clone())
    };
    DomainContentBlock::Image { detail: None, data, media_type, cache_control: cache_control.clone() }
}

/// An Anthropic document as a domain block — the one reading of a user
/// message's document and a tool result's.
fn anthropic_document(
    source: &ImageSource,
    title: &Option<String>,
    context: &Option<String>,
    citations: &Option<Value>,
    cache_control: &Option<CacheControl>,
) -> DomainContentBlock {
    if source.r#type == "file" {
        return DomainContentBlock::File { detail: None,
            file_id: source.file_id.clone(),
            url: None,
            media_type: Some(source.media_type.clone()).filter(|s| !s.is_empty()),
            filename: title.clone(),
            cache_control: cache_control.clone(),
        };
    }
    let (data, media_type, nested_content) = match source.r#type.as_str() {
        "content" => (String::new(), String::new(), source.content.as_ref().and_then(|c| serde_json::to_value(c).ok())),
        "url" => (source.url.clone().unwrap_or_default(), "document/url".to_string(), None),
        "text" => (source.data.clone(), "text/plain".to_string(), None),
        _ => (source.data.clone(), source.media_type.clone(), None),
    };
    DomainContentBlock::Document { detail: None,
        data,
        media_type,
        title: title.clone(),
        context: context.clone(),
        citations: citations.clone(),
        cache_control: cache_control.clone(),
        nested_content,
    }
}

/// An Anthropic tool result's content as domain blocks: its text, images and
/// documents each with its own breakpoint, and a block of a type the parser
/// does not model as it was sent.
fn anthropic_tool_result_content(content: &Option<ToolResultContent>) -> Vec<DomainContentBlock> {
    match content {
        None => vec![DomainContentBlock::Text { text: String::new(), cache_control: None, citations: Vec::new() }],
        Some(ToolResultContent::Text(t)) => vec![DomainContentBlock::Text { text: t.clone(), cache_control: None, citations: Vec::new() }],
        Some(ToolResultContent::Blocks(blocks)) => blocks
            .iter()
            .map(|b| match b {
                ToolResultBlock::Text { text, cache_control, extra } => DomainContentBlock::Text {
                    text: text.clone(),
                    cache_control: cache_control.clone(),
                    citations: block_citations(extra),
                },
                ToolResultBlock::Image { source, cache_control, .. } => anthropic_image(source, cache_control),
                ToolResultBlock::Document { source, title, context, citations, cache_control, .. } => {
                    anthropic_document(source, title, context, citations, cache_control)
                }
                ToolResultBlock::Unknown(v) => {
                    detect_synthetic_block(v).unwrap_or_else(|| DomainContentBlock::Unknown { value: v.clone() })
                }
            })
            .collect(),
    }
}

/// The members of an Anthropic message and of its blocks the domain does not
/// model — a system message's `output_config` (per-message effort) and
/// `clear_at`, a text's `citations`, a call's `caller`, a tool result's
/// `status` and `toolset_name`, an image's `transformations` — each as a
/// [`DomainRequest::history_parts`] entry, so a walk that leaves them behind
/// names them.
pub(crate) fn anthropic_history_parts(msg: &AnthropicMessage) -> Vec<Value> {
    let role = msg.role.as_str();
    let mut out = Vec::new();
    let mut members = |extra: &BTreeMap<String, Value>| {
        out.extend(extra.iter().filter(|(k, v)| member_is_lost(k, v)).map(|(k, _)| history_entry(role, k)));
    };
    members(&msg.extra);
    let AnthropicContent::Blocks(blocks) = &msg.content else {
        return out;
    };
    // A document by file reference is read as a file, which keeps no
    // context or citation settings; a content document's texts are read as
    // its raw content, which another walk renders without their citations.
    let file_members = |source: &ImageSource, context: &Option<String>, citations: &Option<Value>| {
        let nested_cited = source.content.iter().flatten().any(|b| matches!(b, ContentBlock::Text { extra, .. }
            if extra.iter().any(|(k, v)| k == "citations" && member_is_lost(k, v))));
        (source.r#type == "file")
            .then(|| [("context", settings_lost(context.as_deref(), &None)), ("citations", settings_lost(None, citations))])
            .into_iter()
            .flatten()
            .chain(nested_cited.then_some(("citations", true)))
            .filter(|(_, set)| *set)
            .map(|(k, _)| history_entry(role, k))
            .collect::<Vec<_>>()
    };
    let mut files = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Text { extra, .. } | ContentBlock::ToolUse { extra, .. } | ContentBlock::Thinking { extra, .. } => {
                members(extra)
            }
            // An image's or a document's source members beside its data (any
            // the API adds) reach no other protocol: named like the block's.
            ContentBlock::Image { source, extra, .. } => {
                members(extra);
                members(&source.extra);
            }
            ContentBlock::Document { source, context, citations, extra, .. } => {
                members(extra);
                members(&source.extra);
                files.extend(file_members(source, context, citations))
            }
            ContentBlock::ToolResult { content, extra, .. } => {
                members(extra);
                if let Some(ToolResultContent::Blocks(inner)) = content {
                    for b in inner {
                        match b {
                            ToolResultBlock::Text { extra, .. } => members(extra),
                            ToolResultBlock::Image { source, extra, .. } => {
                                members(extra);
                                members(&source.extra);
                            }
                            ToolResultBlock::Document { source, context, citations, extra, .. } => {
                                members(extra);
                                members(&source.extra);
                                files.extend(file_members(source, context, citations))
                            }
                            ToolResultBlock::Unknown(_) => {}
                        }
                    }
                }
            }
            ContentBlock::Unknown(_) => {}
        }
    }
    out.extend(files);
    out
}

/// Whether leaving out an Anthropic message's or block's member `key` loses
/// something: not when it asks nothing ([`asks_nothing`]), nor at the spec's
/// default — a call's `caller: {"type": "direct"}` (the model called it, as
/// every call on every other protocol is called; Anthropic states it on every
/// call of an answer, so a client sends it back on every call), a tool
/// result's `status: "completed"`, a system message's `clear_at: "never"` (a
/// walk folds the message into the system channel, where it stays). The one
/// test of every reader of the messages' and blocks' `extra` maps.
pub(crate) fn member_is_lost(key: &str, value: &Value) -> bool {
    !asks_nothing(value)
        && !match key {
            "caller" => value.get("type").and_then(Value::as_str) == Some("direct"),
            "status" => value.as_str() == Some("completed"),
            "clear_at" => value.as_str() == Some("never"),
            _ => false,
        }
}

/// The members of an Anthropic system prompt's blocks beside their text (a
/// block's `citations`), each as a system-role [`DomainRequest::history_parts`]
/// entry, so a translation that leaves them behind names them.
fn anthropic_system_parts(system: Option<&SystemPrompt>) -> Vec<Value> {
    let Some(SystemPrompt::Blocks(blocks)) = system else {
        return Vec::new();
    };
    blocks
        .iter()
        .flat_map(|b| b.extra.iter())
        .filter(|(k, v)| member_is_lost(k, v))
        .map(|(k, _)| history_entry("system", k))
        .collect()
}

/// Repair tool call/response pairing for ChatCompletions output.
///
/// vLLM/Mistral requires:
///  - Every assistant tool_call has a matching tool response
///  - Tool responses immediately follow their assistant (no intervening user messages)
///
/// After context compaction, Claude Code may drop tool_results. This function:
///  1. Collects tool_call_ids from tool responses
///  2. Strips orphaned tool_calls from assistant messages (no matching response)
///  3. Removes orphaned tool responses (no matching call)
///  4. Re-orders: if a user message sits between assistant(tc) and its tool responses,
///     moves the user message after the tool block.
fn repair_tool_call_pairing(messages: &mut Vec<Message>) {
    use std::collections::HashSet;

    // Pass 1: collect all tool_call_ids that have tool responses
    let tool_response_ids: HashSet<String> = messages
        .iter()
        .filter(|m| m.role == "tool")
        .filter_map(|m| m.tool_call_id.clone())
        .collect();

    // Pass 2: collect all tool_call_ids from assistant messages
    let assistant_call_ids: HashSet<String> = messages
        .iter()
        .filter(|m| m.role == "assistant")
        .flat_map(|m| {
            m.tool_calls
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|tc| tc.id.clone())
        })
        .collect();

    // Pass 3: strip orphaned tool_calls from assistant messages
    let mut modified = false;
    for msg in messages.iter_mut() {
        if msg.role == "assistant"
            && let Some(tcs) = &mut msg.tool_calls {
                let before = tcs.len();
                tcs.retain(|tc| tool_response_ids.contains(&tc.id));
                if tcs.len() != before {
                    modified = true;
                }
                if tcs.is_empty() {
                    msg.tool_calls = None;
                }
            }
    }

    // Pass 4: remove orphaned tool responses (no matching assistant call)
    let before_len = messages.len();
    messages.retain(|m| {
        if m.role == "tool"
            && let Some(id) = &m.tool_call_id {
                return assistant_call_ids.contains(id);
            }
        true
    });
    if messages.len() != before_len {
        modified = true;
    }

    // Pass 5: deduplicate tool responses — keep only the last occurrence per tool_call_id.
    // After compaction, Claude Code may rebuild history with the same tool_use_id appearing
    // multiple times. vLLM/Mistral reject duplicate tool_call_ids.
    {
        let mut seen: HashSet<String> = HashSet::new();
        let before_len = messages.len();
        // Iterate in reverse so we keep the *last* occurrence
        let mut i = messages.len();
        while i > 0 {
            i -= 1;
            if messages[i].role == "tool"
                && let Some(id) = &messages[i].tool_call_id
                    && !seen.insert(id.clone()) {
                        messages.remove(i);
                    }
        }
        if messages.len() != before_len {
            modified = true;
        }
    }

    // Pass 6: remove empty assistant messages (had only tool_calls, all stripped)
    messages.retain(|m| m.role != "assistant" || m.tool_calls.is_some() || m.content.is_some());

    // Pass 7: re-order — if user message sits between assistant(tc) and its tool responses,
    // merge it into the last tool response (vLLM rejects "user" after "tool").
    let mut i = 0;
    while i + 2 < messages.len() {
        if messages[i].role == "assistant"
            && messages[i].tool_calls.is_some()
            && messages[i + 1].role == "user"
            && messages[i + 2].role == "tool"
        {
            // Find end of tool response block
            let mut tool_end = i + 2;
            while tool_end + 1 < messages.len() && messages[tool_end + 1].role == "tool" {
                tool_end += 1;
            }
            // Remove user message
            let user_msg = messages.remove(i + 1);
            // After removal, tool_end shifted left by 1
            let tool_end = tool_end - 1;
            // Merge user text into the last tool message to avoid user-after-tool
            let user_text = user_msg
                .content
                .as_ref()
                .map(extract_text_content)
                .unwrap_or_default();
            if !user_text.is_empty()
                && let Some(MessageContent::Text(existing)) =
                    &mut messages[tool_end].content
                {
                    existing.push_str("\n\n");
                    existing.push_str(&user_text);
                }
            modified = true;
            // Don't advance i — re-check in case of further issues
        } else {
            i += 1;
        }
    }

    if modified {
        tracing::debug!("repaired tool call/response pairing in ChatCompletions output");
    }
}

fn domain_content_to_text(blocks: &[DomainContentBlock]) -> String {
    blocks
        .iter()
        .filter_map(|b| match b {
            DomainContentBlock::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

// ─── from_anthropic helpers ───

fn convert_anthropic_message(msg: &AnthropicMessage, out: &mut Vec<DomainMessage>) {
    // A system message keeps its own members (`DomainRole::System::members`).
    let system = || DomainRole::System { members: msg.extra.clone() };
    match &msg.content {
        AnthropicContent::Text(text) => {
            let role = match msg.role.as_str() {
                "assistant" => DomainRole::Assistant,
                "system" => system(),
                _ => DomainRole::User,
            };
            out.push(DomainMessage {
                role,
                content: vec![DomainContentBlock::Text {
                    text: text.clone(),
                    cache_control: None,
                    citations: Vec::new(),
                }],
            });
        }
        AnthropicContent::Blocks(blocks) => {
            if msg.role == "assistant" {
                let mut content = Vec::new();
                for block in blocks {
                    match block {
                        ContentBlock::Text {
                            text,
                            cache_control,
                            extra,
                        } => {
                            content.push(DomainContentBlock::Text {
                                text: text.clone(),
                                cache_control: cache_control.clone(),
                                citations: block_citations(extra),
                            });
                        }
                        ContentBlock::ToolUse {
                            id,
                            name,
                            input,
                            cache_control,
                            ..
                        } => {
                            content.push(DomainContentBlock::ToolUse {
                                id: id.clone(),
                                name: name.clone(),
                                input: input.clone(),
                                input_raw: None,
                                cache_control: cache_control.clone(),
                                thought_signature: None,
                            });
                        }
                        ContentBlock::Thinking {
                            thinking,
                            signature, ..
                        } => {
                            // The gateway's own placeholder, or an empty
                            // signature, seals nothing Anthropic would verify:
                            // kept as written, signed by no one.
                            let verified = signature.as_deref().is_some_and(|s| !s.is_empty() && !is_synthetic_signature(s));
                            content.push(DomainContentBlock::Thinking {
                                thinking: thinking.clone(),
                                signature: signature.clone(),
                                signed_by: verified.then_some(ApiVersion::AnthropicMessages),
                            });
                        }
                        ContentBlock::Unknown(v) => {
                            // Preserve unrecognized blocks (incl. future Anthropic content types).
                            let dcb = detect_synthetic_block(v)
                                .unwrap_or_else(|| DomainContentBlock::Unknown { value: v.clone() });
                            content.push(dcb);
                        }
                        other => {
                            // Catch-all: serialize the raw block as Unknown so nothing is silently
                            // discarded (matches the "every dropped payload leaves a visible marker"
                            // invariant). Covers e.g. ToolResult or Image in an assistant message —
                            // rare under normal Anthropic protocol but legal.
                            let value = serde_json::to_value(other).unwrap_or(Value::Null);
                            content.push(DomainContentBlock::Unknown { value });
                        }
                    }
                }
                if !content.is_empty() {
                    out.push(DomainMessage {
                        role: DomainRole::Assistant,
                        content,
                    });
                }
            } else {
                // user / system (and any non-assistant role): tool results →
                // separate Tool-role messages; text/image → a single message
                // whose role is System for `system`, User otherwise.
                let mut user_content = Vec::new();
                for block in blocks {
                    match block {
                        ContentBlock::Text {
                            text,
                            cache_control,
                            extra,
                        } => {
                            user_content.push(DomainContentBlock::Text {
                                text: text.clone(),
                                cache_control: cache_control.clone(),
                                citations: block_citations(extra),
                            });
                        }
                        ContentBlock::Image {
                            source,
                            cache_control,
                            ..
                        } => user_content.push(anthropic_image(source, cache_control)),
                        ContentBlock::Document {
                            source,
                            title,
                            context,
                            citations,
                            cache_control, ..
                        } => user_content.push(anthropic_document(source, title, context, citations, cache_control)),
                        ContentBlock::Unknown(v) => {
                            let block = detect_synthetic_block(v)
                                .unwrap_or_else(|| DomainContentBlock::Unknown { value: v.clone() });
                            user_content.push(block);
                        }
                        ContentBlock::ToolResult {
                            tool_use_id,
                            content,
                            is_error,
                            cache_control,
                            ..
                        } => {
                            out.push(DomainMessage {
                                role: DomainRole::Tool {
                                    tool_call_id: tool_use_id.clone(),
                                    is_error: *is_error,
                                    cache_control: cache_control.clone(),
                                },
                                content: anthropic_tool_result_content(content),
                            });
                        }
                        other => {
                            // Catch-all: serialize as Unknown so unrecognized blocks (incl. future
                            // Anthropic types, or Thinking/ToolUse in a user role) leave a visible
                            // marker rather than being silently dropped.
                            let value = serde_json::to_value(other).unwrap_or(Value::Null);
                            user_content.push(DomainContentBlock::Unknown { value });
                        }
                    }
                }
                // A system message that only sets members (Claude Code's
                // effort-only message after a compaction: `content: []`)
                // carries nothing else: kept, so the Anthropic walk
                // re-rendering the client's request sends it back where it
                // was; every other walk has no text of it to fold.
                let members_only = msg.role == "system" && !msg.extra.is_empty();
                if !user_content.is_empty() || members_only {
                    out.push(DomainMessage {
                        role: if msg.role == "system" { system() } else { DomainRole::User },
                        content: user_content,
                    });
                }
            }
        }
    }
}

// ─── shared parser helpers ───

/// Parse a wire tool-argument string (OpenAI `function.arguments`) into a
/// `(Value, Option<String>)` pair. `input_raw` is populated whenever the raw
/// string is non-trivial — preserved verbatim so operators can diagnose
/// malformed JSON. On parse failure, `input = Value::Null` and `input_raw`
/// carries the original wire bytes.
fn parse_tool_arguments(args_str: &str) -> (Value, Option<String>) {
    match serde_json::from_str::<Value>(args_str) {
        Ok(v) => (v, Some(args_str.to_string())),
        Err(_) => (Value::Null, Some(args_str.to_string())),
    }
}

/// A stored blob's name: the lowercase hex SHA-256 of its bytes.
fn is_content_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Detect a Streamscope-synthetic block (`blob_ref` / `stripped`) from raw JSON.
/// Returns `Some(DomainContentBlock)` when the `type` field matches, otherwise
/// `None` so callers can fall back to their normal `Unknown(raw)` path.
fn detect_synthetic_block(v: &Value) -> Option<DomainContentBlock> {
    let ty = v.get("type").and_then(|t| t.as_str())?;
    match ty {
        "blob_ref" => {
            // Every stored blob is named by the SHA-256 of its bytes. A part
            // naming anything else is not a stored blob — a client's own part
            // of that name, kept as `Unknown` — so a hash read from a parsed
            // message is always one a route can address and nothing else.
            let content_hash = v
                .get("content_hash")
                .and_then(|s| s.as_str())
                .filter(|h| is_content_hash(h))?
                .to_string();
            let media_type = v
                .get("media_type")
                .and_then(|s| s.as_str())
                .unwrap_or("application/octet-stream")
                .to_string();
            let size_bytes = v.get("size_bytes").and_then(|n| n.as_u64());
            let blob_type = v
                .get("blob_type")
                .and_then(|s| s.as_str())
                .and_then(|s| s.parse::<BlobType>().ok());
            Some(DomainContentBlock::BlobRef {
                content_hash,
                media_type,
                size_bytes,
                blob_type,
                cache_control: None,
            })
        }
        "stripped" => {
            let media_type = v
                .get("media_type")
                .and_then(|s| s.as_str())
                .map(String::from);
            let size_bytes = v.get("size_bytes").and_then(|n| n.as_u64());
            let reason = v
                .get("reason")
                .and_then(|s| s.as_str())
                .map(String::from);
            Some(DomainContentBlock::Stripped {
                media_type,
                size_bytes,
                reason,
            })
        }
        _ => None,
    }
}

/// Serialize a Streamscope-synthetic block (`BlobRef` / `Stripped`) back to its
/// stored wire JSON. Used by `to_*` branches that need to round-trip the block
/// through a protocol's `Unknown` catch-all (OpenAI `ContentPart::Unknown`,
/// Anthropic `ContentBlock::Unknown`, Gemini `GeminiPart::Unknown`).
fn synthetic_block_to_value(block: &DomainContentBlock) -> Option<Value> {
    match block {
        DomainContentBlock::BlobRef {
            content_hash,
            media_type,
            size_bytes,
            blob_type,
            ..
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), Value::String("blob_ref".into()));
            obj.insert("content_hash".into(), Value::String(content_hash.clone()));
            obj.insert("media_type".into(), Value::String(media_type.clone()));
            if let Some(n) = size_bytes {
                obj.insert("size_bytes".into(), Value::Number((*n).into()));
            }
            if let Some(bt) = blob_type {
                obj.insert("blob_type".into(), Value::String(bt.as_str().to_string()));
            }
            Some(Value::Object(obj))
        }
        DomainContentBlock::Stripped {
            media_type,
            size_bytes,
            reason,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), Value::String("stripped".into()));
            if let Some(mt) = media_type {
                obj.insert("media_type".into(), Value::String(mt.clone()));
            }
            if let Some(n) = size_bytes {
                obj.insert("size_bytes".into(), Value::Number((*n).into()));
            }
            if let Some(r) = reason {
                obj.insert("reason".into(), Value::String(r.clone()));
            }
            Some(Value::Object(obj))
        }
        _ => None,
    }
}

// ─── from_chat_completions helpers ───

/// A Chat message's content (`chat`), or a Responses message's read through
/// the same typed parts: only Chat reads the `video_url` extension, which the
/// Responses input union has no place for — there it is the client's part.
fn convert_chat_content_to_domain(content: Option<&MessageContent>, chat: bool) -> Vec<DomainContentBlock> {
    match content {
        Some(MessageContent::Text(text)) => {
            vec![DomainContentBlock::Text {
                text: text.clone(),
                cache_control: None,
                citations: Vec::new(),
            }]
        }
        Some(MessageContent::Parts(parts)) => parts
            .iter()
            .map(|p| match p {
                ContentPart::Text { text, .. } => DomainContentBlock::Text {
                    text: text.clone(),
                    cache_control: None,
                    citations: Vec::new(),
                },
                ContentPart::ImageUrl { image_url, .. } => {
                    let detail = image_url.detail.clone();
                    if let Some((media_type, data)) = split_data_uri(&image_url.url) {
                        return DomainContentBlock::Image {
                            data: settled_base64(data),
                            media_type: media_type.to_ascii_lowercase(),
                            cache_control: None,
                            detail,
                        };
                    }
                    DomainContentBlock::Image {
                        data: image_url.url.clone(),
                        media_type: "image/url".to_string(),
                        cache_control: None,
                        detail,
                    }
                }
                // An empty clip is not the clip the client sent: kept as the
                // unknown part it is (`input_audio_of`'s rule).
                ContentPart::InputAudio { input_audio, .. } if input_audio.data.is_empty() => {
                    DomainContentBlock::Unknown {
                        value: serde_json::json!({"type": "input_audio", "input_audio": input_audio}),
                    }
                }
                ContentPart::InputAudio { input_audio, .. } => DomainContentBlock::Audio {
                    data: input_audio.data.clone(),
                    format: input_audio.format.clone(),
                    cache_control: None,
                },
                ContentPart::Unknown(v) => chat.then(|| chat_video_block(v)).flatten().unwrap_or_else(|| parse_responses_content_part(v)),
            })
            .collect(),
        None => Vec::new(),
    }
}

/// A Chat `video_url` part as a video block: `{"type": "video_url",
/// "video_url": {"url": …}}`, the url a base64 data URL of a `video/*` type
/// (its bytes) or any other URL (the clip by URL); a bare string `video_url`
/// is read the same. The llama.cpp / vLLM extension, not OpenAI's Chat spec.
/// `None` — the part kept as sent — for any other part, a part with members
/// beside its `type` and `video_url` the block has no field for, an empty
/// url, or a data URL of another type.
fn chat_video_block(part: &Value) -> Option<DomainContentBlock> {
    let obj = part.as_object()?;
    if obj.get("type").and_then(Value::as_str) != Some("video_url") || obj.len() != 2 {
        return None;
    }
    let inner = obj.get("video_url")?;
    let url = inner.as_str().or_else(|| {
        let inner = inner.as_object()?;
        (inner.len() == 1).then_some(())?;
        inner.get("url")?.as_str()
    })?;
    if url.is_empty() {
        return None;
    }
    if url.starts_with("data:") {
        let (media_type, data) = split_data_uri(url)?;
        // A media type is case-insensitive: read, and held, in lower case.
        let media_type = media_type.to_ascii_lowercase();
        let data = settled_base64(data);
        return (media_type.starts_with("video/") && !data.is_empty()).then_some(DomainContentBlock::Video {
            data,
            media_type,
            url: None,
            cache_control: None,
            members: BTreeMap::new(),
        });
    }
    Some(DomainContentBlock::Video { data: String::new(), media_type: String::new(), url: Some(url.to_string()), cache_control: None, members: BTreeMap::new() })
}

/// A data URL's base64 payload in the standard padded alphabet every walk's
/// base64 field takes — encoding is settled at the parser: one already so
/// spelled is kept as written (no copy of a decode), any other spelling a data
/// URL's reader accepts (URL-safe, unpadded, line-wrapped) decoded and
/// re-encoded, and a payload that is no base64 at all kept as written, for the
/// upstream to judge.
fn settled_base64(b64: &str) -> String {
    use base64::Engine;
    if is_standard_base64(b64) {
        return b64.to_string();
    }
    decode_proto_bytes(b64).map_or_else(|| b64.to_string(), |bytes| base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// A base64 data URL's media type (without its parameters) and payload — the one
/// reader of the `data:<type>;base64,<payload>` shape for every part.
/// A reader compares the media type it returns in lower case (RFC 2045). The
/// scheme and the `base64` token are read as spelled: one reader of the shape
/// for the parsers, the capability gate and the scripts' write-back alike, so
/// a spelling none of them takes is a URL to all.
pub(crate) fn split_data_uri(uri: &str) -> Option<(&str, &str)> {
    let (head, data) = uri.strip_prefix("data:")?.split_once(";base64,")?;
    // The domain compares bare media types: a parameterised string would miss
    // every walk's branch for its type.
    Some((head.split(';').next().unwrap_or(head), data))
}

/// The base64 audio and its format in an `input_audio` part's value, in each
/// spelling a Chat client sends: OpenAI's `{data, format}`, or Mistral's bare
/// base64 string or data URL. A string states no format, so it is read from the
/// data URL's media type or the audio's own leading bytes; audio whose format
/// neither says is `None` — kept as an unknown part, never sent on as a format
/// it might not be. An object without `data` is `None` too: an empty clip is
/// not the clip the client sent.
fn input_audio_of(value: &Value) -> Option<(String, String)> {
    match value {
        Value::Object(o) => {
            let data = o.get("data").and_then(Value::as_str).filter(|d| !d.is_empty())?;
            let format = o
                .get("format")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| sniff_audio_format(data))?;
            Some((data.to_string(), format))
        }
        Value::String(s) => {
            if s.starts_with("data:") {
                let (media_type, data) = split_data_uri(s)?;
                let format = audio_format_of_media_type(media_type).or_else(|| sniff_audio_format(data))?;
                return Some((settled_base64(data), format));
            }
            let format = sniff_audio_format(s)?;
            Some((s.clone(), format))
        }
        _ => None,
    }
}

/// The media type of audio in this format word, as a Gemini blob or a
/// console player takes it: `audio/<format>`, but an `m4a` clip — read from
/// `audio/mp4` — as that type, `audio/m4a` being no registered type.
pub fn audio_media_type(format: &str) -> String {
    match format {
        "m4a" => "audio/mp4".to_string(),
        f => format!("audio/{f}"),
    }
}

/// An audio media type's format word (`audio/mpeg` → `mp3`).
fn audio_format_of_media_type(media_type: &str) -> Option<String> {
    let format = match media_type.to_ascii_lowercase().as_str() {
        "audio/wav" | "audio/x-wav" | "audio/wave" | "audio/vnd.wave" => "wav",
        "audio/mpeg" | "audio/mp3" => "mp3",
        "audio/ogg" => "ogg",
        "audio/flac" | "audio/x-flac" => "flac",
        "audio/webm" => "webm",
        "audio/mp4" | "audio/m4a" | "audio/x-m4a" => "m4a",
        "audio/aac" => "aac",
        _ => return None,
    };
    Some(format.to_string())
}

/// The format base64 audio's leading bytes declare, if they declare one.
fn sniff_audio_format(b64: &str) -> Option<String> {
    use base64::Engine;
    // 16 decoded bytes cover every signature below; 24 base64 chars decode
    // exactly 18 bytes, with no padding to mis-split.
    let head = b64.get(..24)?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(head).ok()?;
    let format = if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
        "wav"
    } else if bytes.len() > 1 && bytes[0] == 0xFF && bytes[1] & 0xF6 == 0xF0 {
        // ADTS: a 12-bit sync and layer bits 00, which MPEG audio never has.
        "aac"
    } else if bytes.starts_with(b"ID3") || (bytes.len() > 1 && bytes[0] == 0xFF && bytes[1] & 0xE0 == 0xE0) {
        "mp3"
    } else if bytes.starts_with(b"OggS") {
        "ogg"
    } else if bytes.starts_with(b"fLaC") {
        "flac"
    } else if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        "webm"
    } else if bytes.get(4..8) == Some(b"ftyp") {
        "m4a"
    } else {
        return None;
    };
    Some(format.to_string())
}

/// The text body of a data URL: `head` as it came (`data:text/plain;base64,`,
/// parameters included) and `text` encoded.
pub(crate) fn text_data_url(url: &str, text: &str) -> Option<String> {
    use base64::Engine;
    let (head, _) = url.split_once(";base64,")?;
    Some(format!("{head};base64,{}", base64::engine::general_purpose::STANDARD.encode(text)))
}

/// Whether a Chat or Responses content part reads as a document.
pub(crate) fn part_is_document(part: &Value) -> bool {
    matches!(parse_responses_content_part(part), DomainContentBlock::Document { .. })
}

/// Whether a Gemini blob reads as a document.
pub(crate) fn gemini_blob_is_document(mime_type: &str, data: &str) -> bool {
    matches!(gemini_inline_block(mime_type, data), Some(DomainContentBlock::Document { .. }))
}

/// Whether a function response's part reads as a document.
pub(crate) fn gemini_response_part_is_document(part: &Value) -> bool {
    matches!(gemini_function_response_part(part), DomainContentBlock::Document { .. })
}

/// Encode a text as a Gemini blob's `data`.
pub(crate) fn gemini_text_data(text: &str) -> String {
    gemini_text_blob_data(text)
}

/// A Responses input part with the prompt-cache breakpoint it marks
/// ([`responses_part_breakpoint`]).
fn responses_input_part(part: &Value) -> DomainContentBlock {
    let mut block = parse_responses_content_part(part);
    if let Some(breakpoint) = responses_part_breakpoint(part)
        && let Some(slot) = block.breakpoint_mut()
    {
        *slot = Some(breakpoint);
    }
    block
}

/// The domain breakpoint a Responses `input_text` / `input_image` /
/// `input_file` part's `prompt_cache_breakpoint` (`mode: "explicit"`) marks:
/// "the exact end of a reusable prompt prefix", as Anthropic's `cache_control`
/// marks the end of its block. It states no lifetime — Anthropic's default:
/// a Responses `ttl` (`30m` | `12h`, a minimum) has no Anthropic equivalent
/// every Anthropic server takes, and one stated by the client is named
/// ([`settle_responses_breakpoints`]).
fn responses_part_breakpoint(part: &Value) -> Option<CacheControl> {
    let kind = part.get("type").and_then(Value::as_str)?;
    if !RESPONSES_BREAKPOINT_PARTS.contains(&kind) {
        return None;
    }
    part.get("prompt_cache_breakpoint")
        .filter(|b| b.is_object() && b.get("mode").is_none_or(|m| m == "explicit"))
        .map(|_| CacheControl::ephemeral())
}

/// The Responses input parts that carry a `prompt_cache_breakpoint`.
const RESPONSES_BREAKPOINT_PARTS: &[&str] = &["input_text", "input_image", "input_file"];

/// How many explicit breakpoints a Responses request writes (the latest
/// four), and how many an Anthropic request may carry at all.
const MAX_CACHE_BREAKPOINTS: usize = 4;

/// Settle a Responses conversation's prompt-cache breakpoints: only the
/// latest [`MAX_CACHE_BREAKPOINTS`] are written ("writes up to the latest four
/// explicit breakpoints"), and Anthropic refuses a request carrying more, so
/// the earlier ones are cleared; each cleared one, and each lifetime the
/// client stated, is named in `history_parts`. `input`, from item `from` on, is what
/// `messages` were read from; `default_ttl` is the request's
/// `prompt_cache_options.ttl`.
fn settle_responses_breakpoints(
    input: &ResponseInput,
    from: usize,
    default_ttl: Option<&str>,
    messages: &mut [DomainMessage],
    history_parts: &mut Vec<Value>,
) {
    let entry = |kind: &str, role: &str| serde_json::json!({"kind": kind, "role": role});
    // The parts the conversion read, by role: a lifetime the client stated
    // goes with no other protocol's breakpoint.
    let mut parts: Vec<(&str, &Value)> = Vec::new();
    match input {
        ResponseInput::Text(_) => {}
        ResponseInput::Messages(msgs) => {
            for msg in tail(msgs, from) {
                if let MessageContent::Parts(ps) = &msg.content {
                    parts.extend(ps.iter().filter_map(|p| match p {
                        ContentPart::Unknown(v) => Some((msg.role.as_str(), v)),
                        _ => None,
                    }));
                }
            }
        }
        ResponseInput::Raw(items) => {
            for item in tail(items, from) {
                // The items `convert_raw_items_to_domain` reads parts of: a
                // tool result's `output`, a message's `content`.
                let kind = item.get("type").and_then(Value::as_str);
                let role = item.get("role").and_then(Value::as_str);
                let (role, list) = match kind {
                    Some("function_call_output" | "custom_tool_call_output") => ("tool", item.get("output")),
                    Some("message") => (role.unwrap_or("user"), item.get("content")),
                    _ => match role {
                        Some(role) => (role, item.get("content")),
                        None => continue,
                    },
                };
                parts.extend(list.and_then(Value::as_array).into_iter().flatten().map(|p| (role, p)));
            }
        }
    }
    for (role, part) in parts {
        if responses_part_breakpoint(part).is_none() {
            continue;
        }
        let ttl = part
            .get("prompt_cache_breakpoint")
            .and_then(|b| b.get("ttl"))
            .and_then(Value::as_str)
            .or(default_ttl);
        if let Some(ttl) = ttl {
            history_parts.push(entry(&format!("prompt_cache_breakpoint ttl {ttl}"), role));
        }
    }
    // A system or developer message's breakpoints go nowhere a block is
    // marked (Anthropic folds the message into its system text, and names
    // them), so the four are counted among the other messages'.
    // Counted as the Anthropic walk writes them, and cleared as counted: a
    // block's own breakpoint, but not one on a block the walk leaves out
    // ([`DomainContentBlock::anthropic_leaves_out`]), and the `cache_control`
    // a marker keeps for a part the parser kept as the client's (its
    // Responses breakpoint goes with the part, which is named).
    let marks = |b: &DomainContentBlock, in_tool: bool| match b {
        DomainContentBlock::Unknown { .. } => b.marker_breakpoint().is_some(),
        b => b.breakpoint().is_some() && !b.anthropic_leaves_out(in_tool),
    };
    let counted = |m: &DomainMessage| !matches!(m.role, DomainRole::System { .. });
    let in_tool = |m: &DomainMessage| matches!(m.role, DomainRole::Tool { .. });
    let total: usize = messages
        .iter()
        .filter(|m| counted(m))
        .map(|m| m.content.iter().filter(|b| marks(b, in_tool(m))).count())
        .sum();
    let mut excess = total.saturating_sub(MAX_CACHE_BREAKPOINTS);
    for message in messages.iter_mut().filter(|m| counted(m)) {
        let in_tool = in_tool(message);
        let role = match message.role {
            DomainRole::User => "user",
            DomainRole::Assistant => "assistant",
            DomainRole::System { .. } => "system",
            DomainRole::Tool { .. } => "tool",
        };
        for block in &mut message.content {
            if excess == 0 {
                return;
            }
            if !marks(block, in_tool) {
                continue;
            }
            let cleared = match block {
                DomainContentBlock::Unknown { value } => {
                    value.as_object_mut().and_then(|part| part.remove("cache_control")).is_some()
                }
                block => block.breakpoint_mut().is_some_and(|slot| slot.take().is_some()),
            };
            if cleared {
                excess -= 1;
                history_parts.push(entry("prompt_cache_breakpoint beyond the latest four", role));
            }
        }
    }
}

/// Parse a Responses API content part (JSON Value) into a domain block.
/// Used by both `convert_chat_content_to_domain` (for Unknown parts) and
/// `convert_raw_items_to_domain` (for message content arrays, through
/// [`responses_input_part`]).
fn parse_responses_content_part(part: &Value) -> DomainContentBlock {
    let ct = part.get("type").and_then(|t| t.as_str()).unwrap_or("");
    match ct {
        "output_text" | "input_text" | "text" => {
            if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                DomainContentBlock::Text {
                    text: text.to_string(),
                    cache_control: None,
                    // An `output_text`'s annotations place sources in its
                    // text. Only the console reads them; no walk sends them on.
                    citations: if ct == "output_text" { object_list(part.get("annotations")) } else { Vec::new() },
                }
            } else {
                DomainContentBlock::Unknown { value: part.clone() }
            }
        }
        // Chat's image part, in Mistral's bare-string spelling (`image_url`
        // as a URL or data URL) or the object form `ContentPart` did not take.
        "image_url" => match part
            .get("image_url")
            .and_then(|u| u.as_str().or_else(|| u.get("url").and_then(Value::as_str)))
        {
            Some(url) => {
                let detail = part.pointer("/image_url/detail").and_then(Value::as_str).map(String::from);
                if let Some((mt, b64)) = split_data_uri(url) {
                    return DomainContentBlock::Image { data: settled_base64(b64), media_type: mt.to_ascii_lowercase(), cache_control: None, detail };
                }
                DomainContentBlock::Image { data: url.to_string(), media_type: "image/url".to_string(), cache_control: None, detail }
            }
            None => DomainContentBlock::Unknown { value: part.clone() },
        },
        "input_image" => {
            if let Some(url) = part.get("image_url").and_then(|u| u.as_str()) {
                let detail = part.get("detail").and_then(Value::as_str).map(String::from);
                if let Some((mt, b64)) = split_data_uri(url) {
                    return DomainContentBlock::Image {
                        data: settled_base64(b64),
                        media_type: mt.to_ascii_lowercase(),
                        cache_control: None,
                        detail,
                    };
                }
                DomainContentBlock::Image {
                    data: url.to_string(),
                    media_type: "image/url".to_string(),
                    cache_control: None,
                    detail,
                }
            } else {
                DomainContentBlock::Unknown { value: part.clone() }
            }
        }
        "input_audio" => match part.get("input_audio").and_then(input_audio_of) {
            Some((data, format)) => DomainContentBlock::Audio { data, format, cache_control: None },
            None => DomainContentBlock::Unknown { value: part.clone() },
        },
        "input_file" => {
            // Its `detail` rides the file, document or image it is read as
            // (`auto` / `low` / `high`, values an image's detail takes too).
            let detail = part.get("detail").and_then(Value::as_str).map(String::from);
            let file_id = part
                .get("file_id")
                .and_then(|x| x.as_str())
                .map(String::from);
            let file_data = part.get("file_data").and_then(|x| x.as_str());
            let file_url = part
                .get("file_url")
                .and_then(|x| x.as_str())
                .map(String::from);
            let filename = part
                .get("filename")
                .and_then(|x| x.as_str())
                .map(String::from);
            if let Some(data_uri) = file_data
                && let Some((mime, b64)) = split_data_uri(data_uri)
            {
                // A media type is case-insensitive: read, and held, in lower case.
                let mime = &mime.to_ascii_lowercase();
                if mime.starts_with("image/") {
                    return DomainContentBlock::Image {
                        data: settled_base64(b64),
                        media_type: mime.to_string(),
                        cache_control: None,
                        detail,
                    };
                }
                // The decode range and the walks' inline range must be the SAME
                // set — `text/*` on both sides. Decoding wider than the walks
                // inline would stamp decoded prose back into a base64 channel;
                // decoding narrower leaves base64 to be inlined as prose. Both
                // are silent corruption, in opposite directions.
                // A text file is its text; bytes that are not UTF-8 stay the
                // client's part, as sent. A data URL's base64 reads as a
                // data URL's reader decodes it, padded or not and wrapped or
                // not; a payload that is not base64 — most likely already
                // prose — is passed through unchanged rather than lost.
                if mime.starts_with("text/")
                    && let Some(bytes) = decode_proto_bytes(b64)
                {
                    return match text_file_document(mime, bytes, filename) {
                        Some(DomainContentBlock::Document { data, media_type, title, .. }) => DomainContentBlock::Document {
                            data,
                            media_type,
                            title,
                            context: None,
                            citations: None,
                            cache_control: None,
                            nested_content: None,
                            detail,
                        },
                        _ => DomainContentBlock::Unknown { value: part.clone() },
                    };
                }
                return DomainContentBlock::Document { detail: detail.clone(),
                    data: settled_base64(b64),
                    media_type: mime.to_string(),
                    title: filename,
                    context: None,
                    citations: None,
                    cache_control: None,
                    nested_content: None,
                };
            }
            DomainContentBlock::File { detail,
                file_id,
                url: file_url,
                media_type: None,
                filename,
                cache_control: None,
            }
        }
        "blob_ref" | "stripped" => {
            detect_synthetic_block(part)
                .unwrap_or_else(|| DomainContentBlock::Unknown { value: part.clone() })
        }
        // Chat's file part: OpenAI nests the Responses `input_file` fields
        // under `file` (`file_id` | `file_data` + `filename`); Mistral names an
        // uploaded file by a top-level `file_id`.
        "file" => match part.get("file").and_then(Value::as_object) {
            Some(file) => {
                let mut flat = file.clone();
                flat.insert("type".into(), Value::from("input_file"));
                // A part kept as sent is the client's Chat part, never the
                // Responses spelling it was read through.
                match parse_responses_content_part(&Value::Object(flat)) {
                    DomainContentBlock::Unknown { .. } => DomainContentBlock::Unknown { value: part.clone() },
                    block => block,
                }
            }
            None => match part.get("file_id").and_then(Value::as_str) {
                Some(id) => DomainContentBlock::File { detail: None,
                    file_id: Some(id.to_string()),
                    url: None,
                    media_type: None,
                    filename: None,
                    cache_control: None,
                },
                None => DomainContentBlock::Unknown { value: part.clone() },
            },
        },
        // Mistral's document by URL, with its file name.
        "document_url" => match part.get("document_url").and_then(Value::as_str) {
            Some(url) => DomainContentBlock::Document { detail: None,
                data: url.to_string(),
                media_type: "document/url".to_string(),
                title: part.get("document_name").and_then(Value::as_str).map(str::to_string),
                context: None,
                citations: None,
                cache_control: None,
                nested_content: None,
            },
            None => DomainContentBlock::Unknown { value: part.clone() },
        },
        _ => DomainContentBlock::Unknown { value: part.clone() },
    }
}

// ─── from_responses helpers ───

/// Map an OpenAI-family (Chat Completions / Responses) message role string to
/// a `DomainRole`. `system` and `developer` both map to `DomainRole::System`
/// — `developer` is OpenAI's renamed system channel for newer models, with
/// identical semantics. `tool` roles are handled by the caller (they carry a
/// `tool_call_id`). Unknown roles fall back to `User`.
fn message_role_to_domain(role: &str) -> DomainRole {
    match role {
        "assistant" => DomainRole::Assistant,
        "system" | "developer" => DomainRole::system(),
        _ => DomainRole::User,
    }
}

/// The Responses input item types (the spec's `Item` union and
/// `item_reference`, fetched 2026-11-16). An item of one of these types that the
/// domain has no meaning for rides an assistant turn as
/// [`DomainContentBlock::Unknown`], and only the Responses walk can send it.
const RESPONSES_ITEM_TYPES: &[&str] = &[
    "additional_tools", "apply_patch_call", "apply_patch_call_output", "code_interpreter_call",
    "compaction", "compaction_trigger", "computer_call", "computer_call_output", "configuration_update",
    "custom_tool_call", "custom_tool_call_output", "file_search_call", "function_call", "function_call_output",
    "image_generation_call", "item_reference", "local_shell_call", "local_shell_call_output",
    "mcp_approval_request", "mcp_approval_response", "mcp_call", "mcp_list_tools", "message", "program",
    "program_output", "reasoning", "shell_call", "shell_call_output", "tool_search_call", "tool_search_output",
    "web_search_call",
];

/// What an unrecognised part is called: its `type`, or — a Gemini part, keyed
/// by its data member — that member, never one of the fields any part may
/// carry beside it. The client chose it, and it reaches the model (a marker)
/// and the audit row, so only a short plain name is used; anything else is
/// `unknown`.
pub fn unknown_part_kind(value: &Value) -> &str {
    value
        .get("type")
        .and_then(Value::as_str)
        .or_else(|| value.as_object()?.keys().map(String::as_str).find(|k| !crate::api::gemini::is_part_member(k)))
        .filter(|kind| kind.len() <= 64 && kind.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)))
        .unwrap_or("unknown")
}

/// A Responses item of programmatic tool calling or compaction, as a reader
/// shows it: the `program` the model ran (its `call_id` and JavaScript `code`),
/// the `program_output` answering it (its `call_id` and `result`), and the
/// client's `compaction_trigger`. Each is carried as it came
/// ([`DomainContentBlock::Unknown`]); this is the one reading of them.
#[derive(Debug, PartialEq)]
pub enum ProgramItem<'a> {
    Program { call_id: &'a str, code: &'a str },
    Output { call_id: &'a str, result: &'a str },
    CompactionTrigger,
}

impl<'a> ProgramItem<'a> {
    /// `item` read as one of these; `None` when it is not one.
    pub fn of(item: &'a Value) -> Option<Self> {
        let text = |key: &str| item.get(key).and_then(Value::as_str).unwrap_or_default();
        match item.get("type").and_then(Value::as_str)? {
            "program" => Some(Self::Program { call_id: text("call_id"), code: text("code") }),
            "program_output" => Some(Self::Output { call_id: text("call_id"), result: text("result") }),
            "compaction_trigger" => Some(Self::CompactionTrigger),
            _ => None,
        }
    }
}

/// A Responses `computer_call_output`'s screenshot as the block a reader shows:
/// the audit's placeholder for it, the image it names by a URL or carries inline,
/// or the uploaded file it names. `None` for any other item.
pub fn computer_screenshot_block(value: &Value) -> Option<DomainContentBlock> {
    if value.get("type").and_then(Value::as_str) != Some("computer_call_output") {
        return None;
    }
    let output = value.get("output")?;
    if let Some(stored) = detect_synthetic_block(output) {
        return Some(stored);
    }
    crate::proxy::content::computer_screenshot_output(value)?;
    if let Some(url) = output.get("image_url").and_then(Value::as_str) {
        return Some(parse_responses_content_part(&serde_json::json!({"type": "input_image", "image_url": url})));
    }
    let file_id = output.get("file_id").and_then(Value::as_str)?;
    Some(DomainContentBlock::File { detail: None, file_id: Some(file_id.to_string()), url: None, media_type: None, filename: None, cache_control: None })
}

/// One label per distinct kind, in order of first appearance, with how many
/// where more than one (`label (×n)`) — how `not_carried_to` names what it
/// counts.
fn counted(kinds: impl IntoIterator<Item = String>, label: impl Fn(&str) -> String) -> Vec<String> {
    let mut seen: Vec<(String, usize)> = Vec::new();
    for kind in kinds {
        match seen.iter_mut().find(|(k, _)| *k == kind) {
            Some((_, n)) => *n += 1,
            None => seen.push((kind, 1)),
        }
    }
    seen.into_iter()
        .map(|(kind, n)| match n {
            1 => label(&kind),
            n => format!("{} (×{n})", label(&kind)),
        })
        .collect()
}


/// Whether the walk for `target` sends an [`DomainContentBlock::Unknown`] held
/// in an ASSISTANT turn — the one predicate those walks and
/// [`DomainRequest::not_carried_to`] read, so the audit row names exactly what
/// a walk left out (locked by
/// `a_block_a_walk_sends_is_never_named_as_not_carried`). Responses sends one
/// of its own item types; Gemini a part of its own, which is keyed by its data
/// member and so carries no `type`; Anthropic its own `redacted_thinking`,
/// passed back unchanged; Chat has no channel for any.
fn history_item_carried(target: ApiVersion, value: &Value) -> bool {
    let kind = value.get("type").and_then(Value::as_str);
    match target {
        ApiVersion::Responses => kind.is_some_and(|k| RESPONSES_ITEM_TYPES.contains(&k)),
        ApiVersion::GoogleGemini => value.get("type").is_none(),
        ApiVersion::AnthropicMessages => is_redacted_thinking(value),
        ApiVersion::ChatCompletions => false,
    }
}

/// Whether the walk for `target` sends a MEDIA block held in an ASSISTANT
/// turn as a text marker ([`assistant_media_marker`]) in place of the block —
/// the one predicate those walks and [`DomainRequest::not_carried_to`] read (locked by
/// `an_assistant_turns_media_is_carried_or_named_on_every_target`). A Chat
/// assistant message's content is text or a refusal, and a Responses output
/// message's `output_text` or `refusal`, so neither has a channel for an
/// image, an audio clip or a file; the Anthropic walk sends an assistant turn
/// its text, calls and thinking; a Gemini model turn takes a blob or a URI
/// as a user turn does — but not a reference that names no URI, nor a
/// document with no bytes (its nested content or nothing). A text file is its
/// text on every walk. The gateway's own stored-media placeholder in an
/// assistant turn is left to the marker on every target, and a last message
/// holding only such media is not sent ([`DomainRequest::assistant_turns_left_out_from`]).
/// A block that is not media is read by its own predicate
/// ([`history_item_carried`], [`DomainRequest::thinking_not_carried`]).
fn assistant_media_dropped(target: ApiVersion, block: &DomainContentBlock) -> bool {
    match block {
        DomainContentBlock::Document { media_type, .. } if media_type.starts_with("text/") => false,
        DomainContentBlock::File { url, .. } => target != ApiVersion::GoogleGemini || url.is_none(),
        DomainContentBlock::Document { data, media_type, .. } => {
            target != ApiVersion::GoogleGemini || data.is_empty() || media_type.is_empty()
        }
        DomainContentBlock::BlobRef { .. } | DomainContentBlock::Stripped { .. } => true,
        // A model turn's clip reaches only Gemini, which takes one in any turn.
        DomainContentBlock::Image { .. } | DomainContentBlock::Audio { .. } | DomainContentBlock::Video { .. } => {
            target != ApiVersion::GoogleGemini
        }
        DomainContentBlock::Text { .. }
        | DomainContentBlock::ToolUse { .. }
        | DomainContentBlock::ToolResult { .. }
        | DomainContentBlock::Thinking { .. }
        | DomainContentBlock::Unknown { .. } => false,
    }
}

/// Whether another provider can fetch a file reference: a plain web URL, not a
/// `gs://` object nor a Gemini Files API resource, which need the client's own
/// Google credential, nor a YouTube video, which Gemini alone reads by URL.
fn uri_read_elsewhere(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed.host_str().is_some_and(|host| {
            !matches!(host, "generativelanguage.googleapis.com" | "youtube.com" | "youtu.be") && !host.ends_with(".youtube.com")
        })
}

/// Whether a file reference is an image another provider can fetch, which every
/// walk with an image channel sends as an image.
fn file_reference_is_web_image(block: &DomainContentBlock) -> bool {
    matches!(block, DomainContentBlock::File { file_id: None, url: Some(url), media_type: Some(mt), .. }
        if mt.starts_with("image/") && uri_read_elsewhere(url))
}

/// Whether Anthropic reads this image or document: an image in four types or
/// by URL; a document as a PDF, by URL, as text (every text flavour goes as its
/// `text/plain` source) or as nested blocks. Nothing with no bytes of its own. Read for a user message
/// ([`user_media_refused`]) and a tool result
/// ([`DomainRequest::tool_result_carries`]).
fn anthropic_reads_media(block: &DomainContentBlock) -> bool {
    match block {
        DomainContentBlock::Image { data, media_type, .. } => {
            !data.is_empty()
                && matches!(media_type.as_str(), "image/url" | "image/jpeg" | "image/jpg" | "image/png" | "image/gif" | "image/webp")
        }
        DomainContentBlock::Document { data, media_type, nested_content, .. } => {
            nested_content.is_some()
                || (!data.is_empty()
                    && (media_type == "application/pdf" || media_type == "document/url" || media_type.starts_with("text/")))
        }
        // The Messages API has no video input.
        DomainContentBlock::Video { .. } => false,
        DomainContentBlock::Text { .. }
        | DomainContentBlock::ToolUse { .. }
        | DomainContentBlock::ToolResult { .. }
        | DomainContentBlock::Thinking { .. }
        | DomainContentBlock::Audio { .. }
        | DomainContentBlock::File { .. }
        | DomainContentBlock::BlobRef { .. }
        | DomainContentBlock::Stripped { .. }
        | DomainContentBlock::Unknown { .. } => true,
    }
}

/// Whether `target` refuses the whole request for this image, video or document in a
/// USER message (a clip by a URL its target cannot fetch among them), so that a translation sends a text marker in its place
/// ([`user_media_marker`]) — the one predicate [`DomainRequest::user_content`]
/// and [`DomainRequest::not_carried_to`] read (locked by
/// `a_user_turns_media_is_carried_or_named_on_every_target`). Anthropic reads
/// what [`anthropic_reads_media`] says. A Chat `file` part takes a PDF's bytes
/// alone; its walk inlines a text document and names one with no bytes, or one
/// by URL, itself. Neither the Responses nor the Gemini reference states what
/// happens to a type it does not list, so a document's bytes go there as written.
/// A file reference locating nothing the target reads has no rendering on
/// Anthropic or Gemini; a URI only its own store can read reaches no other
/// provider ([`uri_read_elsewhere`]), and Anthropic reads a reference by URL as an
/// image or a PDF: a stated type that is neither is refused, while no stated type
/// (a Responses `file_url` states none) says nothing against it.
fn user_media_refused(target: ApiVersion, block: &DomainContentBlock) -> bool {
    match (target, block) {
        (_, DomainContentBlock::Image { data, .. }) if data.is_empty() => true,
        // A clip reaches Chat as a `video_url` and Gemini as a blob or a file
        // part; Responses and Anthropic have no video input. Chat fetches a
        // clip by URL only where another provider can read it.
        (ApiVersion::Responses, DomainContentBlock::Video { .. }) => true,
        (ApiVersion::ChatCompletions, DomainContentBlock::Video { url: Some(url), .. }) => !uri_read_elsewhere(url),
        // Gemini fetches a clip by a web URL or its own `gs://` / Files API /
        // YouTube URI; a local path (vLLM's `file://`) or a relative one it
        // refuses, failing the whole request.
        (ApiVersion::GoogleGemini, DomainContentBlock::Video { url: Some(url), data, .. }) if data.is_empty() => {
            !url::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https" | "gs"))
        }
        (ApiVersion::AnthropicMessages, DomainContentBlock::File { file_id: None, url: None, .. }) => true,
        (ApiVersion::GoogleGemini, DomainContentBlock::File { url: None, .. }) => true,
        (ApiVersion::AnthropicMessages | ApiVersion::Responses, DomainContentBlock::File { file_id: None, url: Some(url), media_type, .. }) => {
            !uri_read_elsewhere(url)
                || match target {
                    ApiVersion::AnthropicMessages => media_type.as_deref().is_some_and(|m| !m.starts_with("image/") && m != "application/pdf"),
                    // Its walk has no audio channel, and no video one.
                    _ => media_type.as_deref().is_some_and(|m| m.starts_with("audio/") || m.starts_with("video/")),
                }
        }
        (ApiVersion::AnthropicMessages, _) => !anthropic_reads_media(block),
        (ApiVersion::ChatCompletions, DomainContentBlock::Document { data, media_type, .. }) => {
            !data.is_empty()
                && media_type != "application/pdf"
                && media_type != "document/url"
                && !media_type.starts_with("text/")
        }
        _ => false,
    }
}

/// Whether the walk to `target` sends a user message's media as a label alone
/// (`[Document: …]`, `[File: …]`, `[Audio (…) omitted …]`), so that
/// [`DomainRequest::not_carried_to`] names it — each arm the branch of its walk
/// (the walks and this predicate agree in
/// `a_user_turns_labelled_or_unlocated_media_is_named`).
fn user_media_labelled(target: ApiVersion, dialect: crate::api::mistral::ChatDialect, block: &DomainContentBlock) -> bool {
    match block {
        DomainContentBlock::Document { data, media_type, .. } if !media_type.starts_with("text/") => match target {
            // Mistral's dialect reads a document by URL; OpenAI's has no URL
            // channel for a file.
            ApiVersion::ChatCompletions if media_type == "document/url" => dialect != crate::api::mistral::ChatDialect::Mistral,
            ApiVersion::ChatCompletions => data.is_empty(),
            ApiVersion::Responses => data.is_empty() && media_type != "document/url",
            ApiVersion::GoogleGemini => data.is_empty() || media_type.is_empty(),
            ApiVersion::AnthropicMessages => false,
        },
        DomainContentBlock::File { file_id: None, url, .. } => {
            (target == ApiVersion::ChatCompletions && !file_reference_is_web_image(block))
                || (target == ApiVersion::Responses && url.is_none())
        }
        DomainContentBlock::Audio { .. } => matches!(target, ApiVersion::AnthropicMessages | ApiVersion::Responses),
        _ => false,
    }
}

/// For each raw Responses item, the messages of the whole conversion it is
/// read into: new ones, or the message before it that it joins (a call item
/// joins the assistant message before it) — none where it is read into
/// nothing. [`convert_raw_items_to_domain`] carries nothing from one item to
/// the next but the messages so far, so converting the items one at a time
/// onto one list is the whole conversion.
pub(crate) fn responses_item_messages(items: &[Value]) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    items
        .iter()
        .map(|item| {
            let before = out.len();
            let joined = out.last().map(|m: &DomainMessage| m.content.len());
            convert_raw_items_to_domain(std::slice::from_ref(item), &mut out);
            if out.len() > before {
                (before..out.len()).collect()
            } else if out.last().map(|m| m.content.len()) != joined {
                vec![before - 1]
            } else {
                Vec::new()
            }
        })
        .collect()
}

fn convert_raw_items_to_domain(items: &[Value], out: &mut Vec<DomainMessage>) {
    for item in items {
        let item_type = item
            .get("type")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        match item_type {
            // A call to a custom (freeform) tool carries free text as `input`
            // where a function call carries JSON `arguments`.
            "function_call" | "custom_tool_call" => {
                let id = item
                    .get("call_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                // A namespace member's call is read by its flat name.
                let name = crate::api::namespaces::call_item_name(item).map(|n| n.into_owned()).unwrap_or_default();
                let (input, input_raw) = if item_type == "custom_tool_call" {
                    (freeform_call_input(item.get("input").and_then(Value::as_str).unwrap_or("")), None)
                } else {
                    parse_tool_arguments(item.get("arguments").and_then(|v| v.as_str()).unwrap_or("{}"))
                };
                let tool_use = DomainContentBlock::ToolUse {
                    id,
                    name,
                    input,
                    input_raw,
                    cache_control: None,
                    thought_signature: None,
                };
                // Append to last assistant message if present
                if let Some(last) = out.last_mut()
                    && matches!(last.role, DomainRole::Assistant) {
                        last.content.push(tool_use);
                        continue;
                    }
                out.push(DomainMessage {
                    role: DomainRole::Assistant,
                    content: vec![tool_use],
                });
            }
            "function_call_output" | "custom_tool_call_output" => {
                let call_id = item
                    .get("call_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                // A tool result's `output` is a string, or an array of
                // `input_text` / `input_image` / `input_file` parts read by the
                // one Responses part parser.
                let content = match item.get("output") {
                    Some(Value::String(s)) => vec![DomainContentBlock::Text { text: s.clone(), cache_control: None, citations: Vec::new() }],
                    // A part with no `type` (off-spec data) is read as its JSON.
                    Some(Value::Array(parts)) => parts
                        .iter()
                        .map(|p| match p.get("type") {
                            Some(_) => responses_input_part(p),
                            None => DomainContentBlock::Text {
                                text: serde_json::to_string(p).unwrap_or_default(),
                                cache_control: None,
                                citations: Vec::new(),
                            },
                        })
                        .collect(),
                    Some(other) => vec![DomainContentBlock::Text {
                        text: serde_json::to_string(other).unwrap_or_default(),
                        cache_control: None,
                        citations: Vec::new(),
                    }],
                    None => vec![DomainContentBlock::Text { text: String::new(), cache_control: None, citations: Vec::new() }],
                };
                out.push(DomainMessage {
                    role: DomainRole::Tool {
                        tool_call_id: call_id,
                        is_error: None,
                        cache_control: None,
                    },
                    content,
                });
            }
            "message" => {
                let role = item
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("user");
                let mut content = Vec::new();
                if let Some(content_arr) = item.get("content").and_then(|c| c.as_array()) {
                    for part in content_arr {
                        content.push(responses_input_part(part));
                    }
                } else if let Some(text) = item.get("content").and_then(|c| c.as_str()) {
                    content.push(DomainContentBlock::Text {
                        text: text.to_string(),
                        cache_control: None,
                        citations: Vec::new(),
                    });
                }
                if !content.is_empty() {
                    out.push(DomainMessage {
                        role: message_role_to_domain(role),
                        content,
                    });
                }
            }
            // An item that is neither a message nor a call — `reasoning` (with
            // its `encrypted_content`), a hosted tool's `web_search_call`, an
            // `mcp_call`, … — has no domain meaning. It is carried as it came,
            // in the assistant turn it sits in, so the Responses walk restores
            // it in place and every other walk names it
            // (`history_item_carried`).
            _ if item.get("role").is_none() && item.get("type").is_some() => {
                let block = DomainContentBlock::unknown(item.clone());
                if let Some(last) = out.last_mut()
                    && matches!(last.role, DomainRole::Assistant)
                {
                    last.content.push(block);
                    continue;
                }
                out.push(DomainMessage { role: DomainRole::Assistant, content: vec![block] });
            }
            _ => {
                // Regular message item (no type field) — has role + content
                if let Some(role) = item.get("role").and_then(|r| r.as_str()) {
                    let mut content = Vec::new();
                    if let Some(text) = item.get("content").and_then(|c| c.as_str()) {
                        content.push(DomainContentBlock::Text {
                            text: text.to_string(),
                            cache_control: None,
                            citations: Vec::new(),
                        });
                    } else if let Some(parts) = item.get("content").and_then(|c| c.as_array()) {
                        // The spec's message without its optional `type`: a
                        // part reads as on any message, an untyped one by its
                        // `text`.
                        for part in parts {
                            if part.get("type").is_some() {
                                content.push(responses_input_part(part));
                            } else if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                                content.push(DomainContentBlock::Text {
                                    text: text.to_string(),
                                    cache_control: None,
                                    citations: Vec::new(),
                                });
                            }
                        }
                    }
                    if !content.is_empty() {
                        out.push(DomainMessage {
                            role: message_role_to_domain(role),
                            content,
                        });
                    }
                }
            }
        }
    }
}

/// Whether a content part the protocol does not type (OpenAI
/// `ContentPart::Unknown` — a Responses `input_text`, …) reads as text.
pub(crate) fn unknown_part_is_text(part: &Value) -> bool {
    matches!(parse_responses_content_part(part), DomainContentBlock::Text { .. })
}

/// The domain messages a Responses `input` item converts to on its own — what
/// it contributes after the conversation's last assistant message, where an
/// item converts the same wherever the conversion starts (a bare string is the
/// one item `0`).
fn responses_item_conversation(input: &ResponseInput, index: usize) -> Vec<DomainMessage> {
    match input {
        ResponseInput::Text(_) => responses_conversation(input, index),
        ResponseInput::Messages(msgs) => {
            responses_conversation(&ResponseInput::Messages(msgs.get(index).cloned().into_iter().collect()), 0)
        }
        ResponseInput::Raw(items) => {
            let mut out = Vec::new();
            convert_raw_items_to_domain(items.get(index..=index).unwrap_or_default(), &mut out);
            out
        }
    }
}

/// The items of a conversation from `from` on (none past its end).
fn tail<T>(items: &[T], from: usize) -> &[T] {
    &items[from.min(items.len())..]
}

/// The domain messages of Anthropic conversation items. A `tool` message
/// takes its id from the assistant message before it, so a slice starting at
/// an assistant message converts as the whole list does from there.
fn anthropic_conversation(items: &[AnthropicMessage]) -> Vec<DomainMessage> {
    let mut messages = Vec::new();
    // Track tool_use ids from the last assistant for positional matching
    // of "tool" role messages (Claude Code sends tool results as role:"tool"
    // without tool_use_id — we match them positionally to the preceding
    // assistant's tool_use blocks).
    let mut pending_tool_use_ids: Vec<String> = Vec::new();
    let mut tool_idx = 0;

    for msg in items {
        if msg.role == "tool" {
            // Positional match to the next pending tool_use_id
            let tool_call_id = if tool_idx < pending_tool_use_ids.len() {
                let id = pending_tool_use_ids[tool_idx].clone();
                tool_idx += 1;
                id
            } else {
                // No matching tool_use — generate a synthetic id
                format!("tool_{tool_idx}")
            };
            // Read as a tool result's content is: its text, images and
            // documents, and any other block as sent.
            let content = match &msg.content {
                AnthropicContent::Text(t) => vec![DomainContentBlock::Text { text: t.clone(), cache_control: None, citations: Vec::new() }],
                AnthropicContent::Blocks(blocks) => blocks
                    .iter()
                    .map(|b| match b {
                        ContentBlock::Text { text, cache_control, extra } => DomainContentBlock::Text {
                            text: text.clone(),
                            cache_control: cache_control.clone(),
                            citations: block_citations(extra),
                        },
                        ContentBlock::Image { source, cache_control, .. } => anthropic_image(source, cache_control),
                        ContentBlock::Document { source, title, context, citations, cache_control, .. } => {
                            anthropic_document(source, title, context, citations, cache_control)
                        }
                        ContentBlock::Unknown(v) => {
                            detect_synthetic_block(v).unwrap_or_else(|| DomainContentBlock::Unknown { value: v.clone() })
                        }
                        other => DomainContentBlock::Unknown { value: serde_json::to_value(other).unwrap_or(Value::Null) },
                    })
                    .collect(),
            };
            messages.push(DomainMessage {
                role: DomainRole::Tool {
                    tool_call_id,
                    is_error: None,
                    cache_control: None,
                },
                content,
            });
        } else {
            if msg.role == "assistant" {
                // Extract tool_use ids for positional matching
                pending_tool_use_ids.clear();
                tool_idx = 0;
                if let AnthropicContent::Blocks(blocks) = &msg.content {
                    for block in blocks {
                        if let ContentBlock::ToolUse { id, .. } = block {
                            pending_tool_use_ids.push(id.clone());
                        }
                    }
                }
            }
            convert_anthropic_message(msg, &mut messages);
        }
    }
    messages
}

/// What a Chat Completions conversation converts to: its leading system and
/// developer messages are the system prompt, the rest are messages.
struct ChatConversation {
    system_prompt_parts: Vec<String>,
    messages: Vec<DomainMessage>,
}

/// How many leading Chat Completions messages carry the system prompt: every
/// system or developer message before the first other message that converts
/// to one — an empty one does not end it. The one rule for where the prompt
/// ends, for the reading and for a script's write-back.
pub fn chat_system_lead(messages: &[Message]) -> usize {
    messages
        .iter()
        .position(|m| {
            m.role != "system"
                && m.role != "developer"
                && !chat_conversation(std::slice::from_ref(m)).messages.is_empty()
        })
        .unwrap_or(messages.len())
}

/// The domain conversion of Chat Completions conversation items.
fn chat_conversation(items: &[Message]) -> ChatConversation {
    let mut system_prompt_parts: Vec<String> = Vec::new();
    let mut messages = Vec::new();

    for msg in items {
        if msg.role == "system" || msg.role == "developer" {
            let text = msg
                .content
                .as_ref()
                .map(extract_text_content)
                .unwrap_or_default();
            if text.is_empty() {
                continue;
            }
            if messages.is_empty() {
                system_prompt_parts.push(text);
            } else {
                messages.push(DomainMessage {
                    role: DomainRole::system(),
                    content: vec![DomainContentBlock::Text {
                        text,
                        cache_control: None,
                        citations: Vec::new(),
                    }],
                });
            }
            continue;
        }

        if msg.role == "assistant" {
            let mut content = Vec::new();
            if let Some(c) = &msg.content {
                let text = extract_text_content(c);
                if !text.is_empty() {
                    // The message's `annotations` place sources in its text:
                    // they ride it, as an `output_text`'s ride its part. Only
                    // the console reads them; no walk sends them on, and a
                    // translation names them (`annotations on an assistant
                    // message`).
                    content.push(DomainContentBlock::Text {
                        text,
                        cache_control: None,
                        citations: object_list(msg.extra.get("annotations")),
                    });
                }
            }
            if let Some(tool_calls) = &msg.tool_calls {
                for tc in tool_calls {
                    let (name, input, input_raw) = match (&tc.function, &tc.custom) {
                        (Some(f), _) => {
                            let (input, input_raw) = parse_tool_arguments(&f.arguments);
                            (f.name.clone(), input, input_raw)
                        }
                        (None, Some(c)) => (c.name.clone(), freeform_call_input(&c.input), None),
                        (None, None) => {
                            content.push(DomainContentBlock::unknown(
                                serde_json::to_value(tc).unwrap_or(Value::Null),
                            ));
                            continue;
                        }
                    };
                    content.push(DomainContentBlock::ToolUse {
                        id: tc.id.clone(),
                        name,
                        input,
                        input_raw,
                        cache_control: None,
                        thought_signature: None,
                    });
                }
            }
            if !content.is_empty() {
                messages.push(DomainMessage {
                    role: DomainRole::Assistant,
                    content,
                });
            }
        } else if msg.role == "tool" {
            let text = msg
                .content
                .as_ref()
                .map(extract_text_content)
                .unwrap_or_default();
            messages.push(DomainMessage {
                role: DomainRole::Tool {
                    tool_call_id: msg.tool_call_id.clone().unwrap_or_default(),
                    is_error: None,
                    cache_control: None,
                },
                content: vec![DomainContentBlock::Text {
                    text,
                    cache_control: None,
                    citations: Vec::new(),
                }],
            });
        } else {
            let content = convert_chat_content_to_domain(msg.content.as_ref(), true);
            if !content.is_empty() {
                messages.push(DomainMessage {
                    role: DomainRole::User,
                    content,
                });
            }
        }
    }
    ChatConversation { system_prompt_parts, messages }
}

/// The domain messages of a Responses `input`, from its item `from` on (a bare
/// string is one item).
fn responses_conversation(input: &ResponseInput, from: usize) -> Vec<DomainMessage> {
    let mut messages = Vec::new();
    match input {
        ResponseInput::Text(_) if from > 0 => {}
        ResponseInput::Text(text) => {
            messages.push(DomainMessage {
                role: DomainRole::User,
                content: vec![DomainContentBlock::Text {
                    text: text.clone(),
                    cache_control: None,
                    citations: Vec::new(),
                }],
            });
        }
        ResponseInput::Messages(msgs) => {
            for msg in tail(msgs, from) {
                let mut content = convert_chat_content_to_domain(Some(&msg.content), false);
                // One block per part: a Responses part (a `ContentPart::Unknown`
                // to the Chat reader) marks its breakpoint here.
                if let MessageContent::Parts(parts) = &msg.content {
                    for (part, block) in parts.iter().zip(content.iter_mut()) {
                        if let ContentPart::Unknown(v) = part
                            && let Some(breakpoint) = responses_part_breakpoint(v)
                            && let Some(slot) = block.breakpoint_mut()
                        {
                            *slot = Some(breakpoint);
                        }
                    }
                }
                if !content.is_empty() {
                    messages.push(DomainMessage {
                        role: message_role_to_domain(&msg.role),
                        content,
                    });
                }
            }
        }
        ResponseInput::Raw(items) => {
            convert_raw_items_to_domain(tail(items, from), &mut messages);
        }
    }
    messages
}

/// The domain messages of Gemini `contents`.
fn gemini_conversation(items: &[GeminiContent]) -> Vec<DomainMessage> {
    let ids = GeminiCallIds::of(items);
    let mut messages = Vec::new();
    for (turn, content) in items.iter().enumerate() {
        let role_str = content.role.as_deref().unwrap_or("user");
        let is_model = role_str == "model";

        // Split parts: regular content parts vs functionResponse parts.
        // functionResponse must become separate Tool-role DomainMessages.
        let mut content_blocks = Vec::new();
        let mut func_responses: Vec<(&GeminiFunctionResponseData, usize)> = Vec::new();

        for (idx, part) in content.parts.iter().enumerate() {
            match part {
                GeminiPart::Text { text } | GeminiPart::ThoughtText { thought: false, text, .. } => {
                    content_blocks.push(DomainContentBlock::Text { text: text.clone(), cache_control: None, citations: Vec::new() });
                }
                GeminiPart::ThoughtText { thought: true, text, thought_signature } => {
                    content_blocks.push(DomainContentBlock::Thinking {
                        thinking: text.clone(),
                        signature: thought_signature.clone(),
                        signed_by: thought_signature.as_ref().map(|_| ApiVersion::GoogleGemini),
                    });
                }
                GeminiPart::InlineData { inline_data, members } => {
                    // A blob the domain has no block for travels as sent, the
                    // part's members beside it included; a clip keeps its own.
                    let mut block = gemini_inline_block(&inline_data.mime_type, &inline_data.data).unwrap_or_else(
                        || DomainContentBlock::Unknown { value: serde_json::to_value(part).unwrap_or(Value::Null) },
                    );
                    if let DomainContentBlock::Video { members: kept, .. } = &mut block {
                        kept.clone_from(members);
                    }
                    content_blocks.push(block);
                }
                GeminiPart::FileData { file_data, members } if gemini_file_is_video(file_data) => {
                    content_blocks.push(DomainContentBlock::Video {
                        data: String::new(),
                        media_type: file_data.mime_type.as_deref().unwrap_or_default().to_ascii_lowercase(),
                        url: Some(file_data.file_uri.clone()),
                        cache_control: None,
                        members: members.clone(),
                    });
                }
                GeminiPart::FileData { file_data, .. } => {
                    content_blocks.push(DomainContentBlock::File { detail: None,
                        file_id: None,
                        url: Some(file_data.file_uri.clone()),
                        media_type: file_data.mime_type.as_deref().map(str::to_ascii_lowercase),
                        filename: None,
                        cache_control: None,
                    });
                }
                GeminiPart::FunctionCall { function_call, thought_signature } => {
                    content_blocks.push(DomainContentBlock::ToolUse {
                        id: ids.call(turn, idx).to_string(),
                        name: function_call.name.clone(),
                        input: function_call.args.clone(),
                        input_raw: None,
                        cache_control: None,
                        thought_signature: thought_signature.clone(),
                    });
                }
                GeminiPart::FunctionResponse { function_response } => {
                    func_responses.push((function_response, idx));
                }
                GeminiPart::Unknown(v) => {
                    let block = detect_synthetic_block(v)
                        .unwrap_or_else(|| DomainContentBlock::Unknown { value: v.clone() });
                    content_blocks.push(block);
                }
            }
        }

        // The main content message (if any non-functionResponse parts). A
        // user content's function responses go before it: every protocol
        // reads a call's result right after the call, so text a client sent
        // beside its results follows them.
        let main = (!content_blocks.is_empty()).then_some(DomainMessage {
            role: if is_model { DomainRole::Assistant } else { DomainRole::User },
            content: content_blocks,
        });
        let mut main_after = None;
        match main {
            Some(m) if is_model => messages.push(m),
            other => main_after = other,
        }

        // Emit each functionResponse as a separate Tool-role message: its
        // `response` as text, then its media parts.
        for (fr, idx) in func_responses {
            let text = if fr.response.is_string() {
                fr.response.as_str().unwrap_or("").to_string()
            } else {
                serde_json::to_string(&fr.response).unwrap_or_default()
            };
            let mut content = vec![DomainContentBlock::Text { text, cache_control: None, citations: Vec::new() }];
            content.extend(fr.parts.iter().map(gemini_function_response_part));
            messages.push(DomainMessage {
                role: DomainRole::Tool {
                    tool_call_id: ids.response(turn, idx).to_string(),
                    is_error: None,
                    cache_control: None,
                },
                content,
            });
        }
        messages.extend(main_after);
    }
    messages
}

/// Each call of a Gemini request's `contents` and the call each function
/// response answers, by `(content, part)` — the one reading of them, shared by
/// the request's parse and every rewrite of its responses
/// (`ApiRequest::redact_tool_results`).
///
/// A call with no `id` takes a generated one, unique in the request: each
/// content numbers its parts from zero. A response answers the call of its own
/// `id` (optional on Gemini), else the earliest unanswered call of its name; a
/// walk to a protocol that pairs by id reads the two as one exchange, or the
/// repair of an orphaned pair drops both. A content's calls are read before
/// its responses.
pub(crate) struct GeminiCallIds {
    calls: std::collections::HashMap<PartAt, String>,
    /// Each response's call id, and the place of the call it answers.
    responses: std::collections::HashMap<PartAt, (String, Option<PartAt>)>,
    /// Every id this reading made up — for a call the client sent without
    /// one, or a response that has none and answers no call (its function's
    /// name) — with the function it names.
    generated: std::collections::HashMap<String, String>,
}

/// A part's place in Gemini `contents`: `(content, part)`.
type PartAt = (usize, usize);

impl GeminiCallIds {
    pub(crate) fn of(contents: &[GeminiContent]) -> Self {
        let mut ids = Self { calls: Default::default(), responses: Default::default(), generated: Default::default() };
        // An empty id names nothing, like an absent one.
        let named = |id: &Option<String>| id.clone().filter(|id| !id.is_empty());
        let mut unanswered: Vec<(&str, String, PartAt)> = Vec::new();
        // A generated id is unique among the request's calls: never one a call
        // states, nor one generated before.
        let mut taken: std::collections::HashSet<String> = contents
            .iter()
            .flat_map(|c| &c.parts)
            .filter_map(|p| match p {
                GeminiPart::FunctionCall { function_call, .. } => named(&function_call.id),
                _ => None,
            })
            .collect();
        for (turn, content) in contents.iter().enumerate() {
            for (idx, part) in content.parts.iter().enumerate() {
                if let GeminiPart::FunctionCall { function_call, .. } = part {
                    let id = named(&function_call.id).unwrap_or_else(|| {
                        let id = [format!("call_{idx}"), format!("call_{turn}_{idx}")]
                            .into_iter()
                            .chain((1..).map(|k| format!("call_{turn}_{idx}_{k}")))
                            .find(|id| !taken.contains(id))
                            .unwrap_or_default();
                        taken.insert(id.clone());
                        ids.generated.insert(id.clone(), function_call.name.clone());
                        id
                    });
                    unanswered.push((function_call.name.as_str(), id.clone(), (turn, idx)));
                    ids.calls.insert((turn, idx), id);
                }
            }
            for (idx, part) in content.parts.iter().enumerate() {
                if let GeminiPart::FunctionResponse { function_response: response } = part {
                    let own = named(&response.id);
                    let position = match &own {
                        Some(id) => unanswered.iter().position(|(_, call, _)| call == id),
                        None => unanswered.iter().position(|(name, _, _)| *name == response.name),
                    };
                    let answered = position.map(|at| unanswered.remove(at));
                    let call = answered.as_ref().map(|(_, _, at)| *at);
                    let id = own.or(answered.map(|(_, id, _)| id)).unwrap_or_else(|| {
                        // A name that is also an id the client sent is the client's.
                        if !taken.contains(&response.name) {
                            ids.generated.insert(response.name.clone(), response.name.clone());
                        }
                        response.name.clone()
                    });
                    ids.responses.insert((turn, idx), (id, call));
                }
            }
        }
        ids
    }

    /// The id of the call at part `part` of content `content`.
    pub(crate) fn call(&self, content: usize, part: usize) -> &str {
        self.calls.get(&(content, part)).map_or("", String::as_str)
    }

    /// The id of the call the response at part `part` of content `content`
    /// answers — its function's name where it answers none.
    pub(crate) fn response(&self, content: usize, part: usize) -> &str {
        self.responses.get(&(content, part)).map_or("", |(id, _)| id.as_str())
    }

    /// Every id this reading made up, with the function it names: an id the
    /// client never sent, so never one to write back to it.
    pub(crate) fn generated(self) -> std::collections::HashMap<String, String> {
        self.generated
    }

    /// Where the call the response at part `part` of content `content`
    /// answers sits, as `(content, part)` — none where it answers no call of
    /// the request.
    pub(crate) fn answered(&self, content: usize, part: usize) -> Option<PartAt> {
        self.responses.get(&(content, part)).and_then(|(_, at)| *at)
    }
}

/// A `text/*` file's bytes as a text document — the one reading of a text
/// file a client sends as bytes (a Responses or Chat `input_file`'s `data:`
/// URL, a Gemini `text/*` blob): `Document.data` holds prose for a text media
/// type everywhere in the domain, and every walk inlines it as prose. `None`
/// when the bytes are not UTF-8: they are text in some other encoding, which
/// no target's text channel takes and whose bytes no target reads as a file
/// of that type, so the caller keeps the client's part as sent
/// ([`DomainContentBlock::Unknown`]) — sent back on a re-render of the client's
/// own request, named on a translation.
fn text_file_document(mt: &str, bytes: Vec<u8>, title: Option<String>) -> Option<DomainContentBlock> {
    Some(DomainContentBlock::Document { detail: None,
        data: String::from_utf8(bytes).ok()?,
        media_type: mt.to_string(),
        title,
        context: None,
        citations: None,
        cache_control: None,
        nested_content: None,
    })
}

/// A `bytes` field's base64 as its bytes, in every spelling a client may send:
/// proto3 JSON's standard or URL-safe alphabet, padded or not, with line breaks
/// a line-wrapping encoder leaves, and any trailing bits. Only a string with
/// characters of neither alphabet, or of both, is refused.
pub(crate) fn decode_proto_bytes(data: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
    use base64::engine::DecodePaddingMode;
    use base64::{alphabet, Engine};
    const LENIENT: GeneralPurposeConfig = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT);
    const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT);
    let unwrapped: std::borrow::Cow<'_, str> = if data.bytes().any(|c| c.is_ascii_whitespace()) {
        data.split_ascii_whitespace().collect::<String>().into()
    } else {
        data.into()
    };
    STANDARD.decode(unwrapped.as_bytes()).or_else(|_| URL_SAFE.decode(unwrapped.as_bytes())).ok()
}

/// A text document's body as the base64 `inlineData.data` Gemini takes — the
/// one encoding of a text blob going back to a Gemini client's own upstream.
fn gemini_text_blob_data(text: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(text)
}

/// A Gemini `inlineData` blob as a domain block, by its media type — the one
/// reading of a message's blob and a function response's. Its encoding is
/// settled here: proto3 `bytes` may be spelled in either base64 alphabet,
/// padded or not ([`decode_proto_bytes`]), and the block holds standard padded
/// base64, the encoding every walk's base64 field takes — data already spelled
/// so is kept as written, any other spelling decoded and re-encoded. A text
/// file is its text ([`text_file_document`]); an audio clip, a video clip, a
/// document (`application/*`) or an image is that block. `None` — the caller
/// keeps the part as sent — when the data is not base64, a text file's bytes
/// are not UTF-8, or the media type is of a kind the domain has no block for.
fn gemini_inline_block(mt: &str, data: &str) -> Option<DomainContentBlock> {
    // The kinds read as a block are `gemini_inline_is_typed`'s, which decides
    // whether a part's members are named on a translation. A media type is
    // case-insensitive: read, and held, in lower case.
    if !gemini_inline_is_typed(mt) {
        return None;
    }
    let mt = &mt.to_ascii_lowercase();
    let standard = |data: &str| -> Option<String> {
        use base64::Engine;
        if is_standard_base64(data) {
            return Some(data.to_string());
        }
        Some(base64::engine::general_purpose::STANDARD.encode(decode_proto_bytes(data)?))
    };
    let (kind, subtype) = mt.split_once('/')?;
    match kind {
        "text" => text_file_document(mt, decode_proto_bytes(data)?, None),
        // The format word every walk writes (`audio/mpeg` is Chat's `mp3`, one
        // of the two formats its `input_audio` takes); a type with no word is
        // its subtype.
        "audio" => Some(DomainContentBlock::Audio {
            data: standard(data)?,
            format: audio_format_of_media_type(mt).unwrap_or_else(|| subtype.to_string()),
            cache_control: None,
        }),
        "application" => Some(DomainContentBlock::Document { detail: None,
            data: standard(data)?,
            media_type: mt.to_string(),
            title: None,
            context: None,
            citations: None,
            cache_control: None,
            nested_content: None,
        }),
        "image" => Some(DomainContentBlock::Image { detail: None, data: standard(data)?, media_type: mt.to_string(), cache_control: None }),
        // An empty clip is not the clip the client sent: its part, as sent.
        "video" => Some(DomainContentBlock::Video { data: standard(data).filter(|d| !d.is_empty())?, media_type: mt.to_string(), url: None, cache_control: None, members: BTreeMap::new() }),
        _ => None,
    }
}

/// Whether `data` is already in the standard alphabet, padded, with no trailing
/// bits — the one spelling every base64 field reads: checked in one pass with
/// no allocation, since a blob is parsed several times per request and is
/// usually spelled so.
fn is_standard_base64(data: &str) -> bool {
    let body = data.strip_suffix("==").or_else(|| data.strip_suffix('=')).unwrap_or(data);
    let trailing_bits = match data.len() - body.len() {
        2 => 0x0f,
        1 => 0x03,
        _ => 0,
    };
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        _ => 62,
    };
    data.len().is_multiple_of(4)
        && body.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        && body.bytes().last().is_none_or(|c| value(c) & trailing_bits == 0)
}

/// A function response's part as a domain block: an image's, a PDF's, an
/// audio clip's, a video clip's or a text file's blob as [`gemini_inline_block`]
/// reads it, a clip by URI as a video block, and any other part — a blob of
/// another kind, one it reads as none — as sent.
fn gemini_function_response_part(part: &Value) -> DomainContentBlock {
    let unknown = || detect_synthetic_block(part).unwrap_or_else(|| DomainContentBlock::Unknown { value: part.clone() });
    // A reference is a message's `fileData` over again, a clip by URI included.
    // One stating a member the domain has no field for stays as written.
    if let Some(uri) = part.pointer("/fileData/fileUri").and_then(Value::as_str) {
        let mt = part.pointer("/fileData/mimeType").and_then(Value::as_str).map(str::to_ascii_lowercase);
        let mt = mt.as_deref();
        let modelled = part.as_object().is_some_and(|p| p.len() == 1)
            && part["fileData"].as_object().is_some_and(|f| f.keys().all(|k| matches!(k.as_str(), "fileUri" | "mimeType" | "displayName")));
        if !modelled {
            return unknown();
        }
        // A video block has no name: a clip with one stays as written.
        if mt.is_some_and(|m| m.starts_with("video/")) {
            if part.pointer("/fileData/displayName").is_some() {
                return unknown();
            }
            return DomainContentBlock::Video {
                data: String::new(),
                media_type: mt.unwrap_or_default().to_string(),
                url: Some(uri.to_string()),
                cache_control: None,
                members: BTreeMap::new(),
            };
        }
        return DomainContentBlock::File { detail: None,
            file_id: None,
            url: Some(uri.to_string()),
            media_type: mt.map(str::to_string),
            filename: part.pointer("/fileData/displayName").and_then(Value::as_str).map(str::to_string),
            cache_control: None,
        };
    }
    let (Some(mt), Some(data)) = (
        part.pointer("/inlineData/mimeType").and_then(Value::as_str),
        part.pointer("/inlineData/data").and_then(Value::as_str),
    ) else {
        return unknown();
    };
    let kind = mt.to_ascii_lowercase();
    // A clip has members a video block keeps only in a message: a function
    // response's with one beside its blob stays as written.
    if kind.starts_with("video/") && part.as_object().is_some_and(|p| p.len() != 1) {
        return unknown();
    }
    if kind.starts_with("text/") || kind.starts_with("image/") || kind.starts_with("audio/") || kind.starts_with("video/") || kind == "application/pdf" {
        gemini_inline_block(mt, data).unwrap_or_else(unknown)
    } else {
        unknown()
    }
}

/// Whether a message part's `inlineData` of this media type is read as a typed
/// block rather than kept whole as `Unknown` — by its type alone, with no copy
/// of the blob; `gemini_inline_block` reads no other kind. A typed blob that
/// fails to decode is kept whole as well, and its members are then named though
/// they travel.
fn gemini_inline_is_typed(mime_type: &str) -> bool {
    let kind = mime_type.split_once('/').map(|(kind, _)| kind.to_ascii_lowercase());
    matches!(kind.as_deref(), Some("text" | "audio" | "application" | "image" | "video"))
}

/// Whether a message part's `inlineData` is read as a video block — the one
/// reading [`gemini_inline_block`] makes, a clip whose data is no base64 being
/// the client's part, its members with it.
fn gemini_inline_block_is_video(mime_type: &str, data: &str) -> bool {
    // The same decision without the copy of the clip: standard data is read
    // with no allocation; only another spelling is decoded.
    mime_type.split_once('/').is_some_and(|(kind, _)| kind.eq_ignore_ascii_case("video"))
        && !data.is_empty()
        && (is_standard_base64(data) || decode_proto_bytes(data).is_some_and(|b| !b.is_empty()))
}

/// Whether a message part's `fileData` is a video clip by URI, read as a
/// [`DomainContentBlock::Video`] rather than a file reference.
fn gemini_file_is_video(file_data: &crate::api::gemini::GeminiFileData) -> bool {
    file_data.mime_type.as_deref().is_some_and(|m| m.to_ascii_lowercase().starts_with("video/"))
}

/// The members of a Gemini content the domain does not model — a media
/// part's `mediaResolution`, `thoughtSignature` or `thought`, a function
/// response's `willContinue` or `scheduling`, a blob's `displayName` — each as
/// a [`DomainRequest::history_parts`] entry, so a walk that leaves them behind
/// names them.
fn gemini_history_parts(content: &GeminiContent) -> Vec<Value> {
    let role = content.role.as_deref().unwrap_or("user");
    let entry = |kind: &str| history_entry(role, kind);
    let mut out = Vec::new();
    for part in &content.parts {
        // A media part's members beside its blob: a part the domain keeps as
        // `Unknown` travels whole, so only one read as a typed block loses them.
        // An empty setting (`videoMetadata: {}`) asks for nothing.
        // A clip's members ride its video block, which names them itself.
        let members = match part {
            GeminiPart::InlineData { inline_data, .. } if gemini_inline_block_is_video(&inline_data.mime_type, &inline_data.data) => None,
            GeminiPart::InlineData { inline_data, members } if gemini_inline_is_typed(&inline_data.mime_type) => {
                Some(members)
            }
            GeminiPart::FileData { file_data, .. } if gemini_file_is_video(file_data) => None,
            GeminiPart::FileData { members, .. } => Some(members),
            _ => None,
        };
        out.extend(
            members
                .into_iter()
                .flatten()
                .filter(|(_, v)| !asks_nothing(v) && !v.as_object().is_some_and(serde_json::Map::is_empty))
                .map(|(k, _)| entry(k)),
        );
        let GeminiPart::FunctionResponse { function_response } = part else {
            continue;
        };
        out.extend(function_response.extra.iter().filter(|(_, v)| !asks_nothing(v)).map(|(k, _)| entry(k)));
        for p in &function_response.parts {
            if let Some(Value::Object(inline)) = p.get("inlineData") {
                out.extend(
                    inline
                        .iter()
                        .filter(|(k, v)| !matches!(k.as_str(), "mimeType" | "data") && !asks_nothing(v))
                        .map(|(k, _)| entry(k)),
                );
            }
            // An image reference's title has no place on an image anywhere else.
            if p.pointer("/fileData/displayName").is_some()
                && p.pointer("/fileData/mimeType").and_then(Value::as_str).is_some_and(|m| m.to_ascii_lowercase().starts_with("image/"))
            {
                out.push(entry("displayName"));
            }
        }
    }
    out
}

/// A Gemini `systemInstruction`'s parts other than its text
/// ([`GeminiContent::system_text`], the domain's system prompt) — each as a
/// system-role [`DomainRequest::history_parts`] entry, by
/// [`gemini_part_kind`], so a translation that leaves them behind names them.
fn gemini_system_parts(system: Option<&GeminiContent>) -> impl Iterator<Item = Value> + '_ {
    system
        .into_iter()
        .flat_map(|si| &si.parts)
        .filter_map(|part| match part {
            // Its text is the prompt's; a signature over it has no channel elsewhere.
            GeminiPart::ThoughtText { thought: false, thought_signature: Some(_), .. } => Some("thoughtSignature"),
            p if p.system_text().is_some() => None,
            p => Some(gemini_part_kind(p)),
        })
        .map(|kind| history_entry("system", kind))
}

/// What a Gemini part is, by its data member's kind — an image, audio or a
/// document by its MIME type where a message's part of that type is read as a
/// block (`gemini_inline_is_typed`), else by the member's own name.
fn gemini_part_kind(part: &GeminiPart) -> &str {
    match part {
        GeminiPart::Text { .. } | GeminiPart::ThoughtText { thought: false, .. } => "text",
        GeminiPart::ThoughtText { .. } => "thought",
        GeminiPart::FunctionCall { .. } => "function call",
        GeminiPart::FunctionResponse { .. } => "function response",
        GeminiPart::InlineData { inline_data, .. } if gemini_inline_is_typed(&inline_data.mime_type) => {
            match inline_data.mime_type.split_once('/').map(|(kind, _)| kind.to_ascii_lowercase()).as_deref() {
                Some("image") => "image",
                Some("audio") => "audio",
                Some("video") => "video",
                _ => "document",
            }
        }
        GeminiPart::InlineData { .. } => "inlineData",
        GeminiPart::FileData { file_data, .. } if gemini_file_is_video(file_data) => "video",
        GeminiPart::FileData { .. } => "file",
        GeminiPart::Unknown(v) => unknown_part_kind(v),
    }
}

// ─── to_* helpers ───

fn domain_to_chat_content(blocks: &[DomainContentBlock], dialect: crate::api::mistral::ChatDialect) -> Option<MessageContent> {
    let has_multimodal = blocks
        .iter()
        .any(|c| matches!(c, DomainContentBlock::Image { .. } | DomainContentBlock::Document { .. }
            | DomainContentBlock::Audio { .. } | DomainContentBlock::Video { .. } | DomainContentBlock::File { .. }
            | DomainContentBlock::BlobRef { .. } | DomainContentBlock::Stripped { .. }
            | DomainContentBlock::Unknown { value: _ }));

    if has_multimodal {
        let parts: Vec<ContentPart> = blocks
            .iter()
            .filter_map(|b| match b {
                DomainContentBlock::Text { text, .. } => {
                    Some(ContentPart::text(text.clone()))
                }
                DomainContentBlock::Image {
                    data, media_type, detail, ..
                } => {
                    let url = if media_type == "image/url" {
                        data.clone()
                    } else {
                        format!("data:{media_type};base64,{data}")
                    };
                    Some(ContentPart::ImageUrl {
                        image_url: ImageUrl { url, detail: detail.clone() },
                        extra: BTreeMap::new(),
                    })
                }
                DomainContentBlock::Document {
                    data, media_type, title, ..
                } => {
                    // Chat Completions carries a document as a `file` content
                    // part — `file.filename` + `file.file_data` as a `data:`
                    // URL — and the API extracts its text and pages. Only plain
                    // text is better inlined. A document reaches this walk at
                    // all only when the target model declares PDF support
                    // (`check_pdf_input` rejects it otherwise before domain
                    // conversion), so emitting the real thing is safe; sending
                    // its title instead was silently losing the document for a
                    // model the operator had declared capable of reading it.
                    if media_type.starts_with("text/") {
                        Some(ContentPart::text(data.clone()))
                    } else if media_type != "document/url" && !data.is_empty() {
                        Some(ContentPart::Unknown(serde_json::json!({
                            "type": "file",
                            "file": {
                                "filename": title.as_deref().unwrap_or("document"),
                                "file_data": format!("data:{media_type};base64,{data}"),
                            }
                        })))
                    } else if media_type == "document/url"
                        && dialect == crate::api::mistral::ChatDialect::Mistral
                    {
                        // Mistral's Chat Completions reads a document by URL.
                        let mut part = serde_json::json!({"type": "document_url", "document_url": data});
                        if let Some(name) = title {
                            part["document_name"] = Value::from(name.clone());
                        }
                        Some(ContentPart::Unknown(part))
                    } else {
                        // OpenAI's Chat Completions has NO url channel for a file
                        // (unlike the Responses `file_url`), so a URL-sourced or
                        // bodiless document is named — a visible marker, never a
                        // silent drop.
                        let label = title
                            .as_deref()
                            .or_else(|| (media_type == "document/url").then_some(data.as_str()))
                            .unwrap_or("untitled");
                        Some(ContentPart::text(format!("[Document: {label}]")))
                    }
                }
                DomainContentBlock::Audio { data, format, .. } => {
                    Some(ContentPart::InputAudio {
                        input_audio: InputAudioData {
                            data: data.clone(),
                            format: format.clone(),
                        },
                        extra: BTreeMap::new(),
                    })
                }
                // OpenAI's Chat spec has no video part: a clip goes as the
                // llama.cpp / vLLM `video_url` extension, its bytes as a data
                // URL, to a model declared to take video (the capability gate
                // refuses it before any other); an upstream without the
                // extension answers its own error.
                DomainContentBlock::Video { data, media_type, url, .. } => {
                    let url = match url {
                        Some(url) if data.is_empty() => url.clone(),
                        _ => format!("data:{media_type};base64,{data}"),
                    };
                    Some(ContentPart::Unknown(serde_json::json!({"type": "video_url", "video_url": {"url": url}})))
                }
                // Chat Completions locates a file by `file.file_id` (or by
                // `file_data`, which a bare reference has no bytes for). It has
                // NO url channel, unlike the Responses `file_url` — so a
                // URL-only reference is named rather than dropped.
                // An image by URL is an image.
                b @ DomainContentBlock::File { url: Some(url), .. } if file_reference_is_web_image(b) => {
                    Some(ContentPart::ImageUrl { image_url: ImageUrl { url: url.clone(), detail: None }, extra: BTreeMap::new() })
                }
                DomainContentBlock::File { file_id, url, filename, .. } => {
                    if let Some(id) = file_id {
                        let mut f = serde_json::Map::new();
                        f.insert("file_id".into(), Value::String(id.clone()));
                        if let Some(n) = filename {
                            f.insert("filename".into(), Value::String(n.clone()));
                        }
                        Some(ContentPart::Unknown(
                            serde_json::json!({"type": "file", "file": f}),
                        ))
                    } else {
                        let label = filename
                            .as_deref()
                            .or(url.as_deref())
                            .unwrap_or("untitled");
                        Some(ContentPart::text(format!("[File: {label}]")))
                    }
                }
                block @ (DomainContentBlock::BlobRef { .. } | DomainContentBlock::Stripped { .. }) => {
                    synthetic_block_to_value(block).map(ContentPart::Unknown)
                }
                DomainContentBlock::Unknown { value: v } => Some(ContentPart::Unknown(v.clone())),
                // No part of a user message.
                DomainContentBlock::ToolUse { .. } | DomainContentBlock::ToolResult { .. } | DomainContentBlock::Thinking { .. } => None,
            })
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(MessageContent::Parts(parts))
        }
    } else {
        let text_parts: Vec<&str> = blocks
            .iter()
            .filter_map(|b| match b {
                DomainContentBlock::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        if text_parts.is_empty() {
            None
        } else {
            Some(MessageContent::Text(text_parts.join("")))
        }
    }
}

/// Keys the Gemini `Schema` proto accepts on a function-declaration parameters
/// blob (the OpenAPI 3.0 subset). Anything else 400s the request with
/// "Invalid JSON payload … Unknown name", so [`sanitize_gemini_schema`] drops
/// every key not in this set. Source: Gemini API `Schema` reference.
const GEMINI_SCHEMA_KEYS: &[&str] = &[
    "type", "format", "title", "description", "nullable", "enum", "maxItems",
    "minItems", "properties", "required", "minProperties", "maxProperties",
    "minLength", "maxLength", "pattern", "example", "anyOf", "propertyOrdering",
    "default", "items", "minimum", "maximum",
];

/// The member a Gemini function states its parameters in as JSON Schema.
const PARAMETERS_JSON_SCHEMA: &str = "parametersJsonSchema";

/// What a Gemini function declares that [`DomainTool`] has no field for, for
/// Gemini's own walk to state again: its other members, and
/// [`PARAMETERS_JSON_SCHEMA`] when its schema is there — a mark alone, the
/// schema being the tool's `parameters`.
fn gemini_members(declared: &super::gemini::GeminiFunctionDecl) -> Option<BTreeMap<String, Value>> {
    let mut members = declared.extra.clone();
    if declared.parameters.is_none() && declared.parameters_json_schema.is_some() {
        members.insert(PARAMETERS_JSON_SCHEMA.to_string(), Value::Null);
    }
    (!members.is_empty()).then_some(members)
}

/// Sanitize a JSON-Schema tool `parameters` blob into the restricted subset
/// Gemini's `function_declarations` accept. Clients (and the introspection
/// agent) author schemas in the full OpenAI/JSON-Schema dialect; Gemini's
/// `Schema` proto rejects the rest outright (HTTP 400 "Invalid JSON payload …
/// Unknown name"). Two transforms cover the cases that bite:
///   1. A union `"type": ["string", "null"]` (JSON-Schema nullability) →
///      `"type": "string", "nullable": true` — Gemini's `type` is a single enum
///      value, never an array (the exact failure that broke the demo agent).
///   2. Drop every key outside [`GEMINI_SCHEMA_KEYS`] — `additionalProperties`,
///      `$ref`/`$schema`/`$defs`, `oneOf`/`allOf`/`not`, `patternProperties`,
///      etc. (`anyOf` IS supported and is recursed into).
///
/// Recurses through `properties.*`, `items`, and `anyOf[]`. Whitelist-based so a
/// keyword Gemini adds later just passes through once added here, and an unknown
/// client keyword can never reach Gemini and 400 the call.
fn sanitize_gemini_schema(v: &Value) -> Value {
    match v {
        Value::Object(obj) => {
            let mut out = serde_json::Map::new();
            for (k, val) in obj {
                if !GEMINI_SCHEMA_KEYS.contains(&k.as_str()) {
                    continue; // unsupported keyword — would 400 the request
                }
                match k.as_str() {
                    "type" => {
                        // Collapse a union type array to a single type + nullable.
                        if let Value::Array(types) = val {
                            let mut nullable = false;
                            let mut concrete: Option<&str> = None;
                            for t in types.iter().filter_map(|t| t.as_str()) {
                                if t == "null" {
                                    nullable = true;
                                } else if concrete.is_none() {
                                    concrete = Some(t);
                                }
                            }
                            if let Some(c) = concrete {
                                out.insert("type".into(), Value::String(c.to_string()));
                            }
                            if nullable {
                                out.insert("nullable".into(), Value::Bool(true));
                            }
                        } else {
                            out.insert("type".into(), val.clone());
                        }
                    }
                    "properties" => {
                        if let Value::Object(props) = val {
                            let sanitized = props
                                .iter()
                                .map(|(pk, pv)| (pk.clone(), sanitize_gemini_schema(pv)))
                                .collect();
                            out.insert("properties".into(), Value::Object(sanitized));
                        } else {
                            out.insert(k.clone(), val.clone());
                        }
                    }
                    "items" => {
                        out.insert("items".into(), sanitize_gemini_schema(val));
                    }
                    "anyOf" => {
                        if let Value::Array(arr) = val {
                            out.insert(
                                "anyOf".into(),
                                Value::Array(arr.iter().map(sanitize_gemini_schema).collect()),
                            );
                        } else {
                            out.insert(k.clone(), val.clone());
                        }
                    }
                    // Scalar / string-array keywords (enum, required, format,
                    // description, …) pass through unchanged.
                    _ => {
                        out.insert(k.clone(), val.clone());
                    }
                };
            }
            Value::Object(out)
        }
        // Non-object schema node (rare at this level) — pass through.
        other => other.clone(),
    }
}

/// Convert domain content blocks to Gemini parts.
/// `tool_name_map` resolves `tool_use_id → function_name` for `ToolResult` blocks.
/// `text_documents_as_blobs`: a text document goes as the `inlineData` blob a
/// Gemini client sends it as (a re-render of the client's own request), not
/// as text.
fn domain_to_gemini_parts(
    blocks: &[DomainContentBlock],
    tool_name_map: Option<&HashMap<String, String>>,
    text_documents_as_blobs: bool,
) -> Vec<GeminiPart> {
    blocks
        .iter()
        .filter_map(|block| match block {
            DomainContentBlock::Text { text, .. } => {
                Some(GeminiPart::Text { text: text.clone() })
            }
            // The thought's text is carried; a signature another provider
            // wrote is opaque to Gemini and stays behind (`thoughtSignature`
            // is optional on a part).
            DomainContentBlock::Thinking { thinking, .. } => Some(GeminiPart::ThoughtText {
                thought: true,
                text: thinking.clone(),
                thought_signature: block.signed_for(ApiVersion::GoogleGemini).map(str::to_string),
            }),
            DomainContentBlock::Image { data, media_type, .. } => {
                // Gemini takes bytes as `inlineData` (whose `data` is base64 and
                // whose `mimeType` is a real media type) and a URI as `fileData`.
                // `image/url` is the marker that `data` holds a URL rather than
                // bytes, so routing it to `inlineData` would put a URL where
                // base64 belongs AND a non-MIME string in `mimeType`.
                if media_type == "image/url" {
                    Some(GeminiPart::file(None, data.clone()))
                } else {
                    Some(GeminiPart::inline(media_type.clone(), data.clone()))
                }
            }
            DomainContentBlock::Audio { data, format, .. } => {
                Some(GeminiPart::inline(audio_media_type(format), data.clone()))
            }
            // A clip's bytes as `inlineData`, a clip by URI as `fileData`
            // (whose `mimeType` is optional).
            DomainContentBlock::Video { data, media_type, url, members, .. } => Some(match url {
                Some(url) if data.is_empty() => GeminiPart::FileData {
                    file_data: crate::api::gemini::GeminiFileData {
                        mime_type: (!media_type.is_empty()).then(|| media_type.clone()),
                        file_uri: url.clone(),
                    },
                    members: members.clone(),
                },
                _ => GeminiPart::InlineData {
                    inline_data: crate::api::gemini::GeminiInlineData { mime_type: media_type.clone(), data: data.clone() },
                    members: members.clone(),
                },
            }),
            DomainContentBlock::Document { data, media_type, title, .. } => {
                // `inlineData.data` is base64 under a real media type, so neither
                // raw prose nor an empty body belongs there: a `text/plain`
                // document is text, and a bodiless one is named — the same split
                // the Chat and Responses walks make.
                if media_type.starts_with("text/") && text_documents_as_blobs {
                    Some(GeminiPart::inline(media_type.clone(), gemini_text_blob_data(data)))
                } else if media_type.starts_with("text/") {
                    Some(GeminiPart::Text { text: data.clone() })
                } else if data.is_empty() || media_type.is_empty() {
                    let label = title.as_deref().unwrap_or("untitled");
                    Some(GeminiPart::Text { text: format!("[Document: {label}]") })
                } else if media_type == "document/url" {
                    Some(GeminiPart::file(None, data.clone()))
                } else {
                    Some(GeminiPart::inline(media_type.clone(), data.clone()))
                }
            }
            DomainContentBlock::ToolUse { id, name, input, thought_signature, .. } => {
                Some(GeminiPart::FunctionCall {
                    function_call: GeminiFunctionCallData {
                        id: Some(id.clone()),
                        name: name.clone(),
                        args: input.clone(),
                    },
                    thought_signature: thought_signature.clone(),
                })
            }
            DomainContentBlock::ToolResult { tool_use_id, content, is_error } => {
                let func_name = tool_name_map
                    .and_then(|m| m.get(tool_use_id))
                    .cloned()
                    .unwrap_or_else(|| tool_use_id.clone());
                Some(GeminiPart::FunctionResponse {
                    function_response: GeminiFunctionResponseData {
                        id: Some(tool_use_id.clone()),
                        name: func_name,
                        response: gemini_response(domain_content_to_text(content), *is_error),
                        parts: Vec::new(),
                        extra: BTreeMap::new(),
                    },
                })
            }
            DomainContentBlock::File { url, media_type, .. } => {
                url.as_ref().map(|u| GeminiPart::file(media_type.clone(), u.clone()))
            }
            block @ (DomainContentBlock::BlobRef { .. } | DomainContentBlock::Stripped { .. }) => {
                // Streamscope-synthetic placeholders — forward as passthrough Unknown
                // (proxy rehydrate pipeline should resolve BlobRef before to_*).
                synthetic_block_to_value(block).map(GeminiPart::Unknown)
            }
            DomainContentBlock::Unknown { value: v } => Some(GeminiPart::Unknown(v.clone())),
        })
        .collect()
}

/// Domain blocks as Responses input parts (`input_text` / `input_image` /
/// `input_file`) — the one rendering of a user message's content and a tool
/// result's `output` array.
fn domain_to_responses_input_parts(blocks: &[DomainContentBlock]) -> Vec<Value> {
    blocks.iter().filter_map(|b| match b {
        DomainContentBlock::Text { text, .. } => {
            Some(serde_json::json!({"type": "input_text", "text": text}))
        }
        DomainContentBlock::Image { data, media_type, detail, .. } => {
            let url = if media_type == "image/url" {
                data.clone()
            } else {
                format!("data:{media_type};base64,{data}")
            };
            let mut part = serde_json::json!({"type": "input_image", "image_url": url});
            if let Some(d) = detail {
                part["detail"] = Value::String(d.clone());
            }
            Some(part)
        }
        DomainContentBlock::Audio { format, .. } => {
            // The Responses input union is `input_text` /
            // `input_image` / `input_file` — there is NO audio
            // channel, and the API answers
            // "Invalid value: 'input_audio'". Audio rides Chat
            // Completions instead. Name it rather than emit a
            // part the API rejects, which would fail the whole
            // request over one block.
            Some(serde_json::json!({
                "type": "input_text",
                "text": format!("[Audio ({format}) omitted — the Responses API has no audio input channel]")
            }))
        }
        // The Responses input union has no video part either; a translation
        // sends the marker `user_content` writes, so this is a re-render's.
        DomainContentBlock::Video { .. } => {
            Some(serde_json::json!({"type": "input_text", "text": user_media_marker(b)}))
        }
        // An image by URL is an image: `input_file` lists no image type.
        DomainContentBlock::File { file_id: None, url: Some(url), media_type: Some(mt), .. } if mt.starts_with("image/") => {
            Some(serde_json::json!({"type": "input_image", "image_url": url}))
        }
        DomainContentBlock::File { file_id, url, filename, detail, .. } => {
            // The spec locates a file by `file_id`, `file_url`
            // or `file_data`. A part carrying none of them is
            // unusable, so name the file rather than emit one
            // the upstream can only reject.
            if file_id.is_none() && url.is_none() {
                let label = filename.as_deref().unwrap_or("untitled");
                Some(serde_json::json!({"type": "input_text", "text": format!("[File: {label}]")}))
            } else {
                let mut obj = serde_json::json!({"type": "input_file"});
                if let Some(id) = file_id { obj["file_id"] = Value::String(id.clone()); }
                if let Some(u) = url { obj["file_url"] = Value::String(u.clone()); }
                if let Some(f) = filename { obj["filename"] = Value::String(f.clone()); }
                if let Some(d) = detail { obj["detail"] = Value::String(d.clone()); }
                Some(obj)
            }
        }
        DomainContentBlock::Document { data, media_type, title, detail, .. } => {
            // Responses carries a document natively as
            // `input_file` — the API extracts its text (and, for
            // a PDF, its page images) itself. Only plain text is
            // better inlined. Per the file-inputs spec `file_data`
            // is a `data:` URL and `filename` is REQUIRED beside
            // it, while a URL-sourced document is a `file_url`.
            if media_type.starts_with("text/") {
                Some(serde_json::json!({"type": "input_text", "text": data}))
            } else if media_type == "document/url" {
                let mut obj = serde_json::json!({"type": "input_file", "file_url": data});
                if let Some(d) = detail { obj["detail"] = Value::String(d.clone()); }
                Some(obj)
            } else if data.is_empty() {
                // A `content`-sourced document carries no bytes of
                // its own; name it rather than emit an empty file.
                let label = title.as_deref().unwrap_or("untitled");
                Some(serde_json::json!({"type": "input_text", "text": format!("[Document: {label}]")}))
            } else {
                let mut obj = serde_json::json!({
                    "type": "input_file",
                    "filename": title.as_deref().unwrap_or("document"),
                    "file_data": format!("data:{media_type};base64,{data}"),
                });
                if let Some(d) = detail { obj["detail"] = Value::String(d.clone()); }
                Some(obj)
            }
        }
        // Nothing is silently discarded: a placeholder rides as
        // its own raw JSON, the same way the Chat walk
        // preserves it, and so does an unrecognised block
        // `user_content` kept.
        block @ (DomainContentBlock::BlobRef { .. }
        | DomainContentBlock::Stripped { .. }) => {
            synthetic_block_to_value(block)
        }
        DomainContentBlock::Unknown { value } => Some(value.clone()),
        // No part of a user message.
        DomainContentBlock::ToolUse { .. } | DomainContentBlock::ToolResult { .. } | DomainContentBlock::Thinking { .. } => None,
    }).collect()
}

/// Whether a Gemini model is documented to read media in a function
/// response (`functionResponse.parts`): Gemini 3 and later. A name that is
/// not a versioned Gemini is not.
fn gemini_model_reads_function_response_parts(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    let Some(at) = lower.find("gemini-") else {
        return false;
    };
    let digits: String = lower[at + "gemini-".len()..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u32>().is_ok_and(|major| major >= 3)
}

/// A tool result's text as Gemini's `response`, which is a JSON object: the
/// text when it is one, and otherwise its value under `output` — under
/// `error` for a failed call, the key the spec names for one.
pub(crate) fn gemini_response(text: String, is_error: Option<bool>) -> Value {
    let value = serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text));
    if value.is_object() {
        return value;
    }
    let key = if is_error == Some(true) { "error" } else { "output" };
    serde_json::json!({ key: value })
}

/// What a user message's, a tool result's or an assistant turn's block is
/// called where a walk names it.
fn media_block_kind(block: &DomainContentBlock) -> &str {
    match block {
        DomainContentBlock::Image { .. } => "image",
        DomainContentBlock::Document { .. } => "document",
        DomainContentBlock::File { .. } => "file",
        DomainContentBlock::Audio { .. } => "audio",
        DomainContentBlock::Video { .. } => "video",
        DomainContentBlock::Unknown { value } => unknown_part_kind(value),
        DomainContentBlock::BlobRef { .. } | DomainContentBlock::Stripped { .. } => "media",
        DomainContentBlock::Text { .. } | DomainContentBlock::ToolUse { .. } | DomainContentBlock::ToolResult { .. } | DomainContentBlock::Thinking { .. } => "block",
    }
}

/// The text a tool result's block goes as where the walk cannot carry it.
fn tool_result_marker(block: &DomainContentBlock) -> String {
    format!("[A tool result's {} could not be carried to this model.]", media_block_kind(block))
}

/// The text an assistant turn's media goes as where the walk cannot carry it
/// ([`assistant_media_dropped`]).
fn assistant_media_marker(block: &DomainContentBlock) -> String {
    format!("[The assistant's {} here could not be carried to this model.]", media_block_kind(block))
}

/// Whether a walk to `target` keeps a document's title, as the document arms
/// of `domain_to_chat_content`, `domain_to_responses_input_parts` and
/// `domain_to_gemini_parts` render it: Anthropic's own `title`; a text document
/// goes as its text everywhere else; Chat names every other document (its
/// file name, Mistral's `document_name`, or the marker's label); Responses
/// all but a URL's (`file_url` has no name); Gemini only the marker a bodiless
/// or unlabelled one goes as (a blob or a file part has no name). Locked
/// against the walks themselves by `the_title_predicate_reads_as_each_walk_renders`.
fn document_title_carried(target: ApiVersion, data: &str, media_type: &str) -> bool {
    match target {
        ApiVersion::AnthropicMessages => true,
        _ if media_type.starts_with("text/") => false,
        ApiVersion::ChatCompletions => true,
        ApiVersion::Responses => media_type != "document/url",
        ApiVersion::GoogleGemini => data.is_empty() || media_type.is_empty(),
    }
}

/// The text a user message's media goes as where the target refuses it
/// ([`user_media_refused`]).
fn user_media_marker(block: &DomainContentBlock) -> String {
    format!("[This message's {} could not be carried to this model.]", media_block_kind(block))
}

/// An Anthropic content block as a block of a tool result's content.
fn tool_result_block_of(block: ContentBlock) -> ToolResultBlock {
    match block {
        ContentBlock::Text { text, cache_control, extra } => ToolResultBlock::Text { text, cache_control, extra },
        ContentBlock::Image { source, cache_control, extra } => ToolResultBlock::Image { source, cache_control, extra },
        ContentBlock::Document { source, title, context, citations, cache_control, extra } => {
            ToolResultBlock::Document { source, title, context, citations, cache_control, extra }
        }
        ContentBlock::Unknown(v) => ToolResultBlock::Unknown(v),
        other => ToolResultBlock::Unknown(serde_json::to_value(other).unwrap_or(Value::Null)),
    }
}

/// Whether leaving out a document's `context` or `citations` settings loses
/// something: a context that says nothing, or settings that turn nothing on
/// (`{"enabled": false}`), do not.
fn settings_lost(context: Option<&str>, citations: &Option<Value>) -> bool {
    context.is_some_and(|c| !c.trim().is_empty())
        || citations.as_ref().is_some_and(|c| c.get("enabled").and_then(Value::as_bool) == Some(true))
}

/// Whether Anthropic's walk cuts `name` to fit ([`anthropic_document_title`]).
fn anthropic_title_cut(name: &str) -> bool {
    !name.is_empty() && anthropic_document_title(Some(name)).as_deref() != Some(name)
}

/// A document's name as Anthropic takes it: 1 to 500 characters (the spec's
/// `title` bounds), so an empty name is none and a longer one is cut — sent as
/// it is, either would fail the whole request.
fn anthropic_document_title(name: Option<&str>) -> Option<String> {
    const MAX_CHARS: usize = 500;
    let name = name.filter(|n| !n.is_empty())?;
    Some(match name.char_indices().nth(MAX_CHARS) {
        Some((cut, _)) => name[..cut].to_string(),
        None => name.to_string(),
    })
}

fn domain_to_anthropic_user_blocks(blocks: &[DomainContentBlock]) -> Vec<ContentBlock> {
    blocks
        .iter()
        .filter_map(|b| match b {
            DomainContentBlock::Text {
                text,
                cache_control,
                citations,
            } => Some(ContentBlock::Text {
                text: text.clone(),
                cache_control: cache_control.clone(),
                extra: citations_extra(citations),
            }),
            // Anthropic's image has no detail: it is named.
            DomainContentBlock::Image {
                data,
                media_type,
                cache_control,
                ..
            } => Some(ContentBlock::Image {
                source: domain_to_image_source(data, media_type),
                cache_control: cache_control.clone(),
                extra: BTreeMap::new(),
            }),
            DomainContentBlock::Document {
                data,
                media_type,
                title,
                context,
                citations,
                cache_control,
                nested_content,
                // Named where it is lost (`not_carried_to`).
                detail: _,
            } => Some(ContentBlock::Document { extra: Default::default(),
                source: domain_to_doc_source(data, media_type, nested_content),
                title: anthropic_document_title(title.as_deref()),
                context: context.clone(),
                citations: citations.clone(),
                cache_control: cache_control.clone(),
            }),
            // Anthropic has no audio input channel. Name it rather than drop
            // it: the capability gate normally keeps audio off this route, but
            // a gate is a filter and this is the last place the block exists,
            // so a silent drop here would be the only one left in any walk.
            DomainContentBlock::Audio { format, cache_control, .. } => Some(ContentBlock::Text {
                text: format!(
                    "[Audio ({format}) omitted — the Messages API has no audio input channel]"
                ),
                cache_control: cache_control.clone(),
                extra: BTreeMap::new(),
            }),
            // Nor a video one: a translation sends the marker `user_content`
            // writes, so this is the walk's last word on a clip.
            b @ DomainContentBlock::Video { cache_control, .. } => Some(ContentBlock::Text {
                text: user_media_marker(b),
                cache_control: cache_control.clone(),
                extra: BTreeMap::new(),
            }),
            DomainContentBlock::File {
                file_id,
                url,
                media_type,
                filename,
                cache_control,
                detail: _,
            } => {
                let is_image = media_type.as_deref().is_some_and(|m| m.starts_with("image/"));
                if let Some(fid) = file_id {
                    // The Files API source is `{type, file_id}`: no media type.
                    let source = ImageSource { extra: Default::default(),
                        r#type: "file".to_string(),
                        media_type: String::new(),
                        data: String::new(),
                        url: None,
                        file_id: Some(fid.clone()),
                        content: None,
                    };
                    if is_image {
                        Some(ContentBlock::Image { source, cache_control: cache_control.clone(), extra: BTreeMap::new() })
                    } else {
                        Some(ContentBlock::Document { extra: Default::default(),
                            source,
                            title: anthropic_document_title(filename.as_deref()),
                            context: None,
                            citations: None,
                            cache_control: cache_control.clone(),
                        })
                    }
                } else if let Some(u) = url {
                    let source = ImageSource { extra: Default::default(),
                        r#type: "url".to_string(),
                        media_type: String::new(),
                        data: String::new(),
                        url: Some(u.clone()),
                        file_id: None,
                        content: None,
                    };
                    if is_image {
                        Some(ContentBlock::Image { source, cache_control: cache_control.clone(), extra: BTreeMap::new() })
                    } else {
                        Some(ContentBlock::Document { extra: Default::default(),
                            source,
                            title: anthropic_document_title(filename.as_deref()),
                            context: None,
                            citations: None,
                            cache_control: cache_control.clone(),
                        })
                    }
                } else {
                    None // unresolvable reference — drop
                }
            }
            block @ (DomainContentBlock::BlobRef { .. } | DomainContentBlock::Stripped { .. }) => {
                synthetic_block_to_value(block).map(ContentBlock::Unknown)
            }
            DomainContentBlock::Unknown { value: v } => Some(ContentBlock::Unknown(v.clone())),
            // No part of a user message.
            DomainContentBlock::ToolUse { .. } | DomainContentBlock::ToolResult { .. } | DomainContentBlock::Thinking { .. } => None,
        })
        .collect()
}

/// Build an `ImageSource` from domain image data.
fn domain_to_image_source(data: &str, media_type: &str) -> ImageSource {
    if media_type == "image/url" {
        ImageSource { extra: Default::default(),
            r#type: "url".to_string(),
            media_type: String::new(),
            data: String::new(),
            url: Some(data.to_string()),
            file_id: None,
            content: None,
        }
    } else {
        ImageSource { extra: Default::default(),
            r#type: "base64".to_string(),
            // Clients write `image/jpg`; Anthropic lists `image/jpeg` alone.
            media_type: if media_type == "image/jpg" { "image/jpeg" } else { media_type }.to_string(),
            data: data.to_string(),
            url: None,
            file_id: None,
            content: None,
        }
    }
}

/// Build an `ImageSource` from domain document data.
fn domain_to_doc_source(data: &str, media_type: &str, nested_content: &Option<Value>) -> ImageSource {
    if let Some(nc) = nested_content {
        // Nested content blocks — deserialize back to ContentBlock array
        let blocks: Option<Vec<ContentBlock>> = serde_json::from_value(nc.clone()).ok();
        return ImageSource { extra: Default::default(),
            r#type: "content".to_string(),
            media_type: String::new(),
            data: String::new(),
            url: None,
            file_id: None,
            content: blocks,
        };
    }
    if media_type == "document/url" {
        ImageSource { extra: Default::default(),
            r#type: "url".to_string(),
            media_type: String::new(),
            data: String::new(),
            url: Some(data.to_string()),
            file_id: None,
            content: None,
        }
    } else if media_type.starts_with("text/") {
        // Anthropic's `text` document source is defined with media type
        // `text/plain`, so every text flavour normalises onto it here.
        ImageSource { extra: Default::default(),
            r#type: "text".to_string(),
            media_type: "text/plain".to_string(),
            data: data.to_string(),
            url: None,
            file_id: None,
            content: None,
        }
    } else {
        // base64 (e.g. application/pdf)
        ImageSource { extra: Default::default(),
            r#type: "base64".to_string(),
            media_type: media_type.to_string(),
            data: data.to_string(),
            url: None,
            file_id: None,
            content: None,
        }
    }
}

/// A client tool's `input_schema` for Anthropic, and whether it carries the
/// client's schema. Anthropic requires one — an object schema ("JSON schema
/// for this tool's input", `type: "object"`) — where Chat, Responses and Gemini
/// leave a function's parameters optional:
/// - no parameters, or a schema naming no type (`{}` accepts any object):
///   the object type, nothing lost;
/// - a type list that includes `"object"` (`["object", "null"]`): the object
///   — the arguments of a call are an object either way;
/// - any other type (`"string"`), or a schema that is not an object: it cannot
///   be sent, so the empty object schema goes in its place and the audit row
///   names it. The walk and [`DomainRequest::not_carried_to`] both read this.
///
/// Locked by `a_schema_anthropic_cannot_take_is_replaced_and_named` and
/// `a_tool_with_no_parameters_reaches_anthropic_with_a_schema`.
fn anthropic_input_schema(parameters: Option<&Value>) -> (Value, bool) {
    let empty = || serde_json::json!({"type": "object"});
    let Some(parameters) = parameters else {
        return (empty(), true);
    };
    let Value::Object(schema) = parameters else {
        return (empty(), false);
    };
    let is_object = match schema.get("type") {
        None => true,
        Some(Value::String(t)) => t == "object",
        Some(Value::Array(types)) => types.iter().any(|t| t.as_str() == Some("object")),
        Some(_) => false,
    };
    if !is_object {
        return (empty(), false);
    }
    let mut schema = schema.clone();
    schema.insert("type".to_string(), Value::from("object"));
    (Value::Object(schema), true)
}

fn domain_to_anthropic_assistant_blocks(blocks: &[DomainContentBlock], rerenders_client_request: bool) -> Vec<ContentBlock> {
    blocks
        .iter()
        .filter_map(|b| match b {
            // Media this walk does not send is a marker.
            b if assistant_media_dropped(ApiVersion::AnthropicMessages, b) => {
                Some(ContentBlock::Text { text: assistant_media_marker(b), cache_control: None, extra: BTreeMap::new() })
            }
            DomainContentBlock::Text {
                text,
                cache_control,
                citations,
            } => Some(ContentBlock::Text {
                text: text.clone(),
                cache_control: cache_control.clone(),
                extra: citations_extra(citations),
            }),
            // A text file in the turn (a Gemini model turn's `text/*` blob)
            // is its text: an assistant turn has no document channel.
            // (An empty one says nothing, and Anthropic refuses an empty text block.)
            DomainContentBlock::Document { data, media_type, cache_control, .. }
                if media_type.starts_with("text/") && !data.is_empty() =>
            {
                Some(ContentBlock::Text { text: data.clone(), cache_control: cache_control.clone(), extra: BTreeMap::new() })
            }
            DomainContentBlock::ToolUse {
                id,
                name,
                input,
                cache_control,
                ..
            } => Some(ContentBlock::ToolUse {
                id: id.clone(),
                name: name.clone(),
                input: input.clone(),
                cache_control: cache_control.clone(),
                extra: BTreeMap::new(),
            }),
            // A thinking block requires a signature Anthropic verifies; one
            // without (unsigned, the gateway's placeholder, another provider's)
            // is refused, so it is left out and named
            // ([`DomainRequest::thinking_not_carried`]). Outside a tool loop
            // prior thinking may be omitted; inside one, the turn reads as
            // unsealed ([`DomainRequest::final_assistant_turn_is_sealed`]). A
            // re-render of the client's own request keeps it as sent.
            DomainContentBlock::Thinking { thinking, signature, .. } => match b.signed_for(ApiVersion::AnthropicMessages) {
                Some(verified) => Some(ContentBlock::Thinking { extra: Default::default(),
                    thinking: thinking.clone(),
                    signature: Some(verified.to_string()),
                }),
                None if rerenders_client_request => Some(ContentBlock::Thinking { extra: Default::default(),
                    thinking: thinking.clone(),
                    signature: signature.clone(),
                }),
                None => None,
            },
            // Anthropic's own encrypted thinking, passed back unchanged: "you
            // can't rearrange, edit, or partially drop" the thinking blocks of
            // the latest assistant message, `redacted_thinking` included.
            DomainContentBlock::Unknown { value }
                if history_item_carried(ApiVersion::AnthropicMessages, value) =>
            {
                Some(ContentBlock::Unknown(value.clone()))
            }
            // Another protocol's item is left out.
            _ => None,
        })
        .collect()
}

/// Whether a block is Anthropic's `redacted_thinking` — held as `Unknown`
/// by every parser, since no other protocol has one.
fn is_redacted_thinking(value: &Value) -> bool {
    value.get("type").and_then(Value::as_str) == Some("redacted_thinking")
}

/// A message of the Anthropic walk's conversation — see
/// [`DomainRequest::anthropic_groups`]. Indices are into `messages`.
enum AnthropicGroup {
    /// An in-array system message rendered where the client put it — only on
    /// a re-render of the client's own request
    /// ([`UpstreamFacts::rerenders_client_request`]).
    System(usize),
    User(usize),
    Assistant(usize),
    ToolResults { tools: std::ops::Range<usize>, user: Option<usize> },
}

/// One piece of a substitution round's assistant turn, in the order the model
/// produced it — what [`DomainRequest::append_assistant_round`] lays the
/// spliced turn out by.
#[derive(Debug, Clone)]
pub enum RoundPart {
    /// Thinking the model sealed — a `thinking` block with its signature, or a
    /// `redacted_thinking` block — carried back unchanged.
    Thinking(DomainContentBlock),
    /// A run of the round's text, as the model produced it.
    Text(String),
    /// Where one of the round's tool calls began, with the upstream's id when
    /// it gave one.
    Call(Option<String>),
}

/// One tool call of a round the gateway splices back into the conversation.
#[derive(Debug, Clone)]
pub struct RoundCall {
    pub id: String,
    pub name: String,
    pub input: Value,
    /// The `thoughtSignature` Gemini put on the call's part, sent back on a
    /// Gemini target ([`DomainContentBlock::ToolUse`]).
    pub thought_signature: Option<String>,
}

impl RoundCall {
    /// A call with no signature over it.
    pub fn unsigned(id: impl Into<String>, name: impl Into<String>, input: Value) -> Self {
        Self { id: id.into(), name: name.into(), input, thought_signature: None }
    }
}

// ─── Read-side facades: stored wire JSON → canonical domain ───

/// Parse a stored `messages` JSON array (or Responses `input`) into canonical
/// `Vec<DomainMessage>`. Dispatches on the turn's inbound protocol (read from
/// `audit_log.request_protocol`). Used by admin-api's render path — the input
/// is the raw `conversation_messages.message` JSONB concatenated in turn order.
pub fn domain_messages_from_stored(
    protocol: ApiVersion,
    messages_json: &Value,
) -> Result<Vec<DomainMessage>, AppError> {
    match protocol {
        ApiVersion::ChatCompletions => {
            let msgs: Vec<crate::api::domain::Message> =
                serde_json::from_value(messages_json.clone())
                    .map_err(|e| AppError::BadRequest(format!("messages: {e}")))?;
            let stub = ChatCompletionsRequest {
                model: String::new(),
                messages: msgs,
                stream: None,
                tools: None,
                max_tokens: None,
                temperature: None,
                top_p: None,
                frequency_penalty: None,
                presence_penalty: None,
                stop: None,
                response_format: None,
                user: None,
                stream_options: None,
                max_completion_tokens: None,
                tool_choice: None,
                parallel_tool_calls: None,
                seed: None,
                logprobs: None,
                top_logprobs: None,
                n: None,
                logit_bias: None,
                service_tier: None,
                store: None,
                metadata: None,
                extra: BTreeMap::new(),
            };
            Ok(DomainRequest::from_chat_completions(&stub).messages)
        }
        ApiVersion::Responses => {
            // Stored shape is either a raw array of items (Raw) or an array of
            // ResponseInputMessage. Try Raw first (superset).
            let items: Vec<Value> = serde_json::from_value(messages_json.clone())
                .map_err(|e| AppError::BadRequest(format!("responses input: {e}")))?;
            let stub = ResponsesRequest {
                model: String::new(),
                input: crate::api::domain::ResponseInput::Raw(items),
                stream: None,
                instructions: None,
                tools: None,
                max_output_tokens: None,
                temperature: None,
                top_p: None,
                truncation: None,
                reasoning: None,
                tool_choice: None,
                parallel_tool_calls: None,
                store: None,
                metadata: None,
                previous_response_id: None,
                extra: BTreeMap::new(),
                namespaced: Default::default(),
            };
            Ok(DomainRequest::from_responses(&stub).messages)
        }
        ApiVersion::AnthropicMessages => {
            let msgs: Vec<AnthropicMessage> = serde_json::from_value(messages_json.clone())
                .map_err(|e| AppError::BadRequest(format!("anthropic messages: {e}")))?;
            let stub = MessagesRequest {
                model: String::new(),
                messages: msgs,
                system: None,
                max_tokens: 0,
                temperature: None,
                top_p: None,
                top_k: None,
                stream: None,
                tools: None,
                tool_choice: None,
                thinking: None,
                stop_sequences: None,
                metadata: None,
                extra: BTreeMap::new(),
            };
            Ok(DomainRequest::from_anthropic(&stub).messages)
        }
        ApiVersion::GoogleGemini => {
            let contents: Vec<GeminiContent> = serde_json::from_value(messages_json.clone())
                .map_err(|e| AppError::BadRequest(format!("gemini contents: {e}")))?;
            let stub = GeminiRequest {
                model: String::new(),
                stream: None,
                contents,
                tools: None,
                tool_config: None,
                system_instruction: None,
                generation_config: None,
                safety_settings: None,
                cached_content: None,
            };
            Ok(DomainRequest::from_gemini(&stub).messages)
        }
    }
}

/// Reconstruct the assistant turn's domain content from stored
/// `conversation_turns.response_content` (text) + `response_tool_calls` (JSONB) +
/// `thinking` (text). Emits `Text`, `Thinking`, and `ToolUse` blocks in a stable
/// order. Populates `ToolUse.input_raw` whenever the stored arguments string
/// fails JSON parse (preserving what the model emitted).
pub fn domain_assistant_content_from_stored(
    protocol: ApiVersion,
    response_content: Option<&str>,
    response_tool_calls: Option<&Value>,
    thinking: Option<&str>,
) -> Vec<DomainContentBlock> {
    let mut out = Vec::new();
    if let Some(t) = thinking.filter(|s| !s.is_empty()) {
        out.push(DomainContentBlock::Thinking {
            thinking: t.to_string(),
            signature: None,
            signed_by: None,
        });
    }
    if let Some(t) = response_content.filter(|s| !s.is_empty()) {
        out.push(DomainContentBlock::Text {
            text: t.to_string(),
            cache_control: None,
            citations: Vec::new(),
        });
    }
    if let Some(tcs) = response_tool_calls.and_then(|v| v.as_array()) {
        for (idx, tc) in tcs.iter().enumerate() {
            // A call the upstream ran itself (`server_tool`) is no call the
            // client ran: it is kept as the record it is, rendered like a
            // server tool's block in a conversation's history.
            if tc.get("server_tool").and_then(Value::as_bool) == Some(true) {
                out.push(DomainContentBlock::Unknown { value: tc.clone() });
                continue;
            }
            out.push(decode_stored_tool_call(protocol, tc, idx));
        }
    }
    out
}

/// Decode one persisted tool call into a `DomainContentBlock::ToolUse`.
///
/// The stored JSON shape is **not** fixed by the client protocol. Every streaming
/// response normalizes into `AccumulatedToolCall {id, index, function_name,
/// arguments: String}` before it is persisted, regardless of whether the client
/// spoke Anthropic, OpenAI CC, OpenAI Responses, or Gemini — so an Anthropic
/// client talking to a vLLM upstream produces accumulator-shaped rows, not the
/// native Anthropic `{type: tool_use, id, name, input}` shape. Non-streaming
/// Anthropic-native responses _do_ end up as `{name, input: Object}` in some
/// legacy/pass-through paths, and Gemini native responses as `{functionCall:
/// {name, args: Object}}`. This helper recognizes all of them so the session /
/// audit render never shows `UNKNOWN` + empty arguments for a real tool call.
///
/// Shape recognition is order-independent and uses distinctive field names:
///  1. Nested `function.name` + `function.arguments: String` — OpenAI CC wire shape.
///  2. Nested `functionCall.name` + `functionCall.args: Object` — Gemini wire shape.
///  3. `function_name` + `arguments: String` — accumulator shape (the common case).
///  4. `name` + `input: Object` — Anthropic native.
///  5. `name` + `arguments: String` — OpenAI Responses raw function_call item.
///
/// `protocol` only influences the synthetic id prefix when nothing is stored.
fn decode_stored_tool_call(protocol: ApiVersion, tc: &Value, idx: usize) -> DomainContentBlock {
    // Id — try every known location, fall back to a protocol-flavored synthetic.
    let id = tc
        .get("id")
        .or_else(|| tc.get("call_id"))
        .or_else(|| tc.get("function").and_then(|f| f.get("id")))
        .or_else(|| tc.get("functionCall").and_then(|f| f.get("id")))
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| match protocol {
            ApiVersion::AnthropicMessages => format!("toolu_{idx}"),
            _ => format!("call_{idx}"),
        });

    // Name + arguments — try each known shape. First match wins.
    let mut name = String::new();
    let mut input: Value = Value::Null;
    let mut input_raw: Option<String> = None;

    // (1) OpenAI Chat Completions wire: {function: {name, arguments: String}}
    if let Some(f) = tc.get("function")
        && let Some(n) = f.get("name").and_then(|v| v.as_str())
        && !n.is_empty()
    {
        name = n.to_string();
        let args_str = f.get("arguments").and_then(|v| v.as_str()).unwrap_or("");
        let (parsed, raw) = parse_tool_arguments(args_str);
        input = parsed;
        input_raw = raw;
    }
    // (2) Gemini wire: {functionCall: {name, args: Object}}
    else if let Some(fc) = tc.get("functionCall")
        && let Some(n) = fc.get("name").and_then(|v| v.as_str())
        && !n.is_empty()
    {
        name = n.to_string();
        input = fc.get("args").cloned().unwrap_or(Value::Null);
    }
    // (3) Accumulator shape: {function_name, arguments: String}
    else if let Some(n) = tc.get("function_name").and_then(|v| v.as_str())
        && !n.is_empty()
    {
        name = n.to_string();
        let args_str = tc.get("arguments").and_then(|v| v.as_str()).unwrap_or("");
        let (parsed, raw) = parse_tool_arguments(args_str);
        input = parsed;
        input_raw = raw;
    }
    // (4) A custom (freeform) tool call, in either OpenAI grammar: its text is
    // the domain's `{"input": <text>}`; or a Responses built-in tool's call,
    // named by its item type, its payload as its input.
    else if let Some(call) = crate::api::domain::tool_call_item(tc).filter(|c| c.custom || c.builtin.is_some()) {
        name = call.name.to_string();
        input = serde_json::from_str(&call.arguments).unwrap_or(Value::Null);
    }
    // (5)+(6) Native Anthropic or OpenAI Responses raw function_call item (a
    // namespace member's call read by its flat name).
    else if let Some(n) = crate::api::namespaces::call_item_name(tc)
        && !n.is_empty()
    {
        name = n.into_owned();
        if let Some(obj) = tc.get("input").cloned() {
            // Anthropic native — input is already an Object.
            input = obj;
        } else if let Some(args_str) = tc.get("arguments").and_then(|v| v.as_str()) {
            // OpenAI Responses raw — arguments is a String.
            let (parsed, raw) = parse_tool_arguments(args_str);
            input = parsed;
            input_raw = raw;
        }
    }

    DomainContentBlock::ToolUse {
        id,
        name,
        input,
        input_raw,
        cache_control: None,
        thought_signature: None,
    }
}

// ─── DomainRequest conversions ───

impl DomainRequest {
    // ── from_anthropic ──

    /// Whether a tool survives the client's allowlist. Every tool does unless
    /// the choice IS an allowlist, which every target expresses by narrowing
    /// its declared functions. A hosted or server tool is never narrowed away
    /// here: an allowlist names functions only, and on its own protocol such a
    /// tool was allowed beside them (on any other it is not declarable at all).
    fn tool_is_allowed(&self, tool: &DomainTool) -> bool {
        !(tool.is_declarable_function() || tool.freeform.is_some())
            || self
                .tool_choice
                .as_ref()
                .and_then(DomainToolChoice::allowed_names)
                .is_none_or(|names| names.contains(&tool.name))
    }

    /// Keep the client's reasoning request only for a target model that
    /// reasons. A reasoning parameter is refused outright by a model that does
    /// not (OpenAI: "Unsupported parameter: 'reasoning_effort'" on gpt-4o), so a
    /// model not known to reason — `supports_reasoning` resolved false — is sent
    /// none; [`Self::not_carried_to`], read before this runs, names the drop.
    pub fn drop_reasoning_unless(&mut self, target_reasons: bool) {
        if !target_reasons {
            self.reasoning = None;
        }
    }

    /// What the walk to `target` leaves out of the assistant turns' replayed
    /// thinking ([`DomainContentBlock::signed_for`]): Anthropic sends only a
    /// block it signed, Gemini a thought's text with only its own signature,
    /// and Chat and Responses have no channel for another provider's reasoning
    /// in history. Read by [`Self::not_carried_to`]; a same-protocol
    /// re-render keeps the client's thinking instead
    /// ([`UpstreamFacts::rerenders_client_request`]).
    pub fn thinking_not_carried(&self, target: ApiVersion) -> Vec<String> {
        let thinking = || {
            self.messages
                .iter()
                .filter(|m| matches!(m.role, DomainRole::Assistant))
                .flat_map(|m| &m.content)
                .filter(|b| matches!(b, DomainContentBlock::Thinking { .. }))
        };
        let (n, label) = match target {
            // A re-render of the client's own request sends its thinking as
            // written, so nothing is left out.
            ApiVersion::AnthropicMessages if self.upstream.rerenders_client_request => return Vec::new(),
            ApiVersion::AnthropicMessages => {
                return match thinking().filter(|b| b.signed_for(target).is_none()).count() {
                    0 => Vec::new(),
                    n => vec![unsigned_thinking_label(n)],
                };
            }
            ApiVersion::GoogleGemini => (
                thinking()
                    .filter(|b| {
                        matches!(b, DomainContentBlock::Thinking { signed_by: Some(by), .. } if *by != target)
                    })
                    .count(),
                "thought signature written by another provider",
            ),
            ApiVersion::ChatCompletions | ApiVersion::Responses => (thinking().count(), "thinking in history"),
        };
        match n {
            0 => Vec::new(),
            1 => vec![label.to_string()],
            n => vec![format!("{label} (×{n})")],
        }
    }

    /// Whether a user message's unrecognised part, or media its target refuses,
    /// goes as sent — the one predicate [`Self::user_content`] and
    /// [`Self::not_carried_to`] read.
    fn sends_unknown_user_parts(&self) -> bool {
        self.upstream.rerenders_client_request
    }

    /// A message's content as Gemini parts. On a re-render of a Gemini
    /// client's own request a text document goes back as the `inlineData` blob
    /// it was sent as — its decoded text encoded back in standard padded
    /// base64, the same bytes whatever spelling the client used — as a function
    /// response's does ([`Self::gemini_blob`]), in a user turn and a model turn
    /// alike; a translation sends it as text.
    fn gemini_message_parts(&self, blocks: &[DomainContentBlock], tool_name_map: &HashMap<String, String>) -> Vec<GeminiPart> {
        domain_to_gemini_parts(blocks, Some(tool_name_map), self.sends_unknown_user_parts())
    }

    /// A user message's content as the walk to `target` sends it. A part the
    /// client's parser did not recognise is the client's own protocol's, and
    /// media `target` refuses ([`user_media_refused`]) fails the whole request
    /// there, so each goes as sent only on a re-render of the client's request
    /// ([`UpstreamFacts::rerenders_client_request`]); a translation sends a
    /// text marker naming it in its place — never an emptied turn, which would
    /// leave the model continuing the assistant's — and
    /// [`Self::not_carried_to`] names it. A part's prompt-cache breakpoint stays
    /// where the client put it.
    fn user_content<'a>(&self, blocks: &'a [DomainContentBlock], target: ApiVersion) -> std::borrow::Cow<'a, [DomainContentBlock]> {
        let replaced = |b: &DomainContentBlock| matches!(b, DomainContentBlock::Unknown { .. }) || user_media_refused(target, b);
        if self.sends_unknown_user_parts() || !blocks.iter().any(replaced) {
            return std::borrow::Cow::Borrowed(blocks);
        }
        std::borrow::Cow::Owned(
            blocks
                .iter()
                .map(|b| match b {
                    DomainContentBlock::Unknown { value } => DomainContentBlock::Text {
                        text: format!("[A `{}` part of this message could not be carried to this model.]", unknown_part_kind(value)),
                        cache_control: b.marker_breakpoint(),
                        citations: Vec::new(),
                    },
                    DomainContentBlock::Image { cache_control, .. }
                    | DomainContentBlock::Document { cache_control, .. }
                    | DomainContentBlock::File { cache_control, .. }
                    | DomainContentBlock::Video { cache_control, .. }
                        if user_media_refused(target, b) =>
                    {
                        DomainContentBlock::Text { text: user_media_marker(b), cache_control: cache_control.clone(), citations: Vec::new() }
                    }
                    other => other.clone(),
                })
                .collect(),
        )
    }

    /// Where the run of assistant turns the walk to `target` leaves out starts, if it
    /// does. Anthropic reads a final assistant message as a prefill, so turns after
    /// the last user message or tool result that hold nothing but media the walk
    /// would send as markers ([`assistant_media_dropped`]), empty text aside, are not
    /// sent; their media stays named by [`Self::not_carried_to`]. A run holding
    /// anything else goes whole, markers included, and a request with no such message
    /// keeps its turns rather than sending no message at all. Read once per walk: the
    /// message count is the client's.
    fn assistant_turns_left_out_from(&self, target: ApiVersion) -> usize {
        // A re-render of the client's own request keeps the client's turns.
        if self.upstream.rerenders_client_request {
            return usize::MAX;
        }
        let last = self.messages.iter().rposition(|m| match m.role {
            DomainRole::User => !m.content.is_empty(),
            DomainRole::Tool { .. } => true,
            DomainRole::System { .. } | DomainRole::Assistant => false,
        });
        let Some(start) = last.map(|l| l + 1) else {
            return usize::MAX;
        };
        let run = || self.messages[start..].iter().filter(|m| matches!(m.role, DomainRole::Assistant)).flat_map(|m| &m.content);
        let only_media = run().any(|b| assistant_media_dropped(target, b))
            && run().all(|b| assistant_media_dropped(target, b) || matches!(b, DomainContentBlock::Text { text, .. } if text.is_empty()));
        if only_media { start } else { usize::MAX }
    }

    /// Whether a tool result's `block` reaches `target`, serving
    /// `upstream_model`, inside the result — the one predicate the walks'
    /// tool-result rendering and [`Self::not_carried_to`] read; a block it is
    /// not goes as a text marker naming it ([`tool_result_marker`]). Text, and
    /// a text document's body, reach every target. Chat's tool message is
    /// text alone. Gemini's function response carries an image's or a PDF's
    /// bytes, for a model documented to read them
    /// ([`gemini_model_reads_function_response_parts`]) or on a re-render of a
    /// Gemini client's own request. Anthropic and Responses carry what their
    /// user messages do, audio aside, and Anthropic a document's bytes only
    /// as a PDF. An image whose media type is not an image's goes nowhere. A block the
    /// client's parser did not model goes as sent only on a re-render of the
    /// client's request, as in a user message ([`Self::user_content`]).
    fn tool_result_carries(&self, block: &DomainContentBlock, target: ApiVersion, upstream_model: &str) -> bool {
        match block {
            DomainContentBlock::Text { .. } => true,
            DomainContentBlock::Document { media_type, .. } if media_type.starts_with("text/") => true,
            DomainContentBlock::Unknown { .. } => {
                self.sends_unknown_user_parts() && target != ApiVersion::ChatCompletions
            }
            // The gateway's own stored-media placeholders reach no upstream.
            DomainContentBlock::BlobRef { .. } | DomainContentBlock::Stripped { .. } => false,
            // A reference that locates nothing has no rendering anywhere.
            DomainContentBlock::File { file_id: None, url: None, .. } => false,
            // A Gemini client's own blob goes back as it sent it.
            _ if target == ApiVersion::GoogleGemini && self.gemini_blob(block, upstream_model).is_some() => true,
            // A reference by URI, where a function response reads media at all.
            // A client's own goes back as sent; a translation's only as what such a
            // model reads, as with a blob.
            DomainContentBlock::File { url: Some(_), media_type, .. }
                if target == ApiVersion::GoogleGemini
                    && (self.sends_unknown_user_parts()
                        || (gemini_model_reads_function_response_parts(upstream_model)
                            && media_type.as_deref().is_some_and(|m| m.starts_with("image/") || m == "application/pdf"))) =>
            {
                true
            }
            // The reference a user message would send as a marker.
            DomainContentBlock::File { .. }
                if target != ApiVersion::GoogleGemini && !self.sends_unknown_user_parts() && user_media_refused(target, block) =>
            {
                false
            }
            // A blob of no image type is no image anywhere, nor one with no bytes.
            DomainContentBlock::Image { data, media_type, .. } if !media_type.starts_with("image/") || data.is_empty() => false,
            // Only a Gemini client's own function response carries a clip back
            // (no other tool result has a video channel): its bytes ride the
            // blob above, a clip by URI goes as its `fileData`.
            DomainContentBlock::Video { url: Some(_), data, .. } if data.is_empty() => {
                target == ApiVersion::GoogleGemini && self.sends_unknown_user_parts()
            }
            DomainContentBlock::Video { .. } => false,
            _ => match target {
                ApiVersion::ChatCompletions => false,
                // Anthropic reads a document's bytes as a PDF only, and an
                // image's in four types.
                ApiVersion::AnthropicMessages => {
                    !matches!(block, DomainContentBlock::Audio { .. }) && anthropic_reads_media(block)
                }
                // A document with no bytes and no URL (nested blocks) has
                // no `input_file`.
                ApiVersion::Responses => match block {
                    DomainContentBlock::Audio { .. } => false,
                    DomainContentBlock::Document { data, media_type, .. } => !data.is_empty() || media_type == "document/url",
                    _ => true,
                },
                ApiVersion::GoogleGemini => false,
            },
        }
    }

    /// A tool result as the text a target whose result is text — Chat's tool
    /// message, Gemini's `response` — is sent: its text, and on a line of its
    /// own each text document's body and a marker for each block the target
    /// does not carry. A block it carries otherwise (a Gemini blob) is
    /// the caller's.
    fn tool_result_text(&self, content: &[DomainContentBlock], target: ApiVersion, upstream_model: &str) -> String {
        let mut segments = vec![String::new()];
        for block in content {
            match block {
                DomainContentBlock::Text { text, .. } => segments.last_mut().into_iter().for_each(|s| s.push_str(text)),
                // Sent as a blob of the function response, not as its text.
                b if target == ApiVersion::GoogleGemini && self.gemini_blob(b, upstream_model).is_some() => {}
                // A document is a piece of its own.
                DomainContentBlock::Document { data, media_type, .. } if media_type.starts_with("text/") => {
                    segments.push(data.clone());
                    segments.push(String::new());
                }
                b if self.tool_result_carries(b, target, upstream_model) => {}
                b => {
                    segments.push(tool_result_marker(b));
                    segments.push(String::new());
                }
            }
        }
        segments.retain(|s| !s.is_empty());
        segments.join("\n")
    }

    /// A tool result's content for Anthropic: its blocks, each with its
    /// breakpoint, as the user-message rendering writes them, and a marker
    /// for a block it does not carry. A result of plain text and markers
    /// alone is the string form ([`Self::tool_result_text`]); an empty one is
    /// no content.
    fn anthropic_tool_result(&self, content: &[DomainContentBlock], upstream_model: &str) -> Option<ToolResultContent> {
        let mut blocks = Vec::new();
        for block in content {
            match block {
                // Anthropic refuses an empty text block (and an empty text
                // document is none): the one predicate the breakpoint count reads.
                b if b.anthropic_leaves_out(true) => {}
                DomainContentBlock::Text { text, cache_control, citations } => {
                    blocks.push(ToolResultBlock::Text {
                        text: text.clone(),
                        cache_control: cache_control.clone(),
                        extra: citations_extra(citations),
                    });
                }
                b if self.tool_result_carries(b, ApiVersion::AnthropicMessages, upstream_model) => {
                    blocks.extend(domain_to_anthropic_user_blocks(std::slice::from_ref(b)).into_iter().map(tool_result_block_of));
                }
                // The marker keeps the block's breakpoint where it stood.
                b => blocks.push(ToolResultBlock::Text { text: tool_result_marker(b), cache_control: b.marker_breakpoint(), extra: BTreeMap::new() }),
            }
        }
        if blocks.is_empty() {
            return None;
        }
        // Plain text when nothing but text rides the blocks: a breakpoint or a
        // citation keeps them blocks.
        if blocks.iter().all(|b| matches!(b, ToolResultBlock::Text { cache_control: None, extra, .. } if extra.is_empty())) {
            return Some(ToolResultContent::Text(self.tool_result_text(content, ApiVersion::AnthropicMessages, upstream_model)));
        }
        Some(ToolResultContent::Blocks(blocks))
    }

    /// A tool result's `output` for Responses: the string of a result of text
    /// alone, else its parts as the user-message rendering writes them, and a
    /// marker for a block it does not carry.
    fn responses_tool_output(&self, content: &[DomainContentBlock]) -> Value {
        if content.iter().all(|b| matches!(b, DomainContentBlock::Text { .. })) {
            return Value::String(domain_content_to_text(content));
        }
        let mut parts = Vec::new();
        for block in content {
            match block {
                DomainContentBlock::Text { text, .. } if text.is_empty() => {}
                b if self.tool_result_carries(b, ApiVersion::Responses, "") => {
                    parts.extend(domain_to_responses_input_parts(std::slice::from_ref(b)));
                }
                b => parts.push(serde_json::json!({"type": "input_text", "text": tool_result_marker(b)})),
            }
        }
        Value::Array(parts)
    }

    /// A tool result's block as a blob `(mimeType, data)` of Gemini's function
    /// response: an image's or a PDF's bytes for a model documented to read
    /// them ([`gemini_model_reads_function_response_parts`]), and on a
    /// re-render of a Gemini client's own request every blob it sent — an
    /// audio clip, a text blob (its decoded text encoded back) — whatever the
    /// model. A URL, a reference or another kind is none.
    fn gemini_blob<'b>(&self, block: &'b DomainContentBlock, upstream_model: &str) -> Option<(std::borrow::Cow<'b, str>, std::borrow::Cow<'b, str>)> {
        let own = self.sends_unknown_user_parts();
        if !own && !gemini_model_reads_function_response_parts(upstream_model) {
            return None;
        }
        match block {
            DomainContentBlock::Image { data, media_type, .. }
                if media_type.starts_with("image/") && media_type != "image/url" && !data.is_empty() =>
            {
                Some((std::borrow::Cow::Borrowed(media_type.as_str()), std::borrow::Cow::Borrowed(data.as_str())))
            }
            DomainContentBlock::Document { data, media_type, .. } if media_type == "application/pdf" && !data.is_empty() => {
                Some((std::borrow::Cow::Borrowed(media_type.as_str()), std::borrow::Cow::Borrowed(data.as_str())))
            }
            DomainContentBlock::Audio { data, format, .. } if own => {
                Some((std::borrow::Cow::Owned(audio_media_type(format)), std::borrow::Cow::Borrowed(data.as_str())))
            }
            DomainContentBlock::Video { data, media_type, .. } if own && !data.is_empty() => {
                Some((std::borrow::Cow::Borrowed(media_type.as_str()), std::borrow::Cow::Borrowed(data.as_str())))
            }
            DomainContentBlock::Document { data, media_type, .. } if own && media_type.starts_with("text/") => {
                Some((std::borrow::Cow::Borrowed(media_type.as_str()), std::borrow::Cow::Owned(gemini_text_blob_data(data))))
            }
            _ => None,
        }
    }

    /// A tool result as Gemini's function response: its text as `response`
    /// ([`gemini_response`]) and its blobs as `parts`.
    fn gemini_function_response(
        &self,
        id: &str,
        name: String,
        content: &[DomainContentBlock],
        is_error: Option<bool>,
        upstream_model: &str,
    ) -> GeminiFunctionResponseData {
        let text = self.tool_result_text(content, ApiVersion::GoogleGemini, upstream_model);
        let parts = content
            .iter()
            .filter(|b| self.tool_result_carries(b, ApiVersion::GoogleGemini, upstream_model))
            .filter_map(|b| match b {
                DomainContentBlock::Unknown { value } => Some(value.clone()),
                DomainContentBlock::Video { url: Some(uri), data, media_type, .. } if data.is_empty() => {
                    let mut file = serde_json::Map::from_iter([("fileUri".to_string(), Value::from(uri.clone()))]);
                    if !media_type.is_empty() {
                        file.insert("mimeType".to_string(), Value::from(media_type.clone()));
                    }
                    Some(serde_json::json!({ "fileData": file }))
                }
                DomainContentBlock::File { url: Some(uri), media_type, filename, .. } => {
                    let mut file = serde_json::Map::from_iter([("fileUri".to_string(), Value::from(uri.clone()))]);
                    if let Some(mime) = media_type {
                        file.insert("mimeType".to_string(), Value::from(mime.clone()));
                    }
                    if let Some(name) = filename {
                        file.insert("displayName".to_string(), Value::from(name.clone()));
                    }
                    Some(serde_json::json!({ "fileData": file }))
                }
                b => self
                    .gemini_blob(b, upstream_model)
                    .map(|(mime, data)| serde_json::json!({"inlineData": {"mimeType": mime, "data": data}})),
            })
            .collect();
        GeminiFunctionResponseData {
            id: Some(id.to_string()),
            name,
            response: gemini_response(text, is_error),
            parts,
            extra: BTreeMap::new(),
        }
    }

    /// How many of the request's prompt-cache breakpoints the walk to
    /// `target` leaves behind. Only Anthropic marks one on a block
    /// (`cache_control`), a marker in a block's place keeping it, and its walk
    /// folds an in-array system message into its system text, without the
    /// breakpoints of its blocks, and leaves out a block it cannot send
    /// ([`DomainContentBlock::anthropic_leaves_out`]); no other walk
    /// has a per-block channel (a Responses `prompt_cache_breakpoint` exists
    /// only from `gpt-5.6` on, so a translation to Responses does not write
    /// one). A re-render of the client's own request sends its breakpoints as
    /// the client wrote them.
    fn breakpoints_not_carried(&self, target: ApiVersion) -> usize {
        if self.upstream.rerenders_client_request {
            return 0;
        }
        let in_messages = self.messages.iter().map(|m| {
            let blocks: usize = m.content.iter().map(DomainContentBlock::breakpoints).sum();
            match (&m.role, target) {
                (DomainRole::System { .. }, ApiVersion::AnthropicMessages) => blocks,
                (role, ApiVersion::AnthropicMessages) => {
                    let in_tool_result = matches!(role, DomainRole::Tool { .. });
                    m.content.iter().filter(|b| b.breakpoint().is_some() && b.anthropic_leaves_out(in_tool_result)).count()
                }
                (DomainRole::Tool { cache_control, .. }, _) => blocks + usize::from(cache_control.is_some()),
                _ => blocks,
            }
        });
        if target == ApiVersion::AnthropicMessages {
            return in_messages.sum();
        }
        let in_system = match &self.system_prompt {
            Some(DomainSystemPrompt::Blocks(blocks)) => blocks.iter().filter(|b| b.cache_control.is_some()).count(),
            _ => 0,
        };
        let in_tools = self.tools.iter().flatten().filter(|t| t.cache_control.is_some() && t.declared_on(target)).count();
        in_messages.sum::<usize>() + in_system + in_tools
    }

    /// What the walk to `target`, serving `upstream_model`, has no channel for
    /// — named for the audit row's translation badge, because a dropped part
    /// of a request otherwise leaves no trace (the row renders the INBOUND
    /// request). Read on the request as the client sent it: `target_reasons`
    /// is the gate [`Self::drop_reasoning_unless`] applies before the walk,
    /// and every other entry reads the same predicate or helper its walk
    /// does. The client's own allowlist narrowing the declared tools is the
    /// client's restriction honoured, not a loss, so it is not listed.
    pub fn not_carried_to(&self, target: ApiVersion, upstream_model: &str, target_reasons: bool) -> Vec<String> {
        let mut out: Vec<String> = self
            .tools
            .iter()
            .flatten()
            .filter(|t| !t.declared_on(target))
            .map(DomainTool::undeclared_label)
            .collect();
        // An assistant turn's item of another protocol's own, which this walk
        // has no channel for — named once per type, with how many.
        out.extend(counted(
            self.messages
                .iter()
                .filter(|m| matches!(m.role, DomainRole::Assistant))
                .flat_map(|m| &m.content)
                .filter_map(|b| match b {
                    DomainContentBlock::Unknown { value }
                        if !history_item_carried(target, value) =>
                    {
                        Some(unknown_part_kind(value).to_string())
                    }
                    _ => None,
                }),
            |kind| format!("history item {kind}"),
        ));
        // An assistant turn's media the walk has no channel for — named once
        // per kind, with how many.
        out.extend(counted(
            self.messages
                .iter()
                .filter(|m| matches!(m.role, DomainRole::Assistant))
                .flat_map(|m| &m.content)
                .filter(|b| assistant_media_dropped(target, b))
                .map(|b| media_block_kind(b).to_string()),
            |kind| format!("{kind} in an assistant turn"),
        ));
        out.extend(self.thinking_not_carried(target));
        out.extend(counted(
            std::iter::repeat_n(String::new(), self.breakpoints_not_carried(target)),
            |_| "prompt cache breakpoint".to_string(),
        ));
        // Every walk but a re-render to Anthropic, which sends the message in
        // place (`AnthropicGroup::System`), folds an in-array system message
        // into the system channel as its text (`in_array_system_text`): any
        // other part of it — an Anthropic `tool_addition` / `tool_removal` —
        // is named once per kind, with how many.
        let folds_system_messages = !(target == ApiVersion::AnthropicMessages && self.upstream.rerenders_client_request);
        out.extend(counted(
            self.messages
                .iter()
                .filter(|m| folds_system_messages && matches!(m.role, DomainRole::System { .. }))
                .flat_map(|m| &m.content)
                .filter(|b| !matches!(b, DomainContentBlock::Text { .. }))
                .map(|b| media_block_kind(b).to_string()),
            |kind| format!("{kind} in a system message"),
        ));
        // Only Gemini signs a call, so every other walk leaves its signature
        // behind (`DomainContentBlock::ToolUse`).
        if target != ApiVersion::GoogleGemini {
            let signed = self
                .messages
                .iter()
                .flat_map(|m| &m.content)
                .filter(|b| matches!(b, DomainContentBlock::ToolUse { thought_signature: Some(_), .. }))
                .count();
            out.extend(counted(std::iter::repeat_n(String::new(), signed), |_| "thought signature on a tool call".to_string()));
        }
        // A tool result's block the walk sends as a marker
        // (`tool_result_carries`) — named once per kind, with how many.
        out.extend(counted(
            self.messages
                .iter()
                .filter(|m| matches!(m.role, DomainRole::Tool { .. }))
                .flat_map(|m| &m.content)
                .filter(|b| !self.tool_result_carries(b, target, upstream_model))
                .map(|b| media_block_kind(b).to_string()),
            |kind| format!("{kind} in a tool result"),
        ));
        // What a walk leaves out of a document it sends (one it does not is
        // named above): its title where the target has no place for it
        // (`document_title_carried`), or past what Anthropic takes
        // (`anthropic_document_title`), its context and citation settings
        // anywhere but Anthropic.
        out.extend(counted(
            self.messages
                .iter()
                .filter(|m| matches!(m.role, DomainRole::User | DomainRole::Tool { .. }))
                .flat_map(|m| m.content.iter().map(move |b| (m, b)))
                .filter(|(m, b)| match m.role {
                    DomainRole::Tool { .. } => self.tool_result_carries(b, target, upstream_model),
                    _ => !user_media_refused(target, b),
                })
                .flat_map(|(m, b)| {
                    let place = if matches!(m.role, DomainRole::Tool { .. }) { "in a tool result" } else { "in a user message" };
                    // A file's detail reaches only a Responses `input_file`.
                    let detail_lost = matches!(b, DomainContentBlock::File { detail: Some(_), .. } | DomainContentBlock::Document { detail: Some(_), .. })
                        && !(target == ApiVersion::Responses && responses_sends_input_file(b));
                    let mut lost: Vec<String> = Vec::new();
                    if detail_lost {
                        lost.push(format!("detail of a file {place}"));
                    }
                    // An image's detail reaches a Chat or Responses image part.
                    if matches!(b, DomainContentBlock::Image { detail: Some(_), .. })
                        && !matches!(target, ApiVersion::ChatCompletions | ApiVersion::Responses)
                    {
                        lost.push(format!("detail of an image {place}"));
                    }
                    let members = match b {
                    // A file rendered as Anthropic's document: its name as the
                    // title, cut to what Anthropic takes.
                    DomainContentBlock::File { filename: Some(name), media_type, .. }
                        if target == ApiVersion::AnthropicMessages
                            && !media_type.as_deref().is_some_and(|m| m.starts_with("image/"))
                            && anthropic_title_cut(name) =>
                    {
                        Some(vec![format!("title past 500 characters of a document {place}")])
                    }
                    DomainContentBlock::Document { data, media_type, title, context, citations, .. } => {
                        Some(
                            [
                                ("title", title.is_some() && !document_title_carried(target, data, media_type)),
                                (
                                    "title past 500 characters",
                                    target == ApiVersion::AnthropicMessages && title.as_deref().is_some_and(anthropic_title_cut),
                                ),
                                ("context", settings_lost(context.as_deref(), &None) && target != ApiVersion::AnthropicMessages),
                                ("citation settings", settings_lost(None, citations) && target != ApiVersion::AnthropicMessages),
                            ]
                            .into_iter()
                            .filter(|(_, lost)| *lost)
                            .map(move |(k, _)| format!("{k} of a document {place}"))
                            .collect::<Vec<_>>(),
                        )
                    }
                    _ => None,
                    };
                    lost.extend(members.into_iter().flatten());
                    lost
                }),
            str::to_string,
        ));
        // A user message's part of the client's own protocol that a
        // translation leaves out (`user_content`) — named once per type.
        if !self.sends_unknown_user_parts() {
            out.extend(counted(
                self.messages
                    .iter()
                    .filter(|m| matches!(m.role, DomainRole::User))
                    .flat_map(|m| &m.content)
                    .filter_map(|b| match b {
                        DomainContentBlock::Unknown { value } => Some(unknown_part_kind(value).to_string()),
                        _ => None,
                    }),
                |kind| format!("user content part {kind}"),
            ));
        }
        // A user message's media a translation sends as a marker
        // (`user_content`), or any walk as its label — named once per kind, with
        // how many.
        out.extend(counted(
            self.messages
                .iter()
                .filter(|m| matches!(m.role, DomainRole::User))
                .flat_map(|m| &m.content)
                .filter(|b| {
                    (!self.sends_unknown_user_parts() && user_media_refused(target, b))
                        || user_media_labelled(target, self.upstream.chat_dialect, b)
                })
                .map(|b| media_block_kind(b).to_string()),
            |kind| format!("{kind} in a user turn"),
        ));
        // A client tool whose parameters schema Anthropic cannot take goes
        // with the empty object schema (`anthropic_input_schema`).
        if target == ApiVersion::AnthropicMessages {
            out.extend(
                self.offered_tools(target)
                    .filter(|t| t.server_type.is_none() && !anthropic_input_schema(t.parameters.as_ref()).1)
                    .map(|t| format!("parameters schema of tool {} (not an object)", t.name)),
            );
        }
        // Gemini's function declarations have no `strict`; a `false` asks
        // for the default and loses nothing.
        if target == ApiVersion::GoogleGemini {
            out.extend(
                self.offered_tools(target)
                    .filter(|t| t.strict == Some(true))
                    .map(|t| format!("strict schema for tool {}", t.name)),
            );
        }
        // What a Gemini function declares beside its parameters (its answer's
        // schema) has no place in another protocol's function.
        if target != ApiVersion::GoogleGemini {
            out.extend(self.offered_tools(target).flat_map(|t| {
                let members = t.gemini_members().into_iter().flat_map(BTreeMap::keys);
                members.filter(|m| *m != PARAMETERS_JSON_SCHEMA).map(|m| format!("{m} of tool {}", t.name))
            }));
        }
        // The client's parameters the domain does not model reach no other
        // protocol's walk (the `gemini_*` knobs Gemini's walk restores are a
        // Gemini client's, never translated to Gemini).
        // `prompt_cache_options` reaches an OpenAI walk where the upstream
        // takes it.
        let carried = |key: &str| {
            key == "prompt_cache_options"
                && self.upstream.takes_prompt_cache_options
                && matches!(target, ApiVersion::ChatCompletions | ApiVersion::Responses)
        };
        out.extend(self.extra.iter().filter(|(k, _)| !carried(k)).flat_map(|(k, v)| extra_not_carried(k, v)));
        // History parts no walk renders, named once per kind and role — but
        // for a system message's own members where the walk sends the message
        // in place with them (a re-render to Anthropic, `AnthropicGroup::System`).
        let members_in_place: std::collections::HashSet<&str> = if target == ApiVersion::AnthropicMessages && self.upstream.rerenders_client_request {
            self.messages
                .iter()
                .filter_map(|m| match &m.role {
                    DomainRole::System { members } => Some(members.keys().map(String::as_str)),
                    _ => None,
                })
                .flatten()
                .collect()
        } else {
            std::collections::HashSet::new()
        };
        out.extend(counted(
            self.history_parts
                .iter()
                .filter(|entry| {
                    !(entry.get("role").and_then(Value::as_str) == Some("system")
                        && entry.get("kind").and_then(Value::as_str).is_some_and(|k| members_in_place.contains(k)))
                })
                .map(|entry| {
                let role = entry.get("role").and_then(Value::as_str).unwrap_or("?");
                format!(
                    "{} on {} {role} message",
                    entry.get("kind").and_then(Value::as_str).unwrap_or("untyped"),
                    crate::api::mistral::a(role),
                )
            }),
            str::to_string,
        ));
        // A clip's members beside it (its interval, its processing mode) reach
        // Gemini alone, which sends them back with it — named elsewhere as a
        // history part is, by the Gemini role of the message holding it.
        if target != ApiVersion::GoogleGemini {
            out.extend(counted(
                self.messages
                    .iter()
                    .flat_map(|m| m.content.iter().map(move |b| (m, b)))
                    .filter_map(|(m, b)| match b {
                        DomainContentBlock::Video { members, .. } => Some((if matches!(m.role, DomainRole::Assistant) { "model" } else { "user" }, members)),
                        _ => None,
                    })
                    .flat_map(|(role, members)| {
                        members
                            .iter()
                            .filter(|(_, v)| !asks_nothing(v) && !v.as_object().is_some_and(serde_json::Map::is_empty))
                            .map(move |(k, _)| format!("{k} on {} {role} message", crate::api::mistral::a(role)))
                    }),
                str::to_string,
            ));
        }
        // A Gemini client's built-in tools exist only on Gemini.
        if target != ApiVersion::GoogleGemini
            && let Some(Value::Array(builtins)) = self.extra.get("gemini_builtin_tools")
        {
            out.extend(
                builtins
                    .iter()
                    .filter_map(Value::as_object)
                    .flat_map(|m| m.keys().map(|k| format!("built-in tool {k}"))),
            );
        }
        let target_source = match target {
            ApiVersion::ChatCompletions => SourceProtocol::OpenAiChat,
            ApiVersion::Responses => SourceProtocol::OpenAiResponses,
            ApiVersion::AnthropicMessages => SourceProtocol::Anthropic,
            ApiVersion::GoogleGemini => SourceProtocol::Gemini,
        };
        // Every walk renders a choice only over tools it offers; with none
        // offered the choice is left out like any other.
        let offered = self.offers_tools(target);
        if let Some(DomainToolChoice::Function(name)) = &self.tool_choice
            && self.forces_undeclared(target)
        {
            out.push(if offered {
                format!("tool_choice {name} (forces a tool this protocol cannot declare; sent as none)")
            } else {
                format!("tool_choice {name} (forces a tool this protocol cannot declare)")
            });
        }
        if let Some(DomainToolChoice::Native { source, value }) = &self.tool_choice
            && *source != target_source
        {
            let kind = ["type", "mode"]
                .iter()
                .find_map(|k| value.get(k).and_then(Value::as_str))
                .or_else(|| value.as_str())
                .unwrap_or("unrecognised");
            let sent_as_none = offered && self.tool_choice.as_ref().is_some_and(DomainToolChoice::confines);
            out.push(if sent_as_none {
                format!("tool_choice {kind} (no counterpart here; sent as none)")
            } else {
                format!("tool_choice {kind}")
            });
        }
        // Gemini has no switch for parallel calls; Anthropic folds it into
        // the choice and both OpenAI protocols carry it as a field.
        if target == ApiVersion::GoogleGemini
            && self.parallel_tool_calls == Some(false)
            && self.offers_tools(target)
        {
            out.push("parallel_tool_calls false".to_string());
        }
        match (&self.reasoning, target) {
            (Some(ReasoningRequest::On(_)), _) if !target_reasons => {
                out.push("reasoning (the model's reasoning capability is off)".to_string());
            }
            // A model that does not reason needs no switch to stop.
            (Some(ReasoningRequest::Off), _) if !target_reasons => {}
            // Gemini's switch is unconfirmed on the live API (its current
            // thinking guide documents no budget of 0), so none is sent.
            (Some(ReasoningRequest::Off), ApiVersion::GoogleGemini) => {
                out.push("reasoning off (no confirmed switch on this protocol)".to_string());
            }
            (Some(ReasoningRequest::Off), ApiVersion::ChatCompletions | ApiVersion::Responses)
                if !self.upstream.takes_effort_none =>
            {
                out.push("reasoning off (not confirmed for this model)".to_string());
            }
            _ => {}
        }
        // The plan the walk renders: without reasoning where the gate drops it.
        let mut reasoning_sent = target_reasons;
        // Whether the effort goes on the wire: an Anthropic model thinking on
        // a manual budget is sent none, its budget sized from it.
        let mut effort_sent = true;
        if target == ApiVersion::AnthropicMessages {
            let reasoning = self.reasoning.as_ref().filter(|_| target_reasons);
            let plan = self.anthropic_reasoning_plan(upstream_model, reasoning);
            reasoning_sent &= plan.thinking.is_some() || plan.effort.is_some();
            effort_sent = plan.effort.is_some();
            out.extend(plan.dropped);
        }
        // A depth above `high` the model is not known to take goes as the
        // deepest it does (`UpstreamFacts::effort_sent`), wherever the effort
        // goes at all.
        if reasoning_sent
            && effort_sent
            && let Some(effort @ (ReasoningEffort::XHigh | ReasoningEffort::Max)) = self.reasoning_on().and_then(|r| r.effort.as_ref())
        {
            let asked = if *effort == ReasoningEffort::Max { "max" } else { "xhigh" };
            let sent = self.upstream.effort_sent(effort);
            if sent != asked {
                out.push(format!("reasoning effort {asked} (sent as {sent}: the model is not known to take it)"));
            }
        }
        out
    }

    /// The client's request to reason, when it made one — `None` both when it
    /// asked nothing and when it asked NOT to reason.
    pub fn reasoning_on(&self) -> Option<&DomainReasoning> {
        match &self.reasoning {
            Some(ReasoningRequest::On(r)) => Some(r),
            Some(ReasoningRequest::Off) | None => None,
        }
    }

    /// The `max_tokens` an Anthropic request to `upstream_model` carries (the
    /// protocol requires one): the client's output cap, or where it set none, a
    /// default. Thinking counts toward `max_tokens` — "set it high enough to
    /// leave room for both the thinking and the response text" — so a request
    /// that thinks (it asked to, or the model reasons unasked and was not, or
    /// cannot be, told to stop) is given the model's own output limit when it
    /// streams; a 4096-token default leaves a hard prompt no room to answer.
    /// One that does not stream is held to [`anthropic_non_streaming_max_tokens`]:
    /// Anthropic advises against "a large `max_tokens` value without using the
    /// streaming Messages API", since an idle connection may be dropped. One
    /// that does not think keeps the 4096 default, never above that limit.
    /// With the limit unknown the default stands either way.
    fn anthropic_max_tokens(&self, upstream_model: &str) -> u32 {
        const DEFAULT_MAX_TOKENS: u32 = 4096;
        if let Some(cap) = self.max_output_tokens {
            return cap;
        }
        let thinks = match &self.reasoning {
            Some(ReasoningRequest::On(_)) => true,
            Some(ReasoningRequest::Off) => anthropic_model_refuses_disabled(upstream_model),
            None => anthropic_model_thinks_unasked(upstream_model),
        };
        match self.upstream.output_limit {
            Some(limit) if thinks && self.stream == Some(true) => limit,
            Some(limit) if thinks => limit.min(anthropic_non_streaming_max_tokens(upstream_model)),
            Some(limit) => DEFAULT_MAX_TOKENS.min(limit),
            None => DEFAULT_MAX_TOKENS,
        }
    }

    /// The choice the walk to `target` renders: the client's, unless it forces
    /// a tool that target cannot declare (an Anthropic server tool on another
    /// protocol). A forced call to a tool the upstream is not offered is
    /// refused by every protocol, and omitting the choice would let the model
    /// call any declared function — so it is sent as "call nothing", the one
    /// rendering that widens nothing, and [`Self::not_carried_to`] says so.
    fn choice_for(&self, target: ApiVersion) -> Option<&DomainToolChoice> {
        static NO_CALL: DomainToolChoice = DomainToolChoice::None;
        let choice = self.tool_choice.as_ref()?;
        if self.forces_undeclared(target) {
            return Some(&NO_CALL);
        }
        Some(choice)
    }

    /// Whether the walk to `target` offers any tool: one it can declare that
    /// the client's allowlist keeps. A walk renders a tool choice only then,
    /// and the audit list asks the same question through here.
    fn offers_tools(&self, target: ApiVersion) -> bool {
        self.offered_tools(target).next().is_some()
    }

    /// The tools the walk to `target` declares — the one filter every walk and
    /// [`Self::not_carried_to`] read, so what the audit list says was offered
    /// is what the walk sent.
    fn offered_tools(&self, target: ApiVersion) -> impl Iterator<Item = &DomainTool> {
        self.tools.iter().flatten().filter(move |t| t.declared_on(target) && self.tool_is_allowed(t))
    }

    /// Whether `name` is a Responses custom tool the Responses walk declares —
    /// a call to it is rendered there as the custom call it was.
    fn declares_custom_on_responses(&self, name: &str) -> bool {
        self.offered_tools(ApiVersion::Responses).any(|t| {
            t.name == name
                && (t.freeform.is_some()
                    || (t.source_protocol == Some(SourceProtocol::OpenAiResponses)
                        && t.original_type.as_deref() == Some("custom")))
        })
    }

    /// Whether `name` is a freeform tool the request declares — the tool a
    /// call by that name was made to.
    fn declares_freeform(&self, name: &str) -> bool {
        self.tools.iter().flatten().any(|t| t.freeform.is_some() && t.name == name)
    }

    /// Whether the client forces a tool `target` cannot declare.
    fn forces_undeclared(&self, target: ApiVersion) -> bool {
        matches!(&self.tool_choice, Some(DomainToolChoice::Function(name))
            if self.tools.iter().flatten().any(|t| t.name == *name && !t.declared_on(target)))
    }

    /// Whether the assistant turn this request continues opens with thinking
    /// its model sealed — a `thinking` block carrying its signature, or a
    /// `redacted_thinking` one — or there is no such turn, the conversation
    /// ending on the user's own words. Anthropic's manual thinking "enforces
    /// that the final assistant turn of a thinking-enabled request begins with
    /// a thinking block"; a tool-use loop is one turn, so the turn starts at the
    /// first assistant message after the last user message that returns no
    /// tool result, both as the walk sends them.
    pub fn final_assistant_turn_is_sealed(&self) -> bool {
        // Read as the Anthropic walk sends the conversation (`anthropic_groups`):
        // tool results and the user message right after them are ONE message,
        // so that user message continues the tool-use turn; a message the walk
        // leaves empty is not sent at all.
        let groups = self.anthropic_groups();
        let opens_turn = |g: &AnthropicGroup| match g {
            AnthropicGroup::User(i) => {
                let m = &self.messages[*i];
                !m.content.iter().any(|b| matches!(b, DomainContentBlock::ToolResult { .. }))
                    && !domain_to_anthropic_user_blocks(&self.user_content(&m.content, ApiVersion::AnthropicMessages)).is_empty()
            }
            _ => false,
        };
        let turn_start = groups.iter().rposition(opens_turn).map_or(0, |i| i + 1);
        groups[turn_start..]
            .iter()
            .find_map(|g| match g {
                AnthropicGroup::Assistant(i) => {
                    // Read as the walk renders it — the same vocabulary: a
                    // translation renders only thinking Anthropic verifies; a
                    // re-render of the client's own request its thinking as
                    // sent, which the forward's conform pass settles.
                    let blocks = domain_to_anthropic_assistant_blocks(
                        &self.messages[*i].content,
                        self.upstream.rerenders_client_request,
                    );
                    blocks.first().map(|first| match first {
                        ContentBlock::Thinking { .. } => true,
                        ContentBlock::Unknown(value) => is_redacted_thinking(value),
                        _ => false,
                    })
                }
                _ => None,
            })
            .unwrap_or(true)
    }

    /// The domain's messages as the Anthropic walk groups them, one entry per
    /// message it can send: an in-array `System` message goes to the `system`
    /// field instead — except on a re-render of the client's own request,
    /// which sends it where the client put it, with its own members
    /// (`DomainRole::System::members`: a per-message effort, a `clear_at`),
    /// which the system field has no place for — and a run of `Tool` messages together with the `User`
    /// message right after it is ONE user message of `tool_result` blocks and
    /// the user's own. Read by the walk and by every rule about which turn a
    /// request continues ([`Self::final_assistant_turn_is_sealed`]), so the two
    /// cannot see different conversations.
    fn anthropic_groups(&self) -> Vec<AnthropicGroup> {
        let left_out_from = self.assistant_turns_left_out_from(ApiVersion::AnthropicMessages);
        let mut groups = Vec::new();
        let mut i = 0;
        while i < self.messages.len() {
            match &self.messages[i].role {
                DomainRole::System { .. } => {
                    if self.upstream.rerenders_client_request {
                        groups.push(AnthropicGroup::System(i));
                    }
                    i += 1;
                }
                DomainRole::User => {
                    groups.push(AnthropicGroup::User(i));
                    i += 1;
                }
                DomainRole::Assistant => {
                    if i < left_out_from {
                        groups.push(AnthropicGroup::Assistant(i));
                    }
                    i += 1;
                }
                DomainRole::Tool { .. } => {
                    let start = i;
                    while i < self.messages.len() && matches!(self.messages[i].role, DomainRole::Tool { .. }) {
                        i += 1;
                    }
                    let user = (i < self.messages.len() && matches!(self.messages[i].role, DomainRole::User)).then(|| {
                        i += 1;
                        i - 1
                    });
                    groups.push(AnthropicGroup::ToolResults { tools: start..user.unwrap_or(i), user });
                }
            }
        }
        groups
    }

    /// The choice the Anthropic walk to `upstream_model` renders: the client's
    /// ([`Self::choice_for`]), unless it forces a call and the model refuses a
    /// forced choice on every request ([`anthropic_model_refuses_forced_choice`]).
    /// There it is sent as `auto`, as the spec directs ("use `tool_choice:
    /// {type: auto}`"), over only the functions the client allowed — a forced
    /// function becomes an allowlist of that one — so the one thing widened is
    /// "must call" to "may call", which [`Self::anthropic_reasoning_plan`]
    /// names. Dropping thinking instead would not help: those models refuse
    /// the choice whether thinking is on or not, and cannot stop thinking.
    fn anthropic_choice(&self, upstream_model: &str) -> Option<DomainToolChoice> {
        let choice = self.choice_for(ApiVersion::AnthropicMessages)?;
        if !anthropic_model_refuses_forced_choice(upstream_model) {
            return Some(choice.clone());
        }
        Some(match choice {
            DomainToolChoice::Required => DomainToolChoice::Auto,
            DomainToolChoice::Function(name) => DomainToolChoice::Allowed { names: vec![name.clone()], required: false },
            DomainToolChoice::Allowed { names, required: true } => {
                DomainToolChoice::Allowed { names: names.clone(), required: false }
            }
            other => other.clone(),
        })
    }

    /// The client's forced choice, as the audit row names it, when the
    /// Anthropic walk to `upstream_model` sends it as `auto`
    /// ([`Self::anthropic_choice`]).
    fn anthropic_relaxed_choice(&self, upstream_model: &str) -> Option<String> {
        if !anthropic_model_refuses_forced_choice(upstream_model) || !self.offers_tools(ApiVersion::AnthropicMessages) {
            return None;
        }
        match self.choice_for(ApiVersion::AnthropicMessages)? {
            DomainToolChoice::Function(name) => Some(name.clone()),
            DomainToolChoice::Required | DomainToolChoice::Allowed { required: true, .. } => Some("required".to_string()),
            _ => None,
        }
    }

    /// The Anthropic `tool_choice` for `upstream_model`, with the parallel
    /// switch folded in. A choice without tools has nothing to govern.
    fn anthropic_tool_choice(&self, upstream_model: &str) -> Option<Value> {
        if !self.offers_tools(ApiVersion::AnthropicMessages) {
            return None;
        }
        DomainToolChoice::to_anthropic(self.anthropic_choice(upstream_model).as_ref(), self.parallel_tool_calls)
    }

    /// What an Anthropic request to `upstream_model` carries of `reasoning`,
    /// of the sampling knobs and of the tool choice, and what it leaves out.
    /// The walk renders from this and [`Self::not_carried_to`] lists its
    /// `dropped`, so the two cannot disagree; `reasoning` is the request's own,
    /// or `None` where the translation drops it first. Where the client asked
    /// for two things Anthropic will not take together, the one kept is:
    /// - **thinking over a forced tool choice, on the models that refuse one on
    ///   every request** (Opus 5.5, Fable 5.1, Mythos 5.1) — the choice is sent
    ///   as `auto` over what it allowed ([`Self::anthropic_choice`]): they
    ///   cannot stop thinking, and the spec's own remedy is `auto`.
    /// - **a forced tool choice over manual thinking** — `enabled` thinking
    ///   "only supports `tool_choice: {type: auto}` or `{type: none}`"; the
    ///   forced call is the contract the client's tool loop depends on, and
    ///   relaxing it would widen the client's choice. Adaptive thinking accepts
    ///   a forced choice.
    /// - **the model's own sampling over the client's** — the newest models
    ///   refuse a non-default `temperature` or `top_p` on every request
    ///   ([`anthropic_model_takes_only_default_sampling`]), and older ones beside
    ///   thinking: "`temperature` and `top_k` are incompatible with thinking,
    ///   and `top_p` is allowed at values between 0.95 and 1". The client asked
    ///   to reason, or the model reasons regardless, and a default value of
    ///   either knob carries nothing. The walk never sends `top_k`.
    fn anthropic_reasoning_plan(
        &self,
        upstream_model: &str,
        reasoning: Option<&ReasoningRequest>,
    ) -> AnthropicReasoningPlan {
        let mut plan = AnthropicReasoningPlan {
            thinking: None,
            effort: None,
            temperature: self.temperature,
            top_p: self.top_p,
            tool_choice: self.anthropic_tool_choice(upstream_model),
            dropped: Vec::new(),
        };
        if let Some(name) = self.anthropic_relaxed_choice(upstream_model) {
            plan.dropped.push(format!("tool_choice {name} (this model refuses a forced tool choice; sent as auto)"));
        }
        self.plan_anthropic_thinking(&mut plan, upstream_model, reasoning);
        if anthropic_model_takes_only_default_sampling(upstream_model) {
            if let Some(t) = plan.temperature
                && t != 1.0
            {
                plan.temperature = None;
                plan.dropped.push(format!("temperature {t} (this model accepts only the default)"));
            }
            if let Some(p) = plan.top_p
                && p != 1.0
            {
                plan.top_p = None;
                plan.dropped.push(format!("top_p {p} (this model accepts only the default)"));
            }
        } else if plan.thinking.as_ref().is_some_and(|t| t.r#type != "disabled") {
            if let Some(t) = plan.temperature
                && t != 1.0
            {
                plan.temperature = None;
                plan.dropped.push(format!("temperature {t} (refused beside thinking)"));
            }
            if let Some(p) = plan.top_p
                && !(0.95..=1.0).contains(&p)
            {
                plan.top_p = None;
                plan.dropped.push(format!("top_p {p} (beside thinking only 0.95 to 1 is accepted)"));
            }
        }
        plan
    }

    /// The thinking half of [`Self::anthropic_reasoning_plan`].
    fn plan_anthropic_thinking(
        &self,
        plan: &mut AnthropicReasoningPlan,
        upstream_model: &str,
        reasoning: Option<&ReasoningRequest>,
    ) {
        let reasoning = match reasoning {
            None => return,
            // "Do not reason" is `disabled` wherever the model takes it; the
            // models that cannot stop refuse it with a 400, so they are sent
            // nothing and the row names what they could not honour.
            Some(ReasoningRequest::Off) => {
                if anthropic_model_refuses_disabled(upstream_model) {
                    plan.dropped.push("reasoning off (this model always reasons)".into());
                } else {
                    plan.thinking = Some(ThinkingConfig {
                        r#type: "disabled".to_string(),
                        budget_tokens: None,
                        display: None,
                        extra: BTreeMap::new(),
                    });
                }
                return;
            }
            Some(ReasoningRequest::On(reasoning)) => reasoning,
        };
        let (Some(thinking), effort) =
            anthropic_thinking(upstream_model, reasoning, self.anthropic_max_tokens(upstream_model), &self.upstream)
        else {
            plan.dropped.push("reasoning (max_tokens leaves no room for a thinking budget)".into());
            return;
        };
        let forced = plan
            .tool_choice
            .as_ref()
            .and_then(|c| c.get("type"))
            .and_then(Value::as_str)
            .is_some_and(|t| matches!(t, "any" | "tool"));
        if thinking.r#type == "enabled" && forced {
            plan.dropped.push("reasoning (a thinking budget refuses a forced tool choice)".into());
            return;
        }
        // Manual thinking "enforces that the final assistant turn … begins with
        // a thinking block": a request continuing a turn that opens with none
        // its model sealed — a tool loop run through a translation, whose
        // client never held Anthropic's signed thinking — is refused with it.
        if thinking.r#type == "enabled" && !self.final_assistant_turn_is_sealed() {
            plan.dropped.push(UNSEALED_TURN_REASONING.into());
            return;
        }
        plan.thinking = Some(thinking);
        plan.effort = effort;
    }

    pub fn from_anthropic(req: &MessagesRequest) -> Self {
        Self::anthropic_from(req, 0)
    }

    /// [`from_anthropic`](Self::from_anthropic) over the conversation items
    /// from `from` on.
    fn anthropic_from(req: &MessagesRequest, from: usize) -> Self {
        let system_prompt = req.system.as_ref().map(|s| match s {
            // Plain-string system: lift any leading telemetry lines so the
            // same stripping logic applies whether the client chose the
            // array-of-blocks or plain-string form. If something was lifted,
            // promote to a single-block `Blocks` variant so `client_metadata`
            // has somewhere to live. Otherwise keep as `Text` for fidelity.
            SystemPrompt::Text(t) => {
                let (text, client_metadata) = lift_leading_telemetry(
                    t,
                    ANTHROPIC_RECOGNIZERS,
                    SourceProtocol::Anthropic,
                );
                if client_metadata.is_empty() {
                    DomainSystemPrompt::Text(text)
                } else {
                    DomainSystemPrompt::Blocks(vec![DomainSystemBlock {
                        text,
                        cache_control: None,
                        client_metadata,
                        citations: Vec::new(),
                    }])
                }
            }
            SystemPrompt::Blocks(blocks) => DomainSystemPrompt::Blocks(
                blocks
                    .iter()
                    .map(|b| {
                        let (text, client_metadata) = lift_leading_telemetry(
                            &b.text,
                            ANTHROPIC_RECOGNIZERS,
                            SourceProtocol::Anthropic,
                        );
                        DomainSystemBlock {
                            text,
                            cache_control: b.cache_control.clone(),
                            client_metadata,
                            citations: block_citations(&b.extra),
                        }
                    })
                    .collect(),
            ),
        });

        let messages = anthropic_conversation(tail(&req.messages, from));
        let history_parts = anthropic_system_parts(req.system.as_ref())
            .into_iter()
            .chain(tail(&req.messages, from).iter().flat_map(anthropic_history_parts))
            .collect();

        let tools = req.tools.as_ref().map(|tools| {
            tools
                .iter()
                .map(|t| DomainTool {
                    // A toolset, declared without a name, is called by its type.
                    name: t.label().to_string(),
                    description: t.description.clone(),
                    parameters: t.input_schema.clone(),
                    cache_control: t.cache_control.clone(),
                    server_type: t.server_type().map(String::from),
                    original_type: None,
                    original_extra: None,
                    source_protocol: Some(SourceProtocol::Anthropic),
                    freeform: None,
                    strict: t.extra.get("strict").and_then(Value::as_bool),
                })
                .collect()
        });

        // Anthropic's reasoning controls: `thinking` — `enabled` with a
        // `budget_tokens`, or `adaptive` (the model decides whether and how
        // much to think) — and `output_config.effort` (`low | medium | high |
        // xhigh | max`), which sets the depth of adaptive thinking. An explicit
        // effort outranks one inferred from a budget.
        let effort_param = req
            .extra
            .get("output_config")
            .and_then(|o| o.get("effort"))
            .and_then(Value::as_str)
            .map(effort_from_str);
        let reasoning = match req.thinking.as_ref() {
            Some(t) => {
                let show = match t.display.as_deref() {
                    Some("summarized") => Some(true),
                    Some("omitted") => Some(false),
                    _ => None,
                };
                match t.r#type.as_str() {
                    "enabled" => Some(ReasoningRequest::On(DomainReasoning {
                        effort: Some(
                            effort_param
                                .clone()
                                .unwrap_or_else(|| budget_to_effort(t.budget_tokens.unwrap_or(10000))),
                        ),
                        budget_tokens: t.budget_tokens,
                        show,
                    })),
                    // Unstated, adaptive depth is the model's own default —
                    // stated to no target, whose own default then applies.
                    "adaptive" => Some(ReasoningRequest::On(DomainReasoning {
                        effort: effort_param.clone(),
                        budget_tokens: None,
                        show,
                    })),
                    "disabled" => Some(ReasoningRequest::Off),
                    _ => None,
                }
            }
            // Effort alone: on the Claude models that think by default it is
            // the depth of that thinking — the request to reason at that level.
            None => effort_param
                .map(|effort| ReasoningRequest::On(DomainReasoning { effort: Some(effort), budget_tokens: None, show: None })),
        };

        let (tool_choice, parallel_tool_calls) = match req.tool_choice.as_ref().map(DomainToolChoice::from_anthropic) {
            Some((choice, parallel)) => (Some(choice), parallel),
            None => (None, None),
        };

        DomainRequest {
            model: req.model.clone(),
            system_prompt,
            messages,
            tools,
            tool_choice,
            parallel_tool_calls,
            stream: req.stream,
            max_output_tokens: Some(req.max_tokens),
            temperature: req.temperature,
            top_p: req.top_p,
            reasoning,
            upstream: UpstreamFacts::default(),
            history_parts,
            stop_sequences: req.stop_sequences.clone(),
            response_format: None, // Anthropic has no response_format equivalent
            metadata: req.metadata.clone(),
            store: None,
            extra: {
                // `top_k` is typed here but unmodelled in the domain, and a
                // passthrough forward re-serializes this struct — see
                // `push_wire_param`.
                let mut extra = req.extra.clone();
                push_wire_param(&mut extra, "anthropic_top_k", req.top_k);
                // `thinking` IS domain-modelled, but only as a depth: `display`
                // (whether the answer carries thinking text at all) and any
                // member the API adds are not, and a passthrough forwards them.
                push_wire_param(
                    &mut extra,
                    "anthropic_thinking",
                    req.thinking.as_ref().and_then(|t| serde_json::to_value(t).ok()),
                );
                extra
            },
        }
    }

    // ── from_chat_completions ──

    pub fn from_chat_completions(req: &ChatCompletionsRequest) -> Self {
        Self::chat_completions_over(req, &req.messages)
    }

    /// [`from_chat_completions`](Self::from_chat_completions) over the
    /// conversation items `items`.
    fn chat_completions_over(req: &ChatCompletionsRequest, items: &[Message]) -> Self {
        // Chat Completions has a single channel (the messages array). Leading
        // `system`/`developer` messages are the request's system prompt and
        // are concatenated into `system_prompt`; a `system`/`developer`
        // message that appears *after* conversational content is in-array
        // system content and is preserved as a `DomainRole::System` message
        // at its position. `developer` is OpenAI's renamed system channel.
        let ChatConversation { system_prompt_parts, messages } = chat_conversation(items);
        let history_parts = items.iter().flat_map(chat_history_parts).collect();

        let tools = req.tools.as_ref().map(|tools| {
            tools
                .iter()
                .filter_map(|t| {
                    let tool = |name: &str, description: Option<&str>, parameters, freeform, strict| DomainTool {
                        name: name.to_string(),
                        description: description.map(String::from),
                        parameters,
                        cache_control: None,
                        server_type: None,
                        original_type: None,
                        original_extra: None,
                        source_protocol: Some(SourceProtocol::OpenAiChat),
                        freeform,
                        strict,
                    };
                    if let Some(func) = &t.function {
                        return Some(tool(&func.name, func.description.as_deref(), func.parameters.clone(), None, func.strict));
                    }
                    // A custom (freeform) tool nests its definition under `custom`.
                    let custom = t.extra.get("custom").filter(|_| t.r#type == "custom")?;
                    Some(tool(
                        custom.get("name").and_then(Value::as_str)?,
                        custom.get("description").and_then(Value::as_str),
                        None,
                        Some(FreeformTool { format: custom.get("format").cloned() }),
                        None,
                    ))
                })
                .collect()
        });

        // Chat's reasoning control is `reasoning_effort` (`none | minimal | low
        // | medium | high | xhigh | max`); `max_completion_tokens` is the
        // OUTPUT cap — "an upper bound for the number of tokens that can be
        // generated for a completion, including visible output tokens and
        // reasoning tokens" — and says nothing about whether to reason.
        let reasoning = req.extra.get("reasoning_effort").and_then(Value::as_str).map(|effort| match effort_level(effort) {
            Some(effort) => ReasoningRequest::On(DomainReasoning { effort: Some(effort), budget_tokens: None, show: None }),
            None => ReasoningRequest::Off,
        });

        let response_format = req.response_format.as_ref().map(|rf| {
            serde_json::json!({
                "type": rf.r#type,
                "json_schema": rf.json_schema,
            })
        });

        let system_prompt = if system_prompt_parts.is_empty() {
            None
        } else {
            Some(DomainSystemPrompt::Text(system_prompt_parts.join("\n\n")))
        };

        // Answer-affecting knobs Chat Completions types but the domain does not
        // model. `extra` only captures *unknown* fields, so without this they
        // would be invisible to every consumer of the domain view — a
        // translation would drop `seed` / `n` / `logit_bias` without naming
        // them. A passthrough forward re-serializes this struct, so the
        // upstream really does act on them.
        let mut extra = req.extra.clone();
        push_wire_param(&mut extra, "openai_frequency_penalty", req.frequency_penalty);
        push_wire_param(&mut extra, "openai_presence_penalty", req.presence_penalty);
        push_wire_param(&mut extra, "openai_seed", req.seed);
        push_wire_param(&mut extra, "openai_n", req.n);
        push_wire_param(&mut extra, "openai_logit_bias", req.logit_bias.clone());
        push_wire_param(&mut extra, "openai_logprobs", req.logprobs);
        push_wire_param(&mut extra, "openai_top_logprobs", req.top_logprobs);
        push_wire_param(&mut extra, "openai_service_tier", req.service_tier.clone());
        // The domain keeps ONE output cap (`max_completion_tokens` over
        // `max_tokens`), but a passthrough forwards the spellings as sent and a
        // server reading only `max_tokens` answers them differently. Mark only
        // what that one cap cannot say — `max_completion_tokens` was used, and
        // the `max_tokens` beside it — so a plain `max_tokens` reads exactly
        // like the same cap from another protocol.
        push_wire_param(&mut extra, "openai_max_completion_tokens", req.max_completion_tokens);
        push_wire_param(
            &mut extra,
            "openai_max_tokens",
            req.max_completion_tokens.and(req.max_tokens),
        );

        DomainRequest {
            model: req.model.clone(),
            system_prompt,
            messages,
            tools,
            tool_choice: req.tool_choice.as_ref().map(DomainToolChoice::from_chat),
            parallel_tool_calls: req.parallel_tool_calls,
            stream: req.stream,
            // `max_completion_tokens` supersedes the deprecated `max_tokens`.
            max_output_tokens: req.max_completion_tokens.or(req.max_tokens),
            temperature: req.temperature,
            top_p: req.top_p,
            reasoning,
            upstream: UpstreamFacts::default(),
            history_parts,
            stop_sequences: req.stop.as_ref().map(|s| match s {
                StopCondition::Single(s) => vec![s.clone()],
                StopCondition::Multiple(v) => v.clone(),
            }),
            response_format,
            metadata: req.metadata.clone(),
            store: req.store,
            extra,
        }
    }

    // ── from_responses ──

    pub fn from_responses(req: &ResponsesRequest) -> Self {
        Self::responses_from(req, 0)
    }

    /// [`from_responses`](Self::from_responses) over the conversation items
    /// from `from` on.
    fn responses_from(req: &ResponsesRequest, from: usize) -> Self {
        let system_prompt = req
            .instructions
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(|s| DomainSystemPrompt::Text(s.clone()));

        let mut messages = responses_conversation(&req.input, from);
        let mut history_parts = Vec::new();
        settle_responses_breakpoints(
            &req.input,
            from,
            req.extra.get("prompt_cache_options").and_then(|o| o.get("ttl")).and_then(Value::as_str),
            &mut messages,
            &mut history_parts,
        );
        // An `output_text`'s annotations ride its text for the console, and no
        // walk sends them on: a translation names them, as a Chat message's.
        history_parts.extend(
            messages
                .iter()
                .filter(|m| matches!(m.role, DomainRole::Assistant))
                .flat_map(|m| &m.content)
                .filter(|b| matches!(b, DomainContentBlock::Text { citations, .. } if !citations.is_empty()))
                .map(|_| history_entry("assistant", "annotations")),
        );

        let tools = req.tools.as_ref().map(|tools| {
            tools
                .iter()
                .map(|t| {
                    let is_function = t.r#type == "function";
                    if let Some(func) = &t.function {
                        DomainTool {
                            name: func.name.clone(),
                            description: func.description.clone(),
                            parameters: func.parameters.clone(),
                            cache_control: None,
                            server_type: None,
                            original_type: None,
                            original_extra: None,
                            source_protocol: Some(SourceProtocol::OpenAiResponses),
                            freeform: None,
                            strict: func.strict,
                        }
                    } else {
                        DomainTool {
                            name: t
                                .extra
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            description: t
                                .extra
                                .get("description")
                                .and_then(|v| v.as_str())
                                .map(String::from),
                            parameters: t.extra.get("parameters").cloned(),
                            cache_control: None,
                            server_type: None,
                            // Preserve non-function tool type and extra for passthrough
                            original_type: if is_function {
                                None
                            } else {
                                Some(t.r#type.clone())
                            },
                            original_extra: if is_function {
                                None
                            } else {
                                Some(t.extra.clone())
                            },
                            source_protocol: Some(SourceProtocol::OpenAiResponses),
                            freeform: None,
                            // A function declares it flat, beside `name`.
                            strict: t.extra.get("strict").and_then(Value::as_bool).filter(|_| is_function),
                        }
                    }
                })
                .collect()
        });

        // `reasoning.effort` (`none` asks for no reasoning) and `summary`
        // (`auto | concise | detailed`, or the deprecated `generate_summary`),
        // which asks to see it. A summary with no effort asks to reason at the
        // model's own depth and to be shown it; the protocol has no spelling
        // for "hide it", so an absent summary states nothing.
        let reasoning = req.reasoning.as_ref().and_then(|r| {
            let show = ["summary", "generate_summary"]
                .iter()
                .find_map(|k| r.get(*k).and_then(Value::as_str))
                .filter(|s| *s != "none")
                .map(|_| true);
            match r.get("effort").and_then(Value::as_str).map(effort_level) {
                Some(None) => Some(ReasoningRequest::Off),
                Some(Some(effort)) => {
                    Some(ReasoningRequest::On(DomainReasoning { effort: Some(effort), budget_tokens: None, show }))
                }
                None => show.map(|show| {
                    ReasoningRequest::On(DomainReasoning { effort: None, budget_tokens: None, show: Some(show) })
                }),
            }
        });

        // Responses API: text.format → response_format
        let response_format = req
            .extra
            .get("text")
            .and_then(|t| t.get("format"))
            .cloned();

        DomainRequest {
            model: req.model.clone(),
            system_prompt,
            messages,
            tools,
            tool_choice: req.tool_choice.as_ref().map(DomainToolChoice::from_responses),
            parallel_tool_calls: req.parallel_tool_calls,
            stream: req.stream,
            max_output_tokens: req.max_output_tokens,
            temperature: req.temperature,
            top_p: req.top_p,
            reasoning,
            upstream: UpstreamFacts::default(),
            history_parts,
            stop_sequences: None,
            response_format,
            metadata: req.metadata.clone(),
            store: req.store,
            extra: {
                // `previous_response_id` is the sharpest case of all: it names
                // server-side conversation state, so two requests with byte-identical
                // visible input but different ids are asking different questions.
                // Unmodelled in the domain and forwarded verbatim on a passthrough
                // route — see `push_wire_param`.
                let mut extra = req.extra.clone();
                push_wire_param(
                    &mut extra,
                    "responses_previous_response_id",
                    req.previous_response_id.clone(),
                );
                push_wire_param(&mut extra, "responses_truncation", req.truncation.clone());
                // `reasoning` IS domain-modelled, but lossily: `DomainReasoning`
                // keeps a three-variant effort (`effort_level` folds `minimal`
                // into `Low` and everything above `medium` into `High`), and
                // `summary` — which governs whether reasoning summaries appear
                // in the output at all — is dropped.
                // Carry the raw value so the identity distinguishes what the
                // enum cannot.
                push_wire_param(&mut extra, "responses_reasoning", req.reasoning.clone());
                extra
            },
        }
    }

    // ── to_chat_completions ──

    /// The text of every in-array [`DomainRole::System`] message, in order,
    /// empty ones skipped.
    ///
    /// Every target has exactly one system channel, so all four `to_*` walks
    /// fold this into it rather than emitting the messages at their position.
    /// One definition, four consumers: a rule that lived in each walk separately
    /// could be fixed in three of them and missed in the fourth, which is how
    /// the Chat Completions and Responses walks came to disagree with the
    /// Anthropic and Gemini ones in the first place.
    fn in_array_system_text(&self) -> Vec<String> {
        self.messages
            .iter()
            .filter(|m| matches!(m.role, DomainRole::System { .. }))
            .map(|m| domain_content_to_text(&m.content))
            .filter(|t| !t.is_empty())
            .collect()
    }

    /// The whole system channel for a target that carries it as one flat
    /// string: the request's system prompt, then every in-array system message,
    /// joined by a blank line. Empty when there is no system-class content.
    ///
    /// **Position is collapsed to the front; text is never dropped.** A
    /// `system` message that travelled at its own position is rejected outright
    /// by the strict Jinja chat templates a vLLM-served model renders — Qwen's
    /// raises `System message must be at the beginning.` for any system message
    /// following conversational content — and while OpenAI's schema permits one
    /// at any index it defines instruction semantics only for the front. The
    /// Anthropic and Gemini walks fold structurally instead (preserving
    /// `cache_control` on the blocks), so they take
    /// [`Self::in_array_system_text`] directly rather than this.
    fn render_system_channel(&self, target: ConversionTarget) -> String {
        let mut parts = Vec::new();
        if let Some(sp) = &self.system_prompt {
            let text = match sp {
                DomainSystemPrompt::Text(t) => t.clone(),
                DomainSystemPrompt::Blocks(blocks) => blocks
                    .iter()
                    .map(|b| render_system_block(b, target).0)
                    .collect::<Vec<_>>()
                    .join("\n\n"),
            };
            if !text.is_empty() {
                parts.push(text);
            }
        }
        parts.extend(self.in_array_system_text());
        parts.join("\n\n")
    }

    /// Render for a compatible Chat Completions server. See
    /// [`Self::to_chat_completions_for`].
    pub fn to_chat_completions(&self) -> ChatCompletionsRequest {
        self.to_chat_completions_for(ChatCapField::MaxTokens)
    }

    /// Render for a Chat Completions upstream reading its output cap as
    /// `cap_field`.
    pub fn to_chat_completions_for(&self, cap_field: ChatCapField) -> ChatCompletionsRequest {
        let mut messages = Vec::new();

        // The single leading system message carries the whole system channel —
        // the system prompt plus any in-array system content folded in.
        let system_text = self.render_system_channel(ConversionTarget::OpenAiChat);
        if !system_text.is_empty() {
            messages.push(Message {
                role: "system".to_string(),
                content: Some(MessageContent::Text(system_text)),
                name: None,
                tool_calls: None,
                tool_call_id: None,
                extra: BTreeMap::new(),
            });
        }

        let left_out_from = self.assistant_turns_left_out_from(ApiVersion::ChatCompletions);
        for (i, msg) in self.messages.iter().enumerate() {
            match &msg.role {
                DomainRole::User => {
                    // vLLM/Mistral chat templates reject "user" directly after "tool"
                    // (expect tool → assistant). Merge user text into the last tool
                    // message rather than emitting a separate "user" message.
                    //
                    // ONLY text may merge. A Chat Completions `tool` message carries
                    // text, so an image, audio or unknown block has nowhere to go
                    // inside one — flattening the turn through
                    // `domain_content_to_text` would drop it with no marker. A user
                    // turn carrying non-text content is therefore emitted whole: a
                    // template that then rejects tool → user fails loudly and is
                    // recoverable, whereas a silently missing screenshot is a wrong
                    // answer nobody can see.
                    // A part rendered as a marker is not the user's text: a turn
                    // holding one is emitted whole, never folded into a tool's
                    // output.
                    let content = self.user_content(&msg.content, ApiVersion::ChatCompletions);
                    let mergeable = msg
                        .content
                        .iter()
                        .all(|b| matches!(b, DomainContentBlock::Text { .. }));
                    let last_is_tool =
                        mergeable && messages.last().is_some_and(|m| m.role == "tool");
                    if last_is_tool {
                        let user_text = domain_content_to_text(&content);
                        if !user_text.is_empty()
                            && let Some(last) = messages.last_mut()
                                && let Some(MessageContent::Text(existing)) = &mut last.content {
                                    existing.push_str("\n\n");
                                    existing.push_str(&user_text);
                                }
                    } else if let Some(c) = domain_to_chat_content(&content, self.upstream.chat_dialect) {
                        messages.push(Message {
                            role: "user".to_string(),
                            content: Some(c),
                            name: None,
                            tool_calls: None,
                            tool_call_id: None,
                            extra: BTreeMap::new(),
                        });
                    }
                }
                DomainRole::System { .. } => {
                    // Already folded into the leading system message by
                    // `render_system_channel` — emitting it here as well would
                    // both duplicate the text and put a `system` message past
                    // the leading run, which a strict chat template rejects.
                }
                DomainRole::Assistant if i >= left_out_from => {}
                DomainRole::Assistant => {
                    let mut text_parts = Vec::new();
                    let mut tool_calls = Vec::new();
                    let mut after_document = false;
                    for block in &msg.content {
                        match block {
                            // Media this wire has no channel for is a marker, set
                            // apart like a text file.
                            b if assistant_media_dropped(ApiVersion::ChatCompletions, b) => {
                                if text_parts.iter().any(|p: &String| !p.is_empty()) {
                                    text_parts.push("\n".to_string());
                                }
                                text_parts.push(assistant_media_marker(b));
                                after_document = true;
                            }
                            DomainContentBlock::Text { text, .. } => {
                                if !text.is_empty() && std::mem::take(&mut after_document) {
                                    text_parts.push("\n".to_string());
                                }
                                text_parts.push(text.clone());
                            }
                            // A text file in the turn is its text, set apart from
                            // the text beside it (this walk joins parts with
                            // nothing between them).
                            DomainContentBlock::Document { data, media_type, .. }
                                if media_type.starts_with("text/") && !data.is_empty() =>
                            {
                                if text_parts.iter().any(|p: &String| !p.is_empty()) {
                                    text_parts.push("\n".to_string());
                                }
                                text_parts.push(data.clone());
                                after_document = true;
                            }
                            DomainContentBlock::ToolUse {
                                id, name, input, input_raw, ..
                            } => {
                                // A call to a freeform tool this walk declares is
                                // the custom call it was.
                                if let Some(text) = self
                                    .declares_freeform(name)
                                    .then(|| freeform_call_text(input))
                                    .flatten()
                                {
                                    tool_calls.push(ToolCall {
                                        id: id.clone(),
                                        r#type: "custom".to_string(),
                                        function: None,
                                        custom: Some(CustomToolCall { name: name.clone(), input: text.to_string() }),
                                    });
                                    continue;
                                }
                                let arguments = input_raw.clone().unwrap_or_else(|| {
                                    serde_json::to_string(input).unwrap_or_default()
                                });
                                tool_calls.push(ToolCall::function(id.clone(), name.clone(), arguments));
                            }
                            // Thinking has no Chat Completions representation
                            // ([`DomainRequest::thinking_not_carried`]), nor has
                            // another protocol's item ([`history_item_carried`]).
                            _ => {}
                        }
                    }
                    let content = if text_parts.is_empty() {
                        None
                    } else {
                        Some(MessageContent::Text(text_parts.join("")))
                    };
                    let tcs = if tool_calls.is_empty() {
                        None
                    } else {
                        Some(tool_calls)
                    };
                    // Skip empty assistant messages (vLLM/OpenAI rejects them)
                    if content.is_some() || tcs.is_some() {
                        messages.push(Message {
                            role: "assistant".to_string(),
                            content,
                            name: None,
                            tool_calls: tcs,
                            tool_call_id: None,
                            extra: BTreeMap::new(),
                        });
                    }
                }
                DomainRole::Tool { tool_call_id, .. } => {
                    let text = self.tool_result_text(&msg.content, ApiVersion::ChatCompletions, "");
                    messages.push(Message {
                        role: "tool".to_string(),
                        content: Some(MessageContent::Text(text)),
                        name: None,
                        tool_calls: None,
                        tool_call_id: Some(tool_call_id.clone()),
                        extra: BTreeMap::new(),
                    });
                }
            }
        }

        // Repair: vLLM/Mistral require every assistant tool_call to have a matching
        // tool response and vice versa.  After context compaction Claude Code may
        // send conversations where tool_calls lost their tool_results.
        repair_tool_call_pairing(&mut messages);

        // Tools — filter server-defined, and narrow to an allowlist (Chat's
        // targets read that more widely than `allowed_tools`).
        let tools = self.tools.as_ref().and_then(|_| {
            let filtered: Vec<Tool> = self
                .offered_tools(ApiVersion::ChatCompletions)
                .map(|t| match &t.freeform {
                    // A custom tool nests its definition under `custom`.
                    Some(freeform) => {
                        let mut custom = serde_json::Map::new();
                        custom.insert("name".into(), Value::from(t.name.clone()));
                        if let Some(d) = &t.description {
                            custom.insert("description".into(), Value::from(d.clone()));
                        }
                        if let Some(format) = &freeform.format {
                            custom.insert("format".into(), format.clone());
                        }
                        Tool {
                            r#type: "custom".to_string(),
                            function: None,
                            extra: BTreeMap::from([("custom".to_string(), Value::Object(custom))]),
                        }
                    }
                    None => Tool {
                        r#type: "function".to_string(),
                        function: Some(FunctionDef {
                            name: t.name.clone(),
                            description: t.description.clone(),
                            parameters: t.parameters.clone(),
                            strict: t.strict,
                        }),
                        extra: BTreeMap::new(),
                    },
                })
                .collect();
            if filtered.is_empty() {
                None
            } else {
                Some(filtered)
            }
        });

        let tool_choice = if tools.is_some() {
            match self.choice_for(ApiVersion::ChatCompletions) {
                // A forced custom tool is forced in the custom form (an
                // allowlist naming it alone settles to `Function`).
                Some(DomainToolChoice::Function(name)) if self.declares_freeform(name) => {
                    Some(serde_json::json!({"type": "custom", "custom": {"name": name}}))
                }
                choice => choice.and_then(DomainToolChoice::to_chat),
            }
        } else {
            None
        };
        let parallel_tool_calls = tools.as_ref().and(self.parallel_tool_calls);

        // Reasoning rides `reasoning_effort`. It must never ride
        // `max_completion_tokens`: that is the WHOLE completion's cap
        // (reasoning plus visible output), and servers honour it over
        // `max_tokens` — a thinking budget there truncates the answer to the
        // budget. The cap itself goes in the spelling the upstream reads
        // (`ChatCapField`).
        let mut extra = BTreeMap::new();
        match &self.reasoning {
            Some(ReasoningRequest::On(r)) => {
                if let Some(effort) = &r.effort {
                    extra.insert("reasoning_effort".to_string(), Value::from(self.upstream.effort_sent(effort)));
                }
            }
            // `none` only where the upstream is known to take it: OpenAI
            // documents it per model, and o3 or GPT-5 refuse it with a 400.
            Some(ReasoningRequest::Off) if self.upstream.takes_effort_none => {
                extra.insert("reasoning_effort".to_string(), Value::from("none"));
            }
            Some(ReasoningRequest::Off) => {}
            None => {}
        }
        if self.upstream.takes_prompt_cache_options
            && let Some(options) = self.extra.get("prompt_cache_options")
        {
            extra.insert("prompt_cache_options".to_string(), options.clone());
        }
        let (max_tokens, max_completion_tokens) = match cap_field {
            ChatCapField::MaxTokens => (self.max_output_tokens, None),
            ChatCapField::MaxCompletionTokens => (None, self.max_output_tokens),
        };

        ChatCompletionsRequest {
            model: self.model.clone(),
            messages,
            stream: self.stream,
            tools,
            max_tokens,
            temperature: self.temperature,
            top_p: self.top_p,
            frequency_penalty: None,
            presence_penalty: None,
            stop: self.stop_sequences.as_ref().map(|s| {
                if s.len() == 1 {
                    StopCondition::Single(s[0].clone())
                } else {
                    StopCondition::Multiple(s.clone())
                }
            }),
            response_format: self.response_format.as_ref().and_then(|rf| {
                let rf_type = rf.get("type")?.as_str()?;
                Some(ResponseFormat {
                    r#type: rf_type.to_string(),
                    json_schema: rf.get("json_schema").cloned().filter(|v| !v.is_null()),
                })
            }),
            user: None,
            stream_options: None,
            max_completion_tokens,
            tool_choice,
            parallel_tool_calls,
            seed: None,
            logprobs: None,
            top_logprobs: None,
            n: None,
            logit_bias: None,
            service_tier: None,
            store: self.store,
            metadata: self.metadata.clone(),
            extra,
        }
    }

    // ── to_responses ──

    pub fn to_responses(&self) -> ResponsesRequest {
        // `instructions` is the Responses system channel and carries the whole
        // of it — system prompt plus any in-array system content — so `input`
        // never carries a `system`/`developer` item. A request whose only
        // content was system-class therefore yields an empty `input` alongside
        // populated instructions, the same shape an instructions-only request
        // already had.
        let instructions = Some(self.render_system_channel(ConversionTarget::OpenAiResponses))
            .filter(|s| !s.is_empty());

        // Use Raw input format with structured function_call/function_call_output items.
        // This preserves tool call history as structured data (not lossy text), which is
        // critical for models to correctly invoke tools in multi-turn conversations.
        let mut items: Vec<Value> = Vec::new();
        // The call ids rendered as custom calls: their answers are custom
        // outputs.
        let mut custom_calls: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let left_out_from = self.assistant_turns_left_out_from(ApiVersion::Responses);
        for (i, m) in self.messages.iter().enumerate() {
            match &m.role {
                DomainRole::User => {
                    // The Responses input union is `input_text` / `input_image` /
                    // `input_file` — NOT the Chat Completions `text` / `image_url`
                    // shapes, `input_image.image_url` is a plain string where Chat
                    // nests an object, and there is no audio member at all. So
                    // every non-text turn goes through the native builder; only a
                    // wholly textual one may take the plain-string form the spec
                    // also accepts.
                    let content = self.user_content(&m.content, ApiVersion::Responses);
                    let text_only = content
                        .iter()
                        .all(|b| matches!(b, DomainContentBlock::Text { .. }));
                    let content_val = if !text_only {
                        let parts = domain_to_responses_input_parts(&content);
                        serde_json::to_value(&parts).unwrap_or(Value::Array(Vec::new()))
                    } else {
                        Value::String(domain_content_to_text(&content))
                    };
                    items.push(serde_json::json!({
                        "type": "message",
                        "role": "user",
                        "content": content_val
                    }));
                }
                DomainRole::System { .. } => {
                    // Already folded into `instructions` by
                    // `render_system_channel`; see the comment there.
                }
                DomainRole::Assistant if i >= left_out_from => {}
                DomainRole::Assistant => {
                    // Emit text blocks as an assistant message, tool_use blocks as
                    // separate function_call items (per Responses API spec).
                    let mut text_parts = Vec::new();
                    for block in &m.content {
                        match block {
                            // Media an output message has no channel for is a marker.
                            b if assistant_media_dropped(ApiVersion::Responses, b) => {
                                text_parts.push(assistant_media_marker(b));
                            }
                            DomainContentBlock::Text { text, .. } if !text.is_empty() => {
                                text_parts.push(text.clone());
                            }
                            // A text file in the turn is its text.
                            DomainContentBlock::Document { data, media_type, .. }
                                if media_type.starts_with("text/") && !data.is_empty() =>
                            {
                                text_parts.push(data.clone());
                            }
                            DomainContentBlock::ToolUse { id, name, input, input_raw, .. } => {
                                // Flush accumulated text as assistant message first
                                if !text_parts.is_empty() {
                                    items.push(serde_json::json!({
                                        "type": "message",
                                        "role": "assistant",
                                        "content": text_parts.join("\n")
                                    }));
                                    text_parts.clear();
                                }
                                let call_id = id.as_str();
                                // A call to a custom tool this walk declares is
                                // the custom call it was.
                                if let Some(text) = self
                                    .declares_custom_on_responses(name)
                                    .then(|| freeform_call_text(input))
                                    .flatten()
                                {
                                    custom_calls.insert(call_id);
                                    items.push(serde_json::json!({
                                        "type": "custom_tool_call",
                                        "call_id": call_id,
                                        "name": name,
                                        "input": text
                                    }));
                                    continue;
                                }
                                let args = input_raw.clone().unwrap_or_else(|| {
                                    serde_json::to_string(input).unwrap_or_default()
                                });
                                items.push(serde_json::json!({
                                    "type": "function_call",
                                    "call_id": call_id,
                                    "name": name,
                                    "arguments": args
                                }));
                            }
                            // An item of the Responses protocol's own is restored in
                            // place, after the text before it.
                            DomainContentBlock::Unknown { value }
                                if history_item_carried(ApiVersion::Responses, value) =>
                            {
                                if !text_parts.is_empty() {
                                    items.push(serde_json::json!({
                                        "type": "message",
                                        "role": "assistant",
                                        "content": text_parts.join("\n")
                                    }));
                                    text_parts.clear();
                                }
                                items.push(value.clone());
                            }
                            // Thinking ([`DomainRequest::thinking_not_carried`]), another
                            // protocol's item ([`history_item_carried`]) and an empty
                            // text file have no channel in an output message.
                            _ => {}
                        }
                    }
                    // Flush remaining text
                    if !text_parts.is_empty() {
                        items.push(serde_json::json!({
                            "type": "message",
                            "role": "assistant",
                            "content": text_parts.join("\n")
                        }));
                    }
                }
                DomainRole::Tool { tool_call_id, .. } => {
                    let output = self.responses_tool_output(&m.content);
                    let kind = if custom_calls.contains(tool_call_id.as_str()) {
                        "custom_tool_call_output"
                    } else {
                        "function_call_output"
                    };
                    items.push(serde_json::json!({
                        "type": kind,
                        "call_id": tool_call_id,
                        "output": output
                    }));
                }
            }
        }
        let input = ResponseInput::Raw(items);

        // Tools — flat format, filter server-defined, preserve non-function types
        // An allowlist narrows the declarations (see `to_chat_completions`).
        let tools = self.tools.as_ref().and_then(|_| {
            let flat: Vec<Tool> = self
                .offered_tools(ApiVersion::Responses)
                .map(|t| {
                    // Restore non-function tools (MCP, etc.) with original type and extra.
                    // Source-protocol gate: only restore when the tool was lifted from
                    // Responses inbound. A stray `original_type` on a tool from another
                    // protocol (e.g. set by a misbehaving transform) must never be
                    // emitted onto the Responses wire — it would produce a Responses-only
                    // shape that the upstream wouldn't have asked for. Function tools
                    // (and tools without provenance) fall through to the flat format.
                    let is_responses_native =
                        t.source_protocol == Some(SourceProtocol::OpenAiResponses);
                    if let (true, Some(orig_type), Some(orig_extra)) =
                        (is_responses_native, &t.original_type, &t.original_extra)
                    {
                        let mut extra = orig_extra.clone();
                        // Apply any name/description/parameter changes from transforms
                        extra.insert("name".to_string(), Value::String(t.name.clone()));
                        if let Some(desc) = &t.description {
                            extra.insert(
                                "description".to_string(),
                                Value::String(desc.clone()),
                            );
                        }
                        if let Some(params) = &t.parameters {
                            extra.insert("parameters".to_string(), params.clone());
                        }
                        return Tool {
                            r#type: orig_type.clone(),
                            function: None,
                            extra,
                        };
                    }
                    // A Chat custom tool as the Responses custom tool it is: flat,
                    // its `format` in the Responses shape (`responses_custom_format`).
                    if let Some(freeform) = &t.freeform {
                        let mut extra = BTreeMap::new();
                        extra.insert("name".to_string(), Value::String(t.name.clone()));
                        if let Some(desc) = &t.description {
                            extra.insert("description".to_string(), Value::String(desc.clone()));
                        }
                        if let Some(format) = &freeform.format {
                            extra.insert("format".to_string(), responses_custom_format(format));
                        }
                        return Tool { r#type: "custom".to_string(), function: None, extra };
                    }
                    // Function tool — flat format
                    let mut extra = BTreeMap::new();
                    extra.insert("name".to_string(), Value::String(t.name.clone()));
                    if let Some(desc) = &t.description {
                        extra.insert("description".to_string(), Value::String(desc.clone()));
                    }
                    if let Some(params) = &t.parameters {
                        extra.insert("parameters".to_string(), params.clone());
                    }
                    if let Some(strict) = t.strict_on_responses() {
                        extra.insert("strict".to_string(), Value::Bool(strict));
                    }
                    Tool {
                        r#type: "function".to_string(),
                        function: None,
                        extra,
                    }
                })
                .collect();
            if flat.is_empty() {
                None
            } else {
                Some(flat)
            }
        });

        let tool_choice = if tools.is_some() {
            match self.choice_for(ApiVersion::Responses) {
                // A forced custom tool is forced in the custom form.
                Some(DomainToolChoice::Function(name)) if self.declares_custom_on_responses(name) => {
                    Some(serde_json::json!({"type": "custom", "name": name}))
                }
                choice => choice.and_then(DomainToolChoice::to_responses),
            }
        } else {
            None
        };
        let parallel_tool_calls = tools.as_ref().and(self.parallel_tool_calls);

        // `effort` (`none` for "do not reason") and `summary`, stated only when
        // the client asked to see the reasoning: the protocol returns no
        // summary unless asked, and a client that said nothing asks none.
        let reasoning = match &self.reasoning {
            Some(ReasoningRequest::Off) if self.upstream.takes_effort_none => Some(serde_json::json!({"effort": "none"})),
            Some(ReasoningRequest::Off) => None,
            Some(ReasoningRequest::On(r)) => {
                let mut reasoning = serde_json::Map::new();
                if let Some(effort) = &r.effort {
                    reasoning.insert("effort".to_string(), Value::from(self.upstream.effort_sent(effort)));
                }
                if r.show == Some(true) {
                    reasoning.insert("summary".to_string(), Value::from("auto"));
                }
                (!reasoning.is_empty()).then_some(Value::Object(reasoning))
            }
            None => None,
        };

        let mut extra: BTreeMap<String, Value> = BTreeMap::new();
        if let Some(rf) = &self.response_format {
            // Responses API uses text.format instead of response_format.
            // Both json_object and json_schema are supported by OpenAI and vLLM >= 0.9.
            // Note: vLLM < 0.9 rejected json_object (vllm#32791).
            extra.insert("text".to_string(), serde_json::json!({"format": rf}));
        }
        if self.upstream.takes_prompt_cache_options
            && let Some(options) = self.extra.get("prompt_cache_options")
        {
            extra.insert("prompt_cache_options".to_string(), options.clone());
        }

        ResponsesRequest {
            model: self.model.clone(),
            input,
            previous_response_id: None,
            instructions,
            tools,
            stream: self.stream,
            temperature: self.temperature,
            max_output_tokens: self.max_output_tokens,
            top_p: self.top_p,
            truncation: None,
            reasoning,
            tool_choice,
            parallel_tool_calls,
            store: self.store,
            metadata: self.metadata.clone(),
            extra,
            namespaced: Default::default(),
        }
    }

    // ── to_anthropic ──

    /// Render for an Anthropic upstream, the model unknown (tests and callers
    /// with no upstream id): reasoning takes the manual grammar every
    /// Anthropic-protocol server reads. See [`Self::to_anthropic_for`].
    pub fn to_anthropic(&self) -> MessagesRequest {
        self.to_anthropic_for(&self.model)
    }

    /// Render for an Anthropic upstream serving `upstream_model`, which decides
    /// the thinking grammar (see [`anthropic_thinking`]).
    pub fn to_anthropic_for(&self, upstream_model: &str) -> MessagesRequest {
        let mut system = self.system_prompt.as_ref().map(|sp| match sp {
            DomainSystemPrompt::Text(t) => SystemPrompt::Text(t.clone()),
            DomainSystemPrompt::Blocks(blocks) => SystemPrompt::Blocks(
                blocks
                    .iter()
                    .map(|b| {
                        // render_system_block re-emits lifted telemetry for the
                        // Anthropic target (BYOK preservation). Drops are never
                        // produced on this path per `ClientMetadata::emit_for`.
                        let (text, _drops) =
                            render_system_block(b, ConversionTarget::Anthropic);
                        SystemBlock {
                            r#type: "text".to_string(),
                            text,
                            cache_control: b.cache_control.clone(),
                            extra: citations_extra(&b.citations),
                        }
                    })
                    .collect(),
            ),
        });

        // One Anthropic message per group of the walk's own grouping. A
        // re-render sends the in-array system messages in place (their group),
        // so it folds none.
        let system_extra = if self.upstream.rerenders_client_request { Vec::new() } else { self.in_array_system_text() };
        let mut anthropic_messages = Vec::new();
        for group in self.anthropic_groups() {
            let (role, blocks) = match group {
                AnthropicGroup::System(i) => {
                    let message = &self.messages[i];
                    let blocks = domain_to_anthropic_user_blocks(&self.user_content(&message.content, ApiVersion::AnthropicMessages));
                    let members = match &message.role {
                        DomainRole::System { members } => members.clone(),
                        _ => BTreeMap::new(),
                    };
                    // An effort-only message (`content: []`) is sent as
                    // written: its members are what it says.
                    if !blocks.is_empty() || !members.is_empty() {
                        let mut sent = AnthropicMessage::new("system", AnthropicContent::Blocks(blocks));
                        sent.extra = members;
                        anthropic_messages.push(sent);
                    }
                    continue;
                }
                AnthropicGroup::User(i) => ("user", domain_to_anthropic_user_blocks(&self.user_content(&self.messages[i].content, ApiVersion::AnthropicMessages))),
                AnthropicGroup::Assistant(i) => {
                    ("assistant", domain_to_anthropic_assistant_blocks(&self.messages[i].content, self.upstream.rerenders_client_request))
                }
                AnthropicGroup::ToolResults { tools, user } => {
                    let mut blocks: Vec<ContentBlock> = self.messages[tools]
                        .iter()
                        .filter_map(|m| match &m.role {
                            DomainRole::Tool { tool_call_id, is_error, cache_control } => Some(ContentBlock::ToolResult {
                                tool_use_id: tool_call_id.clone(),
                                content: self.anthropic_tool_result(&m.content, upstream_model),
                                is_error: *is_error,
                                cache_control: cache_control.clone(),
                                extra: BTreeMap::new(),
                            }),
                            _ => None,
                        })
                        .collect();
                    if let Some(i) = user {
                        blocks.extend(domain_to_anthropic_user_blocks(&self.user_content(&self.messages[i].content, ApiVersion::AnthropicMessages)));
                    }
                    ("user", blocks)
                }
            };
            if !blocks.is_empty() {
                anthropic_messages.push(AnthropicMessage::new(role, AnthropicContent::Blocks(blocks)));
            }
        }

        // Fold in-array system content into the system field — Anthropic has
        // no other channel for it.
        if !system_extra.is_empty() {
            let extra = system_extra.join("\n\n");
            system = Some(match system {
                None => SystemPrompt::Text(extra),
                Some(SystemPrompt::Text(t)) => SystemPrompt::Text(format!("{t}\n\n{extra}")),
                Some(SystemPrompt::Blocks(mut blocks)) => {
                    blocks.push(SystemBlock {
                        r#type: "text".to_string(),
                        text: extra,
                        cache_control: None,
                        extra: BTreeMap::new(),
                    });
                    SystemPrompt::Blocks(blocks)
                }
            });
        }

        // Anthropic has no allowlist form: an allowlist narrows the declared tools,
        // the one a relaxed forced function becomes included (`anthropic_choice`).
        // A list the filters empty is omitted, as on every other walk.
        let relaxed = self.anthropic_choice(upstream_model);
        let narrowed = relaxed.as_ref().and_then(DomainToolChoice::allowed_names);
        let tools: Option<Vec<AnthropicTool>> = self.tools.as_ref().and_then(|_| {
            // An Anthropic server tool is Anthropic's own; any other provider's
            // hosted tool is not declarable here.
            let declared: Vec<AnthropicTool> = self
                .offered_tools(ApiVersion::AnthropicMessages)
                .filter(|t| !t.is_declarable_function() || narrowed.is_none_or(|names| names.contains(&t.name)))
                .map(|t| {
                    let mut extra = BTreeMap::new();
                    if let Some(st) = &t.server_type {
                        extra.insert("type".to_string(), Value::String(st.clone()));
                    }
                    // Anthropic's `strict` is opt-in: `false` asks for what the
                    // tool already is and only adds a field a compatible server
                    // may refuse, so only a `true` is sent.
                    if t.strict == Some(true) {
                        extra.insert("strict".to_string(), Value::Bool(true));
                    }
                    AnthropicTool {
                        // An entry called by its type was declared without a
                        // name (a toolset): it is sent without one.
                        name: if t.server_type.as_deref() == Some(t.name.as_str()) { String::new() } else { t.name.clone() },
                        description: t.description.clone(),
                        // A server tool declares none; a client tool must.
                        input_schema: t.server_type.is_none().then(|| anthropic_input_schema(t.parameters.as_ref()).0),
                        cache_control: t.cache_control.clone(),
                        extra,
                    }
                })
                .collect();
            (!declared.is_empty()).then_some(declared)
        });

        let max_tokens = self.anthropic_max_tokens(upstream_model);
        let plan = self.anthropic_reasoning_plan(upstream_model, self.reasoning.as_ref());
        let mut extra = BTreeMap::new();
        if let Some(effort) = plan.effort {
            extra.insert("output_config".to_string(), serde_json::json!({ "effort": effort }));
        }

        MessagesRequest {
            model: self.model.clone(),
            messages: anthropic_messages,
            max_tokens,
            stream: self.stream,
            system,
            tools,
            tool_choice: plan.tool_choice,
            temperature: plan.temperature,
            top_p: plan.top_p,
            top_k: None,
            stop_sequences: self.stop_sequences.clone(),
            metadata: self.metadata.clone(),
            thinking: plan.thinking,
            extra,
        }
    }

    // ── from_gemini ──

    pub fn from_gemini(req: &GeminiRequest) -> Self {
        Self::gemini_from(req, 0)
    }

    /// [`from_gemini`](Self::from_gemini) over the conversation items from
    /// `from` on.
    fn gemini_from(req: &GeminiRequest, from: usize) -> Self {
        // System instruction → DomainSystemPrompt
        let system_prompt = req.system_instruction.as_ref().and_then(GeminiContent::system_text).map(DomainSystemPrompt::Text);

        // Contents → DomainMessages
        let messages = gemini_conversation(tail(&req.contents, from));
        let history_parts = gemini_system_parts(req.system_instruction.as_ref())
            .chain(tail(&req.contents, from).iter().flat_map(gemini_history_parts))
            .collect();

        // Tools → DomainTools
        let tools = req.tools.as_ref().map(|tools| {
            tools
                .iter()
                .flat_map(|t| {
                    t.function_declarations
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .map(|f| DomainTool {
                            name: f.name.clone(),
                            description: f.description.clone(),
                            parameters: f.schema().cloned(),
                            cache_control: None,
                            server_type: None,
                            original_type: None,
                            original_extra: gemini_members(f),
                            source_protocol: Some(SourceProtocol::Gemini),
                            freeform: None,
                            strict: None,
                        })
                })
                .collect()
        });

        let tool_choice = req.tool_config.as_ref().and_then(DomainToolChoice::from_gemini);

        let gc = req.generation_config.as_ref();

        // Thinking config → the reasoning request. A level states the depth;
        // without one, a budget (a count of thought tokens) states it, read
        // through the same bands as an Anthropic budget — except the two values
        // Gemini's budget contract gives a meaning of their own: `0` turns
        // thinking off, and `-1` (any negative value) is dynamic thinking, a
        // depth left to the model. With neither, no depth is stated and the
        // target model's own default applies. Only a positive budget is a budget.
        let reasoning = gc.and_then(|g| g.thinking_config.as_ref()).map(|tc| {
            let budget_tokens = tc.thinking_budget.and_then(|b| u32::try_from(b).ok()).filter(|&b| b > 0);
            let effort = match (tc.thinking_level.as_deref(), tc.thinking_budget) {
                (Some(level), _) => Some(effort_from_str(level)),
                (None, Some(0)) => return ReasoningRequest::Off,
                (None, _) => budget_tokens.map(budget_to_effort),
            };
            ReasoningRequest::On(DomainReasoning { effort, budget_tokens, show: tc.include_thoughts })
        });

        // Response format — check both responseSchema (primary) and responseJsonSchema (alt)
        let response_format = gc.and_then(|g| {
            match g.response_mime_type.as_deref() {
                Some("application/json") => {
                    let schema = g.response_schema.as_ref().or(g.response_json_schema.as_ref());
                    if let Some(schema) = schema {
                        Some(serde_json::json!({
                            "type": "json_schema",
                            "json_schema": {"schema": schema}
                        }))
                    } else {
                        Some(serde_json::json!({"type": "json_object"}))
                    }
                }
                _ => None,
            }
        });

        // Gemini-specific extras for passthrough
        let mut extra = BTreeMap::new();
        // Built-in tools are Gemini's own, not domain tools: carried for the
        // Gemini walk to restore, and named where a translation drops them.
        let builtins: Vec<Value> = req
            .tools
            .iter()
            .flatten()
            .filter(|t| !t.extra.is_empty())
            .map(|t| Value::Object(t.extra.clone().into_iter().collect()))
            .collect();
        if !builtins.is_empty() {
            extra.insert("gemini_builtin_tools".to_string(), Value::Array(builtins));
        }
        if let Some(ss) = &req.safety_settings
            && let Ok(v) = serde_json::to_value(ss)
        {
            extra.insert("gemini_safety_settings".to_string(), v);
        }
        if let Some(g) = gc {
            if let Some(tk) = g.top_k {
                extra.insert("gemini_top_k".to_string(), serde_json::json!(tk));
            }
            if let Some(pp) = g.presence_penalty {
                extra.insert("gemini_presence_penalty".to_string(), serde_json::json!(pp));
            }
            if let Some(fp) = g.frequency_penalty {
                extra.insert("gemini_frequency_penalty".to_string(), serde_json::json!(fp));
            }
            if let Some(seed) = g.seed {
                extra.insert("gemini_seed".to_string(), serde_json::json!(seed));
            }
            // Not restored by `translate_to`, but they change the answer or its
            // shape, so a translation that drops them names them — see
            // `push_wire_param`. `candidate_count` is Gemini's `n`;
            // `response_mime_type` only reaches `response_format` above when it
            // is `application/json`, so any other mime type (enum output, XML)
            // would otherwise be invisible.
            push_wire_param(&mut extra, "gemini_candidate_count", g.candidate_count);
            push_wire_param(
                &mut extra,
                "gemini_response_mime_type",
                g.response_mime_type.clone(),
            );
            push_wire_param(
                &mut extra,
                "gemini_include_thoughts",
                g.thinking_config.as_ref().and_then(|tc| tc.include_thoughts),
            );
            // Same lossy-enum problem as the Responses `effort`: unrecognized
            // levels all fold to `High` in `DomainReasoning`.
            push_wire_param(
                &mut extra,
                "gemini_thinking_level",
                g.thinking_config
                    .as_ref()
                    .and_then(|tc| tc.thinking_level.clone()),
            );
        }
        if let Some(cc) = &req.cached_content {
            extra.insert(
                "gemini_cached_content".to_string(),
                serde_json::json!(cc),
            );
        }

        DomainRequest {
            model: req.model.clone(),
            system_prompt,
            messages,
            tools,
            tool_choice,
            parallel_tool_calls: None,
            stream: req.stream,
            max_output_tokens: gc.and_then(|g| g.max_output_tokens),
            temperature: gc.and_then(|g| g.temperature),
            top_p: gc.and_then(|g| g.top_p),
            reasoning,
            upstream: UpstreamFacts::default(),
            history_parts,
            stop_sequences: gc.and_then(|g| g.stop_sequences.clone()),
            response_format,
            metadata: None,
            store: None,
            extra,
        }
    }

    // ── to_gemini ──

    /// Render for a Gemini upstream, the model unknown (tests and callers
    /// with no upstream id). See [`Self::to_gemini_for`].
    pub fn to_gemini(&self) -> GeminiRequest {
        self.to_gemini_for(&self.model)
    }

    /// Render for a Gemini upstream serving `upstream_model`, which decides
    /// whether a tool result's media rides its function response
    /// ([`Self::tool_result_carries`]).
    pub fn to_gemini_for(&self, upstream_model: &str) -> GeminiRequest {
        // System prompt → systemInstruction
        let mut system_instruction = self.system_prompt.as_ref().map(|sp| {
            let text = match sp {
                DomainSystemPrompt::Text(t) => t.clone(),
                DomainSystemPrompt::Blocks(blocks) => blocks
                    .iter()
                    .map(|b| render_system_block(b, ConversionTarget::Gemini).0)
                    .collect::<Vec<_>>()
                    .join("\n"),
            };
            GeminiContent {
                role: None,
                parts: vec![GeminiPart::Text { text }],
            }
        });

        // Build tool_call_id → function_name lookup from ToolUse blocks.
        // Needed because Gemini's functionResponse requires the function name,
        // but the domain model's Tool role only carries tool_call_id.
        let tool_name_map: HashMap<String, String> = self
            .messages
            .iter()
            .flat_map(|m| m.content.iter())
            .filter_map(|b| match b {
                DomainContentBlock::ToolUse { id, name, .. } => Some((id.clone(), name.clone())),
                _ => None,
            })
            .collect();

        // Messages → contents
        // Gemini requires functionResponse inside user-role content.
        // Batch consecutive Tool messages as functionResponse parts in a user content.
        // Gemini has no in-array system role — `System` messages fold into
        // `systemInstruction` (see below); position is collapsed to the front.
        let mut contents = Vec::new();
        let system_extra = self.in_array_system_text();
        let left_out_from = self.assistant_turns_left_out_from(ApiVersion::GoogleGemini);
        let mut i = 0;
        while i < self.messages.len() {
            match &self.messages[i].role {
                DomainRole::System { .. } => {
                    // Collected up-front by `in_array_system_text`, folded into
                    // `systemInstruction` below.
                    i += 1;
                }
                DomainRole::User => {
                    let parts = self.gemini_message_parts(&self.user_content(&self.messages[i].content, ApiVersion::GoogleGemini), &tool_name_map);
                    if !parts.is_empty() {
                        contents.push(GeminiContent {
                            role: Some("user".to_string()),
                            parts,
                        });
                    }
                    i += 1;
                }
                DomainRole::Assistant if i >= left_out_from => i += 1,
                DomainRole::Assistant => {
                    // An item of another protocol's own is not a Gemini part;
                    // media a model turn cannot take is a marker.
                    let content: Vec<DomainContentBlock> = self.messages[i]
                        .content
                        .iter()
                        .filter_map(|b| match b {
                            DomainContentBlock::Unknown { value } => {
                                history_item_carried(ApiVersion::GoogleGemini, value).then(|| b.clone())
                            }
                            b if assistant_media_dropped(ApiVersion::GoogleGemini, b) => {
                                Some(DomainContentBlock::Text { text: assistant_media_marker(b), cache_control: None, citations: Vec::new() })
                            }
                            b => Some(b.clone()),
                        })
                        .collect();
                    let parts = self.gemini_message_parts(&content, &tool_name_map);
                    if !parts.is_empty() {
                        contents.push(GeminiContent {
                            role: Some("model".to_string()),
                            parts,
                        });
                    }
                    i += 1;
                }
                DomainRole::Tool { .. } => {
                    // Collect consecutive Tool messages as functionResponse parts
                    let mut func_parts = Vec::new();
                    while i < self.messages.len() {
                        if let DomainRole::Tool { tool_call_id, is_error, .. } = &self.messages[i].role {
                            // Look up function name from prior ToolUse blocks
                            let func_name = tool_name_map
                                .get(tool_call_id)
                                .cloned()
                                .unwrap_or_else(|| tool_call_id.clone());
                            func_parts.push(GeminiPart::FunctionResponse {
                                function_response: self.gemini_function_response(
                                    tool_call_id,
                                    func_name,
                                    &self.messages[i].content,
                                    *is_error,
                                    upstream_model,
                                ),
                            });
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    // Merge with following User message if present
                    if i < self.messages.len()
                        && matches!(self.messages[i].role, DomainRole::User)
                    {
                        let user_parts = self.gemini_message_parts(&self.user_content(&self.messages[i].content, ApiVersion::GoogleGemini), &tool_name_map);
                        func_parts.extend(user_parts);
                        i += 1;
                    }
                    if !func_parts.is_empty() {
                        contents.push(GeminiContent {
                            role: Some("user".to_string()),
                            parts: func_parts,
                        });
                    }
                }
            }
        }

        // Fold in-array system content into systemInstruction — Gemini has no
        // other channel for it.
        if !system_extra.is_empty() {
            let extra = system_extra.join("\n\n");
            match &mut system_instruction {
                Some(content) => content.parts.push(GeminiPart::Text { text: extra }),
                None => {
                    system_instruction = Some(GeminiContent {
                        role: None,
                        parts: vec![GeminiPart::Text { text: extra }],
                    });
                }
            }
        }

        // Tools → Gemini function declarations. Another provider's server or
        // hosted tool is not declarable here (see `is_declarable_function`).
        let tools = self.tools.as_ref().and_then(|_| {
            let declarable: Vec<&DomainTool> = self.offered_tools(ApiVersion::GoogleGemini).collect();
            (!declarable.is_empty()).then_some(declarable)
        });
        let tools = tools.map(|tools| {
            vec![GeminiTool {
                extra: Default::default(),
                function_declarations: Some(
                    tools
                        .into_iter()
                        .map(|t| {
                            // A Gemini client's own members come back, its JSON
                            // Schema in the member it was in.
                            let mut extra = t.gemini_members().cloned().unwrap_or_default();
                            let json_schema = extra.remove(PARAMETERS_JSON_SCHEMA).is_some();
                            // Clients (and the introspection agent) author tool
                            // schemas in the full OpenAI/JSON-Schema dialect;
                            // `parameters` accepts only a restricted OpenAPI
                            // subset and 400s on anything else ("Invalid JSON
                            // payload … Unknown name").
                            GeminiFunctionDecl {
                                name: t.name.clone(),
                                description: t.description.clone(),
                                parameters: t.parameters.as_ref().filter(|_| !json_schema).map(sanitize_gemini_schema),
                                parameters_json_schema: t.parameters.clone().filter(|_| json_schema),
                                extra,
                            }
                        })
                        .collect(),
                ),
            }]
        });

        // An allowlist narrows these declarations like every target's; a forced
        // one also names itself on `ANY` (see `DomainToolChoice::to_gemini`),
        // naming only what is declared here — a Chat custom tool it allowed is
        // not.
        let mut tool_config = tools
            .as_ref()
            .and(self.choice_for(ApiVersion::GoogleGemini))
            .and_then(DomainToolChoice::to_gemini);
        if let Some(fc) = tool_config.as_mut().and_then(|c| c.function_calling_config.as_mut())
            && let Some(names) = fc.allowed_function_names.as_mut()
            && !names.is_empty()
        {
            names.retain(|n| self.offered_tools(ApiVersion::GoogleGemini).any(|t| t.name == *n));
            // An emptied list would allow every declared function.
            if names.is_empty() {
                fc.allowed_function_names = None;
                fc.mode = Some("NONE".to_string());
            }
        }
        // A Gemini client's built-in tools (`googleSearch`, …) are Gemini's own:
        // restored here, where the domain was parsed from a Gemini request —
        // its substitution rounds render from the domain.
        let builtins: Vec<GeminiTool> = match self.extra.get("gemini_builtin_tools") {
            Some(Value::Array(entries)) => entries
                .iter()
                .filter_map(Value::as_object)
                .map(|m| GeminiTool { function_declarations: None, extra: m.clone().into_iter().collect() })
                .collect(),
            _ => Vec::new(),
        };
        let tools = match (tools, builtins.is_empty()) {
            (tools, true) => tools,
            (Some(mut declared), false) => {
                declared.extend(builtins);
                Some(declared)
            }
            (None, false) => Some(builtins),
        };

        // Build generationConfig
        let gc = {
            // Thoughts are included unless the client asked not to see them,
            // so a client that said nothing (every Chat client) is shown them.
            // "Do not reason" sends nothing: `not_carried_to` names it.
            let thinking_config = self.reasoning_on().map(|r| {
                GeminiThinkingConfig {
                    include_thoughts: Some(r.show != Some(false)),
                    thinking_level: r.effort.as_ref().map(|e| self.upstream.effort_sent(e).to_string()),
                    thinking_budget: r.budget_tokens.map(|b| b as i32),
                }
            });

            // Restore Gemini-specific extras
            let top_k = self
                .extra
                .get("gemini_top_k")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32);
            let presence_penalty = self
                .extra
                .get("gemini_presence_penalty")
                .and_then(|v| v.as_f64());
            let frequency_penalty = self
                .extra
                .get("gemini_frequency_penalty")
                .and_then(|v| v.as_f64());
            let seed = self
                .extra
                .get("gemini_seed")
                .and_then(|v| v.as_i64());

            // Response format → responseMimeType + responseSchema
            let (response_mime_type, response_schema) =
                if let Some(rf) = &self.response_format {
                    let rtype = rf.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    match rtype {
                        "json_object" => (Some("application/json".to_string()), None),
                        "json_schema" => {
                            let schema = rf
                                .get("json_schema")
                                .and_then(|js| js.get("schema"))
                                .cloned();
                            (Some("application/json".to_string()), schema)
                        }
                        _ => (None, None),
                    }
                } else {
                    (None, None)
                };

            let has_any = self.temperature.is_some()
                || self.top_p.is_some()
                || self.max_output_tokens.is_some()
                || self.stop_sequences.is_some()
                || thinking_config.is_some()
                || top_k.is_some()
                || presence_penalty.is_some()
                || frequency_penalty.is_some()
                || seed.is_some()
                || response_mime_type.is_some();

            if has_any {
                Some(GeminiGenerationConfig {
                    temperature: self.temperature,
                    top_p: self.top_p,
                    top_k,
                    max_output_tokens: self.max_output_tokens,
                    stop_sequences: self.stop_sequences.clone(),
                    presence_penalty,
                    frequency_penalty,
                    seed,
                    candidate_count: None,
                    response_mime_type,
                    response_schema,
                    response_json_schema: None,
                    thinking_config,
                })
            } else {
                None
            }
        };

        // Restore Gemini-specific extras
        let safety_settings = self
            .extra
            .get("gemini_safety_settings")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let cached_content = self
            .extra
            .get("gemini_cached_content")
            .and_then(|v| v.as_str())
            .map(String::from);

        let mut request = GeminiRequest {
            model: self.model.clone(),
            stream: self.stream,
            contents,
            system_instruction,
            tools,
            tool_config,
            generation_config: gc,
            safety_settings,
            cached_content,
        };
        request.encode_function_names();
        request
    }

    // ── Convenience methods ──

    pub fn from_api_request(req: &ApiRequest) -> Self {
        match req {
            ApiRequest::AnthropicMessages(r) => Self::from_anthropic(r),
            ApiRequest::ChatCompletions(r) => Self::from_chat_completions(r),
            ApiRequest::Responses(r) => Self::from_responses(r),
            ApiRequest::GoogleGemini(r) => Self::from_gemini(r),
        }
    }

    /// The request without its conversation: no messages, its system prompt
    /// kept — on Chat Completions, the system and developer messages before
    /// the first other message, which carry it. For a reader of the rest of the request (its tools, its
    /// prompt), which so never converts a long history.
    pub fn without_conversation(req: &ApiRequest) -> Self {
        match req {
            ApiRequest::AnthropicMessages(r) => Self::anthropic_from(r, usize::MAX),
            ApiRequest::ChatCompletions(r) => {
                Self::chat_completions_over(r, &r.messages[..chat_system_lead(&r.messages)])
            }
            ApiRequest::Responses(r) => Self::responses_from(r, usize::MAX),
            ApiRequest::GoogleGemini(r) => Self::gemini_from(r, usize::MAX),
        }
    }

    /// How many conversation items the request carries: its messages, Gemini's
    /// `contents`, or the Responses `input` items (a bare string is one).
    pub fn conversation_len(req: &ApiRequest) -> usize {
        match req {
            ApiRequest::AnthropicMessages(r) => r.messages.len(),
            ApiRequest::ChatCompletions(r) => r.messages.len(),
            ApiRequest::GoogleGemini(r) => r.contents.len(),
            ApiRequest::Responses(r) => match &r.input {
                ResponseInput::Text(_) => 1,
                ResponseInput::Messages(msgs) => msgs.len(),
                ResponseInput::Raw(items) => items.len(),
            },
        }
    }

    /// The domain messages one conversation item converts to on its own — as
    /// it does after the conversation's last assistant message, where an item
    /// converts the same wherever the conversion starts. A Chat Completions
    /// system or developer message is the system message it is there, not a
    /// part of the prompt. Its messages carry the same text as in the whole
    /// conversation; an Anthropic `tool` message's id, positional, may not.
    pub fn item_conversation(req: &ApiRequest, index: usize) -> Vec<DomainMessage> {
        match req {
            ApiRequest::AnthropicMessages(r) => {
                r.messages.get(index).map(|m| anthropic_conversation(std::slice::from_ref(m))).unwrap_or_default()
            }
            ApiRequest::ChatCompletions(r) => r
                .messages
                .get(index)
                .map(|m| {
                    if m.role == "system" || m.role == "developer" {
                        let text = m.content.as_ref().map(extract_text_content).unwrap_or_default();
                        (!text.is_empty())
                            .then(|| DomainMessage {
                                role: DomainRole::system(),
                                content: vec![DomainContentBlock::Text { text, cache_control: None, citations: Vec::new() }],
                            })
                            .into_iter()
                            .collect()
                    } else {
                        chat_conversation(std::slice::from_ref(m)).messages
                    }
                })
                .unwrap_or_default(),
            ApiRequest::GoogleGemini(r) => {
                r.contents.get(index).map(|c| gemini_conversation(std::slice::from_ref(c))).unwrap_or_default()
            }
            ApiRequest::Responses(r) => responses_item_conversation(&r.input, index),
        }
    }

    /// The domain messages of the request's conversation items from `from` on
    /// — and nothing else of the request. Chat Completions system and
    /// developer messages before the first other message converted are the
    /// system prompt, so none of them is among these messages.
    pub fn conversation_from(req: &ApiRequest, from: usize) -> Vec<DomainMessage> {
        match req {
            ApiRequest::AnthropicMessages(r) => anthropic_conversation(tail(&r.messages, from)),
            ApiRequest::ChatCompletions(r) => chat_conversation(tail(&r.messages, from)).messages,
            ApiRequest::Responses(r) => responses_conversation(&r.input, from),
            ApiRequest::GoogleGemini(r) => gemini_conversation(tail(&r.contents, from)),
        }
    }

    /// Render for `target`, serving `model`. `cap_field` is the output-cap
    /// spelling a Chat Completions upstream reads; other targets ignore it.
    /// Streaming is the request's own `stream`, so a Chat body asks for
    /// streamed usage (`stream_options`, "only set when you set `stream:
    /// true`") exactly when it streams.
    pub fn translate_to(
        &self,
        target: ApiVersion,
        model: &str,
        cap_field: ChatCapField,
    ) -> Result<(Bytes, ApiVersion), AppError> {
        let is_streaming = self.stream == Some(true);
        match target {
            ApiVersion::ChatCompletions => {
                let mut req = self.to_chat_completions_for(cap_field);
                req.model = model.to_string();
                if is_streaming {
                    req.stream_options =
                        Some(serde_json::json!({"include_usage": true}));
                }
                let body = serde_json::to_vec(&req)
                    .map_err(|e| AppError::Internal(format!("serialize error: {e}")))?;
                Ok((Bytes::from(body), ApiVersion::ChatCompletions))
            }
            ApiVersion::Responses => {
                let mut req = self.to_responses();
                req.model = model.to_string();
                let body = serde_json::to_vec(&req)
                    .map_err(|e| AppError::Internal(format!("serialize error: {e}")))?;
                Ok((Bytes::from(body), ApiVersion::Responses))
            }
            ApiVersion::AnthropicMessages => {
                let mut req = self.to_anthropic_for(model);
                req.model = model.to_string();
                let body = serde_json::to_vec(&req)
                    .map_err(|e| AppError::Internal(format!("serialize error: {e}")))?;
                Ok((Bytes::from(body), ApiVersion::AnthropicMessages))
            }
            ApiVersion::GoogleGemini => {
                let req = self.to_gemini_for(model);
                // Note: model is NOT in the body for Gemini — it goes in the URL path.
                // But we still need it on the struct for internal tracking.
                let body = serde_json::to_vec(&req)
                    .map_err(|e| AppError::Internal(format!("serialize error: {e}")))?;
                Ok((Bytes::from(body), ApiVersion::GoogleGemini))
            }
        }
    }

    /// Append an assistant message containing optional preamble text followed
    /// by one tool_use content block per entry. Used by the substitution agent
    /// loop to splice the upstream's echoed (intercepted) tool calls into the
    /// canonical history before re-issuing the request — the upstream's view
    /// of the conversation now includes the call it just emitted, paired with
    /// the synthesised `tool_result` appended by [`Self::append_tool_results`].
    ///
    /// `preamble_text` carries any text the model emitted before the
    /// tool_use(s) in the same round (e.g. "Let me look up X"). The agent
    /// loop captures this from the discarded `round_events` so the model can
    /// reference its own intermediate reasoning in the next round; the client
    /// itself never sees this text (it was suppressed by the invisibility
    /// invariant). When `None` or empty, only tool_use blocks are appended.
    ///
    /// When both `preamble_text` is empty/None AND `calls` is empty, this is
    /// a no-op.
    pub fn append_assistant_tool_calls(
        &mut self,
        preamble_text: Option<&str>,
        calls: &[RoundCall],
    ) {
        self.append_assistant_round(&[], preamble_text, calls);
    }

    /// [`Self::append_assistant_tool_calls`], carrying the round's sealed
    /// thinking back where the rebuilt turn is the turn the model produced
    /// (`parts`, in order) — and only there. A replayed thinking block is
    /// bound to everything before it, and Anthropic asks for a response's
    /// content "back unchanged as the assistant turn: every block type, in the
    /// order received"; a turn rebuilt otherwise gets it refused. So the turn
    /// is laid out from `parts` — each text run where it came, each call where
    /// it began (matched by the upstream's id, else in order), the thinking
    /// between them — when the text the loop carries (`preamble_text`) is the
    /// round's text exactly and every call is placed. Where the loop cut or
    /// rewrote the text, left text out, or a call does not line up, the round's
    /// thinking is left out, the turn takes the layout of
    /// [`Self::append_assistant_tool_calls`] (the text, then the calls), and
    /// this returns `true` — the caller names it; a manual budget then gives
    /// way as for any unsealed turn ([`Self::final_assistant_turn_is_sealed`]).
    pub fn append_assistant_round(
        &mut self,
        parts: &[RoundPart],
        preamble_text: Option<&str>,
        calls: &[RoundCall],
    ) -> bool {
        let preamble = preamble_text.unwrap_or_default();
        if preamble.is_empty() && calls.is_empty() {
            return false;
        }
        let call = |c: &RoundCall| DomainContentBlock::ToolUse {
            id: c.id.clone(),
            name: c.name.clone(),
            input: c.input.clone(),
            input_raw: None,
            cache_control: None,
            thought_signature: c.thought_signature.clone(),
        };
        let text = |text: &str| DomainContentBlock::Text { text: text.to_string(), cache_control: None, citations: Vec::new() };
        let has_thinking = parts.iter().any(|p| matches!(p, RoundPart::Thinking(_)));
        if has_thinking && let Some(content) = Self::round_as_produced(parts, preamble, calls, call, text) {
            self.messages.push(DomainMessage { role: DomainRole::Assistant, content });
            return false;
        }
        let mut content: Vec<DomainContentBlock> = Vec::new();
        if !preamble.is_empty() {
            content.push(text(preamble));
        }
        content.extend(calls.iter().map(call));
        self.messages.push(DomainMessage { role: DomainRole::Assistant, content });
        has_thinking
    }

    /// The round's turn laid out from `parts`, or `None` where it would not be
    /// the turn the model produced (see [`Self::append_assistant_round`]).
    fn round_as_produced(
        parts: &[RoundPart],
        preamble: &str,
        calls: &[RoundCall],
        call: impl Fn(&RoundCall) -> DomainContentBlock,
        text: impl Fn(&str) -> DomainContentBlock,
    ) -> Option<Vec<DomainContentBlock>> {
        let produced: String = parts
            .iter()
            .filter_map(|p| match p {
                RoundPart::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        if produced != preamble {
            return None;
        }
        let mut placed = vec![false; calls.len()];
        let mut content = Vec::with_capacity(parts.len());
        for part in parts {
            match part {
                RoundPart::Thinking(block) => content.push(block.clone()),
                RoundPart::Text(t) => content.push(text(t)),
                RoundPart::Call(id) => {
                    let unplaced = |i: &usize| !placed[*i];
                    let at = match id {
                        Some(id) => (0..calls.len()).filter(unplaced).find(|&i| calls[i].id == *id),
                        None => (0..calls.len()).find(unplaced),
                    }?;
                    placed[at] = true;
                    content.push(call(&calls[at]));
                }
            }
        }
        placed.iter().all(|p| *p).then_some(content)
    }

    /// Settle, for a continuation of a round the Anthropic walk rendered for
    /// `upstream_model`, a forced choice as that walk sent it: on a model that
    /// refuses a forced choice it went out as `auto` over only what it allowed
    /// ([`Self::anthropic_choice`]), and the continuation must declare the same
    /// `tools` — the thinking it replays is bound to them. Relaxing the
    /// client's own forced function instead would declare every tool.
    pub fn settle_anthropic_choice(&mut self, upstream_model: &str) {
        if self.anthropic_relaxed_choice(upstream_model).is_some() {
            self.tool_choice = self.anthropic_choice(upstream_model);
        }
    }

    /// Append one tool-result message per entry. The domain layer's canonical
    /// form for a tool result is a `DomainRole::Tool { tool_call_id, is_error }`
    /// message with text content; per-protocol `to_*()` walks pack consecutive
    /// tool messages back into the wire shape each provider expects.
    ///
    /// `results` entries are `(tool_use_id, result_text, is_error)`. Empty slice
    /// is a no-op.
    pub fn append_tool_results(&mut self, results: &[(String, String, bool)]) {
        for (tool_use_id, text, is_err) in results {
            self.messages.push(DomainMessage {
                role: DomainRole::Tool {
                    tool_call_id: tool_use_id.clone(),
                    is_error: if *is_err { Some(true) } else { None },
                    cache_control: None,
                },
                content: vec![DomainContentBlock::Text {
                    text: text.clone(),
                    cache_control: None,
                    citations: Vec::new(),
                }],
            });
        }
    }
}

// ─── Tests ───

#[cfg(test)]
#[path = "domain_request_tests.rs"]
mod tests;
