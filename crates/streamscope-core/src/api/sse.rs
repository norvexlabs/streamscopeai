//! SSE (Server-Sent Events) codec for streaming LLM responses.
//!
//! Provides a tokio-codec [`SseDecoder`] that reassembles partial TCP chunks into
//! complete SSE events, and an [`SseEncoder`] that serializes [`DomainEvent`]s back
//! to wire format. Protocol-aware: handles differences between OpenAI (`data: [DONE]`),
//! Anthropic (`event: message_stop`), and Gemini (`data: {...}` with `finishReason`)
//! termination conventions.

use bytes::{Buf, BytesMut};
use serde::Deserialize;
use serde_json::Value;
use tokio_util::codec::{Decoder, Encoder};

use super::domain::{DomainEvent, FinishReason, Usage};

/// A raw SSE event as received from the wire.
#[derive(Debug, Clone)]
pub struct SseEvent {
    pub event_type: Option<String>,
    pub data: String,
    pub id: Option<String>,
}

impl SseEvent {
    /// Check if this is the terminal [DONE] event.
    pub fn is_done(&self) -> bool {
        self.data.trim() == "[DONE]"
    }

    /// Name an Anthropic or Responses upstream's frame that states its kind
    /// only in its data's `type` (no `event:` line — neither spec writes a
    /// frame so, but a server may): it is given that kind as its event line,
    /// once, as it is read, so the parser, the stream's end and a
    /// pass-through client all read the one kind. A frame with its event line,
    /// and any other protocol's, is left as it came.
    pub fn name_from_data(&mut self, upstream: ApiVersion) {
        if self.event_type.is_some() || !matches!(upstream, ApiVersion::AnthropicMessages | ApiVersion::Responses) {
            return;
        }
        #[derive(Deserialize)]
        struct Kind {
            #[serde(rename = "type")]
            kind: Option<String>,
        }
        if let Ok(Kind { kind: Some(kind) }) = serde_json::from_str::<Kind>(&self.data)
            && !kind.is_empty()
        {
            self.event_type = Some(kind);
        }
    }
}

/// Streaming size cap for a single SSE frame.
///
/// A decoder consumes nothing until it finds the `\n\n` that ends a frame, so
/// without a ceiling a target that streams bytes and never emits that boundary
/// grows the reassembly buffer without limit — the same unbounded-read hazard
/// [`crate::http_body::read_body_capped`] closes for non-streaming bodies, in
/// the one shape that reader cannot see. Matched to the MCP payload cap, since
/// an MCP `tools/call` result can legitimately arrive as one frame; every other
/// consumer's real frames are orders of magnitude smaller.
pub const MAX_SSE_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Decodes an SSE byte stream into `SseEvent` items.
///
/// Handles partial chunks correctly by buffering until a complete
/// event (terminated by `\n\n`) is found.
pub struct SseDecoder {
    /// Refuse a frame that grows past this without ever ending.
    max_frame_bytes: usize,
    /// How far into the pending frame the boundary search has already looked,
    /// so a frame arriving in N chunks is scanned once rather than N times.
    /// Reset whenever a frame is consumed.
    scanned: usize,
    /// Whether the stream's start was read: a byte order mark there is no part of
    /// its first line.
    started: bool,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::with_max_frame_bytes(MAX_SSE_FRAME_BYTES)
    }

    pub fn with_max_frame_bytes(max_frame_bytes: usize) -> Self {
        Self { max_frame_bytes, scanned: 0, started: false }
    }

    /// The caller took bytes from the front of the buffer: what was looked at is no
    /// longer where it was.
    pub fn rescan(&mut self) {
        self.scanned = 0;
    }
}

impl Default for SseDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SseCodecError {
    #[error("invalid UTF-8 in SSE stream")]
    InvalidUtf8,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A frame grew past the cap without ever ending. The stream is abandoned:
    /// nothing can be decoded from it, and continuing to buffer is the failure
    /// mode the cap exists to prevent.
    #[error("SSE frame exceeds the {limit_bytes}-byte cap")]
    FrameTooLarge { limit_bytes: usize },
}

impl Decoder for SseDecoder {
    type Item = SseEvent;
    type Error = SseCodecError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<SseEvent>, SseCodecError> {
        const BOM: &[u8] = b"\xEF\xBB\xBF";
        if !self.started {
            if BOM.starts_with(src) {
                // Too few bytes yet to tell.
                return Ok(None);
            }
            if src.starts_with(BOM) {
                src.advance(BOM.len());
            }
            self.started = true;
        }
        // A loop, never a call per frame: the sender chooses how many frames
        // without an event (keep-alives) one chunk holds.
        loop {
            // Look for the blank line that ends an event. The search resumes where
            // the last one stopped — rewound far enough to catch a boundary
            // straddling the join — so a frame delivered in N chunks costs one pass
            // over its bytes, not N.
            let Some(boundary) = find_event_boundary(src, self.scanned.saturating_sub(3)) else {
                if src.len() > self.max_frame_bytes {
                    return Err(SseCodecError::FrameTooLarge {
                        limit_bytes: self.max_frame_bytes,
                    });
                }
                self.scanned = src.len();
                return Ok(None); // need more data
            };

            self.scanned = 0;
            let event_bytes = src.split_to(boundary);
            // Consume the blank line.
            while !src.is_empty() && (src[0] == b'\n' || src[0] == b'\r') {
                src.advance(1);
            }
            let event_str = std::str::from_utf8(&event_bytes).map_err(|_| SseCodecError::InvalidUtf8)?;
            if let Some(event) = read_event(event_str) {
                return Ok(Some(event));
            }
        }
    }

    fn decode_eof(&mut self, buf: &mut BytesMut) -> Result<Option<SseEvent>, SseCodecError> {
        // First try normal decode (handles case where buffer has a complete event).
        if let Some(event) = self.decode(buf)? {
            return Ok(Some(event));
        }

        // If there are remaining bytes without a trailing \n\n, parse them as a final event.
        // This handles servers that close the connection without a final double-newline.
        if buf.is_empty() {
            return Ok(None);
        }

        self.scanned = 0;
        let event_bytes = buf.split_to(buf.len());
        let event_str =
            std::str::from_utf8(&event_bytes).map_err(|_| SseCodecError::InvalidUtf8)?;

        Ok(read_event(event_str.trim()))
    }
}

/// One frame's event; `None` for a frame that holds none (a keep-alive comment,
/// unknown fields).
fn read_event(frame: &str) -> Option<SseEvent> {
    let mut event_type = None;
    let mut data_lines = Vec::new();
    let mut id = None;
    for line in lines(frame) {
        if let Some(value) = line.strip_prefix("event:") {
            event_type = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("data:") {
            data_lines.push(value.trim_start_matches(' '));
        } else if let Some(value) = line.strip_prefix("id:") {
            id = Some(value.trim().to_string());
        }
    }
    if data_lines.is_empty() && event_type.is_none() {
        return None;
    }
    Some(SseEvent { event_type, data: data_lines.join("\n"), id })
}

/// The lines of a frame, each ended as the SSE format ends one: `\r\n`, `\n` or a
/// lone `\r`. A reader that misses the last takes a `data` line for the end of a
/// comment, which the client reads.
fn lines(frame: &str) -> impl Iterator<Item = &str> {
    frame.split('\n').flat_map(|l| l.trim_suffix('\r').split('\r'))
}

/// Where the blank line that ends an event begins: a line end (`\r\n`, `\n` or
/// `\r`) followed by another.
fn find_event_boundary(src: &BytesMut, from: usize) -> Option<usize> {
    let bytes = &src[..];
    let ends_line = |i: usize| matches!(bytes.get(i), Some(b'\n' | b'\r'));
    (from..bytes.len().saturating_sub(1)).find(|&i| match bytes[i] {
        b'\n' => ends_line(i + 1),
        // `\r\n` is one line end, not two.
        b'\r' if bytes[i + 1] == b'\n' => ends_line(i + 2),
        b'\r' => ends_line(i + 1),
        _ => false,
    })
}

/// Encodes `SseEvent` items back into SSE wire format.
pub struct SseEncoder;

impl SseEncoder {
    pub fn new() -> Self {
        Self
    }

    /// Encode an `SseEvent` borrowed by reference. The hot path in
    /// `response_pipeline::stream` calls the encoder once per upstream frame;
    /// taking the event by reference lets callers avoid an `SseEvent::clone`
    /// per frame when they already hold a borrow (e.g. the decoded upstream
    /// event they parsed domain events from).
    pub fn encode_ref(
        &mut self,
        item: &SseEvent,
        dst: &mut BytesMut,
    ) -> Result<(), SseCodecError> {
        // Pre-reserve to minimize BytesMut reallocation. The framing overhead
        // is `event: ...\n` plus `data: \n` per data line plus a trailing `\n`.
        let event_type_len = item
            .event_type
            .as_ref()
            .map(|s| s.len() + 8) // "event: " + value + "\n"
            .unwrap_or(0);
        // Approximate: raw data length + `data: ` and `\n` per line is hard
        // to precompute without scanning; reserve the raw length plus a small
        // per-line margin covering the common single-line case.
        dst.reserve(event_type_len + item.data.len() + 8);

        if let Some(event_type) = &item.event_type {
            dst.extend_from_slice(b"event: ");
            dst.extend_from_slice(event_type.as_bytes());
            dst.extend_from_slice(b"\n");
        }
        for line in item.data.split('\n') {
            dst.extend_from_slice(b"data: ");
            dst.extend_from_slice(line.as_bytes());
            dst.extend_from_slice(b"\n");
        }
        dst.extend_from_slice(b"\n");
        Ok(())
    }
}

impl Default for SseEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder<SseEvent> for SseEncoder {
    type Error = SseCodecError;

    fn encode(&mut self, item: SseEvent, dst: &mut BytesMut) -> Result<(), SseCodecError> {
        self.encode_ref(&item, dst)
    }
}

/// API version detected from request path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiVersion {
    ChatCompletions,
    Responses,
    AnthropicMessages,
    GoogleGemini,
}

use serde::Serialize;

// ── Private serde structs for ChatCompletions SSE chunks ──

#[derive(Deserialize)]
struct ChatChunk {
    #[serde(default)]
    choices: Vec<ChatChunkChoice>,
    usage: Option<serde_json::Value>,
    /// A mid-stream failure: the chunk is the HTTP error object, which the
    /// OpenAI SDKs raise on.
    #[serde(default, deserialize_with = "present_error")]
    error: Option<StreamError>,
}

/// An `error` member of a stream chunk: the protocol's error object, or — from
/// some OpenAI-compatible servers — a bare message string. Either is the error
/// it says; neither may leave the chunk unparseable and the error dropped.
#[derive(Deserialize)]
#[serde(untagged)]
enum StreamError {
    Object(StreamErrorObject),
    Message(String),
}

/// A chunk's `error` member, read only when it is an error as the
/// non-streaming path reads one (`envelope::is_error`): `null`, `{}`, `""` or
/// `false` is none, so one body is an error on both paths or on neither.
fn present_error<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<StreamError>, D::Error> {
    match Option::<serde_json::Value>::deserialize(d)? {
        Some(v) if crate::error::envelope::is_error(&v) => {
            StreamError::deserialize(v).map(Some).map_err(serde::de::Error::custom)
        }
        _ => Ok(None),
    }
}

impl StreamError {
    fn into_event(self, raw: &str) -> DomainEvent {
        match self {
            StreamError::Object(object) => object.into_event(raw),
            StreamError::Message(message) => DomainEvent::Error { message, code: None },
        }
    }
}

/// The `error` object a Chat Completions or Gemini upstream sends as a chunk
/// when it fails mid-stream: a `message`, plus that protocol's word for what
/// went wrong — Gemini's AIP-193 `status` (its `code` is the HTTP status),
/// OpenAI's `code`, or its `type` where `code` is null.
///
/// Every member is read as any value and kept only when it is a string: a
/// server sending a number or an object there (`"status": 500`, a `message`
/// object) still sent an error, and a strict type would make the chunk
/// unparseable and drop it. An error without a string `message` is told by
/// the chunk's own text.
#[derive(Deserialize)]
struct StreamErrorObject {
    message: Option<serde_json::Value>,
    code: Option<serde_json::Value>,
    #[serde(rename = "type")]
    kind: Option<serde_json::Value>,
    status: Option<serde_json::Value>,
}

impl StreamErrorObject {
    fn into_event(self, raw: &str) -> DomainEvent {
        let text = |v: &Option<serde_json::Value>| v.as_ref().and_then(|v| v.as_str()).map(str::to_string);
        let code = text(&self.status).or_else(|| text(&self.code)).or_else(|| text(&self.kind));
        DomainEvent::Error {
            message: text(&self.message).unwrap_or_else(|| raw.to_string()),
            code,
        }
    }
}

#[derive(Deserialize)]
struct ChatChunkChoice {
    delta: Option<ChatDelta>,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct ChatDelta {
    /// A string, or a chunk array (Mistral: `text` and `thinking` chunks) —
    /// held raw and read through [`crate::api::chat::chunk_kind`], so no
    /// shape of `content` can fail the chunk and take its tool calls, finish
    /// reason and usage down with it.
    #[serde(default)]
    content: Option<Value>,
    /// Thinking/reasoning content from reasoning models. Providers split on the
    /// spelling and neither is universal (`reasoning`: Ollama, OpenRouter;
    /// `reasoning_content`: DeepSeek, vLLM/SGLang OpenAI-compat). BOTH must be
    /// read: a stream whose reasoning is never accumulated is invisible to the
    /// audit row, to the response PII scan, and to the response cache, while the
    /// passthrough emitter still forwards it to the client.
    ///
    /// These are serde idents, so they cannot be generated from
    /// [`crate::api::chat::REASONING_KEYS`] the way every non-streaming site
    /// reads and writes them. `chat_delta_covers_every_reasoning_spelling` is
    /// the link instead: it fails if a spelling is added to that const without a
    /// matching field here. Held raw like `content` and read as text only, so
    /// a non-string value is no reasoning rather than a chunk that fails.
    #[serde(default)]
    reasoning: Option<Value>,
    #[serde(default)]
    reasoning_content: Option<Value>,
    tool_calls: Option<Vec<ChatDeltaToolCall>>,
    /// The model's refusal, in pieces like `content`. Held raw and read as
    /// text only, so no shape of it can fail the chunk.
    #[serde(default)]
    refusal: Option<Value>,
    /// The sources the text cites, where a server streams them on the delta
    /// (the chunk spec has none; the message's `annotations` is the whole
    /// answer's place). Held raw: only its objects are read.
    #[serde(default)]
    annotations: Option<Value>,
}

#[derive(Deserialize)]
struct ChatDeltaToolCall {
    index: Option<usize>,
    id: Option<String>,
    /// `"function"` in the spec's chunk; `"custom"` names a custom call whose
    /// opening delta carries no `custom` object yet.
    r#type: Option<String>,
    function: Option<ChatDeltaFunction>,
    /// A custom (freeform) tool call. The spec's chunk has only the function
    /// form ("Currently, only `function` is supported"); a server streaming a
    /// custom call sends its message form — `custom: {name, input}` — with the
    /// input in pieces.
    custom: Option<ChatDeltaCustom>,
}

#[derive(Deserialize)]
struct ChatDeltaCustom {
    name: Option<String>,
    input: Option<String>,
}

#[derive(Deserialize)]
struct ChatDeltaFunction {
    name: Option<String>,
    arguments: Option<String>,
}

// ── Private serde structs for Responses API SSE events ──

#[derive(Deserialize)]
struct ResponsesDelta {
    delta: Option<String>,
    /// The item the delta is of, by id and by place.
    item_id: Option<String>,
    output_index: Option<usize>,
}

#[derive(Deserialize)]
struct ResponsesArgumentsDone {
    arguments: Option<String>,
    item_id: Option<String>,
    output_index: Option<usize>,
}

#[derive(Deserialize)]
struct ResponsesCustomInputDone {
    input: Option<serde_json::Value>,
    item_id: Option<String>,
    output_index: Option<usize>,
}

#[derive(Deserialize)]
struct ResponsesCompleted {
    response: Option<ResponsesCompletedInner>,
}

#[derive(Deserialize)]
struct ResponsesCompletedInner {
    status: Option<String>,
    usage: Option<ResponsesUsage>,
    error: Option<ResponsesErrorInner>,
    #[serde(default)]
    incomplete_details: Option<ResponsesIncompleteDetails>,
}

#[derive(Deserialize)]
struct ResponsesIncompleteDetails {
    reason: Option<String>,
}

impl ResponsesCompletedInner {
    /// The answer's finish when it states `status` ([`FinishReason::of_responses_status`]).
    fn finish_as(&self, status: &str) -> Option<FinishReason> {
        FinishReason::of_responses_status(status, self.incomplete_details.as_ref().and_then(|d| d.reason.as_deref()))
    }
}

#[derive(Deserialize)]
struct ResponsesUsage {
    input_tokens: Option<u32>,
    output_tokens: Option<u32>,
    total_tokens: Option<u32>,
    #[serde(default)]
    output_tokens_details: Option<ResponsesOutputTokenDetails>,
    #[serde(default)]
    input_tokens_details: Option<ResponsesInputTokenDetails>,
}

#[derive(Deserialize)]
struct ResponsesOutputTokenDetails {
    reasoning_tokens: Option<u32>,
    /// Completion tokens that carried audio. Part of `output_tokens`.
    audio_tokens: Option<u32>,
}

#[derive(Deserialize)]
struct ResponsesInputTokenDetails {
    cached_tokens: Option<u32>,
    /// Prompt tokens that carried audio. Part of `input_tokens`.
    audio_tokens: Option<u32>,
}

/// The Responses `error` streaming event. Its spec shape is flat — `code`,
/// `message`, `param`, `sequence_number` beside `type`; a server nesting them
/// under an `error` key is read too.
#[derive(Deserialize)]
struct ResponsesError {
    message: Option<String>,
    code: Option<String>,
    error: Option<ResponsesErrorInner>,
}

#[derive(Deserialize)]
struct ResponsesErrorInner {
    message: Option<String>,
    code: Option<String>,
}

/// Output item from `response.output_item.added` event.
#[derive(Deserialize)]
struct ResponsesOutputItem {
    item: Option<ResponsesOutputItemInner>,
    output_index: Option<usize>,
}

#[derive(Deserialize)]
struct ResponsesOutputItemInner {
    r#type: Option<String>,
    /// Used by function_call items
    call_id: Option<String>,
    /// Used by mcp_call items (falls back from `id`)
    id: Option<String>,
    name: Option<String>,
    /// The `namespace` a function or custom call's tool belongs to: the call
    /// is read under `<namespace>__<name>` (`api::namespaces`).
    namespace: Option<String>,
    /// MCP server label — tool name may be prefixed with `{server_label}.`
    server_label: Option<String>,
    /// A function or MCP call's arguments, as far as the item states them.
    arguments: Option<String>,
    /// A custom (freeform) tool call's free text. Read loosely: another item
    /// kind may carry an `input` of another shape, which must not make the
    /// whole frame unreadable.
    input: Option<serde_json::Value>,
    /// Base64 image result from `image_generation_call` (on output_item.done)
    result: Option<String>,
}


/// What a frame says beyond its domain events, read in the same parse.
#[derive(Default)]
struct FrameFacts {
    /// A Responses upstream's word that a custom call's text is complete
    /// (`custom_tool_call_input.done`, or the custom item's
    /// `output_item.done`), with the whole text it states.
    custom_call_done: Option<Option<String>>,
    /// A Responses upstream's statement of a function or MCP call's whole
    /// arguments (`…arguments.done`, the item's `output_item.done`).
    call_stated: Option<String>,
    /// The output item a Responses call event is of.
    item: Option<ItemAddress>,
    /// The kind of each answer part the frame carries that no event reads
    /// (a Chat chunk-array `reference`, `image_url`, …), by
    /// [`crate::api::chat::unread_part_kinds`].
    unread_parts: Vec<String>,
    /// The sources an Anthropic answer's text cites in this frame, each as the
    /// upstream wrote it (a `citations_delta`'s `citation`, or a text block
    /// opened with its `citations`).
    citations: Vec<serde_json::Value>,
    /// The frame names sources the record does not keep (a Chat delta's
    /// `annotations`).
    cites_unrecorded: bool,
}

/// The output item a Responses event names, by its place in the response's
/// `output` (`output_index`) and by its id (`item_id`; the item's own `id`
/// where the frame opens it). A client applies a delta to the item it names —
/// the OpenAI SDKs by `output_index`, others by id — never to the item opened
/// last, so the stream places it by the same address.
struct ItemAddress {
    output_index: Option<usize>,
    item_id: Option<String>,
    /// The frame opens the item (`output_item.added`).
    opens: bool,
}

/// A Responses response's call items: each one's id, by its `output_index`
/// (or by the key it was opened under without one, see `UNINDEXED`), and the
/// place later named for an item opened without one.
#[derive(Default)]
struct ResponsesItems {
    items: std::collections::BTreeMap<usize, Option<String>>,
    places: std::collections::BTreeMap<usize, usize>,
}

impl ResponsesItems {
    /// Where an item opened without an `output_index` is kept: past any index
    /// a response states, so it is addressed by its id alone.
    const UNINDEXED: usize = usize::MAX / 2;

    /// The upstream index an event naming `item` is placed at — the item's
    /// `output_index` — or `None` where it names no item: none at all, an id
    /// no call item carries, or an index and an id of two different items.
    /// An event only a client's own rule could place is placed nowhere, so no
    /// reader gives its bytes to a call the client does not.
    fn place(&mut self, item: &ItemAddress) -> Option<usize> {
        if item.opens {
            let index = item.output_index.unwrap_or(Self::UNINDEXED + self.items.len());
            self.items.insert(index, item.item_id.clone());
            return Some(index);
        }
        let by_id = item
            .item_id
            .as_deref()
            .and_then(|id| self.items.iter().find(|(_, known)| known.as_deref() == Some(id)).map(|(index, _)| *index));
        let named = item.output_index.map(|index| self.places.get(&index).copied().unwrap_or(index));
        match (named, by_id) {
            (Some(index), Some(of_id)) if index == of_id => Some(index),
            // An item opened without its place, named by its id and a place
            // no item holds: that place is its from now on.
            (Some(index), Some(of_id)) if of_id >= Self::UNINDEXED && !self.items.contains_key(&index) => {
                self.places.insert(index, of_id);
                Some(of_id)
            }
            (Some(_), Some(_)) => None,
            // An id that the item at the index does not carry names another.
            (Some(index), None) => match (&item.item_id, self.items.get(&index)) {
                (Some(_), Some(Some(_))) => None,
                _ => Some(index),
            },
            (None, of_id) => of_id,
        }
    }

    fn clear(&mut self) {
        self.items.clear();
        self.places.clear();
    }
}

/// A stream's parser: [`parse_domain_event`] for each frame, plus what only
/// the whole stream knows — where a custom (freeform) tool call's text starts
/// and ends. The per-frame parse gives each piece of that text escaped, marked
/// `CallArguments::FreeformPiece` — the wire's own word that the call is
/// custom, which every reader downstream acts on; this wraps them into the
/// domain's `{"input": <text>}`, per call:
/// - calls are told apart by
///   [`CallNumbering`](crate::pipeline::response_blocks::CallNumbering) — the
///   rule every reader shares — so a server repeating the name, or sending the
///   name first and the id later, is one call, and parallel calls whose
///   deltas interleave each get their own number and their own text;
/// - a call's arguments are opened once, on its first piece, and closed
///   exactly once with [`DomainEvent::FreeformCallEnd`]: where the upstream
///   says the text is complete (Responses `custom_tool_call_input.done`, or
///   the item's `output_item.done` when that comes first or alone), where a
///   new call starts at its index, before any content that is not a call
///   (text, reasoning, an error, the finish — a Chat call has no end event),
///   and at [`Self::finish`] when the stream ends with it open. A usage count
///   is not content: a server reporting it on every chunk (vLLM's continuous
///   usage) would otherwise close a call after its first piece;
/// - where the upstream's closing word carries the whole text (Responses
///   states it on both done events) and the pieces streamed fell short of it,
///   the rest is read from there before the close;
/// - a piece of a call whose arguments are closed (a lax server re-sending
///   after its own done event, a call continued after other content) is
///   marked `CallArguments::FreeformLate`: no reader appends it to arguments
///   already closed. A delta of no call at all (an Anthropic
///   `server_tool_use` block's input, a piece after every call retired) keeps
///   no upstream index, which could be another call's number: it is numbered
///   [`DomainEvent::NO_CALL`], and every reader sets it aside;
/// - one parser reads a client stream's every upstream response (each round
///   of an agent loop): [`Self::finish`] ends a response, retiring its calls,
///   so the next numbers its calls after them and the audit — which records
///   calls by number — never merges two rounds' calls.
///
/// Every consumer then reads each call's arguments as one whole JSON value,
/// with nothing after the close. The audit and the Chat, Responses and Gemini
/// clients keep interleaved parallel calls each whole; the block accumulator
/// (policy, when it holds calls) and the Anthropic builder hold one call at a
/// time — a call is read, or its block closed, when the next one starts, and
/// its later pieces are withheld: by the accumulator with an injection block
/// and a notice to the client, by the Anthropic builder with a warning.
/// Locked by
/// `a_custom_call_the_upstream_never_closes_is_read_whole`,
/// `a_chat_custom_call_restated_on_every_delta_is_one_call`,
/// `interleaved_parallel_calls_keep_each_custom_calls_text_whole`,
/// `a_custom_call_whose_text_comes_only_with_its_done_item_is_read`,
/// `a_chat_custom_tool_call_is_recorded_as_a_tool_call`,
/// `usage_on_every_chunk_does_not_end_a_custom_call`,
/// `a_piece_after_a_custom_calls_end_is_withheld_and_said_so`,
/// `a_round_cut_short_leaves_no_call_open_for_the_next` and
/// `a_stray_piece_belongs_to_no_call`.
pub struct StreamParser {
    version: ApiVersion,
    /// The stream's calls, numbered by the rule every reader shares.
    calls: crate::pipeline::response_blocks::CallNumbering,
    /// The freeform calls, by number: whether their arguments are open, and
    /// the escaped text their pieces gave so far.
    freeform: std::collections::BTreeMap<usize, (bool, String)>,
    /// The server tools' calls, by number: their input deltas are marked
    /// `CallArguments::ServerTool` like their opening.
    server_tools: std::collections::BTreeSet<usize>,
    /// The calls to a Responses built-in tool the client runs, by number:
    /// every delta placed on one is marked `CallArguments::ClientBuiltin` like
    /// its opening.
    builtins: std::collections::BTreeMap<usize, crate::api::domain::ClientBuiltin>,
    /// A Responses upstream's call items, by the address its events name.
    items: ResponsesItems,
    /// The arguments each function or MCP call's deltas gave so far, by
    /// number — what the upstream's statement of the whole arguments is read
    /// against.
    streamed: std::collections::BTreeMap<usize, String>,
    /// The frame being numbered is a call event naming no item: it belongs to
    /// no call.
    unaddressed: bool,
    /// Every kind of answer part the stream carried that no event reads — what
    /// a translated client is not sent.
    unread_parts: std::collections::BTreeSet<String>,
    /// The sources the answer's text cites, read since the last
    /// [`Self::take_citations`].
    citations: Vec<serde_json::Value>,
    /// The stream named sources the record does not keep — see
    /// [`Self::cites_unrecorded`].
    cites_unrecorded: bool,
    /// The request whose answer this is, where the parser gives a Gemini call
    /// that opens with no id the gateway's ([`Self::identifying_calls`]).
    request_id: Option<uuid::Uuid>,
    /// The ids given the frame being read's calls, each by its place among
    /// the frame's calls ([`Self::take_settled_ids`]).
    settled: Vec<(usize, String)>,
}

impl StreamParser {
    pub fn new(version: ApiVersion) -> Self {
        Self {
            version,
            calls: crate::pipeline::response_blocks::CallNumbering::for_upstream(version),
            freeform: std::collections::BTreeMap::new(),
            server_tools: std::collections::BTreeSet::new(),
            builtins: std::collections::BTreeMap::new(),
            items: ResponsesItems::default(),
            streamed: std::collections::BTreeMap::new(),
            unaddressed: false,
            unread_parts: std::collections::BTreeSet::new(),
            citations: Vec::new(),
            cites_unrecorded: false,
            request_id: None,
            settled: Vec::new(),
        }
    }

    /// Read request `request_id`'s answer, giving each Gemini call that opens
    /// with no id the gateway's ([`crate::api::call_ids`]): every reader
    /// downstream — policy, the audit, each client's emitter — reads that id.
    /// The other protocols' specs require every call's id.
    pub fn identifying_calls(mut self, request_id: uuid::Uuid) -> Self {
        self.request_id = Some(request_id);
        self
    }

    /// The ids given the calls the last frame read opened with none, each by
    /// its place among the frame's calls — what
    /// [`crate::api::call_ids::give_call_ids`] gives the frame a pass-through
    /// client reads.
    pub fn take_settled_ids(&mut self) -> Vec<(usize, String)> {
        std::mem::take(&mut self.settled)
    }

    /// The kinds of answer part the stream carried so far that no event reads.
    pub fn unread_parts(&self) -> &std::collections::BTreeSet<String> {
        &self.unread_parts
    }

    /// Whether the stream named sources the record does not keep (a Chat
    /// delta's `annotations`, which the chunk spec does not define): the
    /// answer cites, though [`Self::take_citations`] gives none of them.
    pub fn cites_unrecorded(&self) -> bool {
        self.cites_unrecorded
    }

    /// The sources the answer's text cites that the frames read since the
    /// last call carried — taken frame by frame, so a client gone mid-stream
    /// leaves the audit every one read.
    pub fn take_citations(&mut self) -> Vec<serde_json::Value> {
        std::mem::take(&mut self.citations)
    }

    /// The domain events `event` carries, with each freeform call's arguments
    /// opened and closed where the stream starts and ends the call.
    pub fn parse(&mut self, event: &SseEvent) -> Vec<DomainEvent> {
        self.settled.clear();
        let mut facts = FrameFacts::default();
        let mut parsed = parse_frame(event, self.version, &mut facts);
        self.unread_parts.extend(std::mem::take(&mut facts.unread_parts));
        self.cites_unrecorded |= facts.cites_unrecorded;
        self.citations.append(&mut facts.citations);
        // A Responses call event is placed at the item it names.
        let at = facts.item.as_ref().map(|item| self.items.place(item));
        if let Some(at) = at {
            for e in &mut parsed {
                if let DomainEvent::ToolCallDelta { index, .. } = e {
                    match at {
                        Some(k) => *index = k,
                        None => self.unaddressed = true,
                    }
                }
            }
        }
        let mut out = self.number(parsed);
        self.unaddressed = false;
        // The upstream's statement of a call's whole arguments: what its
        // deltas did not give is the call's rest — read, like every piece, by
        // the audit and policy. A statement that is no extension of what was
        // streamed adds nothing (a pass-through client is given what was
        // streamed, see `PassthroughPosition`).
        if let Some(stated) = facts.call_stated
            && let Some(Some(k)) = at
            && let Some(n) = self.calls.open_at(k)
        {
            let streamed = self.streamed.entry(n).or_default();
            if let Some(rest) = stated.strip_prefix(streamed.as_str()).filter(|r| !r.is_empty()) {
                let rest = rest.to_string();
                streamed.push_str(&rest);
                let form = match self.builtins.get(&n) {
                    Some(builtin) => crate::api::domain::CallArguments::ClientBuiltin(*builtin),
                    None if self.server_tools.contains(&n) => crate::api::domain::CallArguments::ServerTool,
                    None => crate::api::domain::CallArguments::Json,
                };
                out.push(DomainEvent::ToolCallDelta { index: n, id: None, function_name: None, arguments_delta: rest, form });
            }
        }
        if let Some(whole) = facts.custom_call_done
            && let Some(Some(k)) = at
            && let Some(n) = self.calls.open_at(k)
            && let Some((true, streamed)) = self.freeform.get(&n)
        {
            // The upstream's closing word states the whole text; what the
            // pieces did not give is read from it.
            if let Some(whole) = whole {
                let escaped = crate::api::domain_request::freeform_args_piece(&whole);
                if let Some(rest) = escaped.strip_prefix(streamed.as_str()).filter(|r| !r.is_empty()) {
                    out.push(DomainEvent::ToolCallDelta {
                        index: n,
                        id: None,
                        function_name: None,
                        arguments_delta: rest.to_string(),
                        form: crate::api::domain::CallArguments::FreeformPiece,
                    });
                }
            }
            out.extend(self.close(n));
        }
        out
    }

    /// The stream's reading of one frame's parsed events: each call delta
    /// given the stream's number for its call, each freeform call's
    /// arguments opened and closed where the stream starts and ends it.
    pub(crate) fn number(&mut self, parsed: Vec<DomainEvent>) -> Vec<DomainEvent> {
        use crate::pipeline::response_blocks::CallSlot;
        let mut out = Vec::with_capacity(parsed.len() + 1);
        let mut deltas = 0usize;
        for mut e in parsed {
            let DomainEvent::ToolCallDelta { index, id, function_name, arguments_delta, form } = &mut e else {
                // Content that is not a call ends every freeform call still
                // open; a usage count is not content. The finish ends the
                // response's calls.
                if !matches!(e, DomainEvent::Usage(_)) {
                    out.extend(self.close_all());
                }
                if matches!(e, DomainEvent::Done { .. }) {
                    self.calls.finish_response();
                    self.freeform.clear();
                    self.items.clear();
                    self.streamed.clear();
                }
                out.push(e);
                continue;
            };
            let delta_at = deltas;
            deltas += 1;
            // A call event naming no item is no call's: its bytes are withheld.
            if self.unaddressed {
                tracing::warn!("a tool-call delta names no item the response opened; withheld");
                *index = DomainEvent::NO_CALL;
                out.push(e);
                continue;
            }
            let is_piece = *form == crate::api::domain::CallArguments::FreeformPiece;
            // A call starting at an index closes the one open there.
            let replaced = self.calls.open_at(*index);
            let slot = self.calls.place(*index, id.as_deref(), function_name.as_deref());
            // Every reader downstream addresses the call by the stream's own
            // number for it — 0, 1, 2 … in the order calls open — never the
            // upstream's index, which a Responses upstream sets to 0 for
            // every call. A delta of no call (an Anthropic `server_tool_use`
            // block's input, text after every call retired) keeps no upstream
            // index either: that could be another call's number.
            *index = match slot {
                CallSlot::Starts(n) | CallSlot::Continues(n) | CallSlot::Late(Some(n)) => n,
                CallSlot::Late(None) => DomainEvent::NO_CALL,
            };
            // A Gemini call opening with no id is given the gateway's, the one
            // every reader downstream reads. A Gemini call arrives whole, in
            // one delta.
            if let (CallSlot::Starts(n), Some(request_id)) = (slot, self.request_id)
                && self.version == ApiVersion::GoogleGemini
                && id.as_deref().is_none_or(str::is_empty)
            {
                let given = crate::api::call_ids::gateway_call_id(request_id, n);
                self.settled.push((delta_at, given.clone()));
                *id = Some(given);
            }
            // A call is a server tool's only as it starts. Every delta placed
            // on one is its input, however it reads; a delta calling itself a
            // server tool's but placed on a client's call is that call's —
            // policy reads it.
            if let CallSlot::Starts(n) = slot {
                match *form {
                    crate::api::domain::CallArguments::ServerTool => {
                        self.server_tools.insert(n);
                    }
                    crate::api::domain::CallArguments::ClientBuiltin(builtin) => {
                        self.builtins.insert(n, builtin);
                    }
                    _ => {}
                }
            }
            if let CallSlot::Starts(n) | CallSlot::Continues(n) | CallSlot::Late(Some(n)) = slot {
                // A call is a built-in tool's, like a server tool's, only as it
                // starts: every delta placed on it is its own, and one calling
                // itself either but placed on another call is that call's.
                if let Some(builtin) = self.builtins.get(&n) {
                    *form = crate::api::domain::CallArguments::ClientBuiltin(*builtin);
                } else if self.server_tools.contains(&n) {
                    *form = crate::api::domain::CallArguments::ServerTool;
                } else if matches!(
                    *form,
                    crate::api::domain::CallArguments::ServerTool | crate::api::domain::CallArguments::ClientBuiltin(_)
                ) {
                    *form = crate::api::domain::CallArguments::Json;
                }
                // A Responses upstream states a call's whole arguments at its
                // end: kept to read that statement against.
                if self.version == ApiVersion::Responses
                    && matches!(
                        *form,
                        crate::api::domain::CallArguments::Json
                            | crate::api::domain::CallArguments::ServerTool
                            | crate::api::domain::CallArguments::ClientBuiltin(_)
                    )
                {
                    self.streamed.entry(n).or_default().push_str(arguments_delta);
                }
            }
            match slot {
                CallSlot::Starts(n) => {
                    if let Some(prev) = replaced {
                        out.extend(self.close(prev));
                    }
                    if is_piece {
                        self.freeform.insert(n, (true, arguments_delta.clone()));
                        arguments_delta.insert_str(0, crate::api::domain_request::FREEFORM_ARGS_OPEN);
                    }
                }
                CallSlot::Continues(n) if is_piece => match self.freeform.get_mut(&n) {
                    Some((true, escaped)) => escaped.push_str(arguments_delta),
                    // The call's first piece of text (its opening delta named
                    // the call alone): its arguments open here.
                    None => {
                        self.freeform.insert(n, (true, arguments_delta.clone()));
                        arguments_delta.insert_str(0, crate::api::domain_request::FREEFORM_ARGS_OPEN);
                    }
                    // Its arguments are closed: nothing may be appended to them.
                    Some((false, _)) => {
                        tracing::warn!(call = n, "custom tool call text arrived after the call's end");
                        *form = crate::api::domain::CallArguments::FreeformLate;
                    }
                },
                CallSlot::Late(n) if is_piece => {
                    tracing::warn!(call = ?n, "custom tool call text arrived after the call's end");
                    *form = crate::api::domain::CallArguments::FreeformLate;
                }
                CallSlot::Continues(_) | CallSlot::Late(_) => {}
            }
            out.push(e);
        }
        out
    }

    /// The upstream response is over: the end of every freeform call it left
    /// open, and its calls retired, so the next response (an agent-loop round
    /// read by the same parser) numbers its calls after them and never
    /// continues one of them.
    pub fn finish(&mut self) -> Vec<DomainEvent> {
        let ends = self.close_all();
        self.calls.finish_response();
        self.freeform.clear();
        self.items.clear();
        self.streamed.clear();
        ends
    }

    /// End freeform call `n`, if its arguments are open.
    fn close(&mut self, n: usize) -> Option<DomainEvent> {
        let (open, _) = self.freeform.get_mut(&n)?;
        std::mem::replace(open, false).then_some(DomainEvent::FreeformCallEnd { index: n })
    }

    fn close_all(&mut self) -> Vec<DomainEvent> {
        let open: Vec<usize> = self.freeform.iter().filter(|(_, (open, _))| *open).map(|(n, _)| *n).collect();
        open.into_iter().filter_map(|n| self.close(n)).collect()
    }
}

/// Parse an SSE event's JSON data into typed `DomainEvent`s.
///
/// Returns an empty vec for events that don't map to a domain event (e.g. keep-alives,
/// unrecognized event types, or malformed JSON).
/// May return multiple events (e.g. `response.completed` emits both Usage and Done).
pub fn parse_domain_event(event: &SseEvent, version: ApiVersion) -> Vec<DomainEvent> {
    parse_frame(event, version, &mut FrameFacts::default())
}

/// [`parse_domain_event`], also saying — in `facts`, from the same parse —
/// what the frame says beyond its events.
fn parse_frame(event: &SseEvent, version: ApiVersion, facts: &mut FrameFacts) -> Vec<DomainEvent> {
    if event.is_done() {
        return vec![]; // [DONE] sentinel is handled separately
    }
    // A frame naming its kind only in its data is read as that kind, for
    // every reader (the read loop names it in place before this).
    let named;
    let event = if event.event_type.is_none() && matches!(version, ApiVersion::AnthropicMessages | ApiVersion::Responses) {
        named = {
            let mut e = event.clone();
            e.name_from_data(version);
            e
        };
        &named
    } else {
        event
    };

    match version {
        ApiVersion::ChatCompletions => parse_chat_completions_event(event, facts),
        ApiVersion::Responses => parse_responses_event(event, facts),
        ApiVersion::AnthropicMessages => parse_anthropic_sse_event(event, facts),
        ApiVersion::GoogleGemini => parse_gemini_event(event),
    }
}

fn parse_chat_completions_event(event: &SseEvent, facts: &mut FrameFacts) -> Vec<DomainEvent> {
    let chunk: ChatChunk = match serde_json::from_str(&event.data) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("malformed ChatCompletions SSE chunk: {e}");
            return vec![];
        }
    };
    if let Some(error) = chunk.error {
        return vec![error.into_event(&event.data)];
    }

    let mut events = Vec::new();
    let choice = chunk.choices.first();

    // Content first, then what ends the stream. One chunk can carry both —
    // Ollama and vLLM put the last text beside `finish_reason`, and a delta can
    // hold reasoning and text, or several tool calls, at once — and every piece
    // is content the audit, the response policy and a translated client must
    // see, in the order the model wrote it.
    if let Some(delta) = choice.and_then(|c| c.delta.as_ref()) {
        // Reasoning/thinking delta — either spelling, whichever carries text.
        // Picking on presence alone would let a provider that sends both (one
        // of them blank) short-circuit onto the empty one and drop the delta.
        if let Some(reasoning) = [
            delta.reasoning.as_ref().and_then(Value::as_str),
            delta.reasoning_content.as_ref().and_then(Value::as_str),
        ]
        .into_iter()
        .flatten()
        .find(|s| !s.is_empty())
        {
            events.push(DomainEvent::ReasoningDelta(reasoning.to_string()));
        }
        // Sources a server streams on the delta, though the chunk spec has
        // none: their meaning per chunk (each one's own, or all so far) is not
        // defined, so they are not recorded — the answer is marked as citing
        // (the response cache keeps none such), and a translated client,
        // which has no channel for them, is told.
        if let Some(Value::Array(annotations)) = &delta.annotations
            && annotations.iter().any(Value::is_object)
        {
            facts.cites_unrecorded = true;
            facts.unread_parts.push("citation".to_string());
        }
        match &delta.content {
            Some(Value::String(content)) if !content.is_empty() => {
                events.push(DomainEvent::TextDelta(content.clone()));
            }
            // A chunk array: one event per chunk carrying text, in array
            // order. `split_chat_chunk` pairs the n-th content event with the
            // n-th such chunk through the same classifier.
            Some(Value::Array(chunks)) => {
                use crate::api::chat::{chunk_text, ChunkKind};
                facts.unread_parts.extend(crate::api::chat::unread_part_kinds(chunks).map(str::to_string));
                for (kind, text) in chunks.iter().filter_map(chunk_text) {
                    match kind {
                        ChunkKind::Text => events.push(DomainEvent::TextDelta(text.into_owned())),
                        ChunkKind::Thinking => events.push(DomainEvent::ReasoningDelta(text.into_owned())),
                        ChunkKind::Other => {}
                    }
                }
            }
            _ => {}
        }
        // The refusal after the content: a frame left whole rides its first
        // event, which a script rewriting the text must be the one to own.
        if let Some(refusal) = crate::api::chat::refusal_member(delta.refusal.as_ref()) {
            events.push(DomainEvent::RefusalDelta(refusal.to_string()));
        }
        // An empty id or name names nothing: some servers send `"id": ""` on
        // every delta after the first, and reading it as an id would start a
        // new call in the middle of one.
        let named = |s: &Option<String>| s.clone().filter(|v| !v.is_empty());
        for (position, tc) in delta.tool_calls.iter().flatten().enumerate() {
            let index = tc.index.unwrap_or(position);
            let id = named(&tc.id);
            // A custom call's free text is the domain's `{"input": <text>}`:
            // each delta gives an escaped piece of it, and [`StreamParser`]
            // opens and closes the arguments where the stream starts and ends
            // the call.
            // A delta typed `custom` is one of a custom call however little
            // it carries — its opening may name the call's kind alone.
            if tc.custom.is_some() || tc.r#type.as_deref() == Some("custom") {
                let custom = tc.custom.as_ref();
                events.push(DomainEvent::ToolCallDelta {
                    index,
                    id,
                    function_name: custom.and_then(|c| named(&c.name)),
                    arguments_delta: crate::api::domain_request::freeform_args_piece(
                        custom.and_then(|c| c.input.as_deref()).unwrap_or_default(),
                    ),
                    form: crate::api::domain::CallArguments::FreeformPiece,
                });
                continue;
            }
            events.push(DomainEvent::ToolCallDelta {
                index,
                id,
                function_name: tc.function.as_ref().and_then(|f| named(&f.name)),
                arguments_delta: tc
                    .function
                    .as_ref()
                    .and_then(|f| f.arguments.clone())
                    .unwrap_or_default(),
                form: crate::api::domain::CallArguments::Json,
            });
        }
    }

    // A non-null finish_reason means the stream is finishing for this choice.
    // Some upstreams (e.g. Ollama, local mocks) send finish_reason + usage on
    // the same chunk, so both are collected.
    if let Some(reason) = choice.and_then(|c| c.finish_reason.as_ref()) {
        events.push(DomainEvent::Done {
            finish_reason: Some(FinishReason::normalize(reason)),
            native_finish_reason: Some(reason.clone()),
        });
    }

    // Usage rides the last chunk (with `stream_options.include_usage` on
    // OpenAI; unasked on Mistral). Read by the same reader as a whole answer's.
    if let Some(usage) = chunk.usage.as_ref().filter(|u| u.is_object()) {
        events.push(DomainEvent::Usage(super::chat::usage_of(usage)));
    }

    events
}

/// A Responses `mcp_call`'s tool name without its server's label: the item
/// may name the tool `{server_label}.{tool}` (`repo_browser.glob` → `glob`).
pub(crate) fn mcp_tool_name(name: &str, server_label: Option<&str>) -> String {
    server_label
        .and_then(|label| name.strip_prefix(label)?.strip_prefix('.'))
        .unwrap_or(name)
        .to_string()
}

/// The built-in tool whose call a Responses streaming event of type `kind`
/// streams a piece of: a shell call's commands (`shell_call_command.*`), a
/// patch's diff (`apply_patch_call_operation_diff.*`).
pub(crate) fn builtin_stream_frame(kind: &str) -> Option<crate::api::domain::ClientBuiltin> {
    if kind.starts_with("response.shell_call_command.") {
        Some(crate::api::domain::ClientBuiltin::Shell)
    } else if kind.starts_with("response.apply_patch_call_operation_diff.") {
        Some(crate::api::domain::ClientBuiltin::ApplyPatch)
    } else {
        None
    }
}

fn parse_responses_event(event: &SseEvent, facts: &mut FrameFacts) -> Vec<DomainEvent> {
    let Some(event_type) = event.event_type.as_deref() else {
        return vec![];
    };

    match event_type {
        "response.output_text.delta" | "response.content_part.delta" => {
            let delta: ResponsesDelta = match serde_json::from_str(&event.data) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("malformed Responses delta: {e}");
                    return vec![];
                }
            };
            delta
                .delta
                .map(|d| vec![DomainEvent::TextDelta(d)])
                .unwrap_or_default()
        }
        "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
            let delta: ResponsesDelta = match serde_json::from_str(&event.data) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("malformed Responses reasoning delta: {e}");
                    return vec![];
                }
            };
            delta
                .delta
                .filter(|d| !d.is_empty())
                .map(|d| vec![DomainEvent::ReasoningDelta(d)])
                .unwrap_or_default()
        }
        // A source the answer's text cites: read beside the text, never into
        // it; a translated client has no channel for it.
        "response.output_text.annotation.added" => {
            if let Some(annotation) = serde_json::from_str::<Value>(&event.data)
                .ok()
                .and_then(|mut v| v.get_mut("annotation").map(Value::take))
                .filter(Value::is_object)
            {
                facts.citations.push(annotation);
                facts.unread_parts.push("citation".to_string());
            }
            vec![]
        }
        "response.refusal.delta" => {
            let delta: ResponsesDelta = match serde_json::from_str(&event.data) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("malformed Responses refusal delta: {e}");
                    return vec![];
                }
            };
            delta
                .delta
                .filter(|d| !d.is_empty())
                .map(|d| vec![DomainEvent::RefusalDelta(d)])
                .unwrap_or_default()
        }
        "response.output_item.added" => {
            let item: ResponsesOutputItem = match serde_json::from_str(&event.data) {
                Ok(i) => i,
                Err(e) => {
                    tracing::warn!("malformed Responses output_item.added: {e}");
                    return vec![];
                }
            };
            let Some(mut inner) = item.item else {
                return vec![];
            };
            // A call to a namespace's member is read by its flat name, as the
            // request declared it (`api::namespaces`).
            if let (Some(ns), Some(name)) = (inner.namespace.as_deref().filter(|ns| !ns.is_empty()), inner.name.as_deref()) {
                inner.name = Some(crate::api::namespaces::flat_name(ns, name));
            }
            // A call item opens a call: the client's (`function_call`,
            // `custom_tool_call`, or a built-in tool's the client runs — a
            // shell command, a patch, a computer action), or one on a remote
            // MCP server the upstream runs itself (`mcp_call`). The other
            // items a server runs — a web, file or tool search, the code
            // interpreter, image generation — carry no arguments of a call. A
            // call item is addressed by its place and its id from here on.
            let builtin = inner.r#type.as_deref().and_then(crate::api::domain::ClientBuiltin::of_item_type);
            if builtin.is_some() || matches!(inner.r#type.as_deref(), Some("function_call" | "custom_tool_call" | "mcp_call")) {
                facts.item = Some(ItemAddress { output_index: item.output_index, item_id: inner.id.clone(), opens: true });
            }
            // A built-in tool's call opens named by its item type, with no
            // arguments: its payload is read whole from the item's done, the
            // upstream's statement of it — an opening payload may be one the
            // stream goes on to fill (a shell call's commands), which the done
            // would not extend.
            // A shell call in a hosted container is the server's to run, like
            // an MCP call: recorded as that server tool's call, never held.
            if let Some(builtin) = builtin {
                let hosted = builtin == crate::api::domain::ClientBuiltin::Shell
                    && serde_json::from_str::<serde_json::Value>(&event.data)
                        .ok()
                        .and_then(|v| v.get("item").map(crate::api::domain::ClientBuiltin::is_hosted_shell))
                        .unwrap_or(false);
                let form = if hosted {
                    crate::api::domain::CallArguments::ServerTool
                } else {
                    crate::api::domain::CallArguments::ClientBuiltin(builtin)
                };
                return vec![DomainEvent::ToolCallDelta {
                    index: 0,
                    id: inner.call_id.or(inner.id),
                    function_name: Some(builtin.tool_name().to_string()),
                    arguments_delta: String::new(),
                    form,
                }];
            }
            match inner.r#type.as_deref() {
                // Arguments the item states as it opens are its first piece.
                Some("function_call") => {
                    vec![DomainEvent::ToolCallDelta {
                        index: 0,
                        id: inner.call_id,
                        function_name: inner.name,
                        arguments_delta: inner.arguments.unwrap_or_default(),
                        form: crate::api::domain::CallArguments::Json,
                    }]
                }
                // A custom (freeform) tool call streams free text, which the
                // domain carries as `{"input": <text>}`: this and each
                // `custom_tool_call_input.delta` give an escaped piece of it,
                // and [`StreamParser`] opens and closes the arguments around
                // them.
                Some("custom_tool_call") => {
                    let text = inner.input.as_ref().and_then(serde_json::Value::as_str).unwrap_or_default();
                    vec![DomainEvent::ToolCallDelta {
                        index: 0,
                        id: inner.call_id,
                        function_name: inner.name,
                        arguments_delta: crate::api::domain_request::freeform_args_piece(text),
                        form: crate::api::domain::CallArguments::FreeformPiece,
                    }]
                }
                // Its input is that server tool's, never a client's call: the
                // audit records it, and no client is given it to run.
                Some("mcp_call") => {
                    let tool_name = inner.name.as_deref().map(|name| mcp_tool_name(name, inner.server_label.as_deref()));
                    vec![DomainEvent::ToolCallDelta {
                        index: 0,
                        id: inner.id,
                        function_name: tool_name,
                        arguments_delta: inner.arguments.unwrap_or_default(),
                        form: crate::api::domain::CallArguments::ServerTool,
                    }]
                }
                Some("image_generation_call") => {
                    vec![DomainEvent::ImageGeneration {
                        index: 0,
                        result_base64: None,
                    }]
                }
                _ => vec![],
            }
        }
        // Image generation done — extract final base64 result
        "response.output_item.done" => {
            let item: ResponsesOutputItem = match serde_json::from_str(&event.data) {
                Ok(i) => i,
                Err(e) => {
                    tracing::warn!("malformed Responses output_item.done: {e}");
                    return vec![];
                }
            };
            let Some(inner) = item.item else {
                return vec![];
            };
            match inner.r#type.as_deref() {
                Some("image_generation_call") => vec![DomainEvent::ImageGeneration {
                    index: 0,
                    result_base64: inner.result,
                }],
                Some("custom_tool_call") => {
                    facts.custom_call_done = Some(inner.input.as_ref().and_then(serde_json::Value::as_str).map(str::to_string));
                    facts.item = Some(ItemAddress { output_index: item.output_index, item_id: inner.id, opens: false });
                    vec![]
                }
                // The item states the call's whole arguments: what the deltas
                // did not stream is read from there.
                Some("function_call" | "mcp_call") => {
                    facts.call_stated = inner.arguments;
                    facts.item = Some(ItemAddress { output_index: item.output_index, item_id: inner.id, opens: false });
                    vec![]
                }
                // A built-in tool's call: its payload, which the done states
                // whole, is the call's arguments.
                Some(kind) if let Some(builtin) = crate::api::domain::ClientBuiltin::of_item_type(kind) => {
                    facts.call_stated = serde_json::from_str::<serde_json::Value>(&event.data)
                        .ok()
                        .and_then(|v| v.get("item").map(|item| builtin.arguments(item)));
                    facts.item = Some(ItemAddress { output_index: item.output_index, item_id: inner.id, opens: false });
                    vec![]
                }
                _ => vec![],
            }
        }
        // A shell call's commands, or a patch's diff, as they stream: the
        // bytes ride the call they name, so a client is sent them only once
        // policy has read the call. Its arguments are what its done states.
        kind if let Some(builtin) = builtin_stream_frame(kind) => {
            let at = serde_json::from_str::<ResponsesDelta>(&event.data).ok();
            facts.item = Some(ItemAddress {
                output_index: at.as_ref().and_then(|d| d.output_index),
                item_id: at.and_then(|d| d.item_id),
                opens: false,
            });
            vec![DomainEvent::ToolCallDelta {
                index: 0,
                id: None,
                function_name: None,
                arguments_delta: String::new(),
                form: crate::api::domain::CallArguments::ClientBuiltin(builtin),
            }]
        }
        "response.custom_tool_call_input.done" => {
            // The whole text rides `input`; read loosely, like an item's.
            let done = serde_json::from_str::<ResponsesCustomInputDone>(&event.data).ok();
            facts.item = done.as_ref().map(|d| ItemAddress { output_index: d.output_index, item_id: d.item_id.clone(), opens: false });
            facts.custom_call_done = Some(done.and_then(|d| d.input.as_ref().and_then(serde_json::Value::as_str).map(str::to_string)));
            vec![]
        }
        "response.custom_tool_call_input.delta" => {
            let delta: ResponsesDelta = match serde_json::from_str(&event.data) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("malformed Responses custom tool input delta: {e}");
                    return vec![];
                }
            };
            facts.item = Some(ItemAddress { output_index: delta.output_index, item_id: delta.item_id, opens: false });
            vec![DomainEvent::ToolCallDelta {
                index: 0,
                id: None,
                function_name: None,
                arguments_delta: crate::api::domain_request::freeform_args_piece(
                    delta.delta.as_deref().unwrap_or_default(),
                ),
                form: crate::api::domain::CallArguments::FreeformPiece,
            }]
        }
        "response.function_call_arguments.delta" => {
            let delta: ResponsesDelta = match serde_json::from_str(&event.data) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("malformed Responses function delta: {e}");
                    return vec![];
                }
            };
            facts.item = Some(ItemAddress { output_index: delta.output_index, item_id: delta.item_id, opens: false });
            vec![DomainEvent::ToolCallDelta {
                index: 0,
                id: None,
                function_name: None,
                arguments_delta: delta.delta.unwrap_or_default(),
                form: crate::api::domain::CallArguments::Json,
            }]
        }
        // An MCP call's input: [`StreamParser`] places it on the item it
        // names, and marks it that server tool's only where that item is one.
        "response.mcp_call_arguments.delta" => {
            let delta: ResponsesDelta = match serde_json::from_str(&event.data) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("malformed Responses MCP call delta: {e}");
                    return vec![];
                }
            };
            facts.item = Some(ItemAddress { output_index: delta.output_index, item_id: delta.item_id, opens: false });
            vec![DomainEvent::ToolCallDelta {
                index: 0,
                id: None,
                function_name: None,
                arguments_delta: delta.delta.unwrap_or_default(),
                form: crate::api::domain::CallArguments::ServerTool,
            }]
        }
        // The call's whole arguments: what the deltas did not stream is read
        // from here, on the item it names.
        "response.mcp_call_arguments.done" |
        "response.function_call_arguments.done" => {
            if let Ok(done) = serde_json::from_str::<ResponsesArgumentsDone>(&event.data) {
                facts.call_stated = done.arguments;
                facts.item = Some(ItemAddress { output_index: done.output_index, item_id: done.item_id, opens: false });
            }
            vec![]
        }
        // Image generation streaming — pass through to client, no domain event needed.
        // The final image is captured via output_item.done above.
        "response.image_generation_call.partial_image" |
        "response.image_generation_call.generating" => {
            vec![]
        }
        "response.completed" => {
            let completed: ResponsesCompleted = match serde_json::from_str(&event.data) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("malformed Responses completed: {e}");
                    return vec![];
                }
            };
            let Some(inner) = completed.response else {
                tracing::warn!("response.completed event missing response field");
                return vec![DomainEvent::Done {
                    finish_reason: Some(FinishReason::Error),
                    native_finish_reason: Some("missing_response".to_string()),
                }];
            };
            // A response stating no status reads as completed, as a whole
            // body does (`translate::responses_answer_finish`).
            let finish_reason = inner.finish_as(inner.status.as_deref().unwrap_or("completed"));
            let mut events = Vec::with_capacity(2);
            // Emit Usage first if present
            if let Some(usage) = inner.usage {
                let input = usage.input_tokens.unwrap_or(0);
                let output = usage.output_tokens.unwrap_or(0);
                let total = usage.total_tokens.unwrap_or(input + output);
                let out_details = usage.output_tokens_details.as_ref();
                let in_details = usage.input_tokens_details.as_ref();
                events.push(DomainEvent::Usage(Usage {
                    prompt_tokens: input,
                    completion_tokens: output,
                    reasoning_tokens: out_details.and_then(|d| d.reasoning_tokens),
                    cache_creation_tokens: None,
                    cache_creation_1h_tokens: None,
                    cache_read_tokens: in_details.and_then(|d| d.cached_tokens),
                    total_tokens: total,
                    audio_prompt_tokens: in_details.and_then(|d| d.audio_tokens),
                    audio_completion_tokens: out_details.and_then(|d| d.audio_tokens),
                    audio_prompt_seconds: None,
                    web_search_requests: None,
                    price_conditions: Default::default(),
                    other_calls: Vec::new(),
                }));
            }
            // Always emit Done
            events.push(DomainEvent::Done {
                finish_reason,
                native_finish_reason: inner.status,
            });
            events
        }
        "response.incomplete" => {
            let completed: ResponsesCompleted = match serde_json::from_str(&event.data) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("malformed Responses incomplete: {e}");
                    return vec![];
                }
            };
            let mut events = Vec::with_capacity(2);
            if let Some(inner) = &completed.response
                && let Some(usage) = &inner.usage {
                    let input = usage.input_tokens.unwrap_or(0);
                    let output = usage.output_tokens.unwrap_or(0);
                    let total = usage.total_tokens.unwrap_or(input + output);
                    let out_details = usage.output_tokens_details.as_ref();
                    let in_details = usage.input_tokens_details.as_ref();
                    events.push(DomainEvent::Usage(Usage {
                        prompt_tokens: input,
                        completion_tokens: output,
                        reasoning_tokens: out_details.and_then(|d| d.reasoning_tokens),
                        cache_creation_tokens: None,
                        cache_creation_1h_tokens: None,
                        cache_read_tokens: in_details.and_then(|d| d.cached_tokens),
                        total_tokens: total,
                        audio_prompt_tokens: in_details.and_then(|d| d.audio_tokens),
                        audio_completion_tokens: out_details.and_then(|d| d.audio_tokens),
                        audio_prompt_seconds: None,
                        web_search_requests: None,
                        price_conditions: Default::default(),
                        other_calls: Vec::new(),
                    }));
                }
            let finish = completed
                .response
                .as_ref()
                .and_then(|inner| inner.finish_as("incomplete"))
                .unwrap_or(FinishReason::Length); // an `incomplete` status always states one
            events.push(DomainEvent::Done {
                finish_reason: Some(finish),
                native_finish_reason: Some("incomplete".to_string()),
            });
            events
        }
        "response.failed" => {
            let completed: ResponsesCompleted = match serde_json::from_str(&event.data) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("malformed Responses failed: {e}");
                    return vec![];
                }
            };
            // The spec's `response.error` is an object or null: a response that
            // failed is an error whether it says why or not — read as a finish
            // alone, a client on another protocol is asked to run its calls.
            let (message, code) =
                completed.response.and_then(|inner| inner.error).map_or((None, None), |error| (error.message, error.code));
            vec![
                DomainEvent::Error {
                    message: message.unwrap_or_else(|| "the provider failed the response and gave no reason".to_string()),
                    code,
                },
                DomainEvent::Done {
                    finish_reason: Some(FinishReason::Error),
                    native_finish_reason: Some("failed".to_string()),
                },
            ]
        }
        "response.done" => {
            // Simpler done event without usage
            vec![DomainEvent::Done {
                finish_reason: Some(FinishReason::Stop),
                native_finish_reason: Some("completed".to_string()),
            }]
        }
        "error" => {
            let err: ResponsesError = match serde_json::from_str(&event.data) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!("malformed Responses error: {e}");
                    return vec![DomainEvent::Error {
                        message: event.data.clone(),
                        code: None,
                    }];
                }
            };
            let (nested_message, nested_code) =
                err.error.map_or((None, None), |inner| (inner.message, inner.code));
            vec![DomainEvent::Error {
                message: err
                    .message
                    .or(nested_message)
                    .unwrap_or_else(|| event.data.clone()),
                code: err.code.or(nested_code),
            }]
        }
        other => {
            tracing::debug!(event_type = other, "unrecognized Responses SSE event type");
            vec![]
        }
    }
}

impl ApiVersion {
    /// Detect API version from request path.
    pub fn from_path(path: &str) -> Self {
        // Check Gemini paths first (most specific)
        if path.contains("/v1beta/models/") || path.contains("generateContent") {
            Self::GoogleGemini
        // Check /messages before /responses to avoid ambiguity
        } else if path.contains("/messages") {
            Self::AnthropicMessages
        } else if path.contains("/responses") {
            Self::Responses
        } else {
            Self::ChatCompletions
        }
    }

    /// Plain string representation for DB storage (no JSON quotes).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ChatCompletions => "chat_completions",
            Self::Responses => "responses",
            Self::AnthropicMessages => "anthropic_messages",
            Self::GoogleGemini => "google_gemini",
        }
    }
}

impl std::str::FromStr for ApiVersion {
    type Err = String;

    /// Parse the snake_case storage form written by `as_str` back into the enum.
    /// Unknown values are rejected — audit records are written by this codebase
    /// so an unrecognized string means data corruption.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "chat_completions" => Ok(Self::ChatCompletions),
            "responses" => Ok(Self::Responses),
            "anthropic_messages" => Ok(Self::AnthropicMessages),
            "google_gemini" => Ok(Self::GoogleGemini),
            other => Err(format!("unknown api_version: {other}")),
        }
    }
}

// ── Private serde structs for Anthropic Messages SSE events ──

#[derive(Deserialize)]
struct AnthropicDelta {
    r#type: Option<String>,
    text: Option<String>,
    /// Anthropic `thinking_delta` events use a `thinking` field (not `text`).
    thinking: Option<String>,
    partial_json: Option<String>,
    /// A `citations_delta`'s source.
    citation: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct AnthropicContentBlockStart {
    index: Option<usize>,
    content_block: Option<AnthropicContentBlockDef>,
}

#[derive(Deserialize)]
struct AnthropicContentBlockDef {
    r#type: Option<String>,
    id: Option<String>,
    name: Option<String>,
    /// A text block's sources, where it opens with them.
    #[serde(default)]
    citations: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct AnthropicContentBlockDelta {
    index: Option<usize>,
    delta: Option<AnthropicDelta>,
}

#[derive(Deserialize)]
struct AnthropicMessageDelta {
    delta: Option<AnthropicMessageDeltaInner>,
    /// Read by [`crate::api::messages::usage_of`].
    usage: Option<Value>,
}

#[derive(Deserialize)]
struct AnthropicMessageDeltaInner {
    stop_reason: Option<String>,
}

#[derive(Deserialize)]
struct AnthropicMessageStart {
    message: Option<AnthropicMessageStartInner>,
}

#[derive(Deserialize)]
struct AnthropicMessageStartInner {
    usage: Option<Value>,
}

// ── Gemini SSE parsing (stub — full implementation in Step 4) ──

/// Private serde structs for Gemini streaming chunks.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiStreamChunk {
    candidates: Option<Vec<GeminiStreamCandidate>>,
    usage_metadata: Option<GeminiStreamUsage>,
    /// The prompt's verdict: a `blockReason` blocks the prompt, and the
    /// stream carries no candidate — its only finish.
    prompt_feedback: Option<GeminiPromptFeedback>,
    /// A mid-stream failure, sent as an AIP-193 error chunk.
    #[serde(default, deserialize_with = "present_error")]
    error: Option<StreamError>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiPromptFeedback {
    block_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiStreamCandidate {
    content: Option<GeminiStreamContent>,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiStreamContent {
    parts: Option<Vec<GeminiStreamPart>>,
}

/// A streaming part — uses untagged enum like the request type.
#[derive(Deserialize)]
#[serde(untagged)]
enum GeminiStreamPart {
    ThoughtText { thought: bool, text: String },
    FunctionCall { #[serde(rename = "functionCall")] function_call: GeminiStreamFunctionCall },
    Text { text: String },
}

/// Whether a Gemini stream part is one the stream's parse reads as a call —
/// the reading [`crate::api::call_ids::give_call_ids`] counts a frame's calls by.
pub(crate) fn gemini_stream_part_is_call(part: &serde_json::Value) -> bool {
    matches!(GeminiStreamPart::deserialize(part), Ok(GeminiStreamPart::FunctionCall { .. }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiStreamFunctionCall {
    id: Option<String>,
    name: Option<String>,
    #[serde(default)]
    args: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiStreamUsage {
    prompt_token_count: Option<u32>,
    candidates_token_count: Option<u32>,
    total_token_count: Option<u32>,
    thoughts_token_count: Option<u32>,
    cached_content_token_count: Option<u32>,
}

/// Parse Google Gemini SSE events into domain events.
///
/// Gemini SSE format: `data: {GenerateContentResponse JSON}\n\n` — no `event:` field.
/// Text is incremental, finishReason + usageMetadata in the final chunk only.
fn parse_gemini_event(event: &SseEvent) -> Vec<DomainEvent> {
    let chunk: GeminiStreamChunk = match serde_json::from_str(&event.data) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("malformed Gemini SSE chunk: {e}");
            return vec![];
        }
    };
    if let Some(error) = chunk.error {
        return vec![error.into_event(&event.data)];
    }

    let mut events = Vec::new();

    // Extract from first candidate
    if let Some(candidates) = &chunk.candidates
        && let Some(candidate) = candidates.first()
    {
        // Content parts first: the final chunk carries the last of the text
        // beside `finishReason`, and it precedes the end it arrives with.
        if let Some(content) = &candidate.content
            && let Some(parts) = &content.parts
        {
            let mut tool_index = 0usize;
            for part in parts {
                match part {
                    GeminiStreamPart::ThoughtText { thought: true, text } => {
                        if !text.is_empty() {
                            events.push(DomainEvent::ReasoningDelta(text.clone()));
                        }
                    }
                    GeminiStreamPart::Text { text } => {
                        if !text.is_empty() {
                            events.push(DomainEvent::TextDelta(text.clone()));
                        }
                    }
                    GeminiStreamPart::ThoughtText { thought: false, text } => {
                        if !text.is_empty() {
                            events.push(DomainEvent::TextDelta(text.clone()));
                        }
                    }
                    GeminiStreamPart::FunctionCall { function_call } => {
                        events.push(DomainEvent::ToolCallDelta {
                            index: tool_index,
                            // An empty id names nothing — read as no id, or a
                            // second empty-id call would restate the first.
                            id: function_call.id.clone().filter(|id| !id.is_empty()),
                            function_name: function_call.name.clone(),
                            arguments_delta: serde_json::to_string(&function_call.args)
                                .unwrap_or_default(),
                                form: crate::api::domain::CallArguments::Json,
                        });
                        tool_index += 1;
                    }
                }
            }
        }
        if let Some(reason) = &candidate.finish_reason {
            events.push(DomainEvent::Done {
                finish_reason: Some(FinishReason::normalize(reason)),
                native_finish_reason: Some(reason.clone()),
            });
        }
    }
    // A blocked prompt is the stream's finish, a filter whatever reason it
    // names (`OTHER` included): no candidate follows it.
    if !events.iter().any(|e| matches!(e, DomainEvent::Done { .. }))
        && let Some(reason) = chunk.prompt_feedback.as_ref().and_then(|f| f.block_reason.as_ref())
    {
        events.push(DomainEvent::Done {
            finish_reason: Some(FinishReason::ContentFilter),
            native_finish_reason: Some(reason.clone()),
        });
    }

    // Extract usage metadata (present in final chunk)
    if let Some(usage) = &chunk.usage_metadata {
        let prompt = usage.prompt_token_count.unwrap_or(0);
        // `completion_tokens` is the BILLABLE output count, and Gemini is the one
        // protocol whose wire does not already report it that way: thinking tokens
        // are billed at the output rate but live in their own
        // `thoughtsTokenCount`, OUTSIDE `candidatesTokenCount` (Gemini's own
        // `totalTokenCount` adds the two). Chat Completions, Responses and
        // Anthropic all fold reasoning into their output count already, so adding
        // it here is what makes the domain's meaning uniform across protocols —
        // without it a thinking model under-bills by its entire reasoning volume,
        // which on these models is routinely a third of the output.
        // `reasoning_tokens` keeps the informational sub-count for display.
        let thoughts = usage.thoughts_token_count.unwrap_or(0);
        let completion = usage.candidates_token_count.unwrap_or(0) + thoughts;
        let total = usage.total_token_count.unwrap_or(prompt + completion);
        events.push(DomainEvent::Usage(Usage {
            prompt_tokens: prompt,
            completion_tokens: completion,
            reasoning_tokens: usage.thoughts_token_count,
            cache_creation_tokens: None,
            cache_creation_1h_tokens: None,
            cache_read_tokens: usage.cached_content_token_count,
            total_tokens: total,
            audio_prompt_tokens: None,
            audio_completion_tokens: None,
            audio_prompt_seconds: None,
            web_search_requests: None,
            price_conditions: Default::default(),
            other_calls: Vec::new(),
        }));
    }

    events
}

/// Parse Anthropic Messages API SSE events into domain events.
///
/// Used for Anthropic upstream passthrough — when the upstream IS Anthropic.
fn parse_anthropic_sse_event(event: &SseEvent, facts: &mut FrameFacts) -> Vec<DomainEvent> {
    let Some(event_type) = event.event_type.as_deref() else {
        return vec![];
    };

    match event_type {
        "content_block_start" => {
            let block: AnthropicContentBlockStart = match serde_json::from_str(&event.data) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("malformed Anthropic content_block_start: {e}");
                    return vec![];
                }
            };
            let Some(cb) = block.content_block else {
                return vec![];
            };
            if cb.r#type.as_deref() == Some("text")
                && let Some(serde_json::Value::Array(cited)) = &cb.citations
                && !cited.is_empty()
            {
                facts.citations.extend(cited.iter().filter(|c| c.is_object()).cloned());
                facts.unread_parts.push("citation".to_string());
            }
            match cb.r#type.as_deref() {
                Some("tool_use") => {
                    vec![DomainEvent::ToolCallDelta {
                        index: block.index.unwrap_or(0),
                        id: cb.id,
                        function_name: cb.name,
                        arguments_delta: String::new(),
                        form: crate::api::domain::CallArguments::Json,
                    }]
                }
                // A server tool Anthropic runs itself: its input is the server
                // tool's call, which the audit records and no client is given.
                Some("server_tool_use" | "mcp_tool_use") => {
                    vec![DomainEvent::ToolCallDelta {
                        index: block.index.unwrap_or(0),
                        id: cb.id,
                        function_name: cb.name,
                        arguments_delta: String::new(),
                        form: crate::api::domain::CallArguments::ServerTool,
                    }]
                }
                _ => vec![], // text blocks start — no domain event needed
            }
        }
        "content_block_delta" => {
            let cbd: AnthropicContentBlockDelta = match serde_json::from_str(&event.data) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("malformed Anthropic content_block_delta: {e}");
                    return vec![];
                }
            };
            let Some(delta) = cbd.delta else {
                return vec![];
            };
            match delta.r#type.as_deref() {
                Some("text_delta") => {
                    delta
                        .text
                        .filter(|t| !t.is_empty())
                        .map(|t| vec![DomainEvent::TextDelta(t)])
                        .unwrap_or_default()
                }
                Some("thinking_delta") => {
                    delta
                        .thinking
                        .or(delta.text)
                        .filter(|t| !t.is_empty())
                        .map(|t| vec![DomainEvent::ReasoningDelta(t)])
                        .unwrap_or_default()
                }
                // A source the text cites: read beside the text, never into
                // it; a translated client has no channel for it.
                Some("citations_delta") => {
                    if let Some(citation) = delta.citation.filter(serde_json::Value::is_object) {
                        facts.citations.push(citation);
                        facts.unread_parts.push("citation".to_string());
                    }
                    vec![]
                }
                Some("input_json_delta") => {
                    let args = delta.partial_json.unwrap_or_default();
                    vec![DomainEvent::ToolCallDelta {
                        index: cbd.index.unwrap_or(0),
                        id: None,
                        function_name: None,
                        arguments_delta: args,
                        form: crate::api::domain::CallArguments::Json,
                    }]
                }
                _ => vec![],
            }
        }
        "message_delta" => {
            let md: AnthropicMessageDelta = match serde_json::from_str(&event.data) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("malformed Anthropic message_delta: {e}");
                    return vec![];
                }
            };
            let mut events = Vec::with_capacity(2);
            if let Some(raw) = &md.usage {
                // Anthropic reports input_tokens as the non-cached portion, disjoint from
                // the cache counts, and `usage_of` sums them only when input_tokens is
                // present — else it states 0, so the usage merge keeps the prompt_tokens
                // set earlier in the stream.
                let has = |k: &str| raw.get(k).is_some_and(|v| !v.is_null());
                if !has("input_tokens") && (has("cache_creation_input_tokens") || has("cache_read_input_tokens")) {
                    // Anomalous: cache stats arriving in message_delta without input_tokens.
                    // Real Anthropic streams put the full input breakdown in message_start;
                    // if this fires in prod the upstream protocol may have shifted and the
                    // inclusive sum from message_start may be missing this cache portion.
                    tracing::warn!(
                        cache_creation = ?raw.get("cache_creation_input_tokens"),
                        cache_read = ?raw.get("cache_read_input_tokens"),
                        "Anthropic message_delta carries cache stats without input_tokens — \
                         prompt_tokens will not be re-summed; possible under-bill"
                    );
                }
                events.push(DomainEvent::Usage(crate::api::messages::usage_of(raw)));
            }
            // The audit's `native_finish_reason` is the upstream's own word
            // (`refusal`, `pause_turn`, `stop_sequence`, …), never a spelling
            // derived from the normalized reason.
            let raw = md.delta.and_then(|d| d.stop_reason);
            events.push(DomainEvent::Done {
                finish_reason: raw.as_deref().map(FinishReason::normalize),
                native_finish_reason: raw,
            });
            events
        }
        "message_start" => {
            // Extract input token usage from message_start if present
            let ms: AnthropicMessageStart = match serde_json::from_str(&event.data) {
                Ok(m) => m,
                Err(_) => return vec![],
            };
            // A prompt served wholly from the cache states `input_tokens: 0`:
            // its cache counts are its prompt. Only a usage stating no prompt
            // at all is left out.
            if let Some(raw) = ms.message.and_then(|m| m.usage) {
                let mut usage = crate::api::messages::usage_of(&raw);
                // The output Anthropic states here is a placeholder (1) before
                // anything was generated: the completion is `message_delta`'s.
                // Read as one, a stream that dies before its `message_delta`
                // would claim output it never delivered, and the zero
                // completion and truncation rules would not see it.
                usage.completion_tokens = 0;
                usage.total_tokens = usage.prompt_tokens;
                if usage.prompt_tokens > 0 {
                    return vec![DomainEvent::Usage(usage)];
                }
            }
            vec![]
        }
        "message_stop" | "content_block_stop" | "ping" => vec![],
        "error" => {
            // Try to parse error
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&event.data) {
                let message = val
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown error")
                    .to_string();
                let code = val
                    .get("error")
                    .and_then(|e| e.get("type"))
                    .and_then(|t| t.as_str())
                    .map(String::from);
                vec![DomainEvent::Error { message, code }]
            } else {
                vec![DomainEvent::Error {
                    message: event.data.clone(),
                    code: None,
                }]
            }
        }
        _ => vec![],
    }
}

#[cfg(test)]
#[path = "sse_tests.rs"]
mod tests;
