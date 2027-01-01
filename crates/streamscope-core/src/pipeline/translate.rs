//! Protocol translation between Anthropic Messages API / OpenAI Responses API
//! and OpenAI Chat Completions.

use chrono::Utc;
use serde_json::Value;

use crate::api::domain::{CallArguments, DomainEvent, FinishReason};

// Request translation lives on `DomainRequest` in `api/domain_request.rs`;
// this module owns response translation (DomainEvent → wire SSE).

/// Prompt-cache token counts, normalized across upstream protocols so the
/// client-facing `usage` carries cache visibility regardless of the
/// inbound×upstream protocol pair.
///
/// `read` = cache *hits* (discounted ~0.1× input). `creation` = cache *writes*
/// (premium ~1.25× input) — only Anthropic reports a write metric; OpenAI
/// (Chat/Responses) and Gemini expose hits only.
///
/// **Invariant:** the single-field client protocols (Chat Completions,
/// Responses, Gemini) express only cache *hits*, so emitting into them surfaces
/// `read` ONLY. A creation is a miss that was written — a premium-billed token,
/// not a discounted hit — and must never be reported as a cached token.
#[derive(Default, Clone, Copy)]
struct CacheUsage {
    read: u64,
    creation: u64,
}

impl CacheUsage {
    /// OpenAI Chat Completions (`prompt_tokens_details`) / Responses
    /// (`input_tokens_details`) usage object: `<details_key>.cached_tokens`.
    fn from_openai(usage: Option<&Value>, details_key: &str) -> Self {
        let read = usage
            .and_then(|u| u.get(details_key))
            .and_then(|d| d.get("cached_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        Self { read, creation: 0 }
    }

    /// Anthropic usage object: split `cache_read_input_tokens` /
    /// `cache_creation_input_tokens`.
    fn from_anthropic(usage: Option<&Value>) -> Self {
        let g = |k: &str| usage.and_then(|u| u.get(k)).and_then(|v| v.as_u64()).unwrap_or(0);
        Self {
            read: g("cache_read_input_tokens"),
            creation: g("cache_creation_input_tokens"),
        }
    }

    /// Gemini response: `usageMetadata.cachedContentTokenCount` (hits only).
    fn from_gemini(response_json: &Value) -> Self {
        let read = response_json
            .get("usageMetadata")
            .and_then(|u| u.get("cachedContentTokenCount"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        Self { read, creation: 0 }
    }

    /// Domain `Usage` (streaming builders operate on the normalized domain type).
    fn from_parts(read: Option<u32>, creation: Option<u32>) -> Self {
        Self {
            read: read.unwrap_or(0) as u64,
            creation: creation.unwrap_or(0) as u64,
        }
    }

    /// Scale cache counts the same way prompt tokens are scaled for a
    /// context-window mismatch (the read count is part of the prompt).
    fn scaled(self, scale: impl Fn(u64) -> u64) -> Self {
        Self {
            read: scale(self.read),
            creation: scale(self.creation),
        }
    }

    /// Total cached tokens (read + creation), part of the prompt.
    fn total(self) -> u64 {
        self.read + self.creation
    }

    /// OpenAI/Gemini report a prompt total that *includes* cached tokens; the
    /// Anthropic wire reports `input_tokens` *disjoint* from the cache fields.
    /// Convert an inclusive prompt count to the Anthropic-exclusive form.
    fn exclusive_prompt(self, inclusive: u64) -> u64 {
        inclusive.saturating_sub(self.total())
    }

    /// Inverse of `exclusive_prompt`: Anthropic reports an exclusive
    /// `input_tokens`; OpenAI/Gemini/Responses expect a prompt total that
    /// includes the cached subset.
    fn inclusive_prompt(self, exclusive: u64) -> u64 {
        exclusive + self.total()
    }

    /// Anthropic client target: both read and creation.
    fn apply_anthropic(self, usage_json: &mut Value) {
        usage_json["cache_read_input_tokens"] = serde_json::json!(self.read);
        usage_json["cache_creation_input_tokens"] = serde_json::json!(self.creation);
    }

    /// Chat Completions client target: `prompt_tokens_details.cached_tokens` (read only).
    fn apply_chat(self, usage_json: &mut Value) {
        if self.read > 0 {
            usage_json["prompt_tokens_details"] = serde_json::json!({"cached_tokens": self.read});
        }
    }

    /// Responses client target: `input_tokens_details.cached_tokens` (read only).
    fn apply_responses(self, usage_json: &mut Value) {
        if self.read > 0 {
            usage_json["input_tokens_details"] = serde_json::json!({"cached_tokens": self.read});
        }
    }

    /// Gemini client target: `usageMetadata.cachedContentTokenCount` (read only).
    fn apply_gemini(self, usage_metadata: &mut Value) {
        if self.read > 0 {
            usage_metadata["cachedContentTokenCount"] = serde_json::json!(self.read);
        }
    }
}

// ─── Part B: Streaming Response Translation (OpenAI → Anthropic SSE) ───

/// State machine that converts DomainEvents into Anthropic SSE events.
/// State machine for detecting `<think>...</think>` tags streamed across
/// multiple TextDelta events.
#[derive(Debug, Clone, PartialEq)]
enum ThinkTagState {
    /// Haven't seen any think tag yet. Buffer initial text in case it starts with `<think>`.
    Init,
    /// Inside a `<think>` block — content goes to thinking block.
    InsideThink,
    /// Saw `</think>` — all subsequent content is normal text.
    AfterThink,
    /// No think tags detected (first content was not `<think>`).
    NoThinkTags,
}

/// The call an Anthropic `tool_use` block carries.
struct ToolBlock {
    /// The call's number on the stream.
    call: usize,
    input: ToolInput,
    /// Whether the block has started on the client. Anthropic states a
    /// call's id and name on its block's start, and a later delta cannot add
    /// either, so the block of a call not yet both identified and named waits:
    /// its id, name and input are held here, and it starts once the call has
    /// both — or, when it must close first, with an id minted for it and the
    /// name it has, so nothing is dropped.
    started: bool,
    id: Option<String>,
    name: Option<String>,
    held: String,
}

/// Where the input of the call an Anthropic `tool_use` block carries stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolInput {
    /// Arguments the stream closes itself — a function call's JSON, or a
    /// custom call written whole.
    Whole,
    /// A streamed custom call's text, open until the call's end.
    FreeformOpen,
    /// A streamed custom call whose end closed its input: nothing is written
    /// into it after.
    FreeformEnded,
}

pub struct AnthropicResponseBuilder {
    /// The answer's finish was a failure (`FinishReason::Error`): an upstream
    /// error after it is the client's, not a whole answer's.
    failed_finish: bool,
    model: String,
    request_id: String,
    /// Set once `message_stop` is written — see [`Self::terminal_sent`].
    terminal_sent: bool,
    content_index: usize,
    has_thinking_block: bool,
    has_text_block: bool,
    /// The open text block holds the model's refusal, which is a block of its
    /// own, as the whole-answer translation writes it.
    text_is_refusal: bool,
    has_tool_block: bool,
    /// The call the open `tool_use` block carries.
    tool_block_call: Option<ToolBlock>,
    /// The calls whose block was written and closed — or, never named, told
    /// in its place: Anthropic's blocks are sequential, so a later piece of
    /// one cannot reach it.
    closed_tool_calls: std::collections::HashSet<usize>,
    /// Whether a `tool_use` block was written — what the stop claims.
    gave_calls: bool,
    /// The calls whose bytes were withheld — later arguments after the call's
    /// block closed or after its end, told once per call in a text block after
    /// the calls (`write_withheld_notices`); or a call never named, told in its
    /// place — the audit reads them through [`Self::take_withheld_calls`].
    withheld: crate::pipeline::response::WithheldCalls,
    /// The ids minted for calls written before the upstream identified them.
    minted: crate::pipeline::response::MintedIds,
    message_started: bool,
    input_tokens: u32,
    output_tokens: u32,
    cache_creation_input_tokens: Option<u32>,
    cache_read_input_tokens: Option<u32>,
    /// Upstream model's context window size (tokens).
    context_window: Option<i32>,
    /// Scaling factor for reported tokens: client_context_window / upstream_context_window.
    /// When >1.0, inflates reported tokens so clients (e.g. Claude Code) trigger compaction
    /// at the correct time relative to the upstream's actual context limit.
    token_scale: f64,
    /// The finish from the Done event — the message's end is deferred until
    /// Usage arrives (OpenAI sends Usage AFTER finish_reason in streaming),
    /// and its stop word is settled then, over every call written by then.
    pending_stop_reason: Option<Option<FinishReason>>,
    /// Buffer for detecting `<think>` tags embedded in TextDelta content stream.
    /// Some models (e.g. DeepSeek via vLLM) send thinking inside the content
    /// field with `<think>...</think>` tags rather than a dedicated `reasoning` field.
    think_tag_state: ThinkTagState,
}

impl AnthropicResponseBuilder {
    pub fn new(
        model: String,
        request_id: String,
        context_window: Option<i32>,
        client_context_window: Option<i32>,
        estimated_input_tokens: u32,
        max_output_tokens: u32,
    ) -> Self {
        // Compute scaling factor: if the client's expected context window is larger
        // than the upstream, inflate reported tokens proportionally so the client
        // triggers compaction at the right time.
        // Scale against the *effective* upstream input limit (context_window - max_output_tokens)
        // so clients auto-compact before hitting the real limit.
        let token_scale = match (client_context_window, context_window) {
            (Some(client_cw), Some(upstream_cw)) if upstream_cw > 0 && client_cw > upstream_cw => {
                let effective_upstream = (upstream_cw - max_output_tokens as i32).max(1);
                let scale = client_cw as f64 / effective_upstream as f64;
                tracing::debug!(
                    client_cw,
                    upstream_cw,
                    max_output_tokens,
                    effective_upstream,
                    token_scale = format!("{scale:.2}"),
                    "token scaling active"
                );
                scale
            }
            _ => 1.0,
        };
        Self {
            model,
            request_id,
            terminal_sent: false,
            content_index: 0,
            has_thinking_block: false,
            has_text_block: false,
            text_is_refusal: false,
            has_tool_block: false,
            tool_block_call: None,
            closed_tool_calls: std::collections::HashSet::new(),
            gave_calls: false,
            withheld: crate::pipeline::response::WithheldCalls::default(),
            minted: crate::pipeline::response::MintedIds::default(),
            message_started: false,
            input_tokens: estimated_input_tokens,
            output_tokens: 0,
            cache_creation_input_tokens: None,
            cache_read_input_tokens: None,
            context_window: client_context_window.or(context_window),
            token_scale,
            pending_stop_reason: None,
            think_tag_state: ThinkTagState::Init,
            failed_finish: false,
        }
    }

    /// Process a domain event and produce zero or more Anthropic SSE event strings.
    pub fn process_event(&mut self, event: &DomainEvent) -> Vec<String> {
        let mut sse_events = Vec::new();
        // Nothing follows the stream's end — the message's, or an error's (a
        // Responses `response.failed` parses to the error and then a finish).
        if self.terminal_sent {
            return sse_events;
        }

        // Emit message_start on first meaningful event
        if !self.message_started {
            self.message_started = true;
            let mut message = serde_json::json!({
                "id": format!("msg_{}", crate::ids::client_id(&self.request_id)),
                "type": "message",
                "role": "assistant",
                "model": self.model,
                "content": [],
                "stop_reason": null,
                "stop_sequence": null,
                "usage": {
                    "input_tokens": self.scale_tokens(self.input_tokens),
                    "output_tokens": 0,
                    "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0
                }
            });
            if let Some(cw) = self.context_window {
                message["model_info"] = serde_json::json!({"context_window": cw});
            }
            sse_events.push(self.format_sse_event(
                "message_start",
                &serde_json::json!({
                    "type": "message_start",
                    "message": message
                }),
            ));
        }

        match event {
            // A freeform call's end is the closing piece of its input, written
            // to the call's block while it is open. A block closed before the
            // end came (another call started first) had its input closed then.
            DomainEvent::FreeformCallEnd { index } => {
                if let Some(block) = &mut self.tool_block_call
                    && block.call == *index
                    && block.input == ToolInput::FreeformOpen
                {
                    block.input = ToolInput::FreeformEnded;
                    block.held.push_str(crate::api::domain_request::FREEFORM_ARGS_CLOSE);
                    self.write_held_input(&mut sse_events);
                }
            }
            DomainEvent::TextDelta(text) => {
                if self.has_text_block && self.text_is_refusal {
                    self.close_current_block(&mut sse_events);
                }
                self.text_is_refusal = false;
                self.process_text_delta(text, &mut sse_events);
            }
            // Anthropic has no refusal block: the model's refusal is a text
            // block of its own, as the whole-answer translation writes it.
            DomainEvent::RefusalDelta(text) => {
                if self.has_text_block && !self.text_is_refusal {
                    self.close_current_block(&mut sse_events);
                }
                self.text_is_refusal = true;
                // The answer has begun: a `<think>` the content opens later is
                // its text, and one left open is closed by the refusal's block.
                self.think_tag_state = match self.think_tag_state {
                    ThinkTagState::Init => ThinkTagState::NoThinkTags,
                    ThinkTagState::InsideThink => ThinkTagState::AfterThink,
                    ref settled => settled.clone(),
                };
                self.emit_text_delta(text, &mut sse_events);
            }
            DomainEvent::ReasoningDelta(text) => {
                // Dedicated reasoning field from upstream (e.g. OpenAI reasoning models).
                // Emit as Anthropic thinking content block.
                self.emit_thinking_delta(text, &mut sse_events);
            }
            DomainEvent::ToolCallDelta {
                index,
                id,
                function_name,
                arguments_delta,
                form,
            } => {
                // One block per call: a call is its number on the stream, so a
                // server restating the name or the id on every delta writes one
                // block. A later piece of a call whose block is closed cannot
                // reach it — Anthropic's blocks are sequential.
                // A server tool's input is no client's call.
                if *form == CallArguments::ServerTool && *index != DomainEvent::NO_CALL {
                    return sse_events;
                }
                // A built-in tool's call is a Responses client's to run: this
                // one is told, after the calls, that it was not carried.
                if let CallArguments::ClientBuiltin(builtin) = form
                    && *index != DomainEvent::NO_CALL
                {
                    if self.withheld.not_carried(*index, *builtin) {
                        tracing::warn!(index, tool = builtin.tool_name(), "a built-in tool call cannot reach this client; not carried");
                    }
                    return sse_events;
                }
                // Nothing is written into a call after its block closed, after
                // a custom call's end, or for no call at all: its bytes are
                // withheld.
                let ended = self
                    .tool_block_call
                    .as_ref()
                    .is_some_and(|b| b.call == *index && b.input == ToolInput::FreeformEnded);
                if self.closed_tool_calls.contains(index) || ended || event.is_withheld_piece() {
                    if self.withheld.withhold(*index, arguments_delta) {
                        tracing::warn!(index, "tool-call arguments arrived after the call ended; withheld");
                    }
                    return sse_events;
                }
                if self.tool_block_call.as_ref().is_none_or(|b| b.call != *index) {
                    // Close text/thinking block if open
                    self.close_current_block(&mut sse_events);
                    self.tool_block_call = Some(ToolBlock {
                        call: *index,
                        input: ToolInput::Whole,
                        started: false,
                        id: None,
                        name: None,
                        held: String::new(),
                    });
                }
                if let Some(block) = &mut self.tool_block_call {
                    // A streamed custom call's input is open until its end —
                    // whatever its opening delta, which may name the call alone.
                    if block.input == ToolInput::Whole && *form == CallArguments::FreeformPiece {
                        block.input = ToolInput::FreeformOpen;
                    }
                    if block.id.is_none() {
                        block.id.clone_from(id);
                    }
                    // An empty name names nothing — on every source, a script's
                    // rebuild of a nameless call included.
                    if block.name.is_none() {
                        block.name = function_name.clone().filter(|n| !n.is_empty());
                    }
                    block.held.push_str(arguments_delta);
                }
                self.start_tool_block(false, &mut sse_events);
                self.write_held_input(&mut sse_events);
            }
            DomainEvent::Usage(usage) => {
                if usage.prompt_tokens > 0 {
                    self.input_tokens = usage.prompt_tokens;
                }
                if usage.completion_tokens > 0 {
                    self.output_tokens = usage.completion_tokens;
                }
                self.cache_creation_input_tokens = usage.cache_creation_tokens.or(self.cache_creation_input_tokens);
                self.cache_read_input_tokens = usage.cache_read_tokens.or(self.cache_read_input_tokens);
                // If Done was already received and deferred, emit message_delta now
                // (OpenAI sends Usage AFTER finish_reason in streaming).
                if let Some(finish) = self.pending_stop_reason.take() {
                    self.emit_message_end(finish, &mut sse_events);
                }
            }
            DomainEvent::Done {
                finish_reason,
                native_finish_reason,
            } => {
                // Close any open content block
                self.close_current_block(&mut sse_events);
                self.write_withheld_notices(&mut sse_events);

                // Defer message_delta/message_stop — Usage may arrive next.
                self.pending_stop_reason = Some(finish_reason.clone());
                self.failed_finish = crate::api::domain::FinishReason::is_failure(finish_reason.as_ref(), native_finish_reason.as_deref());
            }
            // An error after the answer's finish (its `message_delta` waiting
            // for the usage) leaves a whole answer: the message is ended, and
            // the error is the audit's alone — an SDK raising on it would
            // lose the answer, as a stall at the same point never does.
            DomainEvent::Error { message, code } if self.pending_stop_reason.is_some() && !self.failed_finish => {
                tracing::warn!(error_message = %message, error_code = ?code, "an error after the finished answer; the answer is ended");
                if let Some(finish) = self.pending_stop_reason.take() {
                    self.emit_message_end(finish, &mut sse_events);
                }
            }
            // An error ends the client's stream: nothing is written after it,
            // and nothing before it is closed — a failed response holds no
            // call the client may run (a block closed here would hand it a
            // call with cut-off input), as the Messages API sends its own
            // error mid-block.
            DomainEvent::Error { message, code } => {
                tracing::warn!(error_message = %message, error_code = ?code, "stream ended with an error");
                self.terminal_sent = true;
                sse_events.push(format!(
                    "event: error\ndata: {}\n\n",
                    crate::error::envelope::anthropic_stream_error(message, code.as_deref())
                ));
            }
            // ImageGeneration is Responses-API-only; no Anthropic equivalent.
            DomainEvent::ImageGeneration { .. } => {}
            DomainEvent::ServerToolCallDelta {
                tool_use_id,
                name,
                input_delta,
                ..
            } => {
                self.emit_server_tool_use(tool_use_id, name, input_delta, &mut sse_events);
            }
            DomainEvent::ServerToolResult {
                tool_use_id,
                name,
                content,
                sealed,
                ..
            } => {
                let block = anthropic_server_tool_result_block(tool_use_id, name, content, sealed.as_deref());
                self.emit_server_tool_result(block, &mut sse_events);
            }
            DomainEvent::ServerToolError {
                tool_use_id,
                name,
                error_kind,
                ..
            } => {
                let block = anthropic_server_tool_error_block(tool_use_id, name, *error_kind);
                self.emit_server_tool_result(block, &mut sse_events);
            }
        }

        sse_events
    }

    /// Synthesise an Anthropic `server_tool_use` content block from a
    /// `DomainEvent::ServerToolCallDelta`. The substitution agent loop emits
    /// these events between rounds when an enabled `WS-SUB-*` server-tool
    /// rule fired; this method re-renders them as the wire shape the client
    /// originally asked for so server-tool emulation is byte-faithful.
    ///
    /// One-shot: start + arg-delta + stop in a single call (the agent loop
    /// has the full args at dispatch time, so streaming the deltas serves
    /// no purpose). `close_current_block` increments `content_index` so the
    /// follow-up `web_search_tool_result` block lands at the next index.
    /// `tool_use_id` is the agent loop's stable identifier — projected to
    /// `server_tool_use.id` here and to `web_search_tool_result.tool_use_id`
    /// on the result block, so conformant clients can pair them.
    fn emit_server_tool_use(
        &mut self,
        tool_use_id: &str,
        name: &str,
        input_delta: &str,
        sse_events: &mut Vec<String>,
    ) {
        self.close_current_block(sse_events);
        sse_events.push(self.format_sse_event(
            "content_block_start",
            &serde_json::json!({
                "type": "content_block_start",
                "index": self.content_index,
                "content_block": {
                    "type": "server_tool_use",
                    "id": tool_use_id,
                    "name": name,
                    "input": {}
                }
            }),
        ));
        if !input_delta.is_empty() {
            sse_events.push(self.format_sse_event(
                "content_block_delta",
                &serde_json::json!({
                    "type": "content_block_delta",
                    "index": self.content_index,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": input_delta
                    }
                }),
            ));
        }
        // Mark as a tool block so close_current_block emits content_block_stop
        // and bumps content_index for the result block.
        self.has_tool_block = true;
        self.close_current_block(sse_events);
    }

    /// Synthesise the Anthropic result block of a server-tool call the
    /// gateway ran ([`anthropic_server_tool_result_block`]); a result arrives
    /// whole, in one `content_block_start`, as the spec streams it.
    fn emit_server_tool_result(&mut self, block: Value, sse_events: &mut Vec<String>) {
        self.close_current_block(sse_events);
        sse_events.push(self.format_sse_event(
            "content_block_start",
            &serde_json::json!({
                "type": "content_block_start",
                "index": self.content_index,
                "content_block": block,
            }),
        ));
        self.has_tool_block = true;
        self.close_current_block(sse_events);
    }

    /// Scale a token count by the client/upstream context window ratio.
    fn scale_tokens(&self, tokens: u32) -> u32 {
        if self.token_scale > 1.0 {
            (tokens as f64 * self.token_scale).round() as u32
        } else {
            tokens
        }
    }

    /// Whether the client has been handed the stream's end (`message_stop`).
    pub fn terminal_sent(&self) -> bool {
        self.terminal_sent
    }

    /// Emit the final message_delta + message_stop events, the stop word
    /// settled from `finish` over every call the client was given.
    fn emit_message_end(&mut self, finish: Option<FinishReason>, sse_events: &mut Vec<String>) {
        // Content after the finish (a lax server's, while the message's end
        // waited for its usage) opened a block: it stops before the message
        // does. Arguments withheld meanwhile are said too.
        self.close_current_block(sse_events);
        self.write_withheld_notices(sse_events);
        self.terminal_sent = true;
        // Every call is retired now: the stop claims what the client holds.
        let stop_reason = finish
            .map(|r| settle_withheld(&r, self.gave_calls, &self.withheld))
            .map(|r| anthropic_stop_for(Some(&r), self.gave_calls));
        // Domain Usage stores prompt_tokens as inclusive of cache. Anthropic wire format
        // reports input_tokens as the non-cached portion (disjoint from cache_*_input_tokens),
        // so subtract the cache fields back out.
        let cache_creation = self.cache_creation_input_tokens.unwrap_or(0);
        let cache_read = self.cache_read_input_tokens.unwrap_or(0);
        let exclusive_input = self.input_tokens.saturating_sub(cache_creation + cache_read);
        let scaled_input = self.scale_tokens(exclusive_input);
        let scaled_output = self.scale_tokens(self.output_tokens);
        if self.token_scale > 1.0 {
            tracing::info!(
                raw_input = exclusive_input,
                raw_output = self.output_tokens,
                scaled_input,
                scaled_output,
                token_scale = format!("{:.2}", self.token_scale),
                "token scaling applied — client sees scaled values"
            );
        }
        sse_events.push(self.format_sse_event(
            "message_delta",
            &serde_json::json!({
                "type": "message_delta",
                "delta": {"stop_reason": stop_reason},
                "usage": {
                    "input_tokens": scaled_input,
                    "output_tokens": scaled_output,
                    "cache_creation_input_tokens": self.cache_creation_input_tokens.map(|t| self.scale_tokens(t)).unwrap_or(0),
                    "cache_read_input_tokens": self.cache_read_input_tokens.map(|t| self.scale_tokens(t)).unwrap_or(0)
                }
            }),
        ));
        sse_events.push(self.format_sse_event(
            "message_stop",
            &serde_json::json!({"type": "message_stop"}),
        ));
    }

    /// Flush any deferred Done event (call at stream end in case no Usage followed Done).
    pub fn flush_pending(&mut self) -> Vec<String> {
        let mut sse_events = Vec::new();
        if self.terminal_sent {
            return sse_events;
        }
        if let Some(finish) = self.pending_stop_reason.take() {
            self.emit_message_end(finish, &mut sse_events);
        }
        sse_events
    }

    /// Force a clean Anthropic close when the upstream stream was truncated
    /// mid-generation (e.g. vLLM hit `max_model_len` / `max_tokens` and closed
    /// the HTTP connection without emitting the final usage chunk + `[DONE]`).
    ///
    /// The emitter has already forwarded `message_start` and possibly many
    /// content_block deltas to the client. Without this synthesized close the
    /// client sees an unterminated stream (or our zero-token guard's
    /// `overloaded_error`, which triggers a pointless retry of a doomed
    /// request). Here we emit, in order:
    ///   1. `content_block_stop` for any currently-open block (so the client's
    ///      block state machine resolves).
    ///   2. `message_delta` with `stop_reason: "max_tokens"` and whatever usage
    ///      we did observe.
    ///   3. `message_stop`.
    ///
    /// A message that already ended is not ended twice: this writes nothing.
    ///
    /// `max_tokens` — the truncation, in Anthropic's words through
    /// [`anthropic_stop_reason`] — is the Messages API's signal to callers to
    /// treat the response as incomplete; Claude Code and the Anthropic SDKs
    /// honor it by refusing to act on truncated `tool_use.input` JSON.
    pub fn force_close_truncated(&mut self) -> Vec<String> {
        let mut sse_events = Vec::new();
        // If we never emitted message_start, the client never saw any events.
        // A clean close in that case would be malformed (message_delta with no
        // message_start). Let the zero-token guard handle that case separately.
        if !self.message_started || self.terminal_sent {
            return sse_events;
        }
        // Any pending finish from a Done event that arrived without Usage
        // is still authoritative — prefer it over the synthetic truncation.
        let finish = self.pending_stop_reason.take().flatten().unwrap_or(FinishReason::Length);
        self.close_current_block(&mut sse_events);
        self.write_withheld_notices(&mut sse_events);
        self.emit_message_end(Some(finish), &mut sse_events);
        sse_events
    }

    /// The calls whose bytes were withheld, not yet taken — for the audit
    /// row, which says why: arguments cut short, a built-in tool not carried,
    /// or a call never named.
    pub fn take_withheld_calls(&mut self) -> Vec<(usize, crate::pipeline::response::Withheld)> {
        self.withheld.take_unreported()
    }

    /// Whether the client has been sent the message's start.
    pub fn message_started(&self) -> bool {
        self.message_started
    }

    /// The ids minted for calls written before the upstream identified them,
    /// not yet taken — for the audit row, which says which id the client got.
    pub fn take_minted_ids(&mut self) -> Vec<(usize, String)> {
        self.minted.take()
    }

    /// Tell the client, once per call, that arguments of a call arrived after
    /// its block closed and were withheld — a text block after the calls.
    fn write_withheld_notices(&mut self, sse_events: &mut Vec<String>) {
        let untold = self.withheld.untold();
        if untold.is_empty() {
            return;
        }
        for notice in untold {
            self.emit_text_delta(notice, sse_events);
        }
        self.close_current_block(sse_events);
    }

    /// Start the held `tool_use` block under `name`, if it has not started.
    fn start_tool_block(&mut self, force: bool, sse_events: &mut Vec<String>) {
        let Some(block) = self
            .tool_block_call
            .as_mut()
            .filter(|b| !b.started && (force || (b.id.is_some() && b.name.is_some())))
        else {
            return;
        };
        // A block starts only under its call's name (see `close_current_block`).
        let Some(name) = block.name.clone() else {
            return;
        };
        block.started = true;
        let (call, id) = (block.call, block.id.clone());
        // An id the upstream has not sent is minted, and the audit row says so.
        let id = id.unwrap_or_else(|| self.minted.mint(call, format!("toolu_{}_{call}", self.request_id)));
        self.has_tool_block = true;
        self.gave_calls = true;
        let start = self.format_sse_event(
            "content_block_start",
            &serde_json::json!({
                "type": "content_block_start",
                "index": self.content_index,
                "content_block": {"type": "tool_use", "id": id, "name": name, "input": {}}
            }),
        );
        sse_events.push(start);
    }

    /// Write the input held for the started `tool_use` block.
    fn write_held_input(&mut self, sse_events: &mut Vec<String>) {
        let Some(block) = self.tool_block_call.as_mut().filter(|b| b.started && !b.held.is_empty()) else {
            return;
        };
        let held = std::mem::take(&mut block.held);
        let delta = self.input_json_delta(&held);
        sse_events.push(delta);
    }

    /// Emit a thinking delta — opens a thinking content block if needed.
    fn emit_thinking_delta(&mut self, text: &str, sse_events: &mut Vec<String>) {
        // Blocks are sequential: a call's or a text's block closes before a
        // thinking block starts at the next index.
        if self.has_text_block || self.has_tool_block || self.tool_block_call.is_some() {
            self.close_current_block(sse_events);
        }
        if !self.has_thinking_block {
            self.has_thinking_block = true;
            sse_events.push(self.format_sse_event(
                "content_block_start",
                &serde_json::json!({
                    "type": "content_block_start",
                    "index": self.content_index,
                    "content_block": {"type": "thinking", "thinking": ""}
                }),
            ));
        }
        sse_events.push(self.format_sse_event(
            "content_block_delta",
            &serde_json::json!({
                "type": "content_block_delta",
                "index": self.content_index,
                "delta": {"type": "thinking_delta", "thinking": text}
            }),
        ));
    }

    /// Emit a text delta — opens a text content block if needed.
    fn emit_text_delta(&mut self, text: &str, sse_events: &mut Vec<String>) {
        // Blocks are sequential: a call's block closes before a text block
        // starts at the next index.
        if self.has_tool_block || self.tool_block_call.is_some() {
            self.close_current_block(sse_events);
        }
        if !self.has_text_block {
            // Close thinking block first if transitioning
            if self.has_thinking_block {
                // Synthesize a signature_delta — Claude Code expects a signature
                // to close thinking blocks. Use a timestamp-based placeholder since
                // non-Anthropic upstreams don't provide real signatures.
                let sig = synthetic_thinking_signature();
                sse_events.push(self.format_sse_event(
                    "content_block_delta",
                    &serde_json::json!({
                        "type": "content_block_delta",
                        "index": self.content_index,
                        "delta": {"type": "signature_delta", "signature": sig}
                    }),
                ));
                sse_events.push(self.format_sse_event(
                    "content_block_stop",
                    &serde_json::json!({
                        "type": "content_block_stop",
                        "index": self.content_index
                    }),
                ));
                self.content_index += 1;
                self.has_thinking_block = false;
            }
            self.has_text_block = true;
            sse_events.push(self.format_sse_event(
                "content_block_start",
                &serde_json::json!({
                    "type": "content_block_start",
                    "index": self.content_index,
                    "content_block": {"type": "text", "text": ""}
                }),
            ));
        }
        if !text.is_empty() {
            sse_events.push(self.format_sse_event(
                "content_block_delta",
                &serde_json::json!({
                    "type": "content_block_delta",
                    "index": self.content_index,
                    "delta": {"type": "text_delta", "text": text}
                }),
            ));
        }
    }

    /// Process a TextDelta — handles `<think>...</think>` tags embedded in content.
    ///
    /// Some models (DeepSeek via vLLM, Ollama) embed thinking inside the content
    /// stream with `<think>...</think>` tags. This method detects those tags and
    /// routes content to thinking vs text blocks accordingly.
    fn process_text_delta(&mut self, text: &str, sse_events: &mut Vec<String>) {
        match self.think_tag_state {
            ThinkTagState::Init => {
                // Check if the content starts with <think>
                // Models often send "<think>" as one of the first deltas
                if let Some(rest) = text.strip_prefix("<think>") {
                    self.think_tag_state = ThinkTagState::InsideThink;
                    if !rest.is_empty() {
                        // Recurse to process the rest (might contain </think>)
                        self.process_text_delta(rest, sse_events);
                    }
                } else if text.trim().is_empty() {
                    // Whitespace-only deltas before content — stay in Init
                } else {
                    // Not a think tag — treat as normal text
                    self.think_tag_state = ThinkTagState::NoThinkTags;
                    self.emit_text_delta(text, sse_events);
                }
            }
            ThinkTagState::InsideThink => {
                // Look for </think> in this delta
                if let Some(pos) = text.find("</think>") {
                    let thinking_part = &text[..pos];
                    let after_part = &text[pos + "</think>".len()..];
                    if !thinking_part.is_empty() {
                        self.emit_thinking_delta(thinking_part, sse_events);
                    }
                    self.think_tag_state = ThinkTagState::AfterThink;
                    if !after_part.is_empty() {
                        let trimmed = after_part.trim_start_matches('\n');
                        if !trimmed.is_empty() {
                            self.emit_text_delta(trimmed, sse_events);
                        }
                    }
                } else {
                    // Still inside think block
                    self.emit_thinking_delta(text, sse_events);
                }
            }
            ThinkTagState::AfterThink => {
                // All content after </think> is normal text
                self.emit_text_delta(text, sse_events);
            }
            ThinkTagState::NoThinkTags => {
                // No think tags detected — pass through as text
                self.emit_text_delta(text, sse_events);
            }
        }
    }

    /// Close the currently open content block (thinking, text, or tool_use).
    fn close_current_block(&mut self, sse_events: &mut Vec<String>) {
        // A freeform call closed before its end (another call started first)
        // is closed as the text it had: its input must be whole JSON. Only a
        // call its deltas name freeform is — a function call cut off inside
        // a string stays cut off.
        if let Some(block) = &mut self.tool_block_call
            && block.input == ToolInput::FreeformOpen
        {
            block.input = ToolInput::FreeformEnded;
            block.held.push_str(crate::api::domain_request::FREEFORM_ARGS_CLOSE);
        }
        // A call its deltas never named cannot reach the client: it is told
        // in the call's place, in a text block of its own.
        // (A block starts only under a name: `start_tool_block`.)
        let nameless = self.tool_block_call.as_ref().filter(|b| b.name.is_none()).map(|b| b.call);
        if nameless.is_none() && self.tool_block_call.is_some() {
            // A call its deltas never identified still reaches the client.
            self.start_tool_block(true, sse_events);
            self.write_held_input(sse_events);
        }
        if let Some(block) = self.tool_block_call.take() {
            self.closed_tool_calls.insert(block.call);
        }
        if let Some(call) = nameless
            && self.withheld.nameless(call)
        {
            tracing::warn!(index = call, "a tool call the stream never named cannot reach an Anthropic client; not carried");
            self.emit_text_delta(crate::pipeline::response::NAMELESS_CALL_NOTICE, sse_events);
        }
        if self.has_thinking_block || self.has_text_block || self.has_tool_block {
            // Synthesize signature_delta when closing a thinking block directly
            if self.has_thinking_block {
                let sig = synthetic_thinking_signature();
                sse_events.push(self.format_sse_event(
                    "content_block_delta",
                    &serde_json::json!({
                        "type": "content_block_delta",
                        "index": self.content_index,
                        "delta": {"type": "signature_delta", "signature": sig}
                    }),
                ));
            }
            sse_events.push(self.format_sse_event(
                "content_block_stop",
                &serde_json::json!({
                    "type": "content_block_stop",
                    "index": self.content_index
                }),
            ));
            self.content_index += 1;
            self.has_thinking_block = false;
            self.has_text_block = false;
            self.has_tool_block = false;
        }
    }

    fn format_sse_event(&self, event_type: &str, data: &Value) -> String {
        format!(
            "event: {event_type}\ndata: {}\n\n",
            serde_json::to_string(data).unwrap_or_default()
        )
    }

    /// A piece of the open `tool_use` block's input.
    fn input_json_delta(&self, partial_json: &str) -> String {
        self.format_sse_event(
            "content_block_delta",
            &serde_json::json!({
                "type": "content_block_delta",
                "index": self.content_index,
                "delta": {"type": "input_json_delta", "partial_json": partial_json}
            }),
        )
    }
}

// ─── Substitution result mappers (shared by streaming + non-streaming) ───
//
// `WebService::dispatch_intercept` returns the structured `SearchResult`
// (`{hits, total_filtered, backend}`) or `FetchResult` (`{url, final_url,
// title, status, extracted_text, ...}`). The substitution agent loop wraps
// that into `DomainEvent::ServerToolResult` with `content: serde_json::Value`. These mappers project the typed
// payload to the wire shape each protocol's native server-tool emits.
//
// Pure functions, no per-builder state — reused by both the streaming
// renderers (`process_event` arms) and the non-streaming JSON splice in
// `pipeline::response_blocks`.

/// Whether a call the gateway ran is a fetch (rendered as the fetch tool's
/// result block) rather than a search.
pub(crate) fn is_fetch_tool(name: &str) -> bool {
    name == "web_fetch"
}

/// The Anthropic result block for a server-tool call the gateway ran, in the
/// spec's shape for that tool
/// (<https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-search-tool>,
/// `.../web-fetch-tool>`):
///
/// - a search is a `web_search_tool_result` whose `content` lists one
///   `web_search_result` per hit (`url`, `title`, `page_age`); the first
///   carries `sealed` as its `encrypted_content` — the member the client must
///   send back unchanged — recording what the upstream model was told, once
///   per call, the others an empty one, so the seal does not grow the
///   history by the number of hits. No hit is an empty list, as the spec
///   answers it;
/// - a fetch is a `web_fetch_tool_result` whose `web_fetch_result` holds the
///   page as a text `document` — the shape has no opaque member, so no seal;
/// - a payload with no hits or page (a withheld result's placeholder, an
///   opaque executor result) is one search result titled with its text, or a
///   fetch document holding it: nothing is silently discarded.
pub(crate) fn anthropic_server_tool_result_block(
    tool_use_id: &str,
    name: &str,
    content: &Value,
    sealed: Option<&str>,
) -> Value {
    let text_of = |content: &Value| -> String {
        match content.get("text").and_then(Value::as_str) {
            Some(t) => t.to_string(),
            None => serde_json::to_string(content).unwrap_or_default(),
        }
    };
    if is_fetch_tool(name) {
        let url = content
            .get("final_url")
            .and_then(Value::as_str)
            .or_else(|| content.get("url").and_then(Value::as_str))
            .unwrap_or("");
        let data = match content.get("extracted_text").and_then(Value::as_str) {
            Some(t) => t.to_string(),
            None => text_of(content),
        };
        let mut document = serde_json::json!({
            "type": "document",
            "source": {"type": "text", "media_type": "text/plain", "data": data},
        });
        if let Some(title) = content.get("title").and_then(Value::as_str) {
            document["title"] = Value::String(title.to_string());
        }
        return serde_json::json!({
            "type": "web_fetch_tool_result",
            "tool_use_id": tool_use_id,
            "content": {
                "type": "web_fetch_result",
                "url": url,
                "content": document,
                "retrieved_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            },
        });
    }
    let with_seal = |mut block: Value, first: bool| {
        if let Some(s) = sealed {
            block["encrypted_content"] = Value::String(if first { s.to_string() } else { String::new() });
        }
        block
    };
    let results: Vec<Value> = match content.get("hits").and_then(Value::as_array) {
        Some(hits) => hits
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let mut block = serde_json::json!({
                    "type": "web_search_result",
                    "url": h.get("url").and_then(Value::as_str).unwrap_or(""),
                    "title": h.get("title").and_then(Value::as_str).unwrap_or(""),
                });
                if let Some(published) = h.get("published").and_then(Value::as_str) {
                    block["page_age"] = serde_json::json!(published);
                }
                with_seal(block, i == 0)
            })
            .collect(),
        None => vec![with_seal(
            serde_json::json!({
                "type": "web_search_result",
                "url": "",
                "title": text_of(content),
            }),
            true,
        )],
    };
    serde_json::json!({
        "type": "web_search_tool_result",
        "tool_use_id": tool_use_id,
        "content": results,
    })
}

/// The Anthropic error result block for a server-tool call the gateway ran:
/// each tool's own error object (`web_search_tool_result_error` /
/// `web_fetch_tool_result_error`) with a code from that tool's list.
pub(crate) fn anthropic_server_tool_error_block(
    tool_use_id: &str,
    name: &str,
    code: crate::web::ModelErrorCode,
) -> Value {
    if is_fetch_tool(name) {
        return serde_json::json!({
            "type": "web_fetch_tool_result",
            "tool_use_id": tool_use_id,
            "content": {"type": "web_fetch_tool_result_error", "error_code": code.as_str()},
        });
    }
    serde_json::json!({
        "type": "web_search_tool_result",
        "tool_use_id": tool_use_id,
        "content": {
            "type": "web_search_tool_result_error",
            "error_code": anthropic_web_search_error_code(code),
        },
    })
}

// ─── Part C: Non-streaming Response Translation (OpenAI → Anthropic) ───

/// Translate an OpenAI Chat Completions non-streaming response to Anthropic Messages format.
pub fn openai_response_to_anthropic(
    response_json: &Value,
    model: &str,
    request_id: &str,
    input_tokens: u32,
    context_window: Option<i32>,
    client_context_window: Option<i32>,
    max_output_tokens: u32,
) -> Value {
    let choice = response_json
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|choices| choices.first());

    let mut content_blocks = Vec::new();

    if let Some(choice) = choice {
        let message = choice.get("message");

        // Extract reasoning/thinking content (dedicated field from reasoning models)
        if let Some(reasoning) = message.and_then(crate::api::chat::message_reasoning)
            && !reasoning.is_empty() {
                content_blocks.push(anthropic_thinking_block(&reasoning));
            }

        // Extract text content — the string, or every `text` chunk of a
        // chunk array.
        if let Some(text) = message.and_then(|m| crate::api::chat::content_text(m.get("content")))
            && !text.is_empty() {
                // Check for inline <think>...</think> tags
                if let Some(open) = text.find("<think>") {
                    if let Some(close) = text.rfind("</think>") {
                        let think_start = open + "<think>".len();
                        if close > think_start {
                            let thinking = text[think_start..close].trim();
                            if !thinking.is_empty() {
                                content_blocks.push(anthropic_thinking_block(thinking));
                            }
                            let before = text[..open].trim();
                            let after = text[close + "</think>".len()..].trim();
                            let clean = if before.is_empty() {
                                after.to_string()
                            } else {
                                format!("{before}\n{after}")
                            };
                            let clean = clean.trim().to_string();
                            if !clean.is_empty() {
                                content_blocks.push(serde_json::json!({
                                    "type": "text",
                                    "text": clean
                                }));
                            }
                        } else {
                            content_blocks.push(serde_json::json!({
                                "type": "text",
                                "text": text
                            }));
                        }
                    } else {
                        content_blocks.push(serde_json::json!({
                            "type": "text",
                            "text": text
                        }));
                    }
                } else {
                    content_blocks.push(serde_json::json!({
                        "type": "text",
                        "text": text
                    }));
                }
            }

        // The model's refusal: Anthropic has no refusal block, so it is text.
        if let Some(refusal) = message.and_then(crate::api::chat::message_refusal) {
            content_blocks.push(serde_json::json!({"type": "text", "text": refusal}));
        }

        // Extract tool calls
        if let Some(tool_calls) = message
            .and_then(|m| m.get("tool_calls"))
            .and_then(|tc| tc.as_array())
        {
            // A custom (freeform) call arrives as a call carrying its text
            // as `{"input": …}` (`tool_call_item`).
            for call in tool_calls.iter().filter_map(crate::api::domain::tool_call_item) {
                let input: Value = serde_json::from_str(&call.arguments)
                    .unwrap_or(Value::Object(Default::default()));
                content_blocks.push(serde_json::json!({
                    "type": "tool_use",
                    "id": call.call_id.unwrap_or_default(),
                    "name": call.name,
                    "input": input
                }));
            }
        }
    }

    // Map finish_reason
    let finish_reason = choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(|r| r.as_str());
    let wrote_calls = content_blocks.iter().any(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_use"));
    let stop_reason = anthropic_stop_for(finish_reason.map(FinishReason::normalize).as_ref(), wrote_calls);

    // Extract usage and apply token scaling (using effective upstream limit)
    let token_scale = match (client_context_window, context_window) {
        (Some(client_cw), Some(upstream_cw)) if upstream_cw > 0 && client_cw > upstream_cw => {
            let effective_upstream = (upstream_cw - max_output_tokens as i32).max(1);
            client_cw as f64 / effective_upstream as f64
        }
        _ => 1.0,
    };
    let scale = |tokens: u64| -> u64 {
        if token_scale > 1.0 {
            (tokens as f64 * token_scale).round() as u64
        } else {
            tokens
        }
    };

    let usage = response_json.get("usage");
    let raw_prompt = usage
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(|t| t.as_u64())
        .unwrap_or(input_tokens as u64);
    let raw_completion = usage
        .and_then(|u| u.get("completion_tokens"))
        .and_then(|t| t.as_u64())
        .unwrap_or(0);
    // OpenAI prompt_tokens INCLUDES cached; Anthropic input_tokens is disjoint
    // from cache_* — subtract the cache before scaling so the reported total
    // (input_tokens + cache_read + cache_creation) stays correct.
    let cache = CacheUsage::from_openai(usage, "prompt_tokens_details");
    let prompt_tokens = scale(cache.exclusive_prompt(raw_prompt));
    let completion_tokens = scale(raw_completion);
    if token_scale > 1.0 {
        tracing::info!(
            raw_input = raw_prompt,
            raw_output = raw_completion,
            scaled_input = prompt_tokens,
            scaled_output = completion_tokens,
            token_scale = format!("{token_scale:.2}"),
            "token scaling applied — client sees scaled values"
        );
    }

    let mut response = serde_json::json!({
        "id": format!("msg_{}", crate::ids::client_id(request_id)),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content_blocks,
        "stop_reason": stop_reason,
        "stop_sequence": null,
        "usage": {
            "input_tokens": prompt_tokens,
            "output_tokens": completion_tokens
        }
    });
    cache.scaled(scale).apply_anthropic(&mut response["usage"]);
    stamp_model_info(&mut response, context_window, client_context_window);
    response
}

/// Stamp `model_info.context_window` — the window THIS response's usage figures
/// are measured against.
///
/// Every caller is a path that BUILDS an Anthropic response from another
/// protocol, which is exactly where token scaling applies: where
/// `client_context_window` exceeds the upstream's, the counts in the same body
/// have already been inflated by `client_cw / upstream_cw`. The window stated
/// here must therefore be the client one too, or the client compares inflated
/// usage against the smaller real window and compacts far too early, discarding
/// context it still had.
///
/// One helper because the three non-streaming builders and the streaming
/// builder must agree: while each stamped its own, the streaming and
/// non-streaming halves of one route advertised DIFFERENT windows, and the
/// Gemini path advertised none while still scaling its counts. Nothing reports
/// that — the client simply compacts at the wrong moment.
fn stamp_model_info(
    response: &mut serde_json::Value,
    context_window: Option<i32>,
    client_context_window: Option<i32>,
) {
    if let Some(cw) = client_context_window.or(context_window) {
        response["model_info"] = serde_json::json!({ "context_window": cw });
    }
}

// ─── Part E: Streaming Response Translation (any upstream → Responses SSE) ───

/// State machine that converts DomainEvents into OpenAI Responses API SSE events.
///
/// Every output item streams the way the spec frames it: `output_item.added`,
/// its deltas, then closing events that restate the WHOLE content —
/// `output_text.done` and `content_part.done` for a message,
/// `reasoning_summary_text.done` and `reasoning_summary_part.done` for
/// reasoning, `function_call_arguments.done` for a call — and an
/// `output_item.done` carrying the complete item. `response.completed` carries
/// every item as its `output`. A client that assembles its answer from the done
/// events rather than the deltas (Codex does) must read exactly what the deltas
/// streamed, so every closing event is built from the text the deltas carried.
///
/// Each `output_index` names one item and indexes only grow. A reasoning or
/// message item closes before any other item opens. Function calls are kept
/// open side by side, one per upstream call index, so arguments an upstream
/// interleaves across parallel calls each reach their own call; they close
/// together when text resumes or the response completes. Call boundaries
/// follow the response-phase accumulator's reading, so policy and the client
/// see the same calls: on an upstream that streams every call whole (Gemini)
/// each call event is a call; elsewhere a delta at an open call's index
/// continues it unless it names ANOTHER id or name (compared only where both
/// sides name one — servers repeat the id or the name on every delta, or send
/// the name first and the id later). A Chat upstream may number a call's later
/// deltas by position (a lax server sends no index after the first), so there a
/// delta naming nothing, at an index no call has claimed, continues the call
/// opened last.
pub struct ResponsesResponseBuilder {
    /// The answer's finish was a failure (`FinishReason::Error`): an upstream
    /// error after it is the client's, not a whole answer's.
    failed_finish: bool,
    response_id: String,
    model: String,
    /// The response id as item ids embed it (`msg_<base>_<output_index>`).
    id_base: String,
    response_created: bool,
    /// Every item opened so far, in `output_index` order.
    items: Vec<ResponsesItem>,
    /// The open reasoning or message item, as a position in `items`.
    open: Option<usize>,
    /// The open function calls, as positions in `items`, in the order opened.
    open_calls: Vec<usize>,
    /// The calls whose later arguments were withheld — bytes after the call's
    /// item closed, or after a custom call's end: the client is told once per
    /// call, in a message after the calls (`write_withheld_notices`); the audit
    /// reads them through [`Self::take_withheld_calls`].
    withheld: crate::pipeline::response::WithheldCalls,
    /// The ids minted for calls announced before the upstream identified them.
    minted: crate::pipeline::response::MintedIds,
    input_tokens: u32,
    output_tokens: u32,
    reasoning_tokens: Option<u32>,
    cache_creation_tokens: Option<u32>,
    cache_read_tokens: Option<u32>,
    /// Currently-open `web_search_call` output_item awaiting the matching
    /// `ServerToolResult` / `ServerToolError` to emit `.completed` then
    /// `output_item.done`. Carries the output_index, item_id, and action JSON
    /// so the close events match the open events byte-for-byte.
    pending_web_search_call: Option<PendingResponsesWebSearchCall>,
    /// While true, `TextDelta` events are dropped at the wire (matching the
    /// non-streaming Responses visible-mode walker, which discards round-0
    /// preamble text — preserves spec ordering of `web_search_call` BEFORE
    /// the assistant message item). Set by `enter_visible_mode_round()`,
    /// cleared once a `ServerToolResult|Error` closes the matching
    /// `web_search_call` (next round's TextDeltas land normally).
    drop_round_text: bool,
    /// URL+title pairs harvested from `ServerToolResult.content` events
    /// the substitution loop emitted earlier in this stream — deduped
    /// by URL on push so each unique hit emits exactly one citation.
    /// Empty when no visible-mode rounds dispatched (or only failed
    /// dispatches, which carry no URLs to cite).
    visible_mode_url_sources: Vec<crate::pipeline::response_blocks::UrlCitationSource>,
    /// The next event's `sequence_number` — see [`Self::responses_sse`].
    sequence_number: u64,
    /// Set by the first `Done`; a repeated one changes nothing.
    finished: bool,
    /// Set once `response.completed` (or `.incomplete`) is sent: the response
    /// the client holds is final, so nothing streamed after it can be added.
    completed: bool,
    /// The status of a `response.completed` held back at `Done`: a Chat
    /// upstream sends its usage in a chunk AFTER the one carrying
    /// `finish_reason` (`stream_options.include_usage`), and
    /// `response.completed` is where a Responses client reads it — sent at
    /// `Done`, it would state zero tokens. Sent on the next `Usage`, or at the
    /// stream-end flush if none comes.
    pending_completed: Option<Option<Incomplete>>,
    /// The client's `namespace` tools: a call to a member is named to the
    /// client as the member of its namespace (`api::namespaces`).
    namespaced: std::sync::Arc<crate::api::namespaces::NamespacedTools>,
}

/// Why a translated Responses turn stopped short: a reason the upstream's
/// finish stated (`incomplete_details.reason`), or a stream that ended with
/// no finish at all, whose cause the gateway cannot know — the spec's reason
/// is optional, and is left unstated.
#[derive(Debug, Clone, Copy)]
enum Incomplete {
    Reason(&'static str),
    CutShort,
}

/// One output item of the streamed response.
struct ResponsesItem {
    id: String,
    kind: ResponsesItemKind,
    /// What the deltas carried: the reasoning summary, the message text, or
    /// the call's arguments.
    text: String,
    /// The complete item as `output_item.done` sent it — what
    /// `response.completed` lists. `None` while the item is open.
    closed: Option<Value>,
    /// Its `output_item.added` was sent. A function call is announced once it
    /// is identified — see [`ResponsesResponseBuilder::announce`].
    announced: bool,
}

enum ResponsesItemKind {
    Reasoning,
    Message,
    /// A message whose one part is the model's refusal (a `refusal` part).
    Refusal,
    /// `call_id` is the upstream's own id (empty until it names one) and
    /// `index` its call index — what a continuing delta is compared with.
    /// `wire_call_id` is the id the client is given, fixed when the call is
    /// announced (empty until then): the upstream's, or one minted here when
    /// it has named none by then (Gemini's ids are optional) — the spec
    /// requires every call to carry a unique one, and the client answers each
    /// call by it.
    FunctionCall { call_id: String, name: String, index: usize, wire_call_id: String },
    WebSearchCall,
}

/// The kind of text item [`ResponsesResponseBuilder::text_item`] opens.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TextItem {
    Reasoning,
    Message,
    Refusal,
}

/// In-flight `web_search_call` output_item state, kept between
/// `ServerToolCallDelta` (open) and `ServerToolResult|Error` (close).
struct PendingResponsesWebSearchCall {
    output_index: usize,
    item_id: String,
    action: serde_json::Value,
}

impl ResponsesResponseBuilder {
    pub fn new(response_id: String, model: String) -> Self {
        let id_base = response_id
            .strip_prefix("resp_")
            .unwrap_or(&response_id)
            .replace('-', "");
        Self {
            response_id,
            model,
            id_base,
            response_created: false,
            items: Vec::new(),
            open: None,
            open_calls: Vec::new(),
            withheld: crate::pipeline::response::WithheldCalls::default(),
            minted: crate::pipeline::response::MintedIds::default(),
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: None,
            cache_creation_tokens: None,
            cache_read_tokens: None,
            pending_web_search_call: None,
            drop_round_text: false,
            visible_mode_url_sources: Vec::new(),
            sequence_number: 0,
            finished: false,
            completed: false,
            failed_finish: false,
            pending_completed: None,
            namespaced: Default::default(),
        }
    }

    /// Name the client's namespace members as it declared them
    /// (`ClientToolFacts::namespaced`).
    pub fn with_namespaced_tools(mut self, namespaced: std::sync::Arc<crate::api::namespaces::NamespacedTools>) -> Self {
        self.namespaced = namespaced;
        self
    }

    /// One Responses streaming event. Every event the spec defines carries a
    /// `sequence_number` — its position in the stream, from 0 — so it is
    /// stamped here, the one place each event this builder sends passes.
    fn responses_sse(&mut self, event_type: &str, mut data: Value) -> String {
        data["sequence_number"] = self.sequence_number.into();
        self.sequence_number += 1;
        format_responses_sse(event_type, &data)
    }

    /// Signal from the substitution agent loop: the events about to be
    /// replayed are from a round whose intercepted server-tool will be
    /// emulated visibly, so `web_search_call` output_items must precede
    /// the assistant message. Drop round-0 `TextDelta` events to keep the
    /// message item from opening at a low `output_index` — once a
    /// `web_search_call` has been emitted, subsequent `TextDelta`s land
    /// normally at the next index. No-op if a message item is already open
    /// from a prior non-visible round (the agent loop decides visible-mode at
    /// request time, not mid-stream).
    pub fn enter_visible_mode_round(&mut self) {
        if !self.message_open() {
            self.drop_round_text = true;
        }
    }

    /// Whether the client has been handed the stream's end
    /// (`response.completed` / `.incomplete`).
    pub fn terminal_sent(&self) -> bool {
        self.completed
    }

    /// The calls whose arguments were withheld, not yet taken — for the
    /// audit row, which says the client's copy of them stops short.
    pub fn take_withheld_calls(&mut self) -> Vec<(usize, crate::pipeline::response::Withheld)> {
        self.withheld.take_unreported()
    }

    /// The ids minted for calls announced before the upstream identified
    /// them, not yet taken — for the audit row.
    pub fn take_minted_ids(&mut self) -> Vec<(usize, String)> {
        self.minted.take()
    }

    /// Tell the client, once per call, that arguments of a call arrived after
    /// it ended and were withheld — a message after the calls, as the turn
    /// ends (a message opened sooner would close calls still streaming).
    fn write_withheld_notices(&mut self, out: &mut Vec<String>) {
        for text in self.withheld.untold() {
            let i = self.text_item(TextItem::Message, out);
            self.items[i].text.push_str(text);
            let id = self.items[i].id.clone();
            out.push(self.responses_sse("response.output_text.delta", serde_json::json!({
                "type": "response.output_text.delta",
                "item_id": id,
                "output_index": i,
                "content_index": 0,
                "delta": text,
                "logprobs": []
            })));
        }
    }

    fn message_open(&self) -> bool {
        self.open
            .is_some_and(|i| matches!(self.items[i].kind, ResponsesItemKind::Message))
    }

    /// A refusal item is open: the refusal the client is reading continues
    /// in it, whatever round it streams in.
    fn refusal_open(&self) -> bool {
        self.open
            .is_some_and(|i| matches!(self.items[i].kind, ResponsesItemKind::Refusal))
    }

    /// Append an item at the next `output_index`, announcing it when
    /// `announce` — every item but a function call not yet identified.
    fn open_item(&mut self, kind: ResponsesItemKind, announce: bool, out: &mut Vec<String>) -> usize {
        let output_index = self.items.len();
        let prefix = match kind {
            ResponsesItemKind::Reasoning => "rs",
            ResponsesItemKind::Message | ResponsesItemKind::Refusal => "msg",
            ResponsesItemKind::FunctionCall { .. } => "fc",
            ResponsesItemKind::WebSearchCall => "ws",
        };
        let id = format!("{prefix}_{}_{output_index}", self.id_base);
        self.items.push(ResponsesItem { id, kind, text: String::new(), closed: None, announced: false });
        if announce {
            self.announce(output_index, out);
        }
        output_index
    }

    /// Send item `i`'s `output_item.added`, once — after every earlier item's,
    /// so the client meets them in `output_index` order.
    ///
    /// A function call waits — its arguments held with it, sent here as one
    /// delta — until it is identified (named, with the upstream's id), it
    /// closes, or a later item opens: a server may send a call's name first
    /// and its id on a later delta, and the id the client is handed at
    /// `output_item.added` is the one it answers by — fixed here, the
    /// upstream's when it has sent one by now, else minted (the spec requires
    /// every call to carry a unique id).
    fn announce(&mut self, i: usize, out: &mut Vec<String>) {
        for j in 0..=i {
            if self.items[j].announced {
                continue;
            }
            self.items[j].announced = true;
            let id = self.items[j].id.clone();
            let minted = format!("call_{}_{j}", self.id_base);
            if let ResponsesItemKind::FunctionCall { call_id, index, .. } = &self.items[j].kind
                && call_id.is_empty()
            {
                self.minted.mint(*index, minted.clone());
            }
            let item = match &mut self.items[j].kind {
                ResponsesItemKind::Reasoning => {
                    serde_json::json!({"id": id, "type": "reasoning", "summary": []})
                }
                ResponsesItemKind::Message | ResponsesItemKind::Refusal => serde_json::json!({
                    "id": id, "type": "message", "status": "in_progress",
                    "role": "assistant", "content": []
                }),
                ResponsesItemKind::FunctionCall { call_id, name, wire_call_id, .. } => {
                    *wire_call_id = if call_id.is_empty() { minted } else { call_id.clone() };
                    let mut item = serde_json::json!({
                        "id": id, "type": "function_call", "status": "in_progress",
                        "call_id": wire_call_id, "name": name, "arguments": ""
                    });
                    self.namespaced.split_item(&mut item);
                    item
                }
                // Announced by its own opener, which carries the action.
                ResponsesItemKind::WebSearchCall => continue,
            };
            out.push(self.responses_sse("response.output_item.added", serde_json::json!({
                "type": "response.output_item.added",
                "output_index": j,
                "item": item
            })));
            // Arguments that arrived before the call was announced, sent now.
            if matches!(self.items[j].kind, ResponsesItemKind::FunctionCall { .. }) && !self.items[j].text.is_empty() {
                let delta = self.items[j].text.clone();
                out.push(self.responses_sse("response.function_call_arguments.delta", serde_json::json!({
                    "type": "response.function_call_arguments.delta",
                    "item_id": id,
                    "output_index": j,
                    "delta": delta
                })));
            }
        }
    }

    /// The open reasoning, message or refusal item of the kind asked for,
    /// opening one (and closing whatever else is open first) when there is
    /// none.
    fn text_item(&mut self, want: TextItem, out: &mut Vec<String>) -> usize {
        if let Some(i) = self.open {
            match (&self.items[i].kind, want) {
                (ResponsesItemKind::Message, TextItem::Message)
                | (ResponsesItemKind::Reasoning, TextItem::Reasoning)
                | (ResponsesItemKind::Refusal, TextItem::Refusal) => return i,
                _ => {}
            }
        }
        self.close_open(None, out);
        let i = if want == TextItem::Refusal {
            let i = self.open_item(ResponsesItemKind::Refusal, true, out);
            let id = self.items[i].id.clone();
            out.push(self.responses_sse("response.content_part.added", serde_json::json!({
                "type": "response.content_part.added",
                "item_id": id,
                "output_index": i,
                "content_index": 0,
                "part": {"type": "refusal", "refusal": ""}
            })));
            i
        } else if want == TextItem::Message {
            let i = self.open_item(ResponsesItemKind::Message, true, out);
            let id = self.items[i].id.clone();
            out.push(self.responses_sse("response.content_part.added", serde_json::json!({
                "type": "response.content_part.added",
                "item_id": id,
                "output_index": i,
                "content_index": 0,
                "part": {"type": "output_text", "text": "", "annotations": [], "logprobs": []}
            })));
            i
        } else {
            let i = self.open_item(ResponsesItemKind::Reasoning, true, out);
            let id = self.items[i].id.clone();
            out.push(self.responses_sse("response.reasoning_summary_part.added", serde_json::json!({
                "type": "response.reasoning_summary_part.added",
                "item_id": id,
                "output_index": i,
                "summary_index": 0,
                "part": {"type": "summary_text", "text": ""}
            })));
            i
        };
        self.open = Some(i);
        i
    }

    /// Open function call `index` (the stream's number for it), named by
    /// `call_id` / `name` (either may be empty), announced at once only when
    /// both are known — see [`Self::announce`].
    fn open_call(&mut self, call_id: String, name: String, index: usize, out: &mut Vec<String>) -> usize {
        // Text closes before a call opens.
        if let Some(t) = self.open.take() {
            self.close_text(t, None, out);
        }
        let identified = !call_id.is_empty() && !name.is_empty();
        let kind = ResponsesItemKind::FunctionCall { call_id, name, index, wire_call_id: String::new() };
        let i = self.open_item(kind, identified, out);
        self.open_calls.push(i);
        i
    }

    /// The item of call `n` (the stream's number for it), if one opened.
    fn call_item(&self, n: usize) -> Option<usize> {
        self.items.iter().position(|item| matches!(item.kind, ResponsesItemKind::FunctionCall { index, .. } if index == n))
    }

    /// Close every open item, in `output_index` order, restating each one's
    /// whole content. `turn_end` is the turn's incomplete reason when the turn
    /// is ending (`Some(None)` = completed): only then are citations attached
    /// to a message and one stopped short marked `incomplete`.
    fn close_open(&mut self, turn_end: Option<Option<Incomplete>>, out: &mut Vec<String>) {
        let mut open: Vec<usize> = std::mem::take(&mut self.open_calls);
        open.extend(self.open.take());
        open.sort_unstable();
        for i in open {
            match self.items[i].kind {
                ResponsesItemKind::FunctionCall { .. } => self.close_call(i, turn_end, out),
                _ => self.close_text(i, turn_end, out),
            }
        }
    }

    /// Close reasoning or message item `i` — see [`Self::close_open`].
    fn close_text(&mut self, i: usize, turn_end: Option<Option<Incomplete>>, out: &mut Vec<String>) {
        let id = self.items[i].id.clone();
        let text = std::mem::take(&mut self.items[i].text);
        let closed = if matches!(self.items[i].kind, ResponsesItemKind::Refusal) {
            out.push(self.responses_sse("response.refusal.done", serde_json::json!({
                "type": "response.refusal.done",
                "item_id": id,
                "output_index": i,
                "content_index": 0,
                "refusal": text
            })));
            let part = serde_json::json!({"type": "refusal", "refusal": text});
            out.push(self.responses_sse("response.content_part.done", serde_json::json!({
                "type": "response.content_part.done",
                "item_id": id,
                "output_index": i,
                "content_index": 0,
                "part": part
            })));
            let status = match turn_end {
                Some(Some(_)) => "incomplete",
                _ => "completed",
            };
            serde_json::json!({
                "id": id, "type": "message", "status": status, "role": "assistant",
                "content": [part]
            })
        } else if matches!(self.items[i].kind, ResponsesItemKind::Reasoning) {
            out.push(self.responses_sse("response.reasoning_summary_text.done", serde_json::json!({
                "type": "response.reasoning_summary_text.done",
                "item_id": id,
                "output_index": i,
                "summary_index": 0,
                "text": text
            })));
            let part = serde_json::json!({"type": "summary_text", "text": text});
            out.push(self.responses_sse("response.reasoning_summary_part.done", serde_json::json!({
                "type": "response.reasoning_summary_part.done",
                "item_id": id,
                "output_index": i,
                "summary_index": 0,
                "part": part
            })));
            serde_json::json!({"id": id, "type": "reasoning", "summary": [part]})
        } else {
            // `url_citation` annotations for the visible-mode URLs harvested
            // this turn, attached to the message the turn ends on — between
            // its last `output_text.delta` and its `output_text.done`, so an
            // SDK that stream-renders citation chips sees them in place.
            let mut annotations = Vec::new();
            if turn_end.is_some() && !self.visible_mode_url_sources.is_empty() {
                let citations = crate::pipeline::response_blocks::compute_url_citations(
                    &text,
                    &self.visible_mode_url_sources,
                );
                for (annotation_index, citation) in citations.iter().enumerate() {
                    let annotation = crate::pipeline::response_blocks::url_citation_to_json(citation);
                    out.push(self.responses_sse(
                        "response.output_text.annotation.added",
                        serde_json::json!({
                            "type": "response.output_text.annotation.added",
                            "item_id": id,
                            "output_index": i,
                            "content_index": 0,
                            "annotation_index": annotation_index,
                            "annotation": annotation,
                        }),
                    ));
                    annotations.push(annotation);
                }
            }
            out.push(self.responses_sse("response.output_text.done", serde_json::json!({
                "type": "response.output_text.done",
                "item_id": id,
                "output_index": i,
                "content_index": 0,
                "text": text,
                "logprobs": []
            })));
            let part = serde_json::json!({
                "type": "output_text", "text": text, "annotations": annotations, "logprobs": []
            });
            out.push(self.responses_sse("response.content_part.done", serde_json::json!({
                "type": "response.content_part.done",
                "item_id": id,
                "output_index": i,
                "content_index": 0,
                "part": part
            })));
            let status = match turn_end {
                Some(Some(_)) => "incomplete",
                _ => "completed",
            };
            serde_json::json!({
                "id": id, "type": "message", "status": status, "role": "assistant",
                "content": [part]
            })
        };
        self.finish_item(i, closed, out);
    }

    /// Close function call `i`, restating its whole arguments — `incomplete`
    /// when the turn ends stopped short (the arguments may be cut), as a
    /// message is.
    fn close_call(&mut self, i: usize, turn_end: Option<Option<Incomplete>>, out: &mut Vec<String>) {
        self.announce(i, out);
        let id = self.items[i].id.clone();
        // The closed item holds the arguments from here on.
        let arguments = std::mem::take(&mut self.items[i].text);
        let ResponsesItemKind::FunctionCall { name, wire_call_id, .. } = &self.items[i].kind else {
            return;
        };
        let status = match turn_end {
            Some(Some(_)) => "incomplete",
            _ => "completed",
        };
        let mut closed = serde_json::json!({
            "id": id, "type": "function_call", "status": status,
            "call_id": wire_call_id, "name": name, "arguments": arguments
        });
        self.namespaced.split_item(&mut closed);
        out.push(self.responses_sse("response.function_call_arguments.done", serde_json::json!({
            "type": "response.function_call_arguments.done",
            "item_id": id,
            "output_index": i,
            "arguments": arguments
        })));
        self.finish_item(i, closed, out);
    }

    /// Send an item's `output_item.done` and keep it for `response.completed`.
    fn finish_item(&mut self, i: usize, closed: Value, out: &mut Vec<String>) {
        out.push(self.responses_sse("response.output_item.done", serde_json::json!({
            "type": "response.output_item.done",
            "output_index": i,
            "item": closed
        })));
        self.items[i].closed = Some(closed);
    }

    /// Process a domain event and produce zero or more Responses SSE event strings.
    pub fn process_event(&mut self, event: &DomainEvent) -> Vec<String> {
        let mut out = Vec::new();
        // Nothing follows the response's end — its completion, or an error
        // (a `response.failed` parses to the error and then a finish). The
        // final response was sent: an item opened now could never be closed
        // or listed in it. The audit state records the content.
        if self.completed {
            if matches!(
                event,
                DomainEvent::ReasoningDelta(_) | DomainEvent::TextDelta(_) | DomainEvent::RefusalDelta(_) | DomainEvent::ToolCallDelta { .. }
            ) {
                tracing::warn!("content streamed after the response ended; not sent to the client");
            }
            return out;
        }

        // Emit response.created on first meaningful event
        if !self.response_created {
            self.response_created = true;
            out.push(self.responses_sse("response.created", serde_json::json!({
                "type": "response.created",
                "response": {
                    "id": self.response_id,
                    "object": "response",
                    "status": "in_progress",
                    "model": self.model,
                    "output": []
                }
            })));
        }

        // A freeform call's end is the closing piece of its arguments.
        let event = event.as_tool_call_delta();
        match event.as_ref() {
            DomainEvent::FreeformCallEnd { .. } => {}
            DomainEvent::ReasoningDelta(text) => {
                let i = self.text_item(TextItem::Reasoning, &mut out);
                self.items[i].text.push_str(text);
                let id = self.items[i].id.clone();
                out.push(self.responses_sse("response.reasoning_summary_text.delta", serde_json::json!({
                    "type": "response.reasoning_summary_text.delta",
                    "item_id": id,
                    "output_index": i,
                    "summary_index": 0,
                    "delta": text
                })));
            }
            DomainEvent::TextDelta(text) => {
                if self.drop_round_text && !self.message_open() {
                    return out;
                }
                let i = self.text_item(TextItem::Message, &mut out);
                self.items[i].text.push_str(text);
                let id = self.items[i].id.clone();
                out.push(self.responses_sse("response.output_text.delta", serde_json::json!({
                    "type": "response.output_text.delta",
                    "item_id": id,
                    "output_index": i,
                    "content_index": 0,
                    "delta": text,
                    "logprobs": []
                })));
            }
            // The model's refusal: a message of its own whose one part is a
            // `refusal` part, as a Responses upstream writes it.
            DomainEvent::RefusalDelta(text) => {
                // Held to the round's text ordering, as a `TextDelta` is: the
                // record keeps it either way.
                if self.drop_round_text && !self.message_open() && !self.refusal_open() {
                    return out;
                }
                // The visible-mode sources a turn cites go on its text: the
                // message the refusal follows closes with them.
                if !self.visible_mode_url_sources.is_empty()
                    && let Some(i) = self.open.filter(|&i| matches!(self.items[i].kind, ResponsesItemKind::Message))
                {
                    self.open = None;
                    self.close_text(i, Some(None), &mut out);
                    // Cited once: a later message does not restate them.
                    self.visible_mode_url_sources.clear();
                }
                let i = self.text_item(TextItem::Refusal, &mut out);
                self.items[i].text.push_str(text);
                let id = self.items[i].id.clone();
                out.push(self.responses_sse("response.refusal.delta", serde_json::json!({
                    "type": "response.refusal.delta",
                    "item_id": id,
                    "output_index": i,
                    "content_index": 0,
                    "delta": text
                })));
            }
            // Bytes no call may take — of no call, or a custom call's text
            // after its end — are withheld.
            DomainEvent::ToolCallDelta { index, arguments_delta, .. } if event.is_withheld_piece() => {
                if self.withheld.withhold(*index, arguments_delta) {
                    tracing::warn!(index, "tool-call arguments arrived for no open call; withheld");
                }
            }
            // A built-in tool's call reaches a Responses client as the
            // upstream's own item, on a pass-through; a call this builder
            // would write is told, as the turn ends, not to have been carried.
            DomainEvent::ToolCallDelta { index, form: CallArguments::ClientBuiltin(builtin), .. } => {
                if self.withheld.not_carried(*index, *builtin) {
                    tracing::warn!(index, tool = builtin.tool_name(), "a built-in tool call cannot reach this client; not carried");
                }
            }
            // A server tool's input is no client's call.
            e if e.not_a_client_call() => {}
            DomainEvent::ToolCallDelta {
                index,
                id,
                function_name,
                arguments_delta,
                ..
            } => {
                // A call is its number on the stream: the delta goes to that
                // call's item, or opens it. Nothing is written into a closed
                // item — a second item under a closed call's id would have the
                // client run it twice — and the bytes are withheld.
                let item = self.call_item(*index);
                let closed = item.is_some_and(|i| self.items[i].closed.is_some());
                if closed {
                    if self.withheld.withhold(*index, arguments_delta) {
                        tracing::warn!(index, "tool-call arguments arrived after the call ended; withheld");
                    }
                    return out;
                }
                let i = match item {
                    Some(i) => i,
                    None => self.open_call(
                        id.clone().unwrap_or_default(),
                        function_name.clone().unwrap_or_default(),
                        *index,
                        &mut out,
                    ),
                };
                // A continuing delta fills in what the call lacked.
                if let ResponsesItemKind::FunctionCall { call_id, name, .. } = &mut self.items[i].kind {
                    if call_id.is_empty() && let Some(id) = id {
                        call_id.clone_from(id);
                    }
                    if name.is_empty() && let Some(n) = function_name {
                        name.clone_from(n);
                    }
                }
                let identified = matches!(
                    &self.items[i].kind,
                    ResponsesItemKind::FunctionCall { call_id, name, .. } if !call_id.is_empty() && !name.is_empty()
                );
                if identified {
                    self.announce(i, &mut out);
                }
                if !self.items[i].announced {
                    self.items[i].text.push_str(arguments_delta);
                } else if !arguments_delta.is_empty() {
                    self.items[i].text.push_str(arguments_delta);
                    let item_id = self.items[i].id.clone();
                    out.push(self.responses_sse("response.function_call_arguments.delta", serde_json::json!({
                        "type": "response.function_call_arguments.delta",
                        "item_id": item_id,
                        "output_index": i,
                        "delta": arguments_delta
                    })));
                }
            }
            DomainEvent::Usage(usage) => {
                if usage.prompt_tokens > 0 { self.input_tokens = usage.prompt_tokens; }
                if usage.completion_tokens > 0 { self.output_tokens = usage.completion_tokens; }
                if usage.reasoning_tokens.is_some() { self.reasoning_tokens = usage.reasoning_tokens; }
                if usage.cache_creation_tokens.is_some() { self.cache_creation_tokens = usage.cache_creation_tokens; }
                if usage.cache_read_tokens.is_some() { self.cache_read_tokens = usage.cache_read_tokens; }
                if let Some(incomplete) = self.pending_completed.take() {
                    self.complete(incomplete, &mut out);
                }
            }
            DomainEvent::Done { finish_reason, native_finish_reason } => {
                if self.finished {
                    return out;
                }
                self.finished = true;
                self.failed_finish = crate::api::domain::FinishReason::is_failure(finish_reason.as_ref(), native_finish_reason.as_deref());
                // Usage may still follow — see `pending_completed`. The open
                // item closes with the response, so a delta an upstream sends
                // after its finish still lands in it.
                self.pending_completed = Some(responses_incomplete(finish_reason.as_ref()));
            }
            // An error after the answer's finish (`response.completed`
            // waiting for the usage) leaves a whole answer: the response is
            // completed, and the error is the audit's alone.
            DomainEvent::Error { message, code } if self.pending_completed.is_some() && !self.failed_finish => {
                tracing::warn!(error_message = %message, error_code = ?code, "an error after the finished answer; the answer is ended");
                if let Some(incomplete) = self.pending_completed.take() {
                    self.complete(incomplete, &mut out);
                }
            }
            // An error ends the client's stream: nothing is written after it,
            // and nothing before it is closed — a failed response holds no
            // call the client may run.
            DomainEvent::Error { message, code } => {
                tracing::warn!(error_message = %message, error_code = ?code, "stream ended with an error");
                self.completed = true;
                out.push(self.responses_sse(
                    "error",
                    crate::error::envelope::openai_stream_error(
                        crate::api::sse::ApiVersion::Responses,
                        message,
                        code.as_deref(),
                    ),
                ));
            }
            // ImageGeneration events are native Responses API — raw SSE already forwarded.
            DomainEvent::ImageGeneration { .. } => {}
            // Substitution-emulated server-tool events: the agent loop
            // synthesises these between substitution rounds when the
            // intercepted tool was a native server-tool
            // (`InterceptBinding.original_server_type.is_some()`). Renders
            // as native `web_search_call` output_items — `output_item.added
            // (in_progress)` → `web_search_call.in_progress` →
            // `web_search_call.completed` (success only) → `output_item.done`
            // — at the next `output_index`, BEFORE the assistant message:
            // `enter_visible_mode_round()` drops the round's preamble
            // `TextDelta`s so the message opens after every web_search_call
            // (matches native OpenAI ordering and the non-streaming Responses
            // visible-mode walker in `pipeline::response_blocks`).
            // URL+title pairs harvested from each `ServerToolResult.content`
            // feed the `response.output_text.annotation.added` events sent
            // when the turn's message closes — substring-matched into the
            // assistant text where possible, span-less fallback otherwise.
            DomainEvent::ServerToolCallDelta {
                tool_use_id,
                input_delta,
                ..
            } => {
                self.emit_web_search_call_open(tool_use_id, input_delta, &mut out);
            }
            DomainEvent::ServerToolResult { content, .. } => {
                let sources = crate::pipeline::response_blocks::extract_url_citation_sources_from_search_content(content);
                for src in sources {
                    if !self
                        .visible_mode_url_sources
                        .iter()
                        .any(|s| s.url == src.url)
                    {
                        self.visible_mode_url_sources.push(src);
                    }
                }
                self.emit_web_search_call_close(false, &mut out);
            }
            DomainEvent::ServerToolError { .. } => {
                self.emit_web_search_call_close(true, &mut out);
            }
        }

        out
    }

    /// Open a synthesised `web_search_call` output_item at the next free
    /// `output_index` (BEFORE any assistant message — `drop_round_text`
    /// keeps the message from opening prematurely). Stores the in-flight
    /// `(output_index, item_id, action)` so the matching close events can
    /// reference the same identifiers.
    fn emit_web_search_call_open(
        &mut self,
        tool_use_id: &str,
        input_delta: &str,
        out: &mut Vec<String>,
    ) {
        self.close_open(None, out);
        let oi = self.open_item(ResponsesItemKind::WebSearchCall, true, out);
        let item_id = crate::pipeline::web_replay::responses_search_item_id(tool_use_id);
        self.items[oi].id.clone_from(&item_id);
        let action = responses_web_search_action(input_delta);
        out.push(self.responses_sse(
            "response.output_item.added",
            serde_json::json!({
                "type": "response.output_item.added",
                "output_index": oi,
                "item": {
                    "id": item_id,
                    "type": "web_search_call",
                    "status": "in_progress",
                    "action": action,
                }
            }),
        ));
        out.push(self.responses_sse(
            "response.web_search_call.in_progress",
            serde_json::json!({
                "type": "response.web_search_call.in_progress",
                "output_index": oi,
                "item_id": item_id,
            }),
        ));
        self.pending_web_search_call = Some(PendingResponsesWebSearchCall {
            output_index: oi,
            item_id,
            action,
        });
    }

    /// Stream-end flush: the response held for its usage is sent (one whose
    /// stream ended with no finish is [`Self::close_cut_short`]'s) — plus a
    /// defense-in-depth close for any in-flight
    /// `web_search_call` output_item. No current loop-exit path leaves
    /// `pending_web_search_call` non-empty (open + close fire in the same
    /// synchronous for-loop with no `.await` between them, and the
    /// cancel-mid-dispatch branch bails BEFORE the open), but a future
    /// bail point that splits open from close would dangle the wire
    /// `output_item.added (in_progress)` without a matching
    /// `output_item.done`. This guarantees the client's state machine
    /// always resolves.
    pub fn flush_pending(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        if self.completed {
            return out;
        }
        if self.pending_web_search_call.is_some() {
            self.emit_web_search_call_close(true, &mut out);
        }
        if let Some(incomplete) = self.pending_completed.take() {
            self.complete(incomplete, &mut out);
        }
        out
    }

    /// Close a response whose upstream stream closed with no finish (cut
    /// short): it ends `incomplete`, its open items closed and every call
    /// announced, so the client holds every call the audit records. Called
    /// only for an upstream that ENDED the stream — a stalled one is given the
    /// gateway's timeout error instead (`DomainEvent::Error`); a response that
    /// already ended, or opened no item of the answer, is left as it is (the
    /// stream's end tells the client to retry).
    pub fn close_cut_short(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.completed && self.response_created && !self.items.is_empty() {
            self.complete(Some(Incomplete::CutShort), &mut out);
        }
        out
    }

    /// End the response: close the open item, then send `response.completed`
    /// (or `.incomplete`) carrying the usage received so far and every closed
    /// item as `output` — the response a client that reads only the terminal
    /// event (the OpenAI SDK's final response) is handed.
    fn complete(&mut self, incomplete: Option<Incomplete>, out: &mut Vec<String>) {
        self.write_withheld_notices(out);
        self.close_open(Some(incomplete), out);
        self.completed = true;
        out.push(self.response_completed(incomplete));
    }

    fn response_completed(&mut self, incomplete: Option<Incomplete>) -> String {
        let mut usage_json = serde_json::json!({
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.input_tokens + self.output_tokens
        });
        if let Some(rt) = self.reasoning_tokens {
            usage_json["output_tokens_details"] = serde_json::json!({"reasoning_tokens": rt});
        }
        CacheUsage::from_parts(self.cache_read_tokens, self.cache_creation_tokens)
            .apply_responses(&mut usage_json);
        // Sent once, at the end: the closed items move into it.
        let output: Vec<Value> = self.items.iter_mut().filter_map(|item| item.closed.take()).collect();
        let mut response = serde_json::json!({
            "id": self.response_id,
            "object": "response",
            "model": self.model,
            "output": output,
            "usage": usage_json
        });
        stamp_responses_status(&mut response, incomplete);
        // The spec closes a response that stopped short with its own event,
        // `response.incomplete`; a client dispatches on the event type.
        let event = if incomplete.is_some() { "response.incomplete" } else { "response.completed" };
        self.responses_sse(event, serde_json::json!({
            "type": event,
            "response": response
        }))
    }

    /// Close the in-flight `web_search_call` output_item with `completed`
    /// (success) or `failed` (executor error) status. Clears
    /// `drop_round_text` so the next round's `TextDelta`s open the message
    /// normally.
    fn emit_web_search_call_close(&mut self, error: bool, out: &mut Vec<String>) {
        let Some(pending) = self.pending_web_search_call.take() else {
            return;
        };
        let status = if error { "failed" } else { "completed" };
        // The spec streams no event for a failed search; the item's own
        // `status` is where a failure is stated.
        if !error {
            out.push(self.responses_sse(
                "response.web_search_call.completed",
                serde_json::json!({
                    "type": "response.web_search_call.completed",
                    "output_index": pending.output_index,
                    "item_id": pending.item_id,
                }),
            ));
        }
        let closed = serde_json::json!({
            "id": pending.item_id,
            "type": "web_search_call",
            "status": status,
            "action": pending.action,
        });
        self.finish_item(pending.output_index, closed, out);
        self.drop_round_text = false;
    }
}

/// The `web_search_tool_result_error.error_code` for a search the gateway ran
/// and could not complete. Anthropic's set is closed — `too_many_requests`,
/// `invalid_tool_input`, `max_uses_exceeded`, `query_too_long`,
/// `request_too_large`, `unavailable` — so every failure lands on one of them:
/// the model's own input (or a policy refusing it) is `invalid_tool_input`,
/// and `unavailable` ("an internal error occurred") is anything the client did
/// not cause and could not fix by asking differently. `request_too_large` names
/// a too-large REQUEST (a long domain list), never a result too large to keep.
pub(crate) fn anthropic_web_search_error_code(code: crate::web::ModelErrorCode) -> &'static str {
    use crate::web::ModelErrorCode::*;
    match code {
        TooManyRequests => "too_many_requests",
        MaxUsesExceeded => "max_uses_exceeded",
        InvalidToolInput | UrlNotAllowed => "invalid_tool_input",
        UrlNotAccessible | ContentTooLarge | UnsupportedContentType | Unavailable => "unavailable",
    }
}

/// The `action` of a `web_search_call` item for a search the gateway ran, from
/// the call's JSON arguments: the query the model asked for, when they name
/// one, as `queries` ("The search queries.") and as `query` ("The search
/// query."), the two optional members the Responses search action defines.
/// The streamed and the whole-body renderings both build it here.
pub(crate) fn responses_web_search_action(arguments: &str) -> Value {
    let input = serde_json::from_str::<Value>(arguments).unwrap_or(Value::Null);
    responses_web_search_action_of(&input)
}

/// [`responses_web_search_action`] over arguments already parsed.
pub(crate) fn responses_web_search_action_of(input: &Value) -> Value {
    let mut action = serde_json::json!({"type": "search"});
    if let Some(q) = input.get("query").and_then(Value::as_str) {
        action["queries"] = serde_json::json!([q]);
        action["query"] = Value::String(q.to_string());
    }
    action
}

fn format_responses_sse(event_type: &str, data: &Value) -> String {
    format!(
        "event: {event_type}\ndata: {}\n\n",
        serde_json::to_string(data).unwrap_or_default()
    )
}

// ─── Part F: Non-streaming Response Translation (OpenAI ChatCompletions → Responses) ───

/// Translate an OpenAI Chat Completions non-streaming response to Responses API format.
pub fn chat_completions_to_responses_response(
    response_json: &Value,
    model: &str,
    response_id: &str,
) -> Value {
    let choice = response_json
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|choices| choices.first());

    let message = choice.and_then(|c| c.get("message"));
    let mut output = Vec::new();

    // Reasoning content → reasoning output item (before message)
    let reasoning_text = message
        .and_then(crate::api::chat::message_reasoning)
        .unwrap_or_default();

    if !reasoning_text.is_empty() {
        output.push(serde_json::json!({
            "id": format!("rs_{}", crate::ids::client_id(response_id)),
            "type": "reasoning",
            "summary": [{
                "type": "summary_text",
                "text": reasoning_text
            }]
        }));
    }

    // Text content → output message item
    let content_text = message
        .and_then(|m| crate::api::chat::content_text(m.get("content")))
        .unwrap_or_default();

    if !content_text.is_empty() {
        output.push(serde_json::json!({
            "id": format!("msg_{}", crate::ids::client_id(response_id)),
            "type": "message",
            "status": "completed",
            "role": "assistant",
            "content": [{
                "type": "output_text",
                "text": content_text,
                "annotations": []
            }]
        }));
    }
    // The model's refusal → a message whose part is a `refusal` part.
    if let Some(refusal) = message.and_then(crate::api::chat::message_refusal) {
        output.push(serde_json::json!({
            "id": format!("msg_{}_refusal", crate::ids::client_id(response_id)),
            "type": "message",
            "status": "completed",
            "role": "assistant",
            "content": [{"type": "refusal", "refusal": refusal}]
        }));
    }

    // Tool calls → function_call output items
    if let Some(tool_calls) = message
        .and_then(|m| m.get("tool_calls"))
        .and_then(|tc| tc.as_array())
    {
        // A custom (freeform) call arrives as a function call carrying its
        // text as `{"input": …}` (`tool_call_item`): the Responses client
        // declared no custom tool to this upstream.
        for call in tool_calls.iter().filter_map(crate::api::domain::tool_call_item) {
            let arguments = if call.arguments.is_empty() { "{}".to_string() } else { call.arguments };
            output.push(serde_json::json!({
                "type": "function_call",
                "call_id": call.call_id.unwrap_or_default(),
                "name": call.name,
                "arguments": arguments
            }));
        }
    }

    // Usage
    let usage = response_json.get("usage");
    let input_tokens = usage
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(|t| t.as_u64())
        .unwrap_or(0);
    let output_tokens = usage
        .and_then(|u| u.get("completion_tokens"))
        .and_then(|t| t.as_u64())
        .unwrap_or(0);
    let reasoning_tokens = usage
        .and_then(|u| u.get("completion_tokens_details"))
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(|t| t.as_u64());
    let cached_tokens = usage
        .and_then(|u| u.get("prompt_tokens_details"))
        .and_then(|d| d.get("cached_tokens"))
        .and_then(|t| t.as_u64());

    // Status from finish_reason
    let finish_reason = choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(|r| r.as_str());
    let mut usage_json = serde_json::json!({
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens
    });
    if let Some(rt) = reasoning_tokens {
        usage_json["output_tokens_details"] = serde_json::json!({"reasoning_tokens": rt});
    }
    if let Some(ct) = cached_tokens {
        usage_json["input_tokens_details"] = serde_json::json!({"cached_tokens": ct});
    }

    let mut response = serde_json::json!({
        "id": response_id,
        "object": "response",
        "model": model,
        "output": output,
        "usage": usage_json
    });
    let finish = finish_reason.map(FinishReason::normalize);
    stamp_responses_status(&mut response, responses_incomplete(finish.as_ref()));
    response
}

/// Stamp a Responses body's `status`: `incomplete` with the
/// `incomplete_details: {reason}` the spec pairs with it when the upstream
/// stopped short — `max_output_tokens` at the output cap, `content_filter`
/// when a filter cut it — else `completed`.
fn stamp_responses_status(response: &mut Value, incomplete: Option<Incomplete>) {
    match incomplete {
        Some(Incomplete::Reason(reason)) => {
            response["status"] = Value::from("incomplete");
            response["incomplete_details"] = serde_json::json!({"reason": reason});
        }
        // Stopped short for a reason the spec has no word for: incomplete,
        // and no reason claimed.
        Some(Incomplete::CutShort) => {
            response["status"] = Value::from("incomplete");
            response["incomplete_details"] = Value::Null;
        }
        None => response["status"] = Value::from("completed"),
    }
}

/// A stop in Chat Completions' `finish_reason` words, over the stop
/// `FinishReason::normalize` settled from the vendor's own spelling — so a
/// non-streaming Chat client reads the same reason a streaming one does. A
/// normal stop that carries tool calls is `tool_calls`; an unrecognised stop
/// reads `stop` (Chat has no word for it).
fn chat_finish(finish: Option<FinishReason>, has_tool_calls: bool) -> &'static str {
    match finish {
        // A paused turn was cut short: Chat's word for an answer that stopped
        // before it was done, which the client may continue.
        Some(FinishReason::Length | FinishReason::Paused) => "length",
        Some(FinishReason::ToolCalls) => "tool_calls",
        Some(FinishReason::ContentFilter) => "content_filter",
        _ if has_tool_calls => "tool_calls",
        _ => "stop",
    }
}

/// A stop in Anthropic's `stop_reason` words, over the settled
/// [`FinishReason`] — the one mapping every translation onto Anthropic that
/// holds a stop word reads (streaming, non-streaming, the pass-through
/// rewrite). A Responses body states a `status` rather than a stop word, read
/// as a finish first ([`responses_answer_finish`]).
/// `end_turn` is the honest reading of a filtered or failed stop: Anthropic has
/// no value naming a filter or an error, and `refusal` names the model
/// declining, which is a claim about a different actor.
pub(crate) fn anthropic_stop_reason(finish: &FinishReason) -> &'static str {
    match finish {
        FinishReason::Stop | FinishReason::ContentFilter | FinishReason::Error => "end_turn",
        FinishReason::Length => "max_tokens",
        FinishReason::ToolCalls => "tool_use",
        // Only an Anthropic upstream pauses a turn, and a pass-through keeps
        // its own word (`compaction` too); a rendered one says "send the turn
        // back to continue", which `pause_turn` does.
        FinishReason::Paused => "pause_turn",
    }
}

/// A stop that claims tool calls when every call the turn made was withheld
/// whole — never named, or a built-in tool the client cannot run — and told
/// in its place: a plain stop, the reason riding the notice; a client handed
/// `tool_use` / `tool_calls` with no call to run cannot act on the turn. An
/// upstream that claimed calls and made none is its own defect, and any other
/// stop stands.
fn settle_withheld(finish: &FinishReason, gave_calls: bool, withheld: &crate::pipeline::response::WithheldCalls) -> FinishReason {
    match finish {
        FinishReason::ToolCalls if !gave_calls && withheld.any_whole() => FinishReason::Stop,
        other => other.clone(),
    }
}

/// [`anthropic_stop_reason`] for a turn that did or did not hand the client a
/// call: a truncation is said as such (`max_tokens` — the call may be cut
/// short) and a filtered or failed stop as a plain end even with calls (where
/// Chat, [`chat_finish`], keeps `tool_calls` for a failed turn's calls), while
/// any other stop with a call written is
/// `tool_use`, the word an Anthropic client runs calls on (a Responses or
/// Gemini upstream reports a plain stop for a turn ending in calls). Every
/// translation onto Anthropic reads it, streaming or not.
pub(crate) fn anthropic_stop_for(finish: Option<&FinishReason>, wrote_calls: bool) -> &'static str {
    match finish {
        Some(FinishReason::Length) => "max_tokens",
        // A paused turn is continued, whatever it wrote: a server tool's
        // call is the upstream's own, never one for the client to run.
        Some(FinishReason::Paused) => "pause_turn",
        // A filtered or failed turn (Gemini `MALFORMED_FUNCTION_CALL`, an
        // aborted generation) is no call to run, whatever it wrote.
        Some(FinishReason::ContentFilter | FinishReason::Error) => "end_turn",
        _ if wrote_calls => "tool_use",
        Some(f) => anthropic_stop_reason(f),
        None => "end_turn",
    }
}

/// The upstream's own stop word, when it is already Gemini's: Gemini's
/// `finishReason` values are SCREAMING_SNAKE_CASE (`STOP`, `RECITATION`,
/// `SPII`, …), and no other protocol spells a stop that way (`length`,
/// `model_length`, `end_turn`, `refusal`, `incomplete`). Read by shape rather
/// than against a copied list, so a value Gemini adds later still passes.
fn gemini_own_word(native: Option<&str>) -> Option<&str> {
    native.filter(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
}

/// A stop in Gemini's `finishReason` words — the one mapping every translation
/// onto Gemini reads, streaming or not (a Responses `status` read as a finish
/// first, [`responses_answer_finish`]). The upstream's own word is
/// kept only when it IS Gemini's ([`gemini_own_word`]: a Gemini answer
/// replayed from the response cache keeps its `RECITATION` or `SPII`); any
/// other protocol's word is stated through the settled [`FinishReason`].
pub(crate) fn gemini_finish_reason(finish: &FinishReason, native: Option<&str>) -> String {
    // Kept only where it says what the settled reason says: a finish the
    // gateway settled after a content edit (a removed call) owns the claim.
    if let Some(word) = gemini_own_word(native).filter(|w| FinishReason::normalize(w) == *finish) {
        return word.to_string();
    }
    match finish {
        FinishReason::Stop | FinishReason::ToolCalls => "STOP",
        FinishReason::Length => "MAX_TOKENS",
        FinishReason::ContentFilter => "SAFETY",
        // Gemini has no paused finish: `OTHER`, its unknown reason, rather
        // than a token limit or a natural stop it was not.
        FinishReason::Error | FinishReason::Paused => "OTHER",
    }
    .to_string()
}

/// Why a turn stopped short, in the Responses spec's words — the one mapping
/// every translation onto Responses reads, streaming or not, over the stop
/// `FinishReason::normalize` settled from the vendor's own spelling. A paused
/// turn is incomplete but states no reason: the spec's two
/// (`max_output_tokens`, `content_filter`) would each claim what did not happen.
fn responses_incomplete(finish: Option<&FinishReason>) -> Option<Incomplete> {
    match finish {
        Some(FinishReason::Length) => Some(Incomplete::Reason("max_output_tokens")),
        Some(FinishReason::ContentFilter) => Some(Incomplete::Reason("content_filter")),
        Some(FinishReason::Paused) => Some(Incomplete::CutShort),
        _ => None,
    }
}

/// A whole Responses answer's `status`; a body stating none is a completed one.
pub(crate) fn responses_answer_status(response_json: &Value) -> &str {
    response_json.get("status").and_then(|s| s.as_str()).unwrap_or("completed")
}

/// A whole Responses answer's finish, read from its status as the stream
/// reads it ([`FinishReason::of_responses_status`]).
pub(crate) fn responses_answer_finish(response_json: &Value) -> Option<FinishReason> {
    FinishReason::of_responses_status(
        responses_answer_status(response_json),
        response_json.pointer("/incomplete_details/reason").and_then(|r| r.as_str()),
    )
}

// ─── Part H: Non-streaming Response Translation (Responses → Anthropic / ChatCompletions) ───

/// Whether a Responses answer's turn ended `failed` or `cancelled` — those two
/// statuses alone (an unknown one is read as an error finish, and keeps its
/// calls). Its function and custom calls
/// are no calls to run: a translation withholds them, the client told in
/// their place ([`crate::pipeline::response::FAILED_TURN_NOTICE`]) and the row
/// told by [`crate::pipeline::response_pipeline::record_calls_not_carried`],
/// so its finish claims no call. (A stream that fails ends in the client
/// protocol's own error event.)
pub(crate) fn responses_turn_failed(response_json: &Value) -> bool {
    matches!(responses_answer_status(response_json), "failed" | "cancelled")
}

/// Translate an OpenAI Responses API non-streaming response to Anthropic Messages format.
pub fn responses_response_to_anthropic(
    response_json: &Value,
    model: &str,
    request_id: &str,
    context_window: Option<i32>,
    client_context_window: Option<i32>,
    max_output_tokens: u32,
) -> Value {
    let mut content_blocks = Vec::new();
    let failed = responses_turn_failed(response_json);
    let mut withheld = false;

    if let Some(output) = response_json.get("output").and_then(|o| o.as_array()) {
        for item in output {
            let item_type = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
            match item_type {
                "message" => {
                    if let Some(content) = item.get("content").and_then(|c| c.as_array()) {
                        for part in content {
                            let part_type = part.get("type").and_then(|t| t.as_str()).unwrap_or("");
                            if matches!(part_type, "output_text" | "refusal")
                                && let Some(text) = crate::api::responses::part_text(part)
                                    && !text.is_empty() {
                                        content_blocks.push(serde_json::json!({
                                            "type": "text",
                                            "text": text
                                        }));
                                    }
                        }
                    }
                }
                "reasoning" => {
                    // Reasoning blocks → Anthropic thinking blocks
                    if let Some(content) = item.get("content").and_then(|c| c.as_array()) {
                        for part in content {
                            if let Some(text) = part.get("text").and_then(|t| t.as_str())
                                && !text.is_empty() {
                                    content_blocks.push(anthropic_thinking_block(text));
                                }
                        }
                    }
                }
                // A custom (freeform) tool call reaches the client as a call
                // carrying its text as `{"input": …}` (`tool_call_item`).
                "function_call" | "custom_tool_call" if failed => withheld = true,
                "function_call" | "custom_tool_call" => {
                    let Some(call) = crate::api::domain::tool_call_item(item) else { continue };
                    let input: Value = serde_json::from_str(&call.arguments)
                        .unwrap_or(Value::Object(Default::default()));
                    content_blocks.push(serde_json::json!({
                        "type": "tool_use",
                        "id": call.call_id.unwrap_or_default(),
                        "name": call.name,
                        "input": input
                    }));
                }
                // A built-in tool's call is a Responses client's to run: this
                // client is told it was not carried.
                _ if let Some(builtin) = crate::api::domain::ClientBuiltin::of_item(item) => {
                    content_blocks.push(serde_json::json!({"type": "text", "text": builtin.not_carried_notice()}));
                }
                _ => {}
            }
        }
    }

    if withheld {
        content_blocks.push(serde_json::json!({"type": "text", "text": crate::pipeline::response::FAILED_TURN_NOTICE}));
    }

    // A Responses answer says `completed` whether or not it called a tool, so
    // the stop is read from its status and the calls it carries
    // (`anthropic_stop_for`).
    let calls = content_blocks.iter().any(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_use"));
    let stop_reason = anthropic_stop_for(responses_answer_finish(response_json).as_ref(), calls);

    // Apply token scaling (using effective upstream limit)
    let token_scale = match (client_context_window, context_window) {
        (Some(client_cw), Some(upstream_cw)) if upstream_cw > 0 && client_cw > upstream_cw => {
            let effective_upstream = (upstream_cw - max_output_tokens as i32).max(1);
            client_cw as f64 / effective_upstream as f64
        }
        _ => 1.0,
    };
    let scale = |tokens: u64| -> u64 {
        if token_scale > 1.0 {
            (tokens as f64 * token_scale).round() as u64
        } else {
            tokens
        }
    };

    let usage = response_json.get("usage");
    let raw_input = usage.and_then(|u| u.get("input_tokens")).and_then(|t| t.as_u64()).unwrap_or(0);
    let raw_output = usage.and_then(|u| u.get("output_tokens")).and_then(|t| t.as_u64()).unwrap_or(0);
    // Responses input_tokens INCLUDES cached; Anthropic input_tokens is disjoint
    // from cache_* — subtract before scaling to keep the total correct.
    let cache = CacheUsage::from_openai(usage, "input_tokens_details");
    let input_tokens = scale(cache.exclusive_prompt(raw_input));
    let output_tokens = scale(raw_output);
    if token_scale > 1.0 {
        tracing::info!(
            raw_input,
            raw_output,
            scaled_input = input_tokens,
            scaled_output = output_tokens,
            token_scale = format!("{token_scale:.2}"),
            "token scaling applied — client sees scaled values"
        );
    }

    let mut response = serde_json::json!({
        "id": format!("msg_{}", crate::ids::client_id(request_id)),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content_blocks,
        "stop_reason": stop_reason,
        "stop_sequence": null,
        "usage": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens
        }
    });
    cache.scaled(scale).apply_anthropic(&mut response["usage"]);
    stamp_model_info(&mut response, context_window, client_context_window);
    response
}

/// Translate an OpenAI Responses API non-streaming response to ChatCompletions format.
pub fn responses_response_to_chat_completions(
    response_json: &Value,
    model: &str,
) -> Value {
    let mut content_text = String::new();
    let mut refusal_text = String::new();
    let mut reasoning_text = String::new();
    let mut tool_calls = Vec::new();
    let failed = responses_turn_failed(response_json);
    let mut withheld = false;

    if let Some(output) = response_json.get("output").and_then(|o| o.as_array()) {
        for item in output {
            let item_type = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
            match item_type {
                "message" => {
                    if let Some(content) = item.get("content").and_then(|c| c.as_array()) {
                        for part in content {
                            let part_type = part.get("type").and_then(|t| t.as_str()).unwrap_or("");
                            // A refusal part is the message's `refusal`.
                            if let Some(refusal) = crate::api::responses::refusal_part_text(part) {
                                refusal_text.push_str(refusal);
                            } else if part_type == "output_text"
                                && let Some(text) = crate::api::responses::part_text(part)
                            {
                                content_text.push_str(text);
                            }
                        }
                    }
                }
                "reasoning" => {
                    // Extract reasoning text from summary or content array
                    let parts = item.get("summary").and_then(|s| s.as_array())
                        .or_else(|| item.get("content").and_then(|c| c.as_array()));
                    if let Some(parts) = parts {
                        for part in parts {
                            if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                                reasoning_text.push_str(text);
                            }
                        }
                    }
                }
                // A custom (freeform) tool call reaches the client as the Chat
                // custom call it is — Chat has one, `{type: "custom", custom:
                // {name, input}}` — and a function call as a function call.
                "function_call" | "custom_tool_call" if failed => withheld = true,
                "function_call" | "custom_tool_call" => {
                    let Some(call) = crate::api::domain::tool_call_item(item) else { continue };
                    let id = call.call_id.unwrap_or_default();
                    if call.custom {
                        let input = item.get("input").and_then(|i| i.as_str()).unwrap_or_default();
                        tool_calls.push(serde_json::json!({
                            "id": id,
                            "type": "custom",
                            "custom": {"name": call.name, "input": input}
                        }));
                        continue;
                    }
                    let arguments = if call.arguments.is_empty() { "{}".to_string() } else { call.arguments };
                    tool_calls.push(serde_json::json!({
                        "id": id,
                        "type": "function",
                        "function": {
                            "name": call.name,
                            "arguments": arguments
                        }
                    }));
                }
                // A built-in tool's call is a Responses client's to run: this
                // client is told it was not carried.
                _ if let Some(builtin) = crate::api::domain::ClientBuiltin::of_item(item) => {
                    content_text.push_str(builtin.not_carried_notice());
                }
                _ => {}
            }
        }
    }

    if withheld {
        content_text.push_str(crate::pipeline::response::FAILED_TURN_NOTICE);
    }
    let finish_reason = chat_finish(responses_answer_finish(response_json), !tool_calls.is_empty());

    let usage = response_json.get("usage");
    let prompt_tokens = usage.and_then(|u| u.get("input_tokens")).and_then(|t| t.as_u64()).unwrap_or(0);
    let completion_tokens = usage.and_then(|u| u.get("output_tokens")).and_then(|t| t.as_u64()).unwrap_or(0);
    let reasoning_tokens = usage
        .and_then(|u| u.get("output_tokens_details"))
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(|t| t.as_u64());
    let cached_tokens = usage
        .and_then(|u| u.get("input_tokens_details"))
        .and_then(|d| d.get("cached_tokens"))
        .and_then(|t| t.as_u64());

    let mut message = serde_json::json!({
        "role": "assistant",
        "content": if content_text.is_empty() { Value::Null } else { Value::String(content_text) },
        "tool_calls": if tool_calls.is_empty() { Value::Null } else { Value::Array(tool_calls) },
    });
    if !reasoning_text.is_empty() {
        message["reasoning"] = Value::String(reasoning_text);
    }
    if !refusal_text.is_empty() {
        message["refusal"] = Value::String(refusal_text);
    }

    let mut usage_json = serde_json::json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens
    });
    if let Some(rt) = reasoning_tokens {
        usage_json["completion_tokens_details"] = serde_json::json!({"reasoning_tokens": rt});
    }
    if let Some(ct) = cached_tokens {
        usage_json["prompt_tokens_details"] = serde_json::json!({"cached_tokens": ct});
    }

    serde_json::json!({
        "id": response_json.get("id").and_then(|i| i.as_str()).unwrap_or(""),
        "object": "chat.completion",
        "created": Utc::now().timestamp(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": finish_reason
        }],
        "usage": usage_json
    })
}

// ─── Part I: Streaming Response Translation (Any → ChatCompletions SSE) ───

/// State machine that converts DomainEvents into ChatCompletions SSE chunks.
pub struct ChatCompletionsResponseBuilder {
    /// The answer's finish was a failure (`FinishReason::Error`): an upstream
    /// error after it is the client's, not a whole answer's.
    failed_finish: bool,
    model: String,
    response_id: String,
    /// Whether a call was written — what the finish claims.
    has_tool_calls: bool,
    /// Set once `data: [DONE]` is written — see [`Self::terminal_sent`].
    terminal_sent: bool,
    /// The client's custom (freeform) tools: a call to one is written as the
    /// Chat custom call it declared (see [`Self::with_freeform_tools`]).
    freeform_tools: std::collections::HashSet<String>,
    /// The calls written in the custom form, until their end.
    custom_calls: std::collections::HashSet<usize>,
    /// The calls written in the function form.
    function_calls: std::collections::HashSet<usize>,
    /// Calls not yet both identified and named, by number. Whether a call is
    /// written in the custom form depends on its name, and its first chunk is
    /// where a client reads its id, so a call's first deltas wait here until
    /// it has both; one the stream never completes is written when the
    /// stream ends — its id minted — and one it never named is told in its
    /// place.
    held_calls: std::collections::BTreeMap<usize, HeldChatCall>,
    /// The client's index for each call — see [`ChatWireIndexes`].
    wire_indexes: ChatWireIndexes,
    /// The calls whose bytes were withheld — later arguments (a custom call's
    /// text after its end), a built-in tool's call the client cannot run, or
    /// a call never named — each told once, in place; what the finish settles
    /// from ([`settle_withheld`]).
    withheld: crate::pipeline::response::WithheldCalls,
    /// The ids minted for calls written before the upstream identified them.
    minted: crate::pipeline::response::MintedIds,
    /// The finish is written and `data: [DONE]` is not yet: the usage a
    /// stream reports after its finish (`stream_options.include_usage`) goes
    /// before it, and the stream's end writes it where none comes.
    done_pending: bool,
    /// The upstream's finish, written as the stream ends — after every call
    /// it carries, so its reason is a claim about all of them (a call first
    /// seen after the finish included).
    pending_finish: Option<Option<crate::api::domain::FinishReason>>,
    /// The client did not ask for usage (`stream_options.include_usage`): the
    /// usage chunk is not written.
    usage_withheld: bool,
    /// The client was written some of the answer (a usage report alone is
    /// none): a stream cut short after it is a truncated answer, closed as one
    /// ([`Self::close_cut_short`]).
    written: bool,
}

/// A Chat client's index for each call, by the call's number on the stream:
/// 0, 1, 2 … in the order the calls are first written — so the calls a client
/// is given run from 0 however the stream numbered them (the calls of earlier
/// agent-loop rounds, and a call policy removed, never reach it). The Chat
/// builder and a held Chat pass-through read calls in this one index space.
#[derive(Debug, Default)]
pub(crate) struct ChatWireIndexes(std::collections::HashMap<usize, usize>);

impl ChatWireIndexes {
    /// The client's index for call `n`.
    pub(crate) fn of(&mut self, n: usize) -> usize {
        let next = self.0.len();
        *self.0.entry(n).or_insert(next)
    }
}

/// What a Chat client has not been sent yet of a call not yet both
/// identified and named.
#[derive(Default)]
struct HeldChatCall {
    id: Option<String>,
    name: Option<String>,
    /// A streamed custom call's text — its arguments, with the opening
    /// `FREEFORM_ARGS_OPEN` — or a function call's arguments.
    arguments: String,
    freeform: bool,
    /// A custom call written whole (`CallArguments::FreeformWhole`).
    whole: bool,
    /// A streamed custom call whose end came.
    ended: bool,
}

impl ChatCompletionsResponseBuilder {
    /// Whether the client has been handed the stream's end (`data: [DONE]`).
    pub fn terminal_sent(&self) -> bool {
        self.terminal_sent
    }

    pub fn new(model: String, response_id: String) -> Self {
        Self {
            model,
            response_id,
            has_tool_calls: false,
            terminal_sent: false,
            freeform_tools: std::collections::HashSet::new(),
            custom_calls: std::collections::HashSet::new(),
            function_calls: std::collections::HashSet::new(),
            held_calls: std::collections::BTreeMap::new(),
            wire_indexes: ChatWireIndexes::default(),
            withheld: crate::pipeline::response::WithheldCalls::default(),
            minted: crate::pipeline::response::MintedIds::default(),
            done_pending: false,
            pending_finish: None,
            usage_withheld: false,
            written: false,
            failed_finish: false,
        }
    }

    /// Write no usage chunk: the client did not ask for one.
    pub fn withhold_usage(&mut self, withheld: bool) {
        self.usage_withheld = withheld;
    }

    /// The client's index for call `n` (see [`ChatWireIndexes`]).
    fn wire_index(&mut self, n: usize) -> usize {
        self.wire_indexes.of(n)
    }

    /// The calls whose arguments were withheld, not yet taken — for the
    /// audit row.
    pub fn take_withheld_calls(&mut self) -> Vec<(usize, crate::pipeline::response::Withheld)> {
        self.withheld.take_unreported()
    }

    /// The ids minted for calls written before the upstream identified them,
    /// not yet taken — for the audit row.
    pub fn take_minted_ids(&mut self) -> Vec<(usize, String)> {
        self.minted.take()
    }

    /// A chunk of assistant text.
    fn text_chunk(&self, text: &str) -> String {
        let chunk = serde_json::json!({
            "id": self.response_id,
            "object": "chat.completion.chunk",
            "model": self.model,
            "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": null}]
        });
        format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default())
    }

    /// The finish chunk, once: its reason read with every call the stream
    /// carried.
    fn write_finish(&mut self, out: &mut Vec<String>) {
        let Some(finish_reason) = self.pending_finish.take() else {
            return;
        };
        // The one Chat mapping the non-streaming translation reads too.
        // A Responses upstream reports "completed" even for tool calls,
        // so any other stop with calls streamed is `tool_calls`; a
        // truncation or a filter is said as such even then.
        let finish_reason = finish_reason.map(|f| settle_withheld(&f, self.has_tool_calls, &self.withheld));
        let reason = (finish_reason.is_some() || self.has_tool_calls)
            .then(|| chat_finish(finish_reason, self.has_tool_calls));
        let chunk = serde_json::json!({
            "id": self.response_id,
            "object": "chat.completion.chunk",
            "model": self.model,
            "choices": [{
                "index": 0,
                "delta": {},
                "finish_reason": reason
            }]
        });
        out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
    }

    /// The stream's end: the finish, then `[DONE]`.
    fn write_done(&mut self, out: &mut Vec<String>) {
        self.write_finish(out);
        if std::mem::replace(&mut self.done_pending, false) {
            out.push("data: [DONE]\n\n".to_string());
            self.terminal_sent = true;
        }
    }

    /// The calls still held when the response failed — an error, or a stall
    /// before the finish: a failed response holds no call the client may run
    /// (a held call's arguments may be cut off), so none is written, not even
    /// a nameless one's notice; each is recorded withheld for the audit. A
    /// call written at the finish is the client's already.
    fn drop_held_calls(&mut self) {
        for index in std::mem::take(&mut self.held_calls).into_keys() {
            self.withheld.failed(index);
        }
    }

    /// The stream stalled, and the timeout error follows: before the finish
    /// the calls held are dropped ([`Self::drop_held_calls`]); after it the
    /// answer is whole, and its stream's end writes them.
    pub fn stalled(&mut self) {
        if !self.done_pending {
            self.drop_held_calls();
        }
    }

    /// Write every call still held — the stream is ending.
    fn write_held_calls(&mut self, out: &mut Vec<String>) {
        for (index, held) in std::mem::take(&mut self.held_calls) {
            self.write_held_call(index, held, out);
        }
    }

    /// The stream's end: the calls still held are written — or, never named,
    /// told — so the client has every call the audit records, then the finish
    /// and `[DONE]` where the answer reached its finish.
    pub fn flush_pending(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        if self.terminal_sent {
            return out;
        }
        self.write_held_calls(&mut out);
        self.written |= !out.is_empty();
        self.write_done(&mut out);
        out
    }

    /// Close an answer whose upstream closed the stream with no finish (cut
    /// short), after its flush: a truncated answer, closed with
    /// `finish_reason: "length"` and `[DONE]` as an OpenAI server closes one
    /// cut at its token limit — a call cut off in it included. Called only for
    /// an upstream that ENDED the stream (a stalled one is given the gateway's
    /// timeout error); a stream that ended, or wrote the client none of the
    /// answer, is left as it is.
    pub fn close_cut_short(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        if self.terminal_sent || self.done_pending || !self.written {
            return out;
        }
        self.pending_finish = Some(Some(crate::api::domain::FinishReason::Length));
        self.done_pending = true;
        self.write_done(&mut out);
        out
    }

    /// The client's custom (freeform) tools, by name. A call to one reaches
    /// the client as the Chat custom call it declared.
    pub fn with_freeform_tools(mut self, names: std::collections::HashSet<String>) -> Self {
        self.freeform_tools = names;
        self
    }

    /// A delta of a call written in the Chat custom form, carrying `text` —
    /// a piece of the call's free text. The spec's chunk has only the
    /// function form; this is the message form — `custom: {name, input}` —
    /// with the input in pieces, the shape a Chat stream carrying a custom
    /// call is read in.
    fn custom_call_delta(&self, index: usize, id: Option<&String>, name: Option<&String>, text: &str) -> String {
        let mut custom = serde_json::json!({"input": text});
        if let Some(name) = name {
            custom["name"] = Value::String(name.clone());
        }
        let mut tc = serde_json::json!({"index": index, "type": "custom", "custom": custom});
        if let Some(id) = id {
            tc["id"] = Value::String(id.clone());
        }
        let chunk = serde_json::json!({
            "id": self.response_id,
            "object": "chat.completion.chunk",
            "model": self.model,
            "choices": [{"index": 0, "delta": {"tool_calls": [tc]}, "finish_reason": null}]
        });
        format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default())
    }

    /// A delta of a call written in the function form.
    fn function_call_delta(&self, index: usize, id: Option<&String>, name: Option<&String>, arguments: &str) -> String {
        let mut tc = serde_json::json!({"index": index, "type": "function", "function": {}});
        if let Some(id) = id {
            tc["id"] = Value::String(id.clone());
        }
        if let Some(name) = name {
            tc["function"]["name"] = Value::String(name.clone());
        }
        if !arguments.is_empty() {
            tc["function"]["arguments"] = Value::String(arguments.to_string());
        }
        let chunk = serde_json::json!({
            "id": self.response_id,
            "object": "chat.completion.chunk",
            "model": self.model,
            "choices": [{"index": 0, "delta": {"tool_calls": [tc]}, "finish_reason": null}]
        });
        format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default())
    }

    /// The free text of an escaped piece of a custom call's text. Each piece
    /// is escaped whole, so it reads back alone; one that does not is passed
    /// on as it came rather than lost.
    fn freeform_text(piece: &str) -> String {
        serde_json::from_str::<String>(&format!("\"{piece}\"")).unwrap_or_else(|_| piece.to_string())
    }

    /// Write a held call — identified and named, or, at the stream's end,
    /// named, with an id minted for it (one never named is told in its place):
    /// in the custom form when
    /// it is a custom call to one of the client's custom tools, else in the
    /// function form — a custom call's arguments then being
    /// `{"input": <text>}`.
    fn write_held_call(&mut self, index: usize, held: HeldChatCall, out: &mut Vec<String>) {
        // A call the stream never named cannot reach the client: it is told
        // in the call's place.
        if held.name.is_none() {
            if self.withheld.nameless(index) {
                tracing::warn!(index, "a tool call the stream never named cannot reach a Chat client; not carried");
                out.push(self.text_chunk(crate::pipeline::response::NAMELESS_CALL_NOTICE));
            }
            return;
        }
        self.has_tool_calls = true;
        // An id the upstream has not sent is minted, and the audit row says so.
        let id = Some(held.id.clone().unwrap_or_else(|| self.minted.mint(index, format!("call_{}_{index}", self.response_id))));
        let name = held.name.as_ref();
        let wire = self.wire_index(index);
        let custom = held.freeform && name.is_some_and(|n| self.freeform_tools.contains(n));
        if !custom {
            self.function_calls.insert(index);
            let mut arguments = held.arguments;
            if held.ended {
                arguments.push_str(crate::api::domain_request::FREEFORM_ARGS_CLOSE);
            }
            out.push(self.function_call_delta(wire, id.as_ref(), name, &arguments));
            return;
        }
        let text = if held.whole {
            crate::api::domain_request::freeform_whole_text(&held.arguments)
        } else {
            let open = crate::api::domain_request::FREEFORM_ARGS_OPEN;
            Self::freeform_text(held.arguments.trim_prefix(open))
        };
        // A streamed call is custom until its end; one written whole, or
        // already ended, has none to come.
        if !held.whole && !held.ended {
            self.custom_calls.insert(index);
        }
        out.push(self.custom_call_delta(wire, id.as_ref(), name, &text));
    }

    /// Process a domain event and produce zero or more ChatCompletions SSE event strings.
    pub fn process_event(&mut self, event: &DomainEvent) -> Vec<String> {
        let out = self.write_event(event);
        // A usage report alone is no answer begun.
        self.written |= !out.is_empty() && !matches!(event, DomainEvent::Usage(_));
        out
    }

    fn write_event(&mut self, event: &DomainEvent) -> Vec<String> {
        let mut out = Vec::new();
        // Nothing follows the stream's end — `[DONE]`, or an error's (a
        // Responses `response.failed` parses to the error and then a finish).
        if self.terminal_sent {
            return out;
        }

        // A call is written once it is both identified and named: whether a
        // custom call is written in the Chat custom form (its text piece by
        // piece, nothing for its end) depends on its name — a tool the client
        // declared custom — and a custom call to anything else is a function
        // call whose arguments are `{"input": <text>}`. Whether a call is
        // custom is its deltas' `form`.
        match event {
            // Bytes no call may take — of no call, or a custom call's text
            // after its end — are withheld, and the client told once.
            DomainEvent::ToolCallDelta { index, arguments_delta, .. } if event.is_withheld_piece() => {
                if self.withheld.withhold(*index, arguments_delta) {
                    tracing::warn!(index, "tool-call arguments arrived for no open call; withheld");
                    out.push(self.text_chunk(crate::pipeline::response::WITHHELD_NOTICE));
                }
                return out;
            }
            // A built-in tool's call is a Responses client's to run: this
            // one is told, once, that it was not carried.
            DomainEvent::ToolCallDelta { index, form: CallArguments::ClientBuiltin(builtin), .. } => {
                if self.withheld.not_carried(*index, *builtin) {
                    tracing::warn!(index, tool = builtin.tool_name(), "a built-in tool call cannot reach this client; not carried");
                    out.push(self.text_chunk(builtin.not_carried_notice()));
                }
                return out;
            }
            // A server tool's input is no client's call.
            e if e.not_a_client_call() => return out,
            DomainEvent::FreeformCallEnd { index } => {
                if self.custom_calls.remove(index) {
                    return out;
                }
                if let Some(held) = self.held_calls.get_mut(index) {
                    held.ended = true;
                    return out;
                }
                // A function-form call's end is the closing piece of its
                // arguments; a call never written has none to close.
                if self.function_calls.contains(index) {
                    let wire = self.wire_index(*index);
                    out.push(self.function_call_delta(wire, None, None, crate::api::domain_request::FREEFORM_ARGS_CLOSE));
                }
                return out;
            }
            DomainEvent::ToolCallDelta { index, id, function_name, arguments_delta, form } => {
                // An empty name names nothing (a script's rebuild may write one).
                let function_name = function_name.as_ref().filter(|n| !n.is_empty());
                if self.custom_calls.contains(index) {
                    let wire = self.wire_index(*index);
                    let text = Self::freeform_text(arguments_delta);
                    if id.is_some() || function_name.is_some() || !text.is_empty() {
                        out.push(self.custom_call_delta(wire, id.as_ref(), function_name, &text));
                    }
                    return out;
                }
                if self.function_calls.contains(index) {
                    let wire = self.wire_index(*index);
                    out.push(self.function_call_delta(wire, id.as_ref(), function_name, arguments_delta));
                    return out;
                }
                // A call told as nameless is closed: a later piece of it goes
                // nowhere (the notice and the audit's record of it stand).
                if self.withheld.is_nameless(*index) {
                    return out;
                }
                let held = self.held_calls.entry(*index).or_default();
                if held.id.is_none() {
                    held.id.clone_from(id);
                }
                if held.name.is_none() {
                    held.name = function_name.cloned();
                }
                held.freeform |= form.is_freeform();
                held.whole |= *form == CallArguments::FreeformWhole;
                held.arguments.push_str(arguments_delta);
                if held.id.is_some()
                    && held.name.is_some()
                    && let Some(held) = self.held_calls.remove(index)
                {
                    self.write_held_call(*index, held, &mut out);
                }
                return out;
            }
            DomainEvent::Done { .. } => self.write_held_calls(&mut out),
            // After the finish the answer is whole: its calls and its finish
            // are written, and the stream ends with `[DONE]` below, the error
            // the audit's alone. Before it, a held call is dropped.
            DomainEvent::Error { .. } if self.done_pending && !self.failed_finish => {
                self.write_held_calls(&mut out);
                self.write_finish(&mut out);
            }
            DomainEvent::Error { .. } => self.drop_held_calls(),
            // A call first seen after the finish is held like any other; the
            // usage that ends the stream writes it, then the finish.
            DomainEvent::Usage(_) if self.done_pending => {
                self.write_held_calls(&mut out);
                self.write_finish(&mut out);
            }
            _ => {}
        }

        match event {
            DomainEvent::FreeformCallEnd { .. } => {}
            DomainEvent::TextDelta(text) => {
                let chunk = serde_json::json!({
                    "id": self.response_id,
                    "object": "chat.completion.chunk",
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {"content": text},
                        "finish_reason": null
                    }]
                });
                out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
            }
            // The chunk's delta carries the model's refusal in pieces, as its
            // content.
            DomainEvent::RefusalDelta(text) => {
                let chunk = serde_json::json!({
                    "id": self.response_id,
                    "object": "chat.completion.chunk",
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {"refusal": text},
                        "finish_reason": null
                    }]
                });
                out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
            }
            DomainEvent::ReasoningDelta(text) => {
                let chunk = serde_json::json!({
                    "id": self.response_id,
                    "object": "chat.completion.chunk",
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {"reasoning": text},
                        "finish_reason": null
                    }]
                });
                out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
            }
            // Every call delta was written above.
            DomainEvent::ToolCallDelta { .. } => {}
            DomainEvent::Usage(usage) => {
                if !self.usage_withheld {
                    let mut usage_json = serde_json::json!({
                        "prompt_tokens": usage.prompt_tokens,
                        "completion_tokens": usage.completion_tokens,
                        "total_tokens": usage.total_tokens
                    });
                    if let Some(rt) = usage.reasoning_tokens {
                        usage_json["completion_tokens_details"] =
                            serde_json::json!({"reasoning_tokens": rt});
                    }
                    // cached_tokens is a prompt-side cache HIT — it belongs in
                    // prompt_tokens_details (not completion_*), and excludes cache
                    // creations (premium writes, not hits).
                    CacheUsage::from_parts(usage.cache_read_tokens, usage.cache_creation_tokens)
                        .apply_chat(&mut usage_json);
                    let chunk = serde_json::json!({
                        "id": self.response_id,
                        "object": "chat.completion.chunk",
                        "model": self.model,
                        "choices": [],
                        "usage": usage_json
                    });
                    out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
                }
                self.write_done(&mut out);
            }
            // Held for the stream's end (`write_finish`): a call may still
            // follow it.
            DomainEvent::Done { finish_reason, native_finish_reason } => {
                if !self.done_pending {
                    self.pending_finish = Some(finish_reason.clone());
                    self.failed_finish = crate::api::domain::FinishReason::is_failure(finish_reason.as_ref(), native_finish_reason.as_deref());
                }
                self.done_pending = true;
            }
            DomainEvent::Error { message, code } if self.done_pending && !self.failed_finish => {
                tracing::warn!(error_message = %message, error_code = ?code, "an error after the finished answer; the answer is ended");
                self.write_done(&mut out);
            }
            DomainEvent::Error { message, code } => {
                // No finish is claimed for an answer that did not reach one.
                tracing::warn!(error_message = %message, error_code = ?code, "stream ended with an error");
                let error_data = crate::error::envelope::openai_stream_error(
                    crate::api::sse::ApiVersion::ChatCompletions,
                    message,
                    code.as_deref(),
                );
                out.push(format!("data: {}\n\n", serde_json::to_string(&error_data).unwrap_or_default()));
                out.push("data: [DONE]\n\n".to_string());
                self.done_pending = false;
                self.terminal_sent = true;
            }
            // ImageGeneration is Responses-API-only; no ChatCompletions equivalent.
            DomainEvent::ImageGeneration { .. } => {}
            // Chat Completions has no native server-tool wire shape, so
            // visible-mode events have nowhere to land — drop and rely on
            // audit + URL filter / SSRF guarantees from the substitution
            // dispatch.
            DomainEvent::ServerToolCallDelta { .. }
            | DomainEvent::ServerToolResult { .. }
            | DomainEvent::ServerToolError { .. } => {}
        }

        out
    }
}

// ─── Gemini Response Builder ────────────────────────────────────────────────

/// State machine that converts DomainEvents into Gemini SSE chunks.
///
/// Gemini SSE format: `data: {GenerateContentResponse JSON}\n\n`
/// Defers Done until Usage arrives (same pattern as Anthropic — OpenAI sends
/// finish_reason before usage in streaming).
///
/// Tool-call deltas are also deferred: Gemini's wire format requires one
/// complete `functionCall: {name, id?, args}` part per tool, but upstream
/// protocols (OpenAI, Anthropic) stream tool args incrementally. We
/// accumulate per-index then emit one chunk per tool right before the final
/// chunk so Gemini SDK clients see complete arguments.
pub struct GeminiResponseBuilder {
    /// The answer's finish was a failure (`FinishReason::Error`): an upstream
    /// error after it is the client's, not a whole answer's.
    failed_finish: bool,
    model: String,
    /// Set once the final candidate is written — see [`Self::terminal_sent`].
    terminal_sent: bool,
    pending_stop_reason: Option<Option<String>>,
    input_tokens: u32,
    output_tokens: u32,
    reasoning_tokens: Option<u32>,
    cache_read_tokens: Option<u32>,
    pending_tool_calls: Vec<PendingGeminiToolCall>,
    /// Substitution-mode grounding, emitted single-shot on the final
    /// candidate (see [`GeminiGrounding`]).
    grounding: GeminiGrounding,
    /// The calls whose later arguments were withheld (a custom call's text
    /// after its end): the client is told once per call, at once.
    withheld: crate::pipeline::response::WithheldCalls,
    /// The client was written some of the answer (a usage report alone is
    /// none): a stream cut short after it is a truncated answer, closed as one
    /// ([`Self::close_cut_short`]).
    written: bool,
}

/// The `groundingMetadata` a Gemini client is owed for searches the gateway
/// ran in the model's place (visible-mode web-search substitution). Each
/// `ServerToolCallDelta` contributes its query and each `ServerToolResult` its
/// hits as `groundingChunks`. Emitted once, on the final candidate, so the
/// client sees one consolidated block however many substitution rounds ran.
/// Shared by the translated builder and the pass-through emitter.
#[derive(Debug, Default)]
pub(crate) struct GeminiGrounding {
    chunks: Vec<Value>,
    queries: Vec<String>,
}

impl GeminiGrounding {
    /// Take in one substitution event; anything else is ignored.
    pub(crate) fn absorb(&mut self, event: &DomainEvent) {
        match event {
            // Gemini's `groundingMetadata` doesn't carry per-call IDs —
            // chunks correlate via `groundingSupports.groundingChunkIndices`
            // back into `groundingChunks`. Drop `tool_use_id` here.
            DomainEvent::ServerToolCallDelta { input_delta, .. } => {
                if let Ok(args) = serde_json::from_str::<Value>(input_delta)
                    && let Some(q) = args.get("query").and_then(Value::as_str)
                    && !self.queries.iter().any(|x| x == q)
                {
                    self.queries.push(q.to_string());
                }
            }
            DomainEvent::ServerToolResult { content, .. } => self.absorb_chunks(content),
            // Errors don't add chunks but the query is already queued from
            // the call-delta — `groundingMetadata.webSearchQueries` still
            // surfaces what the model tried to search for.
            _ => {}
        }
    }

    /// Push every `SearchHit` from a dispatched `SearchResult` payload as a
    /// Gemini `groundingChunk`. Skips dups by URI so the single-shot final
    /// emission doesn't double up across substitution rounds. Fetch payloads
    /// (`extracted_text`) land as a single chunk pointing at the fetched URL —
    /// the model can still cite it via `webSearchQueries` even when the
    /// executor was a fetch, not a search.
    fn absorb_chunks(&mut self, content: &Value) {
        let mut push_chunk = |uri: String, title: String| {
            if !self
                .chunks
                .iter()
                .any(|c| c.get("web").and_then(|w| w.get("uri")) == Some(&Value::String(uri.clone())))
            {
                self.chunks.push(serde_json::json!({"web": {"uri": uri, "title": title}}));
            }
        };
        if let Some(hits) = content.get("hits").and_then(Value::as_array) {
            for h in hits {
                let url = h.get("url").and_then(Value::as_str).unwrap_or("").to_string();
                let title = h.get("title").and_then(Value::as_str).unwrap_or("").to_string();
                if !url.is_empty() {
                    push_chunk(url, title);
                }
            }
        } else if let Some(url) = content
            .get("final_url")
            .and_then(Value::as_str)
            .or_else(|| content.get("url").and_then(Value::as_str))
        {
            let title = content
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(url)
                .to_string();
            push_chunk(url.to_string(), title);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.chunks.is_empty() && self.queries.is_empty()
    }

    /// The consolidated `groundingMetadata` object.
    pub(crate) fn metadata(&self) -> Value {
        serde_json::json!({
            "groundingChunks": self.chunks,
            "webSearchQueries": self.queries,
        })
    }
}

#[derive(Debug, Default)]
struct PendingGeminiToolCall {
    index: usize,
    id: Option<String>,
    name: Option<String>,
    args_buf: String,
}

impl GeminiResponseBuilder {
    /// Whether the client has been handed the stream's end (the candidate
    /// carrying `finishReason`).
    pub fn terminal_sent(&self) -> bool {
        self.terminal_sent
    }

    pub fn new(model: String) -> Self {
        Self {
            model,
            terminal_sent: false,
            pending_stop_reason: None,
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: None,
            cache_read_tokens: None,
            pending_tool_calls: Vec::new(),
            withheld: crate::pipeline::response::WithheldCalls::default(),
            grounding: GeminiGrounding::default(),
            written: false,
            failed_finish: false,
        }
    }

    /// Render any accumulated tool calls as one Gemini SSE chunk per tool.
    /// Called right before the final chunk (containing `finishReason` +
    /// `usageMetadata`). Args that fail to parse fall back to `{}` so the
    /// client always sees a structurally valid `functionCall` part — never
    /// a tool with a name but no arguments. A `functionCall` needs a name, so
    /// a call the stream never named goes as a notice in its place, recorded
    /// on the audit row.
    fn drain_pending_tool_calls(&mut self) -> Vec<String> {
        self.drain_calls(false)
    }

    /// Write every held call. One whose arguments are not whole JSON — cut
    /// off, by the upstream's own token limit or a cut stream — is no call to
    /// run: a `functionCall` carries whole `args`, and these would read `{}`.
    /// It is recorded withheld and told in its place, once. A call with no
    /// argument bytes is one of none (`{}`) once the answer finished, and cut
    /// off too when the stream was (`empty_is_cut`): nothing says it was whole.
    fn drain_calls(&mut self, empty_is_cut: bool) -> Vec<String> {
        let mut out = Vec::new();
        let calls: Vec<PendingGeminiToolCall> = std::mem::take(&mut self.pending_tool_calls);
        let (calls, cut): (Vec<_>, Vec<_>) = calls.into_iter().partition(|tc| {
            (!empty_is_cut && tc.args_buf.trim().is_empty())
                || serde_json::from_str::<Value>(&tc.args_buf).is_ok_and(|v| v.is_object())
        });
        if !cut.is_empty() {
            for tc in &cut {
                self.withheld.failed(tc.index);
            }
            let chunk = serde_json::json!({
                "candidates": [{"content": {"role": "model", "parts": [{"text": crate::pipeline::response::FAILED_TURN_NOTICE}]}}]
            });
            out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
        }
        for tc in calls {
            let Some(name) = tc.name else {
                if self.withheld.nameless(tc.index) {
                    tracing::warn!(index = tc.index, "a tool call the stream never named cannot reach a Gemini client; not carried");
                    let chunk = serde_json::json!({
                        "candidates": [{"content": {"role": "model", "parts": [{"text": crate::pipeline::response::NAMELESS_CALL_NOTICE}]}}]
                    });
                    out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
                }
                continue;
            };
            let mut fc = serde_json::json!({"name": name});
            if let Some(id) = tc.id {
                fc["id"] = Value::String(id);
            }
            let args = if tc.args_buf.is_empty() {
                serde_json::json!({})
            } else {
                serde_json::from_str::<Value>(&tc.args_buf).unwrap_or_else(|_| serde_json::json!({}))
            };
            fc["args"] = args;
            let chunk = serde_json::json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{"functionCall": fc}]
                    }
                }]
            });
            out.push(format!(
                "data: {}\n\n",
                serde_json::to_string(&chunk).unwrap_or_default()
            ));
        }
        out
    }

    pub fn process_event(&mut self, event: &DomainEvent) -> Vec<String> {
        let out = self.write_event(event);
        // A usage report alone is no answer begun.
        self.written |= !out.is_empty() && !matches!(event, DomainEvent::Usage(_));
        out
    }

    fn write_event(&mut self, event: &DomainEvent) -> Vec<String> {
        let mut out = Vec::new();
        // Nothing follows the stream's end — the final candidate, or an
        // error's (a Responses `response.failed` parses to the error and then
        // a finish).
        if self.terminal_sent {
            return out;
        }

        // A freeform call's end is the closing piece of its arguments.
        let event = event.as_tool_call_delta();
        match event.as_ref() {
            DomainEvent::FreeformCallEnd { .. } => {}
            // Gemini has no refusal part: the model's refusal is its text.
            DomainEvent::TextDelta(text) | DomainEvent::RefusalDelta(text) => {
                let chunk = serde_json::json!({
                    "candidates": [{
                        "content": {
                            "role": "model",
                            "parts": [{"text": text}]
                        }
                    }]
                });
                out.push(format!(
                    "data: {}\n\n",
                    serde_json::to_string(&chunk).unwrap_or_default()
                ));
            }
            DomainEvent::ReasoningDelta(text) => {
                let chunk = serde_json::json!({
                    "candidates": [{
                        "content": {
                            "role": "model",
                            "parts": [{"thought": true, "text": text}]
                        }
                    }]
                });
                out.push(format!(
                    "data: {}\n\n",
                    serde_json::to_string(&chunk).unwrap_or_default()
                ));
            }
            // Bytes no call may take — of no call, or a custom call's text
            // after its end — are withheld, and the client told once.
            DomainEvent::ToolCallDelta { index, arguments_delta, .. } if event.is_withheld_piece() => {
                if self.withheld.withhold(*index, arguments_delta) {
                    tracing::warn!(index, "tool-call arguments arrived for no open call; withheld");
                    let chunk = serde_json::json!({
                        "candidates": [{"content": {"role": "model", "parts": [{"text": crate::pipeline::response::WITHHELD_NOTICE}]}}]
                    });
                    out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
                }
            }
            // A built-in tool's call is a Responses client's to run: this
            // one is told, once, that it was not carried.
            DomainEvent::ToolCallDelta { index, form: CallArguments::ClientBuiltin(builtin), .. } => {
                if self.withheld.not_carried(*index, *builtin) {
                    tracing::warn!(index, tool = builtin.tool_name(), "a built-in tool call cannot reach this client; not carried");
                    let chunk = serde_json::json!({
                        "candidates": [{"content": {"role": "model", "parts": [{"text": builtin.not_carried_notice()}]}}]
                    });
                    out.push(format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default()));
                }
            }
            // A server tool's input is no client's call.
            e if e.not_a_client_call() => {}
            DomainEvent::ToolCallDelta {
                index,
                id,
                function_name,
                arguments_delta,
                ..
            } => {
                // Accumulate per-index. Gemini's wire format wants one
                // complete `functionCall` part per tool, so we hold off
                // emission until the stream finalizes (drained right before
                // the final chunk in `emit_final_chunk` callers).
                let entry = match self
                    .pending_tool_calls
                    .iter_mut()
                    .position(|t| t.index == *index)
                {
                    Some(pos) => &mut self.pending_tool_calls[pos],
                    None => self.pending_tool_calls.push_mut(PendingGeminiToolCall {
                        index: *index,
                        ..Default::default()
                    }),
                };
                if let Some(tc_id) = id {
                    entry.id = Some(tc_id.clone());
                }
                // An empty name names nothing (a script's rebuild may write one).
                if let Some(name) = function_name.as_ref().filter(|n| !n.is_empty()) {
                    entry.name = Some(name.clone());
                }
                entry.args_buf.push_str(arguments_delta);
            }
            DomainEvent::Usage(usage) => {
                self.input_tokens = usage.prompt_tokens;
                self.output_tokens = usage.completion_tokens;
                self.reasoning_tokens = usage.reasoning_tokens;
                self.cache_read_tokens = usage.cache_read_tokens;

                // If Done arrived before Usage (common in OpenAI upstream), emit now
                if let Some(stop_reason) = self.pending_stop_reason.take() {
                    out.extend(self.drain_pending_tool_calls());
                    out.extend(self.emit_final_chunk(stop_reason.as_deref()));
                }
            }
            DomainEvent::Done { finish_reason, native_finish_reason } => {
                self.failed_finish = crate::api::domain::FinishReason::is_failure(finish_reason.as_ref(), native_finish_reason.as_deref());
                // A finish stated only in the upstream's own word keeps it
                // when that word is Gemini's.
                let reason = match finish_reason {
                    Some(r) => Some(gemini_finish_reason(r, native_finish_reason.as_deref())),
                    None => gemini_own_word(native_finish_reason.as_deref()).map(str::to_string),
                };
                // If Usage already arrived, emit immediately. Otherwise defer.
                if self.input_tokens > 0 || self.output_tokens > 0 {
                    out.extend(self.drain_pending_tool_calls());
                    out.extend(self.emit_final_chunk(reason.as_deref()));
                } else {
                    self.pending_stop_reason = Some(reason);
                }
            }
            // An error after the answer's finish (one waiting for its usage)
            // leaves a whole answer: its calls and its final candidate are
            // written, and the error is the audit's alone.
            DomainEvent::Error { message, code } if self.pending_stop_reason.is_some() && !self.failed_finish => {
                tracing::warn!(error_message = %message, error_code = ?code, "an error after the finished answer; the answer is ended");
                if let Some(reason) = self.pending_stop_reason.take() {
                    out.extend(self.drain_pending_tool_calls());
                    out.extend(self.emit_final_chunk(reason.as_deref()));
                }
            }
            // An error ends the client's stream, and nothing follows it; every
            // call still held is dropped (`drop_held_calls`).
            DomainEvent::Error { message, code } => {
                tracing::warn!(error_message = %message, error_code = ?code, "stream ended with an error");
                self.drop_held_calls();
                self.terminal_sent = true;
                let chunk = crate::error::envelope::gemini_stream_error(message, code.as_deref());
                out.push(format!(
                    "data: {}\n\n",
                    serde_json::to_string(&chunk).unwrap_or_default()
                ));
            }
            DomainEvent::ImageGeneration { .. } => {}
            DomainEvent::ServerToolCallDelta { .. }
            | DomainEvent::ServerToolResult { .. }
            | DomainEvent::ServerToolError { .. } => self.grounding.absorb(event.as_ref()),
        }

        out
    }

    /// The calls whose arguments were withheld, not yet taken — for the
    /// audit row.
    pub fn take_withheld_calls(&mut self) -> Vec<(usize, crate::pipeline::response::Withheld)> {
        self.withheld.take_unreported()
    }

    /// The calls still held when the response failed — an error, or a stall
    /// before the finish: a failed response holds no call the client may run
    /// (a cut-off call's arguments would parse to `{}`), so none is written;
    /// each is recorded withheld for the audit.
    fn drop_held_calls(&mut self) {
        for call in std::mem::take(&mut self.pending_tool_calls) {
            self.withheld.failed(call.index);
        }
    }

    /// Close an answer whose upstream closed the stream with no finish (cut
    /// short), after its flush: a truncated answer. A held call whose
    /// arguments are not whole JSON is dropped — a `functionCall` carries
    /// whole `args`, and cut-off ones would read `{}`; none at all is dropped
    /// too, since nothing says the call was whole — recorded withheld and told
    /// in its place; the whole ones are written,
    /// and the answer closes with `finishReason: MAX_TOKENS`. A stream that
    /// ended, or wrote the client nothing, is left as it is.
    pub fn close_cut_short(&mut self) -> Vec<String> {
        if self.terminal_sent || (!self.written && self.pending_tool_calls.is_empty()) {
            return Vec::new();
        }
        let mut out = self.drain_calls(true);
        out.extend(self.emit_final_chunk(Some("MAX_TOKENS")));
        out
    }

    /// The stream stalled, and the timeout error follows: before the finish
    /// the calls held are dropped ([`Self::drop_held_calls`]); after it they
    /// are whole, and the stream's end writes them.
    pub fn stalled(&mut self) {
        if self.pending_stop_reason.is_none() {
            self.drop_held_calls();
        }
    }

    /// Flush any deferred events (call at stream end): the finish waiting for
    /// its usage, with the calls it made whole. A stream with no finish keeps
    /// its calls for its end — dropped at a stall ([`Self::stalled`]), sorted
    /// at a cut ([`Self::close_cut_short`]).
    pub fn flush_pending(&mut self) -> Vec<String> {
        if self.terminal_sent || self.pending_stop_reason.is_none() {
            return Vec::new();
        }
        let mut out = self.drain_pending_tool_calls();
        if let Some(reason) = self.pending_stop_reason.take() {
            out.extend(self.emit_final_chunk(reason.as_deref()));
        }
        out
    }

    fn emit_final_chunk(&mut self, finish_reason: Option<&str>) -> Vec<String> {
        self.terminal_sent = true;
        let mut chunk = serde_json::json!({
            "candidates": [{
                "content": {"role": "model", "parts": []},
                "finishReason": finish_reason.unwrap_or("STOP")
            }],
            "usageMetadata": {
                "promptTokenCount": self.input_tokens,
                "candidatesTokenCount": self.output_tokens,
                "totalTokenCount": self.input_tokens + self.output_tokens
            },
            "modelVersion": self.model
        });
        if let Some(rt) = self.reasoning_tokens {
            chunk["usageMetadata"]["thoughtsTokenCount"] = serde_json::json!(rt);
        }
        if let Some(cr) = self.cache_read_tokens {
            chunk["usageMetadata"]["cachedContentTokenCount"] = serde_json::json!(cr);
        }
        // Single-shot grounding emission (Decision #2). Lands on the final
        // candidate so substitution rounds collapse into one client-visible
        // `groundingMetadata`.
        if !self.grounding.is_empty() {
            chunk["candidates"][0]["groundingMetadata"] = self.grounding.metadata();
        }
        vec![format!(
            "data: {}\n\n",
            serde_json::to_string(&chunk).unwrap_or_default()
        )]
    }
}

// ─── Non-streaming Gemini response translation ──────────────────────────────

/// Parsed view of a non-streaming Gemini response. Thinking parts
/// (`thought: true`) are collected into `reasoning` so translators can surface
/// them to CC (`message.reasoning`), Anthropic (`thinking` block), and
/// Responses (`reasoning` output item).
struct ParsedGemini<'a> {
    text: Option<String>,
    reasoning: Option<String>,
    tool_calls: Option<Vec<Value>>,
    finish_reason: Option<&'a str>,
}

/// A whole Gemini answer's finish: its first candidate's `finishReason`,
/// as the upstream wrote it and as the domain reads it — or, for a prompt the
/// upstream blocked (`promptFeedback.blockReason`, no candidate), a filter
/// whatever reason it names, as the stream parser reads it. The ONE reading
/// of a whole answer's finish: every translation and the audit take it here.
pub(crate) fn gemini_answer_finish(response_json: &Value) -> Option<(&str, FinishReason)> {
    if let Some(word) = response_json.pointer("/candidates/0/finishReason").and_then(Value::as_str) {
        return Some((word, FinishReason::normalize(word)));
    }
    let blocked = response_json.pointer("/promptFeedback/blockReason").and_then(Value::as_str)?;
    Some((blocked, FinishReason::ContentFilter))
}

fn parse_gemini_response(response_json: &Value) -> ParsedGemini<'_> {
    let candidate = response_json
        .get("candidates")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first());

    // A blocked prompt is a filter (`gemini_answer_finish`): stated in the
    // word every reader maps to one.
    let stated = candidate.and_then(|c| c.get("finishReason")).is_some();
    let finish_reason = gemini_answer_finish(response_json).map(|(word, _)| if stated { word } else { "SAFETY" });

    let parts = candidate
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|p| p.as_array());

    let Some(parts) = parts else {
        return ParsedGemini {
            text: None,
            reasoning: None,
            tool_calls: None,
            finish_reason,
        };
    };

    let mut texts = Vec::new();
    let mut reasonings = Vec::new();
    let mut tool_calls = Vec::new();

    for part in parts {
        if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
            if part.get("thought").and_then(|t| t.as_bool()) == Some(true) {
                reasonings.push(text.to_string());
            } else {
                texts.push(text.to_string());
            }
        }
        if let Some(fc) = part.get("functionCall") {
            tool_calls.push(fc.clone());
        }
    }

    ParsedGemini {
        text: if texts.is_empty() {
            None
        } else {
            Some(texts.join(""))
        },
        reasoning: if reasonings.is_empty() {
            None
        } else {
            Some(reasonings.join(""))
        },
        tool_calls: if tool_calls.is_empty() {
            None
        } else {
            Some(tool_calls)
        },
        finish_reason,
    }
}

/// Extract `(prompt, completion)` usage from Gemini response JSON, where
/// `completion` is the BILLABLE output count.
///
/// Gemini reports thinking tokens in their own `thoughtsTokenCount`, OUTSIDE
/// `candidatesTokenCount` (its `totalTokenCount` adds the two), yet bills them at
/// the output rate. Every other protocol we translate to defines its output count
/// as already inclusive of reasoning, so the two are summed here — both to bill
/// correctly and so the translated response reports the same output count the
/// client would have seen natively.
fn gemini_usage(response_json: &Value) -> (u32, u32) {
    let um = response_json.get("usageMetadata");
    let count = |key: &str| {
        um.and_then(|u| u.get(key))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32
    };
    (
        count("promptTokenCount"),
        count("candidatesTokenCount") + count("thoughtsTokenCount"),
    )
}

/// Gemini upstream → ChatCompletions client (non-streaming).
pub fn gemini_response_to_chat_completions(
    response_json: &Value,
    model: &str,
) -> Value {
    let ParsedGemini { text, reasoning, tool_calls, finish_reason } = parse_gemini_response(response_json);
    let (prompt, completion) = gemini_usage(response_json);

    let cc_reason = chat_finish(
        finish_reason.map(FinishReason::normalize),
        tool_calls.as_ref().is_some_and(|t| !t.is_empty()),
    );

    let mut message = serde_json::json!({"role": "assistant"});
    if let Some(t) = &text {
        message["content"] = Value::String(t.clone());
    }
    if let Some(tcs) = &tool_calls {
        let cc_tcs: Vec<Value> = tcs
            .iter()
            .enumerate()
            .map(|(i, fc)| {
                serde_json::json!({
                    "id": fc.get("id").and_then(|v| v.as_str()).unwrap_or(&format!("call_{i}")),
                    "type": "function",
                    "function": {
                        "name": fc.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                        "arguments": fc.get("args").map(|a| serde_json::to_string(a).unwrap_or_default()).unwrap_or_default()
                    }
                })
            })
            .collect();
        message["tool_calls"] = Value::Array(cc_tcs);
    }
    if let Some(r) = reasoning {
        message["reasoning"] = Value::String(r);
    }

    let mut result = serde_json::json!({
        "id": format!("chatcmpl-{:08x}", rand::random::<u32>()),
        "object": "chat.completion",
        "created": Utc::now().timestamp(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": cc_reason
        }],
        "usage": {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": prompt + completion
        }
    });
    CacheUsage::from_gemini(response_json).apply_chat(&mut result["usage"]);
    result
}

/// Gemini upstream → Anthropic client (non-streaming).
pub fn gemini_response_to_anthropic(
    response_json: &Value,
    model: &str,
    request_id: &str,
    context_window: Option<i32>,
    client_context_window: Option<i32>,
    max_output_tokens: u32,
) -> Value {
    let ParsedGemini { text, reasoning, tool_calls, finish_reason } = parse_gemini_response(response_json);
    let (prompt, completion) = gemini_usage(response_json);

    let stop_reason = anthropic_stop_for(
        finish_reason.map(FinishReason::normalize).as_ref(),
        tool_calls.as_ref().is_some_and(|t| !t.is_empty()),
    );

    let mut content = Vec::new();
    if let Some(r) = &reasoning {
        content.push(anthropic_thinking_block(r));
    }
    if let Some(t) = &text {
        content.push(serde_json::json!({"type": "text", "text": t}));
    }
    if let Some(tcs) = &tool_calls {
        for fc in tcs {
            content.push(serde_json::json!({
                "type": "tool_use",
                "id": fc.get("id").and_then(|v| v.as_str()).unwrap_or("call_0"),
                "name": fc.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                "input": fc.get("args").unwrap_or(&Value::Object(Default::default()))
            }));
        }
    }
    if content.is_empty() {
        content.push(serde_json::json!({"type": "text", "text": ""}));
    }

    // Token scaling for context window mismatch (same as AnthropicResponseBuilder).
    // Cache-read tokens are part of the prompt, so scale them the same way.
    let scale = |tokens: u64| -> u64 {
        match (client_context_window, context_window) {
            (Some(client_cw), Some(upstream_cw)) if upstream_cw > 0 && client_cw > upstream_cw => {
                let effective = (upstream_cw - max_output_tokens as i32).max(1);
                ((tokens as f64) * (client_cw as f64 / effective as f64)).round() as u64
            }
            _ => tokens,
        }
    };
    // Gemini promptTokenCount INCLUDES cached; Anthropic input_tokens is disjoint
    // from cache_* — subtract before scaling to keep the total correct.
    let cache = CacheUsage::from_gemini(response_json);
    let scaled_prompt = scale(cache.exclusive_prompt(prompt as u64)) as u32;

    let mut response = serde_json::json!({
        "id": format!("msg_{}", crate::ids::client_id(request_id)),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "usage": {
            "input_tokens": scaled_prompt,
            "output_tokens": completion
        }
    });
    cache.scaled(scale).apply_anthropic(&mut response["usage"]);
    stamp_model_info(&mut response, context_window, client_context_window);
    response
}

/// Gemini upstream → Responses API client (non-streaming).
pub fn gemini_response_to_responses(
    response_json: &Value,
    model: &str,
    request_id: &str,
) -> Value {
    let ParsedGemini { text, reasoning, tool_calls, .. } = parse_gemini_response(response_json);
    let (prompt, completion) = gemini_usage(response_json);

    let mut output = Vec::new();
    if let Some(r) = &reasoning {
        output.push(serde_json::json!({
            "type": "reasoning",
            "summary": [{"type": "summary_text", "text": r}]
        }));
    }
    if let Some(tcs) = &tool_calls {
        let base = crate::ids::client_id(request_id);
        for (n, fc) in tcs.iter().enumerate() {
            // The spec requires every call to carry a unique `call_id`, and the
            // client answers each call by it; Gemini's own id is optional, so
            // one is minted where it names none.
            let call_id = fc
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|id| !id.is_empty())
                .map_or_else(|| format!("call_{base}_{n}"), str::to_string);
            output.push(serde_json::json!({
                "type": "function_call",
                "id": format!("fc_{base}_{n}"),
                "call_id": call_id,
                "name": fc.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                "arguments": fc.get("args").map(|a| serde_json::to_string(a).unwrap_or_default()).unwrap_or_default()
            }));
        }
    }
    if let Some(t) = &text {
        output.insert(0, serde_json::json!({
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": t}]
        }));
    }

    let mut response = serde_json::json!({
        "id": format!("resp_{}", crate::ids::client_id(request_id)),
        "object": "response",
        "model": model,
        "output": output,
        "usage": {
            "input_tokens": prompt,
            "output_tokens": completion,
            "total_tokens": prompt + completion
        }
    });
    let finish = gemini_answer_finish(response_json).map(|(_, finish)| finish);
    stamp_responses_status(&mut response, responses_incomplete(finish.as_ref()));
    CacheUsage::from_gemini(response_json).apply_responses(&mut response["usage"]);
    response
}

/// ChatCompletions upstream → Gemini client (non-streaming).
pub fn chat_completions_to_gemini_response(response_json: &Value) -> Value {
    let choice = response_json
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first());

    let mut parts = Vec::new();
    // Reasoning first, on Gemini's own thought channel — the streaming emitter
    // already produces `thought: true` parts, so omitting it here would deliver
    // the model's reasoning to a streaming Gemini client and silently drop it
    // for the identical non-streaming request (and for a non-streaming cache
    // hit off the same stored answer).
    if let Some(reasoning) = choice
        .and_then(|c| c.get("message"))
        .and_then(crate::api::chat::message_reasoning)
    {
        parts.push(serde_json::json!({"text": reasoning, "thought": true}));
    }
    if let Some(content) = choice
        .and_then(|c| c.get("message"))
        .and_then(|m| crate::api::chat::content_text(m.get("content")))
    {
        parts.push(serde_json::json!({"text": content}));
    }
    // Gemini has no refusal part: the model's refusal is its text.
    if let Some(refusal) = choice.and_then(|c| c.get("message")).and_then(crate::api::chat::message_refusal) {
        parts.push(serde_json::json!({"text": refusal}));
    }
    if let Some(tool_calls) = choice
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("tool_calls"))
        .and_then(|tc| tc.as_array())
    {
        // A custom (freeform) call arrives as a call carrying its text as
        // `{"input": …}` (`tool_call_item`).
        for call in tool_calls.iter().filter_map(crate::api::domain::tool_call_item) {
            let args = serde_json::from_str::<Value>(&call.arguments).unwrap_or(Value::Object(Default::default()));
            parts.push(serde_json::json!({
                "functionCall": {
                    "id": call.call_id.unwrap_or_default(),
                    "name": call.name,
                    "args": args
                }
            }));
        }
    }

    let finish_reason = choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(|r| r.as_str())
        .map_or_else(|| "STOP".to_string(), |r| gemini_finish_reason(&FinishReason::normalize(r), Some(r)));

    let usage = response_json.get("usage");
    let prompt = usage.and_then(|u| u.get("prompt_tokens")).and_then(|v| v.as_u64()).unwrap_or(0);
    let completion = usage.and_then(|u| u.get("completion_tokens")).and_then(|v| v.as_u64()).unwrap_or(0);

    let mut result = serde_json::json!({
        "candidates": [{
            "content": {"role": "model", "parts": parts},
            "finishReason": finish_reason
        }],
        "usageMetadata": {
            "promptTokenCount": prompt,
            "candidatesTokenCount": completion,
            "totalTokenCount": prompt + completion
        }
    });
    CacheUsage::from_openai(usage, "prompt_tokens_details")
        .apply_gemini(&mut result["usageMetadata"]);
    result
}

/// Anthropic upstream → Gemini client (non-streaming).
pub fn anthropic_to_gemini_response(response_json: &Value) -> Value {
    let mut parts = Vec::new();

    if let Some(content) = response_json.get("content").and_then(|c| c.as_array()) {
        for block in content {
            match block.get("type").and_then(|t| t.as_str()) {
                Some("text") => {
                    if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
                        parts.push(serde_json::json!({"text": t}));
                    }
                }
                Some("thinking") => {
                    if let Some(t) = block.get("thinking").and_then(|t| t.as_str()) {
                        parts.push(serde_json::json!({"thought": true, "text": t}));
                    }
                }
                Some("tool_use") => {
                    parts.push(serde_json::json!({
                        "functionCall": {
                            "id": block.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                            "name": block.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                            "args": block.get("input").unwrap_or(&Value::Object(Default::default()))
                        }
                    }));
                }
                _ => {}
            }
        }
    }

    let stop_reason = response_json
        .get("stop_reason")
        .and_then(|r| r.as_str())
        .map_or_else(|| "STOP".to_string(), |r| gemini_finish_reason(&FinishReason::normalize(r), Some(r)));

    let usage = response_json.get("usage");
    let input_excl = usage.and_then(|u| u.get("input_tokens")).and_then(|v| v.as_u64()).unwrap_or(0);
    let completion = usage.and_then(|u| u.get("output_tokens")).and_then(|v| v.as_u64()).unwrap_or(0);
    // Anthropic input_tokens excludes cached; Gemini promptTokenCount includes it.
    let cache = CacheUsage::from_anthropic(usage);
    let prompt = cache.inclusive_prompt(input_excl);

    let mut result = serde_json::json!({
        "candidates": [{
            "content": {"role": "model", "parts": parts},
            "finishReason": stop_reason
        }],
        "usageMetadata": {
            "promptTokenCount": prompt,
            "candidatesTokenCount": completion,
            "totalTokenCount": prompt + completion
        }
    });
    cache.apply_gemini(&mut result["usageMetadata"]);
    result
}

/// Responses API upstream → Gemini client (non-streaming).
pub fn responses_to_gemini_response(response_json: &Value) -> Value {
    let mut parts = Vec::new();
    let failed = responses_turn_failed(response_json);
    let mut withheld = false;

    if let Some(output) = response_json.get("output").and_then(|o| o.as_array()) {
        for item in output {
            match item.get("type").and_then(|t| t.as_str()) {
                Some("message") => {
                    if let Some(content) = item.get("content").and_then(|c| c.as_array()) {
                        for part in content {
                            if let Some(t) = crate::api::responses::part_text(part) {
                                parts.push(serde_json::json!({"text": t}));
                            }
                        }
                    }
                }
                // A custom (freeform) tool call reaches the client as a call
                // carrying its text as `{"input": …}` (`tool_call_item`).
                Some("function_call" | "custom_tool_call") if failed => withheld = true,
                Some("function_call" | "custom_tool_call") => {
                    let Some(call) = crate::api::domain::tool_call_item(item) else { continue };
                    let args = serde_json::from_str::<Value>(&call.arguments)
                        .unwrap_or(Value::Object(Default::default()));
                    parts.push(serde_json::json!({
                        "functionCall": {
                            "id": call.call_id.unwrap_or_default(),
                            "name": call.name,
                            "args": args
                        }
                    }));
                }
                // A built-in tool's call is a Responses client's to run: this
                // client is told it was not carried.
                _ if let Some(builtin) = crate::api::domain::ClientBuiltin::of_item(item) => {
                    parts.push(serde_json::json!({"text": builtin.not_carried_notice()}));
                }
                _ => {}
            }
        }
    }

    if withheld {
        parts.push(serde_json::json!({"text": crate::pipeline::response::FAILED_TURN_NOTICE}));
    }
    let finish_reason = gemini_finish_reason(&responses_answer_finish(response_json).unwrap_or(FinishReason::Stop), None);

    let usage = response_json.get("usage");
    let prompt = usage.and_then(|u| u.get("input_tokens")).and_then(|v| v.as_u64()).unwrap_or(0);
    let completion = usage.and_then(|u| u.get("output_tokens")).and_then(|v| v.as_u64()).unwrap_or(0);

    let mut result = serde_json::json!({
        "candidates": [{
            "content": {"role": "model", "parts": parts},
            "finishReason": finish_reason
        }],
        "usageMetadata": {
            "promptTokenCount": prompt,
            "candidatesTokenCount": completion,
            "totalTokenCount": prompt + completion
        }
    });
    CacheUsage::from_openai(usage, "input_tokens_details")
        .apply_gemini(&mut result["usageMetadata"]);
    result
}

/// Anthropic upstream → ChatCompletions client (non-streaming).
pub fn anthropic_to_chat_completions(response_json: &Value, model: &str) -> Value {
    let mut content_text = String::new();
    let mut reasoning_text = String::new();
    let mut tool_calls = Vec::new();

    if let Some(content) = response_json.get("content").and_then(|c| c.as_array()) {
        for block in content {
            match block.get("type").and_then(|t| t.as_str()) {
                Some("text") => {
                    if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
                        content_text.push_str(t);
                    }
                }
                Some("thinking") => {
                    if let Some(t) = block.get("thinking").and_then(|t| t.as_str()) {
                        reasoning_text.push_str(t);
                    }
                }
                Some("tool_use") => {
                    let id = block.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let name = block.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let arguments = block
                        .get("input")
                        .map(|a| serde_json::to_string(a).unwrap_or_default())
                        .unwrap_or_default();
                    tool_calls.push(serde_json::json!({
                        "id": id,
                        "type": "function",
                        "function": {
                            "name": name,
                            "arguments": arguments
                        }
                    }));
                }
                _ => {}
            }
        }
    }

    let stop_reason = response_json.get("stop_reason").and_then(|r| r.as_str());
    let finish_reason = chat_finish(stop_reason.map(FinishReason::normalize), !tool_calls.is_empty());

    let usage = response_json.get("usage");
    let input_excl = usage.and_then(|u| u.get("input_tokens")).and_then(|t| t.as_u64()).unwrap_or(0);
    let completion_tokens = usage.and_then(|u| u.get("output_tokens")).and_then(|t| t.as_u64()).unwrap_or(0);
    // Anthropic input_tokens excludes cached; ChatCompletions prompt_tokens
    // includes it — fold the cache back into the prompt total.
    let cache = CacheUsage::from_anthropic(usage);
    let prompt_tokens = cache.inclusive_prompt(input_excl);

    let mut message = serde_json::json!({"role": "assistant"});
    if !content_text.is_empty() {
        message["content"] = Value::String(content_text);
    } else {
        message["content"] = Value::Null;
    }
    if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
    }
    if !reasoning_text.is_empty() {
        message["reasoning"] = Value::String(reasoning_text);
    }

    let mut usage_json = serde_json::json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens
    });
    cache.apply_chat(&mut usage_json);

    serde_json::json!({
        "id": format!("chatcmpl-{:08x}", rand::random::<u32>()),
        "object": "chat.completion",
        "created": Utc::now().timestamp(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": finish_reason
        }],
        "usage": usage_json
    })
}

/// Anthropic upstream → Responses API client (non-streaming).
pub fn anthropic_to_responses_response(
    response_json: &Value,
    model: &str,
    request_id: &str,
) -> Value {
    let mut output = Vec::new();
    let mut has_text = false;
    let mut text_parts = Vec::new();

    if let Some(content) = response_json.get("content").and_then(|c| c.as_array()) {
        for block in content {
            match block.get("type").and_then(|t| t.as_str()) {
                Some("text") => {
                    if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
                        text_parts.push(serde_json::json!({"type": "output_text", "text": t}));
                        has_text = true;
                    }
                }
                Some("thinking") => {
                    if let Some(t) = block.get("thinking").and_then(|t| t.as_str()) {
                        output.push(serde_json::json!({
                            "type": "reasoning",
                            "summary": [{"type": "summary_text", "text": t}]
                        }));
                    }
                }
                Some("tool_use") => {
                    let id = block.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let name = block.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let arguments = block
                        .get("input")
                        .map(|a| serde_json::to_string(a).unwrap_or_default())
                        .unwrap_or_default();
                    output.push(serde_json::json!({
                        "type": "function_call",
                        "id": format!("fc_{id}"),
                        "call_id": id,
                        "name": name,
                        "arguments": arguments
                    }));
                }
                _ => {}
            }
        }
    }

    // Group text parts into a single message output item
    if has_text {
        output.insert(0, serde_json::json!({
            "type": "message",
            "role": "assistant",
            "content": text_parts
        }));
    }

    let stop_reason = response_json.get("stop_reason").and_then(|r| r.as_str());

    let usage = response_json.get("usage");
    let input_excl = usage.and_then(|u| u.get("input_tokens")).and_then(|t| t.as_u64()).unwrap_or(0);
    let output_tokens = usage.and_then(|u| u.get("output_tokens")).and_then(|t| t.as_u64()).unwrap_or(0);
    // Anthropic input_tokens excludes cached; Responses input_tokens includes it.
    let cache = CacheUsage::from_anthropic(usage);
    let input_tokens = cache.inclusive_prompt(input_excl);

    let mut response = serde_json::json!({
        "id": format!("resp_{}", crate::ids::client_id(request_id)),
        "object": "response",
        "model": model,
        "output": output,
        "usage": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens
        }
    });
    let finish = stop_reason.map(FinishReason::normalize);
    stamp_responses_status(&mut response, responses_incomplete(finish.as_ref()));
    cache.apply_responses(&mut response["usage"]);
    response
}

/// The signature a thinking block the gateway BUILT for an Anthropic client
/// carries. The Messages API's thinking block requires one, and Claude Code
/// closes a streamed thinking block on its `signature_delta`; reasoning from
/// another upstream has none, so it is a placeholder (`synth_` + the clock)
/// that Anthropic would not verify. Streamed and whole answers carry the same
/// kind, so the two read alike.
fn synthetic_thinking_signature() -> String {
    format!(
        "{}{:x}",
        crate::api::domain_request::SYNTHETIC_SIGNATURE_PREFIX,
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis()
    )
}

/// A whole answer's thinking block for an Anthropic client, signed with
/// [`synthetic_thinking_signature`].
fn anthropic_thinking_block(thinking: &str) -> Value {
    serde_json::json!({"type": "thinking", "thinking": thinking, "signature": synthetic_thinking_signature()})
}

#[cfg(test)]
#[path = "translate_tests.rs"]
mod tests;
