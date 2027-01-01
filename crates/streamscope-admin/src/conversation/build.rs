//! Canonical event builder — wire JSON → `DomainMessage` → `ConversationEvent`.
//!
//! Consumes the canonical `streamscope_core::api::domain_request` facades and
//! emits `ConversationEvent` variants. The Rendered side of the audit /
//! session viewer is driven by the same protocol-agnostic domain layer the
//! proxy uses for transforms.

use serde_json::Value;
use streamscope_core::api::domain_request::{
    domain_assistant_content_from_stored, domain_messages_from_stored,
    computer_screenshot_block, domain_request_meta_from_stored, unknown_part_kind,
    DomainContentBlock, DomainMessage, DomainRequestMeta, DomainRole,
};
use streamscope_core::api::sse::ApiVersion;
use streamscope_core::audit::BlobType;
use streamscope_core::error::AppError;
use streamscope_core::proxy::content::{client_text_label, split_volatile_blocks_at, TransformDiff, VolatileLabel, VolatileSegment};

use super::{ConversationEvent, InterceptionInfo, ToolCallBlock, ToolsChangeKind, TurnMetadata};

/// A turn's stored protocol (`conversation_turns.api_version`), parsed — the
/// one parse every reader of a turn uses. `None`, with a warning naming the
/// turn, when this build cannot parse it; the caller decides whether the turn
/// is skipped or renders as a marker, never which protocol it guesses.
pub fn stored_protocol(stored: &str, request_id: uuid::Uuid) -> Option<ApiVersion> {
    match stored.parse() {
        Ok(p) => Some(p),
        Err(e) => {
            tracing::warn!(%request_id, "turn protocol {stored:?} does not parse: {e}");
            None
        }
    }
}

/// Narrow view of one `conversation_turns` row — just the columns the event
/// builder reads. Constructed in `audit.rs` from the sqlx rows.
#[derive(Debug, Clone)]
pub struct TurnRow<'a> {
    pub turn_number: i32,
    /// Inbound protocol for this turn, stamped on the turn. Drives
    /// per-protocol parsing dispatch.
    pub protocol: ApiVersion,
    pub system_prompt: Option<&'a str>,
    /// Raw stored request messages JSON — Anthropic `messages[]`, Chat Completions
    /// `messages[]`, Responses `input[]`, or Gemini `contents[]` per protocol.
    pub messages_json: &'a Value,
    pub request_tools: Option<&'a Value>,
    /// SHA-256 hash of `request_tools` (client-sent tool blob). Used to detect
    /// PolicyModified events (emitted when this differs from
    /// `tools_effective_hash`) and surfaces on the `ToolsChanged` event so the
    /// UI can lazy-fetch the diff via the `/audit/tool-definitions/{hash}`
    /// endpoint.
    pub tools_available_hash: Option<&'a str>,
    /// SHA-256 hash of the post-policy effective tool blob. `None` when
    /// policy did not modify the tools array on this turn.
    pub tools_effective_hash: Option<&'a str>,
    pub request_params: Option<&'a Value>,
    pub response_content: Option<&'a str>,
    pub response_tool_calls: Option<&'a Value>,
    /// The sources the answer's text cites (`conversation_turns.response_citations`,
    /// a list of [`super::Citation`]), shown on the answer's message.
    pub response_citations: Option<&'a Value>,
    pub thinking: Option<&'a str>,
    pub model: &'a str,
    /// Attached to the assistant-role events emitted for this turn.
    pub metadata: Option<TurnMetadata>,
    /// When true, populate `raw` on each emitted event (parsed_raw mode).
    pub include_raw: bool,
    /// When true, `messages_json` is pre-filtered to only first-seen messages
    /// in this turn — the session view does this so emitted history events
    /// carry `is_new: true` accurately. When false, `messages_json` is the
    /// full request history and history events carry `is_new: false` to
    /// reflect that they are not new. The current-turn assistant content
    /// events always carry `is_new: true` regardless.
    pub dedup_filtered: bool,
    /// Transform diff for the turn — when present, response-phase block
    /// records attach to matching `ToolCall` events as
    /// `ConversationEvent::ToolCall::blocked`. Request-phase block records
    /// are intentionally NOT re-emitted as synthetic calls (they never
    /// reached the model); they surface on the turn's REQUEST PARAMS
    /// header instead.
    pub transform_diff: Option<&'a TransformDiff>,
}

/// Result of building the event stream for a single turn.
pub struct BuildEventsResult {
    pub events: Vec<ConversationEvent>,
    pub params: DomainRequestMeta,
}

/// Build the Rendered-side events for a single turn. The Raw side is
/// unchanged — it reads `conversation_messages.message` byte-for-byte.
///
/// History-message `is_new` is controlled by `turn.dedup_filtered` (see the
/// struct field). Current-turn assistant events always carry `is_new: true`.
/// Metadata is attached only to the assistant turn.
pub fn build_events(turn: &TurnRow<'_>) -> Result<BuildEventsResult, AppError> {
    let mut events = Vec::new();

    // The system prompt is shown as the client sent it: it is the client's
    // own instruction channel, so nothing in it is split out or dropped.
    if let Some(sp) = turn.system_prompt.filter(|s| !s.trim().is_empty()) {
        let raw = turn.include_raw.then(|| {
            serde_json::json!({"role": "system", "content": sp})
        });
        events.push(ConversationEvent::SystemPrompt {
            content: sp.to_string(),
            turn: turn.turn_number,
            raw,
        });
    }

    // PolicyModified: tool policy mutated the available tool blob into a distinct
    // effective blob on this turn. This is a REQUEST-phase change (it conditioned
    // what the model saw), so it renders at the top of the turn — before the
    // conversation — not trailing the assistant's reply. (BetweenTurns is emitted
    // by the session-conversation handler, which has cross-turn visibility.)
    if let (Some(a), Some(e)) = (turn.tools_available_hash, turn.tools_effective_hash)
        && a != e
    {
        events.push(ConversationEvent::ToolsChanged {
            turn: turn.turn_number,
            kind: ToolsChangeKind::PolicyModified,
            previous_hash: Some(a.to_string()),
            current_hash: Some(e.to_string()),
        });
    }

    let messages = domain_messages_from_stored(turn.protocol, turn.messages_json)?;
    // Inbound-guardrail findings, anchored by a **reverse** index (distance from
    // the end) the proxy stamped on `tool_use_id`. Resolve it against THIS view's
    // message count: `forward = len - 1 - reverse`. Reverse (not forward) is what
    // makes the same finding land on the right row in both the full single-turn
    // trace AND the session view, whose builder drops leading history before
    // calling us — the flagged inbound block sits at the tail, so its distance
    // from the end is invariant. INVARIANT: mirrors the reverse-anchor remap in
    // `scan_inbound_request`. Each attaches a shield banner to the exact flagged
    // message below — the request-phase sibling of the web `ToolResult.guardrail`
    // attach further down.
    let msg_count = messages.len();
    // One message can trip several inbound detectors at once (an injection step
    // AND a PII step share the same reverse anchor), so each forward index maps
    // to every finding that landed on it — a single-slot map would silently drop
    // the second banner.
    let mut inbound_guardrail: std::collections::HashMap<usize, Vec<&streamscope_core::proxy::content::GuardrailStepDiff>> =
        std::collections::HashMap::new();
    // Findings about what the request's tools say of themselves: of no message.
    let mut of_tools = Vec::new();
    if let Some(steps) = turn.transform_diff.and_then(|d| d.inbound_guardrail_steps.as_ref()) {
        for s in steps {
            if s.tool_use_id.starts_with(streamscope_core::pipeline::tool_descriptions::STEP_PREFIX) {
                of_tools.push(s.clone());
                continue;
            }
            let Some(reverse) = s.tool_use_id.parse::<usize>().ok() else {
                continue;
            };
            // Drop a finding whose anchor falls outside this view
            // (reverse ≥ count) rather than mis-attaching it.
            let Some(forward) = msg_count.checked_sub(1).and_then(|m| m.checked_sub(reverse)) else {
                continue;
            };
            inbound_guardrail.entry(forward).or_default().push(s);
        }
    }
    // Beside the change of the turn's tools, before the conversation: a stub of
    // the client's side, where the console shows a finding, each step naming its
    // tool (`target`).
    if !of_tools.is_empty() {
        events.push(ConversationEvent::Message {
            role: "user".to_string(),
            content: String::new(),
            client_text: None,
            thinking: None,
            turn: turn.turn_number,
            is_new: turn.dedup_filtered,
            is_from_history: false,
            metadata: None,
            raw: None,
            guardrails: of_tools,
            citations: Vec::new(),
        });
    }
    // History messages — no metadata attachment.
    let history_raws = turn.messages_json.as_array();
    for (idx, msg) in messages.iter().enumerate() {
        let raw = if turn.include_raw {
            history_raws.and_then(|arr| arr.get(idx)).cloned()
        } else {
            None
        };
        // Assistant blocks in request history are echoes of prior turns'
        // captured responses (or — when surviving signature dedup — content
        // the client fabricated). Tag them so the UI can flag them.
        let is_from_history = matches!(msg.role, DomainRole::Assistant);
        let before = events.len();
        let mut prose = ProsePieces::default();
        append_message_events(
            &mut events,
            msg,
            turn,
            raw,
            /* attach_metadata */ false,
            /* is_new */ turn.dedup_filtered,
            is_from_history,
            &mut prose,
        );
        // Stamp the inbound-guardrail findings (if any) on the event of this
        // message that holds what was found, where the finding says where that
        // is (`found_at`); any other on the first banner-bearing event, as it
        // is about the message as a whole — a user `Message` (direct
        // injection) or a `ToolResult` (a folded tool-result, indirect
        // injection). One message can split into several events (prose + media);
        // the banners belong on a text or a result, never a media stub. One
        // naming the
        // call a held tool output answers (`call_id`), which lands on that
        // output's result alone: it is about that output, never another one or
        // a message's prose. A finding with no such event (a message holding only
        // a document, a server-run result that renders as no result) gets a stub
        // of its own, so the console shows what the row's badge says.
        if let Some(steps) = inbound_guardrail.get(&idx) {
            for step in steps {
                if let Some(placed) = prose.places(step, &events[before..]) {
                    for (at, step) in placed {
                        if let ConversationEvent::Message { guardrails, .. } = &mut events[before + at] {
                            guardrails.push(step);
                        }
                    }
                    continue;
                }
                let at = match &step.call_id {
                    Some(call) => events[before..]
                        .iter()
                        .position(|ev| matches!(ev, ConversationEvent::ToolResult { tool_call_id, .. } if tool_call_id == call)),
                    None => events[before..].iter().position(|ev| {
                        // Never an assistant's prose, which shows no finding.
                        matches!(ev, ConversationEvent::ToolResult { .. })
                            || matches!(ev, ConversationEvent::Message { role, .. } if role == "user")
                    }),
                };
                if let Some(
                    ConversationEvent::Message { guardrails, .. } | ConversationEvent::ToolResult { guardrails, .. },
                ) = at.map(|at| &mut events[before + at])
                {
                    guardrails.push((*step).clone());
                } else {
                    events.push(ConversationEvent::Message {
                        // The client sent it, whichever turn holds it, and that
                        // side is the one the console shows a finding on.
                        role: "user".to_string(),
                        content: String::new(),
                        client_text: None,
                        thinking: None,
                        turn: turn.turn_number,
                        is_new: turn.dedup_filtered,
                        is_from_history,
                        metadata: None,
                        raw: None,
                        guardrails: vec![(*step).clone()],
                        citations: Vec::new(),
                    });
                }
            }
        }
    }

    // Assistant turn — reconstruct from stored response columns.
    // Split inline <think>/<thinking> tags out of response_content first so
    // the domain layer sees pre-separated reasoning + prose.
    let (extracted_thinking, mut clean_response) = if let Some(rc) = turn.response_content {
        let (t, c) = crate::routes::audit::extract_thinking(rc);
        (t, c)
    } else {
        (None, String::new())
    };
    // A response-phase tool-policy block strips the `tool_use` from the stored
    // response and injects a `[Tool call to `X` was blocked by policy: …]` text
    // notice in its place. Strip that proxy-authored notice from the assistant
    // prose — the block is surfaced below as a typed blocked `ToolCall` event
    // (the red blocked card), so it must never also render as model-authored
    // text. Exact-string removal (not a regex) is robust to the rule
    // description itself containing `]` (e.g. `[ASI05] …`).
    if let Some(diff) = turn.transform_diff
        && let Some(blocks) = diff.response_blocked_tools.as_ref()
    {
        for info in blocks {
            let marker = format!(
                "[Tool call to `{}` was blocked by policy: {}]",
                info.name, info.description
            );
            // The streaming path emits the notice wrapped in newlines
            // (`\n{marker}\n`); collapse that to a single separator first so
            // stripping a notice sitting between two prose segments doesn't
            // leave a blank-line gap. Then strip the bare (non-streaming) form.
            clean_response = clean_response
                .replace(&format!("\n{marker}\n"), "\n")
                .replace(&marker, "");
        }
        clean_response = clean_response.trim().to_string();
    }
    let thinking_for_domain = turn.thinking.map(str::to_owned).or(extracted_thinking);
    let response_content_for_domain = if clean_response.is_empty() {
        None
    } else {
        Some(clean_response.as_str())
    };
    let mut assistant_blocks = domain_assistant_content_from_stored(
        turn.protocol,
        response_content_for_domain,
        turn.response_tool_calls,
        thinking_for_domain.as_deref(),
    );
    // Pin each response-phase block record on the call it names. A record with
    // a place (`call_index`, set for a whole answer, whose row records every
    // call the model made, the ones policy removed included) names the stored
    // call at that place. A record without one (a streamed answer, whose row
    // records only what was delivered) names a stored call by its id — an entry
    // not applied stripped nothing, so one with no id names a call of its name,
    // unless the answer's row keeps only its first choice and the call was in
    // another — or else had its call stripped: a `ToolUse` is rebuilt for it,
    // pinned to it. The attach loop further down stamps `.blocked` on the
    // `ToolCall` events, so a refused call renders inline as the blocked card —
    // with the attempted args — instead of only as the (now-stripped) notice
    // text. Turn metadata still lands on the first emitted event, so a
    // block-only turn keeps its tokens/latency.
    //
    // Which record each of the answer's calls carries, and the calls rebuilt
    // for records whose call the row no longer holds (`assign_response_blocks`).
    let response_blocks: &[streamscope_core::proxy::content::BlockedToolInfo] = turn
        .transform_diff
        .and_then(|d| d.response_blocked_tools.as_deref())
        .unwrap_or(&[]);
    let assignment = {
        let kept: Vec<(&str, &str, Value)> = assistant_blocks
            .iter()
            .filter_map(|b| match b {
                DomainContentBlock::ToolUse { id, name, input, input_raw, .. } => {
                    Some((id.as_str(), name.as_str(), tool_call_arguments(input, input_raw.as_ref())))
                }
                _ => None,
            })
            .collect();
        assign_response_blocks(&kept, response_blocks)
    };
    for &at in &assignment.rebuilt {
        let info = &response_blocks[at];
        assistant_blocks.push(DomainContentBlock::ToolUse {
            id: info.tool_use_id.clone().unwrap_or_default(),
            name: info.name.clone(),
            input: info.arguments.clone().unwrap_or(Value::Null),
            input_raw: None,
            cache_control: None,
            thought_signature: None,
        });
    }
    // Index where the current-turn assistant response events begin — the
    // response-phase PII guardrail step attaches to the first of these (the
    // model's own reply), distinct from the web `ToolResult` attach below.
    let response_events_start = events.len();
    if !assistant_blocks.is_empty() {
        let msg = DomainMessage {
            role: DomainRole::Assistant,
            content: assistant_blocks,
        };
        let raw = turn.include_raw.then(|| synthesize_assistant_raw(turn));
        append_message_events(
            &mut events,
            &msg,
            turn,
            raw,
            /* attach_metadata */ true,
            /* is_new */ true,
            /* is_from_history */ false,
            &mut ProsePieces::default(),
        );
    }
    let response_events_end = events.len();
    // The sources the answer cites, on the message holding its text — a turn
    // records its answer as one text (`response_content`), which they all
    // annotate.
    // Each read on its own: one that no longer decodes leaves the others shown.
    if let Some(cited) = turn.response_citations.and_then(Value::as_array).map(|all| {
        all.iter().filter_map(|c| <super::Citation as serde::Deserialize>::deserialize(c).ok()).collect::<Vec<_>>()
    })
        && let Some(ConversationEvent::Message { citations, .. }) = events[response_events_start..response_events_end]
            .iter_mut()
            .find(|e| matches!(e, ConversationEvent::Message { role, content, .. } if role == "assistant" && !content.is_empty()))
    {
        *citations = cited;
    }

    let params = domain_request_meta_from_stored(
        turn.protocol,
        turn.request_params,
        turn.request_tools,
        turn.system_prompt,
        turn.model,
    );

    // Attach response-phase block records to their `ToolCall` events, as
    // `assign_response_blocks` assigned them (this turn's response only: a call
    // the client sent back as history is no call this response's policy saw).
    // Request-phase records are NOT attached here (those tools never reached
    // the model); they surface on the turn's REQUEST PARAMS header.
    if !response_blocks.is_empty() {
        let calls: Vec<usize> = (response_events_start..response_events_end)
            .filter(|i| matches!(events[*i], ConversationEvent::ToolCall { .. }))
            .collect();
        for (call, event_at) in calls.iter().enumerate() {
            if let Some(Some(at)) = assignment.of_call.get(call)
                && let ConversationEvent::ToolCall { blocked, .. } = &mut events[*event_at]
            {
                *blocked = Some(Box::new(ToolCallBlock::of_record(*at, &response_blocks[*at])));
            }
        }
    }

    // Attach request-phase `redact_result` records to matching `ToolResult`
    // events. Redactions always carry a `tool_use_id` (they are resolved by
    // scanning the prior tool_use block with the matching id during request
    // processing), so the match is strict — no name fallback. Each record is
    // consumed exactly once via `remaining.remove(pos)` so same-id-twice
    // turns distribute banners correctly (first-match wins, mirroring the
    // `blocked` attach loop above). The `redacted.is_none()` guard is
    // belt-and-braces — every `ToolResult` is constructed with
    // `redacted: None` in this module, so it always passes — but it
    // documents the invariant for future readers and defends against a
    // caller re-running `build_events` on already-attached events.
    if let Some(diff) = turn.transform_diff
        && let Some(redactions) = diff.redacted_tool_results.as_ref()
        && !redactions.is_empty()
    {
        let mut remaining: Vec<&streamscope_core::proxy::content::RedactedToolResultInfo> =
            redactions.iter().collect();
        for event in events.iter_mut() {
            if let ConversationEvent::ToolResult {
                tool_call_id,
                redacted,
                ..
            } = event
                && redacted.is_none()
                && let Some(pos) = remaining
                    .iter()
                    .position(|rd| rd.tool_use_id == *tool_call_id)
            {
                let info = remaining.remove(pos);
                *redacted = Some(info.clone());
            }
        }
    }

    // Attach inline-guardrail findings to matching `ToolResult` events. Each
    // step carries the `tool_use_id` of the web tool-result it scanned, so the
    // match is strict by id. A single result can trip more than one detector
    // (injection + PII), so every step matching a result's id is appended to
    // that result's banner list. Only flagged/errored scans produce a step, so
    // a clean fold leaves every `ToolResult.guardrails` empty.
    if let Some(diff) = turn.transform_diff
        && let Some(steps) = diff.guardrail_steps.as_ref()
        && !steps.is_empty()
    {
        let mut remaining: Vec<&streamscope_core::proxy::content::GuardrailStepDiff> =
            steps.iter().collect();
        for event in events.iter_mut() {
            if let ConversationEvent::ToolResult {
                tool_call_id,
                guardrails,
                ..
            } = event
                && guardrails.is_empty()
            {
                let mut i = 0;
                while i < remaining.len() {
                    // A response PII step names the reply, not a result.
                    if remaining[i].tool_use_id == *tool_call_id && remaining[i].name != "guardrail:pii" {
                        guardrails.push(remaining.remove(i).clone());
                    } else {
                        i += 1;
                    }
                }
            }
        }
        // Response-phase PII findings (`guardrail:pii`) scan the model's own
        // reply, not a web tool-result, so they carry no `tool_use_id` to match
        // above — attach them to the assistant response message instead (the
        // first banner-bearing event of this turn's response): one per answer
        // a finding was in, the answer's other choices named by `target`.
        let pii: Vec<_> = remaining.extract_if(.., |g| g.name == "guardrail:pii").cloned().collect();
        if !pii.is_empty()
            && let Some(guardrails) = events.iter_mut().skip(response_events_start).find_map(|event| match event {
                ConversationEvent::Message { guardrails, .. } => Some(guardrails),
                _ => None,
            })
        {
            guardrails.extend(pii);
        }
        // Web-surface findings that didn't anchor to a persisted `ToolResult`
        // belong to a substitution dispatch (invisible on the client wire, so no
        // tool_result was persisted). They are intentionally NOT surfaced here —
        // the session builder threads the server-side `web_call` event and
        // attaches the shield there (where the fetch actually happened), matched
        // by `tool_use_id`, so they're not double-rendered.
    }

    // Replay substitution-loop intercepted calls as visible `ToolCall` events.
    // The model asked for these (e.g. `web_search`) but the gateway absorbed the
    // call and ran it server-side — it never landed in `response_tool_calls`, so
    // without this the model's request would be invisible. Each carries an
    // "intercepted by policy" banner; the matching server-side `web_call` (with
    // the guardrail shield) is threaded in right after by the session builder,
    // keyed on `tool_use_id`. Inserted at `response_events_start` so they sit
    // before the assistant's reply — chronologically: call → gateway runs it →
    // (withholds) → reply.
    if let Some(diff) = turn.transform_diff
        && let Some(calls) = diff.intercepted_tool_calls.as_ref()
        && !calls.is_empty()
    {
        let synthesized: Vec<ConversationEvent> = calls
            .iter()
            .map(|c| ConversationEvent::ToolCall {
                name: c.name.clone(),
                arguments: c.arguments.clone(),
                id: c.tool_use_id.clone(),
                turn: turn.turn_number,
                is_new: true,
                metadata: None,
                raw: None,
                risk_level: None,
                risk_description: None,
                blocked: None,
                intercepted: Some(Box::new(InterceptionInfo {
                    rule_id: c.rule_id.clone(),
                    rule_title: None,
                    replaced_name: c.replaced_name.clone(),
                    server_type: c.server_type.clone(),
                })),
                modifications: None,
            })
            .collect();
        let at = response_events_start.min(events.len());
        for (offset, ev) in synthesized.into_iter().enumerate() {
            events.insert(at + offset, ev);
        }
    }

    Ok(BuildEventsResult { events, params })
}

/// A tool call's arguments as the conversation shows them: what the model
/// emitted (`input_raw`, malformed JSON kept as its text) when recorded, else
/// the parsed `input`.
pub(crate) fn tool_call_arguments(input: &Value, input_raw: Option<&String>) -> Value {
    match input_raw {
        Some(raw) => serde_json::from_str::<Value>(raw).unwrap_or_else(|_| Value::String(raw.clone())),
        None => input.clone(),
    }
}

/// Which response-phase block record each of an answer's tool calls carries.
pub(crate) struct BlockAssignment {
    /// Records whose call the answer's row does not hold (it recorded only what
    /// was delivered): a call is rebuilt for each, after the stored ones.
    pub rebuilt: Vec<usize>,
    /// Per call — the stored ones in order, then the rebuilt ones — the record
    /// it carries.
    pub of_call: Vec<Option<usize>>,
}

/// Assign an answer's response-phase block records to its calls: `kept` is
/// each stored call's `(id, name, arguments)`, in order, its arguments as the
/// conversation shows them (`tool_call_arguments`).
///
/// A record with a place (`call_index`, set for a whole answer, whose row
/// records every call the model made, the ones policy removed included) names
/// the stored call at that place. A record without one (a streamed answer,
/// whose row records only what was delivered) names a stored call by its id —
/// an entry not applied stripped nothing, so one with no id names a call of its
/// name — or else had its call stripped: a call is rebuilt for it. Any record
/// still unassigned then matches by `tool_use_id` (unique per call), and a
/// record with no id by name (its arguments first): each record is consumed
/// once, so same-tool-twice answers distribute them across both calls.
///
/// **One rule for every reader**: the conversation view pins blocked calls with
/// it, and the tool inventory counts a call policy stopped from it, so the two
/// can never name different calls.
pub(crate) fn assign_response_blocks(
    kept: &[(&str, &str, Value)],
    blocks: &[streamscope_core::proxy::content::BlockedToolInfo],
) -> BlockAssignment {
    let mut of_call: Vec<Option<usize>> = vec![None; kept.len()];
    let mut rebuilt = Vec::new();
    for (at, info) in blocks.iter().enumerate() {
        if let Some(n) = info.call_index.map(|n| n as usize)
            && kept
                .get(n)
                .is_some_and(|(id, name, _)| *name == info.name && info.tool_use_id.as_deref().is_none_or(|own| own == *id))
            && let Some(pin) = of_call.get_mut(n)
            && pin.is_none()
        {
            *pin = Some(at);
            continue;
        }
        let already_present = info.tool_use_id.as_deref().is_some_and(|id| kept.iter().any(|(kept_id, ..)| *kept_id == id));
        let kept_by_name =
            info.not_applied && info.tool_use_id.is_none() && kept.iter().any(|(_, name, _)| *name == info.name);
        if !already_present && !kept_by_name {
            rebuilt.push(at);
            of_call.push(Some(at));
        }
    }
    let pinned: std::collections::HashSet<usize> = of_call.iter().flatten().copied().collect();
    let mut remaining: Vec<usize> = (0..blocks.len()).filter(|at| !pinned.contains(at)).collect();
    // Exact matches first, across every call: where a call policy refused
    // stays in the answer, a sibling of the same name comes before it as well
    // as after.
    for exact in [true, false] {
        for (call, (id, name, arguments)) in kept.iter().enumerate() {
            if of_call[call].is_some() {
                continue;
            }
            // Name fallback only when the record has no id at all — a record
            // with a non-matching id was meant for a different call.
            let found = remaining.iter().position(|at| {
                let b = &blocks[*at];
                match b.tool_use_id.as_deref() {
                    Some(own) => exact && own == *id,
                    None => b.name == *name && (!exact || b.arguments.as_ref() == Some(arguments)),
                }
            });
            if let Some(found) = found {
                of_call[call] = Some(remaining.remove(found));
            }
        }
    }
    BlockAssignment { rebuilt, of_call }
}

/// The response-phase block record each stored call of an answer carries, by
/// [`assign_response_blocks`]: one entry per `ToolUse` of `blocks` (the
/// answer's stored calls, decoded), in order. The tool inventory and per-rule
/// activity read an answer's calls through it, so a call policy stopped is the
/// same call for both and for the conversation view.
pub(crate) fn stored_call_records(
    blocks: &[streamscope_core::api::domain_request::DomainContentBlock],
    records: &[streamscope_core::proxy::content::BlockedToolInfo],
) -> Vec<Option<usize>> {
    let kept: Vec<(&str, &str, Value)> = blocks
        .iter()
        .filter_map(|b| match b {
            streamscope_core::api::domain_request::DomainContentBlock::ToolUse { id, name, input, input_raw, .. } => {
                Some((id.as_str(), name.as_str(), tool_call_arguments(input, input_raw.as_ref())))
            }
            _ => None,
        })
        .collect();
    let mut of_call = assign_response_blocks(&kept, records).of_call;
    // The rebuilt calls are records whose call the row does not hold: no stored
    // call carries them.
    of_call.truncate(kept.len());
    of_call
}

/// Rebuild the `{role:"assistant", content|tool_calls|thinking}` raw shape
/// from the stored response columns so the RAW toggle shows exactly what
/// was persisted.
fn synthesize_assistant_raw(turn: &TurnRow<'_>) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("role".into(), Value::String("assistant".into()));
    if let Some(content) = turn.response_content {
        obj.insert("content".into(), Value::String(content.to_string()));
    }
    if let Some(tcs) = turn.response_tool_calls {
        obj.insert("tool_calls".into(), tcs.clone());
    }
    if let Some(t) = turn.thinking.filter(|s| !s.is_empty()) {
        obj.insert("thinking".into(), Value::String(t.to_string()));
    }
    Value::Object(obj)
}

/// Which piece of a message's scanned text (its text blocks joined, a newline
/// between two) each of its bubbles shows, in characters: a bubble is made of
/// one or more pieces of prose, a newline between two, with the framework
/// blocks left out.
#[derive(Default)]
struct ProsePieces {
    /// Of the text blocks walked so far, the separators after them included.
    scanned: usize,
    /// One per bubble with prose, in order.
    bubbles: Vec<Vec<ProsePiece>>,
}

struct ProsePiece {
    /// Where it starts in the scanned text, and in its bubble.
    scanned: usize,
    shown: usize,
    len: usize,
}

impl ProsePieces {
    /// `step`, found in a user's message, once for each of its `events` that
    /// holds a place of it, with those places as that event's. `None` when the
    /// step names no place here: the finding is about the message as a whole.
    fn places(
        &self,
        step: &streamscope_core::proxy::content::GuardrailStepDiff,
        events: &[ConversationEvent],
    ) -> Option<Vec<(usize, streamscope_core::proxy::content::GuardrailStepDiff)>> {
        use streamscope_core::proxy::content::{FoundAt, FoundSpan};
        let found = step.found_at.as_ref()?;
        // The scanned text has no separator after its last block.
        if self.scanned != found.of + 1 {
            return None;
        }
        let shown = events.iter().enumerate().filter_map(|(at, event)| match event {
            ConversationEvent::Message { role, content, .. } if role == "user" && !content.is_empty() => {
                Some((at, content.chars().count()))
            }
            _ => None,
        });
        let mut placed = Vec::new();
        for (pieces, (at, of)) in self.bubbles.iter().zip(shown) {
            let spans: Vec<FoundSpan> = found
                .spans
                .iter()
                .filter_map(|s| {
                    // A finding across two pieces is shown where it starts.
                    let piece = pieces.iter().find(|p| (p.scanned..p.scanned + p.len).contains(&s.start))?;
                    let start = s.start - piece.scanned + piece.shown;
                    let end = (start + s.end.saturating_sub(s.start)).min(piece.shown + piece.len);
                    Some(FoundSpan { start, end, entity: s.entity.clone() })
                })
                .collect();
            if !spans.is_empty() {
                placed.push((at, FoundAt { of, spans }));
            }
        }
        // Several bubbles: each is told what is in it, and the last one also what
        // no bubble shows a place of (the places a step keeps are bounded).
        let split = placed.len() > 1;
        let located: std::collections::HashSet<String> =
            placed.iter().flat_map(|(_, f)| f.spans.iter().map(|s| s.entity.clone())).collect();
        let last = placed.len().saturating_sub(1);
        let placed: Vec<_> = placed
            .into_iter()
            .enumerate()
            .map(|(i, (at, found_at))| {
                let here = |e: &String| found_at.spans.iter().any(|s| s.entity == *e) || (i == last && !located.contains(e));
                let entities = if split {
                    step.entities.as_ref().map(|all| {
                        all.iter().filter(|e| here(e)).cloned().collect()
                    })
                } else {
                    step.entities.clone()
                };
                (at, streamscope_core::proxy::content::GuardrailStepDiff { entities, found_at: Some(found_at), ..step.clone() })
            })
            .collect();
        (!placed.is_empty()).then_some(placed)
    }
}

/// Render a `DomainMessage` as one or more `ConversationEvent`s. One domain
/// message can produce multiple events when it mixes text, tool calls, and
/// media blocks. The caller passes `is_new` — `true` for current-turn
/// assistant content, `turn.dedup_filtered` for history messages.
/// `is_from_history` marks assistant content that came from the client's
/// request history (vs. proxy-captured response); see
/// `ConversationEvent::Message::is_from_history`.
#[expect(clippy::too_many_arguments)]
fn append_message_events(
    events: &mut Vec<ConversationEvent>,
    msg: &DomainMessage,
    turn: &TurnRow<'_>,
    raw: Option<Value>,
    attach_metadata: bool,
    is_new: bool,
    is_from_history: bool,
    prose: &mut ProsePieces,
) {
    let role_str = match &msg.role {
        DomainRole::User => "user",
        DomainRole::Assistant => "assistant",
        DomainRole::System { .. } => "system",
        DomainRole::Tool { .. } => "tool",
    };

    // A `DomainRole::Tool` message IS a tool result — emit `ToolResult` keyed
    // on the role's `tool_call_id` so the admin's invocation feed can pair
    // the preceding `ToolCall` with its response. Every inbound protocol
    // (OpenAI Chat Completions, OpenAI Responses, Anthropic tool_result,
    // Gemini functionResponse) lands here with the payload's text in `Text`
    // blocks and the id on the role, so matching by role is the
    // protocol-neutral place to do this. The result's other blocks (an image,
    // a document) follow it as the events the loop below emits for them.
    let tool_result = matches!(msg.role, DomainRole::Tool { .. });
    let mut raw = raw;
    if let DomainRole::Tool { tool_call_id, is_error, .. } = &msg.role {
        // Its text blocks joined, as the walks send a text-only result.
        let content_text: String = msg
            .content
            .iter()
            .filter_map(|b| match b {
                DomainContentBlock::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        events.push(ConversationEvent::ToolResult {
            tool_call_id: tool_call_id.clone(),
            is_error: is_error.or_else(|| gemini_error(turn.protocol, &content_text)),
            content: content_text,
            turn: turn.turn_number,
            is_new,
            raw: raw.take(),
            redacted: None,
            guardrails: Vec::new(),
        });
    }

    let mut text_buf = String::new();
    // The sources the text in `text_buf` cites, flushed with it.
    let mut cite_buf: Vec<super::Citation> = Vec::new();
    let mut thinking_buf = String::new();
    // Raw is attached to the FIRST emitted event for this message so the UI
    // can toggle RAW view at the message granularity without duplication.
    let mut raw_slot = raw;
    // A tool message's events carry no turn metadata (its media render only).
    let mut meta_slot = if attach_metadata && !tool_result { turn.metadata.clone() } else { None };

    for block in &msg.content {
        // A computer call's screenshot is the image the client sent, in its
        // place among the message's events, the item itself in the raw view.
        let screenshot = match block {
            DomainContentBlock::Unknown { value } => computer_screenshot_block(value),
            _ => None,
        };
        if screenshot.is_some() {
            flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
            if let (true, DomainContentBlock::Unknown { value }) = (turn.include_raw, block) {
                events.push(ConversationEvent::Message {
                    citations: Vec::new(),
                    role: role_str.to_string(),
                    content: String::new(),
                    client_text: None,
                    thinking: None,
                    turn: turn.turn_number,
                    is_new,
                    is_from_history,
                    metadata: meta_slot.take(),
                    raw: Some(value.clone()),
                    guardrails: Vec::new(),
                });
            }
        }
        let role_str = if screenshot.is_some() { "user" } else { role_str };
        let block = screenshot.as_ref().unwrap_or(block);
        // A tool result's text is its `ToolResult`, and a block of a type the
        // parser did not model is in that event's raw.
        if tool_result && matches!(block, DomainContentBlock::Text { .. } | DomainContentBlock::Unknown { .. }) {
            continue;
        }
        match block {
            DomainContentBlock::Text { text, citations, .. } => {
                // Split inline framework-injected blocks (`<system-reminder>`
                // etc.) out of the prose so the UI can render them as
                // collapsed cards instead of polluting the message bubble.
                // Prose segments feed the text buffer as before; volatile
                // segments cause an immediate flush + dedicated event.
                // A tool message's text is its `ToolResult` (above), so
                // `role_str` is user/assistant/system.
                // The text's sources go with its first prose, into the bubble
                // that flushes it — never before a framework block it opens on.
                let mut cited = Some(citations);
                let block_start = prose.scanned;
                prose.scanned += text.chars().count() + 1;
                // A whole text the client wrote is a message of its own.
                if role_str == "user" && let Some(label) = client_text_label(text) {
                    flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
                    if label == VolatileLabel::CompactionRequest {
                        events.push(ConversationEvent::Compaction {
                            turn: turn.turn_number,
                            messages_before: None,
                            messages_after: None,
                            summary: None,
                            requested: true,
                        });
                    }
                    prose.bubbles.push(vec![ProsePiece { scanned: block_start, shown: 0, len: text.chars().count() }]);
                    text_buf.push_str(text);
                    cite_buf.extend(citations.iter().filter_map(super::Citation::from_wire));
                    flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
                    if let Some(ConversationEvent::Message { client_text, .. }) = events.last_mut() {
                        *client_text = Some(label);
                    }
                    continue;
                }
                let (mut walked, mut chars) = (0, block_start);
                for (at, seg) in split_volatile_blocks_at(text) {
                    chars += text[walked..at].chars().count();
                    walked = at;
                    match seg {
                        VolatileSegment::Prose(s) => {
                            // A block begins a line, so the prose before one
                            // may be only its line breaks: no bubble for that.
                            if s.trim().is_empty() {
                                continue;
                            }
                            if text_buf.is_empty() {
                                prose.bubbles.push(Vec::new());
                            } else {
                                text_buf.push('\n');
                            }
                            if let Some(bubble) = prose.bubbles.last_mut() {
                                bubble.push(ProsePiece {
                                    scanned: chars,
                                    shown: bubble.last().map_or(0, |p: &ProsePiece| p.shown + p.len + 1),
                                    len: s.chars().count(),
                                });
                            }
                            text_buf.push_str(&s);
                            if let Some(c) = cited.take() {
                                cite_buf.extend(c.iter().filter_map(super::Citation::from_wire));
                            }
                        }
                        VolatileSegment::Volatile { label, raw: block_raw } => {
                            // Flush any pending prose before the reminder so
                            // the event order mirrors the original byte order
                            // inside the text block.
                            flush_text(
                                events,
                                role_str,
                                &mut text_buf,
                                &mut thinking_buf,
                                &mut cite_buf,
                                turn,
                                &mut raw_slot,
                                &mut meta_slot,
                                is_new,
                                is_from_history,
                            );
                            events.push(ConversationEvent::FrameworkReminder {
                                role: role_str.to_string(),
                                label,
                                content: block_raw,
                                turn: turn.turn_number,
                                is_new,
                                raw: raw_slot.take(),
                            });
                        }
                    }
                }
                // A text with no prose still shows what it cites.
                if let Some(c) = cited {
                    cite_buf.extend(c.iter().filter_map(super::Citation::from_wire));
                }
            }
            DomainContentBlock::Thinking { thinking, .. } => {
                if !thinking_buf.is_empty() {
                    thinking_buf.push('\n');
                }
                thinking_buf.push_str(thinking);
            }
            DomainContentBlock::ToolUse {
                id,
                name,
                input,
                input_raw,
                ..
            } => {
                // Flush any pending text as a Message event first so tool_call
                // events sort after the prose that introduced them.
                flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
                let arguments = tool_call_arguments(input, input_raw.as_ref());
                events.push(ConversationEvent::ToolCall {
                    name: name.clone(),
                    arguments,
                    id: id.clone(),
                    turn: turn.turn_number,
                    is_new,
                    metadata: meta_slot.take(),
                    raw: raw_slot.take(),
                    risk_level: None,
                    risk_description: None,
                    blocked: None,
                    intercepted: None,
                    modifications: None,
                });
            }
            DomainContentBlock::ToolResult {
                tool_use_id,
                content,
                is_error,
            } => {
                flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
                let text = concat_text(content);
                events.push(ConversationEvent::ToolResult {
                    tool_call_id: tool_use_id.clone(),
                    content: text,
                    is_error: *is_error,
                    turn: turn.turn_number,
                    is_new,
                    raw: raw_slot.take(),
                    redacted: None,
                    guardrails: Vec::new(),
                });
            }
            DomainContentBlock::Image {
                data, media_type, detail, ..
            } => {
                let is_url = media_type == "image/url";
                let img_data = if is_url { None } else { Some(data.clone()) };
                let size_bytes = img_data.as_ref().map(|b64| b64.len() * 3 / 4);
                events.push(ConversationEvent::Media {
                    role: role_str.to_string(),
                    media_type: media_type.clone(),
                    content_type: "image".to_string(),
                    data: img_data,
                    url: if is_url { Some(data.clone()) } else { None },
                    title: None,
                    context: None,
                    detail: detail.clone(),
                    size_bytes,
                    turn: turn.turn_number,
                    is_new,
                    content_hash: None,
                    blob_type: None,
                    request_id: None,
                });
            }
            DomainContentBlock::Document {
                data,
                media_type,
                title,
                context,
                detail,
                ..
            } => {
                // "document/url" sentinel means `data` is actually the URL.
                let (doc_data, doc_url) = if media_type == "document/url" {
                    (None, Some(data.clone()))
                } else {
                    (Some(data.clone()), None)
                };
                // A text document carries its prose (decoded at the parser);
                // any other carries base64.
                let size_bytes = doc_data.as_ref().map(|d| {
                    if media_type.starts_with("text/") { d.len() } else { d.len() * 3 / 4 }
                });
                events.push(ConversationEvent::Media {
                    role: role_str.to_string(),
                    media_type: media_type.clone(),
                    content_type: "document".to_string(),
                    data: doc_data,
                    url: doc_url,
                    title: title.clone(),
                    context: context.clone(),
                    detail: detail.clone(),
                    size_bytes,
                    turn: turn.turn_number,
                    is_new,
                    content_hash: None,
                    blob_type: None,
                    request_id: None,
                });
            }
            DomainContentBlock::Audio { data, format, .. } => {
                let size_bytes = Some(data.len() * 3 / 4);
                events.push(ConversationEvent::Media {
                    role: role_str.to_string(),
                    media_type: streamscope_core::api::domain_request::audio_media_type(format),
                    content_type: "audio".to_string(),
                    data: Some(data.clone()),
                    url: None,
                    title: None,
                    context: None,
                    detail: None,
                    size_bytes,
                    turn: turn.turn_number,
                    is_new,
                    content_hash: None,
                    blob_type: None,
                    request_id: None,
                });
            }
            DomainContentBlock::Video { data, media_type, url, .. } => {
                events.push(ConversationEvent::Media {
                    role: role_str.to_string(),
                    media_type: if media_type.is_empty() { "application/octet-stream".to_string() } else { media_type.clone() },
                    content_type: "video".to_string(),
                    size_bytes: (!data.is_empty()).then(|| data.len() * 3 / 4),
                    data: (!data.is_empty()).then(|| data.clone()),
                    url: url.clone(),
                    title: None,
                    context: None,
                    detail: None,
                    turn: turn.turn_number,
                    is_new,
                    content_hash: None,
                    blob_type: None,
                    request_id: None,
                });
            }
            DomainContentBlock::File {
                file_id,
                url,
                media_type,
                filename,
                detail,
                ..
            } => {
                events.push(ConversationEvent::Media {
                    role: role_str.to_string(),
                    media_type: media_type.clone().unwrap_or_else(|| "application/octet-stream".into()),
                    content_type: "file".to_string(),
                    data: None,
                    url: url.clone().or_else(|| file_id.clone()),
                    title: filename.clone(),
                    context: None,
                    detail: detail.clone(),
                    size_bytes: None,
                    turn: turn.turn_number,
                    is_new,
                    content_hash: None,
                    blob_type: None,
                    request_id: None,
                });
            }
            DomainContentBlock::BlobRef {
                content_hash,
                media_type,
                size_bytes,
                blob_type,
                ..
            } => {
                let content_type = media_type_to_category(media_type);
                // The owning request is the caller's to name
                // (`CarriedMedia::stamp`): the turn's request when it carried
                // the blob itself, else none.
                events.push(ConversationEvent::Media {
                    role: role_str.to_string(),
                    media_type: media_type.clone(),
                    content_type,
                    data: None,
                    url: None,
                    title: None,
                    context: None,
                    detail: None,
                    size_bytes: size_bytes.map(|n| n as usize),
                    turn: turn.turn_number,
                    is_new,
                    content_hash: Some(content_hash.clone()),
                    blob_type: Some(blob_type.unwrap_or(BlobType::ChatImage)),
                    request_id: None,
                });
            }
            DomainContentBlock::Stripped {
                media_type,
                size_bytes,
                ..
            } => {
                let mt = media_type.clone().unwrap_or_else(|| "application/octet-stream".into());
                let content_type = media_type_to_category(&mt);
                events.push(ConversationEvent::Media {
                    role: role_str.to_string(),
                    media_type: mt,
                    content_type,
                    data: None,
                    url: None,
                    title: None,
                    context: None,
                    detail: None,
                    size_bytes: size_bytes.map(|n| n as usize),
                    turn: turn.turn_number,
                    is_new,
                    content_hash: None,
                    blob_type: None,
                    request_id: None,
                });
            }
            // A program the model ran (programmatic tool calling) reads as a
            // call of its code, its output as that call's result, and the
            // client's compaction trigger as the compaction it asks for.
            DomainContentBlock::Unknown { value } if let Some(item) = streamscope_core::api::domain_request::ProgramItem::of(value) => {
                use streamscope_core::api::domain_request::ProgramItem;
                flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
                match item {
                    ProgramItem::Program { call_id, code } => events.push(ConversationEvent::ToolCall {
                        name: "program".to_string(),
                        arguments: serde_json::json!({ "code": code }),
                        id: call_id.to_string(),
                        turn: turn.turn_number,
                        is_new,
                        metadata: meta_slot.take(),
                        raw: raw_slot.take(),
                        risk_level: None,
                        risk_description: None,
                        blocked: None,
                        intercepted: None,
                        modifications: None,
                    }),
                    ProgramItem::Output { call_id, result } => events.push(ConversationEvent::ToolResult {
                        tool_call_id: call_id.to_string(),
                        content: result.to_string(),
                        is_error: None,
                        turn: turn.turn_number,
                        is_new,
                        raw: raw_slot.take(),
                        redacted: None,
                        guardrails: Vec::new(),
                    }),
                    ProgramItem::CompactionTrigger => events.push(ConversationEvent::Compaction {
                        turn: turn.turn_number,
                        messages_before: None,
                        messages_after: None,
                        summary: None,
                        requested: true,
                    }),
                }
            }
            // A Responses built-in tool's output the client sends back reads as
            // a tool result, the inbound guardrail's finding on it included.
            DomainContentBlock::Unknown { value }
                if let Some(output) = streamscope_core::api::BuiltinOutput::of(value) =>
            {
                flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
                // Its text, or what the inbound guardrail read of it where that
                // is the whole item.
                let content = match &output.read {
                    streamscope_core::api::OutputRead::Text(text) if streamscope_core::api::BuiltinOutput::is_spec_form(value) => {
                        text.clone()
                    }
                    _ => output.screen_text(value).unwrap_or_default(),
                };
                events.push(ConversationEvent::ToolResult {
                    tool_call_id: output.call_id,
                    content,
                    is_error: streamscope_core::api::BuiltinOutput::failed(value),
                    turn: turn.turn_number,
                    is_new,
                    raw: raw_slot.take(),
                    redacted: None,
                    guardrails: Vec::new(),
                });
            }
            // A call the client ran, as the call it is ([`tool_call_item`]); a
            // shell call the server ran in a hosted container is no call of the
            // client's.
            DomainContentBlock::Unknown { value }
                if let Some((name, arguments, id)) = streamscope_core::api::domain::tool_call_item(value)
                    // A computer call's output is a screenshot, rendered as
                    // media where the raw is asked for: no result to pair.
                    .filter(|call| call.builtin.is_some_and(|b| b != streamscope_core::api::domain::ClientBuiltin::Computer))
                    .map(|call| (call.name.to_string(), call.arguments, call.call_id.unwrap_or_default().to_string())) =>
            {
                flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
                events.push(ConversationEvent::ToolCall {
                    name,
                    arguments: serde_json::from_str::<Value>(&arguments).unwrap_or(Value::String(arguments)),
                    id,
                    turn: turn.turn_number,
                    is_new,
                    metadata: meta_slot.take(),
                    raw: raw_slot.take(),
                    risk_level: None,
                    risk_description: None,
                    blocked: None,
                    intercepted: None,
                    modifications: None,
                });
            }
            DomainContentBlock::Unknown { value } => {
                // A part the client attached to its own message is shown as an
                // attachment, named but not played. A history item the assistant
                // side keeps (`redacted_thinking`, `reasoning`, ...) is no
                // attachment of anyone's.
                let attachment = matches!(msg.role, DomainRole::User);
                if turn.include_raw || attachment {
                    flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
                }
                // The raw view's stub: without raw, a blank message bubble with
                // no prose.
                if turn.include_raw {
                    events.push(ConversationEvent::Message {
                        citations: Vec::new(),
                        role: role_str.to_string(),
                        content: String::new(),
                        client_text: None,
                        thinking: None,
                        turn: turn.turn_number,
                        is_new,
                        is_from_history,
                        metadata: meta_slot.take(),
                        raw: Some(value.clone()),
                        guardrails: Vec::new(),
                    });
                }
                if attachment {
                    events.push(ConversationEvent::Media {
                        role: role_str.to_string(),
                        media_type: unknown_part_media_type(value).unwrap_or("application/octet-stream").to_string(),
                        content_type: "file".to_string(),
                        data: None,
                        url: None,
                        title: Some(unknown_part_kind(value).to_string()),
                        context: None,
                        detail: None,
                        size_bytes: None,
                        turn: turn.turn_number,
                        is_new,
                        content_hash: None,
                        blob_type: None,
                        request_id: None,
                    });
                }
            }
        }
    }

    flush_text(events, role_str, &mut text_buf, &mut thinking_buf, &mut cite_buf, turn, &mut raw_slot, &mut meta_slot, is_new, is_from_history);
    // Pure-media message with no text / tool_call / tool_result and no unknown:
    // meta_slot is still populated but has no event to attach to. Emit a tiny
    // Message stub carrying just the metadata so the UI can surface per-turn
    // stats that would otherwise be lost.
    if meta_slot.is_some() {
        events.push(ConversationEvent::Message {
            citations: Vec::new(),
            role: role_str.to_string(),
            content: String::new(),
            client_text: None,
            thinking: None,
            turn: turn.turn_number,
            is_new,
            is_from_history,
            metadata: meta_slot.take(),
            raw: raw_slot.take(),
            guardrails: Vec::new(),
        });
    }
}

#[expect(clippy::too_many_arguments)]
fn flush_text(
    events: &mut Vec<ConversationEvent>,
    role: &str,
    text_buf: &mut String,
    thinking_buf: &mut String,
    cite_buf: &mut Vec<super::Citation>,
    turn: &TurnRow<'_>,
    raw_slot: &mut Option<Value>,
    meta_slot: &mut Option<TurnMetadata>,
    is_new: bool,
    is_from_history: bool,
) {
    // A text that left no prose (all of it a framework block) still shows the
    // sources it cites.
    if text_buf.is_empty() && thinking_buf.is_empty() && cite_buf.is_empty() {
        return;
    }
    events.push(ConversationEvent::Message {
        citations: std::mem::take(cite_buf),
        role: role.to_string(),
        content: std::mem::take(text_buf),
        client_text: None,
        thinking: if thinking_buf.is_empty() {
            None
        } else {
            Some(std::mem::take(thinking_buf))
        },
        turn: turn.turn_number,
        is_new,
        is_from_history,
        metadata: meta_slot.take(),
        raw: raw_slot.take(),
        guardrails: Vec::new(),
    });
}

fn concat_text(blocks: &[DomainContentBlock]) -> String {
    blocks
        .iter()
        .filter_map(|b| match b {
            DomainContentBlock::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The media type an unmodelled part states, on itself or one level down (a
/// Chat `file`, a Gemini `inlineData`, an Anthropic `source`), as a field or as
/// the head of a data URL. Only a well-formed name counts: the client chose it.
fn unknown_part_media_type(value: &Value) -> Option<&str> {
    let nested = value.as_object().into_iter().flat_map(|part| part.values());
    std::iter::once(value)
        .chain(nested)
        .filter_map(Value::as_object)
        .find_map(|part| {
            ["media_type", "mime_type", "mimeType"]
                .iter()
                .find_map(|field| part.get(*field)?.as_str())
                .or_else(|| part.get("file_data")?.as_str()?.strip_prefix("data:")?.split([';', ',']).next())
        })
        .filter(|mt| mt.len() <= 127 && mt.contains('/') && mt.chars().all(|c| c.is_ascii_alphanumeric() || "+-._/".contains(c)))
}

fn media_type_to_category(mt: &str) -> String {
    // A media type is case-insensitive (one recorded before the audit's media
    // pass folded it may be in any case).
    let mt = mt.to_ascii_lowercase();
    if mt.starts_with("image/") {
        "image".into()
    } else if mt.starts_with("audio/") {
        "audio".into()
    } else if mt.starts_with("video/") {
        "video".into()
    } else {
        "document".into()
    }
}

/// `Some(true)` when a Gemini function response carries an `error` that says
/// something, the key its protocol reserves for a call that failed; it has no
/// word for one that did not.
fn gemini_error(protocol: ApiVersion, response: &str) -> Option<bool> {
    if protocol != ApiVersion::GoogleGemini {
        return None;
    }
    let response: serde_json::Map<String, Value> = serde_json::from_str(response).ok()?;
    let says_something = match response.get("error")? {
        Value::Null | Value::Bool(false) => false,
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
        Value::Bool(true) | Value::Number(_) => true,
    };
    says_something.then_some(true)
}

#[cfg(test)]
#[path = "build_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
mod block_assignment_tests {
    use super::assign_response_blocks;
    use serde_json::{Value, json};
    use streamscope_core::proxy::content::BlockedToolInfo;

    fn record(v: Value) -> BlockedToolInfo {
        let mut base = json!({"name": "bash", "title": "t", "description": "d", "rule_id": "R"});
        if let (Some(b), Some(o)) = (base.as_object_mut(), v.as_object()) {
            for (k, val) in o {
                b.insert(k.clone(), val.clone());
            }
        }
        serde_json::from_value(base).expect("a block record")
    }

    fn calls(v: &[(&'static str, &'static str, Value)]) -> Vec<(&'static str, &'static str, Value)> {
        v.to_vec()
    }

    #[test]
    fn a_calls_arguments_are_what_the_model_emitted_malformed_ones_kept_as_text() {
        let raw = "{c:rm".to_owned();
        assert_eq!(super::tool_call_arguments(&Value::Null, Some(&raw)), json!("{c:rm"));
        assert_eq!(super::tool_call_arguments(&Value::Null, Some(&r#"{"c":"ls"}"#.to_owned())), json!({"c": "ls"}));
        assert_eq!(super::tool_call_arguments(&json!({"c": "ls"}), None), json!({"c": "ls"}));
    }

    #[test]
    fn a_whole_answers_record_names_the_call_at_its_place() {
        let stored = calls(&[("a", "bash", json!({"c": "ls"})), ("b", "bash", json!({"c": "rm"}))]);
        let kept: Vec<(&str, &str, Value)> = stored.iter().map(|(i, n, a)| (*i, *n, a.clone())).collect();
        let got = assign_response_blocks(&kept, &[record(json!({"call_index": 1}))]);
        assert_eq!(got.of_call, vec![None, Some(0)]);
        assert!(got.rebuilt.is_empty());
    }

    #[test]
    fn a_streamed_answers_record_whose_call_was_stripped_is_rebuilt() {
        // The row holds only the delivered call; the stopped one has an id it does not hold.
        let stored = calls(&[("a", "bash", json!({"c": "ls"}))]);
        let kept: Vec<(&str, &str, Value)> = stored.iter().map(|(i, n, a)| (*i, *n, a.clone())).collect();
        let got = assign_response_blocks(&kept, &[record(json!({"tool_use_id": "b"}))]);
        assert_eq!(got.rebuilt, vec![0]);
        assert_eq!(got.of_call, vec![None, Some(0)], "the delivered call carries nothing");
    }

    #[test]
    fn a_record_with_an_id_names_only_that_call() {
        let stored = calls(&[("a", "bash", json!({})), ("b", "bash", json!({}))]);
        let kept: Vec<(&str, &str, Value)> = stored.iter().map(|(i, n, a)| (*i, *n, a.clone())).collect();
        let got = assign_response_blocks(&kept, &[record(json!({"tool_use_id": "b"}))]);
        assert_eq!(got.of_call, vec![None, Some(0)]);
    }

    #[test]
    fn a_not_applied_record_with_no_id_keeps_its_call_and_names_it_by_name_and_arguments() {
        let stored = calls(&[("a", "bash", json!({"c": "ls"})), ("b", "bash", json!({"c": "rm"}))]);
        let kept: Vec<(&str, &str, Value)> = stored.iter().map(|(i, n, a)| (*i, *n, a.clone())).collect();
        let got = assign_response_blocks(&kept, &[record(json!({"not_applied": true, "arguments": {"c": "rm"}}))]);
        assert!(got.rebuilt.is_empty(), "an entry not applied stripped nothing");
        assert_eq!(got.of_call, vec![None, Some(0)], "its arguments pick the call");
    }

    #[test]
    fn each_record_is_consumed_once_across_same_named_calls() {
        let stored = calls(&[("a", "bash", json!({})), ("b", "bash", json!({}))]);
        let kept: Vec<(&str, &str, Value)> = stored.iter().map(|(i, n, a)| (*i, *n, a.clone())).collect();
        let records = [record(json!({"not_applied": true})), record(json!({"not_applied": true}))];
        let got = assign_response_blocks(&kept, &records);
        assert_eq!(got.of_call, vec![Some(0), Some(1)]);
    }
}
