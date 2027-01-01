//! Response-side block buffering and policy enforcement.
//!
//! Accumulates complete content blocks (text, tool_use, thinking) from the SSE
//! stream, processes them through tool policy checks and response-phase
//! scripts, then emits the (possibly modified or suppressed) blocks to the client.

use std::sync::Arc;

use crate::api::domain::{CallArguments, DomainEvent};
use crate::api::sse::SseEvent;
use crate::proxy::content::TransformStepDiff;
use crate::scripting::response_context::ResponseBlockContext;
use crate::scripting::{ScriptEngine, ScriptFailMode, TransformProgram};

// ─── Types ───────────────────────────────────────────────────────────────────

/// Which block types to buffer (derived from active response transforms + tool risk rules).
#[derive(Debug, Default)]
pub struct BlockInterests {
    pub buffer_tool_blocks: bool,
    pub buffer_text_blocks: bool,
    pub buffer_thinking_blocks: bool,
}

impl BlockInterests {
    /// Returns true if ANY buffering is needed.
    pub fn is_active(&self) -> bool {
        self.buffer_tool_blocks || self.buffer_text_blocks || self.buffer_thinking_blocks
    }
}

/// Block type being accumulated.
#[derive(Debug, Clone, PartialEq)]
pub enum BlockType {
    Text,
    Thinking,
    ToolUse,
}

/// A buffered event: domain event paired with its raw SSE event (for passthrough replay).
pub struct BufferedEvent {
    /// `None` for an upstream frame that carries no domain meaning — an
    /// Anthropic `content_block_stop`, a Responses `response.created`. It is
    /// nothing to the audit or the state, and everything to a pass-through
    /// client, which needs it in the position the upstream sent it in.
    pub domain_event: Option<DomainEvent>,
    pub raw_sse: Option<SseEvent>,
}

impl BufferedEvent {
    /// A frame the gateway forwards but does not understand.
    pub fn passthrough(raw: SseEvent) -> Self {
        Self { domain_event: None, raw_sse: Some(raw) }
    }
}

/// Maximum buffered events per block — prevents memory exhaustion from adversarial model output.
/// Set very high (64K events ≈ megabytes of tool arguments) so real-world tool calls are never
/// truncated. Only triggers on pathological upstream output.
/// If exceeded AND blocking rules exist: the block is **dropped** (fail-closed, not fail-open).
/// This is the secure default — incomplete analysis with active block rules = block.
const MAX_BUFFERED_EVENTS: usize = 65_536;
/// What the client reads in place of a block a failing fail-closed script withheld. Fixed text: the
/// error itself (a traceback quoting the script and its values) goes only to the audit and the logs.
const SUPPRESSED_NOTICE: &str = "[Response block suppressed: a transform script failed in fail-closed mode]";

/// A block being accumulated from the SSE stream.
pub struct PendingBlock {
    pub block_type: BlockType,
    /// All buffered events for this block (for replay on allow).
    pub buffered: Vec<BufferedEvent>,
    // ── Accumulated content (built as events arrive) ──
    pub tool_call_id: Option<String>,
    pub tool_call_index: usize,
    pub tool_name: Option<String>,
    pub tool_arguments: String,
    pub text_content: String,
    pub thinking_content: String,
    /// Frames the upstream sent while this block was buffering that carry no
    /// domain event — the block's own `content_block_stop`, a Responses
    /// `output_text.done`. They belong after the block's content, so they wait
    /// with it and are emitted when it is.
    pub trailing: Vec<SseEvent>,
    /// Set on tool-use blocks whose `function_name` matched a request-phase
    /// substitution binding. When `Some`, the block is suppressed from the
    /// client renderer at flush time and pushed onto
    /// `BlockAccumulator.pending_intercepted` so the substitution agent
    /// loop can execute it through the bound handler.
    pub intercept_binding: Option<crate::proxy::content::InterceptBinding>,
    /// A thinking block whose own frames carried the upstream's signature over
    /// it (Anthropic `signature_delta`). Read off `trailing` when the block
    /// completes; see [`BlockRequestMeta::signed_thinking_reaches_client`].
    pub signed: bool,
    /// A custom (freeform) call — as its deltas' `form` says, never as its
    /// arguments look — and whether its arguments are closed: by its end, or
    /// by arriving whole.
    pub freeform: bool,
    pub freeform_closed: bool,
    /// A call to a Responses built-in tool the client runs — as its deltas'
    /// `form` says.
    pub builtin: Option<crate::api::domain::ClientBuiltin>,
}

/// A tool call captured for substitution dispatch. Built from a `PendingBlock`
/// whose `intercept_binding` matched. The substitution agent loop drains
/// these from `BlockAccumulator.pending_intercepted` after the upstream
/// stream completes, executes each via the bound `InterceptKind`, and feeds
/// the synthesised `ToolResult` back into the next upstream round.
#[derive(Debug, Clone)]
pub struct PendingInterceptedCall {
    pub binding: crate::proxy::content::InterceptBinding,
    /// Upstream-supplied id for the call. `None` for protocols that match
    /// tool calls positionally rather than by id (Gemini); the agent loop
    /// must fall back to `tool_call_index` for correlation in that case.
    pub tool_use_id: Option<String>,
    /// Wire tool name as emitted by the upstream (== `binding.replaced_name`
    /// for `Substitute`, or the original name for `InterceptOnly`).
    pub tool_name: String,
    /// Index assigned by the upstream for this tool call (per-protocol; the
    /// renderer uses it on the corresponding `ToolResult` if and when one is
    /// emitted).
    pub tool_call_index: usize,
    /// Concatenated `arguments_delta` payload as a JSON string. Caller
    /// parses this against the substituted tool's input schema.
    pub arguments_json: String,
    /// The `thoughtSignature` on the call's part (Gemini), which the
    /// continuation must send back with the call.
    pub thought_signature: Option<String>,
    /// Set by [`Self::police`] when a response-phase tool-call rule blocked
    /// the call: the rule's description. A blocked call is never run; the
    /// model's call is answered as refused (`WebError::PolicyBlocked`).
    pub blocked: Option<String>,
}

/// What the response-phase tool-call rules did to one intercepted call, for
/// the request's audit row (see [`PendingInterceptedCall::police`]).
#[derive(Debug, Default)]
pub struct InterceptPolicyRecord {
    /// The client's tool the call stands for.
    pub name: String,
    pub blocked: Option<crate::proxy::content::BlockedToolInfo>,
    pub modifications: Vec<crate::proxy::content::ToolArgModification>,
}

/// The tool the request withheld that a call by `name` is to, if any, itself or
/// through the client's own wrapper — the
/// one lookup every reader of a call makes before its own rules (see
/// [`BlockAccumulator::withheld_tools`]).
fn withheld_tool<'a>(
    withheld_tools: &'a [crate::proxy::content::BlockedToolInfo],
    name: &str,
    args: Option<&serde_json::Value>,
    app_id: Option<&str>,
) -> Option<&'a crate::proxy::content::BlockedToolInfo> {
    let wrapped = crate::config::tool_names::client_wrapped_name(name, args, app_id);
    withheld_tools.iter().find(|w| w.name == name || wrapped == Some(w.name.as_str()))
}

impl PendingInterceptedCall {
    /// The call as the next round gives it back to the upstream: under the name
    /// its tool is declared by there. `tool_name` may be the client's own name
    /// for it, one that no upstream takes.
    pub fn round_call(&self, id: String, input: serde_json::Value) -> crate::api::domain_request::RoundCall {
        crate::api::domain_request::RoundCall {
            id,
            name: self.binding.replaced_name.clone(),
            input,
            thought_signature: self.thought_signature.clone(),
        }
    }

    /// [`Self::police`] as the workspace's tool policy carries it out: enforcing,
    /// exactly that; observing, the call keeps the arguments the model sent and
    /// is never blocked, and the record says what enforcing would have done,
    /// marked not applied.
    #[expect(clippy::too_many_arguments)]
    pub fn police_as(
        &mut self,
        observe: bool,
        tool_rules: &[crate::config::tool_rules::Rule],
        field_profiles: &crate::config::tool_rules::FieldProfileSet,
        mcp_names: &crate::config::tool_names::McpToolNames,
        model: Option<&str>,
        app_id: Option<&str>,
        withheld_tools: &[crate::proxy::content::BlockedToolInfo],
    ) -> InterceptPolicyRecord {
        if !observe {
            return self.police(tool_rules, field_profiles, mcp_names, model, app_id, withheld_tools);
        }
        // Observing: the call runs as the model sent it; what the rules would
        // have done is decided on a copy and recorded as not applied.
        let mut record = self.clone().police(tool_rules, field_profiles, mcp_names, model, app_id, withheld_tools);
        if let Some(blocked) = &mut record.blocked {
            blocked.not_applied = true;
        }
        for m in &mut record.modifications {
            m.not_applied = true;
        }
        record
    }

    /// Decide this call by the response-phase tool-call rules before the
    /// gateway runs it, as every call the client receives is decided: under
    /// the name the model called, the substitute's (`binding.replaced_name`)
    /// and the client's tool it stands for (`binding.original_name`), then as
    /// the tool of the gateway's server that runs it
    /// (`InterceptKind::served_tool`, so a rule filtered on `builtin-web`
    /// reads it too), each
    /// reading the arguments as the one before left them — and, once one
    /// rewrote them, reading only the block rules, so a rule two names resolve
    /// to never rewrites twice and a rewrite never hides a block. A rewrite
    /// replaces `arguments_json`, which is what is run; a block sets
    /// `blocked`. Read on the arguments as healed, so a malformed call cannot
    /// slip past a rule on its arguments. A call under a name the request
    /// withheld (`withheld_tools`) is blocked first.
    pub fn police(
        &mut self,
        tool_rules: &[crate::config::tool_rules::Rule],
        field_profiles: &crate::config::tool_rules::FieldProfileSet,
        mcp_names: &crate::config::tool_names::McpToolNames,
        model: Option<&str>,
        app_id: Option<&str>,
        withheld_tools: &[crate::proxy::content::BlockedToolInfo],
    ) -> InterceptPolicyRecord {
        // The gateway runs this call itself, so its client is never there to ask.
        let tool_rules = &*crate::config::tool_rules::with_ask_as_block(tool_rules);
        let mut record = InterceptPolicyRecord { name: self.binding.original_name.clone(), ..Default::default() };
        let sent = self.arguments_json.clone();
        let mut readings: Vec<(String, Option<crate::config::tool_names::ToolName<'static>>)> = Vec::new();
        for name in [&self.tool_name, &self.binding.replaced_name, &self.binding.original_name] {
            if !name.is_empty() && !readings.iter().any(|(n, _)| n == name) {
                readings.push((name.clone(), None));
            }
        }
        // The last reading is the tool of the gateway's own server that runs
        // the call (`builtin-web`'s `web_search` / `web_fetch`), so the rules
        // filtered on that server decide it too. Last, so it only adds to what
        // the names decide: after their rewrite it reads only block rules.
        let (server, served) = self.binding.intercept.served_tool();
        readings.push((
            served.to_string(),
            Some(crate::config::tool_names::ToolName::served(served, server)),
        ));
        // Once a reading has rewritten the call, the later ones read only the
        // block rules: a rewrite they would take first must not hide a block.
        let block_rules = std::cell::OnceCell::new();
        for (name, served) in readings {
            let rules: &[crate::config::tool_rules::Rule] = if record.modifications.is_empty() {
                tool_rules
            } else {
                block_rules.get_or_init(|| {
                    tool_rules
                        .iter()
                        .filter(|r| r.action.kind() == crate::config::tool_rules::ActionKind::Block)
                        .cloned()
                        .collect::<Vec<_>>()
                })
            };
            let args: Option<serde_json::Value> = serde_json::from_str(&self.arguments_json).ok();
            let policy = match served {
                Some(resolved) => evaluate_resolved_tool_call_policy(
                    rules,
                    field_profiles,
                    model,
                    app_id,
                    &name,
                    crate::config::tool_names::CallReading {
                        tool: resolved,
                        arguments: args.as_ref().map(std::borrow::Cow::Borrowed),
                        through: 0,
                    },
                    &self.arguments_json,
                ),
                None => evaluate_response_tool_call_policy(
                    rules,
                    withheld_tools,
                    field_profiles,
                    mcp_names,
                    model,
                    app_id,
                    &name,
                    &self.arguments_json,
                    args.as_ref(),
                ),
            };
            match policy {
                ToolCallPolicy::Allow => {}
                ToolCallPolicy::Replace { new_args_str, modifications, .. } => {
                    self.arguments_json = new_args_str;
                    record.modifications.extend(modifications);
                }
                ToolCallPolicy::Block { rule_id, title, description } => {
                    // A rule without a title is named for the client's tool,
                    // never the reading's (an internal substitute's name).
                    let title = if title == format!("Response tool blocked: {name}") {
                        format!("Response tool blocked: {}", record.name)
                    } else {
                        title
                    };
                    // A blocked call runs nothing: it is kept, and recorded,
                    // as the model sent it — no rewrite applies to it.
                    self.arguments_json = sent;
                    record.modifications.clear();
                    self.blocked = Some(description.clone());
                    record.blocked = Some(crate::proxy::content::BlockedToolInfo {
                        not_applied: false,
                        name: record.name.clone(),
                        title,
                        description,
                        rule_id,
                        tool_use_id: self.tool_use_id.clone(),
                        call_index: None,
                        arguments: Some(
                            serde_json::from_str(&self.arguments_json)
                                .unwrap_or_else(|_| serde_json::Value::String(self.arguments_json.clone())),
                        ),
                    });
                    break;
                }
            }
        }
        record
    }
}

impl InterceptPolicyRecord {
    /// Record this outcome as a call the client receives is recorded: a
    /// block as a blocked response tool call, a rewrite as modified arguments.
    pub fn record_into(
        self,
        badges: &mut crate::audit::badge::BadgeBuilder,
        injection_blocks: &mut Vec<crate::proxy::content::InjectionBlock>,
        blocked_tools: &mut Vec<crate::proxy::content::BlockedToolInfo>,
        arg_modifications: &mut Vec<crate::proxy::content::ToolArgModification>,
    ) {
        // An observing policy's record: nothing was rewritten or removed.
        if self.modifications.iter().any(|m| m.not_applied) {
            badges.add(crate::audit::AuditBadge::ModifiedNotApplied);
            arg_modifications.extend(self.modifications);
        } else if !self.modifications.is_empty() {
            badges.add_modified();
            injection_blocks.push(crate::proxy::content::InjectionBlock {
                transform: "tool_policy".to_string(),
                scope: "tool_use".to_string(),
                field: "arguments".to_string(),
                action: "replace".to_string(),
                content: format!("{}: {} field(s) rewritten", self.name, self.modifications.len()),
            });
            arg_modifications.extend(self.modifications);
        }
        if let Some(info) = self.blocked.as_ref().filter(|b| b.not_applied) {
            badges.add_tool_block_not_applied(crate::audit::Phase::Response, self.name.clone());
            blocked_tools.push(info.clone());
        } else if let Some(info) = self.blocked {
            badges.add_tool_blocked(crate::audit::Phase::Response, self.name.clone());
            injection_blocks.push(crate::proxy::content::InjectionBlock {
                transform: "tool_policy".to_string(),
                scope: "tool_use".to_string(),
                field: "tool_call".to_string(),
                action: "remove".to_string(),
                content: self.name,
            });
            blocked_tools.push(info);
        }
    }
}

impl PendingBlock {
    fn new(block_type: BlockType, event: &DomainEvent, raw_sse: Option<SseEvent>) -> Self {
        let mut block = Self {
            block_type,
            buffered: Vec::new(),
            trailing: Vec::new(),
            tool_call_id: None,
            tool_call_index: 0,
            tool_name: None,
            tool_arguments: String::new(),
            text_content: String::new(),
            thinking_content: String::new(),
            intercept_binding: None,
            signed: false,
            freeform: false,
            freeform_closed: false,
            builtin: None,
        };
        block.accumulate(event, raw_sse);
        block
    }

    fn accumulate(&mut self, event: &DomainEvent, raw_sse: Option<SseEvent>) {
        match event {
            DomainEvent::ToolCallDelta {
                index,
                id,
                function_name,
                arguments_delta,
                form,
            } => {
                // `process` never hands a call whose freeform arguments are
                // closed more of them (`BlockAccumulator::after_the_end`):
                // appended, they would follow the closing `"}`.
                if form.is_freeform() {
                    self.freeform = true;
                }
                if *form == CallArguments::FreeformWhole {
                    self.freeform_closed = true;
                }
                if let CallArguments::ClientBuiltin(builtin) = form {
                    self.builtin = Some(*builtin);
                }
                // A call's index is the one its first delta names; a later
                // delta that names none (a lax server) does not move it.
                if self.buffered.is_empty() {
                    self.tool_call_index = *index;
                }
                // A repeated id or name is the same call's; one that differed
                // would have started a call of its own.
                if self.tool_call_id.is_none() {
                    self.tool_call_id.clone_from(id);
                }
                if self.tool_name.is_none() {
                    self.tool_name.clone_from(function_name);
                }
                self.tool_arguments.push_str(arguments_delta);
            }
            // A freeform call's end is the closing piece of its arguments; the
            // buffered event stays the end, which has no bytes on the wire.
            DomainEvent::FreeformCallEnd { .. } => {
                self.tool_arguments.push_str(crate::api::domain_request::FREEFORM_ARGS_CLOSE);
                self.freeform_closed = true;
            }
            DomainEvent::TextDelta(text) => {
                self.text_content.push_str(text);
            }
            DomainEvent::ReasoningDelta(text) => {
                self.thinking_content.push_str(text);
            }
            _ => {}
        }
        self.buffered.push(BufferedEvent {
            domain_event: Some(event.clone()),
            raw_sse,
        });
    }
}

/// A call the gateway wrote whole (a policy rewrite, a script), as the one
/// delta that replaces `block`'s: its arguments and their form. A freeform
/// call stays one — its arguments the domain's `{"input": <text>}` — so every
/// reader after this one reads it as the call it is — a built-in tool's call
/// too, under its item type.
fn whole_call(block: &PendingBlock, name: String, arguments: String) -> DomainEvent {
    let (name, arguments_delta, form) = if let Some(builtin) = block.builtin {
        (builtin.tool_name().to_string(), arguments, CallArguments::ClientBuiltin(builtin))
    } else if block.freeform {
        let text = crate::api::domain_request::freeform_whole_text(&arguments);
        (name, crate::api::domain_request::freeform_call_input(&text).to_string(), CallArguments::FreeformWhole)
    } else {
        (name, arguments, CallArguments::Json)
    };
    DomainEvent::ToolCallDelta {
        index: block.tool_call_index,
        id: block.tool_call_id.clone(),
        function_name: Some(name),
        arguments_delta,
        form,
    }
}

/// A call to a Responses built-in tool the gateway rewrote, as the frame a
/// pass-through Responses client is sent in its place: the upstream's own item
/// — as its done states it, else as it opened — with `arguments` as its
/// payload, stated done (the pass-through opens it for the client from this).
/// Every other field of the item is kept (a computer call's pending safety
/// checks, a shell call's environment), so the client runs the call it was owed
/// with only the payload changed. Nothing where `arguments` do not fit the
/// payload or the block holds no item: the caller then removes the call,
/// saying so.
fn builtin_call_frames(
    block: &PendingBlock,
    builtin: crate::api::domain::ClientBuiltin,
    arguments: &str,
) -> Option<SseEvent> {
    let item_frame = |kind: &str| {
        block
            .buffered
            .iter()
            .rev()
            .filter_map(|b| b.raw_sse.as_ref())
            .find(|raw| raw.event_type.as_deref() == Some(kind))
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw.data).ok())
    };
    let frame = item_frame("response.output_item.done").or_else(|| item_frame("response.output_item.added"))?;
    let mut item = frame.get("item").filter(|item| item.is_object()).cloned()?;
    let field = builtin.payload_field(&item);
    item[field] = crate::api::domain::ClientBuiltin::payload_for(field, arguments)?;
    builtin.keep_read_payload_only(&mut item);
    if item.get("status").and_then(serde_json::Value::as_str).is_none_or(|status| status == "in_progress") {
        item["status"] = serde_json::Value::from("completed");
    }
    let kind = "response.output_item.done";
    let mut data = serde_json::json!({"type": kind, "item": item});
    if let Some(output_index) = frame.get("output_index") {
        data["output_index"] = output_index.clone();
    }
    Some(SseEvent { event_type: Some(kind.to_string()), data: data.to_string(), id: None })
}

/// Tool policy decision for a completed block.
enum PolicyDecision {
    Allow,
    /// A response/tool_calls `replace` rule fired — the regex actually
    /// matched the args JSON and produced a rewrite. The block continues
    /// downstream (scripts, emitter) with the new args.
    Replace {
        tool_name: String,
        rule_id: String,
        rule_title: Option<String>,
        rule_description: Option<String>,
        new_args_string: String,
        modifications: Vec<crate::proxy::content::ToolArgModification>,
    },
    Block {
        tool_name: String,
        reason: Option<String>,
        rule_id: String,
        rule_title: Option<String>,
    },
}

/// Processing statistics for the accumulator (exposed for dashboard / audit).
#[derive(Debug, Default, Clone)]
pub struct BlockStats {
    /// Number of blocks that were buffered.
    pub blocks_buffered: u32,
    /// Number of tool blocks checked against policy.
    pub tool_blocks_checked: u32,
    /// Number of tool blocks blocked by policy.
    pub tool_blocks_blocked: u32,
    /// Number of text blocks processed.
    pub text_blocks_processed: u32,
    /// Number of thinking blocks processed.
    pub thinking_blocks_processed: u32,
    /// Number of response scripts applied.
    pub scripts_applied: u32,
}

/// Lightweight metadata from the request, needed to populate ResponseBlockContext.
#[derive(Debug, Clone)]
pub struct BlockRequestMeta {
    pub model: String,
    pub user_id: String,
    pub app_id: Option<String>,
    pub api_version: String,
    pub model_alias: Option<String>,
    /// See [`signed_thinking_reaches_client`].
    pub signed_thinking_reaches_client: bool,
}

impl BlockRequestMeta {
    /// The script context of `meta`'s answer from `upstream_model` on
    /// `upstream`: every response-phase script pass builds it here.
    pub fn for_answer(
        meta: &crate::proxy::RequestMeta,
        upstream_model: String,
        upstream: crate::api::sse::ApiVersion,
    ) -> Self {
        Self {
            model: upstream_model,
            user_id: meta.user_id.to_string(),
            app_id: meta.app_id.clone(),
            api_version: meta.api_version.as_str().to_string(),
            model_alias: Some(meta.model_requested.clone()),
            signed_thinking_reaches_client: signed_thinking_reaches_client(meta.api_version, upstream),
        }
    }
}

/// Whether the client receives the upstream's thinking signatures as sent: an
/// Anthropic client on an Anthropic upstream. A thinking block that carries one
/// must go back to the API unmodified or the next turn is refused, so a response
/// script's rewrite of it is recorded (`modified_not_applied`) and not applied.
/// The two settings that promise nothing unscreened reaches the client still
/// apply to it — a `closed`-mode script failure suppresses it, and the PII
/// guardrail in enforce mode masks it — at the cost of that next turn. On any
/// other leg the signature never reaches the client and a rewrite applies.
pub fn signed_thinking_reaches_client(
    client: crate::api::sse::ApiVersion,
    upstream: crate::api::sse::ApiVersion,
) -> bool {
    client == crate::api::sse::ApiVersion::AnthropicMessages
        && upstream == crate::api::sse::ApiVersion::AnthropicMessages
}

/// A call policy has already read, by the stream's number for it.
struct CheckedCall {
    index: usize,
    /// It reached the client (it was not removed or intercepted).
    delivered: bool,
    /// Some of its late arguments were withheld already.
    withheld: bool,
}

// ─── Tool-call boundaries ────────────────────────────────────────────────────

/// A streamed tool call as a reader knows it: the id and name it was given so
/// far (a lax server may send the name first and the id later, or neither).
#[derive(Clone, Copy)]
pub(crate) struct KnownCall<'a> {
    pub id: Option<&'a str>,
    pub name: Option<&'a str>,
}

/// Whether `raw` states a call's whole arguments — a Responses done event, of
/// the arguments or of the whole item. Only a Responses stream states them
/// again, and its pass-through restates every such statement to what the
/// client was given.
fn is_call_statement(raw: &SseEvent) -> bool {
    matches!(
        raw.event_type.as_deref(),
        Some(
            "response.function_call_arguments.done"
                | "response.custom_tool_call_input.done"
                | "response.mcp_call_arguments.done"
                | "response.output_item.done"
        )
    )
}

/// Whether `raw` is a Responses item's `output_item.done`.
fn is_item_done(raw: Option<&SseEvent>) -> bool {
    raw.is_some_and(|raw| raw.event_type.as_deref() == Some("response.output_item.done"))
}

/// The block or item an upstream frame addresses, as a client applies it: an
/// Anthropic content block by `index`, a Responses output item by
/// `output_index` and by id (`item_id`, or the item's own `id` where the frame
/// opens it).
#[derive(Clone, Debug, PartialEq)]
struct WireAddress {
    index: Option<u64>,
    item_id: Option<String>,
}

impl WireAddress {
    fn of(raw: &SseEvent) -> Self {
        let v: serde_json::Value = serde_json::from_str(&raw.data).unwrap_or_default();
        Self {
            index: v.get("index").or_else(|| v.get("output_index")).and_then(serde_json::Value::as_u64),
            item_id: v
                .get("item_id")
                .or_else(|| v.get("item").and_then(|item| item.get("id")))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
        }
    }

    /// Whether `at` addresses the block or item this address names: every
    /// part of it that `at` states agrees, and it states one.
    fn names(&self, at: &Self) -> bool {
        fn agrees<T: PartialEq>(mine: &Option<T>, theirs: &Option<T>) -> bool {
            theirs.is_none() || mine == theirs
        }
        (at.index.is_some() || at.item_id.is_some()) && agrees(&self.index, &at.index) && agrees(&self.item_id, &at.item_id)
    }
}

/// Where a streamed tool-call delta belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallDelta {
    /// It opens a new call.
    Starts,
    /// It continues the call open at its index.
    ContinuesAtIndex,
    /// It names no call, at an index no call has claimed, from an upstream
    /// that may number a call's later deltas by position (Chat): the call
    /// opened last continues. One that sends a new call's arguments before its
    /// name (out of spec) has them read as the previous call's — the one
    /// reading of those bytes every reader shares.
    ContinuesLast,
    /// The late bytes of a call already closed (read by policy, or closed by
    /// the content after it) — or of a call that never started.
    Late,
}

/// What a reader of a tool-call stream knows when a delta arrives.
pub(crate) struct CallsSeen<'a> {
    /// The upstream sends each call in one event (Gemini), so every call
    /// event is a new call, id or not, at any index.
    pub calls_arrive_whole: bool,
    /// The upstream may number a call's later deltas by position rather than
    /// by the call's index (Chat). Any other upstream numbers every block, so
    /// arguments at an index no call carries (an Anthropic server tool's
    /// input) never join an open call.
    pub lax_indexes: bool,
    /// The reader's open call at the delta's index.
    pub open_at_index: Option<KnownCall<'a>>,
    /// The latest call the reader closed at that index.
    pub closed_at_index: Option<KnownCall<'a>>,
    /// A closed call carries the delta's id.
    pub closed_carries_id: bool,
    /// The reader has a call open (at any index).
    pub any_open: bool,
}

/// The ONE rule deciding where a streamed tool call ends and the next begins,
/// asked by ONE reader: the stream parser's [`CallNumbering`], which gives
/// every call its own number. Every other reader — the audit, response policy
/// (the accumulator), every client's builder — keys calls by that number and
/// decides nothing about boundaries, so the calls policy approved are the
/// calls the client receives. A reader re-deriving any part of this is the
/// drift it exists to prevent.
///
/// `delta` is what the delta names. A delta names ANOTHER call only where
/// both sides name one and they differ: a server may repeat the id or the name
/// on every delta, or send the name first and the id later.
pub(crate) fn call_delta(delta: KnownCall<'_>, seen: CallsSeen<'_>) -> CallDelta {
    let KnownCall { id, name } = delta;
    let CallsSeen { calls_arrive_whole, lax_indexes, open_at_index, closed_at_index, closed_carries_id, any_open } =
        seen;
    if calls_arrive_whole {
        return CallDelta::Starts;
    }
    // A call restated by the id of one already closed is that call's late
    // bytes: a second call under the same id would have the client run it
    // twice.
    if id.is_some() && closed_carries_id {
        return CallDelta::Late;
    }
    let names_another = |call: KnownCall<'_>| {
        let differs = |delta: Option<&str>, known: Option<&str>| {
            matches!((delta, known), (Some(d), Some(k)) if d != k)
        };
        differs(id, call.id) || differs(name, call.name)
    };
    if let Some(open) = open_at_index {
        return if names_another(open) { CallDelta::Starts } else { CallDelta::ContinuesAtIndex };
    }
    // An index a closed call claimed: a new call only under a new id or name
    // (Responses numbers every call 0, and so does a lax server sending neither
    // index nor id); otherwise it is that call's late bytes.
    if let Some(closed) = closed_at_index {
        return if names_another(closed) { CallDelta::Starts } else { CallDelta::Late };
    }
    if id.is_some() || name.is_some() {
        CallDelta::Starts
    } else if any_open && lax_indexes {
        CallDelta::ContinuesLast
    } else {
        CallDelta::Late
    }
}

/// The calls of one upstream response, numbered the reader's own way — 0, 1,
/// 2 … in the order they open — with where each delta belongs decided by
/// [`call_delta`]. An upstream's index is not a call's identity: a Responses
/// upstream numbers every call 0, a Gemini chunk numbers its own parts from
/// 0, and a lax Chat server numbers a call's later deltas by position. Every
/// reader that keeps calls apart (a translated client's builder, the audit)
/// numbers them through this, so they number them alike.
pub(crate) struct CallNumbering {
    calls_arrive_whole: bool,
    lax_indexes: bool,
    calls: Vec<NumberedCall>,
}

struct NumberedCall {
    upstream_index: usize,
    id: Option<String>,
    name: Option<String>,
    open: bool,
    /// A call of an earlier upstream response: it keeps its number, and no
    /// delta is placed against it.
    retired: bool,
}

/// Where a streamed tool-call delta belongs, by the reader's own number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallSlot {
    /// It opens call `n`.
    Starts(usize),
    /// It continues call `n`.
    Continues(usize),
    /// Late bytes of call `n`, already closed — or of no call at all.
    Late(Option<usize>),
}

impl CallNumbering {
    /// Numbering for a stream from `upstream`.
    pub(crate) fn for_upstream(upstream: crate::api::sse::ApiVersion) -> Self {
        use crate::api::sse::ApiVersion;
        Self {
            calls_arrive_whole: upstream == ApiVersion::GoogleGemini,
            lax_indexes: upstream == ApiVersion::ChatCompletions,
            calls: Vec::new(),
        }
    }

    /// Place a delta naming `id` / `name` at the upstream's `index`.
    pub(crate) fn place(&mut self, index: usize, id: Option<&str>, name: Option<&str>) -> CallSlot {
        fn known(c: &NumberedCall) -> KnownCall<'_> {
            KnownCall { id: c.id.as_deref(), name: c.name.as_deref() }
        }
        // A delta restating the id of a call this response already has is that
        // call's, whatever index it carries — never a second call under it.
        if let Some(id) = id
            && let Some(n) = self.calls.iter().rposition(|c| !c.retired && c.id.as_deref() == Some(id))
            && self.calls[n].upstream_index != index
        {
            return if self.calls[n].open { CallSlot::Continues(n) } else { CallSlot::Late(Some(n)) };
        }
        let open_at = self.open_at(index);
        let closed_at = self.calls.iter().rposition(|c| !c.retired && !c.open && c.upstream_index == index);
        let closed_with_id = id.and_then(|id| {
            self.calls.iter().rposition(|c| !c.retired && !c.open && c.id.as_deref() == Some(id))
        });
        let role = call_delta(
            KnownCall { id, name },
            CallsSeen {
                calls_arrive_whole: self.calls_arrive_whole,
                lax_indexes: self.lax_indexes,
                open_at_index: open_at.map(|i| known(&self.calls[i])),
                closed_at_index: closed_at.map(|i| known(&self.calls[i])),
                closed_carries_id: closed_with_id.is_some(),
                any_open: self.calls.iter().any(|c| !c.retired && c.open),
            },
        );
        let continues = |calls: &mut Vec<NumberedCall>, n: usize| {
            let call = &mut calls[n];
            if call.id.is_none() {
                call.id = id.map(str::to_string);
            }
            if call.name.is_none() {
                call.name = name.map(str::to_string);
            }
            CallSlot::Continues(n)
        };
        match role {
            CallDelta::Starts => {
                if let Some(i) = open_at {
                    self.calls[i].open = false;
                }
                self.calls.push(NumberedCall {
                    upstream_index: index,
                    id: id.map(str::to_string),
                    name: name.map(str::to_string),
                    open: true,
                    retired: false,
                });
                CallSlot::Starts(self.calls.len() - 1)
            }
            CallDelta::ContinuesAtIndex => match open_at {
                Some(n) => continues(&mut self.calls, n),
                None => CallSlot::Late(None),
            },
            CallDelta::ContinuesLast => match self.calls.iter().rposition(|c| !c.retired && c.open) {
                Some(n) => continues(&mut self.calls, n),
                None => CallSlot::Late(None),
            },
            CallDelta::Late => CallSlot::Late(closed_with_id.or(closed_at)),
        }
    }

    /// The call open at the upstream's `index` — where a freeform call's end
    /// belongs.
    pub(crate) fn open_at(&self, index: usize) -> Option<usize> {
        self.calls.iter().rposition(|c| !c.retired && c.open && c.upstream_index == index)
    }

    /// The upstream response is over: its calls keep their numbers, and the
    /// next response's calls are placed afresh (an agent-loop round numbers
    /// its calls from 0 again).
    pub(crate) fn finish_response(&mut self) {
        for call in &mut self.calls {
            call.open = false;
            call.retired = true;
        }
    }

}

// ─── BlockAccumulator ────────────────────────────────────────────────────────

/// Accumulates DomainEvents into complete blocks at content boundaries.
/// Sits between SSE parsing and EventEmitter in the streaming pipeline.
pub struct BlockAccumulator {
    /// Active block being buffered (None = no active block).
    active: Option<PendingBlock>,
    /// The upstream streams every tool call whole, in one frame (Gemini: a
    /// `functionCall` part is the complete call; its arguments stream in
    /// pieces only when the request opts in with `streamFunctionCallArguments`,
    /// which the gateway's request type does not carry — locked by
    /// `a_gemini_request_never_asks_for_streamed_call_arguments`). A call
    /// policy rewrites is then written back into that frame
    /// (`rewritten_call_frame`), keeping what the frame carries beside it.
    calls_arrive_whole: bool,
    /// The calls of the current upstream response that policy has already
    /// read (or gave up on), by the stream's number for them. Cleared at each
    /// response's finish, which retires its calls.
    checked_calls: Vec<CheckedCall>,
    /// Each server tool's call, by number: the wire address of the frame that
    /// opened it (see [`WireAddress`]).
    server_tools: std::collections::HashMap<usize, WireAddress>,
    /// Usage reports, and pieces of the model's refusal, that arrived while a
    /// block was held, released right behind it.
    held_usage: Vec<BufferedEvent>,
    /// Which block types to buffer.
    interests: BlockInterests,
    /// Tool risk rules for argument-based policy checks.
    tool_rules: Vec<crate::config::tool_rules::Rule>,
    /// Per-(tool, field) normaliser registry. Resolved snapshot from
    /// `TenantConfig.tool_field_profiles`. Drives `arg.<field>` canonicalisation
    /// before rule matching so spacing / encoding tricks don't bypass rules.
    tool_field_profiles: Arc<crate::config::tool_rules::FieldProfileSet>,
    /// The tenant's virtual servers, for reading the MCP server of a called
    /// tool exactly as the request side reads a declared one
    /// ([`crate::config::tool_names::resolve_tool_name`]).
    mcp_tool_names: Arc<crate::config::tool_names::McpToolNames>,
    /// Response-phase transform programs.
    response_programs: Vec<TransformProgram>,
    /// Script engine for executing response-phase scripts.
    script_engine: Option<Arc<ScriptEngine>>,
    /// Request metadata for building ResponseBlockContext.
    request_meta: Option<BlockRequestMeta>,
    /// Whether to capture before/after diffs for response scripts.
    capture_diffs: bool,
    /// How to react when a response-phase script errors.
    fail_mode: ScriptFailMode,
    /// What the response's scripts may still do, over all its blocks (see [`streamscope_sandbox::Budget`]).
    script_budget: streamscope_sandbox::Budget,
    /// Processing statistics.
    pub stats: BlockStats,
    /// Audit badges accumulated by policy enforcement and script errors.
    pub badges: crate::audit::BadgeBuilder,
    /// Per-program outcomes for the response chain (drained into
    /// `transform_diff.response_transform_programs`).
    pub program_outcomes: Vec<crate::proxy::content::TransformProgramRef>,
    /// Per-script diffs (when capture_diffs is enabled).
    pub step_diffs: Vec<TransformStepDiff>,
    /// Original content of blocks that were modified by response scripts.
    pub original_text_blocks: Vec<String>,
    /// Original tool calls blocked by response-side policy.
    pub blocked_tool_infos: Vec<crate::proxy::content::BlockedToolInfo>,
    /// Per-field rewrites of tool_call arguments captured by response-phase
    /// `replace` rules (and, in the future, by scripts that mutate
    /// `ctx.arguments`). Each entry surfaces in the session UI on the
    /// matching tool call.
    pub tool_arg_modifications: Vec<crate::proxy::content::ToolArgModification>,
    /// Structured injection blocks for response-side transforms.
    pub injection_blocks: Vec<crate::proxy::content::InjectionBlock>,
    /// The sources a text a script rewrote cited, whose frames the client is
    /// not sent ([`is_citation_frame`]): the record keeps none of them, as a
    /// whole answer's rewritten text keeps none.
    pub withdrawn_citations: Vec<serde_json::Value>,
    /// The upstream's protocol, whose parser reads a withdrawn frame.
    upstream: crate::api::sse::ApiVersion,
    /// Tool-name → intercept handler map produced by request-phase
    /// `Substitute` / `InterceptOnly` rules. When the upstream emits a
    /// `ToolCallDelta` with a `function_name` that matches an entry, the
    /// substitution agent loop (when wired) routes the call through the
    /// bound handler instead of forwarding to the client. Empty when no
    /// substitution rules fired for this request.
    pub intercept_bindings: Vec<crate::proxy::content::InterceptBinding>,
    /// The tools the request withheld, each with its rule (see
    /// [`Self::withheld_tools`]).
    withheld_tools: Vec<crate::proxy::content::BlockedToolInfo>,
    /// Captured tool-use blocks whose `function_name` matched a binding in
    /// `intercept_bindings`. Populated as the upstream stream is decoded;
    /// the substitution agent loop drains the list at end-of-round to
    /// execute each call via the bound handler. Suppressed blocks are
    /// never emitted to the client renderer.
    pub pending_intercepted: Vec<PendingInterceptedCall>,
    /// Heal malformed JSON syntax in finalized structured-output text blocks
    /// (set only when the request asked for `json_schema`).
    heal_structured_text: bool,
    /// Heal malformed JSON syntax in finalized tool-call argument strings.
    heal_tool_args: bool,
    /// Tool calls this response actually delivered to the client. Counted from
    /// what leaves `process_completed_block`, not from what arrived, so every
    /// suppression path — policy block, argument-overflow, a `closed`-mode
    /// script failure — is reflected without each having to remember to
    /// decrement. Read by `settle_finish_reason`.
    tool_calls_delivered: u32,
    /// The workspace's tool policy observes ([`Self::tool_enforcement`]): a
    /// call a block or rewrite rule matches is delivered as the model sent it,
    /// and the decision is recorded as not applied.
    observe: bool,
}

impl BlockAccumulator {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        interests: BlockInterests,
        tool_rules: Vec<crate::config::tool_rules::Rule>,
        tool_field_profiles: Arc<crate::config::tool_rules::FieldProfileSet>,
        response_programs: Vec<TransformProgram>,
        script_engine: Option<Arc<ScriptEngine>>,
        request_meta: Option<BlockRequestMeta>,
        capture_diffs: bool,
        fail_mode: ScriptFailMode,
        intercept_bindings: Vec<crate::proxy::content::InterceptBinding>,
        heal_structured_text: bool,
        heal_tool_args: bool,
        upstream: crate::api::sse::ApiVersion,
    ) -> Self {
        Self {
            upstream,
            active: None,
            calls_arrive_whole: upstream == crate::api::sse::ApiVersion::GoogleGemini,
            checked_calls: Vec::new(),
            server_tools: std::collections::HashMap::new(),
            held_usage: Vec::new(),
            interests,
            tool_rules,
            tool_field_profiles,
            mcp_tool_names: Arc::default(),
            response_programs,
            script_engine,
            request_meta,
            capture_diffs,
            fail_mode,
            script_budget: streamscope_sandbox::Budget::new(),
            stats: BlockStats::default(),
            badges: crate::audit::BadgeBuilder::new(),
            program_outcomes: Vec::new(),
            step_diffs: Vec::new(),
            original_text_blocks: Vec::new(),
            blocked_tool_infos: Vec::new(),
            tool_arg_modifications: Vec::new(),
            injection_blocks: Vec::new(),
            withdrawn_citations: Vec::new(),
            intercept_bindings,
            withheld_tools: Vec::new(),
            pending_intercepted: Vec::new(),
            heal_structured_text,
            heal_tool_args,
            tool_calls_delivered: 0,
            observe: false,
        }
    }

    /// Whether the answer's tool policy applies its blocks and rewrites or
    /// only records them (`TenantConfig::effective_tool_enforcement`).
    pub fn tool_enforcement(mut self, mode: crate::config::tool_enforcement::ToolEnforcement) -> Self {
        self.observe = mode.observes();
        self
    }

    /// The tenant's virtual servers (`McpConfig::tool_names`), so a called
    /// tool's MCP server is read as the request side reads it.
    pub fn mcp_tool_names(mut self, names: Arc<crate::config::tool_names::McpToolNames>) -> Self {
        self.mcp_tool_names = names;
        self
    }

    /// Refuse a call to a tool the request withheld — a declaration tool
    /// policy removed, or a tool the client only lists as deferred — under
    /// that tool's rule: the client may still run a tool it does not declare.
    /// Matched by the call's name. The caller buffers tool blocks whenever it
    /// passes any.
    pub fn withheld_tools(mut self, tools: Vec<crate::proxy::content::BlockedToolInfo>) -> Self {
        self.withheld_tools = tools;
        self
    }

    /// True when at least one request-phase substitution rule produced an
    /// intercept binding for this request. The substitution agent loop
    /// reads this to decide whether to engage; the `BlockAccumulator`
    /// itself only stores the bindings.
    pub fn has_intercept_bindings(&self) -> bool {
        !self.intercept_bindings.is_empty()
    }

    /// Look up an intercept binding by the wire tool name the upstream
    /// emitted. Matches `replaced_name` first (the post-substitution wire
    /// name the upstream is expected to echo) and falls back to
    /// `original_name` (the pre-substitution name the client declared) so
    /// that a downstream protocol translation that happens to revert the
    /// substituted name on the wire still routes the call through the
    /// bound handler instead of leaking it to the client.
    pub fn intercept_binding_for(
        &self,
        tool_name: &str,
    ) -> Option<&crate::proxy::content::InterceptBinding> {
        self.intercept_bindings
            .iter()
            .find(|b| b.replaced_name == tool_name || b.original_name == tool_name)
    }

    /// Whether this accumulator may intercept a call (it holds substitution
    /// bindings).
    pub fn intercepts_calls(&self) -> bool {
        !self.intercept_bindings.is_empty()
    }

    /// True when at least one upstream `tool_use` matched an intercept
    /// binding and is queued for the substitution agent loop.
    pub fn has_pending_intercepted(&self) -> bool {
        !self.pending_intercepted.is_empty()
    }

    /// Drain the queued intercepted calls. The substitution agent loop
    /// calls this at end-of-round and dispatches each entry through the
    /// bound `InterceptKind` handler.
    pub fn take_pending_intercepted(&mut self) -> Vec<PendingInterceptedCall> {
        std::mem::take(&mut self.pending_intercepted)
    }

    /// Process a single DomainEvent. Returns events to forward to the emitter.
    ///
    /// When buffering, returns empty. On block complete, returns processed events.
    /// Take an upstream frame that parsed into no domain event — an Anthropic
    /// `content_block_stop`, a Responses `response.created`. It means nothing
    /// to the audit and everything to a pass-through client, which needs it
    /// where the upstream put it.
    ///
    /// While a block is buffering, "where the upstream put it" is after that
    /// block's content, so the frame waits with the block and shares its fate:
    /// a block policy removes takes its own closing frames with it, and the
    /// emitter drops any that would close a container the client never saw.
    pub fn process_raw(&mut self, raw: SseEvent, opens_container: bool) -> Vec<BufferedEvent> {
        // A frame that OPENS something — an Anthropic `content_block_start`, a
        // Responses `output_item.added` or `content_part.added` — ends whatever
        // was open before it. The accumulator groups by block kind, not by the
        // upstream's containers, so a second text block would otherwise keep
        // merging into the first and its content would leave before the frames
        // that address it. Close the held block, then let the opener through.
        if opens_container {
            let mut out = self.flush_active();
            out.push(BufferedEvent::passthrough(raw));
            return out;
        }
        match &mut self.active {
            // A frame after a held usage report goes out behind it, in the
            // order they came — a Chat stream's `[DONE]` after the usage a lax
            // server sent once text followed its finish.
            Some(_) if !self.held_usage.is_empty() && self.held_usage.len() < MAX_BUFFERED_EVENTS => {
                self.held_usage.push(BufferedEvent::passthrough(raw));
                Vec::new()
            }
            // The same cap the block's own events have, for the same reason: an
            // upstream can send these without end (`ping`), and holding them is
            // holding memory. Past it they go out where they are rather than
            // being kept or dropped — an out-of-order keepalive costs a client
            // nothing, and a frame it never receives can cost it the stream.
            Some(block) if block.trailing.len() < MAX_BUFFERED_EVENTS => {
                block.trailing.push(raw);
                Vec::new()
            }
            _ => vec![BufferedEvent::passthrough(raw)],
        }
    }

    pub fn process(
        &mut self,
        event: DomainEvent,
        raw_sse: Option<SseEvent>,
    ) -> Vec<BufferedEvent> {
        // A freeform call's end closes the arguments of the call it names
        // when that call is held. A call already read had its arguments
        // closed when it was read (`process_completed_block`), and a call
        // given up on keeps its late bytes: either way the end is dropped.
        // With no call held or read (tool calls not buffered) it passes.
        if let DomainEvent::FreeformCallEnd { index } = event {
            if let Some(block) = &mut self.active
                && block.block_type == BlockType::ToolUse
                && block.tool_call_index == index
            {
                block.accumulate(&event, raw_sse);
                return Vec::new();
            }
            // A call already read had its arguments closed then; the end is
            // the gateway's bookkeeping. Its frame (a Responses
            // `custom_tool_call_input.done`) is the item's own, which a client
            // holding the item is owed — stating what that client was given
            // (the pass-through restates it) — and one that never got the
            // call is not.
            if let Some(call) = self.checked_calls.iter().find(|c| c.index == index) {
                return match raw_sse.filter(|_| call.delivered) {
                    Some(raw) => vec![BufferedEvent::passthrough(raw)],
                    None => Vec::new(),
                };
            }
            return vec![BufferedEvent { domain_event: Some(event), raw_sse }];
        }
        match &event {
            DomainEvent::ToolCallDelta { .. } => self.route_call_delta(event, raw_sse),
            // ── Text delta ──
            DomainEvent::TextDelta(_) => {
                if self.interests.buffer_text_blocks {
                    if self
                        .active
                        .as_ref()
                        .is_some_and(|b| b.block_type == BlockType::Text)
                    {
                        let block = self.active.as_mut().unwrap();
                        block.accumulate(&event, raw_sse);
                        if block.buffered.len() >= MAX_BUFFERED_EVENTS {
                            tracing::error!(
                                events = block.buffered.len(),
                                "block accumulator: text block exceeded {MAX_BUFFERED_EVENTS} events — dropping (fail-closed)"
                            );
                            self.stats.blocks_buffered += 1;
                            self.stats.text_blocks_processed += 1;
                            self.badges.add_block_overflow(crate::audit::BlockKind::Text);
                            self.active = None;
                            // Not silently: the client is told, and on a
                            // Responses pass-through the notice is what tells
                            // the final response the client's copy diverged.
                            let mut out = vec![overflow_notice()];
                            out.append(&mut self.held_usage);
                            return out;
                        }
                        vec![]
                    } else {
                        let out = self.flush_active();
                        self.active = Some(PendingBlock::new(BlockType::Text, &event, raw_sse));
                        out
                    }
                } else {
                    let out = self.flush_active();
                    let mut result = out;
                    result.push(BufferedEvent {
                        domain_event: Some(event),
                        raw_sse,
                    });
                    result
                }
            }
            // ── Reasoning delta ──
            DomainEvent::ReasoningDelta(_) => {
                if self.interests.buffer_thinking_blocks {
                    if self
                        .active
                        .as_ref()
                        .is_some_and(|b| b.block_type == BlockType::Thinking)
                    {
                        let block = self.active.as_mut().unwrap();
                        block.accumulate(&event, raw_sse);
                        if block.buffered.len() >= MAX_BUFFERED_EVENTS {
                            tracing::error!(
                                events = block.buffered.len(),
                                "block accumulator: thinking block exceeded {MAX_BUFFERED_EVENTS} events — dropping (fail-closed)"
                            );
                            self.stats.blocks_buffered += 1;
                            self.stats.thinking_blocks_processed += 1;
                            self.badges.add_block_overflow(crate::audit::BlockKind::Thinking);
                            self.active = None;
                            // Not silently: the client is told, and on a
                            // Responses pass-through the notice is what tells
                            // the final response the client's copy diverged.
                            let mut out = vec![overflow_notice()];
                            out.append(&mut self.held_usage);
                            return out;
                        }
                        vec![]
                    } else {
                        let out = self.flush_active();
                        self.active =
                            Some(PendingBlock::new(BlockType::Thinking, &event, raw_sse));
                        out
                    }
                } else {
                    let out = self.flush_active();
                    let mut result = out;
                    result.push(BufferedEvent {
                        domain_event: Some(event),
                        raw_sse,
                    });
                    result
                }
            }
            // Taken before this match (see the top of `process`).
            DomainEvent::FreeformCallEnd { .. } => vec![BufferedEvent { domain_event: Some(event), raw_sse }],
            // ── A refusal — no text a response script rewrites, on any path
            //    (a whole answer's scripts read its text alone). Like a usage
            //    report it is no content boundary: a text held when it comes
            //    stays one block (a Chat chunk can carry both), and the refusal
            //    goes out right behind it ──
            DomainEvent::RefusalDelta(_) => {
                let refusal = BufferedEvent { domain_event: Some(event), raw_sse };
                // Held within the cap a held block has; past it the block is
                // released before it, as at any boundary.
                if self.held_usage.len() >= MAX_BUFFERED_EVENTS {
                    let mut out = self.flush_active();
                    out.append(&mut self.held_usage);
                    out.push(refusal);
                    return out;
                }
                if self.active.is_some() || !self.held_usage.is_empty() {
                    self.held_usage.push(refusal);
                    Vec::new()
                } else {
                    vec![refusal]
                }
            }
            // ── Image generation — pass through (no buffering needed, tool policy
            //    is enforced at request time by blocking the tool from the tools array) ──
            DomainEvent::ImageGeneration { .. } => {
                let mut out = self.flush_active();
                out.push(BufferedEvent {
                    domain_event: Some(event),
                    raw_sse,
                });
                out
            }
            // ── Terminal events — flush active block and pass through ──
            //
            // `Done` is the one that cannot be a blind pass-through: the flush
            // above may have removed the only tool call in the response, and a
            // finish reason that still claims one contradicts the content this
            // response actually carries. See `settle_finish_reason`.
            DomainEvent::Done { .. } => {
                let mut out = self.flush_active();
                self.checked_calls.clear();
                let (domain_event, raw_sse) = self.settle_finish_reason(event, raw_sse);
                out.push(BufferedEvent {
                    domain_event: Some(domain_event),
                    raw_sse,
                });
                out
            }
            // A usage count is not a content boundary: servers that report it
            // on every chunk (Gemini, vLLM's continuous usage) would otherwise
            // cut every held block into one block per chunk — a call checked
            // on its first fragment, a script never seeing a match that spans
            // two chunks.
            //
            // It still belongs after the content it counts, and a translated
            // client reads it as the stream's last word — so while a block is
            // held, so is the usage (and the frame carrying it), going out
            // right behind the block.
            DomainEvent::Usage(_) => {
                let usage = BufferedEvent { domain_event: Some(event), raw_sse };
                if self.active.is_some() || !self.held_usage.is_empty() {
                    self.held_usage.push(usage);
                    Vec::new()
                } else {
                    vec![usage]
                }
            }
            DomainEvent::Error { .. } => {
                let mut out = self.flush_active();
                out.push(BufferedEvent {
                    domain_event: Some(event),
                    raw_sse,
                });
                out
            }
            // Substitution-emulated server-tool events. Defensive
            // pass-through; the substitution agent loop emits these
            // *after* execution and routes them straight to the
            // per-protocol renderer.
            DomainEvent::ServerToolCallDelta { .. }
            | DomainEvent::ServerToolResult { .. }
            | DomainEvent::ServerToolError { .. } => {
                let mut out = self.flush_active();
                out.push(BufferedEvent {
                    domain_event: Some(event),
                    raw_sse,
                });
                out
            }
        }
    }

    /// Flush any remaining active block at stream end.
    pub fn flush(&mut self) -> Vec<BufferedEvent> {
        self.flush_active()
    }

    // ── Internal ─────────────────────────────────────────────────────────────

    /// Flush the active block, processing it through policy and scripts.
    /// Arguments for a call policy has already read (parallel calls whose
    /// deltas interleave, a call continued after other content, a custom
    /// call's text after its end). These bytes were never part of what it
    /// read, so they do not reach the client: the call arrives as it was
    /// read, and the client is told once why — unless the call itself was
    /// removed, which the client has already been told.
    fn withhold_late_bytes(&mut self, at: usize, index: usize, bytes: &str) -> Vec<BufferedEvent> {
        // Only bytes are withheld: a delta carrying none (an id restated, a
        // trailing empty piece) withholds nothing.
        if bytes.is_empty() {
            return vec![];
        }
        tracing::warn!(
            index,
            "block accumulator: tool-call arguments arrived for a call already checked; withheld"
        );
        let call = &mut self.checked_calls[at];
        if call.withheld {
            return vec![];
        }
        call.withheld = true;
        let delivered = call.delivered;
        // The audit row records the call as the upstream sent it; this says
        // the client's copy stops short of that.
        self.injection_blocks.push(crate::pipeline::response::TransformState::arguments_withheld(index));
        if !delivered {
            return vec![];
        }
        vec![BufferedEvent {
            domain_event: Some(DomainEvent::TextDelta(crate::pipeline::response::WITHHELD_NOTICE.to_string())),
            raw_sse: None,
        }]
    }

    /// Bytes for the held call after its custom (freeform) arguments closed —
    /// a lax server re-sending after its own done event. Nothing is appended
    /// to closed arguments: the held call is whole, so it is read now, and the
    /// bytes are withheld as late bytes of a call policy read.
    fn after_the_end(&mut self, bytes: &str) -> Vec<BufferedEvent> {
        let mut out = self.flush_active();
        // Reading the call recorded it last.
        if let Some(at) = self.checked_calls.len().checked_sub(1) {
            let index = self.checked_calls[at].index;
            out.extend(self.withhold_late_bytes(at, index, bytes));
        }
        out
    }

    /// Where a call delta goes is its number's to say: the stream parser gives
    /// every call its own, so the held call is the one of its number, a call
    /// policy already read is one of a number it checked, and any other
    /// number opens a call. Nothing here re-decides where a call
    /// begins or ends — that is the parser's (`CallNumbering`), and a delta it
    /// could place in no call arrives numbered `NO_CALL`.
    fn route_call_delta(&mut self, event: DomainEvent, raw_sse: Option<SseEvent>) -> Vec<BufferedEvent> {
        let pass = |event, raw_sse| vec![BufferedEvent { domain_event: Some(event), raw_sse }];
        let DomainEvent::ToolCallDelta { index: n, form, arguments_delta, .. } = &event else {
            return pass(event, raw_sse);
        };
        let (n, form) = (*n, *form);
        // A delta of no call is no call's to hold or read: it passes, and no
        // emitter writes it.
        if n == DomainEvent::NO_CALL {
            return pass(event, raw_sse);
        }
        // A server tool's input is a call the upstream runs itself: policy
        // does not hold it. Its block ends whatever is held, as it does on
        // the wire. Its frame passes unscreened only where it addresses that
        // server tool's own block or item: one addressing any other — a
        // client's call, which the client would apply it to — is withheld as
        // bytes of no call.
        if form == CallArguments::ServerTool {
            let mut out = self.flush_active();
            if let Some(raw) = &raw_sse {
                let at = WireAddress::of(raw);
                let opened = self.server_tools.entry(n).or_insert_with(|| at.clone());
                if !opened.names(&at) {
                    tracing::warn!(call = n, "a server tool's input frame addresses another item; withheld");
                    let bytes = arguments_delta.clone();
                    let stray = DomainEvent::ToolCallDelta {
                        index: DomainEvent::NO_CALL,
                        id: None,
                        function_name: None,
                        arguments_delta: bytes,
                        form: CallArguments::Json,
                    };
                    out.extend(pass(stray, None));
                    return out;
                }
            }
            out.extend(pass(event, raw_sse));
            return out;
        }
        let late = form == CallArguments::FreeformLate;
        let bytes = arguments_delta.clone();
        if let Some(block) = self.active.as_mut().filter(|b| b.block_type == BlockType::ToolUse && b.tool_call_index == n) {
            // Nothing is appended to a custom call's closed arguments.
            if block.freeform_closed || late {
                return if bytes.is_empty() { vec![] } else { self.after_the_end(&bytes) };
            }
            block.accumulate(&event, raw_sse);
            return self.check_overflow();
        }
        // Bytes of a call policy already read. The frame carrying them may be
        // the item's own statement of its whole arguments (a Responses done
        // event, whose rest the stream parser read as this piece): a client
        // holding the item is owed it, stating what that client was given —
        // the pass-through restates it — and the bytes it adds stay withheld.
        if let Some(at) = self.checked_calls.iter().rposition(|c| c.index == n) {
            if !self.interests.buffer_tool_blocks {
                return pass(event, raw_sse);
            }
            let mut out = self.withhold_late_bytes(at, n, &bytes);
            if self.checked_calls[at].delivered
                && let Some(raw) = raw_sse.filter(is_call_statement)
            {
                out.push(BufferedEvent::passthrough(raw));
            }
            return out;
        }
        // Any other number is a call opening — the parser numbers calls in
        // the order they open, and every call opened while calls are held is
        // held, then read — unless calls are not held, or the delta is a late
        // piece (no emitter writes one into a call): then it passes, behind
        // whatever it follows.
        let mut out = self.flush_active();
        if self.interests.buffer_tool_blocks && !late {
            self.active = Some(PendingBlock::new(BlockType::ToolUse, &event, raw_sse));
        } else {
            out.extend(pass(event, raw_sse));
        }
        out
    }

    /// Safety: drop an oversized held call to prevent memory exhaustion.
    /// Fail-closed: if blocking rules exist and it cannot be fully analysed,
    /// the call is suppressed rather than let through.
    fn check_overflow(&mut self) -> Vec<BufferedEvent> {
        let Some(block) = self.active.as_mut().filter(|b| b.buffered.len() >= MAX_BUFFERED_EVENTS) else {
            return vec![];
        };
        let tool_name = block.tool_name.clone().unwrap_or_default();
        let index_of_call = block.tool_call_index;
        // Substitution-intercepted blocks are invisible to the client by
        // contract: queue the (truncated) call onto `pending_intercepted` so
        // the agent loop can surface the failure as a typed `tool_result`
        // error to the model, and skip the operator-visible text notice that
        // the regular overflow path emits.
        let binding_match = self
            .intercept_bindings
            .iter()
            .find(|b| b.replaced_name == tool_name || b.original_name == tool_name)
            .cloned();
        if let Some(binding) = binding_match {
            tracing::error!(
                tool_name = %tool_name,
                events = block.buffered.len(),
                rule_id = ?binding.rule_id,
                "block accumulator: substituted tool block exceeded {MAX_BUFFERED_EVENTS} events — \
                 queuing truncated args for agent-loop error path"
            );
            let mut pending = PendingInterceptedCall {
                binding,
                tool_use_id: block.tool_call_id.clone(),
                thought_signature: Self::call_signature(self.calls_arrive_whole, block),
                tool_name,
                tool_call_index: block.tool_call_index,
                arguments_json: std::mem::take(&mut block.tool_arguments),
                blocked: None,
            };
            self.active = None;
            self.stats.blocks_buffered += 1;
            self.stats.tool_blocks_checked += 1;
            // What arrived so far may still parse (a whole object padded with
            // whitespace): it is decided like any intercepted call.
            self.police_intercepted(&mut pending);
            self.pending_intercepted.push(pending);
            // Its later bytes stay with it, whatever call is held by then.
            self.checked_calls.push(CheckedCall { index: index_of_call, delivered: false, withheld: true });
            return std::mem::take(&mut self.held_usage);
        }
        tracing::error!(
            tool_name = %tool_name,
            events = block.buffered.len(),
            "block accumulator: tool block exceeded {MAX_BUFFERED_EVENTS} events — \
             dropping block (fail-closed, incomplete analysis with active block rules)"
        );
        self.stats.blocks_buffered += 1;
        self.stats.tool_blocks_checked += 1;
        self.stats.tool_blocks_blocked += 1;
        self.badges.add_tool_blocked_overflow(crate::audit::Phase::Response, tool_name.clone());
        self.active = None;
        // Its later bytes stay with it, whatever call is held by then.
        self.checked_calls.push(CheckedCall { index: index_of_call, delivered: false, withheld: true });
        // Nothing is silently discarded: surface a text notice
        // so the client sees that something was suppressed (mirrors the
        // explicit policy-block branch).
        let mut out = vec![BufferedEvent {
            domain_event: Some(DomainEvent::TextDelta(format!(
                "[Tool call to `{tool_name}` was dropped: response exceeded \
                 the safety analysis buffer; cannot evaluate against active \
                 risk rules. Try a smaller invocation.]"
            ))),
            raw_sse: None,
        }];
        out.append(&mut self.held_usage);
        out
    }

    fn flush_active(&mut self) -> Vec<BufferedEvent> {
        let mut out = match self.active.take() {
            Some(block) => self.process_completed_block(block),
            None => Vec::new(),
        };
        out.append(&mut self.held_usage);
        out
    }

    /// Repair malformed JSON syntax in a finalized block before tool policy,
    /// substitution, and response scripts evaluate it. When healing changes
    /// content, the buffered events are rebuilt from the healed value so the
    /// client receives the repaired form (same single-synthetic-event shape a
    /// modifying response script produces). Gated by the per-route healing
    /// flag — `heal_structured_text` covers `json_schema` text blocks,
    /// `heal_tool_args` covers tool-call argument strings.
    fn heal_block(&mut self, block: &mut PendingBlock) {
        match block.block_type {
            BlockType::Text if self.heal_structured_text && !block.text_content.is_empty() => {
                let healed = crate::pipeline::healing::heal_json(&block.text_content);
                if healed != block.text_content {
                    block.text_content = healed.clone();
                    block.buffered = vec![BufferedEvent {
                        domain_event: Some(DomainEvent::TextDelta(healed)),
                        raw_sse: None,
                    }];
                    self.badges.add_json_healed();
                }
            }
            // A freeform call's arguments are the gateway's own JSON around
            // the model's text, and a built-in tool's call's are its payload
            // as the parser re-serialised it: there is no syntax of the
            // model's to repair.
            BlockType::ToolUse
                if self.heal_tool_args && !block.freeform && block.builtin.is_none() && !block.tool_arguments.is_empty() =>
            {
                let healed = crate::pipeline::healing::heal_json(&block.tool_arguments);
                if healed != block.tool_arguments {
                    block.tool_arguments = healed.clone();
                    block.buffered = vec![BufferedEvent {
                        domain_event: Some(DomainEvent::ToolCallDelta {
                            index: block.tool_call_index,
                            id: block.tool_call_id.clone(),
                            function_name: block.tool_name.clone(),
                            arguments_delta: healed,
                            form: crate::api::domain::CallArguments::Json,
                        }),
                        raw_sse: None,
                    }];
                    self.badges.add_json_healed();
                }
            }
            _ => {}
        }
    }

    /// Reconcile the stream's finish reason with the content that survived
    /// this response's policy and script passes.
    ///
    /// A finish reason is a claim about what the response contains, and every
    /// wire we speak reads it that way. Anthropic documents `stop_reason:
    /// "tool_use"` as "one or more `tool_use` blocks" that the caller executes
    /// and answers with a `tool_result`; OpenAI's `finish_reason: "tool_calls"`
    /// is the same promise. So when policy removes the last tool call, leaving
    /// the claim standing hands the client a response that says "run the tool I
    /// called" with no tool to run — Claude Code discards the whole message,
    /// including the operator's block notice, and spends a turn retrying.
    ///
    /// The settled value is `Stop`, the one every target has: Anthropic's other
    /// candidates name a different actor (`refusal` is the *model* declining)
    /// and OpenAI's `content_filter` has no equivalent on the Anthropic or
    /// Gemini wires, so routing through either would make two of the four
    /// clients report something that did not happen. The reason the call is
    /// gone rides the channel every wire does have — the injected text notice.
    ///
    /// Invariants to preserve. Settle only when a tool call was there to begin
    /// with (`tool_blocks_checked`, raised on every removal path including the
    /// argument-overflow drop, which returns before `process_completed_block`)
    /// and NONE of them was delivered. A surviving call keeps the claim true; an
    /// upstream that sent this finish reason with no tool call at all is its own
    /// defect and not one to paper over; and a call queued for the substitution
    /// agent loop is executed rather than removed — that round ends with its own
    /// `Done`.
    fn settle_finish_reason(
        &self,
        event: DomainEvent,
        raw_sse: Option<SseEvent>,
    ) -> (DomainEvent, Option<SseEvent>) {
        let DomainEvent::Done {
            finish_reason: Some(crate::api::domain::FinishReason::ToolCalls),
            native_finish_reason,
        } = &event
        else {
            return (event, raw_sse);
        };
        if self.tool_calls_delivered > 0
            || self.stats.tool_blocks_checked == 0
            || !self.pending_intercepted.is_empty()
        {
            return (event, raw_sse);
        }
        tracing::info!(
            seen = self.stats.tool_blocks_checked,
            "every tool call was removed — settling finish reason to stop"
        );
        // `native_finish_reason` is provenance, not a wire field: it records
        // what the upstream said and is read only by the audit row, which also
        // carries the block badge explaining the divergence. Settling it too
        // would erase the evidence that a tool call was ever attempted.
        //
        // `raw_sse` is KEPT, and that is load-bearing. A same-protocol pair
        // emits through `EventEmitter::Passthrough`, which rewrites the raw
        // frame's finish field from THIS domain value
        // (`normalize_finish_reason_in_sse_event`) — so forwarding it settles
        // the claim and preserves everything else the frame carries, which for
        // Anthropic's `message_delta` includes the output-token `usage`.
        // Dropping it instead sends the emitter down its synthesise path, and
        // no per-protocol synthesiser renders a `Done` — the client would get
        // no finish frame at all, trading one broken claim for a missing one.
        (
            DomainEvent::Done {
                finish_reason: Some(crate::api::domain::FinishReason::Stop),
                native_finish_reason: native_finish_reason.clone(),
            },
            raw_sse,
        )
    }

    /// Settle the finish of a round the substitution loop gave up on. Its
    /// intercepted calls kept the claim while the loop meant to answer them
    /// (`settle_finish_reason` leaves it while any are pending); now none of
    /// them will reach the client, so the claim stands only if a call did.
    pub fn settle_given_up(&self, event: &mut BufferedEvent) {
        if let Some(DomainEvent::Done { finish_reason, .. }) = &mut event.domain_event
            && *finish_reason == Some(crate::api::domain::FinishReason::ToolCalls)
            && self.tool_calls_delivered == 0
        {
            *finish_reason = Some(crate::api::domain::FinishReason::Stop);
        }
    }

    /// Process a completed block, then record whether a tool call survived it.
    ///
    /// The tally is taken from the events that leave, so a call removed by any
    /// path — policy block, argument overflow, a `closed`-mode script failure —
    /// is counted as not delivered without that path having to say so.
    fn process_completed_block(&mut self, mut block: PendingBlock) -> Vec<BufferedEvent> {
        let was_tool_use = block.block_type == BlockType::ToolUse;
        // A freeform call read before its end — another call started first —
        // is read, and delivered, as the text it had: its arguments are closed
        // here, and the end the stream sends later is dropped (see `process`).
        if was_tool_use && block.freeform && !block.freeform_closed {
            let end = DomainEvent::FreeformCallEnd { index: block.tool_call_index };
            block.accumulate(&end, None);
        }
        let call_index = block.tool_call_index;
        // A built-in tool's call is read from its done, the one statement of
        // its payload; read before it (another item opened first, the stream
        // cut short), what it carries was never read and the client is not
        // given the call (the pass-through gives one only as policy read it).
        let unread_builtin = block
            .builtin
            .filter(|_| was_tool_use && !block.buffered.iter().any(|b| is_item_done(b.raw_sse.as_ref())));
        block.signed = block.block_type == BlockType::Thinking
            && block.trailing.iter().any(|f| thinking_signature(f).is_some());
        let mut trailing = std::mem::take(&mut block.trailing);
        let text_block = block.block_type == BlockType::Text;
        let mut out = self.process_completed_block_inner(block);
        // A text a script rewrote (its events rebuilt) loses the sources the
        // stream sent while it was held (Anthropic: `text_delta`, then each
        // `citations_delta`; Responses: each `output_text.annotation.added`
        // before the text's `done`), which would still quote or place what it
        // took out.
        if text_block && out.iter().any(|e| e.raw_sse.is_none() && matches!(e.domain_event, Some(DomainEvent::TextDelta(_)))) {
            let (cited, kept): (Vec<SseEvent>, Vec<SseEvent>) = trailing.into_iter().partition(is_citation_frame);
            let upstream = self.upstream;
            self.withdrawn_citations.extend(cited.iter().flat_map(|f| frame_citations(upstream, f)));
            trailing = kept;
        }
        // Withheld whole: no client is given any part of it — the audit, which
        // reads the stream's own events, still records the call — and it is
        // said once, here; its done, if it comes, adds no second word.
        if let Some(builtin) = unread_builtin {
            out.retain(|e| !matches!(&e.domain_event, Some(DomainEvent::ToolCallDelta { index, .. }) if *index == call_index));
            self.injection_blocks.push(crate::pipeline::response::TransformState::unread_withheld(call_index, builtin));
            out.push(BufferedEvent {
                domain_event: Some(DomainEvent::TextDelta(format!(
                    "\n[A `{}` call was withheld: it was read before its payload was stated.]\n",
                    builtin.tool_name()
                ))),
                raw_sse: None,
            });
        }
        out.extend(trailing.into_iter().map(BufferedEvent::passthrough));
        if was_tool_use {
            let delivered = out.iter().any(|e| {
                matches!(e.domain_event, Some(DomainEvent::ToolCallDelta { .. }))
            });
            if delivered {
                self.tool_calls_delivered += 1;
            }
            self.checked_calls.retain(|c| c.index != call_index);
            self.checked_calls.push(CheckedCall { index: call_index, delivered, withheld: unread_builtin.is_some() });
        }
        out
    }

    /// Decide an intercepted call by the response-phase tool-call rules and
    /// record the outcome (`PendingInterceptedCall::police`).
    fn police_intercepted(&mut self, call: &mut PendingInterceptedCall) {
        let model = self.request_meta.as_ref().map(|m| m.model.as_str());
        let app_id = self.request_meta.as_ref().and_then(|m| m.app_id.as_deref());
        let record = call.police_as(
            self.observe,
            &self.tool_rules,
            &self.tool_field_profiles,
            &self.mcp_tool_names,
            model,
            app_id,
            &self.withheld_tools,
        );
        if record.blocked.as_ref().is_some_and(|b| !b.not_applied) {
            self.stats.tool_blocks_blocked += 1;
        }
        record.record_into(
            &mut self.badges,
            &mut self.injection_blocks,
            &mut self.blocked_tool_infos,
            &mut self.tool_arg_modifications,
        );
    }

    /// Process a completed block through tool policy and response scripts.
    fn process_completed_block_inner(&mut self, mut block: PendingBlock) -> Vec<BufferedEvent> {
        self.stats.blocks_buffered += 1;

        // Heal malformed JSON syntax before any consumer (substitution agent
        // loop, tool policy, response scripts, client renderer) sees the block.
        self.heal_block(&mut block);

        // Substitution intercept resolution: any tool-use block whose
        // `function_name` matches an active binding is suppressed from
        // the renderer and queued for the agent loop. The lookup runs at
        // flush time rather than opener time so it handles protocols
        // that send the function_name on a continuation delta.
        // A built-in tool's call is the client's to run, whatever its name:
        // no substitution binding takes it.
        if block.block_type == BlockType::ToolUse && block.intercept_binding.is_none() && block.builtin.is_none()
            && let Some(name) = block.tool_name.as_deref()
            && let Some(binding) = self.intercept_binding_for(name)
        {
            block.intercept_binding = Some(binding.clone());
        }

        if let Some(binding) = block.intercept_binding.take()
            && block.block_type == BlockType::ToolUse
        {
            self.stats.tool_blocks_checked += 1;
            let thought_signature = Self::call_signature(self.calls_arrive_whole, &block);
            let tool_use_id = block.tool_call_id;
            let tool_name = block
                .tool_name
                .unwrap_or_else(|| binding.replaced_name.clone());
            tracing::debug!(
                tool_name = %tool_name,
                tool_use_id = ?tool_use_id,
                rule_id = ?binding.rule_id,
                action = %binding.action,
                "block_accumulator: queued substitution-intercepted tool call",
            );
            let mut call = PendingInterceptedCall {
                binding,
                tool_use_id,
                tool_name,
                tool_call_index: block.tool_call_index,
                arguments_json: block.tool_arguments,
                thought_signature,
                blocked: None,
            };
            self.police_intercepted(&mut call);
            self.pending_intercepted.push(call);
            return vec![];
        }

        match block.block_type {
            BlockType::ToolUse => {
                self.stats.tool_blocks_checked += 1;

                // A built-in tool's payload cannot take a rewrite that is not
                // JSON: the call is removed as blocked by that rule, as on a
                // non-streaming answer — never sent as if rewritten.
                let decision = match self.check_tool_policy(&block) {
                    PolicyDecision::Replace { tool_name, rule_id, rule_title, new_args_string, .. }
                        if block.builtin.is_some_and(|b| builtin_call_frames(&block, b, &new_args_string).is_none()) =>
                    {
                        PolicyDecision::Block {
                            tool_name,
                            reason: Some("the rewritten arguments could not be written into the call".to_string()),
                            rule_id,
                            rule_title,
                        }
                    }
                    decision => decision,
                };
                if self.observe {
                    self.record_observed(&block, decision);
                    return self.run_response_scripts(block);
                }
                match decision {
                    PolicyDecision::Allow => self.run_response_scripts(block),
                    PolicyDecision::Replace {
                        tool_name,
                        rule_id,
                        rule_title,
                        rule_description,
                        new_args_string,
                        modifications,
                    } => {
                        // Mutate args + replace buffered events with a synthetic
                        // ToolCallDelta carrying the new args. Subsequent script
                        // chain (if any) sees the rewritten args.
                        let mut block = block;
                        let call = whole_call(&block, tool_name.clone(), new_args_string);
                        if let DomainEvent::ToolCallDelta { arguments_delta, .. } = &call {
                            block.tool_arguments.clone_from(arguments_delta);
                        }
                        block.buffered = self.rewritten_call_events(&block, call);
                        let title = rule_title
                            .clone()
                            .unwrap_or_else(|| format!("Tool args rewritten: {tool_name}"));
                        let desc = rule_description
                            .clone()
                            .unwrap_or_else(|| "tool_call args rewritten by policy".to_string());
                        self.tool_arg_modifications.extend(modifications.clone());
                        self.badges.add_modified();
                        self.injection_blocks
                            .push(crate::proxy::content::InjectionBlock {
                                transform: "tool_policy".to_string(),
                                scope: "tool_use".to_string(),
                                field: "arguments".to_string(),
                                action: "replace".to_string(),
                                content: format!(
                                    "{tool_name}: {} field(s) rewritten",
                                    modifications.len()
                                ),
                            });
                        tracing::info!(
                            tool_name = %tool_name,
                            fields = modifications.len(),
                            rule_id = ?rule_id,
                            rule = %title,
                            reason = %desc,
                            "response tool call args rewritten by policy"
                        );
                        self.run_response_scripts(block)
                    }
                    PolicyDecision::Block { tool_name, reason, rule_id, rule_title } => {
                        self.stats.tool_blocks_blocked += 1;
                        let desc = reason.clone().unwrap_or_else(|| "Blocked by policy".to_string());
                        self.badges
                            .add_tool_blocked(crate::audit::Phase::Response, tool_name.clone());
                        // Capture blocked tool info for dual-view — arguments
                        // round-trip as parsed JSON when possible, falling back
                        // to the raw accumulated string so the audit UI can
                        // always show what the model attempted.
                        let captured_args = if block.tool_arguments.is_empty() {
                            None
                        } else {
                            Some(
                                serde_json::from_str::<serde_json::Value>(&block.tool_arguments)
                                    .unwrap_or_else(|_| {
                                        serde_json::Value::String(block.tool_arguments.clone())
                                    }),
                            )
                        };
                        let title = rule_title
                            .clone()
                            .unwrap_or_else(|| format!("Response tool blocked: {tool_name}"));
                        self.blocked_tool_infos.push(crate::proxy::content::BlockedToolInfo {
                            not_applied: false,
                            name: tool_name.clone(),
                            title,
                            description: desc.clone(),
                            rule_id: rule_id.clone(),
                            tool_use_id: block.tool_call_id.clone(),
                            call_index: None,
                            arguments: captured_args,
                        });
                        self.injection_blocks.push(crate::proxy::content::InjectionBlock {
                            transform: "tool_policy".to_string(),
                            scope: "tool_use".to_string(),
                            field: "tool_call".to_string(),
                            action: "remove".to_string(),
                            content: tool_name.clone(),
                        });
                        tracing::info!(
                            tool_name = %tool_name,
                            reason = %desc,
                            "response tool call blocked by argument-based policy"
                        );
                        // Emit a text notice instead of silently suppressing
                        vec![BufferedEvent {
                            domain_event: Some(DomainEvent::TextDelta(format!(
                                "\n[Tool call to `{tool_name}` was blocked by policy: {desc}]\n"
                            ))),
                            raw_sse: None,
                        }]
                    }
                }
            }
            BlockType::Text => {
                self.stats.text_blocks_processed += 1;
                self.run_response_scripts(block)
            }
            BlockType::Thinking => {
                self.stats.thinking_blocks_processed += 1;
                self.run_response_scripts(block)
            }
        }
    }

    /// Run response-phase scripts on a completed block.
    ///
    /// If no scripts or no engine → returns original buffered events (zero overhead).
    /// If scripts modify the block → re-emits as synthetic DomainEvents.
    fn run_response_scripts(&mut self, block: PendingBlock) -> Vec<BufferedEvent> {
        // Fast path: no response programs or no engine → replay original events
        if self.response_programs.is_empty() {
            return block.buffered;
        }
        let (Some(engine), Some(meta)) = (&self.script_engine, &self.request_meta) else {
            return block.buffered;
        };

        // Build ResponseBlockContext from PendingBlock
        let block_type_str = match block.block_type {
            BlockType::Text => "text",
            BlockType::ToolUse => "tool_use",
            BlockType::Thinking => "thinking",
        };
        let ctx = ResponseBlockContext {
            block_type: block_type_str.to_string(),
            content: match block.block_type {
                BlockType::Text => block.text_content.clone(),
                BlockType::Thinking => block.thinking_content.clone(),
                BlockType::ToolUse => String::new(),
            },
            tool_name: block.tool_name.clone(),
            tool_id: block.tool_call_id.clone(),
            arguments: if block.tool_arguments.is_empty() {
                None
            } else {
                Some(block.tool_arguments.clone())
            },
            model: meta.model.clone(),
            user_id: meta.user_id.clone(),
            app_id: meta.app_id.clone(),
            api_version: meta.api_version.clone(),
            metadata: std::collections::HashMap::new(),
            labels: vec![],
        };

        let original = ctx.clone();
        let model_alias = meta.model_alias.as_deref();
        // The client is handed this block's signature as the upstream sent it,
        // and the API refuses a signed block that comes back changed — so
        // nothing below may change it. What policy decided is recorded instead.
        let keep_signed = block.signed && meta.signed_thinking_reaches_client;

        match engine.execute_response_chain(
            &self.response_programs,
            ctx,
            model_alias,
            self.capture_diffs,
            self.fail_mode,
            &mut self.script_budget,
        ) {
            Ok((result_ctx, script_outcomes, script_diffs)) => {
                if !script_outcomes.is_empty() {
                    self.stats.scripts_applied += script_outcomes.len() as u32;
                }
                // Promote per-program errors into ScriptError badges; the
                // outcomes themselves flow into the trace for the per-program
                // summary in the response transform_diff section.
                for outcome in &script_outcomes {
                    if matches!(
                        outcome.outcome,
                        crate::proxy::content::TransformProgramOutcome::Errored
                    ) {
                        self.badges
                            .add_script_error(crate::audit::Phase::Response, outcome.name.clone());
                    }
                }
                let modifying_program_name = script_outcomes
                    .iter()
                    .find(|o| matches!(
                        o.outcome,
                        crate::proxy::content::TransformProgramOutcome::Modified
                    ))
                    .map(|o| o.name.clone());
                self.program_outcomes.extend(script_outcomes);
                self.step_diffs.extend(script_diffs);

                if result_ctx.was_modified(&original) && keep_signed {
                    tracing::info!(
                        program = ?modifying_program_name,
                        "response script rewrote a signed thinking block; kept the original \
                         so the client can send it back"
                    );
                    self.badges.add(crate::audit::AuditBadge::ModifiedNotApplied);
                    block.buffered
                } else if result_ctx.was_modified(&original) {
                    // Save original content for dual-view diff
                    let block_scope = match block.block_type {
                        BlockType::Text => "text",
                        BlockType::Thinking => "thinking",
                        BlockType::ToolUse => "tool_use",
                    };
                    match block.block_type {
                        BlockType::Text | BlockType::Thinking => {
                            self.original_text_blocks.push(original.content.clone());
                            self.injection_blocks.push(crate::proxy::content::InjectionBlock {
                                transform: modifying_program_name.unwrap_or_else(|| "response_script".to_string()),
                                scope: block_scope.to_string(),
                                field: "content".to_string(),
                                action: "replace".to_string(),
                                content: original.content.clone(),
                            });
                        }
                        BlockType::ToolUse => {
                            // A built-in tool's call keeps its item type: a
                            // rename is recorded, not applied.
                            if block.builtin.is_some()
                                && result_ctx.tool_name.as_ref().is_some_and(|n| Some(n) != block.tool_name.as_ref())
                            {
                                self.badges.add(crate::audit::AuditBadge::ModifiedNotApplied);
                            }
                        }
                    }
                    // Re-emit as synthetic DomainEvents
                    self.rebuild_block_events(&block, &result_ctx)
                } else {
                    // Unmodified — replay original events (preserves raw SSE fidelity)
                    block.buffered
                }
            }
            Err(e) => {
                match self.fail_mode {
                    ScriptFailMode::Open => {
                        tracing::warn!(
                                                        "response script chain failed, replaying original block (fail-open)"
                        );
                        block.buffered
                    }
                    ScriptFailMode::Closed => {
                        tracing::error!(
                                                        "response script chain failed, suppressing block (fail-closed)"
                        );
                        let program_name = self.first_response_program();
                        self.badges
                            .add_script_error(crate::audit::Phase::Response, program_name);
                        self.injection_blocks
                            .push(crate::proxy::content::InjectionBlock {
                                transform: "fail_closed".to_string(),
                                scope: match block.block_type {
                                    BlockType::Text => "text",
                                    BlockType::Thinking => "thinking",
                                    BlockType::ToolUse => "tool_use",
                                }
                                .to_string(),
                                field: "content".to_string(),
                                action: "remove".to_string(),
                                content: format!("script error: {e}"),
                            });
                        // Drop the buffered events; emit a synthetic notice so the client
                        // receives a visible signal rather than a silently truncated stream.
                        vec![BufferedEvent {
                            // Never the error: a script's traceback quotes its source and its values.
                            domain_event: Some(DomainEvent::TextDelta(format!("\n{SUPPRESSED_NOTICE}\n"))),
                            raw_sse: None,
                        }]
                    }
                }
            }
        }
    }

    /// The events that replace `block`'s where the gateway writes its call
    /// whole (`call`, from [`whole_call`]): the call, with the frames a
    /// pass-through client is sent in its place where the upstream's own can
    /// be restated (see [`Self::rewritten_call_frame`],
    /// [`builtin_call_frames`]). Where none can, the pass-through writes the
    /// call from the event.
    fn rewritten_call_events(&mut self, block: &PendingBlock, call: DomainEvent) -> Vec<BufferedEvent> {
        let DomainEvent::ToolCallDelta { function_name, arguments_delta, .. } = &call else {
            return vec![BufferedEvent { domain_event: Some(call), raw_sse: None }];
        };
        // A built-in tool's call goes out as its done carried WITH the call:
        // the pass-through gives a client a built-in call only from a done
        // carried with the call's read.
        if let Some(builtin) = block.builtin {
            let done = builtin_call_frames(block, builtin, arguments_delta);
            // A rewrite the call's payload cannot take is not sent as if
            // written: the call is removed and the client told.
            if done.is_none() {
                tracing::warn!(tool = builtin.tool_name(), "a rewrite of a built-in tool call could not be written into it; removed");
                self.injection_blocks.push(crate::proxy::content::InjectionBlock {
                    transform: "response_script".to_string(),
                    scope: "tool_use".to_string(),
                    field: "tool_call".to_string(),
                    action: "remove".to_string(),
                    content: format!("{}: the rewrite could not be written into the call; removed", builtin.tool_name()),
                });
                return vec![BufferedEvent {
                    domain_event: Some(DomainEvent::TextDelta(format!(
                        "\n[A rewrite of the `{}` call could not be written into it; the call was removed.]\n",
                        builtin.tool_name()
                    ))),
                    raw_sse: None,
                }];
            }
            return vec![BufferedEvent { raw_sse: done, domain_event: Some(call) }];
        }
        let raw_sse = self.rewritten_call_frame(block, function_name.as_deref().unwrap_or_default(), arguments_delta);
        vec![BufferedEvent { domain_event: Some(call), raw_sse }]
    }

    /// The upstream's own frame for a whole call, with its name and arguments
    /// replaced — for a protocol that sends each call whole (Gemini). The part
    /// carries more than the call: a `thoughtSignature` Gemini refuses the next
    /// turn without, and the chunk's candidate fields. A frame built from the
    /// domain event alone would drop them. `None` elsewhere, or where the
    /// held frame is not one call part.
    fn rewritten_call_frame(&self, block: &PendingBlock, name: &str, arguments: &str) -> Option<SseEvent> {
        if !self.calls_arrive_whole {
            return None;
        }
        let raw = block.buffered.first()?.raw_sse.as_ref()?;
        let mut v = serde_json::from_str::<serde_json::Value>(&raw.data).ok()?;
        let args = serde_json::from_str::<serde_json::Value>(arguments).ok()?;
        let parts = v.pointer_mut("/candidates/0/content/parts")?.as_array_mut()?;
        let mut calls = parts.iter_mut().filter_map(|p| p.get_mut("functionCall"));
        let call = calls.next()?;
        call["name"] = serde_json::Value::String(name.to_string());
        call["args"] = args;
        if calls.next().is_some() {
            return None;
        }
        Some(SseEvent { event_type: raw.event_type.clone(), data: serde_json::to_string(&v).ok()?, id: raw.id.clone() })
    }

    /// The `thoughtSignature` on the part of a call that arrived whole
    /// (Gemini): the held frame's call part, when the frame holds that call
    /// alone — a chunk is cut one call per frame wherever a call may be
    /// intercepted (`frame_is_cut`). A frame holding several states no
    /// signature for any one of them: guessing could hand a call another's.
    /// `None` elsewhere.
    fn call_signature(calls_arrive_whole: bool, block: &PendingBlock) -> Option<String> {
        if !calls_arrive_whole {
            return None;
        }
        let raw = block.buffered.first()?.raw_sse.as_ref()?;
        let v = serde_json::from_str::<serde_json::Value>(&raw.data).ok()?;
        let mut calls = v
            .pointer("/candidates/0/content/parts")?
            .as_array()?
            .iter()
            .filter(|p| p.get("functionCall").is_some());
        let part = calls.next()?;
        if calls.next().is_some() {
            return None;
        }
        part.get("thoughtSignature")?.as_str().map(str::to_string)
    }

    /// The program a failed response chain is attributed to: the first (or
    /// only) one, since `execute_response_chain` returns Err on the first
    /// failure.
    fn first_response_program(&self) -> String {
        self.response_programs
            .first()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "response_script".to_string())
    }

    /// Rebuild a block's events from a modified ResponseBlockContext.
    ///
    /// Creates synthetic DomainEvents with `raw_sse: None` (they'll go through
    /// the EventEmitter for protocol-correct encoding).
    fn rebuild_block_events(
        &mut self,
        block: &PendingBlock,
        ctx: &ResponseBlockContext,
    ) -> Vec<BufferedEvent> {
        match block.block_type {
            BlockType::Text => {
                vec![BufferedEvent {
                    domain_event: Some(DomainEvent::TextDelta(ctx.content.clone())),
                    raw_sse: None,
                }]
            }
            BlockType::ToolUse => {
                let name = ctx.tool_name.clone().or_else(|| block.tool_name.clone()).unwrap_or_default();
                // A built-in tool's call a script left the arguments of keeps
                // its own: an empty rewrite would remove it.
                let arguments = match &ctx.arguments {
                    Some(arguments) => arguments.clone(),
                    None if block.builtin.is_some() => block.tool_arguments.clone(),
                    None => String::new(),
                };
                self.rewritten_call_events(block, whole_call(block, name, arguments))
            }
            BlockType::Thinking => {
                vec![BufferedEvent {
                    domain_event: Some(DomainEvent::ReasoningDelta(ctx.content.clone())),
                    raw_sse: None,
                }]
            }
        }
    }

    /// Record what an observing tool policy would have done to a call, which
    /// is delivered as the model sent it.
    fn record_observed(&mut self, block: &PendingBlock, decision: PolicyDecision) {
        match decision {
            PolicyDecision::Allow => {}
            PolicyDecision::Replace { modifications, .. } => {
                self.badges.add(crate::audit::AuditBadge::ModifiedNotApplied);
                self.tool_arg_modifications
                    .extend(modifications.into_iter().map(|m| crate::proxy::content::ToolArgModification { not_applied: true, ..m }));
            }
            PolicyDecision::Block { tool_name, reason, rule_id, rule_title } => {
                self.badges.add_tool_block_not_applied(crate::audit::Phase::Response, tool_name.clone());
                let arguments = (!block.tool_arguments.is_empty()).then(|| {
                    serde_json::from_str::<serde_json::Value>(&block.tool_arguments)
                        .unwrap_or_else(|_| serde_json::Value::String(block.tool_arguments.clone()))
                });
                self.blocked_tool_infos.push(crate::proxy::content::BlockedToolInfo {
                    not_applied: true,
                    title: rule_title.unwrap_or_else(|| format!("Response tool blocked: {tool_name}")),
                    description: reason.unwrap_or_else(|| "Blocked by policy".to_string()),
                    name: tool_name,
                    rule_id,
                    tool_use_id: block.tool_call_id.clone(),
                    call_index: None,
                    arguments,
                });
            }
        }
    }

    /// Walk response/tool_calls rules in priority order; return the first
    /// matching rule whose action is `block` or whose `replace` regex
    /// actually rewrites the args — unless the call, a shell call that only
    /// applies a patch, meets a `block` rule as the patch tool
    /// (`tool_rules::patch_block`): that block is returned in place of a
    /// rewrite or an allow. `classify` rules surface their metadata
    /// elsewhere (via `classify_tool_call`) and don't gate the call.
    fn check_tool_policy(&self, block: &PendingBlock) -> PolicyDecision {
        use crate::config::tool_rules::{self, ActionKind, Phase, Scope, ToolCallResolver};

        let raw_tool_name = block.tool_name.as_deref().unwrap_or("");
        if raw_tool_name.is_empty() {
            return PolicyDecision::Allow;
        }
        let args: Option<serde_json::Value> = if !block.tool_arguments.is_empty() {
            serde_json::from_str(&block.tool_arguments).ok()
        } else {
            None
        };
        let model = self.request_meta.as_ref().map(|m| m.model.as_str());
        let app_id = self.request_meta.as_ref().and_then(|m| m.app_id.as_deref());
        // A call to a tool the request withheld is refused before the
        // answer's own rules are read (`Self::withheld_tools`).
        if let Some(withheld) = withheld_tool(
            &self.withheld_tools,
            self.mcp_tool_names.declared_name(raw_tool_name),
            args.as_ref(),
            app_id,
        ) {
            return PolicyDecision::Block {
                tool_name: raw_tool_name.to_string(),
                reason: Some(withheld.description.clone()),
                rule_id: withheld.rule_id.clone(),
                rule_title: Some(withheld.title.clone()),
            };
        }
        let opened = crate::config::tool_names::opened_arguments(raw_tool_name, args.as_ref(), app_id);
        let call = crate::config::tool_names::resolve_tool_call(
            raw_tool_name,
            opened.as_deref(),
            app_id,
            Some(&self.mcp_tool_names),
            Some(&self.tool_field_profiles),
        );
        let crate::config::tool_names::ToolName { local: tool_name, mcp_server, .. } = call.tool;
        let tool_id = self
            .tool_field_profiles
            .resolve_tool_id(tool_name, app_id, mcp_server)
            .map(|s| s.to_string());
        // The call's MCP server is the one its name resolves to — a gateway
        // tool's upstream, or the server a client-run tool's `mcp__` name
        // carries — so a server-filtered rule meets the call as it does on the
        // MCP path.
        let scoped: Vec<&tool_rules::Rule> = tool_rules::extract_for_each_tool(
            &self.tool_rules,
            Phase::Response,
            Scope::ToolCalls,
            tool_rules::RuleAxes {
                model,
                app_id,
                ..Default::default()
            },
        )
        .into_iter()
        .filter(|rule| tool_rules::applies_to_server(rule, mcp_server))
        .filter(|rule| !tool_rules::left_to_the_gateway(rule, &call.tool))
        .collect();
        let resolver = ToolCallResolver {
            name: tool_name,
            arguments: call.arguments.as_deref(),
            field_profiles: Some(&self.tool_field_profiles),
            app_id,
            mcp_server,
            tool_id: tool_id.as_deref(),
        };

        // Preserve the wire name for UI surfacing — operators want to see
        // the original (incl. mcp__ namespace), not the stripped local name
        // used for resolution.
        let blocked_by = |rule: &tool_rules::Rule| PolicyDecision::Block {
            tool_name: raw_tool_name.to_string(),
            reason: rule.description.clone(),
            rule_id: rule.id.clone(),
            rule_title: rule.title.clone(),
        };
        // A shell call that only applies a patch is also read as the patch
        // tool, and that reading can only add a block to this call's own
        // decision (`patch_block`) — read only once its own rules have not
        // blocked it.
        let patch_block = std::cell::OnceCell::new();
        let patch_block = || {
            *patch_block.get_or_init(|| tool_rules::patch_block(&scoped, &resolver))
        };
        // Nobody can be asked about any other call: the question is a block, read
        // before the rewrites so that none of them hides it.
        if let Some(rule) =
            scoped.iter().copied().find(|r| r.action.kind() == ActionKind::Ask && tool_rules::evaluate(r, &resolver))
        {
            return blocked_by(rule);
        }
        for rule in &scoped {
            let rule = *rule;
            if !tool_rules::evaluate(rule, &resolver) {
                continue;
            }
            match rule.action.kind() {
                ActionKind::Classify => continue,
                ActionKind::Ask => continue,
                ActionKind::Block => return blocked_by(rule),
                ActionKind::Replace if patch_block().is_some() => break,
                ActionKind::Replace => {
                    // Regex didn't match, is invalid or changes nothing: the
                    // next rule is tried.
                    let Some((new_args_string, modifications)) =
                        rewrite_arguments(rule, call.through, &block.tool_arguments, block.freeform)
                    else {
                        continue;
                    };
                    return PolicyDecision::Replace {
                        tool_name: raw_tool_name.to_string(),
                        rule_id: rule.id.clone(),
                        rule_title: rule.title.clone(),
                        rule_description: rule.description.clone(),
                        new_args_string,
                        modifications,
                    };
                }
                // Tool-definition rewrite actions don't apply at the
                // tool-call evaluation phase.
                ActionKind::Substitute | ActionKind::InterceptOnly => continue,
            }
        }
        match patch_block() {
            Some(rule) => blocked_by(rule),
            None => PolicyDecision::Allow,
        }
    }
}

/// The arguments on the wire once `rule` has rewritten the tool's, and what it
/// changed; `None` when it changes nothing. The tool's own are `through` wrappers
/// deep (`CallReading::through`): they alone are rewritten, where they are.
fn rewrite_arguments(
    rule: &crate::config::tool_rules::Rule,
    through: usize,
    on_wire: &str,
    freeform: bool,
) -> Option<(String, Vec<crate::proxy::content::ToolArgModification>)> {
    use crate::config::tool_rules::RuleAction;
    use serde_json::Value;

    if through > 0 {
        let mut wrapper: serde_json::Map<String, Value> = serde_json::from_str(on_wire).ok()?;
        let given = wrapper.get("arguments");
        // Arguments the model wrote as their JSON text stay text.
        let as_text = matches!(given, Some(Value::String(_)));
        let inner = match given {
            Some(Value::String(text)) => text.clone(),
            Some(value) => value.to_string(),
            None => String::new(),
        };
        let (new, modifications) = rewrite_arguments(rule, through - 1, &inner, false)?;
        let new = match serde_json::from_str(&new) {
            Ok(value) if !as_text => value,
            _ => Value::String(new),
        };
        wrapper.insert("arguments".to_string(), new);
        return Some((Value::Object(wrapper).to_string(), modifications));
    }
    let original = if on_wire.is_empty() { "{}" } else { on_wire };
    let new = crate::config::tool_rules::apply_replacement(&rule.action, original)?;
    if new == original {
        return None;
    }
    let modifications = diff_tool_args(original, &new, &rule.id);
    if modifications.is_empty() {
        return None;
    }
    // `drop` leaves an empty object: a protocol encoder needs JSON arguments.
    let new = match &rule.action {
        RuleAction::Replace { drop: true, .. } if freeform => {
            crate::api::domain_request::freeform_call_input("").to_string()
        }
        RuleAction::Replace { drop: true, .. } => "{}".to_string(),
        _ => new,
    };
    Some((new, modifications))
}

/// Compute per-field rewrites between two JSON-encoded args strings. When the
/// strings parse to objects, returns one `ToolArgModification` per top-level
/// key whose value changed. When they don't (non-object payload, parse error),
/// returns a single entry with field `<args>` carrying the before/after pair.
fn diff_tool_args(
    before_str: &str,
    after_str: &str,
    rule_id: &str,
) -> Vec<crate::proxy::content::ToolArgModification> {
    use serde_json::Value;
    let before: Value = serde_json::from_str(before_str).unwrap_or(Value::Null);
    let after: Value = serde_json::from_str(after_str).unwrap_or(Value::Null);
    if before == after {
        return Vec::new();
    }
    if let (Value::Object(b), Value::Object(a)) = (&before, &after) {
        let mut keys: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for k in b.keys() {
            keys.insert(k.as_str());
        }
        for k in a.keys() {
            keys.insert(k.as_str());
        }
        let mut out = Vec::new();
        for k in keys {
            let bv = b.get(k).cloned().unwrap_or(Value::Null);
            let av = a.get(k).cloned().unwrap_or(Value::Null);
            if bv != av {
                out.push(crate::proxy::content::ToolArgModification {
                    field: k.to_string(),
                    original: bv,
                    effective: av,
                    rule_id: rule_id.to_string(),
                    not_applied: false,
                });
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    vec![crate::proxy::content::ToolArgModification {
        field: "<args>".to_string(),
        original: before,
        effective: after,
        rule_id: rule_id.to_string(),
        not_applied: false,
    }]
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// What stands in for a held text or thinking block dropped because it outran
/// the analysis buffer.
fn overflow_notice() -> BufferedEvent {
    BufferedEvent {
        domain_event: Some(DomainEvent::TextDelta(
            "\n[Part of the response was withheld: it exceeded the safety analysis buffer and \
             could not be checked against active policy.]\n"
                .to_string(),
        )),
        raw_sse: None,
    }
}

/// The signature an Anthropic `signature_delta` frame carries, if it is one
/// and the signature is not empty. Read on every frame of a round, so a frame
/// that does not name the delta type is passed over unparsed.
pub(crate) fn thinking_signature(frame: &SseEvent) -> Option<String> {
    if frame.event_type.as_deref() != Some("content_block_delta") || !frame.data.contains("signature_delta") {
        return None;
    }
    let v = serde_json::from_str::<serde_json::Value>(&frame.data).ok()?;
    let delta = v.get("delta")?;
    if delta.get("type").and_then(|t| t.as_str()) != Some("signature_delta") {
        return None;
    }
    delta
        .get("signature")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Compute block interests from active programs and tool risk rules.
///
/// Buffering is required when EITHER a response-phase program is active
/// for a given block kind, OR a `phase=response, scope=tool_calls,
/// action=block` rule has any non-name conditions (i.e. it inspects args).
/// Pure-name response-phase blocks could be enforced inline, but we always
/// buffer tool blocks anyway when a response/tool_calls block rule exists so
/// the BlockAccumulator can attach the rule id and arguments to the audit
/// record consistently with the args-aware path.
pub fn compute_interests(
    active_programs: &[TransformProgram],
    tool_rules: &[crate::config::tool_rules::Rule],
    model_alias: Option<&str>,
    app_id: Option<&str>,
) -> BlockInterests {
    let response_programs: Vec<&TransformProgram> = active_programs
        .iter()
        .filter(|p| p.phase == "response")
        .filter(|p| p.applies_to_model(model_alias))
        .filter(|p| p.applies_to_app(app_id))
        .collect();

    let has_text_scripts = response_programs
        .iter()
        .any(|p| matches!(p.scope.as_str(), "global" | "text"));
    let has_tool_scripts = response_programs
        .iter()
        .any(|p| matches!(p.scope.as_str(), "global" | "tool"));
    let has_thinking_scripts = response_programs
        .iter()
        .any(|p| matches!(p.scope.as_str(), "global" | "thinking"));

    // Any response-phase tool_calls rule with action=block OR action=replace
    // forces tool-block buffering: the BlockAccumulator needs the complete
    // tool_use to evaluate args, attach rule id + arguments to the audit
    // record, or mutate args.
    let has_response_tool_rules = crate::config::tool_rules::extract_for_each_tool(
        tool_rules,
        crate::config::tool_rules::Phase::Response,
        crate::config::tool_rules::Scope::ToolCalls,
        crate::config::tool_rules::RuleAxes {
            model: model_alias,
            app_id,
            ..Default::default()
        },
    )
    .iter()
    .any(|r| {
        matches!(
            r.action.kind(),
            crate::config::tool_rules::ActionKind::Block
                | crate::config::tool_rules::ActionKind::Ask
                | crate::config::tool_rules::ActionKind::Replace
        )
    });

    BlockInterests {
        buffer_tool_blocks: has_tool_scripts || has_response_tool_rules,
        buffer_text_blocks: has_text_scripts,
        buffer_thinking_blocks: has_thinking_scripts,
    }
}

/// Extract response-phase programs applicable to the given model/app.
pub fn extract_response_programs(
    active_programs: &[TransformProgram],
    model_alias: Option<&str>,
    app_id: Option<&str>,
) -> Vec<TransformProgram> {
    active_programs
        .iter()
        .filter(|p| p.phase == "response")
        .filter(|p| p.applies_to_model(model_alias))
        .filter(|p| p.applies_to_app(app_id))
        .cloned()
        .collect()
}

/// Settle a non-streaming response's finish reason once policy has removed the
/// last tool call from it — the JSON counterpart of
/// `BlockAccumulator::settle_finish_reason`, and held to the same invariant:
/// a finish reason must not claim a tool call the response does not carry.
///
/// `field` / `claims` / `settled` are the per-wire spelling of that one rule
/// (`finish_reason` `tool_calls`→`stop` on Chat Completions, `stop_reason`
/// `tool_use`→`end_turn` on Anthropic Messages). Only rewrites when the value
/// is exactly the claim being retracted, so an upstream that stopped for some
/// other reason — `length`, `max_tokens` — keeps it.
fn settle_finish_reason_json(
    target: &mut serde_json::Value,
    field: &'static str,
    claims: &'static str,
    settled: &'static str,
) {
    if target.get(field).and_then(|v| v.as_str()) == Some(claims)
        && let Some(obj) = target.as_object_mut()
    {
        obj.insert(field.to_string(), serde_json::Value::String(settled.to_string()));
    }
}

/// Apply response-side tool policy to a non-streaming JSON response.
///
/// Removes blocked tool calls from the response JSON in place — a call the
/// answer-phase rules block, or one to a tool the request withheld
/// (`withheld_tools`, see [`BlockAccumulator::withheld_tools`]). The captured
/// `BlockedToolInfo` entries are the non-streaming counterpart of what the
/// `BlockAccumulator` stashes on the streaming path — they surface the tool
/// name, policy description, and the arguments the model actually attempted
/// so the admin-UI audit trail can show *what* was blocked (and not just
/// that *something* was blocked).
/// Returns the captured `BlockedToolInfo` list and a list of tool names that
/// were blocked. Callers feed the names into `BadgeBuilder::add_tool_blocked`
/// so the audit chip rolls up name + count.
#[expect(clippy::too_many_arguments)]
pub fn apply_response_policy_json(
    response_json: &mut serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
    tool_rules: &[crate::config::tool_rules::Rule],
    field_profiles: &crate::config::tool_rules::FieldProfileSet,
    mcp_names: &crate::config::tool_names::McpToolNames,
    model: Option<&str>,
    app_id: Option<&str>,
    withheld_tools: &[crate::proxy::content::BlockedToolInfo],
) -> (
    Vec<String>,
    Vec<crate::proxy::content::BlockedToolInfo>,
    Vec<crate::proxy::content::ToolArgModification>,
) {
    use crate::api::sse::ApiVersion;

    let mut blocked_names: Vec<String> = Vec::new();
    let mut blocked_notices: Vec<String> = Vec::new();
    let mut blocked_infos: Vec<crate::proxy::content::BlockedToolInfo> = Vec::new();
    let mut arg_mods: Vec<crate::proxy::content::ToolArgModification> = Vec::new();

    match upstream_version {
        ApiVersion::ChatCompletions => {
            // choices[].message.tool_calls[]
            if let Some(choices) = response_json
                .get_mut("choices")
                .and_then(|c| c.as_array_mut())
            {
                for (choice_at, choice) in choices.iter_mut().enumerate() {
                    if let Some(tool_calls) = choice
                        .get_mut("message")
                        .and_then(|m| m.get_mut("tool_calls"))
                        .and_then(|tc| tc.as_array_mut())
                    {
                        // A call's place among the calls the row records: the
                        // first choice's, before policy runs.
                        let mut position: u32 = 0;
                        tool_calls.retain_mut(|tc| {
                            // A function call or a custom (freeform) one
                            // (`tool_call_item`).
                            let Some(call) = crate::api::domain::tool_call_item(tc) else {
                                return true;
                            };
                            let call_index = (choice_at == 0).then_some(position);
                            position += 1;
                            let name = call.name.to_string();
                            let tool_use_id = call.call_id.map(str::to_string);
                            let args_str = call.arguments;
                            let args: Option<serde_json::Value> =
                                serde_json::from_str(&args_str).ok();
                            match evaluate_response_tool_call_policy(
                                tool_rules,
                                withheld_tools,
                                field_profiles,
                                mcp_names,
                                model,
                                app_id,
                                &name,
                                &args_str,
                                args.as_ref(),
                            ) {
                                ToolCallPolicy::Allow => true,
                                ToolCallPolicy::Replace { new_args_str, modifications, .. } => {
                                    // A Chat call is never a built-in tool's: it is always written.
                                    let _ = crate::api::domain::set_tool_call_arguments(tc, &new_args_str);
                                    arg_mods.extend(modifications);
                                    tracing::info!(
                                        tool_name = %name,
                                        "non-streaming: response tool args rewritten by policy"
                                    );
                                    true
                                }
                                ToolCallPolicy::Block { rule_id, title, description } => {
                                    blocked_names.push(name.clone());
                                    blocked_notices.push(format!("[Tool call to `{name}` was blocked by policy: {description}]"));
                                    blocked_infos.push(crate::proxy::content::BlockedToolInfo {
                                        not_applied: false,
                                        name: name.clone(),
                                        title,
                                        description,
                                        rule_id,
                                        tool_use_id,
                                        call_index,
                                        arguments: args.clone().or_else(|| {
                                            if args_str.is_empty() {
                                                None
                                            } else {
                                                Some(serde_json::Value::String(args_str.clone()))
                                            }
                                        }),
                                    });
                                    tracing::info!(
                                        tool_name = %name,
                                        "non-streaming: response tool call blocked by policy"
                                    );
                                    false
                                }
                            }
                        });
                    }
                    // If all tool calls were blocked, inject a text notice so the client sees something.
                    let mut settle_finish = false;
                    if !blocked_notices.is_empty() {
                        let msg = choice.get_mut("message");
                        if let Some(msg) = msg {
                            // Appended: a chunk-array `content` holds the
                            // model's text and reasoning, which the notice
                            // must not replace.
                            crate::api::chat::append_content_text(msg, &blocked_notices.join("\n"));
                            // An emptied `tool_calls` must not survive as `[]`:
                            // a client testing the key's presence reads an empty
                            // array as "there are calls to run".
                            if msg
                                .get("tool_calls")
                                .and_then(|tc| tc.as_array())
                                .is_some_and(|a| a.is_empty())
                                && let Some(obj) = msg.as_object_mut()
                            {
                                obj.remove("tool_calls");
                                settle_finish = true;
                            }
                        }
                    }
                    // Settled after the `message` borrow ends — see
                    // `settle_finish_reason_json`.
                    if settle_finish {
                        settle_finish_reason_json(choice, "finish_reason", "tool_calls", "stop");
                    }
                }
            }
        }
        ApiVersion::AnthropicMessages => {
            // Settled after the `content` borrow ends — see `settle_finish_reason_json`.
            let mut settle_stop_reason = false;
            // content[] where type=tool_use
            if let Some(content) = response_json
                .get_mut("content")
                .and_then(|c| c.as_array_mut())
            {
                // A call's place among the answer's `tool_use` blocks.
                let mut position: u32 = 0;
                content.retain_mut(|block| {
                    let block_type = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if block_type != "tool_use" {
                        return true;
                    }
                    let call_index = Some(position);
                    position += 1;
                    let name = block
                        .get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .to_string();
                    let tool_use_id = block
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let args = block.get("input").cloned();
                    let args_str = args
                        .as_ref()
                        .map(|v| serde_json::to_string(v).unwrap_or_default())
                        .unwrap_or_default();
                    match evaluate_response_tool_call_policy(
                        tool_rules,
                        withheld_tools,
                        field_profiles,
                        mcp_names,
                        model,
                        app_id,
                        &name,
                        &args_str,
                        args.as_ref(),
                    ) {
                        ToolCallPolicy::Allow => true,
                        ToolCallPolicy::Replace { new_args_str, modifications, .. } => {
                            // Anthropic `input` is an object — parse the
                            // rewritten args back to JSON. If parse fails
                            // (operator's regex produced invalid JSON), skip
                            // the rewrite and let it pass through.
                            if let Ok(new_input) =
                                serde_json::from_str::<serde_json::Value>(&new_args_str)
                                && let Some(obj) = block.as_object_mut()
                            {
                                obj.insert("input".to_string(), new_input);
                                arg_mods.extend(modifications);
                            } else {
                                tracing::warn!(
                                    tool_name = %name,
                                    "non-streaming Anthropic: replace produced invalid JSON args, skipped"
                                );
                            }
                            true
                        }
                        ToolCallPolicy::Block { rule_id, title, description } => {
                            blocked_names.push(name.clone());
                            blocked_notices.push(format!("[Tool call to `{name}` was blocked by policy: {description}]"));
                            blocked_infos.push(crate::proxy::content::BlockedToolInfo {
                                not_applied: false,
                                name: name.clone(),
                                title,
                                description,
                                rule_id,
                                tool_use_id,
                                call_index,
                                arguments: args,
                            });
                            false
                        }
                    }
                });
                // Inject text notice for blocked tool calls.
                if !blocked_notices.is_empty() {
                    settle_stop_reason = !content
                        .iter()
                        .any(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_use"));
                    content.push(serde_json::json!({
                        "type": "text",
                        "text": blocked_notices.join("\n"),
                    }));
                }
            }
            if settle_stop_reason {
                settle_finish_reason_json(response_json, "stop_reason", "tool_use", "end_turn");
            }
        }
        ApiVersion::GoogleGemini => {
            // candidates[0].content.parts[] where part has functionCall
            if let Some(parts) = response_json
                .get_mut("candidates")
                .and_then(|c| c.as_array_mut())
                .and_then(|a| a.first_mut())
                .and_then(|c| c.get_mut("content"))
                .and_then(|c| c.get_mut("parts"))
                .and_then(|p| p.as_array_mut())
            {
                // A call's place among the candidate's `functionCall` parts.
                let mut position: u32 = 0;
                parts.retain_mut(|part| {
                    let Some(fc) = part.get("functionCall") else {
                        return true; // keep non-functionCall parts
                    };
                    let call_index = Some(position);
                    position += 1;
                    let name = fc
                        .get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .to_string();
                    // A Gemini call's `id` is optional; without one its place
                    // (`call_index`) is what tells it from a sibling.
                    let tool_use_id = fc.get("id").and_then(|v| v.as_str()).map(str::to_string);
                    let gemini_args = fc.get("args").cloned();
                    let args_str = gemini_args
                        .as_ref()
                        .map(|a| serde_json::to_string(a).unwrap_or_default())
                        .unwrap_or_default();
                    let args: Option<serde_json::Value> = serde_json::from_str(&args_str).ok();
                    match evaluate_response_tool_call_policy(
                        tool_rules,
                        withheld_tools,
                        field_profiles,
                        mcp_names,
                        model,
                        app_id,
                        &name,
                        &args_str,
                        args.as_ref(),
                    ) {
                        ToolCallPolicy::Allow => true,
                        ToolCallPolicy::Replace { new_args_str, modifications, .. } => {
                            if let Ok(new_args_v) =
                                serde_json::from_str::<serde_json::Value>(&new_args_str)
                                && let Some(fc_mut) = part
                                    .get_mut("functionCall")
                                    .and_then(|f| f.as_object_mut())
                            {
                                fc_mut.insert("args".to_string(), new_args_v);
                                arg_mods.extend(modifications);
                            } else {
                                tracing::warn!(
                                    tool_name = %name,
                                    "non-streaming Gemini: replace produced invalid JSON args, skipped"
                                );
                            }
                            true
                        }
                        ToolCallPolicy::Block { rule_id, title, description } => {
                            blocked_names.push(name.clone());
                            blocked_notices.push(format!("[Tool call to `{name}` was blocked by policy: {description}]"));
                            blocked_infos.push(crate::proxy::content::BlockedToolInfo {
                                not_applied: false,
                                name: name.clone(),
                                title,
                                description,
                                rule_id,
                                tool_use_id,
                                call_index,
                                arguments: gemini_args,
                            });
                            false
                        }
                    }
                });
                // Same notice the other three wires get. Gemini needs no finish
                // reason settled: its `FinishReason` has no value meaning "the
                // model called a function" (a function call is read from the
                // parts), so removing the part is the whole edit.
                if !blocked_notices.is_empty() {
                    parts.push(serde_json::json!({ "text": blocked_notices.join("\n") }));
                }
            }
        }
        ApiVersion::Responses => {
            // output[] items calling a tool: function calls and custom
            // (freeform) tool calls alike (`tool_call_item`).
            if let Some(output) = response_json
                .get_mut("output")
                .and_then(|o| o.as_array_mut())
            {
                // A call's place among the client calls the row records: a
                // call the server ran is none.
                let mut position: u32 = 0;
                output.retain_mut(|item| {
                    // A built-in call goes on carrying only the payload read.
                    if let Some(builtin) = crate::api::domain::ClientBuiltin::of_item(item) {
                        builtin.keep_read_payload_only(item);
                    }
                    let Some(call) = crate::api::domain::tool_call_item(item) else {
                        return true;
                    };
                    // As the row records a client call (`extract_upstream_response`).
                    let recorded = item
                        .get("type")
                        .and_then(|t| t.as_str())
                        .is_some_and(crate::api::domain::is_client_call_item);
                    let call_index = recorded.then_some(position);
                    position += u32::from(recorded);
                    let name = call.name.to_string();
                    let tool_use_id = call.call_id.map(str::to_string);
                    let args_str = call.arguments;
                    let args: Option<serde_json::Value> = serde_json::from_str(&args_str).ok();
                    match evaluate_response_tool_call_policy(
                        tool_rules,
                        withheld_tools,
                        field_profiles,
                        mcp_names,
                        model,
                        app_id,
                        &name,
                        &args_str,
                        args.as_ref(),
                    ) {
                        ToolCallPolicy::Allow => true,
                        ToolCallPolicy::Replace { rule_id: replace_rule_id, new_args_str, modifications } => {
                            if crate::api::domain::set_tool_call_arguments(item, &new_args_str) {
                                arg_mods.extend(modifications);
                                return true;
                            }
                            // A built-in tool's payload cannot take arguments
                            // that are not JSON: the call is not left standing
                            // as if rewritten, it is removed.
                            let description = "the rewritten arguments could not be written into the call".to_string();
                            blocked_names.push(name.clone());
                            blocked_notices.push(format!("[Tool call to `{name}` was blocked by policy: {description}]"));
                            blocked_infos.push(crate::proxy::content::BlockedToolInfo {
                                not_applied: false,
                                name: name.clone(),
                                title: format!("Response tool blocked: {name}"),
                                description,
                                rule_id: replace_rule_id,
                                tool_use_id,
                                call_index,
                                arguments: args.clone(),
                            });
                            false
                        }
                        ToolCallPolicy::Block { rule_id, title, description } => {
                            blocked_names.push(name.clone());
                            blocked_notices.push(format!("[Tool call to `{name}` was blocked by policy: {description}]"));
                            blocked_infos.push(crate::proxy::content::BlockedToolInfo {
                                not_applied: false,
                                name: name.clone(),
                                title,
                                description,
                                rule_id,
                                tool_use_id,
                                call_index,
                                arguments: args.clone().or_else(|| {
                                    if args_str.is_empty() {
                                        None
                                    } else {
                                        Some(serde_json::Value::String(args_str.clone()))
                                    }
                                }),
                            });
                            false
                        }
                    }
                });
                // Inject text notice for blocked tool calls.
                if !blocked_notices.is_empty() {
                    output.push(serde_json::json!({
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": blocked_notices.join("\n")}],
                    }));
                }
            }
        }
    }

    (blocked_names, blocked_infos, arg_mods)
}

/// Walk a non-streaming upstream JSON response and collect every `tool_use`
/// block whose name matches an `InterceptBinding` (by `replaced_name OR
/// original_name`, mirroring `BlockAccumulator::intercept_binding_for`).
///
/// Returns:
///   - `Vec<PendingInterceptedCall>` — entries the agent loop will dispatch.
///   - `real_tool_use_present` — true when at least one tool_use *not* matched
///     by a binding was present (mixed-pending detection).
///
/// Read-only — does not mutate the JSON. Pair with
/// `splice_intercepted_from_response_json` to actually remove the matched
/// blocks before returning to the client.
pub fn extract_pending_intercepts_from_response_json(
    response_json: &serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
    bindings: &[crate::proxy::content::InterceptBinding],
) -> (Vec<PendingInterceptedCall>, bool) {
    let (pending, real) = extract_round_calls(response_json, upstream_version, bindings);
    (pending, !real.is_empty())
}

/// A call of a whole answer's round that no substitution binding takes — the
/// client's to run.
#[derive(Debug, Clone)]
pub struct RoundRealCall {
    /// A Gemini call part's `thoughtSignature`.
    pub thought_signature: Option<String>,
    /// A Responses built-in tool's call (`tool_call_item`'s `builtin`).
    pub builtin: bool,
}

/// [`extract_pending_intercepts_from_response_json`], with the round's real
/// calls themselves rather than whether there is one.
pub fn extract_round_calls(
    response_json: &serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
    bindings: &[crate::proxy::content::InterceptBinding],
) -> (Vec<PendingInterceptedCall>, Vec<RoundRealCall>) {
    use crate::api::sse::ApiVersion;

    let find_binding = |tool_name: &str| -> Option<&crate::proxy::content::InterceptBinding> {
        bindings
            .iter()
            .find(|b| b.replaced_name == tool_name || b.original_name == tool_name)
    };

    let mut pending: Vec<PendingInterceptedCall> = Vec::new();
    let mut real: Vec<RoundRealCall> = Vec::new();

    match upstream_version {
        ApiVersion::ChatCompletions => {
            if let Some(choices) = response_json.get("choices").and_then(|c| c.as_array()) {
                for choice in choices.iter() {
                    if let Some(tool_calls) = choice
                        .get("message")
                        .and_then(|m| m.get("tool_calls"))
                        .and_then(|tc| tc.as_array())
                    {
                        for (idx, tc) in tool_calls.iter().enumerate() {
                            let Some(call) = crate::api::domain::tool_call_item(tc) else {
                                continue;
                            };
                            let name = call.name;
                            let Some(binding) = find_binding(&name) else {
                                if !name.is_empty() {
                                    real.push(RoundRealCall {
                                        thought_signature: None,
                                        builtin: false,
                                    });
                                }
                                continue;
                            };
                            pending.push(PendingInterceptedCall {
                                binding: binding.clone(),
                                tool_use_id: call.call_id.map(str::to_string),
                                tool_name: name.to_string(),
                                tool_call_index: idx,
                                arguments_json: call.arguments,
                                thought_signature: None,
                                blocked: None,
                            });
                        }
                    }
                }
            }
        }
        ApiVersion::AnthropicMessages => {
            if let Some(content) = response_json.get("content").and_then(|c| c.as_array()) {
                for (idx, block) in content.iter().enumerate() {
                    let block_type = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if block_type != "tool_use" {
                        continue;
                    }
                    let name = block.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    let Some(binding) = find_binding(name) else {
                        if !name.is_empty() {
                            real.push(RoundRealCall {
                                thought_signature: None,
                                builtin: false,
                            });
                        }
                        continue;
                    };
                    let tool_use_id = block
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let arguments_json = block
                        .get("input")
                        .map(|v| serde_json::to_string(v).unwrap_or_default())
                        .unwrap_or_default();
                    pending.push(PendingInterceptedCall {
                        binding: binding.clone(),
                        tool_use_id,
                        tool_name: name.to_string(),
                        tool_call_index: idx,
                        arguments_json,
                        thought_signature: None,
                        blocked: None,
                    });
                }
            }
        }
        ApiVersion::Responses => {
            if let Some(output) = response_json.get("output").and_then(|o| o.as_array()) {
                for (idx, item) in output.iter().enumerate() {
                    let Some(call) = crate::api::domain::tool_call_item(item) else {
                        continue;
                    };
                    let name = call.name;
                    // A built-in tool's call is the client's to run, whatever
                    // its name: no substitution binding takes it.
                    let binding = if call.builtin.is_some() { None } else { find_binding(&name) };
                    let Some(binding) = binding else {
                        if !name.is_empty() {
                            real.push(RoundRealCall {
                                thought_signature: None,
                                builtin: call.builtin.is_some(),
                            });
                        }
                        continue;
                    };
                    pending.push(PendingInterceptedCall {
                        binding: binding.clone(),
                        tool_use_id: call.call_id.map(str::to_string),
                        tool_name: name.to_string(),
                        tool_call_index: idx,
                        arguments_json: call.arguments,
                        thought_signature: None,
                        blocked: None,
                    });
                }
            }
        }
        ApiVersion::GoogleGemini => {
            if let Some(parts) = response_json
                .get("candidates")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(|p| p.as_array())
            {
                for (idx, part) in parts.iter().enumerate() {
                    let Some(fc) = part.get("functionCall") else {
                        continue;
                    };
                    let name = fc.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    // A Gemini call's id is optional; the gateway gives one to
                    // a call with none before this reads it (`call_ids`).
                    let tool_use_id = fc.get("id").and_then(|v| v.as_str()).filter(|id| !id.is_empty()).map(str::to_string);
                    let arguments_json = fc
                        .get("args")
                        .map(|v| serde_json::to_string(v).unwrap_or_default())
                        .unwrap_or_default();
                    let thought_signature = part.get("thoughtSignature").and_then(|s| s.as_str()).map(str::to_string);
                    let Some(binding) = find_binding(name) else {
                        if !name.is_empty() {
                            real.push(RoundRealCall {
                                thought_signature,
                                builtin: false,
                            });
                        }
                        continue;
                    };
                    pending.push(PendingInterceptedCall {
                        binding: binding.clone(),
                        tool_use_id,
                        tool_name: name.to_string(),
                        tool_call_index: idx,
                        arguments_json,
                        thought_signature,
                        blocked: None,
                    });
                }
            }
        }
    }

    (pending, real)
}

/// Whether the answer's tool policy can act on a call at all: a
/// `response × tool_calls` rule that blocks or rewrites applies to this model
/// and app, or the request withheld a tool. Every whole-answer pass is gated
/// on it, so none walks or copies an answer the policy cannot change.
pub fn response_tool_policy_acts(
    tool_rules: &[crate::config::tool_rules::Rule],
    model: Option<&str>,
    app_id: Option<&str>,
    withheld_tools: &[crate::proxy::content::BlockedToolInfo],
) -> bool {
    use crate::config::tool_rules::{self, ActionKind};
    !withheld_tools.is_empty()
        || tool_rules::extract_for_each_tool(
            tool_rules,
            tool_rules::Phase::Response,
            tool_rules::Scope::ToolCalls,
            tool_rules::RuleAxes { model, app_id, ..Default::default() },
        )
        .iter()
        .any(|r| matches!(r.action.kind(), ActionKind::Block | ActionKind::Ask | ActionKind::Replace))
}

/// The calls the answer's tool policy removes from a whole answer's round when
/// it removes every real call of it.
pub struct RealCallsRemoved {
    pub blocked_names: Vec<String>,
    pub blocked_infos: Vec<crate::proxy::content::BlockedToolInfo>,
    /// Some call's arguments were healed before the policy read them.
    pub healed: bool,
}

/// Decide a substitution round's real calls by the answer's tool policy: the
/// pass that removes calls from a whole answer ([`apply_response_policy_json`],
/// over the arguments as healed when `heal`), run on a copy of the round
/// without its intercepted calls. `Some` when the round has a real call and
/// the pass removes every one — the round is then continued without them, as
/// a stream's accumulator leaves them out, rather than handed to the client
/// with nothing to answer. `None` when a real call survives, when there is
/// none, when the policy cannot act ([`response_tool_policy_acts`]), when one
/// is a Responses built-in tool's, and when one carries a Gemini thought
/// signature (a continuation without the signed call may be refused).
#[expect(clippy::too_many_arguments)]
pub fn real_calls_the_policy_removes(
    response_json: &serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
    bindings: &[crate::proxy::content::InterceptBinding],
    tool_rules: &[crate::config::tool_rules::Rule],
    field_profiles: &crate::config::tool_rules::FieldProfileSet,
    mcp_names: &crate::config::tool_names::McpToolNames,
    model: Option<&str>,
    app_id: Option<&str>,
    withheld_tools: &[crate::proxy::content::BlockedToolInfo],
    heal: bool,
) -> Option<RealCallsRemoved> {
    if !response_tool_policy_acts(tool_rules, model, app_id, withheld_tools) {
        return None;
    }
    let (_, real) = extract_round_calls(response_json, upstream_version, bindings);
    if real.is_empty() || real.iter().any(|c| c.builtin || c.thought_signature.is_some()) {
        return None;
    }
    let mut real_only = response_json.clone();
    splice_intercepted_from_response_json(&mut real_only, upstream_version, bindings);
    let healed = heal && crate::pipeline::healing::heal_tool_call_arguments_json(&mut real_only, upstream_version);
    let (blocked_names, blocked_infos, _) = apply_response_policy_json(
        &mut real_only,
        upstream_version,
        tool_rules,
        field_profiles,
        mcp_names,
        model,
        app_id,
        withheld_tools,
    );
    if !extract_round_calls(&real_only, upstream_version, bindings).1.is_empty() {
        return None;
    }
    // This round is not the answer the row keeps: a place in it names no call there.
    let blocked_infos = blocked_infos
        .into_iter()
        .map(|info| crate::proxy::content::BlockedToolInfo { call_index: None, ..info })
        .collect();
    Some(RealCallsRemoved { blocked_names, blocked_infos, healed })
}

/// Remove every `tool_use` block whose name matches an `InterceptBinding`
/// from the upstream JSON response. Mirrors the streaming path's
/// buffered-discard for substituted blocks (Decision #1: invisibility).
///
/// Used at cap-hit, executor-error, forward-error, and similar bail paths
/// where the round's upstream response is about to be returned to the
/// client. On the success path we don't splice — we re-issue and use the
/// next round's upstream response, which the model has already moved past
/// the intercepted tool_use in.
pub fn splice_intercepted_from_response_json(
    response_json: &mut serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
    bindings: &[crate::proxy::content::InterceptBinding],
) {
    use crate::api::sse::ApiVersion;

    if bindings.is_empty() {
        return;
    }
    let matches = |tool_name: &str| -> bool {
        bindings
            .iter()
            .any(|b| b.replaced_name == tool_name || b.original_name == tool_name)
    };

    match upstream_version {
        ApiVersion::ChatCompletions => {
            if let Some(choices) = response_json
                .get_mut("choices")
                .and_then(|c| c.as_array_mut())
            {
                for choice in choices.iter_mut() {
                    if let Some(tool_calls) = choice
                        .get_mut("message")
                        .and_then(|m| m.get_mut("tool_calls"))
                        .and_then(|tc| tc.as_array_mut())
                    {
                        tool_calls.retain(|tc| {
                            crate::api::domain::tool_call_item(tc).is_none_or(|call| !matches(&call.name))
                        });
                        // If we emptied the array, Chat Completions still
                        // expects either an absent field or an empty list.
                        // Drop the field so a downstream parser doesn't
                        // see [] when the model wasn't trying to call any
                        // tool.
                        if tool_calls.is_empty()
                            && let Some(msg) = choice.get_mut("message").and_then(|m| m.as_object_mut())
                        {
                            msg.remove("tool_calls");
                        }
                    }
                }
            }
        }
        ApiVersion::AnthropicMessages => {
            if let Some(content) = response_json
                .get_mut("content")
                .and_then(|c| c.as_array_mut())
            {
                content.retain(|block| {
                    if block.get("type").and_then(|t| t.as_str()) != Some("tool_use") {
                        return true;
                    }
                    let name = block.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    !matches(name)
                });
            }
        }
        ApiVersion::Responses => {
            if let Some(output) = response_json
                .get_mut("output")
                .and_then(|o| o.as_array_mut())
            {
                output.retain(|item| {
                    crate::api::domain::tool_call_item(item)
                        .is_none_or(|call| call.builtin.is_some() || !matches(&call.name))
                });
            }
        }
        ApiVersion::GoogleGemini => {
            if let Some(parts) = response_json
                .get_mut("candidates")
                .and_then(|c| c.as_array_mut())
                .and_then(|a| a.first_mut())
                .and_then(|c| c.get_mut("content"))
                .and_then(|c| c.get_mut("parts"))
                .and_then(|p| p.as_array_mut())
            {
                parts.retain(|part| {
                    let Some(fc) = part.get("functionCall") else {
                        return true;
                    };
                    let name = fc.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    !matches(name)
                });
            }
        }
    }
}

/// Inject a synthetic text block at the tail of the upstream JSON response.
/// Used at cap-hit / error bail paths so the client doesn't see an empty or
/// tool-only response after the agent loop scrubbed the intercepted
/// `tool_use` blocks.
pub fn inject_substitution_marker_text(
    response_json: &mut serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
    marker: &str,
) {
    use crate::api::sse::ApiVersion;
    match upstream_version {
        ApiVersion::ChatCompletions => {
            if let Some(choices) = response_json
                .get_mut("choices")
                .and_then(|c| c.as_array_mut())
                && let Some(choice) = choices.first_mut()
                && let Some(msg) = choice.get_mut("message")
            {
                crate::api::chat::append_content_text(msg, marker);
            }
        }
        ApiVersion::AnthropicMessages => {
            if let Some(content) = response_json
                .get_mut("content")
                .and_then(|c| c.as_array_mut())
            {
                content.push(serde_json::json!({
                    "type": "text",
                    "text": marker,
                }));
            }
        }
        ApiVersion::Responses => {
            if let Some(output) = response_json
                .get_mut("output")
                .and_then(|o| o.as_array_mut())
            {
                output.push(serde_json::json!({
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": marker}],
                }));
            }
        }
        ApiVersion::GoogleGemini => {
            if let Some(parts) = response_json
                .get_mut("candidates")
                .and_then(|c| c.as_array_mut())
                .and_then(|a| a.first_mut())
                .and_then(|c| c.get_mut("content"))
                .and_then(|c| c.get_mut("parts"))
                .and_then(|p| p.as_array_mut())
            {
                parts.push(serde_json::json!({"text": marker}));
            }
        }
    }
}

/// A non-streaming upstream response's assistant turn as its model produced
/// it, for the next substitution round's splice
/// (`DomainRequest::append_assistant_round`): each signed `thinking` block and
/// each `redacted_thinking` block unchanged, each text block as written, and
/// where each `tool_use` stands, in order. Mirrors the streaming loop's
/// `RoundCapture`: a replayed thinking block is bound to the turn as it was
/// produced, so the splice carries it only where the turn it rebuilds — from
/// the text before the first `tool_use` ([`extract_preamble_from_response_json`])
/// and the calls — is that turn. Only Anthropic seals its thinking, so every
/// other protocol's response yields no parts, and the splice takes its default
/// layout.
pub fn extract_round_parts_from_response_json(
    response_json: &serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
) -> Vec<crate::api::domain_request::RoundPart> {
    use crate::api::domain_request::{DomainContentBlock, RoundPart};
    if upstream_version != crate::api::sse::ApiVersion::AnthropicMessages {
        return Vec::new();
    }
    let Some(content) = response_json.get("content").and_then(|c| c.as_array()) else {
        return Vec::new();
    };
    let mut parts = Vec::new();
    for block in content {
        match block.get("type").and_then(|t| t.as_str()) {
            Some("thinking") => {
                if let Some(signature) = block.get("signature").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) {
                    parts.push(RoundPart::Thinking(DomainContentBlock::Thinking {
                        thinking: block.get("thinking").and_then(|t| t.as_str()).unwrap_or_default().to_string(),
                        signature: Some(signature.to_string()),
                        signed_by: Some(crate::api::sse::ApiVersion::AnthropicMessages),
                    }));
                }
            }
            Some("redacted_thinking") => parts.push(RoundPart::Thinking(DomainContentBlock::Unknown { value: block.clone() })),
            Some("text") => parts.push(RoundPart::Text(
                block.get("text").and_then(|t| t.as_str()).unwrap_or_default().to_string(),
            )),
            Some("tool_use") => {
                parts.push(RoundPart::Call(block.get("id").and_then(|i| i.as_str()).map(str::to_string)));
            }
            _ => {}
        }
    }
    parts
}

/// The sealed thinking of one round of an Anthropic upstream's whole-body
/// answer, each block as the upstream wrote it: a `thinking` block that
/// carries its signature, and every `redacted_thinking` block. Empty for any
/// other upstream, whose reasoning carries no seal to hand back.
pub fn round_sealed_thinking_blocks(
    response_json: &serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
) -> Vec<serde_json::Value> {
    if upstream_version != crate::api::sse::ApiVersion::AnthropicMessages {
        return Vec::new();
    }
    let Some(content) = response_json.get("content").and_then(|c| c.as_array()) else {
        return Vec::new();
    };
    content
        .iter()
        .filter(|block| match block.get("type").and_then(|t| t.as_str()) {
            Some("thinking") => block.get("signature").and_then(|s| s.as_str()).is_some_and(|s| !s.is_empty()),
            Some("redacted_thinking") => true,
            _ => false,
        })
        .cloned()
        .collect()
}

/// Extract the assistant's text content that precedes the *first* tool_use
/// block in a non-streaming upstream JSON response. Mirrors
/// `capture_preamble` on the streaming side: the model's pre-tool reasoning
/// must reach the upstream's view of the conversation in the next
/// substitution round so the model can reference its own statement, but
/// post-tool text is dropped (folding it into the leading preamble would
/// falsify the original `Text → ToolUse → Text` ordering).
///
/// Anthropic / Responses / Gemini interleave text and tool blocks in their
/// content/output arrays — preamble is everything before the first tool
/// block. Chat Completions has a separate `content` string and
/// `tool_calls` array, so the entire `content` field is preamble.
pub fn extract_preamble_from_response_json(
    response_json: &serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
) -> String {
    use crate::api::sse::ApiVersion;
    match upstream_version {
        ApiVersion::ChatCompletions => {
            response_json
                .get("choices")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("message"))
                .map(|m| {
                    // The model's refusal follows its text, set apart as the
                    // record and a streamed round set it.
                    crate::proxy::content::with_refusal(
                        crate::api::chat::content_text(m.get("content")).unwrap_or_default().into_owned(),
                        crate::api::chat::message_refusal(m).unwrap_or_default(),
                    )
                })
                .unwrap_or_default()
        }
        ApiVersion::AnthropicMessages => {
            let mut preamble = String::new();
            if let Some(content) = response_json.get("content").and_then(|c| c.as_array()) {
                for block in content.iter() {
                    let bt = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if bt == "tool_use" {
                        break;
                    }
                    if bt == "text"
                        && let Some(t) = block.get("text").and_then(|t| t.as_str())
                    {
                        preamble.push_str(t);
                    }
                }
            }
            preamble
        }
        ApiVersion::Responses => {
            let mut preamble = String::new();
            let mut in_refusal = false;
            if let Some(output) = response_json.get("output").and_then(|o| o.as_array()) {
                for item in output.iter() {
                    let it = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if crate::api::domain::tool_call_item(item).is_some() {
                        break;
                    }
                    if it == "message"
                        && let Some(parts) = item.get("content").and_then(|c| c.as_array())
                    {
                        // Its text and the model's refusal, each switch between
                        // the two set apart as a streamed round sets it.
                        for part in parts.iter() {
                            let (piece, refusal) = match crate::api::responses::refusal_part_text(part) {
                                Some(r) => (r, true),
                                None if part.get("type").and_then(|t| t.as_str()) == Some("output_text") => {
                                    match part.get("text").and_then(|t| t.as_str()) {
                                        Some(t) => (t, false),
                                        None => continue,
                                    }
                                }
                                None => continue,
                            };
                            if refusal != in_refusal && !preamble.is_empty() {
                                preamble.push_str("\n\n");
                            }
                            in_refusal = refusal;
                            preamble.push_str(piece);
                        }
                    }
                }
            }
            preamble
        }
        ApiVersion::GoogleGemini => {
            let mut preamble = String::new();
            if let Some(parts) = response_json
                .get("candidates")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(|p| p.as_array())
            {
                for part in parts.iter() {
                    if part.get("functionCall").is_some() {
                        break;
                    }
                    if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
                        preamble.push_str(t);
                    }
                }
            }
            preamble
        }
    }
}

/// One substitution round's visible-mode artifact for the non-streaming
/// agent loop. Captured *before* re-issuing each round so the final-body
/// splice can reconstruct the full conversation flow as the client would
/// have seen it had the upstream natively executed the server-tool.
///
/// Mirrors the streaming visible-mode path in `response_pipeline.rs`, where
/// `ServerToolCallDelta` + `ServerToolResult|Error` events are emitted
/// per-round. Non-streaming has no event channel, so we accumulate the same
/// information per-round and inject native wire blocks once at the end via
/// `inject_visible_mode_blocks_into_response_json`.
#[derive(Debug, Clone)]
pub struct VisibleModeRound {
    /// Model text emitted *before* the first tool_use in this round
    /// (already byte-capped + UTF-8-safe by the caller). Empty string when
    /// the model went straight to a tool call with no preamble.
    pub preamble: String,
    /// The round's sealed thinking, whole and in order: each signed
    /// `thinking` block and each `redacted_thinking` block of an Anthropic
    /// upstream's round ([`round_sealed_thinking_blocks`]). Rendered ahead of
    /// the preamble, as the streaming path emits them: Anthropic refuses a
    /// manual-thinking turn handed back without the thinking it sealed.
    pub thinking: Vec<serde_json::Value>,
    /// Visible-mode calls dispatched this round, in order. Each entry is
    /// the upstream's intercepted `tool_use` plus the dispatched outcome.
    pub calls: Vec<VisibleModeCall>,
}

#[derive(Debug, Clone)]
pub struct VisibleModeCall {
    /// Stable id matching the streaming path: prefers the upstream's own
    /// `tool_use.id` when carried, falling back to
    /// `tu_sub_<request_id>_<index>`. Pairs the synthesised call
    /// block with its result block.
    pub tool_use_id: String,
    /// Original `server_type` the client requested
    /// (`web_search_20250305`, `web_search_preview`, `google_search`).
    pub server_type: String,
    /// Canonical executor name (`web_search` / `web_fetch`).
    pub name: String,
    /// Parsed call arguments. `Null` if the upstream emitted no args.
    pub input: serde_json::Value,
    /// Dispatch outcome — projected to native wire shape per protocol.
    pub outcome: VisibleModeOutcome,
    /// The [`crate::web::replay_seal`] of what the upstream model was sent
    /// for a successful call, carried where the protocol's result block has
    /// an opaque member (Anthropic `web_search_result.encrypted_content`).
    pub sealed: Option<String>,
}

#[derive(Debug, Clone)]
pub enum VisibleModeOutcome {
    /// Dispatch succeeded; carries the JSON content
    /// (`SearchResult`/`FetchResult`/opaque) returned by
    /// `WebService::dispatch_intercept`.
    Success(serde_json::Value),
    /// Dispatch failed; carries the failure as a model is told it
    /// (`WebError::model_code`). Renderers project to protocol-native error
    /// blocks, each in its own vocabulary (Anthropic
    /// `web_search_tool_result_error`, Responses `web_search_call.status =
    /// "failed"`).
    Error(crate::web::ModelErrorCode),
}

/// Whether a frame names a source a text cites: an Anthropic
/// `citations_delta`, a Responses `output_text.annotation.added`.
fn is_citation_frame(frame: &SseEvent) -> bool {
    const RESPONSES_ANNOTATION: &str = "response.output_text.annotation.added";
    match frame.event_type.as_deref() {
        Some("content_block_delta") => serde_json::from_str::<serde_json::Value>(&frame.data)
            .is_ok_and(|v| v.pointer("/delta/type").and_then(serde_json::Value::as_str) == Some("citations_delta")),
        Some(RESPONSES_ANNOTATION) => true,
        // A server that names the event in its data only.
        None => serde_json::from_str::<serde_json::Value>(&frame.data)
            .is_ok_and(|v| v.get("type").and_then(serde_json::Value::as_str) == Some(RESPONSES_ANNOTATION)),
        _ => false,
    }
}

/// The sources a citation frame ([`is_citation_frame`]) names, read by the
/// stream parser that recorded them — the one reader of the frame.
fn frame_citations(upstream: crate::api::sse::ApiVersion, frame: &SseEvent) -> Vec<serde_json::Value> {
    let mut parser = crate::api::sse::StreamParser::new(upstream);
    parser.parse(frame);
    parser.take_citations()
}

/// Source for a `url_citation` annotation: a single URL+title pair pulled
/// from a dispatched visible-mode result. Used by both streaming
/// (`ResponsesResponseBuilder`) and non-streaming
/// (`inject_visible_mode_blocks_into_response_json`) paths to decorate the
/// subsequent assistant message text with `url_citation` annotations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlCitationSource {
    pub url: String,
    pub title: Option<String>,
}

/// Computed `url_citation` annotation: the source URL+title plus optional
/// byte spans into the assistant message text where the citation applies.
/// Spans are present when the URL or title appears as a substring of the
/// text (Option 1); absent when no substring match was found and the
/// annotation falls back to a span-less citation (Option 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlCitation {
    pub url: String,
    pub title: Option<String>,
    pub start_index: Option<usize>,
    pub end_index: Option<usize>,
}

/// Pull URL+title pairs from a single dispatched search/fetch result
/// payload (the `Value` carried in `ServerToolResult.content` /
/// `VisibleModeOutcome::Success`). Recognises the same shapes as
/// `translate::anthropic_server_tool_result_block`:
/// - `SearchResult` → each entry of `hits[]` becomes one source
/// - `FetchResult` → `final_url` (or `url`) becomes one source, with the
///   page's `title`
/// - opaque payloads contribute nothing
pub fn extract_url_citation_sources_from_search_content(
    content: &serde_json::Value,
) -> Vec<UrlCitationSource> {
    let mut out = Vec::new();
    if let Some(hits) = content.get("hits").and_then(|h| h.as_array()) {
        for h in hits {
            let url = h
                .get("url")
                .and_then(|u| u.as_str())
                .unwrap_or("")
                .to_string();
            if url.is_empty() {
                continue;
            }
            let title = h
                .get("title")
                .and_then(|t| t.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            out.push(UrlCitationSource { url, title });
        }
        return out;
    }
    if let Some(url) = content
        .get("final_url")
        .and_then(|u| u.as_str())
        .or_else(|| content.get("url").and_then(|u| u.as_str()))
        .filter(|s| !s.is_empty())
    {
        let title = content
            .get("title")
            .and_then(|t| t.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from);
        out.push(UrlCitationSource {
            url: url.to_string(),
            title,
        });
    }
    out
}

/// Walk every visible-mode round in order, returning unique URL+title
/// citation sources from the dispatched success outcomes. Dedup is by URL
/// only — first occurrence wins (so the title from the first hit takes
/// precedence over later duplicates).
pub fn collect_visible_mode_url_sources(rounds: &[VisibleModeRound]) -> Vec<UrlCitationSource> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out: Vec<UrlCitationSource> = Vec::new();
    for round in rounds {
        for call in round.calls.iter() {
            if let VisibleModeOutcome::Success(content) = &call.outcome {
                for src in extract_url_citation_sources_from_search_content(content) {
                    if seen.insert(src.url.clone()) {
                        out.push(src);
                    }
                }
            }
        }
    }
    out
}

/// Minimum byte length a title needs before it's eligible for the
/// title-substring fallback. Below this floor, generic 1-3 character
/// titles ("AI", "X", "GPU") would match unrelated text and produce
/// wildly wrong byte spans.
const TITLE_MATCH_MIN_BYTES: usize = 4;

/// Compute `url_citation` annotations against an assistant message text.
/// First-match semantics: for each source, prefer a URL substring match
/// (byte-indexed), fall back to a title substring match if the URL isn't
/// quoted literally. URLs that appear nowhere — verbatim or by title —
/// still emit a span-less annotation so the SDK can render the citation
/// chip even when the model paraphrased the source.
///
/// When the same URL appears multiple times in the text, only the first
/// occurrence gets a span — native OpenAI sometimes emits per-occurrence
/// citations, but that's deferred. Output ordering matches `sources`
/// order; duplicate sources emit duplicate annotations, so de-dup the
/// source list before calling (e.g. via `collect_visible_mode_url_sources`).
pub fn compute_url_citations(text: &str, sources: &[UrlCitationSource]) -> Vec<UrlCitation> {
    let mut out: Vec<UrlCitation> = Vec::with_capacity(sources.len());
    for src in sources {
        if let Some(start) = text.find(src.url.as_str()) {
            let end = start + src.url.len();
            out.push(UrlCitation {
                url: src.url.clone(),
                title: src.title.clone(),
                start_index: Some(start),
                end_index: Some(end),
            });
            continue;
        }
        if let Some(title) = src.title.as_deref()
            && title.len() >= TITLE_MATCH_MIN_BYTES
            && let Some(start) = text.find(title)
        {
            let end = start + title.len();
            out.push(UrlCitation {
                url: src.url.clone(),
                title: src.title.clone(),
                start_index: Some(start),
                end_index: Some(end),
            });
            continue;
        }
        out.push(UrlCitation {
            url: src.url.clone(),
            title: src.title.clone(),
            start_index: None,
            end_index: None,
        });
    }
    out
}

/// Render a [`UrlCitation`] as its native Responses annotation JSON. Spans
/// are emitted only when matched; span-less citations omit
/// `start_index`/`end_index` entirely (Option 4 fallback).
pub(crate) fn url_citation_to_json(citation: &UrlCitation) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "type".to_string(),
        serde_json::Value::String("url_citation".to_string()),
    );
    obj.insert(
        "url".to_string(),
        serde_json::Value::String(citation.url.clone()),
    );
    if let Some(t) = &citation.title {
        obj.insert("title".to_string(), serde_json::Value::String(t.clone()));
    }
    if let Some(s) = citation.start_index {
        obj.insert("start_index".to_string(), serde_json::Value::Number(s.into()));
    }
    if let Some(e) = citation.end_index {
        obj.insert("end_index".to_string(), serde_json::Value::Number(e.into()));
    }
    serde_json::Value::Object(obj)
}

/// Inject visible-mode native server-tool wire blocks into the final
/// non-streaming response JSON, mirroring the streaming visible-mode path
/// (which emits `ServerToolCallDelta` + `ServerToolResult` events through
/// the per-protocol renderer in `translate.rs`).
///
/// Per protocol:
/// - **Anthropic** (`AnthropicMessages`): for each round in order, prepend
///   `[text(preamble?), server_tool_use, web_search_tool_result | _error]`
///   into `content[]`. Existing final-round blocks follow at the tail.
/// - **Gemini** (`GoogleGemini`): single-shot per Decision #2 — accumulate
///   every call's `query` into `webSearchQueries` and every successful
///   result's hits into `groundingChunks`, attach to
///   `candidates[0].groundingMetadata` only when non-empty.
/// - **Responses** (`Responses`): prepend `web_search_call` output_items
///   ahead of every existing item in `output[]` (one per call, in round
///   order). Each item: `{type, id, status, action: {type: "search",
///   query?}}`. The first assistant `message` item in `output[]` is then
///   walked: every `output_text` content part gains `url_citation`
///   annotations on `annotations[]` (one per dispatched URL, byte-spans
///   when the URL or title appears verbatim, span-less otherwise — see
///   [`compute_url_citations`]).
/// - **ChatCompletions**: no native server-tool wire shape; this is a
///   no-op (mirrors the streaming path which drops the events).
///
/// The walker is idempotent on `rounds.is_empty()` — caller can invoke it
/// unconditionally without guarding.
pub fn inject_visible_mode_blocks_into_response_json(
    response_json: &mut serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
    rounds: &[VisibleModeRound],
) {
    use crate::api::sse::ApiVersion;
    if rounds.is_empty() {
        return;
    }

    match upstream_version {
        ApiVersion::AnthropicMessages => {
            let Some(content) = response_json
                .get_mut("content")
                .and_then(|c| c.as_array_mut())
            else {
                return;
            };
            let mut prepend: Vec<serde_json::Value> = Vec::new();
            for round in rounds {
                prepend.extend(round.thinking.iter().cloned());
                if !round.preamble.is_empty() {
                    prepend.push(serde_json::json!({
                        "type": "text",
                        "text": round.preamble,
                    }));
                }
                for call in round.calls.iter() {
                    prepend.push(serde_json::json!({
                        "type": "server_tool_use",
                        "id": call.tool_use_id,
                        "name": call.name,
                        "input": call.input,
                    }));
                    let result_block = match &call.outcome {
                        VisibleModeOutcome::Success(content) => {
                            crate::pipeline::translate::anthropic_server_tool_result_block(
                                &call.tool_use_id,
                                &call.name,
                                content,
                                call.sealed.as_deref(),
                            )
                        }
                        VisibleModeOutcome::Error(code) => {
                            crate::pipeline::translate::anthropic_server_tool_error_block(
                                &call.tool_use_id,
                                &call.name,
                                *code,
                            )
                        }
                    };
                    prepend.push(result_block);
                }
            }
            // Splice prepend at the head: drain into a new vec so existing
            // blocks stay in place after.
            let mut new_content = prepend;
            new_content.append(content);
            *content = new_content;
        }
        ApiVersion::GoogleGemini => {
            let mut chunks: Vec<serde_json::Value> = Vec::new();
            let mut queries: Vec<String> = Vec::new();
            let mut push_chunk = |uri: &str, title: &str| {
                if uri.is_empty() {
                    return;
                }
                let already = chunks.iter().any(|c| {
                    c.get("web")
                        .and_then(|w| w.get("uri"))
                        .and_then(|u| u.as_str())
                        == Some(uri)
                });
                if !already {
                    chunks.push(serde_json::json!({
                        "web": {"uri": uri, "title": title}
                    }));
                }
            };
            for round in rounds {
                for call in round.calls.iter() {
                    if let Some(q) = call.input.get("query").and_then(|v| v.as_str())
                        && !queries.iter().any(|x| x == q)
                    {
                        queries.push(q.to_string());
                    }
                    if let VisibleModeOutcome::Success(content) = &call.outcome {
                        if let Some(hits) = content.get("hits").and_then(|h| h.as_array()) {
                            for h in hits {
                                let url = h.get("url").and_then(|u| u.as_str()).unwrap_or("");
                                let title = h.get("title").and_then(|t| t.as_str()).unwrap_or("");
                                push_chunk(url, title);
                            }
                        } else if let Some(url) = content
                            .get("final_url")
                            .and_then(|u| u.as_str())
                            .or_else(|| content.get("url").and_then(|u| u.as_str()))
                        {
                            let title = content
                                .get("title")
                                .and_then(|c| c.as_str())
                                .unwrap_or(url);
                            push_chunk(url, title);
                        }
                    }
                }
            }
            if chunks.is_empty() && queries.is_empty() {
                return;
            }
            let candidates = response_json
                .get_mut("candidates")
                .and_then(|c| c.as_array_mut());
            let Some(candidates) = candidates else {
                return;
            };
            let Some(first) = candidates.first_mut() else {
                return;
            };
            let Some(obj) = first.as_object_mut() else {
                return;
            };
            // Emit both keys even when one side is empty — matches the
            // streaming `GeminiResponseBuilder::emit_final_chunk` shape so
            // SDK clients see a stable contract regardless of path.
            let grounding = serde_json::json!({
                "groundingChunks": chunks,
                "webSearchQueries": queries,
            });
            obj.insert("groundingMetadata".to_string(), grounding);
        }
        ApiVersion::Responses => {
            let Some(output) = response_json
                .get_mut("output")
                .and_then(|o| o.as_array_mut())
            else {
                return;
            };
            let mut prepend: Vec<serde_json::Value> = Vec::new();
            for round in rounds {
                for call in round.calls.iter() {
                    let status = match &call.outcome {
                        VisibleModeOutcome::Success(_) => "completed",
                        VisibleModeOutcome::Error(_) => "failed",
                    };
                    let action = crate::pipeline::translate::responses_web_search_action_of(&call.input);
                    prepend.push(serde_json::json!({
                        "type": "web_search_call",
                        "id": crate::pipeline::web_replay::responses_search_item_id(&call.tool_use_id),
                        "status": status,
                        "action": action,
                    }));
                }
            }
            let mut new_output = prepend;
            new_output.append(output);
            // Decorate the first assistant message in `output[]` with
            // `url_citation` annotations on each `output_text` content
            // part. Mirrors the streaming path's annotation emission so
            // SDKs see the same citations regardless of `stream=true`.
            let sources = collect_visible_mode_url_sources(rounds);
            if !sources.is_empty() {
                for item in new_output.iter_mut() {
                    if item.get("type").and_then(|t| t.as_str()) != Some("message") {
                        continue;
                    }
                    let Some(content_arr) =
                        item.get_mut("content").and_then(|c| c.as_array_mut())
                    else {
                        break;
                    };
                    for part in content_arr.iter_mut() {
                        if part.get("type").and_then(|t| t.as_str()) != Some("output_text") {
                            continue;
                        }
                        let text = part
                            .get("text")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string();
                        let citations = compute_url_citations(&text, &sources);
                        if citations.is_empty() {
                            continue;
                        }
                        let new_annotations: Vec<serde_json::Value> =
                            citations.iter().map(url_citation_to_json).collect();
                        let part_obj = match part.as_object_mut() {
                            Some(o) => o,
                            None => continue,
                        };
                        match part_obj.get_mut("annotations") {
                            Some(serde_json::Value::Array(arr)) => arr.extend(new_annotations),
                            _ => {
                                part_obj.insert(
                                    "annotations".to_string(),
                                    serde_json::Value::Array(new_annotations),
                                );
                            }
                        }
                    }
                    break;
                }
            }
            *output = new_output;
        }
        ApiVersion::ChatCompletions => {
            // Chat Completions has no native server-tool wire shape — the
            // streaming renderer drops `ServerTool*` events for the same
            // reason. Visible-mode rendering is therefore not applicable;
            // the badge surface (`WebSubstitutedServer`) still fires
            // so audit reflects the dispatch.
        }
    }
}

/// Outcome of evaluating response/tool_calls rules against one tool call.
enum ToolCallPolicy {
    Allow,
    Replace {
        /// Id of the `replace` rule that rewrote the call.
        rule_id: String,
        new_args_str: String,
        modifications: Vec<crate::proxy::content::ToolArgModification>,
    },
    Block {
        rule_id: String,
        title: String,
        description: String,
    },
}

/// Walk response/tool_calls rules; first matching block-or-effective-replace wins.
/// Mirrors `BlockAccumulator::check_tool_policy` for the non-streaming path.
#[expect(clippy::too_many_arguments)]
fn evaluate_response_tool_call_policy(
    rules: &[crate::config::tool_rules::Rule],
    withheld_tools: &[crate::proxy::content::BlockedToolInfo],
    field_profiles: &crate::config::tool_rules::FieldProfileSet,
    mcp_names: &crate::config::tool_names::McpToolNames,
    model: Option<&str>,
    app_id: Option<&str>,
    name: &str,
    args_str: &str,
    args: Option<&serde_json::Value>,
) -> ToolCallPolicy {
    // A call to a tool the request withheld is refused before the answer's
    // own rules are read (`BlockAccumulator::withheld_tools`).
    if let Some(withheld) = withheld_tool(withheld_tools, mcp_names.declared_name(name), args, app_id) {
        return ToolCallPolicy::Block {
            rule_id: withheld.rule_id.clone(),
            title: withheld.title.clone(),
            description: withheld.description.clone(),
        };
    }
    let opened = crate::config::tool_names::opened_arguments(name, args, app_id);
    let call =
        crate::config::tool_names::resolve_tool_call(name, opened.as_deref(), app_id, Some(mcp_names), Some(field_profiles));
    evaluate_resolved_tool_call_policy(rules, field_profiles, model, app_id, name, call, args_str)
}

/// [`evaluate_response_tool_call_policy`] for a call whose tool and MCP
/// server are already known (`call`), not read from its name — a call the
/// gateway runs on its own server. Reads no withheld tool: `name` is the
/// rules' title for the call, not a name the client declared.
fn evaluate_resolved_tool_call_policy(
    rules: &[crate::config::tool_rules::Rule],
    field_profiles: &crate::config::tool_rules::FieldProfileSet,
    model: Option<&str>,
    app_id: Option<&str>,
    name: &str,
    call: crate::config::tool_names::CallReading<'_>,
    args_str: &str,
) -> ToolCallPolicy {
    use crate::config::tool_rules::{self, ActionKind, Phase, Scope, ToolCallResolver};

    let crate::config::tool_names::ToolName { local: effective_name, mcp_server, .. } = call.tool;
    let tool_id = field_profiles
        .resolve_tool_id(effective_name, app_id, mcp_server)
        .map(|s| s.to_string());
    // The call's MCP server (`call.tool.mcp_server`) decides which
    // server-filtered rules meet it.
    let scoped: Vec<&tool_rules::Rule> = tool_rules::extract_for_each_tool(
        rules,
        Phase::Response,
        Scope::ToolCalls,
        tool_rules::RuleAxes {
            model,
            app_id,
            ..Default::default()
        },
    )
    .into_iter()
    .filter(|rule| tool_rules::applies_to_server(rule, mcp_server))
    .filter(|rule| !tool_rules::left_to_the_gateway(rule, &call.tool))
    .collect();
    let resolver = ToolCallResolver {
        name: effective_name,
        arguments: call.arguments.as_deref(),
        field_profiles: Some(field_profiles),
        app_id,
        mcp_server,
        tool_id: tool_id.as_deref(),
    };
    let blocked_by = |rule: &tool_rules::Rule| ToolCallPolicy::Block {
        rule_id: rule.id.clone(),
        title: rule.title.clone().unwrap_or_else(|| format!("Response tool blocked: {name}")),
        description: rule.description.clone().unwrap_or_else(|| "blocked by policy".to_string()),
    };
    // A shell call that only applies a patch is also read as the patch tool,
    // and that reading can only add a block — read once the call's own rules
    // have not blocked it (`patch_block`).
    let patch_block = std::cell::OnceCell::new();
    let patch_block = || {
        *patch_block.get_or_init(|| tool_rules::patch_block(&scoped, &resolver))
    };
    // Nobody can be asked about any other call: the question is a block, read
    // before the rewrites so that none of them hides it.
    if let Some(rule) =
        scoped.iter().copied().find(|r| r.action.kind() == ActionKind::Ask && tool_rules::evaluate(r, &resolver))
    {
        return blocked_by(rule);
    }
    for rule in &scoped {
        let rule = *rule;
        if !tool_rules::evaluate(rule, &resolver) {
            continue;
        }
        match rule.action.kind() {
            ActionKind::Classify => continue,
            ActionKind::Ask => continue,
            ActionKind::Block => return blocked_by(rule),
            ActionKind::Replace if patch_block().is_some() => break,
            ActionKind::Replace => {
                let Some((new_args_str, modifications)) = rewrite_arguments(rule, call.through, args_str, false) else {
                    continue;
                };
                return ToolCallPolicy::Replace { rule_id: rule.id.clone(), new_args_str, modifications };
            }
            // Tool-definition rewrite actions don't apply at the
            // tool-call evaluation phase.
            ActionKind::Substitute | ActionKind::InterceptOnly => continue,
        }
    }
    match patch_block() {
        Some(rule) => blocked_by(rule),
        None => ToolCallPolicy::Allow,
    }
}

/// Mask detected PII in place in a **non-streaming** client response body (P3
/// leakage enforce). Walks the protocol-specific text blocks of `response_json`
/// (rendered in `client_version`) and replaces each finding with the configured
/// placeholder. A no-op when nothing is found. Streaming responses cannot use
/// this — their bytes are already flushed — so streaming enforce is audit-only.
pub fn redact_pii_in_response_json(
    response_json: &mut serde_json::Value,
    client_version: crate::api::sse::ApiVersion,
    pii: &crate::guardrail::PiiRules,
) {
    use crate::api::sse::ApiVersion;

    fn masked(text: &str, pii: &crate::guardrail::PiiRules) -> Option<String> {
        let findings = crate::guardrail::detect_pii(text, pii);
        (!findings.is_empty()).then(|| crate::guardrail::redact(text, &findings, &pii.redaction_placeholder))
    }

    /// Mask `value`'s text in place; whether it changed.
    fn redact_in(value: &mut serde_json::Value, pii: &crate::guardrail::PiiRules) -> bool {
        match value.as_str().and_then(|text| masked(text, pii)) {
            Some(m) => {
                *value = serde_json::Value::String(m);
                true
            }
            None => false,
        }
    }

    /// Each cited source's title and quote, which the response scan reads
    /// apart (`TransformState::response_pii_inputs`), wherever the source's
    /// members sit ([`crate::audit::cited_source_mut`]).
    fn redact_citations(citations: Option<&mut serde_json::Value>, pii: &crate::guardrail::PiiRules) {
        for citation in citations.and_then(|c| c.as_array_mut()).into_iter().flatten() {
            let source = crate::audit::cited_source_mut(citation);
            for key in crate::audit::CITATION_TITLE_KEYS.into_iter().chain(["cited_text"]) {
                if let Some(field) = source.get_mut(key) {
                    redact_in(field, pii);
                }
            }
        }
    }

    // Both visible output AND reasoning/thinking text are masked: the audit scan
    // runs over `full_response_content()` (which concatenates reasoning + prose),
    // so the wire must cover the same surface or an enforce "block" would be a
    // lie for PII the model put in its reasoning. Mirrors the block set of
    // `apply_response_scripts_json` below.
    match client_version {
        ApiVersion::ChatCompletions => {
            if let Some(choices) = response_json.get_mut("choices").and_then(|c| c.as_array_mut()) {
                for choice in choices {
                    // Every text slot and every reasoning spelling, always — a
                    // chunk-array `content` included. Masking only what one
                    // reader happens to return leaves PII on the wire for
                    // bodies using another, while the audit — which scans the
                    // extracted channel — still records the finding as masked.
                    // The slots come from the same helpers the readers use, so
                    // they cannot drift.
                    if let Some(message) = choice.get_mut("message") {
                        // Each slot in place first, so a chunk array keeps its
                        // shape and each reasoning key its own text. Then the
                        // channel as the audit reads it — text chunks joined,
                        // reasoning joined key-then-chunks — so a value split
                        // across two slots, which no slot alone holds, is
                        // masked as one.
                        // The joined pass runs only where there are several
                        // slots: one slot alone is its whole channel.
                        let carries = |v: &serde_json::Value| v.as_str().is_some_and(|t| !t.is_empty());
                        let mut text_masked = false;
                        let mut text_slots = 0;
                        for slot in crate::api::chat::text_slots_mut(message) {
                            text_slots += usize::from(carries(slot));
                            text_masked |= redact_in(slot, pii);
                        }
                        if text_slots > 1
                            && let Some(m) = crate::api::chat::content_text(message.get("content"))
                                .and_then(|t| masked(&t, pii))
                        {
                            crate::api::chat::set_content_text(message, m);
                            text_masked = true;
                        }
                        // Reasoning joins across `thinking` chunk prose only
                        // where no key carries text: each key is a whole slot
                        // masked above, and a joined write-back would hand a
                        // second key the first one's text.
                        let mut reasoning_slots = 0;
                        for slot in crate::api::chat::reasoning_slots_mut(message) {
                            reasoning_slots += usize::from(carries(slot));
                            redact_in(slot, pii);
                        }
                        let keyed = crate::api::chat::REASONING_KEYS
                            .iter()
                            .any(|k| message.get(*k).is_some_and(carries));
                        if reasoning_slots > 1
                            && !keyed
                            && let Some(m) = crate::api::chat::message_reasoning(message).and_then(|r| masked(&r, pii))
                        {
                            crate::api::chat::set_message_reasoning(message, &m);
                        }
                        // The refusal, which the audit scans on its own
                        // (`content::answer_refusal`), and each annotation's
                        // title — or none, where the mask changed the text
                        // their offsets point into.
                        if let Some(refusal) = message.get_mut("refusal") {
                            redact_in(refusal, pii);
                        }
                        if text_masked
                            && let Some(fields) = message.as_object_mut()
                        {
                            fields.remove("annotations");
                        }
                        redact_citations(message.get_mut("annotations"), pii);
                    }
                }
            }
        }
        ApiVersion::AnthropicMessages => {
            if let Some(blocks) = response_json.get_mut("content").and_then(|c| c.as_array_mut()) {
                for block in blocks {
                    match block.get("type").and_then(|t| t.as_str()) {
                        Some("text") => {
                            if let Some(text) = block.get_mut("text") {
                                redact_in(text, pii);
                            }
                            // Each source's title and quote, which the response
                            // scan reads apart (`TransformState::response_pii_inputs`).
                            redact_citations(block.get_mut("citations"), pii);
                        }
                        // A signed block is masked too, though the API then
                        // refuses it back: enforce is the operator's "never let
                        // this through", and it outranks the next turn.
                        Some("thinking") => {
                            if let Some(text) = block.get_mut("thinking") {
                                redact_in(text, pii);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        ApiVersion::Responses => {
            if let Some(output) = response_json.get_mut("output").and_then(|o| o.as_array_mut()) {
                for item in output {
                    match item.get("type").and_then(|t| t.as_str()) {
                        Some("message") => {
                            if let Some(parts) =
                                item.get_mut("content").and_then(|c| c.as_array_mut())
                            {
                                for part in parts {
                                    match part.get("type").and_then(|t| t.as_str()) {
                                        Some("output_text") => {
                                            // Its annotations place sources by
                                            // offsets into the text: a masked
                                            // text keeps none.
                                            let text_masked = part.get_mut("text").is_some_and(|text| redact_in(text, pii));
                                            if text_masked
                                                && let Some(fields) = part.as_object_mut()
                                            {
                                                fields.remove("annotations");
                                            }
                                            redact_citations(part.get_mut("annotations"), pii);
                                        }
                                        // The refusal, which the audit scans
                                        // on its own.
                                        Some("refusal") => {
                                            if let Some(text) = part.get_mut("refusal") {
                                                redact_in(text, pii);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        // Its `summary` and its `content` (`reasoning_text`): the
                        // surface the audit scans (`content::whole_answer_text`).
                        Some("reasoning") => {
                            for key in ["summary", "content"] {
                                for s in item.get_mut(key).and_then(|s| s.as_array_mut()).into_iter().flatten() {
                                    if let Some(text) = s.get_mut("text") {
                                        redact_in(text, pii);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        ApiVersion::GoogleGemini => {
            if let Some(candidates) =
                response_json.get_mut("candidates").and_then(|c| c.as_array_mut())
            {
                for candidate in candidates {
                    if let Some(parts) = candidate
                        .pointer_mut("/content/parts")
                        .and_then(|p| p.as_array_mut())
                    {
                        for part in parts {
                            if let Some(text) = part.get_mut("text") {
                                redact_in(text, pii);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Apply response-phase scripts to a non-streaming JSON response in place.
///
/// Walks the response JSON per `upstream_version`, builds a `ResponseBlockContext`
/// for each content block (text, thinking, tool_use), runs the response script
/// chain, and writes any mutations back into the JSON. This is the non-streaming
/// counterpart of `BlockAccumulator::run_response_scripts` and mirrors the shape
/// of `apply_response_policy_json` immediately above.
///
/// Returns the badge builder, per-program outcomes, step diffs, and a list of
/// original text/thinking content recorded before mutation (used to populate
/// `original_response_content` for the dual-view diff).
///
/// Fail mode:
/// - `Open`: script errors are logged and the affected block is left unchanged.
/// - `Closed`: script errors replace the affected block's content with an
///   operator notice and emit a `script_error` audit badge, mirroring the
///   streaming-path semantics in `BlockAccumulator::run_response_scripts`.
#[allow(clippy::type_complexity)]
pub fn apply_response_scripts_json(
    response_json: &mut serde_json::Value,
    upstream_version: crate::api::sse::ApiVersion,
    response_programs: &[TransformProgram],
    script_engine: &ScriptEngine,
    request_meta: &BlockRequestMeta,
    capture_diffs: bool,
    fail_mode: ScriptFailMode,
) -> (
    crate::audit::BadgeBuilder,
    Vec<crate::proxy::content::TransformProgramRef>,
    Vec<TransformStepDiff>,
    Vec<crate::proxy::content::InjectionBlock>,
    Vec<String>,
) {
    use crate::api::sse::ApiVersion;

    let mut badges = crate::audit::BadgeBuilder::new();
    let mut program_outcomes: Vec<crate::proxy::content::TransformProgramRef> = Vec::new();
    let mut step_diffs: Vec<TransformStepDiff> = Vec::new();
    let mut injection_blocks: Vec<crate::proxy::content::InjectionBlock> = Vec::new();
    let mut originals: Vec<String> = Vec::new();

    if response_programs.is_empty() {
        return (badges, program_outcomes, step_diffs, injection_blocks, originals);
    }
    // One budget for every block of the answer, as a streamed answer has.
    let budget = std::cell::RefCell::new(streamscope_sandbox::Budget::new());

    // Helper: run chain on one block, handle fail_mode, append stats.
    // Returns Some(mutated_ctx) when the caller should write mutations back.
    let run_block = |bt: &str,
                     text_content: &str,
                     tool_name: Option<&str>,
                     tool_id: Option<&str>,
                     arguments: Option<&str>,
                     keep: bool,
                     badges: &mut crate::audit::BadgeBuilder,
                     program_outcomes: &mut Vec<crate::proxy::content::TransformProgramRef>,
                     step_diffs: &mut Vec<TransformStepDiff>,
                     injection_blocks: &mut Vec<crate::proxy::content::InjectionBlock>,
                     originals: &mut Vec<String>|
     -> Option<ResponseBlockContext> {
        let ctx = ResponseBlockContext {
            block_type: bt.to_string(),
            content: text_content.to_string(),
            tool_name: tool_name.map(|s| s.to_string()),
            tool_id: tool_id.map(|s| s.to_string()),
            arguments: arguments.map(|s| s.to_string()),
            model: request_meta.model.clone(),
            user_id: request_meta.user_id.clone(),
            app_id: request_meta.app_id.clone(),
            api_version: request_meta.api_version.clone(),
            metadata: std::collections::HashMap::new(),
            labels: vec![],
        };
        let before = ctx.clone();
        match script_engine.execute_response_chain(
            response_programs,
            ctx,
            request_meta.model_alias.as_deref(),
            capture_diffs,
            fail_mode,
            &mut budget.borrow_mut(),
        ) {
            Ok((result_ctx, outcomes, sd)) => {
                for o in &outcomes {
                    if matches!(
                        o.outcome,
                        crate::proxy::content::TransformProgramOutcome::Errored
                    ) {
                        badges.add_script_error(crate::audit::Phase::Response, o.name.clone());
                    }
                }
                let modifying_program_name = outcomes
                    .iter()
                    .find(|o| matches!(
                        o.outcome,
                        crate::proxy::content::TransformProgramOutcome::Modified
                    ))
                    .map(|o| o.name.clone());
                program_outcomes.extend(outcomes);
                step_diffs.extend(sd);
                if keep && result_ctx.was_modified(&before) {
                    // A signed thinking block goes back to the API as it was
                    // sent or not at all — see
                    // `BlockRequestMeta::signed_thinking_reaches_client`.
                    badges.add(crate::audit::AuditBadge::ModifiedNotApplied);
                    None
                } else if result_ctx.was_modified(&before) {
                    if matches!(bt, "text" | "thinking") {
                        originals.push(before.content.clone());
                        injection_blocks.push(crate::proxy::content::InjectionBlock {
                            transform: modifying_program_name
                                .clone()
                                .unwrap_or_else(|| "response_script".to_string()),
                            scope: bt.to_string(),
                            field: "content".to_string(),
                            action: "replace".to_string(),
                            content: before.content.clone(),
                        });
                    }
                    Some(result_ctx)
                } else {
                    None
                }
            }
            Err(e) => {
                match fail_mode {
                    ScriptFailMode::Open => {
                        tracing::warn!(
                                                        block_type = %bt,
                            "non-streaming response script chain failed, leaving block unchanged (fail-open)"
                        );
                        None
                    }
                    ScriptFailMode::Closed => {
                        tracing::error!(
                                                        block_type = %bt,
                            "non-streaming response script chain failed, replacing block with notice (fail-closed)"
                        );
                        let program_name = response_programs
                            .first()
                            .map(|p| p.name.clone())
                            .unwrap_or_else(|| "response_script".to_string());
                        badges.add_script_error(crate::audit::Phase::Response, program_name);
                        injection_blocks.push(crate::proxy::content::InjectionBlock {
                            transform: "fail_closed".to_string(),
                            scope: bt.to_string(),
                            field: "content".to_string(),
                            action: "remove".to_string(),
                            content: format!("script error: {e}"),
                        });
                        // Build a synthetic result ctx with the notice replacing the content.
                        let mut notice = before.clone();
                        let message = SUPPRESSED_NOTICE.to_owned();
                        match bt {
                            "text" | "thinking" => {
                                originals.push(before.content.clone());
                                notice.content = message;
                            }
                            "tool_use" => {
                                // Neutralize the tool call: clear name + arguments.
                                notice.tool_name = Some("__blocked_by_fail_closed__".to_string());
                                notice.arguments = Some("{}".to_string());
                            }
                            _ => {}
                        }
                        Some(notice)
                    }
                }
            }
        }
    };

    match upstream_version {
        ApiVersion::ChatCompletions => {
            if let Some(choices) = response_json
                .get_mut("choices")
                .and_then(|c| c.as_array_mut())
            {
                for choice in choices.iter_mut() {
                    let Some(message) = choice.get_mut("message") else { continue };

                    // Text content — the string, or every `text` chunk of a
                    // chunk array; written back without disturbing the array's
                    // other chunks.
                    let cur_text = crate::api::chat::content_text(message.get("content"))
                        .map(std::borrow::Cow::into_owned);
                    if let Some(cur_text) = cur_text
                        && let Some(new_ctx) = run_block(
                            "text", &cur_text, None, None, None, false,
                            &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                        )
                    {
                        // A rewritten text's annotations go with it: they
                        // place a source in the text it took out.
                        if new_ctx.content != cur_text
                            && let Some(fields) = message.as_object_mut()
                        {
                            fields.remove("annotations");
                        }
                        crate::api::chat::set_content_text(message, new_ctx.content);
                    }

                    // Reasoning. Read through the one helper (providers split on
                    // the spelling), copying the text out before taking
                    // `&mut message`. The result is written back to EVERY
                    // spelling carrying text, because they are one channel under
                    // several names: rewriting only the one that was read would
                    // leave the untransformed original on the wire beside it —
                    // the leak `redact_pii_in_response_json` refuses for the same
                    // reason.
                    if let Some(cur) = crate::api::chat::message_reasoning(message)
                        .map(std::borrow::Cow::into_owned)
                        && let Some(new_ctx) = run_block(
                            "thinking", &cur, None, None, None, false,
                            &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                        )
                    {
                        crate::api::chat::set_message_reasoning(message, &new_ctx.content);
                    }

                    // Tool calls
                    if let Some(tool_calls) = message
                        .get_mut("tool_calls")
                        .and_then(|tc| tc.as_array_mut())
                    {
                        for tc in tool_calls.iter_mut() {
                            // A function call or a custom (freeform) one.
                            let Some(call) = crate::api::domain::tool_call_item(tc) else {
                                continue;
                            };
                            let (id, name, args) =
                                (call.call_id.map(String::from), call.name.to_string(), call.arguments);
                            if let Some(new_ctx) = run_block(
                                "tool_use", "", Some(&name), id.as_deref(), Some(&args), false,
                                &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                            ) {
                                if let Some(n) = new_ctx.tool_name
                                    && let Some(serde_json::Value::Object(def)) = if tc.get("function").is_some() {
                                        tc.get_mut("function")
                                    } else {
                                        tc.get_mut("custom")
                                    }
                                {
                                    def.insert("name".to_string(), serde_json::Value::String(n));
                                }
                                if let Some(a) = new_ctx.arguments {
                                    // A Chat call is never a built-in tool's: it is always written.
                                    let _ = crate::api::domain::set_tool_call_arguments(tc, &a);
                                }
                            }
                        }
                    }
                }
            }
        }
        ApiVersion::AnthropicMessages => {
            if let Some(content) = response_json
                .get_mut("content")
                .and_then(|c| c.as_array_mut())
            {
                for block in content.iter_mut() {
                    let bt = block.get("type").and_then(|t| t.as_str()).unwrap_or("").to_string();
                    match bt.as_str() {
                        "text" => {
                            let cur = block.get("text").and_then(|t| t.as_str()).unwrap_or("").to_string();
                            if let Some(new_ctx) = run_block(
                                "text", &cur, None, None, None, false,
                                &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                            ) {
                                // A rewritten text's citations go with it: their
                                // quotes would still carry what it took out.
                                if new_ctx.content != cur
                                    && let Some(fields) = block.as_object_mut()
                                {
                                    fields.remove("citations");
                                }
                                block["text"] = serde_json::Value::String(new_ctx.content);
                            }
                        }
                        "thinking" => {
                            let cur = block.get("thinking").and_then(|t| t.as_str()).unwrap_or("").to_string();
                            let signed = block
                                .get("signature")
                                .and_then(|v| v.as_str())
                                .is_some_and(|v| !v.is_empty());
                            if let Some(new_ctx) = run_block(
                                "thinking", &cur, None, None, None,
                                signed && request_meta.signed_thinking_reaches_client,
                                &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                            ) {
                                block["thinking"] = serde_json::Value::String(new_ctx.content);
                            }
                        }
                        "tool_use" => {
                            let name = block.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
                            let id = block.get("id").and_then(|v| v.as_str()).map(String::from);
                            let args_str = block
                                .get("input")
                                .map(|v| serde_json::to_string(v).unwrap_or_default())
                                .unwrap_or_default();
                            if let Some(new_ctx) = run_block(
                                "tool_use", "", Some(&name), id.as_deref(), Some(&args_str), false,
                                &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                            ) {
                                if let Some(n) = new_ctx.tool_name {
                                    block["name"] = serde_json::Value::String(n);
                                }
                                if let Some(a) = new_ctx.arguments
                                    && let Ok(v) = serde_json::from_str::<serde_json::Value>(&a)
                                {
                                    block["input"] = v;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        ApiVersion::GoogleGemini => {
            if let Some(parts) = response_json
                .get_mut("candidates")
                .and_then(|c| c.as_array_mut())
                .and_then(|a| a.first_mut())
                .and_then(|c| c.get_mut("content"))
                .and_then(|c| c.get_mut("parts"))
                .and_then(|p| p.as_array_mut())
            {
                for part in parts.iter_mut() {
                    let is_thought = part.get("thought").and_then(|t| t.as_bool()).unwrap_or(false);
                    if let Some(fc) = part.get("functionCall") {
                        let name = fc.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
                        let args_str = fc
                            .get("args")
                            .map(|v| serde_json::to_string(v).unwrap_or_default())
                            .unwrap_or_default();
                        if let Some(new_ctx) = run_block(
                            "tool_use", "", Some(&name), None, Some(&args_str), false,
                            &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                        ) && let Some(fc_mut) = part.get_mut("functionCall")
                        {
                            if let Some(n) = new_ctx.tool_name {
                                fc_mut["name"] = serde_json::Value::String(n);
                            }
                            if let Some(a) = new_ctx.arguments
                                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&a)
                            {
                                fc_mut["args"] = v;
                            }
                        }
                    } else if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                        let cur = text.to_string();
                        let bt = if is_thought { "thinking" } else { "text" };
                        if let Some(new_ctx) = run_block(
                            bt, &cur, None, None, None, false,
                            &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                        ) {
                            part["text"] = serde_json::Value::String(new_ctx.content);
                        }
                    }
                }
            }
        }
        ApiVersion::Responses => {
            if let Some(output) = response_json
                .get_mut("output")
                .and_then(|o| o.as_array_mut())
            {
                for item in output.iter_mut() {
                    let item_type = item
                        .get("type")
                        .and_then(|t| t.as_str())
                        .unwrap_or("")
                        .to_string();
                    match item_type.as_str() {
                        "message" => {
                            if let Some(content) = item
                                .get_mut("content")
                                .and_then(|c| c.as_array_mut())
                            {
                                for part in content.iter_mut() {
                                    let pt = part.get("type").and_then(|t| t.as_str()).unwrap_or("");
                                    if pt == "output_text" {
                                        let cur = part.get("text").and_then(|t| t.as_str()).unwrap_or("").to_string();
                                        if let Some(new_ctx) = run_block(
                                            "text", &cur, None, None, None, false,
                                            &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                                        ) {
                                            // A rewritten text's annotations go
                                            // with it: they place a source in
                                            // the text it took out.
                                            if new_ctx.content != cur
                                                && let Some(fields) = part.as_object_mut()
                                            {
                                                fields.remove("annotations");
                                            }
                                            part["text"] = serde_json::Value::String(new_ctx.content);
                                        }
                                    }
                                }
                            }
                        }
                        "reasoning" => {
                            if let Some(summaries) = item
                                .get_mut("summary")
                                .and_then(|s| s.as_array_mut())
                            {
                                for s in summaries.iter_mut() {
                                    let cur = s.get("text").and_then(|t| t.as_str()).unwrap_or("").to_string();
                                    if let Some(new_ctx) = run_block(
                                        "thinking", &cur, None, None, None, false,
                                        &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                                    ) {
                                        s["text"] = serde_json::Value::String(new_ctx.content);
                                    }
                                }
                            }
                        }
                        // A built-in tool's call is read like a function
                        // call's; it is named by its type, so it keeps it.
                        kind if crate::api::domain::is_client_call_item(kind) =>
                        {
                            let Some(call) = crate::api::domain::tool_call_item(item) else {
                                continue;
                            };
                            let builtin = call.builtin.is_some();
                            let (name, id, args) =
                                (call.name.to_string(), call.call_id.map(String::from), call.arguments);
                            if let Some(new_ctx) = run_block(
                                "tool_use", "", Some(&name), id.as_deref(), Some(&args), false,
                                &mut badges, &mut program_outcomes, &mut step_diffs, &mut injection_blocks, &mut originals,
                            ) {
                                // A built-in tool's call keeps its item type: a
                                // rename is recorded, not applied.
                                match new_ctx.tool_name.filter(|n| *n != name) {
                                    Some(_) if builtin => badges.add(crate::audit::AuditBadge::ModifiedNotApplied),
                                    Some(n) => item["name"] = serde_json::Value::String(n),
                                    None => {}
                                }
                                // A built-in tool's call whose payload cannot
                                // take the script's arguments is not left
                                // standing as if rewritten: a notice stands in.
                                if let Some(a) = new_ctx.arguments
                                    && !crate::api::domain::set_tool_call_arguments(item, &a)
                                {
                                    injection_blocks.push(crate::proxy::content::InjectionBlock {
                                        transform: "response_script".to_string(),
                                        scope: "tool_use".to_string(),
                                        field: "tool_call".to_string(),
                                        action: "remove".to_string(),
                                        content: format!("{name}: the script's rewrite could not be written into the call; removed"),
                                    });
                                    *item = serde_json::json!({
                                        "id": format!("msg_{}", uuid::Uuid::new_v4().simple()),
                                        "type": "message",
                                        "role": "assistant",
                                        "status": "completed",
                                        "content": [{"type": "output_text", "annotations": [], "text": format!(
                                            "[A response script's rewrite of the `{name}` call could not be written into it; the call was removed.]"
                                        )}],
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    (badges, program_outcomes, step_diffs, injection_blocks, originals)
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "response_blocks_tests.rs"]
mod tests;
