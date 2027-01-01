//! RequestContext — the script-visible data model.
//!
//! Text + tool-call projection of `ApiRequest`. Images, thinking blocks, cache_control,
//! and other structured content are opaque to scripts and pass through unchanged.
//! Scripts can read and mutate message text and assistant tool calls
//! (`id`, `name`, `arguments_json`); mutations are reconciled back into the native
//! protocol representation on apply.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;
use streamscope_sandbox::{Input, Value as ScriptValue};

use super::returned::Returned;

use crate::api::domain::{FunctionDef, Message, MessageContent, Tool};
use crate::api::domain_request::{
    chat_system_lead, DomainContentBlock, DomainMessage, DomainRequest, DomainRole, DomainSystemPrompt,
};
use crate::api::messages::{
    AnthropicContent, AnthropicMessage, AnthropicTool, ContentBlock, SystemPrompt,
};
use crate::api::gemini::{GeminiContent, GeminiPart};
use crate::api::ApiRequest;
use crate::auth::UserContext;
use crate::guardrail::{CheckKind, Checkpoint};

/// script-visible tool call on an assistant message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptToolCall {
    pub id: String,
    pub name: String,
    /// Arguments as a JSON string. Scripts read/write the raw JSON.
    pub arguments_json: String,
}

impl ScriptToolCall {
    fn write<'a>(&'a self, input: &mut Input<'a>) {
        input.object(3);
        input.key("id").text(&self.id);
        input.key("name").text(&self.name);
        input.key("arguments_json").text(&self.arguments_json);
    }

    fn read(value: ScriptValue) -> Result<Self, String> {
        let mut call = Returned::new("a tool call", value)?;
        Ok(Self {
            id: call.optional_text("id")?.unwrap_or_default(),
            name: call.text("name")?,
            arguments_json: call.text("arguments_json")?,
        })
    }
}

/// script-visible message. Text + tool-call projection.
#[derive(Debug, Clone, Default)]
pub struct ScriptMessage {
    pub role: String,
    pub content: String,
    pub tool_call_id: Option<String>,
    /// Assistant tool calls (ToolUse / FunctionCall). Empty on non-assistant messages.
    /// Mutations are reconciled back to the native protocol on apply.
    pub tool_calls: Vec<ScriptToolCall>,
    /// Which message of the request this one was read as (its index in the
    /// messages the script was given): it travels with the message wherever
    /// the script keeps or moves it, and is what the write-back writes it
    /// over. `None` on a message the script made.
    pub origin: Option<usize>,
}

impl ScriptMessage {
    fn write<'a>(&'a self, input: &mut Input<'a>) {
        input.object(5);
        input.key("role").text(&self.role);
        input.key("content").text(&self.content);
        input.key("tool_call_id").optional_text(self.tool_call_id.as_deref());
        input.key("tool_calls").list(self.tool_calls.len());
        for call in &self.tool_calls {
            call.write(input);
        }
        write_origin(input, self.origin);
    }

    fn read(value: ScriptValue) -> Result<Self, String> {
        let mut message = Returned::new("a message", value)?;
        let calls = message.list("tool_calls")?.unwrap_or_default();
        Ok(Self {
            role: message.text("role")?,
            content: message.text("content")?,
            tool_call_id: message.optional_text("tool_call_id")?,
            tool_calls: calls.into_iter().map(ScriptToolCall::read).collect::<Result<_, _>>()?,
            origin: message.place("origin"),
        })
    }
}

fn write_origin(input: &mut Input<'_>, origin: Option<usize>) {
    input.key("origin");
    match origin.and_then(|o| i64::try_from(o).ok()) {
        Some(origin) => input.int(origin),
        None => input.null(),
    }
}

/// script-visible tool definition — text-only projection.
///
/// `is_gateway_substituted` is set to `true` when the tool-policy
/// `Substitute` action rewrote a native server-tool definition into a
/// function-tool with the gateway's replacement schema.
///
/// A provider-hosted tool (a Responses `web_search`, `file_search`, `mcp`, …)
/// names no function, so every one reads to a script with the empty name;
/// `kind` (its wire type) and `config_json` (its configuration) are what it
/// IS, and a tool the script keeps is matched back to it by them — never by
/// the name it shares with every other hosted tool.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ScriptTool {
    pub name: String,
    pub description: Option<String>,
    pub parameters_json: Option<String>,
    pub is_gateway_substituted: bool,
    /// A hosted tool's wire type (`web_search`, …); `None` for a function.
    pub kind: Option<String>,
    /// A hosted tool's configuration, as JSON; `None` for a function.
    pub config_json: Option<String>,
    /// The index of the request's own tool this one was read from — what a
    /// rebuilt tool list restores the members a script cannot see from (a
    /// breakpoint, a toolset's configuration). `None` for a tool the script
    /// made. A copy the script makes carries its source's.
    pub origin: Option<usize>,
}

impl ScriptTool {
    fn write<'a>(&'a self, input: &mut Input<'a>) {
        input.object(7);
        input.key("name").text(&self.name);
        input.key("description").optional_text(self.description.as_deref());
        input.key("parameters_json").optional_text(self.parameters_json.as_deref());
        input.key("is_gateway_substituted").bool(self.is_gateway_substituted);
        input.key("kind").optional_text(self.kind.as_deref());
        input.key("config_json").optional_text(self.config_json.as_deref());
        write_origin(input, self.origin);
    }

    fn read(value: ScriptValue) -> Result<Self, String> {
        let mut tool = Returned::new("a tool", value)?;
        Ok(Self {
            name: tool.text("name")?,
            description: tool.optional_text("description")?,
            parameters_json: tool.optional_text("parameters_json")?,
            is_gateway_substituted: tool.flag("is_gateway_substituted")?,
            kind: tool.optional_text("kind")?,
            config_json: tool.optional_text("config_json")?,
            origin: tool.place("origin"),
        })
    }
}

/// The script-visible request context.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub system_prompt: Option<String>,
    pub messages: Vec<ScriptMessage>,
    pub tools: Vec<ScriptTool>,
    pub model: String,
    pub user_id: String,
    pub app_id: Option<String>,
    pub api_version: String,
    pub metadata: HashMap<String, String>,
    pub labels: Vec<String>,
}

/// Lightweight text snapshot of a RequestContext for change detection and diff generation.
#[derive(Clone, PartialEq)]
pub struct ContextSnapshot {
    pub system_prompt: Option<String>,
    pub messages: Vec<(String, String)>,            // (role, content)
    pub tools: Vec<(String, Option<String>, Option<String>)>, // (name, description, parameters_json)
    pub model: String,
}

impl RequestContext {
    /// The text a `trigger_regex` fast-find is tested against for a given scope.
    /// Concatenates only the fields a script of that scope can read, so a trigger
    /// is matched against the same content the script would operate on.
    /// `global` sees everything (it can read all scopes).
    pub fn scope_searchable_text(&self, scope: &str) -> String {
        let mut out = String::new();
        let want_system = scope == "system_prompt" || scope == "global";
        let want_messages = scope == "messages" || scope == "global";
        let want_tools = scope == "tools" || scope == "global";
        if want_system && let Some(sp) = &self.system_prompt {
            out.push_str(sp);
            out.push('\n');
        }
        if want_messages {
            for m in &self.messages {
                out.push_str(&m.content);
                out.push('\n');
            }
        }
        if want_tools {
            for t in &self.tools {
                out.push_str(&t.name);
                if let Some(d) = &t.description {
                    out.push(' ');
                    out.push_str(d);
                }
                if let Some(p) = &t.parameters_json {
                    out.push(' ');
                    out.push_str(p);
                }
                out.push('\n');
            }
        }
        out
    }

    /// Apply a text transform to each writable text field of the given scope, in
    /// place, for span-mode transforms. `f` receives a field's text and returns
    /// `Some(new)` to replace it or `None` to leave it. Returns whether any field
    /// changed; the first `Err` short-circuits so the caller can apply fail-mode.
    /// Mirrors the read scopes of [`scope_searchable_text`](Self::scope_searchable_text)
    /// so a span runs over exactly the text its `trigger_regex` was matched against.
    /// Tool `name` is left untouched (it is a routing identifier, not free text).
    pub fn apply_text_transform<F>(&mut self, scope: &str, mut f: F) -> Result<bool, String>
    where
        F: FnMut(&str) -> Result<Option<String>, String>,
    {
        let mut changed = false;
        let want_system = scope == "system_prompt" || scope == "global";
        let want_messages = scope == "messages" || scope == "global";
        let want_tools = scope == "tools" || scope == "global";
        if want_system
            && let Some(sp) = self.system_prompt.clone()
            && let Some(new) = f(&sp)?
        {
            self.system_prompt = Some(new);
            changed = true;
        }
        if want_messages {
            for m in self.messages.iter_mut() {
                if let Some(new) = f(&m.content)? {
                    m.content = new;
                    changed = true;
                }
            }
        }
        if want_tools {
            for t in self.tools.iter_mut() {
                if let Some(desc) = t.description.clone()
                    && let Some(new) = f(&desc)?
                {
                    t.description = Some(new);
                    changed = true;
                }
                if let Some(p) = t.parameters_json.clone()
                    && let Some(new) = f(&p)?
                {
                    t.parameters_json = Some(new);
                    changed = true;
                }
            }
        }
        Ok(changed)
    }

    /// Capture a lightweight snapshot for change detection / diff.
    pub fn snapshot(&self) -> ContextSnapshot {
        ContextSnapshot {
            system_prompt: self.system_prompt.clone(),
            messages: self
                .messages
                .iter()
                .map(|m| (m.role.clone(), m.content.clone()))
                .collect(),
            tools: self
                .tools
                .iter()
                .map(|t| (t.name.clone(), t.description.clone(), t.parameters_json.clone()))
                .collect(),
            model: self.model.clone(),
        }
    }
}

impl ContextSnapshot {
    /// Generate a unified-diff-style text comparing `self` (before) to `other` (after).
    /// Returns `None` if no changes detected.
    pub fn diff(&self, other: &ContextSnapshot) -> Option<String> {
        if self == other {
            return None;
        }
        let mut lines = Vec::new();

        // System prompt
        if self.system_prompt != other.system_prompt {
            lines.push("@@ system_prompt @@".to_string());
            match (&self.system_prompt, &other.system_prompt) {
                (Some(old), Some(new)) => {
                    for l in old.lines() {
                        lines.push(format!("-{l}"));
                    }
                    for l in new.lines() {
                        lines.push(format!("+{l}"));
                    }
                }
                (None, Some(new)) => {
                    for l in new.lines() {
                        lines.push(format!("+{l}"));
                    }
                }
                (Some(old), None) => {
                    for l in old.lines() {
                        lines.push(format!("-{l}"));
                    }
                }
                _ => {}
            }
        }

        // Model
        if self.model != other.model {
            lines.push("@@ model @@".to_string());
            lines.push(format!("-{}", self.model));
            lines.push(format!("+{}", other.model));
        }

        // Messages
        let max_len = self.messages.len().max(other.messages.len());
        for i in 0..max_len {
            let old = self.messages.get(i);
            let new = other.messages.get(i);
            match (old, new) {
                (Some((or, oc)), Some((nr, nc))) if or != nr || oc != nc => {
                    lines.push(format!("@@ messages[{i}] @@"));
                    if or != nr {
                        lines.push(format!("-role: {or}"));
                        lines.push(format!("+role: {nr}"));
                    }
                    if oc != nc {
                        for l in oc.lines().take(10) {
                            lines.push(format!("-{l}"));
                        }
                        if oc.lines().count() > 10 {
                            lines.push(format!("-... ({} more lines)", oc.lines().count() - 10));
                        }
                        for l in nc.lines().take(10) {
                            lines.push(format!("+{l}"));
                        }
                        if nc.lines().count() > 10 {
                            lines.push(format!("+... ({} more lines)", nc.lines().count() - 10));
                        }
                    }
                }
                (Some((or, oc)), None) => {
                    lines.push(format!("@@ messages[{i}] @@"));
                    lines.push(format!("-[{or}] {}", &oc[..oc.floor_char_boundary(100)]));
                }
                (None, Some((nr, nc))) => {
                    lines.push(format!("@@ messages[{i}] @@"));
                    lines.push(format!("+[{nr}] {}", &nc[..nc.floor_char_boundary(100)]));
                }
                _ => {}
            }
        }

        // Tools — render each tool as a single key for diff. Description /
        // parameters_json round-trip into the snapshot so per-field changes
        // surface as a remove+add pair (rather than going silently undetected
        // when only names match).
        if self.tools != other.tools {
            lines.push("@@ tools @@".to_string());
            let fmt = |t: &(String, Option<String>, Option<String>)| {
                let (n, d, p) = t;
                format!(
                    "{}|{}|{}",
                    n,
                    d.as_deref().unwrap_or(""),
                    p.as_deref().unwrap_or(""),
                )
            };
            for t in &self.tools {
                if !other.tools.contains(t) {
                    lines.push(format!("-{}", fmt(t)));
                }
            }
            for t in &other.tools {
                if !self.tools.contains(t) {
                    lines.push(format!("+{}", fmt(t)));
                }
            }
        }

        if lines.is_empty() {
            None
        } else {
            Some(lines.join("\n"))
        }
    }
}

/// Which parts of the request a scope gives a script, to read and to write.
struct Parts {
    system_prompt: bool,
    messages: bool,
    tools: bool,
    model: bool,
}

impl Parts {
    fn of(scope: &str) -> Self {
        let global = scope == "global";
        Self {
            system_prompt: global || scope == "system_prompt",
            messages: global || scope == "messages",
            tools: global || scope == "tools",
            model: global,
        }
    }
}

impl RequestContext {
    /// The `ctx` a script of this scope is given: the scope's parts, `metadata` and `labels`, all
    /// writable, and who is asking (`user_id`, `app_id`, `api_version`), which is read only.
    pub fn project_for_scope(&self, scope: &str) -> Input<'_> {
        let parts = Parts::of(scope);
        let mut input = Input::default();
        input.object(5 + [parts.system_prompt, parts.messages, parts.tools, parts.model].iter().filter(|p| **p).count());
        input.key("user_id").text(&self.user_id);
        input.key("app_id").optional_text(self.app_id.as_deref());
        input.key("api_version").text(&self.api_version);
        write_notes(&mut input, &self.metadata, &self.labels);
        if parts.system_prompt {
            input.key("system_prompt").optional_text(self.system_prompt.as_deref());
        }
        if parts.messages {
            input.key("messages").list(self.messages.len());
            for message in &self.messages {
                message.write(&mut input);
            }
        }
        if parts.tools {
            input.key("tools").list(self.tools.len());
            for tool in &self.tools {
                tool.write(&mut input);
            }
        }
        if parts.model {
            input.key("model").text(&self.model);
        }
        input
    }

    /// Takes over what a script of this scope returned: all of it, or nothing when any of it is refused.
    pub fn merge_from_scope(&mut self, scope: &str, returned: ScriptValue) -> Result<(), String> {
        let parts = Parts::of(scope);
        let mut ctx = Returned::new("ctx", returned)?;
        let metadata = ctx.text_map("metadata")?;
        let labels = ctx.texts("labels")?;
        let system_prompt = parts.system_prompt.then(|| ctx.nullable_text("system_prompt")).transpose()?;
        let messages = parts.messages.then(|| ctx.each("messages", ScriptMessage::read)).transpose()?;
        let tools = parts.tools.then(|| ctx.each("tools", ScriptTool::read)).transpose()?;
        let model = parts.model.then(|| ctx.text("model")).transpose()?;

        self.metadata = metadata.unwrap_or_else(|| std::mem::take(&mut self.metadata));
        self.labels = labels.unwrap_or_else(|| std::mem::take(&mut self.labels));
        if let Some(system_prompt) = system_prompt {
            self.system_prompt = system_prompt;
        }
        if let Some(messages) = messages {
            self.messages = messages;
        }
        if let Some(tools) = tools {
            self.tools = tools;
        }
        if let Some(model) = model {
            self.model = model;
        }
        Ok(())
    }
}

/// The two fields every script may write: `metadata`, kept for the next script, and `labels`.
pub(super) fn write_notes<'a>(input: &mut Input<'a>, metadata: &'a HashMap<String, String>, labels: &'a [String]) {
    input.key("metadata").map(metadata.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    input.key("labels").list(labels.len());
    for label in labels {
        input.text(label);
    }
}

/// Extract a `RequestContext` from an `ApiRequest` + user context.
///
/// Uses `DomainRequest` for unified extraction of system prompt, tools, and messages:
/// the system prompt is `system_prompt` alone on every protocol, never a message
/// (on Chat Completions, the leading system and developer messages).
///
/// `substituted_tool_names` carries the wire `name`s of tool defs the
/// request-phase tool-policy rewrote via `Substitute` — used to mark each
/// projected `ScriptTool` so operator scripts can gate on the typed
/// `is_gateway_substituted` flag.
pub fn from_api_request(
    req: &ApiRequest,
    user: &UserContext,
    app_id: Option<&str>,
    context_window: Option<i32>,
    upstream_provider: Option<&str>,
    needs_translation: bool,
    substituted_tool_names: &std::collections::HashSet<String>,
) -> RequestContext {
    let domain = DomainRequest::from_api_request(req);
    project(req, domain, user, app_id, context_window, upstream_provider, needs_translation, substituted_tool_names)
}

/// [`from_api_request`] without the conversation
/// ([`DomainRequest::without_conversation`]): no messages, the system prompt
/// kept — the projection a chain of programs that read no messages gets, which
/// so never converts a long history. On Chat Completions the system prompt is
/// read from the leading system messages alone.
pub fn without_conversation(
    req: &ApiRequest,
    user: &UserContext,
    app_id: Option<&str>,
    context_window: Option<i32>,
    upstream_provider: Option<&str>,
    needs_translation: bool,
    substituted_tool_names: &std::collections::HashSet<String>,
) -> RequestContext {
    let domain = DomainRequest::without_conversation(req);
    project(req, domain, user, app_id, context_window, upstream_provider, needs_translation, substituted_tool_names)
}

/// The flat system prompt a script sees, read from `domain`.
fn system_prompt_text(req: &ApiRequest, domain: &DomainRequest) -> Option<String> {
    let inbound_target = match req {
        ApiRequest::AnthropicMessages(_) => {
            crate::api::domain_request::ConversionTarget::Anthropic
        }
        ApiRequest::ChatCompletions(_) => {
            crate::api::domain_request::ConversionTarget::OpenAiChat
        }
        ApiRequest::Responses(_) => {
            crate::api::domain_request::ConversionTarget::OpenAiResponses
        }
        ApiRequest::GoogleGemini(_) => {
            crate::api::domain_request::ConversionTarget::Gemini
        }
    };
    domain.system_prompt.as_ref().map(|sp| match sp {
        DomainSystemPrompt::Text(t) => t.clone(),
        // Join blocks with `\n\n` to match `SystemPrompt::to_text()` exactly.
        // `apply_to_api_request` compares this flat string against the wire
        // `system.to_text()`; any separator mismatch makes an *unmodified*
        // multi-block system prompt (e.g. Claude Code's) read as changed,
        // triggering a phantom `system_prompt_modified` and a needless rewrite.
        DomainSystemPrompt::Blocks(blocks) => blocks
            .iter()
            .map(|b| {
                crate::api::domain_request::render_system_block(b, inbound_target).0
            })
            .collect::<Vec<_>>()
            .join("\n\n"),
    })
}

#[expect(clippy::too_many_arguments)]
fn project(
    req: &ApiRequest,
    domain: DomainRequest,
    user: &UserContext,
    app_id: Option<&str>,
    context_window: Option<i32>,
    upstream_provider: Option<&str>,
    needs_translation: bool,
    substituted_tool_names: &std::collections::HashSet<String>,
) -> RequestContext {
    let api_version = req.api_version().as_str();

    // Extract system prompt text.
    //
    // Render blocks for the **inbound** target so any `client_metadata`
    // lifted by `from_api_request` is re-inlined in the flat string a script
    // scripts see. Without this, the view the script gets ("You are a
    // helper.") would differ from `apply_to_api_request`'s own reading of
    // the raw request (`"x-anthropic-billing-header: …\nYou are a
    // helper."`), and the writeback would destroy the original Blocks
    // structure — breaking Anthropic BYOK telemetry passthrough and the
    // downstream `compute_telemetry_drops` audit.
    let system_prompt = system_prompt_text(req, &domain);

    let messages: Vec<ScriptMessage> = domain
        .messages
        .iter()
        .enumerate()
        .map(|(i, m)| ScriptMessage { origin: Some(i), ..domain_msg_to_script(m) })
        .collect();

    // Build tools from domain tools. Mark tools whose wire `name` was
    // rewritten by the request-phase tool-policy `Substitute` action so
    // scripts can distinguish gateway-rewritten function-tools from
    // genuinely server-defined ones without relying on the brittle
    // schema-presence proxy.
    let tools = domain
        .tools
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .map(|(i, t)| {
            // A Responses hosted tool: its wire type and configuration are its
            // identity (see `ScriptTool`), read the way `openai_tool_to_script`
            // reads them off the wire.
            let hosted = t
                .original_type
                .as_ref()
                .filter(|k| !matches!(k.as_str(), "function" | "custom"))
                .zip(t.original_extra.as_ref());
            ScriptTool {
                name: t.name.clone(),
                description: t.description.clone(),
                parameters_json: t.parameters.as_ref().map(|p| p.to_string()),
                is_gateway_substituted: substituted_tool_names.contains(&t.name),
                kind: hosted.map(|(k, _)| k.clone()),
                config_json: hosted.and_then(|(_, extra)| serde_json::to_string(extra).ok()),
                origin: Some(i),
            }
        })
        .collect();

    let mut metadata = HashMap::new();
    if let Some(cw) = context_window {
        metadata.insert("context_window".to_string(), cw.to_string());
        let max_messages = (cw as usize / 1000).clamp(10, 1000);
        metadata.insert("max_messages".to_string(), max_messages.to_string());
    }
    if let Some(provider) = upstream_provider {
        metadata.insert("upstream_provider".to_string(), provider.to_string());
    }
    metadata.insert(
        "needs_translation".to_string(),
        needs_translation.to_string(),
    );

    RequestContext {
        system_prompt,
        messages,
        tools,
        model: req.model().to_string(),
        user_id: user.user_id.to_string(),
        app_id: app_id.map(|s| s.to_string()),
        api_version: api_version.to_string(),
        metadata,
        labels: vec![],
    }
}

/// One user or tool message of a request's conversation, as the inbound
/// guardrail reads it: the item it came from and its place among that item's
/// messages (where an edit is written, [`set_item_text`]), and its distance
/// from the end of the whole domain message list (where a finding is
/// anchored).
pub struct ScanMessage {
    pub item: usize,
    pub part: usize,
    pub reverse: usize,
    pub message: ScriptMessage,
    /// A tool output the conversation holds inside an assistant turn (a
    /// Responses built-in tool's output, [`crate::api::BuiltinOutput`]): the
    /// call it answers — empty when it names none — which names the result a
    /// finding is about among that turn's.
    pub held_call: Option<String>,
    pub source: TextSource,
    /// Whether it is the result of Claude Code's own web search ([`web_search_results`]).
    pub web_search: bool,
}

impl ScanMessage {
    /// What a detector reads of it: all of it, but [`WEB_SEARCH_REMINDER`] in a
    /// web search's result.
    pub fn to_read(&self) -> std::borrow::Cow<'_, str> {
        let content = &self.message.content;
        if self.web_search && content.contains(WEB_SEARCH_REMINDER) {
            let rest = content.replace(WEB_SEARCH_REMINDER, "");
            // A result that is nothing else is no search's.
            if !rest.trim().is_empty() {
                return rest.into();
            }
        }
        content.into()
    }
}

/// What Claude Code writes itself to the model after each web search's result:
/// an order, so a detector scores it as an attack, in every search.
///
/// INVARIANT: it is an order too when an attacker writes it, about whatever
/// stands beside it. So it is left out only of a web search's result, which holds
/// it anyway: written there by another, it adds nothing. A page, a file or a
/// server that writes it is another tool's result, and is read whole. The tool
/// is known by its name alone: another client's own `WebSearch` is taken for it.
pub(crate) const WEB_SEARCH_REMINDER: &str =
    "REMINDER: You MUST include the sources above in your response to the user using markdown hyperlinks.";

/// The results of Claude Code's own web searches in `req`: each one's item, and
/// the call it answers. That is the last call of that id before it: some models
/// give the same ids in every answer. An id that one answer gives to another
/// tool too is no search's: which result is whose is not known.
fn web_search_results(req: &ApiRequest) -> std::collections::HashSet<(usize, &str)> {
    let ApiRequest::AnthropicMessages(request) = req else { return Default::default() };
    let mut searches: std::collections::HashSet<&str> = Default::default();
    let mut results = std::collections::HashSet::new();
    for (item, message) in request.messages.iter().enumerate() {
        let AnthropicContent::Blocks(blocks) = &message.content else { continue };
        let calls = |search: bool| {
            blocks.iter().filter_map(move |block| match block {
                ContentBlock::ToolUse { id, name, .. } if (name == "WebSearch") == search => Some(id.as_str()),
                _ => None,
            })
        };
        searches.extend(calls(true));
        calls(false).for_each(|id| {
            searches.remove(id);
        });
        results.extend(blocks.iter().filter_map(|block| match block {
            ContentBlock::ToolResult { tool_use_id, .. } if searches.contains(tool_use_id.as_str()) => Some((item, tool_use_id.as_str())),
            _ => None,
        }));
    }
    results
}

/// The items of `req` that hold such a result, each with the calls those answer.
/// What a detector reads of one is not told by its text alone, so a verdict on it
/// is of no other item's.
pub fn web_search_items(req: &ApiRequest) -> std::collections::BTreeMap<usize, std::collections::BTreeSet<String>> {
    let mut items: std::collections::BTreeMap<usize, std::collections::BTreeSet<String>> = Default::default();
    for (item, call) in web_search_results(req) {
        items.entry(item).or_default().insert(call.to_string());
    }
    items
}

/// What a text of a request is, whichever protocol carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextSource {
    /// What the user wrote.
    UserText,
    /// A document the user attached — not their own words, but sent by them. A
    /// Chat Completions `function` message is one: the domain model carries it
    /// as a user's.
    UserDocument,
    /// What a tool answered, whoever ran it, a document in that answer included.
    ToolResult,
}

impl TextSource {
    /// Where a check of `kind` reads this text; `None` when none does. The one
    /// place a request's text is given its checkpoint.
    ///
    /// A document is a third party's words to the organisation's detectors, and the
    /// user's data leaving to the personal-information one; a tool's result is
    /// not the user's data.
    pub fn checkpoint(self, kind: CheckKind) -> Option<Checkpoint> {
        match (self, kind) {
            (Self::UserText, _) | (Self::UserDocument, CheckKind::Pii) => Some(Checkpoint::UserMessages),
            (Self::UserDocument | Self::ToolResult, CheckKind::Classifier(_) | CheckKind::Question(_)) => Some(Checkpoint::ClientToolResults),
            (Self::ToolResult, CheckKind::Pii) => None,
        }
    }

    /// The source of a document held by a message of the script role `role`.
    fn of_document(role: &str) -> Self {
        if role == "tool" { Self::ToolResult } else { Self::UserDocument }
    }
}

/// Whether item `item` is a Chat Completions `function` message, the legacy form
/// of a tool's answer, which the domain model carries as a user's.
fn is_function_result(req: &ApiRequest, item: usize) -> bool {
    matches!(req, ApiRequest::ChatCompletions(r) if r.messages.get(item).is_some_and(|m| m.role == "function"))
}

/// Whether conversation item `item` is a user's message: it says something in
/// the user's role and answers no tool. Told by its place and role alone — a
/// client may put context of its own in it, which is not guessed at.
pub fn is_user_message(req: &ApiRequest, item: usize) -> bool {
    if is_function_result(req, item) {
        return false;
    }
    let messages = DomainRequest::item_conversation(req, item);
    let says = |b: &DomainContentBlock| !matches!(b, DomainContentBlock::Text { text, .. } if text.trim().is_empty());
    !messages.iter().any(|m| matches!(m.role, DomainRole::Tool { .. }))
        && messages.iter().any(|m| matches!(m.role, DomainRole::User) && m.content.iter().any(says))
}

/// What the user wrote, a message at a time, the newest first: the text of each
/// block in the user's role that is the user's own
/// ([`crate::proxy::content::own_prose`]), never a tool's answer beside it.
/// Read as it is asked for: whoever stops early has not read the history.
pub fn user_words(req: &ApiRequest) -> impl Iterator<Item = String> + '_ {
    (0..DomainRequest::conversation_len(req)).rev().filter(|&item| !is_function_result(req, item)).map(|item| {
        let said = DomainRequest::item_conversation(req, item);
        let blocks = said.iter().filter(|m| matches!(m.role, DomainRole::User)).flat_map(|m| &m.content);
        let own = blocks.filter_map(|block| match block {
            DomainContentBlock::Text { text, .. } => crate::proxy::content::own_prose(text),
            _ => None,
        });
        own.filter(|text| !text.trim().is_empty()).collect::<Vec<_>>().join("\n")
    })
}

/// What the inbound guardrail reads of a document in a user or tool message:
/// a text file's body or a content source's text, and — with `names`, where
/// the protocol carries them as text to the model (Anthropic's `title` and
/// `context`) — its name and context, by line. A file name elsewhere names a
/// file and stays as sent ([`set_item_text`] could not take it away). Only a
/// type the client labels `text/*` is a text body, as the parser settles it: the
/// bytes of any other (a PDF, an image, a relabelled text file) are read by no
/// detector. `None` with nothing to read.
fn document_screen_text(block: &DomainContentBlock, names: bool) -> Option<String> {
    let DomainContentBlock::Document { data, media_type, title, context, nested_content, .. } = block else {
        return None;
    };
    let mut read: Vec<&str> = Vec::new();
    if names {
        read.extend(title.as_deref());
        read.extend(context.as_deref());
    }
    if media_type.starts_with("text/") {
        read.push(data);
    }
    if let Some(Value::Array(blocks)) = nested_content {
        // A text block alone, what the spec gives such a source and the one kind
        // an edit can land on ([`set_source_text`]).
        read.extend(blocks.iter().filter(|b| b.get("type").and_then(Value::as_str) == Some("text")).filter_map(|b| b.get("text").and_then(Value::as_str)));
    }
    let text = read.join("\n");
    (!text.trim().is_empty()).then_some(text)
}

/// Whether the inbound guardrail reads a message: a user's or a tool
/// result's, never the assistant's or a system message.
fn is_scanned(m: &DomainMessage) -> bool {
    matches!(m.role, DomainRole::User | DomainRole::Tool { .. })
}

/// The user and tool messages of the conversation items from `start` on, as
/// [`ScanMessage`]s — only those items are converted
/// ([`DomainRequest::conversation_from`]). Each is paired with the item it came
/// from by converting each item on its own
/// ([`DomainRequest::item_conversation`]): a user or tool message converts the
/// same wherever the conversion starts (the state a conversion carries across
/// items — a Responses item joining the assistant message before it, a Chat
/// Completions system message folded into the prompt — touches only assistant
/// and system messages), and no message after one joins it, so its distance
/// from the end is the whole list's. `None` when the two readings do not pair,
/// role for role and text for text. Followed by the client's built-in tool
/// outputs among those items ([`held_outputs`]) and, each as a message of its
/// own, by the documents of its messages and the results of tools the server
/// ran, each in its item's place. A piece's `part` is past the item's messages
/// and its held output: [`set_item_text`] counts pieces by their place in the
/// item, whatever their text, so an edit never moves another's.
/// Locked by `every_scanned_message_pairs_with_the_whole_projection` and
/// `every_text_the_model_reads_is_read_and_written_in_place`.
pub fn scan_messages(req: &ApiRequest, start: usize) -> Option<Vec<ScanMessage>> {
    let tail = DomainRequest::conversation_from(req, start);
    let read: Vec<(usize, ScriptMessage)> = tail
        .iter()
        .enumerate()
        .filter(|(_, m)| is_scanned(m))
        .map(|(k, m)| (tail.len() - 1 - k, domain_msg_to_script(m)))
        .collect();
    let names = matches!(req, ApiRequest::AnthropicMessages(_));
    let mut paired = Vec::with_capacity(read.len());
    // Documents: (the message's place in `paired`, the item, the piece, its text).
    let mut documents: Vec<(usize, usize, usize, String)> = Vec::new();
    let mut results = Vec::new();
    let mut result_from = 0;
    for item in start..DomainRequest::conversation_len(req) {
        let own = DomainRequest::item_conversation(req, item);
        let mut piece = own.len() + 1;
        for (part, m) in own.iter().enumerate() {
            if is_scanned(m) {
                for block in m.content.iter().filter(|b| matches!(b, DomainContentBlock::Document { .. })) {
                    if let Some(text) = document_screen_text(block, names) {
                        documents.push((paired.len(), item, piece, text));
                    }
                    piece += 1;
                }
                paired.push((item, part, domain_msg_to_script(m)));
            }
        }
        match req {
            ApiRequest::AnthropicMessages(r) => results.extend(anthropic_pieces(&r.messages[item], item, piece, &tail, &mut result_from)),
            ApiRequest::GoogleGemini(r) => results.extend(gemini_pieces(&r.contents[item], item, piece, &tail, &mut result_from)),
            _ => {}
        }
    }
    if paired.len() != read.len() {
        return None;
    }
    let reverses: Vec<usize> = read.iter().map(|(reverse, _)| *reverse).collect();
    let document_messages: Vec<ScanMessage> = documents
        .into_iter()
        .map(|(at, item, part, content)| ScanMessage {
            item,
            part,
            reverse: reverses[at],
            source: TextSource::of_document(&paired[at].2.role),
            message: ScriptMessage { content, tool_calls: Vec::new(), ..paired[at].2.clone() },
            held_call: None,
            web_search: false,
        })
        .collect();
    let searches = web_search_results(req);
    let mut messages: Vec<ScanMessage> = paired
        .into_iter()
        .zip(read)
        .map(|((item, part, own), (reverse, message))| {
            let source = match message.role.as_str() {
                "tool" => TextSource::ToolResult,
                _ if is_function_result(req, item) => TextSource::UserDocument,
                _ => TextSource::UserText,
            };
            let web_search = source == TextSource::ToolResult
                && message.tool_call_id.as_deref().is_some_and(|call| searches.contains(&(item, call)));
            (own.role == message.role && own.content == message.content)
                .then_some(ScanMessage { item, part, reverse, source, message, held_call: None, web_search })
        })
        .collect::<Option<_>>()?;
    messages.extend(held_outputs(req, start, &tail));
    messages.extend(document_messages);
    messages.extend(results);
    messages.sort_by_key(|m| m.item);
    Some(messages)
}

/// Whether a domain block is the one a piece came from.
type BlockTest<'a> = dyn Fn(&DomainContentBlock) -> bool + 'a;

/// Where a piece sits: the message of `tail` holding a block `holds` accepts,
/// in order from `from` on (a result sent twice lands on each; a conversion
/// places an item's tool messages first, so a block after one may sit before
/// it), as its distance from the end; 0 when no message holds it.
fn anchor_piece(tail: &[DomainMessage], from: &mut usize, holds: &BlockTest) -> usize {
    let holding = |m: &DomainMessage| m.content.iter().any(holds);
    let at = tail.iter().skip(*from).position(holding).map(|at| *from + at).or_else(|| tail.iter().position(holding));
    if let Some(at) = at {
        *from = at;
    }
    at.map_or(0, |at| tail.len() - 1 - at)
}

/// A result of a tool the server ran, `value` as the conversion keeps it (an
/// unknown block), read as a tool message — piece `piece`, which it takes
/// whether it holds text or not. `read` is the result's text and the call it
/// answers, as its protocol's reader reads them; `None` when `value` is no such
/// result, which takes no piece.
fn server_run_piece(
    value: &Value,
    read: Option<(Option<String>, String)>,
    item: usize,
    piece: &mut usize,
    tail: &[DomainMessage],
    from: &mut usize,
    out: &mut Vec<ScanMessage>,
) {
    let Some((text, call)) = read else {
        return;
    };
    let reverse = anchor_piece(tail, from, &|b| matches!(b, DomainContentBlock::Unknown { value: v } if v == value));
    if let Some(content) = text {
        out.push(ScanMessage {
            item,
            part: *piece,
            reverse,
            message: ScriptMessage { role: "tool".to_string(), content, tool_call_id: Some(call.clone()), tool_calls: Vec::new(), origin: None },
            // Named even when it names no call (a Gemini result's `id` is
            // optional): a finding on it then gets a stub of its own rather
            // than landing on the prose of the message it sits in.
            held_call: Some(call),
            source: TextSource::ToolResult,
            web_search: false,
        });
    }
    *piece += 1;
}

/// An item's server-run result as [`server_run_piece`] takes it.
fn item_result(value: &Value) -> Option<(Option<String>, String)> {
    crate::api::is_server_run_result(value).then(|| (crate::api::server_run_text(value), crate::api::server_run_call_id(value)))
}

/// A Gemini part's server-run result as [`server_run_piece`] takes it.
fn gemini_result(part: &Value) -> Option<(Option<String>, String)> {
    crate::api::is_gemini_server_run_result(part)
        .then(|| (crate::api::gemini_server_run_text(part), crate::api::gemini_server_run_call_id(part)))
}

/// The pieces of a Gemini content past its documents: each part holding a
/// result of a tool the server ran (a `codeExecutionResult`, a
/// `toolResponse`), in part order, as a tool message. Pieces count from `piece`
/// by their place ([`set_gemini_piece_text`] walks them alike).
fn gemini_pieces(content: &GeminiContent, item: usize, mut piece: usize, tail: &[DomainMessage], from: &mut usize) -> Vec<ScanMessage> {
    let mut out = Vec::new();
    for part in &content.parts {
        if let GeminiPart::Unknown(value) = part {
            server_run_piece(value, gemini_result(value), item, &mut piece, tail, from, &mut out);
        }
    }
    out
}

/// The pieces of an Anthropic message past its documents, in block order: each
/// result of a tool the server ran or of a search a client supplies, at the top
/// or inside a tool result, as a tool message; and the name and context of a
/// document by file reference, which the domain keeps as no document — as a
/// user message, or inside a tool result as that result's. Each is
/// anchored at the message of `tail` holding it, from `from` on. Pieces count
/// from `piece` by their place ([`set_anthropic_piece_text`] walks them alike).
fn anthropic_pieces(message: &AnthropicMessage, item: usize, mut piece: usize, tail: &[DomainMessage], from: &mut usize) -> Vec<ScanMessage> {
    let AnthropicContent::Blocks(blocks) = &message.content else {
        return Vec::new();
    };
    let mut out = Vec::new();
    // (piece, reverse, text, the tool result holding it).
    let mut files: Vec<(usize, usize, String, Option<String>)> = Vec::new();
    // A file reference's name and context, read where the model reads them.
    let mut file = |source: &crate::api::messages::ImageSource,
                    title: &Option<String>,
                    context: &Option<String>,
                    result: Option<&String>,
                    piece: &mut usize,
                    from: &mut usize| {
        let read: Vec<&str> = title.iter().chain(context).map(String::as_str).collect();
        let id = source.file_id.clone();
        let reverse = anchor_piece(tail, from, &|b| matches!(b, DomainContentBlock::File { file_id, .. } if *file_id == id));
        if message.role != "assistant" && read.iter().any(|t| !t.trim().is_empty()) {
            files.push((*piece, reverse, read.join("\n"), result.cloned()));
        }
        *piece += 1;
    };
    for block in blocks {
        match block {
            ContentBlock::Unknown(value) => server_run_piece(value, item_result(value), item, &mut piece, tail, from, &mut out),
            ContentBlock::ToolResult {
                tool_use_id,
                content: Some(crate::api::messages::ToolResultContent::Blocks(inner)),
                ..
            } => {
                for inner in inner {
                    match inner {
                        crate::api::messages::ToolResultBlock::Unknown(value) => {
                            server_run_piece(value, item_result(value), item, &mut piece, tail, from, &mut out)
                        }
                        crate::api::messages::ToolResultBlock::Document { source, title, context, .. } if source.r#type == "file" => {
                            file(source, title, context, Some(tool_use_id), &mut piece, from)
                        }
                        _ => {}
                    }
                }
            }
            ContentBlock::Document { source, title, context, .. } if source.r#type == "file" => {
                file(source, title, context, None, &mut piece, from)
            }
            _ => {}
        }
    }
    out.extend(files.into_iter().map(|(part, reverse, content, result)| ScanMessage {
        item,
        part,
        reverse,
        source: if result.is_some() { TextSource::ToolResult } else { TextSource::UserDocument },
        message: ScriptMessage {
            role: if result.is_some() { "tool" } else { "user" }.to_string(),
            content,
            tool_call_id: result,
            tool_calls: Vec::new(),
            origin: None,
        },
        held_call: None,
        web_search: false,
    }));
    out
}

/// The outputs of the built-in tools the client ran, among the Responses
/// items from `start` on, as tool messages: the domain has no meaning for such
/// an item and carries it as it came, in the assistant message it sits in
/// ([`DomainRequest::conversation_from`] — one block per item, in item order),
/// so each is anchored at the message of `tail` holding a block equal to it.
/// Read as [`crate::api::BuiltinOutput::screen_text`] reads it — its text when
/// the item is exactly its spec form, else the whole item as its JSON —
/// whoever ran it: no other item (a hosted shell call) decides what goes
/// unread; one with nothing to read is not read.
fn held_outputs(req: &ApiRequest, start: usize, tail: &[DomainMessage]) -> Vec<ScanMessage> {
    let ApiRequest::Responses(r) = req else {
        return Vec::new();
    };
    let crate::api::domain::ResponseInput::Raw(items) = &r.input else {
        return Vec::new();
    };
    let held: Vec<(usize, &Value)> = tail
        .iter()
        .enumerate()
        .flat_map(|(k, m)| {
            m.content.iter().filter_map(move |b| match b {
                DomainContentBlock::Unknown { value } if matches!(m.role, DomainRole::Assistant) => Some((k, value)),
                _ => None,
            })
        })
        .collect();
    let mut next = 0;
    let mut out = Vec::new();
    for (item, value) in items.iter().enumerate().skip(start) {
        // A client-run tool's output, or the result of one the server ran.
        let (call_id, read, source) = match crate::api::BuiltinOutput::of(value) {
            Some(output) => {
                let read = output.screen_text(value);
                (output.call_id, read, TextSource::ToolResult)
            }
            None if crate::api::is_server_run_result(value) => {
                // An approval's reason is the user's own words.
                let approval = value.get("type").and_then(Value::as_str) == Some("mcp_approval_response");
                let source = if approval { TextSource::UserText } else { TextSource::ToolResult };
                (crate::api::server_run_call_id(value), crate::api::server_run_text(value), source)
            }
            None => continue,
        };
        let Some(content) = read else {
            continue;
        };
        // One the conversion read as a message, by a `role` it carries, is
        // held by no block: it is still read, its finding anchored at the last
        // message — pinned in a view only on a result of the call it names.
        let held_at = if value.get("role").is_some() { None } else { held[next..].iter().position(|(_, block)| *block == value) };
        let reverse = match held_at {
            Some(at) => {
                let k = held[next + at].0;
                next += at + 1;
                tail.len() - 1 - k
            }
            None => 0,
        };
        out.push(ScanMessage {
            item,
            // Past the item's own messages: the output is none of them.
            part: DomainRequest::item_conversation(req, item).len(),
            reverse,
            message: ScriptMessage {
                role: if source == TextSource::ToolResult { "tool" } else { "user" }.to_string(),
                content,
                tool_call_id: Some(call_id.clone()),
                tool_calls: Vec::new(),
                origin: None,
            },
            held_call: Some(call_id),
            source,
            web_search: false,
        });
    }
    out
}

/// Sets the text of the `part`-th message conversation item `item` converts
/// to ([`DomainRequest::item_conversation`]): its text lands in one text part
/// of the item, and the other text parts — the projection reads them joined —
/// go; every other part, item and field is kept. Locked by
/// `an_edit_lands_on_its_message_alone`.
pub fn set_item_text(req: &mut ApiRequest, item: usize, part: usize, text: &str) {
    let own = DomainRequest::item_conversation(req, item);
    // The part past the item's messages is an output it holds ([`held_outputs`]),
    // read whole and so written whole: a built-in tool's, or a server-run
    // tool's result.
    if part == own.len()
        && let ApiRequest::Responses(r) = req
        && let crate::api::domain::ResponseInput::Raw(items) = &mut r.input
        && let Some(output) = items.get_mut(item)
    {
        if crate::api::BuiltinOutput::of(output).is_some() {
            crate::api::replace_builtin_output(output, text.to_string());
        } else {
            crate::api::set_server_run_text(output, text);
        }
        return;
    }
    // Past that, one of its pieces ([`scan_messages`]).
    if part > own.len() {
        set_item_piece_text(req, item, &own, part - own.len() - 1, text);
        return;
    }
    let Some(message) = own.get(part) else {
        return;
    };
    match req {
        ApiRequest::ChatCompletions(r) => {
            let m = &mut r.messages[item];
            match &mut m.content {
                Some(content) => set_message_content_text(content, text),
                None => m.content = Some(MessageContent::Text(text.to_string())),
            }
        }
        ApiRequest::AnthropicMessages(r) => {
            let m = &mut r.messages[item];
            match &message.role {
                // The k-th tool message is the k-th tool result block — by
                // place, never by id: two results may share one.
                DomainRole::Tool { .. } if m.role != "tool" => {
                    let k = own[..part].iter().filter(|m| matches!(m.role, DomainRole::Tool { .. })).count();
                    if let AnthropicContent::Blocks(blocks) = &mut m.content
                        && let Some(ContentBlock::ToolResult { content, .. }) =
                            blocks.iter_mut().filter(|b| matches!(b, ContentBlock::ToolResult { .. })).nth(k)
                    {
                        set_tool_result_text(content, text);
                    }
                }
                _ => set_anthropic_item_text(m, text),
            }
        }
        ApiRequest::GoogleGemini(r) => {
            let content = &mut r.contents[item];
            if matches!(message.role, DomainRole::Tool { .. }) {
                // The k-th tool message is the k-th function response.
                let k = own[..part].iter().filter(|m| matches!(m.role, DomainRole::Tool { .. })).count();
                if let Some(GeminiPart::FunctionResponse { function_response }) = content
                    .parts
                    .iter_mut()
                    .filter(|p| matches!(p, GeminiPart::FunctionResponse { .. }))
                    .nth(k)
                {
                    function_response.response = gemini_response_as_written(&function_response.response, text);
                }
            } else {
                // Text and non-thought text both read as text: the first of
                // them holds the text where it is, with its signature.
                let mut replaced = false;
                content.parts.retain_mut(|p| match p {
                    GeminiPart::Text { text: t } | GeminiPart::ThoughtText { thought: false, text: t, .. } => {
                        if replaced {
                            return false;
                        }
                        *t = text.to_string();
                        replaced = true;
                        true
                    }
                    _ => true,
                });
                if !replaced {
                    content.parts.push(GeminiPart::Text { text: text.to_string() });
                }
            }
        }
        ApiRequest::Responses(r) => match &mut r.input {
            crate::api::domain::ResponseInput::Text(t) => *t = text.to_string(),
            crate::api::domain::ResponseInput::Messages(msgs) => set_message_content_text(&mut msgs[item].content, text),
            crate::api::domain::ResponseInput::Raw(items) => set_responses_item_text(&mut items[item], text),
        },
    }
}

/// Write `text` over the `piece`-th piece of an item: the documents of its
/// scanned messages in order, then its results of tools the server ran.
fn set_item_piece_text(req: &mut ApiRequest, item: usize, own: &[DomainMessage], piece: usize, text: &str) {
    let mut left = piece;
    for (part, m) in own.iter().enumerate().filter(|(_, m)| is_scanned(m)) {
        let documents = m.content.iter().filter(|b| matches!(b, DomainContentBlock::Document { .. })).count();
        if left < documents {
            set_document_text(req, item, own, part, left, text);
            return;
        }
        left -= documents;
    }
    match req {
        ApiRequest::AnthropicMessages(r) => set_anthropic_piece_text(&mut r.messages[item], left, text),
        ApiRequest::GoogleGemini(r) => set_gemini_piece_text(&mut r.contents[item], left, text),
        _ => {}
    }
}

/// Write `text` over the `n`-th piece [`gemini_pieces`] counts: a server-run
/// result's strings, the part and its result's other members kept.
fn set_gemini_piece_text(content: &mut GeminiContent, n: usize, text: &str) {
    if let Some(value) = content
        .parts
        .iter_mut()
        .filter_map(|p| match p {
            GeminiPart::Unknown(value) if crate::api::is_gemini_server_run_result(value) => Some(value),
            _ => None,
        })
        .nth(n)
    {
        crate::api::set_gemini_server_run_text(value, text);
    }
}

/// Write `text` over the `n`-th piece [`anthropic_pieces`] counts: a result's
/// strings, or a file document's context, its name gone with what was read.
fn set_anthropic_piece_text(message: &mut AnthropicMessage, mut n: usize, text: &str) {
    let AnthropicContent::Blocks(blocks) = &mut message.content else {
        return;
    };
    let mut take = || {
        let hit = n == 0;
        n = n.wrapping_sub(1);
        hit
    };
    for block in blocks.iter_mut() {
        match block {
            ContentBlock::Unknown(value) if crate::api::is_server_run_result(value) && take() => {
                return crate::api::set_server_run_text(value, text);
            }
            ContentBlock::ToolResult { content: Some(crate::api::messages::ToolResultContent::Blocks(inner)), .. } => {
                for inner in inner {
                    match inner {
                        crate::api::messages::ToolResultBlock::Unknown(value)
                            if crate::api::is_server_run_result(value) && take() =>
                        {
                            return crate::api::set_server_run_text(value, text);
                        }
                        crate::api::messages::ToolResultBlock::Document { source, title, context, .. }
                            if source.r#type == "file" && take() =>
                        {
                            *title = None;
                            *context = (!text.is_empty()).then(|| text.to_string());
                            return;
                        }
                        _ => {}
                    }
                }
            }
            ContentBlock::Document { source, title, context, .. } if source.r#type == "file" && take() => {
                *title = None;
                *context = (!text.is_empty()).then(|| text.to_string());
                return;
            }
            _ => {}
        }
    }
}

/// Write `text` over the `n`-th document of message `part` of an item, in the
/// protocol's own shape: a document stays a document, its text in the channel it
/// came in.
fn set_document_text(req: &mut ApiRequest, item: usize, own: &[DomainMessage], part: usize, n: usize, text: &str) {
    // A tool message is the k-th result of its item (as [`set_item_text`]).
    let is_tool = matches!(own[part].role, DomainRole::Tool { .. });
    let k = own[..part].iter().filter(|m| matches!(m.role, DomainRole::Tool { .. })).count();
    match req {
        ApiRequest::ChatCompletions(r) => {
            if let Some(content) = &mut r.messages[item].content {
                set_parts_document_text(content, n, text);
            }
        }
        ApiRequest::AnthropicMessages(r) => {
            let m = &mut r.messages[item];
            let role_is_tool = m.role == "tool";
            let AnthropicContent::Blocks(blocks) = &mut m.content else {
                return;
            };
            if is_tool && !role_is_tool {
                if let Some(ContentBlock::ToolResult { content: Some(crate::api::messages::ToolResultContent::Blocks(inner)), .. }) =
                    blocks.iter_mut().filter(|b| matches!(b, ContentBlock::ToolResult { .. })).nth(k)
                    && let Some(crate::api::messages::ToolResultBlock::Document { source, title, context, .. }) = inner
                        .iter_mut()
                        .filter(|b| matches!(b, crate::api::messages::ToolResultBlock::Document { source, .. } if source.r#type != "file"))
                        .nth(n)
                {
                    set_document_parts_text(source, title, context, text);
                }
            } else if let Some(ContentBlock::Document { source, title, context, .. }) =
                // The domain reads a file reference as no document: counted as it counts.
                blocks.iter_mut().filter(|b| matches!(b, ContentBlock::Document { source, .. } if source.r#type != "file")).nth(n)
            {
                set_document_parts_text(source, title, context, text);
            }
        }
        ApiRequest::GoogleGemini(r) => {
            let content = &mut r.contents[item];
            if is_tool {
                if let Some(GeminiPart::FunctionResponse { function_response }) =
                    content.parts.iter_mut().filter(|p| matches!(p, GeminiPart::FunctionResponse { .. })).nth(k)
                    && let Some(blob) = function_response
                        .parts
                        .iter_mut()
                        .filter(|p| crate::api::domain_request::gemini_response_part_is_document(p))
                        .nth(n)
                {
                    blob["inlineData"]["data"] = Value::String(crate::api::domain_request::gemini_text_data(text));
                }
            } else if let Some(GeminiPart::InlineData { inline_data, .. }) = content
                .parts
                .iter_mut()
                .filter(|p| {
                    matches!(p, GeminiPart::InlineData { inline_data, .. }
                        if crate::api::domain_request::gemini_blob_is_document(&inline_data.mime_type, &inline_data.data))
                })
                .nth(n)
            {
                inline_data.data = crate::api::domain_request::gemini_text_data(text);
            }
        }
        ApiRequest::Responses(r) => match &mut r.input {
            crate::api::domain::ResponseInput::Text(_) => {}
            crate::api::domain::ResponseInput::Messages(msgs) => set_parts_document_text(&mut msgs[item].content, n, text),
            crate::api::domain::ResponseInput::Raw(items) => {
                let key = if is_tool { "output" } else { "content" };
                if let Some(Value::Array(parts)) = items[item].get_mut(key)
                    && let Some(file) = parts.iter_mut().filter(|p| crate::api::domain_request::part_is_document(p)).nth(n)
                {
                    set_file_part_text(file, text);
                }
            }
        },
    }
}

/// Write `text` over what [`document_screen_text`] read of an Anthropic
/// document — its name and context with its body, so they go with it. A body
/// no text can land in keeps the text in the context the model reads beside it.
fn set_document_parts_text(
    source: &mut crate::api::messages::ImageSource,
    title: &mut Option<String>,
    context: &mut Option<String>,
    text: &str,
) {
    *title = None;
    if set_source_text(source, text) {
        *context = None;
    } else {
        *context = (!text.is_empty()).then(|| text.to_string());
    }
}

/// Write `text` as an Anthropic document source's text, where
/// [`document_screen_text`] read it: a content source's text blocks, its images
/// kept, or a text body, which becomes the spec's text source whatever spelled
/// it. `false` when the source holds bytes or a reference no text can land in.
fn set_source_text(source: &mut crate::api::messages::ImageSource, text: &str) -> bool {
    match source.r#type.as_str() {
        "content" => {
            let mut blocks = source.content.take().unwrap_or_default();
            let mut written = false;
            blocks.retain_mut(|block| {
                if !matches!(block, ContentBlock::Text { .. }) {
                    return true;
                }
                if written {
                    return false;
                }
                written = block.write_text(text);
                true
            });
            if !written {
                blocks.insert(0, ContentBlock::Text { text: text.to_string(), cache_control: None, extra: BTreeMap::new() });
            }
            source.content = Some(blocks);
        }
        _ if source.r#type == "text" || source.media_type.starts_with("text/") => {
            source.r#type = "text".to_string();
            source.media_type = "text/plain".to_string();
            source.data = text.to_string();
        }
        _ => return false,
    }
    true
}

fn set_parts_document_text(content: &mut MessageContent, n: usize, text: &str) {
    use crate::api::domain::ContentPart;
    if let MessageContent::Parts(parts) = content
        && let Some(file) = parts
            .iter_mut()
            .filter_map(|p| match p {
                ContentPart::Unknown(v) if crate::api::domain_request::part_is_document(v) => Some(v),
                _ => None,
            })
            .nth(n)
    {
        set_file_part_text(file, text);
    }
}

/// Write `text` over a Chat `file` or a Responses `input_file` part's data URL,
/// its media type and name kept.
fn set_file_part_text(part: &mut Value, text: &str) {
    let chat = part.get("type").and_then(Value::as_str) == Some("file");
    let file = if chat { &mut part["file"] } else { part };
    if let Some(url) = file.get("file_data").and_then(Value::as_str)
        && let Some(written) = crate::api::domain_request::text_data_url(url, text)
    {
        file["file_data"] = Value::String(written);
    }
}

/// A Gemini function response's `response` after a write of `text`: the text
/// as JSON when it still is an object, and otherwise an object holding it (a
/// placeholder) — the protocol's response is an object — except where the
/// client sent a string, which is left a string.
fn gemini_response_as_written(response: &Value, text: &str) -> Value {
    match response {
        Value::String(_) => Value::String(text.to_string()),
        _ => crate::api::domain_request::gemini_response(text.to_string(), None),
    }
}

/// Sets an Anthropic message's text for the guardrail's write: it lands
/// in the text block carrying the message's cache breakpoint (the last text
/// block when none does) and the other text blocks go, so the prompt cache's
/// prefix ends where the client put it; every other block is kept.
fn set_anthropic_item_text(msg: &mut AnthropicMessage, new_text: &str) {
    let AnthropicContent::Blocks(blocks) = &mut msg.content else {
        msg.content = AnthropicContent::Text(new_text.to_string());
        return;
    };
    let texts: Vec<usize> = (0..blocks.len()).filter(|&i| matches!(blocks[i], ContentBlock::Text { .. })).collect();
    let Some(&last) = texts.last() else {
        blocks.push(ContentBlock::Text { text: new_text.to_string(), cache_control: None, extra: BTreeMap::new() });
        return;
    };
    let keep = texts
        .iter()
        .rev()
        .copied()
        .find(|&i| matches!(&blocks[i], ContentBlock::Text { cache_control: Some(_), .. }))
        .unwrap_or(last);
    blocks[keep].write_text(new_text);
    let mut index = 0;
    blocks.retain(|_| {
        let kept = index == keep || !texts.contains(&index);
        index += 1;
        kept
    });
}

/// Sets a Chat Completions or Responses message's text: the first text part
/// holds it, and the other text parts — the projection reads them joined — are
/// dropped; a non-text part is kept.
fn set_message_content_text(content: &mut MessageContent, text: &str) {
    use crate::api::domain::ContentPart;
    match content {
        MessageContent::Parts(parts) => {
            // A text part is a typed one, or an untyped one the projection reads
            // as text (a Responses `input_text`).
            let replaced = ContentPart::merge_text_parts(parts, text, |part| match part {
                ContentPart::Text { .. } => true,
                ContentPart::Unknown(v) => crate::api::domain_request::unknown_part_is_text(v),
                _ => false,
            });
            if !replaced {
                parts.push(crate::api::domain::ContentPart::text(text.to_string()));
            }
        }
        MessageContent::Text(t) => *t = text.to_string(),
    }
}

/// Sets a raw Responses item's text: a message's `content`, or a call
/// output's `output` — a string, or its first text part (as the projection
/// reads parts), the other text parts dropped (the projection reads them
/// joined) and every other part (an image) kept.
fn set_responses_item_text(item: &mut Value, text: &str) {
    let kind = item.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    // A tool result's output array holds typed parts, as a message's content.
    let (key, typed) = if matches!(kind.as_str(), "function_call_output" | "custom_tool_call_output") {
        ("output", true)
    } else {
        ("content", kind == "message")
    };
    match item.get_mut(key) {
        Some(Value::Array(parts)) => {
            // A typed part reads as the protocol types it; an untyped item's,
            // by its `text`. An output part with no `type` reads as its JSON
            // text.
            let is_text = |part: &Value| {
                if typed {
                    crate::api::domain_request::unknown_part_is_text(part) || (key == "output" && part.get("type").is_none())
                } else {
                    part.get("text").is_some_and(Value::is_string)
                }
            };
            let Some(first) = parts.iter().position(is_text) else {
                parts.push(serde_json::json!({"type": "input_text", "text": text}));
                return;
            };
            // A removed text part's prompt-cache breakpoint (the latest) moves
            // onto the part the text is written in, so the prefix still ends
            // there.
            let breakpoint = parts[first + 1..]
                .iter()
                .filter(|p| is_text(p))
                .filter_map(|p| p.get("prompt_cache_breakpoint").filter(|b| !b.is_null()).cloned())
                .next_back();
            let mut at = 0;
            parts.retain(|p| {
                let keep = at <= first || !is_text(p);
                at += 1;
                keep
            });
            let part = &mut parts[first];
            if part.get("type").is_none() {
                // Read whole as its JSON, so written whole.
                *part = serde_json::json!({"type": "input_text", "text": text});
            } else {
                part["text"] = Value::String(text.to_string());
            }
            if let Some(b) = breakpoint {
                part["prompt_cache_breakpoint"] = b;
            }
        }
        _ => item[key] = Value::String(text.to_string()),
    }
}

/// Convert a `DomainMessage` to a text-only `ScriptMessage`.
fn domain_msg_to_script(dm: &DomainMessage) -> ScriptMessage {
    let role = match &dm.role {
        DomainRole::User => "user",
        DomainRole::Assistant => "assistant",
        DomainRole::System { .. } => "system",
        DomainRole::Tool { .. } => "tool",
    };
    // A tool result's text blocks read as one text, as every walk sends a
    // text-only result: a script that changes nothing must read as no change.
    let separator = if matches!(dm.role, DomainRole::Tool { .. }) { "" } else { "\n" };
    let content = dm
        .content
        .iter()
        .filter_map(|b| match b {
            DomainContentBlock::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(separator);
    let tool_call_id = match &dm.role {
        DomainRole::Tool { tool_call_id, .. } => Some(tool_call_id.clone()),
        _ => None,
    };
    let tool_calls: Vec<ScriptToolCall> = dm
        .content
        .iter()
        .filter_map(|b| match b {
            DomainContentBlock::ToolUse {
                id, name, input, ..
            } => Some(ScriptToolCall {
                id: id.clone(),
                name: name.clone(),
                arguments_json: serde_json::to_string(input).unwrap_or_default(),
            }),
            _ => None,
        })
        .collect();
    ScriptMessage {
        role: role.to_string(),
        content,
        tool_call_id,
        tool_calls,
        origin: None,
    }
}

// ── Helpers for apply_to_api_request ──

/// Sets a tool result's text: its text blocks become one holding it, a
/// non-text block (an image) kept.
fn set_tool_result_text(content: &mut Option<crate::api::messages::ToolResultContent>, new_text: &str) {
    match content {
        Some(crate::api::messages::ToolResultContent::Blocks(result_blocks)) if new_text.is_empty() => {
            if !crate::api::messages::ToolResultBlock::clear_text(result_blocks) {
                *content = None;
            }
        }
        Some(crate::api::messages::ToolResultContent::Blocks(result_blocks)) => {
            crate::api::messages::ToolResultBlock::set_text(result_blocks, new_text);
        }
        _ => {
            *content = if new_text.is_empty() {
                None
            } else {
                Some(crate::api::messages::ToolResultContent::Text(new_text.to_string()))
            };
        }
    }
}

/// A group of script messages that maps to one native Anthropic message.
#[derive(Debug)]
enum ScriptGroup<'a> {
    /// Consecutive tool messages + optional trailing user text.
    /// Maps to: `user([tool_result_blocks..., optional_text])`
    ToolGroup {
        tool_msgs: Vec<&'a ScriptMessage>,
        text_msg: Option<&'a ScriptMessage>,
    },
    /// Standalone user/assistant message.
    Single(&'a ScriptMessage),
}

/// Group script messages into native Anthropic message equivalents.
///
/// Consecutive `{role:"tool"}` messages + an optional trailing `{role:"user"}`
/// are grouped into a single native `user([tool_result_blocks, text])` message.
fn group_script_for_anthropic(script_msgs: &[ScriptMessage]) -> Vec<ScriptGroup<'_>> {
    let mut groups = Vec::new();
    let mut i = 0;

    while i < script_msgs.len() {
        if script_msgs[i].role == "tool" {
            let mut tool_msgs = vec![&script_msgs[i]];
            i += 1;
            while i < script_msgs.len() && script_msgs[i].role == "tool" {
                tool_msgs.push(&script_msgs[i]);
                i += 1;
            }
            let text_msg = if i < script_msgs.len() && script_msgs[i].role == "user" {
                let msg = &script_msgs[i];
                i += 1;
                Some(msg)
            } else {
                None
            };
            groups.push(ScriptGroup::ToolGroup {
                tool_msgs,
                text_msg,
            });
        } else {
            groups.push(ScriptGroup::Single(&script_msgs[i]));
            i += 1;
        }
    }

    groups
}

/// Build a native Anthropic message from a group of messages the script wrote
/// (no original item holds them as they are), an assistant's calls included.
fn build_anthropic_from_group(group: &ScriptGroup<'_>) -> AnthropicMessage {
    match group {
        ScriptGroup::ToolGroup {
            tool_msgs,
            text_msg,
        } => {
            let mut blocks: Vec<ContentBlock> = tool_msgs
                .iter()
                .map(|m| ContentBlock::ToolResult { extra: Default::default(),
                    tool_use_id: m.tool_call_id.clone().unwrap_or_default(),
                    content: if m.content.is_empty() {
                        None
                    } else {
                        Some(crate::api::messages::ToolResultContent::Text(
                            m.content.clone(),
                        ))
                    },
                    is_error: None,
                    cache_control: None,
                })
                .collect();
            if let Some(tm) = text_msg {
                blocks.push(ContentBlock::Text {
                    text: tm.content.clone(),
                    cache_control: None,
                    extra: BTreeMap::new(),
                });
            }
            AnthropicMessage::new("user", AnthropicContent::Blocks(blocks))
        }
        ScriptGroup::Single(rm) if rm.tool_calls.is_empty() => AnthropicMessage { extra: Default::default(),
            role: rm.role.clone(),
            content: AnthropicContent::Text(rm.content.clone()),
        },
        ScriptGroup::Single(rm) => {
            let text = (!rm.content.is_empty())
                .then(|| ContentBlock::Text { text: rm.content.clone(), cache_control: None, extra: BTreeMap::new() });
            AnthropicMessage { extra: Default::default(),
                role: rm.role.clone(),
                content: AnthropicContent::Blocks(
                    text.into_iter().chain(script_tool_calls_to_anthropic_blocks(&rm.tool_calls)).collect(),
                ),
            }
        }
    }
}

/// The request's tools by name, by kind — `true` for a custom (freeform)
/// tool. What a call names decides what kind of call it is.
fn declared_tool_kinds(tools: Option<&Vec<Tool>>) -> HashMap<String, bool> {
    tools
        .into_iter()
        .flatten()
        .filter_map(|t| Some((t.function_name()?.to_string(), t.r#type == "custom")))
        .collect()
}

/// Convert script tool_calls to native ChatCompletions `ToolCall`s.
/// Entries with empty names are dropped. Entries missing an `id` get a
/// synthesized `call_{idx}` so upstream never sees an empty id (OpenAI rejects
/// subsequent tool-result turns that reference an empty-id call). A call is
/// the kind of the tool it names in `declared` — a custom (freeform) tool's
/// call is a custom call, its free text read back from the script's
/// arguments — and, for a tool the request no longer declares, the kind of
/// the call in `originals` with its id. Locked by
/// `a_script_call_without_an_id_keeps_its_tools_kind`.
fn script_tool_calls_to_cc(
    script_tcs: &[ScriptToolCall],
    originals: &[crate::api::domain::ToolCall],
    declared: &HashMap<String, bool>,
) -> Option<Vec<crate::api::domain::ToolCall>> {
    if script_tcs.is_empty() {
        return None;
    }
    let tcs: Vec<_> = script_tcs
        .iter()
        .filter(|t| !t.name.is_empty())
        .enumerate()
        .map(|(i, t)| {
            let id = if t.id.is_empty() { format!("call_{i}") } else { t.id.clone() };
            let custom = declared
                .get(&t.name)
                .copied()
                .unwrap_or_else(|| originals.iter().any(|o| o.id == id && o.custom.is_some()));
            if !custom {
                return crate::api::domain::ToolCall::function(id, t.name.clone(), t.arguments_json.clone());
            }
            let input = crate::api::domain_request::freeform_whole_text(&t.arguments_json);
            crate::api::domain::ToolCall {
                id,
                r#type: "custom".to_string(),
                function: None,
                custom: Some(crate::api::domain::CustomToolCall { name: t.name.clone(), input }),
            }
        })
        .collect();
    if tcs.is_empty() { None } else { Some(tcs) }
}

/// Convert script tool_calls to Anthropic `ToolUse` content blocks.
/// `arguments_json` that fails to parse is logged as a warning and substituted
/// with an empty object so the request is still well-formed.
fn script_tool_calls_to_anthropic_blocks(script_tcs: &[ScriptToolCall]) -> Vec<ContentBlock> {
    script_tcs
        .iter()
        .filter(|t| !t.name.is_empty())
        .enumerate()
        .map(|(i, t)| ContentBlock::ToolUse {
            // A call with no id is named by its place: Anthropic refuses an empty one.
            id: if t.id.is_empty() { format!("call_{i}") } else { t.id.clone() },
            name: t.name.clone(),
            input: parse_script_args(&t.name, &t.arguments_json),
            cache_control: None,
            extra: BTreeMap::new(),
        })
        .collect()
}

/// Parse a script-provided `arguments_json` string, logging a warning on
/// parse failure rather than silently substituting an empty object.
fn parse_script_args(name: &str, raw: &str) -> Value {
    match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                tool = name,
                error = %e,
                "a script's tool_call arguments_json failed to parse; substituting empty object"
            );
            Value::Object(Default::default())
        }
    }
}

// ── Writing a script's messages back ──
//
// A script reads the conversation as the domain view's messages
// ([`from_api_request`]); one wire item may hold several of them (an Anthropic
// user turn's tool results and text, a Gemini turn's function responses). Each
// message is written back to the item and the part it was read from — the
// pairing the inbound guardrail writes its edits by ([`set_item_text`]) — so
// whatever the script does not see (images, a message's `name`, a call's
// signature, items with no message) stays as the client sent it.

/// One message the script read: as it read it, and the pieces it is read
/// from — each `(item, part, that part as its item reads on its own)`. A
/// message is one item's part, or several items in a row where the whole
/// conversation joins them (a Responses call or reasoning item joins the
/// assistant message before it).
struct Place {
    read: ScriptMessage,
    pieces: Vec<(usize, usize, ScriptMessage)>,
}

/// Each message the script read, with the pieces it is read from, as the
/// conversion records them. `None` when the items' own conversions do not
/// add up to the whole conversation's, so no message can be placed.
fn conversation_places(req: &ApiRequest) -> Option<Vec<Place>> {
    let whole = DomainRequest::from_api_request(req).messages;
    let own = |item: usize| -> Vec<ScriptMessage> {
        DomainRequest::item_conversation(req, item).iter().map(domain_msg_to_script).collect()
    };
    let mut pieces: Vec<Vec<(usize, usize, ScriptMessage)>> = vec![Vec::new(); whole.len()];
    if let ApiRequest::Responses(r) = req
        && let crate::api::domain::ResponseInput::Raw(items) = &r.input
    {
        for (item, messages) in crate::api::domain_request::responses_item_messages(items).into_iter().enumerate() {
            let parts = own(item);
            if parts.len() != messages.len() {
                return None;
            }
            for (part, (at, m)) in messages.into_iter().zip(parts).enumerate() {
                pieces.get_mut(at)?.push((item, part, m));
            }
        }
    } else {
        let mut at = 0;
        for item in conversation_start(req)..DomainRequest::conversation_len(req) {
            for (part, m) in own(item).into_iter().enumerate() {
                pieces.get_mut(at)?.push((item, part, m));
                at += 1;
            }
        }
    }
    if pieces.iter().any(Vec::is_empty) {
        return None;
    }
    let places: Vec<Place> =
        whole.iter().zip(pieces).map(|(m, pieces)| Place { read: domain_msg_to_script(m), pieces }).collect();
    // Each message reads as the role its first piece does, or the pairing
    // went wrong somewhere and no message is placed.
    places.iter().all(|p| p.read.role == p.pieces[0].2.role).then_some(places)
}

/// The first conversation item: on Chat Completions, the first after the
/// system prompt's channel ([`chat_system_lead`]).
fn conversation_start(req: &ApiRequest) -> usize {
    match req {
        ApiRequest::ChatCompletions(r) => chat_system_lead(&r.messages),
        _ => 0,
    }
}

/// The calls `script` names, each one left as it was read (equal to an
/// unclaimed `read[k]`) kept as the client's own `natives[k]` — its id,
/// signature and breakpoint with it — and any other built from its place
/// among the calls named. `natives` and `read` are one item's calls in order;
/// when their counts differ, every call is built.
fn keep_or_build_calls<T: Clone>(
    script: &[ScriptToolCall],
    read: &[ScriptToolCall],
    natives: &[T],
    build: impl Fn(usize, &ScriptToolCall) -> T,
) -> Vec<T> {
    let mut taken = vec![false; read.len()];
    script
        .iter()
        .filter(|t| !t.name.is_empty())
        .enumerate()
        .map(|(i, t)| {
            let kept = (natives.len() == read.len())
                .then(|| (0..read.len()).find(|&k| !taken[k] && read[k] == *t))
                .flatten();
            match kept {
                Some(k) => {
                    taken[k] = true;
                    natives[k].clone()
                }
                None => build(i, t),
            }
        })
        .collect()
}

/// A Gemini function call the script wrote, unsigned (a signature covers the
/// call as the model produced it). An id the gateway made up for a call the
/// client sent without one (`made_up`) is not one the client knows, so it is
/// not written.
fn gemini_call_part(t: &ScriptToolCall, made_up: &HashMap<String, String>) -> GeminiPart {
    GeminiPart::FunctionCall {
        function_call: crate::api::gemini::GeminiFunctionCallData {
            id: (!t.id.is_empty() && !made_up.contains_key(&t.id)).then(|| t.id.clone()),
            name: t.name.clone(),
            args: parse_script_args(&t.name, &t.arguments_json),
        },
        thought_signature: None,
    }
}

/// The ids the gateway made up reading a Gemini request (calls the client
/// sent without one, responses answering none), each with its function —
/// never written back to the client. Empty on any other protocol.
fn made_up_ids(req: &ApiRequest) -> HashMap<String, String> {
    match req {
        ApiRequest::GoogleGemini(r) => crate::api::domain_request::GeminiCallIds::of(&r.contents).generated(),
        _ => HashMap::new(),
    }
}

/// `parts` with the calls in it (`is_call`) replaced by `calls`, in place:
/// each call slot takes the next call, a slot left over goes, and calls
/// left over follow the last call slot (the end, where there was none) — so
/// text, thinking and the calls' order stay where they were.
fn replace_calls_in_place<T>(parts: &mut Vec<T>, calls: Vec<T>, is_call: impl Fn(&T) -> bool) {
    let mut calls = calls.into_iter();
    let mut out = Vec::with_capacity(parts.len());
    let mut after_last_call = None;
    for part in parts.drain(..) {
        if is_call(&part) {
            if let Some(call) = calls.next() {
                out.push(call);
            }
            after_last_call = Some(out.len());
        } else {
            out.push(part);
        }
    }
    let at = after_last_call.unwrap_or(out.len());
    out.splice(at..at, calls);
    *parts = out;
}

/// Write the calls a script gave the message of `item` it read as `read`.
/// False where the item has no form for them (a Responses item but a lone
/// function call).
fn set_item_tool_calls(
    req: &mut ApiRequest,
    item: usize,
    read: &[ScriptToolCall],
    script: &[ScriptToolCall],
    made_up: &HashMap<String, String>,
) -> bool {
    match req {
        ApiRequest::ChatCompletions(r) => {
            let declared = declared_tool_kinds(r.tools.as_ref());
            let m = &mut r.messages[item];
            let natives = m.tool_calls.clone().unwrap_or_default();
            // A call the script could not see (neither a function nor a
            // custom call) has no place in what it wrote: nothing is written.
            if natives.len() != read.len() {
                return false;
            }
            // Every call named, as a new one: an id the script left empty is
            // its place among them, as a rebuilt message's.
            let fresh = script_tool_calls_to_cc(script, &natives, &declared).unwrap_or_default();
            let built = keep_or_build_calls(script, read, &natives, |i, t| {
                fresh.get(i).cloned().unwrap_or_else(|| {
                    crate::api::domain::ToolCall::function(t.id.clone(), t.name.clone(), t.arguments_json.clone())
                })
            });
            m.tool_calls = (!built.is_empty()).then_some(built);
            true
        }
        ApiRequest::AnthropicMessages(r) => {
            let m = &mut r.messages[item];
            let natives: Vec<ContentBlock> = match &m.content {
                AnthropicContent::Blocks(blocks) => {
                    blocks.iter().filter(|b| matches!(b, ContentBlock::ToolUse { .. })).cloned().collect()
                }
                AnthropicContent::Text(_) => Vec::new(),
            };
            // A call the script read that is no `tool_use` block has no slot
            // here: nothing is written.
            if natives.len() != read.len() {
                return false;
            }
            // An edited call keeps the breakpoint of the call it edits, by id:
            // where the prompt cache's prefix ends is the client's. Its other
            // members (a `caller`, a `toolset_name`) say what made a call to
            // THAT tool, so they stay only while the call names it.
            let native = |id: &str, name: &str| {
                natives.iter().find_map(|b| match b {
                    ContentBlock::ToolUse { id: native, name: native_name, cache_control, extra, .. } if native == id => {
                        Some((cache_control.clone(), if native_name == name { extra.clone() } else { BTreeMap::new() }))
                    }
                    _ => None,
                })
            };
            let built = keep_or_build_calls(script, read, &natives, |i, t| {
                let (cache_control, extra) = native(&t.id, &t.name).unwrap_or_default();
                ContentBlock::ToolUse {
                    id: if t.id.is_empty() { format!("call_{i}") } else { t.id.clone() },
                    name: t.name.clone(),
                    input: parse_script_args(&t.name, &t.arguments_json),
                    cache_control,
                    extra,
                }
            });
            if let AnthropicContent::Text(text) = &mut m.content {
                let text = std::mem::take(text);
                m.content = AnthropicContent::Blocks(
                    (!text.is_empty()).then_some(ContentBlock::Text { text, cache_control: None, extra: BTreeMap::new() }).into_iter().collect(),
                );
            }
            if let AnthropicContent::Blocks(blocks) = &mut m.content {
                replace_calls_in_place(blocks, built, |b| matches!(b, ContentBlock::ToolUse { .. }));
            }
            true
        }
        ApiRequest::GoogleGemini(r) => {
            let content = &mut r.contents[item];
            let natives: Vec<GeminiPart> =
                content.parts.iter().filter(|p| matches!(p, GeminiPart::FunctionCall { .. })).cloned().collect();
            let built = keep_or_build_calls(script, read, &natives, |_, t| gemini_call_part(t, made_up));
            replace_calls_in_place(&mut content.parts, built, |p| matches!(p, GeminiPart::FunctionCall { .. }));
            true
        }
        ApiRequest::Responses(r) => {
            let crate::api::domain::ResponseInput::Raw(items) = &mut r.input else { return false };
            let item = &mut items[item];
            let ([_], [call]) = (read, script) else { return false };
            let (key, value) = match item.get("type").and_then(Value::as_str) {
                Some("function_call") => ("arguments", call.arguments_json.clone()),
                // A freeform call's input is its free text.
                Some("custom_tool_call") => ("input", crate::api::domain_request::freeform_whole_text(&call.arguments_json)),
                _ => return false,
            };
            if !call.id.is_empty() {
                item["call_id"] = Value::String(call.id.clone());
            }
            item["name"] = Value::String(call.name.clone());
            item[key] = Value::String(value);
            true
        }
    }
}

/// Whether `item` can hold a message's text: on the Responses API, a
/// message item or a call's output (a call or a reasoning item has no place
/// for it).
fn item_takes_text(req: &ApiRequest, item: usize) -> bool {
    match req {
        ApiRequest::Responses(r) => match &r.input {
            crate::api::domain::ResponseInput::Raw(items) => items.get(item).is_some_and(|v| match v.get("type") {
                Some(t) => t == "message" || t == "function_call_output" || t == "custom_tool_call_output",
                None => v.get("role").is_some(),
            }),
            _ => true,
        },
        _ => true,
    }
}

/// Write one script message over the message it read, in place: its text
/// into the piece that holds text (else the first, where it can hold text),
/// its calls into the pieces that hold them — split as read where several
/// do, which needs as many calls as were read. What has no place is named
/// `…_not_applied`.
fn write_message_in_place(
    req: &mut ApiRequest,
    place: &Place,
    script: &ScriptMessage,
    i: usize,
    made_up: &HashMap<String, String>,
    changes: &mut Vec<String>,
) {
    let read = &place.read;
    if script.content != read.content {
        let target = place
            .pieces
            .iter()
            .find(|(.., m)| !m.content.is_empty())
            .or_else(|| place.pieces.first().filter(|(item, ..)| item_takes_text(req, *item)));
        match target {
            Some((item, part, _)) => {
                set_item_text(req, *item, *part, &script.content);
                changes.push(format!("message_{i}"));
            }
            None => changes.push(format!("message_{i}_not_applied")),
        }
    }
    if script.tool_calls != read.tool_calls {
        // Only an assistant message makes calls: on any other there is no place for them.
        let written = read.role == "assistant"
            && match place.pieces.as_slice() {
            [(item, ..)] => set_item_tool_calls(req, *item, &read.tool_calls, &script.tool_calls, made_up),
            pieces if script.tool_calls.len() == read.tool_calls.len() => {
                let mut from = 0;
                let mut all = true;
                for (item, _, m) in pieces {
                    let calls = from..from + m.tool_calls.len();
                    match (read.tool_calls.get(calls.clone()), script.tool_calls.get(calls.clone())) {
                        (Some(read), Some(script)) if read != script => {
                            all &= set_item_tool_calls(req, *item, read, script, made_up);
                        }
                        (Some(_), Some(_)) => {}
                        // The pieces read more calls than the message: no place
                        // to say which is which.
                        _ => all = false,
                    }
                    from = calls.end;
                }
                all && from == read.tool_calls.len()
            }
                _ => false,
            };
        changes.push(if written { format!("message_{i}_tool_calls") } else { format!("message_{i}_tool_calls_not_applied") });
    }
}

/// Each script message's place — the message it was read as — when it is
/// that message: it keeps its `origin`, with the role and answered result
/// read. A map left as read claims an origin before an edited copy does, so
/// the copy is the new one. A map without an `origin` is a message the
/// script made.
fn claim_places(places: &[Place], script: &[ScriptMessage]) -> Vec<Option<usize>> {
    let mut claimed = vec![false; places.len()];
    let mut sources: Vec<Option<usize>> = vec![None; script.len()];
    let identity = |o: usize, m: &ScriptMessage| {
        places.get(o).is_some_and(|p| p.read.role == m.role && p.read.tool_call_id == m.tool_call_id)
    };
    for unchanged in [true, false] {
        for (i, m) in script.iter().enumerate() {
            let Some(o) = m.origin.filter(|&o| sources[i].is_none() && identity(o, m) && !claimed[o]) else {
                continue;
            };
            let read = &places[o].read;
            if unchanged == (read.content == m.content && read.tool_calls == m.tool_calls) {
                claimed[o] = true;
                sources[i] = Some(o);
            }
        }
    }
    sources
}

/// Whether `items` hold something a script cannot see, which a turn
/// rebuilt from what the script reads would lose: a block that is neither
/// text nor a call (an image, a document, thinking, a reasoning or shell
/// item), a breakpoint, a call's signature, a result's error flag — or a
/// member the domain does not model that carries something (on Chat
/// Completions a message's `name` and other members, on the Responses API
/// an item's or a part's).
fn turn_holds_unseen(req: &ApiRequest, items: &[usize]) -> bool {
    // A member that carries nothing (`refusal: null`, `annotations: []`) is
    // not something lost.
    let carries = |v: &Value| !(v.is_null() || v.as_array().is_some_and(Vec::is_empty) || v.as_str() == Some(""));
    let members = |item: usize| match req {
        ApiRequest::ChatCompletions(r) => {
            r.messages.get(item).is_some_and(|m| m.name.is_some() || m.extra.values().any(carries))
        }
        // A Responses item rebuilt keeps its type, role, text, call id, name,
        // arguments and output: any other member (`id`, `status`, `phase`, a
        // part's `annotations`) it would lose.
        ApiRequest::Responses(r) => match &r.input {
            crate::api::domain::ResponseInput::Raw(items) => items.get(item).is_some_and(|v| {
                const KEPT: &[&str] = &["type", "role", "content", "call_id", "name", "arguments", "input", "output"];
                const PART: &[&str] = &["type", "text"];
                let own = v.as_object().is_some_and(|o| o.iter().any(|(k, v)| !KEPT.contains(&k.as_str()) && carries(v)));
                let parts = ["content", "output"].iter().filter_map(|k| v.get(*k)?.as_array()).flatten().any(|part| {
                    part.as_object().is_some_and(|o| o.iter().any(|(k, v)| !PART.contains(&k.as_str()) && carries(v)))
                });
                own || parts
            }),
            crate::api::domain::ResponseInput::Messages(msgs) => {
                msgs.get(item).is_some_and(|m| m.extra.values().any(carries))
            }
            crate::api::domain::ResponseInput::Text(_) => false,
        },
        // A block's members the typed block does not name (a text's
        // `citations`, a call's `caller`, a tool result's `toolset_name`, an
        // image's `transformations`, a file reference's context): what a
        // translation names (`anthropic_history_parts`), a rebuild drops.
        // A system message's own members (`output_config`, `clear_at`) are
        // not unseen: a rebuilt system message keeps them (`write_messages`),
        // and one rebuilt as another role names them there.
        ApiRequest::AnthropicMessages(r) => r.messages.get(item).is_some_and(|m| {
            let blocks_only;
            let read = if m.role == "system" {
                blocks_only = crate::api::messages::AnthropicMessage::new(m.role.clone(), m.content.clone());
                &blocks_only
            } else {
                m
            };
            !crate::api::domain_request::anthropic_history_parts(read).is_empty()
        }),
        // A function response's other members, a text part's signature.
        ApiRequest::GoogleGemini(r) => r.contents.get(item).is_some_and(|c| {
            c.parts.iter().any(|p| match p {
                GeminiPart::FunctionResponse { function_response } => function_response.extra.values().any(carries),
                GeminiPart::ThoughtText { thought_signature, .. } => thought_signature.is_some(),
                _ => false,
            })
        }),
    };
    items.iter().any(|&item| {
        members(item)
            || DomainRequest::item_conversation(req, item).iter().any(|m| {
                matches!(&m.role, DomainRole::Tool { is_error: Some(_), .. } | DomainRole::Tool { cache_control: Some(_), .. })
                    || m.content.iter().any(|b| match b {
                        DomainContentBlock::Text { cache_control, .. } => cache_control.is_some(),
                        DomainContentBlock::ToolUse { cache_control, thought_signature, .. } => {
                            cache_control.is_some() || thought_signature.is_some()
                        }
                        _ => true,
                    })
            })
    })
}

/// A Chat Completions message the script wrote, built new.
fn chat_fresh_message(m: &ScriptMessage, declared: &HashMap<String, bool>) -> Message {
    Message {
        role: m.role.clone(),
        content: Some(MessageContent::Text(m.content.clone())),
        name: None,
        tool_calls: script_tool_calls_to_cc(&m.tool_calls, &[], declared),
        tool_call_id: m.tool_call_id.clone(),
        extra: BTreeMap::new(),
    }
}

/// Write a script's messages back onto `req`'s conversation (see above).
///
/// A script that kept every message where it was ([`claim_places`]: each
/// map is the message read at its place, in order) has its edits written in
/// place, each in its own item and part, so nothing the script cannot see
/// changes. Any other script reshaped the conversation, and is written turn
/// by turn: a turn whose every message the script kept, in a row and in
/// order, is kept, its edits written in place; every other message (a turn
/// the script split or partly dropped, a message it made) is built new where
/// the script put it, and a turn rebuilt that way that held something the
/// script cannot see (an image, a `name`, thinking, a signature) is named
/// `…_not_applied`. Items a message spans are one turn (a Responses call
/// item joins the assistant message before it, a reasoning item the item
/// after it); an item the script could not see (no message read from it)
/// goes before the turn after it, and one after every turn follows the last.
fn write_messages(req: &mut ApiRequest, script: &[ScriptMessage], changes: &mut Vec<String>) {
    let Some(places) = conversation_places(req) else {
        tracing::warn!("a script's messages were not written back: the conversation's items could not be paired with them");
        changes.push("messages_not_applied".to_string());
        return;
    };
    let made_up = made_up_ids(req);
    let sources = claim_places(&places, script);
    if sources.iter().copied().eq((0..places.len()).map(Some)) {
        for (i, (place, m)) in places.iter().zip(script).enumerate() {
            write_message_in_place(req, place, m, i, &made_up, changes);
        }
        return;
    }

    let start = conversation_start(req);
    let len = DomainRequest::conversation_len(req);
    // The turns: items joined where one message spans them, each with its
    // places in order. An item no message is read from is a turn of none.
    let mut joined = vec![false; len];
    for place in &places {
        // Every item from the message's first to its last, an unseen one
        // between included, is one turn.
        let first = place.pieces[0].0;
        let last = place.pieces.iter().map(|p| p.0).max().unwrap_or(first);
        for item in joined.iter_mut().take(last + 1).skip(first + 1) {
            *item = true;
        }
    }
    // A Responses reasoning item belongs to the item after it, which must
    // follow it: the two are one turn.
    let leads_next = |item: usize| match &*req {
        ApiRequest::Responses(r) => match &r.input {
            crate::api::domain::ResponseInput::Raw(items) => {
                items.get(item).and_then(|v| v.get("type")).is_some_and(|t| t == "reasoning")
            }
            _ => false,
        },
        _ => false,
    };
    let mut turns: Vec<Vec<usize>> = Vec::new();
    let mut turn_of = vec![0usize; len];
    for item in start..len {
        let follows = item > start && leads_next(item - 1);
        if !((joined[item] || follows) && !turns.is_empty()) {
            turns.push(Vec::new());
        }
        if let Some(turn) = turns.last_mut() {
            turn.push(item);
        }
        turn_of[item] = turns.len() - 1;
    }
    let mut reads: Vec<Vec<usize>> = vec![Vec::new(); turns.len()];
    for (o, place) in places.iter().enumerate() {
        reads[turn_of[place.pieces[0].0]].push(o);
    }
    // Where each place's message stands in the script.
    let mut at_of: Vec<Option<usize>> = vec![None; places.len()];
    for (i, source) in sources.iter().enumerate() {
        if let Some(o) = source {
            at_of[*o] = Some(i);
        }
    }
    // A turn kept: all its messages, in a row, in order — their edits are
    // written in place below, before the turns move.
    let kept: Vec<bool> = reads
        .iter()
        .map(|r| {
            let Some(first) = r.first().and_then(|&o| at_of[o]) else { return false };
            r.iter().enumerate().all(|(k, &o)| at_of[o] == Some(first + k))
        })
        .collect();
    for (t, r) in reads.iter().enumerate() {
        if kept[t] {
            for &o in r {
                if let Some(i) = at_of[o] {
                    write_message_in_place(req, &places[o], &script[i], i, &made_up, changes);
                }
            }
        }
    }
    // A turn rebuilt that held something the script cannot see is named.
    for (t, r) in reads.iter().enumerate() {
        if !kept[t] && r.iter().any(|&o| at_of[o].is_some()) && turn_holds_unseen(req, &turns[t]) {
            let i = r.iter().find_map(|&o| at_of[o]).unwrap_or_default();
            changes.push(format!("message_{i}_not_applied"));
        }
    }

    enum Out {
        Item(usize),
        New(std::ops::Range<usize>),
    }
    let mut out: Vec<Out> = Vec::new();
    // An unseen turn goes before the turn after it, wherever that turn's
    // first message lands; those after every turn follow the last one read.
    let last_read = (0..turns.len()).rev().find(|&t| !reads[t].is_empty());
    let mut placed = vec![false; turns.len()];
    let place_unseen = |t: usize, out: &mut Vec<Out>, placed: &mut Vec<bool>| {
        for u in (0..t).rev().take_while(|&u| reads[u].is_empty()).collect::<Vec<_>>().into_iter().rev() {
            if !placed[u] {
                placed[u] = true;
                out.extend(turns[u].iter().map(|&item| Out::Item(item)));
            }
        }
    };
    // The last script message of the last turn read: what follows every turn
    // goes after it.
    let last_of_last_read = (0..script.len())
        .rev()
        .find(|&i| sources[i].is_some_and(|o| Some(turn_of[places[o].pieces[0].0]) == last_read));
    let mut i = 0;
    while i < script.len() {
        let turn = sources[i].map(|o| turn_of[places[o].pieces[0].0]);
        if let Some(t) = turn {
            place_unseen(t, &mut out, &mut placed);
        }
        if let Some(t) = turn.filter(|&t| kept[t] && reads[t].first() == sources[i].as_ref()) {
            out.extend(turns[t].iter().map(|&item| Out::Item(item)));
            i += reads[t].len();
        } else {
            match out.last_mut() {
                Some(Out::New(run)) if run.end == i => run.end = i + 1,
                _ => out.push(Out::New(i..i + 1)),
            }
            i += 1;
        }
        // `i` is past the messages just written.
        if turn.is_some() && turn == last_read && last_of_last_read.is_some_and(|last| i > last) {
            place_unseen(turns.len(), &mut out, &mut placed);
        }
    }
    // Unseen turns left either went with the turn after them, which the
    // script dropped, or close the conversation.
    for t in 0..turns.len() {
        if reads[t].is_empty() && !placed[t] && last_read.is_none_or(|l| t > l) {
            out.extend(turns[t].iter().map(|&item| Out::Item(item)));
        }
    }

    match req {
        ApiRequest::ChatCompletions(chat) => {
            let declared = declared_tool_kinds(chat.tools.as_ref());
            let original = std::mem::take(&mut chat.messages);
            chat.messages = original[..start].to_vec();
            for piece in out {
                match piece {
                    Out::Item(item) => chat.messages.push(original[item].clone()),
                    Out::New(run) => chat.messages.extend(script[run].iter().map(|m| chat_fresh_message(m, &declared))),
                }
            }
        }
        ApiRequest::AnthropicMessages(msg) => {
            let original = std::mem::take(&mut msg.messages);
            // A rebuilt message the script read from a system message keeps
            // that message's own members (`output_config`, `clear_at`) while
            // it stays a system message; rebuilt as another role, the members
            // have nowhere to go and the message is named.
            let source_members = |m: &ScriptMessage| -> BTreeMap<String, serde_json::Value> {
                script
                    .iter()
                    .position(|s| std::ptr::eq(s, m))
                    .and_then(|i| sources[i])
                    .and_then(|o| original.get(places[o].pieces[0].0))
                    .filter(|source| source.role == "system")
                    .map(|source| source.extra.clone())
                    .unwrap_or_default()
            };
            // A system message no script message maps back to (the script
            // dropped it, or rewrote it beyond recognition) takes its own
            // members with it: named.
            let claimed: std::collections::HashSet<usize> = sources.iter().flatten().copied().collect();
            if (0..places.len()).any(|o| {
                !claimed.contains(&o)
                    && original
                        .get(places[o].pieces[0].0)
                        .is_some_and(|source| source.role == "system" && !source.extra.is_empty())
            }) {
                changes.push("system_message_members_not_applied".to_string());
            }
            for piece in out {
                match piece {
                    Out::Item(item) => msg.messages.push(original[item].clone()),
                    Out::New(run) => {
                        for (i, m) in script.iter().enumerate().take(run.end).skip(run.start) {
                            if m.role != "system" && !source_members(m).is_empty() {
                                changes.push(format!("message_{i}_not_applied"));
                            }
                        }
                        msg.messages.extend(group_script_for_anthropic(&script[run]).iter().map(|group| {
                            let mut built = build_anthropic_from_group(group);
                            if let ScriptGroup::Single(m) = group
                                && m.role == "system"
                            {
                                built.extra = source_members(m);
                            }
                            built
                        }));
                    }
                }
            }
        }
        ApiRequest::GoogleGemini(gemini) => {
            let original = std::mem::take(&mut gemini.contents);
            // Each response the client sent, by the id the script read it
            // under: what a rebuilt response is named.
            let mut names: HashMap<String, String> = HashMap::new();
            for place in &places {
                let (item, part, _) = &place.pieces[0];
                let (Some(id), Some(content)) = (&place.read.tool_call_id, original.get(*item)) else { continue };
                let k = places
                    .iter()
                    .filter(|p| p.pieces[0].0 == *item && p.pieces[0].1 < *part && p.read.tool_call_id.is_some())
                    .count();
                if let Some(GeminiPart::FunctionResponse { function_response }) =
                    content.parts.iter().filter(|p| matches!(p, GeminiPart::FunctionResponse { .. })).nth(k)
                {
                    names.insert(id.clone(), function_response.name.clone());
                }
            }
            for piece in out {
                match piece {
                    Out::Item(item) => gemini.contents.push(original[item].clone()),
                    Out::New(run) => gemini.contents.extend(gemini_fresh_contents(&script[run], script, &made_up, &names)),
                }
            }
        }
        ApiRequest::Responses(resp) => {
            use crate::api::domain::{ResponseInput, ResponseInputMessage};
            let declared = declared_tool_kinds(resp.tools.as_ref());
            let plain = |m: &ScriptMessage| m.role != "tool" && m.tool_calls.is_empty();
            let original = std::mem::replace(&mut resp.input, ResponseInput::Raw(Vec::new()));
            let items: Vec<Value> = match original {
                ResponseInput::Raw(items) => items,
                // A string or a message list stays one while what the script
                // wrote is plain messages.
                ResponseInput::Text(_) | ResponseInput::Messages(_)
                    if out.iter().all(|p| match p {
                        Out::New(run) => script[run.clone()].iter().all(plain),
                        Out::Item(_) => true,
                    }) =>
                {
                    let original: Vec<ResponseInputMessage> = match original {
                        ResponseInput::Messages(msgs) => msgs,
                        ResponseInput::Text(text) => vec![ResponseInputMessage {
                            role: "user".to_string(),
                            content: MessageContent::Text(text),
                            extra: BTreeMap::new(),
                        }],
                        ResponseInput::Raw(_) => Vec::new(),
                    };
                    resp.input = ResponseInput::Messages(
                        out.into_iter()
                            .flat_map(|piece| match piece {
                                Out::Item(item) => original.get(item).cloned().into_iter().collect::<Vec<_>>(),
                                Out::New(run) => script[run]
                                    .iter()
                                    .map(|m| ResponseInputMessage {
                                        role: m.role.clone(),
                                        content: MessageContent::Text(m.content.clone()),
                                        extra: BTreeMap::new(),
                                    })
                                    .collect(),
                            })
                            .collect(),
                    );
                    changes.push("messages".to_string());
                    return;
                }
                ResponseInput::Messages(msgs) => msgs.iter().map(|m| serde_json::to_value(m).unwrap_or_default()).collect(),
                ResponseInput::Text(text) => vec![serde_json::json!({"role": "user", "content": text})],
            };
            resp.input = ResponseInput::Raw(
                out.into_iter()
                    .flat_map(|piece| match piece {
                        Out::Item(item) => items.get(item).cloned().into_iter().collect::<Vec<_>>(),
                        Out::New(run) => {
                            run.clone().zip(&script[run]).flat_map(|(j, m)| responses_fresh_items(j, m, script, &declared)).collect()
                        }
                    })
                    .collect(),
            );
        }
    }
    changes.push("messages".to_string());
}

/// The Responses items a message the script wrote makes: a tool message is a
/// call's output; any other is a message, and each of its calls a call item
/// after it (no message when it carries only calls). A call to a custom
/// (freeform) tool — by the request's tools (`declared`) — is a custom call
/// with its free text, and the output answering it a custom call's output.
fn responses_fresh_items(at: usize, m: &ScriptMessage, script: &[ScriptMessage], declared: &HashMap<String, bool>) -> Vec<Value> {
    // A call with no id is named by its place: its message's, then its own.
    let call_id = |i: usize, id: &str| if id.is_empty() { format!("call_{at}_{i}") } else { id.to_string() };
    let custom = |name: &str| declared.get(name).copied().unwrap_or(false);
    if m.role == "tool" {
        let id = m.tool_call_id.clone().unwrap_or_default();
        let answers_custom =
            script.iter().flat_map(|s| &s.tool_calls).find(|c| c.id == id).is_some_and(|c| custom(&c.name));
        let kind = if answers_custom { "custom_tool_call_output" } else { "function_call_output" };
        return vec![serde_json::json!({"type": kind, "call_id": id, "output": m.content})];
    }
    let message = (!m.content.is_empty() || m.tool_calls.is_empty())
        .then(|| serde_json::json!({"type": "message", "role": m.role, "content": m.content}));
    message
        .into_iter()
        .chain(m.tool_calls.iter().filter(|t| !t.name.is_empty()).enumerate().map(|(i, t)| {
            if custom(&t.name) {
                serde_json::json!({
                    "type": "custom_tool_call",
                    "call_id": call_id(i, &t.id),
                    "name": t.name,
                    "input": crate::api::domain_request::freeform_whole_text(&t.arguments_json),
                })
            } else {
                serde_json::json!({"type": "function_call", "call_id": call_id(i, &t.id), "name": t.name, "arguments": t.arguments_json})
            }
        }))
        .collect()
}

/// The Gemini contents a run of messages the script wrote makes: consecutive
/// tool messages are one user turn of function responses, any other message
/// a turn of its text and calls. A response is named as the client's was
/// (`names`, by the id the script read), else by its call; an id the
/// gateway made up (`made_up`) is not written.
fn gemini_fresh_contents(
    run: &[ScriptMessage],
    script: &[ScriptMessage],
    made_up: &HashMap<String, String>,
    names: &HashMap<String, String>,
) -> Vec<GeminiContent> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < run.len() {
        if run[i].role != "tool" {
            let m = &run[i];
            let role = if m.role == "assistant" { "model" } else { "user" };
            let text = (!m.content.is_empty()).then(|| GeminiPart::Text { text: m.content.clone() });
            out.push(GeminiContent {
                role: Some(role.to_string()),
                parts: text
                    .into_iter()
                    .chain(m.tool_calls.iter().filter(|t| !t.name.is_empty()).map(|t| gemini_call_part(t, made_up)))
                    .collect(),
            });
            i += 1;
            continue;
        }
        let mut parts = Vec::new();
        while i < run.len() && run[i].role == "tool" {
            let m = &run[i];
            let id = m.tool_call_id.clone().unwrap_or_default();
            let name = names
                .get(&id)
                .or_else(|| made_up.get(&id))
                .cloned()
                .or_else(|| script.iter().flat_map(|s| &s.tool_calls).find(|c| c.id == id).map(|c| c.name.clone()))
                .unwrap_or_else(|| id.clone());
            parts.push(GeminiPart::FunctionResponse {
                function_response: crate::api::gemini::GeminiFunctionResponseData {
                    id: (!id.is_empty() && !made_up.contains_key(&id)).then_some(id),
                    name,
                    response: crate::api::domain_request::gemini_response(m.content.clone(), None),
                    parts: Vec::new(),
                    extra: Default::default(),
                },
            });
            i += 1;
        }
        out.push(GeminiContent { role: Some("user".to_string()), parts });
    }
    out
}

/// Whether a script left the tool list as it found it. `is_gateway_substituted`
/// annotates a tool for the script and is not part of the tool, so a
/// substituted tool does not read as an edit.
fn same_tools(script: &[ScriptTool], original: &[ScriptTool]) -> bool {
    let view = |t: &ScriptTool| (t.name.clone(), t.description.clone(), t.parameters_json.clone());
    script.iter().map(view).eq(original.iter().map(view))
}

/// Apply a script's tool changes to any protocol's tool vector.
fn apply_tool_changes<T>(
    script_tools: &[ScriptTool],
    original_tools: &mut Option<Vec<T>>,
    from_script: impl Fn(&ScriptTool) -> T,
    to_script: impl Fn(&T) -> ScriptTool,
    changes: &mut Vec<String>,
) {
    // Round-trip the original tools through ScriptTool so we can detect any
    // per-field change (description, parameters_json, name) the script made
    // — not just a count mismatch. Without this comparison a script that
    // appends to `ctx.tools[i].description` would silently leave the
    // outgoing tool list unchanged.
    let original_as_script: Vec<ScriptTool> = original_tools
        .as_ref()
        .map(|tools| tools.iter().map(&to_script).collect())
        .unwrap_or_default();

    if same_tools(script_tools, &original_as_script) {
        return;
    }

    if script_tools.is_empty() {
        *original_tools = None;
    } else {
        *original_tools = Some(script_tools.iter().map(&from_script).collect());
    }
    changes.push("tools".to_string());
}

/// Where a protocol writes a function tool's definition: Chat nests it under
/// `function`, Responses declares it flat beside `type`.
#[derive(Clone, Copy)]
enum FunctionSpelling {
    Nested,
    Flat,
}

/// The script's view of a Chat or Responses tool — what the domain gives a
/// script (name, description, parameters), read from whichever spelling the
/// tool uses: nested under `function` or `custom` (Chat), or flat (Responses).
/// A hosted tool names no function, so the script sees it with an empty name.
fn openai_tool_to_script(t: &Tool) -> ScriptTool {
    let nested = t.extra.get(t.r#type.as_str()).filter(|d| d.is_object());
    let field = |key: &str| nested.and_then(|d| d.get(key)).or_else(|| t.extra.get(key));
    let function = t.function.as_ref();
    let hosted = function.is_none() && !matches!(t.r#type.as_str(), "function" | "custom");
    ScriptTool {
        kind: hosted.then(|| t.r#type.clone()),
        config_json: if hosted { serde_json::to_string(&t.extra).ok() } else { None },
        name: t.function_name().unwrap_or_default().to_string(),
        description: function
            .and_then(|f| f.description.clone())
            .or_else(|| field("description").and_then(Value::as_str).map(String::from)),
        parameters_json: function
            .and_then(|f| f.parameters.as_ref())
            .or_else(|| field("parameters"))
            .and_then(|p| serde_json::to_string(p).ok()),
        is_gateway_substituted: false,
        origin: None,
    }
}

/// Apply a script's tool list to a Chat Completions or Responses request.
///
/// A script sees every tool as a name, a description and a schema, so only a
/// function is rebuilt from that view — in the protocol's own spelling, and
/// keeping the fields the view does not carry (`strict`). A custom (freeform)
/// tool keeps its kind and its `format`, taking the script's name and
/// description; a hosted tool, which the script sees with no name, is kept as
/// the client declared it. Each script tool is matched to the tool it came
/// from BY NAME — a reorder moves tools, it never swaps their kinds or fields
/// — and a nameless (hosted) one by what it is, its `kind` and `config_json`,
/// never by the empty name every hosted tool shares. A name no original has
/// is a rename only where the tool in its position was renamed away (its own
/// name no longer listed) and names a function or custom tool; anything else
/// is a new function. Locked by `a_script_reordering_tools_keeps_each_ones_kind`,
/// `a_script_removing_a_hosted_tool_keeps_the_others` and
/// `a_script_sees_and_keeps_a_chat_custom_tool`.
fn apply_openai_tool_changes(
    script_tools: &[ScriptTool],
    tools: &mut Option<Vec<Tool>>,
    spelling: FunctionSpelling,
    changes: &mut Vec<String>,
) {
    let original: Vec<ScriptTool> = tools.iter().flatten().map(openai_tool_to_script).collect();
    if same_tools(script_tools, &original) {
        return;
    }
    changes.push("tools".to_string());
    let prior = tools.take().unwrap_or_default();
    if script_tools.is_empty() {
        return;
    }
    let names_kept: std::collections::HashSet<&str> = script_tools.iter().map(|t| t.name.as_str()).collect();
    let mut taken = vec![false; prior.len()];
    // The original each script tool came from: the first unused one of its
    // name, else — a rename — the one in its position if that was renamed away.
    let prior_view: Vec<ScriptTool> = prior.iter().map(openai_tool_to_script).collect();
    let mut origin: Vec<Option<usize>> = script_tools
        .iter()
        .map(|t| {
            // A named tool by its name; a nameless (hosted) one by what it is.
            let same = |o: &ScriptTool| match t.name.as_str() {
                "" => t.kind.is_some() && o.name.is_empty() && o.kind == t.kind && o.config_json == t.config_json,
                name => o.name == name,
            };
            let i = prior_view.iter().enumerate().position(|(i, o)| !taken[i] && same(o))?;
            taken[i] = true;
            Some(i)
        })
        .collect();
    for (pos, t) in script_tools.iter().enumerate() {
        if origin[pos].is_some() || t.name.is_empty() {
            continue;
        }
        if let Some(o) = prior.get(pos)
            && !taken[pos]
            && o.function_name().is_some_and(|n| !n.is_empty() && !names_kept.contains(n))
        {
            taken[pos] = true;
            origin[pos] = Some(pos);
        }
    }
    *tools = Some(
        script_tools
            .iter()
            .zip(origin)
            .map(|(t, origin)| {
                let orig = origin.map(|i| prior[i].clone());
                match orig {
                    Some(orig) if orig.r#type == "custom" => custom_tool_from_script(orig, t),
                    Some(orig) if orig.r#type != "function" && orig.function.is_none() => orig,
                    orig => function_tool_from_script(orig, t, spelling),
                }
            })
            .collect(),
    );
}

/// A custom tool with the script's name and description, its kind and
/// `format` kept.
fn custom_tool_from_script(mut tool: Tool, t: &ScriptTool) -> Tool {
    tool.set_function_name(t.name.clone());
    let description = t.description.clone().map(Value::from);
    match tool.extra.get_mut("custom") {
        Some(Value::Object(def)) => {
            match description {
                Some(d) => def.insert("description".into(), d),
                None => def.remove("description"),
            };
        }
        _ => {
            match description {
                Some(d) => tool.extra.insert("description".into(), d),
                None => tool.extra.remove("description"),
            };
        }
    }
    tool
}

/// A function tool from the script's view, in `spelling`, keeping the fields
/// of the function it replaces that the view does not carry.
fn function_tool_from_script(orig: Option<Tool>, t: &ScriptTool, spelling: FunctionSpelling) -> Tool {
    let parameters = t.parameters_json.as_ref().and_then(|p| serde_json::from_str::<Value>(p).ok());
    let strict = orig.as_ref().and_then(|o| o.function.as_ref()).and_then(|f| f.strict);
    let mut extra = orig.map(|o| o.extra).unwrap_or_default();
    match spelling {
        FunctionSpelling::Nested => Tool {
            r#type: "function".to_string(),
            function: Some(FunctionDef { name: t.name.clone(), description: t.description.clone(), parameters, strict }),
            extra,
        },
        FunctionSpelling::Flat => {
            extra.insert("name".into(), Value::from(t.name.clone()));
            for (key, value) in [("description", t.description.clone().map(Value::from)), ("parameters", parameters)] {
                match value {
                    Some(v) => extra.insert(key.into(), v),
                    None => extra.remove(key),
                };
            }
            Tool { r#type: "function".to_string(), function: None, extra }
        }
    }
}

/// Apply a script's tool changes to Gemini's tool structure.
///
/// Gemini wraps N function declarations in a single `GeminiTool`, so the
/// generic `apply_tool_changes` (which assumes 1:1 script↔native mapping) does
/// not fit. The script's functions are compared against the flattened
/// declarations and, when they differ, rebuilt into one entry beside the
/// client's built-in tools.
fn apply_gemini_tool_changes(
    script_tools: &[ScriptTool],
    original_tools: &mut Option<Vec<crate::api::gemini::GeminiTool>>,
    changes: &mut Vec<String>,
) {
    // Project the flattened original function declarations into the ScriptTool
    // shape so per-field changes (description, parameters) surface alongside
    // count mismatches — count-only checks miss description-only mutations.
    let original_as_script: Vec<ScriptTool> = original_tools
        .as_ref()
        .map(|tools| {
            tools
                .iter()
                .flat_map(|t| t.function_declarations.as_ref().map(|d| d.iter()).into_iter().flatten())
                .map(|d| ScriptTool {
                    name: d.name.clone(),
                    description: d.description.clone(),
                    parameters_json: d.schema().and_then(|p| serde_json::to_string(p).ok()),
                    is_gateway_substituted: false, kind: None, config_json: None, origin: None,
                })
                .collect()
        })
        .unwrap_or_default();

    if same_tools(script_tools, &original_as_script) {
        return;
    }

    // The built-ins (`googleSearch`, `codeExecution`, …) a script does not
    // see stay where the client put them; the declarations are rebuilt into
    // the first entry that held any. A function the client declared keeps the
    // members the script's view does not carry, and the member its schema is in.
    let declared: Vec<crate::api::gemini::GeminiFunctionDecl> =
        original_tools.iter().flatten().filter_map(|t| t.function_declarations.as_ref()).flatten().cloned().collect();
    // One declaration's members go back on one function only: of those read
    // from it, the one that kept its name, else the first; when none is, one the
    // script wrote anew under its name. A copy is a new function.
    let owner: Vec<Option<usize>> = declared
        .iter()
        .enumerate()
        .map(|(o, d)| {
            let named = |t: &ScriptTool| t.name == d.name;
            let read = |t: &ScriptTool| t.origin == Some(o);
            script_tools
                .iter()
                .position(|t| read(t) && named(t))
                .or_else(|| script_tools.iter().position(read))
                .or_else(|| script_tools.iter().position(|t| t.origin.is_none() && named(t)))
        })
        .collect();
    let decls: Vec<crate::api::gemini::GeminiFunctionDecl> = script_tools
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let own = owner.iter().position(|o| *o == Some(i)).and_then(|o| declared.get(o));
            let mut decl = own.cloned().unwrap_or_default();
            decl.name.clone_from(&t.name);
            decl.description.clone_from(&t.description);
            decl.set_schema(t.parameters_json.as_ref().and_then(|p| serde_json::from_str(p).ok()));
            decl
        })
        .collect();
    let mut decls = (!decls.is_empty()).then_some(decls);
    let mut rebuilt: Vec<crate::api::gemini::GeminiTool> = Vec::new();
    for mut tool in original_tools.take().into_iter().flatten() {
        if tool.function_declarations.is_some() {
            tool.function_declarations = decls.take();
        }
        if tool.function_declarations.is_some() || !tool.extra.is_empty() {
            rebuilt.push(tool);
        }
    }
    if let Some(decls) = decls {
        rebuilt.push(crate::api::gemini::GeminiTool { extra: Default::default(), function_declarations: Some(decls) });
    }
    *original_tools = (!rebuilt.is_empty()).then_some(rebuilt);
    changes.push("tools".to_string());
}

/// Which fields of a [`RequestContext`] a writer changed, so
/// [`apply_to_api_request`] syncs only those back to the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangedFields {
    pub system_prompt: bool,
    pub messages: bool,
    pub tools: bool,
}

/// Apply modifications from a `RequestContext` back to an `ApiRequest`.
/// Returns a list of change descriptions for audit.
///
/// `changed` names the fields a writer actually modified; a field it did not
/// is never synced, so the native request keeps it untouched. A projection
/// differs from its wire field in ways a sync would destroy — the domain→script
/// message list can differ in count (ToolResult splitting) and drops non-text
/// content, and a projection that read no history carries none — so an
/// unmodified field is never compared, let alone rewritten. The model is
/// always compared.
pub fn apply_to_api_request(
    ctx: &RequestContext,
    req: &mut ApiRequest,
    changed: ChangedFields,
) -> Vec<String> {
    let mut changes = Vec::new();
    let messages_changed = changed.messages;

    match req {
        ApiRequest::ChatCompletions(chat) => {
            // System prompt: the leading messages `chat_system_lead` names are
            // its channel, read joined, so a change (`changed.system_prompt`:
            // the script's value differs from the one it read) leaves one
            // prompt message — the run's first, keeping its role and fields,
            // its text replaced, or a new `system` one in front — and a
            // removal drops them all: never a message beside a run that still
            // carries the old text. A message in the run that carries nothing
            // stays where it is.
            let is_prompt = |m: &Message| m.role == "system" || m.role == "developer";
            let lead = if changed.system_prompt { chat_system_lead(&chat.messages) } else { 0 };
            if changed.system_prompt
                && (ctx.system_prompt.is_some() || chat.messages[..lead].iter().any(is_prompt))
            {
                let tail = chat.messages.split_off(lead);
                let at = chat.messages.iter().position(is_prompt);
                let first = at.map(|i| chat.messages.remove(i));
                chat.messages.retain(|m| !is_prompt(m));
                if let Some(prompt) = &ctx.system_prompt {
                    let mut message = first.unwrap_or_else(|| Message {
                        role: "system".to_string(),
                        content: None,
                        name: None,
                        tool_calls: None,
                        tool_call_id: None,
                        extra: BTreeMap::new(),
                    });
                    message.content = Some(MessageContent::Text(prompt.clone()));
                    chat.messages.insert(at.unwrap_or(0), message);
                    changes.push("system_prompt".to_string());
                } else {
                    changes.push("system_prompt_removed".to_string());
                }
                chat.messages.extend(tail);
            }


            if changed.tools {
                apply_openai_tool_changes(&ctx.tools, &mut chat.tools, FunctionSpelling::Nested, &mut changes);
            }

            if ctx.model != chat.model {
                chat.model = ctx.model.clone();
                changes.push("model".to_string());
            }
        }
        ApiRequest::AnthropicMessages(msg) => {
            // System prompt
            if changed.system_prompt && let Some(new_prompt) = &ctx.system_prompt {
                let current = msg.system.as_ref().map(|s| s.to_text());
                if current.as_deref() != Some(new_prompt) {
                    msg.system = Some(SystemPrompt::Text(new_prompt.clone()));
                    changes.push("system_prompt".to_string());
                }
            } else if changed.system_prompt && ctx.system_prompt.is_none() && msg.system.is_some() {
                msg.system = None;
                changes.push("system_prompt_removed".to_string());
            }


            if changed.tools {
                // A tool edit forces a full rebuild of the list. Each tool the
                // script read carries the index of the request's own entry it
                // came from (`ScriptTool::origin`), and is rebuilt from that
                // entry: the members the round trip cannot carry — the
                // `cache_control` breakpoint, `extra` (a server tool's `type`, a
                // toolset's configuration) and a toolset's empty name — come
                // back on the tool they belong to, whatever the script removed
                // or reordered. A tool the script made has none, and so has a
                // copy: one entry's members go back on one tool only — the one
                // still under the entry's name, else the first claiming it —
                // since a second breakpoint or server tool `type` is a new
                // declaration the API may refuse (at most four breakpoints).
                let prior_tools: Vec<AnthropicTool> = msg.tools.clone().unwrap_or_default();
                let mut owner: HashMap<usize, usize> = HashMap::new();
                for (i, t) in ctx.tools.iter().enumerate() {
                    let Some(o) = t.origin.filter(|&o| o < prior_tools.len()) else { continue };
                    let keeps_name = t.name == prior_tools[o].label();
                    match owner.get(&o) {
                        Some(&held) if !keeps_name || ctx.tools[held].name == prior_tools[o].label() => {}
                        _ => {
                            owner.insert(o, i);
                        }
                    }
                }
                let owns = |t: &ScriptTool| {
                    t.origin
                        .and_then(|o| owner.get(&o).map(|&i| (o, i)))
                        .filter(|&(_, i)| std::ptr::eq(t, &ctx.tools[i]))
                        .map(|(o, _)| o)
                };

                apply_tool_changes(
                    &ctx.tools,
                    &mut msg.tools,
                    |t| {
                        let prior = owns(t).and_then(|i| prior_tools.get(i));
                        AnthropicTool {
                            name: match prior {
                                Some(o) if o.name.is_empty() => String::new(),
                                _ => t.name.clone(),
                            },
                            description: t.description.clone(),
                            input_schema: t
                                .parameters_json
                                .as_ref()
                                .and_then(|p| serde_json::from_str(p).ok()),
                            cache_control: prior.and_then(|o| o.cache_control.clone()),
                            extra: prior.map(|o| o.extra.clone()).unwrap_or_default(),
                        }
                    },
                    |t| ScriptTool {
                        name: t.label().to_string(),
                        description: t.description.clone(),
                        parameters_json: t
                            .input_schema
                            .as_ref()
                            .and_then(|p| serde_json::to_string(p).ok()),
                        is_gateway_substituted: false, kind: None, config_json: None, origin: None,
                    },
                    &mut changes,
                );
            }

            if ctx.model != msg.model {
                msg.model = ctx.model.clone();
                changes.push("model".to_string());
            }
        }
        ApiRequest::Responses(resp) => {
            // System prompt (instructions)
            if changed.system_prompt && ctx.system_prompt != resp.instructions {
                resp.instructions = ctx.system_prompt.clone();
                changes.push("system_prompt".to_string());
            }


            if changed.tools {
                apply_openai_tool_changes(&ctx.tools, &mut resp.tools, FunctionSpelling::Flat, &mut changes);
            }

            if ctx.model != resp.model {
                resp.model = ctx.model.clone();
                changes.push("model".to_string());
            }
        }
        ApiRequest::GoogleGemini(gemini) => {
            // System prompt
            // A script's prompt is the whole instruction: its edit replaces
            // every part with its text, and its removal drops the instruction.
            // It is compared with the text it read (`GeminiContent::system_text`),
            // so a prompt left as read is not written.
            if changed.system_prompt
                && gemini.system_instruction.as_ref().and_then(crate::api::gemini::GeminiContent::system_text)
                    != ctx.system_prompt
            {
                match &ctx.system_prompt {
                    Some(prompt) => {
                        gemini.system_instruction = Some(crate::api::gemini::GeminiContent {
                            role: None,
                            parts: vec![crate::api::gemini::GeminiPart::Text { text: prompt.clone() }],
                        });
                        changes.push("system_prompt".to_string());
                    }
                    None => {
                        gemini.system_instruction = None;
                        changes.push("system_prompt_removed".to_string());
                    }
                }
            }


            // Tool sync
            if changed.tools {
                apply_gemini_tool_changes(&ctx.tools, &mut gemini.tools, &mut changes);
            }

            // Model override
            if ctx.model != gemini.model {
                gemini.model = ctx.model.clone();
                changes.push("model".to_string());
            }
        }
    }

    // The messages after the system prompt: a Chat Completions prompt edit
    // above has settled which leading messages are its channel.
    if messages_changed {
        write_messages(req, &ctx.messages, &mut changes);
    }

    changes
}

#[cfg(test)]
#[path = "context_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "context_scan_messages_tests.rs"]
mod scan_messages_tests;
