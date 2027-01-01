//! Tool names every upstream takes, and the client's own given back.
//!
//! OpenAI's function names match `[a-zA-Z0-9_-]{1,64}`; Anthropic and Gemini
//! take 128 characters. A request may be sent to any of them, so a name is held
//! to the narrowest. The request pass rewrites tool definitions, tool calls in
//! messages and tool result references on every protocol, as the last
//! request-phase transform step.
//!
//! Invariant to preserve: a name the request pass changes becomes one that
//! nothing else has ([`fit_name`]), and [`SentNames`] gives the tool its own
//! name back in the answer before a rule, the audit or the client reads it. A
//! client runs no tool under a name it never declared. Leaving out the characters
//! no name may have is not enough: `read.file` would read as the client's, a
//! removed or another server's `readfile`.

use std::collections::{HashMap, HashSet};

use crate::api::ApiRequest;
use crate::api::domain::DomainEvent;
use crate::api::namespaces::NamespacedTools;
use crate::api::sse::SseEvent;
use crate::proxy::content::TransformStepDiff;

/// Max tool/function name length per OpenAI spec.
const MAX_TOOL_NAME_LEN: usize = 64;

/// Sanitize a tool/function name to match OpenAI's `[a-zA-Z0-9_-]{1,64}` constraint.
///
/// Returns `(sanitized_name, was_modified)`. Invalid characters are stripped.
/// Empty results after stripping are replaced with `_unknown_`.
pub fn sanitize_name(name: &str) -> (String, bool) {
    let cleaned: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(MAX_TOOL_NAME_LEN)
        .collect();

    if cleaned.is_empty() {
        return ("_unknown_".to_string(), name != "_unknown_");
    }

    let changed = cleaned != name;
    (cleaned, changed)
}

/// `name` without the characters no tool name may have, however long.
fn legal_characters(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect()
}

/// How much of a name [`fit_name`] keeps before `_` and eight characters of
/// the whole name's hash: [`MAX_TOOL_NAME_LEN`] in all.
const KEPT_OF_A_LONG_NAME: usize = MAX_TOOL_NAME_LEN - 9;

/// A name an upstream takes, for one that cannot be sent as it is: the start
/// of it and a hash of all of it, so that two names alike in their first
/// characters stay two, and a name is sent the same on every turn.
pub(crate) fn fit_name(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let clean = legal_characters(name);
    let hash = hex::encode(&Sha256::digest(name.as_bytes())[..4]);
    // Legal characters are ASCII: any cut is at a character.
    format!("{}_{hash}", &clean[..clean.len().min(KEPT_OF_A_LONG_NAME)])
}

/// Whether a tool named `name` was sent as `sent`: as it is, or fitted.
pub(crate) fn is_sent_as(name: &str, sent: &str) -> bool {
    name == sent || (sanitize_name(name).1 && fit_name(name) == sent)
}

/// The tools a request names otherwise than its client, and how an answer that
/// calls one is read. Empty for a request whose names all went as declared.
///
/// Invariant to preserve: a name in an answer is changed only into a tool of the
/// request ([`Self::repaired`]), and never when it is a tool's own name. Any
/// other is the model's or a tool's this module has not read, and changed it
/// would be a name no rule, no binding and no client knows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SentNames {
    /// The name in the answer → the one it is read by: the name sent → the
    /// client's own, and for a tool the gateway runs, its own → the name sent.
    read_as: HashMap<String, String>,
    /// The names of the tools the request declares, as sent.
    declared: HashSet<String>,
    /// The tools of the request that `tools` does not declare, by their own
    /// names: a rule withheld it, or the input alone defines it.
    undeclared: HashSet<String>,
}

/// The members of an answer that hold a call's arguments: a `name` in there is
/// the model's data, not a tool's name.
const ARGUMENT_MEMBERS: [&str; 3] = ["args", "arguments", "input"];

impl SentNames {
    pub fn is_empty(&self) -> bool {
        self.read_as.is_empty()
    }

    /// The tools the gateway runs itself (`gateway_runs`, by the name sent) are
    /// read by the name each was sent under, which is how its calls are found.
    pub fn run_by_the_gateway(mut self, gateway_runs: impl Fn(&str) -> bool) -> Self {
        self.read_as =
            self.read_as.into_iter().map(|(sent, own)| if gateway_runs(&sent) { (own, sent) } else { (sent, own) }).collect();
        self
    }

    /// Know the tools a rule withheld from the request, by their own names.
    pub fn withholding<'a>(mut self, tools: impl Iterator<Item = &'a str>) -> Self {
        self.undeclared.extend(tools.map(str::to_string));
        self
    }

    /// The name a call to `name` is read by: `name` itself where it was sent as
    /// declared.
    pub fn read<'a>(&'a self, name: &'a str) -> &'a str {
        self.read_as.get(name).map_or(name, String::as_str)
    }

    /// Whether `name` is a tool's own name that `tools` does not declare as it is.
    pub(super) fn knows(&self, name: &str) -> bool {
        self.undeclared.contains(name) || self.read_as.iter().any(|(called, read)| called == name || read == name)
    }

    /// The tool a name written with characters no tool name may have stands for:
    /// the one named by what is left without them. A withheld tool is one too:
    /// known by its name, a call to it is refused. None for any other name.
    fn repaired(&self, name: &str) -> Option<String> {
        let clean = legal_characters(name);
        let is_a_tool = self.declared.contains(&clean) || self.undeclared.contains(&clean);
        (clean != name && is_a_tool && !self.knows(name)).then_some(clean)
    }

    /// Give each call of a parsed stream frame the client's name.
    pub fn restore_in_events(&self, events: &mut [DomainEvent]) {
        if self.is_empty() {
            return;
        }
        for event in events {
            if let DomainEvent::ToolCallDelta { function_name: Some(name), .. } = event
                && let Some(read) = self.read_as.get(name.as_str())
            {
                name.clone_from(read);
            }
        }
    }

    /// Give each tool named in an answer, or in a frame of one, the client's
    /// name. Every protocol names a tool in a `name` member — the call, and on
    /// Responses the declarations the answer echoes — and a `tool_reference` of
    /// Anthropic's tool search in `tool_name`. A tool of another origin (a
    /// provider's MCP connector, a namespace's member by its bare name) never has
    /// a name that was sent. Returns whether one was changed.
    pub fn restore_in_json(&self, value: &mut serde_json::Value) -> bool {
        if self.is_empty() {
            return false;
        }
        match value {
            serde_json::Value::Object(map) => {
                let mut changed = false;
                for (key, member) in map.iter_mut() {
                    if let ("name" | "tool_name", serde_json::Value::String(name)) = (key.as_str(), &mut *member) {
                        if let Some(read) = self.read_as.get(name.as_str()) {
                            name.clone_from(read);
                            changed = true;
                        }
                    } else if !ARGUMENT_MEMBERS.contains(&key.as_str()) {
                        changed |= self.restore_in_json(member);
                    }
                }
                changed
            }
            serde_json::Value::Array(items) => {
                let mut changed = false;
                for item in items {
                    changed |= self.restore_in_json(item);
                }
                changed
            }
            _ => false,
        }
    }

    /// [`Self::restore_in_json`] on a frame a pass-through client reads as the
    /// upstream wrote it. A frame that names no such tool keeps its bytes.
    pub fn restore_in_frame(&self, event: &mut SseEvent) {
        if self.is_empty() || !self.read_as.keys().any(|called| event.data.contains(called.as_str())) {
            return;
        }
        if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&event.data)
            && self.restore_in_json(&mut value)
        {
            event.data = value.to_string();
        }
    }
}

/// Sanitize all tool-related names in the request.
///
/// Returns `(count_fixed, renames)` where renames is a deduped list of `original → sanitized` pairs.
/// Walks tool definitions, tool calls in messages, and tool result references
/// on every protocol: a name an upstream does not take is sent as [`fit_name`]
/// makes it, wherever it stands, so the history follows the declaration.
pub fn sanitize_tool_names(request: &mut ApiRequest) -> (usize, Vec<(String, String)>) {
    let (fixed, renames, _) = send_names(request, |_| true);
    (fixed, renames)
}

/// The names a request pass may change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FitNames {
    Off,
    /// Those the gateway's own rules and scripts gave a tool. The client's stay
    /// as sent, for an answer that does not come back through the gateway.
    Introduced,
    All,
}

/// [`sanitize_tool_names`] for the names `may_change` answers for, and the names
/// to give back in the answer.
fn send_names(
    request: &mut ApiRequest,
    may_change: impl Fn(&str) -> bool,
) -> (usize, Vec<(String, String)>, SentNames) {
    // A namespace's member changed here is known by the name sent, so a call to
    // it still finds it: the client gets it back as the member of its namespace
    // (`NamespacedTools::split`), not from here.
    let members = match &mut *request {
        ApiRequest::Responses(req) => {
            req.namespaced.fit_names(&may_change);
            req.namespaced.joined_by_sent()
        }
        _ => HashMap::new(),
    };
    let sanitize_name = |name: &str| {
        let changed = sanitize_name(name).1 && may_change(name);
        (if changed { fit_name(name) } else { name.to_string() }, changed)
    };
    let mut fixed = 0;
    let mut renames: Vec<(String, String)> = Vec::new();
    let mut undeclared = HashSet::new();

    // Helper: record a rename pair (deduped)
    let mut record = |original: &str, clean: &str| {
        if !renames.iter().any(|(o, _)| o == original) {
            renames.push((original.to_string(), clean.to_string()));
        }
    };

    match request {
        ApiRequest::ChatCompletions(req) => {
            // Tool definitions — a function nests its name under `function`,
            // a custom tool under `custom`.
            if let Some(tools) = &mut req.tools {
                for tool in tools.iter_mut() {
                    if let Some(name) = tool.function_name().map(str::to_string) {
                        let (clean, changed) = sanitize_name(&name);
                        if changed {
                            tracing::debug!(original = %name, sanitized = %clean, "sanitized tool definition name");
                            record(&name, &clean);
                            tool.set_function_name(clean);
                            fixed += 1;
                        }
                    }
                }
            }

            // Messages: tool_calls (assistant) and name (tool role)
            for msg in &mut req.messages {
                if let Some(tool_calls) = &mut msg.tool_calls {
                    for tc in tool_calls.iter_mut() {
                        let Some(name) = tc.name().map(str::to_string) else { continue };
                        let (clean, changed) = sanitize_name(&name);
                        if changed {
                            tracing::debug!(original = %name, sanitized = %clean, "sanitized tool_call name");
                            record(&name, &clean);
                            tc.set_name(clean);
                            fixed += 1;
                        }
                    }
                }
                if let Some(name) = &mut msg.name
                    && msg.role == "tool"
                {
                    let (clean, changed) = sanitize_name(name);
                    if changed {
                        tracing::debug!(original = %name, sanitized = %clean, "sanitized tool message name");
                        record(name, &clean);
                        *name = clean;
                        fixed += 1;
                    }
                }
            }
        }

        ApiRequest::Responses(req) => {
            let declared: HashSet<String> =
                req.tools.iter().flatten().filter_map(|t| t.function_name().map(str::to_string)).collect();
            // Tool definitions — flat (`name` beside `type`) or nested alike.
            if let Some(tools) = &mut req.tools {
                for tool in tools.iter_mut() {
                    if let Some(name) = tool.function_name().map(str::to_string) {
                        let (clean, changed) = sanitize_name(&name);
                        if changed {
                            tracing::debug!(original = %name, sanitized = %clean, "sanitized tool definition name");
                            record(&name, &clean);
                            tool.set_function_name(clean);
                            fixed += 1;
                        }
                    }
                }
            }

            // The tools the input itself defines or refers to: an answer's
            // `tool_search_output`, given back in the client's names, returns here.
            // One that `tools` does not declare keeps its name: the provider may
            // hold the item for a later turn, whose request does not name the
            // tool, and its answer could not be given back.
            for tool in req.input_tools_by_name_mut() {
                let Some(name) = tool.get("name").and_then(|n| n.as_str()).map(str::to_string) else { continue };
                if !declared.contains(&name) {
                    undeclared.insert(name);
                    continue;
                }
                let (clean, changed) = sanitize_name(&name);
                if changed {
                    record(&name, &clean);
                    tool.insert("name".into(), clean.into());
                    fixed += 1;
                }
            }

            // Input items naming a tool: function and custom tool calls
            if let crate::api::domain::ResponseInput::Raw(items) = &mut req.input {
                for item in items.iter_mut() {
                    if let Some(name) = item.get("name").and_then(|n| n.as_str()).map(String::from)
                    {
                        let item_type = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if matches!(item_type, "function_call" | "function_call_output" | "custom_tool_call") {
                            let (clean, changed) = sanitize_name(&name);
                            if changed {
                                tracing::debug!(original = %name, sanitized = %clean, "sanitized responses input name");
                                record(&name, &clean);
                                item["name"] = serde_json::Value::String(clean);
                                fixed += 1;
                            }
                        }
                    }
                }
            }
        }

        ApiRequest::AnthropicMessages(req) => {
            // Tool definitions
            if let Some(tools) = &mut req.tools {
                // A toolset entry has no name to sanitize (`AnthropicTool::name`).
                for tool in tools.iter_mut().filter(|t| !t.name.is_empty()) {
                    let (clean, changed) = sanitize_name(&tool.name);
                    if changed {
                        tracing::debug!(original = %tool.name, sanitized = %clean, "sanitized anthropic tool name");
                        record(&tool.name, &clean);
                        tool.name = clean;
                        fixed += 1;
                    }
                }
            }

            // The tools a system message adds by value, and what refers to them.
            let mut added: HashMap<String, String> = HashMap::new();
            for tool in req.system_tool_definitions_mut() {
                let Some(name) = tool.get("name").and_then(|n| n.as_str()).map(str::to_string) else { continue };
                let (clean, changed) = sanitize_name(&name);
                if changed {
                    record(&name, &clean);
                    tool["name"] = clean.clone().into();
                    added.insert(name, clean);
                    fixed += 1;
                }
            }
            if !added.is_empty() {
                use crate::api::messages::ReferenceFate;
                let fate = |name: &str| added.get(name).map_or(ReferenceFate::Keep, |to| ReferenceFate::Rename(to.clone()));
                fixed += req.retarget_tool_references(fate, |_| String::new()).len();
            }

            // Messages: tool_use content blocks
            for msg in &mut req.messages {
                if let crate::api::messages::AnthropicContent::Blocks(blocks) = &mut msg.content {
                    for block in blocks.iter_mut() {
                        if let crate::api::messages::ContentBlock::ToolUse { name, .. } = block {
                            let (clean, changed) = sanitize_name(name);
                            if changed {
                                tracing::debug!(original = %name, sanitized = %clean, "sanitized tool_use name");
                                record(name, &clean);
                                *name = clean;
                                fixed += 1;
                            }
                        }
                    }
                }
            }
        }

        ApiRequest::GoogleGemini(req) => {
            // Tool definitions: functionDeclarations[].name
            if let Some(tools) = &mut req.tools {
                for tool in tools.iter_mut() {
                    if let Some(decls) = &mut tool.function_declarations {
                        for decl in decls.iter_mut() {
                            let (clean, changed) = sanitize_name(&decl.name);
                            if changed {
                                tracing::debug!(original = %decl.name, sanitized = %clean, "sanitized gemini tool name");
                                record(&decl.name, &clean);
                                decl.name = clean;
                                fixed += 1;
                            }
                        }
                    }
                }
            }
            // Messages: functionCall parts in contents, and the
            // functionResponse that answers each by the same name.
            for content in &mut req.contents {
                for part in &mut content.parts {
                    let name = match part {
                        crate::api::gemini::GeminiPart::FunctionCall { function_call, .. } => &mut function_call.name,
                        crate::api::gemini::GeminiPart::FunctionResponse { function_response } => &mut function_response.name,
                        _ => continue,
                    };
                    let (clean, changed) = sanitize_name(name);
                    if changed {
                        tracing::debug!(original = %name, sanitized = %clean, "sanitized gemini function name");
                        record(name, &clean);
                        *name = clean;
                        fixed += 1;
                    }
                }
            }
        }
    }

    // A choice naming a renamed declaration follows it, or it forces a tool
    // that is no longer declared.
    request.follow_tool_renames(&renames, crate::api::Became::Renamed);

    let sent = renames.iter().filter(|(_, sent)| !members.contains_key(sent)).map(|(own, sent)| (sent.clone(), own.clone()));
    let mut declared: HashSet<String> =
        request.tool_definitions_with_server_type().into_iter().map(|(name, _)| name).collect();
    if let ApiRequest::AnthropicMessages(req) = &*request {
        declared.extend(req.system_tool_definitions().filter_map(|t| Some(t.get("name")?.as_str()?.to_string())));
    }
    let sent = SentNames { read_as: sent.collect(), declared, undeclared };
    (fixed, renames, sent)
}

/// Result of request sanitization.
pub struct SanitizeResult {
    /// Number of tool names rewritten. Drives the `SanitizedToolNames` badge.
    pub renamed_count: u32,
    pub step_diff: Option<TransformStepDiff>,
    /// Tool name renames: (original, sanitized).
    pub renames: Vec<(String, String)>,
    /// The tools sent under another name than the client's.
    pub sent_names: SentNames,
}

/// Entry point for request sanitization. Returns the rename count and optional diff for audit.
/// `introduced` answers for a name the gateway gave a tool ([`FitNames::Introduced`]).
pub fn sanitize_request(
    request: &mut ApiRequest,
    fit: FitNames,
    introduced: impl Fn(&str) -> bool,
    capture_diffs: bool,
) -> SanitizeResult {
    let mut renamed_count: u32 = 0;
    let mut diff_lines: Vec<String> = Vec::new();
    let mut all_renames: Vec<(String, String)> = Vec::new();
    let mut sent_names = SentNames::default();

    if fit != FitNames::Off {
        let (count, renames, sent) = send_names(request, |name| fit == FitNames::All || introduced(name));
        sent_names = sent;
        if count > 0 {
            renamed_count = count as u32;
            if capture_diffs {
                for (original, sanitized) in &renames {
                    diff_lines.push(format!("- {original}"));
                    diff_lines.push(format!("+ {sanitized}"));
                }
            }
            all_renames = renames;
        }
    }

    let step_diff = if capture_diffs && !diff_lines.is_empty() {
        Some(TransformStepDiff {
            name: "sanitize".to_string(),
            diff: diff_lines.join("\n"),
        })
    } else {
        None
    };

    SanitizeResult {
        renamed_count,
        step_diff,
        renames: all_renames,
        sent_names,
    }
}

// ---- Response-side sanitization ----
//
// A model may write a tool's name with characters no tool name may have. Where
// what is left without them is a tool of the request, the call is that tool's,
// for the rules, the audit and the client. Any other name stays as written.

/// Repair `function_name` on each `DomainEvent::ToolCallDelta` in place
/// ([`SentNames::repaired`]). Returns one `(written, repaired)` pair per
/// *distinct* rewrite — the caller projects this into the raw-SSE patch list and
/// the `transform_diff.response_tool_renames`-style chips.
///
/// A call to a namespace's member reads by the name the request sent for it
/// ([`NamespacedTools::sent_as`]) and is no rewrite: the client is given its
/// own names back.
pub fn sanitize_domain_events(
    events: &mut [DomainEvent],
    namespaced: &NamespacedTools,
    sent_names: &SentNames,
) -> Vec<(String, String)> {
    let mut renames: Vec<(String, String)> = Vec::new();
    for event in events.iter_mut() {
        if let DomainEvent::ToolCallDelta {
            function_name: Some(name),
            ..
        } = event
        {
            if let Some(sent) = namespaced.sent_as(name) {
                *name = sent.to_string();
                continue;
            }
            if let Some(tool) = sent_names.repaired(name) {
                if !renames.iter().any(|(o, _)| o == name) {
                    renames.push((name.clone(), tool.clone()));
                }
                *name = tool;
            }
        }
    }
    renames
}

/// Rewrite tool names inside the JSON payload of a passthrough SSE event so
/// the bytes forwarded to the client match the sanitized `DomainEvent`. Walks
/// the parsed value looking for `"name"` keys whose string value matches an
/// entry in `renames`, replacing in place. Returns `true` if any value was
/// rewritten (caller re-encodes when so).
///
/// Safe across the four streaming SSE shapes — ChatCompletions
/// `delta.tool_calls[*].function.name`, Anthropic `content_block.name`,
/// Responses `item.name`, Gemini `parts[*].functionCall.name` — because all
/// four use a `"name"` JSON key whose value is exactly the tool name string.
/// Coarser than the request-side pass on purpose: every `"name"` key whose
/// value matches a rename is rewritten, regardless of surrounding role/key
/// context. Tool-call delta frames don't carry unrelated `"name"` fields in
/// practice, so the broader match is correct. Per-frame cost is only paid
/// when a rename was detected.
pub fn apply_renames_to_sse_event(event: &mut SseEvent, renames: &[(String, String)]) -> bool {
    if renames.is_empty() {
        return false;
    }
    let mut value: serde_json::Value = match serde_json::from_str(&event.data) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                "passthrough SSE data not valid JSON, leaving raw bytes unchanged: {e}"
            );
            return false;
        }
    };
    if !walk_and_rename_name_fields(&mut value, renames) {
        return false;
    }
    if let Ok(reencoded) = serde_json::to_string(&value) {
        event.data = reencoded;
        true
    } else {
        false
    }
}

fn walk_and_rename_name_fields(value: &mut serde_json::Value, renames: &[(String, String)]) -> bool {
    let mut any = false;
    match value {
        serde_json::Value::Object(map) => {
            // Rewrite the immediate `"name"` field if its string value matches.
            if let Some(serde_json::Value::String(s)) = map.get_mut("name")
                && let Some((_, new)) = renames.iter().find(|(o, _)| o == s)
            {
                *s = new.clone();
                any = true;
            }
            // Recurse into all values (covers nested `function.name`,
            // `content_block.name`, `item.name`, `functionCall.name`).
            for (key, v) in map.iter_mut() {
                if !ARGUMENT_MEMBERS.contains(&key.as_str()) && walk_and_rename_name_fields(v, renames) {
                    any = true;
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                if walk_and_rename_name_fields(v, renames) {
                    any = true;
                }
            }
        }
        _ => {}
    }
    any
}

/// [`sanitize_domain_events`] on a whole answer: every tool named in a `name`
/// member, never in a call's arguments, which are the model's data. A Responses
/// item that states its `namespace` names a member of it, and is left as it is.
/// Returns the deduped rename pairs so the audit / badge layer can report them.
pub fn sanitize_response_json(
    value: &mut serde_json::Value,
    namespaced: &NamespacedTools,
    sent_names: &SentNames,
) -> Vec<(String, String)> {
    let mut renames: Vec<(String, String)> = Vec::new();
    sanitize_response_json_inner(value, namespaced, sent_names, &mut renames);
    // Repaired, a name is the one sent: the client has its own for it.
    sent_names.restore_in_json(value);
    renames
}

fn sanitize_response_json_inner(
    value: &mut serde_json::Value,
    namespaced: &NamespacedTools,
    sent_names: &SentNames,
    renames: &mut Vec<(String, String)>,
) {
    match value {
        serde_json::Value::Object(map) => {
            let of_a_group = map.get("namespace").and_then(|n| n.as_str()).is_some_and(|n| !n.is_empty());
            if let Some(serde_json::Value::String(s)) = map.get_mut("name")
                && !of_a_group
            {
                if let Some(sent) = namespaced.sent_as(s) {
                    *s = sent.to_string();
                } else if let Some(tool) = sent_names.repaired(s) {
                    if !renames.iter().any(|(o, _)| o == s) {
                        renames.push((s.clone(), tool.clone()));
                    }
                    *s = tool;
                }
            }
            for (key, v) in map.iter_mut() {
                if !ARGUMENT_MEMBERS.contains(&key.as_str()) {
                    sanitize_response_json_inner(v, namespaced, sent_names, renames);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                sanitize_response_json_inner(v, namespaced, sent_names, renames);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
#[path = "sanitize_tests.rs"]
mod tests;
