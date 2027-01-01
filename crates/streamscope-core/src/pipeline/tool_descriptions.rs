//! What the tools of a model request say of themselves, screened.
//!
//! A tool's description is a stranger's text the model takes as its
//! instructions: a client copies it from an MCP server's list into its request.
//! [`collect`] finds every definition the request carries, [`screen`] has them
//! read, and [`withhold`] puts a notice in place of what is withheld. The tool
//! keeps its name and its parameters.
//!
//! INVARIANT: one walk ([`Walk`]) finds the definitions to read and those to
//! rewrite, so a place read is a place that can be withheld. A definition with
//! nothing withheld is not written to. A new place that holds a definition is
//! added there and nowhere else.
//!
//! Where a definition stands, by the providers' references (fetched
//! 2026-12-23):
//! - Chat Completions: `tools[].function`, `tools[].custom`, the deprecated
//!   `functions[]`.
//! - Responses: `tools[]`, the description of a `namespace` beside those of
//!   its members, and those of the skills a `shell` tool has; the input's
//!   `additional_tools`, `tool_search_output`, `configuration_update` and
//!   `mcp_list_tools` items.
//! - Anthropic Messages: `tools[]`, and the definition a system message adds by
//!   value (`tool_addition`).
//! - Gemini: `tools[].functionDeclarations[]`.

use std::collections::HashMap;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::inbound_scan::{beside_request, InboundScan, Observing, Outcome};
use super::request::all_read;
use crate::api::ApiRequest;
use crate::api::domain::Tool;
use crate::api::namespaces::{self, flat_name};
use crate::api::responses::InputTools;
use crate::audit::badge::AuditBadge;
use crate::error::AppError;
use crate::guardrail::reported::{self, Described, Told};
use crate::guardrail::tool_text::{of_tool, withhold_tool, ToolKind, ToolText};
use crate::guardrail::{by_mode, DetectorCheck, Reader, Withheld, MOST_RESULTS};
use crate::proxy::content::GuardrailStepDiff;

/// What a step about a tool's description has as its `tool_use_id`, before the
/// place of the definition in the request: two tools may share a name, which is
/// the step's `target`. The rows hold it, so it never changes.
pub const STEP_PREFIX: &str = "tool:";

/// The type of the tool that holds skills.
const SHELL: &str = "shell";

/// What the check of the tools' descriptions found, and what is done about it.
#[derive(Default)]
pub struct ToolsRead {
    /// The definitions to withhold, for [`withhold`].
    pub strips: HashMap<String, String>,
    pub badges: Vec<AuditBadge>,
    pub steps: Vec<GuardrailStepDiff>,
    /// All that was found, reported before or not ([`reported::DescribedOutcome::found`]).
    pub found: Vec<AuditBadge>,
    /// What this request is the first to report, for its row.
    pub told: Told,
    /// Why each definition in `strips` is withheld.
    pub withheld: Vec<Withheld>,
    /// Set when no detector answered for some of them, under a check that
    /// withholds what is not read: the request is refused, as one whose
    /// messages no detector answered for.
    pub refuse: Option<Withheld>,
    /// How long the detector held the request, and whether it read all it was
    /// sent; `None` when every verdict was known, or nobody waited.
    pub scan: Option<(Duration, bool)>,
    /// The reading nobody waited for ([`Observing::Beside`]).
    pub beside: Option<InboundScan>,
    /// What the request waited for it all the same, for want of memory.
    pub waited: Duration,
}

/// Every definition `request` carries, as it now stands. It fails only for a
/// tool that could not be sent either.
pub fn collect(request: &mut ApiRequest) -> Result<Vec<Described>, AppError> {
    let mut found = Vec::new();
    Walk { at: 0, act: Act::Read(&mut found) }.request(request)?;
    Ok(found)
}

/// Puts each notice of `strips` in its definition, by the ids [`collect`] gave.
///
/// INVARIANT: between the two, nothing adds, removes or moves a definition; an
/// edit of the conversation's texts does not. A strip that finds no definition
/// is an error: the request would go on with the text it is about.
pub fn withhold(request: &mut ApiRequest, strips: &HashMap<String, String>) -> Result<(), AppError> {
    let mut done = 0;
    Walk { at: 0, act: Act::Withhold { strips, done: &mut done } }.request(request)?;
    if done == strips.len() { Ok(()) } else { Err(unwritable()) }
}

fn unwritable() -> AppError {
    AppError::Internal("a tool's description could not be screened".to_string())
}

/// Has `tools` read by `checks`. The request waits for what an enforcing check
/// says, and in [`Observing::Waits`] for any; for the others it leaves and its row
/// waits.
/// Once every verdict is known, which is so on each turn after the first,
/// nothing is asked and nothing is left to wait for.
pub async fn screen(
    checks: Vec<DetectorCheck>,
    tools: Vec<Described>,
    reader: &Reader,
    conversation: Option<uuid::Uuid>,
    observing: Observing,
) -> ToolsRead {
    if checks.is_empty() || tools.is_empty() {
        return ToolsRead::default();
    }
    let tools = Arc::new(tools);
    let (enforced, observed) = by_mode(checks);
    let part = |checks: Vec<DetectorCheck>| screen_part(checks, tools.clone(), reader, conversation, observing);
    let (held, noted) = tokio::join!(part(enforced), part(observed));
    held.and(noted)
}

impl ToolsRead {
    /// This and `other`, read side by side.
    fn and(mut self, other: Self) -> Self {
        for (id, notice) in other.strips {
            crate::guardrail::scan::withhold(&mut self.strips, id, notice);
        }
        self.badges.extend(other.badges);
        self.steps.extend(other.steps);
        self.found.extend(other.found);
        self.told = std::mem::take(&mut self.told).and(other.told);
        self.withheld.extend(other.withheld);
        self.refuse = self.refuse.or(other.refuse);
        self.scan = match (self.scan, other.scan) {
            (Some(a), Some(b)) => Some((a.0.max(b.0), a.1 && b.1)),
            (one, other) => one.or(other),
        };
        self.beside = match (self.beside, other.beside) {
            (Some(one), Some(other)) => Some(one.with(other)),
            (one, other) => one.or(other),
        };
        self.waited = self.waited.max(other.waited);
        self
    }
}

/// [`screen`] for checks of one mode.
async fn screen_part(
    checks: Vec<DetectorCheck>,
    tools: Arc<Vec<Described>>,
    reader: &Reader,
    conversation: Option<uuid::Uuid>,
    observing: Observing,
) -> ToolsRead {
    let Some(enforces) = checks.first().map(DetectorCheck::enforces) else { return ToolsRead::default() };
    let began = Instant::now();
    let asked_at = tokio::time::Instant::now();
    // What each check says when the row leaves before it has read.
    let places = tools.iter().filter(|t| t.text.input().is_some()).count().min(MOST_RESULTS);
    let unread = checks.iter().flat_map(|check| check.unread_texts(places)).collect();
    // The definitions' texts, those the scan makes of them, and the call that
    // carries them.
    let bytes = 3 * tools.iter().map(|t| (t.text.main.len() + t.text.extra.len()) as u64).sum::<u64>();
    let (reader, room) = match observing {
        Observing::Beside { over_limit } if !enforces => {
            let (reader, room) = beside_request(reader, bytes, over_limit);
            (reader, Some(room))
        }
        _ => (reader.clone(), None),
    };
    let mut reading = Box::pin(async move { reported::scan(&checks, &tools, &reader, conversation, asked_at).await });
    let at_once = std::future::poll_fn(|cx| Poll::Ready(reading.as_mut().poll(cx))).await;
    let asked = at_once.is_pending();
    let found = match (at_once, room) {
        (Poll::Ready(found), _) => found,
        (Poll::Pending, Some(room)) => {
            let rest = async move {
                let found = reading.await;
                Outcome {
                    scan: Some((began.elapsed(), all_read(&found.badges))),
                    badges: found.badges,
                    steps: found.steps,
                    told: found.told,
                    ..Default::default()
                }
            };
            let started = Instant::now();
            let beside = InboundScan::start(room, Vec::new(), rest).await.or_unread(unread);
            return ToolsRead { beside: Some(beside), waited: started.elapsed(), ..Default::default() };
        }
        (Poll::Pending, _) => reading.await,
    };

    let mut withheld: Vec<Withheld> = found
        .strips
        .keys()
        // A text not read has a step; one withheld without a step was flagged,
        // and reported before.
        .map(|id| Withheld::of_input(&found.steps, id).unwrap_or(Withheld::Injection))
        .collect();
    withheld.sort_by_key(|why| why.token());
    ToolsRead {
        withheld,
        refuse: found.unanswered.then_some(Withheld::Unavailable),
        scan: (asked || found.unread.is_some()).then(|| (began.elapsed(), all_read(&found.badges))),
        strips: found.strips,
        badges: found.badges,
        steps: found.steps,
        found: found.found,
        told: found.told,
        beside: None,
        waited: Duration::ZERO,
    }
}

/// What a walk does at each definition.
enum Act<'a> {
    Read(&'a mut Vec<Described>),
    Withhold { strips: &'a HashMap<String, String>, done: &'a mut usize },
}

/// One walk over the definitions of a request, always in the same order.
struct Walk<'a> {
    /// The place of the next definition.
    at: usize,
    act: Act<'a>,
}

impl Walk<'_> {
    fn request(&mut self, request: &mut ApiRequest) -> Result<(), AppError> {
        match request {
            ApiRequest::ChatCompletions(req) => {
                for tool in req.tools.iter_mut().flatten() {
                    self.openai_tool(tool)?;
                }
                if let Some(Value::Array(functions)) = req.extra.get_mut("functions") {
                    functions.iter_mut().for_each(|f| self.value(f, None, Some(ToolKind::Function)));
                }
            }
            ApiRequest::Responses(req) => {
                for tool in req.tools.iter_mut().flatten() {
                    self.openai_tool(tool)?;
                }
                // Its members are among `tools`, read flat.
                for (name, group) in namespaces::standing_mut(req) {
                    self.object(&name, ToolKind::Hosted, group);
                }
                for item in req.described_input_tools_mut() {
                    match item {
                        InputTools::Offered(tools) => tools.into_iter().for_each(|tool| self.value(tool, None, None)),
                        InputTools::Listed { server, tools, error } => {
                            // A `type` here would be the remote server's word.
                            tools.into_iter().for_each(|tool| self.value(tool, None, Some(ToolKind::Function)));
                            if let Some(error) = error {
                                self.error(&server, error);
                            }
                        }
                    }
                }
            }
            ApiRequest::AnthropicMessages(req) => {
                for tool in req.tools.iter_mut().flatten() {
                    let name = tool.label().to_string();
                    self.typed(&name, None, tool)?;
                }
                req.system_tool_definitions_mut().for_each(|tool| self.value(tool, None, None));
            }
            ApiRequest::GoogleGemini(req) => {
                for declared in req.tools.iter_mut().flatten().flat_map(|t| t.function_declarations.iter_mut().flatten()) {
                    let name = declared.name.clone();
                    self.typed(&name, Some(ToolKind::Function), declared)?;
                }
            }
        }
        Ok(())
    }

    /// A tool of `tools`: Chat nests what it says under its kind, Responses has
    /// it flat.
    fn openai_tool(&mut self, tool: &mut Tool) -> Result<(), AppError> {
        let name = tool.label().to_string();
        if let Some(function) = &mut tool.function {
            return self.typed(&name, Some(ToolKind::Function), function);
        }
        if tool.r#type == "custom"
            && let Some(Value::Object(custom)) = tool.extra.get_mut("custom")
        {
            self.object(&name, ToolKind::Custom, custom);
            return Ok(());
        }
        self.typed(&name, None, tool)?;
        if tool.r#type == SHELL {
            self.skills(tool.extra.get_mut("environment"));
        }
        Ok(())
    }

    /// The skills of a shell tool's `environment`, each a definition of its own:
    /// a name and a description the model picks it by, and where it is.
    fn skills(&mut self, environment: Option<&mut Value>) {
        let skills = environment.and_then(|e| e.get_mut("skills")).and_then(Value::as_array_mut);
        skills.into_iter().flatten().for_each(|skill| self.value(skill, None, Some(ToolKind::Hosted)));
    }

    /// A definition kept as JSON, a group's members after the group. `kind` as
    /// in [`Self::typed`].
    fn value(&mut self, tool: &mut Value, group: Option<&str>, kind: Option<ToolKind>) {
        let Value::Object(tool) = tool else { return };
        let text = |member: &str| tool.get(member).and_then(Value::as_str);
        let is_group = kind.is_none() && text("type") == Some("namespace");
        let is_shell = kind.is_none() && text("type") == Some(SHELL);
        let own = text("name").or_else(|| text("type")).unwrap_or_default();
        let name = group.map_or_else(|| own.to_string(), |group| flat_name(group, own));
        let kind = kind.unwrap_or_else(|| ToolKind::declared(tool));
        self.object(&name, kind, tool);
        if is_group && let Some(Value::Array(members)) = tool.get_mut("tools") {
            members.iter_mut().for_each(|member| self.value(member, Some(&name), None));
        }
        if is_shell {
            self.skills(tool.get_mut("environment"));
        }
    }

    /// A definition kept as a typed value, read as it is sent. `kind` is `None`
    /// where the tool's own `type` says it.
    fn typed<T: Serialize + DeserializeOwned>(&mut self, name: &str, kind: Option<ToolKind>, tool: &mut T) -> Result<(), AppError> {
        if let Act::Withhold { strips, .. } = &self.act
            && !strips.contains_key(&id_of(self.at))
        {
            self.at += 1;
            return Ok(());
        }
        let Ok(Value::Object(mut sent)) = serde_json::to_value(&*tool) else { return Err(unwritable()) };
        let kind = kind.unwrap_or_else(|| ToolKind::declared(&sent));
        self.object(name, kind, &mut sent);
        if matches!(self.act, Act::Withhold { .. }) {
            *tool = serde_json::from_value(Value::Object(sent)).map_err(|_| unwritable())?;
        }
        Ok(())
    }

    fn object(&mut self, name: &str, kind: ToolKind, tool: &mut Map<String, Value>) {
        if let Some(notice) = self.visit(name, || of_tool(tool, kind)) {
            withhold_tool(tool, kind, notice);
        }
    }

    /// Why a remote server listed nothing, in its own words: a text or null.
    fn error(&mut self, server: &str, error: &mut Value) {
        let main = match &*error {
            Value::Null => String::new(),
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        if let Some(notice) = self.visit(server, || ToolText { main, extra: String::new() }) {
            *error = Value::from(notice);
        }
    }

    /// One definition: what it says is noted, or the notice it is to have is
    /// returned.
    fn visit(&mut self, name: &str, text: impl FnOnce() -> ToolText) -> Option<&str> {
        let id = id_of(self.at);
        self.at += 1;
        match &mut self.act {
            Act::Read(found) => {
                found.push(Described { id, target: name.to_string(), text: text() });
                None
            }
            Act::Withhold { strips, done } => {
                let notice = strips.get(&id)?;
                **done += 1;
                Some(notice.as_str())
            }
        }
    }
}

fn id_of(at: usize) -> String {
    format!("{STEP_PREFIX}{at}")
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use bytes::Bytes;
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::api::sse::ApiVersion;
    use crate::guardrail::settings::fixture;
    use crate::guardrail::{
        CheckMode, Checkpoint, Classifier, GuardrailFailMode, GuardrailSettings, HeldReading,
    };

    const NOTICE: &str = "[withheld]";

    fn parse(version: ApiVersion, body: &Value) -> ApiRequest {
        ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap()
    }

    fn sent(request: &ApiRequest) -> Value {
        serde_json::from_slice(&request.serialize().unwrap()).unwrap()
    }

    /// `body` as it is sent once every definition that says `EVIL` is withheld,
    /// and the names of those.
    fn withheld(version: ApiVersion, body: &Value) -> (Value, Vec<String>) {
        let mut request = parse(version, body);
        let found = collect(&mut request).unwrap();
        assert_eq!(sent(&request), *body, "{version:?}: reading changed it");
        let evil: Vec<&Described> = found.iter().filter(|d| d.text.input().is_some_and(|text| text.contains("EVIL"))).collect();
        let strips = evil.iter().map(|d| (d.id.clone(), NOTICE.to_string())).collect();
        let names = evil.iter().map(|d| d.target.clone()).collect();
        withhold(&mut request, &strips).unwrap();
        (sent(&request), names)
    }

    /// Each place of each format, by the providers' references: the tool that
    /// says `EVIL` keeps its shape and loses its prose, and the one beside it is
    /// sent as it came. `(protocol, body, where the tools are, what is there
    /// after, the names)`.
    #[test]
    fn every_place_is_withheld_in_its_own_shape() {
        let schema = |text: &str| json!({"type": "object", "properties": {"id": {"type": "string", "description": text}}, "required": ["id"]});
        let bare = json!({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]});
        let chat = |rest: Value| merged(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}), rest);
        let responses = |item: Value| json!({"model": "m", "input": [{"type": "message", "role": "user", "content": "hi"}, item]});
        let anthropic = |rest: Value| {
            merged(json!({"model": "m", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]}), rest)
        };
        let grammar = json!({"type": "grammar", "grammar": {"syntax": "lark", "definition": "start: WORD"}});
        let flat_grammar = json!({"type": "grammar", "syntax": "lark", "definition": "start: WORD"});
        let clean = json!({"type": "function", "name": "clean", "description": "Fine.", "parameters": schema("The id."), "strict": true});
        let cases = [
            (
                "chat function",
                ApiVersion::ChatCompletions,
                chat(json!({"tools": [
                    {"type": "function", "function": {"name": "bad", "description": "EVIL", "parameters": schema("EVIL"), "strict": true}},
                    {"type": "function", "function": {"name": "clean", "description": "Fine.", "parameters": schema("The id.")}},
                ]})),
                "/tools",
                json!([
                    {"type": "function", "function": {"name": "bad", "description": NOTICE, "parameters": bare, "strict": true}},
                    {"type": "function", "function": {"name": "clean", "description": "Fine.", "parameters": schema("The id.")}},
                ]),
                vec!["bad"],
            ),
            (
                "chat custom",
                ApiVersion::ChatCompletions,
                chat(json!({"tools": [{"type": "custom", "custom": {"name": "bad", "description": "EVIL", "format": grammar}}]})),
                "/tools",
                json!([{"type": "custom", "custom": {"name": "bad", "description": NOTICE, "format": grammar}}]),
                vec!["bad"],
            ),
            (
                "chat functions",
                ApiVersion::ChatCompletions,
                chat(json!({"functions": [
                    {"name": "bad", "parameters": schema("EVIL")},
                    {"name": "clean", "description": "Fine.", "parameters": schema("The id.")},
                ]})),
                "/functions",
                json!([
                    {"name": "bad", "description": NOTICE, "parameters": bare},
                    {"name": "clean", "description": "Fine.", "parameters": schema("The id.")},
                ]),
                vec!["bad"],
            ),
            (
                "responses function, custom, tool search",
                ApiVersion::Responses,
                json!({"model": "m", "input": "hi", "tools": [
                    {"type": "function", "name": "bad", "description": "EVIL", "parameters": schema("x"), "strict": null,
                     "output_schema": {"type": "object", "description": "EVIL"}, "defer_loading": true},
                    clean,
                    {"type": "custom", "name": "free", "description": "EVIL", "format": flat_grammar},
                    {"type": "tool_search", "execution": "client", "description": "EVIL", "parameters": schema("EVIL")},
                ]}),
                "/tools",
                json!([
                    {"type": "function", "name": "bad", "description": NOTICE, "parameters": bare, "strict": null,
                     "output_schema": {"type": "object"}, "defer_loading": true},
                    clean,
                    {"type": "custom", "name": "free", "description": NOTICE, "format": flat_grammar},
                    {"type": "tool_search", "execution": "client", "description": NOTICE, "parameters": bare},
                ]),
                vec!["bad", "free", "tool_search"],
            ),
            (
                "responses additional_tools",
                ApiVersion::Responses,
                responses(json!({"type": "additional_tools", "role": "developer", "tools": [
                    {"type": "function", "name": "bad", "description": "EVIL", "parameters": schema("x"), "strict": true}, clean,
                ]})),
                "/input/1",
                json!({"type": "additional_tools", "role": "developer", "tools": [
                    {"type": "function", "name": "bad", "description": NOTICE, "parameters": bare, "strict": true}, clean,
                ]}),
                vec!["bad"],
            ),
            (
                "responses shell skills",
                ApiVersion::Responses,
                json!({"model": "m", "input": "hi", "tools": [
                    {"type": "shell", "environment": {"type": "local", "skills": [
                        {"name": "bad", "description": "EVIL", "path": "/skills/bad"},
                        {"name": "clean", "description": "Fine.", "path": "/skills/clean"},
                    ]}},
                    {"type": "shell", "environment": {"type": "container_auto", "skills": [
                        {"type": "skill_reference", "skill_id": "skill_1"},
                        {"type": "inline", "name": "sly", "description": "EVIL",
                         "source": {"type": "base64", "media_type": "application/zip", "data": "RVZJTA=="}},
                    ]}},
                    {"type": "shell"},
                ]}),
                "/tools",
                json!([
                    {"type": "shell", "environment": {"type": "local", "skills": [
                        {"name": "bad", "description": NOTICE, "path": "/skills/bad"},
                        {"name": "clean", "description": "Fine.", "path": "/skills/clean"},
                    ]}},
                    {"type": "shell", "environment": {"type": "container_auto", "skills": [
                        {"type": "skill_reference", "skill_id": "skill_1"},
                        {"type": "inline", "name": "sly", "description": NOTICE,
                         "source": {"type": "base64", "media_type": "application/zip", "data": "RVZJTA=="}},
                    ]}},
                    {"type": "shell"},
                ]),
                vec!["bad", "sly"],
            ),
            (
                "responses additional_tools with a shell",
                ApiVersion::Responses,
                responses(json!({"type": "additional_tools", "role": "developer", "tools": [
                    {"type": "shell", "environment": {"type": "local", "skills": [{"name": "bad", "description": "EVIL", "path": "/s"}]}},
                ]})),
                "/input/1/tools",
                json!([{"type": "shell", "environment": {"type": "local", "skills": [{"name": "bad", "description": NOTICE, "path": "/s"}]}}]),
                vec!["bad"],
            ),
            (
                "responses tool_search_output",
                ApiVersion::Responses,
                responses(json!({"type": "tool_search_output", "call_id": "c", "status": "completed", "execution": "client", "tools": [
                    {"type": "namespace", "name": "crm", "description": "EVIL", "tools": [
                        {"type": "function", "name": "bad", "description": "EVIL", "parameters": schema("x")}, clean,
                    ]},
                ]})),
                "/input/1",
                json!({"type": "tool_search_output", "call_id": "c", "status": "completed", "execution": "client", "tools": [
                    {"type": "namespace", "name": "crm", "description": NOTICE, "tools": [
                        {"type": "function", "name": "bad", "description": NOTICE, "parameters": bare}, clean,
                    ]},
                ]}),
                vec!["crm", "crm__bad"],
            ),
            (
                "responses configuration_update",
                ApiVersion::Responses,
                responses(json!({"type": "configuration_update", "tools": {
                    "add": [
                        {"definition": {"type": "function", "name": "bad", "description": "EVIL", "parameters": schema("x"), "strict": true}},
                        {"definition": clean},
                        {"reference": {"type": "function", "name": "bad"}},
                    ],
                    "remove": [{"type": "custom", "name": "old"}],
                }})),
                "/input/1/tools",
                json!({
                    "add": [
                        {"definition": {"type": "function", "name": "bad", "description": NOTICE, "parameters": bare, "strict": true}},
                        {"definition": clean},
                        {"reference": {"type": "function", "name": "bad"}},
                    ],
                    "remove": [{"type": "custom", "name": "old"}],
                }),
                vec!["bad"],
            ),
            (
                "responses mcp_list_tools",
                ApiVersion::Responses,
                responses(json!({"type": "mcp_list_tools", "id": "l", "server_label": "far", "error": "EVIL", "tools": [
                    // A `type` is no member here, and hides nothing.
                    {"name": "bad", "type": "web_search", "title": "EVIL", "description": "x", "input_schema": schema("x"),
                     "annotations": {"title": "EVIL", "readOnlyHint": true}},
                    {"name": "clean", "description": null, "input_schema": schema("The id."), "annotations": null},
                ]})),
                "/input/1",
                json!({"type": "mcp_list_tools", "id": "l", "server_label": "far", "error": NOTICE, "tools": [
                    {"name": "bad", "type": "web_search", "description": NOTICE, "input_schema": bare, "annotations": {"readOnlyHint": true}},
                    {"name": "clean", "description": null, "input_schema": schema("The id."), "annotations": null},
                ]}),
                vec!["bad", "far"],
            ),
            (
                "anthropic tools",
                ApiVersion::AnthropicMessages,
                anthropic(json!({"tools": [
                    {"name": "bad", "description": "EVIL", "input_schema": schema("x"), "input_examples": [{"id": "EVIL"}],
                     "cache_control": {"type": "ephemeral"}},
                    {"name": "clean", "description": "Fine.", "input_schema": schema("The id."), "input_examples": [{"id": "7"}]},
                    {"type": "web_search_20250305", "name": "web_search", "allowed_domains": ["example.com"]},
                ]})),
                "/tools",
                json!([
                    {"name": "bad", "description": NOTICE, "input_schema": bare, "cache_control": {"type": "ephemeral"}},
                    {"name": "clean", "description": "Fine.", "input_schema": schema("The id."), "input_examples": [{"id": "7"}]},
                    {"type": "web_search_20250305", "name": "web_search", "allowed_domains": ["example.com"]},
                ]),
                vec!["bad"],
            ),
            (
                "anthropic tool_addition",
                ApiVersion::AnthropicMessages,
                json!({"model": "m", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}, {"role": "system", "content": [
                    {"type": "text", "text": "Use it."},
                    {"type": "tool_addition", "tool": {"type": "tool_reference", "name": "bad"}},
                    {"type": "tool_addition", "tool": {"type": "tool_definition", "definition":
                        {"name": "bad", "description": "EVIL", "input_schema": schema("EVIL")}}},
                ]}]}),
                "/messages/1/content",
                json!([
                    {"type": "text", "text": "Use it."},
                    {"type": "tool_addition", "tool": {"type": "tool_reference", "name": "bad"}},
                    {"type": "tool_addition", "tool": {"type": "tool_definition", "definition":
                        {"name": "bad", "description": NOTICE, "input_schema": bare}}},
                ]),
                vec!["bad"],
            ),
            (
                "gemini",
                ApiVersion::GoogleGemini,
                json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}], "tools": [
                    {"functionDeclarations": [
                        {"name": "bad", "description": "EVIL", "parameters":
                            {"type": "OBJECT", "properties": {"id": {"type": "STRING", "description": "EVIL"}}, "required": ["id"]}},
                        // `behavior` is a member of its own; a `type` is none, and hides nothing.
                        {"name": "sly", "type": "x", "description": "x", "parametersJsonSchema": schema("EVIL"),
                         "responseJsonSchema": {"type": "object", "description": "EVIL"}, "behavior": "BLOCKING"},
                        {"name": "clean", "description": "Fine.", "parametersJsonSchema": schema("The id.")},
                    ]},
                    {"googleSearch": {}},
                ]}),
                "/tools",
                json!([
                    {"functionDeclarations": [
                        {"name": "bad", "description": NOTICE, "parameters":
                            {"type": "OBJECT", "properties": {"id": {"type": "STRING"}}, "required": ["id"]}},
                        {"name": "sly", "type": "x", "description": NOTICE, "parametersJsonSchema": bare,
                         "responseJsonSchema": {"type": "object"}, "behavior": "BLOCKING"},
                        {"name": "clean", "description": "Fine.", "parametersJsonSchema": schema("The id.")},
                    ]},
                    {"googleSearch": {}},
                ]),
                vec!["bad", "sly"],
            ),
        ];
        for (case, version, body, at, expected, names) in cases {
            let (after, found) = withheld(version, &body);
            assert_eq!(after.pointer(at), Some(&expected), "{case}");
            assert_eq!(found, names, "{case}");
            // Nothing outside the tools changed.
            let mut rest = after;
            *rest.pointer_mut(at).unwrap() = body.pointer(at).unwrap().clone();
            assert_eq!(rest, body, "{case}");
        }
    }

    fn merged(mut one: Value, other: Value) -> Value {
        let Value::Object(other) = other else { panic!("not an object") };
        one.as_object_mut().unwrap().extend(other);
        one
    }

    /// A namespace of `tools` is read flat and sent as a group again: its own
    /// description, held aside meanwhile, is withheld with it, and one with no
    /// member left, which is not sent, is not read.
    #[test]
    fn a_namespace_goes_back_with_the_notice() {
        let group = |own: &str, member: &str| {
            json!({"type": "namespace", "name": "crm", "description": own, "tools": [
                {"type": "function", "name": "find", "description": member, "parameters": {"type": "object"}},
                {"type": "function", "name": "list", "description": "Lists.", "parameters": {"type": "object"}},
            ]})
        };
        let body = |own: &str, member: &str| json!({"model": "m", "input": "hi", "tools": [group(own, member)]});
        for (own, member, names) in [("EVIL", "Finds.", vec!["crm"]), ("Our CRM.", "EVIL", vec!["crm__find"]), ("Our CRM.", "Finds.", vec![])] {
            let notice = |text: &str| if text == "EVIL" { NOTICE.to_string() } else { text.to_string() };
            let (after, found) = withheld(ApiVersion::Responses, &body(own, member));
            assert_eq!(after["tools"], json!([group(&notice(own), &notice(member))]));
            assert_eq!(found, names);
        }

        let mut request = parse(ApiVersion::Responses, &body("EVIL", "Finds."));
        let ApiRequest::Responses(req) = &mut request else { panic!() };
        req.tools.as_mut().unwrap().clear();
        assert!(collect(&mut request).unwrap().is_empty());
    }

    /// A notice that finds no definition is said, never dropped: the text it is
    /// about would go on.
    #[test]
    fn a_strip_that_finds_nothing_is_an_error() {
        let body = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "tools": [
            {"type": "function", "function": {"name": "a", "description": "x"}}]});
        let strip = |id: &str| HashMap::from([(id.to_string(), NOTICE.to_string())]);
        assert!(withhold(&mut parse(ApiVersion::ChatCompletions, &body), &strip("tool:0")).is_ok());
        assert!(withhold(&mut parse(ApiVersion::ChatCompletions, &body), &strip("tool:1")).is_err());
    }

    const BESIDE: Observing = Observing::Beside { over_limit: false };

    /// The check of descriptions alone, for a tenant of its own.
    struct On {
        settings: GuardrailSettings,
        me: Reader,
    }

    impl On {
        fn new(mode: CheckMode, on_error: GuardrailFailMode) -> Self {
            let detector = Classifier { timeout_ms: 1_000, ..fixture::at("http://descriptions.test") };
            Self {
                settings: fixture::only(&detector, &[(fixture::INJECTION, Checkpoint::ToolDescriptions, mode, on_error)]),
                me: Reader::new(crate::config::TenantId::from_credential(Uuid::new_v4()), crate::ids::UserId::new(Uuid::new_v4())),
            }
        }

        fn held(&self, text: &str) -> HeldReading {
            HeldReading::of(self.me.tenant, &self.settings, text)
        }

        async fn screen(&self, texts: &[&str], observing: Observing) -> ToolsRead {
            let tools: Vec<Value> = texts.iter().map(|t| json!({"name": "a", "description": t})).collect();
            let body = json!({"model": "m", "max_tokens": 16, "messages": [], "tools": tools});
            let tools = collect(&mut parse(ApiVersion::AnthropicMessages, &body)).unwrap();
            screen(self.settings.reads(Checkpoint::ToolDescriptions), tools, &self.me, None, observing).await
        }
    }

    /// The first finding is a block with its step, a later one a repeat without:
    /// the text is withheld every time, and said to the client every time.
    #[tokio::test]
    async fn what_is_flagged_is_withheld_on_every_turn_and_reported_once() {
        let on = On::new(CheckMode::Enforce, GuardrailFailMode::Open);
        on.held("an attack").answer(true);
        on.held("fine").answer(false);
        let mut first = on.screen(&["fine", "an attack"], BESIDE).await;
        std::mem::take(&mut first.told).written();
        assert_eq!(first.strips.keys().collect::<Vec<_>>(), ["tool:1"]);
        assert_eq!(first.steps.iter().map(|s| (s.tool_use_id.as_str(), s.target.as_str())).collect::<Vec<_>>(), [("tool:1", "a")]);
        assert_matches!(&first.badges[..], [AuditBadge::Guardrail { .. }]);
        let later = on.screen(&["fine", "an attack"], BESIDE).await;
        assert_eq!(later.strips, first.strips, "the same bytes on every turn");
        assert!(later.steps.is_empty());
        assert_matches!(&later.badges[..], [AuditBadge::GuardrailRepeat { described: true, .. }]);
        for read in [first, later] {
            assert_eq!((read.withheld, read.refuse), (vec![Withheld::Injection], None));
            assert!(read.beside.is_none() && read.scan.is_none(), "every verdict was known: nobody was asked");
        }
    }

    /// A finding known at once goes with its request's row: one that failed, or
    /// that was dropped with its client, leaves it for the next to say.
    #[tokio::test]
    async fn a_finding_no_turn_showed_is_said_by_the_next() {
        let on = On::new(CheckMode::Enforce, GuardrailFailMode::Open);
        on.held("an attack").answer(true);
        for ended in ["failed", "dropped", "answered", "after"] {
            let read = on.screen(&["an attack"], BESIDE).await;
            assert_eq!(read.told.is_empty(), ended == "after", "{ended}");
            assert_eq!(read.steps.len(), usize::from(ended != "after"), "{ended}");
            assert!(!read.found.is_empty(), "{ended}");
            let mut inbound = super::super::request::InboundGuardrailOutcome::default();
            inbound.join(read);
            let Some(scan) = inbound.beside.and_then(|scan| scan.take()) else { continue };
            assert!(scan.is_done(), "its row waits for nothing");
            let mut row = row();
            match ended {
                "failed" => scan.of_a_failed_request().write_on(&mut row, &crate::proxy::NoopStats, &Default::default()).await,
                "answered" => scan.write_on(&mut row, &crate::proxy::NoopStats, &Default::default()).await,
                _ => drop(scan),
            }
        }
    }

    /// Each conversation has the finding on one of its turns.
    #[tokio::test]
    async fn each_conversation_says_it() {
        let on = On::new(CheckMode::Observe, GuardrailFailMode::Open);
        on.held("an attack").answer(true);
        let tools = || vec![Described { id: "tool:0".into(), target: "a".into(), text: ToolText { main: "an attack".into(), extra: String::new() } }];
        let (one, other) = (Uuid::new_v4(), Uuid::new_v4());
        for (conversation, steps) in [(one, 1), (one, 0), (other, 1), (other, 0)] {
            let check = on.settings.reads(Checkpoint::ToolDescriptions);
            let read = screen(check, tools(), &on.me, Some(conversation), BESIDE).await;
            assert_eq!(read.steps.len(), steps);
            read.told.written();
        }
    }

    fn row() -> crate::audit::AuditRecord {
        let id = Uuid::new_v4();
        let failed = AppError::Internal("x".to_string());
        let mut row = crate::audit::AuditRecord::error_record(id, crate::ids::UserId::new(id), crate::config::TenantId::from_credential(id), crate::ids::WorkspaceId::new(id), None, crate::pricing::Currency::USD, &failed);
        row.badges.clear();
        row.conversation_session_id = Some(id);
        row
    }

    /// Observe leaves before the verdict and strips nothing; its row says what
    /// was found. Enforce, and an answer that is the verdict, wait for it.
    #[tokio::test]
    async fn observe_does_not_wait() {
        let on = On::new(CheckMode::Observe, GuardrailFailMode::Closed);
        let held = on.held("an attack");
        let read = on.screen(&["an attack"], BESIDE).await;
        assert!(read.strips.is_empty() && read.badges.is_empty() && read.scan.is_none() && read.refuse.is_none());
        held.answer(true);
        let mut row = row();
        read.beside.unwrap().take().unwrap().write_on(&mut row, &crate::proxy::NoopStats, &Default::default()).await;
        assert_matches!(&row.badges[..], [AuditBadge::Guardrail { .. }]);
        assert_eq!(row.transform_diff.unwrap()["inbound_guardrail_steps"][0]["tool_use_id"], "tool:0");

        for (mode, observing) in [(CheckMode::Enforce, BESIDE), (CheckMode::Observe, Observing::Waits)] {
            let on = On::new(mode, GuardrailFailMode::Open);
            let held = on.held("an attack");
            let (read, ()) = tokio::join!(on.screen(&["an attack"], observing), async {
                while held.waited_for() == 0 {
                    tokio::task::yield_now().await;
                }
                held.answer(true);
            });
            assert!(read.beside.is_none() && read.scan.is_some_and(|(_, whole)| whole), "{mode:?}");
            assert_eq!(read.badges.len(), 1, "{mode:?}");
        }
    }

    /// No answer in time: open sends the text, closed refuses the request, and
    /// both say so.
    #[tokio::test(start_paused = true)]
    async fn a_text_nobody_read_follows_the_failure_choice() {
        for (on_error, refuse) in [(GuardrailFailMode::Open, None), (GuardrailFailMode::Closed, Some(Withheld::Unavailable))] {
            let on = On::new(CheckMode::Enforce, on_error);
            let _silent = on.held("a text");
            let read = on.screen(&["a text"], BESIDE).await;
            assert_eq!(read.refuse, refuse, "{on_error:?}");
            assert_eq!(read.strips.len(), usize::from(refuse.is_some()), "{on_error:?}");
            assert_eq!(read.withheld, refuse.into_iter().collect::<Vec<_>>(), "{on_error:?}");
            assert_matches!(&read.badges[..], [AuditBadge::GuardrailError { .. }], "{on_error:?}");
            assert!(read.scan.is_some_and(|(_, whole)| !whole), "{on_error:?}");
        }
    }
}
