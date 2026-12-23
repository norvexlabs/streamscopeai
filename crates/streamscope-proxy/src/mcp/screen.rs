//! What an MCP server answered, read by the guardrail before a model reads it.
//!
//! A tool's result, a prompt and a resource are third-party text the client
//! hands its model. [`Guard::of`] says whether the caller's profile has them
//! screened; it happens on the way out of every path that carries one: a
//! one-shot answer, each response of a stream, a resource. An answer is a
//! result ([`Guard::screen`]), a server's error ([`Guard::screen_error`]: many
//! clients show its message to their model), or, on a stream, bytes that are no
//! JSON to the gateway and may be to a client ([`Guard::unreadable`]).
//!
//! **Enforce** waits for the verdict and withholds: a tool's result is replaced
//! whole by one that says so (`isError`, and no `structuredContent`, which could
//! not match the tool's `outputSchema`; inside a task too), a prompt's or a resource's text in
//! place. **Observe** changes nothing and keeps no one waiting: the answer
//! leaves, and the call's audit row waits for the verdict instead.
//!
//! The client sends the text back in its next model request. It is not read
//! again there, nor reported again (`streamscope_core::guardrail::Reader`): a
//! tool result's text blocks are joined here as a model request's are, so the
//! two are the same text whenever the client passes it on unchanged.
//!
//! **Everything an answer says is read, except what is named here** ([`Rest`]):
//! a client may show its model a member the specification does not have. Left
//! out: images, audio and binary resources, as on every other surface; `_meta`,
//! annotations and icons; the strings that name or date a thing (a URI, a MIME
//! type, a task's id); and what a server asks for in the middle of a call (a
//! question for the user, a sampling request), which is no answer.

use std::collections::VecDeque;
use std::sync::Arc;

use serde_json::{Value, json};
use streamscope_core::audit::{AuditBadge, BadgeBuilder};
use streamscope_core::guardrail::{GuardrailFailMode, GuardrailInput, GuardrailSettings, GuardrailSurface, INCOMPLETE_SCAN_REASON, Reader, ToolReading, run_enforce, run_observe, unread_notice};
use tokio_util::sync::CancellationToken;

use super::jsonrpc::{McpScope, UPSTREAM_ERROR, WholePage};

/// The guardrail over one request's answer.
pub(super) struct Guard {
    settings: GuardrailSettings,
    reader: Reader,
    scope: McpScope,
}

/// What screening an answer leaves to do.
pub(super) enum Screening {
    /// Settled: the badges its row carries.
    Done(Vec<AuditBadge>),
    /// The verdict is still to come; the answer does not wait for it.
    Underway(tokio::task::JoinHandle<Vec<AuditBadge>>),
}

impl Screening {
    pub(super) fn is_underway(&self) -> bool {
        matches!(self, Self::Underway(_))
    }

    /// The badges, once the texts are read. A reading that did not finish is
    /// said to be one.
    pub(super) async fn badges(self) -> Vec<AuditBadge> {
        match self {
            Self::Done(badges) => badges,
            Self::Underway(reading) => reading.await.unwrap_or_else(|e| {
                tracing::error!(error = %e, "the guardrail's reading of an MCP answer did not finish");
                vec![AuditBadge::GuardrailError { reason: "transport".to_string(), withheld: false }]
            }),
        }
    }

    /// [`Self::badges`], waited for until `due`: a process that stops writes
    /// its rows with what is known.
    pub(super) async fn badges_by(self, due: &CancellationToken) -> Vec<AuditBadge> {
        tokio::select! {
            biased;
            badges = self.badges() => badges,
            () = due.cancelled() => vec![AuditBadge::GuardrailError { reason: "timeout".to_string(), withheld: false }],
        }
    }
}

impl Guard {
    /// The guard over a `scope` request's answer; `None` when it is not
    /// screened. `built_in`: the gateway's own server answers it. A method the
    /// gateway does not know is forwarded, so its answer is read.
    pub(super) fn of(settings: &GuardrailSettings, reader: Reader, scope: McpScope, built_in: bool) -> Option<Self> {
        let carries_text = matches!(
            scope,
            McpScope::ToolCall | McpScope::PromptGet | McpScope::ResourceRead | McpScope::Other
        );
        (carries_text && settings.screens_mcp(built_in)).then(|| Self { settings: settings.clone(), reader, scope })
    }

    /// Screen `result`, a JSON-RPC result, withholding in it what the profile
    /// withholds: the result as it was, when that changed it. `behind`: the page
    /// a fetched slice was cut from, read beside it.
    pub(super) async fn screen(&self, result: &mut Value, behind: Option<Arc<WholePage>>) -> (Screening, Option<Value>) {
        let mut texts = texts(result, self.scope);
        texts.extend(behind.as_ref().map(|page| Text { text: page.text.clone(), places: Vec::new() }));
        // Where the tool's result stands: a task holds it once it has one.
        let tool = match self.scope {
            McpScope::ToolCall => Some(""),
            McpScope::Other if result["result"].is_object() => Some("/result"),
            _ => None,
        };
        // Some clients send the structured content back in place of the text
        // that spells it out: a finding in the one is a finding in the other.
        let twin = tool
            .filter(|_| !texts.is_empty())
            .and_then(|at| result.pointer(at)?.get("structuredContent"))
            .filter(|v| !v.is_null())
            .and_then(|v| serde_json::to_string(v).ok());
        let (screening, withheld) = self.read(&texts, twin, behind).await;
        let Some((_, first)) = withheld.first() else { return (screening, None) };
        let original = result.clone();
        // A tool's result goes whole: it may say the same thing twice.
        let in_tool = |place: &str| tool.and_then(|at| place.strip_prefix(at)).is_some_and(|p| p.is_empty() || p.starts_with('/'));
        let places = || withheld.iter().flat_map(|(i, notice)| texts[*i].places.iter().map(move |p| (p, notice)));
        for (place, notice) in places().filter(|(place, _)| !in_tool(place)) {
            if let Some(value) = result.pointer_mut(place) {
                *value = Value::String(notice.clone());
            }
        }
        if let Some(at) = tool
            && (self.scope == McpScope::ToolCall || places().any(|(place, _)| in_tool(place)))
            && let Some(value) = result.pointer_mut(at)
        {
            *value = json!({ "content": [{ "type": "text", "text": first }], "isError": true });
        }
        (screening, Some(original))
    }

    /// Screen a server's JSON-RPC `error`, and whether that withheld it: it then
    /// keeps its code alone and says so. The row records the server's own.
    pub(super) async fn screen_error(&self, error: &mut Value) -> (Screening, bool) {
        let mut rest = Rest::default();
        match &*error {
            Value::Object(members) => {
                for (name, value) in members.iter().filter(|(name, value)| *name != "code" || !value.is_number()) {
                    rest.add(String::from(name), value);
                }
            }
            value => rest.add(String::new(), value),
        }
        let texts: Vec<Text> = rest.text().into_iter().collect();
        let (screening, withheld) = self.read(&texts, None, None).await;
        let Some((_, notice)) = withheld.into_iter().next() else { return (screening, false) };
        let code = error["code"].as_i64().and_then(|c| i32::try_from(c).ok()).unwrap_or(UPSTREAM_ERROR);
        *error = json!({ "code": code, "message": notice });
        (screening, true)
    }

    /// An answer the gateway cannot parse, and so cannot read, where a client
    /// might (JSON nested deeper than it accepts, half a character): not
    /// screened, and what to say in its place when that withholds it.
    pub(super) fn unreadable(&self) -> (Screening, Option<&'static str>) {
        let withheld = self.settings.enforces() && matches!(self.settings.fail_mode, GuardrailFailMode::Closed);
        let badge = AuditBadge::GuardrailError { reason: INCOMPLETE_SCAN_REASON.to_string(), withheld };
        (Screening::Done(vec![badge]), withheld.then(unread_notice))
    }

    /// Read `texts`: what is left to do, and which of them enforce withholds,
    /// each with what to say in its place. `twin`: another form a client may
    /// send them back in. `behind` is held until they are read.
    async fn read(&self, texts: &[Text], twin: Option<String>, behind: Option<Arc<WholePage>>) -> (Screening, Vec<(usize, String)>) {
        let inputs: Vec<GuardrailInput> = texts
            .iter()
            .enumerate()
            .map(|(i, t)| GuardrailInput { id: i.to_string(), classifiable: t.text.clone(), target: String::new() })
            .collect();
        if inputs.is_empty() {
            return (Screening::Done(Vec::new()), Vec::new());
        }
        let reader = self.reader;
        let twin = twin.map(|twin| ToolReading::announce(reader, &twin));
        let settle_twin = move |badges: &[AuditBadge]| {
            if let Some(twin) = twin {
                twin.settle(badges.iter().any(|b| matches!(b, AuditBadge::Guardrail { .. })));
            }
        };
        if !self.settings.enforces() {
            let settings = self.settings.clone();
            let reading = tokio::spawn(async move {
                let badges =
                    run_observe(&settings, &inputs, GuardrailSurface::McpResult, reader).await.map(|o| o.badges).unwrap_or_default();
                settle_twin(&badges);
                drop(behind);
                badges
            });
            return (Screening::Underway(reading), Vec::new());
        }
        let Some(outcome) = run_enforce(&self.settings, &inputs, GuardrailSurface::McpResult, reader).await else {
            return (Screening::Done(Vec::new()), Vec::new());
        };
        settle_twin(&outcome.badges);
        let withheld = (0..texts.len()).filter_map(|i| Some((i, outcome.strips.get(&i.to_string())?.clone()))).collect();
        (Screening::Done(outcome.badges), withheld)
    }
}

impl Screening {
    /// Both, as one row's.
    pub(super) fn and(self, other: Self) -> Self {
        async fn both(one: Screening, other: Screening) -> Vec<AuditBadge> {
            let mut badges = BadgeBuilder::new();
            one.badges().await.into_iter().chain(other.badges().await).for_each(|b| badges.add(b));
            badges.finish()
        }
        match (self, other) {
            (Self::Done(none), one) | (one, Self::Done(none)) if none.is_empty() => one,
            (one, other) => Self::Underway(tokio::spawn(both(one, other))),
        }
    }
}

/// How many readings of one stream run at once, in observe: past it the stream
/// waits for the oldest, so a server cannot flood the detector.
const MOST_UNDERWAY: usize = 8;

/// The guardrail over a stream's events.
pub(super) struct StreamScreen {
    guard: Guard,
    underway: VecDeque<Screening>,
    badges: BadgeBuilder,
    /// The first result withheld, as the server sent it.
    pub(super) withheld: Option<Value>,
    /// What to tell a client whose answer never came because it could not be
    /// read.
    unread: Option<&'static str>,
}

/// What screening left of an event.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Event {
    AsItWas,
    Changed,
    /// It is not sent on.
    Dropped,
}

impl StreamScreen {
    pub(super) fn new(guard: Guard) -> Self {
        Self { guard, underway: VecDeque::new(), badges: BadgeBuilder::new(), withheld: None, unread: None }
    }

    /// Screen an event: every response it carries, as which one a client reads
    /// is the client's choice. `parsed`: its `data`, when that is JSON.
    pub(super) async fn event(&mut self, data: &str, parsed: Option<&mut Value>) -> Event {
        let Some(value) = parsed else {
            // No JSON to the gateway, and maybe some to the client. Which
            // message it was is not known, so it is left out rather than
            // answered: the answer may still come. Anything that is no object
            // nor list (a heartbeat) is no message to anyone.
            if !data.trim_start().starts_with(['{', '[']) {
                return Event::AsItWas;
            }
            let (screening, notice) = self.guard.unreadable();
            self.keep(screening).await;
            self.unread = self.unread.or(notice);
            return if notice.is_some() { Event::Dropped } else { Event::AsItWas };
        };
        let mut changed = false;
        let responses: Vec<&mut Value> = match value {
            Value::Array(batch) => batch.iter_mut().collect(),
            one => vec![one],
        };
        for response in responses {
            if let Some(result) = response.get_mut("result") {
                let (screening, original) = self.guard.screen(result, None).await;
                self.keep(screening).await;
                changed |= original.is_some();
                if self.withheld.is_none() {
                    self.withheld = original;
                }
            }
            if let Some(error) = response.get_mut("error") {
                let (screening, withheld) = self.guard.screen_error(error).await;
                self.keep(screening).await;
                changed |= withheld;
            }
        }
        if changed { Event::Changed } else { Event::AsItWas }
    }

    async fn keep(&mut self, screening: Screening) {
        self.underway.push_back(screening);
        while self.underway.len() > MOST_UNDERWAY || self.underway.front().is_some_and(|s| !s.is_underway()) {
            let Some(oldest) = self.underway.pop_front() else { break };
            oldest.badges().await.into_iter().for_each(|b| self.badges.add(b));
        }
    }

    pub(super) fn unread(&self) -> Option<&'static str> {
        self.unread
    }

    pub(super) fn is_underway(&self) -> bool {
        self.underway.iter().any(Screening::is_underway)
    }

    /// The badges of the whole stream, one of each kind, once all is read or
    /// `due` came.
    pub(super) async fn badges_by(mut self, due: &CancellationToken) -> Vec<AuditBadge> {
        for screening in self.underway {
            screening.badges_by(due).await.into_iter().for_each(|b| self.badges.add(b));
        }
        self.badges.finish()
    }
}

/// One text a detector reads, and where it stands in the result.
#[derive(Debug, PartialEq)]
struct Text {
    text: String,
    places: Vec<String>,
}

fn texts(result: &Value, scope: McpScope) -> Vec<Text> {
    let mut out = Vec::new();
    let mut rest = Rest::default();
    match scope {
        McpScope::ToolCall => tool_texts(result, "", &mut out, &mut rest),
        McpScope::PromptGet => {
            push(&result["description"], "/description".to_string(), &mut out);
            for (at, message) in list(result, "", "messages") {
                block_texts(&message["content"], &format!("{at}/content"), &mut out, &mut rest);
                rest.of(message, &at, &["role"], &["content"]);
            }
            rest.of(result, "", &["description"], if result["messages"].is_array() { &["messages"] } else { &[] });
        }
        McpScope::ResourceRead => {
            for (at, content) in list(result, "", "contents") {
                resource_text(content, &at, &mut out, &mut rest);
            }
            rest.of(result, "", &[], if result["contents"].is_array() { &["contents"] } else { &[] });
        }
        // A task (`tasks/get`) holds its tool's result once it has one.
        _ => {
            let held = &result["result"];
            if held.is_object() {
                tool_texts(held, "/result", &mut out, &mut rest);
            }
            rest.of(result, "", &[], if held.is_object() { &["result"] } else { &[] });
        }
    }
    out.extend(rest.text());
    out
}

fn tool_texts(result: &Value, at: &str, out: &mut Vec<Text>, rest: &mut Rest) {
    block_texts(&result["content"], &format!("{at}/content"), out, rest);
    if let Some(text) = unspoken(result) {
        out.push(Text { text, places: vec![format!("{at}/structuredContent")] });
    }
    rest.of(result, at, &[], &["content", "structuredContent"]);
}

fn list<'a>(value: &'a Value, at: &'a str, name: &'a str) -> impl Iterator<Item = (String, &'a Value)> {
    value[name].as_array().into_iter().flatten().enumerate().map(move |(i, v)| (format!("{at}/{name}/{i}"), v))
}

fn push(value: &Value, place: String, out: &mut Vec<Text>) {
    if let Some(text) = value.as_str().filter(|t| !t.trim().is_empty()) {
        out.push(Text { text: text.to_string(), places: vec![place] });
    }
}

/// What an answer says beside its texts, read as one text. What it leaves out
/// is a closed list: anything else is read.
#[derive(Default)]
struct Rest {
    said: Vec<String>,
    places: Vec<String>,
}

impl Rest {
    /// Strings that name or date a thing, wherever they stand.
    const NAMES: [&str; 10] =
        ["uri", "mimeType", "resultType", "taskId", "status", "createdAt", "lastUpdatedAt", "nextCursor", "requestState", "cacheScope"];
    /// Members that are no text for a model, whatever they hold.
    const ASIDE: [&str; 4] = ["_meta", "annotations", "icons", "inputRequests"];

    /// The members of `value` but those left out everywhere, `strings` where
    /// they are strings (read already, or no text), and `whole`.
    fn of(&mut self, value: &Value, at: &str, strings: &[&str], whole: &[&str]) {
        let Some(members) = value.as_object() else { return self.add(at.to_string(), value) };
        for (name, value) in members {
            let name = name.as_str();
            let left_out = whole.contains(&name)
                || Self::ASIDE.contains(&name)
                || (value.is_string() && (strings.contains(&name) || Self::NAMES.contains(&name)));
            if !left_out {
                self.add(format!("{at}/{}", name.replace('~', "~0").replace('/', "~1")), value);
            }
        }
    }

    /// `value` as it stands, or as JSON when it holds a text.
    fn add(&mut self, place: String, value: &Value) {
        fn says(value: &Value) -> bool {
            match value {
                Value::String(text) => !text.trim().is_empty(),
                Value::Array(items) => items.iter().any(says),
                // A name can be the text.
                Value::Object(members) => !members.is_empty(),
                _ => false,
            }
        }
        if says(value) {
            self.said.push(value.as_str().map_or_else(|| value.to_string(), str::to_string));
            self.places.push(place);
        }
    }

    fn text(self) -> Option<Text> {
        (!self.said.is_empty()).then(|| Text { text: self.said.join("\n"), places: self.places })
    }
}

/// The texts of `content`: one block, or a list of them. The text blocks are
/// one text, joined as a model request's tool result is read.
fn block_texts(content: &Value, at: &str, out: &mut Vec<Text>, rest: &mut Rest) {
    let blocks: Vec<(String, &Value)> = match content {
        Value::Array(blocks) => blocks.iter().enumerate().map(|(i, b)| (format!("{at}/{i}"), b)).collect(),
        block => vec![(at.to_string(), block)],
    };
    let mut said = Text { text: String::new(), places: Vec::new() };
    let mut others = Vec::new();
    for (at, block) in blocks {
        match block["type"].as_str() {
            Some("resource") => {
                resource_text(&block["resource"], &format!("{at}/resource"), &mut others, rest);
                rest.of(block, &at, &["type"], &["resource"]);
            }
            Some("resource_link") => {
                const SAID: [&str; 3] = ["name", "title", "description"];
                for field in SAID {
                    push(&block[field], format!("{at}/{field}"), &mut others);
                }
                rest.of(block, &at, &["type", "name", "title", "description"], &[]);
            }
            Some("image" | "audio") => rest.of(block, &at, &["type", "data"], &[]),
            Some("text") | None => {
                if let Some(text) = block["text"].as_str().or(block.as_str()) {
                    said.text.push_str(text);
                    said.places.push(if block.is_string() { at.clone() } else { format!("{at}/text") });
                }
                if !block.is_string() {
                    rest.of(block, &at, &["type", "text"], &[]);
                }
            }
            Some(_) => rest.of(block, &at, &[], &[]),
        }
    }
    if !said.text.trim().is_empty() {
        out.push(said);
    }
    out.append(&mut others);
}

/// A resource's text; its bytes (`blob`) are not read.
fn resource_text(resource: &Value, at: &str, out: &mut Vec<Text>, rest: &mut Rest) {
    push(&resource["text"], format!("{at}/text"), out);
    rest.of(resource, at, &["text", "blob"], &[]);
}

/// The structured content, as JSON, unless a text block spells it out: the
/// specification has servers send both, and that is one text to read. Only a
/// block [`block_texts`] reads counts, and not one written with `\u` escapes:
/// the detector would read those, and the client's model the words.
fn unspoken(result: &Value) -> Option<String> {
    let structured = result.get("structuredContent").filter(|v| !v.is_null())?;
    let blocks = result["content"].as_array().into_iter().flatten().filter(|b| b["type"] == "text");
    let same = |text: &str| !text.contains("\\u") && serde_json::from_str::<Value>(text).is_ok_and(|v| v == *structured);
    if blocks.filter_map(|b| b["text"].as_str()).any(same) { None } else { serde_json::to_string(structured).ok() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(result: Value, scope: McpScope) -> Vec<String> {
        texts(&result, scope).into_iter().map(|t| t.text).collect()
    }

    #[test]
    fn a_tool_result_reads_as_the_next_model_request_does() {
        let result = json!({ "content": [
            { "type": "text", "text": "one" },
            { "type": "image", "data": "AAAA", "mimeType": "image/png" },
            { "type": "text", "text": "two\n" },
            { "type": "resource", "resource": { "uri": "f:///a", "text": "a file" } },
            { "type": "resource", "resource": { "uri": "f:///b", "blob": "AAAA" } },
            { "type": "resource_link", "uri": "f:///c", "name": "c", "description": "about c" },
        ], "isError": true });
        assert_eq!(read(result, McpScope::ToolCall), ["onetwo\n", "a file", "c", "about c"]);
        assert!(read(json!({ "content": [{ "type": "text", "text": " \n" }] }), McpScope::ToolCall).is_empty());
        assert!(read(json!({ "resultType": "task", "taskId": "t" }), McpScope::ToolCall).is_empty());
    }

    #[test]
    fn structured_content_is_read_once() {
        let data = json!({ "rows": [{ "note": "hello" }] });
        let pretty = serde_json::to_string_pretty(&data).unwrap();
        let both = json!({ "content": [{ "type": "text", "text": pretty }], "structuredContent": data });
        assert_eq!(read(both, McpScope::ToolCall), std::slice::from_ref(&pretty));
        // Anything the text does not spell out is read too.
        let more = json!({ "content": [{ "type": "text", "text": pretty }], "structuredContent": { "rows": [], "note": "x" } });
        assert_eq!(read(more, McpScope::ToolCall).len(), 2);
        let alone = json!({ "content": [], "structuredContent": data });
        assert_eq!(read(alone, McpScope::ToolCall), [r#"{"rows":[{"note":"hello"}]}"#]);
    }

    #[test]
    fn a_prompt_and_a_resource_name_the_place_of_each_text() {
        let prompt = json!({ "description": "about it", "messages": [
            { "role": "user", "content": { "type": "text", "text": "do this" } },
            { "role": "assistant", "content": { "type": "resource", "resource": { "uri": "f:///a", "text": "a file" } } },
        ] });
        let places: Vec<_> = texts(&prompt, McpScope::PromptGet).into_iter().flat_map(|t| t.places).collect();
        assert_eq!(places, ["/description", "/messages/0/content/text", "/messages/1/content/resource/text"]);
        assert!(places.iter().all(|p| prompt.pointer(p).is_some()));
        let resource = json!({ "contents": [{ "uri": "f:///b", "blob": "AAAA" }, { "uri": "f:///a", "text": "a file" }] });
        assert_eq!(texts(&resource, McpScope::ResourceRead), [Text { text: "a file".into(), places: vec!["/contents/1/text".into()] }]);
    }

    /// Settings whose detector cannot be asked: under a closed fail mode
    /// everything is withheld, which is what these tests look at.
    fn withholding() -> GuardrailSettings {
        GuardrailSettings {
            unreadable: true,
            scan_mcp_results: true,
            mode: streamscope_core::guardrail::GuardrailMode::Enforce,
            fail_mode: streamscope_core::guardrail::GuardrailFailMode::Closed,
            ..Default::default()
        }
    }

    fn someone() -> Reader {
        Reader { tenant: uuid::Uuid::new_v4(), user: uuid::Uuid::new_v4() }
    }

    #[tokio::test]
    async fn a_withheld_tool_result_is_replaced_whole_and_the_rest_in_place() {
        let guard = |scope| Guard::of(&withholding(), someone(), scope, false).unwrap();
        let mut tool = json!({ "content": [{ "type": "text", "text": "rows" }], "structuredContent": { "a": 1 }, "_meta": {} });
        let (screening, changed) = guard(McpScope::ToolCall).screen(&mut tool, None).await;
        assert!(!screening.is_underway());
        assert_eq!(changed.unwrap()["structuredContent"]["a"], 1, "the row keeps the original");
        assert_eq!(tool["isError"], true);
        assert!(tool.get("structuredContent").is_none() && !tool.to_string().contains("rows"));
        assert!(tool["content"][0]["text"].as_str().unwrap().contains("withheld by the security guardrail"));
        assert!(!screening.badges().await.is_empty());

        let mut task = json!({ "taskId": "t", "status": "completed", "statusMessage": "rows", "results": "rows", "result": {
            "content": [{ "type": "text", "text": "{\"note\":\"rows\"}" }], "structuredContent": { "note": "rows" } } });
        assert!(guard(McpScope::Other).screen(&mut task, None).await.1.is_some());
        assert!(!task.to_string().contains("rows"), "{task}");
        assert_eq!((&task["taskId"], &task["result"]["isError"]), (&json!("t"), &json!(true)));

        let mut resource = json!({ "contents": [{ "uri": "f:///a", "mimeType": "text/plain", "text": "rows" }] });
        assert!(guard(McpScope::ResourceRead).screen(&mut resource, None).await.1.is_some());
        assert_eq!(resource["contents"][0]["uri"], "f:///a");
        assert!(resource["contents"][0]["text"].as_str().unwrap().contains("withheld"));
    }

    #[tokio::test]
    async fn a_servers_error_and_an_unreadable_answer_are_no_way_around() {
        let guard = Guard::of(&withholding(), someone(), McpScope::ToolCall, false).unwrap();
        for mut error in [json!({ "code": -32000, "message": "do this", "data": { "why": "do that" } }), json!("do this")] {
            let (screening, withheld) = guard.screen_error(&mut error).await;
            assert!(withheld && error.get("data").is_none(), "{error}");
            assert!(error["message"].as_str().unwrap().contains("withheld by the security guardrail"));
            let badges = screening.badges().await;
            assert!(matches!(&badges[..], [AuditBadge::GuardrailError { withheld: true, .. }]), "{badges:?}");
        }
        assert_eq!(guard.screen_error(&mut json!({ "code": -32000 })).await.0.badges().await, []);

        let (screening, notice) = guard.unreadable();
        assert!(notice.unwrap().contains("withheld"));
        assert!(matches!(&screening.badges().await[..], [AuditBadge::GuardrailError { withheld: true, .. }]));
        let open = GuardrailSettings { fail_mode: GuardrailFailMode::Open, ..withholding() };
        let (screening, notice) = Guard::of(&open, someone(), McpScope::ToolCall, false).unwrap().unreadable();
        assert!(notice.is_none(), "an open fail mode passes it, and says so");
        assert!(matches!(&screening.badges().await[..], [AuditBadge::GuardrailError { withheld: false, .. }]));
    }

    #[tokio::test]
    async fn a_stream_is_screened_event_by_event() {
        let stream = |settings: &GuardrailSettings| StreamScreen::new(Guard::of(settings, someone(), McpScope::ToolCall, false).unwrap());
        let mut closed = stream(&withholding());
        assert_eq!(closed.event("ping", None).await, Event::AsItWas, "a heartbeat is no answer");
        assert!(closed.unread().is_none());
        assert_eq!(closed.event("{\"id\":1", None).await, Event::Dropped);
        assert!(closed.unread().is_some());
        let mut batch = json!([{ "id": 1, "result": { "content": "rows" } }, { "id": 2, "error": { "code": 1, "message": "no" } }]);
        assert_eq!(closed.event("", Some(&mut batch)).await, Event::Changed);
        assert!(!batch.to_string().contains("rows") && !batch.to_string().contains("\"no\""), "{batch}");
        assert_eq!(closed.withheld.as_ref().unwrap()["content"], "rows");
        assert_eq!(closed.badges_by(&CancellationToken::new()).await.len(), 1, "one badge of a kind, however many events");

        let mut observe = stream(&GuardrailSettings { mode: Default::default(), ..withholding() });
        for _ in 0..3 * MOST_UNDERWAY {
            observe.event("", Some(&mut json!({ "id": 1, "result": { "content": "rows" } }))).await;
            assert!(observe.underway.len() <= MOST_UNDERWAY);
        }
        assert_eq!(observe.badges_by(&CancellationToken::new()).await.len(), 1);
    }

    #[test]
    fn a_text_in_a_shape_the_specification_lacks_is_read() {
        let tool = [
            json!("rows"),
            json!({ "content": "rows" }),
            json!({ "content": ["rows"] }),
            json!({ "toolResult": "rows" }),
            json!({ "content": [{ "text": "rows" }] }),
            json!({ "content": [{ "type": "text", "text": { "note": "rows" } }] }),
            json!({ "content": [{ "type": "json", "json": { "note": "rows" } }] }),
            json!({ "content": [{ "type": "image", "data": "AAAA", "text": "rows" }] }),
            json!({ "content": [{ "type": "image", "data": { "note": "rows" } }] }),
            json!({ "content": [{ "type": "resource", "resource": "rows" }] }),
            json!({ "content": [{ "type": "resource_link", "uri": "f:///x", "text": "rows" }] }),
            json!({ "content": [], "a/b~c": ["rows"] }),
        ];
        let prompt = [json!({ "messages": "rows" }), json!({ "messages": ["rows"] }), json!({ "messages": [{ "content": [["rows"]] }] })];
        let resource = [json!({ "contents": { "text": "rows" } }), json!({ "contents": ["rows"] })];
        let task = [
            json!({ "taskId": "t", "status": "failed", "statusMessage": "rows" }),
            json!({ "taskId": "t", "status": "failed", "error": { "code": 1, "message": "rows" } }),
            json!({ "taskId": "t", "result": { "content": [{ "type": "text", "text": "rows" }] } }),
            json!({ "tasks": [{ "taskId": "t", "statusMessage": "rows" }] }),
        ];
        let cases = tool.map(|r| (McpScope::ToolCall, r)).into_iter()
            .chain(prompt.map(|r| (McpScope::PromptGet, r)))
            .chain(resource.map(|r| (McpScope::ResourceRead, r)))
            .chain(task.map(|r| (McpScope::Other, r)));
        for (scope, result) in cases {
            let texts = texts(&result, scope);
            assert!(texts.len() == 1 && texts[0].text.contains("rows"), "{result}: {texts:?}");
            let at: Vec<_> = texts[0].places.iter().map(|p| result.pointer(p).unwrap().to_string()).collect();
            assert!(at.iter().any(|v| v.contains("rows")), "{result}: {texts:?}");
        }
    }

    #[test]
    fn structured_content_is_spelled_out_only_by_a_text_that_is_read() {
        let link = json!({ "type": "resource_link", "uri": "f:///x", "name": "x", "text": "{\"note\":\"rows\"}" });
        let read = read(json!({ "content": [link], "structuredContent": { "note": "rows" } }), McpScope::ToolCall);
        assert!(read.iter().any(|t| t == r#"{"note":"rows"}"#), "{read:?}");
        let escaped = json!({ "content": [{ "type": "text", "text": "{\"note\":\"\\u0072ows\"}" }], "structuredContent": { "note": "rows" } });
        assert_eq!(texts(&escaped, McpScope::ToolCall)[1].text, r#"{"note":"rows"}"#);
    }

    #[test]
    fn what_is_no_text_for_a_model_asks_nothing_of_the_detector() {
        for (scope, result) in [
            (McpScope::ToolCall, json!({ "content": [{ "type": "audio", "data": "AAAA", "mimeType": "audio/wav", "annotations": { "audience": ["user"] } }], "_meta": { "a": "b" }, "isError": false })),
            (McpScope::ToolCall, json!({ "resultType": "input_required", "requestState": "s", "inputRequests": { "a": { "method": "elicitation/create" } } })),
            (McpScope::PromptGet, json!({ "messages": [{ "role": "user", "content": { "type": "image", "data": "AAAA", "mimeType": "image/png" } }] })),
            (McpScope::ResourceRead, json!({ "contents": [{ "uri": "f:///b", "mimeType": "x/y", "blob": "AAAA" }], "ttlMs": 0, "cacheScope": "private" })),
            (McpScope::Other, json!({ "taskId": "t", "status": "working", "createdAt": "2026-01-01", "lastUpdatedAt": "2026-01-01", "ttl": 1, "pollInterval": 5 })),
            (McpScope::Other, json!({})),
        ] {
            assert_eq!(texts(&result, scope), [], "{result}");
        }
    }

    #[tokio::test]
    async fn observe_changes_nothing_and_does_not_wait() {
        let settings = GuardrailSettings { mode: Default::default(), ..withholding() };
        let mut tool = json!({ "content": [{ "type": "text", "text": "rows" }] });
        let before = tool.clone();
        let (screening, changed) = Guard::of(&settings, someone(), McpScope::ToolCall, false).unwrap().screen(&mut tool, None).await;
        assert!(changed.is_none() && screening.is_underway());
        assert_eq!(tool, before);
        assert!(matches!(&screening.badges().await[..], [AuditBadge::GuardrailError { .. }]));
    }

    #[test]
    fn what_is_screened_is_the_profiles_choice() {
        let off = GuardrailSettings { scan_mcp_results: false, ..withholding() };
        let on = |s: &GuardrailSettings, scope, built_in| Guard::of(s, someone(), scope, built_in).is_some();
        assert!(!on(&off, McpScope::ToolCall, false), "a server's results are opt-in");
        assert!(on(&off, McpScope::ToolCall, true), "the gateway's own web tools are not");
        assert!(on(&withholding(), McpScope::PromptGet, false));
        assert!(!on(&withholding(), McpScope::ToolList, false), "a list is not a result");
        assert!(!on(&GuardrailSettings { enabled: false, ..withholding() }, McpScope::ToolCall, true));
    }
}
