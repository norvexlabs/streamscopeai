//! A session as OpenTelemetry traces — the one document a session leaves the
//! gateway as.
//!
//! The input is a session already redacted at its level
//! ([`super::export::ExportRedactor`]), as JSON; nothing here reads anything
//! else, so nothing unredacted can reach a span. The vocabulary is the
//! OpenTelemetry GenAI semantic conventions at [`SEMCONV`].
//!
//! **One trace per question**, grouped by `gen_ai.conversation.id`: a root span
//! for what the user asked up to its final answer, and under it one model call
//! per request the agent made on the way. A tool the model called is under that
//! call: the gateway saw it asked for and saw its result come back, and never ran
//! it, so its time is what passed between the two
//! (`streamscope.tool.duration` = `estimated`). What crossed the gateway (MCP,
//! web, agent, media) has a span of its own, at its own time; an MCP or agent call
//! is under the tool call that made it, where one by that name did. A model call
//! carries the messages it added, not the history before it
//! (`streamscope.turn.messages` = `added`).
//!
//! What the guardrail found is a line under the call it was found in, and an alert
//! an expert raised is one under the last question; both as the conventions write
//! an evaluation (`gen_ai.evaluation.*`). A question that had a tool stopped or
//! a finding says so in its name.
//!
//! What begins a question is read from roles and ids ([`Facts`]), which every
//! redaction level keeps: a session has the same traces at each.
//!
//! **Nothing is left out**: a field with a standard attribute is *taken* from
//! its object, and whatever is left in the object is written under
//! `streamscope.*` — on the message part it is about, or on the span. A field
//! added to an event is therefore exported without a change here. The only
//! fields dropped are [`STRUCTURAL`].
//!
//! **A span never changes once it is written**: a destination may keep the
//! first span it was given under an id and ignore the next one. So a tool's span
//! waits for its result, and for a destination a question's root waits until the
//! question is over, or has been left alone for [`LEFT_ALONE`]; its steps do not
//! wait, they name it already. Ids are derived
//! from the session and the request, and hold the redaction level ([`at_level`]),
//! so a session sent twice names the same spans, and two levels never share one.
//! What does change afterwards — the session's totals, its links, the alert the
//! expert agent raises — is on one `session state` span under its last question, whose id is the hash of what it says: another
//! state is another span.

use super::export::ExportLevel;
use chrono::{DateTime, Utc};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{any_value, AnyValue, ArrayValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{span::{Event, SpanKind}, status::StatusCode, ResourceSpans, ScopeSpans, Span, Status};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The conventions the spans are written in, stated on the resource: they are
/// not stable, so a reader needs the version.
pub const SEMCONV: &str = "gen_ai/0.1.0";

/// OpenInference's kind of a span, stated where the conventions have no
/// operation a reader could take it from.
const SPAN_KIND: &str = "openinference.span.kind";

/// How long after its last step a question with no final answer is taken as
/// left: a tool may run for long, and somebody may have to allow it.
pub const LEFT_ALONE: chrono::TimeDelta = chrono::TimeDelta::minutes(15);

/// Fields an event's place already says: its kind (the part or span it became),
/// its turn (the trace), and `is_new`, which is true of every event of a
/// session read.
const STRUCTURAL: &[&str] = &["type", "turn", "is_new"];

/// A session's traces as a file: an `ExportTraceServiceRequest` in OTLP's JSON
/// encoding, its spans named by the OpenTelemetry GenAI semantic conventions and
/// whatever they have no name for under `streamscope.*`. The resource says which
/// version of the conventions (`streamscope.semconv`) and which redaction level
/// (`streamscope.redaction`) it was written at.
#[derive(utoipa::ToSchema)]
#[schema(value_type = Object)]
pub struct SessionTraces(#[allow(dead_code)] Value);

/// What the document says about itself.
pub struct Document {
    pub exported_at: DateTime<Utc>,
    /// The redaction level, as the API spells it: of the first session, which
    /// a linked one is never above.
    pub redaction: &'static str,
    /// Some linked sessions are not in the document.
    pub linked_truncated: bool,
    /// Why the session was sent: what each matching rule looks for. Empty in a
    /// file.
    pub reasons: Vec<String>,
    /// What a destination files it under, where it knows such a thing
    /// (OpenInference's project, which Phoenix reads). None in a file.
    pub project: Option<String>,
    /// Keep back the root of a question that may still go on. A file has no
    /// next time, and holds it as it is.
    pub hold: bool,
}

/// One session, redacted, and what it is to the session it is linked to.
pub struct SessionPart {
    pub session: Value,
    pub events: Value,
    /// `(kind, parent session)` of a linked session.
    pub link: Option<(Value, String)>,
    /// The session's own redaction level.
    pub level: ExportLevel,
    /// What every span of the session also says. It never changes.
    pub about: Vec<(&'static str, String)>,
}

/// The document of `sessions`, and when to write it again: a question's root was
/// kept back, and will not be then.
pub fn document(doc: &Document, sessions: Vec<SessionPart>) -> (ExportTraceServiceRequest, Option<DateTime<Utc>>) {
    let mut resource = Attrs::default();
    resource.text("service.name", "streamscope");
    resource.text("service.version", streamscope_core::VERSION);
    resource.text("streamscope.semconv", SEMCONV);
    resource.text("streamscope.redaction", doc.redaction);
    resource.text("streamscope.exported_at", doc.exported_at.to_rfc3339());
    if let Some(project) = &doc.project {
        resource.text("openinference.project.name", project.clone());
    }
    if doc.linked_truncated {
        resource.set("streamscope.linked_truncated", Value::Bool(true));
    }
    let mut again = None;
    let mut spans = Vec::new();
    for session in sessions {
        let (mut made, held) = session_spans(session, doc);
        spans.append(&mut made);
        again = again.max(held);
    }
    let request = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource { attributes: resource.0, ..Default::default() }),
            scope_spans: vec![ScopeSpans {
                scope: Some(InstrumentationScope {
                    name: "streamscope.session".into(),
                    version: streamscope_core::VERSION.into(),
                    ..Default::default()
                }),
                spans,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };
    (request, again)
}

/// A JSON object's fields.
type Fields = Map<String, Value>;

// ---------------------------------------------------------------------------
// Attributes
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Attrs(Vec<KeyValue>);

impl Attrs {
    /// What was asked and answered, as a list or a chat shows it.
    fn exchange(&mut self, asked: Option<String>, answer: Option<String>) {
        for (key, text) in [("input.value", asked), ("output.value", answer)] {
            if let Some(text) = text {
                self.text(key, short(&text));
            }
        }
    }

    /// `key` = `v`; a null is no value and writes nothing.
    fn set(&mut self, key: &str, v: Value) {
        if let Some(value) = any_value(v) {
            self.0.push(KeyValue { key: key.to_string(), value: Some(value), ..Default::default() });
        }
    }

    fn text(&mut self, key: &str, v: impl Into<String>) {
        self.set(key, Value::String(v.into()));
    }

    /// `key` = the field, when the object has it. The field is taken.
    fn take(&mut self, key: &str, from: &mut Map<String, Value>, field: &str) {
        if let Some(v) = from.remove(field) {
            self.set(key, v);
        }
    }

    /// Every field left in `map`, under `prefix`.
    fn rest(&mut self, prefix: &str, map: Map<String, Value>) {
        for (k, v) in map {
            if STRUCTURAL.contains(&k.as_str()) {
                continue;
            }
            match v {
                // A flat object reads better as attributes of its own.
                Value::Object(o) if !o.is_empty() && o.values().all(|v| !v.is_object() && !v.is_array()) => {
                    for (inner, v) in o {
                        self.set(&format!("{prefix}.{k}.{inner}"), v);
                    }
                }
                v => self.set(&format!("{prefix}.{k}"), v),
            }
        }
    }
}

/// `v` as an attribute value: a scalar as itself, a list of strings as a list,
/// anything else as its JSON text.
fn any_value(v: Value) -> Option<AnyValue> {
    use any_value::Value as Any;
    let text = |v: &Value| Any::StringValue(v.to_string());
    let value = match v {
        Value::Null => return None,
        Value::Bool(b) => Any::BoolValue(b),
        Value::String(s) => Any::StringValue(s),
        Value::Number(ref n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => Any::IntValue(i),
            (None, Some(f)) => Any::DoubleValue(f),
            (None, None) => text(&v),
        },
        Value::Array(items) if !items.is_empty() && items.iter().all(Value::is_string) => {
            Any::ArrayValue(ArrayValue { values: items.into_iter().filter_map(any_value).collect() })
        }
        ref v => text(v),
    };
    Some(AnyValue { value: Some(value) })
}

/// The object `v` is, or an empty one.
fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn string(map: &Map<String, Value>, field: &str) -> Option<String> {
    map.get(field).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
}

/// The field, taken, when it is a string with something in it.
fn take_string(map: &mut Map<String, Value>, field: &str) -> Option<String> {
    match map.remove(field) {
        Some(Value::String(s)) if !s.is_empty() => Some(s),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Time and ids
// ---------------------------------------------------------------------------

const NANOS_PER_MS: u64 = 1_000_000;

fn nanos(at: DateTime<Utc>) -> u64 {
    at.timestamp_nanos_opt().and_then(|n| u64::try_from(n).ok()).unwrap_or(0)
}

fn parsed_nanos(text: &str) -> Option<u64> {
    DateTime::parse_from_rfc3339(text).ok().map(|t| nanos(t.with_timezone(&Utc)))
}

/// When a call that ended at `end` and took `ms` began. The gateway stamps a
/// record when its call is over.
fn before(end: u64, ms: i64) -> u64 {
    end.saturating_sub(u64::try_from(ms).unwrap_or(0).saturating_mul(NANOS_PER_MS))
}

/// `id` as it is at `level`: the last two bits say which, so what an id names
/// at another level is known from the id alone.
pub fn at_level(id: &[u8], level: ExportLevel) -> Vec<u8> {
    let mut id = id.to_vec();
    if let Some(last) = id.last_mut() {
        *last = (*last & !0b11) | level.rank();
    }
    id
}

/// The level of an id this module made.
pub fn level_of(id: &[u8]) -> ExportLevel {
    match id.last().map_or(0, |b| b & 0b11) {
        0 => ExportLevel::Metadata,
        1 => ExportLevel::Redacted,
        _ => ExportLevel::Full,
    }
}

/// The first `len` bytes of the hash of `parts`, each ended by a byte no part
/// holds, at `level`.
fn id(level: ExportLevel, parts: &[&str], len: usize) -> Vec<u8> {
    let mut hash = Sha256::new();
    for p in parts {
        hash.update(p.as_bytes());
        hash.update([0]);
    }
    at_level(&hash.finalize()[..len], level)
}

// ---------------------------------------------------------------------------
// A session
// ---------------------------------------------------------------------------

/// What every span of a turn is written with.
struct Trace<'a> {
    session_id: &'a str,
    level: ExportLevel,
    /// What names the turn whatever its place in the session becomes: its
    /// request, else when it was sent, else its number.
    key: String,
    /// Its question's trace and root.
    trace_id: Vec<u8>,
    root: Vec<u8>,
    common: Attrs,
    /// When the turn was over: what the gateway recorded of it.
    end: u64,
}

impl Trace<'_> {
    fn span(&self, what: &str, name: String, kind: SpanKind, (start, end): (u64, u64), own: Attrs, failed: Option<String>) -> Span {
        let mut attributes = self.common.clone();
        attributes.0.extend(own.0);
        Span {
            trace_id: self.trace_id.clone(),
            span_id: id(self.level, &[self.session_id, &self.key, what], 8),
            parent_span_id: self.root.clone(),
            name,
            kind: kind as i32,
            start_time_unix_nano: start,
            end_time_unix_nano: end.max(start),
            attributes: attributes.0,
            status: failed.map(|message| Status { message, code: StatusCode::Error as i32 }),
            ..Default::default()
        }
    }
}

/// The most of a text that is shown a second time.
const SHOWN: usize = 16 * 1024;

/// `text` where it is shown beside the messages, which hold it whole: its
/// beginning when it is long, saying so.
fn short(text: &str) -> String {
    if text.len() <= SHOWN {
        return text.to_string();
    }
    format!("{}… [cut: the messages hold it whole]", &text[..text.floor_char_boundary(SHOWN)])
}

/// What a turn is to the question it is part of. Read from kinds, roles, ids and
/// statuses alone, so it is the same at every redaction level.
struct Facts {
    /// What names the turn: see [`Trace::key`].
    key: String,
    /// When it was over, where the gateway recorded it.
    end: Option<u64>,
    /// When its model call began.
    start: Option<u64>,
    /// When anything of it was last heard of.
    heard: Option<u64>,
    /// A model was called; else it holds only calls that crossed the gateway.
    chat: bool,
    /// A media call is all it is.
    media: bool,
    /// The user said something in it.
    asks: bool,
    /// Nothing is left to come: an answer that waits for no tool, or a request
    /// that succeeded with none or was refused in a way that trying again does
    /// not change.
    over: bool,
    /// The tools it called, by call id.
    called: HashSet<String>,
    /// The results its request brought, and those its own answer holds.
    brought: HashMap<String, String>,
    got: HashMap<String, String>,
}

/// The event the answer begins at: the first one that states the turn's
/// metadata, as the answer made it, or a call the gateway ran itself, which
/// comes before it. An answer of pictures alone states nothing: its metadata is
/// the turn's, and it is the pictures the turn ends with.
fn answer_at(events: &[Map<String, Value>]) -> Option<usize> {
    let answers = |e: &Map<String, Value>| {
        !matches!(kind_of(e), "turn_boundary" | "media_api_call")
            && (e.get("metadata").is_some_and(Value::is_object) || e.get("intercepted").is_some_and(Value::is_object))
    };
    events.iter().position(answers).or_else(|| {
        let status = events.iter().find(|e| kind_of(e) == "turn_boundary")?.get("metadata")?.get("status_code")?.as_i64()?;
        let drawn = |e: &&Map<String, Value>| kind_of(e) == "media" && e.get("role").and_then(Value::as_str) == Some("assistant");
        let pictures = events.iter().rev().skip_while(|e| !matches!(kind_of(e), "media" | "message" | "tool_result")).take_while(drawn).count();
        let last = events.iter().rposition(|e| drawn(&e))?;
        (status < 400 && pictures > 0).then(|| last + 1 - pictures)
    })
}

/// The gateway stopped the call; a rule that only observes did not.
fn refused(blocked: &Value) -> bool {
    !blocked.is_null() && blocked["not_applied"] != Value::Bool(true)
}

impl Facts {
    fn of(turn: i64, events: &[Map<String, Value>], params: bool) -> Self {
        let boundary = events.iter().find(|e| kind_of(e) == "turn_boundary").and_then(|e| string(e, "timestamp"));
        // The turn's own request; a media call made beside it names another.
        let metadata = |media: bool| {
            let of = move |e: &&Map<String, Value>| (kind_of(e) == "media_api_call") == media;
            events.iter().filter(of).find_map(|e| e.get("metadata")?.as_object())
        };
        let own = metadata(false);
        let request = |m: Option<&Map<String, Value>>| m.and_then(|m| string(m, "request_id"));
        let key = request(own).or_else(|| request(metadata(true))).or_else(|| boundary.clone()).unwrap_or_else(|| turn.to_string());
        // A turn of calls alone has no time of its own: it was over with the last one.
        let last_call = || events.iter().filter_map(|e| parsed_nanos(e.get("timestamp")?.as_str()?)).max();
        let end = boundary.as_deref().and_then(parsed_nanos).or_else(last_call);

        let answer = answer_at(events).unwrap_or(events.len());
        let said = |e: &Map<String, Value>| matches!(kind_of(e), "system_prompt" | "message" | "framework_reminder" | "tool_call" | "tool_result" | "media");
        let spoke = own.is_some() || events.iter().any(said);
        let media = !spoke && events.iter().any(|e| kind_of(e) == "media_api_call");
        let brings = events[..answer].iter().any(|e| kind_of(e) == "tool_result");
        let asks = events[..answer].iter().any(|e| {
            // A picture beside a tool's result is most often the tool's.
            let kind = kind_of(e);
            (kind == "message" || (kind == "media" && !brings)) && e.get("role").and_then(Value::as_str).is_none_or(|r| r == "user")
        });

        let results = |events: &[Map<String, Value>]| -> HashMap<String, String> {
            let one = |e: &Map<String, Value>| {
                let text = match e.get("content")? {
                    Value::String(s) => short(s),
                    other => short(&other.to_string()),
                };
                Some((string(e, "tool_call_id").unwrap_or_default(), text))
            };
            events.iter().filter(|e| kind_of(e) == "tool_result").filter_map(one).collect()
        };
        let got = results(&events[answer..]);
        let calls = || events[answer..].iter().filter(|e| kind_of(e) == "tool_call").map(|e| (string(e, "id").unwrap_or_default(), e));
        let waits = calls().any(|(id, e)| {
            !refused(e.get("blocked").unwrap_or(&Value::Null)) && e.get("intercepted").is_none_or(Value::is_null) && !got.contains_key(&id)
        });
        let for_good = own.and_then(|m| m.get("status_code")?.as_i64()).is_some_and(|s| (200..500).contains(&s) && s != 408 && s != 429);
        let latency = own.and_then(|m| m.get("latency_ms")?.as_i64()).unwrap_or(0);
        Self {
            key,
            end,
            heard: end.max(last_call()),
            start: end.map(|end| before(end, latency)),
            chat: spoke || (params && !media),
            media,
            asks,
            // A call the gateway ran itself is no answer: what came after it is.
            over: !waits && (for_good || events[answer..].iter().any(|e| e.get("metadata").is_some_and(Value::is_object))),
            called: calls().map(|(id, _)| id).collect(),
            brought: results(&events[..answer]),
            got,
        }
    }
}

/// The result of the call `id` of turn `at`, and when it was back: in that
/// answer, or the first one after it that brings it, unless the id was used again before.
fn result_of<'a>(facts: &'a [Facts], at: usize, id: &str) -> Option<(&'a str, Option<u64>)> {
    if let Some(result) = facts[at].got.get(id) {
        return Some((result.as_str(), facts[at].end));
    }
    for later in &facts[at + 1..] {
        if let Some(result) = later.brought.get(id) {
            return Some((result.as_str(), later.start));
        }
        if later.called.contains(id) {
            return None;
        }
    }
    None
}

/// The turn each turn's question begins at, and whether the last question is
/// over.
fn questions(facts: &[Facts]) -> (Vec<usize>, bool) {
    let mut begins: Vec<usize> = Vec::with_capacity(facts.len());
    let mut over = true;
    for (at, turn) in facts.iter().enumerate() {
        let first = begins.last().copied().filter(|first| {
            let question = &facts[*first];
            !(turn.media || question.media || (turn.chat && (turn.asks || over || !question.chat)))
        });
        if turn.chat || first.is_none() {
            over = !turn.chat || turn.over;
        }
        begins.push(first.unwrap_or(at));
    }
    (begins, over)
}

/// A tool call that has, or will have, a span.
struct Called {
    name: String,
    span: Vec<u8>,
    /// Its span is written: its result is back, or will not come.
    written: bool,
    /// An MCP or agent call was found to be it.
    taken: bool,
}

/// A question being written: its root, and what was made of it so far.
struct Question {
    /// The number of its first turn, as shown.
    turn: i64,
    trace_id: Vec<u8>,
    root: Vec<u8>,
    /// Its place among the session's questions; None of calls alone.
    number: Option<usize>,
    media: bool,
    over: bool,
    model: Option<String>,
    asked: Option<String>,
    answer: Option<String>,
    failed: Option<String>,
    steps: usize,
    tools: usize,
    /// The tools the gateway stopped, and what its guardrail found.
    blocked: usize,
    found: BTreeSet<String>,
    notes: Vec<Value>,
    /// The tools called so far that ran.
    calls: Vec<Called>,
    /// It may still go on, and is to be kept back: see [`Document::hold`].
    running: bool,
    /// From its first model call to the end of its last one or of a tool.
    worked: Option<(u64, u64)>,
    end: u64,
    spans: Vec<Span>,
}

impl Question {
    fn take(&mut self, turn: &Facts, made: Made) {
        if turn.chat {
            self.over = turn.over;
            self.steps += 1;
            self.answer = made.answer;
            self.failed = made.failed;
        }
        if self.spans.is_empty() {
            self.asked = made.asked;
            self.model = made.model;
            self.failed = self.failed.take().or_else(|| made.spans.first().filter(|_| self.media).and_then(|s| Some(s.status.as_ref()?.message.clone())));
        }
        self.tools += made.tools;
        self.notes.extend(made.notes);
        self.end = self.end.max(made.end);
        self.worked = match (self.worked, made.worked) {
            (Some((a, b)), Some((c, d))) => Some((a.min(c), b.max(d))),
            (before, now) => before.or(now),
        };
        self.spans.extend(made.spans);
    }

    /// When it began and ended. A call no model asked for is not its work: a
    /// client may have set up its servers long before.
    fn times(&self) -> (u64, u64) {
        self.worked.unwrap_or_else(|| {
            let end = self.spans.iter().map(|s| s.end_time_unix_nano).max().unwrap_or(self.end);
            (self.spans.iter().map(|s| s.start_time_unix_nano).min().unwrap_or(end), end)
        })
    }

    fn root(&self, common: &Attrs) -> Span {
        let mut a = common.clone();
        a.set("streamscope.turn.number", json!(self.turn));
        a.text("gen_ai.operation.name", "invoke_agent");
        let name = match self.number {
            Some(number) => {
                a.set("streamscope.question.number", json!(number));
                a.set("streamscope.question.model_calls", json!(self.steps));
                a.set("streamscope.question.tool_calls", json!(self.tools));
                a.set("streamscope.question.finished", json!(self.over));
                a.exchange(self.asked.clone(), self.answer.clone());
                let mut name = format!("question {number}");
                if let Some(model) = &self.model {
                    name.push_str(" · ");
                    name.push_str(model);
                }
                name
            }
            // Calls alone: what the first one was.
            None => {
                let first = self.spans.first();
                let of = |key: &str| first.and_then(|s| text_of(s, key)).map(str::to_string);
                a.exchange(of("gen_ai.tool.call.arguments"), of("gen_ai.tool.call.result"));
                first.map_or_else(|| "calls".to_string(), |call| format!("calls · {}", call.name))
            }
        };
        // What a reader of a list must not miss is in the name: a list shows no
        // attribute.
        let mut name = name;
        if self.blocked > 0 {
            a.set("streamscope.question.blocked_tools", json!(self.blocked));
            name.push_str(" · blocked tool");
        }
        if !self.found.is_empty() {
            a.set("streamscope.question.guardrail_findings", json!(self.found));
            name.push_str(" · guardrail");
        }
        if !self.notes.is_empty() {
            a.text("streamscope.turn.events", Value::Array(self.notes.clone()).to_string());
        }
        let (start, end) = self.times();
        Span {
            trace_id: self.trace_id.clone(),
            span_id: self.root.clone(),
            name,
            kind: SpanKind::Internal as i32,
            start_time_unix_nano: start,
            end_time_unix_nano: end,
            attributes: a.0,
            status: self.failed.clone().map(|message| Status { message, code: StatusCode::Error as i32 }),
            ..Default::default()
        }
    }
}

/// The session's spans; with [`Document::hold`], and the root of its last
/// question kept back, when to write them again.
fn session_spans(part: SessionPart, doc: &Document) -> (Vec<Span>, Option<DateTime<Utc>>) {
    let level = part.level;
    let mut header = object(part.session);
    let session_id = take_string(&mut header, "session_id").unwrap_or_default();
    let mut common = Attrs::default();
    common.text("gen_ai.conversation.id", session_id.clone());
    common.text("session.id", session_id.clone());
    // Read, not taken: these are also the session's own attributes below.
    for (key, field) in [
        ("user.id", "user_email"),
        ("streamscope.workspace", "workspace_name"),
    ] {
        if let Some(v) = string(&header, field) {
            common.text(key, v);
        }
    }
    if let Some((kind, parent)) = part.link {
        common.set("streamscope.link.kind", kind);
        common.text("streamscope.link.parent_session_id", parent);
    }
    for (key, v) in part.about {
        common.text(key, v);
    }
    let model = string(&header, "model");
    let started = header
        .get("summary")
        .and_then(|s| s.get("started_at"))
        .and_then(Value::as_str)
        .and_then(parsed_nanos)
        .unwrap_or_else(|| nanos(doc.exported_at));

    // The parameters, each on the turn that changed them.
    let mut params: BTreeMap<i64, Map<String, Value>> = BTreeMap::new();
    if let Some(Value::Array(all)) = header.remove("turn_params") {
        for p in all {
            let p = object(p);
            params.insert(p.get("turn").and_then(Value::as_i64).unwrap_or(0), p);
        }
    }

    // A turn's events, in order. A gap is of the turn it precedes.
    let mut turns: BTreeMap<i64, Vec<Map<String, Value>>> = params.keys().map(|t| (*t, Vec::new())).collect();
    if let Value::Array(all) = part.events {
        for ev in all {
            let ev = object(ev);
            let turn = ev.get("turn").or_else(|| ev.get("before_turn")).and_then(Value::as_i64).unwrap_or(0);
            turns.entry(turn).or_default().push(ev);
        }
    }
    if turns.is_empty() {
        turns.insert(0, Vec::new());
    }
    let facts: Vec<Facts> = turns.iter().map(|(turn, events)| Facts::of(*turn, events, params.contains_key(turn))).collect();

    let (begins, over) = questions(&facts);
    // When the last question will be taken as left, while it may go on.
    let last = begins.last().copied().unwrap_or(0);
    let left = facts[last..].iter().filter_map(|f| f.heard).max().and_then(|heard| i64::try_from(heard).ok());
    let again = left
        .map(|heard| DateTime::from_timestamp_nanos(heard) + LEFT_ALONE)
        .filter(|left| doc.hold && !over && *left > doc.exported_at);

    let mut spans = Vec::new();
    let mut write = |q: Question| {
        spans.push(q.root(&common));
        spans.extend(q.spans);
    };
    let mut current: Option<Question> = None;
    let mut asked = 0;
    let mut previous = started;
    for (at, (turn, events)) in turns.into_iter().enumerate() {
        let of = &facts[at];
        if begins[at] == at && let Some(done) = current.take() {
            write(done);
        }
        let question = current.get_or_insert_with(|| {
            asked += usize::from(of.chat);
            Question {
                turn: turn + 1,
                trace_id: id(level, &[&session_id, &of.key], 16),
                root: id(level, &[&session_id, &of.key, "turn"], 8),
                number: of.chat.then_some(asked),
                media: of.media,
                over: true,
                model: None,
                asked: None,
                answer: None,
                failed: None,
                steps: 0,
                tools: 0,
                blocked: 0,
                found: BTreeSet::new(),
                notes: Vec::new(),
                calls: Vec::new(),
                running: again.is_some() && begins[at] == last,
                worked: None,
                end: 0,
                spans: Vec::new(),
            }
        });
        let made = turn_spans(TurnInput {
            session_id: &session_id,
            turn,
            events,
            params: params.remove(&turn),
            common: &common,
            level,
            model: model.as_deref(),
            fallback: previous,
            facts: &facts,
            at,
            question,
        });
        previous = made.end;
        question.take(of, made);
    }

    if let Some(last) = current {
        let (_, end) = last.times();
        let alert = alert_span(level, &session_id, &common, &header, (last.trace_id.clone(), last.root.clone(), end));
        let state = state_span(doc, level, &session_id, &common, header, (last.trace_id.clone(), last.root.clone(), end));
        if last.running {
            spans.extend(last.spans);
        } else {
            write(last);
        }
        spans.push(state);
        spans.extend(alert);
    }
    (spans, again)
}

/// The alert an expert raised, as the conventions write an evaluation: their
/// `gen_ai.evaluation.result` event, its fields also on the span, as a reader may
/// show only those. It is under the last question and no part of it, which was
/// written before. Another level or note is another alert.
fn alert_span(level: ExportLevel, session_id: &str, common: &Attrs, header: &Map<String, Value>, (trace_id, question, at): (Vec<u8>, Vec<u8>, u64)) -> Option<Span> {
    let raised = string(header, "alert_level")?;
    let (axis, note) = (string(header, "alert_expert_axis"), string(header, "alert_note"));
    let said = [session_id, "alert", &raised, axis.as_deref().unwrap_or_default(), note.as_deref().unwrap_or_default()];
    let evaluation = evaluation(axis.as_deref().unwrap_or("alert"), &raised, None, note.as_deref());
    let mut a = common.clone();
    a.text(SPAN_KIND, "EVALUATOR");
    a.0.extend(evaluation.0.clone());
    a.text("streamscope.alert.level", raised.clone());
    if let Some(axis) = axis.as_deref() {
        a.text("streamscope.alert.axis", axis);
    }
    a.exchange(None, note.clone());
    Some(Span {
        span_id: id(level, &said, 8),
        trace_id,
        parent_span_id: question,
        name: format!("alert · {raised}"),
        kind: SpanKind::Internal as i32,
        start_time_unix_nano: at,
        end_time_unix_nano: at,
        attributes: a.0,
        events: vec![Event { time_unix_nano: at, name: "gen_ai.evaluation.result".into(), attributes: evaluation.0, ..Default::default() }],
        status: (raised == "major").then(|| Status { message: "major alert".into(), code: StatusCode::Error as i32 }),
        ..Default::default()
    })
}

/// What an evaluator said, in the conventions' fields.
fn evaluation(name: &str, label: &str, score: Option<f64>, explanation: Option<&str>) -> Attrs {
    let mut a = Attrs::default();
    a.text("gen_ai.evaluation.name", name);
    if !label.is_empty() {
        a.text("gen_ai.evaluation.score.label", label);
    }
    if let Some(score) = score {
        a.set("gen_ai.evaluation.score.value", json!(score));
    }
    if let Some(explanation) = explanation {
        a.text("gen_ai.evaluation.explanation", explanation);
    }
    a
}

/// What the session is now: every field of its header, under its last question. The
/// id is the hash of what it says of the session itself — not of why it was sent
/// or of what it travelled with — so a session sent again in the same state names
/// the same span, and in another state another one.
fn state_span(
    doc: &Document,
    level: ExportLevel,
    session_id: &str,
    common: &Attrs,
    mut header: Map<String, Value>,
    (trace_id, question, end): (Vec<u8>, Vec<u8>, u64),
) -> Span {
    let mut a = common.clone();
    a.text("streamscope.redaction", level.as_str());
    a.text("streamscope.semconv", SEMCONV);
    a.text(SPAN_KIND, "CHAIN");
    a.take("streamscope.finding", &mut header, "finding");
    a.take("streamscope.flag", &mut header, "flag");
    a.take("streamscope.alert.level", &mut header, "alert_level");
    a.take("streamscope.alert.axis", &mut header, "alert_expert_axis");
    a.take("streamscope.alert.note", &mut header, "alert_note");
    if doc.linked_truncated {
        a.set("streamscope.linked_truncated", Value::Bool(true));
    }
    if !doc.reasons.is_empty() {
        a.set("streamscope.export.reasons", json!(doc.reasons));
    }
    a.rest("streamscope.session", header);
    let own = |kv: &&KeyValue| !kv.key.starts_with("streamscope.link.") && kv.key != "streamscope.export.reasons";
    let said = a.0.iter().filter(own).map(|kv| format!("{kv:?}")).collect::<Vec<_>>().join("\n");
    Span {
        span_id: id(level, &[session_id, "state", &said], 8),
        trace_id,
        parent_span_id: question,
        name: "session state".into(),
        kind: SpanKind::Internal as i32,
        // What the question left: after its steps in a list by time.
        start_time_unix_nano: end,
        end_time_unix_nano: end,
        attributes: a.0,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// A turn
// ---------------------------------------------------------------------------

struct TurnInput<'a> {
    session_id: &'a str,
    turn: i64,
    events: Vec<Map<String, Value>>,
    params: Option<Map<String, Value>>,
    common: &'a Attrs,
    level: ExportLevel,
    model: Option<&'a str>,
    fallback: u64,
    /// Every turn's, and the place of this one.
    facts: &'a [Facts],
    at: usize,
    question: &'a mut Question,
}

/// What a turn gives its question.
struct Made {
    spans: Vec<Span>,
    asked: Option<String>,
    answer: Option<String>,
    model: Option<String>,
    failed: Option<String>,
    tools: usize,
    /// What happened to the conversation, where no model call says it.
    notes: Vec<Value>,
    /// See [`Question::worked`].
    worked: Option<(u64, u64)>,
    end: u64,
}

/// Messages as the conventions write them: parts in order, a run of parts of
/// one role in one message.
#[derive(Default)]
struct Messages(Vec<Value>);

impl Messages {
    /// `part`, with what is left of its event under `streamscope`.
    fn push(&mut self, role: &str, mut part: Value, mut left: Map<String, Value>) {
        left.retain(|k, v| !STRUCTURAL.contains(&k.as_str()) && !v.is_null());
        if !left.is_empty() {
            part["streamscope"] = Value::Object(left);
        }
        if let Some(last) = self.0.last_mut()
            && last["role"] == role
            && let Some(parts) = last["parts"].as_array_mut()
        {
            parts.push(part);
            return;
        }
        self.0.push(json!({ "role": role, "parts": [part] }));
    }

    /// The last text a `role` wrote.
    fn last_text(&self, role: &str) -> Option<&str> {
        self.0.iter().rev().filter(|m| m["role"] == role).find_map(|m| {
            m["parts"].as_array()?.iter().rev().find(|p| p["type"] == "text" && p["streamscope"]["label"].is_null())?["content"]
                .as_str()
                .filter(|s| !s.is_empty())
        })
    }

    /// Every part of `kind`, in order.
    fn parts(&self, kind: &'static str) -> impl DoubleEndedIterator<Item = &Value> {
        self.0.iter().filter_map(|m| m["parts"].as_array()).flatten().filter(move |p| p["type"] == kind)
    }

    /// The last tool result, as its text.
    fn last_result(&self) -> Option<String> {
        let result = &self.parts("tool_call_response").next_back()?["response"];
        result.as_str().map_or_else(|| Some(result.to_string()), |s| Some(s.to_string())).filter(|s| !s.is_empty() && s != "null")
    }

    /// The tools called, one per line: `search({"q":"x"})`, a refused one marked.
    /// None where the level took their names out.
    fn calls(&self) -> Option<String> {
        let calls: Vec<String> = self
            .parts("tool_call")
            .filter_map(|p| {
                let name = p["name"].as_str().filter(|n| !n.is_empty())?;
                let mark = if refused(&p["streamscope"]["blocked"]) { "[blocked] " } else { "" };
                Some(format!("{mark}{name}({})", p["arguments"]))
            })
            .collect();
        (!calls.is_empty()).then(|| calls.join("\n"))
    }

    fn write(self, attrs: &mut Attrs, key: &str) {
        if !self.0.is_empty() {
            attrs.text(key, Value::Array(self.0).to_string());
        }
    }
}

fn turn_spans(input: TurnInput<'_>) -> Made {
    let TurnInput { session_id, turn, events, params, common, level, model, fallback, facts, at: place, question } = input;
    let mut common = common.clone();
    // Turns are recorded from 0 and shown from 1, here as in the console.
    common.set("streamscope.turn.number", json!(turn + 1));
    let trace = Trace {
        session_id,
        level,
        key: facts[place].key.clone(),
        trace_id: question.trace_id.clone(),
        root: question.root.clone(),
        common,
        end: facts[place].end.unwrap_or(fallback),
    };

    let (mut system, mut said, mut answered) = (Vec::new(), Messages::default(), Messages::default());
    let mut call = ModelCall::default();
    // Each with the metadata of its own request.
    let mut media: Vec<(Option<Fields>, Fields)> = Vec::new();
    let mut notes: Vec<Value> = Vec::new();
    let mut spans: Vec<Span> = Vec::new();
    // The MCP and agent calls, placed once the turn's tool calls are known.
    let mut crossed: Vec<Fields> = Vec::new();
    let mut tools: Vec<Fields> = Vec::new();
    let answer = answer_at(&events);
    // What the guardrail found in what was said and answered.
    let mut found: Vec<Value> = Vec::new();
    for (at, mut ev) in events.into_iter().enumerate() {
        let kind = kind_of(&ev).to_string();
        // A media call states its own request, not the turn's.
        let mut own = None;
        if kind == "media_api_call" {
            own = ev.remove("metadata").map(object);
        } else if let Some(Value::Object(m)) = ev.remove("metadata") {
            match &call.metadata {
                None => call.metadata = Some(m),
                // A turn states its metadata once; a second is kept where it was.
                Some(_) => {
                    ev.insert("metadata".into(), Value::Object(m));
                }
            }
        }
        let answering = answer.is_some_and(|from| at >= from);
        if !matches!(kind.as_str(), "mcp_call" | "web_call" | "a2a_call") {
            found.extend(findings(&ev));
        }
        let to = if answering { &mut answered } else { &mut said };
        match kind.as_str() {
            "system_prompt" => {
                let text = ev.remove("content").unwrap_or_default();
                ev.retain(|k, v| !STRUCTURAL.contains(&k.as_str()) && !v.is_null());
                let mut part = json!({ "type": "text", "content": text });
                if !ev.is_empty() {
                    part["streamscope"] = Value::Object(ev);
                }
                system.push(part);
            }
            "message" | "framework_reminder" => {
                let role = take_string(&mut ev, "role").unwrap_or_else(|| "user".into());
                if let Some(thinking) = take_string(&mut ev, "thinking") {
                    to.push(&role, json!({ "type": "reasoning", "content": thinking }), Map::new());
                }
                let content = ev.remove("content").unwrap_or_default();
                to.push(&role, json!({ "type": "text", "content": content }), ev);
            }
            "tool_call" => {
                if answering {
                    tools.push(ev.clone());
                }
                let (name, arguments, call_id) = (ev.remove("name"), ev.remove("arguments"), ev.remove("id"));
                to.push("assistant", json!({ "type": "tool_call", "id": call_id, "name": name, "arguments": arguments }), ev);
            }
            "tool_result" => {
                let (call_id, content) = (ev.remove("tool_call_id"), ev.remove("content"));
                to.push("tool", json!({ "type": "tool_call_response", "id": call_id, "response": content }), ev);
            }
            "media" => {
                let role = take_string(&mut ev, "role").unwrap_or_else(|| "user".into());
                let (mime, modality) = (ev.remove("media_type"), ev.remove("content_type"));
                let part = match take_string(&mut ev, "url") {
                    Some(uri) => json!({ "type": "uri", "mime_type": mime, "modality": modality, "uri": uri }),
                    // Its bytes are never exported: named by hash and size.
                    None => json!({ "type": "blob", "mime_type": mime, "modality": modality }),
                };
                to.push(&role, part, ev);
            }
            "mcp_call" => crossed.push(ev),
            "web_call" => {
                let found = findings(&ev);
                let call = web_span(&trace, ev);
                let under = guardrail_spans(&trace, &call, found, question);
                spans.push(call);
                spans.extend(under);
            }
            "a2a_call" => crossed.push(ev),
            "media_api_call" => media.push((own.take(), ev)),
            "turn_boundary" => {
                ev.remove("timestamp");
                if ev.keys().any(|k| !STRUCTURAL.contains(&k.as_str())) {
                    notes.push(Value::Object(ev));
                }
            }
            // What happened to the conversation, not said in it.
            _ => {
                call.compacted |= kind == "compaction" && ev.get("requested") != Some(&Value::Bool(true));
                ev.insert("at".into(), json!(at));
                notes.push(Value::Object(ev));
            }
        }
    }

    let asked = said.last_text("user").map(str::to_string).or_else(|| said.last_result());
    let answer = answered.last_text("assistant").map(str::to_string).or_else(|| answered.calls());

    // A media call is the turn itself, where the turn is nothing else; made
    // beside a chat it is a call of its own.
    let chat = call.metadata.is_some() || !said.0.is_empty() || !answered.0.is_empty();
    let mut media = media.into_iter();
    if !chat && let Some((metadata, ev)) = media.next() {
        (call.metadata, call.media) = (metadata, Some(ev));
    }
    for (metadata, ev) in media {
        let request = metadata.as_ref().and_then(|m| string(m, "request_id")).unwrap_or_else(|| spans.len().to_string());
        let own = ModelCall { metadata, media: Some(ev), ..Default::default() };
        spans.push(own.span(&trace, &format!("media {request}"), None, None, Vec::new(), Messages::default(), Messages::default()));
    }

    let requested = call.metadata.as_ref().and_then(|m| string(m, "model_requested")).or_else(|| model.map(str::to_string));
    let (mut failed, mut worked) = (None, None);
    let count = tools.len();
    let called = call.metadata.is_some() || call.media.is_some() || params.is_some() || !said.0.is_empty() || !answered.0.is_empty();
    if called || !system.is_empty() {
        call.notes = std::mem::take(&mut notes);
        call.shown = (asked.clone(), answer.clone());
        let span = call.span(&trace, "model", params, model, system, said, answered);
        failed = span.status.as_ref().map(|s| s.message.clone());
        let mut made = Vec::with_capacity(tools.len() + 1);
        for (n, tool) in tools.into_iter().enumerate() {
            let Some((name, tool, kept)) = tool_span(&trace, &span, n, tool, facts, place) else { continue };
            let wait = matches!(kept, Kept::Unanswered) && question.running;
            // A call the gateway stopped reached nobody, so it made none.
            if !matches!(kept, Kept::Stopped) {
                question.calls.push(Called { name, span: tool.span_id.clone(), written: !wait, taken: false });
            }
            if !wait {
                made.push(tool);
            }
        }
        let ends = || made.iter().map(|s| s.end_time_unix_nano);
        worked = Some((span.start_time_unix_nano, ends().max().unwrap_or(0).max(span.end_time_unix_nano)));
        made.extend(guardrail_spans(&trace, &span, found, question));
        question.blocked += made.iter().filter(|s| text_of(s, "error.type") == Some("blocked")).count();
        made.insert(0, span);
        spans.splice(0..0, made);
    }
    // The calls no program made, by request: the span of each, None of one kept
    // back. A program comes before the calls it made.
    let mut programs: std::collections::HashMap<String, Option<Vec<u8>>> = std::collections::HashMap::new();
    for ev in crossed {
        let kind = kind_of(&ev).to_string();
        let agent = kind == "a2a_call";
        let found = findings(&ev);
        if let Some(program) = string(&ev, "program_request_id") {
            question.blocked += usize::from(refused(ev.get("blocked").unwrap_or(&Value::Null)));
            let of = programs.get(&program);
            // Kept back with its program.
            if of.is_some_and(Option::is_none) {
                continue;
            }
            let mut span = mcp_span(&trace, ev);
            if let Some(Some(of)) = of {
                span.parent_span_id.clone_from(of);
            }
            let under = guardrail_spans(&trace, &span, found, question);
            spans.push(span);
            spans.extend(under);
            continue;
        }
        let request = string(&ev, "request_id");
        question.blocked += usize::from(refused(ev.get("blocked").unwrap_or(&Value::Null)));
        let target = string(&ev, if agent { "agent_slug" } else { "tool_id" });
        let mut span = if agent { agent_span(&trace, ev) } else { mcp_span(&trace, ev) };
        // The tool call it is: the first by its name that is none yet.
        if let Some(call) = target.and_then(|t| question.calls.iter_mut().find(|c| !c.taken && names(&c.name, &t))) {
            call.taken = true;
            if !call.written {
                // It goes with it, when its result is back.
                programs.extend(request.map(|r| (r, None)));
                continue;
            }
            span.parent_span_id.clone_from(&call.span);
        }
        programs.extend(request.map(|r| (r, Some(span.span_id.clone()))));
        let under = guardrail_spans(&trace, &span, found, question);
        spans.push(span);
        spans.extend(under);
    }
    Made { spans, asked, answer, model: requested, failed, tools: count, notes, worked, end: trace.end }
}

/// What the guardrail found in an event.
fn findings(ev: &Map<String, Value>) -> Vec<Value> {
    ev.get("guardrails").and_then(Value::as_array).cloned().unwrap_or_default()
}

/// Each finding as a line of its own, under the call it was found in.
fn guardrail_spans(trace: &Trace<'_>, call: &Span, found: Vec<Value>, question: &mut Question) -> Vec<Span> {
    let one = |(n, finding): (usize, Value)| {
        let finding = object(finding);
        let what = string(&finding, "category").or_else(|| Some(string(&finding, "name")?.trim_start_matches("guardrail:").to_string())).unwrap_or_else(|| "finding".into());
        let outcome = string(&finding, "outcome").unwrap_or_default();
        // A check that failed found nothing: its line says so, the name does not.
        if outcome != "error" {
            question.found.insert(what.clone());
        }
        // A finding is about what went in; one of the answer, about what came out.
        let at = if string(&finding, "phase").as_deref() == Some("response") { call.end_time_unix_nano } else { call.start_time_unix_nano };
        let mut a = Attrs::default();
        a.text(SPAN_KIND, "GUARDRAIL");
        let error = string(&finding, "error");
        a.0.extend(evaluation(&what, &outcome, finding.get("confidence").and_then(Value::as_f64), error.as_deref()).0);
        a.rest("streamscope.guardrail", finding);
        let failed = matches!(outcome.as_str(), "blocked" | "error").then(|| outcome.clone());
        let name = if outcome.is_empty() { format!("guardrail {what}") } else { format!("guardrail {what} · {outcome}") };
        // Named by its call, whatever the level.
        let key = format!("guardrail {} {n}", at_level(&call.span_id, ExportLevel::Full).iter().map(|b| format!("{b:02x}")).collect::<String>());
        let mut span = trace.span(&key, name, SpanKind::Internal, (at, at), a, failed);
        span.parent_span_id = call.span_id.clone();
        span
    };
    found.into_iter().enumerate().map(one).collect()
}

/// Whether a client calls the MCP tool or the agent `tool` by `name`: the name
/// itself, or after a server's (`mcp__kb__search`, `kb.search`, `a2a__desk`).
fn names(name: &str, tool: &str) -> bool {
    name.strip_suffix(tool).is_some_and(|before| before.chars().next_back().is_none_or(|c| !c.is_alphanumeric()))
}

/// What became of a tool call.
enum Kept {
    Answered,
    /// The gateway stopped it.
    Stopped,
    /// No result came, so far.
    Unanswered,
}

/// A tool the model called, under the model call `by` that did, with its name;
/// None of one the gateway ran itself, whose own call is there.
fn tool_span(trace: &Trace<'_>, by: &Span, n: usize, mut ev: Map<String, Value>, facts: &[Facts], at: usize) -> Option<(String, Span, Kept)> {
    let call = take_string(&mut ev, "id").unwrap_or_default();
    let blocked = ev.remove("blocked").unwrap_or_default();
    let stopped = refused(&blocked);
    let result = result_of(facts, at, &call);
    let kept = match (stopped, &result) {
        (true, _) => Kept::Stopped,
        (false, Some(_)) => Kept::Answered,
        (false, None) if ev.get("intercepted").is_some_and(|i| !i.is_null()) => return None,
        (false, None) => Kept::Unanswered,
    };
    let mut a = Attrs::default();
    a.text("gen_ai.operation.name", "execute_tool");
    let name = take_string(&mut ev, "name").unwrap_or_default();
    if !name.is_empty() {
        a.text("gen_ai.tool.name", name.clone());
    }
    a.text("gen_ai.tool.call.id", call);
    if let Some(arguments) = ev.remove("arguments").filter(|v| !v.is_null()) {
        a.text("gen_ai.tool.call.arguments", short(&arguments.to_string()));
    }
    let start = by.end_time_unix_nano;
    let mut end = start;
    if let Some((result, back)) = result {
        if !result.is_empty() {
            a.text("gen_ai.tool.call.result", result);
        }
        end = back.unwrap_or(start);
        a.text("streamscope.tool.duration", "estimated");
    } else if !stopped {
        a.set("streamscope.tool.unanswered", Value::Bool(true));
    }
    // The call as the messages hold it is whole there.
    if let Value::Object(why) = blocked {
        a.rest(if stopped { "streamscope.tool.blocked" } else { "streamscope.tool.would_block" }, why);
    }
    a.take("streamscope.tool.risk_level", &mut ev, "risk_level");
    if stopped {
        a.text("error.type", "blocked");
    }
    let shown = if name.is_empty() { "execute_tool".to_string() } else { format!("execute_tool {name}") };
    let mut span = trace.span(&format!("tool {n}"), shown, SpanKind::Internal, (start, end), a, stopped.then(|| "blocked".to_string()));
    span.parent_span_id = by.span_id.clone();
    Some((name, span, kept))
}

/// The text attribute `key` of a span.
pub fn text_of<'a>(span: &'a Span, key: &str) -> Option<&'a str> {
    match span.attributes.iter().find(|kv| kv.key == key)?.value.as_ref()?.value.as_ref()? {
        any_value::Value::StringValue(v) => Some(v),
        _ => None,
    }
}

fn kind_of(ev: &Map<String, Value>) -> &str {
    ev.get("type").and_then(Value::as_str).unwrap_or_default()
}

/// Why a call failed, as its `error.type`: its category, else its status.
fn failure(category: Option<String>, status: Option<i64>) -> Option<String> {
    category.or_else(|| status.filter(|s| *s >= 400).map(|s| s.to_string()))
}

/// The model call of a turn.
#[derive(Default)]
struct ModelCall {
    metadata: Option<Map<String, Value>>,
    media: Option<Map<String, Value>>,
    compacted: bool,
    /// What happened to the conversation in this turn.
    notes: Vec<Value>,
    /// What came in and what came out, as a list shows it.
    shown: (Option<String>, Option<String>),
}

impl ModelCall {
    #[expect(clippy::too_many_arguments)]
    fn span(
        self,
        trace: &Trace<'_>,
        what: &str,
        params: Option<Map<String, Value>>,
        model: Option<&str>,
        system: Vec<Value>,
        said: Messages,
        answered: Messages,
    ) -> Span {
        let mut a = Attrs::default();
        let mut m = self.metadata.unwrap_or_default();
        let mut around = self.media.unwrap_or_default();
        let mut media = around.remove("media_call").map(object);
        let embeddings = media.as_ref().and_then(|c| c.get("endpoint")).and_then(Value::as_str).is_some_and(|e| e.contains("embedding"));
        let operation = match (&media, embeddings) {
            (None, _) => "chat",
            (Some(_), true) => "embeddings",
            (Some(_), false) => "generate_content",
        };
        a.text("gen_ai.operation.name", operation);

        let requested = take_string(&mut m, "model_requested")
            .or_else(|| media.as_ref().and_then(|c| string(c, "model")))
            .or_else(|| model.map(str::to_string));
        if let Some(requested) = &requested {
            a.text("gen_ai.request.model", requested.clone());
        }
        a.take("gen_ai.response.model", &mut m, "model_used");
        if let Some(provider) = string(&m, "provider") {
            a.text("gen_ai.provider.name", provider_name(&provider));
        }
        for (key, field) in [
            ("gen_ai.usage.input_tokens", "tokens_in"),
            ("gen_ai.usage.output_tokens", "tokens_out"),
            ("gen_ai.usage.cache_read.input_tokens", "cache_read_tokens"),
            ("gen_ai.usage.cache_write.input_tokens", "cache_creation_tokens"),
            ("gen_ai.usage.reasoning.output_tokens", "reasoning_tokens"),
        ] {
            a.take(key, &mut m, field);
        }
        if let Some(reason) = take_string(&mut m, "finish_reason") {
            a.set("gen_ai.response.finish_reasons", json!([reason]));
        }
        if let Some(ms) = m.get("ttft_ms").and_then(Value::as_f64).filter(|ms| *ms > 0.0) {
            a.set("gen_ai.response.time_to_first_chunk", json!(ms / 1000.0));
        }
        // To filter on: the badges themselves follow, whole.
        let badges = m.get("badges").and_then(Value::as_array).cloned().unwrap_or_default();
        let named = |field: &str| -> Vec<Value> {
            let mut all: Vec<&str> = badges
                .iter()
                .flat_map(|b| match &b[field] {
                    Value::String(s) => vec![s.as_str()],
                    Value::Array(v) => v.iter().filter_map(Value::as_str).collect(),
                    _ => Vec::new(),
                })
                .collect();
            all.sort_unstable();
            all.dedup();
            all.into_iter().map(Value::from).collect()
        };
        for (key, values) in [("streamscope.badge_codes", named("code")), ("streamscope.guardrail.categories", named("categories"))] {
            if !values.is_empty() {
                a.set(key, Value::Array(values));
            }
        }
        let failed = failure(string(&m, "error_category"), m.get("status_code").and_then(Value::as_i64));
        if let Some(why) = &failed {
            a.text("error.type", why.clone());
        }
        let latency = m.get("latency_ms").and_then(Value::as_i64).unwrap_or(0);
        a.rest("streamscope.turn", m);

        if let Some(mut p) = params {
            let mut request = p.remove("params").map(object).unwrap_or_default();
            for (key, field) in [
                ("gen_ai.request.temperature", "temperature"),
                ("gen_ai.request.top_p", "top_p"),
                ("gen_ai.request.max_tokens", "max_output_tokens"),
                ("gen_ai.request.stream", "stream"),
                ("gen_ai.request.stop_sequences", "stop_sequences"),
            ] {
                a.take(key, &mut request, field);
            }
            a.rest("streamscope.request", request);
            a.rest("streamscope.request", p);
        }
        if let Some(call) = media.take() {
            a.rest("streamscope.media", call);
        }
        a.rest("streamscope.media_event", around);
        if self.compacted {
            a.set("gen_ai.conversation.compacted", Value::Bool(true));
        }
        if !system.is_empty() {
            a.text("gen_ai.system_instructions", Value::Array(system).to_string());
        }
        let (asked, answer) = self.shown;
        a.exchange(asked, answer);
        if !said.0.is_empty() || !answered.0.is_empty() {
            a.text("streamscope.turn.messages", "added");
        }
        if !self.notes.is_empty() {
            a.text("streamscope.turn.events", Value::Array(self.notes).to_string());
        }
        said.write(&mut a, "gen_ai.input.messages");
        answered.write(&mut a, "gen_ai.output.messages");
        let name = match requested {
            Some(model) => format!("{operation} {model}"),
            None => operation.to_string(),
        };
        trace.span(what, name, SpanKind::Client, (before(trace.end, latency), trace.end), a, failed)
    }
}

/// The conventions' name for a provider they name; any other as it is.
fn provider_name(provider: &str) -> &str {
    match provider {
        "google_gemini" | "google" => "gcp.gemini",
        "google_vertex" => "gcp.vertex_ai",
        "aws_bedrock" => "aws.bedrock",
        "azure_openai" => "azure.ai.openai",
        "xai" => "x_ai",
        "moonshot" => "moonshot_ai",
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Calls that crossed the gateway
// ---------------------------------------------------------------------------

/// What names the call's span, and when it ran. Its timestamp is taken, the
/// span states it; its request id stays for the attributes.
fn call_times(trace: &Trace<'_>, ev: &mut Map<String, Value>) -> (String, (u64, u64)) {
    let stamp = take_string(ev, "timestamp");
    let end = stamp.as_deref().and_then(parsed_nanos).unwrap_or(trace.end);
    let latency = ev.get("latency_ms").and_then(Value::as_i64).unwrap_or(0);
    let what = format!("{} {} {}", kind_of(ev), string(ev, "request_id").unwrap_or_default(), stamp.unwrap_or_default());
    (what, (before(end, latency), end))
}

fn call_failure(ev: &Map<String, Value>, a: &mut Attrs) -> Option<String> {
    let code = ev.get("error_code").and_then(Value::as_i64);
    if let Some(code) = code {
        a.text("rpc.status_code", code.to_string());
    }
    let failed = failure(string(ev, "error_category").or_else(|| code.map(|c| c.to_string())), ev.get("status_code").and_then(Value::as_i64));
    if let Some(why) = &failed {
        a.text("error.type", why.clone());
    }
    failed
}

fn mcp_span(trace: &Trace<'_>, mut ev: Map<String, Value>) -> Span {
    let (what, when) = call_times(trace, &mut ev);
    let mut a = Attrs::default();
    let failed = call_failure(&ev, &mut a);
    let method = take_string(&mut ev, "method").unwrap_or_default();
    a.text("mcp.method.name", method.clone());
    let target = string(&ev, "tool_id").or_else(|| string(&ev, "prompt_id"));
    if method != "tools/call" {
        a.text(SPAN_KIND, "TOOL");
    }
    if method == "tools/call" {
        a.text("gen_ai.operation.name", "execute_tool");
        if let Some(Value::Object(params)) = ev.get_mut("params") {
            a.take_json("gen_ai.tool.call.arguments", params, "arguments");
        }
        a.take_json("gen_ai.tool.call.result", &mut ev, "result");
    }
    a.take("gen_ai.tool.name", &mut ev, "tool_id");
    a.take("gen_ai.prompt.name", &mut ev, "prompt_id");
    a.take("mcp.resource.uri", &mut ev, "resource_uri");
    a.rest("streamscope.mcp", ev);
    let name = target.map_or_else(|| method.clone(), |t| format!("{method} {t}"));
    trace.span(&what, name, SpanKind::Client, when, a, failed)
}

impl Attrs {
    /// Like [`Self::take`], always as JSON text.
    fn take_json(&mut self, key: &str, from: &mut Map<String, Value>, field: &str) {
        if let Some(v) = from.remove(field).filter(|v| !v.is_null()) {
            self.text(key, v.to_string());
        }
    }
}

fn web_span(trace: &Trace<'_>, mut ev: Map<String, Value>) -> Span {
    let (what, when) = call_times(trace, &mut ev);
    let mut a = Attrs::default();
    let failed = call_failure(&ev, &mut a);
    let operation = string(&ev, "operation").unwrap_or_default();
    let tool = format!("web_{operation}");
    a.text("gen_ai.operation.name", "execute_tool");
    a.text("gen_ai.tool.name", tool.clone());
    if let Some(query) = take_string(&mut ev, "query") {
        let argument = if operation == "fetch" { "url" } else { "query" };
        a.text("gen_ai.tool.call.arguments", json!({ argument: query }).to_string());
    }
    a.rest("streamscope.web", ev);
    trace.span(&what, format!("execute_tool {tool}"), SpanKind::Client, when, a, failed)
}

fn agent_span(trace: &Trace<'_>, mut ev: Map<String, Value>) -> Span {
    let (what, when) = call_times(trace, &mut ev);
    let mut a = Attrs::default();
    let failed = call_failure(&ev, &mut a);
    a.text("gen_ai.operation.name", "invoke_agent");
    let agent = string(&ev, "agent_name").or_else(|| string(&ev, "agent_slug"));
    a.take("gen_ai.agent.name", &mut ev, "agent_name");
    a.rest("streamscope.a2a", ev);
    let name = agent.map_or_else(|| "invoke_agent".to_string(), |n| format!("invoke_agent {n}"));
    trace.span(&what, name, SpanKind::Client, when, a, failed)
}

/// What `document` says of one request: its model call and the tools that call
/// made, or the call's own span when it was a call; `None` when it is in neither.
pub fn only_request(mut document: ExportTraceServiceRequest, request: &str) -> Option<ExportTraceServiceRequest> {
    let says = |span: &Span, key: &str| text_of(span, key) == Some(request);
    let spans = document.resource_spans.iter_mut().flat_map(|r| r.scope_spans.iter_mut()).map(|s| &mut s.spans);
    let mut found = false;
    for spans in spans {
        let call = spans.iter().find(|s| says(s, "streamscope.turn.request_id")).map(|s| s.span_id.clone());
        match call {
            Some(call) => spans.retain(|s| s.span_id == call || s.parent_span_id == call),
            None => spans.retain(|s| ["streamscope.mcp.request_id", "streamscope.web.request_id", "streamscope.a2a.request_id"].iter().any(|k| says(s, k))),
        }
        found |= !spans.is_empty();
    }
    found.then_some(document)
}

#[cfg(test)]
mod tests;
