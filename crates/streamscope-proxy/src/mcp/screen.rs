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
//! leaves, and the call's audit row waits for the verdict instead. An answer
//! read for several checks has each at once, those that enforce waited for.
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
//!
//! What a server says of itself, its lists and its instructions, is
//! [`super::screen_lists`]'s.

use std::collections::VecDeque;
use std::sync::Arc;

use serde_json::{Value, json};
use streamscope_core::audit::{AuditBadge, BadgeBuilder};
use streamscope_core::pipeline::inbound_scan::beside;
use streamscope_core::proxy::content::GuardrailStepDiff;
use streamscope_core::guardrail::{
    CheckOutcome, Checkpoint, DetectorResult, DetectorResults, GuardrailInput, GuardrailSettings, GuardrailSurface, INCOMPLETE_SCAN_REASON, DetectorCheck, Reader,
    ToolReading, Unchecked, by_mode, run_checks, unread_notice,
};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use super::jsonrpc::{McpScope, UPSTREAM_ERROR, WholePage};

/// The guardrail over one request's answer.
pub(super) struct Guard {
    /// What is read for: those that enforce, and those that only record. One of
    /// the two has something.
    enforced: Vec<DetectorCheck>,
    observed: Vec<DetectorCheck>,
    reader: Reader,
    scope: McpScope,
}

/// What an answer's row says of it.
#[derive(Debug, Default)]
pub(super) struct Found {
    pub(super) badges: Vec<AuditBadge>,
    /// Which entry of a list was found, by its name; in an answer that is no
    /// list, which detector found it.
    pub(super) steps: Vec<GuardrailStepDiff>,
    /// What each detector said of each text, a clean one too.
    pub(super) results: DetectorResults,
}

impl Found {
    fn is_empty(&self) -> bool {
        self.badges.is_empty() && self.results.is_empty()
    }

    /// Both, as one row's.
    fn and(self, other: Self) -> Self {
        let mut badges = BadgeBuilder::new();
        self.badges.into_iter().chain(other.badges).for_each(|b| badges.add(b));
        let results = DetectorResults::default();
        [&self.results, &other.results].into_iter().for_each(|said| results.join(said));
        Self { badges: badges.finish(), steps: self.steps.into_iter().chain(other.steps).collect(), results }
    }
}

impl From<Vec<AuditBadge>> for Found {
    fn from(badges: Vec<AuditBadge>) -> Self {
        Self { badges, ..Self::default() }
    }
}

/// What screening an answer leaves to do.
pub(super) enum Screening {
    /// Settled: what its row carries.
    Done(Found),
    /// The verdict is still to come; the answer does not wait for it.
    Underway(Reading),
}

/// A reading that runs, and what the row says of it should it not end.
pub(super) struct Reading {
    /// Stopped with its row: a reading given up asks the detector nothing more.
    task: AbortOnDropHandle<Found>,
    /// What the detectors of each of its parts have said so far, and what they
    /// were to say.
    results: Vec<(DetectorResults, Vec<DetectorResult>)>,
    /// Whether a classifier takes part: a badge says what one did not read, and a
    /// question's own result says it of a question.
    detects: bool,
    /// What was settled before it, which the row keeps.
    settled: (Vec<AuditBadge>, Vec<GuardrailStepDiff>),
}

impl Reading {
    /// The row leaves without what the reading was still to say.
    fn cut(parts: Vec<(DetectorResults, Vec<DetectorResult>)>, detects: bool, settled: (Vec<AuditBadge>, Vec<GuardrailStepDiff>), reason: &str) -> Found {
        let results = DetectorResults::default();
        for (said, unread) in parts {
            said.complete(unread);
            results.join(&said);
        }
        let (badges, steps) = settled;
        let error = AuditBadge::GuardrailError { reason: reason.to_string(), withheld: false };
        Found { badges: badges.into_iter().chain(detects.then_some(error)).collect(), steps, results }
    }
}

impl Reading {
    /// `task`, with what its detectors `said` so far and what they were to say.
    pub(super) fn of(task: tokio::task::JoinHandle<Found>, said: DetectorResults, unread: Vec<DetectorResult>, detects: bool) -> Self {
        Self { task: AbortOnDropHandle::new(task), results: vec![(said, unread)], detects, settled: Default::default() }
    }
}

impl Screening {
    pub(super) fn is_underway(&self) -> bool {
        matches!(self, Self::Underway(_))
    }

    /// Whether its row has, or may have, something to say.
    pub(super) fn has_read(&self) -> bool {
        match self {
            Self::Done(found) => !found.badges.is_empty(),
            Self::Underway(_) => true,
        }
    }

    /// Nothing was screened.
    pub(super) fn nothing() -> Self {
        Self::Done(Found::default())
    }

    /// What the row says, once the texts are read. A reading that did not
    /// finish is said to be one.
    pub(super) async fn said(self) -> Found {
        self.said_by(&CancellationToken::new()).await
    }

    /// [`Self::said`], waited for until `due`: a process that stops writes its
    /// rows with what is known.
    pub(super) async fn said_by(self, due: &CancellationToken) -> Found {
        self.said_until(due.cancelled()).await
    }

    async fn said_until(self, due: impl Future<Output = ()>) -> Found {
        match self {
            Self::Done(said) => said,
            Self::Underway(Reading { task, results, detects, settled }) => tokio::select! {
                biased;
                said = task => said.unwrap_or_else(|e| {
                    tracing::error!(error = %e, "the guardrail's reading of an MCP answer did not finish");
                    Reading::cut(results, detects, settled, "transport")
                }),
                () = due => Reading::cut(results, detects, settled, "timeout"),
            },
        }
    }
}

impl Guard {
    /// The guard over a `scope` request's answer; `None` when it is not
    /// screened. `built_in`: the gateway's own server answers it, with a page
    /// it fetched — which has a check of its own. A method the
    /// gateway does not know is forwarded, so its answer is read.
    pub(super) fn of(settings: &GuardrailSettings, reader: Reader, scope: McpScope, built_in: bool) -> Option<Self> {
        let carries_text = matches!(
            scope,
            McpScope::ToolCall | McpScope::PromptGet | McpScope::ResourceRead | McpScope::Other
        );
        let at = if built_in { Checkpoint::WebPages } else { Checkpoint::McpResults };
        let checks = if carries_text { settings.reads(at) } else { Vec::new() };
        let (enforced, observed) = by_mode(checks);
        (!enforced.is_empty() || !observed.is_empty()).then_some(Self { enforced, observed, reader, scope })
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
        let withheld = self.enforced.iter().any(DetectorCheck::withholds_unread);
        let checks = || self.enforced.iter().chain(&self.observed);
        // A badge is a classifier's; a question's own result says the same of it.
        let badge = checks().any(|check| check.question().is_none()).then(|| AuditBadge::GuardrailError {
            reason: INCOMPLETE_SCAN_REASON.to_string(),
            withheld: self.enforced.iter().any(|check| check.question().is_none() && check.withholds_unread()),
        });
        let results = DetectorResults::default();
        checks().for_each(|check| results.add(check.unread(Unchecked::Incomplete)));
        (Screening::Done(Found { badges: badge.into_iter().collect(), steps: Vec::new(), results }), withheld.then(unread_notice))
    }

    /// Read `texts`: what is left to do, and which of them enforce withholds,
    /// each with what to say in its place. `twin`: another form a client may
    /// send them back in. `behind` is held until they are read, or counted in the
    /// request memory.
    async fn read(&self, texts: &[Text], twin: Option<String>, behind: Option<Arc<WholePage>>) -> (Screening, Vec<(usize, String)>) {
        let inputs: Vec<GuardrailInput> = texts
            .iter()
            .enumerate()
            .map(|(i, t)| GuardrailInput { id: i.to_string(), classifiable: t.text.clone(), target: String::new() })
            .collect();
        if inputs.is_empty() {
            return (Screening::nothing(), Vec::new());
        }
        let reader = self.reader.apart();
        let twin = twin.map(|twin| {
            let kinds = self.enforced.iter().chain(&self.observed).map(DetectorCheck::kind);
            Arc::new(ToolReading::announce(&reader, &twin, kinds))
        });
        // What an answer's row says of it, once `checks` read it.
        let row = |checks: &[DetectorCheck], twin: Option<Arc<ToolReading>>, outcome: &mut CheckOutcome, reader: &Reader| {
            if let Some(twin) = twin {
                for kind in checks.iter().map(DetectorCheck::kind) {
                    twin.settle(kind, outcome.found.iter().any(|(_, found)| *found == kind));
                }
            }
            Found { badges: std::mem::take(&mut outcome.badges), steps: told(std::mem::take(&mut outcome.steps)), results: reader.results().clone() }
        };
        // Beside those that are waited for: neither takes time from the other.
        let inputs = Arc::new(inputs);
        let observing = if self.observed.is_empty() {
            Screening::nothing()
        } else {
            let (checks, inputs, twin, reader) = (self.observed.clone(), inputs.clone(), twin.clone(), reader.apart());
            let unread = checks.iter().flat_map(|check| check.unread_texts(inputs.len())).collect();
            let results = reader.results().clone();
            let detects = checks.iter().any(|check| check.question().is_none());
            let bytes = 2 * inputs.iter().map(|input| input.classifiable.len() as u64).sum::<u64>();
            let (reader, holds) = beside(&reader, bytes);
            let behind = behind.filter(|_| !holds.is_held());
            let task = tokio::spawn(async move {
                let outcome = run_checks(&checks, &inputs, GuardrailSurface::McpResult, &reader).await;
                drop((behind, holds));
                outcome.map(|mut outcome| row(&checks, twin, &mut outcome, &reader)).unwrap_or_default()
            });
            Screening::Underway(Reading::of(task, results, unread, detects))
        };
        let Some(mut outcome) = run_checks(&self.enforced, &inputs, GuardrailSurface::McpResult, &reader).await else {
            return (observing, Vec::new());
        };
        let found = row(&self.enforced, twin, &mut outcome, &reader);
        let withheld = (0..texts.len()).filter_map(|i| Some((i, outcome.strips.get(&i.to_string())?.clone()))).collect();
        (Screening::Done(found).and(observing), withheld)
    }
}

/// The steps an answer's row has beside its badges, which do not say which
/// detector found something. An answer is many texts, and a row says once what each
/// found in it.
fn told(steps: Vec<GuardrailStepDiff>) -> Vec<GuardrailStepDiff> {
    let mut told: Vec<GuardrailStepDiff> = Vec::new();
    for step in steps {
        let said = told.iter_mut().find(|t| {
            (&t.detector, &t.expert, t.category, &t.outcome, &t.error) == (&step.detector, &step.expert, step.category, &step.outcome, &step.error)
        });
        match said {
            Some(said) if step.confidence > said.confidence => said.confidence = step.confidence,
            Some(_) => {}
            None => told.push(GuardrailStepDiff { tool_use_id: String::new(), ..step }),
        }
    }
    told
}

impl Screening {
    /// Both, as one row's.
    pub(super) fn and(self, other: Self) -> Self {
        async fn both(one: Screening, other: Screening) -> Found {
            let (one, other) = (one.said().await, other.said().await);
            one.and(other)
        }
        match (self, other) {
            (Self::Done(one), Self::Done(other)) => Self::Done(one.and(other)),
            (Self::Done(none), one) | (one, Self::Done(none)) if none.is_empty() => one,
            (one, other) => {
                let heard = |of: &Self| match of {
                    Self::Done(said) => vec![(said.results.clone(), Vec::new())],
                    Self::Underway(reading) => reading.results.clone(),
                };
                let results = heard(&one).into_iter().chain(heard(&other)).collect();
                let settled = |of: &Self| match of {
                    Self::Done(said) => (said.badges.clone(), said.steps.clone()),
                    Self::Underway(reading) => reading.settled.clone(),
                };
                let (mut badges, mut steps) = settled(&one);
                let more = settled(&other);
                badges.extend(more.0);
                steps.extend(more.1);
                let detects = [&one, &other].iter().any(|of| matches!(of, Self::Underway(reading) if reading.detects));
                Self::Underway(Reading { task: AbortOnDropHandle::new(tokio::spawn(both(one, other))), results, detects, settled: (badges, steps) })
            }
        }
    }
}

/// How many readings of one stream run at once, in observe: past it the stream
/// waits for the oldest, so a server cannot flood the detector, and no longer than
/// [`WAIT_FOR_THE_OLDEST`].
const MOST_UNDERWAY: usize = 8;

/// Longer, and the person waits for what only records.
const WAIT_FOR_THE_OLDEST: std::time::Duration = std::time::Duration::from_secs(2);

/// How many steps the row of one stream holds.
const MOST_STEPS: usize = 32;

/// The guardrail over a stream's events.
pub(super) struct StreamScreen {
    guard: Guard,
    underway: VecDeque<Screening>,
    badges: BadgeBuilder,
    steps: Vec<GuardrailStepDiff>,
    results: DetectorResults,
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
        Self { guard, underway: VecDeque::new(), badges: BadgeBuilder::new(), steps: Vec::new(), results: DetectorResults::default(), withheld: None, unread: None }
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
            let said = oldest.said_until(tokio::time::sleep(WAIT_FOR_THE_OLDEST)).await;
            self.add(said);
        }
    }

    /// A stream may have many events: past [`MOST_STEPS`] a finding has its
    /// badge alone.
    fn add(&mut self, said: Found) {
        said.badges.into_iter().for_each(|b| self.badges.add(b));
        let room = MOST_STEPS.saturating_sub(self.steps.len());
        self.steps.extend(said.steps.into_iter().take(room));
        self.results.join(&said.results);
    }

    pub(super) fn unread(&self) -> Option<&'static str> {
        self.unread
    }

    pub(super) fn is_underway(&self) -> bool {
        self.underway.iter().any(Screening::is_underway)
    }

    /// What the row of the whole stream says, one badge of each kind, once all
    /// is read or `due` came.
    pub(super) async fn said_by(mut self, due: &CancellationToken) -> Found {
        for screening in std::mem::take(&mut self.underway) {
            let said = screening.said_by(due).await;
            self.add(said);
        }
        Found { badges: self.badges.finish(), steps: self.steps, results: self.results }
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
pub(super) mod tests {
    use super::*;
    use streamscope_core::guardrail::checks::{GuardrailProfileOwn, Place, StoredCheck, settle};
    use streamscope_core::proxy::decide::Decided;
    use streamscope_core::guardrail::{CheckKind, CheckMode, Detectors, DetectorAction, GuardrailFailMode, Judge, StoredClassifier};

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

    /// Settings whose detector cannot be asked: with `on_error` closed an
    /// enforcing check withholds everything, which is what these tests look at.
    pub(in crate::mcp) fn only(on: &[(Checkpoint, CheckMode, GuardrailFailMode)]) -> GuardrailSettings {
        let stored = |kind: CheckKind, at: Checkpoint, mode, on_error| StoredCheck {
            check: at.as_str().to_string(),
            kind: kind.as_str().to_string(),
            mode: Some(mode),
            on_error,
            ..Default::default()
        };
        let mut checks: Vec<StoredCheck> =
            on.iter().map(|(at, mode, on_error)| stored(CheckKind::Classifier(uuid::Uuid::nil()), *at, *mode, Some(*on_error))).collect();
        checks.push(stored(CheckKind::Pii, Checkpoint::UserMessages, CheckMode::Off, None));
        let policy = settle(Some(&GuardrailProfileOwn { checks, ..Default::default() }), None, Place::Standalone);
        let detector = StoredClassifier {
            id: uuid::Uuid::nil(),
            name: "Unreadable".to_string(),
            protocol: "unreadable".to_string(),
            url: "http://c.test".to_string(),
            model: None,
            encrypted_credential: None,
            timeout_ms: 2000,
            max_windows: 6,
            max_windows_content: 32,
            problem_from: Some(0.9),
            revision: 1,
        };
        GuardrailSettings::resolve(&policy, &Detectors::open(&[detector], &[], None, &Default::default()))
    }

    fn mcp_results(mode: CheckMode, on_error: GuardrailFailMode) -> GuardrailSettings {
        only(&[(Checkpoint::McpResults, mode, on_error)])
    }

    fn withholding() -> GuardrailSettings {
        mcp_results(CheckMode::Enforce, GuardrailFailMode::Closed)
    }

    pub(in crate::mcp) fn someone() -> Reader {
        Reader::new(streamscope_core::config::TenantId::from_credential(uuid::Uuid::new_v4()), streamscope_core::ids::UserId::new(uuid::Uuid::new_v4()))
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
        assert!(!screening.said().await.badges.is_empty());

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
            let badges = screening.said().await.badges;
            assert!(matches!(&badges[..], [AuditBadge::GuardrailError { withheld: true, .. }]), "{badges:?}");
        }
        assert_eq!(guard.screen_error(&mut json!({ "code": -32000 })).await.0.said().await.badges, []);

        let (screening, notice) = guard.unreadable();
        assert!(notice.unwrap().contains("withheld"));
        assert!(matches!(&screening.said().await.badges[..], [AuditBadge::GuardrailError { withheld: true, .. }]));
        let open = mcp_results(CheckMode::Enforce, GuardrailFailMode::Open);
        let (screening, notice) = Guard::of(&open, someone(), McpScope::ToolCall, false).unwrap().unreadable();
        assert!(notice.is_none(), "an open fail mode passes it, and says so");
        assert!(matches!(&screening.said().await.badges[..], [AuditBadge::GuardrailError { withheld: false, .. }]));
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
        assert_eq!(closed.said_by(&CancellationToken::new()).await.badges.len(), 1, "one badge of a kind, however many events");

        let mut observe = stream(&mcp_results(CheckMode::Observe, GuardrailFailMode::Closed));
        for _ in 0..3 * MOST_UNDERWAY {
            observe.event("", Some(&mut json!({ "id": 1, "result": { "content": "rows" } }))).await;
            assert!(observe.underway.len() <= MOST_UNDERWAY);
        }
        assert_eq!(observe.said_by(&CancellationToken::new()).await.badges.len(), 1);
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
        let settings = mcp_results(CheckMode::Observe, GuardrailFailMode::Closed);
        let mut tool = json!({ "content": [{ "type": "text", "text": "rows" }] });
        let before = tool.clone();
        let (screening, changed) = Guard::of(&settings, someone(), McpScope::ToolCall, false).unwrap().screen(&mut tool, None).await;
        assert!(changed.is_none() && screening.is_underway());
        assert_eq!(tool, before);
        assert!(matches!(&screening.said().await.badges[..], [AuditBadge::GuardrailError { .. }]));
    }

    /// The answers' texts read for one question, asked of the model `decider`.
    fn read_for_a_question(mode: CheckMode) -> GuardrailSettings {
        let stored = streamscope_core::guardrail::StoredQuestion {
            id: uuid::Uuid::from_u128(7),
            name: "Billing".to_string(),
            kind: "noul".to_string(),
            instructions: "Is it billing?".to_string(),
            criteria: json!({ "problem_from": 0.5 }),
            model: Some("decider".to_string()),
        };
        let row = |kind: CheckKind, mode| StoredCheck {
            check: Checkpoint::McpResults.as_str().to_string(),
            kind: kind.as_str().to_string(),
            mode: Some(mode),
            on_error: Some(GuardrailFailMode::Closed),
            ..Default::default()
        };
        let checks = vec![row(CheckKind::Question(stored.id), mode)];
        let policy = settle(Some(&GuardrailProfileOwn { checks, ..Default::default() }), None, Place::Standalone);
        GuardrailSettings::resolve(&policy, &Detectors::open(&[], &[stored], None, &Default::default()))
    }

    /// Says 0.9 of a text with "billing" in it and 0.1 of any other, in no time or
    /// never.
    struct Billing {
        answers: bool,
    }

    impl Judge for Billing {
        fn ask<'a>(
            &'a self,
            _: &'a str,
            questions: &'a [&'a streamscope_core::decision::Wording],
            text: &'a str,
            _: std::time::Duration,
        ) -> std::pin::Pin<Box<dyn Future<Output = Decided> + Send + 'a>> {
            let says = if text.contains("billing") { 0.9 } else { 0.1 };
            let decisive = streamscope_core::decision::Decisive { answer: "yes".into(), probability: says, problem_from: 0.5 };
            let reading = streamscope_core::decision::Reading { decisive, each: Vec::new(), model: None, input_tokens: None };
            Box::pin(async move {
                if !self.answers {
                    std::future::pending::<()>().await;
                }
                Decided { readings: Ok(questions.iter().map(|_| Ok(reading.clone())).collect()), row: None, cost: 0.0, unpriced: false }
            })
        }

        fn served_by(&self, _: &str) -> String {
            String::new()
        }
    }

    fn asking(answers: bool) -> Reader {
        someone().asking(Arc::new(Billing { answers }), DetectorResults::default())
    }

    fn two_texts() -> Value {
        json!({ "content": [
            { "type": "text", "text": "rows" },
            { "type": "resource", "resource": { "uri": "f:///a", "text": "a billing file" } },
        ] })
    }

    /// The row says what each detector said of each text, and which one found
    /// something.
    #[tokio::test]
    async fn a_question_is_named_on_the_row() {
        let settings = read_for_a_question(CheckMode::Enforce);
        let guard = Guard::of(&settings, asking(true), McpScope::ToolCall, false).unwrap();
        assert_eq!((guard.enforced.len(), guard.observed.len()), (1, 0));
        let mut result = two_texts();
        let (screening, original) = guard.screen(&mut result, None).await;
        assert!(original.is_some() && result["isError"] == true);
        let said = screening.said().await;
        let [step] = &said.steps[..] else { panic!("one finding, one step: {:?}", said.steps) };
        assert_eq!(step.expert.as_deref(), Some("Billing"));
        let of = |said: &Found| said.results.all().iter().map(|r| (r.item, r.probability, r.unchecked, r.action)).collect::<Vec<_>>();
        assert_eq!(of(&said), [(0, Some(0.1), None, DetectorAction::Passed), (1, Some(0.9), None, DetectorAction::Replaced)]);

        // A clean answer has no badge, and its row says who read it.
        let mut clean = json!({ "content": [{ "type": "text", "text": "rows" }] });
        let (screening, original) = guard.screen(&mut clean, None).await;
        let (error, _) = guard.screen_error(&mut json!({ "code": 1, "message": "no such file" })).await;
        let said = screening.and(error).said().await;
        assert!(original.is_none() && said.badges.is_empty());
        assert_eq!(of(&said).iter().map(|r| (r.0, r.3)).collect::<Vec<_>>(), [(0, DetectorAction::Passed), (1, DetectorAction::Passed)]);

        // Nobody to ask: withheld, once on the row for each text. The question's own
        // result tells it: no badge does.
        let guard = Guard::of(&settings, someone(), McpScope::ToolCall, false).unwrap();
        let (screening, original) = guard.screen(&mut two_texts(), None).await;
        let said = screening.said().await;
        assert!(original.is_some() && said.badges.is_empty());
        assert_eq!(said.steps.len(), 1, "two texts, one step");
        assert_eq!(of(&said), [0, 1].map(|item| (item, None, Some(Unchecked::NoAccess), DetectorAction::Replaced)));
        let (screening, notice) = guard.unreadable();
        let said = screening.said().await;
        assert!(notice.is_some() && said.badges.is_empty(), "{:?}", said.badges);
        assert_eq!(of(&said), [(0, None, Some(Unchecked::Incomplete), DetectorAction::Replaced)]);
    }

    /// A row that leaves before an observing question answered says it was to read.
    #[tokio::test]
    async fn a_row_that_leaves_first_says_what_was_not_read() {
        let guard = Guard::of(&read_for_a_question(CheckMode::Observe), asking(false), McpScope::ToolCall, false).unwrap();
        let (screening, _) = guard.screen(&mut two_texts(), None).await;
        let due = CancellationToken::new();
        due.cancel();
        let said = screening.and(guard.unreadable().0).said_by(&due).await;
        assert!(said.badges.is_empty(), "no classifier was to read: {:?}", said.badges);
        let of: Vec<_> = said.results.all().iter().map(|r| (r.item, r.unchecked, r.action)).collect();
        let not = |item, why| (item, Some(why), DetectorAction::NotChecked);
        assert_eq!(of, [not(0, Unchecked::Timeout), not(1, Unchecked::Timeout), not(2, Unchecked::Incomplete)]);
    }

    /// A row that leaves first keeps what a detector had said, and says of a
    /// detector still reading that it did not end.
    #[tokio::test]
    async fn a_row_that_leaves_first_keeps_what_was_settled() {
        let error = |reason: &str| AuditBadge::GuardrailError { reason: reason.to_string(), withheld: true };
        let due = CancellationToken::new();
        due.cancel();
        let settled = || Screening::Done(Found::from(vec![error("before")]));
        let endless = |detects| Screening::Underway(Reading::of(tokio::spawn(std::future::pending()), DetectorResults::default(), Vec::new(), detects));
        let late = AuditBadge::GuardrailError { reason: "timeout".to_string(), withheld: false };
        assert_eq!(settled().and(endless(false)).said_by(&due).await.badges, [error("before")]);
        assert_eq!(endless(true).and(settled()).said_by(&due).await.badges, [error("before"), late]);
    }

    /// Past [`MOST_UNDERWAY`] the stream waits for one reading, the oldest, and
    /// not for as long as that one may take.
    #[tokio::test(start_paused = true)]
    async fn a_stream_waits_only_a_moment_for_the_oldest_reading() {
        let observed = mcp_results(CheckMode::Observe, GuardrailFailMode::Closed);
        let mut stream = StreamScreen::new(Guard::of(&observed, someone(), McpScope::ToolCall, false).unwrap());
        let endless = || Screening::Underway(Reading::of(tokio::spawn(std::future::pending()), DetectorResults::default(), Vec::new(), true));
        let start = tokio::time::Instant::now();
        // The oldest asks the detector nothing more once it is given up.
        let (asks, mut asking) = tokio::sync::oneshot::channel::<()>();
        let oldest = tokio::spawn(async move {
            let _asks = asks;
            std::future::pending().await
        });
        stream.keep(Screening::Underway(Reading::of(oldest, DetectorResults::default(), Vec::new(), true))).await;
        for _ in 1..MOST_UNDERWAY {
            stream.keep(endless()).await;
        }
        assert!(asking.try_recv().is_err_and(|e| e == tokio::sync::oneshot::error::TryRecvError::Empty));
        assert_eq!(start.elapsed(), std::time::Duration::ZERO, "nobody waits while there is room");
        stream.keep(endless()).await;
        let waited = start.elapsed();
        assert!(waited >= WAIT_FOR_THE_OLDEST && waited < 2 * WAIT_FOR_THE_OLDEST, "{waited:?}");
        assert_eq!(stream.underway.len(), MOST_UNDERWAY, "only the oldest was given up");
        let stopped = tokio::time::timeout(WAIT_FOR_THE_OLDEST, asking).await;
        assert!(stopped.is_ok_and(|asked| asked.is_err()), "and it was stopped");
        let due = CancellationToken::new();
        due.cancel();
        let late = AuditBadge::GuardrailError { reason: "timeout".into(), withheld: false };
        assert_eq!(stream.said_by(&due).await.badges, [late], "and the row says it was not read");
    }

    /// A server's answer and a page the gateway's own server fetched have a
    /// check each: one says nothing of the other.
    #[test]
    fn what_is_screened_is_the_profiles_choice() {
        use CheckMode::{Enforce, Observe};
        use GuardrailFailMode::{Closed, Open};
        let guard = |s: &GuardrailSettings, scope, built_in| Guard::of(s, someone(), scope, built_in);
        let on = |s: &GuardrailSettings, scope, built_in| guard(s, scope, built_in).is_some();
        let pages = only(&[(Checkpoint::WebPages, Enforce, Closed)]);
        assert!(!on(&pages, McpScope::ToolCall, false), "a server's results are not read for it");
        assert!(on(&pages, McpScope::ToolCall, true));
        assert!(on(&withholding(), McpScope::ToolCall, false));
        assert!(!on(&withholding(), McpScope::ToolCall, true));
        assert!(on(&withholding(), McpScope::PromptGet, false));
        assert!(!on(&withholding(), McpScope::ToolList, false), "a list is not a result");
        assert!(!on(&only(&[]), McpScope::ToolCall, true) && !on(&only(&[]), McpScope::ToolCall, false));

        let apart = only(&[(Checkpoint::McpResults, Observe, Closed), (Checkpoint::WebPages, Enforce, Open)]);
        let does = |built_in| guard(&apart, McpScope::ToolCall, built_in).map(|g| {
            let all = [g.enforced, g.observed].concat();
            let [check] = &all[..] else { panic!("one check") };
            (check.enforces(), check.on_error())
        });
        assert_eq!(does(false), Some((false, Closed)));
        assert_eq!(does(true), Some((true, Open)));
    }
}
