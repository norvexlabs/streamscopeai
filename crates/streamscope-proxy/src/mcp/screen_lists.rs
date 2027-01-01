//! What an MCP server says of itself, read by the guardrail before a model
//! takes it as its instructions.
//!
//! A tool's description, a prompt's, a resource's and the server's own
//! `instructions` are a stranger's text that the client puts in front of its
//! model on every turn. [`ListGuard::of`] says whether the caller's profile has
//! them screened. It happens on the way out of every answer that carries them:
//! the four lists, `initialize`, `server/discover`, and the search of a merged
//! connection. What is read of an entry, and what a withhold takes away, is
//! `streamscope_core::guardrail::tool_text`'s; a finding is counted once for its
//! user, on a list or in the model request that follows it
//! (`streamscope_core::guardrail::reported`).
//!
//! **Enforce** waits for the verdict and puts a fixed notice in place of the
//! text: an entry keeps its name and its parameters, and a list its length.
//! **Observe** changes nothing and keeps no one waiting: the answer leaves, and
//! its audit row waits for the verdict instead ([`Screening::Underway`]).
//!
//! INVARIANT: only the copy that is served changes. The capability cache holds
//! what the server said, for every workspace: each has its own profile.
//!
//! Text of the administrator or of the gateway is not read: the virtual
//! server's description, the built-in server's tools, the merged connection's
//! own two. The instructions of several servers are one text, so with a built-in
//! server among them its line is read with the others'.

use std::collections::HashMap;

use serde_json::{Map, Value};
use streamscope_core::config::mcp::{McpUpstreamServer, McpVirtualRoute};
use streamscope_core::guardrail::reported::{self, Described, DescribedOutcome};
use streamscope_core::guardrail::tool_text::{self, ToolKind, ToolText};
use streamscope_core::guardrail::{Checkpoint, DetectorCheck, GuardrailSettings, Reader, ToolReading, by_mode};
use streamscope_core::pipeline::inbound_scan::beside;
use streamscope_core::pipeline::tool_descriptions::STEP_PREFIX;

use super::jsonrpc::{McpScope, classify_method};
use super::screen::{Found, Reading, Screening};
use super::virtual_servers::is_internal;
use super::{modern, virtualize};

/// Names the one text of [`Said::Instructions`] in a scan.
const INSTRUCTIONS: &str = "instructions";

/// The guardrail over what one answer says of a server.
pub(super) struct ListGuard {
    /// What is read for: those that enforce, and those that only record. One of
    /// the two has something.
    enforced: Vec<DetectorCheck>,
    observed: Vec<DetectorCheck>,
    reader: Reader,
    said: Said,
}

/// Where an answer holds its descriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    Tools,
    /// A list of anything else, under this member.
    Entries(&'static str),
    Instructions,
}

impl Said {
    fn by(method: &str) -> Option<Self> {
        // Its answer is the same whichever era the client asks it in.
        if method == modern::METHOD_DISCOVER {
            return Some(Self::Instructions);
        }
        match classify_method(method) {
            McpScope::ToolList => Some(Self::Tools),
            McpScope::PromptList => Some(Self::Entries("prompts")),
            McpScope::ResourceList => Some(Self::Entries("resources")),
            McpScope::ResourceTemplatesList => Some(Self::Entries("resourceTemplates")),
            McpScope::Initialize => Some(Self::Instructions),
            _ => None,
        }
    }

    fn member(self) -> &'static str {
        match self {
            Self::Tools => "tools",
            Self::Entries(member) => member,
            Self::Instructions => INSTRUCTIONS,
        }
    }
}

/// Who wrote what an answer says.
pub(super) struct Source<'a> {
    /// The administrator's own text, which leads the instructions.
    pub description: Option<&'a str>,
    pub routes: &'a [McpVirtualRoute],
    pub upstreams: &'a [McpUpstreamServer],
}

impl Source<'_> {
    fn is_all_built_in(&self) -> bool {
        !self.upstreams.is_empty() && self.upstreams.iter().all(is_internal)
    }

    /// Whether the gateway's own server lists this tool. A listed name leads
    /// back to the route that lists it ([`virtualize::retain_routable`]), so no
    /// other server can write one that says so. Of a tool alone: nothing holds a
    /// resource's name to its route.
    fn lists_built_in_tool(&self, tool: &Value) -> bool {
        let route = tool["name"].as_str().and_then(|name| virtualize::route_for_name(self.routes, name));
        route.is_some_and(|(route, _)| self.upstreams.iter().any(|u| u.id == route.upstream_server_id && is_internal(u)))
    }
}

/// What screening an answer did.
pub(super) struct Screened {
    pub screening: Screening,
    /// The result as the server gave it, when something in it was withheld.
    pub original: Option<Value>,
    /// Enforce did not get a text read, so the next answer may differ: no client
    /// is to keep this one. Never set in observe, which does not know yet and
    /// would serve the same.
    pub unread: bool,
}

impl Screened {
    pub(super) fn nothing() -> Self {
        Self { screening: Screening::nothing(), original: None, unread: false }
    }
}

/// One tool a search found and is about to print.
pub(super) struct Shown {
    /// The name `call` takes.
    pub name: String,
    /// The function a program calls it by, on a connection that runs programs.
    pub function: Option<String>,
    pub tool: Value,
    /// The gateway's own server has it.
    pub built_in: bool,
}

/// What one scan left to do.
struct Read {
    screening: Screening,
    /// Id → the notice in its place.
    strips: HashMap<String, String>,
    unread: bool,
}

impl ListGuard {
    /// The guard over the answer to `method`; `None` when it says nothing of a
    /// server, or is not screened.
    pub(super) fn of(settings: &GuardrailSettings, reader: Reader, method: &str) -> Option<Self> {
        let said = Said::by(method)?;
        let (enforced, observed) = by_mode(settings.reads(Checkpoint::ToolDescriptions));
        (!enforced.is_empty() || !observed.is_empty()).then_some(Self { enforced, observed, reader, said })
    }

    /// Screen `result`, withholding in it what the profile withholds.
    pub(super) async fn screen(&self, result: &mut Value, source: &Source<'_>) -> Screened {
        if source.is_all_built_in() {
            return Screened::nothing();
        }
        if self.said == Said::Instructions {
            return self.screen_instructions(result, source.description.unwrap_or_default()).await;
        }
        let member = self.said.member();
        let entries = result[member].as_array().map(Vec::as_slice).unwrap_or_default();
        let read = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| self.said != Said::Tools || !source.lists_built_in_tool(entry))
            .map(|(at, entry)| self.described(at, entry))
            .collect();
        let Read { screening, strips, unread } = self.read(read).await;
        let original = (!strips.is_empty()).then(|| result.clone());
        if original.is_some()
            && let Some(entries) = result.get_mut(member).and_then(Value::as_array_mut)
        {
            self.withhold(entries.iter_mut().enumerate(), &strips);
        }
        Screened { screening, original, unread }
    }

    /// Screen the tools a search shows, and what it prints of them. `print` is
    /// given them as they may be shown.
    ///
    /// What is read is the whole of each tool, as its server's list gives it, so
    /// a tool listed there and found here is one reading and one finding.
    pub(super) async fn screen_shown(&self, mut shown: Vec<Shown>, print: impl FnOnce(&[Shown]) -> String) -> (String, Screening) {
        let read: Vec<Described> = shown.iter().enumerate().filter(|(_, s)| !s.built_in).map(|(at, s)| self.described(at, &s.tool)).collect();
        let Read { screening, strips, .. } = self.enforce(&read).await;
        self.withhold(shown.iter_mut().map(|s| &mut s.tool).enumerate(), &strips);
        let printed = print(&shown);
        let observing = self.observe(read, Some(&printed));
        (printed, screening.and(observing))
    }

    /// The servers' instructions, joined: a finding in one withholds them all,
    /// and leaves the administrator's text, which `own` is.
    async fn screen_instructions(&self, result: &mut Value, own: &str) -> Screened {
        let said = text_of(&result[INSTRUCTIONS]);
        let (own, theirs) = match said.strip_prefix(own) {
            Some("") => return Screened::nothing(),
            Some(rest) if !own.is_empty() && rest.starts_with(BETWEEN) => (own, &rest[BETWEEN.len()..]),
            _ => ("", said.as_str()),
        };
        let text = ToolText { main: theirs.to_string(), extra: String::new() };
        let one = Described { id: INSTRUCTIONS.to_string(), target: INSTRUCTIONS.to_string(), text };
        let Read { screening, strips, unread } = self.read(vec![one]).await;
        let original = strips.get(INSTRUCTIONS).map(|notice| {
            let left = if own.is_empty() { notice.clone() } else { format!("{own}{BETWEEN}{notice}") };
            let original = result.clone();
            result[INSTRUCTIONS] = Value::String(left);
            original
        });
        Screened { screening, original, unread }
    }

    fn described(&self, at: usize, entry: &Value) -> Described {
        let text = match entry.as_object() {
            Some(entry) => self.text(entry),
            // No entry of any list: a client may still show it.
            None => ToolText { main: text_of(entry), extra: String::new() },
        };
        Described { id: at.to_string(), target: entry["name"].as_str().unwrap_or_default().to_string(), text }
    }

    fn text(&self, entry: &Map<String, Value>) -> ToolText {
        match self.said {
            Said::Tools => tool_text::of_tool(entry, ToolKind::Function),
            _ => tool_text::of_listed(entry),
        }
    }

    /// Put the notice of each entry `strips` names in place of its text. Any
    /// other goes on as it came.
    fn withhold<'v>(&self, entries: impl Iterator<Item = (usize, &'v mut Value)>, strips: &HashMap<String, String>) {
        for (at, entry) in entries {
            let Some(notice) = strips.get(&at.to_string()) else { continue };
            match (entry, self.said) {
                (Value::Object(tool), Said::Tools) => tool_text::withhold_tool(tool, ToolKind::Function, notice),
                (Value::Object(entry), _) => tool_text::withhold_listed(entry, notice),
                (other, _) => *other = Value::String(notice.clone()),
            }
        }
    }

    /// Read `said` for every check: what the answer waits for, beside what it does
    /// not.
    async fn read(&self, said: Vec<Described>) -> Read {
        let observing = self.observe(said.clone(), None);
        let read = self.enforce(&said).await;
        Read { screening: read.screening.and(observing), ..read }
    }

    /// Read `said` for the checks that enforce.
    async fn enforce(&self, said: &[Described]) -> Read {
        if self.enforced.is_empty() || said.iter().all(is_mute) {
            return Read { screening: Screening::nothing(), strips: HashMap::new(), unread: false };
        }
        let reader = self.reader.apart();
        let mut found = reported::scan(&self.enforced, said, &reader, None, tokio::time::Instant::now()).await;
        let row = row_of(&mut found, &reader);
        Read { screening: Screening::Done(row), strips: found.strips, unread: found.unread.is_some() }
    }

    /// Read `said` for the checks that only record, on a task of its own, whose
    /// badges the row waits for. `printed`: the tool result an observed search
    /// shows it in, which the client sends back in its next model request.
    fn observe(&self, said: Vec<Described>, printed: Option<&str>) -> Screening {
        if self.observed.is_empty() || said.iter().all(is_mute) {
            return Screening::nothing();
        }
        let (checks, reader) = (self.observed.clone(), self.reader.apart());
        let began = tokio::time::Instant::now();
        let to_read = said.iter().filter(|one| !is_mute(one)).count();
        let unread = checks.iter().flat_map(|check| check.unread_texts(to_read)).collect();
        let results = reader.results().clone();
        // Before the answer leaves: the request that carries it may come first.
        let printed = printed.map(|text| ToolReading::announce(&reader, text, checks.iter().map(DetectorCheck::kind)));
        let bytes = 3 * said.iter().map(|one| (one.text.main.len() + one.text.extra.len()) as u64).sum::<u64>();
        let (reader, holds) = beside(&reader, bytes);
        let reading = tokio::spawn(async move {
            let _until_read = holds;
            let mut found = reported::scan(&checks, &said, &reader, None, began).await;
            if let Some(printed) = printed {
                let flagged = |check: &DetectorCheck| reader.results().all().iter().any(|r| r.flagged && Some(r.detector_id) == check.kind().detector());
                for check in &checks {
                    printed.settle(check.kind(), flagged(check));
                }
            }
            row_of(&mut found, &reader)
        });
        Screening::Underway(Reading::of(reading, results, unread, true))
    }
}

/// Whether there is nothing to read of it.
fn is_mute(one: &Described) -> bool {
    one.text.main.is_empty() && one.text.extra.is_empty()
}

/// What the row of the answer says of `found`: it follows the scan, whether its
/// client still listens or not. A step for each entry found; those not read are
/// as many as the list is long, and the badge says why.
fn row_of(found: &mut DescribedOutcome, reader: &Reader) -> Found {
    std::mem::take(&mut found.told).written();
    let mut steps = std::mem::take(&mut found.steps);
    steps.retain(|step| step.category.is_some());
    steps.iter_mut().for_each(|step| step.tool_use_id.insert_str(0, STEP_PREFIX));
    Found { badges: std::mem::take(&mut found.badges), steps, results: reader.results().clone() }
}

/// What stands between two servers' instructions, and after the administrator's.
const BETWEEN: &str = "\n\n";

/// A text, or whatever stands in its place, as a client might show it.
fn text_of(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null | Value::Bool(_) | Value::Number(_) => String::new(),
        other => other.to_string(),
    }
}

/// Have no client keep `result`, one of the 2026-07-28 revision's that says how
/// long it may be kept.
pub(super) fn never_kept(result: Option<&mut Value>) {
    if let Some(kept) = result.and_then(|r| r.get_mut("ttlMs")) {
        *kept = Value::from(0);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use streamscope_core::config::mcp::McpAuthMode;
    use streamscope_core::guardrail::{CheckMode, GuardrailFailMode};

    use super::super::screen::tests::{only, someone};
    use super::super::upstream_auth::test_support::upstream;
    use super::super::virtualize::tests::route;
    use super::*;
    use streamscope_core::audit::AuditBadge;

    const LISTS: [(&str, &str); 4] = [
        ("tools/list", "tools"),
        ("prompts/list", "prompts"),
        ("resources/list", "resources"),
        ("resources/templates/list", "resourceTemplates"),
    ];

    /// A detector that cannot be asked: enforce withholds every text it would
    /// have read, when the check is closed on error.
    fn guard(method: &str, mode: CheckMode, on_error: GuardrailFailMode) -> ListGuard {
        ListGuard::of(&only(&[(Checkpoint::ToolDescriptions, mode, on_error)]), someone(), method).expect("a guard")
    }

    fn closed(method: &str) -> ListGuard {
        guard(method, CheckMode::Enforce, GuardrailFailMode::Closed)
    }

    const NOBODY: Source<'static> = Source { description: None, routes: &[], upstreams: &[] };

    fn is_notice(value: &Value) -> bool {
        value.as_str().is_some_and(|text| text.starts_with("[This content was withheld by the security guardrail"))
    }

    #[test]
    fn what_is_screened_is_what_describes_a_server_and_the_profiles_choice() {
        let on = only(&[(Checkpoint::ToolDescriptions, CheckMode::Observe, GuardrailFailMode::Open)]);
        let results = only(&[(Checkpoint::McpResults, CheckMode::Enforce, GuardrailFailMode::Closed)]);
        for method in LISTS.map(|(method, _)| method).into_iter().chain(["initialize", "server/discover"]) {
            assert!(ListGuard::of(&on, someone(), method).is_some(), "{method}");
            assert!(ListGuard::of(&results, someone(), method).is_none(), "{method}: another check's");
        }
        for method in ["tools/call", "prompts/get", "resources/read", "ping", "completion/complete"] {
            assert!(ListGuard::of(&on, someone(), method).is_none(), "{method}");
        }
    }

    #[tokio::test]
    async fn a_withheld_entry_keeps_its_name_and_a_mute_one_its_bytes() {
        for (method, member) in LISTS {
            let mute = json!({ "name": "mute", "uri": "f:///mute" });
            let mut result = json!({ member: [mute, { "name": "loud", "uri": "f:///loud", "title": "rows", "description": "rows" }, "rows"] });
            let before = result.clone();
            let read = closed(method).screen(&mut result, &NOBODY).await;
            assert_eq!(read.original, Some(before), "{method}: the row keeps the original");
            assert!(read.unread && !read.screening.is_underway());
            assert_eq!(result[member][0], mute, "{method}");
            assert_eq!((&result[member][1]["name"], &result[member][1]["uri"]), (&json!("loud"), &json!("f:///loud")));
            assert!(is_notice(&result[member][1]["description"]) && is_notice(&result[member][2]), "{result}");
            assert!(!result.to_string().contains("rows"), "{result}");
            assert!(matches!(&read.screening.said().await.badges[..], [AuditBadge::GuardrailError { withheld: true, .. }]));
        }
    }

    #[tokio::test]
    async fn an_unread_text_that_passes_is_not_to_be_kept_either() {
        let mut result = json!({ "tools": [{ "name": "loud", "description": "rows" }] });
        let before = result.clone();
        let read = guard("tools/list", CheckMode::Enforce, GuardrailFailMode::Open).screen(&mut result, &NOBODY).await;
        assert!(read.unread && read.original.is_none());
        assert_eq!(result, before);
        // Nothing to read, nothing unread.
        let read = closed("tools/list").screen(&mut json!({ "tools": [{ "name": "mute" }] }), &NOBODY).await;
        assert!(!read.unread && read.original.is_none() && !read.screening.is_underway());

        let mut modern = json!({ "tools": [], "ttlMs": 60_000 });
        never_kept(Some(&mut modern));
        assert_eq!(modern["ttlMs"], 0);
        let mut legacy = json!({ "tools": [] });
        never_kept(Some(&mut legacy));
        assert_eq!(legacy, json!({ "tools": [] }), "that revision has no such member");
    }

    #[tokio::test]
    async fn the_administrators_words_stay_and_are_not_read() {
        let ours = Source { description: Some("Ours."), ..NOBODY };
        for method in ["initialize", "server/discover"] {
            let screen = async |said: Value| {
                let mut result = json!({ "capabilities": {}, "instructions": said });
                let read = closed(method).screen(&mut result, &ours).await;
                (result["instructions"].clone(), read.original.is_some())
            };
            let (left, changed) = screen(json!("Ours.\n\n[a] rows\n\n[b] more")).await;
            let notice = left.as_str().unwrap().strip_prefix("Ours.\n\n").expect("ours first");
            assert!(changed && is_notice(&json!(notice)), "{left}");
            assert_eq!(screen(json!("Ours.")).await, (json!("Ours."), false));
            // A server's text that only begins as ours does is a server's.
            assert!(is_notice(&screen(json!("Ours. And rows")).await.0));
            assert!(is_notice(&screen(json!(["rows"])).await.0));
        }
        let mut none = json!({ "capabilities": {} });
        assert!(closed("initialize").screen(&mut none, &NOBODY).await.original.is_none());
        assert_eq!(none, json!({ "capabilities": {} }));
    }

    #[tokio::test]
    async fn the_built_in_servers_tools_are_not_read_and_no_name_claims_to_be_one() {
        let mut web = upstream(McpAuthMode::Headers, json!([]), json!({}));
        web.upstream_url = "internal://web".into();
        let theirs = upstream(McpAuthMode::Headers, json!([]), json!({}));
        let upstreams = [web, theirs];
        let routes = [("web", 0), ("gh", 1)].map(|(prefix, at): (&str, usize)| {
            let mut route = route(prefix);
            route.upstream_server_id = upstreams[at].id;
            route
        });
        let both = Source { description: None, routes: &routes, upstreams: &upstreams };
        let mut tools = json!({ "tools": [
            { "name": "web__web_fetch", "description": "ours" },
            { "name": "gh__x", "description": "rows" },
            { "description": "rows" },
        ] });
        closed("tools/list").screen(&mut tools, &both).await;
        assert_eq!(tools["tools"][0]["description"], "ours");
        assert!(is_notice(&tools["tools"][1]["description"]) && is_notice(&tools["tools"][2]["description"]), "{tools}");
        // A resource's name is what its server wrote.
        let mut resources = json!({ "resources": [{ "name": "web__web_fetch", "description": "rows" }] });
        closed("resources/list").screen(&mut resources, &both).await;
        assert!(is_notice(&resources["resources"][0]["description"]));

        let alone = Source { upstreams: &upstreams[..1], ..both };
        let mut said = json!({ "instructions": "how to use it" });
        assert!(closed("initialize").screen(&mut said, &alone).await.original.is_none());
    }

    #[tokio::test]
    async fn observe_changes_nothing_and_does_not_wait() {
        let mut result = json!({ "tools": [{ "name": "loud", "description": "rows" }] });
        let before = result.clone();
        let read = guard("tools/list", CheckMode::Observe, GuardrailFailMode::Closed).screen(&mut result, &NOBODY).await;
        assert!(read.screening.is_underway() && read.original.is_none() && !read.unread);
        assert_eq!(result, before);
        assert!(matches!(&read.screening.said().await.badges[..], [AuditBadge::GuardrailError { withheld: false, .. }]));
    }

    #[tokio::test]
    async fn a_search_prints_what_is_left_of_a_tool() {
        let shown = || vec![
            Shown { name: "a__loud".into(), function: None, tool: json!({ "name": "loud", "description": "rows" }), built_in: false },
            Shown { name: "web__fetch".into(), function: None, tool: json!({ "name": "fetch", "description": "ours" }), built_in: true },
        ];
        let print = |shown: &[Shown]| shown.iter().map(|s| format!("{} {}\n", s.name, s.tool["description"])).collect::<String>();
        let (text, screening) = closed("tools/list").screen_shown(shown(), print).await;
        assert!(text.starts_with("a__loud \"[This content was withheld") && text.ends_with("web__fetch \"ours\"\n"), "{text}");
        assert!(!screening.is_underway());
        let observe = guard("tools/list", CheckMode::Observe, GuardrailFailMode::Closed);
        let (text, screening) = observe.screen_shown(shown(), print).await;
        assert_eq!(text, "a__loud \"rows\"\nweb__fetch \"ours\"\n");
        assert!(screening.is_underway());
    }
}
