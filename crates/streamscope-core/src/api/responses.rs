//! OpenAI Responses API wire types (`/v1/responses`).
//!
//! Newer OpenAI format where `instructions` replaces the system message and
//! `input` is a flexible multi-format field (string, array, or message list).
//! Supports server-side conversation state via `previous_response_id`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::domain::{ResponseInput, Tool};

/// OpenAI Responses API request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponsesRequest {
    pub model: String,
    pub input: ResponseInput,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_response_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<Tool>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    /// Context overflow control: "auto" | "disabled".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncation: Option<Value>,
    /// Reasoning configuration: { effort: "low"|"medium"|"high", summary: ... }.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<Value>,
    /// Tool choice: "auto" | "required" | "none" | { type, name } | an
    /// allowlist or hosted-tool choice (see `api::tool_choice`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<Value>,
    /// Whether the model may run tool calls in parallel (`bool | null`,
    /// default `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallel_tool_calls: Option<bool>,
    /// Whether responses are stored server-side by the provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<bool>,
    /// Arbitrary key-value metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    /// Forward-compat: capture unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
    /// The client's `namespace` tools, read flat at ingress
    /// ([`crate::api::namespaces::flatten`]): `tools` and the history hold
    /// their members as plain tools, and every body sent upstream nests them
    /// again ([`crate::api::ApiRequest::serialize`]). Never on the wire.
    #[serde(skip)]
    pub namespaced: crate::api::namespaces::NamespacedTools,
}

/// A Responses message part's text: an `output_text`'s `text`, a `refusal`
/// part's `refusal` — each the spec's member for it. The one reading every
/// reader of a part (the record, the translators, the pass-through) shares.
pub fn part_text(part: &Value) -> Option<&str> {
    let key = if part.get("type").and_then(Value::as_str) == Some("refusal") { "refusal" } else { "text" };
    part.get(key).and_then(Value::as_str)
}

/// The refusal a Responses answer's `refusal` part holds
/// (`ResponseOutputRefusal { refusal, type }`), when it is a non-empty string
/// — the reader of a part as the answer's refusal ([`part_text`] reads any
/// part's text, a refusal's included, where the two are one text).
pub fn refusal_part_text(part: &Value) -> Option<&str> {
    (part.get("type").and_then(Value::as_str) == Some("refusal"))
        .then(|| part_text(part))
        .flatten()
        .filter(|r| !r.is_empty())
}impl ResponsesRequest {
    /// The refusal of a request asking for what the gateway does not carry: a
    /// remote MCP server the provider would connect to itself (an `mcp` tool).
    /// Its tools run on the provider, outside the gateway's MCP grants, egress
    /// allowlist and tool policy — as on Anthropic Messages
    /// ([`crate::api::messages::MessagesRequest::unsupported`]).
    pub fn unsupported(&self) -> Option<crate::error::AppError> {
        let listed = self.tools.iter().flatten().any(|t| t.r#type == "mcp");
        let is_remote = |tool: &Value| tool.get("type").and_then(Value::as_str) == Some("mcp");
        let in_input = self.input_tool_lists().into_iter().flatten().any(is_remote)
            || self.tool_updates().into_iter().flatten().any(|entry| updated_tools(entry).into_iter().any(|(_, tool)| is_remote(tool)));
        (listed || in_input).then_some(crate::error::AppError::UnsupportedFeature {
            feature: "A remote MCP server the provider connects to (a tool of type `mcp`)",
            remedy: "connect the MCP server through the gateway's MCP endpoint, or call its tools from the client",
        })
    }

    /// The tools the input itself offers, which `tools` does not list: an
    /// `additional_tools` item adds tools from its place on, and a
    /// `tool_search_output` item brings the ones a search found. Read whichever
    /// way the input parsed.
    fn input_tool_lists(&self) -> Vec<&Vec<Value>> {
        match &self.input {
            ResponseInput::Text(_) => Vec::new(),
            ResponseInput::Messages(items) => items
                .iter()
                .filter(|i| offers_tools(i.extra.get("type")))
                .filter_map(|i| i.extra.get("tools")?.as_array())
                .collect(),
            ResponseInput::Raw(items) => {
                items.iter().filter(|i| offers_tools(i.get("type"))).filter_map(|i| i.get("tools")?.as_array()).collect()
            }
        }
    }

    fn input_tool_lists_mut(&mut self) -> Vec<&mut Vec<Value>> {
        match &mut self.input {
            ResponseInput::Text(_) => Vec::new(),
            ResponseInput::Messages(items) => items
                .iter_mut()
                .filter(|i| offers_tools(i.extra.get("type")))
                .filter_map(|i| i.extra.get_mut("tools")?.as_array_mut())
                .collect(),
            ResponseInput::Raw(items) => items
                .iter_mut()
                .filter(|i| offers_tools(i.get("type")))
                .filter_map(|i| i.get_mut("tools")?.as_array_mut())
                .collect(),
        }
    }

    /// The entries a `configuration_update` item makes available from its place
    /// on: those it adds, or puts in place of all (the spec's `ToolUpdate`,
    /// fetched 2026-12-23). What it removes offers nothing.
    fn tool_updates(&self) -> Vec<&Vec<Value>> {
        let updates: Vec<&Value> = match &self.input {
            ResponseInput::Text(_) => Vec::new(),
            ResponseInput::Messages(items) => {
                items.iter().filter(|i| updates_tools(i.extra.get("type"))).filter_map(|i| i.extra.get("tools")).collect()
            }
            ResponseInput::Raw(items) => {
                items.iter().filter(|i| updates_tools(i.get("type"))).filter_map(|i| i.get("tools")).collect()
            }
        };
        updates.into_iter().flat_map(|u| ["add", "replace"].map(|change| u.get(change))).flatten().filter_map(Value::as_array).collect()
    }

    /// [`Self::tool_updates`], to write to.
    fn tool_updates_mut(&mut self) -> Vec<&mut Vec<Value>> {
        let updates: Vec<&mut Value> = match &mut self.input {
            ResponseInput::Text(_) => Vec::new(),
            ResponseInput::Messages(items) => items
                .iter_mut()
                .filter(|i| updates_tools(i.extra.get("type")))
                .filter_map(|i| i.extra.get_mut("tools"))
                .collect(),
            ResponseInput::Raw(items) => {
                items.iter_mut().filter(|i| updates_tools(i.get("type"))).filter_map(|i| i.get_mut("tools")).collect()
            }
        };
        updates
            .into_iter()
            .filter_map(Value::as_object_mut)
            .flat_map(|changes| changes.iter_mut())
            .filter(|(change, _)| matches!(change.as_str(), "add" | "replace"))
            .filter_map(|(_, entries)| entries.as_array_mut())
            .collect()
    }

    /// Each function or custom tool the input defines, makes available again or
    /// removes by its own name (the spec's `ToolUpdate` and `ToolReference`,
    /// fetched 2026-12-29). Not a namespace's member: its name is its group's.
    pub(crate) fn input_tools_by_name_mut(&mut self) -> Vec<&mut Map<String, Value>> {
        let named = |i: &Option<&Value>| offers_tools(*i) || updates_tools(*i);
        let held: Vec<&mut Value> = match &mut self.input {
            ResponseInput::Text(_) => Vec::new(),
            ResponseInput::Messages(items) => {
                items.iter_mut().filter(|i| named(&i.extra.get("type"))).filter_map(|i| i.extra.get_mut("tools")).collect()
            }
            ResponseInput::Raw(items) => {
                items.iter_mut().filter(|i| named(&i.get("type"))).filter_map(|i| i.get_mut("tools")).collect()
            }
        };
        let entries = held.into_iter().flat_map(|tools| match tools {
            Value::Array(list) => list.iter_mut().collect::<Vec<_>>(),
            Value::Object(changes) => changes.values_mut().filter_map(Value::as_array_mut).flatten().collect(),
            _ => Vec::new(),
        });
        let is_own = |tool: &Map<String, Value>| {
            matches!(tool.get("type").and_then(Value::as_str), Some("function" | "custom"))
                && tool.get("namespace").and_then(Value::as_str).is_none_or(str::is_empty)
        };
        entries.flat_map(updated_tools_mut).filter_map(|(_, tool)| tool.as_object_mut()).filter(|tool| is_own(tool)).collect()
    }

    /// What the input's items say of tools, in order: those they offer, and
    /// those a remote server listed on an earlier turn, which are not offers.
    /// Never for a rule about what the request offers.
    pub(crate) fn described_input_tools_mut(&mut self) -> Vec<InputTools<'_>> {
        match &mut self.input {
            ResponseInput::Text(_) => Vec::new(),
            ResponseInput::Messages(items) => items
                .iter_mut()
                .filter_map(|i| InputTools::of(DescribingItem::of(i.extra.get("type"))?, i.extra.iter_mut()))
                .collect(),
            ResponseInput::Raw(items) => items
                .iter_mut()
                .filter_map(|i| {
                    let item = i.as_object_mut()?;
                    InputTools::of(DescribingItem::of(item.get("type"))?, item.iter_mut())
                })
                .collect(),
        }
    }

    /// Whether the request offers no tool at all, in `tools` or in its input.
    pub(crate) fn offers_no_tool(&self) -> bool {
        self.tools.as_ref().is_none_or(Vec::is_empty)
            && self.input_tool_lists().iter().all(|l| l.is_empty())
            && self.tool_updates().iter().all(|l| l.is_empty())
    }

    /// Each group a `configuration_update` makes available by its name alone, with
    /// the flat names of the members the request says it has: those it defines,
    /// wherever, and those its history called. The provider may know others, from
    /// an earlier response.
    fn groups_by_reference(&self) -> HashMap<String, BTreeSet<String>> {
        let updated: Vec<(&str, &Value)> = self.tool_updates().into_iter().flatten().flat_map(updated_tools).collect();
        let named = updated.iter().filter_map(|(slot, tool)| group_by_reference(slot, tool));
        let mut groups: HashMap<String, BTreeSet<String>> =
            named.map(|group| (group.to_string(), self.namespaced.of_group(group).map(str::to_string).collect())).collect();
        if groups.is_empty() {
            return groups;
        }
        for tool in self.input_tool_lists().into_iter().flatten().chain(updated.iter().map(|(_, tool)| *tool)) {
            let Some(group) = tool.get("name").and_then(Value::as_str).filter(|_| is_group(tool)) else { continue };
            let Some(members) = groups.get_mut(group) else { continue };
            let its = tool.get("tools").and_then(Value::as_array).into_iter().flatten();
            members.extend(its.filter_map(|m| Some(crate::api::namespaces::flat_name(group, m.get("name")?.as_str()?))));
        }
        groups
    }

    /// Keep of the input's tools those `keeps` answers for, asked by name and
    /// provider-run type as for `tools`.
    pub(crate) fn retain_input_tools(&mut self, keeps: &mut impl FnMut(&str, Option<&str>) -> bool) {
        let groups = self.groups_by_reference();
        for list in self.input_tool_lists_mut() {
            retain_tools(list, None, keeps);
        }
        for list in self.tool_updates_mut() {
            list.retain_mut(|entry| {
                // Every tool it names is asked for, and one that goes takes it along.
                let tools = updated_tools_mut(entry);
                let named = tools.len();
                tools.into_iter().map(|(slot, tool)| keeps_updated(slot, tool, &groups, keeps)).filter(|stays| *stays).count() == named
            });
        }
    }
}

/// The input items that describe tools (the spec's `AdditionalTools`,
/// `ToolSearchOutput`, `ConfigurationUpdate` and `McpListTools`, fetched
/// 2026-12-23).
#[derive(Clone, Copy)]
enum DescribingItem {
    /// `tools` is a list of tools.
    Offer,
    /// `tools` holds the tools it adds, or puts in place of all, each under
    /// `definition`; an entry that is a `reference` describes nothing.
    Update,
    /// `tools` is what a remote server listed, `error` why it could not.
    Listing,
}

impl DescribingItem {
    fn of(kind: Option<&Value>) -> Option<Self> {
        match kind?.as_str()? {
            "configuration_update" => Some(Self::Update),
            "mcp_list_tools" => Some(Self::Listing),
            _ => offers_tools(kind).then_some(Self::Offer),
        }
    }
}

/// What one input item says of tools.
pub(crate) enum InputTools<'a> {
    /// Tools as `tools` declares them, a `namespace` still a group.
    Offered(Vec<&'a mut Value>),
    /// What a remote server listed (`name`, `description`, `input_schema`,
    /// `annotations`), or the error it gave.
    Listed { server: String, tools: Vec<&'a mut Value>, error: Option<&'a mut Value> },
}

impl<'a> InputTools<'a> {
    fn of(item: DescribingItem, members: impl Iterator<Item = (&'a String, &'a mut Value)>) -> Option<Self> {
        let (mut tools, mut error, mut server) = (None, None, String::new());
        for (key, value) in members {
            match key.as_str() {
                "tools" => tools = Some(value),
                "error" => error = Some(value),
                "server_label" => server = value.as_str().unwrap_or_default().to_string(),
                _ => {}
            }
        }
        let list = |tools: Option<&'a mut Value>| tools.and_then(Value::as_array_mut).into_iter().flatten();
        match item {
            DescribingItem::Offer => Some(Self::Offered(list(tools).collect())),
            DescribingItem::Update => {
                let changes = tools?.as_object_mut()?.iter_mut().filter(|(change, _)| matches!(change.as_str(), "add" | "replace"));
                let entries = changes.flat_map(|(_, entries)| list(Some(entries)));
                Some(Self::Offered(entries.flat_map(updated_tools_mut).map(|(_, tool)| tool).collect()))
            }
            DescribingItem::Listing => Some(Self::Listed { server, tools: list(tools).collect(), error }),
        }
    }
}

fn offers_tools(kind: Option<&Value>) -> bool {
    matches!(kind.and_then(Value::as_str), Some("additional_tools" | "tool_search_output"))
}

fn updates_tools(kind: Option<&Value>) -> bool {
    kind.and_then(Value::as_str) == Some("configuration_update")
}

/// The members of a `configuration_update` entry that hold its tool: the spec
/// wants one of them. An entry with both is judged by both, a null is not there,
/// and an entry with none is read as the tool itself.
const DEFINITION: &str = "definition";
const REFERENCE: &str = "reference";
const ENTRY_TOOLS: [&str; 2] = [DEFINITION, REFERENCE];

/// The tool an entry of a `configuration_update` defines, or the reference by
/// which it makes one available again, each with the member that holds it.
fn updated_tools(entry: &Value) -> Vec<(&str, &Value)> {
    let held: Vec<_> = ENTRY_TOOLS.iter().filter_map(|m| Some((*m, entry.get(m)?))).filter(|(_, t)| t.is_object()).collect();
    if held.is_empty() { vec![(DEFINITION, entry)] } else { held }
}

fn updated_tools_mut(entry: &mut Value) -> Vec<(&str, &mut Value)> {
    if !ENTRY_TOOLS.iter().any(|m| entry.get(m).is_some_and(Value::is_object)) {
        return vec![(DEFINITION, entry)];
    }
    let members = entry.as_object_mut().into_iter().flatten();
    members.map(|(m, t)| (m.as_str(), t)).filter(|(m, t)| ENTRY_TOOLS.contains(m) && t.is_object()).collect()
}

/// Whether a tool a `configuration_update` makes available stays.
fn keeps_updated(
    slot: &str,
    tool: &mut Value,
    groups: &HashMap<String, BTreeSet<String>>,
    keeps: &mut impl FnMut(&str, Option<&str>) -> bool,
) -> bool {
    if let Some(name) = group_by_reference(slot, tool) {
        let Some(members) = groups.get(name).filter(|members| !members.is_empty()) else {
            // The request says nothing of its members: a rule on all of it is
            // still seen.
            return keeps(&crate::api::namespaces::flat_name(name, ""), None);
        };
        // A name takes no member out, and what the provider resolves it to is not
        // the gateway's to know: the group stays only when all of it does. Every
        // member is asked for, so each one that goes is listed.
        return members.iter().filter(|member| keeps(member, None)).count() == members.len();
    }
    // A reference names its group beside itself; a definition is one.
    let group = tool.get("namespace").and_then(Value::as_str).filter(|ns| !ns.is_empty()).map(str::to_string);
    let mut one = vec![tool.take()];
    retain_tools(&mut one, group.as_deref(), keeps);
    let left = one.pop();
    left.map(|left| *tool = left).is_some()
}

fn is_group(tool: &Value) -> bool {
    tool.get("type").and_then(Value::as_str) == Some("namespace")
}

/// The group an entry names whole: a `namespace` in a reference, whatever stands
/// beside its name, or one that defines no member.
fn group_by_reference<'a>(slot: &str, tool: &'a Value) -> Option<&'a str> {
    let has_members = tool.get("tools").and_then(Value::as_array).is_some_and(|m| !m.is_empty());
    let by_name = is_group(tool) && (slot == REFERENCE || !has_members);
    by_name.then(|| tool.get("name").and_then(Value::as_str)).flatten()
}

/// A `namespace` entry groups tools: each member is asked for under the name it
/// has in `tools` ([`crate::api::namespaces`]), and a group left with none goes.
fn retain_tools(list: &mut Vec<Value>, group: Option<&str>, keeps: &mut impl FnMut(&str, Option<&str>) -> bool) {
    list.retain_mut(|entry| {
        if is_group(entry) {
            let name = entry.get("name").and_then(Value::as_str).unwrap_or_default().to_string();
            let Some(members) = entry.get_mut("tools").and_then(Value::as_array_mut).filter(|m| !m.is_empty()) else {
                return true;
            };
            retain_tools(members, Some(&name), keeps);
            return !members.is_empty();
        }
        let Ok(tool) = serde_json::from_value::<Tool>(entry.clone()) else {
            return true;
        };
        match group {
            Some(group) => keeps(&crate::api::namespaces::flat_name(group, tool.label()), tool.server_type()),
            None => keeps(tool.label(), tool.server_type()),
        }
    });
}

#[cfg(test)]
mod tests {
    /// A remote MCP server runs its tools at the provider, past the gateway's
    /// grants and rules; every other hosted tool is the rules' to judge.
    #[test]
    fn a_remote_mcp_server_is_refused_and_other_hosted_tools_are_not() {
        let request = |tool: serde_json::Value| -> super::ResponsesRequest {
            serde_json::from_value(serde_json::json!({"model": "m", "input": "hi", "tools": [tool]})).unwrap()
        };
        let refused = request(serde_json::json!({"type": "mcp", "server_label": "x", "server_url": "https://x.example/mcp"}));
        assert!(refused.unsupported().unwrap().client_error().message.contains("`mcp`"));
        let in_input: super::ResponsesRequest = serde_json::from_value(serde_json::json!({"model": "m", "input": [
            {"type": "additional_tools", "role": "developer", "tools": [{"type": "mcp", "server_label": "x"}]},
            {"role": "user", "content": "hi"},
        ]}))
        .unwrap();
        assert!(in_input.unsupported().is_some());
        // Added, or put in place of all, in the middle of a conversation.
        for (change, entry, refused) in [
            ("add", serde_json::json!({"definition": {"type": "mcp", "server_label": "x", "server_url": "https://x.example/mcp"}}), true),
            ("replace", serde_json::json!({"definition": {"type": "mcp", "server_label": "x", "server_url": "https://x.example/mcp"}}), true),
            ("add", serde_json::json!({"reference": {"type": "mcp", "server_label": "x"}}), true),
            ("add", serde_json::json!({"definition": null, "reference": {"type": "mcp", "server_label": "x"}}), true),
            ("add", serde_json::json!({"definition": {"type": "web_search"}, "reference": {"type": "mcp", "server_label": "x"}}), true),
            ("add", serde_json::json!({"type": "mcp", "server_label": "x"}), true),
            ("add", serde_json::json!({"definition": null, "reference": {"type": "web_search"}}), false),
            ("add", serde_json::json!({"definition": {"type": "web_search"}}), false),
        ] {
            let update: super::ResponsesRequest = serde_json::from_value(serde_json::json!({"model": "m", "input": [
                {"role": "user", "content": "hi"},
                {"type": "configuration_update", "tools": {change: [entry]}},
            ]}))
            .unwrap();
            assert_eq!(update.unsupported().is_some(), refused, "{change}");
        }
        for tool in [
            serde_json::json!({"type": "web_search"}),
            serde_json::json!({"type": "function", "name": "mcp", "parameters": {}}),
        ] {
            assert!(request(tool).unsupported().is_none());
        }
    }
}
