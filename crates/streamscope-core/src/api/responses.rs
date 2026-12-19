//! OpenAI Responses API wire types (`/v1/responses`).
//!
//! Newer OpenAI format where `instructions` replaces the system message and
//! `input` is a flexible multi-format field (string, array, or message list).
//! Supports server-side conversation state via `previous_response_id`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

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
        let in_input = self.input_tool_lists().into_iter().flatten().any(|t| t.get("type").and_then(Value::as_str) == Some("mcp"));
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

    /// Whether the request offers no tool at all, in `tools` or in its input.
    pub(crate) fn offers_no_tool(&self) -> bool {
        self.tools.as_ref().is_none_or(Vec::is_empty) && self.input_tool_lists().iter().all(|l| l.is_empty())
    }

    /// Keep of the input's tools those `keeps` answers for, asked by name and
    /// provider-run type as for `tools`.
    pub(crate) fn retain_input_tools(&mut self, keeps: &mut impl FnMut(&str, Option<&str>) -> bool) {
        for list in self.input_tool_lists_mut() {
            retain_tools(list, None, keeps);
        }
    }
}

fn offers_tools(kind: Option<&Value>) -> bool {
    matches!(kind.and_then(Value::as_str), Some("additional_tools" | "tool_search_output"))
}

/// A `namespace` entry groups tools: each member is asked for under the name it
/// has in `tools` ([`crate::api::namespaces`]), and a group left with none goes.
fn retain_tools(list: &mut Vec<Value>, group: Option<&str>, keeps: &mut impl FnMut(&str, Option<&str>) -> bool) {
    list.retain_mut(|entry| {
        if entry.get("type").and_then(Value::as_str) == Some("namespace") {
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
        for tool in [
            serde_json::json!({"type": "web_search"}),
            serde_json::json!({"type": "function", "name": "mcp", "parameters": {}}),
        ] {
            assert!(request(tool).unsupported().is_none());
        }
    }
}
