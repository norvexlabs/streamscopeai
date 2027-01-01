//! A client's replay of the server-tool calls the gateway ran for it.
//!
//! In visible substitution the client declared a server tool (Anthropic
//! `web_search_*` / `web_fetch_*`) and was handed the provider's blocks for a
//! call the gateway ran: `server_tool_use` + `web_search_tool_result` /
//! `web_fetch_tool_result`. The spec has it send them back on the next
//! request "exactly as you received them"
//! (<https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-search-tool>).
//! Forwarded as they are, they reach an upstream that never ran them — an
//! Anthropic upstream refuses them (its `encrypted_content` is missing or not
//! its own), any other drops them — so the upstream-bound copy is rewritten
//! before any request-phase rule reads it, by ONE rule:
//!
//! - a search result whose `encrypted_content` opens as the gateway's
//!   [`replay_seal`](crate::web::replay_seal) for this tenant, user, call id
//!   and tool name, while a binding of THIS request still runs that tool, is
//!   **restored**: the call and result the upstream model was sent, as a
//!   function `tool_use` in the assistant message and its `tool_result` in the
//!   user message after it — calls of one round in one pair of messages;
//! - every other pair of these two result types is **folded**: a user-role
//!   text naming what it is — run by the gateway (a seal that opened, its tool
//!   no longer bound) or as the client kept it (no seal opened: a fetch, whose
//!   shape has no opaque member, an error, an empty result, an edited block, a
//!   key rotated) — never a rebuilt tool result, never forwarded raw;
//! - a pair Anthropic itself issued (`srvtoolu_`) is left as sent unless a
//!   binding of this request replaced that server tool, which leaves the
//!   upstream no such tool to resume it with: then it folds too.
//!
//! What a fold carries from the client's copy is datamarked as untrusted web
//! content, as the loop's own fold of a web result is, and goes after the
//! user message's tool results, ahead of the user's own words.
//!
//! The spec defers a server tool called beside a client tool: the response
//! carries its `server_tool_use` with no result, and the API runs it when the
//! client sends back its results
//! (<https://platform.claude.com/docs/en/agents-and-tools/tool-use/server-tools>,
//! "Mixing client and server tools"). The gateway withholds such a call of its
//! own instead, so an unpaired web call of ours was never run: it folds as not
//! run. Beside a deferral of Anthropic's own still pending in the last
//! exchange — whose answer must hold nothing but `tool_result`s for Anthropic
//! to resume it — no fold writes text: what would fold there is removed with
//! no text (`dropped`), and the message holding the deferral is not split.
//!
//! Only these two result types are read, and unpaired calls of the web tools;
//! any other server tool's blocks are left as sent. The client's own record (the audit, the session view, the
//! response cache) keeps reading the request as received.

use crate::api::messages::{
    AnthropicContent, AnthropicMessage, CacheControl, ContentBlock, MessagesRequest, ToolResultContent,
};
use crate::config::TenantId;
use crate::ids::UserId;
use crate::proxy::content::{InjectionBlock, InterceptBinding};
use crate::web::replay_seal::{self, SealBinding, SealedCall};

use serde_json::Value;
use std::collections::BTreeMap;

/// The result block types this pass reads, each answering a `server_tool_use`.
const RESULT_TYPES: [&str; 2] = ["web_search_tool_result", "web_fetch_tool_result"];

/// What the pass did to one request's history.
#[derive(Debug, Default)]
pub struct ReplayOutcome {
    /// Call ids put back as the call and result the upstream was sent.
    pub restored: Vec<String>,
    /// Call ids folded into user-role text.
    pub folded: Vec<String>,
    /// Call ids removed with no text in their place: beside a deferral of
    /// Anthropic's own still pending in the last exchange, whose answer must
    /// carry nothing but `tool_result`s.
    pub dropped: Vec<String>,
}

impl ReplayOutcome {
    pub fn is_empty(&self) -> bool {
        self.restored.is_empty() && self.folded.is_empty() && self.dropped.is_empty()
    }

    /// One trace entry per call, naming what was done with it.
    pub fn injection_blocks(&self) -> Vec<InjectionBlock> {
        let block = |action: &str, id: &String| InjectionBlock {
            transform: "web_replay".to_string(),
            scope: "messages".to_string(),
            field: "content".to_string(),
            action: action.to_string(),
            content: id.clone(),
        };
        self.restored
            .iter()
            .map(|id| block("restore", id))
            .chain(self.folded.iter().map(|id| block("fold", id)))
            .chain(self.dropped.iter().map(|id| block("drop", id)))
            .collect()
    }
}

/// What becomes of one call and its result.
enum Fate {
    Restore(SealedCall),
    Fold(String),
}

fn block_type(v: &Value) -> Option<&str> {
    v.get("type").and_then(Value::as_str)
}

fn cache_control_of(v: &Value) -> Option<CacheControl> {
    v.get("cache_control").cloned().map(CacheControl)
}

/// Whether any message carries a block this pass reads — the cheap test that
/// lets almost every request through untouched.
fn carries_a_replay(req: &MessagesRequest) -> bool {
    req.messages.iter().any(|m| match &m.content {
        AnthropicContent::Blocks(blocks) => blocks.iter().any(|b| {
            matches!(b, ContentBlock::Unknown(v)
                if block_type(v).is_some_and(|t| t == "server_tool_use" || RESULT_TYPES.contains(&t)))
        }),
        AnthropicContent::Text(_) => false,
    })
}

/// The web tool names an unpaired call is read under: the spec's, and every
/// name a binding of this request runs.
fn is_web_call(name: &str, bindings: &[InterceptBinding]) -> bool {
    matches!(name, "web_search" | "web_fetch")
        || bindings.iter().any(|b| b.original_name == name || b.replaced_name == name)
}

/// Whether a binding of this request replaced the client's server tool of
/// this name (`web_search` / `web_fetch`, the names Anthropic gives its server
/// tools): the upstream then has no such tool, so an Anthropic-issued block of
/// it cannot be sent back to it. A server tool no binding replaced is still
/// Anthropic's, its blocks left as sent.
fn replaced_server_tool(name: &str, bindings: &[InterceptBinding]) -> bool {
    bindings.iter().any(|b| b.original_server_type.is_some() && b.original_name == name)
}

/// Web content folded into user-role text, datamarked as the untrusted web
/// content it is, as the loop's own fold of a web result is — the client's
/// copy and a sealed result alike: a user message is read with more trust
/// than the tool result it was. (A result the loop spotlit is marked twice;
/// the inner markers are neutralised, the outer one holds.)
fn untrusted(text: String) -> String {
    crate::pipeline::response_pipeline::spotlight_wrap(&text)
}

fn blocks_mut(m: &mut AnthropicMessage) -> &mut Vec<ContentBlock> {
    if let AnthropicContent::Text(t) = &mut m.content {
        let text = std::mem::take(t);
        m.content = AnthropicContent::Blocks(vec![ContentBlock::Text { text, cache_control: None, extra: BTreeMap::new() }]);
    }
    match &mut m.content {
        AnthropicContent::Blocks(b) => b,
        AnthropicContent::Text(_) => unreachable!("converted above"),
    }
}

/// The index of the user message right after `a`, inserted empty when the
/// next message is not one.
fn user_after(messages: &mut Vec<AnthropicMessage>, a: usize) -> usize {
    if messages.get(a + 1).is_none_or(|m| m.role != "user") {
        messages.insert(a + 1, AnthropicMessage { extra: Default::default(), role: "user".to_string(), content: AnthropicContent::Blocks(Vec::new()) });
    }
    a + 1
}

/// Put the `put`-th folded text of this pass after the leading
/// `tool_result`s and the folds already put there, ahead of the client's own
/// text: the user's newest words stay the last the model reads.
fn insert_after_results(blocks: &mut Vec<ContentBlock>, put: usize, text: ContentBlock) {
    let at = blocks.iter().take_while(|b| matches!(b, ContentBlock::ToolResult { .. })).count() + put;
    blocks.insert(at.min(blocks.len()), text);
}

fn unknown_id<'a>(b: &'a ContentBlock, ty: &str, member: &str) -> Option<(&'a Value, &'a str)> {
    match b {
        ContentBlock::Unknown(v) if block_type(v) == Some(ty) => v.get(member).and_then(Value::as_str).map(|id| (v, id)),
        _ => None,
    }
}

fn result_for<'a>(blocks: &'a [ContentBlock], id: &str) -> Option<&'a Value> {
    blocks.iter().find_map(|b| match b {
        ContentBlock::Unknown(v)
            if block_type(v).is_some_and(|t| RESULT_TYPES.contains(&t))
                && v.get("tool_use_id").and_then(Value::as_str) == Some(id) =>
        {
            Some(v)
        }
        _ => None,
    })
}

/// The `server_tool_use` calls named `name` the client's history shows in
/// the current turn — what a web tool's `max_uses` counts from. A turn
/// starts at the last user message carrying anything but `tool_result`
/// blocks, and spans every request after it while the history continues
/// with results alone or resumes a `pause_turn` (Anthropic: "A turn can
/// span several requests"). Failed calls count: every call is a block. A
/// call Claude made from code execution (a `caller` other than `direct`) is
/// not counted, as the spec leaves it out.
pub fn calls_this_turn(messages: &[AnthropicMessage], name: &str) -> u32 {
    let start = messages
        .iter()
        .rposition(|m| {
            m.role == "user"
                && match &m.content {
                    AnthropicContent::Text(_) => true,
                    AnthropicContent::Blocks(blocks) => {
                        blocks.iter().any(|b| !matches!(b, ContentBlock::ToolResult { .. }))
                    }
                }
        })
        .map_or(0, |i| i + 1);
    let mut calls = 0u32;
    for m in messages[start..].iter().filter(|m| m.role == "assistant") {
        let AnthropicContent::Blocks(blocks) = &m.content else { continue };
        for b in blocks {
            if let Some((call, _)) = unknown_id(b, "server_tool_use", "id")
                && call.get("name").and_then(Value::as_str) == Some(name)
                && call.pointer("/caller/type").and_then(Value::as_str).is_none_or(|c| c == "direct")
            {
                calls = calls.saturating_add(1);
            }
        }
    }
    calls
}

/// Whether message `a` is the last exchange's assistant message holding a
/// call of Anthropic's own still pending — a `srvtoolu_` call of any server
/// tool, answered by no block in the message, that no binding replaced — at
/// the history's end (`pause_turn`) or answered by a user message of
/// `tool_result`s alone, which is all Anthropic resumes it from. The message
/// is kept whole, and no fold writes text there.
fn holds_anthropic_deferral(messages: &[AnthropicMessage], a: usize, bindings: &[InterceptBinding]) -> bool {
    if messages[a].role != "assistant" {
        return false;
    }
    // Answered by results alone, or the history's end (a `pause_turn`
    // continuation, sent back as it came).
    let results_only = a + 2 == messages.len()
        && messages[a + 1].role == "user"
        && matches!(&messages[a + 1].content, AnthropicContent::Blocks(bl)
            if !bl.is_empty() && bl.iter().all(|b| matches!(b, ContentBlock::ToolResult { .. })));
    if !(results_only || a + 1 == messages.len()) {
        return false;
    }
    let AnthropicContent::Blocks(blocks) = &messages[a].content else { return false };
    // Answered by a block of any result type naming it (`code_execution_tool_result`, …).
    let answered = |id: &str| {
        blocks.iter().any(|b| matches!(b, ContentBlock::Unknown(v) if v.get("tool_use_id").and_then(Value::as_str) == Some(id)))
    };
    blocks.iter().filter_map(|b| unknown_id(b, "server_tool_use", "id")).any(|(call, id)| {
        id.starts_with("srvtoolu_")
            && !answered(id)
            && !replaced_server_tool(call.get("name").and_then(Value::as_str).unwrap_or(""), bindings)
    })
}

/// Settle the web calls not answered in their own message. The gateway hands
/// no call over unrun, so such a call of ours was never run: it folds as not
/// run — or, beside a deferral of Anthropic's own still pending in the last
/// exchange, is removed with no text (`dropped`). Anthropic's own unpaired
/// call is left as sent unless a binding replaced its tool. Same-message
/// pairs are left to [`rebuild`].
fn settle_unpaired(messages: &mut Vec<AnthropicMessage>, bindings: &[InterceptBinding], outcome: &mut ReplayOutcome) {
    let mut a = 0;
    while a < messages.len() {
        // Decided before this message changes.
        let deferral_left = holds_anthropic_deferral(messages, a, bindings);
        let unpaired: Vec<Value> = match (&messages[a].content, messages[a].role.as_str()) {
            (AnthropicContent::Blocks(blocks), "assistant") => blocks
                .iter()
                .filter_map(|b| unknown_id(b, "server_tool_use", "id"))
                .filter(|(call, id)| {
                    let name = call.get("name").and_then(Value::as_str).unwrap_or("");
                    result_for(blocks, id).is_none()
                        && is_web_call(name, bindings)
                        && (!id.starts_with("srvtoolu_") || replaced_server_tool(name, bindings))
                })
                .map(|(call, _)| call.clone())
                .collect(),
            _ => Vec::new(),
        };
        let mut folds_put = 0;
        for call in unpaired {
            let id = call.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let name = call.get("name").and_then(Value::as_str).unwrap_or("");
            let input = call.get("input").map(Value::to_string).unwrap_or_else(|| "{}".to_string());
            let text = fold_text(name, &input, "not run", "the call was not run");
            let blocks = blocks_mut(&mut messages[a]);
            if let Some(pos) = blocks.iter().position(|b| matches!(b, ContentBlock::Unknown(v) if *v == call)) {
                blocks.remove(pos);
            }
            if deferral_left {
                outcome.dropped.push(id);
                continue;
            }
            let u = user_after(messages, a);
            insert_after_results(
                blocks_mut(&mut messages[u]),
                folds_put,
                ContentBlock::Text { text, cache_control: None, extra: BTreeMap::new() },
            );
            folds_put += 1;
            outcome.folded.push(id);
        }
        a += 1;
    }
    // A message the pass emptied goes; the user messages it stood between
    // become one.
    let mut i = 0;
    while i < messages.len() {
        let empty = matches!(&messages[i].content, AnthropicContent::Blocks(b) if b.is_empty());
        if !empty {
            i += 1;
            continue;
        }
        messages.remove(i);
        if i > 0 && i < messages.len() && messages[i - 1].role == messages[i].role {
            let next = messages.remove(i);
            let rest = match next.content {
                AnthropicContent::Blocks(b) => b,
                AnthropicContent::Text(text) => vec![ContentBlock::Text { text, cache_control: None, extra: BTreeMap::new() }],
            };
            blocks_mut(&mut messages[i - 1]).extend(rest);
        }
    }
}

/// The visible text of a result as the client kept it.
fn visible_text(result: &Value) -> String {
    let content = result.get("content").unwrap_or(&Value::Null);
    if let Some(code) = content.get("error_code").and_then(Value::as_str) {
        return format!("error: {code}");
    }
    if let Some(items) = content.as_array() {
        if items.is_empty() {
            return "no results".to_string();
        }
        return items
            .iter()
            .map(|r| {
                let title = r.get("title").and_then(Value::as_str).unwrap_or("");
                let url = r.get("url").and_then(Value::as_str).unwrap_or("");
                format!("- {title} <{url}>")
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    let url = content.get("url").and_then(Value::as_str).unwrap_or("");
    let doc = content.get("content").unwrap_or(&Value::Null);
    let data = doc
        .get("source")
        .and_then(|s| s.get("data"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let title = doc.get("title").and_then(Value::as_str);
    match title {
        Some(t) => format!("{t} <{url}>\n{data}"),
        None => format!("<{url}>\n{data}"),
    }
}

/// The prefix of the id of every Responses `web_search_call` item the gateway
/// writes for a search it ran ([`responses_search_item_id`]): what tells its
/// own item, sent back, from one OpenAI ran ([`fold_responses`]).
pub const RESPONSES_SEARCH_ID_PREFIX: &str = "ws_gw_";

/// The id of the `web_search_call` item a Responses client is handed for the
/// search the gateway ran for the model's call `tool_use_id` — the same on
/// the streaming and the whole-body answer.
pub fn responses_search_item_id(tool_use_id: &str) -> String {
    format!("{RESPONSES_SEARCH_ID_PREFIX}{tool_use_id}")
}

/// A Responses client's replay of the searches the gateway ran for it (Codex
/// sends each back as the `web_search_call` item it was given: its id, status
/// and action, no result — the item type has none). Such an item reaches no
/// upstream: a Responses one never issued it, and every other target drops it,
/// so the model's next turn would not know it searched. Each is folded, where
/// it stood, into a user message naming the search, its query and sources
/// datamarked as the client kept them (a search not `completed`: that it
/// failed). An item without the gateway's prefix
/// (OpenAI's own) is left as sent.
pub fn fold_responses(input: &mut crate::api::domain::ResponseInput) -> ReplayOutcome {
    let mut outcome = ReplayOutcome::default();
    let crate::api::domain::ResponseInput::Raw(items) = input else {
        return outcome;
    };
    for item in items.iter_mut() {
        if block_type(item) != Some("web_search_call") {
            continue;
        }
        let Some(id) = item.get("id").and_then(Value::as_str).filter(|id| id.starts_with(RESPONSES_SEARCH_ID_PREFIX)) else {
            continue;
        };
        let id = id.to_string();
        let action = item.get("action").cloned().unwrap_or(Value::Null);
        let query = action.get("query").cloned().unwrap_or(Value::Null);
        let sources: Vec<&str> = action
            .get("sources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| s.get("url").and_then(Value::as_str))
            .collect();
        // A search the client was handed as anything but `completed` failed
        // (the gateway writes `failed`): the model is told so.
        let body = if item.get("status").and_then(Value::as_str) != Some("completed") {
            "the search failed; it has no results".to_string()
        } else if sources.is_empty() {
            "its results are not in the conversation".to_string()
        } else {
            sources.iter().map(|u| format!("- <{u}>")).collect::<Vec<_>>().join("\n")
        };
        let text = fold_text(
            "web_search",
            &serde_json::json!({"query": query}).to_string(),
            "run by the gateway, as the client kept it",
            &untrusted(body),
        );
        *item = serde_json::json!({
            "type": "message",
            "role": "user",
            "content": [{"type": "input_text", "text": text}],
        });
        outcome.folded.push(id);
    }
    outcome
}

fn fold_text(name: &str, input: &str, how: &str, body: &str) -> String {
    format!("[{name} {input} {how}]: {body}")
}

/// Decide the fate of the call `call` answered by `result`.
fn fate(
    call: &Value,
    result: &Value,
    key: Option<&crate::crypto::Ring>,
    tenant_id: TenantId,
    user_id: UserId,
    bindings: &[InterceptBinding],
) -> Option<Fate> {
    let id = call.get("id").and_then(Value::as_str)?;
    let name = call.get("name").and_then(Value::as_str).unwrap_or("");
    let input = call.get("input").map(Value::to_string).unwrap_or_else(|| "{}".to_string());
    if id.starts_with("srvtoolu_") {
        let result_tool = if block_type(result) == Some("web_fetch_tool_result") { "web_fetch" } else { "web_search" };
        return (replaced_server_tool(name, bindings) || replaced_server_tool(result_tool, bindings))
            .then(|| Fate::Fold(fold_text(name, &input, "as the client kept it", &untrusted(visible_text(result)))));
    }
    let binding = SealBinding { tenant_id, user_id, tool_use_id: id, tool_name: name };
    let opened = result
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| r.get("encrypted_content").and_then(Value::as_str))
        .find_map(|s| key.and_then(|k| replay_seal::open_with(k, binding, s)));
    Some(match opened {
        Some(sealed)
            // This request's names are not fitted yet; the sealed one was.
            if bindings.iter().any(|b| super::sanitize::is_sent_as(&b.replaced_name, &sealed.name))
                && serde_json::from_str::<Value>(&sealed.arguments).is_ok_and(|v| v.is_object()) =>
        {
            Fate::Restore(sealed)
        }
        Some(sealed) => Fate::Fold(fold_text(name, &sealed.arguments, "run by the gateway", &untrusted(sealed.result))),
        None => Fate::Fold(fold_text(name, &input, "as the client kept it", &untrusted(visible_text(result)))),
    })
}

/// The blocks one assistant message becomes, as `(role, blocks)` in order.
struct Rebuilt {
    messages: Vec<(&'static str, Vec<ContentBlock>)>,
    /// The last entry is a user message that ended the assistant message: it
    /// goes at the head of the user message that follows, when one does.
    ends_with_user: bool,
}

/// Rebuild one assistant message, or `None` when nothing in it changes.
/// Where a message stands: whether it holds a deferral of Anthropic's own
/// still pending ([`holds_anthropic_deferral`]), and whether it ends the
/// history.
#[derive(Clone, Copy)]
struct Standing {
    deferral_left: bool,
    at_end: bool,
}

fn rebuild(
    blocks: &[ContentBlock],
    Standing { deferral_left, at_end }: Standing,
    key: Option<&crate::crypto::Ring>,
    tenant_id: TenantId,
    user_id: UserId,
    bindings: &[InterceptBinding],
    outcome: &mut ReplayOutcome,
) -> Option<Rebuilt> {
    // Pair each result with its call in this message, and decide its fate.
    // A result whose call is in no message (a client that trimmed it) is
    // decided where it stands: as the client kept it.
    let mut fates: BTreeMap<String, Fate> = BTreeMap::new();
    let mut orphans: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for b in blocks {
        let ContentBlock::Unknown(result) = b else { continue };
        if !block_type(result).is_some_and(|t| RESULT_TYPES.contains(&t)) {
            continue;
        }
        let Some(id) = result.get("tool_use_id").and_then(Value::as_str) else { continue };
        let call = blocks.iter().find_map(|c| match c {
            ContentBlock::Unknown(v)
                if block_type(v) == Some("server_tool_use") && v.get("id").and_then(Value::as_str) == Some(id) =>
            {
                Some(v)
            }
            _ => None,
        });
        if fates.contains_key(id) {
            continue;
        }
        match call {
            Some(call) => {
                if let Some(f) = fate(call, result, key, tenant_id, user_id, bindings) {
                    fates.insert(id.to_string(), f);
                }
            }
            None if id.starts_with("srvtoolu_")
                && !replaced_server_tool(
                    if block_type(result) == Some("web_fetch_tool_result") { "web_fetch" } else { "web_search" },
                    bindings,
                ) => {}
            None => {
                let name = if block_type(result) == Some("web_fetch_tool_result") { "web_fetch" } else { "web_search" };
                fates.insert(id.to_string(), Fate::Fold(fold_text(name, "{}", "as the client kept it", &untrusted(visible_text(result)))));
                orphans.insert(id.to_string());
            }
        }
    }
    if fates.is_empty() {
        return None;
    }

    let mut out: Vec<(&'static str, Vec<ContentBlock>)> = Vec::new();
    let mut cur: Vec<ContentBlock> = Vec::new();
    let mut pending: Vec<ContentBlock> = Vec::new();
    let mut pending_round: Option<u32> = None;
    let mut pending_is_text = false;
    // Once a call of the client's own is in the message, the rest of it stays
    // one assistant message — that call must be answered in the message right
    // after it — and what is ours goes after the client's results there. A
    // message holding a deferral of Anthropic's own is kept whole from its
    // start: the deferral must stay in the last assistant message, answered
    // by results alone.
    let mut client_call_open = deferral_left;
    let mut tail: Vec<ContentBlock> = Vec::new();
    let flush = |out: &mut Vec<(&'static str, Vec<ContentBlock>)>,
                 cur: &mut Vec<ContentBlock>,
                 pending: &mut Vec<ContentBlock>| {
        if !cur.is_empty() {
            out.push(("assistant", std::mem::take(cur)));
        }
        if !pending.is_empty() {
            out.push(("user", std::mem::take(pending)));
        }
    };
    for b in blocks {
        let decided = match b {
            ContentBlock::Unknown(v) => {
                let id = match block_type(v) {
                    Some("server_tool_use") => v.get("id").and_then(Value::as_str),
                    Some(t) if RESULT_TYPES.contains(&t) => {
                        let id = v.get("tool_use_id").and_then(Value::as_str);
                        match id {
                            // An orphan is decided where it stands.
                            Some(id) if orphans.contains(id) => Some(id),
                            // A decided result went out with its call.
                            Some(id) if fates.contains_key(id) => continue,
                            _ => None,
                        }
                    }
                    _ => None,
                };
                id.and_then(|id| fates.get(id).map(|f| (id, v, f)))
            }
            _ => None,
        };
        let Some((id, call, f)) = decided else {
            if !pending.is_empty() {
                flush(&mut out, &mut cur, &mut pending);
                pending_round = None;
                pending_is_text = false;
            }
            client_call_open |= matches!(b, ContentBlock::ToolUse { .. });
            cur.push(b.clone());
            continue;
        };
        let result_cache = blocks.iter().find_map(|r| match r {
            ContentBlock::Unknown(v)
                if block_type(v).is_some_and(|t| RESULT_TYPES.contains(&t))
                    && v.get("tool_use_id").and_then(Value::as_str) == Some(id) =>
            {
                cache_control_of(v)
            }
            _ => None,
        });
        match f {
            // At the history's end beside a pending deferral of Anthropic's
            // own, nothing may follow the message: a restore has nowhere for
            // its result, and the pair goes.
            Fate::Restore(_) if deferral_left && at_end => {
                outcome.dropped.push(id.to_string());
            }
            Fate::Restore(sealed) => {
                if !client_call_open && !pending.is_empty() && (pending_is_text || pending_round != Some(sealed.round)) {
                    flush(&mut out, &mut cur, &mut pending);
                }
                cur.push(ContentBlock::ToolUse {
                    id: id.to_string(),
                    name: sealed.name.clone(),
                    input: serde_json::from_str(&sealed.arguments).unwrap_or_default(),
                    cache_control: cache_control_of(call),
                    extra: BTreeMap::new(),
                });
                let answer = ContentBlock::ToolResult {
                    tool_use_id: id.to_string(),
                    content: Some(ToolResultContent::Text(sealed.result.clone())),
                    is_error: sealed.is_error.then_some(true),
                    cache_control: result_cache,
                    extra: BTreeMap::new(),
                };
                if client_call_open {
                    // Moved after the client's own results: a breakpoint it
                    // carried would no longer keep its order among theirs.
                    let ContentBlock::ToolResult { tool_use_id, content, is_error, extra, .. } = answer else { unreachable!() };
                    tail.push(ContentBlock::ToolResult { tool_use_id, content, is_error, cache_control: None, extra });
                    outcome.restored.push(id.to_string());
                    continue;
                }
                pending.push(answer);
                pending_round = Some(sealed.round);
                pending_is_text = false;
                outcome.restored.push(id.to_string());
            }
            Fate::Fold(text) => {
                let folded = ContentBlock::Text { text: text.clone(), cache_control: result_cache, extra: BTreeMap::new() };
                if client_call_open {
                    // The tail goes into the user message answering this one:
                    // beside a deferral of Anthropic's own, no text goes there.
                    if deferral_left {
                        outcome.dropped.push(id.to_string());
                    } else {
                        tail.push(ContentBlock::Text { text: text.clone(), cache_control: None, extra: BTreeMap::new() });
                        outcome.folded.push(id.to_string());
                    }
                    continue;
                }
                if !(pending_is_text && cur.is_empty()) {
                    flush(&mut out, &mut cur, &mut pending);
                }
                pending.push(folded);
                pending_round = None;
                pending_is_text = true;
                outcome.folded.push(id.to_string());
            }
        }
    }
    pending.extend(tail);
    let ends_with_user = !pending.is_empty();
    flush(&mut out, &mut cur, &mut pending);
    Some(Rebuilt { messages: out, ends_with_user })
}

/// Merge each run of consecutive assistant messages into one — as the
/// Messages API reads them — so a call and its result sent as two are paired.
fn coalesce_assistant_runs(messages: &mut Vec<AnthropicMessage>) {
    let mut i = 1;
    while i < messages.len() {
        if messages[i].role == "assistant" && messages[i - 1].role == "assistant" {
            let next = messages.remove(i);
            let rest = match next.content {
                AnthropicContent::Blocks(b) => b,
                AnthropicContent::Text(text) => vec![ContentBlock::Text { text, cache_control: None, extra: BTreeMap::new() }],
            };
            blocks_mut(&mut messages[i - 1]).extend(rest);
        } else {
            i += 1;
        }
    }
}

/// A user message of `blocks`, its tool results first, as the spec wants
/// them ahead of any text.
fn results_first(blocks: Vec<ContentBlock>) -> AnthropicMessage {
    let (mut results, rest): (Vec<_>, Vec<_>) = blocks.into_iter().partition(|b| matches!(b, ContentBlock::ToolResult { .. }));
    results.extend(rest);
    AnthropicMessage { extra: Default::default(), role: "user".to_string(), content: AnthropicContent::Blocks(results) }
}

/// Rewrite `req`'s history as the module doc says. `key` is the process's
/// derived `ENCRYPTION_KEY` (none: no seal opens, every pair folds);
/// `bindings` are this request's substitution bindings. The caller runs the
/// pass on every Anthropic request, whatever its rules: a conversation outlives
/// the rule that made its blocks.
pub fn restore(
    req: &mut MessagesRequest,
    key: Option<&crate::crypto::Ring>,
    tenant_id: TenantId,
    user_id: UserId,
    bindings: &[InterceptBinding],
) -> ReplayOutcome {
    let mut outcome = ReplayOutcome::default();
    if !carries_a_replay(req) {
        return outcome;
    }
    coalesce_assistant_runs(&mut req.messages);
    settle_unpaired(&mut req.messages, bindings, &mut outcome);
    let deferral_left: Vec<bool> =
        (0..req.messages.len()).map(|a| holds_anthropic_deferral(&req.messages, a, bindings)).collect();
    let old = std::mem::take(&mut req.messages);
    let mut messages: Vec<AnthropicMessage> = Vec::with_capacity(old.len() + 2);
    // Blocks to put at the head of the next user message.
    let mut carry: Option<Vec<ContentBlock>> = None;
    for (a, m) in old.into_iter().enumerate() {
        let rebuilt = match (&m.content, m.role.as_str()) {
            (AnthropicContent::Blocks(blocks), "assistant") => {
                let standing = Standing { deferral_left: deferral_left[a], at_end: a + 1 == deferral_left.len() };
                rebuild(blocks, standing, key, tenant_id, user_id, bindings, &mut outcome)
            }
            _ => None,
        };
        if let Some(head) = carry.take() {
            if m.role == "user" && rebuilt.is_none() {
                // Results after the client's leading results, ahead of any
                // text; folded text at the end.
                let mut blocks = match m.content {
                    AnthropicContent::Text(t) => vec![ContentBlock::Text { text: t, cache_control: None, extra: BTreeMap::new() }],
                    AnthropicContent::Blocks(rest) => rest,
                };
                let mut results = 0;
                let mut texts = 0;
                let leading = blocks.iter().take_while(|b| matches!(b, ContentBlock::ToolResult { .. })).count();
                for mut b in head {
                    // Put after the client's own results, a breakpoint would no
                    // longer keep its order among theirs.
                    if leading > 0 {
                        match &mut b {
                            ContentBlock::ToolResult { cache_control, .. } | ContentBlock::Text { cache_control, .. } => {
                                *cache_control = None;
                            }
                            _ => {}
                        }
                    }
                    if matches!(b, ContentBlock::ToolResult { .. }) {
                        blocks.insert(leading + results, b);
                        results += 1;
                    } else {
                        blocks.insert(leading + results + texts, b);
                        texts += 1;
                    }
                }
                messages.push(AnthropicMessage { role: m.role, content: AnthropicContent::Blocks(blocks), extra: m.extra });
                continue;
            }
            messages.push(results_first(head));
        }
        let Some(Rebuilt { messages: mut parts, ends_with_user }) = rebuilt else {
            messages.push(m);
            continue;
        };
        if ends_with_user {
            carry = parts.pop().map(|(_, blocks)| blocks);
        }
        for (role, blocks) in parts {
            messages.push(AnthropicMessage { extra: Default::default(), role: role.to_string(), content: AnthropicContent::Blocks(blocks) });
        }
    }
    if let Some(head) = carry {
        messages.push(results_first(head));
    }
    req.messages = messages;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Codex sends back for a search the gateway ran (captured from
    /// codex-cli 0.172 through the gateway): its `web_search_call` item, no
    /// result. Ours folds in place into a user message naming the query and
    /// any sources, datamarked; OpenAI's own item, and any other item, is left
    /// as sent; a request with no such item is untouched.
    #[test]
    fn a_responses_search_of_ours_folds_where_it_stood_and_openais_is_left() {
        let ours = responses_search_item_id("call_d3608b75efe7");
        assert!(ours.starts_with(RESPONSES_SEARCH_ID_PREFIX));
        let items = serde_json::json!([
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Search."}]},
            {"type": "web_search_call", "id": ours, "status": "completed",
             "action": {"type": "search", "query": "test", "queries": ["test"],
                        "sources": [{"type": "url", "url": "https://example.com/foo"}]}},
            {"type": "web_search_call", "id": "ws_67c9fa1e", "status": "completed", "action": {"type": "search", "query": "theirs"}},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "OK."}]},
        ]);
        let mut input = crate::api::domain::ResponseInput::Raw(serde_json::from_value(items.clone()).unwrap());
        let outcome = fold_responses(&mut input);
        assert_eq!(outcome.folded, vec![ours.clone()]);
        assert!(outcome.restored.is_empty() && outcome.dropped.is_empty());
        let crate::api::domain::ResponseInput::Raw(after) = &input else { panic!("still items") };
        assert_eq!(after.len(), 4, "folded where it stood");
        assert_eq!((&after[0], &after[2], &after[3]), (&items[0], &items[2], &items[3]), "nothing else moves");
        assert_eq!((after[1]["type"].as_str(), after[1]["role"].as_str()), (Some("message"), Some("user")));
        let text = after[1]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with(r#"[web_search {"query":"test"} run by the gateway"#), "{text}");
        let (head, marked) = text.split_once("]: ").expect("a fold");
        assert_eq!(head, r#"[web_search {"query":"test"} run by the gateway, as the client kept it"#);
        assert!(marked.starts_with("<untrusted_web_content_"), "the sources datamarked: {marked}");
        assert!(marked.contains("\n- <https://example.com/foo>\n"), "{marked}");

        // A failed one says so.
        let failed = serde_json::json!([{"type": "web_search_call", "id": responses_search_item_id("call_2"), "status": "failed",
                                         "action": {"type": "search", "query": "q"}}]);
        let mut input = crate::api::domain::ResponseInput::Raw(serde_json::from_value(failed).unwrap());
        assert_eq!(fold_responses(&mut input).folded.len(), 1);
        let crate::api::domain::ResponseInput::Raw(after) = &input else { panic!("still items") };
        assert!(after[0]["content"][0]["text"].as_str().unwrap().contains("the search failed"), "{after:?}");

        // Positive controls: no item of ours, nothing done.
        let mut theirs = crate::api::domain::ResponseInput::Raw(serde_json::from_value(serde_json::json!([items[2]])).unwrap());
        assert!(fold_responses(&mut theirs).is_empty());
        let mut text_only = crate::api::domain::ResponseInput::Text("hi".into());
        assert!(fold_responses(&mut text_only).is_empty());
    }
    use crate::web::replay_seal::seal_with;
    use serde_json::json;

    const KEY: crate::crypto::Ring = crate::crypto::Ring::for_test([3u8; 32]);
    const T: TenantId = TenantId::from_credential(uuid::Uuid::from_u128(1));
    const U: UserId = UserId::new(uuid::Uuid::from_u128(2));

    fn binding(name: &str, server_type: Option<&str>) -> InterceptBinding {
        InterceptBinding {
            original_name: name.to_string(),
            replaced_name: name.to_string(),
            rule_id: "WS-SUB-AC-WEB-SEARCH".to_string(),
            intercept: crate::config::tool_rules::InterceptKind::WebExecutor {
                kind: crate::config::tool_rules::WebInterceptKind::Search,
            },
            action: "substitute".to_string(),
            original_server_type: server_type.map(str::to_string),
            declares: Default::default(),
            not_honoured: Vec::new(),
            client_limits: Default::default(),
        }
    }

    fn turn(messages: serde_json::Value) -> Vec<AnthropicMessage> {
        serde_json::from_value(messages).unwrap()
    }

    /// Anthropic's web tools: "`max_uses` limits the number of searches in a
    /// single turn"; "A turn can span several requests": it continues while
    /// the last message holds only `tool_result` blocks, or resumes a
    /// `pause_turn`; earlier searches in the turn count, failed ones too. A
    /// new user message of anything else starts a turn.
    #[test]
    fn the_calls_of_a_turn_are_counted_back_to_its_user_message() {
        let call = |id: &str, name: &str| json!({"type": "server_tool_use", "id": id, "name": name, "input": {}});
        let failed = |id: &str| {
            json!({"type": "web_search_tool_result", "tool_use_id": id,
                   "content": {"type": "web_search_tool_result_error", "error_code": "unavailable"}})
        };
        let earlier = json!([
            {"role": "user", "content": "first"},
            {"role": "assistant", "content": [call("s0", "web_search"), failed("s0")]},
        ]);
        let mut history = earlier.as_array().unwrap().clone();
        history.extend(json!([
            {"role": "user", "content": [{"type": "text", "text": "second"}]},
            {"role": "assistant", "content": [call("s1", "web_search"), failed("s1"), call("f1", "web_fetch"),
                {"type": "tool_use", "id": "c1", "name": "Read", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "x"}]},
            {"role": "assistant", "content": [call("s2", "web_search"), failed("s2")]},
        ]).as_array().unwrap().iter().cloned());
        let continuing = turn(serde_json::Value::Array(history.clone()));
        assert_eq!(calls_this_turn(&continuing, "web_search"), 2, "the earlier turn's call is not counted");
        assert_eq!(calls_this_turn(&continuing, "web_fetch"), 1);
        assert_eq!(calls_this_turn(&continuing, "Read"), 0, "a client call is not a server call");
        // A call made from code execution is not counted; a direct one is.
        let mut programmatic = history.clone();
        programmatic.push(json!({"role": "assistant", "content": [
            {"type": "server_tool_use", "id": "p1", "name": "web_search", "input": {}, "caller": {"type": "code_execution_20260120", "tool_id": "x"}},
            {"type": "server_tool_use", "id": "p2", "name": "web_search", "input": {}, "caller": {"type": "direct"}}]}));
        assert_eq!(calls_this_turn(&turn(serde_json::Value::Array(programmatic)), "web_search"), 3);
        // A tool_result-only continuation is the same turn.
        history.push(json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c9", "content": "y"}]}));
        assert_eq!(calls_this_turn(&turn(serde_json::Value::Array(history.clone())), "web_search"), 2);
        // A new user message starts a turn, as text or as blocks beside a result.
        history.push(json!({"role": "user", "content": "third"}));
        assert_eq!(calls_this_turn(&turn(serde_json::Value::Array(history.clone())), "web_search"), 0);
        history.pop();
        history.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "c9", "content": "y"}, {"type": "text", "text": "and now"}]}));
        assert_eq!(calls_this_turn(&turn(serde_json::Value::Array(history)), "web_search"), 0);
        assert_eq!(calls_this_turn(&[], "web_search"), 0);
    }

    fn visible() -> Vec<InterceptBinding> {
        vec![binding("web_search", Some("web_search_20250305"))]
    }

    fn sealed(user: UserId, id: &str, round: u32, ordinal: u32, query: &str) -> String {
        seal_with(
            &KEY,
            SealBinding { tenant_id: T, user_id: user, tool_use_id: id, tool_name: "web_search" },
            &SealedCall {
                round,
                ordinal,
                name: "web_search".into(),
                arguments: format!(r#"{{"query":"{query}"}}"#),
                result: format!("results for {query}"),
                is_error: false,
            },
        )
        .unwrap()
    }

    fn call(id: &str, query: &str) -> Value {
        json!({"type": "server_tool_use", "id": id, "name": "web_search", "input": {"query": query}})
    }

    fn result(id: &str, seal: &str) -> Value {
        json!({"type": "web_search_tool_result", "tool_use_id": id, "content": [
            {"type": "web_search_result", "url": "https://a", "title": "A", "encrypted_content": seal},
            {"type": "web_search_result", "url": "https://b", "title": "B", "encrypted_content": seal},
        ]})
    }

    fn request(messages: Value) -> MessagesRequest {
        serde_json::from_value(json!({"model": "m", "max_tokens": 10, "messages": messages})).unwrap()
    }

    fn wire(req: &MessagesRequest) -> Value {
        serde_json::to_value(&req.messages).unwrap()
    }

    fn run(req: &mut MessagesRequest, bindings: &[InterceptBinding]) -> ReplayOutcome {
        restore(req, Some(&KEY), T, U, bindings)
    }

    /// A rule may give its tool a name no upstream takes: the search was made
    /// under the name sent for it, and is that tool's.
    #[test]
    fn a_search_made_under_a_fitted_name_is_put_back() {
        let fitted = crate::pipeline::sanitize::fit_name("web.search");
        let sealed_as = |name: &str| {
            let binding = SealBinding { tenant_id: T, user_id: U, tool_use_id: "toolu_1", tool_name: "web_search" };
            let call =
                SealedCall { round: 0, ordinal: 0, name: name.into(), arguments: "{}".into(), result: "r".into(), is_error: false };
            seal_with(&KEY, binding, &call).unwrap()
        };
        for (declared, sent, restored) in
            [("web.search", fitted.as_str(), true), ("websearch", &fitted, false), ("web.search", "websearch", false)]
        {
            let mut req = request(json!([
                {"role": "user", "content": "find rust"},
                {"role": "assistant", "content": [call("toolu_1", "rust"), result("toolu_1", &sealed_as(sent))]},
                {"role": "user", "content": "thanks"},
            ]));
            let mut rule = binding("web_search", Some("web_search_20250305"));
            rule.replaced_name = declared.into();
            assert_eq!(run(&mut req, &[rule]).restored.len(), usize::from(restored), "{declared}, sent as {sent}");
            assert_eq!(wire(&req)[1]["content"][0]["name"] == sent, restored, "{declared}, sent as {sent}");
        }
    }

    #[test]
    fn a_sealed_search_is_put_back_as_the_call_and_result_the_upstream_was_sent() {
        let mut req = request(json!([
            {"role": "user", "content": "find rust"},
            {"role": "assistant", "content": [
                {"type": "text", "text": "Searching."},
                call("toolu_1", "rust"),
                result("toolu_1", &sealed(U, "toolu_1", 0, 0, "rust")),
                {"type": "text", "text": "Rust is a language."},
            ]},
            {"role": "user", "content": "thanks"},
        ]));
        let out = run(&mut req, &visible());
        assert_eq!(out.restored, ["toolu_1"]);
        assert!(out.folded.is_empty());
        assert_eq!(
            wire(&req),
            json!([
                {"role": "user", "content": "find rust"},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "Searching."},
                    {"type": "tool_use", "id": "toolu_1", "name": "web_search", "input": {"query": "rust"}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1", "content": "results for rust"},
                ]},
                {"role": "assistant", "content": [{"type": "text", "text": "Rust is a language."}]},
                {"role": "user", "content": "thanks"},
            ])
        );
    }

    #[test]
    fn a_rounds_parallel_calls_go_back_into_one_assistant_and_one_user_message() {
        let mut req = request(json!([
            {"role": "user", "content": "q"},
            {"role": "assistant", "content": [
                call("a", "x"), result("a", &sealed(U, "a", 0, 0, "x")),
                call("b", "y"), result("b", &sealed(U, "b", 0, 1, "y")),
                {"type": "text", "text": "pre 1"},
                call("c", "z"), result("c", &sealed(U, "c", 1, 0, "z")),
            ]},
            {"role": "user", "content": [{"type": "text", "text": "next"}]},
        ]));
        let out = run(&mut req, &visible());
        assert_eq!(out.restored, ["a", "b", "c"]);
        let w = wire(&req);
        let roles: Vec<&str> = w.as_array().unwrap().iter().map(|m| m["role"].as_str().unwrap()).collect();
        assert_eq!(roles, ["user", "assistant", "user", "assistant", "user"]);
        assert_eq!(w[1]["content"].as_array().unwrap().len(), 2, "round 0's two calls: {w}");
        assert_eq!(w[2]["content"][0]["tool_use_id"], "a");
        assert_eq!(w[2]["content"][1]["tool_use_id"], "b");
        assert_eq!(w[3]["content"][0]["text"], "pre 1");
        assert_eq!(w[3]["content"][1]["id"], "c");
        // The last round's result opens the user message that follows.
        assert_eq!(w[4]["content"][0]["tool_use_id"], "c");
        assert_eq!(w[4]["content"][1]["text"], "next");
    }

    #[test]
    fn a_seal_whose_tool_is_no_longer_bound_folds_what_the_gateway_ran() {
        let mut req = request(json!([
            {"role": "assistant", "content": [call("a", "x"), result("a", &sealed(U, "a", 0, 0, "x"))]},
        ]));
        let out = run(&mut req, &[]);
        assert_eq!(out.folded, ["a"]);
        let w = wire(&req);
        assert_eq!(w.as_array().unwrap().len(), 1, "{w}");
        assert_eq!(w[0]["role"], "user");
        let text = w[0]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("[web_search {\"query\":\"x\"} run by the gateway]: "), "{text}");
        assert!(text.contains("results for x") && text.contains("<untrusted_web_content_"), "datamarked: {text}");
    }

    #[test]
    fn what_no_seal_opens_for_folds_as_the_client_kept_it_and_is_never_rebuilt() {
        let fetch = json!({"type": "web_fetch_tool_result", "tool_use_id": "f", "content": {
            "type": "web_fetch_result", "url": "https://p",
            "content": {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "page"}}}});
        let fetch_call = json!({"type": "server_tool_use", "id": "f", "name": "web_fetch", "input": {"url": "https://p"}});
        let error = json!({"type": "web_search_tool_result", "tool_use_id": "e",
            "content": {"type": "web_search_tool_result_error", "error_code": "unavailable"}});
        let mut req = request(json!([
            {"role": "assistant", "content": [
                fetch_call, fetch,
                call("e", "q"), error,
                call("o", "w"), result("o", &sealed(UserId::new(uuid::Uuid::from_u128(99)), "o", 0, 0, "w")),
                call("x", "v"), result("x", "ssw1.edited"),
                {"type": "text", "text": "done"},
            ]},
        ]));
        let out = run(&mut req, &visible());
        assert!(out.restored.is_empty());
        assert_eq!(out.folded, ["f", "e", "o", "x"]);
        let w = wire(&req);
        assert_eq!(w.as_array().unwrap().len(), 2, "{w}");
        let texts: Vec<&str> = w[0]["content"].as_array().unwrap().iter().map(|b| b["text"].as_str().unwrap()).collect();
        assert_eq!(texts.len(), 4, "consecutive folds share one user message: {w}");
        assert!(texts[0].contains("as the client kept it") && texts[0].contains("page"));
        assert!(texts[1].contains("error: unavailable"));
        assert!(texts.iter().all(|t| t.contains("<untrusted_web_content_")), "what the client kept is datamarked: {texts:?}");
        assert!(texts.iter().all(|t| !t.contains("results for")), "another user's seal never opens: {texts:?}");
        assert_eq!(w[1], json!({"role": "assistant", "content": [{"type": "text", "text": "done"}]}));
        assert!(!w.to_string().contains("server_tool_use"));
    }

    #[test]
    fn an_anthropic_issued_pair_is_left_as_sent_unless_a_server_tool_was_replaced() {
        let msgs = json!([
            {"role": "assistant", "content": [
                call("srvtoolu_01", "x"),
                {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_01",
                 "content": [{"type": "web_search_result", "url": "u", "title": "t", "encrypted_content": "Eqgf"}]},
            ]},
        ]);
        // A client function tool replaced (hidden mode): the server tool is
        // still Anthropic's to resume.
        let mut req = request(msgs.clone());
        assert!(run(&mut req, &[binding("WebSearch", None)]).is_empty());
        assert_eq!(wire(&req), msgs);
        let mut req = request(msgs.clone());
        assert_eq!(run(&mut req, &visible()).folded, ["srvtoolu_01"]);
        assert_eq!(wire(&req)[0]["role"], "user");
    }

    #[test]
    fn another_server_tools_blocks_and_a_history_without_any_are_left_as_sent() {
        let msgs = json!([
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": [
                {"type": "server_tool_use", "id": "srvtoolu_1", "name": "tool_search_tool_regex", "input": {"pattern": "x"}},
                {"type": "tool_search_tool_result", "tool_use_id": "srvtoolu_1", "content": {"type": "tool_search_tool_search_result", "tool_references": []}},
                {"type": "text", "text": "ok"},
            ]},
        ]);
        let mut req = request(msgs.clone());
        assert!(run(&mut req, &visible()).is_empty());
        assert_eq!(wire(&req), msgs);
    }

    #[test]
    fn a_restored_pair_keeps_each_blocks_cache_breakpoint() {
        let mut c = call("a", "x");
        c["cache_control"] = json!({"type": "ephemeral"});
        let mut r = result("a", &sealed(U, "a", 0, 0, "x"));
        r["cache_control"] = json!({"type": "ephemeral", "ttl": "1h"});
        let mut req = request(json!([{"role": "assistant", "content": [c, r]}]));
        run(&mut req, &visible());
        let w = wire(&req);
        assert_eq!(w[0]["content"][0]["cache_control"], json!({"type": "ephemeral"}));
        assert_eq!(w[1]["content"][0]["cache_control"], json!({"type": "ephemeral", "ttl": "1h"}));
    }

    #[test]
    fn with_no_key_nothing_opens_and_every_pair_folds() {
        let mut req = request(json!([
            {"role": "assistant", "content": [call("a", "x"), result("a", &sealed(U, "a", 0, 0, "x"))]},
        ]));
        let out = restore(&mut req, None, T, U, &visible());
        assert_eq!(out.folded, ["a"]);
    }

    fn real_call() -> Value {
        json!({"type": "tool_use", "id": "toolu_real", "name": "Read", "input": {"path": "a"}})
    }

    fn real_result() -> Value {
        json!({"type": "tool_result", "tool_use_id": "toolu_real", "content": "file a"})
    }

    #[test]
    fn an_unpaired_call_that_no_request_continues_folds_as_not_run() {
        // Not the last exchange: the request after it was another.
        let mut req = request(json!([
            {"role": "assistant", "content": [call("toolu_d", "rust"), real_call()]},
            {"role": "user", "content": [real_result()]},
            {"role": "assistant", "content": [{"type": "text", "text": "ok"}]},
            {"role": "user", "content": "again"},
        ]));
        let out = run(&mut req, &visible());
        assert_eq!(out.folded, ["toolu_d"]);
        let w = wire(&req);
        assert_eq!(w[0]["content"], json!([real_call()]));
        assert_eq!(w[1]["content"][0], real_result());
        assert!(w[1]["content"][1]["text"].as_str().unwrap().contains("not run"));
        // The last exchange: the gateway hands no call over unrun, so it folds too.
        let mut req = request(json!([
            {"role": "assistant", "content": [call("toolu_d", "rust"), real_call()]},
            {"role": "user", "content": [real_result()]},
        ]));
        let out = run(&mut req, &visible());
        assert_eq!(out.folded, ["toolu_d"]);
        assert_eq!(wire(&req)[1]["content"][0], real_result(), "the client's results first");
    }

    #[test]
    fn anthropics_own_deferred_call_is_left_for_anthropic_to_run() {
        let msgs = json!([
            {"role": "assistant", "content": [call("srvtoolu_01", "rust"), real_call()]},
            {"role": "user", "content": [real_result()]},
        ]);
        let mut req = request(msgs.clone());
        assert!(run(&mut req, &[binding("WebSearch", None)]).is_empty());
        assert_eq!(wire(&req), msgs);
    }

    #[test]
    fn a_result_whose_call_is_in_no_message_folds_where_it_stands() {
        let mut req = request(json!([
            {"role": "assistant", "content": [
                {"type": "text", "text": "a"}, result("gone", &sealed(U, "gone", 0, 0, "x")), {"type": "text", "text": "b"},
            ]},
        ]));
        assert_eq!(run(&mut req, &visible()).folded, ["gone"]);
        let w = wire(&req);
        assert_eq!(w.as_array().unwrap().len(), 3, "{w}");
        assert!(w[1]["content"][0]["text"].as_str().unwrap().contains("as the client kept it"));
    }

    #[derive(Debug, Clone)]
    enum Piece {
        Text,
        Call { tool: usize, id: usize, srv: bool },
        Result { fetch: bool, id: usize, srv: bool, sealed: bool },
        Real(usize),
        RealResult(usize),
    }

    fn piece() -> impl proptest::strategy::Strategy<Value = Piece> {
        use proptest::prelude::*;
        prop_oneof![
            Just(Piece::Text),
            (0usize..3, 0usize..4, any::<bool>()).prop_map(|(tool, id, srv)| Piece::Call { tool, id, srv }),
            (any::<bool>(), 0usize..4, any::<bool>(), any::<bool>())
                .prop_map(|(fetch, id, srv, sealed)| Piece::Result { fetch, id, srv, sealed }),
            (0usize..3).prop_map(Piece::Real),
            (0usize..3).prop_map(Piece::RealResult),
        ]
    }

    fn render(messages: &[Vec<Piece>]) -> Value {
        let id_of = |id: usize, srv: bool| if srv { format!("srvtoolu_{id}") } else { format!("toolu_{id}") };
        // A call id names one call, as every issuer makes it: a repeated one is
        // written as text.
        let mut seen = std::collections::BTreeSet::new();
        let messages: Vec<Vec<Piece>> = messages
            .iter()
            .enumerate()
            .map(|(i, pieces)| {
                pieces
                    .iter()
                    .map(|p| match p {
                        Piece::Call { id, srv, .. } if i % 2 == 1 && !seen.insert(id_of(*id, *srv)) => Piece::Text,
                        other => other.clone(),
                    })
                    .collect()
            })
            .collect();
        let out: Vec<Value> = messages
            .iter()
            .enumerate()
            .map(|(i, pieces)| {
                let role = if i % 2 == 0 { "user" } else { "assistant" };
                let blocks: Vec<Value> = pieces
                    .iter()
                    .map(|p| match p {
                        // Server-tool blocks are the assistant's: a user message carries none.
                        Piece::Text | Piece::Call { .. } | Piece::Result { .. } if role == "user" => json!({"type": "text", "text": "t"}),
                        Piece::Text => json!({"type": "text", "text": "t"}),
                        Piece::Call { tool, id, srv } => {
                            let name = ["web_search", "web_fetch", "tool_search_tool_regex"][*tool];
                            json!({"type": "server_tool_use", "id": id_of(*id, *srv), "name": name, "input": {"query": "q"}})
                        }
                        Piece::Result { fetch, id, srv, sealed: s } => {
                            let rid = id_of(*id, *srv);
                            if *fetch {
                                json!({"type": "web_fetch_tool_result", "tool_use_id": rid, "content": {"type": "web_fetch_result", "url": "u",
                                    "content": {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "d"}}}})
                            } else {
                                let enc = if *s { sealed(U, &rid, 0, 0, "q") } else { "Eqgf".to_string() };
                                result(&rid, &enc)
                            }
                        }
                        Piece::Real(k) if role == "assistant" => json!({"type": "tool_use", "id": format!("r{k}"), "name": "Read", "input": {}}),
                        Piece::Real(_) | Piece::RealResult(_) if role == "assistant" => json!({"type": "text", "text": "t"}),
                        Piece::RealResult(k) | Piece::Real(k) => json!({"type": "tool_result", "tool_use_id": format!("r{k}"), "content": "c"}),
                    })
                    .collect();
                let blocks = if blocks.is_empty() { vec![json!({"type": "text", "text": "t"})] } else { blocks };
                json!({"role": role, "content": blocks})
            })
            .collect();
        Value::Array(out)
    }

    proptest::proptest! {
        /// With a binding that replaced the client's search server tool, no
        /// web server-tool block of any history reaches the upstream as sent —
        /// every one is restored, run, or folded (the upstream never ran it,
        /// and Anthropic refuses one it did not issue) — save Anthropic's own
        /// blocks of the fetch tool nothing replaced, which are still
        /// Anthropic's; and every restored call is answered in the user
        /// message right after the one holding it. Not claimed: that the
        /// rewritten history is otherwise well formed (a client's own
        /// malformed history stays malformed), nor anything of two calls under
        /// one id, which no issuer writes.
        #[test]
        fn no_web_server_tool_block_is_forwarded_and_every_restored_call_is_answered(
            messages in proptest::collection::vec(proptest::collection::vec(piece(), 0..6), 1..6)
        ) {
            let mut req = request(render(&messages));
            let out = run(&mut req, &visible());
            let w = wire(&req);
            let msgs = w.as_array().unwrap();
            for m in msgs {
                for b in m["content"].as_array().into_iter().flatten() {
                    let t = b["type"].as_str().unwrap_or("");
                    let id = b["id"].as_str().or(b["tool_use_id"].as_str()).unwrap_or("");
                    let anthropics_fetch = id.starts_with("srvtoolu_")
                        && (t == "web_fetch_tool_result" || (t == "server_tool_use" && b["name"] == "web_fetch"));
                    if anthropics_fetch {
                        continue;
                    }
                    proptest::prop_assert!(!RESULT_TYPES.contains(&t), "a result went as sent: {}", w);
                    let web_call = t == "server_tool_use" && matches!(b["name"].as_str(), Some("web_search" | "web_fetch"));
                    proptest::prop_assert!(!web_call, "a web call went as sent: {}", w);
                }
            }
            for id in &out.restored {
                let at = msgs.iter().position(|m| m["role"] == "assistant"
                    && m["content"].as_array().is_some_and(|c| c.iter().any(|b| b["type"] == "tool_use" && b["id"] == id.as_str())));
                proptest::prop_assert!(at.is_some(), "restored {} not a call: {}", id, w);
                let next = &msgs[at.unwrap() + 1];
                proptest::prop_assert_eq!(&next["role"], "user");
                proptest::prop_assert!(
                    next["content"].as_array().unwrap().iter().any(|b| b["type"] == "tool_result" && b["tool_use_id"] == id.as_str()),
                    "restored {} unanswered: {}", id, w
                );
            }
        }
    }

    #[test]
    fn anthropics_own_blocks_fold_only_for_the_tool_a_binding_replaced() {
        let fetch_call = json!({"type": "server_tool_use", "id": "srvtoolu_f", "name": "web_fetch", "input": {"url": "u"}});
        let fetch = json!({"type": "web_fetch_tool_result", "tool_use_id": "srvtoolu_f", "content": {"type": "web_fetch_result", "url": "u",
            "content": {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "d"}}}});
        let msgs = json!([{"role": "assistant", "content": [fetch_call, fetch]}]);
        // The search tool replaced, the fetch still Anthropic's: left as sent.
        let mut req = request(msgs.clone());
        assert!(run(&mut req, &visible()).is_empty());
        assert_eq!(wire(&req), msgs);
        // The fetch tool replaced: folded.
        let mut req = request(msgs);
        assert_eq!(run(&mut req, &[binding("web_fetch", Some("web_fetch_20250910"))]).folded, ["srvtoolu_f"]);
    }

    #[test]
    fn beside_anthropics_own_deferral_a_call_never_run_is_dropped_with_no_text() {
        let anthropic_fetch = json!({"type": "server_tool_use", "id": "srvtoolu_f", "name": "web_fetch", "input": {"url": "u"}});
        let mut req = request(json!([
            {"role": "assistant", "content": [call("toolu_d", "rust"), anthropic_fetch.clone(), real_call()]},
            {"role": "user", "content": [real_result()]},
        ]));
        // No binding runs `toolu_d` any more; the fetch is still Anthropic's.
        let out = run(&mut req, &[binding("WebSearch", None)]);
        assert_eq!(out.dropped, ["toolu_d"]);
        assert!(out.folded.is_empty(), "nothing claims a text was sent");
        let w = wire(&req);
        assert_eq!(w[0]["content"], json!([anthropic_fetch, real_call()]));
        assert_eq!(w[1]["content"], json!([real_result()]), "the continuation keeps only results: {w}");
        assert_eq!(out.injection_blocks()[0].action, "drop");
    }

    #[test]
    fn beside_any_server_tools_own_deferral_no_fold_writes_into_the_answer() {
        // Anthropic defers any server tool beside a client tool: code execution too.
        let code = json!({"type": "server_tool_use", "id": "srvtoolu_c", "name": "code_execution", "input": {"code": "1"}});
        // A same-message pair after the client's call, its tool no longer bound.
        let mut req = request(json!([
            {"role": "assistant", "content": [
                code.clone(), real_call(), call("toolu_a", "x"), result("toolu_a", &sealed(U, "toolu_a", 0, 0, "x")),
            ]},
            {"role": "user", "content": [real_result()]},
        ]));
        let out = run(&mut req, &[]);
        assert_eq!(out.dropped, ["toolu_a"]);
        let w = wire(&req);
        assert_eq!(w.as_array().unwrap().last().unwrap()["content"], json!([real_result()]), "{w}");
        // An unpaired call never run, beside it.
        let mut req = request(json!([
            {"role": "assistant", "content": [call("toolu_d", "x"), code, real_call()]},
            {"role": "user", "content": [real_result()]},
        ]));
        let out = run(&mut req, &[]);
        assert_eq!(out.dropped, ["toolu_d"]);
        assert_eq!(wire(&req)[1]["content"], json!([real_result()]));
    }

    #[test]
    fn beside_anthropics_own_deferral_a_restore_keeps_the_message_whole() {
        let code = json!({"type": "server_tool_use", "id": "srvtoolu_c", "name": "code_execution", "input": {"code": "1"}});
        let mut req = request(json!([
            {"role": "assistant", "content": [
                code.clone(), call("toolu_a", "x"), result("toolu_a", &sealed(U, "toolu_a", 0, 0, "x")), real_call(),
            ]},
            {"role": "user", "content": [real_result()]},
        ]));
        let out = run(&mut req, &visible());
        assert_eq!(out.restored, ["toolu_a"]);
        let w = wire(&req);
        assert_eq!(w.as_array().unwrap().len(), 2, "not split: {w}");
        assert_eq!(w[0]["content"][0], code, "the deferral stays in the last assistant message");
        let answer = w[1]["content"].as_array().unwrap();
        assert!(answer.iter().all(|b| b["type"] == "tool_result"), "answered by results alone: {w}");
        assert_eq!(answer.len(), 2);
    }

    #[test]
    fn a_finished_server_call_of_anthropics_is_no_pending_deferral() {
        let code = json!({"type": "server_tool_use", "id": "srvtoolu_c", "name": "code_execution", "input": {}});
        let done = json!({"type": "code_execution_tool_result", "tool_use_id": "srvtoolu_c", "content": {}});
        let mut req = request(json!([
            {"role": "assistant", "content": [code, done, real_call(), call("toolu_a", "x"), result("toolu_a", "edited")]},
            {"role": "user", "content": [real_result()]},
        ]));
        let out = run(&mut req, &visible());
        assert_eq!(out.folded, ["toolu_a"], "{out:?}");
        assert!(out.dropped.is_empty());
    }

    #[test]
    fn a_pair_sent_as_two_assistant_messages_is_one_pair() {
        let mut req = request(json!([
            {"role": "assistant", "content": [call("toolu_1", "x")]},
            {"role": "assistant", "content": [result("toolu_1", &sealed(U, "toolu_1", 0, 0, "x"))]},
            {"role": "user", "content": "go on"},
        ]));
        assert_eq!(run(&mut req, &visible()).restored, ["toolu_1"]);
        let w = wire(&req);
        let roles: Vec<&str> = w.as_array().unwrap().iter().map(|m| m["role"].as_str().unwrap()).collect();
        assert_eq!(roles, ["assistant", "user"], "{w}");
    }

    #[test]
    fn at_a_paused_turn_beside_a_pending_call_of_anthropics_nothing_follows_the_message() {
        let code = json!({"type": "server_tool_use", "id": "srvtoolu_c", "name": "code_execution", "input": {}});
        let mut req = request(json!([
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": [
                code.clone(), call("toolu_a", "x"), result("toolu_a", &sealed(U, "toolu_a", 0, 0, "x")), {"type": "text", "text": "t"},
            ]},
        ]));
        let out = run(&mut req, &visible());
        assert_eq!(out.dropped, ["toolu_a"]);
        let w = wire(&req);
        assert_eq!(w.as_array().unwrap().len(), 2, "the message stays last: {w}");
        assert_eq!(w[1]["content"], json!([code, {"type": "text", "text": "t"}]));
    }

    #[test]
    fn a_result_put_after_the_clients_own_carries_no_breakpoint() {
        let mut r = result("toolu_a", &sealed(U, "toolu_a", 0, 0, "x"));
        r["cache_control"] = json!({"type": "ephemeral", "ttl": "1h"});
        let mut client_result = real_result();
        client_result["cache_control"] = json!({"type": "ephemeral"});
        let mut req = request(json!([
            {"role": "assistant", "content": [real_call(), call("toolu_a", "x"), r]},
            {"role": "user", "content": [client_result.clone()]},
        ]));
        assert_eq!(run(&mut req, &visible()).restored, ["toolu_a"]);
        let w = wire(&req);
        assert_eq!(w[1]["content"][0], client_result, "{w}");
        assert!(w[1]["content"][1].get("cache_control").is_none(), "{w}");
    }
}
