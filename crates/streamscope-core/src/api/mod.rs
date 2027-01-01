//! API protocol types and request dispatch.
//!
//! Supports four LLM API protocols: OpenAI Chat Completions (`/v1/chat/completions`),
//! OpenAI Responses (`/v1/responses`), Anthropic Messages (`/v1/messages`),
//! and Google Gemini (`/v1beta/models/{model}:generateContent`).
//! [`ApiRequest`] is the dispatch enum — inbound requests are parsed into the
//! appropriate variant and all downstream processing is protocol-aware.
//!
//! The [`media`] module handles non-chat endpoints: embeddings, audio (TTS/STT),
//! image generation, and video generation. All media types go through the same
//! domain abstraction layer as text for transforms, rules, and audit.
//!
//! For cross-protocol translation, requests convert through the canonical
//! [`domain_request::DomainRequest`] form (O(n) conversions, not O(n²)).

pub mod call_ids;
pub mod chat;
pub mod domain;
pub mod domain_request;
pub mod gemini;
pub mod media;
pub mod messages;
pub mod mistral;
pub mod namespaces;
pub mod responses;
pub mod sse;
pub mod tool_choice;

use bytes::Bytes;
use serde_json::Value;

use self::chat::ChatCompletionsRequest;
use self::gemini::GeminiRequest;
use self::messages::MessagesRequest;
use self::messages::{AnthropicContent, AnthropicTool, ContentBlock, ToolResultBlock, ToolResultContent};
use self::responses::ResponsesRequest;
use self::sse::ApiVersion;
use crate::error::AppError;
use crate::proxy::content::RedactedToolResultInfo;

/// A Responses `shell_call_output`'s text as a result rule reads it: each
/// chunk's `stdout`, then its `stderr`, the non-empty ones joined by lines.
fn shell_output_text(chunks: &[serde_json::Value]) -> String {
    chunks
        .iter()
        .flat_map(|chunk| ["stdout", "stderr"].map(|stream| chunk.get(stream).and_then(|v| v.as_str())))
        .flatten()
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Write a result rule's rewrite of a `shell_call_output` back: the whole text
/// into the first chunk's `stdout`, every other `stdout` and `stderr` emptied,
/// each chunk's `outcome` kept — the text was read joined
/// ([`shell_output_text`]), so no part of the original may remain beside it.
fn set_shell_output_text(chunks: &mut [serde_json::Value], text: String) {
    let mut text = Some(text);
    for chunk in chunks.iter_mut() {
        if let Some(obj) = chunk.as_object_mut() {
            obj.insert("stdout".to_string(), serde_json::Value::String(text.take().unwrap_or_default()));
            obj.insert("stderr".to_string(), serde_json::Value::String(String::new()));
        }
    }
}

/// A Responses input item answering a built-in tool the client ran — a
/// `local_shell_call_output`, `shell_call_output` or `apply_patch_call_output`
/// — as the result rules ([`ApiRequest::redact_tool_results`]) read it
/// ([`OutputRead`]), and as the inbound guardrail reads it
/// ([`BuiltinOutput::screen_text`]) and withholds it
/// ([`replace_builtin_output`]). A `computer_call_output` is a screenshot, no
/// text.
pub struct BuiltinOutput {
    pub builtin: domain::ClientBuiltin,
    /// The call it answers: its `call_id`, or — a local shell output's — its
    /// `id`; empty when it names none.
    pub call_id: String,
    pub read: OutputRead,
}

/// What a [`BuiltinOutput`]'s `output` holds for a result rule.
pub enum OutputRead {
    /// Its text: a string, a shell output's chunks' `stdout` then `stderr`
    /// joined by lines ([`shell_output_text`]), or a list of parts' text.
    Text(String),
    /// No text: none sent, or shell chunks that are all empty.
    Empty,
    /// A shape no rewrite could reach — a shell chunk that is not an object of
    /// string streams, an object where text belongs: a result rule does not
    /// read it (the inbound guardrail reads it whole,
    /// [`BuiltinOutput::screen_text`]).
    OffSpec,
}

impl BuiltinOutput {
    /// `item` read as a built-in tool's output; `None` when it is not one.
    pub fn of(item: &Value) -> Option<Self> {
        let kind = item.get("type").and_then(Value::as_str)?;
        let builtin = domain::ClientBuiltin::of_item_type(kind.strip_suffix("_output")?)
            .filter(|b| *b != domain::ClientBuiltin::Computer)?;
        let id_field = |key: &str| item.get(key).and_then(Value::as_str).filter(|id| !id.is_empty());
        let call_id = id_field("call_id")
            .or_else(|| (builtin == domain::ClientBuiltin::LocalShell).then(|| id_field("id")).flatten())
            .unwrap_or("")
            .to_string();
        let read = match item.get("output") {
            Some(Value::String(text)) => OutputRead::Text(text.clone()),
            // A shell chunk list is read when every chunk is an object whose
            // `stdout` / `stderr` are strings — what the reader and the writer
            // ([`set_shell_output_text`]) handle — and some chunk holds text.
            Some(Value::Array(chunks)) if builtin == domain::ClientBuiltin::Shell => {
                let readable = chunks.iter().all(|chunk| {
                    chunk.as_object().is_some_and(|o| {
                        ["stdout", "stderr"].iter().all(|f| o.get(*f).is_none_or(|v| v.is_string() || v.is_null()))
                    })
                });
                match shell_output_text(chunks) {
                    _ if !readable => OutputRead::OffSpec,
                    text if text.is_empty() => OutputRead::Empty,
                    text => OutputRead::Text(text),
                }
            }
            Some(Value::Array(parts)) => OutputRead::Text(parts_text(parts)),
            None | Some(Value::Null) => OutputRead::Empty,
            Some(_) => OutputRead::OffSpec,
        };
        Some(Self { builtin, call_id, read })
    }

    /// Whether `item`, a built-in tool's output, says that the tool failed: a
    /// patch by its `status`, a shell by the outcome of each of its commands.
    /// `None` when it does not say.
    pub fn failed(item: &Value) -> Option<bool> {
        match item.get("type").and_then(Value::as_str)? {
            "apply_patch_call_output" => match item.get("status").and_then(Value::as_str)? {
                "failed" => Some(true),
                "completed" => Some(false),
                _ => None,
            },
            "shell_call_output" => {
                let outcomes = item.get("output")?.as_array()?.iter().filter_map(|chunk| {
                    let outcome = chunk.get("outcome")?;
                    match outcome.get("type").and_then(Value::as_str)? {
                        "timeout" => Some(true),
                        "exit" => Some(outcome.get("exit_code")?.as_i64()? != 0),
                        _ => None,
                    }
                });
                outcomes.reduce(|a, b| a || b)
            }
            _ => None,
        }
    }

    /// `item`'s output text when the item is exactly its spec form
    /// ([`canonical_builtin_output`]); `None` when it is not.
    fn spec_text(item: &Value) -> Option<String> {
        let spec = canonical_builtin_output(item)?;
        if spec != without_nulls(item) {
            return None;
        }
        Some(match spec.get("output") {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Array(chunks)) => shell_output_text(chunks),
            _ => String::new(),
        })
    }

    /// What the inbound guardrail reads of `item`: a spec-form item's output
    /// text, with each chunk's `created_by` (the console shows the text alone);
    /// any other
    /// item whole, as its JSON — but for its ids, and for the `role` and
    /// `content` of one carrying a `role`, which the conversion reads as a message of their
    /// own, screened or not by that role as any message is — so no field
    /// beyond the spec form goes unread. `None` when a spec-form item holds no
    /// text. Deliberately NOT read, in any form: its ids (`call_id`, `id`, a
    /// program `caller_id`). The
    /// model or the client writes them, not the tool, and a withhold could
    /// not take them away without unpairing the output from its call: a
    /// finding there would be recorded as withheld and still be sent. Locked
    /// by `a_field_beyond_the_spec_form_is_read_whole`.
    pub fn screen_text(&self, item: &Value) -> Option<String> {
        let mut own = without_message(item);
        let Some(text) = Self::spec_text(&own) else {
            // Read whole — but for what a withhold keeps as it came.
            if let Some(obj) = own.as_object_mut() {
                for field in kept_fields(item) {
                    obj.remove(field);
                }
                if let Some(caller) = obj.get_mut("caller").and_then(Value::as_object_mut)
                    && caller.get("caller_id").is_some_and(Value::is_string)
                {
                    caller.remove("caller_id");
                }
            }
            return Some(own.to_string());
        };
        // A chunk's `created_by` is no part of the pairing, and a withhold
        // drops it: it is read with the streams.
        let created_by = own
            .get("output")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("created_by").and_then(Value::as_str));
        let read: Vec<&str> = std::iter::once(text.as_str()).chain(created_by).filter(|s| !s.is_empty()).collect();
        (!read.is_empty()).then(|| read.join("\n"))
    }

    /// Whether `item` is exactly its spec form, so the inbound guardrail reads
    /// its output's text and not the whole item ([`Self::screen_text`]).
    pub fn is_spec_form(item: &Value) -> bool {
        Self::spec_text(&without_message(item)).is_some()
    }

    /// Whether it answers a shell call the server ran in its hosted container
    /// (`hosted`: [`hosted_shell_call_ids`]) — like that call, not the
    /// client's.
    pub fn is_hosted(&self, hosted: &std::collections::HashSet<String>) -> bool {
        self.builtin == domain::ClientBuiltin::Shell && hosted.contains(&self.call_id)
    }
}

/// The fields of a built-in output `item` a withhold keeps as they came, and
/// the inbound guardrail so does not read: its string ids (`call_id`, `id`),
/// which pair it with its call, and a string `role` with a string `content`,
/// which the conversion reads as a message of their own, screened or not by
/// that role as any message is.
fn kept_fields(item: &Value) -> Vec<&'static str> {
    let string = |field: &str| item.get(field).is_some_and(Value::is_string);
    let mut kept: Vec<&'static str> = ["call_id", "id"].into_iter().filter(|id| string(id)).collect();
    if string("role") {
        kept.push("role");
        if string("content") {
            kept.push("content");
        }
    }
    kept
}

/// `item` without the message the conversion reads of it ([`kept_fields`]: a
/// string `role` and a string `content`).
fn without_message(item: &Value) -> Value {
    let mut own = item.clone();
    if let Some(obj) = own.as_object_mut() {
        for field in kept_fields(item).into_iter().filter(|f| matches!(*f, "role" | "content")) {
            obj.remove(field);
        }
    }
    own
}

/// The call ids of the shell calls among `items` the server runs in a hosted
/// container ([`domain::ClientBuiltin::is_hosted_shell`]); the last shell call
/// under an id decides.
pub(crate) fn hosted_shell_call_ids(items: &[Value]) -> std::collections::HashSet<String> {
    let mut hosted = std::collections::HashSet::new();
    for item in items {
        let Some(id) = item.get("call_id").and_then(Value::as_str).filter(|id| !id.is_empty()) else {
            continue;
        };
        if domain::ClientBuiltin::is_hosted_shell(item) {
            hosted.insert(id.to_string());
        } else if domain::ClientBuiltin::of_item(item) == Some(domain::ClientBuiltin::Shell) {
            hosted.remove(id);
        }
    }
    hosted
}

/// A list of output parts' text, joined (`input_text`, …; a part with no text
/// is not read).
fn parts_text(parts: &[Value]) -> String {
    parts.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect()
}

/// A built-in tool's output `item` in its spec form, holding nothing else: its
/// `type`, its `call_id` and `id` when strings, its
/// `status` when one its tool's spec gives, its `caller` (direct, or a program
/// by its id) where its tool has one, a shell output's `max_output_length`,
/// and an `output` that is a string, a shell output's list of chunks holding
/// only string `stdout` / `stderr` / `created_by` and an `outcome` that is an
/// exit with its code or a timeout, or absent; `None` when the output has no
/// spec form.
fn canonical_builtin_output(item: &Value) -> Option<Value> {
    let output = item.get("output").cloned();
    let kind = item.get("type").and_then(Value::as_str)?;
    let shell = kind == "shell_call_output";
    let mut out = serde_json::Map::new();
    out.insert("type".to_string(), item.get("type")?.clone());
    // A local shell output names its call by `id` alone.
    let ids: &[&str] = if kind == "local_shell_call_output" { &["id"] } else { &["call_id", "id"] };
    for id in ids {
        if let Some(v) = item.get(*id).filter(|v| v.is_string()) {
            out.insert(id.to_string(), v.clone());
        }
    }
    let statuses: &[&str] = if kind == "apply_patch_call_output" {
        &["completed", "failed"]
    } else {
        &["in_progress", "completed", "incomplete"]
    };
    if let Some(status) = item.get("status").filter(|s| s.as_str().is_some_and(|s| statuses.contains(&s))) {
        out.insert("status".to_string(), status.clone());
    }
    // Who called it — directly, or a program by its id — on the tools whose
    // output names one.
    let caller = item.get("caller").filter(|_| kind != "local_shell_call_output").and_then(|c| {
        match c.get("type").and_then(Value::as_str)? {
            "direct" => Some(serde_json::json!({"type": "direct"})),
            "program" => Some(serde_json::json!({"type": "program", "caller_id": c.get("caller_id").filter(|id| id.is_string())?})),
            _ => None,
        }
    });
    if let Some(caller) = caller {
        out.insert("caller".to_string(), caller);
    }
    if shell && let Some(max) = item.get("max_output_length").filter(|m| m.is_u64()) {
        out.insert("max_output_length".to_string(), max.clone());
    }
    match output {
        None | Some(Value::Null) => {}
        Some(Value::String(text)) => {
            out.insert("output".to_string(), Value::String(text));
        }
        Some(Value::Array(chunks)) if shell => {
            let spec = chunks.iter().map(spec_chunk).collect::<Option<Vec<_>>>()?;
            out.insert("output".to_string(), Value::Array(spec));
        }
        Some(_) => return None,
    }
    Some(Value::Object(out))
}

/// A shell output chunk in its spec form: its string `stdout`, `stderr` and
/// `created_by` (on OpenAI's own output chunks, which a stateless client
/// echoes) and its spec `outcome` ([`spec_outcome`]), holding nothing else;
/// `None` when it is not an object or its `outcome` has no spec form.
fn spec_chunk(chunk: &Value) -> Option<Value> {
    chunk.as_object()?;
    let mut c = serde_json::Map::new();
    for field in ["stdout", "stderr", "created_by"] {
        if let Some(v) = chunk.get(field).filter(|v| v.is_string()) {
            c.insert(field.to_string(), v.clone());
        }
    }
    if let Some(o) = chunk.get("outcome").filter(|o| !o.is_null()) {
        c.insert("outcome".to_string(), spec_outcome(o)?);
    }
    Some(Value::Object(c))
}

/// `value` with every `null` member dropped, at every depth: a field the spec
/// lets be `null` is a field not sent.
fn without_nulls(value: &Value) -> Value {
    match value {
        Value::Object(o) => Value::Object(
            o.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), without_nulls(v))).collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(without_nulls).collect()),
        other => other.clone(),
    }
}

/// A shell chunk's `outcome` in its spec form — an exit with its code, or a
/// timeout — holding nothing else; `None` when it is neither.
fn spec_outcome(o: &Value) -> Option<Value> {
    match o.get("type").and_then(Value::as_str)? {
        "exit" => Some(serde_json::json!({"type": "exit", "exit_code": o.get("exit_code").filter(|c| c.is_number())?})),
        "timeout" => Some(serde_json::json!({"type": "timeout"})),
        _ => None,
    }
}

/// Write `text` as a built-in tool's whole `output`: a string where it was a
/// string or is not a shell list; a shell list keeps one chunk per chunk it had
/// — `text` in the first chunk's `stdout`, every other stream empty, each
/// chunk's spec `outcome` kept (none is made up) — and nothing else.
fn write_whole_output(item: &mut Value, text: String) {
    let shell_list = item.get("type").and_then(Value::as_str) == Some("shell_call_output")
        && item.get("output").is_some_and(Value::is_array);
    item["output"] = if shell_list {
        let mut text = Some(text);
        let chunks = item["output"].as_array().map(Vec::as_slice).unwrap_or_default();
        let written: Vec<Value> = chunks
            .iter()
            .map(|c| {
                let mut chunk = serde_json::json!({"stdout": text.take().unwrap_or_default(), "stderr": ""});
                if let Some(outcome) = c.get("outcome").and_then(spec_outcome) {
                    chunk["outcome"] = outcome;
                }
                chunk
            })
            .collect();
        match text {
            Some(text) => serde_json::json!([{"stdout": text, "stderr": ""}]),
            None => Value::Array(written),
        }
    } else {
        Value::String(text)
    };
}

/// Withhold a built-in tool's whole output `item` as the inbound guardrail
/// does, with `text` in its place ([`write_whole_output`]), the item becoming
/// its spec form ([`canonical_builtin_output`]) with what the guardrail did
/// not read ([`kept_fields`]) — every other field gone.
pub(crate) fn replace_builtin_output(item: &mut Value, text: String) {
    write_whole_output(item, text);
    if let Some(mut spec) = canonical_builtin_output(item) {
        // What was not read stays as it came: the ids, so the output still
        // answers its call, and the conversion's message, so the request's
        // other messages keep their anchors.
        for field in kept_fields(item) {
            spec[field] = item[field].clone();
        }
        *item = spec;
    }
}

/// A result a tool the SERVER ran left in a request's history — what a stateless
/// client sends back, and a client can forge: the model reads it as the
/// tool's. A closed list by item type; no claim about any other (a Responses
/// `mcp_list_tools`, a `tool_search_output`; a Gemini part has its own list,
/// [`gemini_server_run_fields`]). The JSON pointers, from the item, to what
/// holds it — a Responses item's or an Anthropic block's fields — the call
/// beside it left out (`arguments`, `code`, `queries`): that is the model's.
/// `None` for anything else, a client-run tool's result among them
/// ([`BuiltinOutput`], a `tool_result`).
fn server_run_fields(item: &Value) -> Option<&'static [&'static str]> {
    let kind = item.get("type").and_then(Value::as_str)?;
    Some(match kind {
        "mcp_call" => &["/output", "/error"],
        "code_interpreter_call" => &["/outputs"],
        "file_search_call" => &["/results"],
        "mcp_approval_response" => &["/reason"],
        "computer_call_output" => &["/output", "/acknowledged_safety_checks"],
        // Anthropic's server tools, each `<tool>_tool_result` with a `content`
        // (a client tool's plain `tool_result` is no such type).
        // A search a client supplies as a block, the model reading it as text.
        "search_result" => &["/content", "/title"],
        other if other.ends_with("_tool_result") => &["/content"],
        _ => return None,
    })
}

/// A Gemini part holding a result of a tool the server ran: a
/// `codeExecutionResult`'s `output` (the code's stdout or error), a
/// `toolResponse`'s `response` (a built-in tool's output), under either
/// proto3 spelling — every spelling's pointer, so a part carrying two has each
/// read (a pointer the part does not hold reads nothing). Their objects' other
/// members (`outcome`, `id`, `toolType`) say how it ended and which call it
/// answers; the call beside it (`executableCode`, `toolCall`) is the model's.
/// Read on the Gemini path alone: another protocol's item carrying such a
/// member is none.
fn gemini_server_run_fields(part: &Value) -> Option<&'static [&'static str]> {
    const RESULTS: &[&str] = &[
        "/codeExecutionResult/output",
        "/code_execution_result/output",
        "/toolResponse/response",
        "/tool_response/response",
    ];
    ["codeExecutionResult", "code_execution_result", "toolResponse", "tool_response"]
        .iter()
        .any(|member| part.get(*member).is_some_and(Value::is_object))
        .then_some(RESULTS)
}

/// Whether a key of a server-run result names no text: an id, a kind, a link,
/// a status, or bytes the model does not read as text.
fn is_structural_key(key: &str) -> bool {
    key.starts_with("encrypted_")
        || matches!(
            key,
            "type" | "id" | "call_id" | "tool_use_id" | "tool_name" | "file_id" | "file_type" | "url" | "image_url" | "media_type" | "error_code"
                | "code" | "page_age" | "retrieved_at" | "status" | "cache_control"
        )
}

/// Every string a server-run result holds as text, in order. A base64 source's
/// `data` is bytes, not text. Deliberately NOT a claim about those fields, ids
/// or links: a withhold could not take them away without breaking the item.
fn visit_text_leaves(value: &mut Value, visit: &mut impl FnMut(&mut String)) {
    match value {
        Value::String(text) if !text.is_empty() => visit(text),
        Value::Array(items) => items.iter_mut().for_each(|v| visit_text_leaves(v, visit)),
        Value::Object(obj) => {
            let bytes = obj.get("type").and_then(Value::as_str) == Some("base64");
            for (key, v) in obj.iter_mut() {
                if !is_structural_key(key) && !(bytes && key == "data") {
                    visit_text_leaves(v, visit);
                }
            }
        }
        _ => {}
    }
}

/// The result [`server_run_fields`] names, as the inbound guardrail reads it:
/// its strings, by line. `None` when `item` holds none, or is no such result.
pub fn server_run_text(item: &Value) -> Option<String> {
    read_held(item, server_run_fields(item)?, visit_item_text)
}

/// Write `text` over every string [`server_run_text`] read: none of the original
/// stays, and no field the spec requires goes empty. Everything else — the ids,
/// the call — stays as it came.
pub(crate) fn set_server_run_text(item: &mut Value, text: &str) {
    if let Some(fields) = server_run_fields(item) {
        write_held(item, fields, text, visit_item_text);
    }
}

/// Whether `item` is a server-run result ([`server_run_fields`]).
pub fn is_server_run_result(item: &Value) -> bool {
    server_run_fields(item).is_some()
}

/// The call a server-run result answers, for the finding that names it.
pub fn server_run_call_id(item: &Value) -> String {
    call_id_in(item)
}

/// A Gemini part's server-run result ([`gemini_server_run_fields`]): EVERY
/// string under it, by line. A `toolResponse.response` is an object whose keys
/// the client picks, so no key name says it holds no text (an item's results
/// have keys their provider fixes, [`is_structural_key`]).
pub fn gemini_server_run_text(part: &Value) -> Option<String> {
    read_held(part, gemini_server_run_fields(part)?, visit_every_string)
}

/// [`set_server_run_text`] for a Gemini part.
pub(crate) fn set_gemini_server_run_text(part: &mut Value, text: &str) {
    if let Some(fields) = gemini_server_run_fields(part) {
        write_held(part, fields, text, visit_every_string);
    }
}

/// Whether a Gemini part holds a server-run result ([`gemini_server_run_fields`]).
pub fn is_gemini_server_run_result(part: &Value) -> bool {
    gemini_server_run_fields(part).is_some()
}

/// The call a Gemini part's server-run result answers: the `id` inside the
/// first of its result objects that names one.
pub fn gemini_server_run_call_id(part: &Value) -> String {
    gemini_server_run_fields(part)
        .into_iter()
        .flatten()
        .filter_map(|pointer| pointer.rsplit_once('/'))
        .filter_map(|(object, _)| part.pointer(object))
        .map(call_id_in)
        .find(|id| !id.is_empty())
        .unwrap_or_default()
}

/// [`visit_text_leaves`] as a [`Visitor`].
fn visit_item_text(value: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    visit_text_leaves(value, &mut |text: &mut String| visit(text));
}

/// Every non-empty string under `value`, in order, whatever its key.
fn visit_every_string(value: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    match value {
        Value::String(text) if !text.is_empty() => visit(text),
        Value::Array(items) => items.iter_mut().for_each(|v| visit_every_string(v, visit)),
        Value::Object(obj) => obj.values_mut().for_each(|v| visit_every_string(v, visit)),
        _ => {}
    }
}

/// How a reader walks the strings under one of its fields.
type Visitor = fn(&mut Value, &mut dyn FnMut(&mut String));

fn read_held(item: &Value, fields: &[&str], walk: Visitor) -> Option<String> {
    let mut own = item.clone();
    let mut read = Vec::new();
    for field in fields {
        if let Some(v) = own.pointer_mut(field) {
            walk(v, &mut |text| read.push(text.clone()));
        }
    }
    (!read.is_empty()).then(|| read.join("\n"))
}

fn write_held(item: &mut Value, fields: &[&str], text: &str, walk: Visitor) {
    for field in fields {
        if let Some(v) = item.pointer_mut(field) {
            walk(v, &mut |leaf| *leaf = text.to_string());
        }
    }
}

fn call_id_in(held: &Value) -> String {
    ["call_id", "tool_use_id", "approval_request_id", "id"]
        .into_iter()
        .find_map(|key| held.get(key).and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

/// Write `text` over a call output's `output` as a result rule writes it: a
/// shell output's chunks through [`set_shell_output_text`]; a list of parts —
/// the first text part takes it, the other text parts go, every part with no
/// text is kept; anything else becomes the string.
fn set_output_text(item: &mut Value, text: String) {
    let shell = item.get("type").and_then(Value::as_str) == Some("shell_call_output");
    match item.get_mut("output") {
        Some(Value::Array(chunks)) if shell => set_shell_output_text(chunks, text),
        Some(Value::Array(parts)) => {
            let mut text = Some(text);
            parts.retain_mut(|p| match p.get("text").and_then(Value::as_str) {
                None => true,
                Some(_) => text.take().is_some_and(|text| {
                    p["text"] = Value::String(text);
                    true
                }),
            });
            if let Some(text) = text {
                parts.insert(0, serde_json::json!({"type": "input_text", "text": text}));
            }
        }
        _ => {
            if let Some(obj) = item.as_object_mut() {
                obj.insert("output".to_string(), Value::String(text));
            }
        }
    }
}

/// Extract tool_result content as a single text string for redaction.
/// For block-list content, concatenates all text blocks (image/document blocks
/// are ignored by the redactor — regex rules only apply to text).
fn tool_result_content_as_text(c: Option<&ToolResultContent>) -> String {
    match c {
        Some(ToolResultContent::Text(t)) => t.clone(),
        Some(ToolResultContent::Blocks(blocks)) => blocks
            .iter()
            .filter_map(|b| match b {
                ToolResultBlock::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        None => String::new(),
    }
}

/// Request-body fields only the gateway may set on an upstream request.
///
/// `priority` is vLLM's scheduling priority (lower runs first): a client that
/// sets it jumps every other caller's queue on a server started with
/// `--scheduling-policy priority`. `kv_transfer_params` steers vLLM's
/// disaggregated KV transfer and may name a remote host to pull from. Both are
/// removed from every client body, on every forward path, and never
/// reintroduced from the client's copy.
///
/// A DENYlist on purpose: an allowlist would break the legitimate engine
/// extras clients do send (`chat_template_kwargs`, …). `cache_salt` is not
/// here — a client salt only isolates the client's own prefix cache.
pub const GATEWAY_OWNED_WIRE_FIELDS: &[&str] = &["priority", "kv_transfer_params"];

/// Remove every [`GATEWAY_OWNED_WIRE_FIELDS`] member from a JSON object body,
/// returning what was removed. A non-object leaves nothing to remove.
pub fn strip_gateway_owned_json(body: &mut Value) -> Vec<(&'static str, Value)> {
    let Some(obj) = body.as_object_mut() else {
        return Vec::new();
    };
    GATEWAY_OWNED_WIRE_FIELDS
        .iter()
        .filter_map(|&field| obj.remove(field).map(|v| (field, v)))
        .collect()
}

/// A client request's own conversation, kept ahead of the turns the gateway
/// appends when it re-renders that request in the client's own protocol (a
/// substitution round, the mixed-pending splice).
///
/// The re-render goes through the domain, which has no field for what a
/// block carries beyond what it models (a Gemini clip's `videoMetadata`, a
/// tool result's `toolset_name`). The client's items are sent instead of their
/// rendering — exactly what a same-protocol forward of the request sends — and
/// only the appended turns come from the domain. `rendered` holds a digest of
/// each item of the domain read from the request, rendered before anything was
/// appended: the items of a later rendering past its length are the appended
/// turns.
pub struct OwnConversation {
    conversation: &'static str,
    system: Option<&'static str>,
    items: Vec<Value>,
    system_value: Option<Value>,
    rendered: Vec<String>,
}

impl OwnConversation {
    /// The conversation `client` sent, beside `rendered` — the domain read from
    /// it, rendered for the client's own protocol. `None` when either side has
    /// no conversation array (a Responses `input` given as one string carries
    /// nothing a rendering loses).
    pub fn of(client: &ApiRequest, rendered: &[u8]) -> Option<Self> {
        let (conversation, system) = client.conversation_keys();
        let Some(Value::Object(mut own)) = client.wire_value() else { return None };
        let Value::Array(mut items) = own.remove(conversation)? else { return None };
        // A Gemini content may leave its role unset in a single-turn request;
        // once the gateway's turns follow it, it is the user's turn it was read as.
        if let ApiRequest::GoogleGemini(_) = client {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                item.entry("role").or_insert_with(|| Value::from("user"));
            }
        }
        let Ok(Value::Object(mut from_domain)) = serde_json::from_slice::<Value>(rendered) else { return None };
        let Value::Array(rendered) = from_domain.remove(conversation)? else { return None };
        let rendered = rendered.iter().map(crate::api::domain_request::json_digest::Hashable::sha256_hex).collect();
        Some(Self { conversation, system, items, system_value: system.and_then(|k| own.remove(k)), rendered })
    }

    /// `body` — a later rendering of the same domain, with the gateway's turns
    /// appended — with the client's own items (and system channel, which goes
    /// with them) in place of their rendering. `None` when `body` does not open
    /// with the rendering [`Self::of`] was given: an appended turn was merged
    /// into the client's last item, which then cannot be sent as the client
    /// wrote it, and the domain's rendering stands (logged: what the domain does
    /// not model is then not sent).
    pub fn keep_in(&self, body: &[u8]) -> Option<Bytes> {
        use crate::api::domain_request::json_digest::Hashable;
        let Ok(Value::Object(mut body)) = serde_json::from_slice::<Value>(body) else { return None };
        let Some(Value::Array(all)) = body.get_mut(self.conversation) else { return None };
        if all.len() < self.rendered.len() || all.iter().zip(&self.rendered).any(|(item, digest)| item.sha256_hex() != *digest) {
            tracing::warn!(
                conversation = self.conversation,
                "re-render: an appended turn changed the client's own items; they go as the domain renders them"
            );
            return None;
        }
        let appended = all.split_off(self.rendered.len());
        *all = self.items.iter().cloned().chain(appended).collect();
        if let Some(key) = self.system {
            match &self.system_value {
                Some(v) => {
                    body.insert(key.to_string(), v.clone());
                }
                None => {
                    body.remove(key);
                }
            }
        }
        serde_json::to_vec(&Value::Object(body)).ok().map(Bytes::from)
    }
}

/// Top-level API request — dispatched by API version.
#[derive(Debug, Clone)]
pub enum ApiRequest {
    ChatCompletions(ChatCompletionsRequest),
    Responses(ResponsesRequest),
    AnthropicMessages(MessagesRequest),
    GoogleGemini(GeminiRequest),
}

/// Why a Responses body that names no `model` or no `input` is refused, in
/// words the client can act on. The spec makes both optional — a stored
/// `prompt` template or a `conversation` may supply them — but the gateway
/// routes by the model and its guardrails and audit read the input, so a
/// prompt or conversation held by the provider does not run through it.
/// `None` for a body that names both (its error is some other one).
fn responses_member_missing(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    let missing: Vec<&str> =
        ["model", "input"].into_iter().filter(|key| object.get(*key).is_none_or(Value::is_null)).collect();
    if missing.is_empty() {
        return None;
    }
    Some(format!(
        "a Responses request through this gateway must carry {}: a stored prompt or conversation the provider \
         fills in is not supported, because the gateway routes by the model and its guardrails and audit read the input",
        missing.iter().map(|k| format!("`{k}`")).collect::<Vec<_>>().join(" and "),
    ))
}

impl ApiRequest {
    /// The request as its wire JSON — what a same-protocol forward sends.
    pub fn wire_value(&self) -> Option<Value> {
        match self {
            Self::ChatCompletions(r) => serde_json::to_value(r),
            Self::Responses(r) => responses_wire(r),
            Self::AnthropicMessages(r) => serde_json::to_value(r),
            Self::GoogleGemini(r) => serde_json::to_value(r),
        }
        .ok()
    }

    /// The key holding this request's conversation, and the key of its system
    /// channel where that is not a conversation item. One table, read by every
    /// re-render that keeps the client's own conversation or parameters.
    pub fn conversation_keys(&self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::ChatCompletions(_) => ("messages", None),
            Self::Responses(_) => ("input", Some("instructions")),
            Self::AnthropicMessages(_) => ("messages", Some("system")),
            Self::GoogleGemini(_) => ("contents", Some("systemInstruction")),
        }
    }

    /// Parse a raw request body into the appropriate domain type.
    pub fn parse(api_version: ApiVersion, body: &Bytes) -> Result<Self, AppError> {
        match api_version {
            ApiVersion::ChatCompletions => {
                let req: ChatCompletionsRequest = serde_json::from_slice(body)
                    .map_err(|e| AppError::BadRequest(format!("invalid JSON: {e}")))?;
                Ok(Self::ChatCompletions(req))
            }
            ApiVersion::Responses => {
                let mut req: ResponsesRequest = serde_json::from_slice(body).map_err(|e| {
                    AppError::BadRequest(responses_member_missing(body).unwrap_or_else(|| format!("invalid JSON: {e}")))
                })?;
                // Every reader sees a namespace's members as plain tools.
                namespaces::flatten(&mut req).map_err(|e| match e {
                    namespaces::FlattenError::Collision(name) => AppError::BadRequest(format!(
                        "two tools would reach the model as `{name}`: a namespace member's name joined to its namespace (`<namespace>__<name>`) must not equal another tool's"
                    )),
                    namespaces::FlattenError::Malformed => AppError::BadRequest(
                        "a `namespace` tool needs a `name` and at least one named member in `tools`".into(),
                    ),
                })?;
                Ok(Self::Responses(req))
            }
            ApiVersion::AnthropicMessages => {
                let req: MessagesRequest = serde_json::from_slice(body)
                    .map_err(|e| AppError::BadRequest(format!("invalid JSON: {e}")))?;
                Ok(Self::AnthropicMessages(req))
            }
            ApiVersion::GoogleGemini => {
                let req: GeminiRequest = serde_json::from_slice(body)
                    .map_err(|e| AppError::BadRequest(format!("invalid JSON: {e}")))?;
                Ok(Self::GoogleGemini(req))
            }
        }
    }

    /// Serialize the domain request back to JSON bytes.
    pub fn serialize(&self) -> Result<Bytes, AppError> {
        let json = match self {
            Self::ChatCompletions(req) => serde_json::to_vec(req),
            Self::Responses(req) => responses_wire(req).and_then(|v| serde_json::to_vec(&v)),
            Self::AnthropicMessages(req) => serde_json::to_vec(req),
            Self::GoogleGemini(req) => serde_json::to_vec(req),
        }
        .map_err(|e| AppError::Internal(format!("serialize error: {e}")))?;
        Ok(Bytes::from(json))
    }

    /// Get the model name from the request.
    pub fn model(&self) -> &str {
        match self {
            Self::ChatCompletions(req) => &req.model,
            Self::Responses(req) => &req.model,
            Self::AnthropicMessages(req) => &req.model,
            Self::GoogleGemini(req) => &req.model,
        }
    }

    /// Set the model name on the request.
    pub fn set_model(&mut self, model: String) {
        match self {
            Self::ChatCompletions(req) => req.model = model,
            Self::Responses(req) => req.model = model,
            Self::AnthropicMessages(req) => req.model = model,
            Self::GoogleGemini(req) => req.model = model,
        }
    }

    /// How many answers a client asked for in one stream (Chat `n`, Gemini
    /// `candidateCount`; 1 by default). The stream parser reads each chunk's
    /// first choice or candidate, so with several its finish is whichever
    /// finishes first.
    pub fn chat_choices(&self) -> u32 {
        match self {
            Self::ChatCompletions(req) => req.n.unwrap_or(1).max(1),
            Self::GoogleGemini(req) => {
                req.generation_config.as_ref().and_then(|g| g.candidate_count).unwrap_or(1).max(1)
            }
            _ => 1,
        }
    }

    /// Whether a Chat Completions client asked for the stream's usage
    /// (`stream_options.include_usage: true`) — read before the request phase,
    /// which asks the upstream for it on the gateway's own account. `false`
    /// for every other protocol, where usage is not optional.
    pub fn chat_usage_asked(&self) -> bool {
        match self {
            Self::ChatCompletions(req) => req
                .stream_options
                .as_ref()
                .and_then(|o| o.get("include_usage"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            _ => false,
        }
    }

    /// Lower every output cap the client set above `limit` to it, and name
    /// each one lowered with the value the client sent. Every field the
    /// client's protocol caps output with is read: a Chat client may send
    /// `max_completion_tokens`, `max_tokens` (deprecated), or both.
    pub fn clamp_output_caps(&mut self, limit: u32) -> Vec<(&'static str, u32)> {
        let mut clamped = Vec::new();
        let mut clamp = |field: &'static str, cap: &mut u32| {
            if *cap > limit {
                clamped.push((field, *cap));
                *cap = limit;
            }
        };
        match self {
            Self::ChatCompletions(req) => {
                if let Some(cap) = req.max_completion_tokens.as_mut() {
                    clamp("max_completion_tokens", cap);
                }
                if let Some(cap) = req.max_tokens.as_mut() {
                    clamp("max_tokens", cap);
                }
            }
            Self::Responses(req) => {
                if let Some(cap) = req.max_output_tokens.as_mut() {
                    clamp("max_output_tokens", cap);
                }
            }
            Self::AnthropicMessages(req) => clamp("max_tokens", &mut req.max_tokens),
            Self::GoogleGemini(req) => {
                if let Some(cap) = req.generation_config.as_mut().and_then(|gc| gc.max_output_tokens.as_mut()) {
                    clamp("generationConfig.maxOutputTokens", cap);
                }
            }
        }
        clamped
    }

    /// Collect tool function names from the request (if any tools are defined).
    pub fn tool_names(&self) -> Vec<&str> {
        match self {
            Self::ChatCompletions(req) => req
                .tools
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter_map(crate::api::domain::Tool::function_name)
                .collect(),
            Self::Responses(req) => req
                .tools
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter_map(crate::api::domain::Tool::function_name)
                .collect(),
            Self::AnthropicMessages(req) => req
                .tools
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(AnthropicTool::label)
                .collect(),
            Self::GoogleGemini(req) => req
                .tools
                .as_deref()
                .unwrap_or_default()
                .iter()
                .flat_map(|t| {
                    t.function_declarations
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .map(|f| f.name.as_str())
                })
                .collect(),
        }
    }

    /// Walk the tool definitions and return `(name, server_type)` tuples in
    /// source-position order. `server_type` is `Some(...)` only for native
    /// server-tool definitions (Anthropic `web_search_20250305`, OpenAI
    /// Responses `web_search_preview`, etc.) — function-tools always return
    /// `None`. Used by the tool-policy walker to pivot the field-profile
    /// resolver onto the `ServerType` tier so server-tools canonicalise to
    /// `tool_id="web_search"` regardless of the wire `name`.
    ///
    /// OpenAI Responses native server-tools ship without a `function` block
    /// (`{"type": "web_search_preview", "max_uses": 5}`). For those, the
    /// reported wire "name" is the `type` string itself — that's what
    /// `substitute_tools` will key the rewrite on.
    pub fn tool_definitions_with_server_type(&self) -> Vec<(String, Option<String>)> {
        match self {
            Self::ChatCompletions(req) => req
                .tools
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|t| t.function_name().is_some() || t.server_type().is_some())
                .map(|t| (t.label().to_string(), t.server_type().map(String::from)))
                .collect(),
            Self::Responses(req) => req
                .tools
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|t| t.function_name().is_some() || t.server_type().is_some())
                .map(|t| (t.label().to_string(), t.server_type().map(String::from)))
                .collect(),
            Self::AnthropicMessages(req) => req
                .tools
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|t| (t.label().to_string(), t.server_type().map(String::from)))
                .collect(),
            Self::GoogleGemini(req) => req
                .tools
                .as_deref()
                .unwrap_or_default()
                .iter()
                .flat_map(|t| {
                    t.function_declarations
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .map(|f| (f.name.clone(), None))
                })
                .collect(),
        }
    }

    /// The client protocol the request is in.
    pub fn api_version(&self) -> ApiVersion {
        match self {
            Self::ChatCompletions(_) => ApiVersion::ChatCompletions,
            Self::Responses(_) => ApiVersion::Responses,
            Self::AnthropicMessages(_) => ApiVersion::AnthropicMessages,
            Self::GoogleGemini(_) => ApiVersion::GoogleGemini,
        }
    }

    /// Whether streaming is requested.
    pub fn is_streaming(&self) -> bool {
        match self {
            Self::ChatCompletions(req) => req.stream.unwrap_or(false),
            Self::Responses(req) => req.stream.unwrap_or(false),
            Self::AnthropicMessages(req) => req.stream.unwrap_or(false),
            Self::GoogleGemini(req) => req.stream.unwrap_or(false),
        }
    }

    /// Whether the request asked for `json_schema`-constrained structured
    /// output. Drives JSON healing of the response's text content. Mirrors the
    /// per-protocol normalization in `DomainRequest`'s `response_format` field.
    /// Anthropic Messages has no native structured-output format, so it is
    /// always false.
    pub fn wants_json_schema(&self) -> bool {
        match self {
            Self::ChatCompletions(req) => req
                .response_format
                .as_ref()
                .is_some_and(|rf| rf.r#type == "json_schema"),
            Self::Responses(req) => {
                req.extra
                    .get("text")
                    .and_then(|t| t.get("format"))
                    .and_then(|f| f.get("type"))
                    .and_then(|t| t.as_str())
                    == Some("json_schema")
            }
            Self::AnthropicMessages(_) => false,
            Self::GoogleGemini(req) => req
                .generation_config
                .as_ref()
                .is_some_and(|gc| {
                    gc.response_mime_type.as_deref() == Some("application/json")
                        && (gc.response_schema.is_some() || gc.response_json_schema.is_some())
                }),
        }
    }

    /// Remove every [`GATEWAY_OWNED_WIRE_FIELDS`] member the client put in the
    /// body, returning what was removed (for the audit record).
    ///
    /// Runs once, at the start of the request phase: after the audit has
    /// captured what the client sent and before scripts, presets or any target
    /// is chosen, so every forward built from this request — the primary, a
    /// failover, a substitution round — and the response-cache key see the
    /// body without them. Gemini's wire struct keeps no unknown field, so there
    /// is nothing to remove there.
    pub fn strip_gateway_owned_fields(&mut self) -> Vec<(&'static str, Value)> {
        let extra = match self {
            Self::ChatCompletions(req) => &mut req.extra,
            Self::Responses(req) => &mut req.extra,
            Self::AnthropicMessages(req) => &mut req.extra,
            Self::GoogleGemini(_) => return Vec::new(),
        };
        GATEWAY_OWNED_WIRE_FIELDS
            .iter()
            .filter_map(|&field| extra.remove(field).map(|v| (field, v)))
            .collect()
    }

    /// Restore this client request's own parameters onto `translated` — a body
    /// the substitution agent loop re-translated from the domain for `target`.
    ///
    /// The domain carries the conversation (which is where the loop splices the
    /// intercepted tool call and its result) but not every parameter the client
    /// set: the `extra` catch-all and the typed knobs it lifts (`seed`, `n`,
    /// `logit_bias`, …) are not re-emitted by a translation. Round 1 forwarded them, so without this every later round
    /// would be answered under different settings. The result is the client's
    /// request with only the conversation-carrying keys (and `model`,
    /// `stream`) taken from the translation.
    ///
    /// Call it on the POST-phase request, so what the request phase removed
    /// (the gateway-owned fields) stays removed. Returns `None` when `target`
    /// is not the client's protocol — a translated pair carries no client
    /// extra on any round — or either side is not a JSON object.
    pub fn carry_knobs_onto(&self, translated: &[u8], target: ApiVersion) -> Option<Bytes> {
        self.carry_knobs_onto_with(translated, target, |_| {})
    }

    /// [`Self::carry_knobs_onto`], letting the caller adjust the restored body
    /// in the same pass, before it is serialized.
    pub fn carry_knobs_onto_with(
        &self,
        translated: &[u8],
        target: ApiVersion,
        adjust: impl FnOnce(&mut serde_json::Map<String, Value>),
    ) -> Option<Bytes> {
        // A Gemini request has no parameter the domain does not carry back.
        if target != self.api_version() || target == ApiVersion::GoogleGemini {
            return None;
        }
        let (messages, system) = self.conversation_keys();
        let conversation = [Some(messages), system, Some("model"), Some("stream")];
        let Some(Value::Object(mut body)) = self.wire_value() else { return None };
        let Ok(Value::Object(from_domain)) = serde_json::from_slice::<Value>(translated) else {
            return None;
        };
        for key in conversation.into_iter().flatten() {
            match from_domain.get(key) {
                Some(v) => {
                    body.insert(key.to_string(), v.clone());
                }
                None => {
                    body.remove(key);
                }
            }
        }
        adjust(&mut body);
        serde_json::to_vec(&Value::Object(body)).ok().map(Bytes::from)
    }

    /// Remove the tools the predicate names. It is asked about each by what it
    /// is called and, for a tool the provider runs, its type
    /// (`web_search_preview`): such a tool may declare no name, and a rule
    /// reaches it by its type. Returns the names of the removed tools.
    pub fn remove_tools(&mut self, should_remove: impl FnMut(&str, Option<&str>) -> bool) -> Vec<String> {
        self.walk_tool_removal(should_remove, true)
    }

    /// The names [`Self::remove_tools`] would remove with this predicate, read
    /// by the same walk and left in place — what an observing tool policy
    /// records, named exactly as enforcing it removes.
    pub fn tools_remove_would_take(&mut self, should_remove: impl FnMut(&str, Option<&str>) -> bool) -> Vec<String> {
        self.walk_tool_removal(should_remove, false)
    }

    /// One walk over the declarations for both: `apply` removes what the
    /// predicate names, otherwise it only lists it.
    fn walk_tool_removal(
        &mut self,
        mut should_remove: impl FnMut(&str, Option<&str>) -> bool,
        apply: bool,
    ) -> Vec<String> {
        let mut removed = Vec::new();
        // Whether an entry stays; one that goes is listed.
        let mut keeps = |name: &str, server_type: Option<&str>| {
            let take = should_remove(name, server_type);
            if take && !removed.iter().any(|r| r == name) {
                removed.push(name.to_string());
            }
            !(take && apply)
        };
        match self {
            Self::ChatCompletions(ChatCompletionsRequest { tools, extra, .. }) => {
                if let Some(list) = tools {
                    list.retain(|t| keeps(t.label(), t.server_type()));
                    if apply && list.is_empty() {
                        *tools = None;
                    }
                }
                // Chat turns the provider's own search on with a parameter, not
                // with a tool.
                extra.retain(|member, v| {
                    member != "web_search_options" || v.is_null() || keeps("web_search", Some("web_search"))
                });
            }
            Self::Responses(req) => {
                if let Some(list) = &mut req.tools {
                    list.retain(|t| keeps(t.label(), t.server_type()));
                    if apply && list.is_empty() {
                        req.tools = None;
                    }
                }
                req.retain_input_tools(&mut keeps);
            }
            Self::AnthropicMessages(MessagesRequest { tools, .. }) => {
                if let Some(list) = tools {
                    list.retain(|t| keeps(t.label(), t.server_type()));
                    if apply && list.is_empty() {
                        *tools = None;
                    }
                }
            }
            Self::GoogleGemini(req) => {
                if let Some(list) = &mut req.tools {
                    for tool in list.iter_mut() {
                        if let Some(declared) = &mut tool.function_declarations {
                            declared.retain(|d| keeps(&d.name, None));
                        }
                        // Each member of an entry is a built-in tool of its own.
                        tool.extra.retain(|member, _| {
                            let name = gemini::builtin_name(member);
                            keeps(&name, Some(&name))
                        });
                    }
                    // Drop an entry that offers nothing any more.
                    if apply {
                        list.retain(|t| {
                            !t.extra.is_empty() || t.function_declarations.as_ref().is_some_and(|d| !d.is_empty())
                        });
                        if list.is_empty() {
                            req.tools = None;
                        }
                    }
                }
            }
        }
        if apply && !removed.is_empty() {
            self.retire_tool_choice(&removed);
        }
        removed
    }

    /// Point a `tool_choice` naming a renamed or substituted tool at its new
    /// name — see [`follow_substitution`]. Every path that renames a declared
    /// tool calls it: left naming the old name, the choice forces a tool that
    /// is no longer declared, which every protocol refuses.
    pub(crate) fn follow_tool_renames(&mut self, renames: &[(String, String)], became: Became) {
        if renames.is_empty() {
            return;
        }
        match self {
            Self::ChatCompletions(ChatCompletionsRequest { tool_choice: Some(c), .. }) => {
                follow_substitution(c, renames, ApiVersion::ChatCompletions, became);
            }
            Self::Responses(ResponsesRequest { tool_choice: Some(c), .. }) => {
                follow_substitution(c, renames, ApiVersion::Responses, became);
            }
            Self::AnthropicMessages(MessagesRequest { tool_choice: Some(c), .. }) => {
                follow_substitution(c, renames, ApiVersion::AnthropicMessages, became);
            }
            Self::GoogleGemini(req) => {
                let names = req
                    .tool_config
                    .as_mut()
                    .and_then(|t| t.function_calling_config.as_mut())
                    .and_then(|f| f.allowed_function_names.as_mut());
                for name in names.into_iter().flatten() {
                    if let Some((_, replaced)) = renames.iter().find(|(original, _)| original == name) {
                        name.clone_from(replaced);
                    }
                }
            }
            _ => {}
        }
    }

    /// A `tool_choice` naming a tool that was removed from the declarations:
    /// a forced call to it becomes "call nothing" (the model may not call
    /// what the client did not allow, and forcing an undeclared tool is
    /// refused), an allowlist loses the entry, and an allowlist left empty
    /// becomes "call nothing" too.
    fn retire_tool_choice(&mut self, removed: &[String]) {
        use crate::api::tool_choice::{allowlist_spec_mut, wire_choice_name};
        // With no tool left the choice governs nothing, and every protocol
        // refuses a `tool_choice` beside no `tools` — so it goes, with the
        // parallel switch it carried.
        match self {
            Self::ChatCompletions(req) if req.tools.is_none() => {
                req.tool_choice = None;
                req.parallel_tool_calls = None;
                return;
            }
            Self::Responses(req) if req.offers_no_tool() => {
                req.tool_choice = None;
                req.parallel_tool_calls = None;
                return;
            }
            Self::AnthropicMessages(req) if req.tools.is_none() => {
                req.tool_choice = None;
                return;
            }
            // Gemini keeps built-in tools (`googleSearch`) in `tools`: the
            // function-calling config governs declarations, so it goes when
            // none remain.
            Self::GoogleGemini(req)
                if req.tools.iter().flatten().all(|t| t.function_declarations.as_ref().is_none_or(Vec::is_empty)) =>
            {
                req.tool_config = None;
                return;
            }
            _ => {}
        }
        // A choice forcing a provider-run tool names it by type alone.
        let names_removed = |entry: &Value| {
            wire_choice_name(entry)
                .or_else(|| entry.get("type").and_then(Value::as_str))
                .is_some_and(|n| removed.iter().any(|r| r == n))
        };
        let retire = |choice: &mut Value, protocol: ApiVersion| {
            let none = || match protocol {
                ApiVersion::AnthropicMessages => serde_json::json!({"type": "none"}),
                _ => Value::from("none"),
            };
            if let Some(spec) = allowlist_spec_mut(choice, protocol) {
                let emptied = spec.get_mut("tools").and_then(Value::as_array_mut).is_some_and(|entries| {
                    entries.retain(|e| !names_removed(e));
                    entries.is_empty()
                });
                if emptied {
                    *choice = none();
                }
            } else if names_removed(choice) {
                *choice = none();
            }
        };
        match self {
            Self::ChatCompletions(ChatCompletionsRequest { tool_choice: Some(c), .. }) => {
                retire(c, ApiVersion::ChatCompletions);
            }
            Self::Responses(ResponsesRequest { tool_choice: Some(c), .. }) => retire(c, ApiVersion::Responses),
            Self::AnthropicMessages(MessagesRequest { tool_choice: Some(c), .. }) => {
                retire(c, ApiVersion::AnthropicMessages);
            }
            Self::GoogleGemini(req) => {
                if let Some(fc) = req.tool_config.as_mut().and_then(|t| t.function_calling_config.as_mut())
                    && let Some(names) = fc.allowed_function_names.as_mut()
                {
                    names.retain(|n| !removed.contains(n));
                    if names.is_empty() {
                        fc.allowed_function_names = None;
                        fc.mode = Some("NONE".to_string());
                    }
                }
            }
            _ => {}
        }
    }

    /// Substitute tool definitions whose names match `lookup`'s closure. For
    /// each tool, the closure receives the wire name and returns either
    /// `Some(replacement)` to rewrite the definition or `None` to leave it
    /// alone. Returns the list of `(original_name, replaced_name)` pairs that
    /// were actually swapped (in source-position order).
    ///
    /// Per-protocol semantics:
    /// - **Anthropic**: replaces `name`, `description`, `input_schema`; clears
    ///   `extra` so server-tool-only fields (`type`, `max_uses`, ...) are
    ///   dropped on conversion to a function tool. `cache_control` is preserved.
    /// - **OpenAI Chat Completions / Responses**: replaces `function.name`,
    ///   `function.description`, `function.parameters`. A function or custom
    ///   tool is matched by its name, any other entry by its type.
    ///   `type = "function"` is forced.
    /// - **Gemini**: replaces the matched `function_declarations[].name` /
    ///   `description` / `parameters` in place.
    ///
    /// A `tool_choice` naming a substituted tool follows it, in the same
    /// protocol's grammar (see [`follow_substitution`]): left naming the
    /// original, it would force a tool that is no longer declared.
    pub fn substitute_tools(
        &mut self,
        lookup: impl FnMut(&str) -> Option<crate::config::tool_rules::ToolDefValue>,
    ) -> Vec<(String, String)> {
        self.substitute_tools_noting(lookup)
            .into_iter()
            .map(|s| (s.original, s.replaced))
            .collect()
    }

    /// [`Self::substitute_tools`], also naming, per substituted tool, the
    /// members of the client's definition the substitute does not honour
    /// ([`ToolSubstitution::not_honoured`]), read from the definition as the
    /// client sent it, before its members are cleared.
    pub fn substitute_tools_noting(
        &mut self,
        mut lookup: impl FnMut(&str) -> Option<crate::config::tool_rules::ToolDefValue>,
    ) -> Vec<ToolSubstitution> {
        let mut out: Vec<ToolSubstitution> = Vec::new();
        match self {
            Self::ChatCompletions(req) => {
                if let Some(tools) = &mut req.tools {
                    for tool in tools.iter_mut() {
                        // A function or custom tool by its own name; any other
                        // type by the type.
                        let original = match tool.function_name() {
                            Some(name) => name.to_string(),
                            None if !tool.r#type.is_empty() && tool.r#type != "function" => {
                                tool.r#type.clone()
                            }
                            None => continue,
                        };
                        if let Some(replacement) = lookup(&original) {
                            let mut not_honoured = substitution_not_honoured(Some(&tool.r#type), &tool.extra);
                            // Chat nests `strict` in the function block, outside
                            // `extra`; the substitute's block drops it.
                            if tool.function.as_ref().is_some_and(|f| f.strict.is_some()) {
                                not_honoured.push("strict".to_string());
                                not_honoured.sort();
                                not_honoured.dedup();
                            }
                            tool.function = Some(crate::api::domain::FunctionDef {
                                name: replacement.name.clone(),
                                description: replacement.description.clone(),
                                parameters: Some(replacement.parameters.clone()),
                                strict: None,
                            });
                            tool.r#type = "function".to_string();
                            tool.extra.clear();
                            out.push(ToolSubstitution { original, replaced: replacement.name, not_honoured, limits: Ok(Default::default()) });
                        }
                    }
                }
            }
            Self::Responses(req) => {
                if let Some(tools) = &mut req.tools {
                    for tool in tools.iter_mut() {
                        // Responses declares a function FLAT (`name` beside
                        // `type`); a hosted tool is named by its `type`.
                        let original = match tool.function_name() {
                            Some(name) => name.to_string(),
                            None if tool.r#type == "function" || tool.r#type.is_empty() => continue,
                            None => tool.r#type.clone(),
                        };
                        if let Some(replacement) = lookup(&original) {
                            let mut not_honoured = substitution_not_honoured(Some(&tool.r#type), &tool.extra);
                            // A nested function block's `strict` is outside
                            // `extra`; the substitute clears the block.
                            if tool.function.as_ref().is_some_and(|f| f.strict.is_some()) {
                                not_honoured.push("strict".to_string());
                                not_honoured.sort();
                                not_honoured.dedup();
                            }
                            // Written in Responses' own flat grammar: a
                            // same-protocol forward re-serializes this struct,
                            // and a nested `function` block is Chat's shape.
                            tool.function = None;
                            tool.r#type = "function".to_string();
                            tool.extra.clear();
                            tool.extra.insert("name".into(), Value::from(replacement.name.clone()));
                            if let Some(d) = &replacement.description {
                                tool.extra.insert("description".into(), Value::from(d.clone()));
                            }
                            tool.extra.insert("parameters".into(), replacement.parameters.clone());
                            out.push(ToolSubstitution { original, replaced: replacement.name, not_honoured, limits: Ok(Default::default()) });
                        }
                    }
                }
            }
            Self::AnthropicMessages(req) => {
                if let Some(tools) = &mut req.tools {
                    for tool in tools.iter_mut() {
                        let original = tool.label().to_string();
                        if let Some(replacement) = lookup(&original) {
                            let mut not_honoured = substitution_not_honoured(tool.server_type(), &tool.extra);
                            let limits = honoured_limits(tool.server_type(), &tool.extra);
                            if let Some(server_type) = tool.server_type().filter(|t| is_anthropic_web_tool(t)) {
                                not_honoured.retain(|k| !honours(server_type, k));
                            }
                            tool.name = replacement.name.clone();
                            tool.description = replacement.description.clone();
                            tool.input_schema = Some(replacement.parameters.clone());
                            tool.extra.clear();
                            out.push(ToolSubstitution { original, replaced: replacement.name, not_honoured, limits });
                        }
                    }
                }
            }
            Self::GoogleGemini(req) => {
                if let Some(tools) = &mut req.tools {
                    for tool in tools.iter_mut() {
                        let Some(decls) = tool.function_declarations.as_mut() else {
                            continue;
                        };
                        for decl in decls.iter_mut() {
                            let original = decl.name.clone();
                            if let Some(replacement) = lookup(&original) {
                                let not_honoured = substitution_not_honoured(None, &decl.extra);
                                // The substitute's schema is the only one: the
                                // two parameter members exclude each other, and
                                // the others describe the replaced function.
                                *decl = gemini::GeminiFunctionDecl {
                                    name: replacement.name.clone(),
                                    description: replacement.description.clone(),
                                    parameters: Some(replacement.parameters.clone()),
                                    ..Default::default()
                                };
                                out.push(ToolSubstitution { original, replaced: replacement.name, not_honoured, limits: Ok(Default::default()) });
                            }
                        }
                    }
                }
            }
        }
        let renames: Vec<(String, String)> = out.iter().map(|s| (s.original.clone(), s.replaced.clone())).collect();
        self.follow_tool_renames(&renames, Became::Function);
        out
    }

    /// Rewrite tool_result content blocks across all protocols. For every
    /// tool_result encountered, `rewrite(tool_name_hint, tool_use_id, content)`
    /// is invoked — a `Some((new, rule_name, reason, rule_id))` return
    /// triggers the rewrite and is recorded; `None` leaves the block
    /// untouched.
    ///
    /// Coverage: Anthropic Messages (ContentBlock::ToolResult — mixed
    /// content preserves non-text sub-blocks), OpenAI Responses Raw input
    /// (type="function_call_output" / "custom_tool_call_output", and the
    /// outputs of the built-in tools a client runs — `local_shell_call_output`,
    /// `shell_call_output`, `apply_patch_call_output` — named by the built-in
    /// call they answer, [`domain::ClientBuiltin::tool_name`]; a
    /// `computer_call_output` is a screenshot, no text a rule could read or
    /// rewrite, and is left as it is), OpenAI Chat Completions (role="tool"
    /// messages — non-text Parts preserved), Google Gemini
    /// (functionResponse parts in user-role contents — named by the call each
    /// answers as the request's parse reads it, `GeminiCallIds`; response is
    /// rewritten to a JSON string).
    ///
    /// The returned Vec is a complete audit record — the closure carries
    /// the matching rule's name, description, and stable id through alongside
    /// the rewritten content, populating `rule_name`, `reason`, and `rule_id`
    /// in a single pass. Closure args: `(name_hint, tool_use_id, content,
    /// originating_arguments)`. `originating_arguments` is the input JSON of
    /// the matching `tool_use` / `function_call` from earlier in the message
    /// history, looked up by id — `None` when no matching call is present.
    /// Closure return tuple: `(new_content, rule_name, reason, rule_id)`.
    pub fn redact_tool_results(
        &mut self,
        mut rewrite: impl FnMut(
            &str,
            &str,
            &str,
            Option<&serde_json::Value>,
        ) -> Option<(String, String, String, String)>,
    ) -> Vec<RedactedToolResultInfo> {
        let mut out = Vec::new();
        match self {
            Self::AnthropicMessages(req) => {
                // Pass 1: build tool_use_id → (tool_name, input) map.
                let mut id_to_name: std::collections::HashMap<String, String> =
                    std::collections::HashMap::new();
                let mut id_to_input: std::collections::HashMap<String, serde_json::Value> =
                    std::collections::HashMap::new();
                for msg in &req.messages {
                    if let AnthropicContent::Blocks(blocks) = &msg.content {
                        for b in blocks {
                            if let ContentBlock::ToolUse { id, name, input, .. } = b {
                                id_to_name.insert(id.to_string(), name.to_string());
                                id_to_input.insert(id.to_string(), input.clone());
                            }
                        }
                    }
                }
                // Pass 2: walk ToolResult blocks, rewrite content.
                for msg in &mut req.messages {
                    if let AnthropicContent::Blocks(blocks) = &mut msg.content {
                        for b in blocks.iter_mut() {
                            if let ContentBlock::ToolResult { tool_use_id, content, .. } = b {
                                let name_hint = id_to_name
                                    .get(tool_use_id)
                                    .map(String::as_str)
                                    .unwrap_or("");
                                let originating_args = id_to_input.get(tool_use_id);
                                let original = tool_result_content_as_text(content.as_ref());
                                if let Some((new, rule_name, reason, rule_id)) =
                                    rewrite(name_hint, tool_use_id, &original, originating_args)
                                {
                                    out.push(RedactedToolResultInfo {
                                        tool_use_id: tool_use_id.clone(),
                                        tool_name: id_to_name.get(tool_use_id).cloned(),
                                        original_content: original,
                                        redacted_content: new.clone(),
                                        rule_name,
                                        reason,
                                        rule_id,
                                        not_applied: false,
                                    });
                                    // Preserve non-text blocks (image/document)
                                    // when content is Blocks — only rewrite the
                                    // joined-text portion. For Text content,
                                    // replace in place. For None, create a
                                    // Text block with the redacted content.
                                    match content {
                                        Some(ToolResultContent::Blocks(sub)) => {
                                            ToolResultBlock::set_text(sub, &new);
                                        }
                                        _ => {
                                            *content = Some(ToolResultContent::Text(new));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Self::Responses(req) => {
                use self::domain::ResponseInput;
                if let ResponseInput::Raw(items) = &mut req.input {
                    // Pass 1: build call_id → (name, parsed arguments) map, over
                    // function calls, custom (freeform) tool calls and the
                    // built-in tools' calls alike.
                    let mut id_to_name: std::collections::HashMap<String, String> =
                        std::collections::HashMap::new();
                    let mut id_to_input: std::collections::HashMap<String, serde_json::Value> =
                        std::collections::HashMap::new();
                    // Built-in calls pair by (tool, id), apart from function and
                    // custom calls, so an id another call reuses never names or
                    // feeds this one's output. A hosted shell call ran on the
                    // server: like its call, its output is not the client's.
                    let mut builtin_calls: std::collections::HashMap<(&'static str, String), Option<serde_json::Value>> =
                        std::collections::HashMap::new();
                    let hosted_shell_ids = hosted_shell_call_ids(items);
                    for item in items.iter() {
                        let t = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if t == "custom_tool_call"
                            && let (Some(call_id), Some(name)) = (
                                item.get("call_id").and_then(|v| v.as_str()).filter(|id| !id.is_empty()),
                                item.get("name").and_then(|v| v.as_str()),
                            )
                        {
                            // Its free text, in the domain's input shape.
                            id_to_name.insert(call_id.to_string(), name.to_string());
                            let text = item.get("input").and_then(|v| v.as_str()).unwrap_or("");
                            id_to_input.insert(
                                call_id.to_string(),
                                crate::api::domain_request::freeform_call_input(text),
                            );
                        } else if let Some(builtin) = domain::ClientBuiltin::of_item(item)
                            .filter(|b| *b != domain::ClientBuiltin::Computer)
                        {
                            // Read as the call is policed: its payload. Indexed by
                            // `call_id`; a local shell call also by its own `id`,
                            // since its output names the call by an `id` field.
                            let payload = serde_json::from_str::<serde_json::Value>(&builtin.arguments(item)).ok();
                            let keys: &[&str] = if t == "local_shell_call" { &["call_id", "id"] } else { &["call_id"] };
                            for key in keys {
                                if let Some(id) = item.get(*key).and_then(|v| v.as_str()).filter(|id| !id.is_empty()) {
                                    builtin_calls.insert((builtin.tool_name(), id.to_string()), payload.clone());
                                }
                            }
                        } else if t == "function_call" {
                            let call_id = item
                                .get("call_id")
                                .or_else(|| item.get("id"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            if !call_id.is_empty() && !name.is_empty() {
                                id_to_name.insert(call_id.to_string(), name.to_string());
                                // `arguments` arrives as a JSON-encoded string;
                                // parse to Value so the resolver can index it.
                                if let Some(args_str) =
                                    item.get("arguments").and_then(|v| v.as_str())
                                    && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(
                                        args_str,
                                    )
                                {
                                    id_to_input.insert(call_id.to_string(), parsed);
                                } else {
                                    id_to_input.remove(call_id);
                                }
                            }
                        }
                    }
                    // Pass 2: rewrite the outputs of every kind of call.
                    for item in items.iter_mut() {
                        // A built-in tool's output names its tool by its own
                        // type, whether or not its call is in this request (a
                        // `previous_response_id` continuation sends the output
                        // alone); its call's payload is read only from a call of
                        // that same tool. One with no text to read is not
                        // asked about, and a hosted shell call's output is not
                        // the client's.
                        let (call_id, original, name_hint, originating_args) = match BuiltinOutput::of(item) {
                            Some(output) if output.is_hosted(&hosted_shell_ids) => continue,
                            // An output in a shape the spec does not give it holds
                            // parts a rewrite could not reach: the inbound guardrail
                            // reads it whole, a rule does not.
                            Some(BuiltinOutput { builtin, call_id, read: OutputRead::Text(text) }) => {
                                let name = builtin.tool_name();
                                let args = builtin_calls.get(&(name, call_id.clone())).and_then(Option::as_ref);
                                (call_id, text, name, args)
                            }
                            Some(_) => continue,
                            None => {
                                let t = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                if !matches!(t, "function_call_output" | "custom_tool_call_output") {
                                    continue;
                                }
                                let call_id = item.get("call_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                // `output` is a string, or a list of parts
                                // (`input_text`, `input_image`, `input_file`)
                                // whose text is read joined.
                                let original = match item.get("output") {
                                    Some(serde_json::Value::Array(parts)) => parts_text(parts),
                                    other => other.and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                };
                                let name = id_to_name.get(&call_id).map(String::as_str).unwrap_or("");
                                (call_id.clone(), original, name, id_to_input.get(&call_id))
                            }
                        };
                        if let Some((new, rule_name, reason, rule_id)) =
                            rewrite(name_hint, &call_id, &original, originating_args)
                        {
                            out.push(RedactedToolResultInfo {
                                tool_use_id: call_id.clone(),
                                tool_name: (!name_hint.is_empty()).then(|| name_hint.to_string()),
                                original_content: original,
                                redacted_content: new.clone(),
                                rule_name,
                                reason,
                                rule_id,
                                not_applied: false,
                            });
                            set_output_text(item, new);
                        }
                    }
                }
            }
            Self::ChatCompletions(req) => {
                // Pass 1: assistant tool_calls → (id→name, id→parsed arguments).
                let mut id_to_name: std::collections::HashMap<String, String> =
                    std::collections::HashMap::new();
                let mut id_to_input: std::collections::HashMap<String, serde_json::Value> =
                    std::collections::HashMap::new();
                for msg in &req.messages {
                    if let Some(tcs) = &msg.tool_calls {
                        for tc in tcs {
                            if let Some(name) = tc.name() {
                                id_to_name.insert(tc.id.clone(), name.to_string());
                            }
                            // `function.arguments` is a JSON-encoded string,
                            // parsed to Value for the resolver; a custom call's
                            // free text takes the domain's input shape.
                            let input = match (&tc.function, &tc.custom) {
                                (Some(f), _) => serde_json::from_str::<serde_json::Value>(&f.arguments).ok(),
                                (None, Some(c)) => Some(crate::api::domain_request::freeform_call_input(&c.input)),
                                (None, None) => None,
                            };
                            if let Some(parsed) = input {
                                id_to_input.insert(tc.id.clone(), parsed);
                            }
                        }
                    }
                }
                // Pass 2: walk role="tool" messages, rewrite content.
                for msg in &mut req.messages {
                    if msg.role != "tool" {
                        continue;
                    }
                    let tool_use_id = msg
                        .tool_call_id
                        .clone()
                        .unwrap_or_default();
                    let name_hint = msg
                        .name
                        .clone()
                        .or_else(|| id_to_name.get(&tool_use_id).cloned())
                        .unwrap_or_default();
                    let originating_args = id_to_input.get(&tool_use_id);
                    let original = match &msg.content {
                        Some(self::domain::MessageContent::Text(t)) => t.clone(),
                        Some(self::domain::MessageContent::Parts(parts)) => parts
                            .iter()
                            .filter_map(|p| match p {
                                self::domain::ContentPart::Text { text, .. } => Some(text.as_str()),
                                _ => None,
                            })
                            .collect::<Vec<_>>()
                            .join(""),
                        None => String::new(),
                    };
                    if let Some((new, rule_name, reason, rule_id)) =
                        rewrite(&name_hint, &tool_use_id, &original, originating_args)
                    {
                        // Preserve non-text Parts (rare but possible) when
                        // rewriting — only replace text parts, leave audio /
                        // image / unknown parts untouched.
                        match &mut msg.content {
                            Some(self::domain::MessageContent::Parts(parts)) => {
                                let no_text = !self::domain::ContentPart::merge_text_parts(parts, &new, |p| {
                                    matches!(p, self::domain::ContentPart::Text { .. })
                                });
                                if no_text {
                                    parts.insert(
                                        0,
                                        self::domain::ContentPart::text(new.clone()),
                                    );
                                }
                            }
                            _ => {
                                msg.content =
                                    Some(self::domain::MessageContent::Text(new.clone()));
                            }
                        }
                        out.push(RedactedToolResultInfo {
                            tool_use_id: tool_use_id.clone(),
                            tool_name: if name_hint.is_empty() {
                                None
                            } else {
                                Some(name_hint.clone())
                            },
                            original_content: original,
                            redacted_content: new.clone(),
                            rule_name,
                            reason,
                            rule_id,
                            not_applied: false,
                        });
                    }
                }
            }
            Self::GoogleGemini(req) => {
                // Gemini's request-side tool results live in user-role
                // contents as `functionResponse` parts. Each is named by the
                // call it answers as the request's parse reads it
                // (`GeminiCallIds`): its own `id`, else the earliest
                // unanswered call of its name — the id its result event
                // carries.
                use self::gemini::GeminiPart;
                let ids = domain_request::GeminiCallIds::of(&req.contents);
                let args_at = |(c, p): (usize, usize), contents: &[gemini::GeminiContent]| match contents.get(c).and_then(|c| c.parts.get(p)) {
                    Some(GeminiPart::FunctionCall { function_call, .. }) => Some(function_call.args.clone()),
                    _ => None,
                };
                // The call a response answers, else — a response naming a call
                // already answered (a result sent twice) — the call of its id.
                let call_of_id = |id: &str| {
                    req.contents.iter().enumerate().find_map(|(turn, content)| {
                        (0..content.parts.len()).find(|&idx| ids.call(turn, idx) == id).map(|idx| (turn, idx))
                    })
                };
                let originating: std::collections::HashMap<(usize, usize), serde_json::Value> = req
                    .contents
                    .iter()
                    .enumerate()
                    .flat_map(|(turn, content)| (0..content.parts.len()).map(move |idx| (turn, idx)))
                    .filter_map(|at| {
                        let call = ids.answered(at.0, at.1).or_else(|| {
                            matches!(req.contents[at.0].parts[at.1], GeminiPart::FunctionResponse { .. })
                                .then(|| call_of_id(ids.response(at.0, at.1)))
                                .flatten()
                        })?;
                        Some((at, args_at(call, &req.contents)?))
                    })
                    .collect();
                for (turn, content) in req.contents.iter_mut().enumerate() {
                    for (idx, part) in content.parts.iter_mut().enumerate() {
                        if let GeminiPart::FunctionResponse { function_response } = part {
                            let name_hint = function_response.name.clone();
                            let id_surrogate = ids.response(turn, idx).to_string();
                            let originating_args = originating.get(&(turn, idx));
                            let original = if function_response.response.is_string() {
                                function_response
                                    .response
                                    .as_str()
                                    .unwrap_or("")
                                    .to_string()
                            } else {
                                serde_json::to_string(&function_response.response)
                                    .unwrap_or_default()
                            };
                            if let Some((new, rule_name, reason, rule_id)) =
                                rewrite(&name_hint, &id_surrogate, &original, originating_args)
                            {
                                out.push(RedactedToolResultInfo {
                                    tool_use_id: id_surrogate,
                                    tool_name: Some(name_hint),
                                    original_content: original,
                                    redacted_content: new.clone(),
                                    rule_name,
                                    reason,
                                    rule_id,
                                    not_applied: false,
                                });
                                function_response.response = serde_json::Value::String(new);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// Append text to the system prompt (separated by double newline).
    ///
    /// Creates a system prompt if none exists.
    pub fn append_system_prompt(&mut self, text: &str) {
        match self {
            Self::ChatCompletions(req) => {
                // Appended to the prompt's last message, system or developer, in
                // the run `chat_system_lead` names — its own text kept whatever
                // its shape.
                let lead = domain_request::chat_system_lead(&req.messages);
                let last = req.messages[..lead]
                    .iter()
                    .rposition(|m| m.role == "system" || m.role == "developer");
                if let Some(at) = last {
                    if let Some(content) = &mut req.messages[at].content {
                        match content {
                            domain::MessageContent::Text(existing) => {
                                existing.push_str("\n\n");
                                existing.push_str(text);
                            }
                            domain::MessageContent::Parts(parts) => {
                                parts.push(domain::ContentPart::text(format!("\n\n{text}")));
                            }
                        }
                    } else {
                        req.messages[at].content =
                            Some(domain::MessageContent::Text(text.to_string()));
                    }
                } else {
                    req.messages.insert(
                        0,
                        domain::Message {
                            role: "system".to_string(),
                            content: Some(domain::MessageContent::Text(text.to_string())),
                            name: None,
                            tool_calls: None,
                            tool_call_id: None,
                            extra: std::collections::BTreeMap::new(),
                        },
                    );
                }
            }
            Self::Responses(req) => {
                if let Some(existing) = &mut req.instructions {
                    existing.push_str("\n\n");
                    existing.push_str(text);
                } else {
                    req.instructions = Some(text.to_string());
                }
            }
            Self::AnthropicMessages(req) => {
                use messages::SystemPrompt;
                match &req.system {
                    Some(SystemPrompt::Text(existing)) => {
                        req.system =
                            Some(SystemPrompt::Text(format!("{existing}\n\n{text}")));
                    }
                    // A block of its own after the client's, which keep their
                    // breakpoints and citations.
                    Some(SystemPrompt::Blocks(_)) => {
                        if let Some(SystemPrompt::Blocks(blocks)) = &mut req.system {
                            blocks.push(messages::SystemBlock::text(text.to_string()));
                        }
                    }
                    None => {
                        req.system = Some(SystemPrompt::Text(text.to_string()));
                    }
                }
            }
            Self::GoogleGemini(req) => {
                if let Some(sys) = &mut req.system_instruction {
                    // Append to existing system instruction text parts
                    sys.parts.push(gemini::GeminiPart::Text {
                        text: text.to_string(),
                    });
                } else {
                    req.system_instruction = Some(gemini::GeminiContent {
                        role: None,
                        parts: vec![gemini::GeminiPart::Text {
                            text: text.to_string(),
                        }],
                    });
                }
            }
        }
    }

    /// Inject a system prompt into the request.
    ///
    /// - ChatCompletions: prepend a system message at index 0 (or merge if first message is system).
    /// - Responses: set/merge the `instructions` field.
    pub fn inject_system_prompt(&mut self, prompt: &str) {
        match self {
            Self::ChatCompletions(req) => {
                // If the first message is already a system message, prepend our prompt.
                if req
                    .messages
                    .first()
                    .is_some_and(|m| m.role == "system")
                {
                    if let Some(content) = &mut req.messages[0].content {
                        match content {
                            domain::MessageContent::Text(text) => {
                                *text = format!("{prompt}\n\n{text}");
                            }
                            domain::MessageContent::Parts(_) => {
                                // Replace with merged text
                                *content = domain::MessageContent::Text(prompt.to_string());
                            }
                        }
                    } else {
                        req.messages[0].content =
                            Some(domain::MessageContent::Text(prompt.to_string()));
                    }
                } else {
                    // Prepend a new system message.
                    req.messages.insert(
                        0,
                        domain::Message {
                            role: "system".to_string(),
                            content: Some(domain::MessageContent::Text(prompt.to_string())),
                            name: None,
                            tool_calls: None,
                            tool_call_id: None,
                            extra: std::collections::BTreeMap::new(),
                        },
                    );
                }
            }
            Self::Responses(req) => {
                if let Some(existing) = &req.instructions {
                    req.instructions = Some(format!("{prompt}\n\n{existing}"));
                } else {
                    req.instructions = Some(prompt.to_string());
                }
            }
            Self::AnthropicMessages(req) => {
                use messages::SystemPrompt;
                match &req.system {
                    Some(SystemPrompt::Text(existing)) => {
                        req.system =
                            Some(SystemPrompt::Text(format!("{prompt}\n\n{existing}")));
                    }
                    Some(SystemPrompt::Blocks(_)) => {
                        // Prepend as text, keep existing blocks text
                        let existing_text = req.system.as_ref().unwrap().to_text();
                        req.system =
                            Some(SystemPrompt::Text(format!("{prompt}\n\n{existing_text}")));
                    }
                    None => {
                        req.system = Some(SystemPrompt::Text(prompt.to_string()));
                    }
                }
            }
            Self::GoogleGemini(req) => {
                if let Some(sys) = &mut req.system_instruction {
                    // Prepend our prompt before existing parts
                    sys.parts.insert(
                        0,
                        gemini::GeminiPart::Text {
                            text: prompt.to_string(),
                        },
                    );
                } else {
                    req.system_instruction = Some(gemini::GeminiContent {
                        role: None,
                        parts: vec![gemini::GeminiPart::Text {
                            text: prompt.to_string(),
                        }],
                    });
                }
            }
        }
    }
}

/// Remove an Anthropic body's manual thinking budget (`thinking: {type:
/// "enabled"}`) from a request whose history the GATEWAY spliced into a turn
/// that does not open with a thinking block its model sealed — a mixed-pending
/// splice always, a substitution round when its turn is unsealed
/// (`DomainRequest::final_assistant_turn_is_sealed`). Manual thinking refuses
/// such a turn ("the final assistant turn … begins with a thinking block"),
/// while turning thinking off mid-turn degrades as the spec describes. Adaptive
/// thinking needs no block and stays. A no-op on the other protocols' bodies.
pub(crate) fn drop_manual_thinking(body: &mut serde_json::Map<String, Value>) {
    if body.get("thinking").and_then(|t| t.get("type")).and_then(Value::as_str) == Some("enabled") {
        body.remove("thinking");
    }
}

/// What a renamed tool is after the rename — the form a choice naming it must
/// take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Became {
    /// The same kind of tool under a new name (a sanitized name): a choice
    /// naming it keeps its own form, custom or function.
    Renamed,
    /// A function (a substitution rule replaced the declaration).
    Function,
}

/// Point a `tool_choice` naming a renamed or substituted tool at its new
/// name. A substituted tool is an ordinary function, so a choice forcing or
/// allowing the original becomes one naming the function: Chat
/// `{type:function, function:{name}}`, Responses `{type:function, name}`,
/// Anthropic `{type:tool, name}`, and the same inside an `allowed_tools` list.
/// A renamed tool keeps its kind, so the choice keeps its form (a custom
/// choice stays custom) with the new name. Each entry is resolved ONCE
/// against the original choice, so a replacement named like another
/// substituted tool is not renamed again. A Responses hosted-type choice
/// matches its tool by FAMILY (`hosted_family`): the spec's choice enum spells
/// `web_search_preview` for a tool declared `web_search_preview_2025_03_11` or
/// `web_search`.
fn follow_substitution(choice: &mut Value, substituted: &[(String, String)], protocol: ApiVersion, became: Became) {
    use crate::api::tool_choice::{allowlist_spec_mut, wire_choice_name};
    let renamed = |entry: &Value, name: &str| match (became, protocol) {
        (Became::Renamed, _) => {
            let mut entry = entry.clone();
            // The name sits flat (Responses, Anthropic) or under the kind (Chat).
            let nested = entry
                .get("type")
                .and_then(Value::as_str)
                .filter(|kind| matches!(*kind, "function" | "custom") && entry.get(*kind).is_some())
                .map(str::to_string);
            let slot = match nested {
                Some(kind) => entry.get_mut(&kind),
                None => Some(&mut entry),
            };
            if let Some(Value::Object(m)) = slot {
                m.insert("name".into(), Value::from(name));
            }
            entry
        }
        (Became::Function, ApiVersion::ChatCompletions) => {
            serde_json::json!({"type": "function", "function": {"name": name}})
        }
        (Became::Function, _) => serde_json::json!({"type": "function", "name": name}),
    };
    let replacement_for = |entry: &Value| -> Option<String> {
        let replaced = |name: &str| substituted.iter().find(|(original, _)| original == name).map(|(_, r)| r.clone());
        match wire_choice_name(entry) {
            Some(name) => replaced(name),
            // A hosted tool is named by its type — matched by family. Only a
            // substitution replaces one; a rename is always of a named tool.
            None if became == Became::Function => {
                let kind = entry.get("type").and_then(Value::as_str)?;
                substituted
                    .iter()
                    .find(|(original, _)| hosted_family(original) == hosted_family(kind))
                    .map(|(_, r)| r.clone())
            }
            None => None,
        }
    };
    if protocol == ApiVersion::AnthropicMessages {
        if choice.get("type").and_then(Value::as_str) == Some("tool")
            && let Some(replaced) = replacement_for(choice)
        {
            choice["name"] = Value::from(replaced);
        }
        return;
    }
    if let Some(spec) = allowlist_spec_mut(choice, protocol) {
        for entry in spec.get_mut("tools").and_then(Value::as_array_mut).into_iter().flatten() {
            if let Some(replaced) = replacement_for(entry) {
                *entry = renamed(entry, &replaced);
            }
        }
    } else if choice.is_object()
        && let Some(replaced) = replacement_for(choice)
    {
        *choice = renamed(choice, &replaced);
    }
}

/// A hosted tool's family: its type without a `_YYYY_MM_DD` date or a
/// `_preview` suffix, so every spelling of one tool compares equal
/// (`web_search_preview_2025_03_11`, `web_search_preview`, `web_search`).
fn hosted_family(kind: &str) -> &str {
    let is_date = |s: &str| {
        s.len() == 10 && s.char_indices().all(|(i, c)| if i == 4 || i == 7 { c == '_' } else { c.is_ascii_digit() })
    };
    let undated = match kind.len().checked_sub(11) {
        Some(cut) if kind.as_bytes()[cut] == b'_' && is_date(&kind[cut + 1..]) => &kind[..cut],
        _ => kind,
    };
    undated.trim_suffix("_preview")
}

/// One tool definition [`ApiRequest::substitute_tools_noting`] replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSubstitution {
    /// The name (or, for a hosted tool, the type) the client declared.
    pub original: String,
    /// The name of the definition that replaced it.
    pub replaced: String,
    /// The members of the client's definition the substitute does not honour,
    /// as keys only, sorted — see [`SUBSTITUTION_MEMBERS`]. The members the
    /// gateway honours ([`Self::limits`]) are not among them.
    pub not_honoured: Vec<String>,
    /// The limits of the client's definition the gateway honours: an
    /// Anthropic web tool's `max_uses` and domain lists. `Err` names a value
    /// Anthropic refuses with a 400 (both domain lists, a malformed entry, a
    /// `max_uses` that is not a positive integer), which the gateway refuses
    /// the same way.
    pub limits: Result<crate::proxy::content::ClientToolLimits, LimitsError>,
}

/// A limit of a client's web tool definition Anthropic refuses with a 400.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitsError {
    /// `max_uses` is not a positive integer.
    MaxUsesNotPositive,
    /// A web fetch's `max_content_tokens` is not a positive integer.
    MaxContentTokensNotPositive,
    /// The domain lists are refused.
    Domains(crate::web::filters::client_domains::DomainListError),
}

impl std::fmt::Display for LimitsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MaxUsesNotPositive => f.write_str("max_uses must be a positive integer"),
            Self::MaxContentTokensNotPositive => f.write_str("max_content_tokens must be a positive integer"),
            Self::Domains(e) => e.fmt(f),
        }
    }
}

/// The members of a provider's own tool definition a substitution can drop
/// that are recorded by name: the web search and web fetch tools' own members
/// and the properties every tool definition accepts (Anthropic's tool
/// reference), and the members OpenAI's hosted web search declares. Any other
/// member is the client's own text and is recorded only as
/// [`SUBSTITUTION_OTHER_MEMBER`], never by its name: a badge carries the
/// gateway's vocabulary, and a member name is free text a client chose.
pub const SUBSTITUTION_MEMBERS: &[&str] = &[
    "allowed_callers",
    "allowed_domains",
    "blocked_domains",
    "citations",
    "defer_loading",
    "filters",
    "max_content_tokens",
    "max_uses",
    "response_inclusion",
    "search_context_size",
    "strict",
    "url_sources",
    "use_cache",
    "user_location",
];

/// The one token any member outside [`SUBSTITUTION_MEMBERS`] is recorded as.
pub const SUBSTITUTION_OTHER_MEMBER: &str = "other";

/// The members of a substituted definition the substitute does not honour —
/// keys only, never a value (`user_location` is personal data, a domain list
/// can name a customer), sorted and without repeats.
///
/// `members` is the definition's own members as the client sent it, the ones
/// the substitution clears; what the substitute replaces (`type`, `name`,
/// `description`, the schema, `function`) or keeps (`cache_control`) is not a
/// member it drops. `allowed_callers` is also recorded when the client did not
/// send it on a web search or web fetch dated `20260209` or later, whose
/// default caller is code execution — a caller the gateway never is; it is not
/// recorded when the client's list names `direct`, the caller the gateway is.
fn substitution_not_honoured(server_type: Option<&str>, members: &std::collections::BTreeMap<String, Value>) -> Vec<String> {
    const REPLACED_OR_KEPT: &[&str] =
        &["type", "name", "description", "parameters", "input_schema", "function", "cache_control"];
    let mut out: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for (key, value) in members {
        if REPLACED_OR_KEPT.contains(&key.as_str()) {
            continue;
        }
        if key == "allowed_callers"
            && value.as_array().is_some_and(|callers| callers.iter().any(|c| c.as_str() == Some("direct")))
        {
            continue;
        }
        out.insert(
            SUBSTITUTION_MEMBERS
                .iter()
                .find(|m| **m == key.as_str())
                .copied()
                .unwrap_or(SUBSTITUTION_OTHER_MEMBER),
        );
    }
    if !members.contains_key("allowed_callers") && server_type.is_some_and(defaults_to_a_code_execution_caller) {
        out.insert("allowed_callers");
    }
    // Unset, a web fetch's `url_sources` still means a check the gateway's
    // fetch does not make: Anthropic fetches only a URL that appeared
    // earlier in the conversation (each source defaults to `all`).
    if !members.contains_key("url_sources") && server_type.is_some_and(|t| t.starts_with("web_fetch_")) {
        out.insert("url_sources");
    }
    out.into_iter().map(str::to_string).collect()
}

/// Whether a substitution honours `member` of an Anthropic web tool's
/// definition ([`honoured_limits`]): `max_uses` and the domain lists on both
/// tools, `max_content_tokens` on a web fetch.
fn honours(server_type: &str, member: &str) -> bool {
    matches!(member, "allowed_domains" | "blocked_domains" | "max_uses")
        || (member == "max_content_tokens" && server_type.starts_with("web_fetch_"))
}

/// The characters a fetch hands the model per token of a web fetch's
/// `max_content_tokens`: the limit is approximate on Anthropic's side too
/// ("the actual number of input tokens used can vary by a small amount").
pub const CHARS_PER_CONTENT_TOKEN: u64 = 4;

/// Whether `server_type` names an Anthropic web search or web fetch tool, of
/// any version (`web_search_*`, `web_fetch_*`).
fn is_anthropic_web_tool(server_type: &str) -> bool {
    server_type.starts_with("web_search_") || server_type.starts_with("web_fetch_")
}

/// The limits an Anthropic web tool's definition sets that the gateway
/// honours on the calls it runs for it: `max_uses` and `allowed_domains` /
/// `blocked_domains` (Anthropic's web search and web fetch tools), and a web
/// fetch's `max_content_tokens`. Nothing
/// for any other definition. `Err` is what Anthropic refuses with a 400.
fn honoured_limits(
    server_type: Option<&str>,
    members: &std::collections::BTreeMap<String, Value>,
) -> Result<crate::proxy::content::ClientToolLimits, LimitsError> {
    if !server_type.is_some_and(is_anthropic_web_tool) {
        return Ok(Default::default());
    }
    let max_uses = match members.get("max_uses") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64().filter(|n| *n >= 1) {
            Some(n) => Some(u32::try_from(n).unwrap_or(u32::MAX)),
            None => return Err(LimitsError::MaxUsesNotPositive),
        },
    };
    let domains = crate::web::filters::ClientDomains::parse(members.get("allowed_domains"), members.get("blocked_domains"))
        .map_err(LimitsError::Domains)?
        .map(std::sync::Arc::new);
    // `max_content_tokens` is a web fetch's member; on a search it stays not
    // honoured.
    let max_content_chars = match members.get("max_content_tokens") {
        _ if !server_type.is_some_and(|t| t.starts_with("web_fetch_")) => None,
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64().filter(|n| *n >= 1) {
            Some(n) => Some(n.saturating_mul(CHARS_PER_CONTENT_TOKEN)),
            None => return Err(LimitsError::MaxContentTokensNotPositive),
        },
    };
    Ok(crate::proxy::content::ClientToolLimits { max_uses, domains, max_content_chars, used_before: 0 })
}

/// Whether an Anthropic web tool's `allowed_callers` defaults to the code
/// execution caller: `web_search_` / `web_fetch_` dated `20260209` or later
/// (Anthropic's server tools: "The `_20260209` versions of the web tools
/// default to the code execution caller only; earlier versions default to
/// `["direct"]`"). Reads only those two prefixes and an eight-digit date.
fn defaults_to_a_code_execution_caller(server_type: &str) -> bool {
    let Some(date) = server_type
        .strip_prefix("web_search_")
        .or_else(|| server_type.strip_prefix("web_fetch_"))
    else {
        return false;
    };
    date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()) && date >= "20260209"
}

/// A Responses request as the wire carries it: its namespaces nested again
/// ([`namespaces::regroup`]) — what every body sent upstream, and the response
/// cache's key, are made of.
fn responses_wire(req: &responses::ResponsesRequest) -> Result<Value, serde_json::Error> {
    let mut value = serde_json::to_value(req)?;
    if let Value::Object(body) = &mut value {
        namespaces::regroup(body, &req.namespaced);
    }
    Ok(value)
}

    /// A block rule reaches every tool on every protocol: a function by its
    /// name, a tool the provider runs by its type, which is all it declares. A
    /// forced choice of a removed one goes with it.
    #[test]
    fn every_kind_of_tool_can_be_removed_on_every_protocol() {
        use crate::api::sse::ApiVersion as V;
        let input = serde_json::json!({"model": "m", "input": "hi"});
        let chat = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
        let messages = serde_json::json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}]});
        let gemini = serde_json::json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]});
        let kept = |v: V| match v {
            V::ChatCompletions => serde_json::json!({"type": "function", "function": {"name": "kept", "parameters": {}}}),
            V::Responses => serde_json::json!({"type": "function", "name": "kept", "parameters": {}}),
            V::AnthropicMessages => serde_json::json!({"name": "kept", "input_schema": {"type": "object"}}),
            V::GoogleGemini => serde_json::json!({"functionDeclarations": [{"name": "kept"}]}),
        };
        let cases = [
            (V::ChatCompletions, &chat, serde_json::json!({"type": "function", "function": {"name": "f", "parameters": {}}}), "f", None),
            (V::ChatCompletions, &chat, serde_json::json!({"type": "custom", "custom": {"name": "c"}}), "c", None),
            (V::ChatCompletions, &chat, serde_json::json!({"type": "web_search"}), "web_search", Some("web_search")),
            (V::Responses, &input, serde_json::json!({"type": "function", "name": "f", "parameters": {}}), "f", None),
            (V::Responses, &input, serde_json::json!({"type": "custom", "name": "c"}), "c", None),
            (V::Responses, &input, serde_json::json!({"type": "web_search_preview"}), "web_search_preview", Some("web_search_preview")),
            (V::Responses, &input, serde_json::json!({"type": "code_interpreter", "container": {"type": "auto"}}), "code_interpreter", Some("code_interpreter")),
            (V::Responses, &input, serde_json::json!({"type": "file_search", "vector_store_ids": ["v"]}), "file_search", Some("file_search")),
            (V::AnthropicMessages, &messages, serde_json::json!({"name": "f", "input_schema": {"type": "object"}}), "f", None),
            (V::AnthropicMessages, &messages, serde_json::json!({"type": "web_search_20250305", "name": "web_search"}), "web_search", Some("web_search_20250305")),
            (V::GoogleGemini, &gemini, serde_json::json!({"functionDeclarations": [{"name": "f"}]}), "f", None),
            (V::GoogleGemini, &gemini, serde_json::json!({"googleSearch": {}}), "google_search", Some("google_search")),
            (V::GoogleGemini, &gemini, serde_json::json!({"code_execution": {}}), "code_execution", Some("code_execution")),
        ];
        for (version, base, tool, name, server_type) in cases {
            let mut body = base.clone();
            body["tools"] = serde_json::json!([tool, kept(version)]);
            let mut request = ApiRequest::parse(version, &bytes::Bytes::from(body.to_string())).unwrap();
            let removed = request.remove_tools(|n, t| {
                if n == "kept" {
                    return false;
                }
                assert_eq!((n, t), (name, server_type), "{version:?}");
                true
            });
            assert_eq!(removed, [name], "{version:?}");
            let sent: Value = serde_json::from_slice(&request.serialize().unwrap()).unwrap();
            assert_eq!(sent["tools"], serde_json::json!([kept(version)]), "{version:?} {name}");
        }

        // Offered outside `tools`: by a parameter on Chat, by an input item on
        // Responses.
        let mut search = ApiRequest::parse(V::ChatCompletions, &bytes::Bytes::from(serde_json::json!({
            "model": "m", "messages": [{"role": "user", "content": "hi"}], "web_search_options": {},
        }).to_string())).unwrap();
        assert_eq!(search.remove_tools(|n, t| n == "web_search" && t.is_some()), ["web_search"]);
        let sent: Value = serde_json::from_slice(&search.serialize().unwrap()).unwrap();
        assert!(sent.get("web_search_options").is_none());
        let mut added = ApiRequest::parse(V::Responses, &bytes::Bytes::from(serde_json::json!({
            "model": "m", "input": [
                {"type": "additional_tools", "role": "developer", "tools": [{"type": "web_search"}, kept(V::Responses)]},
                {"role": "user", "content": "hi"},
            ],
        }).to_string())).unwrap();
        assert_eq!(added.remove_tools(|n, _| n == "web_search"), ["web_search"]);
        let sent: Value = serde_json::from_slice(&added.serialize().unwrap()).unwrap();
        assert_eq!(sent["input"][0]["tools"], serde_json::json!([kept(V::Responses)]));
        // Grouped, beside a `content` member, and with a choice that still has a
        // tool to govern.
        let mut grouped = ApiRequest::parse(V::Responses, &bytes::Bytes::from(serde_json::json!({
            "model": "m", "tool_choice": "none", "input": [
                {"type": "additional_tools", "role": "developer", "content": "", "tools": [
                    {"type": "namespace", "name": "mcp__web", "tools": [{"type": "function", "name": "web_fetch"}]},
                    {"type": "namespace", "name": "mcp__x", "tools": [
                        {"type": "function", "name": "web_fetch"}, {"type": "function", "name": "run"},
                    ]},
                ]},
                {"role": "user", "content": "hi"},
            ],
        }).to_string())).unwrap();
        assert_eq!(
            grouped.remove_tools(|n, _| n.ends_with("__web_fetch")),
            ["mcp__web__web_fetch", "mcp__x__web_fetch"]
        );
        let sent: Value = serde_json::from_slice(&grouped.serialize().unwrap()).unwrap();
        assert_eq!(
            sent["input"][0]["tools"],
            serde_json::json!([{"type": "namespace", "name": "mcp__x", "tools": [{"type": "function", "name": "run"}]}])
        );
        assert_eq!(sent["tool_choice"], "none");

        // Made available in the middle of a conversation: declared, or by
        // reference. What the client takes away stays taken away, and is not
        // listed as removed by a rule.
        let mut updated = ApiRequest::parse(V::Responses, &bytes::Bytes::from(serde_json::json!({
            "model": "m", "tool_choice": "none", "input": [
                {"role": "user", "content": "hi"},
                {"type": "configuration_update", "tools": {
                    "add": [
                        {"definition": {"type": "web_search"}},
                        {"definition": kept(V::Responses)},
                        {"definition": {"type": "namespace", "name": "mcp__x", "description": "x", "tools": [
                            {"type": "function", "name": "web_fetch"}, {"type": "function", "name": "run"},
                        ]}},
                        {"reference": {"type": "function", "name": "web_fetch", "namespace": "mcp__y"}},
                        {"reference": {"type": "function", "name": "run", "namespace": "mcp__y"}},
                    ],
                    "remove": [{"type": "web_search"}],
                }},
                {"type": "configuration_update", "tools": {"replace": [{"definition": {"type": "web_search"}}]}},
            ],
        }).to_string())).unwrap();
        assert_eq!(
            updated.remove_tools(|n, _| n == "web_search" || n.ends_with("__web_fetch")),
            ["web_search", "mcp__x__web_fetch", "mcp__y__web_fetch"]
        );
        let sent: Value = serde_json::from_slice(&updated.serialize().unwrap()).unwrap();
        assert_eq!(
            sent["input"][1]["tools"],
            serde_json::json!({
                "add": [
                    {"definition": kept(V::Responses)},
                    {"definition": {"type": "namespace", "name": "mcp__x", "description": "x", "tools": [{"type": "function", "name": "run"}]}},
                    {"reference": {"type": "function", "name": "run", "namespace": "mcp__y"}},
                ],
                "remove": [{"type": "web_search"}],
            })
        );
        assert_eq!(sent["input"][2]["tools"], serde_json::json!({"replace": []}));
        assert_eq!(sent["tool_choice"], "none", "it still has a tool to govern");

        // A whole group by its name: it goes with the first member that does, and
        // is judged as a group when the request does not say what is in it.
        let by_name = ["mcp__top", "mcp__part", "mcp__gone", "mcp__shut", "mcp__unseen", "mcp__called", "mcp__fine"]
            .map(|name| serde_json::json!({"reference": {"type": "namespace", "name": name}}));
        let mut groups = ApiRequest::parse(V::Responses, &bytes::Bytes::from(serde_json::json!({
            "model": "m",
            "tools": [
                {"type": "namespace", "name": "mcp__top", "description": "x", "tools": [{"type": "function", "name": "web_fetch"}]},
                {"type": "function", "name": "run"},
            ],
            "input": [
                {"type": "additional_tools", "role": "developer", "content": "", "tools": [
                    {"type": "namespace", "name": "mcp__part", "description": "x", "tools": [
                        {"type": "function", "name": "web_fetch"}, {"type": "function", "name": "run"},
                    ]},
                    {"type": "namespace", "name": "mcp__gone", "description": "x", "tools": [{"type": "function", "name": "web_fetch"}]},
                ]},
                {"role": "user", "content": "hi"},
                // Known from its calls alone.
                {"type": "function_call", "call_id": "1", "namespace": "mcp__called", "name": "run", "arguments": "{}"},
                {"type": "function_call", "call_id": "2", "namespace": "mcp__called", "name": "web_fetch", "arguments": "{}"},
                {"type": "function_call", "call_id": "3", "namespace": "mcp__called", "name": "x__web_fetch", "arguments": "{}"},
                {"type": "function_call", "call_id": "4", "namespace": "mcp__fine", "name": "run", "arguments": "{}"},
                {"type": "configuration_update", "tools": {"add": by_name}},
            ],
        }).to_string())).unwrap();
        let blocked = |n: &str, _: Option<&str>| n.ends_with("__web_fetch") || n.starts_with("mcp__shut__");
        let named = [
            "mcp__top__web_fetch",
            "mcp__part__web_fetch",
            "mcp__gone__web_fetch",
            "mcp__shut__",
            "mcp__called__web_fetch",
            "mcp__called__x__web_fetch",
        ];
        assert_eq!(groups.tools_remove_would_take(blocked), named);
        assert_eq!(groups.remove_tools(blocked), named);
        let sent: Value = serde_json::from_slice(&groups.serialize().unwrap()).unwrap();
        assert_eq!(
            sent["input"][6]["tools"]["add"],
            serde_json::json!([
                {"reference": {"type": "namespace", "name": "mcp__unseen"}},
                {"reference": {"type": "namespace", "name": "mcp__fine"}},
            ])
        );

        // An entry is read by the tool it holds: a null beside it hides nothing,
        // and neither does a second one.
        let hidden = |tool: Value| {
            let body = serde_json::json!({"model": "m", "input": [
                {"role": "user", "content": "hi"},
                {"type": "configuration_update", "tools": {"add": [tool]}},
            ]});
            ApiRequest::parse(V::Responses, &bytes::Bytes::from(body.to_string())).unwrap()
        };
        let run = serde_json::json!({"type": "function", "name": "run"});
        for (entry, name) in [
            (serde_json::json!({"definition": null, "reference": {"type": "web_search"}}), "web_search"),
            (serde_json::json!({"definition": run, "reference": {"type": "web_search"}}), "web_search"),
            (serde_json::json!({"type": "web_search"}), "web_search"),
            (serde_json::json!({"reference": {"type": "function", "name": "web_search", "namespace": ""}}), "web_search"),
            (serde_json::json!({"reference": {"type": "namespace", "name": "mcp__shut", "tools": null}}), "mcp__shut__"),
            (serde_json::json!({"reference": {"type": "namespace", "name": "mcp__shut", "tools": []}}), "mcp__shut__"),
        ] {
            let mut request = hidden(entry.clone());
            assert_eq!(request.remove_tools(|n, _| n == "web_search" || n.starts_with("mcp__shut__")), [name], "{entry}");
            let sent: Value = serde_json::from_slice(&request.serialize().unwrap()).unwrap();
            assert_eq!(sent["input"][1]["tools"]["add"], serde_json::json!([]), "{entry}");
        }
        // Members beside a reference's name do not narrow it.
        let mut listed = ApiRequest::parse(V::Responses, &bytes::Bytes::from(serde_json::json!({"model": "m", "input": [
            {"type": "function_call", "call_id": "1", "namespace": "mcp__x", "name": "web_fetch", "arguments": "{}"},
            {"type": "configuration_update", "tools": {"add": [
                {"reference": {"type": "namespace", "name": "mcp__x", "tools": [run]}},
            ]}},
        ]}).to_string())).unwrap();
        assert_eq!(listed.remove_tools(|n, _| n == "mcp__x__web_fetch"), ["mcp__x__web_fetch"]);
        let sent: Value = serde_json::from_slice(&listed.serialize().unwrap()).unwrap();
        assert_eq!(sent["input"][1]["tools"]["add"], serde_json::json!([]));
        let mut kept_entry = hidden(serde_json::json!({"definition": null, "reference": run}));
        assert!(kept_entry.remove_tools(|n, _| n == "web_search").is_empty());

        let mut forced = ApiRequest::parse(V::Responses, &bytes::Bytes::from(serde_json::json!({
            "model": "m", "input": "hi", "tools": [{"type": "web_search_preview"}, kept(V::Responses)],
            "tool_choice": {"type": "web_search_preview"},
        }).to_string())).unwrap();
        forced.remove_tools(|_, t| t.is_some());
        let sent: Value = serde_json::from_slice(&forced.serialize().unwrap()).unwrap();
        assert_eq!(sent["tool_choice"], "none");
    }

#[cfg(test)]
mod tests;

#[cfg(test)]
mod server_run_result_properties {
    use super::{is_server_run_result, server_run_text, set_server_run_text};
    use proptest::prelude::*;
    use serde_json::{Value, json};

    const KINDS: [(&str, &[&str]); 7] = [
        ("mcp_call", &["output", "error"]),
        ("code_interpreter_call", &["outputs"]),
        ("file_search_call", &["results"]),
        ("mcp_approval_response", &["reason"]),
        ("computer_call_output", &["output", "acknowledged_safety_checks"]),
        ("mcp_tool_result", &["content"]),
        ("web_fetch_tool_result", &["content"]),
    ];

    /// Any JSON an attacker can put under a result's field, keyed only by what
    /// is no structural key.
    fn tree() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof!["[A-Z]{4,8}".prop_map(Value::String), any::<i32>().prop_map(|n| json!(n)), Just(Value::Null)];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                proptest::collection::btree_map("[a-z]{3,6}x", inner, 0..4)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// Every string under a result's field is read, wherever it hides, and
        /// a write leaves none of them; what pairs the result with its call
        /// stays. Not a property: that a read is meaningful text, or that a
        /// write is idempotent in the wire's order of keys.
        #[test]
        fn no_string_under_a_result_is_unread_or_survives_a_write(
            kind in 0..KINDS.len(),
            field in 0usize..2,
            payload in tree(),
            path in proptest::collection::vec("[a-z]{3,6}x", 0..4),
            hidden in "[A-Z]{9,12}",
        ) {
            let (kind, fields) = KINDS[kind];
            let field = fields[field % fields.len()];
            let mut nested = json!({"keep": payload, "hidden": hidden});
            for key in path.iter().rev() {
                nested = json!({ key: [nested] });
            }
            let mut item = json!({"type": kind, "id": "the-id", "call_id": "the-call", "tool_use_id": "the-use", field: nested});
            prop_assert!(is_server_run_result(&item));
            let read = server_run_text(&item).unwrap_or_default();
            prop_assert!(read.contains(&hidden), "{read} of {item}");

            set_server_run_text(&mut item, "W");
            let written = server_run_text(&item).unwrap_or_default();
            prop_assert!(written.split('\n').all(|line| line == "W"), "{written}");
            prop_assert_eq!(written.split('\n').count(), read.split('\n').count());
            prop_assert!(!item.to_string().contains(&hidden));
            for (key, want) in [("type", kind), ("id", "the-id"), ("call_id", "the-call"), ("tool_use_id", "the-use")] {
                prop_assert_eq!(item[key].as_str(), Some(want));
            }
        }

        /// What names no text is read by nothing, and left as sent: an id, a
        /// link, encrypted bytes, a base64 source's data. The positive control
        /// is the property above.
        #[test]
        fn a_structural_key_is_neither_read_nor_written(secret in "[A-Z]{9,12}", kind in 0..KINDS.len()) {
            let (kind, fields) = KINDS[kind];
            let held = json!({
                "url": secret, "image_url": secret, "file_id": secret, "encrypted_content": secret,
                "encrypted_stdout": secret, "tool_use_id": secret, "code": secret, "media_type": secret,
                "source": {"type": "base64", "data": secret},
            });
            let mut item = json!({"type": kind, "id": secret, fields[0]: held});
            let sent = item.clone();
            prop_assert_eq!(server_run_text(&item), None);
            set_server_run_text(&mut item, "W");
            prop_assert_eq!(item, sent);
        }
    }

    proptest! {
        /// A Gemini server-run part: every string under its output is read and
        /// none survives a write, and what pairs it with its call or says how it
        /// ended stays — under either proto3 spelling.
        #[test]
        fn a_gemini_results_output_is_read_and_written_and_its_call_kept(
            payload in tree(),
            path in proptest::collection::vec("[a-z]{3,6}x", 0..4),
            hidden in "[A-Z]{9,12}",
            snake in any::<bool>(),
        ) {
            let mut nested = json!({"keep": payload, "hidden": hidden});
            for key in path.iter().rev() {
                nested = json!({ key: [nested] });
            }
            let (code, tool) = if snake { ("code_execution_result", "tool_response") } else { ("codeExecutionResult", "toolResponse") };
            for (mut part, keep) in [
                (json!({code: {"outcome": "OUTCOME_OK", "id": "the-id", "output": hidden}}), ("outcome", "OUTCOME_OK")),
                (json!({tool: {"toolType": "URL_CONTEXT", "id": "the-id", "response": nested.clone()}}), ("toolType", "URL_CONTEXT")),
            ] {
                let member = part.as_object().and_then(|o| o.keys().next().cloned()).unwrap_or_default();
                prop_assert!(super::is_gemini_server_run_result(&part));
                prop_assert_eq!(super::gemini_server_run_call_id(&part), "the-id");
                let read = super::gemini_server_run_text(&part).unwrap_or_default();
                prop_assert!(read.contains(&hidden), "{read} of {part}");
                super::set_gemini_server_run_text(&mut part, "W");
                prop_assert!(!part.to_string().contains(&hidden));
                prop_assert_eq!(part[&member]["id"].as_str(), Some("the-id"));
                prop_assert_eq!(part[&member][keep.0].as_str(), Some(keep.1));
            }
        }
    }

    /// A Gemini part carrying a result under both proto3 spellings has both
    /// read and both written, so neither rides through unread.
    #[test]
    fn a_gemini_part_with_two_spellings_has_both_read() {
        let mut part = json!({"codeExecutionResult": {"output": "first"}, "code_execution_result": {"output": "SECOND"}});
        assert_eq!(super::gemini_server_run_text(&part).as_deref(), Some("first\nSECOND"));
        super::set_gemini_server_run_text(&mut part, "W");
        assert!(!part.to_string().contains("SECOND") && !part.to_string().contains("first"));
        let only_snake = json!({"tool_response": {"id": "the-id", "response": {"text": "x"}}});
        assert_eq!(super::gemini_server_run_call_id(&only_snake), "the-id");
        let id_on_the_second = json!({"codeExecutionResult": {"output": "a"}, "code_execution_result": {"id": "e1", "output": "b"}});
        assert_eq!(super::gemini_server_run_call_id(&id_on_the_second), "e1");
    }

    /// A Gemini tool response's keys are the client's: a string under a key an
    /// item's result would hold no text in (`status`, `url`, `code`, base64
    /// `data`) is read all the same, and none survives a write.
    #[test]
    fn a_gemini_tool_response_is_read_whatever_its_keys() {
        let mut part = json!({"toolResponse": {"toolType": "URL_CONTEXT", "id": "u1", "response":
            {"status": "S1", "url": "S2", "code": "S3", "x": {"type": "base64", "data": "S4"}}}});
        let read = super::gemini_server_run_text(&part).unwrap_or_default();
        for hidden in ["S1", "S2", "S3", "S4"] {
            assert!(read.contains(hidden), "{hidden} unread in {read}");
        }
        super::set_gemini_server_run_text(&mut part, "W");
        assert!(["S1", "S2", "S3", "S4"].iter().all(|h| !part.to_string().contains(h)), "{part}");
        assert_eq!(part["toolResponse"]["id"], "u1");
        assert_eq!(part["toolResponse"]["toolType"], "URL_CONTEXT");
    }

    /// A client-run tool's result and everything else is not this reader's: the
    /// names the two kinds differ by, on both sides.
    #[test]
    fn only_a_server_run_result_is_one() {
        for kind in ["tool_result", "function_call_output", "shell_call_output", "web_search_call", "mcp_list_tools", "tool_search_output", "tool_search_call", "reasoning", "message", "text", "image"] {
            assert!(!is_server_run_result(&json!({"type": kind})), "{kind}");
        }
        for kind in ["mcp_tool_result", "code_execution_tool_result", "bash_code_execution_tool_result", "a_future_tool_result"] {
            assert!(is_server_run_result(&json!({"type": kind})), "{kind}");
        }
        assert!(!is_server_run_result(&json!({"content": "no type"})));
        // A Gemini part: the results of tools the server ran, never the calls,
        // a client-run function's response, or a member that is no object —
        // and only on the Gemini path: another protocol's item carrying such
        // a member is no server-run result.
        for part in [json!({"executableCode": {"code": "x"}}), json!({"toolCall": {"toolType": "URL_CONTEXT"}}),
                     json!({"functionResponse": {"name": "f", "response": {}}}), json!({"text": "t"}), json!({"codeExecutionResult": "x"})] {
            assert!(!super::is_gemini_server_run_result(&part), "{part}");
        }
        for part in [json!({"codeExecutionResult": {}}), json!({"code_execution_result": {}}), json!({"toolResponse": {}}), json!({"tool_response": {}})] {
            assert!(super::is_gemini_server_run_result(&part), "{part}");
            assert!(!is_server_run_result(&part), "{part}");
        }
        assert!(!is_server_run_result(&json!({"role": "user", "content": "hi", "toolResponse": {"response": {"x": "y"}}})));
    }
}
