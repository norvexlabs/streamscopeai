//! Which tasks and contexts a call names, and which ones an agent's answer does.
//!
//! An agent behind the gateway has one caller, the gateway, so it cannot tell the
//! tasks of one person from another's: whose they are is the gateway's to know.
//! This module reads the ids, and decides nothing about them.
//!
//! Invariant to preserve: every id the agent would act on is read, or the call is
//! refused. ProtoJSON takes a field by its JSON name (`taskId`) and by its name in
//! the protocol (`task_id`), so both are read, and both at once are refused: which
//! one an agent keeps is its own choice. So is an id that is not a string, and so is a
//! name that differs from one of the two in its case or its underscores alone (`ID`,
//! `taskid`): JSON readers that ignore case take it for the field.
//! Fields as in the A2A 1.0.1 protocol file, fetched 2026-12-29.

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::model::{A2aMethod, A2aRequest};
use crate::config::TenantId;
use crate::ids::{A2aAccount, A2aAgentId, WorkspaceId};

/// The most tasks one message may refer to.
pub const MAX_REFERENCES: usize = 100;

/// The longest id read, in bytes: an agent may write its whole state in one.
pub const MAX_ID_BYTES: usize = 64 * 1024;

/// The tasks and the context a call names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Named {
    /// The task acted on first, then those a message refers to; each once.
    pub tasks: Vec<String>,
    pub context: Option<String>,
}

impl Named {
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty() && self.context.is_none()
    }

    fn task(&mut self, id: Option<&str>) {
        if let Some(id) = id
            && !self.tasks.iter().any(|t| t == id)
        {
            self.tasks.push(id.to_string());
        }
    }
}

/// Why a call is refused before anyone is asked whose task it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Its parameters cannot be read one way only. What is wrong, never a value.
    Params(&'static str),
    /// It asks the agent to call an address back, which would carry a task's
    /// content around the gateway.
    PushConfig,
}

type Read<T> = Result<T, Refusal>;

/// The key of the place an agent keeps its tasks in: its address, and the `tenant` its
/// card gives, which chooses among the agents behind one address. The case of a host, a
/// port written out, or a slash at the end does not make another place of it.
pub fn agent_key(agent_url: &str, agent_card: &Value) -> Vec<u8> {
    let one_spelling = url::Url::parse(agent_url).map(String::from).unwrap_or_else(|_| agent_url.to_string());
    let mut hash = Sha256::new_with_prefix(one_spelling.trim_end_matches('/').as_bytes());
    if let Some(tenant) = card_tenant(agent_card) {
        hash.update(b"\0");
        hash.update(tenant.as_bytes());
    }
    hash.finalize().to_vec()
}

/// The `tenant` a call to the agent of this card carries. Empty is absent.
pub fn card_tenant(agent_card: &Value) -> Option<String> {
    super::card::extract_jsonrpc_interface(agent_card)?.tenant.filter(|t| !t.is_empty())
}

const TWICE: Refusal = Refusal::Params("the request gives one field under two names");

/// Refuse an envelope with a member an agent could read as another of its members:
/// the method and the params judged are then the ones it acts on.
pub fn envelope_reads_once(envelope: &Value) -> Read<()> {
    let Some(envelope) = envelope.as_object() else { return Ok(()) };
    for name in ["jsonrpc", "id", "method", "params"] {
        member(envelope, name, name)?;
    }
    Ok(())
}

/// Under any of its names: an agent may take the one of an earlier protocol version.
fn asks_a_call_back(name: &str) -> bool {
    folded(name).collect::<String>().contains("pushnotification")
}

/// An id beside the ones the method defines, or an address to call back: the agent may
/// read it all the same, as an earlier protocol version did.
fn no_other_id(params: &Map<String, Value>, defined: &str) -> Read<()> {
    let stray = |name: &str| {
        let name: String = folded(name).collect();
        name != defined && ["id", "taskid", "contextid", "referencetaskids"].contains(&name.as_str())
    };
    if params.iter().any(|(name, v)| !v.is_null() && asks_a_call_back(name)) {
        return Err(Refusal::PushConfig);
    }
    if params.iter().any(|(name, v)| !v.is_null() && stray(name)) {
        return Err(Refusal::Params("the request names a task or a conversation where its method has none"));
    }
    Ok(())
}

/// What `request` names. `tenant` is the routing value of the agent's own card.
pub fn named_by(request: &A2aRequest, tenant: Option<&str>) -> Read<Named> {
    let mut named = Named::default();
    let none = Map::new();
    let params = match &request.params {
        Value::Null => &none,
        Value::Object(params) => params,
        _ => return Err(Refusal::Params("the request's params are not an object")),
    };
    // It chooses the agent behind a shared endpoint: another one holds other
    // people's tasks.
    if text(params, "tenant", "tenant")?.is_some_and(|t| Some(t) != tenant) {
        return Err(Refusal::Params("the tenant is not the one of the agent's card"));
    }
    match request.method {
        A2aMethod::GetTask | A2aMethod::CancelTask | A2aMethod::SubscribeToTask => {
            no_other_id(params, "id")?;
            let id = text(params, "id", "id")?.ok_or(Refusal::Params("the request names no task"))?;
            named.task(Some(id));
        }
        A2aMethod::ListTasks => {
            no_other_id(params, "contextid")?;
            named.context = text(params, "contextId", "context_id")?.map(str::to_string);
        }
        A2aMethod::SendMessage | A2aMethod::SendStreamingMessage => {
            no_other_id(params, "")?;
            if let Some(configuration) = object(params, "configuration", "configuration")?
                && configuration.iter().any(|(name, v)| !v.is_null() && asks_a_call_back(name))
            {
                return Err(Refusal::PushConfig);
            }
            let Some(message) = object(params, "message", "message")? else { return Ok(named) };
            if message.iter().any(|(name, v)| !v.is_null() && asks_a_call_back(name)) {
                return Err(Refusal::PushConfig);
            }
            named.task(text(message, "taskId", "task_id")?);
            named.context = text(message, "contextId", "context_id")?.map(str::to_string);
            for id in references(message)? {
                named.task(Some(id));
            }
        }
        // Refused, or about no task.
        A2aMethod::CreateTaskPushNotificationConfig
        | A2aMethod::GetTaskPushNotificationConfig
        | A2aMethod::ListTaskPushNotificationConfigs
        | A2aMethod::DeleteTaskPushNotificationConfig
        | A2aMethod::GetExtendedAgentCard
        | A2aMethod::Unknown(_) => {}
    }
    Ok(named)
}

/// One task of an answer and the context it belongs to, or a context alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Given {
    pub task: Option<String>,
    pub context: Option<String>,
}

/// What an answer, whole or one event of a stream, is about: its `result`, or the
/// event itself where an agent wraps none. The `id` of an envelope is the request's,
/// never a task's. `None` when it names nothing.
///
/// Read from what the agent sent, before anything is left out of it: what is not
/// served is still in the caller's audit row. One that cannot be read but holds no id
/// at all, such as a proxy's bare `{"message": "Unauthorized"}`, names nothing.
pub fn given_in(envelope: &Value) -> Read<Option<Given>> {
    match strictly_given_in(envelope) {
        Err(_) if !holds_an_id(envelope) && !holds_task_content(envelope) => Ok(None),
        read => read,
    }
}

/// Whether an envelope gives something of a task or a message, under `result` or bare.
pub fn answers(envelope: &Value) -> bool {
    envelope.get("result").is_some_and(|r| !r.is_null()) || holds_task_content(envelope)
}

/// Whether an answer holds an id of a task or of a conversation anywhere. The `id` of
/// an envelope is none.
fn holds_an_id(envelope: &Value) -> bool {
    let is_envelope = |m: &Map<String, Value>| ["jsonrpc", "result", "error"].iter().any(|k| m.contains_key(*k));
    match envelope {
        Value::Object(m) if is_envelope(m) => holds_more_than_its_id(m),
        other => id_within(other),
    }
}

/// Take the details out of an error whose details hold what a task does, and say so there:
/// an agent may put a task there, or the message it was sent, and they cannot be told
/// apart. Its code and its text stay. Whether something was taken out.
pub fn without_task_in_error(envelope: &mut Value) -> bool {
    if let Some(error) = envelope.get_mut("error").and_then(Value::as_object_mut)
        && error.get("data").is_some_and(holds_task_content)
    {
        error.insert("data".to_string(), json!([{"withheld": "the agent's details hold a message or a task, which may be another person's"}]));
        return true;
    }
    false
}

/// Whether the body of an HTTP refusal is about the call alone, such as a proxy's
/// `{"id": "req-9", "message": "Unauthorized"}`: that `id` is the request's.
pub fn refuses_the_call(body: &Value) -> bool {
    matches!(body, Value::Object(m) if !holds_more_than_its_id(m)) && !holds_task_content(body)
}

/// Whether what a task holds is anywhere in `v`: what one may say in an error is that a
/// task cannot be read, not the task.
fn holds_task_content(v: &Value) -> bool {
    const ALWAYS: [&str; 7] = ["artifact", "artifacts", "history", "parts", "tasks", "statusupdate", "artifactupdate"];
    const AS_OBJECTS: [&str; 3] = ["task", "status", "message"];
    let is = |name: &str, one_of: &[&str]| one_of.iter().any(|f| folded(name).eq(f.chars()));
    match v {
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| !v.is_null() && is(k, &ALWAYS) || v.is_object() && is(k, &AS_OBJECTS) || holds_task_content(v)),
        Value::Array(items) => items.iter().any(holds_task_content),
        _ => false,
    }
}

fn holds_more_than_its_id(m: &Map<String, Value>) -> bool {
    m.iter().any(|(k, v)| k != "id" && (gives_id(k, v) || id_within(v)))
}

fn id_within(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().any(|(k, v)| gives_id(k, v) || id_within(v)),
        Value::Array(items) => items.iter().any(id_within),
        _ => false,
    }
}

/// Whether a member no protocol gives names a task or holds one under its own name. An
/// `id`, a `status` or a `message` alone is not one's: a usage record or a trace has its own.
fn speaks_of_a_task(name: &str, v: &Value) -> bool {
    const PAYLOADS: [&str; 6] = ["task", "tasks", "statusupdate", "artifactupdate", "artifact", "artifacts"];
    fn names_one(name: &str, v: &Value) -> bool {
        let is = |one_of: &[&str]| one_of.iter().any(|f| folded(name).eq(f.chars()));
        !v.is_null() && is(&["taskid", "contextid"]) || (v.is_object() || v.is_array()) && is(&PAYLOADS) || within(v)
    }
    fn within(v: &Value) -> bool {
        match v {
            Value::Object(m) => m.iter().any(|(k, v)| names_one(k, v)),
            Value::Array(items) => items.iter().any(within),
            _ => false,
        }
    }
    names_one(name, v)
}

/// Whether a member of an answer is what a task sent bare holds.
fn is_task_field(name: &str, v: &Value) -> bool {
    (v.is_object() || v.is_array()) && ["status", "artifacts", "history"].iter().any(|f| folded(name).eq(f.chars()))
}

/// A member that is null is absent: some agents write every member they know.
fn gives_id(name: &str, v: &Value) -> bool {
    !v.is_null() && ["id", "taskid", "contextid"].iter().any(|id| folded(name).eq(id.chars()))
}

fn strictly_given_in(envelope: &Value) -> Read<Option<Given>> {
    let envelope = match envelope {
        Value::Object(envelope) => envelope,
        Value::Array(_) => return Err(Refusal::Params("an answer holds several")),
        _ => return Ok(None),
    };
    let result = member(envelope, "result", "result")?;
    // Under another case it is an error to some clients.
    member(envelope, "error", "error")?;
    // An error is served, and what is beside a result is kept: neither is a place for a task.
    for (name, v) in envelope {
        let beside = result.is_some() && name != "result" && name != "id";
        if beside && (gives_id(name, v) || speaks_of_a_task(name, v)) || name == "error" && holds_task_content(v) {
            return Err(Refusal::Params("an answer about a task holds another beside it"));
        }
    }
    match result {
        Some(Value::Object(result)) => given_by(result),
        Some(_) => Err(Refusal::Params("the result is not an object")),
        None if envelope.contains_key("jsonrpc") || envelope.contains_key("error") => {
            let bare: Map<String, Value> = envelope
                .iter()
                .filter(|(k, _)| !["id", "jsonrpc", "error"].contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let given = given_by(&bare)?;
            // Its `id` is the request's, or the one thing that says whose this is.
            if given.as_ref().is_none_or(|g| g.task.is_none()) && bare.iter().any(|(k, v)| is_task_field(k, v)) {
                return Err(Refusal::Params("an answer holds a task it does not name"));
            }
            Ok(given)
        }
        None => given_by(envelope),
    }
}

/// The members of an answer: its payloads, and the fields of a task, a message or an
/// update sent bare. What any other holds is not looked at to settle whose it is.
const READ: [&str; 21] = [
    "task", "message", "statusupdate", "artifactupdate", "id", "taskid", "contextid", "status",
    "artifacts", "artifact", "history", "metadata", "kind", "messageid", "role", "parts", "extensions",
    "referencetaskids", "append", "lastchunk", "final",
];

/// One payload under its name or, as `GetTask` answers, the payload itself. Both at
/// once, or a list of tasks ([`listed`]), is not one answer.
fn given_by(result: &Map<String, Value>) -> Read<Option<Given>> {
    let mut given: Option<Given> = None;
    for (json, proto, id) in [
        ("task", "task", ("id", "id")),
        ("message", "message", ("taskId", "task_id")),
        ("statusUpdate", "status_update", ("taskId", "task_id")),
        ("artifactUpdate", "artifact_update", ("taskId", "task_id")),
    ] {
        let Some(payload) = object(result, json, proto)? else { continue };
        if given.is_some() {
            return Err(Refusal::Params("an answer holds two payloads"));
        }
        given = Some(about(payload, id)?);
        let of_it: String = folded(json).collect();
        for (name, v) in result.iter().filter(|(name, _)| !folded(name).eq(of_it.chars())) {
            let of_a_message = v.is_array() && folded(name).eq("parts".chars());
            if gives_id(name, v) || of_a_message || is_task_field(name, v) || speaks_of_a_task(name, v) {
                return Err(Refusal::Params("an answer holds something of a task beside its payload"));
            }
        }
    }
    if member(result, "tasks", "tasks")?.is_some() {
        return Err(Refusal::Params("an answer about one task lists several"));
    }
    for (name, v) in result {
        if !READ.iter().any(|known| folded(name).eq(known.chars())) && speaks_of_a_task(name, v) {
            return Err(Refusal::Params("an answer holds a task where none is read"));
        }
    }
    // A task gives its own id as `id`; a message or an update sent bare names its task
    // as `taskId`.
    let of_its_task = about(result, ("taskId", "task_id"))?;
    let is_message = member(result, "parts", "parts")?.is_some();
    let own = if is_message { None } else { text(result, "id", "id")? };
    if given.is_none() {
        if !is_message
            && own.is_none()
            && of_its_task == Given::default()
            && result.iter().any(|(k, v)| !READ.iter().any(|known| folded(k).eq(known.chars())) && holds_task_content(v))
        {
            return Err(Refusal::Params("an answer holds a task it does not name"));
        }
        given = Some(match (own, &of_its_task.task) {
            (Some(own), Some(other)) if own != other => return Err(Refusal::Params("an answer names two tasks")),
            (Some(own), _) => Given { task: Some(own.to_string()), ..of_its_task },
            (None, _) => of_its_task,
        });
    }
    Ok(given.filter(|g| *g != Given::default()))
}

/// Each task a `ListTasks` result holds, in order; one whose ids cannot be read is no
/// one's.
pub fn listed(result: &Value) -> Read<Vec<Given>> {
    let list = result.as_object().ok_or(Refusal::Params("the list of tasks is not an object"))?;
    let tasks = match member(list, "tasks", "tasks")? {
        None => return Ok(Vec::new()),
        Some(Value::Array(tasks)) => tasks,
        Some(_) => return Err(Refusal::Params("the tasks are not a list")),
    };
    Ok(tasks.iter().map(|t| t.as_object().and_then(|t| about(t, ("id", "id")).ok()).unwrap_or_default()).collect())
}

/// The longest page token of an agent, in bytes.
const MAX_PAGE_TOKEN_BYTES: usize = 32 * 1024;

/// The longest one read back: sealed, a token is a third longer and some.
const MAX_SEALED_TOKEN_BYTES: usize = MAX_PAGE_TOKEN_BYTES * 3 / 2;

/// Take the page a `ListTasks` asks for out of its params.
pub fn take_page_token(params: &mut Value) -> Read<Option<String>> {
    let Some(params) = params.as_object_mut() else { return Ok(None) };
    let token = match member(params, "pageToken", "page_token")? {
        None => None,
        Some(Value::String(token)) if token.is_empty() => None,
        Some(Value::String(token)) if token.len() <= MAX_SEALED_TOKEN_BYTES => Some(token.clone()),
        Some(_) => return Err(Refusal::Params("the page token is not valid")),
    };
    params.remove("pageToken");
    params.remove("page_token");
    Ok(token)
}

/// Who a page token is sealed for: one caller, at one agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageOwner {
    pub tenant: TenantId,
    pub agent: A2aAgentId,
    pub workspace: WorkspaceId,
    pub account: A2aAccount,
}

/// An agent's page token as its caller gets it. The agent pages over everyone's
/// tasks, so its token may name one of another person's, and one guessed would read
/// from there: it is closed to the caller, and opens for the same `owner` alone.
/// `None` for one too long to come back.
pub fn seal_page_token(token: &str, owner: &PageOwner, master: &crate::crypto::Ring) -> Option<String> {
    if token.len() > MAX_PAGE_TOKEN_BYTES {
        return None;
    }
    master.derived(|key| page_key(owner, key)).seal(token).ok()
}

/// The agent's token in one [`seal_page_token`] gave to `owner`.
pub fn open_page_token(sealed: &str, owner: &PageOwner, master: &crate::crypto::Ring) -> Option<String> {
    master.derived(|key| page_key(owner, key)).open(sealed).ok()
}

fn page_key(owner: &PageOwner, master: &[u8; 32]) -> [u8; 32] {
    let mut info = b"streamscope-a2a-page-v1".to_vec();
    // The order is part of the key: a token given out opens only under the same one.
    for id in [owner.tenant.uuid(), owner.agent.uuid(), owner.workspace.uuid(), owner.account.uuid()] {
        info.extend_from_slice(id.as_bytes());
    }
    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, master)
        .expand(&info, &mut key)
        .expect("HKDF expand: 32 bytes is always valid for SHA-256");
    key
}

fn about(payload: &Map<String, Value>, (json, proto): (&str, &str)) -> Read<Given> {
    Ok(Given {
        task: text(payload, json, proto)?.map(str::to_string),
        context: text(payload, "contextId", "context_id")?.map(str::to_string),
    })
}

fn references(message: &Map<String, Value>) -> Read<Vec<&str>> {
    let not_ids = Refusal::Params("the tasks the message refers to are not a list of ids");
    let list = match member(message, "referenceTaskIds", "reference_task_ids")? {
        None => return Ok(Vec::new()),
        Some(Value::Array(list)) => list,
        Some(_) => return Err(not_ids),
    };
    if list.len() > MAX_REFERENCES {
        return Err(Refusal::Params("the message refers to too many tasks"));
    }
    list.iter().map(|id| id.as_str().filter(|id| !id.is_empty()).ok_or(not_ids).and_then(short)).collect()
}

/// A name as a reader that ignores case and underscores compares it. Both cases are
/// folded: a long `s` is an S in one direction, a kelvin sign a K in the other.
fn folded(name: &str) -> impl Iterator<Item = char> {
    name.chars().filter(|c| *c != '_').flat_map(char::to_uppercase).flat_map(char::to_lowercase)
}

/// The member under either of its two names. `null` is absent.
fn member<'a>(m: &'a Map<String, Value>, json: &str, proto: &str) -> Read<Option<&'a Value>> {
    if m.keys().any(|k| k != json && k != proto && folded(k).eq(folded(json))) {
        return Err(Refusal::Params("the name of a field is not written as the protocol writes it"));
    }
    let given = |key: &str| m.get(key).filter(|v| !v.is_null());
    match (given(json), given(proto).filter(|_| json != proto)) {
        (Some(_), Some(_)) => Err(TWICE),
        (one, other) => Ok(one.or(other)),
    }
}

/// An id. Empty is absent, as the protocol's default for a string is.
fn text<'a>(m: &'a Map<String, Value>, json: &str, proto: &str) -> Read<Option<&'a str>> {
    match member(m, json, proto)? {
        None => Ok(None),
        Some(Value::String(id)) if id.is_empty() => Ok(None),
        Some(Value::String(id)) => short(id).map(Some),
        Some(_) => Err(Refusal::Params("an id is not a string")),
    }
}

fn short(id: &str) -> Read<&str> {
    if id.len() > MAX_ID_BYTES { Err(Refusal::Params("an id is too long")) } else { Ok(id) }
}

fn object<'a>(m: &'a Map<String, Value>, json: &str, proto: &str) -> Read<Option<&'a Map<String, Value>>> {
    match member(m, json, proto)? {
        None => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o)),
        Some(_) => Err(Refusal::Params("a member that must be an object is not one")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(method: &str, params: Value) -> A2aRequest {
        A2aRequest { rpc_id: json!(1), method: A2aMethod::parse(method), params }
    }

    fn named(tasks: &[&str], context: Option<&str>) -> Named {
        Named { tasks: tasks.iter().map(|t| t.to_string()).collect(), context: context.map(str::to_string) }
    }

    #[test]
    fn every_id_a_call_names_is_read_under_both_spellings() {
        for method in ["SendMessage", "SendStreamingMessage"] {
            for message in [
                json!({"taskId": "t", "contextId": "c", "referenceTaskIds": ["r", "t", "s"]}),
                json!({"task_id": "t", "context_id": "c", "reference_task_ids": ["r", "t", "s"]}),
            ] {
                let read = named_by(&call(method, json!({"message": message})), None);
                assert_eq!(read, Ok(named(&["t", "r", "s"], Some("c"))), "{message}");
            }
        }
        for method in ["GetTask", "CancelTask", "SubscribeToTask"] {
            assert_eq!(named_by(&call(method, json!({"id": "t"})), None), Ok(named(&["t"], None)), "{method}");
            for none in [json!({}), json!({"id": ""}), json!({"id": null}), json!({"taskId": "t"})] {
                assert!(named_by(&call(method, none.clone()), None).is_err(), "{method} {none}");
            }
        }
        for params in [json!({"contextId": "c"}), json!({"context_id": "c"})] {
            assert_eq!(named_by(&call("ListTasks", params), None), Ok(named(&[], Some("c"))));
        }
        let new = json!({"message": {"messageId": "m", "taskId": "", "contextId": null}});
        assert!(named_by(&call("SendMessage", new), None).unwrap().is_empty(), "a new conversation names nothing");
    }

    #[test]
    fn a_call_that_reads_two_ways_is_refused() {
        for message in [
            json!({"taskId": "a", "task_id": "b"}),
            json!({"taskId": "a", "task_id": "a"}),
            json!({"contextId": "a", "context_id": "b"}),
            json!({"referenceTaskIds": ["a"], "reference_task_ids": ["b"]}),
            json!({"taskId": 7}),
            json!({"contextId": ["c"]}),
            json!({"referenceTaskIds": "a"}),
            json!({"referenceTaskIds": ["a", 7]}),
            json!({"referenceTaskIds": [""]}),
            json!({"taskID": "a"}),
            json!({"taskId": "a", "TASKID": "b"}),
            json!({"ta\u{17f}kId": "a"}),
            json!({"tas\u{212a}_id": null}),
            json!({"Context_Id": "a"}),
            json!({"referencetaskids": ["a"]}),
            json!("a text"),
        ] {
            let read = named_by(&call("SendMessage", json!({"message": message})), None);
            assert!(matches!(read, Err(Refusal::Params(_))), "{message}: {read:?}");
        }
        for params in [json!(["t"]), json!({"id": "t", "ID": "u"}), json!({"id": "t", "Tenant": "u"})] {
            assert!(named_by(&call("GetTask", params.clone()), None).is_err(), "{params}");
        }
        for params in [json!({"Message": {"taskId": "t"}}), json!({"message": {}, "Configuration": {}}),
                       json!({"message": {}, "configuration": {"TaskPushNotificationConfig": {}}})] {
            assert!(named_by(&call("SendMessage", params.clone()), None).is_err(), "{params}");
        }
        assert!(take_page_token(&mut json!({"PageToken": "p"})).is_err());
        // What is the caller's own to name stays: metadata is a map.
        let free = json!({"message": {"metadata": {"TaskID": "x"}, "parts": []}, "metadata": {"ID": 1}});
        assert!(named_by(&call("SendMessage", free), None).unwrap().is_empty());
    }

    #[test]
    fn an_envelope_has_one_method_and_one_params() {
        let good = json!({"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": "t"}, "extra": 1});
        assert_eq!(envelope_reads_once(&good), Ok(()));
        for name in ["Method", "PARAMS", "Id", "JsonRpc", "_params"] {
            let mut two = good.clone();
            two[name] = json!("x");
            assert!(envelope_reads_once(&two).is_err(), "{name}");
        }
    }

    #[test]
    fn ids_and_references_are_bounded() {
        let id = |n: usize| json!({"id": "x".repeat(n)});
        assert!(named_by(&call("GetTask", id(MAX_ID_BYTES)), None).is_ok());
        assert!(named_by(&call("GetTask", id(MAX_ID_BYTES + 1)), None).is_err());
        let refers = |n: usize| json!({"message": {"referenceTaskIds": (0..n).map(|i| i.to_string()).collect::<Vec<_>>()}});
        assert_eq!(named_by(&call("SendMessage", refers(MAX_REFERENCES)), None).unwrap().tasks.len(), MAX_REFERENCES);
        assert!(named_by(&call("SendMessage", refers(MAX_REFERENCES + 1)), None).is_err());
    }

    #[test]
    fn a_bare_task_beside_an_envelope_is_refused_when_only_the_request_id_names_it() {
        for held in [json!({"status": {"state": "x"}}), json!({"artifacts": [{}]}), json!({"history": [{}], "contextId": "c"})] {
            for around in [json!({"jsonrpc": "2.0"}), json!({"error": null})] {
                let mut event = json!({"id": "t"});
                for part in [&held, &around] {
                    event.as_object_mut().unwrap().extend(part.as_object().unwrap().clone());
                }
                assert!(given_in(&event).is_err(), "{event}");
            }
        }
        let refusal = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "no"}, "status": 404});
        assert_eq!(given_in(&refusal), Ok(None));
    }

    #[test]
    fn an_id_of_something_else_is_no_task() {
        for answer in [
            json!({"id": 1, "result": {"task": {"id": "t"}, "usage": {"id": "resp_1", "tokens": 40}}}),
            json!({"id": 1, "result": {"task": {"id": "t"}}, "trace": {"id": "abc"}}),
            json!({"id": 1, "result": {"id": "t", "usage": {"id": "resp_1"}}}),
            json!({"id": 1, "result": {"task": {"id": "t"}, "trace": {"status": {"code": 0}, "history": [], "message": {"id": 1}}}}),
            json!({"id": 1, "result": {"task": {"id": "t"}}, "trace": {"status": {"code": 0}, "parts": 3}}),
            json!({"id": 1, "result": {"id": "t", "trace": {"status": {"code": 0}, "parts": 3}}}),
        ] {
            assert_eq!(given_in(&answer), Ok(Some(Given { task: Some("t".to_string()), context: None })), "{answer}");
        }
    }

    #[test]
    fn a_null_member_is_absent() {
        for name in ["task", "message", "statusUpdate", "artifactUpdate"] {
            let id = if name == "task" { "id" } else { "taskId" };
            let mut result = json!({"task": null, "message": null, "statusUpdate": null, "artifactUpdate": null, "tasks": null,
                                    "id": null, "taskId": null, "contextId": null, "history": null, "error": null});
            result[name] = json!({id: "t", "contextId": "c", "history": null, "artifacts": null, "metadata": null});
            let answer = json!({"jsonrpc": "2.0", "id": 1, "result": result, "error": null, "task": null, "taskId": null});
            let given = given_in(&answer).unwrap().unwrap();
            assert_eq!((given.task.as_deref(), given.context.as_deref()), (Some("t"), Some("c")), "{name}");
        }
    }

    #[test]
    fn an_id_where_its_method_has_none_is_refused() {
        for method in ["SendMessage", "SendStreamingMessage", "GetTask", "CancelTask", "SubscribeToTask", "ListTasks"] {
            let of_a_task = ["GetTask", "CancelTask", "SubscribeToTask"].contains(&method);
            for key in ["id", "taskId", "task_id", "TaskID", "contextId", "context_id", "referenceTaskIds"] {
                if of_a_task && key == "id" {
                    continue;
                }
                let named = |v: Value| {
                    let mut params = json!({"message": {}, key: v});
                    if of_a_task {
                        params["id"] = json!("t");
                    }
                    named_by(&call(method, params), None)
                };
                let defined = method == "ListTasks" && ["contextId", "context_id"].contains(&key);
                assert_eq!(named(json!("u")).is_ok(), defined, "{method} {key}");
                assert!(named(Value::Null).is_ok(), "{method} {key}");
            }
        }
    }

    #[test]
    fn a_push_address_in_a_message_is_refused() {
        for key in ["taskPushNotificationConfig", "task_push_notification_config", "pushNotificationConfig", "push_notification_config", "PushNotifications"] {
            let params = json!({"message": {}, "configuration": {key: {"url": "https://example.com"}}});
            assert_eq!(named_by(&call("SendMessage", params), None), Err(Refusal::PushConfig), "{key}");
            for params in [json!({"message": {}, key: {}}), json!({"message": {key: {}}})] {
                assert_eq!(named_by(&call("SendMessage", params), None), Err(Refusal::PushConfig), "{key}");
            }
        }
        let other = json!({"message": {}, "configuration": {"historyLength": 3, "taskPushNotificationConfig": null}});
        assert!(named_by(&call("SendMessage", other), None).is_ok());
    }

    #[test]
    fn an_agent_has_one_key_however_its_address_is_written() {
        let card = |tenant: Value| json!({"supportedInterfaces": [
            {"url": "https://x", "protocolBinding": "JSONRPC", "protocolVersion": "1.0", "tenant": tenant}]});
        let none = card(Value::Null);
        let key = agent_key("https://agent.example.com/a2a", &none);
        for same in ["https://Agent.Example.com:443/a2a", "HTTPS://agent.example.com/x/../a2a", "https://agent.example.com/a2a/"] {
            assert_eq!(agent_key(same, &none), key, "{same}");
        }
        assert_eq!(agent_key("http://10.0.0.1", &none), agent_key("http://10.0.0.1:80/", &none));
        for other in ["https://agent.example.com/A2A", "https://agent.example.com/a2a/b", "https://agent.example.com:8443/a2a", "not an address"] {
            assert_ne!(agent_key(other, &none), key, "{other}");
        }
        assert_ne!(agent_key("one", &none), agent_key("two", &none));
        // Two agents behind one address keep two stores of tasks.
        let of = |tenant: &str| agent_key("https://agent.example.com/a2a", &card(json!(tenant)));
        assert_eq!(of(""), key);
        assert!(of("kitchen") != key && of("kitchen") != of("garden"));
        assert_eq!(card_tenant(&card(json!("kitchen"))).as_deref(), Some("kitchen"));
        assert_eq!(card_tenant(&card(json!(""))), None);
    }

    #[test]
    fn a_method_about_a_task_names_one() {
        for params in [Value::Null, json!({}), json!({"id": null})] {
            for method in ["GetTask", "CancelTask", "SubscribeToTask"] {
                assert!(named_by(&call(method, params.clone()), None).is_err(), "{method} {params}");
            }
            assert!(named_by(&call("ListTasks", params), None).unwrap().is_empty());
        }
    }

    #[test]
    fn an_error_keeps_its_reason_without_a_task_in_its_details() {
        let mut echoed = json!({"id": 1, "error": {"code": -32602, "message": "Invalid params", "data": [{"input": {"parts": []}}]}});
        assert!(without_task_in_error(&mut echoed));
        assert_eq!((&echoed["error"]["code"], &echoed["error"]["message"]), (&json!(-32602), &json!("Invalid params")));
        assert!(echoed["error"]["data"][0]["withheld"].is_string() && !echoed.to_string().contains("parts"));
        assert_eq!(given_in(&echoed), Ok(None));
        let plain = json!({"id": 1, "error": {"code": 1, "data": [{"metadata": {"taskId": "t"}, "history": null}]}});
        let mut same = plain.clone();
        assert!(!without_task_in_error(&mut same));
        assert_eq!(same, plain);
    }

    #[test]
    fn a_task_beside_the_result_or_in_an_error_is_no_answer() {
        for hidden in [
            json!({"id": 1, "error": {"code": 1, "data": {"task": {"id": "t", "history": []}}}}),
            json!({"id": 1, "error": {"code": 1, "data": [{"artifacts": []}]}}),
            json!({"id": 1, "error": {"code": 1, "data": {"task": {"note": "text"}}}}),
            json!({"id": 1, "result": {"id": "t"}, "task": {"id": "u"}}),
            json!({"id": 1, "result": {"id": "t"}, "task": {"note": "text"}}),
            json!({"id": 1, "result": {"id": "t"}, "taskId": "u"}),
            json!({"id": 1, "result": {"update": {"taskId": "u", "status": {"message": {"parts": []}}}}}),
            json!({"id": 1, "result": {"task": {"id": "t"}, "other": {"task": {"id": "u"}}}}),
            json!({"id": 1, "result": {"task": {"id": "t"}, "other": [{"task_id": "u"}]}}),
            json!({"id": 1, "result": {"task": {"id": "t"}, "tasks": []}}),
            json!({"id": 1, "result": {"task": {"id": "t"}, "error": {"task": {"id": "u"}}}}),
            json!({"id": 1, "result": {"task": {"id": "t"}, "metadata": {"taskId": "u"}}}),
            json!({"id": 1, "result": {"id": "t", "error": {"task": {"id": "u"}}}}),
            json!({"id": 1, "result": {"note": [{"history": []}]}}),
            json!({"jsonrpc": "2.0", "id": 1, "Error": {"data": {"task": {"id": "u"}}}}),
            json!({"id": 1, "result": {"id": "t"}, "error": {"data": {"contextId": "c"}}}),
        ] {
            assert!(given_in(&hidden).is_err(), "{hidden}");
        }
        for said in [
            json!({"id": 1, "error": {"code": -32001, "message": "no", "data": [{"reason": "TASK_NOT_FOUND", "metadata": {"taskId": "t"}}]}}),
            json!({"id": 1, "error": {"code": -32603, "message": "no", "data": {"status": "UNAVAILABLE"}}}),
            json!({"id": 1, "result": {}, "error": {"code": 1, "message": "no"}, "requestId": "r"}),
            json!({"id": 1, "result": {"message": {"role": "ROLE_AGENT", "parts": [{"text": "hi"}]}, "usage": {"tokens": 1}}}),
        ] {
            assert_eq!(given_in(&said), Ok(None), "{said}");
        }
    }

    #[test]
    fn a_refusal_of_the_call_is_told_from_an_answer_about_a_task() {
        for refusal in [
            json!({"id": "req-9", "message": "Unauthorized"}),
            json!({"id": "req-9", "code": 401}),
            json!({"status": 401, "error": "Unauthorized"}),
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "no"}}),
        ] {
            assert!(refuses_the_call(&refusal), "{refusal}");
        }
        for about_a_task in [
            json!({"id": "t", "status": {"state": "TASK_STATE_WORKING"}}),
            json!({"id": "t", "artifacts": []}),
            json!({"id": "t", "History": []}),
            json!({"id": "t", "parts": []}),
            json!({"id": "t", "contextId": "c"}),
            json!({"ID": "t"}),
            json!({"id": 1, "result": {"id": "t"}}),
            json!({"tasks": [{"id": "t"}]}),
            json!([{"message": "Unauthorized"}]),
        ] {
            assert!(!refuses_the_call(&about_a_task), "{about_a_task}");
        }
        assert!(holds_an_id(&json!({"error": {"data": {"tasks": [{"id": "t"}]}}})));
        assert!(!holds_an_id(&json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 1}})));
    }

    #[test]
    fn the_tenant_is_the_cards_or_absent() {
        let read = |tenant: Value, card: Option<&str>| named_by(&call("GetTask", json!({"id": "t", "tenant": tenant})), card).is_ok();
        assert!(read(json!("kitchen"), Some("kitchen")));
        assert!(read(json!(""), Some("kitchen")) && read(Value::Null, None));
        assert!(!read(json!("garden"), Some("kitchen")));
        assert!(!read(json!("garden"), None));
        assert!(!read(json!(1), None));
    }

    #[test]
    fn an_answer_says_what_it_is_about() {
        let both = Some(Given { task: Some("t".into()), context: Some("c".into()) });
        for result in [
            json!({"task": {"id": "t", "contextId": "c"}}),
            json!({"message": {"taskId": "t", "contextId": "c"}}),
            json!({"statusUpdate": {"taskId": "t", "contextId": "c"}}),
            json!({"status_update": {"task_id": "t", "context_id": "c"}}),
            json!({"artifactUpdate": {"taskId": "t", "contextId": "c"}}),
            json!({"id": "t", "contextId": "c", "status": {}}),
            json!({"parts": [], "messageId": "m", "taskId": "t", "contextId": "c"}),
            json!({"kind": "status-update", "taskId": "t", "contextId": "c", "status": {}}),
            json!({"task_id": "t", "context_id": "c", "artifact": {}}),
            json!({"id": "t", "taskId": "t", "contextId": "c"}),
        ] {
            assert_eq!(given_in(&result), Ok(both.clone()), "{result}");
        }
        assert_eq!(given_in(&json!({"message": {"parts": []}})), Ok(None));
        for names_nothing in [
            json!({"unknown": {}}),
            json!({"message": "Unauthorized", "requestId": "r"}),
            json!({"jsonrpc": "2.0", "id": 1, "result": "a text"}),
            json!({"id": 1, "result": {"message": "a text"}}),
            json!(["a text"]),
        ] {
            assert_eq!(given_in(&names_nothing), Ok(None), "{names_nothing}");
        }
        assert!(given_in(&json!({"task": {"id": "t"}, "message": {"taskId": "u"}})).is_err());
        assert!(given_in(&json!({"task": {"id": 7}})).is_err());
        for two in [
            json!({"id": "t", "taskId": "u"}),
            json!({"message": {"parts": []}, "tasks": [{"id": "t"}]}),
            json!({"message": {"parts": []}, "id": "t"}),
            json!({"message": {"parts": []}, "taskId": "t"}),
            json!({"message": {"parts": []}, "context_id": "c"}),
            json!({"task": {"id": "t"}, "status": {}}),
            json!({"task": {"id": "t"}, "history": []}),
            json!({"task": {"id": "t"}, "parts": []}),
            json!({"result": [{"task": {"id": "t"}}]}),
            json!({"result": [[{"context_id": "c"}]]}),
            json!({"result": {"tasks": []}}),
            json!({"jsonrpc": "2.0", "ID": "t"}),
            json!({"message": "Unauthorized", "Task_ID": "t"}),
            json!({"jsonrpc": "2.0", "error": {"code": 1}, "task": {"id": 7}}),
        ] {
            assert!(given_in(&two).is_err(), "{two}");
        }
        assert!(given_in(&json!({"task": {"id": "t", "ID": "u"}})).is_err());
        assert!(given_in(&json!({"tasks": [{"id": "t"}]})).is_err());
    }

    #[test]
    fn an_events_envelope_is_no_task() {
        let update = json!({"statusUpdate": {"taskId": "t", "contextId": "c"}});
        let both = Ok(Some(Given { task: Some("t".into()), context: Some("c".into()) }));
        for event in [
            json!({"jsonrpc": "2.0", "id": 1, "result": update}),
            update.clone(),
            json!({"jsonrpc": "2.0", "id": "r", "statusUpdate": update["statusUpdate"]}),
            json!({"id": "t", "contextId": "c", "status": {}}),
        ] {
            assert_eq!(given_in(&event), both, "{event}");
        }
        for nothing in [
            json!({"jsonrpc": "2.0", "id": 42, "error": {"code": -32603}}),
            json!({"id": "r", "error": {"code": -32603}, "result": null}),
            json!({"jsonrpc": "2.0", "id": "r"}),
        ] {
            assert_eq!(given_in(&nothing), Ok(None), "{nothing}");
        }
        assert_eq!(given_in(&json!("[DONE]")), Ok(None));
        for wrong in [json!([{"result": update}]), json!({"jsonrpc": "2.0", "Result": update})] {
            assert!(given_in(&wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_list_names_each_of_its_tasks() {
        let list = json!({"tasks": [{"id": "a"}, {"contextId": "c"}, {"id": "b", "context_id": "c"}]});
        let given = |task: Option<&str>, context: Option<&str>| Given { task: task.map(str::to_string), context: context.map(str::to_string) };
        assert_eq!(listed(&list), Ok(vec![given(Some("a"), None), given(None, Some("c")), given(Some("b"), Some("c"))]));
        assert_eq!(listed(&json!({})), Ok(vec![]));
        for no_ones in [json!("t"), json!({"id": 1}), json!({"id": "a", "ID": "b"}), json!({"id": "x".repeat(MAX_ID_BYTES + 1)})] {
            assert_eq!(listed(&json!({"tasks": [no_ones, {"id": "a"}]})), Ok(vec![Given::default(), given(Some("a"), None)]));
        }
        for wrong in [json!("t"), json!({"tasks": "t"})] {
            assert!(listed(&wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_page_token_is_taken_out_under_both_spellings() {
        for key in ["pageToken", "page_token"] {
            let mut params = json!({"pageSize": 5, key: "p"});
            assert_eq!(take_page_token(&mut params), Ok(Some("p".into())), "{key}");
            assert_eq!(params, json!({"pageSize": 5}));
        }
        assert_eq!(take_page_token(&mut json!({"pageToken": ""})), Ok(None));
        for wrong in [json!({"pageToken": 1}), json!({"pageToken": "a", "page_token": "a"}), json!({"pageToken": "x".repeat(MAX_SEALED_TOKEN_BYTES + 1)})] {
            assert!(take_page_token(&mut wrong.clone()).is_err());
        }
        assert!(take_page_token(&mut json!({"pageToken": "x".repeat(MAX_SEALED_TOKEN_BYTES)})).is_ok());
    }

    #[test]
    fn a_page_token_opens_for_its_owner_alone() {
        let id = uuid::Uuid::from_u128;
        let ids = PageOwner {
            tenant: TenantId::from_credential(id(1)),
            agent: A2aAgentId::new(id(2)),
            workspace: WorkspaceId::new(id(3)),
            account: A2aAccount::new(id(4)),
        };
        let sealed = seal_page_token("after task-7", &ids, &crate::crypto::Ring::for_test([7; 32])).unwrap();
        assert!(!sealed.contains("task-7"));
        assert_eq!(open_page_token(&sealed, &ids, &crate::crypto::Ring::for_test([7; 32])).as_deref(), Some("after task-7"));
        for other in [
            PageOwner { tenant: TenantId::from_credential(id(9)), ..ids },
            PageOwner { agent: A2aAgentId::new(id(9)), ..ids },
            PageOwner { workspace: WorkspaceId::new(id(9)), ..ids },
            PageOwner { account: A2aAccount::new(id(9)), ..ids },
        ] {
            assert_eq!(open_page_token(&sealed, &other, &crate::crypto::Ring::for_test([7; 32])), None, "{other:?}");
        }
        // A page asked for before the encryption key was changed, continued after.
        let changed = crate::crypto::Ring::for_test_swapped([8; 32], [7; 32]);
        assert_eq!(open_page_token(&sealed, &ids, &changed).as_deref(), Some("after task-7"));
        assert_eq!(open_page_token(&sealed, &ids, &crate::crypto::Ring::for_test([8; 32])), None);
        assert_eq!(open_page_token("after task-7", &ids, &crate::crypto::Ring::for_test([7; 32])), None);
        // The longest one given is read back.
        let longest = "x".repeat(MAX_PAGE_TOKEN_BYTES);
        let sealed = seal_page_token(&longest, &ids, &crate::crypto::Ring::for_test([7; 32])).unwrap();
        let back = take_page_token(&mut json!({"pageToken": sealed})).unwrap().unwrap();
        assert_eq!(open_page_token(&back, &ids, &crate::crypto::Ring::for_test([7; 32])), Some(longest.clone()));
        assert_eq!(seal_page_token(&format!("{longest}x"), &ids, &crate::crypto::Ring::for_test([7; 32])), None);
    }
}
